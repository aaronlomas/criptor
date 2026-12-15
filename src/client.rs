//! # Criptor SDK — Client Facade
//!
//! [`CriptorClient`] is the framework-agnostic entry point to a vault. Any UI
//! layer (Tauri, CLI, daemon) wraps this client and exposes its methods as
//! native commands.
//!
//! ```rust,ignore
//! #[tauri::command]
//! pub async fn unlock_vault(password: SecretString, state: State<'_, CriptorClient>) -> Result<String, String> {
//!     state.unlock_vault(password).await
//! }
//! ```

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use path_clean::PathClean;

use crate::crypto;
use crate::crypto::secret::SecretString;
use crate::vault::CriptorEngine;

mod account;
mod audit_log;
mod export_import;
mod group;
mod pin;
pub use audit_log::AuditLogView;
mod document;
mod preferences;
mod shell;
mod totp;
mod utilities;

// ─── CriptorClient ─────────────────────────────────────────────────────────────────

/// Stateful client that owns the vault engine and tracks the session lock state.
#[derive(Clone)]
pub struct CriptorClient {
    pub engine: Arc<Mutex<Option<CriptorEngine>>>,
    pub session_verified: Arc<Mutex<bool>>,
    pub db_path: PathBuf,
    /// Directory used for auxiliary files (unlock lock, background images).
    pub base_dir: PathBuf,
}

impl CriptorClient {
    /// Creates a client for the given vault database path. The directory holding
    /// auxiliary files defaults to the database's parent directory.
    pub fn new(db_path: PathBuf) -> Self {
        let cleaned_db = db_path.clean();
        let base_dir = cleaned_db
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            engine: Arc::new(Mutex::new(None)),
            session_verified: Arc::new(Mutex::new(false)),
            db_path: cleaned_db,
            base_dir,
        }
    }

    /// Overrides the directory used for auxiliary files.
    pub fn with_base_dir(mut self, base_dir: PathBuf) -> Self {
        self.base_dir = base_dir.clean();
        self
    }

    /// Returns the engine if the session is verified.
    fn get_engine(&self) -> Result<CriptorEngine, String> {
        let session_ok = *self
            .session_verified
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !session_ok {
            return Err("Session not verified. TOTP authentication required.".to_string());
        }
        let lock = self.engine.lock().map_err(|e| {
            format!(
                "Vault lock poisoned: {}. Please restart the application.",
                e
            )
        })?;
        lock.as_ref()
            .cloned()
            .ok_or_else(|| "Vault is locked".to_string())
    }

    /// Returns the engine without requiring session verification.
    fn get_engine_unverified(&self) -> Result<CriptorEngine, String> {
        let lock = self.engine.lock().map_err(|e| {
            format!(
                "Vault lock poisoned: {}. Please restart the application.",
                e
            )
        })?;
        lock.as_ref()
            .cloned()
            .ok_or_else(|| "Vault is locked".to_string())
    }

    /// Directory used for auxiliary vault files.
    pub fn app_data_dir(&self) -> PathBuf {
        self.base_dir.clone()
    }

    // Vault lifecycle ---------------------------------------------------------

    pub fn is_vault_initialized(&self) -> bool {
        CriptorEngine::is_initialized(&self.db_path)
    }

    /// Path to the local unlock rate-limit state file (defense-in-depth, not integrity-protected).
    fn unlock_lock_file(&self) -> PathBuf {
        self.app_data_dir().join(".vault_unlock_lock")
    }

    fn check_unlock_lockout(&self) -> Result<(), String> {
        let lock_file = self.unlock_lock_file();
        let failed_unlock_str = std::fs::read_to_string(&lock_file)
            .ok()
            .and_then(|content| content.lines().next().map(|s| s.to_string()))
            .unwrap_or_else(|| "0:0".to_string());

        let parts: Vec<&str> = failed_unlock_str.split(':').collect();
        let failed_attempts = parts
            .first()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let last_fail_ts = parts
            .get(1)
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);

        if failed_attempts >= 10 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;

            if now - last_fail_ts < 3600 {
                return Err(format!(
                    "Too many failed unlock attempts. Please try again in {} seconds.",
                    3600 - (now - last_fail_ts)
                ));
            }
        }

        Ok(())
    }

    fn record_unlock_failure(&self) {
        let lock_file = self.unlock_lock_file();
        let failed_unlock_str = std::fs::read_to_string(&lock_file)
            .ok()
            .and_then(|content| content.lines().next().map(|s| s.to_string()))
            .unwrap_or_else(|| "0:0".to_string());
        let parts: Vec<&str> = failed_unlock_str.split(':').collect();
        let failed_attempts = parts
            .first()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let new_attempts = (failed_attempts + 1).to_string();
        let _ = std::fs::write(&lock_file, format!("{}:{}", new_attempts, now));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o600));
        }
    }

    fn clear_unlock_failure(&self) {
        let _ = std::fs::remove_file(self.unlock_lock_file());
    }

    /// Unlocks the vault and returns either `"totp_required"` or `"unlocked"`.
    pub async fn unlock_vault(&self, password: SecretString) -> Result<String, String> {
        self.check_unlock_lockout()?;

        let engine = match CriptorEngine::unlock(&self.db_path, &password).await {
            Ok(e) => {
                self.clear_unlock_failure();
                e
            }
            Err(e) => {
                self.record_unlock_failure();
                eprintln!("[SECURITY] Failed vault unlock attempt: {}", e);
                return Err(e.to_string());
            }
        };

        let is_totp = engine.is_totp_enabled().await.unwrap_or(false);

        let mut engine_lock = self
            .engine
            .lock()
            .map_err(|e| format!("Vault lock poisoned: {}", e))?;
        *engine_lock = Some(engine);

        *self.session_verified.lock().unwrap() = !is_totp;

        if is_totp {
            Ok("totp_required".to_string())
        } else {
            Ok("unlocked".to_string())
        }
    }

    pub fn lock_vault(&self) {
        if let Ok(mut lock) = self.engine.lock() {
            if let Some(engine) = lock.as_ref() {
                engine.lock();
            }
            *lock = None;
        } else {
            eprintln!("[WARNING] Failed to acquire lock when locking vault. The engine may be in an inconsistent state.");
        }
        if let Ok(mut session) = self.session_verified.lock() {
            *session = false;
        }
    }

    /// Verifies the master password without unlocking or replacing the active vault session.
    pub async fn verify_master_password(&self, password: SecretString) -> Result<bool, String> {
        self.check_unlock_lockout()?;

        match CriptorEngine::verify_password(&self.db_path, &password).await {
            Ok(true) => {
                self.clear_unlock_failure();
                Ok(true)
            }
            Ok(false) => {
                self.record_unlock_failure();
                Ok(false)
            }
            Err(e) => {
                self.record_unlock_failure();
                Err(e.to_string())
            }
        }
    }

    /// Returns true if the vault is locked.
    ///
    /// Checks both the outer engine presence in CriptorClient and the inner master key
    /// inside CriptorEngine, so that background guards that clear only the key
    /// are correctly reflected.
    pub fn is_locked(&self) -> bool {
        self.engine
            .lock()
            .map(|guard| match guard.as_ref() {
                None => true,
                Some(engine) => engine.is_locked(),
            })
            .unwrap_or(true)
    }

    /// Deletes the vault files if the password is correct.
    pub async fn delete_vault(&self, password: SecretString) -> Result<(), String> {
        self.check_unlock_lockout()?;

        let engine = match CriptorEngine::unlock(&self.db_path, &password).await {
            Ok(engine) => {
                self.clear_unlock_failure();
                engine
            }
            Err(e) => {
                self.record_unlock_failure();
                return Err(e.to_string());
            }
        };
        engine.close().await;
        self.lock_vault();

        let salt_path = self.db_path.with_file_name("vault.salt");
        let wal_path = std::path::PathBuf::from(format!("{}-wal", self.db_path.display()));
        let shm_path = std::path::PathBuf::from(format!("{}-shm", self.db_path.display()));
        let _ = std::fs::remove_file(&self.db_path);
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&shm_path);
        let _ = std::fs::remove_file(&salt_path);

        Ok(())
    }

    /// Generates a random password.
    pub fn generate_password(length: usize, use_symbols: bool) -> Result<String, String> {
        let len = length.clamp(8, 128);
        crypto::generate_password(len, use_symbols)
            .map(|s| s.as_str().to_string())
            .map_err(|e| e.to_string())
    }

    /// Decrypts a single secret field.
    pub async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, String> {
        let engine = self.get_engine()?;
        let _ = engine
            .log_audit(crate::audit::AuditAction::SecretAccess, Some(ciphertext))
            .await;

        engine
            .decrypt_secret(ciphertext)
            .map(|s: SecretString| s.as_str().to_string())
            .map_err(|e: crate::CriptorError| e.to_string())
    }
}
