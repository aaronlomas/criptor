// Lifecycle & Authentication

use super::{CriptorEngine, MasterKey};
use crate::crypto;
use crate::crypto::secret::{SecretKey, SecretString};
use crate::error::{CriptorError, CriptorResult};
use crate::storage;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

impl CriptorEngine {
    /// Returns true if the vault database or its salt file exists.
    pub fn is_initialized(db_path: &Path) -> bool {
        let salt_path = db_path.with_file_name("vault.salt");
        salt_path.exists() || db_path.exists()
    }

    pub fn is_locked(&self) -> bool {
        // SEC-H4: Handle potential lock poisoning gracefully
        self.master_key
            .lock()
            .map(|l| l.is_none())
            .unwrap_or_else(|e| {
                eprintln!(
                    "[WARNING] Master key lock is poisoned: {}. Vault is considered locked.",
                    e
                );
                true // Safer default: consider vault locked if we can't acquire the lock
            })
    }

    /// Verifies a password against an existing vault without mutating session state.
    pub async fn verify_password(db_path: &Path, password: &SecretString) -> CriptorResult<bool> {
        let salt_path = db_path.with_file_name("vault.salt");
        if !salt_path.exists() || !db_path.exists() {
            return Ok(false);
        }

        let salt = std::fs::read(&salt_path)
            .map_err(|e| CriptorError::IoError(format!("Failed to read vault salt: {}", e)))?;
        let key = crypto::derive_key(password, &salt)?;

        let engine = match Self::open_encrypted(db_path, &key).await {
            Ok(engine) => engine,
            Err(CriptorError::Other(msg)) if msg.contains("SQLCipher is not correctly linked") => {
                return Err(CriptorError::Other(msg));
            }
            Err(_) => return Ok(false),
        };

        // Validate the key with a read-only query; wrong keys fail to decrypt SQLCipher pages.
        let verification = sqlx::query("SELECT count(*) FROM sqlite_master;")
            .fetch_one(&engine.db)
            .await;
        engine.close().await;

        Ok(verification.is_ok())
    }

    /// Unlocks the vault. Derives key from salt and password, then opens encrypted database.
    /// On first use (no salt exists), generates and saves a new 32-byte salt.
    pub async fn unlock(db_path: &Path, password: &SecretString) -> CriptorResult<Self> {
        let salt_path = db_path.with_file_name("vault.salt");

        let salt = if salt_path.exists() {
            std::fs::read(&salt_path)
                .map_err(|e| CriptorError::IoError(format!("Failed to read vault salt: {}", e)))?
        } else {
            use rand::RngCore;
            let mut new_salt = vec![0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut new_salt);
            std::fs::write(&salt_path, &new_salt)
                .map_err(|e| CriptorError::IoError(format!("Failed to write vault salt: {}", e)))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&salt_path, std::fs::Permissions::from_mode(0o600));
            }
            #[cfg(windows)]
            {
                // On Windows, std::fs::Permissions can only control the read-only attribute.
                // We mark vault.salt as read-only to prevent accidental modification.
                // Security: the vault data is stored in the user's LocalAppData folder
                // (e.g., C:\Users\<User>\AppData\Local\...), which by default inherits ACLs
                // that restrict access strictly to the current user profile and administrators.
                let mut perms = std::fs::metadata(&salt_path)
                    .map_err(|e| {
                        CriptorError::IoError(format!("Failed to read salt metadata: {}", e))
                    })?
                    .permissions();
                perms.set_readonly(true);
                let _ = std::fs::set_permissions(&salt_path, perms);
            }
            new_salt
        };

        // Derive key from salt and password
        let key = crypto::derive_key(password, &salt)?;

        let engine = Self::open_encrypted(db_path, &key)
            .await
            .map_err(|_| CriptorError::InvalidPassword)?;

        // Verify the key by initializing schema (if key is wrong, this will fail)
        storage::init_db(&engine.db)
            .await
            .map_err(|_| CriptorError::InvalidPassword)?;

        // Store the master key in the engine
        {
            let mut key_lock = engine
                .master_key
                .lock()
                .map_err(|_| CriptorError::Other("Vault lock poisoned".to_string()))?;
            *key_lock = Some(MasterKey::new(key));
        }

        // Check remote connection setting
        if let Ok(Some(pref)) = engine.get_preference("security.block_remote").await {
            if pref == "true" {
                if crate::security::environment_check() {
                    let _ = engine
                        .log_audit(
                            crate::audit::AuditAction::VaultUnlock,
                            Some("Blocked: Remote Session Detected"),
                        )
                        .await;
                    engine.lock(); // Lock it back immediately
                    return Err(CriptorError::RemoteSessionDetected);
                } else {
                    // Spawn a background task to monitor for remote sessions actively
                    let master_key_clone = Arc::clone(&engine.master_key);
                    tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;

                            // Stop monitoring if the vault is already locked
                            let is_locked = {
                                if let Ok(lock) = master_key_clone.lock() {
                                    lock.is_none()
                                } else {
                                    true // Poisoned, consider locked
                                }
                            };

                            if is_locked {
                                break;
                            }

                            // If a remote session is detected while unlocked, lock immediately
                            if crate::security::environment_check() {
                                if let Ok(mut lock) = master_key_clone.lock() {
                                    *lock = None;
                                }
                                break;
                            }
                        }
                    });
                }
            }
        }

        // SOC2: Log successful unlock
        let _ = engine
            .log_audit(crate::audit::AuditAction::VaultUnlock, Some("Success"))
            .await;

        Ok(engine)
    }

    /// Opens an **unencrypted** SQLite database. **FOR TESTING ONLY**.
    pub async fn open_unencrypted(db_path: &Path) -> CriptorResult<Self> {
        let url = format!("sqlite://{}?mode=rwc", db_path.to_string_lossy());
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await?;
        Ok(Self {
            db: pool,
            master_key: Arc::new(Mutex::new(None)),
        })
    }

    /// Safe helper to format the master key into a hex string for SQLCipher PRAGMA.
    fn generate_pragma_key(key: &SecretKey) -> SecretString {
        const HEX_CHARS: &[u8] = b"0123456789abcdef";
        let mut pragma = Vec::with_capacity(64 + 4);
        pragma.extend_from_slice(b"\"x'");
        for &byte in key.as_bytes() {
            pragma.push(HEX_CHARS[(byte >> 4) as usize]);
            pragma.push(HEX_CHARS[(byte & 0x0f) as usize]);
        }
        pragma.push(b'\'');
        pragma.push(b'"');

        let s = String::from_utf8(pragma).expect("Valid ASCII");
        SecretString::new(s)
    }

    /// Restricts permissions on vault database files to owner-only access.
    fn harden_db_permissions(db_path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o600);
            let _ = std::fs::set_permissions(db_path, mode.clone());

            // Harden SQLite WAL/SHM sidecar files when present.
            let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
            let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
            if wal_path.exists() {
                let _ = std::fs::set_permissions(&wal_path, mode.clone());
            }
            if shm_path.exists() {
                let _ = std::fs::set_permissions(&shm_path, mode);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = db_path;
        }
    }

    /// Opens the database utilizing SQLCipher with the derived key.
    pub async fn open_encrypted(db_path: &Path, key: &SecretKey) -> CriptorResult<Self> {
        let url = format!("sqlite://{}?mode=rwc", db_path.to_string_lossy());
        let mut options = SqliteConnectOptions::from_str(&url)?;

        // Send the PRAGMA key right upon connecting
        let pragma_key = Self::generate_pragma_key(key);

        // SEC-C4: `pragma_key` only contains safe hexadecimal characters inside `x'...'`.
        // This is safe from SQL injection, even though sqlx concatenates PRAGMA values.
        //
        // SEC-C5: All KDF/cipher parameters are pinned explicitly to avoid relying on
        // SQLCipher compiled-in defaults
        options = options
            .pragma("key", pragma_key.as_str().to_string())
            .pragma("cipher_use_hmac", "ON")
            .pragma("cipher_plaintext_header_size", "0")
            .pragma("cipher_kdf_algorithm", "PBKDF2_HMAC_SHA512")
            .pragma("cipher_hmac_algorithm", "HMAC_SHA512")
            .pragma("cipher_page_size", "4096")
            .pragma("kdf_iter", "256000")
            .pragma("secure_delete", "ON")
            .pragma("journal_mode", "WAL");

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        //using SQLChiper
        let cipher_version: Option<(String,)> = sqlx::query_as("PRAGMA cipher_version;")
            .fetch_optional(&pool)
            .await?;

        if cipher_version.is_none() || cipher_version.as_ref().unwrap().0.trim().is_empty() {
            return Err(CriptorError::Other(
                "CRITICAL: SQLCipher is not correctly linked or configured. \
                 Falling back to standard SQLite is prohibited for security reasons."
                    .to_string(),
            ));
        }

        Self::harden_db_permissions(db_path);

        Ok(Self {
            db: pool,
            master_key: Arc::new(Mutex::new(None)),
        })
    }

    /// Locks the vault by clearing the master key from memory.
    pub fn lock(&self) {
        if let Ok(mut lock) = self.master_key.lock() {
            *lock = None;
        }
    }

    /// Logs an action to the persistent audit log.
    pub async fn log_audit(
        &self,
        action: crate::audit::AuditAction,
        metadata: Option<&str>,
    ) -> CriptorResult<()> {
        crate::storage::add_audit_log(&self.db, action.as_str(), metadata).await
    }

    /// Internal helper to check if unlocked and return error if not.
    pub(crate) fn check_unlocked(&self) -> CriptorResult<()> {
        if self.is_locked() {
            Err(CriptorError::VaultLocked)
        } else {
            Ok(())
        }
    }

    /// Internal helper to execute a closure with the master key if unlocked.
    /// Lends `&SecretKey` directly from the heap-pinned, mlock'd `MasterKey`
    pub(crate) fn with_key<F, R>(&self, f: F) -> CriptorResult<R>
    where
        F: FnOnce(&SecretKey) -> R,
    {
        let lock = self
            .master_key
            .lock()
            .map_err(|_| CriptorError::Other("Vault lock poisoned".to_string()))?;

        lock.as_ref()
            .map(|mk| f(mk.as_secret_key()))
            .ok_or(CriptorError::VaultLocked)
    }
}
