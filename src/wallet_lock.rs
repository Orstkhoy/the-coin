//! Cooperative process-lifetime exclusion for local wallet-store directories.
//!
//! Atomic file replacement protects against torn writes, but it does not prevent
//! a second process from overwriting a newer key store using an old snapshot.
//! Keep these advisory OS locks alive for each entire wallet-using entry point.
//! Never remove the stable lock file: another process may still hold its inode.
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

const LOCK_FILENAME: &str = ".the-coin-wallet.lock";

pub struct WalletDirectoryLocks {
    _files: Vec<File>,
}

impl WalletDirectoryLocks {
    /// Acquire all requested wallet directories non-blockingly, in canonical
    /// path order. Equivalent directory aliases (including symlinks) are
    /// deduplicated. A partial failure automatically releases acquired locks.
    /// Does not read wallets, create a chain database, truncate lock contents,
    /// or use a lock-file's existence as proof of ownership.
    pub fn acquire(directories: &[&Path]) -> Result<Self, String> {
        let mut canonical: Vec<PathBuf> = Vec::with_capacity(directories.len());
        for directory in directories {
            fs::create_dir_all(directory).map_err(|e| {
                format!("cannot prepare wallet directory '{}': {e}", directory.display())
            })?;
            canonical.push(fs::canonicalize(directory).map_err(|e| {
                format!("cannot resolve wallet directory '{}': {e}", directory.display())
            })?);
        }
        canonical.sort();
        canonical.dedup();
        let mut files = Vec::with_capacity(canonical.len());
        for directory in canonical {
            let path = directory.join(LOCK_FILENAME);
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(&path).map_err(|e| {
                format!("cannot open wallet-directory lock '{}': {e}", path.display())
            })?;
            // File::try_lock uses the platform's exclusive advisory file lock;
            // Rust's File destructor releases it even after an error or exit.
            file.try_lock().map_err(|e| {
                format!("cannot lock wallet directory '{}'; close any other wallet process using it: {e}", directory.display())
            })?;
            files.push(file);
        }
        Ok(Self { _files: files })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let dir = std::env::temp_dir().join(format!("the-coin-wallet-lock-test-{}-{nonce}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn same_directory_aliases_lock_once_and_release_on_drop() {
        let root = Scratch::new();
        let alias = root.0.join(".");
        let guard = WalletDirectoryLocks::acquire(&[&root.0, &alias, &root.0]).unwrap();
        assert_eq!(guard._files.len(), 1);
        assert!(WalletDirectoryLocks::acquire(&[&root.0]).is_err());
        assert!(!root.0.join("chain.redb").exists());
        drop(guard);
        assert!(root.0.join(LOCK_FILENAME).is_file());
        let _reopened = WalletDirectoryLocks::acquire(&[&root.0]).unwrap();
    }

    #[test]
    fn failed_multi_directory_lock_releases_any_partial_acquisition() {
        let root = Scratch::new();
        let first = root.0.join("a");
        let second = root.0.join("b");
        let held = WalletDirectoryLocks::acquire(&[&second]).unwrap();
        assert!(WalletDirectoryLocks::acquire(&[&second, &first]).is_err());
        let free = WalletDirectoryLocks::acquire(&[&first]).unwrap();
        drop(free);
        drop(held);
        assert_eq!(WalletDirectoryLocks::acquire(&[&second, &first]).unwrap()._files.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_directory_is_same_canonical_lock() {
        let root = Scratch::new();
        let original = root.0.join("store");
        fs::create_dir(&original).unwrap();
        let alias = root.0.join("alias");
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let guard = WalletDirectoryLocks::acquire(&[&original, &alias]).unwrap();
        assert_eq!(guard._files.len(), 1);
        assert!(WalletDirectoryLocks::acquire(&[&alias]).is_err());
    }
}
