//! Production-grade embedded ACID B-tree storage (`redb`) for scalable blockchain persistence,
//! with automatic one-time migration from legacy `chain.json` and ChaCha20-Poly1305 encrypted wallets.

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use thiserror::Error;

/// Process-wide pool of open `redb::Database` handles so concurrent threads (e.g. P2P writer +
/// Explorer MVCC readers inside `the-coin serve`) share one handle without OS file-lock conflicts.
fn db_pool() -> &'static Mutex<HashMap<PathBuf, Arc<Database>>> {
    static POOL: OnceLock<Mutex<HashMap<PathBuf, Arc<Database>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

use crate::block::Block;
use crate::blockchain::{Blockchain, ChainError};
use crate::constants::Network;
use crate::hd_wallet::{decrypt_with_passphrase, encrypt_with_passphrase, EncryptedBlob, HdError};
use crate::transaction::Transaction;
use crate::wallet::WalletStore;

/// `redb` tables inside `chain.redb`:
/// - `meta`: string keys ("network", "tip_height") -> JSON bytes
/// - `blocks`: block height (`u64`) -> serialized `Block` bytes
/// - `mempool`: txid (`&[u8]`) -> serialized `Transaction` bytes
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const MEMPOOL_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mempool");

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database error: {0}")]
    Db(String),
    #[error("blockchain error: {0}")]
    Chain(#[from] ChainError),
    #[error("wallet encryption error: {0}")]
    Hd(#[from] HdError),
    #[error("wallet file is encrypted — pass `--wallet-passphrase <PASS>` to unlock")]
    PassphraseRequired,
    #[error("blockchain not initialized in {0} — run `the-coin init` first")]
    NotInitialized(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct LegacyStoredChain {
    network: Network,
    blocks: Vec<Block>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "lowercase")]
enum StoredWalletFile {
    Plain { store: WalletStore },
    Encrypted { blob: EncryptedBlob },
}

#[derive(Debug, Clone)]
pub struct Storage {
    data_dir: PathBuf,
}

impl Storage {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn db_path(&self) -> PathBuf {
        self.data_dir.join("chain.redb")
    }

    fn legacy_chain_path(&self) -> PathBuf {
        self.data_dir.join("chain.json")
    }

    fn legacy_mempool_path(&self) -> PathBuf {
        self.data_dir.join("mempool.json")
    }

    fn wallets_path(&self) -> PathBuf {
        self.data_dir.join("wallets.json")
    }

    fn ensure_dir(&self) -> Result<(), StorageError> {
        fs::create_dir_all(&self.data_dir)?;
        Ok(())
    }

    fn db_pool_key(&self) -> PathBuf {
        let path = self.db_path();
        fs::canonicalize(&self.data_dir)
            .map(|d| d.join("chain.redb"))
            .unwrap_or(path)
    }

    fn evict_db_from_pool(&self) -> Result<(), StorageError> {
        let key = self.db_pool_key();
        let mut pool = db_pool()
            .lock()
            .map_err(|_| StorageError::Db("database pool mutex poisoned".into()))?;
        pool.remove(&key);
        Ok(())
    }

    fn open_db(&self) -> Result<Arc<Database>, StorageError> {
        self.ensure_dir()?;
        let path = self.db_path();
        let key = self.db_pool_key();
        let mut pool = db_pool()
            .lock()
            .map_err(|_| StorageError::Db("database pool mutex poisoned".into()))?;
        if let Some(existing) = pool.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let db = Arc::new(
            Database::create(&path).map_err(|e| StorageError::Db(e.to_string()))?,
        );
        pool.insert(key, Arc::clone(&db));
        Ok(db)
    }

    fn write_atomic(&self, path: &Path, contents: &str) -> Result<(), StorageError> {
        use std::io::Write;
        self.ensure_dir()?;
        let tmp_path = path.with_extension("json.tmp");
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if let Err(_err) = fs::rename(&tmp_path, path) {
            #[cfg(windows)]
            {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
                fs::rename(&tmp_path, path)?;
            }
            #[cfg(not(windows))]
            {
                return Err(_err.into());
            }
        }
        Ok(())
    }

    pub fn chain_exists(&self) -> bool {
        self.db_path().exists() || self.legacy_chain_path().exists()
    }

    /// Check if the wallet file on disk is currently encrypted with ChaCha20-Poly1305.
    pub fn is_wallet_encrypted(&self) -> bool {
        let path = self.wallets_path();
        let Ok(raw) = fs::read_to_string(path) else {
            return false;
        };
        matches!(
            serde_json::from_str::<StoredWalletFile>(&raw),
            Ok(StoredWalletFile::Encrypted { .. })
        )
    }

    /// Persist the blockchain into `chain.redb` in a single ACID write transaction.
    /// Incremental for normal tip appends (only writes new/changed blocks and prunes rolled-back heights).
    pub fn save_chain(&self, chain: &Blockchain) -> Result<(), StorageError> {
        let db = self.open_db()?;
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;

        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let net_bytes = serde_json::to_vec(&chain.network)?;
            meta.insert("network", net_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut blocks_tbl = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // Remove any stale blocks above the new chain tip (in case of a reorg to a shorter height).
            let new_len = chain.blocks.len() as u64;
            let stale_heights: Vec<u64> = blocks_tbl
                .range(new_len..)
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|res| {
                    res.map(|(k, _)| k.value())
                        .map_err(|e| StorageError::Db(e.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for h in stale_heights {
                blocks_tbl
                    .remove(h)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            // Write blocks (skip rewriting existing unchanged blocks by comparing serialized bytes only on reorg;
            // for fast normal growth, check existing tip hash or write only missing heights from tip downward).
            for block in chain.blocks.iter().rev() {
                let encoded = serde_json::to_vec(block)?;
                let already_same = blocks_tbl
                    .get(block.height)
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .map(|existing| existing.value() == encoded.as_slice())
                    .unwrap_or(false);
                if already_same {
                    // Since blocks are hash-linked, once an ancestor matches identically, all lower heights match too.
                    break;
                }
                blocks_tbl
                    .insert(block.height, encoded.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            // Replace mempool table with current pending transactions.
            let mut mp_tbl = write_txn
                .open_table(MEMPOOL_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let old_keys: Vec<Vec<u8>> = mp_tbl
                .iter()
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|res| {
                    res.map(|(k, _)| k.value().to_vec())
                        .map_err(|e| StorageError::Db(e.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for k in old_keys {
                mp_tbl
                    .remove(k.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            for tx in chain.mempool.transactions() {
                let txid = tx.txid();
                let encoded = serde_json::to_vec(&tx)?;
                mp_tbl
                    .insert(txid.as_slice(), encoded.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
        }

        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    /// Load the stored chain if it exists and matches `network`'s canonical genesis & consensus rules;
    /// otherwise reset to a fresh canonical Genesis #0 ONLY when uninitialized, on `GenesisMismatch`,
    /// or when `chain.network != network` (backing up `chain.redb` to `chain.redb.bak` first).
    /// All other I/O, lock, or database errors are propagated without wiping chain data.
    /// Returns `(blockchain, was_reset)`.
    pub fn load_or_reset_canonical_chain(
        &self,
        network: Network,
    ) -> Result<(Blockchain, bool), StorageError> {
        if self.chain_exists() {
            match self.load_chain() {
                Ok(chain) if chain.network == network => return Ok((chain, false)),
                Ok(_) | Err(StorageError::Chain(ChainError::GenesisMismatch)) => {
                    self.evict_db_from_pool()?;
                    let db_path = self.db_path();
                    if db_path.exists() {
                        let bak_path = self.data_dir.join("chain.redb.bak");
                        if bak_path.exists() {
                            let _ = fs::remove_file(&bak_path);
                        }
                        fs::rename(&db_path, &bak_path)?;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        let fresh = Blockchain::init_canonical_genesis(network);
        self.save_chain(&fresh)?;
        Ok((fresh, true))
    }

    /// One MVCC snapshot per public header page. Skip transaction bodies during decoding.
    pub(crate) fn header_page(&self, start: u64, count: usize) -> Result<Vec<String>, StorageError> {
        #[derive(Deserialize)]
        struct StoredHeader { header: crate::block::BlockHeader }
        if !self.db_path().exists() {
            if self.legacy_chain_path().exists() { self.migrate_legacy_json()?; }
            else { return Err(StorageError::NotInitialized(self.data_dir.display().to_string())); }
        }
        let db = self.open_db()?;
        let read = db.begin_read().map_err(|e| StorageError::Db(e.to_string()))?;
        let blocks = read.open_table(BLOCKS_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
        blocks.range(start..).map_err(|e| StorageError::Db(e.to_string()))?.take(count)
            .map(|entry| {
                let (_, bytes) = entry.map_err(|e| StorageError::Db(e.to_string()))?;
                let row: StoredHeader = serde_json::from_slice(bytes.value())?;
                Ok(hex::encode(row.header.serialize_bytes()))
            }).collect()
    }

    /// Load and verify the blockchain from `chain.redb` (automatically migrating legacy `chain.json` if present).
    pub fn load_chain(&self) -> Result<Blockchain, StorageError> {
        if !self.db_path().exists() && self.legacy_chain_path().exists() {
            return self.migrate_legacy_json();
        }
        if !self.db_path().exists() {
            return Err(StorageError::NotInitialized(
                self.data_dir.display().to_string(),
            ));
        }

        let db = self.open_db()?;
        let read_txn = db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;

        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let net_raw = meta
            .get("network")
            .map_err(|e| StorageError::Db(e.to_string()))?
            .ok_or_else(|| StorageError::Db("missing network metadata in chain.redb".into()))?;
        let network: Network = serde_json::from_slice(net_raw.value())?;

        let blocks_tbl = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut blocks = Vec::new();
        for entry in blocks_tbl
            .iter()
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| StorageError::Db(e.to_string()))?;
            let block: Block = serde_json::from_slice(val.value())?;
            blocks.push(block);
        }

        let mp_tbl = read_txn
            .open_table(MEMPOOL_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut mempool = Vec::new();
        for entry in mp_tbl
            .iter()
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| StorageError::Db(e.to_string()))?;
            let tx: Transaction = serde_json::from_slice(val.value())?;
            mempool.push(tx);
        }

        Ok(Blockchain::from_parts(network, blocks, mempool)?)
    }

    fn migrate_legacy_json(&self) -> Result<Blockchain, StorageError> {
        let raw = fs::read_to_string(self.legacy_chain_path())?;
        let stored: LegacyStoredChain = serde_json::from_str(&raw)?;
        let mempool: Vec<Transaction> = if self.legacy_mempool_path().exists() {
            let mp_raw = fs::read_to_string(self.legacy_mempool_path())?;
            serde_json::from_str(&mp_raw)?
        } else {
            Vec::new()
        };
        let chain = Blockchain::from_parts(stored.network, stored.blocks, mempool)?;
        self.save_chain(&chain)?;
        // Archive legacy files so future loads read straight from chain.redb.
        let _ = fs::rename(
            self.legacy_chain_path(),
            self.data_dir.join("chain.json.migrated.bak"),
        );
        if self.legacy_mempool_path().exists() {
            let _ = fs::rename(
                self.legacy_mempool_path(),
                self.data_dir.join("mempool.json.migrated.bak"),
            );
        }
        Ok(chain)
    }

    /// Save wallets either in plaintext or encrypted with ChaCha20-Poly1305 if `passphrase` is provided.
    pub fn save_wallets(
        &self,
        store: &WalletStore,
        passphrase: Option<&str>,
    ) -> Result<(), StorageError> {
        let file = match passphrase {
            Some(pass) => {
                let plain = serde_json::to_vec(store)?;
                let blob = encrypt_with_passphrase(&plain, pass)?;
                StoredWalletFile::Encrypted { blob }
            }
            None => StoredWalletFile::Plain {
                store: store.clone(),
            },
        };
        let json = serde_json::to_string_pretty(&file)?;
        self.write_atomic(&self.wallets_path(), &json)?;
        Ok(())
    }

    /// Load wallets (decrypting automatically if encrypted and `passphrase` is provided).
    pub fn load_wallets(&self, passphrase: Option<&str>) -> Result<WalletStore, StorageError> {
        let path = self.wallets_path();
        if !path.exists() {
            return Ok(WalletStore::new());
        }
        let raw = fs::read_to_string(&path)?;
        let file: StoredWalletFile = serde_json::from_str(&raw)?;
        match file {
            StoredWalletFile::Plain { store } => Ok(store),
            StoredWalletFile::Encrypted { blob } => {
                let pass = passphrase.ok_or(StorageError::PassphraseRequired)?;
                let plain = decrypt_with_passphrase(&blob, pass)?;
                Ok(serde_json::from_slice(&plain)?)
            }
        }
    }
}

#[cfg(test)]
mod storage_security_tests {
    use super::*;

    #[test]
    fn load_or_reset_backs_up_on_network_mismatch_and_propagates_db_errors() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-storage-sec-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        // 1. Network mismatch resets and backs up chain.redb -> chain.redb.bak.
        let reg = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&reg).unwrap();
        let (main, was_reset) = storage.load_or_reset_canonical_chain(Network::Mainnet).unwrap();
        assert!(was_reset);
        assert_eq!(main.network, Network::Mainnet);
        assert!(tmp_dir.join("chain.redb.bak").exists());

        // 2. Corrupt/unreadable DB error must propagate instead of silently wiping chain.redb.
        let corrupt_dir = std::env::temp_dir().join(format!(
            "the-coin-storage-corrupt-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&corrupt_dir);
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("chain.redb"), b"not-a-valid-redb-file").unwrap();
        let corrupt_storage = Storage::new(&corrupt_dir);
        assert!(corrupt_storage.load_or_reset_canonical_chain(Network::Mainnet).is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
        let _ = fs::remove_dir_all(&corrupt_dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_creates_files_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-atomic-perm-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);
        let target = tmp_dir.join("wallets.json");
        storage.write_atomic(&target, r#"{"format":"plain"}"#).unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
