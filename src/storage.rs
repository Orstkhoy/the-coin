//! Production-grade embedded ACID B-tree storage (`redb`) for scalable blockchain persistence,
//! with automatic one-time migration from legacy `chain.json` and ChaCha20-Poly1305 encrypted wallets.

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use thiserror::Error;

/// Process-wide pool of open `redb::Database` handles so concurrent threads (e.g. P2P writer +
/// Explorer MVCC readers inside `the-coin serve`) share one handle without OS file-lock conflicts.
/// Stores `Weak<Database>` so closed handles are evicted instead of leaking forever.
fn db_pool() -> &'static Mutex<HashMap<PathBuf, Weak<Database>>> {
    static POOL: OnceLock<Mutex<HashMap<PathBuf, Weak<Database>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

use crate::block::{Block, BlockHeader};
use crate::blockchain::{Blockchain, ChainError};
use crate::constants::Network;
use crate::hd_wallet::{decrypt_with_passphrase, encrypt_with_passphrase, EncryptedBlob, HdError};
use crate::mempool::Mempool;
use crate::transaction::{OutPoint, Transaction};
use crate::utxo::{UtxoEntry, UtxoSet};
use crate::wallet::WalletStore;

/// `redb` tables inside `chain.redb`:
/// - `meta`: string keys ("network", "utxo_tip_hash") -> bytes
/// - `blocks`: block height (`u64`) -> serialized `Block` bytes
/// - `mempool`: txid (`&[u8]`) -> serialized `Transaction` bytes
/// - `utxos`: serialized `OutPoint` (36 bytes: txid || big-endian vout) -> serialized `UtxoEntry` bytes
/// - `block_hash_index`: block header `Hash256` (32 bytes) -> block height (`u64`)
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const MEMPOOL_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mempool");
const UTXO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const BLOCK_HASH_INDEX_TABLE: TableDefinition<&[u8], u64> = TableDefinition::new("block_hash_index");

fn encode_outpoint(op: &OutPoint) -> [u8; 36] {
    let mut key = [0u8; 36];
    key[..32].copy_from_slice(&op.txid);
    key[32..36].copy_from_slice(&op.vout.to_be_bytes());
    key
}

fn decode_outpoint(bytes: &[u8]) -> Result<OutPoint, StorageError> {
    if bytes.len() != 36 {
        return Err(StorageError::Db(format!(
            "invalid OutPoint key length in UTXO_TABLE: expected 36, got {}",
            bytes.len()
        )));
    }
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&bytes[..32]);
    let mut vout_bytes = [0u8; 4];
    vout_bytes.copy_from_slice(&bytes[32..36]);
    Ok(OutPoint::new(txid, u32::from_be_bytes(vout_bytes)))
}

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
    #[error("data directory contains {stored:?} chain, but {requested:?} was requested; select a separate --data-dir (existing data was not reset)")]
    NetworkMismatch { stored: Network, requested: Network },
    #[error("persisted UTXO cache does not match replayed chain: {0}")]
    UtxoCacheMismatch(String),
}

/// Deserialize only the header, skipping transaction bodies for index maintenance/public pages.
#[derive(Deserialize)]
struct StoredHeader {
    header: BlockHeader,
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

    #[cfg(test)]
    fn evict_db_from_pool(&self) -> Result<(), StorageError> {
        let key = self.db_pool_key();
        let mut pool = db_pool()
            .lock()
            .map_err(|_| StorageError::Db("database pool mutex poisoned".into()))?;
        pool.remove(&key);
        Ok(())
    }

    fn open_db(&self) -> Result<Arc<Database>, StorageError> {
        self.open_db_with_created().map(|(db, _)| db)
    }

    /// Atomically distinguish a newly-created file from an existing database; never
    /// initialize an already-existing empty/invalid file just because the path exists.
    fn open_db_with_created(&self) -> Result<(Arc<Database>, bool), StorageError> {
        self.ensure_dir()?;
        let path = self.db_path();
        let key = self.db_pool_key();
        let mut pool = db_pool().lock().map_err(|_| StorageError::Db("database pool mutex poisoned".into()))?;
        if let Some(existing) = pool.get(&key).and_then(Weak::upgrade) {
            return Ok((existing, false));
        }
        pool.retain(|_, weak| weak.strong_count() > 0);
        let (db, created) = match fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path) {
            Ok(file) => (Database::builder().create_file(file).map_err(|e| StorageError::Db(e.to_string()))?, true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (
                Database::open(&path).map_err(|e| StorageError::Db(e.to_string()))?, false,
            ),
            Err(e) => return Err(e.into()),
        };
        let db = Arc::new(db);
        pool.insert(key, Arc::downgrade(&db));
        Ok((db, created))
    }

    fn db_has_user_tables(db: &Database) -> Result<bool, StorageError> {
        let read = db.begin_read().map_err(|e| StorageError::Db(e.to_string()))?;
        let normal = read.list_tables().map_err(|e| StorageError::Db(e.to_string()))?.next().is_some();
        let multimap = read.list_multimap_tables().map_err(|e| StorageError::Db(e.to_string()))?.next().is_some();
        Ok(normal || multimap)
    }

    /// Retain the existing redb handle for the lifetime of a node/CLI operation. Its exclusive
    /// OS database lock then prevents another process loading and later overwriting stale state.
    /// Call before loading an existing redb chain; initialize or migrate first if necessary.
    pub fn hold_chain_database(&self) -> Result<Arc<Database>, StorageError> {
        if !self.db_path().exists() {
            return Err(StorageError::NotInitialized(self.data_dir.display().to_string()));
        }
        self.open_db()
    }

    /// Hold an existing chain for an entire local operation. A legacy JSON chain is
    /// migrated by exclusive startup; a genuinely wallet-only directory remains untouched.
    pub fn hold_existing_chain_database(&self, network: Network) -> Result<Option<Arc<Database>>, StorageError> {
        if !self.db_path().exists() && self.legacy_chain_path().exists() {
            return self.load_or_init_exclusive(network).map(|(_, guard)| Some(guard));
        }
        if !self.db_path().exists() {
            return Ok(None);
        }
        let guard = self.hold_chain_database()?;
        {
            let read = guard.begin_read().map_err(|e| StorageError::Db(e.to_string()))?;
            let meta = read.open_table(META_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
            let stored = meta.get("network").map_err(|e| StorageError::Db(e.to_string()))?
                .ok_or_else(|| StorageError::Db("missing network metadata in chain.redb".into()))?;
            let stored: Network = serde_json::from_slice(stored.value())?;
            if stored != network {
                return Err(StorageError::NetworkMismatch { stored, requested: network });
            }
        }
        Ok(Some(guard))
    }

    /// Open/init a local chain and keep its exclusive OS-backed database handle alive.
    pub fn load_or_init_exclusive(&self, network: Network) -> Result<(Blockchain, Arc<Database>), StorageError> {
        self.load_or_init_exclusive_with_status(network).map(|(chain, guard, _)| (chain, guard))
    }

    /// The empty/init decision and all writes occur while holding the same database handle.
    /// Existing empty, partial or malformed files are never silently reinitialized. Legacy
    /// inputs are replayed before attempting a new database; a different network is refused.
    pub fn load_or_init_exclusive_with_status(&self, network: Network) -> Result<(Blockchain, Arc<Database>, bool), StorageError> {
        let legacy = if !self.db_path().exists() && self.legacy_chain_path().exists() {
            Some(self.read_legacy_chain(Some(network))?)
        } else { None };
        let (guard, created) = self.open_db_with_created()?;
        if Self::db_has_user_tables(&guard)? {
            let chain = self.load_chain()?;
            if chain.network != network {
                return Err(StorageError::NetworkMismatch { stored: chain.network, requested: network });
            }
            return Ok((chain, guard, false));
        }
        if !created {
            return Err(StorageError::Db("existing chain.redb has no chain tables; preserve it and select a fresh data directory".into()));
        }
        // If a legacy source appeared during startup it must be validated rather than ignored.
        if let Some(chain) = legacy {
            self.finish_legacy_migration(&chain)?;
            return Ok((chain, guard, false));
        }
        if self.legacy_chain_path().exists() {
            let chain = self.read_legacy_chain(Some(network))?;
            self.finish_legacy_migration(&chain)?;
            return Ok((chain, guard, false));
        }
        let fresh = Blockchain::init_canonical_genesis(network);
        self.save_chain(&fresh)?;
        Ok((fresh, guard, true))
    }

    /// Explicit initialization must never replace a chain created by another process
    /// between the CLI's initial existence check and this atomic database creation.
    pub fn save_new_chain(&self, chain: &Blockchain) -> Result<(), StorageError> {
        if self.legacy_chain_path().exists() {
            return Err(StorageError::Db("legacy blockchain already exists; choose a fresh data directory".into()));
        }
        let (guard, created) = self.open_db_with_created()?;
        if !created || Self::db_has_user_tables(&guard)? || self.legacy_chain_path().exists() {
            return Err(StorageError::Db("blockchain already exists; choose a fresh data directory".into()));
        }
        self.save_chain(chain)
    }

    fn write_atomic(&self, path: &Path, contents: &str) -> Result<(), StorageError> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        self.ensure_dir()?;
        let parent = path.parent().unwrap_or(&self.data_dir);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tmp");
        let pid = std::process::id();

        let (tmp_path, mut file) = loop {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(f) => break (candidate, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        };

        let write_result = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        if let Err(_err) = fs::rename(&tmp_path, path) {
            #[cfg(windows)]
            {
                // Avoid non-atomic pre-delete where possible: try direct rename first,
                // and only fall back to rename-to-backup with rollback if needed.
                let backup = parent.join(format!(
                    ".{file_name}.{pid}.{}.bak",
                    TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
                ));
                let had_existing = path.exists() && fs::rename(path, &backup).is_ok();
                match fs::rename(&tmp_path, path) {
                    Ok(()) => {
                        if had_existing {
                            let _ = fs::remove_file(&backup);
                        }
                    }
                    Err(rename_err) => {
                        if had_existing {
                            let _ = fs::rename(&backup, path);
                        }
                        let _ = fs::remove_file(&tmp_path);
                        return Err(rename_err.into());
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(_err.into());
            }
        }

        #[cfg(unix)]
        {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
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
            // Never replace an unrelated network's state, even if a caller bypasses
            // load_or_reset_canonical_chain and directly tries to save a fresh chain.
            if let Some(stored) = meta.get("network").map_err(|e| StorageError::Db(e.to_string()))? {
                let stored: Network = serde_json::from_slice(stored.value())?;
                if stored != chain.network {
                    return Err(StorageError::NetworkMismatch { stored, requested: chain.network });
                }
            }
            let net_bytes = serde_json::to_vec(&chain.network)?;
            meta.insert("network", net_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut blocks_tbl = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut hash_idx_tbl = write_txn
                .open_table(BLOCK_HASH_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // Remove any stale blocks above the new chain tip (in case of a reorg to a shorter height).
            let new_len = chain.blocks.len() as u64;
            let stale_entries: Vec<_> = blocks_tbl
                .range(new_len..)
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|res| {
                    res.map(|(k, v)| (k.value(), serde_json::from_slice::<StoredHeader>(v.value())
                        .ok().map(|b| b.header.hash())))
                        .map_err(|e| StorageError::Db(e.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (h, old_hash) in stale_entries {
                blocks_tbl
                    .remove(h)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                if let Some(old_hash) = old_hash {
                    hash_idx_tbl
                        .remove(old_hash.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }

            // Write blocks incrementally from tip downward, keeping BLOCK_HASH_INDEX_TABLE in sync.
            for block in chain.blocks.iter().rev() {
                let encoded = serde_json::to_vec(block)?;
                let old_hash = {
                    let existing = blocks_tbl.get(block.height).map_err(|e| StorageError::Db(e.to_string()))?;
                    if let Some(existing) = existing {
                        if existing.value() == encoded.as_slice() {
                            // Once a hash-linked ancestor matches, all lower heights match too.
                            break;
                        }
                        serde_json::from_slice::<StoredHeader>(existing.value()).ok().map(|b| b.header.hash())
                    } else { None }
                };
                if let Some(old_hash) = old_hash {
                    hash_idx_tbl.remove(old_hash.as_slice()).map_err(|e| StorageError::Db(e.to_string()))?;
                }
                blocks_tbl
                    .insert(block.height, encoded.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                let block_hash = block.hash();
                hash_idx_tbl
                    .insert(block_hash.as_slice(), block.height)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            // Backfill BLOCK_HASH_INDEX_TABLE if upgrading from a legacy DB or recovering from mismatch.
            if hash_idx_tbl
                .len()
                .map_err(|e| StorageError::Db(e.to_string()))?
                != chain.blocks.len() as u64
            {
                drop(hash_idx_tbl);
                let _ = write_txn.delete_table(BLOCK_HASH_INDEX_TABLE);
                let mut rebuilt_idx = write_txn
                    .open_table(BLOCK_HASH_INDEX_TABLE)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                for block in &chain.blocks {
                    let block_hash = block.hash();
                    rebuilt_idx
                        .insert(block_hash.as_slice(), block.height)
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }

            // Persist the current UTXO set and tip hash atomically inside the same write transaction.
            // When `meta["utxo_tip_hash"]` matches an ancestor in `chain`, apply incremental diffs
            // for only the newly appended blocks; fall back to full rewrite on missing tip or reorg.
            let prev_utxo_tip: Option<[u8; 32]> = meta
                .get("utxo_tip_hash")
                .map_err(|e| StorageError::Db(e.to_string()))?
                .and_then(|v| v.value().try_into().ok());
            let mut incremental_ok = false;
            if let Some(saved_height) = prev_utxo_tip.and_then(|h| chain.height_by_hash(&h)) {
                if saved_height < chain.blocks.len() {
                    let mut utxo_tbl = write_txn
                        .open_table(UTXO_TABLE)
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                    for block in &chain.blocks[saved_height + 1..] {
                        for tx in &block.transactions {
                            if !tx.is_coinbase() {
                                for inp in &tx.inputs {
                                    let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
                                    let key = encode_outpoint(&op);
                                    utxo_tbl
                                        .remove(key.as_slice())
                                        .map_err(|e| StorageError::Db(e.to_string()))?;
                                }
                            }
                            let txid = tx.txid();
                            for (vout, output) in tx.outputs.iter().enumerate() {
                                if output.script_pubkey.is_op_return() {
                                    continue;
                                }
                                let op = OutPoint::new(txid, vout as u32);
                                let key = encode_outpoint(&op);
                                if let Some(entry) = chain.utxo_set.get(&op) {
                                    let encoded = serde_json::to_vec(entry)?;
                                    utxo_tbl
                                        .insert(key.as_slice(), encoded.as_slice())
                                        .map_err(|e| StorageError::Db(e.to_string()))?;
                                } else {
                                    utxo_tbl
                                        .remove(key.as_slice())
                                        .map_err(|e| StorageError::Db(e.to_string()))?;
                                }
                            }
                        }
                    }
                    if utxo_tbl
                        .len()
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        == chain.utxo_set.len() as u64
                    {
                        incremental_ok = true;
                    }
                }
            }
            if !incremental_ok {
                let _ = write_txn.delete_table(UTXO_TABLE);
                let mut utxo_tbl = write_txn
                    .open_table(UTXO_TABLE)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                for (op, entry) in &chain.utxo_set.utxos {
                    let key = encode_outpoint(op);
                    let encoded = serde_json::to_vec(entry)?;
                    utxo_tbl
                        .insert(key.as_slice(), encoded.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
            if let Some(tip) = chain.blocks.last() {
                let tip_hash = tip.hash();
                meta.insert("utxo_tip_hash", tip_hash.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            } else {
                meta.remove("utxo_tip_hash")
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            Self::sync_mempool_table(&write_txn, &chain.mempool, None)?;
        }

        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    /// Update only mempool rows on a transaction admission. Matching network, tip marker,
    /// persisted hash index and table metadata avoid deserializing/serializing the tip block
    /// or touching chain/UTXO rows. All checks and writes share one atomic transaction.
    /// Caller holds the chain lock and exclusive data-dir handle for the entire operation.
    pub fn save_mempool(&self, chain: &Blockchain) -> Result<(), StorageError> {
        self.save_mempool_inner(chain, None)
    }

    /// Fast path for a single transaction admitted under the chain lock. The admitted row
    /// is compared/replaced even when its native txid already exists with a different
    /// witness; all other existing rows are unchanged by this single admission.
    pub fn save_mempool_admission(&self, chain: &Blockchain, admitted_txid: &crate::crypto::Hash256) -> Result<(), StorageError> {
        if !chain.mempool.entries.contains_key(admitted_txid) {
            return Err(StorageError::Db("transaction was not admitted to the current mempool".into()));
        }
        self.save_mempool_inner(chain, Some(admitted_txid))
    }

    fn save_mempool_inner(&self, chain: &Blockchain, admitted_txid: Option<&crate::crypto::Hash256>) -> Result<(), StorageError> {
        let db = self.hold_chain_database()?;
        let write_txn = db.begin_write().map_err(|e| StorageError::Db(e.to_string()))?;
        let tip = chain.tip()?;
        let tip_hash = tip.hash();
        let fast_path = {
            let meta = write_txn.open_table(META_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
            let stored = meta.get("network").map_err(|e| StorageError::Db(e.to_string()))?
                .ok_or_else(|| StorageError::Db("missing network metadata in chain.redb".into()))?;
            let stored: Network = serde_json::from_slice(stored.value())?;
            if stored != chain.network {
                return Err(StorageError::NetworkMismatch { stored, requested: chain.network });
            }
            let marker_matches = meta.get("utxo_tip_hash").map_err(|e| StorageError::Db(e.to_string()))?
                .is_some_and(|v| v.value() == tip_hash.as_slice());
            let blocks = write_txn.open_table(BLOCKS_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
            let chain_len_matches = blocks.len().map_err(|e| StorageError::Db(e.to_string()))? == chain.blocks.len() as u64;
            let index_matches = {
                let index = write_txn.open_table(BLOCK_HASH_INDEX_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
                let found = index.get(tip_hash.as_slice()).map_err(|e| StorageError::Db(e.to_string()))?
                    .is_some_and(|v| v.value() == tip.height);
                found
            };
            let cache_len_matches = {
                let cache = write_txn.open_table(UTXO_TABLE).map_err(|e| StorageError::Db(e.to_string()))?;
                cache.len().map_err(|e| StorageError::Db(e.to_string()))? == chain.utxo_set.len() as u64
            };
            if marker_matches && chain_len_matches && index_matches && cache_len_matches {
                true
            } else {
                // Older DBs may have no cache or hash index. Repair using the full save
                // ONLY if the actual stored tip matches, never overwrite a stale chain.
                let (height, row) = blocks.last().map_err(|e| StorageError::Db(e.to_string()))?
                    .ok_or_else(|| StorageError::Db("persisted chain is empty".into()))?;
                let stored_header: StoredHeader = serde_json::from_slice(row.value())?;
                if height.value() != tip.height || stored_header.header.hash() != tip_hash || !chain_len_matches {
                    return Err(StorageError::Db("persisted chain tip differs from in-memory chain; reload before saving the mempool".into()));
                }
                false
            }
        };
        if fast_path {
            Self::sync_mempool_table(&write_txn, &chain.mempool, admitted_txid)?;
            write_txn.commit().map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        } else {
            // Do not commit the temporary table opens; full save handles legacy cache backfill.
            drop(write_txn);
            self.save_chain(chain)
        }
    }

    fn sync_mempool_table(
        write_txn: &redb::WriteTransaction,
        mempool: &Mempool,
        admitted_txid: Option<&crate::crypto::Hash256>,
    ) -> Result<(), StorageError> {
        let mut mp_tbl = write_txn.open_table(MEMPOOL_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        // Scratch contains only stale keys, not copies of transactions.
        let stale_keys: Vec<Vec<u8>> = mp_tbl.iter()
            .map_err(|e| StorageError::Db(e.to_string()))?
            .filter_map(|res| match res {
                Ok((key, _)) => {
                    let id: Option<[u8; 32]> = key.value().try_into().ok();
                    if id.is_some_and(|id| mempool.entries.contains_key(&id)) {
                        None
                    } else { Some(Ok(key.value().to_vec())) }
                }
                Err(err) => Some(Err(StorageError::Db(err.to_string()))),
            })
            .collect::<Result<Vec<_>, _>>()?;
        for key in stale_keys {
            mp_tbl.remove(key.as_slice()).map_err(|e| StorageError::Db(e.to_string()))?;
        }
        for (id, entry) in &mempool.entries {
            // Bulk sync, reorg or compatibility callers reconcile exact retained bodies,
            // one row at a time. Single-admission callers need only compare the new row.
            // txid excludes witness, so matching txid alone is not proof of durable identity.
            let existing = mp_tbl.get(id.as_slice()).map_err(|e| StorageError::Db(e.to_string()))?;
            if existing.is_some() && admitted_txid.is_some_and(|admitted| admitted != id) {
                continue;
            }
            let encoded = serde_json::to_vec(&entry.tx)?;
            let matches = existing.is_some_and(|stored| stored.value() == encoded.as_slice());
            if !matches {
                mp_tbl.insert(id.as_slice(), encoded.as_slice()).map_err(|e| StorageError::Db(e.to_string()))?;
            }
        }
        Ok(())
    }

    /// Load the existing chain for `network`, or initialize canonical genesis in an empty directory.
    /// Historical method name retained for callers. An existing mismatched/corrupt chain is never
    /// reset or moved: return the error so the operator can choose a separate data directory.
    /// Returns `(blockchain, was_initialized)`.
    pub fn load_or_reset_canonical_chain(
        &self,
        network: Network,
    ) -> Result<(Blockchain, bool), StorageError> {
        self.load_or_init_exclusive_with_status(network).map(|(chain, _, initialized)| (chain, initialized))
    }

    /// One MVCC snapshot per public header page. Skip transaction bodies during decoding.
    pub(crate) fn header_page(&self, start: u64, count: usize) -> Result<Vec<String>, StorageError> {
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

    /// Load from the persisted UTXO cache when its tip marker matches; otherwise replay.
    /// This fast path trusts the local cache and does not cryptographically verify the whole chain.
    pub fn load_chain(&self) -> Result<Blockchain, StorageError> {
        self.load_chain_inner(false).map(|(chain, _)| chain)
    }

    /// Replay and verify the full chain, and compare the persisted UTXO cache, if present.
    pub fn load_chain_verified(&self) -> Result<Blockchain, StorageError> {
        self.load_chain_verified_with_cache_status().map(|(chain, _)| chain)
    }

    /// Full replay and streamed comparison with the cache in the same database snapshot.
    /// The boolean indicates whether a persisted cache was actually compared. A legacy DB
    /// with neither the table nor its marker has no cache to compare; inconsistent cache
    /// metadata or contents return an error instead of being called verified.
    pub fn load_chain_verified_with_cache_status(&self) -> Result<(Blockchain, bool), StorageError> {
        self.load_chain_inner(true)
    }

    fn load_chain_inner(&self, verify_full: bool) -> Result<(Blockchain, bool), StorageError> {
        if !self.db_path().exists() && self.legacy_chain_path().exists() {
            let chain = self.migrate_legacy_json()?;
            if !verify_full {
                return Ok((chain, false));
            }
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

        if !verify_full {
            if let Some(tip_hash) = blocks.last().map(Block::hash) {
                let utxo_tip_matches = meta
                    .get("utxo_tip_hash")
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .map(|v| v.value() == tip_hash.as_slice())
                    .unwrap_or(false);
                if utxo_tip_matches {
                    if let Ok(utxo_tbl) = read_txn.open_table(UTXO_TABLE) {
                        let mut utxos = BTreeMap::new();
                        let mut corrupt_reason: Option<String> = None;
                        match utxo_tbl.iter() {
                            Ok(iter) => {
                                for entry in iter {
                                    let (k, v) = match entry {
                                        Ok(pair) => pair,
                                        Err(e) => {
                                            corrupt_reason =
                                                Some(format!("UTXO_TABLE read error: {e}"));
                                            break;
                                        }
                                    };
                                    let op = match decode_outpoint(k.value()) {
                                        Ok(op) => op,
                                        Err(e) => {
                                            corrupt_reason = Some(format!(
                                                "UTXO_TABLE key decode failed: {e}"
                                            ));
                                            break;
                                        }
                                    };
                                    let utxo_entry: UtxoEntry =
                                        match serde_json::from_slice(v.value()) {
                                            Ok(e) => e,
                                            Err(e) => {
                                                corrupt_reason = Some(format!(
                                                    "UTXO_TABLE JSON deserialize failed: {e}"
                                                ));
                                                break;
                                            }
                                        };
                                    utxos.insert(op, utxo_entry);
                                }
                            }
                            Err(e) => {
                                corrupt_reason = Some(format!("UTXO_TABLE iteration failed: {e}"));
                            }
                        }
                        if let Some(reason) = corrupt_reason {
                            eprintln!(
                                "[Storage] Warning: {reason}; falling back to full replay from BLOCKS_TABLE"
                            );
                        } else {
                            let utxo_set = UtxoSet::from_map(utxos);
                            let mut chain = Blockchain::from_trusted_parts(
                                network,
                                blocks,
                                utxo_set,
                                Mempool::new(),
                            )?;
                            chain.requeue_mempool_txs(mempool);
                            return Ok((chain, false));
                        }
                    }
                }
            }
        }

        let chain = Blockchain::from_parts(network, blocks, mempool)?;
        if !verify_full {
            return Ok((chain, false));
        }

        let marker = meta.get("utxo_tip_hash").map_err(|e| StorageError::Db(e.to_string()))?;
        let table = match read_txn.open_table(UTXO_TABLE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) if marker.is_none() => return Ok((chain, false)),
            Err(err) => return Err(StorageError::UtxoCacheMismatch(err.to_string())),
        };
        let tip_hash = chain.tip()?.hash();
        if marker.as_ref().map(|v| v.value()) != Some(tip_hash.as_slice()) {
            return Err(StorageError::UtxoCacheMismatch("missing or stale tip hash".into()));
        }
        if table.len().map_err(|e| StorageError::Db(e.to_string()))? != chain.utxo_set.len() as u64 {
            return Err(StorageError::UtxoCacheMismatch("entry count differs".into()));
        }
        // Stream comparison to avoid allocating a second full UTXO map during verification.
        for entry in table.iter().map_err(|e| StorageError::Db(e.to_string()))? {
            let (key, value) = entry.map_err(|e| StorageError::Db(e.to_string()))?;
            let op = decode_outpoint(key.value())?;
            let stored: UtxoEntry = serde_json::from_slice(value.value())?;
            if chain.utxo_set.get(&op) != Some(&stored) {
                return Err(StorageError::UtxoCacheMismatch("entry differs from verified replay".into()));
            }
        }
        Ok((chain, true))
    }

    fn read_legacy_chain(&self, expected_network: Option<Network>) -> Result<Blockchain, StorageError> {
        let stored: LegacyStoredChain = serde_json::from_slice(&fs::read(self.legacy_chain_path())?)?;
        if let Some(requested) = expected_network {
            if stored.network != requested {
                return Err(StorageError::NetworkMismatch { stored: stored.network, requested });
            }
        }
        let mempool: Vec<Transaction> = if self.legacy_mempool_path().exists() {
            serde_json::from_slice(&fs::read(self.legacy_mempool_path())?)?
        } else { Vec::new() };
        Ok(Blockchain::from_parts(stored.network, stored.blocks, mempool)?)
    }

    fn migrate_legacy_json(&self) -> Result<Blockchain, StorageError> {
        let legacy = self.read_legacy_chain(None)?;
        let (guard, created) = self.open_db_with_created()?;
        if Self::db_has_user_tables(&guard)? {
            // Another initializer may have completed while we were replaying the JSON.
            let existing = self.load_chain()?;
            if existing.network != legacy.network {
                return Err(StorageError::NetworkMismatch { stored: existing.network, requested: legacy.network });
            }
            return Ok(existing);
        }
        if !created {
            return Err(StorageError::Db("existing chain.redb has no chain tables; legacy source preserved".into()));
        }
        self.finish_legacy_migration(&legacy)?;
        Ok(legacy)
    }

    fn finish_legacy_migration(&self, chain: &Blockchain) -> Result<(), StorageError> {
        self.save_chain(chain)?;
        // Archive legacy files without replacing any pre-existing recovery snapshot.
        // A filesystem without hard links leaves the original source safely in place;
        // subsequent loads still prefer the committed redb database.
        Self::archive_legacy_no_clobber(&self.legacy_chain_path(), &self.data_dir.join("chain.json.migrated.bak"));
        if self.legacy_mempool_path().exists() {
            Self::archive_legacy_no_clobber(&self.legacy_mempool_path(), &self.data_dir.join("mempool.json.migrated.bak"));
        }
        Ok(())
    }

    fn archive_legacy_no_clobber(source: &Path, backup: &Path) {
        match fs::hard_link(source, backup) {
            Ok(()) => {
                if let Err(err) = fs::remove_file(source) {
                    eprintln!("[Storage] Legacy source retained after backup: {err}");
                }
            }
            Err(err) => eprintln!("[Storage] Legacy source retained; archive was not replaced: {err}"),
        }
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
    fn exclusive_init_distinguishes_new_from_existing_incomplete_and_never_replaces() {
        let root = std::env::temp_dir().join(format!("the-coin-exclusive-init-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let network = Network::Regtest;
        let fresh = Storage::new(root.join("fresh"));
        let (chain, guard, initialized) = fresh.load_or_init_exclusive_with_status(network).unwrap();
        assert!(initialized);
        assert!(fresh.save_new_chain(&chain).is_err());
        let (same, same_guard, initialized_again) = fresh.load_or_init_exclusive_with_status(network).unwrap();
        assert!(!initialized_again);
        assert!(Arc::ptr_eq(&guard, &same_guard));
        assert_eq!(chain.blocks, same.blocks);
        drop((guard, same_guard));
        let empty = root.join("incomplete");
        fs::create_dir(&empty).unwrap();
        fs::write(empty.join("chain.redb"), []).unwrap();
        assert!(Storage::new(&empty).load_or_init_exclusive(network).is_err());
        assert!(fs::read(empty.join("chain.redb")).unwrap().is_empty());
        let tableless = root.join("tableless");
        fs::create_dir(&tableless).unwrap();
        let db_path = tableless.join("chain.redb");
        drop(Database::create(&db_path).unwrap());
        assert!(Storage::new(&tableless).load_or_init_exclusive(network).is_err());
        assert!(!Storage::db_has_user_tables(&Database::open(&db_path).unwrap()).unwrap());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_or_reset_preserves_networks_and_propagates_db_errors() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-storage-sec-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        // A wrong-network request must preserve the existing chain and avoid backup churn.
        let reg = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&reg).unwrap();
        let sentinel = tmp_dir.join("chain.redb.bak");
        fs::write(&sentinel, b"existing backup").unwrap();
        assert!(matches!(storage.load_or_reset_canonical_chain(Network::Mainnet),
            Err(StorageError::NetworkMismatch { .. })));
        let main = Blockchain::init_canonical_genesis(Network::Mainnet);
        assert!(matches!(storage.save_chain(&main), Err(StorageError::NetworkMismatch { .. })));
        let (reopened, initialized) = storage.load_or_reset_canonical_chain(Network::Regtest).unwrap();
        assert!(!initialized);
        assert_eq!(reopened.tip().unwrap().hash(), reg.tip().unwrap().hash());
        assert_eq!(fs::read(&sentinel).unwrap(), b"existing backup");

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

    #[test]
    fn utxo_table_round_trip_matches_load_chain_verified() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;

        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-storage-utxo-rt-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        let net = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, net);
        let bob = Wallet::generate(None, AddressType::Taproot, net);
        let (mut chain, _) = Blockchain::init_genesis(&alice.address, net).unwrap();

        // Mine past coinbase maturity so Alice can spend a coinbase output.
        let maturity = net.params().coinbase_maturity;
        for _ in 0..=maturity {
            chain.mine_block(&alice.address).unwrap();
        }

        // Spend a confirmed UTXO to Bob and confirm it in the next block.
        chain
            .create_and_queue_tx(&alice, &bob.address, 50_000, 1_000, true, 0, None)
            .unwrap();
        chain.mine_block(&alice.address).unwrap();

        // Also leave one pending mempool transaction to verify mempool round-trip.
        let pending_tx = chain
            .create_and_queue_tx(&alice, &bob.address, 25_000, 1_000, false, 0, None)
            .unwrap();

        storage.save_chain(&chain).unwrap();

        // Verify UTXO_TABLE, BLOCK_HASH_INDEX_TABLE, and meta["utxo_tip_hash"] are persisted.
        {
            let db = storage.open_db().unwrap();
            let read_txn = db.begin_read().unwrap();
            let meta = read_txn.open_table(META_TABLE).unwrap();
            let tip_hash = chain.tip().unwrap().hash();
            assert_eq!(
                meta.get("utxo_tip_hash").unwrap().unwrap().value(),
                tip_hash.as_slice()
            );
            let utxo_tbl = read_txn.open_table(UTXO_TABLE).unwrap();
            assert_eq!(utxo_tbl.len().unwrap(), chain.utxo_set.len() as u64);
            let idx_tbl = read_txn.open_table(BLOCK_HASH_INDEX_TABLE).unwrap();
            assert_eq!(idx_tbl.len().unwrap(), chain.blocks.len() as u64);
            for (h, blk) in chain.blocks.iter().enumerate() {
                let bh = blk.hash();
                assert_eq!(idx_tbl.get(bh.as_slice()).unwrap().unwrap().value(), h as u64);
            }
        }

        let fast = storage.load_chain().unwrap();
        let (verified, cache_verified) = storage.load_chain_verified_with_cache_status().unwrap();
        assert!(cache_verified);

        assert_eq!(fast.network, verified.network);
        assert_eq!(fast.blocks.len(), verified.blocks.len());
        assert_eq!(fast.tip().unwrap().hash(), verified.tip().unwrap().hash());
        assert_eq!(fast.utxo_set, verified.utxo_set);
        assert_eq!(fast.next_bits(), verified.next_bits());
        assert_eq!(fast.emission_status(), verified.emission_status());
        assert_eq!(fast.mempool.len(), verified.mempool.len());
        assert!(fast.mempool.transactions().iter().any(|t| t.txid() == pending_tx.txid()));
        for (h, blk) in verified.blocks.iter().enumerate() {
            let bh = blk.hash();
            assert_eq!(fast.height_by_hash(&bh), Some(h));
            assert_eq!(fast.block_by_hash(&bh).unwrap().hash(), bh);
        }

        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn mempool_only_save_roundtrips_and_rejects_stale_tip() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;
        let tmp_dir = std::env::temp_dir().join(format!("the-coin-save-mempool-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);
        let network = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, network);
        let bob = Wallet::generate(None, AddressType::Segwit, network);
        let (mut chain, _) = Blockchain::init_genesis(&alice.address, network).unwrap();
        storage.save_chain(&chain).unwrap();
        let tx = chain.create_and_queue_tx(&alice, &bob.address, 50_000, 1_000, true, 0, None).unwrap();
        storage.save_mempool(&chain).unwrap();
        let reloaded = storage.load_chain_verified().unwrap();
        assert_eq!(chain.blocks, reloaded.blocks);
        assert_eq!(chain.utxo_set, reloaded.utxo_set);
        assert_eq!(reloaded.mempool.transactions(), vec![tx]);
        let old = chain.clone();
        chain.mine_block(&alice.address).unwrap();
        storage.save_chain(&chain).unwrap();
        assert!(storage.save_mempool(&old).is_err());
        assert_eq!(storage.load_chain_verified().unwrap().blocks, chain.blocks);
        // Missing historical cache metadata is repaired only when the stored tip agrees.
        {
            let db = storage.open_db().unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut meta = write.open_table(META_TABLE).unwrap();
                meta.remove("utxo_tip_hash").unwrap();
            }
            write.delete_table(UTXO_TABLE).unwrap();
            write.delete_table(BLOCK_HASH_INDEX_TABLE).unwrap();
            write.commit().unwrap();
        }
        storage.save_mempool(&chain).unwrap();
        assert!(storage.load_chain_verified_with_cache_status().unwrap().1);
        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn admitted_witness_replaces_stale_same_txid_row_and_survives_reload() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;
        let tmp_dir = std::env::temp_dir().join(format!("the-coin-save-witness-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);
        let network = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, network);
        let bob = Wallet::generate(None, AddressType::Segwit, network);
        let (chain, _) = Blockchain::init_genesis(&alice.address, network).unwrap();
        storage.save_chain(&chain).unwrap();
        let tx = chain.utxo_set.create_signed_transaction(&alice, &bob.address, 50_000, 1_000,
            true, 0, None, &std::collections::HashSet::new(), chain.height() + 1, network).unwrap();
        // A disposable pre-upgrade pending row whose witness is unavailable. The base ID
        // still identifies the same payment; replay drops that row, so a valid re-admission
        // must replace the exact stored body rather than treat the identical txid as durable.
        let mut stale = tx.clone();
        stale.inputs[0].witness.clear();
        assert_eq!(stale.txid(), tx.txid());
        assert_ne!(stale.wtxid(), tx.wtxid());
        let insert_stale = || {
            let db = storage.open_db().unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(MEMPOOL_TABLE).unwrap();
                let encoded = serde_json::to_vec(&stale).unwrap();
                table.insert(tx.txid().as_slice(), encoded.as_slice()).unwrap();
            }
            write.commit().unwrap();
        };
        insert_stale();
        let mut loaded = storage.load_chain().unwrap();
        assert!(loaded.mempool.is_empty());
        loaded.queue_transaction_persisted_with_id(tx.clone(), |staged, id| {
            assert_eq!(id, &tx.txid());
            storage.save_mempool_admission(staged, id)
        }).unwrap();
        let assert_durable = || {
            let reloaded = storage.load_chain_verified().unwrap();
            assert_eq!(reloaded.mempool.transactions(), vec![tx.clone()]);
            let db = storage.open_db().unwrap();
            let read = db.begin_read().unwrap();
            let table = read.open_table(MEMPOOL_TABLE).unwrap();
            assert_eq!(table.get(tx.txid().as_slice()).unwrap().unwrap().value(), serde_json::to_vec(&tx).unwrap().as_slice());
        };
        assert_durable();
        // Generic/batch and full-chain saves repair the same historical row as well.
        insert_stale();
        storage.save_mempool(&loaded).unwrap();
        assert_durable();
        insert_stale();
        storage.save_chain(&loaded).unwrap();
        assert_durable();
        assert!(storage.save_mempool_admission(&loaded, &[0;32]).is_err());
        assert_durable();
        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn legacy_migration_preserves_preexisting_archives_and_sources() {
        let tmp_dir = std::env::temp_dir().join(format!("the-coin-legacy-noclobber-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let storage = Storage::new(&tmp_dir);
        let chain = Blockchain::init_canonical_genesis(Network::Regtest);
        let legacy = serde_json::to_vec(&LegacyStoredChain { network: chain.network, blocks: chain.blocks.clone() }).unwrap();
        let original_pending = b"[]";
        fs::write(tmp_dir.join("chain.json"), &legacy).unwrap();
        fs::write(tmp_dir.join("mempool.json"), original_pending).unwrap();
        fs::write(tmp_dir.join("chain.json.migrated.bak"), b"prior chain archive").unwrap();
        fs::write(tmp_dir.join("mempool.json.migrated.bak"), b"prior pending archive").unwrap();
        let migrated = storage.load_chain().unwrap();
        assert_eq!(migrated.blocks, chain.blocks);
        assert!(storage.load_chain_verified_with_cache_status().unwrap().1);
        assert_eq!(fs::read(tmp_dir.join("chain.json")).unwrap(), legacy);
        assert_eq!(fs::read(tmp_dir.join("mempool.json")).unwrap(), original_pending);
        assert_eq!(fs::read(tmp_dir.join("chain.json.migrated.bak")).unwrap(), b"prior chain archive");
        assert_eq!(fs::read(tmp_dir.join("mempool.json.migrated.bak")).unwrap(), b"prior pending archive");
        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn verify_detects_cache_entry_mismatch_even_when_size_and_tip_match() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;
        let tmp_dir = std::env::temp_dir().join(format!("the-coin-verify-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);
        let network = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, network);
        let (chain, _) = Blockchain::init_genesis(&miner.address, network).unwrap();
        storage.save_chain(&chain).unwrap();
        assert!(storage.load_chain_verified_with_cache_status().unwrap().1);
        // Simulate ordinary on-disk cache inconsistency in this disposable local fixture.
        let (op, entry) = chain.utxo_set.utxos.iter().next().unwrap();
        let mut inconsistent = entry.clone();
        inconsistent.output.value += 1;
        {
            let db = storage.open_db().unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(UTXO_TABLE).unwrap();
                let key = encode_outpoint(op);
                let encoded = serde_json::to_vec(&inconsistent).unwrap();
                table.insert(key.as_slice(), encoded.as_slice()).unwrap();
            }
            write.commit().unwrap();
        }
        assert!(matches!(storage.load_chain_verified(), Err(StorageError::UtxoCacheMismatch(_))));
        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn legacy_db_without_utxo_table_or_mismatched_tip_falls_back_to_full_replay() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;

        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-storage-legacy-fb-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        let net = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&miner.address, net).unwrap();
        for _ in 0..3 {
            chain.mine_block(&miner.address).unwrap();
        }
        storage.save_chain(&chain).unwrap();

        // Case 1: Legacy DB without UTXO_TABLE, BLOCK_HASH_INDEX_TABLE, or utxo_tip_hash.
        {
            let db = storage.open_db().unwrap();
            let write_txn = db.begin_write().unwrap();
            {
                let mut meta = write_txn.open_table(META_TABLE).unwrap();
                meta.remove("utxo_tip_hash").unwrap();
            }
            let _ = write_txn.delete_table(UTXO_TABLE);
            let _ = write_txn.delete_table(BLOCK_HASH_INDEX_TABLE);
            write_txn.commit().unwrap();
        }

        let legacy_loaded = storage.load_chain().unwrap();
        let (verified, cache_verified) = storage.load_chain_verified_with_cache_status().unwrap();
        assert!(!cache_verified);
        assert_eq!(legacy_loaded.utxo_set, verified.utxo_set);
        assert_eq!(legacy_loaded.blocks.len(), verified.blocks.len());
        assert_eq!(
            legacy_loaded.height_by_hash(&verified.tip().unwrap().hash()),
            Some(verified.blocks.len() - 1)
        );

        // Case 2: Mismatched utxo_tip_hash with empty/stale UTXO_TABLE must fall back to full replay.
        storage.save_chain(&legacy_loaded).unwrap();
        {
            let db = storage.open_db().unwrap();
            let write_txn = db.begin_write().unwrap();
            {
                let mut meta = write_txn.open_table(META_TABLE).unwrap();
                meta.insert("utxo_tip_hash", [0xffu8; 32].as_slice()).unwrap();
            }
            let _ = write_txn.delete_table(UTXO_TABLE);
            {
                let _utxo_tbl = write_txn.open_table(UTXO_TABLE).unwrap();
            }
            write_txn.commit().unwrap();
        }

        assert!(matches!(storage.load_chain_verified(), Err(StorageError::UtxoCacheMismatch(_))));
        let fallback_loaded = storage.load_chain().unwrap();
        assert_eq!(fallback_loaded.utxo_set, verified.utxo_set);
        assert_eq!(fallback_loaded.utxo_set.len(), chain.utxo_set.len());

        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
