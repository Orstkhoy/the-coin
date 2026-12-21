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

use crate::block::Block;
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
        if let Some(existing) = pool.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        pool.retain(|_, weak| weak.strong_count() > 0);
        let db = Arc::new(
            Database::create(&path).map_err(|e| StorageError::Db(e.to_string()))?,
        );
        pool.insert(key, Arc::downgrade(&db));
        Ok(db)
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
            let stale_entries: Vec<(u64, Vec<u8>)> = blocks_tbl
                .range(new_len..)
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|res| {
                    res.map(|(k, v)| (k.value(), v.value().to_vec()))
                        .map_err(|e| StorageError::Db(e.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (h, raw_block) in stale_entries {
                blocks_tbl
                    .remove(h)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                if let Ok(old_block) = serde_json::from_slice::<Block>(&raw_block) {
                    let old_hash = old_block.hash();
                    hash_idx_tbl
                        .remove(old_hash.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }

            // Write blocks incrementally from tip downward, keeping BLOCK_HASH_INDEX_TABLE in sync.
            for block in chain.blocks.iter().rev() {
                let encoded = serde_json::to_vec(block)?;
                let existing_bytes = blocks_tbl
                    .get(block.height)
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .map(|existing| existing.value().to_vec());
                if existing_bytes.as_deref() == Some(encoded.as_slice()) {
                    // Since blocks are hash-linked, once an ancestor matches identically, all lower heights match too.
                    break;
                }
                if let Some(old_bytes) = existing_bytes {
                    if let Ok(old_block) = serde_json::from_slice::<Block>(&old_bytes) {
                        let old_hash = old_block.hash();
                        hash_idx_tbl
                            .remove(old_hash.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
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

            // Incrementally sync mempool table: remove evicted/confirmed txids and insert only new ones.
            let mut mp_tbl = write_txn
                .open_table(MEMPOOL_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let existing_keys: std::collections::HashSet<Vec<u8>> = mp_tbl
                .iter()
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|res| {
                    res.map(|(k, _)| k.value().to_vec())
                        .map_err(|e| StorageError::Db(e.to_string()))
                })
                .collect::<Result<std::collections::HashSet<_>, _>>()?;
            let current_txs = chain.mempool.transactions();
            let current_ids: std::collections::HashSet<Vec<u8>> =
                current_txs.iter().map(|tx| tx.txid().to_vec()).collect();
            for old_key in existing_keys.difference(&current_ids) {
                mp_tbl
                    .remove(old_key.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            for tx in &current_txs {
                let txid = tx.txid();
                if !existing_keys.contains(txid.as_slice()) {
                    let encoded = serde_json::to_vec(tx)?;
                    mp_tbl
                        .insert(txid.as_slice(), encoded.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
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

    /// Load the blockchain from `chain.redb` (automatically migrating legacy `chain.json` if present).
    /// Uses the persisted `UTXO_TABLE` fast path when `meta["utxo_tip_hash"]` matches the chain tip,
    /// falling back transparently to full cryptographic replay from Genesis on legacy DBs.
    pub fn load_chain(&self) -> Result<Blockchain, StorageError> {
        self.load_chain_inner(false)
    }

    /// Load the blockchain from `chain.redb` with full cryptographic replay and verification from Genesis.
    pub fn load_chain_verified(&self) -> Result<Blockchain, StorageError> {
        self.load_chain_inner(true)
    }

    fn load_chain_inner(&self, verify_full: bool) -> Result<Blockchain, StorageError> {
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
                            return Ok(chain);
                        }
                    }
                }
            }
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
        let verified = storage.load_chain_verified().unwrap();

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
        let verified = storage.load_chain_verified().unwrap();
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

        let fallback_loaded = storage.load_chain().unwrap();
        assert_eq!(fallback_loaded.utxo_set, verified.utxo_set);
        assert_eq!(fallback_loaded.utxo_set.len(), chain.utxo_set.len());

        storage.evict_db_from_pool().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
