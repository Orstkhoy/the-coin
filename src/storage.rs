//! Local persistent storage for blocks, mempool, network config, and plaintext or ChaCha20-encrypted wallets.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::block::Block;
use crate::blockchain::{Blockchain, ChainError};
use crate::constants::Network;
use crate::hd_wallet::{decrypt_with_passphrase, encrypt_with_passphrase, EncryptedBlob, HdError};
use crate::transaction::Transaction;
use crate::wallet::WalletStore;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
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
struct StoredChain {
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

    fn chain_path(&self) -> PathBuf {
        self.data_dir.join("chain.json")
    }

    fn mempool_path(&self) -> PathBuf {
        self.data_dir.join("mempool.json")
    }

    fn wallets_path(&self) -> PathBuf {
        self.data_dir.join("wallets.json")
    }

    fn ensure_dir(&self) -> Result<(), StorageError> {
        fs::create_dir_all(&self.data_dir)?;
        Ok(())
    }

    fn write_atomic(&self, path: &Path, contents: &str) -> Result<(), StorageError> {
        self.ensure_dir()?;
        let tmp_path = path.with_extension("json.tmp");
        fs::write(&tmp_path, contents)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn chain_exists(&self) -> bool {
        self.chain_path().exists()
    }

    pub fn save_chain(&self, chain: &Blockchain) -> Result<(), StorageError> {
        let stored = StoredChain {
            network: chain.network,
            blocks: chain.blocks.clone(),
        };
        let chain_json = serde_json::to_string_pretty(&stored)?;
        self.write_atomic(&self.chain_path(), &chain_json)?;

        let mempool_json = serde_json::to_string_pretty(&chain.mempool.transactions())?;
        self.write_atomic(&self.mempool_path(), &mempool_json)?;
        Ok(())
    }

    pub fn load_chain(&self) -> Result<Blockchain, StorageError> {
        let path = self.chain_path();
        if !path.exists() {
            return Err(StorageError::NotInitialized(
                self.data_dir.display().to_string(),
            ));
        }
        let raw = fs::read_to_string(&path)?;
        let stored: StoredChain = serde_json::from_str(&raw)?;

        let mempool: Vec<Transaction> = if self.mempool_path().exists() {
            let mempool_raw = fs::read_to_string(self.mempool_path())?;
            serde_json::from_str(&mempool_raw)?
        } else {
            Vec::new()
        };

        Ok(Blockchain::from_parts(stored.network, stored.blocks, mempool)?)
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
