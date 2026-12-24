//! Standalone Non-Custodial Crypto Wallet Engine for The Coin (COIN).
//!
//! Powered by LedgerHQ's BIP-388 `WalletPolicy` + `BitcoinClient` (`LedgerHQ/app-bitcoin`),
//! `PsbtV2` + `fastpsbt` (`LedgerHQ/vanadium`), and `CoinSelect` / `DeepFirst` / `Merge`
//! (`LedgerHQ/wallet-btc`), completely independent of running a local full node.
//!
//! Supports:
//! - BIP-39 12/24-word mnemonics + optional 25th-word passphrase
//! - BIP-32 `xpub`/`tpub` + master fingerprint derivation (`m/44'`, `m/49'`, `m/84'`, `m/86'`)
//! - BIP-380 Output Descriptors & BIP-388 Wallet Policies (including M-of-N `sortedmulti`)
//! - Receive (`.../0/i`) & Change (`.../1/i`) chains with BIP-44 gap-limit scanning (GAP = 20)
//! - Watch-only `xpub`/Descriptor/Policy accounts + WIF key import/export
//! - Physical Ledger Hardware Devices (Speculos TCP & USB HID) + Software Ledger APDU Signer
//! - Full BIP-174 (PSBTv0) & BIP-370 (PSBTv2) build / sign / combine / finalize / broadcast
//! - Standalone backends: Remote Explorer HTTPS, Bitcoin JSON-RPC, P2P Peer, Local `redb`, or Offline

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::bip32::{ChildNumber, DerivationPath, KeySource, Xpriv, Xpub};
use bitcoin::consensus::encode::deserialize as btc_deserialize;
use bitcoin::psbt::Psbt as BitcoinPsbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{ScriptBuf, Transaction as BtcTransaction};
use ledger_bitcoin_client::client::BitcoinClient;
use ledger_bitcoin_client::psbt::apply_partial_signature;
use ledger_bitcoin_client::wallet::{Version as PolicyVersion, WalletPolicy, WalletPubKey};
use ledger_bitcoin_client::SignPsbtYieldedObject;
use miniscript::{Descriptor, DescriptorPublicKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};
use serde_json::{json, Value};

use crate::blockchain::Blockchain;
use crate::constants::{format_coins, Network};
use crate::crypto::{sha256d, AddressType};
use crate::hd_wallet::{
    decrypt_with_passphrase, encrypt_with_passphrase, generate_mnemonic, mnemonic_to_seed_zeroizing,
    EncryptedBlob,
};
use crate::ledger::coin_select::{output_vbytes_for_script_len, PickingStrategy, ScriptFormat};
use crate::ledger::networks::{
    address_from_bitcoin_script, bip44_coin_type,
    convert_bitcoin_address_to_coin, derive_account_xpub, to_bitcoin_network,
};
use crate::ledger::psbt_signer::{
    build_unsigned_batch_psbt, combine_psbts, decode_psbt_json, finalize_psbt, parse_psbt_any,
    sign_psbt_with_raw_key, PsbtInputDescriptor,
};
use crate::ledger::psbt_v2::PsbtV2;
use crate::ledger::transport::{SoftwareLedgerDevice, SpeculosTransport};
use crate::network::{broadcast_tx, sync_from_peer};
use crate::storage::Storage;
use crate::transaction::Transaction;

pub const DEFAULT_GAP_LIMIT: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountScheme {
    LegacyBip44,
    NestedSegwitBip49,
    #[default]
    NativeSegwitBip84,
    TaprootBip86,
    MultisigBip388,
    CustomPolicy,
}

impl AccountScheme {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "legacy" | "bip44" | "pkh" => Ok(Self::LegacyBip44),
            "nested" | "nested-segwit" | "bip49" | "sh-wpkh" => Ok(Self::NestedSegwitBip49),
            "segwit" | "native" | "native-segwit" | "bip84" | "wpkh" => Ok(Self::NativeSegwitBip84),
            "taproot" | "bip86" | "tr" => Ok(Self::TaprootBip86),
            "multisig" | "bip388" | "wsh" => Ok(Self::MultisigBip388),
            "custom" | "policy" => Ok(Self::CustomPolicy),
            other => Err(format!(
                "unknown account scheme '{other}' (expected legacy, nested-segwit, segwit, taproot, multisig, or custom)"
            )),
        }
    }

    pub fn script_format(self) -> ScriptFormat {
        match self {
            Self::LegacyBip44 => ScriptFormat::Legacy,
            Self::NestedSegwitBip49 => ScriptFormat::NestedSegwit,
            Self::NativeSegwitBip84 | Self::CustomPolicy => ScriptFormat::NativeSegwit,
            Self::MultisigBip388 => ScriptFormat::P2wshMultisig,
            Self::TaprootBip86 => ScriptFormat::Taproot,
        }
    }

    pub fn default_purpose(self) -> u32 {
        match self {
            Self::LegacyBip44 => 44,
            Self::NestedSegwitBip49 => 49,
            Self::NativeSegwitBip84 => 84,
            Self::TaprootBip86 => 86,
            Self::MultisigBip388 => 48,
            Self::CustomPolicy => 84,
        }
    }

    pub fn default_account_path(self, network: Network, account_index: u32) -> String {
        let coin = bip44_coin_type(network);
        let purpose = self.default_purpose();
        if self == Self::MultisigBip388 {
            format!("m/48'/{coin}'/{account_index}'/2'")
        } else {
            format!("m/{purpose}'/{coin}'/{account_index}'")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeystoreKind {
    #[default]
    SoftwareHd,
    WatchOnly,
    LedgerHardware,
    ImportedWif,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredUtxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub height: u64,
    #[serde(default)]
    pub confirmations: u64,
    pub is_coinbase: bool,
    pub spendable: bool,
    /// False for older cache entries and legacy explorers whose pending reservations cannot be identified.
    #[serde(default)]
    pub availability_known: bool,
    pub address: String,
    pub is_change: bool,
    pub index: u32,
    #[serde(default)]
    pub raw_tx_hex: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WalletAccount {
    pub name: String,
    pub scheme: AccountScheme,
    pub keystore: KeystoreKind,
    pub network: Network,
    pub fingerprint: Option<String>,
    pub derivation_path: Option<String>,
    pub xpub: Option<String>,
    /// Canonical BIP-388 descriptor template (e.g. `wpkh(@0/**)`, `tr(@0/**)`).
    pub policy_template: String,
    /// Canonical BIP-388 key information strings (`[fpr/path]xpub`).
    pub policy_keys: Vec<String>,
    /// Optional 32-byte HMAC returned by a Ledger hardware device on `register_wallet`.
    pub ledger_hmac_hex: Option<String>,
    /// Next unused external (receive) address index (`.../0/i`).
    pub next_receive_index: u32,
    /// Next unused internal (change) address index (`.../1/i`).
    pub next_change_index: u32,
    /// Single private key hex (only for `ImportedWif`).
    pub imported_privkey_hex: Option<String>,
    /// Cached UTXOs from last sync (allows offline PSBT creation).
    #[serde(default)]
    pub utxo_cache: Vec<DiscoveredUtxo>,
    #[serde(default)]
    pub last_synced_height: u64,
    /// Frozen outpoints (`"txid:vout"`) excluded from automatic coin selection.
    #[serde(default)]
    pub frozen_outpoints: BTreeSet<String>,
}

impl Drop for WalletAccount {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.imported_privkey_hex {
            s.zeroize();
        }
        if let Some(ref mut s) = self.ledger_hmac_hex {
            s.zeroize();
        }
    }
}

impl fmt::Debug for WalletAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletAccount")
            .field("name", &self.name)
            .field("scheme", &self.scheme)
            .field("keystore", &self.keystore)
            .field("network", &self.network)
            .field("fingerprint", &self.fingerprint)
            .field("derivation_path", &self.derivation_path)
            .field("xpub", &self.xpub)
            .field("policy_template", &self.policy_template)
            .field("policy_keys", &self.policy_keys)
            .field(
                "ledger_hmac_hex",
                &self.ledger_hmac_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("next_receive_index", &self.next_receive_index)
            .field("next_change_index", &self.next_change_index)
            .field(
                "imported_privkey_hex",
                &self.imported_privkey_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("utxo_cache_len", &self.utxo_cache.len())
            .field("last_synced_height", &self.last_synced_height)
            .field("frozen_outpoints", &self.frozen_outpoints)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct DerivedAccountAddress {
    pub address: String,
    pub script_pubkey: ScriptBuf,
    pub is_change: bool,
    pub index: u32,
    pub full_path: Option<String>,
    pub pubkey_hex: Option<String>,
    pub tap_internal_key_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountBalance {
    pub account: String,
    pub confirmed_units: u64,
    pub spendable_units: u64,
    pub immature_units: u64,
    pub confirmed_formatted: String,
    pub spendable_formatted: String,
    pub immature_formatted: String,
    pub utxo_count: usize,
    pub next_receive_index: u32,
    pub next_change_index: u32,
    pub synced_height: u64,
    /// False if at least one cached output has unverified availability and was excluded from selection.
    #[serde(default)]
    pub availability_complete: bool,
}

impl WalletAccount {
    /// Convert this account into Ledger's official `ledger_bitcoin_client::wallet::WalletPolicy`.
    pub fn to_ledger_policy(&self) -> Result<WalletPolicy, String> {
        let keys: Vec<WalletPubKey> = self
            .policy_keys
            .iter()
            .map(|k| WalletPubKey::from_str(k).map_err(|e| format!("invalid policy key '{k}': {e}")))
            .collect::<Result<_, _>>()?;
        Ok(WalletPolicy::new(
            self.name.clone(),
            PolicyVersion::V2,
            self.policy_template.clone(),
            keys,
        ))
    }

    pub fn ledger_hmac_bytes(&self) -> Result<Option<[u8; 32]>, String> {
        let Some(ref h) = self.ledger_hmac_hex else {
            return Ok(None);
        };
        let raw = hex::decode(h).map_err(|e| format!("invalid ledger hmac hex: {e}"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| "ledger hmac must be 32 bytes".to_string())?;
        Ok(Some(arr))
    }

    /// Export full BIP-380 multipath output descriptor string (`wpkh([fpr/path]xpub/<0;1>/*)`).
    pub fn multipath_descriptor(&self) -> String {
        let mut desc = self.policy_template.clone();
        for (i, k) in self.policy_keys.iter().enumerate().rev() {
            desc = desc.replace(&format!("@{i}"), k);
        }
        desc.replace("/**", "/<0;1>/*")
    }

    /// Derive a receive (`is_change = false`) or change (`is_change = true`) address at `index`.
    pub fn derive_address(
        &self,
        is_change: bool,
        index: u32,
    ) -> Result<DerivedAccountAddress, String> {
        if self.keystore == KeystoreKind::ImportedWif {
            let pk_hex = self
                .imported_privkey_hex
                .as_deref()
                .ok_or("imported WIF account missing private key")?;
            let pk_raw = Zeroizing::new(hex::decode(pk_hex).map_err(|e| e.to_string())?);
            let pk_bytes = Zeroizing::new(
                <[u8; 32]>::try_from(pk_raw.as_slice())
                    .map_err(|_| "private key must be 32 bytes".to_string())?,
            );
            let secp = Secp256k1::new();
            let mut sk = bitcoin::secp256k1::SecretKey::from_slice(&pk_bytes[..])
                .map_err(|e| e.to_string())?;
            let pk = bitcoin::PublicKey::new(sk.public_key(&secp));
            let spk = match self.scheme {
                AccountScheme::LegacyBip44 => ScriptBuf::new_p2pkh(&pk.pubkey_hash()),
                AccountScheme::NestedSegwitBip49 => {
                    let inner = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().map_err(|e| e.to_string())?);
                    ScriptBuf::new_p2sh(&inner.script_hash())
                }
                AccountScheme::NativeSegwitBip84 => {
                    ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().map_err(|e| e.to_string())?)
                }
                AccountScheme::TaprootBip86 => {
                    let kp = bitcoin::key::Keypair::from_secret_key(&secp, &sk);
                    let tweaked = bitcoin::key::TapTweak::tap_tweak(kp, &secp, None);
                    let xonly = tweaked.to_keypair().x_only_public_key().0;
                    ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly))
                }
                _ => ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().map_err(|e| e.to_string())?),
            };
            let tap_internal_key_hex = if self.scheme == AccountScheme::TaprootBip86 {
                Some(hex::encode(
                    bitcoin::key::Keypair::from_secret_key(&secp, &sk)
                        .x_only_public_key()
                        .0
                        .serialize(),
                ))
            } else {
                None
            };
            sk.non_secure_erase();
            let address = address_from_bitcoin_script(&spk, self.network)?;
            return Ok(DerivedAccountAddress {
                address,
                script_pubkey: spk,
                is_change: false,
                index: 0,
                full_path: None,
                pubkey_hex: Some(hex::encode(pk.to_bytes())),
                tap_internal_key_hex,
            });
        }

        let policy = self.to_ledger_policy()?;
        let desc_str = policy
            .get_descriptor(is_change)
            .map_err(|e| format!("policy descriptor error: {e:?}"))?;
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&desc_str)
            .map_err(|e| format!("invalid descriptor '{desc_str}': {e}"))?;
        let derived = desc
            .at_derivation_index(index)
            .map_err(|e| format!("descriptor derivation error: {e}"))?;
        let spk = derived.script_pubkey();
        let btc_addr = derived
            .address(to_bitcoin_network(self.network))
            .map_err(|e| e.to_string())?;
        // Verify with Ledger's paranoid_client independent check!
        policy
            .check_address(is_change, index, btc_addr.as_unchecked())
            .map_err(|e| format!("paranoid address check failed: {e}"))?;
        let address = address_from_bitcoin_script(&spk, self.network)?;

        let change_step = if is_change { 1 } else { 0 };
        let full_path = self
            .derivation_path
            .as_ref()
            .map(|p| format!("{p}/{change_step}/{index}"));

        let (pubkey_hex, tap_internal_key_hex) = if let Some(ref xpub_str) = self.xpub {
            let xpub = Xpub::from_str(xpub_str).map_err(|e| e.to_string())?;
            let secp = Secp256k1::verification_only();
            let change_cn = ChildNumber::from_normal_idx(change_step)
                .map_err(|e| format!("invalid change index {change_step}: {e}"))?;
            let idx_cn = ChildNumber::from_normal_idx(index)
                .map_err(|e| format!("invalid address index {index}: {e}"))?;
            let child = xpub
                .derive_pub(&secp, &[change_cn, idx_cn])
                .map_err(|e| e.to_string())?;
            (
                Some(hex::encode(child.public_key.serialize())),
                Some(hex::encode(child.to_x_only_pub().serialize())),
            )
        } else {
            (None, None)
        };

        Ok(DerivedAccountAddress {
            address,
            script_pubkey: spk,
            is_change,
            index,
            full_path,
            pubkey_hex,
            tap_internal_key_hex,
        })
    }

    pub fn outpoint_key(txid: &str, vout: u32) -> String {
        format!("{}:{}", txid.trim().to_ascii_lowercase(), vout)
    }

    pub fn is_outpoint_frozen(&self, txid: &str, vout: u32) -> bool {
        self.frozen_outpoints.contains(&Self::outpoint_key(txid, vout))
    }

    pub fn freeze_outpoint(&mut self, outpoint: &str) -> Result<bool, String> {
        let normalized = normalize_outpoint_key(outpoint)?;
        Ok(self.frozen_outpoints.insert(normalized))
    }

    pub fn unfreeze_outpoint(&mut self, outpoint: &str) -> Result<bool, String> {
        let normalized = normalize_outpoint_key(outpoint)?;
        Ok(self.frozen_outpoints.remove(&normalized))
    }

    pub fn cached_balance(&self) -> AccountBalance {
        // Confirmed chain state includes confirmed outputs reserved by pending spends,
        // but does not include any unconfirmed incoming or change outputs.
        let confirmed: u64 = self.utxo_cache.iter()
            .filter(|u| u.confirmations > 0)
            .map(|u| u.value)
            .sum();
        let spendable: u64 = self
            .utxo_cache
            .iter()
            .filter(|u| u.availability_known && u.spendable && !self.is_outpoint_frozen(&u.txid, u.vout))
            .map(|u| u.value)
            .sum();
        let immature: u64 = self
            .utxo_cache
            .iter()
            .filter(|u| u.is_coinbase && u.confirmations < self.network.params().coinbase_maturity)
            .map(|u| u.value)
            .sum();
        AccountBalance {
            account: self.name.clone(),
            confirmed_units: confirmed,
            spendable_units: spendable,
            immature_units: immature,
            confirmed_formatted: format_coins(confirmed),
            spendable_formatted: format_coins(spendable),
            immature_formatted: format_coins(immature),
            utxo_count: self.utxo_cache.len(),
            next_receive_index: self.next_receive_index,
            next_change_index: self.next_change_index,
            synced_height: self.last_synced_height,
            availability_complete: self.utxo_cache.iter().all(|u| u.availability_known),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct StandaloneVault {
    pub master_mnemonic: Option<String>,
    pub master_fingerprint: Option<String>,
    pub accounts: BTreeMap<String, WalletAccount>,
    /// BIP-329 labels keyed by `"type:ref"` (e.g. `"addr:coin1..."`, `"tx:<txid>"`, `"output:<txid>:<vout>"`).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Drop for StandaloneVault {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.master_mnemonic {
            s.zeroize();
        }
    }
}

impl fmt::Debug for StandaloneVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StandaloneVault")
            .field(
                "master_mnemonic",
                &self.master_mnemonic.as_ref().map(|_| "<redacted>"),
            )
            .field("master_fingerprint", &self.master_fingerprint)
            .field("accounts", &self.accounts)
            .field("labels_len", &self.labels.len())
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "lowercase")]
enum StoredVaultFile {
    Plain { vault: StandaloneVault },
    Encrypted { blob: EncryptedBlob },
}

impl StandaloneVault {
    pub fn vault_path(dir: &Path) -> PathBuf {
        dir.join("wallet_vault.json")
    }

    pub fn is_encrypted(dir: &Path) -> bool {
        let path = Self::vault_path(dir);
        let Ok(raw) = fs::read_to_string(path) else {
            return false;
        };
        matches!(
            serde_json::from_str::<StoredVaultFile>(&raw),
            Ok(StoredVaultFile::Encrypted { .. })
        )
    }

    pub fn load(dir: &Path, passphrase: Option<&str>) -> Result<Self, String> {
        let path = Self::vault_path(dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path).map_err(|e| format!("failed to read vault: {e}"))?;
        let file: StoredVaultFile =
            serde_json::from_str(&raw).map_err(|e| format!("invalid vault JSON: {e}"))?;
        match file {
            StoredVaultFile::Plain { vault } => Ok(vault),
            StoredVaultFile::Encrypted { blob } => {
                let pass = passphrase.ok_or_else(|| {
                    "wallet vault is encrypted — provide passphrase to unlock".to_string()
                })?;
                let bytes = Zeroizing::new(
                    decrypt_with_passphrase(&blob, pass).map_err(|e| e.to_string())?,
                );
                serde_json::from_slice(&bytes).map_err(|e| format!("corrupt decrypted vault: {e}"))
            }
        }
    }

    pub fn save(&self, dir: &Path, passphrase: Option<&str>) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
        }
        let path = Self::vault_path(dir);
        let stored = match passphrase {
            Some(pass) => {
                let plaintext =
                    Zeroizing::new(serde_json::to_vec(self).map_err(|e| e.to_string())?);
                let blob = encrypt_with_passphrase(&plaintext, pass).map_err(|e| e.to_string())?;
                StoredVaultFile::Encrypted { blob }
            }
            None => StoredVaultFile::Plain {
                vault: self.clone(),
            },
        };
        let json_str = Zeroizing::new(
            serde_json::to_string_pretty(&stored).map_err(|e| e.to_string())?,
        );
        let mut suffix = [0u8; 8];
        OsRng.fill_bytes(&mut suffix);
        let tmp = dir.join(format!("wallet_vault.json.tmp.{}", hex::encode(suffix)));

        let write_res: Result<(), String> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp)
                .map_err(|e| format!("create temp vault {}: {e}", tmp.display()))?;
            file.write_all(json_str.as_bytes())
                .map_err(|e| format!("write temp vault: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("sync temp vault: {e}"))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        if let Err(_err) = fs::rename(&tmp, &path) {
            #[cfg(windows)]
            {
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                if let Err(e) = fs::rename(&tmp, &path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.to_string());
                }
            }
            #[cfg(not(windows))]
            {
                let _ = fs::remove_file(&tmp);
                return Err(_err.to_string());
            }
        }
        Ok(())
    }

    /// Initialize a fresh BIP-39 12/24-word mnemonic (or restore an existing phrase).
    pub fn init_mnemonic(
        &mut self,
        mnemonic: Option<String>,
        word_count: usize,
        bip39_passphrase: &str,
        network: Network,
    ) -> Result<String, String> {
        if self.master_mnemonic.is_some() {
            return Err("vault already contains an HD root; restore into a fresh wallet directory".into());
        }
        let phrase = match mnemonic {
            Some(p) => {
                let _ = mnemonic_to_seed_zeroizing(&p, bip39_passphrase).map_err(|e| e.to_string())?;
                p.trim().to_string()
            }
            None => generate_mnemonic(word_count).map_err(|e| e.to_string())?,
        };
        let seed = mnemonic_to_seed_zeroizing(&phrase, bip39_passphrase).map_err(|e| e.to_string())?;
        let secp = Secp256k1::new();
        let mut master = Xpriv::new_master(to_bitcoin_network(network), &seed[..]).map_err(|e| e.to_string())?;
        let fpr_str = master.fingerprint(&secp).to_string();
        master.private_key.non_secure_erase();
        std::hint::black_box(std::mem::replace(&mut master.chain_code, bitcoin::bip32::ChainCode::from([0u8; 32])));
        self.master_fingerprint = Some(fpr_str);
        self.master_mnemonic = Some(phrase.clone());
        Ok(phrase)
    }

    pub fn master_xpriv(
        &self,
        bip39_passphrase: &str,
        network: Network,
    ) -> Result<Xpriv, String> {
        let phrase = self
            .master_mnemonic
            .as_deref()
            .ok_or("no BIP39 mnemonic initialized in vault — run `init` or `restore` first")?;
        let seed = mnemonic_to_seed_zeroizing(phrase, bip39_passphrase).map_err(|e| e.to_string())?;
        let master = Xpriv::new_master(to_bitcoin_network(network), &seed[..]).map_err(|e| e.to_string())?;
        if self.master_fingerprint.as_deref().is_some_and(|expected| {
            master.fingerprint(&Secp256k1::new()).to_string() != expected
        }) {
            return Err("BIP39 passphrase does not match the stored master fingerprint".into());
        }
        Ok(master)
    }

    /// Create a new standard BIP-44/49/84/86 software HD account using Ledger's `WalletPolicy` format.
    pub fn create_hd_account(
        &mut self,
        name: &str,
        scheme: AccountScheme,
        account_index: u32,
        bip39_passphrase: &str,
        network: Network,
    ) -> Result<WalletAccount, String> {
        if self.accounts.contains_key(name) {
            return Err(format!("account '{name}' already exists"));
        }
        let phrase = self
            .master_mnemonic
            .as_deref()
            .ok_or("no BIP39 mnemonic initialized in vault — run `init` first")?;
        let seed = mnemonic_to_seed_zeroizing(phrase, bip39_passphrase).map_err(|e| e.to_string())?;
        let path_str = scheme.default_account_path(network, account_index);
        let path = DerivationPath::from_str(&path_str).map_err(|e| e.to_string())?;
        let (fpr, xpub) = derive_account_xpub(&seed[..], &path, network)?;
        if self.master_fingerprint.as_deref().is_some_and(|expected| fpr.to_string() != expected) {
            return Err("BIP39 passphrase does not match the stored master fingerprint".into());
        }
        let path_no_m = path_str.strip_prefix("m/").unwrap_or(&path_str);
        let key_expr = format!("[{fpr}/{path_no_m}]{xpub}");

        let template = match scheme {
            AccountScheme::LegacyBip44 => "pkh(@0/**)".to_string(),
            AccountScheme::NestedSegwitBip49 => "sh(wpkh(@0/**))".to_string(),
            AccountScheme::NativeSegwitBip84 => "wpkh(@0/**)".to_string(),
            AccountScheme::TaprootBip86 => "tr(@0/**)".to_string(),
            AccountScheme::MultisigBip388 | AccountScheme::CustomPolicy => {
                return Err("use `import-policy` for multisig or custom BIP-388 policies".into())
            }
        };

        let account = WalletAccount {
            name: name.to_string(),
            scheme,
            keystore: KeystoreKind::SoftwareHd,
            network,
            fingerprint: Some(fpr.to_string()),
            derivation_path: Some(path_str),
            xpub: Some(xpub.to_string()),
            policy_template: template,
            policy_keys: vec![key_expr],
            ledger_hmac_hex: None,
            next_receive_index: 0,
            next_change_index: 0,
            imported_privkey_hex: None,
            utxo_cache: Vec::new(),
            last_synced_height: 0,
            frozen_outpoints: BTreeSet::new(),
        };
        // Sanity verify address 0 with Ledger's paranoid_client check
        let _ = account.derive_address(false, 0)?;
        self.accounts.insert(name.to_string(), account.clone());
        Ok(account)
    }

    /// Import a watch-only `xpub`/`tpub` (or `[fpr/path]xpub`) from Ledger Live, Sparrow, or Electrum.
    pub fn import_watch_only_xpub(
        &mut self,
        name: &str,
        key_expr: &str,
        scheme: AccountScheme,
        network: Network,
    ) -> Result<WalletAccount, String> {
        if self.accounts.contains_key(name) {
            return Err(format!("account '{name}' already exists"));
        }
        let wpk = WalletPubKey::from_str(key_expr.trim())
            .map_err(|e| format!("invalid xpub or [fpr/path]xpub expression: {e}"))?;
        let template = match scheme {
            AccountScheme::LegacyBip44 => "pkh(@0/**)".to_string(),
            AccountScheme::NestedSegwitBip49 => "sh(wpkh(@0/**))".to_string(),
            AccountScheme::NativeSegwitBip84 => "wpkh(@0/**)".to_string(),
            AccountScheme::TaprootBip86 => "tr(@0/**)".to_string(),
            _ => return Err("specify legacy, nested-segwit, segwit, or taproot for single-xpub import".into()),
        };

        let (fpr, path, xpub_str) = match &wpk.source {
            None => (None, None, wpk.inner.to_string()),
            Some((fpr, p)) => (
                Some(fpr.to_string()),
                Some(format!("m/{p}")),
                wpk.inner.to_string(),
            ),
        };

        let account = WalletAccount {
            name: name.to_string(),
            scheme,
            keystore: KeystoreKind::WatchOnly,
            network,
            fingerprint: fpr,
            derivation_path: path,
            xpub: Some(xpub_str),
            policy_template: template,
            policy_keys: vec![wpk.to_string()],
            ledger_hmac_hex: None,
            next_receive_index: 0,
            next_change_index: 0,
            imported_privkey_hex: None,
            utxo_cache: Vec::new(),
            last_synced_height: 0,
            frozen_outpoints: BTreeSet::new(),
        };
        let _ = account.derive_address(false, 0)?;
        self.accounts.insert(name.to_string(), account.clone());
        Ok(account)
    }

    /// Import a full BIP-388 WalletPolicy (`template` + `keys`, or full descriptor string with `/<0;1>/*`).
    pub fn import_policy_account(
        &mut self,
        name: &str,
        template: &str,
        keys: Vec<String>,
        keystore: KeystoreKind,
        ledger_hmac_hex: Option<String>,
        network: Network,
    ) -> Result<WalletAccount, String> {
        if self.accounts.contains_key(name) {
            return Err(format!("account '{name}' already exists"));
        }
        let scheme = if template.contains("sortedmulti") || template.contains("multi(") {
            AccountScheme::MultisigBip388
        } else if template.starts_with("tr(") {
            AccountScheme::TaprootBip86
        } else if template.starts_with("wpkh(") {
            AccountScheme::NativeSegwitBip84
        } else if template.starts_with("sh(wpkh(") {
            AccountScheme::NestedSegwitBip49
        } else if template.starts_with("pkh(") {
            AccountScheme::LegacyBip44
        } else {
            AccountScheme::CustomPolicy
        };

        let (fpr, path, xpub_str) = if keys.len() == 1 {
            let wpk = WalletPubKey::from_str(&keys[0]).map_err(|e| format!("{e}"))?;
            match &wpk.source {
                None => (None, None, Some(wpk.inner.to_string())),
                Some((f, p)) => (
                    Some(f.to_string()),
                    Some(format!("m/{p}")),
                    Some(wpk.inner.to_string()),
                ),
            }
        } else {
            (None, None, None)
        };

        let account = WalletAccount {
            name: name.to_string(),
            scheme,
            keystore,
            network,
            fingerprint: fpr,
            derivation_path: path,
            xpub: xpub_str,
            policy_template: template.to_string(),
            policy_keys: keys,
            ledger_hmac_hex,
            next_receive_index: 0,
            next_change_index: 0,
            imported_privkey_hex: None,
            utxo_cache: Vec::new(),
            last_synced_height: 0,
            frozen_outpoints: BTreeSet::new(),
        };
        let _ = account.derive_address(false, 0)?;
        self.accounts.insert(name.to_string(), account.clone());
        Ok(account)
    }

    /// Import a standard WIF or 64-hex private key as a standalone account.
    pub fn import_wif_or_hex(
        &mut self,
        name: &str,
        secret: &str,
        scheme: AccountScheme,
        network: Network,
    ) -> Result<WalletAccount, String> {
        if self.accounts.contains_key(name) {
            return Err(format!("account '{name}' already exists"));
        }
        let priv_bytes = Zeroizing::new(
            if secret.trim().len() == 64 && hex::decode(secret.trim()).is_ok() {
                let raw = Zeroizing::new(hex::decode(secret.trim()).unwrap());
                let arr: [u8; 32] = raw.as_slice().try_into().unwrap();
                arr
            } else {
                decode_wif(secret.trim())?.0
            },
        );
        let account = WalletAccount {
            name: name.to_string(),
            scheme,
            keystore: KeystoreKind::ImportedWif,
            network,
            fingerprint: None,
            derivation_path: None,
            xpub: None,
            policy_template: String::new(),
            policy_keys: Vec::new(),
            ledger_hmac_hex: None,
            next_receive_index: 0,
            next_change_index: 0,
            imported_privkey_hex: Some(hex::encode(priv_bytes)),
            utxo_cache: Vec::new(),
            last_synced_height: 0,
            frozen_outpoints: BTreeSet::new(),
        };
        let _ = account.derive_address(false, 0)?;
        self.accounts.insert(name.to_string(), account.clone());
        Ok(account)
    }

    pub fn resolve_account(&self, name: &str) -> Result<&WalletAccount, String> {
        self.accounts
            .get(name)
            .ok_or_else(|| format!("account '{name}' not found in standalone vault"))
    }

    pub fn resolve_account_mut(&mut self, name: &str) -> Result<&mut WalletAccount, String> {
        self.accounts
            .get_mut(name)
            .ok_or_else(|| format!("account '{name}' not found in standalone vault"))
    }

    /// Rename an existing account inside the vault.
    pub fn rename_account(&mut self, old_name: &str, new_name: &str) -> Result<(), String> {
        let new_trimmed = new_name.trim();
        if new_trimmed.is_empty() {
            return Err("new account name cannot be empty".into());
        }
        if old_name == new_trimmed {
            return Err(format!("account is already named '{old_name}'"));
        }
        if self.accounts.contains_key(new_trimmed) {
            return Err(format!("account '{new_trimmed}' already exists"));
        }
        let mut acct = self
            .accounts
            .remove(old_name)
            .ok_or_else(|| format!("account '{old_name}' not found in standalone vault"))?;
        acct.name = new_trimmed.to_string();
        // BIP-388 registration HMACs commit to the wallet policy name; clear any stale HMAC on rename.
        acct.ledger_hmac_hex = None;
        self.accounts.insert(new_trimmed.to_string(), acct);
        Ok(())
    }

    /// Permanently remove an account from the vault.
    pub fn delete_account(&mut self, name: &str) -> Result<WalletAccount, String> {
        self.accounts
            .remove(name)
            .ok_or_else(|| format!("account '{name}' not found in standalone vault"))
    }

    /// Set (or clear if `label` is empty) a BIP-329 label keyed by `"type:ref"`.
    pub fn set_label(&mut self, kind: &str, reference: &str, label: &str) -> Result<(), String> {
        let k = kind.trim().to_ascii_lowercase();
        let r = reference.trim();
        if !matches!(k.as_str(), "tx" | "addr" | "pubkey" | "input" | "output" | "xpub") {
            return Err(format!(
                "invalid BIP-329 label type '{kind}' (expected tx, addr, pubkey, input, output, or xpub)"
            ));
        }
        if r.is_empty() {
            return Err("BIP-329 label reference cannot be empty".into());
        }
        let key = format!("{k}:{r}");
        let trimmed_label = label.trim();
        if trimmed_label.is_empty() {
            self.labels.remove(&key);
        } else {
            self.labels.insert(key, trimmed_label.to_string());
        }
        Ok(())
    }

    /// Export all labels in standard BIP-329 JSON Lines (`.jsonl`) format.
    pub fn export_bip329_jsonl(&self) -> String {
        let mut lines = Vec::with_capacity(self.labels.len());
        for (key, label) in &self.labels {
            if let Some((kind, reference)) = key.split_once(':') {
                let rec = json!({
                    "type": kind,
                    "ref": reference,
                    "label": label,
                });
                if let Ok(line) = serde_json::to_string(&rec) {
                    lines.push(line);
                }
            }
        }
        lines.join("\n")
    }

    /// Import BIP-329 JSON Lines (`.jsonl`) into `self.labels`, returning the number of records imported.
    pub fn import_bip329_jsonl(&mut self, jsonl: &str) -> Result<usize, String> {
        #[derive(Deserialize)]
        struct Bip329Record {
            #[serde(rename = "type")]
            kind: String,
            #[serde(rename = "ref")]
            reference: String,
            #[serde(default)]
            label: Option<String>,
        }
        let mut count = 0usize;
        for (idx, raw_line) in jsonl.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let rec: Bip329Record = serde_json::from_str(line)
                .map_err(|e| format!("invalid BIP-329 JSONL on line {}: {e}", idx + 1))?;
            if let Some(label) = rec.label {
                self.set_label(&rec.kind, &rec.reference, &label)?;
                count += 1;
            }
        }
        Ok(count)
    }
}

fn normalize_outpoint_key(outpoint: &str) -> Result<String, String> {
    let trimmed = outpoint.trim();
    let (txid, vout_str) = trimmed
        .split_once(':')
        .ok_or_else(|| format!("invalid outpoint '{outpoint}' (expected 'txid:vout')"))?;
    let txid_lower = txid.trim().to_ascii_lowercase();
    let raw = hex::decode(&txid_lower)
        .map_err(|_| format!("invalid outpoint txid hex in '{outpoint}'"))?;
    if raw.len() != 32 {
        return Err(format!("outpoint txid must be 32 bytes (64 hex chars) in '{outpoint}'"));
    }
    let vout: u32 = vout_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid outpoint vout in '{outpoint}'"))?;
    Ok(format!("{txid_lower}:{vout}"))
}

/// Encode a 32-byte secp256k1 private key in standard compressed Base58Check WIF.
pub fn encode_wif(privkey: &[u8; 32], network: Network) -> String {
    let version = match network {
        Network::Mainnet => 0x80u8,
        Network::Testnet | Network::Regtest => 0xefu8,
    };
    let mut payload = Zeroizing::new(Vec::with_capacity(38));
    payload.push(version);
    payload.extend_from_slice(privkey);
    payload.push(0x01); // compressed pubkey flag
    let chk = sha256d(&payload);
    payload.extend_from_slice(&chk[..4]);
    bs58::encode(&*payload).into_string()
}

/// Decode a compressed or uncompressed Base58Check WIF private key.
pub fn decode_wif(wif: &str) -> Result<([u8; 32], bool, Network), String> {
    let bytes = Zeroizing::new(
        bs58::decode(wif.trim())
            .into_vec()
            .map_err(|e| format!("invalid WIF base58: {e}"))?,
    );
    if bytes.len() != 37 && bytes.len() != 38 {
        return Err("invalid WIF decoded length".into());
    }
    let body_len = bytes.len() - 4;
    let chk = sha256d(&bytes[..body_len]);
    if bytes[body_len..] != chk[..4] {
        return Err("WIF checksum mismatch".into());
    }
    let net = match bytes[0] {
        0x80 => Network::Mainnet,
        0xef => Network::Testnet,
        other => return Err(format!("unknown WIF version byte 0x{other:02x}")),
    };
    let compressed = bytes.len() == 38;
    if compressed && bytes[33] != 0x01 {
        return Err("invalid WIF compression flag".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[1..33]);
    Ok((key, compressed, net))
}

/// Chain data backend allowing `the-coin-wallet` to operate completely standalone
/// (against public HTTPS Explorer, JSON-RPC, P2P seed, local `redb`, or air-gapped Offline).
#[derive(Clone)]
pub enum ChainBackend {
    Offline,
    LocalStorage(Storage),
    ExplorerHttp(String),
    JsonRpc(String),
    P2pPeer {
        storage: Storage,
        peer: String,
    },
}

#[derive(Debug, Clone)]
pub struct BackendUtxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub height: u64,
    pub confirmations: u64,
    pub is_coinbase: bool,
    pub spendable: bool,
    pub availability_known: bool,
}

impl ChainBackend {
    pub fn current_height(&self, network: Network) -> Result<u64, String> {
        match self {
            Self::Offline => Ok(0),
            Self::LocalStorage(s) => Ok(s.load_chain().map_err(|e| e.to_string())?.height()),
            Self::P2pPeer { storage, peer } => {
                let mut chain = if storage.chain_exists() {
                    storage.load_chain().map_err(|e| e.to_string())?
                } else {
                    Blockchain::init_canonical_genesis(network)
                };
                if sync_from_peer(peer, &mut chain)
                    .map_err(|e| format!("P2P peer sync from {peer} failed: {e}"))?
                {
                    storage
                        .save_chain(&chain)
                        .map_err(|e| format!("failed to persist synced chain: {e}"))?;
                }
                Ok(chain.height())
            }
            Self::ExplorerHttp(base) => {
                let url = format!("{}/api/status", base.trim_end_matches('/'));
                let v: Value = http_agent()
                    .get(&url)
                    .call()
                    .map_err(|e| format!("GET {url}: {e}"))?
                    .into_json()
                    .map_err(|e| format!("parse {url}: {e}"))?;
                v.get("height").and_then(Value::as_u64).ok_or_else(|| "invalid explorer chain height".into())
            }
            Self::JsonRpc(url) => {
                let res = rpc_call(url, "getblockchaininfo", json!([]))?;
                if !res.get("chain").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case(&format!("{network:?}"))) {
                    return Err("RPC backend is not reporting the selected COIN network".into());
                }
                res.get("blocks").and_then(Value::as_u64).ok_or_else(|| "invalid RPC chain height".into())
            }
        }
    }

    pub fn address_utxos(
        &self,
        addr: &str,
        network: Network,
    ) -> Result<(Vec<BackendUtxo>, bool), String> {
        match self {
            Self::Offline => Err("cannot query UTXOs while in --offline mode".into()),
            Self::LocalStorage(s) | Self::P2pPeer { storage: s, .. } => {
                let chain = s.load_chain().map_err(|e| e.to_string())?;
                utxos_from_chain(&chain, addr)
            }
            Self::ExplorerHttp(base) => {
                let url = format!(
                    "{}/api/address/{}/utxo",
                    base.trim_end_matches('/'),
                    addr
                );
                let arr: Value = http_agent()
                    .get(&url)
                    .call()
                    .map_err(|e| format!("GET {url}: {e}"))?
                    .into_json()
                    .map_err(|e| format!("parse {url}: {e}"))?;
                let out = if legacy_confirmation_shape(&arr) {
                    // Older explorers expose maturity-only spendable flags. Cross-check
                    // the full matching address balance and stable tip before trusting them.
                    let status_url = format!("{}/api/status", base.trim_end_matches('/'));
                    let balance_url = format!("{}/api/balance/{}", base.trim_end_matches('/'), addr);
                    let get = |url: &str| -> Result<Value, String> {
                        http_agent().get(url).call()
                            .map_err(|e| format!("GET {url}: {e}"))?
                            .into_json().map_err(|e| format!("parse {url}: {e}"))
                    };
                    let before = legacy_explorer_tip(&get(&status_url)?, network)?;
                    let balance = get(&balance_url)?;
                    let after = legacy_explorer_tip(&get(&status_url)?, network)?;
                    if before != after {
                        return Err("legacy explorer tip changed during balance verification; retry sync".into());
                    }
                    parse_legacy_explorer_utxos(arr, &balance, addr, network, before.0)?
                } else {
                    parse_explorer_utxos(&arr, network)?
                };
                let had_history = if !out.is_empty() {
                    true
                } else {
                    let txs_url =
                        format!("{}/api/address/{}/txs", base.trim_end_matches('/'), addr);
                    let history: Value = http_agent()
                        .get(&txs_url)
                        .call()
                        .map_err(|e| format!("GET {txs_url}: {e}"))?
                        .into_json()
                        .map_err(|e| format!("parse {txs_url}: {e}"))?;
                    !history.as_array().ok_or("invalid explorer transaction history")?.is_empty()
                };
                Ok((out, had_history))
            }
            Self::JsonRpc(url) => {
                let res = rpc_call(url, "scantxoutset", json!(["start", [addr]]))?;
                let mut grouped = parse_scantxoutset_unspents_by_address(&res, network, &[addr])?;
                let out = grouped.remove(addr).unwrap_or_default();
                // COIN RPC does not expose address history for already-spent outputs.
                // Imported accounts use the balance only; HD discovery takes a wider explicit
                // unspent-only range rather than treating this as full historical evidence.
                let had_unspent = !out.is_empty();
                Ok((out, had_unspent))
            }
        }
    }

    pub fn raw_tx_hex(&self, txid: &str) -> Result<Option<String>, String> {
        match self {
            Self::Offline => Ok(None),
            Self::LocalStorage(s) | Self::P2pPeer { storage: s, .. } => {
                let chain = s.load_chain().map_err(|e| e.to_string())?;
                for b in &chain.blocks {
                    if let Some(tx) = b.transactions.iter().find(|t| t.txid_hex() == txid) {
                        return Ok(Some(tx.to_bitcoin_hex()));
                    }
                }
                for entry in chain.mempool.entries.values() {
                    if entry.tx.txid_hex() == txid {
                        return Ok(Some(entry.tx.to_bitcoin_hex()));
                    }
                }
                Ok(None)
            }
            Self::ExplorerHttp(base) => {
                let url = format!("{}/api/tx/{}/hex", base.trim_end_matches('/'), txid);
                match http_agent().get(&url).call() {
                    Ok(resp) => Ok(Some(resp.into_string().map_err(|e| e.to_string())?)),
                    Err(_) => Ok(None),
                }
            }
            Self::JsonRpc(url) => {
                match rpc_call(url, "getrawtransaction", json!([txid, false])) {
                    Ok(v) => Ok(v.as_str().map(String::from)),
                    Err(_) => Ok(None),
                }
            }
        }
    }

    pub fn estimate_fee_sat_per_vb(&self) -> u64 {
        match self {
            Self::ExplorerHttp(base) => {
                let url = format!("{}/api/fee-estimates", base.trim_end_matches('/'));
                http_agent()
                    .get(&url)
                    .call()
                    .ok()
                    .and_then(|r| r.into_json::<Value>().ok())
                    .map(|v| parse_esplora_fee_estimate(&v))
                    .unwrap_or(2)
                    .max(1)
            }
            Self::JsonRpc(url) => rpc_call(url, "estimatesmartfee", json!([6]))
                .ok()
                .and_then(|v| {
                    v.get("sat_per_vb")
                        .and_then(|x| x.as_f64())
                        .filter(|f| f.is_finite() && *f > 0.0)
                        .map(|f| f.ceil() as u64)
                })
                .unwrap_or(2)
                .max(1),
            _ => 2,
        }
    }

    pub fn broadcast_raw_hex(&self, raw_hex: &str, network: Network) -> Result<String, String> {
        match self {
            Self::Offline => Err("cannot broadcast in --offline mode; copy raw transaction hex".into()),
            Self::LocalStorage(s) => {
                let mut chain = s.load_chain().map_err(|e| e.to_string())?;
                let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
                let txid = tx.txid_hex();
                chain.queue_transaction_persisted_with_id(tx, |chain, id| s.save_mempool_admission(chain, id)).map_err(|e| e.to_string())?;
                Ok(txid)
            }
            Self::P2pPeer { storage, peer } => {
                let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
                let txid = tx.txid_hex();
                let mut local_queued = false;
                if storage.chain_exists() {
                    if let Ok(mut chain) = storage.load_chain() {
                        local_queued = chain.queue_transaction_persisted_with_id(tx.clone(), |chain, id| storage.save_mempool_admission(chain, id)).is_ok();
                    }
                }
                broadcast_tx(peer, &tx, network).map_err(|e| {
                    if local_queued {
                        format!("Transaction {txid} queued locally but peer not acknowledged: {e}; verify before retrying")
                    } else {
                        format!("Peer did not acknowledge transaction {txid}: {e}; verify before retrying")
                    }
                })?;
                Ok(txid)
            }
            Self::ExplorerHttp(base) => {
                let url = format!("{}/api/tx", base.trim_end_matches('/'));
                let resp: Value = http_agent()
                    .post(&url)
                    .send_json(json!({ "tx": raw_hex }))
                    .map_err(|e| format!("POST {url}: {e}"))?
                    .into_json()
                    .map_err(|e| format!("parse {url}: {e}"))?;
                if let Some(err) = resp.get("error").and_then(|x| x.as_str()) {
                    return Err(err.to_string());
                }
                let expected = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?.txid_hex();
                if resp.get("status").and_then(Value::as_str) != Some("queued") {
                    return Err("explorer did not report a queued transaction; verify before retrying".into());
                }
                let txid = resp.get("txid").and_then(Value::as_str)
                    .filter(|s| s.eq_ignore_ascii_case(&expected))
                    .ok_or("explorer did not acknowledge the submitted transaction ID")?;
                Ok(txid.to_string())
            }
            Self::JsonRpc(url) => {
                let res = rpc_call(url, "sendrawtransaction", json!([raw_hex]))?;
                let expected = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?.txid_hex();
                res.as_str().filter(|s| s.eq_ignore_ascii_case(&expected))
                    .map(str::to_string).ok_or_else(|| "RPC did not acknowledge the submitted transaction ID".into())
            }
        }
    }
}

fn valid_txid(value: &Value) -> Result<String, String> {
    value.as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase).ok_or_else(|| "invalid explorer transaction or block hash".into())
}

fn legacy_confirmation_shape(arr: &Value) -> bool {
    arr.as_array().is_some_and(|items| !items.is_empty() && items.iter().all(|u| {
        u.pointer("/status/confirmed").and_then(Value::as_bool) == Some(true)
            && u.pointer("/status/confirmations").is_none()
    }))
}

fn legacy_explorer_tip(status: &Value, network: Network) -> Result<(u64, String), String> {
    let expected = format!("{network:?}");
    if !status.get("network").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case(&expected)) {
        return Err("legacy explorer is not reporting the selected network".into());
    }
    let h = status.get("height").and_then(Value::as_u64).ok_or("invalid explorer chain height")?;
    let hash = valid_txid(status.get("best_hash").ok_or("missing explorer best hash")?)?;
    Ok((h, hash))
}

fn explorer_outpoint(u: &Value) -> Result<(String, u32), String> {
    let txid = valid_txid(u.get("txid").ok_or("missing explorer UTXO txid")?)?;
    let vout = u.get("vout").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok())
        .ok_or("invalid explorer UTXO output index")?;
    Ok((txid, vout))
}

fn parse_legacy_explorer_utxos(mut arr: Value, balance: &Value, addr: &str, network: Network, tip: u64) -> Result<Vec<BackendUtxo>, String> {
    if !legacy_confirmation_shape(&arr) || balance.get("address").and_then(Value::as_str) != Some(addr) {
        return Err("legacy explorer address or response shape mismatch".into());
    }
    let fields = |key| balance.get(key).and_then(Value::as_u64)
        .ok_or_else(|| format!("legacy explorer missing {key}"));
    let pending_out = fields("pending_out_units")?;
    let available = fields("available_units")?;
    let items = balance.get("utxos").and_then(Value::as_array).ok_or("invalid legacy explorer balance UTXOs")?;
    let raw = arr.as_array_mut().ok_or("invalid legacy explorer UTXOs")?;
    if raw.len() != items.len() || fields("utxo_count")? != items.len() as u64 {
        return Err("legacy explorer returned inconsistent UTXO counts; retry sync".into());
    }
    let mut by_outpoint = HashMap::new();
    for u in items {
        if by_outpoint.insert(explorer_outpoint(u)?, u).is_some() {
            return Err("duplicate legacy explorer UTXO".into());
        }
    }
    let (mut total, mut mature_total) = (0u64, 0u64);
    for u in raw.iter_mut() {
        let op = explorer_outpoint(u)?;
        let other = by_outpoint.remove(&op).ok_or("legacy explorer UTXO snapshots disagree; retry sync")?;
        let amount = u.get("value").and_then(Value::as_u64).ok_or("invalid legacy explorer UTXO amount")?;
        let h = u.pointer("/status/block_height").and_then(Value::as_u64).ok_or("invalid legacy explorer UTXO height")?;
        let coinbase = u.get("is_coinbase").and_then(Value::as_bool).ok_or("invalid legacy explorer coinbase flag")?;
        let confirmations = tip.checked_sub(h).and_then(|n| n.checked_add(1)).ok_or("legacy UTXO height exceeds tip")?;
        let mature = !coinbase || confirmations >= network.params().coinbase_maturity;
        if other.get("value_units").and_then(Value::as_u64) != Some(amount)
            || other.get("height").and_then(Value::as_u64) != Some(h)
            || other.get("is_coinbase").and_then(Value::as_bool) != Some(coinbase)
            || other.get("mature").and_then(Value::as_bool) != Some(mature)
            || u.get("spendable").and_then(Value::as_bool) != Some(mature)
        {
            return Err("legacy explorer UTXO amount, height, or maturity snapshots disagree; retry sync".into());
        }
        total = total.checked_add(amount).ok_or("legacy explorer balance overflow")?;
        if mature { mature_total = mature_total.checked_add(amount).ok_or("legacy explorer mature balance overflow")?; }
        u["status"]["confirmations"] = json!(confirmations);
        // Pre-upgrade explorers cannot identify which matured outputs are reserved. Do
        // not guess from aggregate amounts. Preserve confirmed value, exclude all affected
        // mature outputs, and flag their availability as unverified in the resulting cache.
        u["spendable"] = json!(mature && pending_out == 0);
    }
    if !by_outpoint.is_empty() || total > crate::constants::MAX_SUPPLY
        || fields("total_units")? != total || fields("spendable_units")? != mature_total
        || fields("immature_units")? != total - mature_total
        || mature_total.checked_sub(pending_out) != Some(available)
    {
        return Err("legacy explorer balance totals disagree with UTXOs; retry sync".into());
    }
    let mut out = parse_explorer_utxos(&arr, network)?;
    if pending_out > 0 {
        for u in &mut out {
            if !u.is_coinbase || u.confirmations >= network.params().coinbase_maturity {
                u.spendable = false;
                u.availability_known = false;
            }
        }
    }
    Ok(out)
}

fn parse_explorer_utxos(arr: &Value, network: Network) -> Result<Vec<BackendUtxo>, String> {
    let items = arr.as_array().ok_or("invalid explorer UTXO response")?;
    let mut out = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for u in items {
        let txid = u.get("txid").and_then(Value::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("missing or invalid explorer UTXO txid")?.to_ascii_lowercase();
        let vout = u.get("vout").and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()).ok_or("invalid explorer UTXO output index")?;
        if !seen.insert((txid.clone(), vout)) {
            return Err("duplicate explorer UTXO".into());
        }
        let value = u.get("value").and_then(Value::as_u64).ok_or("invalid explorer UTXO value")?;
        total = total.checked_add(value).filter(|n| *n <= crate::constants::MAX_SUPPLY)
            .ok_or("explorer UTXO total exceeds maximum supply")?;
        let confirmed = u.pointer("/status/confirmed").and_then(Value::as_bool)
            .ok_or("missing explorer UTXO confirmation status")?;
        let height = if confirmed {
            u.pointer("/status/block_height").and_then(Value::as_u64)
                .ok_or("missing explorer UTXO block height")?
        } else { 0 };
        let confirmations = if confirmed {
            u.pointer("/status/confirmations").and_then(Value::as_u64)
                .filter(|n| *n > 0).ok_or("missing or invalid explorer UTXO confirmations; upgrade explorer")?
        } else { 0 };
        let is_coinbase = u.get("is_coinbase").and_then(Value::as_bool)
            .ok_or("missing explorer UTXO coinbase status")?;
        let spendable = u.get("spendable").and_then(Value::as_bool)
            .ok_or("missing explorer UTXO spendability")?
            && (!is_coinbase || (confirmed && confirmations >= network.params().coinbase_maturity));
        out.push(BackendUtxo { txid, vout, value, height, confirmations, is_coinbase, spendable, availability_known: true });
    }
    Ok(out)
}

fn utxos_from_chain(chain: &Blockchain, addr: &str) -> Result<(Vec<BackendUtxo>, bool), String> {
    let spk = crate::script::Script::from_address(addr, chain.network).map_err(|e| e.to_string())?;
    let maturity = chain.network.params().coinbase_maturity;
    let tip_h = chain.height();

    // Collect all outpoints currently spent by unconfirmed mempool transactions.
    let mut mempool_spent: HashSet<crate::transaction::OutPoint> = HashSet::new();
    for entry in chain.mempool.entries.values() {
        for inp in &entry.tx.inputs {
            mempool_spent.insert(crate::transaction::OutPoint::new(
                inp.prev_txid,
                inp.prev_vout,
            ));
        }
    }

    let utxos = chain.utxo_set.find_by_script(&spk);
    let mut out: Vec<BackendUtxo> = utxos
        .into_iter()
        .map(|(op, e)| BackendUtxo {
            txid: crate::crypto::hash_to_hex(&op.txid),
            vout: op.vout,
            value: e.output.value,
            height: e.height,
            confirmations: tip_h.saturating_sub(e.height).saturating_add(1),
            is_coinbase: e.is_coinbase,
            availability_known: true,
            spendable: !mempool_spent.contains(&op)
                && (!e.is_coinbase || (tip_h + 1).saturating_sub(e.height) >= maturity),
        })
        .collect();

    let mut had_mempool_history = false;
    for entry in chain.mempool.entries.values() {
        for (vout, txout) in entry.tx.outputs.iter().enumerate() {
            if txout.script_pubkey != spk {
                continue;
            }
            had_mempool_history = true;
            if txout.script_pubkey.is_op_return() {
                continue;
            }
            let op = crate::transaction::OutPoint::new(entry.txid, vout as u32);
            if mempool_spent.contains(&op) {
                continue;
            }
            out.push(BackendUtxo {
                txid: crate::crypto::hash_to_hex(&entry.txid),
                vout: vout as u32,
                value: txout.value,
                height: 0,
                confirmations: 0,
                is_coinbase: false,
                availability_known: true,
                spendable: true,
            });
        }
    }

    let had_history = !out.is_empty()
        || had_mempool_history
        || chain
            .blocks
            .iter()
            .any(|b| b.transactions.iter().any(|t| t.outputs.iter().any(|o| o.script_pubkey == spk)));
    Ok((out, had_history))
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(12))
        .build()
}

fn strip_url_auth_and_extract_creds(url: &str) -> (String, Option<String>) {
    let Some((scheme, rest)) = url.split_once("://") else {
        return (url.to_string(), None);
    };
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];
    if let Some((userinfo, host)) = authority.rsplit_once('@') {
        let clean_url = format!("{scheme}://{host}{suffix}");
        let creds = if userinfo.is_empty() {
            None
        } else {
            Some(userinfo.to_string())
        };
        return (clean_url, creds);
    }
    (url.to_string(), None)
}

fn resolve_rpc_auth(url: &str) -> (String, Option<String>) {
    let (clean_url, url_creds) = strip_url_auth_and_extract_creds(url);
    if let Some(c) = url_creds {
        return (clean_url, Some(c));
    }
    if let Ok(auth) = std::env::var("THE_COIN_RPC_AUTH") {
        let trimmed = auth.trim();
        if !trimmed.is_empty() {
            return (clean_url, Some(trimmed.to_string()));
        }
    }
    if let Ok(cookie_path) = std::env::var("THE_COIN_RPC_COOKIE_FILE") {
        let path = cookie_path.trim();
        if !path.is_empty() {
            if let Ok(contents) = fs::read_to_string(path) {
                let trimmed = contents.trim();
                if !trimmed.is_empty() {
                    return (clean_url, Some(trimmed.to_string()));
                }
            }
        }
    }
    (clean_url, None)
}

fn rpc_call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    use base64::Engine as _;
    let (dial_url, auth_creds) = resolve_rpc_auth(url);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut req = http_agent().post(&dial_url);
    if let Some(creds) = auth_creds {
        let creds_z = Zeroizing::new(creds);
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(creds_z.as_bytes()));
        req = req.set("Authorization", &format!("Basic {}", *encoded));
    }
    let resp: Value = req
        .send_json(body)
        .map_err(|e| format!("RPC {method} failed: {e}"))?
        .into_json()
        .map_err(|e| format!("RPC {method} parse failed: {e}"))?;
    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        return Err(format!("RPC {method} error: {err}"));
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn parse_esplora_fee_estimate(v: &Value) -> u64 {
    v.get("1")
        .and_then(|x| x.as_f64())
        .filter(|f| f.is_finite() && *f > 0.0)
        .map(|f| f.ceil() as u64)
        .unwrap_or(2)
        .max(1)
}

fn parse_scantxoutset_unspents_by_address(
    res: &Value,
    network: Network,
    requested: &[&str],
) -> Result<HashMap<String, Vec<BackendUtxo>>, String> {
    if res.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("RPC UTXO scan did not succeed".into());
    }
    let tip = res.get("height").and_then(Value::as_u64).ok_or("missing RPC scan height")?;
    let expected_total = res.get("total_units").and_then(Value::as_u64).ok_or("missing RPC scan total")?;
    let network_verified = match res.get("network") {
        Some(net) if net.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&format!("{network:?}"))) => true,
        Some(_) => return Err("RPC UTXO scan network does not match the selected COIN network".into()),
        None => false,
    };
    let tip_verified = match res.get("bestblock") {
        Some(hash) => { valid_txid(hash)?; true }
        None => false,
    };
    let items = res.get("unspents").and_then(Value::as_array).ok_or("invalid RPC scan UTXOs")?;
    let maturity = network.params().coinbase_maturity;
    let requested: HashSet<&str> = requested.iter().copied().collect();
    let mut grouped: HashMap<String, Vec<BackendUtxo>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for u in items {
        let (txid, vout) = explorer_outpoint(u)?;
        if !seen.insert((txid.clone(), vout)) {
            return Err("duplicate RPC scan UTXO".into());
        }
        let bytes = u.get("scriptPubKey").and_then(Value::as_str).ok_or("missing RPC output script")?;
        let script = ScriptBuf::from_bytes(hex::decode(bytes).map_err(|_| "invalid RPC output script")?);
        let addr = address_from_bitcoin_script(&script, network)?;
        if !requested.contains(addr.as_str()) || u.get("address").and_then(Value::as_str).is_some_and(|a| a != addr) {
            return Err("RPC scan returned output not belonging to a requested address".into());
        }
        let value = u.get("amount_units").and_then(Value::as_u64).ok_or("invalid RPC UTXO value")?;
        total = total.checked_add(value).filter(|n| *n <= crate::constants::MAX_SUPPLY).ok_or("RPC UTXO total exceeds maximum supply")?;
        let height = u.get("height").and_then(Value::as_u64).ok_or("invalid RPC output height")?;
        let confirmations = tip.checked_sub(height).and_then(|n| n.checked_add(1)).ok_or("RPC output height exceeds scan tip")?;
        if u.get("confirmations").is_some_and(|v| v.as_u64() != Some(confirmations)) {
            return Err("RPC output confirmations inconsistent with scan height".into());
        }
        let coinbase = u.get("coinbase").map(|v| v.as_bool().ok_or("invalid RPC coinbase flag")).transpose()?;
        let is_coinbase = u.get("is_coinbase").map(|v| v.as_bool().ok_or("invalid RPC coinbase flag")).transpose()?;
        if coinbase.is_some() && is_coinbase.is_some() && coinbase != is_coinbase {
            return Err("RPC coinbase flags disagree".into());
        }
        let coinbase = coinbase.or(is_coinbase);
        let mature = coinbase.map(|cb| !cb || confirmations >= maturity);
        let claimed_mature = u.get("mature").map(|v| v.as_bool().ok_or("invalid RPC maturity flag")).transpose()?;
        if claimed_mature.is_some() && mature.is_some() && claimed_mature != mature {
            return Err("RPC maturity flag inconsistent with confirmed height".into());
        }
        let claimed_spendable = u.get("spendable").map(|v| v.as_bool().ok_or("invalid RPC spendability flag")).transpose()?;
        if claimed_spendable == Some(true) && mature == Some(false) {
            return Err("RPC marks immature output spendable".into());
        }
        // Older RPCs omit coinbase or per-outpoint reservation fields. Keep confirmed
        // value visible, but do not infer maturity or permission to spend from silence.
        let marker = u.get("availability_known").map(|v| v.as_bool().ok_or("invalid RPC availability marker")).transpose()?;
        let availability_known = marker == Some(true);
        if availability_known && (!network_verified || !tip_verified || mature.is_none()
            || claimed_mature.is_none() || claimed_spendable.is_none() || u.get("confirmations").is_none()) {
            return Err("RPC claims known availability without the complete verified output metadata".into());
        }
        let spendable = availability_known && mature == Some(true) && claimed_spendable == Some(true);
        grouped.entry(addr).or_default().push(BackendUtxo {
            txid, vout, value, height, confirmations, is_coinbase: coinbase.unwrap_or(false),
            spendable, availability_known,
        });
    }
    if total != expected_total {
        return Err("RPC scan total does not match output values".into());
    }
    Ok(grouped)
}

struct LocalChainIndex {
    chain: Blockchain,
    historical_scripts: HashSet<Vec<u8>>,
    utxos_by_script: HashMap<Vec<u8>, Vec<BackendUtxo>>,
}

impl LocalChainIndex {
    fn from_chain(chain: Blockchain) -> Self {
        let mut historical_scripts = HashSet::new();
        for b in &chain.blocks {
            for tx in &b.transactions {
                for out in &tx.outputs {
                    historical_scripts.insert(out.script_pubkey.to_bytes());
                }
            }
        }

        let mut mempool_spent: HashSet<crate::transaction::OutPoint> = HashSet::new();
        for entry in chain.mempool.entries.values() {
            for inp in &entry.tx.inputs {
                mempool_spent.insert(crate::transaction::OutPoint::new(
                    inp.prev_txid,
                    inp.prev_vout,
                ));
            }
            for out in &entry.tx.outputs {
                historical_scripts.insert(out.script_pubkey.to_bytes());
            }
        }

        let maturity = chain.network.params().coinbase_maturity;
        let tip_h = chain.height();
        let mut utxos_by_script: HashMap<Vec<u8>, Vec<BackendUtxo>> = HashMap::new();
        for (op, e) in &chain.utxo_set.utxos {
            // Keep confirmed reserved outputs visible for confirmed balances and history.
            let key = e.output.script_pubkey.to_bytes();
            utxos_by_script.entry(key).or_default().push(BackendUtxo {
                txid: crate::crypto::hash_to_hex(&op.txid),
                vout: op.vout,
                value: e.output.value,
                height: e.height,
                confirmations: tip_h.saturating_sub(e.height).saturating_add(1),
                is_coinbase: e.is_coinbase,
                availability_known: true,
                spendable: !mempool_spent.contains(op)
                    && (!e.is_coinbase || (tip_h + 1).saturating_sub(e.height) >= maturity),
            });
        }

        for entry in chain.mempool.entries.values() {
            for (vout, out) in entry.tx.outputs.iter().enumerate() {
                if out.script_pubkey.is_op_return() {
                    continue;
                }
                let op = crate::transaction::OutPoint::new(entry.txid, vout as u32);
                if mempool_spent.contains(&op) {
                    continue;
                }
                let key = out.script_pubkey.to_bytes();
                utxos_by_script.entry(key).or_default().push(BackendUtxo {
                    txid: crate::crypto::hash_to_hex(&entry.txid),
                    vout: vout as u32,
                    value: out.value,
                    height: 0,
                    confirmations: 0,
                    is_coinbase: false,
                    availability_known: true,
                    spendable: true,
                });
            }
        }

        Self {
            chain,
            historical_scripts,
            utxos_by_script,
        }
    }

    fn address_utxos(&self, addr: &str) -> Result<(Vec<BackendUtxo>, bool), String> {
        let spk = crate::script::Script::from_address(addr, self.chain.network)
            .map_err(|e| e.to_string())?;
        let key = spk.to_bytes();
        let utxos = self.utxos_by_script.get(&key).cloned().unwrap_or_default();
        let had_history = !utxos.is_empty() || self.historical_scripts.contains(&key);
        Ok((utxos, had_history))
    }

    fn raw_tx_hex(&self, txid: &str) -> Option<String> {
        for b in &self.chain.blocks {
            if let Some(tx) = b.transactions.iter().find(|t| t.txid_hex() == txid) {
                return Some(tx.to_bitcoin_hex());
            }
        }
        for entry in self.chain.mempool.entries.values() {
            if entry.tx.txid_hex() == txid {
                return Some(entry.tx.to_bitcoin_hex());
            }
        }
        None
    }
}

/// Synchronize an account's receive & change address chains using BIP-44 gap-limit discovery (`GAP = 20`),
/// modeled after `LedgerHQ/wallet-btc/src/xpub.ts`.
pub fn sync_account(
    account: &mut WalletAccount,
    backend: &ChainBackend,
    gap_limit: u32,
) -> Result<AccountBalance, String> {
    let mut candidate = account.clone();
    let balance = sync_account_candidate(&mut candidate, backend, gap_limit)?;
    *account = candidate;
    Ok(balance)
}

fn sync_account_candidate(
    account: &mut WalletAccount,
    backend: &ChainBackend,
    gap_limit: u32,
) -> Result<AccountBalance, String> {
    let (height, local_index) = match backend {
        ChainBackend::LocalStorage(s) => {
            let chain = s.load_chain().map_err(|e| e.to_string())?;
            let h = chain.height();
            (h, Some(LocalChainIndex::from_chain(chain)))
        }
        ChainBackend::P2pPeer { storage, peer } => {
            let mut chain = if storage.chain_exists() {
                storage.load_chain().map_err(|e| e.to_string())?
            } else {
                Blockchain::init_canonical_genesis(account.network)
            };
            if sync_from_peer(peer, &mut chain)
                .map_err(|e| format!("P2P peer sync from {peer} failed: {e}"))?
            {
                storage
                    .save_chain(&chain)
                    .map_err(|e| format!("failed to persist synced chain: {e}"))?;
            }
            let h = chain.height();
            (h, Some(LocalChainIndex::from_chain(chain)))
        }
        _ => (backend.current_height(account.network)?, None),
    };
    let mut discovered = Vec::new();
    let needs_raw_tx = account.scheme == AccountScheme::LegacyBip44
        || account.scheme == AccountScheme::NestedSegwitBip49;

    if account.keystore == KeystoreKind::ImportedWif {
        let addr = account.derive_address(false, 0)?;
        let (utxos, _) = if let Some(ref index) = local_index {
            index.address_utxos(&addr.address)?
        } else {
            backend.address_utxos(&addr.address, account.network)?
        };
        for u in utxos {
            let raw_tx_hex = if needs_raw_tx {
                if let Some(ref index) = local_index {
                    index.raw_tx_hex(&u.txid)
                } else {
                    backend.raw_tx_hex(&u.txid).ok().flatten()
                }
            } else {
                None
            };
            discovered.push(DiscoveredUtxo {
                txid: u.txid,
                vout: u.vout,
                value: u.value,
                height: u.height,
                confirmations: u.confirmations,
                is_coinbase: u.is_coinbase,
                spendable: u.spendable,
                availability_known: u.availability_known,
                address: addr.address.clone(),
                is_change: false,
                index: 0,
                raw_tx_hex,
            });
        }
    } else if let ChainBackend::JsonRpc(rpc_url) = backend {
        // Batched `scantxoutset` discovery for JSON-RPC backends: scanning in chunks past
        // `current_next.max(100) + gap` avoids stopping early when 20+ consecutive addresses
        // have been completely spent (since `scantxoutset` only reports unspent outputs).
        let gap = gap_limit.clamp(1, 1000);
        let batch_size = gap.clamp(50, 1000);
        for is_change in [false, true] {
            let current_next = if is_change {
                account.next_change_index
            } else {
                account.next_receive_index
            };
            let min_scan_end = current_next.max(100).saturating_add(gap);
            let mut idx = 0u32;
            let mut empty_streak = 0u32;
            let mut highest_used: Option<u32> = None;

            while empty_streak < gap || idx < min_scan_end {
                let mut batch_addrs: Vec<(u32, String)> = Vec::with_capacity(batch_size as usize);
                for _ in 0..batch_size {
                    let derived = account.derive_address(is_change, idx)?;
                    batch_addrs.push((idx, derived.address));
                    idx = idx.saturating_add(1);
                }
                let addr_list: Vec<&str> = batch_addrs.iter().map(|(_, a)| a.as_str()).collect();
                let res = rpc_call(rpc_url, "scantxoutset", json!(["start", addr_list]))?;
                let mut grouped = parse_scantxoutset_unspents_by_address(&res, account.network, &addr_list)?;

                for (addr_idx, addr_str) in batch_addrs {
                    let utxos = grouped.remove(&addr_str).unwrap_or_default();
                    if !utxos.is_empty() {
                        highest_used = Some(addr_idx);
                        empty_streak = 0;
                        for u in utxos {
                            let raw_tx_hex = if needs_raw_tx {
                                backend.raw_tx_hex(&u.txid).ok().flatten()
                            } else {
                                None
                            };
                            discovered.push(DiscoveredUtxo {
                                txid: u.txid,
                                vout: u.vout,
                                value: u.value,
                                height: u.height,
                                confirmations: u.confirmations,
                                is_coinbase: u.is_coinbase,
                                spendable: u.spendable,
                                availability_known: u.availability_known,
                                address: addr_str.clone(),
                                is_change,
                                index: addr_idx,
                                raw_tx_hex,
                            });
                        }
                    } else {
                        empty_streak = empty_streak.saturating_add(1);
                    }
                }
            }
            if let Some(h) = highest_used {
                if is_change {
                    account.next_change_index = account.next_change_index.max(h + 1);
                } else {
                    account.next_receive_index = account.next_receive_index.max(h + 1);
                }
            }
        }
    } else {
        let gap = gap_limit.max(1);
        for is_change in [false, true] {
            let mut idx = 0u32;
            let mut empty_streak = 0u32;
            let mut highest_used: Option<u32> = None;
            let known_next = if is_change { account.next_change_index } else { account.next_receive_index };
            let min_scan_end = known_next.saturating_add(gap);
            while empty_streak < gap || idx < min_scan_end {
                let addr = account.derive_address(is_change, idx)?;
                let (utxos, had_history) = if let Some(ref index) = local_index {
                    index.address_utxos(&addr.address)?
                } else {
                    backend.address_utxos(&addr.address, account.network)?
                };
                if had_history || !utxos.is_empty() {
                    highest_used = Some(idx);
                    empty_streak = 0;
                    for u in utxos {
                        let raw_tx_hex = if needs_raw_tx {
                            if let Some(ref index) = local_index {
                                index.raw_tx_hex(&u.txid)
                            } else {
                                backend.raw_tx_hex(&u.txid).ok().flatten()
                            }
                        } else {
                            None
                        };
                        discovered.push(DiscoveredUtxo {
                            txid: u.txid,
                            vout: u.vout,
                            value: u.value,
                            height: u.height,
                            confirmations: u.confirmations,
                            is_coinbase: u.is_coinbase,
                            spendable: u.spendable,
                            availability_known: u.availability_known,
                            address: addr.address.clone(),
                            is_change,
                            index: idx,
                            raw_tx_hex,
                        });
                    }
                } else {
                    empty_streak += 1;
                }
                idx += 1;
            }
            if let Some(h) = highest_used {
                if is_change {
                    account.next_change_index = account.next_change_index.max(h + 1);
                } else {
                    account.next_receive_index = account.next_receive_index.max(h + 1);
                }
            }
        }
    }

    // Legacy signatures do not authenticate the previous output amount. Do not publish
    // a spendable legacy cache before verifying the full native parent and output.
    for u in &discovered {
        if u.availability_known && u.spendable && (account.scheme == AccountScheme::LegacyBip44 || u.raw_tx_hex.is_some()) {
            let derived = account.derive_address(u.is_change, u.index)?;
            verified_parent_for_utxo(u, &derived.script_pubkey)?;
        }
    }
    account.utxo_cache = discovered;
    let live_outpoints: HashSet<String> = account
        .utxo_cache
        .iter()
        .map(|u| WalletAccount::outpoint_key(&u.txid, u.vout))
        .collect();
    account
        .frozen_outpoints
        .retain(|op| live_outpoints.contains(op));
    account.last_synced_height = height;
    Ok(account.cached_balance())
}

fn verified_parent_for_utxo(u: &DiscoveredUtxo, expected_script: &ScriptBuf) -> Result<Option<BtcTransaction>, String> {
    let Some(raw) = u.raw_tx_hex.as_deref() else {
        return if expected_script.is_p2pkh() {
            Err("Legacy UTXO requires its verified full previous transaction; sync before signing".into())
        } else { Ok(None) };
    };
    let bytes = hex::decode(raw).map_err(|_| "invalid previous transaction hex")?;
    let tx: BtcTransaction = btc_deserialize(&bytes).map_err(|e| format!("invalid previous transaction: {e}"))?;
    let native = Transaction::from_bitcoin_tx(&tx).map_err(|e| format!("invalid COIN previous transaction: {e}"))?;
    if !native.txid_hex().eq_ignore_ascii_case(&u.txid) {
        return Err("previous transaction native ID does not match wallet outpoint".into());
    }
    let prevout = tx.output.get(u.vout as usize).ok_or("previous transaction output index out of range")?;
    if prevout.value.to_sat() != u.value || &prevout.script_pubkey != expected_script {
        return Err("previous transaction output amount or script does not match the wallet UTXO".into());
    }
    Ok(Some(tx))
}

fn build_input_descriptor_for_utxo(
    account: &WalletAccount,
    u: &DiscoveredUtxo,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
) -> Result<PsbtInputDescriptor, String> {
    let txid_bytes: [u8; 32] = hex::decode(&u.txid)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "txid must be 32 bytes".to_string())?;
    let derived = account.derive_address(u.is_change, u.index)?;
    let non_witness_tx = verified_parent_for_utxo(u, &derived.script_pubkey)?;

    let mut bip32_derivations = Vec::new();
    let mut tap_internal_key = None;
    let mut tap_key_origins = Vec::new();
    let mut redeem_script = None;
    let mut witness_script = None;

    if account.keystore != KeystoreKind::ImportedWif {
        if let Ok(policy) = account.to_ledger_policy() {
            if let Ok(desc_str) = policy.get_descriptor(u.is_change) {
                if let Ok(desc) = Descriptor::<DescriptorPublicKey>::from_str(&desc_str) {
                    if let Ok(at_idx) = desc.at_derivation_index(u.index) {
                        match &at_idx {
                            Descriptor::Wsh(_) => {
                                if let Ok(ws) = at_idx.explicit_script() {
                                    witness_script = Some(ws);
                                }
                            }
                            Descriptor::Sh(sh) => match sh.as_inner() {
                                miniscript::descriptor::ShInner::Wsh(wsh) => {
                                    let script = wsh.inner_script();
                                    redeem_script = Some(script.to_p2wsh());
                                    witness_script = Some(script);
                                }
                                _ => redeem_script = Some(sh.inner_script()),
                            },
                            _ => {}
                        }
                    }
                }
            }
        }
        let change_step = if u.is_change { 1 } else { 0 };
        for key_str in &account.policy_keys {
            if let Ok(wpk) = WalletPubKey::from_str(key_str) {
                if let Some((fpr, acct_path)) = wpk.source {
                    let xpub = wpk.inner;
                    let change_cn = ChildNumber::from_normal_idx(change_step)
                        .map_err(|e| format!("invalid change index {change_step}: {e}"))?;
                    let idx_cn = ChildNumber::from_normal_idx(u.index)
                        .map_err(|e| format!("invalid UTXO index {}: {e}", u.index))?;
                    let full_steps: Vec<ChildNumber> = acct_path
                        .into_iter()
                        .copied()
                        .chain([change_cn, idx_cn])
                        .collect();
                    let full_path = DerivationPath::from(full_steps);
                    let child = xpub
                        .derive_pub(secp, &[change_cn, idx_cn])
                        .map_err(|e| e.to_string())?;
                    if account.scheme == AccountScheme::TaprootBip86 {
                        let xpk = child.to_x_only_pub();
                        tap_internal_key = Some(xpk);
                        tap_key_origins.push((xpk, (Vec::new(), (fpr, full_path))));
                    } else {
                        bip32_derivations.push((child.public_key, (fpr, full_path)));
                    }
                    if account.scheme == AccountScheme::NestedSegwitBip49 && redeem_script.is_none()
                    {
                        let wpkh = bitcoin::PublicKey::new(child.public_key)
                            .wpubkey_hash()
                            .map_err(|e| e.to_string())?;
                        redeem_script = Some(ScriptBuf::new_p2wpkh(&wpkh));
                    }
                }
            }
        }
    } else if let Some(ref pk_hex) = derived.pubkey_hex {
        if let Ok(bytes) = hex::decode(pk_hex) {
            if let Ok(pk) = bitcoin::PublicKey::from_slice(&bytes) {
                if account.scheme == AccountScheme::NestedSegwitBip49 {
                    if let Ok(wpkh) = pk.wpubkey_hash() {
                        redeem_script = Some(ScriptBuf::new_p2wpkh(&wpkh));
                    }
                }
            }
        }
    }

    Ok(PsbtInputDescriptor {
        txid: txid_bytes,
        vout: u.vout,
        value: u.value,
        height: u.height,
        script_pubkey: derived.script_pubkey,
        script_format: account.scheme.script_format(),
        non_witness_tx,
        redeem_script,
        witness_script,
        bip32_derivations,
        tap_internal_key,
        tap_key_origins,
    })
}

#[allow(clippy::type_complexity)]
fn build_change_metadata(
    account: &WalletAccount,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
) -> Result<
    (
        DerivedAccountAddress,
        Vec<(Xpub, KeySource)>,
        Option<(bitcoin::secp256k1::PublicKey, KeySource)>,
        Option<(bitcoin::XOnlyPublicKey, KeySource)>,
    ),
    String,
> {
    let change_derived = account.derive_address(true, account.next_change_index)?;
    let mut global_xpubs: Vec<(Xpub, KeySource)> = Vec::new();
    let mut change_bip32 = None;
    let mut change_tap = None;

    if account.keystore != KeystoreKind::ImportedWif {
        for key_str in &account.policy_keys {
            if let Ok(wpk) = WalletPubKey::from_str(key_str) {
                if let Some((fpr, acct_path)) = wpk.source {
                    let xpub = wpk.inner;
                    global_xpubs.push((xpub, (fpr, acct_path.clone())));
                    if global_xpubs.len() == 1 {
                        let change_cn = ChildNumber::from_normal_idx(1)
                            .map_err(|e| format!("invalid change step: {e}"))?;
                        let idx_cn = ChildNumber::from_normal_idx(account.next_change_index)
                            .map_err(|e| {
                                format!(
                                    "invalid change index {}: {e}",
                                    account.next_change_index
                                )
                            })?;
                        let full_steps: Vec<ChildNumber> = acct_path
                            .into_iter()
                            .copied()
                            .chain([change_cn, idx_cn])
                            .collect();
                        let full_path = DerivationPath::from(full_steps);
                        let child = xpub
                            .derive_pub(secp, &[change_cn, idx_cn])
                            .map_err(|e| e.to_string())?;
                        if account.scheme == AccountScheme::TaprootBip86 {
                            change_tap = Some((child.to_x_only_pub(), (fpr, full_path)));
                        } else {
                            change_bip32 = Some((child.public_key, (fpr, full_path)));
                        }
                    }
                }
            }
        }
    }

    Ok((change_derived, global_xpubs, change_bip32, change_tap))
}

/// Build an unsigned BIP-174 / BIP-370 PSBT supporting multiple recipients (`send-many`),
/// Send Max / Sweep (`sweep_all`), UTXO freezing, and optional manual coin control (`selected_outpoints`).
#[allow(clippy::too_many_arguments)]
pub fn create_batch_psbt_for_account(
    account: &WalletAccount,
    recipients: &[(String, u64)],
    sweep_all: bool,
    fee_rate_sat_per_vb: u64,
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
    selected_outpoints: Option<&[String]>,
) -> Result<(BitcoinPsbt, u64), String> {
    if recipients.is_empty() {
        return Err("at least one recipient is required".into());
    }
    if sweep_all && recipients.len() != 1 {
        return Err("sweep_all requires exactly one recipient address".into());
    }
    if sweep_all && account.utxo_cache.iter().any(|u| !u.availability_known) {
        return Err("Cannot verify all spendable outputs for Send Max; sync with an updated explorer or wait for pending spends to confirm.".into());
    }
    if !sweep_all {
        for (_, amt) in recipients {
            if *amt < crate::utxo::DUST_LIMIT_UNITS {
                return Err("Wallet payment is below dust".into());
            }
        }
    }

    let spendable_utxos: Vec<&DiscoveredUtxo> = if let Some(selected) = selected_outpoints {
        if selected.is_empty() {
            return Err("selected_outpoints cannot be empty".into());
        }
        let mut wanted = BTreeSet::new();
        for op in selected {
            let norm = normalize_outpoint_key(op)?;
            if account.frozen_outpoints.contains(&norm) {
                return Err(format!("selected outpoint '{norm}' is frozen"));
            }
            wanted.insert(norm);
        }
        let mut matched = Vec::with_capacity(wanted.len());
        let mut found_keys = BTreeSet::new();
        for u in &account.utxo_cache {
            let key = WalletAccount::outpoint_key(&u.txid, u.vout);
            if wanted.contains(&key) {
                if !u.availability_known || !u.spendable {
                    return Err(format!("selected outpoint '{key}' is not spendable"));
                }
                found_keys.insert(key);
                matched.push(u);
            }
        }
        if let Some(missing) = wanted.difference(&found_keys).next() {
            return Err(format!(
                "selected outpoint '{missing}' not found in account UTXO cache"
            ));
        }
        matched
    } else {
        account
            .utxo_cache
            .iter()
            .filter(|u| u.availability_known && u.spendable && !account.is_outpoint_frozen(&u.txid, u.vout))
            .collect()
    };

    if spendable_utxos.is_empty() {
        if account.utxo_cache.iter().any(|u| !u.availability_known) {
            return Err("No verified spendable outputs; update the explorer or wait for pending spends to confirm and sync again".into());
        }
        return Err(
            "no spendable non-frozen UTXOs cached for this account (run sync or unfreeze UTXOs)"
                .into(),
        );
    }

    let secp = Secp256k1::verification_only();
    let mut input_descs = Vec::with_capacity(spendable_utxos.len());
    for u in spendable_utxos {
        input_descs.push(build_input_descriptor_for_utxo(account, u, &secp)?);
    }

    let (change_derived, global_xpubs, change_bip32, change_tap) =
        build_change_metadata(account, &secp)?;

    build_unsigned_batch_psbt(
        &input_descs,
        recipients,
        sweep_all,
        fee_rate_sat_per_vb,
        &change_derived.address,
        change_bip32,
        change_tap,
        &global_xpubs,
        rbf,
        lock_time,
        op_return_memo,
        strategy,
        account.network,
    )
}

/// Build an unsigned batch or sweep BIP-174 / BIP-370 PSBT and advance `account.next_change_index`
/// whenever a change output is created (preventing change address reuse).
/// Returns `(psbt, fee_units, change_used)`.
#[allow(clippy::too_many_arguments)]
pub fn create_batch_psbt_for_account_mut(
    account: &mut WalletAccount,
    recipients: &[(String, u64)],
    sweep_all: bool,
    fee_rate_sat_per_vb: u64,
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
    selected_outpoints: Option<&[String]>,
) -> Result<(BitcoinPsbt, u64, bool), String> {
    let non_change_outputs = recipients.len() + usize::from(op_return_memo.is_some());
    let (psbt, fee) = create_batch_psbt_for_account(
        account,
        recipients,
        sweep_all,
        fee_rate_sat_per_vb,
        rbf,
        lock_time,
        op_return_memo,
        strategy,
        selected_outpoints,
    )?;
    let change_used = !sweep_all && psbt.unsigned_tx.output.len() > non_change_outputs;
    if change_used && account.keystore != KeystoreKind::ImportedWif {
        account.next_change_index = account
            .next_change_index
            .checked_add(1)
            .ok_or_else(|| "change address index overflow".to_string())?;
    }
    Ok((psbt, fee, change_used))
}

/// Build an unsigned BIP-174 / BIP-370 PSBT from an account's cached spendable UTXOs.
#[allow(clippy::too_many_arguments)]
pub fn create_psbt_for_account(
    account: &WalletAccount,
    recipient_address: &str,
    amount_units: u64,
    fee_rate_sat_per_vb: u64,
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
) -> Result<(BitcoinPsbt, u64), String> {
    let recipients = [(recipient_address.to_string(), amount_units)];
    create_batch_psbt_for_account(
        account,
        &recipients,
        false,
        fee_rate_sat_per_vb,
        rbf,
        lock_time,
        op_return_memo,
        strategy,
        None,
    )
}

/// Build an unsigned BIP-174 / BIP-370 PSBT and advance `account.next_change_index`
/// whenever a change output is created (preventing change address reuse).
/// Returns `(psbt, fee_units, change_used)`.
#[allow(clippy::too_many_arguments)]
pub fn create_psbt_for_account_mut(
    account: &mut WalletAccount,
    recipient_address: &str,
    amount_units: u64,
    fee_rate_sat_per_vb: u64,
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
) -> Result<(BitcoinPsbt, u64, bool), String> {
    let recipients = [(recipient_address.to_string(), amount_units)];
    create_batch_psbt_for_account_mut(
        account,
        &recipients,
        false,
        fee_rate_sat_per_vb,
        rbf,
        lock_time,
        op_return_memo,
        strategy,
        None,
    )
}

fn is_change_derivation_path(path: &DerivationPath) -> bool {
    let steps = path.as_ref();
    let len = steps.len();
    if len < 2 {
        return false;
    }
    matches!(
        (steps[len - 2], steps[len - 1]),
        (ChildNumber::Normal { index: 1 }, ChildNumber::Normal { .. })
    )
}

fn psbt_output_is_change(pout: &bitcoin::psbt::Output) -> bool {
    pout.bip32_derivation
        .values()
        .any(|(_, path)| is_change_derivation_path(path))
        || pout
            .tap_key_origins
            .values()
            .any(|(_, (_, path))| is_change_derivation_path(path))
}

/// Create a BIP-125 RBF fee-bump replacement PSBT from an existing PSBT.
/// Validates that the original PSBT signals RBF and that the new fee strictly increases,
/// lowers existing change (or drops dust change), adds additional spendable non-frozen
/// UTXOs from `account.utxo_cache` if needed, and signals BIP-125 RBF on all inputs.
/// Returns `(replacement_psbt, new_fee_units, change_index_advanced)`.
pub fn create_rbf_bump_psbt_mut(
    account: &mut WalletAccount,
    original_psbt: &BitcoinPsbt,
    new_fee_rate_sat_per_vb: u64,
) -> Result<(BitcoinPsbt, u64, bool), String> {
    use bitcoin::hashes::Hash;

    if new_fee_rate_sat_per_vb == 0 {
        return Err("new fee rate must be at least 1 sat/vB".into());
    }
    let orig_tx = &original_psbt.unsigned_tx;
    if orig_tx.input.is_empty() || orig_tx.output.is_empty() {
        return Err("original PSBT has no inputs or outputs".into());
    }
    if !orig_tx.input.iter().any(|txin| txin.sequence.is_rbf()) {
        return Err("original PSBT does not signal BIP-125 RBF".into());
    }

    let secp = Secp256k1::verification_only();
    let input_format = account.scheme.script_format();

    let mut orig_in_total: u64 = 0;
    let mut orig_inputs_vbytes: u64 = 0;
    let mut any_witness_in = input_format != ScriptFormat::Legacy;
    let mut used_outpoints: HashSet<([u8; 32], u32)> = HashSet::new();
    let mut new_tx_ins: Vec<bitcoin::TxIn> = Vec::with_capacity(orig_tx.input.len());
    let mut new_psbt_ins: Vec<bitcoin::psbt::Input> = Vec::with_capacity(orig_tx.input.len());

    for (idx, txin) in orig_tx.input.iter().enumerate() {
        let txid_bytes = txin.previous_output.txid.to_byte_array();
        let vout = txin.previous_output.vout;
        used_outpoints.insert((txid_bytes, vout));

        let pin = original_psbt.inputs.get(idx).ok_or_else(|| format!("original PSBT input {idx} missing metadata"))?;
        let verified_original_parent = if let Some(ref nwtx) = pin.non_witness_utxo {
            let parent = Transaction::from_bitcoin_tx(nwtx).map_err(|e| format!("original PSBT input {idx} parent: {e}"))?;
            if parent.txid() != txid_bytes {
                return Err(format!("original PSBT input {idx} non_witness_utxo native ID mismatch"));
            }
            let out = nwtx.output.get(vout as usize).ok_or_else(|| format!("original PSBT input {idx} parent output index invalid"))?;
            if pin.witness_utxo.as_ref().is_some_and(|w| w != out) {
                return Err(format!("original PSBT input {idx} witness and non-witness output facts disagree"));
            }
            Some(out)
        } else { None };
        let spent_output = verified_original_parent.or(pin.witness_utxo.as_ref())
            .ok_or_else(|| format!("original PSBT input {idx} missing verified output facts"))?;
        if spent_output.script_pubkey.is_p2pkh() && verified_original_parent.is_none() {
            return Err(format!("original legacy PSBT input {idx} requires verified full parent"));
        }
        let spk_opt = Some(&spent_output.script_pubkey);
        let in_fmt = match spk_opt {
            Some(spk) if spk.is_p2tr() => ScriptFormat::Taproot,
            Some(spk) if spk.is_p2wsh() => ScriptFormat::P2wshMultisig,
            Some(spk) if spk.is_p2wpkh() => ScriptFormat::NativeSegwit,
            Some(spk) if spk.is_p2sh() => ScriptFormat::NestedSegwit,
            Some(spk) if spk.is_p2pkh() => ScriptFormat::Legacy,
            _ => input_format,
        };
        if in_fmt != ScriptFormat::Legacy {
            any_witness_in = true;
        }
        orig_inputs_vbytes = orig_inputs_vbytes
            .checked_add(in_fmt.input_vbytes())
            .ok_or_else(|| "vbytes overflow".to_string())?;

        let val = spent_output.value.to_sat();

        orig_in_total = orig_in_total
            .checked_add(val)
            .ok_or_else(|| "input value overflow".to_string())?;

        let mut cloned_in = txin.clone();
        // Preserve existing BIP-68 CSV relative timelock or RBF sequences (< 0xfffffffe).
        if cloned_in.sequence.0 >= 0xffff_fffe {
            cloned_in.sequence = bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME;
        }
        cloned_in.script_sig = ScriptBuf::new();
        cloned_in.witness = bitcoin::Witness::new();
        new_tx_ins.push(cloned_in);

        let mut cloned_pin = pin.clone();
        cloned_pin.partial_sigs.clear();
        cloned_pin.tap_key_sig = None;
        cloned_pin.tap_script_sigs.clear();
        cloned_pin.final_script_sig = None;
        cloned_pin.final_script_witness = None;
        new_psbt_ins.push(cloned_pin);
    }

    let mut orig_out_total: u64 = 0;
    for txout in &orig_tx.output {
        orig_out_total = orig_out_total
            .checked_add(txout.value.to_sat())
            .ok_or_else(|| "output value overflow".to_string())?;
    }

    // Identify at most ONE change output: prefer the last output whose PSBT derivation path
    // lies on the internal change branch (`.../1/*`). For `ImportedWif` (which has no BIP32
    // derivation metadata), fall back to the last output paying the account's own scriptPubKey
    // ONLY when there is more than one output (never cannibalizing a single-output self-transfer).
    let mut change_idx: Option<usize> = None;
    for (idx, pout) in original_psbt.outputs.iter().enumerate() {
        if psbt_output_is_change(pout) {
            change_idx = Some(idx);
        }
    }
    if change_idx.is_none()
        && account.keystore == KeystoreKind::ImportedWif
        && orig_tx.output.len() > 1
    {
        let wif_spk = account.derive_address(false, 0)?.script_pubkey;
        for (idx, txout) in orig_tx.output.iter().enumerate() {
            let pout = &original_psbt.outputs[idx];
            if pout.bip32_derivation.is_empty()
                && pout.tap_key_origins.is_empty()
                && txout.script_pubkey == wif_spk
            {
                change_idx = Some(idx);
            }
        }
    }

    let mut external_outputs: Vec<(bitcoin::TxOut, bitcoin::psbt::Output)> = Vec::new();
    let mut existing_change: Option<(bitcoin::TxOut, bitcoin::psbt::Output)> = None;
    for (idx, txout) in orig_tx.output.iter().enumerate() {
        let pout = original_psbt.outputs[idx].clone();
        if change_idx == Some(idx) {
            existing_change = Some((txout.clone(), pout));
        } else {
            external_outputs.push((txout.clone(), pout));
        }
    }

    let orig_fee = orig_in_total
        .checked_sub(orig_out_total)
        .ok_or_else(|| "original PSBT outputs exceed inputs".to_string())?;

    let mut external_out_total: u64 = 0;
    let mut external_out_vbytes: u64 = 0;
    for (txout, _) in &external_outputs {
        external_out_total = external_out_total
            .checked_add(txout.value.to_sat())
            .ok_or_else(|| "external output sum overflow".to_string())?;
        external_out_vbytes = external_out_vbytes
            .checked_add(output_vbytes_for_script_len(txout.script_pubkey.len()))
            .ok_or_else(|| "output vbytes overflow".to_string())?;
    }

    let (fresh_change_derived, fresh_global_xpubs, fresh_change_bip32, fresh_change_tap) =
        build_change_metadata(account, &secp)?;
    let change_spk_len = existing_change
        .as_ref()
        .map(|(o, _)| o.script_pubkey.len())
        .unwrap_or(fresh_change_derived.script_pubkey.len());
    let change_out_vbytes = output_vbytes_for_script_len(change_spk_len);

    let fixed_overhead: u64 = if any_witness_in { 11 } else { 10 };
    let vbytes_no_change = |n_ins: usize| -> Result<u64, String> {
        let extra_ins = n_ins.saturating_sub(orig_tx.input.len()) as u64;
        fixed_overhead
            .checked_add(orig_inputs_vbytes)
            .and_then(|v| v.checked_add(extra_ins.saturating_mul(input_format.input_vbytes())))
            .and_then(|v| v.checked_add(external_out_vbytes))
            .ok_or_else(|| "vbytes overflow".to_string())
    };
    let vbytes_with_change = |n_ins: usize| -> Result<u64, String> {
        vbytes_no_change(n_ins)?
            .checked_add(change_out_vbytes)
            .ok_or_else(|| "vbytes overflow".to_string())
    };

    let orig_est_vbytes = if existing_change.is_some() {
        vbytes_with_change(orig_tx.input.len())?
    } else {
        vbytes_no_change(orig_tx.input.len())?
    };
    let initial_target_fee = orig_est_vbytes
        .checked_mul(new_fee_rate_sat_per_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    if initial_target_fee <= orig_fee {
        return Err(format!(
            "new fee rate ({new_fee_rate_sat_per_vb} sat/vB -> {initial_target_fee} units) must strictly exceed original fee ({orig_fee} units)"
        ));
    }

    // Collect additional spendable non-frozen UTXOs in case current inputs cannot cover the higher fee.
    let mut extra_utxos: Vec<&DiscoveredUtxo> = account
        .utxo_cache
        .iter()
        .filter(|u| {
            if !u.availability_known || !u.spendable || account.is_outpoint_frozen(&u.txid, u.vout) {
                return false;
            }
            let Ok(raw) = hex::decode(&u.txid) else {
                return false;
            };
            let Ok(arr) = <[u8; 32]>::try_from(raw) else {
                return false;
            };
            !used_outpoints.contains(&(arr, u.vout))
        })
        .collect();
    extra_utxos.sort_by(|a, b| b.value.cmp(&a.value));

    let mut current_in_total = orig_in_total;
    let mut extra_iter = extra_utxos.into_iter();

    loop {
        let vsize_nc = vbytes_no_change(new_tx_ins.len())?;
        let req_fee_no_change = vsize_nc
            .checked_mul(new_fee_rate_sat_per_vb)
            .ok_or_else(|| "fee overflow".to_string())?;
        // BIP-125 Rule 4: replacement fee >= orig_fee + new_vsize (min incremental relay rate 1 sat/vB)
        let bip125_min_nc = orig_fee
            .checked_add(vsize_nc)
            .ok_or_else(|| "BIP-125 fee overflow".to_string())?;
        let min_required_fee = req_fee_no_change.max(bip125_min_nc);
        if current_in_total >= external_out_total.saturating_add(min_required_fee) {
            break;
        }
        let Some(u) = extra_iter.next() else {
            return Err(format!(
                "insufficient funds to bump fee to {new_fee_rate_sat_per_vb} sat/vB (need at least {} units total, have {current_in_total})",
                external_out_total.saturating_add(min_required_fee)
            ));
        };
        let desc = build_input_descriptor_for_utxo(account, u, &secp)?;
        let is_legacy_input =
            desc.script_format == ScriptFormat::Legacy || desc.script_pubkey.is_p2pkh();
        if is_legacy_input && desc.non_witness_tx.is_none() {
            return Err(format!(
                "extra Legacy P2PKH UTXO {}:{} missing required non_witness_utxo",
                u.txid, u.vout
            ));
        }
        new_tx_ins.push(bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(desc.txid),
                vout: desc.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        });
        let mut pin = bitcoin::psbt::Input {
            witness_utxo: if is_legacy_input {
                None
            } else {
                Some(bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(desc.value),
                    script_pubkey: desc.script_pubkey,
                })
            },
            non_witness_utxo: desc.non_witness_tx,
            redeem_script: desc.redeem_script,
            witness_script: desc.witness_script,
            tap_internal_key: desc.tap_internal_key,
            ..Default::default()
        };
        for (pk, origin) in desc.bip32_derivations {
            pin.bip32_derivation.insert(pk, origin);
        }
        for (xpk, origin) in desc.tap_key_origins {
            pin.tap_key_origins.insert(xpk, origin);
        }
        new_psbt_ins.push(pin);
        current_in_total = current_in_total
            .checked_add(u.value)
            .ok_or_else(|| "input sum overflow".to_string())?;
    }

    let vsize_wc = vbytes_with_change(new_tx_ins.len())?;
    let req_fee_with_change = vsize_wc
        .checked_mul(new_fee_rate_sat_per_vb)
        .ok_or_else(|| "fee overflow".to_string())?;
    let bip125_min_wc = orig_fee
        .checked_add(vsize_wc)
        .ok_or_else(|| "BIP-125 fee overflow".to_string())?;
    let effective_fee_wc = req_fee_with_change.max(bip125_min_wc);

    let mut new_tx_outs: Vec<bitcoin::TxOut> = Vec::with_capacity(external_outputs.len() + 1);
    let mut new_psbt_outs: Vec<bitcoin::psbt::Output> =
        Vec::with_capacity(external_outputs.len() + 1);
    for (txout, pout) in external_outputs {
        new_tx_outs.push(txout);
        new_psbt_outs.push(pout);
    }

    let (final_fee, final_vsize, change_index_advanced) = if current_in_total
        >= external_out_total
            .saturating_add(effective_fee_wc)
            .saturating_add(crate::utxo::DUST_LIMIT_UNITS)
        && (effective_fee_wc as u128) * (orig_est_vbytes as u128)
            > (orig_fee as u128) * (vsize_wc as u128)
    {
        let change_val = current_in_total - external_out_total - effective_fee_wc;
        if let Some((mut ch_txout, ch_pout)) = existing_change {
            ch_txout.value = bitcoin::Amount::from_sat(change_val);
            new_tx_outs.push(ch_txout);
            new_psbt_outs.push(ch_pout);
            (effective_fee_wc, vsize_wc, false)
        } else {
            new_tx_outs.push(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(change_val),
                script_pubkey: fresh_change_derived.script_pubkey,
            });
            let mut ch_pout = bitcoin::psbt::Output::default();
            if let Some((pk, origin)) = fresh_change_bip32 {
                ch_pout.bip32_derivation.insert(pk, origin);
            }
            if let Some((xpk, origin)) = fresh_change_tap {
                ch_pout.tap_internal_key = Some(xpk);
                ch_pout.tap_key_origins.insert(xpk, (Vec::new(), origin));
            }
            new_psbt_outs.push(ch_pout);
            let advanced = if account.keystore != KeystoreKind::ImportedWif {
                account.next_change_index = account
                    .next_change_index
                    .checked_add(1)
                    .ok_or_else(|| "change address index overflow".to_string())?;
                true
            } else {
                false
            };
            (effective_fee_wc, vsize_wc, advanced)
        }
    } else {
        let vsize_nc = vbytes_no_change(new_tx_ins.len())?;
        let actual_fee = current_in_total
            .checked_sub(external_out_total)
            .ok_or_else(|| "insufficient inputs for outputs".to_string())?;
        let bip125_min_nc = orig_fee
            .checked_add(vsize_nc)
            .ok_or_else(|| "BIP-125 fee overflow".to_string())?;
        if actual_fee < bip125_min_nc {
            return Err(format!(
                "replacement fee ({actual_fee} units) violates BIP-125 Rule 4 minimum ({bip125_min_nc} units)"
            ));
        }
        if (actual_fee as u128) * (orig_est_vbytes as u128)
            <= (orig_fee as u128) * (vsize_nc as u128)
        {
            return Err(format!(
                "replacement fee rate ({actual_fee}/{vsize_nc}) must strictly exceed original rate ({orig_fee}/{orig_est_vbytes})"
            ));
        }
        (actual_fee, vsize_nc, false)
    };

    // Assert output-sum & BIP-125 Rule 4 invariants to guarantee zero accidental fund burning.
    let new_out_total: u64 = new_tx_outs
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))
        .ok_or_else(|| "replacement output sum overflow".to_string())?;
    if new_out_total < external_out_total {
        return Err("RBF invariant violated: external outputs were reduced or dropped".into());
    }
    if current_in_total.checked_sub(new_out_total) != Some(final_fee) {
        return Err("RBF invariant violated: input/output fee mismatch".into());
    }
    if final_fee < orig_fee.saturating_add(final_vsize) {
        return Err(format!(
            "RBF invariant violated: replacement fee ({final_fee}) below BIP-125 Rule 4 minimum ({})",
            orig_fee.saturating_add(final_vsize)
        ));
    }
    if (final_fee as u128) * (orig_est_vbytes as u128)
        <= (orig_fee as u128) * (final_vsize as u128)
    {
        return Err("RBF invariant violated: replacement fee rate does not strictly exceed original rate".into());
    }
    debug_assert_eq!(current_in_total - new_out_total, final_fee);

    let unsigned_tx = BtcTransaction {
        version: orig_tx.version,
        lock_time: orig_tx.lock_time,
        input: new_tx_ins,
        output: new_tx_outs,
    };
    let mut psbt = BitcoinPsbt::from_unsigned_tx(unsigned_tx).map_err(|e| e.to_string())?;
    psbt.xpub = original_psbt.xpub.clone();
    for (xpub, origin) in fresh_global_xpubs {
        psbt.xpub.entry(xpub).or_insert(origin);
    }
    psbt.inputs = new_psbt_ins;
    psbt.outputs = new_psbt_outs;

    Ok((psbt, final_fee, change_index_advanced))
}

/// Sign a PSBT using `ledger_bitcoin_client::BitcoinClient` over ANY `Transport`
/// (works identically for `SoftwareLedgerDevice`, `SpeculosTransport`, or `HardwareHidTransport`!).
pub fn sign_psbt_with_ledger_client<T: ledger_bitcoin_client::client::Transport>(
    psbt: &mut BitcoinPsbt,
    account: &WalletAccount,
    client: &BitcoinClient<T>,
) -> Result<usize, String> {
    let policy = account.to_ledger_policy()?;
    let hmac = account.ledger_hmac_bytes()?;
    let yielded = client
        .sign_psbt(psbt, &policy, hmac.as_ref())
        .map_err(|e| format!("Ledger sign_psbt failed: {e}"))?;
    let mut applied = 0usize;
    for (idx, obj) in yielded {
        if let SignPsbtYieldedObject::Partial(ps) = obj {
            apply_partial_signature(psbt, idx, ps)
                .map_err(|e| format!("failed to apply partial signature at input {idx}: {e}"))?;
            applied += 1;
        }
    }
    Ok(applied)
}

// Verify ownership against the actual BIP-388 policy keys, not only the optional
// single-key metadata. A multisig signer owns its own origin/path/xpub, not all cosigners.
fn validate_software_policy_root(account: &WalletAccount, master: &Xpriv) -> Result<(), String> {
    let secp = Secp256k1::new();
    let master_fingerprint = master.fingerprint(&secp);
    let mut matched = false;
    for key in &account.policy_keys {
        let wpk = WalletPubKey::from_str(key).map_err(|e| format!("invalid account policy key: {e}"))?;
        let Some((fingerprint, path)) = wpk.source.as_ref() else { continue; };
        if *fingerprint != master_fingerprint {
            continue;
        }
        let mut child = master.derive_priv(&secp, path).map_err(|e| e.to_string())?;
        let actual_xpub = Xpub::from_priv(&secp, &child);
        child.private_key.non_secure_erase();
        std::hint::black_box(std::mem::replace(&mut child.chain_code, bitcoin::bip32::ChainCode::from([0u8; 32])));
        if actual_xpub != wpk.inner {
            return Err("stored policy key does not match this BIP39 root and path".into());
        }
        // Single-key metadata is redundant, but when present it must agree with the policy.
        if account.policy_keys.len() == 1 {
            if account.xpub.as_deref().is_some_and(|stored| stored != actual_xpub.to_string())
                || account.fingerprint.as_deref().is_some_and(|stored| stored != fingerprint.to_string())
            {
                return Err("stored HD account metadata does not match its wallet policy".into());
            }
            if let Some(stored_path) = account.derivation_path.as_deref() {
                let stored_path = DerivationPath::from_str(stored_path).map_err(|e| e.to_string())?;
                if &stored_path != path {
                    return Err("stored HD account path does not match its wallet policy".into());
                }
            }
        }
        matched = true;
    }
    if !matched {
        return Err("stored HD account contains no policy key belonging to this BIP39 root; recover into a fresh vault before signing".into());
    }
    Ok(())
}

/// Sign a PSBT using the appropriate signer for `account` (`SoftwareHd` runs through our
/// full Ledger APDU protocol `BitcoinClient<SoftwareLedgerDevice>`, `ImportedWif` uses raw key).
pub fn sign_psbt_for_account(
    psbt: &mut BitcoinPsbt,
    account: &WalletAccount,
    vault: &StandaloneVault,
    bip39_passphrase: &str,
) -> Result<usize, String> {
    match account.keystore {
        KeystoreKind::SoftwareHd => {
            let xprv = vault.master_xpriv(bip39_passphrase, account.network)?;
            validate_software_policy_root(account, &xprv)?;
            let dev = SoftwareLedgerDevice::from_xprv(xprv);
            let client = BitcoinClient::new(dev);
            sign_psbt_with_ledger_client(psbt, account, &client)
        }
        KeystoreKind::ImportedWif => {
            let pk_hex = account
                .imported_privkey_hex
                .as_deref()
                .ok_or("account missing imported private key")?;
            let pk: [u8; 32] = hex::decode(pk_hex)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "invalid private key length".to_string())?;
            sign_psbt_with_raw_key(psbt, &pk)
        }
        KeystoreKind::WatchOnly => Err(
            "watch-only account holds no private keys; export PSBT to a hardware or air-gapped signer"
                .into(),
        ),
        KeystoreKind::LedgerHardware => Err(
            "hardware account requires a connected Ledger device (use `ledger sign` or Speculos/HID)"
                .into(),
        ),
    }
}

/// Target transport selector for connecting to real Ledger devices or Speculos emulator.
#[derive(Debug, Clone)]
pub enum LedgerTarget {
    Speculos(SocketAddr),
    #[cfg(feature = "hardware-hid")]
    UsbHid,
}

pub fn ledger_device_info(target: &LedgerTarget) -> Result<Value, String> {
    match target {
        LedgerTarget::Speculos(addr) => {
            let client = BitcoinClient::new(SpeculosTransport::new(*addr));
            let (app, ver, flags) = client.get_version().map_err(|e| e.to_string())?;
            let fpr = client.get_master_fingerprint().map_err(|e| e.to_string())?;
            Ok(json!({
                "transport": format!("speculos:{addr}"),
                "app": app,
                "version": ver,
                "flags": hex::encode(flags),
                "master_fingerprint": fpr.to_string(),
            }))
        }
        #[cfg(feature = "hardware-hid")]
        LedgerTarget::UsbHid => {
            let transport = crate::ledger::transport::HardwareHidTransport::open()?;
            let client = BitcoinClient::new(transport);
            let (app, ver, flags) = client.get_version().map_err(|e| e.to_string())?;
            let fpr = client.get_master_fingerprint().map_err(|e| e.to_string())?;
            Ok(json!({
                "transport": "usb-hid",
                "app": app,
                "version": ver,
                "flags": hex::encode(flags),
                "master_fingerprint": fpr.to_string(),
            }))
        }
    }
}

pub fn ledger_import_hd_account(
    vault: &mut StandaloneVault,
    name: &str,
    scheme: AccountScheme,
    account_index: u32,
    network: Network,
    target: &LedgerTarget,
    register_on_device: bool,
) -> Result<WalletAccount, String> {
    match target {
        LedgerTarget::Speculos(addr) => {
            let client = BitcoinClient::new(SpeculosTransport::new(*addr));
            ledger_import_with_client(vault, name, scheme, account_index, network, &client, register_on_device)
        }
        #[cfg(feature = "hardware-hid")]
        LedgerTarget::UsbHid => {
            let transport = crate::ledger::transport::HardwareHidTransport::open()?;
            let client = BitcoinClient::new(transport);
            ledger_import_with_client(vault, name, scheme, account_index, network, &client, register_on_device)
        }
    }
}

fn ledger_import_with_client<T: ledger_bitcoin_client::client::Transport>(
    vault: &mut StandaloneVault,
    name: &str,
    scheme: AccountScheme,
    account_index: u32,
    network: Network,
    client: &BitcoinClient<T>,
    register_on_device: bool,
) -> Result<WalletAccount, String> {
    if vault.accounts.contains_key(name) {
        return Err(format!("account '{name}' already exists"));
    }
    let fpr = client.get_master_fingerprint().map_err(|e| e.to_string())?;
    let path_str = scheme.default_account_path(network, account_index);
    let path = DerivationPath::from_str(&path_str).map_err(|e| e.to_string())?;
    let xpub = client
        .get_extended_pubkey(&path, false)
        .map_err(|e| e.to_string())?;
    let path_no_m = path_str.strip_prefix("m/").unwrap_or(&path_str);
    let key_expr = format!("[{fpr}/{path_no_m}]{xpub}");
    let template = match scheme {
        AccountScheme::LegacyBip44 => "pkh(@0/**)".to_string(),
        AccountScheme::NestedSegwitBip49 => "sh(wpkh(@0/**))".to_string(),
        AccountScheme::NativeSegwitBip84 => "wpkh(@0/**)".to_string(),
        AccountScheme::TaprootBip86 => "tr(@0/**)".to_string(),
        _ => return Err("unsupported scheme for single-device Ledger import".into()),
    };

    let mut account = WalletAccount {
        name: name.to_string(),
        scheme,
        keystore: KeystoreKind::LedgerHardware,
        network,
        fingerprint: Some(fpr.to_string()),
        derivation_path: Some(path_str),
        xpub: Some(xpub.to_string()),
        policy_template: template,
        policy_keys: vec![key_expr],
        ledger_hmac_hex: None,
        next_receive_index: 0,
        next_change_index: 0,
        imported_privkey_hex: None,
        utxo_cache: Vec::new(),
        last_synced_height: 0,
        frozen_outpoints: BTreeSet::new(),
    };

    if register_on_device {
        let policy = account.to_ledger_policy()?;
        let (_id, hmac) = client.register_wallet(&policy).map_err(|e| e.to_string())?;
        account.ledger_hmac_hex = Some(hex::encode(hmac));
    }

    // Verify address 0 directly against device + paranoid_client!
    let policy = account.to_ledger_policy()?;
    let hmac = account.ledger_hmac_bytes()?;
    let btc_addr = client
        .get_wallet_address(&policy, hmac.as_ref(), false, 0, false)
        .map_err(|e| e.to_string())?;
    let coin_addr = convert_bitcoin_address_to_coin(&btc_addr, network)?;
    let local_addr = account.derive_address(false, 0)?.address;
    if coin_addr != local_addr {
        return Err(format!(
            "Ledger address mismatch: device={coin_addr}, local={local_addr}"
        ));
    }

    vault.accounts.insert(name.to_string(), account.clone());
    Ok(account)
}

pub fn ledger_sign_psbt(
    psbt: &mut BitcoinPsbt,
    account: &WalletAccount,
    target: &LedgerTarget,
) -> Result<usize, String> {
    match target {
        LedgerTarget::Speculos(addr) => {
            let client = BitcoinClient::new(SpeculosTransport::new(*addr));
            sign_psbt_with_ledger_client(psbt, account, &client)
        }
        #[cfg(feature = "hardware-hid")]
        LedgerTarget::UsbHid => {
            let transport = crate::ledger::transport::HardwareHidTransport::open()?;
            let client = BitcoinClient::new(transport);
            sign_psbt_with_ledger_client(psbt, account, &client)
        }
    }
}

/// Convert legacy `AddressType` to `AccountScheme`.
pub fn scheme_from_address_type(t: AddressType) -> AccountScheme {
    match t {
        AddressType::Legacy => AccountScheme::LegacyBip44,
        AddressType::Segwit => AccountScheme::NativeSegwitBip84,
        AddressType::Taproot => AccountScheme::TaprootBip86,
    }
}

/// Re-export PSBT helpers for external callers.
pub fn export_psbt_v0_and_v2(psbt: &BitcoinPsbt) -> Result<(String, String), String> {
    let v0 = psbt.to_string();
    let v2 = PsbtV2::from_bitcoin_psbt(psbt).map_err(|e| e.to_string())?;
    let v2_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, v2.serialize());
    Ok((v0, v2_b64))
}

pub fn reexport_psbt_tools_summary(psbt_str: &str, network: Network) -> Result<Value, String> {
    let psbt = parse_psbt_any(psbt_str)?;
    Ok(decode_psbt_json(&psbt, network))
}

pub fn combine_and_finalize_psbts(
    psbt_strs: &[String],
) -> Result<(BitcoinPsbt, Option<String>, Option<String>), String> {
    let mut parsed = Vec::with_capacity(psbt_strs.len());
    for s in psbt_strs {
        parsed.push(parse_psbt_any(s)?);
    }
    let mut combined = combine_psbts(&parsed)?;
    match finalize_psbt(&mut combined) {
        Ok(btc_tx) => {
            let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
            let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).map_err(|e| e.to_string())?;
            Ok((combined, Some(raw_hex), Some(coin_tx.txid_hex())))
        }
        Err(_) => Ok((combined, None, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_and_account_debug_redact_secrets() {
        let mut vault = StandaloneVault::default();
        let phrase = vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let priv_hex = "11".repeat(32);
        let acct = vault
            .import_wif_or_hex("wif-acct", &priv_hex, AccountScheme::NativeSegwitBip84, Network::Regtest)
            .unwrap();

        let acct_dbg = format!("{acct:?}");
        assert!(acct_dbg.contains("<redacted>"));
        assert!(!acct_dbg.contains(&priv_hex));

        let vault_dbg = format!("{vault:?}");
        assert!(vault_dbg.contains("<redacted>"));
        assert!(!vault_dbg.contains(&phrase));
        assert!(!vault_dbg.contains(&priv_hex));
    }

    #[test]
    fn derive_address_rejects_hardened_index_without_panicking() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let acct = vault
            .create_hd_account("main", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        assert!(acct.derive_address(false, 0x8000_0000).is_err());
        assert!(acct.derive_address(true, u32::MAX).is_err());
    }

    #[test]
    fn create_psbt_for_account_mut_advances_change_index() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("main", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let recv0 = acct.derive_address(false, 0).unwrap();
        let chg0 = acct.derive_address(true, 0).unwrap();
        let chg1 = acct.derive_address(true, 1).unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "22".repeat(32),
            vout: 0,
            value: 500_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: recv0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        assert_eq!(acct.next_change_index, 0);
        let (psbt1, _, change_used1) = create_psbt_for_account_mut(
            &mut acct,
            &recv0.address,
            100_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert!(change_used1);
        assert_eq!(acct.next_change_index, 1);
        assert_eq!(psbt1.unsigned_tx.output[1].script_pubkey, chg0.script_pubkey);

        let (psbt2, _, change_used2) = create_psbt_for_account_mut(
            &mut acct,
            &recv0.address,
            100_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert!(change_used2);
        assert_eq!(acct.next_change_index, 2);
        assert_eq!(psbt2.unsigned_tx.output[1].script_pubkey, chg1.script_pubkey);
    }

    #[test]
    fn ledger_import_rejects_duplicate_account_names() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Mainnet).unwrap();
        let xprv = vault.master_xpriv("", Network::Mainnet).unwrap();
        let dev = SoftwareLedgerDevice::from_xprv(xprv);
        let client = BitcoinClient::new(dev);

        ledger_import_with_client(
            &mut vault,
            "ledger-main",
            AccountScheme::NativeSegwitBip84,
            0,
            Network::Mainnet,
            &client,
            true,
        )
        .unwrap();

        let dup = ledger_import_with_client(
            &mut vault,
            "ledger-main",
            AccountScheme::NativeSegwitBip84,
            0,
            Network::Mainnet,
            &client,
            true,
        );
        assert!(dup.is_err());
        assert!(dup.unwrap_err().contains("already exists"));
    }

    #[cfg(unix)]
    #[test]
    fn vault_save_sets_0700_dir_and_0600_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "the-coin-vault-perms-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        vault.save(&dir, Some("passphrase123")).unwrap();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(StandaloneVault::vault_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn esplora_fee_estimate_parses_floats_and_fallbacks() {
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": 1.5})), 2);
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": 3.2})), 4);
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": 0.4})), 1);
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": 7})), 7);
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": 0.0})), 2);
        assert_eq!(parse_esplora_fee_estimate(&json!({"1": -2.5})), 2);
        assert_eq!(parse_esplora_fee_estimate(&json!({})), 2);
    }

    #[test]
    fn raw_parent_binding_rejects_mismatched_facts_and_preserves_legacy_signing_and_rbf() {
        let network = Network::Regtest;
        let mut vault = StandaloneVault::default();
        let mut account = vault.import_wif_or_hex("legacy fixture", &format!("{:064x}", 4),
            AccountScheme::LegacyBip44, network).unwrap();
        let own = account.derive_address(false, 0).unwrap();
        let parent = BtcTransaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(200_000),
                script_pubkey: own.script_pubkey.clone(),
            }],
        };
        let parent_native = Transaction::from_bitcoin_tx(&parent).unwrap();
        let entry = DiscoveredUtxo { txid:parent_native.txid_hex(),vout:0,value:200_000,height:1,
            confirmations:1,is_coinbase:false,spendable:true,availability_known:true,address:own.address.clone(),
            is_change:false,index:0,raw_tx_hex:Some(hex::encode(bitcoin::consensus::encode::serialize(&parent))) };
        let secp = Secp256k1::verification_only();
        assert!(build_input_descriptor_for_utxo(&account, &entry, &secp).is_ok());
        let mut bad = entry.clone();
        bad.value -= 1;
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());
        let mut bad = entry.clone(); bad.vout = 1;
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());
        let mut bad = entry.clone(); bad.txid = "99".repeat(32);
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());
        let mut bad = entry.clone(); bad.raw_tx_hex = Some("invalid".into());
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());
        let mut bad = entry.clone(); bad.raw_tx_hex = None;
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());
        let other = crate::wallet::Wallet::generate(None, AddressType::Segwit, network);
        let mut parent_wrong_script = parent.clone();
        parent_wrong_script.output[0].script_pubkey = crate::script::Script::from_address(&other.address, network).unwrap().to_bitcoin_script();
        let mut bad = entry.clone();
        bad.txid = Transaction::from_bitcoin_tx(&parent_wrong_script).unwrap().txid_hex();
        bad.raw_tx_hex = Some(hex::encode(bitcoin::consensus::encode::serialize(&parent_wrong_script)));
        assert!(build_input_descriptor_for_utxo(&account, &bad, &secp).is_err());

        account.utxo_cache.push(entry);
        let (mut original, fee, _) = create_batch_psbt_for_account_mut(&mut account,
            &[(other.address.clone(),50_000)],false,2,true,0,None,PickingStrategy::Merge,None).unwrap();
        assert!(sign_psbt_for_account(&mut original, &account, &vault, "").unwrap() > 0);
        let (_, bumped_fee, _) = create_rbf_bump_psbt_mut(&mut account, &original, 10).unwrap();
        assert!(bumped_fee > fee);
        let mut inconsistent = original.clone();
        let mut wrong = parent.output[0].clone();
        wrong.value = bitcoin::Amount::from_sat(199_999);
        inconsistent.inputs[0].witness_utxo = Some(wrong);
        assert!(create_rbf_bump_psbt_mut(&mut account, &inconsistent, 10).is_err());
    }

    #[test]
    fn legacy_explorer_rollout_validates_balances_and_never_guesses_reserved_outputs() {
        let addr = "fixture-address";
        let network = Network::Regtest;
        let arr = json!([
            {"txid":"11".repeat(32),"vout":0,"value":600,"is_coinbase":false,"spendable":true,
                "status":{"confirmed":true,"block_height":95}},
            {"txid":"22".repeat(32),"vout":2,"value":400,"is_coinbase":false,"spendable":true,
                "status":{"confirmed":true,"block_height":96}}
        ]);
        let mut balance = json!({
            "address":addr,"utxo_count":2,"total_units":1000,"spendable_units":1000,
            "immature_units":0,"available_units":1000,"pending_out_units":0,
            "utxos":[
                {"txid":"11".repeat(32),"vout":0,"value_units":600,"height":95,"is_coinbase":false,"mature":true},
                {"txid":"22".repeat(32),"vout":2,"value_units":400,"height":96,"is_coinbase":false,"mature":true}
            ]
        });
        assert!(legacy_confirmation_shape(&arr));
        let out = parse_legacy_explorer_utxos(arr.clone(), &balance, addr, network, 100).unwrap();
        assert_eq!(out[0].confirmations, 6);
        assert!(out.iter().all(|u| u.availability_known && u.spendable));
        balance["pending_out_units"] = json!(600);
        balance["available_units"] = json!(400);
        let restricted = parse_legacy_explorer_utxos(arr.clone(), &balance, addr, network, 100).unwrap();
        assert_eq!(restricted.iter().map(|u| u.value).sum::<u64>(), 1000);
        assert!(restricted.iter().all(|u| !u.availability_known && !u.spendable));
        assert!(parse_legacy_explorer_utxos(arr.clone(), &balance, "wrong address", network, 100).is_err());
        assert!(parse_legacy_explorer_utxos(arr.clone(), &balance, addr, network, 94).is_err());
        balance["available_units"] = json!(500);
        assert!(parse_legacy_explorer_utxos(arr.clone(), &balance, addr, network, 100).is_err());
        balance["available_units"] = json!(400);
        balance["utxos"][0]["value_units"] = json!(601);
        assert!(parse_legacy_explorer_utxos(arr, &balance, addr, network, 100).is_err());

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", network).unwrap();
        let mut account = vault.create_hd_account("fixture", AccountScheme::NativeSegwitBip84, 0, "", network).unwrap();
        let recv = account.derive_address(false, 0).unwrap().address;
        for u in restricted {
            account.utxo_cache.push(DiscoveredUtxo { txid:u.txid, vout:u.vout, value:u.value,
                height:u.height, confirmations:u.confirmations, is_coinbase:u.is_coinbase,
                spendable:u.spendable, availability_known:u.availability_known,
                address:recv.clone(), is_change:false,index:0,raw_tx_hex:None });
        }
        let cached = account.cached_balance();
        assert_eq!(cached.confirmed_units, 1000);
        assert_eq!(cached.spendable_units, 0);
        assert!(!cached.availability_complete);
        assert!(create_batch_psbt_for_account(&account, &[(recv,0)], true, 1, true, 0, None,
            PickingStrategy::Merge, None).is_err());
    }

    #[test]
    fn old_serialized_cache_defaults_to_unverified_availability_and_cannot_fund_payment() {
        let source = json!({"txid":"11".repeat(32),"vout":0,"value":600,"height":5,
            "confirmations":1,"is_coinbase":false,"spendable":true,"address":"fixture","is_change":false,"index":0});
        let entry: DiscoveredUtxo = serde_json::from_value(source).unwrap();
        assert!(!entry.availability_known);
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut account = vault.create_hd_account("fixture", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest).unwrap();
        let dest = account.derive_address(false,1).unwrap().address;
        account.utxo_cache.push(entry);
        let balance = account.cached_balance();
        assert_eq!(balance.confirmed_units, 600);
        assert_eq!(balance.spendable_units, 0);
        assert!(!balance.availability_complete);
        assert!(create_batch_psbt_for_account(&account, &[(dest,0)], true, 1, true, 0,None,
            PickingStrategy::Merge, None).is_err());
    }

    #[test]
    fn explorer_utxos_reject_missing_status_and_respect_reservation() {
        let mut entry = json!({
            "txid": "11".repeat(32), "vout": 1, "value": 500,
            "is_coinbase": false, "spendable": false,
            "status": {"confirmed": true, "block_height": 20, "confirmations": 10}
        });
        let result = parse_explorer_utxos(&json!([entry.clone()]), Network::Regtest).unwrap();
        assert!(!result[0].spendable);
        assert_eq!(result[0].confirmations, 10);
        entry["status"].as_object_mut().unwrap().remove("confirmations");
        assert!(parse_explorer_utxos(&json!([entry]), Network::Regtest).is_err());
        assert!(parse_explorer_utxos(&json!({"error":"unavailable"}), Network::Regtest).is_err());
    }

    #[test]
    fn software_policy_root_checks_cosigner_xpubs_and_rejects_stale_root() {
        let network = Network::Regtest;
        let mut vault_a = StandaloneVault::default();
        let mut vault_b = StandaloneVault::default();
        let mut unrelated = StandaloneVault::default();
        let a = vault_a.init_mnemonic(None, 12, "", network).unwrap();
        let b = vault_b.init_mnemonic(None, 12, "", network).unwrap();
        unrelated.init_mnemonic(None, 12, "", network).unwrap();
        let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
        let seed_a = mnemonic_to_seed_zeroizing(&a, "").unwrap();
        let seed_b = mnemonic_to_seed_zeroizing(&b, "").unwrap();
        let (fpr_a, xpub_a) = derive_account_xpub(&seed_a[..], &path, network).unwrap();
        let (fpr_b, xpub_b) = derive_account_xpub(&seed_b[..], &path, network).unwrap();
        let key_a = format!("[{fpr_a}/48'/1'/0'/2']{xpub_a}");
        let key_b = format!("[{fpr_b}/48'/1'/0'/2']{xpub_b}");
        let mut policy = vault_a.import_policy_account(
            "multisig", "wsh(sortedmulti(2,@0/**,@1/**))", vec![key_a.clone(), key_b.clone()],
            KeystoreKind::SoftwareHd, None, network,
        ).unwrap();
        let master_a = vault_a.master_xpriv("", network).unwrap();
        let master_b = vault_b.master_xpriv("", network).unwrap();
        let unrelated_master = unrelated.master_xpriv("", network).unwrap();
        assert!(policy.derivation_path.is_none() && policy.xpub.is_none());
        assert!(validate_software_policy_root(&policy, &master_a).is_ok());
        assert!(validate_software_policy_root(&policy, &master_b).is_ok());
        assert!(validate_software_policy_root(&policy, &unrelated_master).is_err());
        policy.policy_keys[0] = format!("[{fpr_a}/48'/1'/0'/2']{xpub_b}");
        assert!(validate_software_policy_root(&policy, &master_a).is_err());

        let mut single = vault_a.create_hd_account("single", AccountScheme::NativeSegwitBip84, 0, "", network).unwrap();
        assert!(validate_software_policy_root(&single, &master_a).is_ok());
        assert!(validate_software_policy_root(&single, &master_b).is_err());
        single.xpub = Some(xpub_b.to_string());
        assert!(validate_software_policy_root(&single, &master_a).is_err());
    }

    #[test]
    fn standalone_restore_does_not_replace_root_or_account() {
        let mut vault = StandaloneVault::default();
        let phrase = vault.init_mnemonic(None, 12, "first", Network::Regtest).unwrap();
        let acct = vault.create_hd_account("existing", AccountScheme::NativeSegwitBip84, 0, "first", Network::Regtest).unwrap();
        assert!(vault.init_mnemonic(Some(phrase.clone()), 12, "other", Network::Regtest).is_err());
        assert_eq!(vault.master_mnemonic.as_deref(), Some(phrase.as_str()));
        assert_eq!(vault.accounts["existing"].xpub, acct.xpub);
        assert!(vault.master_xpriv("other", Network::Regtest).is_err());
    }

    #[test]
    fn scantxoutset_parses_coinbase_maturity_and_reservations_fail_closed() {
        let network = Network::Testnet;
        let wallet = crate::wallet::Wallet::generate(None, AddressType::Segwit, network);
        let addr = &wallet.address;
        let script = hex::encode(wallet.script_pubkey().unwrap().to_bitcoin_script().as_bytes());
        let maturity = network.params().coinbase_maturity;
        let res = json!({
            "success": true, "height": maturity, "total_units": 10_000_100_000u64,
            "network":"Testnet","bestblock":"11".repeat(32),
            "unspents": [
                {"txid":"aa".repeat(32),"vout":0,"address":addr,"scriptPubKey":script,
                    "amount_units":5_000_000_000u64,"height":1,"coinbase":true,"confirmations":maturity,
                    "mature":true,"spendable":true,"availability_known":true},
                {"txid":"bb".repeat(32),"vout":0,"address":addr,"scriptPubKey":script,
                    "amount_units":5_000_000_000u64,"height":2,"coinbase":true,"confirmations":maturity-1,
                    "mature":false,"spendable":false,"availability_known":true},
                {"txid":"cc".repeat(32),"vout":1,"address":addr,"scriptPubKey":script,
                    "amount_units":100_000u64,"height":maturity,"coinbase":false,"confirmations":1,
                    "mature":true,"spendable":false,"availability_known":true}
            ]
        });
        let mut grouped = parse_scantxoutset_unspents_by_address(&res, network, &[addr]).unwrap();
        let utxos = grouped.remove(addr).unwrap();
        assert_eq!(utxos.len(), 3);
        assert!(utxos[0].is_coinbase && utxos[0].spendable && utxos[0].availability_known);
        assert!(utxos[1].is_coinbase && !utxos[1].spendable && utxos[1].availability_known);
        assert!(!utxos[2].is_coinbase && !utxos[2].spendable && utxos[2].availability_known);

        let mut legacy = res.clone();
        for entry in legacy["unspents"].as_array_mut().unwrap() {
            for field in ["coinbase","confirmations","mature","spendable","availability_known"] { entry.as_object_mut().unwrap().remove(field); }
        }
        let restricted = parse_scantxoutset_unspents_by_address(&legacy, network, &[addr]).unwrap().remove(addr).unwrap();
        assert!(restricted.iter().all(|u| !u.spendable && !u.availability_known));
        assert_eq!(restricted.iter().map(|u| u.value).sum::<u64>(), 10_000_100_000);
        let mut no_marker = res.clone();
        for entry in no_marker["unspents"].as_array_mut().unwrap() { entry.as_object_mut().unwrap().remove("availability_known"); }
        assert!(parse_scantxoutset_unspents_by_address(&no_marker, network, &[addr]).unwrap()[addr.as_str()].iter().all(|u| !u.spendable && !u.availability_known));
        let mut missing = res.clone();
        missing["unspents"][0].as_object_mut().unwrap().remove("coinbase");
        assert!(parse_scantxoutset_unspents_by_address(&missing, network, &[addr]).is_err());
        let mut inconsistent = res.clone();
        inconsistent["unspents"][1]["spendable"] = json!(true);
        assert!(parse_scantxoutset_unspents_by_address(&inconsistent, network, &[addr]).is_err());
        let mut bad = res.clone(); bad["success"] = json!(false);
        assert!(parse_scantxoutset_unspents_by_address(&bad, network, &[addr]).is_err());
        let mut bad = res.clone(); bad["total_units"] = json!(1);
        assert!(parse_scantxoutset_unspents_by_address(&bad, network, &[addr]).is_err());
        assert!(parse_scantxoutset_unspents_by_address(&res, network, &["wrong address"]).is_err());
        let mut duplicate = res.clone();
        duplicate["unspents"][1] = duplicate["unspents"][0].clone();
        assert!(parse_scantxoutset_unspents_by_address(&duplicate, network, &[addr]).is_err());
    }

    #[test]
    fn sync_account_single_pass_local_storage_finds_utxos_and_history() {
        let dir = std::env::temp_dir().join(format!(
            "the-coin-fast-sync-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("fast-sync", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let recv0 = acct.derive_address(false, 0).unwrap();
        let recv2 = acct.derive_address(false, 2).unwrap();

        let storage = Storage::new(&dir);
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        chain.mine_block(&recv0.address).unwrap();
        chain.mine_block(&recv2.address).unwrap();
        storage.save_chain(&chain).unwrap();

        let backend = ChainBackend::LocalStorage(storage);
        let bal = sync_account(&mut acct, &backend, 5).unwrap();

        assert_eq!(bal.utxo_count, 2);
        assert_eq!(bal.synced_height, 2);
        assert_eq!(acct.next_receive_index, 3);
        assert_eq!(acct.next_change_index, 0);
        assert!(acct.utxo_cache.iter().all(|u| u.is_coinbase));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_send_psbt_creates_multiple_outputs_and_change() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("batch", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let r0 = acct.derive_address(false, 0).unwrap();
        let r1 = acct.derive_address(false, 1).unwrap();
        let r2 = acct.derive_address(false, 2).unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "33".repeat(32),
            vout: 0,
            value: 500_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        let recipients = vec![(r1.address.clone(), 100_000), (r2.address.clone(), 150_000)];
        let (psbt, fee, change_used) = create_batch_psbt_for_account_mut(
            &mut acct,
            &recipients,
            false,
            3,
            true,
            0,
            None,
            PickingStrategy::Merge,
            None,
        )
        .unwrap();

        assert!(change_used);
        assert_eq!(acct.next_change_index, 1);
        assert_eq!(psbt.unsigned_tx.output.len(), 3);
        assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 100_000);
        assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 150_000);
        assert_eq!(
            psbt.unsigned_tx.output[2].value.to_sat(),
            500_000 - 250_000 - fee
        );
        assert!(fee > 0);
    }

    #[test]
    fn sweep_all_spends_all_non_frozen_utxos_and_rejects_dust() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("sweep", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let r0 = acct.derive_address(false, 0).unwrap();
        let r1 = acct.derive_address(false, 1).unwrap();
        let dest = acct.derive_address(false, 2).unwrap();

        let txid1 = "44".repeat(32);
        let txid2 = "55".repeat(32);
        acct.utxo_cache.push(DiscoveredUtxo {
            txid: txid1.clone(),
            vout: 0,
            value: 50_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });
        acct.utxo_cache.push(DiscoveredUtxo {
            txid: txid2.clone(),
            vout: 1,
            value: 30_000,
            height: 2,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r1.address.clone(),
            is_change: false,
            index: 1,
            raw_tx_hex: None,
        });

        let (psbt, fee, change_used) = create_batch_psbt_for_account_mut(
            &mut acct,
            &[(dest.address.clone(), 0)],
            true,
            2,
            true,
            0,
            None,
            PickingStrategy::CoinSelectBnb,
            None,
        )
        .unwrap();

        assert!(!change_used);
        assert_eq!(acct.next_change_index, 0);
        assert_eq!(psbt.unsigned_tx.input.len(), 2);
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
        assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 80_000 - fee);

        // Reject if fee leaves sweep output below dust (546 units)
        let dust_err = create_batch_psbt_for_account_mut(
            &mut acct,
            &[(dest.address.clone(), 0)],
            true,
            450, // ~178 vB * 450 = 80,100 > 80,000 or leaves < 546
            true,
            0,
            None,
            PickingStrategy::CoinSelectBnb,
            None,
        );
        assert!(dust_err.is_err());
    }

    #[test]
    fn utxo_freezing_and_manual_coin_control() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("cc", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let r0 = acct.derive_address(false, 0).unwrap();
        let dest = acct.derive_address(false, 1).unwrap();

        let tx1 = "66".repeat(32);
        let tx2 = "77".repeat(32);
        acct.utxo_cache.push(DiscoveredUtxo {
            txid: tx1.clone(),
            vout: 0,
            value: 200_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });
        acct.utxo_cache.push(DiscoveredUtxo {
            txid: tx2.clone(),
            vout: 0,
            value: 50_000,
            height: 2,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        let op1 = format!("{tx1}:0");
        let op2 = format!("{tx2}:0");
        assert!(acct.freeze_outpoint(&op1).unwrap());
        assert_eq!(acct.cached_balance().spendable_units, 50_000);
        assert_eq!(acct.cached_balance().confirmed_units, 250_000);

        // Sending 100,000 must fail because the 200,000 UTXO is frozen
        assert!(create_psbt_for_account_mut(
            &mut acct,
            &dest.address,
            100_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .is_err());

        // Selecting a frozen UTXO explicitly must also fail
        assert!(create_batch_psbt_for_account_mut(
            &mut acct,
            &[(dest.address.clone(), 10_000)],
            false,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
            Some(&[op1.clone()]),
        )
        .is_err());

        // Unfreeze op1, then use manual coin control to force spending only op2
        assert!(acct.unfreeze_outpoint(&op1).unwrap());
        let (psbt, _, _) = create_batch_psbt_for_account_mut(
            &mut acct,
            &[(dest.address.clone(), 20_000)],
            false,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
            Some(&[op2]),
        )
        .unwrap();
        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        use bitcoin::hashes::Hash;
        assert_eq!(
            hex::encode(psbt.unsigned_tx.input[0].previous_output.txid.to_byte_array()),
            tx2
        );
    }

    #[test]
    fn bip329_labels_export_import_roundtrip() {
        let mut vault = StandaloneVault::default();
        vault.set_label("addr", "coin1qexample", "Cold Storage").unwrap();
        vault.set_label("tx", &"ab".repeat(32), "Exchange withdrawal").unwrap();
        vault
            .set_label("output", &format!("{}:0", "cd".repeat(32)), "KYC coin \"do not mix\"")
            .unwrap();
        assert!(vault.set_label("invalid_kind", "foo", "bar").is_err());

        let jsonl = vault.export_bip329_jsonl();
        assert_eq!(jsonl.lines().count(), 3);

        let mut restored = StandaloneVault::default();
        let imported = restored.import_bip329_jsonl(&jsonl).unwrap();
        assert_eq!(imported, 3);
        assert_eq!(restored.labels, vault.labels);

        // Empty label clears entry
        restored.set_label("addr", "coin1qexample", "").unwrap();
        assert_eq!(restored.labels.len(), 2);
    }

    #[test]
    fn rbf_bump_lowers_change_adds_inputs_and_rejects_non_increasing_fee() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("rbf", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let r0 = acct.derive_address(false, 0).unwrap();
        let dest = acct.derive_address(false, 1).unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "88".repeat(32),
            vout: 0,
            value: 100_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });
        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "99".repeat(32),
            vout: 0,
            value: 200_000,
            height: 2,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: r0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        // 1. Create an RBF-enabled tx with change (uses 100,000 UTXO via Merge)
        let (orig_psbt, orig_fee, _) = create_psbt_for_account_mut(
            &mut acct,
            &dest.address,
            90_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert_eq!(orig_psbt.unsigned_tx.input.len(), 1);
        assert_eq!(orig_psbt.unsigned_tx.output.len(), 2);

        // Same or lower fee rate must be rejected
        assert!(create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 2).is_err());
        assert!(create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 1).is_err());

        // 2. Moderate bump: lowers change without adding inputs
        let (bumped1, fee1, _) = create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 10).unwrap();
        assert!(fee1 > orig_fee);
        assert_eq!(bumped1.unsigned_tx.input.len(), 1);
        assert!(bumped1.unsigned_tx.input.iter().all(|i| i.sequence.is_rbf()));
        assert_eq!(bumped1.unsigned_tx.output[0].value.to_sat(), 90_000);
        assert!(
            bumped1.unsigned_tx.output[1].value.to_sat()
                < orig_psbt.unsigned_tx.output[1].value.to_sat()
        );

        // 3. Large bump exceeding existing change: pulls in second UTXO from cache
        let (bumped2, fee2, _) = create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 100).unwrap();
        assert!(fee2 > fee1);
        assert_eq!(bumped2.unsigned_tx.input.len(), 2);
        assert!(bumped2.unsigned_tx.input.iter().all(|i| i.sequence.is_rbf()));
        assert_eq!(bumped2.unsigned_tx.output[0].value.to_sat(), 90_000);

        // 4. Non-RBF original PSBT must be rejected
        let (non_rbf_psbt, _, _) = create_psbt_for_account_mut(
            &mut acct,
            &dest.address,
            50_000,
            2,
            false,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert!(create_rbf_bump_psbt_mut(&mut acct, &non_rbf_psbt, 10).is_err());
    }

    #[test]
    fn vault_account_rename_and_delete() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        vault
            .create_hd_account("old", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        vault.rename_account("old", "new").unwrap();
        assert!(vault.accounts.get("old").is_none());
        assert_eq!(vault.accounts.get("new").unwrap().name, "new");

        let deleted = vault.delete_account("new").unwrap();
        assert_eq!(deleted.name, "new");
        assert!(vault.accounts.is_empty());
    }

    #[test]
    fn rbf_bump_self_transfer_preserves_internal_receive_output_and_burns_zero_funds() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("self-rbf", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let recv0 = acct.derive_address(false, 0).unwrap();
        let recv1 = acct.derive_address(false, 1).unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "aa".repeat(32),
            vout: 0,
            value: 500_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: recv0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        let (mut orig_psbt, orig_fee, change_used) = create_psbt_for_account_mut(
            &mut acct,
            &recv1.address,
            300_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert!(change_used);
        assert_eq!(orig_psbt.unsigned_tx.output.len(), 2);

        // Attach receive-chain BIP32 derivation metadata (.../0/1) to output 0 so BOTH outputs
        // are internal wallet outputs (self-transfer + change).
        let wpk = WalletPubKey::from_str(&acct.policy_keys[0]).unwrap();
        let (fpr, acct_path) = wpk.source.unwrap();
        let secp = Secp256k1::verification_only();
        let child = wpk
            .inner
            .derive_pub(
                &secp,
                &[
                    ChildNumber::from_normal_idx(0).unwrap(),
                    ChildNumber::from_normal_idx(1).unwrap(),
                ],
            )
            .unwrap();
        let mut full_steps = acct_path.into_iter().copied().collect::<Vec<_>>();
        full_steps.push(ChildNumber::from_normal_idx(0).unwrap());
        full_steps.push(ChildNumber::from_normal_idx(1).unwrap());
        orig_psbt.outputs[0]
            .bip32_derivation
            .insert(child.public_key, (fpr, DerivationPath::from(full_steps)));

        let (bumped, new_fee, _) = create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 10).unwrap();
        assert!(new_fee > orig_fee);
        // Both outputs MUST remain intact: 300_000 self-transfer + reduced change (zero funds burned).
        assert_eq!(bumped.unsigned_tx.output.len(), 2);
        assert_eq!(bumped.unsigned_tx.output[0].value.to_sat(), 300_000);
        assert_eq!(bumped.unsigned_tx.output[0].script_pubkey, recv1.script_pubkey);
        assert_eq!(
            bumped.unsigned_tx.output[1].value.to_sat(),
            500_000 - 300_000 - new_fee
        );
        assert!(bumped.unsigned_tx.output[1].value.to_sat() > 190_000);
    }

    #[test]
    fn rbf_bump_imported_wif_identifies_change_and_preserves_payment() {
        let mut vault = StandaloneVault::default();
        let priv_hex = "22".repeat(32);
        let mut acct = vault
            .import_wif_or_hex("wif-rbf", &priv_hex, AccountScheme::NativeSegwitBip84, Network::Regtest)
            .unwrap();
        let own = acct.derive_address(false, 0).unwrap();

        // External destination from another key
        let mut vault2 = StandaloneVault::default();
        let other = vault2
            .import_wif_or_hex("other", &"33".repeat(32), AccountScheme::NativeSegwitBip84, Network::Regtest)
            .unwrap()
            .derive_address(false, 0)
            .unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "bb".repeat(32),
            vout: 0,
            value: 200_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: own.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        let (orig_psbt, orig_fee, _) = create_psbt_for_account_mut(
            &mut acct,
            &other.address,
            100_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert_eq!(orig_psbt.unsigned_tx.output.len(), 2);

        let (bumped, new_fee, _) = create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 15).unwrap();
        assert!(new_fee > orig_fee);
        assert_eq!(bumped.unsigned_tx.output.len(), 2);
        assert_eq!(bumped.unsigned_tx.output[0].value.to_sat(), 100_000);
        assert_eq!(bumped.unsigned_tx.output[0].script_pubkey, other.script_pubkey);
        assert_eq!(bumped.unsigned_tx.output[1].script_pubkey, own.script_pubkey);
        assert_eq!(
            bumped.unsigned_tx.output[1].value.to_sat(),
            200_000 - 100_000 - new_fee
        );
    }

    #[test]
    fn rbf_bump_preserves_csv_relative_timelock_sequence() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("csv-rbf", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let recv0 = acct.derive_address(false, 0).unwrap();
        let dest = acct.derive_address(false, 1).unwrap();

        acct.utxo_cache.push(DiscoveredUtxo {
            txid: "cc".repeat(32),
            vout: 0,
            value: 200_000,
            height: 1,
            confirmations: 1,
            is_coinbase: false,
            availability_known: true,
            spendable: true,
            address: recv0.address.clone(),
            is_change: false,
            index: 0,
            raw_tx_hex: None,
        });

        let (mut orig_psbt, _, _) = create_psbt_for_account_mut(
            &mut acct,
            &dest.address,
            100_000,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
        )
        .unwrap();
        // Set a 144-block BIP-68 CSV relative timelock (which also signals RBF since < 0xfffffffe)
        let csv_seq = bitcoin::Sequence::from_height(144);
        orig_psbt.unsigned_tx.input[0].sequence = csv_seq;

        let (bumped, _, _) = create_rbf_bump_psbt_mut(&mut acct, &orig_psbt, 10).unwrap();
        assert_eq!(bumped.unsigned_tx.input[0].sequence, csv_seq);
    }

    #[test]
    fn utxos_from_chain_and_sync_overlay_mempool_spends_and_unconfirmed_outputs() {
        let dir = std::env::temp_dir().join(format!(
            "the-coin-mempool-overlay-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        let mut acct = vault
            .create_hd_account("mp-sync", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let recv0 = acct.derive_address(false, 0).unwrap();
        let recv1 = acct.derive_address(false, 1).unwrap();

        let storage = Storage::new(&dir);
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        // Mine coinbase to recv0, then mine enough blocks for coinbase maturity.
        chain.mine_block(&recv0.address).unwrap();
        let maturity = Network::Regtest.params().coinbase_maturity;
        let burn_addr = vault.create_hd_account("other-fixture", AccountScheme::NativeSegwitBip84, 1, "", Network::Regtest)
            .unwrap().derive_address(false, 0).unwrap().address;
        for _ in 0..maturity {
            chain.mine_block(&burn_addr).unwrap();
        }
        storage.save_chain(&chain).unwrap();

        let backend = ChainBackend::LocalStorage(storage.clone());
        sync_account(&mut acct, &backend, 5).unwrap();
        let cb_utxo = acct
            .utxo_cache
            .iter()
            .find(|u| u.address == recv0.address)
            .expect("coinbase UTXO for recv0")
            .clone();
        assert!(cb_utxo.spendable);
        assert!(cb_utxo.confirmations >= maturity);

        // Build, sign, finalize, and admit a mempool tx spending recv0's coinbase to recv1.
        let (mut psbt, _, _) = create_batch_psbt_for_account_mut(
            &mut acct,
            &[(recv1.address.clone(), 1_000_000)],
            false,
            2,
            true,
            0,
            None,
            PickingStrategy::Merge,
            Some(&[format!("{}:{}", cb_utxo.txid, cb_utxo.vout)]),
        )
        .unwrap();
        sign_psbt_for_account(&mut psbt, &acct, &vault, "").unwrap();
        let btc_tx = finalize_psbt(&mut psbt).unwrap();
        let tx = Transaction::from_bitcoin_tx(&btc_tx).unwrap();
        let mempool_txid = tx.txid_hex();
        let pending_payment_and_change: u64 = tx.outputs.iter().map(|o| o.value).sum();
        assert!(pending_payment_and_change < cb_utxo.value);
        chain.add_to_mempool(tx).unwrap();
        storage.save_chain(&chain).unwrap();

        // Keep the confirmed coinbase visible but reserved; unconfirmed outputs
        // remain independently spendable for CPFP.
        let (r0_utxos, r0_hist) = utxos_from_chain(&chain, &recv0.address).unwrap();
        assert_eq!(r0_utxos.len(), 1);
        assert_eq!(r0_utxos[0].value, cb_utxo.value);
        assert!(r0_utxos[0].confirmations > 0);
        assert!(!r0_utxos[0].spendable, "pending spend reserves the confirmed output");
        assert!(r0_hist);

        let (r1_utxos, r1_hist) = utxos_from_chain(&chain, &recv1.address).unwrap();
        assert_eq!(r1_utxos.len(), 1);
        assert_eq!(r1_utxos[0].txid, mempool_txid);
        assert_eq!(r1_utxos[0].value, 1_000_000);
        assert_eq!(r1_utxos[0].confirmations, 0);
        assert!(r1_hist);

        // sync_account via LocalChainIndex reflects the same reservation overlay.
        let balance = sync_account(&mut acct, &backend, 5).unwrap();
        let reserved = acct.utxo_cache.iter()
            .find(|u| u.txid == cb_utxo.txid && u.vout == cb_utxo.vout)
            .expect("reserved confirmed output remains visible");
        assert!(!reserved.spendable);
        assert_eq!(balance.confirmed_units, cb_utxo.value);
        assert_eq!(balance.spendable_units, pending_payment_and_change);
        assert_eq!(balance.immature_units, 0);
        let unconf = acct
            .utxo_cache
            .iter()
            .find(|u| u.txid == mempool_txid && u.address == recv1.address)
            .expect("unconfirmed mempool output surfaced");
        assert_eq!(unconf.confirmations, 0);
        assert!(unconf.spendable, "unconfirmed output remains eligible for CPFP");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_account_clears_stale_ledger_hmac_and_sync_prunes_spent_frozen_outpoints() {
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Regtest).unwrap();
        vault
            .create_hd_account("hw", AccountScheme::NativeSegwitBip84, 0, "", Network::Regtest)
            .unwrap();
        let acct = vault.resolve_account_mut("hw").unwrap();
        acct.keystore = KeystoreKind::LedgerHardware;
        acct.ledger_hmac_hex = Some("ab".repeat(32));

        vault.rename_account("hw", "hw-renamed").unwrap();
        assert!(vault
            .resolve_account("hw-renamed")
            .unwrap()
            .ledger_hmac_hex
            .is_none());

        // Freeze a non-existent (spent) outpoint, then sync against an empty chain -> must be pruned.
        let dir = std::env::temp_dir().join(format!(
            "the-coin-prune-frozen-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let storage = Storage::new(&dir);
        let chain = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&chain).unwrap();

        let acct_mut = vault.resolve_account_mut("hw-renamed").unwrap();
        let stale_op = format!("{}:0", "dd".repeat(32));
        acct_mut.freeze_outpoint(&stale_op).unwrap();
        assert!(acct_mut.frozen_outpoints.contains(&stale_op));

        sync_account(acct_mut, &ChainBackend::LocalStorage(storage), 2).unwrap();
        assert!(!acct_mut.frozen_outpoints.contains(&stale_op));

        let _ = fs::remove_dir_all(&dir);
    }
}
