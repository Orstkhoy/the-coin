//! Wallet & HD WalletStore supporting Legacy P2PKH, Native SegWit P2WPKH, Taproot P2TR,
//! BIP39 mnemonics, BIP32 derivation paths, and optional passphrase encryption.

use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::Secp256k1;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use crate::constants::Network;
use crate::crypto::{
    encode_p2pkh, encode_p2tr, encode_p2wpkh, generate_private_key, hash160,
    public_key_from_private, sign_ecdsa, sign_schnorr, xonly_pubkey_from_private, AddressType,
    CryptoError, Hash160, Hash256,
};
use crate::hd_wallet::{generate_mnemonic, mnemonic_to_seed, ExtendedPrivateKey, HdError};
use crate::script::Script;

/// Compute the BIP-341 key-path tweaked output private key and x-only public key
/// (empty TapTree / `merkle_root = None`).
fn bip341_tweaked_key_pair(privkey: &[u8; 32]) -> Result<(Zeroizing<[u8; 32]>, Hash256), CryptoError> {
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, privkey).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let tweaked = kp.tap_tweak(&secp, None);
    let tweaked_kp = tweaked.to_keypair();
    let xonly = tweaked_kp.x_only_public_key().0.serialize();
    let secret = Zeroizing::new(tweaked_kp.secret_bytes());
    Ok((secret, xonly))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Wallet {
    pub label: Option<String>,
    pub address: String,
    pub address_type: AddressType,
    pub network: Network,
    /// Optional BIP32 derivation path if derived from the HD master seed (e.g. `m/84'/0'/0'/0/0`).
    pub derivation_path: Option<String>,
    /// Hex-encoded 32-byte secp256k1 private key.
    pub private_key_hex: String,
    /// Hex-encoded 33-byte compressed SEC1 public key.
    pub public_key_hex: String,
    /// Hex-encoded 32-byte BIP340 x-only public key (BIP-341 tweaked output key for Taproot).
    pub xonly_pubkey_hex: String,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.private_key_hex.zeroize();
    }
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("label", &self.label)
            .field("address", &self.address)
            .field("address_type", &self.address_type)
            .field("network", &self.network)
            .field("derivation_path", &self.derivation_path)
            .field("private_key_hex", &"<redacted>")
            .field("public_key_hex", &self.public_key_hex)
            .field("xonly_pubkey_hex", &self.xonly_pubkey_hex)
            .finish()
    }
}

impl Wallet {
    /// Construct a wallet from a raw 32-byte private key, address type, and network.
    /// For `AddressType::Taproot`, derives the standard BIP-341 key-path tweaked output key
    /// (`TapTweak` with no script tree), matching `standalone_wallet.rs` and `mobile/core`.
    pub fn from_private_key(
        privkey: [u8; 32],
        label: Option<String>,
        address_type: AddressType,
        network: Network,
        derivation_path: Option<String>,
    ) -> Result<Self, CryptoError> {
        let privkey = Zeroizing::new(privkey);
        let pubkey = public_key_from_private(&privkey)?;
        let pkh = hash160(&pubkey);
        let xonly = if matches!(address_type, AddressType::Taproot) {
            let (_tweaked_sk, tweaked_xonly) = bip341_tweaked_key_pair(&privkey)?;
            tweaked_xonly
        } else {
            xonly_pubkey_from_private(&privkey)?
        };

        let address = match address_type {
            AddressType::Legacy => encode_p2pkh(&pkh, network),
            AddressType::Segwit => encode_p2wpkh(&pkh, network)?,
            AddressType::Taproot => encode_p2tr(&xonly, network)?,
        };

        Ok(Self {
            label,
            address,
            address_type,
            network,
            derivation_path,
            private_key_hex: hex::encode(&*privkey),
            public_key_hex: hex::encode(pubkey),
            xonly_pubkey_hex: hex::encode(xonly),
        })
    }

    /// Construct a legacy untweaked Taproot wallet solely for recovering pre-BIP-341
    /// `coin1p...` outputs during wallet discovery or key import.
    pub fn from_private_key_untweaked_taproot(
        privkey: [u8; 32],
        label: Option<String>,
        network: Network,
        derivation_path: Option<String>,
    ) -> Result<Self, CryptoError> {
        let privkey = Zeroizing::new(privkey);
        let pubkey = public_key_from_private(&privkey)?;
        let xonly = xonly_pubkey_from_private(&privkey)?;
        let address = encode_p2tr(&xonly, network)?;

        Ok(Self {
            label,
            address,
            address_type: AddressType::Taproot,
            network,
            derivation_path,
            private_key_hex: hex::encode(&*privkey),
            public_key_hex: hex::encode(pubkey),
            xonly_pubkey_hex: hex::encode(xonly),
        })
    }

    /// Generate a brand new random wallet.
    pub fn generate(label: Option<String>, address_type: AddressType, network: Network) -> Self {
        let privkey = generate_private_key();
        Self::from_private_key(privkey, label, address_type, network, None)
            .expect("generated key is valid")
    }

    pub fn private_key_bytes(&self) -> Result<[u8; 32], CryptoError> {
        let raw = Zeroizing::new(
            hex::decode(&self.private_key_hex).map_err(|_| CryptoError::InvalidPrivateKey)?,
        );
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(arr)
    }

    pub fn public_key_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        hex::decode(&self.public_key_hex).map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub fn pubkey_hash(&self) -> Result<Hash160, CryptoError> {
        Ok(hash160(&self.public_key_bytes()?))
    }

    pub fn xonly_pubkey_bytes(&self) -> Result<Hash256, CryptoError> {
        let raw =
            hex::decode(&self.xonly_pubkey_hex).map_err(|_| CryptoError::InvalidPublicKey)?;
        raw.try_into().map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub fn script_pubkey(&self) -> Result<Script, CryptoError> {
        match self.address_type {
            AddressType::Legacy => Ok(Script::p2pkh(self.pubkey_hash()?)),
            AddressType::Segwit => Ok(Script::p2wpkh(self.pubkey_hash()?)),
            AddressType::Taproot => Ok(Script::p2tr(self.xonly_pubkey_bytes()?)),
        }
    }

    pub fn sign_ecdsa(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let privkey = Zeroizing::new(self.private_key_bytes()?);
        sign_ecdsa(&privkey, message)
    }

    pub fn sign_ecdsa_prehash(&self, digest: &Hash256) -> Result<Vec<u8>, CryptoError> {
        let privkey = Zeroizing::new(self.private_key_bytes()?);
        crate::crypto::sign_ecdsa_prehash(&privkey, digest)
    }

    /// Sign a 32-byte digest with BIP-340 Schnorr.
    /// For `AddressType::Taproot`, tweaks the signing keypair with BIP-341 `TapTweak` when the
    /// wallet stores the tweaked output key; preserves legacy untweaked signing if the wallet's
    /// stored `xonly_pubkey_hex` matches the untweaked internal key.
    pub fn sign_schnorr(&self, msg_hash: &Hash256) -> Result<Vec<u8>, CryptoError> {
        let privkey = Zeroizing::new(self.private_key_bytes()?);
        if matches!(self.address_type, AddressType::Taproot) {
            let (tweaked_sk, tweaked_xonly) = bip341_tweaked_key_pair(&privkey)?;
            if let Ok(stored_xonly) = self.xonly_pubkey_bytes() {
                if stored_xonly == tweaked_xonly {
                    return sign_schnorr(&tweaked_sk, msg_hash);
                }
                if let Ok(untweaked_xonly) = xonly_pubkey_from_private(&privkey) {
                    if stored_xonly == untweaked_xonly {
                        return sign_schnorr(&privkey, msg_hash);
                    }
                }
            }
            return Err(CryptoError::InvalidPublicKey);
        }
        sign_schnorr(&privkey, msg_hash)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WalletStore {
    /// Optional BIP39 master mnemonic phrase for HD key derivation.
    pub hd_mnemonic: Option<String>,
    /// Optional BIP39 25th-word passphrase used alongside `hd_mnemonic`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hd_passphrase: String,
    /// Next BIP32 address index to derive.
    pub next_hd_index: u32,
    /// Map of Address -> Wallet.
    pub wallets: BTreeMap<String, Wallet>,
}

impl Drop for WalletStore {
    fn drop(&mut self) {
        if let Some(ref mut phrase) = self.hd_mnemonic {
            phrase.zeroize();
        }
        self.hd_mnemonic = None;
        self.hd_passphrase.zeroize();
    }
}

impl fmt::Debug for WalletStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletStore")
            .field(
                "hd_mnemonic",
                &self.hd_mnemonic.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "hd_passphrase",
                &if self.hd_passphrase.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("next_hd_index", &self.next_hd_index)
            .field("wallets", &self.wallets)
            .finish()
    }
}

impl WalletStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize (or restore) the HD wallet master seed from a 12/24-word BIP39 mnemonic
    /// with an empty BIP39 passphrase.
    pub fn init_hd_seed(
        &mut self,
        mnemonic: Option<String>,
        word_count: usize,
    ) -> Result<String, HdError> {
        self.init_hd_seed_with_passphrase(mnemonic, word_count, "")
    }

    /// Initialize (or restore) the HD wallet master seed from a 12/24-word BIP39 mnemonic
    /// and an optional BIP39 25th-word passphrase.
    pub fn init_hd_seed_with_passphrase(
        &mut self,
        mnemonic: Option<String>,
        word_count: usize,
        bip39_passphrase: &str,
    ) -> Result<String, HdError> {
        let phrase = match mnemonic {
            Some(p) => {
                // Validate phrase via mnemonic_to_seed.
                let _ = Zeroizing::new(mnemonic_to_seed(&p, bip39_passphrase)?);
                p
            }
            None => generate_mnemonic(word_count)?,
        };
        if let Some(existing) = self.hd_mnemonic.as_deref() {
            if existing.split_whitespace().eq(phrase.split_whitespace())
                && self.hd_passphrase == bip39_passphrase
            {
                return Ok(existing.to_string());
            }
            return Err(HdError::Mnemonic(
                "an HD root already exists; restore a different seed or passphrase in a fresh data directory".into(),
            ));
        }
        self.hd_passphrase.zeroize();
        self.hd_mnemonic = Some(phrase.clone());
        self.hd_passphrase = bip39_passphrase.to_string();
        Ok(phrase)
    }

    /// Derive the next HD wallet from the BIP39 master seed using BIP44/84/86 standard paths.
    pub fn derive_next_hd_wallet(
        &mut self,
        label: Option<String>,
        address_type: AddressType,
        network: Network,
    ) -> Result<Wallet, HdError> {
        let phrase = self.hd_mnemonic.as_deref().ok_or_else(|| {
            HdError::Mnemonic("no HD mnemonic initialized — run `wallet init-hd` first".into())
        })?;
        let seed = Zeroizing::new(mnemonic_to_seed(phrase, &self.hd_passphrase)?);
        let master = ExtendedPrivateKey::from_seed(&*seed)?;

        let purpose = match address_type {
            AddressType::Legacy => 44,
            AddressType::Segwit => 84,
            AddressType::Taproot => 86,
        };
        let coin_type = match network {
            Network::Mainnet => 0,
            Network::Testnet | Network::Regtest => 1,
        };
        let index = self.next_hd_index;
        let path = format!("m/{purpose}'/{coin_type}'/0'/0/{index}");
        let child = master.derive_path(&path)?;

        let wallet = Wallet::from_private_key(
            child.key,
            label,
            address_type,
            network,
            Some(path),
        )?;
        self.next_hd_index += 1;
        self.wallets.insert(wallet.address.clone(), wallet.clone());
        Ok(wallet)
    }

    /// Create a new wallet, propagating HD derivation errors instead of silently falling back
    /// to an unrecoverable random non-HD key when an HD mnemonic is initialized.
    pub fn try_create_wallet(
        &mut self,
        label: Option<String>,
        address_type: AddressType,
        network: Network,
    ) -> Result<&Wallet, String> {
        let addr = if self.hd_mnemonic.is_some() {
            let w = self
                .derive_next_hd_wallet(label, address_type, network)
                .map_err(|e| format!("HD wallet derivation failed: {e}"))?;
            w.address.clone()
        } else {
            let wallet = Wallet::generate(label, address_type, network);
            let addr = wallet.address.clone();
            self.wallets.insert(addr.clone(), wallet);
            addr
        };
        self.wallets
            .get(&addr)
            .ok_or_else(|| "newly created wallet missing from store".to_string())
    }

    /// Create a new wallet (derives from HD seed if initialized, otherwise generates a random key).
    /// Fails loudly if HD derivation fails rather than silently creating an unrecoverable non-HD key.
    pub fn create_wallet(
        &mut self,
        label: Option<String>,
        address_type: AddressType,
        network: Network,
    ) -> Wallet {
        self.try_create_wallet(label, address_type, network)
            .expect("wallet creation failed: HD derivation error")
            .clone()
    }

    /// Import an existing raw 32-byte hex private key (e.g., generated offline in browser) into the store.
    pub fn import_private_key_hex(
        &mut self,
        privkey_hex: &str,
        label: Option<String>,
        address_type: AddressType,
        network: Network,
    ) -> Result<Wallet, CryptoError> {
        let raw = Zeroizing::new(
            hex::decode(privkey_hex.trim()).map_err(|_| CryptoError::InvalidPrivateKey)?,
        );
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let wallet =
            Wallet::from_private_key(arr, label, address_type, network, Some("imported".into()))?;
        self.wallets.insert(wallet.address.clone(), wallet.clone());
        Ok(wallet)
    }

    pub fn get(&self, address: &str) -> Option<&Wallet> {
        self.wallets.get(address)
    }

    /// Look up a wallet by either its exact address or its human-friendly label.
    pub fn resolve(&self, address_or_label: &str) -> Option<&Wallet> {
        if let Some(w) = self.wallets.get(address_or_label) {
            return Some(w);
        }
        self.wallets
            .values()
            .find(|w| w.label.as_deref() == Some(address_or_label))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_schnorr;

    #[test]
    fn wallet_and_store_debug_redact_secrets() {
        let mut store = WalletStore::new();
        let phrase = store
            .init_hd_seed_with_passphrase(None, 12, "my-secret-25th-word")
            .unwrap();
        let w = store
            .derive_next_hd_wallet(Some("alice".into()), AddressType::Segwit, Network::Regtest)
            .unwrap();
        let w_dbg = format!("{w:?}");
        assert!(w_dbg.contains("<redacted>"));
        assert!(!w_dbg.contains(&w.private_key_hex));

        let s_dbg = format!("{store:?}");
        assert!(s_dbg.contains("<redacted>"));
        assert!(!s_dbg.contains(&phrase));
        assert!(!s_dbg.contains("my-secret-25th-word"));
        assert!(!s_dbg.contains(&w.private_key_hex));
    }

    #[test]
    fn try_create_wallet_propagates_hd_error_instead_of_falling_back() {
        let mut store = WalletStore::new();
        store.hd_mnemonic = Some("not a valid bip39 mnemonic phrase".into());
        let err = store.try_create_wallet(Some("bad".into()), AddressType::Segwit, Network::Regtest);
        assert!(err.is_err());
        assert!(store.wallets.is_empty());
    }

    #[test]
    fn taproot_wallet_uses_bip341_tweaked_key_and_signs_validly() {
        let mut privkey = [0u8; 32];
        privkey[31] = 1;
        let w = Wallet::from_private_key(
            privkey,
            Some("tr".into()),
            AddressType::Taproot,
            Network::Mainnet,
            None,
        )
        .unwrap();

        let untweaked = xonly_pubkey_from_private(&privkey).unwrap();
        let (_tweaked_sk, tweaked_xonly) = bip341_tweaked_key_pair(&privkey).unwrap();
        assert_ne!(w.xonly_pubkey_bytes().unwrap(), untweaked);
        assert_eq!(w.xonly_pubkey_bytes().unwrap(), tweaked_xonly);

        let digest = [0x42u8; 32];
        let sig = w.sign_schnorr(&digest).unwrap();
        assert!(verify_schnorr(&w.xonly_pubkey_bytes().unwrap(), &digest, &sig));

        // Legacy untweaked Taproot wallet also signs validly with its stored untweaked key.
        let legacy_w =
            Wallet::from_private_key_untweaked_taproot(privkey, None, Network::Mainnet, None)
                .unwrap();
        assert_eq!(legacy_w.xonly_pubkey_bytes().unwrap(), untweaked);
        let legacy_sig = legacy_w.sign_schnorr(&digest).unwrap();
        assert!(verify_schnorr(&untweaked, &digest, &legacy_sig));
    }

    #[test]
    fn hd_restore_refuses_different_root_and_keeps_independent_keys_and_index() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut store = WalletStore::new();
        let loose = store.try_create_wallet(None, AddressType::Segwit, Network::Regtest)
            .unwrap().address.clone();
        store.init_hd_seed_with_passphrase(Some(phrase.into()), 12, "first").unwrap();
        let hd = store.derive_next_hd_wallet(None, AddressType::Taproot, Network::Regtest)
            .unwrap().address.clone();
        assert!(store.init_hd_seed_with_passphrase(Some(phrase.into()), 12, "other").is_err());
        assert!(store.init_hd_seed(None, 12).is_err());
        assert_eq!(store.hd_passphrase, "first");
        assert_eq!(store.next_hd_index, 1);
        assert!(store.wallets.contains_key(&loose) && store.wallets.contains_key(&hd));
        assert_eq!(store.init_hd_seed_with_passphrase(Some(phrase.into()), 12, "first").unwrap(), phrase);
        assert_eq!(store.next_hd_index, 1);
    }

    #[test]
    fn hd_passphrase_changes_derived_addresses() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut s1 = WalletStore::new();
        s1.init_hd_seed(Some(phrase.into()), 12).unwrap();
        let w1 = s1
            .derive_next_hd_wallet(None, AddressType::Taproot, Network::Mainnet)
            .unwrap();

        let mut s2 = WalletStore::new();
        s2.init_hd_seed_with_passphrase(Some(phrase.into()), 12, "TREZOR")
            .unwrap();
        let w2 = s2
            .derive_next_hd_wallet(None, AddressType::Taproot, Network::Mainnet)
            .unwrap();

        assert_ne!(w1.address, w2.address);
    }
}
