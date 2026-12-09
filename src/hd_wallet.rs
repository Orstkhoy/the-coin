//! BIP39 Mnemonic Seed Phrases, BIP32 Hierarchical Deterministic (HD) Key Derivation,
//! and ChaCha20-Poly1305 Wallet Encryption at Rest.

use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::PrimeField;
use k256::{Scalar, U256 as K256U256};
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use thiserror::Error;

use crate::crypto::{public_key_from_private, CryptoError};

type HmacSha512 = Hmac<Sha512>;

pub const HARDENED_OFFSET: u32 = 0x8000_0000;
const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Error)]
pub enum HdError {
    #[error("BIP39 mnemonic error: {0}")]
    Mnemonic(String),
    #[error("BIP32 derivation error: {0}")]
    Derivation(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("wallet encryption/decryption error: {0}")]
    Encryption(String),
}

/// A BIP32 Extended Private Key (private key + 32-byte chain code).
#[derive(Debug, Clone)]
pub struct ExtendedPrivateKey {
    pub key: [u8; 32],
    pub chain_code: [u8; 32],
}

/// Generate a fresh BIP39 mnemonic phrase (12 words = 128 bits entropy, 24 words = 256 bits).
pub fn generate_mnemonic(word_count: usize) -> Result<String, HdError> {
    let entropy_len = match word_count {
        12 => 16,
        24 => 32,
        other => {
            return Err(HdError::Mnemonic(format!(
                "unsupported word count {other} (use 12 or 24)"
            )))
        }
    };
    let mut entropy = vec![0u8; entropy_len];
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| HdError::Mnemonic(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Derive a 64-byte BIP39 seed from a mnemonic phrase and optional passphrase.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<[u8; 64], HdError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| HdError::Mnemonic(e.to_string()))?;
    Ok(mnemonic.to_seed(passphrase))
}

impl ExtendedPrivateKey {
    /// BIP32 Master Key generation from a 64-byte seed (`HMAC-SHA512(key="Bitcoin seed", data=seed)`).
    pub fn from_seed(seed: &[u8]) -> Result<Self, HdError> {
        let mut mac = <HmacSha512 as Mac>::new_from_slice(b"Bitcoin seed")
            .map_err(|e| HdError::Derivation(e.to_string()))?;
        mac.update(seed);
        let result = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&result[..32]);
        chain_code.copy_from_slice(&result[32..]);
        Ok(Self { key, chain_code })
    }

    /// Derive a single child key (hardened if `index >= HARDENED_OFFSET`).
    pub fn derive_child(&self, index: u32) -> Result<Self, HdError> {
        let mut mac = <HmacSha512 as Mac>::new_from_slice(&self.chain_code)
            .map_err(|e| HdError::Derivation(e.to_string()))?;

        if index >= HARDENED_OFFSET {
            mac.update(&[0x00]);
            mac.update(&self.key);
        } else {
            let pubkey = public_key_from_private(&self.key)?;
            mac.update(&pubkey);
        }
        mac.update(&index.to_be_bytes());

        let result = mac.finalize().into_bytes();
        let il = K256U256::from_be_slice(&result[..32]);
        let parent_scalar = K256U256::from_be_slice(&self.key);

        let child_scalar =
            <Scalar as Reduce<K256U256>>::reduce(il) + <Scalar as Reduce<K256U256>>::reduce(parent_scalar);
        if bool::from(child_scalar.is_zero()) {
            return Err(HdError::Derivation("derived zero scalar".into()));
        }

        let child_bytes: [u8; 32] = child_scalar.to_repr().into();
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&result[32..]);
        Ok(Self {
            key: child_bytes,
            chain_code,
        })
    }

    /// Derive a key along a BIP32 path such as `"m/84'/0'/0'/0/0"` or `"m/86'/0'/0'/0/0"`.
    pub fn derive_path(&self, path: &str) -> Result<Self, HdError> {
        let mut current = self.clone();
        for segment in path.split('/') {
            if segment.is_empty() || segment == "m" || segment == "M" {
                continue;
            }
            let (num_str, hardened) = if let Some(stripped) = segment.strip_suffix('\'') {
                (stripped, true)
            } else if let Some(stripped) = segment.strip_suffix('h') {
                (stripped, true)
            } else {
                (segment, false)
            };
            let idx: u32 = num_str
                .parse()
                .map_err(|_| HdError::Derivation(format!("invalid path segment '{segment}'")))?;
            let child_idx = if hardened {
                idx.checked_add(HARDENED_OFFSET)
                    .ok_or_else(|| HdError::Derivation("index overflow".into()))?
            } else {
                idx
            };
            current = current.derive_child(child_idx)?;
        }
        Ok(current)
    }
}

/// Encrypted envelope stored on disk when wallet encryption is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

/// Encrypt arbitrary plaintext bytes using PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD.
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<EncryptedBlob, HdError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);

    let cipher = ChaCha20Poly1305::new(&key.into());
    let ciphertext = cipher
        .encrypt((&nonce_bytes).into(), plaintext)
        .map_err(|e| HdError::Encryption(e.to_string()))?;

    Ok(EncryptedBlob {
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

/// Decrypt an `EncryptedBlob` using the user's passphrase.
pub fn decrypt_with_passphrase(blob: &EncryptedBlob, passphrase: &str) -> Result<Vec<u8>, HdError> {
    let salt = hex::decode(&blob.salt_hex).map_err(|e| HdError::Encryption(e.to_string()))?;
    let nonce_bytes =
        hex::decode(&blob.nonce_hex).map_err(|e| HdError::Encryption(e.to_string()))?;
    let ciphertext =
        hex::decode(&blob.ciphertext_hex).map_err(|e| HdError::Encryption(e.to_string()))?;

    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| HdError::Encryption("invalid nonce length".into()))?;

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);

    let cipher = ChaCha20Poly1305::new(&key.into());
    cipher
        .decrypt((&nonce_arr).into(), ciphertext.as_ref())
        .map_err(|_| HdError::Encryption("decryption failed (wrong passphrase or corrupted data)".into()))
}
