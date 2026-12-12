//! BIP39 Mnemonic Seed Phrases, BIP32 Hierarchical Deterministic (HD) Key Derivation,
//! and ChaCha20-Poly1305 Wallet Encryption at Rest.

use std::fmt;

use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305,
};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::PrimeField;
use k256::Scalar;
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{public_key_from_private, CryptoError};

type HmacSha512 = Hmac<Sha512>;

pub const HARDENED_OFFSET: u32 = 0x8000_0000;
const PBKDF2_ITERATIONS_V1: u32 = 100_000;
pub const PBKDF2_ITERATIONS_V2: u32 = 600_000;
const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
const VAULT_BLOB_VERSION_V2: u8 = 2;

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
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedPrivateKey {
    pub key: [u8; 32],
    pub chain_code: [u8; 32],
}

impl fmt::Debug for ExtendedPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedPrivateKey")
            .field("key", &"<redacted>")
            .field("chain_code", &"<redacted>")
            .finish()
    }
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
    let mut entropy = Zeroizing::new(vec![0u8; entropy_len]);
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| HdError::Mnemonic(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Derive a 64-byte BIP39 seed from a mnemonic phrase and optional passphrase.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<[u8; 64], HdError> {
    let seed = mnemonic_to_seed_zeroizing(phrase, passphrase)?;
    Ok(*seed)
}

/// Derive a zeroize-on-drop 64-byte BIP39 seed from a mnemonic phrase and optional passphrase.
pub fn mnemonic_to_seed_zeroizing(
    phrase: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 64]>, HdError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| HdError::Mnemonic(e.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_seed(passphrase)))
}

fn parse_valid_scalar(bytes: &[u8; 32], label: &str) -> Result<Scalar, HdError> {
    let opt: Option<Scalar> = Scalar::from_repr((*bytes).into()).into();
    let scalar =
        opt.ok_or_else(|| HdError::Derivation(format!("{label} >= secp256k1 curve order n")))?;
    if bool::from(scalar.is_zero()) {
        return Err(HdError::Derivation(format!("{label} == 0")));
    }
    Ok(scalar)
}

impl ExtendedPrivateKey {
    /// BIP32 Master Key generation from a 16..=64-byte seed (`HMAC-SHA512(key="Bitcoin seed", data=seed)`).
    pub fn from_seed(seed: &[u8]) -> Result<Self, HdError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(HdError::Derivation(format!(
                "BIP32 seed length must be between 16 and 64 bytes (got {})",
                seed.len()
            )));
        }
        let mut mac = <HmacSha512 as Mac>::new_from_slice(b"Bitcoin seed")
            .map_err(|e| HdError::Derivation(e.to_string()))?;
        mac.update(seed);
        let result = Zeroizing::new(mac.finalize().into_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        let mut chain_code = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&result[..32]);
        chain_code.copy_from_slice(&result[32..]);

        // BIP-32: reject master key if parse256(IL) == 0 or parse256(IL) >= n.
        let _ = parse_valid_scalar(&key, "master IL")?;

        Ok(Self {
            key: *key,
            chain_code: *chain_code,
        })
    }

    /// Derive a single child key (hardened if `index >= HARDENED_OFFSET`).
    pub fn derive_child(&self, index: u32) -> Result<Self, HdError> {
        let parent_scalar = parse_valid_scalar(&self.key, "parent key")?;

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

        let result = Zeroizing::new(mac.finalize().into_bytes());
        let mut il_bytes = Zeroizing::new([0u8; 32]);
        il_bytes.copy_from_slice(&result[..32]);

        // BIP-32: reject if parse256(IL) == 0 or parse256(IL) >= n (do NOT silently reduce mod n).
        let il_scalar = parse_valid_scalar(&il_bytes, "child IL")?;

        let child_scalar = il_scalar + parent_scalar;
        if bool::from(child_scalar.is_zero()) {
            return Err(HdError::Derivation("derived zero scalar".into()));
        }

        let child_bytes = Zeroizing::new(<[u8; 32]>::from(child_scalar.to_repr()));
        let mut chain_code = Zeroizing::new([0u8; 32]);
        chain_code.copy_from_slice(&result[32..]);
        Ok(Self {
            key: *child_bytes,
            chain_code: *chain_code,
        })
    }

    /// Derive a key along a BIP32 path such as `"m/84'/0'/0'/0/0"` or `"m/86'/0'/0'/0/0"`.
    pub fn derive_path(&self, path: &str) -> Result<Self, HdError> {
        if path.is_empty() {
            return Err(HdError::Derivation("empty derivation path".into()));
        }
        if path == "m" || path == "M" {
            return Ok(self.clone());
        }

        let mut segments = path.split('/').peekable();
        if matches!(segments.peek().copied(), Some("m") | Some("M")) {
            segments.next();
        }

        let mut current = self.clone();
        let mut count = 0usize;
        for segment in segments {
            if segment.is_empty() {
                return Err(HdError::Derivation(format!(
                    "empty segment in derivation path '{path}'"
                )));
            }
            let (num_str, hardened) = if let Some(stripped) = segment.strip_suffix('\'') {
                (stripped, true)
            } else if let Some(stripped) = segment.strip_suffix('h') {
                (stripped, true)
            } else if let Some(stripped) = segment.strip_suffix('H') {
                (stripped, true)
            } else {
                (segment, false)
            };
            if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HdError::Derivation(format!(
                    "invalid path segment '{segment}'"
                )));
            }
            let idx: u32 = num_str
                .parse()
                .map_err(|_| HdError::Derivation(format!("invalid path segment '{segment}'")))?;
            if idx >= HARDENED_OFFSET {
                return Err(HdError::Derivation(format!(
                    "path index {idx} in segment '{segment}' must be < 0x80000000"
                )));
            }
            let child_idx = if hardened {
                idx.checked_add(HARDENED_OFFSET)
                    .ok_or_else(|| HdError::Derivation("index overflow".into()))?
            } else {
                idx
            };
            current = current.derive_child(child_idx)?;
            count += 1;
        }
        if count == 0 {
            return Err(HdError::Derivation(format!(
                "derivation path '{path}' has no segments"
            )));
        }
        Ok(current)
    }
}

/// Encrypted envelope stored on disk when wallet encryption is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u32>,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

fn build_v2_aad(version: u8, iterations: u32, salt: &[u8], nonce: &[u8; 12]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18 + 1 + 4 + salt.len() + 12);
    aad.extend_from_slice(b"the-coin-vault-v2:");
    aad.push(version);
    aad.extend_from_slice(&iterations.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

/// Encrypt arbitrary plaintext bytes using PBKDF2-HMAC-SHA256 (600,000 iterations) + ChaCha20-Poly1305 AEAD
/// with version, iteration count, salt, and nonce authenticated as AAD.
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<EncryptedBlob, HdError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        PBKDF2_ITERATIONS_V2,
        &mut *key,
    );

    let aad = build_v2_aad(
        VAULT_BLOB_VERSION_V2,
        PBKDF2_ITERATIONS_V2,
        &salt,
        &nonce_bytes,
    );
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| HdError::Encryption(e.to_string()))?;

    Ok(EncryptedBlob {
        version: Some(VAULT_BLOB_VERSION_V2),
        iterations: Some(PBKDF2_ITERATIONS_V2),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

/// Decrypt an `EncryptedBlob` using the user's passphrase.
/// Supports both v2 blobs (600k iterations + AAD) and legacy v1 blobs (`version: None`, 100k iterations, empty AAD).
pub fn decrypt_with_passphrase(blob: &EncryptedBlob, passphrase: &str) -> Result<Vec<u8>, HdError> {
    let salt = hex::decode(&blob.salt_hex).map_err(|e| HdError::Encryption(e.to_string()))?;
    let nonce_bytes =
        hex::decode(&blob.nonce_hex).map_err(|e| HdError::Encryption(e.to_string()))?;
    let ciphertext =
        hex::decode(&blob.ciphertext_hex).map_err(|e| HdError::Encryption(e.to_string()))?;

    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| HdError::Encryption("invalid nonce length".into()))?;

    let (iterations, aad) = match blob.version {
        None | Some(1) => {
            let iters = blob.iterations.unwrap_or(PBKDF2_ITERATIONS_V1);
            if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
                return Err(HdError::Encryption(format!(
                    "invalid PBKDF2 iteration count {iters}"
                )));
            }
            (iters, Vec::new())
        }
        Some(VAULT_BLOB_VERSION_V2) => {
            let iters = blob.iterations.ok_or_else(|| {
                HdError::Encryption("missing PBKDF2 iterations in v2 encrypted blob".into())
            })?;
            if !(PBKDF2_ITERATIONS_V1..=MAX_PBKDF2_ITERATIONS).contains(&iters) {
                return Err(HdError::Encryption(format!(
                    "invalid v2 PBKDF2 iteration count {iters}"
                )));
            }
            let aad = build_v2_aad(VAULT_BLOB_VERSION_V2, iters, &salt, &nonce_arr);
            (iters, aad)
        }
        Some(other) => {
            return Err(HdError::Encryption(format!(
                "unsupported encrypted blob version {other}"
            )));
        }
    };

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, iterations, &mut *key);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce_arr).into(),
                Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                HdError::Encryption("decryption failed (wrong passphrase or corrupted data)".into())
            })?,
    );
    Ok(plaintext.to_vec())
}

/// Decrypt an `EncryptedBlob` into a zeroize-on-drop plaintext buffer.
pub fn decrypt_with_passphrase_zeroizing(
    blob: &EncryptedBlob,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    decrypt_with_passphrase(blob, passphrase).map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_seed_enforces_bip32_length_bounds() {
        assert!(ExtendedPrivateKey::from_seed(&[1u8; 15]).is_err());
        assert!(ExtendedPrivateKey::from_seed(&[1u8; 65]).is_err());
        assert!(ExtendedPrivateKey::from_seed(&[1u8; 16]).is_ok());
        assert!(ExtendedPrivateKey::from_seed(&[1u8; 64]).is_ok());
    }

    #[test]
    fn parse_valid_scalar_rejects_zero_and_gte_n() {
        let zero = [0u8; 32];
        assert!(parse_valid_scalar(&zero, "test").is_err());

        // secp256k1 curve order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        let n_bytes: [u8; 32] =
            hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
                .unwrap()
                .try_into()
                .unwrap();
        assert!(parse_valid_scalar(&n_bytes, "test").is_err());

        let gt_n = [0xffu8; 32];
        assert!(parse_valid_scalar(&gt_n, "test").is_err());

        let mut n_minus_1 = n_bytes;
        n_minus_1[31] -= 1;
        assert!(parse_valid_scalar(&n_minus_1, "test").is_ok());
    }

    #[test]
    fn derive_path_rejects_malformed_and_hardened_unhardened_overflow() {
        let master = ExtendedPrivateKey::from_seed(&[0x42u8; 32]).unwrap();
        assert!(master.derive_path("").is_err());
        assert!(master.derive_path("m/").is_err());
        assert!(master.derive_path("m//0").is_err());
        assert!(master.derive_path("/0").is_err());
        assert!(master.derive_path("m/0/").is_err());
        assert!(master.derive_path("m/+0").is_err());
        assert!(master.derive_path("m/2147483648").is_err()); // 0x8000_0000 unhardened
        assert!(master.derive_path("m/2147483648'").is_err()); // overflow
        assert!(master.derive_path("m").is_ok());
        assert!(master.derive_path("m/84'/0'/0'/0/0").is_ok());
    }

    #[test]
    fn extended_private_key_debug_is_redacted() {
        let master = ExtendedPrivateKey::from_seed(&[0x55u8; 32]).unwrap();
        let dbg = format!("{master:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&format!("{:?}", master.key)));
    }

    #[test]
    fn vault_encryption_v2_aad_and_v1_backward_compat() {
        let plaintext = b"top-secret-vault-data";
        let pass = "strong-test-passphrase";

        // v2 roundtrip
        let blob = encrypt_with_passphrase(plaintext, pass).unwrap();
        assert_eq!(blob.version, Some(2));
        assert_eq!(blob.iterations, Some(600_000));
        let dec = decrypt_with_passphrase(&blob, pass).unwrap();
        assert_eq!(dec, plaintext);

        // Tampering with iterations or version must fail AAD authentication
        let mut tampered_iters = blob.clone();
        tampered_iters.iterations = Some(100_000);
        assert!(decrypt_with_passphrase(&tampered_iters, pass).is_err());

        let mut tampered_ver = blob.clone();
        tampered_ver.version = None;
        assert!(decrypt_with_passphrase(&tampered_ver, pass).is_err());

        // Legacy v1 blob (version: None, 100k iterations, empty AAD) must still decrypt
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, 100_000, &mut key);
        let cipher = ChaCha20Poly1305::new(&key.into());
        let ct = cipher.encrypt((&nonce).into(), plaintext.as_ref()).unwrap();
        let v1_json = serde_json::json!({
            "salt_hex": hex::encode(salt),
            "nonce_hex": hex::encode(nonce),
            "ciphertext_hex": hex::encode(ct),
        });
        let v1_blob: EncryptedBlob = serde_json::from_value(v1_json).unwrap();
        assert_eq!(v1_blob.version, None);
        assert_eq!(v1_blob.iterations, None);
        let dec_v1 = decrypt_with_passphrase(&v1_blob, pass).unwrap();
        assert_eq!(dec_v1, plaintext);
    }
}
