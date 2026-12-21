//! Cryptographic primitives for The Coin:
//! - SHA-256, SHA-256d, HASH160 (RIPEMD160(SHA256))
//! - secp256k1 ECDSA (DER) + BIP340 Schnorr signatures (Taproot)
//! - Base58Check (P2PKH / P2SH) + Bech32 (SegWit v0 P2WPKH) + Bech32m (Taproot v1 P2TR)

use bech32::{segwit, Hrp};
use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use k256::schnorr::{
    signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner},
    Signature as SchnorrSignature, SigningKey as SchnorrSigningKey,
    VerifyingKey as SchnorrVerifyingKey,
};
use rand_core::OsRng;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::constants::Network;

pub type Hash256 = [u8; 32];
pub type Hash160 = [u8; 20];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid private key bytes")]
    InvalidPrivateKey,
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid address: {0}")]
    InvalidAddress(String),
}

/// Decoded address payload supporting Legacy P2PKH, P2SH, Native SegWit P2WPKH, and Taproot P2TR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodedAddress {
    P2pkh(Hash160),
    P2sh(Hash160),
    P2wpkh(Hash160),
    P2wsh(Hash256),
    P2tr(Hash256),
}

/// Address format selector for wallet generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AddressType {
    Legacy,
    #[default]
    Segwit,
    Taproot,
}

impl AddressType {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "legacy" | "p2pkh" => Ok(Self::Legacy),
            "segwit" | "bech32" | "p2wpkh" => Ok(Self::Segwit),
            "taproot" | "bech32m" | "p2tr" => Ok(Self::Taproot),
            other => Err(format!(
                "unknown address type '{other}' (expected legacy, segwit, or taproot)"
            )),
        }
    }
}

/// Single SHA-256 hash.
pub fn sha256(data: &[u8]) -> Hash256 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Double SHA-256 hash (`SHA256(SHA256(data))`).
pub fn sha256d(data: &[u8]) -> Hash256 {
    sha256(&sha256(data))
}

/// Bitcoin `HASH160`: `RIPEMD160(SHA256(data))`.
pub fn hash160(data: &[u8]) -> Hash160 {
    let sha = sha256(data);
    let mut ripemd = Ripemd160::new();
    ripemd.update(sha);
    ripemd.finalize().into()
}

/// BIP340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> Hash256 {
    let tag_hash = sha256(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// Encode a Base58Check address with the given version byte and 20-byte hash.
pub fn encode_base58check(version: u8, hash: &Hash160) -> String {
    let mut payload = Vec::with_capacity(25);
    payload.push(version);
    payload.extend_from_slice(hash);
    let checksum = &sha256d(&payload)[..4];
    payload.extend_from_slice(checksum);
    bs58::encode(payload).into_string()
}

/// Encode a legacy P2PKH address for `network`.
pub fn encode_p2pkh(pubkey_hash: &Hash160, network: Network) -> String {
    encode_base58check(network.params().p2pkh_version, pubkey_hash)
}

/// Encode a P2SH address for `network`.
pub fn encode_p2sh(script_hash: &Hash160, network: Network) -> String {
    encode_base58check(network.params().p2sh_version, script_hash)
}

/// Encode a Native SegWit v0 P2WPKH Bech32 address (e.g., `coin1q...` or `rcoin1q...`).
pub fn encode_p2wpkh(pubkey_hash: &Hash160, network: Network) -> Result<String, CryptoError> {
    let hrp = Hrp::parse(network.params().bech32_hrp)
        .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
    segwit::encode_v0(hrp, pubkey_hash).map_err(|e| CryptoError::InvalidAddress(e.to_string()))
}

/// Encode a Taproot v1 P2TR Bech32m address (e.g., `coin1p...` or `rcoin1p...`) from a 32-byte x-only pubkey.
pub fn encode_p2tr(xonly_pubkey: &Hash256, network: Network) -> Result<String, CryptoError> {
    let hrp = Hrp::parse(network.params().bech32_hrp)
        .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
    segwit::encode_v1(hrp, xonly_pubkey).map_err(|e| CryptoError::InvalidAddress(e.to_string()))
}

/// Decode any valid The Coin address (Legacy P2PKH, P2SH, SegWit v0 Bech32, or Taproot v1 Bech32m).
pub fn decode_address(address: &str, network: Network) -> Result<DecodedAddress, CryptoError> {
    let params = network.params();

    // Try Bech32 / Bech32m SegWit/Taproot first if it starts with the network HRP + '1'.
    let prefix = format!("{}1", params.bech32_hrp);
    if address.to_lowercase().starts_with(&prefix) {
        let (hrp, version, program) = segwit::decode(address)
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        if hrp.as_str() != params.bech32_hrp {
            return Err(CryptoError::InvalidAddress(format!(
                "wrong HRP '{}' for {:?}",
                hrp, network
            )));
        }
        return match (version.to_u8(), program.len()) {
            (0, 20) => {
                let mut h = [0u8; 20];
                h.copy_from_slice(&program);
                Ok(DecodedAddress::P2wpkh(h))
            }
            (0, 32) => Ok(DecodedAddress::P2wsh(program.try_into().unwrap())),
            (1, 32) => {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&program);
                Ok(DecodedAddress::P2tr(pk))
            }
            (v, len) => Err(CryptoError::InvalidAddress(format!(
                "unsupported witness v{v} program length {len}"
            ))),
        };
    }

    // Otherwise decode as Base58Check (P2PKH or P2SH).
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
    if bytes.len() != 25 {
        return Err(CryptoError::InvalidAddress(format!(
            "expected 25 decoded bytes, got {}",
            bytes.len()
        )));
    }
    let payload = &bytes[..21];
    let expected_checksum = &sha256d(payload)[..4];
    if &bytes[21..25] != expected_checksum {
        return Err(CryptoError::InvalidAddress("checksum mismatch".into()));
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes[1..21]);
    if bytes[0] == params.p2pkh_version {
        Ok(DecodedAddress::P2pkh(hash))
    } else if bytes[0] == params.p2sh_version {
        Ok(DecodedAddress::P2sh(hash))
    } else {
        Err(CryptoError::InvalidAddress(format!(
            "unexpected version byte 0x{:02x} for {:?}",
            bytes[0], network
        )))
    }
}

pub fn is_valid_address(address: &str, network: Network) -> bool {
    decode_address(address, network).is_ok()
}

/// Generate a fresh random 32-byte secp256k1 private key.
pub fn generate_private_key() -> [u8; 32] {
    let signing_key = EcdsaSigningKey::random(&mut OsRng);
    signing_key.to_bytes().into()
}

/// Derive the compressed 33-byte SEC1 public key from a 32-byte secp256k1 private key.
pub fn public_key_from_private(privkey: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    let signing_key =
        EcdsaSigningKey::from_slice(privkey).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let verifying_key = EcdsaVerifyingKey::from(&signing_key);
    Ok(verifying_key.to_encoded_point(true).as_bytes().to_vec())
}

/// Derive the 32-byte x-only public key (BIP340 / Taproot) from a 32-byte secp256k1 private key.
pub fn xonly_pubkey_from_private(privkey: &[u8; 32]) -> Result<Hash256, CryptoError> {
    let signing_key =
        SchnorrSigningKey::from_bytes(privkey).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let verifying_key = signing_key.verifying_key();
    let bytes = verifying_key.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Sign a 32-byte prehashed Bitcoin sighash (`SHA256d`) using libsecp256k1 ECDSA (strict low-S DER).
pub fn sign_ecdsa_prehash(privkey: &[u8; 32], digest: &Hash256) -> Result<Vec<u8>, CryptoError> {
    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
    let sk = bitcoin::secp256k1::SecretKey::from_slice(privkey)
        .map_err(|_| CryptoError::InvalidPrivateKey)?;
    let msg = bitcoin::secp256k1::Message::from_digest(*digest);
    let sig = secp.sign_ecdsa(&msg, &sk);
    Ok(sig.serialize_der().to_vec())
}

/// Sign a message using secp256k1 ECDSA and return a DER-encoded signature.
pub fn sign_ecdsa(privkey: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let signing_key =
        EcdsaSigningKey::from_slice(privkey).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let signature: EcdsaSignature = signing_key.sign(message);
    Ok(signature.to_der().as_bytes().to_vec())
}

/// Verify a DER-encoded secp256k1 ECDSA signature against a compressed public key and message.
pub fn verify_ecdsa(pubkey_bytes: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
    let Ok(verifying_key) = EcdsaVerifyingKey::from_sec1_bytes(pubkey_bytes) else {
        return false;
    };
    let Ok(signature) = EcdsaSignature::from_der(sig_der) else {
        return false;
    };
    verifying_key.verify(message, &signature).is_ok()
}

/// Sign a 32-byte prehashed sighash using BIP340 Schnorr (Taproot).
pub fn sign_schnorr(privkey: &[u8; 32], msg_hash: &Hash256) -> Result<Vec<u8>, CryptoError> {
    let signing_key =
        SchnorrSigningKey::from_bytes(privkey).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let sig: SchnorrSignature = signing_key
        .sign_prehash_with_rng(&mut OsRng, msg_hash)
        .map_err(|_| CryptoError::InvalidSignature)?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify a 64-byte BIP340 Schnorr signature against a 32-byte x-only public key and 32-byte sighash.
pub fn verify_schnorr(xonly_pubkey: &[u8], msg_hash: &Hash256, sig_bytes: &[u8]) -> bool {
    let Ok(verifying_key) = SchnorrVerifyingKey::from_bytes(xonly_pubkey) else {
        return false;
    };
    let Ok(signature) = SchnorrSignature::try_from(sig_bytes) else {
        return false;
    };
    verifying_key.verify_prehash(msg_hash, &signature).is_ok()
}

pub fn hash_to_hex(hash: &Hash256) -> String {
    hex::encode(hash)
}
