//! Network parameter bridge between The Coin (COIN) and standard Bitcoin / LedgerHQ ecosystems.
//!
//! Modeled after `LedgerHQ/ledger-live/libs/coin-modules/coin-bitcoin/src/networks.ts` and
//! `LedgerHQ/vanadium/apps/bitcoin/common/src/network.rs`.
//!
//! Enables standard `bitcoin::{ScriptBuf, Address, Transaction, bip32::Xpub}` and BIP-388
//! `WalletPolicy` values to convert seamlessly into The Coin native addresses (`C...`, `P...`,
//! `coin1q...`, `coin1p...`, `tcoin1...`, `rcoin1...`) and exports a machine-readable currency
//! specification for external wallets (Ledger Live, Sparrow, Electrum, BitcoinJS).

use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
    hashes::{hash160, Hash},
    opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160},
    script::PushBytesBuf,
    Network as BtcNetwork, ScriptBuf,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::constants::Network;
use crate::crypto::{
    decode_address, encode_p2pkh, encode_p2sh, encode_p2tr, encode_p2wpkh, DecodedAddress, Hash160,
    Hash256,
};

/// Bitcoin/SLIP-44 coin type and BIP-32 version bytes for The Coin.
/// Uses coin_type `0` on Mainnet and `1` on Testnet/Regtest for full compatibility with
/// standard Ledger Bitcoin app derivation paths (`m/44'/0'/...`, `m/49'/0'/...`, `m/84'/0'/...`, `m/86'/0'/...`).
pub fn bip44_coin_type(network: Network) -> u32 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet | Network::Regtest => 1,
    }
}

/// Map `the_coin::constants::Network` to `bitcoin::Network` for BIP-32 `xpub`/`tpub` serialization
/// and `miniscript` descriptor evaluation.
pub fn to_bitcoin_network(network: Network) -> BtcNetwork {
    match network {
        Network::Mainnet => BtcNetwork::Bitcoin,
        Network::Testnet => BtcNetwork::Testnet,
        Network::Regtest => BtcNetwork::Regtest,
    }
}

/// Canonical BIP-32 xpub/xprv magic bytes matching `LedgerHQ/coin-bitcoin` (`networks.ts`).
pub fn xpub_version_bytes(network: Network) -> [u8; 4] {
    match network {
        Network::Mainnet => [0x04, 0x88, 0xb2, 0x1e], // xpub
        Network::Testnet | Network::Regtest => [0x04, 0x35, 0x87, 0xcf], // tpub
    }
}

pub fn xprv_version_bytes(network: Network) -> [u8; 4] {
    match network {
        Network::Mainnet => [0x04, 0x88, 0xad, 0xe4], // xprv
        Network::Testnet | Network::Regtest => [0x04, 0x35, 0x83, 0x94], // tprv
    }
}

/// Convert a standard `bitcoin::ScriptBuf` (`scriptPubKey`) into The Coin's native address format
/// (`C...` P2PKH, `P...` P2SH, `coin1q...` P2WPKH, `coin1p...` P2TR, or `witness_v0_scripthash`).
pub fn address_from_bitcoin_script(
    script: &ScriptBuf,
    network: Network,
) -> Result<String, String> {
    let bytes = script.as_bytes();
    if script.is_p2pkh() && bytes.len() == 25 {
        let mut h = [0u8; 20];
        h.copy_from_slice(&bytes[3..23]);
        return Ok(encode_p2pkh(&h, network));
    }
    if script.is_p2sh() && bytes.len() == 23 {
        let mut h = [0u8; 20];
        h.copy_from_slice(&bytes[2..22]);
        return Ok(encode_p2sh(&h, network));
    }
    if script.is_p2wpkh() && bytes.len() == 22 {
        let mut h = [0u8; 20];
        h.copy_from_slice(&bytes[2..22]);
        return encode_p2wpkh(&h, network).map_err(|e| e.to_string());
    }
    if script.is_p2tr() && bytes.len() == 34 {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bytes[2..34]);
        return encode_p2tr(&pk, network).map_err(|e| e.to_string());
    }
    if script.is_p2wsh() && bytes.len() == 34 {
        let hrp = bech32::Hrp::parse(network.params().bech32_hrp).map_err(|e| e.to_string())?;
        return bech32::segwit::encode_v0(hrp, &bytes[2..34]).map_err(|e| e.to_string());
    }
    Err(format!(
        "unsupported scriptPubKey for The Coin address encoding: {}",
        script
    ))
}

/// Convert any valid The Coin address (`C...`, `P...`, `coin1q...`, `coin1p...`, or P2WSH `coin1q...`)
/// into a standard `bitcoin::ScriptBuf`.
pub fn bitcoin_script_from_address(address: &str, network: Network) -> Result<ScriptBuf, String> {
    // Handle P2WSH (witness v0 32-byte program) in addition to P2PKH/P2SH/P2WPKH/P2TR.
    let params = network.params();
    let prefix = format!("{}1", params.bech32_hrp);
    if address.to_ascii_lowercase().starts_with(&prefix) {
        if let Ok((hrp, ver, prog)) = bech32::segwit::decode(address) {
            if hrp.as_str() == params.bech32_hrp && ver.to_u8() == 0 && prog.len() == 32 {
                let push = PushBytesBuf::try_from(prog).map_err(|e| e.to_string())?;
                return Ok(ScriptBuf::builder().push_int(0).push_slice(push).into_script());
            }
        }
    }

    match decode_address(address, network).map_err(|e| e.to_string())? {
        DecodedAddress::P2pkh(h) => {
            let push = PushBytesBuf::try_from(h.to_vec()).map_err(|e| e.to_string())?;
            Ok(ScriptBuf::builder()
                .push_opcode(OP_DUP)
                .push_opcode(OP_HASH160)
                .push_slice(push)
                .push_opcode(OP_EQUALVERIFY)
                .push_opcode(OP_CHECKSIG)
                .into_script())
        }
        DecodedAddress::P2sh(h) => {
            let push = PushBytesBuf::try_from(h.to_vec()).map_err(|e| e.to_string())?;
            Ok(ScriptBuf::builder()
                .push_opcode(OP_HASH160)
                .push_slice(push)
                .push_opcode(OP_EQUAL)
                .into_script())
        }
        DecodedAddress::P2wpkh(h) => {
            let push = PushBytesBuf::try_from(h.to_vec()).map_err(|e| e.to_string())?;
            Ok(ScriptBuf::builder().push_int(0).push_slice(push).into_script())
        }
        DecodedAddress::P2tr(pk) => {
            let push = PushBytesBuf::try_from(pk.to_vec()).map_err(|e| e.to_string())?;
            Ok(ScriptBuf::builder().push_int(1).push_slice(push).into_script())
        }
    }
}

/// Convert a `bitcoin::Address<NetworkUnchecked>` (for example, returned by `ledger_bitcoin_client`)
/// into The Coin's native address string via its canonical `scriptPubKey`.
pub fn convert_bitcoin_address_to_coin(
    addr: &bitcoin::Address<bitcoin::address::NetworkUnchecked>,
    network: Network,
) -> Result<String, String> {
    let spk = addr.clone().assume_checked().script_pubkey();
    address_from_bitcoin_script(&spk, network)
}

/// Derive a `bitcoin::bip32::Xpub` + `Fingerprint` for an account derivation path from a BIP-39 seed.
pub fn derive_account_xpub(
    seed: &[u8],
    account_path: &DerivationPath,
    network: Network,
) -> Result<(bitcoin::bip32::Fingerprint, Xpub), String> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let master = Xpriv::new_master(to_bitcoin_network(network), seed).map_err(|e| e.to_string())?;
    let master_fpr = master.fingerprint(&secp);
    let account_xprv = master
        .derive_priv(&secp, account_path)
        .map_err(|e| e.to_string())?;
    let account_xpub = Xpub::from_priv(&secp, &account_xprv);
    Ok((master_fpr, account_xpub))
}

/// Derive child `bitcoin::PublicKey` and `Hash160` from an account `Xpub` at `(is_change, index)`.
pub fn derive_receive_or_change_pubkey(
    account_xpub: &Xpub,
    is_change: bool,
    index: u32,
) -> Result<(bitcoin::PublicKey, Hash160, Hash256), String> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let change_num = ChildNumber::from_normal_idx(if is_change { 1 } else { 0 })
        .map_err(|e| e.to_string())?;
    let idx_num = ChildNumber::from_normal_idx(index).map_err(|e| e.to_string())?;
    let child = account_xpub
        .derive_pub(&secp, &[change_num, idx_num])
        .map_err(|e| e.to_string())?;
    let pk = child.to_pub();
    let pkh = hash160::Hash::hash(&pk.to_bytes()).to_byte_array();
    let xonly = child.to_x_only_pub().serialize();
    Ok((bitcoin::PublicKey::new(child.public_key), pkh, xonly))
}

/// Currency specification compatible with Ledger Live `coin-bitcoin`, `bitcoinjs-lib`, Sparrow, and Electrum.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerCurrencySpec {
    pub id: String,
    pub name: String,
    pub ticker: String,
    pub family: String,
    pub units_per_coin: u64,
    pub decimals: u8,
    pub network: String,
    pub magic_hex: String,
    pub message_prefix: String,
    pub bech32_hrp: String,
    pub p2pkh_version: u8,
    pub p2sh_version: u8,
    pub xpub_version_hex: String,
    pub xprv_version_hex: String,
    pub slip44_coin_type: u32,
    pub dust_amount_sat: u64,
    pub sighash_all: u8,
    pub supported_schemes: Vec<String>,
    pub default_p2p_port: u16,
    pub default_rpc_port: u16,
    pub default_seeds: Vec<String>,
}

pub fn currency_spec(network: Network) -> LedgerCurrencySpec {
    let params = network.params();
    LedgerCurrencySpec {
        id: match network {
            Network::Mainnet => "the_coin".into(),
            Network::Testnet => "the_coin_testnet".into(),
            Network::Regtest => "the_coin_regtest".into(),
        },
        name: "The Coin".into(),
        ticker: "COIN".into(),
        family: "bitcoin".into(),
        units_per_coin: crate::constants::UNITS_PER_COIN,
        decimals: 8,
        network: format!("{:?}", network).to_lowercase(),
        magic_hex: hex::encode(params.magic),
        message_prefix: "The Coin Signed Message:\n".into(),
        bech32_hrp: params.bech32_hrp.into(),
        p2pkh_version: params.p2pkh_version,
        p2sh_version: params.p2sh_version,
        xpub_version_hex: hex::encode(xpub_version_bytes(network)),
        xprv_version_hex: hex::encode(xprv_version_bytes(network)),
        slip44_coin_type: bip44_coin_type(network),
        dust_amount_sat: 546,
        sighash_all: 0x01,
        supported_schemes: vec![
            "bip44 (pkh)".into(),
            "bip49 (sh(wpkh))".into(),
            "bip84 (wpkh)".into(),
            "bip86 (tr)".into(),
            "bip388 (wallet_policy)".into(),
            "bip174 (psbt_v0)".into(),
            "bip370 (psbt_v2)".into(),
        ],
        default_p2p_port: params.default_p2p_port,
        default_rpc_port: params.default_rpc_port,
        default_seeds: params.default_seeds.iter().map(|s| (*s).into()).collect(),
    }
}

pub fn currency_spec_json(network: Network) -> Value {
    let spec = currency_spec(network);
    json!({
        "currency": spec,
        "bitcoinjs_network": {
            "messagePrefix": "\x19The Coin Signed Message:\n",
            "bech32": spec.bech32_hrp,
            "bip32": {
                "public": u32::from_be_bytes(xpub_version_bytes(network)),
                "private": u32::from_be_bytes(xprv_version_bytes(network)),
            },
            "pubKeyHash": spec.p2pkh_version,
            "scriptHash": spec.p2sh_version,
            "wif": match network {
                Network::Mainnet => 0x80u8,
                Network::Testnet | Network::Regtest => 0xefu8,
            },
        },
        "ledger_live_coin_bitcoin": {
            "identifier": "coin",
            "P2PKHVersion": [spec.p2pkh_version],
            "P2SHVersion": [spec.p2sh_version],
            "xpubVersion": xpub_version_bytes(network),
            "feePolicy": "PER_BYTE",
            "dustAmount": 546,
            "sigHash": 0x01,
            "additionalBIPs": ["bech32", "bech32m", "taproot", "bip388"]
        }
    })
}
