//! BIP-370 PSBTv2 parser, editor, and PSBTv0 <-> PSBTv2 converter.
//!
//! Adapted directly from `LedgerHQ/vanadium/apps/bitcoin/common/src/psbt/` (`mod.rs` and `v2.rs`),
//! licensed under Apache-2.0.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Fingerprint},
    consensus::{deserialize, encode::VarInt, Decodable, Encodable},
    hashes::Hash,
    psbt::Psbt as BitcoinPsbt,
    ScriptBuf, Transaction, TxOut,
};

use super::fastpsbt::{
    PSBT_GLOBAL_FALLBACK_LOCKTIME, PSBT_GLOBAL_INPUT_COUNT, PSBT_GLOBAL_OUTPUT_COUNT,
    PSBT_GLOBAL_TX_MODIFIABLE, PSBT_GLOBAL_TX_VERSION, PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_GLOBAL_VERSION, PSBT_IN_BIP32_DERIVATION, PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_OUTPUT_INDEX, PSBT_IN_PREVIOUS_TXID, PSBT_IN_SEQUENCE, PSBT_IN_TAP_BIP32_DERIVATION,
    PSBT_IN_WITNESS_UTXO, PSBT_OUT_AMOUNT, PSBT_OUT_BIP32_DERIVATION, PSBT_OUT_SCRIPT,
    PSBT_OUT_TAP_BIP32_DERIVATION,
};

const MAGIC: &[u8; 5] = b"psbt\xff";
const PROPRIETARY: u8 = 0xFC;

/// A single proprietary key-value entry from a PSBT map section.
pub struct ProprietaryEntry<'a> {
    pub prefix: &'a [u8],
    pub subtype: u8,
    pub key: &'a [u8],
    pub value: &'a [u8],
}

fn parse_proprietary_key_data<'a>(kd: &'a [u8], value: &'a [u8]) -> Option<ProprietaryEntry<'a>> {
    let mut kd = kd;
    let prefix_len = usize::try_from(VarInt::consensus_decode(&mut kd).ok()?.0).ok()?;
    if kd.len() < prefix_len + 1 {
        return None;
    }
    let (prefix, rest) = kd.split_at(prefix_len);
    Some(ProprietaryEntry {
        prefix,
        subtype: rest[0],
        key: &rest[1..],
        value,
    })
}

pub trait GlobalHasProprietaryFields {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_;
}

pub trait InputHasProprietaryFields {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_;
}

pub trait OutputHasProprietaryFields {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_;
}

impl<'a> GlobalHasProprietaryFields for super::fastpsbt::Psbt<'a> {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.iter_keys(PROPRIETARY)
            .filter_map(|(kd, value)| parse_proprietary_key_data(kd, value))
    }
}

impl<'a> InputHasProprietaryFields for super::fastpsbt::Input<'a> {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.iter_keys(PROPRIETARY)
            .filter_map(|(kd, value)| parse_proprietary_key_data(kd, value))
    }
}

impl<'a> OutputHasProprietaryFields for super::fastpsbt::Output<'a> {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.iter_keys(PROPRIETARY)
            .filter_map(|(kd, value)| parse_proprietary_key_data(kd, value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsbtV2Error {
    InvalidMagic,
    InvalidEncoding,
    DuplicateKey,
    InvalidVersion,
    InvalidField,
}

impl core::fmt::Display for PsbtV2Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid PSBT magic bytes"),
            Self::InvalidEncoding => f.write_str("malformed PSBTv2 encoding"),
            Self::DuplicateKey => f.write_str("duplicate PSBT map key"),
            Self::InvalidVersion => f.write_str("invalid PSBT version"),
            Self::InvalidField => f.write_str("missing or invalid PSBTv2 field"),
        }
    }
}

impl std::error::Error for PsbtV2Error {}

fn read_compact_size(data: &mut &[u8]) -> Result<u64, PsbtV2Error> {
    Ok(VarInt::consensus_decode(data)
        .map_err(|_| PsbtV2Error::InvalidEncoding)?
        .0)
}

fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    VarInt(n)
        .consensus_encode(out)
        .expect("writing to a Vec doesn't fail");
}

fn compact_size(n: u64) -> Vec<u8> {
    let mut res = Vec::new();
    write_compact_size(&mut res, n);
    res
}

fn read_bytes<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], PsbtV2Error> {
    let len = usize::try_from(read_compact_size(data)?).map_err(|_| PsbtV2Error::InvalidEncoding)?;
    if data.len() < len {
        return Err(PsbtV2Error::InvalidEncoding);
    }
    let (res, rest) = data.split_at(len);
    *data = rest;
    Ok(res)
}

/// A map of a PSBT: values by key, where a key is a key type followed by key data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Map(BTreeMap<Vec<u8>, Vec<u8>>);

impl Map {
    fn key(key_type: u8, key_data: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(1 + key_data.len());
        key.push(key_type);
        key.extend_from_slice(key_data);
        key
    }

    pub fn get(&self, key_type: u8, key_data: &[u8]) -> Option<&[u8]> {
        self.0
            .get(&Self::key(key_type, key_data))
            .map(|v| v.as_slice())
    }

    pub fn insert(&mut self, key_type: u8, key_data: &[u8], value: Vec<u8>) -> Option<Vec<u8>> {
        self.0.insert(Self::key(key_type, key_data), value)
    }

    pub fn remove(&mut self, key_type: u8, key_data: &[u8]) -> Option<Vec<u8>> {
        self.0.remove(&Self::key(key_type, key_data))
    }

    pub fn iter_type(&self, key_type: u8) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.0
            .range(Self::key(key_type, &[])..)
            .take_while(move |(key, _)| key[0] == key_type)
            .map(|(key, value)| (&key[1..], value.as_slice()))
    }

    pub fn insert_proprietary(&mut self, prefix: &[u8], subtype: u8, key: &[u8], value: Vec<u8>) {
        let mut key_data = compact_size(prefix.len() as u64);
        key_data.extend_from_slice(prefix);
        key_data.push(subtype);
        key_data.extend_from_slice(key);
        self.insert(PROPRIETARY, &key_data, value);
    }

    pub fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.iter_type(PROPRIETARY)
            .filter_map(|(key_data, value)| parse_proprietary_key_data(key_data, value))
    }

    fn read(data: &mut &[u8]) -> Result<Self, PsbtV2Error> {
        let mut map = BTreeMap::new();
        loop {
            let key = read_bytes(data)?;
            if key.is_empty() {
                return Ok(Self(map));
            }
            let value = read_bytes(data)?;
            if map.insert(key.to_vec(), value.to_vec()).is_some() {
                return Err(PsbtV2Error::DuplicateKey);
            }
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        for (key, value) in &self.0 {
            write_compact_size(out, key.len() as u64);
            out.extend_from_slice(key);
            write_compact_size(out, value.len() as u64);
            out.extend_from_slice(value);
        }
        out.push(0x00);
    }
}

fn decode_key_origin(value: &[u8]) -> Result<(Fingerprint, DerivationPath), PsbtV2Error> {
    if value.len() < 4 || value.len() % 4 != 0 {
        return Err(PsbtV2Error::InvalidField);
    }
    let fingerprint = Fingerprint::from(<[u8; 4]>::try_from(&value[..4]).unwrap());
    let path: Vec<ChildNumber> = value[4..]
        .chunks_exact(4)
        .map(|step| ChildNumber::from(u32::from_le_bytes(step.try_into().unwrap())))
        .collect();
    Ok((fingerprint, path.into()))
}

fn key_origins(
    map: &Map,
    bip32_key_type: u8,
    tap_bip32_key_type: u8,
) -> Result<Vec<(Fingerprint, DerivationPath)>, PsbtV2Error> {
    let mut res = Vec::new();
    for (_, value) in map.iter_type(bip32_key_type) {
        res.push(decode_key_origin(value)?);
    }
    for (_, mut value) in map.iter_type(tap_bip32_key_type) {
        let n_leaf_hashes = read_compact_size(&mut value)?;
        let origin = usize::try_from(n_leaf_hashes)
            .ok()
            .and_then(|n| n.checked_mul(32))
            .and_then(|len| value.get(len..))
            .ok_or(PsbtV2Error::InvalidField)?;
        res.push(decode_key_origin(origin)?);
    }
    Ok(res)
}

fn decode_unsigned_tx(raw: &[u8]) -> Result<Transaction, PsbtV2Error> {
    let mut data = raw;
    let decode = |data: &mut &[u8]| -> Result<Transaction, bitcoin::consensus::encode::Error> {
        Ok(Transaction {
            version: Decodable::consensus_decode(data)?,
            input: Decodable::consensus_decode(data)?,
            output: Decodable::consensus_decode(data)?,
            lock_time: Decodable::consensus_decode(data)?,
        })
    };
    let tx = decode(&mut data).map_err(|_| PsbtV2Error::InvalidField)?;
    if !data.is_empty() || tx.input.iter().any(|txin| !txin.script_sig.is_empty()) {
        return Err(PsbtV2Error::InvalidField);
    }
    Ok(tx)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input(pub Map);

impl Deref for Input {
    type Target = Map;
    fn deref(&self) -> &Map {
        &self.0
    }
}

impl DerefMut for Input {
    fn deref_mut(&mut self) -> &mut Map {
        &mut self.0
    }
}

impl Input {
    pub fn spent_script(&self) -> Result<Option<ScriptBuf>, PsbtV2Error> {
        if let Some(value) = self.get(PSBT_IN_WITNESS_UTXO, &[]) {
            let utxo: TxOut = deserialize(value).map_err(|_| PsbtV2Error::InvalidField)?;
            return Ok(Some(utxo.script_pubkey));
        }
        let Some(value) = self.get(PSBT_IN_NON_WITNESS_UTXO, &[]) else {
            return Ok(None);
        };
        let tx: Transaction = deserialize(value).map_err(|_| PsbtV2Error::InvalidField)?;
        let index = self
            .get(PSBT_IN_OUTPUT_INDEX, &[])
            .and_then(|value| <[u8; 4]>::try_from(value).ok())
            .ok_or(PsbtV2Error::InvalidField)?;
        let utxo = tx
            .output
            .into_iter()
            .nth(u32::from_le_bytes(index) as usize)
            .ok_or(PsbtV2Error::InvalidField)?;
        Ok(Some(utxo.script_pubkey))
    }

    pub fn key_origins(&self) -> Result<Vec<(Fingerprint, DerivationPath)>, PsbtV2Error> {
        key_origins(self, PSBT_IN_BIP32_DERIVATION, PSBT_IN_TAP_BIP32_DERIVATION)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output(pub Map);

impl Deref for Output {
    type Target = Map;
    fn deref(&self) -> &Map {
        &self.0
    }
}

impl DerefMut for Output {
    fn deref_mut(&mut self) -> &mut Map {
        &mut self.0
    }
}

impl Output {
    pub fn script(&self) -> Option<ScriptBuf> {
        self.get(PSBT_OUT_SCRIPT, &[])
            .map(|script| ScriptBuf::from_bytes(script.to_vec()))
    }

    pub fn key_origins(&self) -> Result<Vec<(Fingerprint, DerivationPath)>, PsbtV2Error> {
        key_origins(
            self,
            PSBT_OUT_BIP32_DERIVATION,
            PSBT_OUT_TAP_BIP32_DERIVATION,
        )
    }
}

/// A PSBTv2 (BIP-370).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtV2 {
    pub global: Map,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
}

impl PsbtV2 {
    /// Parses a PSBTv2.
    pub fn parse(raw: &[u8]) -> Result<Self, PsbtV2Error> {
        let mut data = raw.strip_prefix(MAGIC).ok_or(PsbtV2Error::InvalidMagic)?;
        let mut global = Map::read(&mut data)?;
        if global.get(PSBT_GLOBAL_VERSION, &[]) != Some(&2u32.to_le_bytes())
            || global.get(PSBT_GLOBAL_UNSIGNED_TX, &[]).is_some()
        {
            return Err(PsbtV2Error::InvalidVersion);
        }
        let mut take_count = |key_type| -> Result<u64, PsbtV2Error> {
            let value = global
                .remove(key_type, &[])
                .ok_or(PsbtV2Error::InvalidField)?;
            let mut value = value.as_slice();
            let count = read_compact_size(&mut value).map_err(|_| PsbtV2Error::InvalidField)?;
            if !value.is_empty() {
                return Err(PsbtV2Error::InvalidField);
            }
            Ok(count)
        };
        let n_inputs = take_count(PSBT_GLOBAL_INPUT_COUNT)?;
        let n_outputs = take_count(PSBT_GLOBAL_OUTPUT_COUNT)?;

        let inputs = (0..n_inputs)
            .map(|_| Map::read(&mut data).map(Input))
            .collect::<Result<_, _>>()?;
        let outputs = (0..n_outputs)
            .map(|_| Map::read(&mut data).map(Output))
            .collect::<Result<_, _>>()?;
        if !data.is_empty() {
            return Err(PsbtV2Error::InvalidEncoding);
        }
        Ok(Self {
            global,
            inputs,
            outputs,
        })
    }

    /// Converts a PSBTv0 (BIP-174) to PSBTv2 (BIP-370).
    pub fn from_v0(raw: &[u8]) -> Result<Self, PsbtV2Error> {
        let mut data = raw.strip_prefix(MAGIC).ok_or(PsbtV2Error::InvalidMagic)?;
        let mut global = Map::read(&mut data)?;
        let tx = global
            .remove(PSBT_GLOBAL_UNSIGNED_TX, &[])
            .ok_or(PsbtV2Error::InvalidField)
            .and_then(|tx| decode_unsigned_tx(&tx))?;
        let v2_only = [
            PSBT_GLOBAL_TX_VERSION,
            PSBT_GLOBAL_FALLBACK_LOCKTIME,
            PSBT_GLOBAL_INPUT_COUNT,
            PSBT_GLOBAL_OUTPUT_COUNT,
            PSBT_GLOBAL_TX_MODIFIABLE,
        ];
        if v2_only
            .iter()
            .any(|&key_type| global.iter_type(key_type).next().is_some())
        {
            return Err(PsbtV2Error::InvalidVersion);
        }
        if global
            .get(PSBT_GLOBAL_VERSION, &[])
            .is_some_and(|version| version != 0u32.to_le_bytes())
        {
            return Err(PsbtV2Error::InvalidVersion);
        }
        global.insert(PSBT_GLOBAL_VERSION, &[], 2u32.to_le_bytes().to_vec());
        global.insert(
            PSBT_GLOBAL_TX_VERSION,
            &[],
            tx.version.0.to_le_bytes().to_vec(),
        );
        global.insert(
            PSBT_GLOBAL_FALLBACK_LOCKTIME,
            &[],
            tx.lock_time.to_consensus_u32().to_le_bytes().to_vec(),
        );

        let set = |map: &mut Map, key_type, value: Vec<u8>| match map.insert(key_type, &[], value) {
            Some(_) => Err(PsbtV2Error::InvalidVersion),
            None => Ok(()),
        };
        let mut inputs = Vec::with_capacity(tx.input.len());
        for txin in &tx.input {
            let mut input = Input(Map::read(&mut data)?);
            let outpoint = txin.previous_output;
            set(
                &mut input,
                PSBT_IN_PREVIOUS_TXID,
                outpoint.txid.to_byte_array().to_vec(),
            )?;
            set(
                &mut input,
                PSBT_IN_OUTPUT_INDEX,
                outpoint.vout.to_le_bytes().to_vec(),
            )?;
            set(
                &mut input,
                PSBT_IN_SEQUENCE,
                txin.sequence.0.to_le_bytes().to_vec(),
            )?;
            inputs.push(input);
        }
        let mut outputs = Vec::with_capacity(tx.output.len());
        for txout in &tx.output {
            let mut output = Output(Map::read(&mut data)?);
            set(
                &mut output,
                PSBT_OUT_AMOUNT,
                txout.value.to_sat().to_le_bytes().to_vec(),
            )?;
            set(&mut output, PSBT_OUT_SCRIPT, txout.script_pubkey.to_bytes())?;
            outputs.push(output);
        }
        if !data.is_empty() {
            return Err(PsbtV2Error::InvalidEncoding);
        }
        Ok(Self {
            global,
            inputs,
            outputs,
        })
    }

    pub fn from_bitcoin_psbt(psbt: &BitcoinPsbt) -> Result<Self, PsbtV2Error> {
        Self::from_v0(&psbt.serialize())
    }

    /// Lower PSBTv2 (BIP-370) back into a `bitcoin::psbt::Psbt` (PSBTv0 BIP-174).
    pub fn to_bitcoin_psbt(&self) -> Result<BitcoinPsbt, PsbtV2Error> {
        let raw_v2 = self.serialize();
        let fast = super::fastpsbt::Psbt::parse(&raw_v2).map_err(|_| PsbtV2Error::InvalidField)?;
        let tx = fast.unsigned_tx().map_err(|_| PsbtV2Error::InvalidField)?;

        let mut global = self.global.clone();
        global.remove(PSBT_GLOBAL_TX_VERSION, &[]);
        global.remove(PSBT_GLOBAL_FALLBACK_LOCKTIME, &[]);
        global.remove(PSBT_GLOBAL_INPUT_COUNT, &[]);
        global.remove(PSBT_GLOBAL_OUTPUT_COUNT, &[]);
        global.remove(PSBT_GLOBAL_TX_MODIFIABLE, &[]);
        global.insert(PSBT_GLOBAL_VERSION, &[], 0u32.to_le_bytes().to_vec());

        let mut raw_tx = Vec::new();
        tx.version
            .consensus_encode(&mut raw_tx)
            .map_err(|_| PsbtV2Error::InvalidEncoding)?;
        tx.input
            .consensus_encode(&mut raw_tx)
            .map_err(|_| PsbtV2Error::InvalidEncoding)?;
        tx.output
            .consensus_encode(&mut raw_tx)
            .map_err(|_| PsbtV2Error::InvalidEncoding)?;
        tx.lock_time
            .consensus_encode(&mut raw_tx)
            .map_err(|_| PsbtV2Error::InvalidEncoding)?;
        global.insert(PSBT_GLOBAL_UNSIGNED_TX, &[], raw_tx);

        let mut out = MAGIC.to_vec();
        global.write(&mut out);
        for inp in &self.inputs {
            let mut m = inp.0.clone();
            m.remove(PSBT_IN_PREVIOUS_TXID, &[]);
            m.remove(PSBT_IN_OUTPUT_INDEX, &[]);
            m.remove(PSBT_IN_SEQUENCE, &[]);
            m.write(&mut out);
        }
        for o in &self.outputs {
            let mut m = o.0.clone();
            m.remove(PSBT_OUT_AMOUNT, &[]);
            m.remove(PSBT_OUT_SCRIPT, &[]);
            m.write(&mut out);
        }

        BitcoinPsbt::deserialize(&out).map_err(|_| PsbtV2Error::InvalidEncoding)
    }

    /// Parse either PSBTv2 or PSBTv0 bytes into `PsbtV2`.
    pub fn parse_any(raw: &[u8]) -> Result<Self, PsbtV2Error> {
        Self::parse(raw).or_else(|_| Self::from_v0(raw))
    }

    /// Serializes the PSBTv2, with each map sorted by key.
    pub fn serialize(&self) -> Vec<u8> {
        let mut global = self.global.clone();
        global.insert(
            PSBT_GLOBAL_INPUT_COUNT,
            &[],
            compact_size(self.inputs.len() as u64),
        );
        global.insert(
            PSBT_GLOBAL_OUTPUT_COUNT,
            &[],
            compact_size(self.outputs.len() as u64),
        );

        let mut res = MAGIC.to_vec();
        global.write(&mut res);
        for input in &self.inputs {
            input.write(&mut res);
        }
        for output in &self.outputs {
            output.write(&mut res);
        }
        res
    }
}

impl GlobalHasProprietaryFields for PsbtV2 {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.global.iter_proprietary()
    }
}

impl InputHasProprietaryFields for Input {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.0.iter_proprietary()
    }
}

impl OutputHasProprietaryFields for Output {
    fn iter_proprietary(&self) -> impl Iterator<Item = ProprietaryEntry<'_>> + '_ {
        self.0.iter_proprietary()
    }
}
