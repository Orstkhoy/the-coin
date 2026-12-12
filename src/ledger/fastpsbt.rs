//! Fast BIP-370 PSBTv2 reader and BIP-143/Legacy sighash computation.
//! Adapted from LedgerHQ/vanadium (apps/bitcoin/common/src/fastpsbt.rs, Apache-2.0).

// This module is a fast implementation of a read-only version of PSBTv2 (Partially Signed Bitcoin Transaction)
// as specified in BIP-370.
// It is created by parsing a &[u8] once, and creating an indexed view of the PSBT for fast access, with minimal
// overhead and validation.
// Fields that are small are also stored as variables during parsing, while fields that can be large will be stored
// as slices into the original PSBT data.
//
// It is assumed that keys in each map of the PSBT are unique and sorted in ascending order.
//
// This is currently only a partial implementation, only targeting what the vnd-bitcoin V-App uses.
//
// TODO:
// - implement missing fields
// - make all fields of Psbt, Input and Output private and implement accessors (preventing modifications to the
//   internal state)
// - Make the compulsory fields from BIP-370 not be typed as an Option<T>; fail in the constructor instead
// - Add test vectors from BIP-370

use bitcoin::{
    consensus::deserialize, hashes::Hash, psbt::OutputType, script::Script, script::ScriptBuf,
    secp256k1::Message, sighash::SighashCache, transaction::Version, Amount, EcdsaSighashType,
    OutPoint, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

use core::{borrow::Borrow, cell::OnceCell, cmp::Ordering};

pub const PSBT_GLOBAL_UNSIGNED_TX: u8 = 0x00;
pub const PSBT_GLOBAL_XPUB: u8 = 0x01;
pub const PSBT_GLOBAL_TX_VERSION: u8 = 0x02;
pub const PSBT_GLOBAL_FALLBACK_LOCKTIME: u8 = 0x03;
pub const PSBT_GLOBAL_INPUT_COUNT: u8 = 0x04;
pub const PSBT_GLOBAL_OUTPUT_COUNT: u8 = 0x05;
pub const PSBT_GLOBAL_TX_MODIFIABLE: u8 = 0x06;
pub const PSBT_GLOBAL_SP_ECDH_SHARE: u8 = 0x07;
pub const PSBT_GLOBAL_SP_DLEQ: u8 = 0x08;
pub const PSBT_GLOBAL_VERSION: u8 = 0xFB;
pub const PSBT_GLOBAL_PROPRIETARY: u8 = 0xFC;

pub const PSBT_IN_NON_WITNESS_UTXO: u8 = 0x00;
pub const PSBT_IN_WITNESS_UTXO: u8 = 0x01;
pub const PSBT_IN_PARTIAL_SIG: u8 = 0x02;
pub const PSBT_IN_SIGHASH_TYPE: u8 = 0x03;
pub const PSBT_IN_REDEEM_SCRIPT: u8 = 0x04;
pub const PSBT_IN_WITNESS_SCRIPT: u8 = 0x05;
pub const PSBT_IN_BIP32_DERIVATION: u8 = 0x06;
pub const PSBT_IN_FINAL_SCRIPTSIG: u8 = 0x07;
pub const PSBT_IN_FINAL_SCRIPTWITNESS: u8 = 0x08;
pub const PSBT_IN_POR_COMMITMENT: u8 = 0x09;
pub const PSBT_IN_RIPEMD160: u8 = 0x0A;
pub const PSBT_IN_SHA256: u8 = 0x0B;
pub const PSBT_IN_HASH160: u8 = 0x0C;
pub const PSBT_IN_HASH256: u8 = 0x0D;
pub const PSBT_IN_PREVIOUS_TXID: u8 = 0x0E;
pub const PSBT_IN_OUTPUT_INDEX: u8 = 0x0F;
pub const PSBT_IN_SEQUENCE: u8 = 0x10;
pub const PSBT_IN_REQUIRED_TIME_LOCKTIME: u8 = 0x11;
pub const PSBT_IN_REQUIRED_HEIGHT_LOCKTIME: u8 = 0x12;
pub const PSBT_IN_TAP_KEY_SIG: u8 = 0x13;
pub const PSBT_IN_TAP_SCRIPT_SIG: u8 = 0x14;
pub const PSBT_IN_TAP_LEAF_SCRIPT: u8 = 0x15;
pub const PSBT_IN_TAP_BIP32_DERIVATION: u8 = 0x16;
pub const PSBT_IN_TAP_INTERNAL_KEY: u8 = 0x17;
pub const PSBT_IN_TAP_MERKLE_ROOT: u8 = 0x18;
pub const PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: u8 = 0x1A;
pub const PSBT_IN_MUSIG2_PUB_NONCE: u8 = 0x1B;
pub const PSBT_IN_MUSIG2_PARTIAL_SIG: u8 = 0x1C;
pub const PSBT_IN_SP_ECDH_SHARE: u8 = 0x1D;
pub const PSBT_IN_SP_DLEQ: u8 = 0x1E;
pub const PSBT_IN_SP_SPEND_BIP32_DERIVATION: u8 = 0x1F;
pub const PSBT_IN_SP_TWEAK: u8 = 0x20;
pub const PSBT_IN_PROPRIETARY: u8 = 0xFC;

pub const PSBT_OUT_REDEEM_SCRIPT: u8 = 0x00;
pub const PSBT_OUT_WITNESS_SCRIPT: u8 = 0x01;
pub const PSBT_OUT_BIP32_DERIVATION: u8 = 0x02;
pub const PSBT_OUT_AMOUNT: u8 = 0x03;
pub const PSBT_OUT_SCRIPT: u8 = 0x04;
pub const PSBT_OUT_TAP_INTERNAL_KEY: u8 = 0x05;
pub const PSBT_OUT_TAP_TREE: u8 = 0x06;
pub const PSBT_OUT_TAP_BIP32_DERIVATION: u8 = 0x07;
pub const PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS: u8 = 0x08;
pub const PSBT_OUT_SP_V0_INFO: u8 = 0x09;
pub const PSBT_OUT_SP_V0_LABEL: u8 = 0x0A;
pub const PSBT_OUT_DNSSEC_PROOF: u8 = 0x35;
pub const PSBT_OUT_PROPRIETARY: u8 = 0xFC;

// A key in a PSBT map, consisting of a type and key data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key<'a> {
    pub key_type: u8,
    pub key_data: &'a [u8],
}

impl<'a> PartialOrd for Key<'a> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<'a> Ord for Key<'a> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key_type
            .cmp(&other.key_type)
            .then_with(|| self.key_data.cmp(other.key_data))
    }
}

// Internal struct to represent a pair of keydata and corresponding value parsed in the map. Note that the keylen and
// keytype must have been already parsed before creating this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsbtError {
    InvalidMagic,
    UnexpectedEof,
    InvalidCompactSize,
    MapTerminatorMissing,
    DuplicateKey,  // exact duplicate key bytes in same map
    UnsortedKeys,  // only PSBTs with lexicographically sorted maps are supported
    BadValue,      // invalid value
    MissingCounts, // missing PSBT_GLOBAL_INPUT_COUNT or PSBT_GLOBAL_OUTPUT_COUNT
    MissingOutputIndex,
    MissingRedeemScript,
    MissingWitnessScript,
    CountsTooLarge, // counts don't fit in usize
    NotAllowed,     // not allowed in PSBT v2
    OutOfRange,
    UnknownOutputType,
    Unsupported,
    /// An output has neither `PSBT_OUT_SCRIPT` nor `PSBT_OUT_SP_V0_INFO`.
    MissingOutputScript,
    /// The silent payment fields break a rule of BIP-375: a label without `PSBT_OUT_SP_V0_INFO`,
    /// or a computed silent payment output script while inputs or outputs can still be modified.
    InvalidSilentPayment,
    /// The scripts of the silent payment outputs can't be set: they don't match the outputs
    /// without `PSBT_OUT_SCRIPT`, or the unsigned transaction was already built.
    InvalidOutputScripts,
    /// `PSBT_IN_SIGHASH_TYPE` isn't a standard sighash type for the input.
    InvalidSighashType,
}

#[derive(Debug, Clone, Copy)]
struct MapPair<'a> {
    pub key_type: u8,
    pub key_data: &'a [u8],
    pub value: &'a [u8],
}

#[derive(Debug)]
pub struct Psbt<'a> {
    pub raw_psbt: &'a [u8],

    global_map: ParsedMap<'a>,

    pub inputs: Vec<Input<'a>>,
    pub outputs: Vec<Output<'a>>,

    pub version: u32,
    pub tx_version: i32,
    pub fallback_locktime: Option<u32>,
    pub tx_modifiable: Option<u8>,

    /// The scripts computed for the silent payment outputs without `PSBT_OUT_SCRIPT`, by output.
    sp_output_scripts: Vec<Option<ScriptBuf>>,

    cached_unsigned_tx: OnceCell<Transaction>,
}

#[derive(Debug)]
pub struct Input<'a> {
    map: ParsedMap<'a>,

    pub non_witness_utxo: Option<&'a [u8]>,
    pub witness_utxo: Option<&'a [u8]>,
    pub sighash_type: Option<u32>,
    pub redeem_script: Option<&'a [u8]>,
    pub witness_script: Option<&'a [u8]>,
    pub final_scriptsig: Option<&'a [u8]>,
    pub final_scriptwitness: Option<&'a [u8]>,
    pub previous_txid: Option<&'a [u8; 32]>,
    pub output_index: Option<u32>,
    pub sequence: Option<u32>,
    pub required_time_locktime: Option<u32>,
    pub required_height_locktime: Option<u32>,
    /// BIP-376 `PSBT_IN_SP_TWEAK`: the tweak of the silent payment output that the input spends.
    pub sp_tweak: Option<&'a [u8; 32]>,

    cached_witness_utxo: OnceCell<bitcoin::TxOut>,
    cached_non_witness_utxo: OnceCell<bitcoin::Transaction>,
}

#[derive(Debug)]
pub struct Output<'a> {
    map: ParsedMap<'a>,

    pub redeem_script: Option<&'a [u8]>,
    pub witness_script: Option<&'a [u8]>,
    pub amount: Option<u64>,
    pub script: Option<&'a [u8]>,
    /// BIP-375 `PSBT_OUT_SP_V0_INFO`: the silent payment code of the recipient,
    /// `ser_P(B_scan) || ser_P(B_m)`. The points are not validated.
    pub sp_v0_info: Option<&'a [u8; 66]>,
    /// BIP-375 `PSBT_OUT_SP_V0_LABEL`: the label of `sp_v0_info`, for change.
    pub sp_v0_label: Option<u32>,
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PsbtError> {
        if self.remaining() < n {
            return Err(PsbtError::UnexpectedEof);
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.buf[start..start + n])
    }

    /// Reads a compact size, which must be minimally encoded, as Bitcoin Core and BIP-174
    /// require: a value that fits a shorter encoding fails with
    /// [`PsbtError::InvalidCompactSize`].
    fn read_compact_size(&mut self) -> Result<u64, PsbtError> {
        let b = *self.take(1)?.first().unwrap();
        let (value, min) = match b {
            n @ 0x00..=0xfc => return Ok(n as u64),
            0xfd => {
                let s = self.take(2)?;
                let value = u16::from_le_bytes([s[0], s[1]]) as u64;
                (value, 0xfd)
            }
            0xfe => {
                let s = self.take(4)?;
                let value = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64;
                (value, 0x1_0000)
            }
            0xff => {
                let s = self.take(8)?;
                let value = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                (value, 0x1_0000_0000)
            }
        };
        if value < min {
            return Err(PsbtError::InvalidCompactSize);
        }
        Ok(value)
    }

    fn read_len_prefixed(&mut self) -> Result<&'a [u8], PsbtError> {
        let len = self.read_compact_size()?;
        usize::try_from(len)
            .ok()
            .and_then(|n| if self.remaining() >= n { Some(n) } else { None })
            .ok_or(PsbtError::UnexpectedEof)
            .and_then(|n| self.take(n))
    }
}

fn u64_from_compact_size(data: &[u8]) -> Result<u64, PsbtError> {
    let mut cur = Cursor::new(data, 0);
    let res = cur.read_compact_size();
    if cur.remaining() > 0 {
        return Err(PsbtError::InvalidCompactSize);
    }
    res
}

#[derive(Debug)]
struct ParsedMap<'a> {
    pub pairs: Vec<MapPair<'a>>,
}

impl<'a> ParsedMap<'a> {
    fn from_cursor<F>(cur: &mut Cursor<'a>, mut f: F) -> Result<ParsedMap<'a>, PsbtError>
    where
        F: for<'b> FnMut(&'b MapPair<'a>) -> Result<(), PsbtError>,
    {
        let mut pairs: Vec<MapPair<'a>> = Vec::new();

        loop {
            // key
            let key_len = cur.read_compact_size()?;
            if key_len == 0 {
                return Ok(ParsedMap { pairs });
            }
            let key_len_usize =
                usize::try_from(key_len).map_err(|_| PsbtError::InvalidCompactSize)?;
            let key_full = cur.take(key_len_usize)?;
            // Extract key_type and key_data
            let key_type = key_full[0];
            let key_data = &key_full[1..];

            if let Some(last) = pairs.last() {
                // Check for lexicographic ordering: first key_type then key_data
                if key_type < last.key_type
                    || (key_type == last.key_type && key_data < last.key_data)
                {
                    return Err(PsbtError::UnsortedKeys);
                }
                if key_type == last.key_type && key_data == last.key_data {
                    return Err(PsbtError::DuplicateKey);
                }
            }

            let value = cur.read_len_prefixed()?;
            let pair = MapPair {
                key_type,
                key_data,
                value,
            };
            f(&pair)?;
            pairs.push(pair);
        }
    }

    fn get(&self, key_type: u8, key_data: &[u8]) -> Option<&'a [u8]> {
        self.pairs
            .binary_search_by(|p| {
                p.key_type
                    .cmp(&key_type)
                    .then_with(|| p.key_data.cmp(key_data))
            })
            .ok()
            .map(|idx| self.pairs[idx].value)
    }

    /// Iterate over all pairs with the given key_type, in-order.
    fn iter_keys(&self, key_type: u8) -> core::slice::Iter<'_, MapPair<'a>> {
        let start = self.pairs.partition_point(|p| p.key_type < key_type);
        let end = start + self.pairs[start..].partition_point(|p| p.key_type == key_type);
        self.pairs[start..end].iter()
    }

    /// Like [`ParsedMap::iter_keys`], for a key type whose key data and value sizes were checked
    /// while parsing.
    fn iter_sized<const K: usize, const V: usize>(
        &self,
        key_type: u8,
    ) -> impl Iterator<Item = (&'a [u8; K], &'a [u8; V])> + '_ {
        self.iter_keys(key_type).map(|p| {
            (
                p.key_data.try_into().expect("checked while parsing"),
                p.value.try_into().expect("checked while parsing"),
            )
        })
    }

    /// Like [`ParsedMap::get`], for a key type whose value size was checked while parsing.
    fn get_sized<const V: usize>(&self, key_type: u8, key_data: &[u8]) -> Option<&'a [u8; V]> {
        self.get(key_type, key_data)
            .map(|v| v.try_into().expect("checked while parsing"))
    }
}

/// Checks the sizes of the key data and of the value of a pair.
fn check_sizes(pair: &MapPair, key_data_len: usize, value_len: usize) -> Result<(), PsbtError> {
    if pair.key_data.len() != key_data_len || pair.value.len() != value_len {
        return Err(PsbtError::BadValue);
    }
    Ok(())
}

/// Checks the rules of BIP-375 on the outputs: each one has a script, a silent payment code, or
/// both once the script of the code is computed; a label comes with a code; and once a script is
/// computed, inputs and outputs can't be added or removed anymore.
fn validate_silent_payment_outputs(
    outputs: &[Output],
    tx_modifiable: Option<u8>,
) -> Result<(), PsbtError> {
    // The Inputs Modifiable and Outputs Modifiable flags. As in BIP-370, a missing field means
    // that nothing is modifiable (BIP-375's reference validator also wants the field present).
    let modifiable = tx_modifiable.unwrap_or(0) & 0b11 != 0;
    for output in outputs {
        match (output.script, output.sp_v0_info) {
            (None, None) => return Err(PsbtError::MissingOutputScript),
            (Some(_), Some(_)) if modifiable => return Err(PsbtError::InvalidSilentPayment),
            _ => {}
        }
        if output.sp_v0_label.is_some() && output.sp_v0_info.is_none() {
            return Err(PsbtError::InvalidSilentPayment);
        }
    }
    Ok(())
}

impl<'a> Psbt<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, PsbtError> {
        const MAGIC: &[u8; 5] = b"psbt\xff";
        if raw.len() < MAGIC.len() || &raw[..5] != MAGIC {
            return Err(PsbtError::InvalidMagic);
        }
        let mut cur = Cursor::new(raw, MAGIC.len());

        let mut psbt_version = None::<u32>;
        let mut tx_version = None::<i32>;
        let mut fallback_locktime = None::<u32>;
        let mut n_inputs = None::<u64>;
        let mut n_outputs = None::<u64>;
        let mut tx_modifiable = None::<u8>;

        let global_map = ParsedMap::from_cursor(&mut cur, |pair: &MapPair| {
            match pair.key_type {
                PSBT_GLOBAL_SP_ECDH_SHARE => return check_sizes(pair, 33, 33),
                PSBT_GLOBAL_SP_DLEQ => return check_sizes(pair, 33, 64),
                _ => {}
            }
            if !pair.key_data.is_empty() {
                return Ok(());
            }
            match pair.key_type {
                PSBT_GLOBAL_UNSIGNED_TX => {
                    return Err(PsbtError::NotAllowed);
                }
                PSBT_GLOBAL_TX_VERSION => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    tx_version = Some(i32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_GLOBAL_FALLBACK_LOCKTIME => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    fallback_locktime = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_GLOBAL_INPUT_COUNT => {
                    n_inputs = Some(u64_from_compact_size(pair.value)?);
                }
                PSBT_GLOBAL_OUTPUT_COUNT => {
                    n_outputs = Some(u64_from_compact_size(pair.value)?);
                }
                PSBT_GLOBAL_TX_MODIFIABLE => {
                    if pair.value.len() != 1 {
                        return Err(PsbtError::BadValue);
                    }
                    tx_modifiable = Some(pair.value[0]);
                }
                PSBT_GLOBAL_VERSION => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    psbt_version = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                _ => {}
            }
            Ok(())
        })?;

        let n_inputs = n_inputs.ok_or(PsbtError::MissingCounts)?;
        let n_outputs = n_outputs.ok_or(PsbtError::MissingCounts)?;

        let psbt_version = psbt_version.ok_or(PsbtError::MissingCounts)?;
        let tx_version = tx_version.ok_or(PsbtError::MissingCounts)?;

        if psbt_version != 2 {
            return Err(PsbtError::NotAllowed);
        }

        let inputs_count_usize =
            usize::try_from(n_inputs).map_err(|_| PsbtError::CountsTooLarge)?;
        let outputs_count_usize =
            usize::try_from(n_outputs).map_err(|_| PsbtError::CountsTooLarge)?;

        let inputs = (0..inputs_count_usize)
            .map(|_| Input::from_cursor(&mut cur))
            .collect::<Result<Vec<_>, _>>()?;

        let outputs = (0..outputs_count_usize)
            .map(|_| Output::from_cursor(&mut cur))
            .collect::<Result<Vec<_>, _>>()?;

        if cur.remaining() > 0 {
            return Err(PsbtError::UnexpectedEof);
        }

        validate_silent_payment_outputs(&outputs, tx_modifiable)?;

        Ok(Self {
            raw_psbt: raw,
            global_map,
            inputs,
            outputs,
            version: psbt_version,
            tx_version,
            fallback_locktime,
            tx_modifiable,
            sp_output_scripts: Vec::new(),
            cached_unsigned_tx: OnceCell::new(),
        })
    }

    /// Iterate global map entries with a given key_type.
    pub fn iter_keys(&self, key_type: u8) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.global_map
            .iter_keys(key_type)
            .map(|p| (p.key_data, p.value))
    }

    /// BIP-375 `PSBT_GLOBAL_SP_ECDH_SHARE`: the ECDH shares of all the eligible inputs, as
    /// `(scan key, share)`.
    pub fn sp_ecdh_shares(&self) -> impl Iterator<Item = (&'a [u8; 33], &'a [u8; 33])> + '_ {
        self.global_map.iter_sized(PSBT_GLOBAL_SP_ECDH_SHARE)
    }

    /// BIP-375 `PSBT_GLOBAL_SP_DLEQ`: the DLEQ proofs of the global ECDH shares, as
    /// `(scan key, proof)`.
    pub fn sp_dleq_proofs(&self) -> impl Iterator<Item = (&'a [u8; 33], &'a [u8; 64])> + '_ {
        self.global_map.iter_sized(PSBT_GLOBAL_SP_DLEQ)
    }

    /// The global ECDH share for `scan_key` (BIP-375 `PSBT_GLOBAL_SP_ECDH_SHARE`).
    pub fn get_sp_ecdh_share(&self, scan_key: &[u8; 33]) -> Option<&'a [u8; 33]> {
        self.global_map
            .get_sized(PSBT_GLOBAL_SP_ECDH_SHARE, scan_key)
    }

    /// The DLEQ proof of the global ECDH share for `scan_key` (BIP-375 `PSBT_GLOBAL_SP_DLEQ`).
    pub fn get_sp_dleq_proof(&self, scan_key: &[u8; 33]) -> Option<&'a [u8; 64]> {
        self.global_map.get_sized(PSBT_GLOBAL_SP_DLEQ, scan_key)
    }

    /// The script of output `index`: its `PSBT_OUT_SCRIPT`, or, for a silent payment output
    /// without one, the script set with [`Psbt::set_sp_output_scripts`].
    pub fn output_script(&self, index: usize) -> Option<&[u8]> {
        let output = self.outputs.get(index)?;
        output.script.or_else(|| {
            self.sp_output_scripts
                .get(index)?
                .as_ref()
                .map(|s| s.as_bytes())
        })
    }

    /// Sets the scripts that the signer computed for the silent payment outputs without
    /// `PSBT_OUT_SCRIPT` (BIP-375), as `(output index, script)`, so that the unsigned transaction
    /// can be built. Each of these outputs needs a script, and it must be a taproot output.
    ///
    /// The scripts can only be set once, and before the unsigned transaction is first built.
    pub fn set_sp_output_scripts(
        &mut self,
        scripts: Vec<(usize, ScriptBuf)>,
    ) -> Result<(), PsbtError> {
        if self.cached_unsigned_tx.get().is_some() || !self.sp_output_scripts.is_empty() {
            return Err(PsbtError::InvalidOutputScripts);
        }
        let mut res: Vec<Option<ScriptBuf>> = vec![None; self.outputs.len()];
        for (index, script) in scripts {
            let output = self
                .outputs
                .get(index)
                .ok_or(PsbtError::InvalidOutputScripts)?;
            if output.script.is_some() || res[index].is_some() || !script.is_p2tr() {
                return Err(PsbtError::InvalidOutputScripts);
            }
            res[index] = Some(script);
        }
        if self
            .outputs
            .iter()
            .zip(&res)
            .any(|(output, script)| output.script.is_none() && script.is_none())
        {
            return Err(PsbtError::InvalidOutputScripts);
        }
        self.sp_output_scripts = res;
        Ok(())
    }

    pub fn unsigned_tx(&self) -> Result<&bitcoin::Transaction, PsbtError> {
        if let Some(tx) = self.cached_unsigned_tx.get() {
            return Ok(tx);
        }

        let tx = self.build_unsigned_tx()?;
        let _ = self.cached_unsigned_tx.set(tx);
        Ok(self.cached_unsigned_tx.get().unwrap())
    }

    fn build_unsigned_tx(&self) -> Result<bitcoin::Transaction, PsbtError> {
        // Determine lock_time
        let mut req_height: Option<u32> = None;
        let mut req_time: Option<u32> = None;

        for inp in &self.inputs {
            if let Some(h) = inp.required_height_locktime {
                req_height = Some(req_height.map_or(h, |m| m.max(h)));
            }
            if let Some(t) = inp.required_time_locktime {
                req_time = Some(req_time.map_or(t, |m| m.max(t)));
            }
        }

        // Both height- and time-based requirements cannot be satisfied together.
        if req_height.is_some() && req_time.is_some() {
            return Err(PsbtError::BadValue);
        }

        let mut lock_time: u32 = self.fallback_locktime.unwrap_or(0);

        if let Some(h) = req_height {
            if h >= 500_000_000 {
                return Err(PsbtError::BadValue);
            }
            lock_time = lock_time.max(h);
        }
        if let Some(t) = req_time {
            if t < 500_000_000 {
                return Err(PsbtError::BadValue);
            }
            lock_time = lock_time.max(t);
        }

        // Build inputs
        let mut ins = Vec::with_capacity(self.inputs.len());
        for inp in &self.inputs {
            let prev_txid_be = inp.previous_txid.ok_or(PsbtError::BadValue)?;
            let vout = inp.output_index.ok_or(PsbtError::BadValue)?;
            let txid = Txid::from_byte_array(*prev_txid_be);

            let seq_val = inp.sequence.unwrap_or(0xFFFF_FFFF);
            ins.push(TxIn {
                previous_output: OutPoint { txid, vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(seq_val),
                witness: Witness::new(),
            });
        }

        // Build outputs
        let mut outs = Vec::with_capacity(self.outputs.len());
        for (index, out) in self.outputs.iter().enumerate() {
            let amt = Amount::from_sat(out.amount.ok_or(PsbtError::BadValue)?);
            let spk_bytes = self
                .output_script(index)
                .ok_or(PsbtError::MissingOutputScript)?;
            outs.push(TxOut {
                value: amt,
                script_pubkey: ScriptBuf::from_bytes(spk_bytes.to_vec()),
            });
        }

        Ok(Transaction {
            version: Version(self.tx_version),
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
            input: ins,
            output: outs,
        })
    }

    pub fn spend_utxo(&self, input_index: usize) -> Result<TxOut, PsbtError> {
        if input_index >= self.inputs.len() {
            return Err(PsbtError::OutOfRange);
        }

        let input = &self.inputs[input_index];
        let wutxo_opt = input.get_witness_utxo()?;
        let nwutxo_opt = input.get_non_witness_utxo()?;

        if let Some(nwutxo) = nwutxo_opt {
            let prev_txid_bytes = input.previous_txid.ok_or(PsbtError::BadValue)?;
            let expected_txid = Txid::from_byte_array(*prev_txid_bytes);
            let native_matches = crate::transaction::Transaction::from_bitcoin_tx(nwutxo)
                .ok()
                .map(|native| native.txid() == *prev_txid_bytes)
                .unwrap_or(false);
            if nwutxo.compute_txid() != expected_txid && !native_matches {
                return Err(PsbtError::BadValue);
            }
            let vout = input.output_index.ok_or(PsbtError::MissingOutputIndex)? as usize;
            if vout >= nwutxo.output.len() {
                return Err(PsbtError::OutOfRange);
            }
            let nw_out = &nwutxo.output[vout];
            if let Some(wutxo) = wutxo_opt {
                if wutxo != nw_out {
                    return Err(PsbtError::BadValue);
                }
            }
            return Ok(TxOut {
                value: nw_out.value,
                script_pubkey: nw_out.script_pubkey.clone(),
            });
        }

        if let Some(wutxo) = wutxo_opt {
            // BIP-174: Legacy (non-witness, non-P2SH) inputs must supply `non_witness_utxo`,
            // never only `witness_utxo`.
            if !wutxo.script_pubkey.is_witness_program() && !wutxo.script_pubkey.is_p2sh() {
                return Err(PsbtError::BadValue);
            }
            return Ok(wutxo.clone());
        }

        Err(PsbtError::BadValue)
    }

    // ported from rust-bitcoin
    pub fn sighash_ecdsa<T: Borrow<Transaction>>(
        &self,
        input_index: usize,
        cache: &mut SighashCache<T>,
    ) -> Result<(Message, EcdsaSighashType), PsbtError> {
        if input_index >= self.inputs.len() {
            return Err(PsbtError::OutOfRange);
        }

        let input = &self.inputs[input_index];
        let utxo = self.spend_utxo(input_index)?;
        let spk = &utxo.script_pubkey;

        let output_type = if !(spk.is_witness_program() || spk.is_p2sh()) {
            OutputType::Bare
        } else if spk.is_p2wpkh() {
            OutputType::Wpkh
        } else if spk.is_p2wsh() {
            OutputType::Wsh
        } else if spk.is_p2sh() {
            if input
                .redeem_script
                .as_ref()
                .map(|s| Script::from_bytes(s).is_p2wpkh())
                .unwrap_or(false)
            {
                OutputType::ShWpkh
            } else if input
                .redeem_script
                .as_ref()
                .map(|s| Script::from_bytes(s).is_p2wsh())
                .unwrap_or(false)
            {
                OutputType::ShWsh
            } else {
                OutputType::Sh
            }
        } else {
            return Err(PsbtError::UnknownOutputType);
        };

        let hash_ty = match input.sighash_type {
            None => EcdsaSighashType::All,
            Some(sighash_type) => EcdsaSighashType::from_standard(sighash_type)
                .map_err(|_| PsbtError::InvalidSighashType)?,
        };

        match output_type {
            OutputType::Bare => {
                if input.non_witness_utxo.is_none() {
                    return Err(PsbtError::BadValue);
                }
                let sighash = cache
                    .legacy_signature_hash(input_index, spk, hash_ty.to_u32())
                    .map_err(|_| PsbtError::OutOfRange)?;
                Ok((Message::from(sighash), hash_ty))
            }
            OutputType::Sh => {
                if input.non_witness_utxo.is_none() {
                    return Err(PsbtError::BadValue);
                }
                let script_code = input
                    .redeem_script
                    .as_ref()
                    .ok_or(PsbtError::MissingRedeemScript)?;
                let script_code = Script::from_bytes(script_code);
                let sighash = cache
                    .legacy_signature_hash(input_index, script_code, hash_ty.to_u32())
                    .map_err(|_| PsbtError::OutOfRange)?;
                Ok((Message::from(sighash), hash_ty))
            }
            OutputType::Wpkh => {
                let sighash = cache
                    .p2wpkh_signature_hash(input_index, spk, utxo.value, hash_ty)
                    .map_err(|_| PsbtError::BadValue)?;
                Ok((Message::from(sighash), hash_ty))
            }
            OutputType::ShWpkh => {
                let redeem_script = input
                    .redeem_script
                    .as_ref()
                    .ok_or(PsbtError::MissingRedeemScript)?;
                let redeem_script = Script::from_bytes(redeem_script);
                let sighash = cache
                    .p2wpkh_signature_hash(input_index, redeem_script, utxo.value, hash_ty)
                    .map_err(|_| PsbtError::BadValue)?;
                Ok((Message::from(sighash), hash_ty))
            }
            OutputType::Wsh | OutputType::ShWsh => {
                let witness_script = input
                    .witness_script
                    .as_ref()
                    .ok_or(PsbtError::MissingWitnessScript)?;
                let witness_script = Script::from_bytes(witness_script);
                let sighash = cache
                    .p2wsh_signature_hash(input_index, witness_script, utxo.value, hash_ty)
                    .map_err(|_| PsbtError::BadValue)?;
                Ok((Message::from(sighash), hash_ty))
            }
            // a taproot input is not a P2SH nor a P2WPKH or P2WSH program, so it is rejected above:
            // its sighash is computed elsewhere
            _ => Err(PsbtError::Unsupported),
        }
    }
}

impl<'a> Input<'a> {
    fn from_cursor(cur: &mut Cursor<'a>) -> Result<Self, PsbtError> {
        let mut non_witness_utxo = None;
        let mut witness_utxo = None;
        let mut sighash_type = None;
        let mut redeem_script = None;
        let mut witness_script = None;
        let mut final_scriptsig = None;
        let mut final_scriptwitness = None;
        let mut previous_txid = None;
        let mut output_index = None;
        let mut sequence = None;
        let mut required_time_locktime = None;
        let mut required_height_locktime = None;
        let mut sp_tweak = None;

        let map = ParsedMap::from_cursor(cur, |pair: &MapPair| {
            match pair.key_type {
                PSBT_IN_SP_ECDH_SHARE => return check_sizes(pair, 33, 33),
                PSBT_IN_SP_DLEQ => return check_sizes(pair, 33, 64),
                PSBT_IN_SP_SPEND_BIP32_DERIVATION => {
                    // the key origin: a fingerprint, then the steps of the path
                    let value_len = pair.value.len();
                    if pair.key_data.len() != 33 || value_len < 4 || value_len % 4 != 0 {
                        return Err(PsbtError::BadValue);
                    }
                    return Ok(());
                }
                PSBT_IN_SP_TWEAK => {
                    check_sizes(pair, 0, 32)?;
                    sp_tweak = pair.value.try_into().ok();
                    return Ok(());
                }
                _ => {}
            }
            if !pair.key_data.is_empty() {
                return Ok(());
            }
            match pair.key_type {
                PSBT_IN_NON_WITNESS_UTXO => {
                    non_witness_utxo = Some(pair.value);
                }
                PSBT_IN_WITNESS_UTXO => {
                    witness_utxo = Some(pair.value);
                }
                PSBT_IN_SIGHASH_TYPE => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    sighash_type = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_IN_REDEEM_SCRIPT => {
                    redeem_script = Some(pair.value);
                }
                PSBT_IN_WITNESS_SCRIPT => {
                    witness_script = Some(pair.value);
                }
                PSBT_IN_FINAL_SCRIPTSIG => {
                    final_scriptsig = Some(pair.value);
                }
                PSBT_IN_FINAL_SCRIPTWITNESS => {
                    final_scriptwitness = Some(pair.value);
                }
                PSBT_IN_PREVIOUS_TXID => {
                    previous_txid = Some(pair.value.try_into().map_err(|_| PsbtError::BadValue)?);
                }
                PSBT_IN_OUTPUT_INDEX => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    output_index = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_IN_SEQUENCE => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    sequence = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_IN_REQUIRED_TIME_LOCKTIME => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    required_time_locktime = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                PSBT_IN_REQUIRED_HEIGHT_LOCKTIME => {
                    if pair.value.len() != 4 {
                        return Err(PsbtError::BadValue);
                    }
                    required_height_locktime = Some(u32::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                    ]));
                }
                _ => {}
            }
            Ok(())
        })?;

        Ok(Self {
            map,
            non_witness_utxo,
            witness_utxo,
            sighash_type,
            redeem_script,
            witness_script,
            final_scriptsig,
            final_scriptwitness,
            previous_txid,
            output_index,
            sequence,
            required_time_locktime,
            required_height_locktime,
            sp_tweak,
            cached_witness_utxo: OnceCell::new(),
            cached_non_witness_utxo: OnceCell::new(),
        })
    }

    /// Iterate this input's map entries with a given key_type.
    pub fn iter_keys(&self, key_type: u8) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.map.iter_keys(key_type).map(|p| (p.key_data, p.value))
    }

    pub fn bip32_derivations(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.iter_keys(PSBT_IN_BIP32_DERIVATION)
    }

    /// BIP-375 `PSBT_IN_SP_ECDH_SHARE`: the ECDH shares of this input, as `(scan key, share)`.
    pub fn sp_ecdh_shares(&self) -> impl Iterator<Item = (&'a [u8; 33], &'a [u8; 33])> + '_ {
        self.map.iter_sized(PSBT_IN_SP_ECDH_SHARE)
    }

    /// BIP-375 `PSBT_IN_SP_DLEQ`: the DLEQ proofs of this input's ECDH shares, as
    /// `(scan key, proof)`.
    pub fn sp_dleq_proofs(&self) -> impl Iterator<Item = (&'a [u8; 33], &'a [u8; 64])> + '_ {
        self.map.iter_sized(PSBT_IN_SP_DLEQ)
    }

    /// This input's ECDH share for `scan_key` (BIP-375 `PSBT_IN_SP_ECDH_SHARE`).
    pub fn get_sp_ecdh_share(&self, scan_key: &[u8; 33]) -> Option<&'a [u8; 33]> {
        self.map.get_sized(PSBT_IN_SP_ECDH_SHARE, scan_key)
    }

    /// The DLEQ proof of this input's ECDH share for `scan_key` (BIP-375 `PSBT_IN_SP_DLEQ`).
    pub fn get_sp_dleq_proof(&self, scan_key: &[u8; 33]) -> Option<&'a [u8; 64]> {
        self.map.get_sized(PSBT_IN_SP_DLEQ, scan_key)
    }

    /// BIP-376 `PSBT_IN_SP_SPEND_BIP32_DERIVATION`: the spend keys of the silent payment output
    /// that this input spends, with their key origin (a fingerprint, then the steps of the path).
    pub fn sp_spend_bip32_derivations(
        &self,
    ) -> impl Iterator<Item = (&'a [u8; 33], &'a [u8])> + '_ {
        self.map
            .iter_keys(PSBT_IN_SP_SPEND_BIP32_DERIVATION)
            .map(|p| {
                (
                    p.key_data.try_into().expect("checked while parsing"),
                    p.value,
                )
            })
    }

    /// Key data: `agg_pk(33) || [leaf_hash(32)]`. Value: a concatenation of
    /// 33-byte participant pubkeys. Returns `Ok(None)` if the field is absent
    /// for `(agg_pk, leaf_hash)`; `Err(PsbtError::BadValue)` if the value is
    /// empty or its length is not a multiple of 33.
    pub fn get_musig2_participant_pubkeys(
        &self,
        agg_pk: &[u8; 33],
        leaf_hash: Option<&[u8; 32]>,
    ) -> Result<Option<Vec<[u8; 33]>>, PsbtError> {
        let value = match musig2_lookup_input_part_pks(&self.map, agg_pk, leaf_hash) {
            Some(v) => v,
            None => return Ok(None),
        };
        decode_participant_pubkeys(value).map(Some)
    }

    /// BIP-373 `PSBT_IN_MUSIG2_PUB_NONCE` (tag `0x1B`).
    ///
    /// Key data: `participant_pk(33) || agg_pk(33) || [leaf_hash(32)]`.
    /// Value: a 66-byte public nonce (two compressed points).
    pub fn get_musig2_pub_nonce(
        &self,
        participant_pk: &[u8; 33],
        agg_pk: &[u8; 33],
        leaf_hash: Option<&[u8; 32]>,
    ) -> Result<Option<[u8; 66]>, PsbtError> {
        get_fixed_value::<66>(
            &self.map,
            PSBT_IN_MUSIG2_PUB_NONCE,
            participant_pk,
            agg_pk,
            leaf_hash,
        )
    }

    /// BIP-373 `PSBT_IN_MUSIG2_PARTIAL_SIG` (tag `0x1C`).
    ///
    /// Key data: `participant_pk(33) || agg_pk(33) || [leaf_hash(32)]`.
    /// Value: a 32-byte partial signature.
    pub fn get_musig2_partial_sig(
        &self,
        participant_pk: &[u8; 33],
        agg_pk: &[u8; 33],
        leaf_hash: Option<&[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, PsbtError> {
        get_fixed_value::<32>(
            &self.map,
            PSBT_IN_MUSIG2_PARTIAL_SIG,
            participant_pk,
            agg_pk,
            leaf_hash,
        )
    }

    pub fn get_witness_utxo(&self) -> Result<Option<&bitcoin::TxOut>, PsbtError> {
        if let Some(txout) = self.cached_witness_utxo.get() {
            return Ok(Some(txout));
        }

        let Some(wutxo) = self.witness_utxo else {
            return Ok(None);
        };

        if wutxo.len() < 8 + 1 || wutxo[8] > 0xfc || wutxo.len() != 8 + 1 + wutxo[8] as usize {
            return Err(PsbtError::BadValue);
        }
        let script_len = wutxo[8] as usize;

        let script_pubkey = ScriptBuf::from_bytes(wutxo[9..9 + script_len].to_vec());
        let amount = Amount::from_sat(u64::from_le_bytes([
            wutxo[0], wutxo[1], wutxo[2], wutxo[3], wutxo[4], wutxo[5], wutxo[6], wutxo[7],
        ]));

        let txout = TxOut {
            value: amount,
            script_pubkey,
        };

        let _ = self.cached_witness_utxo.set(txout);

        Ok(self.cached_witness_utxo.get())
    }

    pub fn get_non_witness_utxo(&self) -> Result<Option<&bitcoin::Transaction>, PsbtError> {
        if let Some(tx) = self.cached_non_witness_utxo.get() {
            return Ok(Some(tx));
        }

        let Some(tx) = self.non_witness_utxo else {
            return Ok(None);
        };

        let tx: bitcoin::Transaction = deserialize(tx).map_err(|_| PsbtError::BadValue)?;

        let _ = self.cached_non_witness_utxo.set(tx);

        Ok(self.cached_non_witness_utxo.get())
    }
}

impl<'a> Output<'a> {
    fn from_cursor(cur: &mut Cursor<'a>) -> Result<Self, PsbtError> {
        let mut redeem_script = None;
        let mut witness_script = None;
        let mut amount = None;
        let mut script = None;
        let mut sp_v0_info = None;
        let mut sp_v0_label = None;

        let map = ParsedMap::from_cursor(cur, |pair: &MapPair| {
            match pair.key_type {
                PSBT_OUT_SP_V0_INFO => {
                    check_sizes(pair, 0, 66)?;
                    sp_v0_info = pair.value.try_into().ok();
                    return Ok(());
                }
                PSBT_OUT_SP_V0_LABEL => {
                    check_sizes(pair, 0, 4)?;
                    sp_v0_label = pair.value.try_into().ok().map(u32::from_le_bytes);
                    return Ok(());
                }
                _ => {}
            }
            if !pair.key_data.is_empty() {
                return Ok(());
            }
            match pair.key_type {
                PSBT_OUT_REDEEM_SCRIPT => {
                    redeem_script = Some(pair.value);
                }
                PSBT_OUT_WITNESS_SCRIPT => {
                    witness_script = Some(pair.value);
                }
                PSBT_OUT_AMOUNT => {
                    if pair.value.len() != 8 {
                        return Err(PsbtError::BadValue);
                    }
                    amount = Some(u64::from_le_bytes([
                        pair.value[0],
                        pair.value[1],
                        pair.value[2],
                        pair.value[3],
                        pair.value[4],
                        pair.value[5],
                        pair.value[6],
                        pair.value[7],
                    ]));
                }
                PSBT_OUT_SCRIPT => {
                    script = Some(pair.value);
                }
                _ => {}
            }
            Ok(())
        })?;

        Ok(Self {
            map,
            redeem_script,
            witness_script,
            amount,
            script,
            sp_v0_info,
            sp_v0_label,
        })
    }

    /// Iterate this output's map entries with a given key_type.
    pub fn iter_keys(&self, key_type: u8) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.map.iter_keys(key_type).map(|p| (p.key_data, p.value))
    }

    pub fn bip32_derivations(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.iter_keys(PSBT_OUT_BIP32_DERIVATION)
    }

    /// BIP-373 `PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS` (tag `0x08`).
    ///
    /// Key data: `agg_pk(33)`. Value: a concatenation of 33-byte participant
    /// pubkeys.
    pub fn get_musig2_participant_pubkeys(
        &self,
        agg_pk: &[u8; 33],
    ) -> Result<Option<Vec<[u8; 33]>>, PsbtError> {
        let Some(value) = self
            .map
            .get(PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS, agg_pk)
        else {
            return Ok(None);
        };
        decode_participant_pubkeys(value).map(Some)
    }
}

// =============================================================================
// BIP-373 (MuSig2) PSBT field helpers
// =============================================================================

/// Builds the BIP-373 input lookup key for `0x1B`/`0x1C` (participant-and-aggregate
/// pubkeys, optionally extended with a tap_leaf_hash) and returns the slice
/// view of its prefix.
fn write_musig2_input_key(
    buf: &mut [u8; 33 + 33 + 32],
    participant_pk: &[u8; 33],
    agg_pk: &[u8; 33],
    leaf_hash: Option<&[u8; 32]>,
) -> usize {
    buf[..33].copy_from_slice(participant_pk);
    buf[33..66].copy_from_slice(agg_pk);
    if let Some(lh) = leaf_hash {
        buf[66..].copy_from_slice(lh);
        66 + 32
    } else {
        66
    }
}

/// Looks up `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` value by `(agg_pk, leaf_hash)`.
fn musig2_lookup_input_part_pks<'a>(
    map: &ParsedMap<'a>,
    agg_pk: &[u8; 33],
    leaf_hash: Option<&[u8; 32]>,
) -> Option<&'a [u8]> {
    let mut buf = [0u8; 33 + 32];
    buf[..33].copy_from_slice(agg_pk);
    let len = if let Some(lh) = leaf_hash {
        buf[33..].copy_from_slice(lh);
        33 + 32
    } else {
        33
    };
    map.get(PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS, &buf[..len])
}

/// Generic getter for a fixed-size BIP-373 input value (tag `0x1B` or `0x1C`).
fn get_fixed_value<const N: usize>(
    map: &ParsedMap,
    key_type: u8,
    participant_pk: &[u8; 33],
    agg_pk: &[u8; 33],
    leaf_hash: Option<&[u8; 32]>,
) -> Result<Option<[u8; N]>, PsbtError> {
    let mut buf = [0u8; 33 + 33 + 32];
    let len = write_musig2_input_key(&mut buf, participant_pk, agg_pk, leaf_hash);
    let Some(value) = map.get(key_type, &buf[..len]) else {
        return Ok(None);
    };
    if value.len() != N {
        return Err(PsbtError::BadValue);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(value);
    Ok(Some(out))
}

/// Decodes a participant-pubkeys list (concatenated 33-byte SEC1 compressed
/// pubkeys).
fn decode_participant_pubkeys(value: &[u8]) -> Result<Vec<[u8; 33]>, PsbtError> {
    if value.is_empty() || value.len() % 33 != 0 {
        return Err(PsbtError::BadValue);
    }
    let n = value.len() / 33;
    let mut pks: Vec<[u8; 33]> = Vec::with_capacity(n);
    for chunk in value.chunks_exact(33) {
        let mut pk = [0u8; 33];
        pk.copy_from_slice(chunk);
        pks.push(pk);
    }
    Ok(pks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::psbt_v2::PsbtV2;
    use bitcoin::absolute::LockTime;
    use bitcoin::psbt::Psbt as BitcoinPsbt;
    use bitcoin::WPubkeyHash;

    fn sample_prev_tx(value_sat: u64, spk: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0xaa; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value_sat),
                script_pubkey: spk,
            }],
        }
    }

    fn build_psbt_with_utxos(
        prev_txid: Txid,
        witness_utxo: Option<TxOut>,
        non_witness_utxo: Option<Transaction>,
    ) -> Vec<u8> {
        let spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20]));
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: prev_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: spk,
            }],
        };
        let mut psbt = BitcoinPsbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = witness_utxo;
        psbt.inputs[0].non_witness_utxo = non_witness_utxo;
        PsbtV2::from_bitcoin_psbt(&psbt).unwrap().serialize()
    }

    #[test]
    fn spend_utxo_rejects_mismatched_non_witness_txid() {
        let spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x22; 20]));
        let prev_tx = sample_prev_tx(100_000, spk.clone());
        let wrong_txid = Txid::from_byte_array([0x99; 32]);
        let raw = build_psbt_with_utxos(wrong_txid, None, Some(prev_tx));
        let fast = Psbt::parse(&raw).unwrap();
        assert_eq!(fast.spend_utxo(0), Err(PsbtError::BadValue));
    }

    #[test]
    fn spend_utxo_rejects_witness_and_non_witness_mismatch() {
        let spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x33; 20]));
        let prev_tx = sample_prev_tx(100_000, spk.clone());
        let real_txid = prev_tx.compute_txid();
        let forged_wutxo = TxOut {
            value: Amount::from_sat(999_999),
            script_pubkey: spk.clone(),
        };
        let raw = build_psbt_with_utxos(real_txid, Some(forged_wutxo), Some(prev_tx.clone()));
        let fast = Psbt::parse(&raw).unwrap();
        assert_eq!(fast.spend_utxo(0), Err(PsbtError::BadValue));

        // Matching witness_utxo and non_witness_utxo must succeed
        let matching_wutxo = prev_tx.output[0].clone();
        let raw_ok = build_psbt_with_utxos(real_txid, Some(matching_wutxo.clone()), Some(prev_tx));
        let fast_ok = Psbt::parse(&raw_ok).unwrap();
        assert_eq!(fast_ok.spend_utxo(0), Ok(matching_wutxo));
    }

    #[test]
    fn spend_utxo_rejects_legacy_p2pkh_with_only_witness_utxo() {
        let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([0x44; 20]));
        let prev_tx = sample_prev_tx(100_000, p2pkh_spk.clone());
        let real_txid = prev_tx.compute_txid();
        let wutxo_only = prev_tx.output[0].clone();

        // Legacy P2PKH with witness_utxo only must be rejected
        let raw_bad = build_psbt_with_utxos(real_txid, Some(wutxo_only.clone()), None);
        let fast_bad = Psbt::parse(&raw_bad).unwrap();
        assert_eq!(fast_bad.spend_utxo(0), Err(PsbtError::BadValue));

        // Legacy P2PKH with non_witness_utxo (and no witness_utxo) must succeed
        let raw_ok = build_psbt_with_utxos(real_txid, None, Some(prev_tx));
        let fast_ok = Psbt::parse(&raw_ok).unwrap();
        assert_eq!(fast_ok.spend_utxo(0), Ok(wutxo_only));
    }
}
