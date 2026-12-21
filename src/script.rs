//! Stack-based Bitcoin Script Virtual Machine (VM) and standard script templates.
//!
//! Supports P2PKH, P2SH, Native SegWit P2WPKH (BIP141), Taproot P2TR (BIP340/341),
//! M-of-N Multisig, HTLCs (Lightning building blocks), OP_RETURN, CLTV (BIP65), and CSV (BIP112).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::constants::{Network, MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_SIZE, MAX_STACK_SIZE};

/// Maximum size of a single push element in Bitcoin Script execution (520 bytes).
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
/// Maximum number of non-push opcodes allowed per script execution (Bitcoin consensus: 201).
pub const MAX_OPS_PER_SCRIPT: usize = 201;
/// Maximum default byte length for Bitcoin Script numbers (CScriptNum: 4 bytes).
pub const MAX_SCRIPT_NUM_SIZE: usize = 4;
const LOCKTIME_THRESHOLD: u64 = 500_000_000;
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;
use crate::crypto::{
    decode_address, hash160, sha256, sha256d, verify_ecdsa, verify_schnorr, CryptoError,
    DecodedAddress, Hash160, Hash256,
};

#[derive(Debug, Error)]
pub enum ScriptError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("script exceeds maximum size ({MAX_SCRIPT_SIZE} bytes)")]
    ScriptTooLarge,
    #[error("push element exceeds maximum size ({MAX_SCRIPT_ELEMENT_SIZE} bytes)")]
    PushSizeExceeded,
    #[error("script exceeds maximum non-push opcode count ({MAX_OPS_PER_SCRIPT})")]
    OpCountExceeded,
    #[error("script number exceeds maximum byte length")]
    ScriptNumOverflow,
    #[error("P2SH script_sig must be push-only")]
    NonPushOnlyScriptSig,
    #[error("OP_CHECKMULTISIG dummy element must be empty (BIP147 NULLDUMMY)")]
    NullDummyViolation,
    #[error("stack overflow (max {MAX_STACK_SIZE} items)")]
    StackOverflow,
    #[error("stack underflow on {0}")]
    StackUnderflow(&'static str),
    #[error("OP_VERIFY failed")]
    VerifyFailed,
    #[error("OP_EQUALVERIFY failed")]
    EqualVerifyFailed,
    #[error("OP_RETURN encountered (provably unspendable output)")]
    OpReturn,
    #[error("unbalanced OP_IF / OP_ELSE / OP_ENDIF")]
    UnbalancedConditional,
    #[error("CLTV timelock not satisfied: required={required}, tx_lock_time={tx_lock_time}")]
    LockTimeNotSatisfied { required: u64, tx_lock_time: u64 },
    #[error("CSV relative timelock not satisfied: required={required}, input_sequence={input_sequence}")]
    SequenceNotSatisfied { required: u64, input_sequence: u64 },
    #[error("invalid multisig parameters")]
    InvalidMultisig,
    #[error("script evaluated to false")]
    EvalFalse,
    #[error("invalid witness program execution: {0}")]
    WitnessError(String),
}

/// Bitcoin Script opcodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Opcode {
    OpFalse,
    PushBytes(Vec<u8>),
    Op1,
    Op2,
    Op3,
    Op4,
    Op5,
    Op6,
    Op7,
    Op8,
    Op9,
    Op10,
    Op11,
    Op12,
    Op13,
    Op14,
    Op15,
    Op16,
    OpIf,
    OpElse,
    OpEndIf,
    OpVerify,
    OpReturn,
    OpDup,
    OpDrop,
    OpSwap,
    OpOver,
    OpEqual,
    OpEqualVerify,
    OpAdd,
    OpSub,
    Op1Add,
    Op1Sub,
    OpNumEqual,
    OpLessThan,
    OpGreaterThan,
    OpSha256,
    OpHash160,
    OpHash256,
    OpCheckSig,
    OpCheckMultiSig,
    OpCheckLockTimeVerify,
    OpCheckSequenceVerify,
    OpNotIf,
    OpToAltStack,
    OpFromAltStack,
    OpSize,
    Op0NotEqual,
    OpCheckSigVerify,
    OpCheckMultiSigVerify,
    OpCheckSigAdd,
}

#[derive(Deserialize)]
struct RawScript {
    ops: Vec<Opcode>,
}

/// Normalize empty `PushBytes(vec![])` to `Opcode::OpFalse` so `to_bytes()` and
/// `to_bitcoin_script()` always produce identical encodings (preventing txid malleability).
fn normalize_opcode(op: Opcode) -> Opcode {
    match op {
        Opcode::PushBytes(b) if b.is_empty() => Opcode::OpFalse,
        other => other,
    }
}

/// A Bitcoin Script program (sequence of opcodes and data pushes).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(from = "RawScript")]
pub struct Script {
    pub ops: Vec<Opcode>,
}

impl From<RawScript> for Script {
    fn from(raw: RawScript) -> Self {
        Self::new(raw.ops)
    }
}

/// Execution context passed into the Script VM for signature and timelock verification.
pub struct ScriptContext<'a> {
    pub sighash: Hash256,
    pub tx_lock_time: u64,
    pub input_sequence: u32,
    pub witness: &'a [Vec<u8>],
}

impl Script {
    pub fn new(ops: Vec<Opcode>) -> Self {
        Self {
            ops: ops.into_iter().map(normalize_opcode).collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Standard P2PKH locking script: `OP_DUP OP_HASH160 <20-byte pkh> OP_EQUALVERIFY OP_CHECKSIG`.
    pub fn p2pkh(pubkey_hash: Hash160) -> Self {
        Self::new(vec![
            Opcode::OpDup,
            Opcode::OpHash160,
            Opcode::PushBytes(pubkey_hash.to_vec()),
            Opcode::OpEqualVerify,
            Opcode::OpCheckSig,
        ])
    }

    /// Standard P2SH locking script: `OP_HASH160 <20-byte script_hash> OP_EQUAL`.
    pub fn p2sh(script_hash: Hash160) -> Self {
        Self::new(vec![
            Opcode::OpHash160,
            Opcode::PushBytes(script_hash.to_vec()),
            Opcode::OpEqual,
        ])
    }

    /// Standard Native SegWit v0 P2WPKH locking script: `OP_0 <20-byte pkh>`.
    pub fn p2wpkh(pubkey_hash: Hash160) -> Self {
        Self::new(vec![
            Opcode::OpFalse,
            Opcode::PushBytes(pubkey_hash.to_vec()),
        ])
    }

    /// Standard Native SegWit v0 P2WSH locking script: `OP_0 <32-byte script_hash>`.
    pub fn p2wsh(script_hash: Hash256) -> Self {
        Self::new(vec![
            Opcode::OpFalse,
            Opcode::PushBytes(script_hash.to_vec()),
        ])
    }

    /// Standard Taproot v1 P2TR locking script: `OP_1 <32-byte xonly_pubkey>`.
    pub fn p2tr(xonly_pubkey: Hash256) -> Self {
        Self::new(vec![
            Opcode::Op1,
            Opcode::PushBytes(xonly_pubkey.to_vec()),
        ])
    }

    /// Provably unspendable OP_RETURN data-anchoring script (e.g., witness commitment or memo).
    pub fn op_return(data: Vec<u8>) -> Self {
        Self::new(vec![Opcode::OpReturn, Opcode::PushBytes(data)])
    }

    /// Standard M-of-N Multisig redeem script: `OP_M <pk1> ... <pkN> OP_N OP_CHECKMULTISIG`.
    pub fn multisig(m: u8, pubkeys: Vec<Vec<u8>>) -> Result<Self, ScriptError> {
        let n = pubkeys.len();
        if m == 0 || (m as usize) > n || n > MAX_PUBKEYS_PER_MULTISIG {
            return Err(ScriptError::InvalidMultisig);
        }
        let mut ops = Vec::with_capacity(n + 3);
        ops.push(small_int_to_op(m as i64));
        for pk in pubkeys {
            ops.push(Opcode::PushBytes(pk));
        }
        ops.push(small_int_to_op(n as i64));
        ops.push(Opcode::OpCheckMultiSig);
        Ok(Self::new(ops))
    }

    /// Hash Time-Locked Contract (HTLC) — core building block of the Lightning Network.
    /// Spendable by `recipient_pkh` with secret preimage of `payment_hash`, OR refunded to `refund_pkh` after `timeout`.
    pub fn htlc(
        payment_hash: Hash256,
        recipient_pkh: Hash160,
        refund_pkh: Hash160,
        timeout_locktime: u64,
    ) -> Self {
        Self::new(vec![
            Opcode::OpIf,
            Opcode::OpSha256,
            Opcode::PushBytes(payment_hash.to_vec()),
            Opcode::OpEqualVerify,
            Opcode::OpDup,
            Opcode::OpHash160,
            Opcode::PushBytes(recipient_pkh.to_vec()),
            Opcode::OpElse,
            Opcode::PushBytes(encode_script_num(timeout_locktime as i64)),
            Opcode::OpCheckLockTimeVerify,
            Opcode::OpDrop,
            Opcode::OpDup,
            Opcode::OpHash160,
            Opcode::PushBytes(refund_pkh.to_vec()),
            Opcode::OpEndIf,
            Opcode::OpEqualVerify,
            Opcode::OpCheckSig,
        ])
    }

    /// Build the appropriate locking `scriptPubKey` from any valid address string.
    pub fn from_address(address: &str, network: Network) -> Result<Self, ScriptError> {
        match decode_address(address, network)? {
            DecodedAddress::P2pkh(h) => Ok(Self::p2pkh(h)),
            DecodedAddress::P2sh(h) => Ok(Self::p2sh(h)),
            DecodedAddress::P2wpkh(h) => Ok(Self::p2wpkh(h)),
            DecodedAddress::P2wsh(h) => Ok(Self::p2wsh(h)),
            DecodedAddress::P2tr(pk) => Ok(Self::p2tr(pk)),
        }
    }

    /// P2PKH unlocking script: `<sig> <pubkey>`.
    pub fn p2pkh_sig(sig: Vec<u8>, pubkey: Vec<u8>) -> Self {
        Self::new(vec![Opcode::PushBytes(sig), Opcode::PushBytes(pubkey)])
    }

    /// Check if this script is a Native SegWit v0 P2WPKH output (`OP_0 <20 bytes>`).
    pub fn is_p2wpkh(&self) -> Option<Hash160> {
        if self.ops.len() == 2 && self.ops[0] == Opcode::OpFalse {
            if let Opcode::PushBytes(ref b) = self.ops[1] {
                if b.len() == 20 {
                    let mut h = [0u8; 20];
                    h.copy_from_slice(b);
                    return Some(h);
                }
            }
        }
        None
    }

    /// Check if this script is a Native SegWit v0 P2WSH output (`OP_0 <32 bytes>`).
    pub fn is_p2wsh(&self) -> Option<Hash256> {
        if self.ops.len() == 2 && self.ops[0] == Opcode::OpFalse {
            if let Opcode::PushBytes(ref b) = self.ops[1] {
                if b.len() == 32 {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(b);
                    return Some(h);
                }
            }
        }
        None
    }

    /// Check if this script is a Taproot v1 P2TR output (`OP_1 <32 bytes>`).
    pub fn is_p2tr(&self) -> Option<Hash256> {
        if self.ops.len() == 2 && self.ops[0] == Opcode::Op1 {
            if let Opcode::PushBytes(ref b) = self.ops[1] {
                if b.len() == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(b);
                    return Some(pk);
                }
            }
        }
        None
    }

    /// Check if this script is a standard P2PKH output.
    pub fn is_p2pkh(&self) -> Option<Hash160> {
        if self.ops.len() == 5
            && self.ops[0] == Opcode::OpDup
            && self.ops[1] == Opcode::OpHash160
            && self.ops[3] == Opcode::OpEqualVerify
            && self.ops[4] == Opcode::OpCheckSig
        {
            if let Opcode::PushBytes(ref b) = self.ops[2] {
                if b.len() == 20 {
                    let mut h = [0u8; 20];
                    h.copy_from_slice(b);
                    return Some(h);
                }
            }
        }
        None
    }

    /// Check if this script is a P2SH output (`OP_HASH160 <20 bytes> OP_EQUAL`).
    pub fn is_p2sh(&self) -> Option<Hash160> {
        if self.ops.len() == 3
            && self.ops[0] == Opcode::OpHash160
            && self.ops[2] == Opcode::OpEqual
        {
            if let Opcode::PushBytes(ref b) = self.ops[1] {
                if b.len() == 20 {
                    let mut h = [0u8; 20];
                    h.copy_from_slice(b);
                    return Some(h);
                }
            }
        }
        None
    }

    pub fn is_op_return(&self) -> bool {
        matches!(self.ops.first(), Some(Opcode::OpReturn))
    }

    /// Returns true iff every opcode in this script is a pure data push (BIP16 push-only requirement for P2SH scriptSig).
    pub fn is_push_only(&self) -> bool {
        self.ops.iter().all(|op| {
            matches!(
                op,
                Opcode::OpFalse
                    | Opcode::PushBytes(_)
                    | Opcode::Op1
                    | Opcode::Op2
                    | Opcode::Op3
                    | Opcode::Op4
                    | Opcode::Op5
                    | Opcode::Op6
                    | Opcode::Op7
                    | Opcode::Op8
                    | Opcode::Op9
                    | Opcode::Op10
                    | Opcode::Op11
                    | Opcode::Op12
                    | Opcode::Op13
                    | Opcode::Op14
                    | Opcode::Op15
                    | Opcode::Op16
            )
        })
    }

    /// Deterministic binary serialization of the script for txid/sighash & P2SH hashing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for op in &self.ops {
            match op {
                Opcode::OpFalse => out.push(0x00),
                Opcode::PushBytes(b) => {
                    if b.is_empty() {
                        out.push(0x00);
                    } else {
                        out.push(0x4c); // OP_PUSHDATA
                        let len = u32::try_from(b.len())
                            .expect("script push element length exceeds u32::MAX");
                        out.extend_from_slice(&len.to_le_bytes());
                        out.extend_from_slice(b);
                    }
                }
                Opcode::Op1 => out.push(0x51),
                Opcode::Op2 => out.push(0x52),
                Opcode::Op3 => out.push(0x53),
                Opcode::Op4 => out.push(0x54),
                Opcode::Op5 => out.push(0x55),
                Opcode::Op6 => out.push(0x56),
                Opcode::Op7 => out.push(0x57),
                Opcode::Op8 => out.push(0x58),
                Opcode::Op9 => out.push(0x59),
                Opcode::Op10 => out.push(0x5a),
                Opcode::Op11 => out.push(0x5b),
                Opcode::Op12 => out.push(0x5c),
                Opcode::Op13 => out.push(0x5d),
                Opcode::Op14 => out.push(0x5e),
                Opcode::Op15 => out.push(0x5f),
                Opcode::Op16 => out.push(0x60),
                Opcode::OpIf => out.push(0x63),
                Opcode::OpElse => out.push(0x67),
                Opcode::OpEndIf => out.push(0x68),
                Opcode::OpVerify => out.push(0x69),
                Opcode::OpReturn => out.push(0x6a),
                Opcode::OpDup => out.push(0x76),
                Opcode::OpDrop => out.push(0x75),
                Opcode::OpSwap => out.push(0x7c),
                Opcode::OpOver => out.push(0x78),
                Opcode::OpEqual => out.push(0x87),
                Opcode::OpEqualVerify => out.push(0x88),
                Opcode::OpAdd => out.push(0x93),
                Opcode::OpSub => out.push(0x94),
                Opcode::Op1Add => out.push(0x8b),
                Opcode::Op1Sub => out.push(0x8c),
                Opcode::OpNumEqual => out.push(0x9c),
                Opcode::OpLessThan => out.push(0x9f),
                Opcode::OpGreaterThan => out.push(0xa0),
                Opcode::OpSha256 => out.push(0xa8),
                Opcode::OpHash160 => out.push(0xa9),
                Opcode::OpHash256 => out.push(0xaa),
                Opcode::OpCheckSig => out.push(0xac),
                Opcode::OpCheckMultiSig => out.push(0xae),
                Opcode::OpCheckLockTimeVerify => out.push(0xb1),
                Opcode::OpCheckSequenceVerify => out.push(0xb2),
                Opcode::OpNotIf => out.push(0x64),
                Opcode::OpToAltStack => out.push(0x6b),
                Opcode::OpFromAltStack => out.push(0x6c),
                Opcode::OpSize => out.push(0x82),
                Opcode::Op0NotEqual => out.push(0x92),
                Opcode::OpCheckSigVerify => out.push(0xad),
                Opcode::OpCheckMultiSigVerify => out.push(0xaf),
                Opcode::OpCheckSigAdd => out.push(0xba),
            }
        }
        out
    }

    /// Deserialize deterministic binary script bytes produced by [`Script::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ScriptError> {
        let mut ops = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            let op = match b {
                0x00 => Opcode::OpFalse,
                0x4c => {
                    if i + 4 > bytes.len() {
                        return Err(ScriptError::WitnessError("truncated OP_PUSHDATA length".into()));
                    }
                    let len = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
                    i += 4;
                    if i + len > bytes.len() {
                        return Err(ScriptError::WitnessError("truncated OP_PUSHDATA payload".into()));
                    }
                    let data = bytes[i..i + len].to_vec();
                    i += len;
                    if data.is_empty() {
                        Opcode::OpFalse
                    } else {
                        Opcode::PushBytes(data)
                    }
                }
                0x51 => Opcode::Op1,
                0x52 => Opcode::Op2,
                0x53 => Opcode::Op3,
                0x54 => Opcode::Op4,
                0x55 => Opcode::Op5,
                0x56 => Opcode::Op6,
                0x57 => Opcode::Op7,
                0x58 => Opcode::Op8,
                0x59 => Opcode::Op9,
                0x5a => Opcode::Op10,
                0x5b => Opcode::Op11,
                0x5c => Opcode::Op12,
                0x5d => Opcode::Op13,
                0x5e => Opcode::Op14,
                0x5f => Opcode::Op15,
                0x60 => Opcode::Op16,
                0x63 => Opcode::OpIf,
                0x64 => Opcode::OpNotIf,
                0x67 => Opcode::OpElse,
                0x68 => Opcode::OpEndIf,
                0x69 => Opcode::OpVerify,
                0x6a => Opcode::OpReturn,
                0x6b => Opcode::OpToAltStack,
                0x6c => Opcode::OpFromAltStack,
                0x75 => Opcode::OpDrop,
                0x76 => Opcode::OpDup,
                0x78 => Opcode::OpOver,
                0x7c => Opcode::OpSwap,
                0x82 => Opcode::OpSize,
                0x87 => Opcode::OpEqual,
                0x88 => Opcode::OpEqualVerify,
                0x8b => Opcode::Op1Add,
                0x8c => Opcode::Op1Sub,
                0x92 => Opcode::Op0NotEqual,
                0x93 => Opcode::OpAdd,
                0x94 => Opcode::OpSub,
                0x9c => Opcode::OpNumEqual,
                0x9f => Opcode::OpLessThan,
                0xa0 => Opcode::OpGreaterThan,
                0xa8 => Opcode::OpSha256,
                0xa9 => Opcode::OpHash160,
                0xaa => Opcode::OpHash256,
                0xac => Opcode::OpCheckSig,
                0xad => Opcode::OpCheckSigVerify,
                0xae => Opcode::OpCheckMultiSig,
                0xaf => Opcode::OpCheckMultiSigVerify,
                0xb1 => Opcode::OpCheckLockTimeVerify,
                0xb2 => Opcode::OpCheckSequenceVerify,
                0xba => Opcode::OpCheckSigAdd,
                other => {
                    return Err(ScriptError::WitnessError(format!(
                        "unsupported script byte 0x{other:02x}"
                    )));
                }
            };
            ops.push(op);
        }
        Ok(Self::new(ops))
    }

    pub fn script_hash(&self) -> Hash160 {
        hash160(&self.to_bytes())
    }

    /// Convert to canonical Bitcoin consensus `ScriptBuf` bytes (`bitcoin::ScriptBuf`).
    pub fn to_bitcoin_script(&self) -> bitcoin::ScriptBuf {
        use bitcoin::opcodes::all::*;
        use bitcoin::script::{Builder, PushBytesBuf};

        let mut raw = Vec::new();
        for op in &self.ops {
            match op {
                Opcode::OpFalse => raw.push(OP_PUSHBYTES_0.to_u8()),
                Opcode::PushBytes(bytes) => {
                    if let Ok(pb) = PushBytesBuf::try_from(bytes.clone()) {
                        raw.extend_from_slice(Builder::new().push_slice(pb).as_bytes());
                    } else if bytes.len() <= u16::MAX as usize {
                        raw.push(0x4d); // OP_PUSHDATA2
                        raw.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                        raw.extend_from_slice(bytes);
                    } else {
                        raw.push(0x4e); // OP_PUSHDATA4
                        raw.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                        raw.extend_from_slice(bytes);
                    }
                }
                Opcode::Op1 => raw.push(OP_PUSHNUM_1.to_u8()),
                Opcode::Op2 => raw.push(OP_PUSHNUM_2.to_u8()),
                Opcode::Op3 => raw.push(OP_PUSHNUM_3.to_u8()),
                Opcode::Op4 => raw.push(OP_PUSHNUM_4.to_u8()),
                Opcode::Op5 => raw.push(OP_PUSHNUM_5.to_u8()),
                Opcode::Op6 => raw.push(OP_PUSHNUM_6.to_u8()),
                Opcode::Op7 => raw.push(OP_PUSHNUM_7.to_u8()),
                Opcode::Op8 => raw.push(OP_PUSHNUM_8.to_u8()),
                Opcode::Op9 => raw.push(OP_PUSHNUM_9.to_u8()),
                Opcode::Op10 => raw.push(OP_PUSHNUM_10.to_u8()),
                Opcode::Op11 => raw.push(OP_PUSHNUM_11.to_u8()),
                Opcode::Op12 => raw.push(OP_PUSHNUM_12.to_u8()),
                Opcode::Op13 => raw.push(OP_PUSHNUM_13.to_u8()),
                Opcode::Op14 => raw.push(OP_PUSHNUM_14.to_u8()),
                Opcode::Op15 => raw.push(OP_PUSHNUM_15.to_u8()),
                Opcode::Op16 => raw.push(OP_PUSHNUM_16.to_u8()),
                Opcode::OpIf => raw.push(OP_IF.to_u8()),
                Opcode::OpElse => raw.push(OP_ELSE.to_u8()),
                Opcode::OpEndIf => raw.push(OP_ENDIF.to_u8()),
                Opcode::OpVerify => raw.push(OP_VERIFY.to_u8()),
                Opcode::OpReturn => raw.push(OP_RETURN.to_u8()),
                Opcode::OpDup => raw.push(OP_DUP.to_u8()),
                Opcode::OpDrop => raw.push(OP_DROP.to_u8()),
                Opcode::OpSwap => raw.push(OP_SWAP.to_u8()),
                Opcode::OpOver => raw.push(OP_OVER.to_u8()),
                Opcode::OpEqual => raw.push(OP_EQUAL.to_u8()),
                Opcode::OpEqualVerify => raw.push(OP_EQUALVERIFY.to_u8()),
                Opcode::OpAdd => raw.push(OP_ADD.to_u8()),
                Opcode::OpSub => raw.push(OP_SUB.to_u8()),
                Opcode::Op1Add => raw.push(OP_1ADD.to_u8()),
                Opcode::Op1Sub => raw.push(OP_1SUB.to_u8()),
                Opcode::OpNumEqual => raw.push(OP_NUMEQUAL.to_u8()),
                Opcode::OpLessThan => raw.push(OP_LESSTHAN.to_u8()),
                Opcode::OpGreaterThan => raw.push(OP_GREATERTHAN.to_u8()),
                Opcode::OpSha256 => raw.push(OP_SHA256.to_u8()),
                Opcode::OpHash160 => raw.push(OP_HASH160.to_u8()),
                Opcode::OpHash256 => raw.push(OP_HASH256.to_u8()),
                Opcode::OpCheckSig => raw.push(OP_CHECKSIG.to_u8()),
                Opcode::OpCheckMultiSig => raw.push(OP_CHECKMULTISIG.to_u8()),
                Opcode::OpCheckLockTimeVerify => raw.push(OP_CLTV.to_u8()),
                Opcode::OpCheckSequenceVerify => raw.push(OP_CSV.to_u8()),
                Opcode::OpNotIf => raw.push(OP_NOTIF.to_u8()),
                Opcode::OpToAltStack => raw.push(OP_TOALTSTACK.to_u8()),
                Opcode::OpFromAltStack => raw.push(OP_FROMALTSTACK.to_u8()),
                Opcode::OpSize => raw.push(OP_SIZE.to_u8()),
                Opcode::Op0NotEqual => raw.push(OP_0NOTEQUAL.to_u8()),
                Opcode::OpCheckSigVerify => raw.push(OP_CHECKSIGVERIFY.to_u8()),
                Opcode::OpCheckMultiSigVerify => raw.push(OP_CHECKMULTISIGVERIFY.to_u8()),
                Opcode::OpCheckSigAdd => raw.push(OP_CHECKSIGADD.to_u8()),
            }
        }
        bitcoin::ScriptBuf::from_bytes(raw)
    }

    /// Parse standard Bitcoin consensus `Script` bytes into The Coin's `Script` AST.
    pub fn from_bitcoin_script(script: &bitcoin::Script) -> Result<Self, ScriptError> {
        let parsed = Self::parse_historical_bitcoin_script(script)?;
        if parsed.to_bitcoin_script().as_script() != script {
            return Err(ScriptError::WitnessError("non-canonical push encoding".into()));
        }
        Ok(parsed)
    }

    pub(crate) fn parse_historical_bitcoin_script(script: &bitcoin::Script) -> Result<Self, ScriptError> {
        use bitcoin::opcodes::all::*;
        use bitcoin::script::Instruction;

        let mut ops = Vec::new();
        for inst in script.instructions() {
            match inst {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.is_empty() {
                        ops.push(Opcode::OpFalse);
                    } else {
                        ops.push(Opcode::PushBytes(bytes.as_bytes().to_vec()));
                    }
                }
                Ok(Instruction::Op(op)) => {
                    let mapped = match op {
                        OP_PUSHBYTES_0 => Opcode::OpFalse,
                        OP_PUSHNUM_1 => Opcode::Op1,
                        OP_PUSHNUM_2 => Opcode::Op2,
                        OP_PUSHNUM_3 => Opcode::Op3,
                        OP_PUSHNUM_4 => Opcode::Op4,
                        OP_PUSHNUM_5 => Opcode::Op5,
                        OP_PUSHNUM_6 => Opcode::Op6,
                        OP_PUSHNUM_7 => Opcode::Op7,
                        OP_PUSHNUM_8 => Opcode::Op8,
                        OP_PUSHNUM_9 => Opcode::Op9,
                        OP_PUSHNUM_10 => Opcode::Op10,
                        OP_PUSHNUM_11 => Opcode::Op11,
                        OP_PUSHNUM_12 => Opcode::Op12,
                        OP_PUSHNUM_13 => Opcode::Op13,
                        OP_PUSHNUM_14 => Opcode::Op14,
                        OP_PUSHNUM_15 => Opcode::Op15,
                        OP_PUSHNUM_16 => Opcode::Op16,
                        OP_IF => Opcode::OpIf,
                        OP_ELSE => Opcode::OpElse,
                        OP_ENDIF => Opcode::OpEndIf,
                        OP_VERIFY => Opcode::OpVerify,
                        OP_RETURN => Opcode::OpReturn,
                        OP_DUP => Opcode::OpDup,
                        OP_DROP => Opcode::OpDrop,
                        OP_SWAP => Opcode::OpSwap,
                        OP_OVER => Opcode::OpOver,
                        OP_EQUAL => Opcode::OpEqual,
                        OP_EQUALVERIFY => Opcode::OpEqualVerify,
                        OP_ADD => Opcode::OpAdd,
                        OP_SUB => Opcode::OpSub,
                        OP_1ADD => Opcode::Op1Add,
                        OP_1SUB => Opcode::Op1Sub,
                        OP_NUMEQUAL => Opcode::OpNumEqual,
                        OP_LESSTHAN => Opcode::OpLessThan,
                        OP_GREATERTHAN => Opcode::OpGreaterThan,
                        OP_SHA256 => Opcode::OpSha256,
                        OP_HASH160 => Opcode::OpHash160,
                        OP_HASH256 => Opcode::OpHash256,
                        OP_CHECKSIG => Opcode::OpCheckSig,
                        OP_CHECKMULTISIG => Opcode::OpCheckMultiSig,
                        OP_CLTV => Opcode::OpCheckLockTimeVerify,
                        OP_CSV => Opcode::OpCheckSequenceVerify,
                        OP_NOTIF => Opcode::OpNotIf,
                        OP_TOALTSTACK => Opcode::OpToAltStack,
                        OP_FROMALTSTACK => Opcode::OpFromAltStack,
                        OP_SIZE => Opcode::OpSize,
                        OP_0NOTEQUAL => Opcode::Op0NotEqual,
                        OP_CHECKSIGVERIFY => Opcode::OpCheckSigVerify,
                        OP_CHECKMULTISIGVERIFY => Opcode::OpCheckMultiSigVerify,
                        OP_CHECKSIGADD => Opcode::OpCheckSigAdd,
                        _ => {
                            return Err(ScriptError::WitnessError(format!(
                                "unsupported Bitcoin opcode {op:?}"
                            )))
                        }
                    };
                    ops.push(mapped);
                }
                Err(e) => {
                    return Err(ScriptError::WitnessError(format!(
                        "malformed Bitcoin script: {e}"
                    )))
                }
            }
        }
        Ok(Self::new(ops))
    }
}

/// Verify an input's `script_sig` + `witness` against the previous output's `script_pubkey`.
pub fn verify_script(
    script_sig: &Script,
    script_pubkey: &Script,
    ctx: &ScriptContext<'_>,
) -> Result<(), ScriptError> {
    verify_script_with_version(script_sig, script_pubkey, ctx, 2)
}

/// Verify an input's `script_sig` + `witness` against `script_pubkey` with explicit transaction version.
pub fn verify_script_with_version(
    script_sig: &Script,
    script_pubkey: &Script,
    ctx: &ScriptContext<'_>,
    tx_version: u32,
) -> Result<(), ScriptError> {
    if script_sig.to_bytes().len() > MAX_SCRIPT_SIZE
        || script_pubkey.to_bytes().len() > MAX_SCRIPT_SIZE
    {
        return Err(ScriptError::ScriptTooLarge);
    }

    // 1. Native SegWit v0 P2WPKH: witness must be [ecdsa_sig, compressed_pubkey] and script_sig must be empty.
    if let Some(pkh) = script_pubkey.is_p2wpkh() {
        if !script_sig.is_empty() {
            return Err(ScriptError::WitnessError(
                "non-empty script_sig for native SegWit P2WPKH".into(),
            ));
        }
        if ctx.witness.len() != 2 {
            return Err(ScriptError::WitnessError(format!(
                "expected 2 witness items for P2WPKH, got {}",
                ctx.witness.len()
            )));
        }
        let sig = &ctx.witness[0];
        let pubkey = &ctx.witness[1];
        if pubkey.len() != 33 || !matches!(pubkey[0], 0x02 | 0x03) {
            return Err(ScriptError::WitnessError(
                "P2WPKH requires a 33-byte compressed public key".into(),
            ));
        }
        if hash160(pubkey) != pkh {
            return Err(ScriptError::EqualVerifyFailed);
        }
        if !verify_ecdsa(pubkey, &ctx.sighash, sig) {
            return Err(ScriptError::EvalFalse);
        }
        return Ok(());
    }

    // 2. Taproot v1 P2TR key-path spend: witness must be [64-byte BIP340 Schnorr signature].
    if let Some(xonly_pk) = script_pubkey.is_p2tr() {
        if !script_sig.is_empty() {
            return Err(ScriptError::WitnessError(
                "non-empty script_sig for Taproot P2TR".into(),
            ));
        }
        if ctx.witness.len() != 1 {
            return Err(ScriptError::WitnessError(format!(
                "expected 1 Schnorr witness item for P2TR, got {}",
                ctx.witness.len()
            )));
        }
        if !verify_schnorr(&xonly_pk, &ctx.sighash, &ctx.witness[0]) {
            return Err(ScriptError::EvalFalse);
        }
        return Ok(());
    }

    // BIP16: P2SH scriptSig must contain push-only opcodes.
    let is_p2sh = script_pubkey.is_p2sh().is_some();
    if is_p2sh && !script_sig.is_push_only() {
        return Err(ScriptError::NonPushOnlyScriptSig);
    }

    // 3. Standard Script VM execution: run script_sig, then script_pubkey on the resulting stack.
    let mut stack: Vec<Vec<u8>> = Vec::new();
    execute_ops_with_version(&script_sig.ops, &mut stack, ctx, tx_version)?;
    let saved_stack = stack.clone();
    execute_ops_with_version(&script_pubkey.ops, &mut stack, ctx, tx_version)?;

    if !stack_top_is_true(&stack) {
        return Err(ScriptError::EvalFalse);
    }

    // 4. BIP16 P2SH: if script_pubkey is P2SH, deserialize the top item of saved_stack as the redeemScript and execute it.
    if is_p2sh {
        let mut p2sh_stack = saved_stack;
        let redeem_bytes = p2sh_stack
            .pop()
            .ok_or(ScriptError::StackUnderflow("P2SH redeemScript"))?;
        if redeem_bytes.len() > MAX_SCRIPT_SIZE {
            return Err(ScriptError::ScriptTooLarge);
        }
        let redeem_script =
            Script::parse_historical_bitcoin_script(bitcoin::Script::from_bytes(&redeem_bytes))
                .map_err(|_| ScriptError::EvalFalse)?;
        if redeem_script.to_bytes().len() > MAX_SCRIPT_SIZE {
            return Err(ScriptError::ScriptTooLarge);
        }
        execute_ops_with_version(&redeem_script.ops, &mut p2sh_stack, ctx, tx_version)?;
        if !stack_top_is_true(&p2sh_stack) {
            return Err(ScriptError::EvalFalse);
        }
    }

    Ok(())
}

/// Execute a parsed Bitcoin Script using canonical prehashed ECDSA signatures
/// (`<der_sig || sighash_byte>`, as produced by Bitcoin Core / Ledger / PSBTs).
pub fn execute_bitcoin_script(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
) -> Result<(), ScriptError> {
    execute_bitcoin_script_with_version(ops, stack, ctx, 2)
}

/// Execution mode for the Script VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptExecMode {
    Native,
    Bitcoin,
    Tapscript,
}

/// Execute a parsed Bitcoin Script with an explicit transaction version for BIP112 `OP_CSV`.
pub fn execute_bitcoin_script_with_version(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
    tx_version: u32,
) -> Result<(), ScriptError> {
    execute_ops_with_mode(ops, stack, ctx, ScriptExecMode::Bitcoin, tx_version)?;
    if !stack_top_is_true(stack) {
        return Err(ScriptError::EvalFalse);
    }
    Ok(())
}

/// Execute a parsed BIP-342 Tapscript with Schnorr verification and `OP_CHECKSIGADD`.
pub fn execute_tapscript_with_version(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
    tx_version: u32,
) -> Result<(), ScriptError> {
    execute_ops_with_mode(ops, stack, ctx, ScriptExecMode::Tapscript, tx_version)?;
    if !stack_top_is_true(stack) {
        return Err(ScriptError::EvalFalse);
    }
    Ok(())
}

fn is_push_opcode(op: &Opcode) -> bool {
    matches!(
        op,
        Opcode::OpFalse
            | Opcode::PushBytes(_)
            | Opcode::Op1
            | Opcode::Op2
            | Opcode::Op3
            | Opcode::Op4
            | Opcode::Op5
            | Opcode::Op6
            | Opcode::Op7
            | Opcode::Op8
            | Opcode::Op9
            | Opcode::Op10
            | Opcode::Op11
            | Opcode::Op12
            | Opcode::Op13
            | Opcode::Op14
            | Opcode::Op15
            | Opcode::Op16
    )
}

fn verify_sig_dispatch(pubkey: &[u8], sighash: &Hash256, sig: &[u8], bitcoin_prehash: bool) -> bool {
    if !bitcoin_prehash {
        return verify_ecdsa(pubkey, sighash, sig);
    }
    let Some((_hash_ty, der_bytes)) = sig.split_last() else {
        return false;
    };
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let Ok(pk) = bitcoin::secp256k1::PublicKey::from_slice(pubkey) else {
        return false;
    };
    let Ok(ecdsa_sig) = bitcoin::secp256k1::ecdsa::Signature::from_der(der_bytes) else {
        return false;
    };
    let Ok(msg) = bitcoin::secp256k1::Message::from_digest_slice(sighash) else {
        return false;
    };
    secp.verify_ecdsa(&msg, &ecdsa_sig, &pk).is_ok()
}

/// BIP-342 Tapscript signature check used by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD`:
/// - Empty pubkey: immediate script failure (`Err(ScriptError::VerifyFailed)`).
/// - 32-byte x-only pubkey: empty sig -> `Ok(false)`; 64-byte or 65-byte (with valid non-0x00
///   sighash byte) sig must pass BIP-340 Schnorr verification or fail the script immediately.
/// - Non-empty, non-32-byte unknown pubkey type: empty sig -> `Ok(false)`, non-empty sig -> `Ok(true)`.
fn verify_tapscript_sig(
    pubkey: &[u8],
    sighash: &Hash256,
    sig: &[u8],
) -> Result<bool, ScriptError> {
    if pubkey.is_empty() {
        return Err(ScriptError::VerifyFailed);
    }
    if pubkey.len() != 32 {
        return Ok(!sig.is_empty());
    }
    if sig.is_empty() {
        return Ok(false);
    }
    let sig_bytes = match sig.len() {
        64 => sig,
        65 => {
            let sighash_byte = sig[64];
            if sighash_byte == 0x00
                || bitcoin::TapSighashType::from_consensus_u8(sighash_byte).is_err()
            {
                return Err(ScriptError::VerifyFailed);
            }
            &sig[..64]
        }
        _ => return Err(ScriptError::VerifyFailed),
    };
    if !verify_schnorr(pubkey, sighash, sig_bytes) {
        return Err(ScriptError::VerifyFailed);
    }
    Ok(true)
}

fn execute_ops_with_version(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
    tx_version: u32,
) -> Result<(), ScriptError> {
    execute_ops_with_mode(ops, stack, ctx, ScriptExecMode::Native, tx_version)
}

fn execute_ops_with_mode(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
    mode: ScriptExecMode,
    tx_version: u32,
) -> Result<(), ScriptError> {
    if stack.len() > MAX_STACK_SIZE {
        return Err(ScriptError::StackOverflow);
    }
    const MAX_CONDITIONAL_DEPTH: usize = 100;
    let mut cond_stack: Vec<bool> = Vec::new();
    let mut false_depth: usize = 0;
    let mut altstack: Vec<Vec<u8>> = Vec::new();
    let mut op_count: usize = 0;
    let bitcoin_prehash = mode == ScriptExecMode::Bitcoin;

    for op in ops {
        if let Opcode::PushBytes(b) = op {
            if b.len() > MAX_SCRIPT_ELEMENT_SIZE {
                return Err(ScriptError::PushSizeExceeded);
            }
        }
        if mode != ScriptExecMode::Tapscript && !is_push_opcode(op) {
            op_count += 1;
            if op_count > MAX_OPS_PER_SCRIPT {
                return Err(ScriptError::OpCountExceeded);
            }
        }
        let executing = false_depth == 0;

        match op {
            Opcode::OpIf => {
                if cond_stack.len() >= MAX_CONDITIONAL_DEPTH {
                    return Err(ScriptError::OpCountExceeded);
                }
                let branch = if executing {
                    let top = stack.pop().ok_or(ScriptError::StackUnderflow("OP_IF"))?;
                    is_truthy(&top)
                } else {
                    false
                };
                if !branch {
                    false_depth += 1;
                }
                cond_stack.push(branch);
                continue;
            }
            Opcode::OpNotIf => {
                if cond_stack.len() >= MAX_CONDITIONAL_DEPTH {
                    return Err(ScriptError::OpCountExceeded);
                }
                let branch = if executing {
                    let top = stack.pop().ok_or(ScriptError::StackUnderflow("OP_NOTIF"))?;
                    !is_truthy(&top)
                } else {
                    false
                };
                if !branch {
                    false_depth += 1;
                }
                cond_stack.push(branch);
                continue;
            }
            Opcode::OpElse => {
                let last = cond_stack
                    .last_mut()
                    .ok_or(ScriptError::UnbalancedConditional)?;
                if *last {
                    false_depth += 1;
                } else {
                    false_depth = false_depth.saturating_sub(1);
                }
                *last = !*last;
                continue;
            }
            Opcode::OpEndIf => {
                let popped = cond_stack.pop().ok_or(ScriptError::UnbalancedConditional)?;
                if !popped {
                    false_depth = false_depth.saturating_sub(1);
                }
                continue;
            }
            _ => {}
        }

        if !executing {
            continue;
        }

        match op {
            Opcode::OpFalse => push_with_limit(stack, altstack.len(), vec![])?,
            Opcode::PushBytes(b) => push_with_limit(stack, altstack.len(), b.clone())?,
            Opcode::Op1 => push_with_limit(stack, altstack.len(), encode_script_num(1))?,
            Opcode::Op2 => push_with_limit(stack, altstack.len(), encode_script_num(2))?,
            Opcode::Op3 => push_with_limit(stack, altstack.len(), encode_script_num(3))?,
            Opcode::Op4 => push_with_limit(stack, altstack.len(), encode_script_num(4))?,
            Opcode::Op5 => push_with_limit(stack, altstack.len(), encode_script_num(5))?,
            Opcode::Op6 => push_with_limit(stack, altstack.len(), encode_script_num(6))?,
            Opcode::Op7 => push_with_limit(stack, altstack.len(), encode_script_num(7))?,
            Opcode::Op8 => push_with_limit(stack, altstack.len(), encode_script_num(8))?,
            Opcode::Op9 => push_with_limit(stack, altstack.len(), encode_script_num(9))?,
            Opcode::Op10 => push_with_limit(stack, altstack.len(), encode_script_num(10))?,
            Opcode::Op11 => push_with_limit(stack, altstack.len(), encode_script_num(11))?,
            Opcode::Op12 => push_with_limit(stack, altstack.len(), encode_script_num(12))?,
            Opcode::Op13 => push_with_limit(stack, altstack.len(), encode_script_num(13))?,
            Opcode::Op14 => push_with_limit(stack, altstack.len(), encode_script_num(14))?,
            Opcode::Op15 => push_with_limit(stack, altstack.len(), encode_script_num(15))?,
            Opcode::Op16 => push_with_limit(stack, altstack.len(), encode_script_num(16))?,
            Opcode::OpReturn => return Err(ScriptError::OpReturn),
            Opcode::OpVerify => {
                let top = stack.pop().ok_or(ScriptError::StackUnderflow("OP_VERIFY"))?;
                if !is_truthy(&top) {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpDup => {
                let top = stack
                    .last()
                    .ok_or(ScriptError::StackUnderflow("OP_DUP"))?
                    .clone();
                push_with_limit(stack, altstack.len(), top)?;
            }
            Opcode::OpDrop => {
                stack.pop().ok_or(ScriptError::StackUnderflow("OP_DROP"))?;
            }
            Opcode::OpSwap => {
                let len = stack.len();
                if len < 2 {
                    return Err(ScriptError::StackUnderflow("OP_SWAP"));
                }
                stack.swap(len - 1, len - 2);
            }
            Opcode::OpOver => {
                let len = stack.len();
                if len < 2 {
                    return Err(ScriptError::StackUnderflow("OP_OVER"));
                }
                let item = stack[len - 2].clone();
                push_with_limit(stack, altstack.len(), item)?;
            }
            Opcode::OpEqual => {
                let b = stack.pop().ok_or(ScriptError::StackUnderflow("OP_EQUAL"))?;
                let a = stack.pop().ok_or(ScriptError::StackUnderflow("OP_EQUAL"))?;
                push_with_limit(stack, altstack.len(), if a == b { vec![1] } else { vec![] })?;
            }
            Opcode::OpEqualVerify => {
                let b = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_EQUALVERIFY"))?;
                let a = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_EQUALVERIFY"))?;
                if a != b {
                    return Err(ScriptError::EqualVerifyFailed);
                }
            }
            Opcode::OpAdd => {
                let b = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_ADD"))?,
                )?;
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_ADD"))?,
                )?;
                push_with_limit(stack, altstack.len(), encode_script_num(a.saturating_add(b)))?;
            }
            Opcode::OpSub => {
                let b = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_SUB"))?,
                )?;
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_SUB"))?,
                )?;
                push_with_limit(stack, altstack.len(), encode_script_num(a.saturating_sub(b)))?;
            }
            Opcode::Op1Add => {
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_1ADD"))?,
                )?;
                push_with_limit(stack, altstack.len(), encode_script_num(a.saturating_add(1)))?;
            }
            Opcode::Op1Sub => {
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_1SUB"))?,
                )?;
                push_with_limit(stack, altstack.len(), encode_script_num(a.saturating_sub(1)))?;
            }
            Opcode::OpNumEqual => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_NUMEQUAL"))?,
                )?;
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_NUMEQUAL"))?,
                )?;
                push_with_limit(stack, altstack.len(), if a == b { vec![1] } else { vec![] })?;
            }
            Opcode::OpLessThan => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_LESSTHAN"))?,
                )?;
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_LESSTHAN"))?,
                )?;
                push_with_limit(stack, altstack.len(), if a < b { vec![1] } else { vec![] })?;
            }
            Opcode::OpGreaterThan => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_GREATERTHAN"))?,
                )?;
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_GREATERTHAN"))?,
                )?;
                push_with_limit(stack, altstack.len(), if a > b { vec![1] } else { vec![] })?;
            }
            Opcode::OpSha256 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_SHA256"))?;
                push_with_limit(stack, altstack.len(), sha256(&top).to_vec())?;
            }
            Opcode::OpHash160 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_HASH160"))?;
                push_with_limit(stack, altstack.len(), hash160(&top).to_vec())?;
            }
            Opcode::OpHash256 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_HASH256"))?;
                push_with_limit(stack, altstack.len(), sha256d(&top).to_vec())?;
            }
            Opcode::OpCheckSig => {
                let pubkey = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIG"))?;
                let sig = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIG"))?;
                let ok = if mode == ScriptExecMode::Tapscript {
                    verify_tapscript_sig(&pubkey, &ctx.sighash, &sig)?
                } else {
                    verify_sig_dispatch(&pubkey, &ctx.sighash, &sig, bitcoin_prehash)
                };
                push_with_limit(stack, altstack.len(), if ok { vec![1] } else { vec![] })?;
            }
            Opcode::OpCheckMultiSig => {
                let ok = eval_checkmultisig(stack, ctx, mode, &mut op_count)?;
                push_with_limit(stack, altstack.len(), if ok { vec![1] } else { vec![] })?;
            }
            Opcode::OpCheckLockTimeVerify => {
                let top = stack
                    .last()
                    .ok_or(ScriptError::StackUnderflow("OP_CLTV"))?;
                // BIP-65 permits up to 5-byte script numbers for locktime values.
                let raw = decode_script_num_with_max_len(top, 5)?;
                if raw < 0 {
                    return Err(ScriptError::LockTimeNotSatisfied {
                        required: 0,
                        tx_lock_time: ctx.tx_lock_time,
                    });
                }
                let required = raw as u64;
                let req_is_time = required >= LOCKTIME_THRESHOLD;
                let tx_is_time = ctx.tx_lock_time >= LOCKTIME_THRESHOLD;
                if ctx.input_sequence == u32::MAX
                    || req_is_time != tx_is_time
                    || ctx.tx_lock_time < required
                {
                    return Err(ScriptError::LockTimeNotSatisfied {
                        required,
                        tx_lock_time: ctx.tx_lock_time,
                    });
                }
            }
            Opcode::OpCheckSequenceVerify => {
                let top = stack
                    .last()
                    .ok_or(ScriptError::StackUnderflow("OP_CSV"))?;
                // BIP-112 permits up to 5-byte script numbers for sequence values.
                let raw = decode_script_num_with_max_len(top, 5)?;
                if raw < 0 {
                    return Err(ScriptError::SequenceNotSatisfied {
                        required: 0,
                        input_sequence: ctx.input_sequence as u64,
                    });
                }
                let required = raw as u64;
                // BIP112: if the disable flag (1 << 31) is set on the stack operand, OP_CSV is a NOP.
                if (required & (SEQUENCE_LOCKTIME_DISABLE_FLAG as u64)) == 0 {
                    if (tx_version as i32) < 2
                        || (ctx.input_sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0
                    {
                        return Err(ScriptError::SequenceNotSatisfied {
                            required,
                            input_sequence: ctx.input_sequence as u64,
                        });
                    }
                    let req_is_time = (required & (SEQUENCE_LOCKTIME_TYPE_FLAG as u64)) != 0;
                    let seq_is_time = (ctx.input_sequence & SEQUENCE_LOCKTIME_TYPE_FLAG) != 0;
                    let req_masked = required & (SEQUENCE_LOCKTIME_MASK as u64);
                    let seq_masked = (ctx.input_sequence & SEQUENCE_LOCKTIME_MASK) as u64;
                    if req_is_time != seq_is_time || seq_masked < req_masked {
                        return Err(ScriptError::SequenceNotSatisfied {
                            required,
                            input_sequence: ctx.input_sequence as u64,
                        });
                    }
                }
            }
            Opcode::OpToAltStack => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_TOALTSTACK"))?;
                push_with_limit(&mut altstack, stack.len(), top)?;
            }
            Opcode::OpFromAltStack => {
                let top = altstack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_FROMALTSTACK"))?;
                push_with_limit(stack, altstack.len(), top)?;
            }
            Opcode::OpSize => {
                let len = stack
                    .last()
                    .ok_or(ScriptError::StackUnderflow("OP_SIZE"))?
                    .len();
                push_with_limit(stack, altstack.len(), encode_script_num(len as i64))?;
            }
            Opcode::Op0NotEqual => {
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_0NOTEQUAL"))?,
                )?;
                push_with_limit(stack, altstack.len(), if a != 0 { vec![1] } else { vec![] })?;
            }
            Opcode::OpCheckSigVerify => {
                let pubkey = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIGVERIFY"))?;
                let sig = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIGVERIFY"))?;
                let ok = if mode == ScriptExecMode::Tapscript {
                    verify_tapscript_sig(&pubkey, &ctx.sighash, &sig)?
                } else {
                    verify_sig_dispatch(&pubkey, &ctx.sighash, &sig, bitcoin_prehash)
                };
                if !ok {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpCheckMultiSigVerify => {
                let ok = eval_checkmultisig(stack, ctx, mode, &mut op_count)?;
                if !ok {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpCheckSigAdd => {
                if mode != ScriptExecMode::Tapscript {
                    return Err(ScriptError::WitnessError(
                        "OP_CHECKSIGADD is only valid in Tapscript execution context".into(),
                    ));
                }
                // BIP342 Tapscript stack order (bottom to top): <sig> <n> <pubkey>
                let pubkey = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIGADD pubkey"))?;
                let n = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_CHECKSIGADD n"))?,
                )?;
                let sig = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIGADD sig"))?;
                let ok = verify_tapscript_sig(&pubkey, &ctx.sighash, &sig)?;
                let next_n = if ok { n.saturating_add(1) } else { n };
                push_with_limit(stack, altstack.len(), encode_script_num(next_n))?;
            }
            Opcode::OpIf | Opcode::OpNotIf | Opcode::OpElse | Opcode::OpEndIf => unreachable!(),
        }
    }

    if !cond_stack.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

fn eval_checkmultisig(
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
    mode: ScriptExecMode,
    op_count: &mut usize,
) -> Result<bool, ScriptError> {
    let n = decode_script_num(
        &stack
            .pop()
            .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG n"))?,
    )?;
    if n < 0 || (n as usize) > MAX_PUBKEYS_PER_MULTISIG {
        return Err(ScriptError::InvalidMultisig);
    }
    if mode != ScriptExecMode::Tapscript {
        *op_count = op_count.saturating_add(n as usize);
        if *op_count > MAX_OPS_PER_SCRIPT {
            return Err(ScriptError::OpCountExceeded);
        }
    }
    let mut pubkeys = Vec::with_capacity(n as usize);
    for _ in 0..n {
        pubkeys.push(
            stack
                .pop()
                .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG pubkey"))?,
        );
    }
    let m = decode_script_num(
        &stack
            .pop()
            .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG m"))?,
    )?;
    if m < 0 || m > n {
        return Err(ScriptError::InvalidMultisig);
    }
    let mut sigs = Vec::with_capacity(m as usize);
    for _ in 0..m {
        sigs.push(
            stack
                .pop()
                .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG sig"))?,
        );
    }
    // Bitcoin's historic off-by-one dummy element pop (BIP147 NULLDUMMY).
    let dummy = stack
        .pop()
        .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG dummy"))?;
    if !dummy.is_empty() {
        return Err(ScriptError::NullDummyViolation);
    }

    let bitcoin_prehash = mode == ScriptExecMode::Bitcoin;
    let mut pk_idx = 0usize;
    let mut matched = 0usize;
    for sig in &sigs {
        while pk_idx < pubkeys.len() {
            let ok = verify_sig_dispatch(&pubkeys[pk_idx], &ctx.sighash, sig, bitcoin_prehash);
            pk_idx += 1;
            if ok {
                matched += 1;
                break;
            }
        }
    }
    Ok(matched == sigs.len())
}

fn push_with_limit(
    target: &mut Vec<Vec<u8>>,
    other_stack_len: usize,
    item: Vec<u8>,
) -> Result<(), ScriptError> {
    if item.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(ScriptError::PushSizeExceeded);
    }
    if target.len().saturating_add(other_stack_len) >= MAX_STACK_SIZE {
        return Err(ScriptError::StackOverflow);
    }
    target.push(item);
    Ok(())
}

fn is_truthy(bytes: &[u8]) -> bool {
    for (i, &b) in bytes.iter().enumerate() {
        if b != 0 {
            if i == bytes.len() - 1 && b == 0x80 {
                return false; // negative zero
            }
            return true;
        }
    }
    false
}

fn stack_top_is_true(stack: &[Vec<u8>]) -> bool {
    stack.last().map(|b| is_truthy(b)).unwrap_or(false)
}

pub fn encode_script_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let neg = v < 0;
    let mut abs = v.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// Decode a Bitcoin Script signed little-endian integer with an explicit maximum byte length
/// (4 bytes for standard arithmetic, 5 bytes for BIP-65 CLTV / BIP-112 CSV; capped at 8 bytes
/// to prevent shift overflow/wrap).
pub fn decode_script_num_with_max_len(bytes: &[u8], max_len: usize) -> Result<i64, ScriptError> {
    let effective_max = max_len.min(8);
    if bytes.len() > effective_max {
        return Err(ScriptError::ScriptNumOverflow);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let neg = (bytes[bytes.len() - 1] & 0x80) != 0;
    let mut val = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        let byte = if i == bytes.len() - 1 { b & 0x7f } else { b };
        val |= (byte as u64) << (i * 8);
    }
    let signed = val as i64;
    Ok(if neg { signed.wrapping_neg() } else { signed })
}

/// Decode a Bitcoin Script signed little-endian integer enforcing the 4-byte consensus limit.
pub fn decode_script_num(bytes: &[u8]) -> Result<i64, ScriptError> {
    decode_script_num_with_max_len(bytes, MAX_SCRIPT_NUM_SIZE)
}

fn small_int_to_op(n: i64) -> Opcode {
    match n {
        0 => Opcode::OpFalse,
        1 => Opcode::Op1,
        2 => Opcode::Op2,
        3 => Opcode::Op3,
        4 => Opcode::Op4,
        5 => Opcode::Op5,
        6 => Opcode::Op6,
        7 => Opcode::Op7,
        8 => Opcode::Op8,
        9 => Opcode::Op9,
        10 => Opcode::Op10,
        11 => Opcode::Op11,
        12 => Opcode::Op12,
        13 => Opcode::Op13,
        14 => Opcode::Op14,
        15 => Opcode::Op15,
        16 => Opcode::Op16,
        other => Opcode::PushBytes(encode_script_num(other)),
    }
}

#[cfg(test)]
mod number_tests {
    use super::*;

    #[test]
    fn script_numbers_enforce_max_len_and_avoid_shift_wrap() {
        for n in [-512, -1, 0, 1, 128, 8192, i32::MAX as i64, -(i32::MAX as i64)] {
            assert_eq!(decode_script_num(&encode_script_num(n)).unwrap(), n);
        }
        // 5-byte integer rejected by default 4-byte decode_script_num, accepted by 5-byte CLTV/CSV decode.
        let five_byte = encode_script_num(0x8000_0000);
        assert_eq!(five_byte.len(), 5);
        assert!(matches!(
            decode_script_num(&five_byte),
            Err(ScriptError::ScriptNumOverflow)
        ));
        assert_eq!(
            decode_script_num_with_max_len(&five_byte, 5).unwrap(),
            0x8000_0000
        );

        // 9-byte input must be rejected (never wrap shift count mod 64).
        let mut extended = vec![0u8; 9];
        extended[8] = 1;
        assert!(matches!(
            decode_script_num(&extended),
            Err(ScriptError::ScriptNumOverflow)
        ));
        assert!(matches!(
            decode_script_num_with_max_len(&extended, 16),
            Err(ScriptError::ScriptNumOverflow)
        ));
    }
}

#[cfg(test)]
mod script_security_tests {
    use super::*;
    use crate::crypto::AddressType;
    use crate::wallet::Wallet;

    fn dummy_ctx(lock_time: u64, sequence: u32) -> ScriptContext<'static> {
        ScriptContext {
            sighash: [0x11u8; 32],
            tx_lock_time: lock_time,
            input_sequence: sequence,
            witness: &[],
        }
    }

    #[test]
    fn to_bitcoin_script_preserves_trailing_opcodes_after_oversized_push() {
        let script = Script::new(vec![
            Opcode::PushBytes(vec![0xaa; 600]),
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        let btc = script.to_bitcoin_script();
        let bytes = btc.as_bytes();
        // OP_PUSHDATA2 (0x4d) + 2-byte len (600) + 600 bytes + OP_DROP (0x75) + OP_1 (0x51)
        assert_eq!(bytes.len(), 1 + 2 + 600 + 2);
        assert_eq!(bytes[bytes.len() - 2], 0x75);
        assert_eq!(bytes[bytes.len() - 1], 0x51);
    }

    #[test]
    fn enforces_max_script_size_push_cap_and_p2sh_hardening() {
        let ctx = dummy_ctx(0, u32::MAX);

        // Oversized script_sig rejected.
        let huge_sig = Script::new(vec![Opcode::Op1; MAX_SCRIPT_SIZE + 1]);
        assert!(matches!(
            verify_script(&huge_sig, &Script::new(vec![Opcode::Op1]), &ctx),
            Err(ScriptError::ScriptTooLarge)
        ));

        // >520 byte push element rejected during execution.
        let big_push = Script::new(vec![Opcode::PushBytes(vec![0x42; 521]), Opcode::OpDrop, Opcode::Op1]);
        assert!(matches!(
            verify_script(&big_push, &Script::new(vec![Opcode::Op1]), &ctx),
            Err(ScriptError::PushSizeExceeded)
        ));

        // Non-push-only P2SH script_sig rejected.
        let redeem = Script::new(vec![Opcode::Op1]);
        let redeem_bytes = redeem.to_bitcoin_script().into_bytes();
        let p2sh_spk = Script::p2sh(hash160(&redeem_bytes));
        let non_push_sig = Script::new(vec![
            Opcode::Op1,
            Opcode::OpDrop,
            Opcode::PushBytes(redeem_bytes.clone()),
        ]);
        assert!(matches!(
            verify_script(&non_push_sig, &p2sh_spk, &ctx),
            Err(ScriptError::NonPushOnlyScriptSig)
        ));

        // Valid push-only P2SH with canonical Bitcoin redeemScript bytes succeeds.
        let valid_p2sh_sig = Script::new(vec![Opcode::PushBytes(redeem_bytes)]);
        assert!(verify_script(&valid_p2sh_sig, &p2sh_spk, &ctx).is_ok());

        // JSON-encoded P2SH redeemScript must be rejected (no serde_json fallback).
        let json_redeem = serde_json::to_vec(&redeem).unwrap();
        let json_p2sh_spk = Script::p2sh(hash160(&json_redeem));
        let json_p2sh_sig = Script::new(vec![Opcode::PushBytes(json_redeem)]);
        assert!(verify_script(&json_p2sh_sig, &json_p2sh_spk, &ctx).is_err());
    }

    #[test]
    fn cltv_and_csv_enforce_bip65_and_bip112_domains() {
        // CLTV: negative stack value rejected.
        let cltv_neg = Script::new(vec![
            Opcode::PushBytes(encode_script_num(-1)),
            Opcode::OpCheckLockTimeVerify,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        assert!(verify_script(&Script::default(), &cltv_neg, &dummy_ctx(100, 0xffff_fffd)).is_err());

        // CLTV: height vs timestamp domain mismatch rejected.
        let cltv_height = Script::new(vec![
            Opcode::PushBytes(encode_script_num(100)),
            Opcode::OpCheckLockTimeVerify,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        assert!(verify_script(&Script::default(), &cltv_height, &dummy_ctx(500_000_100, 0xffff_fffd)).is_err());
        assert!(verify_script(&Script::default(), &cltv_height, &dummy_ctx(100, 0xffff_fffd)).is_ok());

        // CSV: negative stack value rejected.
        let csv_neg = Script::new(vec![
            Opcode::PushBytes(encode_script_num(-1)),
            Opcode::OpCheckSequenceVerify,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        assert!(verify_script_with_version(&Script::default(), &csv_neg, &dummy_ctx(0, 10), 2).is_err());

        // CSV: tx.version < 2 rejected unless disable flag is set on operand.
        let csv_blocks = Script::new(vec![
            Opcode::PushBytes(encode_script_num(10)),
            Opcode::OpCheckSequenceVerify,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        assert!(verify_script_with_version(&Script::default(), &csv_blocks, &dummy_ctx(0, 10), 1).is_err());
        assert!(verify_script_with_version(&Script::default(), &csv_blocks, &dummy_ctx(0, 10), 2).is_ok());

        // CSV: input sequence disable bit (1 << 31) rejected when operand requires relative lock.
        assert!(verify_script_with_version(
            &Script::default(),
            &csv_blocks,
            &dummy_ctx(0, (1 << 31) | 20),
            2
        ).is_err());

        // CSV: time vs height type flag (1 << 22) mismatch rejected.
        assert!(verify_script_with_version(
            &Script::default(),
            &csv_blocks,
            &dummy_ctx(0, (1 << 22) | 20),
            2
        ).is_err());

        let csv_time = Script::new(vec![
            Opcode::PushBytes(encode_script_num(((1u32 << 22) | 5) as i64)),
            Opcode::OpCheckSequenceVerify,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        assert!(verify_script_with_version(
            &Script::default(),
            &csv_time,
            &dummy_ctx(0, (1 << 22) | 5),
            2
        ).is_ok());
    }

    #[test]
    fn checkmultisig_enforces_bip147_nulldummy() {
        let net = Network::Regtest;
        let k1 = Wallet::generate(None, AddressType::Legacy, net);
        let ctx = dummy_ctx(0, u32::MAX);
        let multisig = Script::multisig(1, vec![k1.public_key_bytes().unwrap()]).unwrap();
        let sig1 = k1.sign_ecdsa(&ctx.sighash).unwrap();

        let bad_dummy = Script::new(vec![Opcode::Op1, Opcode::PushBytes(sig1.clone())]);
        assert!(matches!(
            verify_script(&bad_dummy, &multisig, &ctx),
            Err(ScriptError::NullDummyViolation)
        ));

        let good_dummy = Script::new(vec![Opcode::OpFalse, Opcode::PushBytes(sig1)]);
        assert!(verify_script(&good_dummy, &multisig, &ctx).is_ok());
    }

    #[test]
    fn expanded_opcodes_roundtrip_bytes_and_bitcoin_script() {
        let script = Script::new(vec![
            Opcode::OpNotIf,
            Opcode::OpToAltStack,
            Opcode::OpFromAltStack,
            Opcode::OpSize,
            Opcode::Op0NotEqual,
            Opcode::OpCheckSigVerify,
            Opcode::OpCheckMultiSigVerify,
            Opcode::OpCheckSigAdd,
            Opcode::OpEndIf,
            Opcode::PushBytes(vec![0xde, 0xad, 0xbe, 0xef]),
        ]);

        let raw = script.to_bytes();
        assert_eq!(
            &raw[..9],
            &[0x64, 0x6b, 0x6c, 0x82, 0x92, 0xad, 0xaf, 0xba, 0x68]
        );
        assert_eq!(Script::from_bytes(&raw).unwrap(), script);

        let btc = script.to_bitcoin_script();
        assert_eq!(Script::from_bitcoin_script(&btc).unwrap(), script);
    }

    #[test]
    fn op_notif_altstack_size_and_0notequal_execution() {
        let ctx = dummy_ctx(0, u32::MAX);

        // OP_NOTIF: false enters main branch, true enters OP_ELSE branch.
        let notif_script = Script::new(vec![
            Opcode::OpNotIf,
            Opcode::Op2,
            Opcode::OpElse,
            Opcode::Op3,
            Opcode::OpEndIf,
            Opcode::Op2,
            Opcode::OpNumEqual,
        ]);
        assert!(verify_script(&Script::new(vec![Opcode::OpFalse]), &notif_script, &ctx).is_ok());
        assert!(verify_script(&Script::new(vec![Opcode::Op1]), &notif_script, &ctx).is_err());

        // OP_TOALTSTACK / OP_FROMALTSTACK preserve item across stack operations.
        let altstack_script = Script::new(vec![
            Opcode::PushBytes(vec![1, 2, 3, 4]),
            Opcode::OpToAltStack,
            Opcode::OpFalse,
            Opcode::OpDrop,
            Opcode::OpFromAltStack,
            Opcode::OpSize,
            Opcode::Op4,
            Opcode::OpNumEqual,
            Opcode::OpVerify,
            Opcode::PushBytes(vec![1, 2, 3, 4]),
            Opcode::OpEqual,
        ]);
        assert!(verify_script(&Script::default(), &altstack_script, &ctx).is_ok());

        // OP_FROMALTSTACK on empty altstack underflows.
        let underflow_alt = Script::new(vec![Opcode::OpFromAltStack]);
        assert!(matches!(
            verify_script(&Script::default(), &underflow_alt, &ctx),
            Err(ScriptError::StackUnderflow("OP_FROMALTSTACK"))
        ));

        // OP_0NOTEQUAL: 0 -> false (0), non-zero -> true (1).
        let zero_ne = Script::new(vec![Opcode::OpFalse, Opcode::Op0NotEqual]);
        assert!(matches!(
            verify_script(&Script::default(), &zero_ne, &ctx),
            Err(ScriptError::EvalFalse)
        ));
        let nonzero_ne = Script::new(vec![Opcode::Op5, Opcode::Op0NotEqual]);
        assert!(verify_script(&Script::default(), &nonzero_ne, &ctx).is_ok());
    }

    #[test]
    fn checksigverify_checkmultisigverify_and_checksigadd_execution() {
        let net = Network::Regtest;
        let k1 = Wallet::generate(None, AddressType::Taproot, net);
        let k2 = Wallet::generate(None, AddressType::Taproot, net);
        let k3 = Wallet::generate(None, AddressType::Taproot, net);
        let ctx = dummy_ctx(0, u32::MAX);

        // OP_CHECKSIGVERIFY: valid ECDSA succeeds, invalid fails with VerifyFailed.
        let ecdsa_sig1 = k1.sign_ecdsa(&ctx.sighash).unwrap();
        let pk1 = k1.public_key_bytes().unwrap();
        let csv_spk = Script::new(vec![
            Opcode::PushBytes(pk1.clone()),
            Opcode::OpCheckSigVerify,
            Opcode::Op1,
        ]);
        assert!(verify_script(&Script::new(vec![Opcode::PushBytes(ecdsa_sig1.clone())]), &csv_spk, &ctx).is_ok());
        assert!(matches!(
            verify_script(&Script::new(vec![Opcode::PushBytes(vec![0u8; 64])]), &csv_spk, &ctx),
            Err(ScriptError::VerifyFailed)
        ));

        // OP_CHECKMULTISIGVERIFY: valid 1-of-2 succeeds, invalid fails with VerifyFailed.
        let pk2 = k2.public_key_bytes().unwrap();
        let cmsv_spk = Script::new(vec![
            Opcode::Op1,
            Opcode::PushBytes(pk1),
            Opcode::PushBytes(pk2),
            Opcode::Op2,
            Opcode::OpCheckMultiSigVerify,
            Opcode::Op1,
        ]);
        let good_ms_sig = Script::new(vec![Opcode::OpFalse, Opcode::PushBytes(ecdsa_sig1)]);
        assert!(verify_script(&good_ms_sig, &cmsv_spk, &ctx).is_ok());
        let bad_ms_sig = Script::new(vec![Opcode::OpFalse, Opcode::PushBytes(vec![0u8; 64])]);
        assert!(matches!(
            verify_script(&bad_ms_sig, &cmsv_spk, &ctx),
            Err(ScriptError::VerifyFailed)
        ));

        // OP_CHECKSIGADD (BIP342 Tapscript 2-of-3 Schnorr threshold):
        let x1 = k1.xonly_pubkey_bytes().unwrap().to_vec();
        let x2 = k2.xonly_pubkey_bytes().unwrap().to_vec();
        let x3 = k3.xonly_pubkey_bytes().unwrap().to_vec();
        let s1 = k1.sign_schnorr(&ctx.sighash).unwrap();
        let s3 = k3.sign_schnorr(&ctx.sighash).unwrap();

        // Script expects stack (bottom to top): <sig3> <sig2> <sig1>
        let tapscript_2of3 = Script::new(vec![
            Opcode::PushBytes(x1),
            Opcode::OpCheckSig, // pops sig1 & x1 -> pushes 1 (valid Schnorr in Tapscript)
            Opcode::PushBytes(x2),
            Opcode::OpCheckSigAdd, // pops x2, n=1, sig2="" -> pushes 1
            Opcode::PushBytes(x3),
            Opcode::OpCheckSigAdd, // pops x3, n=1, sig3=valid -> pushes 2
            Opcode::Op2,
            Opcode::OpNumEqual,
        ]);
        let mut tap_stack = vec![s3.clone(), vec![], s1.clone()];
        assert!(execute_tapscript_with_version(&tapscript_2of3.ops, &mut tap_stack, &ctx, 2).is_ok());

        // OP_CHECKSIGADD must be rejected outside Tapscript execution context.
        let pure_csa_2of3 = Script::new(vec![
            Opcode::OpFalse, // initial accumulator n = 0
            Opcode::PushBytes(k1.xonly_pubkey_bytes().unwrap().to_vec()),
            Opcode::OpCheckSigAdd,
            Opcode::Op1,
            Opcode::OpNumEqual,
        ]);
        assert!(matches!(
            verify_script(&Script::new(vec![Opcode::PushBytes(s1.clone())]), &pure_csa_2of3, &ctx),
            Err(ScriptError::WitnessError(_))
        ));

        // Non-empty invalid Schnorr signature in OP_CHECKSIGADD must fail immediately.
        let mut bad_stack = vec![vec![0xff; 64], vec![], s1.clone()];
        assert!(matches!(
            execute_tapscript_with_version(&tapscript_2of3.ops, &mut bad_stack, &ctx, 2),
            Err(ScriptError::VerifyFailed)
        ));

        // 65-byte Schnorr signature with 0x00 sighash byte must be rejected per BIP-341/342.
        let mut s1_zero_sighash = s1.clone();
        s1_zero_sighash.push(0x00);
        let mut zero_ht_stack = vec![s3.clone(), vec![], s1_zero_sighash];
        assert!(matches!(
            execute_tapscript_with_version(&tapscript_2of3.ops, &mut zero_ht_stack, &ctx, 2),
            Err(ScriptError::VerifyFailed)
        ));

        // 65-byte Schnorr signature with valid non-zero sighash byte (0x01 = SIGHASH_ALL) succeeds.
        let mut s1_all_sighash = s1;
        s1_all_sighash.push(0x01);
        let mut all_ht_stack = vec![s3, vec![], s1_all_sighash];
        assert!(execute_tapscript_with_version(&tapscript_2of3.ops, &mut all_ht_stack, &ctx, 2).is_ok());
    }

    #[test]
    fn empty_pushbytes_normalizes_to_opfalse_everywhere() {
        let via_new = Script::new(vec![Opcode::PushBytes(vec![])]);
        assert_eq!(via_new.ops, vec![Opcode::OpFalse]);

        let via_serde: Script =
            serde_json::from_str(r#"{"ops":[{"PushBytes":[]}]}"#).unwrap();
        assert_eq!(via_serde.ops, vec![Opcode::OpFalse]);

        // Even a raw struct literal must serialize identically to OpFalse in to_bytes().
        let raw_literal = Script {
            ops: vec![Opcode::PushBytes(vec![])],
        };
        let canonical = Script::new(vec![Opcode::OpFalse]);
        assert_eq!(raw_literal.to_bytes(), canonical.to_bytes());
        assert_eq!(raw_literal.to_bitcoin_script(), canonical.to_bitcoin_script());

        // Legacy 0x4c 00000000 binary encoding decodes to OpFalse.
        let decoded = Script::from_bytes(&[0x4c, 0x00, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(decoded.ops, vec![Opcode::OpFalse]);
    }

    #[test]
    fn tapscript_handles_checksigverify_and_bip342_unknown_pubkey_rules() {
        let net = Network::Regtest;
        let k1 = Wallet::generate(None, AddressType::Taproot, net);
        let ctx = dummy_ctx(0, u32::MAX);
        let x1 = k1.xonly_pubkey_bytes().unwrap().to_vec();
        let s1 = k1.sign_schnorr(&ctx.sighash).unwrap();

        // OP_CHECKSIGVERIFY with Schnorr in Tapscript.
        let csv_tap = Script::new(vec![
            Opcode::PushBytes(x1),
            Opcode::OpCheckSigVerify,
            Opcode::Op1,
        ]);
        let mut stack = vec![s1];
        assert!(execute_tapscript_with_version(&csv_tap.ops, &mut stack, &ctx, 2).is_ok());

        // BIP-342 unknown pubkey (non-empty, non-32-byte): non-empty sig succeeds, empty sig does not increment.
        let unknown_pk = vec![0x02u8; 33];
        let unknown_csa = Script::new(vec![
            Opcode::OpFalse,
            Opcode::PushBytes(unknown_pk.clone()),
            Opcode::OpCheckSigAdd,
            Opcode::Op1,
            Opcode::OpNumEqual,
        ]);
        let mut non_empty_sig_stack = vec![vec![0xaa]];
        assert!(execute_tapscript_with_version(&unknown_csa.ops, &mut non_empty_sig_stack, &ctx, 2).is_ok());
        let mut empty_sig_stack = vec![vec![]];
        assert!(matches!(
            execute_tapscript_with_version(&unknown_csa.ops, &mut empty_sig_stack, &ctx, 2),
            Err(ScriptError::EvalFalse)
        ));

        // BIP-342 empty pubkey must fail immediately even with empty sig.
        let empty_pk_csa = Script::new(vec![
            Opcode::OpFalse,
            Opcode::OpFalse,
            Opcode::OpCheckSigAdd,
            Opcode::OpDrop,
            Opcode::Op1,
        ]);
        let mut empty_pk_stack = vec![vec![]];
        assert!(matches!(
            execute_tapscript_with_version(&empty_pk_csa.ops, &mut empty_pk_stack, &ctx, 2),
            Err(ScriptError::VerifyFailed)
        ));
    }

    #[test]
    fn enforces_max_ops_per_script_and_combined_stack_altstack_limit() {
        let ctx = dummy_ctx(0, u32::MAX);

        // 202 non-push opcodes (OP_DUP / OP_DROP pairs) exceeds MAX_OPS_PER_SCRIPT (201).
        let mut ops = vec![Opcode::Op1];
        for _ in 0..101 {
            ops.push(Opcode::OpDup);
            ops.push(Opcode::OpDrop);
        }
        let too_many_ops = Script::new(ops);
        assert!(matches!(
            verify_script(&Script::default(), &too_many_ops, &ctx),
            Err(ScriptError::OpCountExceeded)
        ));

        // Combined stack + altstack > MAX_STACK_SIZE (1000) must fail with StackOverflow.
        // Push 600 items to altstack (via PushBytes + OpToAltStack? That would exceed 201 ops in native mode,
        // so test in Tapscript mode where op limit does not apply, or with initial witness stack).
        let mut combined_ops = Vec::new();
        for _ in 0..500 {
            combined_ops.push(Opcode::Op1);
            combined_ops.push(Opcode::OpToAltStack);
        }
        for _ in 0..501 {
            combined_ops.push(Opcode::Op1);
        }
        let mut stack = Vec::new();
        assert!(matches!(
            execute_tapscript_with_version(&combined_ops, &mut stack, &ctx, 2),
            Err(ScriptError::StackOverflow)
        ));
    }

    #[test]
    fn p2wpkh_rejects_uncompressed_pubkey() {
        let uncompressed_pk = vec![0x04u8; 65];
        let pkh = hash160(&uncompressed_pk);
        let spk = Script::p2wpkh(pkh);
        let witness = vec![vec![0x30; 70], uncompressed_pk];
        let ctx = ScriptContext {
            sighash: [0x22u8; 32],
            tx_lock_time: 0,
            input_sequence: u32::MAX,
            witness: &witness,
        };
        assert!(matches!(
            verify_script(&Script::default(), &spk, &ctx),
            Err(ScriptError::WitnessError(_))
        ));
    }
}
