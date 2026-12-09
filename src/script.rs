//! Stack-based Bitcoin Script Virtual Machine (VM) and standard script templates.
//!
//! Supports P2PKH, P2SH, Native SegWit P2WPKH (BIP141), Taproot P2TR (BIP340/341),
//! M-of-N Multisig, HTLCs (Lightning building blocks), OP_RETURN, CLTV (BIP65), and CSV (BIP112).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::constants::{Network, MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_SIZE, MAX_STACK_SIZE};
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
}

/// A Bitcoin Script program (sequence of opcodes and data pushes).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Script {
    pub ops: Vec<Opcode>,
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
        Self { ops }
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

    /// Deterministic binary serialization of the script for txid/sighash & P2SH hashing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for op in &self.ops {
            match op {
                Opcode::OpFalse => out.push(0x00),
                Opcode::PushBytes(b) => {
                    out.push(0x4c); // OP_PUSHDATA
                    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    out.extend_from_slice(b);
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
            }
        }
        out
    }

    pub fn script_hash(&self) -> Hash160 {
        hash160(&self.to_bytes())
    }
}

/// Verify an input's `script_sig` + `witness` against the previous output's `script_pubkey`.
pub fn verify_script(
    script_sig: &Script,
    script_pubkey: &Script,
    ctx: &ScriptContext<'_>,
) -> Result<(), ScriptError> {
    if script_pubkey.to_bytes().len() > MAX_SCRIPT_SIZE {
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

    // 3. Standard Script VM execution: run script_sig, then script_pubkey on the resulting stack.
    let mut stack: Vec<Vec<u8>> = Vec::new();
    execute_ops(&script_sig.ops, &mut stack, ctx)?;
    let saved_stack = stack.clone();
    execute_ops(&script_pubkey.ops, &mut stack, ctx)?;

    if !stack_top_is_true(&stack) {
        return Err(ScriptError::EvalFalse);
    }

    // 4. BIP16 P2SH: if script_pubkey is P2SH, deserialize the top item of saved_stack as the redeemScript and execute it!
    if script_pubkey.is_p2sh().is_some() {
        let mut p2sh_stack = saved_stack;
        let redeem_bytes = p2sh_stack
            .pop()
            .ok_or(ScriptError::StackUnderflow("P2SH redeemScript"))?;
        let redeem_script: Script = serde_json::from_slice(&redeem_bytes)
            .map_err(|_| ScriptError::EvalFalse)?;
        execute_ops(&redeem_script.ops, &mut p2sh_stack, ctx)?;
        if !stack_top_is_true(&p2sh_stack) {
            return Err(ScriptError::EvalFalse);
        }
    }

    Ok(())
}

fn execute_ops(
    ops: &[Opcode],
    stack: &mut Vec<Vec<u8>>,
    ctx: &ScriptContext<'_>,
) -> Result<(), ScriptError> {
    let mut cond_stack: Vec<bool> = Vec::new();

    for op in ops {
        let executing = cond_stack.iter().all(|&b| b);

        match op {
            Opcode::OpIf => {
                if executing {
                    let top = stack.pop().ok_or(ScriptError::StackUnderflow("OP_IF"))?;
                    cond_stack.push(is_truthy(&top));
                } else {
                    cond_stack.push(false);
                }
                continue;
            }
            Opcode::OpElse => {
                let last = cond_stack
                    .last_mut()
                    .ok_or(ScriptError::UnbalancedConditional)?;
                *last = !*last;
                continue;
            }
            Opcode::OpEndIf => {
                cond_stack.pop().ok_or(ScriptError::UnbalancedConditional)?;
                continue;
            }
            _ => {}
        }

        if !executing {
            continue;
        }

        match op {
            Opcode::OpFalse => push(stack, vec![])?,
            Opcode::PushBytes(b) => push(stack, b.clone())?,
            Opcode::Op1 => push(stack, encode_script_num(1))?,
            Opcode::Op2 => push(stack, encode_script_num(2))?,
            Opcode::Op3 => push(stack, encode_script_num(3))?,
            Opcode::Op4 => push(stack, encode_script_num(4))?,
            Opcode::Op5 => push(stack, encode_script_num(5))?,
            Opcode::Op6 => push(stack, encode_script_num(6))?,
            Opcode::Op7 => push(stack, encode_script_num(7))?,
            Opcode::Op8 => push(stack, encode_script_num(8))?,
            Opcode::Op9 => push(stack, encode_script_num(9))?,
            Opcode::Op10 => push(stack, encode_script_num(10))?,
            Opcode::Op11 => push(stack, encode_script_num(11))?,
            Opcode::Op12 => push(stack, encode_script_num(12))?,
            Opcode::Op13 => push(stack, encode_script_num(13))?,
            Opcode::Op14 => push(stack, encode_script_num(14))?,
            Opcode::Op15 => push(stack, encode_script_num(15))?,
            Opcode::Op16 => push(stack, encode_script_num(16))?,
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
                push(stack, top)?;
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
                push(stack, item)?;
            }
            Opcode::OpEqual => {
                let b = stack.pop().ok_or(ScriptError::StackUnderflow("OP_EQUAL"))?;
                let a = stack.pop().ok_or(ScriptError::StackUnderflow("OP_EQUAL"))?;
                push(stack, if a == b { vec![1] } else { vec![] })?;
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
                );
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_ADD"))?,
                );
                push(stack, encode_script_num(a.saturating_add(b)))?;
            }
            Opcode::OpSub => {
                let b = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_SUB"))?,
                );
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_SUB"))?,
                );
                push(stack, encode_script_num(a.saturating_sub(b)))?;
            }
            Opcode::Op1Add => {
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_1ADD"))?,
                );
                push(stack, encode_script_num(a.saturating_add(1)))?;
            }
            Opcode::Op1Sub => {
                let a = decode_script_num(
                    &stack.pop().ok_or(ScriptError::StackUnderflow("OP_1SUB"))?,
                );
                push(stack, encode_script_num(a.saturating_sub(1)))?;
            }
            Opcode::OpNumEqual => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_NUMEQUAL"))?,
                );
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_NUMEQUAL"))?,
                );
                push(stack, if a == b { vec![1] } else { vec![] })?;
            }
            Opcode::OpLessThan => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_LESSTHAN"))?,
                );
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_LESSTHAN"))?,
                );
                push(stack, if a < b { vec![1] } else { vec![] })?;
            }
            Opcode::OpGreaterThan => {
                let b = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_GREATERTHAN"))?,
                );
                let a = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_GREATERTHAN"))?,
                );
                push(stack, if a > b { vec![1] } else { vec![] })?;
            }
            Opcode::OpSha256 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_SHA256"))?;
                push(stack, sha256(&top).to_vec())?;
            }
            Opcode::OpHash160 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_HASH160"))?;
                push(stack, hash160(&top).to_vec())?;
            }
            Opcode::OpHash256 => {
                let top = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_HASH256"))?;
                push(stack, sha256d(&top).to_vec())?;
            }
            Opcode::OpCheckSig => {
                let pubkey = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIG"))?;
                let sig = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKSIG"))?;
                let ok = verify_ecdsa(&pubkey, &ctx.sighash, &sig);
                push(stack, if ok { vec![1] } else { vec![] })?;
            }
            Opcode::OpCheckMultiSig => {
                let n = decode_script_num(
                    &stack
                        .pop()
                        .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG n"))?,
                );
                if n < 0 || (n as usize) > MAX_PUBKEYS_PER_MULTISIG {
                    return Err(ScriptError::InvalidMultisig);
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
                );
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
                let _dummy = stack
                    .pop()
                    .ok_or(ScriptError::StackUnderflow("OP_CHECKMULTISIG dummy"))?;

                let mut pk_idx = 0usize;
                let mut matched = 0usize;
                for sig in &sigs {
                    while pk_idx < pubkeys.len() {
                        let ok = verify_ecdsa(&pubkeys[pk_idx], &ctx.sighash, sig);
                        pk_idx += 1;
                        if ok {
                            matched += 1;
                            break;
                        }
                    }
                }
                push(stack, if matched == sigs.len() { vec![1] } else { vec![] })?;
            }
            Opcode::OpCheckLockTimeVerify => {
                let top = stack
                    .last()
                    .ok_or(ScriptError::StackUnderflow("OP_CLTV"))?;
                let required = decode_script_num(top).max(0) as u64;
                if ctx.input_sequence == u32::MAX || ctx.tx_lock_time < required {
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
                let required = decode_script_num(top).max(0) as u64;
                if (ctx.input_sequence as u64) < required {
                    return Err(ScriptError::SequenceNotSatisfied {
                        required,
                        input_sequence: ctx.input_sequence as u64,
                    });
                }
            }
            Opcode::OpIf | Opcode::OpElse | Opcode::OpEndIf => unreachable!(),
        }
    }

    if !cond_stack.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

fn push(stack: &mut Vec<Vec<u8>>, item: Vec<u8>) -> Result<(), ScriptError> {
    if stack.len() >= MAX_STACK_SIZE {
        return Err(ScriptError::StackOverflow);
    }
    stack.push(item);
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

pub fn decode_script_num(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let neg = (bytes[bytes.len() - 1] & 0x80) != 0;
    let mut val = 0i64;
    for (i, &b) in bytes.iter().enumerate() {
        let byte = if i == bytes.len() - 1 { b & 0x7f } else { b };
        val |= (byte as i64) << (8 * i);
    }
    if neg { -val } else { val }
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
