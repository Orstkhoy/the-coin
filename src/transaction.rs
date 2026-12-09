//! Bitcoin-style UTXO transactions with SegWit witness separation (`txid` vs `wtxid`),
//! weight/vbytes (BIP141), Replace-By-Fee signaling (BIP125), Taproot/Schnorr (BIP340),
//! and full Script VM verification.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::constants::{Network, WITNESS_SCALE_FACTOR};
use crate::crypto::{hash_to_hex, sha256d, tagged_hash, CryptoError, Hash256};
use crate::script::{verify_script, Opcode, Script, ScriptContext, ScriptError};
use crate::wallet::Wallet;

/// Default sequence number signaling BIP125 Replace-By-Fee (RBF) opt-in.
pub const SEQUENCE_RBF_ENABLED: u32 = 0xffff_fffd;
/// Final sequence number (disables RBF and relative timelocks).
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

#[derive(Debug, Error)]
pub enum TxError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("script error: {0}")]
    Script(#[from] ScriptError),
    #[error("transaction has no inputs")]
    EmptyInputs,
    #[error("transaction has no outputs")]
    EmptyOutputs,
    #[error("output value must be greater than zero (except OP_RETURN)")]
    ZeroOutput,
    #[error("referenced UTXO not found: {0}:{1}")]
    MissingUtxo(String, u32),
    #[error("coinbase output at height {height} is immature (needs {required} confirmations, has {confirmations})")]
    ImmatureCoinbase {
        height: u64,
        confirmations: u64,
        required: u64,
    },
    #[error("duplicate input spending the same UTXO: {0}:{1}")]
    DuplicateInput(String, u32),
    #[error("transaction lock_time {lock_time} not yet reached at height {current_height}")]
    LockTimeInFuture { lock_time: u64, current_height: u64 },
    #[error("insufficient funds: inputs={inputs}, required={required}")]
    InsufficientFunds { inputs: u64, required: u64 },
    #[error("output sum overflow")]
    Overflow,
}

/// Unique pointer to a specific transaction output (`txid:vout`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl OutPoint {
    pub fn new(txid: Hash256, vout: u32) -> Self {
        Self { txid, vout }
    }
}

/// A transaction input spending a previous UTXO (or carrying coinbase data if coinbase).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_txid: Hash256,
    pub prev_vout: u32,
    /// Unlocking script (used for Legacy P2PKH / P2SH / coinbase data; empty for Native SegWit & Taproot).
    pub script_sig: Script,
    /// Sequence number (BIP68 relative timelock & BIP125 RBF signaling).
    pub sequence: u32,
    /// SegWit / Taproot witness stack (excluded from `txid`, included in `wtxid`).
    pub witness: Vec<Vec<u8>>,
}

/// A transaction output locking `value` base units under a Bitcoin `script_pubkey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub value: u64,
    pub script_pubkey: Script,
}

impl TxOutput {
    pub fn to_address(value: u64, address: &str, network: Network) -> Result<Self, TxError> {
        let script_pubkey = Script::from_address(address, network)?;
        Ok(Self {
            value,
            script_pubkey,
        })
    }

    pub fn op_return(data: Vec<u8>) -> Self {
        Self {
            value: 0,
            script_pubkey: Script::op_return(data),
        }
    }
}

/// A complete Bitcoin-style transaction supporting Legacy, SegWit v0, and Taproot v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
}

impl Transaction {
    /// Construct a coinbase transaction paying `reward` (subsidy + fees) to `miner_address`.
    /// Embeds `height` (BIP34) and optional witness commitment (BIP141) as an `OP_RETURN` output.
    pub fn new_coinbase(
        miner_address: &str,
        reward: u64,
        height: u64,
        message: &str,
        witness_commitment: Option<Hash256>,
        network: Network,
    ) -> Result<Self, TxError> {
        let mut coinbase_data = Vec::new();
        coinbase_data.extend_from_slice(&height.to_le_bytes());
        coinbase_data.extend_from_slice(message.as_bytes());

        let input = TxInput {
            prev_txid: [0u8; 32],
            prev_vout: u32::MAX,
            script_sig: Script::new(vec![Opcode::PushBytes(coinbase_data)]),
            sequence: SEQUENCE_FINAL,
            // BIP141 witness reserved value (32 zero bytes) when witness commitment is active.
            witness: if witness_commitment.is_some() {
                vec![vec![0u8; 32]]
            } else {
                Vec::new()
            },
        };

        let mut outputs = vec![TxOutput::to_address(reward, miner_address, network)?];
        if let Some(commitment) = witness_commitment {
            let mut commit_data = Vec::with_capacity(36);
            commit_data.extend_from_slice(&[0xaa, 0x21, 0xa9, 0xed]); // BIP141 commitment header
            commit_data.extend_from_slice(&commitment);
            outputs.push(TxOutput::op_return(commit_data));
        }

        Ok(Self {
            version: 2,
            inputs: vec![input],
            outputs,
            lock_time: 0,
        })
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].prev_txid == [0u8; 32]
            && self.inputs[0].prev_vout == u32::MAX
    }

    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// BIP125: Returns true if any input explicitly signals opt-in Replace-By-Fee (`sequence < 0xfffffffe`).
    pub fn signals_rbf(&self) -> bool {
        self.inputs.iter().any(|i| i.sequence < 0xffff_fffe)
    }

    /// Non-witness binary serialization (used for `txid`, eliminating SegWit transaction malleability).
    pub fn serialize_base(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            let script_bytes = inp.script_sig.to_bytes();
            buf.extend_from_slice(&(script_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&script_bytes);
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let script_bytes = out.script_pubkey.to_bytes();
            buf.extend_from_slice(&(script_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&script_bytes);
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf
    }

    /// Full BIP141 serialization including SegWit/Taproot witness stacks (used for `wtxid` and weight).
    pub fn serialize_with_witness(&self) -> Vec<u8> {
        if !self.has_witness() {
            return self.serialize_base();
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.push(0x00); // SegWit marker
        buf.push(0x01); // SegWit flag
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            let script_bytes = inp.script_sig.to_bytes();
            buf.extend_from_slice(&(script_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&script_bytes);
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let script_bytes = out.script_pubkey.to_bytes();
            buf.extend_from_slice(&(script_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&script_bytes);
        }
        for inp in &self.inputs {
            buf.extend_from_slice(&(inp.witness.len() as u32).to_le_bytes());
            for item in &inp.witness {
                buf.extend_from_slice(&(item.len() as u32).to_le_bytes());
                buf.extend_from_slice(item);
            }
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf
    }

    /// Transaction ID (`SHA256d` of non-witness base serialization).
    pub fn txid(&self) -> Hash256 {
        sha256d(&self.serialize_base())
    }

    pub fn txid_hex(&self) -> String {
        hash_to_hex(&self.txid())
    }

    /// Witness Transaction ID (`SHA256d` including witness data; all-zeros for coinbase per BIP141).
    pub fn wtxid(&self) -> Hash256 {
        if self.is_coinbase() {
            return [0u8; 32];
        }
        sha256d(&self.serialize_with_witness())
    }

    /// BIP141 transaction weight: `base_size * 3 + total_size`.
    pub fn weight(&self) -> usize {
        let base = self.serialize_base().len();
        let total = self.serialize_with_witness().len();
        base * (WITNESS_SCALE_FACTOR - 1) + total
    }

    /// Virtual size in vbytes: `ceil(weight / 4)`.
    pub fn vsize(&self) -> usize {
        self.weight().div_ceil(WITNESS_SCALE_FACTOR).max(1)
    }

    /// Compute the signing digest (`SIGHASH_ALL`) for input `input_idx` committing to the spent output.
    /// Uses BIP341 tagged hash (`TapSighash`) for Taproot outputs and BIP143-style SHA256d for Legacy/SegWit.
    pub fn sighash(&self, input_idx: usize, prev_output: &TxOutput) -> Hash256 {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for (idx, inp) in self.inputs.iter().enumerate() {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
            if idx == input_idx {
                buf.extend_from_slice(&prev_output.value.to_le_bytes());
                let spk = prev_output.script_pubkey.to_bytes();
                buf.extend_from_slice(&(spk.len() as u32).to_le_bytes());
                buf.extend_from_slice(&spk);
            }
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let spk = out.script_pubkey.to_bytes();
            buf.extend_from_slice(&(spk.len() as u32).to_le_bytes());
            buf.extend_from_slice(&spk);
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes()); // SIGHASH_ALL

        if prev_output.script_pubkey.is_p2tr().is_some() {
            tagged_hash("TapSighash", &buf)
        } else {
            sha256d(&buf)
        }
    }

    /// Sign a specific input using `wallet`, automatically choosing Legacy P2PKH, SegWit P2WPKH, or Taproot P2TR.
    pub fn sign_input(
        &mut self,
        input_idx: usize,
        prev_output: &TxOutput,
        wallet: &Wallet,
    ) -> Result<(), TxError> {
        let digest = self.sighash(input_idx, prev_output);
        if prev_output.script_pubkey.is_p2tr().is_some() {
            let sig = wallet.sign_schnorr(&digest)?;
            self.inputs[input_idx].script_sig = Script::default();
            self.inputs[input_idx].witness = vec![sig];
        } else if prev_output.script_pubkey.is_p2wpkh().is_some() {
            let sig = wallet.sign_ecdsa(&digest)?;
            let pubkey = wallet.public_key_bytes()?;
            self.inputs[input_idx].script_sig = Script::default();
            self.inputs[input_idx].witness = vec![sig, pubkey];
        } else {
            let sig = wallet.sign_ecdsa(&digest)?;
            let pubkey = wallet.public_key_bytes()?;
            self.inputs[input_idx].script_sig = Script::p2pkh_sig(sig, pubkey);
            self.inputs[input_idx].witness = Vec::new();
        }
        Ok(())
    }

    /// Verify a single input via the Bitcoin Script VM (covering Legacy, P2SH, SegWit, Taproot, Multisig, HTLC, CLTV, CSV).
    pub fn verify_input(&self, input_idx: usize, prev_output: &TxOutput) -> Result<(), TxError> {
        let inp = &self.inputs[input_idx];
        let sighash = self.sighash(input_idx, prev_output);
        let ctx = ScriptContext {
            sighash,
            tx_lock_time: self.lock_time,
            input_sequence: inp.sequence,
            witness: &inp.witness,
        };
        verify_script(&inp.script_sig, &prev_output.script_pubkey, &ctx)?;
        Ok(())
    }
}
