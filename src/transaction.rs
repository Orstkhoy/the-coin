//! Bitcoin-style UTXO transactions with SegWit witness separation (`txid` vs `wtxid`),
//! weight/vbytes (BIP141), Replace-By-Fee signaling (BIP125), Taproot/Schnorr (BIP340),
//! and full Script VM verification.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::constants::{Network, WITNESS_SCALE_FACTOR};
use crate::crypto::{hash_to_hex, sha256, sha256d, tagged_hash, CryptoError, Hash256};
use crate::script::{
    execute_bitcoin_script_with_version, execute_tapscript_with_version,
    verify_script_with_version, Opcode, Script, ScriptContext, ScriptError,
};
use crate::wallet::Wallet;

/// Default sequence number signaling BIP125 Replace-By-Fee (RBF) opt-in.
pub const SEQUENCE_RBF_ENABLED: u32 = 0xffff_fffd;
/// Final sequence number (disables RBF and relative timelocks).
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

#[inline]
fn checked_len_u32(len: usize, field: &str) -> u32 {
    u32::try_from(len).unwrap_or_else(|_| panic!("{field} length {len} exceeds u32::MAX"))
}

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
    #[error("input sequence lock has not matured")]
    SequenceLock,
    #[error("duplicate input spending the same UTXO: {0}:{1}")]
    DuplicateInput(String, u32),
    #[error("transaction lock_time {lock_time} not yet reached at height {current_height}")]
    LockTimeInFuture { lock_time: u64, current_height: u64 },
    #[error("insufficient funds: inputs={inputs}, required={required}")]
    InsufficientFunds { inputs: u64, required: u64 },
    #[error("wallet payment below the 546-unit dust limit")]
    DustPayment,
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

        let payout = TxOutput::to_address(reward, miner_address, network)?;
        // Consensus forbids zero-valued spendable outputs. When subsidy and fees are both
        // zero, the coinbase still needs an output, but it must be provably unspendable.
        let mut outputs = vec![if reward == 0 {
            TxOutput::op_return(Vec::new())
        } else {
            payout
        }];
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
        buf.extend_from_slice(&checked_len_u32(self.inputs.len(), "tx inputs").to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            let script_bytes = inp.script_sig.to_bytes();
            buf.extend_from_slice(&checked_len_u32(script_bytes.len(), "script_sig").to_le_bytes());
            buf.extend_from_slice(&script_bytes);
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        buf.extend_from_slice(&checked_len_u32(self.outputs.len(), "tx outputs").to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let script_bytes = out.script_pubkey.to_bytes();
            buf.extend_from_slice(
                &checked_len_u32(script_bytes.len(), "script_pubkey").to_le_bytes(),
            );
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
        buf.extend_from_slice(&checked_len_u32(self.inputs.len(), "tx inputs").to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            let script_bytes = inp.script_sig.to_bytes();
            buf.extend_from_slice(&checked_len_u32(script_bytes.len(), "script_sig").to_le_bytes());
            buf.extend_from_slice(&script_bytes);
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        buf.extend_from_slice(&checked_len_u32(self.outputs.len(), "tx outputs").to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let script_bytes = out.script_pubkey.to_bytes();
            buf.extend_from_slice(
                &checked_len_u32(script_bytes.len(), "script_pubkey").to_le_bytes(),
            );
            buf.extend_from_slice(&script_bytes);
        }
        for inp in &self.inputs {
            buf.extend_from_slice(&checked_len_u32(inp.witness.len(), "witness stack").to_le_bytes());
            for item in &inp.witness {
                buf.extend_from_slice(&checked_len_u32(item.len(), "witness item").to_le_bytes());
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
        buf.extend_from_slice(&checked_len_u32(self.inputs.len(), "tx inputs").to_le_bytes());
        for (idx, inp) in self.inputs.iter().enumerate() {
            buf.extend_from_slice(&inp.prev_txid);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
            if idx == input_idx {
                buf.extend_from_slice(&prev_output.value.to_le_bytes());
                let spk = prev_output.script_pubkey.to_bytes();
                buf.extend_from_slice(&checked_len_u32(spk.len(), "prev_output script_pubkey").to_le_bytes());
                buf.extend_from_slice(&spk);
            }
        }
        buf.extend_from_slice(&checked_len_u32(self.outputs.len(), "tx outputs").to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let spk = out.script_pubkey.to_bytes();
            buf.extend_from_slice(&checked_len_u32(spk.len(), "output script_pubkey").to_le_bytes());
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

    /// Sign a specific input using `wallet` with canonical Bitcoin consensus sighashes
    /// (BIP-341 Taproot key-path with `Prevouts::All`, BIP-143 SegWit v0 P2WPKH, or Legacy P2PKH).
    pub fn sign_input_with_prevouts(
        &mut self,
        input_idx: usize,
        prevouts: &[TxOutput],
        wallet: &Wallet,
    ) -> Result<(), TxError> {
        use bitcoin::{
            hashes::Hash as BtcHash,
            sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
            Amount, TxOut,
        };

        let fail = || TxError::Script(ScriptError::EvalFalse);
        if input_idx >= self.inputs.len() || prevouts.len() != self.inputs.len() {
            return Err(fail());
        }
        let prev_output = &prevouts[input_idx];
        let btc_tx = self.to_bitcoin_tx();
        let mut cache = SighashCache::new(&btc_tx);

        if prev_output.script_pubkey.is_p2tr().is_some() {
            let btc_prevouts: Vec<TxOut> = prevouts
                .iter()
                .map(|o| TxOut {
                    value: Amount::from_sat(o.value),
                    script_pubkey: o.script_pubkey.to_bitcoin_script(),
                })
                .collect();
            let sighash = cache
                .taproot_key_spend_signature_hash(
                    input_idx,
                    &Prevouts::All(&btc_prevouts),
                    TapSighashType::Default,
                )
                .map_err(|_| fail())?;
            let digest: Hash256 = sighash.to_byte_array();
            let sig = wallet.sign_schnorr(&digest)?;
            self.inputs[input_idx].script_sig = Script::default();
            self.inputs[input_idx].witness = vec![sig];
        } else if prev_output.script_pubkey.is_p2wpkh().is_some() {
            let spk = prev_output.script_pubkey.to_bitcoin_script();
            let sighash = cache
                .p2wpkh_signature_hash(
                    input_idx,
                    &spk,
                    Amount::from_sat(prev_output.value),
                    EcdsaSighashType::All,
                )
                .map_err(|_| fail())?;
            let digest: Hash256 = sighash.to_byte_array();
            let mut sig = wallet.sign_ecdsa_prehash(&digest)?;
            sig.push(EcdsaSighashType::All as u8);
            let pubkey = wallet.public_key_bytes()?;
            self.inputs[input_idx].script_sig = Script::default();
            self.inputs[input_idx].witness = vec![sig, pubkey];
        } else {
            let spk = prev_output.script_pubkey.to_bitcoin_script();
            let sighash = cache
                .legacy_signature_hash(input_idx, &spk, EcdsaSighashType::All.to_u32())
                .map_err(|_| fail())?;
            let digest: Hash256 = sighash.to_byte_array();
            let mut sig = wallet.sign_ecdsa_prehash(&digest)?;
            sig.push(EcdsaSighashType::All as u8);
            let pubkey = wallet.public_key_bytes()?;
            self.inputs[input_idx].script_sig = Script::p2pkh_sig(sig, pubkey);
            self.inputs[input_idx].witness = Vec::new();
        }
        Ok(())
    }

    /// Sign a specific input using `wallet`, automatically choosing Legacy P2PKH, SegWit P2WPKH, or Taproot P2TR.
    /// For multi-input Taproot transactions, prefer `sign_input_with_prevouts` so `Prevouts::All` commits to every input's spent output.
    pub fn sign_input(
        &mut self,
        input_idx: usize,
        prev_output: &TxOutput,
        wallet: &Wallet,
    ) -> Result<(), TxError> {
        let prevouts = vec![prev_output.clone(); self.inputs.len()];
        self.sign_input_with_prevouts(input_idx, &prevouts, wallet)
    }

    /// Verify a single input via the Bitcoin Script VM (covering Legacy, P2SH, SegWit, Taproot, Multisig, HTLC, CLTV, CSV).
    pub fn verify_input(&self, input_idx: usize, prev_output: &TxOutput) -> Result<(), TxError> {
        if self.inputs.len() != 1 && prev_output.script_pubkey.is_p2tr().is_some() {
            return Err(TxError::Script(ScriptError::WitnessError("Taproot requires all spent outputs".into())));
        }
        let prevouts = vec![prev_output.clone(); self.inputs.len()];
        self.verify_input_with_prevouts(input_idx, &prevouts)
    }

    /// Verify a single input strictly via Bitcoin Core's `bitcoinconsensus::verify` with the full
    /// slice of spent prevouts (`Prevouts::All` for BIP-341 Taproot) and **no** private-digest fallback.
    /// Used by post-activation consensus validation (`utxo.rs` when `upgraded == true`).
    pub fn verify_upgraded_input_with_prevouts(
        &self,
        input_idx: usize,
        prevouts: &[TxOutput],
    ) -> Result<(), TxError> {
        let fail = || TxError::Script(ScriptError::EvalFalse);
        if input_idx >= self.inputs.len() || prevouts.len() != self.inputs.len() || self.lock_time > u32::MAX as u64 {
            return Err(fail());
        }
        let tx = bitcoin::consensus::serialize(&self.to_bitcoin_tx());
        // Keep all ScriptBuf allocations alive throughout Core's synchronous FFI call.
        let scripts: Vec<_> = prevouts.iter().map(|p| p.script_pubkey.to_bitcoin_script()).collect();
        let coins: Vec<_> = scripts.iter().zip(prevouts).map(|(script, out)| {
            Ok(bitcoinconsensus::Utxo { script_pubkey: script.as_bytes().as_ptr(),
                script_pubkey_len: u32::try_from(script.len()).map_err(|_| fail())?,
                value: i64::try_from(out.value).map_err(|_| fail())? })
        }).collect::<Result<_, TxError>>()?;
        bitcoinconsensus::verify(
            scripts[input_idx].as_bytes(),
            prevouts[input_idx].value,
            &tx,
            Some(&coins),
            input_idx,
        )
        .map_err(|_| fail())
    }

    /// Verify a single input with the full slice of spent prevouts (`Prevouts::All` for BIP-341 Taproot).
    ///
    /// Bitcoin Core verifies the wire transaction with all spent outputs. COIN v2 wallets
    /// can additionally use their historical digest for the three single-key templates.
    pub fn verify_input_with_prevouts(
        &self,
        input_idx: usize,
        prevouts: &[TxOutput],
    ) -> Result<(), TxError> {
        if self.verify_upgraded_input_with_prevouts(input_idx, prevouts).is_ok() {
            return Ok(());
        }
        let fail = || TxError::Script(ScriptError::EvalFalse);
        if input_idx >= self.inputs.len() || prevouts.len() != self.inputs.len() || self.lock_time > u32::MAX as u64 {
            return Err(fail());
        }

        // Compatibility with the three private-digest templates actually emitted by sign_input.
        let spk = &prevouts[input_idx].script_pubkey;
        let input = &self.inputs[input_idx];
        let legacy_key_spend = spk.is_p2wpkh().is_some() || spk.is_p2tr().is_some()
            || (spk.is_p2pkh().is_some() && input.witness.is_empty()
                && matches!(input.script_sig.ops.as_slice(), [Opcode::PushBytes(_), Opcode::PushBytes(_)]));
        if self.version == 2 && legacy_key_spend {
            self.verify_private_digest(input_idx, &prevouts[input_idx])
        } else { Err(fail()) }
    }

    /// Offline wallets can require both their own verification and the network's deployed rules.
    pub fn verify_wallet_input(&self, idx: usize, prevouts: &[TxOutput], network: Network) -> Result<(), TxError> {
        self.verify_input_with_prevouts(idx, prevouts)?;
        if network.audit_rules_height() != Some(1) {
            self.verify_historical_input(idx, prevouts)?;
        }
        Ok(())
    }

    /// The original verifier is retained only for block history before the consensus upgrade.
    pub(crate) fn verify_historical_input(&self, input_idx: usize, prevouts: &[TxOutput]) -> Result<(), TxError> {
        if input_idx >= self.inputs.len()
            || prevouts.len() != self.inputs.len()
            || self.lock_time > u32::MAX as u64
        {
            return Err(TxError::Script(ScriptError::EvalFalse));
        }
        if self.verify_bitcoin_input(input_idx, prevouts).is_ok() { return Ok(()); }
        if self.version == 2 { return self.verify_private_digest(input_idx, &prevouts[input_idx]); }
        Err(TxError::Script(ScriptError::EvalFalse))
    }

    fn verify_private_digest(&self, input_idx: usize, prev_output: &TxOutput) -> Result<(), TxError> {
        if input_idx >= self.inputs.len() || self.lock_time > u32::MAX as u64 {
            return Err(TxError::Script(ScriptError::EvalFalse));
        }
        let inp = &self.inputs[input_idx];
        let sighash = self.sighash(input_idx, prev_output);
        let ctx = ScriptContext {
            sighash,
            tx_lock_time: self.lock_time,
            input_sequence: inp.sequence,
            witness: &inp.witness,
        };
        Ok(verify_script_with_version(
            &inp.script_sig,
            &prev_output.script_pubkey,
            &ctx,
            self.version,
        )?)
    }

    /// Convert this `Transaction` to a canonical Bitcoin consensus `bitcoin::Transaction`.
    pub fn to_bitcoin_tx(&self) -> bitcoin::Transaction {
        use bitcoin::{
            absolute::LockTime, hashes::Hash as BtcHash, transaction::Version, Amount,
            OutPoint as BtcOutPoint, Sequence, TxIn, TxOut, Txid, Witness,
        };

        let input = self
            .inputs
            .iter()
            .map(|inp| TxIn {
                previous_output: BtcOutPoint {
                    txid: Txid::from_byte_array(inp.prev_txid),
                    vout: inp.prev_vout,
                },
                script_sig: inp.script_sig.to_bitcoin_script(),
                sequence: Sequence::from_consensus(inp.sequence),
                witness: Witness::from_slice(&inp.witness),
            })
            .collect();

        let output = self
            .outputs
            .iter()
            .map(|out| TxOut {
                value: Amount::from_sat(out.value),
                script_pubkey: out.script_pubkey.to_bitcoin_script(),
            })
            .collect();

        bitcoin::Transaction {
            version: Version(self.version as i32),
            lock_time: LockTime::from_consensus(u32::try_from(self.lock_time).unwrap_or(u32::MAX)),
            input,
            output,
        }
    }

    /// Convert a canonical Bitcoin consensus `bitcoin::Transaction` into `the_coin::Transaction`.
    pub fn from_bitcoin_tx(tx: &bitcoin::Transaction) -> Result<Self, TxError> {
        use bitcoin::hashes::Hash as BtcHash;

        let mut inputs = Vec::with_capacity(tx.input.len());
        for inp in &tx.input {
            let script_sig = Script::from_bitcoin_script(&inp.script_sig)?;
            let witness = inp.witness.iter().map(|w| w.to_vec()).collect();
            inputs.push(TxInput {
                prev_txid: inp.previous_output.txid.to_byte_array(),
                prev_vout: inp.previous_output.vout,
                script_sig,
                sequence: inp.sequence.0,
                witness,
            });
        }

        let mut outputs = Vec::with_capacity(tx.output.len());
        for out in &tx.output {
            let script_pubkey = Script::from_bitcoin_script(&out.script_pubkey)?;
            outputs.push(TxOutput {
                value: out.value.to_sat(),
                script_pubkey,
            });
        }

        Ok(Self {
            version: tx.version.0 as u32,
            inputs,
            outputs,
            lock_time: tx.lock_time.to_consensus_u32() as u64,
        })
    }

    /// Serialize this transaction in canonical Bitcoin wire format (hex).
    pub fn to_bitcoin_hex(&self) -> String {
        hex::encode(bitcoin::consensus::encode::serialize(&self.to_bitcoin_tx()))
    }

    /// Deserialize a canonical Bitcoin wire format transaction (hex) into `the_coin::Transaction`.
    pub fn from_bitcoin_hex(hex_str: &str) -> Result<Self, TxError> {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|e| TxError::Script(ScriptError::WitnessError(format!("invalid hex: {e}"))))?;
        let btc_tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&bytes)
            .map_err(|e| {
                TxError::Script(ScriptError::WitnessError(format!(
                    "invalid Bitcoin raw transaction: {e}"
                )))
            })?;
        Self::from_bitcoin_tx(&btc_tx)
    }

    fn verify_bitcoin_input(&self, input_idx: usize, prevouts: &[TxOutput]) -> Result<(), TxError> {
        if input_idx >= self.inputs.len()
            || prevouts.len() != self.inputs.len()
            || self.lock_time > u32::MAX as u64
        {
            return Err(TxError::Script(ScriptError::EvalFalse));
        }
        use bitcoin::{
            hashes::Hash as BtcHash,
            key::TweakedPublicKey,
            secp256k1::{ecdsa::Signature as BtcEcdsaSig, schnorr::Signature as BtcSchnorrSig, Message, PublicKey as BtcPubKey, Secp256k1},
            sighash::{Prevouts, SighashCache},
            taproot::ControlBlock,
            Amount, EcdsaSighashType, ScriptBuf, TapLeafHash, TapSighashType, TxOut,
        };

        let btc_tx = self.to_bitcoin_tx();
        let btc_prevouts: Vec<TxOut> = prevouts
            .iter()
            .map(|o| TxOut {
                value: Amount::from_sat(o.value),
                script_pubkey: o.script_pubkey.to_bitcoin_script(),
            })
            .collect();

        let spk = &btc_prevouts[input_idx].script_pubkey;
        let value = btc_prevouts[input_idx].value;
        let txin = &btc_tx.input[input_idx];
        let secp = Secp256k1::verification_only();
        let mut cache = SighashCache::new(&btc_tx);

        // 1. Taproot P2TR (`OP_1 <32B>`): BIP-341 key-path or script-path spend.
        if spk.is_p2tr() {
            if !txin.script_sig.is_empty() || txin.witness.is_empty() {
                return Err(TxError::Script(ScriptError::EvalFalse));
            }
            let output_xonly = bitcoin::XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34])
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let mut witness_items: Vec<&[u8]> = txin.witness.iter().collect();
            if witness_items.last().is_some_and(|w| w.first() == Some(&0x50)) && witness_items.len() >= 2 {
                witness_items.pop(); // BIP-341 annex
            }

            if witness_items.len() == 1 {
                // Key-path spend
                let raw_sig = witness_items[0];
                let (sig_bytes, sighash_ty) = match raw_sig.len() {
                    64 => (raw_sig, TapSighashType::Default),
                    65 => (
                        &raw_sig[..64],
                        TapSighashType::from_consensus_u8(raw_sig[64])
                            .map_err(|_| TxError::Script(ScriptError::EvalFalse))?,
                    ),
                    _ => return Err(TxError::Script(ScriptError::EvalFalse)),
                };
                let sighash = cache
                    .taproot_key_spend_signature_hash(
                        input_idx,
                        &Prevouts::All(&btc_prevouts),
                        sighash_ty,
                    )
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let msg = Message::from_digest_slice(sighash.as_ref())
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let sig = BtcSchnorrSig::from_slice(sig_bytes)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                secp.verify_schnorr(&sig, &msg, &output_xonly)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                return Ok(());
            } else if witness_items.len() >= 2 {
                // Script-path spend
                let cb_bytes = witness_items[witness_items.len() - 1];
                let tap_script_bytes = witness_items[witness_items.len() - 2];
                let cb = ControlBlock::decode(cb_bytes)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let tap_script = bitcoin::Script::from_bytes(tap_script_bytes);
                let tweaked = TweakedPublicKey::dangerous_assume_tweaked(output_xonly);
                if !cb.verify_taproot_commitment(&secp, tweaked.to_x_only_public_key(), tap_script) {
                    return Err(TxError::Script(ScriptError::EvalFalse));
                }
                if cb.leaf_version != bitcoin::taproot::LeafVersion::TapScript {
                    return Err(TxError::Script(ScriptError::EvalFalse));
                }
                let leaf_hash = TapLeafHash::from_script(tap_script, cb.leaf_version);
                let tapscript_sighash_ty = witness_items
                    .first()
                    .and_then(|sig| {
                        if sig.len() == 65 {
                            TapSighashType::from_consensus_u8(sig[64]).ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(TapSighashType::Default);
                let sighash = cache
                    .taproot_script_spend_signature_hash(
                        input_idx,
                        &Prevouts::All(&btc_prevouts),
                        leaf_hash,
                        tapscript_sighash_ty,
                    )
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let parsed = Script::parse_historical_bitcoin_script(tap_script)?;
                let mut stack: Vec<Vec<u8>> = witness_items[..witness_items.len() - 2]
                    .iter()
                    .map(|x| x.to_vec())
                    .collect();
                let ctx = ScriptContext {
                    sighash: sighash.to_byte_array(),
                    tx_lock_time: self.lock_time,
                    input_sequence: txin.sequence.0,
                    witness: &[],
                };
                execute_tapscript_with_version(&parsed.ops, &mut stack, &ctx, self.version)?;
                return Ok(());
            }
            return Err(TxError::Script(ScriptError::EvalFalse));
        }

        // 2. Native SegWit v0 P2WPKH (`OP_0 <20B>`).
        if spk.is_p2wpkh() {
            if !txin.script_sig.is_empty() || txin.witness.len() != 2 {
                return Err(TxError::Script(ScriptError::EvalFalse));
            }
            let sig_raw = &txin.witness[0];
            let pk_raw = &txin.witness[1];
            if pk_raw.len() != 33 || !matches!(pk_raw[0], 0x02 | 0x03) {
                return Err(TxError::Script(ScriptError::WitnessError(
                    "P2WPKH requires a 33-byte compressed public key".into(),
                )));
            }
            let expected_pkh = &spk.as_bytes()[2..22];
            if crate::crypto::hash160(pk_raw) != expected_pkh {
                return Err(TxError::Script(ScriptError::EqualVerifyFailed));
            }
            let Some((&ht_byte, der)) = sig_raw.split_last() else {
                return Err(TxError::Script(ScriptError::EvalFalse));
            };
            let hash_ty = EcdsaSighashType::from_standard(ht_byte as u32)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let sighash = cache
                .p2wpkh_signature_hash(input_idx, spk, value, hash_ty)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let msg = Message::from_digest_slice(sighash.as_ref())
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let sig = BtcEcdsaSig::from_der(der)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let pk = BtcPubKey::from_slice(pk_raw)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            secp.verify_ecdsa(&msg, &sig, &pk)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            return Ok(());
        }

        // 3. Native SegWit v0 P2WSH (`OP_0 <32B>`).
        if spk.is_p2wsh() {
            if !txin.script_sig.is_empty() || txin.witness.is_empty() {
                return Err(TxError::Script(ScriptError::EvalFalse));
            }
            let ws_bytes = txin.witness.iter().last().unwrap();
            if sha256(ws_bytes) != spk.as_bytes()[2..34] {
                return Err(TxError::Script(ScriptError::EqualVerifyFailed));
            }
            let ws_btc = bitcoin::Script::from_bytes(ws_bytes);
            let parsed_ws = Script::parse_historical_bitcoin_script(ws_btc)?;
            let p2wsh_sighash_ty = txin
                .witness
                .iter()
                .take(txin.witness.len() - 1)
                .filter_map(|item| item.last().copied())
                .find_map(|b| EcdsaSighashType::from_standard(b as u32).ok())
                .unwrap_or(EcdsaSighashType::All);
            let sighash = cache
                .p2wsh_signature_hash(input_idx, ws_btc, value, p2wsh_sighash_ty)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let mut stack: Vec<Vec<u8>> = txin
                .witness
                .iter()
                .take(txin.witness.len() - 1)
                .map(|w| w.to_vec())
                .collect();
            let ctx = ScriptContext {
                sighash: sighash.to_byte_array(),
                tx_lock_time: self.lock_time,
                input_sequence: txin.sequence.0,
                witness: &[],
            };
            execute_bitcoin_script_with_version(&parsed_ws.ops, &mut stack, &ctx, self.version)?;
            return Ok(());
        }

        // 4. Nested SegWit / P2SH (`OP_HASH160 <20B> OP_EQUAL`).
        if spk.is_p2sh() {
            let mut items: Vec<Vec<u8>> = Vec::new();
            for inst in txin.script_sig.instructions() {
                use bitcoin::opcodes::all::*;
                match inst {
                    Ok(bitcoin::script::Instruction::PushBytes(b)) => items.push(b.as_bytes().to_vec()),
                    Ok(bitcoin::script::Instruction::Op(OP_PUSHBYTES_0)) => items.push(vec![]),
                    Ok(bitcoin::script::Instruction::Op(OP_PUSHNUM_NEG1)) => {
                        items.push(crate::script::encode_script_num(-1));
                    }
                    Ok(bitcoin::script::Instruction::Op(op))
                        if op.to_u8() >= OP_PUSHNUM_1.to_u8()
                            && op.to_u8() <= OP_PUSHNUM_16.to_u8() =>
                    {
                        let n = (op.to_u8() - OP_PUSHNUM_1.to_u8() + 1) as i64;
                        items.push(crate::script::encode_script_num(n));
                    }
                    _ => return Err(TxError::Script(ScriptError::EvalFalse)),
                }
            }
            let redeem_bytes = items.pop().ok_or(TxError::Script(ScriptError::EvalFalse))?;
            if crate::crypto::hash160(&redeem_bytes) != spk.as_bytes()[2..22] {
                return Err(TxError::Script(ScriptError::EqualVerifyFailed));
            }
            let redeem_btc = ScriptBuf::from_bytes(redeem_bytes);
            if redeem_btc.is_p2wpkh() && items.is_empty() && txin.witness.len() == 2 {
                let sig_raw = &txin.witness[0];
                let pk_raw = &txin.witness[1];
                if pk_raw.len() != 33 || !matches!(pk_raw[0], 0x02 | 0x03) {
                    return Err(TxError::Script(ScriptError::WitnessError(
                        "P2WPKH requires a 33-byte compressed public key".into(),
                    )));
                }
                if crate::crypto::hash160(pk_raw) != redeem_btc.as_bytes()[2..22] {
                    return Err(TxError::Script(ScriptError::EqualVerifyFailed));
                }
                let Some((&ht_byte, der)) = sig_raw.split_last() else {
                    return Err(TxError::Script(ScriptError::EvalFalse));
                };
                let hash_ty = EcdsaSighashType::from_standard(ht_byte as u32)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let sighash = cache
                    .p2wpkh_signature_hash(input_idx, &redeem_btc, value, hash_ty)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let msg = Message::from_digest_slice(sighash.as_ref())
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let sig = BtcEcdsaSig::from_der(der)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let pk = BtcPubKey::from_slice(pk_raw)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                secp.verify_ecdsa(&msg, &sig, &pk)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                return Ok(());
            }
            if redeem_btc.is_p2wsh() && items.is_empty() && !txin.witness.is_empty() {
                let ws_bytes = txin.witness.iter().last().unwrap();
                if sha256(ws_bytes) != redeem_btc.as_bytes()[2..34] {
                    return Err(TxError::Script(ScriptError::EqualVerifyFailed));
                }
                let ws_btc = bitcoin::Script::from_bytes(ws_bytes);
                let parsed_ws = Script::parse_historical_bitcoin_script(ws_btc)?;
                let wrapped_p2wsh_sighash_ty = txin
                    .witness
                    .iter()
                    .take(txin.witness.len() - 1)
                    .filter_map(|item| item.last().copied())
                    .find_map(|b| EcdsaSighashType::from_standard(b as u32).ok())
                    .unwrap_or(EcdsaSighashType::All);
                let sighash = cache
                    .p2wsh_signature_hash(input_idx, ws_btc, value, wrapped_p2wsh_sighash_ty)
                    .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
                let mut stack: Vec<Vec<u8>> = txin
                    .witness
                    .iter()
                    .take(txin.witness.len() - 1)
                    .map(|w| w.to_vec())
                    .collect();
                let ctx = ScriptContext {
                    sighash: sighash.to_byte_array(),
                    tx_lock_time: self.lock_time,
                    input_sequence: txin.sequence.0,
                    witness: &[],
                };
                execute_bitcoin_script_with_version(&parsed_ws.ops, &mut stack, &ctx, self.version)?;
                return Ok(());
            }

            let parsed_redeem = Script::parse_historical_bitcoin_script(&redeem_btc)?;
            let p2sh_sighash_ty = items
                .iter()
                .filter_map(|item| item.last().copied())
                .find_map(|b| EcdsaSighashType::from_standard(b as u32).ok())
                .unwrap_or(EcdsaSighashType::All);
            let sighash = cache
                .legacy_signature_hash(input_idx, &redeem_btc, p2sh_sighash_ty.to_u32())
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let ctx = ScriptContext {
                sighash: sighash.to_byte_array(),
                tx_lock_time: self.lock_time,
                input_sequence: txin.sequence.0,
                witness: &[],
            };
            execute_bitcoin_script_with_version(&parsed_redeem.ops, &mut items, &ctx, self.version)?;
            return Ok(());
        }

        // 5. Legacy P2PKH (`OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG`).
        if spk.is_p2pkh() && txin.witness.is_empty() {
            let mut items: Vec<Vec<u8>> = Vec::new();
            for inst in txin.script_sig.instructions() {
                if let Ok(bitcoin::script::Instruction::PushBytes(b)) = inst {
                    items.push(b.as_bytes().to_vec());
                } else {
                    return Err(TxError::Script(ScriptError::EvalFalse));
                }
            }
            if items.len() != 2 {
                return Err(TxError::Script(ScriptError::EvalFalse));
            }
            let sig_raw = &items[0];
            let pk_raw = &items[1];
            if crate::crypto::hash160(pk_raw) != spk.as_bytes()[3..23] {
                return Err(TxError::Script(ScriptError::EqualVerifyFailed));
            }
            let Some((&ht_byte, der)) = sig_raw.split_last() else {
                return Err(TxError::Script(ScriptError::EvalFalse));
            };
            let hash_ty = EcdsaSighashType::from_standard(ht_byte as u32)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let sighash = cache
                .legacy_signature_hash(input_idx, spk, hash_ty.to_u32())
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let msg = Message::from_digest_slice(sighash.as_ref())
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let sig = BtcEcdsaSig::from_der(der)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            let pk = BtcPubKey::from_slice(pk_raw)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            secp.verify_ecdsa(&msg, &sig, &pk)
                .map_err(|_| TxError::Script(ScriptError::EvalFalse))?;
            return Ok(());
        }

        Err(TxError::Script(ScriptError::EvalFalse))
    }
}

#[cfg(test)]
mod tx_security_tests {
    use super::*;
    use crate::crypto::AddressType;

    #[test]
    fn verify_bitcoin_input_enforces_bounds_and_u32_lock_time() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let prev = TxOutput::to_address(10_000, &w.address, net).unwrap();
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: [1u8; 32],
                prev_vout: 0,
                script_sig: Script::default(),
                sequence: SEQUENCE_FINAL,
                witness: vec![],
            }],
            outputs: vec![prev.clone()],
            lock_time: 0,
        };
        // Out-of-bounds input_idx or mismatched prevouts length must return Err, never panic.
        assert!(tx.verify_bitcoin_input(1, std::slice::from_ref(&prev)).is_err());
        assert!(tx.verify_bitcoin_input(0, &[]).is_err());

        // lock_time exceeding u32::MAX must be rejected.
        let mut bad_lock = tx;
        bad_lock.lock_time = u32::MAX as u64 + 1;
        assert!(bad_lock.verify_bitcoin_input(0, std::slice::from_ref(&prev)).is_err());
        assert!(bad_lock.verify_historical_input(0, std::slice::from_ref(&prev)).is_err());
    }
}
