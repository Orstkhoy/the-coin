//! Unspent Transaction Output (UTXO) set with coinbase maturity enforcement,
//! Script VM validation, and Legacy/SegWit/Taproot transaction construction.

use std::collections::{BTreeMap, HashSet};

use crate::constants::Network;
use crate::crypto::hash_to_hex;
use crate::script::Script;
use crate::transaction::{
    OutPoint, Transaction, TxError, TxInput, TxOutput, SEQUENCE_FINAL, SEQUENCE_RBF_ENABLED,
};
use crate::wallet::Wallet;

/// Metadata stored per unspent output (matching Bitcoin Core's `Coin` struct).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}

/// In-memory index of all currently unspent transaction outputs.
#[derive(Debug, Clone, Default)]
pub struct UtxoSet {
    pub utxos: BTreeMap<OutPoint, UtxoEntry>,
}

impl UtxoSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        self.utxos.get(outpoint)
    }

    pub fn len(&self) -> usize {
        self.utxos.len()
    }

    pub fn is_empty(&self) -> bool {
        self.utxos.is_empty()
    }

    /// Apply a confirmed transaction at `block_height` to the UTXO set.
    pub fn apply_transaction(&mut self, tx: &Transaction, block_height: u64) {
        let is_cb = tx.is_coinbase();
        if !is_cb {
            for inp in &tx.inputs {
                let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
                self.utxos.remove(&op);
            }
        }
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            // OP_RETURN outputs are provably unspendable and never enter the UTXO set (matching Bitcoin Core).
            if output.script_pubkey.is_op_return() {
                continue;
            }
            self.utxos.insert(
                OutPoint::new(txid, vout as u32),
                UtxoEntry {
                    output: output.clone(),
                    height: block_height,
                    is_coinbase: is_cb,
                },
            );
        }
    }

    /// Find all UTXOs locked to a specific `script_pubkey`.
    pub fn find_by_script(&self, script: &Script) -> Vec<(OutPoint, UtxoEntry)> {
        self.utxos
            .iter()
            .filter(|(_, entry)| &entry.output.script_pubkey == script)
            .map(|(op, entry)| (op.clone(), entry.clone()))
            .collect()
    }

    /// Compute total balance (confirmed + immature) for an address.
    pub fn balance_of(&self, address: &str, network: Network) -> Result<u64, TxError> {
        let script = Script::from_address(address, network)?;
        let total = self
            .utxos
            .values()
            .filter(|e| e.output.script_pubkey == script)
            .map(|e| e.output.value)
            .sum();
        Ok(total)
    }

    /// Compute spendable (mature) balance at `next_block_height`.
    pub fn spendable_balance_of(
        &self,
        address: &str,
        network: Network,
        next_block_height: u64,
    ) -> Result<u64, TxError> {
        let script = Script::from_address(address, network)?;
        let maturity = network.params().coinbase_maturity;
        let total = self
            .utxos
            .values()
            .filter(|e| {
                e.output.script_pubkey == script
                    && (!e.is_coinbase || next_block_height.saturating_sub(e.height) >= maturity)
            })
            .map(|e| e.output.value)
            .sum();
        Ok(total)
    }

    /// Validate a non-coinbase transaction against this UTXO set at `spending_height`.
    /// Enforces coinbase maturity, lock_time, duplicate inputs, Script VM verification, and value conservation.
    pub fn validate_transaction(
        &self,
        tx: &Transaction,
        spending_height: u64,
        network: Network,
    ) -> Result<u64, TxError> {
        if tx.inputs.is_empty() {
            return Err(TxError::EmptyInputs);
        }
        if tx.outputs.is_empty() {
            return Err(TxError::EmptyOutputs);
        }

        // Check nLockTime: block-height locktimes (< 500_000_000) and Unix-timestamp locktimes (>= 500_000_000).
        if tx.lock_time > 0 && tx.inputs.iter().any(|i| i.sequence != SEQUENCE_FINAL) {
            if tx.lock_time < 500_000_000 {
                if spending_height < tx.lock_time {
                    return Err(TxError::LockTimeInFuture {
                        lock_time: tx.lock_time,
                        current_height: spending_height,
                    });
                }
            } else {
                let now_ts = crate::block::current_unix_timestamp();
                if now_ts < tx.lock_time {
                    return Err(TxError::LockTimeInFuture {
                        lock_time: tx.lock_time,
                        current_height: now_ts,
                    });
                }
            }
        }

        let maturity = network.params().coinbase_maturity;
        let mut seen_inputs = HashSet::new();
        let mut input_sum: u64 = 0;
        let mut prevouts = Vec::with_capacity(tx.inputs.len());

        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if !seen_inputs.insert(op.clone()) {
                return Err(TxError::DuplicateInput(hash_to_hex(&op.txid), op.vout));
            }
            let entry = self
                .utxos
                .get(&op)
                .ok_or_else(|| TxError::MissingUtxo(hash_to_hex(&op.txid), op.vout))?;

            if entry.is_coinbase {
                let confirmations = spending_height.saturating_sub(entry.height);
                if confirmations < maturity {
                    return Err(TxError::ImmatureCoinbase {
                        height: entry.height,
                        confirmations,
                        required: maturity,
                    });
                }
            }

            input_sum = input_sum
                .checked_add(entry.output.value)
                .ok_or(TxError::Overflow)?;
            prevouts.push(entry.output.clone());
        }

        for idx in 0..tx.inputs.len() {
            tx.verify_input_with_prevouts(idx, &prevouts)?;
        }

        let mut output_sum: u64 = 0;
        for out in &tx.outputs {
            if out.value == 0 && !out.script_pubkey.is_op_return() {
                return Err(TxError::ZeroOutput);
            }
            output_sum = output_sum
                .checked_add(out.value)
                .ok_or(TxError::Overflow)?;
        }

        if input_sum < output_sum {
            return Err(TxError::InsufficientFunds {
                inputs: input_sum,
                required: output_sum,
            });
        }

        Ok(input_sum - output_sum)
    }

    /// Build and sign a transfer from `sender` to `recipient_address` (supporting Legacy, SegWit, Taproot,
    /// optional `OP_RETURN` memo, RBF opt-in, and lock_time).
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_transaction(
        &self,
        sender: &Wallet,
        recipient_address: &str,
        amount: u64,
        fee: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
        already_spent: &HashSet<OutPoint>,
        spending_height: u64,
        network: Network,
    ) -> Result<Transaction, TxError> {
        if amount == 0 {
            return Err(TxError::ZeroOutput);
        }
        let sender_script = sender.script_pubkey()?;
        let recipient_output = TxOutput::to_address(amount, recipient_address, network)?;
        let required = amount.checked_add(fee).ok_or(TxError::Overflow)?;
        let maturity = network.params().coinbase_maturity;

        let mut selected: Vec<(OutPoint, TxOutput)> = Vec::new();
        let mut accumulated: u64 = 0;

        for (op, entry) in self.find_by_script(&sender_script) {
            if already_spent.contains(&op) {
                continue;
            }
            if entry.is_coinbase && spending_height.saturating_sub(entry.height) < maturity {
                continue;
            }
            accumulated = accumulated
                .checked_add(entry.output.value)
                .ok_or(TxError::Overflow)?;
            selected.push((op, entry.output));
            if accumulated >= required {
                break;
            }
        }

        if accumulated < required {
            return Err(TxError::InsufficientFunds {
                inputs: accumulated,
                required,
            });
        }

        let sequence = if rbf || lock_time > 0 {
            SEQUENCE_RBF_ENABLED
        } else {
            SEQUENCE_FINAL
        };

        let inputs: Vec<TxInput> = selected
            .iter()
            .map(|(op, _)| TxInput {
                prev_txid: op.txid,
                prev_vout: op.vout,
                script_sig: Script::default(),
                sequence,
                witness: Vec::new(),
            })
            .collect();

        let mut outputs = vec![recipient_output];

        let change = accumulated - required;
        if change > 0 {
            outputs.push(TxOutput {
                value: change,
                script_pubkey: sender_script,
            });
        }

        if let Some(memo) = op_return_memo {
            outputs.push(TxOutput::op_return(memo));
        }

        let mut tx = Transaction {
            version: 2,
            inputs,
            outputs,
            lock_time,
        };
        for (idx, (_, prev_out)) in selected.iter().enumerate() {
            tx.sign_input(idx, prev_out, sender)?;
        }
        Ok(tx)
    }
}
