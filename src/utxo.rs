//! Unspent Transaction Output (UTXO) set with coinbase maturity enforcement,
//! Script VM validation, and Legacy/SegWit/Taproot transaction construction.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;

use crate::constants::Network;
use crate::crypto::hash_to_hex;
use crate::script::Script;
use crate::transaction::{
    OutPoint, Transaction, TxError, TxInput, TxOutput, SEQUENCE_FINAL, SEQUENCE_RBF_ENABLED,
};
use crate::wallet::Wallet;

/// Change smaller than this is not worth its own output; it is folded into the miner fee instead.
pub const DUST_LIMIT_UNITS: u64 = 546;
/// Maximum `OP_RETURN` memo payload (bytes) wallets will attach to a payment.
pub const MAX_MEMO_BYTES: usize = 80;


#[derive(Debug, Error, PartialEq, Eq)]
pub enum UtxoError {
    #[error("BIP30 duplicate unspent output already exists in UTXO set: {0}:{1}")]
    DuplicateOutPoint(String, u32),
}

/// Metadata stored per unspent output (matching Bitcoin Core's `Coin` struct).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
    #[serde(default)]
    pub(crate) parent_mtp: u64,
}

/// In-memory index of all currently unspent transaction outputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UtxoSet {
    pub(crate) median_time_past: u64,
    pub utxos: BTreeMap<OutPoint, UtxoEntry>,
}

impl UtxoSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(utxos: BTreeMap<OutPoint, UtxoEntry>) -> Self {
        Self {
            median_time_past: 0,
            utxos,
        }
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
    /// Enforces BIP30: rejects creating any `OutPoint` that already exists unspent in `self.utxos`.
    pub fn apply_transaction(&mut self, tx: &Transaction, block_height: u64) -> Result<(), UtxoError> {
        let is_cb = tx.is_coinbase();
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            if output.script_pubkey.is_op_return() {
                continue;
            }
            let op = OutPoint::new(txid, vout as u32);
            if self.utxos.contains_key(&op) {
                return Err(UtxoError::DuplicateOutPoint(hash_to_hex(&txid), vout as u32));
            }
        }
        if !is_cb {
            for inp in &tx.inputs {
                let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
                self.utxos.remove(&op);
            }
        }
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
                    parent_mtp: self.median_time_past,
                    is_coinbase: is_cb,
                },
            );
        }
        Ok(())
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
            .fold(0u64, |acc, e| acc.saturating_add(e.output.value));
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
            .fold(0u64, |acc, e| acc.saturating_add(e.output.value));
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
        // Relay and wallet policy also require validity under the deployed rules.
        let fee = self.validate(tx, spending_height, network, self.median_time_past, true)?;
        if network.audit_rules_active(spending_height) { return Ok(fee); }
        self.validate_in_block(tx, spending_height, network, crate::block::current_unix_timestamp())
    }

    pub(crate) fn validate_in_block(&self, tx: &Transaction, height: u64, network: Network, now: u64) -> Result<u64, TxError> {
        let upgraded = network.audit_rules_active(height);
        let time = if upgraded { self.median_time_past } else { now };
        self.validate(tx, height, network, time, upgraded)
    }

    fn validate(&self, tx: &Transaction, spending_height: u64, network: Network, time: u64, upgraded: bool) -> Result<u64, TxError> {
        if tx.inputs.is_empty() {
            return Err(TxError::EmptyInputs);
        }
        if tx.outputs.is_empty() {
            return Err(TxError::EmptyOutputs);
        }

        // Check nLockTime: block-height locktimes (< 500_000_000) and Unix-timestamp locktimes (>= 500_000_000).
        if tx.lock_time > 0 && tx.inputs.iter().any(|i| i.sequence != SEQUENCE_FINAL) {
            let cutoff = if tx.lock_time < 500_000_000 { spending_height } else { time };
            if tx.lock_time > cutoff || (upgraded && tx.lock_time == cutoff) {
                return Err(TxError::LockTimeInFuture { lock_time: tx.lock_time, current_height: cutoff });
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

            if upgraded && (tx.version as i32) >= 2 && inp.sequence & (1 << 31) == 0 {
                let relative = u64::from(inp.sequence & 0xffff);
                let mature = if inp.sequence & (1 << 22) != 0 {
                    self.median_time_past >= entry.parent_mtp.saturating_add(relative << 9)
                } else {
                    spending_height >= entry.height.saturating_add(relative)
                };
                if !mature { return Err(TxError::SequenceLock); }
            }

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
            if upgraded { tx.verify_upgraded_input_with_prevouts(idx, &prevouts)?; }
            else { tx.verify_historical_input(idx, &prevouts)?; }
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
        if amount < DUST_LIMIT_UNITS { return Err(TxError::DustPayment); }
        let sender_script = sender.script_pubkey()?;
        let recipient_output = TxOutput::to_address(amount, recipient_address, network)?;
        let required = amount.checked_add(fee).ok_or(TxError::Overflow)?;

        let mut selected: Vec<(OutPoint, TxOutput)> = Vec::new();
        let mut accumulated: u64 = 0;

        for (op, entry) in
            self.spendable_utxos(&sender_script, already_spent, spending_height, network)
        {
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

        let sequence = if rbf {
            SEQUENCE_RBF_ENABLED
        } else if lock_time > 0 {
            SEQUENCE_FINAL - 1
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
        if change >= DUST_LIMIT_UNITS {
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
        let selected_prevouts: Vec<TxOutput> = selected.iter().map(|(_, o)| o.clone()).collect();
        for idx in 0..selected_prevouts.len() {
            tx.sign_input_with_prevouts(idx, &selected_prevouts, sender)?;
        }
        Ok(tx)
    }

    /// Mature, unreserved UTXOs locked to `script`, largest first (fewer inputs => smaller fee).
    /// `already_spent` are outpoints reserved by pending mempool transactions.
    pub fn spendable_utxos(
        &self,
        script: &Script,
        already_spent: &HashSet<OutPoint>,
        spending_height: u64,
        network: Network,
    ) -> Vec<(OutPoint, UtxoEntry)> {
        let maturity = network.params().coinbase_maturity;
        let mut list: Vec<(OutPoint, UtxoEntry)> = self
            .find_by_script(script)
            .into_iter()
            .filter(|(op, e)| {
                !already_spent.contains(op)
                    && (!e.is_coinbase || spending_height.saturating_sub(e.height) >= maturity)
            })
            .collect();
        list.sort_by(|a, b| {
            b.1.output
                .value
                .cmp(&a.1.output.value)
                .then(a.1.height.cmp(&b.1.height))
                .then(a.0.cmp(&b.0))
        });
        list
    }

    /// Build a payment whose miner fee is `fee_rate` base units per virtual byte of the *final, signed*
    /// transaction (the fee is solved iteratively because the size depends on the inputs selected).
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_transaction_with_fee_rate(
        &self,
        sender: &Wallet,
        recipient_address: &str,
        amount: u64,
        fee_rate: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
        already_spent: &HashSet<OutPoint>,
        spending_height: u64,
        network: Network,
    ) -> Result<Transaction, TxError> {
        converge_fee(fee_rate, |fee| {
            self.create_signed_transaction(
                sender,
                recipient_address,
                amount,
                fee,
                rbf,
                lock_time,
                op_return_memo.clone(),
                already_spent,
                spending_height,
                network,
            )
        })
    }

    /// "Send max": spend *every* mature, unreserved UTXO of `sender` to a single recipient output, paying
    /// `fee_rate` base units per vbyte. The recipient receives exactly `inputs - fee` (no change output).
    #[allow(clippy::too_many_arguments)]
    pub fn create_sweep_transaction(
        &self,
        sender: &Wallet,
        recipient_address: &str,
        fee_rate: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
        already_spent: &HashSet<OutPoint>,
        spending_height: u64,
        network: Network,
    ) -> Result<Transaction, TxError> {
        let sender_script = sender.script_pubkey()?;
        let utxos = self.spendable_utxos(&sender_script, already_spent, spending_height, network);
        if utxos.is_empty() {
            return Err(TxError::InsufficientFunds {
                inputs: 0,
                required: 1,
            });
        }
        let total = utxos
            .iter()
            .try_fold(0u64, |acc, (_, e)| acc.checked_add(e.output.value))
            .ok_or(TxError::Overflow)?;
        let sequence = if rbf {
            SEQUENCE_RBF_ENABLED
        } else if lock_time > 0 {
            SEQUENCE_FINAL - 1
        } else {
            SEQUENCE_FINAL
        };
        converge_fee(fee_rate, |fee| {
            let amount = total
                .checked_sub(fee)
                .filter(|a| *a >= DUST_LIMIT_UNITS)
                .ok_or(TxError::InsufficientFunds {
                    inputs: total,
                    required: fee.saturating_add(DUST_LIMIT_UNITS),
                })?;
            let inputs: Vec<TxInput> = utxos
                .iter()
                .map(|(op, _)| TxInput {
                    prev_txid: op.txid,
                    prev_vout: op.vout,
                    script_sig: Script::default(),
                    sequence,
                    witness: Vec::new(),
                })
                .collect();
            let mut outputs = vec![TxOutput::to_address(amount, recipient_address, network)?];
            if let Some(memo) = op_return_memo.clone() {
                outputs.push(TxOutput::op_return(memo));
            }
            let mut tx = Transaction {
                version: 2,
                inputs,
                outputs,
                lock_time,
            };
            let sweep_prevouts: Vec<TxOutput> = utxos.iter().map(|(_, e)| e.output.clone()).collect();
            for idx in 0..sweep_prevouts.len() {
                tx.sign_input_with_prevouts(idx, &sweep_prevouts, sender)?;
            }
            Ok(tx)
        })
    }
}

/// Solve `fee = fee_rate * vsize(tx(fee))`: build with a guess, measure the signed size, and repeat until
/// the signed transaction covers the target rate. The budget increases monotonically.
fn converge_fee<F>(fee_rate: u64, mut build: F) -> Result<Transaction, TxError>
where
    F: FnMut(u64) -> Result<Transaction, TxError>,
{
    const MAX_FEE_CONVERGENCE_ITERS: usize = 64;
    let mut fee = 0;
    for _ in 0..MAX_FEE_CONVERGENCE_ITERS {
        let tx = build(fee)?;
        let needed = fee_rate.checked_mul(tx.vsize() as u64).ok_or(TxError::Overflow)?;
        if fee >= needed {
            return Ok(tx);
        }
        fee = needed;
    }
    Err(TxError::Overflow)
}

#[cfg(test)]
mod finality_tests {
    use super::*;
    use crate::{crypto::AddressType, blockchain::Blockchain};

    #[test]
    fn height_time_and_relative_sequence_use_the_funding_chain_context() {
        let net = Network::Regtest;
        let wallet = Wallet::generate(None, AddressType::Segwit, net);
        let (chain, _) = Blockchain::init_genesis(&wallet.address, net).unwrap();
        let mut view = chain.utxo_set;
        let funding_time = 1_700_000_000;
        for e in view.utxos.values_mut() { e.parent_mtp = funding_time; e.height = 10; }
        let build = |view: &UtxoSet, lock, seq| {
            let mut tx = view.create_signed_transaction(&wallet, &wallet.address, 1000, 100, false, lock, None, &HashSet::new(), 20, net).unwrap();
            if seq != SEQUENCE_FINAL {
                tx.inputs[0].sequence=seq;
                tx.sign_input(0,&view.utxos.values().next().unwrap().output,&wallet).unwrap();
            }
            tx
        };
        view.median_time_past = funding_time + 512;
        for (lock, seq, height, valid) in [
            (20, SEQUENCE_FINAL - 1, 20, false), (19, SEQUENCE_FINAL - 1, 20, true),
            (funding_time+512, SEQUENCE_FINAL - 1,20,false), (funding_time+511,SEQUENCE_FINAL - 1,20,true),
            (0,10,19,false),(0,10,20,true),(0,(1<<22)|1,20,true),(0,(1<<22)|2,20,false),
        ] {
            let tx = build(&view,lock,seq);
            for now in [funding_time, funding_time + 100_000] {
                assert_eq!(view.validate_in_block(&tx,height,net,now).is_ok(),valid);
            }
        }
        let locked = view.create_signed_transaction(&wallet,&wallet.address,1000,100,false,19,None,&HashSet::new(),20,net).unwrap();
        assert!(!locked.signals_rbf());
        for amount in [545,546,547] {
            assert_eq!(view.create_signed_transaction(&wallet,&wallet.address,amount,1,false,0,None,
                &HashSet::new(),20,net).is_ok(), amount >= DUST_LIMIT_UNITS);
        }
    }

    #[test]
    fn bip30_rejects_duplicate_unspent_outpoint() {
        let net = Network::Regtest;
        let wallet = Wallet::generate(None, AddressType::Segwit, net);
        let cb = Transaction::new_coinbase(&wallet.address, 1_000_000, 1, "dup", None, net).unwrap();
        let mut set = UtxoSet::new();
        assert!(set.apply_transaction(&cb, 1).is_ok());
        assert!(matches!(
            set.apply_transaction(&cb, 2),
            Err(UtxoError::DuplicateOutPoint(_, 0))
        ));
    }
}
