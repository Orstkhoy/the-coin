//! Smart Mempool with fee-rate (`sat/vB`) priority ordering, BIP125 Replace-By-Fee (RBF),
//! and CPFP (Child-Pays-For-Parent) ancestor fee-rate awareness.

use std::collections::{HashMap, HashSet};
use thiserror::Error;

use crate::constants::{Network, MAX_BLOCK_WEIGHT};
use crate::crypto::{hash_to_hex, Hash256};
use crate::transaction::{OutPoint, Transaction, TxError};
use crate::utxo::{UtxoEntry, UtxoSet};

#[derive(Debug, Error)]
pub enum MempoolError {
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("transaction already in mempool: {0}")]
    DuplicateTx(String),
    #[error("double-spend conflict with non-RBF mempool transaction {0}")]
    NonRbfConflict(String),
    #[error("RBF replacement fee ({new_fee}) must exceed conflicted fee ({old_fee}) and fee rate")]
    InsufficientRbfFee { new_fee: u64, old_fee: u64 },
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub fee: u64,
    pub vsize: usize,
    pub weight: usize,
}

impl MempoolEntry {
    pub fn fee_rate(&self) -> f64 {
        self.fee as f64 / self.vsize.max(1) as f64
    }
}

#[derive(Debug, Clone, Default)]
pub struct Mempool {
    pub entries: HashMap<Hash256, MempoolEntry>,
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.entries.values().map(|e| e.vsize).sum()
    }

    pub fn transactions(&self) -> Vec<Transaction> {
        let mut list: Vec<&MempoolEntry> = self.entries.values().collect();
        list.sort_by(|a, b| {
            b.fee_rate()
                .partial_cmp(&a.fee_rate())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        list.into_iter().map(|e| e.tx.clone()).collect()
    }

    /// Return all UTXO OutPoints currently spent by pending mempool transactions.
    pub fn spent_outpoints(&self) -> HashSet<OutPoint> {
        let mut set = HashSet::new();
        for entry in self.entries.values() {
            for inp in &entry.tx.inputs {
                set.insert(OutPoint::new(inp.prev_txid, inp.prev_vout));
            }
        }
        set
    }

    /// Build a temporary UTXO view combining confirmed UTXOs + unconfirmed mempool outputs (enabling CPFP).
    fn combined_utxos(&self, confirmed: &UtxoSet, next_height: u64) -> UtxoSet {
        let mut view = confirmed.clone();
        for entry in self.entries.values() {
            let txid = entry.tx.txid();
            for (vout, out) in entry.tx.outputs.iter().enumerate() {
                if !out.script_pubkey.is_op_return() {
                    view.utxos.insert(
                        OutPoint::new(txid, vout as u32),
                        UtxoEntry {
                            output: out.clone(),
                            height: next_height,
                            is_coinbase: false,
                        },
                    );
                }
            }
        }
        view
    }

    /// Validate and insert a transaction into the mempool.
    /// Supports BIP125 Replace-By-Fee (RBF) and CPFP spending of unconfirmed mempool outputs.
    pub fn add_transaction(
        &mut self,
        tx: Transaction,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
    ) -> Result<(u64, Vec<Hash256>), MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::DuplicateTx(hash_to_hex(&txid)));
        }

        // Detect any mempool transactions spending the same outpoints.
        let tx_outpoints: HashSet<OutPoint> = tx
            .inputs
            .iter()
            .map(|i| OutPoint::new(i.prev_txid, i.prev_vout))
            .collect();

        let mut conflicts: Vec<Hash256> = Vec::new();
        for (existing_id, entry) in &self.entries {
            let overlaps = entry
                .tx
                .inputs
                .iter()
                .any(|i| tx_outpoints.contains(&OutPoint::new(i.prev_txid, i.prev_vout)));
            if overlaps {
                if !entry.tx.signals_rbf() {
                    return Err(MempoolError::NonRbfConflict(hash_to_hex(existing_id)));
                }
                conflicts.push(*existing_id);
            }
        }

        // Validate against confirmed UTXOs + non-conflicting mempool outputs (CPFP).
        let view = self.combined_utxos(confirmed_utxos, next_height);
        let fee = view.validate_transaction(&tx, next_height, network)?;
        let weight = tx.weight();
        let vsize = tx.vsize();
        let new_rate = fee as f64 / vsize.max(1) as f64;

        // Enforce BIP125 RBF fee bump rules if replacing conflicted transaction(s).
        if !conflicts.is_empty() {
            let old_fee_sum: u64 = conflicts
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.fee))
                .sum();
            let max_old_rate = conflicts
                .iter()
                .filter_map(|id| self.entries.get(id).map(MempoolEntry::fee_rate))
                .fold(0.0f64, f64::max);
            if fee <= old_fee_sum || new_rate <= max_old_rate {
                return Err(MempoolError::InsufficientRbfFee {
                    new_fee: fee,
                    old_fee: old_fee_sum,
                });
            }
            for id in &conflicts {
                self.entries.remove(id);
            }
        }

        self.entries.insert(
            txid,
            MempoolEntry {
                tx,
                fee,
                vsize,
                weight,
            },
        );
        Ok((fee, conflicts))
    }

    /// Select transactions for a new block template, ordered by ancestor-aware fee rate (`sat/vB`)
    /// up to `MAX_BLOCK_WEIGHT` (reserving space for the coinbase transaction).
    pub fn select_for_block(
        &self,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
    ) -> (Vec<Transaction>, u64) {
        // Compute effective ancestor/package fee rate (CPFP: high-fee child boosts low-fee parent).
        let mut child_boost: HashMap<Hash256, (u64, usize)> = HashMap::new();
        for entry in self.entries.values() {
            for inp in &entry.tx.inputs {
                if self.entries.contains_key(&inp.prev_txid) {
                    let boost = child_boost.entry(inp.prev_txid).or_insert((0, 0));
                    boost.0 = boost.0.saturating_add(entry.fee);
                    boost.1 = boost.1.saturating_add(entry.vsize);
                }
            }
        }

        let mut remaining: Vec<MempoolEntry> = self.entries.values().cloned().collect();
        remaining.sort_by(|a, b| {
            let eff_rate = |e: &MempoolEntry| {
                let (bf, bv) = child_boost.get(&e.tx.txid()).copied().unwrap_or((0, 0));
                let own_rate = e.fee_rate();
                let pkg_rate = (e.fee + bf) as f64 / (e.vsize + bv).max(1) as f64;
                own_rate.max(pkg_rate)
            };
            eff_rate(b)
                .partial_cmp(&eff_rate(a))
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut working_utxos = confirmed_utxos.clone();
        let mut selected = Vec::new();
        let mut total_fees: u64 = 0;
        let mut total_weight: usize = 4_000; // Reserve weight for header + coinbase

        // Iterate until no more dependencies can be satisfied (handles parent -> child CPFP order).
        loop {
            let mut progress = false;
            let mut deferred = Vec::new();

            for entry in remaining {
                if total_weight + entry.weight > MAX_BLOCK_WEIGHT {
                    continue;
                }
                match working_utxos.validate_transaction(&entry.tx, next_height, network) {
                    Ok(fee) => {
                        working_utxos.apply_transaction(&entry.tx, next_height);
                        total_fees = total_fees.saturating_add(fee);
                        total_weight += entry.weight;
                        selected.push(entry.tx);
                        progress = true;
                    }
                    Err(TxError::MissingUtxo(_, _)) => {
                        deferred.push(entry);
                    }
                    Err(_) => {}
                }
            }

            if !progress || deferred.is_empty() {
                break;
            }
            remaining = deferred;
        }

        (selected, total_fees)
    }

    /// Remove confirmed transactions and evict any now-invalid/conflicting mempool transactions.
    pub fn prune_after_block(
        &mut self,
        confirmed_txids: &HashSet<Hash256>,
        utxo_set: &UtxoSet,
        next_height: u64,
        network: Network,
    ) {
        self.entries.retain(|id, _| !confirmed_txids.contains(id));
        let old: Vec<Transaction> = self.entries.drain().map(|(_, e)| e.tx).collect();
        for tx in old {
            let _ = self.add_transaction(tx, utxo_set, next_height, network);
        }
    }
}
