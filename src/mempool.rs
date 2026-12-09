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
    #[error("mempool is full ({max_entries} entries) and transaction fee rate is too low")]
    MempoolFull { max_entries: usize },
}

/// Upper bound on in-memory mempool entries to prevent unbounded memory DoS.
pub const MAX_MEMPOOL_TXS: usize = 5_000;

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

    /// Collect all transitive CPFP descendants of `roots` currently in the mempool.
    fn collect_descendants(&self, roots: &[Hash256]) -> HashSet<Hash256> {
        let mut evicted: HashSet<Hash256> = roots.iter().copied().collect();
        loop {
            let mut added = false;
            for (id, entry) in &self.entries {
                if evicted.contains(id) {
                    continue;
                }
                if entry
                    .tx
                    .inputs
                    .iter()
                    .any(|i| evicted.contains(&i.prev_txid))
                {
                    evicted.insert(*id);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        evicted
    }

    /// Build a temporary UTXO view combining confirmed UTXOs + non-excluded unconfirmed mempool outputs (enabling CPFP).
    fn combined_utxos_excluding(
        &self,
        confirmed: &UtxoSet,
        next_height: u64,
        excluded: &HashSet<Hash256>,
    ) -> UtxoSet {
        let mut view = confirmed.clone();
        for (txid, entry) in &self.entries {
            if excluded.contains(txid) {
                continue;
            }
            for (vout, out) in entry.tx.outputs.iter().enumerate() {
                if !out.script_pubkey.is_op_return() {
                    view.utxos.insert(
                        OutPoint::new(*txid, vout as u32),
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
    /// Supports BIP125 Replace-By-Fee (RBF) with transitive descendant eviction,
    /// CPFP spending of unconfirmed mempool outputs, and bounded-size fee-rate eviction.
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

        let mut direct_conflicts: Vec<Hash256> = Vec::new();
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
                direct_conflicts.push(*existing_id);
            }
        }

        // Collect all transitive descendants of conflicted txs so the replacement cannot
        // spend outputs of an evicted tx and must pay for all evicted fees (BIP125).
        let evicted_set = self.collect_descendants(&direct_conflicts);

        // Validate against confirmed UTXOs + non-evicted mempool outputs (CPFP).
        let view = self.combined_utxos_excluding(confirmed_utxos, next_height, &evicted_set);
        let fee = view.validate_transaction(&tx, next_height, network)?;
        let weight = tx.weight();
        let vsize = tx.vsize();
        let new_rate = fee as f64 / vsize.max(1) as f64;

        // Enforce BIP125 RBF fee bump rules if replacing conflicted transaction(s) + descendants.
        let mut evicted_list: Vec<Hash256> = Vec::new();
        if !evicted_set.is_empty() {
            let old_fee_sum: u64 = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.fee))
                .fold(0u64, u64::saturating_add);
            let max_old_rate = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(MempoolEntry::fee_rate))
                .fold(0.0f64, f64::max);
            if fee <= old_fee_sum || new_rate <= max_old_rate {
                return Err(MempoolError::InsufficientRbfFee {
                    new_fee: fee,
                    old_fee: old_fee_sum,
                });
            }
            for id in &evicted_set {
                self.entries.remove(id);
                evicted_list.push(*id);
            }
        }

        // Enforce bounded mempool size by evicting lowest-fee-rate entry if full.
        if self.entries.len() >= MAX_MEMPOOL_TXS {
            let worst = self
                .entries
                .iter()
                .min_by(|a, b| {
                    a.1.fee_rate()
                        .partial_cmp(&b.1.fee_rate())
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(id, e)| (*id, e.fee_rate()));
            if let Some((worst_id, worst_rate)) = worst {
                if new_rate <= worst_rate {
                    return Err(MempoolError::MempoolFull {
                        max_entries: MAX_MEMPOOL_TXS,
                    });
                }
                let to_drop = self.collect_descendants(&[worst_id]);
                for id in to_drop {
                    self.entries.remove(&id);
                }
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
        Ok((fee, evicted_list))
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
    /// Uses multi-pass topological re-insertion so unconfirmed CPFP parent->child chains survive.
    pub fn prune_after_block(
        &mut self,
        confirmed_txids: &HashSet<Hash256>,
        utxo_set: &UtxoSet,
        next_height: u64,
        network: Network,
    ) {
        self.entries.retain(|id, _| !confirmed_txids.contains(id));
        let mut pending: Vec<Transaction> = self.entries.drain().map(|(_, e)| e.tx).collect();
        loop {
            let mut progress = false;
            let mut deferred = Vec::new();
            for tx in pending {
                match self.add_transaction(tx.clone(), utxo_set, next_height, network) {
                    Ok(_) => progress = true,
                    Err(MempoolError::Tx(TxError::MissingUtxo(_, _))) => deferred.push(tx),
                    Err(_) => {}
                }
            }
            if !progress || deferred.is_empty() {
                break;
            }
            pending = deferred;
        }
    }
}
