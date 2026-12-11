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
    #[error("transaction exceeds relay weight budget")]
    WeightBudget,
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

// Compare rational fee rates without rounding, including equal-rate tie breaks.
#[derive(Clone, Copy, Eq)]
struct Rate(u64, usize);
impl Ord for Rate {
    fn cmp(&self, rhs: &Self) -> std::cmp::Ordering {
        (u128::from(self.0) * rhs.1.max(1) as u128)
            .cmp(&(u128::from(rhs.0) * self.1.max(1) as u128))
    }
}
impl PartialOrd for Rate { fn partial_cmp(&self, rhs: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(rhs)) } }
impl PartialEq for Rate { fn eq(&self, rhs: &Self) -> bool { self.cmp(rhs).is_eq() } }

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
        self.relay_order().into_iter().map(|tx| tx.clone()).collect()
    }

    /// Keep ancestors in any prefix of a size-limited relay response.
    pub(crate) fn relay_order(&self) -> Vec<&Transaction> {
        let mut children = HashMap::<Hash256, Vec<Hash256>>::new();
        let mut waiting = HashMap::new();
        let mut ready = std::collections::BTreeSet::new();
        for (id, entry) in &self.entries {
            let parents: HashSet<_> = entry.tx.inputs.iter().map(|i| i.prev_txid)
                .filter(|p| self.entries.contains_key(p)).collect();
            waiting.insert(*id, parents.len());
            if parents.is_empty() { ready.insert((Rate(entry.fee, entry.vsize), *id)); }
            for parent in parents { children.entry(parent).or_default().push(*id); }
        }
        let mut ordered = Vec::with_capacity(self.len());
        while let Some((_, id)) = ready.pop_last() {
            ordered.push(&self.entries[&id].tx);
            for child in children.get(&id).into_iter().flatten() {
                let parents = waiting.get_mut(child).unwrap();
                *parents -= 1;
                if *parents == 0 {
                    let e = &self.entries[child];
                    ready.insert((Rate(e.fee, e.vsize), *child));
                }
            }
        }
        ordered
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
                            parent_mtp: confirmed.median_time_past,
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
        self.admit(tx, confirmed_utxos, next_height, network, MAX_MEMPOOL_TXS, 64 * MAX_BLOCK_WEIGHT)
    }

    fn admit(&mut self, tx: Transaction, confirmed_utxos: &UtxoSet, next_height: u64,
        network: Network, entry_limit: usize, weight_limit: usize) -> Result<(u64, Vec<Hash256>), MempoolError> {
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
        let mut evicted_set = self.collect_descendants(&direct_conflicts);

        // Validate against confirmed UTXOs + non-evicted mempool outputs (CPFP).
        let view = self.combined_utxos_excluding(confirmed_utxos, next_height, &evicted_set);
        let fee = view.validate_transaction(&tx, next_height, network)?;
        let weight = tx.weight();
        let vsize = tx.vsize();
        let new_rate = Rate(fee, vsize);
        if weight > MAX_BLOCK_WEIGHT { return Err(MempoolError::WeightBudget); }

        // Enforce BIP125 RBF fee bump rules if replacing conflicted transaction(s) + descendants.

        if !evicted_set.is_empty() {
            let old_fee_sum: u64 = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.fee))
                .fold(0u64, u64::saturating_add);
            let max_old_rate = evicted_set
                .iter()
                .map(|id| { let e = &self.entries[id]; Rate(e.fee, e.vsize) }).max().unwrap();
            if fee <= old_fee_sum || new_rate <= max_old_rate {
                return Err(MempoolError::InsufficientRbfFee {
                    new_fee: fee,
                    old_fee: old_fee_sum,
                });
            }
        }

        if self.entries.len() - evicted_set.len() >= entry_limit {
            let (id, worst) = self.entries.iter()
                .min_by_key(|(id, e)| (Rate(e.fee, e.vsize), **id)).unwrap();
            let drop = self.collect_descendants(&[*id]);
            if new_rate <= Rate(worst.fee, worst.vsize) || tx.inputs.iter().any(|i| drop.contains(&i.prev_txid)) {
                return Err(MempoolError::MempoolFull { max_entries: entry_limit });
            }
            evicted_set.extend(drop);
        }
        // Bytes as well as entry count are bounded. Finish every admission check before eviction.
        let retained: usize = self.entries.iter().filter(|(id, _)| !evicted_set.contains(*id))
            .map(|(_, e)| e.weight).sum();
        if retained.saturating_add(weight) > weight_limit {
            return Err(MempoolError::WeightBudget);
        }
        let mut evicted_list: Vec<_> = evicted_set.into_iter().collect();
        evicted_list.sort_unstable();
        for id in &evicted_list { self.entries.remove(id); }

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
            let parents: HashSet<_> = entry.tx.inputs.iter().map(|i| i.prev_txid).collect();
            for parent in parents {
                if self.entries.contains_key(&parent) {
                    let boost = child_boost.entry(parent).or_insert((0, 0));
                    boost.0 = boost.0.saturating_add(entry.fee);
                    boost.1 = boost.1.saturating_add(entry.vsize);
                }
            }
        }

        let mut remaining: Vec<MempoolEntry> = self.entries.values().cloned().collect();
        remaining.sort_by(|a, b| {
            let eff_rate = |e: &MempoolEntry| {
                let (bf, bv) = child_boost.get(&e.tx.txid()).copied().unwrap_or((0, 0));
                let own_rate = Rate(e.fee, e.vsize);
                let pkg_rate = Rate(e.fee.saturating_add(bf), e.vsize + bv);
                own_rate.max(pkg_rate)
            };
            eff_rate(b).cmp(&eff_rate(a)).then_with(|| a.tx.txid().cmp(&b.tx.txid()))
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

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::{blockchain::Blockchain, crypto::AddressType, wallet::Wallet};
    #[test]
    fn fee_order_and_capacity_keep_a_childs_funding_intact() {
        assert!(Rate(u64::MAX, 10) > Rate(u64::MAX-1, 10));
        assert!(Rate(2, 4) == Rate(1, 2));
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain,_) = Blockchain::init_genesis(&a.address,net).unwrap();
        let parent=chain.create_and_queue_tx(&a,&b.address,20000,100,true,0,None).unwrap();
        let mut view=chain.utxo_set.clone();
        view.apply_transaction(&parent,1);
        let child=view.create_signed_transaction(&b,&a.address,12000,5000,true,0,None,&HashSet::new(),1,net).unwrap();
        let pool=&mut chain.mempool;
        assert!(matches!(pool.admit(child.clone(),&chain.utxo_set,1,net,1,usize::MAX),Err(MempoolError::MempoolFull{..})));
        assert!(matches!(pool.admit(child.clone(),&chain.utxo_set,1,net,2,parent.weight()),Err(MempoolError::WeightBudget)));
        assert_eq!(pool.transactions(), vec![parent.clone()]);
        pool.add_transaction(child.clone(),&chain.utxo_set,1,net).unwrap();
        assert_eq!(pool.transactions(), vec![parent,child]);
    }
}
