//! Smart Mempool with fee-rate (`sat/vB`) priority ordering, BIP125 Replace-By-Fee (RBF),
//! CPFP (Child-Pays-For-Parent) ancestor fee-rate awareness, ancestor/descendant caps,
//! O(1) outpoint conflict & descendant indexing, and O(|inputs|) UTXO overlay validation.

use std::collections::{BTreeMap, HashMap, HashSet};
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
    #[error("RBF replacement fee ({new_fee}) must exceed conflicted fee ({old_fee}) plus minimum relay fee and fee rate")]
    InsufficientRbfFee { new_fee: u64, old_fee: u64 },
    #[error("RBF replacement would evict {count} transactions (BIP125 max {max})")]
    TooManyRbfEvictions { count: usize, max: usize },
    #[error("transaction exceeds relay weight budget")]
    WeightBudget,
    #[error("mempool is full ({max_entries} entries) and transaction fee rate is too low")]
    MempoolFull { max_entries: usize },
    #[error("transaction exceeds unconfirmed ancestor count or vsize limit")]
    AncestorLimitExceeded,
    #[error("transaction would cause an unconfirmed ancestor to exceed descendant count or vsize limit")]
    DescendantLimitExceeded,
}

/// Upper bound on in-memory mempool entries to prevent unbounded memory DoS.
pub const MAX_MEMPOOL_TXS: usize = 5_000;
/// BIP125 Rule 5: maximum number of transactions (conflicts + descendants) evicted by a single RBF replacement.
pub const MAX_RBF_EVICTIONS: usize = 100;
/// Maximum number of transactions in an unconfirmed ancestor package (including the tx itself).
pub const MAX_ANCESTOR_COUNT: usize = 25;
/// Maximum number of transactions in an unconfirmed descendant package (including the ancestor itself).
pub const MAX_DESCENDANT_COUNT: usize = 25;
/// Maximum cumulative virtual size (vB) of an unconfirmed ancestor package (including the tx itself).
pub const MAX_ANCESTOR_VSIZE: usize = 101_000;
/// Maximum cumulative virtual size (vB) of an unconfirmed descendant package (including the ancestor itself).
pub const MAX_DESCENDANT_VSIZE: usize = 101_000;

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub txid: Hash256,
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
impl PartialOrd for Rate {
    fn partial_cmp(&self, rhs: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(rhs))
    }
}
impl PartialEq for Rate {
    fn eq(&self, rhs: &Self) -> bool {
        self.cmp(rhs).is_eq()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Mempool {
    pub entries: HashMap<Hash256, MempoolEntry>,
    /// Secondary index: maps each spent `OutPoint` to the spending mempool `txid`.
    spent_by: HashMap<OutPoint, Hash256>,
    /// Secondary index: maps each unconfirmed parent `txid` to its direct unconfirmed child `txid`s.
    children_of: HashMap<Hash256, HashSet<Hash256>>,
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
        self.relay_order().into_iter().cloned().collect()
    }

    /// Rebuild `spent_by` and `children_of` secondary indices from `self.entries`.
    #[allow(dead_code)]
    fn rebuild_indices(&mut self) {
        self.spent_by.clear();
        self.children_of.clear();
        for (txid, entry) in &self.entries {
            for inp in &entry.tx.inputs {
                self.spent_by
                    .insert(OutPoint::new(inp.prev_txid, inp.prev_vout), *txid);
                if self.entries.contains_key(&inp.prev_txid) && inp.prev_txid != *txid {
                    self.children_of
                        .entry(inp.prev_txid)
                        .or_default()
                        .insert(*txid);
                }
            }
        }
    }

    /// Insert an entry and maintain `spent_by` and `children_of` indices in O(|inputs|).
    fn insert_entry(&mut self, entry: MempoolEntry) {
        let txid = entry.txid;
        for inp in &entry.tx.inputs {
            self.spent_by
                .insert(OutPoint::new(inp.prev_txid, inp.prev_vout), txid);
            if self.entries.contains_key(&inp.prev_txid) && inp.prev_txid != txid {
                self.children_of
                    .entry(inp.prev_txid)
                    .or_default()
                    .insert(txid);
            }
        }
        self.entries.insert(txid, entry);
    }

    /// Remove an entry and clean up its `spent_by` and `children_of` index entries in O(|inputs|).
    fn remove_entry(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        let entry = self.entries.remove(txid)?;
        for inp in &entry.tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if self.spent_by.get(&op) == Some(txid) {
                self.spent_by.remove(&op);
            }
            if let Some(children) = self.children_of.get_mut(&inp.prev_txid) {
                children.remove(txid);
                if children.is_empty() {
                    self.children_of.remove(&inp.prev_txid);
                }
            }
        }
        self.children_of.remove(txid);
        Some(entry)
    }

    /// Topological parent-before-child ordering of mempool txids, prioritizing higher fee rates.
    fn relay_order_ids(&self) -> Vec<Hash256> {
        let mut waiting = HashMap::with_capacity(self.entries.len());
        let mut ready = std::collections::BTreeSet::new();
        for (id, entry) in &self.entries {
            let parents: HashSet<_> = entry
                .tx
                .inputs
                .iter()
                .map(|i| i.prev_txid)
                .filter(|p| self.entries.contains_key(p))
                .collect();
            waiting.insert(*id, parents.len());
            if parents.is_empty() {
                ready.insert((Rate(entry.fee, entry.vsize), *id));
            }
        }
        let mut ordered = Vec::with_capacity(self.len());
        while let Some((_, id)) = ready.pop_last() {
            ordered.push(id);
            if let Some(children) = self.children_of.get(&id) {
                for child in children {
                    if let Some(parents) = waiting.get_mut(child) {
                        *parents -= 1;
                        if *parents == 0 {
                            let e = &self.entries[child];
                            ready.insert((Rate(e.fee, e.vsize), *child));
                        }
                    }
                }
            }
        }
        ordered
    }

    /// Keep ancestors in any prefix of a size-limited relay response.
    pub(crate) fn relay_order(&self) -> Vec<&Transaction> {
        self.relay_order_ids()
            .into_iter()
            .map(|id| &self.entries[&id].tx)
            .collect()
    }

    /// Return all UTXO OutPoints currently spent by pending mempool transactions.
    pub fn spent_outpoints(&self) -> HashSet<OutPoint> {
        self.spent_by.keys().cloned().collect()
    }

    /// Collect all transitive CPFP descendants of `roots` currently in the mempool,
    /// skipping any transactions in `excluded`. Runs in O(|descendants|).
    fn collect_descendants_excluding(
        &self,
        roots: &[Hash256],
        excluded: &HashSet<Hash256>,
    ) -> HashSet<Hash256> {
        let mut visited: HashSet<Hash256> = HashSet::new();
        let mut stack: Vec<Hash256> = Vec::new();
        for &root in roots {
            if !excluded.contains(&root) && visited.insert(root) {
                stack.push(root);
            }
        }
        while let Some(id) = stack.pop() {
            if let Some(children) = self.children_of.get(&id) {
                for &child in children {
                    if !excluded.contains(&child) && visited.insert(child) {
                        stack.push(child);
                    }
                }
            }
        }
        visited
    }

    /// Collect all transitive CPFP descendants of `roots` currently in the mempool.
    fn collect_descendants(&self, roots: &[Hash256]) -> HashSet<Hash256> {
        self.collect_descendants_excluding(roots, &HashSet::new())
    }

    /// Collect all transitive unconfirmed ancestors of `tx` currently in the mempool,
    /// skipping any transactions in `excluded`. Runs in O(|ancestors|).
    fn collect_ancestors_excluding(
        &self,
        tx: &Transaction,
        excluded: &HashSet<Hash256>,
    ) -> HashSet<Hash256> {
        let mut ancestors: HashSet<Hash256> = HashSet::new();
        let mut stack: Vec<Hash256> = Vec::new();
        for inp in &tx.inputs {
            let parent = inp.prev_txid;
            if !excluded.contains(&parent)
                && self.entries.contains_key(&parent)
                && ancestors.insert(parent)
            {
                stack.push(parent);
            }
        }
        while let Some(id) = stack.pop() {
            if let Some(entry) = self.entries.get(&id) {
                for inp in &entry.tx.inputs {
                    let parent = inp.prev_txid;
                    if !excluded.contains(&parent)
                        && self.entries.contains_key(&parent)
                        && ancestors.insert(parent)
                    {
                        stack.push(parent);
                    }
                }
            }
        }
        ancestors
    }

    /// Build a targeted O(|tx.inputs|) UTXO overlay view containing ONLY the prevouts
    /// referenced by `tx.inputs` (checking non-excluded mempool outputs first, verifying
    /// they aren't spent by another non-excluded mempool tx, and falling back to `confirmed_utxos`).
    fn utxo_view_for_tx(
        &self,
        tx: &Transaction,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        excluded: &HashSet<Hash256>,
    ) -> UtxoSet {
        let mut view = UtxoSet {
            median_time_past: confirmed_utxos.median_time_past,
            utxos: BTreeMap::new(),
        };

        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);

            // If another non-excluded mempool transaction already spends this outpoint,
            // it is unavailable (double-spend).
            if let Some(spender) = self.spent_by.get(&op) {
                if !excluded.contains(spender) {
                    continue;
                }
            }

            // Check non-excluded unconfirmed mempool outputs first (CPFP).
            if !excluded.contains(&inp.prev_txid) {
                if let Some(parent_entry) = self.entries.get(&inp.prev_txid) {
                    if let Some(out) = parent_entry.tx.outputs.get(inp.prev_vout as usize) {
                        if !out.script_pubkey.is_op_return() {
                            view.utxos.insert(
                                op,
                                UtxoEntry {
                                    output: out.clone(),
                                    height: next_height,
                                    parent_mtp: confirmed_utxos.median_time_past,
                                    is_coinbase: false,
                                },
                            );
                        }
                        continue;
                    }
                }
            }

            // Fall back to confirmed UTXOs.
            if let Some(confirmed_entry) = confirmed_utxos.utxos.get(&op) {
                view.utxos.insert(op, confirmed_entry.clone());
            }
        }

        view
    }

    /// Validate and insert a transaction into the mempool.
    /// Supports BIP125 Replace-By-Fee (RBF) with transitive descendant eviction,
    /// CPFP spending of unconfirmed mempool outputs, ancestor/descendant package limits,
    /// and bounded-size fee-rate eviction.
    pub fn add_transaction(
        &mut self,
        tx: Transaction,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
    ) -> Result<(u64, Vec<Hash256>), MempoolError> {
        self.admit(
            tx,
            confirmed_utxos,
            next_height,
            network,
            MAX_MEMPOOL_TXS,
            64 * MAX_BLOCK_WEIGHT,
        )
    }

    fn admit(
        &mut self,
        tx: Transaction,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
        entry_limit: usize,
        weight_limit: usize,
    ) -> Result<(u64, Vec<Hash256>), MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::DuplicateTx(hash_to_hex(&txid)));
        }

        // O(|tx.inputs|) conflict detection via the `spent_by` index.
        let mut direct_conflicts_set: HashSet<Hash256> = HashSet::new();
        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if let Some(&existing_id) = self.spent_by.get(&op) {
                if direct_conflicts_set.insert(existing_id) {
                    if let Some(entry) = self.entries.get(&existing_id) {
                        if !entry.tx.signals_rbf() {
                            return Err(MempoolError::NonRbfConflict(hash_to_hex(&existing_id)));
                        }
                    }
                }
            }
        }
        let direct_conflicts: Vec<Hash256> = direct_conflicts_set.into_iter().collect();

        // Collect all transitive descendants of conflicted txs in O(|descendants|) so the
        // replacement cannot spend outputs of an evicted tx and must pay for all evicted fees (BIP125).
        let mut evicted_set = self.collect_descendants(&direct_conflicts);

        // Validate against a targeted O(|tx.inputs|) overlay of confirmed UTXOs + non-evicted mempool outputs.
        let view = self.utxo_view_for_tx(&tx, confirmed_utxos, next_height, &evicted_set);
        let fee = view.validate_transaction(&tx, next_height, network)?;
        let weight = tx.weight();
        let vsize = tx.vsize();
        let new_rate = Rate(fee, vsize);
        if weight > MAX_BLOCK_WEIGHT {
            return Err(MempoolError::WeightBudget);
        }

        // Enforce BIP125 RBF fee bump (Rule 4) and eviction cap (Rule 5) on replacements.
        if !evicted_set.is_empty() {
            if evicted_set.len() > MAX_RBF_EVICTIONS {
                return Err(MempoolError::TooManyRbfEvictions {
                    count: evicted_set.len(),
                    max: MAX_RBF_EVICTIONS,
                });
            }
            let old_fee_sum: u64 = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.fee))
                .fold(0u64, u64::saturating_add);
            let max_old_rate = evicted_set
                .iter()
                .map(|id| {
                    let e = &self.entries[id];
                    Rate(e.fee, e.vsize)
                })
                .max()
                .unwrap();
            let min_relay_fee = vsize as u64; // 1 sat/vB incremental relay fee (BIP125 Rule 4)
            let required_fee = old_fee_sum.saturating_add(min_relay_fee);
            if fee < required_fee || new_rate <= max_old_rate {
                return Err(MempoolError::InsufficientRbfFee {
                    new_fee: fee,
                    old_fee: old_fee_sum,
                });
            }
        }

        // Enforce unconfirmed ancestor count and vsize limits (tx itself + all unconfirmed ancestors).
        let ancestors = self.collect_ancestors_excluding(&tx, &evicted_set);
        let ancestor_count = ancestors.len() + 1;
        let ancestor_vsize: usize = ancestors
            .iter()
            .filter_map(|id| self.entries.get(id).map(|e| e.vsize))
            .fold(vsize, usize::saturating_add);
        if ancestor_count > MAX_ANCESTOR_COUNT || ancestor_vsize > MAX_ANCESTOR_VSIZE {
            return Err(MempoolError::AncestorLimitExceeded);
        }

        // Enforce unconfirmed descendant count and vsize limits on every unconfirmed ancestor.
        for &anc_id in &ancestors {
            let desc = self.collect_descendants_excluding(&[anc_id], &evicted_set);
            let desc_count = desc.len() + 1;
            let desc_vsize: usize = desc
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.vsize))
                .fold(vsize, usize::saturating_add);
            if desc_count > MAX_DESCENDANT_COUNT || desc_vsize > MAX_DESCENDANT_VSIZE {
                return Err(MempoolError::DescendantLimitExceeded);
            }
        }

        if entry_limit == 0 {
            return Err(MempoolError::MempoolFull {
                max_entries: entry_limit,
            });
        }
        if weight > weight_limit {
            return Err(MempoolError::WeightBudget);
        }

        // Evict lowest-fee-rate remaining entries whenever either entry_limit or weight_limit would be exceeded.
        loop {
            let retained_count = self.entries.len() - evicted_set.len();
            let retained_weight: usize = self
                .entries
                .iter()
                .filter(|(id, _)| !evicted_set.contains(*id))
                .map(|(_, e)| e.weight)
                .sum();
            let over_entries = retained_count >= entry_limit;
            let over_weight = retained_weight.saturating_add(weight) > weight_limit;
            if !over_entries && !over_weight {
                break;
            }
            let Some((id, worst)) = self
                .entries
                .iter()
                .filter(|(id, _)| !evicted_set.contains(*id))
                .min_by_key(|(id, e)| (Rate(e.fee, e.vsize), **id))
            else {
                return Err(if over_entries {
                    MempoolError::MempoolFull {
                        max_entries: entry_limit,
                    }
                } else {
                    MempoolError::WeightBudget
                });
            };
            let drop = self.collect_descendants(&[*id]);
            if new_rate <= Rate(worst.fee, worst.vsize)
                || tx.inputs.iter().any(|i| drop.contains(&i.prev_txid))
            {
                return Err(if over_entries {
                    MempoolError::MempoolFull {
                        max_entries: entry_limit,
                    }
                } else {
                    MempoolError::WeightBudget
                });
            }
            evicted_set.extend(drop);
        }

        let mut evicted_list: Vec<_> = evicted_set.into_iter().collect();
        evicted_list.sort_unstable();
        for id in &evicted_list {
            self.remove_entry(id);
        }

        self.insert_entry(MempoolEntry {
            txid,
            tx,
            fee,
            vsize,
            weight,
        });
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
                let (bf, bv) = child_boost.get(&e.txid).copied().unwrap_or((0, 0));
                let own_rate = Rate(e.fee, e.vsize);
                let pkg_rate = Rate(e.fee.saturating_add(bf), e.vsize + bv);
                own_rate.max(pkg_rate)
            };
            eff_rate(b)
                .cmp(&eff_rate(a))
                .then_with(|| a.txid.cmp(&b.txid))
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
                        if working_utxos.apply_transaction(&entry.tx, next_height).is_ok() {
                            total_fees = total_fees.saturating_add(fee);
                            total_weight += entry.weight;
                            selected.push(entry.tx);
                            progress = true;
                        }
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
    /// Runs in a single topological pass using `relay_order_ids()` and the O(|inputs|) overlay view
    /// so unconfirmed CPFP parent->child chains survive without full-UTXO cloning.
    pub fn prune_after_block(
        &mut self,
        confirmed_txids: &HashSet<Hash256>,
        utxo_set: &UtxoSet,
        next_height: u64,
        network: Network,
    ) {
        let mut ordered_ids = self.relay_order_ids();
        ordered_ids.retain(|id| !confirmed_txids.contains(id));

        let mut old_entries = std::mem::take(&mut self.entries);
        self.spent_by.clear();
        self.children_of.clear();

        let empty_excluded = HashSet::new();
        for id in ordered_ids {
            let Some(mut entry) = old_entries.remove(&id) else {
                continue;
            };
            let view = self.utxo_view_for_tx(&entry.tx, utxo_set, next_height, &empty_excluded);
            if let Ok(fee) = view.validate_transaction(&entry.tx, next_height, network) {
                entry.fee = fee;
                self.insert_entry(entry);
            }
        }
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::blockchain::Blockchain;
    use crate::crypto::AddressType;
    use crate::script::Script;
    use crate::transaction::{TxInput, TxOutput, SEQUENCE_RBF_ENABLED};
    use crate::wallet::Wallet;

    #[test]
    fn fee_order_and_capacity_keep_a_childs_funding_intact() {
        assert!(Rate(u64::MAX, 10) > Rate(u64::MAX - 1, 10));
        assert!(Rate(2, 4) == Rate(1, 2));
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        let parent = chain
            .create_and_queue_tx(&a, &b.address, 20000, 100, true, 0, None)
            .unwrap();
        let mut view = chain.utxo_set.clone();
        view.apply_transaction(&parent, 1).unwrap();
        let child = view
            .create_signed_transaction(&b, &a.address, 12000, 5000, true, 0, None, &HashSet::new(), 1, net)
            .unwrap();
        let pool = &mut chain.mempool;
        assert!(matches!(
            pool.admit(child.clone(), &chain.utxo_set, 1, net, 1, usize::MAX),
            Err(MempoolError::MempoolFull { .. })
        ));
        assert!(matches!(
            pool.admit(child.clone(), &chain.utxo_set, 1, net, 2, parent.weight()),
            Err(MempoolError::WeightBudget)
        ));
        assert_eq!(pool.transactions(), vec![parent.clone()]);
        pool.add_transaction(child.clone(), &chain.utxo_set, 1, net)
            .unwrap();
        assert_eq!(pool.transactions(), vec![parent, child]);
    }

    #[test]
    fn weight_limit_eviction_breaks_zero_fee_deadlock_and_bip125_rules_hold() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();

        // Fill mempool weight budget with a zero-fee tx, then admit a higher-fee tx on a different UTXO.
        let spent = HashSet::new();
        let zero_fee = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 50_000, 0, true, 0, None, &spent, chain.height() + 1, net)
            .unwrap();
        let mut spent2 = HashSet::new();
        for inp in &zero_fee.inputs {
            spent2.insert(OutPoint::new(inp.prev_txid, inp.prev_vout));
        }
        let high_fee = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 50_000, 5_000, true, 0, None, &spent2, chain.height() + 1, net)
            .unwrap();

        let weight_cap = zero_fee.weight().max(high_fee.weight());
        let h = chain.height() + 1;
        chain
            .mempool
            .admit(zero_fee.clone(), &chain.utxo_set, h, net, 10, weight_cap)
            .unwrap();
        let (_, evicted) = chain
            .mempool
            .admit(high_fee.clone(), &chain.utxo_set, h, net, 10, weight_cap)
            .unwrap();
        assert_eq!(evicted, vec![zero_fee.txid()]);
        assert_eq!(chain.mempool.len(), 1);

        // BIP125 Rule 4: replacing high_fee with only +1 sat (< vsize min relay fee) must be rejected.
        let tiny_bump = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 50_000, 5_001, true, 0, None, &spent2, h, net)
            .unwrap();
        assert!(matches!(
            chain
                .mempool
                .admit(tiny_bump, &chain.utxo_set, h, net, 10, usize::MAX),
            Err(MempoolError::InsufficientRbfFee { .. })
        ));

        // Paying >= old_fee + vsize succeeds.
        let good_bump = chain
            .utxo_set
            .create_signed_transaction(
                &a,
                &b.address,
                50_000,
                5_000 + high_fee.vsize() as u64 + 50,
                true,
                0,
                None,
                &spent2,
                h,
                net,
            )
            .unwrap();
        let (_, rbf_evicted) = chain
            .mempool
            .admit(good_bump, &chain.utxo_set, h, net, 10, usize::MAX)
            .unwrap();
        assert_eq!(rbf_evicted, vec![high_fee.txid()]);
    }

    /// Helper: build and sign a 1-input transaction spending `(prev_txid, prev_vout)` owned by `sender`.
    fn sign_single_input_tx(
        prev_txid: Hash256,
        prev_vout: u32,
        prev_out: &TxOutput,
        sender: &Wallet,
        outputs: Vec<TxOutput>,
    ) -> Transaction {
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid,
                prev_vout,
                script_sig: Script::default(),
                sequence: SEQUENCE_RBF_ENABLED,
                witness: Vec::new(),
            }],
            outputs,
            lock_time: 0,
        };
        tx.sign_input(0, prev_out, sender).unwrap();
        tx
    }

    #[test]
    fn ancestor_and_descendant_limits_enforced() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);

        // --- Part 1: Ancestor count limit (> MAX_ANCESTOR_COUNT = 25) ---
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let (mut prev_op, prev_entry) = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net)
            .into_iter()
            .next()
            .unwrap();
        let mut prev_out = prev_entry.output;

        // Admit a linear chain of 25 unconfirmed transactions (tx1 -> tx2 -> ... -> tx25).
        for _ in 0..MAX_ANCESTOR_COUNT {
            let next_val = prev_out.value - 500;
            let out = TxOutput {
                value: next_val,
                script_pubkey: a_script.clone(),
            };
            let tx = sign_single_input_tx(prev_op.txid, prev_op.vout, &prev_out, &a, vec![out.clone()]);
            let txid = tx.txid();
            chain
                .mempool
                .add_transaction(tx, &chain.utxo_set, h, net)
                .unwrap();
            prev_op = OutPoint::new(txid, 0);
            prev_out = out;
        }
        assert_eq!(chain.mempool.len(), MAX_ANCESTOR_COUNT);

        // The 26th chained transaction has 25 unconfirmed ancestors (+ itself = 26 > 25) and must be rejected.
        let tx26 = sign_single_input_tx(
            prev_op.txid,
            prev_op.vout,
            &prev_out,
            &a,
            vec![TxOutput {
                value: prev_out.value - 500,
                script_pubkey: a_script.clone(),
            }],
        );
        assert!(matches!(
            chain.mempool.add_transaction(tx26, &chain.utxo_set, h, net),
            Err(MempoolError::AncestorLimitExceeded)
        ));
        assert_eq!(chain.mempool.len(), MAX_ANCESTOR_COUNT);

        // --- Part 2: Descendant count limit (> MAX_DESCENDANT_COUNT = 25) ---
        let (mut chain2, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        let h2 = chain2.height() + 1;
        let b_script = b.script_pubkey().unwrap();
        let (root_op, root_entry) = chain2
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h2, net)
            .into_iter()
            .next()
            .unwrap();

        // Create a single fan-out parent tx with 25 spendable outputs to `b`.
        let fan_count = MAX_DESCENDANT_COUNT;
        let per_out = 10_000u64;
        let mut fan_outputs: Vec<TxOutput> = (0..fan_count)
            .map(|_| TxOutput {
                value: per_out,
                script_pubkey: b_script.clone(),
            })
            .collect();
        let fee = 1_000u64;
        let change = root_entry.output.value - (per_out * fan_count as u64) - fee;
        fan_outputs.push(TxOutput {
            value: change,
            script_pubkey: a_script.clone(),
        });
        let fan_parent = sign_single_input_tx(
            root_op.txid,
            root_op.vout,
            &root_entry.output,
            &a,
            fan_outputs,
        );
        let fan_parent_id = fan_parent.txid();
        let fan_parent_outputs = fan_parent.outputs.clone();
        chain2
            .mempool
            .add_transaction(fan_parent, &chain2.utxo_set, h2, net)
            .unwrap();

        // Admit 24 independent child transactions spending outputs 0..24 of `fan_parent`.
        // Together with `fan_parent` itself, that reaches MAX_DESCENDANT_COUNT (25).
        for vout in 0..(MAX_DESCENDANT_COUNT - 1) {
            let child = sign_single_input_tx(
                fan_parent_id,
                vout as u32,
                &fan_parent_outputs[vout],
                &b,
                vec![TxOutput {
                    value: per_out - 500,
                    script_pubkey: a_script.clone(),
                }],
            );
            chain2
                .mempool
                .add_transaction(child, &chain2.utxo_set, h2, net)
                .unwrap();
        }
        assert_eq!(chain2.mempool.len(), MAX_DESCENDANT_COUNT);

        // The 25th child has only 1 ancestor (so ancestor_count = 2 <= 25),
        // but would push `fan_parent`'s descendant count to 26 > 25.
        let child25 = sign_single_input_tx(
            fan_parent_id,
            (MAX_DESCENDANT_COUNT - 1) as u32,
            &fan_parent_outputs[MAX_DESCENDANT_COUNT - 1],
            &b,
            vec![TxOutput {
                value: per_out - 500,
                script_pubkey: a_script.clone(),
            }],
        );
        assert!(matches!(
            chain2
                .mempool
                .add_transaction(child25, &chain2.utxo_set, h2, net),
            Err(MempoolError::DescendantLimitExceeded)
        ));
        assert_eq!(chain2.mempool.len(), MAX_DESCENDANT_COUNT);
    }

    #[test]
    fn fast_overlay_validation_matches_full_utxo_set_on_chains_and_double_spends() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        let h = chain.height() + 1;

        // Build a reference full UTXO set matching confirmed + non-excluded mempool state.
        let build_full_view = |pool: &Mempool, confirmed: &UtxoSet, excluded: &HashSet<Hash256>| -> UtxoSet {
            let mut full = confirmed.clone();
            for (id, entry) in &pool.entries {
                if excluded.contains(id) {
                    continue;
                }
                for inp in &entry.tx.inputs {
                    full.utxos.remove(&OutPoint::new(inp.prev_txid, inp.prev_vout));
                }
            }
            for (id, entry) in &pool.entries {
                if excluded.contains(id) {
                    continue;
                }
                for (vout, out) in entry.tx.outputs.iter().enumerate() {
                    if !out.script_pubkey.is_op_return() {
                        full.utxos.insert(
                            OutPoint::new(*id, vout as u32),
                            UtxoEntry {
                                output: out.clone(),
                                height: h,
                                parent_mtp: confirmed.median_time_past,
                                is_coinbase: false,
                            },
                        );
                    }
                }
            }
            full
        };

        // Queue a 2-tx CPFP chain: p1 (spends confirmed UTXO #1) -> p2 (spends p1's output).
        let p1 = chain
            .create_and_queue_tx(&a, &b.address, 40_000, 1_000, true, 0, None)
            .unwrap();
        let p1_id = p1.txid();
        let p2 = sign_single_input_tx(
            p1_id,
            0,
            &p1.outputs[0],
            &b,
            vec![TxOutput {
                value: 38_000,
                script_pubkey: b.script_pubkey().unwrap(),
            }],
        );
        let p2_id = p2.txid();
        chain
            .mempool
            .add_transaction(p2.clone(), &chain.utxo_set, h, net)
            .unwrap();

        // Case 1: tx spending a fresh confirmed UTXO.
        let spent = chain.mempool.spent_outpoints();
        let confirmed_tx = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 25_000, 1_500, true, 0, None, &spent, h, net)
            .unwrap();

        // Case 2: tx spending unconfirmed output of p2.
        let unconfirmed_tx = sign_single_input_tx(
            p2_id,
            0,
            &p2.outputs[0],
            &b,
            vec![TxOutput {
                value: 35_000,
                script_pubkey: a.script_pubkey().unwrap(),
            }],
        );

        // Case 3: double-spend tx spending the same confirmed input as p1.
        let p1_inp = &p1.inputs[0];
        let p1_prev_op = OutPoint::new(p1_inp.prev_txid, p1_inp.prev_vout);
        let p1_prev_out = chain.utxo_set.get(&p1_prev_op).unwrap().output.clone();
        let double_spend_tx = sign_single_input_tx(
            p1_prev_op.txid,
            p1_prev_op.vout,
            &p1_prev_out,
            &a,
            vec![TxOutput {
                value: p1_prev_out.value - 5_000,
                script_pubkey: b.script_pubkey().unwrap(),
            }],
        );

        let empty = HashSet::new();
        let excl_p1_p2: HashSet<Hash256> = [p1_id, p2_id].into_iter().collect();

        for (label, tx, excluded) in [
            ("confirmed_tx", &confirmed_tx, &empty),
            ("unconfirmed_tx", &unconfirmed_tx, &empty),
            ("unconfirmed_tx_with_excluded_parent", &unconfirmed_tx, &excl_p1_p2),
            ("double_spend_blocked", &double_spend_tx, &empty),
            ("double_spend_replacing_excluded", &double_spend_tx, &excl_p1_p2),
        ] {
            let fast_view = chain
                .mempool
                .utxo_view_for_tx(tx, &chain.utxo_set, h, excluded);
            assert!(
                fast_view.len() <= tx.inputs.len(),
                "{label}: overlay view should only contain referenced inputs"
            );
            let full_view = build_full_view(&chain.mempool, &chain.utxo_set, excluded);
            let fast_res = fast_view.validate_transaction(tx, h, net);
            let full_res = full_view.validate_transaction(tx, h, net);
            assert_eq!(
                fast_res.is_ok(),
                full_res.is_ok(),
                "{label}: fast={fast_res:?} vs full={full_res:?}"
            );
            if let (Ok(f1), Ok(f2)) = (&fast_res, &full_res) {
                assert_eq!(f1, f2, "{label}: fee mismatch");
            }
        }
    }

    #[test]
    fn prune_after_block_preserves_cpfp_chains_and_evicts_confirmed_and_conflicts() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        // Mine 2 more blocks so `a` has 3 distinct mature coinbase UTXOs.
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();

        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let b_script = b.script_pubkey().unwrap();
        let utxos = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net);
        assert!(utxos.len() >= 3);

        // Chain 1 (CPFP, remains unconfirmed): p1 -> c1 -> gc1
        let p1 = sign_single_input_tx(
            utxos[0].0.txid,
            utxos[0].0.vout,
            &utxos[0].1.output,
            &a,
            vec![TxOutput {
                value: 50_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let p1_id = p1.txid();
        let c1 = sign_single_input_tx(
            p1_id,
            0,
            &p1.outputs[0],
            &b,
            vec![TxOutput {
                value: 45_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let c1_id = c1.txid();
        let gc1 = sign_single_input_tx(
            c1_id,
            0,
            &c1.outputs[0],
            &b,
            vec![TxOutput {
                value: 40_000,
                script_pubkey: a_script.clone(),
            }],
        );
        let gc1_id = gc1.txid();

        // Chain 2 (parent confirmed in block, child stays unconfirmed): conf_tx -> conf_child
        let conf_tx = sign_single_input_tx(
            utxos[1].0.txid,
            utxos[1].0.vout,
            &utxos[1].1.output,
            &a,
            vec![TxOutput {
                value: 60_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let conf_tx_id = conf_tx.txid();
        let conf_child = sign_single_input_tx(
            conf_tx_id,
            0,
            &conf_tx.outputs[0],
            &b,
            vec![TxOutput {
                value: 55_000,
                script_pubkey: a_script.clone(),
            }],
        );
        let conf_child_id = conf_child.txid();

        // Chain 3 (conflicts with a block tx `winner_tx`): loser_tx -> loser_child
        let loser_tx = sign_single_input_tx(
            utxos[2].0.txid,
            utxos[2].0.vout,
            &utxos[2].1.output,
            &a,
            vec![TxOutput {
                value: 70_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let loser_tx_id = loser_tx.txid();
        let loser_child = sign_single_input_tx(
            loser_tx_id,
            0,
            &loser_tx.outputs[0],
            &b,
            vec![TxOutput {
                value: 65_000,
                script_pubkey: a_script.clone(),
            }],
        );
        let loser_child_id = loser_child.txid();

        // Conflicting block transaction spending the same UTXO as `loser_tx`.
        let winner_tx = sign_single_input_tx(
            utxos[2].0.txid,
            utxos[2].0.vout,
            &utxos[2].1.output,
            &a,
            vec![TxOutput {
                value: 75_000,
                script_pubkey: a_script.clone(),
            }],
        );
        let winner_tx_id = winner_tx.txid();

        // Admit all 7 transactions into the mempool.
        for tx in [p1, c1, gc1, conf_tx.clone(), conf_child, loser_tx, loser_child] {
            chain
                .mempool
                .add_transaction(tx, &chain.utxo_set, h, net)
                .unwrap();
        }
        assert_eq!(chain.mempool.len(), 7);

        // Simulate mining a block containing `conf_tx` and `winner_tx`.
        let mut next_utxos = chain.utxo_set.clone();
        next_utxos.apply_transaction(&conf_tx, h).unwrap();
        next_utxos.apply_transaction(&winner_tx, h).unwrap();
        let confirmed_txids: HashSet<Hash256> = [conf_tx_id, winner_tx_id].into_iter().collect();

        chain
            .mempool
            .prune_after_block(&confirmed_txids, &next_utxos, h + 1, net);

        // CPFP chain (p1 -> c1 -> gc1) and child of confirmed tx (conf_child) must survive.
        assert!(chain.mempool.entries.contains_key(&p1_id));
        assert!(chain.mempool.entries.contains_key(&c1_id));
        assert!(chain.mempool.entries.contains_key(&gc1_id));
        assert!(chain.mempool.entries.contains_key(&conf_child_id));

        // Confirmed tx and conflicting chain (loser_tx + loser_child) must be evicted.
        assert!(!chain.mempool.entries.contains_key(&conf_tx_id));
        assert!(!chain.mempool.entries.contains_key(&loser_tx_id));
        assert!(!chain.mempool.entries.contains_key(&loser_child_id));
        assert_eq!(chain.mempool.len(), 4);

        // Verify secondary indices (`children_of` / `spent_by`) remain consistent after prune.
        let desc = chain.mempool.collect_descendants(&[p1_id]);
        assert_eq!(desc, [p1_id, c1_id, gc1_id].into_iter().collect());
        assert_eq!(chain.mempool.spent_outpoints().len(), 4);
    }
}
