//! Smart Mempool with fee-rate (`sat/vB`) priority ordering, BIP125 Replace-By-Fee (RBF),
//! CPFP (Child-Pays-For-Parent) ancestor fee-rate awareness, ancestor/descendant caps,
//! O(1) outpoint conflict & descendant indexing, incremental weight tracking,
//! BIP141 sigops block caps, and O(|inputs|) UTXO overlay validation.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

use crate::block::{current_unix_timestamp, MAX_BLOCK_SIGOPS_COST};
use crate::constants::{Network, MAX_BLOCK_WEIGHT};
use crate::crypto::{hash_to_hex, sha256d, Hash256};
use crate::transaction::{OutPoint, Transaction, TxError, TxOutput, SEQUENCE_FINAL};
use crate::utxo::{UtxoEntry, UtxoSet, DUST_LIMIT_UNITS};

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
    #[error("RBF replacement introduces new unconfirmed parent dependency {0} (BIP125 Rule 2)")]
    RbfNewUnconfirmedParent(String),
    #[error("transaction exceeds relay weight budget")]
    WeightBudget,
    #[error("transaction exceeds block sigops cost limit")]
    SigopsLimitExceeded,
    #[error("transaction fee ({fee}) is below minimum relay fee ({min_fee})")]
    FeeTooLow { fee: u64, min_fee: u64 },
    #[error("non-OP_RETURN output value ({value}) is below dust limit ({dust_limit})")]
    DustOutput { value: u64, dust_limit: u64 },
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
/// Weight reserved in block templates for block header + coinbase transaction.
const COINBASE_WEIGHT_RESERVE: usize = 4_000;
/// Sigops cost reserved in block templates for the coinbase output (up to 1 legacy P2PKH = 4).
const COINBASE_SIGOPS_RESERVE: usize = 4;

/// Context-free count retained only for tests of legacy/witness-only accounting.
#[cfg(test)]
fn tx_sigops_cost(tx: &Transaction) -> usize {
    crate::block::tx_sigops_cost_with_prevouts_lookup(tx, |_| None)
}

/// Commitment over the ordered spent prevouts (`value` + `script_pubkey`) validated at admission.
/// Allows `select_for_block` and `prune_after_block` to verify that spent UTXOs are unchanged
/// before skipping redundant ECDSA/Schnorr script re-verification.
fn hash_prevouts(prevouts: &[&TxOutput]) -> Hash256 {
    let mut buf = Vec::new();
    for out in prevouts {
        buf.extend_from_slice(&out.value.to_le_bytes());
        let spk = out.script_pubkey.to_bytes();
        buf.extend_from_slice(&(spk.len() as u32).to_le_bytes());
        buf.extend_from_slice(&spk);
    }
    sha256d(&buf)
}

/// Fast re-validation for an already-admitted mempool entry:
/// verifies input existence, duplicate inputs, coinbase maturity, BIP68 relative
/// sequence locks, nLockTime finality, and value conservation without re-running
/// ECDSA/Schnorr script verification when all prevouts match `entry.prevouts_hash`.
/// Falls back to full `UtxoSet::validate_transaction` if any prevout differs.
fn validate_admitted_entry_fast<'a, F>(
    entry: &MempoolEntry,
    lookup_utxo: F,
    median_time_past: u64,
    spending_height: u64,
    network: Network,
) -> Result<u64, TxError>
where
    F: Fn(&OutPoint) -> Option<&'a UtxoEntry>,
{
    let tx = &entry.tx;
    if tx.inputs.is_empty() {
        return Err(TxError::EmptyInputs);
    }
    if tx.outputs.is_empty() {
        return Err(TxError::EmptyOutputs);
    }

    // Enforce nLockTime under upgraded rules (median_time_past, strict <) and
    // historical rules (current_unix_timestamp, <=) when audit rules are not yet active,
    // matching `UtxoSet::validate_transaction`.
    if tx.lock_time > 0 && tx.inputs.iter().any(|i| i.sequence != SEQUENCE_FINAL) {
        let cutoff_upgraded = if tx.lock_time < 500_000_000 {
            spending_height
        } else {
            median_time_past
        };
        if tx.lock_time >= cutoff_upgraded {
            return Err(TxError::LockTimeInFuture {
                lock_time: tx.lock_time,
                current_height: cutoff_upgraded,
            });
        }
        if !network.audit_rules_active(spending_height) {
            let cutoff_hist = if tx.lock_time < 500_000_000 {
                spending_height
            } else {
                current_unix_timestamp()
            };
            if tx.lock_time > cutoff_hist {
                return Err(TxError::LockTimeInFuture {
                    lock_time: tx.lock_time,
                    current_height: cutoff_hist,
                });
            }
        }
    }

    let maturity = network.params().coinbase_maturity;
    let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
    let mut input_sum: u64 = 0;
    let mut prevouts: Vec<&TxOutput> = Vec::with_capacity(tx.inputs.len());

    for inp in &tx.inputs {
        let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
        if !seen_inputs.insert(op.clone()) {
            return Err(TxError::DuplicateInput(hash_to_hex(&op.txid), op.vout));
        }
        let utxo = lookup_utxo(&op)
            .ok_or_else(|| TxError::MissingUtxo(hash_to_hex(&op.txid), op.vout))?;

        // BIP68 relative sequence lock (enforced under upgraded relay/admit rules).
        if (tx.version as i32) >= 2 && inp.sequence & (1 << 31) == 0 {
            let relative = u64::from(inp.sequence & 0xffff);
            let mature = if inp.sequence & (1 << 22) != 0 {
                median_time_past >= utxo.parent_mtp.saturating_add(relative << 9)
            } else {
                spending_height >= utxo.height.saturating_add(relative)
            };
            if !mature {
                return Err(TxError::SequenceLock);
            }
        }

        if utxo.is_coinbase {
            let confirmations = spending_height.saturating_sub(utxo.height);
            if confirmations < maturity {
                return Err(TxError::ImmatureCoinbase {
                    height: utxo.height,
                    confirmations,
                    required: maturity,
                });
            }
        }

        input_sum = input_sum
            .checked_add(utxo.output.value)
            .ok_or(TxError::Overflow)?;
        prevouts.push(&utxo.output);
    }

    // If any prevout changed since admission, fall back to full script/signature verification.
    if hash_prevouts(&prevouts) != entry.prevouts_hash {
        let mut fallback_view = UtxoSet {
            median_time_past,
            utxos: BTreeMap::new(),
        };
        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if let Some(u) = lookup_utxo(&op) {
                fallback_view.utxos.insert(op, u.clone());
            }
        }
        return fallback_view.validate_transaction(tx, spending_height, network);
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

/// Non-cloning UTXO overlay used during `select_for_block()` to track spent and
/// newly created outputs without cloning the entire confirmed `UtxoSet`.
struct BlockUtxoOverlay<'a> {
    base: &'a UtxoSet,
    spent: HashSet<OutPoint>,
    added: HashMap<OutPoint, UtxoEntry>,
}

impl<'a> BlockUtxoOverlay<'a> {
    fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            spent: HashSet::new(),
            added: HashMap::new(),
        }
    }

    fn get<'b>(&'b self, op: &OutPoint) -> Option<&'b UtxoEntry> {
        if self.spent.contains(op) {
            return None;
        }
        if let Some(entry) = self.added.get(op) {
            return Some(entry);
        }
        self.base.utxos.get(op)
    }

    fn apply_transaction(&mut self, tx: &Transaction, block_height: u64) -> Result<(), ()> {
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            if output.script_pubkey.is_op_return() {
                continue;
            }
            let op = OutPoint::new(txid, vout as u32);
            if self.get(&op).is_some() {
                return Err(());
            }
        }
        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            self.added.remove(&op);
            self.spent.insert(op);
        }
        for (vout, output) in tx.outputs.iter().enumerate() {
            if output.script_pubkey.is_op_return() {
                continue;
            }
            let op = OutPoint::new(txid, vout as u32);
            self.spent.remove(&op);
            self.added.insert(
                op,
                UtxoEntry {
                    output: output.clone(),
                    height: block_height,
                    parent_mtp: self.base.median_time_past,
                    is_coinbase: false,
                },
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub txid: Hash256,
    pub tx: Transaction,
    pub fee: u64,
    pub vsize: usize,
    pub weight: usize,
    pub sigops_cost: usize,
    prevouts_hash: Hash256,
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
    /// Incrementally tracked sum of `entry.weight` across all entries in `self.entries`.
    total_weight: usize,
}

/// Retain only entries evicted by a single successful admission until the caller commits it.
pub(crate) struct AdmissionUndo {
    pub(crate) inserted: Hash256,
    evicted: Vec<MempoolEntry>,
}

/// Only removed entries and changed metadata are retained for rollback after a failed tip commit.
pub(crate) struct PruneUndo {
    removed: HashMap<Hash256, MempoolEntry>,
    old_metadata: Vec<(Hash256, u64, usize, Hash256)>,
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

    /// Rebuild `spent_by`, `children_of`, and `total_weight` secondary indices from `self.entries`.
    #[allow(dead_code)]
    fn rebuild_indices(&mut self) {
        self.spent_by.clear();
        self.children_of.clear();
        self.total_weight = 0;
        for (txid, entry) in &self.entries {
            self.total_weight = self.total_weight.saturating_add(entry.weight);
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

    /// Insert an entry and maintain `spent_by`, `children_of`, and `total_weight` in O(|inputs|).
    fn insert_entry(&mut self, entry: MempoolEntry) {
        let txid = entry.txid;
        let weight = entry.weight;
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
        if let Some(old) = self.entries.insert(txid, entry) {
            self.total_weight = self.total_weight.saturating_sub(old.weight);
        }
        self.total_weight = self.total_weight.saturating_add(weight);
    }

    /// Remove an entry and clean up `spent_by`, `children_of`, and `total_weight` in O(|inputs|).
    fn remove_entry(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        let entry = self.entries.remove(txid)?;
        self.total_weight = self.total_weight.saturating_sub(entry.weight);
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
    pub(crate) fn relay_order_ids(&self) -> Vec<Hash256> {
        let mut waiting = HashMap::with_capacity(self.entries.len());
        let mut ready = BTreeSet::new();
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

    /// True if this outpoint is already reserved by an admitted mempool transaction.
    pub fn spends_outpoint(&self, outpoint: &OutPoint) -> bool {
        self.spent_by.contains_key(outpoint)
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

    /// BIP125 Rule 1: returns true if `txid` directly signals RBF or inherits RBF signaling
    /// from any of its unconfirmed ancestors in the mempool.
    fn signals_rbf_inherited(&self, txid: &Hash256) -> bool {
        let Some(entry) = self.entries.get(txid) else {
            return false;
        };
        if entry.tx.signals_rbf() {
            return true;
        }
        let empty = HashSet::new();
        let ancestors = self.collect_ancestors_excluding(&entry.tx, &empty);
        ancestors
            .iter()
            .any(|anc_id| self.entries.get(anc_id).is_some_and(|e| e.tx.signals_rbf()))
    }

    /// Compute the descendant-package fee rate (`sum(fee) / sum(vsize)`) for `id` and all its
    /// non-excluded unconfirmed descendants (used for CPFP-safe capacity eviction).
    fn descendant_package_rate(&self, id: Hash256, excluded: &HashSet<Hash256>) -> Rate {
        let desc = self.collect_descendants_excluding(&[id], excluded);
        let mut pkg_fee: u64 = 0;
        let mut pkg_vsize: usize = 0;
        for d in desc {
            if let Some(e) = self.entries.get(&d) {
                pkg_fee = pkg_fee.saturating_add(e.fee);
                pkg_vsize = pkg_vsize.saturating_add(e.vsize);
            }
        }
        Rate(pkg_fee, pkg_vsize)
    }

    /// Compute the unselected ancestor package `{txid} U {unselected transitive ancestors}`
    /// and its aggregate fee rate. Returns `None` if any ancestor is in `failed_set`.
    fn unselected_ancestor_package(
        &self,
        txid: Hash256,
        selected_set: &HashSet<Hash256>,
        failed_set: &HashSet<Hash256>,
    ) -> Option<(HashSet<Hash256>, Rate)> {
        if selected_set.contains(&txid) || failed_set.contains(&txid) {
            return None;
        }
        let entry = self.entries.get(&txid)?;
        let mut pkg = HashSet::new();
        pkg.insert(txid);
        let mut stack: Vec<Hash256> = Vec::new();
        for inp in &entry.tx.inputs {
            let parent = inp.prev_txid;
            if failed_set.contains(&parent) {
                return None;
            }
            if !selected_set.contains(&parent)
                && self.entries.contains_key(&parent)
                && pkg.insert(parent)
            {
                stack.push(parent);
            }
        }
        while let Some(id) = stack.pop() {
            if let Some(e) = self.entries.get(&id) {
                for inp in &e.tx.inputs {
                    let parent = inp.prev_txid;
                    if failed_set.contains(&parent) {
                        return None;
                    }
                    if !selected_set.contains(&parent)
                        && self.entries.contains_key(&parent)
                        && pkg.insert(parent)
                    {
                        stack.push(parent);
                    }
                }
            }
        }
        let mut pkg_fee: u64 = 0;
        let mut pkg_vsize: usize = 0;
        for id in &pkg {
            if let Some(e) = self.entries.get(id) {
                pkg_fee = pkg_fee.saturating_add(e.fee);
                pkg_vsize = pkg_vsize.saturating_add(e.vsize);
            }
        }
        Some((pkg, Rate(pkg_fee, pkg_vsize)))
    }

    /// Topologically order a subset of mempool txids (parents before children).
    fn topo_sort_subset(&self, subset: &HashSet<Hash256>) -> Vec<Hash256> {
        let mut in_degree: HashMap<Hash256, usize> = HashMap::with_capacity(subset.len());
        for &id in subset {
            let entry = &self.entries[&id];
            let deg = entry
                .tx
                .inputs
                .iter()
                .map(|i| i.prev_txid)
                .filter(|p| *p != id && subset.contains(p))
                .collect::<HashSet<_>>()
                .len();
            in_degree.insert(id, deg);
        }
        let mut ready: Vec<Hash256> = in_degree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        ready.sort_unstable();
        let mut ordered = Vec::with_capacity(subset.len());
        while let Some(id) = ready.pop() {
            ordered.push(id);
            if let Some(children) = self.children_of.get(&id) {
                let mut newly_ready = Vec::new();
                for &child in children {
                    if let Some(deg) = in_degree.get_mut(&child) {
                        *deg -= 1;
                        if *deg == 0 {
                            newly_ready.push(child);
                        }
                    }
                }
                if !newly_ready.is_empty() {
                    ready.extend(newly_ready);
                    ready.sort_unstable();
                }
            }
        }
        ordered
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
    /// and bounded-size CPFP-safe fee-rate eviction.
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

    pub(crate) fn add_transaction_reversible(
        &mut self, tx: Transaction, confirmed_utxos: &UtxoSet, next_height: u64, network: Network,
    ) -> Result<(u64, Vec<Hash256>, AdmissionUndo), MempoolError> {
        self.admit_reversible(tx, confirmed_utxos, next_height, network, MAX_MEMPOOL_TXS, 64 * MAX_BLOCK_WEIGHT)
    }

    pub(crate) fn rollback_admission(&mut self, undo: AdmissionUndo) {
        self.entries.remove(&undo.inserted);
        self.entries.extend(undo.evicted.into_iter().map(|entry| (entry.txid, entry)));
        self.rebuild_indices();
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
        self.admit_reversible(tx, confirmed_utxos, next_height, network, entry_limit, weight_limit)
            .map(|(fee, evicted, _)| (fee, evicted))
    }

    fn admit_reversible(
        &mut self,
        tx: Transaction,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
        entry_limit: usize,
        weight_limit: usize,
    ) -> Result<(u64, Vec<Hash256>, AdmissionUndo), MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::DuplicateTx(hash_to_hex(&txid)));
        }
        if tx.inputs.is_empty() {
            return Err(MempoolError::Tx(TxError::EmptyInputs));
        }
        if tx.outputs.is_empty() {
            return Err(MempoolError::Tx(TxError::EmptyOutputs));
        }

        // --- Cheap policy & structural checks BEFORE expensive signature verification ---
        let weight = tx.weight();
        let vsize = tx.vsize();
        if weight > MAX_BLOCK_WEIGHT || weight > weight_limit {
            return Err(MempoolError::WeightBudget);
        }
        if entry_limit == 0 {
            return Err(MempoolError::MempoolFull {
                max_entries: entry_limit,
            });
        }

        // Enforce non-OP_RETURN dust output limit and compute total output value cheaply.
        let mut output_sum: u64 = 0;
        for out in &tx.outputs {
            if !out.script_pubkey.is_op_return() {
                if out.value == 0 {
                    return Err(MempoolError::Tx(TxError::ZeroOutput));
                }
                if out.value < DUST_LIMIT_UNITS {
                    return Err(MempoolError::DustOutput {
                        value: out.value,
                        dust_limit: DUST_LIMIT_UNITS,
                    });
                }
            }
            output_sum = output_sum
                .checked_add(out.value)
                .ok_or(MempoolError::Tx(TxError::Overflow))?;
        }

        // O(|tx.inputs|) conflict detection via `spent_by` + BIP125 Rule 1 (inherited RBF signaling).
        let mut direct_conflicts_set: HashSet<Hash256> = HashSet::new();
        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if let Some(&existing_id) = self.spent_by.get(&op) {
                if direct_conflicts_set.insert(existing_id)
                    && !self.signals_rbf_inherited(&existing_id)
                {
                    return Err(MempoolError::NonRbfConflict(hash_to_hex(&existing_id)));
                }
            }
        }
        let direct_conflicts: Vec<Hash256> = direct_conflicts_set.into_iter().collect();

        // Collect all transitive descendants of conflicted txs in O(|descendants|) so the
        // replacement cannot spend outputs of an evicted tx and must pay for all evicted fees (BIP125).
        let mut evicted_set = self.collect_descendants(&direct_conflicts);

        // BIP125 Rule 5: eviction cap (checked before signature verification).
        if evicted_set.len() > MAX_RBF_EVICTIONS {
            return Err(MempoolError::TooManyRbfEvictions {
                count: evicted_set.len(),
                max: MAX_RBF_EVICTIONS,
            });
        }

        // BIP125 Rule 2: replacement must not introduce new unconfirmed parent dependencies
        // not already spent by the conflicted set.
        if !evicted_set.is_empty() {
            let conflicted_unconfirmed_parents: HashSet<Hash256> = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id))
                .flat_map(|e| e.tx.inputs.iter().map(|i| i.prev_txid))
                .filter(|prev_id| self.entries.contains_key(prev_id))
                .collect();
            for inp in &tx.inputs {
                if self.entries.contains_key(&inp.prev_txid)
                    && !conflicted_unconfirmed_parents.contains(&inp.prev_txid)
                {
                    return Err(MempoolError::RbfNewUnconfirmedParent(hash_to_hex(
                        &inp.prev_txid,
                    )));
                }
            }
        }

        // Enforce unconfirmed ancestor count and vsize limits before signature verification.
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

        // Build targeted O(|tx.inputs|) UTXO overlay and compute fee cheaply before signature checks.
        let view = self.utxo_view_for_tx(&tx, confirmed_utxos, next_height, &evicted_set);
        let sigops_cost = crate::block::tx_sigops_cost_with_prevouts_lookup(&tx, |op| {
            view.utxos.get(op).map(|entry| &entry.output.script_pubkey)
        });
        if sigops_cost.saturating_add(COINBASE_SIGOPS_RESERVE) > MAX_BLOCK_SIGOPS_COST {
            return Err(MempoolError::SigopsLimitExceeded);
        }
        let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
        let mut input_sum: u64 = 0;
        let mut prevout_refs: Vec<&TxOutput> = Vec::with_capacity(tx.inputs.len());
        for inp in &tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if !seen_inputs.insert(op.clone()) {
                return Err(MempoolError::Tx(TxError::DuplicateInput(
                    hash_to_hex(&op.txid),
                    op.vout,
                )));
            }
            let utxo = view.utxos.get(&op).ok_or_else(|| {
                MempoolError::Tx(TxError::MissingUtxo(hash_to_hex(&op.txid), op.vout))
            })?;
            input_sum = input_sum
                .checked_add(utxo.output.value)
                .ok_or(MempoolError::Tx(TxError::Overflow))?;
            prevout_refs.push(&utxo.output);
        }
        if input_sum < output_sum {
            return Err(MempoolError::Tx(TxError::InsufficientFunds {
                inputs: input_sum,
                required: output_sum,
            }));
        }
        let pre_fee = input_sum - output_sum;
        let prevouts_hash = hash_prevouts(&prevout_refs);

        // Minimum relay fee: >= 1 base unit/vB (fee >= vsize).
        let min_relay_fee = vsize as u64;
        if pre_fee < min_relay_fee {
            return Err(MempoolError::FeeTooLow {
                fee: pre_fee,
                min_fee: min_relay_fee,
            });
        }
        let new_rate = Rate(pre_fee, vsize);

        // Enforce BIP125 RBF fee bump (Rules 3 & 4) with anti-pinning package fee rate:
        // replacement must beat the aggregate replaced package rate AND each direct conflict's rate
        // (so a tiny high-fee child cannot pin a large parent).
        if !evicted_set.is_empty() {
            let old_fee_sum: u64 = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.fee))
                .fold(0u64, u64::saturating_add);
            let old_vsize_sum: usize = evicted_set
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| e.vsize))
                .fold(0usize, usize::saturating_add);
            let pkg_old_rate = Rate(old_fee_sum, old_vsize_sum);
            let max_direct_conflict_rate = direct_conflicts
                .iter()
                .filter_map(|id| self.entries.get(id).map(|e| Rate(e.fee, e.vsize)))
                .max()
                .unwrap_or(Rate(0, 1));
            let required_fee = old_fee_sum.saturating_add(min_relay_fee);
            if pre_fee < required_fee
                || new_rate <= pkg_old_rate
                || new_rate <= max_direct_conflict_rate
            {
                return Err(MempoolError::InsufficientRbfFee {
                    new_fee: pre_fee,
                    old_fee: old_fee_sum,
                });
            }
        }

        // CPFP-safe capacity eviction using incrementally tracked `total_weight` (read-only until
        // full validation succeeds). Precomputes candidate `(rate, txid)` pairs once and only
        // recomputes affected entries after a drop, avoiding redundant O(K * N * D) graph walks.
        let mut evicted_weight: usize = evicted_set
            .iter()
            .filter_map(|id| self.entries.get(id).map(|e| e.weight))
            .fold(0usize, usize::saturating_add);
        let mut candidates: Vec<(Rate, Hash256)> = if self.entries.len().saturating_sub(evicted_set.len()) >= entry_limit
            || self.total_weight.saturating_sub(evicted_weight).saturating_add(weight) > weight_limit
        {
            let mut list: Vec<(Rate, Hash256)> = self
                .entries
                .keys()
                .filter(|id| !evicted_set.contains(*id))
                .map(|&id| (self.descendant_package_rate(id, &evicted_set), id))
                .collect();
            list.sort_unstable_by(|(ra, ida), (rb, idb)| rb.cmp(ra).then_with(|| idb.cmp(ida)));
            list
        } else {
            Vec::new()
        };
        loop {
            let retained_count = self.entries.len().saturating_sub(evicted_set.len());
            let retained_weight = self.total_weight.saturating_sub(evicted_weight);
            let over_entries = retained_count >= entry_limit;
            let over_weight = retained_weight.saturating_add(weight) > weight_limit;
            if !over_entries && !over_weight {
                break;
            }
            let (worst_rate, worst_id) = loop {
                match candidates.pop() {
                    Some((cached_rate, id)) => {
                        if evicted_set.contains(&id) {
                            continue;
                        }
                        // Recompute only if this candidate could be impacted by earlier evictions.
                        let fresh_rate = if evicted_set.is_empty() {
                            cached_rate
                        } else {
                            self.descendant_package_rate(id, &evicted_set)
                        };
                        if fresh_rate != cached_rate {
                            let pos = candidates.partition_point(|(r, other)| {
                                r.cmp(&fresh_rate).then_with(|| other.cmp(&id)) == std::cmp::Ordering::Greater
                            });
                            candidates.insert(pos, (fresh_rate, id));
                            continue;
                        }
                        break (fresh_rate, id);
                    }
                    None => {
                        return Err(if over_entries {
                            MempoolError::MempoolFull {
                                max_entries: entry_limit,
                            }
                        } else {
                            MempoolError::WeightBudget
                        });
                    }
                }
            };
            let drop = self.collect_descendants_excluding(&[worst_id], &evicted_set);
            if new_rate <= worst_rate || ancestors.iter().any(|a| drop.contains(a)) {
                return Err(if over_entries {
                    MempoolError::MempoolFull {
                        max_entries: entry_limit,
                    }
                } else {
                    MempoolError::WeightBudget
                });
            }
            for drop_id in drop {
                if evicted_set.insert(drop_id) {
                    if let Some(e) = self.entries.get(&drop_id) {
                        evicted_weight = evicted_weight.saturating_add(e.weight);
                    }
                }
            }
        }

        // Expensive full consensus & signature/script verification runs only after all cheap policy checks pass.
        let fee = view.validate_transaction(&tx, next_height, network)?;

        let mut evicted_list: Vec<_> = evicted_set.into_iter().collect();
        evicted_list.sort_unstable();
        let evicted = evicted_list.iter().filter_map(|id| self.remove_entry(id)).collect();

        self.insert_entry(MempoolEntry {
            txid,
            tx,
            fee,
            vsize,
            weight,
            sigops_cost,
            prevouts_hash,
        });
        Ok((fee, evicted_list, AdmissionUndo { inserted: txid, evicted }))
    }

    /// Select transactions for a new block template, ordered by multi-hop ancestor-package
    /// fee rate (`sat/vB`) without double-counting multi-parent children, enforcing both
    /// `MAX_BLOCK_WEIGHT` and `MAX_BLOCK_SIGOPS_COST` using a non-cloning UTXO overlay.
    pub fn select_for_block(
        &self,
        confirmed_utxos: &UtxoSet,
        next_height: u64,
        network: Network,
    ) -> (Vec<Transaction>, u64) {
        let mut overlay = BlockUtxoOverlay::new(confirmed_utxos);
        let mut selected: Vec<Transaction> = Vec::new();
        let mut selected_set: HashSet<Hash256> = HashSet::new();
        let mut failed_set: HashSet<Hash256> = HashSet::new();
        let mut total_fees: u64 = 0;
        let mut total_weight: usize = COINBASE_WEIGHT_RESERVE;
        let mut total_sigops: usize = COINBASE_SIGOPS_RESERVE;

        // Priority queue of (unselected_ancestor_package_rate, Reverse(txid)) so higher fee-rate
        // packages are popped first with deterministic tie-breaking on smallest txid.
        let mut heap: BTreeSet<(Rate, Reverse<Hash256>)> = BTreeSet::new();
        let mut cached_rate: HashMap<Hash256, Rate> = HashMap::with_capacity(self.entries.len());

        for &txid in self.entries.keys() {
            if let Some((_, rate)) =
                self.unselected_ancestor_package(txid, &selected_set, &failed_set)
            {
                cached_rate.insert(txid, rate);
                heap.insert((rate, Reverse(txid)));
            }
        }

        while let Some((_rate, Reverse(best_id))) = heap.pop_last() {
            cached_rate.remove(&best_id);
            if selected_set.contains(&best_id) || failed_set.contains(&best_id) {
                continue;
            }
            let Some((pkg, _)) =
                self.unselected_ancestor_package(best_id, &selected_set, &failed_set)
            else {
                failed_set.insert(best_id);
                continue;
            };

            let mut pkg_weight: usize = 0;
            for id in &pkg {
                if let Some(e) = self.entries.get(id) {
                    pkg_weight = pkg_weight.saturating_add(e.weight);
                }
            }
            if total_weight.saturating_add(pkg_weight) > MAX_BLOCK_WEIGHT {
                continue;
            }

            // Validate the entire ancestor package in topological parent-before-child order
            // against a lightweight staging layer on top of `overlay` without re-running full
            // signature verification on unchanged prevouts.
            let pkg_ordered = self.topo_sort_subset(&pkg);
            let mut pkg_spent: HashSet<OutPoint> = HashSet::new();
            let mut pkg_added: HashMap<OutPoint, UtxoEntry> = HashMap::new();
            let mut pkg_fees: Vec<(Hash256, u64, usize)> = Vec::with_capacity(pkg_ordered.len());
            let mut failed_tx: Option<Hash256> = None;
            let mut pkg_sigops = 0usize;
            let mut over_sigops_budget = false;

            for &id in &pkg_ordered {
                let entry = &self.entries[&id];
                let res = validate_admitted_entry_fast(
                    entry,
                    |op| {
                        if pkg_spent.contains(op) {
                            None
                        } else {
                            pkg_added.get(op).or_else(|| overlay.get(op))
                        }
                    },
                    confirmed_utxos.median_time_past,
                    next_height,
                    network,
                );
                match res {
                    Ok(fee) => {
                        // Recount from the validated prevouts in this package/overlay. Do not rely
                        // on context-free estimates or stale metadata captured at admission.
                        let sigops = crate::block::tx_sigops_cost_with_prevouts_lookup(&entry.tx, |op| {
                            if pkg_spent.contains(op) { None } else {
                                pkg_added.get(op).or_else(|| overlay.get(op)).map(|u| &u.output.script_pubkey)
                            }
                        });
                        pkg_sigops = pkg_sigops.saturating_add(sigops);
                        if total_sigops.saturating_add(pkg_sigops) > MAX_BLOCK_SIGOPS_COST {
                            over_sigops_budget = true;
                            break;
                        }
                        // BIP30 check against overlay + staging layer.
                        let mut dup_outpoint = false;
                        for (vout, out) in entry.tx.outputs.iter().enumerate() {
                            if out.script_pubkey.is_op_return() {
                                continue;
                            }
                            let op = OutPoint::new(id, vout as u32);
                            let exists = !pkg_spent.contains(&op)
                                && (pkg_added.contains_key(&op) || overlay.get(&op).is_some());
                            if exists {
                                dup_outpoint = true;
                                break;
                            }
                        }
                        if dup_outpoint {
                            failed_tx = Some(id);
                            break;
                        }
                        for inp in &entry.tx.inputs {
                            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
                            pkg_added.remove(&op);
                            pkg_spent.insert(op);
                        }
                        for (vout, out) in entry.tx.outputs.iter().enumerate() {
                            if out.script_pubkey.is_op_return() {
                                continue;
                            }
                            let op = OutPoint::new(id, vout as u32);
                            pkg_spent.remove(&op);
                            pkg_added.insert(
                                op,
                                UtxoEntry {
                                    output: out.clone(),
                                    height: next_height,
                                    parent_mtp: confirmed_utxos.median_time_past,
                                    is_coinbase: false,
                                },
                            );
                        }
                        pkg_fees.push((id, fee, sigops));
                    }
                    Err(_) => {
                        failed_tx = Some(id);
                        break;
                    }
                }
            }

            if over_sigops_budget {
                continue;
            }
            if let Some(bad_id) = failed_tx {
                failed_set.insert(bad_id);
                failed_set.insert(best_id);
                continue;
            }

            // Commit the validated package to the block template and overlay.
            for (id, fee, sigops) in pkg_fees {
                let entry = &self.entries[&id];
                if overlay.apply_transaction(&entry.tx, next_height).is_ok() {
                    selected_set.insert(id);
                    if let Some(old_rate) = cached_rate.remove(&id) {
                        heap.remove(&(old_rate, Reverse(id)));
                    }
                    total_fees = total_fees.saturating_add(fee);
                    total_weight = total_weight.saturating_add(entry.weight);
                    total_sigops = total_sigops.saturating_add(sigops);
                    selected.push(entry.tx.clone());
                }
            }

            // Recompute ancestor-package fee rates only for unselected descendants of `pkg`.
            let mut direct_children = Vec::new();
            for &id in &pkg_ordered {
                if let Some(children) = self.children_of.get(&id) {
                    for &child in children {
                        if !selected_set.contains(&child) && !failed_set.contains(&child) {
                            direct_children.push(child);
                        }
                    }
                }
            }
            let affected = self.collect_descendants_excluding(&direct_children, &selected_set);
            for desc_id in affected {
                if failed_set.contains(&desc_id) {
                    continue;
                }
                if let Some(old_rate) = cached_rate.remove(&desc_id) {
                    heap.remove(&(old_rate, Reverse(desc_id)));
                }
                if let Some((_, new_rate)) =
                    self.unselected_ancestor_package(desc_id, &selected_set, &failed_set)
                {
                    cached_rate.insert(desc_id, new_rate);
                    heap.insert((new_rate, Reverse(desc_id)));
                }
            }
        }

        (selected, total_fees)
    }

    /// Remove confirmed transactions and evict any now-invalid/conflicting mempool transactions.
    /// Runs in a single topological pass using `relay_order_ids()` and the O(|inputs|) overlay view
    /// so unconfirmed CPFP parent->child chains survive without full-UTXO cloning or redundant
    /// ECDSA/Schnorr signature re-verification on unchanged prevouts.
    pub fn prune_after_block(
        &mut self,
        confirmed_txids: &HashSet<Hash256>,
        utxo_set: &UtxoSet,
        next_height: u64,
        network: Network,
    ) {
        self.prune_after_block_reversible(confirmed_txids, utxo_set, next_height, network);
    }

    pub(crate) fn prune_after_block_reversible(
        &mut self,
        confirmed_txids: &HashSet<Hash256>,
        utxo_set: &UtxoSet,
        next_height: u64,
        network: Network,
    ) -> PruneUndo {
        let mut ordered_ids = self.relay_order_ids();
        ordered_ids.retain(|id| !confirmed_txids.contains(id));

        let mut old_entries = std::mem::take(&mut self.entries);
        self.spent_by.clear();
        self.children_of.clear();
        self.total_weight = 0;

        let mut old_metadata = Vec::new();
        let empty_excluded = HashSet::new();
        for id in ordered_ids {
            let Some(mut entry) = old_entries.remove(&id) else {
                continue;
            };
            let view = self.utxo_view_for_tx(&entry.tx, utxo_set, next_height, &empty_excluded);
            if let Ok(fee) = validate_admitted_entry_fast(
                &entry,
                |op| view.utxos.get(op),
                view.median_time_past,
                next_height,
                network,
            ) {
                let sigops = crate::block::tx_sigops_cost_with_prevouts_lookup(&entry.tx, |op| {
                    view.utxos.get(op).map(|u| &u.output.script_pubkey)
                });
                if sigops.saturating_add(COINBASE_SIGOPS_RESERVE) > MAX_BLOCK_SIGOPS_COST {
                    old_entries.insert(id, entry);
                    continue;
                }
                if entry.fee != fee || entry.sigops_cost != sigops {
                    old_metadata.push((id, entry.fee, entry.sigops_cost, entry.prevouts_hash));
                }
                entry.fee = fee;
                entry.sigops_cost = sigops;
                self.insert_entry(entry);
            } else {
                old_entries.insert(id, entry);
            }
        }
        PruneUndo { removed: old_entries, old_metadata }
    }

    pub(crate) fn rollback_prune(&mut self, undo: PruneUndo) {
        self.entries.extend(undo.removed);
        for (id, fee, sigops, prevouts) in undo.old_metadata {
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.fee = fee;
                entry.sigops_cost = sigops;
                entry.prevouts_hash = prevouts;
            }
        }
        self.rebuild_indices();
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::blockchain::Blockchain;
    use crate::crypto::AddressType;
    use crate::script::{Opcode, Script};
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
            .create_and_queue_tx(&a, &b.address, 20000, 500, true, 0, None)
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
    fn weight_limit_eviction_breaks_low_fee_deadlock_and_bip125_rules_hold() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();

        // Fill mempool weight budget with a low-fee tx, then admit a higher-fee tx on a different UTXO.
        let spent = HashSet::new();
        let low_fee = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 50_000, 500, true, 0, None, &spent, chain.height() + 1, net)
            .unwrap();
        let mut spent2 = HashSet::new();
        for inp in &low_fee.inputs {
            spent2.insert(OutPoint::new(inp.prev_txid, inp.prev_vout));
        }
        let high_fee = chain
            .utxo_set
            .create_signed_transaction(&a, &b.address, 50_000, 5_000, true, 0, None, &spent2, chain.height() + 1, net)
            .unwrap();

        let weight_cap = low_fee.weight().max(high_fee.weight());
        let h = chain.height() + 1;
        chain
            .mempool
            .admit(low_fee.clone(), &chain.utxo_set, h, net, 10, weight_cap)
            .unwrap();
        let (_, evicted) = chain
            .mempool
            .admit(high_fee.clone(), &chain.utxo_set, h, net, 10, weight_cap)
            .unwrap();
        assert_eq!(evicted, vec![low_fee.txid()]);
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
        sign_single_input_tx_with_seq(
            prev_txid,
            prev_vout,
            prev_out,
            sender,
            outputs,
            SEQUENCE_RBF_ENABLED,
        )
    }

    fn sign_single_input_tx_with_seq(
        prev_txid: Hash256,
        prev_vout: u32,
        prev_out: &TxOutput,
        sender: &Wallet,
        outputs: Vec<TxOutput>,
        sequence: u32,
    ) -> Transaction {
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid,
                prev_vout,
                script_sig: Script::default(),
                sequence,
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
        let fee = 2_000u64;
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

        // Verify secondary indices (`children_of` / `spent_by` / `total_weight`) remain consistent after prune.
        let desc = chain.mempool.collect_descendants(&[p1_id]);
        assert_eq!(desc, [p1_id, c1_id, gc1_id].into_iter().collect());
        assert_eq!(chain.mempool.spent_outpoints().len(), 4);
        assert_eq!(
            chain.mempool.total_weight,
            chain.mempool.entries.values().map(|e| e.weight).sum::<usize>()
        );
    }

    #[test]
    fn cheap_policy_rejects_oversized_zero_fee_and_dust_before_sig_verify() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let b_script = b.script_pubkey().unwrap();
        let (op, utxo) = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net)
            .into_iter()
            .next()
            .unwrap();

        // 1. Oversized tx (unsigned — would fail script verification if sig check ran first).
        let oversized_unsigned = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: op.txid,
                prev_vout: op.vout,
                script_sig: Script::default(),
                sequence: SEQUENCE_RBF_ENABLED,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOutput {
                    value: utxo.output.value - 5_000,
                    script_pubkey: b_script.clone(),
                },
                TxOutput::op_return(vec![0xAB; MAX_BLOCK_WEIGHT / 4 + 128]),
            ],
            lock_time: 0,
        };
        assert!(oversized_unsigned.weight() > MAX_BLOCK_WEIGHT);
        assert!(matches!(
            chain
                .mempool
                .add_transaction(oversized_unsigned, &chain.utxo_set, h, net),
            Err(MempoolError::WeightBudget)
        ));

        // 2. Non-OP_RETURN dust output (unsigned — rejected before signature verification).
        let dust_unsigned = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: op.txid,
                prev_vout: op.vout,
                script_sig: Script::default(),
                sequence: SEQUENCE_RBF_ENABLED,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOutput {
                    value: DUST_LIMIT_UNITS - 1,
                    script_pubkey: b_script.clone(),
                },
                TxOutput {
                    value: utxo.output.value - DUST_LIMIT_UNITS - 1_000,
                    script_pubkey: a_script.clone(),
                },
            ],
            lock_time: 0,
        };
        assert!(matches!(
            chain
                .mempool
                .add_transaction(dust_unsigned, &chain.utxo_set, h, net),
            Err(MempoolError::DustOutput {
                value,
                dust_limit: DUST_LIMIT_UNITS,
            }) if value == DUST_LIMIT_UNITS - 1
        ));

        // 3. Zero-fee tx (unsigned — rejected before signature verification).
        let zero_fee_unsigned = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: op.txid,
                prev_vout: op.vout,
                script_sig: Script::default(),
                sequence: SEQUENCE_RBF_ENABLED,
                witness: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value: utxo.output.value,
                script_pubkey: b_script.clone(),
            }],
            lock_time: 0,
        };
        assert!(matches!(
            chain
                .mempool
                .add_transaction(zero_fee_unsigned, &chain.utxo_set, h, net),
            Err(MempoolError::FeeTooLow { fee: 0, .. })
        ));

        // 4. Signed tx with 0-value OP_RETURN and valid fee >= vsize is admitted cleanly.
        let valid_op_return = sign_single_input_tx(
            op.txid,
            op.vout,
            &utxo.output,
            &a,
            vec![
                TxOutput {
                    value: utxo.output.value - 1_000,
                    script_pubkey: b_script,
                },
                TxOutput::op_return(b"mempool-policy-ok".to_vec()),
            ],
        );
        assert!(chain
            .mempool
            .add_transaction(valid_op_return, &chain.utxo_set, h, net)
            .is_ok());
    }

    #[test]
    fn rbf_anti_pinning_and_bip125_rules_1_and_2() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();
        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let b_script = b.script_pubkey().unwrap();
        let utxos = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net);
        assert!(utxos.len() >= 3);

        // --- Part 1: Anti-pinning RBF (tiny high-fee child cannot pin large parent) ---
        // Large parent (~20 outputs, ~800+ vB) paying a low fee (~2 sat/vB).
        let mut parent_outputs = vec![TxOutput {
            value: 50_000,
            script_pubkey: b_script.clone(),
        }];
        for _ in 0..19 {
            parent_outputs.push(TxOutput {
                value: 2_000,
                script_pubkey: b_script.clone(),
            });
        }
        let parent_fee = 2_000u64;
        let parent_out_sum: u64 = parent_outputs.iter().map(|o| o.value).sum();
        parent_outputs.push(TxOutput {
            value: utxos[0].1.output.value - parent_out_sum - parent_fee,
            script_pubkey: a_script.clone(),
        });
        let parent = sign_single_input_tx(
            utxos[0].0.txid,
            utxos[0].0.vout,
            &utxos[0].1.output,
            &a,
            parent_outputs,
        );
        let parent_id = parent.txid();
        let parent_vsize = parent.vsize();
        chain
            .mempool
            .add_transaction(parent.clone(), &chain.utxo_set, h, net)
            .unwrap();

        // Tiny pinning child (~120 vB) paying 25,000 units (~200 sat/vB!).
        let child_fee = 25_000u64;
        let pinning_child = sign_single_input_tx(
            parent_id,
            0,
            &parent.outputs[0],
            &b,
            vec![TxOutput {
                value: 50_000 - child_fee,
                script_pubkey: b_script.clone(),
            }],
        );
        let child_id = pinning_child.txid();
        let child_vsize = pinning_child.vsize();
        chain
            .mempool
            .add_transaction(pinning_child, &chain.utxo_set, h, net)
            .unwrap();

        // Replacement of the same large size as `parent`, paying above the aggregate package rate
        // `(parent_fee + child_fee) / (parent_vsize + child_vsize)` + relay fee, but FAR below
        // the tiny child's ~200 sat/vB rate.
        let repl_fee = parent_fee + child_fee + parent_vsize as u64 + 5_000;
        let mut repl_outputs = parent.outputs.clone();
        repl_outputs.last_mut().unwrap().value =
            utxos[0].1.output.value - parent_out_sum - repl_fee;
        let replacement = sign_single_input_tx(
            utxos[0].0.txid,
            utxos[0].0.vout,
            &utxos[0].1.output,
            &a,
            repl_outputs,
        );
        assert!(
            Rate(repl_fee, replacement.vsize()) < Rate(child_fee, child_vsize),
            "replacement rate should be well below the tiny pinning child's individual rate"
        );
        let (_, evicted) = chain
            .mempool
            .add_transaction(replacement, &chain.utxo_set, h, net)
            .unwrap();
        let evicted_set: HashSet<Hash256> = evicted.into_iter().collect();
        assert!(evicted_set.contains(&parent_id));
        assert!(evicted_set.contains(&child_id));

        // --- Part 2: BIP125 Rule 1 (inherited RBF signaling from unconfirmed ancestor) ---
        let rbf_parent = sign_single_input_tx_with_seq(
            utxos[1].0.txid,
            utxos[1].0.vout,
            &utxos[1].1.output,
            &a,
            vec![TxOutput {
                value: 40_000,
                script_pubkey: b_script.clone(),
            }],
            SEQUENCE_RBF_ENABLED,
        );
        let rbf_parent_id = rbf_parent.txid();
        chain
            .mempool
            .add_transaction(rbf_parent.clone(), &chain.utxo_set, h, net)
            .unwrap();

        // Child does NOT directly signal RBF (`SEQUENCE_FINAL`), but inherits it from `rbf_parent`.
        let non_rbf_child = sign_single_input_tx_with_seq(
            rbf_parent_id,
            0,
            &rbf_parent.outputs[0],
            &b,
            vec![TxOutput {
                value: 39_000,
                script_pubkey: b_script.clone(),
            }],
            SEQUENCE_FINAL,
        );
        assert!(!non_rbf_child.signals_rbf());
        let non_rbf_child_id = non_rbf_child.txid();
        chain
            .mempool
            .add_transaction(non_rbf_child, &chain.utxo_set, h, net)
            .unwrap();

        let child_repl = sign_single_input_tx_with_seq(
            rbf_parent_id,
            0,
            &rbf_parent.outputs[0],
            &b,
            vec![TxOutput {
                value: 35_000,
                script_pubkey: a_script.clone(),
            }],
            SEQUENCE_FINAL,
        );
        let (_, child_evicted) = chain
            .mempool
            .add_transaction(child_repl, &chain.utxo_set, h, net)
            .unwrap();
        assert_eq!(child_evicted, vec![non_rbf_child_id]);

        // --- Part 3: BIP125 Rule 2 (cannot introduce new unconfirmed parent dependency) ---
        let unconf_other = sign_single_input_tx(
            utxos[2].0.txid,
            utxos[2].0.vout,
            &utxos[2].1.output,
            &a,
            vec![TxOutput {
                value: 30_000,
                script_pubkey: a_script.clone(),
            }],
        );
        let unconf_other_id = unconf_other.txid();
        chain
            .mempool
            .add_transaction(unconf_other.clone(), &chain.utxo_set, h, net)
            .unwrap();

        // Replacement conflicts with `rbf_parent` (spending utxos[1]) AND introduces a brand-new
        // unconfirmed input spending `unconf_other:0`.
        let mut bad_rule2 = Transaction {
            version: 2,
            inputs: vec![
                TxInput {
                    prev_txid: utxos[1].0.txid,
                    prev_vout: utxos[1].0.vout,
                    script_sig: Script::default(),
                    sequence: SEQUENCE_RBF_ENABLED,
                    witness: Vec::new(),
                },
                TxInput {
                    prev_txid: unconf_other_id,
                    prev_vout: 0,
                    script_sig: Script::default(),
                    sequence: SEQUENCE_RBF_ENABLED,
                    witness: Vec::new(),
                },
            ],
            outputs: vec![TxOutput {
                value: 20_000,
                script_pubkey: b_script,
            }],
            lock_time: 0,
        };
        bad_rule2.sign_input(0, &utxos[1].1.output, &a).unwrap();
        bad_rule2.sign_input(1, &unconf_other.outputs[0], &a).unwrap();
        assert!(matches!(
            chain
                .mempool
                .add_transaction(bad_rule2, &chain.utxo_set, h, net),
            Err(MempoolError::RbfNewUnconfirmedParent(_))
        ));
    }

    #[test]
    fn cpfp_child_protects_low_fee_parent_from_capacity_eviction() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();
        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let b_script = b.script_pubkey().unwrap();
        let utxos = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net);
        assert!(utxos.len() >= 3);

        // Low-fee parent (~2 sat/vB) boosted by a high-fee CPFP child (~160 sat/vB).
        let low_parent = sign_single_input_tx(
            utxos[0].0.txid,
            utxos[0].0.vout,
            &utxos[0].1.output,
            &a,
            vec![
                TxOutput {
                    value: 50_000,
                    script_pubkey: b_script.clone(),
                },
                TxOutput {
                    value: utxos[0].1.output.value - 50_000 - 300,
                    script_pubkey: a_script.clone(),
                },
            ],
        );
        let low_parent_id = low_parent.txid();
        let high_cpfp_child = sign_single_input_tx(
            low_parent_id,
            0,
            &low_parent.outputs[0],
            &b,
            vec![TxOutput {
                value: 30_000, // fee = 20,000
                script_pubkey: b_script.clone(),
            }],
        );
        let high_cpfp_child_id = high_cpfp_child.txid();

        // Standalone tx paying more than `low_parent` alone (~6 sat/vB), but less than the
        // `(low_parent + high_cpfp_child)` descendant package (~70+ sat/vB).
        let mid_standalone = sign_single_input_tx(
            utxos[1].0.txid,
            utxos[1].0.vout,
            &utxos[1].1.output,
            &a,
            vec![TxOutput {
                value: utxos[1].1.output.value - 1_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let mid_standalone_id = mid_standalone.txid();

        for tx in [low_parent, high_cpfp_child, mid_standalone] {
            chain
                .mempool
                .add_transaction(tx, &chain.utxo_set, h, net)
                .unwrap();
        }
        assert_eq!(chain.mempool.len(), 3);

        // Admit a 4th tx (~35 sat/vB) with entry_limit = 3: must evict `mid_standalone`
        // rather than `low_parent` because `high_cpfp_child` protects `low_parent`.
        let incoming = sign_single_input_tx(
            utxos[2].0.txid,
            utxos[2].0.vout,
            &utxos[2].1.output,
            &a,
            vec![TxOutput {
                value: utxos[2].1.output.value - 5_000,
                script_pubkey: b_script,
            }],
        );
        let incoming_id = incoming.txid();
        let (_, evicted) = chain
            .mempool
            .admit(incoming, &chain.utxo_set, h, net, 3, usize::MAX)
            .unwrap();

        assert_eq!(evicted, vec![mid_standalone_id]);
        assert!(chain.mempool.entries.contains_key(&low_parent_id));
        assert!(chain.mempool.entries.contains_key(&high_cpfp_child_id));
        assert!(chain.mempool.entries.contains_key(&incoming_id));
        assert!(!chain.mempool.entries.contains_key(&mid_standalone_id));
        assert_eq!(
            chain.mempool.total_weight,
            chain.mempool.entries.values().map(|e| e.weight).sum::<usize>()
        );
    }

    #[test]
    fn select_for_block_enforces_sigops_cap_and_multi_hop_cpfp() {
        let net = Network::Regtest;
        let a = Wallet::generate(None, AddressType::Segwit, net);
        let b = Wallet::generate(None, AddressType::Segwit, net);

        // --- Part 1: 3-hop CPFP & multi-parent non-double-counting ---
        let (mut chain, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();
        chain.mine_block(&a.address).unwrap();
        let h = chain.height() + 1;
        let a_script = a.script_pubkey().unwrap();
        let b_script = b.script_pubkey().unwrap();
        let utxos = chain
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h, net);
        assert!(utxos.len() >= 4);

        // 3-hop chain: p1 (fee 300) -> c1 (fee 300) -> gc1 (fee 30,000).
        let p1 = sign_single_input_tx(
            utxos[0].0.txid,
            utxos[0].0.vout,
            &utxos[0].1.output,
            &a,
            vec![
                TxOutput {
                    value: 60_000,
                    script_pubkey: b_script.clone(),
                },
                TxOutput {
                    value: utxos[0].1.output.value - 60_000 - 300,
                    script_pubkey: a_script.clone(),
                },
            ],
        );
        let p1_id = p1.txid();
        let c1 = sign_single_input_tx(
            p1_id,
            0,
            &p1.outputs[0],
            &b,
            vec![TxOutput {
                value: 59_700, // fee 300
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
                value: 29_700, // fee 30,000
                script_pubkey: a_script.clone(),
            }],
        );
        let gc1_id = gc1.txid();

        // Standalone mid-fee tx (fee 2,000 -> ~13 sat/vB, well below 3-hop package ~75 sat/vB).
        let mid = sign_single_input_tx(
            utxos[1].0.txid,
            utxos[1].0.vout,
            &utxos[1].1.output,
            &a,
            vec![TxOutput {
                value: utxos[1].1.output.value - 2_000,
                script_pubkey: b_script.clone(),
            }],
        );
        let mid_id = mid.txid();

        for tx in [p1, c1, gc1, mid] {
            chain
                .mempool
                .add_transaction(tx, &chain.utxo_set, h, net)
                .unwrap();
        }
        let (selected, _) = chain.mempool.select_for_block(&chain.utxo_set, h, net);
        let sel_ids: Vec<Hash256> = selected.iter().map(Transaction::txid).collect();
        assert_eq!(sel_ids, vec![p1_id, c1_id, gc1_id, mid_id]);

        // --- Part 2: MAX_BLOCK_SIGOPS_COST enforcement ---
        let (mut chain2, _) = Blockchain::init_genesis(&a.address, net).unwrap();
        chain2.mine_block(&a.address).unwrap();
        chain2.mine_block(&a.address).unwrap();
        let h2 = chain2.height() + 1;
        let utxos2 = chain2
            .utxo_set
            .spendable_utxos(&a_script, &HashSet::new(), h2, net);
        assert!(utxos2.len() >= 3);

        // Each output script with 400 legacy OP_CHECKMULTISIG ops costs 400 * 20 * 4 = 32,000 sigops
        // (+ 1 witness sigop = 32,001 per tx). 2 txs = 64,002 <= 80,000; 3 txs = 96,003 > 80,000.
        let heavy_sigop_script = Script::new(vec![Opcode::OpCheckMultiSig; 400]);
        let mut sigop_txids = Vec::new();
        for (i, fee) in [5_000u64, 4_000u64, 3_000u64].into_iter().enumerate() {
            let tx = sign_single_input_tx(
                utxos2[i].0.txid,
                utxos2[i].0.vout,
                &utxos2[i].1.output,
                &a,
                vec![TxOutput {
                    value: utxos2[i].1.output.value - fee,
                    script_pubkey: heavy_sigop_script.clone(),
                }],
            );
            assert!(tx_sigops_cost(&tx) > 30_000);
            sigop_txids.push(tx.txid());
            chain2
                .mempool
                .add_transaction(tx, &chain2.utxo_set, h2, net)
                .unwrap();
        }

        let (selected2, total_fees2) = chain2.mempool.select_for_block(&chain2.utxo_set, h2, net);
        assert_eq!(selected2.len(), 2);
        assert_eq!(total_fees2, 9_000);
        assert_eq!(selected2[0].txid(), sigop_txids[0]);
        assert_eq!(selected2[1].txid(), sigop_txids[1]);
        let total_sigops: usize = selected2
            .iter()
            .map(tx_sigops_cost)
            .sum::<usize>()
            .saturating_add(COINBASE_SIGOPS_RESERVE);
        assert!(total_sigops <= MAX_BLOCK_SIGOPS_COST);
        let cb = Transaction::new_coinbase(&a.address, 10_000_000 + total_fees2, h2, "fixture", None, net).unwrap();
        let block = crate::block::Block::new(h2, chain2.tip().unwrap().hash(),
            std::iter::once(cb).chain(selected2.iter().cloned()).collect(), chain2.next_bits(), 0);
        let consensus_cost = block.sigops_cost_with_prevouts(&chain2.utxo_set);
        let cached_cost = selected2.iter().map(|tx| chain2.mempool.entries[&tx.txid()].sigops_cost).sum::<usize>();
        assert_eq!(consensus_cost, cached_cost); // SegWit coinbase has zero legacy sigops.
        assert!(consensus_cost <= MAX_BLOCK_SIGOPS_COST);
    }
}
