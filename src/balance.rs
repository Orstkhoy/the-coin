//! Wallet balance & activity engine.
//!
//! A single UTXO total is not enough to explain what a wallet owns. This module separates:
//!
//! * **confirmed**  – everything on-chain that is locked to the wallet (mature + immature)
//! * **immature**   – coinbase (mining) rewards still waiting for `coinbase_maturity` confirmations
//! * **spendable**  – mature confirmed coins (`confirmed - immature`)
//! * **pending out** – confirmed coins already consumed by unconfirmed (mempool) sends
//! * **pending in**  – unconfirmed outputs paying the wallet (incoming payments and change)
//! * **available**  – what can actually be sent *right now* (`spendable - pending_out`)
//! * **projected**  – the balance once every pending transaction confirms
//!
//! It also reconstructs a per-wallet transaction history (mined / received / sent / moved) with
//! confirmations, fees and counterparties, including pending mempool transactions.

use std::collections::HashMap;

use serde::Serialize;

use crate::blockchain::Blockchain;
use crate::constants::Network;
use crate::script::{Opcode, Script};
use crate::transaction::{OutPoint, Transaction};

/// Full breakdown of one wallet's (or a whole portfolio's) balance. All amounts are base units.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BalanceBreakdown {
    pub confirmed: u64,
    pub spendable: u64,
    pub immature: u64,
    pub pending_out: u64,
    pub pending_in: u64,
    pub available: u64,
    pub projected: u64,
    pub utxo_count: usize,
    pub spendable_utxo_count: usize,
    pub available_utxo_count: usize,
    pub pending_out_utxo_count: usize,
    pub immature_utxo_count: usize,
    /// Blocks until the *next* immature reward becomes spendable (`None` if nothing is maturing).
    pub next_maturity_blocks: Option<u64>,
    /// Total value that matures at `next_maturity_blocks`.
    pub next_maturity_amount: u64,
}

/// Compute balance breakdowns for several wallets in a single pass over the UTXO set and mempool.
/// `result[i]` corresponds to `scripts[i]`.
pub fn wallet_balances(chain: &Blockchain, scripts: &[Script]) -> Vec<BalanceBreakdown> {
    let mut out = vec![BalanceBreakdown::default(); scripts.len()];
    if scripts.is_empty() {
        return out;
    }
    let maturity = chain.network.params().coinbase_maturity;
    let next_height = chain.height() + 1;
    let mut script_index: HashMap<Vec<u8>, usize> = HashMap::with_capacity(scripts.len());
    for (i, s) in scripts.iter().enumerate() {
        script_index.entry(s.to_bytes()).or_insert(i);
    }
    let owner = |s: &Script| script_index.get(&s.to_bytes()).copied();

    for (_, entry) in chain.utxo_set.utxos.iter() {
        let Some(i) = owner(&entry.output.script_pubkey) else {
            continue;
        };
        let value = entry.output.value;
        let b = &mut out[i];
        b.confirmed = b.confirmed.saturating_add(value);
        b.utxo_count += 1;
        let confirmations = next_height.saturating_sub(entry.height);
        if entry.is_coinbase && confirmations < maturity {
            b.immature = b.immature.saturating_add(value);
            b.immature_utxo_count += 1;
            let remaining = maturity - confirmations;
            match b.next_maturity_blocks {
                Some(cur) if cur < remaining => {}
                Some(cur) if cur == remaining => {
                    b.next_maturity_amount = b.next_maturity_amount.saturating_add(value);
                }
                _ => {
                    b.next_maturity_blocks = Some(remaining);
                    b.next_maturity_amount = value;
                }
            }
        } else {
            b.spendable = b.spendable.saturating_add(value);
            b.spendable_utxo_count += 1;
        }
    }

    // Pending (mempool) effects.
    let mut pending_outputs: HashMap<OutPoint, (u64, usize)> = HashMap::new();
    for entry in chain.mempool.entries.values() {
        let txid = entry.tx.txid();
        for (vout, o) in entry.tx.outputs.iter().enumerate() {
            if o.script_pubkey.is_op_return() {
                continue;
            }
            if let Some(i) = owner(&o.script_pubkey) {
                out[i].pending_in = out[i].pending_in.saturating_add(o.value);
                pending_outputs.insert(OutPoint::new(txid, vout as u32), (o.value, i));
            }
        }
    }
    for entry in chain.mempool.entries.values() {
        for inp in &entry.tx.inputs {
            let op = OutPoint::new(inp.prev_txid, inp.prev_vout);
            if let Some(utxo) = chain.utxo_set.get(&op) {
                if let Some(i) = owner(&utxo.output.script_pubkey) {
                    out[i].pending_out = out[i].pending_out.saturating_add(utxo.output.value);
                    out[i].pending_out_utxo_count += 1;
                }
            } else if let Some((value, i)) = pending_outputs.get(&op) {
                // Spending an unconfirmed incoming output: it will never become confirmed balance.
                out[*i].pending_in = out[*i].pending_in.saturating_sub(*value);
            }
        }
    }

    for b in &mut out {
        b.available = b.spendable.saturating_sub(b.pending_out);
        b.available_utxo_count = b
            .spendable_utxo_count
            .saturating_sub(b.pending_out_utxo_count);
        b.projected = b
            .confirmed
            .saturating_sub(b.pending_out)
            .saturating_add(b.pending_in);
    }
    out
}

/// Convenience wrapper for a single wallet script.
pub fn wallet_balance(chain: &Blockchain, script: &Script) -> BalanceBreakdown {
    wallet_balances(chain, std::slice::from_ref(script))
        .pop()
        .unwrap_or_default()
}

/// Combine several wallet breakdowns into one portfolio-level breakdown.
pub fn sum_balances(items: &[BalanceBreakdown]) -> BalanceBreakdown {
    let mut total = BalanceBreakdown::default();
    for b in items {
        total.confirmed = total.confirmed.saturating_add(b.confirmed);
        total.spendable = total.spendable.saturating_add(b.spendable);
        total.immature = total.immature.saturating_add(b.immature);
        total.pending_out = total.pending_out.saturating_add(b.pending_out);
        total.pending_in = total.pending_in.saturating_add(b.pending_in);
        total.available = total.available.saturating_add(b.available);
        total.projected = total.projected.saturating_add(b.projected);
        total.utxo_count += b.utxo_count;
        total.spendable_utxo_count += b.spendable_utxo_count;
        total.available_utxo_count += b.available_utxo_count;
        total.pending_out_utxo_count += b.pending_out_utxo_count;
        total.immature_utxo_count += b.immature_utxo_count;
        if let Some(blocks) = b.next_maturity_blocks {
            match total.next_maturity_blocks {
                Some(cur) if cur < blocks => {}
                Some(cur) if cur == blocks => {
                    total.next_maturity_amount =
                        total.next_maturity_amount.saturating_add(b.next_maturity_amount);
                }
                _ => {
                    total.next_maturity_blocks = Some(blocks);
                    total.next_maturity_amount = b.next_maturity_amount;
                }
            }
        }
    }
    total
}

/// Best-effort conversion of a standard `script_pubkey` back into a human-readable address.
pub fn script_to_address(script: &Script, network: Network) -> Option<String> {
    crate::ledger::networks::address_from_bitcoin_script(&script.to_bitcoin_script(), network).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ActivityKind {
    /// A coinbase reward paid to the wallet.
    Mined,
    /// Funds received from someone else.
    Received,
    /// Funds sent to someone else (net includes the miner fee).
    Sent,
    /// Wallet-to-wallet transfer between the wallet's own addresses (only the fee leaves).
    Moved,
}

/// One wallet-relevant transaction (confirmed or pending).
#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    pub txid: String,
    pub kind: ActivityKind,
    /// `None` while the transaction is still in the mempool.
    pub height: Option<u64>,
    pub timestamp: Option<u64>,
    /// 0 = pending in the mempool.
    pub confirmations: u64,
    /// Net effect on the wallet: positive = received/mined, negative = sent (fee included).
    pub net_units: i64,
    /// Value that moved to (sent) or from (received/mined) the counterparty.
    pub amount_units: u64,
    pub fee_units: Option<u64>,
    pub counterparty: Option<String>,
    /// The wallet address involved (first match).
    pub wallet_address: Option<String>,
    pub memo: Option<String>,
    /// Mined rewards only: blocks until the reward becomes spendable (`None` once mature).
    pub maturing_in: Option<u64>,
    pub rbf: bool,
}

type LiveOutputs = HashMap<OutPoint, (u64, Option<usize>, Script)>;

struct Classified {
    kind: ActivityKind,
    net_units: i64,
    amount_units: u64,
    fee_units: Option<u64>,
    counterparty: Option<String>,
    wallet_idx: Option<usize>,
    memo: Option<String>,
}

/// Compute signed balance delta (`out_ours - in_ours`) using `i128` intermediate arithmetic,
/// clamped to `i64::MIN..=i64::MAX` so large values can never wrap or overflow.
#[inline]
fn signed_balance_delta(out_ours: u64, in_ours: u64) -> i64 {
    (out_ours as i128 - in_ours as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Apply `tx` to the running output map and, if it touches the wallet, describe it.
fn apply_and_classify(
    tx: &Transaction,
    live: &mut LiveOutputs,
    script_index: &HashMap<Vec<u8>, usize>,
    network: Network,
) -> Option<Classified> {
    let owner = |s: &Script| script_index.get(&s.to_bytes()).copied();
    let coinbase = tx.is_coinbase();

    let mut in_total = 0u64;
    let mut in_ours = 0u64;
    let mut in_known = true;
    let mut first_in_wallet: Option<usize> = None;
    let mut first_in_script: Option<Script> = None;
    if !coinbase {
        for inp in &tx.inputs {
            match live.remove(&OutPoint::new(inp.prev_txid, inp.prev_vout)) {
                Some((value, own, script)) => {
                    in_total = in_total.saturating_add(value);
                    if own.is_some() {
                        in_ours = in_ours.saturating_add(value);
                        first_in_wallet.get_or_insert(own.unwrap());
                    }
                    if first_in_script.is_none() {
                        first_in_script = Some(script);
                    }
                }
                None => in_known = false,
            }
        }
    }

    let txid = tx.txid();
    let mut out_total = 0u64;
    let mut out_ours = 0u64;
    let mut first_out_wallet: Option<usize> = None;
    let mut first_external: Option<Script> = None;
    let mut memo: Option<String> = None;
    for (vout, o) in tx.outputs.iter().enumerate() {
        if o.script_pubkey.is_op_return() {
            if !coinbase && memo.is_none() {
                if let Some(Opcode::PushBytes(data)) = o.script_pubkey.ops.get(1) {
                    let text = String::from_utf8_lossy(data).into_owned();
                    if !text.trim().is_empty() {
                        memo = Some(text);
                    }
                }
            }
            continue;
        }
        out_total = out_total.saturating_add(o.value);
        let own = owner(&o.script_pubkey);
        match own {
            Some(i) => {
                out_ours = out_ours.saturating_add(o.value);
                first_out_wallet.get_or_insert(i);
            }
            None => {
                if first_external.is_none() {
                    first_external = Some(o.script_pubkey.clone());
                }
            }
        }
        live.insert(
            OutPoint::new(txid, vout as u32),
            (o.value, own, o.script_pubkey.clone()),
        );
    }

    if in_ours == 0 && out_ours == 0 {
        return None;
    }

    if coinbase {
        return Some(Classified {
            kind: ActivityKind::Mined,
            net_units: signed_balance_delta(out_ours, 0),
            amount_units: out_ours,
            fee_units: None,
            counterparty: None,
            wallet_idx: first_out_wallet,
            memo: None,
        });
    }

    let fee = in_known.then(|| in_total.saturating_sub(out_total));
    if in_ours > 0 {
        let to_others = out_total.saturating_sub(out_ours);
        if first_external.is_none() {
            return Some(Classified {
                kind: ActivityKind::Moved,
                net_units: signed_balance_delta(out_ours, in_ours),
                amount_units: out_ours,
                fee_units: fee,
                counterparty: None,
                wallet_idx: first_in_wallet,
                memo,
            });
        }
        return Some(Classified {
            kind: ActivityKind::Sent,
            net_units: signed_balance_delta(out_ours, in_ours),
            amount_units: to_others,
            fee_units: fee,
            counterparty: first_external.and_then(|s| script_to_address(&s, network)),
            wallet_idx: first_in_wallet,
            memo,
        });
    }

    Some(Classified {
        kind: ActivityKind::Received,
        net_units: signed_balance_delta(out_ours, 0),
        amount_units: out_ours,
        fee_units: None,
        counterparty: first_in_script.and_then(|s| script_to_address(&s, network)),
        wallet_idx: first_out_wallet,
        memo,
    })
}

/// Reconstruct the wallet's transaction history, newest first, with pending (mempool) transactions on top.
/// `wallets` is a list of `(address, script_pubkey)` pairs.
pub fn wallet_activity(chain: &Blockchain, wallets: &[(String, Script)]) -> Vec<Activity> {
    let network = chain.network;
    let maturity = network.params().coinbase_maturity;
    let tip_height = chain.height();
    let mut script_index: HashMap<Vec<u8>, usize> = HashMap::with_capacity(wallets.len());
    for (i, (_, ws)) in wallets.iter().enumerate() {
        script_index.entry(ws.to_bytes()).or_insert(i);
    }
    let mut live: LiveOutputs = HashMap::new();
    let mut confirmed: Vec<Activity> = Vec::new();

    for block in &chain.blocks {
        for tx in &block.transactions {
            let Some(c) = apply_and_classify(tx, &mut live, &script_index, network) else {
                continue;
            };
            let confirmations = tip_height.saturating_sub(block.height) + 1;
            let maturing_in = (c.kind == ActivityKind::Mined && confirmations < maturity)
                .then(|| maturity - confirmations);
            confirmed.push(Activity {
                txid: tx.txid_hex(),
                kind: c.kind,
                height: Some(block.height),
                timestamp: Some(block.header.timestamp),
                confirmations,
                net_units: c.net_units,
                amount_units: c.amount_units,
                fee_units: c.fee_units,
                counterparty: c.counterparty,
                wallet_address: c.wallet_idx.map(|i| wallets[i].0.clone()),
                memo: c.memo,
                maturing_in,
                rbf: tx.signals_rbf(),
            });
        }
    }

    // Pending transactions: apply parents before children so unconfirmed chains resolve their inputs.
    let mut pending: Vec<Activity> = Vec::new();
    let mut queue: Vec<Transaction> = chain.mempool.transactions();
    loop {
        let before = queue.len();
        let mut deferred = Vec::new();
        for tx in queue {
            let ready = tx.inputs.iter().all(|i| {
                live.contains_key(&OutPoint::new(i.prev_txid, i.prev_vout))
            });
            if !ready {
                deferred.push(tx);
                continue;
            }
            if let Some(c) = apply_and_classify(&tx, &mut live, &script_index, network) {
                pending.push(Activity {
                    txid: tx.txid_hex(),
                    kind: c.kind,
                    height: None,
                    timestamp: None,
                    confirmations: 0,
                    net_units: c.net_units,
                    amount_units: c.amount_units,
                    fee_units: c.fee_units,
                    counterparty: c.counterparty,
                    wallet_address: c.wallet_idx.map(|i| wallets[i].0.clone()),
                    memo: c.memo,
                    maturing_in: None,
                    rbf: tx.signals_rbf(),
                });
            }
        }
        if deferred.is_empty() || deferred.len() == before {
            break;
        }
        queue = deferred;
    }

    pending.reverse();
    confirmed.reverse();
    pending.extend(confirmed);
    pending
}

/// Scan BIP84 (SegWit), BIP86 (Taproot), and BIP44 (Legacy) derivation paths from a `WalletStore`'s
/// BIP39 HD mnemonic against the blockchain & mempool (up to `gap_limit` consecutive unused indices
/// per address type). Every discovered address is inserted into `store.wallets`, and if none had
/// on-chain activity yet, index `0` SegWit (`m/84'/...`) is derived so the user is ready to mine/receive.
///
/// Returns `(discovered_used_count, total_wallets_in_store)`.
pub const DEFAULT_HD_DISCOVERY_MIN_INDICES: u32 = 60;
pub const MAX_HD_DISCOVERY_INDICES: u32 = 10_000;

#[derive(Debug)]
pub struct HdDiscoveryResult {
    pub discovered: usize,
    pub total_wallets: usize,
    pub scanned_indices: u32,
}

pub fn discover_hd_wallets(
    store: &mut crate::wallet::WalletStore,
    chain: &Blockchain,
    gap_limit: u32,
) -> Result<(usize, usize), String> {
    let result = discover_hd_wallets_with_minimum(store, chain, gap_limit, DEFAULT_HD_DISCOVERY_MIN_INDICES)?;
    Ok((result.discovered, result.total_wallets))
}

pub fn discover_hd_wallets_with_minimum(
    store: &mut crate::wallet::WalletStore,
    chain: &Blockchain,
    gap_limit: u32,
    min_indices: u32,
) -> Result<HdDiscoveryResult, String> {
    discover_hd_wallets_bounded(store, chain, gap_limit, min_indices, MAX_HD_DISCOVERY_INDICES)
}

fn discover_hd_wallets_bounded(
    store: &mut crate::wallet::WalletStore,
    chain: &Blockchain,
    gap_limit: u32,
    min_indices: u32,
    scan_limit: u32,
) -> Result<HdDiscoveryResult, String> {
    use crate::crypto::AddressType;
    use crate::hd_wallet::{mnemonic_to_seed_zeroizing, ExtendedPrivateKey};
    use crate::wallet::Wallet;
    use std::collections::{BTreeMap, HashSet};

    let required_min = min_indices.max(store.next_hd_index);
    if min_indices == 0 || required_min > scan_limit {
        return Err(format!("Recovery scan minimum or known wallet index exceeds the supported range 1..={scan_limit}; wallet unchanged"));
    }
    let phrase = store.hd_mnemonic.as_deref().ok_or("no HD mnemonic initialized")?;
    let seed = mnemonic_to_seed_zeroizing(phrase, &store.hd_passphrase).map_err(|e| e.to_string())?;
    let master = ExtendedPrivateKey::from_seed(&*seed).map_err(|e| e.to_string())?;

    // Look up historical and pending output scripts in one scan of the chain.
    let mut active_scripts: HashSet<Vec<u8>> = HashSet::new();
    for b in &chain.blocks {
        for tx in &b.transactions {
            for o in &tx.outputs {
                if !o.script_pubkey.is_op_return() {
                    active_scripts.insert(o.script_pubkey.to_bytes());
                }
            }
        }
    }
    for entry in chain.mempool.entries.values() {
        for o in &entry.tx.outputs {
            if !o.script_pubkey.is_op_return() {
                active_scripts.insert(o.script_pubkey.to_bytes());
            }
        }
    }

    let network = chain.network;
    let coin_type = match network {
        Network::Mainnet => 0,
        Network::Testnet | Network::Regtest => 1,
    };
    let gap = gap_limit.clamp(1, 50);
    // The local WalletStore allocates one shared receive index across all formats. Derive
    // branch roots once, then scan each index across all types and both branches. A gap
    // on one type is not an unused global index if another type was used.
    let mut branches = Vec::new();
    for (addr_type, purpose, label) in [
        (AddressType::Segwit, 84u32, "SegWit"),
        (AddressType::Taproot, 86u32, "Taproot"),
        (AddressType::Legacy, 44u32, "Legacy"),
    ] {
        for (change, branch_label) in [(0u32, ""), (1u32, " Change")] {
            let path = format!("m/{purpose}'/{coin_type}'/0'/{change}");
            let key = master.derive_path(&path).map_err(|e| e.to_string())?;
            branches.push((addr_type, change, format!("{label}{branch_label}"), path, key));
        }
    }
    let mut recovered: BTreeMap<String, Wallet> = BTreeMap::new();
    let mut found = HashSet::new();
    let mut highest_receive: Option<u32> = None;
    let mut unused = 0u32;
    let mut scanned = 0u32;
    let mut complete = false;
    for idx in 0..scan_limit {
        let mut matched_any = false;
        for (addr_type, change, label, prefix, branch) in &branches {
            let path = format!("{prefix}/{idx}");
            let child = branch.derive_child(idx).map_err(|e| e.to_string())?;
            let w = Wallet::from_private_key(
                child.key, Some(format!("Recovered {label} #{idx}")), *addr_type, network, Some(path.clone()),
            ).map_err(|e| e.to_string())?;
            let mut candidates = vec![w];
            if *addr_type == AddressType::Taproot {
                candidates.push(Wallet::from_private_key_untweaked_taproot(
                    child.key, Some(format!("Recovered Legacy {label} #{idx}")), network, Some(path),
                ).map_err(|e| e.to_string())?);
            }
            for w in candidates {
                let script = w.script_pubkey().map_err(|e| e.to_string())?.to_bytes();
                if !active_scripts.contains(&script) {
                    continue;
                }
                matched_any = true;
                found.insert(w.address.clone());
                if *change == 0 {
                    highest_receive = Some(highest_receive.map_or(idx, |h| h.max(idx)));
                }
                if let Some(existing) = store.wallets.get(&w.address) {
                    if !existing.private_key_hex.eq_ignore_ascii_case(&w.private_key_hex) {
                        return Err("Recovered address conflicts with existing wallet key; wallet unchanged".into());
                    }
                    // Preserve existing labels, derivation metadata and independent keys.
                } else {
                    recovered.entry(w.address.clone()).or_insert(w);
                }
            }
        }
        unused = if matched_any { 0 } else { unused + 1 };
        scanned = idx + 1;
        if scanned >= required_min && unused >= gap {
            complete = true;
            break;
        }
    }
    if !complete {
        return Err(format!("Recovery reached {scan_limit} indices without a complete {gap}-index gap; wallet unchanged"));
    }

    let mut next_hd_index = store.next_hd_index.max(highest_receive.map_or(0, |i| i + 1));
    if store.wallets.is_empty() && recovered.is_empty() {
        if next_hd_index >= scan_limit {
            return Err("Cannot derive a new address beyond the supported recovery range; wallet unchanged".into());
        }
        let path = format!("m/84'/{coin_type}'/0'/0/{next_hd_index}");
        let child = master.derive_path(&path).map_err(|e| e.to_string())?;
        let w = Wallet::from_private_key(child.key, Some("Main Wallet #0".into()), AddressType::Segwit, network, Some(path))
            .map_err(|e| e.to_string())?;
        next_hd_index += 1;
        recovered.insert(w.address.clone(), w);
    }
    // Commit only after the entire requested bounded scan succeeds. Existing local keys,
    // the HD root and the monotonically increasing receive index are preserved.
    store.wallets.extend(recovered);
    store.next_hd_index = next_hd_index;
    Ok(HdDiscoveryResult { discovered: found.len(), total_wallets: store.wallets.len(), scanned_indices: scanned })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{parse_coins, INITIAL_SUBSIDY};
    use crate::crypto::AddressType;
    use crate::wallet::Wallet;

    fn wallet(label: &str) -> Wallet {
        Wallet::generate(Some(label.into()), AddressType::Segwit, Network::Testnet)
    }

    /// Testnet parameters (same 6-block coinbase maturity as Mainnet, fast PoW for unit tests).
    fn testnet_chain(miner: &Wallet, n: usize) -> Blockchain {
        let mut chain = Blockchain::init_canonical_genesis(Network::Testnet);
        for _ in 0..n {
            chain.mine_block(&miner.address).unwrap();
        }
        chain
    }

    #[test]
    fn balance_separates_mature_immature_and_pending() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut chain = testnet_chain(&alice, 8); // heights 1..=8; maturity 6; 0.1 COIN/block
        let scripts = [alice.script_pubkey().unwrap(), bob.script_pubkey().unwrap()];

        let b = wallet_balances(&chain, &scripts);
        let sub = INITIAL_SUBSIDY; // 0.1 COIN
        assert_eq!(b[0].confirmed, 8 * sub);
        assert_eq!(b[0].spendable, 3 * sub); // blocks 1..=3 are mature
        assert_eq!(b[0].immature, 5 * sub); // blocks 4..=8 still maturing
        assert_eq!(b[0].immature_utxo_count, 5);
        assert_eq!(b[0].next_maturity_blocks, Some(1));
        assert_eq!(b[0].next_maturity_amount, sub);
        assert_eq!(b[0].available, 3 * sub);
        assert_eq!(b[0].pending_out + b[0].pending_in, 0);
        assert_eq!(b[1], BalanceBreakdown::default());

        // Alice pays Bob 0.04 COIN; the transaction sits in the mempool.
        let fee = 1_000;
        let send1 = parse_coins("0.04").unwrap();
        let tx = chain
            .create_and_queue_tx(&alice, &bob.address, send1, fee, true, 0, None)
            .unwrap();
        let b = wallet_balances(&chain, &scripts);
        let change = sub - send1 - fee;
        assert_eq!(b[0].pending_out, sub, "one 0.1 COIN input is reserved");
        assert_eq!(b[0].pending_in, change);
        assert_eq!(b[0].available, 2 * sub, "reserved input is no longer sendable");
        assert_eq!(b[0].available_utxo_count, 2);
        assert_eq!(b[0].pending_out_utxo_count, 1);
        assert_eq!(b[0].projected, 8 * sub - sub + change);
        assert_eq!(b[0].confirmed, 8 * sub, "chain state is unchanged until mined");
        assert_eq!(b[1].pending_in, send1);
        assert_eq!(b[1].confirmed, 0);
        assert_eq!(b[1].projected, send1);

        // A second payment must not reuse the reserved input.
        let send2 = parse_coins("0.12").unwrap();
        let tx2 = chain
            .create_and_queue_tx(&alice, &bob.address, send2, fee, true, 0, None)
            .unwrap();
        let spent1: Vec<_> = tx.inputs.iter().map(|i| (i.prev_txid, i.prev_vout)).collect();
        assert!(tx2.inputs.iter().all(|i| !spent1.contains(&(i.prev_txid, i.prev_vout))));

        // Mining confirms both; Bob now has confirmed (spendable-after-maturity irrelevant: not coinbase).
        chain.mine_block(&alice.address).unwrap();
        let b = wallet_balances(&chain, &scripts);
        assert_eq!(b[1].confirmed, send1 + send2);
        assert_eq!(b[1].spendable, send1 + send2);
        assert_eq!(b[1].pending_in, 0);
        assert_eq!(b[0].pending_out, 0);
    }

    #[test]
    fn activity_reports_mined_sent_received_and_pending() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut chain = testnet_chain(&alice, 8);
        let wallets_a = [(alice.address.clone(), alice.script_pubkey().unwrap())];
        let wallets_b = [(bob.address.clone(), bob.script_pubkey().unwrap())];

        let fee = 2_500;
        let send_amt = parse_coins("0.075").unwrap();
        chain
            .create_and_queue_tx(
                &alice,
                &bob.address,
                send_amt,
                fee,
                true,
                0,
                Some(b"rent".to_vec()),
            )
            .unwrap();

        // Pending first.
        let a = wallet_activity(&chain, &wallets_a);
        assert_eq!(a[0].kind, ActivityKind::Sent);
        assert_eq!(a[0].confirmations, 0);
        assert!(a[0].height.is_none());
        assert_eq!(a[0].amount_units, send_amt);
        assert_eq!(a[0].fee_units, Some(fee));
        assert_eq!(a[0].net_units, -((send_amt + fee) as i64));
        assert_eq!(a[0].counterparty.as_deref(), Some(bob.address.as_str()));
        assert_eq!(a[0].memo.as_deref(), Some("rent"));
        assert_eq!(a.iter().filter(|x| x.kind == ActivityKind::Mined).count(), 8);

        chain.mine_block(&alice.address).unwrap();
        let a = wallet_activity(&chain, &wallets_a);
        let mined9 = a
            .iter()
            .find(|x| x.kind == ActivityKind::Mined && x.height == Some(9))
            .unwrap();
        assert_eq!(mined9.maturing_in, Some(5));
        let sent = a.iter().find(|x| x.kind == ActivityKind::Sent).unwrap();
        assert_eq!(sent.confirmations, 1);
        assert_eq!(sent.height, Some(9));

        let b = wallet_activity(&chain, &wallets_b);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].kind, ActivityKind::Received);
        assert_eq!(b[0].net_units, send_amt as i64);
        assert_eq!(b[0].counterparty.as_deref(), Some(alice.address.as_str()));
    }

    #[test]
    fn transfers_between_own_addresses_are_classified_as_moved() {
        let a1 = wallet("a1");
        let a2 = wallet("a2");
        let mut chain = testnet_chain(&a1, 8);
        let fee = 1_234;
        chain
            .create_and_queue_tx(&a1, &a2.address, parse_coins("0.05").unwrap(), fee, true, 0, None)
            .unwrap();
        let both = [
            (a1.address.clone(), a1.script_pubkey().unwrap()),
            (a2.address.clone(), a2.script_pubkey().unwrap()),
        ];
        let a = wallet_activity(&chain, &both);
        assert_eq!(a[0].kind, ActivityKind::Moved);
        assert_eq!(a[0].net_units, -(fee as i64));
        assert_eq!(a[0].counterparty, None);
    }

    #[test]
    fn script_to_address_round_trips_all_standard_types() {
        for t in [AddressType::Legacy, AddressType::Segwit, AddressType::Taproot] {
            let w = Wallet::generate(None, t, Network::Mainnet);
            let script = w.script_pubkey().unwrap();
            assert_eq!(script_to_address(&script, Network::Mainnet), Some(w.address.clone()));
        }
    }

    #[test]
    fn sum_balances_aggregates_and_keeps_earliest_maturity() {
        let a = BalanceBreakdown {
            confirmed: 10,
            immature: 4,
            spendable: 6,
            available: 6,
            projected: 10,
            next_maturity_blocks: Some(3),
            next_maturity_amount: 4,
            ..Default::default()
        };
        let b = BalanceBreakdown {
            confirmed: 5,
            immature: 5,
            spendable: 0,
            available: 0,
            projected: 5,
            next_maturity_blocks: Some(1),
            next_maturity_amount: 5,
            ..Default::default()
        };
        let s = sum_balances(&[a, b]);
        assert_eq!(s.confirmed, 15);
        assert_eq!(s.immature, 9);
        assert_eq!(s.next_maturity_blocks, Some(1));
        assert_eq!(s.next_maturity_amount, 5);
    }

    #[test]
    fn hd_discovery_recovers_segwit_and_taproot_wallets_from_mnemonic() {
        use crate::wallet::WalletStore;
        let mut orig = WalletStore::new();
        let phrase = orig.init_hd_seed(None, 12).unwrap();
        let w0 = orig
            .derive_next_hd_wallet(Some("w0".into()), AddressType::Segwit, Network::Testnet)
            .unwrap();
        let w1 = orig
            .derive_next_hd_wallet(Some("w1".into()), AddressType::Taproot, Network::Testnet)
            .unwrap();

        let mut chain = Blockchain::init_canonical_genesis(Network::Testnet);
        chain.mine_block(&w0.address).unwrap();
        chain.mine_block(&w1.address).unwrap();

        // Simulate logging in on a brand-new PC with only the 12-word recovery phrase.
        let mut fresh = WalletStore::new();
        fresh.init_hd_seed(Some(phrase), 12).unwrap();
        let (discovered, total) = discover_hd_wallets(&mut fresh, &chain, 5).unwrap();
        assert_eq!(discovered, 2);
        assert_eq!(total, 2);
        assert!(fresh.get(&w0.address).is_some());
        assert!(fresh.get(&w1.address).is_some());
        assert!(fresh.next_hd_index >= 2);
    }

    #[test]
    fn hd_discovery_recovers_sparse_cross_format_indices_and_preserves_known_index() {
        use crate::wallet::WalletStore;
        let mut original = WalletStore::new();
        let phrase = original.init_hd_seed(None, 12).unwrap();
        let first = original.derive_next_hd_wallet(None, AddressType::Taproot, Network::Regtest).unwrap();
        for _ in 1..11 {
            original.derive_next_hd_wallet(None, AddressType::Taproot, Network::Regtest).unwrap();
        }
        let mixed = original.derive_next_hd_wallet(None, AddressType::Segwit, Network::Regtest).unwrap();
        assert_eq!(mixed.derivation_path.as_deref(), Some("m/84'/1'/0'/0/11"));
        original.next_hd_index = 71;
        let sparse = original.derive_next_hd_wallet(None, AddressType::Legacy, Network::Regtest).unwrap();
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        for address in [&first.address, &mixed.address, &sparse.address] {
            chain.mine_block(address).unwrap();
        }

        let mut fresh = WalletStore::new();
        let independent = fresh.try_create_wallet(Some("independent fixture".into()), AddressType::Segwit, Network::Regtest).unwrap().address.clone();
        fresh.init_hd_seed(Some(phrase), 12).unwrap();
        let default = discover_hd_wallets_with_minimum(&mut fresh, &chain, 20, DEFAULT_HD_DISCOVERY_MIN_INDICES).unwrap();
        assert!(fresh.get(&mixed.address).is_some(), "first SegWit index exceeds the old per-format gap");
        assert!(fresh.get(&independent).is_some());
        assert_eq!(default.scanned_indices, DEFAULT_HD_DISCOVERY_MIN_INDICES);
        assert!(fresh.get(&sparse.address).is_none());
        let wider = discover_hd_wallets_with_minimum(&mut fresh, &chain, 20, 90).unwrap();
        assert!(fresh.get(&sparse.address).is_some(), "wider scan recovers sparse historical use");
        assert!(wider.scanned_indices >= 90);
        fresh.next_hd_index = 95;
        discover_hd_wallets_with_minimum(&mut fresh, &chain, 20, 60).unwrap();
        assert_eq!(fresh.next_hd_index, 95);
        assert!(fresh.get(&independent).is_some());
    }

    #[test]
    fn hd_discovery_incomplete_bounded_scan_does_not_mutate_store() {
        use crate::wallet::WalletStore;
        let mut original = WalletStore::new();
        let phrase = original.init_hd_seed(None, 12).unwrap();
        original.next_hd_index = 11;
        let sparse = original.derive_next_hd_wallet(None, AddressType::Segwit, Network::Regtest).unwrap();
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        chain.mine_block(&sparse.address).unwrap();
        let mut fresh = WalletStore::new();
        fresh.init_hd_seed(Some(phrase), 12).unwrap();
        let before = serde_json::to_value(&fresh).unwrap();
        assert!(discover_hd_wallets_bounded(&mut fresh, &chain, 5, 12, 12).is_err());
        assert_eq!(serde_json::to_value(&fresh).unwrap(), before);
        assert!(discover_hd_wallets_with_minimum(&mut fresh, &chain, 20, MAX_HD_DISCOVERY_INDICES + 1).is_err());
        assert_eq!(serde_json::to_value(&fresh).unwrap(), before);
    }

    #[test]
    fn hd_discovery_recovers_internal_change_branch_wallets() {
        use crate::hd_wallet::{mnemonic_to_seed, ExtendedPrivateKey};
        use crate::wallet::WalletStore;

        let mut orig = WalletStore::new();
        let phrase = orig.init_hd_seed(None, 12).unwrap();
        let seed = mnemonic_to_seed(&phrase, "").unwrap();
        let master = ExtendedPrivateKey::from_seed(&seed).unwrap();
        let change_path = "m/84'/1'/0'/1/2";
        let child = master.derive_path(change_path).unwrap();
        let change_wallet = Wallet::from_private_key(
            child.key,
            Some("chg".into()),
            AddressType::Segwit,
            Network::Testnet,
            Some(change_path.into()),
        )
        .unwrap();

        let mut chain = Blockchain::init_canonical_genesis(Network::Testnet);
        chain.mine_block(&change_wallet.address).unwrap();

        let mut fresh = WalletStore::new();
        fresh.init_hd_seed(Some(phrase), 12).unwrap();
        let (discovered, total) = discover_hd_wallets(&mut fresh, &chain, 5).unwrap();
        assert_eq!(discovered, 1);
        assert_eq!(total, 1);
        assert!(fresh.get(&change_wallet.address).is_some());
    }

    #[test]
    fn fee_rate_and_sweep_transactions_work_cleanly() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut chain = testnet_chain(&alice, 8); // 3 mature UTXOs = 0.3 COIN

        // Fee-rate payment (20 sat/vB)
        let tx = chain
            .create_and_queue_tx_with_fee_rate(
                &alice,
                &bob.address,
                parse_coins("0.05").unwrap(),
                20,
                true,
                0,
                None,
            )
            .unwrap();
        let fee = chain.mempool.entries[&tx.txid()].fee;
        assert!(fee >= (tx.vsize() as u64) * 20);
        chain.mine_block(&alice.address).unwrap();

        // Sweep remaining mature UTXOs of alice to bob at 10 sat/vB (zero change output!)
        let sweep = chain
            .create_and_queue_sweep_tx(&alice, &bob.address, 10, true, 0, None)
            .unwrap();
        assert_eq!(sweep.outputs.len(), 1, "sweep should have no change output");
        let sweep_fee = chain.mempool.entries[&sweep.txid()].fee;
        assert!(sweep_fee >= (sweep.vsize() as u64) * 10);
    }

    #[test]
    fn signed_balance_delta_clamps_extreme_values_without_overflow() {
        assert_eq!(signed_balance_delta(500, 200), 300);
        assert_eq!(signed_balance_delta(200, 500), -300);
        assert_eq!(signed_balance_delta(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_balance_delta(0, u64::MAX), i64::MIN);
        assert_eq!(signed_balance_delta(u64::MAX, u64::MAX), 0);
    }

    #[test]
    fn indexed_wallet_balances_and_activity_match_across_many_wallets() {
        let wallets: Vec<Wallet> = (0..16)
            .map(|i| wallet(&format!("w{i}")))
            .collect();
        let mut chain = Blockchain::init_canonical_genesis(Network::Testnet);
        chain.mine_block(&wallets[3].address).unwrap();
        chain.mine_block(&wallets[11].address).unwrap();
        chain.mine_block(&wallets[11].address).unwrap();

        let scripts: Vec<Script> = wallets.iter().map(|w| w.script_pubkey().unwrap()).collect();
        let balances = wallet_balances(&chain, &scripts);
        assert_eq!(balances.len(), 16);
        assert_eq!(balances[3].confirmed, INITIAL_SUBSIDY);
        assert_eq!(balances[11].confirmed, 2 * INITIAL_SUBSIDY);
        for (i, b) in balances.iter().enumerate() {
            if i != 3 && i != 11 {
                assert_eq!(b.confirmed, 0);
            }
        }

        let pairs: Vec<(String, Script)> = wallets
            .iter()
            .zip(scripts.into_iter())
            .map(|(w, s)| (w.address.clone(), s))
            .collect();
        let act = wallet_activity(&chain, &pairs);
        assert_eq!(act.len(), 3);
        assert_eq!(act[0].wallet_address.as_deref(), Some(wallets[11].address.as_str()));
        assert_eq!(act[2].wallet_address.as_deref(), Some(wallets[3].address.as_str()));
    }
}
