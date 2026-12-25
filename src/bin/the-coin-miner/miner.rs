//! High-speed multi-threaded SHA-256d midstate CPU miner with real-time hashrate sampling,
//! rolling sparkline history, and background stale-tip detection.

use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use the_coin::block::{current_unix_timestamp, Block, BlockHeader};
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, format_coins, Network, MAX_FUTURE_BLOCK_TIME_SECS};
use the_coin::crypto::Hash256;
use the_coin::difficulty::{bits_to_target, U256};
use the_coin::merkle::compute_witness_commitment;
use the_coin::network::{
    absorb_transactions, broadcast_block, connect_with_timeout, fetch_peer_mempool,
    fetch_peer_tip, read_message, send_message, sync_from_peer, verified_network_headers_work, P2pMessage,
};
use the_coin::storage::{Storage, StorageError};
use the_coin::transaction::Transaction;

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub ts: u64,
    pub level: &'static str,
    pub message: String,
}

pub struct MinerState {
    pub running: Arc<AtomicBool>,
    pub active_session: Arc<AtomicU64>,
    pub current_stop_flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    pub threads: Arc<AtomicU64>,
    pub max_threads: usize,
    pub hashes_total: Arc<AtomicU64>,
    pub hashrate_hps: Arc<AtomicU64>,
    pub peak_hashrate_hps: Arc<AtomicU64>,
    pub blocks_found: Arc<AtomicU64>,
    pub reward_earned_units: Arc<AtomicU64>,
    pub current_target_height: Arc<AtomicU64>,
    pub payout_address: Arc<Mutex<String>>,
    pub hashrate_history: Arc<Mutex<VecDeque<u64>>>,
    pub logs: Arc<Mutex<VecDeque<LogEntry>>>,
}

impl MinerState {
    pub fn new() -> Self {
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).clamp(1, 16) as u64;
        Self {
            running: Arc::new(AtomicBool::new(false)),
            active_session: Arc::new(AtomicU64::new(0)),
            current_stop_flag: Arc::new(Mutex::new(None)),
            threads: Arc::new(AtomicU64::new(default_threads)),
            max_threads,
            hashes_total: Arc::new(AtomicU64::new(0)),
            hashrate_hps: Arc::new(AtomicU64::new(0)),
            peak_hashrate_hps: Arc::new(AtomicU64::new(0)),
            blocks_found: Arc::new(AtomicU64::new(0)),
            reward_earned_units: Arc::new(AtomicU64::new(0)),
            current_target_height: Arc::new(AtomicU64::new(0)),
            payout_address: Arc::new(Mutex::new(String::new())),
            hashrate_history: Arc::new(Mutex::new(VecDeque::with_capacity(64))),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(150))),
        }
    }

    pub fn log(&self, level: &'static str, msg: impl Into<String>) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut logs = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        if logs.len() >= 140 {
            logs.pop_front();
        }
        logs.push_back(LogEntry {
            ts,
            level,
            message: msg.into(),
        });
    }

    pub fn push_hashrate_sample(&self, hps: u64) {
        self.hashrate_hps.store(hps, Ordering::Relaxed);
        let prev_peak = self.peak_hashrate_hps.load(Ordering::Relaxed);
        if hps > prev_peak {
            self.peak_hashrate_hps.store(hps, Ordering::Relaxed);
        }
        let mut hist = self.hashrate_history.lock().unwrap_or_else(|e| e.into_inner());
        if hist.len() >= 60 {
            hist.pop_front();
        }
        hist.push_back(hps);
    }

    /// Atomically start a new mining session with a monotonic `session_id` and dedicated `stop_flag`.
    /// Returns `None` if a session is already marked running.
    pub fn start_session(&self) -> Option<(u64, Arc<AtomicBool>)> {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if self.running.load(Ordering::SeqCst) {
            return None;
        }
        let session_id = self.active_session.fetch_add(1, Ordering::SeqCst) + 1;
        let stop_flag = Arc::new(AtomicBool::new(false));
        *guard = Some(Arc::clone(&stop_flag));
        self.running.store(true, Ordering::SeqCst);
        Some((session_id, stop_flag))
    }

    /// Cancel only the currently active mining session (if any).
    pub fn stop_session(&self) {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = guard.take() {
            flag.store(true, Ordering::SeqCst);
        }
        self.running.store(false, Ordering::SeqCst);
        self.hashrate_hps.store(0, Ordering::Relaxed);
    }

    /// Called when a mining loop exits. Clears `running` ONLY if no newer session has started.
    pub fn finish_session(&self, session_id: u64) {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if self.active_session.load(Ordering::SeqCst) == session_id {
            *guard = None;
            self.running.store(false, Ordering::SeqCst);
            self.hashrate_hps.store(0, Ordering::Relaxed);
        }
    }
}

/// Fast zero-allocation SHA-256d check using precomputed 64-byte midstate.
///
/// Header layout (88 bytes total):
///   [0..4]   version (u32 LE)
///   [4..36]  prev_block_hash (32 bytes)
///   [36..68] merkle_root (32 bytes)
///   [68..76] timestamp (u64 LE)
///   [76..80] bits (u32 LE)
///   [80..88] nonce (u64 LE)
///
/// Bytes [0..64] are constant across all nonces & timestamps for a candidate block,
/// so we hash them once into `midstate` and clone only the 32-byte SHA-256 state per nonce.
#[inline(always)]
fn build_header_prefix_and_tail(hdr: &BlockHeader) -> (Sha256, [u8; 24]) {
    let mut first64 = [0u8; 64];
    first64[0..4].copy_from_slice(&hdr.version.to_le_bytes());
    first64[4..36].copy_from_slice(&hdr.prev_block_hash);
    first64[36..64].copy_from_slice(&hdr.merkle_root[0..28]);

    let mut midstate = Sha256::new();
    midstate.update(first64);

    let mut tail = [0u8; 24];
    tail[0..4].copy_from_slice(&hdr.merkle_root[28..32]);
    tail[4..12].copy_from_slice(&hdr.timestamp.to_le_bytes());
    tail[12..16].copy_from_slice(&hdr.bits.to_le_bytes());
    tail[16..24].copy_from_slice(&hdr.nonce.to_le_bytes());

    (midstate, tail)
}

#[inline(always)]
fn hash_meets_u256_target(hash: &[u8; 32], target: &U256) -> bool {
    let w0 = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    if w0 != target.0[0] {
        return w0 < target.0[0];
    }
    let w1 = u64::from_be_bytes([
        hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
    ]);
    if w1 != target.0[1] {
        return w1 < target.0[1];
    }
    let w2 = u64::from_be_bytes([
        hash[16], hash[17], hash[18], hash[19], hash[20], hash[21], hash[22], hash[23],
    ]);
    if w2 != target.0[2] {
        return w2 < target.0[2];
    }
    let w3 = u64::from_be_bytes([
        hash[24], hash[25], hash[26], hash[27], hash[28], hash[29], hash[30], hash[31],
    ]);
    w3 <= target.0[3]
}

/// Lightweight check whether the peer has strictly more cumulative work than our current chain.
/// Uses compact `GetTip` (~100 bytes) first, falling back to verified `GetHeaders` for older peers.
fn peer_has_heavier_tip(peer_addr: &str, network: Network, local_work: U256) -> bool {
    if let Ok(tip) = fetch_peer_tip(peer_addr, network) {
        return tip.work > local_work;
    }
    let Ok(mut stream) = connect_with_timeout(peer_addr, Duration::from_secs(3)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    if send_message(&mut stream, &P2pMessage::GetHeaders { from_height: 0 }, network).is_err() {
        return false;
    }
    match read_message(&mut stream, network) {
        Ok(P2pMessage::Headers(headers)) => verified_network_headers_work(&headers, network)
            .map(|peer_work| peer_work > local_work)
            .unwrap_or(false),
        _ => false,
    }
}

/// Capture a chain snapshot for off-lock peer I/O. Its mempool is deliberately
/// empty: if the peer supplies a verified replacement branch, sync_from_peer
/// itself requeues displaced confirmed transactions. The live mempool is
/// authoritative and will be re-admitted under the lock immediately before commit.
pub(crate) fn capture_peer_sync(chain: &Blockchain) -> Result<(Hash256, Blockchain), String> {
    let start_tip = chain.tip().map_err(|e| e.to_string())?.hash();
    let mut candidate = chain.clone();
    candidate.mempool = Default::default();
    Ok((start_tip, candidate))
}

#[derive(Debug)]
pub(crate) struct PeerSyncOutcome {
    pub chain_updated: bool,
    pub stale_snapshot: bool,
    pub mempool_added: usize,
    pub height: u64,
}

/// Candidate must be the snapshot from capture_peer_sync after the normal
/// consensus-validating sync_from_peer. Never overwrite an intervening local
/// tip or a newer mempool snapshot. Hold the chain lock through persistence.
fn apply_peer_sync_with(
    current: &mut Blockchain,
    start_tip: Hash256,
    mut candidate: Blockchain,
    peer_updated: bool,
    mut remote_txs: Vec<Transaction>,
    commit: impl FnOnce(&Blockchain, bool) -> Result<(), String>,
) -> Result<PeerSyncOutcome, String> {
    let current_tip = current.tip().map_err(|e| e.to_string())?.hash();
    let stale = peer_updated && current_tip != start_tip;
    if peer_updated
        && (candidate.network != current.network
            || candidate.blocks.first().map(Block::hash) != current.blocks.first().map(Block::hash))
    {
        return Err("peer sync candidate belongs to a different chain".into());
    }
    let adopt = peer_updated && !stale && candidate.total_chainwork() > current.total_chainwork();
    let added = if adopt {
        // Candidate contains only the legitimate displaced transactions from its
        // original chain. Reconcile all current pending transactions, including
        // compatible sends/RBF admitted while peer I/O was off-lock.
        let _ = absorb_transactions(&mut candidate, current.mempool.transactions());
        let added = absorb_transactions(&mut candidate, remote_txs);
        // Durable commit first. A failed write leaves *current wholly unchanged.
        commit(&candidate, true)?;
        *current = candidate;
        added
    } else {
        drop(candidate);
        remote_txs.retain(|tx| !current.mempool.entries.contains_key(&tx.txid()));
        if remote_txs.is_empty() {
            0
        } else {
            // Bulk reconciliation only; bounded prior pool is retained for exact
            // rollback. No intermediate state becomes visible outside the lock.
            let previous = current.mempool.clone();
            let added = absorb_transactions(current, remote_txs);
            if added == 0 {
                current.mempool = previous;
            } else if let Err(e) = commit(current, false) {
                current.mempool = previous;
                return Err(e);
            }
            added
        }
    };
    Ok(PeerSyncOutcome {
        chain_updated: adopt,
        stale_snapshot: stale,
        mempool_added: added,
        height: current.height(),
    })
}

pub(crate) fn commit_peer_sync(
    current: &mut Blockchain,
    start_tip: Hash256,
    candidate: Blockchain,
    peer_updated: bool,
    remote_txs: Vec<Transaction>,
    storage: &Storage,
) -> Result<PeerSyncOutcome, String> {
    apply_peer_sync_with(current, start_tip, candidate, peer_updated, remote_txs, |c, chain_changed| {
        let saved = if chain_changed { storage.save_chain(c) } else { storage.save_mempool(c) };
        saved.map_err(|e| format!("Failed to persist peer sync: {e}"))
    })
}

pub fn run_miner_loop(
    network: Network,
    peer: Option<String>,
    storage: Storage,
    chain: Arc<Mutex<Blockchain>>,
    miner: Arc<MinerState>,
    peer_connected: Arc<AtomicBool>,
    session_id: u64,
    stop_flag: Arc<AtomicBool>,
) {
    // Spawn a real-time 500ms hashrate sampler tied strictly to this session's stop_flag.
    let sampler_stop = Arc::clone(&stop_flag);
    let sampler_miner = Arc::clone(&miner);
    let sampler_handle = thread::spawn(move || {
        let mut last_hashes = sampler_miner.hashes_total.load(Ordering::Relaxed);
        let mut last_time = Instant::now();
        while !sampler_stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(500));
            if sampler_stop.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            let cur_hashes = sampler_miner.hashes_total.load(Ordering::Relaxed);
            let dt = now.duration_since(last_time).as_secs_f64();
            if dt > 0.05 {
                let delta = cur_hashes.saturating_sub(last_hashes);
                let hps = (delta as f64 / dt) as u64;
                sampler_miner.push_hashrate_sample(hps);
                last_hashes = cur_hashes;
                last_time = now;
            }
        }
        if sampler_miner.active_session.load(Ordering::SeqCst) == session_id {
            sampler_miner.hashrate_hps.store(0, Ordering::Relaxed);
        }
    });

    while !stop_flag.load(Ordering::Relaxed) {
        let threads = miner
            .threads
            .load(Ordering::Relaxed)
            .clamp(1, miner.max_threads as u64) as usize;
        let payout = miner.payout_address.lock().unwrap_or_else(|e| e.into_inner()).clone();

        // 1. Sync with seed peer WITHOUT holding the chain mutex across network I/O.
        if let Some(ref p) = peer {
            let snapshot = {
                let current = chain.lock().unwrap_or_else(|e| e.into_inner());
                capture_peer_sync(&current)
            };
            let (start_tip, mut working_copy) = match snapshot {
                Ok(snapshot) => snapshot,
                Err(e) => {
                    miner.log("err", format!("Cannot prepare peer sync: {e}"));
                    break;
                }
            };
            let updated = match sync_from_peer(p, &mut working_copy) {
                Ok(updated) => {
                    peer_connected.store(true, Ordering::Relaxed);
                    updated
                }
                Err(e) => {
                    peer_connected.store(false, Ordering::Relaxed);
                    miner.log("warn", format!("Peer sync warning ({p}): {e}"));
                    false
                }
            };
            let remote_txs = fetch_peer_mempool(p, network).unwrap_or_default();
            let result = {
                let mut guard = chain.lock().unwrap_or_else(|e| e.into_inner());
                commit_peer_sync(&mut guard, start_tip, working_copy, updated, remote_txs, &storage)
            };
            match result {
                Ok(result) => {
                    if result.chain_updated {
                        miner.log("sync", format!("Synced newer tip #{} from {p}", result.height));
                    } else if result.stale_snapshot {
                        miner.log("sync", "Local tip changed during peer sync; retained current chain.");
                    }
                    if result.mempool_added > 0 {
                        miner.log("sync", format!("Pulled {} pending tx(s) from {p} mempool", result.mempool_added));
                    }
                }
                Err(e) => {
                    miner.log("warn", format!("{e}; stopping mining until local persistence is available."));
                    break;
                }
            }
        }

        let (template, coinbase_reward, local_work) = {
            let guard = chain.lock().unwrap_or_else(|e| e.into_inner());

            let Ok(tip) = guard.tip() else {
                miner.log("err", "Blockchain has no tip — stopping miner.");
                break;
            };
            let height = tip.height + 1;
            let prev_hash = tip.hash();
            let bits = guard.next_bits();
            let min_ts = Blockchain::median_time_past(&guard.blocks).saturating_add(1);
            let (included_txs, total_fees) =
                guard.mempool.select_for_block(&guard.utxo_set, height, network);
            let subsidy = block_subsidy(height, network.params().halving_interval);
            let reward = subsidy.saturating_add(total_fees);
            let has_segwit = included_txs.iter().any(Transaction::has_witness);

            let witness_commitment = if has_segwit {
                let Ok(dummy_cb) = Transaction::new_coinbase(
                    &payout,
                    reward,
                    height,
                    &format!("TheCoinMiner #{height}"),
                    Some([0u8; 32]),
                    network,
                ) else {
                    miner.log("err", "Failed to build witness coinbase template.");
                    break;
                };
                let mut tmp = Vec::with_capacity(included_txs.len() + 1);
                tmp.push(dummy_cb);
                tmp.extend(included_txs.iter().cloned());
                Some(compute_witness_commitment(&tmp))
            } else {
                None
            };

            let Ok(coinbase) = Transaction::new_coinbase(
                &payout,
                reward,
                height,
                &format!("TheCoinMiner #{height}"),
                witness_commitment,
                network,
            ) else {
                miner.log("err", "Failed to build coinbase transaction for payout address.");
                break;
            };

            let mut all_txs = Vec::with_capacity(included_txs.len() + 1);
            all_txs.push(coinbase);
            all_txs.extend(included_txs);

            let blk = Block::new(height, prev_hash, all_txs, bits, min_ts);
            let work = guard.total_chainwork();
            (blk, reward, work)
        };

        miner
            .current_target_height
            .store(template.height, Ordering::Relaxed);

        let started = Instant::now();
        let round_done = Arc::new(AtomicBool::new(false));
        let stale_tip = Arc::new(AtomicBool::new(false));
        let round_hashes = Arc::new(AtomicU64::new(0));
        let winner = Arc::new(Mutex::new(None::<BlockHeader>));

        // 2. Background stale-tip watcher so we never waste hashes on an outdated block height.
        let watcher_handle = if let Some(p_watch) = peer.clone() {
            let w_stop = Arc::clone(&stop_flag);
            let w_done = Arc::clone(&round_done);
            let w_stale = Arc::clone(&stale_tip);
            let w_connected = Arc::clone(&peer_connected);
            Some(thread::spawn(move || {
                let mut elapsed_ms = 0u64;
                while !w_stop.load(Ordering::Relaxed) && !w_done.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(250));
                    elapsed_ms += 250;
                    if elapsed_ms >= 3000 {
                        elapsed_ms = 0;
                        if peer_has_heavier_tip(&p_watch, network, local_work) {
                            w_connected.store(true, Ordering::Relaxed);
                            w_stale.store(true, Ordering::SeqCst);
                            w_done.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }))
        } else {
            None
        };

        // 3. Precompute SHA-256 midstate & 256-bit target once for this round.
        let (midstate, base_tail) = build_header_prefix_and_tail(&template.header);
        let target = bits_to_target(template.header.bits);
        let base_header = template.header.clone();

        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let midstate = midstate.clone();
            let mut tail = base_tail;
            let mut hdr = base_header.clone();
            let mut nonce = tid as u64;
            let stride = threads as u64;

            let worker_stop = Arc::clone(&stop_flag);
            let round_done = Arc::clone(&round_done);
            let round_hashes = Arc::clone(&round_hashes);
            let total_hashes = Arc::clone(&miner.hashes_total);
            let winner = Arc::clone(&winner);

            handles.push(thread::spawn(move || {
                const HASH_BATCH_SIZE: u64 = 4096;
                let mut last_ts_refresh = Instant::now();
                'outer: while !worker_stop.load(Ordering::Relaxed)
                    && !round_done.load(Ordering::Relaxed)
                {
                    let mut done_in_batch: u64 = 0;
                    for _ in 0..HASH_BATCH_SIZE {
                        tail[16..24].copy_from_slice(&nonce.to_le_bytes());

                        let mut h1 = midstate.clone();
                        h1.update(tail);
                        let first = h1.finalize();
                        let second = Sha256::digest(first);
                        let hash_bytes: [u8; 32] = second.into();

                        done_in_batch += 1;
                        if hash_meets_u256_target(&hash_bytes, &target) {
                            hdr.nonce = nonce;
                            // Double-check against canonical header hash before declaring victory.
                            if hdr.has_valid_pow() && !round_done.swap(true, Ordering::SeqCst) {
                                *winner.lock().unwrap_or_else(|e| e.into_inner()) = Some(hdr);
                            }
                            round_hashes.fetch_add(done_in_batch, Ordering::Relaxed);
                            total_hashes.fetch_add(done_in_batch, Ordering::Relaxed);
                            break 'outer;
                        }

                        let (next_nonce, wrapped) = nonce.overflowing_add(stride);
                        nonce = next_nonce;
                        if wrapped {
                            let now = current_unix_timestamp();
                            let max_ts =
                                now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS.saturating_sub(60));
                            hdr.timestamp = now.max(hdr.timestamp.saturating_add(1)).min(max_ts);
                            tail[4..12].copy_from_slice(&hdr.timestamp.to_le_bytes());
                            last_ts_refresh = Instant::now();
                        }
                    }

                    round_hashes.fetch_add(done_in_batch, Ordering::Relaxed);
                    total_hashes.fetch_add(done_in_batch, Ordering::Relaxed);

                    if last_ts_refresh.elapsed() >= Duration::from_secs(15) {
                        let now = current_unix_timestamp();
                        let max_ts =
                            now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS.saturating_sub(60));
                        let new_ts = now.max(hdr.timestamp).min(max_ts);
                        if new_ts != hdr.timestamp {
                            hdr.timestamp = new_ts;
                            tail[4..12].copy_from_slice(&hdr.timestamp.to_le_bytes());
                        }
                        last_ts_refresh = Instant::now();
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }
        round_done.store(true, Ordering::SeqCst);
        if let Some(wh) = watcher_handle {
            let _ = wh.join();
        }

        if stale_tip.load(Ordering::Relaxed) {
            miner.log(
                "sync",
                format!(
                    "Network moved ahead of height #{} — switching to new tip",
                    template.height
                ),
            );
            continue;
        }

        let Some(winning_hdr) = winner.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            break; // Stopped cleanly by user
        };

        let mut mined_block = template;
        mined_block.header = winning_hdr;
        let elapsed = started.elapsed().as_secs_f64().max(1e-4);
        let rh = round_hashes.load(Ordering::Relaxed);

        // 4. Append locally, save to redb, and broadcast to public Mainnet seed.
        let append_ok = {
            let mut guard = chain.lock().unwrap_or_else(|e| e.into_inner());
            match guard.append_block_persisted(mined_block.clone(), |c| storage.save_chain(c)) {
                Ok(()) => true,
                Err(StorageError::Chain(e)) => {
                    miner.log(
                        "warn",
                        format!("Block #{} became stale before append: {e}", mined_block.height),
                    );
                    false
                }
                Err(e) => {
                    // The reversible append helper already restored the previous
                    // in-memory UTXOs, tip and pending pool. No risky reload is
                    // required when the filesystem itself is unavailable.
                    miner.log("warn", format!("Mined block was not persisted: {e}; stopping mining"));
                    stop_flag.store(true, Ordering::SeqCst);
                    false
                }
            }
        };

        if append_ok {
            let mut acknowledged_by_peer = false;
            let peer_msg = match peer.as_deref() {
                Some(p) => match broadcast_block(p, &mined_block, network) {
                    Ok(ack) => {
                        peer_connected.store(true, Ordering::Relaxed);
                        acknowledged_by_peer = true;
                        format!("peer acknowledged -> {p}: {ack}")
                    }
                    Err(e) => {
                        peer_connected.store(false, Ordering::Relaxed);
                        miner.log(
                            "warn",
                            format!(
                                "Block #{} broadcast to {p} failed: {e}",
                                mined_block.height
                            ),
                        );
                        format!("broadcast err: {e}")
                    }
                },
                None => "saved locally".into(),
            };

            miner.blocks_found.fetch_add(1, Ordering::Relaxed);
            miner.reward_earned_units.fetch_add(coinbase_reward, Ordering::Relaxed);

            miner.log(
                if acknowledged_by_peer || peer.is_none() { "mined" } else { "warn" },
                format!(
                    "BLOCK SAVED LOCALLY #{} ({}...) | {} hashes in {:.2}s ({:.1} kH/s) | Candidate subsidy +{} | {}",
                    mined_block.height,
                    &mined_block.hash_hex()[..14],
                    rh,
                    elapsed,
                    (rh as f64 / elapsed) / 1000.0,
                    format_coins(coinbase_reward),
                    peer_msg
                ),
            );
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    let _ = sampler_handle.join();
    miner.finish_session(session_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use the_coin::difficulty::hash_meets_target;

    fn peer_sync_fixture() -> (Blockchain, the_coin::wallet::Wallet, the_coin::wallet::Wallet) {
        use the_coin::crypto::AddressType;
        use the_coin::wallet::Wallet;
        let net = Network::Regtest;
        let owner = Wallet::generate(None, AddressType::Segwit, net);
        let recipient = Wallet::generate(None, AddressType::Segwit, net);
        let mut chain = Blockchain::init_canonical_genesis(net);
        for _ in 0..3 {
            chain.mine_block(&owner.address).unwrap();
        }
        (chain, owner, recipient)
    }

    fn pending_witness_ids(chain: &Blockchain) -> std::collections::BTreeSet<Hash256> {
        chain.mempool.entries.values().map(|entry| entry.tx.wtxid()).collect()
    }

    #[test]
    fn synced_branch_preserves_pending_admitted_during_peer_io() {
        let (mut current, owner, recipient) = peer_sync_fixture();
        let old_pending = current.create_and_queue_tx(&owner, &recipient.address, 50_000, 3_000, true, 0, None).unwrap();
        let (start_tip, mut candidate) = capture_peer_sync(&current).unwrap();
        assert!(candidate.mempool.is_empty());
        // The authoritative local pool may have changed while peer I/O was
        // outstanding: never resurrect a discarded snapshot transaction.
        current.mempool = Default::default();
        let new_pending = current.create_and_queue_tx(&owner, &recipient.address, 70_000, 3_000, true, 0, None).unwrap();
        candidate.mine_block(&owner.address).unwrap();
        let expected = pending_witness_ids(&current);
        assert!(expected.contains(&new_pending.wtxid()));
        assert!(!expected.contains(&old_pending.wtxid()));
        let result = apply_peer_sync_with(&mut current, start_tip, candidate, true, vec![], |staged, block_changed| {
            assert!(block_changed);
            assert_eq!(pending_witness_ids(staged), expected);
            Ok(())
        }).unwrap();
        assert!(result.chain_updated);
        assert_eq!(result.height, 4);
        assert_eq!(pending_witness_ids(&current), expected);
    }

    #[test]
    fn peer_sync_write_failure_leaves_chain_and_mempool_unchanged() {
        let (mut current, owner, recipient) = peer_sync_fixture();
        let (start_tip, mut candidate) = capture_peer_sync(&current).unwrap();
        candidate.mine_block(&owner.address).unwrap();
        let local = current.create_and_queue_tx(&owner, &recipient.address, 50_000, 3_000, true, 0, None).unwrap();
        let before_utxos = current.utxo_set.clone();
        let before_pool = pending_witness_ids(&current);
        let result = apply_peer_sync_with(&mut current, start_tip, candidate, true, vec![], |staged, block_changed| {
            assert!(block_changed);
            assert!(staged.mempool.entries.contains_key(&local.txid()));
            Err("injected local storage failure".to_owned())
        });
        assert!(result.is_err());
        assert_eq!(current.tip().unwrap().hash(), start_tip);
        assert_eq!(current.utxo_set, before_utxos);
        assert_eq!(pending_witness_ids(&current), before_pool);

        // Create another legitimate pending payment spending a different
        // confirmed fixture output in a clone of this exact chain.
        let (_, candidate) = capture_peer_sync(&current).unwrap();
        let mut remote_chain = current.clone();
        let remote = remote_chain.create_and_queue_tx(&owner, &recipient.address, 90_000, 3_000, true, 0, None).unwrap();
        let result = apply_peer_sync_with(&mut current, start_tip, candidate, false, vec![remote.clone()], |staged, block_changed| {
            assert!(!block_changed);
            assert!(staged.mempool.entries.contains_key(&remote.txid()));
            Err("injected mempool storage failure".to_owned())
        });
        assert!(result.is_err());
        assert_eq!(current.tip().unwrap().hash(), start_tip);
        assert_eq!(current.utxo_set, before_utxos);
        assert_eq!(pending_witness_ids(&current), before_pool);
    }

    #[test]
    fn intervening_local_tip_rejects_stale_sync_adoption() {
        let (mut current, owner, _recipient) = peer_sync_fixture();
        let (start_tip, mut candidate) = capture_peer_sync(&current).unwrap();
        candidate.mine_block(&owner.address).unwrap();
        candidate.mine_block(&owner.address).unwrap();
        current.mine_block(&owner.address).unwrap();
        let newer_local = current.tip().unwrap().hash();
        assert_ne!(newer_local, start_tip);
        let result = apply_peer_sync_with(&mut current, start_tip, candidate, true, vec![], |_, _| {
            panic!("must not commit a stale snapshot without new pending transactions")
        }).unwrap();
        assert!(!result.chain_updated && result.stale_snapshot);
        assert_eq!(current.tip().unwrap().hash(), newer_local);
    }

    #[test]
    fn midstate_hash_matches_canonical_block_header_hash() {
        let mut hdr = BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: [0xAB; 32],
            merkle_root: [0x42; 32],
            timestamp: 1_700_000_123,
            bits: 0x1f00_ffff,
            nonce: 0,
        };
        let (midstate, mut tail) = build_header_prefix_and_tail(&hdr);
        let target = bits_to_target(hdr.bits);

        for nonce in [0u64, 1, 7, 42_000, u64::MAX - 1, 0x0123_4567_89ab_cdef] {
            hdr.nonce = nonce;
            tail[16..24].copy_from_slice(&nonce.to_le_bytes());

            let mut h1 = midstate.clone();
            h1.update(tail);
            let first = h1.finalize();
            let second: [u8; 32] = Sha256::digest(first).into();

            assert_eq!(second, hdr.hash(), "midstate mismatch for nonce {nonce}");
            assert_eq!(
                hash_meets_u256_target(&second, &target),
                hash_meets_target(&second, hdr.bits)
            );
        }
    }

    #[test]
    fn rapid_stop_start_session_isolation_prevents_stale_loop_clearing_running() {
        let state = MinerState::new();
        let (s1, stop1) = state.start_session().expect("session 1 starts");
        assert!(state.running.load(Ordering::SeqCst));
        assert!(!stop1.load(Ordering::SeqCst));
        assert!(state.start_session().is_none(), "double start rejected");

        // Stop session 1 and immediately start session 2 before session 1's loop finishes exiting.
        state.stop_session();
        assert!(stop1.load(Ordering::SeqCst));
        assert!(!state.running.load(Ordering::SeqCst));

        let (s2, stop2) = state.start_session().expect("session 2 starts");
        assert!(s2 > s1);
        assert!(state.running.load(Ordering::SeqCst));
        assert!(!stop2.load(Ordering::SeqCst));

        // Exiting session 1 calls finish_session(s1) — must NOT clear running or stop session 2!
        state.finish_session(s1);
        assert!(state.running.load(Ordering::SeqCst));
        assert!(!stop2.load(Ordering::SeqCst));

        // Finishing session 2 cleanly clears running.
        state.finish_session(s2);
        assert!(!state.running.load(Ordering::SeqCst));
    }
}

