//! The Coin Studio (`the-coin-wallet`) — Dedicated Local Non-Custodial Wallet & Multi-Threaded CPU Miner App.
//!
//! Security model:
//! - Strictly bound to 127.0.0.1 (never exposed to LAN or internet).
//! - Protected by a random 256-bit per-session Bearer auth token (prevents CSRF / cross-origin access).
//! - Supports ChaCha20-Poly1305 passphrase encryption (Lock / Unlock) for wallets on disk.
//! - Mines blocks locally across N CPU threads and automatically broadcasts them to the live Mainnet seed node.

use clap::Parser;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use the_coin::block::{Block, BlockHeader};
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, format_coins, parse_coins, Network};
use the_coin::crypto::{is_valid_address, AddressType};
use the_coin::difficulty::{difficulty_ratio, hash_meets_target};
use the_coin::merkle::compute_witness_commitment;
use the_coin::network::{broadcast_block, broadcast_tx, sync_from_peer};
use the_coin::script::Script;
use the_coin::storage::Storage;
use the_coin::transaction::Transaction;

const APP_HTML: &str = include_str!("studio.html");

#[derive(Parser)]
#[command(
    name = "the-coin-wallet",
    version,
    about = "The Coin Studio — Personal Desktop Wallet & Multi-Threaded Mainnet CPU Miner"
)]
struct Cli {
    /// Network to connect to: mainnet (default), testnet, or regtest.
    #[arg(long, default_value = "mainnet")]
    network: String,

    /// Local data directory for chain.redb and wallets.json.
    #[arg(long, default_value = ".the-coin-mainnet")]
    data_dir: PathBuf,

    /// Local port to bind the desktop app UI on 127.0.0.1.
    #[arg(long, default_value_t = 9090)]
    port: u16,

    /// Optional custom P2P peer override (defaults to the network's public seed node).
    #[arg(long)]
    peer: Option<String>,
}

struct MinerState {
    running: Arc<AtomicBool>,
    threads: Arc<AtomicU64>,
    hashes_total: Arc<AtomicU64>,
    hashrate_hps: Arc<AtomicU64>,
    blocks_found: Arc<AtomicU64>,
    payout_address: Arc<Mutex<String>>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl MinerState {
    fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            threads: Arc::new(AtomicU64::new(4)),
            hashes_total: Arc::new(AtomicU64::new(0)),
            hashrate_hps: Arc::new(AtomicU64::new(0)),
            blocks_found: Arc::new(AtomicU64::new(0)),
            payout_address: Arc::new(Mutex::new(String::new())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(120))),
        }
    }

    fn log(&self, msg: impl Into<String>) {
        let mut logs = self.logs.lock().unwrap();
        if logs.len() >= 100 {
            logs.pop_front();
        }
        logs.push_back(msg.into());
    }
}

struct AppContext {
    network: Network,
    storage: Storage,
    peer: Option<String>,
    auth_token: String,
    passphrase: Mutex<Option<String>>,
    chain_lock: Mutex<()>,
    miner: MinerState,
}

#[derive(Deserialize)]
struct NewWalletReq {
    name: Option<String>,
    #[serde(default = "default_segwit")]
    r#type: String,
}
fn default_segwit() -> String {
    "segwit".into()
}

#[derive(Deserialize)]
struct ImportKeyReq {
    private_key_hex: String,
    name: Option<String>,
    #[serde(default = "default_segwit")]
    r#type: String,
}

#[derive(Deserialize)]
struct PassphraseReq {
    passphrase: String,
}

#[derive(Deserialize)]
struct StartMinerReq {
    to: String,
    threads: usize,
}

#[derive(Deserialize)]
struct SendReq {
    from: String,
    to: String,
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
}
fn default_fee() -> String {
    "0.001".into()
}
fn default_true() -> bool {
    true
}

fn main() {
    let cli = Cli::parse();
    let network = Network::parse(&cli.network).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });
    let storage = Storage::new(&cli.data_dir);

    // Initialize canonical Genesis Block on first run so the user is instantly ready to sync & mine.
    if !storage.chain_exists() {
        let chain = Blockchain::init_canonical_genesis(network);
        storage.save_chain(&chain).expect("failed to initialize redb chain");
    }

    let peer = cli.peer.or_else(|| {
        network
            .params()
            .default_seeds
            .first()
            .map(|s| (*s).to_string())
    });

    // Generate a 256-bit per-session secret token so no external site can call local APIs.
    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let auth_token = hex::encode(token_bytes);

    let ctx = Arc::new(AppContext {
        network,
        storage,
        peer: peer.clone(),
        auth_token: auth_token.clone(),
        passphrase: Mutex::new(None),
        chain_lock: Mutex::new(()),
        miner: MinerState::new(),
    });

    // Initial background sync with public Mainnet seed.
    if let Some(ref p) = peer {
        let _lock = ctx.chain_lock.lock().unwrap();
        if let Ok(mut chain) = ctx.storage.load_chain() {
            match sync_from_peer(p, &mut chain) {
                Ok(true) => {
                    let _ = ctx.storage.save_chain(&chain);
                    ctx.miner.log(format!("Synced with seed {p} -> height #{}", chain.height()));
                }
                Ok(false) => {
                    ctx.miner.log(format!("Connected to seed {p} (height #{})", chain.height()));
                }
                Err(e) => {
                    ctx.miner.log(format!("Seed {p} unreachable on startup: {e}"));
                }
            }
        }
    }

    let bind_addr = format!("127.0.0.1:{}", cli.port);
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {bind_addr}: {e}");
        std::process::exit(1);
    });

    let launch_url = format!("http://{bind_addr}/?token={auth_token}");
    println!("================================================================");
    println!("  The Coin Studio — Personal Wallet & CPU Miner ({network:?})");
    println!("  Open in browser: {launch_url}");
    if let Some(ref p) = peer {
        println!("  Public Seed Peer: {p}");
    }
    println!("  Storage: {} (redb ACID B-tree)", cli.data_dir.display());
    println!("================================================================");

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { continue };
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || handle_http(&mut stream, &ctx));
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<(String, String)>, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 65536 {
                    return None;
                }
            }
        }
    };
    let headers_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = headers_str.lines();
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("GET").to_string();
    let raw_path = first.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_length = vt.parse().unwrap_or(0).min(1_048_576);
            } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                expect_continue = true;
            }
            headers.push((kl, vt));
        }
    }
    if expect_continue && raw.len() - header_end < content_length {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }
    while raw.len() - header_end < content_length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&raw[header_end..raw.len().min(header_end + content_length)])
        .into_owned();
    Some((method, path, headers, body))
}

fn handle_http(stream: &mut TcpStream, ctx: &Arc<AppContext>) {
    let Some((method, path, headers, body)) = read_request(stream) else {
        return;
    };

    if method == "GET" && (path == "/" || path == "/index.html") {
        send_http(stream, "200 OK", "text/html; charset=utf-8", APP_HTML);
        return;
    }

    // All /api/* routes require our per-session random Bearer token!
    let expected_auth = format!("Bearer {}", ctx.auth_token);
    let authed = headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == &expected_auth);
    if !authed {
        send_json(
            stream,
            "401 Unauthorized",
            &json!({ "error": "Missing or invalid session token — open the launch URL printed in terminal" }),
        );
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/api/state") => send_json(stream, "200 OK", &build_state(ctx)),
        ("POST", "/api/sync") => {
            let Some(ref peer) = ctx.peer else {
                send_json(stream, "400 Bad Request", &json!({ "error": "No seed peer configured" }));
                return;
            };
            let _lock = ctx.chain_lock.lock().unwrap();
            match ctx.storage.load_chain() {
                Ok(mut chain) => match sync_from_peer(peer, &mut chain) {
                    Ok(updated) => {
                        if updated {
                            let _ = ctx.storage.save_chain(&chain);
                        }
                        let msg = if updated {
                            format!("Synced new blocks from {peer} -> height #{}", chain.height())
                        } else {
                            format!("Already up to date with {peer} (height #{})", chain.height())
                        };
                        ctx.miner.log(msg.clone());
                        send_json(stream, "200 OK", &json!({ "updated": updated, "height": chain.height(), "message": msg }));
                    }
                    Err(e) => send_json(stream, "502 Bad Gateway", &json!({ "error": e })),
                },
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/unlock") => {
            let Ok(req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            match ctx.storage.load_wallets(Some(&req.passphrase)) {
                Ok(_) => {
                    *ctx.passphrase.lock().unwrap() = Some(req.passphrase);
                    send_json(stream, "200 OK", &json!({ "unlocked": true }));
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/encrypt") => {
            let Ok(req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.len() < 8 {
                send_json(stream, "400 Bad Request", &json!({ "error": "Passphrase must be at least 8 characters" }));
                return;
            }
            let cur_pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(cur_pass.as_deref()) {
                Ok(store) => match ctx.storage.save_wallets(&store, Some(&req.passphrase)) {
                    Ok(()) => {
                        *ctx.passphrase.lock().unwrap() = Some(req.passphrase);
                        send_json(stream, "200 OK", &json!({ "encrypted": true }));
                    }
                    Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/init-hd") => {
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    if let Some(ref existing) = store.hd_mnemonic {
                        send_json(stream, "200 OK", &json!({ "mnemonic": existing, "existing": true }));
                        return;
                    }
                    match store.init_hd_seed(None, 12) {
                        Ok(phrase) => {
                            let _ = ctx.storage.save_wallets(&store, pass.as_deref());
                            send_json(stream, "200 OK", &json!({ "mnemonic": phrase, "existing": false }));
                        }
                        Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/new") => {
            let Ok(req) = serde_json::from_str::<NewWalletReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let addr_type = match AddressType::parse(&req.r#type) {
                Ok(t) => t,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    let w = store.create_wallet(label, addr_type, ctx.network);
                    let _ = ctx.storage.save_wallets(&store, pass.as_deref());
                    send_json(stream, "200 OK", &json!({ "address": w.address, "label": w.label }));
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/import") => {
            let Ok(req) = serde_json::from_str::<ImportKeyReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let addr_type = match AddressType::parse(&req.r#type) {
                Ok(t) => t,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    match store.import_private_key_hex(&req.private_key_hex, label, addr_type, ctx.network) {
                        Ok(w) => {
                            let _ = ctx.storage.save_wallets(&store, pass.as_deref());
                            send_json(stream, "200 OK", &json!({ "address": w.address, "label": w.label }));
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/send") => {
            let Ok(req) = serde_json::from_str::<SendReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let amount_units = match parse_coins(&req.amount) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let fee_units = match parse_coins(&req.fee) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let pass = ctx.passphrase.lock().unwrap().clone();
            let _lock = ctx.chain_lock.lock().unwrap();
            match (ctx.storage.load_chain(), ctx.storage.load_wallets(pass.as_deref())) {
                (Ok(mut chain), Ok(store)) => {
                    let Some(sender) = store.resolve(req.from.trim()) else {
                        send_json(stream, "400 Bad Request", &json!({ "error": "Sender wallet not found" }));
                        return;
                    };
                    let recipient = if let Some(w) = store.resolve(req.to.trim()) {
                        w.address.clone()
                    } else if is_valid_address(req.to.trim(), ctx.network) {
                        req.to.trim().to_string()
                    } else {
                        send_json(stream, "400 Bad Request", &json!({ "error": "Invalid recipient address" }));
                        return;
                    };
                    let memo = req.memo.and_then(|m| {
                        let t = m.trim().to_string();
                        if t.is_empty() { None } else { Some(t.into_bytes()) }
                    });
                    match chain.create_and_queue_tx(sender, &recipient, amount_units, fee_units, req.rbf, 0, memo) {
                        Ok(tx) => {
                            let _ = ctx.storage.save_chain(&chain);
                            let peer_ack = ctx.peer.as_deref().map(|p| {
                                broadcast_tx(p, &tx, ctx.network).unwrap_or_else(|e| format!("peer err: {e}"))
                            });
                            ctx.miner.log(format!(
                                "Sent {} -> {} (txid {}..., peer={})",
                                format_coins(amount_units),
                                &recipient[..14.min(recipient.len())],
                                &tx.txid_hex()[..12],
                                peer_ack.as_deref().unwrap_or("local")
                            ));
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "txid": tx.txid_hex(),
                                    "vsize": tx.vsize(),
                                    "peer_ack": peer_ack,
                                }),
                            );
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
                    }
                }
                (Err(e), _) | (_, Err(e)) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/miner/start") => {
            let Ok(req) = serde_json::from_str::<StartMinerReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if !is_valid_address(req.to.trim(), ctx.network) {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid payout address for this network" }));
                return;
            }
            if ctx.miner.running.swap(true, Ordering::SeqCst) {
                send_json(stream, "200 OK", &json!({ "status": "already_running" }));
                return;
            }
            let threads = req.threads.clamp(1, 16);
            ctx.miner.threads.store(threads as u64, Ordering::Relaxed);
            *ctx.miner.payout_address.lock().unwrap() = req.to.trim().to_string();
            ctx.miner.log(format!(
                "Started {threads}-thread CPU miner -> {}",
                req.to.trim()
            ));

            let ctx_bg = Arc::clone(ctx);
            thread::spawn(move || run_miner_loop(ctx_bg));
            send_json(stream, "200 OK", &json!({ "status": "started", "threads": threads }));
        }
        ("POST", "/api/miner/stop") => {
            ctx.miner.running.store(false, Ordering::SeqCst);
            ctx.miner.hashrate_hps.store(0, Ordering::Relaxed);
            ctx.miner.log("Miner stop requested.");
            send_json(stream, "200 OK", &json!({ "status": "stopping" }));
        }
        _ => send_json(stream, "404 Not Found", &json!({ "error": "Unknown endpoint" })),
    }
}

fn run_miner_loop(ctx: Arc<AppContext>) {
    while ctx.miner.running.load(Ordering::Relaxed) {
        let threads = ctx.miner.threads.load(Ordering::Relaxed).clamp(1, 16) as usize;
        let payout = ctx.miner.payout_address.lock().unwrap().clone();

        // 1. Sync with public seed peer before building block template.
        let chain = {
            let _lock = ctx.chain_lock.lock().unwrap();
            let Ok(mut c) = ctx.storage.load_chain() else {
                thread::sleep(Duration::from_secs(1));
                continue;
            };
            if let Some(ref peer) = ctx.peer {
                if let Ok(true) = sync_from_peer(peer, &mut c) {
                    let _ = ctx.storage.save_chain(&c);
                    ctx.miner.log(format!("Synced newer tip #{} from {peer}", c.height()));
                }
            }
            c
        };

        // 2. Build candidate block template.
        let Ok(tip) = chain.tip() else { break };
        let height = tip.height + 1;
        let prev_hash = tip.hash();
        let bits = chain.next_bits();
        let min_ts = Blockchain::median_time_past(&chain.blocks).saturating_add(1);
        let (included_txs, total_fees) =
            chain.mempool.select_for_block(&chain.utxo_set, height, ctx.network);
        let subsidy = block_subsidy(height, ctx.network.params().halving_interval);
        let coinbase_reward = subsidy.saturating_add(total_fees);
        let has_segwit = included_txs.iter().any(Transaction::has_witness);

        let witness_commitment = if has_segwit {
            let Ok(dummy_cb) = Transaction::new_coinbase(
                &payout,
                coinbase_reward,
                height,
                &format!("The Coin Studio #{height}"),
                Some([0u8; 32]),
                ctx.network,
            ) else {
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
            coinbase_reward,
            height,
            &format!("The Coin Studio #{height}"),
            witness_commitment,
            ctx.network,
        ) else {
            break;
        };
        let mut all_txs = Vec::with_capacity(included_txs.len() + 1);
        all_txs.push(coinbase);
        all_txs.extend(included_txs);

        let mut template = Block::new(height, prev_hash, all_txs, bits, min_ts);

        // 3. Mine across N worker threads (interruptible immediately on stop).
        let started = Instant::now();
        let round_done = Arc::new(AtomicBool::new(false));
        let round_hashes = Arc::new(AtomicU64::new(0));
        let winner = Arc::new(Mutex::new(None::<BlockHeader>));
        let mut handles = Vec::with_capacity(threads);

        for tid in 0..threads {
            let mut hdr = template.header.clone();
            hdr.nonce = tid as u64;
            let stride = threads as u64;
            let running = Arc::clone(&ctx.miner.running);
            let round_done = Arc::clone(&round_done);
            let round_hashes = Arc::clone(&round_hashes);
            let total_hashes = Arc::clone(&ctx.miner.hashes_total);
            let winner = Arc::clone(&winner);

            handles.push(thread::spawn(move || {
                let mut batch: u64 = 0;
                while running.load(Ordering::Relaxed) && !round_done.load(Ordering::Relaxed) {
                    batch += 1;
                    let h = hdr.hash();
                    if hash_meets_target(&h, hdr.bits) {
                        if !round_done.swap(true, Ordering::SeqCst) {
                            *winner.lock().unwrap() = Some(hdr);
                        }
                        break;
                    }
                    hdr.nonce = hdr.nonce.wrapping_add(stride);
                    if batch >= 2048 {
                        round_hashes.fetch_add(batch, Ordering::Relaxed);
                        total_hashes.fetch_add(batch, Ordering::Relaxed);
                        batch = 0;
                    }
                }
                if batch > 0 {
                    round_hashes.fetch_add(batch, Ordering::Relaxed);
                    total_hashes.fetch_add(batch, Ordering::Relaxed);
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        let elapsed = started.elapsed().as_secs_f64().max(1e-4);
        let rh = round_hashes.load(Ordering::Relaxed);
        ctx.miner
            .hashrate_hps
            .store((rh as f64 / elapsed) as u64, Ordering::Relaxed);

        let Some(winning_hdr) = winner.lock().unwrap().take() else {
            break; // Stopped cleanly
        };
        template.header = winning_hdr;

        // 4. Append locally, persist to redb, and broadcast to public Mainnet seed!
        let _lock = ctx.chain_lock.lock().unwrap();
        if let Ok(mut latest_chain) = ctx.storage.load_chain() {
            if latest_chain.append_block(template.clone()).is_ok() {
                let _ = ctx.storage.save_chain(&latest_chain);
                ctx.miner.blocks_found.fetch_add(1, Ordering::Relaxed);
                let peer_msg = match ctx.peer.as_deref() {
                    Some(p) => match broadcast_block(p, &template, ctx.network) {
                        Ok(ack) => format!("broadcast -> {p}: {ack}"),
                        Err(e) => format!("broadcast err: {e}"),
                    },
                    None => "saved locally".into(),
                };
                ctx.miner.log(format!(
                    "MINED Block #{} ({}...) | {} hashes ({:.1} kH/s) | {} | {peer_msg}",
                    template.height,
                    &template.hash_hex()[..14],
                    rh,
                    (rh as f64 / elapsed) / 1000.0,
                    format_coins(coinbase_reward)
                ));
            }
        }
    }
    ctx.miner.running.store(false, Ordering::SeqCst);
    ctx.miner.hashrate_hps.store(0, Ordering::Relaxed);
}

fn build_state(ctx: &AppContext) -> Value {
    let encrypted = ctx.storage.is_wallet_encrypted();
    let pass = ctx.passphrase.lock().unwrap().clone();
    let unlocked = !encrypted || pass.is_some();

    let chain = ctx.storage.load_chain().ok();
    let (height, difficulty, best_hash, mempool_count) = match &chain {
        Some(c) => {
            let tip = c.tip().ok();
            let diff = tip
                .map(|b| difficulty_ratio(b.header.bits, c.network.params().pow_limit_bits))
                .unwrap_or(1.0);
            (
                c.height(),
                diff,
                tip.map(Block::hash_hex).unwrap_or_default(),
                c.mempool.len(),
            )
        }
        None => (0, 1.0, String::new(), 0),
    };

    let (hd_enabled, wallets_json) = if unlocked {
        match ctx.storage.load_wallets(pass.as_deref()) {
            Ok(store) => {
                let list: Vec<Value> = store
                    .wallets
                    .values()
                    .map(|w| {
                        let (total, spendable, utxos) = match &chain {
                            Some(c) => {
                                let t = c.utxo_set.balance_of(&w.address, ctx.network).unwrap_or(0);
                                let s = c
                                    .utxo_set
                                    .spendable_balance_of(&w.address, ctx.network, c.height() + 1)
                                    .unwrap_or(0);
                                let u = Script::from_address(&w.address, ctx.network)
                                    .map(|sc| c.utxo_set.find_by_script(&sc).len())
                                    .unwrap_or(0);
                                (t, s, u)
                            }
                            None => (0, 0, 0),
                        };
                        json!({
                            "label": w.label.clone().unwrap_or_else(|| "unnamed".into()),
                            "address": w.address,
                            "address_type": format!("{:?}", w.address_type),
                            "derivation_path": w.derivation_path,
                            "total_formatted": format_coins(total),
                            "spendable_formatted": format_coins(spendable),
                            "immature_formatted": format_coins(total.saturating_sub(spendable)),
                            "utxo_count": utxos,
                        })
                    })
                    .collect();
                (store.hd_mnemonic.is_some(), list)
            }
            Err(_) => (false, Vec::new()),
        }
    } else {
        (false, Vec::new())
    };

    let logs: Vec<String> = ctx.miner.logs.lock().unwrap().iter().cloned().collect();

    json!({
        "network": format!("{:?}", ctx.network),
        "peer": ctx.peer,
        "height": height,
        "difficulty": difficulty,
        "best_hash": best_hash,
        "mempool_count": mempool_count,
        "wallet_encrypted": encrypted,
        "wallet_unlocked": unlocked,
        "hd_enabled": hd_enabled,
        "wallets": wallets_json,
        "miner": {
            "running": ctx.miner.running.load(Ordering::Relaxed),
            "threads": ctx.miner.threads.load(Ordering::Relaxed),
            "hashes_total": ctx.miner.hashes_total.load(Ordering::Relaxed),
            "hashrate_hps": ctx.miner.hashrate_hps.load(Ordering::Relaxed),
            "blocks_found": ctx.miner.blocks_found.load(Ordering::Relaxed),
            "payout_address": ctx.miner.payout_address.lock().unwrap().clone(),
            "logs": logs,
        }
    })
}

fn send_json(stream: &mut TcpStream, status: &str, value: &Value) {
    send_http(
        stream,
        status,
        "application/json; charset=utf-8",
        &value.to_string(),
    );
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
