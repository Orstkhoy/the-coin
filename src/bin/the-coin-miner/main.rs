#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod miner;

use clap::Parser;
use sha2::{Digest, Sha256};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

use the_coin::balance::{
    discover_hd_wallets_with_minimum, DEFAULT_HD_DISCOVERY_MIN_INDICES, MAX_HD_DISCOVERY_INDICES, sum_balances, wallet_activity, wallet_balances, BalanceBreakdown,
};
use the_coin::block::Block;
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, format_coins, parse_coins, Network, MAX_SUPPLY};
use the_coin::crypto::{is_valid_address, AddressType};
use the_coin::desktop::{
    is_bearer_authorized, launch_native_window, now_ms, open_folder_in_file_manager,
    query_token_matches, read_http_request, BootstrapTicket,
};
use the_coin::difficulty::difficulty_ratio;
use the_coin::network::{
    broadcast_tx, fetch_peer_mempool, sync_from_peer,
};
use the_coin::script::Script;
use the_coin::storage::{Storage, StorageError};
use the_coin::utxo::MAX_MEMO_BYTES;
use the_coin::wallet::{Wallet, WalletStore};

use miner::{capture_peer_sync, commit_peer_sync, run_miner_loop, MinerState};

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

const APP_HTML: &str = include_str!("../../../web/miner.html");
const MAINNET_EXPLORER_URL: &str = "https://the-coin-mainnet-production.up.railway.app/";

fn default_explorer_url(network: Network) -> String {
    match network {
        Network::Mainnet => MAINNET_EXPLORER_URL.to_string(),
        Network::Testnet | Network::Regtest => "http://127.0.0.1:8080/".to_string(),
    }
}
const MAX_CONCURRENT_HTTP: usize = 32;

struct HttpConnGuard(Arc<AtomicUsize>);
impl Drop for HttpConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn is_loopback_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        h
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') || port_str.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}

#[derive(Parser)]
#[command(
    name = "the-coin-miner",
    version,
    about = "The Coin Miner & Wallet — Standalone Desktop App for The Coin (COIN)"
)]
struct Cli {
    /// Network to connect to: mainnet (default), testnet, or regtest.
    #[arg(long, default_value = "mainnet")]
    network: String,

    /// Custom local data directory (defaults to OS app-data folder for TheCoinMiner/<network>).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Local port to bind on 127.0.0.1 (0 = choose a free ephemeral port automatically).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Optional custom P2P seed peer override (defaults to public Mainnet seed).
    #[arg(long)]
    peer: Option<String>,

    /// Optional custom Block Explorer URL override (defaults based on --network).
    #[arg(long)]
    explorer_url: Option<String>,

    /// Do not auto-open the desktop window (for headless/browser-only usage).
    #[arg(long)]
    headless: bool,
}

struct WalletStateCache {
    key: (String, u64, [u8; 32], u64), // (tip_hash, mempool_revision, mempool_txids_hash, wallet_store_revision)
    wallets_json: Vec<Value>,
    portfolio: BalanceBreakdown,
    activity_json: Vec<Value>,
}

fn mempool_txids_digest(chain: &Blockchain) -> [u8; 32] {
    let mut txids: Vec<[u8; 32]> = chain
        .mempool
        .transactions()
        .into_iter()
        .map(|tx| tx.txid())
        .collect();
    txids.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update((txids.len() as u64).to_le_bytes());
    for id in txids {
        hasher.update(id);
    }
    hasher.finalize().into()
}

struct AppContext {
    // Request/miner worker Arcs retain the locks through final shutdown, not just
    // the UI server's main scope.
    _wallet_locks: the_coin::wallet_lock::WalletDirectoryLocks,
    _database_guard: Arc<redb::Database>,
    network: Network,
    explorer_url: String,
    storage: Storage,
    chain: Arc<Mutex<Blockchain>>,
    peer: Option<String>,
    peer_connected: Arc<AtomicBool>,
    auth_token: String,
    bootstrap_ticket: BootstrapTicket,
    passphrase: Mutex<Option<String>>,
    unlock_backoff: Mutex<(u32, Option<Instant>)>,
    /// In-memory cache of the unlocked WalletStore so 1-second UI polls never re-run 100k PBKDF2 rounds.
    cached_wallets: Mutex<Option<WalletStore>>,
    /// Serialize key-store reads and mutations across local HTTP requests.
    wallet_io_lock: Mutex<()>,
    /// Monotonic revision counters for mempool and wallet store mutations so RBF replacements and label edits invalidate caches.
    mempool_revision: AtomicU64,
    wallet_store_revision: AtomicU64,
    /// Cached wallet balances & activity keyed by `(tip_hash, mempool_revision, mempool_txids_hash, wallet_store_revision)` so `/api/state` is O(1) between blocks.
    wallet_cache: Mutex<Option<WalletStateCache>>,
    miner: Arc<MinerState>,
    shutdown: Arc<AtomicBool>,
    last_ui_activity_ms: Arc<AtomicU64>,
    closing_since_ms: Arc<AtomicU64>,
}

impl AppContext {
    fn get_unlocked_wallets(&self) -> Result<WalletStore, String> {
        if let Some(ref cached) = *lock_unpoisoned(&self.cached_wallets) {
            return Ok(cached.clone());
        }
        let pass = lock_unpoisoned(&self.passphrase).clone();
        let store = self
            .storage
            .load_wallets(pass.as_deref())
            .map_err(|e| e.to_string())?;
        *lock_unpoisoned(&self.cached_wallets) = Some(store.clone());
        *lock_unpoisoned(&self.wallet_cache) = None;
        Ok(store)
    }

    fn save_wallets(&self, store: &WalletStore, new_pass: Option<&str>) -> Result<(), String> {
        let active_pass = match new_pass {
            Some(p) => Some(p.to_string()),
            None => lock_unpoisoned(&self.passphrase).clone(),
        };
        self.storage
            .save_wallets(store, active_pass.as_deref())
            .map_err(|e| e.to_string())?;
        *lock_unpoisoned(&self.cached_wallets) = Some(store.clone());
        self.wallet_store_revision.fetch_add(1, Ordering::AcqRel);
        *lock_unpoisoned(&self.wallet_cache) = None;
        if let Some(p) = new_pass {
            let mut guard = lock_unpoisoned(&self.passphrase);
            if let Some(ref mut old) = *guard {
                old.zeroize();
            }
            *guard = Some(p.to_string());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct BootstrapReq {
    boot: String,
}

#[derive(Deserialize)]
struct InitHdReq {
    mnemonic: Option<String>,
    #[serde(default = "default_word_count")]
    words: usize,
    #[serde(default)]
    bip39_passphrase: Option<String>,
    #[serde(default = "default_discovery_min")]
    min_scan_indices: u32,
}
fn default_discovery_min() -> u32 {
    DEFAULT_HD_DISCOVERY_MIN_INDICES
}
fn default_word_count() -> usize {
    12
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
    #[serde(default = "default_auto")]
    r#type: String,
}
fn default_auto() -> String {
    "auto".into()
}

#[derive(Deserialize)]
struct ExportReq {
    address: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
}

#[derive(Deserialize)]
struct PassphraseReq {
    passphrase: String,
    #[serde(default)]
    current_passphrase: Option<String>,
}

#[derive(Deserialize)]
struct StartMinerReq {
    to: String,
    threads: usize,
}

#[derive(Deserialize)]
struct ThreadsReq {
    threads: usize,
}

#[derive(Deserialize)]
struct SendReq {
    from: String,
    to: String,
    #[serde(default)]
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    /// `"rate"` (sat/vB via `fee_rate`) or `"fixed"` (explicit COIN via `fee`).
    #[serde(default = "default_fee_mode")]
    fee_mode: String,
    /// Fee rate in base units per vbyte (sat/vB) when `fee_mode == "rate"` or `sweep == true`.
    #[serde(default = "default_fee_rate")]
    fee_rate: u64,
    /// If true, sweeps 100% of mature unreserved UTXOs from `from` to `to`.
    #[serde(default)]
    sweep: bool,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
    #[serde(default)]
    approved_sent_units: Option<u64>,
    #[serde(default)]
    approved_fee_units: Option<u64>,
    #[serde(default)]
    approved_recipient: Option<String>,
}
impl SendReq {
    fn matches_approval(&self, recipient: &str, sent_units: u64, fee_units: u64) -> bool {
        self.approved_sent_units == Some(sent_units)
            && self.approved_fee_units == Some(fee_units)
            && self.approved_recipient.as_deref() == Some(recipient)
    }
}
fn default_fee() -> String {
    "0.001".into()
}
fn default_fee_mode() -> String {
    "rate".into()
}
fn default_fee_rate() -> u64 {
    20
}
fn default_true() -> bool {
    true
}

fn default_data_dir(network: Network) -> PathBuf {
    let net_folder = match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    };
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
            .join("TheCoinMiner")
            .join(net_folder)
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".the-coin-miner")
            .join(net_folder)
    } else {
        PathBuf::from(".the-coin-miner").join(net_folder)
    }
}

/// Non-blocking sync of both chain blocks and peer mempool transactions.
/// Returns `(chain_updated, mempool_added, new_height)`.
fn sync_chain_and_mempool(ctx: &AppContext) -> Result<(bool, usize, u64), String> {
    let Some(ref peer) = ctx.peer else {
        return Err("No seed peer configured".into());
    };
    let (start_tip, mut working_copy) = {
        let current = lock_unpoisoned(&ctx.chain);
        capture_peer_sync(&current)?
    };
    let updated = match sync_from_peer(peer, &mut working_copy) {
        Ok(u) => {
            ctx.peer_connected.store(true, Ordering::Relaxed);
            u
        }
        Err(e) => {
            ctx.peer_connected.store(false, Ordering::Relaxed);
            return Err(e);
        }
    };
    let mempool_txs = fetch_peer_mempool(peer, ctx.network)
        .map_err(|e| format!("peer mempool sync failed: {e}"))?;
    let result = {
        let mut guard = lock_unpoisoned(&ctx.chain);
        commit_peer_sync(&mut guard, start_tip, working_copy, updated, mempool_txs, &ctx.storage)
    }?;
    if result.chain_updated || result.mempool_added > 0 {
        ctx.mempool_revision.fetch_add(1, Ordering::AcqRel);
    }
    if result.stale_snapshot {
        ctx.miner.log("sync", "Local tip changed during peer sync; retained current chain.");
    }
    Ok((result.chain_updated, result.mempool_added, result.height))
}

fn main() {
    let cli = Cli::parse();
    let network = Network::parse(&cli.network).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });

    let data_dir = cli.data_dir.unwrap_or_else(|| default_data_dir(network));
    let _ = std::fs::create_dir_all(&data_dir);
    let _wallet_locks = the_coin::wallet_lock::WalletDirectoryLocks::acquire(&[data_dir.as_path()])
        .unwrap_or_else(|e| { eprintln!("Error: {e}"); std::process::exit(1); });
    let storage = Storage::new(&data_dir);

    // The miner keeps a long-lived in-memory chain snapshot. Retain the database's
    // exclusive handle until process exit so a second local writer cannot replace it.
    let (chain_obj, _database_guard) = storage
        .load_or_init_exclusive(network)
        .unwrap_or_else(|e| {
            eprintln!("Fatal: failed to open or load chain database in {}: {e}", data_dir.display());
            std::process::exit(1);
        });

    let initial_wallets = if !storage.is_wallet_encrypted() {
        storage.load_wallets(None).ok()
    } else {
        None
    };

    let peer = cli.peer.or_else(|| {
        network
            .params()
            .default_seeds
            .first()
            .map(|s| (*s).to_string())
    });

    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let auth_token = hex::encode(token_bytes);
    let (bootstrap_ticket, boot_nonce) = BootstrapTicket::generate();

    let explorer_url = cli
        .explorer_url
        .unwrap_or_else(|| default_explorer_url(network));

    let ctx = Arc::new(AppContext {
        _wallet_locks,
        _database_guard,
        network,
        explorer_url,
        storage,
        chain: Arc::new(Mutex::new(chain_obj)),
        peer: peer.clone(),
        peer_connected: Arc::new(AtomicBool::new(false)),
        auth_token: auth_token.clone(),
        bootstrap_ticket,
        passphrase: Mutex::new(None),
        unlock_backoff: Mutex::new((0, None)),
        cached_wallets: Mutex::new(initial_wallets),
        wallet_io_lock: Mutex::new(()),
        mempool_revision: AtomicU64::new(0),
        wallet_store_revision: AtomicU64::new(0),
        wallet_cache: Mutex::new(None),
        miner: Arc::new(MinerState::new()),
        shutdown: Arc::new(AtomicBool::new(false)),
        last_ui_activity_ms: Arc::new(AtomicU64::new(0)),
        closing_since_ms: Arc::new(AtomicU64::new(0)),
    });

    ctx.miner.log(
        "info",
        format!(
            "The Coin Miner & Wallet started ({network:?}) — {} CPU thread(s) available",
            ctx.miner.max_threads
        ),
    );

    // Background initial sync with public Mainnet seed (never holds chain mutex across network I/O).
    {
        let ctx_sync = Arc::clone(&ctx);
        thread::spawn(move || {
            if let Some(ref p) = ctx_sync.peer {
                ctx_sync
                    .miner
                    .log("sync", format!("Connecting to seed peer {p}..."));
                match sync_chain_and_mempool(&ctx_sync) {
                    Ok((true, mp, h)) => {
                        let extra = if mp > 0 {
                            format!(" (+{mp} pending tx)")
                        } else {
                            String::new()
                        };
                        ctx_sync
                            .miner
                            .log("sync", format!("Synced with {p} -> height #{h}{extra}"));
                    }
                    Ok((false, mp, h)) => {
                        let extra = if mp > 0 {
                            format!(" (+{mp} pending tx)")
                        } else {
                            String::new()
                        };
                        ctx_sync.miner.log(
                            "sync",
                            format!("Up to date with {p} at height #{h}{extra}"),
                        );
                    }
                    Err(e) => {
                        ctx_sync
                            .miner
                            .log("warn", format!("Seed peer {p} unreachable: {e}"));
                    }
                }
            }
        });
    }

    let bind_addr = format!("127.0.0.1:{}", cli.port);
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {bind_addr}: {e}");
        std::process::exit(1);
    });
    let actual_addr = listener.local_addr().expect("local_addr");
    let launch_url = format!("http://{actual_addr}/?boot={boot_nonce}");

    println!("The Coin Miner & Wallet ({network:?})");
    println!("UI URL: {launch_url}");
    println!("Data dir: {}", data_dir.display());

    let server_ctx = Arc::clone(&ctx);
    let active_http = Arc::new(AtomicUsize::new(0));
    let server_handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !server_ctx.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let acquired = active_http
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                            if cur < MAX_CONCURRENT_HTTP {
                                Some(cur + 1)
                            } else {
                                None
                            }
                        })
                        .is_ok();
                    if !acquired {
                        send_json(
                            &mut stream,
                            "503 Service Unavailable",
                            &json!({ "error": "Too many concurrent requests" }),
                        );
                        continue;
                    }
                    let guard = HttpConnGuard(Arc::clone(&active_http));
                    let c = Arc::clone(&server_ctx);
                    thread::spawn(move || {
                        let _guard = guard;
                        handle_http(&mut stream, &c);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    if !cli.headless {
        launch_native_window(&launch_url, &data_dir, 1320, 860);
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let now = now_ms();
            let closing = ctx.closing_since_ms.load(Ordering::Relaxed);
            if closing > 0 && now.saturating_sub(closing) >= 4_000 {
                ctx.miner.stop_session();
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
            let last_seen = ctx.last_ui_activity_ms.load(Ordering::Relaxed);
            if last_seen > 0 && now.saturating_sub(last_seen) >= 15 * 60_000 {
                ctx.miner.stop_session();
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
        }
    } else {
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
        }
    }

    ctx.miner.stop_session();
    ctx.shutdown.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
}

fn validate_and_parse_memo(memo: Option<String>) -> Result<Option<Vec<u8>>, String> {
    let Some(m) = memo else { return Ok(None) };
    let trimmed = m.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = trimmed.as_bytes().to_vec();
    if bytes.len() > MAX_MEMO_BYTES {
        return Err(format!(
            "Memo exceeds {MAX_MEMO_BYTES} bytes ({} bytes given)",
            bytes.len()
        ));
    }
    Ok(Some(bytes))
}

fn build_tx_for_request(
    chain: &Blockchain,
    sender: &Wallet,
    recipient: &str,
    req: &SendReq,
    memo: Option<Vec<u8>>,
) -> Result<(the_coin::transaction::Transaction, u64, u64, u64), String> {
    let spent = chain.mempool.spent_outpoints();
    let next_height = chain.height() + 1;
    let fee_rate = req.fee_rate.max(1);

    let tx = if req.sweep {
        chain
            .utxo_set
            .create_sweep_transaction(
                sender,
                recipient,
                fee_rate,
                req.rbf,
                0,
                memo,
                &spent,
                next_height,
                chain.network,
            )
            .map_err(|e| e.to_string())?
    } else {
        let amount_units = parse_coins(&req.amount)?;
        if amount_units == 0 {
            return Err("Amount must be greater than 0".into());
        }
        if req.fee_mode.eq_ignore_ascii_case("fixed") {
            let fee_units = parse_coins(&req.fee)?;
            chain
                .utxo_set
                .create_signed_transaction(
                    sender,
                    recipient,
                    amount_units,
                    fee_units,
                    req.rbf,
                    0,
                    memo,
                    &spent,
                    next_height,
                    chain.network,
                )
                .map_err(|e| e.to_string())?
        } else {
            chain
                .utxo_set
                .create_signed_transaction_with_fee_rate(
                    sender,
                    recipient,
                    amount_units,
                    fee_rate,
                    req.rbf,
                    0,
                    memo,
                    &spent,
                    next_height,
                    chain.network,
                )
                .map_err(|e| e.to_string())?
        }
    };

    let fee_units = chain
        .utxo_set
        .validate_transaction(&tx, next_height, chain.network)
        .map_err(|e| e.to_string())?;
    let sent_units = tx.outputs.first().map(|o| o.value).unwrap_or(0);
    let change_units: u64 = tx
        .outputs
        .iter()
        .skip(1)
        .filter(|o| !o.script_pubkey.is_op_return())
        .map(|o| o.value)
        .sum();
    Ok((tx, sent_units, fee_units, change_units))
}

fn handle_http(stream: &mut TcpStream, ctx: &Arc<AppContext>) {
    let Some(req) = read_http_request(stream) else {
        return;
    };
    let method = req.method;
    let path = req.path;
    let query = req.query;
    let headers = req.headers;
    let body = req.body;

    let mut host_headers = headers.iter().filter(|(k, _)| k == "host");
    let valid_host = match (host_headers.next(), host_headers.next()) {
        (Some((_, v)), None) => is_loopback_host(v),
        _ => false,
    };
    if !valid_host {
        send_json(
            stream,
            "403 Forbidden",
            &json!({ "error": "Forbidden — invalid Host header" }),
        );
        return;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
        ctx.closing_since_ms.store(0, Ordering::Relaxed);
        send_http(stream, "200 OK", "text/html; charset=utf-8", APP_HTML);
        return;
    }

    if method == "POST" && path == "/api/auth/bootstrap" {
        let Ok(req) = serde_json::from_str::<BootstrapReq>(&body) else {
            send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
            return;
        };
        if ctx.bootstrap_ticket.consume(req.boot.trim()) {
            ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
            ctx.closing_since_ms.store(0, Ordering::Relaxed);
            send_json(stream, "200 OK", &json!({ "token": ctx.auth_token }));
        } else {
            send_json(
                stream,
                "401 Unauthorized",
                &json!({ "error": "Invalid or already-consumed bootstrap ticket" }),
            );
        }
        return;
    }

    let header_authed = is_bearer_authorized(&headers, &ctx.auth_token);
    let bye_authed =
        method == "POST" && path == "/api/bye" && query_token_matches(query.as_deref(), &ctx.auth_token);

    if !header_authed && !bye_authed {
        send_json(
            stream,
            "401 Unauthorized",
            &json!({ "error": "Unauthorized — invalid local session token" }),
        );
        return;
    }

    if method == "POST" && path == "/api/bye" {
        ctx.closing_since_ms.store(now_ms(), Ordering::Relaxed);
        send_json(stream, "200 OK", &json!({ "ok": true }));
        return;
    }

    ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
    ctx.closing_since_ms.store(0, Ordering::Relaxed);

    let _wallet_guard = if path.starts_with("/api/wallets/") || path == "/api/state" || path.starts_with("/api/send") {
        Some(lock_unpoisoned(&ctx.wallet_io_lock))
    } else {
        None
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/api/heartbeat") => send_json(stream, "200 OK", &json!({ "ok": true })),
        ("GET", "/api/state") => send_json(stream, "200 OK", &build_state(ctx)),
        ("POST", "/api/sync") => match sync_chain_and_mempool(ctx) {
            Ok((updated, mempool_added, height)) => {
                let msg = match (updated, mempool_added > 0) {
                    (true, true) => format!(
                        "Synced to height #{height} and pulled {mempool_added} pending tx(s)"
                    ),
                    (true, false) => format!("Synced new blocks -> height #{height}"),
                    (false, true) => format!(
                        "Up to date at height #{height} (+{mempool_added} pending tx)"
                    ),
                    (false, false) => format!("Already up to date at height #{height}"),
                };
                ctx.miner.log("sync", msg.clone());
                send_json(
                    stream,
                    "200 OK",
                    &json!({
                        "updated": updated,
                        "mempool_added": mempool_added,
                        "height": height,
                        "message": msg
                    }),
                );
            }
            Err(e) => {
                ctx.miner.log("warn", format!("Sync failed: {e}"));
                send_json(stream, "502 Bad Gateway", &json!({ "error": e }));
            }
        },
        ("POST", "/api/wallets/quick-setup") => match ctx.get_unlocked_wallets() {
            Ok(mut store) => {
                let (mnemonic, created_hd) = if store.hd_mnemonic.is_some() {
                    (None, false)
                } else {
                    match store.init_hd_seed(None, 12) {
                        Ok(phrase) => (Some(phrase), true),
                        Err(e) => {
                            send_json(
                                stream,
                                "500 Internal Server Error",
                                &json!({ "error": e.to_string() }),
                            );
                            return;
                        }
                    }
                };
                let w = store.create_wallet(
                    Some("Main Miner".into()),
                    AddressType::Segwit,
                    ctx.network,
                );
                if let Err(e) = ctx.save_wallets(&store, None) {
                    send_json(
                        stream,
                        "500 Internal Server Error",
                        &json!({ "error": e }),
                    );
                    return;
                }
                ctx.miner.log(
                    "info",
                    format!("Created HD wallet & SegWit mining address {}", w.address),
                );
                send_json(
                    stream,
                    "200 OK",
                    &json!({
                        "mnemonic": mnemonic,
                        "created_hd": created_hd,
                        "address": w.address,
                        "label": w.label,
                        "derivation_path": w.derivation_path,
                    }),
                );
            }
            Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e })),
        },
        ("POST", "/api/wallets/init-hd") => {
            let Ok(mut req) = serde_json::from_str::<InitHdReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.words != 12 && req.words != 24 {
                send_json(stream, "400 Bad Request", &json!({ "error": "Recovery phrase must contain 12 or 24 words" }));
                return;
            }
            let words = req.words;
            if !(1..=MAX_HD_DISCOVERY_INDICES).contains(&req.min_scan_indices) {
                send_json(stream, "400 Bad Request", &json!({ "error": format!("Recovery scan must cover 1..={MAX_HD_DISCOVERY_INDICES} minimum indices") }));
                return;
            }
            let custom_mnemonic = req.mnemonic.take().map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "));
            if custom_mnemonic.as_ref().is_some_and(|s| s.is_empty()) {
                send_json(stream, "400 Bad Request", &json!({ "error": "Recovery phrase is empty" }));
                return;
            }
            let bip39_pass = req.bip39_passphrase.take().unwrap_or_default();
            match ctx.get_unlocked_wallets() {
                Ok(mut store) => {
                    if custom_mnemonic.is_none() {
                        if store.hd_mnemonic.is_some() {
                            send_json(
                                stream,
                                "200 OK",
                                &json!({ "mnemonic": serde_json::Value::Null, "existing": true }),
                            );
                            return;
                        }
                    }
                    let is_restore = custom_mnemonic.is_some();
                    let mut bp = bip39_pass;
                    let init_res =
                        store.init_hd_seed_with_passphrase(custom_mnemonic, words, &bp);
                    bp.zeroize();
                    match init_res {
                        Ok(phrase) => {
                            let (discovered, total_wallets, scanned_indices) = if is_restore {
                                // Never reset the next index or drop existing keys on recovery.
                                if ctx.peer.is_some() {
                                    if let Err(e) = sync_chain_and_mempool(ctx) {
                                        send_json(stream, "503 Service Unavailable", &json!({
                                            "error": format!("Recovery scan could not sync; existing wallet unchanged: {e}")
                                        }));
                                        return;
                                    }
                                }
                                let chain = lock_unpoisoned(&ctx.chain);
                                match discover_hd_wallets_with_minimum(&mut store, &chain, 20, req.min_scan_indices) {
                                    Ok(result) => (result.discovered, result.total_wallets, result.scanned_indices),
                                    Err(e) => {
                                        send_json(stream, "400 Bad Request", &json!({
                                            "error": format!("Recovery scan failed; existing wallet unchanged: {e}")
                                        }));
                                        return;
                                    }
                                }
                            } else {
                                (0, store.wallets.len(), 0)
                            };
                            if let Err(e) = ctx.save_wallets(&store, None) {
                                send_json(
                                    stream,
                                    "500 Internal Server Error",
                                    &json!({ "error": e }),
                                );
                                return;
                            }
                            ctx.miner.log(
                                "info",
                                if is_restore {
                                    format!(
                                        "Seed recovery scanned {scanned_indices} indices across supported formats and branches; found {discovered} active address(es), {total_wallets} stored. Higher indices may remain undiscovered."
                                    )
                                } else {
                                    "Generated new BIP39 HD master recovery phrase.".into()
                                },
                            );
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "mnemonic": phrase,
                                    "existing": false,
                                    "restored": is_restore,
                                    "discovered_count": discovered,
                                    "total_wallets": total_wallets,
                                    "scanned_indices": scanned_indices,
                                    "scan_gap": 20,
                                }),
                            );
                        }
                        Err(e) => send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": format!("Invalid recovery phrase: {e}") }),
                        ),
                    }
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e })),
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
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            match ctx.get_unlocked_wallets() {
                Ok(mut store) => {
                    let w = store.create_wallet(label, addr_type, ctx.network);
                    if let Err(e) = ctx.save_wallets(&store, None) {
                        send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e }),
                        );
                        return;
                    }
                    ctx.miner.log(
                        "info",
                        format!("Created {:?} address {}", w.address_type, w.address),
                    );
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "address": w.address,
                            "label": w.label,
                            "address_type": format!("{:?}", w.address_type),
                            "derivation_path": w.derivation_path,
                        }),
                    );
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e })),
            }
        }
        ("POST", "/api/wallets/import") => {
            let Ok(req) = serde_json::from_str::<ImportKeyReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            match ctx.get_unlocked_wallets() {
                Ok(mut store) => {
                    let imported = if req.r#type.eq_ignore_ascii_case("auto") {
                        // Auto-detect which address type(s) for this private key have balance/history.
                        let raw = match hex::decode(req.private_key_hex.trim()) {
                            Ok(b) if b.len() == 32 => {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&b);
                                arr
                            }
                            _ => {
                                send_json(
                                    stream,
                                    "400 Bad Request",
                                    &json!({ "error": "Private key must be exactly 64 hex characters" }),
                                );
                                return;
                            }
                        };
                        let chain = ctx.chain.lock().unwrap_or_else(|e| e.into_inner());
                        let mut matched: Vec<Wallet> = Vec::new();
                        for kind in [AddressType::Segwit, AddressType::Taproot, AddressType::Legacy]
                        {
                            if let Ok(cand) = Wallet::from_private_key(
                                raw,
                                label.clone().or_else(|| Some(format!("Imported {kind:?}"))),
                                kind,
                                ctx.network,
                                Some("imported".into()),
                            ) {
                                if let Ok(spk) = cand.script_pubkey() {
                                    let bal = the_coin::balance::wallet_balance(&chain, &spk);
                                    if bal.confirmed > 0 || bal.pending_in > 0 {
                                        matched.push(cand);
                                    }
                                }
                            }
                        }
                        if matched.is_empty() {
                            match store.import_private_key_hex(
                                &req.private_key_hex,
                                label,
                                AddressType::Segwit,
                                ctx.network,
                            ) {
                                Ok(w) => vec![w],
                                Err(e) => {
                                    send_json(
                                        stream,
                                        "400 Bad Request",
                                        &json!({ "error": e.to_string() }),
                                    );
                                    return;
                                }
                            }
                        } else {
                            for w in &matched {
                                store.wallets.insert(w.address.clone(), w.clone());
                            }
                            matched
                        }
                    } else {
                        let addr_type = match AddressType::parse(&req.r#type) {
                            Ok(t) => t,
                            Err(e) => {
                                send_json(stream, "400 Bad Request", &json!({ "error": e }));
                                return;
                            }
                        };
                        match store.import_private_key_hex(
                            &req.private_key_hex,
                            label,
                            addr_type,
                            ctx.network,
                        ) {
                            Ok(w) => vec![w],
                            Err(e) => {
                                send_json(
                                    stream,
                                    "400 Bad Request",
                                    &json!({ "error": e.to_string() }),
                                );
                                return;
                            }
                        }
                    };

                    if let Err(e) = ctx.save_wallets(&store, None) {
                        send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e }),
                        );
                        return;
                    }
                    let primary = &imported[0];
                    ctx.miner.log(
                        "info",
                        format!(
                            "Imported {} address(es) -> {}",
                            imported.len(),
                            primary.address
                        ),
                    );
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "address": primary.address,
                            "label": primary.label,
                            "imported_count": imported.len(),
                        }),
                    );
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e })),
            }
        }
        ("POST", "/api/wallets/export") => {
            let mut req = serde_json::from_str::<ExportReq>(&body).unwrap_or(ExportReq {
                address: None,
                passphrase: None,
            });
            if ctx.storage.is_wallet_encrypted() {
                let mut pass = req.passphrase.take().unwrap_or_default();
                if pass.is_empty() {
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Passphrase required to export secret keys or recovery phrase" }),
                    );
                    return;
                }
                {
                    let backoff = lock_unpoisoned(&ctx.unlock_backoff);
                    if let Some(until) = backoff.1 {
                        let now = Instant::now();
                        if now < until {
                            let wait_secs = until.duration_since(now).as_secs().max(1);
                            pass.zeroize();
                            send_json(
                                stream,
                                "429 Too Many Requests",
                                &json!({ "error": format!("Too many failed unlock attempts — wait {wait_secs}s") }),
                            );
                            return;
                        }
                    }
                }
                if ctx.storage.load_wallets(Some(&pass)).is_err() {
                    pass.zeroize();
                    let mut backoff = lock_unpoisoned(&ctx.unlock_backoff);
                    backoff.0 = backoff.0.saturating_add(1);
                    let delay_secs = 1u64 << backoff.0.min(6);
                    backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Wrong passphrase — secret export denied" }),
                    );
                    return;
                }
                pass.zeroize();
                *lock_unpoisoned(&ctx.unlock_backoff) = (0, None);
            }
            match ctx.get_unlocked_wallets() {
                Ok(store) => {
                    if let Some(addr) = req.address {
                        if let Some(w) = store.get(addr.trim()) {
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "kind": "key",
                                    "label": w.label,
                                    "address": w.address,
                                    "address_type": format!("{:?}", w.address_type),
                                    "derivation_path": w.derivation_path,
                                    "private_key_hex": w.private_key_hex,
                                    "public_key_hex": w.public_key_hex,
                                }),
                            );
                        } else {
                            send_json(
                                stream,
                                "404 Not Found",
                                &json!({ "error": "Wallet address not found" }),
                            );
                        }
                    } else if let Some(ref mnemonic) = store.hd_mnemonic {
                        send_json(
                            stream,
                            "200 OK",
                            &json!({ "kind": "mnemonic", "mnemonic": mnemonic }),
                        );
                    } else {
                        send_json(
                            stream,
                            "404 Not Found",
                            &json!({ "error": "No BIP39 HD recovery phrase initialized yet" }),
                        );
                    }
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e })),
            }
        }
        ("POST", "/api/wallets/unlock") => {
            let Ok(mut req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.is_empty() {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Please enter your vault passphrase" }),
                );
                return;
            }
            {
                let backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(until) = backoff.1 {
                    let now = Instant::now();
                    if now < until {
                        let wait_secs = until.duration_since(now).as_secs().max(1);
                        req.passphrase.zeroize();
                        send_json(
                            stream,
                            "429 Too Many Requests",
                            &json!({ "error": format!("Too many failed unlock attempts — wait {wait_secs}s") }),
                        );
                        return;
                    }
                }
            }
            match ctx.storage.load_wallets(Some(&req.passphrase)) {
                Ok(store) => {
                    *ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner()) = (0, None);
                    let count = store.wallets.len();
                    {
                        let mut guard = ctx.passphrase.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(ref mut old) = *guard {
                            old.zeroize();
                        }
                        *guard = Some(req.passphrase);
                    }
                    *ctx.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
                    ctx.wallet_store_revision.fetch_add(1, Ordering::AcqRel);
                    *ctx.wallet_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    ctx.miner
                        .log("info", format!("Vault unlocked ({count} wallet(s) loaded)."));
                    send_json(
                        stream,
                        "200 OK",
                        &json!({ "unlocked": true, "wallet_count": count }),
                    );
                }
                Err(_) => {
                    req.passphrase.zeroize();
                    let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                    backoff.0 = backoff.0.saturating_add(1);
                    let delay_secs = 1u64 << backoff.0.min(6);
                    backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Wrong passphrase — please check and try again" }),
                    );
                }
            }
        }
        ("POST", "/api/wallets/lock") => {
            if !ctx.storage.is_wallet_encrypted() {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Encrypt the vault with a passphrase first before locking" }),
                );
                return;
            }
            {
                let mut guard = ctx.passphrase.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut pass) = *guard {
                    pass.zeroize();
                }
                *guard = None;
            }
            *ctx.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = None;
            ctx.wallet_store_revision.fetch_add(1, Ordering::AcqRel);
            *ctx.wallet_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
            ctx.miner.log("info", "Wallet vault locked.");
            send_json(stream, "200 OK", &json!({ "locked": true }));
        }
        ("POST", "/api/wallets/encrypt") => {
            let Ok(mut req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.len() < 8 {
                req.passphrase.zeroize();
                if let Some(ref mut cur) = req.current_passphrase {
                    cur.zeroize();
                }
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Passphrase must be at least 8 characters" }),
                );
                return;
            }
            if ctx.storage.is_wallet_encrypted() {
                {
                    let backoff = lock_unpoisoned(&ctx.unlock_backoff);
                    if let Some(until) = backoff.1 {
                        let now = Instant::now();
                        if now < until {
                            let wait = until.duration_since(now).as_secs().max(1);
                            req.passphrase.zeroize();
                            if let Some(ref mut cp) = req.current_passphrase {
                                cp.zeroize();
                            }
                            send_json(
                                stream,
                                "429 Too Many Requests",
                                &json!({ "error": format!("Too many failed passphrase attempts; retry in {wait}s") }),
                            );
                            return;
                        }
                    }
                }
                let mut cur = req.current_passphrase.take().unwrap_or_default();
                if cur.is_empty() {
                    req.passphrase.zeroize();
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Current passphrase required to rotate vault encryption" }),
                    );
                    return;
                }
                if ctx.storage.load_wallets(Some(&cur)).is_err() {
                    cur.zeroize();
                    req.passphrase.zeroize();
                    let mut backoff = lock_unpoisoned(&ctx.unlock_backoff);
                    backoff.0 = backoff.0.saturating_add(1);
                    let delay_secs = 1u64 << backoff.0.min(6);
                    backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Current passphrase is incorrect" }),
                    );
                    return;
                }
                *lock_unpoisoned(&ctx.unlock_backoff) = (0, None);
                cur.zeroize();
            }
            let res = match ctx.get_unlocked_wallets() {
                Ok(store) => match ctx.save_wallets(&store, Some(&req.passphrase)) {
                    Ok(()) => {
                        ctx.miner.log(
                            "info",
                            "Wallet vault encrypted with ChaCha20-Poly1305 + PBKDF2.",
                        );
                        ("200 OK", json!({ "encrypted": true }))
                    }
                    Err(e) => ("500 Internal Server Error", json!({ "error": e })),
                },
                Err(e) => ("401 Unauthorized", json!({ "error": e })),
            };
            req.passphrase.zeroize();
            send_json(stream, res.0, &res.1);
        }
        ("POST", "/api/send/preview") => {
            let Ok(req) = serde_json::from_str::<SendReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let memo = match validate_and_parse_memo(req.memo.clone()) {
                Ok(m) => m,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let store = match ctx.get_unlocked_wallets() {
                Ok(s) => s,
                Err(e) => {
                    send_json(stream, "401 Unauthorized", &json!({ "error": e }));
                    return;
                }
            };
            let Some(sender) = store.resolve(req.from.trim()) else {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Sender wallet not found" }),
                );
                return;
            };
            let recipient = if let Some(w) = store.resolve(req.to.trim()) {
                w.address.clone()
            } else if is_valid_address(req.to.trim(), ctx.network) {
                req.to.trim().to_string()
            } else {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Invalid recipient address for this network" }),
                );
                return;
            };
            let guard = ctx.chain.lock().unwrap_or_else(|e| e.into_inner());
            match build_tx_for_request(&guard, sender, &recipient, &req, memo) {
                Ok((tx, sent_units, fee_units, change_units)) => {
                    let vsize = tx.vsize();
                    let rate = (fee_units as f64 / vsize.max(1) as f64 * 100.0).round() / 100.0;
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "recipient": recipient,
                            "inputs_count": tx.inputs.len(),
                            "vsize": vsize,
                            "sent_units": sent_units,
                            "sent_formatted": format_coins(sent_units),
                            "fee_units": fee_units,
                            "fee_formatted": format_coins(fee_units),
                            "fee_rate": rate,
                            "change_units": change_units,
                            "change_formatted": format_coins(change_units),
                            "total_spend_formatted": format_coins(sent_units.saturating_add(fee_units)),
                        }),
                    );
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/send") => {
            let Ok(req) = serde_json::from_str::<SendReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let memo = match validate_and_parse_memo(req.memo.clone()) {
                Ok(m) => m,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let store = match ctx.get_unlocked_wallets() {
                Ok(s) => s,
                Err(e) => {
                    send_json(stream, "401 Unauthorized", &json!({ "error": e }));
                    return;
                }
            };
            let Some(sender) = store.resolve(req.from.trim()) else {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Sender wallet not found" }),
                );
                return;
            };
            let recipient = if let Some(w) = store.resolve(req.to.trim()) {
                w.address.clone()
            } else if is_valid_address(req.to.trim(), ctx.network) {
                req.to.trim().to_string()
            } else {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Invalid recipient address for this network" }),
                );
                return;
            };

            // Refresh chain & mempool before signing; a failed refresh is not fresh state.
            if ctx.peer.is_some() {
                if let Err(e) = sync_chain_and_mempool(ctx) {
                    send_json(stream, "503 Service Unavailable", &json!({
                        "error": format!("Could not refresh the peer state before submission: {e}")
                    }));
                    return;
                }
            }

            let mut guard = lock_unpoisoned(&ctx.chain);
            let (tx, sent_units, fee_units, change_units) =
                match build_tx_for_request(&guard, sender, &recipient, &req, memo) {
                    Ok(res) => res,
                    Err(e) => {
                        send_json(stream, "400 Bad Request", &json!({ "error": e }));
                        return;
                    }
                };
            if !req.matches_approval(&recipient, sent_units, fee_units) {
                send_json(stream, "409 Conflict", &json!({
                    "error": "Transaction amount, fee or recipient changed or was not confirmed; preview again before sending."
                }));
                return;
            }
            if let Err(e) = guard.queue_transaction_persisted_with_id(tx.clone(), |chain, id| ctx.storage.save_mempool_admission(chain, id)) {
                let status = if matches!(e, StorageError::Chain(_)) { "400 Bad Request" } else { "500 Internal Server Error" };
                send_json(stream, status, &json!({ "error": e.to_string() }));
                return;
            }
            drop(guard);
            ctx.mempool_revision.fetch_add(1, Ordering::AcqRel);
            *lock_unpoisoned(&ctx.wallet_cache) = None;

            let (peer_ack, peer_accepted) = match ctx.peer.as_deref() {
                Some(p) => match broadcast_tx(p, &tx, ctx.network) {
                    Ok(ack) => {
                        ctx.peer_connected.store(true, Ordering::Relaxed);
                        (Some(ack), true)
                    }
                    Err(e) => {
                        ctx.peer_connected.store(false, Ordering::Relaxed);
                        (Some(format!("peer err: {e}")), false)
                    }
                },
                None => (None, false),
            };
            ctx.miner.log(
                if peer_accepted { "info" } else { "warn" },
                format!(
                    "Queued locally: {} (fee {}) -> {}... (txid {}..., peer={})",
                    format_coins(sent_units),
                    format_coins(fee_units),
                    &recipient[..14.min(recipient.len())],
                    &tx.txid_hex()[..12],
                    peer_ack.as_deref().unwrap_or("local")
                ),
            );
            send_json(
                stream,
                "200 OK",
                &json!({
                    "txid": tx.txid_hex(),
                    "vsize": tx.vsize(),
                    "sent_units": sent_units,
                    "sent_formatted": format_coins(sent_units),
                    "fee_units": fee_units,
                    "fee_formatted": format_coins(fee_units),
                    "change_units": change_units,
                    "change_formatted": format_coins(change_units),
                    "peer_ack": peer_ack,
                    "peer_accepted": peer_accepted,
                    "relay_status": if peer_accepted { "peer_acknowledged" } else if peer_ack.is_some() { "peer_unacknowledged" } else { "local_only" },
                }),
            );
        }
        ("POST", "/api/miner/start") => {
            let Ok(req) = serde_json::from_str::<StartMinerReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let to = req.to.trim();
            if !is_valid_address(to, ctx.network) {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Invalid payout address for this network (expected coin1q..., coin1p..., or C...)" }),
                );
                return;
            }
            let Some((session_id, stop_flag)) = ctx.miner.start_session() else {
                send_json(stream, "200 OK", &json!({ "status": "already_running" }));
                return;
            };
            let threads = req.threads.clamp(1, ctx.miner.max_threads);
            ctx.miner.threads.store(threads as u64, Ordering::Relaxed);
            *ctx.miner.payout_address.lock().unwrap_or_else(|e| e.into_inner()) = to.to_string();
            ctx.miner.log(
                "info",
                format!("Started {threads}-thread midstate SHA-256d CPU miner -> {to}"),
            );

            let net = ctx.network;
            let peer = ctx.peer.clone();
            let storage = ctx.storage.clone();
            let chain = Arc::clone(&ctx.chain);
            let miner = Arc::clone(&ctx.miner);
            let peer_conn = Arc::clone(&ctx.peer_connected);
            let ownership = Arc::clone(ctx);
            thread::spawn(move || {
                // The worker outlives the initiating HTTP request and must retain
                // the same wallet/chain ownership until it has fully stopped.
                let _ownership = ownership;
                run_miner_loop(
                    net,
                    peer,
                    storage,
                    chain,
                    miner,
                    peer_conn,
                    session_id,
                    stop_flag,
                )
            });

            send_json(
                stream,
                "200 OK",
                &json!({ "status": "started", "threads": threads }),
            );
        }
        ("POST", "/api/miner/stop") => {
            ctx.miner.stop_session();
            ctx.miner.log("info", "Miner stop requested.");
            send_json(stream, "200 OK", &json!({ "status": "stopping" }));
        }
        ("POST", "/api/miner/threads") => {
            let Ok(req) = serde_json::from_str::<ThreadsReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let threads = req.threads.clamp(1, ctx.miner.max_threads);
            ctx.miner.threads.store(threads as u64, Ordering::Relaxed);
            ctx.miner.log(
                "info",
                format!("Thread count set to {threads} (applied on next block template)."),
            );
            send_json(stream, "200 OK", &json!({ "threads": threads }));
        }
        ("POST", "/api/open-data-dir") => {
            let dir = ctx.storage.data_dir().display().to_string();
            open_folder_in_file_manager(&dir);
            send_json(stream, "200 OK", &json!({ "opened": dir }));
        }
        ("POST", "/api/quit") => {
            ctx.miner.stop_session();
            send_json(stream, "200 OK", &json!({ "quitting": true }));
            ctx.shutdown.store(true, Ordering::SeqCst);
        }
        _ => send_json(
            stream,
            "404 Not Found",
            &json!({ "error": "Unknown endpoint" }),
        ),
    }
}

fn breakdown_json(b: &BalanceBreakdown) -> Value {
    json!({
        "confirmed_units": b.confirmed,
        "confirmed_formatted": format_coins(b.confirmed),
        "spendable_units": b.spendable,
        "spendable_formatted": format_coins(b.spendable),
        "available_units": b.available,
        "available_formatted": format_coins(b.available),
        "immature_units": b.immature,
        "immature_formatted": format_coins(b.immature),
        "pending_in_units": b.pending_in,
        "pending_in_formatted": format_coins(b.pending_in),
        "pending_out_units": b.pending_out,
        "pending_out_formatted": format_coins(b.pending_out),
        "projected_units": b.projected,
        "projected_formatted": format_coins(b.projected),
        "utxo_count": b.utxo_count,
        "spendable_utxo_count": b.spendable_utxo_count,
        "available_utxo_count": b.available_utxo_count,
        "pending_out_utxo_count": b.pending_out_utxo_count,
        "immature_utxo_count": b.immature_utxo_count,
        "next_maturity_blocks": b.next_maturity_blocks,
        "next_maturity_amount_units": b.next_maturity_amount,
        "next_maturity_amount_formatted": format_coins(b.next_maturity_amount),
        // Backward-compatible aliases:
        "total_units": b.confirmed,
        "total_formatted": format_coins(b.confirmed),
    })
}

fn format_signed_coins(net: i64) -> String {
    if net < 0 {
        format!("-{}", format_coins(net.unsigned_abs()))
    } else if net > 0 {
        format!("+{}", format_coins(net as u64))
    } else {
        format_coins(0)
    }
}

fn build_state(ctx: &AppContext) -> Value {
    let encrypted = ctx.storage.is_wallet_encrypted();
    let unlocked = !encrypted || ctx.passphrase.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    let store_opt = if unlocked {
        ctx.get_unlocked_wallets().ok()
    } else {
        None
    };

    let (
        height,
        difficulty,
        best_hash,
        mempool_count,
        subsidy_formatted,
        circulating_formatted,
        circulating_pct,
        coinbase_maturity,
        emission_json,
        recent_blocks,
        wallets_json,
        portfolio_breakdown,
        activity_json,
        hd_enabled,
    ) = {
        let guard = ctx.chain.lock().unwrap_or_else(|e| e.into_inner());
        let params = guard.network.params();
        let tip = guard.tip().ok();
        let h = guard.height();
        let emission = guard.emission_status();
        let diff = difficulty_ratio(emission.effective_bits, params.pow_limit_bits);
        let ceiling_pct = if emission.ceiling_24h_units > 0 {
            ((emission.mined_24h_units as f64 / emission.ceiling_24h_units as f64) * 100.0)
                .min(999.9)
        } else {
            0.0
        };
        let emission_val = json!({
            "total_mined_units": emission.total_mined_units,
            "total_mined_formatted": format_coins(emission.total_mined_units),
            "mined_24h_units": emission.mined_24h_units,
            "mined_24h_formatted": format_coins(emission.mined_24h_units),
            "ceiling_24h_units": emission.ceiling_24h_units,
            "ceiling_24h_formatted": format_coins(emission.ceiling_24h_units),
            "ceiling_pct": (ceiling_pct * 100.0).round() / 100.0,
            "throttled": emission.throttled,
            "throttle_factor": emission.throttle_factor,
            "blocks_in_24h": emission.blocks_in_24h,
            "cooldown_secs": emission.cooldown_secs,
        });
        let best = tip.map(Block::hash_hex).unwrap_or_default();
        let mp_count = guard.mempool.len();
        let subsidy = block_subsidy(h + 1, params.halving_interval);
        let circulating_units: u64 = guard
            .utxo_set
            .utxos
            .values()
            .map(|e| e.output.value)
            .sum();
        let circulating_pct = (circulating_units as f64 / MAX_SUPPLY as f64) * 100.0;

        let recent: Vec<Value> = guard
            .blocks
            .iter()
            .rev()
            .take(20)
            .map(|b| {
                let reward: u64 = b
                    .transactions
                    .first()
                    .map(|cb| cb.outputs.iter().map(|o| o.value).sum())
                    .unwrap_or(0);
                json!({
                    "height": b.height,
                    "hash": b.hash_hex(),
                    "txs": b.transactions.len(),
                    "reward_formatted": format_coins(reward),
                    "weight": b.weight(),
                    "bits": format!("0x{:08x}", b.header.bits),
                    "nonce": b.header.nonce,
                    "timestamp": b.header.timestamp,
                })
            })
            .collect();

        let (hd_on, wlist, portfolio, activity_list) = match &store_opt {
            Some(store) => {
                let cache_key = (
                    best.clone(),
                    ctx.mempool_revision.load(Ordering::Acquire),
                    mempool_txids_digest(&guard),
                    ctx.wallet_store_revision.load(Ordering::Acquire),
                );
                let cached_hit = {
                    let cache_guard = ctx.wallet_cache.lock().unwrap_or_else(|e| e.into_inner());
                    cache_guard.as_ref().and_then(|c| {
                        if c.key == cache_key {
                            Some((
                                c.wallets_json.clone(),
                                c.portfolio.clone(),
                                c.activity_json.clone(),
                            ))
                        } else {
                            None
                        }
                    })
                };
                if let Some((list, portfolio, act)) = cached_hit {
                    (store.hd_mnemonic.is_some(), list, portfolio, act)
                } else {
                    let mut wallets_vec: Vec<&Wallet> = store.wallets.values().collect();
                    wallets_vec.sort_by_key(|w| {
                        let idx = w
                            .derivation_path
                            .as_deref()
                            .and_then(|p| p.rsplit('/').next())
                            .and_then(|seg| seg.trim_end_matches('\'').parse::<u32>().ok())
                            .unwrap_or(u32::MAX);
                        (idx, w.address.clone())
                    });
                    let scripts: Vec<Script> = wallets_vec
                        .iter()
                        .map(|w| w.script_pubkey().unwrap_or_default())
                        .collect();
                    let breakdowns = wallet_balances(&guard, &scripts);
                    let portfolio = sum_balances(&breakdowns);

                    let list: Vec<Value> = wallets_vec
                        .iter()
                        .zip(breakdowns.iter())
                        .map(|(w, b)| {
                            let mut obj = breakdown_json(b);
                            if let Some(m) = obj.as_object_mut() {
                                m.insert(
                                    "label".into(),
                                    json!(w.label.clone().unwrap_or_else(|| "Unnamed Wallet".into())),
                                );
                                m.insert("address".into(), json!(w.address));
                                m.insert(
                                    "address_type".into(),
                                    json!(format!("{:?}", w.address_type)),
                                );
                                m.insert("derivation_path".into(), json!(w.derivation_path));
                            }
                            obj
                        })
                        .collect();

                    let addr_scripts: Vec<(String, Script)> = wallets_vec
                        .iter()
                        .zip(scripts)
                        .map(|(w, s)| (w.address.clone(), s))
                        .collect();
                    let act: Vec<Value> = if addr_scripts.is_empty() {
                        Vec::new()
                    } else {
                        wallet_activity(&guard, &addr_scripts)
                            .into_iter()
                            .take(80)
                            .map(|a| {
                                json!({
                                    "txid": a.txid,
                                    "kind": a.kind,
                                    "height": a.height,
                                    "timestamp": a.timestamp,
                                    "confirmations": a.confirmations,
                                    "net_units": a.net_units,
                                    "net_formatted": format_signed_coins(a.net_units),
                                    "amount_units": a.amount_units,
                                    "amount_formatted": format_coins(a.amount_units),
                                    "fee_units": a.fee_units,
                                    "fee_formatted": a.fee_units.map(format_coins),
                                    "counterparty": a.counterparty,
                                    "wallet_address": a.wallet_address,
                                    "memo": a.memo,
                                    "maturing_in": a.maturing_in,
                                    "rbf": a.rbf,
                                })
                            })
                            .collect()
                    };

                    *ctx.wallet_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(WalletStateCache {
                        key: cache_key,
                        wallets_json: list.clone(),
                        portfolio: portfolio.clone(),
                        activity_json: act.clone(),
                    });
                    (store.hd_mnemonic.is_some(), list, portfolio, act)
                }
            }
            None => (false, Vec::new(), BalanceBreakdown::default(), Vec::new()),
        };

        (
            h,
            diff,
            best,
            mp_count,
            format_coins(subsidy),
            format_coins(circulating_units),
            circulating_pct,
            params.coinbase_maturity,
            emission_val,
            recent,
            wlist,
            portfolio,
            activity_list,
            hd_on,
        )
    };

    let logs: Vec<Value> = ctx
        .miner
        .logs
        .lock()
        .unwrap()
        .iter()
        .map(|l| json!({ "ts": l.ts, "level": l.level, "message": l.message }))
        .collect();
    let history: Vec<u64> = ctx
        .miner
        .hashrate_history
        .lock()
        .unwrap()
        .iter()
        .copied()
        .collect();

    json!({
        "network": format!("{:?}", ctx.network),
        "explorer_url": ctx.explorer_url,
        "data_dir": ctx.storage.data_dir().display().to_string(),
        "peer": ctx.peer,
        "peer_connected": ctx.peer_connected.load(Ordering::Relaxed),
        "height": height,
        "difficulty": difficulty,
        "best_hash": best_hash,
        "mempool_count": mempool_count,
        "subsidy_formatted": subsidy_formatted,
        "circulating_formatted": circulating_formatted,
        "circulating_pct": circulating_pct,
        "coinbase_maturity": coinbase_maturity,
        "emission": emission_json,
        "recent_blocks": recent_blocks,
        "wallet_encrypted": encrypted,
        "wallet_unlocked": unlocked,
        "hd_enabled": hd_enabled,
        "portfolio": breakdown_json(&portfolio_breakdown),
        "wallets": wallets_json,
        "activity": activity_json,
        "miner": {
            "running": ctx.miner.running.load(Ordering::Relaxed),
            "threads": ctx.miner.threads.load(Ordering::Relaxed),
            "max_threads": ctx.miner.max_threads,
            "hashes_total": ctx.miner.hashes_total.load(Ordering::Relaxed),
            "hashrate_hps": ctx.miner.hashrate_hps.load(Ordering::Relaxed),
            "peak_hashrate_hps": ctx.miner.peak_hashrate_hps.load(Ordering::Relaxed),
            "blocks_found": ctx.miner.blocks_found.load(Ordering::Relaxed),
            "reward_earned_formatted": format_coins(ctx.miner.reward_earned_units.load(Ordering::Relaxed)),
            "target_height": ctx.miner.current_target_height.load(Ordering::Relaxed),
            "payout_address": ctx.miner.payout_address.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "hashrate_history": history,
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
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_requires_exact_preview_amount_fee_and_recipient() {
        let req: SendReq = serde_json::from_value(json!({
            "from": "fixture-sender", "to": "fixture-recipient", "sweep": true,
            "approved_sent_units": 12345, "approved_fee_units": 123,
            "approved_recipient": "fixture-recipient"
        })).unwrap();
        assert!(req.matches_approval("fixture-recipient", 12345, 123));
        assert!(!req.matches_approval("fixture-recipient", 12346, 123));
        assert!(!req.matches_approval("fixture-recipient", 12345, 124));
        assert!(!req.matches_approval("different-recipient", 12345, 123));
        let unapproved: SendReq = serde_json::from_value(json!({"from": "fixture-sender", "to": "fixture-recipient"})).unwrap();
        assert!(!unapproved.matches_approval("fixture-recipient", 12345, 123));
    }

    #[test]
    fn explorer_url_defaults_per_network() {
        assert_eq!(default_explorer_url(Network::Mainnet), MAINNET_EXPLORER_URL);
        assert_eq!(default_explorer_url(Network::Testnet), "http://127.0.0.1:8080/");
        assert_eq!(default_explorer_url(Network::Regtest), "http://127.0.0.1:8080/");
    }
}
