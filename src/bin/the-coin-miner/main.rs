#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod miner;

use clap::Parser;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use the_coin::block::Block;
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, format_coins, parse_coins, Network, MAX_SUPPLY};
use the_coin::crypto::{is_valid_address, AddressType};
use the_coin::difficulty::difficulty_ratio;
use the_coin::network::{broadcast_tx, sync_from_peer};
use the_coin::script::Script;
use the_coin::storage::Storage;

use miner::{run_miner_loop, MinerState};

const APP_HTML: &str = include_str!("app.html");
const EXPLORER_URL: &str = "https://the-coin-mainnet-production.up.railway.app/";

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

    /// Do not auto-open the desktop window (for headless/browser-only usage).
    #[arg(long)]
    headless: bool,
}

struct AppContext {
    network: Network,
    storage: Storage,
    chain: Arc<Mutex<Blockchain>>,
    peer: Option<String>,
    peer_connected: Arc<AtomicBool>,
    auth_token: String,
    passphrase: Mutex<Option<String>>,
    miner: Arc<MinerState>,
    shutdown: Arc<AtomicBool>,
    last_ui_activity_ms: Arc<AtomicU64>,
    closing_since_ms: Arc<AtomicU64>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Deserialize)]
struct InitHdReq {
    mnemonic: Option<String>,
    #[serde(default = "default_word_count")]
    words: usize,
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
    #[serde(default = "default_segwit")]
    r#type: String,
}

#[derive(Deserialize)]
struct ExportReq {
    address: Option<String>,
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
struct ThreadsReq {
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

#[cfg(target_os = "windows")]
fn find_app_browser() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Microsoft\Edge\Application\msedge.exe"));
        candidates.push(PathBuf::from(&local).join(r"Google\Chrome\Application\chrome.exe"));
        candidates.push(
            PathBuf::from(&local).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        );
    }
    candidates.into_iter().find(|p| p.exists())
}

#[cfg(target_os = "macos")]
fn find_app_browser() -> Option<PathBuf> {
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn find_app_browser() -> Option<PathBuf> {
    let candidates = [
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/microsoft-edge",
        "/usr/bin/brave-browser",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

fn launch_desktop_window(url: &str, data_dir: &Path) {
    if let Some(browser) = find_app_browser() {
        let profile_dir = data_dir.join("ui-window-profile");
        let _ = std::fs::create_dir_all(&profile_dir);
        let child = Command::new(browser)
            .arg(format!("--app={url}"))
            .arg("--window-size=1280,860")
            .arg(format!("--user-data-dir={}", profile_dir.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions")
            .spawn();
        if child.is_ok() {
            return;
        }
    }
    // Fallback: open in system default browser.
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn open_folder_in_file_manager(dir: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("explorer.exe").arg(dir).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(dir).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(dir).spawn();
}

fn main() {
    let cli = Cli::parse();
    let network = Network::parse(&cli.network).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });

    let data_dir = cli.data_dir.unwrap_or_else(|| default_data_dir(network));
    let _ = std::fs::create_dir_all(&data_dir);
    let storage = Storage::new(&data_dir);

    let chain_obj = if storage.chain_exists() {
        storage.load_chain().unwrap_or_else(|_| {
            let c = Blockchain::init_canonical_genesis(network);
            let _ = storage.save_chain(&c);
            c
        })
    } else {
        let c = Blockchain::init_canonical_genesis(network);
        let _ = storage.save_chain(&c);
        c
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

    let ctx = Arc::new(AppContext {
        network,
        storage,
        chain: Arc::new(Mutex::new(chain_obj)),
        peer: peer.clone(),
        peer_connected: Arc::new(AtomicBool::new(false)),
        auth_token: auth_token.clone(),
        passphrase: Mutex::new(None),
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
                let mut working_copy = ctx_sync.chain.lock().unwrap().clone();
                match sync_from_peer(p, &mut working_copy) {
                    Ok(true) => {
                        ctx_sync.peer_connected.store(true, Ordering::Relaxed);
                        let new_h = working_copy.height();
                        {
                            let mut guard = ctx_sync.chain.lock().unwrap();
                            if working_copy.total_chainwork() > guard.total_chainwork() {
                                *guard = working_copy;
                                let _ = ctx_sync.storage.save_chain(&guard);
                            }
                        }
                        ctx_sync
                            .miner
                            .log("sync", format!("Synced with {p} -> height #{new_h}"));
                    }
                    Ok(false) => {
                        ctx_sync.peer_connected.store(true, Ordering::Relaxed);
                        let cur_h = ctx_sync.chain.lock().unwrap().height();
                        ctx_sync
                            .miner
                            .log("sync", format!("Up to date with {p} at height #{cur_h}"));
                    }
                    Err(e) => {
                        ctx_sync.peer_connected.store(false, Ordering::Relaxed);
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
    let launch_url = format!("http://{actual_addr}/?token={auth_token}");

    println!("The Coin Miner & Wallet ({network:?})");
    println!("UI URL: {launch_url}");
    println!("Data dir: {}", data_dir.display());

    // Start local HTTP server on background thread.
    let server_ctx = Arc::clone(&ctx);
    let server_handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !server_ctx.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let c = Arc::clone(&server_ctx);
                    thread::spawn(move || handle_http(&mut stream, &c));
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

    // Launch standalone desktop app window unless --headless was requested.
    // Lifecycle is tracked via UI heartbeat + pagehide beacon (never launcher PID,
    // which exits early when Edge/Chrome Startup Boost hands off to an existing process).
    if !cli.headless {
        launch_desktop_window(&launch_url, &data_dir);
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let now = now_ms();
            let closing = ctx.closing_since_ms.load(Ordering::Relaxed);
            if closing > 0 && now.saturating_sub(closing) >= 4_000 {
                ctx.miner.running.store(false, Ordering::SeqCst);
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
            let last_seen = ctx.last_ui_activity_ms.load(Ordering::Relaxed);
            if last_seen > 0 && now.saturating_sub(last_seen) >= 30_000 {
                ctx.miner.running.store(false, Ordering::SeqCst);
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
        }
    } else {
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
        }
    }

    ctx.miner.running.store(false, Ordering::SeqCst);
    ctx.shutdown.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
}

fn read_request(
    stream: &mut TcpStream,
) -> Option<(String, String, Option<String>, Vec<(String, String)>, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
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
    let (path_part, query_part) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_path.to_string(), None),
    };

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
    Some((method, path_part, query_part, headers, body))
}

fn query_token_matches(query: Option<&str>, expected: &str) -> bool {
    let Some(q) = query else { return false };
    q.split('&').any(|pair| {
        matches!(pair.split_once('='), Some(("token", val)) if val == expected)
    })
}

fn handle_http(stream: &mut TcpStream, ctx: &Arc<AppContext>) {
    let Some((method, path, query, headers, body)) = read_request(stream) else {
        return;
    };

    if method == "GET" && (path == "/" || path == "/index.html") {
        ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
        ctx.closing_since_ms.store(0, Ordering::Relaxed);
        send_http(stream, "200 OK", "text/html; charset=utf-8", APP_HTML);
        return;
    }

    let expected_auth = format!("Bearer {}", ctx.auth_token);
    let header_authed = headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == &expected_auth);
    let bye_authed = method == "POST"
        && path == "/api/bye"
        && query_token_matches(query.as_deref(), &ctx.auth_token);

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

    match (method.as_str(), path.as_str()) {
        ("GET", "/api/state") => send_json(stream, "200 OK", &build_state(ctx)),
        ("POST", "/api/sync") => {
            let Some(ref peer) = ctx.peer else {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "No seed peer configured" }),
                );
                return;
            };
            let mut working_copy = ctx.chain.lock().unwrap().clone();
            match sync_from_peer(peer, &mut working_copy) {
                Ok(updated) => {
                    ctx.peer_connected.store(true, Ordering::Relaxed);
                    let final_height = if updated {
                        let mut guard = ctx.chain.lock().unwrap();
                        if working_copy.total_chainwork() > guard.total_chainwork() {
                            *guard = working_copy;
                            let _ = ctx.storage.save_chain(&guard);
                        }
                        guard.height()
                    } else {
                        ctx.chain.lock().unwrap().height()
                    };
                    let msg = if updated {
                        format!("Synced new blocks from {peer} -> height #{final_height}")
                    } else {
                        format!("Already up to date at height #{final_height}")
                    };
                    ctx.miner.log("sync", msg.clone());
                    send_json(
                        stream,
                        "200 OK",
                        &json!({ "updated": updated, "height": final_height, "message": msg }),
                    );
                }
                Err(e) => {
                    ctx.peer_connected.store(false, Ordering::Relaxed);
                    ctx.miner.log("warn", format!("Sync failed: {e}"));
                    send_json(stream, "502 Bad Gateway", &json!({ "error": e }));
                }
            }
        }
        ("POST", "/api/wallets/quick-setup") => {
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    let (mnemonic, created_hd) = if let Some(ref existing) = store.hd_mnemonic {
                        (existing.clone(), false)
                    } else {
                        match store.init_hd_seed(None, 12) {
                            Ok(phrase) => (phrase, true),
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
                    if let Err(e) = ctx.storage.save_wallets(&store, pass.as_deref()) {
                        send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e.to_string() }),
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
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/init-hd") => {
            let req = serde_json::from_str::<InitHdReq>(&body).unwrap_or(InitHdReq {
                mnemonic: None,
                words: 12,
            });
            let words = if req.words == 24 { 24 } else { 12 };
            let custom_mnemonic = req.mnemonic.and_then(|s| {
                let t = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    if custom_mnemonic.is_none() {
                        if let Some(ref existing) = store.hd_mnemonic {
                            send_json(
                                stream,
                                "200 OK",
                                &json!({ "mnemonic": existing, "existing": true }),
                            );
                            return;
                        }
                    }
                    let is_restore = custom_mnemonic.is_some();
                    match store.init_hd_seed(custom_mnemonic, words) {
                        Ok(phrase) => {
                            if is_restore {
                                store.next_hd_index = 0;
                                let _ = store.derive_next_hd_wallet(
                                    Some("Restored #0".into()),
                                    AddressType::Segwit,
                                    ctx.network,
                                );
                            }
                            let _ = ctx.storage.save_wallets(&store, pass.as_deref());
                            ctx.miner.log(
                                "info",
                                if is_restore {
                                    "Restored BIP39 HD wallet seed and derived primary SegWit address."
                                } else {
                                    "Generated new BIP39 HD master recovery phrase."
                                },
                            );
                            send_json(
                                stream,
                                "200 OK",
                                &json!({ "mnemonic": phrase, "existing": false, "restored": is_restore }),
                            );
                        }
                        Err(e) => send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": e.to_string() }),
                        ),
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
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => {
                    let w = store.create_wallet(label, addr_type, ctx.network);
                    let _ = ctx.storage.save_wallets(&store, pass.as_deref());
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
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(mut store) => match store.import_private_key_hex(
                    &req.private_key_hex,
                    label,
                    addr_type,
                    ctx.network,
                ) {
                    Ok(w) => {
                        let _ = ctx.storage.save_wallets(&store, pass.as_deref());
                        ctx.miner
                            .log("info", format!("Imported private key -> {}", w.address));
                        send_json(
                            stream,
                            "200 OK",
                            &json!({ "address": w.address, "label": w.label }),
                        );
                    }
                    Err(e) => {
                        send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() }))
                    }
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/export") => {
            let req = serde_json::from_str::<ExportReq>(&body).unwrap_or(ExportReq { address: None });
            let pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(pass.as_deref()) {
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
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e.to_string() })),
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
                    ctx.miner.log("info", "Wallet vault unlocked.");
                    send_json(stream, "200 OK", &json!({ "unlocked": true }));
                }
                Err(e) => send_json(stream, "401 Unauthorized", &json!({ "error": e.to_string() })),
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
            *ctx.passphrase.lock().unwrap() = None;
            ctx.miner.log("info", "Wallet vault locked.");
            send_json(stream, "200 OK", &json!({ "locked": true }));
        }
        ("POST", "/api/wallets/encrypt") => {
            let Ok(req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.len() < 8 {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Passphrase must be at least 8 characters" }),
                );
                return;
            }
            let cur_pass = ctx.passphrase.lock().unwrap().clone();
            match ctx.storage.load_wallets(cur_pass.as_deref()) {
                Ok(store) => match ctx.storage.save_wallets(&store, Some(&req.passphrase)) {
                    Ok(()) => {
                        *ctx.passphrase.lock().unwrap() = Some(req.passphrase);
                        ctx.miner.log(
                            "info",
                            "Wallet vault encrypted with ChaCha20-Poly1305 + PBKDF2.",
                        );
                        send_json(stream, "200 OK", &json!({ "encrypted": true }));
                    }
                    Err(e) => send_json(
                        stream,
                        "500 Internal Server Error",
                        &json!({ "error": e.to_string() }),
                    ),
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/send") => {
            let Ok(req) = serde_json::from_str::<SendReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let amount_units = match parse_coins(&req.amount) {
                Ok(v) if v > 0 => v,
                Ok(_) => {
                    send_json(
                        stream,
                        "400 Bad Request",
                        &json!({ "error": "Amount must be greater than 0" }),
                    );
                    return;
                }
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
            let store = match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    send_json(stream, "401 Unauthorized", &json!({ "error": e.to_string() }));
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
            let memo = req.memo.and_then(|m| {
                let t = m.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t.into_bytes())
                }
            });

            let mut guard = ctx.chain.lock().unwrap();
            match guard.create_and_queue_tx(
                sender,
                &recipient,
                amount_units,
                fee_units,
                req.rbf,
                0,
                memo,
            ) {
                Ok(tx) => {
                    let _ = ctx.storage.save_chain(&guard);
                    let peer_ack = ctx.peer.as_deref().map(|p| {
                        broadcast_tx(p, &tx, ctx.network)
                            .unwrap_or_else(|e| format!("peer err: {e}"))
                    });
                    ctx.miner.log(
                        "info",
                        format!(
                            "Sent {} -> {}... (txid {}..., peer={})",
                            format_coins(amount_units),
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
                            "peer_ack": peer_ack,
                        }),
                    );
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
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
            if ctx.miner.running.swap(true, Ordering::SeqCst) {
                send_json(stream, "200 OK", &json!({ "status": "already_running" }));
                return;
            }
            let threads = req.threads.clamp(1, ctx.miner.max_threads);
            ctx.miner.threads.store(threads as u64, Ordering::Relaxed);
            *ctx.miner.payout_address.lock().unwrap() = to.to_string();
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
            thread::spawn(move || run_miner_loop(net, peer, storage, chain, miner, peer_conn));

            send_json(
                stream,
                "200 OK",
                &json!({ "status": "started", "threads": threads }),
            );
        }
        ("POST", "/api/miner/stop") => {
            ctx.miner.running.store(false, Ordering::SeqCst);
            ctx.miner.hashrate_hps.store(0, Ordering::Relaxed);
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
            ctx.miner.running.store(false, Ordering::SeqCst);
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

fn build_state(ctx: &AppContext) -> Value {
    let encrypted = ctx.storage.is_wallet_encrypted();
    let pass = ctx.passphrase.lock().unwrap().clone();
    let unlocked = !encrypted || pass.is_some();

    let (
        height,
        difficulty,
        best_hash,
        mempool_count,
        subsidy_formatted,
        circulating_formatted,
        circulating_pct,
        coinbase_maturity,
        recent_blocks,
        wallets_json,
        hd_enabled,
        total_units_all,
        spendable_units_all,
    ) = {
        let guard = ctx.chain.lock().unwrap();
        let params = guard.network.params();
        let tip = guard.tip().ok();
        let h = guard.height();
        let diff = tip
            .map(|b| difficulty_ratio(b.header.bits, params.pow_limit_bits))
            .unwrap_or(1.0);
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

        let mut total_all = 0u64;
        let mut spendable_all = 0u64;
        let (hd_on, wlist) = if unlocked {
            match ctx.storage.load_wallets(pass.as_deref()) {
                Ok(store) => {
                    let list: Vec<Value> = store
                        .wallets
                        .values()
                        .map(|w| {
                            let t = guard.utxo_set.balance_of(&w.address, ctx.network).unwrap_or(0);
                            let s = guard
                                .utxo_set
                                .spendable_balance_of(&w.address, ctx.network, h + 1)
                                .unwrap_or(0);
                            let u = Script::from_address(&w.address, ctx.network)
                                .map(|sc| guard.utxo_set.find_by_script(&sc).len())
                                .unwrap_or(0);
                            total_all = total_all.saturating_add(t);
                            spendable_all = spendable_all.saturating_add(s);
                            json!({
                                "label": w.label.clone().unwrap_or_else(|| "Unnamed Wallet".into()),
                                "address": w.address,
                                "address_type": format!("{:?}", w.address_type),
                                "derivation_path": w.derivation_path,
                                "total_units": t,
                                "spendable_units": s,
                                "total_formatted": format_coins(t),
                                "spendable_formatted": format_coins(s),
                                "immature_formatted": format_coins(t.saturating_sub(s)),
                                "utxo_count": u,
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

        (
            h,
            diff,
            best,
            mp_count,
            format_coins(subsidy),
            format_coins(circulating_units),
            circulating_pct,
            params.coinbase_maturity,
            recent,
            wlist,
            hd_on,
            total_all,
            spendable_all,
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
        "explorer_url": EXPLORER_URL,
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
        "recent_blocks": recent_blocks,
        "wallet_encrypted": encrypted,
        "wallet_unlocked": unlocked,
        "hd_enabled": hd_enabled,
        "portfolio": {
            "total_formatted": format_coins(total_units_all),
            "spendable_formatted": format_coins(spendable_units_all),
            "immature_formatted": format_coins(total_units_all.saturating_sub(spendable_units_all)),
        },
        "wallets": wallets_json,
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
            "payout_address": ctx.miner.payout_address.lock().unwrap().clone(),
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
