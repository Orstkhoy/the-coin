//! Public Web Portal & Block Explorer for The Coin; signing remains on the client.
//!
//! Security guarantees:
//! - The explorer server never generates, holds, receives, or signs private keys; combined serve accepts signed transactions.
//! - Wallet generation runs client-side in the browser; public chain lookups and signed broadcasts use the network.
//! - Per-IP sliding-window HTTP rate limiting + bounded request size + strict CSP & security headers.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::balance::{script_to_address, wallet_activity, wallet_balance};
use crate::block::Block;
use crate::blockchain::Blockchain;
use crate::constants::{block_subsidy, format_coins, Network, MAX_BLOCK_WEIGHT, MAX_SUPPLY};
use crate::crypto::{decode_address, hash_to_hex, DecodedAddress};
use crate::difficulty::difficulty_ratio;
use crate::ledger::networks::currency_spec_json;
use crate::merkle::verify_merkle_proof;
use crate::network::RelayHandle;
use crate::script::{Opcode, Script};
use crate::storage::Storage;
use crate::transaction::Transaction;

const EXPLORER_HTML: &str = include_str!("../web/explorer.html");
const MAX_HTTP_REQ_PER_MIN: u32 = 180;
const MAX_CONCURRENT_HTTP: usize = 64;
const MAX_EXPLORER_BODY_BYTES: usize = 524_288;
const EXPLORER_READ_DEADLINE: Duration = Duration::from_secs(10);

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Extract and validate the rightmost non-empty IP from an `X-Forwarded-For` header (appended by
/// the trusted proxy) rather than the client-spoofable leftmost value. Rejects non-IP strings.
fn extract_forwarded_ip(header_val: &str) -> Option<String> {
    header_val
        .rsplit(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

struct HttpConnGuard(Arc<AtomicUsize>);
impl Drop for HttpConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback() || v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn run_explorer(listen_addr: &str, storage: Storage) -> Result<(), String> {
    run_explorer_with_state(listen_addr, storage, None, None)
}

pub fn run_explorer_with_state(
    listen_addr: &str,
    storage: Storage,
    shared_state: Option<Arc<Mutex<Blockchain>>>,
    p2p_relay_addr: Option<String>,
) -> Result<(), String> {
    run_explorer_with_relay(listen_addr, storage, shared_state, p2p_relay_addr, None)
}

pub fn run_explorer_with_relay(
    listen_addr: &str,
    storage: Storage,
    shared_state: Option<Arc<Mutex<Blockchain>>>,
    p2p_relay_addr: Option<String>,
    relay_handle: Option<RelayHandle>,
) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind Block Explorer on {listen_addr}: {e}"))?;
    run_explorer_on_listener(listener, storage, shared_state, p2p_relay_addr, relay_handle)
}
pub fn run_explorer_on_listener(
    listener: TcpListener,
    storage: Storage,
    shared_state: Option<Arc<Mutex<Blockchain>>>,
    p2p_relay_addr: Option<String>,
    relay_handle: Option<RelayHandle>,
) -> Result<(), String> {
    let listen_addr = listener.local_addr().map_err(|e| e.to_string())?;
    println!(
        "[Explorer] Local-signing web portal and block explorer listening at http://{listen_addr}"
    );

    let rate_map: Arc<Mutex<HashMap<String, (Instant, u32)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let tx_write_lock: Arc<Mutex<()>> = Arc::new(Mutex::new(()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let storage = Arc::new(storage);
    let p2p_relay_addr = Arc::new(p2p_relay_addr);

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_HTTP {
            send_json(
                &mut stream,
                "503 Service Unavailable",
                &json!({ "error": "Server busy — try again shortly" }),
            );
            continue;
        }
        active_conns.fetch_add(1, Ordering::Relaxed);
        let guard = HttpConnGuard(Arc::clone(&active_conns));
        let st = Arc::clone(&storage);
        let rm = Arc::clone(&rate_map);
        let shared = shared_state.as_ref().map(Arc::clone);
        let relay = Arc::clone(&p2p_relay_addr);
        let handle = relay_handle.clone();
        let write_lock = Arc::clone(&tx_write_lock);
        thread::spawn(move || {
            let _guard = guard;
            handle_request_full(
                &mut stream,
                &st,
                &rm,
                shared.as_ref(),
                relay.as_deref(),
                handle.as_ref(),
                &write_lock,
            );
        });
    }
    Ok(())
}

fn allow_ip(map: &mut HashMap<String, (Instant, u32)>, ip: &str) -> bool {
    let now = Instant::now();
    if map.len() >= 4096 {
        map.retain(|_, (ts, _)| now.duration_since(*ts).as_secs() < 60);
    }
    if map.len() >= 8_192 && !map.contains_key(ip) {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    let entry = map.entry(ip.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0).as_secs() >= 60 {
        *entry = (now, 1);
        true
    } else {
        entry.1 += 1;
        entry.1 <= MAX_HTTP_REQ_PER_MIN
    }
}

#[derive(Default)]
struct ExplorerResponseCache {
    key: (String, u64, Vec<(crate::crypto::Hash256, u64, usize, usize)>),
    status_json: Option<Value>,
    metrics_text: Option<String>,
}

static EXPLORER_CACHE: OnceLock<Mutex<ExplorerResponseCache>> = OnceLock::new();

fn chain_cache_key(chain: &Blockchain) -> (String, u64, Vec<(crate::crypto::Hash256, u64, usize, usize)>) {
    let tip = chain.tip().ok().map(Block::hash_hex).unwrap_or_default();
    let mut ids: Vec<_> = chain.mempool.entries.iter()
        .map(|(id, entry)| (*id, entry.fee, entry.vsize, entry.weight)).collect();
    ids.sort_unstable();
    (tip, chain.height(), ids)
}

fn with_chain<T, F>(
    storage: &Storage,
    shared_state: Option<&Arc<Mutex<Blockchain>>>,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&Blockchain) -> T,
{
    if let Some(state) = shared_state {
        let guard = lock_unpoisoned(state);
        Ok(f(&guard))
    } else {
        let chain = storage.load_chain().map_err(|e| e.to_string())?;
        Ok(f(&chain))
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn handle_request(
    stream: &mut TcpStream,
    storage: &Storage,
    rate_map: &Mutex<HashMap<String, (Instant, u32)>>,
) {
    handle_request_with_state(stream, storage, rate_map, None, None);
}

#[cfg_attr(not(test), allow(dead_code))]
fn handle_request_with_state(
    stream: &mut TcpStream,
    storage: &Storage,
    rate_map: &Mutex<HashMap<String, (Instant, u32)>>,
    shared_state: Option<&Arc<Mutex<Blockchain>>>,
    p2p_relay_addr: Option<&str>,
) {
    static STANDALONE_TX_LOCK: Mutex<()> = Mutex::new(());
    handle_request_full(
        stream,
        storage,
        rate_map,
        shared_state,
        p2p_relay_addr,
        None,
        &STANDALONE_TX_LOCK,
    );
}

fn handle_request_full(
    stream: &mut TcpStream,
    storage: &Storage,
    rate_map: &Mutex<HashMap<String, (Instant, u32)>>,
    shared_state: Option<&Arc<Mutex<Blockchain>>>,
    _p2p_relay_addr: Option<&str>,
    relay_handle: Option<&RelayHandle>,
    _tx_write_lock: &Mutex<()>,
) {
    let deadline = Instant::now() + EXPLORER_READ_DEADLINE;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 32768 {
                    return;
                }
            }
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = head_str.lines();
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let is_head = method == "HEAD";
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    let mut content_length: Option<usize> = None;
    let mut forwarded_ip: Option<String> = None;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                send_json_opts(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Transfer-Encoding is not supported; send Content-Length" }),
                    is_head,
                );
                return;
            }
            if k.trim().eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    send_json_opts(
                        stream,
                        "400 Bad Request",
                        &json!({ "error": "Duplicate Content-Length header" }),
                        is_head,
                    );
                    return;
                }
                let Ok(parsed) = v.trim().parse::<usize>() else {
                    send_json_opts(
                        stream,
                        "400 Bad Request",
                        &json!({ "error": "Invalid Content-Length header" }),
                        is_head,
                    );
                    return;
                };
                content_length = Some(parsed);
            } else if k.trim().eq_ignore_ascii_case("x-forwarded-for") {
                forwarded_ip = extract_forwarded_ip(v);
            } else if k.trim().eq_ignore_ascii_case("expect")
                && v.trim().to_ascii_lowercase().contains("100-continue")
            {
                expect_continue = true;
            }
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_EXPLORER_BODY_BYTES {
        send_json_opts(
            stream,
            "413 Payload Too Large",
            &json!({ "error": "Request body exceeds 512 KiB limit" }),
            is_head,
        );
        return;
    }

    let peer_ip_opt = stream.peer_addr().ok().map(|a| a.ip());
    let client_ip = match (peer_ip_opt, forwarded_ip) {
        (Some(ip), Some(fwd)) if is_trusted_proxy_ip(ip) && !fwd.is_empty() => fwd,
        (Some(ip), _) => ip.to_string(),
        (None, _) => "unknown".into(),
    };
    let allowed = {
        let mut guard = lock_unpoisoned(rate_map);
        allow_ip(&mut guard, &client_ip)
    };
    if !allowed {
        send_json_opts(
            stream,
            "429 Too Many Requests",
            &json!({ "error": "Rate limit exceeded — slow down requests" }),
            is_head,
        );
        return;
    }

    if method == "POST" && (path == "/api/tx" || path == "/transactions/send") {
        if expect_continue && raw.len().saturating_sub(header_end) < content_length {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        while raw.len().saturating_sub(header_end) < content_length {
            let now = Instant::now();
            if now >= deadline {
                send_json(
                    stream,
                    "408 Request Timeout",
                    &json!({ "error": "Request read deadline exceeded" }),
                );
                return;
            }
            let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        if raw.len().saturating_sub(header_end) < content_length {
            send_json(
                stream,
                "400 Bad Request",
                &json!({ "error": "Incomplete request body (truncated before Content-Length)" }),
            );
            return;
        }
        let body = String::from_utf8_lossy(&raw[header_end..header_end + content_length])
            .trim()
            .to_string();
        let raw_hex = if body.starts_with('{') {
            serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("tx")
                        .or_else(|| v.get("hex"))
                        .and_then(|x| x.as_str())
                        .map(String::from)
                })
                .unwrap_or(body)
        } else {
            body
        };

        let tx = match Transaction::from_bitcoin_hex(&raw_hex) {
            Ok(t) => t,
            Err(e) => {
                send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() }));
                return;
            }
        };
        let txid = tx.txid_hex();
        let Some(state) = shared_state.filter(|_| relay_handle.is_some()) else {
            send_json(stream, "503 Service Unavailable", &json!({
                "error": "This explorer is read-only. Submit through a node started with the-coin serve."
            }));
            return;
        };
        let persisted = {
            let mut guard = lock_unpoisoned(state);
            if let Some(entry) = guard.mempool.entries.get(&tx.txid()) {
                // A caller can retry an uncertain/lost relay without replacing a valid tx.
                let relay_queued = relay_handle.unwrap().relay_tx(&entry.tx);
                drop(guard);
                send_json(stream, "200 OK", &json!({
                    "txid": txid, "status": "queued", "relay_queued": relay_queued
                }));
                return;
            }
            match guard.queue_transaction_persisted_with_id(tx.clone(), |c, id| storage.save_mempool_admission(c, id)) {
                Ok(_) => Ok(()),
                Err(crate::storage::StorageError::Chain(e)) => Err(("400 Bad Request", e.to_string())),
                Err(e) => {
                    eprintln!("[Explorer] Failed to commit transaction: {e}");
                    Err(("500 Internal Server Error", "Local storage unavailable".into()))
                }
            }
        };
        match persisted {
            Ok(()) => {
                let relay_queued = relay_handle.unwrap().relay_tx(&tx);
                send_json(stream, "200 OK", &json!({
                    "txid": txid, "status": "queued", "relay_queued": relay_queued
                }));
            }
            Err((status, msg)) => send_json(stream, status, &json!({ "error": msg })),
        }
        return;
    }

    if method != "GET" && method != "HEAD" {
        send_json(
            stream,
            "405 Method Not Allowed",
            &json!({ "error": "Public explorer is strictly read-only (only signed POST /api/tx broadcast allowed)" }),
        );
        return;
    }

    let send_json = |s: &mut TcpStream, status: &str, value: &Value| {
        send_json_opts(s, status, value, is_head);
    };
    let send_http = |s: &mut TcpStream, status: &str, content_type: &str, body: &str| {
        send_http_opts(s, status, content_type, body, is_head);
    };

    match path.as_str() {
        "/" | "/index.html" => {
            send_http(stream, "200 OK", "text/html; charset=utf-8", EXPLORER_HTML);
        }
        "/api/health" => {
            let ready = relay_handle.is_none_or(RelayHandle::worker_alive);
            let (bytes, jobs, drops) = relay_handle.map(RelayHandle::queue_usage).unwrap_or_default();
            send_json(stream, if ready { "200 OK" } else { "503 Service Unavailable" }, &json!({
                "ready": ready,
                "mode": if relay_handle.is_some() { "node" } else { "read_only" },
                "relay_queue_bytes": bytes, "relay_queue_jobs": jobs,
                "relay_enqueue_rejections": drops,
            }));
        }
        "/metrics" => {
            let res = with_chain(storage, shared_state, |chain| {
                let key = chain_cache_key(chain);
                let cache = EXPLORER_CACHE.get_or_init(|| Mutex::new(ExplorerResponseCache::default()));
                let mut c = lock_unpoisoned(cache);
                if c.key != key {
                    *c = ExplorerResponseCache { key, ..Default::default() };
                }
                if let Some(ref hit) = c.metrics_text {
                    return hit.clone();
                }
                let built = build_prometheus_metrics(chain);
                c.metrics_text = Some(built.clone());
                built
            });
            match res {
                Ok(mut body) => {
                    if let Some(relay) = relay_handle {
                        let (bytes, jobs, drops) = relay.queue_usage();
                        body.push_str(&format!("thecoin_relay_queue_bytes {bytes}\nthecoin_relay_queue_jobs {jobs}\nthecoin_relay_enqueue_rejections_total {drops}\n"));
                    }
                    send_http(stream, "200 OK", "text/plain; version=0.0.4; charset=utf-8", &body)
                },
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        "/api/headers" => {
            let query = raw_path.split_once('?').map_or("", |(_, query)| query);
            let mut start = 0usize;
            let mut count = 512usize;
            for field in query.split('&').filter(|f| !f.is_empty()) {
                let parsed = field.split_once('=').and_then(|(k, v)| Some((k, v.parse::<usize>().ok()?)));
                match parsed {
                    Some(("from", n)) => start = n,
                    Some(("count", n @ 1..=512)) => count = n,
                    _ => { send_json(stream, "400 Bad Request", &json!({"error":"invalid header range"})); return; }
                }
            }
            let headers_res: Result<Vec<String>, String> = if let Some(state) = shared_state {
                let guard = lock_unpoisoned(state);
                Ok(guard
                    .blocks
                    .get(start..)
                    .unwrap_or_default()
                    .iter()
                    .take(count)
                    .map(|b| hex::encode(b.header.serialize_bytes()))
                    .collect())
            } else {
                storage
                    .header_page(start as u64, count)
                    .map_err(|e| e.to_string())
            };
            match headers_res {
                Ok(headers) => send_json(stream, "200 OK", &json!({"from": start, "headers": headers})),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({"error": e})),
            }
        }
        "/api/status" => {
            let res = with_chain(storage, shared_state, |chain| {
                let key = chain_cache_key(chain);
                let cache = EXPLORER_CACHE.get_or_init(|| Mutex::new(ExplorerResponseCache::default()));
                let mut c = lock_unpoisoned(cache);
                if c.key != key {
                    *c = ExplorerResponseCache { key, ..Default::default() };
                }
                if let Some(ref hit) = c.status_json {
                    return hit.clone();
                }
                let built = build_status(chain);
                c.status_json = Some(built.clone());
                built
            });
            match res {
                Ok(v) => send_json(stream, "200 OK", &v),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        "/api/network-params" => {
            match with_chain(storage, shared_state, |chain| currency_spec_json(chain.network)) {
                Ok(v) => send_json(stream, "200 OK", &v),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        "/api/fee-estimates" => match with_chain(storage, shared_state, |chain| {
            let rates: Vec<f64> = chain.mempool.entries.values().map(|e| e.fee_rate()).collect();
            let fast = if rates.is_empty() {
                2
            } else {
                (rates.iter().cloned().fold(0.0_f64, f64::max).ceil() as u64).max(1)
            };
            json!({
                "1": fast,
                "3": fast.max(1),
                "6": 1,
                "144": 1,
            })
        }) {
            Ok(v) => send_json(stream, "200 OK", &v),
            Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
        },
        p if p.starts_with("/api/block/") => {
            let id = percent_decode(p.trim_start_matches("/api/block/"));
            match with_chain(storage, shared_state, |chain| {
                find_block(chain, &id).map(|b| block_detail_json(b, chain.network))
            }) {
                Ok(Some(v)) => send_json(stream, "200 OK", &v),
                Ok(None) => send_json(
                    stream,
                    "404 Not Found",
                    &json!({ "error": format!("Block '{id}' not found") }),
                ),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/tx/") && p.ends_with("/hex") => {
            let txid = percent_decode(
                p.trim_start_matches("/api/tx/")
                    .trim_end_matches("/hex"),
            );
            match with_chain(storage, shared_state, |chain| find_raw_tx_hex(chain, &txid)) {
                Ok(Some(hex_str)) => send_http(stream, "200 OK", "text/plain; charset=utf-8", &hex_str),
                Ok(None) => send_json(
                    stream,
                    "404 Not Found",
                    &json!({ "error": format!("Transaction '{txid}' not found") }),
                ),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/tx/") => {
            let txid = percent_decode(p.trim_start_matches("/api/tx/"));
            match with_chain(storage, shared_state, |chain| find_tx_json(chain, &txid)) {
                Ok(Some(v)) => send_json(stream, "200 OK", &v),
                Ok(None) => send_json(
                    stream,
                    "404 Not Found",
                    &json!({ "error": format!("Transaction '{txid}' not found") }),
                ),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/address/") && p.ends_with("/utxo") => {
            let addr = percent_decode(
                p.trim_start_matches("/api/address/")
                    .trim_end_matches("/utxo"),
            );
            match with_chain(storage, shared_state, |chain| {
                address_utxos_esplora_json(chain, &addr)
            }) {
                Ok(Ok(v)) => send_json(stream, "200 OK", &v),
                Ok(Err(msg)) => send_json(stream, "400 Bad Request", &json!({ "error": msg })),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/address/") && p.ends_with("/txs") => {
            let addr = percent_decode(
                p.trim_start_matches("/api/address/")
                    .trim_end_matches("/txs"),
            );
            match with_chain(storage, shared_state, |chain| address_txs_json(chain, &addr)) {
                Ok(Ok(v)) => send_json(stream, "200 OK", &v),
                Ok(Err(msg)) => send_json(stream, "400 Bad Request", &json!({ "error": msg })),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/balance/") => {
            let addr = percent_decode(p.trim_start_matches("/api/balance/"));
            match with_chain(storage, shared_state, |chain| address_detail_json(chain, &addr)) {
                Ok(Ok(v)) => send_json(stream, "200 OK", &v),
                Ok(Err(msg)) => send_json(stream, "400 Bad Request", &json!({ "error": msg })),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        p if p.starts_with("/api/search/") => {
            let q = percent_decode(p.trim_start_matches("/api/search/"))
                .trim()
                .to_string();
            match with_chain(storage, shared_state, |chain| {
                if let Some(b) = find_block(chain, &q) {
                    Some(json!({ "kind": "block", "data": block_detail_json(b, chain.network) }))
                } else if let Some(tx) = find_tx_json(chain, &q) {
                    Some(json!({ "kind": "tx", "data": tx }))
                } else if let Ok(addr) = address_detail_json(chain, &q) {
                    Some(json!({ "kind": "address", "data": addr }))
                } else {
                    None
                }
            }) {
                Ok(Some(v)) => send_json(stream, "200 OK", &v),
                Ok(None) => send_json(
                    stream,
                    "404 Not Found",
                    &json!({ "error": format!("No block, transaction, or valid address matched '{q}'") }),
                ),
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e })),
            }
        }
        _ => send_http(stream, "404 Not Found", "text/plain; charset=utf-8", "Not Found"),
    }
}

fn build_prometheus_metrics(chain: &Blockchain) -> String {
    let height = chain.height();
    let mempool_tx_count = chain.mempool.len();
    let mempool_weight_bytes: usize = chain.mempool.entries.values().map(|e| e.weight).sum();
    let utxo_count = chain.utxo_set.len();
    let emission = chain.emission_status();
    let difficulty_bits = emission.effective_bits;
    let throttle_active = if emission.throttled { 1 } else { 0 };
    let total_supply_units: u64 = chain.utxo_set.utxos.values().map(|e| e.output.value).sum();

    format!(
        concat!(
            "# HELP thecoin_block_height Current best blockchain height.\n",
            "# TYPE thecoin_block_height gauge\n",
            "thecoin_block_height {height}\n",
            "# HELP thecoin_mempool_tx_count Number of transactions currently in the mempool.\n",
            "# TYPE thecoin_mempool_tx_count gauge\n",
            "thecoin_mempool_tx_count {mempool_tx_count}\n",
            "# HELP thecoin_mempool_weight_bytes Total weight of transactions in the mempool in weight units.\n",
            "# TYPE thecoin_mempool_weight_bytes gauge\n",
            "thecoin_mempool_weight_bytes {mempool_weight_bytes}\n",
            "# HELP thecoin_utxo_count Number of unspent transaction outputs in the UTXO set.\n",
            "# TYPE thecoin_utxo_count gauge\n",
            "thecoin_utxo_count {utxo_count}\n",
            "# HELP thecoin_difficulty_bits Compact nBits target for the next block.\n",
            "# TYPE thecoin_difficulty_bits gauge\n",
            "thecoin_difficulty_bits {difficulty_bits}\n",
            "# HELP thecoin_emission_24h_units Scheduled subsidy units over the rolling 24-hour block-time window.\n",
            "# TYPE thecoin_emission_24h_units gauge\n",
            "thecoin_emission_24h_units {mined_24h}\n",
            "# HELP thecoin_emission_ceiling_units Dynamic emission difficulty threshold in base units; not a hard issuance cap.\n",
            "# TYPE thecoin_emission_ceiling_units gauge\n",
            "thecoin_emission_ceiling_units {ceiling_24h}\n",
            "# HELP thecoin_throttle_active Whether the 24-hour emission difficulty throttle is active (1) or inactive (0).\n",
            "# TYPE thecoin_throttle_active gauge\n",
            "thecoin_throttle_active {throttle_active}\n",
            "# HELP thecoin_total_supply_units Current unspent output value in base units.\n",
            "# TYPE thecoin_total_supply_units gauge\n",
            "thecoin_total_supply_units {total_supply_units}\n",
        ),
        height = height,
        mempool_tx_count = mempool_tx_count,
        mempool_weight_bytes = mempool_weight_bytes,
        utxo_count = utxo_count,
        difficulty_bits = difficulty_bits,
        mined_24h = emission.mined_24h_units,
        ceiling_24h = emission.ceiling_24h_units,
        throttle_active = throttle_active,
        total_supply_units = total_supply_units,
    )
}

fn build_status(chain: &Blockchain) -> Value {
    let tip = chain.tip().ok();
    let params = chain.network.params();
    let height = chain.height();
    let emission = chain.emission_status();
    let diff = difficulty_ratio(emission.effective_bits, params.pow_limit_bits);
    let ceiling_pct = if emission.ceiling_24h_units > 0 {
        ((emission.mined_24h_units as f64 / emission.ceiling_24h_units as f64) * 100.0).min(999.9)
    } else {
        0.0
    };

    let circulating_units: u64 = chain.utxo_set.utxos.values().map(|e| e.output.value).sum();
    let circulating_pct = (circulating_units as f64 / MAX_SUPPLY as f64) * 100.0;
    let current_subsidy = block_subsidy(if height == 0 { 1 } else { height }, params.halving_interval);
    let next_halving_height = ((height / params.halving_interval) + 1) * params.halving_interval;
    let blocks_until_halving = next_halving_height.saturating_sub(height);

    let recent_blocks: Vec<Value> = chain
        .blocks
        .iter()
        .rev()
        .take(30)
        .map(block_summary_json)
        .collect();

    let mempool_txs: Vec<Value> = chain
        .mempool
        .relay_order_ids()
        .into_iter()
        .map(|id| {
            let entry = &chain.mempool.entries[&id];
            let tx = &entry.tx;
            json!({
                "txid": hash_to_hex(&id),
                "fee_formatted": format_coins(entry.fee),
                "fee_rate": (entry.fee_rate() * 100.0).round() / 100.0,
                "vsize": entry.vsize,
                "weight": entry.weight,
                "rbf": tx.signals_rbf(),
                "segwit": tx.has_witness(),
                "outputs": tx.outputs.len(),
            })
        })
        .collect();

    json!({
        "network": format!("{:?}", chain.network),
        "p2pkh_version": params.p2pkh_version,
        "bech32_hrp": params.bech32_hrp,
        "default_seeds": params.default_seeds,
        "storage_engine": "redb (ACID B-tree)",
        "height": height,
        "blocks_count": chain.blocks.len(),
        "best_hash": tip.map(Block::hash_hex).unwrap_or_default(),
        "utxos": chain.utxo_set.len(),
        "mempool_count": chain.mempool.len(),
        "mempool_vbytes": chain.mempool.total_bytes(),
        "difficulty": diff,
        "chainwork": chain.total_chainwork().to_hex(),
        "circulating_units": circulating_units,
        "circulating_formatted": format_coins(circulating_units),
        "max_supply_formatted": format_coins(MAX_SUPPLY),
        "circulating_pct": circulating_pct,
        "genesis_reward": 0,
        "subsidy_formatted": format_coins(current_subsidy),
        "halving_interval": params.halving_interval,
        "blocks_until_halving": blocks_until_halving,
        "target_block_time_secs": params.target_block_time_secs,
        "retarget_interval": params.retarget_interval,
        "coinbase_maturity": params.coinbase_maturity,
        "max_block_weight": MAX_BLOCK_WEIGHT,
        "emission": {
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
            "base_bits": format!("0x{:08x}", emission.base_bits),
            "effective_bits": format!("0x{:08x}", emission.effective_bits),
        },
        "recent_blocks": recent_blocks,
        "mempool_txs": mempool_txs,
    })
}

fn block_summary_json(b: &Block) -> Value {
    let reward_units: u64 = b
        .transactions
        .first()
        .map(|cb| cb.outputs.iter().map(|o| o.value).sum())
        .unwrap_or(0);
    let total_out: u64 = b
        .transactions
        .iter()
        .flat_map(|t| t.outputs.iter())
        .map(|o| o.value)
        .sum();
    let weight = b.weight();
    let weight_pct = ((weight as f64 / MAX_BLOCK_WEIGHT as f64) * 100.0).min(100.0);
    let has_segwit = b.transactions.iter().skip(1).any(Transaction::has_witness);

    json!({
        "height": b.height,
        "hash": b.hash_hex(),
        "prev_hash": hash_to_hex(&b.header.prev_block_hash),
        "merkle_root": hash_to_hex(&b.header.merkle_root),
        "timestamp": b.header.timestamp,
        "txs": b.transactions.len(),
        "weight": weight,
        "weight_pct": weight_pct,
        "bits": format!("0x{:08x}", b.header.bits),
        "nonce": b.header.nonce,
        "reward_formatted": format_coins(reward_units),
        "total_out_formatted": format_coins(total_out),
        "has_segwit": has_segwit,
    })
}

fn block_detail_json(b: &Block, network: Network) -> Value {
    let mut base = block_summary_json(b);
    let txs: Vec<Value> = b
        .transactions
        .iter()
        .map(|tx| tx_summary_json(tx, network))
        .collect();
    if let Some(obj) = base.as_object_mut() {
        obj.insert("version".into(), json!(format!("0x{:08x}", b.header.version)));
        obj.insert(
            "witness_commitment_valid".into(),
            json!(b.has_valid_witness_commitment()),
        );
        obj.insert("transactions".into(), json!(txs));
    }
    base
}

fn tx_summary_json(tx: &Transaction, network: Network) -> Value {
    let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
    let memos: Vec<String> = tx
        .outputs
        .iter()
        .filter_map(|o| {
            if o.script_pubkey.is_op_return() {
                if let Some(Opcode::PushBytes(bytes)) = o.script_pubkey.ops.get(1) {
                    if tx.is_coinbase() && bytes.starts_with(&[0xaa, 0x21, 0xa9, 0xed]) {
                        let h = hex::encode(&bytes[4..]);
                        let prefix = &h[..h.len().min(16)];
                        return Some(format!("BIP141 Witness Commitment ({prefix}...)"));
                    }
                    return Some(String::from_utf8_lossy(bytes).into_owned());
                }
            }
            None
        })
        .collect();

    let outputs: Vec<Value> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(vout, o)| {
            let script_type = if o.script_pubkey.is_p2tr().is_some() {
                "Taproot (P2TR)"
            } else if o.script_pubkey.is_p2wsh().is_some() {
                "SegWit v0 (P2WSH)"
            } else if o.script_pubkey.is_p2wpkh().is_some() {
                "SegWit v0 (P2WPKH)"
            } else if o.script_pubkey.is_p2pkh().is_some() {
                "Legacy (P2PKH)"
            } else if o.script_pubkey.is_p2sh().is_some() {
                "Script Hash (P2SH)"
            } else if o.script_pubkey.is_op_return() {
                "OP_RETURN Data"
            } else {
                "Custom Script"
            };
            json!({
                "vout": vout,
                "value_formatted": format_coins(o.value),
                "script_type": script_type,
                "address": script_to_address(&o.script_pubkey, network),
            })
        })
        .collect();

    json!({
        "txid": tx.txid_hex(),
        "wtxid": hash_to_hex(&tx.wtxid()),
        "is_coinbase": tx.is_coinbase(),
        "segwit": tx.has_witness(),
        "rbf": tx.signals_rbf(),
        "vsize": tx.vsize(),
        "weight": tx.weight(),
        "lock_time": tx.lock_time,
        "inputs_count": tx.inputs.len(),
        "outputs_count": tx.outputs.len(),
        "total_out_formatted": format_coins(total_out),
        "memos": memos,
        "outputs": outputs,
    })
}

fn find_block<'a>(chain: &'a Blockchain, id: &str) -> Option<&'a Block> {
    if let Ok(h) = id.parse::<u64>() {
        return chain.blocks.get(h as usize);
    }
    let q = id.to_ascii_lowercase();
    if q.len() == 64 {
        if let Ok(bytes) = hex::decode(&q) {
            if let Ok(hash) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return chain.block_by_hash(&hash);
            }
        }
    }
    chain.blocks.iter().find(|b| b.hash_hex().starts_with(&q))
}

fn find_tx_json(chain: &Blockchain, query: &str) -> Option<Value> {
    let q = query.to_ascii_lowercase();
    if q.len() < 8 {
        return None;
    }

    for block in &chain.blocks {
        if let Some(tx) = block
            .transactions
            .iter()
            .find(|t| t.txid_hex().starts_with(&q))
        {
            let mut v = tx_summary_json(tx, chain.network);
            let proof = chain.merkle_proof_for_tx(&tx.txid()).map(|p| {
                let valid = verify_merkle_proof(&p);
                json!({
                    "valid": valid,
                    "merkle_root": hash_to_hex(&p.merkle_root),
                    "steps": p.steps.iter().map(|s| json!({
                        "side": if s.is_left { "LEFT" } else { "RIGHT" },
                        "hash": hash_to_hex(&s.sibling_hash),
                    })).collect::<Vec<_>>(),
                })
            });
            if let Some(obj) = v.as_object_mut() {
                obj.insert("status".into(), json!("Confirmed"));
                obj.insert("block_height".into(), json!(block.height));
                obj.insert("block_hash".into(), json!(block.hash_hex()));
                obj.insert(
                    "confirmations".into(),
                    json!(chain.height().saturating_sub(block.height) + 1),
                );
                obj.insert("spv_proof".into(), json!(proof));
            }
            return Some(v);
        }
    }

    for entry in chain.mempool.entries.values() {
        if entry.tx.txid_hex().starts_with(&q) {
            let mut v = tx_summary_json(&entry.tx, chain.network);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("status".into(), json!("Unconfirmed (Mempool)"));
                obj.insert("fee_formatted".into(), json!(format_coins(entry.fee)));
                obj.insert(
                    "fee_rate".into(),
                    json!((entry.fee_rate() * 100.0).round() / 100.0),
                );
                obj.insert("confirmations".into(), json!(0));
            }
            return Some(v);
        }
    }

    None
}

fn address_detail_json(chain: &Blockchain, addr: &str) -> Result<Value, String> {
    let decoded = decode_address(addr, chain.network).map_err(|e| e.to_string())?;
    let addr_type = match decoded {
        DecodedAddress::P2pkh(_) => "Legacy P2PKH (Base58Check)",
        DecodedAddress::P2sh(_) => "P2SH Script Hash (Base58Check)",
        DecodedAddress::P2wsh(_) => "Native SegWit v0 P2WSH (Bech32)",
        DecodedAddress::P2wpkh(_) => "Native SegWit v0 P2WPKH (Bech32)",
        DecodedAddress::P2tr(_) => "Taproot v1 P2TR / BIP340 Schnorr (Bech32m)",
    };
    let script = Script::from_address(addr, chain.network).map_err(|e| e.to_string())?;
    let bal = wallet_balance(chain, &script);
    let utxos = chain.utxo_set.find_by_script(&script);
    let maturity = chain.network.params().coinbase_maturity;
    let next_h = chain.height() + 1;

    let utxo_list: Vec<Value> = utxos
        .iter()
        .map(|(op, e)| {
            let confs = next_h.saturating_sub(e.height);
            let mature = !e.is_coinbase || confs >= maturity;
            json!({
                "txid": hash_to_hex(&op.txid),
                "vout": op.vout,
                "value_units": e.output.value,
                "value_formatted": format_coins(e.output.value),
                "height": e.height,
                "is_coinbase": e.is_coinbase,
                "mature": mature,
                "confirmations": confs,
                "spendable": mature && !chain.mempool.spends_outpoint(op),
                "maturing_in": if mature { None } else { Some(maturity - confs) },
            })
        })
        .collect();

    Ok(json!({
        "address": addr,
        "type": addr_type,
        "total_units": bal.confirmed,
        "total_formatted": format_coins(bal.confirmed),
        "spendable_units": bal.spendable,
        "spendable_formatted": format_coins(bal.spendable),
        "available_units": bal.available,
        "available_formatted": format_coins(bal.available),
        "immature_units": bal.immature,
        "immature_formatted": format_coins(bal.immature),
        "pending_in_units": bal.pending_in,
        "pending_in_formatted": format_coins(bal.pending_in),
        "pending_out_units": bal.pending_out,
        "pending_out_formatted": format_coins(bal.pending_out),
        "projected_units": bal.projected,
        "projected_formatted": format_coins(bal.projected),
        "next_maturity_blocks": bal.next_maturity_blocks,
        "next_maturity_amount_formatted": format_coins(bal.next_maturity_amount),
        "utxo_count": utxos.len(),
        "utxos": utxo_list,
    }))
}

fn find_raw_tx_hex(chain: &Blockchain, query: &str) -> Option<String> {
    let q = query.to_ascii_lowercase();
    for b in &chain.blocks {
        if let Some(tx) = b.transactions.iter().find(|t| t.txid_hex() == q) {
            return Some(tx.to_bitcoin_hex());
        }
    }
    for entry in chain.mempool.entries.values() {
        if entry.tx.txid_hex() == q {
            return Some(entry.tx.to_bitcoin_hex());
        }
    }
    None
}

fn address_utxos_esplora_json(chain: &Blockchain, addr: &str) -> Result<Value, String> {
    let script = Script::from_address(addr, chain.network).map_err(|e| e.to_string())?;
    let btc_spk_hex = hex::encode(script.to_bitcoin_script().as_bytes());
    let maturity = chain.network.params().coinbase_maturity;
    let tip_h = chain.height();
    let utxos = chain.utxo_set.find_by_script(&script);
    let arr: Vec<Value> = utxos
        .iter()
        .map(|(op, e)| {
            let block_hash = chain
                .blocks
                .get(e.height as usize)
                .map(|b| b.hash_hex())
                .unwrap_or_default();
            let confirmations = (tip_h + 1).saturating_sub(e.height);
            let mature = !e.is_coinbase || confirmations >= maturity;
            let spendable = mature && !chain.mempool.spends_outpoint(op);
            json!({
                "txid": hash_to_hex(&op.txid),
                "vout": op.vout,
                "value": e.output.value,
                "scriptpubkey": btc_spk_hex,
                "is_coinbase": e.is_coinbase,
                "mature": mature,
                "spendable": spendable,
                "status": {
                    "confirmed": true,
                    "confirmations": confirmations,
                    "block_height": e.height,
                    "block_hash": block_hash,
                }
            })
        })
        .collect();
    Ok(json!(arr))
}

fn address_txs_json(chain: &Blockchain, addr: &str) -> Result<Value, String> {
    let script = Script::from_address(addr, chain.network).map_err(|e| e.to_string())?;
    let activity = wallet_activity(chain, &[(addr.to_string(), script)]);
    let results: Vec<Value> = activity
        .into_iter()
        .map(|a| {
            json!({
                "txid": a.txid,
                "kind": a.kind,
                "confirmed": a.height.is_some(),
                "block_height": a.height,
                "timestamp": a.timestamp,
                "confirmations": a.confirmations,
                "net_units": a.net_units,
                "amount_units": a.amount_units,
                "amount_formatted": format_coins(a.amount_units),
                "fee_units": a.fee_units,
                "fee_formatted": a.fee_units.map(format_coins),
                "counterparty": a.counterparty,
                "memo": a.memo,
                "maturing_in": a.maturing_in,
                "rbf": a.rbf,
            })
        })
        .collect();
    Ok(json!(results))
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn send_json(stream: &mut TcpStream, status: &str, value: &Value) {
    send_json_opts(stream, status, value, false);
}

fn send_json_opts(stream: &mut TcpStream, status: &str, value: &Value, head_only: bool) {
    send_http_opts(
        stream,
        status,
        "application/json; charset=utf-8",
        &value.to_string(),
        head_only,
    );
}

fn send_http_opts(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    head_only: bool,
) {
    let payload = if head_only { "" } else { body };
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{payload}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod header_endpoint_tests {
    use super::*;

    #[test]
    fn header_page_serves_the_exact_persisted_header_and_limits_the_range() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!("coin-headers-{}-{}", std::process::id(), addr.port()));
        let storage = Storage::new(dir);
        let chain = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&chain).unwrap();
        let server = thread::spawn(move || {
            let limits = Mutex::new(HashMap::new());
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_request(&mut stream, &storage, &limits);
            }
        });
        let page = |from, count| ureq::get(&format!("http://{addr}/api/headers?from={from}&count={count}")).call();
        let first: Value = page(0, 1).unwrap().into_json().unwrap();
        assert_eq!(first, json!({"from":0,"headers":[hex::encode(chain.blocks[0].header.serialize_bytes())]}));
        let end: Value = page(1, 512).unwrap().into_json().unwrap();
        assert_eq!(end,json!({"from":1,"headers":[]}));
        assert!(matches!(page(0, 513), Err(ureq::Error::Status(400, _))));
        server.join().unwrap();
    }

    #[test]
    fn short_witness_commitment_op_return_does_not_panic() {
        use crate::transaction::{TxInput, TxOutput};
        // Non-coinbase tx with 4-byte aa21a9ed OP_RETURN
        let non_cb = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: [1u8; 32],
                prev_vout: 0,
                script_sig: Script::new(vec![]),
                sequence: 0xffff_ffff,
                witness: vec![],
            }],
            outputs: vec![TxOutput {
                value: 0,
                script_pubkey: Script::new(vec![
                    Opcode::OpReturn,
                    Opcode::PushBytes(vec![0xaa, 0x21, 0xa9, 0xed]),
                ]),
            }],
            lock_time: 0,
        };
        let summary = tx_summary_json(&non_cb, Network::Regtest);
        assert_eq!(summary["is_coinbase"], false);

        // Coinbase tx with short 6-byte aa21a9ed OP_RETURN
        let short_cb = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: [0u8; 32],
                prev_vout: 0xffff_ffff,
                script_sig: Script::new(vec![Opcode::PushBytes(vec![1, 2, 3, 4])]),
                sequence: 0xffff_ffff,
                witness: vec![],
            }],
            outputs: vec![TxOutput {
                value: 0,
                script_pubkey: Script::new(vec![
                    Opcode::OpReturn,
                    Opcode::PushBytes(vec![0xaa, 0x21, 0xa9, 0xed, 0xde, 0xad]),
                ]),
            }],
            lock_time: 0,
        };
        let cb_summary = tx_summary_json(&short_cb, Network::Regtest);
        assert_eq!(
            cb_summary["memos"][0],
            json!("BIP141 Witness Commitment (dead...)")
        );
    }

    #[test]
    fn x_forwarded_for_uses_rightmost_ip() {
        assert_eq!(
            extract_forwarded_ip("1.2.3.4, 5.6.7.8, 9.10.11.12").as_deref(),
            Some("9.10.11.12")
        );
        assert_eq!(
            extract_forwarded_ip("203.0.113.5, ").as_deref(),
            Some("203.0.113.5")
        );
        assert_eq!(
            extract_forwarded_ip("1.2.3.4, 2001:db8::1").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(extract_forwarded_ip("1.2.3.4, not-an-ip"), None);
        assert_eq!(extract_forwarded_ip("spoofed;header"), None);
        assert_eq!(extract_forwarded_ip("   "), None);
    }

    #[test]
    fn head_request_omits_body_and_duplicate_content_length_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "coin-explorer-sec-{}-{}",
            std::process::id(),
            addr.port()
        ));
        let storage = Storage::new(dir);
        let chain = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&chain).unwrap();
        let server = thread::spawn(move || {
            let limits = Mutex::new(HashMap::new());
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_request(&mut stream, &storage, &limits);
            }
        });

        // 1. HEAD /api/status -> 200 OK, positive Content-Length, empty body
        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.write_all(b"HEAD /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).unwrap();
        let (headers1, body1) = resp1.split_once("\r\n\r\n").unwrap();
        assert!(headers1.starts_with("HTTP/1.1 200 OK"));
        let cl: usize = headers1
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(cl > 0);
        assert!(body1.is_empty());

        // 2. Duplicate Content-Length -> 400 Bad Request
        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.write_all(
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 400 Bad Request"));

        server.join().unwrap();
    }

    #[test]
    fn shared_state_reads_reflect_live_memory_without_disk_reload() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Storage directory intentionally has NO persisted chain.redb on disk —
        // proving reads come strictly from shared_state in memory.
        let dir = std::env::temp_dir().join(format!(
            "coin-explorer-shared-{}-{}",
            std::process::id(),
            addr.port()
        ));
        let storage = Storage::new(dir);
        let miner = Wallet::generate(Some("m".into()), AddressType::Segwit, Network::Regtest);
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        chain.mine_block(&miner.address).unwrap();
        let shared = Arc::new(Mutex::new(chain));

        let srv_shared = Arc::clone(&shared);
        let server = thread::spawn(move || {
            let limits = Mutex::new(HashMap::new());
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_request_with_state(
                    &mut stream,
                    &storage,
                    &limits,
                    Some(&srv_shared),
                    None,
                );
            }
        });

        // 1. Initial height = 1 from shared_state
        let s1: Value = ureq::get(&format!("http://{addr}/api/status"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(s1["height"], json!(1));

        // 2. Mutate shared_state in memory (like P2P accepting a block) without saving to disk
        let new_tip_hdr_hex = {
            let mut guard = shared.lock().unwrap();
            let (blk, _) = guard.mine_block(&miner.address).unwrap();
            hex::encode(blk.header.serialize_bytes())
        };

        // 3. Subsequent /api/status and /api/headers immediately see height = 2
        let s2: Value = ureq::get(&format!("http://{addr}/api/status"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(s2["height"], json!(2));

        let hdrs: Value = ureq::get(&format!("http://{addr}/api/headers?from=2&count=1"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(hdrs, json!({ "from": 2, "headers": [new_tip_hdr_hex] }));

        server.join().unwrap();
    }

    #[test]
    fn prometheus_metrics_endpoint_supports_get_head_and_shared_state() {
        use crate::crypto::AddressType;
        use crate::wallet::Wallet;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "coin-explorer-metrics-{}-{}",
            std::process::id(),
            addr.port()
        ));
        let storage = Storage::new(dir);
        let miner = Wallet::generate(Some("m".into()), AddressType::Segwit, Network::Regtest);
        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        chain.mine_block(&miner.address).unwrap();
        let shared = Arc::new(Mutex::new(chain));

        let srv_shared = Arc::clone(&shared);
        let server = thread::spawn(move || {
            let limits = Mutex::new(HashMap::new());
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_request_with_state(
                    &mut stream,
                    &storage,
                    &limits,
                    Some(&srv_shared),
                    None,
                );
            }
        });

        // 1. GET /metrics reads from shared_state and returns Prometheus text format.
        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).unwrap();
        let (headers1, body1) = resp1.split_once("\r\n\r\n").unwrap();
        assert!(headers1.starts_with("HTTP/1.1 200 OK"));
        assert!(headers1.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        assert!(!body1.is_empty());
        for line in body1.lines() {
            assert!(
                !line.starts_with(char::is_whitespace),
                "Prometheus line must start at column 0, got: {line:?}"
            );
        }
        for metric in [
            "# HELP thecoin_block_height ",
            "# TYPE thecoin_block_height gauge",
            "thecoin_block_height 1",
            "thecoin_mempool_tx_count 0",
            "thecoin_mempool_weight_bytes 0",
            "thecoin_utxo_count ",
            "thecoin_difficulty_bits ",
            "thecoin_emission_24h_units ",
            "thecoin_emission_ceiling_units ",
            "thecoin_throttle_active 0",
            "thecoin_total_supply_units ",
        ] {
            assert!(
                body1.lines().any(|line| line.starts_with(metric)),
                "expected line starting with '{metric}' in /metrics output:\n{body1}"
            );
        }

        // 2. Mutate shared_state in memory without disk write.
        {
            let mut guard = shared.lock().unwrap();
            guard.mine_block(&miner.address).unwrap();
        }

        // 3. HEAD /metrics returns 200 OK with Prometheus Content-Type, positive Content-Length, empty body.
        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.write_all(b"HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).unwrap();
        let (headers2, body2) = resp2.split_once("\r\n\r\n").unwrap();
        assert!(headers2.starts_with("HTTP/1.1 200 OK"));
        assert!(headers2.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        assert!(body2.is_empty());

        // 4. Subsequent GET /metrics immediately reflects height 2 from shared_state.
        let mut c3 = TcpStream::connect(addr).unwrap();
        c3.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp3 = String::new();
        c3.read_to_string(&mut resp3).unwrap();
        let (_, body3) = resp3.split_once("\r\n\r\n").unwrap();
        assert!(body3.lines().any(|line| line == "thecoin_block_height 2"));

        server.join().unwrap();
    }
}
