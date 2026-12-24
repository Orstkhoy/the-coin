//! Bitcoin-style HTTP JSON-RPC server with native The Coin consensus serialization (`std::net::TcpListener`, zero external HTTP deps).
//!
//! Supported methods:
//! - `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblock`, `getblocktemplate`, `submitblock`
//! - `getmempoolinfo`, `getrawmempool`
//! - `getbalance`, `getnewaddress`, `sendtoaddress`, `generatetoaddress`
//! - `getmerkleproof`, `validateaddress`

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// A native <=4,000,000-weight block can approach 4 MB of binary data with
// witnesses. Hex-encoded native binary submitblock needs twice that, plus JSON.
const MAX_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;
// Reserve declared body bytes after authentication and before allocating/reading
// the body. Keep the reservation through dispatch, when parsed params may retain
// the same large string. This is not a bound on all decoded ledger/response memory.
const MAX_RPC_BUFFERED_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_RPC: usize = 32;
const MAX_RPC_REQ_PER_MIN: u32 = 120;
const RPC_READ_DEADLINE: Duration = Duration::from_secs(10);
const MAX_GENERATE_BLOCKS: u64 = 100;
const MAX_SCANTXOUTSET_TARGETS: usize = 1_000;
const MAX_SUBMITBLOCK_TXS: u64 = 50_000;

struct RpcConnGuard(Arc<AtomicUsize>);
impl Drop for RpcConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct RpcBodyPermit<'a> {
    allocated: &'a AtomicUsize,
    bytes: usize,
}
impl Drop for RpcBodyPermit<'_> {
    fn drop(&mut self) {
        self.allocated.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}
fn reserve_rpc_body(allocated: &AtomicUsize, bytes: usize) -> Option<RpcBodyPermit<'_>> {
    let mut current = allocated.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(bytes)?;
        if next > MAX_RPC_BUFFERED_BODY_BYTES {
            return None;
        }
        match allocated.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(RpcBodyPermit { allocated, bytes }),
            Err(actual) => current = actual,
        }
    }
}

fn load_or_create_rpc_credentials(data_dir: &Path) -> Result<String, String> {
    if let (Ok(user), Ok(pass)) = (
        std::env::var("THE_COIN_RPC_USER"),
        std::env::var("THE_COIN_RPC_PASSWORD"),
    ) {
        if !user.is_empty() && !pass.is_empty() {
            println!("[RPC] Using HTTP Basic Auth credentials from environment variables");
            return Ok(format!("{user}:{pass}"));
        }
    }

    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("failed to create RPC data_dir: {e}"))?;
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let creds = format!("__cookie__:{}", hex::encode(secret));
    let cookie_path = data_dir.join(".cookie");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&cookie_path)
            .map_err(|e| format!("failed to create RPC cookie file: {e}"))?;
        file.write_all(creds.as_bytes())
            .map_err(|e| format!("failed to write RPC cookie file: {e}"))?;
        std::fs::set_permissions(&cookie_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to set permissions on RPC cookie file: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&cookie_path, creds.as_bytes())
            .map_err(|e| format!("failed to write RPC cookie file: {e}"))?;
    }

    println!(
        "[RPC] Generated HTTP Basic Auth cookie at {}",
        cookie_path.display()
    );
    Ok(creds)
}

fn expected_basic_auth_header(credentials: &str) -> String {
    format!("Basic {}", BASE64_STANDARD.encode(credentials.as_bytes()))
}

fn extract_host_without_port(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?;
        }
        return Some(host);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        port_str.parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some(host)
    } else {
        Some(trimmed)
    }
}

fn is_valid_rpc_host(host_header: &str, bind_host: &str) -> bool {
    let Some(host) = extract_host_without_port(host_header) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return true;
    }
    let configured = extract_host_without_port(bind_host).unwrap_or("");
    !configured.is_empty()
        && configured != "0.0.0.0"
        && configured != "::"
        && host.eq_ignore_ascii_case(configured)
}

fn allow_rpc_ip(map: &mut HashMap<String, (Instant, u32)>, ip: &str, max_per_min: u32) -> bool {
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, (ts, _)| now.duration_since(*ts).as_secs() < 60);
    }
    let entry = map.entry(ip.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0).as_secs() >= 60 {
        *entry = (now, 1);
        true
    } else {
        entry.1 += 1;
        entry.1 <= max_per_min
    }
}

fn send_rpc_http_error(stream: &mut TcpStream, status: &str, extra_headers: &str, code: i32, msg: &str) {
    let body = json!({
        "result": Value::Null,
        "error": { "code": code, "message": msg },
        "id": Value::Null,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

use crate::block::{current_unix_timestamp, Block, BlockHeader, MAX_BLOCK_SIGOPS_COST};
use crate::blockchain::Blockchain;
use crate::constants::{block_subsidy, format_coins, parse_coins, MAX_BLOCK_WEIGHT, UNITS_PER_COIN};
use crate::crypto::{decode_address, hash_to_hex, sha256d, AddressType, DecodedAddress};
use crate::merkle::compute_merkle_root;
use crate::difficulty::{bits_to_target, difficulty_ratio};
use crate::ledger::networks::{
    address_from_bitcoin_script, bitcoin_script_from_address, currency_spec_json,
    to_bitcoin_network,
};
use crate::ledger::psbt_signer::{
    combine_psbts, decode_psbt_json, finalize_psbt, parse_psbt_any, sign_psbt_with_raw_key,
};
use crate::script::Script;
use crate::storage::{Storage, StorageError};
use crate::network::RelayHandle;
use crate::transaction::{OutPoint, Transaction};

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Vec<Value>,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    result: Value,
    error: Option<Value>,
    id: Value,
}

/// Start a blocking HTTP JSON-RPC server bound to `listen_addr` (e.g. `127.0.0.1:8332`).
pub fn run_rpc_server(
    listen_addr: &str,
    storage: Storage,
    passphrase: Option<String>,
) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind RPC server on {listen_addr}: {e}"))?;
    run_rpc_on_listener(listener, listen_addr.to_owned(), storage, passphrase, None, None)
}

pub fn run_rpc_on_listener(
    listener: TcpListener,
    configured_host: String,
    storage: Storage,
    passphrase: Option<String>,
    shared_state: Option<Arc<Mutex<Blockchain>>>,
    relay: Option<RelayHandle>,
) -> Result<(), String> {
    let listen_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let _database_guard = storage.hold_chain_database().map_err(|e| e.to_string())?;
    let credentials = load_or_create_rpc_credentials(storage.data_dir())?;
    let expected_auth = Arc::new(expected_basic_auth_header(&credentials));
    let bind_host = Arc::new(configured_host);

    println!("[RPC] The Coin JSON-RPC server listening on http://{listen_addr}");
    println!("[RPC] Example: curl -u __cookie__:<cookie> -H 'Content-Type: application/json' -X POST http://{listen_addr} -d '{{\"method\":\"getblockchaininfo\",\"params\":[]}}'");

    let active = Arc::new(AtomicUsize::new(0));
    let body_bytes = Arc::new(AtomicUsize::new(0));
    let rate_map: Arc<Mutex<HashMap<String, (Instant, u32)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let chain_lock = Arc::new(Mutex::new(()));
    let wallet_lock = Arc::new(Mutex::new(()));
    let storage = Arc::new(storage);
    let passphrase = Arc::new(passphrase);

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_RPC {
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let guard = RpcConnGuard(Arc::clone(&active));
        let st = Arc::clone(&storage);
        let pp = Arc::clone(&passphrase);
        let auth = Arc::clone(&expected_auth);
        let bh = Arc::clone(&bind_host);
        let rm = Arc::clone(&rate_map);
        let cl = Arc::clone(&chain_lock);
        let wl = Arc::clone(&wallet_lock);
        let budget = Arc::clone(&body_bytes);
        let state = shared_state.clone();
        let relay = relay.clone();
        thread::spawn(move || {
            let _guard = guard;
            handle_http_connection(
                &mut stream,
                &st,
                pp.as_deref(),
                &auth,
                &bh,
                &rm,
                &cl,
                &wl,
                &budget,
                MAX_RPC_REQ_PER_MIN,
                state.as_deref(),
                relay.as_ref(),
            );
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_http_connection(
    stream: &mut TcpStream,
    storage: &Storage,
    passphrase: Option<&str>,
    expected_auth: &str,
    bind_host: &str,
    rate_map: &Mutex<HashMap<String, (Instant, u32)>>,
    chain_lock: &Mutex<()>,
    wallet_lock: &Mutex<()>,
    body_bytes: &AtomicUsize,
    max_req_per_min: u32,
    shared_state: Option<&Mutex<Blockchain>>,
    relay: Option<&RelayHandle>,
) {
    let deadline = Instant::now() + RPC_READ_DEADLINE;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let peer_ip = stream
        .peer_addr()
        .ok()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    {
        let mut guard = rate_map.lock().unwrap_or_else(|e| e.into_inner());
        if !allow_rpc_ip(&mut guard, &peer_ip, max_req_per_min) {
            send_rpc_http_error(
                stream,
                "429 Too Many Requests",
                "",
                -32000,
                "RPC rate limit exceeded",
            );
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let mut drain = [0u8; 4096];
            let _ = stream.read(&mut drain);
            return;
        }
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];

    // Read until we have the complete HTTP headers (\r\n\r\n) within the total deadline.
    let header_end = loop {
        let now = Instant::now();
        if now >= deadline {
            send_rpc_http_error(
                stream,
                "408 Request Timeout",
                "",
                -32600,
                "Connection read deadline exceeded",
            );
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
                if raw.len() > 65536 {
                    send_rpc_http_error(
                        stream,
                        "431 Request Header Fields Too Large",
                        "",
                        -32600,
                        "HTTP headers too large",
                    );
                    return;
                }
            }
        }
    };

    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = headers_str.lines();
    let request_line = lines.next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("");

    let mut content_length: Option<usize> = None;
    let mut expect_continue = false;
    let mut auth_header: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut has_origin = false;

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        let val = val.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            send_rpc_http_error(
                stream,
                "400 Bad Request",
                "",
                -32600,
                "Transfer-Encoding is not supported; send Content-Length",
            );
            return;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                send_rpc_http_error(
                    stream,
                    "400 Bad Request",
                    "",
                    -32600,
                    "Duplicate Content-Length header",
                );
                return;
            }
            let Ok(parsed) = val.parse::<usize>() else {
                send_rpc_http_error(
                    stream,
                    "400 Bad Request",
                    "",
                    -32600,
                    "Invalid Content-Length header",
                );
                return;
            };
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case("expect")
            && val.to_ascii_lowercase().contains("100-continue")
        {
            expect_continue = true;
        } else if key.eq_ignore_ascii_case("authorization") {
            auth_header = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("content-type") {
            content_type = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                send_rpc_http_error(
                    stream,
                    "400 Bad Request",
                    "",
                    -32600,
                    "Duplicate Host header",
                );
                return;
            }
            host_header = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("origin") {
            has_origin = true;
        }
    }

    // DNS rebinding defense: validate Host header against loopback / configured bind host.
    let valid_host = host_header
        .as_deref()
        .is_some_and(|h| is_valid_rpc_host(h, bind_host));
    if !valid_host {
        send_rpc_http_error(
            stream,
            "403 Forbidden",
            "",
            -32600,
            "Forbidden: invalid Host header",
        );
        return;
    }

    // CSRF defense: reject any browser cross-origin request with an Origin header.
    if has_origin {
        send_rpc_http_error(
            stream,
            "403 Forbidden",
            "",
            -32600,
            "Forbidden: Origin header not permitted",
        );
        return;
    }

    // Constant-time HTTP Basic Auth check.
    let authed = auth_header
        .as_deref()
        .is_some_and(|h| crate::desktop::constant_time_eq(h.as_bytes(), expected_auth.as_bytes()));
    if !authed {
        send_rpc_http_error(
            stream,
            "401 Unauthorized",
            "WWW-Authenticate: Basic realm=\"the-coin-rpc\"\r\n",
            -32600,
            "Unauthorized",
        );
        return;
    }

    // Enforce POST method.
    if method != "POST" {
        send_rpc_http_error(
            stream,
            "405 Method Not Allowed",
            "Allow: POST\r\n",
            -32600,
            "Only POST method is allowed",
        );
        return;
    }

    // Enforce Content-Type: application/json.
    let is_json_ct = content_type
        .as_deref()
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
    if !is_json_ct {
        send_rpc_http_error(
            stream,
            "415 Unsupported Media Type",
            "",
            -32600,
            "Content-Type must be application/json",
        );
        return;
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_RPC_BODY_BYTES {
        send_rpc_http_error(
            stream,
            "413 Payload Too Large",
            "",
            -32600,
            "RPC payload exceeds 8 MiB limit",
        );
        return;
    }

    let Some(_body_permit) = reserve_rpc_body(body_bytes, content_length) else {
        send_rpc_http_error(
            stream, "503 Service Unavailable", "Retry-After: 1\r\n",
            -32000, "RPC request-body capacity temporarily busy; retry shortly",
        );
        return;
    };

    let already_read = raw.len().saturating_sub(header_end).min(content_length);
    if expect_continue && already_read < content_length {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }
    // Only the small initial header read can contain pre-auth body bytes. Allocate
    // exactly the authenticated Content-Length reservation, consume no pipelined
    // bytes, and release the header buffer as soon as possible.
    let mut body = Vec::with_capacity(content_length);
    body.extend_from_slice(&raw[header_end..header_end + already_read]);
    drop(headers_str);
    drop(raw);
    while body.len() < content_length {
        let now = Instant::now();
        if now >= deadline {
            send_rpc_http_error(
                stream, "408 Request Timeout", "", -32600,
                "Connection read deadline exceeded",
            );
            return;
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let remaining = (content_length - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..remaining]) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    if body.len() != content_length {
        send_rpc_http_error(
            stream, "400 Bad Request", "", -32700, "Incomplete HTTP request body",
        );
        return;
    }

    // Parse strict JSON directly from bytes, without a second lossy UTF-8 String
    // copy, and release the raw request body before the potentially long dispatch.
    let rpc_request = serde_json::from_slice::<RpcRequest>(&body);
    drop(body);
    let response = match rpc_request {
        Ok(rpc_req) => {
            let id = rpc_req.id.clone();
            match dispatch_rpc_with_locks(&rpc_req.method, &rpc_req.params, storage, passphrase, Some(chain_lock), Some(wallet_lock), shared_state, relay) {
                Ok(result) => RpcResponse {
                    result,
                    error: None,
                    id,
                },
                Err(msg) => RpcResponse {
                    result: Value::Null,
                    error: Some(json!({ "code": -1, "message": msg })),
                    id,
                },
            }
        }
        Err(e) => RpcResponse {
            result: Value::Null,
            error: Some(json!({ "code": -32700, "message": format!("Parse error: {e}") })),
            id: Value::Null,
        },
    };

    let json_body = serde_json::to_string(&response).unwrap_or_else(|_| "{}".into());
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    let _ = stream.write_all(http.as_bytes());
    let _ = stream.flush();
}

/// Dispatch a single JSON-RPC method call (also reusable in unit tests).
pub fn dispatch_rpc(
    method: &str,
    params: &[Value],
    storage: &Storage,
    passphrase: Option<&str>,
) -> Result<Value, String> {
    dispatch_rpc_with_locks(method, params, storage, passphrase, None, None, None, None)
}

enum RpcChain<'a> {
    Shared(std::sync::MutexGuard<'a, Blockchain>),
    Local(Blockchain),
}
impl std::ops::Deref for RpcChain<'_> {
    type Target = Blockchain;
    fn deref(&self) -> &Blockchain {
        match self { Self::Shared(g) => g, Self::Local(c) => c }
    }
}
impl std::ops::DerefMut for RpcChain<'_> {
    fn deref_mut(&mut self) -> &mut Blockchain {
        match self { Self::Shared(g) => g, Self::Local(c) => c }
    }
}
fn rpc_chain<'a>(storage: &Storage, state: Option<&'a Mutex<Blockchain>>) -> Result<RpcChain<'a>, String> {
    match state {
        Some(state) => Ok(RpcChain::Shared(state.lock().unwrap_or_else(|e| e.into_inner()))),
        None => storage.load_chain().map(RpcChain::Local).map_err(|e| e.to_string()),
    }
}

fn dispatch_rpc_with_locks(
    method: &str,
    params: &[Value],
    storage: &Storage,
    passphrase: Option<&str>,
    chain_lock: Option<&Mutex<()>>,
    wallet_lock: Option<&Mutex<()>>,
    shared_state: Option<&Mutex<Blockchain>>,
    relay: Option<&RelayHandle>,
) -> Result<Value, String> {
    match method {
        "getblockchaininfo" => {
            let chain = rpc_chain(storage, shared_state)?;
            let tip = chain.tip().map_err(|e| e.to_string())?;
            let net_params = chain.network.params();
            Ok(json!({
                "chain": format!("{:?}", chain.network).to_lowercase(),
                "blocks": chain.height(),
                "bestblockhash": tip.hash_hex(),
                "bits": format!("{:08x}", tip.header.bits),
                "difficulty": difficulty_ratio(tip.header.bits, net_params.pow_limit_bits),
                "chainwork": chain.total_chainwork().to_hex(),
                "utxos": chain.utxo_set.len(),
                "mempool_size": chain.mempool.len(),
            }))
        }
        "getblockcount" => {
            let chain = rpc_chain(storage, shared_state)?;
            Ok(json!(chain.height()))
        }
        "getbestblockhash" => {
            let chain = rpc_chain(storage, shared_state)?;
            let tip = chain.tip().map_err(|e| e.to_string())?;
            Ok(json!(tip.hash_hex()))
        }
        "getblock" => {
            let chain = rpc_chain(storage, shared_state)?;
            let key = params
                .first()
                .ok_or("missing block hash or height parameter")?;
            let block = if let Some(h) = key.as_u64() {
                usize::try_from(h).ok().and_then(|idx| chain.blocks.get(idx))
            } else if let Some(hash_str) = key.as_str() {
                hex::decode(hash_str)
                    .ok()
                    .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
                    .and_then(|hash| chain.block_by_hash(&hash))
            } else {
                None
            }
            .ok_or("block not found")?;

            Ok(json!({
                "hash": block.hash_hex(),
                "height": block.height,
                "version": block.header.version,
                "merkleroot": hash_to_hex(&block.header.merkle_root),
                "time": block.header.timestamp,
                "nonce": block.header.nonce,
                "bits": format!("{:08x}", block.header.bits),
                "weight": block.weight(),
                "nTx": block.transactions.len(),
                "tx": block.transactions.iter().map(|t| t.txid_hex()).collect::<Vec<_>>(),
            }))
        }
        "getblocktemplate" => {
            let chain = rpc_chain(storage, shared_state)?;
            let tip = chain.tip().map_err(|e| e.to_string())?;
            let next_height = chain.height() + 1;
            let emission = chain.emission_status();
            let next_bits = emission.effective_bits;
            let target_hex = bits_to_target(next_bits).to_hex();
            let mtp = Blockchain::median_time_past(&chain.blocks);
            let mintime = mtp.saturating_add(1);
            let curtime = current_unix_timestamp().max(mintime);

            let (selected_txs, total_selected_fees) =
                chain
                    .mempool
                    .select_for_block(&chain.utxo_set, next_height, chain.network);
            let subsidy = block_subsidy(next_height, chain.network.params().halving_interval);
            let coinbasevalue = subsidy.saturating_add(total_selected_fees);

            let mut wtxids = Vec::with_capacity(selected_txs.len() + 1);
            wtxids.push([0u8; 32]); // coinbase wtxid per BIP141
            for tx in &selected_txs {
                wtxids.push(tx.wtxid());
            }
            let witness_root = compute_merkle_root(&wtxids);
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&witness_root);
            let witness_commitment = sha256d(&combined);
            let default_witness_commitment =
                format!("6a24aa21a9ed{}", hex::encode(witness_commitment));

            let indices: std::collections::HashMap<_,_> = selected_txs.iter().enumerate()
                .map(|(i, tx)| (tx.txid(), i + 1)).collect();
            let transactions: Vec<Value> = selected_txs
                .iter()
                .map(|tx| {
                    let txid = tx.txid();
                    let fee = chain
                        .mempool
                        .entries
                        .get(&txid)
                        .map(|e| e.fee)
                        .unwrap_or(0);
                    let mut depends: Vec<_> = tx.inputs.iter()
                        .filter_map(|input| indices.get(&input.prev_txid).copied()).collect();
                    depends.sort_unstable();
                    depends.dedup();
                    json!({
                        "data": tx.to_bitcoin_hex(),
                        "txid": tx.txid_hex(),
                        "hash": hash_to_hex(&tx.wtxid()),
                        "fee": fee,
                        "sigops": chain.mempool.entries[&txid].sigops_cost,
                        "depends": depends,
                        "weight": tx.weight(),
                    })
                })
                .collect();

            Ok(json!({
                "version": 0x2000_0000u32,
                "rules": ["segwit"],
                "previousblockhash": tip.hash_hex(),
                "height": next_height,
                "header_bytes": 88,
                "coinbase_height_bytes": 8,
                "transaction_id_encoding": "the-coin-native",
                "transaction_data_encoding": "bitcoin-wire",
                "bits": format!("{:08x}", next_bits),
                "target": target_hex,
                "curtime": curtime,
                "mintime": mintime,
                "coinbasevalue": coinbasevalue,
                "default_witness_commitment": default_witness_commitment,
                "weightlimit": MAX_BLOCK_WEIGHT,
                "sigoplimit": MAX_BLOCK_SIGOPS_COST,
                "transactions": transactions,
                "emission_24h_units": emission.mined_24h_units,
                "emission_ceiling_units": emission.ceiling_24h_units,
                "throttle_active": emission.throttled,
            }))
        }
        "submitblock" => {
            let _chain_guard = chain_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let mut chain = rpc_chain(storage, shared_state)?;
            let hex_data = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing hex-encoded block parameter")?;
            let block = decode_submitted_block(hex_data, chain.height() + 1)?;
            match chain.append_block_persisted(block.clone(), |c| storage.save_chain(c)) {
                Ok(()) => {
                    drop(chain);
                    if let Some(relay) = relay {
                        if !relay.relay_block(&block) {
                            eprintln!("[RPC] Block committed locally; relay queue unavailable");
                        }
                    }
                    Ok(Value::Null)
                }
                Err(StorageError::Chain(e)) => Ok(json!(e.to_string())),
                Err(e) => Err(format!("local storage unavailable: {e}")),
            }
        }
        "getmempoolinfo" => {
            let chain = rpc_chain(storage, shared_state)?;
            Ok(json!({
                "size": chain.mempool.len(),
                "bytes": chain.mempool.total_bytes(),
            }))
        }
        "getrawmempool" => {
            let chain = rpc_chain(storage, shared_state)?;
            let ids: Vec<String> = chain
                .mempool
                .relay_order_ids()
                .iter()
                .map(hash_to_hex)
                .collect();
            Ok(json!(ids))
        }
        "getbalance" => {
            let chain = rpc_chain(storage, shared_state)?;
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let target = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing address or label parameter")?;
            let addr = wallets
                .resolve(target)
                .map(|w| w.address.clone())
                .unwrap_or_else(|| target.to_string());
            let script = Script::from_address(&addr, chain.network).map_err(|e| e.to_string())?;
            let balance = crate::balance::wallet_balance(&chain, &script);
            Ok(json!({
                "address": addr,
                "total_units": balance.confirmed,
                "spendable_units": balance.spendable,
                "available_units": balance.available,
                "pending_out_units": balance.pending_out,
                "formatted": format_coins(balance.confirmed),
            }))
        }
        "getnewaddress" => {
            let _wallet_guard = wallet_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let chain = rpc_chain(storage, shared_state)?;
            let mut wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let label = params.first().and_then(|v| v.as_str()).map(String::from);
            let addr_type = match params.get(1).and_then(|v| v.as_str()) {
                Some(t) => AddressType::parse(t)?,
                None => AddressType::Segwit,
            };
            let w = wallets.create_wallet(label, addr_type, chain.network);
            storage
                .save_wallets(&wallets, passphrase)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "address": w.address,
                "type": format!("{:?}", w.address_type).to_lowercase(),
                "derivation_path": w.derivation_path,
            }))
        }
        "sendtoaddress" => {
            let _chain_guard = chain_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let _wallet_guard = wallet_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let mut chain = rpc_chain(storage, shared_state)?;
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let from = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("params: [from, to, amount_str, fee_str?]")?;
            let to = params
                .get(1)
                .and_then(|v| v.as_str())
                .ok_or("missing 'to' parameter")?;
            let amount_str = params
                .get(2)
                .and_then(|v| v.as_str())
                .ok_or("missing 'amount' string parameter")?;
            let fee_str = params
                .get(3)
                .and_then(|v| v.as_str())
                .unwrap_or("0.001");

            let sender = wallets
                .resolve(from)
                .ok_or_else(|| format!("unknown sender wallet '{from}'"))?;
            let recipient = wallets
                .resolve(to)
                .map(|w| w.address.clone())
                .unwrap_or_else(|| to.to_string());
            let tx = chain
                .create_and_queue_tx_persisted_with_id(
                    sender,
                    &recipient,
                    parse_coins(amount_str)?,
                    parse_coins(fee_str)?,
                    true,
                    0,
                    None,
                    |c, id| storage.save_mempool_admission(c, id),
                )
                .map_err(|e| e.to_string())?;
            let txid = tx.txid_hex();
            let vsize = tx.vsize();
            drop(chain);
            let relay_queued = relay.is_some_and(|handle| handle.relay_tx(&tx));
            Ok(json!({ "txid": txid, "vsize": vsize, "status":"queued", "relay_queued":relay_queued }))
        }
        "generatetoaddress" => {
            // Mining must not hold the shared, live P2P state lock during an open-ended
            // computation; this development convenience stays on standalone RPC.
            if shared_state.is_some() {
                return Err("generatetoaddress is available on standalone Regtest RPC only; use a native miner with the combined node".into());
            }
            let _chain_guard = chain_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let _wallet_guard = wallet_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let mut chain = rpc_chain(storage, shared_state)?;
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            if chain.network != crate::constants::Network::Regtest {
                return Err("generatetoaddress is restricted to Regtest".into());
            }
            let nblocks = params
                .first()
                .and_then(|v| v.as_u64())
                .ok_or("params: [nblocks, address]")?;
            if nblocks > MAX_GENERATE_BLOCKS {
                return Err(format!(
                    "generatetoaddress nblocks cannot exceed {MAX_GENERATE_BLOCKS}"
                ));
            }
            let target = params
                .get(1)
                .and_then(|v| v.as_str())
                .ok_or("missing address parameter")?;
            let addr = wallets
                .resolve(target)
                .map(|w| w.address.clone())
                .unwrap_or_else(|| target.to_string());
            let mut hashes = Vec::new();
            for _ in 0..nblocks {
                let (b, _) = chain.mine_block(&addr).map_err(|e| e.to_string())?;
                hashes.push(b.hash_hex());
            }
            storage.save_chain(&chain).map_err(|e| e.to_string())?;
            Ok(json!(hashes))
        }
        "getmerkleproof" => {
            let chain = rpc_chain(storage, shared_state)?;
            let txid_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing txid hex parameter")?;
            let raw = hex::decode(txid_hex).map_err(|e| e.to_string())?;
            let txid: [u8; 32] = raw.try_into().map_err(|_| "txid must be 32 bytes")?;
            let proof = chain
                .merkle_proof_for_tx(&txid)
                .ok_or("transaction not found in any confirmed block")?;
            Ok(serde_json::to_value(proof).map_err(|e| e.to_string())?)
        }
        "validateaddress" => {
            let chain = rpc_chain(storage, shared_state)?;
            let addr = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing address parameter")?;
            match decode_address(addr, chain.network) {
                Ok(decoded) => {
                    let kind = match decoded {
                        DecodedAddress::P2pkh(_) => "p2pkh",
                        DecodedAddress::P2sh(_) => "p2sh",
                        DecodedAddress::P2wsh(_) => "p2wsh (segwit v0)",
                        DecodedAddress::P2wpkh(_) => "p2wpkh (segwit v0)",
                        DecodedAddress::P2tr(_) => "p2tr (taproot v1)",
                    };
                    Ok(json!({ "isvalid": true, "address": addr, "type": kind }))
                }
                Err(e) => Ok(json!({ "isvalid": false, "error": e.to_string() })),
            }
        }
        "getnetworkinfo" => {
            let chain = rpc_chain(storage, shared_state)?;
            let spec = currency_spec_json(chain.network);
            Ok(json!({
                "version": crate::constants::PROTOCOL_VERSION,
                "subversion": format!("/TheCoin:{}(LedgerHQ-PSBT)/", env!("CARGO_PKG_VERSION")),
                "protocolversion": crate::constants::PROTOCOL_VERSION,
                "chain": format!("{:?}", chain.network).to_lowercase(),
                "currency_spec": spec,
            }))
        }
        "getcurrencyspec" => {
            let chain = rpc_chain(storage, shared_state)?;
            Ok(currency_spec_json(chain.network))
        }
        "estimatesmartfee" => {
            let chain = rpc_chain(storage, shared_state)?;
            let rates: Vec<f64> = chain
                .mempool
                .entries
                .values()
                .map(|e| e.fee_rate())
                .collect();
            let sat_per_vb = if rates.is_empty() {
                2.0
            } else {
                let avg = rates.iter().sum::<f64>() / rates.len() as f64;
                avg.max(1.0)
            };
            // feerate in COIN/kB (matching Bitcoin Core `estimatesmartfee`)
            let coin_per_kb = (sat_per_vb * 1000.0) / UNITS_PER_COIN as f64;
            Ok(json!({
                "feerate": coin_per_kb,
                "sat_per_vb": sat_per_vb.ceil() as u64,
                "blocks": params.first().and_then(|v| v.as_u64()).unwrap_or(6),
            }))
        }
        "getrawtransaction" => {
            use std::collections::HashMap;
            use std::sync::{Mutex, OnceLock};
            type CachedTxIndex = (Option<[u8; 32]>, HashMap<String, (usize, usize)>);
            static TX_INDEX: OnceLock<Mutex<CachedTxIndex>> = OnceLock::new();

            let chain = rpc_chain(storage, shared_state)?;
            let txid_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing txid parameter")?
                .to_ascii_lowercase();
            let verbose = params
                .get(1)
                .and_then(|v| v.as_bool())
                .or_else(|| params.get(1).and_then(|v| v.as_u64()).map(|n| n != 0))
                .unwrap_or(false);

            let tip_hash = chain.blocks.last().map(|b| b.hash());
            let loc = {
                let mut cache = TX_INDEX
                    .get_or_init(|| Mutex::new((None, HashMap::new())))
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cache.0 != tip_hash || (cache.1.is_empty() && !chain.blocks.is_empty()) {
                    let mut map = HashMap::new();
                    for (bi, b) in chain.blocks.iter().enumerate() {
                        for (ti, tx) in b.transactions.iter().enumerate() {
                            map.insert(tx.txid_hex(), (bi, ti));
                        }
                    }
                    cache.0 = tip_hash;
                    cache.1 = map;
                }
                cache.1.get(&txid_hex).copied()
            };
            let mut found: Option<(Transaction, Option<u64>, Option<String>)> = loc.and_then(|(bi, ti)| {
                let b = chain.blocks.get(bi)?;
                let tx = b.transactions.get(ti)?;
                Some((tx.clone(), Some(b.height), Some(b.hash_hex())))
            });
            if found.is_none() {
                if let Ok(raw) = hex::decode(&txid_hex) {
                    if let Ok(id) = <[u8; 32]>::try_from(raw) {
                        if let Some(entry) = chain.mempool.entries.get(&id) {
                            found = Some((entry.tx.clone(), None, None));
                        }
                    }
                }
            }
            let (tx, block_h, block_hash) = found.ok_or("transaction not found")?;
            let raw_hex = tx.to_bitcoin_hex();
            if !verbose {
                return Ok(json!(raw_hex));
            }
            let confirmations = block_h
                .map(|h| chain.height().saturating_sub(h) + 1)
                .unwrap_or(0);
            Ok(tx_to_rpc_json(&tx, chain.network, block_hash, confirmations, raw_hex))
        }
        "decoderawtransaction" => {
            let chain = rpc_chain(storage, shared_state)?;
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing raw tx hex parameter")?;
            let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
            Ok(tx_to_rpc_json(&tx, chain.network, None, 0, raw_hex.to_string()))
        }
        "sendrawtransaction" => {
            let _chain_guard = chain_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
            let mut chain = rpc_chain(storage, shared_state)?;
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing raw signed transaction hex parameter")?;
            let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
            let txid = tx.txid_hex();
            if let Some(entry) = chain.mempool.entries.get(&tx.txid()) {
                if let Some(relay) = relay { let _ = relay.relay_tx(&entry.tx); }
                return Ok(json!(txid));
            }
            chain.queue_transaction_persisted_with_id(tx.clone(), |c, id| storage.save_mempool_admission(c, id))
                .map_err(|e| e.to_string())?;
            drop(chain);
            if let Some(relay) = relay {
                if !relay.relay_tx(&tx) {
                    eprintln!("[RPC] Transaction committed locally; relay queue unavailable");
                }
            }
            Ok(json!(txid))
        }
        "listunspent" => {
            let chain = rpc_chain(storage, shared_state)?;
            let min_conf = params.first().and_then(|v| v.as_u64()).unwrap_or(1);
            let max_conf = params.get(1).and_then(|v| v.as_u64()).unwrap_or(9_999_999);
            let filter_addrs: Option<Vec<String>> = params
                .get(2)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                });
            let tip_h = chain.height();
            let maturity = chain.network.params().coinbase_maturity;
            let mut list = Vec::new();
            for (op, entry) in &chain.utxo_set.utxos {
                let conf = tip_h.saturating_sub(entry.height) + 1;
                if conf < min_conf || conf > max_conf {
                    continue;
                }
                let btc_spk = entry.output.script_pubkey.to_bitcoin_script();
                let addr = address_from_bitcoin_script(&btc_spk, chain.network).ok();
                if let Some(ref want) = filter_addrs {
                    if !addr.as_ref().is_some_and(|a| want.contains(a)) {
                        continue;
                    }
                }
                let mature = !entry.is_coinbase || conf >= maturity;
                let spendable = mature && !chain.mempool.spends_outpoint(op);
                list.push(json!({
                    "txid": hash_to_hex(&op.txid),
                    "vout": op.vout,
                    "address": addr,
                    "scriptPubKey": hex::encode(btc_spk.as_bytes()),
                    "amount": entry.output.value as f64 / UNITS_PER_COIN as f64,
                    "amount_units": entry.output.value,
                    "confirmations": conf,
                    "height": entry.height,
                    "is_coinbase": entry.is_coinbase,
                    "mature": mature,
                    "spendable": spendable,
                }));
            }
            Ok(json!(list))
        }
        "scantxoutset" => {
            let chain = rpc_chain(storage, shared_state)?;
            // This implementation accepts addresses and addr(address), not
            // arbitrary descriptors. Never silently omit an unsupported target.
            let targets_val = params
                .get(1)
                .or_else(|| params.first())
                .and_then(|v| v.as_array())
                .ok_or("params: [\"start\", [address_or_addr_descriptor...]]")?;
            if targets_val.len() > MAX_SCANTXOUTSET_TARGETS {
                return Err(format!(
                    "scantxoutset target count cannot exceed {MAX_SCANTXOUTSET_TARGETS}"
                ));
            }
            let mut scripts = Vec::new();
            for target in targets_val {
                let s = target.as_str().ok_or("scantxoutset requires address strings")?;
                let clean = s.strip_prefix("addr(").and_then(|r| r.strip_suffix(')')).unwrap_or(s);
                let sc = Script::from_address(clean, chain.network)
                    .map_err(|_| "unsupported scantxoutset target; use an address or addr(address)")?;
                scripts.push((clean.to_string(), sc));
            }
            let tip_height = chain.height();
            let maturity = chain.network.params().coinbase_maturity;
            let mut total_units = 0u64;
            let mut unspents = Vec::new();
            for (op, entry) in &chain.utxo_set.utxos {
                if let Some((addr, _)) = scripts.iter().find(|(_, sc)| sc == &entry.output.script_pubkey) {
                    let confirmations = tip_height.checked_sub(entry.height)
                        .and_then(|n| n.checked_add(1))
                        .ok_or("UTXO height exceeds active chain tip")?;
                    let mature = !entry.is_coinbase || confirmations >= maturity;
                    // Scan only confirmed outputs. Their existence does not prove
                    // spendability: enforce both coinbase maturity and mempool reservations.
                    let spendable = mature && !chain.mempool.spends_outpoint(op);
                    total_units = total_units.checked_add(entry.output.value)
                        .ok_or("scantxoutset amount overflow")?;
                    unspents.push(json!({
                        "txid": hash_to_hex(&op.txid),
                        "vout": op.vout,
                        "address": addr,
                        "scriptPubKey": hex::encode(entry.output.script_pubkey.to_bitcoin_script().as_bytes()),
                        "amount": entry.output.value as f64 / UNITS_PER_COIN as f64,
                        "amount_units": entry.output.value,
                        "height": entry.height,
                        "confirmations": confirmations,
                        "coinbase": entry.is_coinbase,
                        "is_coinbase": entry.is_coinbase,
                        "mature": mature,
                        "spendable": spendable,
                        "availability_known": true,
                    }));
                }
            }
            Ok(json!({
                "success": true,
                "network": format!("{:?}", chain.network),
                "height": tip_height,
                "bestblock": chain.tip().map_err(|e| e.to_string())?.hash_hex(),
                "total_amount": total_units as f64 / UNITS_PER_COIN as f64,
                "total_units": total_units,
                "unspents": unspents,
            }))
        }
        "getaddressinfo" => {
            let chain = rpc_chain(storage, shared_state)?;
            let addr = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing address parameter")?;
            let spk = bitcoin_script_from_address(addr, chain.network)?;
            Ok(json!({
                "address": addr,
                "scriptPubKey": hex::encode(spk.as_bytes()),
                "iswitness": spk.is_witness_program(),
                "isscript": spk.is_p2sh() || spk.is_p2wsh(),
            }))
        }
        "getdescriptorinfo" => {
            use std::str::FromStr;
            let desc_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing descriptor string")?;
            let desc = miniscript::Descriptor::<miniscript::DescriptorPublicKey>::from_str(desc_str)
                .map_err(|e| format!("invalid descriptor: {e}"))?;
            let canonical = desc.to_string();
            let checksum = canonical.split('#').nth(1).unwrap_or("").to_string();
            Ok(json!({
                "descriptor": canonical,
                "checksum": checksum,
                "isrange": desc.has_wildcard(),
                "issolvable": true,
            }))
        }
        "deriveaddresses" => {
            use std::str::FromStr;
            let chain = rpc_chain(storage, shared_state)?;
            let desc_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing descriptor parameter")?;
            let (start, end) = match params.get(1) {
                Some(Value::Array(arr)) if arr.len() == 2 => {
                    let s = arr[0]
                        .as_u64()
                        .ok_or("deriveaddresses start index must be a non-negative integer")?;
                    let e = arr[1]
                        .as_u64()
                        .ok_or("deriveaddresses end index must be a non-negative integer")?;
                    (
                        u32::try_from(s)
                            .map_err(|_| "deriveaddresses start index exceeds u32::MAX")?,
                        u32::try_from(e)
                            .map_err(|_| "deriveaddresses end index exceeds u32::MAX")?,
                    )
                }
                Some(Value::Number(n)) => {
                    let raw = n
                        .as_u64()
                        .ok_or("deriveaddresses index must be a non-negative integer")?;
                    let idx = u32::try_from(raw)
                        .map_err(|_| "deriveaddresses index exceeds u32::MAX")?;
                    (idx, idx)
                }
                None | Some(Value::Null) => (0, 0),
                _ => return Err("deriveaddresses range must be an integer or [start, end]".into()),
            };
            if end < start || end - start > 500 {
                return Err("deriveaddresses range must be <= 500 addresses".into());
            }
            let desc = miniscript::Descriptor::<miniscript::DescriptorPublicKey>::from_str(desc_str)
                .map_err(|e| format!("invalid descriptor: {e}"))?;
            let btc_net = to_bitcoin_network(chain.network);
            let mut addrs = Vec::new();
            for idx in start..=end {
                let d = desc
                    .at_derivation_index(idx)
                    .map_err(|e| format!("derive index {idx}: {e}"))?;
                let btc_addr = d.address(btc_net).map_err(|e| e.to_string())?;
                let spk = btc_addr.script_pubkey();
                addrs.push(address_from_bitcoin_script(&spk, chain.network)?);
            }
            Ok(json!(addrs))
        }
        "createpsbt" => {
            use bitcoin::{absolute::LockTime, hashes::Hash, transaction::Version, Amount, Sequence, TxIn, TxOut, Txid, Witness};
            let chain = rpc_chain(storage, shared_state)?;
            let ins_arr = params
                .first()
                .and_then(|v| v.as_array())
                .ok_or("params: [inputs, outputs, locktime?]")?;
            let outs_obj = params
                .get(1)
                .and_then(|v| v.as_object())
                .ok_or("missing outputs object { address: amount_coin_or_str }")?;
            let locktime = match params.get(2) {
                Some(v) if !v.is_null() => {
                    let raw = v
                        .as_u64()
                        .ok_or("locktime must be a non-negative integer")?;
                    u32::try_from(raw).map_err(|_| "locktime exceeds u32::MAX")?
                }
                _ => 0,
            };

            let mut tx_ins = Vec::new();
            let mut witness_utxos = Vec::new();
            for item in ins_arr {
                let txid_hex = item
                    .get("txid")
                    .and_then(|v| v.as_str())
                    .ok_or("input missing txid")?;
                let vout_raw = item
                    .get("vout")
                    .and_then(|v| v.as_u64())
                    .ok_or("input missing vout")?;
                let vout =
                    u32::try_from(vout_raw).map_err(|_| "input vout exceeds u32::MAX")?;
                let seq = match item.get("sequence") {
                    Some(v) if !v.is_null() => {
                        let raw = v
                            .as_u64()
                            .ok_or("input sequence must be a non-negative integer")?;
                        u32::try_from(raw).map_err(|_| "input sequence exceeds u32::MAX")?
                    }
                    _ => 0xffff_fffd,
                };
                let raw_txid: [u8; 32] = hex::decode(txid_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "txid must be 32 bytes")?;
                let op = OutPoint::new(raw_txid, vout);
                let wutxo = chain.utxo_set.get(&op).map(|entry| TxOut {
                    value: Amount::from_sat(entry.output.value),
                    script_pubkey: entry.output.script_pubkey.to_bitcoin_script(),
                });
                witness_utxos.push(wutxo);
                tx_ins.push(TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: Txid::from_byte_array(raw_txid),
                        vout,
                    },
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: Sequence::from_consensus(seq),
                    witness: Witness::new(),
                });
            }

            let mut tx_outs = Vec::new();
            for (addr, amt_val) in outs_obj {
                let units = parse_psbt_output_amount(amt_val)?;
                let spk = bitcoin_script_from_address(addr, chain.network)?;
                tx_outs.push(TxOut {
                    value: Amount::from_sat(units),
                    script_pubkey: spk,
                });
            }

            let unsigned = bitcoin::Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(locktime),
                input: tx_ins,
                output: tx_outs,
            };
            let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned)
                .map_err(|e| e.to_string())?;
            for (i, w) in witness_utxos.into_iter().enumerate() {
                psbt.inputs[i].witness_utxo = w;
            }
            Ok(json!(psbt.to_string()))
        }
        "decodepsbt" => {
            let chain = rpc_chain(storage, shared_state)?;
            let psbt_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing base64 or hex PSBT")?;
            let psbt = parse_psbt_any(psbt_str)?;
            Ok(decode_psbt_json(&psbt, chain.network))
        }
        "walletprocesspsbt" => {
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let psbt_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing base64 or hex PSBT")?;
            let sign = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
            let bip39_passphrase = params.get(3).and_then(|v| v.as_str()).unwrap_or("");
            let mut psbt = parse_psbt_any(psbt_str)?;
            let mut sigs_added = 0usize;
            if sign {
                if let Some(ref phrase) = wallets.hd_mnemonic {
                    let seed = crate::hd_wallet::mnemonic_to_seed(phrase, bip39_passphrase)
                        .map_err(|e| e.to_string())?;
                    let net = rpc_chain(storage, shared_state)?
                        .network;
                    let xprv = bitcoin::bip32::Xpriv::new_master(to_bitcoin_network(net), &seed)
                        .map_err(|e| e.to_string())?;
                    sigs_added += crate::ledger::psbt_signer::sign_psbt_with_xpriv(&mut psbt, &xprv)?;
                }
                for w in wallets.wallets.values() {
                    if let Ok(pk) = w.private_key_bytes() {
                        sigs_added += sign_psbt_with_raw_key(&mut psbt, &pk)?;
                    }
                }
            }
            let mut complete = false;
            if finalize_psbt(&mut psbt.clone()).is_ok() {
                complete = true;
            }
            Ok(json!({
                "psbt": psbt.to_string(),
                "complete": complete,
                "signatures_added": sigs_added,
            }))
        }
        "combinepsbt" => {
            let arr = params
                .first()
                .and_then(|v| v.as_array())
                .ok_or("params: [[psbt1, psbt2, ...]]")?;
            let mut parsed = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str().ok_or("psbt array items must be strings")?;
                parsed.push(parse_psbt_any(s)?);
            }
            let combined = combine_psbts(&parsed)?;
            Ok(json!(combined.to_string()))
        }
        "finalizepsbt" => {
            let psbt_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing base64 or hex PSBT")?;
            let extract = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
            let mut psbt = parse_psbt_any(psbt_str)?;
            match finalize_psbt(&mut psbt) {
                Ok(btc_tx) => {
                    let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
                    let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).map_err(|e| e.to_string())?;
                    Ok(json!({
                        "psbt": psbt.to_string(),
                        "hex": if extract { Some(raw_hex) } else { None },
                        "txid": coin_tx.txid_hex(),
                        "complete": true,
                    }))
                }
                Err(e) => Ok(json!({
                    "psbt": psbt.to_string(),
                    "complete": false,
                    "error": e,
                })),
            }
        }
        other => Err(format!("method '{other}' not found")),
    }
}

fn decode_submitted_block(hex_data: &str, default_height: u64) -> Result<Block, String> {
    use bitcoin::consensus::{encode::VarInt, Decodable};

    let raw = hex::decode(hex_data.trim()).map_err(|e| format!("invalid block hex: {e}"))?;
    if let Ok(block) = serde_json::from_slice::<Block>(&raw) {
        if block.transactions.is_empty() || block.transactions.len() as u64 > MAX_SUBMITBLOCK_TXS {
            return Err(format!("invalid block tx count: {}", block.transactions.len()));
        }
        return Ok(block);
    }
    // Fallback: 88-byte BlockHeader + Bitcoin CompactSize tx count + consensus-encoded Bitcoin txs
    if raw.len() < 89 {
        return Err(
            "invalid block encoding: expected hex-encoded Block JSON or serialized block".into(),
        );
    }
    let header_bytes: [u8; 88] = raw[..88]
        .try_into()
        .map_err(|_| "invalid block header length".to_string())?;
    let header = BlockHeader::from_bytes(&header_bytes);
    let mut slice: &[u8] = &raw[88..];
    let tx_count = VarInt::consensus_decode(&mut slice)
        .map_err(|e| format!("invalid block tx count: {e}"))?;
    if tx_count.0 == 0 || tx_count.0 > MAX_SUBMITBLOCK_TXS {
        return Err(format!("invalid block tx count: {}", tx_count.0));
    }
    let mut transactions = Vec::with_capacity(tx_count.0 as usize);
    for _ in 0..tx_count.0 {
        let btc_tx = bitcoin::Transaction::consensus_decode(&mut slice)
            .map_err(|e| format!("invalid block transaction: {e}"))?;
        let tx = Transaction::from_bitcoin_tx(&btc_tx)
            .map_err(|e| format!("unsupported block transaction: {e}"))?;
        transactions.push(tx);
    }
    if !slice.is_empty() {
        return Err("trailing bytes after block transactions".into());
    }
    Ok(Block {
        height: default_height,
        header,
        transactions,
    })
}

fn tx_to_rpc_json(
    tx: &Transaction,
    network: crate::constants::Network,
    blockhash: Option<String>,
    confirmations: u64,
    raw_hex: String,
) -> Value {
    let vin: Vec<Value> = tx
        .inputs
        .iter()
        .map(|inp| {
            if tx.is_coinbase() {
                json!({
                    "coinbase": hex::encode(inp.script_sig.to_bytes()),
                    "sequence": inp.sequence,
                })
            } else {
                json!({
                    "txid": hash_to_hex(&inp.prev_txid),
                    "vout": inp.prev_vout,
                    "scriptSig": { "hex": hex::encode(inp.script_sig.to_bitcoin_script().as_bytes()) },
                    "txinwitness": inp.witness.iter().map(hex::encode).collect::<Vec<_>>(),
                    "sequence": inp.sequence,
                })
            }
        })
        .collect();
    let vout: Vec<Value> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(n, out)| {
            let btc_spk = out.script_pubkey.to_bitcoin_script();
            let addr = address_from_bitcoin_script(&btc_spk, network).ok();
            json!({
                "value": out.value as f64 / UNITS_PER_COIN as f64,
                "value_units": out.value,
                "n": n,
                "scriptPubKey": {
                    "hex": hex::encode(btc_spk.as_bytes()),
                    "address": addr,
                }
            })
        })
        .collect();
    json!({
        "txid": tx.txid_hex(),
        "hash": hash_to_hex(&tx.wtxid()),
        "version": tx.version,
        "vsize": tx.vsize(),
        "weight": tx.weight(),
        "locktime": tx.lock_time,
        "vin": vin,
        "vout": vout,
        "blockhash": blockhash,
        "confirmations": confirmations,
        "hex": raw_hex,
    })
}

fn parse_psbt_float_amount(f: f64) -> Result<u64, String> {
    if !f.is_finite() || f < 0.0 {
        return Err("output amount must be a finite non-negative number".into());
    }
    let scaled = f * UNITS_PER_COIN as f64;
    if !scaled.is_finite() || scaled < 0.0 || scaled > crate::constants::MAX_SUPPLY as f64 {
        return Err("output amount out of range".into());
    }
    Ok(scaled.round() as u64)
}

fn parse_psbt_output_amount(amt_val: &Value) -> Result<u64, String> {
    if let Some(s) = amt_val.as_str() {
        parse_coins(s)
    } else if let Some(f) = amt_val.as_f64() {
        parse_psbt_float_amount(f)
    } else {
        Err("invalid output amount".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::Blockchain;
    use crate::constants::Network;
    use crate::wallet::Wallet;

    fn temp_rpc_storage(tag: &str) -> Storage {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "the-coin-rpc-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let storage = Storage::new(dir);
        let chain = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&chain).unwrap();
        storage
    }

    fn send_raw_rpc(
        storage: Storage,
        expected_auth: &str,
        bind_host: &str,
        raw_req: &str,
        max_per_min: u32,
    ) -> String {
        send_raw_rpc_with_budget(storage, expected_auth, bind_host, raw_req, max_per_min, 0)
    }

    fn send_raw_rpc_with_budget(
        storage: Storage,
        expected_auth: &str,
        bind_host: &str,
        raw_req: &str,
        max_per_min: u32,
        initial_body_bytes: usize,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let auth = expected_auth.to_string();
        let bh = bind_host.to_string();
        let server = thread::spawn(move || {
            let rm = Mutex::new(HashMap::new());
            let cl = Mutex::new(());
            let wl = Mutex::new(());
            let budget = AtomicUsize::new(initial_body_bytes);
            let (mut stream, _) = listener.accept().unwrap();
            handle_http_connection(
                &mut stream,
                &storage,
                None,
                &auth,
                &bh,
                &rm,
                &cl,
                &wl,
                &budget,
                max_per_min,
                None,
                None,
            );
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        server.join().unwrap();
        resp
    }

    #[test]
    fn scantxoutset_http_reports_reserved_and_immature_confirmed_outputs() {
        // Testnet maturity is >1; use its parameters only. All input coins below
        // are synthetic in-memory fixtures, with a localhost-only RPC socket.
        // No mining, network sync, or chain-file writes of these synthetic UTXOs.
        let network = Network::Testnet;
        let wallet = Wallet::generate(None, AddressType::Segwit, network);
        let receiver = Wallet::generate(None, AddressType::Segwit, network);
        let mut chain = Blockchain::init_canonical_genesis(network);
        let script = Script::from_address(&wallet.address, network).unwrap();
        for (byte, amount, coinbase) in [(1u8, 200_000u64, true), (2, 700_000, false), (3, 100_000, false)] {
            chain.utxo_set.utxos.insert(OutPoint::new([byte; 32], 0), crate::utxo::UtxoEntry {
                output: crate::transaction::TxOutput { value: amount, script_pubkey: script.clone() },
                height: 0, is_coinbase: coinbase, parent_mtp: 0,
            });
        }
        let payment = chain.create_and_queue_tx(&wallet, &receiver.address, 50_000, 3_000, true, 0, None).unwrap();
        assert_eq!(payment.inputs.len(), 1);
        let reserved = payment.inputs[0].prev_txid;
        assert_ne!(reserved, [1u8; 32]);
        let tip = chain.tip().unwrap().hash_hex();
        let storage = temp_rpc_storage("scan-metadata");
        let state = Mutex::new(chain);
        let auth = expected_basic_auth_header("__cookie__:scan-fixture");
        let server_auth = auth.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let rates = Mutex::new(HashMap::new());
            let lock = Mutex::new(());
            let wallet_lock = Mutex::new(());
            let budget = AtomicUsize::new(0);
            handle_http_connection(&mut stream, &storage, None, &server_auth,
                "127.0.0.1:8332", &rates, &lock, &wallet_lock, &budget, 120, Some(&state), None);
        });
        let body = json!({"method":"scantxoutset","params":["start",[wallet.address]]}).to_string();
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()
        ).as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let response: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(response["error"], Value::Null);
        let result = &response["result"];
        assert_eq!(result["success"], true);
        assert_eq!(result["network"], "Testnet");
        assert_eq!(result["height"], 0);
        assert_eq!(result["bestblock"], tip);
        let rows = result["unspents"].as_array().unwrap();
        assert_eq!(rows.len(), 3); // mempool change is NOT included
        assert_eq!(result["total_units"], 1_000_000);
        for row in rows {
            let txid = row["txid"].as_str().unwrap();
            let coinbase = txid == hash_to_hex(&[1u8; 32]);
            assert_eq!(row["coinbase"], coinbase);
            assert_eq!(row["is_coinbase"], coinbase);
            assert_eq!(row["confirmations"], 1);
            assert_eq!(row["mature"], !coinbase);
            assert_eq!(row["availability_known"], true);
            assert_eq!(row["spendable"], !coinbase && txid != hash_to_hex(&reserved));
        }
    }

    #[test]
    fn scantxoutset_invalid_target_is_not_reported_as_empty_success() {
        let storage = temp_rpc_storage("scan-invalid-target");
        assert!(dispatch_rpc("scantxoutset", &[json!("start"), json!(["wpkh(unsupported)"])], &storage, None).is_err());
    }

    #[test]
    fn rpc_body_budget_releases_after_request() {
        let bytes = AtomicUsize::new(0);
        let first = reserve_rpc_body(&bytes, MAX_RPC_BODY_BYTES).unwrap();
        let second = reserve_rpc_body(&bytes, MAX_RPC_BODY_BYTES).unwrap();
        assert_eq!(bytes.load(Ordering::Relaxed), MAX_RPC_BUFFERED_BODY_BYTES);
        assert!(reserve_rpc_body(&bytes, 1).is_none());
        drop(first);
        let retry = reserve_rpc_body(&bytes, MAX_RPC_BODY_BYTES).unwrap();
        drop(second);
        drop(retry);
        assert_eq!(bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn authenticated_rpc_accepts_full_native_binary_envelope_size() {
        assert!(MAX_RPC_BODY_BYTES >= 2 * MAX_BLOCK_WEIGHT + 1024);
        let auth = expected_basic_auth_header("__cookie__:fixture");
        // Valid, harmless JSON with test padding exercises the full HTTP size
        // without mining a large block or doing ledger writes.
        let prefix = r#"{"method":"getblockcount","params":[],"fixture":""#;
        let suffix = r#""}"#;
        let body = format!("{prefix}{}{suffix}",
            "x".repeat(MAX_RPC_BODY_BYTES - prefix.len() - suffix.len()));
        let resp = send_raw_rpc(
            temp_rpc_storage("body-size"), &auth, "127.0.0.1:8332",
            &format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()), 120,
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let result: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(result["result"], json!(0));
        assert_eq!(result["error"], Value::Null);
    }

    #[test]
    fn large_rpc_bodies_require_auth_and_capacity_before_continue() {
        let auth = expected_basic_auth_header("__cookie__:fixture");
        let request = |auth_header: &str, len: usize| format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {len}\r\nExpect: 100-continue\r\n\r\n"
        );
        let resp = send_raw_rpc(temp_rpc_storage("body-auth"), &auth, "127.0.0.1:8332",
            &request("", MAX_RPC_BODY_BYTES), 120);
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"));
        let header = format!("Authorization: {auth}\r\n");
        let resp = send_raw_rpc(temp_rpc_storage("body-too-big"), &auth, "127.0.0.1:8332",
            &request(&header, MAX_RPC_BODY_BYTES + 1), 120);
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"));
        let resp = send_raw_rpc_with_budget(temp_rpc_storage("body-busy"), &auth, "127.0.0.1:8332",
            &request(&header, MAX_RPC_BODY_BYTES), 120, MAX_RPC_BUFFERED_BODY_BYTES);
        assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(resp.contains("Retry-After: 1\r\n"));
        assert!(!resp.contains("100 Continue"));
    }

    #[test]
    fn rpc_cookie_generation_sets_0600_and_prefix() {
        let storage = temp_rpc_storage("cookie");
        // Ensure env vars do not override this test when unset
        let creds = load_or_create_rpc_credentials(storage.data_dir()).unwrap();
        if std::env::var("THE_COIN_RPC_USER").is_err() {
            assert!(creds.starts_with("__cookie__:"));
            let cookie_path = storage.data_dir().join(".cookie");
            assert_eq!(std::fs::read_to_string(&cookie_path).unwrap(), creds);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&cookie_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
    }

    #[test]
    fn rpc_http_security_checks() {
        let auth = expected_basic_auth_header("__cookie__:deadbeef");
        let body = r#"{"method":"getblockcount","params":[]}"#;

        // 1. Missing auth -> 401 with WWW-Authenticate
        let resp = send_raw_rpc(
            temp_rpc_storage("noauth"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"));
        assert!(resp.contains("WWW-Authenticate: Basic realm=\"the-coin-rpc\""));

        // 2. Wrong auth -> 401
        let bad_auth = expected_basic_auth_header("__cookie__:wrong");
        let resp = send_raw_rpc(
            temp_rpc_storage("badauth"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {bad_auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"));

        // 3. Valid auth -> 200
        let resp = send_raw_rpc(
            temp_rpc_storage("ok"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"));

        // 4. Non-POST method -> 405
        let resp = send_raw_rpc(
            temp_rpc_storage("get"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n"
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"));

        // 5. Wrong Content-Type -> 415
        let resp = send_raw_rpc(
            temp_rpc_storage("ct"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 415 Unsupported Media Type"));

        // 6. Origin header -> 403 CSRF defense
        let resp = send_raw_rpc(
            temp_rpc_storage("origin"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nOrigin: https://evil.example\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 7. Invalid Host header -> 403 DNS rebinding defense
        let resp = send_raw_rpc(
            temp_rpc_storage("host"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: rebind.evil.example:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 8. Duplicate Content-Length -> 400
        let resp = send_raw_rpc(
            temp_rpc_storage("dupcl"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
                body.len()
            ),
            120,
        );
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));
    }

    #[test]
    fn rpc_rate_limiting_returns_429() {
        let storage = temp_rpc_storage("ratelimit");
        let auth = expected_basic_auth_header("__cookie__:rate");
        let body = r#"{"method":"getblockcount","params":[]}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let auth_clone = auth.clone();
        let server = thread::spawn(move || {
            let rm = Mutex::new(HashMap::new());
            let cl = Mutex::new(());
            let wl = Mutex::new(());
            let budget = AtomicUsize::new(0);
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_http_connection(
                    &mut stream,
                    &storage,
                    None,
                    &auth_clone,
                    "127.0.0.1:8332",
                    &rm,
                    &cl,
                    &wl,
                    &budget,
                    1,
                    None,
                    None,
                );
            }
        });

        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.write_all(req.as_bytes()).unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 OK"));

        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.write_all(req.as_bytes()).unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 429 Too Many Requests"));

        server.join().unwrap();
    }

    #[test]
    fn generatetoaddress_caps_nblocks_at_100() {
        let storage = temp_rpc_storage("gencap");
        let w = Wallet::generate(None, AddressType::Segwit, Network::Regtest);
        let err = dispatch_rpc(
            "generatetoaddress",
            &[json!(101), json!(w.address)],
            &storage,
            None,
        )
        .unwrap_err();
        assert!(err.contains("100"));
    }

    #[test]
    fn createpsbt_rejects_negative_nan_and_infinite_amounts() {
        assert!(parse_psbt_float_amount(-1.0).is_err());
        assert!(parse_psbt_float_amount(f64::NAN).is_err());
        assert!(parse_psbt_float_amount(f64::INFINITY).is_err());
        assert!(parse_psbt_float_amount(f64::NEG_INFINITY).is_err());
        assert_eq!(parse_psbt_float_amount(1.5).unwrap(), 150_000_000);

        let storage = temp_rpc_storage("psbtneg");
        let w = Wallet::generate(None, AddressType::Segwit, Network::Regtest);
        let err = dispatch_rpc(
            "createpsbt",
            &[json!([]), json!({ w.address.clone(): -0.5 })],
            &storage,
            None,
        )
        .unwrap_err();
        assert!(err.contains("finite non-negative"));
    }

    #[test]
    fn getblocktemplate_returns_bip22_fields_and_selected_mempool_txs() {
        let storage = temp_rpc_storage("gbt");
        let miner = Wallet::generate(Some("miner".into()), AddressType::Segwit, Network::Regtest);
        let receiver = Wallet::generate(Some("recv".into()), AddressType::Segwit, Network::Regtest);

        let mut chain = storage.load_chain().unwrap();
        chain.mine_block(&miner.address).unwrap();
        let fee_units = 5_000u64;
        let tx = chain
            .create_and_queue_tx(&miner, &receiver.address, 100_000, fee_units, true, 0, None)
            .unwrap();
        storage.save_chain(&chain).unwrap();

        let tip = chain.tip().unwrap();
        let next_height = chain.height() + 1;
        let next_bits = chain.next_bits();
        let mtp = Blockchain::median_time_past(&chain.blocks);
        let emission = chain.emission_status();
        let expected_subsidy = block_subsidy(next_height, chain.network.params().halving_interval);

        let tpl = dispatch_rpc("getblocktemplate", &[], &storage, None).unwrap();
        assert_eq!(tpl["version"], json!(0x2000_0000u32));
        assert_eq!(tpl["previousblockhash"], json!(tip.hash_hex()));
        assert_eq!(tpl["height"], json!(next_height));
        assert_eq!(tpl["bits"], json!(format!("{:08x}", next_bits)));
        assert_eq!(tpl["target"], json!(bits_to_target(next_bits).to_hex()));
        assert_eq!(tpl["target"].as_str().unwrap().len(), 64);
        assert_eq!(tpl["mintime"], json!(mtp + 1));
        assert!(tpl["curtime"].as_u64().unwrap() >= mtp + 1);
        assert_eq!(tpl["coinbasevalue"], json!(expected_subsidy + fee_units));
        assert_eq!(tpl["weightlimit"], json!(MAX_BLOCK_WEIGHT));
        assert_eq!(tpl["sigoplimit"], json!(MAX_BLOCK_SIGOPS_COST));
        assert_eq!(tpl["emission_24h_units"], json!(emission.mined_24h_units));
        assert_eq!(
            tpl["emission_ceiling_units"],
            json!(emission.ceiling_24h_units)
        );
        assert_eq!(tpl["throttle_active"], json!(emission.throttled));

        assert_eq!(tpl["rules"], json!(["segwit"]));

        let expected_wroot = compute_merkle_root(&[[0u8; 32], tx.wtxid()]);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&expected_wroot);
        let expected_commitment = format!("6a24aa21a9ed{}", hex::encode(sha256d(&combined)));
        assert_eq!(tpl["default_witness_commitment"], json!(expected_commitment));

        let txs = tpl["transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0]["txid"], json!(tx.txid_hex()));
        assert_eq!(txs[0]["hash"], json!(hash_to_hex(&tx.wtxid())));
        assert_eq!(txs[0]["data"], json!(tx.to_bitcoin_hex()));
        assert_eq!(txs[0]["fee"], json!(fee_units));
        assert_eq!(txs[0]["sigops"], json!(chain.mempool.entries[&tx.txid()].sigops_cost));
        assert_eq!(txs[0]["weight"], json!(tx.weight()));
    }

    #[test]
    fn rpc_error_response_uses_crlf_framing() {
        let auth = expected_basic_auth_header("__cookie__:crlftest");
        let body = r#"{"method":"getblockcount","params":[]}"#;
        let resp = send_raw_rpc(
            temp_rpc_storage("crlf"),
            &auth,
            "127.0.0.1:8332",
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            120,
        );
        let (headers, resp_body) = resp
            .split_once("\r\n\r\n")
            .expect("HTTP error response must use CRLF header/body separator");
        assert!(headers.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(
            !headers.replace("\r\n", "").contains('\n'),
            "HTTP error response headers must not contain bare LF"
        );
        assert!(resp_body.contains("Unauthorized"));
    }

    #[test]
    fn submitblock_accepts_valid_block_and_rejects_invalid_block() {
        let storage = temp_rpc_storage("submitblock");
        let miner = Wallet::generate(Some("miner".into()), AddressType::Segwit, Network::Regtest);

        let mut candidate_chain = storage.load_chain().unwrap();
        let (valid_block, _) = candidate_chain.mine_block(&miner.address).unwrap();
        let valid_hex = hex::encode(serde_json::to_vec(&valid_block).unwrap());

        let res = dispatch_rpc("submitblock", &[json!(valid_hex)], &storage, None).unwrap();
        assert_eq!(res, Value::Null);
        assert_eq!(
            dispatch_rpc("getblockcount", &[], &storage, None).unwrap(),
            json!(1)
        );
        assert_eq!(
            dispatch_rpc("getbestblockhash", &[], &storage, None).unwrap(),
            json!(valid_block.hash_hex())
        );

        // Submitting a block with an invalid prev_block_hash must return a rejection string.
        let mut bad_block = valid_block;
        bad_block.height = 2;
        bad_block.header.prev_block_hash = [0xffu8; 32];
        let bad_hex = hex::encode(serde_json::to_vec(&bad_block).unwrap());
        let reject = dispatch_rpc("submitblock", &[json!(bad_hex)], &storage, None).unwrap();
        assert!(
            reject.as_str().is_some_and(|s| !s.is_empty()),
            "expected rejection reason string, got {reject:?}"
        );
        assert_eq!(
            dispatch_rpc("getblockcount", &[], &storage, None).unwrap(),
            json!(1)
        );
    }
}
