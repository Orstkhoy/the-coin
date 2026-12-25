//! Production-style TCP P2P networking for The Coin:
//! - Network-specific magic framing (`CON2` / `TCN2` / `RCN2`)
//! - `Version` / `VerAck` handshake, `Ping` / `Pong`
//! - Headers-first sync (`GetHeaders` / `Headers`) + cumulative-chainwork fork adoption
//! - Inventory gossip (`Inv` / `GetData`) + block & transaction relay
//! - Peer misbehavior ban-scoring (banning peers at `BAN_THRESHOLD`)

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::block::{Block, BlockHeader};
use crate::blockchain::{Blockchain, ChainError};
use crate::constants::{Network, BAN_THRESHOLD, PROTOCOL_VERSION};
use crate::crypto::Hash256;
use crate::difficulty::U256;
use crate::storage::Storage;
use crate::transaction::Transaction;

const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_PEERS: usize = 64;
const MAX_CONNS_PER_IP: usize = 8;
const MAX_KNOWN_PEERS: usize = 256;
const MAX_P2P_CONNS_PER_MIN: u32 = 120;
const MAX_GLOBAL_P2P_CONNS_PER_MIN: u32 = 600;
const MAX_INV_ITEMS: usize = 500;
const INITIAL_HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const READ_FRAME_DEADLINE: Duration = Duration::from_secs(15);
const BAN_DURATION_SECS: u64 = 600; // 10-minute auto-expiring ban window
const MAX_BAN_ENTRIES: usize = 4096;
/// Blocks requested per `GetBlocksRange` round trip during chunked sync.
const SYNC_CHUNK_BLOCKS: u64 = 500;
/// Hard server-side cap on blocks returned for one `GetBlocksRange` request.
const MAX_RANGE_BLOCKS: usize = 1000;
/// Byte budget for a single `Blocks` / `Mempool` response (well below `MAX_MESSAGE_BYTES`).
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of full blocks served in a single `GetData` response.
const MAX_GETDATA_BLOCKS: usize = 16;
/// Strict total byte budget for all frames sent in a single `GetData` response.
const MAX_GETDATA_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Bounded queue capacity for the dedicated outbound P2P relay worker thread.
const RELAY_QUEUE_CAPACITY: usize = 64;
/// Bounded fan-out concurrency for outbound block/tx relay worker.
const RELAY_PARALLELISM: usize = 8;
/// Short timeouts for outbound gossip relay so dead peers cannot stall propagation.
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Consecutive relay failures before evicting a non-seed peer from `known_peers`.
const MAX_PEER_FAILURES: u32 = 5;
/// Periodic background sync interval for fork recovery.
const FORK_SYNC_INTERVAL_SECS: u64 = 60;

/// Total retained encoded gossip buffers, including the frame currently fanning out.
/// The producer lock permits at most one extra temporary serialization buffer.
const RELAY_BYTES_BUDGET: usize = 32 * 1024 * 1024;
// Transactions may use at most half the byte budget and all but one job slot.
// Keep enough room for one full legal wire-frame block even during a tx burst.
// This reserves admission capacity, not scheduling priority: FIFO order stays
// unchanged and existing block backlog can still fill the total queue.
const RELAY_TX_BYTES_BUDGET: usize = RELAY_BYTES_BUDGET - MAX_MESSAGE_BYTES;
const RELAY_TX_QUEUE_CAPACITY: usize = RELAY_QUEUE_CAPACITY - 1;
const MAX_RELAY_ACK_BYTES: usize = 8 * 1024;

/// Borrowing the payload preserves the existing serde enum wire format without cloning it.
#[derive(Serialize)]
enum BorrowedGossip<'a> {
    NewBlock(&'a Block),
    NewTx(&'a Transaction),
}

#[derive(Default)]
struct RelayBudget {
    bytes: AtomicUsize,
    jobs: AtomicUsize,
    rejected: AtomicUsize,
    worker_alive: AtomicBool,
    producer: Mutex<()>,
}

struct RelayJob {
    payload: Vec<u8>,
    block: bool,
    budget: Arc<RelayBudget>,
}
impl Drop for RelayJob {
    fn drop(&mut self) {
        self.budget.bytes.fetch_sub(self.payload.capacity(), Ordering::Relaxed);
        self.budget.jobs.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Cloneable handle for enqueueing validated blocks or transactions into the P2P relay worker.
#[derive(Clone)]
pub struct RelayHandle {
    tx: std::sync::mpsc::SyncSender<RelayJob>,
    budget: Arc<RelayBudget>,
}
impl RelayHandle {
    fn enqueue(&self, msg: BorrowedGossip<'_>, block: bool) -> bool {
        // Never allow several ingress threads to simultaneously allocate full-size frames.
        let _producer = lock_unpoisoned(&self.budget.producer);
        let accepted = (|| {
            let (job_limit, byte_limit) = if block {
                (RELAY_QUEUE_CAPACITY, RELAY_BYTES_BUDGET)
            } else {
                (RELAY_TX_QUEUE_CAPACITY, RELAY_TX_BYTES_BUDGET)
            };
            if self.budget.jobs.load(Ordering::Relaxed) >= job_limit {
                return None;
            }
            let current = self.budget.bytes.load(Ordering::Relaxed);
            let available = byte_limit.saturating_sub(current);
            let mut payload = encode_message_limited(&msg, available.min(MAX_MESSAGE_BYTES)).ok()?;
            payload.shrink_to_fit();
            let n = payload.capacity();
            if n > available {
                return None;
            }
            self.budget.bytes.fetch_add(n, Ordering::Relaxed);
            self.budget.jobs.fetch_add(1, Ordering::Relaxed);
            // A full or disconnected channel drops the job, releasing both budget reservations.
            self.tx.try_send(RelayJob {
                payload, block, budget: Arc::clone(&self.budget),
            }).ok()
        })().is_some();
        if !accepted {
            self.budget.rejected.fetch_add(1, Ordering::Relaxed);
        }
        accepted
    }

    /// Queue a validated transaction for outbound P2P gossip relay.
    /// The result describes queue admission only, not peer acceptance.
    pub fn relay_tx(&self, tx: &Transaction) -> bool {
        self.enqueue(BorrowedGossip::NewTx(tx), false)
    }

    /// Queue a validated block for outbound P2P gossip relay.
    pub fn relay_block(&self, block: &Block) -> bool {
        self.enqueue(BorrowedGossip::NewBlock(block), true)
    }

    /// Whether the combined node's relay dispatcher has started and not exited.
    pub fn worker_alive(&self) -> bool {
        self.budget.worker_alive.load(Ordering::Acquire)
    }

    /// Retained allocated payload bytes (including an in-flight job), job count, rejected enqueues.
    pub fn queue_usage(&self) -> (usize, usize, usize) {
        (self.budget.bytes.load(Ordering::Relaxed),
         self.budget.jobs.load(Ordering::Relaxed),
         self.budget.rejected.load(Ordering::Relaxed))
    }
}

/// Receiving half of a P2P relay channel, consumed by the P2P worker.
pub struct RelayReceiver {
    rx: std::sync::mpsc::Receiver<RelayJob>,
    budget: Arc<RelayBudget>,
}
struct WorkerGuard(Arc<RelayBudget>);
impl Drop for WorkerGuard {
    fn drop(&mut self) { self.0.worker_alive.store(false, Ordering::Release); }
}

pub fn relay_channel() -> (RelayHandle, RelayReceiver) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<RelayJob>(RELAY_QUEUE_CAPACITY);
    let budget = Arc::new(RelayBudget::default());
    (RelayHandle { tx, budget: Arc::clone(&budget) }, RelayReceiver { rx, budget })
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}


/// Returns true for loopback, RFC 1918 private, and RFC 6598 CGNAT (`100.64.0.0/10`) proxy IPs
/// (such as Railway's TCP proxy). Never IP-ban shared proxy IPs or all external peers get locked out.
fn is_proxy_or_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT (Railway TCP proxy)
        }
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

struct ConnGuard {
    global: Arc<AtomicUsize>,
    per_ip: Option<(Arc<Mutex<HashMap<String, usize>>>, String)>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.global.fetch_sub(1, Ordering::Relaxed);
        if let Some((map, ip)) = &self.per_ip {
            let mut counts = lock_unpoisoned(map);
            if let Some(c) = counts.get_mut(ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    counts.remove(ip);
                }
            }
        }
    }
}

struct IpRateLimiter {
    window_secs: u64,
    max_hits: u32,
    hits: HashMap<String, (Instant, u32)>,
}

impl IpRateLimiter {
    fn new(window_secs: u64, max_hits: u32) -> Self {
        Self {
            window_secs,
            max_hits,
            hits: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: &str) -> bool {
        let now = Instant::now();
        if self.hits.len() > 4096 {
            self.hits
                .retain(|_, (ts, _)| now.duration_since(*ts).as_secs() < self.window_secs);
        }
        let entry = self.hits.entry(ip.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= self.window_secs {
            *entry = (now, 1);
            true
        } else {
            entry.1 += 1;
            entry.1 <= self.max_hits
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvItem {
    Block(Hash256),
    Tx(Hash256),
}

fn dedup_inv_items(items: Vec<InvItem>) -> Vec<InvItem> {
    let cap = items.len().min(MAX_INV_ITEMS);
    let mut seen = HashSet::with_capacity(cap);
    let mut out = Vec::with_capacity(cap);
    for item in items.into_iter().take(MAX_INV_ITEMS) {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    Version {
        protocol_version: u32,
        height: u64,
        chainwork_hex: String,
        listen_addr: Option<String>,
    },
    VerAck,
    Ping(u64),
    Pong(u64),
    GetHeaders {
        from_height: u64,
    },
    Headers(Vec<BlockHeader>),
    GetBlocks,
    Blocks(Vec<Block>),
    Inv(Vec<InvItem>),
    GetData(Vec<InvItem>),
    /// Request known peer addresses for decentralized peer discovery.
    GetAddr,
    /// List of known peer `host:port` addresses.
    Addr(Vec<String>),
    NewBlock(Block),
    NewTx(Transaction),
    Ack(String),
    /// Ask a peer for a lightweight tip summary (`GetTip` -> `Tip`) instead of downloading every header.
    GetTip,
    /// Chain-tip summary: height, best block hash, and cumulative chainwork (64-hex big-endian).
    Tip {
        height: u64,
        hash_hex: String,
        chainwork_hex: String,
    },
    /// Request up to `max` consecutive blocks starting at `from_height` (`GetBlocksRange` -> `Blocks`).
    GetBlocksRange { from_height: u64, max: u32 },
    /// Ask a peer for its pending (unconfirmed) transactions (`GetMempool` -> `Mempool`).
    GetMempool,
    /// A peer's pending transactions, highest fee-rate first.
    Mempool(Vec<Transaction>),
}

/// Serialize into a hard byte budget, including the JSON container overhead.
struct Frame(Vec<u8>, usize);
impl Write for Frame {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.1.saturating_sub(self.0.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message exceeds max size"));
        }
        // Cap Vec growth as well as payload length; ordinary Vec doubling can overshoot
        // MAX_MESSAGE_BYTES when a large serialized element crosses a growth boundary.
        let needed = self.0.len() + data.len();
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity().saturating_mul(2)).max(256).min(self.1);
            self.0.reserve_exact(capacity - self.0.len());
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn encode_page<'a, T: Serialize + 'a>(
    key: &str, items: impl Iterator<Item = &'a T>, budget: usize,
) -> Vec<u8> {
    encode_page_count(key, items, budget).0
}
fn encode_page_count<'a, T: Serialize + 'a>(
    key: &str, items: impl Iterator<Item = &'a T>, budget: usize,
) -> (Vec<u8>, usize) {
    let mut frame = Frame(Vec::new(), MAX_MESSAGE_BYTES);
    let prefix = format!(r#"{{"{key}":["#);
    frame.write_all(prefix.as_bytes()).expect("fixed response envelope fits");
    let mut count = 0usize;
    for item in items {
        let checkpoint = frame.0.len();
        let limit = if count == 0 { MAX_MESSAGE_BYTES } else { budget };
        // Reserve room for closing bracket/brace even for one large first element.
        if (count > 0 && frame.write_all(b",").is_err())
            || serde_json::to_writer(&mut frame, item).is_err()
            || frame.0.len().saturating_add(2) > limit {
            frame.0.truncate(checkpoint);
            break;
        }
        count += 1;
    }
    frame.write_all(b"]}").expect("page envelope fits");
    (frame.0, count)
}

fn encode_message(msg: &impl Serialize) -> io::Result<Vec<u8>> {
    encode_message_limited(msg, MAX_MESSAGE_BYTES)
}
fn encode_message_limited(msg: &impl Serialize, max: usize) -> io::Result<Vec<u8>> {
    let mut frame = Frame(Vec::new(), max);
    serde_json::to_writer(&mut frame, msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(frame.0)
}

pub fn send_message(stream: &mut TcpStream, msg: &P2pMessage, network: Network) -> io::Result<()> {
    let payload = encode_message(msg)?;
    send_payload(stream, &payload, network)
}

fn send_payload(stream: &mut TcpStream, payload: &[u8], network: Network) -> io::Result<()> {
    stream.write_all(&network.params().magic)?;
    stream.write_all(&(payload.len() as u32).to_le_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "P2P message frame read deadline exceeded",
            ));
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let n = stream.read(&mut buf[offset..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading P2P message",
            ));
        }
        offset += n;
    }
    Ok(())
}

pub fn read_message(stream: &mut TcpStream, network: Network) -> io::Result<P2pMessage> {
    read_message_with_header_timeout(stream, network, READ_FRAME_DEADLINE)
}

fn read_message_with_header_timeout(
    stream: &mut TcpStream,
    network: Network,
    header_timeout: Duration,
) -> io::Result<P2pMessage> {
    let header_deadline = Instant::now() + header_timeout;
    let expected_magic = network.params().magic;
    let mut magic = [0u8; 4];
    read_exact_with_deadline(stream, &mut magic, header_deadline)?;
    if magic != expected_magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid network magic bytes",
        ));
    }
    let mut len_bytes = [0u8; 4];
    read_exact_with_deadline(stream, &mut len_bytes, header_deadline)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message exceeds max size",
        ));
    }
    let deadline = Instant::now() + READ_FRAME_DEADLINE;
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "P2P message frame read deadline exceeded",
            ));
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading P2P message payload",
            ));
        }
        payload.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Connect to a `host:port` peer with a bounded connect timeout so dead peers never stall threads.
pub fn connect_with_timeout(peer_addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    connect_with_timeout_for_network(peer_addr, timeout, Network::Regtest)
}

/// Connect to a `host:port` peer with a bounded connect timeout, rejecting resolved non-routable
/// IPs when `network != Network::Regtest` to prevent DNS-to-internal-IP SSRF.
pub fn connect_with_timeout_for_network(
    peer_addr: &str,
    timeout: Duration,
    network: Network,
) -> io::Result<TcpStream> {
    let addrs: Vec<_> = peer_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for '{peer_addr}'"),
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        if network != Network::Regtest && is_non_routable_ip(addr.ip()) {
            last_err = Some(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to connect to non-routable resolved IP {} for '{peer_addr}' on {network:?}",
                    addr.ip()
                ),
            ));
            continue;
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connect failed")))
}

fn is_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_routable_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_unique_local = (first & 0xfe00) == 0xfc00;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_unique_local
        }
    }
}

/// Validate a peer `host:port` string before storing in `known_peers`.
/// Rejects loopback, private (RFC 1918), link-local (169.254.0.0/16, fe80::/10),
/// and multicast IPs unless `network == Network::Regtest`.
fn is_valid_peer_addr(addr: &str, network: Network) -> bool {
    let a = addr.trim();
    if a.is_empty() || a.len() > 255 || a.contains(char::is_whitespace) {
        return false;
    }
    let Some((host, port_str)) = a.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
        return false;
    }
    let bare_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare_host.is_empty() || bare_host == "0.0.0.0" || bare_host == "::" {
        return false;
    }
    if network != Network::Regtest {
        let lower = bare_host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return false;
        }
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            if is_non_routable_ip(ip) {
                return false;
            }
        }
    }
    true
}

/// Verify header-chain hash linkage and per-header PoW before trusting cumulative work.
pub fn verified_headers_work(headers: &[BlockHeader]) -> Result<U256, String> {
    let first = headers.first().ok_or("empty header chain")?;
    for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        let mut chain = crate::headers::HeaderChain::canonical(network);
        if first.bits == network.params().genesis_bits && chain.push(first, crate::block::current_unix_timestamp()).is_ok() {
            if headers.len() == 1 { return Ok(chain.work); }
            return verify_headers(&headers[1..], &mut chain);
        }
    }
    Err("unknown network genesis".into())
}

pub fn verified_network_headers_work(headers: &[BlockHeader], network: Network) -> Result<U256, String> {
    let mut chain = crate::headers::HeaderChain::canonical(network);
    verify_headers(headers, &mut chain)
}

fn verify_headers(headers: &[BlockHeader], chain: &mut crate::headers::HeaderChain) -> Result<U256, String> {
    if headers.is_empty() { return Err("empty header chain".into()); }
    let now = crate::block::current_unix_timestamp();
    for header in headers {
        chain.push(header, now).map_err(|e| e.to_string())?;
    }
    Ok(chain.work)
}

/// A peer's advertised chain tip.
#[derive(Debug, Clone)]
pub struct PeerTip {
    pub height: u64,
    pub hash_hex: String,
    pub work: U256,
}

enum TipError {
    /// Could not connect / resolve / send.
    Unreachable(String),
    /// Peer connected but does not speak the `GetTip` extension (an older node).
    Unsupported(String),
}

fn connect_peer_io(peer_addr: &str, read_secs: u64, network: Network) -> Result<TcpStream, String> {
    let stream = connect_configured_peer(peer_addr, Duration::from_secs(6), network)
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(read_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    Ok(stream)
}

fn request_tip(peer_addr: &str, net: Network) -> Result<PeerTip, TipError> {
    let mut stream = connect_peer_io(peer_addr, 10, net).map_err(TipError::Unreachable)?;
    send_message(&mut stream, &P2pMessage::GetTip, net)
        .map_err(|e| TipError::Unreachable(format!("failed to send GetTip: {e}")))?;
    match read_message(&mut stream, net) {
        Ok(P2pMessage::Tip {
            height,
            hash_hex,
            chainwork_hex,
        }) => {
            if chainwork_hex.len() != 64 || hash_hex.len() != 64 || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(TipError::Unreachable("invalid advertised tip".into()));
            }
            let work = U256::from_hex(&chainwork_hex)
                .ok_or_else(|| TipError::Unreachable("peer sent malformed chainwork".into()))?;
            Ok(PeerTip {
                height,
                hash_hex,
                work,
            })
        }
        Ok(other) => Err(TipError::Unsupported(format!(
            "unexpected response to GetTip: {other:?}"
        ))),
        Err(e) => Err(TipError::Unsupported(format!(
            "peer did not answer GetTip: {e}"
        ))),
    }
}

/// Ask a peer for its current tip (height, hash, cumulative chainwork) without downloading any headers.
pub fn fetch_peer_tip(peer_addr: &str, network: Network) -> Result<PeerTip, String> {
    request_tip(peer_addr, network).map_err(|e| match e {
        TipError::Unreachable(s) | TipError::Unsupported(s) => s,
    })
}

/// Fetch up to `max` consecutive blocks starting at `from_height` (one request per connection).
fn fetch_range(
    peer_addr: &str,
    net: Network,
    from_height: u64,
    max: u32,
) -> Result<Vec<Block>, String> {
    let mut stream = connect_peer_io(peer_addr, 30, net)?;
    send_message(
        &mut stream,
        &P2pMessage::GetBlocksRange { from_height, max },
        net,
    )
    .map_err(|e| format!("failed to send GetBlocksRange: {e}"))?;
    match read_message(&mut stream, net).map_err(|e| format!("failed to read Blocks: {e}"))? {
        P2pMessage::Blocks(blocks) if blocks.len() <= max as usize => Ok(blocks),
        P2pMessage::Blocks(_) => Err("range exceeded requested block count".into()),
        other => Err(format!(
            "unexpected response to GetBlocksRange: {other:?}"
        )),
    }
}

/// Incremental, chunked sync. Asks the peer for its tip first (cheap), locates the common ancestor,
/// downloads only the missing blocks in chunks, and adopts them via normal consensus validation
/// (`append_block` for short extensions, `replace_chain` for reorgs / bulk catch-up). Falls back to
/// verified whole-chain sync for peers that predate `GetTip`.
pub fn sync_from_peer(peer_addr: &str, chain: &mut Blockchain) -> Result<bool, String> {
    sync_from_peer_chunked(peer_addr, chain, SYNC_CHUNK_BLOCKS)
}

fn sync_from_peer_chunked(
    peer_addr: &str,
    chain: &mut Blockchain,
    chunk: u64,
) -> Result<bool, String> {
    let net = chain.network;
    let tip = match request_tip(peer_addr, net) {
        Ok(t) => t,
        Err(TipError::Unreachable(e)) => return Err(e),
        Err(TipError::Unsupported(_)) => return legacy_sync_from_peer(peer_addr, chain),
    };
    stage_tip(chain, &tip, chunk, |from, count| fetch_range(peer_addr, net, from, count))
}

fn stage_tip(chain: &mut Blockchain, tip: &PeerTip, chunk: u64,
    mut fetch: impl FnMut(u64, u32) -> Result<Vec<Block>, String>) -> Result<bool, String> {
    let net = chain.network;
    if tip.work <= chain.total_chainwork() {
        return Ok(false);
    }

    let local_len = chain.blocks.len() as u64;
    if local_len == 0 {
        return Err("local chain is empty".into());
    }
    let mut probe = (local_len - 1).min(tip.height);
    let mut step = 1u64;
    let ancestor = loop {
        let theirs = fetch(probe, 1)?;
        if theirs.len() != 1 { return Err("missing ancestor probe".into()); }
        let same = theirs
            .first()
            .is_some_and(|b| b.height == probe && b.hash() == chain.blocks[probe as usize].hash());
        if same {
            break probe;
        }
        if probe == 0 {
            return Err("peer has a different genesis block".into());
        }
        probe = probe.saturating_sub(step);
        step = step.saturating_mul(2);
    };

    let chunk = chunk.clamp(1, MAX_RANGE_BLOCKS as u64);
    let mut staged = if ancestor + 1 == local_len { chain.clone() } else {
        Blockchain::from_parts(net, chain.blocks[..=ancestor as usize].to_vec(), vec![])
            .map_err(|e| e.to_string())?
    };
    staged.mempool = Default::default();
    while staged.height() < tip.height {
        let count = chunk.min(tip.height - staged.height()) as u32;
        let page = fetch(staged.height() + 1, count)?;
        append_range(&mut staged, page, count)?;
    }
    if staged.tip().map_err(|e| e.to_string())?.hash_hex() != tip.hash_hex
        || staged.total_chainwork() != tip.work {
        return Err("downloaded chain differs from advertised tip".into());
    }
    chain.adopt_verified(staged.blocks, staged.utxo_set);
    Ok(true)
}

fn append_range(staged: &mut Blockchain, blocks: Vec<Block>, requested: u32) -> Result<(), String> {
    if blocks.is_empty() || blocks.len() > requested as usize {
        return Err("incomplete or oversized block range".into());
    }
    for block in blocks {
        staged.append_block(block).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Fetch a peer's pending (unconfirmed) transactions.
pub fn fetch_peer_mempool(peer_addr: &str, network: Network) -> Result<Vec<Transaction>, String> {
    let mut stream = connect_peer_io(peer_addr, 15, network)?;
    send_message(&mut stream, &P2pMessage::GetMempool, network)
        .map_err(|e| format!("failed to send GetMempool: {e}"))?;
    match read_message(&mut stream, network) {
        Ok(P2pMessage::Mempool(txs)) if txs.len() <= crate::mempool::MAX_MEMPOOL_TXS => Ok(txs),
        Ok(P2pMessage::Mempool(_)) => Err("mempool response exceeds entry limit".into()),
        Ok(other) => Err(format!("unexpected response to GetMempool: {other:?}")),
        Err(e) => Err(format!(
            "peer did not answer GetMempool (older node?): {e}"
        )),
    }
}

/// Add transactions to `chain`'s mempool, skipping duplicates / invalid ones (children whose parents
/// arrive later in the list are retried). Returns how many were newly accepted.
pub fn absorb_transactions(chain: &mut Blockchain, txs: Vec<Transaction>) -> usize {
    chain.requeue_mempool_txs(txs)
}

/// Pull a peer's pending transactions into `chain`'s mempool. Returns how many were newly accepted.
pub fn sync_mempool_from_peer(peer_addr: &str, chain: &mut Blockchain) -> Result<usize, String> {
    let txs = fetch_peer_mempool(peer_addr, chain.network)?;
    Ok(absorb_transactions(chain, txs))
}

/// Legacy whole-chain sync used only for peers that predate `GetTip` / `GetBlocksRange`.
fn legacy_sync_from_peer(peer_addr: &str, chain: &mut Blockchain) -> Result<bool, String> {
    let net = chain.network;
    let mut stream = connect_configured_peer(peer_addr, Duration::from_secs(5), net)
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    // Step 1: Request headers first and cryptographically verify PoW + linkage before downloading full blocks.
    send_message(&mut stream, &P2pMessage::GetHeaders { from_height: 0 }, net)
        .map_err(|e| format!("failed to send GetHeaders: {e}"))?;

    let peer_work = match read_message(&mut stream, net)
        .map_err(|e| format!("failed to read Headers: {e}"))?
    {
        P2pMessage::Headers(headers) => {
            let genesis = chain.blocks.first().ok_or("local chain is empty")?.hash();
            verify_headers(&headers, &mut crate::headers::HeaderChain::new(net, genesis))?
        }
        other => return Err(format!("unexpected response to GetHeaders: {other:?}")),
    };

    if peer_work <= chain.total_chainwork() {
        return Ok(false);
    }

    // Step 2: Download full blocks over a fresh connection and verify/adopt via Nakamoto consensus.
    let mut block_stream = connect_configured_peer(peer_addr, Duration::from_secs(5), net)
        .map_err(|e| format!("failed to reconnect to peer {peer_addr}: {e}"))?;
    let _ = block_stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = block_stream.set_write_timeout(Some(Duration::from_secs(10)));
    send_message(&mut block_stream, &P2pMessage::GetBlocks, net)
        .map_err(|e| format!("failed to send GetBlocks: {e}"))?;

    match read_message(&mut block_stream, net)
        .map_err(|e| format!("failed to read Blocks: {e}"))?
    {
        P2pMessage::Blocks(blocks) => {
            chain
                .replace_chain(blocks)
                .map_err(|e| format!("peer chain rejected: {e}"))?;
            Ok(true)
        }
        other => Err(format!("unexpected response to GetBlocks: {other:?}")),
    }
}

/// Only an intentionally configured literal loopback endpoint can bypass the discovery
/// network's non-routable guard. DNS answers and addresses learned from peers remain filtered.
fn connect_configured_peer(peer: &str, timeout: Duration, network: Network) -> io::Result<TcpStream> {
    if let Ok(addr) = peer.parse::<std::net::SocketAddr>() {
        if addr.ip().is_loopback() {
            return TcpStream::connect_timeout(&addr, timeout);
        }
    }
    connect_with_timeout_for_network(peer, timeout, network)
}

#[derive(Debug)]
enum GossipOutcome {
    Accepted(String),
    Rejected(String),
}

fn write_all_until(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> io::Result<()> {
    while !data.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "relay write deadline exceeded"));
        }
        stream.set_write_timeout(Some(remaining))?;
        let n = stream.write(data)?;
        if n == 0 { return Err(io::ErrorKind::WriteZero.into()); }
        data = &data[n..];
    }
    Ok(())
}

fn relay_encoded(
    peer: &str, payload: &[u8], block: bool, network: Network,
    connect_timeout: Duration, io_timeout: Duration,
) -> Result<GossipOutcome, String> {
    let mut stream = connect_configured_peer(peer, connect_timeout, network)
        .map_err(|e| format!("failed to connect to peer {peer}: {e}"))?;
    let write_deadline = Instant::now() + io_timeout;
    write_all_until(&mut stream, &network.params().magic, write_deadline)
        .and_then(|_| write_all_until(&mut stream, &(payload.len() as u32).to_le_bytes(), write_deadline))
        .and_then(|_| write_all_until(&mut stream, payload, write_deadline))
        .map_err(|e| format!("send failed: {e}"))?;
    // ACK must be small, with one absolute deadline for its header AND body.
    let deadline = Instant::now() + io_timeout;
    let mut header = [0u8; 8];
    read_exact_with_deadline(&mut stream, &mut header, deadline)
        .map_err(|e| format!("no ack: {e}"))?;
    let len = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    if header[..4] != network.params().magic || len > MAX_RELAY_ACK_BYTES {
        return Err("invalid peer acknowledgement frame".into());
    }
    let mut data = vec![0u8; len];
    read_exact_with_deadline(&mut stream, &mut data, deadline)
        .map_err(|e| format!("no ack: {e}"))?;
    match serde_json::from_slice::<P2pMessage>(&data) {
        Ok(P2pMessage::Ack(msg)) => {
            let accepted = if block {
                matches!(msg.as_str(), "block accepted" | "block already known")
            } else {
                matches!(msg.as_str(), "tx accepted" | "tx already known")
            };
            if accepted { Ok(GossipOutcome::Accepted(msg)) }
            else if msg.starts_with("rejected:") { Ok(GossipOutcome::Rejected(msg)) }
            else { Err("unexpected peer acknowledgement".into()) }
        }
        _ => Err("unexpected peer acknowledgement".into()),
    }
}

fn broadcast_gossip(
    peer: &str, msg: BorrowedGossip<'_>, block: bool, network: Network,
) -> Result<String, String> {
    let encoded = encode_message(&msg).map_err(|e| e.to_string())?;
    match relay_encoded(peer, &encoded, block, network, Duration::from_secs(4), Duration::from_secs(5))? {
        GossipOutcome::Accepted(msg) => Ok(msg),
        GossipOutcome::Rejected(msg) => Err(msg),
    }
}

pub fn broadcast_block(peer_addr: &str, block: &Block, network: Network) -> Result<String, String> {
    broadcast_gossip(peer_addr, BorrowedGossip::NewBlock(block), true, network)
}

pub fn broadcast_tx(peer_addr: &str, tx: &Transaction, network: Network) -> Result<String, String> {
    broadcast_gossip(peer_addr, BorrowedGossip::NewTx(tx), false, network)
}

/// Query a seed/peer node for its known peer list (`GetAddr` -> `Addr`).
pub fn discover_peers(peer_addr: &str, network: Network) -> Result<Vec<String>, String> {
    let mut stream = connect_configured_peer(peer_addr, Duration::from_secs(4), network)
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    send_message(&mut stream, &P2pMessage::GetAddr, network)
        .map_err(|e| format!("failed to send GetAddr: {e}"))?;
    match read_message(&mut stream, network) {
        Ok(P2pMessage::Addr(addrs)) => Ok(addrs),
        Ok(other) => Err(format!("unexpected GetAddr response: {other:?}")),
        Err(e) => Err(format!("failed to read Addr: {e}")),
    }
}

/// Run a persistent TCP P2P node with headers-first sync, peer discovery, gossip, and misbehavior ban-scoring.
pub fn run_node(listen_addr: &str, peers: Vec<String>, storage: Storage) -> Result<(), String> {
    let _database_guard = if storage.data_dir().join("chain.redb").exists() {
        Some(storage.hold_chain_database().map_err(|e| e.to_string())?)
    } else { None };
    let chain = storage
        .load_chain()
        .map_err(|e| format!("failed to load chain: {e}"))?;
    let shared_state = Arc::new(Mutex::new(chain));
    run_node_with_state(listen_addr, peers, storage, shared_state)
}

/// Stage a candidate chain from `peer_addr` without holding `state.lock()` across blocking network I/O.
/// Acquires `state.lock()` only briefly to snapshot the starting chain and to re-check chainwork
/// before calling `adopt_verified`.
fn sync_shared_state_from_peer(
    peer_addr: &str,
    state: &Arc<Mutex<Blockchain>>,
    storage: &Storage,
) -> Result<bool, String> {
    let (network, local_work, genesis_hash) = {
        let guard = lock_unpoisoned(state);
        let genesis = guard.blocks.first().map(Block::hash);
        (guard.network, guard.total_chainwork(), genesis)
    };

    let staged = match request_tip(peer_addr, network) {
        Ok(tip) => {
            if tip.work <= local_work {
                return Ok(false);
            }
            let mut candidate = lock_unpoisoned(state).clone();
            if !stage_tip(&mut candidate, &tip, SYNC_CHUNK_BLOCKS, |from, count| {
                fetch_range(peer_addr, network, from, count)
            })? {
                return Ok(false);
            }
            candidate
        }
        Err(TipError::Unreachable(e)) => return Err(e),
        Err(TipError::Unsupported(_)) => {
            let mut candidate = lock_unpoisoned(state).clone();
            if !legacy_sync_from_peer(peer_addr, &mut candidate)? {
                return Ok(false);
            }
            candidate
        }
    };

    let mut guard = lock_unpoisoned(state);
    if staged.blocks.first().map(Block::hash) != genesis_hash {
        return Err("peer has a different genesis block".into());
    }
    if staged.total_chainwork() <= guard.total_chainwork() {
        return Ok(false);
    }
    guard.adopt_verified_persisted(staged.blocks, staged.utxo_set, |c| storage.save_chain(c))
        .map_err(|e| format!("failed to persist synced chain: {e}"))?;
    Ok(true)
}

/// Run a persistent TCP P2P node backed by a caller-supplied shared in-memory `Blockchain`.
pub fn run_node_with_state(
    listen_addr: &str,
    peers: Vec<String>,
    storage: Storage,
    shared_state: Arc<Mutex<Blockchain>>,
) -> Result<(), String> {
    let (relay_handle, relay_rx) = relay_channel();
    run_node_with_state_and_relay(
        listen_addr,
        peers,
        storage,
        shared_state,
        relay_handle,
        relay_rx,
    )
}

/// Run a persistent TCP P2P node backed by a caller-supplied shared `Blockchain` and
/// externally shareable `RelayHandle` / `RelayReceiver` pair.
pub fn run_node_with_state_and_relay(
    listen_addr: &str,
    peers: Vec<String>,
    storage: Storage,
    shared_state: Arc<Mutex<Blockchain>>,
    relay_handle: RelayHandle,
    relay_rx: RelayReceiver,
) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    run_node_on_listener(listener, None, peers, storage, shared_state, relay_handle, relay_rx)
}

/// Entry point with listener prebound by the combined service, eliminating false-green startup.
pub fn run_node_on_listener(
    listener: TcpListener,
    advertised_addr: Option<String>,
    mut peers: Vec<String>,
    storage: Storage,
    shared_state: Arc<Mutex<Blockchain>>,
    relay_handle: RelayHandle,
    relay_rx: RelayReceiver,
) -> Result<(), String> {
    let _database_guard = storage.hold_chain_database().map_err(|e| e.to_string())?;
    let listen_owned = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let listen_addr = listen_owned.as_str();
    let network = lock_unpoisoned(&shared_state).network;
    for seed in network.params().default_seeds {
        if !peers.iter().any(|p| p == seed) {
            peers.push((*seed).to_string());
        }
    }

    peers.retain(|p| p != listen_addr);
    peers.sort();
    peers.dedup();
    peers.truncate(MAX_KNOWN_PEERS);
    let advertised_addr = match advertised_addr {
        Some(addr) if is_valid_peer_addr(&addr, network) => Some(addr),
        Some(_) => return Err("invalid --advertise address; use a routable host:port for public networks".into()),
        None => Some(listen_addr.to_owned()).filter(|addr| is_valid_peer_addr(addr, network)),
    };
    let state = shared_state;
    let known_peers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(peers.clone()));
    // Explicit configured peers and seeds should recover when temporarily offline.
    let default_seeds: HashSet<String> = peers.iter().cloned().collect();
    {
        let relay_peers = Arc::clone(&known_peers);
        let RelayReceiver { rx: relay_rx, budget } = relay_rx;
        thread::spawn(move || {
            let _guard = WorkerGuard(Arc::clone(&budget));
            budget.worker_alive.store(true, Ordering::Release);
            let mut failures: HashMap<String, (u32, Instant)> = HashMap::new();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<(String, bool)>();
            let workers: Vec<_> = (0..RELAY_PARALLELISM).map(|_| {
                let (tx, rx) = std::sync::mpsc::sync_channel::<(String, Arc<RelayJob>)>(1);
                let done = done_tx.clone();
                thread::spawn(move || {
                    while let Ok((peer, job)) = rx.recv() {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            relay_encoded(&peer, &job.payload, job.block, network,
                                RELAY_CONNECT_TIMEOUT, RELAY_IO_TIMEOUT)
                        }));
                        let ok = matches!(outcome, Ok(Ok(_)));
                        drop(job);
                        if done.send((peer, ok)).is_err() { break; }
                    }
                });
                tx
            }).collect();
            drop(done_tx);
            while let Ok(job) = relay_rx.recv() {
                let job = Arc::new(job);
                let mut targets = lock_unpoisoned(&relay_peers).clone();
                failures.retain(|p, _| targets.contains(p));
                targets.retain(|p| failures.get(p).is_none_or(|(_, resume)| Instant::now() >= *resume));
                if targets.is_empty() { continue; }
                let mut evict: Vec<String> = Vec::new();
                for chunk in targets.chunks(RELAY_PARALLELISM) {
                    let mut pending = 0;
                    for (peer, worker) in chunk.iter().zip(&workers) {
                        if worker.send((peer.clone(), Arc::clone(&job))).is_ok() { pending += 1; }
                        else { eprintln!("[P2P] Relay worker disconnected"); return; }
                    }
                    let mut results = Vec::with_capacity(pending);
                    for _ in 0..pending {
                        match done_rx.recv_timeout(Duration::from_secs(30)) {
                            Ok(result) => results.push(result),
                            Err(_) => {
                                // A stuck resolver or lost worker must not leave the HTTP
                                // service advertising a healthy relay indefinitely.
                                eprintln!("[P2P] Relay worker timed out; mark service unready");
                                return;
                            }
                        }
                    }
                    for (peer, ok) in results {
                        if peer.is_empty() {
                            continue;
                        }
                        if ok {
                            failures.remove(&peer);
                        } else {
                            let (count, _) = failures.get(&peer).copied().unwrap_or((0, Instant::now()));
                            let count = count.saturating_add(1);
                            let delay = 2u64.pow(count.min(6));
                            failures.insert(peer.clone(), (count, Instant::now() + Duration::from_secs(delay)));
                            if count >= MAX_PEER_FAILURES && !default_seeds.contains(&peer) {
                                evict.push(peer);
                            }
                        }
                    }
                }
                if !evict.is_empty() {
                    let mut kp = lock_unpoisoned(&relay_peers);
                    kp.retain(|p| !evict.contains(p));
                    for p in &evict {
                        failures.remove(p);
                    }
                    eprintln!(
                        "[P2P] Evicted {} persistently unreachable peer(s) from known_peers",
                        evict.len()
                    );
                }
            }
        });
    }
    let ban_scores: Arc<Mutex<HashMap<String, (u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let per_ip_conns: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut rate_limiter = IpRateLimiter::new(60, MAX_P2P_CONNS_PER_MIN);
    let mut global_rate_limiter = IpRateLimiter::new(60, MAX_GLOBAL_P2P_CONNS_PER_MIN);
    let storage = Arc::new(storage);

    // Periodic & fork-triggered background sync worker for >= 2-block fork recovery.
    let (sync_trigger_tx, sync_trigger_rx) = std::sync::mpsc::sync_channel::<()>(1);
    {
        let sync_state = Arc::clone(&state);
        let sync_storage = Arc::clone(&storage);
        let sync_peers = Arc::clone(&known_peers);
        let announce = advertised_addr.clone();
        let own_listen = listen_owned.clone();
        thread::spawn(move || {
            let mut last_sync: Option<Instant> = None;
            let mut cursor = 0usize;
            loop {
                if last_sync.is_some() {
                    match sync_trigger_rx.recv_timeout(Duration::from_secs(FORK_SYNC_INTERVAL_SECS)) {
                    Ok(()) => {
                        if last_sync.is_some_and(|t| t.elapsed() < Duration::from_secs(3)) {
                            continue;
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                last_sync = Some(Instant::now());
                let targets = lock_unpoisoned(&sync_peers).clone();
                if targets.is_empty() { continue; }
                let count = targets.len().min(8);
                let round: Vec<_> = (0..count).map(|i| targets[(cursor + i) % targets.len()].clone()).collect();
                cursor = (cursor + count) % targets.len();
                for peer in round {
                    let net = lock_unpoisoned(&sync_state).network;
                    // Advertise the actual routable listening endpoint, if configured. Not all
                    // legacy peers give us Version replies; normal sync remains compatible.
                    if let Some(ref address) = announce {
                        if let Ok(mut stream) = connect_configured_peer(&peer, Duration::from_secs(2), net) {
                            let (height, work) = {
                                let g = lock_unpoisoned(&sync_state);
                                (g.height(), g.total_chainwork().to_hex())
                            };
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let _ = send_message(&mut stream, &P2pMessage::Version {
                                protocol_version: PROTOCOL_VERSION, height, chainwork_hex: work,
                                listen_addr: Some(address.clone()),
                            }, net);
                            let _ = read_message_with_header_timeout(&mut stream, net, Duration::from_secs(2));
                        }
                    }
                    if let Ok(true) =
                        sync_shared_state_from_peer(&peer, &sync_state, &sync_storage)
                    {
                        let h = lock_unpoisoned(&sync_state).height();
                        println!(
                            "[P2P] Fork-recovery sync adopted heavier chain from {peer} (height={h})"
                        );
                    }
                    if let Ok(mut txs) = fetch_peer_mempool(&peer, net) {
                        let mut g = lock_unpoisoned(&sync_state);
                        txs.retain(|tx| !g.mempool.entries.contains_key(&tx.txid()));
                        if txs.is_empty() { /* already up to date */ } else {
                        let before = g.mempool.clone();
                        if absorb_transactions(&mut g, txs) > 0 {
                            if let Err(e) = sync_storage.save_mempool(&g) {
                                g.mempool = before;
                                eprintln!("[P2P] Failed to persist recovered mempool: {e}");
                            }
                        }
                        }
                    }
                    if let Ok(mut s) =
                        connect_configured_peer(&peer, Duration::from_secs(3), net)
                    {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                        if send_message(&mut s, &P2pMessage::GetAddr, net).is_ok() {
                            if let Ok(P2pMessage::Addr(addrs)) = read_message(&mut s, net) {
                                let mut kp = lock_unpoisoned(&sync_peers);
                                for a in addrs {
                                    if is_valid_peer_addr(&a, net)
                                        && a != own_listen && announce.as_ref() != Some(&a)
                                        && !kp.contains(&a)
                                        && kp.len() < MAX_KNOWN_PEERS
                                    {
                                        kp.push(a);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    println!(
        "[P2P] The Coin ({network:?}) node listening on {listen_addr} (height={}, peers={})",
        lock_unpoisoned(&state).height(),
        peers.len()
    );

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(stream) => stream,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to accept P2P connection: {e}")),
        };
        let peer_addr_ip = stream.peer_addr().ok().map(|a| a.ip());
        let is_proxy = peer_addr_ip.map(is_proxy_or_internal_ip).unwrap_or(false);
        let peer_ip = peer_addr_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".into());

        // Enforce global connection rate cap even for proxied connections.
        if !global_rate_limiter.allow("__global__") {
            eprintln!("[P2P] Global connection rate limit exceeded; dropping {peer_ip}");
            continue;
        }
        // Drop connections from actively banned non-proxy peers (auto-expires after BAN_DURATION_SECS).
        if !is_proxy {
            let mut scores = lock_unpoisoned(&ban_scores);
            if let Some(&(score, since)) = scores.get(&peer_ip) {
                if since.elapsed().as_secs() >= BAN_DURATION_SECS {
                    scores.remove(&peer_ip);
                } else if score >= BAN_THRESHOLD {
                    eprintln!("[P2P] Dropped connection from banned peer {peer_ip}");
                    continue;
                }
            }
            drop(scores);
            if !rate_limiter.allow(&peer_ip) {
                eprintln!("[P2P] Rate-limited peer {peer_ip}");
                continue;
            }
        }
        const RESERVED_NON_PROXY_SLOTS: usize = 8;
        let current_conns = active_conns.load(Ordering::Relaxed);
        let conn_cap = if is_proxy {
            MAX_CONCURRENT_PEERS.saturating_sub(RESERVED_NON_PROXY_SLOTS)
        } else {
            MAX_CONCURRENT_PEERS
        };
        if current_conns >= conn_cap {
            eprintln!(
                "[P2P] Connection cap ({conn_cap}, is_proxy={is_proxy}) reached; dropping {peer_ip}"
            );
            continue;
        }
        let per_ip_guard = if !is_proxy {
            let mut counts = lock_unpoisoned(&per_ip_conns);
            let cur = counts.get(&peer_ip).copied().unwrap_or(0);
            if cur >= MAX_CONNS_PER_IP {
                eprintln!(
                    "[P2P] Per-IP connection cap ({MAX_CONNS_PER_IP}) reached for {peer_ip}; dropping"
                );
                continue;
            }
            counts.insert(peer_ip.clone(), cur + 1);
            Some((Arc::clone(&per_ip_conns), peer_ip.clone()))
        } else {
            None
        };
        active_conns.fetch_add(1, Ordering::Relaxed);
        let guard = ConnGuard {
            global: Arc::clone(&active_conns),
            per_ip: per_ip_guard,
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let state = Arc::clone(&state);
        let storage = Arc::clone(&storage);
        let ban_scores = Arc::clone(&ban_scores);
        let known_peers = Arc::clone(&known_peers);
        let relay_handle = relay_handle.clone();
        let sync_trigger_tx = sync_trigger_tx.clone();
        let listen_copy = listen_addr.to_string();
        let own_advertise = advertised_addr.clone();

        thread::spawn(move || {
            let _conn_guard = guard;
            let local_score = std::cell::Cell::new(0u32);

            let record_misbehavior = |points: u32| -> bool {
                let next_local = local_score.get().saturating_add(points);
                local_score.set(next_local);
                if is_proxy {
                    // Never ban shared reverse-proxy/CGNAT IPs globally; disconnect only this connection.
                    if next_local >= BAN_THRESHOLD {
                        eprintln!(
                            "[P2P] Disconnecting abusive proxied connection from {peer_ip} (local_score={next_local})"
                        );
                        return true;
                    }
                    return false;
                }
                let mut scores = lock_unpoisoned(&ban_scores);
                let now = Instant::now();
                if scores.len() >= MAX_BAN_ENTRIES {
                    scores.retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < BAN_DURATION_SECS);
                    if scores.len() >= MAX_BAN_ENTRIES && !scores.contains_key(&peer_ip) {
                        if let Some(oldest_key) = scores
                            .iter()
                            .min_by_key(|(_, (_, ts))| *ts)
                            .map(|(k, _)| k.clone())
                        {
                            scores.remove(&oldest_key);
                        }
                    }
                }
                let entry = scores.entry(peer_ip.clone()).or_insert((0, now));
                if now.duration_since(entry.1).as_secs() >= BAN_DURATION_SECS {
                    *entry = (points, now);
                } else {
                    entry.0 = entry.0.saturating_add(points);
                    entry.1 = now;
                }
                if entry.0 >= BAN_THRESHOLD {
                    eprintln!(
                        "[P2P] Peer {peer_ip} BANNED for {BAN_DURATION_SECS}s (score={})",
                        entry.0
                    );
                    return true;
                }
                false
            };

            let msg = match read_message_with_header_timeout(
                &mut stream,
                network,
                INITIAL_HEADER_TIMEOUT,
            ) {
                Ok(m) => m,
                Err(e) => {
                    if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::InvalidData) {
                        record_misbehavior(15);
                    }
                    return;
                }
            };

            match msg {
                P2pMessage::Version { height, listen_addr: peer_listen, .. } => {
                    if let Some(addr) = peer_listen {
                        if is_valid_peer_addr(&addr, network) {
                            let mut kp = lock_unpoisoned(&known_peers);
                            if addr != listen_copy && own_advertise.as_ref() != Some(&addr) && !kp.contains(&addr) && kp.len() < MAX_KNOWN_PEERS {
                                kp.push(addr);
                            }
                        }
                    }
                    let (our_height, work_hex) = {
                        let guard = lock_unpoisoned(&state);
                        (guard.height(), guard.total_chainwork().to_hex())
                    };
                    println!("[P2P] Version from {peer_ip} (peer_height={height}, ours={our_height})");
                    let _ = send_message(
                        &mut stream,
                        &P2pMessage::Version {
                            protocol_version: PROTOCOL_VERSION,
                            height: our_height,
                            chainwork_hex: work_hex,
                            listen_addr: own_advertise.clone(),
                        },
                        network,
                    );
                }
                P2pMessage::VerAck => {}
                P2pMessage::Ping(nonce) => {
                    let _ = send_message(&mut stream, &P2pMessage::Pong(nonce), network);
                }
                P2pMessage::Pong(_) => {}
                P2pMessage::GetHeaders { from_height } => {
                    let (page, count, total) = {
                        let guard = lock_unpoisoned(&state);
                        let start = usize::try_from(from_height).unwrap_or(usize::MAX);
                        let slice = guard.blocks.get(start..).unwrap_or_default();
                        let (page, count) = encode_page_count("Headers", slice.iter().map(|b| &b.header), MAX_MESSAGE_BYTES);
                        (page, count, slice.len())
                    };
                    if count == total {
                        let _ = send_payload(&mut stream, &page, network);
                    } else {
                        let _ = send_message(&mut stream, &P2pMessage::Ack("use GetBlocksRange".into()), network);
                    }
                }
                P2pMessage::Headers(_) => {}
                P2pMessage::GetBlocks => {
                    let (page, count, total) = {
                        let guard = lock_unpoisoned(&state);
                        let (page, count) = encode_page_count("Blocks", guard.blocks.iter(), MAX_MESSAGE_BYTES);
                        (page, count, guard.blocks.len())
                    };
                    if count == total {
                        let _ = send_payload(&mut stream, &page, network);
                    } else {
                        let _ = send_message(&mut stream, &P2pMessage::Ack("use GetBlocksRange".into()), network);
                    }
                }
                P2pMessage::Blocks(_) => {
                    record_misbehavior(20);
                    eprintln!("[P2P] Rejected unsolicited Blocks message from {peer_ip}");
                    let _ = send_message(
                        &mut stream,
                        &P2pMessage::Ack("rejected: unsolicited Blocks".into()),
                        network,
                    );
                }
                P2pMessage::Inv(items) => {
                    let items = dedup_inv_items(items);
                    let missing: Vec<InvItem> = {
                        let guard = lock_unpoisoned(&state);
                        items
                            .into_iter()
                            .filter(|item| match item {
                                InvItem::Block(h) => guard.block_by_hash(h).is_none(),
                                InvItem::Tx(id) => !guard.mempool.entries.contains_key(id),
                            })
                            .collect()
                    };
                    let _ = send_message(&mut stream, &P2pMessage::GetData(missing), network);
                }
                P2pMessage::GetData(items) => {
                    let items = dedup_inv_items(items);
                    // Bound retained serialized frames, not just eventual wire bytes.
                    let responses = {
                        let guard = lock_unpoisoned(&state);
                        let mut out: Vec<Vec<u8>> = Vec::new();
                        let mut blocks_added = 0usize;
                        let mut remaining = MAX_GETDATA_RESPONSE_BYTES;
                        for item in items {
                            let msg = match item {
                                InvItem::Block(h) if blocks_added < MAX_GETDATA_BLOCKS => {
                                    let Some(block) = guard.block_by_hash(&h) else { continue; };
                                    blocks_added += 1;
                                    BorrowedGossip::NewBlock(block)
                                }
                                InvItem::Tx(id) => {
                                    let Some(entry) = guard.mempool.entries.get(&id) else { continue; };
                                    BorrowedGossip::NewTx(&entry.tx)
                                }
                                _ => continue,
                            };
                            // Encode this one object only and stop before retaining more
                            // than the response budget (including Vec allocation capacity).
                            let Ok(mut payload) = encode_message(&msg) else { break; };
                            if payload.capacity().saturating_add(8) > remaining {
                                if payload.len().saturating_add(8) > remaining { break; }
                                payload.shrink_to_fit();
                            }
                            let cost = payload.capacity().saturating_add(8);
                            if cost > remaining { break; }
                            remaining -= cost;
                            out.push(payload);
                        }
                        out
                    };
                    for payload in responses {
                        if send_payload(&mut stream, &payload, network).is_err() { break; }
                    }
                }
                P2pMessage::GetAddr => {
                    let addrs = lock_unpoisoned(&known_peers).clone();
                    let _ = send_message(&mut stream, &P2pMessage::Addr(addrs), network);
                }
                P2pMessage::Addr(addrs) => {
                    let mut kp = lock_unpoisoned(&known_peers);
                    for a in addrs {
                        if is_valid_peer_addr(&a, network)
                            && a != listen_copy
                            && own_advertise.as_ref() != Some(&a)
                            && !kp.contains(&a)
                            && kp.len() < MAX_KNOWN_PEERS
                        {
                            kp.push(a);
                        }
                    }
                }
                P2pMessage::NewBlock(block) => {
                    let height = block.height;
                    let block_hash_bytes = block.hash();
                    let hash = block.hash_hex();
                    let (ack_msg, should_relay, trigger_fork_sync) = {
                        let mut guard = lock_unpoisoned(&state);
                        if guard.block_by_hash(&block_hash_bytes).is_some() {
                            ("block already known".to_string(), false, false)
                        } else {
                            match guard.append_block_persisted(block.clone(), |c| storage.save_chain(c)) {
                                Ok(()) => {
                                    println!("[P2P] Accepted block #{height} ({}...) from {peer_ip}", &hash[..12]);
                                    ("block accepted".to_string(), true, false)
                                }
                                Err(crate::storage::StorageError::Chain(e)) => {
                                    let is_fork_signal = matches!(
                                        e,
                                        ChainError::InvalidHeight { .. }
                                            | ChainError::InvalidPrevHash(_)
                                    );
                                    // Never penalize benign stale/competing PoW blocks (normal during mining races).
                                    if !is_fork_signal
                                        && !matches!(
                                            e,
                                            ChainError::InvalidBits { .. }
                                                | ChainError::InsufficientChainwork
                                        )
                                    {
                                        record_misbehavior(25);
                                    }
                                    eprintln!("[P2P] Rejected block #{height} from {peer_ip}: {e}");
                                    (format!("rejected: {e}"), false, is_fork_signal)
                                }
                                Err(e) => {
                                    eprintln!("[P2P] Failed to persist block #{height}: {e}");
                                    ("rejected: local storage unavailable".to_string(), false, false)
                                }
                            }
                        }
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Ack(ack_msg), network);
                    if should_relay && !relay_handle.relay_block(&block) {
                        eprintln!("[P2P] Relay queue unavailable; block #{height} committed locally, peers can recover via sync");
                    }
                    if trigger_fork_sync {
                        let _ = sync_trigger_tx.try_send(());
                    }
                }
                P2pMessage::NewTx(tx) => {
                    let txid_bytes = tx.txid();
                    let txid = tx.txid_hex();
                    let (ack_msg, should_relay) = {
                        let mut guard = lock_unpoisoned(&state);
                        if guard.mempool.entries.contains_key(&txid_bytes) {
                            ("tx already known".to_string(), false)
                        } else {
                            match guard.queue_transaction_persisted_with_id(tx.clone(), |c, id| storage.save_mempool_admission(c, id)) {
                                Ok((fee, replaced)) => {
                                    println!(
                                        "[P2P] Accepted tx {}... (fee={fee}, rbf_replaced={}) from {peer_ip}",
                                        &txid[..12], replaced.len()
                                    );
                                    ("tx accepted".to_string(), true)
                                }
                                Err(crate::storage::StorageError::Chain(e)) => {
                                    let is_benign_race = matches!(
                                        e,
                                        ChainError::Mempool(
                                            crate::mempool::MempoolError::DuplicateTx(_)
                                                | crate::mempool::MempoolError::FeeTooLow { .. }
                                                | crate::mempool::MempoolError::InsufficientRbfFee { .. }
                                                | crate::mempool::MempoolError::NonRbfConflict(_)
                                                | crate::mempool::MempoolError::MempoolFull { .. }
                                                | crate::mempool::MempoolError::WeightBudget
                                                | crate::mempool::MempoolError::Tx(
                                                    crate::transaction::TxError::MissingUtxo(_, _)
                                                )
                                        ) | ChainError::Tx(
                                            crate::transaction::TxError::MissingUtxo(_, _)
                                        )
                                    );
                                    if !is_benign_race {
                                        record_misbehavior(10);
                                    }
                                    eprintln!("[P2P] Rejected tx from {peer_ip}: {e}");
                                    (format!("rejected: {e}"), false)
                                }
                                Err(e) => {
                                    eprintln!("[P2P] Failed to persist incoming tx: {e}");
                                    ("rejected: local storage unavailable".to_string(), false)
                                }
                            }
                        }
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Ack(ack_msg), network);
                    if should_relay && !relay_handle.relay_tx(&tx) {
                        eprintln!(
                            "[P2P] Relay queue unavailable; tx {}... committed locally, peers can recover via mempool sync",
                            &txid[..12]
                        );
                    }
                }
                P2pMessage::GetTip => {
                    let msg = {
                        let guard = lock_unpoisoned(&state);
                        P2pMessage::Tip {
                            height: guard.height(),
                            hash_hex: guard.tip().map(|b| b.hash_hex()).unwrap_or_default(),
                            chainwork_hex: guard.total_chainwork().to_hex(),
                        }
                    };
                    let _ = send_message(&mut stream, &msg, network);
                }
                P2pMessage::GetBlocksRange { from_height, max } => {
                    let out = {
                        let guard = lock_unpoisoned(&state);
                        let start = usize::try_from(from_height).unwrap_or(usize::MAX);
                        encode_page("Blocks", guard.blocks.get(start..).unwrap_or_default().iter()
                            .take((max as usize).min(MAX_RANGE_BLOCKS)), MAX_RESPONSE_BYTES)
                    };
                    let _ = send_payload(&mut stream, &out, network);
                }
                P2pMessage::GetMempool => {
                    let out = {
                        let guard = lock_unpoisoned(&state);
                        encode_page("Mempool", guard.mempool.relay_order().into_iter(), MAX_RESPONSE_BYTES)
                    };
                    let _ = send_payload(&mut stream, &out, network);
                }
                P2pMessage::Tip { .. } | P2pMessage::Mempool(_) => {}
                P2pMessage::Ack(_) => {}
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::parse_coins;
    use crate::crypto::AddressType;
    use crate::wallet::Wallet;

    const NET: Network = Network::Regtest;

    fn free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        drop(l);
        a.to_string()
    }

    fn temp_storage(tag: &str) -> Storage {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "the-coin-net-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        Storage::new(dir)
    }

    fn wallet(label: &str) -> Wallet {
        Wallet::generate(Some(label.into()), AddressType::Segwit, NET)
    }

    fn mined_chain(miner: &Wallet, blocks: usize) -> Blockchain {
        let mut chain = Blockchain::init_canonical_genesis(NET);
        for _ in 0..blocks {
            chain.mine_block(&miner.address).unwrap();
        }
        chain
    }

    fn start_node(chain: &Blockchain, tag: &str) -> String {
        let storage = temp_storage(tag);
        storage.save_chain(chain).unwrap();
        let addr = free_addr();
        let (a, s) = (addr.clone(), storage);
        thread::spawn(move || {
            let _ = run_node(&a, vec![], s);
        });
        for _ in 0..600 {
            if TcpStream::connect(&addr).is_ok() {
                return addr;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("test node did not start on {addr}");
    }

    #[test]
    fn encoded_page_matches_native_wire_envelope() {
        let block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        let wire = encode_page("Blocks", [&block].into_iter(), MAX_RESPONSE_BYTES);
        assert_eq!(wire, serde_json::to_vec(&P2pMessage::Blocks(vec![block])).unwrap());
        let empty = encode_page("Mempool", std::iter::empty::<&Transaction>(), MAX_RESPONSE_BYTES);
        assert_eq!(empty, serde_json::to_vec(&P2pMessage::Mempool(vec![])).unwrap());
    }

    #[test]
    fn relay_queue_payload_matches_legacy_and_budget_releases() {
        let block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        let expected = serde_json::to_vec(&P2pMessage::NewBlock(block.clone())).unwrap();
        let (handle, receiver) = relay_channel();
        assert!(handle.relay_block(&block));
        let job = receiver.rx.try_recv().unwrap();
        assert_eq!(job.payload, expected);
        let usage = handle.queue_usage();
        assert_eq!(usage.1, 1); // in flight is counted
        assert!(usage.0 >= expected.len());
        drop(job);
        assert_eq!(handle.queue_usage(), (0, 0, 0));
        for _ in 0..RELAY_QUEUE_CAPACITY {
            assert!(handle.relay_block(&block));
        }
        assert!(!handle.relay_block(&block));
        assert!(handle.queue_usage().0 <= RELAY_BYTES_BUDGET);
        drop(receiver);
        assert_eq!(handle.queue_usage(), (0, 0, 1));
        assert!(!handle.relay_block(&block));
        assert_eq!(handle.queue_usage(), (0, 0, 2));
    }

    #[test]
    fn tx_burst_cannot_consume_reserved_block_slot_or_bytes() {
        let block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        let tx = &block.transactions[0];
        let (handle, receiver) = relay_channel();
        // Direct transport fixture only; no coinbase is submitted to a ledger.
        for _ in 0..RELAY_TX_QUEUE_CAPACITY {
            assert!(handle.relay_tx(tx));
        }
        assert!(!handle.relay_tx(tx));
        let (bytes, jobs, _) = handle.queue_usage();
        assert_eq!(jobs, RELAY_QUEUE_CAPACITY - 1);
        assert!(bytes <= RELAY_BYTES_BUDGET - MAX_MESSAGE_BYTES);
        assert!(handle.relay_block(&block));
        assert_eq!(handle.queue_usage().1, RELAY_QUEUE_CAPACITY);
        drop(receiver);
        assert_eq!(handle.queue_usage(), (0, 0, 1));

        // Repeat public genesis outputs for a larger transport-only message,
        // never submit that synthetic transaction to a ledger. Ensure byte
        // admission (not the job-count cap) reached the transaction reserve.
        let mut large = tx.clone();
        let threshold = RELAY_TX_BYTES_BUDGET / RELAY_TX_QUEUE_CAPACITY;
        while encode_message(&BorrowedGossip::NewTx(&large)).unwrap().len() <= threshold {
            let more = large.outputs.clone();
            assert!(!more.is_empty());
            large.outputs.extend(more);
        }
        let (handle, receiver) = relay_channel();
        let mut accepted = 0;
        while handle.relay_tx(&large) {
            accepted += 1;
            assert!(accepted < RELAY_TX_QUEUE_CAPACITY);
        }
        assert!(accepted > 0);
        let (bytes, jobs, _) = handle.queue_usage();
        assert_eq!(jobs, accepted);
        assert!(bytes <= RELAY_BYTES_BUDGET - MAX_MESSAGE_BYTES);
        let mut large_block = block.clone();
        large_block.transactions = vec![tx.clone(); 4800];
        assert!(handle.relay_block(&large_block));
        assert!(handle.queue_usage().0 <= RELAY_BYTES_BUDGET);
        drop(receiver);
        assert_eq!(handle.queue_usage(), (0, 0, 1));
    }

    #[test]
    fn relay_queue_byte_bound_rejects_and_recovers() {
        let mut block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        block.transactions = vec![block.transactions[0].clone(); 4800];
        let (handle, receiver) = relay_channel();
        let frame = serde_json::to_vec(&P2pMessage::NewBlock(block.clone())).unwrap();
        let limit = RELAY_BYTES_BUDGET / frame.len();
        assert!(limit < RELAY_QUEUE_CAPACITY);
        for _ in 0..limit { assert!(handle.relay_block(&block)); }
        assert!(!handle.relay_block(&block));
        assert!(handle.queue_usage().0 <= RELAY_BYTES_BUDGET);
        drop(receiver.rx.try_recv().unwrap());
        assert!(handle.relay_block(&block));
        drop(receiver);
        assert_eq!(handle.queue_usage(), (0, 0, 1));
    }

    #[test]
    fn relay_timeout_has_one_absolute_ack_deadline() {
        let block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        let payload = encode_message(&BorrowedGossip::NewBlock(&block)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(read_message(&mut stream, NET).unwrap(), P2pMessage::NewBlock(_)));
            thread::sleep(Duration::from_millis(250));
            let _ = send_message(&mut stream, &P2pMessage::Ack("block accepted".into()), NET);
        });
        let start = Instant::now();
        assert!(relay_encoded(&addr, &payload, true, NET, Duration::from_secs(1), Duration::from_millis(60)).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        peer.join().unwrap();
    }

    #[test]
    fn client_reports_peer_rejection_as_error_without_protocol_change() {
        let block = Blockchain::init_canonical_genesis(NET).blocks.remove(0);
        for (ack, success) in [("block accepted", true), ("block already known", true),
                               ("rejected: stale work", false), ("tx accepted", false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let peer = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(matches!(read_message(&mut stream, NET).unwrap(), P2pMessage::NewBlock(_)));
                send_message(&mut stream, &P2pMessage::Ack(ack.into()), NET).unwrap();
            });
            assert_eq!(broadcast_block(&addr, &block, NET).is_ok(), success);
            peer.join().unwrap();
        }
    }

    #[test]
    fn relay_dispatch_recovers_after_flaky_peer_and_keeps_rejecting_peer() {
        // Three ordinary loopback mock peers exercise the real relay dispatcher.
        // Payload is the public genesis fixture, never appended to a mock ledger.
        let chain = Blockchain::init_canonical_genesis(NET);
        let block = chain.blocks[0].clone();
        let storage = temp_storage("relay-flaky");
        storage.save_chain(&chain).unwrap();
        let tip = P2pMessage::Tip {
            height: chain.height(),
            hash_hex: block.hash_hex(),
            chainwork_hex: chain.total_chainwork().to_hex(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let mut peers = Vec::new();
        let mut mock_threads = Vec::new();
        let mut seen = Vec::new();
        // Mode 0: accepts, mode 1: a reachable peer that rejects this block,
        // mode 2: first connection lost, later connections accept.
        for mode in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            peers.push(listener.local_addr().unwrap().to_string());
            let count = Arc::new(AtomicUsize::new(0));
            seen.push(Arc::clone(&count));
            let (stop, tip) = (Arc::clone(&stop), tip.clone());
            mock_threads.push(thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2)); continue;
                        }
                        Err(e) => panic!("mock peer accept: {e}"),
                    };
                    let msg = match read_message_with_header_timeout(&mut stream, NET, Duration::from_secs(1)) {
                        Ok(msg) => msg,
                        Err(_) => continue,
                    };
                    let response = match msg {
                        P2pMessage::NewBlock(_) => {
                            let n = count.fetch_add(1, Ordering::AcqRel);
                            if mode == 2 && n == 0 { continue; }
                            P2pMessage::Ack(if mode == 1 { "rejected: stale work" } else { "block accepted" }.into())
                        }
                        P2pMessage::Version { .. } => P2pMessage::VerAck,
                        P2pMessage::GetTip => tip.clone(),
                        P2pMessage::GetMempool => P2pMessage::Mempool(vec![]),
                        P2pMessage::GetAddr => P2pMessage::Addr(vec![]),
                        _ => P2pMessage::Ack("mock peer".into()),
                    };
                    let _ = send_message(&mut stream, &response, NET);
                }
            }));
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (handle, receiver) = relay_channel();
        let shared = Arc::new(Mutex::new(chain));
        let worker_handle = handle.clone();
        thread::spawn(move || {
            run_node_on_listener(listener, None, peers, storage, shared, worker_handle, receiver).unwrap();
        });
        let wait_until = |predicate: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(8);
            while !predicate() {
                assert!(Instant::now() < deadline, "relay did not finish in time");
                thread::sleep(Duration::from_millis(5));
            }
        };
        wait_until(&|| handle.worker_alive());
        assert!(handle.relay_block(&block));
        wait_until(&|| handle.queue_usage().1 == 0);
        assert_eq!(seen.iter().map(|c| c.load(Ordering::Acquire)).collect::<Vec<_>>(), vec![1, 1, 1]);
        // A valid rejection is not a transport failure: that peer remains in
        // immediate rotation. A lost connection gets a short backoff.
        assert!(handle.relay_block(&block));
        wait_until(&|| handle.queue_usage().1 == 0);
        assert_eq!(seen.iter().map(|c| c.load(Ordering::Acquire)).collect::<Vec<_>>(), vec![2, 2, 1]);
        thread::sleep(Duration::from_millis(2100));
        assert!(handle.relay_block(&block));
        wait_until(&|| handle.queue_usage().1 == 0);
        assert_eq!(seen.iter().map(|c| c.load(Ordering::Acquire)).collect::<Vec<_>>(), vec![3, 3, 2]);
        assert_eq!(handle.queue_usage(), (0, 0, 0));
        stop.store(true, Ordering::Release);
        for mock in mock_threads { mock.join().unwrap(); }
    }

    #[test]
    fn tip_request_and_chunked_sync_and_mempool_relay() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let miner = wallet("miner");

        let mut server = mined_chain(&alice, 12);
        let tx = server
            .create_and_queue_tx(&alice, &bob.address, parse_coins("0.25").unwrap(), 5_000, true, 0, None)
            .unwrap();
        let addr = start_node(&server, "relay");

        let tip = fetch_peer_tip(&addr, NET).unwrap();
        assert_eq!(tip.height, 12);
        assert_eq!(tip.work, server.total_chainwork());

        let mut client = Blockchain::init_canonical_genesis(NET);
        assert!(sync_from_peer_chunked(&addr, &mut client, 4).unwrap());
        assert_eq!(client.height(), 12);
        assert_eq!(sync_mempool_from_peer(&addr, &mut client).unwrap(), 1);

        let (block, _) = client.mine_block(&miner.address).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.transactions[1].txid(), tx.txid());
        assert_eq!(broadcast_block(&addr, &block, NET).unwrap(), "block accepted");
        assert!(fetch_peer_mempool(&addr, NET).unwrap().is_empty());
    }
    #[test]
    fn short_pages_complete_and_stale_snapshots_leave_state_intact() {
        let miner = wallet("range");
        let remote = mined_chain(&miner, 4);
        let mut local = mined_chain(&wallet("other branch"), 1);
        let before = local.tip().unwrap().hash();
        let mut tip = PeerTip {height: remote.height(), hash_hex: remote.tip().unwrap().hash_hex(), work: remote.total_chainwork()};
        let page = |from:u64, _:u32| Ok(remote.blocks.iter().skip(from as usize).take(1).cloned().collect());
        assert!(stage_tip(&mut local,&tip,4,|from,n| if from==3 {Ok(vec![])} else {page(from,n)}).is_err());
        assert_eq!(local.tip().unwrap().hash(),before);
        tip.work = tip.work.saturating_add(U256::ONE);
        assert!(stage_tip(&mut local,&tip,4,page).is_err());
        assert_eq!(local.tip().unwrap().hash(),before);
        tip.work=remote.total_chainwork();
        tip.hash_hex = before.iter().map(|b|format!("{b:02x}")).collect();
        assert!(stage_tip(&mut local,&tip,4,page).is_err());
        tip.hash_hex = remote.tip().unwrap().hash_hex();
        assert!(stage_tip(&mut local,&tip,4,page).unwrap());
        assert_eq!(local.utxo_set.utxos, remote.utxo_set.utxos);
        assert!(append_range(&mut local,remote.blocks[..2].to_vec(),1).is_err());
        let storage=temp_storage("header-page");
        storage.save_chain(&remote).unwrap();
        assert_eq!(storage.header_page(1,2).unwrap(),remote.blocks[1..3].iter().map(|b|hex::encode(b.header.serialize_bytes())).collect::<Vec<_>>());
        assert!(storage.header_page(5,2).unwrap().is_empty());
    }


    #[test]
    fn peer_addr_validation_rejects_non_routable_except_regtest() {
        for bad in [
            "127.0.0.1:8333",
            "localhost:8333",
            "10.0.0.1:8333",
            "172.16.0.1:8333",
            "192.168.1.5:8333",
            "169.254.1.1:8333",
            "224.0.0.1:8333",
            "[::1]:8333",
            "[fe80::1]:8333",
            "[ff02::1]:8333",
            "0.0.0.0:8333",
        ] {
            assert!(!is_valid_peer_addr(bad, Network::Mainnet), "{bad} should be rejected on Mainnet");
            assert!(!is_valid_peer_addr(bad, Network::Testnet), "{bad} should be rejected on Testnet");
        }
        assert!(is_valid_peer_addr("1.1.1.1:8333", Network::Mainnet));
        assert!(is_valid_peer_addr("seed.thecoin.example:8333", Network::Mainnet));
        assert!(is_valid_peer_addr("127.0.0.1:18444", Network::Regtest));
        assert!(is_valid_peer_addr("192.168.1.5:18444", Network::Regtest));
        assert!(!is_valid_peer_addr("0.0.0.0:18444", Network::Regtest));
    }

    #[test]
    fn inv_items_are_capped_and_deduplicated() {
        let mut items = Vec::new();
        for i in 0..800u32 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&(i % 250).to_le_bytes());
            items.push(InvItem::Tx(h));
        }
        let deduped = dedup_inv_items(items);
        assert!(deduped.len() <= MAX_INV_ITEMS);
        assert_eq!(deduped.len(), 250);
    }

    #[test]
    fn read_message_handles_claimed_large_frame_eof_without_prealloc_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(&NET.params().magic).unwrap();
            let claimed_len: u32 = MAX_MESSAGE_BYTES as u32;
            s.write_all(&claimed_len.to_le_bytes()).unwrap();
            // Close immediately without sending 16 MiB payload.
        });
        let (mut srv, _) = listener.accept().unwrap();
        let err = read_message(&mut srv, NET).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        sender.join().unwrap();
    }

    #[test]
    fn unsolicited_inbound_blocks_message_is_rejected() {
        let miner = wallet("unsolicited");
        let base = mined_chain(&miner, 1);
        let longer = mined_chain(&miner, 3);
        let addr = start_node(&base, "unsolicited-blocks");

        let mut stream = connect_peer_io(&addr, 5, NET).unwrap();
        send_message(&mut stream, &P2pMessage::Blocks(longer.blocks.clone()), NET).unwrap();
        let reply = read_message(&mut stream, NET).unwrap();
        match reply {
            P2pMessage::Ack(msg) => assert!(msg.contains("unsolicited Blocks")),
            other => panic!("expected Ack rejecting unsolicited Blocks, got {other:?}"),
        }
        let tip = fetch_peer_tip(&addr, NET).unwrap();
        assert_eq!(tip.height, 1);
    }

    #[test]
    fn connect_with_timeout_for_network_blocks_non_routable_on_mainnet() {
        let err = connect_with_timeout_for_network(
            "127.0.0.1:8333",
            Duration::from_millis(200),
            Network::Mainnet,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let err_v6 = connect_with_timeout_for_network(
            "[::1]:8333",
            Duration::from_millis(200),
            Network::Testnet,
        )
        .unwrap_err();
        assert_eq!(err_v6.kind(), io::ErrorKind::PermissionDenied);
    }
}
