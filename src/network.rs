//! Production-style TCP P2P networking for The Coin:
//! - Network-specific magic framing (`COIN` / `TCON` / `RCON`)
//! - `Version` / `VerAck` handshake, `Ping` / `Pong`
//! - Headers-first sync (`GetHeaders` / `Headers`) + cumulative-chainwork fork adoption
//! - Inventory gossip (`Inv` / `GetData`) + block & transaction relay
//! - Peer misbehavior ban-scoring (banning peers at `BAN_THRESHOLD`)

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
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
const MAX_KNOWN_PEERS: usize = 256;
const MAX_P2P_CONNS_PER_MIN: u32 = 120;
const MAX_GLOBAL_P2P_CONNS_PER_MIN: u32 = 600;
const MAX_INV_ITEMS: usize = 500;
const READ_FRAME_DEADLINE: Duration = Duration::from_secs(15);
const BAN_DURATION_SECS: u64 = 600; // 10-minute auto-expiring ban window
/// Blocks requested per `GetBlocksRange` round trip during chunked sync.
const SYNC_CHUNK_BLOCKS: u64 = 500;
/// Hard server-side cap on blocks returned for one `GetBlocksRange` request.
const MAX_RANGE_BLOCKS: usize = 1000;
/// Byte budget for a single `Blocks` / `Mempool` response (well below `MAX_MESSAGE_BYTES`).
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Bounded queue capacity for the dedicated outbound P2P relay worker thread.
const RELAY_QUEUE_CAPACITY: usize = 64;

enum RelayJob {
    Block(Block),
    Tx(Transaction),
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

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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
struct Frame(Vec<u8>);
impl Write for Frame {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_MESSAGE_BYTES - self.0.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message exceeds max size"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn bounded_page<'a, T: Clone + Serialize + 'a>(items: impl Iterator<Item = &'a T>, budget: usize) -> Vec<T> {
    let mut out = Vec::new();
    let mut used = 32; // larger than either serialized response envelope
    for item in items {
        let mut frame = Frame(Vec::new());
        if serde_json::to_writer(&mut frame, item).is_err() { break; }
        let limit = if out.is_empty() { MAX_MESSAGE_BYTES } else { budget };
        used += frame.0.len() + 1;
        if used > limit { break; }
        out.push(item.clone());
    }
    out
}

pub fn send_message(stream: &mut TcpStream, msg: &P2pMessage, network: Network) -> io::Result<()> {
    let magic = network.params().magic;
    let mut frame = Frame(Vec::new());
    serde_json::to_writer(&mut frame, msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload = frame.0;
    let len = payload.len() as u32;
    stream.write_all(&magic)?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&payload)?;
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
    let deadline = Instant::now() + READ_FRAME_DEADLINE;
    let expected_magic = network.params().magic;
    let mut magic = [0u8; 4];
    read_exact_with_deadline(stream, &mut magic, deadline)?;
    if magic != expected_magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid network magic bytes",
        ));
    }
    let mut len_bytes = [0u8; 4];
    read_exact_with_deadline(stream, &mut len_bytes, deadline)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message exceeds max size",
        ));
    }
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
    let addrs: Vec<_> = peer_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for '{peer_addr}'"),
        ));
    }
    let mut last_err = None;
    for addr in addrs {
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

fn connect_peer_io(peer_addr: &str, read_secs: u64) -> Result<TcpStream, String> {
    let stream = connect_with_timeout(peer_addr, Duration::from_secs(6))
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(read_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    Ok(stream)
}

fn request_tip(peer_addr: &str, net: Network) -> Result<PeerTip, TipError> {
    let mut stream = connect_peer_io(peer_addr, 10).map_err(TipError::Unreachable)?;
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
    let mut stream = connect_peer_io(peer_addr, 30)?;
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
    let mut stream = connect_peer_io(peer_addr, 15)?;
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
    let mut stream = connect_with_timeout(peer_addr, Duration::from_secs(5))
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
    let mut block_stream = connect_with_timeout(peer_addr, Duration::from_secs(5))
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

pub fn broadcast_block(peer_addr: &str, block: &Block, network: Network) -> Result<String, String> {
    let mut stream = connect_with_timeout(peer_addr, Duration::from_secs(4))
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    send_message(&mut stream, &P2pMessage::NewBlock(block.clone()), network)
        .map_err(|e| format!("send failed: {e}"))?;
    match read_message(&mut stream, network) {
        Ok(P2pMessage::Ack(msg)) => Ok(msg),
        Ok(other) => Ok(format!("{other:?}")),
        Err(e) => Err(format!("no ack: {e}")),
    }
}

pub fn broadcast_tx(
    peer_addr: &str,
    tx: &Transaction,
    network: Network,
) -> Result<String, String> {
    let mut stream = connect_with_timeout(peer_addr, Duration::from_secs(4))
        .map_err(|e| format!("failed to connect to peer {peer_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    send_message(&mut stream, &P2pMessage::NewTx(tx.clone()), network)
        .map_err(|e| format!("send failed: {e}"))?;
    match read_message(&mut stream, network) {
        Ok(P2pMessage::Ack(msg)) => Ok(msg),
        Ok(other) => Ok(format!("{other:?}")),
        Err(e) => Err(format!("no ack: {e}")),
    }
}

/// Query a seed/peer node for its known peer list (`GetAddr` -> `Addr`).
pub fn discover_peers(peer_addr: &str, network: Network) -> Result<Vec<String>, String> {
    let mut stream = connect_with_timeout(peer_addr, Duration::from_secs(4))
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
    let chain = storage
        .load_chain()
        .map_err(|e| format!("failed to load chain: {e}"))?;
    let shared_state = Arc::new(Mutex::new(chain));
    run_node_with_state(listen_addr, peers, storage, shared_state)
}

/// Run a persistent TCP P2P node backed by a caller-supplied shared in-memory `Blockchain`.
pub fn run_node_with_state(
    listen_addr: &str,
    mut peers: Vec<String>,
    storage: Storage,
    shared_state: Arc<Mutex<Blockchain>>,
) -> Result<(), String> {
    let network = shared_state.lock().unwrap().network;
    for seed in network.params().default_seeds {
        if !peers.iter().any(|p| p == seed) {
            peers.push((*seed).to_string());
        }
    }

    // Discover additional peers from bootstrap peers/seeds.
    let initial_peers = peers.clone();
    for peer in &initial_peers {
        if let Ok(found) = discover_peers(peer, network) {
            for addr in found {
                if is_valid_peer_addr(&addr, network)
                    && addr != listen_addr
                    && !peers.iter().any(|p| p == &addr)
                    && peers.len() < MAX_KNOWN_PEERS
                {
                    peers.push(addr);
                }
            }
        }
    }

    let state = shared_state;
    let known_peers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(peers.clone()));
    let (relay_tx, relay_rx) = std::sync::mpsc::sync_channel::<RelayJob>(RELAY_QUEUE_CAPACITY);
    {
        let relay_peers = Arc::clone(&known_peers);
        thread::spawn(move || {
            while let Ok(job) = relay_rx.recv() {
                let targets = relay_peers.lock().unwrap().clone();
                match job {
                    RelayJob::Block(block) => {
                        for peer in &targets {
                            let _ = broadcast_block(peer, &block, network);
                        }
                    }
                    RelayJob::Tx(tx) => {
                        for peer in &targets {
                            let _ = broadcast_tx(peer, &tx, network);
                        }
                    }
                }
            }
        });
    }
    let ban_scores: Arc<Mutex<HashMap<String, (u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut rate_limiter = IpRateLimiter::new(60, MAX_P2P_CONNS_PER_MIN);
    let mut global_rate_limiter = IpRateLimiter::new(60, MAX_GLOBAL_P2P_CONNS_PER_MIN);
    let storage = Arc::new(storage);

    for peer in &peers {
        let mut guard = state.lock().unwrap();
        match sync_from_peer(peer, &mut guard) {
            Ok(true) => {
                let _ = storage.save_chain(&guard);
                println!(
                    "[P2P] Synced heavier chain from {peer} (height={})",
                    guard.height()
                );
            }
            Ok(false) => println!("[P2P] Already up to date with {peer}"),
            Err(e) => eprintln!("[P2P] Could not sync with {peer}: {e}"),
        }
    }

    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    println!(
        "[P2P] The Coin ({network:?}) node listening on {listen_addr} (height={}, peers={})",
        state.lock().unwrap().height(),
        peers.len()
    );

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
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
            let mut scores = ban_scores.lock().unwrap();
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
        if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_PEERS {
            eprintln!("[P2P] Connection cap ({MAX_CONCURRENT_PEERS}) reached; dropping {peer_ip}");
            continue;
        }
        active_conns.fetch_add(1, Ordering::Relaxed);
        let guard = ConnGuard(Arc::clone(&active_conns));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let state = Arc::clone(&state);
        let storage = Arc::clone(&storage);
        let ban_scores = Arc::clone(&ban_scores);
        let known_peers = Arc::clone(&known_peers);
        let relay_tx = relay_tx.clone();
        let listen_copy = listen_addr.to_string();

        thread::spawn(move || {
            let _conn_guard = guard;
            let Ok(msg) = read_message(&mut stream, network) else {
                return;
            };

            let record_misbehavior = |points: u32| {
                if is_proxy {
                    return; // Never ban shared reverse-proxy/CGNAT IPs.
                }
                let mut scores = ban_scores.lock().unwrap();
                let now = Instant::now();
                let entry = scores.entry(peer_ip.clone()).or_insert((0, now));
                if now.duration_since(entry.1).as_secs() >= BAN_DURATION_SECS {
                    *entry = (points, now);
                } else {
                    entry.0 = entry.0.saturating_add(points);
                    entry.1 = now;
                }
                if entry.0 >= BAN_THRESHOLD {
                    eprintln!("[P2P] Peer {peer_ip} BANNED for {BAN_DURATION_SECS}s (score={})", entry.0);
                }
            };

            match msg {
                P2pMessage::Version { height, listen_addr: peer_listen, .. } => {
                    if let Some(addr) = peer_listen {
                        if is_valid_peer_addr(&addr, network) {
                            let mut kp = known_peers.lock().unwrap();
                            if addr != listen_copy && !kp.contains(&addr) && kp.len() < MAX_KNOWN_PEERS {
                                kp.push(addr);
                            }
                        }
                    }
                    let (our_height, work_hex) = {
                        let guard = state.lock().unwrap();
                        (guard.height(), guard.total_chainwork().to_hex())
                    };
                    println!("[P2P] Version from {peer_ip} (peer_height={height}, ours={our_height})");
                    let _ = send_message(
                        &mut stream,
                        &P2pMessage::Version {
                            protocol_version: PROTOCOL_VERSION,
                            height: our_height,
                            chainwork_hex: work_hex,
                            listen_addr: Some(listen_copy),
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
                    let response = {
                        let guard = state.lock().unwrap();
                        let start = usize::try_from(from_height).unwrap_or(usize::MAX);
                        let blocks = guard.blocks.get(start..).unwrap_or_default();
                        let page = bounded_page(blocks.iter().map(|b| &b.header), MAX_MESSAGE_BYTES);
                        if page.len() == blocks.len() { P2pMessage::Headers(page) }
                        else { P2pMessage::Ack("use GetBlocksRange".into()) }
                    };
                    let _ = send_message(&mut stream, &response, network);
                }
                P2pMessage::Headers(_) => {}
                P2pMessage::GetBlocks => {
                    let response = {
                        let guard = state.lock().unwrap();
                        let page = bounded_page(guard.blocks.iter(), MAX_MESSAGE_BYTES);
                        if page.len() == guard.blocks.len() { P2pMessage::Blocks(page) }
                        else { P2pMessage::Ack("use GetBlocksRange".into()) }
                    };
                    let _ = send_message(&mut stream, &response, network);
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
                        let guard = state.lock().unwrap();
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
                    let responses: Vec<P2pMessage> = {
                        let guard = state.lock().unwrap();
                        let mut out = Vec::new();
                        for item in items {
                            match item {
                                InvItem::Block(h) => {
                                    if let Some(b) = guard.block_by_hash(&h) {
                                        out.push(P2pMessage::NewBlock(b.clone()));
                                    }
                                }
                                InvItem::Tx(id) => {
                                    if let Some(e) = guard.mempool.entries.get(&id) {
                                        out.push(P2pMessage::NewTx(e.tx.clone()));
                                    }
                                }
                            }
                        }
                        out
                    };
                    for resp in responses {
                        if send_message(&mut stream, &resp, network).is_err() {
                            break;
                        }
                    }
                }
                P2pMessage::GetAddr => {
                    let addrs = known_peers.lock().unwrap().clone();
                    let _ = send_message(&mut stream, &P2pMessage::Addr(addrs), network);
                }
                P2pMessage::Addr(addrs) => {
                    let mut kp = known_peers.lock().unwrap();
                    for a in addrs {
                        if is_valid_peer_addr(&a, network)
                            && a != listen_copy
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
                    let (ack_msg, should_relay) = {
                        let mut guard = state.lock().unwrap();
                        if guard.block_by_hash(&block_hash_bytes).is_some() {
                            ("block already known".to_string(), false)
                        } else {
                            match guard.append_block(block.clone()) {
                                Ok(()) => {
                                    let _ = storage.save_chain(&guard);
                                    println!("[P2P] Accepted block #{height} ({}...) from {peer_ip}", &hash[..12]);
                                    ("block accepted".to_string(), true)
                                }
                                Err(e) => {
                                    // Never penalize benign stale/competing PoW blocks (normal during mining races).
                                    if !matches!(
                                        e,
                                        ChainError::InvalidHeight { .. }
                                            | ChainError::InvalidPrevHash(_)
                                            | ChainError::InvalidBits { .. }
                                            | ChainError::InsufficientChainwork
                                    ) {
                                        record_misbehavior(25);
                                    }
                                    eprintln!("[P2P] Rejected block #{height} from {peer_ip}: {e}");
                                    (format!("rejected: {e}"), false)
                                }
                            }
                        }
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Ack(ack_msg), network);
                    if should_relay {
                        if let Err(err) = relay_tx.try_send(RelayJob::Block(block)) {
                            eprintln!("[P2P] Relay queue saturated; dropping block #{height} relay: {err}");
                        }
                    }
                }
                P2pMessage::NewTx(tx) => {
                    let txid_bytes = tx.txid();
                    let txid = tx.txid_hex();
                    let (ack_msg, should_relay) = {
                        let mut guard = state.lock().unwrap();
                        if guard.mempool.entries.contains_key(&txid_bytes) {
                            ("tx already known".to_string(), false)
                        } else {
                            match guard.add_to_mempool(tx.clone()) {
                                Ok((fee, replaced)) => {
                                    let _ = storage.save_chain(&guard);
                                    println!(
                                        "[P2P] Accepted tx {}... (fee={fee}, rbf_replaced={}) from {peer_ip}",
                                        &txid[..12],
                                        replaced.len()
                                    );
                                    ("tx accepted".to_string(), true)
                                }
                                Err(e) => {
                                    record_misbehavior(10);
                                    eprintln!("[P2P] Rejected tx from {peer_ip}: {e}");
                                    (format!("rejected: {e}"), false)
                                }
                            }
                        }
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Ack(ack_msg), network);
                    if should_relay {
                        if let Err(err) = relay_tx.try_send(RelayJob::Tx(tx)) {
                            eprintln!(
                                "[P2P] Relay queue saturated; dropping tx {}... relay: {err}",
                                &txid[..12]
                            );
                        }
                    }
                }
                P2pMessage::GetTip => {
                    let msg = {
                        let guard = state.lock().unwrap();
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
                        let guard = state.lock().unwrap();
                        let start = usize::try_from(from_height).unwrap_or(usize::MAX);
                        bounded_page(guard.blocks.get(start..).unwrap_or_default().iter()
                            .take((max as usize).min(MAX_RANGE_BLOCKS)), MAX_RESPONSE_BYTES)
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Blocks(out), network);
                }
                P2pMessage::GetMempool => {
                    let out = {
                        let guard = state.lock().unwrap();
                        bounded_page(guard.mempool.relay_order().into_iter(), MAX_RESPONSE_BYTES)
                    };
                    let _ = send_message(&mut stream, &P2pMessage::Mempool(out), network);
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

        let mut stream = connect_peer_io(&addr, 5).unwrap();
        send_message(&mut stream, &P2pMessage::Blocks(longer.blocks.clone()), NET).unwrap();
        let reply = read_message(&mut stream, NET).unwrap();
        match reply {
            P2pMessage::Ack(msg) => assert!(msg.contains("unsolicited Blocks")),
            other => panic!("expected Ack rejecting unsolicited Blocks, got {other:?}"),
        }
        let tip = fetch_peer_tip(&addr, NET).unwrap();
        assert_eq!(tip.height, 1);
    }
}
