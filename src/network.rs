//! Production-style TCP P2P networking for The Coin:
//! - Network-specific magic framing (`COIN` / `TCON` / `RCON`)
//! - `Version` / `VerAck` handshake, `Ping` / `Pong`
//! - Headers-first sync (`GetHeaders` / `Headers`) + cumulative-chainwork fork adoption
//! - Inventory gossip (`Inv` / `GetData`) + block & transaction relay
//! - Peer misbehavior ban-scoring (banning peers at `BAN_THRESHOLD`)

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
const BAN_DURATION_SECS: u64 = 600; // 10-minute auto-expiring ban window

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvItem {
    Block(Hash256),
    Tx(Hash256),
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
}

pub fn send_message(stream: &mut TcpStream, msg: &P2pMessage, network: Network) -> io::Result<()> {
    let magic = network.params().magic;
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = payload.len() as u32;
    stream.write_all(&magic)?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()
}

pub fn read_message(stream: &mut TcpStream, network: Network) -> io::Result<P2pMessage> {
    let expected_magic = network.params().magic;
    let mut magic = [0u8; 4];
    stream.read_exact(&mut magic)?;
    if magic != expected_magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid network magic bytes",
        ));
    }
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message exceeds max size",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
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

/// Validate a peer `host:port` string before storing in `known_peers`.
fn is_valid_peer_addr(addr: &str) -> bool {
    let a = addr.trim();
    if a.is_empty() || a.len() > 255 || a.contains(char::is_whitespace) {
        return false;
    }
    let Some((host, port_str)) = a.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host == "0.0.0.0" || host == "[::]" || host == "::" {
        return false;
    }
    port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Verify header-chain hash linkage and per-header PoW before trusting cumulative work.
pub fn verified_headers_work(headers: &[BlockHeader]) -> Result<U256, String> {
    let mut prev_hash = [0u8; 32];
    let mut work = U256::ZERO;
    for (idx, h) in headers.iter().enumerate() {
        if h.prev_block_hash != prev_hash {
            return Err(format!("header chain broken at index {idx}"));
        }
        if !h.has_valid_pow() {
            return Err(format!("header at index {idx} failed PoW check"));
        }
        work = work.saturating_add(h.work());
        prev_hash = h.hash();
    }
    Ok(work)
}

/// Headers-first sync: query peer headers first to check cumulative PoW before downloading full blocks.
pub fn sync_from_peer(peer_addr: &str, chain: &mut Blockchain) -> Result<bool, String> {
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
        P2pMessage::Headers(headers) => verified_headers_work(&headers)?,
        other => return Err(format!("unexpected response to GetHeaders: {other:?}")),
    };

    if peer_work <= chain.total_chainwork() {
        return Ok(false);
    }

    // Step 2: Download full blocks over a fresh connection and verify/adopt via Nakamoto consensus.
    let mut block_stream = connect_with_timeout(peer_addr, Duration::from_secs(5))
        .map_err(|e| format!("failed to reconnect to peer {peer_addr}: {e}"))?;
    let _ = block_stream.set_read_timeout(Some(Duration::from_secs(15)));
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
pub fn run_node(listen_addr: &str, mut peers: Vec<String>, storage: Storage) -> Result<(), String> {
    let chain = storage
        .load_chain()
        .map_err(|e| format!("failed to load chain: {e}"))?;
    let network = chain.network;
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
                if addr != listen_addr && !peers.iter().any(|p| p == &addr) {
                    peers.push(addr);
                }
            }
        }
    }

    let state = Arc::new(Mutex::new(chain));
    let known_peers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(peers.clone()));
    let ban_scores: Arc<Mutex<HashMap<String, (u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut rate_limiter = IpRateLimiter::new(60, MAX_P2P_CONNS_PER_MIN);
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
                        if is_valid_peer_addr(&addr) {
                            let mut kp = known_peers.lock().unwrap();
                            if addr != listen_copy && !kp.contains(&addr) && kp.len() < MAX_KNOWN_PEERS {
                                kp.push(addr);
                            }
                        }
                    }
                    let guard = state.lock().unwrap();
                    let our_height = guard.height();
                    let work_hex = guard.total_chainwork().to_hex();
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
                    let headers: Vec<BlockHeader> = state
                        .lock()
                        .unwrap()
                        .blocks
                        .iter()
                        .filter(|b| b.height >= from_height)
                        .map(|b| b.header.clone())
                        .collect();
                    let _ = send_message(&mut stream, &P2pMessage::Headers(headers), network);
                }
                P2pMessage::Headers(_) => {}
                P2pMessage::GetBlocks => {
                    let blocks = state.lock().unwrap().blocks.clone();
                    let _ = send_message(&mut stream, &P2pMessage::Blocks(blocks), network);
                }
                P2pMessage::Blocks(blocks) => {
                    let mut guard = state.lock().unwrap();
                    match guard.replace_chain(blocks) {
                        Ok(true) => {
                            let _ = storage.save_chain(&guard);
                            println!("[P2P] Reorg/adopted heavier chain from {peer_ip} (height={})", guard.height());
                            let _ = send_message(&mut stream, &P2pMessage::Ack("chain adopted".into()), network);
                        }
                        Ok(false) => {
                            let _ = send_message(&mut stream, &P2pMessage::Ack("chain ignored".into()), network);
                        }
                        Err(e) => {
                            if !matches!(e, ChainError::InsufficientChainwork) {
                                record_misbehavior(50);
                            }
                            let _ = send_message(&mut stream, &P2pMessage::Ack(format!("rejected: {e}")), network);
                        }
                    }
                }
                P2pMessage::Inv(items) => {
                    let guard = state.lock().unwrap();
                    let missing: Vec<InvItem> = items
                        .into_iter()
                        .filter(|item| match item {
                            InvItem::Block(h) => !guard.blocks.iter().any(|b| &b.hash() == h),
                            InvItem::Tx(id) => !guard.mempool.entries.contains_key(id),
                        })
                        .collect();
                    let _ = send_message(&mut stream, &P2pMessage::GetData(missing), network);
                }
                P2pMessage::GetData(items) => {
                    let guard = state.lock().unwrap();
                    for item in items {
                        match item {
                            InvItem::Block(h) => {
                                if let Some(b) = guard.blocks.iter().find(|b| b.hash() == h) {
                                    let _ = send_message(&mut stream, &P2pMessage::NewBlock(b.clone()), network);
                                }
                            }
                            InvItem::Tx(id) => {
                                if let Some(e) = guard.mempool.entries.get(&id) {
                                    let _ = send_message(&mut stream, &P2pMessage::NewTx(e.tx.clone()), network);
                                }
                            }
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
                        if is_valid_peer_addr(&a)
                            && a != listen_copy
                            && !kp.contains(&a)
                            && kp.len() < MAX_KNOWN_PEERS
                        {
                            kp.push(a);
                        }
                    }
                }
                P2pMessage::NewBlock(block) => {
                    let mut guard = state.lock().unwrap();
                    let height = block.height;
                    let block_hash_bytes = block.hash();
                    let hash = block.hash_hex();
                    if guard.blocks.iter().any(|b| b.hash() == block_hash_bytes) {
                        let _ = send_message(&mut stream, &P2pMessage::Ack("block already known".into()), network);
                        return;
                    }
                    match guard.append_block(block.clone()) {
                        Ok(()) => {
                            let _ = storage.save_chain(&guard);
                            println!("[P2P] Accepted block #{height} ({}...) from {peer_ip}", &hash[..12]);
                            let _ = send_message(&mut stream, &P2pMessage::Ack("block accepted".into()), network);
                            drop(guard);
                            let targets = known_peers.lock().unwrap().clone();
                            thread::spawn(move || {
                                for peer in &targets {
                                    let _ = broadcast_block(peer, &block, network);
                                }
                            });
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
                            let _ = send_message(&mut stream, &P2pMessage::Ack(format!("rejected: {e}")), network);
                        }
                    }
                }
                P2pMessage::NewTx(tx) => {
                    let mut guard = state.lock().unwrap();
                    let txid_bytes = tx.txid();
                    let txid = tx.txid_hex();
                    if guard.mempool.entries.contains_key(&txid_bytes) {
                        let _ = send_message(&mut stream, &P2pMessage::Ack("tx already known".into()), network);
                        return;
                    }
                    match guard.add_to_mempool(tx.clone()) {
                        Ok((fee, replaced)) => {
                            let _ = storage.save_chain(&guard);
                            println!(
                                "[P2P] Accepted tx {}... (fee={fee}, rbf_replaced={}) from {peer_ip}",
                                &txid[..12],
                                replaced.len()
                            );
                            let _ = send_message(&mut stream, &P2pMessage::Ack("tx accepted".into()), network);
                            drop(guard);
                            let targets = known_peers.lock().unwrap().clone();
                            thread::spawn(move || {
                                for peer in &targets {
                                    let _ = broadcast_tx(peer, &tx, network);
                                }
                            });
                        }
                        Err(e) => {
                            record_misbehavior(10);
                            eprintln!("[P2P] Rejected tx from {peer_ip}: {e}");
                            let _ = send_message(&mut stream, &P2pMessage::Ack(format!("rejected: {e}")), network);
                        }
                    }
                }
                P2pMessage::Ack(_) => {}
            }
        });
    }

    Ok(())
}
