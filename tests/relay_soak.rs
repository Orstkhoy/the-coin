//! Opt-in long-lived local recovery test with ordinary simulated network delay.
//! No public peers, real funds, or production signing. This uses only test-created
//! Regtest fixtures and the actual candidate CLI.
#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use the_coin::block::Block;
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, Network};
use the_coin::crypto::AddressType;
use the_coin::network::{discover_peers, fetch_peer_mempool};
use the_coin::storage::Storage;
use the_coin::transaction::Transaction;
use the_coin::wallet::Wallet;

const NET: Network = Network::Regtest;
const ONE_WAY_DELAY: Duration = Duration::from_millis(35);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("coin-relay-soak-{}-{n}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

struct Node(Child);
impl Node {
    fn stop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
    fn running(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "fixture node exited");
    }
}
impl Drop for Node { fn drop(&mut self) { self.stop(); } }

fn loopback(s: SocketAddr) -> SocketAddr {
    assert!(s.ip().is_loopback());
    s
}
fn start(binary: &Path, dir: &Path, p2p: SocketAddr, web: SocketAddr,
         advertised: SocketAddr, peer: Option<SocketAddr>) -> Node {
    let mut command = Command::new(binary);
    command.args(["--network", "regtest", "--data-dir"]).arg(dir)
        .arg("serve").arg("--p2p-listen").arg(loopback(p2p).to_string())
        .arg("--web-listen").arg(loopback(web).to_string())
        .arg("--advertise").arg(loopback(advertised).to_string())
        .env_remove("THE_COIN_WALLET_PASSPHRASE")
        .stdout(Stdio::null()).stderr(Stdio::inherit());
    if let Some(peer) = peer {
        command.arg("--peers").arg(loopback(peer).to_string());
    }
    Node(command.spawn().unwrap())
}

fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let mut stream = TcpStream::connect_timeout(&loopback(addr), Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let body = body.map(Value::to_string).unwrap_or_default();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|e|e.to_string())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(|e| e.to_string())?;
    let (headers, body) = reply.split_once("\r\n\r\n").ok_or("invalid HTTP response")?;
    let status = headers.split_whitespace().nth(1).ok_or("missing status")?.parse().map_err(|_| "invalid status")?;
    let value = serde_json::from_str(body).map_err(|e|e.to_string())?;
    Ok((status, value))
}
fn ready(node: &mut Node, addr: SocketAddr) {
    eventually(Duration::from_secs(15), Duration::from_millis(200), "node not ready", || {
        node.running();
        matches!(http(addr, "GET", "/api/health", None), Ok((200, v)) if v["ready"] == true)
    });
}
fn status(addr: SocketAddr) -> Option<Value> {
    http(addr, "GET", "/api/status", None).ok().filter(|(code, _)| *code == 200).map(|(_, v)| v)
}
fn mempool(addr: SocketAddr) -> BTreeSet<(String, String)> {
    fetch_peer_mempool(&loopback(addr).to_string(), NET).unwrap().iter()
        .map(|tx| (tx.txid_hex(), the_coin::crypto::hash_to_hex(&tx.wtxid()))).collect()
}
fn eventually(timeout: Duration, interval: Duration, message: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        assert!(Instant::now() < deadline, "{message}");
        thread::sleep(interval);
    }
}
fn submit(web: SocketAddr, tx: &Transaction) {
    let (code, response) = http(web, "POST", "/api/tx", Some(&json!({"hex":tx.to_bitcoin_hex()}))).unwrap();
    assert_eq!(code, 200, "{response}");
    assert_eq!(response["txid"], tx.txid_hex());
    assert_eq!(response["status"], "queued");
    assert_eq!(response["relay_queued"], true);
}
fn rss(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s|
        s.lines().find(|line| line.starts_with("VmRSS:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|n| n.parse().ok())).unwrap_or(0)
}

// Ordinary local forwarding proxy: fixed delay once in each TCP direction,
// not a protocol parser. This makes normal peer transit slower without any
// public connection, packet corruption, or special attack traffic.
fn pump(mut source: TcpStream, mut sink: TcpStream) {
    let _ = source.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sink.set_write_timeout(Some(Duration::from_secs(5)));
    let mut first = true;
    let mut buf = [0u8; 8192];
    loop {
        match source.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if first {
                    thread::sleep(ONE_WAY_DELAY);
                    first = false;
                }
                if sink.write_all(&buf[..n]).is_err() { break; }
            }
        }
    }
    let _ = sink.shutdown(Shutdown::Write);
}
struct DelayProxy {
    addr: SocketAddr,
    connected: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl DelayProxy {
    fn start(listener: TcpListener, target: SocketAddr) -> Self {
        let addr = loopback(listener.local_addr().unwrap());
        let target = loopback(target);
        listener.set_nonblocking(true).unwrap();
        let connected = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (connected_clone, refused_clone, stop_clone) = (connected.clone(), refused.clone(), stop.clone());
        let worker = thread::spawn(move || {
            let mut forwarding = Vec::<thread::JoinHandle<()>>::new();
            while !stop_clone.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((client, remote)) => {
                        assert!(remote.ip().is_loopback());
                        match TcpStream::connect_timeout(&target, Duration::from_secs(1)) {
                            Ok(upstream) => {
                                connected_clone.fetch_add(1, Ordering::Relaxed);
                                forwarding.push(thread::spawn(move || {
                                    let client_back = client.try_clone().unwrap();
                                    let upstream_back = upstream.try_clone().unwrap();
                                    thread::scope(|s| {
                                        s.spawn(move || pump(client, upstream));
                                        pump(upstream_back, client_back);
                                    });
                                }));
                            }
                            Err(_) => { refused_clone.fetch_add(1, Ordering::Relaxed); }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                    Err(e) => panic!("local proxy accept: {e}"),
                }
                let mut i = 0;
                while i < forwarding.len() {
                    if forwarding[i].is_finished() { forwarding.swap_remove(i).join().unwrap(); }
                    else { i += 1; }
                }
            }
            for child in forwarding { child.join().unwrap(); }
        });
        Self { addr, connected, refused, stop, worker: Some(worker) }
    }
}
impl Drop for DelayProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { worker.join().unwrap(); }
    }
}

#[test]
#[ignore = "opt-in local delayed peer recovery soak, COIN_SOAK_NODE optional exact binary"]
fn relay_recovers_missed_gossip_over_periodic_delayed_sync() {
    let binary = std::env::var_os("COIN_SOAK_NODE").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_the-coin")));
    let dir = Fixture::new();
    let a_data = dir.0.join("a");
    let b_data = dir.0.join("b");
    let miner = Wallet::generate(None, AddressType::Segwit, NET);
    let receiver = Wallet::generate(None, AddressType::Segwit, NET);
    let mut chain = Blockchain::init_canonical_genesis(NET);
    // Historical deterministic timestamps avoid distortion from rapid-test retarget.
    // These are synthetic valueless Regtest blocks and ephemeral synthetic signatures.
    for _ in 0..12 {
        let height = chain.height() + 1;
        let tip = chain.tip().unwrap();
        let timestamp = tip.header.timestamp + NET.params().target_block_time_secs + 2;
        let cb = Transaction::new_coinbase(&miner.address,
            block_subsidy(height, NET.params().halving_interval), height,
            "local relay soak fixture", None, NET).unwrap();
        let mut block = Block::new(height, tip.hash(), vec![cb], chain.next_bits(), timestamp);
        block.header.timestamp = timestamp;
        block.mine().unwrap();
        chain.append_block(block).unwrap();
    }
    Storage::new(&a_data).save_chain(&chain).unwrap();
    Storage::new(&b_data).save_chain(&chain).unwrap();
    let tip = chain.tip().unwrap().hash_hex();
    let height = chain.height();
    let payments: Vec<_> = (0..3).map(|i| chain.create_and_queue_tx(
        &miner, &receiver.address, 50_000+i*1000, 3_000, true, 0, None).unwrap()).collect();
    let expected: BTreeSet<_> = payments.iter().map(|tx| (tx.txid_hex(), the_coin::crypto::hash_to_hex(&tx.wtxid()))).collect();

    // Reserve all real and proxy ports together, then hand the real sockets to child binds.
    let mut listeners: Vec<_> = (0..6).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let proxy_b_listener = listeners.pop().unwrap();
    let proxy_a_listener = listeners.pop().unwrap();
    let real: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let (ap, aw, bp, bw) = (real[0], real[1], real[2], real[3]);
    drop(listeners);
    let proxy_a = DelayProxy::start(proxy_a_listener, ap);
    let proxy_b = DelayProxy::start(proxy_b_listener, bp);

    let mut a = start(&binary, &a_data, ap, aw, proxy_a.addr, Some(proxy_b.addr));
    ready(&mut a, aw);
    submit(aw, &payments[0]); // B is not running, so admission is locally durable only.
    eventually(Duration::from_secs(10), Duration::from_millis(150), "offline relay did not drain", || {
        http(aw, "GET", "/api/health", None).is_ok_and(|(_, x)| x["relay_queue_jobs"] == 0)
    });
    let missing_peer_attempts = proxy_b.refused.load(Ordering::Relaxed);
    assert!(missing_peer_attempts > 0);
    assert_eq!(mempool(ap).len(), 1);
    // Ensure A's first reconciliation tried the offline peer before starting B.
    thread::sleep(Duration::from_secs(2));

    // B starts without a configured peer, so it cannot initially pull A.
    // A's next ordinary periodic Version announces its delayed endpoint; B's
    // own periodic GetMempool then recovers the missed tx without resubmission.
    let b_start = Instant::now();
    let mut b = start(&binary, &b_data, bp, bw, proxy_b.addr, None);
    ready(&mut b, bw);
    assert!(discover_peers(&bp.to_string(), NET).unwrap().is_empty());
    assert!(mempool(bp).is_empty());
    let idle_a = rss(a.0.id());
    let idle_b = rss(b.0.id());
    assert!(idle_a > 0 && idle_b > 0);
    let mut peak = idle_a + idle_b;
    let mut samples = 1usize;
    eventually(Duration::from_secs(140), Duration::from_secs(1), "periodic recovery did not fetch missed transaction", || {
        a.running(); b.running();
        peak = peak.max(rss(a.0.id()) + rss(b.0.id()));
        samples += 1;
        status(bw).is_some_and(|v| v["mempool_count"] == 1)
    });
    let recovery_ms = b_start.elapsed().as_millis();
    assert!(discover_peers(&bp.to_string(), NET).unwrap().contains(&proxy_a.addr.to_string()));
    assert_eq!(mempool(bp), BTreeSet::from([(payments[0].txid_hex(), the_coin::crypto::hash_to_hex(&payments[0].wtxid()))]));
    let recovery_sample_peak = peak;

    let reverse_start = Instant::now();
    submit(bw, &payments[1]);
    eventually(Duration::from_secs(10), Duration::from_millis(100), "reverse delayed relay failed", || {
        status(aw).is_some_and(|v| v["mempool_count"] == 2)
    });
    let reverse_ms = reverse_start.elapsed().as_millis();
    let forward_start = Instant::now();
    submit(aw, &payments[2]);
    eventually(Duration::from_secs(10), Duration::from_millis(100), "forward delayed relay failed", || {
        status(bw).is_some_and(|v| v["mempool_count"] == 3)
    });
    let forward_ms = forward_start.elapsed().as_millis();
    assert_eq!(mempool(ap), expected);
    assert_eq!(mempool(bp), expected);
    for addr in [aw, bw] {
        let view = status(addr).unwrap();
        assert_eq!(view["height"], height);
        assert_eq!(view["best_hash"], tip);
    }
    // Stop both processes so B's isolated restart cannot recover from A again.
    a.stop();
    b.stop();
    let mut restarted = start(&binary, &b_data, bp, bw, proxy_b.addr, None);
    ready(&mut restarted, bw);
    assert_eq!(mempool(bp), expected);
    assert_eq!(status(bw).unwrap()["best_hash"], tip);
    restarted.stop();
    let verified = Command::new(&binary).args(["--network", "regtest", "--data-dir"])
        .arg(&b_data).arg("verify").output().unwrap();
    assert!(verified.status.success(), "verify failed: {:?}", String::from_utf8_lossy(&verified.stderr));
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Persisted UTXO cache matches"));
    println!("SOAK_RESULT {}", json!({
        "binary":binary.to_string_lossy(), "mode":"loopback-regtest-delayed", "one_way_delay_ms":ONE_WAY_DELAY.as_millis(),
        "fixture_blocks":height, "missed_peer_offline_attempts":missing_peer_attempts,
        "periodic_recovery_ms":recovery_ms, "reverse_relay_ms":reverse_ms, "forward_relay_ms":forward_ms,
        "idle_combined_rss_kib":idle_a+idle_b, "sampled_recovery_peak_combined_rss_kib":recovery_sample_peak,
        "rss_samples":samples, "proxy_a_connections":proxy_a.connected.load(Ordering::Relaxed),
        "proxy_b_connections":proxy_b.connected.load(Ordering::Relaxed), "persisted_tx_count":expected.len(),
        "exact_wtxid_match":true, "verified_cache_after_restart":true
    }));
}
