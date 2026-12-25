//! Process-level regression using only ephemeral local Regtest nodes and fixtures.
//! No public seeds, real keys, funds, or production endpoints are involved.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use the_coin::blockchain::Blockchain;
use the_coin::constants::Network;
use the_coin::crypto::{hash_to_hex, AddressType};
use the_coin::network::{discover_peers, fetch_peer_mempool};
use the_coin::storage::Storage;
use the_coin::wallet::Wallet;

const NET: Network = Network::Regtest;
const FIXTURE_AUTH: &str = "fixture-user:fixture-password";

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("the-coin-serve-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

struct Process(Child);
impl Process {
    fn stop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
    fn exited(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() { return status; }
            assert!(Instant::now() < deadline, "unresponsive child did not exit");
            thread::sleep(Duration::from_millis(50));
        }
    }
}
impl Drop for Process { fn drop(&mut self) { self.stop(); } }

struct Listeners { p2p: SocketAddr, web: SocketAddr, rpc: SocketAddr }
fn reserve_ports() -> Listeners {
    // Bind all three simultaneously so this fixture never accidentally chooses the same port twice.
    let sockets: Vec<_> = (0..3).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    Listeners { p2p: sockets[0].local_addr().unwrap(), web: sockets[1].local_addr().unwrap(), rpc: sockets[2].local_addr().unwrap() }
}

fn command(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_the-coin"));
    command.args(["--network", "regtest", "--data-dir"]).arg(dir)
        .env("THE_COIN_RPC_USER", "fixture-user")
        .env("THE_COIN_RPC_PASSWORD", "fixture-password")
        .env_remove("THE_COIN_WALLET_PASSPHRASE")
        .stdout(Stdio::null()).stderr(Stdio::inherit());
    command
}

fn serve(dir: &Path, listen: &Listeners, peer: Option<SocketAddr>) -> Process {
    let mut command = command(dir);
    command.arg("serve").arg("--p2p-listen").arg(listen.p2p.to_string())
        .arg("--web-listen").arg(listen.web.to_string())
        .arg("--rpc-listen").arg(listen.rpc.to_string())
        .arg("--advertise").arg(listen.p2p.to_string());
    if let Some(peer) = peer { command.arg("--peers").arg(peer.to_string()); }
    Process(command.spawn().unwrap())
}

fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>, auth: bool) -> Result<(u16, Value), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let auth = if auth { format!("Authorization: Basic {}\r\n", BASE64.encode(FIXTURE_AUTH)) } else { String::new() };
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(|e| e.to_string())?;
    let (headers, body) = reply.split_once("\r\n\r\n").ok_or("invalid HTTP reply")?;
    let status = headers.split_whitespace().nth(1).ok_or("missing HTTP status")?.parse().map_err(|_| "invalid HTTP status")?;
    let value = serde_json::from_str(body).map_err(|e| format!("invalid JSON body: {e}"))?;
    Ok((status, value))
}

fn rpc(addr: SocketAddr, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "1.0", "id": "fixture", "method": method, "params": params});
    let (status, reply) = http(addr, "POST", "/", Some(&body), true).unwrap();
    assert_eq!(status, 200, "RPC {method}: {reply}");
    assert!(reply["error"].is_null(), "RPC {method}: {reply}");
    reply["result"].clone()
}

fn eventually(message: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < deadline, "{message}");
        thread::sleep(Duration::from_millis(150));
    }
}

fn ready(process: &mut Process, addr: SocketAddr, mode: &str) {
    eventually("fixture service did not become ready", || {
        assert!(process.0.try_wait().unwrap().is_none(), "fixture service exited early");
        matches!(http(addr, "GET", "/api/health", None, false), Ok((200, body)) if body["ready"]==true && body["mode"]==mode)
    });
}

#[test]
fn shared_serve_rpc_explorer_and_bidirectional_p2p_are_durable() {
    let temp = TestDir::new();
    let a_data = temp.0.join("node-a");
    let b_data = temp.0.join("node-b");
    // Mine a few easy, valueless fixture blocks before starting any listeners. The keys
    // exist only in this test process and the chain is strictly Regtest.
    let miner = Wallet::generate(None, AddressType::Segwit, NET);
    let recipient = Wallet::generate(None, AddressType::Segwit, NET);
    let mut chain = Blockchain::init_canonical_genesis(NET);
    for _ in 0..4 { chain.mine_block(&miner.address).unwrap(); }
    let initial_height = chain.height();
    Storage::new(&a_data).save_chain(&chain).unwrap();
    Storage::new(&b_data).save_chain(&chain).unwrap();
    let first = chain.create_and_queue_tx(&miner, &recipient.address, 50_000, 3_000, true, 0, None).unwrap();
    let second = chain.create_and_queue_tx(&miner, &recipient.address, 70_000, 3_000, true, 0, None).unwrap();
    let (fixture_block, _) = chain.mine_block(&miner.address).unwrap();
    assert_eq!(fixture_block.transactions.len(), 3);

    let b = reserve_ports();
    let mut node_b = serve(&b_data, &b, None);
    ready(&mut node_b, b.web, "node");
    let a = reserve_ports();
    let mut node_a = serve(&a_data, &a, Some(b.p2p));
    ready(&mut node_a, a.web, "node");
    eventually("outbound Version did not register A as a peer on B", || {
        discover_peers(&b.p2p.to_string(), NET).is_ok_and(|peers| peers.contains(&a.p2p.to_string()))
    });
    assert_eq!(rpc(a.rpc, "getblockcount", json!([])), json!(initial_height));
    let (_, explorer) = http(a.web, "GET", "/api/status", None, false).unwrap();
    assert_eq!(explorer["height"], initial_height);

    // Explorer -> shared RPC and P2P (A -> B); exact retry is idempotent.
    let body = json!({"hex": first.to_bitcoin_hex()});
    for _ in 0..2 {
        let (http_status, submitted) = http(a.web, "POST", "/api/tx", Some(&body), false).unwrap();
        assert_eq!(http_status, 200, "{submitted}");
        assert_eq!(submitted["txid"], first.txid_hex());
        assert_eq!(submitted["status"], "queued");
        assert_eq!(submitted["relay_queued"], true);
    }
    assert_eq!(rpc(a.rpc, "getrawmempool", json!([])), json!([first.txid_hex()]));
    let (_, utxos) = http(a.web, "GET", &format!("/api/address/{}/utxo", miner.address), None, false).unwrap();
    for input in &first.inputs {
        assert!(utxos.as_array().unwrap().iter().any(|u| u["txid"] == hash_to_hex(&input.prev_txid) && u["vout"] == input.prev_vout && u["spendable"] == false), "pending input should not remain spendable");
    }
    eventually("first fixture transaction did not reach B", || fetch_peer_mempool(&b.p2p.to_string(), NET).is_ok_and(|m| m.iter().any(|tx| tx.txid() == first.txid())));

    // RPC -> shared Explorer and P2P (B -> A), proving reverse peer discovery.
    assert_eq!(rpc(b.rpc, "sendrawtransaction", json!([second.to_bitcoin_hex()])), second.txid_hex());
    eventually("second fixture transaction did not reach A", || fetch_peer_mempool(&a.p2p.to_string(), NET).is_ok_and(|m| m.iter().any(|tx| tx.txid() == second.txid())));
    for addr in [a.web, b.web] {
        let (_, status) = http(addr, "GET", "/api/status", None, false).unwrap();
        assert_eq!(status["mempool_count"], 2);
    }

    // A second process may not silently write a stale copy of this data directory.
    let other_ports = reserve_ports();
    let mut duplicate = Process(command(&a_data).arg("rpc").arg("--listen").arg(other_ports.rpc.to_string()).spawn().unwrap());
    assert!(!duplicate.exited(Duration::from_secs(8)).success());

    // GBT describes native IDs/header rules; test actual binary native block submission,
    // not just the legacy JSON block convenience encoding.
    let template = rpc(a.rpc, "getblocktemplate", json!([]));
    assert_eq!(template["header_bytes"], 88);
    assert_eq!(template["coinbase_height_bytes"], 8);
    assert_eq!(template["transactions"].as_array().unwrap().len(), 2);
    let mut wire = fixture_block.header.serialize_bytes().to_vec();
    wire.extend(bitcoin::consensus::serialize(&bitcoin::VarInt(fixture_block.transactions.len() as u64)));
    for tx in &fixture_block.transactions { wire.extend(hex::decode(tx.to_bitcoin_hex()).unwrap()); }
    assert!(rpc(a.rpc, "submitblock", json!([hex::encode(wire)])).is_null());
    eventually("fixture block did not reach B", || {
        http(b.web, "GET", "/api/status", None, false).is_ok_and(|(status, value)| status == 200 && value["best_hash"] == fixture_block.hash_hex() && value["mempool_count"] == 0)
    });
    assert_eq!(rpc(a.rpc, "getbestblockhash", json!([])), fixture_block.hash_hex());
    assert_eq!(rpc(b.rpc, "getrawmempool", json!([])), json!([]));

    // Stop B and restart it without peers on different ports. Verified persisted state
    // must contain the block, not be reconstructed by network synchronization.
    node_b.stop();
    let b_restart = reserve_ports();
    let mut restarted = serve(&b_data, &b_restart, None);
    ready(&mut restarted, b_restart.web, "node");
    assert_eq!(rpc(b_restart.rpc, "getbestblockhash", json!([])), fixture_block.hash_hex());
    restarted.stop();
    node_a.stop();
    let (loaded, cache_verified) = Storage::new(&b_data).load_chain_verified_with_cache_status().unwrap();
    assert!(cache_verified);
    assert_eq!(loaded.tip().unwrap().hash(), fixture_block.hash());

    // Standalone Explorer is explicitly read-only, not a second transaction writer.
    let ro = reserve_ports();
    let mut readonly = Process(command(&b_data).arg("explorer").arg("--listen").arg(ro.web.to_string()).spawn().unwrap());
    ready(&mut readonly, ro.web, "read_only");
    assert_eq!(http(ro.web, "POST", "/api/tx", Some(&body), false).unwrap().0, 503);
}

#[test]
fn occupied_p2p_listener_never_leaves_a_healthy_explorer() {
    let temp = TestDir::new();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ports = reserve_ports();
    ports.p2p = occupied.local_addr().unwrap();
    let mut process = serve(&temp.0, &ports, None);
    assert!(!process.exited(Duration::from_secs(8)).success());
    assert!(TcpStream::connect_timeout(&ports.web, Duration::from_millis(100)).is_err());
}

/// Opt-in process-level benchmark. Use two release builds produced from the same
/// toolchain; this deliberately exercises valid Regtest transactions through
/// both HTTP admission and actual node-to-node relay, not mock wire messages.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "manual local benchmark; COIN_BENCH_BASELINE and COIN_BENCH_CANDIDATE required"]
fn relay_e2e_benchmark() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const COUNT: usize = 64;
    fn rss(pid: u32, key: &str) -> u64 {
        std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
            .and_then(|status| status.lines().find(|line| line.starts_with(key))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())).unwrap_or(0)
    }
    fn percentile(values: &mut [f64], p: usize) -> f64 {
        values.sort_by(f64::total_cmp);
        values[(values.len() * p).div_ceil(100) - 1]
    }
    fn run(binary: &Path, dir: &Path, ports: &Listeners, peer: Option<SocketAddr>) -> Process {
        let mut command = Command::new(binary);
        command.args(["--network", "regtest", "--data-dir"]).arg(dir)
            .arg("serve").arg("--p2p-listen").arg(ports.p2p.to_string())
            .arg("--web-listen").arg(ports.web.to_string())
            .env_remove("THE_COIN_WALLET_PASSPHRASE").stdout(Stdio::null()).stderr(Stdio::inherit());
        if let Some(peer) = peer { command.arg("--peers").arg(peer.to_string()); }
        Process(command.spawn().unwrap())
    }
    fn status(addr: SocketAddr) -> Option<Value> {
        http(addr, "GET", "/api/status", None, false).ok().filter(|(status, _)| *status == 200).map(|(_, v)| v)
    }
    let baseline = PathBuf::from(std::env::var_os("COIN_BENCH_BASELINE").expect("COIN_BENCH_BASELINE missing"));
    let candidate = PathBuf::from(std::env::var_os("COIN_BENCH_CANDIDATE").expect("COIN_BENCH_CANDIDATE missing"));
    let temp = TestDir::new();
    let miner = Wallet::generate(None, AddressType::Segwit, NET);
    let receiver = Wallet::generate(None, AddressType::Segwit, NET);
    let mut fixtures = Blockchain::init_canonical_genesis(NET);
    for _ in 0..(COUNT + 2) {
        // Use historical fixture timestamps spaced at the target interval. A rapid real-time
        // mining loop would intentionally retarget repeatedly toward harder PoW and distort
        // setup time. Every synthetic block is still mined and validated under Regtest rules.
        let height = fixtures.height() + 1;
        let tip = fixtures.tip().unwrap();
        let timestamp = tip.header.timestamp + NET.params().target_block_time_secs + 2;
        let coinbase = the_coin::transaction::Transaction::new_coinbase(
            &miner.address, the_coin::constants::block_subsidy(height, NET.params().halving_interval),
            height, "local benchmark fixture", None, NET,
        ).unwrap();
        let mut block = the_coin::block::Block::new(height, tip.hash(), vec![coinbase], fixtures.next_bits(), timestamp);
        block.header.timestamp = timestamp;
        block.mine().unwrap();
        fixtures.append_block(block).unwrap();
    }
    let initial = fixtures.clone();
    let mut transactions = Vec::new();
    for i in 0..COUNT {
        let tx = fixtures.create_and_queue_tx(&miner, &receiver.address, 50_000 + i as u64, 3_000, true, 0, (i % 4 == 0).then(|| vec![b'F'; 64])).unwrap();
        transactions.push((tx.txid_hex(), json!({"hex": tx.to_bitcoin_hex()})));
    }
    println!("E2E_WORKLOAD {}", json!({"blocks":initial.height(),"transactions":COUNT,"mode":"loopback-regtest","memo_transactions":COUNT/4}));
    for trial in 0..3 {
        let versions = if trial % 2 == 0 { [("baseline", &baseline), ("candidate", &candidate)] }
            else { [("candidate", &candidate), ("baseline", &baseline)] };
        for (version, binary) in versions {
            let a_data = temp.0.join(format!("{trial}-{version}-a"));
            let b_data = temp.0.join(format!("{trial}-{version}-b"));
            Storage::new(&a_data).save_chain(&initial).unwrap();
            Storage::new(&b_data).save_chain(&initial).unwrap();
            let b = reserve_ports();
            let mut node_b = run(binary, &b_data, &b, None);
            eventually("benchmark B readiness", || status(b.web).is_some());
            let a = reserve_ports();
            let mut node_a = run(binary, &a_data, &a, Some(b.p2p));
            eventually("benchmark A readiness", || status(a.web).is_some());
            eventually("benchmark A outbound peer missing", || discover_peers(&a.p2p.to_string(), NET).is_ok_and(|peers| peers.contains(&b.p2p.to_string())));
            thread::sleep(Duration::from_millis(500));
            let a_pid = node_a.0.id();
            let b_pid = node_b.0.id();
            let idle_a = rss(a_pid, "VmRSS:");
            let idle_b = rss(b_pid, "VmRSS:");
            assert!(idle_a > 0 && idle_b > 0, "RSS unavailable");
            let done = AtomicBool::new(false);
            let (elapsed, mut acks, peak) = thread::scope(|scope| {
                let sampler = scope.spawn(|| {
                    let mut highest = (idle_a, idle_b, idle_a + idle_b);
                    while !done.load(Ordering::Acquire) {
                        let (a, b) = (rss(a_pid, "VmRSS:"), rss(b_pid, "VmRSS:"));
                        highest = (highest.0.max(a), highest.1.max(b), highest.2.max(a + b));
                        thread::sleep(Duration::from_millis(10));
                    }
                    highest
                });
                let start = Instant::now();
                // Ensure the sampler always stops even if a fixture fails midway.
                let result = std::panic::catch_unwind(|| {
                    let mut acks = Vec::new();
                    for (id, body) in &transactions {
                        let at = Instant::now();
                        let (code, response) = http(a.web, "POST", "/api/tx", Some(body), false).unwrap();
                        assert_eq!(code, 200, "{version}: {response}");
                        assert_eq!(response["txid"], *id);
                        if version == "candidate" { assert_eq!(response["relay_queued"], true); }
                        acks.push(at.elapsed().as_secs_f64()*1000.0);
                    }
                    eventually("benchmark B did not receive all fixture transactions", || status(b.web).is_some_and(|s| s["mempool_count"] == COUNT));
                    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                    // Assert content parity, not merely counts.
                    let actual: std::collections::HashSet<_> = fetch_peer_mempool(&b.p2p.to_string(), NET).unwrap().iter().map(|t| t.txid_hex()).collect();
                    let expected: std::collections::HashSet<_> = transactions.iter().map(|(id,_)| id.clone()).collect();
                    assert_eq!(actual, expected);
                    (elapsed, acks)
                });
                done.store(true, Ordering::Release);
                let peak = sampler.join().unwrap();
                let (elapsed, acks) = match result { Ok(value) => value, Err(panic) => std::panic::resume_unwind(panic) };
                (elapsed, acks, peak)
            });
            let a_hwm = rss(a_pid, "VmHWM:");
            let b_hwm = rss(b_pid, "VmHWM:");
            let p50 = percentile(&mut acks, 50);
            let p95 = percentile(&mut acks, 95);
            println!("E2E_RESULT {}", json!({"trial":trial+1,"variant":version,"propagated":COUNT,
                "elapsed_ms":elapsed,"tx_per_sec":COUNT as f64/(elapsed/1000.0),"ack_p50_ms":p50,"ack_p95_ms":p95,
                "idle_a_kib":idle_a,"idle_b_kib":idle_b,"sample_peak_a_kib":peak.0,"sample_peak_b_kib":peak.1,
                "sample_peak_total_kib":peak.2,"hwm_a_kib":a_hwm,"hwm_b_kib":b_hwm}));
            node_a.stop();
            node_b.stop();
        }
    }
}
