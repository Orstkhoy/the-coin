//! Offline relay transport benchmark; only synthetic payloads and loopback mock peers.
//! Run: cargo test --release --test relay_benchmark -- --ignored --nocapture
//! This exercises relay fan-out, not consensus admission or mining.
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}},
    thread, time::{Duration, Instant},
};
use the_coin::{blockchain::Blockchain, constants::Network, network::{
    relay_channel, run_node_with_state_and_relay, send_message, P2pMessage, RelayHandle,
}, storage::Storage, block::Block};
const NET: Network = Network::Regtest;

fn current_rss_kib() -> usize {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines()
        .find_map(|l| l.strip_prefix("VmRSS:").and_then(|s| s.split_whitespace().next()?.parse().ok())))
        .unwrap_or(0)
}

fn fake_peer(mut stream: TcpStream, tip: &P2pMessage, count: &AtomicUsize, gate: &AtomicBool) {
    stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let mut header = [0u8; 8];
    if stream.read_exact(&mut header).is_err() { return; }
    let len = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    assert!(len <= 16*1024*1024);
    let mut initial = [0u8; 32];
    let take = len.min(initial.len());
    if stream.read_exact(&mut initial[..take]).is_err() { return; }
    let mut remaining = len-take;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        if stream.read_exact(&mut chunk[..n]).is_err() { return; }
        remaining -= n;
    }
    let prefix = String::from_utf8_lossy(&initial[..take]);
    let response = if prefix.starts_with("{\"NewBlock\"") {
        while !gate.load(Ordering::Acquire) { thread::sleep(Duration::from_millis(2)); }
        count.fetch_add(1, Ordering::Release);
        P2pMessage::Ack("block accepted".into())
    } else if prefix == "\"GetAddr\"" {
        P2pMessage::Addr(vec![])
    } else if prefix == "\"GetTip\"" {
        tip.clone()
    } else if prefix == "\"GetMempool\"" {
        P2pMessage::Mempool(vec![])
    } else if prefix.starts_with("{\"Version\"") {
        P2pMessage::VerAck
    } else {
        P2pMessage::Ack("mock peer".into())
    };
    let _ = send_message(&mut stream, &response, NET);
}

fn offer(handle: &RelayHandle, block: &Block) -> bool {
    handle.relay_block(block)
}
fn wait_for(count: &AtomicUsize, n: usize, timeout: Duration) {
    let now = Instant::now();
    while count.load(Ordering::Acquire) < n {
        assert!(now.elapsed() < timeout, "expected {n} mock deliveries, got {}", count.load(Ordering::Acquire));
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[ignore = "explicit offline relay performance benchmark"]
fn relay_fanout_benchmark() {
    let root = std::env::temp_dir().join(format!("coin-relay-bench-{}", std::process::id()));
    let storage = Storage::new(&root);
    let chain = Blockchain::init_canonical_genesis(NET);
    storage.save_chain(&chain).unwrap();
    let tip = Arc::new(P2pMessage::Tip {
        height: chain.height(),
        hash_hex: chain.tip().unwrap().hash_hex(),
        chainwork_hex: chain.total_chainwork().to_hex(),
    });
    let count = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(AtomicBool::new(true));
    let mut peers = Vec::new();
    const PEERS: usize = 4;
    for _ in 0..PEERS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        peers.push(listener.local_addr().unwrap().to_string());
        let (counter, tip, gate) = (count.clone(), tip.clone(), gate.clone());
        thread::spawn(move || {
            for client in listener.incoming() {
                if let Ok(stream) = client { fake_peer(stream, &tip, &counter, &gate); }
            }
        });
    }
    let local = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let (handle, receiver) = relay_channel();
    let (thread_handle, state, small) = (handle.clone(), Arc::new(Mutex::new(chain.clone())), chain.blocks[0].clone());
    let bind = local.clone();
    thread::spawn(move || { run_node_with_state_and_relay(&bind, peers, storage, state, thread_handle, receiver).unwrap() });
    let start = Instant::now();
    while TcpStream::connect(&local).is_err() {
        assert!(start.elapsed() < Duration::from_secs(15)); thread::sleep(Duration::from_millis(5));
    }
    // Allow ordinary initial peer discovery to finish in both versions before timing.
    thread::sleep(Duration::from_millis(150));
    // Warm up exactly one frame.
    assert!(offer(&handle, &small));
    wait_for(&count, PEERS, Duration::from_secs(10));
    let start = Instant::now();
    const SMALL: usize = 150;
    for i in 0..SMALL {
        // Use the same producer cadence in both builds: don't fill queue for throughput sample.
        assert!(offer(&handle, &small));
        wait_for(&count, (i+2)*PEERS, Duration::from_secs(10));
    }
    println!("small: jobs={} deliveries={} elapsed_ms={} jobs_per_second={:.1} rss_kib={}",
        SMALL, SMALL*PEERS, start.elapsed().as_millis(), SMALL as f64/start.elapsed().as_secs_f64(), current_rss_kib());

    // Large synthetic block frames; copies of a public genesis transaction are transport
    // fixtures, deliberately not submitted to any resolving/accepting blockchain node.
    let mut large = small.clone();
    let tx = small.transactions[0].clone();
    large.transactions = vec![tx; 4800];
    let frame_bytes = serde_json::to_vec(&P2pMessage::NewBlock(large.clone())).unwrap().len();
    assert!(frame_bytes > 1_000_000 && frame_bytes < 16*1024*1024);
    // Fixed-size equal work in both versions: six 4.46 MB jobs, each delivered to all peers.
    const EQUAL_LARGE: usize = 6;
    let stable = count.load(Ordering::Acquire);
    let equal_start = Instant::now();
    for _ in 0..EQUAL_LARGE { assert!(offer(&handle, &large)); }
    wait_for(&count, stable + EQUAL_LARGE*PEERS, Duration::from_secs(30));
    println!("equal_large: jobs={} deliveries={} bytes={} elapsed_ms={} mbytes_per_second={:.1}",
        EQUAL_LARGE, EQUAL_LARGE*PEERS, frame_bytes*EQUAL_LARGE*PEERS, equal_start.elapsed().as_millis(),
        (frame_bytes*EQUAL_LARGE*PEERS) as f64/1e6/equal_start.elapsed().as_secs_f64());
    // Isolate saturation sample after earlier payloads and fan-out have drained.
    thread::sleep(Duration::from_millis(50));
    let stable = count.load(Ordering::Acquire);
    let baseline_rss = current_rss_kib();
    let peak = Arc::new(AtomicUsize::new(baseline_rss));
    let done = Arc::new(AtomicBool::new(false));
    let (sample_peak, sample_done) = (peak.clone(), done.clone());
    let sampler = thread::spawn(move || {
        while !sample_done.load(Ordering::Acquire) {
            sample_peak.fetch_max(current_rss_kib(), Ordering::Relaxed);
            thread::sleep(Duration::from_millis(2));
        }
    });
    gate.store(false, Ordering::Release);
    // Saturation is intentional, local-only, bounded; cap duration below sender I/O deadline.
    let mut accepted = 0usize;
    let fill_start = Instant::now();
    for _ in 0..70 {
        if offer(&handle, &large) { accepted += 1; }
        else { break; }
        if fill_start.elapsed() > Duration::from_millis(1200) { break; }
    }
    let filled_rss = current_rss_kib();
    let fill_ms = fill_start.elapsed().as_millis();
    gate.store(true, Ordering::Release);
    let drain_start = Instant::now();
    wait_for(&count, stable + accepted*PEERS, Duration::from_secs(90));
    let drain_ms = drain_start.elapsed().as_millis();
    done.store(true, Ordering::Release);
    sampler.join().unwrap();
    let after_drain = count.load(Ordering::Acquire);
    assert!(offer(&handle, &large), "queue must recover after draining");
    wait_for(&count, after_drain + PEERS, Duration::from_secs(10));
    println!("large: frame_bytes={frame_bytes} admitted_before_backpressure={accepted} fill_ms={fill_ms} drain_ms={drain_ms} rss_before_kib={baseline_rss} rss_filled_kib={filled_rss} rss_peak_kib={} rss_after_drain_kib={} recovery_deliveries={}",
        peak.load(Ordering::Relaxed), current_rss_kib(), PEERS);
}
