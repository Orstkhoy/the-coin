//! Opt-in release qualification on a valid, synthetic historical Regtest chain.
//! No production peers, keys, funds, or network activity beyond loopback.
//! `COIN_COMPAT_NODE=/path/to/verified-v0.8.5-node cargo test --release --test long_history_qualification -- --ignored --nocapture`
#![cfg(target_os = "linux")]
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use the_coin::block::Block;
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, Network};
use the_coin::crypto::{AddressType, hash_to_hex, sha256};
use the_coin::merkle::compute_witness_commitment;
use the_coin::network::{discover_peers, fetch_peer_mempool};
use the_coin::script::Script;
use the_coin::storage::Storage;
use the_coin::transaction::{Transaction, TxInput, TxOutput, SEQUENCE_FINAL};
use the_coin::wallet::Wallet;

const NET: Network = Network::Regtest;
const HEIGHT: u64 = 20_000;
const PREFIX: u64 = 15_000;
const PAYMENTS: usize = 64;
const FANOUT_TXS: u64 = 200;
const FANOUT_OUTPUTS: usize = 64;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("the-coin-release-history-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

struct Process(Child);
impl Process {
    fn stop(&mut self) { if self.0.try_wait().unwrap().is_none() { let _ = self.0.kill(); } let _ = self.0.wait(); }
    fn assert_alive(&mut self) { assert!(self.0.try_wait().unwrap().is_none(), "fixture node exited"); }
}
impl Drop for Process { fn drop(&mut self) { self.stop(); } }
struct Ports { p2p: SocketAddr, web: SocketAddr, rpc: SocketAddr }
fn reserve_ports() -> Ports {
    let bound: Vec<_> = (0..3).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    Ports { p2p: bound[0].local_addr().unwrap(), web: bound[1].local_addr().unwrap(), rpc: bound[2].local_addr().unwrap() }
}
fn serve(dir: &Path, ports: &Ports, peer: Option<SocketAddr>) -> Process {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_the-coin"));
    cmd.args(["--network", "regtest", "--data-dir"]).arg(dir).args(["serve", "--p2p-listen"]).arg(ports.p2p.to_string())
        .arg("--web-listen").arg(ports.web.to_string()).arg("--rpc-listen").arg(ports.rpc.to_string())
        .arg("--advertise").arg(ports.p2p.to_string()).env("THE_COIN_RPC_USER", "history-fixture")
        .env("THE_COIN_RPC_PASSWORD", "disposable-fixture-only").env_remove("THE_COIN_WALLET_PASSPHRASE")
        .stdout(Stdio::null()).stderr(Stdio::inherit());
    if let Some(peer) = peer { cmd.arg("--peers").arg(peer.to_string()); }
    Process(cmd.spawn().unwrap())
}
fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>, auth: bool) -> Result<(u16, Value), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let auth = if auth { format!("Authorization: Basic {}\r\n", BASE64.encode("history-fixture:disposable-fixture-only")) } else { String::new() };
    stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).map_err(|e| e.to_string())?;
    let mut reply = String::new(); stream.read_to_string(&mut reply).map_err(|e| e.to_string())?;
    let (headers, body) = reply.split_once("\r\n\r\n").ok_or("bad HTTP reply")?;
    let status = headers.split_whitespace().nth(1).ok_or("missing status")?.parse().map_err(|_| "bad status")?;
    let value = serde_json::from_str(body).map_err(|e| format!("bad response JSON: {e}"))?;
    Ok((status, value))
}
fn rpc(addr: SocketAddr, method: &str, params: Value) -> Option<Value> {
    let request = json!({"jsonrpc":"1.0","id":"history","method":method,"params":params});
    let (status, reply) = http(addr, "POST", "/", Some(&request), true).ok()?;
    if status != 200 || !reply["error"].is_null() { return None; }
    Some(reply["result"].clone())
}
fn wait_for(timeout: Duration, label: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now()+timeout;
    while !check() { assert!(Instant::now()<deadline, "timed out: {label}"); thread::sleep(Duration::from_millis(150)); }
}
fn ready(p: &mut Process, ports: &Ports) {
    wait_for(Duration::from_secs(15), "health", || { p.assert_alive(); matches!(http(ports.web,"GET","/api/health",None,false), Ok((200,v)) if v["ready"]==true) });
}
fn rss(pid: u32, key: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| s.lines().find(|line| line.starts_with(key))
        .and_then(|line| line.split_whitespace().nth(1)).and_then(|n| n.parse().ok())).unwrap_or(0)
}
fn millis(since: Instant) -> f64 { since.elapsed().as_secs_f64()*1000.0 }
fn block_for(chain: &Blockchain, miner: &Wallet, txs: Vec<Transaction>, fees: u64, timestamp: u64) -> Block {
    let h = chain.height()+1;
    let reward = block_subsidy(h, NET.params().halving_interval)+fees;
    let with_witness = txs.iter().any(Transaction::has_witness);
    let mut all = vec![Transaction::new_coinbase(&miner.address,reward,h,"history fixture",with_witness.then_some([0u8;32]),NET).unwrap()];
    all.extend(txs);
    if with_witness { let commitment=compute_witness_commitment(&all); all[0]=Transaction::new_coinbase(&miner.address,reward,h,"history fixture",Some(commitment),NET).unwrap(); }
    let mut block=Block::new(h,chain.tip().unwrap().hash(),all,chain.next_bits(),timestamp);
    block.header.timestamp=timestamp; block.mine().unwrap(); block
}

#[test]
#[ignore = "manual release qualification: 20k local valid Regtest blocks, 12,800 fanout outputs, actual loopback catchup/relay/restart; Linux only"]
fn long_history_catchup_relay_confirm_restart() {
    let compat=PathBuf::from(std::env::var_os("COIN_COMPAT_NODE").expect("COIN_COMPAT_NODE must name the verified public Linux x64 v0.8.5 executable"));
    let compat_sha=hash_to_hex(&sha256(&std::fs::read(&compat).unwrap()));
    assert_eq!(compat_sha,"a3b6a4f4493c812dde4ae0b69b60482769b690cd36c26ebb92d34a6fd387cfa3","unexpected compatibility executable");
    let root=Scratch::new(); let a_dir=root.0.join("node-a"); let b_dir=root.0.join("node-b");
    let miner=Wallet::generate(None,AddressType::Segwit,NET);
    let recipient=Wallet::generate(None,AddressType::Segwit,NET);
    let mut chain=Blockchain::init_canonical_genesis(NET);
    let setup=Instant::now();
    // 12s historical increments avoid future timestamps and do not bypass PoW. The
    // first 200 ordinary fanout transactions consume distinct matured coinbases.
    for h in 1..=HEIGHT {
        let timestamp=chain.tip().unwrap().header.timestamp+NET.params().target_block_time_secs+2;
        let (txs,fees)=if h%5==0 && h/5<=FANOUT_TXS {
            let funding=&chain.blocks[(h/5) as usize].transactions[0];
            let prev=funding.outputs[0].clone();
            const FEE:u64=5000;
            let each=(prev.value-FEE)/FANOUT_OUTPUTS as u64;
            assert!(each>=546);
            let out=TxOutput::to_address(each,&recipient.address,NET).unwrap();
            let mut tx=Transaction{version:2,inputs:vec![TxInput{prev_txid:funding.txid(),prev_vout:0,script_sig:Script::default(),sequence:SEQUENCE_FINAL,witness:vec![]}],outputs:vec![out;FANOUT_OUTPUTS],lock_time:0};
            tx.sign_input(0,&prev,&miner).unwrap();
            let fee=chain.utxo_set.validate_transaction(&tx,h,NET).unwrap();
            (vec![tx],fee)
        } else {(Vec::new(),0)};
        let block=block_for(&chain,&miner,txs,fees,timestamp);
        chain.append_block(block).unwrap();
        if h==PREFIX { Storage::new(&b_dir).save_chain(&chain).unwrap(); }
    }
    assert_eq!(chain.height(),HEIGHT);
    assert!(chain.utxo_set.len()>=12_800);
    assert!(chain.utxo_set==Blockchain::verify_blocks(&chain.blocks,NET).unwrap(),"fixture replay UTXO mismatch");
    let initial_tip=chain.tip().unwrap().hash_hex();
    let initial_utxos=chain.utxo_set.len();
    Storage::new(&a_dir).save_chain(&chain).unwrap();
    let a_bytes=std::fs::metadata(a_dir.join("chain.redb")).unwrap().len();
    let b_prefix_bytes=std::fs::metadata(b_dir.join("chain.redb")).unwrap().len();
    println!("LONG_HISTORY_FIXTURE {}",json!({"height":HEIGHT,"prefix_height":PREFIX,"fanout_transactions":FANOUT_TXS,"fanout_outputs":FANOUT_TXS*FANOUT_OUTPUTS as u64,"utxos":initial_utxos,"a_db_bytes":a_bytes,"b_prefix_db_bytes":b_prefix_bytes,"setup_ms":millis(setup),"tip":initial_tip}));
    let mut pending=Vec::new();
    for i in 0..PAYMENTS {pending.push(chain.create_and_queue_tx(&miner,&recipient.address,50_000+i as u64,3000,true,0,(i%4==0).then(||vec![b'F';64])).unwrap());}
    let expected_ids:HashSet<_>=pending.iter().map(Transaction::txid).collect();
    let fees=chain.mempool.entries.values().map(|e|e.fee).sum();
    let confirmed=block_for(&chain,&miner,pending.clone(),fees,chain.tip().unwrap().header.timestamp+12);
    chain.append_block(confirmed.clone()).unwrap();
    let confirmed_hash=confirmed.hash_hex();
    let a_ports=reserve_ports(); let mut a=serve(&a_dir,&a_ports,None); ready(&mut a,&a_ports);
    assert_eq!(rpc(a_ports.rpc,"getbestblockhash",json!([])),Some(json!(initial_tip)));
    let catchup_started=Instant::now(); let b_ports=reserve_ports(); let mut b=serve(&b_dir,&b_ports,Some(a_ports.p2p));
    let pids=(a.0.id(),b.0.id()); let stop=AtomicBool::new(false);
    let metrics=thread::scope(|scope| {
        let sampler=scope.spawn(||{let mut peak=0;while !stop.load(Ordering::Acquire){peak=peak.max(rss(pids.0,"VmRSS:")+rss(pids.1,"VmRSS:"));thread::sleep(Duration::from_millis(10));}peak});
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            ready(&mut b,&b_ports);
            wait_for(Duration::from_secs(120),"5,000-block catch-up",||{b.assert_alive();rpc(b_ports.rpc,"getbestblockhash",json!([]))==Some(json!(initial_tip))});
            let catchup_ms=millis(catchup_started); let catchup_hwm=(rss(pids.0,"VmHWM:"),rss(pids.1,"VmHWM:"));
            wait_for(Duration::from_secs(15),"reverse discovery",||discover_peers(&a_ports.p2p.to_string(),NET).is_ok_and(|peers| peers.contains(&b_ports.p2p.to_string())));
            let steady_rss=rss(pids.0,"VmRSS:")+rss(pids.1,"VmRSS:");
            let relay_started=Instant::now();let mut admission_ms=Vec::new();
            for tx in &pending {let start=Instant::now();let (code,body)=http(a_ports.web,"POST","/api/tx",Some(&json!({"hex":tx.to_bitcoin_hex()})),false).unwrap();assert_eq!(code,200,"{body}");assert_eq!(body["txid"],tx.txid_hex());assert_eq!(body["relay_queued"],true);admission_ms.push(millis(start));}
            wait_for(Duration::from_secs(30),"all exact pending txs on lagged peer",||fetch_peer_mempool(&b_ports.p2p.to_string(),NET).is_ok_and(|pool|pool.iter().map(Transaction::txid).collect::<HashSet<_>>()==expected_ids));
            let relay_ms=millis(relay_started); admission_ms.sort_by(f64::total_cmp); let p95=admission_ms[(PAYMENTS*95).div_ceil(100)-1];
            let mut binary=confirmed.header.serialize_bytes().to_vec();binary.extend(bitcoin::consensus::serialize(&bitcoin::VarInt(confirmed.transactions.len() as u64)));for tx in &confirmed.transactions {binary.extend(hex::decode(tx.to_bitcoin_hex()).unwrap());}
            let confirm_started=Instant::now();assert_eq!(rpc(a_ports.rpc,"submitblock",json!([hex::encode(binary)])),Some(Value::Null));
            wait_for(Duration::from_secs(30),"confirmed long-history tip",||rpc(b_ports.rpc,"getbestblockhash",json!([]))==Some(json!(confirmed_hash))&&rpc(b_ports.rpc,"getrawmempool",json!([]))==Some(json!([])));
            json!({"catchup_ms":catchup_ms,"catchup_a_hwm_kib":catchup_hwm.0,"catchup_b_hwm_kib":catchup_hwm.1,"steady_combined_rss_kib":steady_rss,"relay_ms":relay_ms,"relay_tx_per_sec":PAYMENTS as f64/(relay_ms/1000.0),"admission_p95_ms":p95,"confirmed_propagation_ms":millis(confirm_started)})
        })); stop.store(true,Ordering::Release);let peak=sampler.join().unwrap();let mut metrics=match result{Ok(m)=>m,Err(p)=>std::panic::resume_unwind(p)};metrics["sampled_combined_peak_rss_kib"]=json!(peak);metrics
    });
    b.stop();a.stop();
    let restart=Instant::now();
    let (loaded, cache_ok)=Storage::new(&b_dir).load_chain_verified_with_cache_status().unwrap();
    assert!(cache_ok);assert!(loaded.blocks==chain.blocks,"restarted peer history mismatch");assert!(loaded.utxo_set==chain.utxo_set,"restarted peer UTXO mismatch");assert_eq!(loaded.total_chainwork(),chain.total_chainwork());assert!(loaded.mempool.is_empty());
    let verify_ms=millis(restart);
    let restart_ports=reserve_ports();let restart_at=Instant::now();let mut restarted=serve(&b_dir,&restart_ports,None);ready(&mut restarted,&restart_ports);assert_eq!(rpc(restart_ports.rpc,"getbestblockhash",json!([])),Some(json!(confirmed_hash)));let restart_ms=millis(restart_at);restarted.stop();
    // The original public binary replays the *same* exact candidate-produced DB. Its
    // old verify command does not actually compare cache rows; count only replay success.
    let old_replay_at=Instant::now();let old=Command::new(&compat).args(["--network","regtest","--data-dir"]).arg(&b_dir).arg("verify").output().unwrap();
    assert!(old.status.success(),"v0.8.5 rejects candidate-produced Regtest history: {}",String::from_utf8_lossy(&old.stderr));
    println!("LONG_HISTORY_RESULT {}",json!({"height":HEIGHT+1,"missing_blocks_recovered":HEIGHT-PREFIX,"verified_cache":true,"pending_transactions_relayed_and_confirmed":PAYMENTS,"verified_restart":true,"full_replay_and_cache_verify_ms":verify_ms,"isolated_node_restart_ms":restart_ms,"old_v085_replay_accepted":true,"old_v085_sha256":compat_sha,"old_v085_replay_ms":millis(old_replay_at),"measurements":metrics}));
}
