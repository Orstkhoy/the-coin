//! Bitcoin Core-compatible HTTP JSON-RPC server (`std::net::TcpListener`, zero external HTTP deps).
//!
//! Supported methods:
//! - `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblock`
//! - `getmempoolinfo`, `getrawmempool`
//! - `getbalance`, `getnewaddress`, `sendtoaddress`, `generatetoaddress`
//! - `getmerkleproof`, `validateaddress`

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

const MAX_RPC_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_RPC: usize = 32;

struct RpcConnGuard(Arc<AtomicUsize>);
impl Drop for RpcConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

use crate::constants::{format_coins, parse_coins, UNITS_PER_COIN};
use crate::crypto::{decode_address, hash_to_hex, AddressType, DecodedAddress};
use crate::difficulty::difficulty_ratio;
use crate::ledger::networks::{
    address_from_bitcoin_script, bitcoin_script_from_address, currency_spec_json,
    to_bitcoin_network,
};
use crate::ledger::psbt_signer::{
    combine_psbts, decode_psbt_json, finalize_psbt, parse_psbt_any, sign_psbt_with_raw_key,
};
use crate::script::Script;
use crate::storage::Storage;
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
    println!("[RPC] The Coin JSON-RPC server listening on http://{listen_addr}");
    println!("[RPC] Example: curl -X POST http://{listen_addr} -d '{{\"method\":\"getblockchaininfo\",\"params\":[]}}'");

    let active = Arc::new(AtomicUsize::new(0));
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
        thread::spawn(move || {
            let _guard = guard;
            handle_http_connection(&mut stream, &st, pp.as_deref());
        });
    }
    Ok(())
}

fn handle_http_connection(stream: &mut TcpStream, storage: &Storage, passphrase: Option<&str>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];

    // Read until we have the complete HTTP headers (\r\n\r\n).
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 65536 {
                    return;
                }
            }
        }
    };

    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in headers_str.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("content-length:") {
            content_length = val.trim().parse().unwrap_or(0);
        } else if lower.starts_with("expect:") && lower.contains("100-continue") {
            expect_continue = true;
        }
    }

    if content_length > MAX_RPC_BODY_BYTES {
        let msg = r#"{"result":null,"error":{"code":-32600,"message":"RPC payload exceeds 4 MiB limit"},"id":null}"#;
        let resp = format!(
            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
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

    let body_slice = &raw[header_end..raw.len().min(header_end + content_length)];
    let body = String::from_utf8_lossy(body_slice).trim().to_string();

    let response = match serde_json::from_str::<RpcRequest>(&body) {
        Ok(rpc_req) => {
            let id = rpc_req.id.clone();
            match dispatch_rpc(&rpc_req.method, &rpc_req.params, storage, passphrase) {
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
    match method {
        "getblockchaininfo" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            Ok(json!(chain.height()))
        }
        "getbestblockhash" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let tip = chain.tip().map_err(|e| e.to_string())?;
            Ok(json!(tip.hash_hex()))
        }
        "getblock" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let key = params
                .first()
                .ok_or("missing block hash or height parameter")?;
            let block = if let Some(h) = key.as_u64() {
                chain.blocks.get(h as usize)
            } else if let Some(hash_str) = key.as_str() {
                chain.blocks.iter().find(|b| b.hash_hex() == hash_str)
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
        "getmempoolinfo" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            Ok(json!({
                "size": chain.mempool.len(),
                "bytes": chain.mempool.total_bytes(),
            }))
        }
        "getrawmempool" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let ids: Vec<String> = chain
                .mempool
                .transactions()
                .iter()
                .map(|t| t.txid_hex())
                .collect();
            Ok(json!(ids))
        }
        "getbalance" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let target = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing address or label parameter")?;
            let addr = wallets
                .resolve(target)
                .map(|w| w.address.clone())
                .unwrap_or_else(|| target.to_string());
            let total = chain
                .utxo_set
                .balance_of(&addr, chain.network)
                .map_err(|e| e.to_string())?;
            let spendable = chain
                .utxo_set
                .spendable_balance_of(&addr, chain.network, chain.height() + 1)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "address": addr,
                "total_units": total,
                "spendable_units": spendable,
                "formatted": format_coins(total),
            }))
        }
        "getnewaddress" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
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
                .create_and_queue_tx(
                    sender,
                    &recipient,
                    parse_coins(amount_str)?,
                    parse_coins(fee_str)?,
                    true,
                    0,
                    None,
                )
                .map_err(|e| e.to_string())?;
            storage.save_chain(&chain).map_err(|e| e.to_string())?;
            Ok(json!({ "txid": tx.txid_hex(), "vsize": tx.vsize() }))
        }
        "generatetoaddress" => {
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let wallets = storage.load_wallets(passphrase).map_err(|e| e.to_string())?;
            let nblocks = params
                .first()
                .and_then(|v| v.as_u64())
                .ok_or("params: [nblocks, address]")?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let spec = currency_spec_json(chain.network);
            Ok(json!({
                "version": crate::constants::PROTOCOL_VERSION,
                "subversion": "/TheCoin:0.5.1(LedgerHQ-PSBT)/",
                "protocolversion": crate::constants::PROTOCOL_VERSION,
                "chain": format!("{:?}", chain.network).to_lowercase(),
                "currency_spec": spec,
            }))
        }
        "getcurrencyspec" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            Ok(currency_spec_json(chain.network))
        }
        "estimatesmartfee" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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

            let mut found: Option<(Transaction, Option<u64>, Option<String>)> = None;
            for b in &chain.blocks {
                if let Some(tx) = b.transactions.iter().find(|t| t.txid_hex() == txid_hex) {
                    found = Some((tx.clone(), Some(b.height), Some(b.hash_hex())));
                    break;
                }
            }
            if found.is_none() {
                for entry in chain.mempool.entries.values() {
                    if entry.tx.txid_hex() == txid_hex {
                        found = Some((entry.tx.clone(), None, None));
                        break;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing raw tx hex parameter")?;
            let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
            Ok(tx_to_rpc_json(&tx, chain.network, None, 0, raw_hex.to_string()))
        }
        "sendrawtransaction" => {
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing raw signed transaction hex parameter")?;
            let tx = Transaction::from_bitcoin_hex(raw_hex).map_err(|e| e.to_string())?;
            let txid = tx.txid_hex();
            chain.add_to_mempool(tx).map_err(|e| e.to_string())?;
            storage.save_chain(&chain).map_err(|e| e.to_string())?;
            Ok(json!(txid))
        }
        "listunspent" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
                let spendable = !entry.is_coinbase || (tip_h + 1).saturating_sub(entry.height) >= maturity;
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
                    "spendable": spendable,
                }));
            }
            Ok(json!(list))
        }
        "scantxoutset" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            // Accepts ["start", ["addr1", "wpkh(...)", ...]] or [["addr1", ...]]
            let targets_val = params
                .get(1)
                .or_else(|| params.first())
                .and_then(|v| v.as_array())
                .ok_or("params: [\"start\", [address_or_descriptor...]]")?;
            let mut scripts = Vec::new();
            for t in targets_val {
                if let Some(s) = t.as_str() {
                    let clean = s.strip_prefix("addr(").and_then(|r| r.strip_suffix(')')).unwrap_or(s);
                    if let Ok(sc) = Script::from_address(clean, chain.network) {
                        scripts.push((clean.to_string(), sc));
                    }
                }
            }
            let mut total_units = 0u64;
            let mut unspents = Vec::new();
            for (op, entry) in &chain.utxo_set.utxos {
                if let Some((addr, _)) = scripts.iter().find(|(_, sc)| sc == &entry.output.script_pubkey) {
                    total_units = total_units.saturating_add(entry.output.value);
                    unspents.push(json!({
                        "txid": hash_to_hex(&op.txid),
                        "vout": op.vout,
                        "address": addr,
                        "scriptPubKey": hex::encode(entry.output.script_pubkey.to_bitcoin_script().as_bytes()),
                        "amount": entry.output.value as f64 / UNITS_PER_COIN as f64,
                        "amount_units": entry.output.value,
                        "height": entry.height,
                    }));
                }
            }
            Ok(json!({
                "success": true,
                "height": chain.height(),
                "total_amount": total_units as f64 / UNITS_PER_COIN as f64,
                "total_units": total_units,
                "unspents": unspents,
            }))
        }
        "getaddressinfo" => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let desc_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or("missing descriptor parameter")?;
            let (start, end) = match params.get(1) {
                Some(Value::Array(arr)) if arr.len() == 2 => (
                    arr[0].as_u64().unwrap_or(0) as u32,
                    arr[1].as_u64().unwrap_or(0) as u32,
                ),
                Some(Value::Number(n)) => {
                    let idx = n.as_u64().unwrap_or(0) as u32;
                    (idx, idx)
                }
                _ => (0, 0),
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let ins_arr = params
                .first()
                .and_then(|v| v.as_array())
                .ok_or("params: [inputs, outputs, locktime?]")?;
            let outs_obj = params
                .get(1)
                .and_then(|v| v.as_object())
                .ok_or("missing outputs object { address: amount_coin_or_str }")?;
            let locktime = params.get(2).and_then(|v| v.as_u64()).unwrap_or(0) as u32;

            let mut tx_ins = Vec::new();
            let mut witness_utxos = Vec::new();
            for item in ins_arr {
                let txid_hex = item
                    .get("txid")
                    .and_then(|v| v.as_str())
                    .ok_or("input missing txid")?;
                let vout = item
                    .get("vout")
                    .and_then(|v| v.as_u64())
                    .ok_or("input missing vout")? as u32;
                let seq = item
                    .get("sequence")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0xffff_fffd) as u32;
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
                let units = if let Some(s) = amt_val.as_str() {
                    parse_coins(s)?
                } else if let Some(f) = amt_val.as_f64() {
                    (f * UNITS_PER_COIN as f64).round() as u64
                } else if let Some(u) = amt_val.as_u64() {
                    u
                } else {
                    return Err("invalid output amount".into());
                };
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
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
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
            let mut psbt = parse_psbt_any(psbt_str)?;
            let mut sigs_added = 0usize;
            if sign {
                if let Some(ref phrase) = wallets.hd_mnemonic {
                    let seed = crate::hd_wallet::mnemonic_to_seed(phrase, "")
                        .map_err(|e| e.to_string())?;
                    let net = storage.load_chain().map(|c| c.network).unwrap_or_default();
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
