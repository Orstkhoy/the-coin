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

use crate::constants::{format_coins, parse_coins};
use crate::crypto::{decode_address, hash_to_hex, AddressType, DecodedAddress};
use crate::difficulty::difficulty_ratio;
use crate::storage::Storage;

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

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        handle_http_connection(&mut stream, &storage, passphrase.as_deref());
    }
    Ok(())
}

fn handle_http_connection(stream: &mut TcpStream, storage: &Storage, passphrase: Option<&str>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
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
                        DecodedAddress::P2wpkh(_) => "p2wpkh (segwit v0)",
                        DecodedAddress::P2tr(_) => "p2tr (taproot v1)",
                    };
                    Ok(json!({ "isvalid": true, "address": addr, "type": kind }))
                }
                Err(e) => Ok(json!({ "isvalid": false, "error": e.to_string() })),
            }
        }
        other => Err(format!("method '{other}' not found")),
    }
}
