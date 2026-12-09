//! Built-in Web Portal, Block Explorer & Local Wallet Dashboard for The Coin.
//!
//! Public-safe endpoints (always enabled):
//! - `GET /`                              — Full Web Portal, Live Block Explorer & Wallet UI
//! - `GET /api/status`                    — Network metrics, supply, halving countdown, recent blocks & mempool
//! - `GET /api/block/<id>`                — Detailed block & transaction inspector (by height or hash)
//! - `GET /api/tx/<txid>`                 — Detailed transaction inspector + live SPV Merkle inclusion proof
//! - `GET /api/balance/<addr>`            — Address type validation, balance & UTXO list
//! - `GET /api/search/<query>`            — Universal search across block heights, block hashes, txids & addresses
//! - `POST /api/wallets/generate-offline` — Generates a fresh standalone BIP39 HD wallet in memory (never saved to server)
//!
//! Local-node wallet endpoints (enabled automatically on 127.0.0.1/localhost only, disabled on public 0.0.0.0):
//! - `GET /api/wallets`                   — List local node wallets with live confirmed & spendable balances
//! - `POST /api/wallets/init-hd`          — Initialize a 12-word BIP39 HD seed in local wallet store
//! - `POST /api/wallets/new`              — Create/derive a new Legacy, SegWit, or Taproot wallet locally
//! - `POST /api/send`                     — Sign & queue a UTXO transaction from a local wallet
//! - `POST /api/mine`                     — Interactive Regtest-only block mining button

use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use crate::block::Block;
use crate::blockchain::Blockchain;
use crate::constants::{
    block_subsidy, format_coins, parse_coins, Network, MAX_BLOCK_WEIGHT, MAX_SUPPLY,
};
use crate::crypto::{decode_address, hash_to_hex, is_valid_address, AddressType, DecodedAddress};
use crate::difficulty::difficulty_ratio;
use crate::hd_wallet::{generate_mnemonic, mnemonic_to_seed, ExtendedPrivateKey};
use crate::merkle::verify_merkle_proof;
use crate::script::{Opcode, Script};
use crate::storage::Storage;
use crate::transaction::Transaction;
use crate::wallet::Wallet;

const EXPLORER_HTML: &str = include_str!("explorer.html");

fn is_loopback_bind(addr: &str) -> bool {
    let host = addr.split(':').next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

pub fn run_explorer(
    listen_addr: &str,
    storage: Storage,
    passphrase: Option<String>,
) -> Result<(), String> {
    let wallet_api_enabled = is_loopback_bind(listen_addr);
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind Block Explorer on {listen_addr}: {e}"))?;
    println!(
        "[Explorer] The Coin Web Portal & Block Explorer live at http://{listen_addr} (local_wallet_api={wallet_api_enabled})"
    );

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        handle_request(
            &mut stream,
            &storage,
            wallet_api_enabled,
            passphrase.as_deref(),
        );
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct NewWalletReq {
    name: Option<String>,
    #[serde(default = "default_segwit")]
    r#type: String,
}

fn default_segwit() -> String {
    "segwit".into()
}

#[derive(Debug, Deserialize)]
struct SendReq {
    from: String,
    to: String,
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
}

fn default_fee() -> String {
    "0.001".into()
}

fn default_true() -> bool {
    true
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 65536 {
                    return None;
                }
            }
        }
    };

    let headers_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut first_line = headers_str.lines().next().unwrap_or("").split_whitespace();
    let method = first_line.next().unwrap_or("GET").to_string();
    let raw_path = first_line.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in headers_str.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("content-length:") {
            content_length = val.trim().parse().unwrap_or(0).min(1_048_576);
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
    let body = String::from_utf8_lossy(body_slice).into_owned();
    Some((method, path, body))
}

fn handle_request(
    stream: &mut TcpStream,
    storage: &Storage,
    wallet_api_enabled: bool,
    passphrase: Option<&str>,
) {
    let Some((method, path, body)) = read_http_request(stream) else {
        return;
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/" | "/index.html") => {
            send_http(stream, "200 OK", "text/html; charset=utf-8", EXPLORER_HTML);
        }
        ("GET", "/api/status") => match storage.load_chain() {
            Ok(chain) => send_json(stream, "200 OK", &build_status(&chain, wallet_api_enabled)),
            Err(e) => send_json(
                stream,
                "500 Internal Server Error",
                &json!({ "error": e.to_string() }),
            ),
        },
        ("GET", p) if p.starts_with("/api/block/") => {
            let id = percent_decode(p.trim_start_matches("/api/block/"));
            match storage.load_chain() {
                Ok(chain) => match find_block(&chain, &id) {
                    Some(b) => send_json(stream, "200 OK", &block_detail_json(b)),
                    None => send_json(
                        stream,
                        "404 Not Found",
                        &json!({ "error": format!("Block '{id}' not found") }),
                    ),
                },
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("GET", p) if p.starts_with("/api/tx/") => {
            let txid = percent_decode(p.trim_start_matches("/api/tx/"));
            match storage.load_chain() {
                Ok(chain) => match find_tx_json(&chain, &txid) {
                    Some(v) => send_json(stream, "200 OK", &v),
                    None => send_json(
                        stream,
                        "404 Not Found",
                        &json!({ "error": format!("Transaction '{txid}' not found") }),
                    ),
                },
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("GET", p) if p.starts_with("/api/balance/") => {
            let addr = percent_decode(p.trim_start_matches("/api/balance/"));
            match storage.load_chain() {
                Ok(chain) => match address_detail_json(&chain, &addr) {
                    Ok(v) => send_json(stream, "200 OK", &v),
                    Err(msg) => send_json(stream, "400 Bad Request", &json!({ "error": msg })),
                },
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("GET", p) if p.starts_with("/api/search/") => {
            let q = percent_decode(p.trim_start_matches("/api/search/"))
                .trim()
                .to_string();
            match storage.load_chain() {
                Ok(chain) => {
                    if let Some(b) = find_block(&chain, &q) {
                        send_json(
                            stream,
                            "200 OK",
                            &json!({ "kind": "block", "data": block_detail_json(b) }),
                        );
                    } else if let Some(tx) = find_tx_json(&chain, &q) {
                        send_json(stream, "200 OK", &json!({ "kind": "tx", "data": tx }));
                    } else if let Ok(addr) = address_detail_json(&chain, &q) {
                        send_json(stream, "200 OK", &json!({ "kind": "address", "data": addr }));
                    } else {
                        send_json(
                            stream,
                            "404 Not Found",
                            &json!({ "error": format!("No block, transaction, or valid address matched '{q}'") }),
                        );
                    }
                }
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        // Public-safe ephemeral wallet generator (never stored on server disk).
        ("POST", "/api/wallets/generate-offline") => match storage.load_chain() {
            Ok(chain) => {
                let req: NewWalletReq = serde_json::from_str(&body).unwrap_or(NewWalletReq {
                    name: None,
                    r#type: "segwit".into(),
                });
                let addr_type = match AddressType::parse(&req.r#type) {
                    Ok(t) => t,
                    Err(e) => {
                        send_json(stream, "400 Bad Request", &json!({ "error": e }));
                        return;
                    }
                };
                match generate_standalone_hd_wallet(addr_type, chain.network) {
                    Ok(v) => send_json(stream, "200 OK", &v),
                    Err(e) => send_json(
                        stream,
                        "500 Internal Server Error",
                        &json!({ "error": e }),
                    ),
                }
            }
            Err(e) => send_json(
                stream,
                "500 Internal Server Error",
                &json!({ "error": e.to_string() }),
            ),
        },
        // Local-only node wallet management & send endpoints
        ("GET", "/api/wallets") => {
            if !wallet_api_enabled {
                send_json(
                    stream,
                    "403 Forbidden",
                    &json!({ "error": "Local node wallet API is disabled on public internet binds for security" }),
                );
                return;
            }
            match (storage.load_chain(), storage.load_wallets(passphrase)) {
                (Ok(chain), Ok(store)) => {
                    let list: Vec<Value> = store
                        .wallets
                        .values()
                        .map(|w| {
                            let total = chain
                                .utxo_set
                                .balance_of(&w.address, chain.network)
                                .unwrap_or(0);
                            let spendable = chain
                                .utxo_set
                                .spendable_balance_of(&w.address, chain.network, chain.height() + 1)
                                .unwrap_or(0);
                            let script = Script::from_address(&w.address, chain.network).ok();
                            let utxo_count = script
                                .map(|s| chain.utxo_set.find_by_script(&s).len())
                                .unwrap_or(0);
                            json!({
                                "label": w.label.clone().unwrap_or_else(|| "unnamed".into()),
                                "address": w.address,
                                "address_type": format!("{:?}", w.address_type),
                                "derivation_path": w.derivation_path,
                                "total_units": total,
                                "spendable_units": spendable,
                                "total_formatted": format_coins(total),
                                "spendable_formatted": format_coins(spendable),
                                "utxo_count": utxo_count,
                            })
                        })
                        .collect();
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "hd_enabled": store.hd_mnemonic.is_some(),
                            "wallets": list,
                        }),
                    );
                }
                (Err(e), _) | (_, Err(e)) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("POST", "/api/wallets/init-hd") => {
            if !wallet_api_enabled {
                send_json(
                    stream,
                    "403 Forbidden",
                    &json!({ "error": "Local node wallet API is disabled on public binds" }),
                );
                return;
            }
            match storage.load_wallets(passphrase) {
                Ok(mut store) => {
                    if let Some(ref existing) = store.hd_mnemonic {
                        send_json(
                            stream,
                            "200 OK",
                            &json!({ "already_initialized": true, "mnemonic": existing }),
                        );
                        return;
                    }
                    match store.init_hd_seed(None, 12) {
                        Ok(phrase) => {
                            if let Err(e) = storage.save_wallets(&store, passphrase) {
                                send_json(
                                    stream,
                                    "500 Internal Server Error",
                                    &json!({ "error": e.to_string() }),
                                );
                                return;
                            }
                            send_json(
                                stream,
                                "200 OK",
                                &json!({ "already_initialized": false, "mnemonic": phrase }),
                            );
                        }
                        Err(e) => send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e.to_string() }),
                        ),
                    }
                }
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("POST", "/api/wallets/new") => {
            if !wallet_api_enabled {
                send_json(
                    stream,
                    "403 Forbidden",
                    &json!({ "error": "Local node wallet API is disabled on public binds" }),
                );
                return;
            }
            let req: NewWalletReq = match serde_json::from_str(&body) {
                Ok(r) => r,
                Err(e) => {
                    send_json(
                        stream,
                        "400 Bad Request",
                        &json!({ "error": format!("invalid request JSON: {e}") }),
                    );
                    return;
                }
            };
            let addr_type = match AddressType::parse(&req.r#type) {
                Ok(t) => t,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            match (storage.load_chain(), storage.load_wallets(passphrase)) {
                (Ok(chain), Ok(mut store)) => {
                    let w = store.create_wallet(label, addr_type, chain.network);
                    if let Err(e) = storage.save_wallets(&store, passphrase) {
                        send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e.to_string() }),
                        );
                        return;
                    }
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "label": w.label,
                            "address": w.address,
                            "address_type": format!("{:?}", w.address_type),
                            "derivation_path": w.derivation_path,
                        }),
                    );
                }
                (Err(e), _) | (_, Err(e)) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("POST", "/api/send") => {
            if !wallet_api_enabled {
                send_json(
                    stream,
                    "403 Forbidden",
                    &json!({ "error": "Sending from server wallets is disabled on public binds" }),
                );
                return;
            }
            let req: SendReq = match serde_json::from_str(&body) {
                Ok(r) => r,
                Err(e) => {
                    send_json(
                        stream,
                        "400 Bad Request",
                        &json!({ "error": format!("invalid send JSON: {e}") }),
                    );
                    return;
                }
            };
            let amount_units = match parse_coins(&req.amount) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let fee_units = match parse_coins(&req.fee) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            match (storage.load_chain(), storage.load_wallets(passphrase)) {
                (Ok(mut chain), Ok(store)) => {
                    let Some(sender) = store.resolve(req.from.trim()) else {
                        send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": format!("Sender wallet '{}' not found", req.from) }),
                        );
                        return;
                    };
                    let recipient = if let Some(w) = store.resolve(req.to.trim()) {
                        w.address.clone()
                    } else if is_valid_address(req.to.trim(), chain.network) {
                        req.to.trim().to_string()
                    } else {
                        send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": format!("Invalid recipient address or wallet label '{}'", req.to) }),
                        );
                        return;
                    };
                    let memo_bytes = req.memo.and_then(|m| {
                        let t = m.trim().to_string();
                        if t.is_empty() { None } else { Some(t.into_bytes()) }
                    });
                    match chain.create_and_queue_tx(
                        sender,
                        &recipient,
                        amount_units,
                        fee_units,
                        req.rbf,
                        0,
                        memo_bytes,
                    ) {
                        Ok(tx) => {
                            if let Err(e) = storage.save_chain(&chain) {
                                send_json(
                                    stream,
                                    "500 Internal Server Error",
                                    &json!({ "error": e.to_string() }),
                                );
                                return;
                            }
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "txid": tx.txid_hex(),
                                    "wtxid": hash_to_hex(&tx.wtxid()),
                                    "vsize": tx.vsize(),
                                    "weight": tx.weight(),
                                    "from": sender.address,
                                    "to": recipient,
                                    "amount_formatted": format_coins(amount_units),
                                    "fee_formatted": format_coins(fee_units),
                                }),
                            );
                        }
                        Err(e) => send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": e.to_string() }),
                        ),
                    }
                }
                (Err(e), _) | (_, Err(e)) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        ("POST", "/api/mine") => {
            if !wallet_api_enabled {
                send_json(
                    stream,
                    "403 Forbidden",
                    &json!({ "error": "Interactive browser mining is only enabled locally" }),
                );
                return;
            }
            match storage.load_chain() {
                Ok(mut chain) => {
                    if chain.network != Network::Regtest {
                        send_json(
                            stream,
                            "403 Forbidden",
                            &json!({ "error": "Interactive browser mining is only enabled on Regtest" }),
                        );
                        return;
                    }
                    let miner_addr = match storage.load_wallets(passphrase) {
                        Ok(mut store) => {
                            if let Some(w) = store.wallets.values().next() {
                                w.address.clone()
                            } else {
                                let w = store.create_wallet(
                                    Some("explorer-miner".into()),
                                    AddressType::Segwit,
                                    chain.network,
                                );
                                let _ = storage.save_wallets(&store, passphrase);
                                w.address
                            }
                        }
                        Err(_) => {
                            send_json(
                                stream,
                                "400 Bad Request",
                                &json!({ "error": "Encrypted wallet cannot auto-mine without passphrase" }),
                            );
                            return;
                        }
                    };
                    match chain.mine_block(&miner_addr) {
                        Ok((block, attempts)) => {
                            let _ = storage.save_chain(&chain);
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "height": block.height,
                                    "hash": block.hash_hex(),
                                    "attempts": attempts,
                                    "reward_to": miner_addr,
                                }),
                            );
                        }
                        Err(e) => send_json(
                            stream,
                            "500 Internal Server Error",
                            &json!({ "error": e.to_string() }),
                        ),
                    }
                }
                Err(e) => send_json(
                    stream,
                    "500 Internal Server Error",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        _ => send_http(stream, "404 Not Found", "text/plain; charset=utf-8", "Not Found"),
    }
}

fn generate_standalone_hd_wallet(
    addr_type: AddressType,
    network: Network,
) -> Result<Value, String> {
    let mnemonic = generate_mnemonic(12).map_err(|e| e.to_string())?;
    let seed = mnemonic_to_seed(&mnemonic, "").map_err(|e| e.to_string())?;
    let master = ExtendedPrivateKey::from_seed(&seed).map_err(|e| e.to_string())?;
    let purpose = match addr_type {
        AddressType::Legacy => 44,
        AddressType::Segwit => 84,
        AddressType::Taproot => 86,
    };
    let coin_type = match network {
        Network::Mainnet => 0,
        Network::Testnet | Network::Regtest => 1,
    };
    let path = format!("m/{purpose}'/{coin_type}'/0'/0/0");
    let child = master.derive_path(&path).map_err(|e| e.to_string())?;
    let w = Wallet::from_private_key(child.key, None, addr_type, network, Some(path.clone()))
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "mnemonic": mnemonic,
        "address": w.address,
        "address_type": format!("{:?}", w.address_type),
        "network": format!("{:?}", network),
        "derivation_path": path,
        "public_key": w.public_key_hex,
    }))
}

fn build_status(chain: &Blockchain, wallet_api_enabled: bool) -> Value {
    let tip = chain.tip().ok();
    let params = chain.network.params();
    let height = chain.height();
    let diff = tip
        .map(|b| difficulty_ratio(b.header.bits, params.pow_limit_bits))
        .unwrap_or(1.0);

    let circulating_units: u64 = chain.utxo_set.utxos.values().map(|e| e.output.value).sum();
    let circulating_pct = (circulating_units as f64 / MAX_SUPPLY as f64) * 100.0;
    let current_subsidy = block_subsidy(height, params.halving_interval);
    let next_halving_height = ((height / params.halving_interval) + 1) * params.halving_interval;
    let blocks_until_halving = next_halving_height.saturating_sub(height);

    let recent_blocks: Vec<Value> = chain
        .blocks
        .iter()
        .rev()
        .take(30)
        .map(block_summary_json)
        .collect();

    let mempool_txs: Vec<Value> = chain
        .mempool
        .transactions()
        .iter()
        .map(|tx| {
            let entry = &chain.mempool.entries[&tx.txid()];
            json!({
                "txid": tx.txid_hex(),
                "fee_formatted": format_coins(entry.fee),
                "fee_rate": (entry.fee_rate() * 100.0).round() / 100.0,
                "vsize": entry.vsize,
                "weight": entry.weight,
                "rbf": tx.signals_rbf(),
                "segwit": tx.has_witness(),
                "outputs": tx.outputs.len(),
            })
        })
        .collect();

    json!({
        "network": format!("{:?}", chain.network),
        "is_regtest": chain.network == Network::Regtest,
        "wallet_api_enabled": wallet_api_enabled,
        "height": height,
        "blocks_count": chain.blocks.len(),
        "best_hash": tip.map(Block::hash_hex).unwrap_or_default(),
        "utxos": chain.utxo_set.len(),
        "mempool_count": chain.mempool.len(),
        "mempool_vbytes": chain.mempool.total_bytes(),
        "difficulty": diff,
        "chainwork": chain.total_chainwork().to_hex(),
        "circulating_units": circulating_units,
        "circulating_formatted": format_coins(circulating_units),
        "max_supply_formatted": format_coins(MAX_SUPPLY),
        "circulating_pct": circulating_pct,
        "subsidy_formatted": format_coins(current_subsidy),
        "halving_interval": params.halving_interval,
        "blocks_until_halving": blocks_until_halving,
        "target_block_time_secs": params.target_block_time_secs,
        "coinbase_maturity": params.coinbase_maturity,
        "max_block_weight": MAX_BLOCK_WEIGHT,
        "recent_blocks": recent_blocks,
        "mempool_txs": mempool_txs,
    })
}

fn block_summary_json(b: &Block) -> Value {
    let reward_units: u64 = b
        .transactions
        .first()
        .map(|cb| cb.outputs.iter().map(|o| o.value).sum())
        .unwrap_or(0);
    let total_out: u64 = b
        .transactions
        .iter()
        .flat_map(|t| t.outputs.iter())
        .map(|o| o.value)
        .sum();
    let weight = b.weight();
    let weight_pct = ((weight as f64 / MAX_BLOCK_WEIGHT as f64) * 100.0).min(100.0);
    let has_segwit = b.transactions.iter().skip(1).any(Transaction::has_witness);

    json!({
        "height": b.height,
        "hash": b.hash_hex(),
        "prev_hash": hash_to_hex(&b.header.prev_block_hash),
        "merkle_root": hash_to_hex(&b.header.merkle_root),
        "timestamp": b.header.timestamp,
        "txs": b.transactions.len(),
        "weight": weight,
        "weight_pct": weight_pct,
        "bits": format!("0x{:08x}", b.header.bits),
        "nonce": b.header.nonce,
        "reward_formatted": format_coins(reward_units),
        "total_out_formatted": format_coins(total_out),
        "has_segwit": has_segwit,
    })
}

fn block_detail_json(b: &Block) -> Value {
    let mut base = block_summary_json(b);
    let txs: Vec<Value> = b.transactions.iter().map(tx_summary_json).collect();
    if let Some(obj) = base.as_object_mut() {
        obj.insert("version".into(), json!(format!("0x{:08x}", b.header.version)));
        obj.insert(
            "witness_commitment_valid".into(),
            json!(b.has_valid_witness_commitment()),
        );
        obj.insert("transactions".into(), json!(txs));
    }
    base
}

fn tx_summary_json(tx: &Transaction) -> Value {
    let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
    let memos: Vec<String> = tx
        .outputs
        .iter()
        .filter_map(|o| {
            if o.script_pubkey.is_op_return() {
                if let Some(Opcode::PushBytes(bytes)) = o.script_pubkey.ops.get(1) {
                    if bytes.starts_with(&[0xaa, 0x21, 0xa9, 0xed]) {
                        return Some(format!(
                            "BIP141 Witness Commitment ({}...)",
                            &hex::encode(&bytes[4..])[..16]
                        ));
                    }
                    return Some(String::from_utf8_lossy(bytes).into_owned());
                }
            }
            None
        })
        .collect();

    let outputs: Vec<Value> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(vout, o)| {
            let script_type = if o.script_pubkey.is_p2tr().is_some() {
                "Taproot (P2TR)"
            } else if o.script_pubkey.is_p2wpkh().is_some() {
                "SegWit v0 (P2WPKH)"
            } else if o.script_pubkey.is_p2pkh().is_some() {
                "Legacy (P2PKH)"
            } else if o.script_pubkey.is_p2sh().is_some() {
                "Script Hash (P2SH)"
            } else if o.script_pubkey.is_op_return() {
                "OP_RETURN Data"
            } else {
                "Custom Script"
            };
            json!({
                "vout": vout,
                "value_formatted": format_coins(o.value),
                "script_type": script_type,
            })
        })
        .collect();

    json!({
        "txid": tx.txid_hex(),
        "wtxid": hash_to_hex(&tx.wtxid()),
        "is_coinbase": tx.is_coinbase(),
        "segwit": tx.has_witness(),
        "rbf": tx.signals_rbf(),
        "vsize": tx.vsize(),
        "weight": tx.weight(),
        "lock_time": tx.lock_time,
        "inputs_count": tx.inputs.len(),
        "outputs_count": tx.outputs.len(),
        "total_out_formatted": format_coins(total_out),
        "memos": memos,
        "outputs": outputs,
    })
}

fn find_block<'a>(chain: &'a Blockchain, id: &str) -> Option<&'a Block> {
    if let Ok(h) = id.parse::<u64>() {
        return chain.blocks.get(h as usize);
    }
    let q = id.to_ascii_lowercase();
    chain.blocks.iter().find(|b| b.hash_hex().starts_with(&q))
}

fn find_tx_json(chain: &Blockchain, query: &str) -> Option<Value> {
    let q = query.to_ascii_lowercase();
    if q.len() < 8 {
        return None;
    }

    for block in &chain.blocks {
        if let Some(tx) = block
            .transactions
            .iter()
            .find(|t| t.txid_hex().starts_with(&q))
        {
            let mut v = tx_summary_json(tx);
            let proof = chain.merkle_proof_for_tx(&tx.txid()).map(|p| {
                let valid = verify_merkle_proof(&p);
                json!({
                    "valid": valid,
                    "merkle_root": hash_to_hex(&p.merkle_root),
                    "steps": p.steps.iter().map(|s| json!({
                        "side": if s.is_left { "LEFT" } else { "RIGHT" },
                        "hash": hash_to_hex(&s.sibling_hash),
                    })).collect::<Vec<_>>(),
                })
            });
            if let Some(obj) = v.as_object_mut() {
                obj.insert("status".into(), json!("Confirmed"));
                obj.insert("block_height".into(), json!(block.height));
                obj.insert("block_hash".into(), json!(block.hash_hex()));
                obj.insert(
                    "confirmations".into(),
                    json!(chain.height().saturating_sub(block.height) + 1),
                );
                obj.insert("spv_proof".into(), json!(proof));
            }
            return Some(v);
        }
    }

    for entry in chain.mempool.entries.values() {
        if entry.tx.txid_hex().starts_with(&q) {
            let mut v = tx_summary_json(&entry.tx);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("status".into(), json!("Unconfirmed (Mempool)"));
                obj.insert("fee_formatted".into(), json!(format_coins(entry.fee)));
                obj.insert(
                    "fee_rate".into(),
                    json!((entry.fee_rate() * 100.0).round() / 100.0),
                );
                obj.insert("confirmations".into(), json!(0));
            }
            return Some(v);
        }
    }

    None
}

fn address_detail_json(chain: &Blockchain, addr: &str) -> Result<Value, String> {
    let decoded = decode_address(addr, chain.network).map_err(|e| e.to_string())?;
    let addr_type = match decoded {
        DecodedAddress::P2pkh(_) => "Legacy P2PKH (Base58Check)",
        DecodedAddress::P2sh(_) => "P2SH Script Hash (Base58Check)",
        DecodedAddress::P2wpkh(_) => "Native SegWit v0 P2WPKH (Bech32)",
        DecodedAddress::P2tr(_) => "Taproot v1 P2TR / BIP340 Schnorr (Bech32m)",
    };
    let script = Script::from_address(addr, chain.network).map_err(|e| e.to_string())?;
    let utxos = chain.utxo_set.find_by_script(&script);
    let total: u64 = utxos.iter().map(|(_, e)| e.output.value).sum();
    let spendable = chain
        .utxo_set
        .spendable_balance_of(addr, chain.network, chain.height() + 1)
        .unwrap_or(0);

    let utxo_list: Vec<Value> = utxos
        .iter()
        .map(|(op, e)| {
            json!({
                "txid": hash_to_hex(&op.txid),
                "vout": op.vout,
                "value_formatted": format_coins(e.output.value),
                "height": e.height,
                "is_coinbase": e.is_coinbase,
            })
        })
        .collect();

    Ok(json!({
        "address": addr,
        "type": addr_type,
        "total_formatted": format_coins(total),
        "spendable_formatted": format_coins(spendable),
        "utxo_count": utxos.len(),
        "utxos": utxo_list,
    }))
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn send_json(stream: &mut TcpStream, status: &str, value: &Value) {
    send_http(
        stream,
        status,
        "application/json; charset=utf-8",
        &value.to_string(),
    );
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
