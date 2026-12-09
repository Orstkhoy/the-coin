//! Built-in zero-dependency Web Block Explorer for The Coin (`the-coin explorer --listen 0.0.0.0:8080`).

use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::constants::format_coins;
use crate::crypto::hash_to_hex;
use crate::difficulty::difficulty_ratio;
use crate::storage::Storage;

pub fn run_explorer(listen_addr: &str, storage: Storage) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind Block Explorer on {listen_addr}: {e}"))?;
    println!("[Explorer] The Coin Web Block Explorer live at http://{listen_addr}");

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        handle_request(&mut stream, &storage);
    }
    Ok(())
}

fn handle_request(stream: &mut TcpStream, storage: &Storage) {
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    match path {
        "/" | "/index.html" => send_http(stream, "200 OK", "text/html; charset=utf-8", EXPLORER_HTML),
        "/api/status" => match storage.load_chain() {
            Ok(chain) => {
                let tip = chain.tip().ok();
                let params = chain.network.params();
                let diff = tip
                    .map(|b| difficulty_ratio(b.header.bits, params.pow_limit_bits))
                    .unwrap_or(1.0);
                let recent_blocks: Vec<_> = chain
                    .blocks
                    .iter()
                    .rev()
                    .take(25)
                    .map(|b| {
                        json!({
                            "height": b.height,
                            "hash": b.hash_hex(),
                            "prev_hash": hash_to_hex(&b.header.prev_block_hash),
                            "timestamp": b.header.timestamp,
                            "txs": b.transactions.len(),
                            "weight": b.weight(),
                            "bits": format!("0x{:08x}", b.header.bits),
                            "nonce": b.header.nonce,
                        })
                    })
                    .collect();
                let payload = json!({
                    "network": format!("{:?}", chain.network),
                    "height": chain.height(),
                    "blocks_count": chain.blocks.len(),
                    "utxos": chain.utxo_set.len(),
                    "mempool": chain.mempool.len(),
                    "difficulty": diff,
                    "chainwork": chain.total_chainwork().to_hex(),
                    "recent_blocks": recent_blocks,
                });
                send_http(stream, "200 OK", "application/json", &payload.to_string());
            }
            Err(e) => send_http(
                stream,
                "500 Internal Server Error",
                "application/json",
                &json!({ "error": e.to_string() }).to_string(),
            ),
        },
        p if p.starts_with("/api/balance/") => {
            let addr = p.trim_start_matches("/api/balance/");
            match storage.load_chain() {
                Ok(chain) => match chain.utxo_set.balance_of(addr, chain.network) {
                    Ok(total) => {
                        let spendable = chain
                            .utxo_set
                            .spendable_balance_of(addr, chain.network, chain.height() + 1)
                            .unwrap_or(0);
                        let payload = json!({
                            "address": addr,
                            "total": format_coins(total),
                            "spendable": format_coins(spendable),
                        });
                        send_http(stream, "200 OK", "application/json", &payload.to_string());
                    }
                    Err(e) => send_http(
                        stream,
                        "400 Bad Request",
                        "application/json",
                        &json!({ "error": e.to_string() }).to_string(),
                    ),
                },
                Err(e) => send_http(
                    stream,
                    "500 Internal Server Error",
                    "application/json",
                    &json!({ "error": e.to_string() }).to_string(),
                ),
            }
        }
        _ => send_http(stream, "404 Not Found", "text/plain", "Not Found"),
    }
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

const EXPLORER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>The Coin (COIN) Block Explorer</title>
  <style>
    :root { --bg: #0b0f19; --card: #131a2a; --border: #23304c; --text: #e6edf7; --muted: #8ea0c0; --accent: #f7931a; }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
    .wrap { max-width: 1100px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 1.6rem; display: flex; align-items: center; gap: 10px; }
    .badge { background: rgba(247,147,26,0.16); color: var(--accent); padding: 4px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 1.4rem; font-weight: 700; margin-top: 6px; }
    .search { display: flex; gap: 8px; margin-bottom: 24px; }
    input { flex: 1; background: var(--card); border: 1px solid var(--border); color: var(--text); padding: 12px 14px; border-radius: 10px; font-size: 0.95rem; }
    button { background: var(--accent); color: #111; border: none; padding: 12px 18px; border-radius: 10px; font-weight: 700; cursor: pointer; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
    th { color: var(--muted); font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.84rem; }
    #bal-out { margin-bottom: 20px; display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>🪙 The Coin <span class="badge" id="net">Loading...</span></h1>
      <div class="label" id="updated">Auto-refreshing every 5s</div>
    </header>
    <div class="grid">
      <div class="card"><div class="label">Block Height</div><div class="val" id="height">-</div></div>
      <div class="card"><div class="label">Difficulty</div><div class="val" id="diff">-</div></div>
      <div class="card"><div class="label">UTXO Set</div><div class="val" id="utxos">-</div></div>
      <div class="card"><div class="label">Mempool Txs</div><div class="val" id="mempool">-</div></div>
    </div>
    <div class="search">
      <input id="addr" placeholder="Check balance of any Legacy (C...), SegWit (coin1q...), or Taproot (coin1p...) address..." />
      <button onclick="lookup()">Check Balance</button>
    </div>
    <div class="card" id="bal-out"></div>
    <div class="card">
      <div class="label" style="margin-bottom:12px;">Latest Blocks</div>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Height</th><th>Block Hash</th><th>Txs</th><th>Weight (WU)</th><th>nBits</th><th>Nonce</th></tr></thead>
          <tbody id="blocks"></tbody>
        </table>
      </div>
    </div>
  </div>
  <script>
    async function refresh() {
      try {
        const res = await fetch('/api/status');
        const d = await res.json();
        document.getElementById('net').textContent = d.network;
        document.getElementById('height').textContent = d.height;
        document.getElementById('diff').textContent = Number(d.difficulty).toFixed(2);
        document.getElementById('utxos').textContent = d.utxos;
        document.getElementById('mempool').textContent = d.mempool;
        document.getElementById('blocks').innerHTML = d.recent_blocks.map(b =>
          `<tr><td>#${b.height}</td><td class="mono">${b.hash.slice(0,24)}...</td><td>${b.txs}</td><td>${b.weight}</td><td class="mono">${b.bits}</td><td class="mono">${b.nonce}</td></tr>`
        ).join('');
      } catch (e) {}
    }
    async function lookup() {
      const a = document.getElementById('addr').value.trim();
      if (!a) return;
      const box = document.getElementById('bal-out');
      box.style.display = 'block';
      const res = await fetch('/api/balance/' + encodeURIComponent(a));
      const d = await res.json();
      box.innerHTML = d.error ? `<span style="color:#ff6b6b">${d.error}</span>`
        : `<strong>${d.address}</strong><br/>Total: <b>${d.total}</b> &nbsp;|&nbsp; Spendable: <b>${d.spendable}</b>`;
    }
    refresh();
    setInterval(refresh, 5000);
  </script>
</body>
</html>
"#;
