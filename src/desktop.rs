//! Shared native desktop app runtime utilities for `the-coin-wallet` (The Coin Studio)
//! and `the-coin-miner` (The Coin Miner & Wallet):
//! - Standalone Chromium/Edge/Chrome/Brave `--app=` native window launcher (Windows/macOS/Linux)
//! - Constant-time per-session Bearer / query token verification
//! - One-time `BootstrapTicket` nonce exchange so session tokens are never leaked in URLs
//! - Bounded local HTTP/1.1 request parser with `100-continue` support and `Transfer-Encoding` rejection
//! - Cross-platform file-manager opener & millisecond monotonic-like clock

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_DESKTOP_BODY_BYTES: usize = 1_048_576;
const DESKTOP_READ_DEADLINE: Duration = Duration::from_secs(10);

/// Parsed local HTTP/1.1 request from a desktop app UI.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// One-time 128-bit bootstrap ticket exchanged via `POST /api/auth/bootstrap` for the
/// long-lived 256-bit session `auth_token`. Prevents the real session token from appearing
/// in browser history, process argv (`--app=...`), or terminal scrollback.
pub struct BootstrapTicket {
    ticket: Mutex<Option<String>>,
}

impl BootstrapTicket {
    /// Generate a fresh random 128-bit hex bootstrap nonce.
    pub fn generate() -> (Self, String) {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let hex_nonce = hex::encode(nonce);
        (
            Self {
                ticket: Mutex::new(Some(hex_nonce.clone())),
            },
            hex_nonce,
        )
    }

    /// Atomically consume the bootstrap ticket if `candidate` matches in constant time.
    /// Returns `true` at most once for the lifetime of the server.
    pub fn consume(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let mut guard = self.ticket.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref expected) = *guard {
            if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
                *guard = None;
                return true;
            }
        }
        false
    }
}

/// Current Unix epoch time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Constant-time byte-slice comparison to prevent timing side-channels on session tokens.
/// Hashes both inputs with SHA-256 first so credential length is never leaked.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for (&x, &y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Check if an `Authorization: Bearer <token>` header matches `expected_token` in constant time.
pub fn is_bearer_authorized(headers: &[(String, String)], expected_token: &str) -> bool {
    let expected = format!("Bearer {expected_token}");
    headers
        .iter()
        .any(|(k, v)| k == "authorization" && constant_time_eq(v.as_bytes(), expected.as_bytes()))
}

/// Check if `?token=<token>` in a query string matches `expected_token` in constant time.
pub fn query_token_matches(query: Option<&str>, expected_token: &str) -> bool {
    let Some(q) = query else { return false };
    q.split('&').any(|pair| {
        matches!(
            pair.split_once('='),
            Some(("token", val)) if constant_time_eq(val.as_bytes(), expected_token.as_bytes())
        )
    })
}

fn send_error_response(stream: &mut TcpStream, status: &str, msg: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{msg}",
        msg.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Read and parse a bounded HTTP/1.1 request (max 64 KiB headers, max 1 MiB body).
pub fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let deadline = Instant::now() + DESKTOP_READ_DEADLINE;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 65_536 {
                    return None;
                }
            }
        }
    };

    let headers_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = headers_str.lines();
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("GET").to_string();
    let raw_path = first.next().unwrap_or("/");
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_path.to_string(), None),
    };

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "transfer-encoding" {
                send_error_response(
                    stream,
                    "400 Bad Request",
                    r#"{"error":"Transfer-Encoding is not supported"}"#,
                );
                return None;
            }
            if kl == "content-length" {
                if content_length.is_some() {
                    send_error_response(
                        stream,
                        "400 Bad Request",
                        r#"{"error":"Duplicate Content-Length header"}"#,
                    );
                    return None;
                }
                let Ok(parsed) = vt.parse::<usize>() else {
                    send_error_response(
                        stream,
                        "400 Bad Request",
                        r#"{"error":"Invalid Content-Length header"}"#,
                    );
                    return None;
                };
                content_length = Some(parsed);
            } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                expect_continue = true;
            }
            headers.push((kl, vt));
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_DESKTOP_BODY_BYTES {
        send_error_response(
            stream,
            "413 Payload Too Large",
            r#"{"error":"Request payload exceeds 1 MiB limit"}"#,
        );
        return None;
    }

    if expect_continue && raw.len() - header_end < content_length {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }
    while raw.len() - header_end < content_length {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
        }
    }

    if raw.len().saturating_sub(header_end) < content_length {
        return None;
    }
    let body = String::from_utf8_lossy(&raw[header_end..header_end + content_length]).into_owned();
    Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Find a Chromium-family browser capable of running in standalone `--app=` native window mode.
#[cfg(target_os = "windows")]
pub fn find_app_browser() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Microsoft\Edge\Application\msedge.exe"));
        candidates.push(PathBuf::from(&local).join(r"Google\Chrome\Application\chrome.exe"));
        candidates.push(
            PathBuf::from(&local).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        );
    }
    candidates.into_iter().find(|p| p.exists())
}

#[cfg(target_os = "macos")]
pub fn find_app_browser() -> Option<PathBuf> {
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Arc.app/Contents/MacOS/Arc",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn find_app_browser() -> Option<PathBuf> {
    let candidates = [
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/microsoft-edge",
        "/usr/bin/brave-browser",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

/// Launch a standalone native desktop app window (`--app=<url>` with isolated profile),
/// falling back to the OS default browser if no Chromium-based runtime is installed.
pub fn launch_native_window(url: &str, data_dir: &Path, width: u32, height: u32) {
    if let Some(browser) = find_app_browser() {
        let profile_dir = data_dir.join("ui-window-profile");
        let _ = std::fs::create_dir_all(&profile_dir);
        let child = Command::new(browser)
            .arg(format!("--app={url}"))
            .arg(format!("--window-size={width},{height}"))
            .arg(format!("--user-data-dir={}", profile_dir.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions")
            .spawn();
        if child.is_ok() {
            return;
        }
    }
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

/// Open a local directory in the OS native file manager.
pub fn open_folder_in_file_manager(dir: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("explorer.exe").arg(dir).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(dir).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(dir).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};
    use std::thread;

    #[test]
    fn constant_time_eq_handles_equal_and_different_lengths() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"much-longer-token"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn bootstrap_ticket_is_single_use() {
        let (ticket, nonce) = BootstrapTicket::generate();
        assert_eq!(nonce.len(), 32);
        assert!(!ticket.consume("wrong-nonce"));
        assert!(ticket.consume(&nonce));
        assert!(!ticket.consume(&nonce));
    }

    #[test]
    fn transfer_encoding_returns_400() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_http_request(&mut stream).is_none());
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"POST /api/test HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            )
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));
        server.join().unwrap();
    }

    #[test]
    fn oversized_content_length_returns_413() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_http_request(&mut stream).is_none());
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/test HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
            MAX_DESKTOP_BODY_BYTES + 1
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"));
        server.join().unwrap();
    }

    #[test]
    fn truncated_http_body_returns_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_http_request(&mut stream).is_none());
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"POST /api/test HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\n\r\n{\"a\":1}")
            .unwrap();
        let _ = client.shutdown(Shutdown::Write);
        server.join().unwrap();
    }
}
