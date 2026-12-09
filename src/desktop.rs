//! Shared native desktop app runtime utilities for `the-coin-wallet` (The Coin Studio)
//! and `the-coin-miner` (The Coin Miner & Wallet):
//! - Standalone Chromium/Edge/Chrome/Brave `--app=` native window launcher (Windows/macOS/Linux)
//! - Constant-time per-session Bearer / query token verification
//! - Bounded local HTTP/1.1 request parser with `100-continue` support
//! - Cross-platform file-manager opener & millisecond monotonic-like clock

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Parsed local HTTP/1.1 request from a desktop app UI.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Current Unix epoch time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Constant-time byte-slice comparison to prevent timing side-channels on session tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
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

/// Read and parse a bounded HTTP/1.1 request (max 64 KiB headers, max 1 MiB body).
pub fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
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
    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_length = vt.parse().unwrap_or(0).min(1_048_576);
            } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                expect_continue = true;
            }
            headers.push((kl, vt));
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

    let body = String::from_utf8_lossy(&raw[header_end..raw.len().min(header_end + content_length)])
        .into_owned();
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
