#!/usr/bin/env python3
"""Run exact release binaries' local desktop endpoints on the actual host OS.

Uses fresh valueless Regtest profiles; no real wallets, external peers, GUI
windows, signing hardware, or mining. Tests the embedded page and its native
API/persistence, not graphical rendering or a production upgrade.
"""
import argparse
import contextlib
import http.client
import json
import os
import pathlib
import queue
import re
import subprocess
import tempfile
import threading
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def binary(directory, name):
    path = directory / (name + (".exe" if os.name == "nt" else ""))
    require(path.is_file(), f"missing release binary {name}")
    return path.resolve()


def fixture_environment():
    # Never inherit real wallet/RPC/peer credentials through a developer or CI shell.
    return {k: v for k, v in os.environ.items() if not k.startswith("THE_COIN_")}


def request(port, method, path, body=None, token=None):
    headers = {"Connection": "close"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read(4 * 1024 * 1024 + 1)
        require(len(raw) <= 4 * 1024 * 1024, "oversized local desktop response")
        data = (json.loads(raw) if response.getheader("Content-Type", "").startswith("application/json") else raw)
        return response.status, data
    finally:
        conn.close()


def verified_response(reply, description, expected=200):
    status, data = reply
    # Do not log response content: startup tokens and fixture recovery phrases
    # are used only inside this process, even though no real wallet is involved.
    require(status == expected, f"{description}: got HTTP {status}, expected {expected}")
    return data


@contextlib.contextmanager
def desktop(executable, profile, studio):
    command = [str(executable), "--network", "regtest", "--data-dir", str(profile), "--port", "0", "--headless"]
    command.extend(["--offline"] if studio else ["--explorer-url", "http://127.0.0.1:9/"])
    process = subprocess.Popen(command, env=fixture_environment(), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    lines = queue.Queue()
    def drain():
        for line in process.stdout:
            lines.put(line)
        lines.put(None)
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        deadline = time.monotonic() + 40
        port = boot = None
        while time.monotonic() < deadline:
            try:
                line = lines.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            require(line is not None, "desktop exited before local UI startup")
            match = re.search(r"http://127\.0\.0\.1:(\d+)/\?boot=([0-9a-f]{32})", line)
            if match:
                port, boot = int(match.group(1)), match.group(2)
                break
        require(port and boot, "desktop did not announce loopback bootstrap URL")
        page = verified_response(request(port, "GET", "/"), "embedded UI page")
        require(isinstance(page, bytes) and b"The Coin" in page and b"/api/auth/bootstrap" in page,
                "expected embedded desktop HTML/bootstrap path missing")
        verified_response(request(port, "GET", "/api/state"), "unauthenticated state", 401)
        auth = verified_response(request(port, "POST", "/api/auth/bootstrap", {"boot": boot}), "bootstrap")
        token = auth.get("token", "")
        require(re.fullmatch(r"[0-9a-f]{64}", token), "invalid ephemeral session token")
        verified_response(request(port, "POST", "/api/auth/bootstrap", {"boot": boot}), "replayed bootstrap", 401)
        heartbeat = verified_response(request(port, "GET", "/api/heartbeat", token=token), "heartbeat")
        require(heartbeat.get("ok") is True, "desktop heartbeat not ready")
        def api(method, path, body=None, expected=200):
            return verified_response(request(port, method, path, body, token), f"{method} {path}", expected)
        yield api
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        reader.join(timeout=3)
        if process.stdout:
            process.stdout.close()


def assert_state(state, studio, version):
    require(state.get("network") == "Regtest" and state.get("peer") is None, "profile was not local Regtest")
    require(state.get("miner", {}).get("running") is False, "fixture miner unexpectedly running")
    if studio:
        require(state.get("offline") is True and state.get("version") == version, "Studio version/offline state mismatch")


def refuse_duplicate(executable, profile, studio, node):
    command = [str(executable), "--network", "regtest", "--data-dir", str(profile), "--port", "0", "--headless"]
    command.extend(["--offline"] if studio else ["--explorer-url", "http://127.0.0.1:9/"])
    result = subprocess.run(command, env=fixture_environment(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, timeout=12)
    require(result.returncode != 0 and b"cannot lock wallet directory" in result.stderr, "second desktop writer was not refused by wallet-directory lock")
    if not studio:
        command = [str(node), "--network", "regtest", "--data-dir", str(profile), "wallet", "new", "--name", "must-not-be-created"]
        result = subprocess.run(command, env=fixture_environment(), stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=12)
        require(result.returncode != 0 and b"cannot lock wallet directory" in result.stderr, "concurrent CLI writer was not refused by wallet-directory lock")


def qualify(executable, profile, studio, version, node):
    label = "Desktop release QA only"
    # The temporary random recovery root/key are never funded or logged.
    local_address = standalone_address = None
    fixture_passphrase = "disposable-regtest-qa-passphrase"
    with desktop(executable, profile, studio) as api:
        state = api("GET", "/api/state")
        assert_state(state, studio, version)
        require(not state.get("wallets"), "fixture profile was not empty")
        local = api("POST", "/api/wallets/new", {"name": label, "type": "segwit"})
        local_address = local.get("address")
        require(isinstance(local_address, str) and local_address, "local fixture wallet not created")
        refuse_duplicate(executable, profile, studio, node)
        rows = api("GET", "/api/state").get("wallets", [])
        require(len(rows) == 1 and rows[0].get("address") == local_address, "contending process changed wallet rows")
        if studio:
            initialized = api("POST", "/api/standalone/init", {"words": 12})
            require(initialized.get("existing") is False, "fresh Studio vault was not initialized")
            standalone = api("POST", "/api/standalone/account/new", {"name": label, "scheme": "segwit", "index": 0})
            standalone_address = standalone.get("address0")
            require(isinstance(standalone_address, str) and standalone_address, "Studio account not created")
        api("POST", "/api/wallets/encrypt", {"passphrase": fixture_passphrase})
        encrypted = api("GET", "/api/state")
        require(encrypted.get("wallet_encrypted") is True, "fixture wallet did not encrypt")
        if studio:
            require(encrypted.get("full_backup_ready") is True, "Studio two-store encryption incomplete")
        api("POST", "/api/wallets/lock", {})
        locked = api("GET", "/api/state")
        require(locked.get("wallet_unlocked") is False and not locked.get("wallets"), "locked state exposes wallet rows")
    with desktop(executable, profile, studio) as api:
        locked = api("GET", "/api/state")
        assert_state(locked, studio, version)
        require(locked.get("wallet_encrypted") is True and locked.get("wallet_unlocked") is False,
                "restart did not preserve encrypted/locked state")
        api("POST", "/api/wallets/unlock", {"passphrase": fixture_passphrase})
        unlocked = api("GET", "/api/state")
        require(unlocked.get("wallet_unlocked") is True and any(row.get("address") == local_address for row in unlocked.get("wallets", [])),
                "restart/unlock failed to recover exact local fixture address")
        if studio:
            accounts = unlocked.get("standalone", {}).get("accounts", [])
            require(any(a.get("name") == label and a.get("receive_address") == standalone_address for a in accounts),
                    "restart/unlock failed to recover exact Studio account/address")
    print(f"PASS {executable.name}: actual embedded HTTP UI/auth, second writer refused, encrypted local profile, lock, restart, exact fixture address persistence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=pathlib.Path, default=pathlib.Path("target/release"))
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[1]
    version = re.search(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', (root/"Cargo.toml").read_text(encoding="utf-8"), re.M).group(1)
    with tempfile.TemporaryDirectory(prefix="coin-desktop-release-qa-") as temp:
        for name in ("the-coin", "the-coin-miner", "the-coin-wallet"):
            executable = binary(args.bin_dir, name)
            shown = subprocess.check_output([str(executable), "--version"], env=fixture_environment(), text=True, timeout=15).strip()
            require(shown == f"{name} {version}", f"wrong release executable version for {name}")
        qualify(binary(args.bin_dir, "the-coin-miner"), pathlib.Path(temp)/"miner", False, version, binary(args.bin_dir, "the-coin"))
        qualify(binary(args.bin_dir, "the-coin-wallet"), pathlib.Path(temp)/"studio", True, version, binary(args.bin_dir, "the-coin"))
    print(f"All exact {version} release executable version and desktop smoke checks passed on {os.name}.")


if __name__ == "__main__":
    main()
