#!/usr/bin/env python3
"""Actual packaged Linux CLI/headless desktop API smoke; disposable offline Regtest only.

Usage: python3 tests/linux_desktop_smoke.py /path/to/compiled/binaries
Never logs boot tickets, passphrases, generated seeds, or wallet material.
"""
import argparse
import contextlib
import json
import os
import pathlib
import queue
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# Explicitly bypass ambient developer/CI proxy variables for loopback fixtures.
DIRECT_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FIXTURE_PASSPHRASE = "disposable-release-qa-only"
OTHER_TEST_MNEMONIC = "abandon " * 11 + "about"  # public test vector, never a funded wallet


def clean_env(passphrase=None):
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("THE_COIN_"):
            env.pop(key)
    if passphrase is not None:
        env["THE_COIN_WALLET_PASSPHRASE"] = passphrase
    return env


class App:
    def __init__(self, binary, data_dir, offline=False, passphrase=None, wallet_dir=None, extra=()):
        args = [str(binary), "--network", "regtest", "--data-dir", str(data_dir), "--headless", "--port", "0"]
        if offline:
            args.append("--offline")
        if wallet_dir is not None:
            args.extend(["--wallet-dir", str(wallet_dir)])
        args.extend(extra)
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, env=clean_env(passphrase))
        messages = queue.Queue()
        def drain(pipe, retain=False):
            for line in pipe:
                if retain:
                    match = re.search(r"http://127\.0\.0\.1:[0-9]+/\?boot=[A-Za-z0-9_-]+", line)
                    if match:
                        messages.put(match.group(0))
        threading.Thread(target=drain, args=(self.proc.stdout, True), daemon=True).start()
        threading.Thread(target=drain, args=(self.proc.stderr,), daemon=True).start()
        try:
            url = messages.get(timeout=15)
            parsed = urllib.parse.urlsplit(url)
            if parsed.hostname != "127.0.0.1":
                raise AssertionError("non-loopback desktop fixture")
            self.origin = f"http://{parsed.netloc}"
            boot = urllib.parse.parse_qs(parsed.query)["boot"][0]
            self.token = None
            assert self.call("/api/state", expected=401)
            answer = self.call("/api/auth/bootstrap", {"boot": boot})
            self.token = answer["token"]
            assert len(self.token) == 64
            assert self.call("/api/auth/bootstrap", {"boot": boot}, expected=401)
            assert self.call("/api/heartbeat")["ok"] is True
            assert self.call("/api/state")["network"] == "Regtest"
        except BaseException:
            self.stop()
            raise

    def call(self, endpoint, payload=None, expected=200):
        headers = {"Content-Type":"application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.origin + endpoint,
                                     data=None if payload is None else json.dumps(payload).encode(), headers=headers)
        try:
            with DIRECT_HTTP.open(req, timeout=30) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        assert status == expected, f"{endpoint}: expected HTTP {expected}, got {status}"
        return json.loads(raw)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(timeout=10)


def refused(binary, args, expected_fragment):
    result=subprocess.run([str(binary),*map(str,args)],env=clean_env(),capture_output=True,timeout=10)
    assert result.returncode!=0 and expected_fragment.encode() in result.stderr, f"expected refusal: {expected_fragment}"


def start_node(binary, data_dir):
    return subprocess.Popen([str(binary),"--network","regtest","--data-dir",str(data_dir),"serve","--p2p-listen","127.0.0.1:0","--web-listen","127.0.0.1:0"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=clean_env())


def stop_node(proc):
    if proc.poll() is None:proc.terminate()
    try:proc.wait(timeout=10)
    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)


def fresh_node_race(binary, data_dir):
    procs=[start_node(binary,data_dir),start_node(binary,data_dir)]
    try:
        until=time.monotonic()+10
        while time.monotonic()<until and sum(p.poll() is None for p in procs)!=1:
            time.sleep(.025)
        assert sum(p.poll() is None for p in procs)==1,"concurrent fresh nodes did not choose exactly one owner"
        time.sleep(.15)
        assert sum(p.poll() is None for p in procs)==1,"fresh owner exited unexpectedly"
        refused(binary,["--network","regtest","--data-dir",data_dir,"verify"],"cannot acquire data directory")
    finally:
        for p in procs:stop_node(p)
    result=subprocess.run([str(binary),"--network","regtest","--data-dir",str(data_dir),"verify"],env=clean_env(),capture_output=True,timeout=10)
    assert result.returncode==0 and b"Persisted UTXO cache matches" in result.stdout,"fresh initialization race corrupted persisted state"


def main():
    parser=argparse.ArgumentParser();parser.add_argument("binary_dir",type=pathlib.Path);args=parser.parse_args()
    root=args.binary_dir.resolve();wallet=root/"the-coin-wallet";miner=root/"the-coin-miner";node=root/"the-coin"
    with tempfile.TemporaryDirectory(prefix="coin-linux-desktop-qa-") as temp:
        td=pathlib.Path(temp);md=td/"miner";wd=td/"studio";restore=td/"restored"
        fresh_node_race(node,td/"fresh-node-race")
        with contextlib.ExitStack() as stack:
            m=App(miner,md);stack.callback(m.stop)
            first=m.call("/api/wallets/init-hd",{"words":12})
            seed=first["mnemonic"];assert isinstance(seed,str) and len(seed.split())==12
            loose=m.call("/api/wallets/new",{"name":"disposable miner fixture","type":"segwit"})["address"]
            before=(md/"wallets.json").read_bytes()
            refused(miner,["--network","regtest","--data-dir",md,"--headless"],"cannot lock wallet directory")
            refused(wallet,["--network","regtest","--data-dir",md,"--headless"],"cannot lock wallet directory")
            refused(node,["--network","regtest","--data-dir",md,"wallet","new","--name","must-not-save"],"cannot lock wallet directory")
            refused(node,["--network","regtest","--data-dir",md,"verify"],"cannot acquire data directory")
            assert (md/"wallets.json").read_bytes()==before,"failed duplicate altered wallet store"
            m.call("/api/wallets/init-hd",{"words":12,"mnemonic":OTHER_TEST_MNEMONIC.strip(),"min_scan_indices":20},expected=400)
            assert (md/"wallets.json").read_bytes()==before,"root mismatch mutated wallet store"
            m.call("/api/wallets/init-hd",{"words":12,"mnemonic":seed,"min_scan_indices":20})
            state=m.call("/api/state");assert state["hd_enabled"] and state["height"]==0 and state["miner"]["running"] is False
            assert any(row["address"]==loose for row in state["wallets"]),"same-root recovery lost independent key"
            assert m.call("/api/heartbeat")["ok"]
            m.stop()
            local_studio=App(wallet,md);stack.callback(local_studio.stop)
            assert local_studio.call("/api/state")["local_chain_enabled"] is True
            refused(node,["--network","regtest","--data-dir",md,"verify"],"cannot acquire data directory")
            refused(miner,["--network","regtest","--data-dir",md,"--headless"],"cannot lock wallet directory")
            local_studio.stop()
            # A pure node doesn't use wallet stores; offline/remote Studio may use
            # separate wallet ownership without opening that node's redb at all.
            owner=start_node(node,md);stack.callback(stop_node,owner)
            time.sleep(.2);assert owner.poll() is None
            detached=App(wallet,md,offline=True,wallet_dir=td/"detached-vault");stack.callback(detached.stop)
            detached_state=detached.call("/api/state")
            assert detached_state["local_chain_enabled"] is False and detached_state["peer"] is None
            for endpoint in ["/api/send","/api/miner/start","/api/sync"]:detached.call(endpoint,{},expected=409)
            detached.stop()
            remote=App(wallet,md,wallet_dir=td/"remote-vault",extra=["--explorer-url","http://127.0.0.1:1/","--peer","127.0.0.1:1"]);stack.callback(remote.stop)
            remote_state=remote.call("/api/state")
            assert remote_state["local_chain_enabled"] is False and remote_state["peer"] is None
            for endpoint in ["/api/send","/api/miner/start","/api/sync"]:remote.call(endpoint,{},expected=409)
            remote.stop();stop_node(owner)
            w=App(wallet,wd,offline=True,wallet_dir=td/"studio-vault");stack.callback(w.stop)
            refused(wallet,["--network","regtest","--data-dir",wd,"--wallet-dir",td/"studio-vault","--offline","--headless"],"cannot lock wallet directory")
            refused(wallet,["--network","regtest","--data-dir",td/"other-data","--wallet-dir",td/"studio-vault","--offline","init"],"cannot lock wallet directory")
            refused(node,["--network","regtest","--data-dir",wd,"wallet","new","--name","must-not-save"],"cannot lock wallet directory")
            first=w.call("/api/standalone/init",{"words":12});fingerprint=first["fingerprint"]
            assert first["existing"] is False and fingerprint
            second=w.call("/api/standalone/init",{"words":12,"mnemonic":OTHER_TEST_MNEMONIC.strip()})
            assert second["existing"] is True and second["fingerprint"]==fingerprint and second["mnemonic"] is None
            address=w.call("/api/wallets/new",{"name":"disposable Studio fixture","type":"taproot"})["address"]
            w.call("/api/wallets/encrypt",{"passphrase":FIXTURE_PASSPHRASE})
            state=w.call("/api/state");assert state["version"]=="0.8.6" and state["offline"] and state["full_backup_ready"]
            bundle=w.call("/api/standalone/export-backup",{"passphrase":FIXTURE_PASSPHRASE})
            assert bundle["format"]=="the-coin-studio-encrypted-backup-v1" and bundle["wallets"]["format"]=="encrypted" and bundle["wallet_vault"]["format"]=="encrypted" and isinstance(bundle["pair_manifest"],dict)
            path=td/"bundle.json";path.write_text(json.dumps(bundle));path.chmod(0o600)
            w.stop()
            restored=subprocess.run([str(wallet),"--network","regtest","--data-dir",str(restore),"--offline","restore-backup","--file",str(path)],
                                    env=clean_env(FIXTURE_PASSPHRASE),capture_output=True,timeout=30)
            assert restored.returncode==0,"offline full-backup restore failed"
            for filename, original in [("wallets.json",wd),("wallet_vault.json",td/"studio-vault")]:
                assert json.loads((restore/filename).read_text())==json.loads((original/filename).read_text()),f"{filename} changed during restore"
            reopened=App(wallet,restore,offline=True);stack.callback(reopened.stop)
            assert reopened.call("/api/state")["wallet_unlocked"] is False
            reopened.call("/api/wallets/unlock",{"passphrase":FIXTURE_PASSPHRASE})
            state=reopened.call("/api/state")
            assert state["full_backup_ready"] and state["wallet_unlocked"] and state["standalone"]["master_fingerprint"]==fingerprint
            assert any(row["address"]==address for row in state["wallets"]),"restored independent wallet missing"
            reopened.call("/api/wallets/lock",{})
            assert reopened.call("/api/state")["wallet_unlocked"] is False
            assert reopened.call("/api/heartbeat")["ok"]
    print("PASS Linux headless Miner and Studio: loopback single-use auth/heartbeat, root mismatch refusal, same-root independent keys, exclusive data/vault directories, atomic concurrent fresh init, remote/offline local-write refusal, offline full encrypted pair export + restore/reopen/unlock/lock; no funds or public traffic.")

if __name__=="__main__":
    main()
