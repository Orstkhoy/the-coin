# Relay transport benchmark

## Round 1 historical evidence

These measurements belong to the completed **first audit repair** and its exact identified binaries, not the subsequent round-2 candidate. The archived round-1 source ZIP SHA-256 is `854e62915d81783605959593082ddadfb22fe5e1d8adea26451b35f1be2bdf6d`. The follow-up audit reserves block capacity under transaction pressure, expands authenticated RPC envelopes with bounded aggregate body admission, and persists the exact admitted witness row; see the round-2 validation below.

### Scope

This is a private Linux/x86-64, loopback-only transport benchmark, not a production-node or mining benchmark. The baseline source is commit `9991f46797203e25171195660ba466e0d002511c` (v0.8.5). The candidate is the audited repair on that base. Both use the same Rust 1.100.1 release build and the same public deterministic Regtest genesis fixture. Four local mock TCP peers consume and acknowledge framed payloads; they do not validate or append them to any chain. The large fixture contains repeated genesis transactions solely to exercise transport and is **not a valid new ledger block**. No public peer, real wallet, fresh mining, or live payment is involved.

The harness exercises `RelayHandle` and the real node's relay worker, not a simulated queue:

1. Warm up one small frame, then deliver 150 small jobs to four peers at a stop-and-wait cadence.
2. Submit six equal large 4,459,542-byte payloads, then wait for all 24 full-frame deliveries (107,029,008 payload bytes, excluding the framing header).
3. Hold the mock peers' ACKs briefly, submit until admission backpressure, then release the peers. Wait for every admitted job to be delivered. Submit one further large job and verify all four peers receive it.
4. Sample the benchmark process's Linux `VmRSS` every 2 ms during the saturation/drain sample. This process contains the sender, test fixture, and mock receiver threads. The receiver uses a small fixed read buffer. Peak RSS is sampled, not an allocator's exact high-water mark.

The tests start new processes for every trial. The original source is built in a separate target directory to avoid cross-checkout cache reuse. Only the test adapter changes between versions because the baseline accepted an owned Block and the candidate accepts a borrowed Block.

### Reproduce historical round-1 test

From the restored round-1 candidate source checkout with dependencies available and Rust 1.100.1 selected:

```sh
candidate="$PWD"
base="$(mktemp -d)"
git archive 9991f46797203e25171195660ba466e0d002511c | tar -xf - -C "$base"
cp "$candidate/tests/relay_benchmark.rs" "$base/tests/relay_benchmark.rs"
sed -i 's/handle.relay_block(block)/handle.relay_block(block.clone())/' "$base/tests/relay_benchmark.rs"

# Run one command at a time; repeat three times for independent samples.
(cd "$base" && CARGO_TARGET_DIR="$base/target-original" cargo test --release --locked --test relay_benchmark -- --ignored --nocapture)
(cd "$candidate" && CARGO_TARGET_DIR="$candidate/target-relay-candidate" cargo test --release --locked --test relay_benchmark -- --ignored --nocapture)
```

Exact baseline adapter:

```diff
-    handle.relay_block(block)
+    handle.relay_block(block.clone())
```

### Round-1 transport measurements

Independent baseline and exact round-1 candidate builds, 3 runs of each version on the same Linux x86-64 cloud computer, December 24, 2026. The candidate runs were repeated after the final desktop signing regression correction; the relay code itself was unchanged. Rust `1.100.1 (20ddd0171 2026-11-25)`. The independently built baseline benchmark executable SHA-256 was `781c153e4f8df99691263dee2aec072b57c905c692d4fb3207add6e4e028d951`; the round-1 candidate benchmark executable was `405acc9e1d980ce00d11c99623dc2b442bbd05192ca6b5db3ef4526a9904279a`.

| Version / run | Small jobs/s | Equal six large jobs, ms | Equal large payload MB/s | Saturation jobs admitted | RSS before saturation, KiB | Sampled peak RSS, KiB | Backlog drain, ms | RSS after drain/recovery, KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Original 1 | 914.1 | 193 | 551.7 | 65 | 49,668 | 205,056 | 1,671 | 205,056 |
| Original 2 | 909.4 | 170 | 627.1 | 65 | 49,920 | 205,308 | 1,817 | 205,308 |
| Original 3 | 886.4 | 138 | 772.5 | 65 | 49,712 | 205,100 | 1,570 | 205,100 |
| Candidate 1 | 905.6 | 104 | 1,027.9 | 7 | 9,060 | 41,708 | 19 | 13,304 |
| Candidate 2 | 913.1 | 101 | 1,056.8 | 7 | 9,168 | 41,816 | 19 | 13,412 |
| Candidate 3 | 682.7 | 122 | 875.4 | 7 | 9,216 | 41,864 | 22 | 13,460 |

All six runs passed. Each delivered the 600 small-frame copies, all 24 equal-large-frame copies, every admitted saturation frame (260 original / 28 candidate mock deliveries), and all four copies of the subsequent recovery job.

- Median **sampled saturation peak RSS: 205,100 → 41,816 KiB** (200.3 → 40.8 MiB, 79.6% lower). The new queue deliberately stops admitting large jobs sooner, so this is a saturation/backpressure comparison, not equal-work memory usage.
- Median **equal-work large-payload throughput: 627.1 → 1,027.9 decimal MB/s** (+63.9%) across the four loopback peers. Both sides delivered exactly the same 107,029,008 bytes.
- Median stop-and-wait small-job throughput: **909.4 → 905.6 jobs/s**, essentially unchanged, with individual-run variability; the harness's 1 ms polling cadence limits this measure.
- The backlog drain times should **not** be compared as equal work: the original queued 65 jobs while the candidate stopped at 7.

### Separate end-to-end valid transaction benchmark

A second opt-in test, `tests/serve_integration.rs::relay_e2e_benchmark`, launched two real CLI nodes on loopback Regtest with synthetic fixture funds. Across three pairs, both versions propagated 64/64 valid transactions each time. Median end-to-end acceptance throughput increased from 141.8 to 355.6 transactions/s (2.51×); combined sampled peak node RSS decreased from 25,984 to 18,328 KiB (29.5% lower); acknowledgment p95 decreased from 13.6868 to 0.6874 ms. Median combined idle RSS increased slightly from 14,868 to 14,908 KiB (0.27%). These are separate measurements exercising validation, storage, and relay together, not the transport-only test above.

The preserved original CLI executable SHA-256 was `617c93a1119820e2ac8a0fb987d06d72aa006289c06682d5a2989bbcdb77a97f`; the candidate CLI used in that benchmark was `e4cc06b2b217e90d62101294ee05b8ce2b408d8c9925e75765df91e6ed0c7786`. To reproduce, compile the original and candidate binaries in separate target directories first:

```sh
COIN_BENCH_BASELINE=/absolute/path/to/original/the-coin \
COIN_BENCH_CANDIDATE=/absolute/path/to/candidate/the-coin \
cargo test --release --test serve_integration relay_e2e_benchmark -- --ignored --nocapture --test-threads=1
```

The earlier, same-relay candidate before that desktop signing correction measured 163.4 → 321.8 tx/s and 26,004 → 18,776 KiB combined peak across three different paired runs. The difference between repetitions illustrates ordinary timing and host-load variability; neither is a guaranteed production capacity. See the audit verification report for the individual final end-to-end trials.

### What changed and what the results do not prove

- The relay queue retains at most **32 MiB of allocated encoded payloads and 64 jobs, including the active frame**. Ingress serializes against the remaining byte budget instead of making per-peer copies. Eight persistent fan-out workers share the active immutable frame; all successful admissions release their budget on completion or disconnection. Bounded acknowledgment reads and write deadlines, peer backoff, and encoded response budgets avoid several previous copy/stall patterns.
- Earlier explicit backpressure intentionally trades peak buffering capacity for RAM. Queue admission is not confirmation: the Explorer marks `relay_queued` accurately, repeat submissions can requeue the previously validated pending transaction, and upgraded known peers periodically reconcile chain/mempool state. There is no guarantee of immediate delivery to an offline peer.
- `/api/health` and `/metrics` expose current relay bytes, jobs and enqueue rejection count. Readiness is relay-worker liveness, not sync status or proof of peer reachability.
- The configured relay-frame accounting is **not a whole-process RSS limit**. Inbound message decoding, temporary allocator growth, UTXO/history storage, catch-up/reorg staging, active connections, sockets, and other application state have separate costs. The benchmark does not establish RAM usage or performance for a large Mainnet database, Raspberry Pi, Internet peers, or sustained production load.

## Round 2 follow-up validation

- The total relay queue remains bounded at 64 jobs / 32 MiB retained encoded payloads, including in-flight work. Transaction admission is limited to 63 jobs and the first 16 MiB, preserving one slot plus a full 16 MiB wire-frame budget for block gossip during transaction bursts. Already queued blocks can still consume the total queue; scheduling stays FIFO and an admitted job is not a delivery guarantee.
- All 14 targeted network tests pass, exercising slot and byte reserve, bounded ACK timeout, rejecting-peer rotation, transport failure backoff/recovery, and queue accounting returning to zero. All 13 targeted RPC tests pass, including the authenticated size, aggregate admission and selection metadata boundaries.
- Authenticated RPC envelopes accept up to 8 MiB (enough for hex-encoded native binary blocks at the advertised weight limit) with 16 MiB aggregate declared body admission. Pressure returns 503 with Retry-After before reading large additional bodies; this is not a total-process memory bound. The public signed-transaction Explorer limit remains 512 KiB.
- RPC `scantxoutset` now sends explicit confirmed-output coinbase, confirmation, maturity, reservation-aware spendability and availability metadata plus the native tip and network. A localhost HTTP fixture validates one immature output, one pending-reserved confirmed output and one available confirmed output; pending change is not included. Unsupported scan targets fail instead of reporting an empty successful scan. Old metadata-absent RPC responses cannot establish spendability.
- Published v0.8.5 Linux node and round-2 candidate debug node interoperate at canonical Regtest genesis for Version reverse discovery, GetTip, GetHeaders, GetBlocksRange, GetBlocks and GetMempool. The candidate's shared Explorer/RPC native template tip agrees; duplicate database process is refused, occupied P2P port fails before database creation, stopped node verifies its persisted UTXO cache. These are isolated loopback fixtures, not a long-chain or public-network certification.


### Round-2 exact binary comparison

The follow-up audit was compared directly to the **already optimized round-1 private QA build**, not to the original public v0.8.5 build. The same opt-in `relay_e2e_benchmark` fixture used 66 synthetic Regtest blocks, 64 valid local transactions (16 with memos), alternating version order over three paired runs. Both executable hashes were verified before and after the benchmark:

- Round-1 QA node: `e4cc06b2b217e90d62101294ee05b8ce2b408d8c9925e75765df91e6ed0c7786`.
- Round-2 frozen candidate node: `876a736aec2b1e001203c7c4bd0024a42db16f6a281ff1ce524413f9821ebb5f`.

All 64 transactions propagated with exact transaction ID set parity in **all six runs**. All candidate Explorer submissions returned `relay_queued=true`. No public network or real funds were used. The six raw JSON rows are in the verification package's `round2-benchmark.log`; SHA-256 `7bf39cf6692b3bc058e03b105b2c63e09d8179191e969700f416c870927060af`.

| Trial | Version | Valid tx/s | Ack p95 (ms) | Idle combined RSS (KiB) | Sampled simultaneous peak RSS (KiB) |
|---|---|---:|---:|---:|---:|
| 1 | Round 1 | 343.84 | 0.7208 | 15,040 | 18,448 |
| 1 | Round 2 | 351.29 | 0.5674 | 15,328 | 18,988 |
| 2 | Round 1 | 361.99 | 0.5825 | 15,244 | 18,392 |
| 2 | Round 2 | 339.78 | 0.5586 | 15,184 | 18,604 |
| 3 | Round 1 | 304.06 | 1.0243 | 14,680 | 18,492 |
| 3 | Round 2 | 354.43 | 1.0640 | 15,024 | 18,300 |

Medians: throughput **343.84 → 351.29 tx/s** (+2.2%); simultaneous sampled peak RSS **18,448 → 18,604 KiB** (+0.85%); idle combined RSS **15,040 → 15,184 KiB** (+0.96%); ack p95 **0.7208 → 0.5674 ms**. With only three pairs and ordinary host/timing variability, these results support no material performance regression in this small isolated workload, not a statistically established speedup. The block reserve and RPC size/availability changes primarily improve correctness and bounded behavior. Neither round proves public-network throughput or whole-node memory use on a long Mainnet history.


## Version 0.8.6: delayed periodic-recovery soak (previous and final private builds)

The opt-in Linux process test `tests/relay_soak.rs::relay_recovers_missed_gossip_over_periodic_delayed_sync` first ran against the earlier private v0.8.6 preparation binary (before the final desktop and storage-ownership corrections), SHA-256 `87b2a2d4ef221b8c7dbb46410d52664b72452e744e08fd90cc1e11e44c4cd7c3`, before and after the test. The complete raw output is recorded as `coin-release-soak.log`, SHA-256 `acb1571ead3470d0d607be061c5757bd9ce5c0e43eace547d177916dac89937d`.

Two actual candidate nodes used isolated Regtest databases seeded with 12 synthetic fixture blocks. Local TCP forwarding proxies introduced a fixed 35 ms delay before forwarding the first payload in each direction (roughly 70 ms additional round trip). The second node was initially offline, then started peerless and with an empty mempool:

- The first node accepted one valid synthetic transaction while its intended peer was offline, then drained its relay queue. The proxy recorded six refused upstream connections during initial synchronization/relay.
- Without re-submitting the transaction or configuring an outbound peer on the new node, periodic Version announcement and mempool reconciliation recovered the exact transaction and witness **60.339 seconds** after the peer started.
- Two subsequent valid transactions propagated in both directions. The first status polls reporting peer receipt occurred after **108 ms reverse / 103 ms forward** (100 ms polling cadence; not a precise network ACK latency).
- After abruptly stopping both nodes, restarting the second node in isolation recovered all three exact native transaction IDs and witness IDs from storage; chain tip and cryptographic persisted-cache replay verification passed.
- Two-node combined idle RSS was **16,368 KiB**; the highest of 62 samples during delayed recovery was **18,468 KiB**. This excludes the test harness and proxy processes and is not an allocator's exact high-water mark.

The test passed in 63.20 seconds. This is measured ordinary simulated latency and a full periodic recovery interval, not a WAN benchmark, remote peer guarantee, or proof of RAM usage on a large Mainnet node. No public traffic, real funds, or production signing was used.

**Final exact v0.8.6 rerun:** after the final storage and wallet ownership fixes, the same test passed again in **63.12 seconds** on optimized node SHA-256 `3c48c4aba643c519096c0affcc545b499752b9308ffdc3c48f0d4e73b22615a4`, verified before and after the test. The optimized test harness SHA-256 was `734bf24a68be4a4320944a03444d4c83ecd33a442ad0f475e9210d3c521feb4f`. Complete output is retained as `coin-release-soak-final.log`, SHA-256 `20b61a07f2f907008966ef0cf4c234b1910ec2ad0a58046889b88e98efc10c80`.

| Observation | Earlier preparation build | Final build |
|---|---:|---:|
| Refused connections while B offline | 6 | 6 |
| Periodic recovery | 60.339 s | 60.302 s |
| Reverse / forward first reporting polls | 108 / 103 ms | 108 / 103 ms |
| Combined idle node RSS | 16,368 KiB | 16,288 KiB |
| Combined sampled peak during recovery (62 samples each) | 18,468 KiB | 18,392 KiB |
| Exact persisted native txid/wtxid pairs after isolated restart | 3/3 | 3/3 |
| Strict persisted UTXO cache replay | Pass | Pass |

The final run confirms functional recovery and exact durability on the final executable. Its RSS and wall times are single-run observations on a potentially co-loaded host, **not** a controlled comparative benchmark or guaranteed production latency/capacity.

Reproduce with the exact privately built candidate executable (Linux):

```sh
COIN_SOAK_NODE=/absolute/path/to/reviewed/the-coin \
cargo test --release --locked --test relay_soak \
  relay_recovers_missed_gossip_over_periodic_delayed_sync \
  -- --ignored --nocapture --test-threads=1
```


## Version 0.8.6: longer-history catch-up, relay, restart and prior-node replay

The opt-in Linux process test `tests/long_history_qualification.rs` passed against the **final private v0.8.6** optimized node, SHA-256 `3c48c4aba643c519096c0affcc545b499752b9308ffdc3c48f0d4e73b22615a4`. Raw final log `long-history-qualification-final.log`, SHA-256 `2f677ee60bd8d95a35b01cfc4594195bb2ad37718e6e09459feddfba53e0af23`. The exact original public Linux v0.8.5 executable (SHA-256 `a3b6a4f4493c812dde4ae0b69b60482769b690cd36c26ebb92d34a6fd387cfa3`) also accepted full replay of the exact candidate-generated history. Its older verify output is evidence of chain replay only, not a UTXO cache comparison.

The fixture generated **20,000 consensus-valid Regtest blocks** with fixed historical 12-second spacings and local easy-target PoW, including 200 ordinary signed 64-output fanout payments (12,800 fanout outputs) and **16,199 UTXOs** at the full initial tip. Node A started at height 20,000; B started at 15,000 and fetched all 5,000 missing blocks. Both redb files occupied 67,907,584 bytes after setup. A then accepted 64 valid fixture transactions; B received all exact native transaction IDs, and both confirmed the same native binary block at height 20,001. After stopping both processes, full replay matched every persisted B block, UTXO, cumulative work and empty mempool, and its actual persisted UTXO cache matched. B restarted in isolation at the confirmed tip. The old v0.8.5 node then replayed the same persisted history, including the fee-free post-subsidy unspendable coinbases.

| Observation (single co-loaded loopback run) | Result |
|---|---:|
| 5,000-block catch-up | 1,234.7 ms |
| 64 exact valid relay transactions | 191.9 ms / 333.5 tx/s |
| Local HTTP admission p95 | 0.67 ms |
| Confirmation propagation | 158.1 ms |
| Full chain replay and actual cache comparison | 516.4 ms |
| Isolated node restart | 309.2 ms |
| Prior v0.8.5 full replay | 469.8 ms |
| Steady combined node RSS | 185,436 KiB |
| Sampled combined peak node RSS | 190,528 KiB |
| Individual catch-up high-water RSS (A / B) | 84,644 / 105,068 KiB |

The test passed in 7.37 seconds. RSS was sampled from the two actual Linux child processes, excluding the fixture-generator harness; wall times were measured on a co-loaded host, not a controlled before/after comparison. The synthetic chain has modest transaction density and Regtest timing/rewards, not a representative live Mainnet fleet. Neither the 32 MiB retained relay-queue bound nor the earlier small-fixture benchmark is a bound on total process RAM. No real funds, public traffic, or production signing were used.

```sh
COIN_COMPAT_NODE=/path/to/hash-verified-v0.8.5-node \
  cargo test --release --locked --test long_history_qualification \
  -- --ignored --nocapture --test-threads=1
```
