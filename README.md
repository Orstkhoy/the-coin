<div align="center">

# The Coin (`COIN`)

**A Bitcoin-architecture Layer-1 cryptocurrency implemented in Rust, with a native Android Miner & Wallet, LedgerHQ mobile wallet source, Desktop Miner, The Coin Studio, and a Block Explorer with local key generation.**

[![Latest Release](https://img.shields.io/github/v/release/Orstkhoy/the-coin?style=for-the-badge&color=f59c1e&label=Release)](https://github.com/Orstkhoy/the-coin/releases/latest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/Orstkhoy/the-coin/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/Orstkhoy/the-coin/actions/workflows/ci.yml)
[![Rust 2021](https://img.shields.io/badge/Rust-2021-DEA584?style=for-the-badge&logo=rust&logoColor=black)](Cargo.toml)
[![Android Kotlin](https://img.shields.io/badge/Android-Jetpack%20Compose-7F52FF?style=for-the-badge&logo=kotlin&logoColor=white)](android/)
[![Mobile FFI](https://img.shields.io/badge/Mobile-Expo%20%2B%20Rust%20FFI-000020?style=for-the-badge&logo=expo&logoColor=white)](mobile/)
[![Platforms](https://img.shields.io/badge/Downloads-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-2ea44f?style=for-the-badge)](https://github.com/Orstkhoy/the-coin/releases/latest)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/3jSa6EQeUm)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

[Live Network](#live-mainnet-v2-network) · [Downloads](#downloads) · [Version 0.8.6 changes](#version-086--wallet-recovery-and-efficient-relay) · [Monetary Policy](#mainnet-v2-monetary-policy--consensus-v070) · [Applications](#applications--feature-highlights) · [Architecture](#architecture) · [Building](#building-from-source) · [Docs](docs/README.md) · [Changelog](CHANGELOG.md)

</div>

> **Goal:** Deliver a self-contained, non-custodial Layer-1 cryptocurrency ecosystem — consensus full node, public block explorer with local key generation, desktop/mobile wallets, optional hardware LedgerHQ signing, and native CPU miners — built from first principles in Rust, Kotlin, and TypeScript with zero premine and a hard **42,000 COIN** cap.

---

## Live Mainnet v2 Network

| Resource | Endpoint / Value |
| --- | --- |
| **Live Public Mainnet v2 Explorer** | https://the-coin-mainnet-production.up.railway.app |
| **Public Mainnet v2 P2P Seed Node** | `iriguchi.proxy.rlwy.net:57364` (Protocol `70017`, Magic `CON2`) |
| **Latest Prebuilt Releases** | https://github.com/Orstkhoy/the-coin/releases/latest |
| **Community Discord** | https://discord.gg/3jSa6EQeUm |

---

## Downloads

The [changelog](CHANGELOG.md) and source-building guidance describe changes in this checkout. Only the assets of a completed, independently approved publication are a released build; check the tag on the actual download.

Reviewed and promoted releases publish the following artifacts on [**GitHub Releases**](https://github.com/Orstkhoy/the-coin/releases/latest):

| Platform | Package | Quick Start |
| --- | --- | --- |
| **Android (Native Miner & Wallet)** | `the-coin-android.apk` | Production-signed APK for Android 8.0+ (API 26+) — HD wallet, AES-256-GCM vault, native CPU miner, and built-in Explorer |
| **Android (LedgerHQ Mobile Wallet)** | `the-coin-mobile-ledger-android-unsigned.apk` | Expo + Rust FFI Ledger BLE wallet for Android 11+ (API 30+; sign with your keystore via `apksigner` or build locally via `mobile/`) |
| **Windows x64** | `the-coin-miner-windows-x86_64.exe` · `the-coin-wallet-windows-x86_64.exe` · `the-coin-windows-x86_64.exe` | Double-click `the-coin-miner` for Miner & Wallet, `the-coin-wallet` for The Coin Studio, or run `the-coin serve` for a full node |
| **macOS (`arm64`)** | `the-coin-miner-macos-arm64` · `the-coin-wallet-macos-arm64` · `the-coin-macos-arm64` | `chmod +x` and run `./the-coin-miner-macos-arm64` (or `the-coin-wallet` / `the-coin`) |
| **Linux x64** | `the-coin-miner-linux-x86_64` · `the-coin-wallet-linux-x86_64` · `the-coin-linux-x86_64` | `chmod +x` and run `./the-coin-miner-linux-x86_64` (or `the-coin-wallet` / `the-coin`) |

*(Verify downloads against the `SHA256SUMS-*.txt` files published alongside each release.)*

Windows x64 desktop binaries are checksummed but not Authenticode-signed; they require the [Microsoft Visual C++ x64 runtime](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist) and an installed supported Chromium-family browser for app-window mode (e.g. Edge or Chrome). Linux dynamically linked releases require compatible system C/C++ runtime libraries. macOS builds target Apple silicon, not Intel. The iOS wallet is source-only; static iOS exports are not an installable IPA. The separate Expo Android APK is unsigned and must be signed by its user before installation; upgrading that app requires the same user-controlled signing key.

Close all older wallet and node processes before an upgrade. New-version wallet-using entrypoints hold a cooperative exclusive lock for each local wallet directory; local-chain writers separately hold the redb database handle. Do not remove the stable lock file or run an older version concurrently against the same wallet files. Explicit remote/offline Studio modes use wallet stores only and do not write an unrelated local chain. Use separate data directories for separate nodes and networks.

Before funding a wallet, complete a restore test in a disposable profile. A BIP-39 recovery requires the exact phrase **and** any BIP-39 passphrase plus the correct account/path; independently imported keys and hardware signers have their own recovery requirements. A locally queued payment, peer acknowledgment and on-chain confirmation are different states. Never rely on one green status message as proof of finality.

---

## Version 0.8.6 — Wallet recovery and efficient relay

Version 0.8.6 protects recovery roots and independent keys, requires verified funding and exact transaction previews, puts explicit bounds and backpressure on relay queues, and fixes durable node admission. It introduces independently reviewed artifact staging and publication; check the [latest published release](https://github.com/Orstkhoy/the-coin/releases/latest) for actually released binaries. See the [complete changelog](CHANGELOG.md), [release review procedure](docs/RELEASE_READINESS.md), and [measured relay results](docs/RELAY_BENCHMARK.md).

## Previous update — `v0.8.5` (Security, Reliability & CI/CD Hardening)

- **Desktop Vault Export Gating & Passphrase Backoff:** Stopped returning plaintext existing mnemonics from `POST /api/standalone/init`, `POST /api/wallets/init-hd`, and `POST /api/wallets/quick-setup` (all secret reads now require passphrase-verified export endpoints), and enforced exponential `unlock_backoff` on `current_passphrase` checks in `POST /api/wallets/encrypt` across both `the-coin-wallet` and `the-coin-miner`.
- **Android & Mobile Hardening:** Moved Mobile `rpcAuth` Basic Auth credentials from plaintext `AsyncStorage` into hardware-backed `react-native-keychain` (`org.thecoin.wallet.rpc.<network>`) with automatic one-time migration; added AAD binding (`ks|<version>|<iv>`) to Android Keystore AES-GCM envelopes, restricted non-AAD fallback strictly to `version == null` legacy envelopes, made `WalletVault.isEncrypted()` fail closed, disabled `OkHttpClient` redirects, and stopped background CPU mining in `MainActivity.onStop()`.
- **Core P2P, RPC, Explorer & Ledger Reliability:** Routed fork-recovery `GetAddr` polling through `connect_with_timeout_for_network`, paginated `GetHeaders`/`GetBlocks` before cloning under lock, rejected `Transfer-Encoding` in RPC & Explorer HTTP parsers, enforced `MAX_SUBMITBLOCK_TXS` on JSON `submitblock`, added `(tip_hash, height, mempool)` response caching for `/api/status` and `/metrics`, bounded Ledger APDU varint allocations, made `Wallet::sign_schnorr` fail closed on Taproot key parity mismatch, and hardened desktop send confirmation prompts + clipboard auto-clear.
- **CI/CD Supply Chain:** Pinned all GitHub Actions in `ci.yml` and `release.yml` to immutable 40-character commit SHAs, pinned `cargo-ndk` to `4.1.2`, and added `healthcheckPath` to `railway.json` and `render.yaml`.

<details>
<summary><strong>Previous Releases (v0.3.0 – v0.8.4)</strong> — click to expand</summary>

| Version | Highlights |
| :--- | :--- |
| **`v0.8.4`** | Full two-round security & cross-app parity audit across 49 files: `Dockerfile` `web/` copy, unified BIP-341 Taproot (`coin1p...`) derivation & canonical signing, strict post-activation `bitcoinconsensus::verify`, incremental `redb` mempool persistence, JSON-RPC Basic Auth, single-use desktop `?boot=` auth, Android AES-GCM AAD + Send confirmation, and Mobile BLE mutex & SPV header caching |
| **`v0.8.3`** | Dedicated top-level `web/` directory for embedded UIs, cross-UI bug fixes across Explorer, Miner, Studio, Android, and Mobile, and one-click `.json` wallet backup export with Confirm Passphrase guard |
| **`v0.8.2`** | Production-signed native Android release APK (`the-coin-android.apk`) via `android-production-signing` environment with temporary keystore cleanup and `apksigner` SHA-256 certificate verification |
| **`v0.8.1`** | Second full audit hardening release (PR #5): RBF multi-internal-output preservation, concrete `audit_rules_height` activation, `sigops_cost_with_prevouts`, incremental `redb` UTXO diffs, Explorer direct P2P relay, Prometheus `/metrics`, RPC `submitblock`, and Android/Mobile vault hardening |
| **`v0.8.0`** | Consensus & security audit hardening (PR #2), persisted `redb` UTXO table / O(N) mempool overlay / shared node state (PR #3), and major features (PR #4): `getblocktemplate`, Prometheus `/metrics`, BIP-342 Tapscript opcodes, Studio batch `send-many` / coin control / BIP-329 labels / RBF `bump-fee`, Mobile Send Max & QR scanner, and Android multi-wallet management |
| **`v0.7.3`** | Fixed `mobile-wallet` GitHub Actions release job (`cargo-ndk`, Android SDK/NDK/CMake) for automated LedgerHQ Mobile APK publishing |
| **`v0.7.2`** | Added non-custodial iOS & Android **LedgerHQ Mobile Wallet (`mobile/`)** backed by native Rust FFI/JNI (`mobile/core`), Ledger BLE signing, BIP-388 Wallet Policies, PSBTv0/v2, BBQr air-gapped QR transfers, and SPV Merkle verification |
| **`v0.7.1`** | Added native **Kotlin + Jetpack Compose Android App (`android/`, `the-coin-android.apk`)** with on-device BIP-39/32/84 HD wallet, AES-256-GCM vault, multi-threaded SHA-256d CPU miner, BIP-143 signing, and built-in Explorer |
| **`v0.7.0`** | **Mainnet v2 Hard Genesis Reset (`CON2`)**: `0.10000000 COIN` block subsidy, `42,000 COIN` max supply, `0x1d01ffff` starting PoW, 12-block retarget, and consensus-enforced 10× difficulty throttle at a dynamic scheduled-emission threshold (`15 → 1 COIN/24h`) |
| **`v0.6.1`** | In-memory unlocked wallet caching, Confirm Passphrase & `Lock Vault`, BIP-39 HD auto-discovery, `GetMempool` relay, 500-block `GetBlocksRange` sync, unified `balance.rs` breakdown & Activity engine, and Send Max + dry-run Fee Preview |
| **`v0.6.0`** | Consensus & security audit hardening, shared desktop runtime (`src/desktop.rs`), Liner OLED Dark + Apple Light UI refresh, and Studio API fixes |
| **`v0.5.5`** | Standalone double-clickable **The Coin Miner & Wallet** (`the-coin-miner`) desktop app integrated into multi-platform Release CI |
| **`v0.5.4`** | Lowered Mainnet coinbase maturity from `100` to `6` confirmations |
| **`v0.5.3`** | Shared process-wide `Arc<redb::Database>` MVCC handle for concurrent P2P + Explorer access |
| **`v0.5.2`** | CGNAT/proxy-safe P2P rate limiting (`100.64.0.0/10`), 10-minute ban expiry, and proxy-aware `X-Forwarded-For` HTTP rate limiting |
| **`v0.5.1`** | Added **The Coin Studio (`the-coin-wallet`)** with LedgerHQ APDU engine, BIP-388 Wallet Policies, PSBTv0/PSBTv2, and watch-only xpubs |
| **`v0.5.0`** | Embedded `redb` ACID B-tree storage engine, P2P/HTTP rate limiting & CSP hardening, and 100% client-side offline browser wallet generator |
| **`v0.4.0`** | Web Wallet & Send UI, unified cloud `serve` mode, and Railway & Render deployment configs |
| **`v0.3.0`** | Canonical fair-launch Genesis block, P2P peer discovery, multi-threaded CPU miner, Web Block Explorer, and Docker/Release CI |

See **[CHANGELOG.md](CHANGELOG.md)** for the complete version history from `v0.3.0` onward.

</details>

---

## Mainnet v2 Monetary Policy & Consensus (`v0.7.0+`)

| Parameter | Mainnet v2 Value |
| --- | --- |
| **Genesis Block #0 Hash** | `0000516e37fb7ff90715e4fedc65dd6f70baa39223814114da00db56dfb6be23` (`nonce 48320`, `0` premine) |
| **Block Reward (Subsidy)** | **`0.10000000 COIN`** per block (10 blocks = 1 COIN; halves every `210,000` blocks) |
| **Nominal upper bound / scheduled subsidy maximum** | **`42,000.00000000 COIN`** / **`41,999.88320000 COIN`** after integer rounding; actual issued value can be lower |
| **Starting PoW Target (Block #1)** | `0x1d01ffff` (~2.15B expected hashes; difficulty floor `0x1d07ffff`) |
| **Target Block Time & Retarget** | `600s` (10 min) · fast retarget every **`12` blocks** (~2 hours, clamped `4×`) |
| **Coinbase Maturity** | `6` confirmations |
| **Dynamic 24h emission threshold** | `max(1.0 COIN, 15.0 * 500 / (500 + scheduled_subsidy_so_far))` (`15 COIN` at launch → `1 COIN` floor) |
| **24h threshold throttle** | **10× harder PoW difficulty** when the chain-timestamp window reaches the threshold (not an absolute issuance/day cap; no wall-clock-only recovery guarantee) |
| **Address Formats** | Native SegWit v0 (`coin1q...`), Taproot v1 (`coin1p...`), Legacy P2PKH (`C...`), P2SH (`P...`) |
| **Network Magic** | `CON2` (cleanly isolated from legacy v1 nodes) |

See [**`docs/MONETARY_POLICY.md`**](docs/MONETARY_POLICY.md) for the exact integer halving schedule and illustrative emission simulations. The schedule specifies an upper bound, not a measured circulating supply or a guaranteed first-year issuance.

---

## Applications & Feature Highlights

| Application | Stack & Artifact | Highlights |
| --- | --- | --- |
| **LedgerHQ Mobile Wallet** | Expo / React Native + Rust FFI (`mobile/`) · `the-coin-mobile-ledger-android-unsigned.apk` | Shared Rust core (`mobile/core`) over JNI & iOS XCFramework; Ledger BLE signing implementation, BIP-388 policies, PSBTv0/v2, `sortedmulti`, BBQr air-gapped QR, SPV Merkle proofs, and Keychain/Keystore biometric security |
| **Native Android App** | Kotlin + Jetpack Compose (`android/`) · `the-coin-android.apk` | 100% native Material 3 wallet, AES-256-GCM + Keystore/PBKDF2-600k vault, multi-threaded SHA-256d CPU miner (`CON2`), live 500ms hashrate sparkline, 24h threshold meter, BIP-143/Legacy on-device signing, Send Max, and built-in Explorer |
| **Desktop Miner & Wallet** | Rust + Embedded UI (`src/bin/the-coin-miner/`) · `the-coin-miner` | Double-clickable desktop app with zero-allocation SHA-256d midstate CPU miner, ChaCha20-Poly1305 vault, BIP-39 HD auto-discovery, full Balance & Activity engine, dry-run Fee Preview, Send Max sweep, and `GetMempool` sync |
| **The Coin Studio** | Rust + LedgerHQ APDU (`src/bin/the-coin-wallet.rs`) · `the-coin-wallet` | Advanced desktop & CLI wallet with opt-in Ledger HID (`--features hardware-hid`; default release builds omit HID), BIP-388 Wallet Policies, PSBTv0/v2 workbench, watch-only xpubs, batch `send-many`, coin control & UTXO freezing, BIP-329 labels, and CLI RBF `bump-fee` |
| **Core Full Node & Explorer** | Rust + `redb` (`src/main.rs`, `src/explorer.rs`) · `the-coin` | ACID `redb` B-tree MVCC storage with persisted UTXO index, paginated up-to-500-block `GetBlocksRange` + `GetMempool` P2P networking, authenticated JSON-RPC (`getblocktemplate`, `submitblock`), Prometheus `/metrics`, and Web Explorer with local wallet generation |

<details>
<summary><strong>Detailed Application Breakdown</strong> — click to expand</summary>

### 1. LedgerHQ Mobile Wallet source — iOS & Android (`mobile/`)

The repository has Android and iOS integration source; releases include an unsigned Android APK, not an iOS binary. Software Ledger fixtures are not real-device qualification of the BLE integration; verify on the specific device and firmware before relying on it.
- **Shared Native Rust Core (`mobile/core/`, `coin-mobile`):** Reuses `the-coin`'s BIP-388 WalletPolicy, BIP-174 PSBTv0 / BIP-370 PSBTv2, BIP-143 SegWit / BIP-341 Taproot / Legacy signing & chain verification, Ledger `CoinSelect` (BnB) / `DeepFirst` / `Merge` UTXO picker, and SPV Merkle inclusion proof verifier over JNI (Android) and C FFI XCFramework (iOS).
- **Hardware & Air-Gapped Signing:** Implements Bluetooth BLE signing with compatible Ledger devices (`@ledgerhq/react-native-hw-transport-ble`, a deprecated dependency to migrate and qualify separately) using `ledger_bitcoin_client` + `paranoid_client` address checks, supports M-of-N `sortedmulti` multisig combine, and encodes/scans multi-part **BBQr** QR codes for air-gapped PSBTs.
- **OS-Level Security:** Uses iOS Keychain / Android Keystore for local secrets and RPC credentials, with supported-device authentication, screen-capture controls and background lock. Private keys remain local in these flows; address and transaction lookups are visible to the selected explorer/RPC service and may be linkable.

### 2. Native Android Miner & Wallet App (`android/`)
- **On-Device Non-Custodial Wallet:** BIP-39 12-word wallet creation and 12/24-word restoration with checksum validation, BIP-32/BIP-84 (`coin1q...`) & BIP-44 (`C...`) HD key derivation, raw private key import with auto-format detection, and **AES-256-GCM + AAD** (Keystore & PBKDF2-HMAC-SHA256 600k rounds) encrypted local vault with Lock/Unlock.
- **Native Multi-Threaded SHA-256d CPU Miner:** Connects over TCP (`CON2`) to `iriguchi.proxy.rlwy.net:57364`, auto-switches stale block templates, displays a real-time **500ms hashrate sparkline** and **24-hour emission threshold** meter (`1× NORMAL` vs `10× THROTTLE`), supports Eco/Balanced/Full thread sliders, stops cleanly on background, and broadcasts mined blocks directly to Mainnet.
- **Transactions & Explorer:** Hero **Available to Send** breakdown (`Available`, `Maturing`, `Pending In`, `Pending Out`), QR Receive, filterable Activity, on-device BIP-143 SegWit & Legacy signing with Economy/Standard/Priority fees, **Send Max (Sweep)**, `OP_RETURN` memos (up to 80 bytes), BIP-125 RBF, dry-run Fee Preview, and universal Explorer search.

### 3. The Coin Miner & Wallet Desktop App (`src/bin/the-coin-miner/`)
- Shared desktop window launcher (`src/desktop.rs`) with Liner OLED Dark + Apple Light theme toggle and per-session 256-bit Bearer authentication.
- ChaCha20-Poly1305 + PBKDF2 vault encryption with Confirm Passphrase, exponential unlock backoff, instant in-memory unlocked wallet caching, `Lock Vault`, and **BIP-39 HD auto-discovery** (scans BIP84/BIP86/BIP44 addresses on-chain & mempool).
- Unified balance & activity engine (`src/balance.rs`), dry-run **Preview Fee & Size** (`POST /api/send/preview`), **Send Max (Sweep)** with 546-unit dust folding, send confirmation prompts, clipboard auto-clear, and automatic `GetMempool` + chunked `GetBlocksRange` P2P syncing.

### 4. The Coin Studio (`src/bin/the-coin-wallet.rs`)
- **LedgerHQ APDU** implementation with optional hardware wallet support (`--features hardware-hid`; default release binaries omit HID), **BIP-388** Wallet Policies, **BIP-174 PSBTv0** & **BIP-370 PSBTv2** creation/signing/combining/finalizing, watch-only xpub accounts, WIF import/export, multisig co-signing, batch `send-many`, coin control, BIP-329 labels, RBF `bump-fee`, and built-in CPU miner.

**Recovery:** The Studio full backup is separate from the seed-only export. Encrypt both stores first, save the encrypted backup bundle, and test the offline restore in an unused directory using `the-coin-wallet --network <network> --offline --data-dir <fresh-dir> restore-backup --file <bundle.json>` with the backup passphrase supplied locally (`THE_COIN_WALLET_PASSPHRASE`). Verify addresses before using the restored wallet. A BIP-39 account passphrase and any hardware signer's recovery credentials must be kept separately, and restoring must not overwrite live files. If a restore is interrupted, keep the original bundle and use a new empty directory.

### 5. Core Full Node, P2P Seed & Public Explorer (`src/main.rs`, `src/explorer.rs`)
- **ACID Storage (`src/storage.rs`):** Embedded `redb` B-tree database (`chain.redb`) with a shared `Arc<redb::Database>` MVCC handle, persisted UTXO & block-hash indexes. Keep separate data directories for networks; a mismatch must not silently overwrite an existing chain.
- **P2P Networking (`src/network.rs`):** `GetTip`/`Tip`, up-to-500-block incremental `GetBlocksRange` sync, `GetMempool`/`Mempool` relay, CGNAT/proxy-safe rate limiting (`100.64.0.0/10`), SSRF protection, and auto-expiring peer bans. The [relay benchmark](docs/RELAY_BENCHMARK.md) reports private, reproducible loopback before/after measurements without claiming a mainnet or whole-process RAM limit.
- **Block Explorer (`src/explorer.rs`):** Public lookup portal with `POST /api/tx` signed transaction submission, status/Prometheus `/metrics`, per-IP `X-Forwarded-For` rate limiting and CSP headers. Wallet generation is local to the served browser code; unrelated polling and lookup requests still contact the server. Queries identify addresses/transactions to the service, which is not an anonymity guarantee or a formal zero-knowledge proof system. Use a self-hosted trusted build for greater privacy.

</details>

---

## Architecture

```mermaid
flowchart TB
    subgraph Core["Rust Core & Full Node (src/)"]
        Consensus["Consensus & PoW Engine\n(constants · block · blockchain · difficulty · script)"]
        Storage["Embedded ACID MVCC Storage\n(redb B-tree Blocks, UTXOs & Mempool)"]
        P2P["TCP P2P Network\n(Magic: CON2 · Protocol 70017 · Port 8333)"]
        Explorer["Block Explorer & RPC\n(explorer.rs · rpc.rs · web/explorer.html)"]
        Consensus --> Storage
        P2P <--> Consensus
        Explorer --> Storage
    end

    subgraph Desktop["Desktop Applications (src/bin/ + web/)"]
        Miner["the-coin-miner\nStandalone CPU Miner & Wallet (web/miner.html)"]
        Studio["the-coin-wallet\nThe Coin Studio: BIP-388 · PSBT · Ledger (web/studio.html)"]
    end

    subgraph MobileApps["Mobile Applications"]
        Android["Native Android App (android/)\nKotlin + Jetpack Compose · Keystore Vault · CPU Miner"]
        Expo["LedgerHQ Mobile Wallet (mobile/)\nExpo / React Native + mobile/core Rust FFI · BLE · BBQr"]
    end

    Miner <--> P2P
    Miner --> Explorer
    Studio --> Explorer
    Android <--> P2P
    Android --> Explorer
    Expo --> Explorer
```

See the [**Documentation Hub (`docs/README.md`)**](docs/README.md), [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md), and [**`docs/MONETARY_POLICY.md`**](docs/MONETARY_POLICY.md) for full technical specifications and audit history.

## Repository Structure

| Path | Description |
| --- | --- |
| `src/` | Core Rust blockchain library, consensus/Script VM, `redb` storage, P2P/RPC/Explorer backend, and desktop binaries (`src/bin/the-coin-wallet.rs`, `src/bin/the-coin-miner/`) |
| `web/` | Embedded web UIs (`web/explorer.html`, `web/studio.html`, `web/miner.html`) compiled into their respective Rust binaries via `include_str!` |
| `android/` | Native Kotlin + Jetpack Compose Material 3 Android Miner, Wallet & Explorer app (`com.thecoin.wallet`) |
| `mobile/` | Cross-platform Expo / React Native + Rust FFI (`mobile/core`) LedgerHQ Mobile Wallet for iOS & Android (`org.thecoin.wallet`) |
| `docs/` | Central [Documentation Hub](docs/README.md), architecture overview, Mainnet v2 monetary policy, and security audit reports |
| `tests/` | Rust protocol, consensus, and script integration tests |
| `vendor/` | Vendored `ledger_bitcoin_client` crate |
| `.github/` | SHA-pinned CI & multi-platform Release workflows, PR template, and Issue forms |

---

## Building from Source

### Desktop & Full Node (Rust)

```bash
# Run full workspace unit & integration test suite
cargo test --workspace --locked

# Build all 3 Rust binaries (the-coin, the-coin-wallet, the-coin-miner)
cargo build --release --locked --bins

# Launch standalone Miner & Wallet desktop app (Mainnet v2)
./target/release/the-coin-miner

# Launch The Coin Studio desktop app (Mainnet v2)
./target/release/the-coin-wallet --network mainnet

# Run all-in-one P2P node + Block Explorer
./target/release/the-coin --network mainnet --data-dir .the-coin-mainnet serve
```

<details>
<summary><strong>Native Android, LedgerHQ Mobile, Docker & Environment Variables</strong> — click to expand</summary>

### Native Android App (`android/`)
Requires **JDK 17** and **Android SDK 36**:
```bash
cd android
./gradlew testDebugUnitTest   # JVM crypto, BIP-39/32, SegWit TxBuilder & encrypted vault tests
./gradlew assembleRelease     # Build release APK (app/build/outputs/apk/release/app-release.apk)
```

### LedgerHQ Mobile Wallet (`mobile/`)
Requires **Node 22**, **Rust**, `cargo-ndk` `4.1.2` (Android), and Xcode (iOS):
```bash
cd mobile
npm ci
npm run test       # Rust FFI core tests (BIP-39/32/84/86, PSBTv0/v2, sortedmulti, Ledger APDU, SPV)
npm run typecheck  # TypeScript strict check
npm run android    # Build & run on Android device/emulator
npm run ios        # Build CoinCore.xcframework & run on iOS (macOS + Xcode)
```

### Docker / Self-Hosted Node
```bash
docker compose up -d --build
```
Deployment manifests for Railway ([`railway.json`](railway.json)) and Render ([`render.yaml`](render.yaml)) are also included with lightweight `/api/health` readiness checks (serving relay worker alive, without serializing chain state).

### Node topology & operational checks

Use one live owner of a chain data directory. The combined `serve` command hosts the shared node and Explorer. `/api/health` reports relay readiness and bounded queue counters; `/api/status` reports chain state. Readiness is not a guarantee of peer reachability, current chain sync, or transaction confirmation. To use authenticated RPC as well, add `--rpc-listen 127.0.0.1:8332` to that same command. RPC uses HTTP Basic Auth and does not provide native TLS: bind to loopback or use a separately secured authenticated TLS reverse proxy, never expose unencrypted credentials directly to the Internet. The authenticated request envelope is bounded at 8 MiB (with aggregate backpressure); use native binary-hex `submitblock` for large templates. The public signed-transaction Explorer submission endpoint retains its smaller 512 KiB body limit; larger valid transactions use authenticated RPC or P2P. Standalone `rpc` and `explorer` are for an otherwise inactive data directory; do not start a second process against a running node. Standalone RPC can queue locally but does not relay, and the standalone Explorer does not accept signed-payment submission. Back up the data directory before changing software and use separate directories for Mainnet, Testnet and Regtest. Legacy JSON migration preserves the original recovery source and any existing archival backup when the archive filename already exists or the filesystem cannot safely create it without clobbering. Run `the-coin --network <network> --data-dir <path> verify` against a stopped node for replay/integrity checks.

For a reachable public seed behind a proxy or alternate external port, configure an explicit public `--advertise <host:port>`; do not advertise the private bind address or a wildcard. Specify a trusted local peer literally when running a co-located miner. The node only treats queue admission as local submission, and peer acknowledgment is not transaction finality.

For release automation, the tagged build workflow stages a complete artifact set bound to its exact reviewed commit/run/attempt and manifest digest, without publishing. A separately authorized protected promotion workflow verifies those exact QA-reviewed bytes and the latest prior release, creates a draft, downloads and verifies its assets, and only then publishes. See [release readiness and promotion](docs/RELEASE_READINESS.md). An existing tag release is never overwritten by an automatic retry.

### Environment Variables & Custom Miner Notes
- **`THE_COIN_RPC_USER` + `THE_COIN_RPC_PASSWORD`** — Server-side RPC credentials; otherwise the node uses an authentication cookie. `THE_COIN_RPC_AUTH` (`user:password`) is a desktop wallet client setting, not a node authentication setting.
- **`THE_COIN_WALLET_PASSPHRASE`** — Provide the encrypted wallet vault passphrase via environment variable for headless or automated node/wallet workflows.
- **Custom Miner Coinbase Height Convention** — Custom miners constructing block templates must follow The Coin’s native transaction identifiers, merkle construction and **88-byte** header serialization as well as the **8-byte little-endian (LE)** coinbase height. The RPC methods resemble Bitcoin Core, but Bitcoin wire transaction/hash and 80-byte header assumptions are not drop-in compatible. Use The Coin-native integration and test on regtest before connecting to public networks.

</details>

See [**`CONTRIBUTING.md`**](CONTRIBUTING.md) for local verification checklists and consensus-safety rules, and [**`SECURITY.md`**](SECURITY.md) for private vulnerability reporting.

---

## License

MIT License — see [LICENSE](LICENSE).
