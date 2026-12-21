<div align="center">

# The Coin (`COIN`)

**An ultra-scarce, fair-launch Bitcoin-architecture Layer-1 cryptocurrency built from scratch in Rust — with a native Android Miner & Wallet, LedgerHQ iOS/Android Mobile Wallet, Desktop Miner, The Coin Studio, and Zero-Knowledge Block Explorer.**

[![Latest Release](https://img.shields.io/github/v/release/Orstkhoy/the-coin?style=for-the-badge&color=f59c1e&label=Release)](https://github.com/Orstkhoy/the-coin/releases/latest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/Orstkhoy/the-coin/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/Orstkhoy/the-coin/actions/workflows/ci.yml)
[![Rust 2021](https://img.shields.io/badge/Rust-2021-DEA584?style=for-the-badge&logo=rust&logoColor=black)](Cargo.toml)
[![Android Kotlin](https://img.shields.io/badge/Android-Jetpack%20Compose-7F52FF?style=for-the-badge&logo=kotlin&logoColor=white)](android/)
[![Mobile FFI](https://img.shields.io/badge/Mobile-Expo%20%2B%20Rust%20FFI-000020?style=for-the-badge&logo=expo&logoColor=white)](mobile/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-2ea44f?style=for-the-badge)](https://github.com/Orstkhoy/the-coin/releases/latest)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/3jSa6EQeUm)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

[Live Network](#live-mainnet-v2-network) · [Downloads](#downloads) · [Latest Update (v0.8.5)](#latest-update--v085-security-reliability--cicd-hardening) · [Monetary Policy](#mainnet-v2-monetary-policy--consensus-v070) · [Applications](#applications--feature-highlights) · [Architecture](#architecture) · [Building](#building-from-source) · [Docs](docs/README.md) · [Changelog](CHANGELOG.md)

</div>

> **Goal:** Deliver a self-contained, 100% non-custodial Layer-1 cryptocurrency ecosystem — consensus full node, zero-knowledge explorer, desktop/mobile wallets, hardware LedgerHQ signing, and native CPU miners — built from first principles in Rust, Kotlin, and TypeScript with zero premine and a hard **42,000 COIN** cap.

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

Prebuilt binaries and APKs for every release are published automatically on [**GitHub Releases**](https://github.com/Orstkhoy/the-coin/releases/latest):

| Platform | Package | Quick Start |
| --- | --- | --- |
| **Android (Native Miner & Wallet)** | `the-coin-android.apk` | Production-signed APK for Android 8.0+ (API 26+) — HD wallet, AES-256-GCM vault, native CPU miner, and built-in Explorer |
| **Android (LedgerHQ Mobile Wallet)** | `the-coin-mobile-ledger-android-unsigned.apk` | Expo + Rust FFI Ledger BLE wallet for Android 11+ (API 30+; sign with your keystore via `apksigner` or build locally via `mobile/`) |
| **Windows x64** | `the-coin-miner-windows-x86_64.exe` · `the-coin-wallet-windows-x86_64.exe` · `the-coin-windows-x86_64.exe` | Double-click `the-coin-miner` for Miner & Wallet, `the-coin-wallet` for The Coin Studio, or run `the-coin serve` for a full node |
| **macOS (`arm64`)** | `the-coin-miner-macos-arm64` · `the-coin-wallet-macos-arm64` · `the-coin-macos-arm64` | `chmod +x` and run `./the-coin-miner-macos-arm64` (or `the-coin-wallet` / `the-coin`) |
| **Linux x64** | `the-coin-miner-linux-x86_64` · `the-coin-wallet-linux-x86_64` · `the-coin-linux-x86_64` | `chmod +x` and run `./the-coin-miner-linux-x86_64` (or `the-coin-wallet` / `the-coin`) |

*(Verify downloads against the `SHA256SUMS-*.txt` files published alongside each release.)*

---

## Latest Update — `v0.8.5` (Security, Reliability & CI/CD Hardening)

- **Desktop Vault Export Gating & Passphrase Backoff:** Stopped returning plaintext existing mnemonics from `POST /api/standalone/init`, `POST /api/wallets/init-hd`, and `POST /api/wallets/quick-setup` (all secret reads now require passphrase-verified export endpoints), and enforced exponential `unlock_backoff` on `current_passphrase` checks in `POST /api/wallets/encrypt` across both `the-coin-wallet` and `the-coin-miner`.
- **Android & Mobile Hardening:** Moved Mobile `rpcAuth` Basic Auth credentials from plaintext `AsyncStorage` into hardware-backed `react-native-keychain` (`org.thecoin.wallet.rpc.<network>`) with automatic one-time migration; added AAD binding (`ks|<version>|<iv>`) to Android Keystore AES-GCM envelopes, restricted non-AAD fallback strictly to `version == null` legacy envelopes, made `WalletVault.isEncrypted()` fail closed, disabled `OkHttpClient` redirects, and stopped background CPU mining in `MainActivity.onStop()`.
- **Core P2P, RPC, Explorer & Ledger Reliability:** Routed fork-recovery `GetAddr` polling through `connect_with_timeout_for_network`, paginated `GetHeaders`/`GetBlocks` before cloning under lock, rejected `Transfer-Encoding` in RPC & Explorer HTTP parsers, enforced `MAX_SUBMITBLOCK_TXS` on JSON `submitblock`, added `(tip_hash, height, mempool)` response caching for `/api/status` and `/metrics`, bounded Ledger APDU varint allocations, made `Wallet::sign_schnorr` fail closed on Taproot key parity mismatch, and hardened desktop send confirmation prompts + clipboard auto-clear.
- **CI/CD Supply Chain:** Pinned all GitHub Actions in `ci.yml` and `release.yml` to immutable 40-character commit SHAs, pinned `cargo-ndk` to `3.5.4`, and added `healthcheckPath` to `railway.json` and `render.yaml`.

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
| **`v0.7.0`** | **Mainnet v2 Hard Genesis Reset (`CON2`)**: `0.10000000 COIN` block subsidy, `42,000 COIN` max supply, `0x1d01ffff` starting PoW, 12-block retarget, and consensus-enforced dynamic 24h global emission ceiling (`15 → 1 COIN/24h`) with 10× difficulty throttle |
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
| **Maximum Total Supply** | **`42,000.00000000 COIN`** |
| **Starting PoW Target (Block #1)** | `0x1d01ffff` (~2.15B expected hashes; difficulty floor `0x1d07ffff`) |
| **Target Block Time & Retarget** | `600s` (10 min) · fast retarget every **`12` blocks** (~2 hours, clamped `4×`) |
| **Coinbase Maturity** | `6` confirmations |
| **Dynamic 24h Global Ceiling** | `max(1.0 COIN, 15.0 * 500 / (500 + total_mined_all_time))` (`15 COIN/24h` at launch → `1 COIN/24h` floor) |
| **24h Ceiling Throttle** | **10× harder PoW difficulty** (consensus-enforced, non-compounding, auto-recovers after 24h cooldown) |
| **Address Formats** | Native SegWit v0 (`coin1q...`), Taproot v1 (`coin1p...`), Legacy P2PKH (`C...`), P2SH (`P...`) |
| **Network Magic** | `CON2` (cleanly isolated from legacy v1 nodes) |

See [**`docs/MONETARY_POLICY.md`**](docs/MONETARY_POLICY.md) for the complete integer halving schedule and 180-year emission simulation.

---

## Applications & Feature Highlights

| Application | Stack & Artifact | Highlights |
| --- | --- | --- |
| **LedgerHQ Mobile Wallet** | Expo / React Native + Rust FFI (`mobile/`) · `the-coin-mobile-ledger-android-unsigned.apk` | Shared Rust core (`mobile/core`) over JNI & iOS XCFramework; Ledger Nano X/Stax/Flex BLE signing, BIP-388 policies, PSBTv0/v2, `sortedmulti`, BBQr air-gapped QR, SPV Merkle proofs, and Keychain/Keystore biometric security |
| **Native Android App** | Kotlin + Jetpack Compose (`android/`) · `the-coin-android.apk` | 100% native Material 3 wallet, AES-256-GCM + Keystore/PBKDF2-600k vault, multi-threaded SHA-256d CPU miner (`CON2`), live 500ms hashrate sparkline, 24h ceiling meter, BIP-143/Legacy on-device signing, Send Max, and built-in Explorer |
| **Desktop Miner & Wallet** | Rust + Embedded UI (`src/bin/the-coin-miner/`) · `the-coin-miner` | Double-clickable desktop app with zero-allocation SHA-256d midstate CPU miner, ChaCha20-Poly1305 vault, BIP-39 HD auto-discovery, full Balance & Activity engine, dry-run Fee Preview, Send Max sweep, and `GetMempool` sync |
| **The Coin Studio** | Rust + LedgerHQ APDU (`src/bin/the-coin-wallet.rs`) · `the-coin-wallet` | Advanced desktop & CLI wallet with Ledger HID (`--features hardware-hid`), BIP-388 Wallet Policies, PSBTv0/v2 workbench, watch-only xpubs, batch `send-many`, coin control & UTXO freezing, BIP-329 labels, and one-click RBF `bump-fee` |
| **Core Full Node & Explorer** | Rust + `redb` (`src/main.rs`, `src/explorer.rs`) · `the-coin` | ACID `redb` B-tree MVCC storage with persisted UTXO index, scalable 500-block `GetBlocksRange` + `GetMempool` P2P networking, authenticated JSON-RPC (`getblocktemplate`, `submitblock`), Prometheus `/metrics`, and Zero-Server-Knowledge Web Explorer |

<details>
<summary><strong>Detailed Application Breakdown</strong> — click to expand</summary>

### 1. LedgerHQ Mobile Wallet — iOS & Android (`mobile/`)
- **Shared Native Rust Core (`mobile/core/`, `coin-mobile`):** Reuses `the-coin`'s BIP-388 WalletPolicy, BIP-174 PSBTv0 / BIP-370 PSBTv2, BIP-143 SegWit / BIP-341 Taproot / Legacy signing & chain verification, Ledger `CoinSelect` (BnB) / `DeepFirst` / `Merge` UTXO picker, and SPV Merkle inclusion proof verifier over JNI (Android) and C FFI XCFramework (iOS).
- **Hardware & Air-Gapped Signing:** Pairs over Bluetooth BLE (`@ledgerhq/react-native-hw-transport-ble`) with Ledger Nano X / Stax / Flex using `ledger_bitcoin_client` + `paranoid_client` address checks, supports M-of-N `sortedmulti` multisig combine, and encodes/scans multi-part **BBQr** QR codes for air-gapped PSBTs.
- **OS-Level Security:** Stores secrets and RPC Basic Auth credentials only in iOS Keychain / Android Keystore (`AES_GCM`, device-only, biometric + passcode unlock), prevents screenshots/app-switcher previews, auto-locks on background, and never transmits private keys.

### 2. Native Android Miner & Wallet App (`android/`)
- **On-Device Non-Custodial Wallet:** Full BIP-39 12/24-word mnemonic generation & checksum validation, BIP-32/BIP-84 (`coin1q...`) & BIP-44 (`C...`) HD key derivation, raw private key import with auto-format detection, and **AES-256-GCM + AAD** (Keystore & PBKDF2-HMAC-SHA256 600k rounds) encrypted local vault with Lock/Unlock.
- **Native Multi-Threaded SHA-256d CPU Miner:** Connects over TCP (`CON2`) to `iriguchi.proxy.rlwy.net:57364`, auto-switches stale block templates, displays a real-time **500ms hashrate sparkline** and **24-Hour Global Emission Ceiling** meter (`1× NORMAL` vs `10× THROTTLE`), supports Eco/Balanced/Full thread sliders, stops cleanly on background, and broadcasts mined blocks directly to Mainnet.
- **Transactions & Explorer:** Hero **Available to Send** breakdown (`Available`, `Maturing`, `Pending In`, `Pending Out`), QR Receive, filterable Activity, on-device BIP-143 SegWit & Legacy signing with Economy/Standard/Priority fees, **Send Max (Sweep)**, `OP_RETURN` memos (up to 80 bytes), BIP-125 RBF, dry-run Fee Preview, and universal Explorer search.

### 3. The Coin Miner & Wallet Desktop App (`src/bin/the-coin-miner/`)
- Shared desktop window launcher (`src/desktop.rs`) with Liner OLED Dark + Apple Light theme toggle and per-session 256-bit Bearer authentication.
- ChaCha20-Poly1305 + PBKDF2 vault encryption with Confirm Passphrase, exponential unlock backoff, instant in-memory unlocked wallet caching, `Lock Vault`, and **BIP-39 HD auto-discovery** (scans BIP84/BIP86/BIP44 addresses on-chain & mempool).
- Unified balance & activity engine (`src/balance.rs`), dry-run **Preview Fee & Size** (`POST /api/send/preview`), **Send Max (Sweep)** with 546-unit dust folding, send confirmation prompts, clipboard auto-clear, and automatic `GetMempool` + chunked `GetBlocksRange` P2P syncing.

### 4. The Coin Studio (`src/bin/the-coin-wallet.rs`)
- Full **LedgerHQ APDU** protocol & hardware wallet support (`--features hardware-hid`), **BIP-388** Wallet Policies, **BIP-174 PSBTv0** & **BIP-370 PSBTv2** creation/signing/combining/finalizing, watch-only xpub accounts, WIF import/export, multisig co-signing, batch `send-many`, coin control, BIP-329 labels, RBF `bump-fee`, and built-in CPU miner.

### 5. Core Full Node, P2P Seed & Public Explorer (`src/main.rs`, `src/explorer.rs`)
- **ACID Storage (`src/storage.rs`):** Embedded `redb` B-tree database (`chain.redb`) with a shared `Arc<redb::Database>` MVCC handle, persisted UTXO & block-hash indexes, and automatic v2 canonical genesis reset.
- **Scalable P2P Networking (`src/network.rs`):** `GetTip`/`Tip`, 500-block incremental `GetBlocksRange` sync, `GetMempool`/`Mempool` relay, CGNAT/proxy-safe rate limiting (`100.64.0.0/10`), SSRF protection, and auto-expiring peer bans.
- **Zero-Server-Knowledge Explorer (`src/explorer.rs`):** Read-only public portal with `POST /api/tx` signed broadcast, tip-cached `/api/status` & Prometheus `/metrics`, per-IP `X-Forwarded-For` rate limiting, strict CSP headers, and 100% client-side offline wallet generation.

</details>

---

## Architecture

```mermaid
flowchart TB
    subgraph Core["Rust Core & Full Node (src/)"]
        Consensus["Consensus & PoW Engine\n(constants · block · blockchain · difficulty · script)"]
        Storage["Embedded ACID MVCC Storage\n(redb B-tree Blocks, UTXOs & Mempool)"]
        P2P["TCP P2P Network\n(Magic: CON2 · Protocol 70017 · Port 8333)"]
        Explorer["Zero-Knowledge Explorer & RPC\n(explorer.rs · rpc.rs · web/explorer.html)"]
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

# Run all-in-one P2P seed + Zero-Knowledge Explorer node
./target/release/the-coin --network mainnet serve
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
Requires **Node 22**, **Rust**, `cargo-ndk` `3.5.4` (Android), and Xcode (iOS):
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
Deployment manifests for Railway ([`railway.json`](railway.json)) and Render ([`render.yaml`](render.yaml)) are also included with `/api/status` health checks.

### Environment Variables & Custom Miner Notes
- **`THE_COIN_RPC_AUTH`** — Set RPC Basic Auth credentials (`user:password` or token) via environment variable instead of CLI flags.
- **`THE_COIN_WALLET_PASSPHRASE`** — Provide the encrypted wallet vault passphrase via environment variable for headless or automated node/wallet workflows.
- **Custom Miner Coinbase Height Convention** — Custom miners constructing block templates must encode the block height in the coinbase `scriptSig` using the **8-byte little-endian (LE)** integer convention.

</details>

See [**`CONTRIBUTING.md`**](CONTRIBUTING.md) for local verification checklists and consensus-safety rules, and [**`SECURITY.md`**](SECURITY.md) for private vulnerability reporting.

---

## License

MIT License — see [LICENSE](LICENSE).
