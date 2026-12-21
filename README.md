# The Coin (`COIN`) v0.8.4

A full-featured, ultra-scarce, fair-launch Bitcoin-architecture Layer-1 cryptocurrency built from scratch in Rust — with a **non-custodial iOS & Android LedgerHQ Mobile Wallet (`mobile/`)**, a **native Kotlin + Jetpack Compose Android Miner & Wallet App (`android/`)**, standalone **Desktop Miner & Wallet (`the-coin-miner`)**, **The Coin Studio (`the-coin-wallet`)**, and **Core Full Node & Zero-Knowledge Block Explorer (`the-coin`)**.

- **Live Public Mainnet v2 Explorer:** https://the-coin-mainnet-production.up.railway.app
- **Public Mainnet v2 P2P Seed Node:** `iriguchi.proxy.rlwy.net:57364` (Protocol `70017`, Magic `CON2`)
- **Latest Downloads (Android APK + Windows / macOS / Linux):** https://github.com/Orstkhoy/the-coin/releases/latest
- **Community Discord:** https://discord.gg/3jSa6EQeUm

---

## Mainnet v2 Monetary Policy & Consensus (`v0.7.0+`)

| Parameter | Mainnet v2 Value |
| --- | --- |
| **Genesis Block #0 Hash** | `0000516e37fb7ff90715e4fedc65dd6f70baa39223814114da00db56dfb6be23` (`nonce 48320`, `0` premine) |
| **Block Reward (Subsidy)** | **`0.10000000 COIN`** per block (10 blocks = 1 COIN; halves every 210,000 blocks) |
| **Maximum Total Supply** | **`42,000.00000000 COIN`** |
| **Starting PoW Target (Block #1)** | `0x1d01ffff` (~2.15B expected hashes; difficulty floor `0x1d07ffff`) |
| **Target Block Time & Retarget** | `600s` (10 min) · fast retarget every **`12` blocks** (~2 hours, clamped 4×) |
| **Coinbase Maturity** | `6` confirmations |
| **Dynamic 24h Global Ceiling** | `max(1.0 COIN, 15.0 * 500 / (500 + total_mined_all_time))` (`15 COIN/24h` at launch -> `1 COIN/24h` floor) |
| **24h Ceiling Throttle** | **10× harder PoW difficulty** (consensus-enforced, non-compounding, auto-recovers after 24h cooldown) |
| **Address Formats** | Native SegWit v0 (`coin1q...`), Taproot v1 (`coin1p...`), Legacy P2PKH (`C...`), P2SH (`P...`) |
| **Network Magic** | `CON2` (cleanly isolated from legacy v1 nodes) |

---

## Repository Layout

| Directory | Purpose |
| --- | --- |
| `src/` | Core Rust blockchain library, full node (`main.rs`), P2P/RPC/Explorer backend, and desktop binaries (`src/bin/the-coin-wallet.rs`, `src/bin/the-coin-miner/`) |
| `web/` | Embedded web UIs (`web/explorer.html`, `web/studio.html`, `web/miner.html`) compiled into their respective Rust binaries via `include_str!` |
| `android/` | Native Kotlin + Jetpack Compose Android Miner & Wallet app (`com.thecoin.wallet`) |
| `mobile/` | Expo / React Native + Rust FFI (`mobile/core`) LedgerHQ Mobile Wallet for iOS & Android (`org.thecoin.wallet`) |
| `docs/` | Protocol architecture, monetary policy, and audit reports |
| `tests/` | Rust protocol & script integration tests |
| `vendor/` | Vendored `ledger_bitcoin_client` crate |

---

## Applications Included in This Repository

### 1. LedgerHQ Mobile Wallet — iOS & Android (`mobile/` -> `the-coin-mobile-ledger-android-unsigned.apk`)
A 100% non-custodial **Expo / React Native + Native Rust FFI (`mobile/core`, `coin-mobile`)** wallet for iOS and Android sharing the core Rust consensus & LedgerHQ stack directly (with Liner OLED Dark & Apple Light themes):
- **Shared Native Rust Core (`mobile/core/`)**: Reuses `the-coin`'s BIP-388 WalletPolicy, BIP-174 PSBTv0 / BIP-370 PSBTv2, BIP-143 SegWit / BIP-341 Taproot / Legacy signing & chain verification, Ledger `CoinSelect` (BnB) / `DeepFirst` / `Merge` UTXO picker, and SPV Merkle inclusion proof verifier over JNI (Android) and C FFI XCFramework (iOS).
- **Hardware & Air-Gapped Signing**: Pairs over Bluetooth BLE (`@ledgerhq/react-native-hw-transport-ble`) with Ledger Nano X / Stax / Flex using `ledger_bitcoin_client` + `paranoid_client` address checks, supports M-of-N `sortedmulti` multisig combine, and encodes/scans multi-part **BBQr** QR codes for air-gapped PSBTs.
- **OS-Level Security**: Stores secrets only in iOS Keychain / Android Keystore (`AES_GCM`, device-only, biometric + passcode unlock), prevents screenshots/app-switcher previews, auto-locks on background, and never sends private keys over the network.

### 2. Native Android Miner & Wallet App (`android/` -> `the-coin-android.apk`)
A 100% native **Kotlin + Jetpack Compose Material 3** Android application (not a WebView wrapper) with Liner OLED Dark & Apple Light themes:
- **On-Device Non-Custodial Wallet**: Full BIP-39 12/24-word mnemonic generation & checksum validation, BIP-32/BIP-84 (`coin1q...`) & BIP-44 (`C...`) HD key derivation, raw private key import with auto-format detection, and **AES-256-GCM + PBKDF2-HMAC-SHA256 (600k rounds, auto-upgraded from 100k)** encrypted local vault with Lock/Unlock.
- **Native Multi-Threaded SHA-256d CPU Miner**: Connects over TCP (`CON2`) to `iriguchi.proxy.rlwy.net:57364`, auto-switches stale block templates, displays a real-time **500ms hashrate sparkline**, **24-Hour Global Emission Ceiling** meter (`1× NORMAL` vs `10× THROTTLE`), configurable thread slider (Eco / Balanced / Full), and broadcasts mined blocks directly to Mainnet.
- **Full Balance Breakdown & Activity**: Hero **Available to Send** card, stacked allocation bar (`Available`, `Maturing`, `Pending In`, `Pending Out`), QR code Receive sheet, and filterable transaction history (`All`, `Payments`, `Mined`, `Pending`).
- **Native On-Device Transaction Signing**: Builds & signs BIP-143 SegWit (`P2WPKH`) and Legacy (`P2PKH`) transactions locally with sat/vB fee speeds (Economy / Standard / Priority), **Send Max (Sweep)**, `OP_RETURN` memos (up to 80 bytes), BIP-125 RBF, dry-run Fee Preview, and live Mainnet broadcast.
- **Built-in Block Explorer**: Live Mainnet telemetry, recent blocks feed, and universal search by block height/hash, TXID, or COIN address.

### 3. The Coin Miner & Wallet Desktop App (`src/bin/the-coin-miner/`)
Standalone double-clickable desktop Wallet & zero-allocation **SHA-256d midstate** CPU Miner for Windows, macOS, and Linux:
- Shared desktop window launcher (`src/desktop.rs`) with Liner OLED Dark + Apple Light theme toggle and per-session 256-bit Bearer authentication.
- **Vault Security & Login**: ChaCha20-Poly1305 + PBKDF2 vault encryption with Confirm Passphrase, instant in-memory unlocked wallet caching, `Lock Vault`, and **BIP39 HD auto-discovery** (scans BIP84/BIP86/BIP44 addresses on-chain & mempool when logging in with an existing seed).
- **Balance & Activity Engine (`src/balance.rs`)**: Separates Available, Confirmed, Maturing Rewards (with exact block countdown), Pending In/Out, Projected, and available vs. pending UTXO counts, plus a dedicated **Activity** tab.
- **Upgraded Send & Mempool Sync**: Live dry-run **Preview Fee & Size** (`POST /api/send/preview`), dynamic sat/vB fee speeds, **Send Max (Sweep)** with 546-unit dust folding, and automatic `GetMempool` + chunked `GetBlocksRange` P2P syncing.

### 4. The Coin Studio (`src/bin/the-coin-wallet.rs`)
Advanced desktop & CLI wallet powered by `ledger_bitcoin_client`:
- Full **LedgerHQ APDU** protocol & hardware wallet support (`--features hardware-hid`), **BIP-388** Wallet Policies, **BIP-174 PSBTv0** & **BIP-370 PSBTv2** creation/signing/combining/finalizing, watch-only xpub accounts, WIF import/export, multisig co-signing, and built-in CPU miner + `Lock Vault`.

### 5. Core Full Node, P2P Seed & Public Explorer (`src/main.rs`, `src/explorer.rs`)
- **ACID Storage (`src/storage.rs`)**: Embedded `redb` B-tree database (`chain.redb`) with a process-wide shared `Arc<redb::Database>` MVCC handle for concurrent P2P + Explorer access and automatic v2 canonical genesis reset (`load_or_reset_canonical_chain`).
- **Scalable P2P Networking (`src/network.rs`)**: Lightweight `GetTip`/`Tip`, 500-block incremental `GetBlocksRange` sync (with legacy fallback), `GetMempool`/`Mempool` transaction relay into miner templates, CGNAT/proxy-safe rate limiting (`100.64.0.0/10`), and auto-expiring peer bans.
- **Zero-Server-Knowledge Explorer (`src/explorer.rs`)**: Read-only public portal with `POST /api/tx` signed broadcast, per-IP `X-Forwarded-For` rate limiting, strict CSP headers, upgraded `/api/balance/{addr}` & `/api/address/{addr}/txs` endpoints, and 100% client-side offline wallet generation.

---

## Quickstart

### Download Prebuilt Releases (Recommended)
Grab the latest binaries from **[GitHub Releases](https://github.com/Orstkhoy/the-coin/releases/latest)**:
- **Android (Native Miner & Wallet)**: Download and sideload `the-coin-android.apk` (Android 8.0 / API 26+).
- **Android (LedgerHQ Mobile Wallet)**: Download `the-coin-mobile-ledger-android-unsigned.apk` (Android 11 / API 30+, sign with your keystore via `apksigner` before installing) or build locally via `mobile/`.
- **Windows**: Double-click `the-coin-miner-windows-x86_64.exe` (or `the-coin-wallet-windows-x86_64.exe` for The Coin Studio).
- **macOS (Apple Silicon)**: Run `./the-coin-miner-macos-arm64`.
- **Linux (x86_64)**: Run `./the-coin-miner-linux-x86_64`.

### Build Desktop & Node Binaries from Source (Rust)
```bash
# Run full unit & integration test suite
cargo test

# Build all 3 Rust binaries (`the-coin`, `the-coin-wallet`, `the-coin-miner`)
cargo build --release --bins

# Launch standalone Miner & Wallet desktop app (Mainnet v2)
./target/release/the-coin-miner

# Launch The Coin Studio desktop app (Mainnet v2)
./target/release/the-coin-wallet --network mainnet

# Run all-in-one P2P seed + Zero-Knowledge Explorer node
./target/release/the-coin --network mainnet serve
```

#### Environment Variables & Custom Miner Notes
- **`THE_COIN_RPC_AUTH`** — Set RPC authentication credentials (`user:password` or token) via environment variable instead of exposing them on the command line.
- **`THE_COIN_WALLET_PASSPHRASE`** — Provide the encrypted wallet vault passphrase via environment variable for headless or automated node/wallet workflows.
- **Custom Miner Coinbase Height Convention** — Custom miners constructing block templates must encode the block height in the coinbase scriptSig using the **8-byte little-endian (LE)** integer convention.

### Build the LedgerHQ Mobile Wallet from Source (iOS & Android, `mobile/`)
Requires **Node 22**, **Rust**, `cargo-ndk` (Android), and Xcode (iOS):
```bash
cd mobile
npm ci
npm run test       # Rust FFI core tests (BIP39/32/84/86, PSBTv0/v2, sortedmulti, Ledger APDU, SPV)
npm run typecheck  # TypeScript strict check
npm run android    # Build & run on Android device/emulator
npm run ios        # Build CoinCore.xcframework & run on iOS (macOS + Xcode)
```

### Build the Native Android App from Source (Kotlin / Gradle)
Requires **JDK 17** and **Android SDK 36**:
```bash
cd android

# Run JVM cryptography, BIP39/BIP32, SegWit TxBuilder & encrypted vault unit tests
./gradlew testDebugUnitTest

# Build installable APK (`app/build/outputs/apk/release/app-release.apk`)
./gradlew assembleRelease
```

---

## Release History

- **`v0.8.4`** — Full two-round deep security & parity audit remediation across 49 files: added `COPY web ./web` to `Dockerfile`, unified cross-app BIP-341 Taproot (`coin1p...`) derivation & canonical BIP-143/BIP-341/Legacy signing, closed post-activation `verify_private_digest` fallback (`verify_upgraded_input_with_prevouts`), shared SigOps/annex accounting & $O(1)$ Script conditional tracking, added incremental `redb` mempool persistence & P2P proxy/DoS protections, added JSON-RPC Basic Auth in Rust & Mobile, added mixed-script PSBT fee sizing & APDU OOM bounds, added one-time desktop `?boot=` auth bootstrap + vault passphrase re-authentication, hardened Android AES-GCM AAD & Send confirmation, and hardened Mobile BLE mutex, header caching, UTXO filtering, and onboarding recovery.

- **`v0.8.3`** — Organized embedded web UIs into `web/`, fixed verified UI bugs & inconsistencies across Explorer, Desktop Miner, Desktop Studio, Native Android, and Expo Mobile, and simplified wallet backup/setup (one-click `.json` backup export in Miner & Studio + Confirm Passphrase guard + Studio `POST /api/standalone/export-backup`).

- **`v0.8.2`** — Production-signed native Android release APK (`the-coin-android.apk`, `versionCode 82`): wired `release.yml` to the `android-production-signing` environment with temporary keystore cleanup and `apksigner` certificate digest verification.
- **`v0.8.1`** — Second full audit hardening release (PR #5): fixes RBF `bump-fee` multi-internal-output preservation, concrete Mainnet/Testnet `audit_rules_height` activation, `sigops_cost_with_prevouts` enforcement, BIP-34 coinbase bounds & BIP-141 witness commitment fixes, incremental `redb` UTXO diff persistence, mempool policy ordering & BIP-125 anti-pinning, Explorer `POST /api/tx` direct P2P relay, Prometheus `/metrics` formatting, RPC concurrency locks + `getblocktemplate` `default_witness_commitment` + `submitblock`, `docker-compose.yml` `--web-listen` fix, Studio vault locks / atomic encryption / Host check / unlocked cache, Android Keystore & lock-race hardening, and Mobile failed-receipt unlock.
- **`v0.8.0`** — Full security & consensus audit hardening (PR #2), persisted `redb` UTXO table / O(N) mempool overlay / shared node state / Android miner lifecycle overhaul (PR #3), and major feature release (PR #4): `getblocktemplate` RPC, Prometheus `/metrics`, BIP-342 Tapscript opcodes & SigOps cost accounting, Studio batch `send-many` / Send Max / coin control & UTXO freezing / BIP-329 labels / one-click RBF `bump-fee` / `--fee-rate auto`, Mobile Send Max & onboarding QR scanner, and Android wallet rename/delete, custom endpoints & BIP-39 passphrase support.
- **`v0.7.3`** — Fixed the `mobile-wallet` GitHub Actions release job (`cargo-ndk` + Android SDK/NDK/CMake installation) so `the-coin-mobile-ledger-android-unsigned.apk` builds and publishes cleanly alongside all desktop and Kotlin Android binaries.
- **`v0.7.2`** — Added the non-custodial **iOS & Android LedgerHQ Mobile Wallet (`mobile/`)** backed by a native Rust FFI/JNI core (`mobile/core`), Ledger BLE hardware signing (`@ledgerhq/react-native-hw-transport-ble`), BIP-388 Wallet Policies, PSBTv0/v2 workbench, BBQr air-gapped QR transfers, SPV Merkle proof verification, and OS Keychain/Keystore biometric security; added workspace CI & Android mobile APK packaging + `.dockerignore`.
- **`v0.7.1`** — Added the native **Kotlin + Jetpack Compose Material 3 Android App** (`android/`, `the-coin-android.apk`) with on-device BIP39/BIP32/BIP143 SegWit & Legacy wallet, AES-256-GCM encrypted vault, native TCP `CON2` multi-threaded SHA-256d CPU miner, QR receive, Balance Breakdown, Activity, Send Max sweep, and Mainnet Explorer; updated CI & `README.md`.
- **`v0.7.0`** — **Mainnet v2 Hard Genesis Reset** (`magic = CON2`, everyone starts at `0.00000000 COIN`): lowered block subsidy to `0.10000000 COIN` (`42,000 COIN` max supply), raised starting PoW to `0x1d01ffff`, shortened retarget interval to `12` blocks, implemented consensus-enforced **dynamic 24h global emission ceiling (`15 -> 1 COIN/24h`) + 10× difficulty throttle**, live 24h emission meter in Miner UI/API, and automatic legacy chain reset.
- **`v0.6.1`** — Fixed login/vault unlock performance (in-memory unlocked wallet cache) & UX (confirm passphrase, `Lock Vault`, inline errors, Enter-to-unlock, BIP39 HD address auto-discovery); added `GetMempool`/`Mempool` relay so miners confirm user transactions, scalable 500-block `GetBlocksRange` + `GetTip` P2P sync, unified `balance.rs` breakdown & Activity engine, Send Max sweep + dry-run Fee Preview, and fixed Light theme contrast.
- **`v0.6.0`** — Consensus & security audit hardening (strict `parse_coins`, compact `nBits` overflow rejection, coinbase u64 overflow protection, locktime timestamp validation, RBF descendant eviction & CPFP prune preservation, verified header PoW checks, constant-time auth), shared desktop runtime (`src/desktop.rs`), Liner OLED Dark + Apple Light UI refresh, and Studio API fixes.
- **`v0.5.5`** — Released standalone double-clickable **The Coin Miner & Wallet** (`the-coin-miner`) desktop app integrated directly into the repository and GitHub Releases CI.
- **`v0.5.4`** — Lowered Mainnet coinbase maturity from `100` to `6` confirmations.
- **`v0.5.3`** — Shared single process-wide `Arc<redb::Database>` handle for concurrent P2P + Explorer MVCC access.
- **`v0.5.2`** — Exempted CGNAT/proxy IPs (`100.64.0.0/10`) from IP bans, stopped penalizing benign stale PoW blocks, added 10-minute ban expiry, and added proxy-aware `X-Forwarded-For` HTTP rate limiting.
- **`v0.5.1`** — Added **The Coin Studio** (`the-coin-wallet`) with LedgerHQ APDU engine, BIP-388 Wallet Policies, PSBTv0/PSBTv2, watch-only xpubs, and unified multi-platform Release CI.
- **`v0.5.0`** — Embedded `redb` ACID B-tree storage engine, P2P/HTTP rate limiting & CSP hardening, and 100% client-side zero-server-knowledge browser wallet generator.
- **`v0.4.0`** — Web Wallet & Send UI, unified cloud `serve` mode, Railway & Render deployment configs.
- **`v0.3.0`** — Canonical fair-launch Genesis block, P2P peer discovery, multi-threaded CPU miner, Web Block Explorer, Docker & Release CI.
