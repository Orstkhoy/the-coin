# Changelog

All notable changes to **The Coin (`COIN`)** are documented in this file.

## [Unreleased]

## [0.8.6]

### Wallet and recovery correctness
- Protect an existing HD recovery root, including its BIP-39 passphrase, and retain independent keys when changing recovery configuration. Native Android scans must complete successfully before modifying the vault; failed balance/history synchronization retains a clearly labeled last verified snapshot.
- Studio offers a complete encrypted two-store backup and a fresh-directory offline restore. Seed-only exports are explicitly partial. Exact debit/fee previews, explicit local submission/peer acknowledgement states, and desktop lifecycle improvements prevent misleading confirmations and accidental exit while minimized.
- Expo keeps abandoned local drafts from consuming change reservations, persists externally exposed reservations before transfer, fails closed on incomplete pending-transaction lookups, requires endpoint-specific address-sync approval, and renders a locked state after interrupted authentication.

### Node, relay and persistence
- Shared `serve` state hosts optional authenticated JSON-RPC alongside P2P and Explorer. Refuse concurrent ownership of the same chain data directory, fail startup if a requested listener cannot bind, and expose lightweight relay health and queue telemetry.
- Serialize outbound relay payloads once, enforce both job-count and allocated-byte budgets, reuse bounded fan-out workers, and distinguish peer rejection from transport success. Backpressure and local admission are reported separately from confirmation.
- Use reversible block/transaction admission and targeted persistence so normal relay does not duplicate the entire UTXO set or mempool. A failed durable write restores prior state. Explicit verification compares cached UTXOs to replay; a network mismatch never silently resets the directory.
- Align block-template sigops accounting with validation and use an unspendable zero-value coinbase output when there is no reward. Existing validation/monetary rules and network wire format are unchanged.
- Extend exclusive local-chain ownership to desktop writer lifetimes and protect local wallet stores with stable, cooperative process locks, including wallet-using CLI/RPC commands. A new process cannot overwrite a newer independently generated key using a stale wallet snapshot. Explicit remote/air-gapped Studio does not write an unrelated local chain. Keep concurrent older versions closed because older binaries do not honor the new wallet lock. Atomic new-chain creation no longer overwrites a chain initialized by a concurrent process. Desktop Miner sync re-admits the current compatible pending pool after off-lock peer calls, commits before replacing live state, and rolls back failed local block/transaction persistence; Studio sync and mining no longer silently report unsaved work.

### Follow-up audit hardening
- Native password vault and Expo invalidate pending secret reveals/authentication on lock or lifecycle changes. Malformed wallet envelopes fail closed. Expo endpoint credentials and address sync approval bind to their intended scope and fail closed on interrupted writes or uncertain/pending funding data.
- Desktop wallet recovery/legacy Explorer compatibility preserves verified funding, marks unknown availability conservatively, and refuses spend signing based on stale or uncertain funding. Studio dual-file encryption/rotation stages and restores both stores on failure; interrupted staging is not ignored.
- Durable pending transaction rows match the actual accepted witness across upgrade/restart; legacy JSON archival cannot overwrite an existing backup. The RPC body envelope supports large native block payloads after authorization and under aggregate backpressure; one outbound block slot/frame is reserved from transaction-only queue saturation.
- Stage a complete exact-run release manifest only. A separate protected, manually approved promotion must verify reviewed asset bytes, source/tag and prior published package identity; Android signer and monotonic package version gates prevent a wrong-key or stale-code release. Source and APK identities must agree with the intended new tag and matching changelog.

### Documentation and release readiness
- Distinguish the maximum scheduled subsidy, actual issued/circulating supply, dynamic difficulty threshold, private-key-local browser generation versus network lookup, and Bitcoin-shaped RPC versus The Coin wire formats. Document platform/hardware qualification limits.
- Require all staged platform artifacts and their checksums before publishing a verified draft release. Regression tests cover recovery, UI contracts, storage, relay and release completeness.
- Require the reviewed tag and current `main` commit to agree before staging/signing, and pin the source checked out in every release job. Non-secret PR CI now runs native Windows/macOS builds, exact optimized desktop headless smoke on all desktop targets, and isolated non-root container startup. Pin the Docker Rust builder to the matching Debian bookworm runtime. Document signed/unsigned artifact and host-runtime prerequisites accurately. Require actual same-production-signer native Android in-place upgrade on two disposable offline AOSP vault fixtures and bind its exact non-secret evidence to the reviewed staging manifest before publication.

## [0.8.5] - 2026-12-21

### Security & Hardening
- **Desktop Vault Export Gating**: Stopped returning plaintext existing mnemonics from `POST /api/standalone/init`, `POST /api/wallets/init-hd`, and `POST /api/wallets/quick-setup`; all secret reads now require the passphrase-verified export endpoints.
- **Passphrase Rotation Backoff**: Enforced exponential `unlock_backoff` on `current_passphrase` verification in `POST /api/wallets/encrypt` across both `the-coin-wallet` and `the-coin-miner`.
- **Mobile RPC Credential Storage**: Moved `rpcAuth` Basic Auth credentials out of plaintext `AsyncStorage` into hardware-backed `react-native-keychain` (`org.thecoin.wallet.rpc.<network>`) with automatic one-time migration.
- **Android Vault & Transport Hardening**: Added AAD binding (`ks|<version>|<iv>`) to Android Keystore AES-GCM envelopes, restricted non-AAD passphrase fallback strictly to `version == null` legacy envelopes, made `WalletVault.isEncrypted()` fail closed on parse/IO error, disabled `OkHttpClient` redirects in `ExplorerClient`, and stopped background CPU mining in `MainActivity.onStop()`.
- **CI/CD Supply Chain**: Pinned all GitHub Actions in `ci.yml` and `release.yml` to immutable 40-character commit SHAs and pinned `cargo-ndk` to `4.1.2`.

### Reliability & Protocol
- **Core P2P & RPC**: Routed fork-recovery `GetAddr` polling through `connect_with_timeout_for_network` (fixing DNS seed resolution and SSRF checks), paginated `GetHeaders`/`GetBlocks` before cloning under lock, removed dead single-shot proxy counter, rejected `Transfer-Encoding` in RPC & Explorer HTTP parsers, enforced `MAX_SUBMITBLOCK_TXS` on JSON `submitblock`, and propagated `load_chain()` errors in `walletprocesspsbt`.
- **Explorer Caching**: Added `(tip_hash, height, mempool)` response caching for `/api/status` and `/metrics` to mitigate uncached polling DoS.
- **Wallets, Ledger & Web UIs**: Made `Wallet::sign_schnorr` fail closed on Taproot key parity mismatch, fixed `cost_of_change` script format in `coin_select.rs`, bounded varint allocations in software Ledger APDU handlers, hardened `.lock().unwrap()` sites in `the-coin-miner`, added send confirmation prompts and clipboard auto-clear in desktop web UIs, validated `explorer_url` scheme, deferred `URL.revokeObjectURL`, added `healthcheckPath` to `railway.json`/`render.yaml`, and synced `CoinEngine.podspec` to `0.8.5`.

## [0.8.4] - 2026-12-21

### Full Two-Round Security, Consensus & Cross-App Parity Remediation
- **Deployment (`Dockerfile`):** Added `COPY web ./web` before `cargo build` so Docker, Railway, and Render builds compile `web/explorer.html` cleanly.
- **Consensus, Signing & Script VM (`src/transaction.rs`, `src/utxo.rs`, `src/crypto.rs`, `src/block.rs`, `src/mempool.rs`, `src/script.rs`):** Enforced strict `bitcoinconsensus::verify` with zero private-digest fallback post-activation (`verify_upgraded_input_with_prevouts`), upgraded `Transaction::sign_input` / `sign_input_with_prevouts` to canonical BIP-341 (`Prevouts::All`), BIP-143, and Legacy prehashed low-S DER signatures (`sign_ecdsa_prehash`), unified mempool and block SigOps/annex accounting, and enforced `MAX_CONDITIONAL_DEPTH = 100` with $O(1)$ `false_depth` tracking.
- **Storage, P2P & RPC (`src/storage.rs`, `src/network.rs`, `src/rpc.rs`, `src/main.rs`):** Replaced full `MEMPOOL_TABLE` rewrites in `save_chain` with incremental txid diffs, optimized mempool eviction sorting, reserved non-proxy P2P peer slots with per-connection rate/misbehavior disconnects on proxied sockets, exempted benign mempool races from `NewTx` ban scoring, added a tip-cached $O(1)$ `txid` index for `getrawtransaction`, added optional `bip39_passphrase` to `walletprocesspsbt`, rejected truncated HTTP bodies (`400`), and switched `the-coin verify` to `load_chain_verified()`.
- **Taproot Parity, PSBT/Ledger & Desktop Vaults (`src/wallet.rs`, `src/balance.rs`, `src/standalone_wallet.rs`, `src/desktop.rs`, `src/explorer.rs`, `src/ledger/*`, `src/bin/*`, `web/*`):** Unified `Wallet` and browser `web/explorer.html` Taproot (`coin1p...`) derivation on canonical BIP-341 `TapTweak` (preserving legacy untweaked discovery/PSBT signing), added `hd_passphrase` + seed-overwrite protection (`409 Conflict` / `replace_existing`), added JSON-RPC Basic Auth (`THE_COIN_RPC_AUTH` / `THE_COIN_RPC_COOKIE_FILE`), fixed mixed-script PSBT/RBF input vbyte sizing & `non_witness_utxo` txid checks, capped APDU policy `n_keys <= 64`, added atomic mempool rollback on `save_chain` failure, added single-use `BootstrapTicket` (`?boot=`) + URL scrubbing, and required `current_passphrase` on vault re-encryption and passphrase re-auth on secret/backup export.
- **Native Android & Expo Mobile (`android/`, `mobile/`):** Authenticated Android passphrase envelopes with AES-GCM AAD (`version|kdfIterations|salt|iv`, with legacy unlock fallback & auto-upgrade), updated `cachedPassphrase` only after disk write, added `VerifyPassphraseDialog` before seed/key reveal, raised seed-restore gap limit to `20`, added `SendScreen` confirmation dialog + UTF-8 memo byte counter, added Mobile `rpcAuth` Basic Auth, serialized Ledger BLE APDUs with an async mutex + FFI session guard, cached verified SPV headers, filtered `u.spendable` in `build()`, fixed `memo.trim()` change tracking, separated `sendRate`/`bumpRate`, auto-dropped deterministic node rejections, and fixed the backgrounding race in `App.tsx`.

## [0.8.3] - 2026-12-20

### Repository Structure, Cross-UI Fixes & Easier Wallet Backup
- Organized embedded web UIs into a dedicated top-level `web/` directory (`web/explorer.html`, `web/studio.html`, `web/miner.html`) and documented the repository layout in `README.md`.
- **Web Explorer (`web/explorer.html`):** Fixed pre-poll `Genesis #0` chip, hardcoded `21,000,000 COIN` max supply text, zero-chainwork operator precedence, witness-commitment badges, and added one-click Copy buttons, full balance/output/fee rendering, and `?q=` URL deep-linking.
- **Desktop Miner (`web/miner.html`):** Fixed subsidy placeholder, Sweep + Custom Fixed Fee sync, UTF-8 memo byte counter, block Explorer deep-links, locked-vault button gating, 1s DOM thrashing, and added one-click **Save Backup File (.json)** in the secret modal.
- **Desktop Studio (`web/studio.html`, `src/bin/the-coin-wallet.rs`):** Fixed `initLocalHd()` seed display, `initStandaloneVault()` restore overwrite warning, `/api/sync` without local peer, `"auto"` PSBT fee rate, RPC mode label, and added **Confirm Passphrase** validation + `POST /api/standalone/export-backup` one-click JSON backup export.
- **Native Android & Expo Mobile (`android/`, `mobile/`):** Wired all 6 omitted `WalletScreen` callbacks in `MainActivity.kt`, fixed Keystore vault status label, Send empty-amount validation, theme token consistency, Explorer nested JSON formatting, and Expo `ScanButton` `title` prop.

## [0.8.2] - 2026-12-20

### Release Engineering & Android Signing
- Wired GitHub Actions `release.yml` `android` job to the `android-production-signing` environment to decode the PKCS12 release keystore at build time, sign `the-coin-android.apk` with the production release key (`CN=The Coin Android Release`), remove the temporary keystore immediately after building (`if: always()`), and verify the APK signature and SHA-256 certificate digest with `apksigner` before publishing.
- Synchronized version bumps across workspace crates, native Android (`versionCode = 82`, `versionName = "0.8.2"`), and mobile wallet manifests.

## [0.8.1] - 2026-12-12

### Security & Consensus Hardening (PR #5)
- **Core Consensus & Script**: Set concrete `audit_rules_height` activation heights (`Some(1)` on Testnet/Regtest, `Some(100_000)` on Mainnet); enforced `sigops_cost_with_prevouts` (P2SH redeemScripts, BIP-341 annex stripping, raw `bitcoin::Script::instructions()`); hardened BIP-141 witness commitment validation and BIP-34 coinbase bounds; normalized `OpFalse`/`PushBytes(vec![])`; fixed Tapscript Schnorr `OP_CHECKSIG`/`OP_CHECKSIGVERIFY` and BIP-342 `OP_CHECKSIGADD`; enforced `MAX_OPS_PER_SCRIPT` and combined stack/altstack caps; allowed `OP_1..OP_16` push-only opcodes in P2SH `script_sig`; cached canonical genesis blocks with `OnceLock`.
- **Storage, Headers & Mempool**: Incremental `redb` UTXO diff persistence on block append with automatic full-replay fallback on corrupt rows; unique atomic temp files with Unix directory `fsync`; `Weak<Database>` handle pool; $O(1)$ amortized `HeaderChain` `max_timestamp_prefix`; reordered cheap mempool policy checks ahead of signature verification; BIP-125 anti-pinning & Rules 1/2; CPFP-aware eviction and `MAX_BLOCK_SIGOPS_COST` enforcement in `select_for_block`.
- **P2P, RPC, Explorer & CI/Docker**: Direct `RelayHandle` fixing Explorer `POST /api/tx` P2P gossip drop in `the-coin serve`; fixed Prometheus `/metrics` leading whitespace; per-IP P2P slot caps, DNS-resolved SSRF defense, `GetData` byte budgets, and multi-block fork recovery; serialized RPC chain/wallet writes; added `default_witness_commitment` + `submitblock` to RPC and fixed HTTP/1.1 `\r\n` error framing; fixed `docker-compose.yml` `--web-listen` flag; added `--locked`, Cargo/Gradle caching, and Maven Central retry resilience to CI/release workflows.
- **Wallet, PSBT & Desktop Studio**: Fixed RBF `bump-fee` silently dropping 2nd+ internal outputs; added mempool overlay to `sync_account`; filtered uneconomical dust UTXOs and improved P2WSH multisig vsize estimation; verified Taproot script-path control-block commitments; enforced BIP-174 `non_witness_utxo` for Legacy inputs; added `ZeroizeOnDrop` across vault/wallet/`SoftwareLedgerDevice`; added Studio `vault_lock`/`wallets_lock`, atomic two-file encryption, `Host` header DNS-rebinding defense, unlocked state caching, unlock backoff, and embedded miner stale-tip/hashrate/`session_id` fixes.
- **Mobile & Native Android**: Removed silent plaintext fallback on Android Keystore failure; synchronized `WalletVault` with unique atomic temp files and KDF bounds/auto-upgrade; fixed in-flight `refreshAll()` lock race and broadcast TXID mismatch banner; enforced HTTPS-only `ExplorerClient` with 12 MB cap; unified BIP-39 passphrase restore; added Mobile failed-receipt dismiss/auto-pruning, `AsyncStorage` reset cleanup, and Ledger BLE exchange timeouts.

## [0.8.0] - 2026-12-12

### Security
- Hardened core consensus, Script VM (BIP65/112/147, 520-byte push cap, truncation fix), CVE-2012-2459 Merkle mutation detection, BIP30 duplicate outpoint rejection, BIP141 witness commitment validation, mempool weight-limit eviction & BIP125 Rules 4/5, and atomic `0o600` storage saves without silent chain wipes (#2).
- Added constant-time HTTP Basic Auth (`.cookie` / env vars), CSRF & DNS-rebinding defenses, and rate limiting to JSON-RPC; eliminated P2P lock-held I/O, pre-allocation DoS, SSRF, and Explorer `OP_RETURN` panic (#2).
- Upgraded wallet encryption to PBKDF2 600k + ChaCha20-Poly1305 AAD (v1 backward-compatible), added memory zeroization & redacted `Debug`, verified Ledger Merkle proofs/preimages & `non_witness_utxo` txids, encrypted Android `WalletVault` via `AndroidKeyStore` AES-256-GCM by default, added `FLAG_SECURE` + D2D exclusion + CI workflow (#2).

### Performance
- Added persisted `UTXO_TABLE` & `BLOCK_HASH_INDEX_TABLE` in `chain.redb` for instant startup, `block_by_hash()` O(1) lookup, and `max_timestamp_prefix` early-stop for 24h emission scans (#3).
- Replaced mempool full-UTXO clones with an O(|inputs|) overlay view, enforced 25-tx / 101 kvB ancestor/descendant caps, and shared a single in-memory `Blockchain` between P2P and Explorer in `serve` mode (#3).
- Added `WalletStateCache` and 4096-hash batching in `the-coin-miner`, single-pass local sync in `standalone_wallet`, thread-local SHA-256d buffers & session-isolated lifecycle in Android `CoinMinerEngine`, and bounded concurrent SPV proof sessions in `mobile/core` (#3).

### Added
- BIP-22-style `getblocktemplate` RPC, Prometheus `GET /metrics` endpoint, expanded Script/Tapscript opcodes (`OP_NOTIF`, `OP_CHECKSIGVERIFY`, `OP_CHECKMULTISIGVERIFY`, `OP_CHECKSIGADD`, `OP_SIZE`, `OP_0NOTEQUAL`, altstack), and `Block::sigops_cost()` (#4).
- Studio & CLI batch `send-many`, Send Max / Sweep (`--all`), `--dry-run`, coin control & UTXO freezing, BIP-329 JSONL labels, one-click RBF `bump-fee`, `--fee-rate auto`, `--psbt-file`/`--out`, and vault/account management (#4).
- Mobile Send Max / Sweep, multi-wallet reset/switch, and onboarding camera QR scanner; Android wallet rename/delete, runtime-configurable Explorer/P2P endpoints, BIP-39 passphrase support, inline address validation, and broadcast TXID verification (#4).

## [0.7.3] - 2026-12-10

### Fixed
- Fixed `mobile-wallet` CI `cargo-ndk` / CMake build setup and synchronized version bumps across crates and apps.

## [0.7.2] - 2026-12-10

### Added
- Non-custodial cross-platform iOS/Android mobile wallet (`mobile/`) backed by native Rust/LedgerHQ core (`mobile/core/`) and Liner UI.
- Wired mobile wallet builds into Release CI and updated documentation.

## [0.7.1] - 2026-12-09

### Added
- Native **Kotlin + Jetpack Compose** Android application (`android/` -> `the-coin-android.apk`) featuring on-device BIP-39/32/84 HD wallet, AES-256-GCM encrypted vault, native multi-threaded SHA-256d CPU miner, BIP-143 on-device signing, and built-in Mainnet block explorer.
- Automated Android APK builds in GitHub Releases CI and comprehensive README overhaul.

## [0.7.0] - 2026-12-09

### Changed (Mainnet v2 Genesis Reset)
- Launched **Mainnet v2** (`CON2`, Protocol `70017`) with fair-launch Block #0 (`0` premine).
- Set ultra-scarce monetary policy: `0.10000000 COIN` initial subsidy, `210,000`-block halving interval, `42,000 COIN` hard cap.
- Added consensus-enforced **Dynamic 24-Hour Global Emission Ceiling** (`15 COIN/24h` decaying toward `1 COIN/24h` floor) with non-compounding **10x PoW difficulty throttle** and fast 12-block retargeting.

## [0.6.1] - 2026-12-09

### Fixed
- Vault login UX, mempool relay behavior, chunked P2P block synchronization, and balance/activity calculation engine.

## [0.6.0] - 2026-12-09

### Changed
- Consensus and security audit fixes, shared desktop runtime, Liner UI polish, and Studio API fixes.

## [0.5.5] - 2026-12-09

### Added
- Standalone double-clickable desktop Miner & Wallet binary (`the-coin-miner`) and multi-platform Release CI artifacts.

## [0.5.4] - 2026-12-09

### Changed
- Lowered Mainnet coinbase maturity from `100` to `6` confirmations.

## [0.5.3] - 2026-12-09

### Fixed
- Shared single in-process `Arc<redb::Database>` handle for concurrent P2P and Explorer MVCC reads/writes.

## [0.5.2] - 2026-12-09

### Fixed
- Prevented banning CGNAT/proxy IPs (`100.64.0.0/10`) or penalizing stale PoW submissions; added automatic peer ban expiration.

## [0.5.1] - 2026-12-09

### Added
- Integrated The Coin Studio (`the-coin-wallet`) binary, LedgerHQ-powered wallet primitives, BIP-388 policies, and PSBT v0/v2 support.

## [0.5.0] - 2026-12-09

### Added
- Embedded `redb` B-tree blockchain database, P2P/HTTP rate limiting, CSP hardening, and zero-server-knowledge client-side wallet generator.
