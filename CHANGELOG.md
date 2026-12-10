# Changelog

All notable changes to **The Coin (`COIN`)** are documented in this file.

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
