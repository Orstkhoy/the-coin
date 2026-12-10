# Contributing to The Coin (`COIN`)

Thank you for your interest in contributing to **The Coin**. Bug reports, documentation improvements, test coverage, UI polish, and carefully reviewed protocol work are all welcome.

## Project Layout

- `src/` — Rust Core Full Node, consensus rules, UTXO/redb storage, P2P networking, Explorer, Desktop Miner (`src/bin/the-coin-miner/`), and Studio Wallet (`src/bin/the-coin-wallet.rs`)
- `android/` — Native Kotlin + Jetpack Compose Android Wallet, Miner & Explorer (`the-coin-android.apk`)
- `mobile/` — Cross-platform iOS/Android mobile wallet with native Rust/LedgerHQ core (`mobile/core/`)
- `docs/` — Technical specifications ([Monetary Policy](docs/MONETARY_POLICY.md), [Architecture](docs/ARCHITECTURE.md))

## Local Development & Verification

Before opening a pull request, run the test suite for every component you touched:

### Rust Core & Desktop Binaries
```bash
cargo test
cargo clippy --all-targets
```

### Mobile Rust Core (`mobile/core`)
```bash
cargo test --manifest-path mobile/core/Cargo.toml
```

### Native Android App (`android/`)
```bash
cd android
./gradlew testDebugUnitTest
```

## Consensus-Safety Guidelines

Changes that touch `src/constants.rs`, `src/block.rs`, `src/blockchain.rs`, `src/difficulty.rs`, or transaction/script validation can cause a **hard fork** on Mainnet v2 (`CON2`).

- Never alter Mainnet v2 consensus parameters (genesis, subsidy, halving interval, PoW limits, 24h ceiling formula, or address encoding) in a routine PR without an explicit protocol proposal issue first.
- Test network and consensus changes on **Regtest** or **Testnet** before proposing Mainnet activation.
- Include deterministic unit tests covering edge cases for any consensus, cryptographic, or serialization change.

## Pull Request Process

1. Fork the repository and create a focused branch from `main` (for example `fix/explorer-pagination` or `docs/p2p-protocol`).
2. Keep pull requests scoped to one logical change.
3. Fill out the PR template checklist and confirm tests pass.
4. For security-sensitive bugs, follow [SECURITY.md](SECURITY.md) instead of opening a public PR or issue.
