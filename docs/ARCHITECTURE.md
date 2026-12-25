# Architecture Overview

**The Coin (`COIN`)** is a multi-platform Layer-1 cryptocurrency workspace built around a Rust UTXO consensus core (`CON2` / Protocol `70017`).

## System Diagram

```mermaid
flowchart TB
  subgraph Core["Rust Core & Node (src/)"]
    Consensus["Consensus & PoW\n(constants.rs, block.rs, blockchain.rs, difficulty.rs)"]
    Storage["Embedded MVCC Storage\n(redb B-tree UTXO & Blocks)"]
    P2P["TCP P2P Network\n(Magic: CON2, Port 8333)"]
    Explorer["Block Explorer & HTTP API\n(explorer.rs)"]
    Consensus --> Storage
    P2P <--> Consensus
    Explorer --> Storage
  end

  subgraph Desktop["Desktop Binaries (src/bin/)"]
    Miner["the-coin-miner\nStandalone CPU Miner & Wallet"]
    Studio["the-coin-wallet\nThe Coin Studio (BIP-388 / PSBT / Ledger)"]
  end

  subgraph Android["Native Android App (android/)"]
    KotlinApp["Kotlin + Jetpack Compose\nHD Vault, On-Device BIP-143 Signer,\nNative SHA-256d Miner & Explorer"]
  end

  subgraph Mobile["Cross-Platform Mobile Wallet (mobile/)"]
    RustCore["mobile/core (Rust FFI)\nAccounts, Spend & Hardware"]
    ExpoUI["React Native / Expo UI\n(iOS & Android)"]
    ExpoUI <--> RustCore
  end

  Miner <--> P2P
  Miner --> Explorer
  Studio --> Explorer
  KotlinApp <--> P2P
  KotlinApp --> Explorer
  RustCore --> Explorer
```

## Components

| Directory | Language / Stack | Role |
| --- | --- | --- |
| `src/` | Rust | Core UTXO node, SHA-256d PoW, 12-block retarget, dynamic 24h difficulty throttle threshold, SegWit/Taproot validation, `redb` storage, TCP P2P, and Block Explorer API |
| `src/bin/the-coin-miner/` | Rust | Standalone desktop SHA-256d CPU miner and wallet |
| `src/bin/the-coin-wallet.rs` | Rust | The Coin Studio wallet with BIP-388 policies, PSBT v0/v2, and optional Ledger HID support |
| `android/` | Kotlin + Jetpack Compose | 100% native Android wallet, AES-256-GCM encrypted vault, multi-threaded CPU miner, and built-in block explorer |
| `mobile/` | Rust (`mobile/core/`) + TypeScript / Expo | iOS & Android wallet source powered by a native Rust/LedgerHQ engine (published Android APK only; device-specific support needs qualification) |
| `vendor/` | Rust | Vendored `ledger_bitcoin_client` crate |

## Live process ownership and relay

- `the-coin serve` owns a shared in-memory chain and the persistent `redb` handle for one data directory. P2P, Explorer and optionally `--rpc-listen` use this state; do not launch separate writers against the same directory.
- Outbound relay queue admission is local and bounded. The overall 64-job/32-MiB encoded payload budget reserves room for one block job and up to 16 MiB block frame against transaction-only bursts; already-admitted work drains FIFO. A queue rejection remains retryable; an accepted relay job is not evidence that any peer accepted or a block confirmed the payment. Peers' application-level acknowledgments are distinct from transport success.
- `/api/health` is a lightweight process/relay readiness check; `/api/status` and `/metrics` are chain/mempool observability endpoints, not substitutes for verification. A ready node can still be isolated or behind its peers. Standalone Explorer mode is read-only. Authenticated RPC uses Basic Auth over HTTP, so use loopback or a separately protected TLS reverse proxy. It allows up to 8 MiB per body with shared 16 MiB declared-body backpressure; the public Explorer submission cap remains 512 KiB.

## Address Formats

- **Native SegWit v0 (Bech32):** `coin1q...` (Mainnet), `tcoin1q...` (Testnet), `rcoin1q...` (Regtest)
- **Taproot v1 (Bech32m):** `coin1p...`
- **Legacy P2PKH / P2SH:** `C...` (`0x1C`) / `P...` (`0x37`)
