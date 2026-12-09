# The Coin (`COIN`) v0.5

A full-featured, fair-launch Bitcoin-architecture Layer-1 cryptocurrency built completely from scratch in pure Rust — including both the **core full node (`the-coin`)** and **The Coin Studio (`the-coin-wallet`)** desktop Wallet & Multi-Threaded CPU Miner app.

- **Live Public Mainnet Explorer:** https://the-coin-mainnet-production.up.railway.app
- **Public Mainnet P2P Seed Node:** `iriguchi.proxy.rlwy.net:57364`

## Key Features

- **100% Fair Launch (`src/genesis.rs`)**: Deterministic hardcoded Mainnet Genesis Block (`000087c93bc5c6d326a66f43280e1bf799578a9f55756240c756337a79c66fe0`) with `0` premine (`OP_RETURN` genesis coinbase).
- **Scalable ACID Storage (`src/storage.rs`)**: Embedded `redb` transactional B-tree database (`chain.redb`) designed for large blockchain growth, with automatic migration from legacy JSON.
- **Zero-Server-Knowledge Security (`src/explorer.rs`, `src/explorer.html`)**: Public explorer is strictly read-only with per-IP rate limiting and strict CSP headers; browser wallet generation runs 100% client-side offline (`window.crypto.getRandomValues` + pure-JS `secp256k1` + Bech32/Bech32m/Base58Check).
- **Bitcoin Core Protocol Parity**: `secp256k1` ECDSA + **BIP340 Schnorr** (Taproot), **Native SegWit v0** (`coin1q...`), **Taproot v1** (`coin1p...`), **Legacy P2PKH** (`C...`), stack-based **Bitcoin Script VM** (Multisig, HTLCs, `OP_RETURN`, CLTV, CSV), **BIP39/BIP32 HD wallets** with **ChaCha20-Poly1305** encryption, 256-bit compact `nBits` + cumulative chainwork, **BIP125 RBF**, **CPFP**, and **SPV Merkle proofs**.
- **The Coin Studio (`src/bin/the-coin-wallet.rs`)**: Dedicated local non-custodial Desktop Wallet & Multi-Threaded Mainnet CPU Miner protected by a 256-bit per-session Bearer token and ChaCha20-Poly1305 vault encryption.

## Quickstart: Run The Coin Studio (Wallet & Mainnet Miner)

```powershell
# Build both the core node (`the-coin`) and Studio (`the-coin-wallet`)
cargo build --release --bins

# Launch The Coin Studio connected to Public Mainnet (prints your personal tokenized localhost URL)
.\target\release\the-coin-wallet.exe --network mainnet
```

## Quickstart: Run a Core Node & CLI

```powershell
# Initialize with the canonical Mainnet Genesis Block & run a P2P node (auto-connects to seed)
.\target\release\the-coin.exe --network mainnet init
.\target\release\the-coin.exe --network mainnet node --listen 0.0.0.0:8333

# Or run the all-in-one public server (P2P seed + Zero-Knowledge Explorer)
.\target\release\the-coin.exe --network mainnet serve
```
