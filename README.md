# The Coin (`COIN`) v0.3

A full-featured, fair-launch Bitcoin-architecture Layer-1 cryptocurrency built completely from scratch in pure Rust.

## Key Features

- **100% Fair Launch (`src/genesis.rs`)**: Deterministic hardcoded Genesis Block with `0` premine (`OP_RETURN` genesis coinbase). Every spendable `COIN` is mined openly from Block #1 onward.
- **Cryptography & Address Formats (`src/crypto.rs`)**: `secp256k1` ECDSA + **BIP340 Schnorr** (Taproot), `SHA256d`, `HASH160`, Legacy P2PKH (`C...`), P2SH (`P...`), Native SegWit v0 (`coin1q...` Bech32), and Taproot v1 (`coin1p...` Bech32m).
- **HD Wallets & Encryption (`src/hd_wallet.rs`, `src/wallet.rs`)**: **BIP39** 12/24-word recovery phrases, **BIP32/44/84/86** derivation paths, and **ChaCha20-Poly1305 + PBKDF2** encrypted wallet storage.
- **Bitcoin Script VM (`src/script.rs`)**: Stack-based VM supporting P2PKH, P2SH, P2WPKH, P2TR, **M-of-N Multisig**, **HTLCs** (Lightning building blocks), `OP_RETURN`, **CLTV (BIP65)**, and **CSV (BIP112)**.
- **Consensus Engine (`src/difficulty.rs`, `src/blockchain.rs`, `src/mempool.rs`)**: 256-bit compact targets (`nBits`) with 4x-clamped retargeting, cumulative chainwork (`GetBlockProof`) fork choice & reorg handling, Median-Time-Past (BIP113), 4M WU block weight limit, BIP141 witness commitments, coinbase maturity, **BIP125 RBF**, **CPFP**, and **SPV Merkle proofs**.
- **Public Network & Tooling (`src/network.rs`, `src/rpc.rs`, `src/explorer.rs`)**: Headers-first P2P sync, `GetAddr`/`Addr` peer discovery, `Inv`/`GetData` gossip, ban-scoring, **multi-threaded CPU miner**, **Bitcoin-compatible HTTP JSON-RPC server**, and a **built-in Web Block Explorer**.

## Join & Mine The Coin (Mainnet)

```powershell
# 1. Build (or download a pre-built binary from GitHub Releases)
cargo build --release

# 2. Initialize a 12-word BIP39 HD wallet & create a SegWit/Taproot address
.\target\release\the-coin.exe --network mainnet wallet init-hd
.\target\release\the-coin.exe --network mainnet wallet new --name miner --type segwit

# 3. Initialize with the canonical fair-launch Mainnet Genesis Block
.\target\release\the-coin.exe --network mainnet init

# 4. Run a P2P node (and connect to peers)
.\target\release\the-coin.exe --network mainnet node --listen 0.0.0.0:8333 --peers <SEED_IP>:8333

# 5. Start the multi-threaded CPU miner (in another terminal)
.\target\release\the-coin.exe --network mainnet miner --to miner --threads 4 --peer 127.0.0.1:8333

# 6. Launch the built-in Web Block Explorer (http://127.0.0.1:8080)
.\target\release\the-coin.exe --network mainnet explorer --listen 127.0.0.1:8080
```

## Deploy a Public Seed Node + Explorer (Docker)

On any Linux VPS with Docker installed (open TCP ports `8333` for P2P and `8080` for the Web Block Explorer):

```bash
git clone https://github.com/Orstkhoy/the-coin.git
cd the-coin
docker compose up -d --build
```
