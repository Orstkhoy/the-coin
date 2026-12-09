# The Coin (`COIN`) v0.2

A full-featured Bitcoin Core-inspired Layer-1 cryptocurrency built completely from scratch in pure Rust.

## Bitcoin Core Features Implemented

- **Cryptography & Address Formats (`src/crypto.rs`)**:
  - `secp256k1` ECDSA (DER) + **BIP340 Schnorr signatures** (Taproot)
  - `SHA256d`, `HASH160`, and BIP340 tagged hashes (`TapSighash`)
  - **Legacy P2PKH** (`C...` Base58Check), **P2SH** (`P...`), **Native SegWit v0 P2WPKH** (`coin1q...` / `rcoin1q...` Bech32), and **Taproot v1 P2TR** (`coin1p...` / `rcoin1p...` Bech32m)
- **HD Wallets & Encryption (`src/hd_wallet.rs`, `src/wallet.rs`)**:
  - **BIP39** 12/24-word mnemonic recovery phrases
  - **BIP32 / BIP44 / BIP84 / BIP86** deterministic key derivation paths (`m/84'/0'/0'/0/i`, `m/86'/0'/0'/0/i`)
  - **ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256** encrypted wallet storage at rest
- **Bitcoin Script Virtual Machine (`src/script.rs`)**:
  - Stack-based VM with conditionals (`OP_IF`/`OP_ELSE`/`OP_ENDIF`), arithmetic, hashing (`OP_SHA256`/`OP_HASH160`/`OP_HASH256`), `OP_CHECKSIG`, **`OP_CHECKMULTISIG`** (M-of-N multisig), **`OP_RETURN`**, **CLTV (BIP65)**, and **CSV (BIP112)**
  - Built-in templates for P2PKH, P2SH, P2WPKH, P2TR, M-of-N Multisig, and **HTLCs** (Lightning Network building blocks)
- **SegWit, Taproot, RBF & CPFP (`src/transaction.rs`, `src/mempool.rs`, `src/utxo.rs`)**:
  - Witness separation (`txid` vs `wtxid`), BIP141 weight & virtual bytes (`vbytes`), 4,000,000 WU block weight limit, BIP141 witness commitments
  - Fee-rate (`sat/vB`) mempool priority, **BIP125 Replace-By-Fee (RBF)**, and **CPFP** (spending unconfirmed outputs)
  - **Coinbase maturity** enforcement
- **Bitcoin Consensus Engine (`src/difficulty.rs`, `src/block.rs`, `src/blockchain.rs`, `src/merkle.rs`)**:
  - Real **256-bit compact targets (`nBits`)** with 4x-clamped retargeting
  - **Cumulative Proof-of-Work (`GetBlockProof`)** Nakamoto fork choice & clean chain reorg handling
  - **Median-Time-Past (BIP113)** + future timestamp drift rules
  - **SPV Merkle inclusion proofs** (`the-coin proof <txid>`)
  - Network modes: `--network regtest` (default for instant local mining), `testnet`, and `mainnet`
- **P2P & Bitcoin-Compatible JSON-RPC (`src/network.rs`, `src/rpc.rs`)**:
  - Headers-first sync (`GetHeaders`/`Headers`), `Inv`/`GetData` gossip, `Ping`/`Pong`, and peer misbehavior ban-scoring
  - HTTP JSON-RPC server (`getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblock`, `getmempoolinfo`, `getrawmempool`, `getbalance`, `getnewaddress`, `sendtoaddress`, `generatetoaddress`, `getmerkleproof`, `validateaddress`)

## Quickstart

```powershell
# 1. Build release binary
cargo build --release

# 2. Initialize a 12-word BIP39 HD wallet & derive SegWit + Taproot addresses
.\target\release\the-coin.exe wallet init-hd
.\target\release\the-coin.exe wallet new --name alice --type segwit
.\target\release\the-coin.exe wallet new --name bob --type taproot

# 3. Initialize the chain & mine Genesis + 1 block (for coinbase maturity)
.\target\release\the-coin.exe init --miner alice
.\target\release\the-coin.exe mine --to alice

# 4. Send 12.5 COIN (SegWit -> Taproot) with an OP_RETURN memo & mine it
.\target\release\the-coin.exe send --from alice --to bob --amount 12.5 --fee 0.01 --memo "First Taproot tx!"
.\target\release\the-coin.exe mine --to alice

# 5. Inspect balances, chainwork, SPV Merkle proof, and verify everything
.\target\release\the-coin.exe balance alice
.\target\release\the-coin.exe balance bob
.\target\release\the-coin.exe chain
.\target\release\the-coin.exe verify

# 6. Start the Bitcoin-compatible JSON-RPC server
.\target\release\the-coin.exe rpc --listen 127.0.0.1:8332
```
