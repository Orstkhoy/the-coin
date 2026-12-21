use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use the_coin::blockchain::Blockchain;
use the_coin::constants::{format_coins, parse_coins, Network, COIN_NAME, COIN_TICKER};
use the_coin::crypto::{decode_address, hash_to_hex, is_valid_address, AddressType, DecodedAddress};
use the_coin::difficulty::difficulty_ratio;
use the_coin::explorer::{run_explorer, run_explorer_with_relay};
use the_coin::merkle::verify_merkle_proof;
use the_coin::network::{
    broadcast_block, broadcast_tx, relay_channel, run_node, run_node_with_state_and_relay,
    sync_from_peer, sync_mempool_from_peer,
};
use the_coin::rpc::run_rpc_server;
use the_coin::script::Script;
use the_coin::storage::Storage;
use the_coin::wallet::WalletStore;

#[derive(Parser)]
#[command(
    name = "the-coin",
    version,
    about = "The Coin (COIN) — Full-featured Bitcoin-architecture cryptocurrency built from scratch in Rust"
)]
struct Cli {
    /// Directory where chain.redb and wallets.json are stored.
    #[arg(long, global = true, default_value = ".the-coin")]
    data_dir: PathBuf,

    /// Network mode: regtest (default), testnet, or mainnet.
    #[arg(long, global = true, default_value = "regtest")]
    network: String,

    /// Passphrase for unlocking/saving an encrypted wallet file (or set THE_COIN_WALLET_PASSPHRASE).
    #[arg(long, global = true)]
    wallet_passphrase: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new blockchain (uses deterministic fair-launch Genesis Block by default).
    Init {
        /// Optional custom local miner address/label (omit for canonical public fair-launch Genesis Block).
        #[arg(long)]
        miner: Option<String>,
    },
    /// Manage Legacy, SegWit, Taproot, BIP39/BIP32 HD, and encrypted wallets.
    Wallet {
        #[command(subcommand)]
        action: WalletCommands,
    },
    /// Check confirmed & spendable UTXO balance of an address or wallet label.
    Balance { target: String },
    /// Create, sign, and queue a UTXO transaction (supports SegWit, Taproot, RBF, locktime, OP_RETURN).
    Send {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "0.001")]
        fee: String,
        /// Disable BIP125 Replace-By-Fee signaling (enabled by default).
        #[arg(long, default_value_t = false)]
        no_rbf: bool,
        /// Optional block-height nLockTime.
        #[arg(long, default_value_t = 0)]
        locktime: u64,
        /// Optional OP_RETURN UTF-8 memo to anchor on-chain.
        #[arg(long)]
        memo: Option<String>,
        /// Optional peer host:port to broadcast the transaction to.
        #[arg(long)]
        peer: Option<String>,
    },
    /// Mine one or more new Proof-of-Work blocks (with fee-rate mempool selection & BIP141 witness commitment).
    Mine {
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 1)]
        blocks: u32,
        /// Number of parallel CPU mining threads.
        #[arg(long, default_value_t = 1)]
        threads: usize,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Run a continuous multi-threaded CPU miner loop that broadcasts found blocks to peers.
    Miner {
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 4)]
        threads: usize,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Launch the built-in Web Block Explorer & Wallet Dashboard UI.
    Explorer {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
    },
    /// All-in-one cloud server: auto-initializes canonical Genesis, runs P2P node + Public Web Portal (honors $PORT).
    Serve {
        #[arg(long, default_value = "0.0.0.0:8333")]
        p2p_listen: String,
        /// Optional web bind override (defaults to 0.0.0.0:$PORT or 0.0.0.0:8080).
        #[arg(long)]
        web_listen: Option<String>,
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
    },
    /// Inspect pending transactions in the smart mempool (ordered by sat/vB fee rate).
    Mempool,
    /// Display blocks, compact nBits, difficulty, and cumulative chainwork.
    Chain {
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Generate and verify an SPV Merkle inclusion proof for a confirmed transaction.
    Proof { txid: String },
    /// Cryptographically verify every block, PoW target, MTP, witness commitment, and Script VM execution.
    Verify,
    /// Run a TCP P2P node with headers-first sync, gossip, and peer ban-scoring.
    Node {
        #[arg(long, default_value = "127.0.0.1:8333")]
        listen: String,
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
    },
    /// Run a Bitcoin Core-compatible HTTP JSON-RPC server.
    Rpc {
        #[arg(long, default_value = "127.0.0.1:8332")]
        listen: String,
    },
    /// Headers-first sync with a running P2P peer (adopts heavier cumulative-PoW chain).
    Sync {
        #[arg(long)]
        peer: String,
    },
}

#[derive(Subcommand)]
enum WalletCommands {
    /// Initialize or restore a BIP39 12/24-word HD master seed phrase.
    InitHd {
        /// Optional existing mnemonic phrase to restore (generates a fresh one if omitted).
        #[arg(long)]
        mnemonic: Option<String>,
        /// Word count for generated mnemonic (12 or 24).
        #[arg(long, default_value_t = 12)]
        words: usize,
    },
    /// Generate (or HD-derive) a new wallet address: legacy, segwit (default), or taproot.
    New {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "segwit")]
        r#type: String,
    },
    /// Encrypt the local wallet file at rest using ChaCha20-Poly1305 + PBKDF2.
    Encrypt {
        /// Encryption passphrase (or set THE_COIN_WALLET_PASSPHRASE).
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// List all locally stored wallets.
    List,
    /// Validate and inspect any address format (P2PKH, P2SH, SegWit Bech32, Taproot Bech32m).
    Validate { address: String },
}

fn resolve_address(store: &WalletStore, input: &str, network: Network) -> Result<String, String> {
    if let Some(w) = store.resolve(input) {
        return Ok(w.address.clone());
    }
    if is_valid_address(input, network) {
        return Ok(input.to_string());
    }
    Err(format!(
        "'{input}' is neither a known wallet label nor a valid {COIN_NAME} ({network:?}) address"
    ))
}

/// Convert a P2P bind address (such as `0.0.0.0:8333` or `[::]:8333`) into a local loopback
/// address suitable for co-located Explorer -> P2P transaction relay.
fn loopback_relay_addr(listen_addr: &str) -> String {
    if let Ok(sock) = listen_addr.parse::<SocketAddr>() {
        if sock.ip().is_unspecified() {
            return match sock {
                SocketAddr::V4(_) => format!("127.0.0.1:{}", sock.port()),
                SocketAddr::V6(_) => format!("[::1]:{}", sock.port()),
            };
        }
        return sock.to_string();
    }
    if let Some(port) = listen_addr.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{port}");
    }
    if let Some(port) = listen_addr.strip_prefix("[::]:") {
        return format!("[::1]:{port}");
    }
    listen_addr.to_string()
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let network = Network::parse(&cli.network)?;
    let storage = Storage::new(&cli.data_dir);
    let env_passphrase = std::env::var("THE_COIN_WALLET_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty());
    if cli.wallet_passphrase.is_some() {
        eprintln!(
            "Warning: passing --wallet-passphrase on the command line exposes it to other local users via process listings; prefer setting THE_COIN_WALLET_PASSPHRASE instead."
        );
    }
    let wallet_passphrase = cli.wallet_passphrase.or(env_passphrase);
    let pass = wallet_passphrase.as_deref();

    match cli.command {
        Commands::Init { miner } => {
            if storage.chain_exists() {
                return Err(format!(
                    "blockchain already exists in '{}' — delete it or pass a different --data-dir",
                    storage.data_dir().display()
                ));
            }
            let wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            let started = Instant::now();
            let (chain, attempts) = match miner {
                Some(target) => {
                    let miner_addr = resolve_address(&wallets, &target, network)?;
                    println!(
                        "Mining custom local {COIN_NAME} ({COIN_TICKER}) [{network:?}] Genesis Block..."
                    );
                    Blockchain::init_genesis(&miner_addr, network).map_err(|e| e.to_string())?
                }
                None => {
                    println!(
                        "Initializing canonical public fair-launch {COIN_NAME} ({COIN_TICKER}) [{network:?}] Genesis Block..."
                    );
                    let chain = Blockchain::init_canonical_genesis(network);
                    let nonce = chain.blocks[0].header.nonce + 1;
                    (chain, nonce)
                }
            };
            let elapsed = started.elapsed();
            storage.save_chain(&chain).map_err(|e| e.to_string())?;

            let genesis = chain.tip().map_err(|e| e.to_string())?;
            println!("Genesis block ready in {:.2?} ({attempts} hashes)!", elapsed);
            println!("  Hash:        {}", genesis.hash_hex());
            println!("  Merkle Root: {}", hash_to_hex(&genesis.header.merkle_root));
            println!("  Nonce:       {}", genesis.header.nonce);
            println!("  Data Dir:    {}", storage.data_dir().display());
        }

        Commands::Wallet { action } => {
            let mut wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            match action {
                WalletCommands::InitHd { mnemonic, words } => {
                    let phrase = wallets
                        .init_hd_seed(mnemonic, words)
                        .map_err(|e| e.to_string())?;
                    storage.save_wallets(&wallets, pass).map_err(|e| e.to_string())?;
                    println!("BIP39 HD master seed initialized! Save this recovery phrase safely:");
                    println!("  {phrase}");
                }
                WalletCommands::New { name, r#type } => {
                    let addr_type = AddressType::parse(&r#type)?;
                    let w = wallets.create_wallet(name, addr_type, network);
                    storage.save_wallets(&wallets, pass).map_err(|e| e.to_string())?;
                    println!("New {COIN_NAME} ({:?}, {:?}) wallet generated:", w.address_type, network);
                    if let Some(ref lbl) = w.label {
                        println!("  Label:      {lbl}");
                    }
                    if let Some(ref path) = w.derivation_path {
                        println!("  HD Path:    {path}");
                    }
                    println!("  Address:    {}", w.address);
                    println!("  Public Key: {}", w.public_key_hex);
                }
                WalletCommands::Encrypt { passphrase } => {
                    let secret = passphrase
                        .or_else(|| wallet_passphrase.clone())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            "passphrase required: pass --passphrase or set THE_COIN_WALLET_PASSPHRASE"
                                .to_string()
                        })?;
                    storage
                        .save_wallets(&wallets, Some(&secret))
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Wallet file encrypted with ChaCha20-Poly1305 + PBKDF2! Pass `--wallet-passphrase` or set `THE_COIN_WALLET_PASSPHRASE` on future wallet commands."
                    );
                }
                WalletCommands::List => {
                    if wallets.wallets.is_empty() {
                        println!("No wallets found. Run `the-coin wallet new --name alice` to create one.");
                    } else {
                        println!(
                            "Wallets ({}) [HD seed: {}]:",
                            wallets.wallets.len(),
                            if wallets.hd_mnemonic.is_some() { "enabled" } else { "none" }
                        );
                        for w in wallets.wallets.values() {
                            let label = w.label.as_deref().unwrap_or("-");
                            let path = w.derivation_path.as_deref().unwrap_or("random");
                            println!("  [{label}] ({:?}, {path}) {}", w.address_type, w.address);
                        }
                    }
                }
                WalletCommands::Validate { address } => match decode_address(&address, network) {
                    Ok(decoded) => {
                        let kind = match decoded {
                            DecodedAddress::P2pkh(_) => "Legacy P2PKH (Base58Check)",
                            DecodedAddress::P2sh(_) => "P2SH (Base58Check)",
                            DecodedAddress::P2wsh(_) => "Native SegWit v0 P2WSH (Bech32)",
                            DecodedAddress::P2wpkh(_) => "Native SegWit v0 P2WPKH (Bech32)",
                            DecodedAddress::P2tr(_) => "Taproot v1 P2TR / Schnorr (Bech32m)",
                        };
                        println!("VALID ({network:?}): {kind}");
                    }
                    Err(e) => println!("INVALID: {e}"),
                },
            }
        }

        Commands::Balance { target } => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            let address = resolve_address(&wallets, &target, chain.network)?;
            let script = Script::from_address(&address, chain.network).map_err(|e| e.to_string())?;
            let utxos = chain.utxo_set.find_by_script(&script);
            let total: u64 = utxos.iter().map(|(_, e)| e.output.value).sum();
            let spendable = chain
                .utxo_set
                .spendable_balance_of(&address, chain.network, chain.height() + 1)
                .map_err(|e| e.to_string())?;

            println!("Address:   {address}");
            println!("Total:     {} ({} UTXO(s))", format_coins(total), utxos.len());
            println!("Spendable: {}", format_coins(spendable));
            for (op, entry) in &utxos {
                let tag = if entry.is_coinbase { "coinbase" } else { "standard" };
                println!(
                    "  - {}:{} => {} (height={}, {tag})",
                    &hash_to_hex(&op.txid)[..16],
                    op.vout,
                    format_coins(entry.output.value),
                    entry.height
                );
            }
        }

        Commands::Send {
            from,
            to,
            amount,
            fee,
            no_rbf,
            locktime,
            memo,
            peer,
        } => {
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            let sender = wallets
                .resolve(&from)
                .ok_or_else(|| format!("sender wallet '{from}' not found in local wallet store"))?;
            let recipient_addr = resolve_address(&wallets, &to, chain.network)?;
            let amount_units = parse_coins(&amount)?;
            let fee_units = parse_coins(&fee)?;

            let tx = chain
                .create_and_queue_tx(
                    sender,
                    &recipient_addr,
                    amount_units,
                    fee_units,
                    !no_rbf,
                    locktime,
                    memo.map(|m| m.into_bytes()),
                )
                .map_err(|e| e.to_string())?;
            storage.save_chain(&chain).map_err(|e| e.to_string())?;

            println!("Signed transaction added to mempool:");
            println!("  TXID:    {}", tx.txid_hex());
            println!("  WTXID:   {}", hash_to_hex(&tx.wtxid()));
            println!("  Size:    {} vbytes ({} WU, SegWit={})", tx.vsize(), tx.weight(), tx.has_witness());
            println!("  From:    {}", sender.address);
            println!("  To:      {recipient_addr}");
            println!("  Amount:  {}", format_coins(amount_units));
            println!("  Fee:     {} ({:.2} sat/vB, RBF={})", format_coins(fee_units), fee_units as f64 / tx.vsize() as f64, !no_rbf);

            if let Some(peer_addr) = peer {
                match broadcast_tx(&peer_addr, &tx, chain.network) {
                    Ok(ack) => println!("  Peer {peer_addr}: {ack}"),
                    Err(e) => eprintln!("  Warning: broadcast to {peer_addr} failed: {e}"),
                }
            }
        }

        Commands::Mine {
            to,
            blocks,
            threads,
            peer,
        } => {
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            let miner_addr = resolve_address(&wallets, &to, chain.network)?;

            for _ in 0..blocks {
                let started = Instant::now();
                let (block, attempts) = chain
                    .mine_block_parallel(&miner_addr, threads)
                    .map_err(|e| e.to_string())?;
                let elapsed = started.elapsed();
                storage.save_chain(&chain).map_err(|e| e.to_string())?;

                let khs = attempts as f64 / elapsed.as_secs_f64().max(1e-6) / 1000.0;
                let reward: u64 = block.transactions[0].outputs.iter().map(|o| o.value).sum();
                println!(
                    "Mined Block #{} in {:.2?} ({attempts} hashes, {:.1} kH/s, {threads} thread(s), nBits=0x{:08x})",
                    block.height, elapsed, khs, block.header.bits
                );
                println!("  Hash:    {}", block.hash_hex());
                println!("  Txs:     {}", block.transactions.len());
                println!("  Reward:  {} -> {miner_addr}", format_coins(reward));

                if let Some(ref peer_addr) = peer {
                    match broadcast_block(peer_addr, &block, chain.network) {
                        Ok(ack) => println!("  Peer {peer_addr}: {ack}"),
                        Err(e) => eprintln!("  Warning: broadcast to {peer_addr} failed: {e}"),
                    }
                }
            }
        }

        Commands::Miner { to, threads, peer } => {
            let wallets = storage.load_wallets(pass).map_err(|e| e.to_string())?;
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let miner_addr = resolve_address(&wallets, &to, chain.network)?;
            println!(
                "Starting continuous {COIN_NAME} CPU miner ({threads} threads) -> {miner_addr} (Ctrl+C to stop)..."
            );
            loop {
                if let Some(ref peer_addr) = peer {
                    match sync_from_peer(peer_addr, &mut chain) {
                        Ok(true) => {
                            if let Err(e) = storage.save_chain(&chain) {
                                eprintln!("[Miner] Warning: failed to persist synced chain: {e}");
                            }
                        }
                        Ok(false) => {}
                        Err(e) => eprintln!("[Miner] Warning: sync_from_peer({peer_addr}) failed: {e}"),
                    }
                    if let Err(e) = sync_mempool_from_peer(peer_addr, &mut chain) {
                        eprintln!("[Miner] Warning: sync_mempool_from_peer({peer_addr}) failed: {e}");
                    }
                }
                let started = Instant::now();
                let (block, attempts) = chain
                    .mine_block_parallel(&miner_addr, threads)
                    .map_err(|e| e.to_string())?;
                let elapsed = started.elapsed();
                storage.save_chain(&chain).map_err(|e| e.to_string())?;
                let khs = attempts as f64 / elapsed.as_secs_f64().max(1e-6) / 1000.0;
                println!(
                    "[Miner] Found Block #{} ({}...) in {:.2?} ({:.1} kH/s)",
                    block.height,
                    &block.hash_hex()[..16],
                    elapsed,
                    khs
                );
                if let Some(ref peer_addr) = peer {
                    if let Err(e) = broadcast_block(peer_addr, &block, chain.network) {
                        eprintln!("[Miner] Warning: broadcast_block({peer_addr}) failed: {e}");
                    }
                }
            }
        }

        Commands::Explorer { listen } => {
            run_explorer(&listen, storage)?;
        }

        Commands::Serve {
            p2p_listen,
            web_listen,
            peers,
        } => {
            let (chain, was_reset) = storage
                .load_or_reset_canonical_chain(network)
                .map_err(|e| e.to_string())?;
            if was_reset {
                println!(
                    "[Serve] Initialized canonical fair-launch {COIN_NAME} [{network:?}] v2 Genesis Block #0 (hash={})",
                    chain.blocks[0].hash_hex()
                );
            }
            let web_addr = web_listen.unwrap_or_else(|| {
                let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
                format!("0.0.0.0:{port}")
            });
            let p2p_relay_addr = loopback_relay_addr(&p2p_listen);
            let (relay_handle, relay_rx) = relay_channel();
            let p2p_relay_handle = relay_handle.clone();
            let shared_state = Arc::new(Mutex::new(chain));
            let p2p_state = Arc::clone(&shared_state);
            let p2p_storage = storage.clone();
            std::thread::spawn(move || {
                if let Err(e) = run_node_with_state_and_relay(
                    &p2p_listen,
                    peers,
                    p2p_storage,
                    p2p_state,
                    p2p_relay_handle,
                    relay_rx,
                ) {
                    eprintln!("[Serve][P2P] Error: {e}");
                }
            });
            run_explorer_with_relay(
                &web_addr,
                storage,
                Some(shared_state),
                Some(p2p_relay_addr),
                Some(relay_handle),
            )?;
        }

        Commands::Mempool => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            if chain.mempool.is_empty() {
                println!("Mempool is empty.");
            } else {
                println!(
                    "Pending transactions ({}, {} vbytes total):",
                    chain.mempool.len(),
                    chain.mempool.total_bytes()
                );
                for tx in chain.mempool.transactions() {
                    let entry = &chain.mempool.entries[&tx.txid()];
                    println!(
                        "  {} | fee={} ({:.2} sat/vB) | {} vB | rbf={}",
                        tx.txid_hex(),
                        format_coins(entry.fee),
                        entry.fee_rate(),
                        entry.vsize,
                        tx.signals_rbf()
                    );
                }
            }
        }

        Commands::Chain { limit } => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let total = chain.blocks.len();
            let start = if limit == 0 || limit >= total {
                0
            } else {
                total - limit
            };
            let tip = chain.tip().map_err(|e| e.to_string())?;
            let diff = difficulty_ratio(tip.header.bits, chain.network.params().pow_limit_bits);
            println!(
                "{COIN_NAME} ({COIN_TICKER}) [{:?}] — height={}, blocks={}, UTXOs={}, mempool={}, diff={:.2}",
                chain.network,
                chain.height(),
                total,
                chain.utxo_set.len(),
                chain.mempool.len(),
                diff
            );
            println!("  Cumulative Chainwork: {}", chain.total_chainwork().to_hex());
            for block in &chain.blocks[start..] {
                println!(
                    "  #{} | hash={}... | prev={}... | txs={} | bits=0x{:08x} | weight={} | nonce={}",
                    block.height,
                    &block.hash_hex()[..16],
                    &hash_to_hex(&block.header.prev_block_hash)[..16],
                    block.transactions.len(),
                    block.header.bits,
                    block.weight(),
                    block.header.nonce
                );
            }
        }

        Commands::Proof { txid } => {
            let chain = storage.load_chain().map_err(|e| e.to_string())?;
            let raw = hex::decode(&txid).map_err(|e| e.to_string())?;
            let hash: [u8; 32] = raw.try_into().map_err(|_| "txid must be 32 bytes hex")?;
            let proof = chain
                .merkle_proof_for_tx(&hash)
                .ok_or_else(|| format!("transaction {txid} not found in any confirmed block"))?;
            let valid = verify_merkle_proof(&proof);
            println!("SPV Merkle Inclusion Proof (valid={valid}):");
            println!("  TXID:        {}", hash_to_hex(&proof.txid));
            println!("  Block Hash:  {}", hash_to_hex(&proof.block_hash));
            println!("  Merkle Root: {}", hash_to_hex(&proof.merkle_root));
            println!("  Proof Steps: {}", proof.steps.len());
            for (i, step) in proof.steps.iter().enumerate() {
                let side = if step.is_left { "LEFT " } else { "RIGHT" };
                println!("    [{i}] {side} {}", hash_to_hex(&step.sibling_hash));
            }
        }

        Commands::Verify => {
            let chain = storage.load_chain_verified().map_err(|e| e.to_string())?;
            println!(
                "VALID [{:?}]: All {} block(s), persisted UTXO_TABLE ({} UTXOs), 256-bit PoW targets, MTP timestamps, Merkle roots, BIP141 witness commitments, and Script VM signatures verified.",
                chain.network,
                chain.blocks.len(),
                chain.utxo_set.len()
            );
        }

        Commands::Node { listen, peers } => {
            run_node(&listen, peers, storage)?;
        }

        Commands::Rpc { listen } => {
            run_rpc_server(&listen, storage, wallet_passphrase)?;
        }

        Commands::Sync { peer } => {
            let mut chain = storage.load_chain().map_err(|e| e.to_string())?;
            let updated = sync_from_peer(&peer, &mut chain)?;
            if updated {
                storage.save_chain(&chain).map_err(|e| e.to_string())?;
                println!(
                    "Synced heavier chain from {peer}! New height: {}, chainwork: {}",
                    chain.height(),
                    chain.total_chainwork().to_hex()
                );
            } else {
                println!(
                    "Local chain (height={}) already has >= cumulative work than {peer}.",
                    chain.height()
                );
            }
        }
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
