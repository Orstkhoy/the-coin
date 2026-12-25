//! The Coin Studio & Standalone Crypto Wallet (`the-coin-wallet`)
//!
//! Powered by LedgerHQ's BIP-388 `WalletPolicy` + `BitcoinClient` (`LedgerHQ/app-bitcoin`),
//! `PsbtV2` + `fastpsbt` (`LedgerHQ/vanadium`), and `CoinSelect` / `DeepFirst` / `Merge`
//! (`LedgerHQ/wallet-btc`), plus an optional multi-threaded Mainnet CPU miner.
//!
//! Security model:
//! - Studio UI binds strictly to 127.0.0.1 (never exposed to LAN or internet).
//! - Protected by a random 256-bit per-session Bearer auth token (prevents CSRF / cross-origin access).
//! - Supports ChaCha20-Poly1305 + PBKDF2 encryption for both `wallet_vault.json` and `wallets.json`.
//! - Works 100% standalone against a remote Explorer HTTPS API, JSON-RPC node, P2P seed, local redb,
//!   or completely offline (air-gapped cold-storage PSBT signing).

use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use bitcoin::psbt::Psbt as BitcoinPsbt;
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use zeroize::{Zeroize, Zeroizing};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use the_coin::balance::{sum_balances, wallet_balances};
use the_coin::block::{Block, BlockHeader};
use the_coin::blockchain::Blockchain;
use the_coin::constants::{block_subsidy, format_coins, parse_coins, Network};
use the_coin::crypto::{is_valid_address, sha256d, AddressType};
use the_coin::hd_wallet::{decrypt_with_passphrase_zeroizing, encrypt_with_passphrase, EncryptedBlob};
use the_coin::desktop::{
    is_bearer_authorized, launch_native_window, now_ms, open_folder_in_file_manager,
    query_token_matches, read_http_request, BootstrapTicket,
};
use the_coin::difficulty::{difficulty_ratio, hash_meets_target};
use the_coin::ledger::coin_select::PickingStrategy;
use the_coin::ledger::networks::currency_spec_json;
use the_coin::ledger::psbt_signer::{
    combine_psbts, decode_psbt_json, finalize_psbt, parse_psbt_any,
};
use the_coin::ledger::psbt_v2::PsbtV2;
use the_coin::merkle::compute_witness_commitment;
use the_coin::network::{broadcast_block, broadcast_tx, fetch_peer_tip, sync_from_peer, sync_mempool_from_peer};
use the_coin::script::Script;
use the_coin::standalone_wallet::{
    combine_and_finalize_psbts, create_batch_psbt_for_account, create_batch_psbt_for_account_mut,
    create_psbt_for_account_mut, create_rbf_bump_psbt_mut, encode_wif, ledger_device_info,
    ledger_import_hd_account, ledger_sign_psbt, sign_psbt_for_account, sync_account,
    AccountScheme, ChainBackend, KeystoreKind, LedgerTarget, StandaloneVault, WalletAccount,
    DEFAULT_GAP_LIMIT,
};
use the_coin::storage::{Storage, StorageError};
use the_coin::transaction::Transaction;
use the_coin::wallet::WalletStore;

const APP_HTML: &str = include_str!("../../web/studio.html");
const DEFAULT_EXPLORER_URL: &str = "https://the-coin-mainnet-production.up.railway.app";
const MAX_CONCURRENT_HTTP: usize = 32;

fn env_wallet_passphrase() -> Option<String> {
    std::env::var("THE_COIN_WALLET_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty())
}

fn env_new_wallet_passphrase() -> Option<String> {
    std::env::var("THE_COIN_NEW_WALLET_PASSPHRASE").ok().filter(|s| !s.is_empty())
}

fn is_loopback_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        h
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') || port_str.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}

#[derive(Parser)]
#[command(
    name = "the-coin-wallet",
    version,
    about = "The Coin Studio — Standalone LedgerHQ-Powered Wallet, PSBT Signer & CPU Miner"
)]
struct Cli {
    /// Network to connect to: mainnet (default), testnet, or regtest.
    #[arg(long, global = true, default_value = "mainnet")]
    network: String,

    /// Local data directory for wallet_vault.json, wallets.json, and optional chain.redb.
    #[arg(long, global = true, default_value = ".the-coin-mainnet")]
    data_dir: PathBuf,

    /// Optional separate directory for `wallet_vault.json` (defaults to --data-dir).
    #[arg(long, global = true)]
    wallet_dir: Option<PathBuf>,

    /// Local port to bind The Coin Studio UI on 127.0.0.1 (0 = choose a free ephemeral port automatically).
    #[arg(long, global = true, default_value_t = 0)]
    port: u16,

    /// Do not auto-open the standalone desktop window (for headless/browser-only usage).
    #[arg(long, global = true, default_value_t = false)]
    headless: bool,

    /// Optional custom P2P peer override (defaults to the network's public seed node).
    #[arg(long, global = true)]
    peer: Option<String>,

    /// Connect standalone wallet to a public Explorer HTTP/HTTPS API (zero local node required).
    #[arg(long, global = true)]
    explorer_url: Option<String>,

    /// Connect standalone wallet to a Bitcoin-compatible JSON-RPC endpoint.
    #[arg(long, global = true)]
    rpc_url: Option<String>,

    /// Air-gapped offline cold-storage mode (never opens network connections).
    #[arg(long, global = true, default_value_t = false)]
    offline: bool,

    /// Passphrase for unlocking/saving encrypted wallet vault (or set THE_COIN_WALLET_PASSPHRASE).
    #[arg(long, global = true)]
    wallet_passphrase: Option<String>,

    /// Optional BIP-39 25th-word passphrase (kept in memory only).
    #[arg(long, global = true, default_value = "")]
    bip39_passphrase: String,

    /// Ledger hardware device transport (`speculos`, `speculos:127.0.0.1:9999`, or `hid`).
    #[arg(long, global = true, default_value = "speculos")]
    ledger: String,

    #[command(subcommand)]
    command: Option<WalletCliCommand>,
}

#[derive(Subcommand)]
enum WalletCliCommand {
    /// Launch The Coin Studio Desktop Web UI (default when no subcommand is passed).
    Ui,
    /// Initialize a fresh BIP-39 12/24-word mnemonic in standalone `wallet_vault.json`.
    Init {
        #[arg(long, default_value_t = 12)]
        words: usize,
    },
    /// Restore a BIP-39 mnemonic phrase into `wallet_vault.json`.
    Restore {
        #[arg(long)]
        mnemonic: String,
    },
    /// Restore a complete encrypted Studio bundle into unused wallet and data directories.
    RestoreBackup {
        /// Full encrypted backup JSON exported by Studio.
        #[arg(long)]
        file: PathBuf,
    },
    /// Encrypt both Studio key stores at rest with one passphrase (close other wallet apps first).
    Encrypt {
        /// New passphrase (or set THE_COIN_WALLET_PASSPHRASE).
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Manage standalone vault security settings.
    Vault {
        #[command(subcommand)]
        action: VaultCommand,
    },
    /// Manage BIP-44/49/84/86, BIP-388 Wallet Policy, Watch-Only xpub, and WIF accounts.
    Account {
        #[command(subcommand)]
        action: AccountCommand,
    },
    /// Inspect, freeze, and unfreeze account UTXOs for coin control.
    Utxo {
        #[command(subcommand)]
        action: UtxoCommand,
    },
    /// Manage BIP-329 wallet labels (set, export JSONL, import JSONL).
    Labels {
        #[command(subcommand)]
        action: LabelsCommand,
    },
    /// Derive a receive or change address for an account.
    Address {
        #[arg(long)]
        account: String,
        #[arg(long, default_value_t = false)]
        change: bool,
        #[arg(long)]
        index: Option<u32>,
    },
    /// Sync UTXOs via Explorer HTTPS, JSON-RPC, P2P peer, or local node using BIP-44 gap limit.
    Sync {
        #[arg(long)]
        account: Option<String>,
        #[arg(long, default_value_t = DEFAULT_GAP_LIMIT)]
        gap: u32,
    },
    /// Display cached/synced balance and UTXOs for an account.
    Balance {
        #[arg(long)]
        account: String,
    },
    /// Build, sign, combine, finalize, and inspect BIP-174 (v0) & BIP-370 (v2) PSBTs.
    Psbt {
        #[command(subcommand)]
        action: PsbtCommand,
    },
    /// One-shot standalone send (supports `--all` sweep, `--dry-run`, `--fee-rate auto`, and coin control).
    Send {
        #[arg(long)]
        account: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: Option<String>,
        /// Sweep all spendable non-frozen UTXOs minus exact fee into `--to`.
        #[arg(long, default_value_t = false, conflicts_with = "amount")]
        all: bool,
        /// Build and print PSBT/fee preview without signing, broadcasting, or mutating vault.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Fee rate in sat/vB, or `auto` (default) to query backend estimate.
        #[arg(long)]
        fee_rate: Option<String>,
        #[arg(long, default_value = "bnb")]
        strategy: String,
        #[arg(long, default_value_t = false)]
        no_rbf: bool,
        #[arg(long)]
        memo: Option<String>,
        /// Optional comma-separated list of `txid:vout` outpoints for manual coin control.
        #[arg(long, value_delimiter = ',')]
        utxos: Option<Vec<String>>,
    },
    /// Batch send to multiple recipients (`--to <addr:amount>` repeatable).
    SendMany {
        #[arg(long)]
        account: String,
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// Fee rate in sat/vB, or `auto` (default) to query backend estimate.
        #[arg(long)]
        fee_rate: Option<String>,
        #[arg(long, default_value = "bnb")]
        strategy: String,
        #[arg(long, default_value_t = false)]
        no_rbf: bool,
        #[arg(long)]
        memo: Option<String>,
        /// Build and print PSBT/fee preview without signing, broadcasting, or mutating vault.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Optional comma-separated list of `txid:vout` outpoints for manual coin control.
        #[arg(long, value_delimiter = ',')]
        utxos: Option<Vec<String>>,
    },
    /// One-click BIP-125 RBF fee bump from an existing RBF-enabled PSBT.
    BumpFee {
        #[arg(long)]
        account: String,
        #[arg(long)]
        psbt: Option<String>,
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        /// New higher fee rate in sat/vB, or `auto` to query backend estimate.
        #[arg(long)]
        fee_rate: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        sign: bool,
        #[arg(long, default_value_t = false)]
        broadcast: bool,
    },
    /// Broadcast a signed canonical Bitcoin-wire raw transaction hex.
    Broadcast {
        #[arg(long)]
        tx: String,
    },
    /// Interact with a physical Ledger hardware wallet (USB HID) or Speculos emulator.
    Ledger {
        #[command(subcommand)]
        action: LedgerCommand,
    },
    /// Print Ledger Live / BitcoinJS / Electrum / Sparrow currency specification JSON.
    NetworkParams,
}

#[derive(Subcommand)]
enum VaultCommand {
    /// Re-encrypt `wallet_vault.json` with a new passphrase.
    ChangePassphrase {
        /// New passphrase (or set THE_COIN_WALLET_PASSPHRASE).
        #[arg(long)]
        new_passphrase: Option<String>,
    },
}

#[derive(Subcommand)]
enum UtxoCommand {
    /// List cached UTXOs for an account along with freeze status and BIP-329 labels.
    List {
        #[arg(long)]
        account: String,
    },
    /// Freeze an outpoint (`txid:vout`) so coin selection skips it.
    Freeze {
        #[arg(long)]
        account: String,
        #[arg(long)]
        outpoint: String,
    },
    /// Unfreeze a previously frozen outpoint (`txid:vout`).
    Unfreeze {
        #[arg(long)]
        account: String,
        #[arg(long)]
        outpoint: String,
    },
}

#[derive(Subcommand)]
enum LabelsCommand {
    /// Set or clear a BIP-329 label (`--type tx|addr|pubkey|input|output|xpub`).
    Set {
        #[arg(long = "type")]
        kind: String,
        #[arg(long = "ref")]
        reference: String,
        #[arg(long)]
        label: String,
    },
    /// Export all BIP-329 labels as JSON Lines (to stdout or `--out <path>`).
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import BIP-329 labels from a `.jsonl` file.
    Import {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum AccountCommand {
    New {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "segwit")]
        scheme: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    ImportXpub {
        #[arg(long)]
        name: String,
        #[arg(long)]
        xpub: String,
        #[arg(long, default_value = "segwit")]
        scheme: String,
    },
    ImportPolicy {
        #[arg(long)]
        name: String,
        #[arg(long)]
        template: String,
        #[arg(long, value_delimiter = ',')]
        keys: Vec<String>,
        #[arg(long)]
        hmac: Option<String>,
    },
    ImportWif {
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "segwit")]
        scheme: String,
    },
    List,
    Export {
        #[arg(long)]
        name: String,
    },
    /// Rename an existing account in the vault.
    Rename {
        #[arg(long)]
        name: String,
        #[arg(long)]
        new_name: String,
    },
    /// Permanently delete an account from the vault.
    Delete {
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
enum PsbtCommand {
    Create {
        #[arg(long)]
        account: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: Option<String>,
        /// Sweep all spendable non-frozen UTXOs minus exact fee into `--to`.
        #[arg(long, default_value_t = false, conflicts_with = "amount")]
        all: bool,
        /// Fee rate in sat/vB, or `auto` (default) to query backend estimate.
        #[arg(long)]
        fee_rate: Option<String>,
        #[arg(long, default_value = "bnb")]
        strategy: String,
        #[arg(long, default_value_t = false)]
        no_rbf: bool,
        #[arg(long)]
        memo: Option<String>,
        /// Optional comma-separated `txid:vout` outpoints for manual coin control.
        #[arg(long, value_delimiter = ',')]
        utxos: Option<Vec<String>>,
        /// Write PSBTv0 Base64 to file instead of passing via stdout/args.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Sign {
        #[arg(long)]
        account: String,
        #[arg(long)]
        psbt: Option<String>,
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Combine {
        #[arg(long, value_delimiter = ',')]
        psbts: Vec<String>,
        #[arg(long = "psbt-file")]
        psbt_files: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Finalize {
        #[arg(long)]
        psbt: Option<String>,
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        broadcast: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Decode {
        #[arg(long)]
        psbt: Option<String>,
        #[arg(long)]
        psbt_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum LedgerCommand {
    Info,
    Import {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "segwit")]
        scheme: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[arg(long, default_value_t = true)]
        register: bool,
    },
    Address {
        #[arg(long)]
        account: String,
        #[arg(long, default_value_t = false)]
        change: bool,
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[arg(long, default_value_t = false)]
        display: bool,
    },
    Sign {
        #[arg(long)]
        account: String,
        #[arg(long)]
        psbt: Option<String>,
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        finalize: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn parse_strategy(s: &str) -> Result<PickingStrategy, String> {
    match s.to_ascii_lowercase().as_str() {
        "bnb" | "coinselect" => Ok(PickingStrategy::CoinSelectBnb),
        "deep-first" | "deepfirst" => Ok(PickingStrategy::DeepFirst),
        "merge" => Ok(PickingStrategy::Merge),
        other => Err(format!("unknown picking strategy '{other}' (use bnb, deep-first, or merge)")),
    }
}

fn resolve_fee_rate(spec: Option<&str>, backend: &ChainBackend) -> Result<u64, String> {
    match spec.map(str::trim) {
        None | Some("") => Ok(backend.estimate_fee_sat_per_vb()),
        Some(s) if s.eq_ignore_ascii_case("auto") => Ok(backend.estimate_fee_sat_per_vb()),
        Some(s) => {
            let rate = s.parse::<u64>().map_err(|_| {
                format!("invalid --fee-rate '{s}' (expected positive integer sat/vB or 'auto')")
            })?;
            if rate == 0 {
                return Err("--fee-rate must be at least 1 sat/vB".into());
            }
            Ok(rate)
        }
    }
}

fn resolve_fee_rate_json(val: Option<&Value>, backend: &ChainBackend) -> Result<u64, String> {
    match val {
        None | Some(Value::Null) => Ok(backend.estimate_fee_sat_per_vb()),
        Some(Value::Number(n)) => {
            let rate = n
                .as_u64()
                .ok_or_else(|| "fee_rate must be a positive integer or 'auto'".to_string())?;
            if rate == 0 {
                return Err("fee_rate must be at least 1 sat/vB".into());
            }
            Ok(rate)
        }
        Some(Value::String(s)) => resolve_fee_rate(Some(s), backend),
        Some(_) => Err("fee_rate must be a positive integer or 'auto'".into()),
    }
}

fn load_psbt_arg(psbt: Option<&str>, psbt_file: Option<&Path>) -> Result<BitcoinPsbt, String> {
    match (psbt, psbt_file) {
        (Some(_), Some(_)) => Err("specify either --psbt or --psbt-file, not both".into()),
        (Some(s), None) => parse_psbt_any(s),
        (None, Some(path)) => {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read PSBT file {}: {e}", path.display()))?;
            parse_psbt_any(&raw)
        }
        (None, None) => Err("must provide either --psbt <base64|hex> or --psbt-file <path>".into()),
    }
}

fn write_out_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn parse_recipient_spec(spec: &str) -> Result<(String, u64), String> {
    let (addr, amt_str) = spec
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid --to '{spec}' (expected '<address>:<amount>')"))?;
    let addr_trimmed = addr.trim();
    if addr_trimmed.is_empty() {
        return Err(format!("empty address in --to '{spec}'"));
    }
    let units = parse_coins(amt_str.trim())?;
    Ok((addr_trimmed.to_string(), units))
}

fn parse_ledger_target(spec: &str) -> Result<LedgerTarget, String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("hid") || trimmed.eq_ignore_ascii_case("usb") {
        #[cfg(feature = "hardware-hid")]
        return Ok(LedgerTarget::UsbHid);
        #[cfg(not(feature = "hardware-hid"))]
        return Err(
            "USB HID support requires rebuilding with `--features hardware-hid` (or use `speculos`)"
                .into(),
        );
    }
    let addr_str = trimmed
        .strip_prefix("speculos:")
        .unwrap_or(if trimmed.eq_ignore_ascii_case("speculos") {
            "127.0.0.1:9999"
        } else {
            trimmed
        });
    let addr: SocketAddr = addr_str
        .parse()
        .map_err(|e| format!("invalid Speculos socket addr '{addr_str}': {e}"))?;
    Ok(LedgerTarget::Speculos(addr))
}

fn resolve_backend(cli: &Cli, network: Network, storage: &Storage) -> ChainBackend {
    if cli.offline {
        return ChainBackend::Offline;
    }
    if let Some(ref url) = cli.explorer_url {
        return ChainBackend::ExplorerHttp(url.clone());
    }
    if let Some(ref url) = cli.rpc_url {
        return ChainBackend::JsonRpc(url.clone());
    }
    if let Some(ref peer) = cli.peer {
        return ChainBackend::P2pPeer {
            storage: storage.clone(),
            peer: peer.clone(),
        };
    }
    if storage.chain_exists() {
        return ChainBackend::LocalStorage(storage.clone());
    }
    if network == Network::Mainnet {
        return ChainBackend::ExplorerHttp(DEFAULT_EXPLORER_URL.into());
    }
    ChainBackend::LocalStorage(storage.clone())
}

fn run_cli_command(cli: Cli, cmd: WalletCliCommand) -> Result<(), String> {
    let network = Network::parse(&cli.network)?;
    let wallet_dir = cli.wallet_dir.clone().unwrap_or_else(|| cli.data_dir.clone());
    let storage = Storage::new(&cli.data_dir);
    // Raw transaction/PSBT utilities and device-info/network-parameter queries need
    // no key store. Any command reading or mutating wallet/vault snapshots holds both
    // store directories until the operation completes, before acquiring the chain lock.
    let touches_wallet = !matches!(&cmd,
        WalletCliCommand::NetworkParams | WalletCliCommand::Broadcast { .. }
        | WalletCliCommand::Psbt { action: PsbtCommand::Combine { .. } | PsbtCommand::Finalize { .. } | PsbtCommand::Decode { .. } }
        | WalletCliCommand::Ledger { action: LedgerCommand::Info });
    let _wallet_locks = if touches_wallet {
        let locks = the_coin::wallet_lock::WalletDirectoryLocks::acquire(&[cli.data_dir.as_path(), wallet_dir.as_path()])?;
        ensure_no_interrupted_rotation(&wallet_dir, &storage)?;
        Some(locks)
    } else { None };
    let backend = resolve_backend(&cli, network, &storage);
    // Hold the local database over the entire chain-using CLI operation (including
    // sync, review/sign and durable broadcast). Wallet-only and explicitly remote/
    // air-gapped commands do not seize or create an unrelated chain.
    let uses_chain = matches!(&cmd,
        WalletCliCommand::Sync { .. } | WalletCliCommand::Send { .. }
        | WalletCliCommand::SendMany { .. } | WalletCliCommand::BumpFee { .. }
        | WalletCliCommand::Broadcast { .. }
        | WalletCliCommand::Psbt { action: PsbtCommand::Create { .. } | PsbtCommand::Finalize { broadcast: true, .. } }
    );
    let _database_guard = if uses_chain {
        match &backend {
            ChainBackend::LocalStorage(_) => Some(storage.hold_existing_chain_database(network)
                .map_err(|e| e.to_string())?.ok_or("local chain not initialized; select an initialized data directory or explicit remote backend")?),
            // An explicit P2P backend may initialize its own local chain cache. Hold
            // and reload it before any fetch/adoption/broadcast can mutate that cache.
            ChainBackend::P2pPeer { .. } => Some(storage.load_or_init_exclusive(network).map_err(|e| e.to_string())?.1),
            _ => None,
        }
    } else { None };
    let effective_pass = cli.wallet_passphrase.clone().or_else(env_wallet_passphrase);
    let pass = effective_pass.as_deref();
    let bip39_pass = &cli.bip39_passphrase;

    match cmd {
        WalletCliCommand::Ui => unreachable!(),
        WalletCliCommand::Init { words } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            if vault.master_mnemonic.is_some() {
                return Err("vault already holds a BIP39 mnemonic — pass a fresh --wallet-dir".into());
            }
            let phrase = vault.init_mnemonic(None, words, bip39_pass, network)?;
            vault.save(&wallet_dir, pass)?;
            println!("Initialized standalone BIP39 HD vault ({} words):", words);
            println!("  Mnemonic:    {phrase}");
            println!("  Fingerprint: {}", vault.master_fingerprint.as_deref().unwrap_or("-"));
            println!("  Vault Path:  {}", StandaloneVault::vault_path(&wallet_dir).display());
        }
        WalletCliCommand::Restore { mnemonic } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            let phrase = vault.init_mnemonic(Some(mnemonic), 12, bip39_pass, network)?;
            vault.save(&wallet_dir, pass)?;
            println!("Restored BIP39 HD vault:");
            println!("  Fingerprint: {}", vault.master_fingerprint.as_deref().unwrap_or("-"));
            println!("  Words:       {}", phrase.split_whitespace().count());
        }
        WalletCliCommand::RestoreBackup { file } => {
            let pass = pass.ok_or("provide the backup passphrase via THE_COIN_WALLET_PASSPHRASE or --wallet-passphrase")?;
            let bundle: StudioBackup = serde_json::from_slice(&fs::read(&file).map_err(|e| e.to_string())?)
                .map_err(|e| format!("invalid encrypted Studio backup: {e}"))?;
            restore_studio_backup(&bundle, pass, network, &wallet_dir, &storage)?;
            println!("Restored both encrypted wallet files into fresh destinations; unlock and verify all addresses before use.");
            println!("Standalone BIP39 passphrase and hardware signer recovery secrets are separate and must still be supplied.");
        }
        WalletCliCommand::Encrypt { passphrase } => {
            let passphrase = passphrase
                .or_else(env_new_wallet_passphrase)
                .or_else(env_wallet_passphrase)
                .ok_or_else(|| "provide --passphrase or set THE_COIN_WALLET_PASSPHRASE".to_string())?;
            if passphrase.len() < 8 {
                return Err("passphrase must be at least 8 characters".into());
            }
            let new_passphrase = Zeroizing::new(passphrase);
            rotate_studio_cli(&wallet_dir, &storage, pass, &new_passphrase)?;
            println!("Both Studio key stores encrypted with ChaCha20-Poly1305 + PBKDF2.");
        }
        WalletCliCommand::Vault { action } => match action {
            VaultCommand::ChangePassphrase { new_passphrase } => {
                let new_passphrase = new_passphrase
                    .or_else(env_new_wallet_passphrase)
                    .or_else(env_wallet_passphrase)
                    .ok_or_else(|| "provide --new-passphrase or set THE_COIN_WALLET_PASSPHRASE".to_string())?;
                if new_passphrase.len() < 8 {
                    return Err("new passphrase must be at least 8 characters".into());
                }
                let new_passphrase = Zeroizing::new(new_passphrase);
                rotate_studio_cli(&wallet_dir, &storage, pass, &new_passphrase)?;
                println!("Both Studio key stores updated and encrypted with the new passphrase.");
            }
        },
        WalletCliCommand::Utxo { action } => match action {
            UtxoCommand::List { account } => {
                let vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account(&account)?;
                if acct.utxo_cache.is_empty() {
                    println!("No cached UTXOs for account '{}'.", acct.name);
                } else {
                    for u in &acct.utxo_cache {
                        let op = WalletAccount::outpoint_key(&u.txid, u.vout);
                        let frozen = acct.is_outpoint_frozen(&u.txid, u.vout);
                        if !u.availability_known {
                            println!("  - {}:{} availability unverified; excluded until sync", u.txid, u.vout);
                            continue;
                        }
                        let label = vault
                            .labels
                            .get(&format!("output:{op}"))
                            .map(|s| format!(" | label=\"{s}\""))
                            .unwrap_or_default();
                        println!(
                            "{} | {} | h={} | spendable={} | frozen={} | {}{}",
                            op,
                            format_coins(u.value),
                            u.height,
                            u.spendable,
                            frozen,
                            u.address,
                            label
                        );
                    }
                }
            }
            UtxoCommand::Freeze { account, outpoint } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account_mut(&account)?;
                let added = acct.freeze_outpoint(&outpoint)?;
                vault.save(&wallet_dir, pass)?;
                if added {
                    println!("Froze outpoint {} on account '{}'.", outpoint.trim(), account);
                } else {
                    println!("Outpoint {} was already frozen on account '{}'.", outpoint.trim(), account);
                }
            }
            UtxoCommand::Unfreeze { account, outpoint } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account_mut(&account)?;
                let removed = acct.unfreeze_outpoint(&outpoint)?;
                vault.save(&wallet_dir, pass)?;
                if removed {
                    println!("Unfroze outpoint {} on account '{}'.", outpoint.trim(), account);
                } else {
                    println!("Outpoint {} was not frozen on account '{}'.", outpoint.trim(), account);
                }
            }
        },
        WalletCliCommand::Labels { action } => match action {
            LabelsCommand::Set {
                kind,
                reference,
                label,
            } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                vault.set_label(&kind, &reference, &label)?;
                vault.save(&wallet_dir, pass)?;
                if label.trim().is_empty() {
                    println!("Cleared BIP-329 label for {}:{}.", kind.trim(), reference.trim());
                } else {
                    println!(
                        "Set BIP-329 label for {}:{} => \"{}\".",
                        kind.trim(),
                        reference.trim(),
                        label.trim()
                    );
                }
            }
            LabelsCommand::Export { out } => {
                let vault = StandaloneVault::load(&wallet_dir, pass)?;
                let jsonl = vault.export_bip329_jsonl();
                if let Some(out_path) = out {
                    write_out_file(&out_path, &jsonl)?;
                    println!(
                        "Exported {} BIP-329 label(s) to {}.",
                        vault.labels.len(),
                        out_path.display()
                    );
                } else {
                    println!("{jsonl}");
                }
            }
            LabelsCommand::Import { file } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let raw = fs::read_to_string(&file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let count = vault.import_bip329_jsonl(&raw)?;
                vault.save(&wallet_dir, pass)?;
                println!(
                    "Imported {} BIP-329 label record(s) from {} (total={}).",
                    count,
                    file.display(),
                    vault.labels.len()
                );
            }
        },
        WalletCliCommand::Account { action } => match action {
            AccountCommand::New { name, scheme, index } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let sch = AccountScheme::parse(&scheme)?;
                let acct = vault.create_hd_account(&name, sch, index, bip39_pass, network)?;
                let addr0 = acct.derive_address(false, 0)?;
                vault.save(&wallet_dir, pass)?;
                println!("Created HD account '{}':", acct.name);
                println!("  Scheme:     {:?}", acct.scheme);
                println!("  Path:       {}", acct.derivation_path.as_deref().unwrap_or("-"));
                println!("  Xpub:       {}", acct.xpub.as_deref().unwrap_or("-"));
                println!("  Policy:     {}", acct.policy_template);
                println!("  Descriptor: {}", acct.multipath_descriptor());
                println!("  Address #0: {}", addr0.address);
            }
            AccountCommand::ImportXpub { name, xpub, scheme } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let sch = AccountScheme::parse(&scheme)?;
                let acct = vault.import_watch_only_xpub(&name, &xpub, sch, network)?;
                let addr0 = acct.derive_address(false, 0)?;
                vault.save(&wallet_dir, pass)?;
                println!("Imported watch-only account '{}':", acct.name);
                println!("  Descriptor: {}", acct.multipath_descriptor());
                println!("  Address #0: {}", addr0.address);
            }
            AccountCommand::ImportPolicy {
                name,
                template,
                keys,
                hmac,
            } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.import_policy_account(
                    &name,
                    &template,
                    keys,
                    KeystoreKind::WatchOnly,
                    hmac,
                    network,
                )?;
                let addr0 = acct.derive_address(false, 0)?;
                vault.save(&wallet_dir, pass)?;
                println!("Imported BIP-388 WalletPolicy account '{}':", acct.name);
                println!("  Descriptor: {}", acct.multipath_descriptor());
                println!("  Address #0: {}", addr0.address);
            }
            AccountCommand::ImportWif { name, key, scheme } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let sch = AccountScheme::parse(&scheme)?;
                let acct = vault.import_wif_or_hex(&name, &key, sch, network)?;
                let addr0 = acct.derive_address(false, 0)?;
                vault.save(&wallet_dir, pass)?;
                println!("Imported standalone WIF/Hex key account '{}':", acct.name);
                println!("  Address: {}", addr0.address);
            }
            AccountCommand::List => {
                let vault = StandaloneVault::load(&wallet_dir, pass)?;
                if vault.accounts.is_empty() {
                    println!("No accounts in standalone vault.");
                } else {
                    for acct in vault.accounts.values() {
                        let bal = acct.cached_balance();
                        println!(
                            "[{}] {:?} / {:?} | path={} | recv={} chg={} | cached={}",
                            acct.name,
                            acct.keystore,
                            acct.scheme,
                            acct.derivation_path.as_deref().unwrap_or("-"),
                            acct.next_receive_index,
                            acct.next_change_index,
                            bal.confirmed_formatted
                        );
                    }
                }
            }
            AccountCommand::Export { name } => {
                let vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account(&name)?;
                let wif = acct
                    .imported_privkey_hex
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(|arr| encode_wif(&arr, acct.network));
                let out = json!({
                    "name": acct.name,
                    "scheme": acct.scheme,
                    "keystore": acct.keystore,
                    "network": acct.network,
                    "fingerprint": acct.fingerprint,
                    "derivation_path": acct.derivation_path,
                    "xpub": acct.xpub,
                    "bip388_template": acct.policy_template,
                    "bip388_keys": acct.policy_keys,
                    "multipath_descriptor": acct.multipath_descriptor(),
                    "ledger_hmac": acct.ledger_hmac_hex,
                    "wif": wif,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            }
            AccountCommand::Rename { name, new_name } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                vault.rename_account(&name, &new_name)?;
                vault.save(&wallet_dir, pass)?;
                println!("Renamed account '{}' -> '{}'.", name, new_name.trim());
            }
            AccountCommand::Delete { name } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let removed = vault.delete_account(&name)?;
                vault.save(&wallet_dir, pass)?;
                println!("Deleted account '{}' ({:?}).", removed.name, removed.scheme);
            }
        },
        WalletCliCommand::Address {
            account,
            change,
            index,
        } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            let acct = vault.resolve_account_mut(&account)?;
            let idx = index.unwrap_or(if change {
                acct.next_change_index
            } else {
                acct.next_receive_index
            });
            let derived = acct.derive_address(change, idx)?;
            if index.is_none() && acct.keystore != KeystoreKind::ImportedWif {
                if change {
                    acct.next_change_index = idx + 1;
                } else {
                    acct.next_receive_index = idx + 1;
                }
                vault.save(&wallet_dir, pass)?;
            }
            println!("Account: {}", account);
            println!("Path:    {}", derived.full_path.as_deref().unwrap_or("single-key"));
            println!("Address: {}", derived.address);
        }
        WalletCliCommand::Sync { account, gap } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            if matches!(backend, ChainBackend::JsonRpc(_)) {
                eprintln!("RPC sync searches unspent outputs over a bounded derivation range; it cannot establish spent-only address history. Use the Explorer or a full-node backend for historical recovery.");
            }
            let names: Vec<String> = match account {
                Some(n) => vec![n],
                None => vault.accounts.keys().cloned().collect(),
            };
            for name in names {
                let acct = vault.resolve_account_mut(&name)?;
                let bal = sync_account(acct, &backend, gap)?;
                println!(
                    "[{}] synced to #{} | confirmed={} | spendable={} | UTXOs={}",
                    bal.account,
                    bal.synced_height,
                    bal.confirmed_formatted,
                    bal.spendable_formatted,
                    bal.utxo_count
                );
                if !bal.availability_complete {
                    eprintln!("Some outputs have unverified availability and are excluded. Upgrade explorer or wait for pending spends to confirm, then sync again.");
                }
            }
            vault.save(&wallet_dir, pass)?;
        }
        WalletCliCommand::Balance { account } => {
            let vault = StandaloneVault::load(&wallet_dir, pass)?;
            let acct = vault.resolve_account(&account)?;
            let bal = acct.cached_balance();
            println!("Account:   {}", bal.account);
            println!("Confirmed: {}", bal.confirmed_formatted);
            println!("Verified spendable: {}", bal.spendable_formatted);
            if !bal.availability_complete {
                println!("Some cached outputs have unverified availability; sync with an updated explorer before use.");
            }
            println!("Known immature: {}", bal.immature_formatted);
            println!("UTXOs:     {} (synced height #{})", bal.utxo_count, bal.synced_height);
            for u in &acct.utxo_cache {
                println!(
                    "  - {}:{} => {} ({}, idx={}/{})",
                    &u.txid[..16.min(u.txid.len())],
                    u.vout,
                    format_coins(u.value),
                    u.address,
                    if u.is_change { 1 } else { 0 },
                    u.index
                );
            }
        }
        WalletCliCommand::Psbt { action } => match action {
            PsbtCommand::Create {
                account,
                to,
                amount,
                all,
                fee_rate,
                strategy,
                no_rbf,
                memo,
                utxos,
                out,
            } => {
                let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account_mut(&account)?;
                if !cli.offline {
                    sync_account(acct, &backend, DEFAULT_GAP_LIMIT)?;
                }
                let amount_units = if all {
                    0
                } else {
                    let amt_str = amount
                        .as_deref()
                        .ok_or_else(|| "--amount is required unless --all is specified".to_string())?;
                    parse_coins(amt_str)?
                };
                let rate = resolve_fee_rate(fee_rate.as_deref(), &backend)?;
                let strat = parse_strategy(&strategy)?;
                let recipients = [(to, amount_units)];
                let (psbt, fee, change_used) = create_batch_psbt_for_account_mut(
                    acct,
                    &recipients,
                    all,
                    rate,
                    !no_rbf,
                    0,
                    memo.map(|m| m.into_bytes()),
                    strat,
                    utxos.as_deref(),
                )?;
                if change_used || !cli.offline {
                    vault.save(&wallet_dir, pass)?;
                }
                let v0_b64 = psbt.to_string();
                if let Some(ref out_path) = out {
                    write_out_file(out_path, &v0_b64)?;
                }
                let v2 = PsbtV2::from_bitcoin_psbt(&psbt).map_err(|e| e.to_string())?;
                let v2_b64 = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    v2.serialize(),
                );
                println!("{}", serde_json::to_string_pretty(&json!({
                    "fee_rate_sat_per_vb": rate,
                    "fee_units": fee,
                    "fee_formatted": format_coins(fee),
                    "out_file": out.as_ref().map(|p| p.display().to_string()),
                    "psbt_v0_base64": v0_b64,
                    "psbt_v2_base64": v2_b64,
                })).unwrap());
            }
            PsbtCommand::Sign {
                account,
                psbt,
                psbt_file,
                out,
            } => {
                let vault = StandaloneVault::load(&wallet_dir, pass)?;
                let acct = vault.resolve_account(&account)?;
                let mut parsed = load_psbt_arg(psbt.as_deref(), psbt_file.as_deref())?;
                let sigs = sign_psbt_for_account(&mut parsed, acct, &vault, bip39_pass)?;
                let v0_b64 = parsed.to_string();
                if let Some(ref out_path) = out {
                    write_out_file(out_path, &v0_b64)?;
                }
                println!("{}", serde_json::to_string_pretty(&json!({
                    "signatures_added": sigs,
                    "out_file": out.as_ref().map(|p| p.display().to_string()),
                    "psbt_v0_base64": v0_b64,
                })).unwrap());
            }
            PsbtCommand::Combine {
                psbts,
                psbt_files,
                out,
            } => {
                let mut parsed = Vec::with_capacity(psbts.len() + psbt_files.len());
                for p in &psbts {
                    parsed.push(parse_psbt_any(p)?);
                }
                for f in &psbt_files {
                    let raw = fs::read_to_string(f)
                        .map_err(|e| format!("failed to read PSBT file {}: {e}", f.display()))?;
                    parsed.push(parse_psbt_any(&raw)?);
                }
                if parsed.is_empty() {
                    return Err("provide at least one --psbts or --psbt-file".into());
                }
                let combined = combine_psbts(&parsed)?;
                let combined_str = combined.to_string();
                if let Some(ref out_path) = out {
                    write_out_file(out_path, &combined_str)?;
                }
                println!("{combined_str}");
            }
            PsbtCommand::Finalize {
                psbt,
                psbt_file,
                broadcast,
                out,
            } => {
                let mut parsed = load_psbt_arg(psbt.as_deref(), psbt_file.as_deref())?;
                let btc_tx = finalize_psbt(&mut parsed)?;
                let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
                let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).map_err(|e| e.to_string())?;
                let txid = coin_tx.txid_hex();
                if let Some(ref out_path) = out {
                    write_out_file(out_path, &raw_hex)?;
                }
                let broadcast_res = if broadcast {
                    Some(backend.broadcast_raw_hex(&raw_hex, network)?)
                } else {
                    None
                };
                println!("{}", serde_json::to_string_pretty(&json!({
                    "txid": txid,
                    "raw_hex": raw_hex,
                    "out_file": out.as_ref().map(|p| p.display().to_string()),
                    "broadcast": broadcast_res,
                })).unwrap());
            }
            PsbtCommand::Decode { psbt, psbt_file } => {
                let parsed = load_psbt_arg(psbt.as_deref(), psbt_file.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&decode_psbt_json(&parsed, network)).unwrap());
            }
        },
        WalletCliCommand::Send {
            account,
            to,
            amount,
            all,
            dry_run,
            fee_rate,
            strategy,
            no_rbf,
            memo,
            utxos,
        } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            let acct = vault.resolve_account_mut(&account)?;
            if !cli.offline {
                let _ = sync_account(acct, &backend, DEFAULT_GAP_LIMIT)?;
            }
            let amount_units = if all {
                0
            } else {
                let amt_str = amount
                    .as_deref()
                    .ok_or_else(|| "--amount is required unless --all is specified".to_string())?;
                parse_coins(amt_str)?
            };
            let rate = resolve_fee_rate(fee_rate.as_deref(), &backend)?;
            let strat = parse_strategy(&strategy)?;
            let recipients = [(to, amount_units)];
            if dry_run {
                let (psbt, fee) = create_batch_psbt_for_account(
                    acct,
                    &recipients,
                    all,
                    rate,
                    !no_rbf,
                    0,
                    memo.map(|m| m.into_bytes()),
                    strat,
                    utxos.as_deref(),
                )?;
                let mut info = decode_psbt_json(&psbt, network);
                if let Some(obj) = info.as_object_mut() {
                    obj.insert("dry_run".into(), json!(true));
                    obj.insert("sweep_all".into(), json!(all));
                    obj.insert("fee_rate_sat_per_vb".into(), json!(rate));
                    obj.insert("fee_formatted".into(), json!(format_coins(fee)));
                }
                println!("{}", serde_json::to_string_pretty(&info).unwrap());
                return Ok(());
            }
            let (mut psbt, fee, _change_used) = create_batch_psbt_for_account_mut(
                acct,
                &recipients,
                all,
                rate,
                !no_rbf,
                0,
                memo.map(|m| m.into_bytes()),
                strat,
                utxos.as_deref(),
            )?;
            let acct_clone = acct.clone();
            sign_psbt_for_account(&mut psbt, &acct_clone, &vault, bip39_pass)?;
            let btc_tx = finalize_psbt(&mut psbt)?;
            let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
            let res = backend.broadcast_raw_hex(&raw_hex, network)?;
            vault.save(&wallet_dir, pass)?;
            println!("Signed and submitted to configured backend (not confirmed):");
            println!("  TXID:     {}", res);
            println!("  Fee Rate: {} sat/vB", rate);
            println!("  Fee:      {}", format_coins(fee));
        }
        WalletCliCommand::SendMany {
            account,
            to,
            fee_rate,
            strategy,
            no_rbf,
            memo,
            dry_run,
            utxos,
        } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            let acct = vault.resolve_account_mut(&account)?;
            if !cli.offline {
                let _ = sync_account(acct, &backend, DEFAULT_GAP_LIMIT)?;
            }
            let mut recipients = Vec::with_capacity(to.len());
            for spec in &to {
                recipients.push(parse_recipient_spec(spec)?);
            }
            let rate = resolve_fee_rate(fee_rate.as_deref(), &backend)?;
            let strat = parse_strategy(&strategy)?;
            if dry_run {
                let (psbt, fee) = create_batch_psbt_for_account(
                    acct,
                    &recipients,
                    false,
                    rate,
                    !no_rbf,
                    0,
                    memo.map(|m| m.into_bytes()),
                    strat,
                    utxos.as_deref(),
                )?;
                let mut info = decode_psbt_json(&psbt, network);
                if let Some(obj) = info.as_object_mut() {
                    obj.insert("dry_run".into(), json!(true));
                    obj.insert("fee_rate_sat_per_vb".into(), json!(rate));
                    obj.insert("fee_formatted".into(), json!(format_coins(fee)));
                }
                println!("{}", serde_json::to_string_pretty(&info).unwrap());
                return Ok(());
            }
            let (mut psbt, fee, _change_used) = create_batch_psbt_for_account_mut(
                acct,
                &recipients,
                false,
                rate,
                !no_rbf,
                0,
                memo.map(|m| m.into_bytes()),
                strat,
                utxos.as_deref(),
            )?;
            let acct_clone = acct.clone();
            sign_psbt_for_account(&mut psbt, &acct_clone, &vault, bip39_pass)?;
            let btc_tx = finalize_psbt(&mut psbt)?;
            let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
            let res = backend.broadcast_raw_hex(&raw_hex, network)?;
            vault.save(&wallet_dir, pass)?;
            println!("Signed and submitted batch send ({} recipients; not confirmed):", recipients.len());
            println!("  TXID:     {}", res);
            println!("  Fee Rate: {} sat/vB", rate);
            println!("  Fee:      {}", format_coins(fee));
        }
        WalletCliCommand::BumpFee {
            account,
            psbt,
            psbt_file,
            fee_rate,
            out,
            sign,
            broadcast,
        } => {
            let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
            let orig_psbt = load_psbt_arg(psbt.as_deref(), psbt_file.as_deref())?;
            let rate = resolve_fee_rate(fee_rate.as_deref(), &backend)?;
            let acct = vault.resolve_account_mut(&account)?;
            let (mut bumped, new_fee, change_used) =
                create_rbf_bump_psbt_mut(acct, &orig_psbt, rate)?;
            let acct_clone = acct.clone();
            let sigs = if sign || broadcast {
                Some(sign_psbt_for_account(&mut bumped, &acct_clone, &vault, bip39_pass)?)
            } else {
                None
            };
            let v0_b64 = bumped.to_string();
            if let Some(ref out_path) = out {
                write_out_file(out_path, &v0_b64)?;
            }
            let (raw_hex, txid, broadcast_res) = if broadcast {
                let btc_tx = finalize_psbt(&mut bumped)?;
                let hex_str = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
                let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).map_err(|e| e.to_string())?;
                let bres = backend.broadcast_raw_hex(&hex_str, network)?;
                (Some(hex_str), Some(coin_tx.txid_hex()), Some(bres))
            } else {
                (None, None, None)
            };
            if change_used {
                vault.save(&wallet_dir, pass)?;
            }
            println!("{}", serde_json::to_string_pretty(&json!({
                "fee_rate_sat_per_vb": rate,
                "fee_units": new_fee,
                "fee_formatted": format_coins(new_fee),
                "signatures_added": sigs,
                "txid": txid,
                "raw_hex": raw_hex,
                "broadcast": broadcast_res,
                "out_file": out.as_ref().map(|p| p.display().to_string()),
                "psbt_v0_base64": v0_b64,
            })).unwrap());
        }
        WalletCliCommand::Broadcast { tx } => {
            let res = backend.broadcast_raw_hex(&tx, network)?;
            println!("Submitted to configured backend (not confirmed): {res}");
        }
        WalletCliCommand::Ledger { action } => {
            let target = parse_ledger_target(&cli.ledger)?;
            match action {
                LedgerCommand::Info => {
                    let info = ledger_device_info(&target)?;
                    println!("{}", serde_json::to_string_pretty(&info).unwrap());
                }
                LedgerCommand::Import {
                    name,
                    scheme,
                    index,
                    register,
                } => {
                    let mut vault = StandaloneVault::load(&wallet_dir, pass)?;
                    let sch = AccountScheme::parse(&scheme)?;
                    let acct = ledger_import_hd_account(
                        &mut vault,
                        &name,
                        sch,
                        index,
                        network,
                        &target,
                        register,
                    )?;
                    let addr0 = acct.derive_address(false, 0)?;
                    vault.save(&wallet_dir, pass)?;
                    println!("Imported Ledger hardware account '{}':", acct.name);
                    println!("  Fingerprint: {}", acct.fingerprint.as_deref().unwrap_or("-"));
                    println!("  Descriptor:  {}", acct.multipath_descriptor());
                    println!("  HMAC:        {}", acct.ledger_hmac_hex.as_deref().unwrap_or("(standard)"));
                    println!("  Address #0:  {}", addr0.address);
                }
                LedgerCommand::Address {
                    account,
                    change,
                    index,
                    display,
                } => {
                    let vault = StandaloneVault::load(&wallet_dir, pass)?;
                    let acct = vault.resolve_account(&account)?;
                    let policy = acct.to_ledger_policy()?;
                    let hmac = acct.ledger_hmac_bytes()?;
                    let btc_addr = match &target {
                        LedgerTarget::Speculos(addr) => {
                            let client = ledger_bitcoin_client::client::BitcoinClient::new(
                                the_coin::ledger::transport::SpeculosTransport::new(*addr),
                            );
                            client
                                .get_wallet_address(&policy, hmac.as_ref(), change, index, display)
                                .map_err(|e| e.to_string())?
                        }
                        #[cfg(feature = "hardware-hid")]
                        LedgerTarget::UsbHid => {
                            let tr = the_coin::ledger::transport::HardwareHidTransport::open()?;
                            let client = ledger_bitcoin_client::client::BitcoinClient::new(tr);
                            client
                                .get_wallet_address(&policy, hmac.as_ref(), change, index, display)
                                .map_err(|e| e.to_string())?
                        }
                    };
                    let coin_addr =
                        the_coin::ledger::networks::convert_bitcoin_address_to_coin(&btc_addr, network)?;
                    println!("Ledger-verified Address: {coin_addr}");
                }
                LedgerCommand::Sign {
                    account,
                    psbt,
                    psbt_file,
                    finalize,
                    out,
                } => {
                    let vault = StandaloneVault::load(&wallet_dir, pass)?;
                    let acct = vault.resolve_account(&account)?;
                    let mut parsed = load_psbt_arg(psbt.as_deref(), psbt_file.as_deref())?;
                    let count = ledger_sign_psbt(&mut parsed, acct, &target)?;
                    let v0_b64 = parsed.to_string();
                    if let Some(ref out_path) = out {
                        write_out_file(out_path, &v0_b64)?;
                    }
                    if finalize {
                        let btc_tx = finalize_psbt(&mut parsed)?;
                        let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
                        println!("{}", serde_json::to_string_pretty(&json!({
                            "signatures_added": count,
                            "raw_hex": raw_hex,
                            "out_file": out.as_ref().map(|p| p.display().to_string()),
                            "psbt_v0_base64": v0_b64,
                        })).unwrap());
                    } else {
                        println!("{}", serde_json::to_string_pretty(&json!({
                            "signatures_added": count,
                            "out_file": out.as_ref().map(|p| p.display().to_string()),
                            "psbt_v0_base64": v0_b64,
                        })).unwrap());
                    }
                }
            }
        }
        WalletCliCommand::NetworkParams => {
            println!("{}", serde_json::to_string_pretty(&currency_spec_json(network)).unwrap());
        }
    }
    Ok(())
}

struct MinerState {
    running: Arc<AtomicBool>,
    session_id: Arc<AtomicU64>,
    current_stop_flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    threads: Arc<AtomicU64>,
    hashes_total: Arc<AtomicU64>,
    hashrate_hps: Arc<AtomicU64>,
    blocks_found: Arc<AtomicU64>,
    payout_address: Arc<Mutex<String>>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl MinerState {
    fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            session_id: Arc::new(AtomicU64::new(0)),
            current_stop_flag: Arc::new(Mutex::new(None)),
            threads: Arc::new(AtomicU64::new(4)),
            hashes_total: Arc::new(AtomicU64::new(0)),
            hashrate_hps: Arc::new(AtomicU64::new(0)),
            blocks_found: Arc::new(AtomicU64::new(0)),
            payout_address: Arc::new(Mutex::new(String::new())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(120))),
        }
    }

    fn log(&self, msg: impl Into<String>) {
        let mut logs = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        if logs.len() >= 100 {
            logs.pop_front();
        }
        logs.push_back(msg.into());
    }

    /// Atomically start a new mining session with a monotonic `session_id` and dedicated `stop_flag`.
    /// Returns `None` if a session is already marked running.
    fn start_session(&self) -> Option<(u64, Arc<AtomicBool>)> {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if self.running.load(Ordering::SeqCst) {
            return None;
        }
        let sid = self.session_id.fetch_add(1, Ordering::SeqCst) + 1;
        let stop_flag = Arc::new(AtomicBool::new(false));
        *guard = Some(Arc::clone(&stop_flag));
        self.running.store(true, Ordering::SeqCst);
        Some((sid, stop_flag))
    }

    /// Cancel only the currently active mining session (if any).
    fn stop_session(&self) {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = guard.take() {
            flag.store(true, Ordering::SeqCst);
        }
        self.running.store(false, Ordering::SeqCst);
        self.hashrate_hps.store(0, Ordering::Relaxed);
    }

    /// Called when a mining loop exits. Clears `running` ONLY if no newer session has started.
    fn finish_session(&self, sid: u64) {
        let mut guard = self.current_stop_flag.lock().unwrap_or_else(|e| e.into_inner());
        if self.session_id.load(Ordering::SeqCst) == sid {
            *guard = None;
            self.running.store(false, Ordering::SeqCst);
            self.hashrate_hps.store(0, Ordering::Relaxed);
        }
    }
}

struct BalanceSnapshotCache {
    chain_revision: u64,
    wallets_revision: u64,
    unlocked: bool,
    height: u64,
    difficulty: f64,
    best_hash: String,
    mempool_count: usize,
    hd_enabled: bool,
    wallets_json: Vec<Value>,
    portfolio_json: Value,
}

struct AppContext {
    // Keep ownership even while a final request or miner worker retains this context.
    _wallet_locks: the_coin::wallet_lock::WalletDirectoryLocks,
    _database_guard: Option<Arc<redb::Database>>,
    network: Network,
    storage: Storage,
    wallet_dir: PathBuf,
    explorer_url: Option<String>,
    rpc_url: Option<String>,
    offline: bool,
    local_chain_enabled: bool,
    peer: Option<String>,
    auth_token: String,
    bootstrap_ticket: BootstrapTicket,
    passphrase: Mutex<Option<String>>,
    bip39_passphrase: Mutex<String>,
    unlock_backoff: Mutex<(u32, Option<Instant>)>,
    vault_lock: Mutex<()>,
    wallets_lock: Mutex<()>,
    chain_lock: Mutex<()>,
    cached_vault: Mutex<Option<StandaloneVault>>,
    cached_wallets: Mutex<Option<WalletStore>>,
    chain_revision: AtomicU64,
    wallets_revision: AtomicU64,
    balance_cache: Mutex<Option<BalanceSnapshotCache>>,
    miner: MinerState,
    shutdown: Arc<AtomicBool>,
    last_ui_activity_ms: Arc<AtomicU64>,
    closing_since_ms: Arc<AtomicU64>,
}

impl AppContext {
    fn backend(&self) -> ChainBackend {
        if self.offline {
            ChainBackend::Offline
        } else if let Some(ref url) = self.explorer_url {
            ChainBackend::ExplorerHttp(url.clone())
        } else if let Some(ref url) = self.rpc_url {
            ChainBackend::JsonRpc(url.clone())
        } else if let Some(ref peer) = self.peer {
            ChainBackend::P2pPeer {
                storage: self.storage.clone(),
                peer: peer.clone(),
            }
        } else {
            ChainBackend::LocalStorage(self.storage.clone())
        }
    }

    fn invalidate_chain_cache(&self) {
        self.chain_revision.fetch_add(1, Ordering::AcqRel);
        *self.balance_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn invalidate_wallets_cache(&self) {
        self.wallets_revision.fetch_add(1, Ordering::AcqRel);
        *self.balance_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn load_vault_locked(
        &self,
        _vlock: &std::sync::MutexGuard<'_, ()>,
    ) -> Result<StandaloneVault, String> {
        ensure_no_interrupted_rotation(&self.wallet_dir, &self.storage)?;
        if let Some(ref cached) = *self.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(cached.clone());
        }
        let pass = self.passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let vault = StandaloneVault::load(&self.wallet_dir, pass.as_deref())?;
        *self.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) = Some(vault.clone());
        Ok(vault)
    }

    fn save_vault_locked(
        &self,
        _vlock: &std::sync::MutexGuard<'_, ()>,
        vault: &StandaloneVault,
    ) -> Result<(), String> {
        let pass = self.passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        vault.save(&self.wallet_dir, pass.as_deref())?;
        *self.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) = Some(vault.clone());
        Ok(())
    }

    fn refresh_psbt_account_locked(&self, lock: &std::sync::MutexGuard<'_, ()>, vault: &mut StandaloneVault, name: &str, backend: &ChainBackend) -> Result<(), String> {
        if !self.offline {
            sync_account(vault.resolve_account_mut(name)?, backend, DEFAULT_GAP_LIMIT)?;
            self.save_vault_locked(lock, vault)?;
        }
        Ok(())
    }

    fn get_unlocked_vault(&self) -> Result<StandaloneVault, String> {
        let vlock = self.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_vault_locked(&vlock)
    }

    fn load_wallets_locked(
        &self,
        _wlock: &std::sync::MutexGuard<'_, ()>,
    ) -> Result<WalletStore, String> {
        ensure_no_interrupted_rotation(&self.wallet_dir, &self.storage)?;
        if let Some(ref cached) = *self.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(cached.clone());
        }
        let pass = self.passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let store = self
            .storage
            .load_wallets(pass.as_deref())
            .map_err(|e| e.to_string())?;
        *self.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = Some(store.clone());
        Ok(store)
    }

    fn save_wallets_locked(
        &self,
        _wlock: &std::sync::MutexGuard<'_, ()>,
        store: &WalletStore,
    ) -> Result<(), String> {
        let pass = self.passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.storage
            .save_wallets(store, pass.as_deref())
            .map_err(|e| e.to_string())?;
        *self.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = Some(store.clone());
        self.invalidate_wallets_cache();
        Ok(())
    }

    fn get_unlocked_wallets(&self) -> Result<WalletStore, String> {
        let wlock = self.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_wallets_locked(&wlock)
    }
}

#[derive(Deserialize)]
struct BootstrapReq {
    boot: String,
}

const STUDIO_BACKUP_FORMAT: &str = "the-coin-studio-encrypted-backup-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedWalletFile {
    format: String,
    blob: EncryptedBlob,
}

impl EncryptedWalletFile {
    fn read(path: &Path) -> Result<Self, String> {
        let bytes = Zeroizing::new(fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?);
        let file: Self = serde_json::from_slice(&bytes)
            .map_err(|_| format!("{} is not an encrypted wallet file", path.display()))?;
        if file.format != "encrypted" {
            return Err(format!("{} is not encrypted", path.display()));
        }
        Ok(file)
    }

    fn decrypt<T: serde::de::DeserializeOwned>(&self, passphrase: &str) -> Result<T, String> {
        if self.format != "encrypted" {
            return Err("backup contains an unencrypted wallet file".into());
        }
        let bytes = decrypt_with_passphrase_zeroizing(&self.blob, passphrase).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|_| "invalid decrypted wallet file".into())
    }

    fn write_new(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
        if let Err(e) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(format!("write {}: {e}", path.display()));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StudioBackup {
    format: String,
    network: Network,
    version: String,
    wallet_vault: EncryptedWalletFile,
    wallets: EncryptedWalletFile,
    recovery_note: String,
    // Authenticating the pair prevents accidental or unauthenticated cross-backup mixing.
    pair_manifest: EncryptedBlob,
}

fn backup_pair_digest(network: Network, version: &str, vault: &EncryptedWalletFile, wallets: &EncryptedWalletFile) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(&(STUDIO_BACKUP_FORMAT, network, version, vault, wallets))
        .map_err(|e| e.to_string())?;
    Ok(sha256d(&encoded))
}

fn validate_studio_backup(bundle: &StudioBackup, passphrase: &str, network: Network) -> Result<(), String> {
    if bundle.format != STUDIO_BACKUP_FORMAT || bundle.network != network {
        return Err("backup format or network does not match".into());
    }
    let expected = backup_pair_digest(bundle.network, &bundle.version, &bundle.wallet_vault, &bundle.wallets)?;
    let actual = decrypt_with_passphrase_zeroizing(&bundle.pair_manifest, passphrase).map_err(|e| e.to_string())?;
    if actual.as_slice() != expected.as_slice() {
        return Err("backup files do not match the authenticated pair manifest".into());
    }
    let vault: StandaloneVault = bundle.wallet_vault.decrypt(passphrase)?;
    let store: WalletStore = bundle.wallets.decrypt(passphrase)?;
    if vault.accounts.values().any(|a| a.network != network)
        || store.wallets.values().any(|w| !is_valid_address(&w.address, network))
    {
        return Err("backup contains accounts or keys for another network".into());
    }
    Ok(())
}

fn export_studio_backup(wallet_dir: &Path, storage: &Storage, passphrase: &str, network: Network) -> Result<StudioBackup, String> {
    let wallet_vault = EncryptedWalletFile::read(&StandaloneVault::vault_path(wallet_dir))?;
    let wallets = EncryptedWalletFile::read(&storage.data_dir().join("wallets.json"))?;
    let version = env!("CARGO_PKG_VERSION");
    let pair_digest = backup_pair_digest(network, version, &wallet_vault, &wallets)?;
    let pair_manifest = encrypt_with_passphrase(&pair_digest, passphrase).map_err(|e| e.to_string())?;
    let bundle = StudioBackup {
        format: STUDIO_BACKUP_FORMAT.into(),
        network,
        version: version.into(),
        wallet_vault,
        wallets,
        pair_manifest,
        recovery_note: "Both encrypted on-disk key stores are included. Keep the vault passphrase, any standalone BIP39 passphrase, and hardware signer recovery secrets separately. Restore with the-coin-wallet --network <network> --offline --data-dir <fresh-dir> restore-backup --file <backup.json> and supply THE_COIN_WALLET_PASSPHRASE locally. If restoration is interrupted, leave the original backup intact and start again in another fresh directory.".into(),
    };
    validate_studio_backup(&bundle, passphrase, network)?;
    Ok(bundle)
}

fn restore_studio_backup(bundle: &StudioBackup, passphrase: &str, network: Network, wallet_dir: &Path, storage: &Storage) -> Result<(), String> {
    let vault_path = StandaloneVault::vault_path(wallet_dir);
    let wallets_path = storage.data_dir().join("wallets.json");
    if vault_path.exists() || wallets_path.exists() {
        return Err("wallet files already exist; choose unused wallet and data directories".into());
    }
    validate_studio_backup(bundle, passphrase, network)?;
    fs::create_dir_all(wallet_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(storage.data_dir()).map_err(|e| e.to_string())?;
    bundle.wallet_vault.write_new(&vault_path)?;
    if let Err(e) = bundle.wallets.write_new(&wallets_path) {
        if let Err(rollback) = fs::remove_file(&vault_path) {
            return Err(format!("{e}; unable to remove newly restored vault after failure: {rollback}"));
        }
        return Err(e);
    }
    Ok(())
}

const ROTATION_PREFIX: &str = ".coin-studio-key-rotation-";

fn ensure_no_interrupted_rotation(wallet_dir: &Path, storage: &Storage) -> Result<(), String> {
    for directory in [wallet_dir, storage.data_dir()] {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot inspect wallet directory for interrupted rotation: {e}")),
        };
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.file_name().to_string_lossy().starts_with(ROTATION_PREFIX) {
                return Err(format!("Unfinished Studio key-store rotation in {}. Preserve both wallet files and the recovery directory, and resolve the interrupted rotation before opening Studio.", entry.path().display()));
            }
        }
    }
    Ok(())
}

fn target_is_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(format!("wallet target {} is not a regular file; use the actual wallet directory", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("inspect {}: {e}", path.display())),
    }
}

fn sync_rotation_directory(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::File::open(path).and_then(|f| f.sync_all())
            .map_err(|e| format!("sync wallet directory {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Each store has a private same-filesystem staging directory, containing encrypted.json
/// and (during commit) the original file under original.json. Never delete an original
/// until both new files have been installed. If the process is interrupted, startup
/// refuses to treat a missing target as an empty wallet while a recovery directory exists.
struct StagedKeyRotation {
    target: PathBuf,
    staging: PathBuf,
    had_original: bool,
    original_moved: bool,
    installed: bool,
    new_digest: [u8; 32],
}

impl StagedKeyRotation {
    fn prepare(target: &Path, next: &EncryptedWalletFile) -> Result<Self, String> {
        let parent = target.parent().ok_or("wallet target has no directory")?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let had_original = target_is_present(target)?;
        let file_name = target.file_name().ok_or("wallet target missing name")?.to_string_lossy();
        let staging = loop {
            let mut suffix = [0u8; 16];
            OsRng.fill_bytes(&mut suffix);
            let dir = parent.join(format!("{ROTATION_PREFIX}{file_name}-{}", hex::encode(suffix)));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create rotation staging directory: {e}")),
            }
        };
        let expected_digest = sha256d(&serde_json::to_vec_pretty(next).map_err(|e| e.to_string())?);
        let staged = staging.join("encrypted.json");
        if let Err(e) = next.write_new(&staged) {
            let _ = fs::remove_dir(&staging);
            return Err(e);
        }
        let new_digest = match fs::read(&staged) {
            Ok(bytes) => sha256d(&bytes),
            Err(e) => {
                let _ = fs::remove_file(&staged);
                let _ = fs::remove_dir(&staging);
                return Err(format!("verify staged encrypted file: {e}"));
            }
        };
        if new_digest != expected_digest {
            let _ = fs::remove_file(&staged);
            let _ = fs::remove_dir(&staging);
            return Err("staged encrypted wallet bytes differ from the expected payload".into());
        }
        let sync = sync_rotation_directory(&staging).and_then(|_| sync_rotation_directory(parent));
        if let Err(e) = sync {
            let _ = fs::remove_file(&staged);
            let _ = fs::remove_dir(&staging);
            return Err(e);
        }
        Ok(Self { target: target.to_owned(), staging, had_original, original_moved: false, installed: false, new_digest })
    }

    fn move_original(&mut self) -> Result<(), String> {
        if target_is_present(&self.target)? != self.had_original {
            return Err("wallet target changed during encryption; close other wallet apps and retry".into());
        }
        if self.had_original {
            fs::rename(&self.target, self.staging.join("original.json"))
                .map_err(|e| format!("preserve original {}: {e}", self.target.display()))?;
            self.original_moved = true;
            sync_rotation_directory(&self.staging)?;
            sync_rotation_directory(self.target.parent().ok_or("missing wallet parent directory")?)?;
        }
        Ok(())
    }

    fn install(&mut self) -> Result<(), String> {
        self.move_original()?;
        if target_is_present(&self.target)? {
            return Err("wallet target changed during encryption; close other wallet apps and retry".into());
        }
        fs::rename(self.staging.join("encrypted.json"), &self.target)
            .map_err(|e| format!("install encrypted {}: {e}", self.target.display()))?;
        self.installed = true;
        sync_rotation_directory(&self.staging)?;
        sync_rotation_directory(self.target.parent().ok_or("missing wallet parent directory")?)?;
        Ok(())
    }

    fn rollback(&mut self) -> Result<(), String> {
        if self.installed {
            // Do not remove a target that another process replaced after installation.
            let bytes = Zeroizing::new(fs::read(&self.target).map_err(|e| e.to_string())?);
            if sha256d(&bytes) != self.new_digest {
                return Err(format!("{} changed during rotation; original preserved in {}", self.target.display(), self.staging.display()));
            }
            fs::remove_file(&self.target).map_err(|e| e.to_string())?;
            self.installed = false;
        }
        if self.original_moved {
            if target_is_present(&self.target)? {
                return Err(format!("Unexpected target {} exists; original preserved in {}", self.target.display(), self.staging.display()));
            }
            fs::rename(self.staging.join("original.json"), &self.target)
                .map_err(|e| format!("restore {} from {}: {e}", self.target.display(), self.staging.display()))?;
            self.original_moved = false;
            sync_rotation_directory(self.target.parent().ok_or("missing wallet parent directory")?)?;
            sync_rotation_directory(&self.staging)?;
        }
        self.cleanup()
    }

    fn cleanup(&self) -> Result<(), String> {
        for name in ["encrypted.json", "original.json"] {
            match fs::remove_file(self.staging.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove rotation recovery file in {}: {e}", self.staging.display())),
            }
        }
        fs::remove_dir(&self.staging).map_err(|e| format!("remove rotation staging {}: {e}", self.staging.display()))?;
        sync_rotation_directory(self.target.parent().ok_or("missing wallet parent directory")?)
    }
}

fn install_key_rotation_pair(
    vault_path: &Path, wallets_path: &Path,
    encrypted_vault: &EncryptedWalletFile, encrypted_wallets: &EncryptedWalletFile,
    install_second: impl FnOnce(&mut StagedKeyRotation) -> Result<(), String>,
) -> Result<Option<String>, String> {
    let mut first = StagedKeyRotation::prepare(vault_path, encrypted_vault)?;
    let mut second = match StagedKeyRotation::prepare(wallets_path, encrypted_wallets) {
        Ok(staged) => staged,
        Err(e) => {
            if let Err(cleanup) = first.cleanup() {
                return Err(format!("{e}; originals unchanged, staging cleanup failed: {cleanup}"));
            }
            return Err(e);
        }
    };
    if let Err(e) = first.install().and_then(|_| install_second(&mut second)) {
        let mut errors = Vec::new();
        if let Err(e) = second.rollback() { errors.push(format!("{}: {e}", second.staging.display())); }
        if let Err(e) = first.rollback() { errors.push(format!("{}: {e}", first.staging.display())); }
        return if errors.is_empty() {
            Err(format!("Key-store rotation failed; original files restored unchanged: {e}"))
        } else {
            Err(format!("Key-store rotation interrupted: {e}. Preserve both original recovery directories; rollback requires attention: {}", errors.join("; ")))
        };
    }
    let warnings: Vec<String> = [first.cleanup(), second.cleanup()].into_iter().filter_map(Result::err).collect();
    Ok(if warnings.is_empty() { None } else {
        Some(format!("Both wallet files encrypted, but old recovery files could not be fully removed. Secure them before reopening Studio: {}", warnings.join("; ")))
    })
}

fn rotate_studio_stores(wallet_dir: &Path, storage: &Storage, vault: &StandaloneVault, store: &WalletStore, new_passphrase: &str) -> Result<Option<String>, String> {
    let encrypt = |plaintext: Zeroizing<Vec<u8>>| -> Result<EncryptedWalletFile, String> {
        let blob = encrypt_with_passphrase(&plaintext, new_passphrase).map_err(|e| e.to_string())?;
        Ok(EncryptedWalletFile { format: "encrypted".into(), blob })
    };
    ensure_no_interrupted_rotation(wallet_dir, storage)?;
    let encrypted_vault = encrypt(Zeroizing::new(serde_json::to_vec(vault).map_err(|e| e.to_string())?))?;
    let encrypted_wallets = encrypt(Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?))?;
    install_key_rotation_pair(&StandaloneVault::vault_path(wallet_dir), &storage.data_dir().join("wallets.json"),
        &encrypted_vault, &encrypted_wallets, StagedKeyRotation::install)
}

fn rotate_studio_cli(wallet_dir: &Path, storage: &Storage, current_pass: Option<&str>, new_passphrase: &str) -> Result<(), String> {
    let separate_local_pass = Zeroizing::new(std::env::var("THE_COIN_LOCAL_WALLET_PASSPHRASE").unwrap_or_default());
    let local_pass = if separate_local_pass.is_empty() { current_pass } else { Some(separate_local_pass.as_str()) };
    let vault = StandaloneVault::load(wallet_dir, current_pass)?;
    let store = storage.load_wallets(local_pass).map_err(|e| format!("Cannot verify local wallet store; if legacy files use different passphrases, supply THE_COIN_LOCAL_WALLET_PASSPHRASE for the current local store. No files changed: {e}"))?;
    if let Some(warning) = rotate_studio_stores(wallet_dir, storage, &vault, &store, new_passphrase)? {
        eprintln!("{warning}");
    }
    Ok(())
}

#[derive(Deserialize)]
struct ExportBackupReq {
    #[serde(default)]
    passphrase: Option<String>,
}

#[derive(Deserialize)]
struct NewWalletReq {
    name: Option<String>,
    #[serde(default = "default_segwit")]
    r#type: String,
}
fn default_segwit() -> String {
    "segwit".into()
}

#[derive(Deserialize)]
struct ImportKeyReq {
    private_key_hex: String,
    name: Option<String>,
    #[serde(default = "default_segwit")]
    r#type: String,
}

#[derive(Deserialize)]
struct PassphraseReq {
    passphrase: String,
    #[serde(default)]
    current_passphrase: Option<String>,
}

#[derive(Deserialize)]
struct StartMinerReq {
    to: String,
    threads: usize,
}

#[derive(Deserialize)]
struct SendReq {
    from: String,
    to: String,
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
}
fn default_fee() -> String {
    "0.001".into()
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct InitStandaloneReq {
    mnemonic: Option<String>,
    #[serde(default = "default_12")]
    words: usize,
}
fn default_12() -> usize {
    12
}

#[derive(Deserialize)]
struct NewAccountReq {
    name: String,
    #[serde(default = "default_segwit")]
    scheme: String,
    #[serde(default)]
    index: u32,
}

#[derive(Deserialize)]
struct ImportXpubReq {
    name: String,
    xpub: String,
    #[serde(default = "default_segwit")]
    scheme: String,
}

#[derive(Deserialize)]
struct AccountSyncReq {
    account: Option<String>,
    #[serde(default = "default_gap")]
    gap: u32,
}
fn default_gap() -> u32 {
    DEFAULT_GAP_LIMIT
}

#[derive(Deserialize)]
struct PsbtCreateReq {
    account: String,
    to: String,
    amount: String,
    #[serde(default)]
    fee_rate: Option<Value>,
    #[serde(default = "default_bnb")]
    strategy: String,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
}

#[derive(Deserialize)]
struct BatchRecipientReq {
    to: String,
    #[serde(default)]
    amount: Option<String>,
}

#[derive(Deserialize)]
struct PsbtBatchReq {
    account: String,
    recipients: Vec<BatchRecipientReq>,
    #[serde(default)]
    sweep_all: bool,
    #[serde(default)]
    fee_rate: Option<Value>,
    #[serde(default = "default_bnb")]
    strategy: String,
    #[serde(default = "default_true")]
    rbf: bool,
    memo: Option<String>,
    #[serde(default)]
    selected_outpoints: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct UtxoFreezeReq {
    account: String,
    outpoint: String,
    #[serde(default = "default_true")]
    freeze: bool,
}

#[derive(Deserialize)]
struct LabelsPostReq {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(rename = "ref", default)]
    reference: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    jsonl: Option<String>,
}
fn default_bnb() -> String {
    "bnb".into()
}

#[derive(Deserialize)]
struct PsbtSignReq {
    account: String,
    psbt: String,
    #[serde(default)]
    ledger_target: Option<String>,
}

#[derive(Deserialize)]
struct PsbtCombineReq {
    psbts: Vec<String>,
}

#[derive(Deserialize)]
struct PsbtFinalizeReq {
    psbt: String,
    #[serde(default)]
    broadcast: bool,
}

#[derive(Deserialize)]
struct LedgerImportReq {
    name: String,
    #[serde(default = "default_segwit")]
    scheme: String,
    #[serde(default)]
    index: u32,
    #[serde(default = "default_speculos")]
    target: String,
    #[serde(default = "default_true")]
    register: bool,
}
fn default_speculos() -> String {
    "speculos".into()
}

fn main() {
    let mut cli = Cli::parse();
    if let Some(cmd) = cli.command.take() {
        if !matches!(cmd, WalletCliCommand::Ui) {
            if let Err(e) = run_cli_command(cli, cmd) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    let network = Network::parse(&cli.network).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });
    let wallet_dir = cli.wallet_dir.clone().unwrap_or_else(|| cli.data_dir.clone());
    let _wallet_locks = the_coin::wallet_lock::WalletDirectoryLocks::acquire(&[cli.data_dir.as_path(), wallet_dir.as_path()])
        .unwrap_or_else(|e| { eprintln!("Error: {e}"); std::process::exit(1); });
    let storage = Storage::new(&cli.data_dir);
    if let Err(e) = ensure_no_interrupted_rotation(&wallet_dir, &storage) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }

    // A local-chain Studio owns its redb database for the entire UI lifetime. Explicit
    // remote/air-gapped Studio has no local chain writer and does not open a stale cache.
    let local_chain_enabled = !cli.offline && cli.explorer_url.is_none() && cli.rpc_url.is_none();
    let _database_guard = if local_chain_enabled {
        match storage.load_or_init_exclusive(network) {
            Ok((_, guard)) => Some(guard),
            Err(e) => {
                eprintln!("Error: cannot acquire local chain database: {e}");
                std::process::exit(1);
            }
        }
    } else { None };
    let peer = if local_chain_enabled {
        cli.peer.or_else(|| network.params().default_seeds.first().map(|s| (*s).to_string()))
    } else { None };
    let rpc_url = cli.rpc_url.clone();
    let explorer_url = cli.explorer_url;

    // Generate a 256-bit per-session secret token so no external site can call local APIs.
    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let auth_token = hex::encode(token_bytes);
    let (bootstrap_ticket, boot_nonce) = BootstrapTicket::generate();

    if cli.wallet_passphrase.is_some() {
        eprintln!(
            "Warning: --wallet-passphrase exposes your passphrase in process arguments; prefer THE_COIN_WALLET_PASSPHRASE instead."
        );
    }

    let ctx = Arc::new(AppContext {
        _wallet_locks,
        _database_guard,
        network,
        storage,
        wallet_dir,
        explorer_url: explorer_url.clone(),
        rpc_url: rpc_url.clone(),
        offline: cli.offline,
        local_chain_enabled,
        peer: peer.clone(),
        auth_token: auth_token.clone(),
        bootstrap_ticket,
        passphrase: Mutex::new(cli.wallet_passphrase.or_else(env_wallet_passphrase)),
        bip39_passphrase: Mutex::new(cli.bip39_passphrase),
        unlock_backoff: Mutex::new((0, None)),
        vault_lock: Mutex::new(()),
        wallets_lock: Mutex::new(()),
        chain_lock: Mutex::new(()),
        cached_vault: Mutex::new(None),
        cached_wallets: Mutex::new(None),
        chain_revision: AtomicU64::new(0),
        wallets_revision: AtomicU64::new(0),
        balance_cache: Mutex::new(None),
        miner: MinerState::new(),
        shutdown: Arc::new(AtomicBool::new(false)),
        last_ui_activity_ms: Arc::new(AtomicU64::new(0)),
        closing_since_ms: Arc::new(AtomicU64::new(0)),
    });

    if local_chain_enabled {
        if let Some(ref p) = peer {
            let _lock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut chain) = ctx.storage.load_chain() {
                match sync_from_peer(p, &mut chain) {
                    Ok(true) => match ctx.storage.save_chain(&chain) {
                        Ok(()) => {
                            ctx.invalidate_chain_cache();
                            ctx.miner.log(format!("Synced with seed {p} -> height #{}", chain.height()));
                        }
                        Err(e) => ctx.miner.log(format!("Synced chain not persisted: {e}")),
                    }
                    Ok(false) => {
                        ctx.miner.log(format!("Connected to seed {p} (height #{})", chain.height()));
                    }
                    Err(e) => {
                        ctx.miner.log(format!("Seed {p} unreachable on startup: {e}"));
                    }
                }
            }
        }
    }

    let bind_addr = format!("127.0.0.1:{}", cli.port);
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {bind_addr}: {e}");
        std::process::exit(1);
    });
    let actual_addr = listener.local_addr().expect("local_addr");
    let launch_url = format!("http://{actual_addr}/?boot={boot_nonce}");

    println!("================================================================");
    println!("  The Coin Studio — LedgerHQ Wallet, PSBT & Miner ({network:?})");
    println!("  Desktop UI URL: {launch_url}");
    if let Some(ref p) = peer {
        println!("  Public Seed Peer: {p}");
    }
    if let Some(ref ex) = explorer_url {
        println!("  Standalone Explorer: {ex}");
    }
    if let Some(ref rpc) = rpc_url {
        println!("  JSON-RPC Endpoint: {rpc}");
    }
    println!("  Vault Dir: {}", ctx.wallet_dir.display());
    println!("================================================================");

    struct ActiveConnGuard(Arc<AtomicUsize>);
    impl Drop for ActiveConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let active_http = Arc::new(AtomicUsize::new(0));
    let server_ctx = Arc::clone(&ctx);
    let server_handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !server_ctx.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let acquired = active_http
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                            if cur < MAX_CONCURRENT_HTTP {
                                Some(cur + 1)
                            } else {
                                None
                            }
                        })
                        .is_ok();
                    if !acquired {
                        send_json(
                            &mut stream,
                            "503 Service Unavailable",
                            &json!({ "error": "Too many concurrent HTTP requests" }),
                        );
                        continue;
                    }
                    let guard = ActiveConnGuard(Arc::clone(&active_http));
                    let c = Arc::clone(&server_ctx);
                    thread::spawn(move || {
                        let _guard = guard;
                        handle_http(&mut stream, &c);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    if !cli.headless {
        launch_native_window(&launch_url, &ctx.wallet_dir, 1340, 880);
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let now = now_ms();
            let closing = ctx.closing_since_ms.load(Ordering::Relaxed);
            if closing > 0 && now.saturating_sub(closing) >= 4_000 {
                ctx.miner.stop_session();
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
            let last_seen = ctx.last_ui_activity_ms.load(Ordering::Relaxed);
            if last_seen > 0 && now.saturating_sub(last_seen) >= 15 * 60_000 {
                ctx.miner.stop_session();
                ctx.shutdown.store(true, Ordering::SeqCst);
                break;
            }
        }
    } else {
        while !ctx.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
        }
    }

    ctx.miner.stop_session();
    ctx.shutdown.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
}

fn handle_http(stream: &mut TcpStream, ctx: &Arc<AppContext>) {
    let Some(req) = read_http_request(stream) else {
        return;
    };
    let method = req.method;
    let path = req.path;
    let query = req.query;
    let headers = req.headers;
    let body = req.body;

    let mut host_headers = headers.iter().filter(|(k, _)| k == "host");
    let valid_host = match (host_headers.next(), host_headers.next()) {
        (Some((_, v)), None) => is_loopback_host(v),
        _ => false,
    };
    if !valid_host {
        send_json(
            stream,
            "403 Forbidden",
            &json!({ "error": "Forbidden — invalid Host header" }),
        );
        return;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
        ctx.closing_since_ms.store(0, Ordering::Relaxed);
        send_http(stream, "200 OK", "text/html; charset=utf-8", APP_HTML);
        return;
    }

    if method == "POST" && path == "/api/auth/bootstrap" {
        let Ok(req) = serde_json::from_str::<BootstrapReq>(&body) else {
            send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
            return;
        };
        if ctx.bootstrap_ticket.consume(req.boot.trim()) {
            ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
            ctx.closing_since_ms.store(0, Ordering::Relaxed);
            send_json(stream, "200 OK", &json!({ "token": ctx.auth_token }));
        } else {
            send_json(
                stream,
                "401 Unauthorized",
                &json!({ "error": "Invalid or already-used bootstrap ticket" }),
            );
        }
        return;
    }

    let header_authed = is_bearer_authorized(&headers, &ctx.auth_token);
    let bye_authed = method == "POST"
        && path == "/api/bye"
        && query_token_matches(query.as_deref(), &ctx.auth_token);
    if !header_authed && !bye_authed {
        send_json(
            stream,
            "401 Unauthorized",
            &json!({ "error": "Missing or invalid session token — open the launch URL printed in terminal" }),
        );
        return;
    }

    if path == "/api/bye" {
        ctx.closing_since_ms.store(now_ms(), Ordering::Relaxed);
        send_json(stream, "200 OK", &json!({ "ok": true }));
        return;
    }
    ctx.last_ui_activity_ms.store(now_ms(), Ordering::Relaxed);
    ctx.closing_since_ms.store(0, Ordering::Relaxed);

    match (method.as_str(), path.as_str()) {
        ("POST", "/api/open-data-dir") => {
            open_folder_in_file_manager(&ctx.wallet_dir.display().to_string());
            send_json(stream, "200 OK", &json!({ "ok": true }));
        }
        ("GET", "/api/heartbeat") => send_json(stream, "200 OK", &json!({ "ok": true })),
        ("GET", "/api/state") => send_json(stream, "200 OK", &build_state(ctx)),
        ("GET", "/api/network-params") => {
            send_json(stream, "200 OK", &currency_spec_json(ctx.network));
        }
        // --- Standalone LedgerHQ Vault / BIP-388 Accounts / PSBT / Hardware Wallet API ---
        ("POST", "/api/standalone/init") => {
            let Ok(req) = serde_json::from_str::<InitStandaloneReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.mnemonic.as_ref().is_some_and(|s| s.trim().is_empty()) {
                send_json(stream, "400 Bad Request", &json!({ "error": "Enter a recovery phrase or explicitly generate a seed." }));
                return;
            }
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let b39 = ctx.bip39_passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => {
                    if vault.master_mnemonic.is_some() {
                        send_json(
                            stream,
                            "200 OK",
                            &json!({
                                "mnemonic": serde_json::Value::Null,
                                "fingerprint": vault.master_fingerprint,
                                "existing": true,
                            }),
                        );
                        return;
                    }
                    match vault.init_mnemonic(req.mnemonic, req.words, &b39, ctx.network) {
                        Ok(phrase) => {
                            if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                                send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                                return;
                            }
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "mnemonic": phrase,
                                    "fingerprint": vault.master_fingerprint,
                                    "existing": false,
                                }),
                            );
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/account/new") => {
            let Ok(req) = serde_json::from_str::<NewAccountReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let Ok(scheme) = AccountScheme::parse(&req.scheme) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid scheme" }));
                return;
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let b39 = ctx.bip39_passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => match vault.create_hd_account(
                    req.name.trim(),
                    scheme,
                    req.index,
                    &b39,
                    ctx.network,
                ) {
                    Ok(acct) => {
                        let addr0 = acct.derive_address(false, 0).map(|d| d.address).unwrap_or_default();
                        let name_out = acct.name.clone();
                        let desc_out = acct.multipath_descriptor();
                        let xpub_out = acct.xpub.clone();
                        if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                            send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                            return;
                        }
                        send_json(
                            stream,
                            "200 OK",
                            &json!({
                                "name": name_out,
                                "address0": addr0,
                                "descriptor": desc_out,
                                "xpub": xpub_out,
                            }),
                        );
                    }
                    Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/account/import-xpub") => {
            let Ok(req) = serde_json::from_str::<ImportXpubReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let Ok(scheme) = AccountScheme::parse(&req.scheme) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid scheme" }));
                return;
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => match vault.import_watch_only_xpub(
                    req.name.trim(),
                    &req.xpub,
                    scheme,
                    ctx.network,
                ) {
                    Ok(acct) => {
                        let addr0 = acct.derive_address(false, 0).map(|d| d.address).unwrap_or_default();
                        let name_out = acct.name.clone();
                        let desc_out = acct.multipath_descriptor();
                        if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                            send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                            return;
                        }
                        send_json(
                            stream,
                            "200 OK",
                            &json!({ "name": name_out, "address0": addr0, "descriptor": desc_out }),
                        );
                    }
                    Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/sync") => {
            let req = serde_json::from_str::<AccountSyncReq>(&body).unwrap_or(AccountSyncReq {
                account: None,
                gap: DEFAULT_GAP_LIMIT,
            });
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let backend = ctx.backend();
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => {
                    let names: Vec<String> = match req.account {
                        Some(n) => vec![n],
                        None => vault.accounts.keys().cloned().collect(),
                    };
                    let mut summaries = Vec::new();
                    for name in names {
                        match vault.resolve_account_mut(&name) {
                            Ok(acct) => match sync_account(acct, &backend, req.gap) {
                                Ok(bal) => summaries.push(json!(bal)),
                                Err(e) => {
                                    send_json(stream, "502 Bad Gateway", &json!({ "error": e }));
                                    return;
                                }
                            },
                            Err(e) => {
                                send_json(stream, "404 Not Found", &json!({ "error": e }));
                                return;
                            }
                        }
                    }
                    if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                        send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                        return;
                    }
                    send_json(stream, "200 OK", &json!({ "synced": summaries }));
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/psbt/create") => {
            let Ok(req) = serde_json::from_str::<PsbtCreateReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let backend = ctx.backend();
            let fee_rate = match resolve_fee_rate_json(req.fee_rate.as_ref(), &backend) {
                Ok(r) => r,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match (
                parse_coins(&req.amount),
                parse_strategy(&req.strategy),
                ctx.load_vault_locked(&vlock),
            ) {
                (Ok(amt), Ok(strat), Ok(mut vault)) => {
                    if let Err(e) = ctx.refresh_psbt_account_locked(&vlock, &mut vault, &req.account, &backend) {
                        send_json(stream, "502 Bad Gateway", &json!({ "error": format!("Cannot verify current spendability: {e}") }));
                        return;
                    }
                    match vault.resolve_account_mut(&req.account) {
                    Ok(acct) => match create_psbt_for_account_mut(
                        acct,
                        req.to.trim(),
                        amt,
                        fee_rate,
                        req.rbf,
                        0,
                        req.memo.filter(|m| !m.trim().is_empty()).map(|m| m.into_bytes()),
                        strat,
                    ) {
                        Ok((psbt, fee, change_used)) => {
                            if change_used {
                                if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                                    send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                                    return;
                                }
                            }
                            let mut info = decode_psbt_json(&psbt, ctx.network);
                            if let Some(obj) = info.as_object_mut() {
                                obj.insert("fee_rate_sat_per_vb".into(), json!(fee_rate));
                                obj.insert("fee_formatted".into(), json!(format_coins(fee)));
                            }
                            send_json(stream, "200 OK", &info);
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                    },
                    Err(e) => send_json(stream, "404 Not Found", &json!({ "error": e })),
                    }
                },
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                }
            }
        }
        ("POST", "/api/standalone/psbt/batch") => {
            let Ok(req) = serde_json::from_str::<PsbtBatchReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let backend = ctx.backend();
            let fee_rate = match resolve_fee_rate_json(req.fee_rate.as_ref(), &backend) {
                Ok(r) => r,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let strat = match parse_strategy(&req.strategy) {
                Ok(s) => s,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let mut recipients = Vec::with_capacity(req.recipients.len());
            for r in &req.recipients {
                let units = if req.sweep_all {
                    0
                } else {
                    match r.amount.as_deref().map(parse_coins) {
                        Some(Ok(v)) => v,
                        Some(Err(e)) => {
                            send_json(stream, "400 Bad Request", &json!({ "error": e }));
                            return;
                        }
                        None => {
                            send_json(stream, "400 Bad Request", &json!({ "error": "recipient amount is required unless sweep_all is true" }));
                            return;
                        }
                    }
                };
                recipients.push((r.to.trim().to_string(), units));
            }
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => {
                    if let Err(e) = ctx.refresh_psbt_account_locked(&vlock, &mut vault, &req.account, &backend) {
                        send_json(stream, "502 Bad Gateway", &json!({ "error": format!("Cannot verify current spendability: {e}") }));
                        return;
                    }
                    match vault.resolve_account_mut(&req.account) {
                    Ok(acct) => match create_batch_psbt_for_account_mut(
                        acct,
                        &recipients,
                        req.sweep_all,
                        fee_rate,
                        req.rbf,
                        0,
                        req.memo.filter(|m| !m.trim().is_empty()).map(|m| m.into_bytes()),
                        strat,
                        req.selected_outpoints.as_deref(),
                    ) {
                        Ok((psbt, fee, change_used)) => {
                            if change_used {
                                if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                                    send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                                    return;
                                }
                            }
                            let mut info = decode_psbt_json(&psbt, ctx.network);
                            if let Some(obj) = info.as_object_mut() {
                                obj.insert("fee_rate_sat_per_vb".into(), json!(fee_rate));
                                obj.insert("fee_formatted".into(), json!(format_coins(fee)));
                            }
                            send_json(stream, "200 OK", &info);
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                    },
                    Err(e) => send_json(stream, "404 Not Found", &json!({ "error": e })),
                    }
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/utxo/freeze") => {
            let Ok(req) = serde_json::from_str::<UtxoFreezeReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => match vault.resolve_account_mut(&req.account) {
                    Ok(acct) => {
                        let res = if req.freeze {
                            acct.freeze_outpoint(&req.outpoint)
                        } else {
                            acct.unfreeze_outpoint(&req.outpoint)
                        };
                        match res {
                            Ok(changed) => {
                                let frozen_list: Vec<String> =
                                    acct.frozen_outpoints.iter().cloned().collect();
                                if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                                    send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                                    return;
                                }
                                send_json(
                                    stream,
                                    "200 OK",
                                    &json!({
                                        "ok": true,
                                        "account": req.account,
                                        "outpoint": req.outpoint.trim(),
                                        "frozen": req.freeze,
                                        "changed": changed,
                                        "frozen_outpoints": frozen_list,
                                    }),
                                );
                            }
                            Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                        }
                    }
                    Err(e) => send_json(stream, "404 Not Found", &json!({ "error": e })),
                },
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("GET", "/api/standalone/labels") => {
            match ctx.get_unlocked_vault() {
                Ok(vault) => {
                    let jsonl = vault.export_bip329_jsonl();
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "labels": vault.labels,
                            "jsonl": jsonl,
                            "count": vault.labels.len(),
                        }),
                    );
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/labels") => {
            let Ok(req) = serde_json::from_str::<LabelsPostReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_vault_locked(&vlock) {
                Ok(mut vault) => {
                    let imported = if let Some(ref jsonl) = req.jsonl {
                        match vault.import_bip329_jsonl(jsonl) {
                            Ok(n) => n,
                            Err(e) => {
                                send_json(stream, "400 Bad Request", &json!({ "error": e }));
                                return;
                            }
                        }
                    } else if let (Some(ref kind), Some(ref reference)) = (&req.kind, &req.reference) {
                        if let Err(e) = vault.set_label(kind, reference, req.label.as_deref().unwrap_or("")) {
                            send_json(stream, "400 Bad Request", &json!({ "error": e }));
                            return;
                        }
                        1
                    } else {
                        send_json(
                            stream,
                            "400 Bad Request",
                            &json!({ "error": "provide either {type, ref, label} or {jsonl}" }),
                        );
                        return;
                    };
                    if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                        send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                        return;
                    }
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "ok": true,
                            "imported": imported,
                            "count": vault.labels.len(),
                        }),
                    );
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/psbt/sign") => {
            let Ok(req) = serde_json::from_str::<PsbtSignReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let b39 = ctx.bip39_passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match (
                parse_psbt_any(&req.psbt),
                ctx.get_unlocked_vault(),
            ) {
                (Ok(mut psbt), Ok(vault)) => match vault.resolve_account(&req.account) {
                    Ok(acct) => {
                        let res = if let Some(ref tspec) = req.ledger_target {
                            parse_ledger_target(tspec)
                                .and_then(|t| ledger_sign_psbt(&mut psbt, acct, &t))
                        } else {
                            sign_psbt_for_account(&mut psbt, acct, &vault, &b39)
                        };
                        match res {
                            Ok(sigs) => {
                                let mut out = decode_psbt_json(&psbt, ctx.network);
                                if let Some(obj) = out.as_object_mut() {
                                    obj.insert("signatures_added".into(), json!(sigs));
                                }
                                send_json(stream, "200 OK", &out);
                            }
                            Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                        }
                    }
                    Err(e) => send_json(stream, "404 Not Found", &json!({ "error": e })),
                },
                (Err(e), _) | (_, Err(e)) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                }
            }
        }
        ("POST", "/api/standalone/psbt/combine") => {
            let Ok(req) = serde_json::from_str::<PsbtCombineReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            match combine_and_finalize_psbts(&req.psbts) {
                Ok((combined, raw_hex, txid)) => {
                    let mut out = decode_psbt_json(&combined, ctx.network);
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("complete".into(), json!(raw_hex.is_some()));
                        obj.insert("final_raw_hex".into(), json!(raw_hex));
                        obj.insert("final_txid".into(), json!(txid));
                    }
                    send_json(stream, "200 OK", &out);
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/psbt/finalize") => {
            let Ok(req) = serde_json::from_str::<PsbtFinalizeReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            match parse_psbt_any(&req.psbt).and_then(|mut p| {
                let btc_tx = finalize_psbt(&mut p)?;
                let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&btc_tx));
                let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).map_err(|e| e.to_string())?;
                Ok((raw_hex, coin_tx.txid_hex(), p))
            }) {
                Ok((raw_hex, txid, _)) => {
                    let backend = ctx.backend();
                    let broadcast_res = if req.broadcast {
                        match backend.broadcast_raw_hex(&raw_hex, ctx.network) {
                            Ok(id) => Some(id),
                            Err(e) => {
                                send_json(stream, "400 Bad Request", &json!({ "error": e }));
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    send_json(
                        stream,
                        "200 OK",
                        &json!({
                            "txid": txid,
                            "raw_hex": raw_hex,
                            "broadcast": broadcast_res,
                            "relay_status": if !req.broadcast { "not_submitted" } else {
                                match backend {
                                    ChainBackend::LocalStorage(_) => "local_only",
                                    ChainBackend::P2pPeer { .. } => "peer_acknowledged",
                                    _ => "backend_acknowledged",
                                }
                            },
                        }),
                    );
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/ledger/info") => {
            let spec = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("target").and_then(|x| x.as_str()).map(String::from))
                .unwrap_or_else(|| "speculos".into());
            match parse_ledger_target(&spec).and_then(|t| ledger_device_info(&t)) {
                Ok(info) => send_json(stream, "200 OK", &info),
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/standalone/ledger/import") => {
            let Ok(req) = serde_json::from_str::<LedgerImportReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            match (
                AccountScheme::parse(&req.scheme),
                parse_ledger_target(&req.target),
                ctx.load_vault_locked(&vlock),
            ) {
                (Ok(sch), Ok(target), Ok(mut vault)) => {
                    match ledger_import_hd_account(
                        &mut vault,
                        req.name.trim(),
                        sch,
                        req.index,
                        ctx.network,
                        &target,
                        req.register,
                    ) {
                        Ok(acct) => {
                            let addr0 = acct.derive_address(false, 0).map(|d| d.address).unwrap_or_default();
                            let name_out = acct.name.clone();
                            let fpr_out = acct.fingerprint.clone();
                            let desc_out = acct.multipath_descriptor();
                            let hmac_out = acct.ledger_hmac_hex.clone();
                            if let Err(e) = ctx.save_vault_locked(&vlock, &vault) {
                                send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save vault: {e}") }));
                                return;
                            }
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "name": name_out,
                                    "address0": addr0,
                                    "fingerprint": fpr_out,
                                    "descriptor": desc_out,
                                    "hmac": hmac_out,
                                }),
                            );
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
                    }
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                }
            }
        }
        ("POST", "/api/standalone/export-backup") => {
            let Ok(req) = serde_json::from_str::<ExportBackupReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let _vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ensure_no_interrupted_rotation(&ctx.wallet_dir, &ctx.storage) {
                send_json(stream, "409 Conflict", &json!({ "error": e }));
                return;
            }
            if !ctx.storage.is_wallet_encrypted() || !StandaloneVault::is_encrypted(&ctx.wallet_dir) {
                send_json(stream, "400 Bad Request", &json!({ "error": "Encrypt both key stores using Encrypt Vault at Rest before exporting a full backup." }));
                return;
            }
            {
                let backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                if backoff.1.is_some_and(|until| Instant::now() < until) {
                    send_json(stream, "429 Too Many Requests", &json!({ "error": "Too many failed passphrase attempts; wait before retrying." }));
                    return;
                }
            }
            let passphrase = Zeroizing::new(req.passphrase.unwrap_or_default());
            if passphrase.is_empty() {
                send_json(stream, "401 Unauthorized", &json!({ "error": "Passphrase required to verify full encrypted backup" }));
                return;
            }
            match export_studio_backup(&ctx.wallet_dir, &ctx.storage, &passphrase, ctx.network) {
                Ok(bundle) => {
                    *ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner()) = (0, None);
                    match serde_json::to_value(bundle) {
                        Ok(value) => send_json(stream, "200 OK", &value),
                        Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => {
                    let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e2| e2.into_inner());
                    backoff.0 = backoff.0.saturating_add(1);
                    let delay_secs = 1u64 << backoff.0.min(6);
                    backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    send_json(stream, "400 Bad Request", &json!({ "error": format!("Cannot verify encrypted backup: {e}") }));
                }
            }
        }
        ("POST", "/api/standalone/export-seed") => {
            let mut req = serde_json::from_str::<ExportBackupReq>(&body).unwrap_or(ExportBackupReq {
                passphrase: None,
            });
            let encrypted =
                ctx.storage.is_wallet_encrypted() || StandaloneVault::is_encrypted(&ctx.wallet_dir);
            if encrypted {
                {
                    let backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(until) = backoff.1 {
                        let now = Instant::now();
                        if now < until {
                            let wait_secs = until.duration_since(now).as_secs().max(1);
                            if let Some(ref mut p) = req.passphrase {
                                p.zeroize();
                            }
                            send_json(
                                stream,
                                "429 Too Many Requests",
                                &json!({ "error": format!("Too many failed passphrase attempts — wait {wait_secs}s") }),
                            );
                            return;
                        }
                    }
                }
                let supplied = req.passphrase.as_deref().unwrap_or("");
                if supplied.is_empty() {
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Passphrase required to export recovery backup" }),
                    );
                    return;
                }
                let _vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
                let verify_vault = StandaloneVault::load(&ctx.wallet_dir, Some(supplied));
                let verify_wallets = ctx.storage.load_wallets(Some(supplied));
                if let Some(ref mut p) = req.passphrase {
                    p.zeroize();
                }
                match (verify_vault, verify_wallets) {
                    (Ok(vault), Ok(_)) => {
                        *ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner()) = (0, None);
                        let accounts: Vec<serde_json::Value> = vault
                            .accounts
                            .values()
                            .map(|a| {
                                json!({
                                    "name": a.name,
                                    "scheme": format!("{:?}", a.scheme),
                                    "keystore": format!("{:?}", a.keystore),
                                    "descriptor": a.multipath_descriptor(),
                                })
                            })
                            .collect();
                        send_json(
                            stream,
                            "200 OK",
                            &json!({
                                "app": "the-coin-studio",
                                "format": "studio-partial-seed-export-v1",
                                "encrypted": false,
                                "scope": "Standalone master mnemonic and account descriptors only; imported keys, local wallet store, standalone BIP39 passphrase and hardware signer secrets are not included.",
                                "version": env!("CARGO_PKG_VERSION"),
                                "network": format!("{:?}", ctx.network).to_lowercase(),
                                "fingerprint": vault.master_fingerprint,
                                "mnemonic": vault.master_mnemonic,
                                "accounts": accounts,
                            }),
                        );
                    }
                    _ => {
                        let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                        backoff.0 = backoff.0.saturating_add(1);
                        let delay_secs = 1u64 << backoff.0.min(6);
                        backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                        send_json(
                            stream,
                            "401 Unauthorized",
                            &json!({ "error": "Wrong passphrase — cannot export recovery backup" }),
                        );
                    }
                }
                return;
            }
            if let Some(ref mut p) = req.passphrase {
                p.zeroize();
            }
            let vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let vault = match ctx.load_vault_locked(&vlock) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "401 Unauthorized", &json!({ "error": e }));
                    return;
                }
            };
            let accounts: Vec<serde_json::Value> = vault
                .accounts
                .values()
                .map(|a| {
                    json!({
                        "name": a.name,
                        "scheme": format!("{:?}", a.scheme),
                        "keystore": format!("{:?}", a.keystore),
                        "descriptor": a.multipath_descriptor(),
                    })
                })
                .collect();
            send_json(
                stream,
                "200 OK",
                &json!({
                    "app": "the-coin-studio",
                    "format": "studio-partial-seed-export-v1",
                    "encrypted": false,
                    "scope": "Standalone master mnemonic and account descriptors only; imported keys, local wallet store, standalone BIP39 passphrase and hardware signer secrets are not included.",
                    "version": env!("CARGO_PKG_VERSION"),
                    "network": format!("{:?}", ctx.network).to_lowercase(),
                    "fingerprint": vault.master_fingerprint,
                    "mnemonic": vault.master_mnemonic,
                    "accounts": accounts,
                }),
            );
        }
        // --- Existing Studio Wallet + Miner Endpoints ---
        ("POST", "/api/sync") => {
            if !ctx.local_chain_enabled {
                send_json(stream, "409 Conflict", &json!({ "error": "Local chain sync requires local-node mode. Use Sync Accounts for Explorer/RPC, or remain offline." }));
                return;
            }
            let Some(ref peer) = ctx.peer else {
                send_json(stream, "200 OK", &json!({ "updated": false, "mempool_added": 0, "message": "Local chain only; no peer configured" }));
                return;
            };
            let _lock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.storage.load_chain() {
                Ok(mut chain) => match sync_from_peer(peer, &mut chain) {
                    Ok(updated) => {
                        let mp_added = sync_mempool_from_peer(peer, &mut chain).unwrap_or(0);
                        if updated || mp_added > 0 {
                            if let Err(e) = ctx.storage.save_chain(&chain) {
                                send_json(stream, "500 Internal Server Error", &json!({"error": format!("Synced state not persisted: {e}")}));
                                return;
                            }
                            ctx.invalidate_chain_cache();
                        }
                        let msg = if updated {
                            format!("Synced new blocks from {peer} -> height #{} (+{mp_added} pending tx)", chain.height())
                        } else if mp_added > 0 {
                            format!("Up to date at height #{} (+{mp_added} pending tx)", chain.height())
                        } else {
                            format!("Already up to date with {peer} (height #{})", chain.height())
                        };
                        ctx.miner.log(msg.clone());
                        send_json(stream, "200 OK", &json!({ "updated": updated, "mempool_added": mp_added, "height": chain.height(), "message": msg }));
                    }
                    Err(e) => send_json(stream, "502 Bad Gateway", &json!({ "error": e })),
                },
                Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/wallets/unlock") => {
            let Ok(mut req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.is_empty() {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Please enter your vault passphrase" }),
                );
                return;
            }
            {
                let backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(until) = backoff.1 {
                    let now = Instant::now();
                    if now < until {
                        let wait_secs = until.duration_since(now).as_secs().max(1);
                        req.passphrase.zeroize();
                        send_json(
                            stream,
                            "429 Too Many Requests",
                            &json!({ "error": format!("Too many failed unlock attempts — wait {wait_secs}s") }),
                        );
                        return;
                    }
                }
            }
            let _vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ensure_no_interrupted_rotation(&ctx.wallet_dir, &ctx.storage) {
                send_json(stream, "409 Conflict", &json!({ "error": e }));
                return;
            }
            let vault_res = StandaloneVault::load(&ctx.wallet_dir, Some(&req.passphrase));
            let legacy_res = ctx.storage.load_wallets(Some(&req.passphrase));
            match (vault_res, legacy_res) {
                (Ok(vault), Ok(store)) => {
                    *ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner()) = (0, None);
                    if let Some(mut old) = ctx
                        .passphrase
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .replace(req.passphrase)
                    {
                        old.zeroize();
                    }
                    *ctx.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) = Some(vault);
                    *ctx.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
                    ctx.invalidate_wallets_cache();
                    send_json(stream, "200 OK", &json!({ "unlocked": true }));
                }
                _ => {
                    req.passphrase.zeroize();
                    let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                    backoff.0 = backoff.0.saturating_add(1);
                    let delay_secs = 1u64 << backoff.0.min(6);
                    backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Wrong passphrase — please check and try again" }),
                    );
                }
            }
        }
        ("POST", "/api/wallets/lock") => {
            let _vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            let encrypted =
                ctx.storage.is_wallet_encrypted() || StandaloneVault::is_encrypted(&ctx.wallet_dir);
            if !encrypted {
                send_json(
                    stream,
                    "400 Bad Request",
                    &json!({ "error": "Encrypt your vault with a passphrase first before locking" }),
                );
                return;
            }
            if let Some(mut old_pass) = ctx.passphrase.lock().unwrap_or_else(|e| e.into_inner()).take() {
                old_pass.zeroize();
            }
            *ctx.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *ctx.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = None;
            ctx.invalidate_wallets_cache();
            send_json(stream, "200 OK", &json!({ "locked": true }));
        }
        ("POST", "/api/wallets/encrypt") => {
            let Ok(mut req) = serde_json::from_str::<PassphraseReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if req.passphrase.len() < 8 {
                req.passphrase.zeroize();
                if let Some(ref mut cp) = req.current_passphrase {
                    cp.zeroize();
                }
                send_json(stream, "400 Bad Request", &json!({ "error": "Passphrase must be at least 8 characters" }));
                return;
            }
            let _vlock = ctx.vault_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ensure_no_interrupted_rotation(&ctx.wallet_dir, &ctx.storage) {
                send_json(stream, "409 Conflict", &json!({ "error": e }));
                return;
            }
            let already_encrypted =
                ctx.storage.is_wallet_encrypted() || StandaloneVault::is_encrypted(&ctx.wallet_dir);
            if already_encrypted {
                let backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(until) = backoff.1 {
                    let now = Instant::now();
                    if now < until {
                        let wait = until.duration_since(now).as_secs().max(1);
                        req.passphrase.zeroize();
                        if let Some(ref mut cp) = req.current_passphrase {
                            cp.zeroize();
                        }
                        send_json(
                            stream,
                            "429 Too Many Requests",
                            &json!({ "error": format!("Too many failed passphrase attempts; retry in {wait}s") }),
                        );
                        return;
                    }
                }
            }
            let mut cur_pass: Option<String> = if already_encrypted {
                let Some(supplied) = req.current_passphrase.take().filter(|s| !s.is_empty()) else {
                    req.passphrase.zeroize();
                    send_json(
                        stream,
                        "401 Unauthorized",
                        &json!({ "error": "Current passphrase is required to rotate encryption" }),
                    );
                    return;
                };
                Some(supplied)
            } else {
                if let Some(ref mut cp) = req.current_passphrase {
                    cp.zeroize();
                }
                ctx.passphrase.lock().unwrap_or_else(|e| e.into_inner()).clone()
            };
            // Verify and decrypt BOTH files before writing either.
            let vault = match StandaloneVault::load(&ctx.wallet_dir, cur_pass.as_deref()) {
                Ok(v) => v,
                Err(e) => {
                    req.passphrase.zeroize();
                    if let Some(ref mut cp) = cur_pass {
                        cp.zeroize();
                    }
                    if already_encrypted {
                        let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                        backoff.0 = backoff.0.saturating_add(1);
                        let delay_secs = 1u64 << backoff.0.min(6);
                        backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    }
                    let status = if already_encrypted { "401 Unauthorized" } else { "400 Bad Request" };
                    send_json(stream, status, &json!({ "error": e }));
                    return;
                }
            };
            let store = match ctx.storage.load_wallets(cur_pass.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    req.passphrase.zeroize();
                    if let Some(ref mut cp) = cur_pass {
                        cp.zeroize();
                    }
                    if already_encrypted {
                        let mut backoff = ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner());
                        backoff.0 = backoff.0.saturating_add(1);
                        let delay_secs = 1u64 << backoff.0.min(6);
                        backoff.1 = Some(Instant::now() + Duration::from_secs(delay_secs));
                    }
                    let status = if already_encrypted { "401 Unauthorized" } else { "400 Bad Request" };
                    send_json(stream, status, &json!({ "error": e.to_string() }));
                    return;
                }
            };
            if already_encrypted {
                *ctx.unlock_backoff.lock().unwrap_or_else(|e| e.into_inner()) = (0, None);
            }
            if let Some(ref mut cp) = cur_pass {
                cp.zeroize();
            }
            let cleanup_warning = match rotate_studio_stores(&ctx.wallet_dir, &ctx.storage, &vault, &store, &req.passphrase) {
                Ok(warning) => warning,
                Err(e) => {
                    req.passphrase.zeroize();
                    send_json(stream, "500 Internal Server Error", &json!({ "error": e }));
                    return;
                }
            };
            if let Some(mut old) = ctx
                .passphrase
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace(req.passphrase)
            {
                old.zeroize();
            }
            *ctx.cached_vault.lock().unwrap_or_else(|e| e.into_inner()) = Some(vault);
            *ctx.cached_wallets.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
            ctx.invalidate_wallets_cache();
            send_json(stream, "200 OK", &json!({ "encrypted": true, "warning": cleanup_warning }));
        }
        ("POST", "/api/wallets/init-hd") => {
            let wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_wallets_locked(&wlock) {
                Ok(mut store) => {
                    if store.hd_mnemonic.is_some() {
                        send_json(stream, "200 OK", &json!({ "mnemonic": serde_json::Value::Null, "existing": true }));
                        return;
                    }
                    match store.init_hd_seed(None, 12) {
                        Ok(phrase) => {
                            if let Err(e) = ctx.save_wallets_locked(&wlock, &store) {
                                send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save wallets: {e}") }));
                                return;
                            }
                            send_json(stream, "200 OK", &json!({ "mnemonic": phrase, "existing": false }));
                        }
                        Err(e) => send_json(stream, "500 Internal Server Error", &json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/wallets/new") => {
            let Ok(req) = serde_json::from_str::<NewWalletReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let addr_type = match AddressType::parse(&req.r#type) {
                Ok(t) => t,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            let wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_wallets_locked(&wlock) {
                Ok(mut store) => {
                    let w = store.create_wallet(label, addr_type, ctx.network);
                    if let Err(e) = ctx.save_wallets_locked(&wlock, &store) {
                        send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save wallets: {e}") }));
                        return;
                    }
                    send_json(stream, "200 OK", &json!({ "address": w.address, "label": w.label }));
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/wallets/import") => {
            let Ok(req) = serde_json::from_str::<ImportKeyReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let addr_type = match AddressType::parse(&req.r#type) {
                Ok(t) => t,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let label = req.name.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            let wlock = ctx.wallets_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.load_wallets_locked(&wlock) {
                Ok(mut store) => {
                    match store.import_private_key_hex(&req.private_key_hex, label, addr_type, ctx.network) {
                        Ok(w) => {
                            if let Err(e) = ctx.save_wallets_locked(&wlock, &store) {
                                send_json(stream, "500 Internal Server Error", &json!({ "error": format!("failed to save wallets: {e}") }));
                                return;
                            }
                            send_json(stream, "200 OK", &json!({ "address": w.address, "label": w.label }));
                        }
                        Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e })),
            }
        }
        ("POST", "/api/send") => {
            if !ctx.local_chain_enabled {
                send_json(stream, "409 Conflict", &json!({"error": "Local wallet send requires local-node mode; use the standalone PSBT flow for your chosen backend."}));
                return;
            }
            let Ok(req) = serde_json::from_str::<SendReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            let amount_units = match parse_coins(&req.amount) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let fee_units = match parse_coins(&req.fee) {
                Ok(v) => v,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let store = match ctx.get_unlocked_wallets() {
                Ok(s) => s,
                Err(e) => {
                    send_json(stream, "400 Bad Request", &json!({ "error": e }));
                    return;
                }
            };
            let _lock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
            match ctx.storage.load_chain() {
                Ok(mut chain) => {
                    let Some(sender) = store.resolve(req.from.trim()) else {
                        send_json(stream, "400 Bad Request", &json!({ "error": "Sender wallet not found" }));
                        return;
                    };
                    let recipient = if let Some(w) = store.resolve(req.to.trim()) {
                        w.address.clone()
                    } else if is_valid_address(req.to.trim(), ctx.network) {
                        req.to.trim().to_string()
                    } else {
                        send_json(stream, "400 Bad Request", &json!({ "error": "Invalid recipient address" }));
                        return;
                    };
                    let memo = req.memo.and_then(|m| {
                        let t = m.trim().to_string();
                        if t.is_empty() { None } else { Some(t.into_bytes()) }
                    });
                    match chain.create_and_queue_tx_persisted_with_id(sender, &recipient, amount_units, fee_units, req.rbf, 0, memo, |chain, id| ctx.storage.save_mempool_admission(chain, id)) {
                        Ok(tx) => {
                            ctx.invalidate_chain_cache();
                            drop(_lock);
                            let (peer_ack, peer_accepted) = match ctx.peer.as_deref() {
                                Some(p) => match broadcast_tx(p, &tx, ctx.network) {
                                    Ok(ack) => (Some(ack), true),
                                    Err(e) => (Some(format!("peer err: {e}")), false),
                                },
                                None => (None, false),
                            };
                            ctx.miner.log(format!(
                                "Queued locally: {} -> {} (txid {}..., peer={})",
                                format_coins(amount_units),
                                &recipient[..14.min(recipient.len())],
                                &tx.txid_hex()[..12],
                                peer_ack.as_deref().unwrap_or("local")
                            ));
                            send_json(
                                stream,
                                "200 OK",
                                &json!({
                                    "txid": tx.txid_hex(),
                                    "vsize": tx.vsize(),
                                    "peer_ack": peer_ack,
                                    "peer_accepted": peer_accepted,
                                    "relay_status": if peer_accepted { "peer_acknowledged" } else if peer_ack.is_some() { "peer_unacknowledged" } else { "local_only" },
                                }),
                            );
                        }
                        Err(e) => {
                            let status = if matches!(e, StorageError::Chain(_)) { "400 Bad Request" } else { "500 Internal Server Error" };
                            send_json(stream, status, &json!({ "error": e.to_string() }));
                        }
                    }
                }
                Err(e) => send_json(stream, "400 Bad Request", &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/miner/start") => {
            if !ctx.local_chain_enabled {
                send_json(stream, "409 Conflict", &json!({"error": "Local mining requires local-node mode; it is unavailable in remote or air-gapped Studio."}));
                return;
            }
            let Ok(req) = serde_json::from_str::<StartMinerReq>(&body) else {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid JSON" }));
                return;
            };
            if !is_valid_address(req.to.trim(), ctx.network) {
                send_json(stream, "400 Bad Request", &json!({ "error": "Invalid payout address for this network" }));
                return;
            }
            let Some((session_id, stop_flag)) = ctx.miner.start_session() else {
                send_json(stream, "200 OK", &json!({ "status": "already_running" }));
                return;
            };
            let threads = req.threads.clamp(1, 16);
            ctx.miner.threads.store(threads as u64, Ordering::Relaxed);
            *ctx.miner.payout_address.lock().unwrap_or_else(|e| e.into_inner()) =
                req.to.trim().to_string();
            ctx.miner.log(format!(
                "Started {threads}-thread CPU miner -> {}",
                req.to.trim()
            ));

            let ctx_bg = Arc::clone(ctx);
            thread::spawn(move || run_miner_loop(ctx_bg, session_id, stop_flag));
            send_json(stream, "200 OK", &json!({ "status": "started", "threads": threads }));
        }
        ("POST", "/api/miner/stop") => {
            ctx.miner.stop_session();
            ctx.miner.log("Miner stop requested.");
            send_json(stream, "200 OK", &json!({ "status": "stopping" }));
        }
        _ => send_json(stream, "404 Not Found", &json!({ "error": "Unknown endpoint" })),
    }
}

fn run_miner_loop(ctx: Arc<AppContext>, session_id: u64, stop_flag: Arc<AtomicBool>) {
    // Spawn a 500ms periodic hashrate sampler tied to this session so UI updates live during mining.
    let loop_done = Arc::new(AtomicBool::new(false));
    let sampler_stop = Arc::clone(&stop_flag);
    let sampler_done = Arc::clone(&loop_done);
    let sampler_ctx = Arc::clone(&ctx);
    let sampler_handle = thread::spawn(move || {
        let mut last_hashes = sampler_ctx.miner.hashes_total.load(Ordering::Relaxed);
        let mut last_time = Instant::now();
        while !sampler_stop.load(Ordering::Relaxed) && !sampler_done.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(500));
            if sampler_stop.load(Ordering::Relaxed) || sampler_done.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            let cur_hashes = sampler_ctx.miner.hashes_total.load(Ordering::Relaxed);
            let dt = now.duration_since(last_time).as_secs_f64();
            if dt > 0.05 && sampler_ctx.miner.session_id.load(Ordering::SeqCst) == session_id {
                let delta = cur_hashes.saturating_sub(last_hashes);
                let hps = (delta as f64 / dt) as u64;
                sampler_ctx.miner.hashrate_hps.store(hps, Ordering::Relaxed);
                last_hashes = cur_hashes;
                last_time = now;
            }
        }
    });

    while !stop_flag.load(Ordering::Relaxed) {
        let threads = ctx.miner.threads.load(Ordering::Relaxed).clamp(1, 16) as usize;
        let payout = ctx
            .miner
            .payout_address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let (chain, template_chain_rev) = {
            let _lock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(mut c) = ctx.storage.load_chain() else {
                thread::sleep(Duration::from_secs(1));
                continue;
            };
            if let Some(ref peer) = ctx.peer {
                match sync_from_peer(peer, &mut c) {
                    Ok(true) => {
                        if let Err(e) = ctx.storage.save_chain(&c) {
                            ctx.miner.log(format!("Synced tip not persisted; mining paused: {e}"));
                            drop(_lock);
                            thread::sleep(Duration::from_secs(1));
                            continue;
                        }
                        ctx.invalidate_chain_cache();
                        ctx.miner.log(format!("Synced newer tip #{} from {peer}", c.height()));
                    }
                    Ok(false) => {}
                    Err(e) => {
                        ctx.miner.log(format!("Peer sync unavailable; mining paused: {e}"));
                        drop(_lock);
                        thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                }
                if let Ok(n) = sync_mempool_from_peer(peer, &mut c) {
                    if n > 0 {
                        if let Err(e) = ctx.storage.save_mempool(&c) {
                            ctx.miner.log(format!("Pulled pending txs not persisted; mining paused: {e}"));
                            drop(_lock);
                            thread::sleep(Duration::from_secs(1));
                            continue;
                        }
                        ctx.invalidate_chain_cache();
                        ctx.miner.log(format!("Pulled {n} pending tx(s) from {peer} mempool"));
                    }
                }
            }
            let rev = ctx.chain_revision.load(Ordering::Acquire);
            (c, rev)
        };

        let Ok(tip) = chain.tip() else { break };
        let local_work = chain.total_chainwork();
        let height = tip.height + 1;
        let prev_hash = tip.hash();
        let bits = chain.next_bits();
        let min_ts = Blockchain::median_time_past(&chain.blocks).saturating_add(1);
        let (included_txs, total_fees) =
            chain.mempool.select_for_block(&chain.utxo_set, height, ctx.network);
        let subsidy = block_subsidy(height, ctx.network.params().halving_interval);
        let coinbase_reward = subsidy.saturating_add(total_fees);
        let has_segwit = included_txs.iter().any(Transaction::has_witness);

        let witness_commitment = if has_segwit {
            let Ok(dummy_cb) = Transaction::new_coinbase(
                &payout,
                coinbase_reward,
                height,
                &format!("The Coin Studio #{height}"),
                Some([0u8; 32]),
                ctx.network,
            ) else {
                break;
            };
            let mut tmp = Vec::with_capacity(included_txs.len() + 1);
            tmp.push(dummy_cb);
            tmp.extend(included_txs.iter().cloned());
            Some(compute_witness_commitment(&tmp))
        } else {
            None
        };

        let Ok(coinbase) = Transaction::new_coinbase(
            &payout,
            coinbase_reward,
            height,
            &format!("The Coin Studio #{height}"),
            witness_commitment,
            ctx.network,
        ) else {
            break;
        };
        let mut all_txs = Vec::with_capacity(included_txs.len() + 1);
        all_txs.push(coinbase);
        all_txs.extend(included_txs);

        let mut template = Block::new(height, prev_hash, all_txs, bits, min_ts);

        let started = Instant::now();
        let round_done = Arc::new(AtomicBool::new(false));
        let stale_tip = Arc::new(AtomicBool::new(false));
        let round_hashes = Arc::new(AtomicU64::new(0));
        let winner = Arc::new(Mutex::new(None::<BlockHeader>));

        // Background stale-tip watcher: aborts the current template if local chain advances or peer tip has heavier work.
        let watcher_handle = {
            let w_ctx = Arc::clone(&ctx);
            let w_stop = Arc::clone(&stop_flag);
            let w_done = Arc::clone(&round_done);
            let w_stale = Arc::clone(&stale_tip);
            thread::spawn(move || {
                let mut ticks: u32 = 0;
                while !w_stop.load(Ordering::Relaxed) && !w_done.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(250));
                    if w_stop.load(Ordering::Relaxed) || w_done.load(Ordering::Relaxed) {
                        break;
                    }
                    if w_ctx.chain_revision.load(Ordering::Acquire) != template_chain_rev {
                        w_stale.store(true, Ordering::SeqCst);
                        w_done.store(true, Ordering::SeqCst);
                        break;
                    }
                    ticks = ticks.wrapping_add(1);
                    if ticks % 20 == 0 {
                        if let Some(ref peer) = w_ctx.peer {
                            if let Ok(pt) = fetch_peer_tip(peer, w_ctx.network) {
                                if pt.work > local_work {
                                    w_stale.store(true, Ordering::SeqCst);
                                    w_done.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                    }
                }
            })
        };

        let mut handles = Vec::with_capacity(threads);

        for tid in 0..threads {
            let mut hdr = template.header.clone();
            hdr.nonce = tid as u64;
            let stride = threads as u64;
            let stop = Arc::clone(&stop_flag);
            let round_done = Arc::clone(&round_done);
            let round_hashes = Arc::clone(&round_hashes);
            let total_hashes = Arc::clone(&ctx.miner.hashes_total);
            let winner = Arc::clone(&winner);

            handles.push(thread::spawn(move || {
                let mut batch: u64 = 0;
                while !stop.load(Ordering::Relaxed) && !round_done.load(Ordering::Relaxed) {
                    batch += 1;
                    let h = hdr.hash();
                    if hash_meets_target(&h, hdr.bits) {
                        if !round_done.swap(true, Ordering::SeqCst) {
                            *winner.lock().unwrap_or_else(|e| e.into_inner()) = Some(hdr);
                        }
                        break;
                    }
                    hdr.nonce = hdr.nonce.wrapping_add(stride);
                    if batch >= 2048 {
                        round_hashes.fetch_add(batch, Ordering::Relaxed);
                        total_hashes.fetch_add(batch, Ordering::Relaxed);
                        batch = 0;
                    }
                }
                if batch > 0 {
                    round_hashes.fetch_add(batch, Ordering::Relaxed);
                    total_hashes.fetch_add(batch, Ordering::Relaxed);
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }
        round_done.store(true, Ordering::SeqCst);
        let _ = watcher_handle.join();

        let elapsed = started.elapsed().as_secs_f64().max(1e-4);
        let rh = round_hashes.load(Ordering::Relaxed);
        if ctx.miner.session_id.load(Ordering::SeqCst) == session_id {
            ctx.miner
                .hashrate_hps
                .store((rh as f64 / elapsed) as u64, Ordering::Relaxed);
        }

        let Some(winning_hdr) = winner.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            if stale_tip.load(Ordering::SeqCst) && !stop_flag.load(Ordering::Relaxed) {
                ctx.miner.log("Tip advanced — refreshing block template...");
                continue;
            }
            break;
        };
        template.header = winning_hdr;

        let _lock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut latest_chain) = ctx.storage.load_chain() {
            if latest_chain.append_block(template.clone()).is_ok() {
                if let Err(e) = ctx.storage.save_chain(&latest_chain) {
                    ctx.miner.log(format!("Mined block was not persisted: {e}"));
                    continue;
                }
                ctx.invalidate_chain_cache();
                ctx.miner.blocks_found.fetch_add(1, Ordering::Relaxed);
                let peer_msg = match ctx.peer.as_deref() {
                    Some(p) => match broadcast_block(p, &template, ctx.network) {
                        Ok(ack) => format!("broadcast -> {p}: {ack}"),
                        Err(e) => format!("broadcast err: {e}"),
                    },
                    None => "saved locally".into(),
                };
                ctx.miner.log(format!(
                    "BLOCK SAVED LOCALLY #{} ({}...) | {} hashes ({:.1} kH/s) | Candidate subsidy {} | {peer_msg}",
                    template.height,
                    &template.hash_hex()[..14],
                    rh,
                    (rh as f64 / elapsed) / 1000.0,
                    format_coins(coinbase_reward)
                ));
            }
        }
    }

    loop_done.store(true, Ordering::SeqCst);
    let _ = sampler_handle.join();
    ctx.miner.finish_session(session_id);
}

fn build_state(ctx: &AppContext) -> Value {
    let local_wallet_encrypted = ctx.storage.is_wallet_encrypted();
    let standalone_vault_encrypted = StandaloneVault::is_encrypted(&ctx.wallet_dir);
    let encrypted = local_wallet_encrypted || standalone_vault_encrypted;
    let unlocked = !encrypted
        || ctx
            .passphrase
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();

    let chain_rev = ctx.chain_revision.load(Ordering::Acquire);
    let wallets_rev = ctx.wallets_revision.load(Ordering::Acquire);

    let cached_snapshot = {
        let guard = ctx.balance_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|c| {
            if c.chain_revision == chain_rev
                && c.wallets_revision == wallets_rev
                && c.unlocked == unlocked
            {
                Some((
                    c.height,
                    c.difficulty,
                    c.best_hash.clone(),
                    c.mempool_count,
                    c.hd_enabled,
                    c.wallets_json.clone(),
                    c.portfolio_json.clone(),
                ))
            } else {
                None
            }
        })
    };

    let (height, difficulty, best_hash, mempool_count, hd_enabled, wallets_json, portfolio_json) =
        if let Some(hit) = cached_snapshot {
            hit
        } else {
            let store_opt = if unlocked {
                ctx.get_unlocked_wallets().ok()
            } else {
                None
            };
            let chain = if ctx.local_chain_enabled {
                let _clock = ctx.chain_lock.lock().unwrap_or_else(|e| e.into_inner());
                ctx.storage.load_chain().ok()
            } else { None };
            let (height, difficulty, best_hash, mempool_count) = match &chain {
                Some(c) => {
                    let tip = c.tip().ok();
                    let diff = tip
                        .map(|b| difficulty_ratio(b.header.bits, c.network.params().pow_limit_bits))
                        .unwrap_or(1.0);
                    (
                        c.height(),
                        diff,
                        tip.map(Block::hash_hex).unwrap_or_default(),
                        c.mempool.len(),
                    )
                }
                None => (0, 1.0, String::new(), 0),
            };
            let (hd_enabled, wallets_json, portfolio_json) = match &store_opt {
                Some(store) => {
                    let wallets_vec: Vec<_> = store.wallets.values().collect();
                    let scripts: Vec<Script> = wallets_vec
                        .iter()
                        .map(|w| w.script_pubkey().unwrap_or_default())
                        .collect();
                    let breakdowns = match &chain {
                        Some(c) => wallet_balances(c, &scripts),
                        None => vec![Default::default(); wallets_vec.len()],
                    };
                    let portfolio = sum_balances(&breakdowns);
                    let list: Vec<Value> = wallets_vec
                        .iter()
                        .zip(breakdowns.iter())
                        .map(|(w, b)| {
                            json!({
                                "label": w.label.clone().unwrap_or_else(|| "unnamed".into()),
                                "address": w.address,
                                "address_type": format!("{:?}", w.address_type),
                                "derivation_path": w.derivation_path,
                                "total_units": b.confirmed,
                                "confirmed_units": b.confirmed,
                                "spendable_units": b.spendable,
                                "available_units": b.available,
                                "immature_units": b.immature,
                                "pending_in_units": b.pending_in,
                                "pending_out_units": b.pending_out,
                                "projected_units": b.projected,
                                "total_formatted": format_coins(b.confirmed),
                                "confirmed_formatted": format_coins(b.confirmed),
                                "spendable_formatted": format_coins(b.spendable),
                                "available_formatted": format_coins(b.available),
                                "immature_formatted": format_coins(b.immature),
                                "pending_in_formatted": format_coins(b.pending_in),
                                "pending_out_formatted": format_coins(b.pending_out),
                                "projected_formatted": format_coins(b.projected),
                                "next_maturity_blocks": b.next_maturity_blocks,
                                "utxo_count": b.utxo_count,
                            })
                        })
                        .collect();
                    let pjson = json!({
                        "confirmed_units": portfolio.confirmed,
                        "confirmed_formatted": format_coins(portfolio.confirmed),
                        "available_units": portfolio.available,
                        "available_formatted": format_coins(portfolio.available),
                        "immature_units": portfolio.immature,
                        "immature_formatted": format_coins(portfolio.immature),
                        "pending_in_units": portfolio.pending_in,
                        "pending_in_formatted": format_coins(portfolio.pending_in),
                        "pending_out_units": portfolio.pending_out,
                        "pending_out_formatted": format_coins(portfolio.pending_out),
                        "projected_units": portfolio.projected,
                        "projected_formatted": format_coins(portfolio.projected),
                        "next_maturity_blocks": portfolio.next_maturity_blocks,
                    });
                    (store.hd_mnemonic.is_some(), list, pjson)
                }
                None => (false, Vec::new(), json!({})),
            };
            *ctx.balance_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(BalanceSnapshotCache {
                    chain_revision: chain_rev,
                    wallets_revision: wallets_rev,
                    unlocked,
                    height,
                    difficulty,
                    best_hash: best_hash.clone(),
                    mempool_count,
                    hd_enabled,
                    wallets_json: wallets_json.clone(),
                    portfolio_json: portfolio_json.clone(),
                });
            (
                height,
                difficulty,
                best_hash,
                mempool_count,
                hd_enabled,
                wallets_json,
                portfolio_json,
            )
        };

    let (standalone_hd, standalone_fpr, standalone_accounts) = if unlocked {
        match ctx.get_unlocked_vault() {
            Ok(v) => {
                let list: Vec<Value> = v
                    .accounts
                    .values()
                    .map(|a| {
                        let bal = a.cached_balance();
                        let recv0 = a.derive_address(false, a.next_receive_index).ok().map(|d| d.address);
                        json!({
                            "name": a.name,
                            "scheme": format!("{:?}", a.scheme),
                            "keystore": format!("{:?}", a.keystore),
                            "fingerprint": a.fingerprint,
                            "derivation_path": a.derivation_path,
                            "xpub": a.xpub,
                            "policy_template": a.policy_template,
                            "descriptor": a.multipath_descriptor(),
                            "receive_address": recv0,
                            "balance": bal,
                            "frozen_outpoints": a.frozen_outpoints,
                        })
                    })
                    .collect();
                (v.master_mnemonic.is_some(), v.master_fingerprint.clone(), list)
            }
            Err(_) => (false, None, Vec::new()),
        }
    } else {
        (false, None, Vec::new())
    };

    let logs: Vec<String> = ctx
        .miner
        .logs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();

    json!({
        "network": format!("{:?}", ctx.network),
        "version": env!("CARGO_PKG_VERSION"),
        "hardware_hid": cfg!(feature = "hardware-hid"),
        "full_backup_ready": local_wallet_encrypted && standalone_vault_encrypted,
        "local_wallet_encrypted": local_wallet_encrypted,
        "standalone_vault_encrypted": standalone_vault_encrypted,
        "peer": ctx.peer,
        "explorer_url": ctx.explorer_url,
        "rpc_url": ctx.rpc_url,
        "offline": ctx.offline,
        "local_chain_enabled": ctx.local_chain_enabled,
        "height": height,
        "difficulty": difficulty,
        "best_hash": best_hash,
        "mempool_count": mempool_count,
        "wallet_encrypted": encrypted,
        "wallet_unlocked": unlocked,
        "hd_enabled": hd_enabled,
        "portfolio": portfolio_json,
        "wallets": wallets_json,
        "standalone": {
            "hd_initialized": standalone_hd,
            "master_fingerprint": standalone_fpr,
            "accounts": standalone_accounts,
        },
        "miner": {
            "running": ctx.miner.running.load(Ordering::Relaxed),
            "threads": ctx.miner.threads.load(Ordering::Relaxed),
            "hashes_total": ctx.miner.hashes_total.load(Ordering::Relaxed),
            "hashrate_hps": ctx.miner.hashrate_hps.load(Ordering::Relaxed),
            "blocks_found": ctx.miner.blocks_found.load(Ordering::Relaxed),
            "payout_address": ctx.miner.payout_address.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "logs": logs,
        }
    })
}

fn send_json(stream: &mut TcpStream, status: &str, value: &Value) {
    send_http(
        stream,
        status,
        "application/json; charset=utf-8",
        &value.to_string(),
    );
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    #[test]
    fn dual_store_rotation_repairs_legacy_mixed_state_and_rolls_back_both_exact_originals() {
        let root = std::env::temp_dir().join(format!("coin-studio-rotation-test-{}-{}", std::process::id(), now_ms()));
        let wallet_dir = root.join("standalone");
        let storage = Storage::new(root.join("local"));
        let network = Network::Regtest;
        let old_vault_pass = "fixture-vault-old";
        let old_local_pass = "fixture-local-old";
        let new_pass = "fixture-common-new";
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "fixture-bip39", network).unwrap();
        vault.create_hd_account("hd", AccountScheme::NativeSegwitBip84, 0, "fixture-bip39", network).unwrap();
        vault.import_wif_or_hex("independent", &format!("{:064x}", 4), AccountScheme::NativeSegwitBip84, network).unwrap();
        let mut store = WalletStore::new();
        store.import_private_key_hex(&format!("{:064x}", 5), Some("local independent".into()), AddressType::Segwit, network).unwrap();
        store.init_hd_seed_with_passphrase(None, 12, "fixture-local-root").unwrap();
        store.derive_next_hd_wallet(None, AddressType::Segwit, network).unwrap();
        vault.save(&wallet_dir, Some(old_vault_pass)).unwrap();
        storage.save_wallets(&store, Some(old_local_pass)).unwrap();
        let vault_path = StandaloneVault::vault_path(&wallet_dir);
        let wallets_path = storage.data_dir().join("wallets.json");
        let before_vault = fs::read(&vault_path).unwrap();
        let before_wallets = fs::read(&wallets_path).unwrap();
        assert!(storage.load_wallets(Some(old_vault_pass)).is_err());

        let staged_vault = EncryptedWalletFile {format:"encrypted".into(),
            blob:encrypt_with_passphrase(&serde_json::to_vec(&vault).unwrap(), new_pass).unwrap()};
        let staged_wallets = EncryptedWalletFile {format:"encrypted".into(),
            blob:encrypt_with_passphrase(&serde_json::to_vec(&store).unwrap(), new_pass).unwrap()};
        // Fail after first replacement AND after the second original has moved.
        let result = install_key_rotation_pair(&vault_path, &wallets_path, &staged_vault, &staged_wallets, |second| {
            second.move_original()?;
            Err("fixture injected install failure".into())
        });
        assert!(result.unwrap_err().contains("original files restored unchanged"));
        assert_eq!(fs::read(&vault_path).unwrap(), before_vault);
        assert_eq!(fs::read(&wallets_path).unwrap(), before_wallets);
        ensure_no_interrupted_rotation(&wallet_dir, &storage).unwrap();

        // Separate current passphrases are verified independently and can be unified.
        let verified_vault = StandaloneVault::load(&wallet_dir, Some(old_vault_pass)).unwrap();
        let verified_store = storage.load_wallets(Some(old_local_pass)).unwrap();
        assert!(rotate_studio_stores(&wallet_dir, &storage, &verified_vault, &verified_store, new_pass).unwrap().is_none());
        assert!(StandaloneVault::load(&wallet_dir, Some(old_vault_pass)).is_err());
        assert!(storage.load_wallets(Some(old_local_pass)).is_err());
        assert_eq!(serde_json::to_value(StandaloneVault::load(&wallet_dir, Some(new_pass)).unwrap()).unwrap(), serde_json::to_value(&vault).unwrap());
        assert_eq!(serde_json::to_value(storage.load_wallets(Some(new_pass)).unwrap()).unwrap(), serde_json::to_value(&store).unwrap());

        // The older partially encrypted mode also upgrades both stores, preserving the local keys.
        storage.save_wallets(&store, None).unwrap();
        assert!(StandaloneVault::is_encrypted(&wallet_dir) && !storage.is_wallet_encrypted());
        assert!(rotate_studio_stores(&wallet_dir, &storage, &vault, &store, new_pass).unwrap().is_none());
        assert!(storage.is_wallet_encrypted());
        assert_eq!(serde_json::to_value(storage.load_wallets(Some(new_pass)).unwrap()).unwrap(), serde_json::to_value(&store).unwrap());
        ensure_no_interrupted_rotation(&wallet_dir, &storage).unwrap();

        // Startup must not treat a missing key file as an empty wallet during an interrupted rotation.
        let interrupted = StagedKeyRotation::prepare(&vault_path, &staged_vault).unwrap();
        assert!(ensure_no_interrupted_rotation(&wallet_dir, &storage).is_err());
        interrupted.cleanup().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn encrypted_studio_backup_round_trip_preserves_both_stores_and_refuses_overwrite() {
        let root = std::env::temp_dir().join(format!("coin-studio-backup-test-{}-{}", std::process::id(), now_ms()));
        let source = root.join("source");
        let target = root.join("target");
        let wrong = root.join("wrong");
        let storage = Storage::new(&source);
        let target_storage = Storage::new(&target);
        let wrong_storage = Storage::new(&wrong);
        let network = Network::Regtest;
        let pass = "fixture-only-passphrase";
        let fixture_seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(Some(fixture_seed.into()), 12, "fixture-bip39", network).unwrap();
        let hd = vault.create_hd_account("hd", AccountScheme::NativeSegwitBip84, 0, "fixture-bip39", network).unwrap();
        vault.import_watch_only_xpub("watch", &hd.policy_keys[0], AccountScheme::NativeSegwitBip84, network).unwrap();
        let mut hardware_fixture = vault.accounts["watch"].clone();
        hardware_fixture.name = "hardware fixture".into();
        hardware_fixture.keystore = KeystoreKind::LedgerHardware;
        hardware_fixture.ledger_hmac_hex = Some("11".repeat(32));
        vault.accounts.insert(hardware_fixture.name.clone(), hardware_fixture);
        let independent = format!("{:064x}", 2);
        vault.import_wif_or_hex("independent", &independent, AccountScheme::NativeSegwitBip84, network).unwrap();
        vault.labels.insert("test:label".into(), "fixture label".into());
        let mut store = WalletStore::new();
        store.try_create_wallet(Some("loose".into()), AddressType::Segwit, network).unwrap();
        store.init_hd_seed_with_passphrase(Some(fixture_seed.into()), 12, "separate-local-root").unwrap();
        store.derive_next_hd_wallet(Some("local-hd".into()), AddressType::Segwit, network).unwrap();
        store.import_private_key_hex(&format!("{:064x}", 3), Some("imported".into()), AddressType::Segwit, network).unwrap();

        // Both stores must be encrypted, and either plaintext/missing file prevents export.
        vault.save(&source, Some(pass)).unwrap();
        assert!(export_studio_backup(&source, &storage, pass, network).is_err());
        storage.save_wallets(&store, None).unwrap();
        assert!(export_studio_backup(&source, &storage, pass, network).is_err());
        storage.save_wallets(&store, Some(pass)).unwrap();

        let bundle = export_studio_backup(&source, &storage, pass, network).unwrap();
        let bytes = serde_json::to_string(&bundle).unwrap();
        assert!(!bytes.contains(fixture_seed));
        assert!(!bytes.contains("fixture-bip39"));
        assert!(!bytes.contains("separate-local-root"));
        assert!(!bytes.contains(&independent));
        let parsed: StudioBackup = serde_json::from_str(&bytes).unwrap();
        let other_store = Storage::new(root.join("other"));
        other_store.save_wallets(&WalletStore::new(), Some(pass)).unwrap();
        let mut mixed: StudioBackup = serde_json::from_str(&bytes).unwrap();
        mixed.wallets = EncryptedWalletFile::read(&other_store.data_dir().join("wallets.json")).unwrap();
        assert!(validate_studio_backup(&mixed, pass, network).is_err());
        assert!(restore_studio_backup(&parsed, "wrong passphrase", network, &wrong, &wrong_storage).is_err());
        assert!(restore_studio_backup(&parsed, pass, Network::Mainnet, &wrong, &wrong_storage).is_err());
        assert!(!wrong.join("wallets.json").exists() && !wrong.join("wallet_vault.json").exists());

        restore_studio_backup(&parsed, pass, network, &target, &target_storage).unwrap();
        let restored_vault = StandaloneVault::load(&target, Some(pass)).unwrap();
        let restored_store = target_storage.load_wallets(Some(pass)).unwrap();
        assert!(serde_json::to_value(&restored_vault).unwrap() == serde_json::to_value(&vault).unwrap());
        assert!(serde_json::to_value(&restored_store).unwrap() == serde_json::to_value(&store).unwrap());
        let existing_vault_bytes = fs::read(target.join("wallet_vault.json")).unwrap();
        let existing_wallet_bytes = fs::read(target.join("wallets.json")).unwrap();
        assert!(restore_studio_backup(&parsed, pass, network, &target, &target_storage).is_err());
        assert_eq!(fs::read(target.join("wallet_vault.json")).unwrap(), existing_vault_bytes);
        assert_eq!(fs::read(target.join("wallets.json")).unwrap(), existing_wallet_bytes);
        let _ = fs::remove_dir_all(&root);
    }
}
