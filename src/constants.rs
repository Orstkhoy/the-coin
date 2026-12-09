//! Core consensus, monetary policy, and network parameters for The Coin (COIN).

use serde::{Deserialize, Serialize};

/// Human-readable coin name.
pub const COIN_NAME: &str = "The Coin";

/// Ticker symbol.
pub const COIN_TICKER: &str = "COIN";

/// Smallest indivisible unit per 1 COIN (8 decimal places, matching Bitcoin satoshis).
pub const UNITS_PER_COIN: u64 = 100_000_000;

/// Maximum supply: 21,000,000 COIN (in base units).
pub const MAX_SUPPLY: u64 = 21_000_000 * UNITS_PER_COIN;

/// Initial block subsidy: 50 COIN (in base units).
pub const INITIAL_SUBSIDY: u64 = 50 * UNITS_PER_COIN;

/// Bitcoin BIP141 maximum block weight (4,000,000 weight units = 1,000,000 vbytes).
pub const MAX_BLOCK_WEIGHT: usize = 4_000_000;

/// Witness scale factor (BIP141).
pub const WITNESS_SCALE_FACTOR: usize = 4;

/// Maximum future block timestamp drift allowed (2 hours, matching Bitcoin Core).
pub const MAX_FUTURE_BLOCK_TIME_SECS: u64 = 2 * 60 * 60;

/// Number of past blocks used for Median-Time-Past (BIP113).
pub const MEDIAN_TIME_SPAN: usize = 11;

/// Maximum script size in bytes (matching Bitcoin Core).
pub const MAX_SCRIPT_SIZE: usize = 10_000;

/// Maximum stack items in the Script VM.
pub const MAX_STACK_SIZE: usize = 1_000;

/// Maximum pubkeys in a single OP_CHECKMULTISIG operation.
pub const MAX_PUBKEYS_PER_MULTISIG: usize = 20;

/// Maximum peer misbehavior score before banning (matching Bitcoin Core).
pub const BAN_THRESHOLD: u32 = 100;

/// Protocol version for P2P handshakes.
pub const PROTOCOL_VERSION: u32 = 70016;

/// Genesis block coinbase message.
pub const GENESIS_MESSAGE: &str = "The Coin Genesis Block - Built from scratch in Rust";

/// Network mode (analogous to Bitcoin Core's mainnet / testnet / regtest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Production-like consensus parameters (10-min blocks, 2016 retarget, 6-block coinbase maturity).
    Mainnet,
    /// Testnet parameters (faster retarget, lower PoW floor).
    Testnet,
    /// Local development / regression test network (instant mining, 1-block maturity).
    #[default]
    Regtest,
}

impl Network {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" => Ok(Self::Testnet),
            "regtest" | "reg" => Ok(Self::Regtest),
            other => Err(format!(
                "unknown network '{other}' (expected mainnet, testnet, or regtest)"
            )),
        }
    }

    pub fn params(self) -> NetworkParams {
        match self {
            Network::Mainnet => NetworkParams {
                network: self,
                p2pkh_version: 0x1C,     // 'C...'
                p2sh_version: 0x37,      // 'P...'
                bech32_hrp: "coin",      // coin1q... (SegWit) / coin1p... (Taproot)
                magic: *b"COIN",
                default_p2p_port: 8333,
                default_rpc_port: 8332,
                halving_interval: 210_000,
                target_block_time_secs: 600,
                retarget_interval: 2016,
                coinbase_maturity: 6,
                initial_bits: 0x1f00ffff, // 16-bit leading zeros (~65k hashes; retargets automatically as miners join)
                pow_limit_bits: 0x1f7fffff,
                default_seeds: &["iriguchi.proxy.rlwy.net:57364"],
            },
            Network::Testnet => NetworkParams {
                network: self,
                p2pkh_version: 0x6F,
                p2sh_version: 0xC4,
                bech32_hrp: "tcoin",
                magic: *b"TCON",
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                halving_interval: 210_000,
                target_block_time_secs: 60,
                retarget_interval: 20,
                coinbase_maturity: 10,
                initial_bits: 0x1f00ffff, // 16-bit leading zeros (~65k hashes)
                pow_limit_bits: 0x1f7fffff,
                default_seeds: &[],
            },
            Network::Regtest => NetworkParams {
                network: self,
                p2pkh_version: 0x1C,     // 'C...'
                p2sh_version: 0x37,      // 'P...'
                bech32_hrp: "rcoin",     // rcoin1q... / rcoin1p...
                magic: *b"RCON",
                default_p2p_port: 18444,
                default_rpc_port: 18443,
                halving_interval: 150,
                target_block_time_secs: 10,
                retarget_interval: 10,
                coinbase_maturity: 1, // Spendable immediately after 1 confirmation in regtest
                initial_bits: 0x1f0fffff, // ~12 leading zero bits (~4k hashes -> instant local mining)
                pow_limit_bits: 0x207fffff,
                default_seeds: &[],
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NetworkParams {
    pub network: Network,
    pub p2pkh_version: u8,
    pub p2sh_version: u8,
    pub bech32_hrp: &'static str,
    pub magic: [u8; 4],
    pub default_p2p_port: u16,
    pub default_rpc_port: u16,
    pub halving_interval: u64,
    pub target_block_time_secs: u64,
    pub retarget_interval: u64,
    pub coinbase_maturity: u64,
    pub initial_bits: u32,
    pub pow_limit_bits: u32,
    pub default_seeds: &'static [&'static str],
}

/// Format base units (satoshis) as a decimal COIN string (e.g., 50.00000000 COIN).
pub fn format_coins(units: u64) -> String {
    let whole = units / UNITS_PER_COIN;
    let frac = units % UNITS_PER_COIN;
    format!("{whole}.{frac:08} {COIN_TICKER}")
}

/// Parse a decimal COIN string (e.g., "12.5") into base units.
pub fn parse_coins(input: &str) -> Result<u64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(format!("invalid amount: '{input}'"));
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() > 2 {
        return Err(format!("invalid decimal amount: '{input}'"));
    }
    if parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid whole number in '{input}'"));
    }
    let whole: u64 = parts[0]
        .parse()
        .map_err(|_| format!("invalid whole number in '{input}'"))?;
    let frac: u64 = if parts.len() == 2 {
        let frac_str = parts[1];
        if frac_str.len() > 8 {
            return Err(format!("too many decimal places (max 8): '{input}'"));
        }
        if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid fractional part in '{input}'"));
        }
        let padded = format!("{frac_str:0<8}");
        padded
            .parse()
            .map_err(|_| format!("invalid fractional part in '{input}'"))?
    } else {
        0
    };
    whole
        .checked_mul(UNITS_PER_COIN)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| format!("amount overflow: '{input}'"))
}

/// Calculate the block subsidy for a given block height and halving interval.
pub fn block_subsidy(height: u64, halving_interval: u64) -> u64 {
    if halving_interval == 0 {
        return INITIAL_SUBSIDY;
    }
    let halvings = height / halving_interval;
    if halvings >= 64 {
        return 0;
    }
    INITIAL_SUBSIDY >> halvings
}
