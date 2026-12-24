//! Core consensus, monetary policy, and network parameters for The Coin (COIN).

use serde::{Deserialize, Serialize};

/// Human-readable coin name.
pub const COIN_NAME: &str = "The Coin";

/// Ticker symbol.
pub const COIN_TICKER: &str = "COIN";

/// Smallest indivisible unit per 1 COIN (8 decimal places, matching Bitcoin satoshis).
pub const UNITS_PER_COIN: u64 = 100_000_000;

/// Maximum supply: 42,000 COIN (in base units; 2 * INITIAL_SUBSIDY * 210,000 halving interval).
pub const MAX_SUPPLY: u64 = 42_000 * UNITS_PER_COIN;

/// Initial block subsidy: 0.10000000 COIN per block (10 full blocks = 1 COIN).
pub const INITIAL_SUBSIDY: u64 = UNITS_PER_COIN / 10;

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

/// Protocol version for P2P handshakes (v2 Mainnet Genesis Reset + 24h Dynamic Emission Ceiling).
pub const PROTOCOL_VERSION: u32 = 70017;

/// Genesis block coinbase message.
pub const GENESIS_MESSAGE: &str =
    "The Coin Mainnet v2 Genesis - Ultra-Scarce Fair Launch (0.1 COIN/blk, 24h Dynamic Ceiling)";

/// Network mode (analogous to Bitcoin Core's mainnet / testnet / regtest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Production-like consensus parameters (10-min blocks, 12 retarget, 6-block coinbase maturity).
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

    /// Concrete consensus upgrade activation heights:
    /// - `Mainnet` activates at height `100_000` so historical blocks (`1..100_000`) preserve
    ///   legacy retarget and verification behavior.
    /// - `Testnet` and `Regtest` activate at height `1` (the first spendable block).
    pub fn audit_rules_height(self) -> Option<u64> {
        match self {
            Self::Mainnet => Some(100_000),
            Self::Testnet | Self::Regtest => Some(1),
        }
    }

    pub fn audit_rules_active(self, height: u64) -> bool {
        self.audit_rules_height().is_some_and(|h| height >= h)
    }

    pub fn params(self) -> NetworkParams {
        match self {
            Network::Mainnet => NetworkParams {
                network: self,
                p2pkh_version: 0x1C,     // 'C...'
                p2sh_version: 0x37,      // 'P...'
                bech32_hrp: "coin",      // coin1q... (SegWit) / coin1p... (Taproot)
                magic: *b"CON2",         // Mainnet v2 hard reset magic (isolates from legacy v1 nodes)
                default_p2p_port: 8333,
                default_rpc_port: 8332,
                halving_interval: 210_000,
                target_block_time_secs: 600,
                retarget_interval: 12,   // Fast 2-hour retarget window to absorb hashrate surges quickly
                coinbase_maturity: 6,
                genesis_bits: 0x1f00ffff, // Fast deterministic Block #0 verification (0 premine)
                initial_bits: 0x1d01ffff, // ~2.15B hashes (~10-12 min on fast desktop CPU, ~35 min on laptop)
                pow_limit_bits: 0x1d07ffff, // ~537M hashes floor so difficulty never collapses
                daily_ceiling_base: 15 * UNITS_PER_COIN,        // 15.0 COIN / 24h at launch
                daily_ceiling_floor: UNITS_PER_COIN,            // 1.0 COIN / 24h long-term floor
                daily_ceiling_decay_scale: 500 * UNITS_PER_COIN, // Halves at 500 COIN mined all-time
                daily_window_secs: 86_400,                      // Rolling 24-hour window
                daily_throttle_factor: 10,                      // 10x harder PoW when 24h ceiling is hit
                default_seeds: &["iriguchi.proxy.rlwy.net:57364"],
            },
            Network::Testnet => NetworkParams {
                network: self,
                p2pkh_version: 0x6F,
                p2sh_version: 0xC4,
                bech32_hrp: "tcoin",
                magic: *b"TCN2",
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                halving_interval: 210_000,
                target_block_time_secs: 60,
                retarget_interval: 12,
                coinbase_maturity: 6,
                genesis_bits: 0x1f00ffff,
                initial_bits: 0x1f00ffff,
                pow_limit_bits: 0x1f7fffff,
                daily_ceiling_base: 5 * UNITS_PER_COIN,
                daily_ceiling_floor: UNITS_PER_COIN / 2,
                daily_ceiling_decay_scale: 50 * UNITS_PER_COIN,
                daily_window_secs: 86_400,
                daily_throttle_factor: 10,
                default_seeds: &[],
            },
            Network::Regtest => NetworkParams {
                network: self,
                p2pkh_version: 0x1C,     // 'C...'
                p2sh_version: 0x37,      // 'P...'
                bech32_hrp: "rcoin",     // rcoin1q... / rcoin1p...
                magic: *b"RCN2",
                default_p2p_port: 18444,
                default_rpc_port: 18443,
                halving_interval: 150,
                target_block_time_secs: 10,
                retarget_interval: 10,
                coinbase_maturity: 1, // Spendable immediately after 1 confirmation in regtest
                genesis_bits: 0x1f0fffff,
                initial_bits: 0x1f0fffff, // ~12 leading zero bits (~4k hashes -> instant local mining)
                pow_limit_bits: 0x207fffff,
                daily_ceiling_base: 50 * UNITS_PER_COIN, // 500 blocks in regtest (high enough for normal tests, easy to test)
                daily_ceiling_floor: UNITS_PER_COIN,
                daily_ceiling_decay_scale: 100 * UNITS_PER_COIN,
                daily_window_secs: 86_400,
                daily_throttle_factor: 10,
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
    pub genesis_bits: u32,
    pub initial_bits: u32,
    pub pow_limit_bits: u32,
    pub daily_ceiling_base: u64,
    pub daily_ceiling_floor: u64,
    pub daily_ceiling_decay_scale: u64,
    pub daily_window_secs: u64,
    pub daily_throttle_factor: u64,
    pub default_seeds: &'static [&'static str],
}

/// Format base units (satoshis) as a decimal COIN string (e.g., 0.10000000 COIN).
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

/// Scheduled subsidy across mined blocks `1..=tip_height` (canonical Genesis #0 is unspendable -> 0).
/// An upper bound, not a measurement of actual coinbase claims.
/// Computed in O(number of halvings) with exact integer math.
pub fn total_mined_supply(tip_height: u64, halving_interval: u64) -> u64 {
    if tip_height == 0 {
        return 0;
    }
    if halving_interval == 0 {
        return tip_height.saturating_mul(INITIAL_SUBSIDY);
    }
    let mut total = 0u64;
    let mut start = 1u64;
    let mut epoch = 0u32;
    while start <= tip_height && epoch < 64 {
        let subsidy = INITIAL_SUBSIDY >> epoch;
        if subsidy == 0 {
            break;
        }
        // Epoch `epoch` covers heights `[epoch * interval, (epoch + 1) * interval - 1]`.
        let epoch_end = (epoch as u64 + 1)
            .saturating_mul(halving_interval)
            .saturating_sub(1);
        let end = tip_height.min(epoch_end);
        if end >= start {
            let count = end - start + 1;
            total = total.saturating_add(count.saturating_mul(subsidy));
        }
        start = epoch_end.saturating_add(1);
        epoch += 1;
    }
    total
}

/// Dynamic 24-hour global emission ceiling (in base units), decaying smoothly as all-time mined COIN grows:
/// `ceiling = max(floor, base * scale / (scale + total_mined))`.
/// Uses pure 128-bit integer arithmetic so every node reaches bit-exact consensus.
pub fn daily_ceiling_units(total_mined_units: u64, params: &NetworkParams) -> u64 {
    if params.daily_ceiling_base == 0 {
        return 0;
    }
    if params.daily_ceiling_decay_scale == 0 {
        return params.daily_ceiling_base.max(params.daily_ceiling_floor);
    }
    let num = (params.daily_ceiling_base as u128)
        .saturating_mul(params.daily_ceiling_decay_scale as u128);
    let den = (params.daily_ceiling_decay_scale as u128)
        .saturating_add(total_mined_units as u128)
        .max(1);
    ((num / den) as u64).max(params.daily_ceiling_floor)
}
