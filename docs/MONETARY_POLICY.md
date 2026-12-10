# Mainnet v2 Monetary Policy & Emission Schedule

This document specifies the exact consensus-enforced monetary parameters implemented in [`src/constants.rs`](../src/constants.rs) for **The Coin (`COIN`) Mainnet v2** (`CON2`, Protocol `70017`).

## Core Consensus Parameters

| Parameter | Constant / Formula | Mainnet v2 Value |
| --- | --- | --- |
| **Smallest Unit** | `UNITS_PER_COIN` | `100,000,000` (`10^8` base units = 8 decimals) |
| **Maximum Supply** | `MAX_SUPPLY` | `42,000.00000000 COIN` (`4.2 × 10^12` base units) |
| **Genesis Premine** | Block `#0` | `0.00000000 COIN` (fair launch) |
| **Initial Block Subsidy** | `INITIAL_SUBSIDY` | `0.10000000 COIN` (`10,000,000` base units) |
| **Halving Interval** | `halving_interval` | `210,000` blocks (`INITIAL_SUBSIDY >> (height / 210_000)`) |
| **Target Block Time** | `target_block_time_secs` | `600` seconds (10 minutes) |
| **Difficulty Retarget** | `retarget_interval` | Every `12` blocks (~2 hours, clamped `4x`) |
| **PoW Floor (`pow_limit_bits`)** | `0x1d07ffff` | ~537M expected hashes minimum |
| **Coinbase Maturity** | `coinbase_maturity` | `6` confirmations |
| **Dynamic 24h Ceiling** | `daily_ceiling_units` | `max(1.0 COIN, 15.0 * 500 / (500 + total_mined))` (128-bit integer math) |
| **24h Ceiling Throttle** | `daily_throttle_factor` | `10x` harder PoW difficulty (non-compounding, rolling 86,400s window) |

## Integer Halving Supply Math

Because block subsidies right-shift cleanly in integer base units (`10_000_000 >> epoch`), rewards run across **24 epochs** (blocks `1..=5,039,999`) before reaching `0`:

| Epoch | Block Heights | Subsidy / Block | Epoch Supply | Cumulative Supply |
| --- | --- | ---: | ---: | ---: |
| 0 | `1 – 209,999` | `0.10000000 COIN` | `20,999.90000000` | `20,999.90000000` (50.0%) |
| 1 | `210,000 – 419,999` | `0.05000000 COIN` | `10,500.00000000` | `31,499.90000000` (75.0%) |
| 2 | `420,000 – 629,999` | `0.02500000 COIN` | `5,250.00000000` | `36,749.90000000` (87.5%) |
| 3 | `630,000 – 839,999` | `0.01250000 COIN` | `2,625.00000000` | `39,374.90000000` (93.8%) |
| 4 | `840,000 – 1,049,999` | `0.00625000 COIN` | `1,312.50000000` | `40,687.40000000` (96.9%) |
| 5–23 | `1,050,000 – 5,039,999` | `0.00312500` → `0.00000001` | `1,312.48320000` | **`41,999.88320000 COIN`** |

*(Exact final supply is `41,999.88320000 COIN` because Block `#0` is unspendable (`0` premine) and integer right-shifting truncates sub-satoshi fractions, matching Bitcoin Core's emission model.)*

## Simulated Emission Under Continuous 24h Ceiling Mining

Simulating continuous daily mining right up to the rolling 24-hour global ceiling (capped by the 10-minute / `144 blocks/day` difficulty retarget target) yields:

| Elapsed Time | Block Height | Total Supply | % of 42k | Mined / Day | Blocks / Day | Avg Block Interval |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Day 1 | `144` | `14.40 COIN` | `0.03%` | `14.40` | `144` | `10.0 min` |
| Day 30 | `3,331` | `333.10 COIN` | `0.79%` | `9.00` | `90` | `16.0 min` |
| Year 1 | `18,776` | `1,877.60 COIN` | `4.47%` | `3.10` | `31` | `46.5 min` |
| Year 5 | `46,919` | `4,691.90 COIN` | `11.17%` | `1.40` | `14` | `102.9 min` |
| Year 10.57 (`1.0` floor) | `70,000` | `7,000.00 COIN` | `16.67%` | `1.00` | `10` | `144.0 min` |
| Year 48.90 (Halving #1) | `210,000` | `20,999.95 COIN` | `50.00%` | `1.00` | `20` | `72.0 min` |
| Year 77.65 (Halving #2) | `420,000` | `31,499.93 COIN` | `75.00%` | `1.00` | `40` | `36.0 min` |
| Year 92.02 (Halving #3) | `630,000` | `36,749.91 COIN` | `87.50%` | `1.00` | `80` | `18.0 min` |
| Year 99.21 (Halving #4) | `840,000` | `39,374.91 COIN` | `93.75%` | `0.90` | `144` | `10.0 min` |
| Year 179.06 (Final reward) | `5,039,999` | `41,999.88 COIN` | `100.00%` | `0.00` | `144` | `10.0 min` |

### Key Dynamics
- **Instamine resistance:** Only `1,877.6 COIN` (`4.47%`) can be mined in Year 1 even under maximum continuous daily mining.
- **Self-accelerating block cadence across early halvings:** Once the `1.0 COIN/24h` floor is reached at Block `70,000` (~Year 10.6), each subsequent halving doubles the number of blocks permitted per day (`10 → 20 → 40 → 80 → 144`), returning the network permanently to 10-minute blocks at Halving #4 (Epoch 4, `0.00625 COIN/block`).
