# Mainnet v2 Monetary Policy & Emission Schedule

This document specifies the exact consensus-enforced monetary parameters implemented in [`src/constants.rs`](../src/constants.rs) for **The Coin (`COIN`) Mainnet v2** (`CON2`, Protocol `70017`).

## Core Consensus Parameters

| Parameter | Constant / Formula | Mainnet v2 Value |
| --- | --- | --- |
| **Smallest Unit** | `UNITS_PER_COIN` | `100,000,000` (`10^8` base units = 8 decimals) |
| **Nominal Maximum Supply** | `MAX_SUPPLY` | `42,000.00000000 COIN` (`4.2 × 10^12` base units); exact scheduled subsidy bound below |
| **Genesis Premine** | Block `#0` | `0.00000000 COIN` (fair launch) |
| **Initial Block Subsidy** | `INITIAL_SUBSIDY` | `0.10000000 COIN` (`10,000,000` base units) |
| **Halving Interval** | `halving_interval` | `210,000` blocks (`INITIAL_SUBSIDY >> (height / 210_000)`) |
| **Target Block Time** | `target_block_time_secs` | `600` seconds (10 minutes) |
| **Difficulty Retarget** | `retarget_interval` | Every `12` blocks (~2 hours, clamped `4x`) |
| **PoW Floor (`pow_limit_bits`)** | `0x1d07ffff` | ~537M expected hashes minimum |
| **Coinbase Maturity** | `coinbase_maturity` | `6` confirmations |
| **Dynamic 24h Subsidy Threshold** | `daily_ceiling_units` | `max(1.0 COIN, 15.0 * 500 / (500 + scheduled_subsidy))` (128-bit integer math in base units) |
| **24h Threshold Throttle** | `daily_throttle_factor` | `10x` harder PoW target where representable (non-compounding, rolling 86,400s tip-time window) |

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

The exact **maximum scheduled subsidy** is `41,999.88320000 COIN`, because Block `#0` is unspendable (`0` premine) and integer right-shifting truncates fractional base units. This bound assumes every scheduled subsidy is claimed. Actual issued and circulating amounts can be smaller (underclaims, provably unspendable outputs); transaction fees redistribute existing units and do not increase the scheduled issuance. From height `5,040,000`, the subsidy is zero and miners may claim transaction fees.

## What the 24-hour threshold does (and does not do)

- The threshold is based on the sum of scheduled subsidies since genesis, even if a miner chose to claim less. The legacy API names `total_mined_units` and `mined_24h_units` refer to scheduled subsidies, not actual coinbase claims or circulating supply.
- When the rolling scheduled subsidy reaches the threshold, the **next block** requires a target up to 10× harder than the unthrottled retarget base, subject to integer/compact-target representation and the minimum target. Meeting that harder target remains possible; the threshold is not a hard issuance cap or a cap on blocks per day.
- The window refers to the current chain tip's timestamp. The cooldown indicates the earliest included subsidy expiry in that timeline, not a wall-clock countdown guaranteeing recovery. With no advancing tip or if remaining subsidies still exceed the threshold, the throttle can remain active.
- Mainnet preserves the historical window/retarget behavior before audit-rule activation at height `100,000`; the activated rules use the exact inclusive-tip, exclusive-lower-bound time window. See the [v0.7.3 protocol audit](protocol-audit-v0.7.3.md) for compatibility details.

## Timing and supply projections

Proof-of-work block arrival varies with hash rate, retargets, timestamps, and the active throttle. A block target of 600 seconds is not a guaranteed minimum or maximum interval. Therefore one cannot infer a guaranteed one-year issuance amount, halving calendar date, or final emission date from the protocol.

For orientation only, under a fixed average of exactly 600 seconds per block (144 per day), height 210,000 would arrive after about 4 years and height 5,039,999 after about 95.9 years (365-day years). The scenario is arithmetic, not a throttle simulation or a forecast. The height-based supply table above, unlike a time projection, follows directly from the integer subsidy rule.
