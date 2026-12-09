//! UTXO Coin Selection Strategies (`CoinSelect` Branch-and-Bound, `DeepFirst`, `Merge`)
//! and per-input/output virtual byte size estimation.
//!
//! Ported directly from `LedgerHQ/wallet-btc/src/pickingstrategies/`
//! (`CoinSelect.ts`, `DeepFirst.ts`, `Merge.ts`), originally adapted from Bitcoin Core's
//! `SelectCoinsBnB` and Ledger Core's `BitcoinLikeStrategyUtxoPicker.cpp`.

use serde::{Deserialize, Serialize};

/// Address / script format used to accurately compute input & output virtual byte weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScriptFormat {
    Legacy,       // P2PKH (~148 vB in, 34 vB out)
    NestedSegwit, // P2SH-P2WPKH (~91 vB in, 32 vB out)
    #[default]
    NativeSegwit, // P2WPKH (~68 vB in, 31 vB out)
    Taproot,      // P2TR key-path (~58 vB in, 43 vB out)
}

impl ScriptFormat {
    /// Virtual byte weight of one signed input of this script format.
    pub fn input_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 148,
            Self::NestedSegwit => 91,
            Self::NativeSegwit => 68,
            Self::Taproot => 58,
        }
    }

    /// Virtual byte weight of one output of this script format.
    pub fn output_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 34,
            Self::NestedSegwit => 32,
            Self::NativeSegwit => 31,
            Self::Taproot => 43,
        }
    }

    /// Fixed transaction header + witness marker/flag overhead in vbytes.
    pub fn fixed_overhead_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 10,
            Self::NestedSegwit | Self::NativeSegwit | Self::Taproot => 11,
        }
    }
}

/// Estimate transaction virtual bytes (`vbytes`) for `n_inputs` and `n_outputs`.
pub fn estimate_tx_vbytes(n_inputs: usize, n_outputs: usize, format: ScriptFormat) -> u64 {
    format.fixed_overhead_vbytes()
        + (n_inputs as u64) * format.input_vbytes()
        + (n_outputs as u64) * format.output_vbytes()
}

/// A spendable UTXO candidate passed into Ledger's picking strategies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinCandidate {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
    pub height: u64,
    pub script_format: ScriptFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PickingStrategy {
    /// Bitcoin Core Branch-and-Bound (`CoinSelect.ts`), minimizing waste and avoiding change
    /// when an exact/near-exact match exists; falls back to `Merge`.
    #[default]
    CoinSelectBnb,
    /// Oldest-first (`DeepFirst.ts`), ordered by block height ascending.
    DeepFirst,
    /// Smallest-value-first (`Merge.ts`), consolidating small UTXOs.
    Merge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSelectionResult {
    pub selected: Vec<CoinCandidate>,
    pub total_input_value: u64,
    pub fee: u64,
    pub need_change_output: bool,
    pub change_amount: u64,
    pub estimated_vbytes: u64,
}

/// Select UTXOs using the requested Ledger `PickingStrategy`.
/// `fee_rate_sat_per_vb` is integer satoshis/units per vbyte (minimum 1).
pub fn select_coins(
    candidates: &[CoinCandidate],
    target_amount: u64,
    fee_rate_sat_per_vb: u64,
    nb_outputs_without_change: usize,
    input_format: ScriptFormat,
    change_format: ScriptFormat,
    strategy: PickingStrategy,
) -> Result<CoinSelectionResult, String> {
    let fee_rate = fee_rate_sat_per_vb.max(1);
    match strategy {
        PickingStrategy::CoinSelectBnb => select_coins_bnb(
            candidates,
            target_amount,
            fee_rate,
            nb_outputs_without_change,
            input_format,
            change_format,
        ),
        PickingStrategy::DeepFirst => select_coins_ordered(
            candidates,
            target_amount,
            fee_rate,
            nb_outputs_without_change,
            input_format,
            change_format,
            true,
        ),
        PickingStrategy::Merge => select_coins_ordered(
            candidates,
            target_amount,
            fee_rate,
            nb_outputs_without_change,
            input_format,
            change_format,
            false,
        ),
    }
}

/// Port of `LedgerHQ/wallet-btc/src/pickingstrategies/CoinSelect.ts` (Branch-and-Bound).
fn select_coins_bnb(
    candidates: &[CoinCandidate],
    amount: u64,
    fee_per_vb: u64,
    nb_outputs_without_change: usize,
    input_format: ScriptFormat,
    change_format: ScriptFormat,
) -> Result<CoinSelectionResult, String> {
    const TOTAL_TRIES: usize = 100_000;
    const LONG_TERM_FEES: i128 = 20;

    let fixed_size = input_format.fixed_overhead_vbytes();
    let one_output_size = change_format.output_vbytes();
    let signed_utxo_size = input_format.input_vbytes();

    let change_size = one_output_size;
    let signed_change_size = signed_utxo_size;
    let effective_fees = fee_per_vb as i128;
    let cost_of_change = effective_fees * (signed_change_size + change_size) as i128;

    #[derive(Clone, Copy)]
    struct EffectiveUtxo {
        index: usize,
        effective_fees: i128,
        long_term_fees: i128,
        effective_value: i128,
    }

    let mut current_available_value: i128 = 0;
    let mut effective_utxos = Vec::new();
    for (i, c) in candidates.iter().enumerate() {
        let out_effective_fees = effective_fees * signed_utxo_size as i128;
        let out_effective_value = c.value as i128 - out_effective_fees;
        if out_effective_value > 0 {
            let out_long_term_fees = LONG_TERM_FEES * signed_utxo_size as i128;
            effective_utxos.push(EffectiveUtxo {
                index: i,
                effective_fees: out_effective_fees,
                long_term_fees: out_long_term_fees,
                effective_value: out_effective_value,
            });
            current_available_value += out_effective_value;
        }
    }

    let not_input_fees =
        effective_fees * (fixed_size + one_output_size * nb_outputs_without_change as u64) as i128;
    let actual_target = not_input_fees + amount as i128;

    if current_available_value < actual_target {
        return select_coins_ordered(
            candidates,
            amount,
            fee_per_vb,
            nb_outputs_without_change,
            input_format,
            change_format,
            false,
        );
    }

    effective_utxos.sort_by(|a, b| b.effective_value.cmp(&a.effective_value));

    let mut current_value: i128 = 0;
    let mut current_selection: Vec<bool> = Vec::with_capacity(effective_utxos.len());
    let mut current_waste: i128 = 0;
    let mut best_waste: i128 = i128::MAX;
    let mut best_selection: Vec<bool> = Vec::new();

    for _ in 0..TOTAL_TRIES {
        let mut backtrack = false;
        let waste_gt_best = !effective_utxos.is_empty()
            && current_waste > best_waste
            && effective_utxos[0].effective_fees - effective_utxos[0].long_term_fees > 0;

        if current_value + current_available_value < actual_target
            || current_value > actual_target + cost_of_change
            || waste_gt_best
        {
            backtrack = true;
        } else if current_value >= actual_target {
            current_waste += current_value - actual_target;
            if current_waste <= best_waste {
                best_selection = current_selection.clone();
                best_selection.resize(effective_utxos.len(), false);
                best_waste = current_waste;
            }
            current_waste -= current_value - actual_target;
            backtrack = true;
        }

        if backtrack {
            while let Some(false) = current_selection.last().copied() {
                current_selection.pop();
                let idx = current_selection.len();
                current_available_value += effective_utxos[idx].effective_value;
            }
            if current_selection.is_empty() {
                break;
            }
            let last_idx = current_selection.len() - 1;
            current_selection[last_idx] = false;
            let eu = effective_utxos[last_idx];
            current_value -= eu.effective_value;
            current_waste -= eu.effective_fees - eu.long_term_fees;
        } else {
            let idx = current_selection.len();
            if idx >= effective_utxos.len() {
                break;
            }
            let eu = effective_utxos[idx];
            current_available_value -= eu.effective_value;

            if idx > 0
                && !current_selection[idx - 1]
                && eu.effective_value == effective_utxos[idx - 1].effective_value
                && eu.effective_fees == effective_utxos[idx - 1].effective_fees
            {
                current_selection.push(false);
            } else {
                current_selection.push(true);
                current_value += eu.effective_value;
                current_waste += eu.effective_fees - eu.long_term_fees;
            }
        }
    }

    if !best_selection.is_empty() {
        let mut selected = Vec::new();
        let mut total: u64 = 0;
        for (i, take) in best_selection.iter().enumerate() {
            if *take {
                let c = candidates[effective_utxos[i].index].clone();
                total = total.saturating_add(c.value);
                selected.push(c);
            }
        }
        let vbytes = estimate_tx_vbytes(selected.len(), nb_outputs_without_change, input_format);
        let fee = total.saturating_sub(amount);
        return Ok(CoinSelectionResult {
            selected,
            total_input_value: total,
            fee,
            need_change_output: false,
            change_amount: 0,
            estimated_vbytes: vbytes,
        });
    }

    // Fallback to Merge strategy exactly as LedgerHQ/wallet-btc CoinSelect.ts does.
    select_coins_ordered(
        candidates,
        amount,
        fee_per_vb,
        nb_outputs_without_change,
        input_format,
        change_format,
        false,
    )
}

/// Port of `LedgerHQ/wallet-btc/src/pickingstrategies/DeepFirst.ts` (`by_height = true`)
/// and `Merge.ts` (`by_height = false`).
fn select_coins_ordered(
    candidates: &[CoinCandidate],
    amount: u64,
    fee_per_vb: u64,
    nb_outputs_without_change: usize,
    input_format: ScriptFormat,
    change_format: ScriptFormat,
    by_height: bool,
) -> Result<CoinSelectionResult, String> {
    let mut ordered = candidates.to_vec();
    if by_height {
        ordered.sort_by_key(|c| c.height);
    } else {
        ordered.sort_by_key(|c| c.value);
    }

    let fixed = input_format.fixed_overhead_vbytes();
    let per_in = input_format.input_vbytes();
    let per_out = change_format.output_vbytes();

    let mut vbytes = fixed + per_out * nb_outputs_without_change as u64;
    let mut fee = vbytes * fee_per_vb;
    let mut total: u64 = 0;
    let mut selected = Vec::new();

    for c in ordered {
        if total >= amount.saturating_add(fee) {
            break;
        }
        total = total.saturating_add(c.value);
        selected.push(c);
        vbytes += per_in;
        fee += per_in * fee_per_vb;
    }

    if total < amount.saturating_add(fee) {
        return Err(format!(
            "insufficient funds: available={}, required={}",
            total,
            amount.saturating_add(fee)
        ));
    }

    let dust_or_change_cost = per_out * fee_per_vb + 546;
    let leftover = total.saturating_sub(amount.saturating_add(fee));
    if leftover < dust_or_change_cost {
        // Absorb small leftover into fee (no change output)
        let final_fee = total.saturating_sub(amount);
        Ok(CoinSelectionResult {
            selected,
            total_input_value: total,
            fee: final_fee,
            need_change_output: false,
            change_amount: 0,
            estimated_vbytes: vbytes,
        })
    } else {
        vbytes += per_out;
        fee += per_out * fee_per_vb;
        let change_amount = total.saturating_sub(amount.saturating_add(fee));
        Ok(CoinSelectionResult {
            selected,
            total_input_value: total,
            fee,
            need_change_output: true,
            change_amount,
            estimated_vbytes: vbytes,
        })
    }
}
