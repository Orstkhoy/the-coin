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
    Legacy,        // P2PKH (~148 vB in, 34 vB out)
    NestedSegwit,  // P2SH-P2WPKH (~91 vB in, 32 vB out)
    #[default]
    NativeSegwit,  // P2WPKH (~68 vB in, 31 vB out)
    Taproot,       // P2TR key-path (~58 vB in, 43 vB out)
    P2wshMultisig, // P2WSH 2-of-3 multisig (~105 vB in, 43 vB out)
}

/// Accurate signed input virtual bytes for an `m`-of-`n` P2WSH multisig input.
/// For 2-of-3 P2WSH this returns 105 vB.
pub fn p2wsh_multisig_input_vbytes(m: usize, n: usize) -> u64 {
    let witness_script_len = 3u64.saturating_add((n as u64).saturating_mul(34));
    let ws_varint: u64 = if witness_script_len <= 0xFC { 1 } else { 3 };
    let witness_bytes = 2u64
        .saturating_add((m as u64).saturating_mul(73))
        .saturating_add(ws_varint)
        .saturating_add(witness_script_len);
    // Non-witness input = 41 bytes = 164 weight units
    164u64
        .saturating_add(witness_bytes)
        .saturating_add(3)
        / 4
}

impl ScriptFormat {
    /// Virtual byte weight of one signed input of this script format.
    pub fn input_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 148,
            Self::NestedSegwit => 91,
            Self::NativeSegwit => 68,
            Self::Taproot => 58,
            Self::P2wshMultisig => p2wsh_multisig_input_vbytes(2, 3),
        }
    }

    /// Virtual byte weight of one output of this script format.
    pub fn output_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 34,
            Self::NestedSegwit => 32,
            Self::NativeSegwit => 31,
            Self::Taproot => 43,
            Self::P2wshMultisig => 43,
        }
    }

    /// Fixed transaction header + witness marker/flag overhead in vbytes.
    pub fn fixed_overhead_vbytes(self) -> u64 {
        match self {
            Self::Legacy => 10,
            Self::NestedSegwit | Self::NativeSegwit | Self::Taproot | Self::P2wshMultisig => 11,
        }
    }
}

/// Exact serialized output virtual bytes for a given `scriptPubKey` length (`8 + varint(len) + len`).
pub fn output_vbytes_for_script_len(script_len: usize) -> u64 {
    let varint_len: u64 = match script_len {
        0..=0xFC => 1,
        0xFD..=0xFFFF => 3,
        0x10000..=0xFFFF_FFFF => 5,
        _ => 9,
    };
    8u64.saturating_add(varint_len)
        .saturating_add(script_len as u64)
}

/// Estimate transaction virtual bytes (`vbytes`) for `n_inputs` and `n_outputs`.
pub fn estimate_tx_vbytes(n_inputs: usize, n_outputs: usize, format: ScriptFormat) -> u64 {
    format
        .fixed_overhead_vbytes()
        .saturating_add((n_inputs as u64).saturating_mul(format.input_vbytes()))
        .saturating_add((n_outputs as u64).saturating_mul(format.output_vbytes()))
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
    let non_change_outputs_vbytes = (nb_outputs_without_change as u64)
        .checked_mul(change_format.output_vbytes())
        .ok_or_else(|| "output vbytes calculation overflow".to_string())?;
    select_coins_with_outputs_vbytes(
        candidates,
        target_amount,
        fee_rate_sat_per_vb,
        non_change_outputs_vbytes,
        input_format,
        change_format,
        strategy,
    )
}

/// Select UTXOs accounting for exact pre-computed non-change output vbytes
/// (e.g. recipient output script weight + actual `OP_RETURN` memo output weight).
pub fn select_coins_with_outputs_vbytes(
    candidates: &[CoinCandidate],
    target_amount: u64,
    fee_rate_sat_per_vb: u64,
    non_change_outputs_vbytes: u64,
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
            non_change_outputs_vbytes,
            input_format,
            change_format,
        ),
        PickingStrategy::DeepFirst => select_coins_ordered(
            candidates,
            target_amount,
            fee_rate,
            non_change_outputs_vbytes,
            input_format,
            change_format,
            true,
        ),
        PickingStrategy::Merge => select_coins_ordered(
            candidates,
            target_amount,
            fee_rate,
            non_change_outputs_vbytes,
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
    non_change_outputs_vbytes: u64,
    input_format: ScriptFormat,
    change_format: ScriptFormat,
) -> Result<CoinSelectionResult, String> {
    const TOTAL_TRIES: usize = 100_000;
    const LONG_TERM_FEES: i128 = 20;

    let fixed_size = input_format.fixed_overhead_vbytes();
    let one_output_size = change_format.output_vbytes();
    let signed_utxo_size = input_format.input_vbytes();
    let change_size = one_output_size;
    let signed_change_size = change_format.input_vbytes();
    let effective_fees = fee_per_vb as i128;
    let change_vbytes = signed_change_size
        .checked_add(change_size)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let cost_of_change = effective_fees
        .checked_mul(change_vbytes as i128)
        .ok_or_else(|| "fee calculation overflow".to_string())?;

    let base_vbytes = fixed_size
        .checked_add(non_change_outputs_vbytes)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    // Ensure base fee does not overflow u64 either.
    let _ = base_vbytes
        .checked_mul(fee_per_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let _ = signed_utxo_size
        .checked_mul(fee_per_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;

    #[derive(Clone, Copy)]
    struct EffectiveUtxo {
        index: usize,
        input_vbytes: u64,
        effective_fees: i128,
        long_term_fees: i128,
        effective_value: i128,
    }

    let mut current_available_value: i128 = 0;
    let mut effective_utxos = Vec::new();
    for (i, c) in candidates.iter().enumerate() {
        let c_in_vbytes = c.script_format.input_vbytes();
        let _ = c_in_vbytes
            .checked_mul(fee_per_vb)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        let out_effective_fees = effective_fees
            .checked_mul(c_in_vbytes as i128)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        let out_effective_value = c.value as i128 - out_effective_fees;
        if out_effective_value > 0 {
            let out_long_term_fees = LONG_TERM_FEES * c_in_vbytes as i128;
            effective_utxos.push(EffectiveUtxo {
                index: i,
                input_vbytes: c_in_vbytes,
                effective_fees: out_effective_fees,
                long_term_fees: out_long_term_fees,
                effective_value: out_effective_value,
            });
            current_available_value = current_available_value
                .checked_add(out_effective_value)
                .ok_or_else(|| "value calculation overflow".to_string())?;
        }
    }

    let not_input_fees = effective_fees
        .checked_mul(base_vbytes as i128)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let actual_target = not_input_fees
        .checked_add(amount as i128)
        .ok_or_else(|| "target calculation overflow".to_string())?;

    if current_available_value < actual_target {
        return select_coins_ordered(
            candidates,
            amount,
            fee_per_vb,
            non_change_outputs_vbytes,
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
            || current_value > actual_target.saturating_add(cost_of_change)
            || waste_gt_best
        {
            backtrack = true;
        } else if current_value >= actual_target {
            current_waste = current_waste.saturating_add(current_value - actual_target);
            if current_waste <= best_waste {
                best_selection = current_selection.clone();
                best_selection.resize(effective_utxos.len(), false);
                best_waste = current_waste;
            }
            current_waste = current_waste.saturating_sub(current_value - actual_target);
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
        let mut inputs_vbytes: u64 = 0;
        for (i, take) in best_selection.iter().enumerate() {
            if *take {
                let eu = effective_utxos[i];
                let c = candidates[eu.index].clone();
                total = total
                    .checked_add(c.value)
                    .ok_or_else(|| "input total overflow".to_string())?;
                inputs_vbytes = inputs_vbytes
                    .checked_add(eu.input_vbytes)
                    .ok_or_else(|| "vbytes calculation overflow".to_string())?;
                selected.push(c);
            }
        }
        let has_witness = selected
            .iter()
            .any(|c| c.script_format != ScriptFormat::Legacy);
        let eff_fixed = if has_witness {
            11
        } else {
            fixed_size
        };
        let vbytes = eff_fixed
            .checked_add(non_change_outputs_vbytes)
            .and_then(|v| v.checked_add(inputs_vbytes))
            .ok_or_else(|| "vbytes calculation overflow".to_string())?;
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
        non_change_outputs_vbytes,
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
    non_change_outputs_vbytes: u64,
    input_format: ScriptFormat,
    change_format: ScriptFormat,
    by_height: bool,
) -> Result<CoinSelectionResult, String> {
    let fixed = input_format.fixed_overhead_vbytes();
    let per_out = change_format.output_vbytes();

    let mut vbytes = fixed
        .checked_add(non_change_outputs_vbytes)
        .ok_or_else(|| "vbytes calculation overflow".to_string())?;
    let mut fee = vbytes
        .checked_mul(fee_per_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let per_out_fee = per_out
        .checked_mul(fee_per_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;

    // Exclude uneconomical/dust UTXOs whose value does not strictly exceed their own input fee,
    // using each candidate's own script format input weight.
    let mut ordered: Vec<CoinCandidate> = Vec::new();
    for c in candidates {
        let c_in_fee = c
            .script_format
            .input_vbytes()
            .checked_mul(fee_per_vb)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        if c.value > c_in_fee {
            ordered.push(c.clone());
        }
    }
    if by_height {
        ordered.sort_by_key(|c| c.height);
    } else {
        ordered.sort_by_key(|c| c.value);
    }

    let mut total: u64 = 0;
    let mut selected = Vec::new();
    let mut saw_witness = input_format != ScriptFormat::Legacy;

    for c in ordered {
        let required = amount
            .checked_add(fee)
            .ok_or_else(|| "required amount overflow".to_string())?;
        if total >= required {
            break;
        }
        let c_in_vbytes = c.script_format.input_vbytes();
        let c_in_fee = c_in_vbytes
            .checked_mul(fee_per_vb)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        if !saw_witness && c.script_format != ScriptFormat::Legacy {
            saw_witness = true;
            if fixed < 11 {
                let extra = 11 - fixed;
                vbytes = vbytes
                    .checked_add(extra)
                    .ok_or_else(|| "vbytes calculation overflow".to_string())?;
                fee = fee
                    .checked_add(
                        extra
                            .checked_mul(fee_per_vb)
                            .ok_or_else(|| "fee calculation overflow".to_string())?,
                    )
                    .ok_or_else(|| "fee calculation overflow".to_string())?;
            }
        }
        total = total
            .checked_add(c.value)
            .ok_or_else(|| "input total overflow".to_string())?;
        selected.push(c);
        vbytes = vbytes
            .checked_add(c_in_vbytes)
            .ok_or_else(|| "vbytes calculation overflow".to_string())?;
        fee = fee
            .checked_add(c_in_fee)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
    }

    let required = amount
        .checked_add(fee)
        .ok_or_else(|| "required amount overflow".to_string())?;
    if total < required {
        return Err(format!(
            "insufficient funds: available={}, required={}",
            total, required
        ));
    }

    let dust_or_change_cost = per_out_fee
        .checked_add(546)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let leftover = total.saturating_sub(required);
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
        vbytes = vbytes
            .checked_add(per_out)
            .ok_or_else(|| "vbytes calculation overflow".to_string())?;
        fee = fee
            .checked_add(per_out_fee)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        let final_required = amount
            .checked_add(fee)
            .ok_or_else(|| "required amount overflow".to_string())?;
        let change_amount = total.saturating_sub(final_required);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_rate_overflow_returns_error_instead_of_panicking() {
        let candidates = vec![CoinCandidate {
            txid: [1u8; 32],
            vout: 0,
            value: 100_000_000,
            height: 1,
            script_format: ScriptFormat::NativeSegwit,
        }];
        for strat in [
            PickingStrategy::CoinSelectBnb,
            PickingStrategy::DeepFirst,
            PickingStrategy::Merge,
        ] {
            let res = select_coins(
                &candidates,
                10_000,
                u64::MAX,
                1,
                ScriptFormat::NativeSegwit,
                ScriptFormat::NativeSegwit,
                strat,
            );
            assert!(res.is_err(), "expected overflow error for {strat:?}");
        }
    }

    #[test]
    fn outputs_vbytes_accounts_for_larger_memo_and_recipient_script() {
        let candidates = vec![CoinCandidate {
            txid: [2u8; 32],
            vout: 0,
            value: 100_000,
            height: 1,
            script_format: ScriptFormat::NativeSegwit,
        }];
        let small = select_coins_with_outputs_vbytes(
            &candidates,
            50_000,
            10,
            31, // P2WPKH only
            ScriptFormat::NativeSegwit,
            ScriptFormat::NativeSegwit,
            PickingStrategy::Merge,
        )
        .unwrap();
        let with_memo = select_coins_with_outputs_vbytes(
            &candidates,
            50_000,
            10,
            43 + 92, // P2TR recipient (43 vB) + 80-byte OP_RETURN (92 vB)
            ScriptFormat::NativeSegwit,
            ScriptFormat::NativeSegwit,
            PickingStrategy::Merge,
        )
        .unwrap();
        assert_eq!(with_memo.estimated_vbytes - small.estimated_vbytes, (43 + 92) - 31);
        assert_eq!(with_memo.fee - small.fee, ((43 + 92) - 31) * 10);
    }

    #[test]
    fn filters_uneconomical_dust_utxos_across_all_strategies() {
        // At 10 sat/vB, a NativeSegwit input (68 vB) costs 680 sat.
        // The 500-sat and 680-sat UTXOs are uneconomical and must never be selected.
        let candidates = vec![
            CoinCandidate {
                txid: [1u8; 32],
                vout: 0,
                value: 500,
                height: 1,
                script_format: ScriptFormat::NativeSegwit,
            },
            CoinCandidate {
                txid: [2u8; 32],
                vout: 0,
                value: 680,
                height: 2,
                script_format: ScriptFormat::NativeSegwit,
            },
            CoinCandidate {
                txid: [3u8; 32],
                vout: 0,
                value: 20_000,
                height: 10,
                script_format: ScriptFormat::NativeSegwit,
            },
        ];
        for strat in [
            PickingStrategy::CoinSelectBnb,
            PickingStrategy::DeepFirst,
            PickingStrategy::Merge,
        ] {
            let res = select_coins(
                &candidates,
                10_000,
                10,
                1,
                ScriptFormat::NativeSegwit,
                ScriptFormat::NativeSegwit,
                strat,
            )
            .unwrap();
            assert_eq!(res.selected.len(), 1, "strategy {strat:?} should skip dust");
            assert_eq!(res.selected[0].value, 20_000);
        }
    }

    #[test]
    fn p2wsh_multisig_vbytes_estimates_are_accurate() {
        assert_eq!(p2wsh_multisig_input_vbytes(2, 3), 105);
        assert_eq!(ScriptFormat::P2wshMultisig.input_vbytes(), 105);
        assert_eq!(ScriptFormat::P2wshMultisig.output_vbytes(), 43);
        assert_eq!(ScriptFormat::P2wshMultisig.fixed_overhead_vbytes(), 11);
    }
}
