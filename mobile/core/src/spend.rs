use super::*;
use bitcoin::{Amount, Psbt};
use miniscript::{Descriptor, DescriptorPublicKey};
use std::collections::HashSet;
use std::str::FromStr;
use the_coin::standalone_wallet::AccountScheme;
use the_coin::{
    constants::{parse_coins, MAX_SUPPLY},
    ledger::{
        coin_select::PickingStrategy,
        networks::to_bitcoin_network,
        psbt_signer::{
            combine_psbts, decode_psbt_json, finalize_psbt, parse_psbt_any,
            sign_psbt_with_raw_key, sign_psbt_with_xpriv,
        },
    },
    standalone_wallet::{create_batch_psbt_for_account, create_psbt_for_account},
    transaction::{Transaction, TxOutput},
};

pub(super) fn parse(v: &Value) -> Result<Psbt> {
    let s = string(v, "psbt")?;
    if s.len() > 5_600_000 {
        return Err("PSBT too large".into());
    }
    parse_psbt_any(s)
}

// Bind amounts and scripts used for review and signing to the actual COIN outpoints.
// Bitcoin's displayed txid and its hash of the wire transaction are both different.
pub(super) fn prevouts(psbt: &Psbt) -> Result<Vec<TxOutput>> {
    if psbt.inputs.is_empty() || psbt.outputs.is_empty() {
        return Err("Empty transaction".into());
    }
    let mut seen = HashSet::new();
    let mut inputs = Vec::new();
    for (i, p) in psbt.inputs.iter().enumerate() {
        let op = psbt.unsigned_tx.input[i].previous_output;
        if !seen.insert(op) {
            return Err("Duplicate outpoint".into());
        }
        let parent = p.non_witness_utxo.as_ref().ok_or(
            "Include the full COIN parent transaction for every input to verify the fee offline",
        )?;
        let native = Transaction::from_bitcoin_tx(parent).map_err(|e| e.to_string())?;
        if native.txid() != op.txid.to_byte_array() {
            return Err(format!("COIN parent transaction mismatch at input {i}"));
        }
        let output = parent
            .output
            .get(op.vout as usize)
            .ok_or("Previous output missing")?;
        if p.witness_utxo.as_ref().is_some_and(|w| w != output) {
            return Err("Witness amount or script differs from parent".into());
        }
        if p.sighash_type
            .is_some_and(|s| s.to_u32() != 1 && !(output.script_pubkey.is_p2tr() && s.to_u32() == 0))
        {
            return Err("Signing requires SIGHASH_ALL or Taproot DEFAULT".into());
        }
        inputs.push(native.outputs[op.vout as usize].clone());
    }
    let sum = |xs: Vec<u64>| {
        xs.iter()
            .try_fold(0u64, |acc, v| acc.checked_add(*v))
            .filter(|n| *n <= MAX_SUPPLY)
            .ok_or("Amount outside monetary range")
    };
    let total_in = sum(inputs.iter().map(|o| o.value).collect())?;
    let total_out = sum(
        psbt.unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .collect(),
    )?;
    if total_out > total_in {
        return Err("Outputs exceed inputs".into());
    }
    Ok(inputs)
}

pub(super) fn review(p: &Psbt, net: Network) -> Value {
    let mut result = decode_psbt_json(p, net);
    for (i, o) in p.unsigned_tx.output.iter().enumerate() {
        result["outputs"][i]["script"] = json!(hex::encode(o.script_pubkey.as_bytes()));
    }
    for (i, input) in p.unsigned_tx.input.iter().enumerate() {
        result["inputs"][i]["txid"] = json!(hex::encode(input.previous_output.txid.to_byte_array()));
    }
    result
}

// Ledger's picker estimates Bitcoin wire vbytes. COIN charges for its native script and
// witness serialization. Price the actual recipient, memo and selected inputs before review.
fn signed_vbytes(p: &Psbt, a: &WalletAccount) -> Result<u64> {
    let native = Transaction::from_bitcoin_tx(&p.unsigned_tx).map_err(|e| e.to_string())?;
    let policy = a.to_ledger_policy()?;
    let desc = Descriptor::<DescriptorPublicKey>::from_str(
        &policy.get_descriptor(false).map_err(|e| format!("{e:?}"))?,
    )
    .map_err(|e| e.to_string())?
    .at_derivation_index(0)
    .map_err(|e| e.to_string())?;
    let satisfaction = desc
        .max_weight_to_satisfy()
        .map_err(|e| e.to_string())?
        .to_wu();
    // Native pushes have a five-byte header. Native witness item counts and lengths take
    // four bytes each. Include the marker/flag and conservative stack overhead for policies.
    let extra = match a.scheme {
        AccountScheme::LegacyBip44 => 32,
        AccountScheme::NestedSegwitBip49 => 32,
        AccountScheme::NativeSegwitBip84 => 12,
        AccountScheme::TaprootBip86 => 8,
        _ => 32 + 4 * (a.policy_keys.len() as u64 + 3),
    };
    Ok((native.weight() as u64 + 2 + (satisfaction + extra) * p.inputs.len() as u64).div_ceil(4))
}

pub(super) fn run(v: &Value) -> Result<Value> {
    let op = string(v, "op")?;
    let net: Network = arg(v, "network")?;
    let mut p = match op {
        "build" => {
            let mut a = account(v)?;
            if a.network != net {
                return Err("Wrong network".into());
            }
            a.utxo_cache = arg(v, "utxos")?;
            let mut seen = HashSet::new();
            for u in &a.utxo_cache {
                if u.index >= 1 << 31
                    || u.value > MAX_SUPPLY
                    || !seen.insert((u.txid.clone(), u.vout))
                {
                    return Err("Invalid UTXO".into());
                }
            }
            if a.utxo_cache
                .iter()
                .try_fold(0u64, |s, u| s.checked_add(u.value))
                .filter(|x| *x <= MAX_SUPPLY)
                .is_none()
            {
                return Err("Invalid balance".into());
            }
            let rate: u64 = arg(v, "rate")?;
            let sweep = v.get("sweep").and_then(Value::as_bool).unwrap_or(false);
            if sweep {
                if !(1..=1_000_000).contains(&rate) {
                    return Err("Check fee rate".into());
                }
                let memo = v.get("memo").and_then(Value::as_str).unwrap_or("").as_bytes();
                if memo.len() > 80 {
                    return Err("Memo exceeds 80 bytes".into());
                }
                let recipient = string(v, "recipient")?;
                let rbf = v.get("rbf").and_then(Value::as_bool).unwrap_or(true);
                let (mut p, _) = create_batch_psbt_for_account(
                    &a,
                    &[(recipient.to_string(), 0)],
                    true,
                    1,
                    rbf,
                    0,
                    (!memo.is_empty()).then(|| memo.to_vec()),
                    PickingStrategy::Merge,
                    None,
                )?;
                let total_in = prevouts(&p)?.iter().map(|o| o.value).sum::<u64>();
                let fee = rate
                    .checked_mul(signed_vbytes(&p, &a)?)
                    .ok_or("Fee overflow")?;
                let send_amount = total_in
                    .checked_sub(fee)
                    .filter(|n| *n >= 546)
                    .ok_or("Insufficient funds to sweep after fee")?;
                p.unsigned_tx.output[0].value = Amount::from_sat(send_amount);
                p
            } else {
                let amount = parse_coins(string(v, "amount")?).map_err(|_| "Invalid COIN amount")?;
                if !(546..=MAX_SUPPLY).contains(&amount) || !(1..=1_000_000).contains(&rate) {
                    return Err("Check amount (minimum 546 base units) and fee rate".into());
                }
                let memo = v.get("memo").and_then(Value::as_str).unwrap_or("").as_bytes();
                if memo.len() > 80 {
                    return Err("Memo exceeds 80 bytes".into());
                }
                let strategy = match string(v, "strategy")? {
                    "CoinSelect" => PickingStrategy::CoinSelectBnb,
                    "DeepFirst" => PickingStrategy::DeepFirst,
                    "Merge" => PickingStrategy::Merge,
                    _ => return Err("Unknown picking strategy".into()),
                };
                let mut reserve = 0;
                loop {
                    let target = amount
                        .checked_add(reserve)
                        .filter(|n| *n <= MAX_SUPPLY)
                        .ok_or("Insufficient funds for fee")?;
                    let (mut p, _) = create_psbt_for_account(
                        &a,
                        string(v, "recipient")?,
                        target,
                        rate,
                        arg(v, "rbf")?,
                        0,
                        (!memo.is_empty()).then(|| memo.to_vec()),
                        strategy,
                    )?;
                    p.unsigned_tx.output[0].value = Amount::from_sat(amount);
                    let available = prevouts(&p)?.iter().map(|o| o.value).sum::<u64>() - amount;
                    let fee = rate
                        .checked_mul(signed_vbytes(&p, &a)?)
                        .ok_or("Fee overflow")?;
                    if p.outputs.len() > 1 + usize::from(!memo.is_empty()) {
                        if let Some(change) = available.checked_sub(fee).filter(|n| *n >= 546) {
                            p.unsigned_tx.output.last_mut().unwrap().value =
                                Amount::from_sat(change);
                            break p;
                        }
                        p.outputs.pop();
                        p.unsigned_tx.output.pop();
                    }
                    let required = rate
                        .checked_mul(signed_vbytes(&p, &a)?)
                        .ok_or("Fee overflow")?;
                    if available >= required {
                        break p;
                    }
                    reserve = reserve
                        .checked_add(required - available)
                        .ok_or("Fee overflow")?;
                }
            }
        }
        "combine" => combine_psbts(&[parse(v)?, parse_psbt_any(string(v, "other")?)?])?,
        _ => parse(v)?,
    };

    match op {
        "sign" => {
            prevouts(&p)?;
            let n = if let Some(w) = v["wif"].as_str() {
                let k = bitcoin::PrivateKey::from_wif(w).map_err(|_| "Invalid WIF")?;
                if k.network != to_bitcoin_network(net).into() {
                    return Err("WIF belongs to another network".into());
                }
                if !k.compressed {
                    // The shared raw-key signer uses compressed public keys. Retain the WIF
                    // encoding when building the legacy unlocking script.
                    let secp = bitcoin::secp256k1::Secp256k1::new();
                    let pubkey = k.public_key(&secp);
                    let mut count = 0;
                    for i in 0..p.inputs.len() {
                        let op = p.unsigned_tx.input[i].previous_output;
                        let spent = &p.inputs[i].non_witness_utxo.as_ref().unwrap().output
                            [op.vout as usize];
                        if spent.script_pubkey == bitcoin::ScriptBuf::new_p2pkh(&pubkey.pubkey_hash())
                        {
                            let digest = bitcoin::sighash::SighashCache::new(&p.unsigned_tx)
                                .legacy_signature_hash(i, &spent.script_pubkey, 1)
                                .map_err(|e| e.to_string())?;
                            let sig = secp.sign_ecdsa(
                                &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
                                &k.inner,
                            );
                            p.inputs[i]
                                .partial_sigs
                                .insert(pubkey, bitcoin::ecdsa::Signature::sighash_all(sig));
                            count += 1;
                        }
                    }
                    count
                } else {
                    sign_psbt_with_raw_key(&mut p, &k.inner.secret_bytes())?
                }
            } else {
                let master = accounts::secret(v)?.master_xpriv(string(v, "passphrase")?, net)?;
                sign_psbt_with_xpriv(&mut p, &master)?
            };
            if n == 0 {
                return Err("This key has no matching inputs in the PSBT".into());
            }
        }
        "finalize" => {
            let prev = prevouts(&p)?;
            let tx = finalize_psbt(&mut p)?;
            let raw = bitcoin::consensus::encode::serialize_hex(&tx);
            let native = Transaction::from_bitcoin_hex(&raw).map_err(|e| e.to_string())?;
            for i in 0..prev.len() {
                native
                    .verify_wallet_input(i, &prev, net)
                    .map_err(|e| format!("Input {i}: {e}"))?;
            }
            return Ok(json!({
                "hex": raw,
                "txid": native.txid_hex(),
                "vsize": native.vsize()
            }));
        }
        "bump" => {
            let inputs = prevouts(&p)?;
            let a = account(v)?;
            if a.network != net || !p.unsigned_tx.input.iter().any(|i| i.sequence.is_rbf()) {
                return Err("Transaction does not signal RBF on this network".into());
            }
            let old = Transaction::from_bitcoin_hex(string(v, "previousHex")?)
                .map_err(|e| e.to_string())?;
            let mut unsigned = old.to_bitcoin_tx();
            for i in &mut unsigned.input {
                i.script_sig = Default::default();
                i.witness = Default::default();
            }
            if unsigned != p.unsigned_tx {
                return Err("Saved transaction differs from original PSBT".into());
            }
            let old_fee = inputs.iter().map(|o| o.value).sum::<u64>()
                - p.unsigned_tx
                    .output
                    .iter()
                    .map(|o| o.value.to_sat())
                    .sum::<u64>();
            let rate: u64 = arg(v, "rate")?;
            if !(1..=1_000_000).contains(&rate) {
                return Err("Invalid replacement fee rate".into());
            }
            let fee = rate
                .checked_mul(signed_vbytes(&p, &a)?.max(old.vsize() as u64))
                .filter(|n| *n > old_fee)
                .ok_or("Choose a higher replacement fee rate")?;
            let expected = a.derive_address(true, index(v, "changeIndex")?)?;
            let change = p
                .unsigned_tx
                .output
                .last_mut()
                .filter(|o| o.script_pubkey == expected.script_pubkey)
                .ok_or("Original payment has no wallet change")?;
            if p.outputs.len() < 2 {
                return Err("No change available for a replacement".into());
            }
            change.value = Amount::from_sat(
                change
                    .value
                    .to_sat()
                    .checked_sub(fee - old_fee)
                    .filter(|n| *n >= 546)
                    .ok_or("Insufficient change for replacement")?,
            );
            for i in &mut p.inputs {
                i.partial_sigs.clear();
                i.tap_key_sig = None;
                i.tap_script_sigs.clear();
                i.final_script_sig = None;
                i.final_script_witness = None;
            }
        }
        _ => {}
    }
    Ok(review(&p, net))
}
