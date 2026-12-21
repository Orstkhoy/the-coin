//! Real BIP-143 / BIP-341 / Legacy PSBT signing, combining, finalization, and inspection.
//!
//! Signing logic adapted directly from `LedgerHQ/vanadium/apps/bitcoin/app/src/handlers/sign_psbt/`
//! (`sighash.rs` and `signing.rs`, Apache-2.0) + `LedgerHQ/vanadium/apps/bitcoin/common/src/fastpsbt.rs`.

use std::collections::BTreeMap;

use bitcoin::{
    absolute::LockTime,
    bip32::{DerivationPath, KeySource, Xpriv, Xpub},
    consensus::encode::serialize as btc_serialize,
    ecdsa,
    hashes::Hash,
    key::{Keypair, TapTweak, TweakedPublicKey},
    psbt::{Input as PsbtInput, Psbt as BitcoinPsbt},
    script::{Instruction, PushBytesBuf},
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache},
    taproot, Amount, EcdsaSighashType, OutPoint, PublicKey, ScriptBuf, Sequence, TapLeafHash, TapNodeHash,
    TapSighashType, Transaction, TxIn, TxOut, Witness, XOnlyPublicKey,
};
use miniscript::psbt::PsbtExt;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::constants::{format_coins, Network};

use super::coin_select::{
    output_vbytes_for_script_len, select_coins_with_outputs_vbytes, CoinCandidate,
    PickingStrategy, ScriptFormat,
};

/// Standard Bitcoin/The Coin policy maximum length for `OP_RETURN` data payloads.
pub const MAX_MEMO_BYTES: usize = 80;
use super::fastpsbt;
use super::networks::{address_from_bitcoin_script, bitcoin_script_from_address};
use super::psbt_v2::PsbtV2;

/// Compute the tweaked Taproot output private key for an internal key and optional TapTree root
/// (BIP-341), adapted from `LedgerHQ/vanadium/.../sign_psbt/signing.rs`.
pub fn taproot_output_private_key(
    internal_privkey: &[u8; 32],
    taptree_hash: Option<[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let secp = Secp256k1::new();
    let keypair =
        Keypair::from_seckey_slice(&secp, internal_privkey).map_err(|e| e.to_string())?;
    let tweaked = keypair.tap_tweak(&secp, taptree_hash.map(TapNodeHash::from_byte_array));
    Ok(Zeroizing::new(tweaked.to_keypair().secret_bytes()))
}

/// Compute a 32-byte BIP-341 Taproot sighash (key-path or script-path),
/// adapted from `LedgerHQ/vanadium/.../sign_psbt/sighash.rs`.
pub fn compute_taproot_sighash(
    input_index: usize,
    sighash_cache: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    leaf_hash: Option<TapLeafHash>,
    sighash_type: TapSighashType,
) -> Result<[u8; 32], String> {
    let sighash = if let Some(lh) = leaf_hash {
        sighash_cache
            .taproot_script_spend_signature_hash(
                input_index,
                &Prevouts::All(prevouts),
                lh,
                sighash_type,
            )
            .map_err(|e| e.to_string())?
    } else {
        sighash_cache
            .taproot_key_spend_signature_hash(input_index, &Prevouts::All(prevouts), sighash_type)
            .map_err(|e| e.to_string())?
    };
    Ok(sighash.to_byte_array())
}

/// An input UTXO descriptor used to construct a standard BIP-174 / BIP-370 PSBT.
#[derive(Debug, Clone)]
pub struct PsbtInputDescriptor {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
    pub height: u64,
    pub script_pubkey: ScriptBuf,
    pub script_format: ScriptFormat,
    /// Full previous transaction when spending Legacy P2PKH/P2SH (required by BIP-174 / Ledger).
    pub non_witness_tx: Option<Transaction>,
    /// P2SH-P2WPKH or P2SH-multisig redeem script.
    pub redeem_script: Option<ScriptBuf>,
    /// P2WSH witness script.
    pub witness_script: Option<ScriptBuf>,
    /// BIP-32 key origin map `(compressed_pubkey -> (fingerprint, full_path))`.
    pub bip32_derivations: Vec<(bitcoin::secp256k1::PublicKey, KeySource)>,
    /// Taproot internal key + origins `(xonly_pubkey -> (leaf_hashes, (fingerprint, full_path)))`.
    pub tap_internal_key: Option<XOnlyPublicKey>,
    pub tap_key_origins: Vec<(XOnlyPublicKey, (Vec<TapLeafHash>, KeySource))>,
}

/// Build an unsigned BIP-174 PSBTv0 supporting multiple recipients (`send-many`) and
/// optional `sweep_all` (Send Max: spends all `available_inputs` minus exact fee into the
/// single recipient address, rejecting if output < `DUST_LIMIT_UNITS`).
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_batch_psbt(
    available_inputs: &[PsbtInputDescriptor],
    recipients: &[(String, u64)],
    sweep_all: bool,
    fee_rate_sat_per_vb: u64,
    change_address: &str,
    change_bip32_derivation: Option<(bitcoin::secp256k1::PublicKey, KeySource)>,
    change_tap_internal_key: Option<(XOnlyPublicKey, KeySource)>,
    global_xpubs: &[(Xpub, KeySource)],
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
    network: Network,
) -> Result<(BitcoinPsbt, u64), String> {
    if available_inputs.is_empty() {
        return Err("no spendable inputs available".into());
    }
    if recipients.is_empty() {
        return Err("at least one recipient is required".into());
    }
    if sweep_all && recipients.len() != 1 {
        return Err("sweep_all requires exactly one recipient address".into());
    }

    let mut recipient_spks: Vec<(ScriptBuf, u64)> = Vec::with_capacity(recipients.len());
    for (addr, amt) in recipients {
        if !sweep_all && *amt < crate::utxo::DUST_LIMIT_UNITS {
            return Err(format!(
                "recipient payment to '{addr}' is below dust limit ({} units)",
                crate::utxo::DUST_LIMIT_UNITS
            ));
        }
        let spk = bitcoin_script_from_address(addr, network)?;
        recipient_spks.push((spk, *amt));
    }

    let op_return_spk = if let Some(memo) = op_return_memo {
        if memo.len() > MAX_MEMO_BYTES {
            return Err(format!(
                "OP_RETURN memo exceeds maximum length of {MAX_MEMO_BYTES} bytes (got {})",
                memo.len()
            ));
        }
        let push = PushBytesBuf::try_from(memo)
            .map_err(|e| format!("OP_RETURN memo too large: {e}"))?;
        Some(ScriptBuf::new_op_return(&push))
    } else {
        None
    };

    let memo_out_vbytes = op_return_spk
        .as_ref()
        .map(|s| output_vbytes_for_script_len(s.len()))
        .unwrap_or(0);

    let input_format = if available_inputs
        .iter()
        .any(|d| d.script_format != ScriptFormat::Legacy)
    {
        available_inputs
            .iter()
            .find(|d| d.script_format != ScriptFormat::Legacy)
            .map(|d| d.script_format)
            .unwrap_or(available_inputs[0].script_format)
    } else {
        ScriptFormat::Legacy
    };
    let sequence = if rbf {
        Sequence::ENABLE_RBF_NO_LOCKTIME
    } else {
        Sequence::ENABLE_LOCKTIME_NO_RBF
    };

    let (selected_descs, tx_ins, tx_outs, change_output_index, fee): (
        Vec<&PsbtInputDescriptor>,
        Vec<TxIn>,
        Vec<TxOut>,
        Option<usize>,
        u64,
    ) = if sweep_all {
        let fee_rate = fee_rate_sat_per_vb.max(1);
        let (recipient_spk, _) = recipient_spks.remove(0);
        let mut total_in: u64 = 0;
        let mut inputs_vbytes: u64 = 0;
        let mut selected_descs = Vec::with_capacity(available_inputs.len());
        let mut tx_ins = Vec::with_capacity(available_inputs.len());

        for desc in available_inputs {
            total_in = total_in
                .checked_add(desc.value)
                .ok_or_else(|| "sweep input value overflow".to_string())?;
            inputs_vbytes = inputs_vbytes
                .checked_add(desc.script_format.input_vbytes())
                .ok_or_else(|| "sweep vbytes overflow".to_string())?;
            selected_descs.push(desc);
            tx_ins.push(TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array(desc.txid),
                    vout: desc.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::new(),
            });
        }

        let recipient_out_vbytes = output_vbytes_for_script_len(recipient_spk.len());
        let total_vbytes = input_format
            .fixed_overhead_vbytes()
            .checked_add(inputs_vbytes)
            .and_then(|v| v.checked_add(recipient_out_vbytes))
            .and_then(|v| v.checked_add(memo_out_vbytes))
            .ok_or_else(|| "sweep vbytes overflow".to_string())?;
        let fee = total_vbytes
            .checked_mul(fee_rate)
            .ok_or_else(|| "sweep fee overflow".to_string())?;
        if total_in < fee {
            return Err(format!(
                "insufficient funds to cover sweep fee (available={total_in}, fee={fee})"
            ));
        }
        let sweep_amount = total_in - fee;
        if sweep_amount < crate::utxo::DUST_LIMIT_UNITS {
            return Err(format!(
                "sweep output ({sweep_amount} units) is below dust limit ({} units)",
                crate::utxo::DUST_LIMIT_UNITS
            ));
        }

        let mut tx_outs = vec![TxOut {
            value: Amount::from_sat(sweep_amount),
            script_pubkey: recipient_spk,
        }];
        if let Some(spk) = op_return_spk {
            tx_outs.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: spk,
            });
        }
        (selected_descs, tx_ins, tx_outs, None, fee)
    } else {
        let change_spk = bitcoin_script_from_address(change_address, network)?;
        let change_format = if change_spk.is_p2tr() {
            ScriptFormat::Taproot
        } else if change_spk.is_p2wsh() {
            ScriptFormat::P2wshMultisig
        } else if change_spk.is_p2wpkh() {
            ScriptFormat::NativeSegwit
        } else if change_spk.is_p2sh() {
            ScriptFormat::NestedSegwit
        } else {
            ScriptFormat::Legacy
        };

        let candidates: Vec<CoinCandidate> = available_inputs
            .iter()
            .map(|d| CoinCandidate {
                txid: d.txid,
                vout: d.vout,
                value: d.value,
                height: d.height,
                script_format: d.script_format,
            })
            .collect();

        let mut total_amount: u64 = 0;
        let mut non_change_outputs_vbytes: u64 = memo_out_vbytes;
        for (spk, amt) in &recipient_spks {
            total_amount = total_amount
                .checked_add(*amt)
                .ok_or_else(|| "total recipient amount overflow".to_string())?;
            non_change_outputs_vbytes = non_change_outputs_vbytes
                .checked_add(output_vbytes_for_script_len(spk.len()))
                .ok_or_else(|| "output vbytes overflow".to_string())?;
        }

        let selection = select_coins_with_outputs_vbytes(
            &candidates,
            total_amount,
            fee_rate_sat_per_vb,
            non_change_outputs_vbytes,
            input_format,
            change_format,
            strategy,
        )?;

        let mut selected_descs = Vec::with_capacity(selection.selected.len());
        let mut tx_ins = Vec::with_capacity(selection.selected.len());
        for sel in &selection.selected {
            let desc = available_inputs
                .iter()
                .find(|d| d.txid == sel.txid && d.vout == sel.vout)
                .ok_or_else(|| "selected UTXO vanished".to_string())?;
            selected_descs.push(desc);
            tx_ins.push(TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array(desc.txid),
                    vout: desc.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::new(),
            });
        }

        let mut tx_outs: Vec<TxOut> = recipient_spks
            .into_iter()
            .map(|(spk, amt)| TxOut {
                value: Amount::from_sat(amt),
                script_pubkey: spk,
            })
            .collect();

        if let Some(spk) = op_return_spk {
            tx_outs.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: spk,
            });
        }

        let change_output_index = if selection.need_change_output && selection.change_amount > 0 {
            let idx = tx_outs.len();
            tx_outs.push(TxOut {
                value: Amount::from_sat(selection.change_amount),
                script_pubkey: change_spk,
            });
            Some(idx)
        } else {
            None
        };

        (selected_descs, tx_ins, tx_outs, change_output_index, selection.fee)
    };

    let unsigned_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::from_consensus(lock_time),
        input: tx_ins,
        output: tx_outs,
    };

    let mut psbt = BitcoinPsbt::from_unsigned_tx(unsigned_tx).map_err(|e| e.to_string())?;

    for (xpub, origin) in global_xpubs {
        psbt.xpub.insert(*xpub, origin.clone());
    }

    for (idx, desc) in selected_descs.iter().enumerate() {
        let psbt_in = &mut psbt.inputs[idx];
        let is_legacy = desc.script_format == ScriptFormat::Legacy || desc.script_pubkey.is_p2pkh();
        if is_legacy {
            let prev_tx = desc.non_witness_tx.as_ref().ok_or_else(|| {
                format!("legacy input {idx} requires non_witness_utxo (full previous transaction)")
            })?;
            psbt_in.non_witness_utxo = Some(prev_tx.clone());
            psbt_in.witness_utxo = None;
        } else {
            psbt_in.witness_utxo = Some(TxOut {
                value: Amount::from_sat(desc.value),
                script_pubkey: desc.script_pubkey.clone(),
            });
            if let Some(ref prev_tx) = desc.non_witness_tx {
                psbt_in.non_witness_utxo = Some(prev_tx.clone());
            }
        }
        if let Some(ref rs) = desc.redeem_script {
            psbt_in.redeem_script = Some(rs.clone());
        }
        if let Some(ref ws) = desc.witness_script {
            psbt_in.witness_script = Some(ws.clone());
        }
        for (pk, origin) in &desc.bip32_derivations {
            psbt_in.bip32_derivation.insert(*pk, origin.clone());
        }
        if let Some(tik) = desc.tap_internal_key {
            psbt_in.tap_internal_key = Some(tik);
        }
        for (xpk, origin) in &desc.tap_key_origins {
            psbt_in.tap_key_origins.insert(*xpk, origin.clone());
        }
    }

    if let Some(ch_idx) = change_output_index {
        let out = &mut psbt.outputs[ch_idx];
        if let Some((pk, origin)) = change_bip32_derivation {
            out.bip32_derivation.insert(pk, origin);
        }
        if let Some((xpk, origin)) = change_tap_internal_key {
            out.tap_internal_key = Some(xpk);
            out.tap_key_origins.insert(xpk, (Vec::new(), origin));
        }
    }

    Ok((psbt, fee))
}

/// Build an unsigned BIP-174 PSBTv0 (convertible to BIP-370 PSBTv2 via `PsbtV2::from_bitcoin_psbt`)
/// using Ledger's UTXO coin selection (`CoinSelect` / `DeepFirst` / `Merge`).
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_psbt(
    available_inputs: &[PsbtInputDescriptor],
    recipient_address: &str,
    amount: u64,
    fee_rate_sat_per_vb: u64,
    change_address: &str,
    change_bip32_derivation: Option<(bitcoin::secp256k1::PublicKey, KeySource)>,
    change_tap_internal_key: Option<(XOnlyPublicKey, KeySource)>,
    global_xpubs: &[(Xpub, KeySource)],
    rbf: bool,
    lock_time: u32,
    op_return_memo: Option<Vec<u8>>,
    strategy: PickingStrategy,
    network: Network,
) -> Result<(BitcoinPsbt, u64), String> {
    let recipients = [(recipient_address.to_string(), amount)];
    build_unsigned_batch_psbt(
        available_inputs,
        &recipients,
        false,
        fee_rate_sat_per_vb,
        change_address,
        change_bip32_derivation,
        change_tap_internal_key,
        global_xpubs,
        rbf,
        lock_time,
        op_return_memo,
        strategy,
        network,
    )
}

fn script_contains_pubkey(script: &ScriptBuf, pk: &PublicKey) -> bool {
    let target = pk.to_bytes();
    script.instructions().any(|instr| {
        matches!(instr, Ok(Instruction::PushBytes(bytes)) if bytes.as_bytes() == target.as_slice())
    })
}

fn script_contains_xonly(script: &ScriptBuf, xpk: &XOnlyPublicKey) -> bool {
    let target = xpk.serialize();
    script.instructions().any(|instr| {
        matches!(instr, Ok(Instruction::PushBytes(bytes)) if bytes.as_bytes() == target.as_slice())
    })
}

/// Verify that `pk` cryptographically owns or participates in the input's `script_pubkey`,
/// `redeem_script` (verified against P2SH hash), or `witness_script` (verified against P2WSH hash).
fn pubkey_owns_input(
    pk: &PublicKey,
    spk: &ScriptBuf,
    redeem_script: Option<&ScriptBuf>,
    witness_script: Option<&ScriptBuf>,
) -> bool {
    if spk.is_p2pkh() {
        return spk.as_bytes().len() == 25
            && spk.as_bytes()[3..23] == pk.pubkey_hash().to_byte_array();
    }
    if spk.is_p2wpkh() {
        return spk.as_bytes().len() == 22
            && pk
                .wpubkey_hash()
                .map(|w| spk.as_bytes()[2..22] == w.to_byte_array())
                .unwrap_or(false);
    }
    if spk.is_p2sh() {
        let Some(rs) = redeem_script else {
            return false;
        };
        if ScriptBuf::new_p2sh(&rs.script_hash()) != *spk {
            return false;
        }
        if rs.is_p2wpkh() {
            return rs.as_bytes().len() == 22
                && pk
                    .wpubkey_hash()
                    .map(|w| rs.as_bytes()[2..22] == w.to_byte_array())
                    .unwrap_or(false);
        }
        if rs.is_p2wsh() {
            let Some(ws) = witness_script else {
                return false;
            };
            return ScriptBuf::new_p2wsh(&ws.wscript_hash()) == *rs
                && script_contains_pubkey(ws, pk);
        }
        return script_contains_pubkey(rs, pk);
    }
    if spk.is_p2wsh() {
        let Some(ws) = witness_script else {
            return false;
        };
        return ScriptBuf::new_p2wsh(&ws.wscript_hash()) == *spk
            && script_contains_pubkey(ws, pk);
    }
    script_contains_pubkey(spk, pk)
}

fn ensure_safe_taproot_sighash(sighash_type: TapSighashType, idx: usize) -> Result<(), String> {
    if !matches!(sighash_type, TapSighashType::Default | TapSighashType::All) {
        return Err(format!(
            "refusing to sign input {idx} with unsafe Taproot sighash type {sighash_type:?}"
        ));
    }
    Ok(())
}

fn ensure_safe_ecdsa_sighash(sighash_type: EcdsaSighashType, idx: usize) -> Result<(), String> {
    if sighash_type != EcdsaSighashType::All {
        return Err(format!(
            "refusing to sign input {idx} with unsafe ECDSA sighash type {sighash_type:?}"
        ));
    }
    Ok(())
}

/// Sign all matching inputs of a `bitcoin::psbt::Psbt` using an extended master private key (`Xpriv`).
/// Uses `LedgerHQ/vanadium`'s `fastpsbt` BIP-143/Legacy sighash and BIP-341 Taproot signing logic.
pub fn sign_psbt_with_xpriv(
    psbt: &mut BitcoinPsbt,
    master_xprv: &Xpriv,
) -> Result<usize, String> {
    let secp = Secp256k1::new();
    let master_fpr = master_xprv.fingerprint(&secp);

    // Serialize through Ledger's PsbtV2 + fastpsbt engine for BIP-143 / Legacy sighashes.
    let v2 = PsbtV2::from_bitcoin_psbt(psbt).map_err(|e| e.to_string())?;
    let raw_v2 = v2.serialize();
    let fast = fastpsbt::Psbt::parse(&raw_v2).map_err(|e| format!("{e:?}"))?;
    let unsigned_tx = fast.unsigned_tx().map_err(|e| format!("{e:?}"))?.clone();

    let mut prevouts = Vec::with_capacity(psbt.inputs.len());
    for i in 0..psbt.inputs.len() {
        prevouts.push(fast.spend_utxo(i).map_err(|e| format!("{e:?}"))?);
    }

    let mut cache = SighashCache::new(&unsigned_tx);
    let mut signed_count = 0usize;

    for idx in 0..psbt.inputs.len() {
        let spk = &prevouts[idx].script_pubkey;

        // 1. Taproot inputs (`P2TR`): BIP-341 key-path & script-path Schnorr signing.
        if spk.is_p2tr() {
            let tap_origins: Vec<(XOnlyPublicKey, Vec<TapLeafHash>, KeySource)> = psbt.inputs[idx]
                .tap_key_origins
                .iter()
                .map(|(k, (leaves, ks))| (*k, leaves.clone(), ks.clone()))
                .collect();

            let internal_key_opt = psbt.inputs[idx].tap_internal_key;

            for (xpk, leaves, (fpr, path)) in tap_origins {
                if fpr != master_fpr {
                    continue;
                }
                let child = master_xprv
                    .derive_priv(&secp, &path)
                    .map_err(|e| e.to_string())?;
                let child_xpk = child.to_keypair(&secp).x_only_public_key().0;
                if child_xpk != xpk {
                    continue;
                }

                let sighash_type = match psbt.inputs[idx].sighash_type {
                    None => TapSighashType::Default,
                    Some(st) => st.taproot_hash_ty().map_err(|e| e.to_string())?,
                };
                ensure_safe_taproot_sighash(sighash_type, idx)?;

                // Key-path spend if this key matches `tap_internal_key` or no leaves exist.
                if internal_key_opt == Some(xpk) || leaves.is_empty() {
                    let merkle_root = psbt.inputs[idx]
                        .tap_merkle_root
                        .map(|r| r.to_byte_array());
                    let tweaked_bytes =
                        taproot_output_private_key(&child.private_key.secret_bytes(), merkle_root)?;
                    let tweaked_kp =
                        Keypair::from_seckey_slice(&secp, &*tweaked_bytes).map_err(|e| e.to_string())?;
                    let expected_out_xpk = tweaked_kp.x_only_public_key().0;
                    let matches_tweaked = ScriptBuf::new_p2tr_tweaked(
                        TweakedPublicKey::dangerous_assume_tweaked(expected_out_xpk),
                    ) == *spk;
                    let matches_untweaked = !matches_tweaked
                        && merkle_root.is_none()
                        && ScriptBuf::new_p2tr_tweaked(
                            TweakedPublicKey::dangerous_assume_tweaked(child_xpk),
                        ) == *spk;
                    if matches_tweaked || matches_untweaked {
                        let sighash = compute_taproot_sighash(
                            idx,
                            &mut cache,
                            &prevouts,
                            None,
                            sighash_type,
                        )?;
                        let msg = Message::from_digest_slice(&sighash).map_err(|e| e.to_string())?;
                        let kp_untweaked = child.to_keypair(&secp);
                        let signing_kp = if matches_tweaked {
                            &tweaked_kp
                        } else {
                            &kp_untweaked
                        };
                        let sig = secp.sign_schnorr(&msg, signing_kp);
                        psbt.inputs[idx].tap_key_sig = Some(taproot::Signature {
                            signature: sig,
                            sighash_type,
                        });
                        signed_count += 1;
                    }
                }

                // Script-path spend for any leaves listed in `tap_key_origins`.
                if !leaves.is_empty() {
                    if spk.as_bytes().len() != 34 {
                        return Err(format!("invalid P2TR scriptPubKey length for input {idx}"));
                    }
                    let spk_output_key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34])
                        .map_err(|e| format!("invalid P2TR output key for input {idx}: {e}"))?;
                    for leaf_hash in leaves {
                        let owns_leaf = psbt.inputs[idx].tap_scripts.iter().any(|(cb, (script, ver))| {
                            cb.leaf_version == *ver
                                && TapLeafHash::from_script(script, *ver) == leaf_hash
                                && script_contains_xonly(script, &xpk)
                                && cb.verify_taproot_commitment(&secp, spk_output_key, script)
                        });
                        if !owns_leaf {
                            return Err(format!(
                                "derived taproot key or control block commitment invalid for leaf script on input {idx}"
                            ));
                        }
                        let sighash = compute_taproot_sighash(
                            idx,
                            &mut cache,
                            &prevouts,
                            Some(leaf_hash),
                            sighash_type,
                        )?;
                        let msg = Message::from_digest_slice(&sighash).map_err(|e| e.to_string())?;
                        let kp = child.to_keypair(&secp);
                        let sig = secp.sign_schnorr(&msg, &kp);
                        psbt.inputs[idx].tap_script_sigs.insert(
                            (xpk, leaf_hash),
                            taproot::Signature {
                                signature: sig,
                                sighash_type,
                            },
                        );
                        signed_count += 1;
                    }
                }
            }
            continue;
        }

        // 2. Legacy / P2SH / SegWit v0 inputs: BIP-143 or Legacy ECDSA signing via `fastpsbt`.
        let derivations: Vec<(bitcoin::secp256k1::PublicKey, KeySource)> = psbt.inputs[idx]
            .bip32_derivation
            .iter()
            .map(|(pk, ks)| (*pk, ks.clone()))
            .collect();

        let matching: Vec<(bitcoin::secp256k1::PublicKey, DerivationPath)> = derivations
            .into_iter()
            .filter_map(|(pk, (fpr, path))| {
                if fpr == master_fpr {
                    Some((pk, path))
                } else {
                    None
                }
            })
            .collect();

        if matching.is_empty() {
            continue;
        }

        let (msg, sighash_type) = fast
            .sighash_ecdsa(idx, &mut cache)
            .map_err(|e| format!("sighash_ecdsa input {idx}: {e:?}"))?;
        ensure_safe_ecdsa_sighash(sighash_type, idx)?;

        for (expected_pk, path) in matching {
            let child = master_xprv
                .derive_priv(&secp, &path)
                .map_err(|e| e.to_string())?;
            let sk = child.private_key;
            let derived_pk = sk.public_key(&secp);
            if derived_pk != expected_pk {
                continue;
            }
            let btc_pk = PublicKey::new(derived_pk);
            if !pubkey_owns_input(
                &btc_pk,
                spk,
                psbt.inputs[idx].redeem_script.as_ref(),
                psbt.inputs[idx].witness_script.as_ref(),
            ) {
                return Err(format!(
                    "derived pubkey does not own input {idx} script_pubkey/redeem_script/witness_script"
                ));
            }
            let sig = secp.sign_ecdsa(&msg, &sk);
            psbt.inputs[idx].partial_sigs.insert(
                btc_pk,
                ecdsa::Signature {
                    signature: sig,
                    sighash_type,
                },
            );
            signed_count += 1;
        }
    }

    Ok(signed_count)
}

/// Sign any matching inputs in a PSBT using a raw 32-byte secp256k1 private key
/// (useful for imported WIF or browser-generated keys without a BIP-32 tree).
pub fn sign_psbt_with_raw_key(psbt: &mut BitcoinPsbt, privkey: &[u8; 32]) -> Result<usize, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(privkey).map_err(|e| e.to_string())?;
    let pubkey = PublicKey::new(sk.public_key(&secp));
    let kp = Keypair::from_secret_key(&secp, &sk);
    let internal_xpk = kp.x_only_public_key().0;
    let tweaked_bytes = taproot_output_private_key(privkey, None)?;
    let tweaked_kp = Keypair::from_seckey_slice(&secp, &*tweaked_bytes).map_err(|e| e.to_string())?;
    let tweaked_xpk = tweaked_kp.x_only_public_key().0;

    let v2 = PsbtV2::from_bitcoin_psbt(psbt).map_err(|e| e.to_string())?;
    let raw_v2 = v2.serialize();
    let fast = fastpsbt::Psbt::parse(&raw_v2).map_err(|e| format!("{e:?}"))?;
    let unsigned_tx = fast.unsigned_tx().map_err(|e| format!("{e:?}"))?.clone();

    let mut prevouts = Vec::with_capacity(psbt.inputs.len());
    for i in 0..psbt.inputs.len() {
        prevouts.push(fast.spend_utxo(i).map_err(|e| format!("{e:?}"))?);
    }

    let mut cache = SighashCache::new(&unsigned_tx);
    let mut signed = 0usize;

    for idx in 0..psbt.inputs.len() {
        let spk = &prevouts[idx].script_pubkey;
        if spk.is_p2tr() {
            let matches_tweaked = ScriptBuf::new_p2tr_tweaked(
                TweakedPublicKey::dangerous_assume_tweaked(tweaked_xpk),
            ) == *spk;
            let matches_untweaked = ScriptBuf::new_p2tr_tweaked(
                TweakedPublicKey::dangerous_assume_tweaked(internal_xpk),
            ) == *spk;
            if matches_tweaked || matches_untweaked {
                let sighash_type = match psbt.inputs[idx].sighash_type {
                    None => TapSighashType::Default,
                    Some(st) => st.taproot_hash_ty().map_err(|e| e.to_string())?,
                };
                ensure_safe_taproot_sighash(sighash_type, idx)?;
                let sighash = compute_taproot_sighash(
                    idx,
                    &mut cache,
                    &prevouts,
                    None,
                    sighash_type,
                )?;
                let msg = Message::from_digest_slice(&sighash).map_err(|e| e.to_string())?;
                let signing_kp = if matches_tweaked { &tweaked_kp } else { &kp };
                let sig = secp.sign_schnorr(&msg, signing_kp);
                psbt.inputs[idx].tap_key_sig = Some(taproot::Signature {
                    signature: sig,
                    sighash_type,
                });
                signed += 1;
            }
            continue;
        }

        let can_sign = pubkey_owns_input(
            &pubkey,
            spk,
            psbt.inputs[idx].redeem_script.as_ref(),
            psbt.inputs[idx].witness_script.as_ref(),
        );

        if can_sign {
            let (msg, sighash_type) = fast
                .sighash_ecdsa(idx, &mut cache)
                .map_err(|e| format!("{e:?}"))?;
            ensure_safe_ecdsa_sighash(sighash_type, idx)?;
            let sig = secp.sign_ecdsa(&msg, &sk);
            psbt.inputs[idx].partial_sigs.insert(
                pubkey,
                ecdsa::Signature {
                    signature: sig,
                    sighash_type,
                },
            );
            signed += 1;
        }
    }

    Ok(signed)
}

/// Combine multiple partially-signed PSBTs (e.g., from multiple M-of-N multisig co-signers)
/// into a single PSBT.
pub fn combine_psbts(psbts: &[BitcoinPsbt]) -> Result<BitcoinPsbt, String> {
    if psbts.is_empty() {
        return Err("cannot combine an empty list of PSBTs".into());
    }
    let mut base = psbts[0].clone();
    for other in &psbts[1..] {
        base.combine(other.clone()).map_err(|e| e.to_string())?;
    }
    Ok(base)
}

/// Finalize all inputs of a signed PSBT (using `miniscript::PsbtExt::finalize_mut` +
/// clean fallback for any standard P2PKH/P2WPKH/P2SH-P2WPKH/P2TR inputs) and extract
/// the final broadcast-ready `bitcoin::Transaction`.
pub fn finalize_psbt(psbt: &mut BitcoinPsbt) -> Result<Transaction, String> {
    let secp = Secp256k1::verification_only();

    // First run `miniscript`'s standard BIP-174 / BIP-371 finalizer where possible.
    let _ = psbt.finalize_mut(&secp);

    // Fallback/explicit finalization for inputs not finalized by miniscript (e.g. missing tap_internal_key).
    for i in 0..psbt.inputs.len() {
        let inp = &mut psbt.inputs[i];
        if inp.final_script_sig.is_some() || inp.final_script_witness.is_some() {
            continue;
        }
        let Some(spk) = inp
            .witness_utxo
            .as_ref()
            .map(|u| u.script_pubkey.clone())
            .or_else(|| {
                let vout = psbt.unsigned_tx.input[i].previous_output.vout as usize;
                inp.non_witness_utxo
                    .as_ref()
                    .and_then(|tx| tx.output.get(vout))
                    .map(|o| o.script_pubkey.clone())
            })
        else {
            return Err(format!("input {i} missing witness_utxo / non_witness_utxo"));
        };

        finalize_single_input(inp, &spk, i)?;
    }

    psbt.clone().extract_tx().map_err(|e| e.to_string())
}

fn finalize_single_input(inp: &mut PsbtInput, spk: &ScriptBuf, idx: usize) -> Result<(), String> {
    if spk.is_p2tr() {
        if let Some(sig) = inp.tap_key_sig {
            let mut w = Witness::new();
            w.push(sig.to_vec());
            inp.final_script_witness = Some(w);
            clear_non_final_sigs(inp);
            return Ok(());
        }
        return Err(format!("Taproot input {idx} missing tap_key_sig"));
    }

    if spk.is_p2wpkh() {
        let Some((pk, sig)) = inp.partial_sigs.iter().next() else {
            return Err(format!("P2WPKH input {idx} missing partial signature"));
        };
        let mut w = Witness::new();
        w.push(sig.to_vec());
        w.push(pk.to_bytes());
        inp.final_script_witness = Some(w);
        clear_non_final_sigs(inp);
        return Ok(());
    }

    if spk.is_p2sh() {
        if let Some(ref rs) = inp.redeem_script {
            if rs.is_p2wpkh() {
                let Some((pk, sig)) = inp.partial_sigs.iter().next() else {
                    return Err(format!("P2SH-P2WPKH input {idx} missing partial signature"));
                };
                let push = PushBytesBuf::try_from(rs.to_bytes()).map_err(|e| e.to_string())?;
                inp.final_script_sig = Some(ScriptBuf::builder().push_slice(push).into_script());
                let mut w = Witness::new();
                w.push(sig.to_vec());
                w.push(pk.to_bytes());
                inp.final_script_witness = Some(w);
                clear_non_final_sigs(inp);
                return Ok(());
            }
        }
    }

    if spk.is_p2pkh() {
        let Some((pk, sig)) = inp.partial_sigs.iter().next() else {
            return Err(format!("P2PKH input {idx} missing partial signature"));
        };
        let sig_push = PushBytesBuf::try_from(sig.to_vec()).map_err(|e| e.to_string())?;
        let pk_push = PushBytesBuf::try_from(pk.to_bytes()).map_err(|e| e.to_string())?;
        inp.final_script_sig = Some(
            ScriptBuf::builder()
                .push_slice(sig_push)
                .push_slice(pk_push)
                .into_script(),
        );
        clear_non_final_sigs(inp);
        return Ok(());
    }

    Err(format!("input {idx} could not be finalized (missing required signatures)"))
}

fn clear_non_final_sigs(inp: &mut PsbtInput) {
    inp.partial_sigs.clear();
    inp.tap_key_sig = None;
    inp.tap_script_sigs.clear();
    inp.sighash_type = None;
    inp.bip32_derivation.clear();
    inp.tap_key_origins.clear();
    inp.tap_internal_key = None;
    inp.tap_merkle_root = None;
    inp.redeem_script = None;
    inp.witness_script = None;
}

/// Produce a detailed JSON summary of a PSBT (supporting both PSBTv0 and PSBTv2 bytes).
pub fn decode_psbt_json(psbt: &BitcoinPsbt, network: Network) -> Value {
    let tx = &psbt.unsigned_tx;
    let mut total_in: u64 = 0;
    let mut have_all_inputs = true;

    let inputs_json: Vec<Value> = tx
        .input
        .iter()
        .enumerate()
        .map(|(i, txin)| {
            let pin = &psbt.inputs[i];
            let spent_utxo = pin.witness_utxo.as_ref().or_else(|| {
                pin.non_witness_utxo
                    .as_ref()
                    .and_then(|ptx| ptx.output.get(txin.previous_output.vout as usize))
            });
            let (val, addr) = match spent_utxo {
                Some(u) => {
                    total_in = total_in.saturating_add(u.value.to_sat());
                    let a = address_from_bitcoin_script(&u.script_pubkey, network)
                        .unwrap_or_else(|_| u.script_pubkey.to_string());
                    (Some(u.value.to_sat()), Some(a))
                }
                None => {
                    have_all_inputs = false;
                    (None, None)
                }
            };
            let origins: Vec<String> = pin
                .bip32_derivation
                .values()
                .map(|(f, p)| format!("[{f}/{p}]"))
                .chain(
                    pin.tap_key_origins
                        .values()
                        .map(|(_, (f, p))| format!("[{f}/{p}]")),
                )
                .collect();
            let finalized = pin.final_script_sig.is_some() || pin.final_script_witness.is_some();
            json!({
                "index": i,
                "txid": txin.previous_output.txid.to_string(),
                "vout": txin.previous_output.vout,
                "sequence": format!("0x{:08x}", txin.sequence.0),
                "rbf": txin.sequence.is_rbf(),
                "value": val,
                "value_formatted": val.map(format_coins),
                "address": addr,
                "origins": origins,
                "partial_sigs": pin.partial_sigs.len(),
                "has_tap_key_sig": pin.tap_key_sig.is_some(),
                "tap_script_sigs": pin.tap_script_sigs.len(),
                "finalized": finalized,
            })
        })
        .collect();

    let mut total_out: u64 = 0;
    let outputs_json: Vec<Value> = tx
        .output
        .iter()
        .enumerate()
        .map(|(i, txout)| {
            let val = txout.value.to_sat();
            total_out = total_out.saturating_add(val);
            let addr = if txout.script_pubkey.is_op_return() {
                "OP_RETURN".into()
            } else {
                address_from_bitcoin_script(&txout.script_pubkey, network)
                    .unwrap_or_else(|_| txout.script_pubkey.to_string())
            };
            let is_change = !psbt.outputs[i].bip32_derivation.is_empty()
                || !psbt.outputs[i].tap_key_origins.is_empty();
            json!({
                "index": i,
                "value": val,
                "value_formatted": format_coins(val),
                "address": addr,
                "is_change_annotated": is_change,
            })
        })
        .collect();

    let fee = if have_all_inputs {
        Some(total_in.saturating_sub(total_out))
    } else {
        None
    };

    let psbt_v2_base64 = PsbtV2::from_bitcoin_psbt(psbt)
        .ok()
        .map(|v2| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, v2.serialize()));

    let tx_vsize = tx.vsize();
    let global_xpubs: BTreeMap<String, String> = psbt
        .xpub
        .iter()
        .map(|(x, (f, p))| (x.to_string(), format!("[{f}/{p}]")))
        .collect();

    json!({
        "unsigned_txid": tx.compute_txid().to_string(),
        "tx_version": tx.version.0,
        "locktime": tx.lock_time.to_consensus_u32(),
        "unsigned_vsize": tx_vsize,
        "inputs": inputs_json,
        "outputs": outputs_json,
        "total_in": total_in,
        "total_out": total_out,
        "fee": fee,
        "fee_formatted": fee.map(format_coins),
        "global_xpubs": global_xpubs,
        "psbt_v0_base64": psbt.to_string(),
        "psbt_v2_base64": psbt_v2_base64,
        "raw_unsigned_hex": hex::encode(btc_serialize(tx)),
    })
}

/// Parse a PSBT from Base64 or Hex, accepting both PSBTv0 (BIP-174) and PSBTv2 (BIP-370).
pub fn parse_psbt_any(input: &str) -> Result<BitcoinPsbt, String> {
    let trimmed = input.trim();
    let raw = if trimmed.starts_with("70736274ff") || trimmed.starts_with("70736274FF") {
        hex::decode(trimmed).map_err(|e| format!("invalid hex PSBT: {e}"))?
    } else {
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, trimmed)
            .map_err(|e| format!("invalid base64 PSBT: {e}"))?
    };

    if let Ok(psbt) = BitcoinPsbt::deserialize(&raw) {
        return Ok(psbt);
    }
    let v2 = PsbtV2::parse(&raw).map_err(|e| format!("PSBT parse error: {e}"))?;
    v2.to_bitcoin_psbt().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::bip32::ChildNumber;
    use bitcoin::psbt::PsbtSighashType;
    use bitcoin::Network as BtcNetwork;
    use std::str::FromStr;

    fn test_xpriv() -> Xpriv {
        Xpriv::new_master(BtcNetwork::Regtest, &[0x42u8; 32]).unwrap()
    }

    fn make_wpkh_psbt(
        master: &Xpriv,
        path_str: &str,
        override_spk: Option<ScriptBuf>,
        sighash: Option<PsbtSighashType>,
    ) -> BitcoinPsbt {
        let secp = Secp256k1::new();
        let path = DerivationPath::from_str(path_str).unwrap();
        let child = master.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(child.private_key.public_key(&secp));
        let real_spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
        let spk = override_spk.unwrap_or_else(|| real_spk.clone());

        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: real_spk,
            }],
        };
        let mut psbt = BitcoinPsbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk,
        });
        psbt.inputs[0]
            .bip32_derivation
            .insert(pk.inner, (master.fingerprint(&secp), path));
        psbt.inputs[0].sighash_type = sighash;
        psbt
    }

    #[test]
    fn rejects_non_all_sighash_types_on_ecdsa_and_taproot() {
        let master = test_xpriv();
        let mut psbt_none = make_wpkh_psbt(
            &master,
            "m/84'/1'/0'/0/0",
            None,
            Some(PsbtSighashType::from(EcdsaSighashType::None)),
        );
        assert!(sign_psbt_with_xpriv(&mut psbt_none, &master).is_err());

        let mut psbt_acp = make_wpkh_psbt(
            &master,
            "m/84'/1'/0'/0/0",
            None,
            Some(PsbtSighashType::from(EcdsaSighashType::AllPlusAnyoneCanPay)),
        );
        assert!(sign_psbt_with_xpriv(&mut psbt_acp, &master).is_err());

        // Taproot non-ALL sighash must also be rejected
        let secp = Secp256k1::new();
        let path = DerivationPath::from_str("m/86'/1'/0'/0/0").unwrap();
        let child = master.derive_priv(&secp, &path).unwrap();
        let kp = child.to_keypair(&secp);
        let xpk = kp.x_only_public_key().0;
        let tweaked = kp.tap_tweak(&secp, None);
        let spk = ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(
            tweaked.to_keypair().x_only_public_key().0,
        ));
        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x22; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: spk.clone(),
            }],
        };
        let mut tr_psbt = BitcoinPsbt::from_unsigned_tx(unsigned).unwrap();
        tr_psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk,
        });
        tr_psbt.inputs[0].tap_internal_key = Some(xpk);
        tr_psbt.inputs[0]
            .tap_key_origins
            .insert(xpk, (Vec::new(), (master.fingerprint(&secp), path)));
        tr_psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(TapSighashType::None));
        assert!(sign_psbt_with_xpriv(&mut tr_psbt, &master).is_err());
    }

    #[test]
    fn rejects_spoofed_bip32_derivation_not_owning_script_pubkey() {
        let master = test_xpriv();
        let foreign_spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([0xee; 20]));
        let mut psbt = make_wpkh_psbt(&master, "m/84'/1'/0'/0/0", Some(foreign_spk), None);
        assert!(sign_psbt_with_xpriv(&mut psbt, &master).is_err());

        // Raw key signer must also refuse to sign foreign spk even if bip32_derivation lists its pubkey
        let secp = Secp256k1::new();
        let child = master
            .derive_priv(
                &secp,
                &[
                    ChildNumber::from_hardened_idx(84).unwrap(),
                    ChildNumber::from_hardened_idx(1).unwrap(),
                    ChildNumber::from_hardened_idx(0).unwrap(),
                    ChildNumber::from_normal_idx(0).unwrap(),
                    ChildNumber::from_normal_idx(0).unwrap(),
                ],
            )
            .unwrap();
        let signed = sign_psbt_with_raw_key(&mut psbt, &child.private_key.secret_bytes()).unwrap();
        assert_eq!(signed, 0);
    }

    #[test]
    fn build_unsigned_psbt_enforces_max_memo_bytes() {
        let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([0x44; 20]));
        let addr = address_from_bitcoin_script(&spk, Network::Regtest).unwrap();
        let inp = PsbtInputDescriptor {
            txid: [0x33; 32],
            vout: 0,
            value: 100_000,
            height: 1,
            script_pubkey: spk,
            script_format: ScriptFormat::NativeSegwit,
            non_witness_tx: None,
            redeem_script: None,
            witness_script: None,
            bip32_derivations: Vec::new(),
            tap_internal_key: None,
            tap_key_origins: Vec::new(),
        };

        let too_big = vec![b'a'; MAX_MEMO_BYTES + 1];
        assert!(build_unsigned_psbt(
            &[inp.clone()],
            &addr,
            50_000,
            2,
            &addr,
            None,
            None,
            &[],
            true,
            0,
            Some(too_big),
            PickingStrategy::Merge,
            Network::Regtest,
        )
        .is_err());

        let exact_max = vec![b'a'; MAX_MEMO_BYTES];
        let (_psbt, fee_with_80) = build_unsigned_psbt(
            &[inp.clone()],
            &addr,
            50_000,
            10,
            &addr,
            None,
            None,
            &[],
            true,
            0,
            Some(exact_max),
            PickingStrategy::Merge,
            Network::Regtest,
        )
        .unwrap();
        let (_psbt2, fee_no_memo) = build_unsigned_psbt(
            &[inp],
            &addr,
            50_000,
            10,
            &addr,
            None,
            None,
            &[],
            true,
            0,
            None,
            PickingStrategy::Merge,
            Network::Regtest,
        )
        .unwrap();
        // 80-byte OP_RETURN script is 83 bytes -> 8 + 1 + 83 = 92 vB -> +920 sat at 10 sat/vB
        assert_eq!(fee_with_80 - fee_no_memo, 920);
    }

    #[test]
    fn taproot_script_path_verifies_control_block_commitment() {
        use bitcoin::opcodes::all::OP_CHECKSIG;
        use bitcoin::taproot::{LeafVersion, TaprootBuilder};

        let secp = Secp256k1::new();
        let master = test_xpriv();
        let path = DerivationPath::from_str("m/86'/1'/0'/0/0").unwrap();
        let child = master.derive_priv(&secp, &path).unwrap();
        let leaf_xpk = child.to_keypair(&secp).x_only_public_key().0;

        let internal_path = DerivationPath::from_str("m/86'/1'/0'/0/1").unwrap();
        let internal_xpk = master
            .derive_priv(&secp, &internal_path)
            .unwrap()
            .to_keypair(&secp)
            .x_only_public_key()
            .0;

        let leaf_script = ScriptBuf::builder()
            .push_x_only_key(&leaf_xpk)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let leaf_hash = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf_script.clone())
            .unwrap()
            .finalize(&secp, internal_xpk)
            .unwrap();
        let valid_cb = spend_info
            .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
            .unwrap();
        let spk = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());

        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x55; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: spk.clone(),
            }],
        };

        // 1. Valid control block must sign cleanly
        let mut psbt_ok = BitcoinPsbt::from_unsigned_tx(unsigned.clone()).unwrap();
        psbt_ok.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk.clone(),
        });
        psbt_ok.inputs[0].tap_internal_key = Some(internal_xpk);
        psbt_ok.inputs[0]
            .tap_key_origins
            .insert(leaf_xpk, (vec![leaf_hash], (master.fingerprint(&secp), path.clone())));
        psbt_ok.inputs[0]
            .tap_scripts
            .insert(valid_cb.clone(), (leaf_script.clone(), LeafVersion::TapScript));
        assert_eq!(sign_psbt_with_xpriv(&mut psbt_ok, &master).unwrap(), 1);

        // 2. Forged control block (flipped parity) must be rejected
        let mut bad_cb = valid_cb;
        bad_cb.output_key_parity = match bad_cb.output_key_parity {
            bitcoin::secp256k1::Parity::Even => bitcoin::secp256k1::Parity::Odd,
            bitcoin::secp256k1::Parity::Odd => bitcoin::secp256k1::Parity::Even,
        };
        let mut psbt_bad = BitcoinPsbt::from_unsigned_tx(unsigned).unwrap();
        psbt_bad.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk,
        });
        psbt_bad.inputs[0].tap_internal_key = Some(internal_xpk);
        psbt_bad.inputs[0]
            .tap_key_origins
            .insert(leaf_xpk, (vec![leaf_hash], (master.fingerprint(&secp), path)));
        psbt_bad.inputs[0]
            .tap_scripts
            .insert(bad_cb, (leaf_script, LeafVersion::TapScript));
        assert!(sign_psbt_with_xpriv(&mut psbt_bad, &master).is_err());
    }

    #[test]
    fn legacy_p2pkh_psbt_requires_non_witness_utxo_and_omits_witness_utxo() {
        let spk = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([0x77; 20]));
        let addr = address_from_bitcoin_script(&spk, Network::Regtest).unwrap();
        let prev_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0xaa; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: spk.clone(),
            }],
        };

        let mut inp = PsbtInputDescriptor {
            txid: prev_tx.compute_txid().to_byte_array(),
            vout: 0,
            value: 100_000,
            height: 1,
            script_pubkey: spk,
            script_format: ScriptFormat::Legacy,
            non_witness_tx: None,
            redeem_script: None,
            witness_script: None,
            bip32_derivations: Vec::new(),
            tap_internal_key: None,
            tap_key_origins: Vec::new(),
        };

        // Missing non_witness_tx must error
        assert!(build_unsigned_psbt(
            &[inp.clone()],
            &addr,
            50_000,
            2,
            &addr,
            None,
            None,
            &[],
            true,
            0,
            None,
            PickingStrategy::Merge,
            Network::Regtest,
        )
        .is_err());

        // With non_witness_tx, PSBT sets non_witness_utxo and omits witness_utxo
        inp.non_witness_tx = Some(prev_tx);
        let (psbt, _) = build_unsigned_psbt(
            &[inp],
            &addr,
            50_000,
            2,
            &addr,
            None,
            None,
            &[],
            true,
            0,
            None,
            PickingStrategy::Merge,
            Network::Regtest,
        )
        .unwrap();
        assert!(psbt.inputs[0].non_witness_utxo.is_some());
        assert!(psbt.inputs[0].witness_utxo.is_none());
    }
}
