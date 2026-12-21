use super::*;
use bitcoin::bip32::DerivationPath;
use std::{str::FromStr, sync::Mutex};
use the_coin::ledger::{
    client::{
        apdu::StatusWord,
        protocol::{self, Request, Step},
        psbt::{apply_partial_signature, get_v2_maps},
        SignPsbtYieldedObject,
    },
    networks::convert_bitcoin_address_to_coin,
};

enum Operation {
    Fingerprint,
    Xpub,
    Register(WalletAccount),
    Address(WalletAccount, bool, u32),
    Sign(bitcoin::Psbt, Network),
}

static SESSION: Mutex<Option<(Request, Operation)>> = Mutex::new(None);

pub(super) fn run(v: &Value) -> Result<Value> {
    let mut session = SESSION.lock().map_err(|_| "Ledger session unavailable")?;
    match string(v, "op")? {
        "ledgerCancel" => {
            *session = None;
            Ok(Value::Null)
        }
        "ledgerStart" => {
            let allow_reset = v.get("reset").and_then(Value::as_bool).unwrap_or(false);
            if session.is_some() && !allow_reset {
                return Err(
                    "A Ledger session is already active; cancel or reset it before starting another command."
                        .into(),
                );
            }
            if allow_reset {
                *session = None;
            }
            let (req, step) = match string(v, "command")? {
                "fingerprint" => (
                    protocol::prepare_get_master_fingerprint(),
                    Operation::Fingerprint,
                ),
                "xpub" => (
                    protocol::prepare_get_extended_pubkey(
                        &DerivationPath::from_str(string(v, "path")?).map_err(|e| e.to_string())?,
                        true,
                    ),
                    Operation::Xpub,
                ),
                "register" => {
                    let a = account(v)?;
                    (
                        protocol::prepare_register_wallet(&a.to_ledger_policy()?),
                        Operation::Register(a),
                    )
                }
                "address" => {
                    let a = account(v)?;
                    let i = index(v, "index")?;
                    let change = arg(v, "change")?;
                    (
                        protocol::prepare_get_wallet_address(
                            &a.to_ledger_policy()?,
                            a.ledger_hmac_bytes()?.as_ref(),
                            change,
                            i,
                            true,
                        ),
                        Operation::Address(a, change, i),
                    )
                }
                "sign" => {
                    let a = account(v)?;
                    let p = spend::parse(v)?;
                    let prev = spend::prevouts(&p)?;
                    // The host keeps authenticated COIN parents in the original PSBT. The Bitcoin
                    // app accepts witness UTXOs for SegWit, with its own on-device warning for v0.
                    let mut device_psbt = p.clone();
                    for (i, txo) in prev.iter().enumerate() {
                        let input = &mut device_psbt.inputs[i];
                        let spk = txo.script_pubkey.to_bitcoin_script();
                        let nested = input
                            .redeem_script
                            .as_ref()
                            .is_some_and(|s| s.is_witness_program() && s.to_p2sh() == spk);
                        if !spk.is_witness_program() && !nested {
                            return Err(
                                "The stock Ledger Bitcoin app requires a Bitcoin parent ID for legacy inputs. This COIN outpoint cannot be signed by that firmware."
                                    .into(),
                            );
                        }
                        input.witness_utxo = Some(bitcoin::TxOut {
                            value: bitcoin::Amount::from_sat(txo.value),
                            script_pubkey: spk,
                        });
                        input.non_witness_utxo = None;
                    }
                    let maps = get_v2_maps(&device_psbt).map_err(|e| e.to_string())?;
                    (
                        protocol::prepare_sign_psbt(
                            &maps,
                            &a.to_ledger_policy()?,
                            a.ledger_hmac_bytes()?.as_ref(),
                        ),
                        Operation::Sign(p, a.network),
                    )
                }
                _ => return Err("Unknown Ledger command".into()),
            };
            let command = hex::encode(req.command().encode());
            *session = Some((req, step));
            Ok(json!({ "apdu": command }))
        }
        "ledgerStep" => {
            let (mut req, step) = session.take().ok_or("Ledger session has ended")?;
            let mut data = hex::decode(string(v, "response")?).map_err(|_| "Invalid APDU")?;
            if data.len() < 2 {
                return Err("Truncated APDU".into());
            }
            let status = data.split_off(data.len() - 2);
            match req
                .step(
                    StatusWord::from(u16::from_be_bytes([status[0], status[1]])),
                    data,
                )
                .map_err(|e| e.to_string())?
            {
                Step::Continue(cmd) => {
                    *session = Some((req, step));
                    Ok(json!({ "apdu": hex::encode(cmd.encode()) }))
                }
                Step::Done(bytes) => {
                    let result = match step {
                        Operation::Fingerprint => json!(protocol::parse_master_fingerprint(&bytes)
                            .map_err(|e| e.to_string())?
                            .to_string()),
                        Operation::Xpub => json!(protocol::parse_extended_pubkey(&bytes)
                            .map_err(|e| e.to_string())?
                            .to_string()),
                        Operation::Register(a) => {
                            let (id, mac) =
                                protocol::parse_wallet_registration(&bytes).map_err(|e| e.to_string())?;
                            if id != a.to_ledger_policy()?.id() {
                                return Err("Ledger returned another policy ID".into());
                            }
                            json!(hex::encode(mac))
                        }
                        Operation::Address(a, change, i) => {
                            let addr =
                                protocol::parse_wallet_address(&bytes).map_err(|e| e.to_string())?;
                            a.to_ledger_policy()?
                                .check_address(change, i, &addr)
                                .map_err(|e| e.to_string())?;
                            json!({
                                "device": addr.assume_checked_ref().to_string(),
                                "coin": convert_bitcoin_address_to_coin(&addr, a.network)?
                            })
                        }
                        Operation::Sign(mut p, net) => {
                            let sigs = protocol::parse_sign_psbt_results(req.into_yielded())
                                .map_err(|e| e.to_string())?;
                            if sigs.is_empty() {
                                return Err("Ledger returned no signatures".into());
                            }
                            for (i, obj) in sigs {
                                if i >= p.inputs.len() {
                                    return Err("Invalid signature input".into());
                                }
                                if let SignPsbtYieldedObject::Partial(sig) = obj {
                                    apply_partial_signature(&mut p, i, sig)
                                        .map_err(|e| format!("{e:?}"))?;
                                } else {
                                    return Err("Unexpected Ledger response".into());
                                }
                            }
                            spend::review(&p, net)
                        }
                    };
                    Ok(json!({ "result": result }))
                }
            }
        }
        _ => Err("Unknown Ledger operation".into()),
    }
}
