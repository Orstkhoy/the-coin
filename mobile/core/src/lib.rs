//! Local-only bridge used by the two Expo modules. Network access lives in the public-data client.
mod accounts;
mod hardware;
mod spend;

use bitcoin::hashes::Hash;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::ffi::{c_char, CStr, CString};
use the_coin::{block::BlockHeader, constants::Network, merkle::{MerkleProof, MerkleProofStep, verify_merkle_proof}, standalone_wallet::WalletAccount};
use zeroize::Zeroize;

type Result<T> = std::result::Result<T, String>;
fn arg<T: DeserializeOwned>(v: &Value, name: &str) -> Result<T> {
    serde_json::from_value(v.get(name).ok_or_else(|| format!("Missing {name}"))?.clone())
        .map_err(|_| format!("Invalid {name}"))
}
fn string<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name].as_str().ok_or_else(|| format!("Missing {name}"))
}
fn hash(s: &str) -> Result<[u8;32]> {
    let mut bytes = [0;32];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| "Invalid hash")?;
    Ok(bytes)
}
fn index(v: &Value, key: &str) -> Result<u32> {
    let n: u32 = arg(v, key)?;
    if n >= (1 << 31) { return Err("Index must be unhardened".into()); }
    Ok(n)
}
fn account(v: &Value) -> Result<WalletAccount> {
    let a: WalletAccount = arg(v, "account")?;
    if a.imported_privkey_hex.is_some() || a.next_change_index >= 1<<31 || a.next_receive_index >= 1<<31 {
        return Err("Invalid public account".into());
    }
    Ok(a)
}
fn verify_proof(v: &Value) -> Result<Value> {
    let txid = hash(string(v,"txid")?)?;
    let b = &v["block"];
    let hex_u32 = |k| u32::from_str_radix(string(b,k)?.trim_start_matches("0x"),16).map_err(|_|"Invalid header field".to_string());
    let header = BlockHeader { version: hex_u32("version")?, bits: hex_u32("bits")?, prev_block_hash:hash(string(b,"prev_hash")?)?,
        merkle_root: hash(string(b,"merkle_root")?)?, nonce: arg(b,"nonce")?, timestamp:arg(b,"timestamp")? };
    let p=&v["proof"];
    let mut steps=Vec::new();
    for step in p["steps"].as_array().ok_or("Missing proof steps")? {
        let is_left=match string(step,"side")? { "LEFT"=>true, "RIGHT"=>false, _=>return Err("Invalid proof direction".into()) };
        steps.push(MerkleProofStep{is_left,sibling_hash:hash(string(step,"hash")?)?});
    }
    let proof=MerkleProof{ txid,block_hash:hash(string(v,"blockHash")?)?,merkle_root:hash(string(p,"merkle_root")?)?,steps };
    Ok(json!(header.hash()==proof.block_hash && header.hash_hex()==string(b,"hash")? && header.has_valid_pow()
        && header.merkle_root==proof.merkle_root && verify_merkle_proof(&proof)))
}
pub fn dispatch(v: &Value) -> Result<Value> {
    match string(v,"op")? {
        "mnemonic" => Ok(json!(the_coin::hd_wallet::generate_mnemonic(arg(v,"words")?).map_err(|e|e.to_string())?)),
        "account" => accounts::make(v),
        "exportWif" => accounts::wif(v),
        "addresses" => {
            let a=account(v)?; let start=index(v,"start")?; let count:u32=arg(v,"count")?; let change=arg(v,"change")?;
            if count > 100 || start + count > 1<<31 { return Err("Invalid address range".into()); }
            (start..start+count).map(|i| {let d=a.derive_address(change,i)?;
                Ok(json!({"address":d.address,"script":hex::encode(d.script_pubkey.as_bytes()),"index":i,"change":change,"path":d.full_path}))
            }).collect::<Result<Vec<_>>>().map(Value::Array)
        }
        "descriptor" => {
            let a=account(v)?; let d=a.multipath_descriptor();
            let checksum=miniscript::descriptor::checksum::desc_checksum(&d).map_err(|e|e.to_string())?;
            Ok(json!(format!("{d}#{checksum}")))
        }
        "network" => {
            let net:Network=arg(v,"network")?;
            Ok(the_coin::ledger::networks::currency_spec_json(net))
        }
        "transaction" => {
            let tx=the_coin::transaction::Transaction::from_bitcoin_hex(string(v,"hex")?).map_err(|e|e.to_string())?;
            Ok(json!({"txid":tx.txid_hex(),"spent":tx.inputs.iter().map(|i|format!("{}:{}",hex::encode(i.prev_txid),i.prev_vout)).collect::<Vec<_>>()}))
        }
        "proof" => verify_proof(v),
        "build"|"inspect"|"sign"|"combine"|"finalize"|"bump" => spend::run(v),
        "ledgerStart"|"ledgerStep"|"ledgerCancel" => hardware::run(v),
        _=>Err("Unknown wallet operation".into()),
    }
}

fn respond(input:&str)->String {
    let result=std::panic::catch_unwind(||{
        if input.len()>16*1024*1024 { return Err("Request exceeds limit".into()); }
        let v:Value=serde_json::from_str(input).map_err(|_| "Invalid wallet request")?;
        dispatch(&v)
    }).unwrap_or_else(|_| Err("Wallet operation failed".into()));
    match result {Ok(value)=>json!({"value":value}),Err(error)=>json!({"error":error})}.to_string()
}

/// # Safety
/// Caller owns a valid NUL-terminated UTF-8 request for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn coin_call(request:*const c_char)->*mut c_char {
    if request.is_null(){return std::ptr::null_mut();}
    let result=respond(CStr::from_ptr(request).to_str().unwrap_or(""));
    CString::new(result).unwrap().into_raw()
}
/// # Safety
/// Pass a pointer returned by coin_call exactly once.
#[no_mangle]
pub unsafe extern "C" fn coin_free(ptr:*mut c_char){
    if !ptr.is_null(){ let mut bytes=CString::from_raw(ptr).into_bytes_with_nul(); bytes.zeroize(); }
}
#[cfg(target_os="android")]
#[no_mangle]
pub extern "system" fn Java_org_thecoin_engine_CoinEngineModule_dispatch(mut env:jni::JNIEnv, _this:jni::objects::JObject, input:jni::objects::JString)->jni::sys::jstring{
    let request:String=match env.get_string(&input){Ok(s)=>s.into(),Err(_)=>return std::ptr::null_mut()};
    let request=zeroize::Zeroizing::new(request);
    let response=zeroize::Zeroizing::new(respond(&request));
    env.new_string(response.as_str()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

