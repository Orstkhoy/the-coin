use coin_mobile::dispatch;
use serde_json::{json,Value};
use the_coin::{constants::Network, crypto::hash_to_hex, genesis::canonical_genesis_block, merkle::build_merkle_proof};

#[test]
fn inclusion_checks_txid_block_hash_root_and_proof_of_work(){
    let b=canonical_genesis_block(Network::Regtest);
    let id=b.transactions[0].txid();
    let proof=build_merkle_proof(&[id],0,b.header.hash()).unwrap();
    let mut request=json!({"op":"proof","txid":hex::encode(id),"blockHash":b.hash_hex(),
        "proof":{"merkle_root":hex::encode(proof.merkle_root),"steps":[]},
        "block":{"hash":b.hash_hex(),"version":format!("0x{:08x}",b.header.version),"bits":format!("0x{:08x}",b.header.bits),
        "nonce":b.header.nonce,"timestamp":b.header.timestamp,"prev_hash":hash_to_hex(&b.header.prev_block_hash),"merkle_root":hex::encode(b.header.merkle_root)}});
    assert_eq!(dispatch(&request).unwrap(),true);
    request["block"]["nonce"]=json!(b.header.nonce+1);
    assert_eq!(dispatch(&request).unwrap(),false);
    request["block"]["nonce"]=json!(b.header.nonce);
    request["proof"]["steps"]=json!([{"hash":hex::encode(id),"side":"LEFT"}]);
    assert_eq!(dispatch(&request).unwrap(),false);
}

#[test]
#[ignore="Read-only live mainnet smoke test (requires network)"]
fn public_explorer_contract(){
    const BASE:&str="https://the-coin-mainnet-production.up.railway.app/api";
    let agent=ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
    let get=|path:&str|->Value{agent.get(&format!("{BASE}/{path}")).call().unwrap().into_json().unwrap()};
    let status=get("status");assert_eq!(status["network"],"Mainnet");
    let network=get("network-params");assert_eq!(network["currency"]["magic_hex"],hex::encode(Network::Mainnet.params().magic));
    assert!(get("fee-estimates")["3"].as_u64().unwrap()>=1);
    let block=get("block/1");
    let txid=block["transactions"][0]["txid"].as_str().unwrap();
    let detail=get(&format!("tx/{txid}"));
    let hex=agent.get(&format!("{BASE}/tx/{txid}/hex")).call().unwrap().into_string().unwrap();
    assert_eq!(dispatch(&json!({"op":"transaction","hex":hex})).unwrap()["txid"],txid);
    assert_eq!(dispatch(&json!({"op":"proof","txid":txid,"blockHash":detail["block_hash"],"proof":detail["spv_proof"],"block":block})).unwrap(),true);
    let address=detail["outputs"][0]["address"].as_str().unwrap();
    assert!(get(&format!("address/{address}/utxo")).is_array());
    assert!(get(&format!("address/{address}/txs")).as_array().unwrap().iter().any(|entry|entry["txid"]==txid));
}

