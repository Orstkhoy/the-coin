use coin_mobile::dispatch;
use serde_json::{json,Value};
use the_coin::{constants::Network, genesis::canonical_genesis_block, merkle::build_merkle_proof};

fn anchored(headers: &[the_coin::block::BlockHeader], target: usize, network: Network, txid: &str, proof: Value) -> bool {
    let req = json!({"op":"proofStart","network":network,"tipHeight":headers.len()-1,
        "tipHash":headers.last().unwrap().hash_hex(),"blockHeight":target,"blockHash":headers[target].hash_hex()});
    let session=dispatch(&req).unwrap();
    for (i,h) in headers.iter().enumerate() {
        dispatch(&json!({"op":"proofPage","session":session,"from":i,"headers":[hex::encode(h.serialize_bytes())]})).unwrap();
    }
    dispatch(&json!({"op":"proof","session":session,"txid":txid,"proof":proof})).unwrap()==true
}

#[test]
fn genesis_anchored_inclusion_binds_page_order_tip_and_transaction() {
    use the_coin::{blockchain::Blockchain, crypto::AddressType, wallet::Wallet};
    let net = Network::Regtest;
    let mut chain = Blockchain::init_canonical_genesis(net);
    let miner=Wallet::generate(None,AddressType::Segwit,net);
    chain.mine_block(&miner.address).unwrap();
    let b=&chain.blocks[0];
    let id=b.transactions[0].txid();
    let proof=build_merkle_proof(&[id],0,b.header.hash()).unwrap();
    let path=json!({"merkle_root":hex::encode(proof.merkle_root),"steps":[]});
    assert!(anchored(&chain.headers(),0,net,&hex::encode(id),path.clone()));
    assert!(!anchored(&chain.headers(),1,net,&hex::encode(id),path.clone()));
    assert!(!anchored(&chain.headers(),0,net,&"00".repeat(32),path.clone()));
    let session=dispatch(&json!({"op":"proofStart","network":net,"tipHeight":1,"tipHash":chain.tip().unwrap().hash_hex(),
        "blockHeight":0,"blockHash":b.hash_hex()})).unwrap();
    let page=json!({"op":"proofPage","session":session,"from":0,"headers":[hex::encode(b.header.serialize_bytes())]});
    dispatch(&page).unwrap();
    assert!(dispatch(&page).is_err());
    assert_eq!(dispatch(&json!({"op":"proof","session":session,"txid":hex::encode(id),"proof":path})).unwrap(), false);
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
    let header=the_coin::block::BlockHeader {
        version:u32::from_str_radix(block["version"].as_str().unwrap().trim_start_matches("0x"),16).unwrap(),
        bits:u32::from_str_radix(block["bits"].as_str().unwrap().trim_start_matches("0x"),16).unwrap(),
        nonce:block["nonce"].as_u64().unwrap(),timestamp:block["timestamp"].as_u64().unwrap(),
        prev_block_hash:hex::decode(block["prev_hash"].as_str().unwrap()).unwrap().try_into().unwrap(),
        merkle_root:hex::decode(block["merkle_root"].as_str().unwrap()).unwrap().try_into().unwrap(),
    };
    assert!(anchored(&[canonical_genesis_block(Network::Mainnet).header,header],1,Network::Mainnet,txid,detail["spv_proof"].clone()));
    let address=detail["outputs"][0]["address"].as_str().unwrap();
    assert!(get(&format!("address/{address}/utxo")).is_array());
    assert!(get(&format!("address/{address}/txs")).as_array().unwrap().iter().any(|entry|entry["txid"]==txid));
}


#[test]
fn offline_parent_details_and_local_network_limits_bind_snapshot_values() {
    use the_coin::constants::MAX_SUPPLY;
    let net = Network::Regtest;
    let genesis = canonical_genesis_block(net);
    let tx = &genesis.transactions[0];
    let detail = dispatch(&json!({"op":"transaction","hex":tx.to_bitcoin_hex()})).unwrap();
    assert_eq!(detail["txid"], tx.txid_hex());
    assert_eq!(detail["is_coinbase"], tx.is_coinbase());
    assert_eq!(detail["outputs"].as_array().unwrap().len(), tx.outputs.len());
    for (i, output) in tx.outputs.iter().enumerate() {
        assert_eq!(detail["outputs"][i]["value"], output.value);
        assert_eq!(detail["outputs"][i]["script"], hex::encode(output.script_pubkey.to_bitcoin_script().as_bytes()));
    }
    let spec = dispatch(&json!({"op":"network","network":net})).unwrap();
    assert_eq!(spec["coinbase_maturity"], net.params().coinbase_maturity);
    assert_eq!(spec["max_supply"], MAX_SUPPLY);
}
