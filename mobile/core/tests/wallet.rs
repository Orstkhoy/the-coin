use bitcoin::secp256k1::Secp256k1;
use coin_mobile::dispatch;
use serde_json::{json,Value};
use std::str::FromStr;
use the_coin::{blockchain::Blockchain,constants::Network,hd_wallet::mnemonic_to_seed,ledger::psbt_signer::parse_psbt_any,transaction::Transaction};

const PHRASE:&str="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
fn call(v:Value)->Value{dispatch(&v).unwrap()}
fn account(scheme:&str,net:&str,pass:&str)->Value{
    call(json!({"op":"account","kind":"seed","network":net,"scheme":scheme,"index":0,"phrase":PHRASE,"passphrase":pass}))
}
fn addr(account:&Value,change:bool,i:u32)->Value{
    call(json!({"op":"addresses","account":account,"start":i,"count":1,"change":change}))[0].clone()
}

#[test]
fn vectors_and_public_imports(){
    assert_eq!(hex::encode(mnemonic_to_seed(PHRASE,"TREZOR").unwrap()),"c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04");
    for(scheme,prefix) in [("segwit","coin1q"),("taproot","coin1p"),("nested","P"),("legacy","C")]{
        let a=account(scheme,"mainnet","");
        let first=addr(&a,false,0);
        assert!(first["address"].as_str().unwrap().starts_with(prefix),"{}",first["address"]);
        if scheme=="taproot"{assert_eq!(first["script"],"5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");}
        if scheme=="segwit"{let btc=bitcoin::Address::from_str("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu").unwrap().assume_checked();assert_eq!(first["script"],hex::encode(btc.script_pubkey()));}
        let watch=call(json!({"op":"account","kind":"watch","scheme":scheme,"xpub":a["policy_keys"][0],"network":"mainnet"}));
        assert_eq!(addr(&watch,true,17)["address"],addr(&a,true,17)["address"]);
        assert_ne!(addr(&a,true,0)["address"],first["address"]);
        let desc=call(json!({"op":"descriptor","account":a}));
        let imported=call(json!({"op":"account","kind":"policy","scheme":scheme,"template":desc,"keys":[],"network":"mainnet"}));
        assert_eq!(addr(&imported,false,12)["address"],addr(&a,false,12)["address"]);
        let wif=call(json!({"op":"exportWif","account":a,"phrase":PHRASE,"passphrase":"","change":false,"index":0}));
        let fixed=call(json!({"op":"account","kind":"wif","network":"mainnet","scheme":scheme,"wif":wif}));
        assert_eq!(addr(&fixed,false,0)["address"], first["address"]);
        assert!(!fixed.to_string().contains(wif.as_str().unwrap()));assert!(fixed["imported_privkey_hex"].is_null());
    }
    let test=account("nested","testnet","");
    assert_eq!(addr(&test,false,0)["address"],"2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
    assert!(addr(&account("segwit","testnet",""),false,0)["address"].as_str().unwrap().starts_with("tcoin1q"));
    assert!(dispatch(&json!({"op":"account","kind":"watch","scheme":"nested","network":"mainnet","xpub":test["xpub"]})).is_err());
}

fn funded(a:&Value,strategy:&str)->(Blockchain,Value){
    let mut chain=Blockchain::init_canonical_genesis(Network::Regtest);
    let first=addr(a,false,0);
    let (b,_)=chain.mine_block(first["address"].as_str().unwrap()).unwrap();
    let tx=&b.transactions[0];
    let u=json!({"txid":tx.txid_hex(),"vout":0,"value":tx.outputs[0].value,"height":1,"is_coinbase":true,"spendable":true,"availability_known":true,
        "address":first["address"],"is_change":false,"index":0,"raw_tx_hex":tx.to_bitcoin_hex()});
    let review=call(json!({"op":"build","network":"regtest","account":a,"utxos":[u],"recipient":addr(a,false,1)["address"],"amount":"0.02","rate":4,"rbf":true,"memo":"regtest","strategy":strategy}));
    (chain,review)
}
fn sign(r:&Value,pass:&str)->Value{call(json!({"op":"sign","network":"regtest","psbt":r["psbt_v2_base64"],"phrase":PHRASE,"passphrase":pass}))}
fn finalize(r:&Value)->Value{call(json!({"op":"finalize","network":"regtest","psbt":r["psbt_v2_base64"]}))}
#[test]
fn real_mempool_accepts_all_four_spends_and_rbf(){
    for(scheme,strategy) in [("legacy","DeepFirst"),("nested","Merge"),("segwit","CoinSelect"),("taproot","CoinSelect")]{
        let a=account(scheme,"regtest","");
        let(mut chain,r)=funded(&a,strategy);
        let v0=parse_psbt_any(r["psbt_v0_base64"].as_str().unwrap()).unwrap();
        let v2=parse_psbt_any(r["psbt_v2_base64"].as_str().unwrap()).unwrap();
        assert_eq!(v0,v2);
        let mut bad=v0.clone();
        if let Some(wu) = bad.inputs[0].witness_utxo.as_mut() {
            wu.value = bitcoin::Amount::from_sat(1);
        } else if let Some(nwu) = bad.inputs[0].non_witness_utxo.as_mut() {
            nwu.output[0].value = bitcoin::Amount::from_sat(1);
        }
        assert!(dispatch(&json!({"op":"sign","network":"regtest","psbt":bad.to_string(),"phrase":PHRASE,"passphrase":""})).is_err());
        let signed=finalize(&sign(&r,""));let tx=Transaction::from_bitcoin_hex(signed["hex"].as_str().unwrap()).unwrap();
        assert!(r["fee"].as_u64().unwrap()>=4*tx.vsize() as u64);
        assert_eq!(signed["txid"],tx.txid_hex());let orig=tx.txid();
        assert_eq!(chain.add_to_mempool(tx).unwrap().0,r["fee"].as_u64().unwrap());
        let bump=call(json!({"op":"bump","network":"regtest","account":a,"psbt":r["psbt_v2_base64"],"previousHex":signed["hex"],"changeIndex":0,"rate":20}));
        assert_eq!(r["outputs"][0],bump["outputs"][0]);assert_eq!(r["outputs"][1],bump["outputs"][1]);
        let newer=Transaction::from_bitcoin_hex(finalize(&sign(&bump,""))["hex"].as_str().unwrap()).unwrap();
        let(fee,replaced)=chain.add_to_mempool(newer).unwrap();assert_eq!(replaced,vec![orig]);assert_eq!(fee,bump["fee"].as_u64().unwrap());
    }
}

#[test]
fn sweep_spends_entire_balance_without_change_and_mempool_accepts(){
    for (scheme,memo) in [("legacy",""),("nested","sweep-memo"),("segwit",""),("taproot","max")]{
        let a=account(scheme,"regtest","");
        let mut chain=Blockchain::init_canonical_genesis(Network::Regtest);
        let a0=addr(&a,false,0);
        let a1=addr(&a,false,1);
        let (b1,_)=chain.mine_block(a0["address"].as_str().unwrap()).unwrap();
        let (b2,_)=chain.mine_block(a1["address"].as_str().unwrap()).unwrap();
        let tx1=&b1.transactions[0];
        let tx2=&b2.transactions[0];
        let u0=json!({"txid":tx1.txid_hex(),"vout":0,"value":tx1.outputs[0].value,"height":1,"is_coinbase":true,"spendable":true,"availability_known":true,
            "address":a0["address"],"is_change":false,"index":0,"raw_tx_hex":tx1.to_bitcoin_hex()});
        let u1=json!({"txid":tx2.txid_hex(),"vout":0,"value":tx2.outputs[0].value,"height":2,"is_coinbase":true,"spendable":true,"availability_known":true,
            "address":a1["address"],"is_change":false,"index":1,"raw_tx_hex":tx2.to_bitcoin_hex()});
        let total_in=tx1.outputs[0].value+tx2.outputs[0].value;
        let recipient=addr(&a,false,2)["address"].as_str().unwrap().to_string();
        let r=call(json!({"op":"build","network":"regtest","account":a,"utxos":[u0.clone(),u1.clone()],"recipient":recipient,"rate":5,"rbf":true,"memo":memo,"sweep":true}));
        assert_eq!(r["inputs"].as_array().unwrap().len(),2);
        let expected_outputs=if memo.is_empty(){1}else{2};
        assert_eq!(r["outputs"].as_array().unwrap().len(),expected_outputs);
        let fee=r["fee"].as_u64().unwrap();
        let out_val=r["outputs"][0]["value"].as_u64().unwrap();
        assert_eq!(out_val+fee,total_in);
        assert_eq!(r["total_in"].as_u64().unwrap(),total_in);
        let signed=finalize(&sign(&r,""));
        let tx=Transaction::from_bitcoin_hex(signed["hex"].as_str().unwrap()).unwrap();
        assert!(fee>=5*tx.vsize() as u64);
        assert_eq!(chain.add_to_mempool(tx).unwrap().0,fee);
    }
    // Reject sweep when fee consumes the balance or leaves dust.
    let a=account("segwit","regtest","");
    let mut chain=Blockchain::init_canonical_genesis(Network::Regtest);
    let a0=addr(&a,false,0);
    let (b1,_)=chain.mine_block(a0["address"].as_str().unwrap()).unwrap();
    let tx1=&b1.transactions[0];
    let dust_utxo=json!({"txid":tx1.txid_hex(),"vout":0,"value":600,"height":1,"is_coinbase":true,"spendable":true,"availability_known":true,
        "address":a0["address"],"is_change":false,"index":0,"raw_tx_hex":tx1.to_bitcoin_hex()});
    assert!(dispatch(&json!({"op":"build","network":"regtest","account":a,"utxos":[dust_utxo],"recipient":addr(&a,false,1)["address"],"rate":10,"rbf":true,"memo":"","sweep":true})).is_err());
}

#[test]
fn sortedmulti_requires_two_distinct_cosigners(){
    let a=account("segwit","regtest","a");let b=account("segwit","regtest","b");
    for template in ["wsh(sortedmulti(2,@0/**,@1/**))","sh(wsh(sortedmulti(2,@0/**,@1/**)))"] {
    let policy=call(json!({"op":"account","kind":"policy","network":"regtest","scheme":"multisig","template":template,"keys":[a["policy_keys"][0],b["policy_keys"][0]]}));
    let(mut chain,r)=funded(&policy,"CoinSelect");let first=sign(&r,"a");let second=sign(&r,"b");
    assert!(dispatch(&json!({"op":"finalize","network":"regtest","psbt":first["psbt_v2_base64"]})).is_err());
    let both=call(json!({"op":"combine","network":"regtest","psbt":first["psbt_v2_base64"],"other":second["psbt_v0_base64"]}));
    let tx=Transaction::from_bitcoin_hex(finalize(&both)["hex"].as_str().unwrap()).unwrap();assert!(chain.add_to_mempool(tx).is_ok());
    }
}

#[test]
fn ledger_requests_drive_upstream_transport_and_paranoid_verification(){
    use the_coin::ledger::{client::{apdu::APDUCommand,client::Transport},transport::SoftwareLedgerDevice};
    let master=bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest,&mnemonic_to_seed(PHRASE,"").unwrap()).unwrap();
    let dev=SoftwareLedgerDevice::from_xprv(master);
    let exchange=|mut command:Value|{
        command["op"]=json!("ledgerStart");
        let mut frame=call(command);
        while let Some(cmd)=frame["apdu"].as_str(){
            let bytes=hex::decode(cmd).unwrap();let apdu=APDUCommand{cla:bytes[0],ins:bytes[1],p1:bytes[2],p2:bytes[3],data:bytes[5..].to_vec()};
            let(sw,mut data)=dev.exchange(&apdu).unwrap();data.extend(u16::from(sw).to_be_bytes());
            frame=call(json!({"op":"ledgerStep","response":hex::encode(data)}));
        }frame["result"].clone()
    };
    let fp=exchange(json!({"command":"fingerprint"}));assert_eq!(fp,master.fingerprint(&Secp256k1::new()).to_string());
    let path="86'/1'/0'";let xpub=exchange(json!({"command":"xpub","path":path}));
    let mut a=call(json!({"op":"account","kind":"ledger","network":"regtest","scheme":"taproot","xpub":format!("[{}/{path}]{}",fp.as_str().unwrap(),xpub.as_str().unwrap())}));
    a["ledger_hmac_hex"]=exchange(json!({"command":"register","account":a}));
    let verified=exchange(json!({"command":"address","account":a,"index":0,"change":false}));
    assert_eq!(verified["coin"],addr(&a,false,0)["address"]);
    let(mut chain,r)=funded(&a,"CoinSelect");
    let signed=exchange(json!({"command":"sign","account":a,"psbt":r["psbt_v0_base64"]}));
    assert!(chain.add_to_mempool(Transaction::from_bitcoin_hex(finalize(&signed)["hex"].as_str().unwrap()).unwrap()).is_ok());
}

#[test]
fn unknown_availability_is_not_eligible_for_mobile_payment_or_sweep() {
    let a=account("segwit","regtest","");
    let mut chain=Blockchain::init_canonical_genesis(Network::Regtest);
    let first=addr(&a,false,0);
    let (b,_)=chain.mine_block(first["address"].as_str().unwrap()).unwrap();
    let tx=&b.transactions[0];
    let u=json!({"txid":tx.txid_hex(),"vout":0,"value":tx.outputs[0].value,"height":1,"is_coinbase":true,"spendable":true,
        "address":first["address"],"is_change":false,"index":0,"raw_tx_hex":tx.to_bitcoin_hex()});
    let mut req=json!({"op":"build","network":"regtest","account":a,"utxos":[u],"recipient":addr(&a,false,1)["address"],"amount":"0.02","rate":4,"rbf":true,"memo":"","strategy":"CoinSelect"});
    // An old cache without availability metadata cannot authorize funding.
    assert!(dispatch(&req).is_err());
    req["sweep"]=json!(true);
    assert!(dispatch(&req).is_err());
    req["utxos"][0]["availability_known"]=json!(true);
    assert!(dispatch(&req).is_ok());
}
