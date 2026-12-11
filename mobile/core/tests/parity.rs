use serde_json::{json, Value};
use the_coin::{
    constants::Network,
    genesis::canonical_genesis_block,
    script::Script,
    transaction::{Transaction, TxOutput},
};

#[test]
fn shared_android_wire_vectors_agree_on_hash_size_and_signatures() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../android/app/src/test/resources/consensus-parity.json"
    ))
    .unwrap();
    let genesis = canonical_genesis_block(Network::Mainnet);
    assert_eq!(genesis.hash_hex(), v["genesis"]);
    assert_eq!(hex::encode(genesis.header.serialize_bytes()), v["header"]);
    assert_eq!(Network::Mainnet.params().magic, *b"CON2");
    let mut secret = [0; 32];
    secret[31] = 1;
    let miner = the_coin::wallet::Wallet::from_private_key(
        secret,
        None,
        the_coin::crypto::AddressType::Segwit,
        Network::Mainnet,
        None,
    )
    .unwrap();
    let reward = Transaction::new_coinbase(
        &miner.address,
        10_000_000,
        1,
        "the-coin-android-v0.7.1",
        None,
        Network::Mainnet,
    )
    .unwrap();
    assert_eq!(reward.txid_hex(), v["miner_coinbase_txid"]);
    for item in v["payments"].as_array().unwrap() {
        let wire = item["raw"].as_str().unwrap();
        let tx = Transaction::from_bitcoin_hex(wire).unwrap();
        assert_eq!(tx.to_bitcoin_hex(), wire);
        assert_eq!(tx.txid_hex(), item["txid"]);
        assert_eq!(tx.vsize() as u64, item["vsize"].as_u64().unwrap());
        let spk = hex::decode(item["prev_script"].as_str().unwrap()).unwrap();
        let prev = TxOutput {
            value: 1_000_000,
            script_pubkey: Script::from_bitcoin_script(bitcoin::Script::from_bytes(&spk)).unwrap(),
        };
        tx.verify_input_with_prevouts(0, &[prev]).unwrap();
        assert_eq!(
            coin_mobile::dispatch(&json!({"op":"transaction","hex":wire})).unwrap()["txid"],
            item["txid"]
        );
    }
}
