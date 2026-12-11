use bitcoin::hashes::Hash;
use bitcoin::{
    absolute,
    opcodes::all::OP_CHECKSIG,
    script::Builder,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Annex, Prevouts, SighashCache},
    taproot::{LeafVersion, TaprootBuilder},
    transaction::Version,
    Amount, EcdsaSighashType, ScriptBuf, TapLeafHash, TapSighashType, TxIn, TxOut, Witness,
};
use the_coin::{
    constants::Network,
    crypto::decode_address,
    ledger::networks::address_from_bitcoin_script,
    script::Script,
    transaction::{Transaction, TxOutput},
};

fn unsigned() -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

fn verify(tx: &bitcoin::Transaction, prev: &TxOut) -> bool {
    let native = Transaction::from_bitcoin_tx(tx).unwrap();
    native
        .verify_input_with_prevouts(
            0,
            &[TxOutput {
                value: prev.value.to_sat(),
                script_pubkey: Script::from_bitcoin_script(&prev.script_pubkey).unwrap(),
            }],
        )
        .is_ok()
}

#[test]
fn native_and_wrapped_witness_scripts_use_the_signature_hash_type() {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[7; 32]).unwrap();
    let pk = bitcoin::PublicKey::new(sk.public_key(&secp));
    let ws = Builder::new()
        .push_key(&pk)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let program = ws.to_p2wsh();
    for net in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        let address = address_from_bitcoin_script(&program, net).unwrap();
        assert!(decode_address(&address, net).is_ok());
        assert_eq!(
            Script::from_address(&address, net)
                .unwrap()
                .to_bitcoin_script(),
            program
        );
    }
    for wrapped in [true, false] {
        for ty in [
            EcdsaSighashType::All,
            EcdsaSighashType::None,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
        ] {
            let prev = TxOut {
                value: Amount::from_sat(1500),
                script_pubkey: if wrapped {
                    program.to_p2sh()
                } else {
                    program.clone()
                },
            };
            let mut tx = unsigned();
            if wrapped {
                tx.input[0].script_sig = Builder::new()
                    .push_slice(
                        bitcoin::script::PushBytesBuf::try_from(program.to_bytes()).unwrap(),
                    )
                    .into_script();
            }
            let digest = SighashCache::new(&tx)
                .p2wsh_signature_hash(0, &ws, prev.value, ty)
                .unwrap();
            let sig = bitcoin::ecdsa::Signature {
                signature: secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &sk),
                sighash_type: ty,
            };
            tx.input[0].witness = Witness::from_slice(&[sig.to_vec(), ws.to_bytes()]);
            assert!(verify(&tx, &prev));
            let mut incorrect = prev.clone();
            incorrect.value = Amount::from_sat(1499);
            assert!(!verify(&tx, &incorrect));
        }
    }
}

#[test]
fn tapscript_schnorr_commits_to_annex_and_leaf() {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[9; 32]).unwrap());
    let (pk, _) = key.x_only_public_key();
    let leaf = Builder::new()
        .push_x_only_key(&pk)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let tree = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, pk)
        .unwrap();
    let prev = TxOut {
        value: Amount::from_sat(2000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
    };
    let control = tree
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap()
        .serialize();
    for ty in [TapSighashType::Default, TapSighashType::All] {
        for annex in [None, Some(&[0x50, 1, 2][..])] {
            let mut tx = unsigned();
            let digest = SighashCache::new(&tx)
                .taproot_signature_hash(
                    0,
                    &Prevouts::All(std::slice::from_ref(&prev)),
                    annex.map(|a| Annex::new(a).unwrap()),
                    Some((
                        TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                        u32::MAX,
                    )),
                    ty,
                )
                .unwrap();
            let sig = bitcoin::taproot::Signature {
                signature: secp
                    .sign_schnorr_no_aux_rand(&Message::from_digest(digest.to_byte_array()), &key),
                sighash_type: ty,
            };
            tx.input[0].witness =
                Witness::from_slice(&[sig.to_vec(), leaf.to_bytes(), control.clone()]);
            if let Some(a) = annex {
                tx.input[0].witness.push(a);
            }
            assert!(verify(&tx, &prev));
            tx.output[0].value = Amount::from_sat(999);
            assert!(!verify(&tx, &prev));
        }
    }
}

#[test]
fn supported_wire_roundtrips_preserve_signed_version_and_every_push() {
    for version in [i32::MIN, -1, 0, 2, i32::MAX] {
        let mut tx = unsigned();
        tx.version = Version(version);
        for size in [0, 1, 20, 32, 75, 76, 80, 255, 256, 520] {
            let data = bitcoin::script::PushBytesBuf::try_from(vec![42; size]).unwrap();
            tx.output[0].script_pubkey = Builder::new().push_slice(data).into_script();
            assert_eq!(
                Transaction::from_bitcoin_tx(&tx).unwrap().to_bitcoin_tx(),
                tx
            );
        }
    }
    // A data-only script must either round-trip byte for byte or be declined at ingress.
    for encoded in [vec![0x4c, 1, 42], vec![0x4d, 1, 0, 42]] {
        assert!(Script::from_bitcoin_script(bitcoin::Script::from_bytes(&encoded)).is_err());
    }
}

#[test]
fn multi_input_key_path_binds_every_prevout_and_the_annex() {
    use bitcoin::key::TapTweak;
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[11; 32]).unwrap());
    let tweaked = key.tap_tweak(&secp, None);
    let pk = key.x_only_public_key().0;
    let prev = TxOut {
        value: Amount::from_sat(2000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, pk, None),
    };
    let mut second = prev.clone();
    second.value = Amount::from_sat(3000);
    let coins = [prev.clone(), second];
    let mut tx = unsigned();
    tx.input.push(TxIn::default());
    tx.input[1].previous_output.vout = 4;
    let annex = [0x50, 0x42];
    let digest = SighashCache::new(&tx)
        .taproot_signature_hash(
            0,
            &Prevouts::All(&coins),
            Some(Annex::new(&annex).unwrap()),
            None,
            TapSighashType::Default,
        )
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(
        &Message::from_digest(digest.to_byte_array()),
        tweaked.as_keypair(),
    );
    tx.input[0].witness = Witness::from_slice(&[sig.as_ref().as_slice(), &annex]);
    let native = Transaction::from_bitcoin_tx(&tx).unwrap();
    let mut spent = coins.map(|c| TxOutput {
        value: c.value.to_sat(),
        script_pubkey: Script::from_bitcoin_script(&c.script_pubkey).unwrap(),
    });
    assert!(native.verify_input_with_prevouts(0, &spent).is_ok());
    assert!(native.verify_input(0, &spent[0]).is_err());
    spent[1].value += 1;
    assert!(native.verify_input_with_prevouts(0, &spent).is_err());
}
