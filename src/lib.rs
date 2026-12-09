//! The Coin (COIN) — A full-featured Bitcoin-architecture cryptocurrency built from scratch in Rust.

pub mod block;
pub mod blockchain;
pub mod constants;
pub mod crypto;
pub mod difficulty;
pub mod explorer;
pub mod genesis;
pub mod hd_wallet;
pub mod mempool;
pub mod merkle;
pub mod network;
pub mod rpc;
pub mod script;
pub mod storage;
pub mod transaction;
pub mod utxo;
pub mod wallet;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::blockchain::Blockchain;
    use crate::constants::{block_subsidy, parse_coins, Network, UNITS_PER_COIN};
    use crate::crypto::{decode_address, is_valid_address, sha256, AddressType, DecodedAddress};
    use crate::difficulty::{bits_to_target, calculate_next_bits, target_to_bits};
    use crate::hd_wallet::{
        decrypt_with_passphrase, encrypt_with_passphrase, generate_mnemonic, mnemonic_to_seed,
        ExtendedPrivateKey,
    };
    use crate::merkle::verify_merkle_proof;
    use crate::rpc::dispatch_rpc;
    use crate::script::{verify_script, Opcode, Script, ScriptContext};
    use crate::storage::Storage;
    use crate::wallet::{Wallet, WalletStore};

    #[test]
    fn legacy_segwit_and_taproot_addresses_and_tamper_detection() {
        for net in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            let legacy = Wallet::generate(None, AddressType::Legacy, net);
            let segwit = Wallet::generate(None, AddressType::Segwit, net);
            let taproot = Wallet::generate(None, AddressType::Taproot, net);

            assert!(matches!(
                decode_address(&legacy.address, net).unwrap(),
                DecodedAddress::P2pkh(_)
            ));
            assert!(matches!(
                decode_address(&segwit.address, net).unwrap(),
                DecodedAddress::P2wpkh(_)
            ));
            assert!(matches!(
                decode_address(&taproot.address, net).unwrap(),
                DecodedAddress::P2tr(_)
            ));

            // Flip last char -> checksum must fail for all three formats.
            for addr in [&legacy.address, &segwit.address, &taproot.address] {
                let mut tampered = addr.clone();
                let last = tampered.pop().unwrap();
                tampered.push(if last == 'q' { 'p' } else { 'q' });
                assert!(!is_valid_address(&tampered, net));
            }
        }
    }

    #[test]
    fn bip39_bip32_hd_wallet_and_chacha20_encryption() {
        let phrase = generate_mnemonic(12).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);

        let seed = mnemonic_to_seed(&phrase, "").unwrap();
        let master = ExtendedPrivateKey::from_seed(&seed).unwrap();
        let child_a = master.derive_path("m/84'/0'/0'/0/0").unwrap();
        let child_b = master.derive_path("m/84'/0'/0'/0/0").unwrap();
        let child_c = master.derive_path("m/84'/0'/0'/0/1").unwrap();
        assert_eq!(child_a.key, child_b.key);
        assert_ne!(child_a.key, child_c.key);

        // WalletStore deterministic HD derivation + encryption roundtrip.
        let mut store = WalletStore::new();
        store.init_hd_seed(Some(phrase), 12).unwrap();
        let w = store
            .derive_next_hd_wallet(Some("hd-taproot".into()), AddressType::Taproot, Network::Mainnet)
            .unwrap();
        assert!(w.address.starts_with("coin1p"));
        assert_eq!(w.derivation_path.as_deref(), Some("m/86'/0'/0'/0/0"));

        let plaintext = serde_json::to_vec(&store).unwrap();
        let blob = encrypt_with_passphrase(&plaintext, "super-secret-pass").unwrap();
        assert!(decrypt_with_passphrase(&blob, "wrong-pass").is_err());
        let decrypted = decrypt_with_passphrase(&blob, "super-secret-pass").unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn segwit_taproot_legacy_e2e_op_return_and_spv_proof() {
        let net = Network::Regtest;
        let alice_segwit = Wallet::generate(Some("alice".into()), AddressType::Segwit, net);
        let bob_taproot = Wallet::generate(Some("bob".into()), AddressType::Taproot, net);
        let carol_legacy = Wallet::generate(Some("carol".into()), AddressType::Legacy, net);

        // Mine genesis to Alice (SegWit) + 1 block for maturity.
        let (mut chain, _) = Blockchain::init_genesis(&alice_segwit.address, net).unwrap();
        chain.mine_block(&alice_segwit.address).unwrap();

        // Alice (SegWit) -> Bob (Taproot) with OP_RETURN memo.
        let tx1 = chain
            .create_and_queue_tx(
                &alice_segwit,
                &bob_taproot.address,
                parse_coins("20").unwrap(),
                parse_coins("0.01").unwrap(),
                true,
                0,
                Some(b"Hello The Coin!".to_vec()),
            )
            .unwrap();
        assert!(tx1.has_witness());
        assert_ne!(tx1.txid(), tx1.wtxid());

        let (block2, _) = chain.mine_block(&alice_segwit.address).unwrap();
        assert!(block2.has_valid_witness_commitment());

        // Bob (Taproot / BIP340 Schnorr) -> Carol (Legacy P2PKH).
        let tx2 = chain
            .create_and_queue_tx(
                &bob_taproot,
                &carol_legacy.address,
                parse_coins("5").unwrap(),
                parse_coins("0.005").unwrap(),
                true,
                0,
                None,
            )
            .unwrap();
        assert!(tx2.has_witness());
        chain.mine_block(&alice_segwit.address).unwrap();

        // Verify Carol's balance and SPV Merkle inclusion proof for tx2.
        assert_eq!(
            chain.utxo_set.balance_of(&carol_legacy.address, net).unwrap(),
            parse_coins("5").unwrap()
        );
        let proof = chain.merkle_proof_for_tx(&tx2.txid()).unwrap();
        assert!(verify_merkle_proof(&proof));

        // Full chain verification from genesis to tip.
        chain.verify_chain().unwrap();
    }

    #[test]
    fn bitcoin_script_vm_multisig_and_htlc_lightning_building_block() {
        let net = Network::Regtest;
        let k1 = Wallet::generate(None, AddressType::Legacy, net);
        let k2 = Wallet::generate(None, AddressType::Legacy, net);
        let k3 = Wallet::generate(None, AddressType::Legacy, net);
        let sighash = sha256(b"test-sighash");

        // 1. 2-of-3 Multisig script verification.
        let multisig = Script::multisig(
            2,
            vec![
                k1.public_key_bytes().unwrap(),
                k2.public_key_bytes().unwrap(),
                k3.public_key_bytes().unwrap(),
            ],
        )
        .unwrap();
        let sig1 = k1.sign_ecdsa(&sighash).unwrap();
        let sig3 = k3.sign_ecdsa(&sighash).unwrap();
        let sig_script = Script::new(vec![
            Opcode::OpFalse, // BIP147 dummy
            Opcode::PushBytes(sig1),
            Opcode::PushBytes(sig3),
        ]);
        let ctx = ScriptContext {
            sighash,
            tx_lock_time: 0,
            input_sequence: u32::MAX,
            witness: &[],
        };
        verify_script(&sig_script, &multisig, &ctx).unwrap();

        // 2. HTLC (Lightning Network building block): preimage claim path + CLTV refund path.
        let secret_preimage = b"lightning-secret-preimage".to_vec();
        let payment_hash = sha256(&secret_preimage);
        let htlc_script = Script::htlc(
            payment_hash,
            k2.pubkey_hash().unwrap(),
            k1.pubkey_hash().unwrap(),
            100, // refund after block 100
        );

        // Path A (OP_IF): Recipient k2 claims using secret preimage.
        let claim_sig = Script::new(vec![
            Opcode::PushBytes(k2.sign_ecdsa(&sighash).unwrap()),
            Opcode::PushBytes(k2.public_key_bytes().unwrap()),
            Opcode::PushBytes(secret_preimage),
            Opcode::Op1, // enter OP_IF branch
        ]);
        verify_script(&claim_sig, &htlc_script, &ctx).unwrap();

        // Path B (OP_ELSE): Sender k1 refunds — fails at locktime 50, succeeds at locktime 100!
        let refund_sig = Script::new(vec![
            Opcode::PushBytes(k1.sign_ecdsa(&sighash).unwrap()),
            Opcode::PushBytes(k1.public_key_bytes().unwrap()),
            Opcode::OpFalse, // enter OP_ELSE branch
        ]);
        let early_ctx = ScriptContext {
            sighash,
            tx_lock_time: 50,
            input_sequence: 0xffff_fffd,
            witness: &[],
        };
        assert!(verify_script(&refund_sig, &htlc_script, &early_ctx).is_err());

        let mature_ctx = ScriptContext {
            sighash,
            tx_lock_time: 100,
            input_sequence: 0xffff_fffd,
            witness: &[],
        };
        verify_script(&refund_sig, &htlc_script, &mature_ctx).unwrap();
    }

    #[test]
    fn rbf_replacement_and_cpfp_mempool_spending() {
        let net = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, net);
        let bob = Wallet::generate(None, AddressType::Segwit, net);
        let carol = Wallet::generate(None, AddressType::Segwit, net);

        let (mut chain, _) = Blockchain::init_genesis(&alice.address, net).unwrap();
        chain.mine_block(&alice.address).unwrap();

        // 1. Alice sends 10 COIN to Bob with RBF enabled and low fee (0.001 COIN).
        let tx_low = chain
            .create_and_queue_tx(
                &alice,
                &bob.address,
                parse_coins("10").unwrap(),
                parse_coins("0.001").unwrap(),
                true,
                0,
                None,
            )
            .unwrap();
        assert_eq!(chain.mempool.len(), 1);

        // 2. Alice replaces it with a higher-fee (0.05 COIN) RBF transaction spending the same UTXO!
        let tx_high = chain
            .utxo_set
            .create_signed_transaction(
                &alice,
                &bob.address,
                parse_coins("10").unwrap(),
                parse_coins("0.05").unwrap(),
                true,
                0,
                None,
                &Default::default(),
                chain.height() + 1,
                net,
            )
            .unwrap();
        let (_, replaced) = chain.add_to_mempool(tx_high.clone()).unwrap();
        assert_eq!(replaced, vec![tx_low.txid()]);
        assert_eq!(chain.mempool.len(), 1);

        // 3. CPFP: Bob spends his UNCONFIRMED output from tx_high to Carol before tx_high is mined!
        let mut temp_utxos = chain.utxo_set.clone();
        temp_utxos.apply_transaction(&tx_high, chain.height() + 1);
        let child_tx = temp_utxos
            .create_signed_transaction(
                &bob,
                &carol.address,
                parse_coins("4").unwrap(),
                parse_coins("0.1").unwrap(),
                true,
                0,
                None,
                &Default::default(),
                chain.height() + 1,
                net,
            )
            .unwrap();
        chain.add_to_mempool(child_tx).unwrap();
        assert_eq!(chain.mempool.len(), 2);

        // Mining a single block confirms BOTH parent (tx_high) and child (CPFP) in order!
        let (block, _) = chain.mine_block(&alice.address).unwrap();
        assert_eq!(block.transactions.len(), 3); // coinbase + parent + child
        assert_eq!(
            chain.utxo_set.balance_of(&carol.address, net).unwrap(),
            parse_coins("4").unwrap()
        );
        chain.verify_chain().unwrap();
    }

    #[test]
    fn compact_nbits_chainwork_reorg_and_rpc_dispatch() {
        // 1. Compact nBits roundtrip & 4x clamped difficulty retargeting.
        let bits = 0x1f0fffff;
        let target = bits_to_target(bits);
        assert_eq!(target_to_bits(target), bits);
        let harder = calculate_next_bits(bits, 10, 100, 0x207fffff);
        assert!(bits_to_target(harder) < target);

        // 2. Cumulative chainwork reorg: heavier fork replaces shorter chain.
        let net = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain_a, _) = Blockchain::init_genesis(&miner.address, net).unwrap();
        let mut chain_b = chain_a.clone();
        chain_a.mine_block(&miner.address).unwrap();
        chain_b.mine_block(&miner.address).unwrap();
        chain_b.mine_block(&miner.address).unwrap();
        assert!(chain_b.total_chainwork() > chain_a.total_chainwork());
        assert!(chain_a.replace_chain(chain_b.blocks.clone()).unwrap());
        assert_eq!(chain_a.height(), 2);

        // 3. Bitcoin halving schedule.
        assert_eq!(block_subsidy(0, 210_000), 50 * UNITS_PER_COIN);
        assert_eq!(block_subsidy(210_000, 210_000), 25 * UNITS_PER_COIN);

        // 4. JSON-RPC server dispatch test.
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-rpc-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);
        storage.save_chain(&chain_a).unwrap();

        let info = dispatch_rpc("getblockchaininfo", &[], &storage, None).unwrap();
        assert_eq!(info["blocks"], json!(2));
        let count = dispatch_rpc("getblockcount", &[], &storage, None).unwrap();
        assert_eq!(count, json!(2));
        let valid = dispatch_rpc("validateaddress", &[json!(miner.address)], &storage, None).unwrap();
        assert_eq!(valid["isvalid"], json!(true));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn canonical_fair_launch_genesis_and_parallel_miner() {
        let g1 = crate::genesis::canonical_genesis_block(Network::Mainnet);
        let g2 = crate::genesis::canonical_genesis_block(Network::Mainnet);
        assert_eq!(g1.hash(), g2.hash());
        assert_eq!(g1.header.nonce, g2.header.nonce);
        assert!(g1.transactions[0].outputs[0].script_pubkey.is_op_return());

        let mut chain = Blockchain::init_canonical_genesis(Network::Regtest);
        let miner = Wallet::generate(None, AddressType::Segwit, Network::Regtest);
        let (b1, attempts) = chain.mine_block_parallel(&miner.address, 2).unwrap();
        assert_eq!(b1.height, 1);
        assert!(attempts > 0);
        assert!(b1.header.has_valid_pow());
        chain.verify_chain().unwrap();
    }
}
