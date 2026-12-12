//! The Coin (COIN) — A full-featured Bitcoin-architecture cryptocurrency built from scratch in Rust.

pub mod balance;
pub mod block;
pub mod blockchain;
pub mod constants;
pub mod crypto;
pub mod desktop;
pub mod difficulty;
pub mod explorer;
pub mod genesis;
pub mod hd_wallet;
pub mod headers;
pub mod ledger;
pub mod mempool;
pub mod merkle;
pub mod network;
pub mod rpc;
pub mod script;
pub mod standalone_wallet;
pub mod storage;
pub mod transaction;
pub mod utxo;
pub mod wallet;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::blockchain::Blockchain;
    use crate::constants::{block_subsidy, parse_coins, Network, INITIAL_SUBSIDY, UNITS_PER_COIN};
    use crate::crypto::{decode_address, is_valid_address, sha256, AddressType, DecodedAddress};
    use crate::difficulty::{bits_to_target, calculate_next_bits, difficulty_ratio, target_to_bits};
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
                parse_coins("0.06").unwrap(),
                parse_coins("0.001").unwrap(),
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
                parse_coins("0.02").unwrap(),
                parse_coins("0.001").unwrap(),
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
            parse_coins("0.02").unwrap()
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

        // 1. Alice sends 0.05 COIN to Bob with RBF enabled and low fee (0.0001 COIN).
        let tx_low = chain
            .create_and_queue_tx(
                &alice,
                &bob.address,
                parse_coins("0.05").unwrap(),
                parse_coins("0.0001").unwrap(),
                true,
                0,
                None,
            )
            .unwrap();
        assert_eq!(chain.mempool.len(), 1);

        // 2. Alice replaces it with a higher-fee (0.005 COIN) RBF transaction spending the same UTXO!
        let tx_high = chain
            .utxo_set
            .create_signed_transaction(
                &alice,
                &bob.address,
                parse_coins("0.05").unwrap(),
                parse_coins("0.005").unwrap(),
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
        temp_utxos.apply_transaction(&tx_high, chain.height() + 1).unwrap();
        let child_tx = temp_utxos
            .create_signed_transaction(
                &bob,
                &carol.address,
                parse_coins("0.02").unwrap(),
                parse_coins("0.001").unwrap(),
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
            parse_coins("0.02").unwrap()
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

        // 3. Ultra-scarce halving schedule (0.1 COIN -> 0.05 COIN at block 210,000).
        assert_eq!(block_subsidy(0, 210_000), INITIAL_SUBSIDY);
        assert_eq!(block_subsidy(210_000, 210_000), INITIAL_SUBSIDY / 2);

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

    #[test]
    fn ledger_apdu_protocol_and_paranoid_address_verification() {
        use ledger_bitcoin_client::client::BitcoinClient;
        use std::str::FromStr;

        use crate::ledger::networks::convert_bitcoin_address_to_coin;
        use crate::ledger::transport::SoftwareLedgerDevice;
        use crate::standalone_wallet::{AccountScheme, StandaloneVault};

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", Network::Mainnet).unwrap();
        let xprv = vault.master_xpriv("", Network::Mainnet).unwrap();
        let client = BitcoinClient::new(SoftwareLedgerDevice::from_xprv(xprv));

        let (app_name, version, _) = client.get_version().unwrap();
        assert_eq!(app_name, "Bitcoin");
        assert!(!version.is_empty());

        let fpr = client.get_master_fingerprint().unwrap();
        assert_eq!(fpr.to_string(), vault.master_fingerprint.as_deref().unwrap());

        for (name, scheme, prefix) in [
            ("segwit", AccountScheme::NativeSegwitBip84, "coin1q"),
            ("taproot", AccountScheme::TaprootBip86, "coin1p"),
            ("nested", AccountScheme::NestedSegwitBip49, "P"),
            ("legacy", AccountScheme::LegacyBip44, "C"),
        ] {
            let acct = vault.create_hd_account(name, scheme, 0, "", Network::Mainnet).unwrap();
            let path = bitcoin::bip32::DerivationPath::from_str(
                acct.derivation_path.as_deref().unwrap(),
            )
            .unwrap();
            let xpub = client.get_extended_pubkey(&path, false).unwrap();
            assert_eq!(xpub.to_string(), acct.xpub.as_deref().unwrap());

            let policy = acct.to_ledger_policy().unwrap();
            let (_id, hmac) = client.register_wallet(&policy).unwrap();
            let btc_addr = client
                .get_wallet_address(&policy, Some(&hmac), false, 0, false)
                .unwrap();
            let coin_addr = convert_bitcoin_address_to_coin(&btc_addr, Network::Mainnet).unwrap();
            assert!(
                coin_addr.starts_with(prefix),
                "expected {coin_addr} to start with {prefix}"
            );
            assert_eq!(coin_addr, acct.derive_address(false, 0).unwrap().address);
        }
    }

    #[test]
    fn e2e_ledger_psbt_v0_v2_legacy_nested_segwit_and_taproot() {
        use crate::ledger::coin_select::PickingStrategy;
        use crate::ledger::fastpsbt;
        use crate::ledger::psbt_signer::finalize_psbt;
        use crate::ledger::psbt_v2::PsbtV2;
        use crate::standalone_wallet::{
            create_psbt_for_account, sign_psbt_for_account, sync_account, AccountScheme,
            ChainBackend, StandaloneVault,
        };
        use crate::transaction::Transaction;

        let net = Network::Regtest;
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-ledger-psbt-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "pass25", net).unwrap();

        let segwit = vault.create_hd_account("segwit", AccountScheme::NativeSegwitBip84, 0, "pass25", net).unwrap();
        let taproot = vault.create_hd_account("taproot", AccountScheme::TaprootBip86, 0, "pass25", net).unwrap();
        let nested = vault.create_hd_account("nested", AccountScheme::NestedSegwitBip49, 0, "pass25", net).unwrap();
        let legacy = vault.create_hd_account("legacy", AccountScheme::LegacyBip44, 0, "pass25", net).unwrap();
        let receiver = vault.create_hd_account("recv", AccountScheme::TaprootBip86, 1, "pass25", net).unwrap();
        let recv_addr = receiver.derive_address(false, 0).unwrap().address;

        let mut chain = Blockchain::init_canonical_genesis(net);
        for acct in [&segwit, &taproot, &nested, &legacy] {
            let addr = acct.derive_address(false, 0).unwrap().address;
            chain.mine_block(&addr).unwrap();
        }
        // One extra confirmation for coinbase maturity
        let sink = Wallet::generate(None, AddressType::Segwit, net);
        chain.mine_block(&sink.address).unwrap();
        storage.save_chain(&chain).unwrap();

        let backend = ChainBackend::LocalStorage(storage.clone());

        for (acct_name, strat) in [
            ("segwit", PickingStrategy::CoinSelectBnb),
            ("taproot", PickingStrategy::DeepFirst),
            ("nested", PickingStrategy::Merge),
            ("legacy", PickingStrategy::CoinSelectBnb),
        ] {
            let acct = vault.resolve_account_mut(acct_name).unwrap();
            let bal = sync_account(acct, &backend, 5).unwrap();
            assert_eq!(bal.spendable_units, INITIAL_SUBSIDY);

            let acct_ro = acct.clone();
            let (psbt_v0, _fee) = create_psbt_for_account(
                &acct_ro,
                &recv_addr,
                parse_coins("0.025").unwrap(),
                2,
                true,
                0,
                Some(format!("psbt:{acct_name}").into_bytes()),
                strat,
            )
            .unwrap();

            // Verify lossless Ledger PSBTv0 <-> BIP-370 PSBTv2 <-> fastpsbt conversion!
            let v2 = PsbtV2::from_bitcoin_psbt(&psbt_v0).unwrap();
            let v2_bytes = v2.serialize();
            let fast = fastpsbt::Psbt::parse(&v2_bytes).unwrap();
            assert_eq!(fast.inputs.len(), 1);
            let mut roundtripped_psbt = v2.to_bitcoin_psbt().unwrap();

            // Sign via full LedgerHQ BitcoinClient + SoftwareLedgerDevice APDU protocol!
            let sigs = sign_psbt_for_account(&mut roundtripped_psbt, &acct_ro, &vault, "pass25").unwrap();
            assert!(sigs >= 1);

            let btc_tx = finalize_psbt(&mut roundtripped_psbt).unwrap();
            let coin_tx = Transaction::from_bitcoin_tx(&btc_tx).unwrap();

            let mut chain = storage.load_chain().unwrap();
            chain.add_to_mempool(coin_tx).unwrap();
            chain.mine_block(&sink.address).unwrap();
            chain.verify_chain().unwrap();
            storage.save_chain(&chain).unwrap();
        }

        let final_chain = storage.load_chain().unwrap();
        assert_eq!(
            final_chain.utxo_set.balance_of(&recv_addr, net).unwrap(),
            parse_coins("0.1").unwrap() // 4 * 0.025 COIN
        );
        final_chain.verify_chain().unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn e2e_bip388_multisig_psbt_combine_and_finalize() {
        use crate::ledger::coin_select::PickingStrategy;
        use crate::ledger::networks::derive_account_xpub;
        use crate::standalone_wallet::{
            combine_and_finalize_psbts, create_psbt_for_account, sign_psbt_for_account, sync_account,
            ChainBackend, KeystoreKind, StandaloneVault,
        };
        use crate::transaction::Transaction;
        use std::str::FromStr;

        let net = Network::Regtest;
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-bip388-multisig-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        let mut cosigner_a = StandaloneVault::default();
        let phrase_a = cosigner_a.init_mnemonic(None, 12, "", net).unwrap();
        let seed_a = mnemonic_to_seed(&phrase_a, "").unwrap();
        let path_str = "m/48'/1'/0'/2'";
        let path = bitcoin::bip32::DerivationPath::from_str(path_str).unwrap();
        let (fpr_a, xpub_a) = derive_account_xpub(&seed_a, &path, net).unwrap();

        let mut cosigner_b = StandaloneVault::default();
        let phrase_b = cosigner_b.init_mnemonic(None, 12, "", net).unwrap();
        let seed_b = mnemonic_to_seed(&phrase_b, "").unwrap();
        let (fpr_b, xpub_b) = derive_account_xpub(&seed_b, &path, net).unwrap();

        let key_a = format!("[{fpr_a}/48'/1'/0'/2']{xpub_a}");
        let key_b = format!("[{fpr_b}/48'/1'/0'/2']{xpub_b}");

        let acct_a = cosigner_a
            .import_policy_account(
                "vault-2of2",
                "wsh(sortedmulti(2,@0/**,@1/**))",
                vec![key_a.clone(), key_b.clone()],
                KeystoreKind::SoftwareHd,
                None,
                net,
            )
            .unwrap();
        let acct_b = cosigner_b
            .import_policy_account(
                "vault-2of2",
                "wsh(sortedmulti(2,@0/**,@1/**))",
                vec![key_a, key_b],
                KeystoreKind::SoftwareHd,
                None,
                net,
            )
            .unwrap();

        let ms_addr = acct_a.derive_address(false, 0).unwrap().address;
        assert_eq!(ms_addr, acct_b.derive_address(false, 0).unwrap().address);

        let mut chain = Blockchain::init_canonical_genesis(net);
        chain.mine_block(&ms_addr).unwrap();
        let sink = Wallet::generate(None, AddressType::Segwit, net);
        chain.mine_block(&sink.address).unwrap();
        storage.save_chain(&chain).unwrap();

        let backend = ChainBackend::LocalStorage(storage.clone());
        let mut acct_synced = acct_a.clone();
        let bal = sync_account(&mut acct_synced, &backend, 5).unwrap();
        assert_eq!(bal.spendable_units, INITIAL_SUBSIDY);

        let dest = Wallet::generate(None, AddressType::Taproot, net);
        let (psbt, _) = create_psbt_for_account(
            &acct_synced,
            &dest.address,
            parse_coins("0.05").unwrap(),
            2,
            true,
            0,
            None,
            PickingStrategy::CoinSelectBnb,
        )
        .unwrap();

        // Co-signer A and Co-signer B each sign independently!
        let mut psbt_a = psbt.clone();
        let mut psbt_b = psbt;
        sign_psbt_for_account(&mut psbt_a, &acct_a, &cosigner_a, "").unwrap();
        sign_psbt_for_account(&mut psbt_b, &acct_b, &cosigner_b, "").unwrap();

        let (_combined, raw_hex_opt, _txid) =
            combine_and_finalize_psbts(&[psbt_a.to_string(), psbt_b.to_string()]).unwrap();
        let raw_hex = raw_hex_opt.expect("2-of-2 combined PSBT must finalize cleanly");
        let coin_tx = Transaction::from_bitcoin_hex(&raw_hex).unwrap();

        let mut chain = storage.load_chain().unwrap();
        chain.add_to_mempool(coin_tx).unwrap();
        chain.mine_block(&sink.address).unwrap();
        assert_eq!(
            chain.utxo_set.balance_of(&dest.address, net).unwrap(),
            parse_coins("0.05").unwrap()
        );
        chain.verify_chain().unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn e2e_watch_only_wif_vault_encryption_and_bitcoin_rpcs() {
        use crate::standalone_wallet::{
            decode_wif, encode_wif, sign_psbt_for_account, AccountScheme, StandaloneVault,
        };

        let net = Network::Regtest;
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-standalone-rpc-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        // 1. WIF roundtrip
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let wif = encode_wif(&w.private_key_bytes().unwrap(), net);
        let (decoded_pk, compressed, decoded_net) = decode_wif(&wif).unwrap();
        assert!(compressed);
        assert_eq!(decoded_net, Network::Testnet); // 0xef shared for testnet/regtest
        assert_eq!(decoded_pk, w.private_key_bytes().unwrap());

        // 2. Watch-only xpub + ChaCha20 encrypted vault
        let mut vault = StandaloneVault::default();
        vault.init_mnemonic(None, 12, "", net).unwrap();
        let hd = vault
            .create_hd_account("hd-main", AccountScheme::NativeSegwitBip84, 0, "", net)
            .unwrap();
        let xpub_expr = hd.policy_keys[0].clone();
        let watch = vault
            .import_watch_only_xpub("watch", &xpub_expr, AccountScheme::NativeSegwitBip84, net)
            .unwrap();
        assert_eq!(
            watch.derive_address(false, 3).unwrap().address,
            hd.derive_address(false, 3).unwrap().address
        );

        vault.save(&tmp_dir, Some("strong-pass-123")).unwrap();
        assert!(StandaloneVault::is_encrypted(&tmp_dir));
        assert!(StandaloneVault::load(&tmp_dir, Some("wrong")).is_err());
        let reloaded = StandaloneVault::load(&tmp_dir, Some("strong-pass-123")).unwrap();
        let watch_reloaded = reloaded.resolve_account("watch").unwrap();

        // Watch-only must refuse signing
        let mut dummy_chain = Blockchain::init_canonical_genesis(net);
        let dest = watch_reloaded.derive_address(false, 0).unwrap().address;
        dummy_chain.mine_block(&dest).unwrap();
        dummy_chain.mine_block(&dest).unwrap();
        storage.save_chain(&dummy_chain).unwrap();

        let (mut psbt, _) = {
            let mut acct = watch_reloaded.clone();
            crate::standalone_wallet::sync_account(
                &mut acct,
                &crate::standalone_wallet::ChainBackend::LocalStorage(storage.clone()),
                2,
            )
            .unwrap();
            crate::standalone_wallet::create_psbt_for_account(
                &acct,
                &dest,
                parse_coins("0.05").unwrap(),
                2,
                true,
                0,
                None,
                crate::ledger::coin_select::PickingStrategy::CoinSelectBnb,
            )
            .unwrap()
        };
        assert!(sign_psbt_for_account(&mut psbt, watch_reloaded, &reloaded, "").is_err());

        // 3. New Bitcoin-compatible & PSBT JSON-RPC methods
        let netinfo = dispatch_rpc("getnetworkinfo", &[], &storage, None).unwrap();
        assert_eq!(netinfo["currency_spec"]["currency"]["ticker"], json!("COIN"));

        let desc_info =
            dispatch_rpc("getdescriptorinfo", &[json!(hd.multipath_descriptor())], &storage, None)
                .unwrap();
        assert_eq!(desc_info["isrange"], json!(true));

        let unspents = dispatch_rpc("listunspent", &[json!(1), json!(999), json!([dest])], &storage, None).unwrap();
        assert_eq!(unspents.as_array().unwrap().len(), 2);

        let scan = dispatch_rpc("scantxoutset", &[json!("start"), json!([dest])], &storage, None).unwrap();
        assert_eq!(scan["total_units"], json!(2 * INITIAL_SUBSIDY));

        let decoded_psbt = dispatch_rpc("decodepsbt", &[json!(psbt.to_string())], &storage, None).unwrap();
        assert_eq!(decoded_psbt["inputs"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn audit_coinbase_overflow_and_parse_coins_strictness() {
        // 1. parse_coins must reject '+' signs and non-digit junk
        assert!(parse_coins("1.+5").is_err());
        assert!(parse_coins("+1.5").is_err());
        assert!(parse_coins(".5").is_err());
        assert!(parse_coins("-1").is_err());
        assert_eq!(parse_coins("12.34567890").unwrap(), 1_234_567_890);

        // 2. Compact nBits 256-bit overflow must be rejected (target == ZERO)
        assert!(bits_to_target(0x2301_0000).is_zero()); // exponent 35 > 34
        assert!(bits_to_target(0x2201_0000).is_zero()); // exponent 34 with mantissa > 0xff
        assert!(bits_to_target(0x2101_0000).is_zero()); // exponent 33 with mantissa > 0xffff
        assert!(!bits_to_target(0x1f00_ffff).is_zero());

        // 3. Coinbase output u64 wrapping overflow must be rejected by consensus
        let net = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&miner.address, net).unwrap();
        let tip = chain.tip().unwrap().clone();
        let mut cb = crate::transaction::Transaction::new_coinbase(
            &miner.address,
            u64::MAX,
            tip.height + 1,
            "overflow-attack",
            None,
            net,
        )
        .unwrap();
        cb.outputs.push(crate::transaction::TxOutput::to_address(1, &miner.address, net).unwrap());
        let mut bad_block = crate::block::Block::new(
            tip.height + 1,
            tip.hash(),
            vec![cb],
            chain.next_bits(),
            tip.header.timestamp + 1,
        );
        bad_block.mine().unwrap();
        assert!(
            chain.append_block(bad_block).is_err(),
            "coinbase output u64 overflow must be rejected"
        );
    }

    #[test]
    fn audit_timestamp_locktime_and_constant_time_auth() {
        let net = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, net);
        let bob = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&alice.address, net).unwrap();
        chain.mine_block(&alice.address).unwrap();

        // Future Unix timestamp lock_time (year 2099) must be rejected
        let future_ts: u64 = 4_070_908_800;
        let res = chain.create_and_queue_tx(
            &alice,
            &bob.address,
            parse_coins("0.05").unwrap(),
            parse_coins("0.001").unwrap(),
            true,
            future_ts,
            None,
        );
        assert!(res.is_err(), "future Unix timestamp nLockTime must be rejected");

        // Constant-time token verification
        assert!(crate::desktop::constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!crate::desktop::constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!crate::desktop::constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn audit_mempool_rbf_evicts_descendants_and_preserves_cpfp_on_prune() {
        let net = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, net);
        let bob = Wallet::generate(None, AddressType::Segwit, net);
        let carol = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&alice.address, net).unwrap();
        chain.mine_block(&alice.address).unwrap();

        // Parent RBF tx: Alice -> Bob (0.05 COIN, fee 0.0001)
        let parent = chain
            .create_and_queue_tx(
                &alice,
                &bob.address,
                parse_coins("0.05").unwrap(),
                parse_coins("0.0001").unwrap(),
                true,
                0,
                None,
            )
            .unwrap();
        let parent_id = parent.txid();

        // Child CPFP tx spending parent's unconfirmed output: Bob -> Carol (0.04 COIN, fee 0.0002)
        let mut child = crate::transaction::Transaction {
            version: 2,
            inputs: vec![crate::transaction::TxInput {
                prev_txid: parent_id,
                prev_vout: 0,
                script_sig: Script::default(),
                sequence: crate::transaction::SEQUENCE_RBF_ENABLED,
                witness: Vec::new(),
            }],
            outputs: vec![
                crate::transaction::TxOutput::to_address(parse_coins("0.04").unwrap(), &carol.address, net).unwrap(),
                crate::transaction::TxOutput::to_address(parse_coins("0.0098").unwrap(), &bob.address, net).unwrap(),
            ],
            lock_time: 0,
        };
        child.sign_input(0, &parent.outputs[0], &bob).unwrap();
        let child_id = child.txid();
        chain.add_to_mempool(child.clone()).unwrap();
        assert_eq!(chain.mempool.len(), 2);

        assert_eq!(chain.mempool.transactions().iter().map(|t| t.txid()).collect::<Vec<_>>(), vec![parent_id, child_id]);
        // Disconnect a block containing both transactions and rebuild the same dependency order.
        let mut confirmed = chain.clone();
        let mut fork = chain.clone();
        confirmed.mine_block(&alice.address).unwrap();
        fork.mempool = Default::default();
        fork.mine_block(&carol.address).unwrap();
        fork.mine_block(&carol.address).unwrap();
        confirmed.replace_chain(fork.blocks).unwrap();
        assert_eq!(confirmed.mempool.transactions().iter().map(|t| t.txid()).collect::<Vec<_>>(), vec![parent_id, child_id]);

        // Pruning with an unrelated confirmed txid must preserve BOTH parent & child CPFP chain
        let empty_set = std::collections::HashSet::new();
        chain.mempool.prune_after_block(&empty_set, &chain.utxo_set, chain.height() + 1, net);
        assert!(chain.mempool.entries.contains_key(&parent_id));
        assert!(chain.mempool.entries.contains_key(&child_id));

        // RBF replacement of parent must pay > (parent_fee + child_fee) and evict BOTH parent & child
        let mut replacement = parent.clone();
        replacement.outputs[0].value = parse_coins("0.049").unwrap(); // fee bumped to 0.0011 > 0.0003
        let prev_utxo = chain
            .utxo_set
            .get(&crate::transaction::OutPoint::new(
                replacement.inputs[0].prev_txid,
                replacement.inputs[0].prev_vout,
            ))
            .unwrap()
            .output
            .clone();
        replacement.sign_input(0, &prev_utxo, &alice).unwrap();
        let (_, evicted) = chain.add_to_mempool(replacement).unwrap();
        assert_eq!(evicted.len(), 2, "RBF must evict both conflicted parent and CPFP child");
        assert!(!chain.mempool.entries.contains_key(&parent_id));
        assert!(!chain.mempool.entries.contains_key(&child_id));
    }

    #[test]
    fn audit_verified_headers_work_rejects_forged_headers() {
        let mut forged = crate::block::BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: [0u8; 32],
            merkle_root: [0x11; 32],
            timestamp: 1_700_000_000,
            bits: 0x1700_ffff, // ultra-hard target with invalid PoW
            nonce: 0,
        };
        assert!(crate::network::verified_headers_work(&[forged.clone()]).is_err());
        // Broken linkage must also fail
        let genesis = crate::genesis::canonical_genesis_block(Network::Regtest);
        forged.prev_block_hash = [0xFF; 32];
        assert!(crate::network::verified_headers_work(&[genesis.header, forged]).is_err());
    }

    #[test]
    fn dynamic_24h_ceiling_and_10x_throttle_without_compounding() {
        use crate::constants::{daily_ceiling_units, total_mined_supply, INITIAL_SUBSIDY, MAX_SUPPLY};

        // 1. Mainnet v2 ultra-scarce economics: 0.1 COIN/blk, 10 blocks = 1 COIN, 42k max supply.
        let mp = Network::Mainnet.params();
        assert_eq!(INITIAL_SUBSIDY, UNITS_PER_COIN / 10);
        assert_eq!(MAX_SUPPLY, 42_000 * UNITS_PER_COIN);
        assert_eq!(mp.retarget_interval, 12);
        assert_eq!(mp.magic, *b"CON2");
        assert_eq!(total_mined_supply(0, mp.halving_interval), 0);
        assert_eq!(total_mined_supply(10, mp.halving_interval), UNITS_PER_COIN);

        // 2. Dynamic 24h ceiling decays smoothly with all-time mined COIN down to the 1 COIN floor.
        let c0 = daily_ceiling_units(0, &mp);
        let c500 = daily_ceiling_units(500 * UNITS_PER_COIN, &mp);
        let c1000 = daily_ceiling_units(1_000 * UNITS_PER_COIN, &mp);
        let c_huge = daily_ceiling_units(40_000 * UNITS_PER_COIN, &mp);
        assert_eq!(c0, 15 * UNITS_PER_COIN);
        assert_eq!(c500, 75 * UNITS_PER_COIN / 10); // 7.5 COIN / 24h
        assert_eq!(c1000, 5 * UNITS_PER_COIN);      // 5.0 COIN / 24h
        assert_eq!(c_huge, UNITS_PER_COIN);          // 1.0 COIN / 24h floor

        // 3. Consensus 10x difficulty surge triggers once rolling 24h mined COIN hits ceiling,
        //    does NOT compound across consecutive blocks, and recovers to 1x after 24h elapse.
        let net = Network::Testnet; // ceiling at launch = 5.0 COIN = 50 blocks (0.1 COIN/blk)
        let tp = net.params();
        let mut blocks = vec![crate::genesis::canonical_genesis_block(net)];
        let base_ts = blocks[0].header.timestamp + 60;

        // Build 45 synthetic blocks within 1 hour (< 5.0 COIN ceiling): must stay unthrottled (1x).
        for h in 1..=45u64 {
            let prev = blocks.last().unwrap();
            let mut b = prev.clone();
            b.height = h;
            b.header.timestamp = base_ts + h * 60;
            blocks.push(b);
        }
        let s45 = Blockchain::emission_status_for_slice(&blocks, net);
        assert!(!s45.throttled, "4.5 COIN in 24h should still be below ~4.58 COIN ceiling");
        assert_eq!(s45.throttle_factor, 1);
        assert_eq!(s45.effective_bits, s45.base_bits);

        // Add 5 more blocks (total 5.0 COIN in 24h >= ~4.54 COIN ceiling): 10x throttle MUST trigger!
        for h in 46..=50u64 {
            let prev = blocks.last().unwrap();
            let mut b = prev.clone();
            b.height = h;
            b.header.timestamp = base_ts + h * 60;
            blocks.push(b);
        }
        let s50 = Blockchain::emission_status_for_slice(&blocks, net);
        assert!(s50.throttled, "5.0 COIN in 24h must trigger 10x throttle");
        assert_eq!(s50.throttle_factor, 10);
        let ratio = difficulty_ratio(s50.effective_bits, tp.pow_limit_bits)
            / difficulty_ratio(s50.base_bits, tp.pow_limit_bits);
        assert!(
            (9.5..=10.5).contains(&ratio),
            "throttled difficulty should be ~10x base, got {ratio:.2}x"
        );

        // Add 2 more blocks while throttled (51, 52): difficulty MUST stay ~10x, NEVER 100x!
        for h in 51..=52u64 {
            let prev = blocks.last().unwrap();
            let mut b = prev.clone();
            b.height = h;
            b.header.timestamp = base_ts + h * 60;
            b.header.bits = s50.effective_bits;
            blocks.push(b);
        }
        let s52 = Blockchain::emission_status_for_slice(&blocks, net);
        assert!(s52.throttled);
        let ratio52 = difficulty_ratio(s52.effective_bits, tp.pow_limit_bits)
            / difficulty_ratio(s52.base_bits, tp.pow_limit_bits);
        assert!(
            (9.5..=10.5).contains(&ratio52),
            "consecutive throttled blocks must NOT compound to 100x, got {ratio52:.2}x"
        );

        // Advance >24h later (one block aged out all 52 old blocks): throttle MUST clear back to 1x!
        let prev = blocks.last().unwrap();
        let mut cooled = prev.clone();
        cooled.height = 53;
        cooled.header.timestamp = prev.header.timestamp + tp.daily_window_secs + 120;
        blocks.push(cooled);
        let s53 = Blockchain::emission_status_for_slice(&blocks, net);
        assert!(!s53.throttled, "after 24h cooldown, throttle must reset to 1x");
        assert_eq!(s53.throttle_factor, 1);
        assert_eq!(s53.effective_bits, s53.base_bits);
        assert_eq!(s53.mined_24h_units, INITIAL_SUBSIDY);
    }

    #[test]
    fn canonical_genesis_reset_replaces_incompatible_chain_cleanly() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "the-coin-genesis-reset-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let storage = Storage::new(&tmp_dir);

        // Save a Regtest chain into the directory, then request Mainnet canonical reset.
        let reg = Blockchain::init_canonical_genesis(Network::Regtest);
        storage.save_chain(&reg).unwrap();

        let (main_chain, was_reset) = storage
            .load_or_reset_canonical_chain(Network::Mainnet)
            .unwrap();
        assert!(was_reset);
        assert_eq!(main_chain.network, Network::Mainnet);
        assert_eq!(main_chain.height(), 0);
        assert_eq!(main_chain.utxo_set.len(), 0);
        assert_eq!(
            main_chain.blocks[0].hash(),
            crate::genesis::canonical_genesis_block(Network::Mainnet).hash()
        );

        // Subsequent load must NOT reset.
        let (reloaded, was_reset_again) = storage
            .load_or_reset_canonical_chain(Network::Mainnet)
            .unwrap();
        assert!(!was_reset_again);
        assert_eq!(reloaded.blocks[0].hash(), main_chain.blocks[0].hash());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
