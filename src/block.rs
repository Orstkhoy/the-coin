//! Block header, block structure, BIP141 weight & witness commitment, and 256-bit compact `nBits` PoW mining.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{hash_to_hex, sha256d, Hash256};
use crate::difficulty::{bits_to_target, block_work, hash_meets_target, U256};
use crate::merkle::{compute_merkle_root, compute_merkle_root_checked, merkle_root_from_txs};
use crate::script::{encode_script_num, Opcode, Script};
use crate::transaction::{OutPoint, Transaction};
use crate::utxo::UtxoSet;

/// Maximum consensus block signature operations cost (BIP141: 80,000 sigop cost units).
pub const MAX_BLOCK_SIGOPS_COST: usize = 80_000;

pub(crate) fn legacy_script_sigops(script: &Script) -> usize {
    script
        .ops
        .iter()
        .map(|op| match op {
            Opcode::OpCheckSig | Opcode::OpCheckSigVerify => 1,
            Opcode::OpCheckMultiSig | Opcode::OpCheckMultiSigVerify => 20,
            _ => 0,
        })
        .sum()
}

/// Count signature operations directly over raw `bitcoin::Script::instructions()`.
/// Unrecognized opcodes (e.g., Tapscript `OP_SUCCESSx`, `OP_NOP`, etc.) are skipped rather
/// than failing the parse and undercounting remaining sigops.
pub(crate) fn count_bitcoin_script_sigops(script: &bitcoin::Script, witness: bool) -> usize {
    use bitcoin::opcodes::all::*;
    use bitcoin::script::Instruction;

    let mut count: usize = 0;
    for inst in script.instructions() {
        match inst {
            Ok(Instruction::Op(OP_CHECKSIG | OP_CHECKSIGVERIFY)) => {
                count = count.saturating_add(1);
            }
            Ok(Instruction::Op(OP_CHECKSIGADD)) if witness => {
                count = count.saturating_add(1);
            }
            Ok(Instruction::Op(OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY)) => {
                count = count.saturating_add(20);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    count
}

/// Strip an optional BIP-341 Taproot annex (last witness item starting with `0x50` when `len >= 2`).
pub(crate) fn strip_taproot_annex(witness: &[Vec<u8>]) -> &[Vec<u8>] {
    if witness.len() >= 2 && witness.last().is_some_and(|w| w.first() == Some(&0x50)) {
        &witness[..witness.len() - 1]
    } else {
        witness
    }
}

fn is_taproot_control_block(items: &[Vec<u8>]) -> bool {
    items.len() >= 2
        && items.last().is_some_and(|last| {
            last.len() >= 33 && (last.len() - 33) % 32 == 0 && (last[0] & 0xfe) == 0xc0
        })
}

pub(crate) fn witness_only_sigops(witness: &[Vec<u8>]) -> usize {
    if witness.is_empty() {
        return 0;
    }
    let items = strip_taproot_annex(witness);
    if items.is_empty() {
        return 0;
    }
    if is_taproot_control_block(items) {
        let tapscript_bytes = &items[items.len() - 2];
        count_bitcoin_script_sigops(bitcoin::Script::from_bytes(tapscript_bytes), true)
    } else if items.len() >= 2 {
        let last = items.last().unwrap();
        let witness_ops = count_bitcoin_script_sigops(bitcoin::Script::from_bytes(last), true);
        if witness_ops > 0 {
            witness_ops
        } else {
            // P2WPKH witness ([sig, pubkey]) counts as 1×1 witness sigop.
            1
        }
    } else {
        // P2TR key-path witness ([schnorr_sig]) counts as 1×1 witness sigop.
        1
    }
}

fn last_push_bytes(script: &Script) -> Option<Vec<u8>> {
    match script.ops.last()? {
        Opcode::PushBytes(b) => Some(b.clone()),
        Opcode::OpFalse => Some(Vec::new()),
        Opcode::Op1 => Some(encode_script_num(1)),
        Opcode::Op2 => Some(encode_script_num(2)),
        Opcode::Op3 => Some(encode_script_num(3)),
        Opcode::Op4 => Some(encode_script_num(4)),
        Opcode::Op5 => Some(encode_script_num(5)),
        Opcode::Op6 => Some(encode_script_num(6)),
        Opcode::Op7 => Some(encode_script_num(7)),
        Opcode::Op8 => Some(encode_script_num(8)),
        Opcode::Op9 => Some(encode_script_num(9)),
        Opcode::Op10 => Some(encode_script_num(10)),
        Opcode::Op11 => Some(encode_script_num(11)),
        Opcode::Op12 => Some(encode_script_num(12)),
        Opcode::Op13 => Some(encode_script_num(13)),
        Opcode::Op14 => Some(encode_script_num(14)),
        Opcode::Op15 => Some(encode_script_num(15)),
        Opcode::Op16 => Some(encode_script_num(16)),
        _ => None,
    }
}

/// Shared transaction-level sigops accounting. The caller supplies the same prevout
/// scripts used by block validation (confirmed and earlier in-block outputs).
pub(crate) fn tx_sigops_cost_with_prevouts_lookup<'a>(
    tx: &Transaction, prev_script: impl Fn(&OutPoint) -> Option<&'a Script>,
) -> usize {
    let mut cost: usize = 0;
    for out in &tx.outputs {
        cost = cost.saturating_add(legacy_script_sigops(&out.script_pubkey).saturating_mul(4));
    }
    let is_cb = tx.is_coinbase();
    for inp in &tx.inputs {
        cost = cost.saturating_add(legacy_script_sigops(&inp.script_sig).saturating_mul(4));
        if is_cb {
            continue;
        }
        let outpoint = OutPoint::new(inp.prev_txid, inp.prev_vout);
        let prev_spk = prev_script(&outpoint);

        if let Some(spk) = prev_spk {
            if spk.is_p2sh().is_some() {
                if inp.script_sig.is_push_only() {
                    if let Some(redeem_bytes) = last_push_bytes(&inp.script_sig) {
                        let redeem_btc = bitcoin::Script::from_bytes(&redeem_bytes);
                        if redeem_btc.is_p2wpkh() {
                            cost = cost.saturating_add(1);
                        } else if redeem_btc.is_p2wsh() {
                            if let Some(ws_bytes) = inp.witness.last() {
                                cost = cost.saturating_add(count_bitcoin_script_sigops(
                                    bitcoin::Script::from_bytes(ws_bytes),
                                    true,
                                ));
                            }
                        } else {
                            cost = cost.saturating_add(
                                count_bitcoin_script_sigops(redeem_btc, false)
                                    .saturating_mul(4),
                            );
                        }
                    }
                }
            } else if spk.is_p2wpkh().is_some() {
                cost = cost.saturating_add(1);
            } else if spk.is_p2wsh().is_some() {
                if let Some(ws_bytes) = inp.witness.last() {
                    cost = cost.saturating_add(count_bitcoin_script_sigops(
                        bitcoin::Script::from_bytes(ws_bytes),
                        true,
                    ));
                }
            } else if spk.is_p2tr().is_some() {
                let items = strip_taproot_annex(&inp.witness);
                if items.len() >= 2 {
                    let tapscript_bytes = &items[items.len() - 2];
                    cost = cost.saturating_add(count_bitcoin_script_sigops(
                        bitcoin::Script::from_bytes(tapscript_bytes),
                        true,
                    ));
                } else if items.len() == 1 {
                    cost = cost.saturating_add(1);
                }
            } else if !inp.witness.is_empty() {
                cost = cost.saturating_add(witness_only_sigops(&inp.witness));
            }
        } else if !inp.witness.is_empty() {
            cost = cost.saturating_add(witness_only_sigops(&inp.witness));
        }
    }
    cost
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub prev_block_hash: Hash256,
    pub merkle_root: Hash256,
    pub timestamp: u64,
    /// Bitcoin compact 256-bit Proof-of-Work target (`nBits`).
    pub bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    /// Deterministic binary serialization of the block header for SHA-256d PoW hashing.
    pub fn serialize_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(88);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.prev_block_hash);
        buf.extend_from_slice(&self.merkle_root);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.bits.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    /// Decode exactly the 88 bytes committed to by COIN proof of work.
    pub fn from_bytes(bytes: &[u8; 88]) -> Self {
        Self {
            version: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            prev_block_hash: bytes[4..36].try_into().unwrap(),
            merkle_root: bytes[36..68].try_into().unwrap(),
            timestamp: u64::from_le_bytes(bytes[68..76].try_into().unwrap()),
            bits: u32::from_le_bytes(bytes[76..80].try_into().unwrap()),
            nonce: u64::from_le_bytes(bytes[80..].try_into().unwrap()),
        }
    }

    pub fn hash(&self) -> Hash256 {
        sha256d(&self.serialize_bytes())
    }

    pub fn hash_hex(&self) -> String {
        hash_to_hex(&self.hash())
    }

    /// Verify that `SHA256d(header) <= target(bits)`.
    pub fn has_valid_pow(&self) -> bool {
        hash_meets_target(&self.hash(), self.bits)
    }

    /// Expected work (hashes) represented by this block's target (`GetBlockProof`).
    pub fn work(&self) -> U256 {
        block_work(self.bits)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub height: u64,
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn new(
        height: u64,
        prev_block_hash: Hash256,
        transactions: Vec<Transaction>,
        bits: u32,
        min_timestamp: u64,
    ) -> Self {
        let merkle_root = merkle_root_from_txs(&transactions);
        let timestamp = current_unix_timestamp().max(min_timestamp);
        let header = BlockHeader {
            version: 0x2000_0000, // BIP9 version bits
            prev_block_hash,
            merkle_root,
            timestamp,
            bits,
            nonce: 0,
        };
        Self {
            height,
            header,
            transactions,
        }
    }

    /// Mine this block by iterating `nonce` until `SHA256d(header) <= target(bits)`.
    /// Returns `Err` immediately if `bits` encodes a zero or invalid target rather than looping forever.
    pub fn mine(&mut self) -> Result<(Hash256, u64), String> {
        if bits_to_target(self.header.bits).is_zero() {
            return Err(format!(
                "invalid PoW target for nBits 0x{:08x}: target is zero",
                self.header.bits
            ));
        }
        let mut attempts: u64 = 0;
        loop {
            attempts += 1;
            let hash = self.header.hash();
            if hash_meets_target(&hash, self.header.bits) {
                return Ok((hash, attempts));
            }
            self.header.nonce = self.header.nonce.wrapping_add(1);
            if self.header.nonce == 0 {
                self.header.timestamp = current_unix_timestamp().max(self.header.timestamp + 1);
            }
        }
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    pub fn hash_hex(&self) -> String {
        self.header.hash_hex()
    }

    pub fn weight(&self) -> usize {
        88 * 4 + self.transactions.iter().map(Transaction::weight).sum::<usize>()
    }

    /// Compute BIP141-style signature operations cost for the block without UTXO prevout context:
    /// - Legacy `OP_CHECKSIG` / `OP_CHECKSIGVERIFY`: 1 × 4 = 4
    /// - Legacy `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY`: 20 × 4 = 80
    /// - Witness / Tapscript sigops: 1 × 1 = 1 (with BIP-341 annex stripped)
    pub fn sigops_cost(&self) -> usize {
        let mut cost: usize = 0;
        for tx in &self.transactions {
            for out in &tx.outputs {
                cost = cost.saturating_add(legacy_script_sigops(&out.script_pubkey).saturating_mul(4));
            }
            let is_cb = tx.is_coinbase();
            for inp in &tx.inputs {
                cost = cost.saturating_add(legacy_script_sigops(&inp.script_sig).saturating_mul(4));
                if !is_cb && !inp.witness.is_empty() {
                    cost = cost.saturating_add(witness_only_sigops(&inp.witness));
                }
            }
        }
        cost
    }

    /// Compute BIP141 signature operations cost for the block using the pre-block `UtxoSet`
    /// (plus intra-block outputs) to inspect P2SH / P2SH-SegWit redeemScripts and native SegWit/Taproot prevouts.
    pub fn sigops_cost_with_prevouts(&self, utxos: &UtxoSet) -> usize {
        let mut cost: usize = 0;
        let mut in_block_outputs: HashMap<OutPoint, &Script> = HashMap::new();
        for tx in &self.transactions {
            cost = cost.saturating_add(tx_sigops_cost_with_prevouts_lookup(tx, |op| {
                utxos.get(op).map(|entry| &entry.output.script_pubkey)
                    .or_else(|| in_block_outputs.get(op).copied())
            }));
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                if !out.script_pubkey.is_op_return() {
                    in_block_outputs.insert(OutPoint::new(txid, vout as u32), &out.script_pubkey);
                }
            }
        }
        cost
    }

    pub fn has_valid_merkle_root(&self) -> bool {
        let txids: Vec<Hash256> = self.transactions.iter().map(Transaction::txid).collect();
        let (root, mutated) = compute_merkle_root_checked(&txids);
        !mutated && root == self.header.merkle_root
    }

    /// Verify BIP141 witness commitment whenever any non-coinbase transaction contains witness data
    /// OR whenever the coinbase contains a `0xaa21a9ed` witness commitment output.
    pub fn has_valid_witness_commitment(&self) -> bool {
        let has_segwit = self.transactions.iter().skip(1).any(Transaction::has_witness);
        let Some(coinbase) = self.transactions.first() else {
            return !has_segwit;
        };

        // Per BIP141, if multiple outputs match the 0xaa21a9ed prefix, the LAST one is authoritative.
        let last_commitment = coinbase.outputs.iter().rev().find_map(|out| {
            if !out.script_pubkey.is_op_return() {
                return None;
            }
            match out.script_pubkey.ops.get(1) {
                Some(crate::script::Opcode::PushBytes(b))
                    if b.len() >= 36 && b[..4] == [0xaa, 0x21, 0xa9, 0xed] =>
                {
                    Some(b.as_slice())
                }
                _ => None,
            }
        });

        let Some(payload) = last_commitment else {
            // No commitment output: valid iff no non-coinbase tx has witness data.
            return !has_segwit;
        };

        let Some(cb_input) = coinbase.inputs.first() else {
            return false;
        };
        // BIP141: when a witness commitment is present, coinbase witness MUST contain
        // exactly one 32-byte witness reserved value (any 32 bytes, not only all-zeros).
        if cb_input.witness.len() != 1 || cb_input.witness[0].len() != 32 {
            return false;
        }
        let witness_reserved = &cb_input.witness[0];

        let wtxids: Vec<Hash256> = self.transactions.iter().map(Transaction::wtxid).collect();
        let witness_root = compute_merkle_root(&wtxids);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&witness_root);
        combined[32..].copy_from_slice(witness_reserved);
        let expected = sha256d(&combined);
        payload[4..36] == expected
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod witness_commitment_tests {
    use super::*;
    use crate::constants::Network;
    use crate::crypto::{hash160, sha256, AddressType};
    use crate::merkle::compute_witness_commitment;
    use crate::transaction::{TxInput, TxOutput};
    use crate::utxo::UtxoEntry;
    use crate::wallet::Wallet;

    #[test]
    fn witness_commitment_checks_last_matching_output_and_coinbase_nonce() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let mut segwit_tx = Transaction::new_coinbase(&w.address, 1000, 1, "dummy", None, net).unwrap();
        segwit_tx.inputs[0].prev_txid = [1u8; 32];
        segwit_tx.inputs[0].prev_vout = 0;
        segwit_tx.inputs[0].witness = vec![vec![0x01], vec![0x02]];

        let dummy_cb = Transaction::new_coinbase(&w.address, 1000, 1, "cb", Some([0u8; 32]), net).unwrap();
        let commitment = compute_witness_commitment(&[dummy_cb, segwit_tx.clone()]);
        let cb = Transaction::new_coinbase(&w.address, 1000, 1, "cb", Some(commitment), net).unwrap();

        let valid_block = Block::new(1, [0u8; 32], vec![cb.clone(), segwit_tx.clone()], 0x207fffff, 1);
        assert!(valid_block.has_valid_witness_commitment());

        // Appending a second 0xaa21a9ed OP_RETURN with a wrong hash must fail (last matching output wins).
        let mut trailing_bad = valid_block.clone();
        let mut bogus = vec![0xaa, 0x21, 0xa9, 0xed];
        bogus.extend_from_slice(&[0xffu8; 32]);
        trailing_bad.transactions[0].outputs.push(TxOutput::op_return(bogus));
        assert!(!trailing_bad.has_valid_witness_commitment());

        // Mismatched non-zero coinbase witness reserved value must fail.
        let mut bad_nonce = valid_block.clone();
        bad_nonce.transactions[0].inputs[0].witness = vec![vec![1u8; 32]];
        assert!(!bad_nonce.has_valid_witness_commitment());

        // Arbitrary 32-byte witness reserved value with matching commitment MUST succeed per BIP-141.
        let custom_reserved = [0x42u8; 32];
        let wtxids: Vec<Hash256> = [cb.clone(), segwit_tx.clone()]
            .iter()
            .map(Transaction::wtxid)
            .collect();
        let witness_root = compute_merkle_root(&wtxids);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&witness_root);
        combined[32..].copy_from_slice(&custom_reserved);
        let custom_commitment = sha256d(&combined);
        let mut custom_cb =
            Transaction::new_coinbase(&w.address, 1000, 1, "cb", Some(custom_commitment), net)
                .unwrap();
        custom_cb.inputs[0].witness = vec![custom_reserved.to_vec()];
        let custom_block = Block::new(1, [0u8; 32], vec![custom_cb, segwit_tx.clone()], 0x207fffff, 1);
        assert!(custom_block.has_valid_witness_commitment());

        // Multi-element coinbase witness must fail.
        let mut multi_witness = valid_block.clone();
        multi_witness.transactions[0].inputs[0].witness = vec![vec![0u8; 32], vec![0u8; 32]];
        assert!(!multi_witness.has_valid_witness_commitment());

        // Empty coinbase witness when commitment is present MUST fail per BIP-141.
        let mut empty_witness = valid_block;
        empty_witness.transactions[0].inputs[0].witness.clear();
        assert!(!empty_witness.has_valid_witness_commitment());

        // Commitment output present even with NO non-coinbase witness data must still be validated.
        let mut bad_no_witness_cb =
            Transaction::new_coinbase(&w.address, 1000, 1, "cb", Some([0xeeu8; 32]), net).unwrap();
        let bad_no_witness_block = Block::new(1, [0u8; 32], vec![bad_no_witness_cb.clone()], 0x207fffff, 1);
        assert!(!bad_no_witness_block.has_valid_witness_commitment());

        let good_no_witness_commitment = compute_witness_commitment(std::slice::from_ref(&bad_no_witness_cb));
        let good_no_witness_cb = Transaction::new_coinbase(
            &w.address,
            1000,
            1,
            "cb",
            Some(good_no_witness_commitment),
            net,
        )
        .unwrap();
        let good_no_witness_block = Block::new(1, [0u8; 32], vec![good_no_witness_cb], 0x207fffff, 1);
        assert!(good_no_witness_block.has_valid_witness_commitment());

        // Empty coinbase witness with commitment present and no non-coinbase witness must fail.
        bad_no_witness_cb.inputs[0].witness.clear();
        let empty_no_witness_block = Block::new(1, [0u8; 32], vec![bad_no_witness_cb], 0x207fffff, 1);
        assert!(!empty_no_witness_block.has_valid_witness_commitment());
    }

    #[test]
    fn sigops_cost_counts_legacy_multisig_and_witness_tapscript() {
        assert_eq!(MAX_BLOCK_SIGOPS_COST, 80_000);

        let net = Network::Regtest;
        let legacy_w = Wallet::generate(None, AddressType::Legacy, net);

        // Coinbase paying to P2PKH (1 legacy OP_CHECKSIG => 1*4 = 4) with zero witness nonce (0 witness sigops).
        let cb = Transaction::new_coinbase(
            &legacy_w.address,
            1_000,
            1,
            "cb",
            Some([0u8; 32]),
            net,
        )
        .unwrap();

        // Legacy tx with OP_CHECKSIGVERIFY (4), OP_CHECKMULTISIG (80), OP_CHECKMULTISIGVERIFY (80).
        let legacy_tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: [1u8; 32],
                prev_vout: 0,
                script_sig: Script::new(vec![Opcode::OpCheckSigVerify]), // 1*4 = 4
                sequence: u32::MAX,
                witness: vec![],
            }],
            outputs: vec![
                TxOutput {
                    value: 100,
                    script_pubkey: Script::new(vec![Opcode::OpCheckMultiSig]), // 20*4 = 80
                },
                TxOutput {
                    value: 100,
                    script_pubkey: Script::new(vec![Opcode::OpCheckMultiSigVerify]), // 20*4 = 80
                },
            ],
            lock_time: 0,
        };

        // Witness tx with one P2WPKH input (1*1 = 1) and one Tapscript input with 2x OP_CHECKSIGADD + 1x OP_CHECKSIG (3*1 = 3).
        let tapscript = Script::new(vec![
            Opcode::OpCheckSig,
            Opcode::OpCheckSigAdd,
            Opcode::OpCheckSigAdd,
        ])
        .to_bitcoin_script()
        .into_bytes();
        let mut control_block = vec![0xc0u8; 33];
        control_block[0] = 0xc0;
        let witness_tx = Transaction {
            version: 2,
            inputs: vec![
                TxInput {
                    prev_txid: [2u8; 32],
                    prev_vout: 0,
                    script_sig: Script::default(),
                    sequence: u32::MAX,
                    witness: vec![vec![0x30; 71], vec![0x02; 33]], // P2WPKH: 1*1 = 1
                },
                TxInput {
                    prev_txid: [3u8; 32],
                    prev_vout: 0,
                    script_sig: Script::default(),
                    sequence: u32::MAX,
                    witness: vec![vec![0xaa; 64], tapscript, control_block], // Tapscript: 3*1 = 3
                },
            ],
            outputs: vec![TxOutput {
                value: 100,
                script_pubkey: Script::p2wpkh([0x55u8; 20]), // 0 legacy sigops
            }],
            lock_time: 0,
        };

        let block = Block::new(1, [0u8; 32], vec![cb, legacy_tx, witness_tx], 0x207fffff, 1);
        // Total: 4 (cb P2PKH) + 4 (script_sig CHECKSIGVERIFY) + 80 (CHECKMULTISIG) + 80 (CHECKMULTISIGVERIFY) + 1 (P2WPKH) + 3 (Tapscript) = 172
        assert_eq!(block.sigops_cost(), 172);
    }

    #[test]
    fn sigops_counts_unrecognized_tapscript_opcodes_and_strips_annex() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let cb = Transaction::new_coinbase(&w.address, 1_000, 1, "cb", None, net).unwrap();

        // Tapscript containing OP_NOP (0x61, not in the_coin::Opcode) followed by 3x OP_CHECKSIG + 2x OP_CHECKSIGADD.
        let tapscript_raw = vec![0x61, 0xac, 0xac, 0xac, 0xba, 0xba];
        let control_block = vec![0xc0u8; 33];
        let annex = vec![0x50, 0x01, 0x02];

        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                prev_txid: [9u8; 32],
                prev_vout: 0,
                script_sig: Script::default(),
                sequence: u32::MAX,
                witness: vec![vec![0xaa; 64], tapscript_raw, control_block, annex],
            }],
            outputs: vec![TxOutput {
                value: 100,
                script_pubkey: Script::p2wpkh([0x11u8; 20]),
            }],
            lock_time: 0,
        };

        let block = Block::new(1, [0u8; 32], vec![cb, tx], 0x207fffff, 1);
        // 0 (cb P2WPKH) + 5 (Tapscript with OP_NOP + annex stripped) = 5
        assert_eq!(block.sigops_cost(), 5);
    }

    #[test]
    fn sigops_cost_with_prevouts_counts_p2sh_and_p2sh_segwit_redeem_scripts() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let cb = Transaction::new_coinbase(&w.address, 1_000, 1, "cb", None, net).unwrap();

        // 1. Legacy P2SH redeemScript with OP_CHECKMULTISIG (20 * 4 = 80).
        let legacy_redeem = Script::new(vec![Opcode::OpCheckMultiSig])
            .to_bitcoin_script()
            .into_bytes();
        let legacy_p2sh_spk = Script::p2sh(hash160(&legacy_redeem));

        // 2. P2SH-P2WPKH redeemScript (1 * 1 = 1).
        let p2wpkh_redeem = Script::p2wpkh([0x22u8; 20]).to_bitcoin_script().into_bytes();
        let p2sh_p2wpkh_spk = Script::p2sh(hash160(&p2wpkh_redeem));

        // 3. P2SH-P2WSH with 2x OP_CHECKSIG witnessScript (2 * 1 = 2).
        let ws = Script::new(vec![Opcode::OpCheckSig, Opcode::OpCheckSig])
            .to_bitcoin_script()
            .into_bytes();
        let p2wsh_redeem = Script::p2wsh(sha256(&ws)).to_bitcoin_script().into_bytes();
        let p2sh_p2wsh_spk = Script::p2sh(hash160(&p2wsh_redeem));

        let mut utxos = UtxoSet::new();
        for (idx, spk) in [legacy_p2sh_spk, p2sh_p2wpkh_spk, p2sh_p2wsh_spk]
            .into_iter()
            .enumerate()
        {
            utxos.utxos.insert(
                OutPoint::new([0xabu8; 32], idx as u32),
                UtxoEntry {
                    output: TxOutput {
                        value: 1_000,
                        script_pubkey: spk,
                    },
                    height: 1,
                    is_coinbase: false,
                    parent_mtp: 0,
                },
            );
        }

        let tx = Transaction {
            version: 2,
            inputs: vec![
                TxInput {
                    prev_txid: [0xabu8; 32],
                    prev_vout: 0,
                    script_sig: Script::new(vec![Opcode::PushBytes(legacy_redeem)]),
                    sequence: u32::MAX,
                    witness: vec![],
                },
                TxInput {
                    prev_txid: [0xabu8; 32],
                    prev_vout: 1,
                    script_sig: Script::new(vec![Opcode::PushBytes(p2wpkh_redeem)]),
                    sequence: u32::MAX,
                    witness: vec![vec![0x30; 71], vec![0x02; 33]],
                },
                TxInput {
                    prev_txid: [0xabu8; 32],
                    prev_vout: 2,
                    script_sig: Script::new(vec![Opcode::PushBytes(p2wsh_redeem)]),
                    sequence: u32::MAX,
                    witness: vec![vec![0x30; 71], ws],
                },
            ],
            outputs: vec![TxOutput {
                value: 100,
                script_pubkey: Script::p2wpkh([0x33u8; 20]),
            }],
            lock_time: 0,
        };

        let block = Block::new(1, [0u8; 32], vec![cb, tx], 0x207fffff, 1);
        // 80 (legacy P2SH multisig) + 1 (P2SH-P2WPKH) + 2 (P2SH-P2WSH) = 83
        assert_eq!(block.sigops_cost_with_prevouts(&utxos), 83);
        assert_eq!(tx_sigops_cost_with_prevouts_lookup(&block.transactions[1], |op| {
            utxos.get(op).map(|u| &u.output.script_pubkey)
        }), 83);
    }

    #[test]
    fn mine_rejects_zero_or_invalid_target_instead_of_spinning() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let cb = Transaction::new_coinbase(&w.address, 1_000, 1, "cb", None, net).unwrap();

        let mut zero_target = Block::new(1, [0u8; 32], vec![cb.clone()], 0x0000_0000, 1);
        assert!(zero_target.mine().is_err());

        let mut negative_target = Block::new(1, [0u8; 32], vec![cb], 0x1d80_ffff, 1);
        assert!(negative_target.mine().is_err());
    }
}
