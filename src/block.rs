//! Block header, block structure, BIP141 weight & witness commitment, and 256-bit compact `nBits` PoW mining.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{hash_to_hex, sha256d, Hash256};
use crate::difficulty::{block_work, hash_meets_target, U256};
use crate::merkle::{compute_merkle_root_checked, compute_witness_commitment, merkle_root_from_txs};
use crate::transaction::Transaction;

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
    pub fn mine(&mut self) -> (Hash256, u64) {
        let mut attempts: u64 = 0;
        loop {
            attempts += 1;
            let hash = self.header.hash();
            if hash_meets_target(&hash, self.header.bits) {
                return (hash, attempts);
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

    pub fn has_valid_merkle_root(&self) -> bool {
        let txids: Vec<Hash256> = self.transactions.iter().map(Transaction::txid).collect();
        let (root, mutated) = compute_merkle_root_checked(&txids);
        !mutated && root == self.header.merkle_root
    }

    /// Verify BIP141 witness commitment if any non-coinbase transaction contains SegWit/Taproot witness data.
    pub fn has_valid_witness_commitment(&self) -> bool {
        let has_segwit = self.transactions.iter().skip(1).any(Transaction::has_witness);
        if !has_segwit {
            return true;
        }
        let Some(coinbase) = self.transactions.first() else {
            return false;
        };
        let Some(cb_input) = coinbase.inputs.first() else {
            return false;
        };
        // Match `compute_witness_commitment()` which hashes with a 32-byte zero witness reserved value.
        let valid_witness_nonce = cb_input.witness.is_empty()
            || (cb_input.witness.len() == 1 && cb_input.witness[0] == [0u8; 32]);
        if !valid_witness_nonce {
            return false;
        }

        let expected = compute_witness_commitment(&self.transactions);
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
        match last_commitment {
            Some(payload) => payload[4..36] == expected,
            None => false,
        }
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
    use crate::crypto::AddressType;
    use crate::transaction::TxOutput;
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

        // Non-zero coinbase witness nonce must fail.
        let mut bad_nonce = valid_block.clone();
        bad_nonce.transactions[0].inputs[0].witness = vec![vec![1u8; 32]];
        assert!(!bad_nonce.has_valid_witness_commitment());

        // Multi-element coinbase witness must fail.
        let mut multi_witness = valid_block.clone();
        multi_witness.transactions[0].inputs[0].witness = vec![vec![0u8; 32], vec![0u8; 32]];
        assert!(!multi_witness.has_valid_witness_commitment());

        // Empty coinbase witness is accepted.
        let mut empty_witness = valid_block;
        empty_witness.transactions[0].inputs[0].witness.clear();
        assert!(empty_witness.has_valid_witness_commitment());
    }
}
