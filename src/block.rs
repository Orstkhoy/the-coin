//! Block header, block structure, BIP141 weight & witness commitment, and 256-bit compact `nBits` PoW mining.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{hash_to_hex, sha256d, Hash256};
use crate::difficulty::{block_work, hash_meets_target, U256};
use crate::merkle::{compute_witness_commitment, merkle_root_from_txs};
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
        merkle_root_from_txs(&self.transactions) == self.header.merkle_root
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
        let expected = compute_witness_commitment(&self.transactions);
        let mut expected_payload = Vec::with_capacity(36);
        expected_payload.extend_from_slice(&[0xaa, 0x21, 0xa9, 0xed]);
        expected_payload.extend_from_slice(&expected);

        coinbase.outputs.iter().any(|out| {
            out.script_pubkey.is_op_return()
                && matches!(
                    out.script_pubkey.ops.get(1),
                    Some(crate::script::Opcode::PushBytes(b)) if *b == expected_payload
                )
        })
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
