//! Bitcoin-style double-SHA-256 Merkle trees, SPV Merkle inclusion proofs,
//! and BIP141 SegWit witness commitments.

use serde::{Deserialize, Serialize};

use crate::crypto::{sha256d, Hash256};
use crate::transaction::Transaction;

/// Compute the Bitcoin-style Merkle root over a list of 32-byte hashes.
/// If a level has an odd number of nodes, the last hash is duplicated.
pub fn compute_merkle_root(hashes: &[Hash256]) -> Hash256 {
    if hashes.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<Hash256> = hashes.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let mut next_level = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&pair[0]);
            combined[32..].copy_from_slice(&pair[1]);
            next_level.push(sha256d(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Compute the transaction Merkle root (`txid`s) for a block.
pub fn merkle_root_from_txs(txs: &[Transaction]) -> Hash256 {
    let txids: Vec<Hash256> = txs.iter().map(Transaction::txid).collect();
    compute_merkle_root(&txids)
}

/// Compute the BIP141 witness commitment: `SHA256d(witness_merkle_root || witness_reserved_value)`.
pub fn compute_witness_commitment(txs: &[Transaction]) -> Hash256 {
    let wtxids: Vec<Hash256> = txs.iter().map(Transaction::wtxid).collect();
    let witness_root = compute_merkle_root(&wtxids);
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&witness_root);
    // witness_reserved_value = 32 zero bytes
    sha256d(&combined)
}

/// A single step in an SPV Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling_hash: Hash256,
    /// True if `sibling_hash` is on the left (`hash(sibling || current)`), false if on the right.
    pub is_left: bool,
}

/// Simplified Payment Verification (SPV) Merkle inclusion proof for a transaction in a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub txid: Hash256,
    pub block_hash: Hash256,
    pub merkle_root: Hash256,
    pub steps: Vec<MerkleProofStep>,
}

/// Build an SPV Merkle inclusion proof for `tx_index` within `txids`.
pub fn build_merkle_proof(
    txids: &[Hash256],
    tx_index: usize,
    block_hash: Hash256,
) -> Option<MerkleProof> {
    if tx_index >= txids.len() {
        return None;
    }
    let txid = txids[tx_index];
    let mut level: Vec<Hash256> = txids.to_vec();
    let mut idx = tx_index;
    let mut steps = Vec::new();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let is_right_child = idx % 2 == 1;
        let sibling_idx = if is_right_child { idx - 1 } else { idx + 1 };
        steps.push(MerkleProofStep {
            sibling_hash: level[sibling_idx],
            is_left: is_right_child,
        });

        let mut next_level = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&pair[0]);
            combined[32..].copy_from_slice(&pair[1]);
            next_level.push(sha256d(&combined));
        }
        level = next_level;
        idx /= 2;
    }

    Some(MerkleProof {
        txid,
        block_hash,
        merkle_root: level[0],
        steps,
    })
}

/// Cryptographically verify an SPV Merkle inclusion proof against a block header's `merkle_root`.
pub fn verify_merkle_proof(proof: &MerkleProof) -> bool {
    let mut current = proof.txid;
    for step in &proof.steps {
        let mut combined = [0u8; 64];
        if step.is_left {
            combined[..32].copy_from_slice(&step.sibling_hash);
            combined[32..].copy_from_slice(&current);
        } else {
            combined[..32].copy_from_slice(&current);
            combined[32..].copy_from_slice(&step.sibling_hash);
        }
        current = sha256d(&combined);
    }
    current == proof.merkle_root
}
