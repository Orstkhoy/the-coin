//! Deterministic, hardcoded fair-launch Genesis Blocks for Mainnet, Testnet, and Regtest.
//!
//! Every node on a given network starts with the exact same Block #0 (zero premine —
//! the genesis coinbase is provably unspendable via OP_RETURN, ensuring a 100% fair launch
//! where every spendable COIN is mined openly from Block #1 onward).

use std::sync::OnceLock;

use crate::block::{Block, BlockHeader};
use crate::constants::{Network, GENESIS_MESSAGE};
use crate::difficulty::hash_meets_target;
use crate::merkle::merkle_root_from_txs;
use crate::script::{Opcode, Script};
use crate::transaction::{Transaction, TxInput, TxOutput, SEQUENCE_FINAL};

/// Fixed Unix timestamp for The Coin Mainnet v2 Genesis Reset (2026-12-09 23:00:00 UTC).
pub const GENESIS_TIMESTAMP: u64 = 1_796_857_200;

static MAINNET_GENESIS: OnceLock<Block> = OnceLock::new();
static TESTNET_GENESIS: OnceLock<Block> = OnceLock::new();
static REGTEST_GENESIS: OnceLock<Block> = OnceLock::new();

/// Build (and cache per `Network`) the deterministic fair-launch Genesis Block for `network`.
/// Every node computes the exact same Block #0 with the same hash without re-mining on each call.
pub fn canonical_genesis_block(network: Network) -> Block {
    let cell = match network {
        Network::Mainnet => &MAINNET_GENESIS,
        Network::Testnet => &TESTNET_GENESIS,
        Network::Regtest => &REGTEST_GENESIS,
    };
    cell.get_or_init(|| build_canonical_genesis_block(network))
        .clone()
}

fn build_canonical_genesis_block(network: Network) -> Block {
    let params = network.params();
    let tag = match network {
        Network::Mainnet => "The Coin Mainnet v2 Genesis - Ultra-Scarce Fair Launch Reset 2026",
        Network::Testnet => "The Coin Testnet v2 Genesis - Ultra-Scarce Fair Launch Reset 2026",
        Network::Regtest => GENESIS_MESSAGE,
    };

    let mut coinbase_data = Vec::new();
    coinbase_data.extend_from_slice(&0u64.to_le_bytes());
    coinbase_data.extend_from_slice(tag.as_bytes());

    let coinbase = Transaction {
        version: 2,
        inputs: vec![TxInput {
            prev_txid: [0u8; 32],
            prev_vout: u32::MAX,
            script_sig: Script::new(vec![Opcode::PushBytes(coinbase_data)]),
            sequence: SEQUENCE_FINAL,
            witness: Vec::new(),
        }],
        // Provably unspendable OP_RETURN genesis output -> 0 premine, 100% fair launch.
        outputs: vec![TxOutput::op_return(tag.as_bytes().to_vec())],
        lock_time: 0,
    };

    let txs = vec![coinbase];
    let merkle_root = merkle_root_from_txs(&txs);
    let mut header = BlockHeader {
        version: 0x2000_0000,
        prev_block_hash: [0u8; 32],
        merkle_root,
        timestamp: GENESIS_TIMESTAMP,
        bits: params.genesis_bits,
        nonce: 0,
    };

    // Deterministically find the canonical lowest nonce for this network's genesis header.
    // Because timestamp, merkle_root, and bits are fixed, every node derives the exact same nonce & hash.
    while !hash_meets_target(&header.hash(), header.bits) {
        header.nonce = header.nonce.wrapping_add(1);
    }

    Block {
        height: 0,
        header,
        transactions: txs,
    }
}
