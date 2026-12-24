//! Full Bitcoin Core-style Consensus Engine:
//! - 256-bit compact `nBits` difficulty retargeting (clamped 4x)
//! - Cumulative Proof-of-Work chainwork fork selection
//! - Median-Time-Past (BIP113) & future drift validation
//! - BIP141 block weight limit & witness commitment
//! - Coinbase maturity enforcement
//! - SPV Merkle inclusion proofs & clean chain reorg handling

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

use crate::block::{current_unix_timestamp, Block, BlockHeader, MAX_BLOCK_SIGOPS_COST};
use crate::constants::{
    block_subsidy, daily_ceiling_units, total_mined_supply, Network, GENESIS_MESSAGE,
    MAX_BLOCK_WEIGHT, MAX_FUTURE_BLOCK_TIME_SECS, MAX_SCRIPT_SIZE, MEDIAN_TIME_SPAN,
};
use crate::script::{Opcode, ScriptError};
use crate::crypto::Hash256;
use crate::difficulty::{
    bits_to_target, calculate_next_bits, hash_meets_target, target_to_bits, U256,
};
use crate::genesis::canonical_genesis_block;
use crate::mempool::{Mempool, MempoolError};
use crate::merkle::{
    build_merkle_proof, compute_merkle_root_checked, compute_witness_commitment, MerkleProof,
};
use crate::transaction::{OutPoint, Transaction, TxError};
use crate::utxo::{UtxoEntry, UtxoError, UtxoSet};
use crate::wallet::Wallet;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("mempool error: {0}")]
    Mempool(#[from] MempoolError),
    #[error("UTXO error: {0}")]
    Utxo(#[from] UtxoError),
    #[error("blockchain is empty")]
    EmptyChain,
    #[error("invalid block height {got}, expected {expected}")]
    InvalidHeight { got: u64, expected: u64 },
    #[error("invalid previous block hash at height {0}")]
    InvalidPrevHash(u64),
    #[error("invalid proof of work at height {0}")]
    InvalidPow(u64),
    #[error("invalid compact target nBits 0x{got:08x} at height {height}, expected 0x{expected:08x}")]
    InvalidBits { height: u64, got: u32, expected: u32 },
    #[error("block timestamp {got} at height {height} is not greater than Median-Time-Past {mtp}")]
    TimestampBelowMtp { height: u64, got: u64, mtp: u64 },
    #[error("block timestamp {got} at height {height} is too far in the future")]
    TimestampTooFarFuture { height: u64, got: u64 },
    #[error("block at height {0} exceeds MAX_BLOCK_WEIGHT ({MAX_BLOCK_WEIGHT})")]
    BlockTooHeavy(u64),
    #[error("block at height {height} exceeds MAX_BLOCK_SIGOPS_COST ({cost} > {max})")]
    ExcessiveSigops { height: u64, cost: usize, max: usize },
    #[error("invalid coinbase at height {height}: {reason}")]
    InvalidCoinbase { height: u64, reason: String },
    #[error("invalid Merkle root at height {0}")]
    InvalidMerkleRoot(u64),
    #[error("duplicate transaction in block {0}")]
    DuplicateTransaction(u64),
    #[error("invalid BIP141 SegWit witness commitment at height {0}")]
    InvalidWitnessCommitment(u64),
    #[error("block at height {0} has no transactions")]
    EmptyBlock(u64),
    #[error("first transaction in block {0} must be coinbase")]
    MissingCoinbase(u64),
    #[error("unexpected extra coinbase transaction in block {0}")]
    ExtraCoinbase(u64),
    #[error("coinbase reward {got} exceeds maximum allowed {max} at height {height}")]
    ExcessiveCoinbase { height: u64, got: u64, max: u64 },
    #[error("candidate chain does not have more cumulative Proof-of-Work")]
    InsufficientChainwork,
    #[error("genesis block hash does not match the canonical network genesis")]
    GenesisMismatch,
}

/// Consensus-enforced 24-hour scheduled subsidy threshold and 10x difficulty throttle snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EmissionThrottleStatus {
    /// Scheduled subsidy across blocks `1..=tip`, not actual coinbase claims (base units).
    pub total_mined_units: u64,
    /// Scheduled subsidy within `daily_window_secs` of the tip timestamp (base units).
    pub mined_24h_units: u64,
    /// Dynamic 24-hour ceiling computed from `total_mined_units` (base units).
    pub ceiling_24h_units: u64,
    /// True when `mined_24h_units >= ceiling_24h_units` (10x harder PoW active).
    pub throttled: bool,
    /// Active difficulty multiplier (`1` normally, `10` when throttled).
    pub throttle_factor: u64,
    /// Unthrottled epoch retarget `nBits`.
    pub base_bits: u32,
    /// Consensus-required `nBits` for the next block (includes 10x throttle when active).
    pub effective_bits: u32,
    /// Number of blocks mined inside the current 24-hour window.
    pub blocks_in_24h: usize,
    /// Tip-time seconds until the earliest included subsidy ages out (`0` if unthrottled).
    /// This is not a wall-clock timer or a guarantee of full throttle recovery.
    pub cooldown_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Blockchain {
    pub network: Network,
    pub blocks: Vec<Block>,
    pub utxo_set: UtxoSet,
    pub mempool: Mempool,
    block_hash_index: HashMap<Hash256, usize>,
    max_timestamp_prefix: Vec<u64>,
}

/// Undo log for the only state `validate_and_apply_block` mutates: input/output
/// outpoints and median_time_past. Retains O(block-touched outputs), not O(chain UTXOs).
struct UtxoAppendUndo {
    touched: HashMap<OutPoint, Option<UtxoEntry>>,
    previous_mtp: u64,
}

impl UtxoAppendUndo {
    fn before_block(utxos: &UtxoSet, block: &Block) -> Self {
        let mut touched = HashMap::new();
        for tx in &block.transactions {
            if !tx.is_coinbase() {
                for input in &tx.inputs {
                    let op = OutPoint::new(input.prev_txid, input.prev_vout);
                    touched.entry(op.clone()).or_insert_with(|| utxos.get(&op).cloned());
                }
            }
            let id = tx.txid();
            for (vout, output) in tx.outputs.iter().enumerate() {
                if !output.script_pubkey.is_op_return() {
                    let op = OutPoint::new(id, vout as u32);
                    touched.entry(op.clone()).or_insert_with(|| utxos.get(&op).cloned());
                }
            }
        }
        Self { touched, previous_mtp: utxos.median_time_past }
    }

    fn restore(self, utxos: &mut UtxoSet) {
        for (op, previous) in self.touched {
            if let Some(entry) = previous {
                utxos.utxos.insert(op, entry);
            } else {
                utxos.utxos.remove(&op);
            }
        }
        utxos.median_time_past = self.previous_mtp;
    }
}

impl Blockchain {
    fn build_block_hash_index(blocks: &[Block]) -> HashMap<Hash256, usize> {
        let mut index = HashMap::with_capacity(blocks.len());
        for (height, block) in blocks.iter().enumerate() {
            index.insert(block.hash(), height);
        }
        index
    }

    fn build_max_timestamp_prefix(blocks: &[Block]) -> Vec<u64> {
        let mut prefix = Vec::with_capacity(blocks.len());
        let mut running_max = 0u64;
        for block in blocks {
            running_max = running_max.max(block.header.timestamp);
            prefix.push(running_max);
        }
        prefix
    }

    /// Initialize a public fair-launch blockchain with the canonical hardcoded Genesis Block for `network`.
    pub fn init_canonical_genesis(network: Network) -> Self {
        let genesis = canonical_genesis_block(network);
        let mut utxo_set = UtxoSet::new();
        for tx in &genesis.transactions {
            utxo_set
                .apply_transaction(tx, 0)
                .expect("canonical genesis outputs are unique");
        }
        utxo_set.median_time_past = genesis.header.timestamp;
        let blocks = vec![genesis];
        let block_hash_index = Self::build_block_hash_index(&blocks);
        let max_timestamp_prefix = Self::build_max_timestamp_prefix(&blocks);
        Self {
            network,
            blocks,
            utxo_set,
            mempool: Mempool::new(),
            block_hash_index,
            max_timestamp_prefix,
        }
    }

    /// Initialize a custom local blockchain by mining a Genesis block rewarding `miner_address`.
    pub fn init_genesis(miner_address: &str, network: Network) -> Result<(Self, u64), ChainError> {
        if network != Network::Regtest { return Err(ChainError::GenesisMismatch); }
        let params = network.params();
        let subsidy = block_subsidy(0, params.halving_interval);
        let coinbase =
            Transaction::new_coinbase(miner_address, subsidy, 0, GENESIS_MESSAGE, None, network)?;
        let mut genesis = Block::new(0, [0u8; 32], vec![coinbase], params.genesis_bits, 0);
        let (_, attempts) = genesis.mine().map_err(|_| ChainError::InvalidPow(0))?;

        let mut utxo_set = UtxoSet::new();
        for tx in &genesis.transactions {
            utxo_set.apply_transaction(tx, 0)?;
        }

        utxo_set.median_time_past = genesis.header.timestamp;
        let blocks = vec![genesis];
        let block_hash_index = Self::build_block_hash_index(&blocks);
        let max_timestamp_prefix = Self::build_max_timestamp_prefix(&blocks);
        Ok((
            Self {
                network,
                blocks,
                utxo_set,
                mempool: Mempool::new(),
                block_hash_index,
                max_timestamp_prefix,
            },
            attempts,
        ))
    }

    /// Reconstruct and verify a `Blockchain` from stored blocks and pending mempool transactions.
    pub fn from_parts(
        network: Network,
        blocks: Vec<Block>,
        pending_txs: Vec<Transaction>,
    ) -> Result<Self, ChainError> {
        let utxo_set = Self::verify_blocks(&blocks, network)?;
        let block_hash_index = Self::build_block_hash_index(&blocks);
        let max_timestamp_prefix = Self::build_max_timestamp_prefix(&blocks);
        let mut chain = Self {
            network,
            blocks,
            utxo_set,
            mempool: Mempool::new(),
            block_hash_index,
            max_timestamp_prefix,
        };
        chain.requeue_mempool_txs(pending_txs);
        Ok(chain)
    }

    /// Construct a `Blockchain` from trusted persisted state without re-verifying historical signatures.
    /// Validates non-empty blocks and canonical genesis on public networks, and rebuilds in-memory indexes.
    pub fn from_trusted_parts(
        network: Network,
        blocks: Vec<Block>,
        mut utxo_set: UtxoSet,
        mempool: Mempool,
    ) -> Result<Self, ChainError> {
        if blocks.is_empty() {
            return Err(ChainError::EmptyChain);
        }
        if matches!(network, Network::Mainnet | Network::Testnet)
            && blocks[0].hash() != canonical_genesis_block(network).hash()
        {
            return Err(ChainError::GenesisMismatch);
        }
        let mut block_hash_index = HashMap::with_capacity(blocks.len());
        let mut expected_prev = [0u8; 32];
        for (i, block) in blocks.iter().enumerate() {
            let expected_height = i as u64;
            if block.height != expected_height {
                return Err(ChainError::InvalidHeight {
                    got: block.height,
                    expected: expected_height,
                });
            }
            if block.header.prev_block_hash != expected_prev {
                return Err(ChainError::InvalidPrevHash(expected_height));
            }
            let bh = block.hash();
            block_hash_index.insert(bh, i);
            expected_prev = bh;
        }
        utxo_set.median_time_past = Self::median_time_past(&blocks);
        let max_timestamp_prefix = Self::build_max_timestamp_prefix(&blocks);
        Ok(Self {
            network,
            blocks,
            utxo_set,
            mempool,
            block_hash_index,
            max_timestamp_prefix,
        })
    }

    /// O(1) lookup of a block by its header hash.
    pub fn block_by_hash(&self, hash: &Hash256) -> Option<&Block> {
        self.block_hash_index
            .get(hash)
            .and_then(|&height| self.blocks.get(height))
    }

    /// O(1) lookup of a block's height by its header hash.
    pub fn height_by_hash(&self, hash: &Hash256) -> Option<usize> {
        self.block_hash_index.get(hash).copied()
    }

    pub fn tip(&self) -> Result<&Block, ChainError> {
        self.blocks.last().ok_or(ChainError::EmptyChain)
    }

    pub fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.height).unwrap_or(0)
    }

    pub fn headers(&self) -> Vec<BlockHeader> {
        self.blocks.iter().map(|b| b.header.clone()).collect()
    }

    /// Total cumulative Proof-of-Work (`sum(GetBlockProof)`) across the active chain.
    pub fn total_chainwork(&self) -> U256 {
        Self::chainwork_of(&self.blocks)
    }

    pub fn chainwork_of(blocks: &[Block]) -> U256 {
        blocks
            .iter()
            .fold(U256::ZERO, |acc, b| acc.saturating_add(b.header.work()))
    }

    /// Compute Median-Time-Past (BIP113): median timestamp of the last up to 11 blocks.
    pub fn median_time_past(blocks: &[Block]) -> u64 {
        if blocks.is_empty() {
            return 0;
        }
        let start = blocks.len().saturating_sub(MEDIAN_TIME_SPAN);
        median_timestamp(blocks[start..].iter().map(|b| b.header.timestamp))
    }

    /// Calculate the required compact target `nBits` for the next block (including 24h ceiling throttle).
    pub fn next_bits(&self) -> u32 {
        self.emission_status().effective_bits
    }

    /// Snapshot of the consensus-enforced 24-hour emission ceiling & 10x throttle for the next block.
    pub fn emission_status(&self) -> EmissionThrottleStatus {
        let params = self.network.params();
        let timestamp = |i: usize| self.blocks[i].header.timestamp;
        let interval = params.retarget_interval as usize;
        let base_bits = (interval..=self.blocks.len()).step_by(interval).fold(
            params.initial_bits,
            |base, boundary| Self::retarget(base, boundary, &timestamp, self.network),
        );
        Self::emission_with_prefix(
            self.blocks.len(),
            timestamp,
            Some(&self.max_timestamp_prefix),
            self.network,
            base_bits,
        )
    }

    // The first epoch ignores the launch gap between genesis and block one.
    // Later epochs measure the full interval ending immediately before the boundary.
    fn retarget(previous: u32, boundary: usize, timestamp: &impl Fn(usize) -> u64, network: Network) -> u32 {
        let params = network.params();
        let interval = params.retarget_interval as usize;
        let end = boundary - 1;
        let start = if boundary == interval { 1.min(end) } else { boundary - interval - 1 };
        let calculate = if network.audit_rules_active(boundary as u64) { calculate_next_bits }
            else { crate::difficulty::legacy_next_bits };
        calculate(previous, timestamp(end).saturating_sub(timestamp(start)),
            params.target_block_time_secs * (end - start).max(1) as u64, params.pow_limit_bits)
    }

    pub fn emission_status_for_slice(blocks: &[Block], network: Network) -> EmissionThrottleStatus {
        let params = network.params();
        let timestamp = |i: usize| blocks[i].header.timestamp;
        let interval = params.retarget_interval as usize;
        let base_bits = (interval..=blocks.len()).step_by(interval).fold(params.initial_bits,
            |base, boundary| Self::retarget(base, boundary, &timestamp, network));
        Self::emission(blocks.len(), timestamp, network, base_bits)
    }

    fn emission(len: usize, timestamp: impl Fn(usize) -> u64, network: Network, base_bits: u32) -> EmissionThrottleStatus {
        Self::emission_with_prefix(len, timestamp, None, network, base_bits)
    }

    fn emission_with_prefix(
        len: usize,
        timestamp: impl Fn(usize) -> u64,
        max_timestamp_prefix: Option<&[u64]>,
        network: Network,
        base_bits: u32,
    ) -> EmissionThrottleStatus {
        let params = network.params();
        let base_bits = if len == 0 { params.genesis_bits } else { base_bits };
        let total_mined_units = total_mined_supply(len.saturating_sub(1) as u64, params.halving_interval);
        let ceiling_24h_units = daily_ceiling_units(total_mined_units, &params);
        let ref_ts = len.checked_sub(1).map(&timestamp).unwrap_or(0);
        let window = params.daily_window_secs;
        let exact = network.audit_rules_active(len as u64);
        let mut mined_24h_units = 0u64;
        let mut blocks_in_24h = 0usize;
        let mut oldest_ts_in_window: Option<u64> = None;
        for height in (1..len).rev() {
            if exact {
                if let Some(max_ts) = max_timestamp_prefix.and_then(|p| p.get(height).copied()) {
                    if ref_ts.checked_sub(max_ts).is_some_and(|age| age >= window) {
                        break;
                    }
                }
            }
            let time = timestamp(height);
            let inside = if exact {
                ref_ts.checked_sub(time).is_some_and(|age| age < window)
            } else {
                time.saturating_add(window) > ref_ts
            };
            if inside {
                mined_24h_units = mined_24h_units
                    .saturating_add(block_subsidy(height as u64, params.halving_interval));
                blocks_in_24h += 1;
                oldest_ts_in_window = Some(oldest_ts_in_window.map_or(time, |old| old.min(time)));
            } else if !exact
                && time.saturating_add(window.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS)) < ref_ts
            {
                break;
            }
        }

        let throttled = ceiling_24h_units > 0
            && mined_24h_units >= ceiling_24h_units
            && params.daily_throttle_factor > 1;

        let (effective_bits, throttle_factor, cooldown_secs) = if throttled {
            let base_target = bits_to_target(base_bits);
            let harder_target = base_target
                .div_u64(params.daily_throttle_factor)
                .max(U256::ONE);
            let cooldown = oldest_ts_in_window
                .map(|ots| ots.saturating_add(window).saturating_sub(ref_ts))
                .unwrap_or(0);
            (
                target_to_bits(harder_target),
                params.daily_throttle_factor,
                cooldown,
            )
        } else {
            (base_bits, 1, 0)
        };

        EmissionThrottleStatus {
            total_mined_units,
            mined_24h_units,
            ceiling_24h_units,
            throttled,
            throttle_factor,
            base_bits,
            effective_bits,
            blocks_in_24h,
            cooldown_secs,
        }
    }

    /// Validate and insert a transaction into the smart mempool (with RBF + CPFP support).
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<(u64, Vec<Hash256>), ChainError> {
        let next_height = self.height() + 1;
        Ok(self
            .mempool
            .add_transaction(tx, &self.utxo_set, next_height, self.network)?)
    }

    /// Admit and atomically persist one transaction, retaining only displaced entries until
    /// the commit callback succeeds. Caller must hold the shared chain lock through commit.
    pub fn queue_transaction_persisted<E: From<ChainError>>(
        &mut self, tx: Transaction, commit: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<(u64, Vec<Hash256>), E> {
        self.queue_transaction_persisted_with_id(tx, |chain, _| commit(chain))
    }

    /// Like queue_transaction_persisted, with the exact admitted native transaction ID.
    /// A storage callback can rewrite this one pending row even if an old invalid witness
    /// with the same non-witness transaction ID was previously present on disk.
    pub fn queue_transaction_persisted_with_id<E: From<ChainError>>(
        &mut self, tx: Transaction, commit: impl FnOnce(&Self, &Hash256) -> Result<(), E>,
    ) -> Result<(u64, Vec<Hash256>), E> {
        let next_height = self.height() + 1;
        let (fee, evicted, undo) = self.mempool.add_transaction_reversible(
            tx, &self.utxo_set, next_height, self.network,
        ).map_err(ChainError::from)?;
        if let Err(err) = commit(self, &undo.inserted) {
            self.mempool.rollback_admission(undo);
            return Err(err);
        }
        Ok((fee, evicted))
    }

    /// Re-insert a batch of transactions in multi-pass topological order so unconfirmed CPFP
    /// parent->child chains are preserved regardless of storage/iteration order.
    pub(crate) fn requeue_mempool_txs(&mut self, mut pending: Vec<Transaction>) -> usize {
        let mut accepted = 0;
        loop {
            let mut progress = false;
            let mut deferred = Vec::new();
            for tx in pending {
                match self.add_to_mempool(tx.clone()) {
                    Ok(_) => { progress = true; accepted += 1; },
                    Err(ChainError::Mempool(MempoolError::Tx(TxError::MissingUtxo(_, _)))) => {
                        deferred.push(tx);
                    }
                    Err(_) => {}
                }
            }
            if !progress || deferred.is_empty() {
                break;
            }
            pending = deferred;
        }
        accepted
    }

    /// Create, sign, validate, and queue a payment transaction in the mempool.
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_queue_tx(
        &mut self,
        sender: &Wallet,
        recipient_address: &str,
        amount: u64,
        fee: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
    ) -> Result<Transaction, ChainError> {
        let spent = self.mempool.spent_outpoints();
        let next_height = self.height() + 1;
        let tx = self.utxo_set.create_signed_transaction(
            sender,
            recipient_address,
            amount,
            fee,
            rbf,
            lock_time,
            op_return_memo,
            &spent,
            next_height,
            self.network,
        )?;
        self.add_to_mempool(tx.clone())?;
        Ok(tx)
    }

    /// Build and sign a local payment, then commit it with the same reversible admission path.
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_queue_tx_persisted<E: From<ChainError>>(
        &mut self, sender: &Wallet, recipient_address: &str, amount: u64, fee: u64,
        rbf: bool, lock_time: u64, op_return_memo: Option<Vec<u8>>,
        commit: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<Transaction, E> {
        self.create_and_queue_tx_persisted_with_id(
            sender, recipient_address, amount, fee, rbf, lock_time, op_return_memo,
            |chain, _| commit(chain),
        )
    }

    /// Build a payment and pass the exact admitted transaction ID to its commit callback.
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_queue_tx_persisted_with_id<E: From<ChainError>>(
        &mut self, sender: &Wallet, recipient_address: &str, amount: u64, fee: u64,
        rbf: bool, lock_time: u64, op_return_memo: Option<Vec<u8>>,
        commit: impl FnOnce(&Self, &Hash256) -> Result<(), E>,
    ) -> Result<Transaction, E> {
        let spent = self.mempool.spent_outpoints();
        let tx = self.utxo_set.create_signed_transaction(
            sender, recipient_address, amount, fee, rbf, lock_time, op_return_memo, &spent,
            self.height() + 1, self.network,
        ).map_err(ChainError::from)?;
        self.queue_transaction_persisted_with_id(tx.clone(), commit)?;
        Ok(tx)
    }

    /// Create, sign, validate, and queue a payment whose fee is calculated from `fee_rate` (sat/vB).
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_queue_tx_with_fee_rate(
        &mut self,
        sender: &Wallet,
        recipient_address: &str,
        amount: u64,
        fee_rate: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
    ) -> Result<Transaction, ChainError> {
        let spent = self.mempool.spent_outpoints();
        let next_height = self.height() + 1;
        let tx = self.utxo_set.create_signed_transaction_with_fee_rate(
            sender,
            recipient_address,
            amount,
            fee_rate,
            rbf,
            lock_time,
            op_return_memo,
            &spent,
            next_height,
            self.network,
        )?;
        self.add_to_mempool(tx.clone())?;
        Ok(tx)
    }

    /// "Send max": sweep all mature, unreserved UTXOs of `sender` to `recipient_address` at `fee_rate` (sat/vB).
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_queue_sweep_tx(
        &mut self,
        sender: &Wallet,
        recipient_address: &str,
        fee_rate: u64,
        rbf: bool,
        lock_time: u64,
        op_return_memo: Option<Vec<u8>>,
    ) -> Result<Transaction, ChainError> {
        let spent = self.mempool.spent_outpoints();
        let next_height = self.height() + 1;
        let tx = self.utxo_set.create_sweep_transaction(
            sender,
            recipient_address,
            fee_rate,
            rbf,
            lock_time,
            op_return_memo,
            &spent,
            next_height,
            self.network,
        )?;
        self.add_to_mempool(tx.clone())?;
        Ok(tx)
    }

    /// Mine a new block containing fee-rate-prioritized mempool transactions, BIP141 witness commitment,
    /// and coinbase reward (subsidy + fees).
    pub fn mine_block(&mut self, miner_address: &str) -> Result<(Block, u64), ChainError> {
        let tip = self.tip()?;
        let height = tip.height + 1;
        let prev_hash = tip.hash();
        let bits = self.next_bits();
        let min_ts = Self::median_time_past(&self.blocks).saturating_add(1);

        let (included_txs, total_fees) =
            self.mempool
                .select_for_block(&self.utxo_set, height, self.network);

        let subsidy = block_subsidy(height, self.network.params().halving_interval);
        let coinbase_reward = subsidy.saturating_add(total_fees);
        let has_segwit = included_txs.iter().any(Transaction::has_witness);

        let witness_commitment = if has_segwit {
            let mut tmp_txs = Vec::with_capacity(included_txs.len() + 1);
            let dummy_cb = Transaction::new_coinbase(
                miner_address,
                coinbase_reward,
                height,
                &format!("The Coin block #{height}"),
                Some([0u8; 32]),
                self.network,
            )?;
            tmp_txs.push(dummy_cb);
            tmp_txs.extend(included_txs.iter().cloned());
            Some(compute_witness_commitment(&tmp_txs))
        } else {
            None
        };

        let coinbase = Transaction::new_coinbase(
            miner_address,
            coinbase_reward,
            height,
            &format!("The Coin block #{height}"),
            witness_commitment,
            self.network,
        )?;

        let mut all_txs = Vec::with_capacity(included_txs.len() + 1);
        all_txs.push(coinbase);
        all_txs.extend(included_txs);

        let mut block = Block::new(height, prev_hash, all_txs, bits, min_ts);
        let (_, attempts) = block.mine().map_err(|_| ChainError::InvalidPow(height))?;

        self.append_block(block.clone())?;
        Ok((block, attempts))
    }

    /// Multi-threaded CPU mining across `threads` parallel workers using disjoint nonce stripes.
    pub fn mine_block_parallel(
        &mut self,
        miner_address: &str,
        threads: usize,
    ) -> Result<(Block, u64), ChainError> {
        let threads = threads.max(1);
        if threads == 1 {
            return self.mine_block(miner_address);
        }
        let tip = self.tip()?;
        let height = tip.height + 1;
        let prev_hash = tip.hash();
        let bits = self.next_bits();
        let min_ts = Self::median_time_past(&self.blocks).saturating_add(1);

        let (included_txs, total_fees) =
            self.mempool
                .select_for_block(&self.utxo_set, height, self.network);

        let subsidy = block_subsidy(height, self.network.params().halving_interval);
        let coinbase_reward = subsidy.saturating_add(total_fees);
        let has_segwit = included_txs.iter().any(Transaction::has_witness);

        let witness_commitment = if has_segwit {
            let mut tmp_txs = Vec::with_capacity(included_txs.len() + 1);
            let dummy_cb = Transaction::new_coinbase(
                miner_address,
                coinbase_reward,
                height,
                &format!("The Coin block #{height}"),
                Some([0u8; 32]),
                self.network,
            )?;
            tmp_txs.push(dummy_cb);
            tmp_txs.extend(included_txs.iter().cloned());
            Some(compute_witness_commitment(&tmp_txs))
        } else {
            None
        };

        let coinbase = Transaction::new_coinbase(
            miner_address,
            coinbase_reward,
            height,
            &format!("The Coin block #{height}"),
            witness_commitment,
            self.network,
        )?;

        let mut all_txs = Vec::with_capacity(included_txs.len() + 1);
        all_txs.push(coinbase);
        all_txs.extend(included_txs);

        let mut template = Block::new(height, prev_hash, all_txs, bits, min_ts);
        if bits_to_target(template.header.bits).is_zero() {
            return Err(ChainError::InvalidPow(height));
        }
        let found = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let total_hashes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let winner = std::sync::Arc::new(std::sync::Mutex::new(None::<BlockHeader>));

        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let mut hdr = template.header.clone();
            hdr.nonce = tid as u64;
            let stride = threads as u64;
            let found = std::sync::Arc::clone(&found);
            let total_hashes = std::sync::Arc::clone(&total_hashes);
            let winner = std::sync::Arc::clone(&winner);

            handles.push(std::thread::spawn(move || {
                let mut local_attempts: u64 = 0;
                while !found.load(std::sync::atomic::Ordering::Relaxed) {
                    local_attempts += 1;
                    let hash = hdr.hash();
                    if hash_meets_target(&hash, hdr.bits) {
                        if !found.swap(true, std::sync::atomic::Ordering::SeqCst) {
                            *winner.lock().unwrap_or_else(|e| e.into_inner()) = Some(hdr);
                        }
                        break;
                    }
                    let next_nonce = hdr.nonce.wrapping_add(stride);
                    if next_nonce < hdr.nonce {
                        hdr.timestamp =
                            current_unix_timestamp().max(hdr.timestamp.saturating_add(1));
                    }
                    hdr.nonce = next_nonce;
                    if local_attempts % 4096 == 0 {
                        total_hashes.fetch_add(4096, std::sync::atomic::Ordering::Relaxed);
                        local_attempts = 0;
                    }
                }
                if local_attempts > 0 {
                    total_hashes.fetch_add(local_attempts, std::sync::atomic::Ordering::Relaxed);
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        template.header = winner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or(ChainError::InvalidPow(height))?;
        let attempts = total_hashes.load(std::sync::atomic::Ordering::Relaxed);
        self.append_block(template.clone())?;
        Ok((template, attempts))
    }

    /// Validate and append a newly mined or received block onto the chain tip.
    pub fn append_block(&mut self, block: Block) -> Result<(), ChainError> {
        self.validate_append(&block)?;
        let confirmed_ids = self.install_append(block);
        self.mempool.prune_after_block(&confirmed_ids, &self.utxo_set, self.height() + 1, self.network);
        Ok(())
    }

    /// Validate and persist a new tip while its caller holds the shared chain lock.
    /// Restore the previous state on commit failure without cloning block history, the UTXO
    /// set, or the mempool. Only entries touched by the new block are journaled.
    /// The commit callback must provide atomic persistence (e.g. Storage::save_chain).
    pub fn append_block_persisted<E: From<ChainError>>(
        &mut self, block: Block, commit: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<(), E> {
        let undo_utxos = self.validate_append(&block)?;
        let new_hash = block.hash();
        let previous_index = self.block_hash_index.get(&new_hash).copied();
        let confirmed_ids = self.install_append(block);
        let undo = self.mempool.prune_after_block_reversible(
            &confirmed_ids, &self.utxo_set, self.height() + 1, self.network,
        );
        if let Err(err) = commit(self) {
            self.blocks.pop();
            self.max_timestamp_prefix.pop();
            if let Some(index) = previous_index {
                self.block_hash_index.insert(new_hash, index);
            } else {
                self.block_hash_index.remove(&new_hash);
            }
            undo_utxos.restore(&mut self.utxo_set);
            self.mempool.rollback_prune(undo);
            return Err(err);
        }
        Ok(())
    }

    fn validate_append(&mut self, block: &Block) -> Result<UtxoAppendUndo, ChainError> {
        let expected_height = if self.blocks.is_empty() {
            0
        } else {
            self.blocks.last().unwrap().height + 1
        };
        let expected_prev = self.blocks.last().map(Block::hash).unwrap_or([0u8; 32]);
        let expected_bits = self.next_bits();
        let mtp = Self::median_time_past(&self.blocks);

        if expected_height == 0 && self.network != Network::Regtest
            && block.hash() != canonical_genesis_block(self.network).hash() {
            return Err(ChainError::GenesisMismatch);
        }
        let undo = UtxoAppendUndo::before_block(&self.utxo_set, block);
        if let Err(err) = Self::validate_and_apply_block(
            block,
            expected_height,
            expected_prev,
            expected_bits,
            mtp,
            self.network,
            &mut self.utxo_set,
            current_unix_timestamp(),
        ) {
            undo.restore(&mut self.utxo_set);
            return Err(err);
        }
        Ok(undo)
    }

    fn install_append(&mut self, block: Block) -> HashSet<Hash256> {
        let confirmed_ids: HashSet<Hash256> =
            block.transactions.iter().map(Transaction::txid).collect();
        let new_height = self.blocks.len();
        let new_hash = block.hash();
        let new_ts = block.header.timestamp;
        let prev_max = self.max_timestamp_prefix.last().copied().unwrap_or(0);
        self.blocks.push(block);
        self.block_hash_index.insert(new_hash, new_height);
        self.max_timestamp_prefix.push(prev_max.max(new_ts));
        self.utxo_set.median_time_past = Self::median_time_past(&self.blocks);
        confirmed_ids
    }

    /// Perform full cryptographic verification of the entire blockchain from genesis to tip.
    pub fn verify_chain(&self) -> Result<(), ChainError> {
        Self::verify_blocks(&self.blocks, self.network).map(|_| ())
    }

    /// Nakamoto consensus reorg: adopt `candidate_blocks` iff it is completely valid AND has
    /// strictly greater cumulative Proof-of-Work (`total_chainwork`). Re-queues displaced txs into mempool.
    pub fn replace_chain(&mut self, candidate_blocks: Vec<Block>) -> Result<bool, ChainError> {
        if candidate_blocks.first().map(Block::hash) != self.blocks.first().map(Block::hash) {
            return Err(ChainError::GenesisMismatch);
        }
        let candidate_work = Self::chainwork_of(&candidate_blocks);
        if candidate_work <= self.total_chainwork() {
            return Err(ChainError::InsufficientChainwork);
        }
        let new_utxos = Self::verify_blocks(&candidate_blocks, self.network)?;

        self.adopt_verified(candidate_blocks, new_utxos);
        Ok(true)
    }

    fn displaced_txs(&self, candidate_blocks: &[Block]) -> (usize, Vec<Transaction>) {
        let fork_height = self
            .blocks
            .iter()
            .zip(candidate_blocks.iter())
            .take_while(|(old, new)| old.height == new.height && old.header == new.header)
            .count();

        // Collect non-coinbase transactions from disconnected blocks above the fork point only.
        let mut displaced_txs: Vec<Transaction> = if fork_height < self.blocks.len() {
            let new_txids: HashSet<Hash256> = candidate_blocks[fork_height..]
                .iter()
                .flat_map(|b| b.transactions.iter().skip(1).map(Transaction::txid))
                .collect();
            self.blocks[fork_height..]
                .iter()
                .flat_map(|b| b.transactions.iter().skip(1))
                .filter(|tx| !new_txids.contains(&tx.txid()))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        displaced_txs.extend(self.mempool.transactions());

        (fork_height, displaced_txs)
    }

    /// Commit an already-verified higher-work branch before replacing shared in-memory state.
    /// Existing history is not cloned. Caller must independently check genesis, work and validity,
    /// as for adopt_verified, and hold the shared state lock during the atomic commit.
    pub(crate) fn adopt_verified_persisted<E>(
        &mut self, candidate_blocks: Vec<Block>, new_utxos: UtxoSet,
        commit: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<(), E> {
        let (_, displaced_txs) = self.displaced_txs(&candidate_blocks);
        let mut candidate = Self {
            network: self.network,
            block_hash_index: Self::build_block_hash_index(&candidate_blocks),
            max_timestamp_prefix: Self::build_max_timestamp_prefix(&candidate_blocks),
            blocks: candidate_blocks,
            utxo_set: new_utxos,
            mempool: Mempool::new(),
        };
        candidate.requeue_mempool_txs(displaced_txs);
        commit(&candidate)?;
        *self = candidate;
        Ok(())
    }

    pub(crate) fn adopt_verified(&mut self, candidate_blocks: Vec<Block>, new_utxos: UtxoSet) {
        let (fork_height, displaced_txs) = self.displaced_txs(&candidate_blocks);
        // Incrementally update hash index and max_timestamp_prefix from fork_height.
        for old_block in &self.blocks[fork_height..] {
            self.block_hash_index.remove(&old_block.hash());
        }
        self.max_timestamp_prefix.truncate(fork_height);
        let mut running_max = self.max_timestamp_prefix.last().copied().unwrap_or(0);
        for (offset, new_block) in candidate_blocks[fork_height..].iter().enumerate() {
            let height = fork_height + offset;
            self.block_hash_index.insert(new_block.hash(), height);
            running_max = running_max.max(new_block.header.timestamp);
            self.max_timestamp_prefix.push(running_max);
        }

        self.blocks = candidate_blocks;
        self.utxo_set = new_utxos;
        self.mempool = Mempool::new();
        self.requeue_mempool_txs(displaced_txs);
    }

    /// Generate an SPV Merkle inclusion proof for a confirmed transaction by `txid`.
    pub fn merkle_proof_for_tx(&self, txid: &Hash256) -> Option<MerkleProof> {
        for block in &self.blocks {
            if let Some(pos) = block.transactions.iter().position(|t| &t.txid() == txid) {
                let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
                return build_merkle_proof(&txids, pos, block.hash());
            }
        }
        None
    }

    /// Verify a full sequence of blocks from genesis and return the resulting UTXO set.
    pub fn verify_blocks(blocks: &[Block], network: Network) -> Result<UtxoSet, ChainError> {
        if blocks.is_empty() {
            return Err(ChainError::EmptyChain);
        }
        if matches!(network, Network::Mainnet | Network::Testnet)
            && blocks[0].hash() != canonical_genesis_block(network).hash()
        {
            return Err(ChainError::GenesisMismatch);
        }
        let mut utxo_set = UtxoSet::new();
        let now = current_unix_timestamp();
        let mut base = network.params().initial_bits;
        let times = |i: usize| blocks[i].header.timestamp;
        let mut max_ts_prefix = Vec::with_capacity(blocks.len());
        let mut prev_hash = [0; 32];
        for (idx, block) in blocks.iter().enumerate() {
            let expected = Self::incremental_bits_with_prefix(
                idx,
                &times,
                Some(&max_ts_prefix),
                network,
                &mut base,
            );
            let mtp = Self::median_time_past(&blocks[..idx]);
            Self::validate_and_apply_block(block, idx as u64, prev_hash, expected, mtp,
                network, &mut utxo_set, now)?;
            let prev_max = max_ts_prefix.last().copied().unwrap_or(0);
            max_ts_prefix.push(prev_max.max(block.header.timestamp));
            prev_hash = block.hash();
        }
        utxo_set.median_time_past = Self::median_time_past(blocks);
        Ok(utxo_set)
    }

    #[allow(dead_code)]
    pub(crate) fn incremental_bits(len: usize, times: &impl Fn(usize) -> u64, network: Network, base: &mut u32) -> u32 {
        Self::incremental_bits_with_prefix(len, times, None, network, base)
    }

    pub(crate) fn incremental_bits_with_prefix(
        len: usize,
        times: &impl Fn(usize) -> u64,
        max_timestamp_prefix: Option<&[u64]>,
        network: Network,
        base: &mut u32,
    ) -> u32 {
        if len != 0 && len % network.params().retarget_interval as usize == 0 {
            *base = Self::retarget(*base, len, times, network);
        }
        Self::emission_with_prefix(len, times, max_timestamp_prefix, network, *base).effective_bits
    }

    pub(crate) fn check_header(header: &BlockHeader, height: u64, expected_prev_hash: Hash256,
        expected_bits: u32, mtp: u64, now: u64) -> Result<(), ChainError> {
        if header.prev_block_hash != expected_prev_hash {
            return Err(ChainError::InvalidPrevHash(height));
        }
        if header.bits != expected_bits {
            return Err(ChainError::InvalidBits {
                height: height,
                got: header.bits,
                expected: expected_bits,
            });
        }
        if height > 0 && header.timestamp <= mtp {
            return Err(ChainError::TimestampBelowMtp {
                height: height,
                got: header.timestamp,
                mtp,
            });
        }
        let max_future = now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if height > 0 && header.timestamp > max_future {
            return Err(ChainError::TimestampTooFarFuture {
                height: height,
                got: header.timestamp,
            });
        }
        if !header.has_valid_pow() {
            return Err(ChainError::InvalidPow(height));
        }
        Ok(())
    }

    fn validate_and_apply_block(
        block: &Block,
        expected_height: u64,
        expected_prev_hash: Hash256,
        expected_bits: u32,
        mtp: u64,
        network: Network,
        utxo_set: &mut UtxoSet,
        now: u64,
    ) -> Result<(), ChainError> {
        if block.height != expected_height {
            return Err(ChainError::InvalidHeight { got: block.height, expected: expected_height });
        }
        Self::check_header(&block.header, expected_height, expected_prev_hash, expected_bits, mtp, now)?;
        if block.weight() > MAX_BLOCK_WEIGHT {
            return Err(ChainError::BlockTooHeavy(block.height));
        }
        if block.transactions.is_empty() {
            return Err(ChainError::EmptyBlock(block.height));
        }
        let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
        let (computed_root, merkle_mutated) = compute_merkle_root_checked(&txids);
        if merkle_mutated || computed_root != block.header.merkle_root {
            return Err(ChainError::InvalidMerkleRoot(block.height));
        }
        let mut seen_txids = HashSet::with_capacity(txids.len());
        for txid in &txids {
            if !seen_txids.insert(*txid) {
                return Err(ChainError::DuplicateTransaction(block.height));
            }
        }
        if !block.has_valid_witness_commitment() {
            return Err(ChainError::InvalidWitnessCommitment(block.height));
        }
        if !block.transactions[0].is_coinbase() {
            return Err(ChainError::MissingCoinbase(block.height));
        }

        let sigops_cost = block.sigops_cost_with_prevouts(utxo_set);
        if sigops_cost > MAX_BLOCK_SIGOPS_COST {
            return Err(ChainError::ExcessiveSigops {
                height: block.height,
                cost: sigops_cost,
                max: MAX_BLOCK_SIGOPS_COST,
            });
        }

        let coinbase = &block.transactions[0];
        if coinbase.outputs.is_empty() {
            return Err(ChainError::Tx(TxError::EmptyOutputs));
        }
        if network.audit_rules_active(block.height) {
            let script_sig = &coinbase.inputs[0].script_sig;
            let script_sig_len = script_sig.to_bytes().len();
            if !(2..=100).contains(&script_sig_len) {
                return Err(ChainError::InvalidCoinbase {
                    height: block.height,
                    reason: format!(
                        "coinbase script_sig length {script_sig_len} outside 2..=100 bytes"
                    ),
                });
            }
            // Protocol rule: unlike Bitcoin BIP-34 minimal CScriptNum encoding, The Coin's
            // coinbase script_sig must begin with a data push whose first 8 bytes match
            // `block.height.to_le_bytes()` (fixed-width 8-byte little-endian u64).
            let height_ok = match script_sig.ops.first() {
                Some(Opcode::PushBytes(data)) if data.len() >= 8 => {
                    data[..8] == block.height.to_le_bytes()
                }
                _ => false,
            };
            if !height_ok {
                return Err(ChainError::InvalidCoinbase {
                    height: block.height,
                    reason: "missing or mismatched BIP-34 block height in coinbase script_sig"
                        .into(),
                });
            }
            for out in &coinbase.outputs {
                if out.value == 0 && !out.script_pubkey.is_op_return() {
                    return Err(ChainError::Tx(TxError::ZeroOutput));
                }
                if out.script_pubkey.to_bytes().len() > MAX_SCRIPT_SIZE {
                    return Err(ChainError::Tx(TxError::Script(ScriptError::ScriptTooLarge)));
                }
            }
        }

        utxo_set.median_time_past = mtp;
        let mut total_fees: u64 = 0;
        for tx in &block.transactions[1..] {
            if tx.is_coinbase() {
                return Err(ChainError::ExtraCoinbase(block.height));
            }
            let fee = utxo_set.validate_in_block(tx, block.height, network, now)?;
            total_fees = total_fees.saturating_add(fee);
            utxo_set.apply_transaction(tx, block.height)?;
        }
        let coinbase_out: u64 = coinbase
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or(ChainError::Tx(TxError::Overflow))?;
        let max_allowed =
            block_subsidy(block.height, network.params().halving_interval).saturating_add(total_fees);
        if coinbase_out > max_allowed {
            return Err(ChainError::ExcessiveCoinbase {
                height: block.height,
                got: coinbase_out,
                max: max_allowed,
            });
        }

        utxo_set.apply_transaction(coinbase, block.height)?;
        Ok(())
    }
}

pub(crate) fn median_timestamp(times: impl Iterator<Item = u64>) -> u64 {
    let mut buffer = [0; MEDIAN_TIME_SPAN];
    let mut count = 0;
    for (slot, time) in buffer.iter_mut().zip(times) {
        *slot = time;
        count += 1;
    }
    buffer[..count].sort_unstable();
    buffer[count / 2]
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use crate::{crypto::AddressType, headers::HeaderChain};

    #[test]
    fn persisted_admission_failure_rolls_back_new_and_replaced_transactions() {
        let network = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, network);
        let bob = Wallet::generate(None, AddressType::Segwit, network);
        let (mut chain, _) = Blockchain::init_genesis(&alice.address, network).unwrap();
        let height = chain.height() + 1;
        let pay = |fee| chain.utxo_set.create_signed_transaction(&alice, &bob.address, 50_000, fee,
            true, 0, None, &HashSet::new(), height, network).unwrap();
        let parent = pay(1_000);
        let replacement = pay(9_000);
        let fail = |_: &Blockchain| Err(crate::storage::StorageError::Db("simulated local commit failure".into()));
        assert!(chain.queue_transaction_persisted(parent.clone(), fail).is_err());
        assert!(chain.mempool.is_empty());
        assert!(chain.mempool.spent_outpoints().is_empty());
        chain.queue_transaction_persisted::<ChainError>(parent.clone(), |_| Ok(())).unwrap();
        let mut overlay = chain.utxo_set.clone();
        overlay.apply_transaction(&parent, height).unwrap();
        let child = overlay.create_signed_transaction(&bob, &alice.address, 20_000, 1_000,
            true, 0, None, &HashSet::new(), height, network).unwrap();
        chain.queue_transaction_persisted::<ChainError>(child.clone(), |_| Ok(())).unwrap();
        let before = chain.mempool.transactions();
        let reserved = chain.mempool.spent_outpoints();
        let staged_result = chain.queue_transaction_persisted(replacement.clone(), |staged| {
            assert_eq!(staged.mempool.transactions(), vec![replacement.clone()]);
            fail(staged)
        });
        assert!(staged_result.is_err());
        assert_eq!(chain.mempool.transactions(), before);
        assert_eq!(chain.mempool.spent_outpoints(), reserved);
        assert_eq!(chain.mempool.select_for_block(&chain.utxo_set, height, network).0, vec![parent.clone(), child.clone()]);
        let (_, evicted) = chain.queue_transaction_persisted::<ChainError>(replacement.clone(), |_| Ok(())).unwrap();
        assert_eq!(evicted.into_iter().collect::<HashSet<_>>(), [parent.txid(), child.txid()].into_iter().collect());
        assert_eq!(chain.mempool.transactions(), vec![replacement]);
    }

    #[test]
    fn persisted_tip_failure_restores_utxos_mempool_and_indexes() {
        let network = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, network);
        let recipient = Wallet::generate(None, AddressType::Taproot, network);
        let (mut chain, _) = Blockchain::init_genesis(&miner.address, network).unwrap();
        let tx = chain.create_and_queue_tx(&miner, &recipient.address, 50_000, 1_000, true, 0, None).unwrap();
        let previous = chain.clone();
        let mut candidate = chain.clone();
        let (block, _) = candidate.mine_block(&miner.address).unwrap();
        let result = chain.append_block_persisted(block.clone(), |staged| {
            assert_eq!(staged.blocks, candidate.blocks);
            assert_eq!(staged.utxo_set, candidate.utxo_set);
            assert!(staged.mempool.is_empty());
            Err(crate::storage::StorageError::Db("simulated local commit failure".into()))
        });
        assert!(result.is_err());
        assert_eq!(chain.blocks, previous.blocks);
        assert_eq!(chain.utxo_set, previous.utxo_set);
        assert_eq!(chain.mempool.transactions(), previous.mempool.transactions());
        assert_eq!(chain.block_hash_index, previous.block_hash_index);
        assert_eq!(chain.max_timestamp_prefix, previous.max_timestamp_prefix);
        assert_eq!(chain.emission_status(), previous.emission_status());
        assert!(tx.inputs.iter().all(|i| chain.mempool.spends_outpoint(&OutPoint::new(i.prev_txid, i.prev_vout))));
        chain.append_block_persisted::<ChainError>(block, |_| Ok(())).unwrap();
        assert_eq!(chain.blocks, candidate.blocks);
        assert_eq!(chain.utxo_set, Blockchain::verify_blocks(&chain.blocks, network).unwrap());
        assert!(chain.mempool.is_empty());
    }

    #[test]
    fn persisted_branch_failure_does_not_replace_shared_state() {
        let network = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, network);
        let mut chain = Blockchain::init_canonical_genesis(network);
        let mut candidate = chain.clone();
        candidate.mine_block(&miner.address).unwrap();
        assert!(candidate.total_chainwork() > chain.total_chainwork());
        let previous = chain.clone();
        let verified = Blockchain::verify_blocks(&candidate.blocks, network).unwrap();
        assert!(chain.adopt_verified_persisted(candidate.blocks.clone(), verified.clone(), |_staged| Err("local write failed")).is_err());
        assert_eq!(chain.blocks, previous.blocks);
        assert_eq!(chain.utxo_set, previous.utxo_set);
        assert_eq!(chain.block_hash_index, previous.block_hash_index);
        chain.adopt_verified_persisted::<ChainError>(candidate.blocks.clone(), verified, |_| Ok(())).unwrap();
        assert_eq!(chain.blocks, candidate.blocks);
        assert_eq!(chain.utxo_set, candidate.utxo_set);
    }

    #[test]
    fn fee_free_post_subsidy_coinbase_is_unspendable() {
        let network = Network::Regtest;
        let miner = Wallet::generate(None, AddressType::Segwit, network);
        let height = network.params().halving_interval * 24;
        assert_eq!(block_subsidy(height, network.params().halving_interval), 0);
        let cb = Transaction::new_coinbase(&miner.address, 0, height, "fee-free", None, network).unwrap();
        assert_eq!(cb.outputs.len(), 1);
        assert_eq!(cb.outputs[0].value, 0);
        assert!(cb.outputs[0].script_pubkey.is_op_return());
        let mut utxos = UtxoSet::new();
        utxos.apply_transaction(&cb, height).unwrap();
        assert!(utxos.is_empty());
        // Exercise the existing whole-block validator at the exact regtest zero-subsidy
        // boundary, using an isolated empty-state fixture and a cheap local PoW header.
        let prev = [0x21; 32];
        let bits = network.params().pow_limit_bits;
        let mut block = Block::new(height, prev, vec![cb], bits, 1);
        block.mine().unwrap();
        Blockchain::validate_and_apply_block(&block, height, prev, bits, 0, network,
            &mut utxos, current_unix_timestamp()).unwrap();
        assert!(utxos.is_empty());
        let cb_with_fees = Transaction::new_coinbase(&miner.address, 1_000, height, "fees", None, network).unwrap();
        assert_eq!(cb_with_fees.outputs[0].value, 1_000);
        assert!(!cb_with_fees.outputs[0].script_pubkey.is_op_return());
    }

    #[test]
    fn exact_window_uses_all_ancestor_times_and_excludes_the_upper_outlier() {
        let net = Network::Regtest;
        let window = net.params().daily_window_secs;
        let reference = 2 * window;
        let times = [0, reference - 1, 1, reference + 1, reference - window, reference];
        let status = Blockchain::emission(times.len(), |i| times[i], net, net.params().initial_bits);
        assert_eq!(status.blocks_in_24h, 2);
        // Compare with a direct definition over reordered histories and halving boundaries.
        let mut history = vec![0u64];
        let mut seed = 41u64;
        for height in 1..620 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let end = 200000 + height as u64 * 700 + seed % 200000;
            history.push(end);
            let expected: u64 = (1..=height).filter(|i| (end - window < history[*i]) && history[*i] <= end)
                .map(|i| block_subsidy(i as u64, net.params().halving_interval)).sum();
            assert_eq!(Blockchain::emission(history.len(), |i| history[i], net, net.params().initial_bits).mined_24h_units, expected);
        }
    }

    #[test]
    fn mainnet_epoch_and_throttle_recovery_match_streaming_for_every_prefix() {
        let net = Network::Mainnet;
        let params = net.params();
        let genesis = canonical_genesis_block(net);
        let mut blocks = vec![genesis.clone()];
        let mut base = params.initial_bits;
        let mut saw_throttle = false;
        for next in 1..=180 {
            let status = Blockchain::emission_status_for_slice(&blocks, net);
            let expected = Blockchain::incremental_bits(next, &|i| blocks[i].header.timestamp, net, &mut base);
            assert_eq!(expected, status.effective_bits);
            if next <= 11 { assert_eq!(status.base_bits, params.initial_bits); }
            if next == 12 {
                assert_eq!(base, crate::difficulty::legacy_next_bits(params.initial_bits, 600, 6000, params.pow_limit_bits));
            }
            saw_throttle |= status.throttled;
            if next == 168 { assert!(saw_throttle && !status.throttled); }
            let mut b = genesis.clone();
            b.height = next as u64;
            b.header.timestamp = genesis.header.timestamp + next as u64 * 60 + if next >= 167 { 86400 } else { 0 };
            b.header.bits = expected;
            blocks.push(b);
        }
        assert_eq!(net.audit_rules_height(), Some(100_000));
        assert!(matches!(Blockchain::init_genesis("",net), Err(ChainError::GenesisMismatch)));
    }

    #[test]
    fn header_time_boundaries_use_one_observation_time() {
        let net = Network::Regtest;
        let b = canonical_genesis_block(net);
        let mut h = b.header;
        let now = h.timestamp;
        let mtp = now - 1;
        h.timestamp = now + MAX_FUTURE_BLOCK_TIME_SECS;
        h.bits = 0x207fffff;
        while !h.has_valid_pow() { h.nonce += 1; }
        let check = |h: &BlockHeader, mtp| Blockchain::check_header(h, 1, h.prev_block_hash, h.bits, mtp, now);
        assert!(check(&h, mtp).is_ok());
        assert!(matches!(check(&h, h.timestamp), Err(ChainError::TimestampBelowMtp{..})));
        h.timestamp += 1;
        while !h.has_valid_pow() { h.nonce += 1; }
        assert!(matches!(check(&h, mtp), Err(ChainError::TimestampTooFarFuture{..})));
        // Genesis (height == 0) is exempt from the future-time check.
        assert!(Blockchain::check_header(&h, 0, h.prev_block_hash, h.bits, 0, now).is_ok());
    }

    #[test]
    fn block_validation_rejects_mutated_merkle_root_and_bip30_duplicate_coinbase() {
        let net = Network::Regtest;
        let w = Wallet::generate(None, AddressType::Segwit, net);
        let (mut chain, _) = Blockchain::init_genesis(&w.address, net).unwrap();
        let tip = chain.tip().unwrap().clone();
        let bits = chain.next_bits();
        let min_ts = Blockchain::median_time_past(&chain.blocks) + 1;

        // Mutated Merkle tree: duplicate coinbase tx -> same root as 1-tx block, must be rejected.
        let cb = Transaction::new_coinbase(&w.address, block_subsidy(1, net.params().halving_interval), 1, "m", None, net).unwrap();
        let mut mutated_block = Block::new(1, tip.hash(), vec![cb.clone(), cb], bits, min_ts);
        mutated_block.mine().unwrap();
        assert!(matches!(
            chain.append_block(mutated_block),
            Err(ChainError::InvalidMerkleRoot(1))
        ));

        // BIP34: reusing genesis coinbase (height 0) at height 1 must be rejected.
        let dup_cb = chain.blocks[0].transactions[0].clone();
        let mut bip34_block = Block::new(1, tip.hash(), vec![dup_cb], bits, min_ts);
        bip34_block.mine().unwrap();
        assert!(matches!(
            chain.append_block(bip34_block),
            Err(ChainError::InvalidCoinbase { height: 1, .. })
        ));

        // BIP30: a BIP34-valid height-1 coinbase whose outpoint already exists unspent must be rejected.
        let cb_h1 = Transaction::new_coinbase(
            &w.address,
            block_subsidy(1, net.params().halving_interval),
            1,
            "bip30",
            None,
            net,
        )
        .unwrap();
        chain.utxo_set.apply_transaction(&cb_h1, 0).unwrap();
        let before_invalid_append = chain.utxo_set.clone();
        let mut bip30_block = Block::new(1, tip.hash(), vec![cb_h1], bits, min_ts);
        bip30_block.mine().unwrap();
        assert!(matches!(
            chain.append_block(bip30_block),
            Err(ChainError::Utxo(UtxoError::DuplicateOutPoint(_, 0)))
        ));
        assert_eq!(chain.utxo_set, before_invalid_append);
    }

    #[test]
    fn mined_append_replay_headers_and_reorg_have_identical_state() {
        let net = Network::Regtest;
        let wallet = Wallet::generate(None, AddressType::Segwit, net);
        let mut chain = Blockchain::init_canonical_genesis(net);
        let mut rival = chain.clone();
        let mut headers = HeaderChain::canonical(net);
        headers.push(&chain.blocks[0].header, current_unix_timestamp()).unwrap();
        for height in 1..=12 {
            let expected = chain.next_bits();
            let (block, _) = if height % 2 == 0 { chain.mine_block_parallel(&wallet.address, 2) }
                else { chain.mine_block(&wallet.address) }.unwrap();
            assert_eq!(block.header.bits, expected);
            headers.push(&block.header, current_unix_timestamp()).unwrap();
            let replay = Blockchain::from_parts(net, chain.blocks.clone(), vec![]).unwrap();
            assert_eq!(headers.work, chain.total_chainwork());
            assert_eq!(replay.utxo_set.utxos, chain.utxo_set.utxos);
            assert_eq!(replay.next_bits(), chain.next_bits());
        }
        let other = Wallet::generate(None, AddressType::Legacy, net);
        rival.mine_block(&other.address).unwrap();
        rival.replace_chain(chain.blocks.clone()).unwrap();
        assert_eq!(rival.next_bits(), chain.next_bits());
        assert_eq!(rival.utxo_set.utxos, chain.utxo_set.utxos);
        assert!(rival.replace_chain(chain.blocks).is_err());
    }

    #[test]
    fn block_hash_index_matches_after_append_replace_and_trusted_parts() {
        let net = Network::Regtest;
        let alice = Wallet::generate(None, AddressType::Segwit, net);
        let bob = Wallet::generate(None, AddressType::Legacy, net);

        let mut chain = Blockchain::init_canonical_genesis(net);
        let genesis_hash = chain.blocks[0].hash();
        assert_eq!(chain.height_by_hash(&genesis_hash), Some(0));
        assert_eq!(chain.block_by_hash(&genesis_hash).unwrap().height, 0);
        assert_eq!(chain.height_by_hash(&[0xaa; 32]), None);
        assert!(chain.block_by_hash(&[0xaa; 32]).is_none());

        let mut rival = chain.clone();
        let (orphan_block, _) = rival.mine_block(&bob.address).unwrap();
        let orphan_hash = orphan_block.hash();
        assert_eq!(rival.height_by_hash(&orphan_hash), Some(1));
        assert_eq!(rival.block_by_hash(&orphan_hash).unwrap().hash(), orphan_hash);

        // Append 4 blocks to main chain and verify O(1) hash index on every block.
        let mut hashes = vec![genesis_hash];
        for h in 1..=4 {
            let (blk, _) = chain.mine_block(&alice.address).unwrap();
            let bh = blk.hash();
            hashes.push(bh);
            assert_eq!(chain.height_by_hash(&bh), Some(h));
            assert_eq!(chain.block_by_hash(&bh).unwrap().height, h as u64);
        }

        // Reorg rival onto the longer chain: orphan hash must vanish, new hashes must resolve.
        assert!(rival.replace_chain(chain.blocks.clone()).unwrap());
        assert_eq!(rival.height_by_hash(&orphan_hash), None);
        assert!(rival.block_by_hash(&orphan_hash).is_none());
        for (h, bh) in hashes.iter().enumerate() {
            assert_eq!(rival.height_by_hash(bh), Some(h));
            assert_eq!(rival.block_by_hash(bh).unwrap().height, h as u64);
        }

        // from_trusted_parts rebuilds hash index and enforces non-empty + canonical genesis checks.
        let trusted = Blockchain::from_trusted_parts(
            net,
            chain.blocks.clone(),
            chain.utxo_set.clone(),
            Mempool::new(),
        )
        .unwrap();
        for (h, bh) in hashes.iter().enumerate() {
            assert_eq!(trusted.height_by_hash(bh), Some(h));
            assert_eq!(trusted.block_by_hash(bh).unwrap().hash(), *bh);
        }
        assert!(matches!(
            Blockchain::from_trusted_parts(net, vec![], UtxoSet::new(), Mempool::new()),
            Err(ChainError::EmptyChain)
        ));
        assert!(matches!(
            Blockchain::from_trusted_parts(
                Network::Mainnet,
                chain.blocks.clone(),
                UtxoSet::new(),
                Mempool::new(),
            ),
            Err(ChainError::GenesisMismatch)
        ));
    }

    #[test]
    fn emission_with_max_timestamp_prefix_matches_brute_force_across_non_monotone_timestamps() {
        let net = Network::Regtest;
        let window = net.params().daily_window_secs;
        let base_bits = net.params().initial_bits;

        // Build a synthetic non-monotone timestamp history with regressions, plateaus,
        // exact boundary hits (ref_ts - window), upper outliers (> ref_ts), and multi-day jumps.
        let mut history = vec![1_700_000_000u64];
        let mut prefix = vec![history[0]];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for h in 1..750usize {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let ts = match h % 17 {
                // Deliberate backward dip far below running max
                0 => prefix[h - 1].saturating_sub(window / 2 + (seed % 5000)),
                // Deliberate large forward jump (ages out old blocks)
                5 => prefix[h - 1] + window + 1000 + (seed % 10_000),
                // Exact boundary hit relative to previous max
                11 => prefix[h - 1].saturating_sub(window),
                // Small jitter (both negative and positive) around linear trend
                _ => {
                    let trend = 1_700_000_000u64 + (h as u64) * 3_500;
                    let jitter = (seed % 40_000) as i64 - 20_000;
                    trend.saturating_add_signed(jitter)
                }
            };
            history.push(ts);
            prefix.push(prefix[h - 1].max(ts));

            let brute = Blockchain::emission_with_prefix(
                history.len(),
                |i| history[i],
                None,
                net,
                base_bits,
            );
            let fast = Blockchain::emission_with_prefix(
                history.len(),
                |i| history[i],
                Some(&prefix),
                net,
                base_bits,
            );
            assert_eq!(fast, brute, "mismatch at height {h}");
        }
    }
}
