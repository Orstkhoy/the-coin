//! Full Bitcoin Core-style Consensus Engine:
//! - 256-bit compact `nBits` difficulty retargeting (clamped 4x)
//! - Cumulative Proof-of-Work chainwork fork selection
//! - Median-Time-Past (BIP113) & future drift validation
//! - BIP141 block weight limit & witness commitment
//! - Coinbase maturity enforcement
//! - SPV Merkle inclusion proofs & clean chain reorg handling

use serde::Serialize;
use std::collections::HashSet;
use thiserror::Error;

use crate::block::{current_unix_timestamp, Block, BlockHeader};
use crate::constants::{
    block_subsidy, daily_ceiling_units, total_mined_supply, Network, GENESIS_MESSAGE,
    MAX_BLOCK_WEIGHT, MAX_FUTURE_BLOCK_TIME_SECS, MEDIAN_TIME_SPAN,
};
use crate::crypto::Hash256;
use crate::difficulty::{
    bits_to_target, calculate_next_bits, hash_meets_target, target_to_bits, U256,
};
use crate::genesis::canonical_genesis_block;
use crate::mempool::{Mempool, MempoolError};
use crate::merkle::{build_merkle_proof, compute_witness_commitment, MerkleProof};
use crate::transaction::{Transaction, TxError};
use crate::utxo::UtxoSet;
use crate::wallet::Wallet;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("mempool error: {0}")]
    Mempool(#[from] MempoolError),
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
    #[error("invalid Merkle root at height {0}")]
    InvalidMerkleRoot(u64),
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

/// Consensus-enforced 24-hour global emission ceiling & 10x difficulty throttle snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EmissionThrottleStatus {
    /// All-time COIN issued across blocks `1..=tip` (base units).
    pub total_mined_units: u64,
    /// Rolling 24-hour COIN mined in blocks within `daily_window_secs` of the tip (base units).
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
    /// Approximate seconds until the oldest block in the 24-hour window ages out (`0` if unthrottled).
    pub cooldown_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Blockchain {
    pub network: Network,
    pub blocks: Vec<Block>,
    pub utxo_set: UtxoSet,
    pub mempool: Mempool,
}

impl Blockchain {
    /// Initialize a public fair-launch blockchain with the canonical hardcoded Genesis Block for `network`.
    pub fn init_canonical_genesis(network: Network) -> Self {
        let genesis = canonical_genesis_block(network);
        let mut utxo_set = UtxoSet::new();
        for tx in &genesis.transactions {
            utxo_set.apply_transaction(tx, 0);
        }
        Self {
            network,
            blocks: vec![genesis],
            utxo_set,
            mempool: Mempool::new(),
        }
    }

    /// Initialize a custom local blockchain by mining a Genesis block rewarding `miner_address`.
    pub fn init_genesis(miner_address: &str, network: Network) -> Result<(Self, u64), ChainError> {
        let params = network.params();
        let subsidy = block_subsidy(0, params.halving_interval);
        let coinbase =
            Transaction::new_coinbase(miner_address, subsidy, 0, GENESIS_MESSAGE, None, network)?;
        let mut genesis = Block::new(0, [0u8; 32], vec![coinbase], params.genesis_bits, 0);
        let (_, attempts) = genesis.mine();

        let mut utxo_set = UtxoSet::new();
        for tx in &genesis.transactions {
            utxo_set.apply_transaction(tx, 0);
        }

        Ok((
            Self {
                network,
                blocks: vec![genesis],
                utxo_set,
                mempool: Mempool::new(),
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
        let mut chain = Self {
            network,
            blocks,
            utxo_set,
            mempool: Mempool::new(),
        };
        chain.requeue_mempool_txs(pending_txs);
        Ok(chain)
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
        let mut times: Vec<u64> = blocks[start..].iter().map(|b| b.header.timestamp).collect();
        times.sort_unstable();
        times[times.len() / 2]
    }

    /// Calculate the required compact target `nBits` for the next block (including 24h ceiling throttle).
    pub fn next_bits(&self) -> u32 {
        Self::expected_bits_for_slice(&self.blocks, self.network)
    }

    /// Snapshot of the consensus-enforced 24-hour emission ceiling & 10x throttle for the next block.
    pub fn emission_status(&self) -> EmissionThrottleStatus {
        Self::emission_status_for_slice(&self.blocks, self.network)
    }

    /// Compute the unthrottled base `nBits` by walking completed retarget epochs from `params.initial_bits`.
    /// This guarantees that temporary 10x 24h-ceiling surges never compound into subsequent epochs.
    fn base_bits_for_slice(blocks: &[Block], network: Network) -> u32 {
        let params = network.params();
        if blocks.is_empty() {
            return params.genesis_bits;
        }
        let next_height = blocks.last().unwrap().height + 1;
        let interval = params.retarget_interval.max(1);

        let mut base_bits = params.initial_bits;
        let mut boundary = interval;
        while boundary <= next_height {
            let end_idx = (boundary - 1) as usize;
            let start_idx = if boundary == interval {
                1usize.min(end_idx)
            } else {
                (boundary - interval - 1) as usize
            };
            if end_idx < blocks.len() && start_idx < blocks.len() {
                let span_blocks = (end_idx - start_idx).max(1) as u64;
                let expected_secs = params.target_block_time_secs.saturating_mul(span_blocks);
                let actual_secs = blocks[end_idx]
                    .header
                    .timestamp
                    .saturating_sub(blocks[start_idx].header.timestamp);
                base_bits = calculate_next_bits(
                    base_bits,
                    actual_secs,
                    expected_secs,
                    params.pow_limit_bits,
                );
            }
            boundary = boundary.saturating_add(interval);
        }
        base_bits
    }

    /// Deterministic consensus evaluation of the rolling 24-hour emission ceiling & 10x difficulty surge.
    pub fn emission_status_for_slice(blocks: &[Block], network: Network) -> EmissionThrottleStatus {
        let params = network.params();
        let base_bits = Self::base_bits_for_slice(blocks, network);
        let Some(last) = blocks.last() else {
            let ceiling = daily_ceiling_units(0, &params);
            return EmissionThrottleStatus {
                total_mined_units: 0,
                mined_24h_units: 0,
                ceiling_24h_units: ceiling,
                throttled: false,
                throttle_factor: 1,
                base_bits,
                effective_bits: base_bits,
                blocks_in_24h: 0,
                cooldown_secs: 0,
            };
        };

        let total_mined_units = total_mined_supply(last.height, params.halving_interval);
        let ceiling_24h_units = daily_ceiling_units(total_mined_units, &params);

        let ref_ts = last.header.timestamp;
        let window = params.daily_window_secs;
        let scan_margin = window.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        let mut mined_24h_units = 0u64;
        let mut blocks_in_24h = 0usize;
        let mut oldest_ts_in_window: Option<u64> = None;

        for b in blocks.iter().rev() {
            if b.height == 0 {
                break;
            }
            if b.header.timestamp.saturating_add(window) > ref_ts {
                mined_24h_units = mined_24h_units
                    .saturating_add(block_subsidy(b.height, params.halving_interval));
                blocks_in_24h += 1;
                oldest_ts_in_window = Some(match oldest_ts_in_window {
                    Some(cur) => cur.min(b.header.timestamp),
                    None => b.header.timestamp,
                });
            } else if b.header.timestamp.saturating_add(scan_margin) < ref_ts {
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

    fn expected_bits_for_slice(blocks: &[Block], network: Network) -> u32 {
        Self::emission_status_for_slice(blocks, network).effective_bits
    }

    /// Validate and insert a transaction into the smart mempool (with RBF + CPFP support).
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<(u64, Vec<Hash256>), ChainError> {
        let next_height = self.height() + 1;
        Ok(self
            .mempool
            .add_transaction(tx, &self.utxo_set, next_height, self.network)?)
    }

    /// Re-insert a batch of transactions in multi-pass topological order so unconfirmed CPFP
    /// parent->child chains are preserved regardless of storage/iteration order.
    fn requeue_mempool_txs(&mut self, mut pending: Vec<Transaction>) {
        loop {
            let mut progress = false;
            let mut deferred = Vec::new();
            for tx in pending {
                match self.add_to_mempool(tx.clone()) {
                    Ok(_) => progress = true,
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
        let (_, attempts) = block.mine();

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
                            *winner.lock().unwrap() = Some(hdr);
                        }
                        break;
                    }
                    hdr.nonce = hdr.nonce.wrapping_add(stride);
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
            .unwrap()
            .take()
            .ok_or(ChainError::InvalidPow(height))?;
        let attempts = total_hashes.load(std::sync::atomic::Ordering::Relaxed);
        self.append_block(template.clone())?;
        Ok((template, attempts))
    }

    /// Validate and append a newly mined or received block onto the chain tip.
    pub fn append_block(&mut self, block: Block) -> Result<(), ChainError> {
        let expected_height = if self.blocks.is_empty() {
            0
        } else {
            self.blocks.last().unwrap().height + 1
        };
        let expected_prev = self.blocks.last().map(Block::hash).unwrap_or([0u8; 32]);
        let expected_bits = Self::expected_bits_for_slice(&self.blocks, self.network);
        let mtp = Self::median_time_past(&self.blocks);

        let mut next_utxos = self.utxo_set.clone();
        Self::validate_and_apply_block(
            &block,
            expected_height,
            expected_prev,
            expected_bits,
            mtp,
            self.network,
            &mut next_utxos,
        )?;

        let confirmed_ids: HashSet<Hash256> =
            block.transactions.iter().map(Transaction::txid).collect();
        self.utxo_set = next_utxos;
        self.blocks.push(block);
        self.mempool.prune_after_block(
            &confirmed_ids,
            &self.utxo_set,
            self.height() + 1,
            self.network,
        );
        Ok(())
    }

    /// Perform full cryptographic verification of the entire blockchain from genesis to tip.
    pub fn verify_chain(&self) -> Result<(), ChainError> {
        Self::verify_blocks(&self.blocks, self.network).map(|_| ())
    }

    /// Nakamoto consensus reorg: adopt `candidate_blocks` iff it is completely valid AND has
    /// strictly greater cumulative Proof-of-Work (`total_chainwork`). Re-queues displaced txs into mempool.
    pub fn replace_chain(&mut self, candidate_blocks: Vec<Block>) -> Result<bool, ChainError> {
        let candidate_work = Self::chainwork_of(&candidate_blocks);
        if candidate_work <= self.total_chainwork() {
            return Err(ChainError::InsufficientChainwork);
        }
        let new_utxos = Self::verify_blocks(&candidate_blocks, self.network)?;

        // Collect non-coinbase transactions from disconnected blocks so they can be re-queued.
        let new_txids: HashSet<Hash256> = candidate_blocks
            .iter()
            .flat_map(|b| b.transactions.iter().map(Transaction::txid))
            .collect();
        let mut displaced_txs: Vec<Transaction> = self
            .blocks
            .iter()
            .flat_map(|b| b.transactions.iter().skip(1))
            .filter(|tx| !new_txids.contains(&tx.txid()))
            .cloned()
            .collect();
        displaced_txs.extend(self.mempool.transactions());

        self.blocks = candidate_blocks;
        self.utxo_set = new_utxos;
        self.mempool = Mempool::new();
        self.requeue_mempool_txs(displaced_txs);
        Ok(true)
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
        let mut prev_hash = [0u8; 32];

        for (idx, block) in blocks.iter().enumerate() {
            let expected_bits = if idx == 0 {
                network.params().genesis_bits
            } else {
                Self::expected_bits_for_slice(&blocks[..idx], network)
            };
            let mtp = if idx == 0 {
                0
            } else {
                Self::median_time_past(&blocks[..idx])
            };
            Self::validate_and_apply_block(
                block,
                idx as u64,
                prev_hash,
                expected_bits,
                mtp,
                network,
                &mut utxo_set,
            )?;
            prev_hash = block.hash();
        }
        Ok(utxo_set)
    }

    fn validate_and_apply_block(
        block: &Block,
        expected_height: u64,
        expected_prev_hash: Hash256,
        expected_bits: u32,
        mtp: u64,
        network: Network,
        utxo_set: &mut UtxoSet,
    ) -> Result<(), ChainError> {
        if block.height != expected_height {
            return Err(ChainError::InvalidHeight {
                got: block.height,
                expected: expected_height,
            });
        }
        if block.header.prev_block_hash != expected_prev_hash {
            return Err(ChainError::InvalidPrevHash(block.height));
        }
        if block.header.bits != expected_bits {
            return Err(ChainError::InvalidBits {
                height: block.height,
                got: block.header.bits,
                expected: expected_bits,
            });
        }
        if block.height > 0 && block.header.timestamp <= mtp {
            return Err(ChainError::TimestampBelowMtp {
                height: block.height,
                got: block.header.timestamp,
                mtp,
            });
        }
        let max_future = current_unix_timestamp().saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if block.header.timestamp > max_future {
            return Err(ChainError::TimestampTooFarFuture {
                height: block.height,
                got: block.header.timestamp,
            });
        }
        if !block.header.has_valid_pow() {
            return Err(ChainError::InvalidPow(block.height));
        }
        if block.weight() > MAX_BLOCK_WEIGHT {
            return Err(ChainError::BlockTooHeavy(block.height));
        }
        if !block.has_valid_merkle_root() {
            return Err(ChainError::InvalidMerkleRoot(block.height));
        }
        if !block.has_valid_witness_commitment() {
            return Err(ChainError::InvalidWitnessCommitment(block.height));
        }
        if block.transactions.is_empty() {
            return Err(ChainError::EmptyBlock(block.height));
        }
        if !block.transactions[0].is_coinbase() {
            return Err(ChainError::MissingCoinbase(block.height));
        }

        let mut total_fees: u64 = 0;
        for tx in &block.transactions[1..] {
            if tx.is_coinbase() {
                return Err(ChainError::ExtraCoinbase(block.height));
            }
            let fee = utxo_set.validate_transaction(tx, block.height, network)?;
            total_fees = total_fees.saturating_add(fee);
            utxo_set.apply_transaction(tx, block.height);
        }

        let coinbase = &block.transactions[0];
        if coinbase.outputs.is_empty() {
            return Err(ChainError::Tx(TxError::EmptyOutputs));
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

        utxo_set.apply_transaction(coinbase, block.height);
        Ok(())
    }
}
