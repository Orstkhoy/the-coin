//! Incremental header consensus shared by peer selection and the mobile SPV verifier.
use crate::{
    block::BlockHeader,
    blockchain::{median_timestamp, Blockchain, ChainError},
    constants::{Network, MEDIAN_TIME_SPAN},
    crypto::Hash256,
    difficulty::U256,
    genesis::canonical_genesis_block,
};

pub struct HeaderChain {
    network: Network,
    genesis: Hash256,
    timestamps: Vec<u64>,
    max_timestamp_prefix: Vec<u64>,
    base: u32,
    pub tip: Hash256,
    pub work: U256,
}

impl HeaderChain {
    pub fn canonical(network: Network) -> Self {
        Self::new(network, canonical_genesis_block(network).hash())
    }

    pub(crate) fn new(network: Network, genesis: Hash256) -> Self {
        Self {
            network,
            genesis,
            timestamps: Vec::new(),
            max_timestamp_prefix: Vec::new(),
            tip: [0; 32],
            base: network.params().initial_bits,
            work: U256::ZERO,
        }
    }

    pub fn count(&self) -> usize {
        self.timestamps.len()
    }

    pub fn push(&mut self, header: &BlockHeader, now: u64) -> Result<(), ChainError> {
        let n = self.count();
        if n == 0 && header.hash() != self.genesis {
            return Err(ChainError::GenesisMismatch);
        }
        let mut base = self.base;
        let expected = Blockchain::incremental_bits_with_prefix(
            n,
            &|i| self.timestamps[i],
            Some(&self.max_timestamp_prefix),
            self.network,
            &mut base,
        );
        let mtp = median_timestamp(
            self.timestamps[n.saturating_sub(MEDIAN_TIME_SPAN)..]
                .iter()
                .copied(),
        );
        Blockchain::check_header(header, n as u64, self.tip, expected, mtp, now)?;
        let prev_max = self.max_timestamp_prefix.last().copied().unwrap_or(0);
        self.timestamps.push(header.timestamp);
        self.max_timestamp_prefix.push(prev_max.max(header.timestamp));
        self.base = base;
        self.tip = header.hash();
        self.work = self.work.saturating_add(header.work());
        Ok(())
    }
}
