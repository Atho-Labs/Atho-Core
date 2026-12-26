// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Reference CPU nonce-search implementation.
use crate::dev;
use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::pow;
use rayon::prelude::*;
use sha3::{Digest, Sha3_384};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

const COOPERATIVE_YIELD_HASHES: u32 = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiningInterrupted;

#[derive(Debug)]
pub struct Miner {
    pub cores: u32,
    pool: OnceLock<rayon::ThreadPool>,
}

fn hash_header_prefix_with_nonce(prefix_hasher: &Sha3_384, nonce: u64) -> [u8; 48] {
    let mut hasher = prefix_hasher.clone();
    hasher.update(nonce.to_le_bytes());
    hasher.finalize().into()
}

impl Default for Miner {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Miner {
    pub fn new(cores: u32) -> Self {
        Self {
            cores,
            pool: OnceLock::new(),
        }
    }

    fn worker_pool(&self, worker_count: usize) -> Result<&rayon::ThreadPool, MiningInterrupted> {
        if self.pool.get().is_none() {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(worker_count)
                .build()
                .map_err(|err| {
                    let _ = dev::append_log(
                        "miner",
                        &format!(
                            "rayon worker pool unavailable cores={} error={err}",
                            worker_count
                        ),
                    );
                    MiningInterrupted
                })?;
            let _ = self.pool.set(pool);
        }
        self.pool.get().ok_or(MiningInterrupted)
    }

    fn mine_nonce(
        &self,
        mut header: BlockHeader,
        stop_requested: Arc<AtomicBool>,
    ) -> Result<BlockHeader, MiningInterrupted> {
        let prefix = header.canonical_bytes_without_nonce();
        let mut prefix_hasher = Sha3_384::new();
        prefix_hasher.update(&prefix);
        let target = header.difficulty_target_or_bits;
        let worker_count = (self.cores as usize).max(1);
        let pool = self.worker_pool(worker_count)?;
        let found = Arc::new(AtomicBool::new(false));
        let nonce = Arc::new(AtomicU64::new(0));
        let worker_stop = Arc::clone(&stop_requested);
        pool.install(|| {
            (0..worker_count).into_par_iter().for_each(|worker_index| {
                let mut candidate = worker_index as u64;
                let mut hashes_since_yield = 0u32;
                while !found.load(Ordering::Relaxed) && !worker_stop.load(Ordering::Relaxed) {
                    let candidate_hash = hash_header_prefix_with_nonce(&prefix_hasher, candidate);
                    if pow::meets_target(&candidate_hash, &target) {
                        if found
                            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
                            .is_ok()
                        {
                            nonce.store(candidate, Ordering::Release);
                        }
                        break;
                    }
                    candidate = candidate.wrapping_add(worker_count as u64);
                    hashes_since_yield = hashes_since_yield.saturating_add(1);
                    if hashes_since_yield >= COOPERATIVE_YIELD_HASHES {
                        hashes_since_yield = 0;
                        std::thread::yield_now();
                    }
                }
            });
        });
        if stop_requested.load(Ordering::Acquire) && !found.load(Ordering::Acquire) {
            return Err(MiningInterrupted);
        }
        header.nonce = nonce.load(Ordering::Acquire);
        Ok(header)
    }

    pub fn solve_block(&self, block: Block) -> Block {
        let stop_requested = Arc::new(AtomicBool::new(false));
        self.solve_block_with_cancel(block, stop_requested)
            .expect("mining should not be cancelled in non-cancellable path")
    }

    pub fn solve_block_with_cancel(
        &self,
        mut block: Block,
        stop_requested: Arc<AtomicBool>,
    ) -> Result<Block, MiningInterrupted> {
        if dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "miner",
                &format!(
                    "mining block height={} cores={} txs={}",
                    block.header.height,
                    self.cores,
                    block.transactions.len()
                ),
            );
        }
        let header = self.mine_nonce(block.header.clone(), stop_requested);
        block.header = header?;
        if dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "miner",
                &format!(
                    "mined block hash={} height={}",
                    hex::encode(block.header.block_hash()),
                    block.header.height
                ),
            );
        }
        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::crypto::hash::sha3_384;

    #[test]
    fn cloned_prefix_hash_matches_canonical_header_hash() {
        let mut header = Block::default().header;
        let prefix = header.canonical_bytes_without_nonce();
        let mut prefix_hasher = Sha3_384::new();
        prefix_hasher.update(prefix);

        for nonce in [0, 1, 255, 256, u32::MAX as u64, u64::MAX] {
            header.nonce = nonce;
            assert_eq!(
                hash_header_prefix_with_nonce(&prefix_hasher, nonce),
                header.block_hash()
            );
            assert_eq!(
                hash_header_prefix_with_nonce(&prefix_hasher, nonce),
                sha3_384(&header.canonical_bytes())
            );
        }
    }

    #[test]
    fn worker_pool_is_reused_between_blocks() {
        let miner = Miner::new(1);
        let first = miner.worker_pool(1).expect("first worker pool") as *const _;
        let second = miner.worker_pool(1).expect("reused worker pool") as *const _;
        assert_eq!(first, second);
    }
}
