// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Pruning-safe compact block filters for light clients.
//!
//! The encoding follows the BIP-158 Golomb-coded-set construction while using
//! Atho's SHA3-384 domains and 48-byte block hashes. Filters contain every
//! output lock and every spent input lock visible in a valid Atho block. A
//! positive match is only a hint to fetch and verify the block; false positives
//! are possible and false negatives are forbidden for canonical lock bytes.

use atho_core::block::Block;
use sha3::{Digest, Sha3_384};
use siphasher::sip::SipHasher24;
use std::collections::BTreeSet;
use std::hash::Hasher;

pub const BASIC_FILTER_P: u8 = 19;
pub const BASIC_FILTER_M: u64 = 784_931;
pub const BASIC_FILTER_TYPE: &str = "atho-gcs-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlockFilter {
    pub bytes: Vec<u8>,
    pub hash: [u8; 48],
    pub header: [u8; 48],
    pub element_count: u64,
}

pub fn build_basic_filter(block: &Block, previous_filter_header: [u8; 48]) -> CompactBlockFilter {
    let mut elements = BTreeSet::new();
    for transaction in &block.transactions {
        for output in &transaction.outputs {
            if !output.locking_script.is_empty() {
                elements.insert(output.locking_script.clone());
            }
        }
        for input in &transaction.inputs {
            if !input.unlocking_script.is_empty() {
                elements.insert(input.unlocking_script.clone());
            }
        }
    }

    let block_hash = block.header.block_hash();
    let key0 = u64::from_le_bytes(block_hash[..8].try_into().expect("eight-byte key"));
    let key1 = u64::from_le_bytes(block_hash[8..16].try_into().expect("eight-byte key"));
    let element_count = elements.len() as u64;
    let range = element_count.saturating_mul(BASIC_FILTER_M);
    let mut mapped = elements
        .iter()
        .map(|element| map_to_range(siphash(key0, key1, element), range))
        .collect::<Vec<_>>();
    mapped.sort_unstable();

    let mut bytes = encode_compact_size(element_count);
    let mut writer = BitWriter::default();
    let mut previous = 0_u64;
    for value in mapped {
        let delta = value.saturating_sub(previous);
        previous = value;
        writer.write_unary(delta >> BASIC_FILTER_P);
        writer.write_bits(delta & ((1_u64 << BASIC_FILTER_P) - 1), BASIC_FILTER_P);
    }
    bytes.extend_from_slice(&writer.finish());

    let hash = filter_hash(&bytes);
    let header = filter_header(hash, previous_filter_header);
    CompactBlockFilter {
        bytes,
        hash,
        header,
        element_count,
    }
}

fn siphash(key0: u64, key1: u64, bytes: &[u8]) -> u64 {
    let mut hasher = SipHasher24::new_with_keys(key0, key1);
    hasher.write(bytes);
    hasher.finish()
}

fn map_to_range(hash: u64, range: u64) -> u64 {
    if range == 0 {
        return 0;
    }
    ((hash as u128 * range as u128) >> 64) as u64
}

fn filter_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(b"ATHO_COMPACT_FILTER_V1");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

fn filter_header(hash: [u8; 48], previous: [u8; 48]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(b"ATHO_COMPACT_FILTER_HEADER_V1");
    hasher.update(hash);
    hasher.update(previous);
    hasher.finalize().into()
}

fn encode_compact_size(value: u64) -> Vec<u8> {
    match value {
        0..=0xfc => vec![value as u8],
        0xfd..=0xffff => {
            let mut out = vec![0xfd];
            out.extend_from_slice(&(value as u16).to_le_bytes());
            out
        }
        0x1_0000..=0xffff_ffff => {
            let mut out = vec![0xfe];
            out.extend_from_slice(&(value as u32).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0xff];
            out.extend_from_slice(&value.to_le_bytes());
            out
        }
    }
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn write_bit(&mut self, bit: bool) {
        if bit {
            self.current |= 1 << (7 - self.used);
        }
        self.used += 1;
        if self.used == 8 {
            self.bytes.push(self.current);
            self.current = 0;
            self.used = 0;
        }
    }

    fn write_unary(&mut self, quotient: u64) {
        for _ in 0..quotient {
            self.write_bit(true);
        }
        self.write_bit(false);
    }

    fn write_bits(&mut self, value: u64, count: u8) {
        for shift in (0..count).rev() {
            self.write_bit(((value >> shift) & 1) != 0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used != 0 {
            self.bytes.push(self.current);
        }
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::block::{Block, BlockHeader};
    use atho_core::consensus::pow;
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput};

    fn fixture_block() -> Block {
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: vec![0x11; 32],
            }],
            outputs: vec![
                TxOutput {
                    value_atoms: 10,
                    locking_script: vec![0x22; 32],
                },
                TxOutput {
                    value_atoms: 20,
                    locking_script: vec![0x22; 32],
                },
            ],
            lock_time: 0,
            witness: Vec::new(),
        };
        Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Regnet,
                height: 1,
                previous_block_hash: [3; 48],
                merkle_root: [4; 48],
                witness_root: [5; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                nonce: 9,
            },
            vec![transaction],
        )
    }

    #[test]
    fn filter_is_deterministic_deduplicated_and_header_chained() {
        let block = fixture_block();
        let first = build_basic_filter(&block, [0; 48]);
        let repeated = build_basic_filter(&block, [0; 48]);
        let chained = build_basic_filter(&block, [9; 48]);
        assert_eq!(first, repeated);
        assert_eq!(first.element_count, 2);
        assert_ne!(first.bytes, Vec::<u8>::new());
        assert_eq!(first.hash, chained.hash);
        assert_ne!(first.header, chained.header);
    }
}
