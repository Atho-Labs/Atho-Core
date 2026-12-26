// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Canonical Atho block and block-header encoding.
//!
//! This module defines the consensus-visible block container, the exact header
//! byte layout used for hashing, and the Merkle/witness commitment trees used
//! during block validation.
//!
//! CONSENSUS: Header hashing and transaction commitment construction must remain
//! byte-for-byte deterministic across all nodes.
use crate::constants::{FOUNDERS_HASH_SHA3_384, FOUNDERS_HASH_SHA3_512};
use crate::crypto::hash::sha3_384;
use crate::encoding::{
    compact_size_len, vsize_from_weight, weight_from_base_and_total, write_compact_size,
};
use crate::transaction::{Transaction, TxWitness};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Exact number of consensus-encoded block-header bytes before the nonce.
///
/// GPU and CPU miners must use this value rather than duplicating the layout.
pub const BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE: usize =
    2 + 1 + 8 + 48 + 48 + 48 + 48 + 64 + 8 + 48;
/// Exact number of consensus-encoded block-header bytes including the nonce.
pub const BLOCK_HEADER_CANONICAL_SIZE: usize = BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE + 8;

/// Canonical Atho block header.
///
/// The header contains the minimal data needed to identify a block, validate
/// its proof of work, and bind the block body through Merkle and witness roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u16,
    pub network_id: crate::network::Network,
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub merkle_root: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub witness_root: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub founders_hash_sha3_384: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub founders_hash_sha3_512: [u8; 64],
    pub timestamp: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub difficulty_target_or_bits: [u8; 48],
    pub nonce: u64,
}

/// Full Atho block payload as stored and relayed by full nodes.
///
/// The header is the consensus commitment. Transactions are the canonical block
/// body, while `witnesses` is a convenience cache reconstructed from the
/// transaction witness payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    #[serde(skip, default)]
    pub witnesses: BTreeMap<[u8; 48], TxWitness>,
    pub fees_total_atoms: u64,
    pub fees_miner_atoms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSizeMetrics {
    pub base_size_bytes: usize,
    pub raw_size_bytes: usize,
    pub weight_bytes: usize,
    pub vsize_bytes: usize,
}

/// Result of building one consensus commitment tree.
///
/// `mutated` is set when two real siblings at any tree level are equal, while
/// `duplicate_leaves` detects repeated identities regardless of position. Odd
/// leaves are still duplicated exactly as consensus requires, but that
/// synthetic duplicate does not set either flag. This preserves every
/// historical root while allowing callers to reject commitment aliases safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleComputation {
    pub root: [u8; 48],
    pub mutated: bool,
    pub duplicate_leaves: bool,
}

impl Default for Block {
    fn default() -> Self {
        Self {
            header: BlockHeader {
                version: 0,
                network_id: crate::network::Network::Mainnet,
                height: 0,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: FOUNDERS_HASH_SHA3_384,
                founders_hash_sha3_512: FOUNDERS_HASH_SHA3_512,
                timestamp: 0,
                difficulty_target_or_bits: [0; 48],
                nonce: 0,
            },
            transactions: Vec::new(),
            witnesses: BTreeMap::new(),
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
        }
    }
}

impl BlockHeader {
    /// Returns the number of canonical header bytes before the nonce field.
    pub fn canonical_size_bytes_without_nonce(&self) -> usize {
        BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE
    }

    /// Returns the exact canonical header size used for PoW hashing.
    pub fn canonical_size_bytes(&self) -> usize {
        BLOCK_HEADER_CANONICAL_SIZE
    }

    pub const fn consensus_founders_hash_sha3_384() -> [u8; 48] {
        FOUNDERS_HASH_SHA3_384
    }

    pub const fn consensus_founders_hash_sha3_512() -> [u8; 64] {
        FOUNDERS_HASH_SHA3_512
    }

    pub fn has_consensus_founders_hashes(&self) -> bool {
        self.founders_hash_sha3_384 == Self::consensus_founders_hash_sha3_384()
            && self.founders_hash_sha3_512 == Self::consensus_founders_hash_sha3_512()
    }

    /// Serializes the header fields that are stable while miners search nonce space.
    pub fn canonical_bytes_without_nonce(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.canonical_size_bytes_without_nonce());
        self.write_canonical_bytes_without_nonce(&mut out);
        out
    }

    /// Appends canonical header fields before the nonce to an existing buffer.
    pub fn write_canonical_bytes_without_nonce(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.network_id.consensus_id());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.previous_block_hash);
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&self.witness_root);
        out.extend_from_slice(&self.founders_hash_sha3_384);
        out.extend_from_slice(&self.founders_hash_sha3_512);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.difficulty_target_or_bits);
    }

    /// Serializes the full canonical header in consensus order.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.canonical_size_bytes());
        self.write_canonical_bytes(&mut out);
        out
    }

    /// Appends the exact canonical header encoding to an existing buffer.
    pub fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        self.write_canonical_bytes_without_nonce(out);
        out.extend_from_slice(&self.nonce.to_le_bytes());
    }

    /// Computes the Atho block hash from canonical header bytes only.
    ///
    /// CONSENSUS: Any change to this byte layout invalidates historical block
    /// hashes and will split the network.
    pub fn block_hash(&self) -> [u8; 48] {
        let mut bytes = [0u8; BLOCK_HEADER_CANONICAL_SIZE];
        let mut offset = 0usize;
        bytes[offset..offset + 2].copy_from_slice(&self.version.to_le_bytes());
        offset += 2;
        bytes[offset] = self.network_id.consensus_id();
        offset += 1;
        bytes[offset..offset + 8].copy_from_slice(&self.height.to_le_bytes());
        offset += 8;
        bytes[offset..offset + 48].copy_from_slice(&self.previous_block_hash);
        offset += 48;
        bytes[offset..offset + 48].copy_from_slice(&self.merkle_root);
        offset += 48;
        bytes[offset..offset + 48].copy_from_slice(&self.witness_root);
        offset += 48;
        bytes[offset..offset + 48].copy_from_slice(&self.founders_hash_sha3_384);
        offset += 48;
        bytes[offset..offset + 64].copy_from_slice(&self.founders_hash_sha3_512);
        offset += 64;
        bytes[offset..offset + 8].copy_from_slice(&self.timestamp.to_le_bytes());
        offset += 8;
        bytes[offset..offset + 48].copy_from_slice(&self.difficulty_target_or_bits);
        offset += 48;
        bytes[offset..offset + 8].copy_from_slice(&self.nonce.to_le_bytes());
        sha3_384(&bytes)
    }

    /// Parses the exact canonical header encoding emitted by
    /// [`BlockHeader::canonical_bytes`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Option<Self> {
        fn read_u16(bytes: &[u8], offset: &mut usize) -> Option<u16> {
            let end = offset.checked_add(2)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 2];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u16::from_le_bytes(buf))
        }

        fn read_u64(bytes: &[u8], offset: &mut usize) -> Option<u64> {
            let end = offset.checked_add(8)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u64::from_le_bytes(buf))
        }

        fn read_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> Option<[u8; N]> {
            let end = offset.checked_add(N)?;
            let slice = bytes.get(*offset..end)?;
            let mut out = [0u8; N];
            out.copy_from_slice(slice);
            *offset = end;
            Some(out)
        }

        let mut offset = 0usize;
        let version = read_u16(bytes, &mut offset)?;
        let network_id = crate::network::Network::from_consensus_id(*bytes.get(offset)?)?;
        offset += 1;
        let height = read_u64(bytes, &mut offset)?;
        let previous_block_hash = read_array::<48>(bytes, &mut offset)?;
        let merkle_root = read_array::<48>(bytes, &mut offset)?;
        let witness_root = read_array::<48>(bytes, &mut offset)?;
        let founders_hash_sha3_384 = read_array::<48>(bytes, &mut offset)?;
        let founders_hash_sha3_512 = read_array::<64>(bytes, &mut offset)?;
        let timestamp = read_u64(bytes, &mut offset)?;
        let difficulty_target_or_bits = read_array::<48>(bytes, &mut offset)?;
        let nonce = read_u64(bytes, &mut offset)?;
        if offset != bytes.len() {
            return None;
        }
        Some(Self {
            version,
            network_id,
            height,
            previous_block_hash,
            merkle_root,
            witness_root,
            founders_hash_sha3_384,
            founders_hash_sha3_512,
            timestamp,
            difficulty_target_or_bits,
            nonce,
        })
    }
}

impl Block {
    /// Builds a block and repopulates the witness cache from the transaction list.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        let mut block = Self {
            header,
            ..Self::default()
        };
        block.transactions = transactions;
        block.witnesses = block
            .transactions
            .iter()
            .filter_map(|tx| tx.witness_payload().map(|witness| (tx.txid(), witness)))
            .collect();
        block
    }

    /// Serializes the block without witness bytes.
    pub fn base_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.base_size_bytes());
        self.write_base_bytes(&mut out);
        out
    }

    /// Appends the canonical base block encoding to an existing buffer.
    pub fn write_base_bytes(&self, out: &mut Vec<u8>) {
        self.header.write_canonical_bytes(out);
        out.extend_from_slice(&(self.transactions.len() as u32).to_le_bytes());
        for tx in &self.transactions {
            out.extend_from_slice(&(tx.base_size_bytes() as u32).to_le_bytes());
            tx.write_base_bytes(out);
        }
    }

    /// Serializes the full block including embedded transaction witness data.
    pub fn full_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.full_size_bytes());
        self.write_full_bytes(&mut out);
        out
    }

    /// Appends the canonical full block encoding to an existing buffer.
    pub fn write_full_bytes(&self, out: &mut Vec<u8>) {
        self.header.write_canonical_bytes(out);
        out.extend_from_slice(&(self.transactions.len() as u32).to_le_bytes());
        for tx in &self.transactions {
            out.extend_from_slice(&(tx.full_size_bytes() as u32).to_le_bytes());
            tx.write_full_bytes(out);
        }
    }

    /// Serializes the block using compact-size prefixes for relay-oriented uses.
    pub fn compact_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.compact_size_bytes());
        self.write_compact_bytes(&mut out);
        out
    }

    /// Appends the compact relay block encoding to an existing buffer.
    pub fn write_compact_bytes(&self, out: &mut Vec<u8>) {
        self.header.write_canonical_bytes(out);
        write_compact_size(out, self.transactions.len());
        for tx in &self.transactions {
            let tx_size = tx.compact_size_bytes();
            write_compact_size(out, tx_size);
            tx.write_compact_bytes(out);
        }
    }

    /// Returns the canonical full-block bytes used by disk and wire encoders.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.full_bytes()
    }

    pub fn base_size_bytes(&self) -> usize {
        self.serialized_sizes().0
    }

    pub fn full_size_bytes(&self) -> usize {
        self.serialized_sizes().1
    }

    fn serialized_sizes(&self) -> (usize, usize) {
        let header_and_count = self.header.canonical_size_bytes().saturating_add(4);
        let mut base_size_bytes = header_and_count;
        let mut raw_size_bytes = header_and_count;
        for tx in &self.transactions {
            base_size_bytes =
                base_size_bytes.saturating_add(4usize.saturating_add(tx.base_size_bytes()));
            raw_size_bytes =
                raw_size_bytes.saturating_add(4usize.saturating_add(tx.full_size_bytes()));
        }
        (base_size_bytes, raw_size_bytes)
    }

    pub fn size_metrics(&self) -> BlockSizeMetrics {
        let (base_size_bytes, raw_size_bytes) = self.serialized_sizes();
        let weight_bytes = weight_from_base_and_total(base_size_bytes, raw_size_bytes);
        let vsize_bytes = vsize_from_weight(weight_bytes);
        BlockSizeMetrics {
            base_size_bytes,
            raw_size_bytes,
            weight_bytes,
            vsize_bytes,
        }
    }

    pub fn size_bytes(&self) -> usize {
        self.full_size_bytes()
    }

    /// Returns the total witness bytes cached for the block.
    pub fn witness_bytes(&self) -> usize {
        self.witnesses
            .values()
            .map(|witness| witness.canonical_bytes().len())
            .sum()
    }

    /// Recomputes the witness commitment root from the block transactions.
    pub fn compute_witness_root(&self) -> [u8; 48] {
        witness_root(&self.transactions)
    }

    /// Returns the commitment written into the block header for witness data.
    pub fn compute_witness_commitment(&self) -> [u8; 48] {
        self.compute_witness_root()
    }

    pub fn weight_bytes(&self) -> usize {
        self.size_metrics().weight_bytes
    }

    pub fn vsize_bytes(&self) -> usize {
        self.size_metrics().vsize_bytes
    }

    pub fn compact_size_bytes(&self) -> usize {
        let mut total =
            self.header.canonical_size_bytes() + compact_size_len(self.transactions.len());
        for tx in &self.transactions {
            let tx_size = tx.compact_size_bytes();
            total = total.saturating_add(compact_size_len(tx_size));
            total = total.saturating_add(tx_size);
        }
        total
    }

    /// Returns the block's transaction Merkle root.
    pub fn merkle_root(&self) -> [u8; 48] {
        merkle_root(&self.transactions)
    }

    /// Parses the canonical block byte layout emitted by [`Block::full_bytes`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Option<Self> {
        // Even an empty transaction has 29 fixed bytes. Bound the transaction
        // vector by actual payload bytes before allocating for an untrusted
        // count; a four-byte-per-entry check could reserve gigabytes for a
        // comparatively small malformed block.
        const MIN_FULL_TRANSACTION_BYTES: usize = 29;

        fn read_u32(bytes: &[u8], offset: &mut usize) -> Option<u32> {
            let end = offset.checked_add(4)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 4];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u32::from_le_bytes(buf))
        }

        fn read_slice<'a>(bytes: &'a [u8], offset: &mut usize, len: usize) -> Option<&'a [u8]> {
            let end = offset.checked_add(len)?;
            let slice = bytes.get(*offset..end)?;
            *offset = end;
            Some(slice)
        }

        let header_len = BlockHeader {
            version: 0,
            network_id: crate::network::Network::Mainnet,
            height: 0,
            previous_block_hash: [0; 48],
            merkle_root: [0; 48],
            witness_root: [0; 48],
            founders_hash_sha3_384: FOUNDERS_HASH_SHA3_384,
            founders_hash_sha3_512: FOUNDERS_HASH_SHA3_512,
            timestamp: 0,
            difficulty_target_or_bits: [0; 48],
            nonce: 0,
        }
        .canonical_size_bytes();
        let header = BlockHeader::from_canonical_bytes(bytes.get(..header_len)?)?;
        let mut offset = header_len;
        let tx_count = read_u32(bytes, &mut offset)? as usize;
        if tx_count > bytes.len().saturating_sub(offset) / (4 + MIN_FULL_TRANSACTION_BYTES) {
            return None;
        }
        let mut transactions = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let tx_len = read_u32(bytes, &mut offset)? as usize;
            let tx_bytes = read_slice(bytes, &mut offset, tx_len)?;
            let tx = Transaction::from_full_bytes(tx_bytes)?;
            transactions.push(tx);
        }
        if offset != bytes.len() {
            return None;
        }
        Some(Self::new(header, transactions))
    }
}

/// Computes the transaction Merkle root for a block body.
///
/// CONSENSUS: The last hash in an odd-length layer is duplicated to match the
/// consensus tree construction used everywhere else in Atho.
pub fn merkle_root(transactions: &[Transaction]) -> [u8; 48] {
    merkle_root_with_mutation(transactions).root
}

/// Computes the transaction root and reports ambiguous equal-sibling trees.
pub fn merkle_root_with_mutation(transactions: &[Transaction]) -> MerkleComputation {
    commitment_root_with_mutation(transactions.iter().map(Transaction::txid).collect())
}

fn commitment_root_with_mutation(mut layer: Vec<[u8; 48]>) -> MerkleComputation {
    if layer.is_empty() {
        return MerkleComputation {
            root: [0; 48],
            mutated: false,
            duplicate_leaves: false,
        };
    }

    let mut seen_leaves = BTreeSet::new();
    let duplicate_leaves = layer.iter().copied().any(|leaf| !seen_leaves.insert(leaf));
    let mut mutated = false;
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for chunk in layer.chunks(2) {
            if chunk.len() == 2 && chunk[0] == chunk[1] {
                mutated = true;
            }
            let mut bytes = [0u8; 96];
            bytes[..48].copy_from_slice(&chunk[0]);
            bytes[48..].copy_from_slice(chunk.get(1).unwrap_or(&chunk[0]));
            next.push(sha3_384(&bytes));
        }
        layer = next;
    }
    MerkleComputation {
        root: layer[0],
        mutated,
        duplicate_leaves,
    }
}

/// Computes the witness commitment tree root for the block body.
pub fn witness_root(transactions: &[Transaction]) -> [u8; 48] {
    witness_root_with_mutation(transactions).root
}

/// Computes the witness root and reports ambiguous equal-sibling trees.
pub fn witness_root_with_mutation(transactions: &[Transaction]) -> MerkleComputation {
    commitment_root_with_mutation(
        transactions
            .iter()
            .map(Transaction::witness_commitment_hash)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        ADDRESS_DIGEST_BYTES, FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
        MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT, MIN_BLOCK_LIMIT_VBYTES,
        SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
        WITNESS_SCALE_FACTOR,
    };

    fn representative_payment_block(payment_count: usize) -> Block {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms: 0,
                locking_script: crate::address::falcon_locking_script(
                    &[0x10; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let payment = Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [0x20; 48],
                output_index: 0,
                unlocking_script: crate::address::falcon_locking_script(
                    &[0x21; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![
                crate::transaction::TxOutput {
                    value_atoms: 1_000,
                    locking_script: crate::address::falcon_locking_script(
                        &[0x30; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                },
                crate::transaction::TxOutput {
                    value_atoms: 2_000,
                    locking_script: crate::address::falcon_locking_script(
                        &[0x31; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                },
            ],
            lock_time: 0,
            witness: TxWitness {
                signature: vec![0x40; FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![0x41; FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![crate::transaction::WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0x42; 2],
                    witness_commit_ref: [0x43; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        };

        assert_eq!(coinbase.base_size_bytes(), 59);
        assert_eq!(coinbase.full_size_bytes(), 65);
        assert_eq!(payment.base_size_bytes(), 193);
        assert_eq!(payment.full_size_bytes(), 1_800);
        assert_eq!(payment.weight_bytes(), 2_379);
        assert_eq!(payment.vsize_bytes(), 595);

        let mut transactions = Vec::with_capacity(payment_count.saturating_add(1));
        transactions.push(coinbase);
        transactions.extend(std::iter::repeat_n(payment, payment_count));
        Block::new(Block::default().header, transactions)
    }

    fn representative_slh_payment() -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [0x50; 48],
                output_index: 0,
                unlocking_script: crate::address::slh_locking_script(&[0x51; 32]).to_vec(),
            }],
            outputs: vec![
                crate::transaction::TxOutput {
                    value_atoms: 1_000,
                    locking_script: crate::address::slh_locking_script(&[0x60; 32]).to_vec(),
                },
                crate::transaction::TxOutput {
                    value_atoms: 2_000,
                    locking_script: crate::address::slh_locking_script(&[0x61; 32]).to_vec(),
                },
            ],
            lock_time: 0,
            witness: TxWitness {
                signature: vec![0x70; SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
                pubkey: vec![0x71; SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
                input_refs: vec![crate::transaction::WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0x72; 2],
                    witness_commit_ref: [0x73; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        }
    }

    fn representative_one_output_payment_block(payment_count: usize) -> Block {
        let mut block = representative_payment_block(payment_count);
        for payment in block.transactions.iter_mut().skip(1) {
            payment.outputs.pop();
            assert_eq!(payment.base_size_bytes(), 148);
            assert_eq!(payment.full_size_bytes(), 1_755);
            assert_eq!(payment.weight_bytes(), 2_199);
            assert_eq!(payment.vsize_bytes(), 550);
        }
        block
    }

    fn representative_mixed_payment_block(payments_per_profile: usize) -> Block {
        let mut block = representative_payment_block(payments_per_profile);
        block.transactions.extend(std::iter::repeat_n(
            representative_slh_payment(),
            payments_per_profile,
        ));
        block
    }

    #[test]
    fn block_metrics_match_every_canonical_serialization_size() {
        let transactions = vec![
            Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![crate::transaction::TxOutput {
                    value_atoms: 500,
                    locking_script: vec![0x11; 32],
                }],
                lock_time: 1,
                witness: vec![],
            },
            Transaction {
                version: 1,
                inputs: vec![crate::transaction::TxInput {
                    previous_txid: [2; 48],
                    output_index: 3,
                    unlocking_script: vec![0x22; 253],
                }],
                outputs: vec![crate::transaction::TxOutput {
                    value_atoms: 400,
                    locking_script: vec![0x33; 65_536],
                }],
                lock_time: 2,
                witness: vec![0x44; 65_535],
            },
        ];
        let block = Block::new(Block::default().header, transactions);
        let base_bytes = block.base_bytes();
        let full_bytes = block.full_bytes();
        let compact_bytes = block.compact_bytes();
        let metrics = block.size_metrics();
        let expected_base = block.header.canonical_bytes().len()
            + 4
            + block
                .transactions
                .iter()
                .map(|tx| 4 + tx.base_bytes().len())
                .sum::<usize>();
        let expected_raw = block.header.canonical_bytes().len()
            + 4
            + block
                .transactions
                .iter()
                .map(|tx| 4 + tx.full_bytes().len())
                .sum::<usize>();
        let extension_bytes = block
            .transactions
            .iter()
            .map(|tx| tx.full_bytes().len() - tx.base_bytes().len())
            .sum::<usize>();

        assert_eq!(base_bytes.len(), expected_base);
        assert_eq!(full_bytes.len(), expected_raw);
        assert_eq!(compact_bytes.len(), block.compact_size_bytes());
        assert_eq!(metrics.base_size_bytes, base_bytes.len());
        assert_eq!(metrics.raw_size_bytes, full_bytes.len());
        assert_eq!(
            metrics.raw_size_bytes - metrics.base_size_bytes,
            extension_bytes
        );
        assert_eq!(
            metrics.weight_bytes,
            metrics.base_size_bytes * WITNESS_SCALE_FACTOR + extension_bytes
        );
        assert_eq!(
            metrics.vsize_bytes,
            metrics.weight_bytes.div_ceil(WITNESS_SCALE_FACTOR)
        );
    }

    #[test]
    fn block_vsize_rounds_extensions_once_after_transaction_wrappers() {
        let transactions = (0..4)
            .map(|height| Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![],
                lock_time: height,
                witness: vec![],
            })
            .collect::<Vec<_>>();
        let block = Block::new(Block::default().header, transactions);
        let metrics = block.size_metrics();
        let base_block_overhead =
            block.header.canonical_size_bytes() + 4 + block.transactions.len() * 4;
        let independently_rounded = base_block_overhead
            + block
                .transactions
                .iter()
                .map(Transaction::vsize_bytes)
                .sum::<usize>();

        assert_eq!(metrics.raw_size_bytes - metrics.base_size_bytes, 4 * 6);
        assert_eq!(independently_rounded, metrics.vsize_bytes + 2);
    }

    #[test]
    fn representative_standard_slh_and_mixed_payment_boundaries_are_exact() {
        let production_shape = representative_one_output_payment_block(1_805);
        let production_metrics = production_shape.size_metrics();
        assert_eq!(production_metrics.base_size_bytes, 274_758);
        assert_eq!(production_metrics.raw_size_bytes, 3_175_399);
        assert_eq!(production_metrics.weight_bytes, 3_999_673);
        assert_eq!(production_metrics.vsize_bytes, 999_919);
        let production_over = representative_one_output_payment_block(1_806).size_metrics();
        assert_eq!(production_over.raw_size_bytes, 3_177_158);
        assert_eq!(production_over.weight_bytes, 4_001_888);
        assert_eq!(production_over.vsize_bytes, 1_000_472);

        let launch_block = representative_payment_block(1_669);
        let launch_metrics = launch_block.size_metrics();
        assert_eq!(launch_metrics.base_size_bytes, 329_191);
        assert_eq!(launch_metrics.raw_size_bytes, 3_011_280);
        assert_eq!(launch_metrics.weight_bytes, 3_998_853);
        assert_eq!(launch_metrics.vsize_bytes, 999_714);
        assert!(launch_metrics.vsize_bytes <= MIN_BLOCK_LIMIT_VBYTES);

        let launch_over = representative_payment_block(1_670).size_metrics();
        assert_eq!(launch_over.raw_size_bytes, 3_013_084);
        assert_eq!(launch_over.weight_bytes, 4_001_248);
        assert_eq!(launch_over.vsize_bytes, 1_000_312);
        assert!(launch_over.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert!(launch_over.vsize_bytes > MIN_BLOCK_LIMIT_VBYTES);

        let maximum_block = representative_payment_block(5_000);
        let maximum_metrics = maximum_block.size_metrics();
        assert_eq!(maximum_metrics.base_size_bytes, 985_398);
        assert_eq!(maximum_metrics.raw_size_bytes, 9_020_404);
        assert_eq!(maximum_metrics.weight_bytes, 11_976_598);
        assert_eq!(maximum_metrics.vsize_bytes, 2_994_150);
        assert!(maximum_metrics.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert!(maximum_metrics.weight_bytes <= MAX_BLOCK_WEIGHT);
        assert!(maximum_metrics.vsize_bytes <= MAX_BLOCK_VBYTES);

        let maximum_over = representative_payment_block(5_001).size_metrics();
        assert_eq!(maximum_over.raw_size_bytes, 9_022_208);
        assert_eq!(maximum_over.weight_bytes, 11_978_993);
        assert_eq!(maximum_over.vsize_bytes, 2_994_749);
        assert!(maximum_over.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert!(maximum_over.weight_bytes <= MAX_BLOCK_WEIGHT);
        assert!(maximum_over.vsize_bytes <= MAX_BLOCK_VBYTES);

        let slh_payment = representative_slh_payment();
        assert_eq!(slh_payment.base_size_bytes(), 193);
        assert_eq!(slh_payment.full_size_bytes(), 8_125);
        assert_eq!(slh_payment.weight_bytes(), 8_704);
        assert_eq!(slh_payment.vsize_bytes(), 2_176);

        // Byte boundaries under ASWB; the historic 5,000-unit model is also
        // retained below solely as a regression/comparison vector.
        let mut launch_slh = representative_payment_block(0);
        launch_slh
            .transactions
            .extend(std::iter::repeat_n(slh_payment.clone(), 458));
        let launch_slh_metrics = launch_slh.size_metrics();
        assert_eq!(launch_slh_metrics.raw_size_bytes, 3_723_486);
        assert_eq!(launch_slh_metrics.weight_bytes, 3_995_358);
        assert_eq!(launch_slh_metrics.vsize_bytes, 998_840);
        launch_slh.transactions.push(slh_payment.clone());
        assert!(launch_slh.size_metrics().vsize_bytes > MIN_BLOCK_LIMIT_VBYTES);

        let mut maximum_slh = representative_payment_block(0);
        maximum_slh
            .transactions
            .extend(std::iter::repeat_n(slh_payment.clone(), 1_375));
        let maximum_slh_metrics = maximum_slh.size_metrics();
        assert_eq!(maximum_slh_metrics.raw_size_bytes, 11_177_779);
        assert_eq!(maximum_slh_metrics.weight_bytes, 11_991_598);
        assert_eq!(maximum_slh_metrics.vsize_bytes, 2_997_900);
        maximum_slh.transactions.push(slh_payment);
        assert!(maximum_slh.size_metrics().vsize_bytes > MAX_BLOCK_VBYTES);

        let launch_mixed = representative_mixed_payment_block(359);
        let launch_mixed_metrics = launch_mixed.size_metrics();
        assert_eq!(launch_mixed.transactions.len(), 719);
        assert_eq!(launch_mixed_metrics.raw_size_bytes, 3_566_351);
        assert_eq!(launch_mixed_metrics.weight_bytes, 3_991_883);
        assert_eq!(launch_mixed_metrics.vsize_bytes, 997_971);
        assert!(
            representative_mixed_payment_block(360)
                .size_metrics()
                .vsize_bytes
                > MIN_BLOCK_LIMIT_VBYTES
        );

        let maximum_mixed = representative_mixed_payment_block(1_079);
        let maximum_mixed_metrics = maximum_mixed.size_metrics();
        assert_eq!(maximum_mixed.transactions.len(), 2_159);
        assert_eq!(maximum_mixed_metrics.raw_size_bytes, 10_718_111);
        assert_eq!(maximum_mixed_metrics.weight_bytes, 11_994_683);
        assert_eq!(maximum_mixed_metrics.vsize_bytes, 2_998_671);
        assert!(
            representative_mixed_payment_block(1_080)
                .size_metrics()
                .vsize_bytes
                > MAX_BLOCK_VBYTES
        );
        let mut work_limited_hash = representative_payment_block(0);
        work_limited_hash
            .transactions
            .extend(std::iter::repeat_n(representative_slh_payment(), 78));
        let hash_metrics = work_limited_hash.size_metrics();
        assert_eq!(
            (hash_metrics.raw_size_bytes, hash_metrics.vsize_bytes),
            (634_466, 170_440)
        );
        let mixed_metrics = representative_mixed_payment_block(76).size_metrics();
        assert_eq!(
            (mixed_metrics.raw_size_bytes, mixed_metrics.vsize_bytes),
            (755_312, 211_585)
        );
        let units = |block: &Block| {
            block
                .transactions
                .iter()
                .filter_map(|tx| tx.witness_payload())
                .map(|w| w.verification_units())
                .sum::<usize>()
        };
        assert_eq!(units(&work_limited_hash), 78 * 64);
        work_limited_hash
            .transactions
            .push(representative_slh_payment());
        assert!(units(&work_limited_hash) > 5_000);
        assert_eq!(units(&representative_mixed_payment_block(76)), 76 * 65);
        assert!(units(&representative_mixed_payment_block(77)) > 5_000);
    }

    #[test]
    fn aswb_capacity_matches_real_serialization() {
        use crate::consensus::signature_work::{ResourceError, ResourceUsage};
        // Canonical shape fixtures, NOT signed/context-valid network blocks.
        // They independently check the amendment's serialization assumptions.
        for (v, falcon_count, hash_count, mixed_pairs) in [
            (1_000_000, 1_669, 458, 359),
            (1_500_000, 2_504, 687, 539),
            (2_000_000, 3_339, 917, 719),
            (2_500_000, 4_174, 1_146, 899),
            (3_000_000, 5_009, 1_375, 1_079),
        ] {
            for (f, h) in [
                (falcon_count, 0),
                (0, hash_count),
                (mixed_pairs, mixed_pairs),
            ] {
                let mut block = representative_payment_block(f);
                block
                    .transactions
                    .extend(std::iter::repeat_n(representative_slh_payment(), h));
                let usage = ResourceUsage::from_block(&block).unwrap();
                assert_eq!(usage.work, (f + 64 * h) as u64);
                assert_eq!(usage.weight, 1_598 + 2_395 * f as u64 + 8_720 * h as u64);
                assert_eq!(usage.raw_bytes, 404 + 1_804 * f as u64 + 8_129 * h as u64);
                assert_eq!(usage.validate(v), Ok(()));
                if h == 0 {
                    block
                        .transactions
                        .push(representative_payment_block(1).transactions.remove(1));
                } else {
                    block.transactions.push(representative_slh_payment());
                    if f != 0 {
                        block
                            .transactions
                            .push(representative_payment_block(1).transactions.remove(1));
                    }
                }
                let over = ResourceUsage::from_block(&block).unwrap();
                assert!(matches!(
                    over.validate(v),
                    Err(ResourceError::VirtualLimit | ResourceError::WeightLimit)
                ));
            }
        }
        // The reset namespace uses ASWB's absolute guardrail.
        assert_eq!(
            crate::constants::MAX_SIGNATURE_VERIFICATION_UNITS_PER_BLOCK,
            93_000
        );
    }

    #[test]
    fn aswb_candidate_density_matches_dense_grouped_serializer_shapes() {
        use crate::consensus::signature_work::{ResourceError, ResourceUsage};
        use crate::transaction::WitnessSignerGroup;
        // Structural fixtures only; the contextual validator must separately
        // establish valid signatures, unique ordered groups and UTXO coverage.
        for hash in [false, true] {
            for n in [1usize, 2, 24, 25, 100, 1_024] {
                for g in [1usize, n.min(3), n.min(20)] {
                    for o in [1usize, 2, 64] {
                        let mut block = representative_payment_block(0);
                        let mut tx = if hash {
                            representative_slh_payment()
                        } else {
                            representative_payment_block(1).transactions.remove(1)
                        };
                        let input = tx.inputs[0].clone();
                        tx.inputs = (0..n)
                            .map(|i| {
                                let mut input = input.clone();
                                input.output_index = i as u32;
                                input
                            })
                            .collect();
                        tx.outputs.resize(o, tx.outputs[0].clone());
                        tx.outputs.truncate(o);
                        let mut witness = tx.witness_payload().unwrap();
                        let template = witness.input_refs[0].clone();
                        let refs = |group: usize| {
                            (group..n)
                                .step_by(g)
                                .map(|i| {
                                    let mut r = template.clone();
                                    r.input_index = i as u32;
                                    r
                                })
                                .collect()
                        };
                        witness.input_refs = refs(0);
                        witness.additional_signers = (1..g)
                            .map(|i| WitnessSignerGroup {
                                signature: witness.signature.clone(),
                                pubkey: witness.pubkey.clone(),
                                input_refs: refs(i),
                            })
                            .collect();
                        tx.witness = witness.canonical_bytes();
                        block.transactions.push(tx);
                        let usage = ResourceUsage::from_block(&block).unwrap();
                        let k = if hash { 7_900 } else { 1_575 };
                        assert_eq!(
                            usage.weight - 1_598,
                            (82 + 378 * n + 180 * o + k * g) as u64
                        );
                        assert_eq!(usage.work, (g * if hash { 64 } else { 1 }) as u64);
                        assert!(
                            4_000_000u128 * u128::from(usage.work)
                                <= 31_000u128 * u128::from(usage.weight)
                        );
                        assert_eq!(ResourceUsage::from_block(&block).unwrap(), usage);
                        block.transactions[1].witness.pop();
                        assert_eq!(
                            ResourceUsage::from_block(&block),
                            Err(ResourceError::MalformedWitness)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn block_hash_is_stable_for_canonical_header() {
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Mainnet,
            height: 1,
            previous_block_hash: [2; 48],
            merkle_root: [3; 48],
            witness_root: [4; 48],
            founders_hash_sha3_384: FOUNDERS_HASH_SHA3_384,
            founders_hash_sha3_512: FOUNDERS_HASH_SHA3_512,
            timestamp: 75,
            difficulty_target_or_bits: [5; 48],
            nonce: 42,
        };

        assert_eq!(header.block_hash(), header.block_hash());
        assert_eq!(
            header.canonical_bytes().len(),
            2 + 1 + 8 + 48 + 48 + 48 + 48 + 64 + 8 + 48 + 8
        );
    }

    #[test]
    fn merkle_root_is_deterministic() {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1],
            }],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms: 500,
                locking_script: vec![2],
            }],
            lock_time: 0,
            witness: vec![],
        };

        let root = merkle_root(&[tx.clone(), tx]);
        assert_ne!(root, [0; 48]);
    }

    #[test]
    fn duplicate_last_alias_preserves_roots_but_sets_mutation_flags() {
        let transaction = |value_atoms| Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [value_atoms as u8; 48],
                output_index: 0,
                unlocking_script: vec![1],
            }],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms,
                locking_script: vec![2],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let clean = vec![transaction(1), transaction(2), transaction(3)];
        let mut aliased = clean.clone();
        aliased.push(clean[2].clone());

        let clean_merkle = merkle_root_with_mutation(&clean);
        let aliased_merkle = merkle_root_with_mutation(&aliased);
        let clean_witness = witness_root_with_mutation(&clean);
        let aliased_witness = witness_root_with_mutation(&aliased);

        assert_eq!(clean_merkle.root, aliased_merkle.root);
        assert_eq!(clean_witness.root, aliased_witness.root);
        assert!(!clean_merkle.mutated);
        assert!(!clean_witness.mutated);
        assert!(!clean_merkle.duplicate_leaves);
        assert!(!clean_witness.duplicate_leaves);
        assert!(aliased_merkle.mutated);
        assert!(aliased_witness.mutated);
        assert!(aliased_merkle.duplicate_leaves);
        assert!(aliased_witness.duplicate_leaves);
        assert_eq!(merkle_root(&clean), clean_merkle.root);
        assert_eq!(witness_root(&clean), clean_witness.root);

        let repeated_subtree = vec![
            transaction(1),
            transaction(2),
            transaction(1),
            transaction(2),
        ];
        assert!(merkle_root_with_mutation(&repeated_subtree).mutated);
        assert!(witness_root_with_mutation(&repeated_subtree).mutated);

        let non_adjacent_duplicate = vec![transaction(1), transaction(2), transaction(1)];
        let non_adjacent_merkle = merkle_root_with_mutation(&non_adjacent_duplicate);
        let non_adjacent_witness = witness_root_with_mutation(&non_adjacent_duplicate);
        assert!(!non_adjacent_merkle.mutated);
        assert!(!non_adjacent_witness.mutated);
        assert!(non_adjacent_merkle.duplicate_leaves);
        assert!(non_adjacent_witness.duplicate_leaves);
    }

    #[test]
    fn compact_block_bytes_are_not_larger_than_full_bytes() {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1],
            }],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms: 500,
                locking_script: vec![2],
            }],
            lock_time: 0,
            witness: vec![9, 9, 9],
        };
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Mainnet,
            height: 1,
            previous_block_hash: [2; 48],
            merkle_root: merkle_root(std::slice::from_ref(&tx)),
            witness_root: witness_root(std::slice::from_ref(&tx)),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 75,
            difficulty_target_or_bits: [5; 48],
            nonce: 42,
        };
        let block = Block::new(header, vec![tx]);

        assert!(block.compact_bytes().len() <= block.full_bytes().len());
    }

    #[test]
    fn canonical_block_bytes_round_trip() {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1],
            }],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms: 500,
                locking_script: vec![2],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Mainnet,
            height: 7,
            previous_block_hash: [2; 48],
            merkle_root: merkle_root(std::slice::from_ref(&tx)),
            witness_root: witness_root(std::slice::from_ref(&tx)),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 75,
            difficulty_target_or_bits: [5; 48],
            nonce: 42,
        };
        let mut block = Block::new(header, vec![tx]);
        block.fees_total_atoms = 0;
        block.fees_miner_atoms = 0;

        let decoded = Block::from_canonical_bytes(&block.canonical_bytes()).expect("decode block");
        assert_eq!(decoded.header, block.header);
        assert_eq!(decoded.transactions, block.transactions);
    }

    #[test]
    fn streaming_block_encoding_matches_reference_allocation_layout() {
        let transactions = vec![
            Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![crate::transaction::TxOutput {
                    value_atoms: 500,
                    locking_script: vec![2; 32],
                }],
                lock_time: 0,
                witness: vec![],
            },
            Transaction {
                version: 1,
                inputs: vec![crate::transaction::TxInput {
                    previous_txid: [1; 48],
                    output_index: 0,
                    unlocking_script: vec![2; 32],
                }],
                outputs: vec![crate::transaction::TxOutput {
                    value_atoms: 400,
                    locking_script: vec![3; 32],
                }],
                lock_time: 0,
                witness: vec![9; 64],
            },
        ];
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Regnet,
            height: 8,
            previous_block_hash: [4; 48],
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: FOUNDERS_HASH_SHA3_384,
            founders_hash_sha3_512: FOUNDERS_HASH_SHA3_512,
            timestamp: 99,
            difficulty_target_or_bits: [0xff; 48],
            nonce: 123,
        };
        let block = Block::new(header, transactions);

        let mut reference = block.header.canonical_bytes();
        reference.extend_from_slice(&(block.transactions.len() as u32).to_le_bytes());
        for tx in &block.transactions {
            let encoded = tx.full_bytes();
            reference.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            reference.extend_from_slice(&encoded);
        }
        assert_eq!(block.full_bytes(), reference);
        assert_eq!(block.full_bytes().len(), block.full_size_bytes());
    }

    #[test]
    fn canonical_block_bytes_reject_trailing_and_embedded_noncanonical_tx() {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::transaction::TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1],
            }],
            outputs: vec![crate::transaction::TxOutput {
                value_atoms: 500,
                locking_script: vec![2],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Mainnet,
            height: 7,
            previous_block_hash: [2; 48],
            merkle_root: merkle_root(std::slice::from_ref(&tx)),
            witness_root: witness_root(std::slice::from_ref(&tx)),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 75,
            difficulty_target_or_bits: [5; 48],
            nonce: 42,
        };
        let block = Block::new(header, vec![tx]);
        let mut trailing = block.canonical_bytes();
        trailing.push(0);
        assert!(Block::from_canonical_bytes(&trailing).is_none());

        let header_len = block.header.canonical_size_bytes();
        let tx_len_offset = header_len + 4;
        let tx_len = u32::from_le_bytes(
            block.canonical_bytes()[tx_len_offset..tx_len_offset + 4]
                .try_into()
                .expect("tx length"),
        );
        let mut embedded_trailing = block.canonical_bytes();
        embedded_trailing[tx_len_offset..tx_len_offset + 4]
            .copy_from_slice(&tx_len.saturating_add(1).to_le_bytes());
        embedded_trailing.push(0);
        assert!(Block::from_canonical_bytes(&embedded_trailing).is_none());
    }

    #[test]
    fn canonical_block_bytes_reject_transaction_count_without_payload_budget() {
        let header = BlockHeader {
            version: 1,
            network_id: crate::network::Network::Mainnet,
            height: 1,
            previous_block_hash: [0; 48],
            merkle_root: [0; 48],
            witness_root: [0; 48],
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 1,
            difficulty_target_or_bits: [1; 48],
            nonce: 0,
        };
        let mut bytes = header.canonical_bytes();
        bytes.extend_from_slice(&20_000u32.to_le_bytes());
        bytes.resize(bytes.len() + 64 * 1024, 0);
        assert!(Block::from_canonical_bytes(&bytes).is_none());
    }
}
