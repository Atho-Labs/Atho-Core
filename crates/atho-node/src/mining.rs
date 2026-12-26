// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Block template construction for solo mining.
//!
//! This module assembles candidate blocks from the current mempool and tip
//! state. It keeps the node authoritative: miners search nonce space, but the
//! node defines the canonical template contents and validates solved blocks.
use crate::dev;
use crate::error::NodeError;
use crate::node::Node;
use crate::validation::finalize_witness_commit_refs;
use atho_core::address::decode_payment_address_auto;
use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
use atho_core::consensus::rules;
use atho_core::consensus::{pow, subsidy};
use atho_core::constants::{
    MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT, MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
    MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::encoding::{vsize_from_weight, weight_from_base_and_total};
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxOutput};
use atho_storage::validation::ValidationError;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CandidateTemplateSelectionKey {
    network: Network,
    height: u64,
    previous_block_hash: [u8; 48],
    active_block_limit_vbytes: usize,
    mempool_fingerprint: [u8; 32],
    reward_script_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub(crate) struct CandidateTemplateSelectionCache {
    key: CandidateTemplateSelectionKey,
    pub(crate) selected_transactions: Vec<Transaction>,
    pub(crate) selected_fee_atoms: u64,
}

/// Builds a candidate block from the current tip and mempool contents.
pub(crate) fn build_candidate_block(node: &Node) -> Result<Block, NodeError> {
    let height = node.height().saturating_add(1);
    let active_rules = rules::rules_at_height(height);
    let coinbase_height_commitment = u32::try_from(height)
        .map_err(|_| NodeError::Validation(ValidationError::InvalidCoinbase))?;
    let active_block_limit_vbytes = node.active_block_limit_vbytes_for_next_block() as usize;
    let subsidy_atoms =
        subsidy::block_subsidy_atoms_for_network(node.network(), node.height().saturating_add(1));
    let (reward_address, reward_script) = configured_reward_target(node)?;
    let previous_block_hash = node.tip_hash();
    let selection_key = CandidateTemplateSelectionKey {
        network: node.network(),
        height,
        previous_block_hash,
        active_block_limit_vbytes,
        mempool_fingerprint: node.mempool_fingerprint(),
        reward_script_hash: sha3_256(&reward_script),
    };
    let selection = cached_or_build_selection(node, selection_key)?;
    let timestamp = candidate_block_timestamp(node.blocks())?;
    let difficulty_target_or_bits = node.difficulty_target_for_next_block_at(timestamp);
    let selected_fee_atoms = selection.selected_fee_atoms;
    let selected_transactions = selection.selected_transactions.clone();

    let coinbase = Transaction {
        version: active_rules.transaction_version,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: subsidy_atoms.checked_add(selected_fee_atoms).ok_or(
                NodeError::Validation(ValidationError::CoinbaseRewardMismatch),
            )?,
            locking_script: reward_script,
        }],
        lock_time: coinbase_height_commitment,
        witness: vec![],
    };
    let mut transactions = Vec::with_capacity(selected_transactions.len().saturating_add(1));
    transactions.push(coinbase);
    transactions.extend(selected_transactions);
    let witness_root = witness_root(&transactions);
    transactions = transactions
        .into_iter()
        .map(|tx| finalize_witness_commit_refs(&tx, witness_root))
        .collect();
    let header = BlockHeader {
        version: active_rules.block_version,
        network_id: node.network(),
        height,
        previous_block_hash,
        merkle_root: merkle_root(&transactions),
        witness_root,
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp,
        difficulty_target_or_bits,
        nonce: 0,
    };
    let mut block = Block::new(header, transactions);
    block.fees_total_atoms = selected_fee_atoms;
    block.fees_miner_atoms = selected_fee_atoms;
    if dev::trace_logs_enabled() {
        let _ = dev::append_log(
            "miner",
            &format!(
                "assembled candidate block prev={} reward={} txs={} network={}",
                hex::encode(previous_block_hash),
                reward_address,
                block.transactions.len(),
                node.config.network.id()
            ),
        );
    }
    Ok(block)
}

fn cached_or_build_selection(
    node: &Node,
    key: CandidateTemplateSelectionKey,
) -> Result<CandidateTemplateSelectionCache, NodeError> {
    if let Some(selection) = node
        .candidate_template_selection_cache
        .read()
        .expect("candidate template cache poisoned")
        .as_ref()
        .filter(|selection| selection.key == key)
        .cloned()
    {
        if dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "miner",
                &format!(
                    "candidate template cache hit height={} txs={} fees={}",
                    selection.key.height,
                    selection.selected_transactions.len(),
                    selection.selected_fee_atoms
                ),
            );
        }
        return Ok(selection);
    }

    let selection = build_selection(node, key)?;
    *node
        .candidate_template_selection_cache
        .write()
        .expect("candidate template cache poisoned") = Some(selection.clone());
    Ok(selection)
}

fn build_selection(
    node: &Node,
    key: CandidateTemplateSelectionKey,
) -> Result<CandidateTemplateSelectionCache, NodeError> {
    let height = key.height;
    let (validated_entries, _, skipped_entries) =
        node.mempool
            .validated_entries_for_mining(node.network(), height, |txid, output_index| {
                node.utxo_entry(*txid, output_index)
            });
    if skipped_entries > 0 {
        let _ = dev::append_log(
            "miner",
            &format!(
                "candidate block skipped {} stale or invalid mempool entr{} at height={}",
                skipped_entries,
                if skipped_entries == 1 { "y" } else { "ies" },
                height
            ),
        );
    }

    let active_rules = rules::rules_at_height(height);
    let coinbase_height_commitment = u32::try_from(height)
        .map_err(|_| NodeError::Validation(ValidationError::InvalidCoinbase))?;
    let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(node.network(), height);
    let (_, reward_script) = configured_reward_target(node)?;
    let header_template = BlockHeader {
        version: active_rules.block_version,
        network_id: node.network(),
        height,
        previous_block_hash: key.previous_block_hash,
        merkle_root: [0; 48],
        witness_root: [0; 48],
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp: 0,
        difficulty_target_or_bits: [0; 48],
        nonce: 0,
    };
    let coinbase_template = Transaction {
        version: active_rules.transaction_version,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: subsidy_atoms,
            locking_script: reward_script,
        }],
        lock_time: coinbase_height_commitment,
        witness: vec![],
    };
    let fixed_block_bytes = header_template.canonical_size_bytes().saturating_add(4);
    let mut block_base_bytes = fixed_block_bytes
        .saturating_add(4)
        .saturating_add(coinbase_template.base_size_bytes());
    let mut block_full_bytes = fixed_block_bytes
        .saturating_add(4)
        .saturating_add(coinbase_template.full_size_bytes());
    let mut selected_transactions = Vec::new();
    let mut selected_txids = BTreeSet::new();
    let mut selected_fee_atoms = 0u64;
    let mut selected_falcon_checks = 0usize;
    let mut block_spent_set = BTreeSet::new();

    for entry in validated_entries {
        let txid = entry.txid();
        if node.mempool_dependency_txids(&txid).is_some_and(|parents| {
            parents
                .iter()
                .any(|parent| !selected_txids.contains(parent))
        }) {
            continue;
        }
        let fee_atoms = entry.fee_atoms;
        let base_size_bytes = entry.base_size_bytes();
        let raw_size_bytes = entry.raw_size_bytes();
        let tx = std::sync::Arc::unwrap_or_clone(entry.transaction);
        let falcon_checks = tx
            .witness_payload()
            .map(|witness| witness.verification_units())
            .unwrap_or(usize::MAX);
        let mut inserted_inputs = Vec::with_capacity(tx.inputs.len());
        let mut conflicted = false;
        for input in &tx.inputs {
            let spent_key = (input.previous_txid, input.output_index);
            if !block_spent_set.insert(spent_key) {
                conflicted = true;
                break;
            }
            inserted_inputs.push(spent_key);
        }
        if conflicted {
            for spent_key in inserted_inputs {
                let _ = block_spent_set.remove(&spent_key);
            }
            continue;
        }

        let next_base_bytes = block_base_bytes
            .saturating_add(4)
            .saturating_add(base_size_bytes);
        let next_full_bytes = block_full_bytes
            .saturating_add(4)
            .saturating_add(raw_size_bytes);
        let next_weight = weight_from_base_and_total(next_base_bytes, next_full_bytes);
        let next_vbytes = vsize_from_weight(next_weight);
        let next_falcon_checks = selected_falcon_checks.saturating_add(falcon_checks);
        if next_full_bytes > MAX_BLOCK_RAW_BYTES
            || next_vbytes > key.active_block_limit_vbytes
            || next_vbytes > MAX_BLOCK_VBYTES
            || next_weight > MAX_BLOCK_WEIGHT
            || next_falcon_checks
                > atho_core::consensus::signature_work::work_budget(
                    key.active_block_limit_vbytes as u64,
                )
                .map_err(|_| NodeError::Validation(ValidationError::BlockTooLarge))?
                    as usize
            || next_falcon_checks > MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK
        {
            for spent_key in inserted_inputs {
                let _ = block_spent_set.remove(&spent_key);
            }
            continue;
        }

        block_base_bytes = next_base_bytes;
        block_full_bytes = next_full_bytes;
        selected_falcon_checks = next_falcon_checks;
        selected_fee_atoms = selected_fee_atoms
            .checked_add(fee_atoms)
            .ok_or(NodeError::Validation(ValidationError::FeeMismatch))?;
        selected_txids.insert(txid);
        selected_transactions.push(tx);
    }

    Ok(CandidateTemplateSelectionCache {
        key,
        selected_transactions,
        selected_fee_atoms,
    })
}

/// Returns a timestamp that respects median-time-past constraints.
fn candidate_block_timestamp(previous_blocks: &[Block]) -> Result<u64, NodeError> {
    candidate_block_timestamp_at(previous_blocks, current_unix_timestamp_seconds())
}

fn candidate_block_timestamp_at(previous_blocks: &[Block], now: u64) -> Result<u64, NodeError> {
    let (minimum, consensus_maximum) = if previous_blocks.is_empty() {
        (now.max(1), u64::MAX)
    } else {
        let minimum = pow::minimum_next_block_timestamp(previous_blocks).ok_or(
            NodeError::Validation(ValidationError::InvalidBlockTimestamp),
        )?;
        let maximum = pow::maximum_next_block_timestamp(previous_blocks).ok_or(
            NodeError::Validation(ValidationError::InvalidBlockTimestamp),
        )?;
        (minimum, maximum)
    };
    let local_maximum = now.saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);
    let maximum = consensus_maximum.min(local_maximum);
    if minimum > maximum {
        return Err(NodeError::Validation(ValidationError::FutureBlockTimestamp));
    }
    Ok(now.max(minimum).min(maximum))
}

fn current_unix_timestamp_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn configured_reward_target(node: &Node) -> Result<(String, Vec<u8>), NodeError> {
    let configured = node.config.mining_reward_address.trim();
    if configured.is_empty() {
        return Err(NodeError::MiningRewardAddressRequired(format!(
            "configure ATHO_MINING_REWARD_ADDRESS or atho.conf miningrewardaddress for {}",
            node.network().id()
        )));
    }
    let decoded = decode_payment_address_auto(configured).map_err(|_| {
        NodeError::MiningRewardAddressRequired(format!(
            "configured miningrewardaddress is not a valid Atho address for {}",
            node.network().id()
        ))
    })?;
    if decoded.network != node.network() {
        return Err(NodeError::MiningRewardAddressRequired(format!(
            "configured miningrewardaddress targets {} but node is on {}",
            decoded.network.id(),
            node.network().id()
        )));
    }
    Ok((configured.to_string(), decoded.locking_script))
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    fn history_with_timestamp(timestamp: u64) -> Vec<Block> {
        vec![Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            ..Block::default()
        }]
    }

    #[test]
    fn candidate_timestamp_uses_wall_time_on_reset_testnet_from_block_one() {
        let mut history = history_with_timestamp(1_000);
        history[0].header.network_id = Network::Testnet;
        let timestamp = candidate_block_timestamp_at(&history, 100_000).expect("timestamp");

        assert_eq!(timestamp, 100_000);
        assert!(pow::next_block_timestamp_is_valid(&history, timestamp));
    }

    #[test]
    fn candidate_timestamp_uses_wall_time_after_stall_hardening_activation() {
        let history = history_with_timestamp(1_000);
        let timestamp = candidate_block_timestamp_at(&history, 100_000).expect("timestamp");

        assert_eq!(timestamp, 100_000);
        assert!(pow::next_block_timestamp_is_valid(&history, timestamp));
    }

    #[test]
    fn candidate_timestamp_uses_local_time_inside_both_windows() {
        let history = history_with_timestamp(1_000);
        assert_eq!(
            candidate_block_timestamp_at(&history, 1_500).expect("timestamp"),
            1_500
        );
    }

    #[test]
    fn candidate_timestamp_accepts_exact_local_clock_boundary() {
        let history = history_with_timestamp(10_000);
        let now = 10_001 - MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS;

        assert_eq!(
            candidate_block_timestamp_at(&history, now).expect("boundary timestamp"),
            10_001
        );
    }

    #[test]
    fn candidate_timestamp_rejects_clock_more_than_thirty_minutes_behind() {
        let history = history_with_timestamp(10_000);
        let now = 10_000 - MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS;

        assert!(matches!(
            candidate_block_timestamp_at(&history, now),
            Err(NodeError::Validation(ValidationError::FutureBlockTimestamp))
        ));
    }

    #[test]
    fn candidate_timestamp_fails_closed_at_unix_integer_exhaustion() {
        let history = history_with_timestamp(u64::MAX);

        assert!(matches!(
            candidate_block_timestamp_at(&history, u64::MAX),
            Err(NodeError::Validation(
                ValidationError::InvalidBlockTimestamp
            ))
        ));
    }
}
