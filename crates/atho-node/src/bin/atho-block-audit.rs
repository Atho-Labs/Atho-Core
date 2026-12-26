// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Read-only forensic audit of one canonical archived block.

use atho_core::block::{
    merkle_root_with_mutation, witness_root_with_mutation, Block, BLOCK_HEADER_CANONICAL_SIZE,
};
use atho_core::consensus::{params::consensus_params_for_network, pow, subsidy, tx_policy};
use atho_core::constants::{
    MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT, MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
    MAX_TRANSACTION_RAW_BYTES, MAX_TRANSACTION_VBYTES, WITNESS_SCALE_FACTOR,
};
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_storage::chainstate::Chainstate;
use atho_storage::db::{BlockArchiveRecord, Database};
use atho_storage::utxo::confirmation_count_at_height;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

type OutPoint = ([u8; 48], u32);

#[derive(Debug, Clone)]
struct AuditUtxo {
    value_atoms: u64,
    created_height: u64,
    coinbase: bool,
}

#[derive(Debug)]
struct Cli {
    network: Network,
    height: Option<u64>,
    difficulty_history: bool,
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct DifficultyHistoryReport {
    network: &'static str,
    tip_height: u64,
    consensus_target_mismatches: Vec<u64>,
    invalid_pow_heights: Vec<u64>,
    invalid_target_heights: Vec<u64>,
    blocks: Vec<DifficultyBlockRecord>,
}

#[derive(Debug, Serialize)]
struct DifficultyBlockRecord {
    height: u64,
    timestamp: u64,
    spacing_seconds: u64,
    difficulty_scaled_1e8: u64,
    target: String,
}

#[derive(Debug, Serialize)]
struct AuditReport {
    verdict: &'static str,
    network: &'static str,
    height: u64,
    replayed_blocks: u64,
    block_hash: String,
    previous_block_hash: String,
    expected_previous_block_hash: String,
    header: HeaderAudit,
    commitments: CommitmentAudit,
    serialization: SerializationAudit,
    capacity: CapacityAudit,
    value_accounting: ValueAccountingAudit,
    archive: ArchiveAudit,
    transactions: Vec<TransactionAudit>,
    checks: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct HeaderAudit {
    version: u16,
    timestamp: u64,
    median_time_past: u64,
    minimum_timestamp: u64,
    maximum_timestamp: u64,
    current_wall_clock_future_limit: u64,
    timestamp_valid_against_median: bool,
    timestamp_not_future_now: bool,
    target: String,
    expected_target: String,
    target_matches_context: bool,
    target_within_bounds: bool,
    proof_of_work_valid: bool,
    nonce: u64,
}

#[derive(Debug, Serialize)]
struct CommitmentAudit {
    merkle_root: String,
    recomputed_merkle_root: String,
    merkle_matches: bool,
    merkle_mutated: bool,
    duplicate_txids: bool,
    witness_root: String,
    recomputed_witness_root: String,
    witness_matches: bool,
    witness_mutated: bool,
    duplicate_witness_leaves: bool,
}

#[derive(Debug, Serialize)]
struct SerializationAudit {
    header_bytes: usize,
    transaction_count_field_bytes: usize,
    transaction_length_prefix_bytes: usize,
    transaction_base_bytes: usize,
    transaction_raw_bytes: usize,
    base_size_bytes: usize,
    raw_size_bytes: usize,
    witness_and_extension_bytes: usize,
    weight_bytes: usize,
    vsize_bytes: usize,
    independently_calculated_weight: usize,
    independently_calculated_vsize: usize,
    canonical_decode_succeeded: bool,
    canonical_round_trip_exact: bool,
    every_transaction_round_trip_exact: bool,
}

#[derive(Debug, Serialize)]
struct CapacityAudit {
    active_limit_vbytes: u64,
    active_limit_weight: u64,
    active_vbytes_used: usize,
    active_vbytes_remaining: u64,
    active_usage_basis_points: u64,
    hard_raw_limit_bytes: usize,
    hard_raw_remaining_bytes: usize,
    hard_weight_limit: usize,
    hard_weight_remaining: usize,
    hard_vbyte_limit: usize,
    hard_vbytes_remaining: usize,
    raw_limit_pass: bool,
    weight_limit_pass: bool,
    hard_vbyte_limit_pass: bool,
    active_vbyte_limit_pass: bool,
}

#[derive(Debug, Serialize)]
struct ValueAccountingAudit {
    subsidy_atoms: u64,
    fees_atoms: u64,
    expected_coinbase_atoms: u64,
    actual_coinbase_atoms: u64,
    coinbase_exact: bool,
    archive_fees_atoms: u64,
    archive_fees_match: bool,
    all_inputs_resolved_once: bool,
    falcon_signature_checks: usize,
    falcon_signature_check_limit: usize,
}

#[derive(Debug, Serialize)]
struct ArchiveAudit {
    archive_main_chain: bool,
    archive_fully_validated: bool,
    archive_pruned: bool,
    archive_payload_bytes: u32,
    archive_raw_size_bytes: u32,
    archive_weight_bytes: u32,
    archive_vsize_bytes: u32,
    archive_transaction_count: u32,
    metadata_matches_recalculation: bool,
    raw_archive_matches_reencoding: bool,
}

#[derive(Debug, Serialize)]
struct TransactionAudit {
    index: usize,
    txid: String,
    wtxid: String,
    coinbase: bool,
    version: u16,
    lock_time: u32,
    input_count: usize,
    output_count: usize,
    signer_groups: usize,
    base_size_bytes: usize,
    raw_size_bytes: usize,
    witness_bytes: usize,
    weight_bytes: usize,
    vsize_bytes: usize,
    input_atoms: Option<u64>,
    output_atoms: u64,
    fee_atoms: Option<u64>,
    minimum_fee_atoms: Option<u64>,
    fee_floor_met: Option<bool>,
    youngest_spent_output_age: Option<u64>,
    coinbase_maturity_met: Option<bool>,
    raw_limit_pass: bool,
    vbyte_limit_pass: bool,
    canonical_round_trip_exact: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("atho-block-audit: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = parse_cli()?;
    if let Some(path) = &cli.data_dir {
        env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, path);
    }

    let database = Database::open(cli.network).map_err(|error| error.to_string())?;
    if cli.difficulty_history {
        return run_difficulty_history(&database, cli.network);
    }
    let height = cli.height.ok_or_else(usage)?;
    let expected_genesis = genesis::genesis_state(cli.network).block;
    if let Some(stored_genesis_hash) = database
        .load_block_hash_by_height(0)
        .map_err(|error| error.to_string())?
    {
        let stored_genesis = database
            .load_block(stored_genesis_hash)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| String::from("stored genesis body is unavailable"))?;
        if stored_genesis.header != expected_genesis.header
            || stored_genesis.transactions != expected_genesis.transactions
        {
            return Err(String::from(
                "stored genesis does not match the compiled network genesis",
            ));
        }
    }

    let mut replay = Chainstate::new(cli.network);
    let mut previous_blocks = vec![expected_genesis.clone()];
    let mut audit_utxos = BTreeMap::new();
    apply_block_to_audit_utxos(&expected_genesis, &mut audit_utxos, false)?;

    let mut target_block = (height == 0).then_some(expected_genesis);
    let target_record = database
        .load_block_record_by_height(height)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("canonical block {height} is unavailable"))?;
    let mut expected_parent = [0u8; 48];
    let mut expected_target = target_record.difficulty_target_or_bits;
    let mut active_limit_vbytes = replay.active_block_limit_vbytes_for_next_block();
    let mut median_time_past = 0u64;
    let mut minimum_timestamp = 0u64;
    let mut maximum_timestamp = u64::MAX;
    let mut target_transactions = Vec::new();

    if height == 0 {
        let block = target_block.as_ref().expect("genesis target");
        target_transactions = transaction_audits_without_spends(block)?;
        active_limit_vbytes = replay.active_block_limit_vbytes_for_next_block();
    } else {
        for replay_height in 1..=height {
            let block = load_canonical_block(&database, replay_height)?;
            let is_target = replay_height == height;
            if is_target {
                expected_parent = replay.tip_hash;
                expected_target =
                    replay.next_difficulty_target_for_timestamp(block.header.timestamp);
                active_limit_vbytes = replay.active_block_limit_vbytes_for_next_block();
                median_time_past = pow::median_time_past_from_blocks(&previous_blocks)
                    .ok_or_else(|| String::from("median time past unavailable"))?;
                minimum_timestamp = pow::minimum_next_block_timestamp(&previous_blocks)
                    .ok_or_else(|| String::from("minimum timestamp unavailable"))?;
                maximum_timestamp = pow::maximum_next_block_timestamp(&previous_blocks)
                    .ok_or_else(|| String::from("maximum timestamp unavailable"))?;
            }

            let tx_audits = apply_block_to_audit_utxos(&block, &mut audit_utxos, is_target)?;
            replay.connect_block_owned(block.clone()).map_err(|error| {
                format!("consensus replay failed at height {replay_height}: {error}")
            })?;
            previous_blocks.push(block.clone());
            if is_target {
                target_transactions = tx_audits;
                target_block = Some(block);
            }
        }
    }

    let block = target_block.ok_or_else(|| String::from("target block was not loaded"))?;
    let block_hash = block.header.block_hash();
    if target_record.block_hash != block_hash {
        return Err(String::from(
            "archive record hash does not match target block",
        ));
    }
    if replay.height != height || replay.tip_hash != block_hash {
        return Err(String::from(
            "consensus replay did not end at the target block",
        ));
    }

    let raw_archive = load_raw_block(&database, block_hash)?;
    let decoded = Block::from_canonical_bytes(&raw_archive)
        .ok_or_else(|| String::from("canonical block decoder rejected archived bytes"))?;
    let decoded_matches =
        decoded.header == block.header && decoded.transactions == block.transactions;
    let raw_round_trip = decoded.full_bytes() == raw_archive;
    let metrics = block.size_metrics();
    let tx_base_bytes = block
        .transactions
        .iter()
        .map(Transaction::base_size_bytes)
        .sum::<usize>();
    let tx_raw_bytes = block
        .transactions
        .iter()
        .map(Transaction::full_size_bytes)
        .sum::<usize>();
    let length_prefix_bytes = block.transactions.len().saturating_mul(4);
    let calculated_base = BLOCK_HEADER_CANONICAL_SIZE
        .saturating_add(4)
        .saturating_add(length_prefix_bytes)
        .saturating_add(tx_base_bytes);
    let calculated_raw = BLOCK_HEADER_CANONICAL_SIZE
        .saturating_add(4)
        .saturating_add(length_prefix_bytes)
        .saturating_add(tx_raw_bytes);
    let calculated_weight = calculated_base
        .saturating_mul(WITNESS_SCALE_FACTOR.saturating_sub(1))
        .saturating_add(calculated_raw);
    let calculated_vsize = calculated_weight.div_ceil(WITNESS_SCALE_FACTOR);
    if calculated_base != metrics.base_size_bytes
        || calculated_raw != metrics.raw_size_bytes
        || calculated_weight != metrics.weight_bytes
        || calculated_vsize != metrics.vsize_bytes
    {
        return Err(String::from("independent block-size arithmetic disagrees"));
    }

    let merkle = merkle_root_with_mutation(&block.transactions);
    let witness = witness_root_with_mutation(&block.transactions);
    let total_fees = target_transactions
        .iter()
        .filter_map(|transaction| transaction.fee_atoms)
        .try_fold(0u64, |total, fee| total.checked_add(fee))
        .ok_or_else(|| String::from("fee total overflow"))?;
    let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(cli.network, height);
    let expected_coinbase = subsidy_atoms
        .checked_add(total_fees)
        .ok_or_else(|| String::from("coinbase total overflow"))?;
    let actual_coinbase = block.transactions[0]
        .checked_output_value_atoms()
        .ok_or_else(|| String::from("coinbase output total overflow"))?;
    let falcon_checks = target_transactions
        .iter()
        .map(|transaction| transaction.signer_groups)
        .sum::<usize>();
    let active_weight = active_limit_vbytes.saturating_mul(WITNESS_SCALE_FACTOR as u64);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let wall_clock_future_limit =
        now.saturating_add(atho_core::constants::MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);

    let metadata_matches = archive_metadata_matches(
        &target_record,
        &block,
        total_fees,
        metrics.raw_size_bytes,
        metrics.weight_bytes,
        metrics.vsize_bytes,
    );
    let every_tx_round_trip = target_transactions
        .iter()
        .all(|transaction| transaction.canonical_round_trip_exact);

    let report = AuditReport {
        verdict: "PASS",
        network: cli.network.id(),
        height,
        replayed_blocks: height.saturating_add(1),
        block_hash: hex::encode(block_hash),
        previous_block_hash: hex::encode(block.header.previous_block_hash),
        expected_previous_block_hash: hex::encode(expected_parent),
        header: HeaderAudit {
            version: block.header.version,
            timestamp: block.header.timestamp,
            median_time_past,
            minimum_timestamp,
            maximum_timestamp,
            current_wall_clock_future_limit: wall_clock_future_limit,
            timestamp_valid_against_median: height == 0
                || (block.header.timestamp >= minimum_timestamp
                    && block.header.timestamp <= maximum_timestamp),
            timestamp_not_future_now: block.header.timestamp <= wall_clock_future_limit,
            target: hex::encode(block.header.difficulty_target_or_bits),
            expected_target: hex::encode(expected_target),
            target_matches_context: block.header.difficulty_target_or_bits == expected_target,
            target_within_bounds: pow::target_within_bounds(
                &block.header.difficulty_target_or_bits,
            ),
            proof_of_work_valid: pow::meets_target(
                &block_hash,
                &block.header.difficulty_target_or_bits,
            ),
            nonce: block.header.nonce,
        },
        commitments: CommitmentAudit {
            merkle_root: hex::encode(block.header.merkle_root),
            recomputed_merkle_root: hex::encode(merkle.root),
            merkle_matches: merkle.root == block.header.merkle_root,
            merkle_mutated: merkle.mutated,
            duplicate_txids: merkle.duplicate_leaves,
            witness_root: hex::encode(block.header.witness_root),
            recomputed_witness_root: hex::encode(witness.root),
            witness_matches: witness.root == block.header.witness_root,
            witness_mutated: witness.mutated,
            duplicate_witness_leaves: witness.duplicate_leaves,
        },
        serialization: SerializationAudit {
            header_bytes: BLOCK_HEADER_CANONICAL_SIZE,
            transaction_count_field_bytes: 4,
            transaction_length_prefix_bytes: length_prefix_bytes,
            transaction_base_bytes: tx_base_bytes,
            transaction_raw_bytes: tx_raw_bytes,
            base_size_bytes: metrics.base_size_bytes,
            raw_size_bytes: metrics.raw_size_bytes,
            witness_and_extension_bytes: metrics
                .raw_size_bytes
                .saturating_sub(metrics.base_size_bytes),
            weight_bytes: metrics.weight_bytes,
            vsize_bytes: metrics.vsize_bytes,
            independently_calculated_weight: calculated_weight,
            independently_calculated_vsize: calculated_vsize,
            canonical_decode_succeeded: decoded_matches,
            canonical_round_trip_exact: raw_round_trip,
            every_transaction_round_trip_exact: every_tx_round_trip,
        },
        capacity: CapacityAudit {
            active_limit_vbytes,
            active_limit_weight: active_weight,
            active_vbytes_used: metrics.vsize_bytes,
            active_vbytes_remaining: active_limit_vbytes
                .saturating_sub(metrics.vsize_bytes as u64),
            active_usage_basis_points: (metrics.vsize_bytes as u64)
                .saturating_mul(10_000)
                .checked_div(active_limit_vbytes.max(1))
                .unwrap_or_default(),
            hard_raw_limit_bytes: MAX_BLOCK_RAW_BYTES,
            hard_raw_remaining_bytes: MAX_BLOCK_RAW_BYTES
                .saturating_sub(metrics.raw_size_bytes),
            hard_weight_limit: MAX_BLOCK_WEIGHT,
            hard_weight_remaining: MAX_BLOCK_WEIGHT.saturating_sub(metrics.weight_bytes),
            hard_vbyte_limit: MAX_BLOCK_VBYTES,
            hard_vbytes_remaining: MAX_BLOCK_VBYTES.saturating_sub(metrics.vsize_bytes),
            raw_limit_pass: metrics.raw_size_bytes <= MAX_BLOCK_RAW_BYTES,
            weight_limit_pass: metrics.weight_bytes <= MAX_BLOCK_WEIGHT,
            hard_vbyte_limit_pass: metrics.vsize_bytes <= MAX_BLOCK_VBYTES,
            active_vbyte_limit_pass: metrics.vsize_bytes as u64 <= active_limit_vbytes,
        },
        value_accounting: ValueAccountingAudit {
            subsidy_atoms,
            fees_atoms: total_fees,
            expected_coinbase_atoms: expected_coinbase,
            actual_coinbase_atoms: actual_coinbase,
            coinbase_exact: actual_coinbase == expected_coinbase,
            archive_fees_atoms: target_record.fees_total_atoms,
            archive_fees_match: target_record.fees_total_atoms == total_fees
                && target_record.fees_miner_atoms == total_fees,
            all_inputs_resolved_once: true,
            falcon_signature_checks: falcon_checks,
            falcon_signature_check_limit: MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
        },
        archive: ArchiveAudit {
            archive_main_chain: target_record.main_chain,
            archive_fully_validated: target_record.fully_validated,
            archive_pruned: target_record.pruned,
            archive_payload_bytes: target_record.payload_length,
            archive_raw_size_bytes: target_record.raw_block_size,
            archive_weight_bytes: target_record.weight_bytes,
            archive_vsize_bytes: target_record.vsize_bytes,
            archive_transaction_count: target_record.tx_count,
            metadata_matches_recalculation: metadata_matches,
            raw_archive_matches_reencoding: raw_archive == block.full_bytes(),
        },
        transactions: target_transactions,
        checks: vec![
            "compiled genesis anchors the replay and matches storage when height zero is indexed",
            "all canonical blocks through the target replayed through full contextual consensus",
            "all UTXO inputs were independently resolved, spent once, and value-balanced",
            "profile-specific signatures and signer references passed consensus replay",
            "transaction fees, signatures, and canonical encodings passed consensus replay and independent checks",
            "coinbase subsidy plus fees is exact",
            "difficulty target, proof of work, parent link, and median-time window are valid",
            "Merkle and witness commitments recompute exactly without mutation or duplicate leaves",
            "raw archive bytes decode and re-encode byte-for-byte",
            "base bytes, raw bytes, weight, and virtual bytes match independent integer arithmetic",
            "active adaptive and hard size limits pass",
        ],
    };

    verify_report(&report)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn parse_cli() -> Result<Cli, String> {
    let mut network = Network::Testnet;
    let mut height = None;
    let mut data_dir = None;
    let mut difficulty_history = false;
    let mut args = env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--network" => {
                let value = args.next().ok_or_else(usage)?;
                network = Network::parse(&value)
                    .ok_or_else(|| format!("unknown network {value}\n{}", usage()))?;
            }
            "--height" => {
                let value = args.next().ok_or_else(usage)?;
                height = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("invalid height {value}\n{}", usage()))?,
                );
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(args.next().ok_or_else(usage)?));
            }
            "--difficulty-history" => difficulty_history = true,
            "--help" | "-h" => return Err(usage()),
            value => return Err(format!("unknown argument {value}\n{}", usage())),
        }
    }
    Ok(Cli {
        network,
        height,
        difficulty_history,
        data_dir,
    })
    .and_then(|cli| {
        if cli.difficulty_history || cli.height.is_some() {
            Ok(cli)
        } else {
            Err(usage())
        }
    })
}

fn usage() -> String {
    String::from(
        "usage: atho-block-audit --network <network> (--height <height> | --difficulty-history) [--data-dir <path>]",
    )
}

fn run_difficulty_history(database: &Database, network: Network) -> Result<(), String> {
    let snapshot = database
        .load_chainstate_snapshot()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| String::from("chainstate snapshot is unavailable"))?;
    let mut previous_blocks = Vec::with_capacity(snapshot.height.saturating_add(1) as usize);
    let mut blocks = Vec::with_capacity(snapshot.height.saturating_add(1) as usize);
    let mut consensus_target_mismatches = Vec::new();
    let mut invalid_pow_heights = Vec::new();
    let mut invalid_target_heights = Vec::new();
    let mut previous_timestamp = None;

    for height in 0..=snapshot.height {
        let record = database
            .load_block_record_by_height(height)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("canonical block metadata missing at height {height}"))?;
        let header = record.header();
        if height > 0 {
            let expected = pow::target_for_next_block_with_timestamp(
                network,
                &previous_blocks,
                header.timestamp,
            );
            if expected != header.difficulty_target_or_bits {
                consensus_target_mismatches.push(height);
            }
        }
        if !pow::target_within_bounds(&header.difficulty_target_or_bits) {
            invalid_target_heights.push(height);
        }
        if !pow::meets_target(&record.block_hash, &header.difficulty_target_or_bits) {
            invalid_pow_heights.push(height);
        }
        blocks.push(DifficultyBlockRecord {
            height,
            timestamp: header.timestamp,
            spacing_seconds: previous_timestamp
                .map(|timestamp| header.timestamp.saturating_sub(timestamp))
                .unwrap_or_default(),
            difficulty_scaled_1e8: pow::difficulty_ratio_scaled(
                &header.difficulty_target_or_bits,
                100_000_000,
            ),
            target: hex::encode(header.difficulty_target_or_bits),
        });
        previous_timestamp = Some(header.timestamp);
        previous_blocks.push(Block {
            header,
            ..Block::default()
        });
    }

    let report = DifficultyHistoryReport {
        network: network.id(),
        tip_height: snapshot.height,
        consensus_target_mismatches,
        invalid_pow_heights,
        invalid_target_heights,
        blocks,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn load_canonical_block(database: &Database, height: u64) -> Result<Block, String> {
    let hash = database
        .load_block_hash_by_height(height)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("canonical hash missing at height {height}"))?;
    let block = database
        .load_block(hash)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("canonical block body missing at height {height}"))?;
    if block.header.height != height || block.header.block_hash() != hash {
        return Err(format!("canonical archive mismatch at height {height}"));
    }
    Ok(block)
}

fn load_raw_block(database: &Database, block_hash: [u8; 48]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut expected_total = None;
    loop {
        let (total, chunk) = database
            .load_block_raw_chunk(block_hash, raw.len(), 64 * 1024)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| String::from("raw block body is unavailable"))?;
        if expected_total
            .replace(total)
            .is_some_and(|expected| expected != total)
        {
            return Err(String::from("raw block length changed during audit"));
        }
        if chunk.is_empty() {
            if raw.len() == total {
                break;
            }
            return Err(String::from(
                "raw block read stopped before the advertised length",
            ));
        }
        raw.extend_from_slice(&chunk);
        if raw.len() == total {
            break;
        }
        if raw.len() > total {
            return Err(String::from(
                "raw block read exceeded the advertised length",
            ));
        }
    }
    Ok(raw)
}

fn coinbase_maturity_met(spent: &AuditUtxo, spend_height: u64, network: Network) -> bool {
    !spent.coinbase
        || confirmation_count_at_height(spent.created_height, spend_height)
            >= consensus_params_for_network(network).coinbase_maturity_blocks
}

fn apply_block_to_audit_utxos(
    block: &Block,
    utxos: &mut BTreeMap<OutPoint, AuditUtxo>,
    collect: bool,
) -> Result<Vec<TransactionAudit>, String> {
    let mut audits = Vec::new();
    let mut block_inputs = BTreeSet::new();
    for (index, transaction) in block.transactions.iter().enumerate() {
        if transaction.is_coinbase() != (index == 0) {
            return Err(format!(
                "invalid coinbase position at height {} transaction {index}",
                block.header.height
            ));
        }
        let output_atoms = transaction
            .checked_output_value_atoms()
            .ok_or_else(|| format!("output overflow at height {}", block.header.height))?;
        let mut input_atoms = 0u64;
        let mut youngest_age = None::<u64>;
        let mut maturity_met = true;
        if index != 0 {
            for input in &transaction.inputs {
                let key = (input.previous_txid, input.output_index);
                if !block_inputs.insert(key) {
                    return Err(format!(
                        "duplicate block input at height {} transaction {index}",
                        block.header.height
                    ));
                }
                let spent = utxos.remove(&key).ok_or_else(|| {
                    format!(
                        "missing audit UTXO at height {} transaction {index}",
                        block.header.height
                    )
                })?;
                let age = block.header.height.saturating_sub(spent.created_height);
                youngest_age = Some(youngest_age.map_or(age, |current| current.min(age)));
                if !coinbase_maturity_met(&spent, block.header.height, block.header.network_id) {
                    maturity_met = false;
                }
                input_atoms = input_atoms
                    .checked_add(spent.value_atoms)
                    .ok_or_else(|| String::from("input value overflow"))?;
            }
        }
        let fee_atoms = if index == 0 {
            None
        } else {
            Some(input_atoms.checked_sub(output_atoms).ok_or_else(|| {
                format!(
                    "transaction overspend at height {} transaction {index}",
                    block.header.height
                )
            })?)
        };

        let txid = transaction.txid();
        for (output_index, output) in transaction.outputs.iter().enumerate() {
            let key = (txid, output_index as u32);
            if utxos
                .insert(
                    key,
                    AuditUtxo {
                        value_atoms: output.value_atoms,
                        created_height: block.header.height,
                        coinbase: index == 0,
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "duplicate audit UTXO at height {} transaction {index}",
                    block.header.height
                ));
            }
        }

        if collect {
            audits.push(transaction_audit(
                index,
                transaction,
                input_atoms,
                output_atoms,
                fee_atoms,
                youngest_age,
                maturity_met,
                block.header.network_id,
            )?);
        }
    }
    Ok(audits)
}

fn transaction_audits_without_spends(block: &Block) -> Result<Vec<TransactionAudit>, String> {
    block
        .transactions
        .iter()
        .enumerate()
        .map(|(index, transaction)| {
            let outputs = transaction
                .checked_output_value_atoms()
                .ok_or_else(|| String::from("output value overflow"))?;
            transaction_audit(
                index,
                transaction,
                0,
                outputs,
                None,
                None,
                true,
                block.header.network_id,
            )
        })
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "the audit record keeps independently measured transaction facts explicit"
)]
fn transaction_audit(
    index: usize,
    transaction: &Transaction,
    input_atoms: u64,
    output_atoms: u64,
    fee_atoms: Option<u64>,
    youngest_age: Option<u64>,
    maturity_met: bool,
    network: Network,
) -> Result<TransactionAudit, String> {
    let minimum_fee = (!transaction.is_coinbase())
        .then(|| tx_policy::minimum_required_fee_atoms(network, transaction));
    let signer_groups = transaction
        .witness_payload()
        .map(|witness| witness.signer_group_count())
        .unwrap_or_default();
    let raw = transaction.full_bytes();
    let decoded = Transaction::from_full_bytes(&raw)
        .ok_or_else(|| format!("transaction {index} canonical decode failed"))?;

    Ok(TransactionAudit {
        index,
        txid: hex::encode(transaction.txid()),
        wtxid: hex::encode(transaction.wtxid()),
        coinbase: transaction.is_coinbase(),
        version: transaction.version,
        lock_time: transaction.lock_time,
        input_count: transaction.inputs.len(),
        output_count: transaction.outputs.len(),
        signer_groups,
        base_size_bytes: transaction.base_size_bytes(),
        raw_size_bytes: transaction.full_size_bytes(),
        witness_bytes: transaction.witness_bytes(),
        weight_bytes: transaction.weight_bytes(),
        vsize_bytes: transaction.vsize_bytes(),
        input_atoms: fee_atoms.map(|_| input_atoms),
        output_atoms,
        fee_atoms,
        minimum_fee_atoms: minimum_fee,
        fee_floor_met: fee_atoms
            .zip(minimum_fee)
            .map(|(fee, minimum)| fee >= minimum),
        youngest_spent_output_age: youngest_age,
        coinbase_maturity_met: fee_atoms.map(|_| maturity_met),
        raw_limit_pass: transaction.full_size_bytes() <= MAX_TRANSACTION_RAW_BYTES,
        vbyte_limit_pass: transaction.vsize_bytes() <= MAX_TRANSACTION_VBYTES,
        canonical_round_trip_exact: decoded == *transaction && decoded.full_bytes() == raw,
    })
}

fn archive_metadata_matches(
    record: &BlockArchiveRecord,
    block: &Block,
    fees: u64,
    raw_size: usize,
    weight: usize,
    vsize: usize,
) -> bool {
    record.height == block.header.height
        && record.block_hash == block.header.block_hash()
        && record.previous_block_hash == block.header.previous_block_hash
        && record.network == block.header.network_id
        && record.merkle_root == block.header.merkle_root
        && record.witness_root == block.header.witness_root
        && record.payload_length as usize == raw_size
        && record.raw_block_size as usize == raw_size
        && record.weight_bytes as usize == weight
        && record.vsize_bytes as usize == vsize
        && record.tx_count as usize == block.transactions.len()
        && record.fees_total_atoms == fees
        && record.fees_miner_atoms == fees
}

fn verify_report(report: &AuditReport) -> Result<(), String> {
    let tx_checks_pass = report.transactions.iter().all(|transaction| {
        transaction.raw_limit_pass
            && transaction.vbyte_limit_pass
            && transaction.canonical_round_trip_exact
            && transaction.fee_floor_met.unwrap_or(true)
            && transaction.coinbase_maturity_met.unwrap_or(true)
    });
    let pass = report.previous_block_hash == report.expected_previous_block_hash
        && report.header.timestamp_valid_against_median
        && report.header.timestamp_not_future_now
        && report.header.target_matches_context
        && report.header.target_within_bounds
        && report.header.proof_of_work_valid
        && report.commitments.merkle_matches
        && !report.commitments.merkle_mutated
        && !report.commitments.duplicate_txids
        && report.commitments.witness_matches
        && !report.commitments.witness_mutated
        && !report.commitments.duplicate_witness_leaves
        && report.serialization.canonical_decode_succeeded
        && report.serialization.canonical_round_trip_exact
        && report.serialization.every_transaction_round_trip_exact
        && report.capacity.raw_limit_pass
        && report.capacity.weight_limit_pass
        && report.capacity.hard_vbyte_limit_pass
        && report.capacity.active_vbyte_limit_pass
        && report.value_accounting.coinbase_exact
        && report.value_accounting.archive_fees_match
        && report.value_accounting.falcon_signature_checks
            <= report.value_accounting.falcon_signature_check_limit
        && report.archive.archive_main_chain
        && report.archive.archive_fully_validated
        && !report.archive.archive_pruned
        && report.archive.metadata_matches_recalculation
        && report.archive.raw_archive_matches_reencoding
        && tx_checks_pass;
    if pass {
        Ok(())
    } else {
        Err(String::from("one or more block-audit invariants failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coinbase_audit_matches_inclusive_consensus_maturity_boundary() {
        let coinbase = AuditUtxo {
            value_atoms: 1,
            created_height: 10,
            coinbase: true,
        };
        assert!(!coinbase_maturity_met(&coinbase, 208, Network::Testnet));
        assert!(coinbase_maturity_met(&coinbase, 209, Network::Testnet));
        assert!(coinbase_maturity_met(&coinbase, 210, Network::Testnet));

        let ordinary = AuditUtxo {
            coinbase: false,
            ..coinbase
        };
        assert!(coinbase_maturity_met(&ordinary, 10, Network::Testnet));
    }
}
