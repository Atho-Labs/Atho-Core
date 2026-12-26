use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::block_size::{next_epoch_block_limit, AdaptiveBlockLimitState};
use atho_core::consensus::pow::{
    block_proof, compare_branch_work, next_block_timestamp_is_valid, target_for_next_block,
};
use atho_core::consensus::signature_work::{EpochState, ResourceUsage};
use atho_core::consensus::subsidy::{cumulative_issued_through_height, get_block_reward_atoms};
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput};
use num_bigint::BigUint;

const ERA_LENGTH: u64 = 1_000_000;
const ERA_REWARDS: [u64; 7] = [
    800_000_000,
    400_000_000,
    200_000_000,
    100_000_000,
    50_000_000,
    25_000_000,
    12_500_000,
];
const TAIL_REWARD: u64 = 6_250_000;
const TAIL_START: u64 = ERA_LENGTH * ERA_REWARDS.len() as u64 + 1;

fn reference_reward(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    if height < TAIL_START {
        return ERA_REWARDS[((height - 1) / ERA_LENGTH) as usize];
    }
    TAIL_REWARD
}

fn reference_supply(height: u64) -> u128 {
    if height == 0 {
        return 0;
    }

    let bootstrap_height = height.min(TAIL_START - 1);
    let mut issued = 0u128;
    for (era, reward) in ERA_REWARDS.into_iter().enumerate() {
        let first = era as u64 * ERA_LENGTH + 1;
        let blocks = if bootstrap_height < first {
            0
        } else {
            (bootstrap_height - first + 1).min(ERA_LENGTH)
        };
        issued += u128::from(blocks) * u128::from(reward);
    }

    let tail_blocks = height
        .saturating_sub(TAIL_START)
        .saturating_add(u64::from(height >= TAIL_START));
    issued + u128::from(tail_blocks) * u128::from(TAIL_REWARD)
}

fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn production_subsidy_matches_independent_piecewise_model() {
    let mut heights = vec![
        0,
        1,
        ERA_LENGTH,
        ERA_LENGTH + 1,
        TAIL_START - 1,
        TAIL_START,
        u64::MAX,
    ];
    for era in 1..=ERA_REWARDS.len() as u64 {
        let boundary = era * ERA_LENGTH;
        heights.extend([boundary - 1, boundary, boundary + 1]);
    }

    let mut state = 0x4154_484f_4d4f_4445;
    for _ in 0..50_000 {
        heights.push(next_random(&mut state));
    }

    for height in heights {
        assert_eq!(
            get_block_reward_atoms(height),
            reference_reward(height),
            "reward mismatch at height {height}"
        );
        assert_eq!(
            cumulative_issued_through_height(height),
            reference_supply(height),
            "supply mismatch at height {height}"
        );
    }
}

#[test]
fn independent_model_keeps_the_tail_forever() {
    assert_eq!(reference_reward(TAIL_START), TAIL_REWARD);
    assert_eq!(reference_reward(u64::MAX), TAIL_REWARD);
    assert!(reference_supply(u64::MAX) > reference_supply(TAIL_START));
}

#[test]
fn chainwork_matches_independent_384_bit_integer_formula() {
    let mut state = 0x5057_4f52_4b41_5544;
    for _ in 0..10_000 {
        let mut target = [0u8; 48];
        for chunk in target.chunks_mut(8) {
            chunk.copy_from_slice(&next_random(&mut state).to_be_bytes());
        }
        if target.iter().all(|byte| *byte == 0) {
            target[47] = 1;
        }

        let target_integer = BigUint::from_bytes_be(&target);
        let reference = ((BigUint::from(1u8) << 384usize) - BigUint::from(1u8) - &target_integer)
            / (&target_integer + BigUint::from(1u8))
            + BigUint::from(1u8);
        assert_eq!(block_proof(&target), reference);
    }
    assert_eq!(block_proof(&[0u8; 48]), BigUint::from(0u8));
}

fn reference_median_time(blocks: &[Block], index: usize) -> u64 {
    let start = index.saturating_add(1).saturating_sub(11);
    let mut timestamps = blocks[start..=index]
        .iter()
        .map(|block| block.header.timestamp)
        .collect::<Vec<_>>();
    timestamps.sort_unstable();
    timestamps[timestamps.len() / 2]
}

fn reference_target_bytes(value: &BigUint) -> [u8; 48] {
    let encoded = value.to_bytes_be();
    assert!(encoded.len() <= 48);
    let mut target = [0u8; 48];
    let offset = target.len() - encoded.len();
    target[offset..].copy_from_slice(&encoded);
    target
}

fn reference_next_target(blocks: &[Block]) -> [u8; 48] {
    const AVERAGING_INTERVALS: usize = 24;
    const TARGET_SPACING_SECONDS: u64 = 35;
    const DAMPING_FACTOR: u64 = 2;
    const MAX_ADJUST_UP_PERCENT: u64 = 32;
    const MAX_ADJUST_DOWN_PERCENT: u64 = 48;

    let non_genesis_start =
        usize::from(blocks.first().is_some_and(|block| block.header.height == 0));
    let window_len = blocks
        .len()
        .saturating_sub(non_genesis_start)
        .min(AVERAGING_INTERVALS);
    assert_eq!(window_len, AVERAGING_INTERVALS);
    let window_start = blocks.len() - window_len;
    let endpoint_index = window_start - 1;
    assert!(endpoint_index + 1 >= 11);

    let expected = AVERAGING_INTERVALS as u64 * TARGET_SPACING_SECONDS;
    let intervals = ((endpoint_index + 1)..blocks.len())
        .map(|index| {
            reference_median_time(blocks, index)
                .saturating_sub(reference_median_time(blocks, index - 1))
        })
        .collect::<Vec<_>>();
    let outage_count = intervals
        .iter()
        .filter(|seconds| **seconds > expected)
        .count();
    let actual = intervals.iter().fold(0u64, |total, seconds| {
        total.saturating_add(if outage_count <= 2 && *seconds > expected {
            TARGET_SPACING_SECONDS
        } else {
            *seconds
        })
    });
    let damped = if actual >= expected {
        expected + (actual - expected) / DAMPING_FACTOR
    } else {
        expected - (expected - actual) / DAMPING_FACTOR
    };
    let minimum = expected * (100 - MAX_ADJUST_UP_PERCENT) / 100;
    let maximum = expected * (100 + MAX_ADJUST_DOWN_PERCENT) / 100;
    let bounded = damped.clamp(minimum, maximum);

    let total = blocks[window_start..]
        .iter()
        .fold(BigUint::from(0u8), |sum, block| {
            sum + BigUint::from_bytes_be(&block.header.difficulty_target_or_bits)
        });
    let average = total / BigUint::from(AVERAGING_INTERVALS as u64);
    let candidate = average * BigUint::from(bounded) / BigUint::from(expected);
    let previous = BigUint::from_bytes_be(
        &blocks
            .last()
            .expect("difficulty history")
            .header
            .difficulty_target_or_bits,
    );
    let hardest = &previous * BigUint::from(100u64 - MAX_ADJUST_UP_PERCENT) / BigUint::from(100u8);
    let easiest =
        &previous * BigUint::from(100u64 + MAX_ADJUST_DOWN_PERCENT) / BigUint::from(100u8);
    reference_target_bytes(&candidate.max(hardest).min(easiest))
}

fn independent_daa_history(spacing: u64) -> Vec<Block> {
    let mut blocks = Vec::new();
    let base_time = 1_700_000_000u64;
    for height in 0..59u64 {
        let timestamp = base_time + height * spacing;
        if let Some(previous) = blocks.last() {
            let previous_index = blocks.len() - 1;
            let median = reference_median_time(&blocks, previous_index);
            assert!(timestamp > median);
            assert!(timestamp <= median + 1_800);
            assert_eq!(previous.header.height + 1, height);
        }
        let mut target = [0u8; 48];
        target[2] = 0x10 + (height % 4) as u8;
        target[47] = height as u8;
        blocks.push(Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                timestamp,
                difficulty_target_or_bits: target,
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                nonce: 0,
            },
            ..Block::default()
        });
    }
    blocks
}

#[test]
fn production_daa_matches_independent_30_minute_integer_model() {
    for spacing in [1, 35, 140] {
        let blocks = independent_daa_history(spacing);
        assert_eq!(
            target_for_next_block(Network::Mainnet, &blocks),
            reference_next_target(&blocks),
            "DAA mismatch at {spacing}-second spacing"
        );
    }
}

#[test]
fn timestamps_match_independent_median_boundaries() {
    let history = independent_daa_history(35);
    let median = reference_median_time(&history, history.len() - 1);
    for timestamp in [median, median + 1, median + 1_800, median + 1_801] {
        let expected = timestamp > median;
        assert_eq!(next_block_timestamp_is_valid(&history, timestamp), expected);
    }
    let mut testnet = history.clone();
    for (height, block) in testnet.iter_mut().enumerate() {
        block.header.network_id = Network::Testnet;
        block.header.height = height as u64;
    }
    let testnet_median = reference_median_time(&testnet, testnet.len() - 1);
    assert!(next_block_timestamp_is_valid(
        &testnet,
        testnet_median + 1_800
    ));
    assert!(next_block_timestamp_is_valid(
        &testnet,
        testnet_median + 1_801
    ));
    assert!(!next_block_timestamp_is_valid(&[], 0));
    assert!(next_block_timestamp_is_valid(&[], 1));
    let mut overflow_history = history;
    for block in &mut overflow_history {
        block.header.timestamp = u64::MAX;
    }
    assert!(!next_block_timestamp_is_valid(&overflow_history, u64::MAX));
}

#[test]
fn production_daa_matches_independent_isolated_outage_model() {
    let mut blocks = independent_daa_history(35);
    for block in blocks.iter_mut().skip(35) {
        block.header.timestamp = block.header.timestamp.saturating_add(86_400);
    }

    assert_eq!(
        target_for_next_block(Network::Mainnet, &blocks),
        reference_next_target(&blocks)
    );
}

#[test]
fn block_weight_and_adaptive_limit_match_independent_arithmetic() {
    let tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous_txid: [0x11; 48],
            output_index: 7,
            unlocking_script: vec![0x51],
        }],
        outputs: vec![TxOutput {
            value_atoms: 12_345,
            locking_script: vec![0xaa, 0xbb],
        }],
        lock_time: 9,
        witness: vec![0; 1_000],
    };
    let block = Block {
        transactions: vec![tx],
        ..Block::default()
    };
    let metrics = block.size_metrics();
    // 331-byte header, u32 block count, u32 tx length, 85-byte base tx,
    // 1,091-byte full tx. Witness is charged once rather than four times.
    assert_eq!(metrics.base_size_bytes, 424);
    assert_eq!(metrics.raw_size_bytes, 1_430);
    assert_eq!(metrics.weight_bytes, 2_702);
    assert_eq!(metrics.vsize_bytes, 676);

    let initial = AdaptiveBlockLimitState::default();
    assert_eq!(initial.current_limit_vbytes, 1_000_000);
    let epoch_capacity = 864u64 * 1_000_000;
    let below_expand = epoch_capacity * 8_500 / 10_000 - 1;
    let at_expand = below_expand + 1;
    assert_eq!(next_epoch_block_limit(1_000_000, below_expand), 1_000_000);
    assert_eq!(next_epoch_block_limit(1_000_000, at_expand), 1_000_480);
    let midpoint_capacity = 864u64 * 2_000_000;
    assert_eq!(
        next_epoch_block_limit(2_000_000, midpoint_capacity),
        2_000_240
    );
    let just_above_shrink = epoch_capacity * 3_500 / 10_000 + 1;
    assert_eq!(
        next_epoch_block_limit(1_000_000, just_above_shrink),
        1_000_000
    );
    // Independent synthetic resource vectors: 734 full blocks plus 400,000
    // vbytes is exactly 85% of an 864-block epoch. No impossible oversized
    // single block or skipped-height byte-only helper may stand in for replay.
    let mut state = EpochState::default();
    for height in 0..864 {
        assert_eq!(state.active_vbytes, 1_000_000);
        let used = if height < 734 {
            1_000_000
        } else if height == 734 {
            400_000
        } else {
            0
        };
        state = state
            .connected(
                height,
                ResourceUsage {
                    raw_bytes: used,
                    weight: used * 4,
                    vbytes: used,
                    work: 0,
                },
            )
            .expect("sequential bounded resource model")
            .state;
    }
    assert_eq!(state.active_vbytes, 1_000_480);
    assert_eq!(state.numerator, 0);
    assert_eq!(state.next_height, 864);
}

#[test]
fn chainwork_known_answers_and_additivity() {
    let mut target_one = [0u8; 48];
    target_one[47] = 1;
    assert_eq!(block_proof(&target_one), BigUint::from(1u8) << 383usize);
    assert_eq!(block_proof(&[0xff; 48]), BigUint::from(1u8));
    let harder_branch = block_proof(&target_one) + block_proof(&target_one);
    let easier_branch = block_proof(&[0xff; 48]) + block_proof(&[0xff; 48]);
    assert!(harder_branch > easier_branch);

    let mut hard_block = Block::default();
    hard_block.header.difficulty_target_or_bits = target_one;
    let mut easy_block = Block::default();
    easy_block.header.difficulty_target_or_bits = [0xff; 48];
    assert!(compare_branch_work(&[hard_block.clone()], &[easy_block.clone(), easy_block]).is_gt());
    assert!(compare_branch_work(&[hard_block.clone()], &[hard_block]).is_eq());
}
