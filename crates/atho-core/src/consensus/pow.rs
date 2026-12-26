// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho proof-of-work difficulty and chainwork utilities.
//!
//! This module implements the deterministic target retargeting rules, target
//! comparison helpers, and chainwork ordering used for branch selection.
//!
//! CONSENSUS: Every function here must produce identical results across nodes
//! for the same ordered block history.
use crate::block::Block;
#[cfg(test)]
use crate::block::BlockHeader;
use crate::constants::{
    POW_AVERAGING_WINDOW_BLOCKS, POW_AVERAGING_WINDOW_TIMESPAN_SECONDS, POW_DAMPING_FACTOR,
    POW_MAX_ADJUST_DOWN_PERCENT, POW_MAX_ADJUST_UP_PERCENT, POW_MEDIAN_WINDOW_BLOCKS,
    POW_RETARGET_INTERVAL_BLOCKS, TARGET_BLOCK_TIME_SECONDS,
};
use crate::network::Network;
use hex_literal::hex;
use num_bigint::BigUint;
use num_traits::Zero;
use std::cmp::Ordering;

/// Static proof-of-work tuning knobs shared across all networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofOfWork {
    pub target_block_time_seconds: u64,
    pub retarget_interval_blocks: u64,
    pub averaging_window_blocks: u64,
    pub median_window_blocks: u64,
    pub damping_factor: u64,
    pub max_adjust_up_percent: u64,
    pub max_adjust_down_percent: u64,
}

/// Network-specific difficulty target bounds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DifficultyTargetProfile {
    pub genesis_target: [u8; 48],
    pub min_difficulty_target: [u8; 48],
    pub max_difficulty_target: [u8; 48],
    pub standard_transaction_allocation_bps: u16,
}

pub const POW_PROFILE: ProofOfWork = ProofOfWork {
    target_block_time_seconds: TARGET_BLOCK_TIME_SECONDS,
    retarget_interval_blocks: POW_RETARGET_INTERVAL_BLOCKS,
    averaging_window_blocks: POW_AVERAGING_WINDOW_BLOCKS,
    median_window_blocks: POW_MEDIAN_WINDOW_BLOCKS,
    damping_factor: POW_DAMPING_FACTOR,
    max_adjust_up_percent: POW_MAX_ADJUST_UP_PERCENT,
    max_adjust_down_percent: POW_MAX_ADJUST_DOWN_PERCENT,
};

pub const SHA3_384_HASH_BITS: usize = 384;
pub const SHA3_384_HASH_HEX_CHARS: usize = 96;
pub const DIFFICULTY_PROFILE: DifficultyTargetProfile = DifficultyTargetProfile {
    genesis_target: hex!("0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
    min_difficulty_target: hex!("0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
    max_difficulty_target: hex!("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000FFF"),
    standard_transaction_allocation_bps: 9_500,
};

/// Public-network launch target: exactly twice the work of the minimum target.
pub const PUBLIC_NETWORK_INITIAL_TARGET: [u8; 48] =
    hex!("00007FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
pub const MAINNET_INITIAL_TARGET: [u8; 48] = PUBLIC_NETWORK_INITIAL_TARGET;
pub const TESTNET_INITIAL_TARGET: [u8; 48] = PUBLIC_NETWORK_INITIAL_TARGET;
pub const REGNET_INITIAL_TARGET: [u8; 48] = DIFFICULTY_PROFILE.genesis_target;
pub const PRUNETEST_INITIAL_TARGET: [u8; 48] = DIFFICULTY_PROFILE.min_difficulty_target;

/// Consensus activation for the stalled-chain timestamp and retarget fix.
///
/// Every reset network uses the hardened rules for its first mineable block.
pub const MAINNET_STALL_HARDENING_ACTIVATION_HEIGHT: u64 = 1;
pub const TESTNET_STALL_HARDENING_ACTIVATION_HEIGHT: u64 = 1;
pub const REGNET_STALL_HARDENING_ACTIVATION_HEIGHT: u64 = 1;
pub const PRUNETEST_STALL_HARDENING_ACTIVATION_HEIGHT: u64 = 1;

/// Returns the expected retarget timespan for the configured averaging window.
pub fn expected_timespan_seconds() -> u64 {
    POW_AVERAGING_WINDOW_TIMESPAN_SECONDS
}

fn bootstrap_expected_timespan_seconds(window_blocks: usize) -> u64 {
    POW_PROFILE
        .target_block_time_seconds
        .saturating_mul(window_blocks.saturating_sub(1) as u64)
}

pub const fn stall_hardening_activation_height(network: Network) -> u64 {
    match network {
        Network::Mainnet => MAINNET_STALL_HARDENING_ACTIVATION_HEIGHT,
        Network::Testnet => TESTNET_STALL_HARDENING_ACTIVATION_HEIGHT,
        Network::Regnet => REGNET_STALL_HARDENING_ACTIVATION_HEIGHT,
        Network::Prunetest => PRUNETEST_STALL_HARDENING_ACTIVATION_HEIGHT,
    }
}

fn next_height_from_blocks(previous_blocks: &[Block]) -> u64 {
    previous_blocks
        .last()
        .map(|block| block.header.height.saturating_add(1))
        .unwrap_or_default()
}

fn stall_hardening_active(network: Network, previous_blocks: &[Block]) -> bool {
    next_height_from_blocks(previous_blocks) >= stall_hardening_activation_height(network)
}

fn hardened_observed_timespan(intervals: &[u64]) -> u64 {
    const MAX_ISOLATED_OUTAGE_INTERVALS: usize = 2;
    let outage_intervals = intervals
        .iter()
        .filter(|seconds| **seconds > expected_timespan_seconds())
        .count();
    intervals.iter().fold(0u64, |total, seconds| {
        let effective = if outage_intervals <= MAX_ISOLATED_OUTAGE_INTERVALS
            && *seconds > expected_timespan_seconds()
        {
            POW_PROFILE.target_block_time_seconds
        } else {
            *seconds
        };
        total.saturating_add(effective)
    })
}

/// Clamps a signed difficulty delta to a configured absolute limit.
pub fn clamp_difficulty_delta(current: i64, change: i64, limit: i64) -> i64 {
    let next = current.saturating_add(change);
    if next > limit {
        limit
    } else if next < -limit {
        -limit
    } else {
        next
    }
}

/// Returns the initial target for the selected network.
pub fn initial_target_for_network(network: Network) -> [u8; 48] {
    match network {
        Network::Mainnet => MAINNET_INITIAL_TARGET,
        Network::Testnet => TESTNET_INITIAL_TARGET,
        Network::Regnet => REGNET_INITIAL_TARGET,
        Network::Prunetest => PRUNETEST_INITIAL_TARGET,
    }
}

/// Returns the target committed by a block at the given height.
pub fn target_for_height(network: Network, height: u64) -> [u8; 48] {
    if height == 0 {
        DIFFICULTY_PROFILE.genesis_target
    } else {
        initial_target_for_network(network)
    }
}

fn target_to_biguint(target: &[u8; 48]) -> BigUint {
    BigUint::from_bytes_be(target)
}

fn biguint_to_target(value: &BigUint) -> [u8; 48] {
    let bytes = value.to_bytes_be();
    let mut out = [0u8; 48];
    let out_len = out.len();
    if bytes.len() >= out_len {
        out.copy_from_slice(&bytes[bytes.len() - out_len..]);
    } else {
        out[out_len - bytes.len()..].copy_from_slice(&bytes);
    }
    out
}

/// Returns the exact amount of cumulative chainwork represented by one target.
pub fn block_proof(target: &[u8; 48]) -> BigUint {
    let target = target_to_biguint(target);
    if target.is_zero() {
        return BigUint::zero();
    }
    let numerator = (BigUint::from(1u8) << SHA3_384_HASH_BITS) - BigUint::from(1u8) - &target;
    (numerator / (&target + BigUint::from(1u8))) + BigUint::from(1u8)
}

/// Returns the canonical proof-of-work contribution for one difficulty target.
///
/// CONSENSUS: Branch selection accumulates this exact quantity when comparing
/// competing histories. Any caller must use the same target bytes validators
/// checked for the block header itself.
pub fn block_proof_work(target: &[u8; 48]) -> BigUint {
    block_proof(target)
}

fn median_u64(values: &[u64]) -> u64 {
    debug_assert!(!values.is_empty());
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

#[cfg(test)]
fn median_time_past_headers(headers: &[BlockHeader], index: usize) -> u64 {
    let span = POW_PROFILE.median_window_blocks as usize;
    let start = index.saturating_add(1).saturating_sub(span);
    let timestamps: Vec<u64> = headers[start..=index]
        .iter()
        .map(|header| header.timestamp)
        .collect();
    median_u64(&timestamps)
}

fn median_time_past_blocks(blocks: &[Block], index: usize) -> u64 {
    let span = POW_PROFILE.median_window_blocks as usize;
    let start = index.saturating_add(1).saturating_sub(span);
    let timestamps: Vec<u64> = blocks[start..=index]
        .iter()
        .map(|block| block.header.timestamp)
        .collect();
    median_u64(&timestamps)
}

fn bounded_actual_timespan(actual_timespan: u64, target_timespan: u64) -> u64 {
    let target = target_timespan;
    let min_actual =
        target.saturating_mul(100u64.saturating_sub(POW_PROFILE.max_adjust_up_percent)) / 100;
    let max_actual =
        target.saturating_mul(100u64.saturating_add(POW_PROFILE.max_adjust_down_percent)) / 100;
    let damped = if actual_timespan >= target {
        target.saturating_add((actual_timespan - target) / POW_PROFILE.damping_factor)
    } else {
        target.saturating_sub((target - actual_timespan) / POW_PROFILE.damping_factor)
    };
    damped.clamp(min_actual, max_actual)
}

#[cfg(test)]
fn mean_target_headers(headers: &[BlockHeader]) -> BigUint {
    let mut total = BigUint::zero();
    for header in headers {
        total += target_to_biguint(&header.difficulty_target_or_bits);
    }
    total / BigUint::from(headers.len() as u64)
}

fn mean_target_blocks(blocks: &[Block]) -> BigUint {
    let mut total = BigUint::zero();
    for block in blocks {
        total += target_to_biguint(&block.header.difficulty_target_or_bits);
    }
    total / BigUint::from(blocks.len() as u64)
}

/// Applies the consensus per-block adjustment envelope to a candidate target.
///
/// The elapsed-time multiplier is intentionally bounded before it scales the
/// window mean, but the mean can be materially different from the tip target
/// during a hashrate transition. This final envelope makes the named 32%/48%
/// limits true of the actual consecutive targets committed to block headers.
fn clamp_target_to_previous(candidate: [u8; 48], previous: &[u8; 48]) -> [u8; 48] {
    let previous = target_to_biguint(previous);
    let hardest = (&previous
        * BigUint::from(100u64.saturating_sub(POW_PROFILE.max_adjust_up_percent)))
        / BigUint::from(100u8);
    let easiest = (&previous
        * BigUint::from(100u64.saturating_add(POW_PROFILE.max_adjust_down_percent)))
        / BigUint::from(100u8);
    let candidate = target_to_biguint(&clamp_target(candidate));
    let bounded = candidate.max(hardest).min(easiest);
    clamp_target(biguint_to_target(&bounded))
}

#[cfg(test)]
fn next_target_from_headers(network: Network, headers: &[BlockHeader]) -> [u8; 48] {
    let averaging_window = POW_PROFILE.averaging_window_blocks as usize;
    let non_genesis_start = usize::from(headers.first().is_some_and(|header| header.height == 0));
    let window_len = headers
        .len()
        .saturating_sub(non_genesis_start)
        .min(averaging_window);
    if window_len < 2 {
        return initial_target_for_network(network);
    }

    let window = &headers[headers.len() - window_len..];
    let tip_index = headers.len() - 1;
    let window_start = headers.len() - window_len;
    let mtp_endpoint = window_start.checked_sub(1).filter(|index| {
        window_len == averaging_window
            && index.saturating_add(1) >= POW_PROFILE.median_window_blocks as usize
    });
    let (actual_timespan, expected_timespan) = if let Some(endpoint_index) = mtp_endpoint {
        let tip_mtp = median_time_past_headers(headers, tip_index);
        let endpoint_mtp = median_time_past_headers(headers, endpoint_index);
        (
            tip_mtp.saturating_sub(endpoint_mtp),
            expected_timespan_seconds(),
        )
    } else {
        // Bootstrap uses direct first/last spacing until both MTP endpoints have
        // complete windows. This avoids a deterministic launch-time bias.
        let expected = bootstrap_expected_timespan_seconds(window_len);
        let actual = headers[tip_index]
            .timestamp
            .saturating_sub(headers[window_start].timestamp);
        (actual, expected)
    };
    let bounded_timespan = bounded_actual_timespan(actual_timespan, expected_timespan);
    let average_target = mean_target_headers(window);
    let threshold =
        (average_target * BigUint::from(bounded_timespan)) / BigUint::from(expected_timespan);
    clamp_target_to_previous(
        biguint_to_target(&threshold),
        &headers[tip_index].difficulty_target_or_bits,
    )
}

fn next_target_from_blocks(network: Network, blocks: &[Block]) -> [u8; 48] {
    let averaging_window = POW_PROFILE.averaging_window_blocks as usize;
    let non_genesis_start =
        usize::from(blocks.first().is_some_and(|block| block.header.height == 0));
    let window_len = blocks
        .len()
        .saturating_sub(non_genesis_start)
        .min(averaging_window);
    if window_len < 2 {
        return initial_target_for_network(network);
    }

    let window = &blocks[blocks.len() - window_len..];
    let tip_index = blocks.len() - 1;
    let window_start = blocks.len() - window_len;
    let mtp_endpoint = window_start.checked_sub(1).filter(|index| {
        window_len == averaging_window
            && index.saturating_add(1) >= POW_PROFILE.median_window_blocks as usize
    });
    let hardened = stall_hardening_active(network, blocks);
    let (actual_timespan, expected_timespan) = if let Some(endpoint_index) = mtp_endpoint {
        let tip_mtp = median_time_past_blocks(blocks, tip_index);
        let endpoint_mtp = median_time_past_blocks(blocks, endpoint_index);
        let actual = if hardened {
            let intervals = ((endpoint_index + 1)..=tip_index)
                .map(|index| {
                    let current = median_time_past_blocks(blocks, index);
                    let previous = median_time_past_blocks(blocks, index - 1);
                    current.saturating_sub(previous)
                })
                .collect::<Vec<_>>();
            hardened_observed_timespan(&intervals)
        } else {
            tip_mtp.saturating_sub(endpoint_mtp)
        };
        (actual, expected_timespan_seconds())
    } else {
        let actual = if hardened {
            let intervals = ((window_start + 1)..=tip_index)
                .map(|index| {
                    blocks[index]
                        .header
                        .timestamp
                        .saturating_sub(blocks[index - 1].header.timestamp)
                })
                .collect::<Vec<_>>();
            hardened_observed_timespan(&intervals)
        } else {
            blocks[tip_index]
                .header
                .timestamp
                .saturating_sub(blocks[window_start].header.timestamp)
        };
        (actual, bootstrap_expected_timespan_seconds(window_len))
    };
    let bounded_timespan = bounded_actual_timespan(actual_timespan, expected_timespan);
    let average_target = mean_target_blocks(window);
    let threshold =
        (average_target * BigUint::from(bounded_timespan)) / BigUint::from(expected_timespan);
    clamp_target_to_previous(
        biguint_to_target(&threshold),
        &blocks[tip_index].header.difficulty_target_or_bits,
    )
}

/// Computes the next required target from historical block headers.
pub fn target_for_next_block(network: Network, previous_blocks: &[Block]) -> [u8; 48] {
    let next_timestamp = previous_blocks
        .last()
        .map(|block| {
            block
                .header
                .timestamp
                .saturating_add(POW_PROFILE.target_block_time_seconds)
        })
        .unwrap_or_default();
    target_for_next_block_with_timestamp(network, previous_blocks, next_timestamp)
}

/// Computes the next required target from historical block headers and the
/// candidate block timestamp being validated or mined.
pub fn target_for_next_block_with_timestamp(
    network: Network,
    previous_blocks: &[Block],
    _next_timestamp: u64,
) -> [u8; 48] {
    next_target_from_blocks(network, previous_blocks)
}

/// Computes cumulative chainwork for a block sequence.
pub fn accumulated_chain_work(blocks: &[Block]) -> BigUint {
    let mut total = BigUint::zero();
    for block in blocks {
        total += block_proof(&block.header.difficulty_target_or_bits);
    }
    total
}

/// Converts a target into a user-facing scaled difficulty ratio.
pub fn difficulty_ratio_scaled(target: &[u8; 48], scale: u64) -> u64 {
    let target = target_to_biguint(target);
    if target.is_zero() {
        return u64::MAX;
    }
    let numerator =
        target_to_biguint(&DIFFICULTY_PROFILE.min_difficulty_target) * BigUint::from(scale);
    let ratio = numerator / target;
    u64::try_from(ratio).unwrap_or(u64::MAX)
}

/// Estimates average network hash rate from an ordered block history.
pub fn estimated_hashes_per_second(blocks: &[Block]) -> u64 {
    if blocks.len() < 2 {
        return 0;
    }
    let elapsed = blocks
        .last()
        .map(|block| block.header.timestamp)
        .unwrap_or_default()
        .saturating_sub(
            blocks
                .first()
                .map(|block| block.header.timestamp)
                .unwrap_or_default(),
        );
    if elapsed == 0 {
        return 0;
    }
    let work = accumulated_chain_work(blocks) / BigUint::from(elapsed);
    u64::try_from(work).unwrap_or(u64::MAX)
}

/// Compares two branches using accumulated proof of work only.
///
/// Equal-work branches compare equal. A node keeps the branch it accepted
/// first until another branch proves strictly more work, avoiding needless
/// same-work tip flips caused only by height or hash ordering.
pub fn compare_branch_work(candidate: &[Block], current: &[Block]) -> Ordering {
    let candidate_work = accumulated_chain_work(candidate);
    let current_work = accumulated_chain_work(current);
    candidate_work.cmp(&current_work)
}

/// Returns `true` when the candidate branch should replace the current tip.
pub fn branch_is_preferred(candidate: &[Block], current: &[Block]) -> bool {
    compare_branch_work(candidate, current).is_gt()
}

/// Returns the median time past of the current tip, if any history exists.
pub fn median_time_past_from_blocks(previous_blocks: &[Block]) -> Option<u64> {
    if previous_blocks.is_empty() {
        return None;
    }
    Some(median_time_past_blocks(
        previous_blocks,
        previous_blocks.len() - 1,
    ))
}

/// Returns the minimum valid timestamp for the next block.
pub fn minimum_next_block_timestamp(previous_blocks: &[Block]) -> Option<u64> {
    median_time_past_from_blocks(previous_blocks).and_then(|timestamp| timestamp.checked_add(1))
}

/// Returns the maximum consensus-valid timestamp for the next block.
pub fn maximum_next_block_timestamp(previous_blocks: &[Block]) -> Option<u64> {
    previous_blocks.last().map(|_| u64::MAX)
}

/// Returns whether a candidate timestamp satisfies the deterministic MTP lower bound.
pub fn next_block_timestamp_is_valid(previous_blocks: &[Block], timestamp: u64) -> bool {
    if previous_blocks.is_empty() {
        return timestamp != 0;
    }
    let Some(minimum) = minimum_next_block_timestamp(previous_blocks) else {
        return false;
    };
    let Some(maximum) = maximum_next_block_timestamp(previous_blocks) else {
        return false;
    };
    timestamp >= minimum && timestamp <= maximum
}

/// Returns `true` when the target respects the configured difficulty bounds.
pub fn target_within_bounds(target: &[u8; 48]) -> bool {
    target >= &DIFFICULTY_PROFILE.max_difficulty_target
        && target <= &DIFFICULTY_PROFILE.min_difficulty_target
}

/// Returns `true` when the block hash meets the required target.
///
/// CONSENSUS: Atho accepts hashes that are exactly equal to the target.
pub fn meets_target(hash: &[u8; 48], target: &[u8; 48]) -> bool {
    hash <= target
}

/// Clamps an arbitrary target into the network-wide difficulty bounds.
pub fn clamp_target(target: [u8; 48]) -> [u8; 48] {
    if target < DIFFICULTY_PROFILE.max_difficulty_target {
        DIFFICULTY_PROFILE.max_difficulty_target
    } else if target > DIFFICULTY_PROFILE.min_difficulty_target {
        DIFFICULTY_PROFILE.min_difficulty_target
    } else {
        target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_profile_matches_reference_timing() {
        assert_eq!(POW_PROFILE.target_block_time_seconds, 35);
        assert_eq!(POW_PROFILE.retarget_interval_blocks, 1);
        assert_eq!(POW_PROFILE.averaging_window_blocks, 24);
        assert_eq!(POW_PROFILE.median_window_blocks, 11);
        assert_eq!(POW_PROFILE.damping_factor, 2);
        assert_eq!(POW_PROFILE.max_adjust_up_percent, 32);
        assert_eq!(POW_PROFILE.max_adjust_down_percent, 48);
        assert_eq!(SHA3_384_HASH_BITS, 384);
        assert_eq!(SHA3_384_HASH_HEX_CHARS, 96);
        assert_eq!(
            DIFFICULTY_PROFILE.standard_transaction_allocation_bps,
            9_500
        );
    }

    #[test]
    fn expected_timespan_is_derived_from_target_block_time() {
        assert_eq!(expected_timespan_seconds(), 840);
        assert_eq!(
            expected_timespan_seconds(),
            POW_PROFILE.averaging_window_blocks * POW_PROFILE.target_block_time_seconds
        );
    }

    #[test]
    fn public_networks_launch_at_exactly_twice_minimum_work() {
        let launch = target_to_biguint(&PUBLIC_NETWORK_INITIAL_TARGET);
        let minimum = target_to_biguint(&DIFFICULTY_PROFILE.min_difficulty_target);
        assert_eq!(launch * 2u8 + 1u8, minimum);
        assert_eq!(
            initial_target_for_network(Network::Mainnet),
            PUBLIC_NETWORK_INITIAL_TARGET
        );
        assert_eq!(
            initial_target_for_network(Network::Testnet),
            PUBLIC_NETWORK_INITIAL_TARGET
        );
    }

    #[test]
    fn damping_and_adjustment_bounds_match_named_directions() {
        let target = expected_timespan_seconds();
        let minimum = target * 68 / 100;
        let maximum = target * 148 / 100;
        let last_raw_below_minimum = target.saturating_sub(2 * (target - minimum));
        let first_raw_at_maximum = target.saturating_add(2 * (maximum - target));

        assert_eq!(bounded_actual_timespan(0, target), minimum);
        assert_eq!(
            bounded_actual_timespan(last_raw_below_minimum, target),
            minimum
        );
        assert_eq!(
            bounded_actual_timespan(last_raw_below_minimum + 2, target),
            minimum + 1
        );
        assert_eq!(bounded_actual_timespan(target, target), target);
        assert_eq!(
            bounded_actual_timespan(first_raw_at_maximum - 2, target),
            maximum - 1
        );
        assert_eq!(
            bounded_actual_timespan(first_raw_at_maximum, target),
            maximum
        );
        assert_eq!(bounded_actual_timespan(u64::MAX, target), maximum);
    }

    #[test]
    fn final_adjustment_envelope_is_relative_to_the_previous_target() {
        let mut previous = [0u8; 48];
        previous[2] = 0x10;
        let previous_value = target_to_biguint(&previous);

        let hardest = clamp_target_to_previous([0u8; 48], &previous);
        assert_eq!(
            hardest,
            biguint_to_target(
                &(previous_value.clone()
                    * BigUint::from(100u64 - POW_PROFILE.max_adjust_up_percent)
                    / BigUint::from(100u8))
            )
        );

        let easiest = clamp_target_to_previous([0xff; 48], &previous);
        assert_eq!(
            easiest,
            biguint_to_target(
                &(previous_value * BigUint::from(100u64 + POW_PROFILE.max_adjust_down_percent)
                    / BigUint::from(100u8))
            )
        );
    }

    #[test]
    fn consecutive_targets_respect_envelope_through_fast_blocks_and_pause() {
        let mut blocks = Vec::new();
        let mut timestamp = 1_700_000_000u64;
        for height in 0..140u64 {
            if height > 0 {
                timestamp = timestamp.saturating_add(if height == 80 { 1_518 } else { 1 });
            }
            let target = if height == 0 {
                initial_target_for_network(Network::Testnet)
            } else {
                target_for_next_block(Network::Testnet, &blocks)
            };
            if let Some(previous) = blocks.last() {
                let previous_target = target_to_biguint(&previous.header.difficulty_target_or_bits);
                let current_target = target_to_biguint(&target);
                let hardest = &previous_target
                    * BigUint::from(100u64 - POW_PROFILE.max_adjust_up_percent)
                    / BigUint::from(100u8);
                let easiest = &previous_target
                    * BigUint::from(100u64 + POW_PROFILE.max_adjust_down_percent)
                    / BigUint::from(100u8);
                assert!(current_target >= hardest, "height={height}");
                assert!(current_target <= easiest, "height={height}");
            }
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Testnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp,
                    difficulty_target_or_bits: target,
                    nonce: height,
                },
                ..Block::default()
            });
        }
    }

    #[test]
    fn four_x_hashrate_step_hardens_within_sixty_blocks() {
        let mut blocks = Vec::new();
        let mut timestamp = 1_700_000_000u64;
        for height in 0..40u64 {
            let target = if height == 0 {
                initial_target_for_network(Network::Mainnet)
            } else {
                target_for_next_block(Network::Mainnet, &blocks)
            };
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp,
                    difficulty_target_or_bits: target,
                    nonce: height,
                },
                ..Block::default()
            });
            timestamp = timestamp.saturating_add(POW_PROFILE.target_block_time_seconds);
        }

        let before = target_to_biguint(
            &blocks
                .last()
                .expect("stable history")
                .header
                .difficulty_target_or_bits,
        );
        timestamp = blocks.last().expect("stable history").header.timestamp;
        for _ in 0..60 {
            let height = blocks.last().expect("history").header.height + 1;
            let target = target_for_next_block(Network::Mainnet, &blocks);
            timestamp =
                timestamp.saturating_add(POW_PROFILE.target_block_time_seconds.saturating_div(4));
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp,
                    difficulty_target_or_bits: target,
                    nonce: height,
                },
                ..Block::default()
            });
        }
        let after = target_to_biguint(
            &blocks
                .last()
                .expect("fast history")
                .header
                .difficulty_target_or_bits,
        );
        assert!(after * BigUint::from(4u8) <= before);
    }

    #[test]
    fn full_window_observes_exactly_twenty_four_intervals() {
        let mut starting_target = [0u8; 48];
        starting_target[2] = 0x10;
        let blocks = (0..(POW_PROFILE.averaging_window_blocks + POW_PROFILE.median_window_blocks))
            .map(|height| Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000_000
                        + height.saturating_mul(POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            })
            .collect::<Vec<_>>();

        assert_eq!(
            target_for_next_block(Network::Mainnet, &blocks),
            starting_target
        );
    }

    #[test]
    fn clamp_difficulty_delta_limits_changes() {
        assert_eq!(clamp_difficulty_delta(10, 3, 12), 12);
        assert_eq!(clamp_difficulty_delta(10, -20, 12), -10);
        assert_eq!(clamp_difficulty_delta(0, 5, 12), 5);
    }

    #[test]
    fn difficulty_targets_clamp_and_validate() {
        assert!(target_within_bounds(&initial_target_for_network(
            Network::Mainnet
        )));
        assert!(target_within_bounds(&target_for_height(
            Network::Mainnet,
            0
        )));
        assert!(target_within_bounds(&initial_target_for_network(
            Network::Testnet
        )));
        assert_eq!(
            target_to_biguint(&initial_target_for_network(Network::Testnet)) * BigUint::from(2u8),
            target_to_biguint(&DIFFICULTY_PROFILE.min_difficulty_target) - BigUint::from(1u8)
        );
        assert!(target_within_bounds(&initial_target_for_network(
            Network::Regnet
        )));
        assert!(target_within_bounds(&initial_target_for_network(
            Network::Prunetest
        )));
        assert_eq!(
            clamp_target([0xFF; 48]),
            DIFFICULTY_PROFILE.min_difficulty_target
        );
        assert_eq!(
            clamp_target([0x00; 48]),
            DIFFICULTY_PROFILE.max_difficulty_target
        );
    }

    #[test]
    fn next_target_stays_within_bounds() {
        let mut blocks = Vec::new();
        for height in 0..POW_PROFILE.averaging_window_blocks {
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: height.saturating_mul(POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: initial_target_for_network(Network::Mainnet),
                    nonce: 0,
                },
                ..Block::default()
            });
        }

        let target = target_for_next_block(Network::Mainnet, &blocks);
        assert!(target_within_bounds(&target));
    }

    #[test]
    fn next_target_changes_with_block_spacing() {
        let mut on_time = Vec::new();
        let mut slow = Vec::new();
        let starting_target = DIFFICULTY_PROFILE.max_difficulty_target;
        for height in 0..(POW_PROFILE.averaging_window_blocks + POW_PROFILE.median_window_blocks) {
            on_time.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: height.saturating_mul(POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            });
            slow.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: height.saturating_mul(POW_PROFILE.target_block_time_seconds * 2),
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            });
        }

        let on_time_target = target_for_next_block(Network::Mainnet, &on_time);
        let slow_target = target_for_next_block(Network::Mainnet, &slow);
        assert!(target_within_bounds(&on_time_target));
        assert!(target_within_bounds(&slow_target));
        assert!(slow_target > on_time_target);
    }

    #[test]
    fn extreme_hashrate_spikes_are_damped_and_clamped() {
        let mut starting_target = [0u8; 48];
        starting_target[2] = 0x10;
        let history_len = POW_PROFILE.averaging_window_blocks + POW_PROFILE.median_window_blocks;
        let history = |spacing: u64| {
            (0..history_len)
                .map(|height| Block {
                    header: BlockHeader {
                        version: 1,
                        network_id: Network::Mainnet,
                        height,
                        previous_block_hash: [0; 48],
                        merkle_root: [0; 48],
                        witness_root: [0; 48],
                        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                        timestamp: 1_000_000 + height.saturating_mul(spacing),
                        difficulty_target_or_bits: starting_target,
                        nonce: 0,
                    },
                    ..Block::default()
                })
                .collect::<Vec<_>>()
        };

        let sudden_hashrate_gain = target_for_next_block(Network::Mainnet, &history(1));
        let sudden_hashrate_loss = target_for_next_block(Network::Mainnet, &history(10_000));
        let starting = target_to_biguint(&starting_target);
        assert_eq!(
            sudden_hashrate_gain,
            biguint_to_target(&(starting.clone() * BigUint::from(68u8) / BigUint::from(100u8)))
        );
        let expected = expected_timespan_seconds();
        let bounded = bounded_actual_timespan(u64::MAX, expected);
        assert_eq!(
            sudden_hashrate_loss,
            biguint_to_target(&(starting * BigUint::from(bounded) / BigUint::from(expected)))
        );
        assert!(target_within_bounds(&sudden_hashrate_gain));
        assert!(target_within_bounds(&sudden_hashrate_loss));
    }

    #[test]
    fn next_target_matches_clone_based_reference_path() {
        let starting_target = DIFFICULTY_PROFILE.max_difficulty_target;
        let mut blocks = Vec::new();
        for height in 0..(POW_PROFILE.averaging_window_blocks + POW_PROFILE.median_window_blocks) {
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000 + height.saturating_mul(77),
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            });
        }

        let headers: Vec<BlockHeader> = blocks.iter().map(|block| block.header.clone()).collect();
        let reference = next_target_from_headers(Network::Mainnet, &headers);
        let optimized = target_for_next_block_with_timestamp(Network::Mainnet, &blocks, 9_999);
        assert_eq!(optimized, reference);
    }

    #[test]
    fn bootstrap_target_changes_before_full_window() {
        let mut fast = Vec::new();
        let mut on_time = Vec::new();
        let starting_target = DIFFICULTY_PROFILE.min_difficulty_target;
        fast.push(Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 0,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1_000,
                difficulty_target_or_bits: starting_target,
                nonce: 0,
            },
            ..Block::default()
        });
        on_time.push(Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 0,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1_000,
                difficulty_target_or_bits: starting_target,
                nonce: 0,
            },
            ..Block::default()
        });

        for height in 1..=8 {
            fast.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000_000 + height,
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            });
            on_time.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000 + height.saturating_mul(POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: starting_target,
                    nonce: 0,
                },
                ..Block::default()
            });
        }

        let fast_target = target_for_next_block(Network::Mainnet, &fast);
        let on_time_target = target_for_next_block(Network::Mainnet, &on_time);
        assert!(fast_target < starting_target);
        assert_eq!(on_time_target, starting_target);
        assert!(fast_target < on_time_target);
    }

    #[test]
    fn minimum_next_block_timestamp_tracks_median_time_past() {
        let mut blocks = Vec::new();
        for height in 0..12 {
            blocks.push(Block {
                header: BlockHeader {
                    version: 1,
                    network_id: Network::Testnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000 + height,
                    difficulty_target_or_bits: initial_target_for_network(Network::Mainnet),
                    nonce: 0,
                },
                ..Block::default()
            });
        }

        assert_eq!(median_time_past_from_blocks(&blocks), Some(1_006));
        assert_eq!(minimum_next_block_timestamp(&blocks), Some(1_007));
        assert_eq!(maximum_next_block_timestamp(&blocks), Some(u64::MAX));
        assert!(next_block_timestamp_is_valid(&blocks, 1_007));
        assert!(next_block_timestamp_is_valid(&blocks, 2_806));
        assert!(!next_block_timestamp_is_valid(&blocks, 1_006));
        assert!(next_block_timestamp_is_valid(&blocks, 2_807));
    }

    #[test]
    fn activated_timestamp_rule_allows_a_stalled_chain_to_resume_at_wall_time() {
        let blocks = vec![Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                timestamp: 1_000,
                difficulty_target_or_bits: initial_target_for_network(Network::Mainnet),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                nonce: 0,
            },
            ..Block::default()
        }];

        assert_eq!(maximum_next_block_timestamp(&blocks), Some(u64::MAX));
        assert!(next_block_timestamp_is_valid(&blocks, 100_000));
    }

    #[test]
    fn stall_hardening_activates_at_block_one_on_every_network() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            assert_eq!(stall_hardening_activation_height(network), 1);
        }
    }

    #[test]
    fn activated_retarget_neutralizes_one_isolated_outage_gap() {
        let mut starting_target = [0u8; 48];
        starting_target[2] = 0x10;
        let history = |network| {
            [1_000, 100_000]
                .into_iter()
                .enumerate()
                .map(|(index, timestamp)| Block {
                    header: BlockHeader {
                        version: 1,
                        network_id: network,
                        height: index as u64 + 1,
                        previous_block_hash: [0; 48],
                        merkle_root: [0; 48],
                        witness_root: [0; 48],
                        timestamp,
                        difficulty_target_or_bits: starting_target,
                        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                        nonce: 0,
                    },
                    ..Block::default()
                })
                .collect::<Vec<_>>()
        };

        let mainnet = target_for_next_block(Network::Mainnet, &history(Network::Mainnet));
        let testnet = target_for_next_block(Network::Testnet, &history(Network::Testnet));
        assert_eq!(mainnet, starting_target);
        assert_eq!(testnet, mainnet);
    }

    #[test]
    fn median_time_requires_six_of_eleven_timestamp_outliers_to_move() {
        let block = |height, timestamp| Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                timestamp,
                difficulty_target_or_bits: initial_target_for_network(Network::Mainnet),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                nonce: 0,
            },
            ..Block::default()
        };
        let baseline = (0..11)
            .map(|height| block(height, 1_000 + height))
            .collect::<Vec<_>>();
        let mut one_outlier = baseline.clone();
        one_outlier[10].header.timestamp = 1_000_000;
        let mut six_outliers = baseline;
        for item in &mut six_outliers[5..] {
            item.header.timestamp = 1_000_000;
        }

        assert_eq!(median_time_past_from_blocks(&one_outlier), Some(1_005));
        assert_eq!(median_time_past_from_blocks(&six_outliers), Some(1_000_000));
    }

    #[test]
    fn unrepresentable_timestamp_after_u64_max_median_is_invalid() {
        let blocks = vec![Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: u64::MAX,
                difficulty_target_or_bits: initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            ..Block::default()
        }];

        assert_eq!(minimum_next_block_timestamp(&blocks), None);
        assert!(!next_block_timestamp_is_valid(&blocks, u64::MAX));
    }

    #[test]
    fn higher_work_branch_is_preferred_deterministically() {
        let candidate = vec![Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: DIFFICULTY_PROFILE.max_difficulty_target,
                nonce: 0,
            },
            ..Block::default()
        }];
        let current = vec![Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: DIFFICULTY_PROFILE.min_difficulty_target,
                nonce: 0,
            },
            ..Block::default()
        }];
        assert!(branch_is_preferred(&candidate, &current));
    }

    #[test]
    fn equal_work_branch_never_replaces_the_first_seen_branch() {
        let block = |nonce| Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: DIFFICULTY_PROFILE.min_difficulty_target,
                nonce,
            },
            ..Block::default()
        };
        let candidate = vec![block(1)];
        let current = vec![block(2)];

        assert_eq!(compare_branch_work(&candidate, &current), Ordering::Equal);
        assert!(!branch_is_preferred(&candidate, &current));
        assert!(!branch_is_preferred(&current, &candidate));
    }

    #[test]
    fn mainnet_and_testnet_share_difficulty_rules_across_long_stalls() {
        let history_for = |network| {
            (1..=POW_PROFILE.averaging_window_blocks)
                .map(|height| Block {
                    header: BlockHeader {
                        version: 1,
                        network_id: network,
                        height,
                        previous_block_hash: [0; 48],
                        merkle_root: [0; 48],
                        witness_root: [0; 48],
                        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                        timestamp: 1_000
                            + (height - 1).saturating_mul(POW_PROFILE.target_block_time_seconds),
                        difficulty_target_or_bits: DIFFICULTY_PROFILE.max_difficulty_target,
                        nonce: height,
                    },
                    ..Block::default()
                })
                .collect::<Vec<_>>()
        };
        let mainnet = history_for(Network::Mainnet);
        let testnet = history_for(Network::Testnet);
        let tip_time = mainnet.last().expect("mainnet history").header.timestamp;

        for gap in [1, 75, 600, 601, 3_600, 86_400] {
            let candidate_time = tip_time + gap;
            let mainnet_target =
                target_for_next_block_with_timestamp(Network::Mainnet, &mainnet, candidate_time);
            let testnet_target =
                target_for_next_block_with_timestamp(Network::Testnet, &testnet, candidate_time);

            assert_eq!(testnet_target, mainnet_target, "gap={gap}");
            assert_eq!(mainnet_target, DIFFICULTY_PROFILE.max_difficulty_target);
        }
    }
}
