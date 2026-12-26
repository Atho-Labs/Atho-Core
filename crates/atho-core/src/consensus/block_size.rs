// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Deterministic adaptive block-size consensus helpers.
//!
//! Atho launches with a 1,000,000-vbyte active block limit and adjusts that
//! limit only at fixed 864-block epoch boundaries using exact byte/work demand
//! from the previous completed epoch. No timestamps, mempool data, or local
//! configuration participate in this calculation.

use super::signature_work::{self, EpochState, ResourceError, ResourceUsage};
use crate::block::Block;
use crate::constants::{
    BLOCKS_PER_EPOCH, BLOCK_SIZE_RANGE_VBYTES, BPS_DENOMINATOR, EXPAND_THRESHOLD_BPS,
    GROWTH_EPOCHS, MAX_BLOCK_LIMIT_VBYTES, MIN_BLOCK_LIMIT_VBYTES, SHRINK_EPOCHS,
    SHRINK_THRESHOLD_BPS,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AdaptiveBlockLimitDirection {
    Expand,
    Shrink,
    #[default]
    Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveBlockLimitState {
    pub current_limit_vbytes: u64,
    pub current_epoch_used_vbytes: u64,
    pub previous_epoch_limit_vbytes: u64,
    pub previous_epoch_used_vbytes: u64,
    pub last_adjustment: AdaptiveBlockLimitDirection,
    /// Required ASWB exact state. No serde default: older snapshots must fail.
    pub work_epoch: EpochState,
    pub previous_epoch_work_numerator: u128,
    pub last_block_work_units: u64,
}

impl Default for AdaptiveBlockLimitState {
    fn default() -> Self {
        initial_limit_state()
    }
}

pub const fn initial_limit_state() -> AdaptiveBlockLimitState {
    AdaptiveBlockLimitState {
        current_limit_vbytes: MIN_BLOCK_LIMIT_VBYTES as u64,
        current_epoch_used_vbytes: 0,
        previous_epoch_limit_vbytes: MIN_BLOCK_LIMIT_VBYTES as u64,
        previous_epoch_used_vbytes: 0,
        last_adjustment: AdaptiveBlockLimitDirection::Hold,
        work_epoch: EpochState {
            active_vbytes: MIN_BLOCK_LIMIT_VBYTES as u64,
            next_height: 0,
            blocks_in_epoch: 0,
            numerator: 0,
        },
        previous_epoch_work_numerator: 0,
        last_block_work_units: 0,
    }
}

pub const fn block_epoch_index(height: u64) -> Option<u64> {
    Some(height / BLOCKS_PER_EPOCH)
}

pub const fn block_position_in_epoch(height: u64) -> u64 {
    (height % BLOCKS_PER_EPOCH) + 1
}

pub const fn closes_epoch(height: u64) -> bool {
    block_position_in_epoch(height) == BLOCKS_PER_EPOCH
}

pub fn adjustment_direction(
    current_limit_vbytes: u64,
    epoch_used_vbytes: u64,
) -> AdaptiveBlockLimitDirection {
    let max_epoch_vbytes =
        u128::from(current_limit_vbytes).saturating_mul(u128::from(BLOCKS_PER_EPOCH));
    let used = u128::from(epoch_used_vbytes);
    let bps = u128::from(BPS_DENOMINATOR);
    let expand_threshold = u128::from(EXPAND_THRESHOLD_BPS);
    let shrink_threshold = u128::from(SHRINK_THRESHOLD_BPS);

    if used.saturating_mul(bps) >= max_epoch_vbytes.saturating_mul(expand_threshold) {
        AdaptiveBlockLimitDirection::Expand
    } else if used.saturating_mul(bps) <= max_epoch_vbytes.saturating_mul(shrink_threshold) {
        AdaptiveBlockLimitDirection::Shrink
    } else {
        AdaptiveBlockLimitDirection::Hold
    }
}

pub fn next_epoch_block_limit(current_limit_vbytes: u64, epoch_used_vbytes: u64) -> u64 {
    match adjustment_direction(current_limit_vbytes, epoch_used_vbytes) {
        AdaptiveBlockLimitDirection::Expand => next_growth_limit(current_limit_vbytes),
        AdaptiveBlockLimitDirection::Shrink => next_shrink_limit(current_limit_vbytes),
        AdaptiveBlockLimitDirection::Hold => current_limit_vbytes,
    }
}

pub fn next_growth_limit(current_limit_vbytes: u64) -> u64 {
    let min = MIN_BLOCK_LIMIT_VBYTES as u64;
    let max = MAX_BLOCK_LIMIT_VBYTES as u64;
    let range = BLOCK_SIZE_RANGE_VBYTES as u64;
    let current = current_limit_vbytes.clamp(min, max);
    if current >= max {
        return max;
    }

    let offset = current.saturating_sub(min);
    let current_step =
        u128::from(offset).saturating_mul(u128::from(GROWTH_EPOCHS)) / u128::from(range);
    let next_step = (current_step + 1).min(u128::from(GROWTH_EPOCHS));
    let next_offset = ceil_div_u128(
        next_step.saturating_mul(u128::from(range)),
        u128::from(GROWTH_EPOCHS),
    );
    min.saturating_add(u64::try_from(next_offset).unwrap_or(range))
        .min(max)
}

pub fn next_shrink_limit(current_limit_vbytes: u64) -> u64 {
    let min = MIN_BLOCK_LIMIT_VBYTES as u64;
    let max = MAX_BLOCK_LIMIT_VBYTES as u64;
    let range = BLOCK_SIZE_RANGE_VBYTES as u64;
    let current = current_limit_vbytes.clamp(min, max);
    if current <= min {
        return min;
    }

    let offset = current.saturating_sub(min);
    let current_step = ceil_div_u128(
        u128::from(offset).saturating_mul(u128::from(SHRINK_EPOCHS)),
        u128::from(range),
    );
    let previous_step = current_step.saturating_sub(1);
    let next_offset = previous_step.saturating_mul(u128::from(range)) / u128::from(SHRINK_EPOCHS);
    min.saturating_add(u64::try_from(next_offset).unwrap_or(0))
        .max(min)
        .min(max)
}

fn ceil_div_u128(numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    numerator.saturating_add(denominator - 1) / denominator
}

fn normalized_history(blocks: &[Block]) -> Vec<&Block> {
    let mut ordered = blocks.iter().collect::<Vec<_>>();
    // These helpers operate on canonical chain history, so we normalize caller
    // ordering to the consensus-visible height/hash order before replaying it.
    ordered.sort_unstable_by(|left, right| {
        left.header
            .height
            .cmp(&right.header.height)
            .then_with(|| left.header.block_hash().cmp(&right.header.block_hash()))
    });
    ordered
}

/// Byte-only reference helper retained for arithmetic/vector compatibility.
/// Production connection and replay use `update_limit_state_for_block`.
#[cfg(test)]
pub fn update_limit_state_for_connected_block(
    state: AdaptiveBlockLimitState,
    height: u64,
    block_consensus_vbytes: u64,
) -> AdaptiveBlockLimitState {
    let used_after = state
        .current_epoch_used_vbytes
        .saturating_add(block_consensus_vbytes);
    if closes_epoch(height) {
        AdaptiveBlockLimitState {
            current_limit_vbytes: next_epoch_block_limit(state.current_limit_vbytes, used_after),
            current_epoch_used_vbytes: 0,
            previous_epoch_limit_vbytes: state.current_limit_vbytes,
            previous_epoch_used_vbytes: used_after,
            last_adjustment: adjustment_direction(state.current_limit_vbytes, used_after),
            work_epoch: EpochState {
                active_vbytes: next_epoch_block_limit(state.current_limit_vbytes, used_after),
                next_height: height.saturating_add(1),
                blocks_in_epoch: 0,
                numerator: 0,
            },
            previous_epoch_work_numerator: u128::from(used_after)
                * u128::from(signature_work::work_budget(state.current_limit_vbytes).unwrap_or(0)),
            last_block_work_units: 0,
        }
    } else {
        AdaptiveBlockLimitState {
            current_limit_vbytes: state.current_limit_vbytes,
            current_epoch_used_vbytes: used_after,
            previous_epoch_limit_vbytes: state.previous_epoch_limit_vbytes,
            previous_epoch_used_vbytes: state.previous_epoch_used_vbytes,
            last_adjustment: state.last_adjustment,
            work_epoch: EpochState {
                active_vbytes: state.current_limit_vbytes,
                next_height: height.saturating_add(1),
                blocks_in_epoch: height.saturating_add(1) % BLOCKS_PER_EPOCH,
                numerator: u128::from(used_after)
                    * u128::from(
                        signature_work::work_budget(state.current_limit_vbytes).unwrap_or(0),
                    ),
            },
            previous_epoch_work_numerator: state.previous_epoch_work_numerator,
            last_block_work_units: 0,
        }
    }
}

pub fn validate_limit_state(state: AdaptiveBlockLimitState) -> Result<(), ResourceError> {
    state.work_epoch.validate()?;
    let budget = signature_work::work_budget(state.current_limit_vbytes)?;
    let previous_budget = signature_work::work_budget(state.previous_epoch_limit_vbytes)?;
    if state.last_block_work_units > signature_work::ABSOLUTE_WORK_LIMIT
        || state.work_epoch.active_vbytes != state.current_limit_vbytes
        || u128::from(state.current_epoch_used_vbytes) * u128::from(budget)
            > state.work_epoch.numerator
        || state.previous_epoch_work_numerator
            > u128::from(BLOCKS_PER_EPOCH)
                * u128::from(state.previous_epoch_limit_vbytes)
                * u128::from(previous_budget)
        || u128::from(state.previous_epoch_used_vbytes) * u128::from(previous_budget)
            > state.previous_epoch_work_numerator
    {
        return Err(ResourceError::InvalidEpochState);
    }
    Ok(())
}

pub fn update_limit_state_for_block(
    state: AdaptiveBlockLimitState,
    block: &Block,
) -> Result<AdaptiveBlockLimitState, ResourceError> {
    validate_limit_state(state)?;
    let usage = ResourceUsage::from_block(block)?;
    let result = state.work_epoch.connected(block.header.height, usage)?;
    let used_after = state
        .current_epoch_used_vbytes
        .checked_add(usage.vbytes)
        .ok_or(ResourceError::Overflow)?;
    let numerator = state
        .work_epoch
        .numerator
        .checked_add(
            (u128::from(usage.vbytes)
                * u128::from(signature_work::work_budget(state.current_limit_vbytes)?))
            .max(u128::from(usage.work) * u128::from(state.current_limit_vbytes)),
        )
        .ok_or(ResourceError::Overflow)?;
    Ok(if let Some(direction) = result.closed_direction {
        AdaptiveBlockLimitState {
            current_limit_vbytes: result.state.active_vbytes,
            current_epoch_used_vbytes: 0,
            previous_epoch_limit_vbytes: state.current_limit_vbytes,
            previous_epoch_used_vbytes: used_after,
            last_adjustment: direction,
            work_epoch: result.state,
            previous_epoch_work_numerator: numerator,
            last_block_work_units: usage.work,
        }
    } else {
        AdaptiveBlockLimitState {
            current_epoch_used_vbytes: used_after,
            work_epoch: result.state,
            last_block_work_units: usage.work,
            ..state
        }
    })
}

fn effective_usage_bps(numerator: u128, limit: u64) -> u64 {
    let Ok(budget) = signature_work::work_budget(limit) else {
        return 0;
    };
    let denominator = u128::from(BLOCKS_PER_EPOCH) * u128::from(limit) * u128::from(budget);
    u64::try_from(numerator.saturating_mul(u128::from(BPS_DENOMINATOR)) / denominator)
        .unwrap_or(u64::MAX)
}

pub fn current_epoch_direction_if_closed_now(
    state: AdaptiveBlockLimitState,
) -> AdaptiveBlockLimitDirection {
    if validate_limit_state(state).is_err() {
        return AdaptiveBlockLimitDirection::Hold;
    }
    // Compare exact rationals, not rounded basis points at the boundary.
    let budget = signature_work::work_budget(state.current_limit_vbytes).unwrap_or(0);
    let d =
        u128::from(BLOCKS_PER_EPOCH) * u128::from(state.current_limit_vbytes) * u128::from(budget);
    if d == 0 {
        return AdaptiveBlockLimitDirection::Hold;
    }
    let n = state.work_epoch.numerator;
    if n * 100 >= 85 * d {
        AdaptiveBlockLimitDirection::Expand
    } else if n * 100 <= 35 * d {
        AdaptiveBlockLimitDirection::Shrink
    } else {
        AdaptiveBlockLimitDirection::Hold
    }
}

pub fn previous_epoch_usage_bps(state: AdaptiveBlockLimitState) -> u64 {
    effective_usage_bps(
        state.previous_epoch_work_numerator,
        state.previous_epoch_limit_vbytes,
    )
}

pub fn current_epoch_usage_bps(state: AdaptiveBlockLimitState) -> u64 {
    effective_usage_bps(state.work_epoch.numerator, state.current_limit_vbytes)
}

pub fn usage_bps(used_bytes: u64, limit_bytes: u64) -> u64 {
    if limit_bytes == 0 {
        return 0;
    }
    let capacity = u128::from(limit_bytes).saturating_mul(u128::from(BLOCKS_PER_EPOCH));
    if capacity == 0 {
        return 0;
    }
    let scaled = u128::from(used_bytes).saturating_mul(u128::from(BPS_DENOMINATOR)) / capacity;
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

pub fn derive_limit_state_from_blocks(blocks: &[Block]) -> AdaptiveBlockLimitState {
    try_derive_limit_state_from_blocks(blocks)
        .expect("canonical complete history has valid ASWB accounting")
}

pub fn try_derive_limit_state_from_blocks(
    blocks: &[Block],
) -> Result<AdaptiveBlockLimitState, ResourceError> {
    let mut state = initial_limit_state();
    for block in normalized_history(blocks) {
        state = update_limit_state_for_block(state, block)?;
    }
    Ok(state)
}

pub fn active_limit_for_height_from_blocks(blocks: &[Block], height: u64) -> u64 {
    if height == 0 {
        return MIN_BLOCK_LIMIT_VBYTES as u64;
    }
    let mut state = initial_limit_state();
    for block in normalized_history(blocks)
        .into_iter()
        .filter(|block| block.header.height < height)
    {
        let Ok(next) = update_limit_state_for_block(state, block) else {
            // This convenience API cannot prove a limit from partial history.
            // Context-free ingress must use the absolute prefilter instead.
            return MIN_BLOCK_LIMIT_VBYTES as u64;
        };
        state = next;
    }
    state.current_limit_vbytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;

    #[test]
    fn constants_match_frozen_adaptive_policy() {
        assert_eq!(MIN_BLOCK_LIMIT_VBYTES, 1_000_000);
        assert_eq!(MAX_BLOCK_LIMIT_VBYTES, 3_000_000);
        assert_eq!(BLOCKS_PER_EPOCH, 864);
        assert_eq!(BLOCK_SIZE_RANGE_VBYTES, 2_000_000);
        assert_eq!(GROWTH_EPOCHS, 4_171);
        assert_eq!(SHRINK_EPOCHS, 1_043);
        assert_eq!(EXPAND_THRESHOLD_BPS, 8_500);
        assert_eq!(SHRINK_THRESHOLD_BPS, 3_500);
        assert_eq!(BPS_DENOMINATOR, 10_000);
    }

    #[test]
    fn pure_threshold_math_matches_spec() {
        assert_eq!(
            adjustment_direction(1_000_000, 734_399_999),
            AdaptiveBlockLimitDirection::Hold
        );
        assert_eq!(next_epoch_block_limit(1_000_000, 734_400_000), 1_000_480);
        assert_eq!(next_epoch_block_limit(1_000_000, 734_399_999), 1_000_000);
        assert_eq!(next_epoch_block_limit(1_000_000, 302_400_000), 1_000_000);
        assert_eq!(next_epoch_block_limit(1_000_000, 302_400_001), 1_000_000);
        assert_eq!(next_epoch_block_limit(1_000_000, 432_000_000), 1_000_000);
        assert_eq!(next_epoch_block_limit(3_000_000, 2_203_200_000), 3_000_000);
        assert_eq!(next_epoch_block_limit(3_000_000, 907_200_000), 2_998_082);
        assert_eq!(next_epoch_block_limit(2_000_000, 864_000_000), 2_000_000);
    }

    #[test]
    fn clamp_behavior_matches_spec() {
        assert_eq!(next_epoch_block_limit(2_999_500, u64::MAX), 2_999_521);
        assert_eq!(next_epoch_block_limit(1_000_500, 0), 1_000_000);
        assert_eq!(next_epoch_block_limit(3_000_000, u64::MAX), 3_000_000);
        assert_eq!(next_epoch_block_limit(1_000_000, 0), 1_000_000);
    }

    #[test]
    fn full_expansion_reaches_cap_in_4171_epochs() {
        let mut limit = 1_000_000u64;
        for epoch in 1..=GROWTH_EPOCHS + 1 {
            limit = next_epoch_block_limit(limit, limit.saturating_mul(BLOCKS_PER_EPOCH));
            if epoch == 1 {
                assert_eq!(limit, 1_000_480);
            }
            if epoch == 2 {
                assert_eq!(limit, 1_000_960);
            }
            if epoch == GROWTH_EPOCHS || epoch == GROWTH_EPOCHS + 1 {
                assert_eq!(limit, 3_000_000);
            }
            assert!(limit <= 3_000_000);
        }
    }

    #[test]
    fn full_shrink_reaches_floor_in_1043_epochs() {
        let mut limit = 3_000_000u64;
        for epoch in 1..=SHRINK_EPOCHS + 1 {
            limit = next_epoch_block_limit(limit, 0);
            if epoch == 1 {
                assert_eq!(limit, 2_998_082);
            }
            if epoch == 2 {
                assert_eq!(limit, 2_996_164);
            }
            if epoch == SHRINK_EPOCHS || epoch == SHRINK_EPOCHS + 1 {
                assert_eq!(limit, 1_000_000);
            }
            assert!(limit >= 1_000_000);
        }
    }

    #[test]
    fn neutral_zone_does_not_move_limit() {
        for limit in [1_000_000u64, 1_500_000u64, 2_000_000u64, 3_000_000u64] {
            let capacity = limit * BLOCKS_PER_EPOCH;
            assert_eq!(next_epoch_block_limit(limit, capacity * 36 / 100), limit);
            assert_eq!(next_epoch_block_limit(limit, capacity / 2), limit);
            assert_eq!(next_epoch_block_limit(limit, capacity * 84 / 100), limit);
            assert_eq!(
                next_epoch_block_limit(limit, capacity * 35 / 100 + 1),
                limit
            );
            assert_eq!(
                next_epoch_block_limit(limit, capacity * 85 / 100 - 1),
                limit
            );
        }
    }

    #[test]
    fn epoch_indexing_matches_zero_indexed_chain_examples() {
        assert_eq!(block_epoch_index(0), Some(0));
        assert_eq!(block_epoch_index(1), Some(0));
        assert_eq!(block_epoch_index(863), Some(0));
        assert_eq!(block_epoch_index(864), Some(1));
        assert_eq!(block_epoch_index(865), Some(1));
        assert_eq!(block_epoch_index(1_727), Some(1));
        assert_eq!(block_epoch_index(1_728), Some(2));
        assert!(!closes_epoch(0));
        assert!(closes_epoch(863));
        assert!(!closes_epoch(864));
        assert!(!closes_epoch(865));
        assert!(closes_epoch(1_727));
        assert!(!closes_epoch(1_728));
        assert_eq!(block_position_in_epoch(0), 1);
        assert_eq!(block_position_in_epoch(863), 864);
        assert_eq!(block_position_in_epoch(864), 1);
    }

    #[test]
    fn state_machine_rolls_epoch_boundaries_correctly() {
        let mut state = initial_limit_state();
        for height in 0..863 {
            state = update_limit_state_for_connected_block(state, height, 1_000_000);
            assert_eq!(state.current_limit_vbytes, 1_000_000);
        }
        state = update_limit_state_for_connected_block(state, 863, 1_000_000);
        assert_eq!(state.previous_epoch_used_vbytes, 864_000_000);
        assert_eq!(state.current_limit_vbytes, 1_000_480);
        assert_eq!(state.current_epoch_used_vbytes, 0);
        state = update_limit_state_for_connected_block(state, 864, 500_000);
        assert_eq!(state.current_limit_vbytes, 1_000_480);
        assert_eq!(state.current_epoch_used_vbytes, 500_000);
    }

    #[test]
    fn helper_derivation_counts_genesis_in_epoch_zero() {
        let mut genesis = Block::default();
        genesis.header.height = 0;

        let state = derive_limit_state_from_blocks(&[genesis.clone()]);
        assert_eq!(state.current_limit_vbytes, 1_000_000);
        assert_eq!(
            state.current_epoch_used_vbytes,
            genesis.vsize_bytes() as u64
        );
        assert_eq!(
            active_limit_for_height_from_blocks(&[genesis], 1),
            1_000_000
        );
    }

    #[test]
    fn helper_derivation_is_order_independent_for_same_chain_history() {
        let ordered = (0..=864)
            .map(|height| {
                let mut block = Block::default();
                block.header.height = height;
                block
            })
            .collect::<Vec<_>>();
        let mut reversed = ordered.clone();
        reversed.reverse();

        assert_eq!(
            derive_limit_state_from_blocks(&ordered),
            derive_limit_state_from_blocks(&reversed)
        );
        assert_eq!(
            active_limit_for_height_from_blocks(&ordered, 865),
            active_limit_for_height_from_blocks(&reversed, 865)
        );
    }
}
