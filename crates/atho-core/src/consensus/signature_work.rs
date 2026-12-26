// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! ASWB-01 resource accounting for the reset pre-mainnet network namespace.
//!
//! Checked, branch-local primitives shared by validation, mining and replay.
//! Passing a resource check is never a substitute for contextual UTXO, witness,
//! signature, fee, header, or proof-of-work validation.

use super::block_size::{next_growth_limit, next_shrink_limit, AdaptiveBlockLimitDirection};
use crate::{block::Block, constants::*};

pub const WORK_PER_MILLION_VBYTES: u64 = 31_000;
pub const ABSOLUTE_WORK_LIMIT: u64 = 93_000;
pub const RESOURCE_RULE_ID: &str = "ASWB-01-R2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceError {
    InvalidActiveLimit,
    Overflow,
    MalformedWitness,
    RawLimit,
    WeightLimit,
    VirtualLimit,
    WorkLimit,
    InvalidEpochState,
    NonSequentialHeight,
}

pub fn work_budget(active_vbytes: u64) -> Result<u64, ResourceError> {
    if !(MIN_BLOCK_LIMIT_VBYTES as u64..=MAX_BLOCK_LIMIT_VBYTES as u64).contains(&active_vbytes) {
        return Err(ResourceError::InvalidActiveLimit);
    }
    active_vbytes
        .checked_mul(WORK_PER_MILLION_VBYTES)
        .map(|product| product / 1_000_000)
        .ok_or(ResourceError::Overflow)
}

/// Actual canonical serialized resources, not peer-supplied counters.
/// Witness decoding verifies encoding shape, not signatures or UTXO coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceUsage {
    pub raw_bytes: u64,
    pub weight: u64,
    pub vbytes: u64,
    pub work: u64,
}

impl ResourceUsage {
    pub fn from_block(block: &Block) -> Result<Self, ResourceError> {
        let metrics = block.size_metrics();
        let raw_bytes =
            u64::try_from(metrics.raw_size_bytes).map_err(|_| ResourceError::Overflow)?;
        let base = u64::try_from(metrics.base_size_bytes).map_err(|_| ResourceError::Overflow)?;
        if base > raw_bytes {
            return Err(ResourceError::MalformedWitness);
        }
        let weight = base
            .checked_mul(3)
            .and_then(|n| n.checked_add(raw_bytes))
            .ok_or(ResourceError::Overflow)?;
        let vbytes = weight.checked_add(3).ok_or(ResourceError::Overflow)? / 4;
        let mut work = 0u64;
        for tx in &block.transactions {
            if tx.is_coinbase() {
                continue;
            }
            let witness = tx
                .witness_payload()
                .filter(|w| !w.is_empty())
                .ok_or(ResourceError::MalformedWitness)?;
            let units = witness.verification_units();
            if units == usize::MAX {
                return Err(ResourceError::MalformedWitness);
            }
            work = work
                .checked_add(u64::try_from(units).map_err(|_| ResourceError::Overflow)?)
                .ok_or(ResourceError::Overflow)?;
        }
        Ok(Self {
            raw_bytes,
            weight,
            vbytes,
            work,
        })
    }

    /// Absolute prefilter for candidates whose ancestry is not yet available.
    /// This does NOT authorize accepting/connecting an orphan.
    pub fn validate_absolute(self) -> Result<(), ResourceError> {
        if self.raw_bytes > MAX_BLOCK_RAW_BYTES as u64 {
            return Err(ResourceError::RawLimit);
        }
        if self.weight > MAX_BLOCK_WEIGHT as u64 {
            return Err(ResourceError::WeightLimit);
        }
        if self.vbytes > MAX_BLOCK_VBYTES as u64 {
            return Err(ResourceError::VirtualLimit);
        }
        if self.work > ABSOLUTE_WORK_LIMIT {
            return Err(ResourceError::WorkLimit);
        }
        Ok(())
    }

    /// Use the candidate's own parent-derived limit, never another branch's tip.
    pub fn validate(self, parent_active_vbytes: u64) -> Result<(), ResourceError> {
        let budget = work_budget(parent_active_vbytes)?;
        self.validate_absolute()?;
        if self.vbytes > parent_active_vbytes {
            return Err(ResourceError::VirtualLimit);
        }
        if self.work > budget {
            return Err(ResourceError::WorkLimit);
        }
        Ok(())
    }
}

/// Pure replay state. Copy the parent state to evaluate a competing branch.
/// Persisted with chainstate and restored by block undo records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpochState {
    pub active_vbytes: u64,
    pub next_height: u64,
    pub blocks_in_epoch: u64,
    pub numerator: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochResult {
    pub state: EpochState,
    pub closed_direction: Option<AdaptiveBlockLimitDirection>,
}

impl Default for EpochState {
    fn default() -> Self {
        Self {
            active_vbytes: MIN_BLOCK_LIMIT_VBYTES as u64,
            next_height: 0,
            blocks_in_epoch: 0,
            numerator: 0,
        }
    }
}

impl EpochState {
    pub fn validate(self) -> Result<(), ResourceError> {
        let budget = work_budget(self.active_vbytes)?;
        if self.blocks_in_epoch >= BLOCKS_PER_EPOCH
            || self.blocks_in_epoch != self.next_height % BLOCKS_PER_EPOCH
        {
            return Err(ResourceError::InvalidEpochState);
        }
        let capacity = u128::from(self.active_vbytes)
            .checked_mul(u128::from(budget))
            .and_then(|n| n.checked_mul(u128::from(self.blocks_in_epoch)))
            .ok_or(ResourceError::Overflow)?;
        if self.numerator > capacity {
            return Err(ResourceError::InvalidEpochState);
        }
        Ok(())
    }

    /// Advance only after the complete contextual block validator has succeeded.
    /// A failure cannot mutate the caller's parent state.
    pub fn connected(
        self,
        height: u64,
        usage: ResourceUsage,
    ) -> Result<EpochResult, ResourceError> {
        self.validate()?;
        if height != self.next_height {
            return Err(ResourceError::NonSequentialHeight);
        }
        usage.validate(self.active_vbytes)?;
        let budget = work_budget(self.active_vbytes)?;
        let byte_n = u128::from(usage.vbytes)
            .checked_mul(u128::from(budget))
            .ok_or(ResourceError::Overflow)?;
        let work_n = u128::from(usage.work)
            .checked_mul(u128::from(self.active_vbytes))
            .ok_or(ResourceError::Overflow)?;
        // Max BEFORE summing: alternating byte/work pressure must not vanish.
        let numerator = self
            .numerator
            .checked_add(byte_n.max(work_n))
            .ok_or(ResourceError::Overflow)?;
        let blocks = self
            .blocks_in_epoch
            .checked_add(1)
            .ok_or(ResourceError::Overflow)?;
        let next_height = height.checked_add(1).ok_or(ResourceError::Overflow)?;
        if blocks != BLOCKS_PER_EPOCH {
            return Ok(EpochResult {
                state: Self {
                    numerator,
                    next_height,
                    blocks_in_epoch: blocks,
                    ..self
                },
                closed_direction: None,
            });
        }
        let denominator = u128::from(BLOCKS_PER_EPOCH)
            .checked_mul(u128::from(self.active_vbytes))
            .and_then(|n| n.checked_mul(u128::from(budget)))
            .ok_or(ResourceError::Overflow)?;
        let scaled = numerator.checked_mul(100).ok_or(ResourceError::Overflow)?;
        let grow = denominator.checked_mul(85).ok_or(ResourceError::Overflow)?;
        let shrink = denominator.checked_mul(35).ok_or(ResourceError::Overflow)?;
        let (direction, active_vbytes) = if scaled >= grow {
            (
                AdaptiveBlockLimitDirection::Expand,
                next_growth_limit(self.active_vbytes),
            )
        } else if scaled <= shrink {
            (
                AdaptiveBlockLimitDirection::Shrink,
                next_shrink_limit(self.active_vbytes),
            )
        } else {
            (AdaptiveBlockLimitDirection::Hold, self.active_vbytes)
        };
        Ok(EpochResult {
            state: Self {
                active_vbytes,
                next_height,
                numerator: 0,
                blocks_in_epoch: 0,
            },
            closed_direction: Some(direction),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(vbytes: u64, work: u64) -> ResourceUsage {
        ResourceUsage {
            raw_bytes: 404,
            weight: vbytes * 4,
            vbytes,
            work,
        }
    }

    #[test]
    fn budgets_match_every_integer_limit_and_reject_invalid_context() {
        let mut previous = 0;
        for v in 1_000_000..=3_000_000u64 {
            let actual = work_budget(v).unwrap();
            assert_eq!(u128::from(actual), u128::from(v) * 31_000 / 1_000_000);
            assert!(actual >= previous);
            assert!((31_000..=93_000).contains(&actual));
            previous = actual;
        }
        for v in [0, 999_999, 3_000_001, u64::MAX] {
            assert_eq!(work_budget(v), Err(ResourceError::InvalidActiveLimit));
        }
    }

    #[test]
    fn work_boundaries_and_branch_limits_are_exact() {
        for (v, work) in [(1_000_000, 24 + 484 * 64), (3_000_000, 8 + 1_453 * 64)] {
            assert_eq!(usage(400, work).validate(v), Ok(()));
            assert_eq!(
                usage(400, work + 1).validate(v),
                Err(ResourceError::WorkLimit)
            );
        }
        assert_eq!(usage(1_500_000, 46_500).validate(2_000_000), Ok(()));
        assert_eq!(
            usage(1_500_000, 46_500).validate(1_000_000),
            Err(ResourceError::VirtualLimit)
        );
        assert_eq!(
            usage(400, 93_001).validate_absolute(),
            Err(ResourceError::WorkLimit)
        );
        let mut raw = usage(400, 0);
        raw.raw_bytes = 12_000_001;
        assert_eq!(raw.validate_absolute(), Err(ResourceError::RawLimit));
        let mut weight = usage(400, 0);
        weight.weight = 12_000_001;
        assert_eq!(weight.validate_absolute(), Err(ResourceError::WeightLimit));
    }

    #[test]
    fn epoch_thresholds_alternation_clamps_and_replay() {
        for (vb, work, expected) in [
            (850_000, 0, AdaptiveBlockLimitDirection::Expand),
            (849_999, 0, AdaptiveBlockLimitDirection::Hold),
            (350_000, 0, AdaptiveBlockLimitDirection::Shrink),
            (350_001, 0, AdaptiveBlockLimitDirection::Hold),
            (100_000, 26_350, AdaptiveBlockLimitDirection::Expand),
        ] {
            let mut state = EpochState::default();
            for height in 0..BLOCKS_PER_EPOCH {
                let before = state;
                let result = state.connected(height, usage(vb, work)).unwrap();
                assert_eq!(result, before.connected(height, usage(vb, work)).unwrap());
                state = result.state;
                assert_eq!(result.closed_direction, (height == 863).then_some(expected));
            }
            assert_eq!(state.numerator, 0);
            assert_eq!(state.blocks_in_epoch, 0);
        }
        let mut state = EpochState::default();
        for height in 0..864u64 {
            let sample = if height.is_multiple_of(2) {
                usage(850_000, 0)
            } else {
                usage(100_000, 26_350)
            };
            state = state.connected(height, sample).unwrap().state;
        }
        assert_eq!(state.active_vbytes, next_growth_limit(1_000_000));
        for (v, sample) in [(1_000_000, usage(400, 0)), (3_000_000, usage(3_000_000, 0))] {
            let mut state = EpochState {
                active_vbytes: v,
                ..EpochState::default()
            };
            for height in 0..864 {
                state = state.connected(height, sample).unwrap().state;
            }
            assert_eq!(state.active_vbytes, v);
        }
    }

    #[test]
    fn malformed_state_out_of_order_and_overflow_fail_without_mutation() {
        let parent = EpochState::default();
        assert_eq!(
            parent.connected(1, usage(400, 0)),
            Err(ResourceError::NonSequentialHeight)
        );
        for bad in [
            EpochState {
                numerator: 1,
                ..parent
            },
            EpochState {
                blocks_in_epoch: 864,
                ..parent
            },
            EpochState {
                active_vbytes: 0,
                ..parent
            },
        ] {
            assert!(bad.connected(0, usage(400, 0)).is_err());
        }
        let last = EpochState {
            next_height: u64::MAX,
            blocks_in_epoch: u64::MAX % 864,
            ..parent
        };
        assert_eq!(
            last.connected(u64::MAX, usage(400, 0)),
            Err(ResourceError::Overflow)
        );
        assert_eq!(parent, EpochState::default());
    }
}
