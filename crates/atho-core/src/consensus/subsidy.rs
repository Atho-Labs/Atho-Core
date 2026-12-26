// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Block reward and scheduled-issuance helpers.
//!
//! Atho pays seven 1,000,000-block halving eras (8 through 0.125 ATHO), then a
//! permanent 0.0625 ATHO subsidy. Genesis is a zero-emission identity anchor.

use crate::constants::{
    ANNUAL_BASE_ISSUANCE_ATOMS, ANNUAL_TAIL_ISSUANCE_ATOMS, BASE_REWARD_ATOMS, BLOCKS_PER_DAY,
    BLOCKS_PER_YEAR, BOOTSTRAP_BLOCKS, BOOTSTRAP_SUPPLY_ATOMS, DAILY_BASE_ISSUANCE_ATOMS,
    DAILY_TAIL_ISSUANCE_ATOMS, FIFTH_ERA_BLOCK_REWARD_ATOMS, FOURTH_ERA_BLOCK_REWARD_ATOMS,
    GENESIS_COINBASE_ATOMS, HALVING_INTERVAL_BLOCKS, SECOND_ERA_BLOCK_REWARD_ATOMS,
    SEVENTH_ERA_BLOCK_REWARD_ATOMS, SIXTH_ERA_BLOCK_REWARD_ATOMS, TAIL_REWARD_ATOMS,
    TAIL_START_HEIGHT, THIRD_ERA_BLOCK_REWARD_ATOMS,
};
use crate::network::Network;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmissionSchedule {
    pub initial_block_reward_atoms: u64,
    pub first_era_block_reward_atoms: u64,
    pub second_era_block_reward_atoms: u64,
    pub third_era_block_reward_atoms: u64,
    pub fourth_era_block_reward_atoms: u64,
    pub fifth_era_block_reward_atoms: u64,
    pub sixth_era_block_reward_atoms: u64,
    pub seventh_era_block_reward_atoms: u64,
    pub tail_reward_atoms: u64,
    pub halving_interval_blocks: u64,
    pub bootstrap_blocks: u64,
    pub tail_start_height: u64,
    /// `None` because the permanent tail never ends.
    pub final_subsidy_height: Option<u64>,
    /// `None` because scheduled supply has no hard maximum.
    pub max_supply_atoms: Option<u128>,
    pub blocks_per_day: u64,
    pub blocks_per_year: u64,
    pub annual_base_issuance_atoms: u128,
    pub daily_base_issuance_atoms: u128,
    pub annual_tail_issuance_atoms: u128,
    pub daily_tail_issuance_atoms: u128,
    pub bootstrap_supply_atoms: u128,
    pub has_halvings: bool,
    pub has_tail_emission: bool,
    pub has_supply_cap: bool,
    pub has_premine: bool,
}

pub const EMISSION_SCHEDULE: EmissionSchedule = EmissionSchedule {
    initial_block_reward_atoms: BASE_REWARD_ATOMS,
    first_era_block_reward_atoms: BASE_REWARD_ATOMS,
    second_era_block_reward_atoms: SECOND_ERA_BLOCK_REWARD_ATOMS,
    third_era_block_reward_atoms: THIRD_ERA_BLOCK_REWARD_ATOMS,
    fourth_era_block_reward_atoms: FOURTH_ERA_BLOCK_REWARD_ATOMS,
    fifth_era_block_reward_atoms: FIFTH_ERA_BLOCK_REWARD_ATOMS,
    sixth_era_block_reward_atoms: SIXTH_ERA_BLOCK_REWARD_ATOMS,
    seventh_era_block_reward_atoms: SEVENTH_ERA_BLOCK_REWARD_ATOMS,
    tail_reward_atoms: TAIL_REWARD_ATOMS,
    halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
    bootstrap_blocks: BOOTSTRAP_BLOCKS,
    tail_start_height: TAIL_START_HEIGHT,
    final_subsidy_height: None,
    max_supply_atoms: None,
    blocks_per_day: BLOCKS_PER_DAY,
    blocks_per_year: BLOCKS_PER_YEAR,
    annual_base_issuance_atoms: ANNUAL_BASE_ISSUANCE_ATOMS,
    daily_base_issuance_atoms: DAILY_BASE_ISSUANCE_ATOMS,
    annual_tail_issuance_atoms: ANNUAL_TAIL_ISSUANCE_ATOMS,
    daily_tail_issuance_atoms: DAILY_TAIL_ISSUANCE_ATOMS,
    bootstrap_supply_atoms: BOOTSTRAP_SUPPLY_ATOMS,
    has_halvings: true,
    has_tail_emission: true,
    has_supply_cap: false,
    has_premine: false,
};

pub const EMISSION_MODEL: &str = "model_8_to_0_0625_seven_era_halving_with_permanent_tail";

pub fn scheduled_block_reward_atoms(height: u64) -> u64 {
    if height == 0 {
        0
    } else if height <= HALVING_INTERVAL_BLOCKS {
        BASE_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 2 {
        SECOND_ERA_BLOCK_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 3 {
        THIRD_ERA_BLOCK_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 4 {
        FOURTH_ERA_BLOCK_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 5 {
        FIFTH_ERA_BLOCK_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 6 {
        SIXTH_ERA_BLOCK_REWARD_ATOMS
    } else if height <= HALVING_INTERVAL_BLOCKS * 7 {
        SEVENTH_ERA_BLOCK_REWARD_ATOMS
    } else {
        TAIL_REWARD_ATOMS
    }
}

pub fn get_block_reward_atoms(height: u64) -> u64 {
    scheduled_block_reward_atoms(height)
}
pub fn block_subsidy_atoms(height: u64) -> u64 {
    get_block_reward_atoms(height)
}
pub fn block_subsidy_atoms_for_network(_network: Network, height: u64) -> u64 {
    get_block_reward_atoms(height)
}
pub fn genesis_coinbase_atoms_for_network(_network: Network) -> u64 {
    GENESIS_COINBASE_ATOMS
}
pub fn cumulative_issued_before_height(height: u64) -> u128 {
    cumulative_issued_for_reward_block_count(height.saturating_sub(1))
}
pub fn cumulative_issued_through_height(height: u64) -> u128 {
    cumulative_issued_for_reward_block_count(height)
}
pub fn cumulative_issued_before_height_for_network(_network: Network, height: u64) -> u128 {
    cumulative_issued_before_height(height)
}
pub fn cumulative_issued_through_height_for_network(_network: Network, height: u64) -> u128 {
    cumulative_issued_through_height(height)
}

pub fn annualized_issuance_atoms_at_height(height: u64) -> u128 {
    u128::from(EMISSION_SCHEDULE.blocks_per_year)
        .saturating_mul(u128::from(get_block_reward_atoms(height)))
}
pub fn tail_start_height_for_network(_network: Network) -> u64 {
    TAIL_START_HEIGHT
}
pub fn bootstrap_supply_atoms_for_network(_network: Network) -> u128 {
    BOOTSTRAP_SUPPLY_ATOMS
}
pub fn remaining_bootstrap_supply_before_height(height: u64) -> u128 {
    BOOTSTRAP_SUPPLY_ATOMS
        .saturating_sub(cumulative_issued_before_height(height).min(BOOTSTRAP_SUPPLY_ATOMS))
}
pub fn estimated_blocks_to_tail_after_height(tip_height: u64) -> u64 {
    TAIL_START_HEIGHT.saturating_sub(tip_height.saturating_add(1))
}
pub fn tail_emission_active_at_height(height: u64) -> bool {
    height >= TAIL_START_HEIGHT
}
pub fn normal_subsidy_atoms_for_height(height: u64) -> u64 {
    scheduled_block_reward_atoms(height)
}

fn cumulative_issued_for_reward_block_count(block_count: u64) -> u128 {
    let rewards = [
        BASE_REWARD_ATOMS,
        SECOND_ERA_BLOCK_REWARD_ATOMS,
        THIRD_ERA_BLOCK_REWARD_ATOMS,
        FOURTH_ERA_BLOCK_REWARD_ATOMS,
        FIFTH_ERA_BLOCK_REWARD_ATOMS,
        SIXTH_ERA_BLOCK_REWARD_ATOMS,
        SEVENTH_ERA_BLOCK_REWARD_ATOMS,
    ];
    let bootstrap = rewards
        .into_iter()
        .enumerate()
        .fold(0u128, |issued, (index, reward)| {
            let era_start = HALVING_INTERVAL_BLOCKS.saturating_mul(index as u64);
            let blocks = block_count
                .saturating_sub(era_start)
                .min(HALVING_INTERVAL_BLOCKS);
            issued.saturating_add(u128::from(blocks).saturating_mul(u128::from(reward)))
        });
    bootstrap.saturating_add(
        u128::from(block_count.saturating_sub(BOOTSTRAP_BLOCKS))
            .saturating_mul(u128::from(TAIL_REWARD_ATOMS)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{ATOMS_PER_ATHO, BOOTSTRAP_SUPPLY_ATHO, DECIMALS};

    #[test]
    fn reward_boundaries_match_the_permanent_tail_policy() {
        let rewards = [
            8 * ATOMS_PER_ATHO,
            4 * ATOMS_PER_ATHO,
            2 * ATOMS_PER_ATHO,
            ATOMS_PER_ATHO,
            ATOMS_PER_ATHO / 2,
            ATOMS_PER_ATHO / 4,
            ATOMS_PER_ATHO / 8,
        ];
        assert_eq!(get_block_reward_atoms(0), 0);
        for (index, reward) in rewards.into_iter().enumerate() {
            let first = index as u64 * HALVING_INTERVAL_BLOCKS + 1;
            let last = (index as u64 + 1) * HALVING_INTERVAL_BLOCKS;
            assert_eq!(get_block_reward_atoms(first), reward);
            assert_eq!(get_block_reward_atoms(last), reward);
        }
        assert_eq!(get_block_reward_atoms(TAIL_START_HEIGHT), TAIL_REWARD_ATOMS);
        assert_eq!(get_block_reward_atoms(u64::MAX), TAIL_REWARD_ATOMS);
    }

    #[test]
    fn cumulative_supply_matches_policy_milestones() {
        assert_eq!(cumulative_issued_through_height(0), 0);
        assert_eq!(
            cumulative_issued_through_height(1),
            u128::from(BASE_REWARD_ATOMS)
        );
        assert_eq!(
            cumulative_issued_through_height(1_000_000),
            800_000_000_000_000
        );
        assert_eq!(
            cumulative_issued_through_height(BOOTSTRAP_BLOCKS),
            BOOTSTRAP_SUPPLY_ATOMS
        );
        assert_eq!(
            cumulative_issued_through_height(TAIL_START_HEIGHT),
            BOOTSTRAP_SUPPLY_ATOMS + u128::from(TAIL_REWARD_ATOMS)
        );
        assert_eq!(
            cumulative_issued_through_height(BOOTSTRAP_BLOCKS + BLOCKS_PER_YEAR),
            BOOTSTRAP_SUPPLY_ATOMS + ANNUAL_TAIL_ISSUANCE_ATOMS
        );
    }

    #[test]
    fn metadata_has_no_cap_or_final_subsidy_height() {
        assert_eq!(
            EMISSION_MODEL,
            "model_8_to_0_0625_seven_era_halving_with_permanent_tail"
        );
        assert_eq!(EMISSION_SCHEDULE.halving_interval_blocks, 1_000_000);
        assert_eq!(EMISSION_SCHEDULE.bootstrap_blocks, 7_000_000);
        assert_eq!(EMISSION_SCHEDULE.tail_start_height, 7_000_001);
        assert_eq!(EMISSION_SCHEDULE.final_subsidy_height, None);
        assert_eq!(EMISSION_SCHEDULE.max_supply_atoms, None);
        assert_eq!(EMISSION_SCHEDULE.tail_reward_atoms, 6_250_000);
        assert_eq!(EMISSION_SCHEDULE.daily_tail_issuance_atoms, 15_425_000_000);
        assert_eq!(
            EMISSION_SCHEDULE.annual_tail_issuance_atoms,
            5_630_125_000_000
        );
        assert_eq!(BOOTSTRAP_SUPPLY_ATHO, 15_875_000);
        const { assert!(!EMISSION_SCHEDULE.has_supply_cap) };
        const { assert!(EMISSION_SCHEDULE.has_tail_emission) };
    }

    #[test]
    fn integer_units_and_network_rules_are_consistent() {
        assert_eq!(DECIMALS, 8);
        assert_eq!(ATOMS_PER_ATHO, 100_000_000);
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            assert_eq!(genesis_coinbase_atoms_for_network(network), 0);
            assert_eq!(
                block_subsidy_atoms_for_network(network, TAIL_START_HEIGHT),
                TAIL_REWARD_ATOMS
            );
            assert_eq!(
                block_subsidy_atoms_for_network(network, u64::MAX),
                TAIL_REWARD_ATOMS
            );
        }
    }
}
