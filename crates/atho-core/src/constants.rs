// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Consensus and policy constants shared across Atho crates.
//!
//! These values define monetary units, relay policy defaults, witness sizing,
//! and network-independent protocol limits.
//!
//! CONSENSUS: Supply, block, and witness constants here feed directly into block
//! and transaction validation. Changes require explicit protocol coordination.
use crate::network::Network;
use hex_literal::hex;

// Display precision only. Consensus and backend accounting use integer atoms.
pub const DECIMALS: usize = 8;
pub const ATOMS_PER_ATHO: u64 = 100_000_000;
pub const COINBASE_MATURITY_BLOCKS: u64 = 200;
pub const NORMAL_TX_VALID_AFTER_CONFIRMATIONS: u64 = 1;
pub const DEFAULT_WALLET_MIN_CONFIRMATIONS: u64 = 6;
pub const DEFAULT_SAFE_CONFIRMATIONS: u64 = 6;
pub const HIGH_VALUE_CONFIRMATIONS: u64 = 20;
// Consensus fee floor: every non-coinbase transaction must pay at least this
// flat minimum and this rate per raw Lattice byte or virtual Hash byte.
pub const MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS: u64 = 1;
pub const MIN_TX_FEE_ATOMS: u64 = 600;
// Suggested optional miner tip rate exposed to wallets and mempool guidance.
// Tips remain optional above the required consensus fee floor.
pub const MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE: u64 = 1;
pub const MIN_TX_FEE_PER_VBYTE_ATOMS: u64 = MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE;
pub const MIN_OUTPUT_AMOUNT_ATOMS: u64 = 100;
pub const DUST_RELAY_VALUE_ATOMS: u64 = MIN_OUTPUT_AMOUNT_ATOMS;
pub const MAX_STANDARD_INPUTS: usize = 1_024;
pub const MAX_STANDARD_OUTPUTS: usize = 64;
pub const TX_SIGN_DOMAIN: &[u8] = b"ATHO_TX_SIGN_V1";
pub const BLOCK_TIME_SECONDS: u64 = 35;
pub const TARGET_BLOCK_TIME_SECONDS: u64 = BLOCK_TIME_SECONDS;
pub const BLOCKS_PER_DAY: u64 = 86_400 / BLOCK_TIME_SECONDS;
pub const BLOCKS_PER_YEAR: u64 = BLOCKS_PER_DAY * 365;
pub const BASE_SUBSIDY_ATHO: u64 = 8;
pub const BASE_SUBSIDY_ATOMS: u64 = BASE_SUBSIDY_ATHO * ATOMS_PER_ATHO;
pub const BASE_REWARD_ATOMS: u64 = BASE_SUBSIDY_ATOMS;
pub const INITIAL_BLOCK_REWARD_ATOMS: u64 = BASE_REWARD_ATOMS;
pub const SECOND_ERA_BLOCK_REWARD_ATOMS: u64 = 4 * ATOMS_PER_ATHO;
pub const THIRD_ERA_BLOCK_REWARD_ATOMS: u64 = 2 * ATOMS_PER_ATHO;
pub const FOURTH_ERA_BLOCK_REWARD_ATOMS: u64 = ATOMS_PER_ATHO;
pub const FIFTH_ERA_BLOCK_REWARD_ATOMS: u64 = ATOMS_PER_ATHO / 2;
pub const SIXTH_ERA_BLOCK_REWARD_ATOMS: u64 = ATOMS_PER_ATHO / 4;
pub const SEVENTH_ERA_BLOCK_REWARD_ATOMS: u64 = ATOMS_PER_ATHO / 8;
pub const TAIL_REWARD_ATOMS: u64 = ATOMS_PER_ATHO / 16;
pub const ANNUAL_BASE_ISSUANCE_ATOMS: u128 = BLOCKS_PER_YEAR as u128 * BASE_REWARD_ATOMS as u128;
pub const DAILY_BASE_ISSUANCE_ATOMS: u128 = BLOCKS_PER_DAY as u128 * BASE_REWARD_ATOMS as u128;
pub const DAILY_TAIL_ISSUANCE_ATOMS: u128 = BLOCKS_PER_DAY as u128 * TAIL_REWARD_ATOMS as u128;
pub const ANNUAL_TAIL_ISSUANCE_ATOMS: u128 = BLOCKS_PER_YEAR as u128 * TAIL_REWARD_ATOMS as u128;
pub const HALVING_INTERVAL_BLOCKS: u64 = 1_000_000;
pub const BOOTSTRAP_ERA_COUNT: u64 = 7;
pub const BOOTSTRAP_BLOCKS: u64 = HALVING_INTERVAL_BLOCKS * BOOTSTRAP_ERA_COUNT;
pub const BOOTSTRAP_SUPPLY_ATHO: u64 = 15_875_000;
pub const BOOTSTRAP_SUPPLY_ATOMS: u128 = BOOTSTRAP_SUPPLY_ATHO as u128 * ATOMS_PER_ATHO as u128;
pub const TAIL_START_HEIGHT: u64 = BOOTSTRAP_BLOCKS + 1;
pub const GENESIS_COINBASE_ATOMS: u64 = 0;
const _: () = assert!(
    BOOTSTRAP_SUPPLY_ATOMS
        == HALVING_INTERVAL_BLOCKS as u128
            * (BASE_REWARD_ATOMS as u128
                + SECOND_ERA_BLOCK_REWARD_ATOMS as u128
                + THIRD_ERA_BLOCK_REWARD_ATOMS as u128
                + FOURTH_ERA_BLOCK_REWARD_ATOMS as u128
                + FIFTH_ERA_BLOCK_REWARD_ATOMS as u128
                + SIXTH_ERA_BLOCK_REWARD_ATOMS as u128
                + SEVENTH_ERA_BLOCK_REWARD_ATOMS as u128)
);
const _: () = assert!(BOOTSTRAP_BLOCKS == 7_000_000);
pub const POW_RETARGET_INTERVAL_BLOCKS: u64 = 1;
/// Number of target-spacing intervals observed by each full-window retarget.
/// At 35 seconds per interval, 24 intervals cover 14 minutes. The observation
/// count remains unchanged; only the accepted target cadence changes.
pub const POW_AVERAGING_WINDOW_INTERVALS: u64 = 24;
pub const POW_AVERAGING_WINDOW_BLOCKS: u64 = POW_AVERAGING_WINDOW_INTERVALS;
pub const POW_AVERAGING_WINDOW_TIMESPAN_SECONDS: u64 =
    POW_AVERAGING_WINDOW_INTERVALS * TARGET_BLOCK_TIME_SECONDS;
pub const POW_MEDIAN_WINDOW_BLOCKS: u64 = 11;
pub const POW_DAMPING_FACTOR: u64 = 2;
pub const POW_MAX_ADJUST_UP_PERCENT: u64 = 32;
pub const POW_MAX_ADJUST_DOWN_PERCENT: u64 = 48;
pub const SHA3_384_HASH_BITS: usize = 384;
pub const SHA3_384_HASH_HEX_CHARS: usize = 96;
pub const WITNESS_SCALE_FACTOR: usize = 4;
// Falcon-512 is the Standard signature profile for Atho transaction witnesses.
pub const FALCON_512_LOGN: u32 = 9;
pub const FALCON_512_PUBLIC_KEY_BYTES: usize = 897;
pub const FALCON_512_SECRET_KEY_BYTES: usize = 1_281;
pub const FALCON_512_SIGNATURE_BYTES: usize = 666;
// Additive Hash authorization profile. Standard Falcon-512 constants and
// encodings above remain consensus-frozen.
pub const SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES: usize = 32;
pub const SLH_DSA_SHAKE_128S_SECRET_KEY_BYTES: usize = 64;
pub const SLH_DSA_SHAKE_128S_SIGNATURE_BYTES: usize = 7_856;
pub const FALCON_LOCK_TAG: u8 = 0x01;
pub const SLH_COMMITMENT_BYTES: usize = 32;
pub const SLH_LOCK_TAG: u8 = 0x02;
pub const SLH_LOCK_BYTES: usize = 1 + SLH_COMMITMENT_BYTES;
pub const PAYMENT_LOCK_BYTES: usize = 33;
pub const TX_WITNESS_INPUT_REF_BYTES: usize = 4 + 2 + 16;
pub const MIN_TRANSACTION_FULL_BYTES_WITH_ONE_INPUT_AND_ONE_OUTPUT: usize =
    2 + 2 + 4 + (48 + 4 + 4) + 4 + (8 + 4) + 4 + 4;
pub const TX_WITNESS_FIXED_BYTES: usize =
    4 + FALCON_512_SIGNATURE_BYTES + 4 + FALCON_512_PUBLIC_KEY_BYTES + 4 + 4;
pub const MAX_WITNESS_INPUT_REFS: usize = (MAX_TRANSACTION_RAW_BYTES
    - MIN_TRANSACTION_FULL_BYTES_WITH_ONE_INPUT_AND_ONE_OUTPUT
    - TX_WITNESS_FIXED_BYTES)
    / TX_WITNESS_INPUT_REF_BYTES;
pub const MAX_BLOCK_VBYTES: usize = 3_000_000;
pub const MAX_BLOCK_RAW_BYTES: usize = 12_000_000;
pub const MAX_BLOCK_SIZE_BYTES: usize = MAX_BLOCK_VBYTES;
pub const MAX_BLOCK_WEIGHT: usize = MAX_BLOCK_VBYTES * WITNESS_SCALE_FACTOR;
pub const MAX_BLOCK_SERIALIZED_BYTES: usize = MAX_BLOCK_RAW_BYTES;
pub const MIN_BLOCK_LIMIT_VBYTES: usize = 1_000_000;
pub const MAX_BLOCK_LIMIT_VBYTES: usize = MAX_BLOCK_VBYTES;
// Adaptive epochs intentionally remain 864 blocks. At the 35-second target
// cadence, one epoch spans 8 hours 24 minutes, allowing capacity to react in small
// deterministic steps while still requiring sustained demand.
pub const BLOCKS_PER_EPOCH: u64 = 864;
pub const PROTOCOL_DAYS_PER_YEAR: u64 = 365;
pub const BLOCK_GROWTH_YEARS_NUMERATOR: u64 = 4;
pub const BLOCK_GROWTH_YEARS_DENOMINATOR: u64 = 1;
pub const BLOCK_SHRINK_YEARS_NUMERATOR: u64 = 1;
pub const BLOCK_SHRINK_YEARS_DENOMINATOR: u64 = 1;
pub const GROWTH_EPOCHS: u64 =
    (BLOCK_GROWTH_YEARS_NUMERATOR * PROTOCOL_DAYS_PER_YEAR * BLOCKS_PER_DAY)
        .div_ceil(BLOCK_GROWTH_YEARS_DENOMINATOR * BLOCKS_PER_EPOCH);
pub const SHRINK_EPOCHS: u64 =
    (BLOCK_SHRINK_YEARS_NUMERATOR * PROTOCOL_DAYS_PER_YEAR * BLOCKS_PER_DAY)
        .div_ceil(BLOCK_SHRINK_YEARS_DENOMINATOR * BLOCKS_PER_EPOCH);
pub const BLOCK_SIZE_RANGE_VBYTES: usize = MAX_BLOCK_LIMIT_VBYTES - MIN_BLOCK_LIMIT_VBYTES;
pub const EXPAND_STEP_VBYTES: usize = BLOCK_SIZE_RANGE_VBYTES.div_ceil(GROWTH_EPOCHS as usize);
pub const SHRINK_STEP_VBYTES: usize = BLOCK_SIZE_RANGE_VBYTES.div_ceil(SHRINK_EPOCHS as usize);
pub const EXPAND_THRESHOLD_BPS: u16 = 8_500;
pub const SHRINK_THRESHOLD_BPS: u16 = 3_500;
pub const BPS_DENOMINATOR: u16 = 10_000;
pub const MAX_TRANSACTION_RAW_BYTES: usize = 250_000;
pub const MAX_TRANSACTION_VBYTES: usize = 250_000;
pub const MAX_TRANSACTION_SIZE_BYTES: usize = MAX_TRANSACTION_VBYTES;
pub const ADDRESS_DIGEST_BYTES: usize = 32;
pub const ADDRESS_CHECKSUM_BYTES: usize = 4;
pub const ADDRESS_CHECKSUM_BASE56_CHARS: usize = 6;
pub const STANDARD_TRANSACTION_ALLOCATION_BPS: u16 = 9_500;
// Absolute ASWB-01 work guardrail. The contextual limit is computed from the
// candidate's own parent limit by consensus::signature_work::work_budget.
// Current canonical shapes reach the byte limit first; this is not an
// independent CPU-time bound. Cold validation/relay qualification is required.
pub const MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK: usize = 93_000;
/// Conservative launch work units; every signer counts even on a cache hit.
/// Final minimum-hardware measurements remain a release gate.
pub const SLH_SIGNATURE_VERIFICATION_UNITS: usize = 64;
pub const MAX_SIGNATURE_VERIFICATION_UNITS_PER_BLOCK: usize = MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK;
pub const MAX_SLH_SIGNATURE_CHECKS_PER_BLOCK: usize =
    MAX_SIGNATURE_VERIFICATION_UNITS_PER_BLOCK / SLH_SIGNATURE_VERIFICATION_UNITS;
pub const BLOCK_FILE_ROTATE_BYTES: u64 = 128 * 1024 * 1024;
pub const BLOCK_FILE_RECORD_OVERHEAD_BYTES: u64 = 8;
/// Frozen consensus/storage horizon for mainnet-style networks.
///
/// A node must retain block bodies and rollback data for every block newer than
/// this boundary, and it must reject a competing branch whose fork is deeper.
/// At the 35-second target cadence, 500,000 blocks is roughly 203 days.
pub const PRUNE_DEPTH_BLOCKS: u64 = 500_000;
pub const MAX_REORG_DEPTH_BLOCKS: u64 = PRUNE_DEPTH_BLOCKS;
pub const FINALIZATION_DEPTH_BLOCKS: u64 = MAX_REORG_DEPTH_BLOCKS;
pub const WITNESS_SIGNATURE_REFERENCE_BYTES: usize = 16;
pub const INPUT_REFERENCE_BYTES: usize = WITNESS_SIGNATURE_REFERENCE_BYTES;
/// Live-network wall-clock policy: nodes reject or defer blocks more than this
/// far ahead of local time at ingress. Historical replay does not consult the
/// wall clock.
pub const MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS: u64 = 30 * 60;

const _: () = assert!(POW_AVERAGING_WINDOW_TIMESPAN_SECONDS == 14 * 60);

pub const ADDRESS_ROLE_DOMAIN: &str = "ATHO_ADDR_V1";

pub const FOUNDERS_HASH_SHA3_384: [u8; 48] =
    hex!("3582d92eff98ba5e575ae721ced2b32bf7bea4628971d339dc189fde10716a40b91a67f8eb300894eaebb921754cdd86");
pub const FOUNDERS_HASH_SHA3_512: [u8; 64] =
    hex!("c93086ce58c4a64ef15672b00836eca94d14ea3810a584360fb11e11f065d5949aa1307f9315bce31316c820e6f58f0dace98f48111e6538a3d7a231e58e51bf");

pub const BASE56_ALPHABET: &str = "23456789ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz";

pub const fn atoms_per_atho_for_network(_network: Network) -> u64 {
    ATOMS_PER_ATHO
}

pub const fn decimals_for_network(_network: Network) -> usize {
    DECIMALS
}
