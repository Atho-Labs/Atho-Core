// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Compact integer encoding helpers shared by Atho's wire and storage formats.
//!
//! The implementation mirrors Bitcoin-style compact size prefixes so callers can
//! produce canonical byte layouts for hashes, P2P payloads, and persisted data.

use crate::constants::WITNESS_SCALE_FACTOR;

/// Computes consensus weight from stripped/base and full serialized sizes.
pub const fn weight_from_base_and_total(base_bytes: usize, total_bytes: usize) -> usize {
    base_bytes
        .saturating_mul(WITNESS_SCALE_FACTOR.saturating_sub(1))
        .saturating_add(total_bytes)
}

/// Converts consensus weight to virtual bytes without overflowing at `usize::MAX`.
pub const fn vsize_from_weight(weight: usize) -> usize {
    weight.div_ceil(WITNESS_SCALE_FACTOR)
}

/// Returns the number of bytes needed to encode `value` as a compact size.
pub fn compact_size_len(value: usize) -> usize {
    match value as u64 {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Appends the canonical compact-size encoding for `value` to `out`.
pub fn write_compact_size(out: &mut Vec<u8>, value: usize) {
    let value = value as u64;
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weight_and_vsize_match_expanded_integer_algebra() {
        for base_bytes in 0usize..=512 {
            for extension_bytes in 0usize..=64 {
                let total_bytes = base_bytes + extension_bytes;
                let weight = weight_from_base_and_total(base_bytes, total_bytes);

                assert_eq!(weight, base_bytes * WITNESS_SCALE_FACTOR + extension_bytes);
                assert_eq!(
                    vsize_from_weight(weight),
                    base_bytes + extension_bytes.div_ceil(WITNESS_SCALE_FACTOR)
                );
            }
        }
    }

    #[test]
    fn vsize_ceiling_is_correct_at_rounding_and_overflow_boundaries() {
        for weight in [0, 1, 3, 4, 5, 7, 8, usize::MAX - 1, usize::MAX] {
            assert_eq!(
                vsize_from_weight(weight),
                weight / WITNESS_SCALE_FACTOR + usize::from(weight % WITNESS_SCALE_FACTOR != 0)
            );
        }
        assert_eq!(
            weight_from_base_and_total(usize::MAX, usize::MAX),
            usize::MAX
        );
    }
}
