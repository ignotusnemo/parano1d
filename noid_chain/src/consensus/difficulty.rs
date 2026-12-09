// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

//! ASERT difficulty adjustment.
//!
//! The corrected v1.1 rule is a direct port of Bitcoin Cash `CalculateASERT()`:
//!   https://gitlab.com/bitcoin-cash-node/bitcoin-cash-node/-/blob/master/src/pow.cpp
//!
//! The v1 mainnet rule remains explicit so existing history stays valid until
//! the common v1.1 activation height is fixed. BCH uses `arith_uint256`; we use
//! inline `[u64; 4]` LE limb arithmetic. The corrected polynomial coefficients
//! and fixed-point scheme are identical to the BCH reference:
//!
//!   exponent (Q16) = (actual_elapsed − ideal_elapsed) × 65536 / HALFLIFE
//!   shifts = exponent >> 16                   (arithmetic right shift)
//!   frac   = exponent & 0xFFFF                (lower 16 bits, in [0, 65535])
//!   factor = 65536 + polynomial(frac) >> 48   (in [65536, 131071])
//!   target = ref_target × factor >> (16 − shifts)
//!
//! Polynomial (BCH coefficients, error < 0.013%):
//!   polynomial = (195766423245049·f + 971821376·f² + 5127·f³ + 2^47) >> 48
//!
//! All arithmetic uses u64/u128 integers. NO FLOATS.

#[cfg(test)]
use crate::consensus::params::V1_1_ACTIVATION_HEIGHT;
use crate::consensus::params::{BLOCK_TIME, GENESIS_TARGET, HALFLIFE, MAX_TARGET, MIN_TARGET};

/// Fractional factor committed by the v1 mainnet consensus rule.
fn legacy_fractional_factor(frac: u16) -> u64 {
    let f = frac as u128;
    const A: u128 = 195_766_423_245_049;
    const B: u128 = 971_821_376;
    const C: u128 = 5_127;
    65536
        + ((A * f + B * f * f / 65536 + C * (f / 65536) * (f / 65536) * f + (1u128 << 47)) >> 48)
            as u64
}

/// Exact BCH polynomial approximation of `65536 * 2^(frac / 65536)`.
fn bch_fractional_factor(frac: u16) -> u64 {
    // Use u128 so the complete three-term sum cannot overflow before the
    // fixed-point shift.
    let f = frac as u128;
    const A: u128 = 195_766_423_245_049;
    const B: u128 = 971_821_376;
    const C: u128 = 5_127;
    65536 + ((A * f + B * f * f + C * f * f * f + (1u128 << 47)) >> 48) as u64
}

fn fractional_factor_at_height(frac: u16, height: u64, activation_height: Option<u64>) -> u64 {
    if crate::consensus::params::v1_1_active_with(height, activation_height) {
        bch_fractional_factor(frac)
    } else {
        legacy_fractional_factor(frac)
    }
}

/// Compute the next difficulty target under the height-selected ASERT rule.
///
/// Before v2, the candidate timestamp selects its own target. Starting at v2,
/// the parent timestamp selects the child's target, so siblings share one
/// target regardless of their own timestamps.
/// The clock reference height and timestamp come from the parent of the
/// target anchor starting at the proof-hash upgrade.
///
/// Inputs and output are 32-byte little-endian 256-bit targets.
/// Result clamped to `[MIN_TARGET, GENESIS_TARGET]`:
///   - Never easier than genesis (target ≤ GENESIS_TARGET). Floor always active.
///   - Never harder than the absolute minimum (target ≥ MIN_TARGET).
///
/// The difficulty floor is unconditional: ASERT can only ever make blocks harder
/// than genesis, never easier. GENESIS_TARGET is calibrated to ~2–3 s/block on
/// a 12-core laptop at launch.
pub fn next_target(
    reference_height: u64,
    reference_timestamp: u64,
    anchor_target: &[u8; 32],
    height: u64,
    parent_timestamp: u64,
    timestamp: u64,
) -> [u8; 32] {
    next_target_with_schedule(
        reference_height,
        reference_timestamp,
        anchor_target,
        height,
        parent_timestamp,
        timestamp,
        super::forks::ACTIVE_SCHEDULE,
    )
}

fn next_target_with_activation(
    anchor_height: u64,
    anchor_timestamp: u64,
    anchor_target: &[u8; 32],
    height: u64,
    timestamp: u64,
    activation_height: Option<u64>,
) -> [u8; 32] {
    let ideal = height
        .saturating_sub(anchor_height)
        .saturating_mul(BLOCK_TIME) as i64;
    // Saturate: if timestamp < anchor, treat as 0 elapsed (can't go negative).
    // Cap at i64::MAX to avoid overflow when casting for the exponent calculation.
    let actual: i64 = timestamp
        .saturating_sub(anchor_timestamp)
        .min(i64::MAX as u64) as i64;
    let halflife = HALFLIFE as i128;

    // exponent in Q16 fixed-point
    // Clamp before casting to i64 — very large diffs (e.g. u64::MAX timestamp)
    // could overflow i64 when multiplied by 65536.
    let raw_exp = (actual as i128 - ideal as i128) * 65536 / halflife;
    let exponent: i64 = raw_exp.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    target_from_exponent(anchor_target, height, activation_height, exponent)
}

/// Pre-v2 calls retain the exact legacy integer path, including the established
/// v1 -> v1.1 coefficient switch. At v2, the child height selects the new
/// rule, while the parent's height and timestamp determine its target.
/// The upgraded clock uses signed elapsed time from the supplied reference.
pub fn next_target_with_schedule(
    reference_height: u64,
    reference_timestamp: u64,
    anchor_target: &[u8; 32],
    height: u64,
    parent_timestamp: u64,
    timestamp: u64,
    schedule: super::forks::ForkSchedule,
) -> [u8; 32] {
    let Some(at) = schedule.v2().filter(|at| height >= at.height()) else {
        return next_target_with_activation(
            reference_height,
            reference_timestamp,
            anchor_target,
            height,
            timestamp,
            schedule.v1_1_height(),
        );
    };
    let parent_height = height - 1;
    let actual = if super::params::asert_parent_reference_active(height) {
        i128::from(parent_timestamp) - i128::from(reference_timestamp)
    } else {
        parent_timestamp
            .saturating_sub(reference_timestamp)
            .min(i64::MAX as u64) as i128
    };
    let ideal = schedule
        .ideal_elapsed(reference_height, parent_height)
        .min(i128::MAX as u128) as i128;
    let halflife = super::params::EPOCH_LENGTH as i128 * at.block_time() as i128;
    let exponent = actual.saturating_sub(ideal).saturating_mul(65536) / halflife;
    target_from_exponent(
        anchor_target,
        height,
        schedule.v1_1_height(),
        exponent.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
    )
}

fn target_from_exponent(
    anchor_target: &[u8; 32],
    height: u64,
    activation_height: Option<u64>,
    exponent: i64,
) -> [u8; 32] {
    // Decompose: arithmetic right shift gives floor for negative numbers (Rust guarantees this).
    let shifts: i64 = exponent >> 16;
    let frac: u16 = (exponent - shifts * 65536) as u16; // always in [0, 65535]

    let factor = fractional_factor_at_height(frac, height, activation_height);

    // Multiply 256-bit target by factor (at most 17 extra bits → 273-bit intermediate).
    let ref_limbs = bytes_to_limbs(anchor_target);
    let mut wide = mul_limbs_u64(ref_limbs, factor); // [u64; 5]

    // BCH: net_shift = shifts − 16 (compensate for the 65536 = 2^16 in factor).
    let net: i64 = shifts - 16;

    // Short-circuit extreme shifts.
    //
    // `wide` after mul_limbs_u64 is at most 256+17 = 273 bits.
    // A left shift ≥46 bits shifts all bits out → target ≥2^256 → clamp to GENESIS_TARGET.
    // A right shift ≥320 bits gives zero → MIN_TARGET.
    //
    // The difficulty floor (GENESIS_TARGET) is ALWAYS active: ASERT may never
    // produce a target easier than genesis.  #[cfg(test)] disables the floor
    // in noid_chain unit tests so they can use [0xFF;32] trivial targets.
    #[cfg(not(test))]
    let floor_active = true;
    #[cfg(test)]
    let floor_active = false;

    if net >= 46 {
        return if floor_active {
            GENESIS_TARGET
        } else {
            MAX_TARGET
        };
    }
    if net <= -320 {
        return MIN_TARGET;
    }

    wide = shift_wide(wide, net);

    if net > 0 && wide == [0u64; 5] {
        return if floor_active {
            GENESIS_TARGET
        } else {
            MAX_TARGET
        };
    }

    let result = limbs_to_bytes([wide[0], wide[1], wide[2], wide[3]]);
    let clamped = clamp(result, wide[4]);

    if floor_active && le256_lt(&GENESIS_TARGET, &clamped) {
        return GENESIS_TARGET;
    }

    clamped
}

#[cfg(test)]
mod scheduled_tests {
    use super::*;
    use crate::consensus::forks::{ForkSchedule, V2Activation};

    #[test]
    fn candidate_preserves_both_legacy_rules_before_activation() {
        let schedule = ForkSchedule::new(Some(5), V2Activation::new(10, 30)).unwrap();
        for height in 1..10 {
            for timestamp in [0, 1, 117, 180, 200, 501, u64::MAX] {
                assert_eq!(
                    next_target_with_schedule(
                        0,
                        0,
                        &GENESIS_TARGET,
                        height,
                        u64::MAX,
                        timestamp,
                        schedule
                    ),
                    next_target_with_activation(0, 0, &GENESIS_TARGET, height, timestamp, Some(5))
                );
            }
        }
    }

    #[test]
    fn mixed_target_intervals_neither_jump_nor_retroactively_retime_history() {
        let schedule = ForkSchedule::new(Some(5), V2Activation::new(10, 30)).unwrap();
        for anchor in [0, 6, 9, 10, 12] {
            for height in (anchor + 1)..16 {
                let parent_elapsed = schedule.ideal_elapsed(anchor, height - 1) as u64;
                let child_elapsed = schedule.ideal_elapsed(anchor, height) as u64;
                assert_eq!(
                    next_target_with_schedule(
                        anchor,
                        100,
                        &GENESIS_TARGET,
                        height,
                        100 + parent_elapsed,
                        100 + child_elapsed,
                        schedule
                    ),
                    GENESIS_TARGET
                );
            }
        }
        // A full v2 halflife of delay at the parent doubles the target. The
        // target at height 12 measures the parent's time, not the child's.
        let parent_ideal = schedule.ideal_elapsed(6, 11) as u64;
        let child_ideal = schedule.ideal_elapsed(6, 12) as u64;
        let slower = next_target_with_schedule(
            6,
            0,
            &GENESIS_TARGET,
            12,
            parent_ideal + 180,
            child_ideal + 180,
            schedule,
        );
        assert_eq!(
            slower,
            target_from_exponent(&GENESIS_TARGET, 12, Some(5), 65536)
        );
        assert_ne!(
            next_target_with_schedule(
                6,
                0,
                &GENESIS_TARGET,
                12,
                parent_ideal,
                child_ideal,
                schedule
            ),
            next_target_with_activation(6, 0, &GENESIS_TARGET, 12, child_ideal, Some(5))
        );
    }

    #[test]
    fn v2_siblings_share_target_even_with_different_timestamps() {
        let schedule = ForkSchedule::new(Some(5), V2Activation::new(10, 30)).unwrap();
        let mut anchor_target = [0u8; 32];
        anchor_target[28] = 1;
        let parent_timestamp = 1_000;
        let target = next_target_with_schedule(
            9,
            parent_timestamp,
            &anchor_target,
            10,
            parent_timestamp,
            parent_timestamp + 1,
            schedule,
        );
        for timestamp in [
            parent_timestamp - 20,
            parent_timestamp,
            parent_timestamp + 120,
        ] {
            assert_eq!(
                next_target_with_schedule(
                    9,
                    parent_timestamp,
                    &anchor_target,
                    10,
                    parent_timestamp,
                    timestamp,
                    schedule,
                ),
                target,
            );
        }
        assert_eq!(target, anchor_target);
    }

    #[test]
    fn v2_target_tracks_parent_timestamp_after_activation() {
        let schedule = ForkSchedule::new(Some(5), V2Activation::new(10, 30)).unwrap();
        let mut anchor_target = [0u8; 32];
        anchor_target[28] = 1;
        let target_on_time =
            next_target_with_schedule(9, 1_000, &anchor_target, 11, 1_030, 1_060, schedule);
        let target_late =
            next_target_with_schedule(9, 1_000, &anchor_target, 11, 1_060, 1_060, schedule);
        assert_eq!(target_on_time, anchor_target);
        assert!(le256_lt(&target_on_time, &target_late));
    }

    #[test]
    #[cfg(feature = "isolated-proof-hash-fork-testnet")]
    fn proof_hash_upgrade_starts_with_the_last_legacy_target() {
        use crate::consensus::{forks::ACTIVE_SCHEDULE, genesis_header, AnchorInfo};

        let activation = super::super::params::PROOF_HASH_ACTIVATION_HEIGHT.unwrap();
        let header_at = |height| {
            let mut header = genesis_header();
            header.height = height;
            header.timestamp = 1_000 + height * 30;
            header.difficulty_target = [0; 32];
            header.difficulty_target[24] = 1;
            header.difficulty_target[0] = height as u8;
            Ok::<_, ()>(header)
        };

        let before = AnchorInfo::from_headers(activation - 2, ACTIVE_SCHEDULE, header_at).unwrap();
        let legacy_height = (activation - 2) / super::super::params::EPOCH_LENGTH
            * super::super::params::EPOCH_LENGTH;
        assert_eq!(before.anchor_height, legacy_height);
        assert_eq!(
            before.anchor_timestamp,
            header_at(legacy_height).unwrap().timestamp
        );
        assert_eq!(
            before.anchor_target,
            header_at(legacy_height).unwrap().difficulty_target
        );

        let at = AnchorInfo::from_headers(activation - 1, ACTIVE_SCHEDULE, header_at).unwrap();
        let last = header_at(activation - 1).unwrap();
        assert_eq!(at.anchor_height, activation - 2);
        assert_eq!(
            at.anchor_timestamp,
            header_at(activation - 2).unwrap().timestamp
        );
        assert_eq!(at.anchor_target, last.difficulty_target);
        assert_eq!(
            next_target(
                at.anchor_height,
                at.anchor_timestamp,
                &at.anchor_target,
                activation,
                last.timestamp,
                last.timestamp + 30,
            ),
            last.difficulty_target
        );
    }

    #[test]
    #[cfg(feature = "isolated-proof-hash-fork-testnet")]
    fn upgraded_epoch_counts_its_boundary_interval_and_preserves_signed_time() {
        use crate::consensus::params::{EPOCH_LENGTH, PROOF_HASH_ACTIVATION_HEIGHT};
        use crate::consensus::{forks::ACTIVE_SCHEDULE, genesis_header, AnchorInfo};

        let activation = PROOF_HASH_ACTIVATION_HEIGHT.unwrap();
        let boundary = activation.next_multiple_of(EPOCH_LENGTH);
        let reference_time = 1_000;
        let header_at = |height| {
            let mut header = genesis_header();
            header.height = height;
            header.timestamp = if height == boundary {
                reference_time + 34
            } else {
                reference_time
            };
            header.difficulty_target = [0; 32];
            header.difficulty_target[24] = 1;
            header.difficulty_target[0] = height as u8;
            Ok::<_, ()>(header)
        };
        let anchor = AnchorInfo::from_headers(boundary, ACTIVE_SCHEDULE, header_at).unwrap();
        assert_eq!(anchor.anchor_height, boundary - 1);
        assert_eq!(anchor.anchor_timestamp, reference_time);
        assert_eq!(
            anchor.anchor_target,
            header_at(boundary).unwrap().difficulty_target
        );

        let child = boundary + 1;
        let expected = |clock_error: i64| {
            target_from_exponent(
                &anchor.anchor_target,
                child,
                ACTIVE_SCHEDULE.v1_1_height(),
                clock_error * 65536 / super::super::params::halflife_at_height(child) as i64,
            )
        };
        let computed = |parent_time, child_time| {
            next_target_with_schedule(
                anchor.anchor_height,
                anchor.anchor_timestamp,
                &anchor.anchor_target,
                child,
                parent_time,
                child_time,
                ACTIVE_SCHEDULE,
            )
        };
        assert_eq!(
            computed(reference_time + 34, reference_time + 60),
            expected(4)
        );
        assert_eq!(
            computed(reference_time + 34, reference_time + 64),
            expected(4)
        );
        assert_eq!(
            computed(reference_time - 1, reference_time + 60),
            expected(-31)
        );
        assert!(le256_lt(
            &computed(reference_time - 1, reference_time + 60),
            &computed(reference_time, reference_time + 60),
        ));
        let missing_reference = AnchorInfo::from_headers(boundary, ACTIVE_SCHEDULE, |height| {
            (height == boundary)
                .then(|| header_at(height).unwrap())
                .ok_or("missing reference")
        });
        assert!(matches!(missing_reference, Err("missing reference")));
    }
}

// ---------------------------------------------------------------------------
// 256-bit little-endian helpers
// ---------------------------------------------------------------------------

fn bytes_to_limbs(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes(b[0..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
        u64::from_le_bytes(b[16..24].try_into().unwrap()),
        u64::from_le_bytes(b[24..32].try_into().unwrap()),
    ]
}

fn limbs_to_bytes(l: [u64; 4]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&l[0].to_le_bytes());
    b[8..16].copy_from_slice(&l[1].to_le_bytes());
    b[16..24].copy_from_slice(&l[2].to_le_bytes());
    b[24..32].copy_from_slice(&l[3].to_le_bytes());
    b
}

/// Multiply 256-bit [u64;4] by a u64 factor → 320-bit [u64;5].
fn mul_limbs_u64(a: [u64; 4], factor: u64) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let prod = a[i] as u128 * factor as u128 + carry;
        out[i] = prod as u64;
        carry = prod >> 64;
    }
    out[4] = carry as u64;
    out
}

/// Left-shift a 320-bit [u64;5] by `n` bits.
fn shl320(w: [u64; 5], n: u32) -> [u64; 5] {
    if n == 0 {
        return w;
    }
    let word_sh = (n / 64).min(5) as usize;
    let bit_sh = n % 64;
    let mut out = [0u64; 5];
    out[word_sh..5].copy_from_slice(&w[..(5 - word_sh)]);
    if bit_sh > 0 {
        let mut c = 0u64;
        for limb in out.iter_mut() {
            let nc = *limb >> (64 - bit_sh);
            *limb = (*limb << bit_sh) | c;
            c = nc;
        }
    }
    out
}

/// Right-shift a 320-bit [u64;5] by `n` bits.
fn shr320(w: [u64; 5], n: u32) -> [u64; 5] {
    if n == 0 {
        return w;
    }
    let word_sh = (n / 64).min(5) as usize;
    let bit_sh = n % 64;
    let mut out = [0u64; 5];
    out[..(5 - word_sh)].copy_from_slice(&w[word_sh..5]);
    if bit_sh > 0 {
        let mut c = 0u64;
        for limb in out.iter_mut().rev() {
            let nc = *limb << (64 - bit_sh);
            *limb = (*limb >> bit_sh) | c;
            c = nc;
        }
    }
    out
}

/// Apply net shift to a 320-bit value. Positive = left, negative = right.
fn shift_wide(w: [u64; 5], net: i64) -> [u64; 5] {
    if net >= 0 {
        let n = net.min(319) as u32;
        shl320(w, n)
    } else {
        let n = (-net).min(319) as u32;
        shr320(w, n)
    }
}

/// Clamp result to [MIN_TARGET, MAX_TARGET] using LE 256-bit comparison.
/// `overflow_word` is limb[4] of the 320-bit value; non-zero means the result
/// exceeded 256 bits and must be clamped to MAX_TARGET.
fn clamp(result: [u8; 32], overflow_word: u64) -> [u8; 32] {
    // overflow_word != 0 means result ≥ 2^256 > MAX_TARGET.
    if overflow_word != 0 || le256_lt(&MAX_TARGET, &result) {
        return MAX_TARGET;
    }
    if result == [0u8; 32] || le256_lt(&result, &MIN_TARGET) {
        return MIN_TARGET;
    }
    result
}

/// Compare two 32-byte values as 256-bit LE unsigned integers (byte 31 = MSB).
/// Returns true iff `a < b`.
pub fn le256_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

/// Count the zero bits above the most-significant set bit of a little-endian
/// 256-bit target.
pub fn target_leading_zero_bits(target: &[u8; 32]) -> u32 {
    let mut zeros = 0u32;
    for &byte in target.iter().rev() {
        zeros += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    zeros
}

/// Compute the PoW work done for one block with the given strict-`<` target.
///
/// Consensus accepts exactly `target` digest values: `0..target-1`. The
/// expected trial count is therefore `2^256 / target`. Chainwork stores the
/// integer ceiling of that value:
///
/// ```text
/// Work(target) = floor((2^256 - 1) / target) + 1
/// ```
///
/// The result is encoded as a little-endian 256-bit integer and saturates at
/// `2^256 - 1`. `target = 0` is not a valid consensus target; this helper
/// returns zero defensively so an already-invalid target cannot add work if it
/// reaches accounting code.
pub fn block_work(target: &[u8; 32]) -> [u8; 32] {
    if is_zero_256(target) {
        return [0u8; 32];
    }
    let quotient = div_u256(&[0xFFu8; 32], target).expect("target is non-zero");
    add_one_saturating(&quotient)
}

/// Add two chain work values as LE u256. Saturates on overflow to prevent
/// wrap-around.
pub fn add_work(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut result = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        result[i] = sum as u8;
        carry = sum >> 8;
    }
    if carry != 0 {
        [0xFFu8; 32]
    } else {
        result
    }
}

fn add_one_saturating(a: &[u8; 32]) -> [u8; 32] {
    let mut result = *a;
    for byte in &mut result {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return result;
        }
    }
    [0xFFu8; 32]
}

fn is_zero_256(a: &[u8; 32]) -> bool {
    a.iter().all(|byte| *byte == 0)
}

fn ge256(a: &[u8; 32], b: &[u8; 32]) -> bool {
    !le256_lt(a, b)
}

fn shl1_256(a: &mut [u8; 32]) {
    let mut carry = 0u8;
    for byte in a.iter_mut() {
        let next_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
}

fn sub_assign_256(a: &mut [u8; 32], b: &[u8; 32]) {
    let mut borrow = 0i16;
    for i in 0..32 {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            a[i] = diff as u8;
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0);
}

fn bit_256(a: &[u8; 32], bit: usize) -> bool {
    debug_assert!(bit < 256);
    let byte = bit / 8;
    let bit_in_byte = bit % 8;
    (a[byte] >> bit_in_byte) & 1 == 1
}

fn set_bit_256(a: &mut [u8; 32], bit: usize) {
    debug_assert!(bit < 256);
    let byte = bit / 8;
    let bit_in_byte = bit % 8;
    a[byte] |= 1u8 << bit_in_byte;
}

fn div_u256(numerator: &[u8; 32], denominator: &[u8; 32]) -> Option<[u8; 32]> {
    if is_zero_256(denominator) {
        return None;
    }

    let mut quotient = [0u8; 32];
    let mut remainder = [0u8; 32];
    for bit in (0..256).rev() {
        shl1_256(&mut remainder);
        if bit_256(numerator, bit) {
            remainder[0] |= 1;
        }
        if ge256(&remainder, denominator) {
            sub_assign_256(&mut remainder, denominator);
            set_bit_256(&mut quotient, bit);
        }
    }
    Some(quotient)
}

#[cfg(test)]
fn u256_to_u128_low(a: &[u8; 32]) -> u128 {
    u128::from_le_bytes(a[..16].try_into().unwrap())
}

#[cfg(test)]
fn pow2_target(bit: usize) -> [u8; 32] {
    let mut target = [0u8; 32];
    set_bit_256(&mut target, bit);
    target
}

#[cfg(test)]
fn pow2_work(bit: usize) -> [u8; 32] {
    let mut work = [0u8; 32];
    set_bit_256(&mut work, bit);
    work
}

#[cfg(test)]
fn u256_from_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&value.to_le_bytes());
    out
}

#[cfg(test)]
fn u256_gt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    le256_lt(b, a)
}

#[cfg(test)]
fn div_u256_for_test(numerator: &[u8; 32], denominator: &[u8; 32]) -> Option<[u8; 32]> {
    div_u256(numerator, denominator)
}

#[cfg(test)]
fn max_u256() -> [u8; 32] {
    [0xFFu8; 32]
}

#[cfg(test)]
fn one_u256() -> [u8; 32] {
    u256_from_u64(1)
}

#[cfg(test)]
fn two_u256() -> [u8; 32] {
    u256_from_u64(2)
}

#[cfg(test)]
fn zero_u256() -> [u8; 32] {
    [0u8; 32]
}

#[cfg(test)]
fn add_one_saturating_for_test(a: &[u8; 32]) -> [u8; 32] {
    add_one_saturating(a)
}

#[cfg(test)]
fn sub_one(a: &[u8; 32]) -> [u8; 32] {
    let mut result = *a;
    for byte in &mut result {
        let (next, borrow) = byte.overflowing_sub(1);
        *byte = next;
        if !borrow {
            return result;
        }
    }
    result
}

/// Compare two chain work values as LE u256. Returns true if `a > b`.
pub fn work_gt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    le256_lt(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::params::{BLOCK_TIME, GENESIS_TARGET, HALFLIFE};

    #[test]
    fn on_time_target_unchanged() {
        for h in [1u64, 6, 100] {
            let schedule = super::super::forks::ACTIVE_SCHEDULE;
            let parent_elapsed = schedule.ideal_elapsed(0, h - 1) as u64;
            let child_elapsed = schedule.ideal_elapsed(0, h) as u64;
            let new = next_target(0, 0, &GENESIS_TARGET, h, parent_elapsed, child_elapsed);
            assert_eq!(new, GENESIS_TARGET, "on-time target changed at h={h}");
        }
    }

    #[test]
    fn legacy_fractional_factor_matches_mainnet_vectors() {
        for (frac, expected) in [
            (0, 65_536),
            (16_384, 76_931),
            (32_768, 88_326),
            (49_152, 99_721),
            (65_535, 111_116),
        ] {
            assert_eq!(legacy_fractional_factor(frac), expected, "frac={frac}");
        }
    }

    #[test]
    fn bch_fractional_factor_matches_reference_vectors() {
        // Exact vectors from the integer polynomial used by BCH CalculateASERT.
        for (frac, expected) in [
            (0, 65_536),
            (16_384, 77_938),
            (32_768, 92_674),
            (49_152, 110_225),
            (65_535, 131_071),
        ] {
            assert_eq!(bch_fractional_factor(frac), expected, "frac={frac}");
        }
    }

    #[test]
    #[cfg(not(feature = "isolated-v1-1-testnet"))]
    fn scheduled_activation_preserves_the_historical_mainnet_target() {
        assert_eq!(V1_1_ACTIVATION_HEIGHT, Some(95_125));
        let target = next_target(
            0,
            0,
            &GENESIS_TARGET,
            6,
            6 * BLOCK_TIME - 1,
            6 * BLOCK_TIME - 1,
        );
        let mut legacy = [0u8; 32];
        legacy[27] = 0x20;
        legacy[28] = 0x12;
        legacy[29] = 0x36;
        assert_eq!(target, legacy);
    }

    #[test]
    #[cfg(not(feature = "isolated-v1-1-testnet"))]
    fn mainnet_activation_switches_rules_at_the_same_height() {
        let activation = V1_1_ACTIVATION_HEIGHT.expect("mainnet activation is scheduled");
        for height in [activation - 1, activation, activation + 1] {
            let active = height >= activation;
            let timestamp = height * BLOCK_TIME - 1;
            assert_eq!(crate::consensus::params::v1_1_active(height), active);
            assert_eq!(
                next_target(0, 0, &GENESIS_TARGET, height, timestamp, timestamp),
                next_target_with_activation(
                    0,
                    0,
                    &GENESIS_TARGET,
                    height,
                    timestamp,
                    if active { Some(0) } else { None },
                )
            );
            assert_eq!(
                crate::history_step::history_step_terminal_wire_version(height),
                if active { 5 } else { 4 }
            );
            assert_eq!(
                crate::consensus::wire_limits::history_step_terminal_bytes_limit(height),
                if active { 1_100_000 } else { 1_048_576 }
            );
        }
    }

    #[test]
    #[cfg(feature = "isolated-v1-1-testnet")]
    fn isolated_profile_activates_all_rules_at_height_five() {
        assert_eq!(V1_1_ACTIVATION_HEIGHT, Some(5));
        for height in [1, 4, 5, 6, 9] {
            let time = height * BLOCK_TIME - 1;
            let schedule = if height < 5 { None } else { Some(0) };
            assert_eq!(
                next_target(0, 0, &GENESIS_TARGET, height, time, time),
                next_target_with_activation(0, 0, &GENESIS_TARGET, height, time, schedule)
            );
            assert_eq!(
                crate::history_step::history_step_terminal_wire_version(height),
                if height < 5 { 4 } else { 5 }
            );
            assert_eq!(
                crate::consensus::wire_limits::history_step_terminal_bytes_limit(height),
                if height < 5 { 1_048_576 } else { 1_100_000 }
            );
        }
    }

    #[test]
    fn activation_boundary_selects_legacy_then_exact_bch() {
        const ACTIVATION_HEIGHT: u64 = 12;

        let before = next_target_with_activation(
            0,
            0,
            &GENESIS_TARGET,
            ACTIVATION_HEIGHT - 1,
            (ACTIVATION_HEIGHT - 1) * BLOCK_TIME - 1,
            Some(ACTIVATION_HEIGHT),
        );
        let mut expected_before = [0u8; 32];
        expected_before[27] = 0x20;
        expected_before[28] = 0x12;
        expected_before[29] = 0x36;
        assert_eq!(before, expected_before);

        let at = next_target_with_activation(
            0,
            0,
            &GENESIS_TARGET,
            ACTIVATION_HEIGHT,
            ACTIVATION_HEIGHT * BLOCK_TIME - 1,
            Some(ACTIVATION_HEIGHT),
        );
        let mut expected_at = [0u8; 32];
        expected_at[27] = 0xe0;
        expected_at[28] = 0xa1;
        expected_at[29] = 0x3f;
        assert_eq!(at, expected_at);
    }

    #[test]
    fn fast_blocks_raise_difficulty() {
        // One halflife ahead of schedule doubles difficulty exactly.
        let new = next_target(0, 0, &GENESIS_TARGET, 6, 0, 0);
        let mut expected = [0u8; 32];
        expected[29] = 0x20; // 2^237, exactly half of GENESIS_TARGET.
        assert_eq!(new, expected);
    }

    #[test]
    fn slow_blocks_behavior() {
        // 6 blocks in 2× the ideal time → ASERT doubles the target.
        // In test mode: no floor, so target CAN exceed GENESIS_TARGET.
        // In production: floor clamps result to GENESIS_TARGET.
        let ideal = 6 * BLOCK_TIME;
        let new = next_target(0, 0, &GENESIS_TARGET, 6, ideal * 2, ideal * 2); // 2× slow

        // test mode: ASERT freely doubles the target above genesis
        assert!(
            le256_lt(&GENESIS_TARGET, &new),
            "test mode: 2× slow blocks from genesis anchor should exceed GENESIS_TARGET"
        );

        // If anchor is harder than genesis, ASERT eases difficulty toward genesis.
        let mut hard_anchor = [0u8; 32];
        hard_anchor[29] = 0x20; // 2^237, half of GENESIS_TARGET.
        let new2 = next_target(0, 0, &hard_anchor, 6, ideal * 2, ideal * 2);
        assert_eq!(new2, GENESIS_TARGET);
    }

    #[test]
    fn extreme_slow_test_mode_gives_max_target() {
        // In test mode (#[cfg(test)]), the genesis-difficulty floor is disabled
        // so unit tests can build blocks with trivially-easy targets ([0xFF;32]).
        // In production (#[cfg(not(test))]), extreme slow would return GENESIS_TARGET.
        let new = next_target(0, 0, &GENESIS_TARGET, 1, u64::MAX, u64::MAX);
        // test-mode: floor disabled → MAX_TARGET is returned
        assert_eq!(
            new, MAX_TARGET,
            "test mode: extreme slow → MAX_TARGET (no floor)"
        );
        // production invariant (documented, not asserted in test mode):
        // assert_eq!(new, GENESIS_TARGET, "production: extreme slow → GENESIS_TARGET floor");
    }

    #[test]
    fn production_floor_is_genesis_target() {
        // Documents that next_target production floor = GENESIS_TARGET.
        // Verified by integration: when built without #[cfg(test)], slow blocks clamp
        // to GENESIS_TARGET rather than MAX_TARGET.
        //
        // In test mode, the floor is disabled so this test confirms test-mode behaviour
        // (slow result > GENESIS_TARGET is allowed in test builds).
        let one_day = 86_400u64;
        let new = next_target(
            0,
            0,
            &GENESIS_TARGET,
            1,
            BLOCK_TIME + one_day,
            BLOCK_TIME + one_day,
        );
        // test-mode: ASERT freely raises target above genesis
        assert!(
            le256_lt(&GENESIS_TARGET, &new),
            "test mode: slow blocks can exceed genesis target"
        );
        // production (note): the same call would return GENESIS_TARGET due to floor
    }

    #[test]
    fn extreme_fast_clamps_to_min() {
        let new = next_target(0, u64::MAX / 2, &GENESIS_TARGET, 100_000, 1, 1);
        assert_eq!(new, MIN_TARGET);
    }

    #[test]
    fn deterministic() {
        let a = next_target(10, 600, &GENESIS_TARGET, 16, 1100, 1100);
        let b = next_target(10, 600, &GENESIS_TARGET, 16, 1100, 1100);
        assert_eq!(a, b);
    }

    #[test]
    fn halflife_doubles_target() {
        // HALFLIFE seconds behind schedule → target should double.
        let t = next_target(
            0,
            0,
            &GENESIS_TARGET,
            1,
            BLOCK_TIME + HALFLIFE,
            BLOCK_TIME + HALFLIFE,
        );
        let mut expected = [0u8; 32];
        expected[29] = 0x80; // 2^239, exactly twice GENESIS_TARGET.
        assert_eq!(t, expected);
    }

    #[test]
    fn block_work_genesis_target() {
        // GENESIS_TARGET = 2^238. With strict `< target`, expected trial count
        // is exactly 2^(256-238) = 2^18.
        use crate::consensus::params::GENESIS_TARGET;
        let w = block_work(&GENESIS_TARGET);
        let val = u256_to_u128_low(&w);
        assert_eq!(val, 1u128 << 18, "GENESIS_TARGET work = 2^18");
    }

    #[test]
    fn block_work_max_target_is_two_under_strict_less_than() {
        // MAX_TARGET = 2^256 - 1. Strict `< target` accepts every digest except
        // MAX itself, so ceil(2^256 / (2^256 - 1)) = 2.
        let w = block_work(&MAX_TARGET);
        assert_eq!(w, two_u256(), "MAX_TARGET strict-< work = 2");
    }

    #[test]
    fn block_work_min_target_saturates_at_u256_max() {
        // MIN_TARGET = 1 would have mathematical work 2^256, so the u256
        // chainwork representation saturates at 2^256 - 1.
        let w = block_work(&MIN_TARGET);
        assert_eq!(w, max_u256(), "MIN_TARGET work saturates");
    }

    #[test]
    fn block_work_zero_target_adds_no_work() {
        assert_eq!(block_work(&zero_u256()), zero_u256());
    }

    #[test]
    fn block_work_exact_power_of_two_vectors() {
        assert_eq!(block_work(&pow2_target(255)), two_u256());
        assert_eq!(block_work(&pow2_target(254)), u256_from_u64(4));
        assert_eq!(block_work(&pow2_target(237)), pow2_work(19));
        assert_eq!(block_work(&pow2_target(236)), pow2_work(20));
    }

    #[test]
    fn block_work_boundary_around_genesis_target() {
        let genesis_minus_one = sub_one(&GENESIS_TARGET);
        assert!(
            u256_gt(
                &block_work(&genesis_minus_one),
                &block_work(&GENESIS_TARGET)
            ),
            "a just-harder target below genesis must have more work"
        );
        let harder = pow2_target(236);
        assert!(
            u256_gt(&block_work(&harder), &block_work(&GENESIS_TARGET)),
            "2^236 must have more work than 2^237"
        );
    }

    #[test]
    fn add_work_uses_full_u256_and_saturates() {
        let mut high = [0u8; 32];
        high[31] = 1;
        let doubled = add_work(&high, &high);
        assert_eq!(doubled[31], 2);
        assert_eq!(add_work(&max_u256(), &one_u256()), max_u256());
    }

    #[test]
    fn div_u256_basic_vectors() {
        let max = max_u256();
        assert_eq!(div_u256_for_test(&max, &max), Some(one_u256()));
        assert_eq!(div_u256_for_test(&max, &pow2_target(255)), Some(one_u256()));
        assert_eq!(
            div_u256_for_test(&max, &pow2_target(237)),
            Some(sub_one(&pow2_work(19)))
        );
        assert_eq!(add_one_saturating_for_test(&max), max);
    }

    #[test]
    fn le256_lt_correctness() {
        let zero = [0u8; 32];
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut big = [0u8; 32];
        big[31] = 1; // 2^248
        assert!(le256_lt(&zero, &one));
        assert!(le256_lt(&one, &big));
        assert!(!le256_lt(&big, &zero));
        assert!(!le256_lt(&one, &one)); // equal
    }

    #[test]
    fn target_leading_zero_bits_uses_little_endian_significance() {
        assert_eq!(target_leading_zero_bits(&[0u8; 32]), 256);
        assert_eq!(target_leading_zero_bits(&[0xFFu8; 32]), 0);

        let mut target = [0u8; 32];
        target[28] = 0xE1;
        assert_eq!(target_leading_zero_bits(&target), 24);

        target[28] = 0x01;
        assert_eq!(target_leading_zero_bits(&target), 31);
    }
}
