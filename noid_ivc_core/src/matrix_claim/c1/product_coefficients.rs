// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use super::F256;

fn scalar(weights: &[F256], values: &[F256]) -> [F256; 2] {
    weights
        .chunks_exact(2)
        .zip(values.chunks_exact(2))
        .fold([F256::ZERO; 2], |[c, q], (w, v)| {
            [c + w[0] * v[0], q + (w[0] + w[1]) * (v[0] + v[1])]
        })
}

#[cfg(all(target_arch = "x86_64", feature = "research-typed-state"))]
mod vector {
    use super::*;
    use core::arch::x86_64::*;
    use noid_core::packed::clmul_avx2::{mul_gcm_x2, reduce_gcm_x2};

    #[inline]
    #[target_feature(enable = "avx2,vpclmulqdq")]
    unsafe fn add_product(sum: &mut [__m256i; 2], a: __m256i, b: __m256i) {
        let t_ll = _mm256_clmulepi64_epi128(a, b, 0x00);
        let t_hh = _mm256_clmulepi64_epi128(a, b, 0x11);
        let mid = _mm256_xor_si256(
            _mm256_clmulepi64_epi128(a, b, 0x01),
            _mm256_clmulepi64_epi128(a, b, 0x10),
        );
        let lo = _mm256_xor_si256(t_ll, _mm256_bslli_epi128(mid, 8));
        let hi = _mm256_xor_si256(t_hh, _mm256_bsrli_epi128(mid, 8));
        sum[0] = _mm256_xor_si256(sum[0], lo);
        sum[1] = _mm256_xor_si256(sum[1], hi);
    }

    #[target_feature(enable = "avx2,vpclmulqdq")]
    pub unsafe fn coefficients(weights: &[F256], values: &[F256]) -> [F256; 2] {
        let mut constant = [_mm256_setzero_si256(); 2];
        let mut quadratic = constant;
        let mut mixed = constant;
        // Accumulate the three Karatsuba products over GF(2^128) before reducing.
        // The two lanes of `mixed` hold the constant and quadratic terms.
        for (w, v) in weights.chunks_exact(2).zip(values.chunks_exact(2)) {
            unsafe {
                let wa = _mm256_loadu_si256((&w[0] as *const F256).cast());
                let va = _mm256_loadu_si256((&v[0] as *const F256).cast());
                let wb = _mm256_xor_si256(wa, _mm256_loadu_si256((&w[1] as *const F256).cast()));
                let vb = _mm256_xor_si256(va, _mm256_loadu_si256((&v[1] as *const F256).cast()));
                add_product(&mut constant, wa, va);
                add_product(&mut quadratic, wb, vb);
                let row_sum = |a, b| {
                    _mm256_xor_si256(
                        _mm256_permute2x128_si256(a, b, 0x20),
                        _mm256_permute2x128_si256(a, b, 0x31),
                    )
                };
                add_product(&mut mixed, row_sum(wa, wb), row_sum(va, vb));
            }
        }
        unsafe {
            let a = reduce_gcm_x2(constant[1], constant[0]);
            let b = reduce_gcm_x2(quadratic[1], quadratic[0]);
            let cross = reduce_gcm_x2(mixed[1], mixed[0]);
            let v0 = _mm256_permute2x128_si256(a, b, 0x20);
            let v1 = _mm256_permute2x128_si256(a, b, 0x31);
            let tau = F256::new(F256::EXTENSION_TAU, F256::EXTENSION_TAU);
            let low = _mm256_xor_si256(
                v0,
                mul_gcm_x2(v1, _mm256_loadu_si256((&tau as *const F256).cast())),
            );
            let high = _mm256_xor_si256(v0, cross);
            let mut out = [F256::ZERO; 2];
            _mm256_storeu_si256(
                (&mut out[0] as *mut F256).cast(),
                _mm256_permute2x128_si256(low, high, 0x20),
            );
            _mm256_storeu_si256(
                (&mut out[1] as *mut F256).cast(),
                _mm256_permute2x128_si256(low, high, 0x31),
            );
            out
        }
    }

    #[target_feature(enable = "avx2,vpclmulqdq")]
    pub unsafe fn dot(weights: &[F256], mut value: impl FnMut(usize) -> F256) -> F256 {
        let mut coordinates = [_mm256_setzero_si256(); 2];
        let mut mixed = coordinates;
        for (index, weight) in weights.iter().enumerate() {
            let value = value(index);
            // SAFETY: both pointers cover one complete F256, and the host
            // selected this kernel only with AVX2 and VPCLMULQDQ enabled.
            unsafe {
                let a = _mm256_loadu_si256((weight as *const F256).cast());
                let b = _mm256_loadu_si256((&value as *const F256).cast());
                add_product(&mut coordinates, a, b);
                let a_sum = _mm256_xor_si256(a, _mm256_permute2x128_si256(a, a, 0x01));
                let b_sum = _mm256_xor_si256(b, _mm256_permute2x128_si256(b, b, 0x01));
                add_product(&mut mixed, a_sum, b_sum);
            }
        }
        let mut direct = F256::ZERO;
        let mut cross = F256::ZERO;
        // SAFETY: each output receives exactly one complete F256.
        unsafe {
            _mm256_storeu_si256(
                (&mut direct as *mut F256).cast(),
                reduce_gcm_x2(coordinates[1], coordinates[0]),
            );
            _mm256_storeu_si256(
                (&mut cross as *mut F256).cast(),
                reduce_gcm_x2(mixed[1], mixed[0]),
            );
        }
        F256::new(
            direct.lo + direct.hi * F256::EXTENSION_TAU,
            direct.lo + cross.lo,
        )
    }
}

pub(crate) fn dot_product(weights: &[F256], mut value: impl FnMut(usize) -> F256) -> F256 {
    #[cfg(all(target_arch = "x86_64", feature = "research-typed-state"))]
    if weights.len() >= 8 && noid_core::cpu::avx2_vpclmul_available() {
        // SAFETY: the CPU check covers both features used in the kernel.
        return unsafe { vector::dot(weights, value) };
    }
    weights
        .iter()
        .enumerate()
        .fold(F256::ZERO, |sum, (index, &weight)| {
            sum + weight * value(index)
        })
}

pub(crate) fn coefficients(weights: &[F256], values: &[F256]) -> [F256; 2] {
    #[cfg(all(target_arch = "x86_64", feature = "research-typed-state"))]
    if weights.len().min(values.len()) >= 2 && noid_core::cpu::avx2_vpclmul_available() {
        // The slices contain complete field elements and the CPU has both required features.
        return unsafe { vector::coefficients(weights, values) };
    }
    scalar(weights, values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_coefficients_match_scalar_with_trailing_elements_and_unequal_lengths() {
        let mut channel =
            crate::challenger::FsLaneChallenger::new_c1(b"packed map coefficient fixture");
        use crate::challenger::Challenger;
        let weights = channel.sample_f256_vec(259);
        let values = channel.sample_f256_vec(259);
        for width in [0, 1, 2, 4, 9, 19, 32, 63, 64, 128, 259] {
            assert_eq!(
                coefficients(&weights[..width], &values),
                scalar(&weights[..width], &values)
            );
            assert_eq!(
                coefficients(&weights, &values[..width]),
                scalar(&weights, &values[..width])
            );
        }
    }

    #[test]
    fn dot_matches_scalar_for_partial_blocks() {
        use crate::challenger::{Challenger, FsLaneChallenger};
        let mut channel = FsLaneChallenger::new_c1(b"packed map dot fixture");
        let weights = channel.sample_f256_vec(259);
        let values = channel.sample_f256_vec(259);
        for width in [0, 1, 7, 8, 19, 32, 63, 64, 128, 259] {
            let expected = weights[..width]
                .iter()
                .zip(&values)
                .fold(F256::ZERO, |sum, (&a, &b)| sum + a * b);
            assert_eq!(
                dot_product(&weights[..width], |index| values[index]),
                expected
            );
        }
    }
}
