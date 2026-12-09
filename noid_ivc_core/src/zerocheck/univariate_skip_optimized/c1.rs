//! C1 lifting of the Boolean-only fixed-coordinate first round.
//!
//! The 128 weights of the seven fixed coordinates form an F2 basis of F128.
//! Outer coordinates remain full C1 challenges in F256. Three base-field
//! contractions reconstruct the quadratic-extension contraction exactly.

use super::*;
use crate::field::F256;
use crate::ntt::AdditiveNttGf8;
use crate::zerocheck::field_c1::build_eq_table;
use rayon::prelude::*;

pub fn round1(a: &[u8], b: &[u8], c: &[u8], m: usize, outer: &[F256]) -> (Vec<F256>, Vec<F256>) {
    assert!(m >= K_SKIP + N_INNER && m < usize::BITS as usize);
    assert_eq!(outer.len(), m - K_SKIP - N_INNER);
    for values in [a, b, c] {
        assert_eq!(values.len(), (1usize << m) / 8);
    }
    let table = InvNttTableByteSingleGf8::new(
        &AdditiveNttGf8::new(K_SKIP, F8::ZERO),
        &AdditiveNttGf8::new(K_SKIP, F8(1 << K_SKIP)),
    );
    let scale = c_s_f128() * d_inv();
    let weights: Vec<_> = build_eq_table(outer)
        .into_iter()
        .map(|v| v.scale_base(scale))
        .collect();
    let convert = convert_table();
    let (ab, c) = (0..weights.len())
        .into_par_iter()
        .fold(
            || (WorkerState::new(), [F256::ZERO; ELL], [F256::ZERO; ELL]),
            |(mut state, mut ab, mut c_sum), index| {
                let byte_base = index * (1 << N_INNER) * N_CHUNKS;
                for medium in 0..1 << N_MEDIUM {
                    shift_reduce_inner_ab(
                        a,
                        b,
                        &table,
                        byte_base,
                        medium,
                        &mut state.chunk_ab_bytes[medium],
                        &mut state.a_col,
                        &mut state.b_col,
                    );
                    let offset = byte_base + medium * 64;
                    let input: &[u8; 64] = c[offset..offset + 64].try_into().unwrap();
                    bit_transpose_64bytes(input, &mut state.chunk_c_bytes[medium]);
                }
                for lane in 0..ELL {
                    let mut cf_ab = F128::ZERO;
                    let mut cf_c = F128::ZERO;
                    for medium in 0..1 << N_MEDIUM {
                        cf_ab +=
                            convert[medium * 256 + state.chunk_ab_bytes[medium][lane] as usize];
                        cf_c += convert[medium * 256 + state.chunk_c_bytes[medium][lane] as usize];
                    }
                    ab[lane] += weights[index].scale_base(cf_ab);
                    c_sum[lane] += weights[index].scale_base(cf_c);
                }
                (state, ab, c_sum)
            },
        )
        .map(|(_, ab, c)| (ab, c))
        .reduce(
            || ([F256::ZERO; ELL], [F256::ZERO; ELL]),
            |(mut a, mut c), (b, d)| {
                for i in 0..ELL {
                    a[i] += b[i];
                    c[i] += d[i];
                }
                (a, c)
            },
        );
    let low: Vec<_> = c.iter().map(|v| v.lo).collect();
    let high: Vec<_> = c.iter().map(|v| v.hi).collect();
    let low = ntt_extend_f128_vec_ghash(&low, &table);
    let high = ntt_extend_f128_vec_ghash(&high, &table);
    (
        ab.to_vec(),
        low.into_iter()
            .zip(high)
            .map(|(l, h)| F256::new(l, h))
            .collect(),
    )
}

/// Independent quadratic-extension contraction oracle.
pub fn round1_split(
    a: &[u8],
    b: &[u8],
    c: &[u8],
    m: usize,
    outer: &[F256],
) -> (Vec<F256>, Vec<F256>) {
    assert!(m >= K_SKIP + N_INNER && m < usize::BITS as usize);
    assert_eq!(outer.len(), m - K_SKIP - N_INNER);
    for values in [a, b, c] {
        assert_eq!(values.len(), (1usize << m) / 8);
    }
    let table = InvNttTableByteSingleGf8::new(
        &AdditiveNttGf8::new(K_SKIP, F8::ZERO),
        &AdditiveNttGf8::new(K_SKIP, F8(1 << K_SKIP)),
    );
    let n_hi = outer.len().min(SplitEqGhash::MAX_N_HI);
    let n_lo = outer.len() - n_hi;
    let low = build_eq_table(&outer[..n_lo]);
    let high = build_eq_table(&outer[n_lo..]);
    let d = d_inv();
    let lo: [Vec<F128>; 3] = std::array::from_fn(|mode| {
        low.iter()
            .map(|v| match mode {
                0 => v.lo * d,
                1 => v.hi * d,
                _ => (v.lo + v.hi) * d,
            })
            .collect()
    });
    let convert = convert_table();
    let result = (0..high.len())
        .into_par_iter()
        .fold(
            || std::array::from_fn::<_, 3, _>(|_| WorkerState::new()),
            |mut states, x_hi| {
                let v = high[x_hi];
                for (mode, weight) in [v.lo, v.hi, v.lo + v.hi].into_iter().enumerate() {
                    if weight.is_zero() {
                        continue;
                    }
                    process_one_x_hi(
                        x_hi,
                        low.len(),
                        n_lo + N_INNER,
                        0,
                        &[1 << N_MEDIUM],
                        a,
                        b,
                        c,
                        &table,
                        &lo[mode],
                        weight,
                        convert,
                        &mut states[mode],
                    );
                }
                states
            },
        )
        .map(|states| states.map(|s| (s.local_res_ab, s.local_res_c_s)))
        .reduce(
            || [([F128::ZERO; ELL], [F128::ZERO; ELL]); 3],
            |mut left, right| {
                for mode in 0..3 {
                    for lane in 0..ELL {
                        left[mode].0[lane] += right[mode].0[lane];
                        left[mode].1[lane] += right[mode].1[lane];
                    }
                }
                left
            },
        );
    let scalar = c_s_f128();
    let ab = (0..ELL)
        .map(|i| {
            F256::new(
                result[0].0[i] + F256::EXTENSION_TAU * result[1].0[i],
                result[2].0[i] + result[0].0[i],
            )
            .scale_base(scalar)
        })
        .collect();
    let c_low: Vec<_> = (0..ELL)
        .map(|i| (result[0].1[i] + F256::EXTENSION_TAU * result[1].1[i]) * scalar)
        .collect();
    let c_high: Vec<_> = (0..ELL)
        .map(|i| (result[2].1[i] + result[0].1[i]) * scalar)
        .collect();
    let low = ntt_extend_f128_vec_ghash(&c_low, &table);
    let high = ntt_extend_f128_vec_ghash(&c_high, &table);
    (
        ab,
        low.into_iter()
            .zip(high)
            .map(|(l, h)| F256::new(l, h))
            .collect(),
    )
}
