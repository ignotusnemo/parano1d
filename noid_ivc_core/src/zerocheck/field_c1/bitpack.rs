//! Evaluate the existing C1 zerocheck on bit-packed Boolean columns.
//!
//! The transcript, challenge field, messages and verifier are exactly those
//! of the field-valued implementation. Only the input representation and
//! evaluation of the first phase differ.

use super::*;
use crate::field::{F8, phi8};
use crate::ntt::{AdditiveNttGf8, InvNttTableByteSingleGf8};
use std::sync::OnceLock;

fn extender() -> &'static InvNttTableByteSingleGf8 {
    static TABLE: OnceLock<InvNttTableByteSingleGf8> = OnceLock::new();
    TABLE.get_or_init(|| {
        InvNttTableByteSingleGf8::new(
            &AdditiveNttGf8::new(K_SKIP, F8::ZERO),
            &AdditiveNttGf8::new(K_SKIP, F8(1 << K_SKIP)),
        )
    })
}

fn word(values: &[F128], index: usize) -> u64 {
    let Some(value) = values.get(index / 2) else {
        return 0;
    };
    if index & 1 == 0 { value.lo } else { value.hi }
}

fn evaluate_word(bits: u64, tables: &[[F256; 256]]) -> F256 {
    if bits == 0 {
        return F256::ZERO;
    }
    if bits == u64::MAX {
        return F256::ONE;
    }
    bits.to_le_bytes()
        .iter()
        .zip(tables)
        .fold(F256::ZERO, |s, (&b, t)| s + t[b as usize])
}

fn packed_round(a: &[F256], b: &[F256], tail: &[F256]) -> (F256, F256) {
    weighted_pairs(tail, |i| {
        let (a0, a1, b0, b1) = (a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]);
        if (a0.is_zero() && a1.is_zero()) || (b0.is_zero() && b1.is_zero()) {
            (F256::ZERO, F256::ZERO)
        } else {
            (a1 * b1, (a0 + a1) * (b0 + b1))
        }
    })
}

/// Factor equality weights instead of allocating a table for every row.
fn weighted_pairs<F>(point: &[F256], terms: F) -> (F256, F256)
where
    F: Fn(usize) -> (F256, F256) + Sync,
{
    let low_log = 12.min(point.len());
    let low = build_eq_table(&point[..low_log]);
    let high = build_eq_table(&point[low_log..]);
    (0..high.len())
        .into_par_iter()
        .map(|hi| {
            let mut sum = (F256::ZERO, F256::ZERO);
            for (lo, &weight) in low.iter().enumerate() {
                let (a, b) = terms((hi << low_log) | lo);
                if !a.is_zero() {
                    sum.0 += weight * a;
                }
                if !b.is_zero() {
                    sum.1 += weight * b;
                }
            }
            (high[hi] * sum.0, high[hi] * sum.1)
        })
        .reduce(|| (F256::ZERO, F256::ZERO), |(a, b), (c, d)| (a + c, b + d))
}

fn byte_scale_tables(weight: F256) -> [[F256; 16]; 2] {
    let mut tables = [[F256::ZERO; 16]; 2];
    for (half, table) in tables.iter_mut().enumerate() {
        for bit in 0..4 {
            table[1 << bit] = weight.scale_base(phi8(F8(1 << (4 * half + bit))));
        }
        for pattern in 1usize..16 {
            let bit = pattern & pattern.wrapping_neg();
            table[pattern] = table[pattern ^ bit] + table[bit];
        }
    }
    tables
}

fn gf8_products(a: &[F8; 64], b: &[F8; 64], out: &mut [u8; 64]) {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("gfni") && std::is_x86_feature_detected!("avx2") {
        // Runtime detection covers both features required by this leaf function.
        unsafe { gf8_products_gfni(a, b, out) };
        return;
    }
    gf8_products_portable(a, b, out);
}

fn gf8_products_portable(a: &[F8; 64], b: &[F8; 64], out: &mut [u8; 64]) {
    static PRODUCTS: OnceLock<Box<[u8]>> = OnceLock::new();
    let table = PRODUCTS.get_or_init(|| {
        (0..65536)
            .map(|i| (F8((i >> 8) as u8) * F8(i as u8)).0)
            .collect::<Vec<_>>()
            .into_boxed_slice()
    });
    for i in 0..64 {
        out[i] = table[((a[i].0 as usize) << 8) | (b[i].0 as usize)];
    }
}

#[cfg(test)]
mod gf8_product_tests {
    use super::*;

    #[test]
    fn gf8_vector_and_portable_products_match_all_scalar_pairs() {
        for a in 0..=255 {
            for offset in [0, 64, 128, 192] {
                let ax = [F8(a); 64];
                let bx = std::array::from_fn(|i| F8((offset + i) as u8));
                let mut vector = [0u8; 64];
                let mut portable = [0u8; 64];
                gf8_products(&ax, &bx, &mut vector);
                gf8_products_portable(&ax, &bx, &mut portable);
                for i in 0..64 {
                    let scalar = (ax[i] * bx[i]).0;
                    assert_eq!(vector[i], scalar);
                    assert_eq!(portable[i], scalar);
                }
            }
        }
    }
}

fn grouped_first_round(a: &[F128], b: &[F128], c: &[F128], r: &[F256]) -> (Vec<F256>, Vec<F256>) {
    let low_log = 12usize.min(r.len() - 8);
    let low = build_eq_table(&r[..low_log]);
    let high = build_eq_table(&r[low_log..]);
    let tables: Vec<_> = low
        .par_iter()
        .map(|&weight| byte_scale_tables(weight))
        .collect();
    let ntt = extender();
    let (ab, c) = (0..high.len())
        .into_par_iter()
        .map(|hi| {
            let mut ab = [F256::ZERO; 64];
            let mut cs = [F256::ZERO; 64];
            let mut ax = [F8::ZERO; 64];
            let mut bx = [F8::ZERO; 64];
            let mut products = [0u8; 64];
            for lo in 0..low.len() {
                let row = (hi << low_log) | lo;
                let (av, bv, cv) = (word(a, row), word(b, row), word(c, row));
                if av == 0 && bv == 0 && cv == 0 {
                    continue;
                }
                ntt.apply(&av.to_le_bytes(), &mut ax);
                ntt.apply(&bv.to_le_bytes(), &mut bx);
                gf8_products(&ax, &bx, &mut products);
                let table = &tables[lo];
                for lane in 0..64 {
                    let p = products[lane] as usize;
                    ab[lane] += table[0][p & 15] + table[1][p >> 4];
                    if cv >> lane & 1 != 0 {
                        cs[lane] += low[lo];
                    }
                }
            }
            for lane in 0..64 {
                ab[lane] *= high[hi];
                cs[lane] *= high[hi];
            }
            (ab, cs)
        })
        .reduce(
            || ([F256::ZERO; 64], [F256::ZERO; 64]),
            |(mut a, mut c), (b, d)| {
                for i in 0..64 {
                    a[i] += b[i];
                    c[i] += d[i];
                }
                (a, c)
            },
        );
    (ab.to_vec(), c.to_vec())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx2")]
unsafe fn gf8_products_gfni(a: &[F8; 64], b: &[F8; 64], out: &mut [u8; 64]) {
    use std::arch::x86_64::*;
    for offset in [0, 32] {
        let x = unsafe { _mm256_loadu_si256(a.as_ptr().cast::<u8>().add(offset).cast()) };
        let y = unsafe { _mm256_loadu_si256(b.as_ptr().cast::<u8>().add(offset).cast()) };
        let product = _mm256_gf2p8mul_epi8(x, y);
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().add(offset).cast(), product) };
    }
}

fn subset_tables(weights: &[F256]) -> Vec<[F256; 256]> {
    weights
        .chunks_exact(8)
        .map(|weights| {
            let mut table = [F256::ZERO; 256];
            for bit in 0..8 {
                table[1 << bit] = weights[bit];
            }
            for pattern in 1usize..256 {
                let bit = pattern & pattern.wrapping_neg();
                table[pattern] = table[pattern ^ bit] + table[bit];
            }
            table
        })
        .collect()
}

/// Prove on packed bits, with bit `j` in word `i` representing row `128*i+j`.
/// The C column may omit its zero suffix. Its opening must authenticate this
/// virtual zero extension, for example through typed prefix views.
pub fn prove<C: Challenger>(
    a: &[F128],
    b: &[F128],
    c: &[F128],
    m: usize,
    challenger: &mut C,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    prove_inner(a, b, c, m, challenger, false, false)
}

/// Consume packed A and B columns so first-round folding can release each
/// original column before allocating the next extension-field table.
pub fn prove_owned<C: Challenger>(
    a: Vec<F128>,
    b: Vec<F128>,
    c: &[F128],
    m: usize,
    challenger: &mut C,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    prove_columns(
        std::borrow::Cow::Owned(a),
        std::borrow::Cow::Owned(b),
        c,
        m,
        challenger,
        false,
        false,
    )
}

/// Boolean-only variant with an injective fixed projection of 128 rows.
/// Apply this verifier to a relation whose A, B and C columns are bound to
/// committed bits. Remaining random coordinates and messages use F256.
pub fn prove_friendly<C: Challenger>(
    a: &[F128],
    b: &[F128],
    c: &[F128],
    m: usize,
    challenger: &mut C,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    prove_inner(a, b, c, m, challenger, true, true)
}

/// Direct first-round oracle for equivalence checks of the Boolean variant.
pub fn prove_friendly_reference<C: Challenger>(
    a: &[F128],
    b: &[F128],
    c: &[F128],
    m: usize,
    challenger: &mut C,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    prove_inner(a, b, c, m, challenger, true, false)
}

pub fn verify_friendly<C: Challenger>(
    m: usize,
    proof: &C1ZerocheckProof,
    challenger: &mut C,
) -> Result<C1ZerocheckClaim, VerifyError> {
    super::verify_inner(m, proof, challenger, true)
}

pub(super) fn friendly_point<C: Challenger>(rounds: usize, challenger: &mut C) -> Vec<F256> {
    use crate::zerocheck::univariate_skip_optimized as opt;
    assert!(rounds >= 7);
    opt::small_challenges_ghash()
        .into_iter()
        .chain(opt::medium_challenges_ghash())
        .map(F256::from_base)
        .chain(challenger.sample_f256_vec(rounds - 7))
        .collect()
}

fn packed_bytes(values: &[F128]) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(target_endian = "little")]
    {
        // F128 is repr(C, align(16)) with two adjacent u64 fields and no
        // padding. The borrowed byte view is immutable and has weaker alignment.
        assert_eq!(std::mem::size_of::<F128>(), 16);
        std::borrow::Cow::Borrowed(unsafe {
            std::slice::from_raw_parts(values.as_ptr().cast::<u8>(), std::mem::size_of_val(values))
        })
    }
    #[cfg(target_endian = "big")]
    {
        std::borrow::Cow::Owned(
            values
                .iter()
                .flat_map(|v| v.lo.to_le_bytes().into_iter().chain(v.hi.to_le_bytes()))
                .collect(),
        )
    }
}

fn prove_inner<C: Challenger>(
    a: &[F128],
    b: &[F128],
    c: &[F128],
    m: usize,
    challenger: &mut C,
    friendly: bool,
    fast: bool,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    prove_columns(
        std::borrow::Cow::Borrowed(a),
        std::borrow::Cow::Borrowed(b),
        c,
        m,
        challenger,
        friendly,
        fast,
    )
}

fn prove_columns<C: Challenger>(
    a: std::borrow::Cow<'_, [F128]>,
    b: std::borrow::Cow<'_, [F128]>,
    c: &[F128],
    m: usize,
    challenger: &mut C,
    friendly: bool,
    fast: bool,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    assert_eq!(K_SKIP, 6);
    let timing = std::env::var_os("NOIDH_C1_BIT_TIMING").is_some();
    let started = std::time::Instant::now();
    assert!(m >= if friendly { 13 } else { 7 });
    assert!(m < usize::BITS as usize);
    let packed_len = 1usize << (m - 7);
    assert_eq!(a.len(), packed_len);
    assert_eq!(b.len(), packed_len);
    assert!(c.len() <= packed_len);
    let rounds = m - K_SKIP;
    let rest_size = 1usize << rounds;
    challenger.observe_label(if friendly {
        b"history-boolean-zerocheck-c1-research-v1"
    } else {
        b"history-field-zerocheck-c1"
    });
    let r_rest = if friendly {
        friendly_point(rounds, challenger)
    } else {
        challenger.sample_f256_vec(rounds)
    };
    let (round1_ab, round1_c) = if friendly && fast {
        crate::zerocheck::univariate_skip_optimized::c1::round1(
            &packed_bytes(&a),
            &packed_bytes(&b),
            &packed_bytes(c),
            m,
            &r_rest[7..],
        )
    } else {
        let (round1_ab, mut round1_c) = if rounds >= 16 {
            grouped_first_round(&a, &b, c, &r_rest)
        } else {
            let eq = build_eq_table(&r_rest);
            let table = extender();
            let chunk = 1usize.max(rest_size / (8 * rayon::current_num_threads().max(1)));
            let (round1_ab, round1_c) = (0..rest_size.div_ceil(chunk))
                .into_par_iter()
                .map(|index| {
                    let mut ab = vec![F256::ZERO; 64];
                    let mut c_sum = vec![F256::ZERO; 64];
                    let mut a_out = [F8::ZERO; 64];
                    let mut b_out = [F8::ZERO; 64];
                    let mut products = [0u8; 64];
                    for row in index * chunk..((index + 1) * chunk).min(rest_size) {
                        let a_bits = word(&a, row);
                        let b_bits = word(&b, row);
                        let c_bits = word(c, row);
                        if a_bits == 0 && b_bits == 0 && c_bits == 0 {
                            continue;
                        }
                        let weight = eq[row];
                        table.apply(&a_bits.to_le_bytes(), &mut a_out);
                        table.apply(&b_bits.to_le_bytes(), &mut b_out);
                        gf8_products(&a_out, &b_out, &mut products);
                        let scales = byte_scale_tables(weight);
                        for bit in 0..64 {
                            let coefficient = products[bit] as usize;
                            ab[bit] += scales[0][coefficient & 15] + scales[1][coefficient >> 4];
                            if c_bits >> bit & 1 != 0 {
                                c_sum[bit] += weight;
                            }
                        }
                    }
                    (ab, c_sum)
                })
                .reduce(
                    || (vec![F256::ZERO; 64], vec![F256::ZERO; 64]),
                    |(mut a, mut c), (b, d)| {
                        for i in 0..64 {
                            a[i] += b[i];
                            c[i] += d[i];
                        }
                        (a, c)
                    },
                );
            (round1_ab, round1_c)
        };
        extend_s_to_lambda(&SkipExtender::new(K_SKIP), &mut round1_c);
        (round1_ab, round1_c)
    };
    challenger.observe_f256_slice(&round1_ab);
    challenger.observe_f256_slice(&round1_c);
    let phase1 = started.elapsed();
    let z = challenger.sample_f256();
    let final_c_eval = interpolate_on_lambda(&round1_c, K_SKIP, z);
    let weights = subset_tables(&lagrange_weights(K_SKIP, z, 0));
    let first_message = {
        weighted_pairs(&r_rest[1..], |i| {
            let (a0, a1, b0, b1) = (
                word(&a, 2 * i),
                word(&a, 2 * i + 1),
                word(&b, 2 * i),
                word(&b, 2 * i + 1),
            );
            if (a0 == 0 && a1 == 0) || (b0 == 0 && b1 == 0) {
                return (F256::ZERO, F256::ZERO);
            }
            let (a0, a1, b0, b1) = (
                evaluate_word(a0, &weights),
                evaluate_word(a1, &weights),
                evaluate_word(b0, &weights),
                evaluate_word(b1, &weights),
            );
            (a1 * b1, (a0 + a1) * (b0 + b1))
        })
    };
    let mut multilinear_rounds = Vec::with_capacity(rounds);
    let mut mlv_challenges = Vec::with_capacity(rounds);
    multilinear_rounds.push(first_message);
    challenger.observe_f256(first_message.0);
    challenger.observe_f256(first_message.1);
    let first_challenge = challenger.sample_f256();
    mlv_challenges.push(first_challenge);
    let fold_column = |v: &[F128]| {
        (0..rest_size / 2)
            .into_par_iter()
            .map(|i| {
                let a = evaluate_word(word(v, 2 * i), &weights);
                let b = evaluate_word(word(v, 2 * i + 1), &weights);
                a + first_challenge * (a + b)
            })
            .collect::<Vec<_>>()
    };
    let mut a_mlv = fold_column(&a);
    drop(a);
    let mut b_mlv = fold_column(&b);
    drop(b);
    let first_fold = started.elapsed() - phase1;
    for round in 1..rounds {
        let message = packed_round(&a_mlv, &b_mlv, &r_rest[round + 1..]);
        multilinear_rounds.push(message);
        challenger.observe_f256(message.0);
        challenger.observe_f256(message.1);
        mlv_challenges.push(challenger.sample_f256());
        fold_pair(&mut a_mlv, &mut b_mlv, *mlv_challenges.last().unwrap());
    }
    let (final_a_eval, final_b_eval) = (a_mlv[0], b_mlv[0]);
    challenger.observe_f256(final_a_eval);
    challenger.observe_f256(final_b_eval);
    if timing {
        eprintln!(
            "[packed-c1] first_phase_ms={:.2} first_round_and_fold_ms={:.2} remaining_ms={:.2}",
            phase1.as_secs_f64() * 1000.,
            first_fold.as_secs_f64() * 1000.,
            (started.elapsed() - phase1 - first_fold).as_secs_f64() * 1000.
        );
    }
    (
        C1ZerocheckProof {
            round1_ab,
            round1_c,
            multilinear_rounds,
            final_a_eval,
            final_b_eval,
            final_c_eval,
        },
        C1ZerocheckClaim {
            z,
            mlv_challenges,
            r_rest,
            a_eval: final_a_eval,
            b_eval: final_b_eval,
            c_eval: final_c_eval,
        },
    )
}
