//! Native GF(2^256) inputs for the existing C1 zerocheck.
//! The unchanged verifier consumes the same proof type and challenge support.

use super::*;

pub fn prove<C: Challenger>(
    a: &[F256],
    b: &[F256],
    c: &[F256],
    m: usize,
    challenger: &mut C,
) -> (C1ZerocheckProof, C1ZerocheckClaim) {
    let k_skip = K_SKIP;
    let skip_size = 1usize << k_skip;
    assert!(m >= k_skip + 1, "prove requires m >= K_SKIP + 1");
    let length = 1usize << m;
    assert_eq!(a.len(), length);
    assert_eq!(b.len(), length);
    assert_eq!(c.len(), length);
    let mlv_rounds = m - k_skip;
    let rest_size = 1usize << mlv_rounds;

    challenger.observe_label(b"history-field-zerocheck-c1");
    let r_rest = challenger.sample_f256_vec(mlv_rounds);
    let eq = build_eq_table(&r_rest);

    let extender = SkipExtender::new(k_skip);
    let chunk = 1usize.max(rest_size / (8 * rayon::current_num_threads().max(1)));
    let (round1_ab, mut round1_c) = (0..rest_size.div_ceil(chunk))
        .into_par_iter()
        .map(|chunk_index| {
            let start = chunk_index * chunk;
            let end = ((chunk_index + 1) * chunk).min(rest_size);
            let mut ab_accumulator = vec![F256::ZERO; skip_size];
            let mut c_accumulator = vec![F256::ZERO; skip_size];
            let mut a_local = vec![F256::ZERO; skip_size];
            let mut b_local = vec![F256::ZERO; skip_size];
            for rest_index in start..end {
                let base = rest_index * skip_size;
                let weight = eq[rest_index];
                a_local.copy_from_slice(&a[base..base + skip_size]);
                b_local.copy_from_slice(&b[base..base + skip_size]);
                extend_s_to_lambda(&extender, &mut a_local);
                extend_s_to_lambda(&extender, &mut b_local);
                for skip_index in 0..skip_size {
                    ab_accumulator[skip_index] +=
                        weight * a_local[skip_index] * b_local[skip_index];
                    c_accumulator[skip_index] += weight * c[base + skip_index];
                }
            }
            (ab_accumulator, c_accumulator)
        })
        .reduce(
            || (vec![F256::ZERO; skip_size], vec![F256::ZERO; skip_size]),
            |(mut ab_left, mut c_left), (ab_right, c_right)| {
                for index in 0..skip_size {
                    ab_left[index] += ab_right[index];
                    c_left[index] += c_right[index];
                }
                (ab_left, c_left)
            },
        );
    extend_s_to_lambda(&extender, &mut round1_c);

    challenger.observe_f256_slice(&round1_ab);
    challenger.observe_f256_slice(&round1_c);
    let z = challenger.sample_f256();
    let final_c_eval = interpolate_on_lambda(&round1_c, k_skip, z);

    let skip_weights = lagrange_weights(k_skip, z, 0);
    let fold_at_z = |values: &[F256]| -> Vec<F256> {
        (0..rest_size)
            .into_par_iter()
            .map(|rest_index| {
                let base = rest_index * skip_size;
                (0..skip_size).fold(F256::ZERO, |sum, skip_index| {
                    sum + skip_weights[skip_index] * values[base + skip_index]
                })
            })
            .collect()
    };
    let mut a_mlv = fold_at_z(a);
    let mut b_mlv = fold_at_z(b);

    let mut multilinear_rounds = Vec::with_capacity(mlv_rounds);
    let mut mlv_challenges = Vec::with_capacity(mlv_rounds);
    {
        let mut next_eq = vec![F256::ONE; mlv_rounds];
        next_eq[1..].copy_from_slice(&r_rest[1..]);
        let message = round_pair(&a_mlv, &b_mlv, &next_eq);
        multilinear_rounds.push(message);
        challenger.observe_f256(message.0);
        challenger.observe_f256(message.1);
        mlv_challenges.push(challenger.sample_f256());
    }
    for round in 0..mlv_rounds - 1 {
        fold_pair(&mut a_mlv, &mut b_mlv, mlv_challenges[round]);
        let log_length = a_mlv.len().trailing_zeros() as usize;
        let mut next_eq = vec![F256::ONE; log_length];
        next_eq[1..].copy_from_slice(&r_rest[round + 2..]);
        let message = round_pair(&a_mlv, &b_mlv, &next_eq);
        multilinear_rounds.push(message);
        challenger.observe_f256(message.0);
        challenger.observe_f256(message.1);
        mlv_challenges.push(challenger.sample_f256());
    }

    fold_pair(
        &mut a_mlv,
        &mut b_mlv,
        *mlv_challenges.last().expect("at least one challenge"),
    );
    let final_a_eval = a_mlv[0];
    let final_b_eval = b_mlv[0];
    challenger.observe_f256(final_a_eval);
    challenger.observe_f256(final_b_eval);

    let proof = C1ZerocheckProof {
        round1_ab,
        round1_c,
        multilinear_rounds,
        final_a_eval,
        final_b_eval,
        final_c_eval,
    };
    let claim = C1ZerocheckClaim {
        z,
        mlv_challenges,
        r_rest,
        a_eval: final_a_eval,
        b_eval: final_b_eval,
        c_eval: final_c_eval,
    };
    (proof, claim)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenger::FsLaneChallenger;
    fn random(seed: &mut u64) -> F128 {
        let mut step = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        F128::new(step(), step())
    }
    #[test]
    fn native_wide_matches_base_embedding_and_rejects_changed_products() {
        let mut seed = 0xc1256;
        for m in [7, 8, 10, 14] {
            let a: Vec<_> = (0..1usize << m).map(|_| random(&mut seed)).collect();
            let b: Vec<_> = (0..1usize << m).map(|_| random(&mut seed)).collect();
            let c: Vec<_> = a.iter().zip(&b).map(|(&a, &b)| a * b).collect();
            let mut base = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            let old = super::super::prove(&a, &b, &c, m, &mut base);
            let wide = |v: &[F128]| v.iter().map(|&x| F256::from_base(x)).collect::<Vec<_>>();
            let mut channel = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            let new = prove(&wide(&a), &wide(&b), &wide(&c), m, &mut channel);
            assert_eq!(new, old);
            assert_eq!(channel.sample_f256(), base.sample_f256());
            let a: Vec<_> = (0..1usize << m)
                .map(|_| F256::new(random(&mut seed), random(&mut seed)))
                .collect();
            let b: Vec<_> = (0..1usize << m)
                .map(|_| F256::new(random(&mut seed), random(&mut seed)))
                .collect();
            let mut c: Vec<_> = a.iter().zip(&b).map(|(&a, &b)| a * b).collect();
            let mut channel = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            let good = prove(&a, &b, &c, m, &mut channel);
            let mut verifier = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            assert_eq!(
                super::super::verify(m, &good.0, &mut verifier).unwrap(),
                good.1
            );
            assert_eq!(channel.sample_f256(), verifier.sample_f256());
            c[(1usize << m) - 1] += F256::new(F128::ONE, F128::ONE);
            let mut channel = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            let bad = prove(&a, &b, &c, m, &mut channel);
            let mut verifier = FsLaneChallenger::new_c1(b"native-wide-c1-test");
            assert!(super::super::verify(m, &bad.0, &mut verifier).is_err());
        }
    }
}
