// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

//! Arithmetic replay of the joint field and packed-bit C1 opening verifier.
//! Slice geometry and interpretation belong to the fixed verifier shape.
//! Values, transcript challenges and every projection remain constrained.

use super::self_verify::{
    basefold_verify_c1_trace, lagrange_weights_window_ext_trace, C1BaseFoldProofTrace,
    C1QuirkyDirectClaimTrace, FlatDigestExpr, PcsWalkObligations,
};
use super::{
    eq_ind_partial_eval_ext_trace, mul_ext, pin_eq, pin_eq_ext, ExtExpr, FieldR1csBuilder, LinExpr,
    F128, F256,
};
use noid_ivc_core::{
    field_circuit::{FsChannelOps, Wire},
    pcs::{
        typed_c1::{self, Claim, Kind, Opening},
        PcsParams, PcsProfile, LOG_PACKING,
    },
};
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Profile,
}

#[derive(Clone)]
pub struct ClaimTrace {
    pub start: usize,
    pub packed_log: usize,
    pub kind: Kind,
    pub evaluation: C1QuirkyDirectClaimTrace,
}

fn alloc_ext(b: &mut FieldR1csBuilder, value: F256) -> ExtExpr {
    ExtExpr::new(
        LinExpr::from_wire(b.alloc_f128(value.lo)),
        LinExpr::from_wire(b.alloc_f128(value.hi)),
    )
}

impl ClaimTrace {
    pub fn alloc(b: &mut FieldR1csBuilder, claim: &Claim) -> Self {
        Self {
            start: claim.start,
            packed_log: claim.packed_log,
            kind: claim.kind,
            evaluation: C1QuirkyDirectClaimTrace {
                k_skip: claim.evaluation.k_skip,
                z_skip: alloc_ext(b, claim.evaluation.z_skip),
                x_rest: claim
                    .evaluation
                    .x_rest
                    .iter()
                    .map(|&v| alloc_ext(b, v))
                    .collect(),
                value: alloc_ext(b, claim.evaluation.value),
            },
        }
    }
}

pub struct OpeningTrace {
    pub bit_slices: Vec<Vec<ExtExpr>>,
    pub basefold: C1BaseFoldProofTrace,
    pub paths_allocated: bool,
}

impl OpeningTrace {
    pub fn alloc(
        b: &mut FieldR1csBuilder,
        proof: &Opening,
        params: &PcsParams,
        alloc_paths: bool,
    ) -> Result<Self, Error> {
        supported(params)?;
        if proof.bit_slices.len() > 4096 || proof.bit_slices.iter().any(|m| m.len() != 128) {
            return Err(Error::Shape);
        }
        Ok(Self {
            bit_slices: proof
                .bit_slices
                .iter()
                .map(|message| message.iter().map(|&value| alloc_ext(b, value)).collect())
                .collect(),
            basefold: C1BaseFoldProofTrace::alloc_mode(b, &proof.basefold, params, alloc_paths),
            paths_allocated: alloc_paths,
        })
    }
}

pub(super) fn supported(params: &PcsParams) -> Result<usize, Error> {
    let supported = match params.profile {
        PcsProfile::FixedCapacity => true,
        #[cfg(feature = "research-binary-hash")]
        PcsProfile::BinaryHash => params.log_batch_size <= 6,
        _ => false,
    };
    if !supported {
        return Err(Error::Profile);
    }
    let log = params.m.checked_sub(LOG_PACKING).ok_or(Error::Shape)?;
    if log >= usize::BITS as usize || params.log_batch_size > log {
        return Err(Error::Shape);
    }
    Ok(log)
}

fn validate(
    params: &PcsParams,
    claims: &[ClaimTrace],
    proof: &OpeningTrace,
) -> Result<usize, Error> {
    let log = supported(params)?;
    if claims.is_empty()
        || claims.len() > 4096
        || proof.bit_slices.len() != claims.iter().filter(|c| c.kind != Kind::Field).count()
    {
        return Err(Error::Shape);
    }
    for claim in claims {
        if claim.packed_log > log {
            return Err(Error::Shape);
        }
        let size = 1usize << claim.packed_log;
        let logical = claim.packed_log
            + if claim.kind == Kind::Field {
                0
            } else {
                LOG_PACKING
            };
        let e = &claim.evaluation;
        if claim.start % size != 0
            || claim
                .start
                .checked_add(size)
                .is_none_or(|end| end > 1usize << log)
            || e.k_skip > 7
            || e.k_skip > logical
            || e.x_rest.len() != logical - e.k_skip
        {
            return Err(Error::Shape);
        }
    }
    Ok(log)
}

fn bind(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    root: &FlatDigestExpr,
    params: &PcsParams,
    claims: &[ClaimTrace],
) {
    channel.observe_label(b, b"history-typed-pcs-c1-research-v1");
    channel.observe_lanes(b, 32, root);
    channel.observe_bytes_const(
        b,
        &bincode::serialize(params).expect("fixed PCS parameters"),
    );
    channel.observe_f128(b, &LinExpr::constant(F128::new(claims.len() as u64, 0)));
    for claim in claims {
        channel.observe_f128(
            b,
            &LinExpr::constant(F128::new(claim.start as u64, claim.packed_log as u64)),
        );
        let kind = match claim.kind {
            Kind::Field => 0,
            Kind::Bits => 1,
            Kind::TowerBits => 2,
        };
        channel.observe_f128(
            b,
            &LinExpr::constant(F128::new(kind, claim.evaluation.k_skip as u64)),
        );
        channel.observe_f256(b, &claim.evaluation.z_skip);
        channel.observe_f256_slice(b, &claim.evaluation.x_rest);
        channel.observe_f256(b, &claim.evaluation.value);
    }
}

fn dot(b: &mut FieldR1csBuilder, a: &[ExtExpr], c: &[ExtExpr]) -> ExtExpr {
    assert_eq!(a.len(), c.len());
    a.iter()
        .zip(c)
        .fold(ExtExpr::zero(), |sum, (a, c)| sum.add(&mul_ext(b, a, c)))
}

fn bit_prefix<'a>(
    b: &mut FieldR1csBuilder,
    claim: &'a ClaimTrace,
) -> (Vec<ExtExpr>, &'a [ExtExpr]) {
    let e = &claim.evaluation;
    let low = lagrange_weights_window_ext_trace(b, &e.z_skip, 0, 1usize << e.k_skip, 0);
    let n = LOG_PACKING - e.k_skip;
    let high = eq_ind_partial_eval_ext_trace(b, &e.x_rest[..n]);
    let mut result = Vec::with_capacity(128);
    for h in &high {
        for l in &low {
            result.push(mul_ext(b, h, l));
        }
    }
    (result, &e.x_rest[n..])
}

fn decompose(b: &mut FieldR1csBuilder, value: &LinExpr) -> Vec<Wire> {
    let native = value.eval(b.values());
    let raw = native.lo as u128 | ((native.hi as u128) << 64);
    let bits: Vec<_> = (0..128).map(|i| b.alloc_bool(raw >> i & 1 != 0)).collect();
    let encoded = LinExpr {
        terms: bits
            .iter()
            .enumerate()
            .map(|(i, wire)| {
                let basis = 1u128 << i;
                (wire.0, F128::new(basis as u64, (basis >> 64) as u64))
            })
            .collect(),
        constant: F128::ZERO,
    };
    pin_eq(b, value, &encoded);
    bits
}

fn projected_target(
    b: &mut FieldR1csBuilder,
    message: &[ExtExpr],
    weights: &[ExtExpr],
    kind: Kind,
) -> ExtExpr {
    let bits: Vec<_> = message
        .iter()
        .map(|v| [decompose(b, &v.lo), decompose(b, &v.hi)])
        .collect();
    let basis: Vec<_> = (0..128)
        .map(|i| {
            let raw = if kind == Kind::TowerBits {
                noid_core::hardware::tower_to_flat_u128(1u128 << i)
            } else {
                1u128 << i
            };
            F128::new(raw as u64, (raw >> 64) as u64)
        })
        .collect();
    let mut target = ExtExpr::zero();
    for half in 0..2 {
        for column in 0..128 {
            let transposed = LinExpr {
                terms: bits
                    .iter()
                    .zip(&basis)
                    .map(|(row, &basis)| (row[half][column].0, basis))
                    .collect(),
                constant: F128::ZERO,
            };
            let value = ExtExpr::new(transposed, LinExpr::zero());
            target = target.add(&mul_ext(b, &value, &weights[half * 128 + column]));
        }
    }
    target
}

fn folded_eq(
    b: &mut FieldR1csBuilder,
    suffix: &[ExtExpr],
    query: &[ExtExpr],
    weights: &[ExtExpr],
) -> ExtExpr {
    assert_eq!(suffix.len(), query.len());
    assert_eq!(weights.len(), 256);
    let mut powers = suffix.to_vec();
    let mut result = ExtExpr::zero();
    for row in typed_c1::coordinate_frobenius_duals() {
        let coefficient = row
            .iter()
            .zip(weights)
            .fold(ExtExpr::zero(), |sum, (&a, b)| sum.add(&b.scale_ext(a)));
        let (lo, hi) = b.materialize_f256(&coefficient);
        let coefficient = ExtExpr::new(LinExpr::from_wire(lo), LinExpr::from_wire(hi));
        let mut product = ExtExpr::one();
        for (x, q) in powers.iter().zip(query) {
            product = mul_ext(b, &product, &x.add(q).add_const(F256::ONE));
        }
        result = result.add(&mul_ext(b, &coefficient, &product));
        for x in &mut powers {
            *x = mul_ext(b, x, x);
        }
    }
    result
}

/// Replay a typed opening. In region mode the caller must discharge every
/// returned PCS walk obligation in the enclosing proof's authenticated sidecar.
pub fn verify(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    root: &FlatDigestExpr,
    params: &PcsParams,
    claims: &[ClaimTrace],
    proof: &OpeningTrace,
    region: Option<&mut PcsWalkObligations>,
) -> Result<Vec<Range<usize>>, Error> {
    if region.is_some() == proof.paths_allocated {
        return Err(Error::Shape);
    }
    let log = validate(params, claims, proof)?;
    bind(b, channel, root, params, claims);
    let mut messages = proof.bit_slices.iter();
    let mut projections = Vec::with_capacity(claims.len());
    let mut projected = Vec::with_capacity(claims.len());
    for claim in claims {
        if claim.kind == Kind::Field {
            projections.push(None);
            projected.push(claim.evaluation.value.clone());
        } else {
            let message = messages.next().ok_or(Error::Shape)?;
            if message.len() != 128 {
                return Err(Error::Shape);
            }
            let (prefix, _) = bit_prefix(b, claim);
            let value = dot(b, &prefix, message);
            pin_eq_ext(b, &value, &claim.evaluation.value);
            channel.observe_f256_slice(b, message);
            let challenges = channel.sample_f256_vec(b, 8);
            let weights = eq_ind_partial_eval_ext_trace(b, &challenges);
            projected.push(projected_target(b, message, &weights, claim.kind));
            projections.push(Some(weights));
        }
    }
    let gammas = channel.sample_f256_vec(b, claims.len());
    let target = dot(b, &projected, &gammas);
    let (q, bit_ranges) =
        basefold_verify_c1_trace(b, channel, &target, &proof.basefold, root, params, region);
    assert_eq!(q.len(), log);
    let mut expected = ExtExpr::zero();
    for ((claim, projection), gamma) in claims.iter().zip(projections).zip(&gammas) {
        let value = if let Some(weights) = projection {
            let (_, suffix) = bit_prefix(b, claim);
            folded_eq(b, suffix, &q[..claim.packed_log], &weights)
        } else {
            let e = &claim.evaluation;
            let low = lagrange_weights_window_ext_trace(b, &e.z_skip, 0, 1usize << e.k_skip, 0);
            let eq = eq_ind_partial_eval_ext_trace(b, &q[..e.k_skip]);
            let mut value = dot(b, &low, &eq);
            for (x, q) in e.x_rest.iter().zip(&q[e.k_skip..claim.packed_log]) {
                value = mul_ext(b, &value, &x.add(q).add_const(F256::ONE));
            }
            value
        };
        let mut selector = ExtExpr::one();
        for (bit, q) in q[claim.packed_log..].iter().enumerate() {
            let factor = if claim.start >> (claim.packed_log + bit) & 1 == 0 {
                q.add_const(F256::ONE)
            } else {
                q.clone()
            };
            selector = mul_ext(b, &selector, &factor);
        }
        let weight = mul_ext(b, gamma, &selector);
        expected = expected.add(&mul_ext(b, &weight, &value));
    }
    pin_eq_ext(b, &expected, &proof.basefold.final_b);
    Ok(bit_ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acceptance::trace::self_verify::alloc_flat_digest;
    use noid_ivc_core::{
        challenger::{Challenger, FsLaneChallenger},
        field_circuit::FsChannelTrace,
        pcs::{self, C1QuirkyDirectClaim},
    };

    const DOMAIN: &[u8] = b"typed-state-pcs-trace-test";

    fn fixture() -> (pcs::Commitment, Vec<Claim>, Opening) {
        fixture_profile(PcsProfile::FixedCapacity)
    }

    fn fixture_profile(profile: PcsProfile) -> (pcs::Commitment, Vec<Claim>, Opening) {
        let mut rng = FsLaneChallenger::new_c1(b"typed-state-pcs-source");
        let values = rng.sample_f128_vec(32);
        let params = PcsParams {
            m: 5 + LOG_PACKING,
            log_inv_rate: 2,
            log_batch_size: 2,
            profile,
        };
        let (root, data) = pcs::commit(&values, &params);
        let mut claims = Vec::new();
        for (kind, start, skip) in [
            (Kind::Field, 0, 1),
            (Kind::Bits, 16, 3),
            (Kind::TowerBits, 0, 0),
        ] {
            let logical = 4 + if kind == Kind::Field { 0 } else { LOG_PACKING };
            let mut claim = Claim {
                start,
                packed_log: 4,
                kind,
                evaluation: C1QuirkyDirectClaim {
                    k_skip: skip,
                    z_skip: rng.sample_f256(),
                    x_rest: rng.sample_f256_vec(logical - skip),
                    value: F256::ZERO,
                },
            };
            claim.evaluation.value = typed_c1::evaluate(&values, &claim).unwrap();
            claims.push(claim);
        }
        let mut prover = FsLaneChallenger::new_c1(DOMAIN);
        let proof = typed_c1::open(&values, &data, &root, &claims, &mut prover).unwrap();
        (root, claims, proof)
    }

    fn trace(
        root: &pcs::Commitment,
        claims: &[Claim],
        proof: &Opening,
    ) -> (
        noid_ivc_core::field_r1cs::FieldR1cs,
        Vec<F128>,
        F256,
        Range<usize>,
    ) {
        let mut builder = FieldR1csBuilder::new();
        let mut channel = FsChannelTrace::new_c1(&mut builder, DOMAIN);
        let start = builder.num_wires();
        let root_trace = alloc_flat_digest(&mut builder, &root.root);
        let claims: Vec<_> = claims
            .iter()
            .map(|c| ClaimTrace::alloc(&mut builder, c))
            .collect();
        let input_end = builder.num_wires() + proof.bit_slices.len() * 128 * 2;
        let opening = OpeningTrace::alloc(&mut builder, proof, &root.params, true).unwrap();
        verify(
            &mut builder,
            &mut channel,
            &root_trace,
            &root.params,
            &claims,
            &opening,
            None,
        )
        .unwrap();
        let next = channel.sample_f256(&mut builder).eval(builder.values());
        eprintln!(
            "typed-pcs-trace rows={} input_cells={}",
            builder.num_wires(),
            input_end - start
        );
        let (matrix, witness) = builder.build();
        (matrix, witness, next, start..input_end)
    }

    #[test]
    fn joint_field_bit_and_tower_opening_replays_with_complete_hash_checks() {
        let (root, claims, proof) = fixture();
        let mut native = FsLaneChallenger::new_c1(DOMAIN);
        typed_c1::verify(&root, &claims, &proof, &mut native).unwrap();
        let (matrix, witness, next, inputs) = trace(&root, &claims, &proof);
        assert_eq!(next, native.sample_f256());
        assert!(matrix.satisfies(&witness));
        let mut battery = matrix.flip_battery(&witness);
        assert!(battery.survivors(inputs).is_empty());
    }

    #[test]
    fn regenerated_trace_rejects_an_altered_bit_projection() {
        let (root, claims, mut proof) = fixture();
        proof.bit_slices[0][19] += F256::ONE;
        let mut native = FsLaneChallenger::new_c1(DOMAIN);
        assert!(typed_c1::verify(&root, &claims, &proof, &mut native).is_err());
        let (matrix, witness, _, _) = trace(&root, &claims, &proof);
        assert!(!matrix.satisfies(&witness));
    }

    #[test]
    fn unsupported_hash_profile_is_rejected_before_trace_allocation() {
        let params = PcsParams {
            m: 12,
            log_batch_size: 2,
            log_inv_rate: 2,
            profile: PcsProfile::Fast,
        };
        assert_eq!(supported(&params), Err(Error::Profile));
    }

    #[cfg(feature = "research-binary-hash")]
    #[test]
    fn binary_joint_opening_replays_all_leaf_blocks_and_merkle_paths() {
        // The Boolean hash gate tests cover long leaves and block chaining.
        // Two source cells keep this complete inline PCS matrix bounded while
        // retaining all three source interpretations and full Merkle paths.
        let mut rng = FsLaneChallenger::new_c1(b"binary-typed-pcs-source");
        let values = rng.sample_f128_vec(2);
        let params = PcsParams {
            m: 1 + LOG_PACKING,
            // A32-symbol code meets the finite-length theorem precondition.
            log_inv_rate: 5,
            log_batch_size: 1,
            profile: PcsProfile::BinaryHash,
        };
        let (root, data) = pcs::commit(&values, &params);
        let claims: Vec<_> = [Kind::Field, Kind::Bits, Kind::TowerBits]
            .into_iter()
            .map(|kind| {
                let mut claim = Claim {
                    start: 0,
                    packed_log: 1,
                    kind,
                    evaluation: C1QuirkyDirectClaim {
                        k_skip: 0,
                        z_skip: F256::ZERO,
                        x_rest: rng.sample_f256_vec(if kind == Kind::Field {
                            1
                        } else {
                            1 + LOG_PACKING
                        }),
                        value: F256::ZERO,
                    },
                };
                claim.evaluation.value = typed_c1::evaluate(&values, &claim).unwrap();
                claim
            })
            .collect();
        let mut prover = FsLaneChallenger::new_c1(DOMAIN);
        let proof = typed_c1::open(&values, &data, &root, &claims, &mut prover).unwrap();
        let mut native = FsLaneChallenger::new_c1(DOMAIN);
        typed_c1::verify(&root, &claims, &proof, &mut native).unwrap();
        let (matrix, mut witness, next, inputs) = trace(&root, &claims, &proof);
        assert_eq!(next, native.sample_f256());
        assert!(matrix.satisfies(&witness));
        eprintln!("binary PCS complete constraint check passed");
        // Avoid materializing a second, transposed sparse matrix for this
        // large reference circuit. Hash-gate tests cover every input lane.
        // The complete relation checks these root and projection mutations.
        for wire in [inputs.start, inputs.start + 1, inputs.end - 1] {
            witness[wire] += F128::ONE;
            assert!(!matrix.satisfies(&witness));
            witness[wire] += F128::ONE;
        }
        let mut builder = FieldR1csBuilder::new();
        assert!(matches!(
            OpeningTrace::alloc(&mut builder, &proof, &root.params, false),
            Err(Error::Profile)
        ));
        assert_eq!(builder.num_wires(), 1);
    }
}
