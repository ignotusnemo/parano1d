//! Joint C1 openings of full-width fields and packed bits in one commitment.
//!
//! Each dyadic slice has a fixed, transcript-bound interpretation. Bit slices
//! use 128 polynomial-basis or tower-basis coordinates of each F128 cell.
//! Their C1 claims
//! are reduced through a 128-by-256 binary tensor. Eight C1 challenges bind
//! that tensor after the slice evaluations have been sent. All reduced claims
//! are then batched into one C1 BaseFold opening of the original commitment.

use super::{
    C1BaseFoldProof, C1QuirkyDirectClaim, Commitment, LOG_PACKING, PcsProfile, ProverData,
    basefold, ring_switch,
};
use crate::challenger::Challenger;
use crate::field::{F128, F256};
use crate::ntt::AdditiveNttF128;
use crate::zerocheck::field_c1::{build_eq_table, lagrange_weights};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Field,
    Bits,
    TowerBits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub start: usize,
    pub packed_log: usize,
    pub kind: Kind,
    pub evaluation: C1QuirkyDirectClaim,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    pub bit_slices: Vec<Vec<F256>>,
    pub basefold: C1BaseFoldProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Profile,
    Claim,
    BaseFold(basefold::VerifyError),
    FinalB,
}

/// Embed the raw bits of a 128-bit lane as coefficients in the tower basis.
/// The returned fixed coordinates and scalar evaluate the raw-bit view as
/// `tower_to_flat(raw_word) / scale`.
pub fn raw_bit_embedding() -> ([F256; LOG_PACKING], F128) {
    let mut scale = F128::ONE;
    let coordinates = std::array::from_fn(|i| {
        let basis = noid_core::hardware::tower_to_flat_u128(1u128 << (1 << i));
        let generator = F128::new(basis as u64, (basis >> 64) as u64);
        scale *= F128::ONE + generator;
        F256::from_base(generator * (F128::ONE + generator).inv())
    });
    (coordinates, scale)
}

/// A batch-low, column-high raw-bit opening of a table with a zero-padded
/// column suffix. The caller must bind both table commitments before the row
/// draw and bind the column evaluations before the column draw.
pub fn raw_table_view(
    row: &[F256],
    column: &[F256],
    evaluations: &[F256],
) -> Result<(Claim, usize), Error> {
    let log = row.len().checked_add(column.len()).ok_or(Error::Shape)?;
    if evaluations.is_empty()
        || log >= usize::BITS as usize
        || evaluations.len().next_power_of_two().ilog2() as usize != column.len()
    {
        return Err(Error::Shape);
    }
    let (packing, scale) = raw_bit_embedding();
    let value = build_eq_table(column)
        .into_iter()
        .zip(evaluations)
        .fold(F256::ZERO, |sum, (weight, &value)| sum + weight * value)
        .scale_base(scale.inv());
    let x = packing
        .into_iter()
        .chain(row.iter().copied())
        .chain(column.iter().copied())
        .collect();
    Ok((
        Claim {
            start: 0,
            packed_log: log,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: x,
                value,
            },
        },
        evaluations.len() << row.len(),
    ))
}

/// Reduce a virtual source with a zero suffix to dyadic views of one root.
/// Prefix length and the parent claim are fixed by the consuming relation.
/// Returned scalars are the high-coordinate selector for each physical view.
pub fn prefix_layout(template: &Claim, prefix_len: usize) -> Result<Vec<(Claim, F256)>, Error> {
    if template.packed_log >= usize::BITS as usize || prefix_len > 1usize << template.packed_log {
        return Err(Error::Shape);
    }
    let extra = if template.kind == Kind::Field {
        0
    } else {
        LOG_PACKING
    };
    let logical_log = template.packed_log + extra;
    let e = &template.evaluation;
    if e.k_skip > 7 || e.k_skip > logical_log || e.x_rest.len() != logical_log - e.k_skip {
        return Err(Error::Shape);
    }
    let mut result = Vec::new();
    let mut offset = 0usize;
    while offset < prefix_len {
        let log = (prefix_len - offset).ilog2() as usize;
        let logical = log + extra;
        if logical < e.k_skip {
            return Err(Error::Shape);
        }
        let selector =
            e.x_rest[logical - e.k_skip..]
                .iter()
                .enumerate()
                .fold(F256::ONE, |v, (i, &q)| {
                    v * if offset >> (log + i) & 1 == 0 {
                        F256::ONE + q
                    } else {
                        q
                    }
                });
        let mut claim = template.clone();
        claim.start = template.start.checked_add(offset).ok_or(Error::Shape)?;
        claim.packed_log = log;
        claim.evaluation.x_rest.truncate(logical - e.k_skip);
        result.push((claim, selector));
        offset += 1usize << log;
    }
    Ok(result)
}

/// Evaluate a typed view when constructing its public opening claim.
pub fn evaluate(values: &[F128], claim: &Claim) -> Result<F256, Error> {
    let log = claim.packed_log;
    if log >= usize::BITS as usize {
        return Err(Error::Shape);
    }
    let end = claim.start.checked_add(1usize << log).ok_or(Error::Shape)?;
    let source = values.get(claim.start..end).ok_or(Error::Shape)?;
    let extra = if claim.kind == Kind::Field {
        0
    } else {
        LOG_PACKING
    };
    let e = &claim.evaluation;
    if e.k_skip > 7 || e.k_skip > log + extra || e.x_rest.len() != log + extra - e.k_skip {
        return Err(Error::Shape);
    }
    if claim.kind != Kind::Field {
        let (weights, suffix) = bit_prefix(claim);
        let slices = bit_slices(source, suffix, claim.kind);
        return Ok(weights
            .iter()
            .zip(slices)
            .fold(F256::ZERO, |s, (&w, x)| s + w * x));
    }
    let tensor = field_tensor(claim);
    Ok(match tensor.positions {
        Some(positions) => tensor
            .values
            .par_iter()
            .zip(positions)
            .map(|(&w, i)| w.scale_base(source[i]))
            .reduce(|| F256::ZERO, |a, b| a + b),
        None => tensor
            .values
            .par_iter()
            .zip(source)
            .map(|(&w, &v)| w.scale_base(v))
            .reduce(|| F256::ZERO, |a, b| a + b),
    })
}

/// Check the linear reconstruction before opening all views in one batch.
pub fn bind_prefix(
    template: &Claim,
    prefix_len: usize,
    evaluations: &[F256],
) -> Result<Vec<Claim>, Error> {
    let layout = prefix_layout(template, prefix_len)?;
    if layout.len() != evaluations.len() {
        return Err(Error::Shape);
    }
    let combined = layout
        .iter()
        .zip(evaluations)
        .fold(F256::ZERO, |s, ((_, w), &v)| s + *w * v);
    if combined != template.evaluation.value {
        return Err(Error::Claim);
    }
    Ok(layout
        .into_iter()
        .zip(evaluations)
        .map(|((mut c, _), &v)| {
            c.evaluation.value = v;
            c
        })
        .collect())
}

fn validate(commitment: &Commitment, claims: &[Claim]) -> Result<usize, Error> {
    let p = &commitment.params;
    let supported = match p.profile {
        PcsProfile::FixedCapacity => true,
        #[cfg(feature = "research-binary-hash")]
        PcsProfile::BinaryHash => true,
        _ => false,
    };
    if !supported {
        return Err(Error::Profile);
    }
    let log = p.m.checked_sub(LOG_PACKING).ok_or(Error::Shape)?;
    if log >= usize::BITS as usize
        || p.log_batch_size > log
        || claims.is_empty()
        || claims.len() > 4096
        || basefold::checked_fri_configuration(log - p.log_batch_size, p.log_inv_rate).is_err()
    {
        return Err(Error::Shape);
    }
    for claim in claims {
        if claim.packed_log > log {
            return Err(Error::Shape);
        }
        let size = 1usize << claim.packed_log;
        let logical_log = claim.packed_log
            + if claim.kind != Kind::Field {
                LOG_PACKING
            } else {
                0
            };
        if claim.packed_log > log
            || claim.start % size != 0
            || claim
                .start
                .checked_add(size)
                .is_none_or(|end| end > 1usize << log)
            || claim.evaluation.k_skip > 7
            || claim.evaluation.k_skip > logical_log
            || claim.evaluation.x_rest.len() != logical_log - claim.evaluation.k_skip
        {
            return Err(Error::Shape);
        }
    }
    Ok(log)
}

fn bind<C: Challenger>(commitment: &Commitment, claims: &[Claim], channel: &mut C) {
    channel.observe_label(b"history-typed-pcs-c1-research-v1");
    channel.observe_bytes(&commitment.root);
    channel.observe_bytes(&bincode::serialize(&commitment.params).unwrap());
    channel.observe_f128(F128::new(claims.len() as u64, 0));
    for claim in claims {
        channel.observe_f128(F128::new(claim.start as u64, claim.packed_log as u64));
        channel.observe_f128(F128::new(
            match claim.kind {
                Kind::Field => 0,
                Kind::Bits => 1,
                Kind::TowerBits => 2,
            },
            claim.evaluation.k_skip as u64,
        ));
        channel.observe_f256(claim.evaluation.z_skip);
        channel.observe_f256_slice(&claim.evaluation.x_rest);
        channel.observe_f256(claim.evaluation.value);
    }
}

fn bit_prefix(claim: &Claim) -> (Vec<F256>, &[F256]) {
    let e = &claim.evaluation;
    let low = lagrange_weights(e.k_skip, e.z_skip, 0);
    let n = LOG_PACKING - e.k_skip;
    let high = build_eq_table(&e.x_rest[..n]);
    let weights = high
        .iter()
        .flat_map(|&h| low.iter().map(move |&l| h * l))
        .collect();
    (weights, &e.x_rest[n..])
}

fn bit_slices(values: &[F128], suffix: &[F256], kind: Kind) -> Vec<F256> {
    let support = eq_support(suffix);
    let selected;
    let values = if let Some(positions) = &support.positions {
        selected = positions.par_iter().map(|&i| values[i]).collect::<Vec<_>>();
        &selected
    } else {
        values
    };
    let raw;
    let values = if kind == Kind::TowerBits {
        raw = values
            .par_iter()
            .map(|x| {
                let x =
                    noid_core::hardware::flat_to_tower_u128(x.lo as u128 | ((x.hi as u128) << 64));
                F128::new(x as u64, (x >> 64) as u64)
            })
            .collect::<Vec<_>>();
        &raw
    } else {
        values
    };
    let eq = support.values;
    let low: Vec<_> = eq.iter().map(|x| x.lo).collect();
    let high: Vec<_> = eq.iter().map(|x| x.hi).collect();
    let result = ring_switch::fold_1b_rows_multi(values, &[&low, &high]);
    result[0]
        .iter()
        .zip(&result[1])
        .map(|(&a, &b)| F256::new(a, b))
        .collect()
}

struct Tensor {
    values: Vec<F256>,
    positions: Option<Vec<usize>>,
}

/// Coordinates equal to zero or one select a face of the Boolean cube.
/// Enumerate that face directly while preserving its original positions.
fn eq_support(point: &[F256]) -> Tensor {
    let mut fixed = 0usize;
    let mut masks = Vec::new();
    let mut free = Vec::new();
    for (bit, &q) in point.iter().enumerate() {
        if q == F256::ONE {
            fixed |= 1usize << bit;
        } else if q != F256::ZERO {
            masks.push(1usize << bit);
            free.push(q);
        }
    }
    if free.len() == point.len() {
        return Tensor {
            values: build_eq_table(point),
            positions: None,
        };
    }
    let mut positions = vec![fixed];
    for mask in masks {
        let len = positions.len();
        positions.resize(2 * len, 0);
        for i in 0..len {
            positions[len + i] = positions[i] | mask;
        }
    }
    Tensor {
        values: build_eq_table(&free),
        positions: Some(positions),
    }
}

fn bit_tensor(suffix: &[F256], weights: &[F256]) -> Tensor {
    let tables = byte_tables(weights);
    let mut tensor = eq_support(suffix);
    tensor.values.par_iter_mut().for_each(|value| {
        *value = value
            .to_le_bytes()
            .iter()
            .zip(&tables)
            .fold(F256::ZERO, |s, (&b, t)| s + t[b as usize]);
    });
    tensor
}

fn field_tensor(claim: &Claim) -> Tensor {
    let e = &claim.evaluation;
    let low = lagrange_weights(e.k_skip, e.z_skip, 0);
    let support = eq_support(&e.x_rest);
    let positions = support.positions.map(|p| {
        p.into_iter()
            .flat_map(|i| (0..low.len()).map(move |j| (i << e.k_skip) | j))
            .collect()
    });
    let values = support
        .values
        .into_iter()
        .flat_map(|h| low.iter().map(move |&l| h * l))
        .collect();
    Tensor { values, positions }
}

/// Add a dense field view without materializing its full equality tensor.
/// The two factors fit in small tables. Sparse faces retain their existing
/// enumerator so a fixed-coordinate view does not scan its zero complement.
fn accumulate_dense_field(output: &mut [F256], claim: &Claim, gamma: F256) -> bool {
    let e = &claim.evaluation;
    if e.x_rest.iter().any(|&q| q == F256::ZERO || q == F256::ONE) {
        return false;
    }
    let block_log = claim.packed_log.min(12).max(e.k_skip);
    let cut = block_log - e.k_skip;
    let low = lagrange_weights(e.k_skip, e.z_skip, 0);
    let bottom = build_eq_table(&e.x_rest[..cut]);
    let bottom: Vec<_> = bottom
        .into_iter()
        .flat_map(|high| low.iter().map(move |&low| gamma * high * low))
        .collect();
    let top = build_eq_table(&e.x_rest[cut..]);
    output[claim.start..claim.start + (1usize << claim.packed_log)]
        .par_chunks_mut(1usize << block_log)
        .zip(top)
        .for_each(|(chunk, high)| {
            for (slot, &low) in chunk.iter_mut().zip(&bottom) {
                *slot += high * low;
            }
        });
    true
}

fn transposed_slices(slices: &[F256]) -> Vec<F128> {
    let low: Vec<_> = slices.iter().map(|x| x.lo).collect();
    let high: Vec<_> = slices.iter().map(|x| x.hi).collect();
    let mut out = ring_switch::tensor_algebra_transpose(&low);
    out.extend(ring_switch::tensor_algebra_transpose(&high));
    out
}

fn target(slices: &[F256], weights: &[F256], kind: Kind) -> F256 {
    transposed_slices(slices)
        .iter()
        .zip(weights)
        .fold(F256::ZERO, |s, (&v, &w)| {
            let v = if kind == Kind::TowerBits {
                let x =
                    noid_core::hardware::tower_to_flat_u128(v.lo as u128 | ((v.hi as u128) << 64));
                F128::new(x as u64, (x >> 64) as u64)
            } else {
                v
            };
            s + w.scale_base(v)
        })
}

fn byte_tables(weights: &[F256]) -> Vec<[F256; 256]> {
    weights
        .chunks_exact(8)
        .map(|weights| {
            let mut table = [F256::ZERO; 256];
            for bit in 0..8 {
                table[1 << bit] = weights[bit];
            }
            for index in 1usize..256 {
                let bit = index & index.wrapping_neg();
                table[index] = table[index ^ bit] + table[bit];
            }
            table
        })
        .collect()
}

#[cfg(test)]
fn folded_eq(suffix: &[F256], weights: &[F256]) -> Vec<F256> {
    let tables = byte_tables(weights);
    build_eq_table(suffix)
        .into_par_iter()
        .map(|x| {
            x.to_le_bytes()
                .iter()
                .zip(&tables)
                .fold(F256::ZERO, |s, (&b, t)| s + t[b as usize])
        })
        .collect()
}

fn transpose256(values: &[F256]) -> Vec<F256> {
    let mut out = vec![F256::ZERO; 256];
    for row_half in 0..2 {
        for col_half in 0..2 {
            let block: Vec<_> = values[128 * row_half..128 * (row_half + 1)]
                .iter()
                .map(|x| if col_half == 0 { x.lo } else { x.hi })
                .collect();
            let block = ring_switch::tensor_algebra_transpose(&block);
            for i in 0..128 {
                if row_half == 0 {
                    out[128 * col_half + i].lo = block[i];
                } else {
                    out[128 * col_half + i].hi = block[i];
                }
            }
        }
    }
    out
}

/// Polylogarithmic evaluation of the folded equality polynomial.
pub fn evaluate_folded_eq_tensor(suffix: &[F256], query: &[F256], weights: &[F256]) -> F256 {
    assert_eq!(suffix.len(), query.len());
    assert_eq!(weights.len(), 256);
    let mut tensor = vec![F256::ZERO; 256];
    tensor[0] = F256::ONE;
    for (&x, &q) in suffix.iter().zip(query) {
        let transposed = transpose256(&tensor);
        let horizontal = transpose256(&transposed.into_iter().map(|a| a * q).collect::<Vec<_>>());
        for (value, h) in tensor.iter_mut().zip(horizontal) {
            *value += *value * x + h;
        }
    }
    transpose256(&tensor)
        .iter()
        .zip(weights)
        .fold(F256::ZERO, |s, (&v, &w)| s + v * w)
}

fn trace128(x: F128) -> u64 {
    ((x.hi >> 57) ^ (x.hi >> 63)) & 1
}

fn dual_frobenius() -> &'static Vec<Vec<F256>> {
    static TABLE: std::sync::OnceLock<Vec<Vec<F256>>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        // The Gram matrix of the polynomial basis is Hankel. Entry i,j is
        // Tr(x^(i+j)), so 255 monomials determine all 16,384 entries.
        let mut powers = vec![F128::ONE; 255];
        for i in 1..255 {
            powers[i] = crate::field::mul_by_x(powers[i - 1]);
        }
        let mut gram = [0u128; 128];
        let mut inverse = [0u128; 128];
        for i in 0..128 {
            inverse[i] = 1u128 << i;
            for j in 0..128 {
                gram[i] |= (trace128(powers[i + j]) as u128) << j;
            }
        }
        for column in 0..128 {
            let pivot = (column..128)
                .find(|&row| gram[row] >> column & 1 == 1)
                .expect("trace pairing is nondegenerate");
            gram.swap(column, pivot);
            inverse.swap(column, pivot);
            for row in 0..128 {
                if row != column && gram[row] >> column & 1 == 1 {
                    gram[row] ^= gram[column];
                    inverse[row] ^= inverse[column];
                }
            }
        }
        let inverse: Vec<_> = inverse
            .into_iter()
            .map(|x| F128::new(x as u64, (x >> 64) as u64))
            .collect();
        let dual = ring_switch::tensor_algebra_transpose(&inverse);
        // For u^2+u+tau, Tr_256(a+b*u)=Tr_128(b). The duals of
        // (beta_i, u*beta_i) are ((1+u)*dual_i, dual_i).
        let initial: Vec<_> = dual
            .iter()
            .map(|&d| F256::new(d, d))
            .chain(dual.iter().map(|&d| F256::from_base(d)))
            .collect();
        let mut table = Vec::with_capacity(256);
        table.push(initial);
        for _ in 1..256 {
            table.push(table.last().unwrap().iter().map(|x| x.square()).collect());
        }
        table
    })
}

/// Fixed coefficients for the linearized polynomial of each binary coordinate.
/// Row k contains the coefficients multiplying the public coordinate weights
/// in the coefficient of x^(2^k). Recursive verifiers use the same basis map.
pub fn coordinate_frobenius_duals() -> &'static [Vec<F256>] {
    dual_frobenius()
}

/// Evaluate through the linearized polynomial of the public coordinate map.
/// If L(x)=sum_i weights[i]*bit_i(x)=sum_k c[k]*x^(2^k), then
/// MLE(L(eq(suffix,.)))(query)=sum_k c[k]*prod_j(1+query[j]+suffix[j]^(2^k)).
pub fn evaluate_folded_eq(suffix: &[F256], query: &[F256], weights: &[F256]) -> F256 {
    assert_eq!(suffix.len(), query.len());
    assert_eq!(weights.len(), 256);
    let table = dual_frobenius();
    let coefficients: Vec<_> = table
        .par_iter()
        .map(|row| {
            row.iter()
                .zip(weights)
                .fold(F256::ZERO, |sum, (&a, &b)| sum + a * b)
        })
        .collect();
    let mut powers = suffix.to_vec();
    let mut value = F256::ZERO;
    for coefficient in coefficients {
        let factor = powers
            .iter()
            .zip(query)
            .fold(F256::ONE, |p, (&x, &q)| p * (F256::ONE + x + q));
        value += coefficient * factor;
        for x in &mut powers {
            *x = x.square();
        }
    }
    value
}

#[cfg(test)]
fn field_weights(claim: &Claim) -> Vec<F256> {
    let e = &claim.evaluation;
    let low = lagrange_weights(e.k_skip, e.z_skip, 0);
    build_eq_table(&e.x_rest)
        .into_iter()
        .flat_map(|h| low.iter().map(move |&l| h * l))
        .collect()
}

fn check_bit_claim(claim: &Claim, message: &[F256]) -> Result<(), Error> {
    if message.len() != 128 {
        return Err(Error::Shape);
    }
    let (weights, _) = bit_prefix(claim);
    let value = weights
        .iter()
        .zip(message)
        .fold(F256::ZERO, |s, (&a, &b)| s + a * b);
    if value != claim.evaluation.value {
        return Err(Error::Claim);
    }
    Ok(())
}

/// One commitment and one BaseFold opening authenticate all typed slices.
pub fn open<C: Challenger>(
    values: &[F128],
    data: &ProverData,
    commitment: &Commitment,
    claims: &[Claim],
    channel: &mut C,
) -> Result<Opening, Error> {
    open_with_field_accumulation(values, data, commitment, claims, channel, true)
}

/// Reference equality-tensor allocation for controlled prover comparisons.
pub fn research_open_with_materialized_fields<C: Challenger>(
    values: &[F128],
    data: &ProverData,
    commitment: &Commitment,
    claims: &[Claim],
    channel: &mut C,
) -> Result<Opening, Error> {
    open_with_field_accumulation(values, data, commitment, claims, channel, false)
}

fn open_with_field_accumulation<C: Challenger>(
    values: &[F128],
    data: &ProverData,
    commitment: &Commitment,
    claims: &[Claim],
    channel: &mut C,
    stream_fields: bool,
) -> Result<Opening, Error> {
    let log = validate(commitment, claims)?;
    if values.len() != 1usize << log {
        return Err(Error::Shape);
    }
    bind(commitment, claims, channel);
    let mut bit_messages = Vec::new();
    let mut projected = Vec::with_capacity(claims.len());
    let mut projections = Vec::with_capacity(claims.len());
    for claim in claims {
        if claim.kind == Kind::Field {
            projections.push(None);
            projected.push(claim.evaluation.value);
        } else {
            let (_, suffix) = bit_prefix(claim);
            let message = bit_slices(
                &values[claim.start..claim.start + (1usize << claim.packed_log)],
                suffix,
                claim.kind,
            );
            check_bit_claim(claim, &message)?;
            channel.observe_f256_slice(&message);
            let weights = build_eq_table(&channel.sample_f256_vec(8));
            projected.push(target(&message, &weights, claim.kind));
            projections.push(Some(weights));
            bit_messages.push(message);
        }
    }
    let gammas = channel.sample_f256_vec(claims.len());
    let target = projected
        .iter()
        .zip(&gammas)
        .fold(F256::ZERO, |s, (&t, &g)| s + t * g);
    let mut combined = vec![F256::ZERO; values.len()];
    for ((claim, projection), &gamma) in claims.iter().zip(projections).zip(&gammas) {
        if stream_fields
            && projection.is_none()
            && accumulate_dense_field(&mut combined, claim, gamma)
        {
            continue;
        }
        let tensor = if let Some(weights) = projection {
            let (_, suffix) = bit_prefix(claim);
            bit_tensor(suffix, &weights)
        } else {
            field_tensor(claim)
        };
        if let Some(positions) = tensor.positions {
            for (index, value) in positions.into_iter().zip(tensor.values) {
                combined[claim.start + index] += gamma * value;
            }
        } else {
            combined[claim.start..claim.start + tensor.values.len()]
                .par_iter_mut()
                .zip(tensor.values)
                .for_each(|(out, value)| *out += gamma * value);
        }
    }
    let p = &commitment.params;
    let ntt = AdditiveNttF128::standard(p.k_code());
    let proof = basefold::prove_c1_with_node_hash(
        values,
        combined,
        target,
        &data.codeword,
        &data.merkle_tree,
        &ntt,
        p.log_inv_rate,
        p.log_batch_size,
        basefold::default_fri_queries(p.log_dim(), p.log_inv_rate),
        channel,
        p.node_hash_version(),
    );
    Ok(Opening {
        bit_slices: bit_messages,
        basefold: proof,
    })
}

fn selector(claim: &Claim, q: &[F256]) -> F256 {
    q[claim.packed_log..]
        .iter()
        .enumerate()
        .fold(F256::ONE, |p, (bit, &q)| {
            p * if claim.start >> (claim.packed_log + bit) & 1 == 0 {
                F256::ONE + q
            } else {
                q
            }
        })
}

pub fn verify<C: Challenger>(
    commitment: &Commitment,
    claims: &[Claim],
    proof: &Opening,
    channel: &mut C,
) -> Result<(), Error> {
    let log = validate(commitment, claims)?;
    if proof.bit_slices.len() != claims.iter().filter(|c| c.kind != Kind::Field).count() {
        return Err(Error::Shape);
    }
    bind(commitment, claims, channel);
    let mut messages = proof.bit_slices.iter();
    let mut projections = Vec::with_capacity(claims.len());
    let mut projected = Vec::with_capacity(claims.len());
    for claim in claims {
        if claim.kind == Kind::Field {
            projected.push(claim.evaluation.value);
            projections.push(None);
        } else {
            let message = messages.next().ok_or(Error::Shape)?;
            check_bit_claim(claim, message)?;
            channel.observe_f256_slice(message);
            let weights = build_eq_table(&channel.sample_f256_vec(8));
            projected.push(target(message, &weights, claim.kind));
            projections.push(Some(weights));
        }
    }
    let gammas = channel.sample_f256_vec(claims.len());
    let target = projected
        .iter()
        .zip(&gammas)
        .fold(F256::ZERO, |s, (&t, &g)| s + t * g);
    let p = &commitment.params;
    let ntt = AdditiveNttF128::standard(p.k_code());
    let q = basefold::verify_c1_with_node_hash(
        target,
        &proof.basefold,
        &commitment.root,
        &ntt,
        log,
        p.log_inv_rate,
        p.log_batch_size,
        channel,
        p.node_hash_version(),
    )
    .map_err(Error::BaseFold)?;
    let mut expected = F256::ZERO;
    for ((claim, projection), &gamma) in claims.iter().zip(projections).zip(&gammas) {
        let value = match projection {
            Some(weights) => {
                evaluate_folded_eq(bit_prefix(claim).1, &q[..claim.packed_log], &weights)
            }
            None => {
                let e = &claim.evaluation;
                let low = lagrange_weights(e.k_skip, e.z_skip, 0);
                let eq = build_eq_table(&q[..e.k_skip]);
                let low = low.iter().zip(eq).fold(F256::ZERO, |s, (&a, b)| s + a * b);
                low * e
                    .x_rest
                    .iter()
                    .zip(&q[e.k_skip..claim.packed_log])
                    .fold(F256::ONE, |p, (&x, &q)| p * (F256::ONE + x + q))
            }
        };
        expected += gamma * selector(claim, &q) * value;
    }
    if expected != proof.basefold.final_b {
        return Err(Error::FinalB);
    }
    Ok(())
}

#[cfg(test)]
mod sparse_tensor_tests {
    use super::*;
    use crate::pcs::PcsParams;

    fn sample(seed: &mut u64) -> F256 {
        let mut next = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        F256::new(F128::new(next(), next()), F128::new(next(), next()))
    }

    fn expand(tensor: Tensor, log: usize) -> Vec<F256> {
        match tensor.positions {
            None => tensor.values,
            Some(positions) => {
                let mut dense = vec![F256::ZERO; 1 << log];
                assert_eq!(positions.len(), tensor.values.len());
                for (index, value) in positions.into_iter().zip(tensor.values) {
                    assert!(dense[index].is_zero());
                    dense[index] = value;
                }
                dense
            }
        }
    }

    #[test]
    fn streamed_field_coefficients_match_materialized_dense_and_sparse_views() {
        let mut seed = 0x5ca1_edf1_e1d;
        for log in [0, 1, 7, 12, 13, 16] {
            for skip in 0..=7.min(log) {
                let claim = Claim {
                    start: 1usize << log,
                    packed_log: log,
                    kind: Kind::Field,
                    evaluation: C1QuirkyDirectClaim {
                        k_skip: skip,
                        z_skip: sample(&mut seed),
                        x_rest: (0..log - skip).map(|_| sample(&mut seed)).collect(),
                        value: F256::ZERO,
                    },
                };
                for gamma in [F256::ZERO, F256::ONE, sample(&mut seed)] {
                    let initial = sample(&mut seed);
                    let mut actual = vec![initial; 2usize << log];
                    let mut expected = actual.clone();
                    for (slot, value) in expected[claim.start..]
                        .iter_mut()
                        .zip(field_weights(&claim))
                    {
                        *slot += gamma * value;
                    }
                    assert!(accumulate_dense_field(&mut actual, &claim, gamma));
                    assert_eq!(actual, expected, "log={log},skip={skip}");
                }
                if !claim.evaluation.x_rest.is_empty() {
                    for coordinate in [F256::ZERO, F256::ONE] {
                        let mut sparse = claim.clone();
                        sparse.evaluation.x_rest[0] = coordinate;
                        let mut actual = vec![F256::ONE; 2usize << log];
                        assert!(!accumulate_dense_field(&mut actual, &sparse, F256::ONE));
                        assert!(actual.iter().all(|&v| v == F256::ONE));
                    }
                }
            }
        }
    }

    #[test]
    fn streamed_field_opening_preserves_complete_proof_and_next_challenge() {
        use crate::challenger::FsLaneChallenger;
        let mut seed = 0x57ea_0edc_1;
        let values: Vec<_> = (0..256).map(|_| sample(&mut seed).lo).collect();
        let mut profiles = vec![PcsProfile::FixedCapacity];
        #[cfg(feature = "research-binary-hash")]
        profiles.push(PcsProfile::BinaryHash);
        for profile in profiles {
            let params = PcsParams {
                m: 8 + LOG_PACKING,
                log_inv_rate: 2,
                log_batch_size: 2,
                profile,
            };
            let (root, data) = super::super::commit(&values, &params);
            let claims: Vec<_> = [(Kind::Field, 0), (Kind::Field, 3), (Kind::Bits, 6)]
                .into_iter()
                .map(|(kind, skip)| {
                    let logical = 8 + if kind == Kind::Field { 0 } else { LOG_PACKING };
                    let mut claim = Claim {
                        start: 0,
                        packed_log: 8,
                        kind,
                        evaluation: C1QuirkyDirectClaim {
                            k_skip: skip,
                            z_skip: sample(&mut seed),
                            x_rest: (0..logical - skip).map(|_| sample(&mut seed)).collect(),
                            value: F256::ZERO,
                        },
                    };
                    claim.evaluation.value = evaluate(&values, &claim).unwrap();
                    claim
                })
                .collect();
            let channel = || FsLaneChallenger::new_c1(b"streamed-field-opening-test");
            let mut selected = channel();
            let mut reference = channel();
            let proof = open(&values, &data, &root, &claims, &mut selected).unwrap();
            let old = research_open_with_materialized_fields(
                &values,
                &data,
                &root,
                &claims,
                &mut reference,
            )
            .unwrap();
            assert_eq!(
                bincode::serialize(&proof).unwrap(),
                bincode::serialize(&old).unwrap()
            );
            let next = selected.sample_f256();
            assert_eq!(next, reference.sample_f256());
            let mut verifier = channel();
            verify(&root, &claims, &proof, &mut verifier).unwrap();
            assert_eq!(verifier.sample_f256(), next);
        }
    }

    #[test]
    fn sparse_equalities_and_bit_tensors_match_dense_formulas() {
        let mut seed = 0xb1a3c128;
        let weights: Vec<_> = (0..256).map(|_| sample(&mut seed)).collect();
        for log in 0..=12 {
            for pattern in 0..5 {
                let point: Vec<_> = (0..log)
                    .map(|i| match (i + pattern) % 5 {
                        0 => F256::ZERO,
                        1 => F256::ONE,
                        _ => sample(&mut seed),
                    })
                    .collect();
                assert_eq!(expand(eq_support(&point), log), build_eq_table(&point));
                assert_eq!(
                    expand(bit_tensor(&point, &weights), log),
                    folded_eq(&point, &weights)
                );
            }
        }
    }

    #[test]
    fn sparse_field_tensors_match_dense_quirky_weights() {
        let mut seed = 0xc1f1e1d;
        for log in 1..=11 {
            for skip in 0..=6.min(log) {
                let point: Vec<_> = (0..log - skip)
                    .map(|i| match i % 3 {
                        0 => F256::ZERO,
                        1 => F256::ONE,
                        _ => sample(&mut seed),
                    })
                    .collect();
                let claim = Claim {
                    start: 0,
                    packed_log: log,
                    kind: Kind::Field,
                    evaluation: C1QuirkyDirectClaim {
                        k_skip: skip,
                        z_skip: sample(&mut seed),
                        x_rest: point,
                        value: F256::ZERO,
                    },
                };
                assert_eq!(expand(field_tensor(&claim), log), field_weights(&claim));
            }
        }
    }

    #[test]
    fn virtual_zero_prefix_views_reconstruct_the_exact_claim() {
        let mut seed = 0x7e21ed;
        for log in 7..=10 {
            let source: Vec<_> = (0..1 << log).map(|_| sample(&mut seed).lo).collect();
            for (kind, skip) in [
                (Kind::Field, 2),
                (Kind::Bits, 6),
                (Kind::Bits, 7),
                (Kind::TowerBits, 3),
            ] {
                let logical = log + if kind == Kind::Field { 0 } else { 7 };
                let mut template = Claim {
                    start: 0,
                    packed_log: log,
                    kind,
                    evaluation: C1QuirkyDirectClaim {
                        k_skip: skip,
                        z_skip: sample(&mut seed),
                        x_rest: (0..logical - skip).map(|_| sample(&mut seed)).collect(),
                        value: F256::ZERO,
                    },
                };
                for prefix in [0, 1 << log, 3 << (log - 2), 7 << (log - 3)] {
                    let mut padded = source.clone();
                    padded[prefix..].fill(F128::ZERO);
                    template.evaluation.value = evaluate(&padded, &template).unwrap();
                    let layout = prefix_layout(&template, prefix).unwrap();
                    let values: Vec<_> = layout
                        .iter()
                        .map(|(c, _)| evaluate(&source, c).unwrap())
                        .collect();
                    let claims = bind_prefix(&template, prefix, &values).unwrap();
                    assert_eq!(claims.len(), layout.len());
                    if !values.is_empty() {
                        let mut altered = values.clone();
                        altered[0] += F256::ONE;
                        assert_eq!(bind_prefix(&template, prefix, &altered), Err(Error::Claim));
                        assert_eq!(
                            bind_prefix(&template, prefix, &values[..values.len() - 1]),
                            Err(Error::Shape)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn raw_table_view_opens_only_the_occupied_column_prefix() {
        let mut seed = 0xc051de_c0de;
        let row: Vec<_> = (0..3).map(|_| sample(&mut seed)).collect();
        let column: Vec<_> = (0..4).map(|_| sample(&mut seed)).collect();
        let mut source: Vec<_> = (0..128).map(|_| sample(&mut seed).lo).collect();
        let evaluations: Vec<_> = source[..72]
            .chunks_exact(8)
            .map(|values| {
                build_eq_table(&row).into_iter().zip(values).fold(
                    F256::ZERO,
                    |sum, (weight, value)| {
                        let raw = u128::from(value.lo) | (u128::from(value.hi) << 64);
                        let embedded = noid_core::hardware::tower_to_flat_u128(raw);
                        sum + weight.scale_base(F128::new(embedded as u64, (embedded >> 64) as u64))
                    },
                )
            })
            .collect();
        let (template, prefix) = raw_table_view(&row, &column, &evaluations).unwrap();
        assert_eq!(prefix, 72);
        let views = prefix_layout(&template, prefix).unwrap();
        assert_eq!(views.len(), 2);
        let values: Vec<_> = views
            .iter()
            .map(|(claim, _)| evaluate(&source, claim).unwrap())
            .collect();
        bind_prefix(&template, prefix, &values).unwrap();
        source[prefix..].fill(F128::ZERO);
        assert_eq!(
            evaluate(&source, &template).unwrap(),
            template.evaluation.value
        );
    }
}
