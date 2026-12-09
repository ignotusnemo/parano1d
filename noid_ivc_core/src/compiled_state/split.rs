//! Shared field/bit source binding through two linear inner-product proofs.
//! All domain evaluations, public IO and hash claims share one PCS root.

use super::{BIT, CompiledState, proof};
use crate::{
    challenger::{Challenger, FsLaneChallenger},
    field::{F128, F256},
    pcs::{
        C1QuirkyDirectClaim, Commitment, ProverData,
        typed_c1::{self, Claim, Kind},
    },
    zerocheck::field_c1::{
        self, C1ZerocheckClaim, C1ZerocheckProof, build_eq_table, build_scaled_eq_table,
        lagrange_weights,
    },
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod fixed_map;
use fixed_map::ColumnImage;
#[cfg(feature = "research-typed-state")]
pub use fixed_map::FreshProjection;
pub use fixed_map::{AccumulatedMapClaim, Equation, Family, MapFoldProof, MapLayout, Tile};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InnerProductProof {
    pub rounds: Vec<[F256; 2]>,
    pub final_source: F256,
    pub final_coefficient: F256,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub field_zero: C1ZerocheckProof,
    pub bit_zero: C1ZerocheckProof,
    pub native_zero: Option<C1ZerocheckProof>,
    pub partial_targets: [F256; 2],
    pub field_linear: InnerProductProof,
    pub bit_linear: InnerProductProof,
    pub field_parts: Vec<F256>,
    pub opening: typed_c1::Opening,
}

struct Weights {
    low: Vec<F256>,
    high: Vec<F256>,
}
impl Weights {
    fn new(skip: usize, z: F256, rest: &[F256]) -> Self {
        Self {
            low: lagrange_weights(skip, z, 0),
            high: build_eq_table(rest),
        }
    }
    fn at(&self, row: usize) -> F256 {
        self.low[row % self.low.len()] * self.high[row / self.low.len()]
    }

    fn mixed_low(&self, mix: [F256; 3]) -> Vec<[F256; 3]> {
        self.low
            .iter()
            .map(|&low| mix.map(|mix| mix * low))
            .collect()
    }
}

struct Coefficients {
    fields: Vec<F256>,
    bits: Vec<F256>,
    target: F256,
}
impl Coefficients {
    fn new(c: &CompiledState<'_>, target: F256) -> Self {
        Self {
            fields: vec![F256::ZERO; 1usize << c.layout.field_virtual_log],
            bits: vec![F256::ZERO; 1usize << c.layout.bit_source_log],
            target,
        }
    }

    fn add(&mut self, c: &CompiledState<'_>, wire: usize, weight: F256) {
        c.each_source_term(wire, |index, scalar| {
            let weight = scale(weight, scalar);
            if index & BIT == 0 {
                self.fields[index as usize] += weight;
            } else {
                self.bits[(index ^ BIT) as usize] += weight;
            }
        });
    }
}

#[inline]
fn scale(value: F256, coefficient: F128) -> F256 {
    if coefficient == F128::ONE {
        value
    } else if coefficient == F128::ZERO {
        F256::ZERO
    } else {
        value.scale_base(coefficient)
    }
}

#[inline]
fn times_generator(value: F256) -> F256 {
    // The extension generator satisfies X² = X + tau.
    F256::new(value.hi * F256::EXTENSION_TAU, value.lo + value.hi)
}

struct Recipe {
    mixes: Vec<[F256; 3]>,
    constant: F256,
    public: Vec<F256>,
    auxiliary: Vec<F256>,
    target: F256,
}
fn recipe(
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    channel: &mut impl Challenger,
) -> Recipe {
    let mixes: Vec<_> = (0..2 + usize::from(native.is_some()))
        .map(|_| std::array::from_fn(|_| channel.sample_f256()))
        .collect();
    let constant = channel.sample_f256();
    let public_weights: Vec<_> = public.iter().map(|_| channel.sample_f256()).collect();
    let auxiliary: Vec<_> = aux.iter().map(|_| channel.sample_f256()).collect();
    let mut target = constant;
    for (claim, mix) in [Some(field), Some(bits), native]
        .into_iter()
        .flatten()
        .zip(&mixes)
    {
        target += mix[0] * claim.a_eval + mix[1] * claim.b_eval + mix[2] * claim.c_eval;
    }
    for ((_, v), &w) in public.iter().zip(&public_weights) {
        target += scale(w, *v)
    }
    for (claim, &w) in aux.iter().zip(&auxiliary) {
        target += w * claim.value
    }
    Recipe {
        mixes,
        constant,
        public: public_weights,
        auxiliary,
        target,
    }
}
fn auxiliary_support(point: &[F256]) -> ((usize, usize), Vec<F256>) {
    let mut fixed = 0usize;
    let mut free = 0usize;
    let mut coordinates = Vec::new();
    for (i, &q) in point.iter().enumerate() {
        if q == F256::ONE {
            fixed |= 1usize << i;
        } else if q != F256::ZERO {
            free |= 1usize << i;
            coordinates.push(q);
        }
    }
    ((fixed, free), coordinates)
}

fn auxiliary_indices(fixed: usize, free: usize) -> impl Iterator<Item = usize> {
    // Enumerate the free bits in the same increasing order as the equality table.
    std::iter::successors(Some(0usize), move |&index| {
        (index != free).then(|| index.wrapping_sub(free) & free)
    })
    .map(move |index| fixed | index)
}

fn each_auxiliary(
    c: &CompiledState<'_>,
    claim: &C1QuirkyDirectClaim,
    mut add: impl FnMut(usize, F256),
) {
    let ((fixed, free), coordinates) = auxiliary_support(&claim.x_rest);
    let high = build_eq_table(&coordinates);
    let low = lagrange_weights(claim.k_skip, claim.z_skip, 0);
    for (index, weight) in auxiliary_indices(fixed, free).zip(high) {
        let start = index << claim.k_skip;
        if start >= c.layout.original_rows {
            break;
        }
        if claim.k_skip == 0 {
            add(start, weight);
            continue;
        }
        for (j, &l) in low.iter().enumerate() {
            add(start + j, weight * l)
        }
    }
}

fn each_auxiliary_weight(
    c: &CompiledState<'_>,
    aux: &[C1QuirkyDirectClaim],
    weights: &[F256],
    mut add: impl FnMut(usize, F256),
) {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (claim, &weight) in aux.iter().zip(weights) {
        if claim.k_skip == 0 {
            let (support, coordinates) = auxiliary_support(&claim.x_rest);
            groups
                .entry(support)
                .or_default()
                .push((coordinates, weight));
        } else {
            each_auxiliary(c, claim, |wire, value| add(wire, weight * value));
        }
    }
    for ((fixed, free), points) in groups {
        let mut tables = points
            .into_iter()
            .map(|(coordinates, weight)| build_scaled_eq_table(&coordinates, weight));
        let mut combined = tables.next().expect("each support has at least one claim");
        for table in tables {
            combined.iter_mut().zip(table).for_each(|(a, b)| *a += b);
        }
        // Every claim has its own transcript weight. Combining equal supports
        // before projecting their coefficients uses linearity of the source map.
        for (wire, weight) in auxiliary_indices(fixed, free).zip(combined) {
            if wire >= c.layout.original_rows {
                break;
            }
            add(wire, weight);
        }
    }
}

fn add_row_coefficients(
    c: &CompiledState<'_>,
    result: &mut Coefficients,
    rows: &[u32],
    claim: &C1ZerocheckClaim,
    mix: [F256; 3],
) {
    let ab = Weights::new(6, claim.z, &claim.mlv_challenges);
    let cw = Weights::new(6, claim.z, &claim.r_rest);
    let low = ab.mixed_low(mix);
    // Both sides use the same low interpolation point. Apply its three
    // weights once per block position before traversing the original rows.
    for (block, rows) in rows.chunks(low.len()).enumerate() {
        let ab_high = ab.high[block];
        let cw_high = cw.high[block];
        for (&old, &[wa, wb, wc]) in rows.iter().zip(&low) {
            let wa = wa * ab_high;
            let wb = wb * ab_high;
            for (col, scalar) in c.matrix.a_0.row(old as usize) {
                result.add(c, col as usize, scale(wa, scalar));
            }
            for (col, scalar) in c.matrix.b_0.row(old as usize) {
                result.add(c, col as usize, scale(wb, scalar));
            }
            result.add(c, old as usize, wc * cw_high);
        }
    }
}

fn coefficients(
    c: &CompiledState<'_>,
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    recipe: &Recipe,
) -> Coefficients {
    let mut clock = ProverClock::new();
    let mut result = if c.layout.field_constraints + c.layout.bit_constraints >= 1 << 21 {
        let domains = fixed_map::project_fresh_domains(c, field, bits, native, recipe);
        clock.mark("coefficients streamed domains");
        domains
    } else {
        reference_domains(c, field, bits, native, recipe, &mut clock)
    };
    result.add(c, 0, recipe.constant);
    for (&(wire, _), &weight) in public.iter().zip(&recipe.public) {
        result.add(c, wire, weight)
    }
    clock.mark("coefficients public values");
    each_auxiliary_weight(c, aux, &recipe.auxiliary, |wire, weight| {
        result.add(c, wire, weight);
    });
    clock.mark("coefficients auxiliary views");
    result
}

fn reference_domains(
    c: &CompiledState<'_>,
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    recipe: &Recipe,
    clock: &mut ProverClock,
) -> Coefficients {
    let mut result = Coefficients::new(c, recipe.target);
    if c.bit_rows.len() >= 1 << 17 && c.field_rows.len() >= 1 << 17 {
        // The two row domains scatter into the same source columns. Use one
        // private table per domain, then add them in streaming order.
        let ((), bit_rows) = rayon::join(
            || add_row_coefficients(c, &mut result, &c.field_rows, field, recipe.mixes[0]),
            || {
                let mut local = Coefficients::new(c, F256::ZERO);
                add_row_coefficients(c, &mut local, &c.bit_rows, bits, recipe.mixes[1]);
                local
            },
        );
        for (total, local) in [
            (&mut result.fields, &bit_rows.fields),
            (&mut result.bits, &bit_rows.bits),
        ] {
            total.par_iter_mut().zip(local).for_each(|(a, b)| *a += *b);
        }
    } else {
        add_row_coefficients(c, &mut result, &c.field_rows, field, recipe.mixes[0]);
        add_row_coefficients(c, &mut result, &c.bit_rows, bits, recipe.mixes[1]);
    }
    clock.mark("coefficients field and bit rows");
    if let Some(native) = native {
        each_native_coefficient(c, native, recipe.mixes[2], |wire, value| {
            result.add(c, wire, value)
        });
    }
    clock.mark("coefficients native rows");
    result
}

fn each_native_coefficient(
    c: &CompiledState<'_>,
    claim: &C1ZerocheckClaim,
    mix: [F256; 3],
    mut add: impl FnMut(usize, F256),
) {
    let ab = Weights::new(6, claim.z, &claim.mlv_challenges);
    let cw = Weights::new(6, claim.z, &claim.r_rest);
    for (row, product) in c.native_products.iter().enumerate() {
        let w = ab.at(row);
        for (side, weight) in [(&c.matrix.a_0, mix[0] * w), (&c.matrix.b_0, mix[1] * w)] {
            for (limb, &old) in product.rows[..2].iter().enumerate() {
                let weight = if limb == 0 {
                    weight
                } else {
                    times_generator(weight)
                };
                for (wire, scalar) in side.row(old as usize) {
                    add(wire as usize, scale(weight, scalar));
                }
            }
        }
        let weight = mix[2] * cw.at(row);
        let high = times_generator(weight);
        add(product.rows[0] as usize, weight + high);
        add(product.rows[2] as usize, high);
    }
}

// The verifier evaluates the frozen linear map at the final sumcheck points.
// A fresh scalar batches the two source-bank coefficients after they are sent.
// This avoids reconstructing and folding a full coefficient table in verification.
fn expected_coefficient(
    c: &CompiledState<'_>,
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    recipe: &Recipe,
    field_point: &[F256],
    bit_point: &[F256],
    combine: F256,
) -> F256 {
    let fields = build_eq_table(field_point);
    let mut packed_bits = build_eq_table(bit_point);
    packed_bits.par_iter_mut().for_each(|w| *w = combine * *w);
    let column = |wire: usize| {
        let mut result = F256::ZERO;
        c.each_source_term(wire, |index, scalar| {
            let weight = if index & BIT == 0 {
                fields[index as usize]
            } else {
                packed_bits[(index ^ BIT) as usize]
            };
            result += scale(weight, scalar);
        });
        result
    };
    let mut expected = F256::ZERO;
    for ((rows, claim), mix) in [(&c.field_rows, field), (&c.bit_rows, bits)]
        .into_iter()
        .zip(recipe.mixes.iter().copied())
    {
        let ab = Weights::new(6, claim.z, &claim.mlv_challenges);
        let cw = Weights::new(6, claim.z, &claim.r_rest);
        let low = ab.mixed_low(mix);
        expected += rows
            .par_chunks(low.len())
            .enumerate()
            .map(|(block, rows)| {
                let mut ab_sum = F256::ZERO;
                let mut c_sum = F256::ZERO;
                for (&old, &[wa, wb, wc]) in rows.iter().zip(&low) {
                    let a = c
                        .matrix
                        .a_0
                        .row(old as usize)
                        .fold(F256::ZERO, |sum, (wire, v)| {
                            sum + scale(column(wire as usize), v)
                        });
                    let b = c
                        .matrix
                        .b_0
                        .row(old as usize)
                        .fold(F256::ZERO, |sum, (wire, v)| {
                            sum + scale(column(wire as usize), v)
                        });
                    ab_sum += wa * a + wb * b;
                    c_sum += wc * column(old as usize);
                }
                ab.high[block] * ab_sum + cw.high[block] * c_sum
            })
            .reduce(|| F256::ZERO, |a, b| a + b);
    }
    if let Some(native) = native {
        let ab = Weights::new(6, native.z, &native.mlv_challenges);
        let cw = Weights::new(6, native.z, &native.r_rest);
        let mix = recipe.mixes[2];
        expected += c
            .native_products
            .par_iter()
            .enumerate()
            .map(|(row, product)| {
                let evaluate = |side: &crate::field_r1cs::SparseFieldMatrix| {
                    let limbs: [F256; 2] = std::array::from_fn(|limb| {
                        side.row(product.rows[limb] as usize)
                            .fold(F256::ZERO, |sum, (wire, v)| {
                                sum + scale(column(wire as usize), v)
                            })
                    });
                    limbs[0] + times_generator(limbs[1])
                };
                let a = evaluate(&c.matrix.a_0);
                let b = evaluate(&c.matrix.b_0);
                let lo = column(product.rows[0] as usize);
                let out = lo + times_generator(lo + column(product.rows[2] as usize));
                ab.at(row) * (mix[0] * a + mix[1] * b) + mix[2] * cw.at(row) * out
            })
            .reduce(|| F256::ZERO, |a, b| a + b);
    }
    expected += recipe.constant * column(0);
    expected += public
        .par_iter()
        .zip(&recipe.public)
        .map(|(&(wire, _), &w)| w * column(wire))
        .reduce(|| F256::ZERO, |a, b| a + b);
    expected += aux
        .par_iter()
        .zip(&recipe.auxiliary)
        .map(|(claim, &w)| {
            let mut value = F256::ZERO;
            each_auxiliary(c, claim, |wire, x| value += x * column(wire));
            w * value
        })
        .reduce(|| F256::ZERO, |a, b| a + b);
    expected
}

fn field_value(c: &CompiledState<'_>, source: &[F128], index: usize) -> F128 {
    if index < c.layout.field_prefix {
        source[index]
    } else {
        F128::ZERO
    }
}
fn bit_value(c: &CompiledState<'_>, source: &[F128], index: usize) -> F128 {
    let word = source[c.layout.bit_start + index / 128];
    let raw = if index % 128 < 64 {
        word.lo >> (index % 64)
    } else {
        word.hi >> (index % 64)
    };
    if raw & 1 == 0 { F128::ZERO } else { F128::ONE }
}
fn dot_base(coeff: &[F256], value: impl Fn(usize) -> F128 + Sync) -> F256 {
    coeff
        .par_iter()
        .enumerate()
        .map(|(i, &w)| scale(w, value(i)))
        .reduce(|| F256::ZERO, |a, b| a + b)
}

fn fold(values: &[F256], r: F256) -> Vec<F256> {
    values
        .par_chunks_exact(2)
        .map(|p| p[0] + r * (p[0] + p[1]))
        .collect()
}

fn prove_dot(
    original: impl AsRef<[F256]>,
    value: impl Fn(usize) -> F128 + Sync,
    channel: &mut impl Challenger,
) -> (InnerProductProof, Vec<F256>) {
    let coefficients = original.as_ref();
    let log = coefficients.len().ilog2() as usize;
    let mut rounds = Vec::with_capacity(log);
    let mut point = Vec::with_capacity(log);
    let message = coefficients
        .par_chunks_exact(2)
        .enumerate()
        .map(|(i, p)| {
            let a = value(2 * i);
            let b = value(2 * i + 1);
            [scale(p[0], a), scale(p[0] + p[1], a + b)]
        })
        .reduce(|| [F256::ZERO; 2], |a, b| [a[0] + b[0], a[1] + b[1]]);
    channel.observe_f256_slice(&message);
    let r = channel.sample_f256();
    let mut source: Vec<F256> = (0..coefficients.len() / 2)
        .into_par_iter()
        .map(|i| {
            let a = value(2 * i);
            let b = value(2 * i + 1);
            F256::from_base(a) + r.scale_base(a + b)
        })
        .collect();
    let mut coefficients = fold(coefficients, r);
    drop(original);
    rounds.push(message);
    point.push(r);
    while source.len() > 1 {
        let message = coefficients
            .par_chunks_exact(2)
            .zip(source.par_chunks_exact(2))
            .map(|(a, b)| [a[0] * b[0], (a[0] + a[1]) * (b[0] + b[1])])
            .reduce(|| [F256::ZERO; 2], |a, b| [a[0] + b[0], a[1] + b[1]]);
        channel.observe_f256_slice(&message);
        let r = channel.sample_f256();
        coefficients = fold(&coefficients, r);
        source = fold(&source, r);
        rounds.push(message);
        point.push(r);
    }
    let final_source = source[0];
    channel.observe_f256(final_source);
    channel.observe_f256(coefficients[0]);
    (
        InnerProductProof {
            rounds,
            final_source,
            final_coefficient: coefficients[0],
        },
        point,
    )
}

fn verify_dot(
    log: usize,
    mut target: F256,
    proof: &InnerProductProof,
    channel: &mut impl Challenger,
) -> Result<Vec<F256>, String> {
    if proof.rounds.len() != log {
        return Err("linear round count".into());
    }
    let mut point = Vec::with_capacity(log);
    for &[zero, infinity] in &proof.rounds {
        channel.observe_f256_slice(&[zero, infinity]);
        let r = channel.sample_f256();
        target = zero + target * r + infinity * r * (F256::ONE + r);
        point.push(r);
    }
    if target != proof.final_coefficient * proof.final_source {
        return Err("linear relation".into());
    }
    channel.observe_f256(proof.final_source);
    channel.observe_f256(proof.final_coefficient);
    Ok(point)
}

fn field_template(c: &CompiledState<'_>, point: Vec<F256>, value: F256) -> Claim {
    Claim {
        start: 0,
        packed_log: c.layout.field_virtual_log,
        kind: Kind::Field,
        evaluation: C1QuirkyDirectClaim {
            k_skip: 0,
            z_skip: F256::ZERO,
            x_rest: point,
            value,
        },
    }
}
fn bit_template(c: &CompiledState<'_>, point: Vec<F256>, value: F256) -> Claim {
    Claim {
        start: c.layout.bit_start,
        packed_log: c.layout.bit_source_log - 7,
        kind: Kind::Bits,
        evaluation: C1QuirkyDirectClaim {
            k_skip: 0,
            z_skip: F256::ZERO,
            x_rest: point,
            value,
        },
    }
}
pub(super) fn auxiliary_touches_native(c: &CompiledState<'_>, claim: &C1QuirkyDirectClaim) -> bool {
    let mut fixed = 0usize;
    let mut free_mask = (1usize << claim.k_skip) - 1;
    let mut free_low = claim.k_skip;
    let mut fixed_seen = false;
    let mut contiguous = true;
    for (i, &q) in claim.x_rest.iter().enumerate() {
        if q == F256::ZERO || q == F256::ONE {
            fixed_seen = true;
            if q == F256::ONE {
                fixed |= 1usize << (i + claim.k_skip);
            }
        } else if fixed_seen {
            free_mask |= 1usize << (i + claim.k_skip);
            contiguous = false;
        } else {
            free_mask |= 1usize << (i + claim.k_skip);
            free_low += 1;
        }
    }
    if !c.native_range_affected(fixed, (fixed | free_mask) + 1) {
        return false;
    }
    if contiguous {
        return c.native_range_affected(fixed, fixed + (1usize << free_low));
    }
    let mut affected = false;
    each_auxiliary(c, claim, |wire, weight| {
        affected |= weight != F256::ZERO && c.native_affected(wire);
    });
    affected
}

/// Check the fixed source views before replaying their proof transcript.
pub fn validate_observations(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<(), String> {
    proof::validate_observations(c, root, public, aux)?;
    if !c.layout.original_map_ranges.is_empty() {
        let outside_public = public
            .iter()
            .any(|&(wire, _)| !c.original_map_covers(wire, wire + 1));
        let outside_aux = aux.iter().any(|claim| {
            let ((fixed, free), _) = auxiliary_support(&claim.x_rest);
            let fixed = fixed << claim.k_skip;
            let free = (free << claim.k_skip) | ((1 << claim.k_skip) - 1);
            let block = 1 << free.trailing_ones();
            auxiliary_indices(fixed, free & !(block - 1))
                .take_while(|&start| start < c.layout.original_rows)
                .any(|start| {
                    !c.original_map_covers(start, (start + block).min(c.layout.original_rows))
                })
        });
        if outside_public || outside_aux {
            return Err("observation outside the fixed map rows".into());
        }
    }
    if !c.native_products.is_empty() {
        if public.iter().any(|&(wire, _)| c.native_affected(wire)) {
            return Err("native internal public coordinate".into());
        }
        if aux.iter().any(|claim| auxiliary_touches_native(c, claim)) {
            return Err("native internal auxiliary coordinate".into());
        }
    }
    Ok(())
}

fn bind(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<FsLaneChallenger, String> {
    validate_observations(c, root, public, aux)?;
    let mut channel = proof::bind(c, root, public, aux)?;
    bind_domains(c, &mut channel);
    Ok(channel)
}

fn bind_domains(c: &CompiledState<'_>, channel: &mut FsLaneChallenger) {
    if !c.native_products.is_empty() {
        channel.observe_label(b"native-extension-products-v1");
    }
    channel.observe_label(b"split-source-linear-v2");
}

fn joint_channel(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
) -> Result<FsLaneChallenger, String> {
    validate_observations(c, root, public, &[])?;
    let mut channel = FsLaneChallenger::new_c1(b"compiled-state-joint-c1-v1");
    crate::proof::bind_statement_field_parts_c1(&mut channel, &c.matrix.statement_digest(), root);
    c.bind_source(&mut channel);
    let (indices, values): (Vec<_>, Vec<_>) = public.iter().copied().unzip();
    channel.observe_bytes(&bincode::serialize(&indices).unwrap());
    channel.observe_f128_slice(&values);
    channel.observe_label(b"compiled-state-post-commit-v1");
    Ok(channel)
}

fn bind_joint_claims(
    c: &CompiledState<'_>,
    aux: &[C1QuirkyDirectClaim],
    channel: &mut FsLaneChallenger,
) {
    proof::observe_auxiliary(channel, aux);
    bind_domains(c, channel);
}

pub fn prove_after_commit(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<Proof, String> {
    prove_with_pcs(c, source, root, data, public, aux, false)
}

/// Build a relation proof and its own terminal map carry while the fresh
/// coefficient image is available. The caller authenticates the previous
/// carry and binds it as part of the ancestry statement.
pub fn prove_after_commit_with_carry(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    incoming: Option<&AccumulatedMapClaim>,
) -> Result<(Proof, MapFoldProof, AccumulatedMapClaim), String> {
    let channel = bind(c, root, public, aux)?;
    prove_in_channel_with_carry(
        c,
        source,
        root,
        data,
        public,
        aux,
        &[],
        incoming,
        channel,
        false,
        None,
    )
}

pub fn research_prove_after_commit_with_parallel_carry(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    incoming: Option<&AccumulatedMapClaim>,
) -> Result<(Proof, MapFoldProof, AccumulatedMapClaim), String> {
    let channel = bind(c, root, public, aux)?;
    prove_in_channel_with_carry(
        c,
        source,
        root,
        data,
        public,
        aux,
        &[],
        incoming,
        channel,
        true,
        None,
    )
}

/// Bind the hash sidecar after the State commitment and continue with one
/// transcript. The callback returns the sidecar and its source obligations.
pub fn prove_with_post_commit<T>(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    sidecar: impl FnOnce(&mut FsLaneChallenger) -> Result<(T, Vec<C1QuirkyDirectClaim>), String>,
) -> Result<(Proof, T), String> {
    prove_with_post_commit_openings(c, source, root, data, public, |channel| {
        let (proof, rows) = sidecar(channel)?;
        Ok((
            proof,
            PostCommitClaims {
                rows,
                views: Vec::new(),
            },
        ))
    })
}

/// Authenticated post-commit claims over original rows and over explicit
/// views of the packed commitment. Every view is opened in the State PCS.
pub struct PostCommitClaims {
    pub rows: Vec<C1QuirkyDirectClaim>,
    pub views: Vec<Claim>,
}

pub fn prove_with_post_commit_openings<T>(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    sidecar: impl FnOnce(&mut FsLaneChallenger) -> Result<(T, PostCommitClaims), String>,
) -> Result<(Proof, T), String> {
    let mut channel = joint_channel(c, root, public)?;
    let (sidecar, claims) = sidecar(&mut channel)?;
    validate_observations(c, root, public, &claims.rows)?;
    bind_joint_claims(c, &claims.rows, &mut channel);
    let (proof, _) = prove_in_channel(
        c,
        source,
        root,
        data,
        public,
        &claims.rows,
        &claims.views,
        false,
        channel,
        false,
    )?;
    Ok((proof, sidecar))
}

/// Prove the jointly opened State and retain its fresh map image for the
/// current terminal. Its incoming claim belongs to the authenticated parent
/// context. The return value contains the proof that carries the new claim.
pub fn prove_with_post_commit_openings_and_carry<T>(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    incoming: Option<&AccumulatedMapClaim>,
    sidecar: impl FnOnce(&mut FsLaneChallenger) -> Result<(T, PostCommitClaims), String>,
) -> Result<(Proof, T, MapFoldProof, AccumulatedMapClaim), String> {
    let mut channel = joint_channel(c, root, public)?;
    let (sidecar, claims) = sidecar(&mut channel)?;
    let (proof, fold, outgoing) = finish_post_commit_carry(
        c, source, root, data, public, incoming, claims, channel, None,
    )?;
    Ok((proof, sidecar, fold, outgoing))
}

/// Run an independent auxiliary proof alongside the region proof. The
/// caller binds its opening claims after the region's transcript messages.
pub fn prove_with_parallel_post_commit_openings_and_carry<T: Send, U: Send, V>(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    incoming: Option<&AccumulatedMapClaim>,
    region: impl FnOnce(&mut FsLaneChallenger) -> Result<(T, Vec<C1QuirkyDirectClaim>), String> + Send,
    auxiliary: impl FnOnce() -> Result<U, String> + Send,
    bind_auxiliary: impl FnOnce(&mut FsLaneChallenger, U) -> Result<(V, Vec<Claim>), String>,
) -> Result<(Proof, (T, V), MapFoldProof, AccumulatedMapClaim), String> {
    let mut channel = joint_channel(c, root, public)?;
    // The parent point was authenticated before this proof. Project it while
    // the two sidecars establish their current-block claims.
    let ((region, auxiliary), incoming_columns) = rayon::join(
        || rayon::join(|| region(&mut channel), auxiliary),
        || {
            incoming
                .map(|claim| {
                    let started = std::time::Instant::now();
                    let image = claim.column_image(c);
                    if std::env::var_os("NOID_COMPILED_TIMING").is_some() {
                        eprintln!(
                            "[compiled-state] parent map image alongside sidecars: {:.3} ms",
                            started.elapsed().as_secs_f64() * 1000.,
                        );
                    }
                    image
                })
                .transpose()
        },
    );
    let (region, rows) = region?;
    let (auxiliary, views) = bind_auxiliary(&mut channel, auxiliary?)?;
    let (proof, fold, outgoing) = finish_post_commit_carry(
        c,
        source,
        root,
        data,
        public,
        incoming,
        PostCommitClaims { rows, views },
        channel,
        incoming_columns?,
    )?;
    Ok((proof, (region, auxiliary), fold, outgoing))
}

fn finish_post_commit_carry(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    incoming: Option<&AccumulatedMapClaim>,
    claims: PostCommitClaims,
    mut channel: FsLaneChallenger,
    incoming_columns: Option<ColumnImage>,
) -> Result<(Proof, MapFoldProof, AccumulatedMapClaim), String> {
    validate_observations(c, root, public, &claims.rows)?;
    bind_joint_claims(c, &claims.rows, &mut channel);
    prove_in_channel_with_carry(
        c,
        source,
        root,
        data,
        public,
        &claims.rows,
        &claims.views,
        incoming,
        channel,
        incoming_columns.is_none(),
        incoming_columns,
    )
}

fn prove_in_channel_with_carry(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    rows: &[C1QuirkyDirectClaim],
    views: &[Claim],
    incoming: Option<&AccumulatedMapClaim>,
    channel: FsLaneChallenger,
    parallel_image: bool,
    incoming_columns: Option<ColumnImage>,
) -> Result<(Proof, MapFoldProof, AccumulatedMapClaim), String> {
    let prove = || {
        prove_in_channel(
            c, source, root, data, public, rows, views, false, channel, true,
        )
    };
    let ((proof, retained), incoming_columns) =
        if let Some(claim) = incoming.filter(|_| parallel_image) {
            let (proof, columns) = rayon::join(prove, || claim.column_image(c));
            (proof?, Some(columns?))
        } else {
            (prove()?, incoming_columns)
        };
    let (pending, coefficients) = retained.expect("retained map inputs");
    let equation = pending.fixed_map_equation(c)?;
    let fold = equation.prove_fold_with_fresh(c, incoming, coefficients, incoming_columns)?;
    let outgoing = equation.verify_fold(incoming, &fold)?;
    Ok((proof, fold, outgoing))
}

/// Retain the preceding PCS equality-tensor allocation for matched experiments.
pub fn research_prove_with_materialized_pcs(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<Proof, String> {
    prove_with_pcs(c, source, root, data, public, aux, true)
}

struct ProverClock(Option<std::time::Instant>);

impl ProverClock {
    fn new() -> Self {
        Self(std::env::var_os("NOID_COMPILED_TIMING").map(|_| std::time::Instant::now()))
    }

    fn mark(&mut self, label: &str) {
        if let Some(started) = &mut self.0 {
            let now = std::time::Instant::now();
            eprintln!(
                "[compiled-state] {label}: {:.3} ms",
                now.duration_since(*started).as_secs_f64() * 1000.0
            );
            *started = now;
        }
    }
}

fn prove_with_pcs(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    materialized_fields: bool,
) -> Result<Proof, String> {
    let channel = bind(c, root, public, aux)?;
    prove_in_channel(
        c,
        source,
        root,
        data,
        public,
        aux,
        &[],
        materialized_fields,
        channel,
        false,
    )
    .map(|(proof, _)| proof)
}

fn prove_in_channel(
    c: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    extra_views: &[Claim],
    materialized_fields: bool,
    mut channel: FsLaneChallenger,
    retain_coefficients: bool,
) -> Result<(Proof, Option<(MapObligation, Coefficients)>), String> {
    if source.len() != 1usize << c.layout.physical_log {
        return Err("source shape".into());
    }
    let mut clock = ProverClock::new();
    channel.observe_label(b"field-domain");
    let [a, b, out] = c.field_columns(source);
    clock.mark("field columns");
    let (field_zero, field) = field_c1::prove_padded_prefix(
        &a,
        &b,
        &out,
        c.layout.field_constraint_log,
        c.layout.field_constraints,
        &mut channel,
    );
    drop((a, b, out));
    clock.mark("field zerocheck");
    channel.observe_label(b"bit-domain");
    let [a, b, out] = c.bit_columns(source);
    clock.mark("bit columns");
    let (bit_zero, bits) =
        field_c1::bitpack::prove_owned(a, b, &out, c.layout.bit_constraint_log, &mut channel);
    drop(out);
    clock.mark("bit zerocheck");
    let (native_zero, native) = if c.native_products.is_empty() {
        (None, None)
    } else {
        channel.observe_label(b"native-domain");
        let [a, b, out] = c.native_columns(source);
        clock.mark("native columns");
        let (proof, claim) =
            field_c1::wide::prove(&a, &b, &out, c.layout.native_constraint_log, &mut channel);
        clock.mark("native zerocheck");
        (Some(proof), Some(claim))
    };
    let recipe = recipe(&field, &bits, native.as_ref(), public, aux, &mut channel);
    let coefficients = coefficients(c, &field, &bits, native.as_ref(), public, aux, &recipe);
    clock.mark("linear coefficients");
    let partial_targets = [
        dot_base(&coefficients.fields, |i| field_value(c, source, i)),
        dot_base(&coefficients.bits, |i| bit_value(c, source, i)),
    ];
    if retain_coefficients && partial_targets[0] + partial_targets[1] != recipe.target {
        return Err("split target".into());
    }
    clock.mark("linear targets");
    channel.observe_f256_slice(&partial_targets);
    let mut linear = |fields: std::borrow::Cow<[F256]>, bits: std::borrow::Cow<[F256]>| {
        let field = prove_dot(fields, |i| field_value(c, source, i), &mut channel);
        clock.mark("field inner product");
        let bit = prove_dot(bits, |i| bit_value(c, source, i), &mut channel);
        clock.mark("bit inner product");
        (field, bit)
    };
    let ((field_linear, field_point), (bit_linear, bit_point), retained) = if retain_coefficients {
        let (field, bit) = linear(
            std::borrow::Cow::Borrowed(&coefficients.fields),
            std::borrow::Cow::Borrowed(&coefficients.bits),
        );
        (field, bit, Some(coefficients))
    } else {
        let (field, bit) = linear(
            std::borrow::Cow::Owned(coefficients.fields),
            std::borrow::Cow::Owned(coefficients.bits),
        );
        (field, bit, None)
    };
    let combine = channel.sample_f256();
    let field_view = field_template(c, field_point.clone(), field_linear.final_source);
    let field_parts = typed_c1::prefix_layout(&field_view, c.layout.field_prefix)
        .map_err(|e| format!("{e:?}"))?
        .iter()
        .map(|(p, _)| typed_c1::evaluate(source, p).map_err(|e| format!("{e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut claims = typed_c1::bind_prefix(&field_view, c.layout.field_prefix, &field_parts)
        .map_err(|e| format!("{e:?}"))?;
    claims.push(bit_template(c, bit_point.clone(), bit_linear.final_source));
    claims.extend_from_slice(extra_views);
    clock.mark("field prefix evaluations");
    let opening = if materialized_fields {
        typed_c1::research_open_with_materialized_fields(source, data, root, &claims, &mut channel)
    } else {
        typed_c1::open(source, data, root, &claims, &mut channel)
    }
    .map_err(|e| format!("{e:?}"))?;
    clock.mark("typed PCS opening");
    // The prover already has the fixed-map inputs from the protocol rounds.
    // Reconstructing them through PCS verification would repeat all openings.
    let retained = retained.map(|coefficients| {
        let value = field_linear.final_coefficient + combine * bit_linear.final_coefficient;
        (
            MapObligation {
                identity: c.source_identity(),
                binding: c.source_binding(),
                field,
                bits,
                native,
                public: public.to_vec(),
                auxiliary: aux.to_vec(),
                recipe,
                field_point,
                bit_point,
                combine,
                value,
            },
            coefficients,
        )
    });
    Ok((
        Proof {
            field_zero,
            bit_zero,
            native_zero,
            partial_targets,
            field_linear,
            bit_linear,
            field_parts,
            opening,
        },
        retained,
    ))
}

pub fn verify(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    proof: &Proof,
) -> Result<(), String> {
    verify_algebra_and_opening(c, root, public, aux, proof)?.discharge(c)
}

/// Verify the terminal map carry route. The caller must supply the incoming
/// claim authenticated by the current relation or the verified origin.
pub fn verify_with_carry(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    proof: &Proof,
    incoming: Option<&AccumulatedMapClaim>,
    fold: &MapFoldProof,
) -> Result<AccumulatedMapClaim, String> {
    verify_algebra_and_opening(c, root, public, aux, proof)?.verify_carry(c, incoming, fold)
}

/// The remaining fixed-map equation after algebra and source authentication.
/// Construction is private and the type carries no block-acceptance authority.
#[must_use = "discharge the fixed-map equation or bind it into the recursive accumulator"]
pub struct MapObligation {
    identity: [u8; 32],
    binding: super::SourceBinding,
    field: C1ZerocheckClaim,
    bits: C1ZerocheckClaim,
    native: Option<C1ZerocheckClaim>,
    public: Vec<(usize, F128)>,
    auxiliary: Vec<C1QuirkyDirectClaim>,
    recipe: Recipe,
    field_point: Vec<F256>,
    bit_point: Vec<F256>,
    combine: F256,
    value: F256,
}

impl MapObligation {
    pub fn source_identity(&self) -> [u8; 32] {
        self.identity
    }

    pub fn public_indices(&self) -> impl Iterator<Item = usize> + '_ {
        self.public.iter().map(|&(wire, _)| wire)
    }

    pub fn auxiliary_views(&self) -> &[C1QuirkyDirectClaim] {
        &self.auxiliary
    }

    /// Transcript-derived scalars of the pending fixed-map equation, in
    /// canonical order. The consuming verifier still discharges this equation.
    pub fn transcript_values(&self) -> Vec<F256> {
        let mut values = Vec::new();
        for claim in [Some(&self.field), Some(&self.bits), self.native.as_ref()]
            .into_iter()
            .flatten()
        {
            values.push(claim.z);
            values.extend_from_slice(&claim.mlv_challenges);
            values.extend_from_slice(&claim.r_rest);
            values.extend([claim.a_eval, claim.b_eval, claim.c_eval]);
        }
        for mix in &self.recipe.mixes {
            values.extend_from_slice(mix);
        }
        values.push(self.recipe.constant);
        values.extend_from_slice(&self.recipe.public);
        values.extend_from_slice(&self.recipe.auxiliary);
        values.push(self.recipe.target);
        values.extend_from_slice(&self.field_point);
        values.extend_from_slice(&self.bit_point);
        values.extend([self.combine, self.value]);
        values
    }

    /// Verify the fold and discharge the outgoing claim against the fixed
    /// map. Incoming claims must already be bound to the proven ancestry.
    pub fn verify_carry(
        self,
        c: &CompiledState<'_>,
        incoming: Option<&AccumulatedMapClaim>,
        fold: &MapFoldProof,
    ) -> Result<AccumulatedMapClaim, String> {
        let outgoing = self.fixed_map_equation(c)?.verify_fold(incoming, fold)?;
        outgoing.discharge(c)?;
        Ok(outgoing)
    }

    pub fn discharge(self, c: &CompiledState<'_>) -> Result<(), String> {
        if self.identity != c.source_identity() || self.binding != c.source_binding() {
            return Err("linear map identity".into());
        }
        let expected = expected_coefficient(
            c,
            &self.field,
            &self.bits,
            self.native.as_ref(),
            &self.public,
            &self.auxiliary,
            &self.recipe,
            &self.field_point,
            &self.bit_point,
            self.combine,
        );
        if expected != self.value {
            return Err("linear map evaluation".into());
        }
        Ok(())
    }
}

/// Verify every zerocheck, linear sumcheck and typed PCS opening. The returned
/// obligation retains the exact fixed-map equation for the terminal decider.
pub fn verify_algebra_and_opening(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    proof: &Proof,
) -> Result<MapObligation, String> {
    let channel = bind(c, root, public, aux)?;
    verify_in_channel(c, root, public, aux, &[], proof, channel)
}

/// The callback verifies the sidecar in the post-commit channel and returns
/// exactly the source obligations that its checks produced.
pub fn verify_with_post_commit(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    proof: &Proof,
    sidecar: impl FnOnce(&mut FsLaneChallenger) -> Result<Vec<C1QuirkyDirectClaim>, String>,
) -> Result<MapObligation, String> {
    verify_with_post_commit_openings(c, root, public, proof, |channel| {
        let rows = sidecar(channel)?;
        Ok(PostCommitClaims {
            rows,
            views: Vec::new(),
        })
    })
}

pub fn verify_with_post_commit_openings(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    proof: &Proof,
    sidecar: impl FnOnce(&mut FsLaneChallenger) -> Result<PostCommitClaims, String>,
) -> Result<MapObligation, String> {
    let mut channel = joint_channel(c, root, public)?;
    let claims = sidecar(&mut channel)?;
    validate_observations(c, root, public, &claims.rows)?;
    bind_joint_claims(c, &claims.rows, &mut channel);
    verify_in_channel(c, root, public, &claims.rows, &claims.views, proof, channel)
}

fn verify_in_channel(
    c: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    extra_views: &[Claim],
    proof: &Proof,
    mut channel: FsLaneChallenger,
) -> Result<MapObligation, String> {
    channel.observe_label(b"field-domain");
    let field = field_c1::verify(
        c.layout.field_constraint_log,
        &proof.field_zero,
        &mut channel,
    )
    .map_err(|e| format!("{e:?}"))?;
    channel.observe_label(b"bit-domain");
    let bits = field_c1::verify(c.layout.bit_constraint_log, &proof.bit_zero, &mut channel)
        .map_err(|e| format!("{e:?}"))?;
    let native = match (c.native_products.is_empty(), &proof.native_zero) {
        (true, None) => None,
        (false, Some(proof)) => {
            channel.observe_label(b"native-domain");
            Some(
                field_c1::verify(c.layout.native_constraint_log, proof, &mut channel)
                    .map_err(|e| format!("{e:?}"))?,
            )
        }
        _ => return Err("native domain shape".into()),
    };
    let recipe = recipe(&field, &bits, native.as_ref(), public, aux, &mut channel);
    if proof.partial_targets[0] + proof.partial_targets[1] != recipe.target {
        return Err("split target".into());
    }
    channel.observe_f256_slice(&proof.partial_targets);
    let field_point = verify_dot(
        c.layout.field_virtual_log,
        proof.partial_targets[0],
        &proof.field_linear,
        &mut channel,
    )?;
    let bit_point = verify_dot(
        c.layout.bit_source_log,
        proof.partial_targets[1],
        &proof.bit_linear,
        &mut channel,
    )?;
    let combine = channel.sample_f256();
    let value = proof.field_linear.final_coefficient + combine * proof.bit_linear.final_coefficient;
    let template = field_template(c, field_point.clone(), proof.field_linear.final_source);
    let mut claims = typed_c1::bind_prefix(&template, c.layout.field_prefix, &proof.field_parts)
        .map_err(|e| format!("{e:?}"))?;
    claims.push(bit_template(
        c,
        bit_point.clone(),
        proof.bit_linear.final_source,
    ));
    claims.extend_from_slice(extra_views);
    typed_c1::verify(root, &claims, &proof.opening, &mut channel).map_err(|e| format!("{e:?}"))?;
    Ok(MapObligation {
        identity: c.source_identity(),
        binding: c.source_binding(),
        field,
        bits,
        native,
        public: public.to_vec(),
        auxiliary: aux.to_vec(),
        recipe,
        field_point,
        bit_point,
        combine,
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_circuit::{ExtExpr, FieldR1csBuilder, LinExpr};
    use crate::pcs;

    #[test]
    fn joint_opening_binds_the_raw_bits_of_an_authenticated_field_view() {
        let mut builder = FieldR1csBuilder::new();
        for i in 0..192 {
            let value = builder.alloc_f128(F128::new(i + 33, i + 72));
            let bit = builder.alloc_bool(i % 2 == 0);
            builder.mul(&LinExpr::from_wire(value), &LinExpr::from_wire(bit));
        }
        let (matrix, witness) = builder.build();
        let compiled = CompiledState::new(&matrix).unwrap();
        let source = compiled.pack(&witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&compiled));
        let view = |channel: &mut FsLaneChallenger| Claim {
            start: 0,
            packed_log: 3,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: channel.sample_f256_vec(10),
                value: F256::ZERO,
            },
        };
        let build_claims = |channel: &mut FsLaneChallenger| {
            let mut claim = view(channel);
            claim.evaluation.value = typed_c1::evaluate(&source, &claim).unwrap();
            Ok((
                claim.evaluation.value,
                PostCommitClaims {
                    rows: Vec::new(),
                    views: vec![claim],
                },
            ))
        };
        let (packet, claimed) =
            prove_with_post_commit_openings(&compiled, &source, &root, &data, &[], build_claims)
                .unwrap();
        let (fused, fused_value, fold, outgoing) = prove_with_post_commit_openings_and_carry(
            &compiled,
            &source,
            &root,
            &data,
            &[],
            None,
            build_claims,
        )
        .unwrap();
        assert_eq!(
            bincode::serialize(&fused).unwrap(),
            bincode::serialize(&packet).unwrap()
        );
        assert_eq!(claimed, fused_value);
        let verify = |value| {
            verify_with_post_commit_openings(&compiled, &root, &[], &packet, |channel| {
                let mut claim = view(channel);
                claim.evaluation.value = value;
                Ok(PostCommitClaims {
                    rows: Vec::new(),
                    views: vec![claim],
                })
            })
        };
        verify(claimed).unwrap().discharge(&compiled).unwrap();
        assert_eq!(
            verify(claimed)
                .unwrap()
                .verify_carry(&compiled, None, &fold)
                .unwrap(),
            outgoing
        );
        let mut substituted = fold;
        substituted.map_evaluation += F256::ONE;
        assert!(
            verify(claimed)
                .unwrap()
                .verify_carry(&compiled, None, &substituted)
                .is_err()
        );
        assert!(verify(claimed + F256::ONE).is_err());
        assert!(
            verify_with_post_commit(&compiled, &root, &[], &packet, |_channel| Ok(Vec::new()))
                .is_err()
        );
    }

    #[test]
    fn grouped_auxiliary_coefficients_match_full_domain() {
        let mut builder = FieldR1csBuilder::new();
        for i in 0..95 {
            let x = builder.alloc_f128(F128::new(i + 11, 29));
            let bit = builder.alloc_bool(i % 3 == 0);
            let result = builder.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
            builder.materialize(&LinExpr::from_wire(result).scale(F128::new(5, 9)));
        }
        let (matrix, _) = builder.build();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let mut channel = FsLaneChallenger::new_c1(b"grouped auxiliary coefficients");
        let claims: Vec<_> = [(0, 0), (0, 0), (0, 1), (2, 0)]
            .into_iter()
            .map(|(k_skip, selector)| C1QuirkyDirectClaim {
                k_skip,
                z_skip: channel.sample_f256(),
                x_rest: (0..matrix.m - k_skip)
                    .map(|i| match (i + selector) % 4 {
                        0 => F256::ZERO,
                        1 => F256::ONE,
                        _ => channel.sample_f256(),
                    })
                    .collect(),
                value: F256::ZERO,
            })
            .collect();
        let weights = channel.sample_f256_vec(claims.len());
        let blank = || Coefficients {
            fields: vec![F256::ZERO; 1 << compiled.layout.field_virtual_log],
            bits: vec![F256::ZERO; 1 << compiled.layout.bit_source_log],
            target: F256::ZERO,
        };
        let mut expected = blank();
        for (claim, &weight) in claims.iter().zip(&weights) {
            let low = lagrange_weights(claim.k_skip, claim.z_skip, 0);
            for (index, high) in build_eq_table(&claim.x_rest).into_iter().enumerate() {
                let start = index << claim.k_skip;
                if start >= compiled.layout.original_rows {
                    break;
                }
                for (j, &l) in low.iter().enumerate() {
                    expected.add(&compiled, start + j, weight * high * l);
                }
            }
        }
        let mut actual = blank();
        each_auxiliary_weight(&compiled, &claims, &weights, |wire, weight| {
            actual.add(&compiled, wire, weight);
        });
        assert_eq!(actual.fields, expected.fields);
        assert_eq!(actual.bits, expected.bits);
    }

    #[test]
    fn expanded_and_digest_source_bindings_verify_only_their_own_proofs() {
        let mut b = FieldR1csBuilder::new();
        let mut public = Vec::new();
        for i in 0..80 {
            let x = b.alloc_f128(F128::new(i + 11, 29));
            let bit = b.alloc_bool(i % 3 == 0);
            let p = b.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
            public.push((p.0 as usize, b.values()[p.0 as usize]));
        }
        let (matrix, witness) = b.build();
        let digest = CompiledState::with_copy_aliases(&matrix).unwrap();
        let expanded = CompiledState::with_copy_aliases(&matrix)
            .unwrap()
            .with_source_binding(super::super::SourceBinding::Expanded);
        let source = digest.pack(&witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&digest));
        let d = prove_after_commit(&digest, &source, &root, &data, &public, &[]).unwrap();
        let e = prove_after_commit(&expanded, &source, &root, &data, &public, &[]).unwrap();
        verify(&digest, &root, &public, &[], &d).unwrap();
        verify(&expanded, &root, &public, &[], &e).unwrap();
        let obligation = verify_algebra_and_opening(&digest, &root, &public, &[], &d).unwrap();
        assert_eq!(obligation.source_identity(), digest.source_identity());
        obligation.discharge(&digest).unwrap();
        let obligation = verify_algebra_and_opening(&digest, &root, &public, &[], &d).unwrap();
        assert!(obligation.discharge(&expanded).is_err());
        assert!(verify(&digest, &root, &public, &[], &e).is_err());
        assert!(verify(&expanded, &root, &public, &[], &d).is_err());
    }

    #[test]
    fn joint_post_commit_transcript_binds_the_sidecar_before_opening() {
        let mut builder = FieldR1csBuilder::new();
        let x = builder.alloc_f128(F128::new(0x71, 0x19));
        let bit = builder.alloc_bool(true);
        builder.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
        let (matrix, witness) = builder.build();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let source = compiled.pack(&witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&compiled));
        let claim = C1QuirkyDirectClaim {
            k_skip: 0,
            z_skip: F256::ZERO,
            x_rest: (0..matrix.m)
                .map(|bit| F256::from_base(F128::new(u64::from((x.0 >> bit) & 1), 0)))
                .collect(),
            value: F256::from_base(witness[x.0 as usize]),
        };
        let public = [(x.0 as usize, witness[x.0 as usize])];
        let (proof, seal) =
            prove_with_post_commit(&compiled, &source, &root, &data, &public, |ch| {
                ch.observe_bytes(b"checked test sidecar");
                Ok((ch.sample_f256(), vec![claim.clone()]))
            })
            .unwrap();
        verify_with_post_commit(&compiled, &root, &public, &proof, |ch| {
            ch.observe_bytes(b"checked test sidecar");
            assert_eq!(ch.sample_f256(), seal);
            Ok(vec![claim.clone()])
        })
        .unwrap()
        .discharge(&compiled)
        .unwrap();
        assert!(
            verify_with_post_commit(&compiled, &root, &public, &proof, |ch| {
                ch.observe_bytes(b"altered test sidecar");
                ch.sample_f256();
                Ok(vec![claim.clone()])
            })
            .is_err()
        );
        let changed = [(x.0 as usize, public[0].1 + F128::ONE)];
        assert!(
            verify_with_post_commit(&compiled, &root, &changed, &proof, |ch| {
                ch.observe_bytes(b"checked test sidecar");
                ch.sample_f256();
                Ok(vec![claim.clone()])
            })
            .is_err()
        );
        assert!(verify(&compiled, &root, &public, &[claim], &proof).is_err());
    }

    #[test]
    fn frozen_map_evaluation_matches_dense_coefficient_tables() {
        let mut builder = FieldR1csBuilder::new();
        let mut public = Vec::new();
        for i in 0..95 {
            let x = builder.alloc_f128(F128::new(i + 7, 19));
            let y = builder.alloc_f128(F128::new(i + 31, 47));
            let bit = builder.alloc_bool(i % 3 == 0);
            let scaled = builder.materialize(&LinExpr::from_wire(x).scale(F128::new(5, 9)));
            let _ = builder.mul(&LinExpr::from_wire(scaled), &LinExpr::from_wire(bit));
            let product = builder.mul_f256(
                &ExtExpr::new(LinExpr::from_wire(x), LinExpr::from_wire(y)),
                &ExtExpr::new(LinExpr::from_wire(y), LinExpr::from_wire(x)),
            );
            let (lo, hi) = builder.materialize_f256(&product);
            for wire in [lo, hi] {
                public.push((wire.0 as usize, builder.values()[wire.0 as usize]));
            }
        }
        let triples = builder.extension_product_rows().to_vec();
        let (matrix, _) = builder.build();
        for native in [false, true] {
            let c = if native {
                CompiledState::with_native_products(&matrix, &[], &triples, &[])
            } else {
                CompiledState::with_copy_aliases(&matrix)
            }
            .unwrap();
            for seed in [b"frozen-map-1".as_slice(), b"frozen-map-2"] {
                let mut channel = FsLaneChallenger::new_c1(seed);
                let mut claim = |log: usize| C1ZerocheckClaim {
                    z: channel.sample_f256(),
                    mlv_challenges: channel.sample_f256_vec(log - 6),
                    r_rest: channel.sample_f256_vec(log - 6),
                    a_eval: channel.sample_f256(),
                    b_eval: channel.sample_f256(),
                    c_eval: channel.sample_f256(),
                };
                let field = claim(c.layout.field_constraint_log);
                let bits = claim(c.layout.bit_constraint_log);
                let native =
                    (!c.native_products.is_empty()).then(|| claim(c.layout.native_constraint_log));
                let wire = public[7].0;
                let aux = [C1QuirkyDirectClaim {
                    k_skip: 0,
                    z_skip: F256::ZERO,
                    x_rest: (0..matrix.m)
                        .map(|i| {
                            if wire >> i & 1 == 0 {
                                F256::ZERO
                            } else {
                                F256::ONE
                            }
                        })
                        .collect(),
                    value: F256::from_base(public[7].1),
                }];
                let recipe = recipe(&field, &bits, native.as_ref(), &public, &aux, &mut channel);
                let dense =
                    coefficients(&c, &field, &bits, native.as_ref(), &public, &aux, &recipe);
                let field_point = channel.sample_f256_vec(c.layout.field_virtual_log);
                let bit_point = channel.sample_f256_vec(c.layout.bit_source_log);
                let combine = channel.sample_f256();
                let dot = |values: &[F256], point: &[F256]| {
                    values
                        .iter()
                        .zip(build_eq_table(point))
                        .fold(F256::ZERO, |sum, (&a, b)| sum + a * b)
                };
                let expected =
                    dot(&dense.fields, &field_point) + combine * dot(&dense.bits, &bit_point);
                assert_eq!(
                    expected_coefficient(
                        &c,
                        &field,
                        &bits,
                        native.as_ref(),
                        &public,
                        &aux,
                        &recipe,
                        &field_point,
                        &bit_point,
                        combine
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn split_linear_proof_binds_copies_public_values_and_original_source_claims() {
        for aliases in [false, true] {
            let mut b = FieldR1csBuilder::new();
            let mut public = Vec::new();
            for i in 0..100 {
                for _ in 0..7 {
                    b.alloc_zero_padding();
                }
                let value = F128::new(17 + i, 9);
                let x = b.alloc_f128(value);
                let bit = b.alloc_bool(i % 3 == 0);
                let product = b.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
                b.pin_f128(
                    &LinExpr::from_wire(product),
                    if i % 3 == 0 { value } else { F128::ZERO },
                );
                let tag = F128::new(19, 23);
                let y = b.materialize(&LinExpr::from_wire(x).scale(tag));
                if i % 17 == 0 {
                    public.push((y.0 as usize, value * tag))
                }
            }
            let padding = b.zero_padding_ranges().to_vec();
            let (matrix, witness) = b.build();
            let c = if aliases {
                CompiledState::with_zero_padding(&matrix, &padding)
            } else {
                CompiledState::new(&matrix)
            }
            .unwrap();
            let source = c.pack(&witness).unwrap();
            let (root, data) = pcs::commit(&source, &proof::params(&c));
            let mut ch = FsLaneChallenger::new_c1(b"split-source-test");
            let point = ch.sample_f256_vec(matrix.m);
            let value = build_eq_table(&point)
                .iter()
                .zip(&witness)
                .fold(F256::ZERO, |s, (&w, &v)| s + w.scale_base(v));
            let aux = vec![C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: point,
                value,
            }];
            let proof = prove_after_commit(&c, &source, &root, &data, &public, &aux).unwrap();
            verify(&c, &root, &public, &aux, &proof).unwrap();
            let pending = verify_algebra_and_opening(&c, &root, &public, &aux, &proof).unwrap();
            let fixed = pending.fixed_map_equation(&c).unwrap();
            let origin = fixed.prove_fold(&c, None).unwrap();
            let carry = fixed.verify_fold(None, &origin).unwrap();
            let continued = fixed.prove_fold(&c, Some(&carry)).unwrap();
            fixed
                .verify_fold(Some(&carry), &continued)
                .unwrap()
                .discharge(&c)
                .unwrap();
            let (same_proof, reused, outgoing) = prove_after_commit_with_carry(
                &c,
                &source,
                &root,
                &data,
                &public,
                &aux,
                Some(&carry),
            )
            .unwrap();
            assert_eq!(
                bincode::serialize(&same_proof).unwrap(),
                bincode::serialize(&proof).unwrap()
            );
            assert_eq!(reused, continued);
            outgoing.discharge(&c).unwrap();
            let mut wrong = aux.clone();
            wrong[0].value += F256::ONE;
            let forged = prove_after_commit(&c, &source, &root, &data, &public, &wrong).unwrap();
            assert!(verify(&c, &root, &public, &wrong, &forged).is_err());
            let mut wrong = public.clone();
            wrong[0].1 += F128::ONE;
            let forged = prove_after_commit(&c, &source, &root, &data, &wrong, &aux).unwrap();
            assert!(verify(&c, &root, &wrong, &aux, &forged).is_err());
            let mut wrong = proof.clone();
            wrong.partial_targets[0] += F256::ONE;
            assert!(verify(&c, &root, &public, &aux, &wrong).is_err());
            let mut wrong = proof.clone();
            wrong.field_linear.rounds[0][0] += F256::ONE;
            assert!(verify(&c, &root, &public, &aux, &wrong).is_err());
            let mut wrong = proof.clone();
            wrong.bit_linear.final_source += F256::ONE;
            assert!(verify(&c, &root, &public, &aux, &wrong).is_err());
            let mut wrong = proof.clone();
            wrong.field_zero.final_c_eval += F256::ONE;
            assert!(verify(&c, &root, &public, &aux, &wrong).is_err());
            let mut wrong = proof.clone();
            wrong.bit_linear.rounds.pop();
            assert!(verify(&c, &root, &public, &aux, &wrong).is_err());
            let zero = vec![F128::ZERO; source.len()];
            let (zero_root, zero_data) = pcs::commit(&zero, &proof::params(&c));
            let forged =
                prove_after_commit(&c, &zero, &zero_root, &zero_data, &public, &aux).unwrap();
            assert!(verify(&c, &zero_root, &public, &aux, &forged).is_err());
        }
    }
}
