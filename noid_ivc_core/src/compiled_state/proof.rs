//! C1 proofs for the compiled field and Boolean constraint domains.
//! One commitment and one typed opening bind both domains and their public IO.

use super::{BIT, CompiledState};
use crate::{
    challenger::{Challenger, FsLaneChallenger},
    field::{F128, F256},
    lincheck::{
        LincheckCircuit,
        c1::{self, C1LincheckClaim, C1LincheckProof, C1QuirkyPoint},
    },
    pcs::{
        self, C1QuirkyDirectClaim, Commitment, PcsParams, ProverData,
        typed_c1::{self, Claim, Kind},
    },
    zerocheck::field_c1::{
        self, C1ZerocheckClaim, C1ZerocheckProof, build_eq_table, lagrange_weights,
    },
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub field_zero: C1ZerocheckProof,
    pub field_linear: C1LincheckProof,
    pub bit_zero: C1ZerocheckProof,
    pub bit_linear: C1LincheckProof,
    pub field_parts: Vec<F256>,
    pub field_bit_value: F256,
    pub opening: typed_c1::Opening,
}

#[derive(Clone, Copy)]
enum Domain {
    Field,
    Bits,
}

struct RowWeights {
    low: Vec<F256>,
    high: Vec<F256>,
}
impl RowWeights {
    fn new(z: F256, rest: &[F256]) -> Self {
        Self {
            low: lagrange_weights(6, z, 0),
            high: build_eq_table(rest),
        }
    }
    fn at(&self, row: usize) -> F256 {
        self.low[row % 64] * self.high[row / 64]
    }
}

struct Linear<'a, 'b> {
    compiled: &'a CompiledState<'b>,
    domain: Domain,
    c_weights: RowWeights,
    rho: F256,
    public_terms: Vec<(usize, F256)>,
    auxiliary: &'a [C1QuirkyDirectClaim],
    auxiliary_scales: Vec<F256>,
}
impl Linear<'_, '_> {
    fn source_log(&self) -> usize {
        match self.domain {
            Domain::Field => {
                1 + self
                    .compiled
                    .layout
                    .field_virtual_log
                    .max(self.compiled.layout.bit_source_log)
            }
            Domain::Bits => self.compiled.layout.bit_source_log,
        }
    }
    fn row_log(&self) -> usize {
        match self.domain {
            Domain::Field => self.compiled.layout.field_constraint_log,
            Domain::Bits => self.compiled.layout.bit_constraint_log,
        }
    }
    fn rows(&self) -> &[u32] {
        match self.domain {
            Domain::Field => &self.compiled.field_rows,
            Domain::Bits => &self.compiled.bit_rows,
        }
    }
    fn column(&self, wire: usize) -> Option<usize> {
        let &index = self.compiled.indexes.get(wire)?;
        Some(if index & BIT == 0 {
            assert!(matches!(self.domain, Domain::Field));
            index as usize
        } else {
            (index ^ BIT) as usize
                + if matches!(self.domain, Domain::Field) {
                    1usize << (self.source_log() - 1)
                } else {
                    0
                }
        })
    }
    fn add(&self, comb: &mut [F256], wire: usize, value: F256) {
        if let Some(col) = self.column(wire) {
            let scale = self.compiled.scale(wire);
            if scale == F128::ONE {
                comb[col] += value;
            } else if scale != F128::ZERO {
                comb[col] += value.scale_base(scale);
            }
        }
    }
    fn fold_rows(&self, alpha: F256, weight: impl Fn(usize) -> F256) -> Vec<F256> {
        let mut comb = vec![F256::ZERO; 1usize << self.source_log()];
        for (row, &old) in self.rows().iter().enumerate() {
            let w = weight(row);
            let wa = alpha * w;
            for (col, c) in self.compiled.matrix.a_0.row(old as usize) {
                self.add(
                    &mut comb,
                    col as usize,
                    if c == F128::ONE { wa } else { wa.scale_base(c) },
                );
            }
            for (col, c) in self.compiled.matrix.b_0.row(old as usize) {
                self.add(
                    &mut comb,
                    col as usize,
                    if c == F128::ONE { w } else { w.scale_base(c) },
                );
            }
            self.add(&mut comb, old as usize, self.rho * self.c_weights.at(row));
        }
        for &(wire, weight) in &self.public_terms {
            self.add(&mut comb, wire, weight);
        }
        for (claim, &scale) in self.auxiliary.iter().zip(&self.auxiliary_scales) {
            let low = lagrange_weights(claim.k_skip, claim.z_skip, 0);
            let mut fixed = 0usize;
            let mut masks = Vec::new();
            let mut free = Vec::new();
            for (i, &q) in claim.x_rest.iter().enumerate() {
                if q == F256::ONE {
                    fixed |= 1usize << i;
                } else if q != F256::ZERO {
                    masks.push(1usize << i);
                    free.push(q);
                }
            }
            let high = build_eq_table(&free);
            for (i, &weight) in high.iter().enumerate() {
                let mut rest = fixed;
                for (j, &mask) in masks.iter().enumerate() {
                    if i >> j & 1 != 0 {
                        rest |= mask;
                    }
                }
                let base = rest << claim.k_skip;
                if base >= self.compiled.layout.original_rows {
                    continue;
                }
                let weight = scale * weight;
                for (j, &l) in low.iter().enumerate() {
                    self.add(&mut comb, base + j, weight * l);
                }
            }
        }
        comb
    }
}
impl LincheckCircuit for Linear<'_, '_> {
    fn n_cols(&self) -> usize {
        1usize << self.source_log()
    }
    fn const_pin_col(&self) -> Option<usize> {
        Some(match self.domain {
            Domain::Bits => 0,
            Domain::Field => 1usize << (self.source_log() - 1),
        })
    }
    fn fold_alpha_batched(&self, _: F128, _: &[F128]) -> Vec<F128> {
        panic!("compiled State uses the C1 linear protocol")
    }
    fn fold_alpha_batched_c1(&self, alpha: F256, eq: &[F256]) -> Vec<F256> {
        self.fold_rows(alpha, |r| eq[r])
    }
    fn fold_alpha_batched_quirky_c1(
        &self,
        alpha: F256,
        z: F256,
        rest: &[F256],
        skip: usize,
    ) -> Vec<F256> {
        assert_eq!(skip, 6);
        assert_eq!(rest.len(), self.source_log() - 6);
        assert!(rest[self.row_log() - 6..].iter().all(|q| *q == F256::ZERO));
        let weights = RowWeights::new(z, &rest[..self.row_log() - 6]);
        self.fold_rows(alpha, |r| weights.at(r))
    }
}

pub fn params(compiled: &CompiledState<'_>) -> PcsParams {
    let log = compiled.layout.physical_log;
    let p = PcsParams {
        m: log + 7,
        log_inv_rate: 2,
        log_batch_size: 5.min(log.saturating_sub(6)),
        profile: compiled.pcs_profile,
    };
    assert_eq!(pcs::default_fri_queries(p.log_dim(), p.log_inv_rate), 133);
    p
}

pub(super) fn validate_observations(
    compiled: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<(), String> {
    let p = params(compiled);
    if bincode::serialize(&p).unwrap() != bincode::serialize(&root.params).unwrap()
        || public.len() > 4096
        || aux.len() > 4096
    {
        return Err("shape".into());
    }
    for &(wire, value) in public {
        if wire >= compiled.layout.original_rows {
            return Err("public wire".into());
        }
        if compiled.indexes[wire] & BIT != 0 && value != F128::ZERO && value != compiled.scale(wire)
        {
            return Err("public bit".into());
        }
    }
    for claim in aux {
        if claim.k_skip > 7 || claim.x_rest.len() + claim.k_skip != compiled.layout.original_log {
            return Err("auxiliary shape".into());
        }
    }
    Ok(())
}

pub(super) fn bind(
    compiled: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<FsLaneChallenger, String> {
    validate_observations(compiled, root, public, aux)?;
    let mut c = FsLaneChallenger::new_c1(b"compiled-state-c1-v2");
    crate::proof::bind_statement_field_parts_c1(&mut c, &compiled.matrix.statement_digest(), root);
    compiled.bind_source(&mut c);
    c.observe_bytes(&bincode::serialize(public).unwrap());
    observe_auxiliary(&mut c, aux);
    Ok(c)
}

pub(super) fn observe_auxiliary(c: &mut FsLaneChallenger, aux: &[C1QuirkyDirectClaim]) {
    c.observe_f128(F128::new(aux.len() as u64, 0));
    for claim in aux {
        c.observe_f128(F128::new(claim.k_skip as u64, 0));
        c.observe_f256(claim.z_skip);
        c.observe_f256_slice(&claim.x_rest);
        c.observe_f256(claim.value);
    }
}

fn linear<'a, 'b>(
    compiled: &'a CompiledState<'b>,
    domain: Domain,
    zc: &C1ZerocheckClaim,
    public: &[(usize, F128)],
    aux: &'a [C1QuirkyDirectClaim],
    channel: &mut FsLaneChallenger,
) -> (Linear<'a, 'b>, F256) {
    let rho = channel.sample_f256();
    let mut value = zc.b_eval + rho * zc.c_eval;
    let mut public_terms = Vec::new();
    let mut auxiliary_scales = Vec::new();
    if !public.is_empty() {
        let log = public.len().next_power_of_two().ilog2() as usize;
        let point = channel.sample_f256_vec(log);
        let scale = channel.sample_f256();
        for ((&wire, v), weight) in public
            .iter()
            .map(|(wire, v)| (wire, *v))
            .zip(build_eq_table(&point))
        {
            let w = scale * weight;
            public_terms.push((wire, w));
            value += w.scale_base(v);
        }
    }
    for claim in aux {
        let scale = channel.sample_f256();
        auxiliary_scales.push(scale);
        value += scale * claim.value;
    }
    (
        Linear {
            compiled,
            domain,
            c_weights: RowWeights::new(zc.z, &zc.r_rest),
            rho,
            public_terms,
            auxiliary: aux,
            auxiliary_scales,
        },
        value,
    )
}
fn point(linear: &Linear<'_, '_>, zc: &C1ZerocheckClaim) -> C1QuirkyPoint {
    let mut rest = zc.mlv_challenges.clone();
    rest.resize(linear.source_log() - 6, F256::ZERO);
    C1QuirkyPoint {
        z_skip: zc.z,
        x_inner_rest: rest,
        x_outer: Vec::new(),
    }
}
fn virtual_source(compiled: &CompiledState<'_>, source: &[F128]) -> Vec<F128> {
    let half = 1usize
        << compiled
            .layout
            .field_virtual_log
            .max(compiled.layout.bit_source_log);
    let mut values = vec![F128::ZERO; 2 * half];
    values[..compiled.layout.field_prefix].copy_from_slice(&source[..compiled.layout.field_prefix]);
    let count = 1usize << compiled.layout.bit_source_log;
    values[half..half + count]
        .par_iter_mut()
        .enumerate()
        .for_each(|(bit, v)| {
            let word = source[compiled.layout.bit_start + bit / 128];
            let raw = if bit % 128 < 64 {
                word.lo >> (bit % 64)
            } else {
                word.hi >> (bit % 64)
            };
            *v = if raw & 1 == 0 { F128::ZERO } else { F128::ONE };
        });
    values
}
fn source_templates(compiled: &CompiledState<'_>, lc: &C1LincheckClaim) -> (Claim, Claim, F256) {
    let max = compiled
        .layout
        .field_virtual_log
        .max(compiled.layout.bit_source_log);
    let selector = lc.r_inner_rest[max - 6];
    let field = Claim {
        start: 0,
        packed_log: max,
        kind: Kind::Field,
        evaluation: C1QuirkyDirectClaim {
            k_skip: 6,
            z_skip: lc.r_inner_skip,
            x_rest: lc.r_inner_rest[..max - 6].to_vec(),
            value: F256::ZERO,
        },
    };
    let mut bit = Claim {
        start: compiled.layout.bit_start,
        packed_log: compiled.layout.bit_source_log - 7,
        kind: Kind::Bits,
        evaluation: field.evaluation.clone(),
    };
    bit.evaluation
        .x_rest
        .truncate(compiled.layout.bit_source_log - 6);
    // A smaller Boolean bank has a canonical zero extension inside its half.
    let high = lc.r_inner_rest[compiled.layout.bit_source_log - 6..max - 6]
        .iter()
        .fold(F256::ONE, |p, &x| p * (F256::ONE + x));
    (field, bit, selector * high)
}
fn bit_claim(compiled: &CompiledState<'_>, lc: &C1LincheckClaim) -> Claim {
    Claim {
        start: compiled.layout.bit_start,
        packed_log: compiled.layout.bit_source_log - 7,
        kind: Kind::Bits,
        evaluation: C1QuirkyDirectClaim {
            k_skip: 6,
            z_skip: lc.r_inner_skip,
            x_rest: lc.r_inner_rest.clone(),
            value: lc.w,
        },
    }
}
fn field_views(
    compiled: &CompiledState<'_>,
    lc: &C1LincheckClaim,
    parts: &[F256],
    bit_value: F256,
) -> Result<Vec<Claim>, String> {
    let (mut field, mut bit, bit_weight) = source_templates(compiled, lc);
    let layout = typed_c1::prefix_layout(&field, compiled.layout.field_prefix)
        .map_err(|e| format!("{e:?}"))?;
    if layout.len() != parts.len() {
        return Err("field prefix shape".into());
    }
    let field_value = layout
        .iter()
        .zip(parts)
        .fold(F256::ZERO, |sum, ((_, w), &v)| sum + *w * v);
    let selector = *lc.r_inner_rest.last().ok_or("source selector")?;
    if (F256::ONE + selector) * field_value + bit_weight * bit_value != lc.w {
        return Err("typed source reconstruction".into());
    }
    field.evaluation.value = field_value;
    bit.evaluation.value = bit_value;
    let mut claims = typed_c1::bind_prefix(&field, compiled.layout.field_prefix, parts)
        .map_err(|e| format!("{e:?}"))?;
    claims.push(bit);
    Ok(claims)
}

/// Prove after a shared commitment and auxiliary-verifier transcript are fixed.
/// Auxiliary claims name evaluations of the original, uncompressed witness.
pub fn prove_after_commit(
    compiled: &CompiledState<'_>,
    source: &[F128],
    root: &Commitment,
    data: &ProverData,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
) -> Result<Proof, String> {
    if !compiled.native_products.is_empty() {
        return Err("native products require split backend".into());
    }
    if source.len() != 1usize << compiled.layout.physical_log {
        return Err("source shape".into());
    }
    let mut c = bind(compiled, root, public, aux)?;
    c.observe_label(b"field-domain");
    let columns = compiled.field_columns(source);
    let (field_zero, zc) = field_c1::prove(
        &columns[0],
        &columns[1],
        &columns[2],
        compiled.layout.field_constraint_log,
        &mut c,
    );
    drop(columns);
    let (field_relation, _) = linear(compiled, Domain::Field, &zc, public, aux, &mut c);
    let p = point(&field_relation, &zc);
    let log = field_relation.source_log();
    let values = virtual_source(compiled, source);
    let (field_linear, field_claim) = c1::prove_field(
        &values,
        log,
        log,
        6,
        1usize << log,
        &field_relation,
        &p,
        &mut c,
    );
    drop(values);
    drop(field_relation);
    c.observe_label(b"bit-domain");
    let [a, b, outputs] = compiled.bit_columns(source);
    let (bit_zero, zc) =
        field_c1::bitpack::prove_owned(a, b, &outputs, compiled.layout.bit_constraint_log, &mut c);
    drop(outputs);
    let (bit_relation, _) = linear(compiled, Domain::Bits, &zc, &[], &[], &mut c);
    let p = point(&bit_relation, &zc);
    let log = bit_relation.source_log();
    let bits =
        &source[compiled.layout.bit_start..compiled.layout.bit_start + (1usize << (log - 7))];
    let (bit_linear, bit_linear_claim) =
        c1::prove_bits(bits, log, log, 6, 1usize << log, &bit_relation, &p, &mut c);
    drop(bit_relation);
    let (field, bit, _) = source_templates(compiled, &field_claim);
    let parts = typed_c1::prefix_layout(&field, compiled.layout.field_prefix)
        .map_err(|e| format!("{e:?}"))?
        .iter()
        .map(|(p, _)| typed_c1::evaluate(source, p).map_err(|e| format!("{e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let field_bit_value = typed_c1::evaluate(source, &bit).map_err(|e| format!("{e:?}"))?;
    let mut claims = field_views(compiled, &field_claim, &parts, field_bit_value)?;
    claims.push(bit_claim(compiled, &bit_linear_claim));
    let opening =
        typed_c1::open(source, data, root, &claims, &mut c).map_err(|e| format!("{e:?}"))?;
    Ok(Proof {
        field_zero,
        field_linear,
        bit_zero,
        bit_linear,
        field_parts: parts,
        field_bit_value,
        opening,
    })
}

pub fn verify(
    compiled: &CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    aux: &[C1QuirkyDirectClaim],
    proof: &Proof,
) -> Result<(), String> {
    if !compiled.native_products.is_empty() {
        return Err("native products require split backend".into());
    }
    let mut c = bind(compiled, root, public, aux)?;
    c.observe_label(b"field-domain");
    let zc = field_c1::verify(
        compiled.layout.field_constraint_log,
        &proof.field_zero,
        &mut c,
    )
    .map_err(|e| format!("{e:?}"))?;
    let (relation, b) = linear(compiled, Domain::Field, &zc, public, aux, &mut c);
    let p = point(&relation, &zc);
    let log = relation.source_log();
    let field = c1::verify(
        log,
        log,
        6,
        &relation,
        &p,
        zc.a_eval,
        b,
        &proof.field_linear,
        &mut c,
    )
    .map_err(|e| format!("{e:?}"))?;
    drop(relation);
    c.observe_label(b"bit-domain");
    let zc = field_c1::verify(compiled.layout.bit_constraint_log, &proof.bit_zero, &mut c)
        .map_err(|e| format!("{e:?}"))?;
    let (relation, b) = linear(compiled, Domain::Bits, &zc, &[], &[], &mut c);
    let p = point(&relation, &zc);
    let log = relation.source_log();
    let bits = c1::verify(
        log,
        log,
        6,
        &relation,
        &p,
        zc.a_eval,
        b,
        &proof.bit_linear,
        &mut c,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut claims = field_views(compiled, &field, &proof.field_parts, proof.field_bit_value)?;
    claims.push(bit_claim(compiled, &bits));
    typed_c1::verify(root, &claims, &proof.opening, &mut c).map_err(|e| format!("{e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_circuit::{FieldR1csBuilder, LinExpr};

    fn fixture(kind: usize) -> (crate::field_r1cs::FieldR1cs, Vec<F128>, Vec<(usize, F128)>) {
        let mut b = FieldR1csBuilder::new();
        let mut public = Vec::new();
        for i in 0..80 {
            let input = b.alloc_bool(i % 3 == 0);
            let other = b.alloc_bool(i % 7 == 0);
            let mut value =
                LinExpr::from_wire(b.mul(&LinExpr::from_wire(input), &LinExpr::from_wire(other)));
            if kind != 0 {
                let x = F128::new((i * 17 + 3) as u64, 9);
                let field = b.alloc_f128(x);
                value = LinExpr::from_wire(b.mul(&value, &LinExpr::from_wire(field)));
                if i % 11 == 0 {
                    public.push((field.0 as usize, x));
                }
                if kind == 2 {
                    let tag = F128::new(19, 23);
                    let alias = b.materialize(&LinExpr::from_wire(field).scale(tag));
                    b.pin_f128(&LinExpr::from_wire(alias), x * tag);
                    let constant = b.materialize(&LinExpr::constant(tag));
                    public.push((constant.0 as usize, tag));
                }
            }
            if i % 13 == 0 {
                let v = value.eval(b.values());
                b.pin_f128(&value, v);
            }
        }
        let (matrix, witness) = b.build();
        (matrix, witness, public)
    }

    #[test]
    fn field_and_boolean_domains_share_one_commitment_and_opening() {
        for kind in [0, 1, 2] {
            let (matrix, witness, public) = fixture(kind);
            let compiled = if kind == 2 {
                CompiledState::with_copy_aliases(&matrix)
            } else {
                CompiledState::new(&matrix)
            }
            .unwrap();
            let source = compiled.pack(&witness).unwrap();
            let (root, data) = pcs::commit(&source, &params(&compiled));
            let mut channel = FsLaneChallenger::new_c1(b"compiled-source-claim-test");
            let point = channel.sample_f256_vec(matrix.m);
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
            let proof =
                prove_after_commit(&compiled, &source, &root, &data, &public, &aux).unwrap();
            verify(&compiled, &root, &public, &aux, &proof).unwrap();
            let mut changed = proof.clone();
            changed.field_zero.final_c_eval += F256::ONE;
            assert!(verify(&compiled, &root, &public, &aux, &changed).is_err());
            let mut changed = proof.clone();
            changed.bit_zero.final_c_eval += F256::ONE;
            assert!(verify(&compiled, &root, &public, &aux, &changed).is_err());
            let mut changed = proof.clone();
            changed.field_bit_value += F256::ONE;
            assert!(verify(&compiled, &root, &public, &aux, &changed).is_err());
            let mut changed = proof.clone();
            if let Some(v) = changed.field_parts.first_mut() {
                *v += F256::ONE;
            } else {
                changed.field_parts.push(F256::ONE);
            }
            assert!(verify(&compiled, &root, &public, &aux, &changed).is_err());
            let mut changed = aux.clone();
            changed[0].value += F256::ONE;
            let forged =
                prove_after_commit(&compiled, &source, &root, &data, &public, &changed).unwrap();
            assert!(verify(&compiled, &root, &public, &changed, &forged).is_err());
            if !public.is_empty() {
                let mut changed = public.clone();
                changed[0].1 += F128::ONE;
                let forged =
                    prove_after_commit(&compiled, &source, &root, &data, &changed, &aux).unwrap();
                assert!(verify(&compiled, &root, &changed, &aux, &forged).is_err());
            }
        }
    }
}
