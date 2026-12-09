//! Native extension products over a fixed field/bit source.
//!
//! A Karatsuba triple (v0, v1, vsum) is observable through the two outputs
//! (v0 + tau*v1, v0 + vsum). A product is contracted only when every matrix
//! operand factors through those outputs and no protected source view exposes
//! an internal coordinate. The native product equation replaces its three rows.

use super::*;
use crate::field::F256;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, Serialize)]
pub(super) struct Product {
    pub rows: [u32; 3],
    pub output: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        field_circuit::{ExtExpr, FieldR1csBuilder, LinExpr},
        pcs,
    };

    fn fixture(
        seed: u64,
        expose: bool,
    ) -> (FieldR1cs, Vec<F128>, Vec<[u32; 3]>, Vec<(usize, F128)>) {
        let mut b = FieldR1csBuilder::new();
        let mut public = Vec::new();
        for i in 0..24 {
            let a = [
                b.alloc_f128(F128::new(seed + 17 + i, 9)),
                b.alloc_f128(F128::new(93, seed + i)),
            ];
            let d = [
                b.alloc_f128(F128::new(56, seed + i)),
                b.alloc_f128(F128::new(seed + i, 31)),
            ];
            let e = |w: [crate::field_circuit::Wire; 2]| {
                ExtExpr::new(LinExpr::from_wire(w[0]), LinExpr::from_wire(w[1]))
            };
            let product = b.mul_f256(&e(a), &e(d));
            if expose && i == 0 {
                let row = b.extension_product_rows()[0][1];
                let p = b.mul(
                    &LinExpr::from_wire(crate::field_circuit::Wire(row)),
                    &LinExpr::from_wire(a[0]),
                );
                let _ = b.materialize(&LinExpr::from_wire(p));
            }
            let (lo, hi) = b.materialize_f256(&product);
            public.extend([lo, hi].map(|wire| (wire.0 as usize, b.values()[wire.0 as usize])));
        }
        let triples = b.extension_product_rows().to_vec();
        let (matrix, witness) = b.build();
        (matrix, witness, triples, public)
    }

    #[test]
    fn native_projection_preserves_original_witness_and_rejects_changed_outputs() {
        let (matrix, witness, triples, _) = fixture(7, false);
        let base = CompiledState::with_copy_aliases(&matrix).unwrap();
        let native = CompiledState::with_native_products(&matrix, &[], &triples, &[]).unwrap();
        assert_eq!(native.native_products.len(), 24);
        assert_eq!(base.layout.field_cells - native.layout.field_cells, 24);
        assert_eq!(
            base.layout.field_constraints - native.layout.field_constraints,
            72
        );
        let source = native.pack(&witness).unwrap();
        assert!(matrix.satisfies(&witness));
        assert!(native.satisfies(&source));
        assert_eq!(native.unpack(&source).unwrap(), witness);
        for &row in &triples[0] {
            let mut corrupted = witness.clone();
            corrupted[row as usize] += F128::ONE;
            assert!(matches!(native.pack(&corrupted), Err(Error::Alias { .. })));
        }
        let mut changed = source.clone();
        changed[native.native_products[3].output] += F128::ONE;
        assert!(!native.satisfies(&changed));
        let (other, values, metadata, _) = fixture(171, false);
        assert_eq!(matrix.statement_digest(), other.statement_digest());
        let c = CompiledState::with_native_products(&other, &[], &metadata, &[]).unwrap();
        assert_eq!(native.source_header, c.source_header);
        assert_eq!(c.unpack(&c.pack(&values).unwrap()).unwrap(), values);
    }

    #[test]
    fn leading_field_view_keeps_native_pairs_and_changes_the_authenticated_map() {
        let (matrix, witness, triples, _) = fixture(19, false);
        let compiled = CompiledState::with_native_products(&matrix, &[], &triples, &[]).unwrap();
        let identity = compiled.source_identity();
        let first = triples[1][0] as usize - 4;
        let arranged = compiled.with_leading_field_view(first, 4).unwrap();
        assert_ne!(arranged.source_identity(), identity);
        let source = arranged.pack(&witness).unwrap();
        assert_eq!(&source[..4], &witness[first..first + 4]);
        assert_eq!(arranged.unpack(&source).unwrap(), witness);
        assert!(arranged.satisfies(&source));
        let mut bad = source;
        bad[arranged.native_products[0].output] += F128::ONE;
        assert!(!arranged.satisfies(&bad));
        let rejected = CompiledState::with_native_products(&matrix, &[], &triples, &[])
            .unwrap()
            .with_leading_field_view(triples[0][0] as usize, 1);
        assert!(matches!(rejected, Err(Error::Shape)));
    }

    #[test]
    fn exposed_or_protected_internal_coordinates_keep_original_rows() {
        let (matrix, witness, triples, _) = fixture(7, true);
        let native = CompiledState::with_native_products(&matrix, &[], &triples, &[]).unwrap();
        assert_eq!(native.native_products.len(), 23);
        assert!(native.satisfies(&native.pack(&witness).unwrap()));
        let protected = [(triples[1][0], triples[1][2] + 1)];
        let native =
            CompiledState::with_native_products(&matrix, &[], &triples, &protected).unwrap();
        assert_eq!(native.native_products.len(), 22);
        assert!(native.satisfies(&native.pack(&witness).unwrap()));
        let mut bad = triples.clone();
        bad[2][1] += 1;
        assert!(CompiledState::with_native_products(&matrix, &[], &bad, &[]).is_err());
    }

    #[test]
    fn auxiliary_support_matches_exhaustive_native_coordinate_checks() {
        let (matrix, _, triples, _) = fixture(7, false);
        let c = CompiledState::with_native_products(&matrix, &[], &triples, &[]).unwrap();
        let q = F256::new(F128::new(17, 9), F128::new(31, 77));
        for mut pattern in 0..512usize {
            let point: Vec<_> = (0..matrix.m)
                .map(|_| {
                    let v = match pattern % 3 {
                        0 => F256::ZERO,
                        1 => F256::ONE,
                        _ => q,
                    };
                    pattern /= 3;
                    v
                })
                .collect();
            let expected = (0..matrix.useful_rows).any(|wire| {
                c.native_affected(wire)
                    && point.iter().enumerate().all(|(i, &v)| {
                        (v != F256::ZERO && v != F256::ONE)
                            || (wire >> i & 1 == usize::from(v == F256::ONE))
                    })
            });
            let claim = crate::pcs::C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: point,
                value: F256::ZERO,
            };
            assert_eq!(split::auxiliary_touches_native(&c, &claim), expected);
        }
    }

    #[test]
    fn native_domain_shares_one_opening_with_public_values_and_source_views() {
        let (matrix, witness, triples, public) = fixture(7, false);
        #[allow(unused_mut)]
        let mut profiles = vec![crate::pcs::PcsProfile::FixedCapacity];
        #[cfg(feature = "research-binary-hash")]
        profiles.push(crate::pcs::PcsProfile::BinaryHash);
        for (profile, padded) in profiles
            .into_iter()
            .flat_map(|profile| [(profile, false), (profile, true)])
        {
            let mut c = CompiledState::with_native_products(&matrix, &[], &triples, &[])
                .unwrap()
                .with_pcs_profile(profile)
                .unwrap();
            if padded {
                let identity = c.source_identity();
                let ranges = public
                    .iter()
                    .map(|&(wire, _)| (wire as u32, wire as u32 + 1))
                    .collect::<Vec<_>>();
                c = c
                    .with_native_map_rows(64)
                    .unwrap()
                    .with_original_map_ranges(&ranges)
                    .unwrap();
                assert_ne!(c.source_identity(), identity);
                assert_eq!(c.layout.native_products, 24);
            }
            let source = c.pack(&witness).unwrap();
            let (root, data) = pcs::commit(&source, &proof::params(&c));
            let wire = public[0].0;
            let aux = [crate::pcs::C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: (0..matrix.m)
                    .map(|i| {
                        if wire >> i & 1 == 1 {
                            F256::ONE
                        } else {
                            F256::ZERO
                        }
                    })
                    .collect(),
                value: F256::from_base(witness[wire]),
            }];
            let proof =
                split::prove_after_commit(&c, &source, &root, &data, &public, &aux).unwrap();
            split::verify(&c, &root, &public, &aux, &proof).unwrap();
            let pending =
                split::verify_algebra_and_opening(&c, &root, &public, &aux, &proof).unwrap();
            let equation = pending.fixed_map_equation(&c).unwrap();
            let genesis_fold = equation.prove_fold(&c, None).unwrap();
            let initial = equation.verify_fold(None, &genesis_fold).unwrap();
            initial.discharge(&c).unwrap();
            let next_fold = equation.prove_fold(&c, Some(&initial)).unwrap();
            let next = equation.verify_fold(Some(&initial), &next_fold).unwrap();
            next.discharge(&c).unwrap();
            let lane = next.public_lane();
            assert_eq!(
                split::AccumulatedMapClaim::from_public_lane(&c, &lane).unwrap(),
                next
            );
            let layout = split::MapLayout::new(c.layout());
            let encoded = next_fold.encode(&layout).unwrap();
            assert_eq!(
                split::MapFoldProof::decode(&encoded, &layout).unwrap(),
                next_fold
            );
            assert!(split::MapFoldProof::decode(&encoded[..encoded.len() - 1], &layout).is_err());
            assert!(equation.verify_fold(None, &next_fold).is_err());
            assert!(equation.verify_fold(Some(&next), &next_fold).is_err());
            assert_eq!(proof.opening.basefold.queries.len(), 133);
            let mut wrong = public.clone();
            wrong[0].1 += F128::ONE;
            assert!(split::verify(&c, &root, &wrong, &aux, &proof).is_err());
            let mut changed = proof.clone();
            changed.native_zero.as_mut().unwrap().final_a_eval += F256::ONE;
            assert!(split::verify(&c, &root, &public, &aux, &changed).is_err());
            changed = proof.clone();
            changed.native_zero = None;
            assert!(split::verify(&c, &root, &public, &aux, &changed).is_err());
            let internal = triples[0][0] as usize;
            let mut unsafe_view = aux.clone();
            unsafe_view[0].x_rest = (0..matrix.m)
                .map(|i| {
                    if internal >> i & 1 == 1 {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                })
                .collect();
            unsafe_view[0].value = F256::from_base(witness[internal]);
            assert!(
                split::prove_after_commit(&c, &source, &root, &data, &public, &unsafe_view)
                    .is_err()
            );
        }
    }
}

fn same_sum(matrix: &SparseFieldMatrix, rows: [u32; 3]) -> bool {
    let mut sum = std::collections::BTreeMap::<u32, F128>::new();
    for row in rows {
        for (wire, value) in matrix.row(row as usize) {
            *sum.entry(wire).or_insert(F128::ZERO) += value;
        }
    }
    sum.values().all(|&value| value == F128::ZERO)
}

impl<'a> CompiledState<'a> {
    /// `triples`, `zeros` and `protected` are metadata of the frozen bank.
    /// They must be derived from its builder and authenticated with that bank.
    pub fn with_native_products(
        matrix: &'a FieldR1cs,
        zeros: &[(u32, u32)],
        triples: &[[u32; 3]],
        protected: &[(u32, u32)],
    ) -> Result<Self, Error> {
        let mut c = SourceCompilerPlan::new(matrix)?
            .with_constant_zero_closure()
            .compile_zero_ranges(zeros)?;
        let eligible: Vec<_> = triples
            .par_iter()
            .enumerate()
            .map(|(i, &rows)| {
                let [first, second, third] = rows;
                let previous = if i == 0 { 0 } else { triples[i - 1][2] };
                if first <= previous
                    || u64::from(second) != u64::from(first) + 1
                    || u64::from(third) != u64::from(first) + 2
                    || third as usize >= matrix.useful_rows
                    || !same_sum(&matrix.a_0, rows)
                    || !same_sum(&matrix.b_0, rows)
                    || rows.iter().any(|&row| {
                        matrix
                            .a_0
                            .row(row as usize)
                            .chain(matrix.b_0.row(row as usize))
                            .any(|(wire, _)| wire >= first)
                    })
                {
                    return None;
                }
                Some(rows.iter().all(|&row| {
                    let index = c.indexes[row as usize];
                    c.scale(row as usize) == F128::ONE
                        && index & BIT == 0
                        && c.field_wires[index as usize] == row
                        && c.field_rows.binary_search(&row).is_ok()
                }))
            })
            .collect();
        let mut selected = Vec::new();
        for (&rows, eligible) in triples.iter().zip(eligible) {
            if eligible.ok_or(Error::Shape)? {
                selected.push(rows);
            }
        }
        let mut at = vec![0u32; c.field_wires.len()];
        for (i, rows) in selected.iter().enumerate() {
            for (j, &wire) in rows.iter().enumerate() {
                at[c.indexes[wire as usize] as usize] = (3 * i + j + 1) as u32;
            }
        }
        let rejected: Vec<_> = (0..selected.len())
            .map(|_| AtomicBool::new(false))
            .collect();
        // Every row checks its own use of a candidate product. All workers
        // only set rejection flags; the final selection keeps builder order.
        (0..matrix.useful_rows).into_par_iter().for_each_init(
            Vec::<(usize, [F128; 3])>::new,
            |groups, row| {
                for side in [&matrix.a_0, &matrix.b_0] {
                    groups.clear();
                    for (wire, coefficient) in side.row(row) {
                        let wire = wire as usize;
                        let Some(&index) = c.indexes.get(wire) else {
                            continue;
                        };
                        if index & BIT != 0 || coefficient == F128::ZERO {
                            continue;
                        }
                        let encoded = at[index as usize];
                        if encoded == 0 {
                            continue;
                        }
                        let (op, limb) = ((encoded as usize - 1) / 3, (encoded as usize - 1) % 3);
                        let value = multiply_scale(coefficient, c.scale(wire));
                        if let Some((_, values)) = groups.iter_mut().find(|(id, _)| *id == op) {
                            values[limb] += value;
                        } else {
                            let mut values = [F128::ZERO; 3];
                            values[limb] = value;
                            groups.push((op, values));
                        }
                    }
                    for &(op, [a, b, d]) in groups.iter() {
                        if b != F256::EXTENSION_TAU * (a + d) {
                            rejected[op].store(true, Ordering::Relaxed);
                        }
                    }
                }
            },
        );
        for &(start, end) in protected {
            if start > end || end as usize > matrix.useful_rows {
                return Err(Error::Shape);
            }
            for wire in start as usize..end as usize {
                let index = c.indexes[wire];
                if index & BIT != 0 || c.scale(wire) == F128::ZERO {
                    continue;
                }
                let encoded = at[index as usize];
                if encoded != 0 {
                    rejected[(encoded as usize - 1) / 3].store(true, Ordering::Relaxed);
                }
            }
        }
        for (i, bad) in rejected.iter().enumerate() {
            if bad.load(Ordering::Relaxed) {
                for &wire in &selected[i] {
                    at[c.indexes[wire as usize] as usize] = 0;
                }
            }
        }
        let mut remap = vec![0u32; c.field_wires.len()];
        let mut fields = Vec::with_capacity(c.field_wires.len());
        for (index, &wire) in c.field_wires.iter().enumerate() {
            let encoded = at[index];
            if encoded != 0 && (encoded - 1) % 3 == 1 {
                continue;
            }
            remap[index] = fields.len() as u32;
            fields.push(wire);
        }
        if fields.len() >= LOCATION as usize {
            return Err(Error::Shape);
        }
        for index in &mut c.indexes {
            if *index & BIT != 0 {
                continue;
            }
            let old = *index as usize;
            let encoded = at[old];
            *index = if encoded == 0 {
                remap[old]
            } else {
                match (encoded - 1) % 3 {
                    0 => remap[old],
                    1 => MIDDLE | remap[old - 1],
                    2 => PAIR | remap[old - 2],
                    _ => unreachable!(),
                }
            };
        }
        let mut removed = vec![false; matrix.useful_rows];
        for (rows, bad) in selected.into_iter().zip(rejected) {
            if bad.into_inner() {
                continue;
            }
            let output = c.indexes[rows[0] as usize] as usize;
            if fields[output] != rows[0] || fields[output + 1] != rows[2] {
                return Err(Error::Shape);
            }
            for &row in &rows {
                removed[row as usize] = true;
            }
            c.native_products.push(Product { rows, output });
        }
        c.field_rows.retain(|&row| !removed[row as usize]);
        c.field_wires = fields;
        c.native_source_flags = vec![0; c.field_wires.len().div_ceil(64)];
        for product in &c.native_products {
            c.native_source_flags[product.output / 64] |= 1u64 << (product.output % 64);
        }
        let mut at = 1;
        while at < c.layout.original_rows {
            if !c.native_affected(at) {
                at += 1;
                continue;
            }
            let start = at;
            while at < c.layout.original_rows && c.native_affected(at) {
                at += 1;
            }
            c.native_affected_ranges.push((start as u32, at as u32));
        }
        c.layout.field_cells = c.field_wires.len();
        c.layout.field_prefix = c.field_wires.len().div_ceil(128) * 128;
        c.layout.field_virtual_log = domain_log(c.field_wires.len());
        let bit_cells = 1usize << (c.layout.bit_source_log - 7);
        c.layout.bit_start = c.layout.field_prefix.div_ceil(bit_cells) * bit_cells;
        c.layout.physical_log = domain_log(c.layout.bit_start + bit_cells);
        c.layout.field_constraints = c.field_rows.len();
        c.layout.field_constraint_log = domain_log(c.field_rows.len());
        c.layout.native_products = c.native_products.len();
        c.layout.native_constraint_log = domain_log(c.native_products.len());
        let mut header = c.layout.clone();
        header.zero_padding_ranges.clear();
        c.source_header =
            bincode::serialize(&(header, &c.native_products)).map_err(|_| Error::Shape)?;
        Ok(c)
    }

    pub(super) fn each_source_term(&self, wire: usize, mut add: impl FnMut(u32, F128)) {
        let Some(&index) = self.indexes.get(wire) else {
            return;
        };
        let scalar = self.scale(wire);
        if scalar == F128::ZERO {
            return;
        }
        match index & !LOCATION {
            MIDDLE => {}
            PAIR => {
                add(index & LOCATION, scalar);
                add((index & LOCATION) + 1, scalar);
            }
            _ => add(index, scalar),
        }
    }

    pub(super) fn native_affected(&self, wire: usize) -> bool {
        let Some(&index) = self.indexes.get(wire) else {
            return false;
        };
        if self.scale(wire) == F128::ZERO {
            return false;
        }
        index & PAIR != 0
            || (index & BIT == 0
                && self
                    .native_source_flags
                    .get(index as usize / 64)
                    .is_some_and(|word| word >> (index % 64) & 1 != 0))
    }

    pub(super) fn native_range_affected(&self, start: usize, end: usize) -> bool {
        let next = self
            .native_affected_ranges
            .partition_point(|&(_, b)| b as usize <= start);
        self.native_affected_ranges
            .get(next)
            .is_some_and(|&(a, _)| (a as usize) < end)
    }

    pub(super) fn native_values(&self, source: &[F128], product: &Product) -> [F256; 3] {
        let evaluate = |matrix: &SparseFieldMatrix, row: u32| {
            matrix.row(row as usize).fold(F128::ZERO, |sum, (wire, c)| {
                sum + multiply_scale(c, self.value(source, wire as usize))
            })
        };
        let [lo, hi, _] = product.rows;
        [
            F256::new(
                evaluate(&self.matrix.a_0, lo),
                evaluate(&self.matrix.a_0, hi),
            ),
            F256::new(
                evaluate(&self.matrix.b_0, lo),
                evaluate(&self.matrix.b_0, hi),
            ),
            F256::new(source[product.output], source[product.output + 1]),
        ]
    }

    pub(super) fn native_columns(&self, source: &[F128]) -> [Vec<F256>; 3] {
        let values: Vec<_> = self
            .native_products
            .par_iter()
            .map(|p| self.native_values(source, p))
            .collect();
        std::array::from_fn(|i| {
            let mut column: Vec<_> = values.iter().map(|v| v[i]).collect();
            column.resize(1usize << self.layout.native_constraint_log, F256::ZERO);
            column
        })
    }

    fn restored_alias_root(&self, wire: usize) -> Option<usize> {
        let index = self.indexes[wire];
        let root = match index & !LOCATION {
            MIDDLE => self.field_wires[(index & LOCATION) as usize] + 1,
            PAIR => self.field_wires[(index & LOCATION) as usize + 1],
            0 => self.field_wires[index as usize],
            _ => return None,
        } as usize;
        (root != wire).then_some(root)
    }

    fn restored_product(&self, row: usize, witness: &[F128]) -> F128 {
        let evaluate = |matrix: &SparseFieldMatrix| {
            matrix.row(row).fold(F128::ZERO, |sum, (col, coefficient)| {
                sum + multiply_scale(coefficient, witness[col as usize])
            })
        };
        evaluate(&self.matrix.a_0) * evaluate(&self.matrix.b_0)
    }

    /// Validate the reconstruction equations without allocating another witness.
    /// The compiler orders each product operand and alias root before its output.
    /// Thus all equations together imply equality with the topological unpack.
    pub(super) fn check_native_roundtrip(
        &self,
        source: &[F128],
        witness: &[F128],
    ) -> Result<(), Error> {
        const CHUNK: usize = 4096;
        witness[..self.layout.original_rows]
            .par_chunks(CHUNK)
            .enumerate()
            .try_for_each(|(chunk, values)| {
                let start = chunk * CHUNK;
                let first = self
                    .native_products
                    .partition_point(|p| (p.rows[2] as usize) < start);
                let mut products = self.native_products[first..].iter().peekable();
                for (offset, &value) in values.iter().enumerate() {
                    let wire = start + offset;
                    let restored = if let Some(product) =
                        products.peek().filter(|p| p.rows[0] as usize <= wire)
                    {
                        if wire == product.rows[2] as usize {
                            products.next();
                        }
                        self.restored_product(wire, witness)
                    } else if let Some(root) = self.restored_alias_root(wire) {
                        debug_assert!(root < wire);
                        multiply_scale(self.scale(wire), witness[root])
                    } else {
                        self.value(source, wire)
                    };
                    if value != restored {
                        return Err(Error::Alias { wire });
                    }
                }
                Ok(())
            })
    }

    pub(super) fn restore_native(&self, witness: &mut [F128]) {
        let mut op = 0;
        let mut wire = 1;
        while wire < self.layout.original_rows {
            if let Some(product) = self
                .native_products
                .get(op)
                .filter(|p| p.rows[0] as usize == wire)
            {
                for row in product.rows {
                    witness[row as usize] = self.restored_product(row as usize, witness);
                }
                op += 1;
                wire += 3;
                continue;
            }
            if let Some(root) = self.restored_alias_root(wire) {
                debug_assert!(root < wire);
                witness[wire] = multiply_scale(self.scale(wire), witness[root]);
            }
            wire += 1;
        }
    }
}
