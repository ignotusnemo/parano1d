// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

//! Exact unsigned arithmetic over proven little-endian bit expressions.

use super::super::public_arithmetic::{PackedInputValueTrace, U64Trace};
use super::super::{flat_const, mul, pin_zero, FieldR1csBuilder, LinExpr, F128};
use noid_ivc_core::field_circuit::Wire;

fn packed_bit_basis() -> &'static [F128; 128] {
    static BASIS: std::sync::OnceLock<[F128; 128]> = std::sync::OnceLock::new();
    BASIS.get_or_init(|| std::array::from_fn(|bit| flat_const(1u128 << bit)))
}

fn pack_wires(wires: &[Wire]) -> LinExpr {
    debug_assert!(wires.windows(2).all(|pair| pair[0].0 < pair[1].0));
    LinExpr {
        terms: wires
            .iter()
            .zip(packed_bit_basis())
            .map(|(wire, &coefficient)| (wire.0, coefficient))
            .collect(),
        constant: F128::ZERO,
    }
}

/// Exact unsigned bits, retaining compile-time literals as constant expressions.
pub fn bits(b: &mut FieldR1csBuilder, expr: &LinExpr, n_bits: usize) -> Vec<LinExpr> {
    assert!(n_bits <= 128);
    if !expr.is_const() {
        return range_check_bits(b, expr, n_bits)
            .into_iter()
            .map(LinExpr::from_wire)
            .collect();
    }
    let c = expr.constant;
    let value =
        noid_core::hardware::flat_to_tower_u128(u128::from(c.lo) | (u128::from(c.hi) << 64));
    if n_bits < 128 && value >> n_bits != 0 {
        pin_zero(b, &LinExpr::constant(F128::ONE));
    }
    (0..n_bits)
        .map(|i| {
            LinExpr::constant(if (value >> i) & 1 == 0 {
                F128::ZERO
            } else {
                F128::ONE
            })
        })
        .collect()
}

/// Reuse Boolean coordinates while binding each reconstruction in its owning scope.
pub fn range_check_bits(b: &mut FieldR1csBuilder, expr: &LinExpr, n_bits: usize) -> Vec<Wire> {
    let bits = b.alloc_tower_bits_cached(expr, n_bits);
    pin_zero(b, &pack_wires(&bits).add(expr));
    bits
}
/// Recover both unsigned halves from one exact packed decomposition.
pub fn split_packed_input_value(
    b: &mut FieldR1csBuilder,
    packed: &LinExpr,
) -> PackedInputValueTrace {
    let bits = range_check_bits(b, packed, 128);
    let mut half = |offset: usize| {
        let bits: [Wire; 64] = std::array::from_fn(|i| bits[offset + i]);
        let value = LinExpr::from_wire(b.materialize(&pack_wires(&bits)));
        U64Trace { value, bits }
    };
    PackedInputValueTrace {
        amount: half(0),
        creation_id: half(64),
    }
}

pub fn pack(bits: &[LinExpr]) -> LinExpr {
    assert!(bits.len() <= 128);
    let mut terms = Vec::with_capacity(bits.iter().map(|bit| bit.terms.len()).sum());
    let mut constant = F128::ZERO;
    for (bit, &basis) in bits.iter().zip(packed_bit_basis()) {
        if bit.constant != F128::ZERO {
            constant += if bit.constant == F128::ONE {
                basis
            } else {
                bit.constant * basis
            };
        }
        terms.extend(bit.terms.iter().map(|&(wire, coefficient)| {
            (
                wire,
                if coefficient == F128::ONE {
                    basis
                } else {
                    coefficient * basis
                },
            )
        }));
    }
    terms.sort_unstable_by_key(|&(wire, _)| wire);
    terms.dedup_by(|current, previous| {
        if current.0 == previous.0 {
            previous.1 += current.1;
            true
        } else {
            false
        }
    });
    terms.retain(|&(_, coefficient)| coefficient != F128::ZERO);
    LinExpr { terms, constant }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack_reference(bits: &[LinExpr]) -> LinExpr {
        bits.iter()
            .enumerate()
            .fold(LinExpr::zero(), |sum, (index, bit)| {
                sum.add(&bit.scale(flat_const(1u128 << index)))
            })
    }

    #[test]
    fn packed_bits_preserve_canonical_affine_terms() {
        let wires: Vec<_> = (1..=128).map(Wire).collect();
        let expressions: Vec<_> = wires.iter().copied().map(LinExpr::from_wire).collect();
        assert_eq!(pack_wires(&wires), pack_reference(&expressions));
        assert_eq!(pack(&expressions), pack_reference(&expressions));
        assert_eq!(pack(&[]), LinExpr::zero());

        let canceled = LinExpr::from_wire(Wire(17));
        let first = canceled.scale(flat_const(2)).add_const(F128::ONE);
        let second = canceled.add(&LinExpr::from_wire(Wire(3)));
        let mut mixed = vec![first, second];
        mixed.extend((2..128).map(|index| {
            LinExpr::from_wire(Wire((129 - index) as u32))
                .scale(flat_const(index as u128 + 1))
                .add_const(flat_const(index as u128))
        }));
        assert_eq!(pack(&mixed), pack_reference(&mixed));
        assert_eq!(pack(&mixed[..2]), pack_reference(&mixed[..2]));
        assert!(!pack(&mixed[..2]).terms.iter().any(|&(wire, _)| wire == 17));
    }

    #[cfg(feature = "research-typed-state")]
    #[test]
    fn zero_schoolbook_run_rebases_the_original_trace() {
        for (left, right) in [(16, 16), (12, 23)] {
            let prepare = || {
                let mut builder = FieldR1csBuilder::new_witness_only();
                builder.enable_fused_boolean_pins();
                builder.enable_reused_linear_rows();
                builder.alloc_f128(F128::ONE);
                let inputs = (0..left + right)
                    .map(|index| {
                        let value = index % 2 == 0;
                        let wire = LinExpr::from_wire(builder.alloc_bool(value));
                        wire.add_const(if index < left && value {
                            F128::ONE
                        } else {
                            F128::ZERO
                        })
                    })
                    .collect::<Vec<_>>();
                (builder, inputs)
            };
            let (mut reference, reference_inputs) = prepare();
            let (mut replay, replay_inputs) = prepare();
            for _ in 0..2 {
                let expected = schoolbook_rows(
                    &mut reference,
                    &reference_inputs[..left],
                    &reference_inputs[left..],
                );
                let reproduced = replay_zero_schoolbook(
                    &mut replay,
                    &replay_inputs[..left],
                    &replay_inputs[left..],
                )
                .unwrap();
                assert_eq!(expected, reproduced);
            }
            assert_eq!(reference.values(), replay.values());
            assert_eq!(
                reference.canonical_zero_ranges(),
                replay.canonical_zero_ranges()
            );
            assert_eq!(
                reference.product_alias_observation(),
                replay.product_alias_observation(),
            );
        }
    }
}

pub fn extend(bits: &[LinExpr], width: usize) -> Vec<LinExpr> {
    assert!(bits.len() <= width);
    let mut result = bits.to_vec();
    result.resize(width, LinExpr::zero());
    result
}

pub fn shifted(bits: &[LinExpr], shift: usize, width: usize) -> Vec<LinExpr> {
    assert!(shift + bits.len() <= width);
    let mut result = vec![LinExpr::zero(); width];
    result[shift..shift + bits.len()].clone_from_slice(bits);
    result
}

fn majority(b: &mut FieldR1csBuilder, a: &LinExpr, c: &LinExpr, carry: &LinExpr) -> LinExpr {
    let (x, y, z) = if a.terms.len() <= c.terms.len() && a.terms.len() <= carry.terms.len() {
        (c, carry, a)
    } else if c.terms.len() <= carry.terms.len() {
        (a, carry, c)
    } else {
        (a, c, carry)
    };
    b.witness_majority(x, y, z, F128::ZERO)
        .unwrap_or_else(|| mul(b, &x.add(z), &y.add(z)).add(z))
}

/// Inputs are boolean expressions; the full-adder identities preserve that
/// property in both output bits and carries. The final carry is zero.
pub fn checked_add(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> Vec<LinExpr> {
    assert_eq!(a.len(), c.len());
    assert!(!a.is_empty());
    let mut carry = LinExpr::zero();
    let mut result = Vec::with_capacity(a.len());
    for (ai, ci) in a.iter().zip(c) {
        result.push(ai.add(ci).add(&carry));
        carry = majority(b, ai, ci, &carry);
    }
    pin_zero(b, &carry);
    result
}

/// Exact subtraction with final borrow zero. Boolean inputs are required.
pub fn checked_subtract(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> Vec<LinExpr> {
    assert_eq!(a.len(), c.len());
    assert!(!a.is_empty());
    let mut borrow = LinExpr::zero();
    let mut result = Vec::with_capacity(a.len());
    for (ai, ci) in a.iter().zip(c) {
        result.push(ai.add(ci).add(&borrow));
        borrow = majority(b, &ai.add_const(F128::ONE), ci, &borrow);
    }
    pin_zero(b, &borrow);
    result
}

/// Strict unsigned comparison; output is a boolean expression.
pub fn less_than(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> LinExpr {
    assert_eq!(a.len(), c.len());
    assert!(!a.is_empty());
    let mut less = LinExpr::zero();
    for (ai, ci) in a.iter().zip(c) {
        less = b
            .witness_majority(ai, &less, ci, F128::ONE)
            .unwrap_or_else(|| mul(b, &ai.add(ci).add_const(F128::ONE), &less.add(ci)).add(ci));
    }
    less
}

fn static_zero(x: &LinExpr) -> bool {
    x.is_const() && x.constant == F128::ZERO
}

fn schoolbook(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> Vec<LinExpr> {
    #[cfg(feature = "research-typed-state")]
    if let Some(output) = replay_zero_schoolbook(b, a, c) {
        return output;
    }
    schoolbook_rows(b, a, c)
}

#[cfg(feature = "research-typed-state")]
fn replay_zero_schoolbook(
    b: &mut FieldR1csBuilder,
    a: &[LinExpr],
    c: &[LinExpr],
) -> Option<Vec<LinExpr>> {
    use noid_ivc_core::field_circuit::ZeroWitnessRun;
    use std::sync::OnceLock;

    const MIN_WIDTH: usize = 8;
    const MAX_WIDTH: usize = 32;
    const WIDTHS: usize = MAX_WIDTH - MIN_WIDTH + 1;
    type Plan = Option<(ZeroWitnessRun, Vec<LinExpr>)>;
    static PLANS: [OnceLock<Plan>; WIDTHS * WIDTHS] = [const { OnceLock::new() }; WIDTHS * WIDTHS];
    if !(MIN_WIDTH..=MAX_WIDTH).contains(&a.len())
        || !(MIN_WIDTH..=MAX_WIDTH).contains(&c.len())
        || !b.can_append_zero_witness_run()
    {
        return None;
    }
    // Every partial product allocates a fresh wire when both inputs are
    // nonconstant. With a zero operand all those wire values are zero.
    if a.iter().chain(c).any(LinExpr::is_const)
        || !(a.iter().all(|bit| bit.eval(b.values()) == F128::ZERO)
            || c.iter().all(|bit| bit.eval(b.values()) == F128::ZERO))
        || !super::super::PIN_GATES.with(|gates| gates.borrow().is_empty())
    {
        return None;
    }
    let plan = (a.len() - MIN_WIDTH) * WIDTHS + c.len() - MIN_WIDTH;
    let (run, output) = PLANS[plan]
        .get_or_init(|| {
            let mut template = FieldR1csBuilder::new_witness_only();
            template.enable_fused_boolean_pins();
            template.enable_reused_linear_rows();
            let inputs = (0..a.len() + c.len())
                .map(|_| LinExpr::from_wire(template.alloc_bool(false)))
                .collect::<Vec<_>>();
            let start = template.num_wires();
            let mut output = schoolbook_rows(&mut template, &inputs[..a.len()], &inputs[a.len()..]);
            let run = start..template.num_wires();
            for bit in &mut output {
                for (wire, _) in &mut bit.terms {
                    if !run.contains(&(*wire as usize)) {
                        return None;
                    }
                    *wire -= start as u32;
                }
            }
            Some((template.capture_zero_witness_run(start)?, output))
        })
        .as_ref()?;
    let start = b.append_zero_witness_run(run)?;
    Some(
        output
            .iter()
            .cloned()
            .map(|mut bit| {
                for (wire, _) in &mut bit.terms {
                    *wire += start;
                }
                bit
            })
            .collect(),
    )
}

fn schoolbook_rows(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> Vec<LinExpr> {
    let width = a.len() + c.len();
    let mut columns = vec![Vec::<LinExpr>::new(); width + 1];
    for (i, ai) in a.iter().enumerate() {
        for (j, ci) in c.iter().enumerate() {
            columns[i + j].push(mul(b, ai, ci));
        }
    }
    let mut output = Vec::with_capacity(width);
    for i in 0..width {
        while columns[i].len() > 2 {
            let z = columns[i].pop().unwrap();
            let y = columns[i].pop().unwrap();
            let mut x = columns[i].pop().unwrap();
            let carry = majority(b, &x, &y, &z);
            x.add_assign(&y);
            x.add_assign(&z);
            columns[i].push(x);
            columns[i + 1].push(carry);
        }
        let bit = match columns[i].as_slice() {
            [] => LinExpr::zero(),
            [one] => one.clone(),
            [x, y] => {
                let result = x.add(y);
                let carry = mul(b, x, y);
                columns[i + 1].push(carry);
                result
            }
            _ => unreachable!(),
        };
        output.push(bit);
    }
    for extra in &columns[width] {
        pin_zero(b, extra);
    }
    output
}

fn sparse(b: &mut FieldR1csBuilder, bits: Vec<LinExpr>) -> Vec<LinExpr> {
    bits.into_iter()
        .map(|bit| {
            if bit.terms.len() <= 1 {
                bit
            } else {
                LinExpr::from_wire(b.materialize(&bit))
            }
        })
        .collect()
}

/// The checked subtraction fixes the half order. Equal halves give zero
/// for either selector, and every resulting bit remains boolean.
fn absolute_difference(
    b: &mut FieldR1csBuilder,
    a: &[LinExpr],
    c: &[LinExpr],
) -> (Vec<LinExpr>, LinExpr) {
    assert_eq!(a.len(), c.len());
    if a.iter().all(static_zero) {
        return (c.to_vec(), LinExpr::constant(F128::ONE));
    }
    if c.iter().all(static_zero) {
        return (a.to_vec(), LinExpr::zero());
    }
    if a == c {
        return (vec![LinExpr::zero(); a.len()], LinExpr::zero());
    }
    let exchange = a
        .iter()
        .zip(c)
        .rev()
        .find_map(|(a, c)| {
            let a = a.eval(b.values());
            let c = c.eval(b.values());
            (a != c).then_some(a == F128::ZERO && c == F128::ONE)
        })
        .unwrap_or(false);
    let switch = b.alloc_bool(exchange);
    let delta = a
        .iter()
        .zip(c)
        .map(|(a, c)| b.switch_delta(switch, a, c))
        .collect::<Vec<_>>();
    let larger = a
        .iter()
        .zip(&delta)
        .map(|(a, d)| a.add(d))
        .collect::<Vec<_>>();
    let smaller = c
        .iter()
        .zip(&delta)
        .map(|(c, d)| c.add(d))
        .collect::<Vec<_>>();
    let difference = checked_subtract(b, &larger, &smaller);
    (sparse(b, difference), LinExpr::from_wire(switch))
}

/// One full adder performs either unsigned addition or subtraction. The
/// final carry establishes zero overflow or zero borrow for the selected mode.
fn checked_signed_add(
    b: &mut FieldR1csBuilder,
    a: &[LinExpr],
    c: &[LinExpr],
    subtract: &LinExpr,
) -> Vec<LinExpr> {
    assert_eq!(a.len(), c.len());
    let mut carry = subtract.clone();
    let mut result = Vec::with_capacity(a.len());
    for (a, c) in a.iter().zip(c) {
        let c = c.add(subtract);
        result.push(a.add(&c).add(&carry));
        carry = majority(b, a, &c, &carry);
    }
    let invalid = carry.add(subtract);
    pin_zero(b, &invalid);
    result
}

/// Difference-form integer Karatsuba with exact carries and full output width.
/// Static high zeros select the exact narrower product. Operand bits are
/// boolean and widths are fixed by the owning relation.
pub fn multiply(b: &mut FieldR1csBuilder, a: &[LinExpr], c: &[LinExpr]) -> Vec<LinExpr> {
    assert_eq!(a.len(), c.len());
    assert!(!a.is_empty());
    let width = a.len() + c.len();
    let used_a = a.iter().rposition(|x| !static_zero(x)).map_or(0, |i| i + 1);
    let used_c = c.iter().rposition(|x| !static_zero(x)).map_or(0, |i| i + 1);
    if used_a == 0 || used_c == 0 {
        return vec![LinExpr::zero(); width];
    }
    if used_a.min(used_c) <= 16 {
        return extend(&schoolbook(b, &a[..used_a], &c[..used_c]), width);
    }
    let used = used_a.max(used_c);
    if used < a.len() {
        return extend(&multiply(b, &a[..used], &c[..used]), width);
    }
    let half = a.len().div_ceil(2);
    let (al, ah) = a.split_at(half);
    let (cl, ch) = c.split_at(half);
    let low = multiply(b, al, cl);
    let high = multiply(b, ah, ch);
    let (difference_a, order_a) = absolute_difference(b, al, &extend(ah, half));
    let (difference_c, order_c) = absolute_difference(b, cl, &extend(ch, half));
    let difference = multiply(b, &difference_a, &difference_c);
    let cross_width = 2 * half + 1;
    let sum = checked_add(b, &extend(&low, cross_width), &extend(&high, cross_width));
    let subtract = order_a.add(&order_c).add_const(F128::ONE);
    let cross = checked_signed_add(b, &sum, &extend(&difference, cross_width), &subtract);
    let used_cross_width = a.len() + 1;
    for bit in &cross[used_cross_width..] {
        pin_zero(b, bit);
    }
    let mut disjoint = low;
    disjoint.extend(high);
    assert_eq!(disjoint.len(), width);
    checked_add(
        b,
        &disjoint,
        &shifted(&cross[..used_cross_width], half, width),
    )
}
