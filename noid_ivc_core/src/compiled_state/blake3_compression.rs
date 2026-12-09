//! Boolean circuit for the keyed BLAKE3 compression used by State paths.

use crate::{
    field::F128,
    field_circuit::{FieldR1csBuilder, LinExpr},
};

pub mod proof;

pub type Word = [LinExpr; 32];
#[derive(Clone, Copy)]
pub struct GatePolicy {
    pub sum: usize,
    pub carry: usize,
    pub carry_anchor_penalty: usize,
}
pub fn policy() -> GatePolicy {
    GatePolicy {
        sum: 64,
        carry: 64,
        carry_anchor_penalty: 0,
    }
}
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];
fn and(b: &mut FieldR1csBuilder, x: &LinExpr, y: &LinExpr) -> LinExpr {
    if x.is_const() {
        return if x.constant == F128::ZERO {
            LinExpr::zero()
        } else {
            assert_eq!(x.constant, F128::ONE);
            y.clone()
        };
    }
    if y.is_const() {
        return and(b, y, x);
    }
    LinExpr::from_wire(b.mul(x, y))
}
fn compact(b: &mut FieldR1csBuilder, x: LinExpr, limit: usize) -> LinExpr {
    if x.terms.len() > limit {
        LinExpr::from_wire(b.materialize(&x))
    } else {
        x
    }
}
fn add(b: &mut FieldR1csBuilder, x: &Word, y: &Word, policy: GatePolicy) -> Word {
    let mut carry = LinExpr::zero();
    std::array::from_fn(|i| {
        let sum = compact(b, x[i].add(&y[i]).add(&carry), policy.sum);
        if i < 31 {
            let carry_support = carry
                .terms
                .len()
                .saturating_add(policy.carry_anchor_penalty);
            let (a, c, z) =
                if x[i].terms.len() <= y[i].terms.len() && x[i].terms.len() <= carry_support {
                    (&y[i], &carry, &x[i])
                } else if y[i].terms.len() <= carry_support {
                    (&x[i], &carry, &y[i])
                } else {
                    (&x[i], &y[i], &carry)
                };
            let next = and(b, &a.add(z), &c.add(z)).add(z);
            carry = compact(b, next, policy.carry);
        }
        sum
    })
}
fn add3(b: &mut FieldR1csBuilder, x: &Word, y: &Word, z: &Word, policy: GatePolicy) -> Word {
    let sum: Word = std::array::from_fn(|i| x[i].add(&y[i]).add(&z[i]));
    let mut carry: Word = std::array::from_fn(|_| LinExpr::zero());
    for i in 0..31 {
        let (a, c, t) =
            if x[i].terms.len() <= y[i].terms.len() && x[i].terms.len() <= z[i].terms.len() {
                (&y[i], &z[i], &x[i])
            } else if y[i].terms.len() <= z[i].terms.len() {
                (&x[i], &z[i], &y[i])
            } else {
                (&x[i], &y[i], &z[i])
            };
        carry[i + 1] = and(b, &a.add(t), &c.add(t)).add(t);
    }
    add(b, &sum, &carry, policy)
}
fn xor_rotate(x: &Word, y: &Word, shift: usize) -> Word {
    std::array::from_fn(|i| x[(i + shift) % 32].add(&y[(i + shift) % 32]))
}
pub fn constant(x: u32) -> Word {
    std::array::from_fn(|i| {
        LinExpr::constant(if x >> i & 1 == 0 {
            F128::ZERO
        } else {
            F128::ONE
        })
    })
}
fn g(
    b: &mut FieldR1csBuilder,
    s: &mut [Word; 16],
    a: usize,
    c: usize,
    d: usize,
    e: usize,
    x: &Word,
    y: &Word,
    policy: GatePolicy,
) {
    s[a] = add3(b, &s[a], &s[c], x, policy);
    s[e] = xor_rotate(&s[e], &s[a], 16);
    s[d] = add(b, &s[d], &s[e], policy);
    s[c] = xor_rotate(&s[c], &s[d], 12);
    s[a] = add3(b, &s[a], &s[c], y, policy);
    s[e] = xor_rotate(&s[e], &s[a], 8);
    s[d] = add(b, &s[d], &s[e], policy);
    s[c] = xor_rotate(&s[c], &s[d], 7);
}
pub fn finish_compression(
    b: &mut FieldR1csBuilder,
    message: &[Word; 16],
    mut s: [Word; 16],
    policy: GatePolicy,
) -> usize {
    for schedule in SCHEDULE {
        for (index, [a, c, d, e]) in [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ]
        .into_iter()
        .enumerate()
        {
            g(
                b,
                &mut s,
                a,
                c,
                d,
                e,
                &message[schedule[2 * index]],
                &message[schedule[2 * index + 1]],
                policy,
            );
        }
    }
    while b.num_wires() % 128 != 0 {
        b.alloc_bool(false);
    }
    let output = b.num_wires();
    for i in 0..8 {
        for bit in 0..32 {
            b.materialize(&s[i][bit].add(&s[i + 8][bit]));
        }
    }
    output
}

pub fn compression_builder_with_policy(policy: GatePolicy) -> (FieldR1csBuilder, usize) {
    let mut b = FieldR1csBuilder::new();
    while b.num_wires() < 128 {
        b.alloc_bool(false);
    }
    let mut input_word = || std::array::from_fn(|_| LinExpr::from_wire(b.alloc_bool(false)));
    let message: [Word; 16] = std::array::from_fn(|_| input_word());
    let cv: [Word; 8] = std::array::from_fn(|_| input_word());
    let block_len = input_word();
    let flags = input_word();
    while b.num_wires() < 1024 {
        b.alloc_bool(false);
    }
    let state = std::array::from_fn(|i| match i {
        0..=7 => cv[i].clone(),
        8..=11 => constant(IV[i - 8]),
        12 | 13 => constant(0),
        14 => block_len.clone(),
        15 => flags.clone(),
        _ => unreachable!(),
    });
    let output = finish_compression(&mut b, &message, state, policy);
    (b, output)
}
