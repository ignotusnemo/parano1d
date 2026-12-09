//! Fixed-chunk keyed BLAKE3 arithmetic for PCS leaves and internal nodes.

use super::{FieldR1csBuilder, LinExpr, F128};
use noid_ivc_core::field_circuit::f128_from_u128;
use noid_poseidon2b::native::{proof_node::binary_proof_hash_key, DomainTag};

type Word = [LinExpr; 32];
#[derive(Clone, Copy)]
struct GatePolicy {
    sum: usize,
    carry: usize,
}
fn policy() -> GatePolicy {
    GatePolicy { sum: 64, carry: 64 }
}
const IV: [u32; 8] = [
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
            let (a, c, z) =
                if x[i].terms.len() <= y[i].terms.len() && x[i].terms.len() <= carry.terms.len() {
                    (&y[i], &carry, &x[i])
                } else if y[i].terms.len() <= carry.terms.len() {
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
fn constant(x: u32) -> Word {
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

/// Hash at most one 1024-byte BLAKE3 chunk. Every input lane is a flat,
/// little-endian128-bit word. Block counters, byte lengths, keyed mode and
/// START/END/ROOT flags follow the native single-chunk keyed construction.
pub fn hash_lanes(b: &mut FieldR1csBuilder, lanes: &[LinExpr], tag: DomainTag) -> [LinExpr; 2] {
    assert!(lanes.len() <= 64, "PCS BLAKE3 leaf exceeds one chunk");
    let key = binary_proof_hash_key(tag);
    let mut cv: [Word; 8] = std::array::from_fn(|i| {
        constant(u32::from_le_bytes(
            key[4 * i..4 * i + 4].try_into().unwrap(),
        ))
    });
    let message: Vec<Word> = lanes
        .iter()
        .flat_map(|lane| {
            let bits: Vec<LinExpr> = if lane.is_const() {
                let v = lane.constant.lo as u128 | ((lane.constant.hi as u128) << 64);
                (0..128)
                    .map(|i| {
                        LinExpr::constant(if v >> i & 1 == 0 {
                            F128::ZERO
                        } else {
                            F128::ONE
                        })
                    })
                    .collect()
            } else {
                b.decompose_bits_le(lane, 128)
                    .into_iter()
                    .map(LinExpr::from_wire)
                    .collect()
            };
            (0..4)
                .map(|word| std::array::from_fn(|bit| bits[word * 32 + bit].clone()))
                .collect::<Vec<Word>>()
        })
        .collect();
    let blocks = (lanes.len() * 16).div_ceil(64).max(1);
    for block in 0..blocks {
        let last = block + 1 == blocks;
        let byte_length = (lanes.len() * 16).saturating_sub(block * 64).min(64);
        let flags = 16 | if block == 0 { 1 } else { 0 } | if last { 2 | 8 } else { 0 };
        let words: [Word; 16] = std::array::from_fn(|i| {
            message
                .get(block * 16 + i)
                .cloned()
                .unwrap_or_else(|| constant(0))
        });
        let mut state: [Word; 16] = std::array::from_fn(|i| match i {
            0..=7 => cv[i].clone(),
            8..=11 => constant(IV[i - 8]),
            12 | 13 => constant(0),
            14 => constant(byte_length as u32),
            15 => constant(flags),
            _ => unreachable!(),
        });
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
                    &mut state,
                    a,
                    c,
                    d,
                    e,
                    &words[schedule[2 * index]],
                    &words[schedule[2 * index + 1]],
                    policy(),
                );
            }
        }
        cv = std::array::from_fn(|i| {
            std::array::from_fn(|bit| state[i][bit].add(&state[i + 8][bit]))
        });
        if !last {
            for word in &mut cv {
                for bit in word {
                    *bit = LinExpr::from_wire(b.materialize(bit));
                }
            }
        }
    }
    std::array::from_fn(|half| {
        (0..128).fold(LinExpr::zero(), |sum, bit| {
            sum.add(&cv[half * 4 + bit / 32][bit % 32].scale(f128_from_u128(1u128 << bit)))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::super::{pin_eq, self_verify::flat_digest_lanes};
    use super::*;
    use noid_ivc_core::{field_r1cs::FieldR1cs, merkle};

    fn trace(
        input: &[u8],
        tag: DomainTag,
        expected: &[u8; 32],
    ) -> (FieldR1cs, Vec<F128>, std::ops::Range<usize>) {
        let mut b = FieldR1csBuilder::new();
        let start = b.num_wires();
        let lanes: Vec<_> = input
            .chunks_exact(16)
            .map(|bytes| {
                LinExpr::from_wire(b.alloc_f128(f128_from_u128(u128::from_le_bytes(
                    bytes.try_into().unwrap(),
                ))))
            })
            .collect();
        let end = b.num_wires();
        let got = hash_lanes(&mut b, &lanes, tag);
        for (got, value) in got.iter().zip(flat_digest_lanes(expected)) {
            pin_eq(&mut b, got, &LinExpr::constant(value));
        }
        eprintln!("BLAKE3 leaf bytes={} rows={}", input.len(), b.num_wires());
        let (matrix, witness) = b.build();
        (matrix, witness, start..end)
    }

    #[test]
    fn full_keyed_chunk_chaining_matches_native_at_every_block_boundary() {
        for length in [0, 16, 32, 48, 64, 80, 128, 512, 1024] {
            let input: Vec<_> = (0..length)
                .map(|i| ((i * 73 + length * 11) % 256) as u8)
                .collect();
            let tag = DomainTag::new(b"IVCPCSL_");
            let expected =
                merkle::hash_leaf_with_version(&input, merkle::ProofNodeHashVersion::Blake3);
            let (matrix, witness, range) = trace(&input, tag, &expected);
            assert!(matrix.satisfies(&witness), "length={length}");
            assert!(matrix.flip_battery(&witness).survivors(range).is_empty());
        }
    }

    #[test]
    fn native_node_domain_and_recomputed_wrong_leaf_are_rejected() {
        let input: Vec<_> = (0..64).map(|i| (i * 13 + 19) as u8).collect();
        let left = input[..32].try_into().unwrap();
        let right = input[32..].try_into().unwrap();
        let expected =
            merkle::hash_pair_with_version(left, right, merkle::ProofNodeHashVersion::Blake3);
        let (matrix, witness, _) = trace(&input, DomainTag::new(b"IVCPCSN_"), &expected);
        assert!(matrix.satisfies(&witness));
        let (matrix, witness, _) = trace(&input, DomainTag::new(b"IVCPCSL_"), &expected);
        assert!(!matrix.satisfies(&witness));
        let mut changed = input;
        changed[0] ^= 1;
        let (matrix, witness, _) = trace(&changed, DomainTag::new(b"IVCPCSN_"), &expected);
        assert!(!matrix.satisfies(&witness));
    }
}
