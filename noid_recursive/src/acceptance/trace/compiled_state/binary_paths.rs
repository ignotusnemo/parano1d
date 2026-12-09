//! Fixed-order arithmetic binding for the BLAKE3 compression table.

use super::super::{
    mul, pin_eq,
    self_verify::{alloc_flat_digest, const_flat_digest, pin_flat_digest_eq, FlatDigestExpr},
    FieldR1csBuilder, LinExpr, F128,
};
use super::{Error, PcsWalkObligations};
use noid_ivc_core::{field_circuit::f128_to_u128, merkle::Hash, pcs::C1BaseFoldProof};
use noid_poseidon2b::native::{
    proof_node::{binary_proof_hash_compress, binary_proof_hash_key},
    DomainTag,
};

const LEAF: DomainTag = DomainTag::new(b"IVCPCSL_");
const NODE: DomainTag = DomainTag::new(b"IVCPCSN_");
const WORDS: usize = 9;

/// A row uses four message lanes, two incoming chaining lanes, one metadata
/// lane and two outgoing chaining lanes. Every row must share its value with
/// the same position in the independently committed compression proof.
pub type CompressionRow = [LinExpr; WORDS];

pub fn bind_paths(
    builder: &mut FieldR1csBuilder,
    obligations: &PcsWalkObligations,
    opening: &C1BaseFoldProof,
) -> Result<Vec<CompressionRow>, Error> {
    let paths = opening.queries.iter().flat_map(|query| {
        std::iter::once(query.initial_path.as_slice())
            .chain(
                (!query.post_row_batch_leaf.is_empty())
                    .then_some(query.post_row_batch_path.as_slice()),
            )
            .chain(query.epoch_paths.iter().map(Vec::as_slice))
    });
    let mut table = Vec::new();
    let mut processed = 0;
    for (siblings, path) in paths.zip(&obligations.paths) {
        if siblings.len() != path.dir_bits.len() || path.leaf != processed {
            return Err(Error::Shape);
        }
        let leaf = obligations.leaves.get(path.leaf).ok_or(Error::Shape)?;
        let mut digest = bind_chunk(builder, &mut table, &leaf.lanes, LEAF)?;
        for (sibling, direction) in siblings.iter().zip(&path.dir_bits) {
            let sibling = alloc_flat_digest(builder, sibling);
            let swap = std::array::from_fn::<_, 2, _>(|i| {
                mul(builder, direction, &digest[i].add(&sibling[i]))
            });
            let words = [
                digest[0].add(&swap[0]),
                digest[1].add(&swap[1]),
                sibling[0].add(&swap[0]),
                sibling[1].add(&swap[1]),
            ];
            digest = bind_chunk(builder, &mut table, &words, NODE)?;
        }
        pin_flat_digest_eq(builder, &digest, &path.root);
        processed += 1;
    }
    if processed != obligations.paths.len()
        || processed != obligations.leaves.len()
        || processed
            != opening
                .queries
                .iter()
                .map(|q| 1 + usize::from(!q.post_row_batch_leaf.is_empty()) + q.epoch_paths.len())
                .sum::<usize>()
    {
        return Err(Error::Shape);
    }
    Ok(table)
}

fn bind_chunk(
    builder: &mut FieldR1csBuilder,
    table: &mut Vec<CompressionRow>,
    message: &[LinExpr],
    tag: DomainTag,
) -> Result<FlatDigestExpr, Error> {
    if message.is_empty() || message.len() > 64 {
        return Err(Error::Shape);
    }
    let key = binary_proof_hash_key(tag);
    let mut state = const_flat_digest(&key);
    let mut carry = key;
    let blocks = message.chunks(4);
    let count = blocks.len();
    for (index, block) in blocks.enumerate() {
        let len = (block.len() * 16) as u8;
        let flags = 16 | u8::from(index == 0) | if index + 1 == count { 2 | 8 } else { 0 };
        let mut bytes = [0; 64];
        for (lane, word) in bytes.chunks_exact_mut(16).zip(block) {
            lane.copy_from_slice(&f128_to_u128(word.eval(builder.values())).to_le_bytes());
        }
        carry = binary_proof_hash_compress(carry, &bytes, len, flags);
        let next = alloc_flat_digest(builder, &carry);
        table.push(std::array::from_fn(|word| match word {
            0..=3 => block.get(word).cloned().unwrap_or_else(LinExpr::zero),
            4..=5 => state[word - 4].clone(),
            6 => LinExpr::constant(F128::new(u64::from(len) | u64::from(flags) << 32, 0)),
            7..=8 => next[word - 7].clone(),
            _ => unreachable!(),
        }));
        state = next;
    }
    Ok(state)
}

pub fn value_bytes(builder: &FieldR1csBuilder, table: &[CompressionRow]) -> Vec<u8> {
    table
        .iter()
        .flat_map(|row| {
            row.iter()
                .flat_map(|word| f128_to_u128(word.eval(builder.values())).to_le_bytes())
        })
        .collect()
}

/// Bind the table to contiguous raw field wires, ordered by column. The
/// bank's compiler places this view at the physical source prefix.
pub fn stage_raw_view(
    builder: &mut FieldR1csBuilder,
    table: &[CompressionRow],
    batch: usize,
) -> Result<std::ops::Range<usize>, Error> {
    let padding = table.first().ok_or(Error::Shape)?;
    if !batch.is_power_of_two() || table.len() > batch {
        return Err(Error::Shape);
    }
    let start = builder.num_wires();
    let expressions = || {
        (0..WORDS).flat_map(|column| {
            (0..batch).map(move |row| &table.get(row).unwrap_or(padding)[column])
        })
    };
    let lanes: Vec<_> = expressions()
        .map(|word| {
            let value = word.eval(builder.values());
            builder.alloc_stable_f128(value)
        })
        .collect();
    for (wire, word) in lanes.into_iter().zip(expressions()) {
        pin_eq(builder, &LinExpr::from_wire(wire), word);
    }
    Ok(start..start + WORDS * batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acceptance::trace::self_verify::{PcsLeafObligation, PcsPathObligation};
    use noid_ivc_core::{
        field::F256,
        merkle::{hash_leaf_with_version, hash_pair_with_version, ProofNodeHashVersion},
        pcs::{C1QueryOpening, RoundCommitment},
    };

    #[test]
    fn multi_block_leaf_and_right_child_bind_the_ordered_compression_table() {
        let version = ProofNodeHashVersion::Blake3;
        let leaf: Vec<_> = (0..8).map(|i| F128::new(i + 10, i)).collect();
        let input: Vec<_> = leaf
            .iter()
            .flat_map(|&word| f128_to_u128(word).to_le_bytes())
            .collect();
        let sibling = [87; 32];
        let leaf_hash = hash_leaf_with_version(&input, version);
        let root = hash_pair_with_version(&sibling, &leaf_hash, version);
        let proof = C1BaseFoldProof {
            round_messages: Vec::new(),
            post_row_batch_commit: RoundCommitment { root: [0; 32] },
            round_commitments: Vec::new(),
            final_a: F256::ZERO,
            final_b: F256::ZERO,
            final_codeword: Vec::new(),
            plaintext_tail: Vec::new(),
            pow_nonce: 0,
            queries: vec![C1QueryOpening {
                position: 1,
                initial_leaf: leaf.clone(),
                initial_path: vec![sibling],
                post_row_batch_leaf: Vec::new(),
                post_row_batch_path: Vec::new(),
                epoch_leaves: Vec::new(),
                epoch_paths: Vec::new(),
            }],
        };
        let mut builder = FieldR1csBuilder::new();
        let lanes: Vec<_> = leaf
            .into_iter()
            .map(|value| builder.alloc_f128(value))
            .collect();
        let direction = builder.alloc_bool(true);
        let root = alloc_flat_digest(&mut builder, &root);
        let obligations = PcsWalkObligations {
            leaves: vec![PcsLeafObligation {
                lanes: lanes.iter().copied().map(LinExpr::from_wire).collect(),
            }],
            paths: vec![PcsPathObligation {
                leaf: 0,
                dir_bits: vec![LinExpr::from_wire(direction)],
                root,
            }],
        };
        let rows = bind_paths(&mut builder, &obligations, &proof).unwrap();
        assert_eq!(rows.len(), 3);
        let bytes = value_bytes(&builder, &rows);
        let row_width = WORDS * 16;
        assert_eq!(&bytes[row_width + 64..row_width + 96], &bytes[112..144]);
        assert_eq!(&bytes[2 * row_width..2 * row_width + 32], &sibling);
        assert_eq!(&bytes[2 * row_width + 32..2 * row_width + 64], &leaf_hash);
        let packed_view = stage_raw_view(&mut builder, &rows, 4).unwrap();
        let (matrix, witness) = builder.build();
        assert!(matrix.satisfies(&witness));
        let compiled = noid_ivc_core::compiled_state::CompiledState::with_copy_aliases(&matrix)
            .unwrap()
            .with_leading_field_view(packed_view.start, packed_view.len())
            .unwrap();
        let source = compiled.pack(&witness).unwrap();
        assert_eq!(&source[..packed_view.len()], &witness[packed_view]);
        for wire in [lanes[0], direction] {
            let mut mutated = witness.clone();
            mutated[wire.0 as usize] += F128::ONE;
            assert!(!matrix.satisfies(&mutated));
        }
    }
}
