//! Outer-variable folding of packed bits with unchanged C1 field weights.

use crate::bits::transpose_8x8_bits;
use crate::field::{F128, F256};
use rayon::prelude::*;

fn subsets(weights: &[F256]) -> [F256; 16] {
    let mut table = [F256::ZERO; 16];
    for (i, &weight) in weights.iter().enumerate() {
        table[1 << i] = weight;
    }
    for i in 1usize..16 {
        let low = i & i.wrapping_neg();
        table[i] = table[i ^ low] + table[low];
    }
    table
}

/// Sum each logical bit against its outer C1 weight. Input rows are laid out
/// as consecutive width-bit blocks, with 128 bits per F128 storage word.
pub fn fold(witness: &[F128], width: usize, useful_rows: usize, weights: &[F256]) -> Vec<F256> {
    assert!(width.is_power_of_two() && width >= 128);
    assert!(useful_rows <= width);
    assert!(weights.len().is_power_of_two());
    let stride = width / 128;
    assert_eq!(witness.len(), stride * weights.len());
    let mut result = vec![F256::ZERO; width];
    if weights.len() < 8 {
        result[..useful_rows]
            .par_iter_mut()
            .enumerate()
            .for_each(|(bit, output)| {
                for (outer, &weight) in weights.iter().enumerate() {
                    let word = witness[outer * stride + bit / 128];
                    let one = if bit % 128 < 64 {
                        word.lo >> (bit % 64) & 1
                    } else {
                        word.hi >> (bit % 64) & 1
                    };
                    if one != 0 {
                        *output += weight;
                    }
                }
            });
        return result;
    }
    let tables: Vec<_> = weights.par_chunks_exact(4).map(subsets).collect();
    const TILE: usize = 1024;
    result[..useful_rows]
        .par_chunks_mut(TILE)
        .enumerate()
        .for_each(|(tile, output)| {
            let word_start = tile * TILE / 128;
            for (group, tables) in tables.chunks_exact(2).enumerate() {
                for word_offset in 0..output.len().div_ceil(128) {
                    let words: [F128; 8] = std::array::from_fn(|i| {
                        witness[(8 * group + i) * stride + word_start + word_offset]
                    });
                    for byte in 0..16 {
                        let mut rows = 0u64;
                        for (i, word) in words.iter().enumerate() {
                            let lane = if byte < 8 { word.lo } else { word.hi };
                            rows |= ((lane >> (8 * (byte % 8))) & 255) << (8 * i);
                        }
                        let masks = transpose_8x8_bits(rows).to_le_bytes();
                        let offset = word_offset * 128 + byte * 8;
                        for (bit, &mask) in masks.iter().enumerate() {
                            if offset + bit < output.len() {
                                output[offset + bit] += tables[0][(mask & 15) as usize]
                                    + tables[1][(mask >> 4) as usize];
                            }
                        }
                    }
                }
            }
        });
    result
}
