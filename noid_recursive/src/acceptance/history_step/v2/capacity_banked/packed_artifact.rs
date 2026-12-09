// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use super::{Bank, Class, MatrixSource, PackedAncestryShape, Runtime, RuntimeParts, V2Error};
use crate::acceptance::history_step::{wire::Reader, HistoryStepMatrixLease};
use noid_ivc_core::{
    compiled_state::{
        blake3_compression::{
            proof::{Circuit, IO_WORDS},
            GatePolicy,
        },
        decode_zero_ranges, CompiledState, MAX_COMPRESSED_ZERO_RANGES,
    },
    field_r1cs::{BuildAuthenticatedFieldR1csSeal, FieldR1cs},
    pcs::PcsProfile,
    proof::FieldShape,
};
use std::{io::Read, sync::Arc};

const MAGIC: &[u8; 8] = b"O1V5SC01";
const BATCH_LOG: usize = 14;
const ORIGINAL_WIDTH: usize = 1 << 25;
const BODY_START: usize = 4_915_408;

/// Builder inputs required to reconstruct the private and public source views.
/// The sparse relation is carried by the ordinary matrix artifact.
pub struct PackedNativeRecipe {
    matrix_digest: [u8; 32],
    field_prefix: usize,
    table_start: usize,
    native_map_rows: usize,
    zero_ranges: Vec<u8>,
    products: Vec<[u32; 3]>,
}

impl PackedNativeRecipe {
    pub fn from_compiled(
        source: &CompiledState<'_>,
        products: Vec<[u32; 3]>,
    ) -> Result<Self, V2Error> {
        let table = source.leading_field_view().ok_or(V2Error::Layout)?;
        if table.len() != IO_WORDS << BATCH_LOG || source.layout().original_log != 25 {
            return Err(V2Error::Layout);
        }
        Ok(Self {
            matrix_digest: source.matrix().statement_digest(),
            field_prefix: source.layout().field_prefix,
            table_start: table.start,
            native_map_rows: source.layout().native_map_rows,
            zero_ranges: source.compressed_zero_ranges().to_vec(),
            products,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, V2Error> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.matrix_digest);
        for value in [
            self.field_prefix,
            self.table_start,
            self.native_map_rows,
            self.zero_ranges.len(),
            self.products.len(),
        ] {
            bytes.extend_from_slice(
                &u32::try_from(value)
                    .map_err(|_| V2Error::Layout)?
                    .to_le_bytes(),
            );
        }
        bytes.extend_from_slice(&self.zero_ranges);
        for &[start, second, third] in &self.products {
            if start >= ORIGINAL_WIDTH as u32 - 2 || second != start + 1 || third != start + 2 {
                return Err(V2Error::Layout);
            }
            bytes.extend_from_slice(&start.to_le_bytes());
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, V2Error> {
        let mut reader = Reader::new(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(V2Error::Layout);
        }
        let matrix_digest = reader.hash()?;
        let [field_prefix, table_start, native_map_rows, zero_len, product_count] = {
            let mut values = [0; 5];
            for value in &mut values {
                let raw = reader.take(4)?.try_into().map_err(|_| V2Error::Layout)?;
                *value = u32::from_le_bytes(raw) as usize;
            }
            values
        };
        if field_prefix == 0
            || field_prefix >= ORIGINAL_WIDTH
            || table_start == 0
            || table_start + (IO_WORDS << BATCH_LOG) > ORIGINAL_WIDTH
            || native_map_rows == 0
            || native_map_rows >= ORIGINAL_WIDTH
            || zero_len > MAX_COMPRESSED_ZERO_RANGES
            || product_count > ORIGINAL_WIDTH / 3
        {
            return Err(V2Error::Layout);
        }
        let zero_ranges = reader.take(zero_len)?;
        let starts = reader.take(4 * product_count)?;
        reader.finish()?;
        let mut products = Vec::with_capacity(product_count);
        let mut previous = 0;
        for chunk in starts.chunks_exact(4) {
            let row = u32::from_le_bytes(chunk.try_into().map_err(|_| V2Error::Layout)?);
            if row <= previous || row >= ORIGINAL_WIDTH as u32 - 2 {
                return Err(V2Error::Layout);
            }
            products.push([row, row + 1, row + 2]);
            previous = row + 2;
        }
        Ok(Self {
            matrix_digest,
            field_prefix,
            table_start,
            native_map_rows,
            zero_ranges: zero_ranges.to_vec(),
            products,
        })
    }
}

pub struct PackedNativeRuntime {
    runtime: Runtime,
    source: CompiledState<'static>,
    compression: Circuit,
    table_start: usize,
}

impl PackedNativeRuntime {
    /// Authenticate the canonical matrix and reconstruct the compiled relation
    /// under the bank digest pinned by the executable.
    pub fn load(
        release_bank: [u8; 32],
        parts: &[u8],
        recipe: &[u8],
        matrix: &mut impl Read,
        max_matrix_bytes: usize,
    ) -> Result<Self, V2Error> {
        Self::from_artifact(release_bank, parts, recipe, |shape, digest| {
            HistoryStepMatrixLease::read_authenticated_resident(
                matrix,
                shape,
                digest,
                max_matrix_bytes,
            )
            .map_err(|_| V2Error::Matrix)
        })
    }

    /// Restore the resident relation from its immutable release-build artifact.
    ///
    /// # Safety
    /// The canonical matrix bytes must be the payload authenticated by the
    /// release build that supplied the seal.
    pub unsafe fn load_build_authenticated(
        release_bank: [u8; 32],
        parts: &[u8],
        recipe: &[u8],
        canonical: Vec<u8>,
        seal: BuildAuthenticatedFieldR1csSeal,
    ) -> Result<Self, V2Error> {
        Self::from_artifact(release_bank, parts, recipe, move |shape, digest| {
            if seal.shape() != shape || seal.statement_digest() != digest {
                return Err(V2Error::Matrix);
            }
            // SAFETY: the caller pairs these exact bytes with their release-build seal.
            unsafe { HistoryStepMatrixLease::read_build_authenticated_resident(&canonical, seal) }
                .map_err(|_| V2Error::Matrix)
        })
    }

    fn from_artifact(
        release_bank: [u8; 32],
        parts: &[u8],
        recipe: &[u8],
        read_matrix: impl FnOnce(FieldShape, [u8; 32]) -> Result<Arc<FieldR1cs>, V2Error>,
    ) -> Result<Self, V2Error> {
        let parts = RuntimeParts::decode_compact(parts)?;
        if parts.config().active_classes() != [Class::Native] || parts.parent_vk().pcs().is_some() {
            return Err(V2Error::Runtime);
        }
        let recipe = PackedNativeRecipe::decode(recipe)?;
        let matrix = read_matrix(
            parts.config().class(Class::Native).shape(),
            recipe.matrix_digest,
        )?;
        let zeros = decode_zero_ranges(&recipe.zero_ranges, matrix.useful_rows)
            .map_err(|_| V2Error::Layout)?;
        let protected = parts.protected_source_ranges(Class::Native);
        let source =
            CompiledState::with_native_products(&matrix, &zeros, &recipe.products, &protected)
                .and_then(|state| {
                    state.with_leading_field_view(recipe.table_start, IO_WORDS << BATCH_LOG)
                })
                .and_then(|state| state.with_pcs_profile(PcsProfile::BinaryHash))
                .and_then(|state| state.with_field_prefix(recipe.field_prefix))
                .and_then(|state| state.with_native_map_rows(recipe.native_map_rows))
                .and_then(|state| state.with_original_map_ranges(&protected))
                .and_then(|state| state.into_shared_matrix(Arc::clone(&matrix)))
                .map_err(|_| V2Error::Layout)?;
        let compression = Circuit::with_gate_policy(
            BATCH_LOG,
            GatePolicy {
                sum: 128,
                carry: 64,
                carry_anchor_penalty: 32,
            },
        )
        .map_err(|_| V2Error::Layout)?;
        let bank = Bank::pin_packed(&parts, &source, &compression)?;
        if bank.digest() != release_bank {
            return Err(V2Error::Runtime);
        }
        let runtime = Runtime::new(bank, parts, Box::new(NativeMatrix(matrix)))?;
        Ok(Self {
            runtime,
            source,
            compression,
            table_start: recipe.table_start,
        })
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    pub fn source(&self) -> &CompiledState<'_> {
        &self.source
    }

    pub fn compression(&self) -> &Circuit {
        &self.compression
    }

    pub fn ancestry_shape(&self) -> Result<PackedAncestryShape<'_>, V2Error> {
        let parts = self.runtime.parts();
        PackedAncestryShape::new(
            &self.source,
            &self.compression,
            parts.parent_vk(),
            parts.block_vk(Class::Native),
        )
        .with_table_start(Some(self.table_start))
        .with_parallel_body_start(Some(BODY_START))
        .with_pinned_verifier(&self.runtime)
    }
}

struct NativeMatrix(Arc<FieldR1cs>);

impl MatrixSource for NativeMatrix {
    fn load(&self, class: Class) -> Result<HistoryStepMatrixLease, V2Error> {
        if class != Class::Native {
            return Err(V2Error::Matrix);
        }
        Ok(HistoryStepMatrixLease::Resident(Arc::clone(&self.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_recipe_rejects_bad_framing_and_overlapping_products() {
        let recipe = PackedNativeRecipe {
            matrix_digest: [42; 32],
            field_prefix: 14_417_920,
            table_start: 4_259_840,
            native_map_rows: 786_432,
            zero_ranges: vec![1, 2, 3],
            products: vec![[10, 11, 12], [20, 21, 22]],
        };
        let bytes = recipe.encode().unwrap();
        let parsed = PackedNativeRecipe::decode(&bytes).unwrap();
        assert_eq!(parsed.encode().unwrap(), bytes);
        assert!(PackedNativeRecipe::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(PackedNativeRecipe::decode(&extended).is_err());
        let mut overlapping = bytes;
        let last = overlapping.len() - 4;
        overlapping[last..].copy_from_slice(&12u32.to_le_bytes());
        assert!(PackedNativeRecipe::decode(&overlapping).is_err());
    }
}
