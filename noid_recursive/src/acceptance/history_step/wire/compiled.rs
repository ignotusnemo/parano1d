//! Shape-derived wire encoding for the packed State relation proof.

use super::*;
use noid_ivc_core::{
    compiled_state::{proof, split, CompiledState, Layout},
    pcs::typed_c1::Opening,
};

const SKIP: usize = 6;
const BIT_SLICE_LANES: usize = 128;

fn domains(layout: &Layout) -> impl Iterator<Item = usize> {
    [
        Some(layout.field_constraint_log),
        Some(layout.bit_constraint_log),
        (layout.native_products != 0).then_some(layout.native_constraint_log),
    ]
    .into_iter()
    .flatten()
}

fn max_len(
    layout: &Layout,
    basefold: &BaseFoldWireShape,
    bit_views: usize,
) -> Result<usize, HistoryStepError> {
    let mut lanes = 2 + 2 * (layout.field_virtual_log + layout.bit_source_log + 2);
    lanes = add(lanes, layout.field_prefix.count_ones() as usize)?;
    lanes = add(lanes, mul(bit_views, BIT_SLICE_LANES)?)?;
    for domain in domains(layout) {
        let rounds = domain
            .checked_sub(SKIP)
            .ok_or(HistoryStepError::WireEncoding)?;
        lanes = add(lanes, 2 * (1 << SKIP) + 2 * rounds + 3)?;
    }
    add(mul(lanes, F256_BYTES)?, basefold.encoded_len()?)
}

fn encode_inner(
    out: &mut Vec<u8>,
    inner: &split::InnerProductProof,
    rounds: usize,
) -> Result<(), HistoryStepError> {
    if inner.rounds.len() != rounds {
        return Err(HistoryStepError::WireEncoding);
    }
    for &[constant, quadratic] in &inner.rounds {
        put_f256(out, constant);
        put_f256(out, quadratic);
    }
    put_f256(out, inner.final_source);
    put_f256(out, inner.final_coefficient);
    Ok(())
}

fn decode_inner(
    reader: &mut Reader<'_>,
    rounds: usize,
) -> Result<split::InnerProductProof, HistoryStepError> {
    let rounds = (0..rounds)
        .map(|_| Ok([reader.f256()?, reader.f256()?]))
        .collect::<Result<Vec<_>, HistoryStepError>>()?;
    Ok(split::InnerProductProof {
        rounds,
        final_source: reader.f256()?,
        final_coefficient: reader.f256()?,
    })
}

pub(crate) fn encode(
    compiled: &CompiledState<'_>,
    proof: &split::Proof,
) -> Result<Vec<u8>, HistoryStepError> {
    encode_with_bit_views(compiled, proof, 1)
}

pub(crate) fn encode_with_bit_views(
    compiled: &CompiledState<'_>,
    proof: &split::Proof,
    bit_views: usize,
) -> Result<Vec<u8>, HistoryStepError> {
    let layout = compiled.layout();
    let basefold = BaseFoldWireShape::derive(&proof::params(compiled))?;
    let limit = max_len(layout, &basefold, bit_views)?;
    if proof.native_zero.is_some() != (layout.native_products != 0)
        || bit_views == 0
        || proof.opening.bit_slices.len() != bit_views
    {
        return Err(HistoryStepError::WireEncoding);
    }
    let mut out = Vec::with_capacity(limit);
    let zero = [
        Some(&proof.field_zero),
        Some(&proof.bit_zero),
        proof.native_zero.as_ref(),
    ];
    for (proof, domain) in zero.into_iter().flatten().zip(domains(layout)) {
        encode_zerocheck(&mut out, proof, 1 << SKIP, domain - SKIP)?;
    }
    encode_f256_vec(&mut out, &proof.partial_targets, 2)?;
    encode_inner(&mut out, &proof.field_linear, layout.field_virtual_log)?;
    encode_inner(&mut out, &proof.bit_linear, layout.bit_source_log)?;
    encode_f256_vec(
        &mut out,
        &proof.field_parts,
        layout.field_prefix.count_ones() as usize,
    )?;
    for slice in &proof.opening.bit_slices {
        encode_f256_vec(&mut out, slice, BIT_SLICE_LANES)?;
    }
    encode_basefold(&mut out, &proof.opening.basefold, &basefold, true)?;
    if out.len() > limit {
        return Err(HistoryStepError::WireEncoding);
    }
    Ok(out)
}

pub(crate) fn decode(
    compiled: &CompiledState<'_>,
    bytes: &[u8],
) -> Result<split::Proof, HistoryStepError> {
    decode_with_bit_views(compiled, bytes, 1)
}

pub(crate) fn decode_with_bit_views(
    compiled: &CompiledState<'_>,
    bytes: &[u8],
    bit_views: usize,
) -> Result<split::Proof, HistoryStepError> {
    let layout = compiled.layout();
    let basefold = BaseFoldWireShape::derive(&proof::params(compiled))?;
    if bit_views == 0
        || bytes.len() > max_len(layout, &basefold, bit_views)?
        || bytes.len() < mul(bit_views, BIT_SLICE_LANES * F256_BYTES)?
    {
        return Err(HistoryStepError::WireEncoding);
    }
    let mut reader = Reader::new(bytes);
    let field_zero = decode_zerocheck(&mut reader, 1 << SKIP, layout.field_constraint_log - SKIP)?;
    let bit_zero = decode_zerocheck(&mut reader, 1 << SKIP, layout.bit_constraint_log - SKIP)?;
    let native_zero = (layout.native_products != 0)
        .then(|| decode_zerocheck(&mut reader, 1 << SKIP, layout.native_constraint_log - SKIP))
        .transpose()?;
    let partial_targets = [reader.f256()?, reader.f256()?];
    let field_linear = decode_inner(&mut reader, layout.field_virtual_log)?;
    let bit_linear = decode_inner(&mut reader, layout.bit_source_log)?;
    let field_parts = decode_f256_vec(&mut reader, layout.field_prefix.count_ones() as usize)?;
    let bit_slices = (0..bit_views)
        .map(|_| decode_f256_vec(&mut reader, BIT_SLICE_LANES))
        .collect::<Result<_, _>>()?;
    let basefold = decode_basefold(&mut reader, &basefold, true)?;
    reader.finish()?;
    Ok(split::Proof {
        field_zero,
        bit_zero,
        native_zero,
        partial_targets,
        field_linear,
        bit_linear,
        field_parts,
        opening: Opening {
            bit_slices,
            basefold,
        },
    })
}

#[cfg(feature = "research-binary-hash")]
pub(crate) mod shared {
    use super::*;
    use crate::acceptance::trace::compiled_state::binary_sidecar::shared::SharedStateProof;
    use noid_ivc_core::compiled_state::blake3_compression::proof::{
        Circuit, CompressionAlgebraProof, SharedCompressionProof,
    };

    const VERSION: u8 = 3;
    const HEADER_BYTES: usize = 1 + HASH_BYTES + 4;

    pub(crate) fn shape_only(
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<SharedStateProof, HistoryStepError> {
        let PackedStateWithPaths {
            state_root,
            mut state,
            compression,
            map_fold,
            ..
        } = shape_only_packed_state_with_paths(compiled, circuit)?;
        let views = circuit.research_shared_view_count();
        state
            .opening
            .bit_slices
            .resize(1 + views, vec![F256::ZERO; BIT_SLICE_LANES]);
        Ok(SharedStateProof {
            root: state_root,
            state,
            compression: SharedCompressionProof {
                algebra: CompressionAlgebraProof {
                    zerocheck: compression.zerocheck,
                    lincheck: compression.lincheck,
                    io_values: compression.io_values,
                },
                evaluations: vec![F256::ZERO; views],
            },
            map_fold,
        })
    }

    fn fixed_bytes(compiled: &CompiledState<'_>, circuit: &Circuit, views: usize) -> usize {
        let gates = circuit.matrix();
        let lanes = 2 * (1 << SKIP)
            + 2 * (gates.m - SKIP)
            + 3
            + 2 * gates.k_log
            + 1
            + COMPRESSION_IO
            + views;
        HEADER_BYTES
            + lanes * F256_BYTES
            + split::MapLayout::new(compiled.layout()).fold_proof_bytes()
    }

    /// The sibling dictionaries are indexed by positions fixed by the transcript.
    /// A tree contributes at most min(query count, width) hashes at each level.
    pub(crate) fn max_bytes(
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<usize, HistoryStepError> {
        let views = circuit.research_shared_view_count();
        let shape = BaseFoldWireShape::derive(&proof::params(compiled))?;
        let siblings = shape
            .path_depths()
            .into_iter()
            .flat_map(|depth| 1..=depth)
            .try_fold(0, |sum, level| add(sum, shape.queries.min(1 << level)))?;
        let state_with_full_paths = max_len(compiled.layout(), &shape, 1 + views)?;
        let state_without_paths = state_with_full_paths
            .checked_sub(shape.full_path_bytes()?)
            .ok_or(HistoryStepError::WireEncoding)?;
        add(
            add(state_without_paths, mul(siblings, HASH_BYTES)?)?,
            fixed_bytes(compiled, circuit, views),
        )
    }

    pub(crate) fn encode(
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        packet: &SharedStateProof,
    ) -> Result<Vec<u8>, HistoryStepError> {
        let views = circuit.research_shared_view_count();
        let state = encode_with_bit_views(compiled, &packet.state, 1 + views)?;
        let map = split::MapLayout::new(compiled.layout());
        let fold = packet
            .map_fold
            .encode(&map)
            .map_err(|_| HistoryStepError::WireEncoding)?;
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&packet.root);
        let len = u32::try_from(state.len()).map_err(|_| HistoryStepError::WireEncoding)?;
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&state);
        let algebra = &packet.compression.algebra;
        let gate_shape = circuit.matrix();
        encode_f256_vec(&mut bytes, &algebra.io_values, COMPRESSION_IO)?;
        encode_zerocheck(
            &mut bytes,
            &algebra.zerocheck,
            1 << SKIP,
            gate_shape.m - SKIP,
        )?;
        encode_f256_pair_vec(&mut bytes, &algebra.lincheck.rounds, gate_shape.k_log)?;
        encode_f256_vec(&mut bytes, &algebra.lincheck.z_partial, 1)?;
        encode_f256_vec(&mut bytes, &packet.compression.evaluations, views)?;
        bytes.extend(fold);
        Ok(bytes)
    }

    pub(crate) fn decode(
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        bytes: &[u8],
    ) -> Result<SharedStateProof, HistoryStepError> {
        let views = circuit.research_shared_view_count();
        let gate_shape = circuit.matrix();
        let map = split::MapLayout::new(compiled.layout());
        let fixed = fixed_bytes(compiled, circuit, views);
        if bytes.len() < fixed || bytes.len() > max_bytes(compiled, circuit)? {
            return Err(HistoryStepError::WireEncoding);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(1)? != [VERSION] {
            return Err(HistoryStepError::WireEncoding);
        }
        let root = reader
            .take(HASH_BYTES)?
            .try_into()
            .expect("fixed root width");
        let len =
            u32::from_le_bytes(reader.take(4)?.try_into().expect("fixed length width")) as usize;
        if len + fixed != bytes.len() {
            return Err(HistoryStepError::WireEncoding);
        }
        let state = decode_with_bit_views(compiled, reader.take(len)?, 1 + views)?;
        let io_values = decode_f256_vec(&mut reader, COMPRESSION_IO)?;
        let zerocheck = decode_zerocheck(&mut reader, 1 << SKIP, gate_shape.m - SKIP)?;
        let rounds = decode_f256_pair_vec(&mut reader, gate_shape.k_log)?;
        let z_partial = decode_f256_vec(&mut reader, 1)?;
        let lincheck = noid_ivc_core::lincheck::c1::C1LincheckProof { rounds, z_partial };
        let evaluations = decode_f256_vec(&mut reader, views)?;
        let map_fold = split::MapFoldProof::decode(reader.take(map.fold_proof_bytes())?, &map)
            .map_err(|_| HistoryStepError::WireEncoding)?;
        reader.finish()?;
        let algebra = CompressionAlgebraProof {
            zerocheck,
            lincheck,
            io_values,
        };
        Ok(SharedStateProof {
            root,
            state,
            compression: SharedCompressionProof {
                algebra,
                evaluations,
            },
            map_fold,
        })
    }
}

#[cfg(feature = "research-binary-hash")]
pub use noid_ivc_core::compiled_state::blake3_compression::proof::BinaryPathSidecarProof;

// Message (4), input CV (2), framing (1), output CV (2). The sidecar also
// opens the two final linear views and the constant-one source view.
#[cfg(feature = "research-binary-hash")]
use noid_ivc_core::compiled_state::blake3_compression::proof::IO_WORDS as COMPRESSION_IO;
#[cfg(feature = "research-binary-hash")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompressionIoLayout {
    Individual,
    Aligned,
}

#[cfg(feature = "research-binary-hash")]
impl CompressionIoLayout {
    fn bit_views(self) -> usize {
        match self {
            Self::Individual => COMPRESSION_IO + 3,
            Self::Aligned => 5 + 3,
        }
    }
}

#[cfg(feature = "research-binary-hash")]
fn binary_sidecar_shape(
    params: &PcsParams,
    gate_log: usize,
    layout: CompressionIoLayout,
) -> Result<(BaseFoldWireShape, usize), HistoryStepError> {
    if params.profile != noid_ivc_core::pcs::PcsProfile::FixedCapacity
        || params.log_batch_size != 5
        || params.log_inv_rate != 2
        || !(7..=16).contains(&gate_log)
        || !matches!(params.m.checked_sub(gate_log), Some(13 | 14))
    {
        return Err(HistoryStepError::WireEncoding);
    }
    let pcs = BaseFoldWireShape::derive(params)?;
    let scalar_lanes = 2 * (1 << SKIP)
        + 2 * (params.m - SKIP)
        + 3
        + 2 * gate_log
        + 1
        + COMPRESSION_IO
        + layout.bit_views() * BIT_SLICE_LANES;
    let max = add(mul(scalar_lanes, F256_BYTES)?, pcs.encoded_len()?)?;
    Ok((pcs, max))
}

#[cfg(feature = "research-binary-hash")]
pub fn encode_binary_path_sidecar(
    params: &PcsParams,
    gate_log: usize,
    proof: &BinaryPathSidecarProof,
) -> Result<Vec<u8>, HistoryStepError> {
    encode_binary_path_sidecar_with_layout(params, gate_log, CompressionIoLayout::Individual, proof)
}

#[cfg(feature = "research-binary-hash")]
pub fn encode_binary_path_sidecar_with_layout(
    params: &PcsParams,
    gate_log: usize,
    layout: CompressionIoLayout,
    proof: &BinaryPathSidecarProof,
) -> Result<Vec<u8>, HistoryStepError> {
    let (pcs, bound) = binary_sidecar_shape(params, gate_log, layout)?;
    let mut bytes = Vec::with_capacity(bound);
    encode_f256_vec(&mut bytes, &proof.io_values, COMPRESSION_IO)?;
    encode_zerocheck(&mut bytes, &proof.zerocheck, 1 << SKIP, params.m - SKIP)?;
    encode_f256_pair_vec(&mut bytes, &proof.lincheck.rounds, gate_log)?;
    encode_f256_vec(&mut bytes, &proof.lincheck.z_partial, 1)?;
    if proof.opening.bit_slices.len() != layout.bit_views() {
        return Err(HistoryStepError::WireEncoding);
    }
    for slice in &proof.opening.bit_slices {
        encode_f256_vec(&mut bytes, slice, BIT_SLICE_LANES)?;
    }
    encode_basefold(&mut bytes, &proof.opening.basefold, &pcs, true)?;
    if bytes.len() > bound {
        return Err(HistoryStepError::WireEncoding);
    }
    Ok(bytes)
}

#[cfg(feature = "research-binary-hash")]
pub fn decode_binary_path_sidecar(
    params: &PcsParams,
    gate_log: usize,
    bytes: &[u8],
) -> Result<BinaryPathSidecarProof, HistoryStepError> {
    decode_binary_path_sidecar_with_layout(params, gate_log, CompressionIoLayout::Individual, bytes)
}

#[cfg(feature = "research-binary-hash")]
pub fn decode_binary_path_sidecar_with_layout(
    params: &PcsParams,
    gate_log: usize,
    layout: CompressionIoLayout,
    bytes: &[u8],
) -> Result<BinaryPathSidecarProof, HistoryStepError> {
    let (pcs, bound) = binary_sidecar_shape(params, gate_log, layout)?;
    if bytes.len() > bound {
        return Err(HistoryStepError::WireEncoding);
    }
    let mut reader = Reader::new(bytes);
    let io_values = decode_f256_vec(&mut reader, COMPRESSION_IO)?;
    let zerocheck = decode_zerocheck(&mut reader, 1 << SKIP, params.m - SKIP)?;
    let lincheck = noid_ivc_core::lincheck::c1::C1LincheckProof {
        rounds: decode_f256_pair_vec(&mut reader, gate_log)?,
        z_partial: decode_f256_vec(&mut reader, 1)?,
    };
    let bit_slices = (0..layout.bit_views())
        .map(|_| decode_f256_vec(&mut reader, BIT_SLICE_LANES))
        .collect::<Result<Vec<_>, _>>()?;
    let basefold = decode_basefold(&mut reader, &pcs, true)?;
    reader.finish()?;
    Ok(BinaryPathSidecarProof {
        zerocheck,
        lincheck,
        opening: Opening {
            bit_slices,
            basefold,
        },
        io_values,
    })
}

#[cfg(feature = "research-binary-hash")]
pub struct PackedStateWithPaths {
    pub state_root: [u8; 32],
    pub compression_root: [u8; 32],
    pub state: split::Proof,
    pub compression: BinaryPathSidecarProof,
    pub table_parts: [F256; 2],
    pub map_fold: split::MapFoldProof,
}

/// Exact number of keyed BLAKE3 compressions in the pinned State opening.
/// A leaf takes one compression per four field lanes. Each sibling costs
/// one further compression. Repeated query positions remain in the table.
#[cfg(feature = "research-binary-hash")]
pub(crate) fn state_compression_rows(params: &PcsParams) -> Result<usize, HistoryStepError> {
    if params.profile != noid_ivc_core::pcs::PcsProfile::BinaryHash {
        return Err(HistoryStepError::WireEncoding);
    }
    let shape = BaseFoldWireShape::derive(params)?;
    let extension_leaves = [(shape.post_row_batch_leaf, shape.post_row_batch_path)]
        .into_iter()
        .chain(shape.epoch_shapes);
    let initial = add(shape.initial_leaf.div_ceil(4), shape.initial_path)?;
    let per_query = extension_leaves
        .filter(|&(values, _)| values != 0)
        .try_fold(initial, |sum, (values, depth)| {
            add(sum, add(values.div_ceil(2), depth)?)
        })?;
    mul(shape.queries, per_query)
}

#[cfg(feature = "research-binary-hash")]
const STATE_BIT_VIEWS_WITH_PATHS: usize = 3;
#[cfg(feature = "research-binary-hash")]
const PACKED_STATE_WITH_PATHS_VERSION: u8 = 2;
#[cfg(feature = "research-binary-hash")]
const PACKED_STATE_FIXED_BYTES: usize = 1 + 2 * HASH_BYTES + 2 * F256_BYTES + 2 * 4;

#[cfg(feature = "research-binary-hash")]
fn packed_state_path_bounds(
    compiled: &CompiledState<'_>,
    compression: &PcsParams,
    gate_log: usize,
) -> Result<(usize, usize, usize), HistoryStepError> {
    let pcs = BaseFoldWireShape::derive(&proof::params(compiled))?;
    let state = max_len(compiled.layout(), &pcs, STATE_BIT_VIEWS_WITH_PATHS)?;
    let (_, sidecar) = binary_sidecar_shape(compression, gate_log, CompressionIoLayout::Aligned)?;
    let map = split::MapLayout::new(compiled.layout()).fold_proof_bytes();
    Ok((state, sidecar, map))
}

#[cfg(feature = "research-binary-hash")]
pub fn packed_state_with_paths_max_bytes(
    compiled: &CompiledState<'_>,
    compression: &PcsParams,
    gate_log: usize,
) -> Result<usize, HistoryStepError> {
    let (state, sidecar, map) = packed_state_path_bounds(compiled, compression, gate_log)?;
    [state, sidecar, map]
        .into_iter()
        .try_fold(PACKED_STATE_FIXED_BYTES, add)
}

/// Placeholder for the gated parent verifier at the fork origin. Geometry
/// comes only from the compiled bank and its required compression circuit.
#[cfg(feature = "research-binary-hash")]
pub fn shape_only_packed_state_with_paths(
    compiled: &CompiledState<'_>,
    circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
) -> Result<PackedStateWithPaths, HistoryStepError> {
    use crate::acceptance::trace::self_verify::shape_only_field_r1cs_proof_c1;

    let layout = compiled.layout();
    let params = proof::params(compiled);
    let compression_params = circuit.params();
    let gate_log = circuit.matrix().k_log;
    state_compression_rows(&params)?;
    binary_sidecar_shape(&compression_params, gate_log, CompressionIoLayout::Aligned)?;
    if domains(layout).any(|log| log < SKIP) {
        return Err(HistoryStepError::WireEncoding);
    }
    let placeholder = |params: &PcsParams| {
        let shape = FieldShape {
            m: params.m,
            k_log: SKIP,
            k_skip: SKIP,
            const_pin: None,
        };
        shape_only_field_r1cs_proof_c1(&shape, params)
    };
    let (state_pcs, state_root) = placeholder(&params);
    let (compression_pcs, compression_root) = placeholder(&compression_params);
    let zero = |log: usize| noid_ivc_core::zerocheck::field_c1::C1ZerocheckProof {
        round1_ab: vec![F256::ZERO; 1 << SKIP],
        round1_c: vec![F256::ZERO; 1 << SKIP],
        multilinear_rounds: vec![(F256::ZERO, F256::ZERO); log - SKIP],
        final_a_eval: F256::ZERO,
        final_b_eval: F256::ZERO,
        final_c_eval: F256::ZERO,
    };
    let inner = |log: usize| split::InnerProductProof {
        rounds: vec![[F256::ZERO; 2]; log],
        final_source: F256::ZERO,
        final_coefficient: F256::ZERO,
    };
    let state = split::Proof {
        field_zero: zero(layout.field_constraint_log),
        bit_zero: zero(layout.bit_constraint_log),
        native_zero: (layout.native_products != 0).then(|| zero(layout.native_constraint_log)),
        partial_targets: [F256::ZERO; 2],
        field_linear: inner(layout.field_virtual_log),
        bit_linear: inner(layout.bit_source_log),
        field_parts: vec![F256::ZERO; layout.field_prefix.count_ones() as usize],
        opening: Opening {
            bit_slices: vec![vec![F256::ZERO; BIT_SLICE_LANES]; STATE_BIT_VIEWS_WITH_PATHS],
            basefold: state_pcs.pcs_open,
        },
    };
    let compression = BinaryPathSidecarProof {
        zerocheck: compression_pcs.zerocheck,
        lincheck: noid_ivc_core::lincheck::c1::C1LincheckProof {
            rounds: vec![(F256::ZERO, F256::ZERO); gate_log],
            z_partial: vec![F256::ZERO],
        },
        opening: Opening {
            bit_slices: vec![
                vec![F256::ZERO; BIT_SLICE_LANES];
                CompressionIoLayout::Aligned.bit_views()
            ],
            basefold: compression_pcs.pcs_open,
        },
        io_values: vec![F256::ZERO; COMPRESSION_IO],
    };
    let map = split::MapLayout::new(layout);
    let map_fold = split::MapFoldProof::decode(&vec![0; map.fold_proof_bytes()], &map)
        .map_err(|_| HistoryStepError::WireEncoding)?;
    Ok(PackedStateWithPaths {
        state_root,
        compression_root,
        state,
        compression,
        table_parts: [F256::ZERO; 2],
        map_fold,
    })
}

#[cfg(feature = "research-binary-hash")]
pub fn encode_packed_state_with_paths(
    compiled: &CompiledState<'_>,
    compression_params: &PcsParams,
    gate_log: usize,
    packet: &PackedStateWithPaths,
) -> Result<Vec<u8>, HistoryStepError> {
    let state = encode_with_bit_views(compiled, &packet.state, STATE_BIT_VIEWS_WITH_PATHS)?;
    let compression = encode_binary_path_sidecar_with_layout(
        compression_params,
        gate_log,
        CompressionIoLayout::Aligned,
        &packet.compression,
    )?;
    let map = split::MapLayout::new(compiled.layout());
    let map_fold = packet
        .map_fold
        .encode(&map)
        .map_err(|_| HistoryStepError::WireEncoding)?;
    let mut out = vec![PACKED_STATE_WITH_PATHS_VERSION];
    out.extend_from_slice(&packet.state_root);
    out.extend_from_slice(&packet.compression_root);
    for value in packet.table_parts {
        put_f256(&mut out, value);
    }
    for part in [state, compression] {
        let len = u32::try_from(part.len()).map_err(|_| HistoryStepError::WireEncoding)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend(part);
    }
    out.extend(map_fold);
    Ok(out)
}

#[cfg(feature = "research-binary-hash")]
pub fn decode_packed_state_with_paths(
    compiled: &CompiledState<'_>,
    compression_params: &PcsParams,
    gate_log: usize,
    bytes: &[u8],
) -> Result<PackedStateWithPaths, HistoryStepError> {
    let (state_bound, compression_bound, map_bytes) =
        packed_state_path_bounds(compiled, compression_params, gate_log)?;
    let bound = [state_bound, compression_bound, map_bytes]
        .into_iter()
        .try_fold(PACKED_STATE_FIXED_BYTES, add)?;
    if bytes.len() < PACKED_STATE_FIXED_BYTES || bytes.len() > bound {
        return Err(HistoryStepError::WireEncoding);
    }
    let mut reader = Reader::new(bytes);
    if reader.take(1)? != [PACKED_STATE_WITH_PATHS_VERSION] {
        return Err(HistoryStepError::WireEncoding);
    }
    let state_root = reader.take(32)?.try_into().expect("fixed root width");
    let compression_root = reader.take(32)?.try_into().expect("fixed root width");
    let table_parts = [reader.f256()?, reader.f256()?];
    let mut frame = |bound| {
        let len =
            u32::from_le_bytes(reader.take(4)?.try_into().expect("fixed size width")) as usize;
        if len > bound {
            return Err(HistoryStepError::WireEncoding);
        }
        reader.take(len)
    };
    let state = decode_with_bit_views(compiled, frame(state_bound)?, STATE_BIT_VIEWS_WITH_PATHS)?;
    let compression = decode_binary_path_sidecar_with_layout(
        compression_params,
        gate_log,
        CompressionIoLayout::Aligned,
        frame(compression_bound)?,
    )?;
    let map = split::MapLayout::new(compiled.layout());
    let map_fold = split::MapFoldProof::decode(reader.take(map_bytes)?, &map)
        .map_err(|_| HistoryStepError::WireEncoding)?;
    reader.finish()?;
    Ok(PackedStateWithPaths {
        state_root,
        compression_root,
        state,
        compression,
        table_parts,
        map_fold,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use noid_ivc_core::{
        field_circuit::{FieldR1csBuilder, LinExpr},
        pcs,
    };

    #[test]
    fn packed_state_wire_roundtrips_and_rejects_noncanonical_size() {
        let mut builder = FieldR1csBuilder::new();
        let bit = builder.alloc_bool(true);
        let x = builder.alloc_f128(F128::new(0x20, 0x4));
        builder.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
        let (matrix, witness) = builder.build();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let source = compiled.pack(&witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&compiled));
        let native = split::prove_after_commit(&compiled, &source, &root, &data, &[], &[]).unwrap();
        let mut packet = encode(&compiled, &native).unwrap();
        let replay = decode(&compiled, &packet).unwrap();
        assert_eq!(
            bincode::serialize(&replay).unwrap(),
            bincode::serialize(&native).unwrap()
        );
        split::verify(&compiled, &root, &[], &[], &replay).unwrap();
        packet[0] ^= 1;
        let changed = decode(&compiled, &packet).unwrap();
        assert!(split::verify(&compiled, &root, &[], &[], &changed).is_err());
        packet[0] ^= 1;
        assert!(decode(&compiled, &packet[..packet.len() - 1]).is_err());
        packet.push(0);
        assert!(decode(&compiled, &packet).is_err());
    }
}
