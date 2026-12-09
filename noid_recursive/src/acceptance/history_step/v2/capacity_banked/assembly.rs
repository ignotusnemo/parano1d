// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use super::*;
use parent::{prepare_parent, PreparedParent};

#[cfg(all(
    feature = "research-capacity-fixtures",
    feature = "research-binary-hash"
))]
mod packed;
#[cfg(all(
    feature = "research-capacity-fixtures",
    feature = "research-binary-hash"
))]
pub use packed::{
    research_freeze_packed_ancestry, research_prepare_packed_for_pow, PackedAncestryShape,
    PackedPredecessor, PackedTerminal,
};

pub struct Built {
    class: Class,
    matrix: HistoryStepMatrixLease,
    witness: Vec<F128>,
    io: Vec<F128>,
    preparations: Preparations,
}

#[cfg(feature = "research-capacity-fixtures")]
impl Built {
    pub fn research_witness(&self) -> &[F128] {
        &self.witness
    }

    pub fn research_prove_hash_sidecar<Ch: noid_ivc_core::challenger::Challenger>(
        &self,
        challenger: &mut Ch,
    ) -> Result<(Vec<u8>, Vec<noid_ivc_core::pcs::C1QuirkyDirectClaim>), V2Error> {
        let parent = self.preparations.parent.certified_c1_prover_plan()?;
        let block = self.preparations.block.certified_c1_prover_plan()?;
        let (proof, claims) = crate::region_sidecar::prove_joint_c1_region_sidecar(
            &parent,
            &block,
            &self.witness,
            challenger,
        )?;
        let bytes = crate::region_sidecar::encode_joint_c1_region_sidecar_canonical(
            self.preparations.parent.vk(),
            self.preparations.block.vk(),
            self.matrix.field_shape().m,
            &proof,
        )?;
        Ok((bytes, claims))
    }

    pub fn research_verify_hash_sidecar<Ch: noid_ivc_core::challenger::Challenger>(
        &self,
        bytes: &[u8],
        challenger: &mut Ch,
    ) -> Result<Vec<noid_ivc_core::pcs::C1QuirkyDirectClaim>, V2Error> {
        let proof = crate::region_sidecar::decode_joint_c1_region_sidecar_canonical(
            self.preparations.parent.vk(),
            self.preparations.block.vk(),
            self.matrix.field_shape().m,
            bytes,
        )?;
        crate::region_sidecar::verify_joint_c1_region_sidecar(
            self.preparations.parent.vk(),
            self.preparations.block.vk(),
            self.matrix.field_shape().m,
            &proof,
            challenger,
        )
        .map_err(V2Error::Region)
    }

    #[cfg(feature = "research-typed-state")]
    pub fn research_compiled_parent_rows(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        root: &Commitment,
        public: &[(usize, F128)],
        claims: &[noid_ivc_core::pcs::C1QuirkyDirectClaim],
        proof: &noid_ivc_core::compiled_state::split::Proof,
        sidecar: &[u8],
        shared_transcript: bool,
        after_pack: impl FnMut(
            &noid_ivc_core::compiled_state::CompiledState<'_>,
            &[F128],
            &[u8],
        ) -> Result<(), V2Error>,
    ) -> Result<
        (
            std::collections::BTreeMap<&'static str, usize>,
            Option<Vec<u8>>,
        ),
        V2Error,
    > {
        research_compiled_parent_rows_inner(
            &self.preparations,
            self.matrix.field_shape().m,
            self.matrix.statement_digest(),
            compiled,
            root,
            public,
            claims,
            proof,
            sidecar,
            shared_transcript,
            after_pack,
        )
    }
}

#[cfg(feature = "research-binary-hash")]
fn prove_packed_body_with_regions(
    preparations: &Preparations,
    witness: &[F128],
    compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
    circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
    source: &[F128],
    public: &[(usize, F128)],
    incoming: Option<&noid_ivc_core::compiled_state::split::AccumulatedMapClaim>,
) -> Result<
    (
        crate::acceptance::history_step::PackedStateWithPaths,
        Vec<u8>,
        noid_ivc_core::compiled_state::split::AccumulatedMapClaim,
    ),
    V2Error,
> {
    use crate::acceptance::trace::compiled_state::binary_sidecar;
    let parent = preparations.parent.certified_c1_prover_plan()?;
    let block = preparations.block.certified_c1_prover_plan()?;
    let (packet, regional, carry) =
        binary_sidecar::prove_native(compiled, circuit, source, public, incoming, |channel| {
            crate::region_sidecar::prove_joint_c1_region_sidecar(&parent, &block, witness, channel)
                .map_err(|error| error.to_string())
        })
        .map_err(|error| {
            eprintln!("{error}");
            V2Error::Matrix
        })?;
    let regional = crate::region_sidecar::encode_joint_c1_region_sidecar_canonical(
        preparations.parent.vk(),
        preparations.block.vk(),
        compiled.layout().original_log,
        &regional,
    )?;
    Ok((packet, regional, carry))
}

#[cfg(feature = "research-typed-state")]
impl FrozenV2 {
    #[cfg(feature = "research-binary-hash")]
    pub fn research_packed_body_proof(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
        source: &[F128],
        public: &[(usize, F128)],
    ) -> Result<
        (
            crate::acceptance::history_step::PackedStateWithPaths,
            Vec<u8>,
            noid_ivc_core::compiled_state::split::AccumulatedMapClaim,
        ),
        V2Error,
    > {
        self.prove_packed_body(compiled, circuit, source, public, None)
    }

    #[cfg(feature = "research-binary-hash")]
    fn prove_packed_body(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
        source: &[F128],
        public: &[(usize, F128)],
        incoming: Option<&noid_ivc_core::compiled_state::split::AccumulatedMapClaim>,
    ) -> Result<
        (
            crate::acceptance::history_step::PackedStateWithPaths,
            Vec<u8>,
            noid_ivc_core::compiled_state::split::AccumulatedMapClaim,
        ),
        V2Error,
    > {
        if !std::ptr::eq(compiled.matrix(), &self.matrix) {
            return Err(V2Error::Matrix);
        }
        prove_packed_body_with_regions(
            &self.preparations,
            &self.witness,
            compiled,
            circuit,
            source,
            public,
            incoming,
        )
    }

    #[cfg(feature = "research-binary-hash")]
    pub fn research_verify_packed_body(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
        public: &[(usize, F128)],
        packet: &crate::acceptance::history_step::PackedStateWithPaths,
        regional: &[u8],
    ) -> Result<noid_ivc_core::compiled_state::split::AccumulatedMapClaim, V2Error> {
        if !std::ptr::eq(compiled.matrix(), &self.matrix) {
            return Err(V2Error::Matrix);
        }
        let parent = self.preparations.parent.vk();
        let block = self.preparations.block.vk();
        let regional = crate::region_sidecar::decode_joint_c1_region_sidecar_canonical(
            parent,
            block,
            self.matrix.m,
            regional,
        )?;
        crate::acceptance::trace::compiled_state::binary_sidecar::verify_native(
            compiled,
            circuit,
            public,
            packet,
            None,
            |channel| {
                crate::region_sidecar::verify_joint_c1_region_sidecar(
                    parent,
                    block,
                    self.matrix.m,
                    &regional,
                    channel,
                )
                .map_err(|error| error.to_string())
            },
        )
        .map_err(|_| V2Error::Matrix)
    }

    #[cfg(feature = "research-binary-hash")]
    pub fn research_replay_packed_body(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        circuit: &noid_ivc_core::compiled_state::blake3_compression::proof::Circuit,
        public: &[(usize, F128)],
        packet: &crate::acceptance::history_step::PackedStateWithPaths,
        regional: &[u8],
        carry: &noid_ivc_core::compiled_state::split::AccumulatedMapClaim,
    ) -> Result<(usize, usize, [usize; 3]), V2Error> {
        use crate::acceptance::history_step::CompressionIoLayout;
        use crate::acceptance::trace::compiled_state::{
            binary_sidecar::{stage_packed_parent, BlockWalkReplay, PackedParentInstance, Shape},
            MapCarryTrace, MapIdentityTrace, VerifierShape,
        };
        use noid_ivc_core::compiled_state::proof;

        if !std::ptr::eq(compiled.matrix(), &self.matrix) {
            return Err(V2Error::Matrix);
        }
        let link = self.preparations.parent.vk();
        let block = self.preparations.block.vk();
        let joint = crate::region_sidecar::decode_joint_c1_region_sidecar_canonical(
            link,
            block,
            self.matrix.m,
            regional,
        )?;
        let public_indices = public.iter().map(|&(wire, _)| wire).collect::<Vec<_>>();
        let state = VerifierShape::with_joint_region(compiled, &public_indices, link, block)
            .map_err(|_| V2Error::Layout)?;
        let compression = Shape {
            matrix: circuit.matrix(),
            output: circuit.output(),
            sidecar: &circuit.params(),
            state: &proof::params(compiled),
            io_layout: CompressionIoLayout::Aligned,
        };
        let mut builder = FieldR1csBuilder::new();
        let identity = MapIdentityTrace {
            matrix: alloc_flat_digest(&mut builder, &self.matrix.statement_digest()),
            source: alloc_flat_digest(&mut builder, &compiled.source_identity()),
        };
        let public = public
            .iter()
            .map(|&(_, value)| LinExpr::from_wire(builder.alloc_f128(value)))
            .collect::<Vec<_>>();
        let incoming =
            MapCarryTrace::alloc(&mut builder, &state, None).map_err(|_| V2Error::Layout)?;
        let enabled = LinExpr::from_wire(builder.alloc_bool(true));
        let absent = LinExpr::from_wire(builder.alloc_bool(false));
        let (replay, table, link) = stage_packed_parent(
            &mut builder,
            &state,
            &compression,
            PackedParentInstance {
                bank: &identity,
                public: &public,
                enabled: &enabled,
                incoming_live: &absent,
                incoming: &incoming,
            },
            packet,
            Some(BlockWalkReplay {
                link,
                block,
                joint: &joint,
            }),
        )
        .map_err(|_| V2Error::Layout)?;
        let values = builder.values();
        if replay.outgoing.value.eval(values) != carry.value()
            || !replay
                .outgoing
                .row_point
                .iter()
                .map(|x| x.eval(values))
                .eq(carry.row_point().iter().copied())
            || !replay
                .outgoing
                .column_point
                .iter()
                .map(|x| x.eval(values))
                .eq(carry.column_point().iter().copied())
            || replay.block_transcript.is_none()
        {
            return Err(V2Error::Layout);
        }
        let (matrix, witness) = builder.build();
        if !matrix.satisfies(&witness) {
            return Err(V2Error::Matrix);
        }
        Ok((matrix.useful_rows, table.len(), link.domains()))
    }

    #[cfg(feature = "research-typed-state")]
    pub fn research_compiled_parent_rows(
        &self,
        compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
        root: &Commitment,
        public: &[(usize, F128)],
        claims: &[noid_ivc_core::pcs::C1QuirkyDirectClaim],
        proof: &noid_ivc_core::compiled_state::split::Proof,
        sidecar: &[u8],
        shared_transcript: bool,
        after_pack: impl FnMut(
            &noid_ivc_core::compiled_state::CompiledState<'_>,
            &[F128],
            &[u8],
        ) -> Result<(), V2Error>,
    ) -> Result<
        (
            std::collections::BTreeMap<&'static str, usize>,
            Option<Vec<u8>>,
        ),
        V2Error,
    > {
        research_compiled_parent_rows_inner(
            &self.preparations,
            self.matrix.m,
            self.matrix.statement_digest(),
            compiled,
            root,
            public,
            claims,
            proof,
            sidecar,
            shared_transcript,
            after_pack,
        )
    }
}

#[cfg(feature = "research-typed-state")]
fn research_compiled_parent_rows_inner(
    preparations: &Preparations,
    logical_log: usize,
    matrix: [u8; 32],
    compiled: &noid_ivc_core::compiled_state::CompiledState<'_>,
    root: &Commitment,
    public: &[(usize, F128)],
    claims: &[noid_ivc_core::pcs::C1QuirkyDirectClaim],
    proof: &noid_ivc_core::compiled_state::split::Proof,
    sidecar: &[u8],
    shared_transcript: bool,
    #[allow(unused_variables)] mut after_pack: impl FnMut(
        &noid_ivc_core::compiled_state::CompiledState<'_>,
        &[F128],
        &[u8],
    ) -> Result<(), V2Error>,
) -> Result<
    (
        std::collections::BTreeMap<&'static str, usize>,
        Option<Vec<u8>>,
    ),
    V2Error,
> {
    use crate::acceptance::history_step::wire::compiled as wire;
    use crate::acceptance::trace::compiled_state::{
        verify_map_fold, verify_with_joint_sidecar, MapCarryTrace, MapFoldProofTrace,
        MapIdentityTrace, ProofTrace, VerifierShape,
    };
    use noid_ivc_core::compiled_state::split;

    if compiled.matrix().statement_digest() != matrix {
        return Err(V2Error::Matrix);
    }
    let sidecar = crate::region_sidecar::decode_joint_c1_region_sidecar_canonical(
        preparations.parent.vk(),
        preparations.block.vk(),
        logical_log,
        sidecar,
    )?;
    let encoded = wire::encode(compiled, proof)?;
    let proof = wire::decode(compiled, &encoded)?;
    let indices: Vec<_> = public.iter().map(|&(wire, _)| wire).collect();
    let shape = VerifierShape::with_joint_region(
        compiled,
        &indices,
        preparations.parent.vk(),
        preparations.block.vk(),
    )
    .map_err(|_| V2Error::Layout)?;
    let native = if shared_transcript {
        split::verify_with_post_commit(compiled, root, public, &proof, |channel| {
            let derived = crate::region_sidecar::verify_joint_c1_region_sidecar(
                preparations.parent.vk(),
                preparations.block.vk(),
                logical_log,
                &sidecar,
                channel,
            )
            .map_err(|error| error.to_string())?;
            if derived != claims {
                return Err("hash sidecar claims differ from the native packet".into());
            }
            Ok(derived)
        })
    } else {
        split::verify_algebra_and_opening(compiled, root, public, claims, &proof)
    }
    .map_err(|_| V2Error::Matrix)?;
    #[cfg(feature = "research-binary-hash")]
    let record_rows = root.params.profile == noid_ivc_core::pcs::PcsProfile::BinaryHash;
    #[cfg(not(feature = "research-binary-hash"))]
    let record_rows = false;
    let mut builder = if record_rows {
        FieldR1csBuilder::new()
    } else {
        FieldR1csBuilder::new_witness_only()
    };
    let identity = MapIdentityTrace {
        matrix: alloc_flat_digest(&mut builder, &matrix),
        source: alloc_flat_digest(&mut builder, &compiled.source_identity()),
    };
    let native_root = alloc_flat_digest(&mut builder, &root.root);
    let lanes: Vec<_> = public
        .iter()
        .map(|&(_, value)| LinExpr::from_wire(builder.alloc_f128(value)))
        .collect();
    let proof_trace =
        ProofTrace::alloc(&mut builder, &shape, &proof, false).map_err(|_| V2Error::Layout)?;
    let channel_domain = if shared_transcript {
        b"compiled-state-joint-c1-v1".as_slice()
    } else {
        b"compiled-state-c1-v2".as_slice()
    };
    let mut channel = FsChannelUnionRecorder::new_c1(channel_domain);
    let replay = verify_with_joint_sidecar(
        &mut builder,
        &mut channel,
        &shape,
        &identity,
        &native_root,
        &lanes,
        &proof_trace,
        &sidecar,
        preparations.parent.vk(),
        preparations.block.vk(),
        shared_transcript,
    )
    .map_err(|_| V2Error::Layout)?;
    let values: Vec<_> = replay
        .claim
        .transcript_values()
        .iter()
        .map(|v| v.eval(builder.values()))
        .collect();
    if values != native.transcript_values() {
        return Err(V2Error::Layout);
    }
    let relation = channel.finish();
    let mut metrics = std::collections::BTreeMap::from([
        ("arithmetic_rows", builder.num_wires()),
        ("relation_transcript_permutations", relation.perms),
        (
            "independent_sidecar_permutations",
            replay.independent_sidecar.as_ref().map_or(0, |r| r.perms),
        ),
        ("sidecar_child_permutations", replay.sidecar_child.perms),
        ("deferred_pcs_paths", replay.pcs_paths.paths.len()),
        ("opening_query_ranges", replay.query_ranges.len()),
        ("bounded_relation_proof_bytes", encoded.len()),
    ]);
    if shared_transcript && root.params.profile == noid_ivc_core::pcs::PcsProfile::FixedCapacity {
        let before = builder.num_wires();
        let child = capture_scratch_recording(&replay.sidecar_child, &builder);
        let parent = capture_scratch_recording(&relation, &builder);
        let link_geometry = HistoryStepParentGeometry::single(
            &root.params,
            child.layout.clone(),
            parent.layout.clone(),
        )?;
        let pcs = RPcsProof {
            native: &proof.opening.basefold,
            params: &root.params,
            commitment_root: flat_digest_lanes(&root.root),
        };
        let columns = prepare_history_step_parent_columns(
            &mut builder,
            &[pcs],
            0,
            &link_geometry,
            vec![child],
            vec![parent],
        )?;
        let prepared = finalize_history_step_parent_region(
            &mut builder,
            columns,
            std::slice::from_ref(&replay.pcs_paths),
            &[LinExpr::constant(F128::ONE)],
            &[replay.sidecar_child],
            &[relation],
        )?;
        metrics.insert("attached_link_rows", builder.num_wires() - before);
        if let Some((leaf, path)) = prepared.vk().pcs() {
            metrics.insert("link_leaf_domain_log", leaf.w_log());
            metrics.insert("link_path_domain_log", path.w_log());
        }
        metrics.insert("link_transcript_domain_log", prepared.vk().rec_c().w_log());

        let before = builder.num_wires();
        let equation = native
            .fixed_map_equation(compiled)
            .map_err(|_| V2Error::Matrix)?;
        let folded = equation
            .prove_fold(compiled, None)
            .map_err(|_| V2Error::Matrix)?;
        let expected = equation
            .verify_fold(None, &folded)
            .map_err(|_| V2Error::Matrix)?;
        expected.discharge(compiled).map_err(|_| V2Error::Matrix)?;
        let absent =
            MapCarryTrace::alloc(&mut builder, &shape, None).map_err(|_| V2Error::Layout)?;
        let native_fold = MapFoldProofTrace::alloc(&mut builder, &folded);
        let gate = LinExpr::from_wire(builder.alloc_bool(false));
        let carry = verify_map_fold(
            &mut builder,
            &shape,
            &replay.claim,
            &gate,
            &absent,
            &native_fold,
        )
        .map_err(|_| V2Error::Layout)?;
        if carry.value.eval(builder.values()) != expected.value()
            || !carry
                .row_point
                .iter()
                .map(|x| x.eval(builder.values()))
                .eq(expected.row_point().iter().copied())
            || !carry
                .column_point
                .iter()
                .map(|x| x.eval(builder.values()))
                .eq(expected.column_point().iter().copied())
        {
            return Err(V2Error::Layout);
        }
        metrics.insert("attached_map_fold_rows", builder.num_wires() - before);
        metrics.insert("attached_parent_rows", builder.num_wires());
    }
    #[cfg(feature = "research-binary-hash")]
    if root.params.profile == noid_ivc_core::pcs::PcsProfile::BinaryHash {
        use crate::acceptance::trace::compiled_state::binary_paths;
        let before = builder.num_wires();
        let table =
            binary_paths::bind_paths(&mut builder, &replay.pcs_paths, &proof.opening.basefold)
                .map_err(|_| V2Error::Layout)?;
        metrics.insert("compression_table_rows", table.len());
        metrics.insert("path_binding_rows", builder.num_wires() - before);
        let before = builder.num_wires();
        let raw =
            binary_paths::stage_raw_view(&mut builder, &table, table.len().next_power_of_two())
                .map_err(|_| V2Error::Layout)?;
        metrics.insert("packed_table_source_cells", raw.len());
        metrics.insert("packed_table_source_rows", builder.num_wires() - before);
        let bytes = binary_paths::value_bytes(&builder, &table);
        let zeros = builder.zero_padding_ranges().to_vec();
        let products = builder.extension_product_rows().to_vec();
        let (parent, witness) = builder.build();
        if !parent.satisfies(&witness) {
            return Err(V2Error::Layout);
        }
        let view = noid_ivc_core::compiled_state::CompiledState::with_native_products(
            &parent,
            &zeros,
            &products,
            &[],
        )
        .and_then(|view| view.with_leading_field_view(raw.start, raw.len()))
        .and_then(|view| view.with_pcs_profile(root.params.profile))
        .map_err(|_| V2Error::Matrix)?;
        let source = view.pack(&witness).map_err(|_| V2Error::Matrix)?;
        if source[..raw.len()] != witness[raw] || !view.satisfies(&source) {
            return Err(V2Error::Matrix);
        }
        after_pack(&view, &source, &bytes)?;
        metrics.insert("linked_parent_source_log", view.layout().physical_log);
        metrics.insert("linked_parent_arithmetic_rows", parent.useful_rows);
        return Ok((metrics, Some(bytes)));
    }
    Ok((metrics, None))
}
struct Assembly {
    class: Class,
    builder: FieldR1csBuilder,
    block: SelectedZkBlockSlotsAssembly,
    parent: HistoryStepParentRegionPreparation,
    io_seal: DeferredHistoryStepIo,
    io: Vec<F128>,
    matrix: Option<HistoryStepMatrixLease>,
}

fn parent_selector(
    builder: &mut FieldR1csBuilder,
    authenticated: &LinExpr,
    class: Class,
    active: &[Class],
) -> Vec<LinExpr> {
    let selectors: Vec<_> = active
        .iter()
        .map(|arm| LinExpr::from_wire(builder.alloc_bool(class == *arm)))
        .collect();
    let mut total = LinExpr::zero();
    let mut code = LinExpr::zero();
    for (index, selector) in selectors.iter().enumerate() {
        total = total.add(selector);
        code = code.add(&selector.scale(f128_from_u128(active[index].wire_id() as u128)));
        for other in &selectors[..index] {
            let both = mul(builder, selector, other);
            pin_eq(builder, &both, &LinExpr::zero());
        }
    }
    pin_eq(builder, &total, &LinExpr::constant(F128::ONE));
    pin_eq(builder, authenticated, &code);
    selectors
}

#[cfg(test)]
mod selector_tests {
    use super::*;

    #[test]
    fn proof_hash_selector_binds_the_native_wire_id() {
        for claimed in [0, 1, 2, 3] {
            let mut builder = FieldR1csBuilder::new();
            let wire = builder.alloc_f128(f128_from_u128(claimed));
            let selectors = parent_selector(
                &mut builder,
                &LinExpr::from_wire(wire),
                Class::Native,
                &Class::PROOF_HASH_CLASSES,
            );
            assert_eq!(selectors.len(), 1);
            let (matrix, witness) = builder.build();
            assert_eq!(matrix.satisfies(&witness), claimed == 2);
        }
    }
}

/// Exact carry is part of the relation, including a previously used large
/// matrix after returning to small blocks. The inactive fold has no authority.
fn bind_lane(
    builder: &mut FieldR1csBuilder,
    cells: &[LinExpr],
    prev: &[LinExpr],
    lane: Lane,
    gate: &LinExpr,
    folded: &C1MatrixAccClaimTrace,
) {
    let outputs = folded
        .point
        .iter()
        .flat_map(|p| [&p.lo, &p.hi])
        .chain([&folded.value.lo, &folded.value.hi]);
    for (offset, value) in (lane.point..lane.live).zip(outputs) {
        let delta = mul(builder, gate, &value.add(&prev[offset]));
        pin_eq(builder, &cells[offset], &prev[offset].add(&delta));
    }
    let delta = mul(builder, gate, &prev[lane.live].add_const(F128::ONE));
    pin_eq(builder, &cells[lane.live], &prev[lane.live].add(&delta));
}

fn build_bank_block_prefix<const TIER: usize>(
    builder: &mut FieldR1csBuilder,
    config: V2Config,
    current: HistoryStepBlockInput<TIER>,
) -> (SelectedZkBlockSlotsAssembly, ParentSealTrace) {
    let HistoryStepBlockInput {
        start_accumulator,
        end_accumulator,
        components,
        authorization,
        sealed_header,
        parent_header,
        ..
    } = current;
    let parent_seal = ParentSealTrace::alloc(builder, &parent_header);
    let block = build_block_slots_selected_zk_prefix(
        builder,
        &start_accumulator,
        &end_accumulator,
        &components,
        &sealed_header,
        TIER,
        authorization,
        &parent_header,
        &parent_seal.block_id,
        BlockRelationProfile::ScheduledV2(config),
    );
    pin_eq(
        builder,
        &parent_seal.height,
        &block.slots().start_acc.height,
    );
    (block, parent_seal)
}

fn bind_bank_block_accumulators(
    builder: &mut FieldR1csBuilder,
    acc: usize,
    block: &SelectedZkBlockSlotsAssembly,
    parent_seal: &ParentSealTrace,
    cells: &[LinExpr],
    prev: &[LinExpr],
    gate: &LinExpr,
) {
    for lane in 0..2 {
        with_pin_gate(gate, || {
            pin_eq(
                builder,
                &parent_seal.semantic_id[lane],
                &prev[acc + 1 + lane],
            );
        });
        with_pin_gate(&cells[BASE], || {
            pin_eq(
                builder,
                &parent_seal.block_id[lane],
                &cells[ORIGIN_ID + lane],
            );
            pin_eq(
                builder,
                &parent_seal.semantic_id[lane],
                &cells[ORIGIN_ACC + 1 + lane],
            );
        });
    }
    for (index, start) in block.slots().start_acc.ordered_lanes().iter().enumerate() {
        with_pin_gate(gate, || pin_eq(builder, start, &prev[acc + index]));
        with_pin_gate(&cells[BASE], || {
            pin_eq(builder, start, &cells[ORIGIN_ACC + index]);
        });
    }
    for (index, end) in block.slots().end_acc.ordered_lanes().iter().enumerate() {
        pin_eq(builder, end, &cells[acc + index]);
    }
}

fn prepare_assembly<const TIER: usize>(
    runtime: &Runtime,
    prepared: PreparedParent<'_>,
    current: HistoryStepBlockInput<TIER>,
    frozen: bool,
    record_matrix_rows: bool,
) -> Result<Assembly, V2Error> {
    let PreparedParent {
        selected,
        current: class,
        envelopes,
        scratch,
        folds,
        io,
    } = prepared;
    let bank_config = runtime.bank.config();
    let active = bank_config.active_classes();
    let selected_position = bank_config.class_position(selected)?;
    bank_config.class_position(class)?;
    let shared_m24 = bank_config.shared_m24() && bank_config.is_active(Class::Large);
    let config = runtime.bank.config().class(class);
    if config.pages() != TIER {
        return Err(V2Error::Runtime);
    }
    let matrix = if frozen {
        None
    } else {
        Some(runtime.load_matrix(class)?)
    };
    let mut builder = if record_matrix_rows {
        FieldR1csBuilder::new()
    } else {
        FieldR1csBuilder::new_witness_only()
    };
    if std::env::var_os("NOID_PRODUCT_OBSERVATIONS").is_some() {
        builder.observe_symbolic_products(65536);
    }
    if runtime.bank.config().product_aliases() {
        builder.enable_symbolic_product_aliases();
    }
    if runtime.bank.config().reuses_linear_rows() {
        builder.enable_reused_linear_rows();
    }
    if runtime.bank.config().fused_pins() {
        builder.enable_fused_boolean_pins();
    }
    let mut row_ledger = 0;
    let acc = bank_config.accumulator_start();
    let (cells, io_seal) =
        allocate_deferred_history_step_io(&mut builder, &bank_config.io_spec(), &io, acc);
    let gate = cells[BASE].add_const(F128::ONE);
    for inactive in Class::ALL
        .into_iter()
        .filter(|c| !bank_config.is_active(*c))
    {
        let lane = Lane::for_class(bank_config, inactive);
        for cell in &cells[lane.point..=lane.live] {
            pin_eq(&mut builder, cell, &LinExpr::zero());
        }
    }
    let boolean = mul(&mut builder, &cells[BASE], &gate);
    pin_eq(&mut builder, &boolean, &LinExpr::zero());
    pin_eq(
        &mut builder,
        &cells[TIP_CLASS],
        &LinExpr::constant(f128_from_u128(class.wire_id() as u128)),
    );
    let params = Class::ALL.map(|c| runtime.bank.config().class(c).pcs_params());
    let r_proofs: Vec<_> = active
        .iter()
        .enumerate()
        .map(|(position, c)| RPcsProof {
            native: &envelopes[position].proof().field.pcs_open,
            params: &params[c.index()],
            commitment_root: flat_digest_lanes(&envelopes[position].proof().commitment.root),
        })
        .collect();
    let (children, parents): (Vec<_>, Vec<_>) =
        scratch.into_iter().map(|s| (s.child, s.parent)).unzip();
    let mut columns = prepare_history_step_parent_columns(
        &mut builder,
        &r_proofs,
        selected_position,
        &runtime.parts.geometry,
        children,
        parents,
    )?;
    crate::acceptance::row_ledger_mark(&builder, &mut row_ledger, "bank: IO and parent columns");
    let (block, parent_seal) = build_bank_block_prefix(&mut builder, config, current);
    pin_eq(
        &mut builder,
        &cells[ORIGIN_ACC],
        &LinExpr::constant(flat_of(noid_core::Block128(
            (config.activation_height() - 1) as u128,
        ))),
    );
    crate::acceptance::row_ledger_mark(&builder, &mut row_ledger, "bank: complete block prefix");
    let roots = envelopes
        .iter()
        .map(|e| alloc_flat_digest(&mut builder, &e.proof().commitment.root))
        .collect::<Vec<_>>();
    let prev = envelopes[selected_position]
        .proof()
        .io
        .iter()
        .map(|v| LinExpr::from_wire(builder.alloc_f128(*v)))
        .collect::<Vec<_>>();
    let selectors = parent_selector(&mut builder, &prev[TIP_CLASS], selected, active);
    // The entire ordered bank and sealed legacy boundary are inherited.
    for index in BANK..POINT {
        pin_eq(&mut builder, &cells[index], &prev[index]);
    }
    let mut obligations = Vec::new();
    let mut recorded_children = Vec::new();
    let mut recorded_parents = Vec::new();
    let mut shared = None;
    for (position, &arm) in active.iter().enumerate() {
        let slot = arm.index();
        let entry = runtime.bank.config().class(arm);
        let envelope = envelopes[position].proof();
        let arm_gate = mul(&mut builder, &gate, &selectors[position]);
        let replay = if shared_m24 && arm != Class::Small {
            if arm == Class::Large {
                shared = Some(
                    shared_parent::replay_shared(
                        &mut builder,
                        runtime,
                        selected,
                        &gate,
                        selectors
                            .as_slice()
                            .try_into()
                            .map_err(|_| V2Error::Runtime)?,
                        &prev,
                        &roots,
                        envelopes
                            .as_slice()
                            .try_into()
                            .map_err(|_| V2Error::Runtime)?,
                    )?
                    .map(Some),
                );
            }
            shared.as_mut().ok_or(V2Error::Runtime)?[slot - 1]
                .take()
                .ok_or(V2Error::Runtime)?
        } else {
            let proof = C1FieldR1csProofTrace::alloc_shape_mode(
                &mut builder,
                &envelope.field,
                &entry.shape(),
                &params[slot],
                false,
            );
            let mut arm_obligations = PcsWalkObligations::default();
            let mut recorder = BaseSelectableParentRecorder::new_c1(PROOF_DOMAIN);
            let mut child = None;
            let mut error = None;
            let (_, fresh) = with_pin_gate(&arm_gate, || {
                verify_field_c1_trace_deferred_region_with_post_commit_context_expr(
                    &mut builder,
                    &mut recorder,
                    &entry.shape(),
                    &params[slot],
                    &[
                        prev[MATRIX + 2 * slot].clone(),
                        prev[MATRIX + 2 * slot + 1].clone(),
                    ],
                    &roots[position],
                    &proof,
                    &runtime.bank.config().io_spec(),
                    &prev,
                    &[
                        prev[POST + 2 * slot].clone(),
                        prev[POST + 2 * slot + 1].clone(),
                    ],
                    Some(&mut arm_obligations),
                    |builder, context| match verify_joint_c1_region_sidecar_trace_post_commit(
                        builder,
                        context,
                        &runtime.parts.parent_vk,
                        runtime.parts.block_vk(arm),
                        &envelope.sidecar,
                    ) {
                        Ok(recording) => child = Some(recording),
                        Err(e) => error = Some(e),
                    },
                )
            });
            if let Some(error) = error {
                return Err(error.into());
            }
            shared_parent::ArmReplay {
                fresh,
                obligations: arm_obligations,
                child: child.ok_or(V2Error::Layout)?,
                parent: recorder.finish(),
            }
        };
        let shared_parent::ArmReplay {
            fresh,
            obligations: arm_obligations,
            child,
            parent,
        } = replay;
        obligations.push(arm_obligations);
        recorded_children.push(child);
        recorded_parents.push(parent);
        let lane = Lane::for_class(bank_config, arm);
        let incoming = C1MatrixAccClaimTrace {
            point: prev[lane.point..lane.value]
                .chunks_exact(2)
                .map(|x| ExtExpr::new(x[0].clone(), x[1].clone()))
                .collect(),
            value: ExtExpr::new(prev[lane.value].clone(), prev[lane.value + 1].clone()),
        };
        let fold = C1MatrixFoldProofTrace::alloc(&mut builder, &folds[slot], entry.outer_m());
        let mut channel = FsChannelTrace::new_c1(&mut builder, FOLD_DOMAIN);
        channel.observe_label(&mut builder, ROUTE_DOMAIN);
        channel.observe_lanes(&mut builder, 1, std::slice::from_ref(&prev[TIP_CLASS]));
        let outgoing = with_pin_gate(&arm_gate, || {
            verify_matrix_claim_fold_c1_trace(
                &mut builder,
                &mut channel,
                entry.shape().k_log,
                entry.shape().k_skip,
                &fresh,
                &incoming,
                &prev[lane.live],
                &fold,
            )
        });
        bind_lane(&mut builder, &cells, &prev, lane, &arm_gate, &outgoing);
        crate::acceptance::row_ledger_mark(
            &builder,
            &mut row_ledger,
            &format!("bank: parent verifier and fold {arm:?}"),
        );
        // A new origin cannot import an unchecked v2 matrix claim.
        with_pin_gate(&cells[BASE], || {
            for cell in &cells[lane.point..=lane.live] {
                pin_eq(&mut builder, cell, &LinExpr::zero());
            }
        });
    }
    if shared_m24 {
        columns.align_shared_replay_hints(&builder, &recorded_children, &recorded_parents)?;
    }
    let finalize = if shared_m24 {
        crate::acceptance::trace::r_pcs_region::finalize_shared_history_step_parent_region
    } else {
        finalize_history_step_parent_region
    };
    let parent = with_pin_gate(&gate, || {
        finalize(
            &mut builder,
            columns,
            &obligations,
            &selectors,
            &recorded_children,
            &recorded_parents,
        )
    })?;
    crate::acceptance::row_ledger_mark(
        &builder,
        &mut row_ledger,
        "bank: parent column finalization",
    );
    bind_bank_block_accumulators(
        &mut builder,
        acc,
        &block,
        &parent_seal,
        &cells,
        &prev,
        &gate,
    );
    Ok(Assembly {
        class,
        builder,
        block,
        parent,
        io_seal,
        io,
        matrix,
    })
}

enum AssemblyOutput {
    Frozen(FrozenV2),
    Built(Built),
}

fn finish_assembly(
    runtime: &Runtime,
    assembly: Assembly,
    header: &BlockHeader,
    end: &ChainAccumulator,
) -> Result<AssemblyOutput, V2Error> {
    finish_assembly_with_tail(runtime, assembly, header, end, |_| ()).map(|(output, ())| output)
}

fn finish_assembly_with_tail<T>(
    runtime: &Runtime,
    assembly: Assembly,
    header: &BlockHeader,
    end: &ChainAccumulator,
    append: impl FnOnce(&mut FieldR1csBuilder) -> T,
) -> Result<(AssemblyOutput, T), V2Error> {
    let Assembly {
        class,
        mut builder,
        mut block,
        parent,
        io_seal,
        mut io,
        matrix,
    } = assembly;
    let config = runtime.bank.config().class(class);
    io_seal.seal(
        &mut builder,
        &mut io,
        runtime.bank.config().accumulator_start(),
        end,
    )?;
    block
        .seal_direct_tail(&mut builder, header, end)
        .map_err(|_| V2Error::Boundary)?;
    let tail = append(&mut builder);
    if let Some(stats) = builder.product_observation() {
        eprintln!("[products] class={class:?} products={} eligible={} repeated={} clears={} maximum_entries={} nested_bytes={}",stats.products,stats.eligible,stats.repeated,stats.clear_count,stats.maximum_entries,stats.nested_bytes);
        if builder.uses_fused_boolean_pins() {
            eprintln!(
                "[fused-pins] class={class:?} stats={:?}",
                builder.boolean_pin_observation()
            );
        }
        eprintln!(
            "[linear-pins] class={class:?} reused={}",
            builder.reused_linear_pins()
        );
        eprintln!(
            "[product-aliases] class={class:?} stats={:?}",
            builder.product_alias_observation()
        );
    }
    let used = builder.num_wires();
    let limit = 1usize << config.outer_m();
    if used > limit {
        return Err(V2Error::Shape { used, limit });
    }
    let block = finalize_selected_zk_block_region(block, config.outer_m())?;
    let preparations = Preparations { parent, block };
    match matrix {
        None => {
            let zero_padding_ranges = builder.canonical_zero_ranges();
            let extension_product_rows = builder.extension_product_rows().to_vec();
            let (matrix, witness) = builder.build();
            let (matrix, witness) =
                crate::acceptance::expand_empty_field_tail(matrix, witness, config.shape());
            Ok((
                AssemblyOutput::Frozen(FrozenV2 {
                    matrix,
                    witness,
                    preparations,
                    zero_padding_ranges,
                    extension_product_rows,
                }),
                tail,
            ))
        }
        Some(matrix) => {
            let (_, mut witness) = builder.build_witness_only();
            witness.resize(limit, F128::ZERO);
            if used != matrix.useful_rows()
                || preparations.parent.vk() != runtime.parts.parent_vk()
                || preparations.block.vk() != runtime.parts.block_vk(class)
            {
                return Err(V2Error::Runtime);
            }
            runtime.bank.parse(&io)?;
            Ok((
                AssemblyOutput::Built(Built {
                    class,
                    matrix,
                    witness,
                    io,
                    preparations,
                }),
                tail,
            ))
        }
    }
}

pub fn assemble_frozen<const TIER: usize>(
    runtime: &Runtime,
    class: Class,
    origin: &Origin,
    parent: Option<&Terminal>,
    current: HistoryStepBlockInput<TIER>,
) -> Result<FrozenV2, V2Error> {
    let prepared = prepare_parent(runtime, class, origin, parent, &current)?;
    let header = current.sealed_header;
    let end = current.end_accumulator.clone();
    let assembly = prepare_assembly(runtime, prepared, current, true, true)?;
    match finish_assembly(runtime, assembly, &header, &end)? {
        AssemblyOutput::Frozen(frozen) => Ok(frozen),
        _ => unreachable!("frozen assembly"),
    }
}

/// Assemble a synthetic origin body and return the wire range of its supplied compression table.
#[cfg(all(
    feature = "research-capacity-fixtures",
    feature = "research-binary-hash"
))]
pub fn research_assemble_frozen_with_table<const TIER: usize>(
    runtime: &Runtime,
    origin: &Origin,
    current: HistoryStepBlockInput<TIER>,
    table: &[[u128; noid_ivc_core::compiled_state::blake3_compression::proof::IO_WORDS]],
) -> Result<(FrozenV2, std::ops::Range<usize>), V2Error> {
    let prepared = prepare_parent(runtime, Class::Native, origin, None, &current)?;
    let header = current.sealed_header;
    let end = current.end_accumulator.clone();
    let assembly = prepare_assembly(runtime, prepared, current, true, true)?;
    let (built, range) = finish_assembly_with_tail(runtime, assembly, &header, &end, |builder| {
        append_research_compression_table(builder, table)
    })?;
    match built {
        AssemblyOutput::Frozen(frozen) => Ok((frozen, range)),
        _ => unreachable!("frozen assembly"),
    }
}

#[cfg(all(
    feature = "research-capacity-fixtures",
    feature = "research-binary-hash"
))]
fn append_research_compression_table(
    builder: &mut FieldR1csBuilder,
    table: &[[u128; noid_ivc_core::compiled_state::blake3_compression::proof::IO_WORDS]],
) -> std::ops::Range<usize> {
    use noid_ivc_core::compiled_state::blake3_compression::proof::IO_WORDS;
    let start = builder.num_wires();
    for column in 0..IO_WORDS {
        for row in table {
            builder.alloc_stable_f128(f128_from_u128(row[column]));
        }
    }
    start..builder.num_wires()
}

pub fn derive_assembled_block_vk<const TIER: usize>(
    runtime: &Runtime,
    class: Class,
    origin: &Origin,
    parent: Option<&Terminal>,
    current: HistoryStepBlockInput<TIER>,
) -> Result<(BlockRegionSidecarVk, usize), V2Error> {
    let prepared = prepare_parent(runtime, class, origin, parent, &current)?;
    let header = current.sealed_header;
    let end = current.end_accumulator.clone();
    let Assembly {
        mut builder,
        mut block,
        parent,
        io_seal,
        mut io,
        matrix,
        ..
    } = prepare_assembly(runtime, prepared, current, true, false)?;
    if matrix.is_some() || parent.vk() != runtime.parts.parent_vk() {
        return Err(V2Error::Runtime);
    }
    io_seal.seal(
        &mut builder,
        &mut io,
        runtime.bank.config().accumulator_start(),
        &end,
    )?;
    block
        .seal_direct_tail(&mut builder, &header, &end)
        .map_err(|_| V2Error::Boundary)?;
    let used = builder.num_wires();
    let limit = 1usize << runtime.bank.config().class(class).outer_m();
    if std::env::var_os("NOIDH_EXTENSION_CENSUS").is_some() {
        eprintln!(
            "[extension-census] rows={used} {:?}",
            builder.product_alias_observation()
        );
    }
    if used > limit {
        return Err(V2Error::Shape { used, limit });
    }
    let block =
        finalize_selected_zk_block_region(block, runtime.bank.config().class(class).outer_m())?;
    let vk = block.vk().clone();
    let (count, _) = builder.build_witness_only();
    if count != used {
        return Err(V2Error::Runtime);
    }
    Ok((vk, used))
}

#[must_use = "dropping this value cancels the unsealed block attempt"]
pub struct PreparedForPow {
    assembly: Assembly,
    header: BlockHeader,
    parent_header: BlockHeader,
    start: ChainAccumulator,
}

pub fn prepare_for_pow<const TIER: usize>(
    runtime: &Runtime,
    class: Class,
    origin: &Origin,
    parent: Option<&Terminal>,
    current: HistoryStepBlockInput<TIER>,
) -> Result<PreparedForPow, V2Error> {
    let timing = std::env::var_os("NOIDH_CANDIDATE_TIMING").is_some();
    let started = std::time::Instant::now();
    if current.sealed_header.nonce != 0 {
        return Err(V2Error::Boundary);
    }
    let prepared = prepare_parent(runtime, class, origin, parent, &current)?;
    if timing {
        eprintln!(
            "[candidate-witness] parent replay and matrix fold: {:.2} ms",
            started.elapsed().as_secs_f64() * 1000.
        );
    }
    let header = current.sealed_header;
    let parent_header = current.parent_header;
    let start = current.start_accumulator.clone();
    let started = std::time::Instant::now();
    let assembly = prepare_assembly(runtime, prepared, current, false, false)?;
    if timing {
        eprintln!(
            "[candidate-witness] State and recursive witness: {:.2} ms",
            started.elapsed().as_secs_f64() * 1000.
        );
    }
    Ok(PreparedForPow {
        assembly,
        header,
        parent_header,
        start,
    })
}
impl PreparedForPow {
    pub fn retained_witness_bytes(&self) -> usize {
        self.assembly.builder.retained_witness_bytes()
    }
    pub fn seal_nonce(mut self, runtime: &Runtime, nonce: u128) -> Result<Built, V2Error> {
        self.header.nonce = nonce;
        let end = self
            .start
            .advance(&self.parent_header, &self.header)
            .map_err(|_| V2Error::Boundary)?;
        match finish_assembly(runtime, self.assembly, &self.header, &end)? {
            AssemblyOutput::Built(built) => Ok(built),
            _ => unreachable!("witness assembly"),
        }
    }

    #[cfg(all(
        feature = "research-capacity-fixtures",
        feature = "research-binary-hash"
    ))]
    pub fn research_seal_with_table(
        mut self,
        runtime: &Runtime,
        nonce: u128,
        table: &[[u128; noid_ivc_core::compiled_state::blake3_compression::proof::IO_WORDS]],
    ) -> Result<Built, V2Error> {
        self.header.nonce = nonce;
        let end = self
            .start
            .advance(&self.parent_header, &self.header)
            .map_err(|_| V2Error::Boundary)?;
        let (built, _) =
            finish_assembly_with_tail(runtime, self.assembly, &self.header, &end, |builder| {
                append_research_compression_table(builder, table)
            })?;
        match built {
            AssemblyOutput::Built(built) => Ok(built),
            _ => unreachable!("witness assembly"),
        }
    }
}

pub fn prove_built(
    runtime: &Runtime,
    built: &Built,
    cancellation: &std::sync::atomic::AtomicBool,
) -> Result<Terminal, V2Error> {
    if cancellation.load(std::sync::atomic::Ordering::Acquire) {
        return Err(V2Error::Cancelled);
    }
    let class = built.class;
    let config = runtime.bank.config().class(class);
    runtime.bank.authenticate(class, &built.matrix)?;
    if runtime.bank.parse(&built.io)?.class != class {
        return Err(V2Error::Io);
    }
    if built.preparations.parent.vk() != runtime.parts.parent_vk()
        || built.preparations.block.vk() != runtime.parts.block_vk(class)
    {
        return Err(V2Error::Runtime);
    }
    let params = config.pcs_params();
    let spec = runtime.bank.config().io_spec();
    macro_rules! prove {
        ($function:path, $matrix:expr) => {{
            let parent = built.preparations.parent.certified_c1_prover_plan()?;
            let block = built.preparations.block.certified_c1_prover_plan()?;
            let mut channel = FsLaneChallenger::new_c1(PROOF_DOMAIN);
            $function(
                $matrix,
                &built.witness,
                &params,
                &spec,
                &built.io,
                &runtime.bank.post_commit_digest(class),
                cancellation,
                &mut channel,
                |context| -> Result<JointC1RegionSidecarProof, RegionSidecarError> {
                    let (proof, claims) = crate::region_sidecar::prove_joint_c1_region_sidecar(
                        &parent,
                        &block,
                        context.witness(),
                        context,
                    )?;
                    context.append_c1_claims(claims);
                    Ok(proof)
                },
            )
            .map_err(|_| V2Error::Cancelled)
        }};
    }
    let (field, sidecar, commitment, _) = match &built.matrix {
        HistoryStepMatrixLease::Resident(m) => prove!(
            prove_field_c1_with_public_io_and_post_commit_context_cancellable,
            m.as_ref()
        ),
        HistoryStepMatrixLease::Compact(m) => prove!(
            prove_field_compact_c1_with_public_io_and_post_commit_context_cancellable,
            m.as_ref()
        ),
    }?;
    if cancellation.load(std::sync::atomic::Ordering::Acquire) {
        return Err(V2Error::Cancelled);
    }
    Ok(Terminal {
        class,
        proof: V2Proof {
            field,
            commitment,
            io: built.io.clone(),
            sidecar: sidecar?,
        },
    })
}
