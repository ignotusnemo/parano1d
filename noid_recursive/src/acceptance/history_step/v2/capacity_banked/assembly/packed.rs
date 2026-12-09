// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use super::*;
use crate::acceptance::history_step::relation::allocate_deferred_history_step_io_and_range;
use crate::acceptance::history_step::wire::{decode_f128_vec, encode_f128_vec, Reader};
use crate::acceptance::{
    history_step::wire::compiled::shared as shared_codec,
    history_step::{shape_only_packed_state_with_paths, CompressionIoLayout, PackedStateWithPaths},
    trace::compiled_state::{
        binary_sidecar::{
            shared, stage_packed_parent_at, verify_native, BlockWalkReplay, PackedParentInstance,
            Shape,
        },
        MapCarryTrace, MapIdentityTrace, VerifierShape,
    },
};
use crate::region_sidecar::{
    decode_joint_c1_region_sidecar_canonical, shape_only_joint_c1_region_sidecar_proof,
};
use noid_chain::history_step::{HistoryStepTerminalMetadata, HISTORY_STEP_TERMINAL_BINDING_BYTES};
use noid_ivc_core::compiled_state::{
    blake3_compression::proof::{Circuit, IO_WORDS},
    proof,
    split::{AccumulatedMapClaim, MapLayout},
    CompiledState,
};

pub struct PackedAncestryShape<'a> {
    source: &'a CompiledState<'a>,
    circuit: &'a Circuit,
    parent: &'a LinkRegionSidecarVk,
    block: &'a BlockRegionSidecarVk,
    table_start: Option<usize>,
    shared_compression: bool,
    parallel_body_start: Option<usize>,
    pinned_verifier: Option<([u8; 32], VerifierShape)>,
}

impl<'a> PackedAncestryShape<'a> {
    pub fn new(
        source: &'a CompiledState<'a>,
        circuit: &'a Circuit,
        parent: &'a LinkRegionSidecarVk,
        block: &'a BlockRegionSidecarVk,
    ) -> Self {
        Self {
            source,
            circuit,
            parent,
            block,
            table_start: None,
            shared_compression: parent.pcs().is_none(),
            parallel_body_start: None,
            pinned_verifier: None,
        }
    }

    pub fn with_table_start(mut self, start: Option<usize>) -> Self {
        self.table_start = start;
        self
    }

    pub fn with_parallel_body_start(mut self, start: Option<usize>) -> Self {
        self.parallel_body_start = start;
        self
    }

    pub fn with_shared_compression(mut self) -> Self {
        self.shared_compression = true;
        self
    }

    /// Resolve the immutable region selectors once for an authenticated bank.
    pub fn with_pinned_verifier(mut self, runtime: &Runtime) -> Result<Self, V2Error> {
        check_packed_bank(runtime, self.source, self.circuit)?;
        if self.shared_compression != self.parent.pcs().is_none()
            || runtime.parts.parent_vk() != self.parent
            || runtime.parts.block_vk(Class::Native) != self.block
        {
            return Err(V2Error::Runtime);
        }
        self.pinned_verifier = Some((runtime.bank().digest(), self.derive_verifier(runtime)?));
        Ok(self)
    }

    fn derive_verifier(&self, runtime: &Runtime) -> Result<VerifierShape, V2Error> {
        let bank = runtime.bank();
        let spec = bank.config().io_spec();
        let start = spec.io_slice.start();
        let public = (start..start + spec.io_len).collect::<Vec<_>>();
        VerifierShape::with_joint_region_lanes(
            self.source,
            &public,
            self.parent,
            self.block,
            bank.matrix_digest(Class::Native),
            bank.post_commit_digest(Class::Native),
        )
        .map_err(|_| V2Error::Layout)
    }
}

pub struct PackedPredecessor<'a> {
    pub io: &'a [F128],
    packet: &'a PackedPacket,
    region: &'a [u8],
}

enum PackedPacket {
    Separate(PackedStateWithPaths),
    Shared(shared::SharedStateProof),
}

pub struct PackedTerminal {
    io: Vec<F128>,
    packet: PackedPacket,
    region: Vec<u8>,
}

const PACKED_TERMINAL_MAGIC: &[u8; 8] = b"NOIDPN01";

pub struct SharedStateMeasurement {
    pub prove_ms: f64,
    pub verify_with_decode_ms: f64,
    pub terminal_bytes: usize,
    pub terminal_max_bytes: usize,
    pub state_bytes: usize,
    pub bit_views: usize,
    pub replay_ms: f64,
    pub replay_rows: usize,
}

impl Built {
    /// Compare a shared State component on this exact assembled block witness.
    pub fn research_measure_shared_compression(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<SharedStateMeasurement, String> {
        use crate::acceptance::{
            history_step::wire::compiled::shared as codec,
            trace::compiled_state::binary_sidecar::shared,
        };
        let err = |error: V2Error| format!("{error:?}");
        check_packed_bank(runtime, compiled, circuit).map_err(err)?;
        let (_, incoming) = terminal_inputs(runtime, compiled, &self.io).map_err(err)?;
        let start = runtime.bank.config().io_spec().io_slice.start();
        let public: Vec<_> = self
            .io
            .iter()
            .copied()
            .enumerate()
            .map(|(index, value)| (start + index, value))
            .collect();
        let started = std::time::Instant::now();
        let (packet, region, expected) = shared::prove(
            compiled,
            circuit,
            &self.witness,
            &public,
            incoming.as_ref(),
            || (),
            |channel, ()| self.research_prove_hash_sidecar(channel).map_err(err),
        )?;
        let prove_ms = started.elapsed().as_secs_f64() * 1_000.0;
        let bytes = codec::encode(compiled, circuit, &packet).map_err(|error| error.to_string())?;
        let payload = wire::encode_packed_payload(wire::SHARED, &bytes, &region)
            .map_err(err)?
            .len();
        let started = std::time::Instant::now();
        let decoded =
            codec::decode(compiled, circuit, &bytes).map_err(|error| error.to_string())?;
        let verify = |packet: &shared::SharedStateProof| {
            shared::verify(
                compiled,
                circuit,
                &public,
                packet,
                incoming.as_ref(),
                |channel| {
                    self.research_verify_hash_sidecar(&region, channel)
                        .map_err(err)
                },
            )
        };
        let actual = verify(&decoded)?;
        let verify_with_decode_ms = started.elapsed().as_secs_f64() * 1_000.0;
        if actual != expected || codec::decode(compiled, circuit, &bytes[..bytes.len() - 1]).is_ok()
        {
            return Err("shared State receipt roundtrip".into());
        }
        let bit_views = decoded.state.opening.bit_slices.len();
        let started = std::time::Instant::now();
        let base = PackedAncestryShape::new(
            compiled,
            circuit,
            runtime.parts.parent_vk(),
            runtime.parts.block_vk(Class::Native),
        );
        let shape = base.derive_verifier(runtime).map_err(err)?;
        let link = runtime.parts.parent_vk();
        let block = runtime.parts.block_vk(Class::Native);
        let joint = decode_joint_c1_region_sidecar_canonical(
            link,
            block,
            compiled.layout().original_log,
            &region,
        )
        .map_err(|error| format!("{error:?}"))?;
        let mut builder = FieldR1csBuilder::new();
        let bank = MapIdentityTrace {
            matrix: crate::acceptance::trace::self_verify::const_flat_digest(
                &runtime.bank().matrix_digest(Class::Native),
            ),
            source: crate::acceptance::trace::self_verify::const_flat_digest(
                &runtime.bank().post_commit_digest(Class::Native),
            ),
        };
        let public_trace = public
            .iter()
            .map(|&(_, value)| LinExpr::from_wire(builder.alloc_f128(value)))
            .collect::<Vec<_>>();
        let incoming_live = LinExpr::constant(if incoming.is_some() {
            F128::ONE
        } else {
            F128::ZERO
        });
        let incoming_trace = MapCarryTrace::alloc(&mut builder, &shape, incoming.as_ref())
            .map_err(|error| format!("{error:?}"))?;
        let replay = shared::replay_shared_state(
            &mut builder,
            &shape,
            circuit,
            &bank,
            &public_trace,
            &incoming_live,
            &incoming_trace,
            &decoded,
            Some(BlockWalkReplay {
                link,
                block,
                joint: &joint,
            }),
        )
        .map_err(|error| format!("{error:?}"))?;
        let table = shared::stage_shared_state_paths(&mut builder, &replay, &decoded)
            .map_err(|error| format!("{error:?}"))?;
        let link = shared::attach_shared_replay_link(&mut builder, &replay)
            .map_err(|error| format!("{error:?}"))?;
        if link.domains()[..2] != [0, 0] {
            return Err("shared State replay requires an independent PCS".into());
        }
        let equals = |expressions: &[ExtExpr], values: &[noid_ivc_core::field::F256]| {
            expressions.len() == values.len()
                && expressions
                    .iter()
                    .zip(values)
                    .all(|(expression, &value)| expression.eval(builder.values()) == value)
        };
        if table.len() != IO_WORDS << circuit.batch_log()
            || !equals(&replay.outgoing.row_point, expected.row_point())
            || !equals(&replay.outgoing.column_point, expected.column_point())
            || replay.outgoing.value.eval(builder.values()) != expected.value()
        {
            return Err("shared State recursive replay differs from native carry".into());
        }
        let (matrix, witness) = builder.build();
        let replay_ms = started.elapsed().as_secs_f64() * 1_000.0;
        if !matrix.satisfies(&witness) {
            return Err("shared State recursive replay has an unsatisfied row".into());
        }
        let replay_rows = matrix.useful_rows;
        let mut substituted = decoded;
        substituted.compression.evaluations[0] += noid_ivc_core::field::F256::ONE;
        if verify(&substituted).is_ok() {
            return Err("substituted shared compression evaluation accepted".into());
        }
        let frame = PACKED_TERMINAL_MAGIC.len() + 32 + 16 * self.io.len();
        let state_bound = codec::max_bytes(compiled, circuit).map_err(|error| error.to_string())?;
        Ok(SharedStateMeasurement {
            prove_ms,
            verify_with_decode_ms,
            terminal_bytes: frame + payload,
            terminal_max_bytes: frame + 5 + state_bound + region.len(),
            state_bytes: bytes.len(),
            bit_views,
            replay_ms,
            replay_rows,
        })
    }
}

impl PackedTerminal {
    pub fn claimed_origin(&self, runtime: &Runtime) -> Result<Origin, V2Error> {
        let origin = runtime.bank().parse(&self.io)?.origin;
        origin.check(runtime.bank())?;
        Ok(origin)
    }

    pub fn prove_built(
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        built: Built,
    ) -> Result<Self, V2Error> {
        check_packed_bank(runtime, compiled, circuit)?;
        let HistoryStepMatrixLease::Resident(matrix) = &built.matrix else {
            return Err(V2Error::Matrix);
        };
        if !std::ptr::eq(compiled.matrix(), matrix.as_ref())
            || runtime.parts.parent_vk() != built.preparations.parent.vk()
            || runtime.parts.block_vk(Class::Native) != built.preparations.block.vk()
        {
            return Err(V2Error::Runtime);
        }
        let spec = runtime.bank.config().io_spec();
        let start = spec.io_slice.start();
        let Built {
            io,
            witness,
            preparations,
            ..
        } = built;
        let (_, incoming) = terminal_inputs(runtime, compiled, &io)?;
        let public = io
            .iter()
            .copied()
            .enumerate()
            .map(|(i, v)| (start + i, v))
            .collect::<Vec<_>>();
        let (packet, region) = if runtime.parts.parent_vk().pcs().is_none() {
            let parent = preparations.parent.certified_c1_prover_plan()?;
            let block = preparations.block.certified_c1_prover_plan()?;
            let (packet, joint, _) = shared::prove(
                compiled,
                circuit,
                &witness,
                &public,
                incoming.as_ref(),
                || crate::region_sidecar::prepare_joint_c1_checkpoints(&parent, &block),
                |channel, checkpoints| {
                    crate::region_sidecar::prove_joint_c1_region_sidecar_with_checkpoints(
                        &parent,
                        &block,
                        &witness,
                        channel,
                        Some(checkpoints),
                    )
                    .map_err(|error| error.to_string())
                },
            )
            .map_err(|error| {
                eprintln!("shared State proof: {error}");
                V2Error::Matrix
            })?;
            let region = crate::region_sidecar::encode_joint_c1_region_sidecar_canonical(
                preparations.parent.vk(),
                preparations.block.vk(),
                compiled.layout().original_log,
                &joint,
            )?;
            (PackedPacket::Shared(packet), region)
        } else {
            let source = compiled.pack(&witness).map_err(|_| V2Error::Matrix)?;
            let (packet, region, _) = prove_packed_body_with_regions(
                &preparations,
                &witness,
                compiled,
                circuit,
                &source,
                &public,
                incoming.as_ref(),
            )?;
            (PackedPacket::Separate(packet), region)
        };
        Ok(Self { io, packet, region })
    }

    pub fn predecessor(&self) -> PackedPredecessor<'_> {
        PackedPredecessor {
            io: &self.io,
            packet: &self.packet,
            region: &self.region,
        }
    }

    pub fn encode_payload(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<Vec<u8>, V2Error> {
        check_packed_bank(runtime, compiled, circuit)?;
        match (&self.packet, runtime.parts.parent_vk().pcs().is_none()) {
            (PackedPacket::Separate(packet), false) => {
                encode_packed_block_payload(runtime, compiled, circuit, packet, &self.region)
            }
            (PackedPacket::Shared(packet), true) => {
                let (state_bound, region_len, _) =
                    wire::packed_payload_bounds(runtime, compiled, circuit)?;
                let state = shared_codec::encode(compiled, circuit, packet)?;
                if state.len() > state_bound || self.region.len() != region_len {
                    return Err(V2Error::Io);
                }
                wire::encode_packed_payload(wire::SHARED, &state, &self.region)
            }
            _ => Err(V2Error::Runtime),
        }
    }

    pub fn decode_payload(
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        io: Vec<F128>,
        payload: &[u8],
    ) -> Result<Self, V2Error> {
        check_packed_bank(runtime, compiled, circuit)?;
        runtime.bank.parse(&io)?;
        let (packet, region) = if runtime.parts.parent_vk().pcs().is_none() {
            let bounds = wire::packed_payload_bounds(runtime, compiled, circuit)?;
            let (packet, region) =
                wire::decode_packed_payload(wire::SHARED, payload, bounds, |bytes| {
                    Ok(shared_codec::decode(compiled, circuit, bytes)?)
                })?;
            (PackedPacket::Shared(packet), region)
        } else {
            let (packet, region) =
                decode_packed_block_payload(runtime, compiled, circuit, payload)?;
            (PackedPacket::Separate(packet), region)
        };
        Ok(Self { io, packet, region })
    }

    /// Full terminal bound including the chain-level metadata and public IO.
    pub fn max_transport_bytes(
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<usize, V2Error> {
        let payload = packed_block_payload_max_bytes(runtime, compiled, circuit)?;
        Ok(Self::transport_prefix_len(runtime) + payload)
    }

    fn transport_prefix_len(runtime: &Runtime) -> usize {
        let head = if runtime.parts.parent_vk().pcs().is_none() {
            HISTORY_STEP_TERMINAL_BINDING_BYTES
        } else {
            PACKED_TERMINAL_MAGIC.len()
        };
        head + 32 + 16 * runtime.bank().config().io_len()
    }

    /// Encode the bank-bound terminal and its public statement as one record.
    pub fn encode(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<Vec<u8>, V2Error> {
        let payload = self.encode_payload(runtime, compiled, circuit)?;
        let io_len = runtime.bank.config().io_len();
        let mut bytes = Vec::with_capacity(Self::transport_prefix_len(runtime) + payload.len());
        if runtime.parts.parent_vk().pcs().is_none() {
            let config = runtime.bank.config();
            let parsed = runtime.bank.parse(&self.io)?;
            let metadata = HistoryStepTerminalMetadata::new_with_protocol_schedule(
                parsed.accumulator.height,
                parsed.accumulator.tip_semantic_id,
                Class::Native.wire_id(),
                config.schedule(),
                config.class(Class::Native).authorization_activation(),
            )
            .map_err(|_| V2Error::Boundary)?;
            bytes.extend_from_slice(&metadata.encode_prefix_with_schedule(config.schedule()));
        } else {
            bytes.extend_from_slice(PACKED_TERMINAL_MAGIC);
        }
        bytes.extend_from_slice(&runtime.bank().digest());
        encode_f128_vec(&mut bytes, &self.io, io_len)?;
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    pub fn decode(
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        bytes: &[u8],
    ) -> Result<Self, V2Error> {
        let config = runtime.bank.config();
        let prefix = Self::transport_prefix_len(runtime);
        if bytes.len() <= prefix
            || bytes.len() > Self::max_transport_bytes(runtime, compiled, circuit)?
        {
            return Err(V2Error::Io);
        }
        let mut header = Reader::new(&bytes[..prefix]);
        let metadata = if runtime.parts.parent_vk().pcs().is_none() {
            let metadata = HistoryStepTerminalMetadata::decode_prefix_with_protocol_schedule(
                header.take(HISTORY_STEP_TERMINAL_BINDING_BYTES)?,
                config.schedule(),
                config.class(Class::Native).authorization_activation(),
            )
            .map_err(|_| V2Error::Boundary)?;
            if metadata.class_id() != Class::Native.wire_id()
                || metadata.terminal_height() < config.activation_height()
            {
                return Err(V2Error::Boundary);
            }
            Some(metadata)
        } else {
            if header.take(PACKED_TERMINAL_MAGIC.len())? != PACKED_TERMINAL_MAGIC {
                return Err(V2Error::Io);
            }
            None
        };
        if header.take(32)? != runtime.bank().digest() {
            return Err(V2Error::Io);
        }
        let io = decode_f128_vec(&mut header, config.io_len())?;
        header.finish()?;
        if let Some(metadata) = metadata {
            let parsed = runtime.bank.parse(&io)?;
            if parsed.accumulator.height != metadata.terminal_height()
                || parsed.accumulator.tip_semantic_id != metadata.terminal_hash()
            {
                return Err(V2Error::Boundary);
            }
        }
        Self::decode_payload(runtime, compiled, circuit, io, &bytes[prefix..])
    }

    pub fn verify(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        origin: &VerifiedOrigin,
        header: &BlockHeader,
        epoch: &BlockHeader,
    ) -> Result<ChainAccumulator, V2Error> {
        self.verify_against_origin(runtime, compiled, circuit, origin.origin(), header, epoch)
    }

    /// Validate the complete terminal against an explicitly supplied fixture origin.
    pub fn verify_at_fixture_origin(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        origin: &Origin,
        header: &BlockHeader,
        epoch: &BlockHeader,
    ) -> Result<ChainAccumulator, V2Error> {
        self.verify_against_origin(runtime, compiled, circuit, origin, header, epoch)
    }

    fn verify_against_origin(
        &self,
        runtime: &Runtime,
        compiled: &CompiledState<'_>,
        circuit: &Circuit,
        origin: &Origin,
        header: &BlockHeader,
        epoch: &BlockHeader,
    ) -> Result<ChainAccumulator, V2Error> {
        check_packed_bank(runtime, compiled, circuit)?;
        origin.check(&runtime.bank)?;
        let (parsed, incoming) = terminal_inputs(runtime, compiled, &self.io)?;
        if parsed.origin != *origin {
            return Err(V2Error::Origin);
        }
        parsed
            .accumulator
            .validate_local_header_boundary(header, epoch)
            .map_err(|_| V2Error::Boundary)?;
        let start = runtime.bank.config().io_spec().io_slice.start();
        let public = self
            .io
            .iter()
            .copied()
            .enumerate()
            .map(|(i, v)| (start + i, v))
            .collect::<Vec<_>>();
        let link = runtime.parts.parent_vk();
        let block = runtime.parts.block_vk(Class::Native);
        let m = compiled.layout().original_log;
        let joint = decode_joint_c1_region_sidecar_canonical(link, block, m, &self.region)?;
        let block_claims = |channel: &mut noid_ivc_core::challenger::FsLaneChallenger| {
            crate::region_sidecar::verify_joint_c1_region_sidecar(link, block, m, &joint, channel)
                .map_err(|error| error.to_string())
        };
        match (&self.packet, link.pcs().is_none()) {
            (PackedPacket::Separate(packet), false) => verify_native(
                compiled,
                circuit,
                &public,
                packet,
                incoming.as_ref(),
                block_claims,
            ),
            (PackedPacket::Shared(packet), true) => shared::verify(
                compiled,
                circuit,
                &public,
                packet,
                incoming.as_ref(),
                block_claims,
            ),
            _ => return Err(V2Error::Runtime),
        }
        .map_err(|_| V2Error::Matrix)?;
        Ok(parsed.accumulator)
    }
}

fn check_packed_bank(
    runtime: &Runtime,
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
) -> Result<(), V2Error> {
    if Bank::pin_packed(runtime.parts(), compiled, circuit)?.digest() != runtime.bank().digest() {
        return Err(V2Error::Runtime);
    }
    Ok(())
}

fn terminal_inputs(
    runtime: &Runtime,
    compiled: &CompiledState<'_>,
    io: &[F128],
) -> Result<(bank::ParsedIo, Option<AccumulatedMapClaim>), V2Error> {
    let parsed = runtime.bank.parse(io)?;
    let incoming = parsed.claims[Class::Native.index()]
        .as_ref()
        .map(|lane| AccumulatedMapClaim::from_public_lane(compiled, lane))
        .transpose()
        .map_err(|_| V2Error::Layout)?;
    Ok((parsed, incoming))
}

/// Freeze the complete block relation using the packed ancestry verifier.
/// Before its first proof, iterate the predecessor geometry to a fixed point
/// and then pin the compiled source and both region keys in the bank.
pub fn research_freeze_packed_ancestry<const TIER: usize>(
    runtime: &Runtime,
    shape: PackedAncestryShape<'_>,
    origin: &Origin,
    previous: Option<PackedPredecessor<'_>>,
    current: HistoryStepBlockInput<TIER>,
) -> Result<(FrozenV2, std::ops::Range<usize>, usize), V2Error> {
    let header = current.sealed_header;
    let end = current.end_accumulator.clone();
    let (assembly, table, body_start) =
        prepare_packed_ancestry(runtime, &shape, origin, previous, current, None)?;
    match finish_assembly(runtime, assembly, &header, &end)? {
        AssemblyOutput::Frozen(frozen) => Ok((frozen, table, body_start)),
        _ => unreachable!("frozen assembly"),
    }
}

pub fn research_prepare_packed_for_pow<const TIER: usize>(
    runtime: &Runtime,
    shape: &PackedAncestryShape<'_>,
    origin: &Origin,
    previous: Option<PackedPredecessor<'_>>,
    current: HistoryStepBlockInput<TIER>,
) -> Result<PreparedForPow, V2Error> {
    if current.sealed_header.nonce != 0 {
        return Err(V2Error::Boundary);
    }
    check_packed_bank(runtime, shape.source, shape.circuit)?;
    if shape.shared_compression != shape.parent.pcs().is_none()
        || runtime.parts.parent_vk() != shape.parent
        || runtime.parts.block_vk(Class::Native) != shape.block
    {
        return Err(V2Error::Runtime);
    }
    let matrix = runtime.load_matrix(Class::Native)?;
    let header = current.sealed_header;
    let parent_header = current.parent_header;
    let start = current.start_accumulator.clone();
    let (assembly, _, _) =
        prepare_packed_ancestry(runtime, shape, origin, previous, current, Some(matrix))?;
    Ok(PreparedForPow {
        assembly,
        header,
        parent_header,
        start,
    })
}

fn prepare_packed_ancestry<const TIER: usize>(
    runtime: &Runtime,
    shape: &PackedAncestryShape<'_>,
    origin: &Origin,
    previous: Option<PackedPredecessor<'_>>,
    current: HistoryStepBlockInput<TIER>,
    matrix: Option<HistoryStepMatrixLease>,
) -> Result<(Assembly, std::ops::Range<usize>, usize), V2Error> {
    let bank = &runtime.bank;
    let bank_config = bank.config();
    let class = Class::Native;
    let config = bank_config.class(class);
    if bank_config.active_classes() != [class]
        || config.pages() != TIER
        || shape.source.layout().original_log != config.outer_m()
    {
        return Err(V2Error::Runtime);
    }
    origin.check(bank)?;
    let header = current.sealed_header;
    let start = &current.start_accumulator;
    let end = current.end_accumulator.clone();
    let base = header.height == origin.activation_height()?;
    if header.height < origin.activation_height()?
        || base != previous.is_none()
        || base
            && (start != origin.boundary()
                || noid_chain::hash_block_header(&current.parent_header) != origin.parent_id())
    {
        return Err(V2Error::Boundary);
    }

    let derived;
    let state = match &shape.pinned_verifier {
        Some((digest, state)) if digest == &bank.digest() => state,
        Some(_) => return Err(V2Error::Runtime),
        None => {
            derived = shape.derive_verifier(runtime)?;
            &derived
        }
    };
    let map = MapLayout::new(shape.source.layout());
    let lane = Lane::for_class(bank_config, class);
    if map.row_log() + map.column_log() != lane.point_len() {
        return Err(V2Error::Layout);
    }
    let compression = Shape {
        matrix: shape.circuit.matrix(),
        output: shape.circuit.output(),
        sidecar: &shape.circuit.params(),
        state: &proof::params(shape.source),
        io_layout: CompressionIoLayout::Aligned,
    };
    let ghost;
    let ghost_io;
    let (parent_io, packet, joint) = match previous {
        None => {
            ghost = if shape.shared_compression {
                PackedPacket::Shared(shared_codec::shape_only(shape.source, shape.circuit)?)
            } else {
                PackedPacket::Separate(shape_only_packed_state_with_paths(
                    shape.source,
                    shape.circuit,
                )?)
            };
            ghost_io = bank.initial_io(origin, class, origin.boundary());
            (
                ghost_io.as_slice(),
                &ghost,
                shape_only_joint_c1_region_sidecar_proof(
                    shape.parent,
                    shape.block,
                    config.outer_m(),
                )?,
            )
        }
        Some(previous) => {
            let parsed = bank.parse(previous.io)?;
            if parsed.origin != *origin || parsed.class != class || &parsed.accumulator != start {
                return Err(V2Error::Boundary);
            }
            if bank.matrix_digest(class) != shape.source.matrix().statement_digest()
                || bank.post_commit_digest(class) != shape.source.source_identity()
                || runtime.parts.parent_vk() != shape.parent
                || runtime.parts.block_vk(class) != shape.block
                || matches!(previous.packet, PackedPacket::Shared(_)) != shape.shared_compression
            {
                return Err(V2Error::Runtime);
            }
            (
                previous.io,
                previous.packet,
                decode_joint_c1_region_sidecar_canonical(
                    shape.parent,
                    shape.block,
                    config.outer_m(),
                    previous.region,
                )?,
            )
        }
    };

    let mut builder = if matrix.is_some() {
        FieldR1csBuilder::new_witness_only()
    } else {
        FieldR1csBuilder::new()
    };
    if bank_config.product_aliases() {
        builder.enable_symbolic_product_aliases();
    }
    if bank_config.reuses_linear_rows() {
        builder.enable_reused_linear_rows();
    }
    if bank_config.fused_pins() {
        builder.enable_fused_boolean_pins();
    }
    let spec = bank_config.io_spec();
    let acc = bank_config.accumulator_start();
    let mut io = bank.initial_io(origin, class, &end);
    io[BASE] = if base { F128::ONE } else { F128::ZERO };
    io[lane.live] = F128::ONE + io[BASE];
    let (cells, io_seal, carry_slots) = allocate_deferred_history_step_io_and_range(
        &mut builder,
        &spec,
        &io,
        acc,
        lane.point..lane.live,
    );
    let enabled = cells[BASE].add_const(F128::ONE);
    let boolean = mul(&mut builder, &cells[BASE], &enabled);
    pin_eq(&mut builder, &boolean, &LinExpr::zero());
    pin_eq(&mut builder, &cells[lane.live], &enabled);
    for inactive in [Class::Small, Class::Large] {
        let lane = Lane::for_class(bank_config, inactive);
        for cell in &cells[lane.point..=lane.live] {
            pin_eq(&mut builder, cell, &LinExpr::zero());
        }
    }
    let native = LinExpr::constant(f128_from_u128(class.wire_id() as u128));
    pin_eq(&mut builder, &cells[TIP_CLASS], &native);
    let prev = parent_io
        .iter()
        .map(|&v| LinExpr::from_wire(builder.alloc_f128(v)))
        .collect::<Vec<_>>();
    for index in BANK..POINT {
        pin_eq(&mut builder, &cells[index], &prev[index]);
    }
    with_pin_gate(&enabled, || {
        pin_eq(&mut builder, &prev[TIP_CLASS], &native);
        pin_eq(
            &mut builder,
            &prev[lane.live],
            &prev[BASE].add_const(F128::ONE),
        );
    });
    let matrix_offset = MATRIX + 2 * class.index();
    let source_offset = POST + 2 * class.index();
    let identity = MapIdentityTrace {
        matrix: [prev[matrix_offset].clone(), prev[matrix_offset + 1].clone()],
        source: [prev[source_offset].clone(), prev[source_offset + 1].clone()],
    };
    let mut coordinates = prev[lane.point..lane.value]
        .chunks_exact(2)
        .map(|pair| ExtExpr::new(pair[0].clone(), pair[1].clone()))
        .collect::<Vec<_>>();
    let column_point = coordinates.split_off(map.row_log());
    let incoming = MapCarryTrace {
        row_point: coordinates,
        column_point,
        value: ExtExpr::new(prev[lane.value].clone(), prev[lane.value + 1].clone()),
    };
    let timing = std::env::var_os("NOID_COMPILED_TIMING").is_some();
    let stage_parent = |b: &mut FieldR1csBuilder| {
        let started = std::time::Instant::now();
        let instance = PackedParentInstance {
            bank: &identity,
            public: &prev,
            enabled: &enabled,
            incoming_live: &prev[lane.live],
            incoming: &incoming,
        };
        let walk = BlockWalkReplay {
            link: shape.parent,
            block: shape.block,
            joint: &joint,
        };
        let (outgoing, table, link) = match packet {
            PackedPacket::Shared(packet) => shared::stage_shared_parent_at(
                b,
                state,
                shape.circuit,
                instance,
                packet,
                walk,
                shape.table_start,
            ),
            PackedPacket::Separate(packet) => stage_packed_parent_at(
                b,
                state,
                &compression,
                instance,
                packet,
                Some(walk),
                shape.table_start,
            )
            .map(|(replay, table, link)| (replay.outgoing, table, link)),
        }
        .map_err(|error| {
            eprintln!("packed parent replay: {error:?}");
            V2Error::Layout
        })?;
        if table.len() != IO_WORDS << shape.circuit.batch_log() {
            return Err(V2Error::Layout);
        }
        let outputs = outgoing
            .row_point
            .iter()
            .chain(&outgoing.column_point)
            .chain([&outgoing.value])
            .flat_map(|p| [&p.lo, &p.hi]);
        for ((offset, slot), output) in (lane.point..lane.live).zip(carry_slots).zip(outputs) {
            let value = output.eval(b.values());
            b.seal_deferred_f128(slot, value)
                .map_err(|_| V2Error::Layout)?;
            io[offset] = value;
        }
        outgoing
            .bind_public_lane(b, &cells[lane.point..lane.live])
            .map_err(|_| V2Error::Layout)?;
        if timing {
            eprintln!(
                "[packed-native] predecessor witness: {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.
            );
        }
        Ok((table, link))
    };
    let stage_body = |b: &mut FieldR1csBuilder| {
        let started = std::time::Instant::now();
        let result = build_bank_block_prefix(b, config, current);
        if timing {
            eprintln!(
                "[packed-native] body witness: {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.
            );
        }
        result
    };
    let (table, link, block, parent_seal, body_start) =
        if let Some(start) = shape.parallel_body_start {
            let mut section = builder
                .isolated_witness_section(start)
                .ok_or(V2Error::Layout)?;
            let (previous, (block, parent_seal)) = if base {
                // At activation the body is the longer branch. Keep it on the
                // caller while the fixed-form origin replay runs in the pool.
                let mut previous = None;
                let body = rayon::in_place_scope(|scope| {
                    scope.spawn(|_| {
                        previous = Some(stage_parent(&mut builder));
                    });
                    stage_body(&mut section)
                });
                (previous.expect("scoped origin witness finished"), body)
            } else {
                rayon::join(|| stage_parent(&mut builder), || stage_body(&mut section))
            };
            let (table, link) = previous?;
            if let Err(error) = builder.attach_witness_section(start, section) {
                eprintln!(
                "[packed-native] parallel witness section at {start}, parent ended at {}: {error}",
                builder.num_wires()
            );
                return Err(V2Error::Layout);
            }
            (table, link, block, parent_seal, start)
        } else {
            let (table, link) = stage_parent(&mut builder)?;
            let body_start = builder.num_wires();
            let (block, parent_seal) = stage_body(&mut builder);
            (table, link, block, parent_seal, body_start)
        };
    pin_eq(
        &mut builder,
        &cells[ORIGIN_ACC],
        &LinExpr::constant(flat_of(noid_core::Block128(
            (config.activation_height() - 1) as u128,
        ))),
    );
    bind_bank_block_accumulators(
        &mut builder,
        acc,
        &block,
        &parent_seal,
        &cells,
        &prev,
        &enabled,
    );
    bank.parse(&io)?;
    Ok((
        Assembly {
            class,
            builder,
            block,
            parent: link.into_parent_region(),
            io_seal,
            io,
            matrix,
        },
        table,
        body_start,
    ))
}
