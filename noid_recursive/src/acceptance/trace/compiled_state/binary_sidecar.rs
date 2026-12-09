//! Arithmetic replay of the batched BLAKE3 compression relation.

pub mod shared;

use super::super::{
    compiled_pcs::{self, ClaimTrace, OpeningTrace},
    eq_ind_partial_eval_ext_trace, mul_ext, pin_eq_ext,
    self_verify::{
        bind_statement_field_parts_c1_trace, const_flat_digest,
        lincheck_verify_c1_trace_with_layout, zerocheck_field_verify_c1_trace,
        C1LincheckProofTrace, C1QuirkyDirectClaimTrace, C1QuirkyPointTrace, C1ZerocheckProofTrace,
        FlatDigestExpr, PcsWalkObligations,
    },
    ExtExpr, FieldR1csBuilder, LinExpr, F128, F256,
};
use super::{
    alloc_ext, verify_map_fold, verify_with_post_commit_trace, Error, MapCarryTrace,
    MapFoldProofTrace, MapIdentityTrace, ProofTrace, VerifierShape,
};
use crate::acceptance::history_step::{
    gated_recorder::BaseSelectableParentRecorder, BinaryPathSidecarProof, CompressionIoLayout,
    PackedStateWithPaths,
};
use noid_ivc_core::{
    challenger::{fs_pack_bytes_lanes, Challenger, FsLaneChallenger},
    compiled_state::{
        blake3_compression::proof::{
            aligned_ranges, Circuit, ALIGNED_IO, EMPTY_TAIL_DIGEST, INPUT_WORDS, IO_WORDS,
            STATE_VIEWS, TABLE_BINDING, TABLE_OPENINGS, WORD_BITS,
        },
        proof, split, CompiledState,
    },
    field_circuit::{f128_to_u128, FsChannelOps, FsChannelUnionRecorder, RecordedChannel},
    field_r1cs::FieldR1cs,
    pcs::{
        self,
        typed_c1::{self, Claim, Kind},
        C1QuirkyDirectClaim, Commitment, PcsParams, PcsProfile, LOG_PACKING,
    },
    zerocheck::K_SKIP,
};

pub use noid_ivc_core::compiled_state::blake3_compression::proof::DOMAIN;

fn bind_table_views(
    channel: &mut FsLaneChallenger,
    root: &Commitment,
    template: &Claim,
    prefix: usize,
    parts: &[F256; 2],
) -> Result<Vec<Claim>, String> {
    let views =
        typed_c1::bind_prefix(template, prefix, parts).map_err(|error| format!("{error:?}"))?;
    channel.observe_label(STATE_VIEWS);
    channel.observe_bytes(&bincode::serialize(root).map_err(|e| e.to_string())?);
    channel.observe_f256_slice(parts);
    Ok(views)
}

/// Prove the bank's packed State, compression and ancestry fold together.
/// The State source begins with the constrained compression-table columns.
pub fn prove_native<T: Send>(
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
    source: &[F128],
    public: &[(usize, F128)],
    incoming: Option<&split::AccumulatedMapClaim>,
    block_claims: impl FnOnce(&mut FsLaneChallenger) -> Result<(T, Vec<C1QuirkyDirectClaim>), String>
        + Send,
) -> Result<(PackedStateWithPaths, T, split::AccumulatedMapClaim), String> {
    let batch = 1 << circuit.batch_log();
    let prefix = IO_WORDS * batch;
    if prefix > compiled.layout().field_prefix
        || source.len() != 1 << compiled.layout().physical_log
    {
        return Err("packed State compression geometry".into());
    }
    let rows = (0..batch)
        .map(|r| std::array::from_fn(|column| f128_to_u128(source[column * batch + r])))
        .collect::<Vec<_>>();
    let ((state, data), prepared) = rayon::join(
        || pcs::commit(source, &proof::params(compiled)),
        || circuit.prepare(&rows),
    );
    let prepared = prepared.map_err(|error| format!("{error:?}"))?;
    let (state_proof, (block, (compression, compression_proof, parts)), map_fold, outgoing) =
        split::prove_with_parallel_post_commit_openings_and_carry(
            compiled,
            source,
            &state,
            &data,
            public,
            incoming,
            block_claims,
            || prepared.prove(&state).map_err(|error| format!("{error:?}")),
            |channel, (compression, compression_proof)| {
                let (template, _) = circuit
                    .state_table_view(&compression, &state, &compression_proof.io_values)
                    .map_err(|error| format!("{error:?}"))?;
                let parts: [F256; 2] = typed_c1::prefix_layout(&template, prefix)
                    .map_err(|error| format!("{error:?}"))?
                    .iter()
                    .map(|(claim, _)| {
                        typed_c1::evaluate(source, claim).map_err(|error| format!("{error:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .try_into()
                    .map_err(|_| "packed State table parts")?;
                let views = bind_table_views(channel, &compression, &template, prefix, &parts)?;
                Ok(((compression, compression_proof, parts), views))
            },
        )?;
    Ok((
        PackedStateWithPaths {
            state_root: state.root,
            compression_root: compression.root,
            state: state_proof,
            compression: compression_proof,
            table_parts: parts,
            map_fold,
        },
        block,
        outgoing,
    ))
}

/// Decide a packed State receipt using the bank's compiled map and compression
/// batch. The caller authenticates the ancestry carry and block-sidecar VKs.
pub fn verify_native(
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
    public: &[(usize, F128)],
    packet: &PackedStateWithPaths,
    incoming: Option<&split::AccumulatedMapClaim>,
    block_claims: impl FnOnce(&mut FsLaneChallenger) -> Result<Vec<C1QuirkyDirectClaim>, String>,
) -> Result<split::AccumulatedMapClaim, String> {
    let state = Commitment {
        root: packet.state_root,
        params: proof::params(compiled),
    };
    let compression = Commitment {
        root: packet.compression_root,
        params: circuit.params(),
    };
    if IO_WORDS << circuit.batch_log() > compiled.layout().field_prefix {
        return Err("packed State compression geometry".into());
    }
    let pending = split::verify_with_post_commit_openings(
        compiled,
        &state,
        public,
        &packet.state,
        |channel| {
            let rows = block_claims(channel)?;
            circuit
                .verify(&compression, &state, &packet.compression)
                .map_err(|error| format!("{error:?}"))?;
            let (view, prefix) = circuit
                .state_table_view(&compression, &state, &packet.compression.io_values)
                .map_err(|error| format!("{error:?}"))?;
            let views =
                bind_table_views(channel, &compression, &view, prefix, &packet.table_parts)?;
            Ok(split::PostCommitClaims { rows, views })
        },
    )?;
    pending.verify_carry(compiled, incoming, &packet.map_fold)
}

pub struct Shape<'a> {
    pub matrix: &'a FieldR1cs,
    pub output: usize,
    pub sidecar: &'a PcsParams,
    pub state: &'a PcsParams,
    pub io_layout: CompressionIoLayout,
}

impl Shape<'_> {
    fn batch_log(&self) -> Result<usize, Error> {
        let matrix = self.matrix;
        let batch = matrix.m.checked_sub(matrix.k_log).ok_or(Error::Shape)?;
        if !(LOG_PACKING..=16).contains(&batch)
            || self.sidecar.profile != PcsProfile::FixedCapacity
            || self.sidecar.log_inv_rate != 2
            || self.sidecar.log_batch_size != 5
            || self.sidecar.m != matrix.m
            || self.output < (INPUT_WORDS + 1) * WORD_BITS
            || self.output % WORD_BITS != 0
            || self.output.saturating_add(2 * WORD_BITS) > matrix.useful_rows
        {
            return Err(Error::Shape);
        }
        Ok(batch)
    }

    fn bind_table(
        &self,
        b: &mut FieldR1csBuilder,
        channel: &mut impl FsChannelOps,
        sidecar_root: &FlatDigestExpr,
        state_root: &FlatDigestExpr,
        io: &[ExtExpr],
    ) -> Result<Vec<ExtExpr>, Error> {
        let batch = self.batch_log()?;
        if io.len() != IO_WORDS {
            return Err(Error::Shape);
        }
        bind_statement_field_parts_c1_trace(
            b,
            channel,
            &const_flat_digest(&self.matrix.statement_digest()),
            self.sidecar,
            sidecar_root,
        );
        channel.observe_bytes_const(b, b"batch-low-gate-high");
        channel.observe_bytes_const(b, b"random-boolean-projection");
        channel.observe_bytes_const(b, &(self.output as u64).to_le_bytes());
        channel.observe_bytes_const(b, TABLE_BINDING);
        observe_commitment_bytes(b, channel, state_root, self.state)?;
        channel.observe_bytes_const(b, b"zero-padded-bit-source");
        channel.observe_bytes_const(b, &EMPTY_TAIL_DIGEST);
        let point = channel.sample_f256_vec(b, batch);
        channel.observe_f256_slice(b, io);
        Ok(point)
    }

    /// Replay the sidecar's algebra and PCS. Region mode returns hash work
    /// through `region`, which the parent must authenticate in full.
    pub fn verify(
        &self,
        b: &mut FieldR1csBuilder,
        channel: &mut impl FsChannelOps,
        sidecar_root: &FlatDigestExpr,
        state_root: &FlatDigestExpr,
        proof: &BinaryPathSidecarProof,
        region: Option<&mut PcsWalkObligations>,
    ) -> Result<Vec<ExtExpr>, Error> {
        let io: Vec<_> = proof.io_values.iter().map(|&v| alloc_ext(b, v)).collect();
        let point = self.bind_table(b, channel, sidecar_root, state_root, &io)?;
        let claims =
            self.algebra_claims(b, channel, point, &io, &proof.zerocheck, &proof.lincheck)?;
        let opening = OpeningTrace::alloc(b, &proof.opening, self.sidecar, region.is_none())
            .map_err(|_| Error::Sidecar)?;
        compiled_pcs::verify(
            b,
            channel,
            sidecar_root,
            self.sidecar,
            &claims,
            &opening,
            region,
        )
        .map_err(|_| Error::Sidecar)?;
        Ok(io)
    }

    fn algebra_claims(
        &self,
        b: &mut FieldR1csBuilder,
        channel: &mut impl FsChannelOps,
        point: Vec<ExtExpr>,
        io: &[ExtExpr],
        native_zc: &noid_ivc_core::zerocheck::field_c1::C1ZerocheckProof,
        native_lc: &noid_ivc_core::lincheck::c1::C1LincheckProof,
    ) -> Result<Vec<ClaimTrace>, Error> {
        let batch = self.batch_log()?;
        let gate_log = self.matrix.k_log;
        let io_selector = if self.io_layout == CompressionIoLayout::Aligned {
            channel.observe_label(b, ALIGNED_IO);
            channel.sample_f256_vec(b, 2)
        } else {
            Vec::new()
        };
        if native_zc.round1_ab.len() != 1 << K_SKIP
            || native_zc.round1_c.len() != 1 << K_SKIP
            || native_zc.multilinear_rounds.len() != self.matrix.m - K_SKIP
            || native_lc.rounds.len() != gate_log
            || native_lc.z_partial.len() != 1
        {
            return Err(Error::Shape);
        }
        let zerocheck = C1ZerocheckProofTrace::alloc(b, native_zc, self.matrix.m);
        let zc = zerocheck_field_verify_c1_trace(b, channel, self.matrix.m, &zerocheck);
        let scale = F256::new(F128::ONE, F128::ONE);
        let inner = C1QuirkyPointTrace {
            z_skip: ExtExpr::zero(),
            x_inner_rest: zc.mlv_challenges[batch - K_SKIP..].to_vec(),
            x_outer: vec![ExtExpr::constant(
                F256::new(F128::ZERO, F128::ONE) * scale.inv(),
            )],
        };
        let lincheck = C1LincheckProofTrace::alloc(b, native_lc, gate_log, 0);
        let lc = lincheck_verify_c1_trace_with_layout(
            b,
            channel,
            self.matrix,
            (0, None),
            true,
            gate_log + 1,
            &inner,
            &zc.a_eval.scale_ext(scale.inv()),
            &zc.b_eval.scale_ext(scale.inv()),
            &lincheck,
        );
        let bit_claim = |k_skip, z_skip, x_rest, value| ClaimTrace {
            start: 0,
            packed_log: self.matrix.m - LOG_PACKING,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaimTrace {
                k_skip,
                z_skip,
                x_rest,
                value,
            },
        };
        let mut linear = zc.mlv_challenges[..batch - K_SKIP].to_vec();
        linear.extend(lc.r_inner_rest);
        let mut claims = vec![
            bit_claim(K_SKIP, zc.z.clone(), linear, lc.w.scale_ext(scale)),
            bit_claim(K_SKIP, zc.z, zc.r_rest, zc.c_eval),
        ];
        let (packing, normalization) = noid_ivc_core::pcs::typed_c1::raw_bit_embedding();
        let groups: Vec<(usize, usize)> = match self.io_layout {
            CompressionIoLayout::Individual => (1..=INPUT_WORDS)
                .map(|w| (w * WORD_BITS, 1))
                .chain([(self.output, 1), (self.output + WORD_BITS, 1)])
                .collect(),
            CompressionIoLayout::Aligned => aligned_ranges(self.output).to_vec(),
        };
        let mut first_word = 0;
        for (offset, words) in groups {
            let varying = words.ilog2() as usize;
            if offset % (WORD_BITS * words) != 0 {
                return Err(Error::Shape);
            }
            let mut x = point.clone();
            x.extend(packing.map(ExtExpr::constant));
            x.extend_from_slice(&io_selector[..varying]);
            x.extend((LOG_PACKING + varying..gate_log).map(|i| {
                ExtExpr::constant(if offset >> i & 1 == 0 {
                    F256::ZERO
                } else {
                    F256::ONE
                })
            }));
            let values = &io[first_word..first_word + words];
            let value = if words == 1 {
                values[0].clone()
            } else {
                eq_ind_partial_eval_ext_trace(b, &io_selector[..varying])
                    .iter()
                    .zip(values)
                    .fold(ExtExpr::zero(), |sum, (weight, value)| {
                        sum.add(&mul_ext(b, weight, value))
                    })
            };
            first_word += words;
            claims.push(bit_claim(
                0,
                ExtExpr::zero(),
                x,
                value.scale_base(normalization.inv()),
            ));
        }
        let mut constant = point;
        constant.resize(self.matrix.m, ExtExpr::zero());
        claims.push(bit_claim(0, ExtExpr::zero(), constant, ExtExpr::one()));
        Ok(claims)
    }

    /// Reconstruct the claim on the State opening from the same two roots
    /// and IO values already allocated for the proof. Only the occupied
    /// prefix of nine columns is required in the parent witness.
    pub fn table_view(
        &self,
        b: &mut FieldR1csBuilder,
        channel: &mut impl FsChannelOps,
        sidecar_root: &FlatDigestExpr,
        state_root: &FlatDigestExpr,
        io: &[ExtExpr],
    ) -> Result<(ClaimTrace, usize), Error> {
        let point = self.bind_table(b, channel, sidecar_root, state_root, io)?;
        Ok(raw_table_view(b, channel, point, io))
    }
}

fn raw_table_view(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    point: Vec<ExtExpr>,
    io: &[ExtExpr],
) -> (ClaimTrace, usize) {
    channel.observe_bytes_const(b, TABLE_OPENINGS);
    let word_log = IO_WORDS.next_power_of_two().ilog2() as usize;
    let column = channel.sample_f256_vec(b, word_log);
    let weights = eq_ind_partial_eval_ext_trace(b, &column);
    let sum = weights
        .iter()
        .zip(io)
        .fold(ExtExpr::zero(), |acc, (weight, value)| {
            acc.add(&mul_ext(b, weight, value))
        });
    let (packing, normalization) = noid_ivc_core::pcs::typed_c1::raw_bit_embedding();
    let packed_log = point.len() + word_log;
    let prefix = IO_WORDS << point.len();
    let x_rest = packing
        .map(ExtExpr::constant)
        .into_iter()
        .chain(point)
        .chain(column)
        .collect();
    (
        ClaimTrace {
            start: 0,
            packed_log,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaimTrace {
                k_skip: 0,
                z_skip: ExtExpr::zero(),
                x_rest,
                value: sum.scale_base(normalization.inv()),
            },
        },
        prefix,
    )
}

/// Bind the two occupied dyadic subviews of the nine-column table. A State
/// source may contain unrelated witness cells immediately after the prefix.
pub fn occupied_views(
    b: &mut FieldR1csBuilder,
    virtual_view: &ClaimTrace,
    batch_log: usize,
    evaluations: &[ExtExpr; 2],
) -> Result<[ClaimTrace; 2], Error> {
    let packed_log = batch_log + 4;
    if virtual_view.start != 0
        || virtual_view.packed_log != packed_log
        || virtual_view.kind != Kind::Bits
        || virtual_view.evaluation.k_skip != 0
        || virtual_view.evaluation.x_rest.len() != LOG_PACKING + packed_log
    {
        return Err(Error::Shape);
    }
    let coords = &virtual_view.evaluation.x_rest;
    let columns = &coords[LOG_PACKING + batch_log..];
    let large = mul_ext(b, &evaluations[0], &columns[3].add_const(F256::ONE));
    let small_weight = columns[..3].iter().fold(columns[3].clone(), |weight, x| {
        mul_ext(b, &weight, &x.add_const(F256::ONE))
    });
    let small = mul_ext(b, &evaluations[1], &small_weight);
    pin_eq_ext(b, &large.add(&small), &virtual_view.evaluation.value);
    Ok(std::array::from_fn(|i| {
        let mut view = virtual_view.clone();
        view.packed_log = if i == 0 { batch_log + 3 } else { batch_log };
        view.start = if i == 0 { 0 } else { 8 << batch_log };
        view.evaluation
            .x_rest
            .truncate(LOG_PACKING + view.packed_log);
        view.evaluation.value = evaluations[i].clone();
        view
    }))
}

/// Attach the FixedCapacity compression PCS paths and the two recorded
/// channels to the existing parent Link columns. The consuming State proves
/// those columns before accepting a terminal.
pub fn attach_link_columns(
    b: &mut FieldR1csBuilder,
    sidecar: &noid_ivc_core::pcs::Commitment,
    proof: &BinaryPathSidecarProof,
    paths: &PcsWalkObligations,
    compression_record: &noid_ivc_core::field_circuit::RecordedChannel,
    state_record: &noid_ivc_core::field_circuit::RecordedChannel,
) -> Result<PathLinkPreparation, Error> {
    attach_link_columns_with_extras(
        b,
        sidecar,
        proof,
        paths,
        compression_record,
        state_record,
        &[],
    )
}

fn attach_link_columns_with_extras(
    b: &mut FieldR1csBuilder,
    sidecar: &noid_ivc_core::pcs::Commitment,
    proof: &BinaryPathSidecarProof,
    paths: &PcsWalkObligations,
    compression_record: &RecordedChannel,
    state_record: &RecordedChannel,
    extras: &[&RecordedChannel],
) -> Result<PathLinkPreparation, Error> {
    use super::super::{
        r_pcs_region::{
            finalize_history_step_parent_region_with_recordings,
            prepare_history_step_parent_columns_with_recordings, HistoryStepParentGeometry,
            RPcsProof,
        },
        self_verify::flat_digest_lanes,
    };
    use crate::acceptance::history_step::capture_scratch_recording;

    let child = capture_scratch_recording(compression_record, b);
    let state = capture_scratch_recording(state_record, b);
    let extra: Vec<_> = extras
        .iter()
        .map(|recording| capture_scratch_recording(recording, b))
        .collect();
    let layouts: Vec<_> = [&child, &state]
        .into_iter()
        .chain(&extra)
        .map(|recording| recording.layout.clone())
        .collect();
    let geometry = HistoryStepParentGeometry::single_with_recordings(&sidecar.params, &layouts)
        .map_err(|_| Error::Sidecar)?;
    let pcs = RPcsProof {
        native: &proof.opening.basefold,
        params: &sidecar.params,
        commitment_root: flat_digest_lanes(&sidecar.root),
    };
    let columns = prepare_history_step_parent_columns_with_recordings(
        b,
        &[pcs],
        0,
        &geometry,
        vec![child],
        vec![state],
        extra,
    )
    .map_err(|_| Error::Sidecar)?;
    let linked = finalize_history_step_parent_region_with_recordings(
        b,
        columns,
        std::slice::from_ref(paths),
        &[LinExpr::constant(F128::ONE)],
        std::slice::from_ref(compression_record),
        std::slice::from_ref(state_record),
        extras,
    )
    .map_err(|_| Error::Sidecar)?;
    Ok(PathLinkPreparation(linked))
}

/// Constrain the predecessor's BinaryHash State opening and put its exact
/// compression words in a contiguous view of the next witness.
pub fn stage_packed_state_paths(
    b: &mut FieldR1csBuilder,
    replay: &PackedPathReplay,
    packet: &PackedStateWithPaths,
) -> Result<(std::ops::Range<usize>, usize), Error> {
    let rows = constrain_state_paths(b, replay, packet)?;
    let table = super::binary_paths::stage_raw_view(b, &rows, rows.len().next_power_of_two())
        .map_err(|_| Error::SourceView)?;
    Ok((table, rows.len()))
}

fn constrain_state_paths(
    b: &mut FieldR1csBuilder,
    replay: &PackedPathReplay,
    packet: &PackedStateWithPaths,
) -> Result<Vec<super::binary_paths::CompressionRow>, Error> {
    let rows =
        super::binary_paths::bind_paths(b, &replay.state_pcs, &packet.state.opening.basefold)
            .map_err(|_| Error::Sidecar)?;
    if rows.len() != replay.state_compression_rows {
        return Err(Error::Shape);
    }
    Ok(rows)
}

pub fn attach_packed_replay_link(
    b: &mut FieldR1csBuilder,
    params: &PcsParams,
    packet: &PackedStateWithPaths,
    replay: &PackedPathReplay,
) -> Result<PathLinkPreparation, Error> {
    let sidecar = noid_ivc_core::pcs::Commitment {
        root: packet.compression_root,
        params: params.clone(),
    };
    let mut extra = vec![&replay.table_transcript];
    extra.extend(replay.block_transcript.iter());
    attach_link_columns_with_extras(
        b,
        &sidecar,
        &packet.compression,
        &replay.compression_pcs,
        &replay.compression_transcript,
        &replay.state_transcript,
        &extra,
    )
}

pub struct PathLinkPreparation(super::super::r_pcs_region::HistoryStepParentRegionPreparation);

#[derive(serde::Serialize)]
pub struct PathLinkProof {
    link: crate::region_sidecar::C1LinkRegionWalkDeferredProof,
    walk: noid_ivc_core::deep_chain::c1::C1MultiDeepChainWalkProof,
}

impl PathLinkPreparation {
    pub(crate) fn into_parent_region(
        self,
    ) -> super::super::r_pcs_region::HistoryStepParentRegionPreparation {
        self.0
    }

    pub fn domains(&self) -> [usize; 3] {
        let vk = self.0.vk();
        let (leaf, path) = vk
            .pcs()
            .map_or((0, 0), |(leaf, path)| (leaf.w_log(), path.w_log()));
        [leaf, path, vk.rec_c().w_log()]
    }

    pub fn prove(
        &self,
        witness: &[F128],
        channel: &mut impl noid_ivc_core::challenger::Challenger,
    ) -> Result<(PathLinkProof, Vec<noid_ivc_core::pcs::C1QuirkyDirectClaim>), Error> {
        use noid_ivc_core::deep_chain::c1::prove_ragged_deep_chain_walk;
        channel.observe_label(b"binary-compression-parent-link-v1");
        let plan = self
            .0
            .certified_c1_prover_plan()
            .map_err(|_| Error::Sidecar)?;
        let prefix = plan
            .prove_c1_walk_deferred_prefix(witness, channel)
            .map_err(|_| Error::Sidecar)?;
        let (walk, terminals) =
            prove_ragged_deep_chain_walk(&prefix.states(), &prefix.groups(), channel);
        let (link, claims) = prefix
            .finish(&terminals, channel)
            .map_err(|_| Error::Sidecar)?;
        Ok((PathLinkProof { link, walk }, claims))
    }

    pub fn verify(
        &self,
        total_vars: usize,
        proof: &PathLinkProof,
        channel: &mut impl noid_ivc_core::challenger::Challenger,
    ) -> Result<Vec<noid_ivc_core::pcs::C1QuirkyDirectClaim>, Error> {
        use crate::region_sidecar::verify_c1_link_region_walk_deferred_prefix;
        use noid_ivc_core::deep_chain::c1::verify_ragged_deep_chain_walk;
        channel.observe_label(b"binary-compression-parent-link-v1");
        let prefix = verify_c1_link_region_walk_deferred_prefix(
            self.0.vk(),
            total_vars,
            &proof.link,
            channel,
        )
        .map_err(|_| Error::Sidecar)?;
        let groups = prefix.groups();
        let widths = groups
            .iter()
            .map(|group| group.point.len())
            .collect::<Vec<_>>();
        let terminals = verify_ragged_deep_chain_walk(&widths, &groups, &proof.walk, channel)
            .map_err(|_| Error::Sidecar)?;
        prefix
            .finish(&terminals, channel)
            .map_err(|_| Error::Sidecar)
    }
}

fn observe_commitment_bytes(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    root: &FlatDigestExpr,
    params: &PcsParams,
) -> Result<(), Error> {
    // The fixed 32 root bytes in the native Commitment end exactly on the
    // byte transcript lane boundary.
    let encoded = bincode::serialize(params).map_err(|_| Error::Shape)?;
    let mut lanes = root.to_vec();
    lanes.extend(
        fs_pack_bytes_lanes(&encoded)
            .into_iter()
            .map(LinExpr::constant),
    );
    channel.observe_lanes(b, (32 + encoded.len()) as u64, &lanes);
    Ok(())
}

pub struct BlockWalkReplay<'a> {
    pub(crate) link: &'a crate::region_sidecar::LinkRegionSidecarVk,
    pub(crate) block: &'a crate::region_sidecar::BlockRegionSidecarVk,
    pub(crate) joint: &'a crate::region_sidecar::JointC1RegionSidecarProof,
}

pub struct PackedPathReplay {
    pub outgoing: MapCarryTrace,
    pub state_pcs: PcsWalkObligations,
    pub compression_pcs: PcsWalkObligations,
    pub state_transcript: RecordedChannel,
    pub compression_transcript: RecordedChannel,
    pub table_transcript: RecordedChannel,
    pub block_transcript: Option<RecordedChannel>,
    state_compression_rows: usize,
}

pub struct PackedParentInstance<'a> {
    pub bank: &'a MapIdentityTrace,
    pub public: &'a [LinExpr],
    pub enabled: &'a LinExpr,
    pub incoming_live: &'a LinExpr,
    pub incoming: &'a MapCarryTrace,
}

/// Assemble the same parent rows at the origin and on a continuing block.
/// The consuming relation supplies an authenticated parent gate and binds
/// the carry and State lanes to its predecessor statement.
pub fn stage_packed_parent(
    b: &mut FieldR1csBuilder,
    state: &VerifierShape,
    compression: &Shape<'_>,
    instance: PackedParentInstance<'_>,
    packet: &PackedStateWithPaths,
    block_walk: Option<BlockWalkReplay<'_>>,
) -> Result<
    (
        PackedPathReplay,
        std::ops::Range<usize>,
        PathLinkPreparation,
    ),
    Error,
> {
    stage_packed_parent_at(b, state, compression, instance, packet, block_walk, None)
}

pub(crate) fn stage_packed_parent_at(
    b: &mut FieldR1csBuilder,
    state: &VerifierShape,
    compression: &Shape<'_>,
    instance: PackedParentInstance<'_>,
    packet: &PackedStateWithPaths,
    block_walk: Option<BlockWalkReplay<'_>>,
    table_start: Option<usize>,
) -> Result<
    (
        PackedPathReplay,
        std::ops::Range<usize>,
        PathLinkPreparation,
    ),
    Error,
> {
    use super::super::{mul, with_pin_gate};
    let mut replay = with_pin_gate(instance.enabled, || {
        replay_packed_state_with_paths(
            b,
            state,
            compression,
            instance.bank,
            instance.public,
            instance.incoming_live,
            instance.incoming,
            packet,
            block_walk,
        )
    })?;
    let rows = with_pin_gate(instance.enabled, || {
        constrain_state_paths(b, &replay, packet)
    })?;
    if let Some(start) = table_start {
        if b.num_wires() > start {
            eprintln!(
                "packed parent requires {} wires before table start {start}",
                b.num_wires()
            );
            return Err(Error::Shape);
        }
        while b.num_wires() < start {
            b.alloc_zero_padding();
        }
    }
    let table = super::binary_paths::stage_raw_view(b, &rows, rows.len().next_power_of_two())
        .map_err(|_| Error::SourceView)?;
    let link = with_pin_gate(instance.enabled, || {
        attach_packed_replay_link(b, compression.sidecar, packet, &replay)
    })?;
    for value in replay
        .outgoing
        .row_point
        .iter_mut()
        .chain(&mut replay.outgoing.column_point)
        .chain([&mut replay.outgoing.value])
    {
        value.lo = mul(b, instance.enabled, &value.lo);
        value.hi = mul(b, instance.enabled, &value.hi);
    }
    Ok((replay, table, link))
}

/// Replay a predecessor with its compression proof and the incoming fixed
/// map carry. The caller binds the identity and incoming lane to the proven
/// bank and ancestry, and authenticates all returned path and transcript work.
pub fn replay_packed_state_with_paths(
    b: &mut FieldR1csBuilder,
    state_shape: &VerifierShape,
    compression_shape: &Shape<'_>,
    bank: &MapIdentityTrace,
    public: &[LinExpr],
    incoming_live: &LinExpr,
    incoming: &MapCarryTrace,
    packet: &PackedStateWithPaths,
    block_walk: Option<BlockWalkReplay<'_>>,
) -> Result<PackedPathReplay, Error> {
    use super::super::self_verify::alloc_flat_digest;
    let fixed = &state_shape.params;
    let bound = compression_shape.state;
    if fixed.m != bound.m
        || fixed.log_inv_rate != bound.log_inv_rate
        || fixed.log_batch_size != bound.log_batch_size
        || fixed.profile != bound.profile
    {
        return Err(Error::Shape);
    }
    let state_compression_rows =
        crate::acceptance::history_step::state_compression_rows(fixed).map_err(|_| Error::Shape)?;
    let state_root = alloc_flat_digest(b, &packet.state_root);
    let compression_root = alloc_flat_digest(b, &packet.compression_root);
    let proof = ProofTrace::alloc(b, state_shape, &packet.state, false)?;
    let mut state_channel = BaseSelectableParentRecorder::new_c1(b"compiled-state-joint-c1-v1");
    let mut compression_channel = BaseSelectableParentRecorder::new_c1(DOMAIN);
    let mut table_channel = FsChannelUnionRecorder::new_c1(DOMAIN);
    let mut state_pcs = PcsWalkObligations::default();
    let mut compression_pcs = PcsWalkObligations::default();
    let mut block_transcript = None;
    let (fresh, _) = verify_with_post_commit_trace(
        b,
        &mut state_channel,
        state_shape,
        bank,
        &state_root,
        public,
        &proof,
        |b, channel| {
            let rows = if let Some(block_walk) = block_walk {
                use super::super::self_verify::FieldPostCommitTraceContext;
                use crate::region_sidecar::verify_joint_c1_region_sidecar_trace_post_commit;
                let (recording, rows) = FieldPostCommitTraceContext::collect_c1(
                    &state_root,
                    state_shape.layout.original_log,
                    channel,
                    |context| {
                        verify_joint_c1_region_sidecar_trace_post_commit(
                            b,
                            context,
                            block_walk.link,
                            block_walk.block,
                            block_walk.joint,
                        )
                    },
                )
                .map_err(|_| Error::Sidecar)?;
                block_transcript = Some(recording);
                rows
            } else {
                Vec::new()
            };
            let io = compression_shape.verify(
                b,
                &mut compression_channel,
                &compression_root,
                &state_root,
                &packet.compression,
                Some(&mut compression_pcs),
            )?;
            let (table, _) = compression_shape.table_view(
                b,
                &mut table_channel,
                &compression_root,
                &state_root,
                &io,
            )?;
            let parts = packet.table_parts.map(|value| alloc_ext(b, value));
            let views = occupied_views(b, &table, compression_shape.batch_log()?, &parts)?;
            channel.observe_label(b, STATE_VIEWS);
            observe_commitment_bytes(b, channel, &compression_root, compression_shape.sidecar)?;
            channel.observe_f256_slice(b, &parts);
            Ok((rows, views.into_iter().collect()))
        },
        Some(&mut state_pcs),
    )?;
    let fold = MapFoldProofTrace::alloc(b, &packet.map_fold);
    let outgoing = verify_map_fold(b, state_shape, &fresh, incoming_live, incoming, &fold)?;
    Ok(PackedPathReplay {
        outgoing,
        state_pcs,
        compression_pcs,
        state_transcript: state_channel.finish(),
        compression_transcript: compression_channel.finish(),
        table_transcript: table_channel.finish(),
        block_transcript,
        state_compression_rows,
    })
}
