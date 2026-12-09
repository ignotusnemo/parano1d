//! State proving with the compression algebra opened from the State PCS.

use super::*;
use noid_ivc_core::compiled_state::blake3_compression::proof::SharedCompressionProof;

pub use noid_ivc_core::compiled_state::blake3_compression::proof::SHARED_STATE_DOMAIN;

pub const TRANSCRIPT: &[u8] = b"noidh/shared-state-compression-opening/v1";

pub struct SharedStateProof {
    pub root: [u8; 32],
    pub state: split::Proof,
    pub compression: SharedCompressionProof,
    pub map_fold: split::MapFoldProof,
}

pub struct SharedStateReplay {
    pub outgoing: MapCarryTrace,
    pub state_pcs: PcsWalkObligations,
    pub state_transcript: RecordedChannel,
    pub compression_transcript: RecordedChannel,
    pub block_transcript: Option<RecordedChannel>,
    state_compression_rows: usize,
}

pub(crate) fn occupied_end(
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
) -> Result<usize, String> {
    let layout = compiled.layout();
    let bit_cells = 1 << (layout.bit_source_log - LOG_PACKING);
    let state_end = layout.field_prefix.max(layout.bit_start + bit_cells);
    let table_cells = IO_WORDS << circuit.batch_log();
    if compiled.leading_field_view().map(|range| range.len()) != Some(table_cells)
        || table_cells > layout.field_prefix
        || state_end + circuit.research_shared_gate_cells() > 1 << layout.physical_log
    {
        return Err("shared State compression geometry".into());
    }
    Ok(state_end)
}

fn bind(channel: &mut FsLaneChallenger, binding: F256) {
    channel.observe_label(TRANSCRIPT);
    channel.observe_f256(binding);
}

/// Prove all State and compression claims under one State commitment.
pub fn prove<T: Send, P: Send>(
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
    witness: &[F128],
    public: &[(usize, F128)],
    incoming: Option<&split::AccumulatedMapClaim>,
    prepare_region: impl FnOnce() -> P + Send,
    block_claims: impl FnOnce(&mut FsLaneChallenger, P) -> Result<(T, Vec<C1QuirkyDirectClaim>), String>
        + Send,
) -> Result<(SharedStateProof, T, split::AccumulatedMapClaim), String> {
    let timing = std::env::var_os("NOID_COMPILED_TIMING").is_some();
    let packed_at = std::time::Instant::now();
    let state_end = occupied_end(compiled, circuit)?;
    let table = compiled
        .leading_field_view()
        .and_then(|range| witness.get(range))
        .ok_or("shared State table range")?;
    let batch = 1 << circuit.batch_log();
    let (source, compression) = rayon::join(
        || compiled.pack(witness).map_err(|error| format!("{error:?}")),
        || {
            let rows = (0..batch)
                .map(|r| std::array::from_fn(|column| f128_to_u128(table[column * batch + r])))
                .collect::<Vec<_>>();
            circuit
                .research_pack_for_shared_state(&rows)
                .map(|gates| (rows, gates))
                .map_err(|error| format!("{error:?}"))
        },
    );
    let mut source = source?;
    let (rows, gates) = compression?;
    if source[..table.len()] != *table {
        return Err("shared State table differs from the packed source".into());
    }
    circuit
        .research_place_shared_gates(&mut source, &gates, state_end)
        .map_err(|error| format!("{error:?}"))?;
    if timing {
        eprintln!(
            "[compiled-state] packed witness and compression gates: {:.3} ms",
            packed_at.elapsed().as_secs_f64() * 1000.,
        );
    }
    let commitment_at = std::time::Instant::now();
    let ((root, data), prepared) = rayon::join(
        || pcs::commit(&source, &proof::params(compiled)),
        prepare_region,
    );
    if timing {
        eprintln!(
            "[compiled-state] State commitment and walk checkpoints: {:.3} ms",
            commitment_at.elapsed().as_secs_f64() * 1000.,
        );
    }
    let (state, (block, compression), map_fold, outgoing) =
        split::prove_with_parallel_post_commit_openings_and_carry(
            compiled,
            &source,
            &root,
            &data,
            public,
            incoming,
            |channel| block_claims(channel, prepared),
            || {
                circuit
                    .research_prove_shared_algebra(&root, &source, &rows, &gates, 0)
                    .map_err(|error| format!("{error:?}"))
            },
            |channel, (compression, claims, binding)| {
                bind(channel, binding);
                Ok((compression, claims))
            },
        )?;
    Ok((
        SharedStateProof {
            root: root.root,
            state,
            compression,
            map_fold,
        },
        block,
        outgoing,
    ))
}

/// Decide a shared native receipt. The caller authenticates the ancestry carry.
pub fn verify(
    compiled: &CompiledState<'_>,
    circuit: &Circuit,
    public: &[(usize, F128)],
    packet: &SharedStateProof,
    incoming: Option<&split::AccumulatedMapClaim>,
    block_claims: impl FnOnce(&mut FsLaneChallenger) -> Result<Vec<C1QuirkyDirectClaim>, String>,
) -> Result<split::AccumulatedMapClaim, String> {
    occupied_end(compiled, circuit)?;
    let root = Commitment {
        root: packet.root,
        params: proof::params(compiled),
    };
    let pending = split::verify_with_post_commit_openings(
        compiled,
        &root,
        public,
        &packet.state,
        |channel| {
            let rows = block_claims(channel)?;
            let (views, binding) = circuit
                .research_verify_shared_algebra(&root, &packet.compression, 0)
                .map_err(|error| format!("{error:?}"))?;
            bind(channel, binding);
            Ok(split::PostCommitClaims { rows, views })
        },
    )?;
    pending.verify_carry(compiled, incoming, &packet.map_fold)
}

/// Replay the compression algebra and derive the claims for the State PCS.
/// The caller initializes the recorder with [`SHARED_STATE_DOMAIN`].
pub fn verify_openings_trace(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    circuit: &Circuit,
    state_params: &PcsParams,
    state_root: &FlatDigestExpr,
    packet: &SharedCompressionProof,
) -> Result<(Vec<ClaimTrace>, ExtExpr), Error> {
    let m = state_params
        .m
        .checked_sub(LOG_PACKING)
        .ok_or(Error::Shape)?;
    let bound = 1usize
        .checked_shl(m.try_into().map_err(|_| Error::Shape)?)
        .ok_or(Error::Shape)?;
    let gates = circuit.research_shared_gate_cells();
    let gate_start = bound.checked_sub(gates).ok_or(Error::Shape)?;
    if IO_WORDS << circuit.batch_log() > gate_start
        || packet.algebra.io_values.len() != IO_WORDS
        || packet.evaluations.len() != circuit.research_shared_view_count()
    {
        return Err(Error::Shape);
    }
    let shape = Shape {
        matrix: circuit.matrix(),
        output: circuit.output(),
        sidecar: &circuit.params(),
        state: state_params,
        io_layout: CompressionIoLayout::Aligned,
    };
    bind_statement_field_parts_c1_trace(
        b,
        channel,
        &const_flat_digest(&shape.matrix.statement_digest()),
        state_params,
        state_root,
    );
    channel.observe_bytes_const(b, &(gate_start as u64).to_le_bytes());
    channel.observe_bytes_const(b, &0u64.to_le_bytes());
    channel.observe_bytes_const(b, &(shape.output as u64).to_le_bytes());
    let row = channel.sample_f256_vec(b, circuit.batch_log());
    let io: Vec<_> = packet
        .algebra
        .io_values
        .iter()
        .map(|&v| alloc_ext(b, v))
        .collect();
    channel.observe_f256_slice(b, &io);
    let claims = shape.algebra_claims(
        b,
        channel,
        row.clone(),
        &io,
        &packet.algebra.zerocheck,
        &packet.algebra.lincheck,
    )?;
    let evaluations: Vec<_> = packet
        .evaluations
        .iter()
        .map(|&value| alloc_ext(b, value))
        .collect();
    let mut next = evaluations.iter();
    let mut views = Vec::with_capacity(evaluations.len());
    let supports = [None, None]
        .into_iter()
        .chain(circuit.research_shared_io_supports().map(Some));
    for (claim, support) in claims.into_iter().zip(supports) {
        bind_prefix_trace(b, claim, gates, Some(bound), support, &mut next, &mut views)?;
    }
    let (table, prefix) = raw_table_view(b, channel, row, &io);
    bind_prefix_trace(b, table, prefix, None, None, &mut next, &mut views)?;
    if next.next().is_some() {
        return Err(Error::Shape);
    }
    channel.observe_f256_slice(b, &evaluations);
    Ok((views, channel.sample_f256(b)))
}

/// Replay the shared State proof and carry, returning every deferred hash check.
pub fn replay_shared_state(
    b: &mut FieldR1csBuilder,
    state: &VerifierShape,
    circuit: &Circuit,
    bank: &MapIdentityTrace,
    public: &[LinExpr],
    incoming_live: &LinExpr,
    incoming: &MapCarryTrace,
    packet: &SharedStateProof,
    block_walk: Option<BlockWalkReplay<'_>>,
) -> Result<SharedStateReplay, Error> {
    use super::super::super::self_verify::{alloc_flat_digest, FieldPostCommitTraceContext};
    use crate::region_sidecar::verify_joint_c1_region_sidecar_trace_post_commit;

    let bit_end = state.layout.bit_start + (1 << (state.layout.bit_source_log - LOG_PACKING));
    if bit_end.max(state.layout.field_prefix) + circuit.research_shared_gate_cells()
        > 1 << state.layout.physical_log
        || IO_WORDS << circuit.batch_log() > state.layout.field_prefix
    {
        return Err(Error::Shape);
    }
    let state_compression_rows =
        crate::acceptance::history_step::state_compression_rows(&state.params)
            .map_err(|_| Error::Shape)?;
    let root = alloc_flat_digest(b, &packet.root);
    let proof = ProofTrace::alloc(b, state, &packet.state, false)?;
    let mut state_channel = BaseSelectableParentRecorder::new_c1(b"compiled-state-joint-c1-v1");
    let mut compression_channel = BaseSelectableParentRecorder::new_c1(SHARED_STATE_DOMAIN);
    let mut state_pcs = PcsWalkObligations::default();
    let mut block_transcript = None;
    let (fresh, _) = verify_with_post_commit_trace(
        b,
        &mut state_channel,
        state,
        bank,
        &root,
        public,
        &proof,
        |b, channel| {
            let rows = if let Some(block_walk) = block_walk {
                let (recording, rows) = FieldPostCommitTraceContext::collect_c1(
                    &root,
                    state.layout.original_log,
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
            let (views, binding) = verify_openings_trace(
                b,
                &mut compression_channel,
                circuit,
                &state.params,
                &root,
                &packet.compression,
            )?;
            channel.observe_label(b, TRANSCRIPT);
            channel.observe_f256(b, &binding);
            Ok((rows, views))
        },
        Some(&mut state_pcs),
    )?;
    let fold = MapFoldProofTrace::alloc(b, &packet.map_fold);
    let outgoing = verify_map_fold(b, state, &fresh, incoming_live, incoming, &fold)?;
    Ok(SharedStateReplay {
        outgoing,
        state_pcs,
        state_transcript: state_channel.finish(),
        compression_transcript: compression_channel.finish(),
        block_transcript,
        state_compression_rows,
    })
}

/// Put the shared State predecessor's exact BinaryHash path rows in the next witness.
pub fn stage_shared_state_paths(
    b: &mut FieldR1csBuilder,
    replay: &SharedStateReplay,
    packet: &SharedStateProof,
) -> Result<std::ops::Range<usize>, Error> {
    let rows = constrain_paths(b, replay, packet)?;
    super::super::binary_paths::stage_raw_view(b, &rows, rows.len().next_power_of_two())
        .map_err(|_| Error::SourceView)
}

fn constrain_paths(
    b: &mut FieldR1csBuilder,
    replay: &SharedStateReplay,
    packet: &SharedStateProof,
) -> Result<Vec<super::super::binary_paths::CompressionRow>, Error> {
    use crate::acceptance::trace::compiled_state::binary_paths;
    let rows = binary_paths::bind_paths(b, &replay.state_pcs, &packet.state.opening.basefold)
        .map_err(|_| Error::Sidecar)?;
    if rows.len() != replay.state_compression_rows {
        return Err(Error::Shape);
    }
    Ok(rows)
}

pub fn attach_shared_replay_link(
    b: &mut FieldR1csBuilder,
    replay: &SharedStateReplay,
) -> Result<PathLinkPreparation, Error> {
    use super::super::super::r_pcs_region::prepare_recording_parent_region;
    let mut recordings = vec![&replay.compression_transcript, &replay.state_transcript];
    recordings.extend(replay.block_transcript.iter());
    prepare_recording_parent_region(b, &recordings)
        .map(PathLinkPreparation)
        .map_err(|_| Error::Sidecar)
}

pub(crate) fn stage_shared_parent_at(
    b: &mut FieldR1csBuilder,
    state: &VerifierShape,
    circuit: &Circuit,
    instance: PackedParentInstance<'_>,
    packet: &SharedStateProof,
    block_walk: BlockWalkReplay<'_>,
    table_start: Option<usize>,
) -> Result<(MapCarryTrace, std::ops::Range<usize>, PathLinkPreparation), Error> {
    use super::super::super::{mul, with_pin_gate};

    let (mut replay, rows) = with_pin_gate(instance.enabled, || {
        let replay = replay_shared_state(
            b,
            state,
            circuit,
            instance.bank,
            instance.public,
            instance.incoming_live,
            instance.incoming,
            packet,
            Some(block_walk),
        )?;
        let rows = constrain_paths(b, &replay, packet)?;
        Ok((replay, rows))
    })?;
    if let Some(start) = table_start {
        if b.num_wires() > start {
            eprintln!(
                "shared State parent requires {} wires before table start {start}",
                b.num_wires()
            );
            return Err(Error::Shape);
        }
        while b.num_wires() < start {
            b.alloc_zero_padding();
        }
    }
    let table =
        super::super::binary_paths::stage_raw_view(b, &rows, rows.len().next_power_of_two())
            .map_err(|_| Error::SourceView)?;
    let link = attach_shared_replay_link(b, &replay)?;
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
    Ok((replay.outgoing, table, link))
}

fn bind_prefix_trace<'a>(
    b: &mut FieldR1csBuilder,
    template: ClaimTrace,
    prefix: usize,
    tail_end: Option<usize>,
    support: Option<std::ops::Range<usize>>,
    values: &mut impl Iterator<Item = &'a ExtExpr>,
    views: &mut Vec<ClaimTrace>,
) -> Result<(), Error> {
    let mut offset = 0;
    let mut sum = ExtExpr::zero();
    while offset < prefix {
        let log = (prefix - offset).ilog2() as usize;
        let size = 1 << log;
        let retained = log + LOG_PACKING - template.evaluation.k_skip;
        let mut selector = ExtExpr::one();
        for (i, q) in template.evaluation.x_rest[retained..].iter().enumerate() {
            let factor = if offset >> (log + i) & 1 == 0 {
                ExtExpr::one().add(q)
            } else {
                q.clone()
            };
            selector = mul_ext(b, &selector, &factor);
        }
        if support
            .as_ref()
            .is_none_or(|range| offset < range.end && range.start < offset + size)
        {
            let value = values.next().ok_or(Error::Shape)?;
            sum = sum.add(&mul_ext(b, &selector, value));
            let mut view = template.clone();
            view.start = tail_end.map_or(template.start + offset, |end| end - offset - size);
            view.packed_log = log;
            view.evaluation.x_rest.truncate(retained);
            view.evaluation.value = value.clone();
            views.push(view);
        } else {
            pin_eq_ext(b, &selector, &ExtExpr::zero());
        }
        offset += size;
    }
    pin_eq_ext(b, &sum, &template.evaluation.value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acceptance::trace::self_verify::alloc_flat_digest;
    use noid_ivc_core::{
        challenger::Challenger, compiled_state::blake3_compression::GatePolicy,
        field_circuit::FsChannelUnionRecorder,
    };

    #[test]
    fn shared_parent_link_authenticates_all_recordings() {
        use crate::acceptance::trace::r_pcs_region::prepare_recording_parent_region;

        let mut builder = FieldR1csBuilder::new();
        let recordings = [b"state".as_slice(), b"compression", b"block"].map(|role| {
            let mut recorder = FsChannelUnionRecorder::new_c1(role);
            for value in 1..13 {
                let witness = LinExpr::from_wire(builder.alloc_f128(F128::new(value, 0)));
                recorder.observe_f128(&mut builder, &witness);
                let _ = recorder.sample_f256(&mut builder);
            }
            recorder.finish()
        });
        let link = PathLinkPreparation(
            prepare_recording_parent_region(&mut builder, &recordings.each_ref()).unwrap(),
        );
        assert_eq!(link.domains()[..2], [0, 0]);
        let (matrix, witness) = builder.build();
        assert!(matrix.satisfies(&witness));
        let mut prover = FsLaneChallenger::new_c1(b"shared parent test");
        let (mut proof, expected) = link.prove(&witness, &mut prover).unwrap();
        let check = |proof: &PathLinkProof| {
            let mut verifier = FsLaneChallenger::new_c1(b"shared parent test");
            let claims = link.verify(matrix.m, proof, &mut verifier)?;
            Ok::<_, Error>((claims, verifier.sample_f256()))
        };
        assert_eq!(check(&proof).unwrap(), (expected, prover.sample_f256()));
        proof.walk.layers[0].next_values[0][0] += F256::ONE;
        assert!(check(&proof).is_err());
    }

    #[test]
    fn shared_compression_trace_matches_native_claims_and_rejects_changed_chunk() {
        let circuit = Circuit::with_gate_policy(
            7,
            GatePolicy {
                sum: 160,
                carry: 64,
                carry_anchor_penalty: 32,
            },
        )
        .unwrap();
        let batch = 1 << circuit.batch_log();
        let mut words = [0; IO_WORDS];
        let witness = circuit
            .research_pack_for_shared_state(&vec![words; batch])
            .unwrap();
        for (i, &column) in witness[circuit.output()..circuit.output() + 2 * WORD_BITS]
            .iter()
            .enumerate()
        {
            words[INPUT_WORDS + i / WORD_BITS] |= u128::from(column.lo & 1) << (i % WORD_BITS);
        }
        let rows = vec![words; batch];
        let params = PcsParams {
            m: circuit.params().m + 1,
            log_batch_size: 5,
            log_inv_rate: 2,
            profile: PcsProfile::BinaryHash,
        };
        let mut source = vec![F128::ZERO; 1 << (params.m - LOG_PACKING)];
        for (word, &value) in words.iter().enumerate() {
            source[word * batch..(word + 1) * batch]
                .fill(F128::new(value as u64, (value >> 64) as u64));
        }
        circuit
            .research_place_shared_gates(&mut source, &witness, IO_WORDS * batch)
            .unwrap();
        assert!(circuit.research_shared_gate_cells().count_ones() > 1);
        let (root, _) = pcs::commit(&source, &params);
        let (mut packet, expected_claims, expected_binding) = circuit
            .research_prove_shared_algebra(&root, &source, &rows, &witness, 0)
            .unwrap();
        let replay = |packet: &SharedCompressionProof, check_claims| {
            let mut b = FieldR1csBuilder::new();
            let state_root = alloc_flat_digest(&mut b, &root.root);
            let mut channel = FsChannelUnionRecorder::new_c1(SHARED_STATE_DOMAIN);
            let (claims, binding) =
                verify_openings_trace(&mut b, &mut channel, &circuit, &params, &state_root, packet)
                    .unwrap();
            if check_claims {
                assert_eq!(claims.len(), expected_claims.len());
                assert_eq!(binding.eval(b.values()), expected_binding);
                for (trace, native) in claims.iter().zip(&expected_claims) {
                    assert_eq!(
                        (trace.start, trace.packed_log, trace.kind),
                        (native.start, native.packed_log, native.kind)
                    );
                    assert_eq!(trace.evaluation.k_skip, native.evaluation.k_skip);
                    assert_eq!(
                        trace.evaluation.z_skip.eval(b.values()),
                        native.evaluation.z_skip
                    );
                    assert_eq!(
                        trace.evaluation.value.eval(b.values()),
                        native.evaluation.value
                    );
                    assert_eq!(
                        trace
                            .evaluation
                            .x_rest
                            .iter()
                            .map(|x| x.eval(b.values()))
                            .collect::<Vec<_>>(),
                        native.evaluation.x_rest
                    );
                }
            }
            let (matrix, witness) = b.build();
            matrix.satisfies(&witness)
        };
        assert!(replay(&packet, true));
        packet.evaluations[0] += F256::ONE;
        assert!(!replay(&packet, false));
    }
}
