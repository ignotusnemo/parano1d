//! Arithmetic replay of the compiled State verifier and its fixed-map claim.

use super::{
    compiled_pcs::{self, ClaimTrace, OpeningTrace},
    mul_ext, pin_eq, pin_eq_ext,
    self_verify::{
        bind_statement_field_parts_c1_trace, flat_digest_lanes, observe_flat_digest,
        zerocheck_field_verify_c1_trace, C1QuirkyDirectClaimTrace, C1ZerocheckClaimTrace,
        C1ZerocheckProofTrace, FieldPostCommitTraceContext, FlatDigestExpr, PcsWalkObligations,
    },
    ExtExpr, FieldR1csBuilder, LinExpr, F128, F256,
};
use crate::region_sidecar::{
    verify_joint_c1_region_sidecar_trace_post_commit, BlockRegionSidecarVk,
    JointC1RegionSidecarProof, LinkRegionSidecarVk,
};
use noid_ivc_core::{
    compiled_state::{proof, split, CompiledState, Layout, SourceBinding},
    field_circuit::{f128_from_u128, FsChannelOps, FsChannelUnionRecorder, RecordedChannel},
    pcs::{C1QuirkyDirectClaim, Commitment, PcsParams, LOG_PACKING},
};
use std::ops::Range;

#[cfg(feature = "research-binary-hash")]
pub(crate) mod binary_paths;
#[cfg(feature = "research-binary-hash")]
pub mod binary_sidecar;
mod map_fold;
pub use map_fold::{verify_map_fold, MapCarryTrace, MapFoldProofTrace};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Profile,
    SourceView,
    Sidecar,
}

/// Fixed selectors of a source view. Free coordinates remain circuit data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuxiliaryShape {
    pub k_skip: usize,
    pub selectors: Vec<Option<bool>>,
}

impl AuxiliaryShape {
    fn representative(&self) -> C1QuirkyDirectClaim {
        C1QuirkyDirectClaim {
            k_skip: self.k_skip,
            // An extension point outside F128 gives every Lagrange basis
            // coefficient nonzero support, including all skipped coordinates.
            z_skip: F256::new(F128::new(2, 0), F128::ONE),
            x_rest: self
                .selectors
                .iter()
                .map(|bit| match bit {
                    Some(false) => F256::ZERO,
                    Some(true) => F256::ONE,
                    None => F256::new(F128::new(2, 0), F128::ONE),
                })
                .collect(),
            value: F256::ZERO,
        }
    }
}

/// Derive this shape from the authenticated bank's immutable compiled map.
/// Matrix identity, source interpretation, public indices and view selectors
/// form fixed verifier data. A parent relation must bind the returned map claim.
pub struct VerifierShape {
    matrix_digest: [u8; 32],
    source_identity: [u8; 32],
    params: PcsParams,
    layout: Layout,
    public: Vec<(usize, Option<F128>)>,
    auxiliary: Vec<AuxiliaryShape>,
}

impl VerifierShape {
    pub fn new(
        compiled: &CompiledState<'_>,
        public: &[usize],
        auxiliary: &[AuxiliaryShape],
    ) -> Result<Self, Error> {
        Self::with_identity(
            compiled,
            public,
            auxiliary,
            compiled.matrix().statement_digest(),
            compiled.source_identity(),
        )
    }

    fn with_identity(
        compiled: &CompiledState<'_>,
        public: &[usize],
        auxiliary: &[AuxiliaryShape],
        matrix_digest: [u8; 32],
        source_identity: [u8; 32],
    ) -> Result<Self, Error> {
        let params = proof::params(compiled);
        if compiled_pcs::supported(&params).is_err()
            || compiled.source_binding() != SourceBinding::Digest
        {
            return Err(Error::Profile);
        }
        let public_values: Vec<_> = public.iter().map(|&wire| (wire, F128::ZERO)).collect();
        let auxiliary_values: Vec<_> = auxiliary
            .iter()
            .map(AuxiliaryShape::representative)
            .collect();
        split::validate_observations(
            compiled,
            &Commitment {
                root: [0; 32],
                params: params.clone(),
            },
            &public_values,
            &auxiliary_values,
        )
        .map_err(|_| Error::SourceView)?;
        Ok(Self {
            matrix_digest,
            source_identity,
            params,
            layout: compiled.layout().clone(),
            public: public
                .iter()
                .map(|&wire| {
                    let bit = compiled
                        .source_location(wire)
                        .and_then(|(_, bit)| bit.map(|_| compiled.scale(wire)));
                    (wire, bit)
                })
                .collect(),
            auxiliary: auxiliary.to_vec(),
        })
    }

    pub fn source_identity(&self) -> [u8; 32] {
        self.source_identity
    }

    /// Derive the source view shape by replaying the immutable region VKs.
    /// The empty proof determines allocations and carries no instance data.
    pub(crate) fn with_joint_region(
        compiled: &CompiledState<'_>,
        public: &[usize],
        link: &LinkRegionSidecarVk,
        block: &BlockRegionSidecarVk,
    ) -> Result<Self, Error> {
        Self::with_joint_region_lanes(
            compiled,
            public,
            link,
            block,
            compiled.matrix().statement_digest(),
            compiled.source_identity(),
        )
    }

    /// The caller supplies digests from the checked bank statement. The
    /// recursion takes them from its public lanes, including at the origin.
    pub(crate) fn with_joint_region_lanes(
        compiled: &CompiledState<'_>,
        public: &[usize],
        link: &LinkRegionSidecarVk,
        block: &BlockRegionSidecarVk,
        matrix_digest: [u8; 32],
        source_identity: [u8; 32],
    ) -> Result<Self, Error> {
        let mut shape = Self::with_identity(compiled, public, &[], matrix_digest, source_identity)?;
        let m = shape.layout.original_log;
        let proof = crate::region_sidecar::shape_only_joint_c1_region_sidecar_proof(link, block, m)
            .map_err(|_| Error::Sidecar)?;
        let mut builder = FieldR1csBuilder::new_witness_only();
        let mut channel = FsChannelUnionRecorder::new_c1(b"compiled-state-joint-c1-v1");
        let root = super::self_verify::alloc_flat_digest(&mut builder, &[0; 32]);
        let identity = MapIdentityTrace {
            matrix: super::self_verify::alloc_flat_digest(&mut builder, &shape.matrix_digest),
            source: super::self_verify::alloc_flat_digest(&mut builder, &shape.source_identity),
        };
        let values = public
            .iter()
            .map(|_| LinExpr::from_wire(builder.alloc_f128(F128::ZERO)))
            .collect::<Vec<_>>();
        bind_post_commit_instance(
            &mut builder,
            &mut channel,
            &shape,
            &identity,
            &root,
            &values,
        );
        let (_, claims) =
            FieldPostCommitTraceContext::collect_c1(&root, m, &mut channel, |outer| {
                verify_joint_c1_region_sidecar_trace_post_commit(
                    &mut builder,
                    outer,
                    link,
                    block,
                    &proof,
                )
            })
            .map_err(|_| Error::Sidecar)?;
        let mut auxiliary = Vec::with_capacity(claims.len());
        for claim in claims {
            let selectors = claim
                .x_rest
                .iter()
                .map(|coordinate| {
                    if coordinate.lo.is_const() && coordinate.hi.is_const() {
                        match coordinate.eval(&[]) {
                            F256::ZERO => Ok(Some(false)),
                            F256::ONE => Ok(Some(true)),
                            _ => Err(Error::SourceView),
                        }
                    } else {
                        Ok(None)
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            auxiliary.push(AuxiliaryShape {
                k_skip: claim.k_skip,
                selectors,
            });
        }
        let representative = auxiliary
            .iter()
            .map(AuxiliaryShape::representative)
            .collect::<Vec<_>>();
        let public_values = public
            .iter()
            .map(|&wire| (wire, F128::ZERO))
            .collect::<Vec<_>>();
        split::validate_observations(
            compiled,
            &Commitment {
                root: [0; 32],
                params: shape.params.clone(),
            },
            &public_values,
            &representative,
        )
        .map_err(|_| Error::SourceView)?;
        shape.auxiliary = auxiliary;
        Ok(shape)
    }
}

fn alloc_ext(b: &mut FieldR1csBuilder, value: F256) -> ExtExpr {
    ExtExpr::new(
        LinExpr::from_wire(b.alloc_f128(value.lo)),
        LinExpr::from_wire(b.alloc_f128(value.hi)),
    )
}

pub struct InnerProductTrace {
    pub rounds: Vec<[ExtExpr; 2]>,
    pub final_source: ExtExpr,
    pub final_coefficient: ExtExpr,
}

impl InnerProductTrace {
    fn alloc(b: &mut FieldR1csBuilder, native: &split::InnerProductProof) -> Self {
        Self {
            rounds: native
                .rounds
                .iter()
                .map(|pair| pair.map(|v| alloc_ext(b, v)))
                .collect(),
            final_source: alloc_ext(b, native.final_source),
            final_coefficient: alloc_ext(b, native.final_coefficient),
        }
    }
}

pub struct ProofTrace {
    pub field_zero: C1ZerocheckProofTrace,
    pub bit_zero: C1ZerocheckProofTrace,
    pub native_zero: Option<C1ZerocheckProofTrace>,
    pub partial_targets: [ExtExpr; 2],
    pub field_linear: InnerProductTrace,
    pub bit_linear: InnerProductTrace,
    pub field_parts: Vec<ExtExpr>,
    pub opening: OpeningTrace,
}

impl ProofTrace {
    pub fn alloc(
        b: &mut FieldR1csBuilder,
        shape: &VerifierShape,
        native: &split::Proof,
        alloc_paths: bool,
    ) -> Result<Self, Error> {
        if native.native_zero.is_some() != (shape.layout.native_products != 0)
            || native.field_linear.rounds.len() != shape.layout.field_virtual_log
            || native.bit_linear.rounds.len() != shape.layout.bit_source_log
            || native.field_parts.len() != shape.layout.field_prefix.count_ones() as usize
        {
            return Err(Error::Shape);
        }
        Ok(Self {
            field_zero: C1ZerocheckProofTrace::alloc(
                b,
                &native.field_zero,
                shape.layout.field_constraint_log,
            ),
            bit_zero: C1ZerocheckProofTrace::alloc(
                b,
                &native.bit_zero,
                shape.layout.bit_constraint_log,
            ),
            native_zero: native
                .native_zero
                .as_ref()
                .map(|p| C1ZerocheckProofTrace::alloc(b, p, shape.layout.native_constraint_log)),
            partial_targets: native.partial_targets.map(|v| alloc_ext(b, v)),
            field_linear: InnerProductTrace::alloc(b, &native.field_linear),
            bit_linear: InnerProductTrace::alloc(b, &native.bit_linear),
            field_parts: native
                .field_parts
                .iter()
                .map(|&v| alloc_ext(b, v))
                .collect(),
            opening: OpeningTrace::alloc(b, &native.opening, &shape.params, alloc_paths)
                .map_err(|_| Error::Shape)?,
        })
    }
}

/// Serialize the fixed public indices and variable values exactly as the
/// native bincode Vec<(usize, F128)> observation, including its byte header.
fn observe_public(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    public: &[LinExpr],
) {
    let mut words = vec![LinExpr::constant(F128::new(public.len() as u64, 0))];
    for (&(index, bit_scale), value) in shape.public.iter().zip(public) {
        check_public_bit(b, value, bit_scale);
        words.push(LinExpr::constant(F128::new(index as u64, 0)));
        let bits = b.decompose_bits_le(value, 128);
        for half in 0..2 {
            let word = bits[half * 64..(half + 1) * 64].iter().enumerate().fold(
                LinExpr::zero(),
                |sum, (i, &wire)| {
                    sum.add(&LinExpr::from_wire(wire).scale(f128_from_u128(1u128 << i)))
                },
            );
            words.push(word);
        }
    }
    let lanes: Vec<_> = words
        .chunks(2)
        .map(|pair| {
            pair[0].add(
                &pair
                    .get(1)
                    .cloned()
                    .unwrap_or_else(LinExpr::zero)
                    .scale(f128_from_u128(1u128 << 64)),
            )
        })
        .collect();
    channel.observe_lanes(b, (8 + 24 * public.len()) as u64, &lanes);
}

fn check_public_bit(b: &mut FieldR1csBuilder, value: &LinExpr, bit_scale: Option<F128>) {
    if let Some(scale) = bit_scale {
        let product = b.mul(value, &value.add_const(scale));
        pin_eq(b, &LinExpr::from_wire(product), &LinExpr::zero());
    }
}

fn observe_joint_public(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    public: &[LinExpr],
) {
    let indices: Vec<_> = shape.public.iter().map(|&(index, _)| index).collect();
    for (&(_, bit_scale), value) in shape.public.iter().zip(public) {
        check_public_bit(b, value, bit_scale);
    }
    channel.observe_bytes_const(b, &bincode::serialize(&indices).unwrap());
    channel.observe_f128_slice(b, public);
}

fn bind_instance(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
) {
    bind_statement_field_parts_c1_trace(b, channel, &identity.matrix, &shape.params, root);
    channel.observe_label(b, b"compiled-source-layout-digest-v2");
    observe_flat_digest(b, channel, &identity.source);
    observe_public(b, channel, shape, public);
}

fn bind_post_commit_instance(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
) {
    bind_statement_field_parts_c1_trace(b, channel, &identity.matrix, &shape.params, root);
    channel.observe_label(b, b"compiled-source-layout-digest-v2");
    observe_flat_digest(b, channel, &identity.source);
    observe_joint_public(b, channel, shape, public);
    channel.observe_label(b, b"compiled-state-post-commit-v1");
}

/// Bind the verifier-selected post-commit sidecars and their openings in the
/// same transcript as the certified packed State relation.
pub fn verify_with_post_commit_trace<Ch: FsChannelOps>(
    b: &mut FieldR1csBuilder,
    channel: &mut Ch,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
    proof: &ProofTrace,
    sidecar: impl FnOnce(
        &mut FieldR1csBuilder,
        &mut Ch,
    ) -> Result<(Vec<C1QuirkyDirectClaimTrace>, Vec<ClaimTrace>), Error>,
    region: Option<&mut PcsWalkObligations>,
) -> Result<(MapClaimTrace, Vec<Range<usize>>), Error> {
    if public.len() != shape.public.len() {
        return Err(Error::Shape);
    }
    bind_post_commit_instance(b, channel, shape, identity, root, public);
    let (auxiliary, views) = sidecar(b, channel)?;
    verify_after_instance(
        b, channel, shape, identity, root, public, &auxiliary, &views, proof, region,
    )
}

fn bind_auxiliary(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    auxiliary: &[C1QuirkyDirectClaimTrace],
) {
    channel.observe_f128(b, &LinExpr::constant(F128::new(auxiliary.len() as u64, 0)));
    for (claim, geometry) in auxiliary.iter().zip(&shape.auxiliary) {
        for (coordinate, selector) in claim.x_rest.iter().zip(&geometry.selectors) {
            if let Some(bit) = selector {
                pin_eq_ext(
                    b,
                    coordinate,
                    &ExtExpr::constant(if *bit { F256::ONE } else { F256::ZERO }),
                );
            }
        }
        channel.observe_f128(b, &LinExpr::constant(F128::new(claim.k_skip as u64, 0)));
        channel.observe_f256(b, &claim.z_skip);
        super::self_verify::observe_pinned_c1_point(b, channel, &claim.x_rest);
        channel.observe_f256(b, &claim.value);
    }
    if shape.layout.native_products != 0 {
        channel.observe_label(b, b"native-extension-products-v1");
    }
    channel.observe_label(b, b"split-source-linear-v2");
}

fn verify_dot(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    mut target: ExtExpr,
    proof: &InnerProductTrace,
) -> Vec<ExtExpr> {
    let mut point = Vec::with_capacity(proof.rounds.len());
    for pair in &proof.rounds {
        channel.observe_f256_slice(b, pair);
        let r = channel.sample_f256(b);
        let linear = mul_ext(b, &target, &r);
        let quadratic = mul_ext(b, &r, &r.add_const(F256::ONE));
        let quadratic = mul_ext(b, &pair[1], &quadratic);
        target = pair[0].add(&linear).add(&quadratic);
        point.push(r);
    }
    let final_product = mul_ext(b, &proof.final_coefficient, &proof.final_source);
    pin_eq_ext(b, &target, &final_product);
    channel.observe_f256(b, &proof.final_source);
    channel.observe_f256(b, &proof.final_coefficient);
    point
}

#[must_use = "bind every scalar into the compiled-map accumulator or terminal decision"]
pub struct MapClaimTrace {
    source_identity: [u8; 32],
    source_identity_lanes: FlatDigestExpr,
    public_indices: Vec<usize>,
    auxiliary: Vec<C1QuirkyDirectClaimTrace>,
    values: Vec<ExtExpr>,
    claims: Vec<C1ZerocheckClaimTrace>,
    mixes: Vec<[ExtExpr; 3]>,
    constant: ExtExpr,
    public_values: Vec<LinExpr>,
    public_weights: Vec<ExtExpr>,
    auxiliary_weights: Vec<ExtExpr>,
    field_point: Vec<ExtExpr>,
    bit_point: Vec<ExtExpr>,
    combine: ExtExpr,
    coefficient: ExtExpr,
}

/// Route the bank keys through public instance lanes. The terminal boundary
/// pins the same lanes to the independently authenticated bank. This keeps
/// the recursive matrix independent of its own digests.
pub struct MapIdentityTrace {
    pub matrix: FlatDigestExpr,
    pub source: FlatDigestExpr,
}

#[must_use = "bind the sidecar recordings, deferred PCS paths and fixed-map claim"]
pub(crate) struct LinkedStateTrace {
    pub(crate) claim: MapClaimTrace,
    pub(crate) independent_sidecar: Option<RecordedChannel>,
    pub(crate) sidecar_child: RecordedChannel,
    pub(crate) pcs_paths: PcsWalkObligations,
    pub(crate) query_ranges: Vec<Range<usize>>,
}

/// Replay the hash sidecar against the same commitment, source plan and
/// instance used by the typed opening. Claims come from arithmetic replay.
pub(crate) fn verify_with_joint_sidecar(
    b: &mut FieldR1csBuilder,
    relation_channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
    proof: &ProofTrace,
    sidecar: &JointC1RegionSidecarProof,
    link_vk: &LinkRegionSidecarVk,
    block_vk: &BlockRegionSidecarVk,
    shared_transcript: bool,
) -> Result<LinkedStateTrace, Error> {
    if public.len() != shape.public.len() {
        return Err(Error::Shape);
    }
    let (independent_sidecar, (sidecar_child, auxiliary)) = if shared_transcript {
        bind_post_commit_instance(b, relation_channel, shape, identity, root, public);
        let claims = FieldPostCommitTraceContext::collect_c1(
            root,
            shape.layout.original_log,
            relation_channel,
            |outer| {
                verify_joint_c1_region_sidecar_trace_post_commit(
                    b, outer, link_vk, block_vk, sidecar,
                )
            },
        )
        .map_err(|_| Error::Sidecar)?;
        (None, claims)
    } else {
        let mut outer = FsChannelUnionRecorder::new_c1(b"compiled-native-hash-walk-research-v2");
        bind_statement_field_parts_c1_trace(b, &mut outer, &identity.matrix, &shape.params, root);
        observe_public(b, &mut outer, shape, public);
        outer.observe_label(b, b"compiled-source-layout-digest-v2");
        observe_flat_digest(b, &mut outer, &identity.source);
        let claims = FieldPostCommitTraceContext::collect_c1(
            root,
            shape.layout.original_log,
            &mut outer,
            |outer| {
                verify_joint_c1_region_sidecar_trace_post_commit(
                    b, outer, link_vk, block_vk, sidecar,
                )
            },
        )
        .map_err(|_| Error::Sidecar)?;
        bind_instance(b, relation_channel, shape, identity, root, public);
        (Some(outer.finish()), claims)
    };
    let mut pcs_paths = PcsWalkObligations::default();
    let region = (!proof.opening.paths_allocated).then_some(&mut pcs_paths);
    let (claim, query_ranges) = verify_after_instance(
        b,
        relation_channel,
        shape,
        identity,
        root,
        public,
        &auxiliary,
        &[],
        proof,
        region,
    )?;
    Ok(LinkedStateTrace {
        claim,
        independent_sidecar,
        sidecar_child,
        pcs_paths,
        query_ranges,
    })
}

impl MapClaimTrace {
    pub fn source_identity(&self) -> [u8; 32] {
        self.source_identity
    }

    pub fn transcript_values(&self) -> &[ExtExpr] {
        &self.values
    }

    pub fn public_indices(&self) -> &[usize] {
        &self.public_indices
    }

    pub fn auxiliary_views(&self) -> &[C1QuirkyDirectClaimTrace] {
        &self.auxiliary
    }
}

fn add_claim_values(values: &mut Vec<ExtExpr>, claim: &C1ZerocheckClaimTrace) {
    values.push(claim.z.clone());
    values.extend_from_slice(&claim.mlv_challenges);
    values.extend_from_slice(&claim.r_rest);
    values.extend([
        claim.a_eval.clone(),
        claim.b_eval.clone(),
        claim.c_eval.clone(),
    ]);
}

/// Replay every algebraic and PCS check. The channel must start with
/// FsChannelTrace::new_c1(..., b"compiled-state-c1-v2"). The returned claim
/// retains the exact fixed-map equation. Region mode also returns all walks.
pub fn verify(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    root: &FlatDigestExpr,
    public: &[LinExpr],
    auxiliary: &[C1QuirkyDirectClaimTrace],
    proof: &ProofTrace,
    region: Option<&mut PcsWalkObligations>,
) -> Result<(MapClaimTrace, Vec<Range<usize>>), Error> {
    let identity = MapIdentityTrace {
        matrix: flat_digest_lanes(&shape.matrix_digest).map(LinExpr::constant),
        source: flat_digest_lanes(&shape.source_identity).map(LinExpr::constant),
    };
    verify_with_bank_lanes(
        b, channel, shape, &identity, root, public, auxiliary, proof, region,
    )
}

/// Replay against bank keys supplied by the recursive link and checked by
/// the terminal's authenticated bank boundary.
pub fn verify_with_bank_lanes(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
    auxiliary: &[C1QuirkyDirectClaimTrace],
    proof: &ProofTrace,
    region: Option<&mut PcsWalkObligations>,
) -> Result<(MapClaimTrace, Vec<Range<usize>>), Error> {
    if public.len() != shape.public.len() {
        return Err(Error::Shape);
    }
    bind_instance(b, channel, shape, identity, root, public);
    verify_after_instance(
        b,
        channel,
        shape,
        identity,
        root,
        public,
        auxiliary,
        &[],
        proof,
        region,
    )
}

fn verify_after_instance(
    b: &mut FieldR1csBuilder,
    channel: &mut impl FsChannelOps,
    shape: &VerifierShape,
    identity: &MapIdentityTrace,
    root: &FlatDigestExpr,
    public: &[LinExpr],
    auxiliary: &[C1QuirkyDirectClaimTrace],
    extra_views: &[ClaimTrace],
    proof: &ProofTrace,
    region: Option<&mut PcsWalkObligations>,
) -> Result<(MapClaimTrace, Vec<Range<usize>>), Error> {
    if auxiliary.len() != shape.auxiliary.len()
        || auxiliary
            .iter()
            .zip(&shape.auxiliary)
            .any(|(claim, geometry)| {
                claim.k_skip != geometry.k_skip || claim.x_rest.len() != geometry.selectors.len()
            })
        || proof.field_linear.rounds.len() != shape.layout.field_virtual_log
        || proof.bit_linear.rounds.len() != shape.layout.bit_source_log
        || proof.native_zero.is_some() != (shape.layout.native_products != 0)
        || proof.field_parts.len() != shape.layout.field_prefix.count_ones() as usize
    {
        return Err(Error::Shape);
    }
    bind_auxiliary(b, channel, shape, auxiliary);
    channel.observe_label(b, b"field-domain");
    let field = zerocheck_field_verify_c1_trace(
        b,
        channel,
        shape.layout.field_constraint_log,
        &proof.field_zero,
    );
    channel.observe_label(b, b"bit-domain");
    let bits = zerocheck_field_verify_c1_trace(
        b,
        channel,
        shape.layout.bit_constraint_log,
        &proof.bit_zero,
    );
    let native = proof.native_zero.as_ref().map(|proof| {
        channel.observe_label(b, b"native-domain");
        zerocheck_field_verify_c1_trace(b, channel, shape.layout.native_constraint_log, proof)
    });
    let claims: Vec<_> = [Some(&field), Some(&bits), native.as_ref()]
        .into_iter()
        .flatten()
        .collect();
    let mixes: Vec<[ExtExpr; 3]> = claims
        .iter()
        .map(|_| std::array::from_fn(|_| channel.sample_f256(b)))
        .collect();
    let constant = channel.sample_f256(b);
    let public_weights: Vec<_> = public.iter().map(|_| channel.sample_f256(b)).collect();
    let auxiliary_weights: Vec<_> = auxiliary.iter().map(|_| channel.sample_f256(b)).collect();
    let mut target = constant.clone();
    for (claim, mix) in claims.iter().zip(&mixes) {
        for (weight, value) in mix
            .iter()
            .zip([&claim.a_eval, &claim.b_eval, &claim.c_eval])
        {
            target = target.add(&mul_ext(b, weight, value));
        }
    }
    for (weight, value) in public_weights.iter().zip(public) {
        target = target.add(&mul_ext(
            b,
            weight,
            &ExtExpr::new(value.clone(), LinExpr::zero()),
        ));
    }
    for (weight, claim) in auxiliary_weights.iter().zip(auxiliary) {
        target = target.add(&mul_ext(b, weight, &claim.value));
    }
    pin_eq_ext(
        b,
        &proof.partial_targets[0].add(&proof.partial_targets[1]),
        &target,
    );
    channel.observe_f256_slice(b, &proof.partial_targets);
    let field_point = verify_dot(
        b,
        channel,
        proof.partial_targets[0].clone(),
        &proof.field_linear,
    );
    let bit_point = verify_dot(
        b,
        channel,
        proof.partial_targets[1].clone(),
        &proof.bit_linear,
    );
    let combine = channel.sample_f256(b);
    let coefficient = proof.field_linear.final_coefficient.add(&mul_ext(
        b,
        &combine,
        &proof.bit_linear.final_coefficient,
    ));
    let mut pcs_claims = Vec::new();
    let mut offset = 0usize;
    let mut combined = ExtExpr::zero();
    for value in &proof.field_parts {
        let log = (shape.layout.field_prefix - offset).ilog2() as usize;
        let mut selector = ExtExpr::one();
        for (i, point) in field_point[log..].iter().enumerate() {
            let factor = if offset >> (log + i) & 1 == 0 {
                point.add_const(F256::ONE)
            } else {
                point.clone()
            };
            selector = mul_ext(b, &selector, &factor);
        }
        combined = combined.add(&mul_ext(b, &selector, value));
        pcs_claims.push(ClaimTrace {
            start: offset,
            packed_log: log,
            kind: noid_ivc_core::pcs::typed_c1::Kind::Field,
            evaluation: C1QuirkyDirectClaimTrace {
                k_skip: 0,
                z_skip: ExtExpr::zero(),
                x_rest: field_point[..log].to_vec(),
                value: value.clone(),
            },
        });
        offset += 1usize << log;
    }
    pin_eq_ext(b, &combined, &proof.field_linear.final_source);
    pcs_claims.push(ClaimTrace {
        start: shape.layout.bit_start,
        packed_log: shape.layout.bit_source_log - LOG_PACKING,
        kind: noid_ivc_core::pcs::typed_c1::Kind::Bits,
        evaluation: C1QuirkyDirectClaimTrace {
            k_skip: 0,
            z_skip: ExtExpr::zero(),
            x_rest: bit_point.clone(),
            value: proof.bit_linear.final_source.clone(),
        },
    });
    pcs_claims.extend_from_slice(extra_views);
    let walks = compiled_pcs::verify(
        b,
        channel,
        root,
        &shape.params,
        &pcs_claims,
        &proof.opening,
        region,
    )
    .map_err(|_| Error::Shape)?;
    let mut values = Vec::new();
    for claim in &claims {
        add_claim_values(&mut values, claim);
    }
    for mix in &mixes {
        values.extend(mix.iter().cloned());
    }
    values.push(constant.clone());
    values.extend(public_weights.iter().cloned());
    values.extend(auxiliary_weights.iter().cloned());
    values.push(target);
    values.extend(field_point.iter().cloned());
    values.extend(bit_point.iter().cloned());
    values.extend([combine.clone(), coefficient.clone()]);
    Ok((
        MapClaimTrace {
            source_identity: shape.source_identity,
            source_identity_lanes: identity.source.clone(),
            public_indices: shape.public.iter().map(|&(wire, _)| wire).collect(),
            auxiliary: auxiliary
                .iter()
                .map(|claim| C1QuirkyDirectClaimTrace {
                    k_skip: claim.k_skip,
                    z_skip: claim.z_skip.clone(),
                    x_rest: claim.x_rest.clone(),
                    value: claim.value.clone(),
                })
                .collect(),
            values,
            claims: claims.into_iter().cloned().collect(),
            mixes,
            constant,
            public_values: public.to_vec(),
            public_weights,
            auxiliary_weights,
            field_point,
            bit_point,
            combine,
            coefficient,
        },
        walks,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::self_verify::alloc_flat_digest;
    use super::*;
    use noid_ivc_core::{field_circuit::FsChannelTrace, field_r1cs::FieldR1cs, pcs};

    struct Fixture {
        matrix: FieldR1cs,
        witness: Vec<F128>,
        triples: Vec<[u32; 3]>,
        public: Vec<(usize, F128)>,
        auxiliary: Vec<C1QuirkyDirectClaim>,
        views: Vec<AuxiliaryShape>,
    }

    fn fixture(native_products: bool) -> Fixture {
        let mut b = FieldR1csBuilder::new();
        let mut public = Vec::new();
        for i in 0..24 {
            let x = b.alloc_f128(F128::new(i + 13, 19));
            let y = b.alloc_f128(F128::new(89, i + 31));
            let bit = b.alloc_bool(i % 3 == 0);
            let product = b.mul_f256(
                &ExtExpr::new(LinExpr::from_wire(x), LinExpr::from_wire(y)),
                &ExtExpr::new(LinExpr::from_wire(y), LinExpr::from_wire(x)),
            );
            let (lo, hi) = b.materialize_f256(&product);
            if i == 3 {
                for wire in [lo, hi, bit] {
                    public.push((wire.0 as usize, b.values()[wire.0 as usize]));
                }
            }
        }
        let triples = if native_products {
            b.extension_product_rows().to_vec()
        } else {
            Vec::new()
        };
        let (matrix, witness) = b.build();
        let wire = public[0].0;
        let views = vec![AuxiliaryShape {
            k_skip: 0,
            selectors: (0..matrix.m).map(|i| Some(wire >> i & 1 == 1)).collect(),
        }];
        let mut auxiliary = vec![views[0].representative()];
        auxiliary[0].z_skip = F256::ZERO;
        auxiliary[0].value = F256::from_base(witness[wire]);
        Fixture {
            matrix,
            witness,
            triples,
            public,
            auxiliary,
            views,
        }
    }

    fn compile(fixture: &Fixture) -> CompiledState<'_> {
        if fixture.triples.is_empty() {
            CompiledState::with_copy_aliases(&fixture.matrix).unwrap()
        } else {
            CompiledState::with_native_products(&fixture.matrix, &[], &fixture.triples, &[])
                .unwrap()
        }
    }

    fn allocate_auxiliary(
        b: &mut FieldR1csBuilder,
        claims: &[C1QuirkyDirectClaim],
    ) -> Vec<C1QuirkyDirectClaimTrace> {
        claims
            .iter()
            .map(|claim| C1QuirkyDirectClaimTrace {
                k_skip: claim.k_skip,
                z_skip: alloc_ext(b, claim.z_skip),
                x_rest: claim.x_rest.iter().map(|&v| alloc_ext(b, v)).collect(),
                value: alloc_ext(b, claim.value),
            })
            .collect()
    }

    #[test]
    fn shared_state_opening_replays_the_additional_bound_bit_view() {
        use crate::acceptance::history_step::compiled_wire as wire;
        use noid_ivc_core::{
            challenger::Challenger,
            pcs::typed_c1::{self, Claim, Kind},
        };

        let fixture = fixture(false);
        let compiled = compile(&fixture).with_leading_field_view(1, 1).unwrap();
        let packed = compiled.pack(&fixture.witness).unwrap();
        let (root, data) = noid_ivc_core::pcs::commit(&packed, &proof::params(&compiled));
        let claim_at = |point| Claim {
            start: 0,
            packed_log: 0,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaim {
                k_skip: 0,
                z_skip: F256::ZERO,
                x_rest: point,
                value: F256::ZERO,
            },
        };
        let (packet, value) = split::prove_with_post_commit_openings(
            &compiled,
            &packed,
            &root,
            &data,
            &[],
            |channel| {
                let mut claim = claim_at(channel.sample_f256_vec(LOG_PACKING));
                claim.evaluation.value = typed_c1::evaluate(&packed, &claim).unwrap();
                Ok((
                    claim.evaluation.value,
                    split::PostCommitClaims {
                        rows: Vec::new(),
                        views: vec![claim],
                    },
                ))
            },
        )
        .unwrap();
        let payload = wire::encode_with_bit_views(&compiled, &packet, 2).unwrap();
        assert!(wire::decode(&compiled, &payload).is_err());
        let packet = wire::decode_with_bit_views(&compiled, &payload, 2).unwrap();
        let expected =
            split::verify_with_post_commit_openings(&compiled, &root, &[], &packet, |channel| {
                let mut view = claim_at(channel.sample_f256_vec(LOG_PACKING));
                view.evaluation.value = value;
                Ok(split::PostCommitClaims {
                    rows: Vec::new(),
                    views: vec![view],
                })
            })
            .unwrap();
        let shape = VerifierShape::new(&compiled, &[], &[]).unwrap();
        let mut b = FieldR1csBuilder::new();
        let root_wires = alloc_flat_digest(&mut b, &root.root);
        let identity = MapIdentityTrace {
            matrix: alloc_flat_digest(&mut b, &compiled.matrix().statement_digest()),
            source: alloc_flat_digest(&mut b, &compiled.source_identity()),
        };
        let proof = ProofTrace::alloc(&mut b, &shape, &packet, false).unwrap();
        let mut channel = FsChannelUnionRecorder::new_c1(b"compiled-state-joint-c1-v1");
        let opened = alloc_ext(&mut b, value);
        let mut obligations = PcsWalkObligations::default();
        let (found, _) = verify_with_post_commit_trace(
            &mut b,
            &mut channel,
            &shape,
            &identity,
            &root_wires,
            &[],
            &proof,
            |b, channel| {
                Ok((
                    Vec::new(),
                    vec![ClaimTrace {
                        start: 0,
                        packed_log: 0,
                        kind: Kind::Bits,
                        evaluation: C1QuirkyDirectClaimTrace {
                            k_skip: 0,
                            z_skip: ExtExpr::zero(),
                            x_rest: channel.sample_f256_vec(b, LOG_PACKING),
                            value: opened.clone(),
                        },
                    }],
                ))
            },
            Some(&mut obligations),
        )
        .unwrap();
        assert_eq!(
            found
                .transcript_values()
                .iter()
                .map(|value| value.eval(b.values()))
                .collect::<Vec<_>>(),
            expected.transcript_values()
        );
        assert!(!obligations.paths.is_empty());
        let wire = opened.lo.terms[0].0 as usize;
        let (matrix, mut witness) = b.build();
        assert!(matrix.satisfies(&witness));
        witness[wire] += F128::ONE;
        assert!(!matrix.satisfies(&witness));
    }

    fn record_trace(
        shape: &VerifierShape,
        root: &Commitment,
        public: &[(usize, F128)],
        auxiliary: &[C1QuirkyDirectClaim],
        native: &split::Proof,
        bank_lanes: Option<([u8; 32], [u8; 32])>,
    ) -> (FieldR1csBuilder, MapClaimTrace, Range<usize>) {
        let mut b = FieldR1csBuilder::new();
        let mut channel = FsChannelTrace::new_c1(&mut b, b"compiled-state-c1-v2");
        let start = b.num_wires();
        let root = alloc_flat_digest(&mut b, &root.root);
        let public: Vec<_> = public
            .iter()
            .map(|&(_, v)| LinExpr::from_wire(b.alloc_f128(v)))
            .collect();
        let auxiliary = allocate_auxiliary(&mut b, auxiliary);
        let end = b.num_wires();
        let proof = ProofTrace::alloc(&mut b, shape, native, true).unwrap();
        let (claim, _) = if let Some((matrix, source)) = bank_lanes {
            // These cells model the externally opened instance, like the
            // HistoryStep I/O slice. Pinning values here changes the matrix.
            let identity = MapIdentityTrace {
                matrix: flat_digest_lanes(&matrix).map(|v| LinExpr::from_wire(b.alloc_f128(v))),
                source: flat_digest_lanes(&source).map(|v| LinExpr::from_wire(b.alloc_f128(v))),
            };
            verify_with_bank_lanes(
                &mut b,
                &mut channel,
                shape,
                &identity,
                &root,
                &public,
                &auxiliary,
                &proof,
                None,
            )
        } else {
            verify(
                &mut b,
                &mut channel,
                shape,
                &root,
                &public,
                &auxiliary,
                &proof,
                None,
            )
        }
        .unwrap();
        (b, claim, start..end)
    }

    fn trace(
        shape: &VerifierShape,
        root: &Commitment,
        public: &[(usize, F128)],
        auxiliary: &[C1QuirkyDirectClaim],
        native: &split::Proof,
    ) -> (FieldR1cs, Vec<F128>, Vec<F256>, Range<usize>) {
        let (b, claim, inputs) = record_trace(shape, root, public, auxiliary, native, None);
        assert_eq!(claim.source_identity(), shape.source_identity());
        assert_eq!(
            claim.public_indices(),
            shape
                .public
                .iter()
                .map(|&(wire, _)| wire)
                .collect::<Vec<_>>()
        );
        assert_eq!(claim.auxiliary_views().len(), auxiliary.len());
        let values = claim
            .transcript_values()
            .iter()
            .map(|v| v.eval(b.values()))
            .collect();
        eprintln!("compiled-state replay rows={}", b.num_wires());
        let (matrix, witness) = b.build();
        (matrix, witness, values, inputs)
    }

    #[test]
    fn fixed_map_fold_replays_origin_and_parent_in_the_same_matrix() {
        let f = fixture(true);
        let c = compile(&f);
        let source = c.pack(&f.witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&c));
        let native =
            split::prove_after_commit(&c, &source, &root, &data, &f.public, &f.auxiliary).unwrap();
        let obligation =
            split::verify_algebra_and_opening(&c, &root, &f.public, &f.auxiliary, &native).unwrap();
        let equation = obligation.fixed_map_equation(&c).unwrap();
        let base_proof = equation.prove_fold(&c, None).unwrap();
        let base = equation.verify_fold(None, &base_proof).unwrap();
        let next_proof = equation.prove_fold(&c, Some(&base)).unwrap();
        let next = equation.verify_fold(Some(&base), &next_proof).unwrap();
        next.discharge(&c).unwrap();
        let shape = VerifierShape::new(
            &c,
            &f.public.iter().map(|&(i, _)| i).collect::<Vec<_>>(),
            &f.views,
        )
        .unwrap();
        let record = |incoming: Option<&split::AccumulatedMapClaim>,
                      proof: &split::MapFoldProof,
                      expected: &split::AccumulatedMapClaim,
                      source_identity| {
            let (mut b, pending, _) = record_trace(
                &shape,
                &root,
                &f.public,
                &f.auxiliary,
                &native,
                Some((shape.matrix_digest, source_identity)),
            );
            let parent_present = LinExpr::from_wire(b.alloc_bool(incoming.is_some()));
            let parent = MapCarryTrace::alloc(&mut b, &shape, incoming).unwrap();
            let proof = MapFoldProofTrace::alloc(&mut b, proof);
            let folded =
                verify_map_fold(&mut b, &shape, &pending, &parent_present, &parent, &proof)
                    .unwrap();
            let lane = expected.public_lane();
            let public: Vec<_> = lane
                .point
                .into_iter()
                .chain([lane.value])
                .flat_map(|x| [x.lo, x.hi])
                .map(|x| LinExpr::from_wire(b.alloc_f128(x)))
                .collect();
            folded.bind_public_lane(&mut b, &public).unwrap();
            let row = folded
                .row_point
                .iter()
                .map(|v| v.eval(b.values()))
                .collect::<Vec<_>>();
            let column = folded
                .column_point
                .iter()
                .map(|v| v.eval(b.values()))
                .collect::<Vec<_>>();
            let value = folded.value.eval(b.values());
            let (matrix, witness) = b.build();
            (matrix, witness, row, column, value)
        };
        let mut digest = None;
        for (incoming, proof, expected) in [
            (None, &base_proof, &base),
            (Some(&base), &next_proof, &next),
        ] {
            let (matrix, witness, row, column, value) =
                record(incoming, proof, expected, shape.source_identity);
            assert_eq!(row, expected.row_point());
            assert_eq!(column, expected.column_point());
            assert_eq!(value, expected.value());
            assert!(matrix.satisfies(&witness));
            let current = matrix.statement_digest();
            assert_eq!(*digest.get_or_insert(current), current);
        }
        let mut altered = next_proof;
        altered.map_evaluation += F256::ONE;
        let (matrix, witness, _, _, _) =
            record(Some(&base), &altered, &next, shape.source_identity);
        assert!(!matrix.satisfies(&witness));
        drop(matrix);
        let mut wrong_identity = shape.source_identity;
        wrong_identity[0] ^= 1;
        let (matrix, witness, _, _, _) = record(None, &base_proof, &base, wrong_identity);
        assert_eq!(matrix.statement_digest(), digest.unwrap());
        assert!(!matrix.satisfies(&witness));
    }

    #[test]
    fn full_native_product_replay_matches_the_verified_fixed_map_equation() {
        let f = fixture(true);
        let c = compile(&f);
        assert!(c.layout().native_products > 0);
        let source = c.pack(&f.witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&c));
        let native =
            split::prove_after_commit(&c, &source, &root, &data, &f.public, &f.auxiliary).unwrap();
        let obligation =
            split::verify_algebra_and_opening(&c, &root, &f.public, &f.auxiliary, &native).unwrap();
        let expected = obligation.transcript_values();
        assert_eq!(
            obligation.public_indices().collect::<Vec<_>>(),
            f.public.iter().map(|&(i, _)| i).collect::<Vec<_>>()
        );
        assert_eq!(obligation.auxiliary_views(), f.auxiliary);
        obligation.discharge(&c).unwrap();
        let shape = VerifierShape::new(
            &c,
            &f.public.iter().map(|&(i, _)| i).collect::<Vec<_>>(),
            &f.views,
        )
        .unwrap();
        let (matrix, witness, values, inputs) =
            trace(&shape, &root, &f.public, &f.auxiliary, &native);
        assert_eq!(values, expected);
        assert!(matrix.satisfies(&witness));
        assert!(matrix.flip_battery(&witness).survivors(inputs).is_empty());
    }

    #[test]
    fn regenerated_replay_rejects_an_altered_shared_source_projection() {
        let f = fixture(false);
        let c = compile(&f);
        let source = c.pack(&f.witness).unwrap();
        let (root, data) = pcs::commit(&source, &proof::params(&c));
        let mut native =
            split::prove_after_commit(&c, &source, &root, &data, &f.public, &f.auxiliary).unwrap();
        let shape = VerifierShape::new(
            &c,
            &f.public.iter().map(|&(i, _)| i).collect::<Vec<_>>(),
            &f.views,
        )
        .unwrap();
        native.opening.bit_slices[0][17] += F256::ONE;
        assert!(split::verify(&c, &root, &f.public, &f.auxiliary, &native).is_err());
        let (matrix, witness, _, _) = trace(&shape, &root, &f.public, &f.auxiliary, &native);
        assert!(!matrix.satisfies(&witness));
    }

    #[test]
    fn fixed_auxiliary_selectors_exclude_internal_native_coordinates() {
        let f = fixture(true);
        let c = compile(&f);
        let mut views = f.views.clone();
        views[0].selectors.fill(None);
        assert!(matches!(
            VerifierShape::new(&c, &[], &views),
            Err(Error::SourceView)
        ));
        // Every skipped coordinate is covered even when the supplied example
        // at z=0 would assign zero weight to an internal product coordinate.
        let row = f.triples[0][1] as usize;
        let mut selectors: Vec<_> = (1..f.matrix.m).map(|i| Some(row >> i & 1 == 1)).collect();
        if selectors.len() > 2 {
            selectors[2] = None;
        }
        let skipped = AuxiliaryShape {
            k_skip: 1,
            selectors,
        };
        assert!(matches!(
            VerifierShape::new(&c, &[], &[skipped]),
            Err(Error::SourceView)
        ));
    }
}
