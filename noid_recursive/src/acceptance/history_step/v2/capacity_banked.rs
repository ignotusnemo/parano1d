// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

//! Versioned proof classes sharing an authenticated authorization boundary.
//! Each matrix verifies the selected predecessor and preserves all carried
//! matrix obligations across class changes.

use super::*;
use noid_ivc_core::field_circuit::f128_from_u128;
mod assembly;
#[cfg(all(feature = "research-wide-state", feature = "research-binary-hash"))]
mod packed_artifact;
#[cfg(all(feature = "research-wide-state", feature = "research-binary-hash"))]
pub use packed_artifact::{PackedNativeRecipe, PackedNativeRuntime};
mod authorization_origin;
mod proof_hash_origin;
pub use proof_hash_origin::{ProofHashOriginCertificate, MAX_PROOF_HASH_ORIGIN_BYTES};
mod unified_origin;
pub use unified_origin::UnifiedOriginCertificate;
mod bank;
mod config;
mod decision;
mod parent;
mod shared_parent;
mod wire;
pub use assembly::{
    assemble_frozen, derive_assembled_block_vk, prepare_for_pow, prove_built, Built, PreparedForPow,
};
#[cfg(all(
    feature = "research-capacity-fixtures",
    feature = "research-binary-hash"
))]
pub use assembly::{
    research_assemble_frozen_with_table, research_freeze_packed_ancestry,
    research_prepare_packed_for_pow, PackedAncestryShape, PackedPredecessor, PackedTerminal,
};
pub use authorization_origin::{AuthorizationOriginCertificate, MAX_AUTHORIZATION_ORIGIN_BYTES};
use bank::install_claim;
pub use bank::{Bank, Origin, VerifiedOrigin};
pub use config::{Class, Config};
use config::{Lane, BANK, BASE, MATRIX, ORIGIN, ORIGIN_ACC, ORIGIN_ID, POINT, POST, TIP_CLASS};
#[cfg(feature = "research-capacity-fixtures")]
pub use decision::verify_matrix_freezing_terminal;
pub use decision::{verify_terminal, AcceptedTerminal};
#[cfg(feature = "research-binary-hash")]
pub use wire::{
    decode_packed_block_payload, encode_packed_block_payload, packed_block_payload_max_bytes,
};
pub use wire::{decode_terminal, encode_terminal, terminal_max_bytes, TERMINAL_VERSION};

const PROOF_DOMAIN: &[u8] = b"history-step-banked-v2";
const FOLD_DOMAIN: &[u8] = b"history-step-banked-fold-v2";
const ROUTE_DOMAIN: &[u8] = b"history-step-banked-route-v2";

#[derive(Clone, Debug)]
pub struct RuntimeParts {
    config: Config,
    parent_vk: LinkRegionSidecarVk,
    block_vks: [BlockRegionSidecarVk; 3],
    child_layouts: [DuplexLayout; 3],
    parent_layouts: [DuplexLayout; 3],
    geometry: HistoryStepParentGeometry,
}
impl RuntimeParts {
    pub fn new(
        config: Config,
        block_vks: [BlockRegionSidecarVk; 3],
        child_layouts: [DuplexLayout; 3],
        parent_layouts: [DuplexLayout; 3],
    ) -> Result<Self, V2Error> {
        for &class in config.active_classes() {
            let vk = &block_vks[class.index()];
            if !vk.supports_objects()
                || vk.version() != crate::region_sidecar::BLOCK_REGION_SELECTED_ZK_SIDECAR_VERSION
                || *vk
                    != BlockRegionSidecarVk::from_object_registry_slices(
                        config.class(class).block_geometry(),
                        vk.selected_registry_slices()?,
                    )?
            {
                return Err(V2Error::Runtime);
            }
        }
        let native = Class::Native.index();
        for class in [Class::Small, Class::Large] {
            let i = class.index();
            if !config.is_active(class)
                && (block_vks[i] != block_vks[native]
                    || child_layouts[i] != child_layouts[native]
                    || parent_layouts[i] != parent_layouts[native])
            {
                return Err(V2Error::Layout);
            }
        }
        let active = config.active_classes();
        let params: Vec<_> = active
            .iter()
            .map(|c| config.class(*c).pcs_params())
            .collect();
        let children: Vec<_> = active
            .iter()
            .map(|c| child_layouts[c.index()].clone())
            .collect();
        let parents: Vec<_> = active
            .iter()
            .map(|c| parent_layouts[c.index()].clone())
            .collect();
        let geometry = match params.as_slice() {
            [only] => HistoryStepParentGeometry::single(
                only,
                child_layouts[native].clone(),
                parent_layouts[native].clone(),
            )?,
            _ => HistoryStepParentGeometry::three_classes(&params, children, parents)?,
        };
        let parent_vk = geometry.canonical_vk(&config.io_spec())?;
        Ok(Self {
            config,
            parent_vk,
            block_vks,
            child_layouts,
            parent_layouts,
            geometry,
        })
    }
    pub fn config(&self) -> Config {
        self.config
    }
    pub fn parent_vk(&self) -> &LinkRegionSidecarVk {
        &self.parent_vk
    }
    #[cfg(feature = "research-capacity-fixtures")]
    pub fn protected_source_ranges(&self, class: Class) -> Vec<(u32, u32)> {
        let block = self.block_vk(class);
        let parent = self.parent_vk();
        let mut ranges = Vec::new();
        let mut add = |slices: &[noid_ivc_core::public_io::WitnessSlice]| {
            ranges.extend(
                slices
                    .iter()
                    .map(|slice| (slice.start() as u32, (slice.start() + slice.len()) as u32)),
            );
        };
        add(block.wallet_a().slices());
        add(block.meta_a().slices());
        add(block.wallet_b().slices());
        add(block.meta_b().slices());
        add(block.owner_c().slices());
        add(block.main_c().slices());
        if let Some((leaf, path)) = parent.pcs() {
            add(leaf.slices());
            add(path.slices());
        }
        add(parent.rec_c().slices());
        add(&[self.config.io_spec().io_slice]);
        ranges
    }
    pub fn block_vk(&self, class: Class) -> &BlockRegionSidecarVk {
        &self.block_vks[class.index()]
    }
    pub fn child_layout(&self, class: Class) -> &DuplexLayout {
        &self.child_layouts[class.index()]
    }
    pub fn parent_layout(&self, class: Class) -> &DuplexLayout {
        &self.parent_layouts[class.index()]
    }

    #[cfg(all(
        feature = "research-capacity-fixtures",
        feature = "research-binary-hash"
    ))]
    pub fn with_packed_regions(
        mut self,
        parent: &LinkRegionSidecarVk,
        block: &BlockRegionSidecarVk,
    ) -> Result<Self, V2Error> {
        if self.config.active_classes() != [Class::Native]
            || *block
                != BlockRegionSidecarVk::from_object_registry_slices(
                    self.config.class(Class::Native).block_geometry(),
                    block.selected_registry_slices()?,
                )?
        {
            return Err(V2Error::Runtime);
        }
        self.parent_vk = parent.clone();
        self.block_vks[Class::Native.index()] = block.clone();
        Ok(self)
    }
}

pub trait MatrixSource: Send + Sync {
    fn load(&self, class: Class) -> Result<HistoryStepMatrixLease, V2Error>;
}

pub struct Runtime {
    bank: Bank,
    parts: RuntimeParts,
    matrices: Box<dyn MatrixSource>,
    cache: decision::ClaimCache,
}
impl Runtime {
    pub fn new(
        bank: Bank,
        parts: RuntimeParts,
        matrices: Box<dyn MatrixSource>,
    ) -> Result<Self, V2Error> {
        bank.check_parts(&parts)?;
        Ok(Self {
            bank,
            parts,
            matrices,
            cache: Default::default(),
        })
    }
    pub fn bank(&self) -> &Bank {
        &self.bank
    }
    pub fn parts(&self) -> &RuntimeParts {
        &self.parts
    }
    /// Warm the source's authenticated artifact cache before mining. This
    /// grants no terminal authority and never skips matrix authentication.
    pub fn prepare_matrix_cache(&self, class: Class) -> Result<(), V2Error> {
        self.load_matrix(class).map(drop)
    }
    fn load_matrix(&self, class: Class) -> Result<HistoryStepMatrixLease, V2Error> {
        self.bank.config().class_position(class)?;
        let matrix = self.matrices.load(class)?;
        self.bank.authenticate(class, &matrix)?;
        Ok(matrix)
    }
}
struct NoMatrix;
impl MatrixSource for NoMatrix {
    fn load(&self, _: Class) -> Result<HistoryStepMatrixLease, V2Error> {
        Err(V2Error::Matrix)
    }
}

pub fn derive_runtime_parts(
    config: Config,
    mut block_vks: [BlockRegionSidecarVk; 3],
) -> Result<RuntimeParts, V2Error> {
    let native = Class::Native.index();
    for class in [Class::Small, Class::Large] {
        if !config.is_active(class) {
            block_vks[class.index()] = block_vks[native].clone();
        }
    }
    let mut children = std::array::from_fn(|_| placeholder_history_step_recording_layout(1 << 14));
    let mut parents = children.clone();
    for _ in 0..16 {
        let parts =
            RuntimeParts::new(config, block_vks.clone(), children.clone(), parents.clone())?;
        let runtime = Runtime::new(
            Bank::pin([[0; 32]; 3], &parts),
            parts.clone(),
            Box::new(NoMatrix),
        )?;
        let mut next_children = children.clone();
        let mut next_parents = parents.clone();
        for &class in config.active_classes() {
            let (_, scratch) =
                parent::shape_only_arm(&runtime, class, vec![F128::ZERO; config.io_len()])?;
            next_children[class.index()] = scratch.child.layout;
            next_parents[class.index()] = scratch.parent.layout;
        }
        for class in [Class::Small, Class::Large] {
            if !config.is_active(class) {
                next_children[class.index()] = next_children[native].clone();
                next_parents[class.index()] = next_parents[native].clone();
            }
        }
        if next_children == children && next_parents == parents {
            return Ok(parts);
        }
        children = next_children;
        parents = next_parents;
    }
    Err(V2Error::Layout)
}

/// Persisted bytes are not acceptance authority. Verification also requires
/// the independently authenticated legacy boundary and both matrix lanes.
pub struct Terminal {
    class: Class,
    proof: V2Proof,
}
impl Terminal {
    pub fn class(&self) -> Class {
        self.class
    }
    pub fn claimed_origin(&self, runtime: &Runtime) -> Result<Origin, V2Error> {
        let parsed = runtime.bank.parse(&self.proof.io)?;
        if parsed.class != self.class {
            return Err(V2Error::Io);
        }
        Ok(parsed.origin)
    }
    pub fn accumulator(&self, bank: &Bank) -> Result<ChainAccumulator, V2Error> {
        let parsed = bank.parse(&self.proof.io)?;
        if parsed.class != self.class {
            return Err(V2Error::Io);
        }
        Ok(parsed.accumulator)
    }
}
