// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

//! Joint-bank terminal encoding. Public IO carries the immutable legacy
//! origin; the independently verified origin certificate remains mandatory.

use super::super::super::wire::{
    decode_f128_vec, decode_field_proof, encode_f128_vec, encode_field_proof, field_proof_len,
    Reader,
};
use super::*;
use crate::region_sidecar::{
    canonical_joint_c1_region_sidecar_len, decode_joint_c1_region_sidecar_canonical,
    encode_joint_c1_region_sidecar_canonical,
};

mod compression;

pub const TERMINAL_VERSION: u8 = noid_chain::history_step::HISTORY_STEP_TERMINAL_V2_VERSION;
const PREFIX: usize = 42;

#[cfg(feature = "research-binary-hash")]
mod packed {
    use super::*;
    use crate::acceptance::history_step::{
        decode_packed_state_with_paths, encode_packed_state_with_paths,
        packed_state_with_paths_max_bytes, PackedStateWithPaths,
    };
    use noid_ivc_core::compiled_state::{blake3_compression::proof::Circuit, CompiledState};

    pub(in super::super) const SEPARATE: u8 = 1;
    pub(in super::super) const SHARED: u8 = 2;
    const HEADER: usize = 5;

    pub(in super::super) fn packed_payload_bounds(
        runtime: &Runtime,
        state: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<(usize, usize, usize), V2Error> {
        let config = runtime.bank.config();
        if config.active_classes() != [Class::Native] {
            return Err(V2Error::Runtime);
        }
        let region = canonical_joint_c1_region_sidecar_len(
            runtime.parts.parent_vk(),
            runtime.parts.block_vk(Class::Native),
            config.class(Class::Native).outer_m(),
        )?;
        let state = if runtime.parts.parent_vk().pcs().is_none() {
            crate::acceptance::history_step::wire::compiled::shared::max_bytes(state, circuit)?
        } else {
            packed_state_with_paths_max_bytes(state, &circuit.params(), circuit.matrix().k_log)?
        };
        let total = HEADER
            .checked_add(state)
            .and_then(|bytes| bytes.checked_add(region))
            .ok_or(V2Error::Io)?;
        Ok((state, region, total))
    }

    pub fn packed_block_payload_max_bytes(
        runtime: &Runtime,
        state: &CompiledState<'_>,
        circuit: &Circuit,
    ) -> Result<usize, V2Error> {
        packed_payload_bounds(runtime, state, circuit).map(|(_, _, total)| total)
    }

    pub fn encode_packed_block_payload(
        runtime: &Runtime,
        state: &CompiledState<'_>,
        circuit: &Circuit,
        packet: &PackedStateWithPaths,
        region: &[u8],
    ) -> Result<Vec<u8>, V2Error> {
        let (state_bound, region_len, _) = packed_payload_bounds(runtime, state, circuit)?;
        if region.len() != region_len {
            return Err(V2Error::Io);
        }
        if runtime.parts.parent_vk().pcs().is_none() {
            return Err(V2Error::Runtime);
        }
        let state = encode_packed_state_with_paths(
            state,
            &circuit.params(),
            circuit.matrix().k_log,
            packet,
        )?;
        if state.len() > state_bound {
            return Err(V2Error::Io);
        }
        encode_packed_payload(SEPARATE, &state, region)
    }

    pub fn decode_packed_block_payload(
        runtime: &Runtime,
        state: &CompiledState<'_>,
        circuit: &Circuit,
        bytes: &[u8],
    ) -> Result<(PackedStateWithPaths, Vec<u8>), V2Error> {
        if runtime.parts.parent_vk().pcs().is_none() {
            return Err(V2Error::Runtime);
        }
        let bounds = packed_payload_bounds(runtime, state, circuit)?;
        decode_packed_payload(SEPARATE, bytes, bounds, |bytes| {
            Ok(decode_packed_state_with_paths(
                state,
                &circuit.params(),
                circuit.matrix().k_log,
                bytes,
            )?)
        })
    }

    pub(in super::super) fn encode_packed_payload(
        version: u8,
        state: &[u8],
        region: &[u8],
    ) -> Result<Vec<u8>, V2Error> {
        let len = u32::try_from(state.len()).map_err(|_| V2Error::Io)?;
        let mut bytes = Vec::with_capacity(HEADER + state.len() + region.len());
        bytes.push(version);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(state);
        bytes.extend_from_slice(region);
        Ok(compression::pack(&bytes)
            .map_err(|_| V2Error::Io)?
            .unwrap_or(bytes))
    }

    pub(in super::super) fn decode_packed_payload<T>(
        version: u8,
        bytes: &[u8],
        (state_bound, region_len, max_bytes): (usize, usize, usize),
        decode_state: impl FnOnce(&[u8]) -> Result<T, V2Error>,
    ) -> Result<(T, Vec<u8>), V2Error> {
        let payload = compression::unpack(bytes, max_bytes).map_err(|_| V2Error::Io)?;
        let mut reader = Reader::new(&payload);
        if reader.take(1)? != [version] {
            return Err(V2Error::Io);
        }
        let state_len =
            u32::from_le_bytes(reader.take(4)?.try_into().map_err(|_| V2Error::Io)?) as usize;
        if state_len > state_bound {
            return Err(V2Error::Io);
        }
        let packet = decode_state(reader.take(state_len)?)?;
        let region = reader.take(region_len)?.to_vec();
        reader.finish()?;
        Ok((packet, region))
    }
}

#[cfg(feature = "research-binary-hash")]
pub(super) use packed::{
    decode_packed_payload, encode_packed_payload, packed_payload_bounds, SHARED,
};

#[cfg(feature = "research-binary-hash")]
pub use packed::{
    decode_packed_block_payload, encode_packed_block_payload, packed_block_payload_max_bytes,
};

pub fn terminal_max_bytes(runtime: &Runtime, class: Class) -> Result<usize, V2Error> {
    runtime.bank.config().class_position(class)?;
    let config = runtime.bank.config().class(class);
    Ok(PREFIX
        + 32
        + runtime.bank.config().io_len() * 16
        + field_proof_len(config.shape(), &config.pcs_params())?
        + canonical_joint_c1_region_sidecar_len(
            &runtime.parts.parent_vk,
            runtime.parts.block_vk(class),
            config.outer_m(),
        )?)
}

pub fn encode_terminal(runtime: &Runtime, terminal: &Terminal) -> Result<Vec<u8>, V2Error> {
    let class = terminal.class;
    let config = runtime.bank.config().class(class);
    let parsed = runtime.bank.parse(&terminal.proof.io)?;
    if parsed.class != class {
        return Err(V2Error::Io);
    }
    parsed.origin.check(&runtime.bank)?;
    if pcs_params_statement_bytes(&terminal.proof.commitment.params)
        != pcs_params_statement_bytes(&config.pcs_params())
    {
        return Err(V2Error::Runtime);
    }
    let max = terminal_max_bytes(runtime, class)?;
    let mut out = Vec::with_capacity(max);
    out.push(TERMINAL_VERSION);
    out.extend_from_slice(&parsed.accumulator.height.to_le_bytes());
    out.extend_from_slice(&parsed.accumulator.tip_semantic_id);
    out.push(class.wire_id());
    out.extend_from_slice(&terminal.proof.commitment.root);
    encode_f128_vec(&mut out, &terminal.proof.io, runtime.bank.config().io_len())?;
    encode_field_proof(
        &mut out,
        &terminal.proof.field,
        config.shape(),
        &config.pcs_params(),
        true,
    )?;
    out.extend_from_slice(&encode_joint_c1_region_sidecar_canonical(
        &runtime.parts.parent_vk,
        runtime.parts.block_vk(class),
        config.outer_m(),
        &terminal.proof.sidecar,
    )?);
    if out.len() > max {
        return Err(V2Error::Io);
    }
    if let Some(packed) = compression::pack(&out[PREFIX + 32..]).map_err(|_| V2Error::Io)? {
        out.truncate(PREFIX + 32);
        out.extend_from_slice(&packed);
    }
    Ok(out)
}

/// Bounded decode is not acceptance. The caller must invoke `verify_terminal`
/// with an authenticated origin and the selected sealed header.
pub fn decode_terminal(runtime: &Runtime, bytes: &[u8]) -> Result<Terminal, V2Error> {
    let class = runtime
        .bank
        .config()
        .class_from_wire(*bytes.get(41).ok_or(V2Error::Io)?)?;
    let config = runtime.bank.config().class(class);
    if bytes.len() < PREFIX + 33
        || bytes.len() > terminal_max_bytes(runtime, class)?
        || bytes[0] != TERMINAL_VERSION
    {
        return Err(V2Error::Io);
    }
    let height = u64::from_le_bytes(bytes[1..9].try_into().map_err(|_| V2Error::Io)?);
    if height < runtime.bank.config().activation_height() {
        return Err(V2Error::Boundary);
    }
    let root = bytes[PREFIX..PREFIX + 32]
        .try_into()
        .map_err(|_| V2Error::Io)?;
    // BASE is a canonical field boolean, so its first byte cannot be 0xff.
    let payload = compression::unpack(
        &bytes[PREFIX + 32..],
        terminal_max_bytes(runtime, class)? - PREFIX - 32,
    )
    .map_err(|_| V2Error::Io)?;
    let mut reader = Reader::new(&payload);
    let io = decode_f128_vec(&mut reader, runtime.bank.config().io_len())?;
    // Reject a forged origin or metadata before proof allocations and PCS work.
    let parsed = runtime.bank.parse(&io)?;
    parsed.origin.check(&runtime.bank)?;
    if parsed.class != class
        || height != parsed.accumulator.height
        || bytes[9..41] != parsed.accumulator.tip_semantic_id
    {
        return Err(V2Error::Boundary);
    }
    let field = decode_field_proof(&mut reader, config.shape(), &config.pcs_params(), true)?;
    let len = canonical_joint_c1_region_sidecar_len(
        &runtime.parts.parent_vk,
        runtime.parts.block_vk(class),
        config.outer_m(),
    )?;
    let sidecar = decode_joint_c1_region_sidecar_canonical(
        &runtime.parts.parent_vk,
        runtime.parts.block_vk(class),
        config.outer_m(),
        reader.take(len)?,
    )?;
    reader.finish()?;
    Ok(Terminal {
        class,
        proof: V2Proof {
            field,
            commitment: Commitment {
                root,
                params: config.pcs_params(),
            },
            io,
            sidecar,
        },
    })
}
