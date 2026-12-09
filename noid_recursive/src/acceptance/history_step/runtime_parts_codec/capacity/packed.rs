use super::*;
use crate::{
    acceptance::trace::{
        r_pcs_region::link_recordings_purpose, region_source_binding::pack_recording_only_blocks,
    },
    region_sidecar::{LinkRegionSidecarVk, RecordingDuplexRegionVk},
};

pub(super) const MAGIC: &[u8; 8] = b"O1V5PK01";
const ROLES: usize = 3;
const RECORDING_SLICES: usize = 6;

pub(super) fn encode(parts: &bank::RuntimeParts) -> Result<Vec<u8>, V2Error> {
    let config = parts.config();
    check_config(config)?;
    let native = bank::Class::Native;
    let native_config = config.class(native);
    let block = parts.block_vk(native).selected_registry_slices()?;
    validate_slices(block, native_config.outer_m())?;
    let rec = parts.parent_vk().rec_c();
    let layouts = rec.fixed_blocks().ok_or_else(encoding)?;
    if layouts.len() != ROLES {
        return Err(encoding().into());
    }
    let layout_refs = layouts.iter().map(|(layout, _)| layout).collect::<Vec<_>>();
    let (offsets, w_log) = pack_recording_only_blocks(&layout_refs);
    if rec.w_log() != w_log
        || layouts
            .iter()
            .zip(offsets)
            .any(|((_, offset), canonical)| *offset != canonical)
    {
        return Err(encoding().into());
    }
    check_recording_slices(rec.slices(), native_config.outer_m())?;
    let all_layouts = [parts.child_layout(native), parts.parent_layout(native)]
        .into_iter()
        .chain(layout_refs);
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(noid_tx::experimental_object::OBJECT_VERSION as u64).to_le_bytes());
    out.extend_from_slice(&flags(config).to_le_bytes());
    for class in bank::Class::ALL {
        put_explicit_v2_config(&mut out, config.class(class));
    }
    put_block_slices(&mut out, block)?;
    for &slice in rec.slices() {
        put_slice(&mut out, slice)?;
    }
    for layout in all_layouts {
        if checked_add(out.len(), layout_len(layout)?)?
            > HISTORY_STEP_RUNTIME_PARTS_COMPACT_MAX_BYTES
        {
            return Err(encoding().into());
        }
        put_layout(&mut out, layout)?;
    }
    Ok(out)
}

fn check_config(config: bank::Config) -> Result<(), V2Error> {
    if config.active_classes() != [bank::Class::Native]
        || config.class(bank::Class::Native).outer_m() != 25
    {
        return Err(encoding().into());
    }
    Ok(())
}

fn check_recording_slices(
    slices: &[WitnessSlice; RECORDING_SLICES],
    m: usize,
) -> Result<(), V2Error> {
    if slices
        .iter()
        .any(|slice| slice.log2_len > m || slice.index >= (1usize << (m - slice.log2_len)))
    {
        return Err(encoding().into());
    }
    Ok(())
}

fn read_header(
    reader: &mut Reader<'_>,
) -> Result<
    (
        bank::Config,
        SelectedZkBlockRegionVkSlices,
        [WitnessSlice; RECORDING_SLICES],
    ),
    V2Error,
> {
    if reader.take(8)? != MAGIC
        || reader.take(8)? != (noid_tx::experimental_object::OBJECT_VERSION as u64).to_le_bytes()
    {
        return Err(encoding().into());
    }
    let flags = u64::from_le_bytes(reader.take(8)?.try_into().map_err(|_| encoding())?);
    let config = config_with_flags(
        [
            read_explicit_v2_config(reader)?,
            read_explicit_v2_config(reader)?,
            read_explicit_v2_config(reader)?,
        ],
        flags,
    )?;
    check_config(config)?;
    let block = read_block_slices(reader)?;
    let m = config.class(bank::Class::Native).outer_m();
    validate_slices(block, m)?;
    let rec: [WitnessSlice; RECORDING_SLICES] = (0..RECORDING_SLICES)
        .map(|_| read_slice(reader))
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| encoding())?;
    check_recording_slices(&rec, m)?;
    Ok((config, block, rec))
}

pub(super) fn decode(encoded: &[u8]) -> Result<bank::RuntimeParts, V2Error> {
    let mut preflight = Reader::new(encoded)?;
    read_header(&mut preflight)?;
    for _ in 0..2 + ROLES {
        preflight_layout(&mut preflight)?;
    }
    preflight.finish()?;

    let mut reader = Reader::new(encoded)?;
    let (config, block, rec_slices) = read_header(&mut reader)?;
    let child = read_layout(&mut reader)?;
    let parent = read_layout(&mut reader)?;
    let layouts = (0..ROLES)
        .map(|_| read_layout(&mut reader))
        .collect::<Result<Vec<_>, _>>()?;
    reader.finish()?;

    let layout_refs = layouts.iter().collect::<Vec<_>>();
    let (offsets, w_log) = pack_recording_only_blocks(&layout_refs);
    let rec = RecordingDuplexRegionVk::new_fixed(
        link_recordings_purpose(),
        w_log,
        rec_slices,
        layouts.into_iter().zip(offsets).collect(),
    )?;
    let link = LinkRegionSidecarVk::new_recordings(rec)?;
    let native = config.class(bank::Class::Native);
    let block = BlockRegionSidecarVk::from_object_registry_slices(native.block_geometry(), block)?;
    let parts = bank::RuntimeParts::new(
        config,
        [block.clone(), block.clone(), block.clone()],
        [child.clone(), child.clone(), child],
        [parent.clone(), parent.clone(), parent],
    )?
    .with_packed_regions(&link, &block)?;
    if encode(&parts)? != encoded {
        return Err(encoding().into());
    }
    Ok(parts)
}
