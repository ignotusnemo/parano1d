//! Deterministic field/bit views and constraint domains for a frozen State relation.
//!
//! Boolean identities are discharged by the bit representation. Free-input
//! identities use the separately pinned constant-one cell. Every remaining
//! multiplication or linear equality stays in a field or Boolean row domain.

use crate::field::F128;
use crate::field_r1cs::{FieldR1cs, SparseFieldMatrix};
use rayon::prelude::*;
use serde::Serialize;
use std::{ops::Deref, sync::Arc};

const BIT: u32 = 1 << 31;
const PAIR: u32 = 1 << 30;
const MIDDLE: u32 = BIT | PAIR;
const LOCATION: u32 = PAIR - 1;

#[cfg(feature = "research-binary-hash")]
pub mod blake3_compression;
pub mod native;
pub mod proof;
pub mod split;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Constant,
    Padding,
    NonBoolean { wire: usize },
    Alias { wire: usize },
}

#[derive(Clone, Debug, Serialize)]
pub struct Layout {
    pub original_log: usize,
    pub original_rows: usize,
    pub field_cells: usize,
    pub bit_variables: usize,
    pub field_prefix: usize,
    pub field_virtual_log: usize,
    pub bit_start: usize,
    pub bit_source_log: usize,
    pub physical_log: usize,
    pub field_constraints: usize,
    pub bit_constraints: usize,
    pub field_constraint_log: usize,
    pub bit_constraint_log: usize,
    pub representation_identities: usize,
    pub pinned_one_identities: usize,
    pub inference_pass_additions: Vec<usize>,
    pub copy_aliases: usize,
    pub zero_padding_ranges: Vec<(u32, u32)>,
    pub zero_identities: usize,
    pub copy_elimination: bool,
    pub native_products: usize,
    pub native_constraint_log: usize,
    #[serde(skip)]
    pub native_map_rows: usize,
    #[serde(skip)]
    pub original_map_ranges: Vec<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SourceBinding {
    Expanded,
    #[default]
    Digest,
}

impl SourceBinding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expanded => "expanded-v1",
            Self::Digest => "digest-v2",
        }
    }
}

enum MatrixBacking<'a> {
    Borrowed(&'a FieldR1cs),
    Shared(Arc<FieldR1cs>),
}

impl Deref for MatrixBacking<'_> {
    type Target = FieldR1cs;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(matrix) => matrix,
            Self::Shared(matrix) => matrix,
        }
    }
}

pub struct CompiledState<'a> {
    matrix: MatrixBacking<'a>,
    /// The high bit selects the packed-bit source. Other values index fields.
    indexes: Vec<u32>,
    scales: Option<Vec<u32>>,
    scale_table: Vec<F128>,
    field_wires: Vec<u32>,
    bit_wires: Vec<u32>,
    field_rows: Vec<u32>,
    bit_rows: Vec<u32>,
    layout: Layout,
    compressed_zero_ranges: Vec<u8>,
    source_header: Vec<u8>,
    leading_field_view: Option<(usize, usize)>,
    source_binding: SourceBinding,
    source_identity: std::sync::OnceLock<[u8; 32]>,
    native_products: Vec<native::Product>,
    pcs_profile: crate::pcs::PcsProfile,
    native_source_flags: Vec<u64>,
    native_affected_ranges: Vec<(u32, u32)>,
}

fn unit(matrix: &SparseFieldMatrix, row: usize, column: usize) -> bool {
    let mut terms = matrix.row(row);
    terms.next() == Some((column as u32, F128::ONE)) && terms.next().is_none()
}

fn boolean_affine(matrix: &SparseFieldMatrix, row: usize, bits: &[bool]) -> bool {
    matrix.row(row).all(|(column, coefficient)| {
        coefficient == F128::ZERO
            || (coefficient == F128::ONE && bits.get(column as usize).copied().unwrap_or(true))
    })
}

fn domain_log(count: usize) -> usize {
    count.max(128).next_power_of_two().ilog2() as usize
}

#[inline]
fn multiply_scale(left: F128, right: F128) -> F128 {
    if left == F128::ZERO || right == F128::ZERO {
        F128::ZERO
    } else if left == F128::ONE {
        right
    } else if right == F128::ONE {
        left
    } else {
        left * right
    }
}

pub const MAX_COMPRESSED_ZERO_RANGES: usize = 131_072;
const MAX_RAW_ZERO_RANGES: usize = 16 * 1024 * 1024;

fn encode_zero_ranges(ranges: &[(u32, u32)]) -> Result<Vec<u8>, Error> {
    let mut raw = Vec::new();
    let mut previous = 0;
    for &(start, end) in ranges {
        for mut value in [start - previous, end - start] {
            while value >= 128 {
                raw.push((value as u8 & 127) | 128);
                value >>= 7;
            }
            raw.push(value as u8);
        }
        previous = end;
    }
    if raw.len() > MAX_RAW_ZERO_RANGES {
        return Err(Error::Shape);
    }
    let encoded = zstd::bulk::compress(&raw, 3).map_err(|_| Error::Shape)?;
    if encoded.len() > MAX_COMPRESSED_ZERO_RANGES {
        return Err(Error::Shape);
    }
    Ok(encoded)
}

pub fn decode_zero_ranges(encoded: &[u8], rows: usize) -> Result<Vec<(u32, u32)>, Error> {
    if rows >= BIT as usize || encoded.len() > MAX_COMPRESSED_ZERO_RANGES {
        return Err(Error::Shape);
    }
    let raw = zstd::bulk::decompress(encoded, MAX_RAW_ZERO_RANGES).map_err(|_| Error::Shape)?;
    let mut position = 0;
    let varint = |position: &mut usize| -> Result<u32, Error> {
        let mut value = 0u32;
        for shift in [0, 7, 14, 21, 28] {
            let byte = *raw.get(*position).ok_or(Error::Shape)?;
            *position += 1;
            if shift == 28 && byte > 15 {
                return Err(Error::Shape);
            }
            value |= ((byte & 127) as u32) << shift;
            if byte & 128 == 0 {
                if shift != 0 && byte == 0 {
                    return Err(Error::Shape);
                }
                return Ok(value);
            }
        }
        Err(Error::Shape)
    };
    let mut ranges = Vec::new();
    let mut previous = 0u32;
    while position < raw.len() {
        let start = previous
            .checked_add(varint(&mut position)?)
            .ok_or(Error::Padding)?;
        let length = varint(&mut position)?;
        let end = start.checked_add(length).ok_or(Error::Padding)?;
        if start == 0 || length == 0 || end as usize > rows {
            return Err(Error::Padding);
        }
        ranges.push((start, end));
        previous = end;
    }
    Ok(ranges)
}

/// Validated immutable structure shared by block-specific source layouts.
pub struct SourceCompilerPlan<'a> {
    matrix: &'a FieldR1cs,
    bits: Vec<bool>,
    inference_pass_additions: Vec<usize>,
    constant_zero_closure: bool,
}

impl<'a> SourceCompilerPlan<'a> {
    pub fn new(matrix: &'a FieldR1cs) -> Result<Self, Error> {
        if !(7..31).contains(&matrix.m) {
            return Err(Error::Shape);
        }
        let rows = matrix.useful_rows;
        let width = 1usize.checked_shl(matrix.m as u32).ok_or(Error::Shape)?;
        if matrix.m != matrix.k_log
            || matrix.const_pin != Some(0)
            || rows == 0
            || rows > width
            || width >= BIT as usize
            || matrix.a_0.num_cols != width
            || matrix.b_0.num_cols != width
            || matrix.a_0.num_rows != width
            || matrix.b_0.num_rows != width
        {
            return Err(Error::Shape);
        }
        if (rows..width)
            .into_par_iter()
            .any(|row| matrix.a_0.row_len(row) != 0 || matrix.b_0.row_len(row) != 0)
        {
            return Err(Error::Padding);
        }
        if (0..rows).into_par_iter().any(|row| {
            matrix
                .a_0
                .row(row)
                .chain(matrix.b_0.row(row))
                .any(|(column, _)| column as usize >= width)
        }) {
            return Err(Error::Shape);
        }
        let mut bits = vec![false; rows];
        bits[0] = true;
        for (row, bit) in bits.iter_mut().enumerate() {
            *bit |= unit(&matrix.a_0, row, row) && unit(&matrix.b_0, row, row);
        }
        let mut passes = Vec::new();
        // Each inference is sound on its own. Unreached variables retain the
        // full-field representation, so this conservative cap affects size only.
        for _ in 0..4 {
            let mut added = 0;
            for row in 0..rows {
                if !bits[row]
                    && (matrix.a_0.row_len(row) == 0
                        || matrix.b_0.row_len(row) == 0
                        || (boolean_affine(&matrix.a_0, row, &bits)
                            && boolean_affine(&matrix.b_0, row, &bits)))
                {
                    bits[row] = true;
                    added += 1;
                }
            }
            passes.push(added);
            if added == 0 {
                break;
            }
        }
        Ok(Self {
            matrix,
            bits,
            inference_pass_additions: passes,
            constant_zero_closure: false,
        })
    }

    pub fn compile_zero_ranges(&self, ranges: &[(u32, u32)]) -> Result<CompiledState<'a>, Error> {
        CompiledState::build_prepared(self, true, ranges, None)
    }

    pub fn with_constant_zero_closure(mut self) -> Self {
        self.constant_zero_closure = true;
        self
    }

    pub fn compile_encoded_zeros(&self, encoded: &[u8]) -> Result<CompiledState<'a>, Error> {
        let ranges = decode_zero_ranges(encoded, self.matrix.useful_rows)?;
        CompiledState::build_prepared(self, true, &ranges, Some(encoded))
    }
}

impl<'a> CompiledState<'a> {
    pub fn new(matrix: &'a FieldR1cs) -> Result<Self, Error> {
        Self::build(matrix, false, &[], None)
    }

    pub fn with_copy_aliases(matrix: &'a FieldR1cs) -> Result<Self, Error> {
        Self::build(matrix, true, &[], None)
    }

    pub fn with_zero_padding(matrix: &'a FieldR1cs, ranges: &[(u32, u32)]) -> Result<Self, Error> {
        Self::build(matrix, true, ranges, None)
    }

    pub fn with_encoded_zeros(matrix: &'a FieldR1cs, encoded: &[u8]) -> Result<Self, Error> {
        let ranges = decode_zero_ranges(encoded, matrix.useful_rows)?;
        Self::build(matrix, true, &ranges, Some(encoded))
    }

    fn build(
        matrix: &'a FieldR1cs,
        aliases: bool,
        ranges: &[(u32, u32)],
        encoded: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let plan = SourceCompilerPlan::new(matrix)?;
        Self::build_prepared(&plan, aliases, ranges, encoded)
    }

    fn build_prepared(
        plan: &SourceCompilerPlan<'a>,
        aliases: bool,
        ranges: &[(u32, u32)],
        encoded: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let matrix = plan.matrix;
        let rows = matrix.useful_rows;
        let bits = &plan.bits;
        let passes = plan.inference_pass_additions.clone();
        let mut representatives: Vec<u32> = (0..rows as u32).collect();
        let mut scale_ids = vec![0u32; rows];
        let mut scale_table = vec![F128::ONE, F128::ZERO];
        let mut scale_map = std::collections::HashMap::new();
        scale_map.insert(1u128, 0u32);
        scale_map.insert(0u128, 1u32);
        let mut alias_rows = vec![false; rows];
        let mut zero_padding = vec![false; rows];
        let mut previous = 1usize;
        for &(start, end) in ranges {
            let (start, end) = (start as usize, end as usize);
            if start < previous || end <= start || end > rows {
                return Err(Error::Padding);
            }
            zero_padding[start..end].fill(true);
            previous = end;
        }
        if aliases {
            let single = |m: &SparseFieldMatrix, row: usize| {
                let mut terms = m.row(row);
                let item = terms.next()?;
                if terms.next().is_none() {
                    Some(item)
                } else {
                    None
                }
            };
            for row in 1..rows {
                if zero_padding[row] {
                    representatives[row] = 0;
                    scale_ids[row] = 1;
                    continue;
                }
                let known_constant = |side: &SparseFieldMatrix| {
                    let mut value = F128::ZERO;
                    for (wire, coefficient) in side.row(row) {
                        let wire = wire as usize;
                        if coefficient == F128::ZERO || wire >= rows || zero_padding[wire] {
                            continue;
                        }
                        let scalar = scale_table[scale_ids[wire] as usize];
                        if scalar == F128::ZERO {
                            continue;
                        }
                        if representatives[wire] != 0 {
                            return None;
                        }
                        value += multiply_scale(coefficient, scalar);
                    }
                    Some(value)
                };
                let zero = matrix.a_0.row_len(row) == 0
                    || matrix.b_0.row_len(row) == 0
                    || (plan.constant_zero_closure
                        && (known_constant(&matrix.a_0) == Some(F128::ZERO)
                            || known_constant(&matrix.b_0) == Some(F128::ZERO)));
                let product = match (single(&matrix.a_0, row), single(&matrix.b_0, row)) {
                    (Some((0, a)), Some((wire, b))) if (wire as usize) < row => {
                        Some((wire as usize, multiply_scale(a, b)))
                    }
                    (Some((wire, a)), Some((0, b))) if (wire as usize) < row => {
                        Some((wire as usize, multiply_scale(a, b)))
                    }
                    _ => None,
                };
                if let Some((wire, coefficient)) =
                    if zero { Some((0, F128::ZERO)) } else { product }
                {
                    let root = representatives[wire] as usize;
                    let coefficient =
                        multiply_scale(coefficient, scale_table[scale_ids[wire] as usize]);
                    if bits[row]
                        && coefficient != F128::ZERO
                        && !(coefficient == F128::ONE && bits[root])
                    {
                        continue;
                    }
                    representatives[row] = if coefficient == F128::ZERO {
                        0
                    } else {
                        root as u32
                    };
                    let index = if coefficient == F128::ONE {
                        0
                    } else if coefficient == F128::ZERO {
                        1
                    } else {
                        let raw = coefficient.lo as u128 | ((coefficient.hi as u128) << 64);
                        let next = scale_table.len() as u32;
                        *scale_map.entry(raw).or_insert_with(|| {
                            scale_table.push(coefficient);
                            next
                        })
                    };
                    scale_ids[row] = index;
                    alias_rows[row] = true;
                }
            }
        }
        let mut root_indexes = vec![0u32; rows];
        let mut field_wires = Vec::new();
        let mut bit_wires = Vec::new();
        for (wire, &bit) in bits.iter().enumerate() {
            if representatives[wire] as usize != wire {
                continue;
            }
            if bit {
                root_indexes[wire] = BIT | bit_wires.len() as u32;
                bit_wires.push(wire as u32);
            } else {
                root_indexes[wire] = field_wires.len() as u32;
                field_wires.push(wire as u32);
            }
        }
        let indexes: Vec<_> = representatives
            .iter()
            .map(|&r| root_indexes[r as usize])
            .collect();
        let is_bit = |wire: usize| {
            if wire >= rows {
                return true;
            }
            let scale = scale_table[scale_ids[wire] as usize];
            scale == F128::ZERO || (scale == F128::ONE && indexes[wire] & BIT != 0)
        };
        let affine = |matrix: &SparseFieldMatrix, row: usize| {
            matrix.row(row).all(|(wire, c)| {
                let wire = wire as usize;
                if wire >= rows {
                    return true;
                }
                let scale = scale_table[scale_ids[wire] as usize];
                let effective = if scale == F128::ONE { c } else { c * scale };
                effective == F128::ZERO || (effective == F128::ONE && indexes[wire] & BIT != 0)
            })
        };
        let mut field_rows = Vec::new();
        let mut bit_rows = Vec::new();
        let mut representations = 0;
        let mut identities = 0;
        let mut zero_identities = 0;
        let is_zero =
            |wire: usize| wire >= rows || scale_table[scale_ids[wire] as usize] == F128::ZERO;
        let zero_affine = |matrix: &SparseFieldMatrix, row: usize| {
            matrix
                .row(row)
                .all(|(wire, c)| c == F128::ZERO || is_zero(wire as usize))
        };
        for row in 0..rows {
            if alias_rows[row] {
                continue;
            }
            if is_zero(row) && (zero_affine(&matrix.a_0, row) || zero_affine(&matrix.b_0, row)) {
                zero_identities += 1;
                continue;
            }
            let self_a = unit(&matrix.a_0, row, row);
            let self_b = unit(&matrix.b_0, row, row);
            if self_a && self_b {
                representations += 1;
            } else if (self_a && unit(&matrix.b_0, row, 0)) || (self_b && unit(&matrix.a_0, row, 0))
            {
                identities += 1;
            } else if is_bit(row) && affine(&matrix.a_0, row) && affine(&matrix.b_0, row) {
                bit_rows.push(row as u32);
            } else {
                field_rows.push(row as u32);
            }
        }
        let field_prefix = field_wires.len().div_ceil(128) * 128;
        let bit_source_log = domain_log(bit_wires.len());
        let bit_cells = 1usize << (bit_source_log - 7);
        let bit_start = field_prefix.div_ceil(bit_cells) * bit_cells;
        let layout = Layout {
            original_log: matrix.m,
            original_rows: rows,
            field_cells: field_wires.len(),
            bit_variables: bit_wires.len(),
            field_prefix,
            field_virtual_log: domain_log(field_wires.len()),
            bit_start,
            bit_source_log,
            physical_log: domain_log(bit_start + bit_cells),
            field_constraints: field_rows.len(),
            bit_constraints: bit_rows.len(),
            field_constraint_log: domain_log(field_rows.len()),
            bit_constraint_log: domain_log(bit_rows.len()),
            representation_identities: representations,
            pinned_one_identities: identities,
            inference_pass_additions: passes,
            copy_aliases: alias_rows.iter().filter(|&&b| b).count(),
            zero_padding_ranges: ranges.to_vec(),
            zero_identities,
            copy_elimination: aliases,
            native_products: 0,
            native_constraint_log: 7,
            native_map_rows: 0,
            original_map_ranges: Vec::new(),
        };
        assert_eq!(
            rows,
            representations
                + identities
                + field_rows.len()
                + bit_rows.len()
                + layout.copy_aliases
                + zero_identities
        );
        let compressed_zero_ranges = match encoded {
            Some(bytes) => bytes.to_vec(),
            None => encode_zero_ranges(ranges)?,
        };
        let mut header = layout.clone();
        header.zero_padding_ranges.clear();
        let source_header = bincode::serialize(&header).map_err(|_| Error::Shape)?;
        Ok(Self {
            matrix: MatrixBacking::Borrowed(matrix),
            indexes,
            scales: if aliases { Some(scale_ids) } else { None },
            scale_table,
            field_wires,
            bit_wires,
            field_rows,
            bit_rows,
            layout,
            compressed_zero_ranges,
            source_header,
            leading_field_view: None,
            source_binding: SourceBinding::Digest,
            source_identity: std::sync::OnceLock::new(),
            native_products: Vec::new(),
            pcs_profile: crate::pcs::PcsProfile::FixedCapacity,
            native_source_flags: Vec::new(),
            native_affected_ranges: Vec::new(),
        })
    }

    pub fn bind_source(&self, channel: &mut impl crate::challenger::Challenger) {
        match self.source_binding {
            SourceBinding::Expanded => {
                channel.observe_label(b"compiled-source-layout-v1");
                channel.observe_bytes(&self.source_header);
                channel.observe_bytes(&self.compressed_zero_ranges);
            }
            SourceBinding::Digest => {
                channel.observe_label(b"compiled-source-layout-digest-v2");
                channel.observe_bytes(&self.source_identity());
            }
        }
    }

    /// Identity of the immutable compiled map and its source interpretation.
    /// The verifier derives this from its authenticated bank matrix and map.
    /// It is computed once and carried as fixed verifier-key data in recursion.
    pub fn source_identity(&self) -> [u8; 32] {
        *self.source_identity.get_or_init(|| {
            let mut hash =
                blake3::Hasher::new_derive_key("Parano1d compiled State source identity v2");
            hash.update(&self.matrix.statement_digest());
            hash.update(&(self.source_header.len() as u64).to_le_bytes());
            hash.update(&self.source_header);
            hash.update(&(self.compressed_zero_ranges.len() as u64).to_le_bytes());
            hash.update(&self.compressed_zero_ranges);
            *hash.finalize().as_bytes()
        })
    }

    pub fn source_binding(&self) -> SourceBinding {
        self.source_binding
    }

    /// Select the bank's transcript version. Expanded binding preserves the
    /// preceding research packet format for controlled comparisons.
    pub fn with_source_binding(mut self, binding: SourceBinding) -> Self {
        self.source_binding = binding;
        self
    }

    pub fn source_descriptor_bytes(&self) -> usize {
        self.source_header.len() + self.compressed_zero_ranges.len()
    }

    pub fn compressed_zero_ranges(&self) -> &[u8] {
        &self.compressed_zero_ranges
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Reserve a fixed field prefix in the bank. Padding between the actual
    /// field sources and the reserved boundary stays zero when packing.
    pub fn with_field_prefix(mut self, prefix: usize) -> Result<Self, Error> {
        if prefix == self.layout.field_prefix {
            return Ok(self);
        }
        if prefix < self.layout.field_prefix
            || prefix % 128 != 0
            || prefix > 1 << self.layout.field_virtual_log
        {
            return Err(Error::Shape);
        }
        let bit_cells = 1usize << (self.layout.bit_source_log - 7);
        let bit_start = prefix.div_ceil(bit_cells) * bit_cells;
        if bit_start + bit_cells > 1 << self.layout.physical_log {
            return Err(Error::Shape);
        }
        self.layout.field_prefix = prefix;
        self.layout.bit_start = bit_start;
        self.refresh_source_header()?;
        Ok(self)
    }

    /// Reserve a fixed native row span in the recursive source map. The
    /// extra rows are identically zero and leave the State constraint domain unchanged.
    pub fn with_native_map_rows(mut self, rows: usize) -> Result<Self, Error> {
        if self.layout.native_products == 0
            || rows < self.layout.native_products
            || rows > 1 << self.layout.native_constraint_log
        {
            return Err(Error::Shape);
        }
        self.layout.native_map_rows = rows;
        self.refresh_source_header()?;
        Ok(self)
    }

    /// Keep only the original-row ranges the pinned public or region claims require.
    /// The fixed-map proof checks that every external claim lies within these ranges.
    pub fn with_original_map_ranges(mut self, ranges: &[(u32, u32)]) -> Result<Self, Error> {
        let mut ranges = ranges.to_vec();
        ranges.push((0, 1));
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (start, end) in ranges {
            if start >= end || end as usize > self.layout.original_rows {
                return Err(Error::Shape);
            }
            if let Some(last) = merged.last_mut().filter(|last| start <= last.1) {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        self.layout.original_map_ranges = merged;
        self.refresh_source_header()?;
        Ok(self)
    }

    pub(super) fn original_map_covers(&self, start: usize, end: usize) -> bool {
        let ranges = &self.layout.original_map_ranges;
        let index = ranges.partition_point(|&(_, end)| end as usize <= start);
        ranges.is_empty()
            || ranges
                .get(index)
                .is_some_and(|&(lo, hi)| lo as usize <= start && end <= hi as usize)
    }

    /// Move an exact bank-declared field-wire slice into the physical source
    /// prefix. Raw-bit PCS views can then open its aligned table columns.
    pub fn with_leading_field_view(mut self, start_wire: usize, len: usize) -> Result<Self, Error> {
        if self.leading_field_view.is_some() || len == 0 {
            return Err(Error::Shape);
        }
        let (start, None) = self.source_location(start_wire).ok_or(Error::Shape)? else {
            return Err(Error::Shape);
        };
        let end = start.checked_add(len).ok_or(Error::Shape)?;
        let fields = self.field_wires.get(start..end).ok_or(Error::Shape)?;
        let is_native_low = |index: usize| {
            self.native_source_flags
                .get(index / 64)
                .is_some_and(|word| word >> (index % 64) & 1 != 0)
        };
        for (i, &wire) in fields.iter().enumerate() {
            let column = start + i;
            if wire as usize != start_wire + i
                || self.source_location(wire as usize) != Some((column, None))
                || self.scale(wire as usize) != F128::ONE
                || is_native_low(column)
                || (column > 0 && is_native_low(column - 1))
            {
                return Err(Error::Shape);
            }
        }
        let remap = |index: usize| {
            if index < start {
                index + len
            } else if index < end {
                index - start
            } else {
                index
            }
        };
        self.field_wires[..end].rotate_right(len);
        self.indexes.par_iter_mut().for_each(|index| {
            let tag = *index & !LOCATION;
            if tag != BIT {
                *index = tag | remap((*index & LOCATION) as usize) as u32;
            }
        });
        self.native_source_flags.fill(0);
        for product in &mut self.native_products {
            product.output = remap(product.output);
            self.native_source_flags[product.output / 64] |= 1u64 << (product.output % 64);
        }
        self.leading_field_view = Some((start_wire, len));
        self.refresh_source_header()?;
        Ok(self)
    }

    pub fn leading_field_view(&self) -> Option<std::ops::Range<usize>> {
        self.leading_field_view
            .map(|(start, len)| start..start + len)
    }

    fn refresh_source_header(&mut self) -> Result<(), Error> {
        let mut header = self.layout.clone();
        header.zero_padding_ranges.clear();
        self.source_header = if self.native_products.is_empty() {
            bincode::serialize(&header)
        } else {
            bincode::serialize(&(header, &self.native_products))
        }
        .map_err(|_| Error::Shape)?;
        if let Some(view) = self.leading_field_view {
            self.source_header
                .extend_from_slice(b"compiled-state-leading-field-view-v1");
            self.source_header
                .extend(bincode::serialize(&view).map_err(|_| Error::Shape)?);
        }
        if self.layout.native_map_rows != 0 {
            self.source_header
                .extend_from_slice(b"compiled-state-native-map-rows-v1");
            self.source_header
                .extend_from_slice(&(self.layout.native_map_rows as u64).to_le_bytes());
        }
        if !self.layout.original_map_ranges.is_empty() {
            self.source_header
                .extend_from_slice(b"compiled-state-original-map-ranges-v1");
            self.source_header.extend(
                bincode::serialize(&self.layout.original_map_ranges).map_err(|_| Error::Shape)?,
            );
        }
        self.source_identity = std::sync::OnceLock::new();
        Ok(())
    }

    pub fn with_pcs_profile(mut self, profile: crate::pcs::PcsProfile) -> Result<Self, Error> {
        let allowed = match profile {
            crate::pcs::PcsProfile::FixedCapacity => true,
            #[cfg(feature = "research-binary-hash")]
            crate::pcs::PcsProfile::BinaryHash => true,
            _ => false,
        };
        if !allowed {
            return Err(Error::Shape);
        }
        self.pcs_profile = profile;
        Ok(self)
    }
    pub fn field_rows(&self) -> &[u32] {
        &self.field_rows
    }
    pub fn bit_rows(&self) -> &[u32] {
        &self.bit_rows
    }
    pub fn matrix(&self) -> &FieldR1cs {
        &self.matrix
    }

    /// Retain the compiled plan with its exact immutable matrix allocation.
    /// Bank initialization can authenticate and compile this allocation once.
    pub fn into_shared_matrix(
        self,
        matrix: Arc<FieldR1cs>,
    ) -> Result<CompiledState<'static>, Error> {
        if !std::ptr::eq(self.matrix(), matrix.as_ref()) {
            return Err(Error::Shape);
        }
        let Self {
            matrix: _,
            indexes,
            scales,
            scale_table,
            field_wires,
            bit_wires,
            field_rows,
            bit_rows,
            layout,
            compressed_zero_ranges,
            source_header,
            leading_field_view,
            source_binding,
            source_identity,
            native_products,
            pcs_profile,
            native_source_flags,
            native_affected_ranges,
        } = self;
        Ok(CompiledState {
            matrix: MatrixBacking::Shared(matrix),
            indexes,
            scales,
            scale_table,
            field_wires,
            bit_wires,
            field_rows,
            bit_rows,
            layout,
            compressed_zero_ranges,
            source_header,
            leading_field_view,
            source_binding,
            source_identity,
            native_products,
            pcs_profile,
            native_source_flags,
            native_affected_ranges,
        })
    }

    pub fn pack(&self, witness: &[F128]) -> Result<Vec<F128>, Error> {
        if witness.len() != 1usize << self.matrix.m {
            return Err(Error::Shape);
        }
        if witness[0] != F128::ONE {
            return Err(Error::Constant);
        }
        if witness[self.layout.original_rows..]
            .par_iter()
            .any(|x| *x != F128::ZERO)
        {
            return Err(Error::Padding);
        }
        let mut source = vec![F128::ZERO; 1usize << self.layout.physical_log];
        source[..self.field_wires.len()]
            .par_iter_mut()
            .zip(&self.field_wires)
            .for_each(|(cell, &wire)| *cell = witness[wire as usize]);
        let bits = &mut source[self.layout.bit_start
            ..self.layout.bit_start + (1usize << (self.layout.bit_source_log - 7))];
        bits.par_iter_mut()
            .enumerate()
            .try_for_each(|(block, cell)| {
                let mut packed = 0u128;
                let start = block * 128;
                for i in start..(start + 128).min(self.bit_wires.len()) {
                    let wire = self.bit_wires[i] as usize;
                    match witness[wire] {
                        F128::ONE => packed |= 1u128 << (i - start),
                        F128::ZERO => {}
                        _ => return Err(Error::NonBoolean { wire }),
                    }
                }
                *cell = F128::new(packed as u64, (packed >> 64) as u64);
                Ok(())
            })?;
        for product in &self.native_products {
            let [v0, v1, vsum] = product.rows.map(|i| witness[i as usize]);
            source[product.output] = v0 + crate::field::F256::EXTENSION_TAU * v1;
            source[product.output + 1] = v0 + vsum;
        }
        if !self.native_products.is_empty() {
            self.check_native_roundtrip(&source, witness)?;
            return Ok(source);
        }
        if self.scales.is_some() {
            if let Some(wire) = (0..self.layout.original_rows)
                .into_par_iter()
                .find_any(|&wire| self.value(&source, wire) != witness[wire])
            {
                return Err(Error::Alias { wire });
            }
        }
        Ok(source)
    }

    pub fn value(&self, source: &[F128], wire: usize) -> F128 {
        let Some(&index) = self.indexes.get(wire) else {
            return F128::ZERO;
        };
        let scale = self.scale(wire);
        if scale == F128::ZERO {
            return F128::ZERO;
        }
        let kind = index & !LOCATION;
        if kind == MIDDLE {
            return F128::ZERO;
        }
        if kind == PAIR {
            let index = (index & LOCATION) as usize;
            return multiply_scale(scale, source[index] + source[index + 1]);
        }
        if kind == 0 {
            return if scale == F128::ONE {
                source[index as usize]
            } else {
                scale * source[index as usize]
            };
        }
        let bit = (index ^ BIT) as usize;
        let word = source[self.layout.bit_start + bit / 128];
        let value = if bit % 128 < 64 {
            word.lo >> (bit % 64)
        } else {
            word.hi >> (bit % 64)
        };
        if value & 1 == 0 { F128::ZERO } else { scale }
    }

    pub fn scale(&self, wire: usize) -> F128 {
        match &self.scales {
            None => F128::ONE,
            Some(indexes) => self.scale_table[indexes[wire] as usize],
        }
    }

    pub fn source_location(&self, wire: usize) -> Option<(usize, Option<usize>)> {
        let index = *self.indexes.get(wire)?;
        if index & PAIR != 0 {
            return None;
        }
        Some(if index & BIT == 0 {
            (index as usize, None)
        } else {
            let bit = (index ^ BIT) as usize;
            (self.layout.bit_start + bit / 128, Some(bit % 128))
        })
    }

    pub fn unpack(&self, source: &[F128]) -> Result<Vec<F128>, Error> {
        if source.len() != 1usize << self.layout.physical_log {
            return Err(Error::Shape);
        }
        let mut witness = vec![F128::ZERO; 1usize << self.matrix.m];
        witness[..self.indexes.len()]
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, x)| *x = self.value(source, i));
        if !self.native_products.is_empty() {
            self.restore_native(&mut witness);
        }
        Ok(witness)
    }

    pub fn row_values(&self, source: &[F128], row: usize) -> [F128; 3] {
        let evaluate = |matrix: &SparseFieldMatrix| {
            matrix
                .row(row)
                .fold(F128::ZERO, |sum, (wire, coefficient)| {
                    let value = self.value(source, wire as usize);
                    sum + if coefficient == F128::ONE {
                        value
                    } else {
                        coefficient * value
                    }
                })
        };
        [
            evaluate(&self.matrix.a_0),
            evaluate(&self.matrix.b_0),
            self.value(source, row),
        ]
    }

    pub fn satisfies(&self, source: &[F128]) -> bool {
        if source.len() != 1usize << self.layout.physical_log || self.value(source, 0) != F128::ONE
        {
            return false;
        }
        self.field_rows
            .par_iter()
            .chain(&self.bit_rows)
            .all(|&row| {
                let [a, b, c] = self.row_values(source, row as usize);
                a * b == c
            })
            && self.native_products.par_iter().all(|product| {
                let [a, b, c] = self.native_values(source, product);
                a * b == c
            })
    }

    pub fn field_columns(&self, source: &[F128]) -> [Vec<F128>; 3] {
        let mut columns: [Vec<F128>; 3] =
            std::array::from_fn(|_| vec![F128::ZERO; 1usize << self.layout.field_constraint_log]);
        let [a, b, c] = &mut columns;
        a[..self.field_rows.len()]
            .par_iter_mut()
            .zip(b[..self.field_rows.len()].par_iter_mut())
            .zip(c[..self.field_rows.len()].par_iter_mut())
            .enumerate()
            .for_each(|(i, ((a, b), c))| {
                [*a, *b, *c] = self.row_values(source, self.field_rows[i] as usize);
            });
        columns
    }

    pub fn bit_columns(&self, source: &[F128]) -> [Vec<F128>; 3] {
        let count = 1usize << (self.layout.bit_constraint_log - 7);
        let triples: Vec<_> = (0..count)
            .into_par_iter()
            .map(|block| {
                let mut bits = [0u128; 3];
                for i in block * 128..((block + 1) * 128).min(self.bit_rows.len()) {
                    let value = self.row_values(source, self.bit_rows[i] as usize);
                    for j in 0..3 {
                        debug_assert!(value[j] == F128::ZERO || value[j] == F128::ONE);
                        bits[j] |= u128::from(value[j] == F128::ONE) << (i % 128);
                    }
                }
                bits.map(|v| F128::new(v as u64, (v >> 64) as u64))
            })
            .collect();
        std::array::from_fn(|j| triples.iter().map(|v| v[j]).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_circuit::{FieldR1csBuilder, LinExpr};

    #[test]
    fn source_identity_binds_matrix_map_and_transcript_version() {
        use crate::challenger::{Challenger, FsLaneChallenger};
        let build = |salt: F128| {
            let mut b = FieldR1csBuilder::new();
            let x = b.alloc_f128(F128::new(17, 31));
            let y = b.alloc_f128(F128::new(43, 79));
            let _ = b.mul(
                &LinExpr::from_wire(x).add(&LinExpr::from_wire(y).scale(salt)),
                &LinExpr::from_wire(y),
            );
            b.build().0
        };
        let matrix = build(F128::new(7, 13));
        let other = build(F128::new(19, 23));
        let c = CompiledState::new(&matrix).unwrap();
        let same = CompiledState::new(&matrix).unwrap();
        let different = CompiledState::new(&other).unwrap();
        assert_eq!(c.source_header, different.source_header);
        assert_eq!(c.source_identity(), same.source_identity());
        assert_ne!(c.source_identity(), different.source_identity());
        let mut digest = FsLaneChallenger::new_c1(b"source-binding-version");
        c.bind_source(&mut digest);
        let mut expanded = FsLaneChallenger::new_c1(b"source-binding-version");
        same.with_source_binding(SourceBinding::Expanded)
            .bind_source(&mut expanded);
        assert_ne!(digest.sample_f256(), expanded.sample_f256());
        let altered_map = CompiledState::with_copy_aliases(&matrix).unwrap();
        assert_ne!(c.source_identity(), altered_map.source_identity());
    }

    #[test]
    fn fixed_zero_closure_uses_constraints_and_retains_free_zero_values() {
        let mut b = FieldR1csBuilder::new();
        let z = b.alloc_constant_f128(F128::ZERO);
        let free = b.alloc_f128(F128::ZERO);
        let x = b.alloc_f128(F128::new(93, 17));
        let bit = b.alloc_bool(true);
        let copied = b.materialize(&LinExpr::from_wire(z));
        let zero = b.mul(&LinExpr::from_wire(copied), &LinExpr::from_wire(x));
        let chained = b.mul(
            &LinExpr::from_wire(zero).add(&LinExpr::from_wire(z)),
            &LinExpr::from_wire(bit),
        );
        let (matrix, witness) = b.build();
        let c = SourceCompilerPlan::new(&matrix)
            .unwrap()
            .with_constant_zero_closure()
            .compile_zero_ranges(&[])
            .unwrap();
        assert_eq!(c.scale(zero.0 as usize), F128::ZERO);
        assert_eq!(c.scale(chained.0 as usize), F128::ZERO);
        assert_ne!(c.scale(free.0 as usize), F128::ZERO);
        let source = c.pack(&witness).unwrap();
        assert!(c.satisfies(&source));
        assert_eq!(c.unpack(&source).unwrap(), witness);
        let mut changed = witness;
        changed[chained.0 as usize] = F128::ONE;
        assert!(!matrix.satisfies(&changed));
        assert!(c.pack(&changed).is_err());
    }

    #[test]
    fn zero_padding_metadata_preserves_legacy_rows_and_roundtrips() {
        let build = |metadata: bool| {
            let mut b = FieldR1csBuilder::new();
            b.enable_reused_linear_rows();
            for i in 0..80 {
                if metadata {
                    b.alloc_zero_padding();
                } else {
                    b.alloc_f128(F128::ZERO);
                }
                if metadata {
                    b.alloc_boolean_padding();
                } else {
                    b.alloc_bool(false);
                }
                b.alloc_f128(F128::new(i, 9));
            }
            let ranges = b.zero_padding_ranges().to_vec();
            let (matrix, witness) = b.build();
            (matrix, witness, ranges)
        };
        let (old, old_witness, _) = build(false);
        let (new, witness, ranges) = build(true);
        assert_eq!(old.statement_digest(), new.statement_digest());
        assert_eq!(old_witness, witness);
        let c = CompiledState::with_zero_padding(&new, &ranges).unwrap();
        assert_eq!(
            decode_zero_ranges(c.compressed_zero_ranges(), new.useful_rows).unwrap(),
            ranges
        );
        let decoded = CompiledState::with_encoded_zeros(&new, c.compressed_zero_ranges()).unwrap();
        assert_eq!(decoded.compressed_zero_ranges(), c.compressed_zero_ranges());
        let source = c.pack(&witness).unwrap();
        assert_eq!(decoded.unpack(&source).unwrap(), witness);
        assert!(decoded.satisfies(&source));
        assert!(
            decode_zero_ranges(
                c.compressed_zero_ranges(),
                ranges.last().unwrap().1 as usize - 1
            )
            .is_err()
        );
        assert!(
            decode_zero_ranges(&vec![0; MAX_COMPRESSED_ZERO_RANGES + 1], new.useful_rows).is_err()
        );
        let noncanonical = zstd::bulk::compress(&[0x81, 0, 1], 3).unwrap();
        assert!(decode_zero_ranges(&noncanonical, new.useful_rows).is_err());
        let constant_one = zstd::bulk::compress(&[0, 1], 3).unwrap();
        assert!(decode_zero_ranges(&constant_one, new.useful_rows).is_err());
    }

    fn fixture() -> (FieldR1cs, Vec<F128>) {
        let mut b = FieldR1csBuilder::new();
        let x = b.alloc_f128(F128::new(17, 9));
        let bit = b.alloc_bool(true);
        let zero = b.alloc_bool(false);
        let product = b.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
        let _ = b.mul(&LinExpr::from_wire(bit), &LinExpr::from_wire(zero));
        b.pin_f128(
            &LinExpr::from_wire(product).add(&LinExpr::from_wire(x)),
            F128::ZERO,
        );
        let square = b.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(x));
        b.pin_f128(
            &LinExpr::from_wire(square),
            F128::new(17, 9) * F128::new(17, 9),
        );
        b.materialize(&LinExpr::from_wire(x));
        b.build()
    }

    #[test]
    fn shared_compiler_keeps_the_exact_matrix_and_source_plan() {
        let (matrix, witness) = fixture();
        let matrix = Arc::new(matrix);
        let distinct = Arc::new((*matrix).clone());
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        assert!(compiled.into_shared_matrix(distinct).is_err());

        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let identity = compiled.source_identity();
        let expected = compiled.pack(&witness).unwrap();
        let shared = compiled.into_shared_matrix(Arc::clone(&matrix)).unwrap();
        assert!(std::ptr::eq(shared.matrix(), matrix.as_ref()));
        drop(matrix);
        assert_eq!(shared.source_identity(), identity);
        assert_eq!(shared.pack(&witness).unwrap(), expected);
    }

    #[test]
    fn fixed_field_prefix_preserves_the_original_witness_and_opening() {
        use crate::pcs;

        let mut builder = FieldR1csBuilder::new();
        for i in 0..600 {
            builder.alloc_f128(F128::new(i + 11, 0x1234));
        }
        builder.alloc_bool(true);
        let (matrix, witness) = builder.build();
        let compact = CompiledState::with_copy_aliases(&matrix).unwrap();
        let prefix = compact.layout().field_prefix + 128;
        let original_identity = compact.source_identity();
        let fixed = compact.with_field_prefix(prefix).unwrap();
        assert_eq!(fixed.layout().field_prefix, prefix);
        assert_ne!(fixed.source_identity(), original_identity);
        let source = fixed.pack(&witness).unwrap();
        assert!(
            source[fixed.layout().field_cells..prefix]
                .iter()
                .all(|&x| x == F128::ZERO)
        );
        assert_eq!(fixed.unpack(&source).unwrap(), witness);
        let (root, data) = pcs::commit(&source, &proof::params(&fixed));
        let proof = split::prove_after_commit(&fixed, &source, &root, &data, &[], &[]).unwrap();
        split::verify(&fixed, &root, &[], &[], &proof).unwrap();
    }

    #[test]
    fn cached_structural_plan_preserves_source_and_transcript() {
        use crate::challenger::{Challenger, FsLaneChallenger};
        let (matrix, witness) = fixture();
        let mut ranges = Vec::new();
        let mut wire = 1;
        while wire < matrix.useful_rows {
            if witness[wire] != F128::ZERO {
                wire += 1;
                continue;
            }
            let start = wire;
            while wire < matrix.useful_rows && witness[wire] == F128::ZERO {
                wire += 1;
            }
            ranges.push((start as u32, wire as u32));
        }
        let ordinary = CompiledState::with_zero_padding(&matrix, &ranges).unwrap();
        let plan = SourceCompilerPlan::new(&matrix).unwrap();
        let cached = plan
            .compile_encoded_zeros(ordinary.compressed_zero_ranges())
            .unwrap();
        assert_eq!(
            bincode::serialize(ordinary.layout()).unwrap(),
            bincode::serialize(cached.layout()).unwrap()
        );
        assert_eq!(
            ordinary.pack(&witness).unwrap(),
            cached.pack(&witness).unwrap()
        );
        let mut first = FsLaneChallenger::new_c1(b"cached-source-plan");
        let mut second = FsLaneChallenger::new_c1(b"cached-source-plan");
        ordinary.bind_source(&mut first);
        cached.bind_source(&mut second);
        assert_eq!(first.sample_f256_vec(8), second.sample_f256_vec(8));
        let wrong = plan.compile_zero_ranges(&[(1, 2)]).unwrap();
        assert!(wrong.pack(&witness).is_err());
    }

    #[test]
    fn compiled_views_preserve_all_constraints_and_retain_linear_equalities() {
        let (matrix, witness) = fixture();
        let compiled = CompiledState::new(&matrix).unwrap();
        let source = compiled.pack(&witness).unwrap();
        assert_eq!(compiled.unpack(&source).unwrap(), witness);
        assert!(compiled.satisfies(&source));
        assert!(compiled.layout.representation_identities > 0);
        assert!(compiled.layout.pinned_one_identities > 0);
        assert!(compiled.layout.field_constraints > 0);
        assert!(compiled.layout.bit_constraints > 0);
        for wire in 1..matrix.useful_rows {
            let mut changed = witness.clone();
            changed[wire] += if compiled.indexes[wire] & BIT != 0 {
                F128::ONE
            } else {
                F128::new(3, 5)
            };
            let source = compiled.pack(&changed).unwrap();
            assert_eq!(
                compiled.satisfies(&source),
                matrix.satisfies(&changed),
                "wire={wire}"
            );
        }
        let mut source = source;
        let (index, bit) = compiled.source_location(0).unwrap();
        source[index].lo ^= 1u64 << bit.unwrap();
        assert!(!compiled.satisfies(&source));
    }

    #[test]
    fn typed_pack_rejects_non_boolean_values_and_nonzero_padding() {
        let (matrix, mut witness) = fixture();
        let compiled = CompiledState::new(&matrix).unwrap();
        let wire = compiled.bit_wires[1] as usize;
        witness[wire] = F128::new(2, 0);
        assert_eq!(compiled.pack(&witness), Err(Error::NonBoolean { wire }));
        let (_, mut witness) = fixture();
        witness[matrix.useful_rows] = F128::ONE;
        assert_eq!(compiled.pack(&witness), Err(Error::Padding));
    }

    #[test]
    fn scaled_copy_aliases_preserve_original_witness_and_constraints() {
        let mut b = FieldR1csBuilder::new();
        let x = b.alloc_f128(F128::new(17, 9));
        let bit = b.alloc_bool(true);
        let tag = F128::new(23, 19);
        let first = b.materialize(&LinExpr::from_wire(x).scale(tag));
        let second = b.materialize(&LinExpr::from_wire(first).scale(tag));
        let constant = b.materialize(&LinExpr::constant(tag));
        let copied_bit = b.materialize(&LinExpr::from_wire(bit));
        let zero = b.mul(&LinExpr::constant(F128::ZERO), &LinExpr::from_wire(x));
        b.pin_f128(&LinExpr::from_wire(second), F128::new(17, 9) * tag * tag);
        b.pin_f128(&LinExpr::from_wire(constant), tag);
        b.pin_f128(&LinExpr::from_wire(copied_bit), F128::ONE);
        b.pin_f128(&LinExpr::from_wire(zero), F128::ZERO);
        let (matrix, witness) = b.build();
        assert!(matrix.satisfies(&witness));
        let plain = CompiledState::new(&matrix).unwrap();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        assert!(compiled.layout.copy_aliases >= 5);
        assert!(compiled.layout.field_cells < plain.layout.field_cells);
        let source = compiled.pack(&witness).unwrap();
        assert_eq!(compiled.unpack(&source).unwrap(), witness);
        assert!(compiled.satisfies(&source));
        for wire in 1..matrix.useful_rows {
            let mut changed = witness.clone();
            changed[wire] += F128::ONE;
            match compiled.pack(&changed) {
                Ok(source) => assert_eq!(
                    compiled.satisfies(&source),
                    matrix.satisfies(&changed),
                    "wire={wire}"
                ),
                Err(Error::Alias { .. }) | Err(Error::NonBoolean { .. }) => {
                    assert!(!matrix.satisfies(&changed), "wire={wire}");
                }
                Err(error) => panic!("unexpected error at {wire}: {error:?}"),
            }
        }
    }
}
