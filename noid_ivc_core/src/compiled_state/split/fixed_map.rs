//! Row layout of the fixed linear map carried between compiled State proofs.

use super::*;
use crate::matrix_claim::c1::{
    C1MatrixAccClaim, dot_product, fold_table_pairs_reusing, pair_products, run_phase,
    run_phase_one_product,
};

const MAP_COLUMN_CHUNK: usize = 1 << 14;
const MAP_SCATTER_BUFFERS: usize = 64;
const MAP_SCATTER_BUFFER_LEN: usize = 512;
const ROW_WEIGHT_SKIP: usize = 6;
const ROW_WEIGHT_BLOCK: usize = 1 << ROW_WEIGHT_SKIP;

fn add_round([a, b]: [F256; 2], [c, d]: [F256; 2]) -> [F256; 2] {
    [a + c, b + d]
}

fn factored_pair_products(values: &[F256], low: &[F256], high: &[F256]) -> [F256; 2] {
    values
        .par_chunks_exact(low.len())
        .zip(high)
        .map(|(values, &high)| pair_products(low, values).map(|x| high * x))
        .reduce(|| [F256::ZERO; 2], add_round)
}

fn fold_low_weights(weights: &mut [F256], challenge: F256) {
    for i in 0..weights.len() / 2 {
        let a = weights[2 * i];
        let b = weights[2 * i + 1];
        weights[i] = a + challenge * (a + b);
    }
}

// The physical positions of these two populated sectors are public.
pub(super) struct ColumnImage {
    fields: Vec<F256>,
    bits: Vec<F256>,
}

impl ColumnImage {
    fn fold(&mut self, spare: &mut Vec<F256>, challenge: F256) {
        for values in [&mut self.fields, &mut self.bits] {
            (*values, *spare) =
                fold_table_pairs_reusing(std::mem::take(values), std::mem::take(spare), challenge);
        }
    }

    fn into_dense(mut self, tag: usize) -> Vec<F256> {
        self.fields.resize(tag, F256::ZERO);
        self.fields.append(&mut self.bits);
        self.fields.resize(2 * tag, F256::ZERO);
        self.fields
    }
}

// Keep each sector's low-coordinate weights factored until the higher rounds.
fn factored_column_sumcheck(
    mut target: F256,
    field_point: &[F256],
    bit_point: &[F256],
    bit_scale: F256,
    mut fresh_image: ColumnImage,
    incoming: Option<(&[F256], F256, ColumnImage)>,
    channel: &mut FsLaneChallenger,
) -> (Vec<[F256; 2]>, Vec<F256>, F256, [F256; 4]) {
    let skip = ROW_WEIGHT_SKIP.min(field_point.len()).min(bit_point.len());
    let tag = 1 << field_point.len().max(bit_point.len());
    let sectors = [(0, field_point, F256::ONE), (tag, bit_point, bit_scale)];
    let weights = |point: &[F256], scale| {
        let (low, high) = point.split_at(skip);
        (build_scaled_eq_table(low, scale), build_eq_table(high))
    };
    let mut fresh = sectors.map(|(start, point, scale)| (start, weights(point, scale)));
    let mut carried = incoming.map(|(point, scale, image)| (weights(point, scale), image));
    let mut rounds = Vec::new();
    let mut point = Vec::new();
    let mut spare = Vec::new();
    for r in 0..skip {
        let coefficients = fresh
            .iter()
            .zip([&fresh_image.fields, &fresh_image.bits])
            .map(|((_, (low, high)), values)| factored_pair_products(values, low, high));
        let previous = carried
            .as_ref()
            .map_or([F256::ZERO; 2], |((low, high), image)| {
                // The tagged map has zero values outside its two sectors.
                // Retain every parent weight for the higher rounds, where
                // folds can pair an occupied sector with that zero padding.
                let bit_start = (tag >> r) / low.len();
                add_round(
                    factored_pair_products(&image.fields, low, high),
                    factored_pair_products(&image.bits, low, &high[bit_start..]),
                )
            });
        let [constant, quadratic] = coefficients.fold(previous, add_round);
        let message = [constant, quadratic];
        channel.observe_f256_slice(&message);
        let challenge = channel.sample_f256();
        target = (quadratic * challenge + target + quadratic) * challenge + constant;
        rounds.push(message);
        point.push(challenge);
        fresh_image.fold(&mut spare, challenge);
        for (_, (low, _)) in &mut fresh {
            let half = low.len() / 2;
            fold_low_weights(low, challenge);
            low.truncate(half);
        }
        if let Some(((low, _), image)) = &mut carried {
            let half = low.len() / 2;
            fold_low_weights(low, challenge);
            low.truncate(half);
            image.fold(&mut spare, challenge);
        }
    }
    drop(spare);
    let scale_high = |high: &mut [F256], scale| {
        high.par_iter_mut().for_each(|value| *value *= scale);
    };
    let fresh_image = fresh_image.into_dense(tag >> skip);
    let mut fresh_weights = vec![F256::ZERO; fresh_image.len()];
    for (start, (low, mut high)) in fresh {
        scale_high(&mut high, low[0]);
        let start = start >> skip;
        fresh_weights[start..start + high.len()].copy_from_slice(&high);
    }
    let (tail_rounds, tail_point, final_claim, terminals) =
        if let Some(((low, mut high), image)) = carried {
            scale_high(&mut high, low[0]);
            run_phase(
                target,
                fresh_weights,
                fresh_image,
                high,
                image.into_dense(tag >> skip),
                channel,
            )
        } else {
            let (rounds, point, claim, [weight, value]) =
                run_phase_one_product(target, fresh_weights, fresh_image, None, channel);
            (
                rounds,
                point,
                claim,
                [weight, value, F256::ZERO, F256::ZERO],
            )
        };
    rounds.extend(tail_rounds);
    point.extend(tail_point);
    (rounds, point, final_claim, terminals)
}

#[derive(Default)]
struct ColumnUpdates<const LANES: usize> {
    chunk: usize,
    entries: Vec<(usize, [F256; LANES])>,
}

type ColumnChunk<'a, const LANES: usize> = std::sync::Mutex<[&'a mut [F256]; LANES]>;

impl<const LANES: usize> ColumnUpdates<LANES> {
    fn flush(&mut self, columns: &[ColumnChunk<'_, LANES>]) {
        if self.entries.is_empty() {
            return;
        }
        let mut output = columns[self.chunk].lock().expect("matrix column chunk");
        for (index, values) in self.entries.drain(..) {
            for (output, value) in output.iter_mut().zip(values) {
                output[index] += value;
            }
        }
    }
}

struct ColumnScatter<const LANES: usize> {
    buffers: [ColumnUpdates<LANES>; MAP_SCATTER_BUFFERS],
    pin: [F256; LANES],
}

impl<const LANES: usize> ColumnScatter<LANES> {
    fn new() -> Self {
        Self {
            buffers: std::array::from_fn(|_| ColumnUpdates::default()),
            pin: [F256::ZERO; LANES],
        }
    }

    fn push(
        &mut self,
        columns: &[ColumnChunk<'_, LANES>],
        column: usize,
        values: [F256; LANES],
        pin_column: usize,
        chunk_log: u32,
    ) {
        if column == pin_column {
            for (sum, value) in self.pin.iter_mut().zip(values) {
                *sum += value;
            }
            return;
        }
        let chunk = column >> chunk_log;
        let buffer = &mut self.buffers[chunk % MAP_SCATTER_BUFFERS];
        if buffer.chunk != chunk || buffer.entries.len() == MAP_SCATTER_BUFFER_LEN {
            buffer.flush(columns);
            buffer.chunk = chunk;
        }
        buffer
            .entries
            .push((column & ((1 << chunk_log) - 1), values));
    }

    fn flush(&mut self, columns: &[ColumnChunk<'_, LANES>], pin_column: usize, chunk_log: u32) {
        for buffer in &mut self.buffers {
            buffer.flush(columns);
        }
        if self.pin.iter().any(|&value| value != F256::ZERO) {
            let mut pin = columns[pin_column >> chunk_log]
                .lock()
                .expect("matrix column chunk");
            for (column, value) in pin.iter_mut().zip(self.pin) {
                column[pin_column & ((1 << chunk_log) - 1)] += value;
            }
            self.pin.fill(F256::ZERO);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    Field(usize),
    Bit(usize),
    Native(usize),
    Original,
}

impl Family {
    fn weights(self, domains: &[[Weights; 3]]) -> Option<&Weights> {
        match self {
            Self::Field(side) => Some(&domains[0][side]),
            Self::Bit(side) => Some(&domains[1][side]),
            Self::Native(side) => Some(&domains[2][side]),
            Self::Original => None,
        }
    }
}

fn domain_weights(
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    mix: &[[F256; 3]],
) -> Vec<[Weights; 3]> {
    [Some(field), Some(bits), native]
        .into_iter()
        .flatten()
        .zip(mix)
        .map(|(claim, mix)| {
            std::array::from_fn(|side| {
                let rest = if side < 2 {
                    &claim.mlv_challenges
                } else {
                    &claim.r_rest
                };
                let mut weights = Weights::new(ROW_WEIGHT_SKIP, claim.z, rest);
                weights.low.iter_mut().for_each(|w| *w *= mix[side]);
                weights
            })
        })
        .collect()
}

pub(super) fn project_fresh_domains(
    compiled: &CompiledState<'_>,
    field: &C1ZerocheckClaim,
    bits: &C1ZerocheckClaim,
    native: Option<&C1ZerocheckClaim>,
    recipe: &Recipe,
) -> Coefficients {
    let layout = MapLayout::new(compiled.layout());
    let weights = domain_weights(field, bits, native, &recipe.mixes);
    let [ColumnImage { fields, bits }] = layout.build_compact_columns(|chunk, columns| {
        layout.scatter_fresh_columns(compiled, &weights, chunk, columns)
    });
    Coefficients {
        fields,
        bits,
        target: recipe.target,
    }
}

#[cfg(feature = "research-typed-state")]
#[derive(Clone, Copy)]
pub enum FreshProjection {
    Tagged,
    Compact,
    Fused,
}

#[cfg(feature = "research-typed-state")]
impl MapObligation {
    /// Time the placements on the same transcript-derived row weights.
    pub fn research_measure_fresh_projection(
        &self,
        compiled: &CompiledState<'_>,
        placement: FreshProjection,
    ) -> Result<(std::time::Duration, [u8; 32]), String> {
        let equation = self.fixed_map_equation(compiled)?;
        let layout = equation.layout;
        let started = std::time::Instant::now();
        let weights = domain_weights(
            &self.field,
            &self.bits,
            self.native.as_ref(),
            &self.recipe.mixes,
        );
        let row_weights = |fresh: Option<&Weights>, local, _| {
            [fresh.expect("a typed row has a fresh weight").at(local)]
        };
        let ColumnImage { fields, bits } = match placement {
            FreshProjection::Tagged => {
                let [mut fields] =
                    layout.column_images(compiled, Some(&weights), false, row_weights);
                let tag = layout.tagged_bit();
                let bits = fields[tag..tag + (1 << layout.bit_log)].to_vec();
                fields.truncate(1 << layout.field_log);
                fields.shrink_to_fit();
                ColumnImage { fields, bits }
            }
            FreshProjection::Compact => {
                let [image] =
                    layout.compact_column_images(compiled, Some(&weights), false, row_weights);
                image
            }
            FreshProjection::Fused => {
                let [image] = layout.build_compact_columns(|chunk, columns| {
                    layout.scatter_fresh_columns(compiled, &weights, chunk, columns)
                });
                image
            }
        };
        let elapsed = started.elapsed();
        let mut digest = blake3::Hasher::new();
        for value in fields.iter().chain(&bits) {
            digest.update(&value.to_le_bytes());
        }
        Ok((elapsed, *digest.finalize().as_bytes()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Tile {
    pub family: Family,
    pub local: usize,
    pub log: usize,
    pub offset: usize,
}

pub struct MapLayout {
    tiles: Vec<Tile>,
    row_log: usize,
    column_log: usize,
    field_log: usize,
    bit_log: usize,
}

impl MapLayout {
    pub fn new(layout: &super::super::Layout) -> Self {
        let mut tiles = Vec::new();
        let mut add = |family, mut remaining: usize| {
            let mut local = 0;
            while remaining != 0 {
                let log = remaining.ilog2() as usize;
                let size = 1 << log;
                tiles.push(Tile {
                    family,
                    local,
                    log,
                    offset: 0,
                });
                local += size;
                remaining -= size;
            }
        };
        for side in 0..3 {
            add(Family::Field(side), layout.field_constraints);
            add(Family::Bit(side), layout.bit_constraints);
            add(
                Family::Native(side),
                layout.native_products.max(layout.native_map_rows),
            );
        }
        if layout.original_map_ranges.is_empty() {
            add(Family::Original, layout.original_rows);
        } else {
            for &(start, end) in &layout.original_map_ranges {
                let mut start = start as usize;
                let end = end as usize;
                while start < end {
                    let log = start.trailing_zeros().min((end - start).ilog2()) as usize;
                    tiles.push(Tile {
                        family: Family::Original,
                        local: start,
                        log,
                        offset: 0,
                    });
                    start += 1 << log;
                }
            }
        }
        tiles.sort_unstable_by_key(|t| (std::cmp::Reverse(t.log), t.family, t.local));
        let mut size = 0;
        for tile in &mut tiles {
            tile.offset = size;
            size += 1 << tile.log;
        }
        let field_log = layout.field_virtual_log;
        let bit_log = layout.bit_source_log;
        Self {
            tiles,
            row_log: size.next_power_of_two().ilog2() as usize,
            column_log: 1 + field_log.max(bit_log),
            field_log,
            bit_log,
        }
    }

    fn tagged_bit(&self) -> usize {
        1 << (self.column_log - 1)
    }

    pub fn tiles(&self) -> &[Tile] {
        &self.tiles
    }

    pub fn row_log(&self) -> usize {
        self.row_log
    }

    pub fn column_log(&self) -> usize {
        self.column_log
    }

    pub fn field_log(&self) -> usize {
        self.field_log
    }

    pub fn bit_log(&self) -> usize {
        self.bit_log
    }

    fn for_each_entry(
        &self,
        compiled: &CompiledState<'_>,
        family: Family,
        local: usize,
        mut visit: impl FnMut(usize, F256),
    ) {
        let generator = F256::new(F128::ZERO, F128::ONE);
        let mut project = |wire, weight: F256| {
            compiled.each_source_term(wire, |index, scalar| {
                let column = if index & BIT == 0 {
                    index as usize
                } else {
                    self.tagged_bit() | (index ^ BIT) as usize
                };
                visit(column, scale(weight, scalar));
            });
        };
        let mut matrix_row = |wire: usize, side: usize, weight| {
            let matrix = if side == 0 {
                &compiled.matrix.a_0
            } else {
                &compiled.matrix.b_0
            };
            for (column, coefficient) in matrix.row(wire) {
                project(column as usize, scale(weight, coefficient));
            }
        };
        match family {
            Family::Field(side) | Family::Bit(side) => {
                let wires = if matches!(family, Family::Field(_)) {
                    &compiled.field_rows
                } else {
                    &compiled.bit_rows
                };
                let wire = wires[local] as usize;
                if side < 2 {
                    matrix_row(wire, side, F256::ONE);
                } else {
                    project(wire, F256::ONE);
                }
            }
            Family::Native(side) => {
                let Some(product) = compiled.native_products.get(local) else {
                    return;
                };
                let [lo, hi, sum] = product.rows;
                if side < 2 {
                    matrix_row(lo as usize, side, F256::ONE);
                    matrix_row(hi as usize, side, generator);
                } else {
                    project(lo as usize, F256::ONE + generator);
                    project(sum as usize, generator);
                }
            }
            Family::Original => project(local, F256::ONE),
        }
    }

    fn write_row_images(&self, output: &mut [F256], image: impl Fn(Family, usize) -> F256 + Sync) {
        const CHUNK: usize = 2048;
        output
            .par_chunks_mut(CHUNK)
            .enumerate()
            .for_each(|(chunk, rows)| {
                let start = chunk * CHUNK;
                let first = self
                    .tiles
                    .partition_point(|tile| tile.offset + (1 << tile.log) <= start);
                let mut tiles = self.tiles[first..].iter().peekable();
                for (i, value) in rows.iter_mut().enumerate() {
                    let row = start + i;
                    let Some(tile) = tiles.peek() else {
                        break;
                    };
                    let local = row - tile.offset;
                    *value = image(tile.family, tile.local + local);
                    if local + 1 == 1 << tile.log {
                        tiles.next();
                    }
                }
            });
    }

    fn occupied_rows(&self) -> usize {
        self.tiles
            .last()
            .map_or(0, |tile| tile.offset + (1 << tile.log))
    }

    fn carried_column_images(
        &self,
        compiled: &CompiledState<'_>,
        point: &[F256],
        equation: &Equation<'_>,
    ) -> (ColumnImage, ColumnImage) {
        let split = 11.min(point.len());
        let low = build_eq_table(&point[..split]);
        let high = build_eq_table(&point[split..]);
        let weights = equation.row_domain_weights();
        let [mut fresh_image, incoming_image] =
            self.compact_column_images(compiled, Some(&weights), true, |fresh, local, row| {
                [
                    fresh.map_or(F256::ZERO, |w| w.at(local)),
                    low[row & (low.len() - 1)] * high[row >> split],
                ]
            });
        let mut add_original = |wire, weight| {
            self.for_each_entry(compiled, Family::Original, wire, |column, coefficient| {
                let columns = if column < self.tagged_bit() {
                    &mut fresh_image.fields
                } else {
                    &mut fresh_image.bits
                };
                columns[column & (self.tagged_bit() - 1)] += scale_map_entry(weight, coefficient);
            });
        };
        equation.each_original_weight(compiled, &mut add_original);
        (fresh_image, incoming_image)
    }

    #[cfg(feature = "research-typed-state")]
    fn column_images<const LANES: usize>(
        &self,
        compiled: &CompiledState<'_>,
        weights: Option<&[[Weights; 3]]>,
        include_original: bool,
        row_weights: impl Fn(Option<&Weights>, usize, usize) -> [F256; LANES] + Sync,
    ) -> [Vec<F256>; LANES] {
        let length = 1usize << self.column_log;
        let mut images: [Vec<F256>; LANES] = std::array::from_fn(|_| vec![F256::ZERO; length]);
        let mut chunks = images
            .each_mut()
            .map(|image| image.chunks_mut(MAP_COLUMN_CHUNK));
        let columns: Vec<_> = (0..length.div_ceil(MAP_COLUMN_CHUNK))
            .map(|_| std::sync::Mutex::new(chunks.each_mut().map(|chunk| chunk.next().unwrap())))
            .collect();
        self.scatter_columns(
            compiled,
            weights,
            include_original,
            MAP_COLUMN_CHUNK,
            &columns,
            row_weights,
        );
        images
    }

    fn compact_column_images<const LANES: usize>(
        &self,
        compiled: &CompiledState<'_>,
        weights: Option<&[[Weights; 3]]>,
        include_original: bool,
        row_weights: impl Fn(Option<&Weights>, usize, usize) -> [F256; LANES] + Sync,
    ) -> [ColumnImage; LANES] {
        self.build_compact_columns(|chunk, columns| {
            self.scatter_columns(
                compiled,
                weights,
                include_original,
                chunk,
                columns,
                row_weights,
            );
        })
    }

    fn build_compact_columns<const LANES: usize>(
        &self,
        scatter: impl FnOnce(usize, &[ColumnChunk<'_, LANES>]),
    ) -> [ColumnImage; LANES] {
        let fields = 1 << self.field_log;
        let bits = 1 << self.bit_log;
        let mut images: [ColumnImage; LANES] = std::array::from_fn(|_| ColumnImage {
            fields: vec![F256::ZERO; fields],
            bits: vec![F256::ZERO; bits],
        });
        let chunk = MAP_COLUMN_CHUNK.min(self.tagged_bit());
        let mut sections = images
            .each_mut()
            .map(|image| (image.fields.chunks_mut(chunk), image.bits.chunks_mut(chunk)));
        let mut columns = (0..fields.div_ceil(chunk))
            .map(|_| {
                std::sync::Mutex::new(sections.each_mut().map(|(field, _)| field.next().unwrap()))
            })
            .collect::<Vec<_>>();
        columns.resize_with(self.tagged_bit() / chunk, || {
            std::sync::Mutex::new(std::array::from_fn(|_| &mut [] as &mut [F256]))
        });
        columns.extend((0..bits.div_ceil(chunk)).map(|_| {
            std::sync::Mutex::new(sections.each_mut().map(|(_, bit)| bit.next().unwrap()))
        }));
        scatter(chunk, &columns);
        drop(columns);
        images
    }

    fn scatter_fresh_columns(
        &self,
        compiled: &CompiledState<'_>,
        weights: &[[Weights; 3]],
        chunk_size: usize,
        columns: &[ColumnChunk<'_, 1>],
    ) {
        let chunk_log = chunk_size.ilog2();
        let tag = self.tagged_bit();
        let row_chunks: Vec<_> = [
            compiled.field_rows.len(),
            compiled.bit_rows.len(),
            compiled.native_products.len(),
        ]
        .into_iter()
        .enumerate()
        .flat_map(|(domain, len)| {
            (0..len)
                .step_by(1 << 13)
                .map(move |start| (domain, start..(start + (1 << 13)).min(len)))
        })
        .collect();
        row_chunks
            .into_par_iter()
            .for_each_init(ColumnScatter::new, |scatter, (domain, rows)| {
                let weights = &weights[domain];
                let mut project = |wire, value| {
                    compiled.each_source_term(wire, |index, scalar| {
                        let column = if index & BIT == 0 {
                            index as usize
                        } else {
                            tag | (index ^ BIT) as usize
                        };
                        scatter.push(columns, column, [scale(value, scalar)], tag, chunk_log);
                    });
                };
                if domain == 2 {
                    for local in rows {
                        let [a, b, output] = weights.each_ref().map(|weight| weight.at(local));
                        let [lo, hi, sum] = compiled.native_products[local].rows;
                        for (matrix, weight) in
                            [(&compiled.matrix.a_0, a), (&compiled.matrix.b_0, b)]
                        {
                            let high = times_generator(weight);
                            for (row, weight) in [(lo, weight), (hi, high)] {
                                for (wire, coefficient) in matrix.row(row as usize) {
                                    project(wire as usize, scale(weight, coefficient));
                                }
                            }
                        }
                        let high = times_generator(output);
                        project(lo as usize, output + high);
                        project(sum as usize, high);
                    }
                } else {
                    let wires = if domain == 0 {
                        &compiled.field_rows
                    } else {
                        &compiled.bit_rows
                    };
                    for local in rows {
                        let wire = wires[local] as usize;
                        let [a, b, output] = weights.each_ref().map(|weight| weight.at(local));
                        let mut a_entries = compiled.matrix.a_0.row(wire).peekable();
                        let mut b_entries = compiled.matrix.b_0.row(wire).peekable();
                        // The fused pins make both sides refer to the same
                        // constant in many rows. Project that shared term once.
                        if let (Some(&(a_col, a_coef)), Some(&(b_col, b_coef))) =
                            (a_entries.peek(), b_entries.peek())
                        {
                            if a_col == b_col && a_coef == b_coef {
                                project(a_col as usize, scale(a + b, a_coef));
                                a_entries.next();
                                b_entries.next();
                            }
                        }
                        for (column, coefficient) in a_entries {
                            project(column as usize, scale(a, coefficient));
                        }
                        for (column, coefficient) in b_entries {
                            project(column as usize, scale(b, coefficient));
                        }
                        project(wire, output);
                    }
                }
                scatter.flush(columns, tag, chunk_log);
            });
    }

    fn scatter_columns<const LANES: usize>(
        &self,
        compiled: &CompiledState<'_>,
        weights: Option<&[[Weights; 3]]>,
        include_original: bool,
        chunk_size: usize,
        columns: &[ColumnChunk<'_, LANES>],
        row_weights: impl Fn(Option<&Weights>, usize, usize) -> [F256; LANES] + Sync,
    ) {
        let chunk_log = chunk_size.ilog2();
        let pin_column = self.tagged_bit();
        // Each task reads whole rows and posts batched updates to the final
        // column image. The scratch space per task is independent of the map.
        let row_chunks: Vec<_> = self
            .tiles
            .iter()
            .filter(|tile| include_original || tile.family != Family::Original)
            .flat_map(|tile| {
                let size = (1 << 13).min(1 << tile.log);
                (0..1 << tile.log)
                    .step_by(size)
                    .map(move |start| (tile, start, size))
            })
            .collect();
        row_chunks.into_par_iter().for_each_init(
            ColumnScatter::new,
            |scatter, (tile, start, size)| {
                let fresh = weights.and_then(|weights| tile.family.weights(weights));
                for i in start..start + size {
                    let local = tile.local + i;
                    let weights = row_weights(fresh, local, tile.offset + i);
                    self.for_each_entry(compiled, tile.family, local, |col, coefficient| {
                        let contribution =
                            weights.map(|weight| scale_map_entry(weight, coefficient));
                        scatter.push(columns, col, contribution, pin_column, chunk_log);
                    });
                }
                scatter.flush(columns, pin_column, chunk_log);
            },
        );
    }

    fn row_image(
        &self,
        compiled: &CompiledState<'_>,
        family: Family,
        row: usize,
        columns: &[F256],
    ) -> F256 {
        let mut result = F256::ZERO;
        self.for_each_entry(compiled, family, row, |column, coefficient| {
            result += scale_map_entry(columns[column], coefficient);
        });
        result
    }

    fn incoming_columns(&self, compiled: &CompiledState<'_>, point: &[F256]) -> ColumnImage {
        let split = 11.min(point.len());
        let low = build_eq_table(&point[..split]);
        let high = build_eq_table(&point[split..]);
        let [columns] = self.compact_column_images(compiled, None, true, |_, _, row| {
            [low[row & (low.len() - 1)] * high[row >> split]]
        });
        columns
    }
}

fn scale_map_entry(value: F256, coefficient: F256) -> F256 {
    if coefficient.hi == F128::ZERO {
        scale(value, coefficient.lo)
    } else if coefficient.lo == F128::ZERO {
        times_generator(scale(value, coefficient.hi))
    } else if coefficient.lo == coefficient.hi {
        let scaled = scale(value, coefficient.lo);
        scaled + times_generator(scaled)
    } else {
        value * coefficient
    }
}

pub struct Equation<'a> {
    pending: &'a MapObligation,
    layout: MapLayout,
    original_log: usize,
}

impl MapObligation {
    pub fn fixed_map_equation(&self, compiled: &CompiledState<'_>) -> Result<Equation<'_>, String> {
        if self.identity != compiled.source_identity() || self.binding != compiled.source_binding()
        {
            return Err("linear map identity".into());
        }
        Ok(Equation {
            pending: self,
            layout: MapLayout::new(compiled.layout()),
            original_log: compiled.layout().original_log,
        })
    }
}

fn boolean(value: usize, bit: usize) -> F256 {
    if value & (1usize << bit) == 0 {
        F256::ZERO
    } else {
        F256::ONE
    }
}

fn eq_index(point: &[F256], index: usize) -> F256 {
    point
        .iter()
        .enumerate()
        .fold(F256::ONE, |product, (i, &x)| {
            product * (F256::ONE + x + boolean(index, i))
        })
}

fn eq_point(left: &[F256], right: &[F256]) -> F256 {
    left.iter()
        .zip(right)
        .fold(F256::ONE, |product, (&left, &right)| {
            product * (F256::ONE + left + right)
        })
}

fn skipped_weight(skip: usize, z: F256, x_rest: &[F256], point: &[F256]) -> F256 {
    let rest = eq_point(x_rest, &point[skip..]);
    if skip == 0 || rest == F256::ZERO {
        return rest;
    }
    let low = lagrange_weights(skip, z, 0)
        .into_iter()
        .zip(build_eq_table(&point[..skip]))
        .fold(F256::ZERO, |sum, (weight, eq)| sum + weight * eq);
    low * rest
}

impl Equation<'_> {
    pub fn row_log(&self) -> usize {
        self.layout.row_log
    }
    pub fn column_log(&self) -> usize {
        self.layout.column_log
    }
    pub fn target(&self) -> F256 {
        self.pending.value
    }

    pub fn row_weight(&self, point: &[F256]) -> Option<F256> {
        if point.len() != self.row_log() {
            return None;
        }
        Some(self.layout.tiles.iter().fold(F256::ZERO, |sum, tile| {
            let selector = eq_index(&point[tile.log..], tile.offset >> tile.log);
            if selector == F256::ZERO {
                return sum;
            }
            let (claim, mix, side) = match tile.family {
                Family::Field(side) => (&self.pending.field, self.pending.recipe.mixes[0], side),
                Family::Bit(side) => (&self.pending.bits, self.pending.recipe.mixes[1], side),
                Family::Native(side) => (
                    self.pending
                        .native
                        .as_ref()
                        .expect("native family requires a native claim"),
                    self.pending.recipe.mixes[2],
                    side,
                ),
                Family::Original => return sum + selector * self.original_weight(tile, point),
            };
            let rest = if side < 2 {
                &claim.mlv_challenges
            } else {
                &claim.r_rest
            };
            let local = self.local_point(tile, point, 6 + rest.len());
            sum + selector * mix[side] * skipped_weight(6, claim.z, rest, &local)
        }))
    }

    fn local_point(&self, tile: &Tile, point: &[F256], local_log: usize) -> Vec<F256> {
        let mut local = point[..tile.log].to_vec();
        local.extend((tile.log..local_log).map(|i| boolean(tile.local, i)));
        local
    }

    fn original_weight(&self, tile: &Tile, point: &[F256]) -> F256 {
        let local = self.local_point(tile, point, self.original_log);
        let mut result = self.pending.recipe.constant * eq_index(&local, 0);
        for (&(wire, _), &weight) in self.pending.public.iter().zip(&self.pending.recipe.public) {
            if wire >> tile.log == tile.local >> tile.log {
                result += weight * eq_index(&local, wire);
            }
        }
        for (claim, &weight) in self
            .pending
            .auxiliary
            .iter()
            .zip(&self.pending.recipe.auxiliary)
        {
            result += weight * skipped_weight(claim.k_skip, claim.z_skip, &claim.x_rest, &local);
        }
        result
    }

    pub fn column_weight(&self, point: &[F256]) -> Option<F256> {
        if point.len() != self.column_log() {
            return None;
        }
        let layout = &self.layout;
        let end = layout.column_log - 1;
        let field = (F256::ONE + point[end])
            * eq_index(&point[layout.field_log..end], 0)
            * eq_point(&point[..layout.field_log], &self.pending.field_point);
        let bit = point[end]
            * eq_index(&point[layout.bit_log..end], 0)
            * eq_point(&point[..layout.bit_log], &self.pending.bit_point);
        Some(field + self.pending.combine * bit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_circuit::{ExtExpr, FieldR1csBuilder, LinExpr};

    #[test]
    fn fused_fresh_projection_matches_all_row_domains() {
        let mut builder = FieldR1csBuilder::new();
        let offset = F128::new(19, 47);
        for i in 0..127 {
            let a = LinExpr::from_wire(builder.alloc_f128(F128::new(i + 11, 27)));
            let b = LinExpr::from_wire(builder.alloc_f128(F128::new(i + 23, 31)));
            let bit = LinExpr::from_wire(builder.alloc_bool(i % 2 == 0));
            let other_bit = LinExpr::from_wire(builder.alloc_bool(i % 3 == 0));
            builder.mul(&a.add_const(offset), &b.add_const(offset));
            builder.mul(&a, &bit);
            builder.mul(&bit.add_const(F128::ONE), &other_bit.add_const(F128::ONE));
            let a_hi = LinExpr::from_wire(builder.alloc_f128(F128::new(5, i + 37)));
            let b_hi = LinExpr::from_wire(builder.alloc_f128(F128::new(7, i + 41)));
            let product = builder.mul_f256(&ExtExpr::new(a, a_hi), &ExtExpr::new(b, b_hi));
            builder.materialize_f256(&product);
        }
        let triples = builder.extension_product_rows().to_vec();
        let (matrix, _) = builder.build();
        let compiled = CompiledState::with_native_products(&matrix, &[], &triples, &[]).unwrap();
        let layout = MapLayout::new(compiled.layout());
        let lengths = [
            compiled.field_rows.len(),
            compiled.bit_rows.len(),
            compiled.native_products.len(),
        ];
        assert!(lengths.into_iter().all(|len| len > 64));
        let mut channel = FsLaneChallenger::new_c1(b"fused fresh projection inputs");
        let weights = lengths.map(|len| {
            std::array::from_fn(|_| Weights {
                low: channel.sample_f256_vec(64),
                high: channel.sample_f256_vec(len.div_ceil(64)),
            })
        });
        let [expected] =
            layout.compact_column_images(&compiled, Some(&weights), false, |weight, row, _| {
                [weight.unwrap().at(row)]
            });
        let [actual] = layout.build_compact_columns(|chunk, columns| {
            layout.scatter_fresh_columns(&compiled, &weights, chunk, columns);
        });
        assert_eq!(actual.fields, expected.fields);
        assert_eq!(actual.bits, expected.bits);
    }

    #[test]
    fn factored_columns_match_the_dense_transcript_with_and_without_carry() {
        compare_column_transcripts(9, 8);
        compare_column_transcripts(8, 9);
    }

    fn compare_column_transcripts(field_log: usize, bit_log: usize) {
        let mut input = FsLaneChallenger::new_c1(b"factored column input");
        let tag_log = field_log.max(bit_log);
        let tag = 1 << tag_log;
        let field = input.sample_f256_vec(field_log);
        let bits = input.sample_f256_vec(bit_log);
        let carried = input.sample_f256_vec(tag_log + 1);
        let combine = input.sample_f256();
        let gamma = input.sample_f256();
        let mut sample_image = || ColumnImage {
            fields: input.sample_f256_vec(1 << field_log),
            bits: input.sample_f256_vec(1 << bit_log),
        };
        let fresh_image = sample_image().into_dense(tag);
        let carried_image = sample_image().into_dense(tag);
        let compact = |image: &[F256]| ColumnImage {
            fields: image[..1 << field_log].to_vec(),
            bits: image[tag..tag + (1 << bit_log)].to_vec(),
        };
        let mut weights = build_eq_table(&field);
        weights.resize(tag, F256::ZERO);
        weights.extend(build_scaled_eq_table(&bits, combine));
        weights.resize(fresh_image.len(), F256::ZERO);
        for incoming in [false, true] {
            let mut dense = FsLaneChallenger::new_c1(b"factored column proof");
            let mut factored = dense.clone();
            let mut target = weights
                .iter()
                .zip(&fresh_image)
                .map(|(&w, &v)| w * v)
                .fold(F256::ZERO, |a, b| a + b);
            let expected = if incoming {
                let previous = build_scaled_eq_table(&carried, gamma);
                target += previous
                    .iter()
                    .zip(&carried_image)
                    .map(|(&w, &v)| w * v)
                    .fold(F256::ZERO, |a, b| a + b);
                run_phase(
                    target,
                    weights.clone(),
                    fresh_image.clone(),
                    previous,
                    carried_image.clone(),
                    &mut dense,
                )
            } else {
                let (rounds, point, claim, [weight, value]) = run_phase_one_product(
                    target,
                    weights.clone(),
                    fresh_image.clone(),
                    None,
                    &mut dense,
                );
                (
                    rounds,
                    point,
                    claim,
                    [weight, value, F256::ZERO, F256::ZERO],
                )
            };
            assert_eq!(
                factored_column_sumcheck(
                    target,
                    &field,
                    &bits,
                    combine,
                    compact(&fresh_image),
                    incoming.then(|| (carried.as_slice(), gamma, compact(&carried_image))),
                    &mut factored,
                ),
                expected
            );
            assert_eq!(factored.sample_f256(), dense.sample_f256());
        }
    }

    #[test]
    fn factored_rows_match_dense_proof_rounds_with_and_without_carry() {
        let mut builder = FieldR1csBuilder::new();
        for i in 0..263 {
            let value = LinExpr::from_wire(builder.alloc_f128(F128::new(i + 11, 27)));
            let bit = LinExpr::from_wire(builder.alloc_bool(i % 2 == 0));
            builder.mul(&value, &bit);
        }
        let (matrix, witness) = builder.build();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let source = compiled.pack(&witness).unwrap();
        let (root, data) = crate::pcs::commit(&source, &proof::params(&compiled));
        let mut channel = FsLaneChallenger::new_c1(b"factored row sumcheck fixture");
        let x_rest = channel.sample_f256_vec(matrix.m);
        let value = build_eq_table(&x_rest)
            .into_iter()
            .zip(&witness)
            .fold(F256::ZERO, |sum, (weight, &value)| {
                sum + weight.scale_base(value)
            });
        let auxiliary = [C1QuirkyDirectClaim {
            k_skip: 0,
            z_skip: F256::ZERO,
            x_rest,
            value,
        }];
        let public = [(1, witness[1])];
        let proof =
            super::super::prove_after_commit(&compiled, &source, &root, &data, &public, &auxiliary)
                .unwrap();
        let obligation =
            super::super::verify_algebra_and_opening(&compiled, &root, &public, &auxiliary, &proof)
                .unwrap();
        let (_, tagged) = obligation
            .research_measure_fresh_projection(&compiled, FreshProjection::Tagged)
            .unwrap();
        let (_, compact) = obligation
            .research_measure_fresh_projection(&compiled, FreshProjection::Compact)
            .unwrap();
        let (_, fused) = obligation
            .research_measure_fresh_projection(&compiled, FreshProjection::Fused)
            .unwrap();
        assert_eq!(tagged, compact);
        assert_eq!(tagged, fused);
        let equation = obligation.fixed_map_equation(&compiled).unwrap();
        let column = channel.sample_f256_vec(equation.column_log());
        let mut values = vec![F256::ZERO; 1 << equation.row_log()];
        let columns = build_eq_table(&column);
        equation
            .layout
            .write_row_images(&mut values, |family, row| {
                equation.layout.row_image(&compiled, family, row, &columns)
            });
        let carry = AccumulatedMapClaim {
            source_identity: compiled.source_identity(),
            row_point: channel.sample_f256_vec(equation.row_log()),
            column_point: column,
            value: F256::ZERO,
        };
        let delta = channel.sample_f256();
        for incoming in [None, Some((&carry, delta))] {
            let mut weights = equation.row_weights(&compiled);
            if incoming.is_some() {
                for (weight, carried) in weights
                    .iter_mut()
                    .zip(build_scaled_eq_table(&carry.row_point, delta))
                {
                    *weight += carried;
                }
            }
            let target = weights
                .iter()
                .zip(&values)
                .fold(F256::ZERO, |sum, (&left, &right)| sum + left * right);
            let mut dense = channel.clone();
            let mut factored = channel.clone();
            let (rounds, _, _, terminals) =
                run_phase_one_product(target, weights, values.clone(), None, &mut dense);
            assert_eq!(
                equation.prove_factored_rows(
                    &compiled,
                    values.clone(),
                    target,
                    incoming,
                    &mut factored
                ),
                (rounds, terminals),
            );
            assert_eq!(factored.sample_f256(), dense.sample_f256());
        }
    }

    #[test]
    fn factored_terminal_map_matches_all_sparse_entries() {
        let mut builder = FieldR1csBuilder::new();
        for i in 0..1100 {
            let x = builder.alloc_f128(F128::new(i + 11, 27));
            let bit = builder.alloc_bool(i % 2 == 0);
            builder.mul(&LinExpr::from_wire(x), &LinExpr::from_wire(bit));
        }
        let (matrix, _) = builder.build();
        let compiled = CompiledState::with_copy_aliases(&matrix).unwrap();
        let layout = MapLayout::new(compiled.layout());
        let mut channel = FsLaneChallenger::new_c1(b"factored fixed terminal map");
        assert!(layout.row_log > 11);
        let row_point = channel.sample_f256_vec(layout.row_log);
        let column_point = channel.sample_f256_vec(layout.column_log);
        let rows = build_eq_table(&row_point);
        let columns = build_eq_table(&column_point);
        let mut direct = F256::ZERO;
        for tile in &layout.tiles {
            for i in 0..1 << tile.log {
                layout.for_each_entry(&compiled, tile.family, tile.local + i, |c, coefficient| {
                    direct += rows[tile.offset + i] * columns[c] * coefficient;
                });
            }
        }
        assert_eq!(
            layout.evaluate(&compiled, &row_point, &column_point),
            direct
        );
        assert_eq!(
            layout.evaluate_projected(&compiled, &row_point, &column_point),
            direct
        );
        let mut images = vec![F256::ZERO; rows.len()];
        layout.write_row_images(&mut images, |family, row| {
            layout.row_image(&compiled, family, row, &columns)
        });
        let projected = layout.project_columns(&compiled, &column_point);
        let mut projected_images = vec![F256::ZERO; rows.len()];
        layout.write_row_images(&mut projected_images, |family, row| {
            MapLayout::projected_row_image(&compiled, &projected, family, row)
        });
        assert_eq!(images, projected_images);
        assert_eq!(
            rows.into_iter()
                .zip(images)
                .fold(F256::ZERO, |sum, (a, b)| sum + a * b),
            direct
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccumulatedMapClaim {
    source_identity: [u8; 32],
    row_point: Vec<F256>,
    column_point: Vec<F256>,
    value: F256,
}

impl AccumulatedMapClaim {
    pub(super) fn column_image(
        &self,
        compiled: &CompiledState<'_>,
    ) -> Result<ColumnImage, &'static str> {
        let layout = MapLayout::new(compiled.layout());
        if self.source_identity != compiled.source_identity()
            || self.row_point.len() != layout.row_log
            || self.column_point.len() != layout.column_log
        {
            return Err("incoming compiled map claim");
        }
        Ok(layout.incoming_columns(compiled, &self.row_point))
    }

    /// Interpret the existing C1 point/value lane under the compiled-map profile.
    /// The caller still verifies the parent terminal and authenticates the map.
    pub fn from_public_lane(
        compiled: &CompiledState<'_>,
        lane: &C1MatrixAccClaim,
    ) -> Result<Self, &'static str> {
        let layout = MapLayout::new(compiled.layout());
        if lane.point.len() != layout.row_log + layout.column_log {
            return Err("compiled map claim shape");
        }
        let (row, column) = lane.point.split_at(layout.row_log);
        Ok(Self {
            source_identity: compiled.source_identity(),
            row_point: row.to_vec(),
            column_point: column.to_vec(),
            value: lane.value,
        })
    }

    pub fn public_lane(&self) -> C1MatrixAccClaim {
        let mut point = self.row_point.clone();
        point.extend_from_slice(&self.column_point);
        C1MatrixAccClaim {
            point,
            value: self.value,
        }
    }

    pub fn row_point(&self) -> &[F256] {
        &self.row_point
    }

    pub fn column_point(&self) -> &[F256] {
        &self.column_point
    }

    pub fn value(&self) -> F256 {
        self.value
    }

    /// A native terminal verifier must compare the carried value with the bank map.
    pub fn discharge(&self, compiled: &CompiledState<'_>) -> Result<(), &'static str> {
        self.discharge_with_projection(compiled, true)
    }

    pub fn research_discharge_direct(
        &self,
        compiled: &CompiledState<'_>,
    ) -> Result<(), &'static str> {
        self.discharge_with_projection(compiled, false)
    }

    fn discharge_with_projection(
        &self,
        compiled: &CompiledState<'_>,
        projected: bool,
    ) -> Result<(), &'static str> {
        if self.source_identity != compiled.source_identity() {
            return Err("compiled map source identity");
        }
        let layout = MapLayout::new(compiled.layout());
        if self.row_point.len() != layout.row_log || self.column_point.len() != layout.column_log {
            return Err("compiled map claim shape");
        }
        let expected = if projected {
            layout.evaluate_projected(compiled, &self.row_point, &self.column_point)
        } else {
            layout.evaluate(compiled, &self.row_point, &self.column_point)
        };
        if expected != self.value {
            return Err("compiled map evaluation");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapFoldProof {
    pub column_rounds: Vec<[F256; 2]>,
    pub fresh_image: F256,
    pub incoming_image: F256,
    pub row_rounds: Vec<[F256; 2]>,
    pub map_evaluation: F256,
}

impl MapFoldProof {
    pub fn encode(&self, layout: &MapLayout) -> Result<Vec<u8>, &'static str> {
        if self.column_rounds.len() != layout.column_log || self.row_rounds.len() != layout.row_log
        {
            return Err("compiled map fold length");
        }
        let mut bytes = Vec::with_capacity(layout.fold_proof_bytes());
        for value in self
            .column_rounds
            .iter()
            .flatten()
            .chain([&self.fresh_image, &self.incoming_image])
            .chain(self.row_rounds.iter().flatten())
            .chain([&self.map_evaluation])
        {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], layout: &MapLayout) -> Result<Self, &'static str> {
        if bytes.len() != layout.fold_proof_bytes() {
            return Err("compiled map fold length");
        }
        let mut values = bytes
            .chunks_exact(32)
            .map(|part| F256::from_le_bytes(part.try_into().unwrap()));
        let mut next = || values.next().expect("shape checked before reading proof");
        let column_rounds = (0..layout.column_log).map(|_| [next(), next()]).collect();
        let fresh_image = next();
        let incoming_image = next();
        let row_rounds = (0..layout.row_log).map(|_| [next(), next()]).collect();
        let map_evaluation = next();
        Ok(Self {
            column_rounds,
            fresh_image,
            incoming_image,
            row_rounds,
            map_evaluation,
        })
    }
}

impl MapLayout {
    pub fn fold_proof_bytes(&self) -> usize {
        (2 * (self.row_log + self.column_log) + 3) * 32
    }
}

fn replay_rounds(
    mut claim: F256,
    rounds: &[[F256; 2]],
    channel: &mut FsLaneChallenger,
) -> (Vec<F256>, F256) {
    let mut point = Vec::with_capacity(rounds.len());
    for &wire in rounds {
        channel.observe_f256_slice(&wire);
        let challenge = channel.sample_f256();
        let [constant, quadratic] = wire;
        let linear = claim + quadratic;
        claim = (quadratic * challenge + linear) * challenge + constant;
        point.push(challenge);
    }
    (point, claim)
}

impl MapLayout {
    fn evaluate(&self, compiled: &CompiledState<'_>, row: &[F256], column: &[F256]) -> F256 {
        let column_weights = build_eq_table(column);
        self.evaluate_rows(row, |family, local| {
            self.row_image(compiled, family, local, &column_weights)
        })
    }

    fn evaluate_projected(
        &self,
        compiled: &CompiledState<'_>,
        row: &[F256],
        column: &[F256],
    ) -> F256 {
        let values = self.project_columns(compiled, column);
        self.evaluate_rows(row, |family, local| {
            Self::projected_row_image(compiled, &values, family, local)
        })
    }

    fn project_columns(&self, compiled: &CompiledState<'_>, column: &[F256]) -> Vec<F256> {
        let (&tag, point) = column.split_last().expect("map column tag");
        // A shorter sector occupies the prefix where its extra coordinates are zero.
        let sector = |log, tag_weight| {
            let (low, zero_coordinates) = point.split_at(log);
            let scale = zero_coordinates
                .iter()
                .fold(tag_weight, |scale, &r| scale * (F256::ONE + r));
            build_scaled_eq_table(low, scale)
        };
        let (fields, bits) = rayon::join(
            || sector(self.field_log, F256::ONE + tag),
            || sector(self.bit_log, tag),
        );
        (0..compiled.layout().original_rows)
            .into_par_iter()
            .map(|wire| {
                let mut value = F256::ZERO;
                compiled.each_source_term(wire, |index, scalar| {
                    let weight = if index & BIT == 0 {
                        fields[index as usize]
                    } else {
                        bits[(index ^ BIT) as usize]
                    };
                    value += scale(weight, scalar);
                });
                value
            })
            .collect()
    }

    fn projected_row_image(
        compiled: &CompiledState<'_>,
        values: &[F256],
        family: Family,
        local: usize,
    ) -> F256 {
        let matrix_row = |wire, side| {
            let matrix = if side == 0 {
                &compiled.matrix.a_0
            } else {
                &compiled.matrix.b_0
            };
            matrix
                .row(wire)
                .fold(F256::ZERO, |sum, (column, coefficient)| {
                    sum + scale(values[column as usize], coefficient)
                })
        };
        match family {
            Family::Field(side) | Family::Bit(side) => {
                let wires = if matches!(family, Family::Field(_)) {
                    &compiled.field_rows
                } else {
                    &compiled.bit_rows
                };
                let wire = wires[local] as usize;
                if side < 2 {
                    matrix_row(wire, side)
                } else {
                    values[wire]
                }
            }
            Family::Native(side) => {
                let Some(product) = compiled.native_products.get(local) else {
                    return F256::ZERO;
                };
                let [lo, hi, sum] = product.rows.map(|wire| wire as usize);
                if side < 2 {
                    matrix_row(lo, side) + times_generator(matrix_row(hi, side))
                } else {
                    values[lo] + times_generator(values[lo] + values[sum])
                }
            }
            Family::Original => values[local],
        }
    }

    fn evaluate_rows(&self, row: &[F256], image: impl Fn(Family, usize) -> F256 + Sync) -> F256 {
        let split = 11.min(row.len());
        let low = build_eq_table(&row[..split]);
        let high = build_eq_table(&row[split..]);
        self.tiles
            .par_iter()
            .map(|tile| {
                let block_log = split.min(tile.log);
                let block_size = 1 << block_log;
                (0..1 << (tile.log - block_log))
                    .into_par_iter()
                    .map(|block| {
                        let offset = block * block_size;
                        let start = tile.offset + offset;
                        let low_start = start & (low.len() - 1);
                        let partial = dot_product(&low[low_start..low_start + block_size], |i| {
                            image(tile.family, tile.local + offset + i)
                        });
                        high[start >> split] * partial
                    })
                    .reduce(|| F256::ZERO, |a, b| a + b)
            })
            .reduce(|| F256::ZERO, |a, b| a + b)
    }
}

impl Equation<'_> {
    fn fold_channel(
        &self,
        incoming: Option<&AccumulatedMapClaim>,
    ) -> Result<FsLaneChallenger, &'static str> {
        let mut channel = FsLaneChallenger::new_c1(b"compiled-state-map-fold-v1");
        channel.observe_bytes(&self.pending.source_identity());
        for value in [
            self.row_log(),
            self.column_log(),
            self.pending.public.len(),
            self.pending.auxiliary.len(),
        ] {
            channel.observe_bytes(&(value as u64).to_le_bytes());
        }
        for &(wire, value) in &self.pending.public {
            channel.observe_bytes(&(wire as u64).to_le_bytes());
            channel.observe_f128(value);
        }
        for claim in &self.pending.auxiliary {
            channel.observe_bytes(&(claim.k_skip as u64).to_le_bytes());
            channel.observe_f256(claim.z_skip);
            channel.observe_f256_slice(&claim.x_rest);
            channel.observe_f256(claim.value);
        }
        channel.observe_f256_slice(&self.pending.transcript_values());
        if let Some(incoming) = incoming {
            if incoming.source_identity != self.pending.identity
                || incoming.row_point.len() != self.row_log()
                || incoming.column_point.len() != self.column_log()
            {
                return Err("incoming compiled map claim");
            }
            channel.observe_f128(F128::ONE);
            channel.observe_f256_slice(&incoming.row_point);
            channel.observe_f256_slice(&incoming.column_point);
            channel.observe_f256(incoming.value);
        } else {
            channel.observe_f128(F128::ZERO);
            channel.observe_f256_slice(&vec![F256::ZERO; self.row_log()]);
            channel.observe_f256_slice(&vec![F256::ZERO; self.column_log()]);
            channel.observe_f256(F256::ZERO);
        }
        Ok(channel)
    }

    fn each_original_weight(&self, compiled: &CompiledState<'_>, mut add: impl FnMut(usize, F256)) {
        add(0, self.pending.recipe.constant);
        for (&(wire, _), &weight) in self.pending.public.iter().zip(&self.pending.recipe.public) {
            add(wire, weight);
        }
        each_auxiliary_weight(
            compiled,
            &self.pending.auxiliary,
            &self.pending.recipe.auxiliary,
            add,
        );
    }

    fn row_domain_weights(&self) -> Vec<[Weights; 3]> {
        domain_weights(
            &self.pending.field,
            &self.pending.bits,
            self.pending.native.as_ref(),
            &self.pending.recipe.mixes,
        )
    }

    fn row_weights(&self, compiled: &CompiledState<'_>) -> Vec<F256> {
        let mut result = vec![F256::ZERO; 1 << self.row_log()];
        let mut original = self
            .layout
            .tiles
            .iter()
            .filter(|tile| tile.family == Family::Original)
            .collect::<Vec<_>>();
        original.sort_unstable_by_key(|tile| tile.local);
        self.each_original_weight(compiled, |wire, weight| {
            let next = original.partition_point(|tile| tile.local + (1 << tile.log) <= wire);
            if let Some(tile) = original.get(next).filter(|tile| wire >= tile.local) {
                result[tile.offset + wire - tile.local] += weight;
            }
        });
        let domains = self.row_domain_weights();
        for tile in &self.layout.tiles {
            let end = tile.offset + (1 << tile.log);
            let segment = &mut result[tile.offset..end];
            if let Some(weights) = tile.family.weights(&domains) {
                segment.par_iter_mut().enumerate().for_each(|(i, output)| {
                    *output = weights.at(tile.local + i);
                });
            }
        }
        result
    }

    /// Fold the low coordinates before materializing their full weights. The
    /// fixed dyadic tiles keep the common high factor outside each block.
    fn prove_factored_rows(
        &self,
        compiled: &CompiledState<'_>,
        mut values: Vec<F256>,
        mut target: F256,
        incoming: Option<(&AccumulatedMapClaim, F256)>,
        channel: &mut FsLaneChallenger,
    ) -> (Vec<[F256; 2]>, [F256; 2]) {
        let block = ROW_WEIGHT_BLOCK;
        let large_count = self
            .layout
            .tiles
            .partition_point(|tile| tile.log >= ROW_WEIGHT_SKIP);
        let (large, short) = self.layout.tiles.split_at(large_count);
        let used = self.layout.occupied_rows();
        values.truncate(used.next_multiple_of(block));
        let tail_start = short.first().map_or(used, |tile| tile.offset);
        debug_assert_eq!(tail_start % block, 0);
        let rows = compiled.layout.original_rows;
        let mut original = vec![None; rows.div_ceil(block)];
        self.each_original_weight(compiled, |wire, weight| {
            if wire < rows && weight != F256::ZERO {
                let values = original[wire / block]
                    .get_or_insert_with(|| Box::new([F256::ZERO; ROW_WEIGHT_BLOCK]));
                values[wire % block] += weight;
            }
        });
        let mut tail = vec![F256::ZERO; (used - tail_start).next_multiple_of(block)];
        let mut domains = self.row_domain_weights();
        let mut carried = incoming.map(|(incoming, delta)| {
            let (low, high) = incoming.row_point.split_at(ROW_WEIGHT_SKIP);
            (build_scaled_eq_table(low, delta), build_eq_table(high))
        });
        for tile in short {
            let start = tile.offset - tail_start;
            let count = 1 << tile.log;
            let output = &mut tail[start..start + count];
            if let Some(weights) = tile.family.weights(&domains) {
                for (i, out) in output.iter_mut().enumerate() {
                    *out = weights.at(tile.local + i);
                }
            } else {
                if let Some(values) = &original[tile.local / block] {
                    let start = tile.local % block;
                    output.copy_from_slice(&values[start..start + count]);
                }
            }
        }
        let mut prefix = Vec::with_capacity(ROW_WEIGHT_SKIP);
        let (mut value_scratch, mut tail_scratch) = (Vec::new(), Vec::new());
        for round in 0..ROW_WEIGHT_SKIP {
            let width = block >> round;
            let tail_values = &values[tail_start >> round..][..tail.len()];
            let typed = large
                .par_iter()
                .map(|tile| {
                    let count = 1 << (tile.log - round);
                    let start = tile.offset >> round;
                    let values = &values[start..start + count];
                    if let Some(weights) = tile.family.weights(&domains) {
                        let start = tile.local >> ROW_WEIGHT_SKIP;
                        factored_pair_products(values, &weights.low, &weights.high[start..])
                    } else {
                        let start = tile.local >> ROW_WEIGHT_SKIP;
                        values
                            .par_chunks_exact(width)
                            .zip(&original[start..])
                            .filter_map(|(values, weights)| {
                                weights.as_ref().map(|w| pair_products(&w[..width], values))
                            })
                            .reduce(|| [F256::ZERO; 2], add_round)
                    }
                })
                .reduce(|| [F256::ZERO; 2], add_round);
            let incoming_message = carried.as_ref().map_or([F256::ZERO; 2], |(low, high)| {
                factored_pair_products(&values, low, high)
            });
            let [constant, quadratic] = add_round(
                add_round(typed, incoming_message),
                pair_products(&tail, tail_values),
            );
            let message = [constant, quadratic];
            prefix.push(message);
            channel.observe_f256_slice(&message);
            let challenge = channel.sample_f256();
            target = (quadratic * challenge + target + quadratic) * challenge + constant;
            (values, value_scratch) = fold_table_pairs_reusing(values, value_scratch, challenge);
            original.par_iter_mut().flatten().for_each(|weights| {
                fold_low_weights(&mut weights[..width], challenge);
            });
            if !tail.is_empty() {
                (tail, tail_scratch) = fold_table_pairs_reusing(tail, tail_scratch, challenge);
            }
            for domain in &mut domains {
                for weights in domain {
                    let half = weights.low.len() / 2;
                    fold_low_weights(&mut weights.low, challenge);
                    weights.low.truncate(half);
                }
            }
            if let Some((low, _)) = &mut carried {
                fold_low_weights(low, challenge);
                low.truncate(width / 2);
            }
        }
        drop((value_scratch, tail_scratch));
        values.resize(1 << (self.row_log() - ROW_WEIGHT_SKIP), F256::ZERO);
        let mut weights = vec![F256::ZERO; values.len()];
        for tile in large {
            let start = tile.offset >> ROW_WEIGHT_SKIP;
            let source = tile.local >> ROW_WEIGHT_SKIP;
            let len = 1 << (tile.log - ROW_WEIGHT_SKIP);
            let column = &mut weights[start..start + len];
            if let Some(factors) = tile.family.weights(&domains) {
                column
                    .par_iter_mut()
                    .zip(&factors.high[source..source + len])
                    .for_each(|(weight, &high)| *weight = factors.low[0] * high);
            } else {
                column
                    .par_iter_mut()
                    .zip(&original[source..source + len])
                    .for_each(|(weight, w)| {
                        if let Some(w) = w {
                            *weight = w[0];
                        }
                    });
            }
        }
        let start = tail_start >> ROW_WEIGHT_SKIP;
        weights[start..start + tail.len()].copy_from_slice(&tail);
        if let Some((low, high)) = carried {
            weights
                .par_iter_mut()
                .zip(high)
                .for_each(|(weight, high)| *weight += low[0] * high);
        }
        let (rounds, _, _, terminals) =
            run_phase_one_product(target, weights, values, None, channel);
        prefix.extend(rounds);
        (prefix, terminals)
    }

    /// Reduce the fresh fixed-map equation and a verified parent's carried claim.
    /// The caller authenticates the parent or selects the activation origin.
    pub fn prove_fold(
        &self,
        compiled: &CompiledState<'_>,
        incoming: Option<&AccumulatedMapClaim>,
    ) -> Result<MapFoldProof, &'static str> {
        self.prove_fold_using(compiled, incoming, None, None)
    }

    pub(super) fn prove_fold_with_fresh(
        &self,
        compiled: &CompiledState<'_>,
        incoming: Option<&AccumulatedMapClaim>,
        coefficients: Coefficients,
        incoming_columns: Option<ColumnImage>,
    ) -> Result<MapFoldProof, &'static str> {
        self.prove_fold_using(compiled, incoming, Some(coefficients), incoming_columns)
    }

    fn prove_fold_using(
        &self,
        compiled: &CompiledState<'_>,
        incoming: Option<&AccumulatedMapClaim>,
        fresh: Option<Coefficients>,
        incoming_columns: Option<ColumnImage>,
    ) -> Result<MapFoldProof, &'static str> {
        if self.pending.identity != compiled.source_identity()
            || self.pending.binding != compiled.source_binding()
        {
            return Err("compiled map source identity");
        }
        let mut clock = ProverClock::new();
        let mut channel = self.fold_channel(incoming)?;
        let gamma = channel.sample_f256();
        let (fresh_image, incoming_image) = if let Some(coefficients) = fresh {
            let previous = incoming_columns.or_else(|| {
                incoming.map(|claim| self.layout.incoming_columns(compiled, &claim.row_point))
            });
            clock.mark("map prior column image with retained fresh coefficients");
            (
                ColumnImage {
                    fields: coefficients.fields,
                    bits: coefficients.bits,
                },
                previous,
            )
        } else if let Some(incoming) = incoming {
            let (fresh, previous) =
                self.layout
                    .carried_column_images(compiled, &incoming.row_point, self);
            clock.mark("map shared sparse column images");
            (fresh, Some(previous))
        } else {
            let coeff = coefficients(
                compiled,
                &self.pending.field,
                &self.pending.bits,
                self.pending.native.as_ref(),
                &self.pending.public,
                &self.pending.auxiliary,
                &self.pending.recipe,
            );
            clock.mark("map fresh column image");
            (
                ColumnImage {
                    fields: coeff.fields,
                    bits: coeff.bits,
                },
                None,
            )
        };
        let target = self.target() + incoming.map_or(F256::ZERO, |claim| gamma * claim.value);
        let carried = incoming.map(|claim| {
            let image = incoming_image.expect("carried column image");
            (claim.column_point.as_slice(), gamma, image)
        });
        let (column_rounds, sigma, column_claim, [_, fresh_image, _, incoming_image]) =
            factored_column_sumcheck(
                target,
                &self.pending.field_point,
                &self.pending.bit_point,
                self.pending.combine,
                fresh_image,
                carried,
                &mut channel,
            );
        clock.mark("map column sumcheck");
        let incoming_weight =
            incoming.map_or(F256::ZERO, |p| gamma * eq_point(&p.column_point, &sigma));
        if self.column_weight(&sigma).unwrap() * fresh_image + incoming_weight * incoming_image
            != column_claim
        {
            return Err("compiled map column sumcheck");
        }
        channel.observe_f256(fresh_image);
        channel.observe_f256(incoming_image);
        let delta = channel.sample_f256();
        let row_image = |len| {
            let projected = self.layout.project_columns(compiled, &sigma);
            let mut image = vec![F256::ZERO; len];
            self.layout.write_row_images(&mut image, |family, row| {
                MapLayout::projected_row_image(compiled, &projected, family, row)
            });
            image
        };
        let row_target = fresh_image + delta * incoming_image;
        let (row_rounds, terminals) = if self.row_log() >= 17 {
            let row_image = row_image(
                self.layout
                    .occupied_rows()
                    .next_multiple_of(ROW_WEIGHT_BLOCK),
            );
            clock.mark("map row image");
            let result = self.prove_factored_rows(
                compiled,
                row_image,
                row_target,
                incoming.map(|claim| (claim, delta)),
                &mut channel,
            );
            clock.mark("map factored row sumcheck");
            result
        } else {
            let (row_image, row_weights) = rayon::join(
                || row_image(1 << self.row_log()),
                || {
                    let mut weights = self.row_weights(compiled);
                    if let Some(incoming) = incoming {
                        let split = 11.min(incoming.row_point.len());
                        let low = build_eq_table(&incoming.row_point[..split]);
                        let high = build_scaled_eq_table(&incoming.row_point[split..], delta);
                        weights.par_chunks_exact_mut(low.len()).zip(high).for_each(
                            |(rows, scale)| {
                                for (row, &low) in rows.iter_mut().zip(&low) {
                                    *row += low * scale;
                                }
                            },
                        );
                    }
                    weights
                },
            );
            clock.mark("map row image and weights");
            let (rounds, _, _, terminals) =
                run_phase_one_product(row_target, row_weights, row_image, None, &mut channel);
            clock.mark("map row sumcheck");
            (rounds, terminals)
        };
        Ok(MapFoldProof {
            column_rounds,
            fresh_image,
            incoming_image,
            row_rounds,
            map_evaluation: terminals[1],
        })
    }

    pub fn verify_fold(
        &self,
        incoming: Option<&AccumulatedMapClaim>,
        proof: &MapFoldProof,
    ) -> Result<AccumulatedMapClaim, &'static str> {
        if proof.column_rounds.len() != self.column_log()
            || proof.row_rounds.len() != self.row_log()
            || (incoming.is_none() && proof.incoming_image != F256::ZERO)
        {
            return Err("compiled map fold shape");
        }
        let mut channel = self.fold_channel(incoming)?;
        let gamma = channel.sample_f256();
        let target = self.target() + incoming.map_or(F256::ZERO, |p| gamma * p.value);
        let (column_point, final_column) =
            replay_rounds(target, &proof.column_rounds, &mut channel);
        let incoming_weight = incoming.map_or(F256::ZERO, |p| {
            gamma * eq_point(&p.column_point, &column_point)
        });
        if self.column_weight(&column_point).unwrap() * proof.fresh_image
            + incoming_weight * proof.incoming_image
            != final_column
        {
            return Err("compiled map column sumcheck");
        }
        channel.observe_f256(proof.fresh_image);
        channel.observe_f256(proof.incoming_image);
        let delta = channel.sample_f256();
        let (row_point, final_row) = replay_rounds(
            proof.fresh_image + delta * proof.incoming_image,
            &proof.row_rounds,
            &mut channel,
        );
        let incoming_weight =
            incoming.map_or(F256::ZERO, |p| delta * eq_point(&p.row_point, &row_point));
        if (self.row_weight(&row_point).unwrap() + incoming_weight) * proof.map_evaluation
            != final_row
        {
            return Err("compiled map row sumcheck");
        }
        Ok(AccumulatedMapClaim {
            source_identity: self.pending.identity,
            row_point,
            column_point,
            value: proof.map_evaluation,
        })
    }
}
