//! Arithmetic replay of the fixed compiled-map accumulator.

use super::*;
use crate::acceptance::trace::{
    eq_ind_partial_eval_ext_trace,
    matrix_fold::{compressed_deg2_round_c1, eq_points_c1_trace},
    mul,
    self_verify::lagrange_weights_window_ext_trace,
};
use noid_ivc_core::compiled_state::split::{
    AccumulatedMapClaim, Family, MapFoldProof, MapLayout, Tile,
};
use noid_ivc_core::field_circuit::FsChannelTrace;

pub struct MapCarryTrace {
    pub row_point: Vec<ExtExpr>,
    pub column_point: Vec<ExtExpr>,
    pub value: ExtExpr,
}

impl MapCarryTrace {
    /// Both branches allocate identical witness slots. The parent gate selects
    /// whether those slots are inherited claims or the canonical origin zeros.
    pub fn alloc(
        b: &mut FieldR1csBuilder,
        shape: &VerifierShape,
        incoming: Option<&AccumulatedMapClaim>,
    ) -> Result<Self, Error> {
        let layout = MapLayout::new(&shape.layout);
        let (row, column, value) = match incoming {
            Some(incoming) => (
                incoming.row_point().to_vec(),
                incoming.column_point().to_vec(),
                incoming.value(),
            ),
            None => (
                vec![F256::ZERO; layout.row_log()],
                vec![F256::ZERO; layout.column_log()],
                F256::ZERO,
            ),
        };
        if row.len() != layout.row_log() || column.len() != layout.column_log() {
            return Err(Error::Shape);
        }
        Ok(Self {
            row_point: row.into_iter().map(|value| alloc_ext(b, value)).collect(),
            column_point: column
                .into_iter()
                .map(|value| alloc_ext(b, value))
                .collect(),
            value: alloc_ext(b, value),
        })
    }

    /// Constrain the row point, column point and value to the exact public lane.
    pub fn bind_public_lane(
        &self,
        b: &mut FieldR1csBuilder,
        public: &[LinExpr],
    ) -> Result<(), Error> {
        if public.len() != 2 * (self.row_point.len() + self.column_point.len() + 1) {
            return Err(Error::Shape);
        }
        for (claim, lanes) in self
            .row_point
            .iter()
            .chain(&self.column_point)
            .chain([&self.value])
            .zip(public.chunks_exact(2))
        {
            pin_eq(b, &claim.lo, &lanes[0]);
            pin_eq(b, &claim.hi, &lanes[1]);
        }
        Ok(())
    }
}

pub struct MapFoldProofTrace {
    column_rounds: Vec<[ExtExpr; 2]>,
    fresh_image: ExtExpr,
    incoming_image: ExtExpr,
    row_rounds: Vec<[ExtExpr; 2]>,
    map_evaluation: ExtExpr,
}

impl MapFoldProofTrace {
    pub fn alloc(b: &mut FieldR1csBuilder, native: &MapFoldProof) -> Self {
        Self {
            column_rounds: native
                .column_rounds
                .iter()
                .map(|round| round.map(|v| alloc_ext(b, v)))
                .collect(),
            fresh_image: alloc_ext(b, native.fresh_image),
            incoming_image: alloc_ext(b, native.incoming_image),
            row_rounds: native
                .row_rounds
                .iter()
                .map(|round| round.map(|v| alloc_ext(b, v)))
                .collect(),
            map_evaluation: alloc_ext(b, native.map_evaluation),
        }
    }
}

fn boolean(index: usize, bit: usize) -> ExtExpr {
    if index >> bit & 1 == 0 {
        ExtExpr::zero()
    } else {
        ExtExpr::one()
    }
}

fn selector(b: &mut FieldR1csBuilder, point: &[ExtExpr], index: usize) -> ExtExpr {
    point
        .iter()
        .enumerate()
        .fold(ExtExpr::one(), |value, (i, coordinate)| {
            let factor = if index >> i & 1 == 0 {
                coordinate.add_const(F256::ONE)
            } else {
                coordinate.clone()
            };
            mul_ext(b, &value, &factor)
        })
}

fn local_point(tile: &Tile, point: &[ExtExpr], log: usize) -> Vec<ExtExpr> {
    let mut local = point[..tile.log].to_vec();
    local.extend((tile.log..log).map(|i| boolean(tile.local, i)));
    local
}

fn skipped_weight(
    b: &mut FieldR1csBuilder,
    lags: &[ExtExpr],
    rest: &[ExtExpr],
    point: &[ExtExpr],
) -> ExtExpr {
    let skip = lags.len().ilog2() as usize;
    let high = eq_points_c1_trace(b, rest, &point[skip..]);
    if skip == 0 {
        return high;
    }
    let eq = eq_ind_partial_eval_ext_trace(b, &point[..skip]);
    let low = lags
        .iter()
        .zip(eq)
        .fold(ExtExpr::zero(), |sum, (lag, weight)| {
            sum.add(&mul_ext(b, lag, &weight))
        });
    mul_ext(b, &low, &high)
}

fn row_weight(
    b: &mut FieldR1csBuilder,
    shape: &VerifierShape,
    layout: &MapLayout,
    claim: &MapClaimTrace,
    point: &[ExtExpr],
) -> ExtExpr {
    let lags: Vec<_> = claim
        .claims
        .iter()
        .map(|claim| lagrange_weights_window_ext_trace(b, &claim.z, 0, 64, 0))
        .collect();
    let aux_lags: Vec<_> = claim
        .auxiliary
        .iter()
        .map(|claim| lagrange_weights_window_ext_trace(b, &claim.z_skip, 0, 1 << claim.k_skip, 0))
        .collect();
    let mut result = ExtExpr::zero();
    for tile in layout.tiles() {
        let tile_selector = selector(b, &point[tile.log..], tile.offset >> tile.log);
        let mut weight = ExtExpr::zero();
        let (domain, side) = match tile.family {
            Family::Field(side) => (0, side),
            Family::Bit(side) => (1, side),
            Family::Native(side) => (2, side),
            Family::Original => {
                let local = local_point(tile, point, shape.layout.original_log);
                if tile.local == 0 {
                    let constant = selector(b, &local, 0);
                    weight = mul_ext(b, &claim.constant, &constant);
                }
                for (&wire, scalar) in claim.public_indices.iter().zip(&claim.public_weights) {
                    if wire >> tile.log == tile.local >> tile.log {
                        let selected = selector(b, &local, wire);
                        weight = weight.add(&mul_ext(b, scalar, &selected));
                    }
                }
                for (((view, lags), scalar), geometry) in claim
                    .auxiliary
                    .iter()
                    .zip(&aux_lags)
                    .zip(&claim.auxiliary_weights)
                    .zip(&shape.auxiliary)
                {
                    if !shape.layout.original_map_ranges.is_empty()
                        && geometry.selectors.iter().enumerate().any(|(i, selector)| {
                            let i = i + view.k_skip;
                            i >= tile.log
                                && selector.is_some_and(|bit| bit != (tile.local >> i & 1 == 1))
                        })
                    {
                        continue;
                    }
                    let linear = skipped_weight(b, lags, &view.x_rest, &local);
                    weight = weight.add(&mul_ext(b, scalar, &linear));
                }
                result = result.add(&mul_ext(b, &tile_selector, &weight));
                continue;
            }
        };
        let domain_claim = &claim.claims[domain];
        let rest = if side < 2 {
            &domain_claim.mlv_challenges
        } else {
            &domain_claim.r_rest
        };
        let local = local_point(tile, point, 6 + rest.len());
        let raw = skipped_weight(b, &lags[domain], rest, &local);
        weight = mul_ext(b, &claim.mixes[domain][side], &raw);
        result = result.add(&mul_ext(b, &tile_selector, &weight));
    }
    result
}

fn column_weight(
    b: &mut FieldR1csBuilder,
    layout: &MapLayout,
    claim: &MapClaimTrace,
    point: &[ExtExpr],
) -> ExtExpr {
    let end = layout.column_log() - 1;
    let field_selected = selector(b, &point[layout.field_log()..], 0);
    let field = eq_points_c1_trace(b, &point[..layout.field_log()], &claim.field_point);
    let field = mul_ext(b, &field, &field_selected);
    let bit_selected = selector(b, &point[layout.bit_log()..], 1 << (end - layout.bit_log()));
    let bit = eq_points_c1_trace(b, &point[..layout.bit_log()], &claim.bit_point);
    let bit = mul_ext(b, &bit, &bit_selected);
    field.add(&mul_ext(b, &claim.combine, &bit))
}

fn rounds(
    b: &mut FieldR1csBuilder,
    channel: &mut FsChannelTrace,
    mut target: ExtExpr,
    rounds: &[[ExtExpr; 2]],
) -> (Vec<ExtExpr>, ExtExpr) {
    let mut point = Vec::with_capacity(rounds.len());
    for round in rounds {
        let (next, coordinate) = compressed_deg2_round_c1(b, channel, &target, round);
        target = next;
        point.push(coordinate);
    }
    (point, target)
}

/// The link derives `parent_present` from the authenticated predecessor.
/// The result must enter the recursive public state or the terminal decision.
#[must_use = "carry the resulting fixed map claim into the next state or terminal decision"]
pub fn verify_map_fold(
    b: &mut FieldR1csBuilder,
    shape: &VerifierShape,
    claim: &MapClaimTrace,
    parent_present: &LinExpr,
    incoming: &MapCarryTrace,
    proof: &MapFoldProofTrace,
) -> Result<MapCarryTrace, Error> {
    let layout = MapLayout::new(&shape.layout);
    if claim.source_identity != shape.source_identity
        || proof.column_rounds.len() != layout.column_log()
        || proof.row_rounds.len() != layout.row_log()
        || incoming.row_point.len() != layout.row_log()
        || incoming.column_point.len() != layout.column_log()
    {
        return Err(Error::Shape);
    }
    let parent_boolean = mul(b, parent_present, parent_present);
    pin_eq(b, &parent_boolean, parent_present);
    let absent = parent_present.add_const(F128::ONE);
    for value in incoming
        .row_point
        .iter()
        .chain(&incoming.column_point)
        .chain([&incoming.value, &proof.incoming_image])
    {
        let lo = mul(b, &absent, &value.lo);
        let hi = mul(b, &absent, &value.hi);
        pin_eq(b, &lo, &LinExpr::zero());
        pin_eq(b, &hi, &LinExpr::zero());
    }
    let mut channel = FsChannelTrace::new_c1(b, b"compiled-state-map-fold-v1");
    observe_flat_digest(b, &mut channel, &claim.source_identity_lanes);
    for size in [
        layout.row_log(),
        layout.column_log(),
        claim.public_indices.len(),
        claim.auxiliary.len(),
    ] {
        channel.observe_bytes_const(b, &(size as u64).to_le_bytes());
    }
    for (&wire, value) in claim.public_indices.iter().zip(&claim.public_values) {
        channel.observe_bytes_const(b, &(wire as u64).to_le_bytes());
        channel.observe_f128(b, value);
    }
    for view in &claim.auxiliary {
        channel.observe_bytes_const(b, &(view.k_skip as u64).to_le_bytes());
        channel.observe_f256(b, &view.z_skip);
        channel.observe_f256_slice(b, &view.x_rest);
        channel.observe_f256(b, &view.value);
    }
    channel.observe_f256_slice(b, &claim.values);
    channel.observe_f128(b, parent_present);
    channel.observe_f256_slice(b, &incoming.row_point);
    channel.observe_f256_slice(b, &incoming.column_point);
    channel.observe_f256(b, &incoming.value);
    let gamma = channel.sample_f256(b);
    let gate = ExtExpr::new(parent_present.clone(), LinExpr::zero());
    let gamma = mul_ext(b, &gamma, &gate);
    let target = claim.coefficient.add(&mul_ext(b, &gamma, &incoming.value));
    let (column_point, final_column) = rounds(b, &mut channel, target, &proof.column_rounds);
    let fresh_weight = column_weight(b, &layout, claim, &column_point);
    let incoming_weight = eq_points_c1_trace(b, &incoming.column_point, &column_point);
    let incoming_weight = mul_ext(b, &gamma, &incoming_weight);
    let fresh = mul_ext(b, &fresh_weight, &proof.fresh_image);
    let past = mul_ext(b, &incoming_weight, &proof.incoming_image);
    pin_eq_ext(b, &final_column, &fresh.add(&past));
    channel.observe_f256(b, &proof.fresh_image);
    channel.observe_f256(b, &proof.incoming_image);
    let delta = channel.sample_f256(b);
    let delta = mul_ext(b, &delta, &gate);
    let target = proof
        .fresh_image
        .add(&mul_ext(b, &delta, &proof.incoming_image));
    let (row_point, final_row) = rounds(b, &mut channel, target, &proof.row_rounds);
    let fresh_weight = row_weight(b, shape, &layout, claim, &row_point);
    let incoming_weight = eq_points_c1_trace(b, &incoming.row_point, &row_point);
    let incoming_weight = mul_ext(b, &delta, &incoming_weight);
    let expected = mul_ext(
        b,
        &fresh_weight.add(&incoming_weight),
        &proof.map_evaluation,
    );
    pin_eq_ext(b, &final_row, &expected);
    Ok(MapCarryTrace {
        row_point,
        column_point,
        value: proof.map_evaluation.clone(),
    })
}
