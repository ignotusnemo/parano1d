//! Proof of ordered BLAKE3 compressions bound to the packed State witness.

use super::{GatePolicy, compression_builder_with_policy, policy};
use crate::{
    challenger::{Challenger, FsLaneChallenger},
    field::{F128, F256},
    field_circuit::flat_const,
    field_r1cs::{FieldR1cs, FieldRowCircuit},
    lincheck::c1::{self, C1LincheckProof, C1QuirkyPoint},
    pcs::{
        self, C1QuirkyDirectClaim, Commitment, LOG_PACKING, PcsParams, PcsProfile,
        typed_c1::{self, Claim, Kind},
    },
    proof::bind_statement_field_parts_c1,
    zerocheck::{
        K_SKIP,
        field_c1::{self, C1ZerocheckClaim, C1ZerocheckProof, build_eq_table, lagrange_weights},
    },
};
use rayon::prelude::*;

pub const DOMAIN: &[u8] = b"bit-sliced-boolean-coprocessor-c1-research-v1";
pub const SHARED_STATE_DOMAIN: &[u8] = b"noidh/blake3-compression-shared-state/v2";
pub const ALIGNED_IO: &[u8] = b"binary-compression-aligned-io-v1";
pub const TABLE_BINDING: &[u8] = b"committed-compression-io-table-v1";
pub const TABLE_OPENINGS: &[u8] = b"compression-source-table-openings-v1";
pub const STATE_VIEWS: &[u8] = b"compiled-parent-compression-views-v1";
pub const IO_WORDS: usize = 9;
pub const INPUT_WORDS: usize = 7;
pub const WORD_BITS: usize = 1 << LOG_PACKING;
// Empty suffix under the shared field-source domain used by the original prover.
pub const EMPTY_TAIL_DIGEST: [u8; 32] = [
    0xda, 0x73, 0xe6, 0x99, 0xf9, 0x12, 0xbd, 0x26, 0x94, 0x2d, 0xc2, 0x14, 0xce, 0x57, 0x52, 0x7b,
    0x00, 0x7b, 0x82, 0x78, 0x18, 0xc3, 0x42, 0x34, 0xc7, 0xd5, 0xae, 0xff, 0x7a, 0xfc, 0xb8, 0x9f,
];

pub fn aligned_ranges(output: usize) -> [(usize, usize); 5] {
    [
        (WORD_BITS, 1),
        (2 * WORD_BITS, 2),
        (4 * WORD_BITS, 4),
        (output, 1),
        (output + WORD_BITS, 1),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryPathSidecarProof {
    pub zerocheck: C1ZerocheckProof,
    pub lincheck: C1LincheckProof,
    pub opening: typed_c1::Opening,
    pub io_values: Vec<F256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressionAlgebraProof {
    pub zerocheck: C1ZerocheckProof,
    pub lincheck: C1LincheckProof,
    pub io_values: Vec<F256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedCompressionProof {
    pub algebra: CompressionAlgebraProof,
    pub evaluations: Vec<F256>,
}

type SharedView = (Claim, Vec<(Claim, F256)>);

#[derive(Debug)]
pub enum Error {
    Shape,
    Zerocheck,
    Lincheck,
    Opening(typed_c1::Error),
}

/// One fixed compression circuit with a bank-derived batch size.
pub struct Circuit {
    matrix: FieldR1cs,
    batch_log: usize,
    output: usize,
}

/// Prover data for a table whose State commitment is still being prepared.
pub struct PreparedCompression<'a> {
    circuit: &'a Circuit,
    rows: &'a [[u128; IO_WORDS]],
    witness: Vec<F128>,
    commitment: Commitment,
    data: pcs::ProverData,
}

impl PreparedCompression<'_> {
    pub fn prove(self, state: &Commitment) -> Result<(Commitment, BinaryPathSidecarProof), Error> {
        self.circuit.prove_committed(self, state)
    }
}

impl Circuit {
    pub fn new(batch_log: usize) -> Result<Self, Error> {
        Self::with_gate_policy(batch_log, policy())
    }

    pub fn with_gate_policy(batch_log: usize, policy: GatePolicy) -> Result<Self, Error> {
        if !(LOG_PACKING..=16).contains(&batch_log) {
            return Err(Error::Shape);
        }
        let (builder, output) = compression_builder_with_policy(policy);
        let (mut matrix, _) = builder.build();
        matrix.m += batch_log;
        Ok(Self {
            matrix,
            batch_log,
            output,
        })
    }

    pub fn matrix(&self) -> &FieldR1cs {
        &self.matrix
    }

    pub fn output(&self) -> usize {
        self.output
    }

    pub fn batch_log(&self) -> usize {
        self.batch_log
    }

    pub fn params(&self) -> PcsParams {
        PcsParams {
            m: self.matrix.m,
            log_inv_rate: 2,
            log_batch_size: 5,
            profile: PcsProfile::FixedCapacity,
        }
    }

    /// The caller commits State first, with this ordered table in its prefix.
    pub fn prove(
        &self,
        rows: &[[u128; IO_WORDS]],
        state: &Commitment,
    ) -> Result<(Commitment, BinaryPathSidecarProof), Error> {
        self.prepare(rows)?.prove(state)
    }

    pub fn prepare<'a>(
        &'a self,
        rows: &'a [[u128; IO_WORDS]],
    ) -> Result<PreparedCompression<'a>, Error> {
        if rows.len() != 1 << self.batch_log {
            return Err(Error::Shape);
        }
        let witness = self.pack(rows);
        let (commitment, data) = pcs::commit(&witness, &self.params());
        Ok(PreparedCompression {
            circuit: self,
            rows,
            witness,
            commitment,
            data,
        })
    }

    fn prove_committed(
        &self,
        prepared: PreparedCompression<'_>,
        state: &Commitment,
    ) -> Result<(Commitment, BinaryPathSidecarProof), Error> {
        let PreparedCompression {
            rows,
            witness,
            commitment: root,
            data,
            ..
        } = prepared;
        let mut channel = self.channel(&root, state)?;
        let row_point = channel.sample_f256_vec(self.batch_log);
        let (proof, claims) = self.prove_algebra(rows, &witness, row_point, &mut channel);
        let opening = typed_c1::open(&witness, &data, &root, &claims, &mut channel)
            .map_err(Error::Opening)?;
        Ok((
            root,
            BinaryPathSidecarProof {
                zerocheck: proof.zerocheck,
                lincheck: proof.lincheck,
                opening,
                io_values: proof.io_values,
            },
        ))
    }

    fn prove_algebra(
        &self,
        rows: &[[u128; IO_WORDS]],
        witness: &[F128],
        row_point: Vec<F256>,
        channel: &mut FsLaneChallenger,
    ) -> (CompressionAlgebraProof, Vec<Claim>) {
        let matrix = &self.matrix;
        let row_weights = build_eq_table(&row_point);
        let io_values: Vec<_> = (0..IO_WORDS)
            .map(|column| {
                rows.iter()
                    .zip(&row_weights)
                    .fold(F256::ZERO, |sum, (row, &weight)| {
                        sum + weight.scale_base(flat_const(row[column]))
                    })
            })
            .collect();
        let io = self.aligned_claims(row_point, &io_values, channel);
        let (a, b) = rayon::join(|| self.apply(witness, true), || self.apply(witness, false));
        let (zerocheck, zc) = field_c1::bitpack::prove_owned(a, b, witness, matrix.m, channel);
        let low = lagrange_weights(K_SKIP, zc.z, 0);
        let rest = build_eq_table(&zc.mlv_challenges[..self.batch_log - K_SKIP]);
        let weights: Vec<_> = rest
            .iter()
            .flat_map(|&high| low.iter().map(move |&low| high * low))
            .collect();
        let folded = fold(witness, 1 << matrix.k_log, &weights);
        let lanes: Vec<_> = folded
            .iter()
            .map(|v| v.lo)
            .chain(folded.iter().map(|v| v.hi))
            .collect();
        let (point, scale) = self.lin_point(&zc);
        let circuit = FieldRowCircuit::new(&matrix.a_0, &matrix.b_0, None);
        let (lincheck, lc) = c1::prove_field(
            &lanes,
            matrix.k_log + 1,
            matrix.k_log,
            0,
            matrix.useful_rows,
            &circuit,
            &point,
            channel,
        );
        let mut claims = self.final_claims(zc, lc, scale);
        claims.extend(io);
        (
            CompressionAlgebraProof {
                zerocheck,
                lincheck,
                io_values,
            },
            claims,
        )
    }

    /// Check the full compression proof. State must also open the table view.
    pub fn verify(
        &self,
        root: &Commitment,
        state: &Commitment,
        proof: &BinaryPathSidecarProof,
    ) -> Result<[F128; 4], Error> {
        let mut channel = self.channel(root, state)?;
        let row_point = channel.sample_f256_vec(self.batch_log);
        let claims = self.verify_algebra(
            &proof.zerocheck,
            &proof.lincheck,
            &proof.io_values,
            row_point,
            &mut channel,
        )?;
        typed_c1::verify(root, &claims, &proof.opening, &mut channel).map_err(Error::Opening)?;
        Ok(channel.post_state())
    }

    fn verify_algebra(
        &self,
        zerocheck: &C1ZerocheckProof,
        lincheck: &C1LincheckProof,
        io_values: &[F256],
        row_point: Vec<F256>,
        channel: &mut FsLaneChallenger,
    ) -> Result<Vec<Claim>, Error> {
        if io_values.len() != IO_WORDS {
            return Err(Error::Shape);
        }
        let matrix = &self.matrix;
        let io = self.aligned_claims(row_point, io_values, channel);
        let zc = field_c1::verify(matrix.m, zerocheck, channel).map_err(|_| Error::Zerocheck)?;
        let (point, scale) = self.lin_point(&zc);
        let circuit = FieldRowCircuit::new(&matrix.a_0, &matrix.b_0, None);
        let lc = c1::verify(
            matrix.k_log + 1,
            matrix.k_log,
            0,
            &circuit,
            &point,
            zc.a_eval * scale.inv(),
            zc.b_eval * scale.inv(),
            lincheck,
            channel,
        )
        .map_err(|_| Error::Lincheck)?;
        let mut claims = self.final_claims(zc, lc, scale);
        claims.extend(io);
        Ok(claims)
    }

    /// Pack the fixed compression trace for placement in a shared PCS source.
    pub fn research_pack_for_shared_state(
        &self,
        rows: &[[u128; IO_WORDS]],
    ) -> Result<Vec<F128>, Error> {
        if rows.len() != 1 << self.batch_log {
            return Err(Error::Shape);
        }
        Ok(self.pack(rows))
    }

    pub fn research_shared_gate_cells(&self) -> usize {
        self.matrix.useful_rows << (self.batch_log - LOG_PACKING)
    }

    pub fn research_shared_view_count(&self) -> usize {
        let gates = self.research_shared_gate_cells();
        let mut pieces = Vec::new();
        let mut start = 0;
        while start < gates {
            let end = start + (1 << (gates - start).ilog2());
            pieces.push(start..end);
            start = end;
        }
        let io = self
            .research_shared_io_supports()
            .iter()
            .map(|range| {
                pieces
                    .iter()
                    .filter(|piece| piece.start < range.end && range.start < piece.end)
                    .count()
            })
            .sum::<usize>();
        2 * pieces.len() + io + IO_WORDS.count_ones() as usize
    }

    pub fn research_shared_io_supports(&self) -> [std::ops::Range<usize>; 6] {
        let stride = 1 << (self.batch_log - LOG_PACKING);
        let [a, b, c, d, e] = aligned_ranges(self.output)
            .map(|(row, words)| row * stride..(row + words * WORD_BITS) * stride);
        [a, b, c, d, e, 0..stride]
    }

    /// Put occupied gate cells in aligned chunks at the end of the State source.
    pub fn research_place_shared_gates(
        &self,
        source: &mut [F128],
        witness: &[F128],
        occupied_end: usize,
    ) -> Result<(), Error> {
        let gates = self.research_shared_gate_cells();
        if !source.len().is_power_of_two()
            || witness.len() != 1 << (self.matrix.m - LOG_PACKING)
            || gates > source.len().saturating_sub(occupied_end)
        {
            return Err(Error::Shape);
        }
        let mut left = 0;
        let mut right = source.len();
        while left < gates {
            let size = 1 << (gates - left).ilog2();
            source[right - size..right].copy_from_slice(&witness[left..left + size]);
            left += size;
            right -= size;
        }
        Ok(())
    }

    /// Produce the algebraic proof and the openings the shared PCS must prove.
    pub fn research_prove_shared_algebra(
        &self,
        root: &Commitment,
        source: &[F128],
        rows: &[[u128; IO_WORDS]],
        witness: &[F128],
        table_start: usize,
    ) -> Result<(SharedCompressionProof, Vec<Claim>, F256), Error> {
        let (mut channel, bound) = self.shared_channel(root, table_start)?;
        if source.len() != bound
            || rows.len() != 1 << self.batch_log
            || witness.len() != 1 << (self.matrix.m - LOG_PACKING)
        {
            return Err(Error::Shape);
        }
        let row = channel.sample_f256_vec(self.batch_log);
        let (algebra, claims) = self.prove_algebra(rows, witness, row.clone(), &mut channel);
        let views = self.shared_views(
            claims,
            &row,
            &algebra.io_values,
            bound,
            table_start,
            &mut channel,
        )?;
        let mut evaluations = Vec::with_capacity(self.research_shared_view_count());
        for (claim, chunks) in &views {
            if let [(_, F256::ONE)] = chunks.as_slice() {
                // A sole tile with unit weight has the algebra claim's value.
                // Opening the tile in the shared PCS checks that value against source.
                evaluations.push(claim.evaluation.value);
            } else {
                for (chunk, _) in chunks {
                    evaluations.push(typed_c1::evaluate(source, chunk).map_err(Error::Opening)?);
                }
            }
        }
        let claims = bind_shared_views(views, &evaluations)?;
        channel.observe_f256_slice(&evaluations);
        let binding = channel.sample_f256();
        Ok((
            SharedCompressionProof {
                algebra,
                evaluations,
            },
            claims,
            binding,
        ))
    }

    /// Derive the openings that must all verify under the same commitment.
    pub fn research_verify_shared_algebra(
        &self,
        root: &Commitment,
        proof: &SharedCompressionProof,
        table_start: usize,
    ) -> Result<(Vec<Claim>, F256), Error> {
        let (mut channel, bound) = self.shared_channel(root, table_start)?;
        let row = channel.sample_f256_vec(self.batch_log);
        let claims = self.verify_algebra(
            &proof.algebra.zerocheck,
            &proof.algebra.lincheck,
            &proof.algebra.io_values,
            row.clone(),
            &mut channel,
        )?;
        let views = self.shared_views(
            claims,
            &row,
            &proof.algebra.io_values,
            bound,
            table_start,
            &mut channel,
        )?;
        let claims = bind_shared_views(views, &proof.evaluations)?;
        channel.observe_f256_slice(&proof.evaluations);
        Ok((claims, channel.sample_f256()))
    }

    fn shared_channel(
        &self,
        root: &Commitment,
        table_start: usize,
    ) -> Result<(FsLaneChallenger, usize), Error> {
        let log = root.params.m.checked_sub(LOG_PACKING).ok_or(Error::Shape)?;
        let bound = 1usize
            .checked_shl(log.try_into().map_err(|_| Error::Shape)?)
            .ok_or(Error::Shape)?;
        let gate_start = bound
            .checked_sub(self.research_shared_gate_cells())
            .ok_or(Error::Shape)?;
        let table_span = IO_WORDS.next_power_of_two() << self.batch_log;
        let table_end = table_start
            .checked_add(IO_WORDS << self.batch_log)
            .ok_or(Error::Shape)?;
        if table_start % table_span != 0 || table_end > gate_start {
            return Err(Error::Shape);
        }
        let mut channel = FsLaneChallenger::new_c1(SHARED_STATE_DOMAIN);
        bind_statement_field_parts_c1(&mut channel, &self.matrix.statement_digest(), root);
        channel.observe_bytes(&(gate_start as u64).to_le_bytes());
        channel.observe_bytes(&(table_start as u64).to_le_bytes());
        channel.observe_bytes(&(self.output as u64).to_le_bytes());
        Ok((channel, bound))
    }

    fn shared_views(
        &self,
        claims: Vec<Claim>,
        row: &[F256],
        io_values: &[F256],
        bound: usize,
        table_start: usize,
        channel: &mut FsLaneChallenger,
    ) -> Result<Vec<SharedView>, Error> {
        let gates = self.research_shared_gate_cells();
        if claims.len() != aligned_ranges(self.output).len() + 3 {
            return Err(Error::Shape);
        }
        let ranges = [None, None]
            .into_iter()
            .chain(self.research_shared_io_supports().map(Some));
        let mut views = claims
            .into_iter()
            .zip(ranges)
            .map(|(claim, support)| {
                let mut chunks = typed_c1::prefix_layout(&claim, gates).map_err(Error::Opening)?;
                if let Some(support) = support {
                    let touches = |chunk: &Claim| {
                        chunk.start < support.end
                            && support.start < chunk.start + (1 << chunk.packed_log)
                    };
                    if chunks
                        .iter()
                        .any(|(chunk, weight)| !touches(chunk) && !weight.is_zero())
                    {
                        return Err(Error::Shape);
                    }
                    chunks.retain(|(chunk, _)| touches(chunk));
                }
                for (chunk, _) in &mut chunks {
                    chunk.start = bound - chunk.start - (1 << chunk.packed_log);
                }
                Ok((claim, chunks))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        channel.observe_bytes(TABLE_OPENINGS);
        let point = channel.sample_f256_vec(IO_WORDS.next_power_of_two().ilog2() as usize);
        let (mut table, occupied) =
            typed_c1::raw_table_view(row, &point, io_values).map_err(Error::Opening)?;
        table.start = table_start;
        let chunks = typed_c1::prefix_layout(&table, occupied).map_err(Error::Opening)?;
        views.push((table, chunks));
        Ok(views)
    }

    pub fn state_table_view(
        &self,
        root: &Commitment,
        state: &Commitment,
        io_values: &[F256],
    ) -> Result<(Claim, usize), Error> {
        if io_values.len() != IO_WORDS {
            return Err(Error::Shape);
        }
        let mut channel = self.channel(root, state)?;
        let row = channel.sample_f256_vec(self.batch_log);
        channel.observe_f256_slice(io_values);
        channel.observe_bytes(TABLE_OPENINGS);
        let column = channel.sample_f256_vec(IO_WORDS.next_power_of_two().ilog2() as usize);
        typed_c1::raw_table_view(&row, &column, io_values).map_err(Error::Opening)
    }

    fn channel(&self, root: &Commitment, state: &Commitment) -> Result<FsLaneChallenger, Error> {
        let params = self.params();
        if root.params.m != params.m
            || root.params.log_inv_rate != params.log_inv_rate
            || root.params.log_batch_size != params.log_batch_size
            || root.params.profile != params.profile
        {
            return Err(Error::Shape);
        }
        let mut channel = FsLaneChallenger::new_c1(DOMAIN);
        bind_statement_field_parts_c1(&mut channel, &self.matrix.statement_digest(), root);
        channel.observe_bytes(b"batch-low-gate-high");
        channel.observe_bytes(b"random-boolean-projection");
        channel.observe_bytes(&(self.output as u64).to_le_bytes());
        channel.observe_bytes(TABLE_BINDING);
        channel.observe_bytes(&bincode::serialize(state).map_err(|_| Error::Shape)?);
        channel.observe_bytes(b"zero-padded-bit-source");
        channel.observe_bytes(&EMPTY_TAIL_DIGEST);
        Ok(channel)
    }

    fn bit_claim(&self, k_skip: usize, z_skip: F256, x_rest: Vec<F256>, value: F256) -> Claim {
        Claim {
            start: 0,
            packed_log: self.matrix.m - LOG_PACKING,
            kind: Kind::Bits,
            evaluation: C1QuirkyDirectClaim {
                k_skip,
                z_skip,
                x_rest,
                value,
            },
        }
    }

    fn aligned_claims(
        &self,
        row: Vec<F256>,
        io: &[F256],
        channel: &mut FsLaneChallenger,
    ) -> Vec<Claim> {
        channel.observe_f256_slice(io);
        channel.observe_label(ALIGNED_IO);
        let selector = channel.sample_f256_vec(2);
        let (packing, scale) = typed_c1::raw_bit_embedding();
        let mut claims = Vec::with_capacity(6);
        let mut first = 0;
        for (offset, words) in aligned_ranges(self.output) {
            let varying = words.ilog2() as usize;
            let point = row
                .iter()
                .copied()
                .chain(packing)
                .chain(selector[..varying].iter().copied())
                .chain((LOG_PACKING + varying..self.matrix.k_log).map(|i| {
                    if offset >> i & 1 == 0 {
                        F256::ZERO
                    } else {
                        F256::ONE
                    }
                }))
                .collect();
            let value = build_eq_table(&selector[..varying])
                .into_iter()
                .zip(&io[first..first + words])
                .fold(F256::ZERO, |sum, (weight, &value)| sum + value * weight);
            first += words;
            claims.push(self.bit_claim(0, F256::ZERO, point, value.scale_base(scale.inv())));
        }
        let mut constant_point = row;
        constant_point.resize(self.matrix.m, F256::ZERO);
        claims.push(self.bit_claim(0, F256::ZERO, constant_point, F256::ONE));
        claims
    }

    fn lin_point(&self, zc: &C1ZerocheckClaim) -> (C1QuirkyPoint, F256) {
        let u = F256::new(F128::ZERO, F128::ONE);
        let scale = F256::ONE + u;
        (
            C1QuirkyPoint {
                z_skip: F256::ZERO,
                x_inner_rest: zc.mlv_challenges[self.batch_log - K_SKIP..].to_vec(),
                x_outer: vec![u * scale.inv()],
            },
            scale,
        )
    }

    fn final_claims(
        &self,
        zc: C1ZerocheckClaim,
        lc: c1::C1LincheckClaim,
        scale: F256,
    ) -> Vec<Claim> {
        let mut linear = zc.mlv_challenges[..self.batch_log - K_SKIP].to_vec();
        linear.extend(lc.r_inner_rest);
        vec![
            self.bit_claim(K_SKIP, zc.z, linear, scale * lc.w),
            self.bit_claim(K_SKIP, zc.z, zc.r_rest, zc.c_eval),
        ]
    }

    fn pack(&self, rows: &[[u128; IO_WORDS]]) -> Vec<F128> {
        let width = 1 << self.matrix.k_log;
        let words: Vec<Vec<F128>> = rows
            .par_chunks_exact(WORD_BITS)
            .map(|rows| {
                let mut witness = vec![F128::ZERO; width];
                witness[0] = F128::new(u64::MAX, u64::MAX);
                for bit in 0..INPUT_WORDS * WORD_BITS {
                    let value = rows.iter().enumerate().fold(0u128, |lanes, (i, row)| {
                        lanes | ((row[bit / WORD_BITS] >> (bit % WORD_BITS) & 1) << i)
                    });
                    witness[WORD_BITS + bit] = F128::new(value as u64, (value >> 64) as u64);
                }
                for row in (1 + INPUT_WORDS) * WORD_BITS..self.matrix.useful_rows {
                    let eval = |matrix: &crate::field_r1cs::SparseFieldMatrix| {
                        matrix.row(row).fold(F128::ZERO, |sum, (col, coefficient)| {
                            debug_assert_eq!(coefficient, F128::ONE);
                            sum + witness[col as usize]
                        })
                    };
                    let a = eval(&self.matrix.a_0);
                    let b = eval(&self.matrix.b_0);
                    witness[row] = F128::new(a.lo & b.lo, a.hi & b.hi);
                }
                witness
            })
            .collect();
        let stride = words.len();
        let mut packed = vec![F128::ZERO; width * stride];
        packed
            .par_chunks_mut(stride)
            .enumerate()
            .for_each(|(row, chunk)| {
                for (lane, packed) in chunk.iter_mut().enumerate() {
                    *packed = words[lane][row];
                }
            });
        packed
    }

    fn apply(&self, source: &[F128], use_a: bool) -> Vec<F128> {
        let stride = 1 << (self.batch_log - LOG_PACKING);
        let matrix = if use_a {
            &self.matrix.a_0
        } else {
            &self.matrix.b_0
        };
        let mut result = vec![F128::ZERO; source.len()];
        result
            .par_chunks_mut(stride)
            .enumerate()
            .for_each(|(row, output)| {
                for (col, coefficient) in matrix.row(row) {
                    debug_assert_eq!(coefficient, F128::ONE);
                    let start = col as usize * stride;
                    for (value, &term) in output.iter_mut().zip(&source[start..start + stride]) {
                        *value += term;
                    }
                }
            });
        result
    }
}

fn bind_shared_views(views: Vec<SharedView>, evaluations: &[F256]) -> Result<Vec<Claim>, Error> {
    let mut remaining = evaluations;
    let mut claims = Vec::with_capacity(evaluations.len());
    for (template, chunks) in views {
        let (values, rest) = remaining
            .split_at_checked(chunks.len())
            .ok_or(Error::Shape)?;
        remaining = rest;
        let mut sum = F256::ZERO;
        for ((mut claim, weight), &value) in chunks.into_iter().zip(values) {
            sum += weight * value;
            claim.evaluation.value = value;
            claims.push(claim);
        }
        if sum != template.evaluation.value {
            return Err(Error::Opening(typed_c1::Error::Claim));
        }
    }
    if !remaining.is_empty() {
        return Err(Error::Shape);
    }
    Ok(claims)
}

fn fold(source: &[F128], width: usize, weights: &[F256]) -> Vec<F256> {
    let stride = source.len() / width;
    let tables: Vec<[F256; 16]> = weights
        .par_chunks_exact(4)
        .map(|weights| {
            let mut table = [F256::ZERO; 16];
            for i in 0..4 {
                table[1 << i] = weights[i];
            }
            for i in 1usize..16 {
                let low = i & i.wrapping_neg();
                table[i] = table[i ^ low] + table[low];
            }
            table
        })
        .collect();
    source
        .par_chunks_exact(stride)
        .map(|row| {
            row.iter()
                .enumerate()
                .fold(F256::ZERO, |mut sum, (index, value)| {
                    let word = value.lo as u128 | ((value.hi as u128) << 64);
                    for nibble in 0..32 {
                        let key = (word >> (4 * nibble) & 15) as usize;
                        sum += tables[index * 32 + nibble][key];
                    }
                    sum
                })
        })
        .collect()
}
