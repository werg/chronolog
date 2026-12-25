//! Memory-efficient, single-threaded SP1 Hypercube v6.10.0 preprocessed trace commitment:
//! - Generates the 3 core preprocessed tables in exact BTreeMap alphabetical order:
//!   `"Byte"` (2^16 x 7), `"Program"` (`next_multiple_of_32(len)` x 16), `"Range"` (2^17 x 2)
//! - Streams them directly in column-major order into `W` stacked columns of height `2^21`
//! - Evaluates the bit-reversed size-`2^23` RS codeword (`CORE_LOG_BLOWUP = 2`) in 64 contiguous
//!   L2-cache-friendly chunks of `2^17` rows using in-place radix-2 DIF FFT
//! - Computes the exact Poseidon2-16 binary Merkle root via a 24-slot streaming stack (768 bytes)
//! - Applies the exact TCS (`log_height`, `total_width`) and Jagged (`row_counts`, `column_counts`)
//!   compressions matching `JaggedProver::commit_multilinears`.

use core::iter::once;
use slop_algebra::{AbstractField, TwoAdicField};
use slop_challenger::IopCtx;
use slop_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use sp1_primitives::{SP1Field, SP1GlobalContext};

use crate::elf_parse::ParsedProgram;

pub const CORE_LOG_STACKING_HEIGHT: usize = 21;
pub const CORE_MAX_LOG_ROW_COUNT: usize = 22;
pub const CORE_LOG_BLOWUP: usize = 2;

const STACK_H: usize = 1 << CORE_LOG_STACKING_HEIGHT; // 2_097_152
const MAX_ROWS: usize = 1 << CORE_MAX_LOG_ROW_COUNT; // 4_194_304
const CODEWORD_LOG_H: usize = CORE_LOG_STACKING_HEIGHT + CORE_LOG_BLOWUP; // 23

// Chunked bit-reversed NTT parameters: 64 contiguous chunks of 2^17 rows (512 KiB/col).
const LOG_NUM_CHUNKS: usize = 6;
const NUM_CHUNKS: usize = 1 << LOG_NUM_CHUNKS; // 64
const LOG_CHUNK_ROWS: usize = CODEWORD_LOG_H - LOG_NUM_CHUNKS; // 17
const CHUNK_ROWS: usize = 1 << LOG_CHUNK_ROWS; // 131_072
const FOLD_TERMS: usize = STACK_H / CHUNK_ROWS; // 16

const BYTE_ROWS: usize = 1 << 16;
const BYTE_COLS: usize = 7;
const PROG_COLS: usize = 16;
const RANGE_ROWS: usize = 1 << 17;
const RANGE_COLS: usize = 2;

/// Sequential writer that appends field elements directly into `W` stacked columns of height `STACK_H`.
struct StackedColumnWriter {
    cols: Vec<Vec<SP1Field>>,
    col_idx: usize,
    row_idx: usize,
}

impl StackedColumnWriter {
    fn new(num_cols: usize) -> Self {
        let mut cols = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            cols.push(vec![SP1Field::zero(); STACK_H]);
        }
        Self { cols, col_idx: 0, row_idx: 0 }
    }

    #[inline(always)]
    fn push(&mut self, val: SP1Field) {
        self.cols[self.col_idx][self.row_idx] = val;
        self.row_idx += 1;
        if self.row_idx == STACK_H {
            self.row_idx = 0;
            self.col_idx += 1;
        }
    }
}

/// Write ByteChip's 7 preprocessed columns in column-major order (`b, c, and, or, xor, ltu, msb`).
fn write_byte_chip_column_major(w: &mut StackedColumnWriter) {
    // Col 0: b (0..=255 repeated 256 times each)
    for b in 0..=255u8 {
        let fb = SP1Field::from_canonical_u8(b);
        for _ in 0..=255u8 {
            w.push(fb);
        }
    }
    // Col 1: c (0..=255 cycling 256 times)
    for _ in 0..=255u8 {
        for c in 0..=255u8 {
            w.push(SP1Field::from_canonical_u8(c));
        }
    }
    // Col 2: b & c
    for b in 0..=255u8 {
        for c in 0..=255u8 {
            w.push(SP1Field::from_canonical_u8(b & c));
        }
    }
    // Col 3: b | c
    for b in 0..=255u8 {
        for c in 0..=255u8 {
            w.push(SP1Field::from_canonical_u8(b | c));
        }
    }
    // Col 4: b ^ c
    for b in 0..=255u8 {
        for c in 0..=255u8 {
            w.push(SP1Field::from_canonical_u8(b ^ c));
        }
    }
    // Col 5: ltu (b < c)
    for b in 0..=255u8 {
        for c in 0..=255u8 {
            w.push(SP1Field::from_bool(b < c));
        }
    }
    // Col 6: msb ((b & 0x80) != 0)
    for b in 0..=255u8 {
        let fmsb = SP1Field::from_bool((b & 0x80) != 0);
        for _ in 0..=255u8 {
            w.push(fmsb);
        }
    }
}

/// Write ProgramChip's 16 preprocessed columns in column-major order:
/// `pc[0..3], opcode, op_a, op_b[0..4], op_c[0..4], op_a_0, imm_b, imm_c`.
fn write_program_chip_column_major(
    w: &mut StackedColumnWriter,
    program: &ParsedProgram,
    prog_rows: usize,
) {
    let nb_rows = program.instructions.len();
    let instr_at = |idx: usize| -> usize { if idx < nb_rows { idx } else { 0 } };

    // Col 0..3: pc limbs (u16)
    for limb_shift in [0u32, 16, 32] {
        for idx in 0..prog_rows {
            let i = instr_at(idx);
            let pc = program.pc_base + (i as u64) * 4;
            w.push(SP1Field::from_canonical_u16(((pc >> limb_shift) & 0xFFFF) as u16));
        }
    }
    // Col 3: opcode
    for idx in 0..prog_rows {
        let instr = program.instructions[instr_at(idx)];
        w.push(SP1Field::from_canonical_u32(instr.opcode as u32));
    }
    // Col 4: op_a
    for idx in 0..prog_rows {
        let instr = program.instructions[instr_at(idx)];
        w.push(SP1Field::from_canonical_u8(instr.op_a));
    }
    // Col 5..9: op_b (4 u16 limbs)
    for limb_shift in [0u32, 16, 32, 48] {
        for idx in 0..prog_rows {
            let instr = program.instructions[instr_at(idx)];
            w.push(SP1Field::from_canonical_u16(((instr.op_b >> limb_shift) & 0xFFFF) as u16));
        }
    }
    // Col 9..13: op_c (4 u16 limbs)
    for limb_shift in [0u32, 16, 32, 48] {
        for idx in 0..prog_rows {
            let instr = program.instructions[instr_at(idx)];
            w.push(SP1Field::from_canonical_u16(((instr.op_c >> limb_shift) & 0xFFFF) as u16));
        }
    }
    // Col 13: op_a_0 (op_a == Register::X0 == 0)
    for idx in 0..prog_rows {
        let instr = program.instructions[instr_at(idx)];
        w.push(SP1Field::from_bool(instr.op_a == 0));
    }
    // Col 14: imm_b
    for idx in 0..prog_rows {
        let instr = program.instructions[instr_at(idx)];
        w.push(SP1Field::from_bool(instr.imm_b));
    }
    // Col 15: imm_c
    for idx in 0..prog_rows {
        let instr = program.instructions[instr_at(idx)];
        w.push(SP1Field::from_bool(instr.imm_c));
    }
}

/// Write RangeChip's 2 preprocessed columns in column-major order (`a`, `bits`).
fn write_range_chip_column_major(w: &mut StackedColumnWriter) {
    // Col 0: a
    w.push(SP1Field::zero()); // row 0
    for bits in 0..=16usize {
        for a in 0..(1usize << bits) {
            w.push(SP1Field::from_canonical_usize(a));
        }
    }
    // Col 1: bits
    w.push(SP1Field::zero()); // row 0
    for bits in 0..=16usize {
        let fbits = SP1Field::from_canonical_usize(bits);
        for _ in 0..(1usize << bits) {
            w.push(fbits);
        }
    }
}

/// Reverse the bottom `bits` bits of `x`.
#[inline]
pub(crate) fn reverse_bits(x: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

/// Precomputed per-stage twiddle table for in-place radix-2 DIF FFT of size `1 << log_n`.
pub(crate) struct DifFftPlan {
    log_n: usize,
    /// `stage_twiddles[s]` has length `1 << (log_n - 1 - s)` holding `w_stage^j` for stage `s`.
    stage_twiddles: Vec<Vec<SP1Field>>,
}

impl DifFftPlan {
    pub(crate) fn new(log_n: usize) -> Self {
        let n = 1usize << log_n;
        let g = SP1Field::two_adic_generator(log_n);
        let mut stage_twiddles = Vec::with_capacity(log_n);
        for stage in 0..log_n {
            let half = n >> (stage + 1);
            let w_step = g.exp_u64(1u64 << stage);
            let mut tw = Vec::with_capacity(half);
            let mut cur = SP1Field::one();
            for _ in 0..half {
                tw.push(cur);
                cur *= w_step;
            }
            stage_twiddles.push(tw);
        }
        Self { log_n, stage_twiddles }
    }

    /// In-place radix-2 Decimation-In-Frequency FFT:
    /// given natural-order input `a[0..N]`, overwrites `a` with `Y[bitrev_log_n(i)]`.
    pub(crate) fn fft_bitrev_output(&self, a: &mut [SP1Field]) {
        let n = 1usize << self.log_n;
        debug_assert_eq!(a.len(), n);
        for (stage, twiddles) in self.stage_twiddles.iter().enumerate() {
            let len = n >> stage;
            let half = len >> 1;
            let mut base = 0;
            while base < n {
                let (lo, hi) = a[base..base + len].split_at_mut(half);
                for j in 0..half {
                    let u = lo[j];
                    let v = hi[j];
                    lo[j] = u + v;
                    hi[j] = (u - v) * twiddles[j];
                }
                base += len;
            }
        }
    }
}

/// Streaming binary Merkle tree for a power-of-two number of leaves (O(log N) memory).
pub(crate) struct StreamingMerkleTree {
    stack: [[SP1Field; 8]; 24],
    count: usize,
}

impl StreamingMerkleTree {
    pub(crate) fn new() -> Self {
        Self { stack: [[SP1Field::zero(); 8]; 24], count: 0 }
    }

    #[inline]
    pub(crate) fn push<C>(&mut self, mut node: [SP1Field; 8], compressor: &C)
    where
        C: PseudoCompressionFunction<[SP1Field; 8], 2>,
    {
        let mut h = 0usize;
        let mut c = self.count;
        while (c & 1) == 1 {
            node = compressor.compress([self.stack[h], node]);
            c >>= 1;
            h += 1;
        }
        self.stack[h] = node;
        self.count += 1;
    }

    pub(crate) fn finalize(self, log_leaves: usize) -> [SP1Field; 8] {
        debug_assert_eq!(self.count, 1usize << log_leaves);
        self.stack[log_leaves]
    }
}

/// Compute `preprocessed_commit` identically to `ShardProver::setup_from_preprocessed_data_and_traces`
/// with `CORE_LOG_STACKING_HEIGHT = 21`, `CORE_MAX_LOG_ROW_COUNT = 22`, `CORE_LOG_BLOWUP = 2`.
pub fn compute_preprocessed_commit(program: ParsedProgram) -> [SP1Field; 8] {
    let prog_rows = program.instructions.len().next_multiple_of(32).max(16);

    let total_area = BYTE_ROWS * BYTE_COLS + prog_rows * PROG_COLS + RANGE_ROWS * RANGE_COLS;
    let next_multiple = total_area.next_multiple_of(STACK_H).max(STACK_H);
    let num_added_vals = next_multiple - total_area;
    let total_stacked_cols = next_multiple / STACK_H;

    // 1. Stream the 3 preprocessed tables in exact BTreeMap alphabetical order ("Byte", "Program", "Range").
    let mut writer = StackedColumnWriter::new(total_stacked_cols);
    write_byte_chip_column_major(&mut writer);
    write_program_chip_column_major(&mut writer, &program, prog_rows);
    // Drop parsed instructions immediately to keep peak wasm32 linear memory low before NTT buffers allocate.
    drop(program);
    write_range_chip_column_major(&mut writer);
    let stacked_cols = writer.cols;

    // 2. Chunked bit-reversed size-2^23 RS encoding + streaming binary Merkle tree.
    let (hasher, compressor) = SP1GlobalContext::default_hasher_and_compressor();
    let omega = SP1Field::two_adic_generator(CODEWORD_LOG_H);
    let fft_plan = DifFftPlan::new(LOG_CHUNK_ROWS);

    let mut chunk_bufs: Vec<Vec<SP1Field>> =
        (0..total_stacked_cols).map(|_| vec![SP1Field::zero(); CHUNK_ROWS]).collect();
    let mut twiddles_s = vec![SP1Field::zero(); CHUNK_ROWS];
    let mut row_scratch = vec![SP1Field::zero(); total_stacked_cols];
    let mut merkle = StreamingMerkleTree::new();

    for chunk_idx in 0..NUM_CHUNKS {
        let s = reverse_bits(chunk_idx, LOG_NUM_CHUNKS);
        let omega_s = omega.exp_u64(s as u64);
        let zeta = omega_s.exp_u64(CHUNK_ROWS as u64);

        let mut zeta_pows = [SP1Field::one(); FOLD_TERMS];
        for t in 1..FOLD_TERMS {
            zeta_pows[t] = zeta_pows[t - 1] * zeta;
        }

        // Precompute (omega^s)^u for u in 0..CHUNK_ROWS
        let mut cur = SP1Field::one();
        for slot in twiddles_s.iter_mut() {
            *slot = cur;
            cur *= omega_s;
        }

        // Fold each column from 2^21 down to 2^17 and run bit-reversed-output DIF FFT.
        for (col_src, buf) in stacked_cols.iter().zip(chunk_bufs.iter_mut()) {
            buf.copy_from_slice(&col_src[0..CHUNK_ROWS]);
            for t in 1..FOLD_TERMS {
                let zt = zeta_pows[t];
                let slice = &col_src[t * CHUNK_ROWS..(t + 1) * CHUNK_ROWS];
                for u in 0..CHUNK_ROWS {
                    buf[u] += slice[u] * zt;
                }
            }
            for u in 0..CHUNK_ROWS {
                buf[u] *= twiddles_s[u];
            }
            fft_plan.fft_bitrev_output(buf);
        }

        // Stream all CHUNK_ROWS leaf digests in this contiguous bit-reversed chunk into the Merkle tree.
        for row in 0..CHUNK_ROWS {
            for (c, buf) in chunk_bufs.iter().enumerate() {
                row_scratch[c] = buf[row];
            }
            let leaf = hasher.hash_iter(row_scratch.iter().copied());
            merkle.push(leaf, &compressor);
        }
    }

    let merkle_root = merkle.finalize(CODEWORD_LOG_H);

    // 3. TCS commitment: compress([merkle_root, hash([log_height, total_width])])
    let tcs_meta_hash = hasher.hash_iter([
        SP1Field::from_canonical_usize(CODEWORD_LOG_H),
        SP1Field::from_canonical_usize(total_stacked_cols),
    ]);
    let tcs_commit = compressor.compress([merkle_root, tcs_meta_hash]);

    // 4. Jagged commitment: compress([tcs_commit, hash([5, row_counts..., column_counts...])])
    let num_added_cols = num_added_vals.div_ceil(MAX_ROWS).max(1);
    let row_counts = [
        BYTE_ROWS,
        prog_rows,
        RANGE_ROWS,
        MAX_ROWS,
        num_added_vals - (num_added_cols - 1) * MAX_ROWS,
    ];
    let column_counts = [BYTE_COLS, PROG_COLS, RANGE_COLS, num_added_cols - 1, 1];

    let jagged_hash = hasher.hash_iter(
        once(SP1Field::from_canonical_usize(row_counts.len()))
            .chain(row_counts.into_iter().map(SP1Field::from_canonical_usize))
            .chain(column_counts.into_iter().map(SP1Field::from_canonical_usize)),
    );

    compressor.compress([tcs_commit, jagged_hash])
}
