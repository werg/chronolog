//! Field, buses, keys and small helpers shared by every table.
//!
//! # Buses
//!
//! - `kf`: Keccak-f permutations, `(input limbs[100], output limbs[100])`, 16-bit limbs.
//! - `xor`: the byte XOR table, `(a, b, a ^ b)`.
//! - `range`: the range table, `(v, bits)` for `v < 2^bits`, `bits ≤ 16`.
//! - `B`: byte memory, `(key, byte)`. Every key has exactly one owner row (fixed by the layout)
//!   that provides it with count `-uses`; each use takes it with count `+1`. The constant table
//!   provides `(CONST + v, v)` with a free multiplicity.
//! - `V`: values mod q, `(key, lo, hi)` with `lo < 2^12`, `hi < 2^11` range-checked by the owner,
//!   so every value is an integer below 2^23 congruent to the intended residue.
//! - `M`: SampleInBall memory, `(addr, value, timestamp)` (offline memory checking).
//!
//! Sign convention on every bus: a use (query, read) is `+1`, a provide (table entry, owner,
//! write) is negative.

use p3_air::AirBuilder;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_lookup::{Count, InteractionBuilder};

pub type F = KoalaBear;
pub type EF = BinomialExtensionField<F, 4>;

pub const KF: &str = "kf";
pub const XOR: &str = "xor";
pub const RANGE: &str = "range";
pub const B: &str = "B";
pub const V: &str = "V";
pub const M: &str = "M";

/// Largest batch the key space allows.
pub const MAX_SIGS: usize = 4095;

pub mod keys {
    use crate::mldsa::{CTILDE_BYTES, HINT_OFFSET};

    fn sb(s: usize) -> u32 {
        (s as u32) << 16
    }
    pub fn pk(s: usize, n: usize) -> u32 {
        sb(s) + n as u32
    }
    pub fn sig(s: usize, n: usize) -> u32 {
        sb(s) + 2048 + n as u32
    }
    pub fn ctilde(s: usize, n: usize) -> u32 {
        debug_assert!(n < CTILDE_BYTES);
        sig(s, n)
    }
    pub fn hint_byte(s: usize, n: usize) -> u32 {
        sig(s, HINT_OFFSET + n)
    }
    pub fn ea(s: usize, i: usize, j: usize, n: usize) -> u32 {
        sb(s) + 5376 + ((i * 5 + j) * 840 + n) as u32
    }
    pub fn sib(s: usize, n: usize) -> u32 {
        sb(s) + 30720 + n as u32
    }
    pub fn w1e(s: usize, n: usize) -> u32 {
        sb(s) + 30976 + n as u32
    }
    pub fn sign(s: usize, n: usize) -> u32 {
        sb(s) + 31744 + n as u32
    }
    pub fn hint(s: usize, i: usize, j: usize) -> u32 {
        sb(s) + 32768 + (256 * i + j) as u32
    }
    /// The statement entry of signature `s`: tr (0..64), µ (64..128), sd (128..192).
    pub fn stmt(s: usize, o: usize) -> u32 {
        (1 << 28) + (192 * s + o) as u32
    }
    pub fn konst(v: u8) -> u32 {
        (1 << 29) + v as u32
    }
    /// Values mod q of forward NTT polynomial `p` (z 0..5, t1 5..11, -c 11) at `stage`.
    pub fn fwd(s: usize, p: usize, stage: usize, idx: usize) -> u32 {
        ((s as u32) << 17) + ((p * 9 + stage) * 256 + idx) as u32
    }
    pub fn inv(s: usize, i: usize, stage: usize, idx: usize) -> u32 {
        fwd(s, 12 + i, stage, idx)
    }
    pub fn ahat(s: usize, i: usize, j: usize, k: usize) -> u32 {
        ((s as u32) << 17) + 41472 + ((i * 5 + j) * 256 + k) as u32
    }
    /// SampleInBall memory address.
    pub fn mem(s: usize, x: usize) -> u32 {
        (s * 256 + x) as u32
    }
}

pub fn f(x: u32) -> F {
    F::new(x)
}
pub fn fi(x: i64) -> F {
    F::from_i64(x)
}

pub fn ex<AB: AirBuilder>(x: i64) -> AB::Expr {
    AB::Expr::from_i64(x)
}

/// Range lookup `v ∈ [0, 2^bits)` with the given multiplicity (a `+` use).
pub fn range<AB: InteractionBuilder>(b: &mut AB, v: AB::Expr, bits: u32, count: Count<AB::Expr>) {
    debug_assert!(bits <= 16);
    b.push_interaction(RANGE, [v, ex::<AB>(bits as i64)], count);
}

pub fn range1<AB: InteractionBuilder>(b: &mut AB, v: AB::Expr, bits: u32) {
    range(b, v, bits, Count::from(1));
}

/// A row-major trace under construction.
/// Minimum table height. Hiding FRI masks each table with as many random rows as it has, and
/// needs `2·(4·points + queries)` of them: 256 covers two opening points and up to 120 queries.
pub const MIN_ROWS: usize = 256;

pub struct Trace {
    pub width: usize,
    pub values: Vec<F>,
}

impl Trace {
    pub fn new(width: usize, rows: usize) -> Self {
        let height = rows.max(MIN_ROWS).next_power_of_two();
        Trace { width, values: vec![F::ZERO; width * height] }
    }
    pub fn height(&self) -> usize {
        self.values.len() / self.width
    }
    pub fn set(&mut self, row: usize, col: usize, v: F) {
        self.values[row * self.width + col] = v;
    }
    pub fn setu(&mut self, row: usize, col: usize, v: u32) {
        self.set(row, col, F::new(v));
    }
    pub fn seti(&mut self, row: usize, col: usize, v: i64) {
        self.set(row, col, F::from_i64(v));
    }
    pub fn row_mut(&mut self, row: usize) -> &mut [F] {
        &mut self.values[row * self.width..(row + 1) * self.width]
    }
    pub fn matrix(self) -> p3_matrix::dense::RowMajorMatrix<F> {
        p3_matrix::dense::RowMajorMatrix::new(self.values, self.width)
    }
}

/// Integer limbs `(lo12, hi11)` of a value below 2^23.
pub fn limbs(x: u32) -> (u32, u32) {
    debug_assert!(x < 1 << 23);
    (x & 0xfff, x >> 12)
}

/// Witness for `Σ a_m·b_m = q·k + r` (r canonical): `(k0, k1, r0, r1, c0, c1)` as signed integers.
///
/// Limbs are 12/11 bits (`q = 1 + 2^12·2046`); the carries make the three limb equations hold over
/// the integers (see [`crate::tables::ip_constraints`]).
pub fn ip_witness(terms: &[(u32, u32)]) -> [i64; 6] {
    let q = crate::mldsa::Q as u64;
    let sum: u64 = terms.iter().map(|&(a, b)| a as u64 * b as u64).sum();
    let r = sum % q;
    let k = sum / q;
    let (k0, k1) = ((k & 0xfff) as i64, (k >> 12) as i64);
    let (r0, r1) = ((r & 0xfff) as i64, (r >> 12) as i64);
    let mut l0: i64 = -k0 - r0;
    let mut l1: i64 = -k1 - 2046 * k0 - r1;
    for &(a, b) in terms {
        let (a0, a1) = (a as i64 & 0xfff, a as i64 >> 12);
        let (b0, b1) = (b as i64 & 0xfff, b as i64 >> 12);
        l0 += a0 * b0;
        l1 += a0 * b1 + a1 * b0;
    }
    debug_assert_eq!(l0 % 4096, 0);
    let c0 = l0 / 4096;
    l1 += c0;
    debug_assert_eq!(l1 % 4096, 0);
    let c1 = l1 / 4096;
    [k0, k1, r0, r1, c0, c1]
}
