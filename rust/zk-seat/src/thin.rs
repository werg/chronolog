//! One step of keyed BLAKE3 over one block in 32 narrow rows: 337 columns in place of about 1,190 in 8 rows (circuit.rs). NOT REVIEWED.
//!
//! Rows 0 to 27 hold the state before each of the 28 half rounds, row 28 the state after the last. Row 29 has the first and third quarter of it
//! as bits, and in its limbs the digest, which stands there until row 31. What binds one half round to the next is taken from p3-blake3-air
//! (MIT OR Apache-2.0, Plonky3 authors), as in circuit.rs.
use crate::circuit::{IV, PERM};
use crate::plan::Words;
use p3_air::AirBuilder;
use p3_air::utils::{add2, add3, pack_bits_le, u32_to_bits_le};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};

pub const ROWS: usize = 32;
const A: usize = 0; // 4 words as 2 limbs each
const B: usize = 8; // 4 words as bits
const C: usize = 136; // limbs
const D: usize = 144; // bits
pub const M: usize = 272; // the 16 words of the message, 2 limbs each
pub const BITS: usize = M + 32; // 32 bits: a word of the message on rows 0 to 27, free on the others
pub const DIR: usize = BITS + 32; // a bit for whoever joins the steps
pub const WIDTH: usize = DIR + 1;
/// Which word of the message is checked to have 32 bits on row r % 4. Its order changes every four rows, so these four places see all 16.
const SEEN: [usize; 4] = [0, 1, 2, 6];

/// The public columns of the hash, in this order: rows with a half round of kind 0 to 3, row 0, rows after which the message changes its order,
/// rows 28, 29 and 30, row 31; then the key (16 limbs), the length, the flags, and whether the key is another one than the public.
pub const PUBLIC: usize = 10 + 19;
const P_FIRST: usize = 4;
const P_TURN: usize = 5;
pub const P28: usize = 6;
pub const P29: usize = 7;
pub const P30: usize = 8;
pub const P_LAST: usize = 9;
const P_KEY: usize = 10;
const P_LEN: usize = 26;
const P_FLAGS: usize = 27;
const P_CHAINED: usize = 28;
pub fn row_columns(r: usize) -> [bool; 10] {
    let half = r < 28;
    [half && r.is_multiple_of(4), half && r % 4 == 1, half && r % 4 == 2, half && r % 4 == 3, r == 0, half && r % 4 == 3 && r < 24, r == 28, r == 29, r == 30, r == 31]
}

/// Limb `k` (0 to 15) of the digest, on rows 29 to 31.
pub fn digest_at(k: usize) -> usize { if k < 8 { A + k } else { C + k - 8 } }
fn bits<V: Copy>(r: &[V], at: usize) -> [V; 32] { core::array::from_fn(|i| r[at + i]) }
fn limbs<V: Copy>(r: &[V], at: usize) -> [V; 2] { [r[at], r[at + 1]] }
fn pack<AB: AirBuilder>(b: &[AB::Var; 32]) -> [AB::Expr; 2] { [pack_bits_le(b[..16].iter().copied()), pack_bits_le(b[16..].iter().copied())] }
/// Limbs of `b ^ (c <<< shift)`, for bits b and c.
fn xor_limbs<AB: AirBuilder>(b: &[AB::Var; 32], c: &[AB::Var; 32], shift: usize) -> [AB::Expr; 2] {
    let x = |i: usize| -> AB::Expr { b[i].into().xor(&c[(32 + i - shift) % 32].into()) };
    [pack_bits_le((0..16).map(x)), pack_bits_le((16..32).map(x))]
}

/// `chain`: the 16 limbs that are the key where the step is chained.
pub fn rules<AB: AirBuilder>(b: &mut AB, l: &[AB::Var], n: &[AB::Var], per: &[AB::Expr], chain: &[AB::Expr]) where AB::F: Field {
    let one = AB::Expr::ONE;
    for i in 0..4 { b.assert_bools(bits(l, B + 32 * i)); b.assert_bools(bits(l, D + 32 * i)); }
    b.assert_bools(bits(l, BITS));
    b.assert_bool(l[DIR]);

    // The message: its order changes after each round, otherwise it stands still within the step; every word has 32 bits
    let seen = pack::<AB>(&bits(l, BITS));
    for (h, w) in SEEN.into_iter().enumerate() { for k in 0..2 { b.when(per[h].clone()).assert_eq(l[M + 2 * w + k], seen[k].clone()); } }
    let still = one.clone() - per[P_TURN].clone() - per[P_LAST].clone();
    for i in 0..16 {
        for k in 0..2 {
            b.when(per[P_TURN].clone()).assert_eq(n[M + 2 * i + k], l[M + 2 * PERM[i] + k]);
            b.when(still.clone()).assert_eq(n[M + 2 * i + k], l[M + 2 * i + k]);
        }
    }

    // Row 0: the key, the constants, length and flags
    let mut t = b.when(per[P_FIRST].clone());
    for i in 0..4 {
        let (low, high) = (pack::<AB>(&bits(l, B + 32 * i)), pack::<AB>(&bits(l, D + 32 * i)));
        for k in 0..2 {
            let key = |w: usize| per[P_KEY + 2 * w + k].clone() + per[P_CHAINED].clone() * chain[2 * w + k].clone();
            t.assert_eq(l[A + 2 * i + k], key(i));
            t.assert_eq(low[k].clone(), key(4 + i));
            t.assert_eq(l[C + 2 * i + k], AB::Expr::from_u16((IV[i] >> (16 * k)) as u16));
            t.assert_eq(high[k].clone(), match (i, k) { (2, 0) => per[P_LEN].clone(), (3, 0) => per[P_FLAGS].clone(), _ => AB::Expr::ZERO });
        }
    }

    // The half rounds: this row before one, the next row after it
    for h in 0..4 {
        let diag = h / 2;
        let (rot_d, rot_b) = if h % 2 == 0 { (16, 12) } else { (8, 7) };
        let mut t = b.when(per[h].clone());
        for q in 0..4 {
            let (bi, ci, di) = ((q + diag) % 4, (q + 2 * diag) % 4, (q + 3 * diag) % 4);
            let (a, c, bb, dd) = (limbs(l, A + 2 * q), limbs(l, C + 2 * ci), bits(l, B + 32 * bi), bits(l, D + 32 * di));
            let (a2, c2, b2, d2) = (limbs(n, A + 2 * q), limbs(n, C + 2 * ci), bits(n, B + 32 * bi), bits(n, D + 32 * di));
            let m = limbs(l, M + 2 * (8 * diag + 2 * q + h % 2)).map(Into::into);
            add3(&mut t, &a2, &a, &pack::<AB>(&bb), &m);
            for (k, x) in xor_limbs::<AB>(&dd, &d2, rot_d).into_iter().enumerate() { t.assert_eq(a2[k], x); }
            add2(&mut t, &c2, &c, &pack::<AB>(&d2));
            for (k, x) in xor_limbs::<AB>(&bb, &b2, rot_b).into_iter().enumerate() { t.assert_eq(c2[k], x); }
        }
    }

    // Row 28 to 29: the halves as limbs become bits, and the second half of the digest is their other halves' xor. Row 29: the first half of it.
    for i in 0..4 {
        let (va, vc) = (pack::<AB>(&bits(n, B + 32 * i)), pack::<AB>(&bits(n, D + 32 * i)));
        let high = xor_limbs::<AB>(&bits(l, B + 32 * i), &bits(l, D + 32 * i), 0);
        let low = xor_limbs::<AB>(&bits(l, B + 32 * i), &bits(l, D + 32 * i), 0);
        for k in 0..2 {
            let mut t = b.when(per[P28].clone());
            t.assert_eq(l[A + 2 * i + k], va[k].clone());
            t.assert_eq(l[C + 2 * i + k], vc[k].clone());
            t.assert_eq(n[C + 2 * i + k], high[k].clone());
            b.when(per[P29].clone()).assert_eq(l[A + 2 * i + k], low[k].clone());
        }
    }
    for k in 0..16 { b.when(per[P29].clone() + per[P30].clone()).assert_eq(n[digest_at(k)], l[digest_at(k)]); }
}

pub fn put32<F: PrimeField64>(row: &mut [F], at: usize, x: u32) { row[at] = F::from_u16(x as u16); row[at + 1] = F::from_u16((x >> 16) as u16); }
/// Fills the 32 rows of a step, `width` cells apart, and gives its digest. `free`: the free bits on rows 28 to 31.
pub fn fill<F: PrimeField64>(rows: &mut [F], width: usize, key: Words, message: [u32; 16], len: u32, flags: u32, free: [u32; 4]) -> Words {
    let mut v: [u32; 16] = [key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7], IV[0], IV[1], IV[2], IV[3], 0, 0, len, flags];
    let mut m = message;
    let put = |row: &mut [F], v: &[u32; 16]| for i in 0..4 {
        put32(row, A + 2 * i, v[i]);
        row[B + 32 * i..][..32].copy_from_slice(&u32_to_bits_le::<F>(v[4 + i]));
        put32(row, C + 2 * i, v[8 + i]);
        row[D + 32 * i..][..32].copy_from_slice(&u32_to_bits_le::<F>(v[12 + i]));
    };
    for (r, row) in rows.chunks_mut(width).enumerate().take(28) {
        put(row, &v);
        for i in 0..16 { put32(row, M + 2 * i, m[i]); }
        row[BITS..][..32].copy_from_slice(&u32_to_bits_le::<F>(m[SEEN[r % 4]]));
        let (h, diag) = (r % 4, r % 4 / 2);
        let (rd, rb) = if h % 2 == 0 { (16, 12) } else { (8, 7) };
        for q in 0..4 {
            let (b, c, d) = (4 + (q + diag) % 4, 8 + (q + 2 * diag) % 4, 12 + (q + 3 * diag) % 4);
            v[q] = v[q].wrapping_add(v[b]).wrapping_add(m[8 * diag + 2 * q + h % 2]);
            v[d] = (v[d] ^ v[q]).rotate_right(rd);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(rb);
        }
        if h == 3 && r < 24 { m = PERM.map(|i| m[i]); }
    }
    let digest: Words = core::array::from_fn(|i| v[i] ^ v[i + 8]);
    for r in 28..32 {
        let row = &mut rows[r * width..][..width];
        for i in 0..16 { put32(row, M + 2 * i, m[i]); }
        row[BITS..][..32].copy_from_slice(&u32_to_bits_le::<F>(free[r - 28]));
        if r == 28 { put(row, &v); continue; }
        // the bits of the first and third quarter stand on row 29 only
        let w: [u32; 16] = core::array::from_fn(|i| match i / 4 { 0 => digest[i], 1 if r == 29 => v[i - 4], 2 => digest[i - 4], 3 if r == 29 => v[i - 4], _ => 0 });
        put(row, &w);
    }
    digest
}
/// Cells of the hash that nothing reads: the state's bits after row 29, where only its limbs still hold the digest. They have to be bits, no more.
pub fn idle(r: usize, col: usize) -> bool { r > 29 && r < ROWS && ((B..C).contains(&col) || (D..M).contains(&col)) }
