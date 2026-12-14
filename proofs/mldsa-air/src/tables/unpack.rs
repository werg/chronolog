//! Key and signature decoding (FIPS 204 Algorithms 23 and 27, SimpleBitUnpack/BitUnpack).
//!
//! - `t1`: five public-key bytes give four 10-bit coefficients; the row owns `t1·2^13 mod q`,
//!   whose limbs are `(0, 2·t1)` since `t1·2^13 ≤ q−1`. One set of rows per key group, under
//!   the group leader's keys.
//! - `z`: five signature bytes give two 20-bit values `u`, `z = γ1 − u`. The norm check
//!   `‖z‖∞ < γ1 − β` is `u − (β+1) ≥ 0` and `γ1 + (γ1 − β − 1) − u ≥ 0` (20-bit range checks). The
//!   row owns `z mod q = γ1 − u + q·neg` with 12/11-bit limbs.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, keys, limbs, range1, Trace, B, F, V};
use crate::layout::{Batch, Layout, T1_PER_KEY, Z_PER_SIG};
use crate::mldsa::{BETA, GAMMA1, K, L, Q, Z_OFFSET};

const P_K: usize = 0;
const P_VK: usize = 1;
const P_REAL: usize = 2;
const PW: usize = 3;

#[derive(Clone)]
pub struct T1Table {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct ZTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

impl Table for T1Table {
    fn name(&self) -> &'static str {
        "t1_decode"
    }
    fn width(&self) -> usize {
        11
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}
impl Table for ZTable {
    fn name(&self) -> &'static str {
        "z_decode"
    }
    fn width(&self) -> usize {
        ZW
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

fn prep(rows: usize, f: impl Fn(usize) -> (u32, u32)) -> Arc<RowMajorMatrix<F>> {
    let mut t = Trace::new(PW, rows);
    for r in 0..rows {
        let (k, vk) = f(r);
        t.setu(r, P_K, k);
        t.setu(r, P_VK, vk);
        t.setu(r, P_REAL, 1);
    }
    Arc::new(t.matrix())
}

impl T1Table {
    pub fn new(layout: &Layout) -> Self {
        T1Table {
            prep: prep(layout.keys() * T1_PER_KEY, |r| {
                let (s, i, g) = (layout.leader(r / T1_PER_KEY), r % T1_PER_KEY / 64, r % 64);
                (keys::pk(s, 32 + 320 * i + 5 * g), keys::fwd(s, L + i, 0, 4 * g))
            }),
        }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let real = e(p[P_REAL]);
        for o in 0..5 {
            b.push_interaction(B, [e(p[P_K]) + ex::<AB>(o as i64), e(m[o])], cnt(real.clone(), 1));
        }
        // b1 = 2 + 6 bits, b2 = 4 + 4, b3 = 6 + 2.
        let splits = [(1, 5, 2), (2, 7, 4), (3, 9, 6)];
        for (byte, col, lo_bits) in splits {
            b.assert_eq(e(m[byte]), e(m[col]) + e(m[col + 1]) * ex::<AB>(1 << lo_bits));
            range1(b, e(m[col]), lo_bits);
            range1(b, e(m[col + 1]), 8 - lo_bits);
        }
        let t = [
            e(m[0]) + e(m[5]) * ex::<AB>(256),
            e(m[6]) + e(m[7]) * ex::<AB>(64),
            e(m[8]) + e(m[9]) * ex::<AB>(16),
            e(m[10]) + e(m[4]) * ex::<AB>(4),
        ];
        for (i, ti) in t.into_iter().enumerate() {
            b.push_interaction(V, [e(p[P_VK]) + ex::<AB>(i as i64), AB::Expr::ZERO, ti * ex::<AB>(2)], cnt(AB::Expr::ZERO - real.clone(), 1));
        }
    }
}

pub fn t1_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(11, layout.keys() * T1_PER_KEY);
    for kg in 0..layout.keys() {
        let w = &batch.wits[layout.leader(kg)];
        for i in 0..K {
            for g in 0..64 {
                let r = kg * T1_PER_KEY + i * 64 + g;
                let off = 32 + 320 * i + 5 * g;
                let by: Vec<u32> = w.pk[off..off + 5].iter().map(|&x| x as u32).collect();
                let vals = [by[0], by[1], by[2], by[3], by[4], by[1] & 3, by[1] >> 2, by[2] & 15, by[2] >> 4, by[3] & 63, by[3] >> 6];
                for (c, v) in vals.into_iter().enumerate() {
                    t.setu(r, c, v);
                }
                debug_assert_eq!(by[0] + 256 * (by[1] & 3), w.t1[i][4 * g]);
            }
        }
    }
    t.matrix()
}

// z main: bytes 0..5, b2 lo/hi nibbles 5, 6, then per coefficient x0 x1 y0 y1 neg z0 z1.
const ZC: usize = 7;
const ZW: usize = ZC + 14;
const U_MAX: i64 = 2 * GAMMA1 as i64 - BETA as i64 - 1;
const U_MIN: i64 = BETA as i64 + 1;

impl ZTable {
    pub fn new(layout: &Layout) -> Self {
        ZTable {
            prep: prep(layout.n * Z_PER_SIG, |r| {
                let (s, j, g) = (r / Z_PER_SIG, r % Z_PER_SIG / 128, r % 128);
                (keys::sig(s, Z_OFFSET + 640 * j + 5 * g), keys::fwd(s, j, 0, 2 * g))
            }),
        }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let real = e(p[P_REAL]);
        for o in 0..5 {
            b.push_interaction(B, [e(p[P_K]) + ex::<AB>(o as i64), e(m[o])], cnt(real.clone(), 1));
        }
        b.assert_eq(e(m[2]), e(m[5]) + e(m[6]) * ex::<AB>(16));
        range1(b, e(m[5]), 4);
        range1(b, e(m[6]), 4);
        let u = [
            e(m[0]) + e(m[1]) * ex::<AB>(256) + e(m[5]) * ex::<AB>(65536),
            e(m[6]) + e(m[3]) * ex::<AB>(16) + e(m[4]) * ex::<AB>(4096),
        ];
        for (i, u) in u.into_iter().enumerate() {
            let c = ZC + 7 * i;
            let x = e(m[c]) + e(m[c + 1]) * ex::<AB>(4096);
            let y = e(m[c + 2]) + e(m[c + 3]) * ex::<AB>(4096);
            let zv = e(m[c + 5]) + e(m[c + 6]) * ex::<AB>(4096);
            b.when(p[P_REAL]).assert_eq(u.clone() - ex::<AB>(U_MIN), x);
            b.when(p[P_REAL]).assert_eq(ex::<AB>(U_MAX) - u.clone(), y);
            b.assert_bool(m[c + 4]);
            b.when(p[P_REAL]).assert_eq(ex::<AB>(GAMMA1 as i64) - u + e(m[c + 4]) * ex::<AB>(Q as i64), zv);
            for (col, bits) in [(c, 12), (c + 1, 8), (c + 2, 12), (c + 3, 8), (c + 5, 12), (c + 6, 11)] {
                range1(b, e(m[col]), bits);
            }
            b.push_interaction(
                V,
                [e(p[P_VK]) + ex::<AB>(i as i64), e(m[c + 5]), e(m[c + 6])],
                cnt(AB::Expr::ZERO - real.clone(), 1),
            );
        }
    }
}

pub fn z_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(ZW, layout.n * Z_PER_SIG);
    for (s, w) in batch.wits.iter().enumerate() {
        for j in 0..L {
            for g in 0..128 {
                let r = s * Z_PER_SIG + j * 128 + g;
                let off = Z_OFFSET + 640 * j + 5 * g;
                let by: Vec<u32> = w.sig[off..off + 5].iter().map(|&x| x as u32).collect();
                for (c, v) in by.iter().enumerate() {
                    t.setu(r, c, *v);
                }
                t.setu(r, 5, by[2] & 15);
                t.setu(r, 6, by[2] >> 4);
                for i in 0..2 {
                    let u = w.u[j][2 * g + i];
                    let c = ZC + 7 * i;
                    let x = u - U_MIN as u32;
                    let y = U_MAX as u32 - u;
                    let neg = u > GAMMA1;
                    let zv = if neg { GAMMA1 + Q - u } else { GAMMA1 - u };
                    let (z0, z1) = limbs(zv);
                    let vals = [x & 0xfff, x >> 12, y & 0xfff, y >> 12, neg as u32, z0, z1];
                    for (o, v) in vals.into_iter().enumerate() {
                        t.setu(r, c + o, v);
                    }
                    debug_assert_eq!(zv, w.fwd[j][0][2 * g + i]);
                }
            }
        }
    }
    t.matrix()
}
