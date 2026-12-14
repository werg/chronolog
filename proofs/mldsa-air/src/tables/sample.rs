//! ExpandA rejection sampling (FIPS 204 Algorithms 30 and 14): one row per three-byte candidate,
//! 280 per polynomial (five SHAKE128 blocks).
//!
//! The candidate is `b0 + 2^8·b1 + 2^16·(b2 mod 128)`; it is accepted iff below q
//! (`acc ⇒ q−1−cand ≥ 0`, `¬acc ⇒ cand−q ≥ 0`, 23-bit range checks). `cnt` counts the accepted
//! candidates before the row (zero on a polynomial's first row); the row owns
//! `Â_ij[cnt]` when accepted and `cnt < 256`, once per signature of its key group (count
//! `−per_key·send`, `per_key` a table constant). `act ⇒ cnt ≤ 255` keeps a polynomial's keys from
//! running into the next one's; every one of the 256 keys must be owned for the pointwise rows to
//! balance.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, keys, range, range1, Trace, B, F, V};
use crate::layout::{Batch, Layout, SAMPLE_PER_KEY};
use crate::mldsa::{EA_CANDIDATES, K, L, Q};

const B0: usize = 0;
const B1: usize = 1;
const B2: usize = 2;
const B1LO: usize = 3;
const B1HI: usize = 4;
const B2LO: usize = 5;
const B2TOP: usize = 6;
const ACC: usize = 7;
const CNT: usize = 8;
const ACT: usize = 9;
const D0: usize = 10;
const D1: usize = 11;
const SEND: usize = 12;
const W: usize = 13;

const P_K: usize = 0;
const P_VBASE: usize = 1;
const P_FIRST: usize = 2;
const P_REAL: usize = 3;
const PW: usize = 4;

#[derive(Clone)]
pub struct SampleTable {
    pub prep: Arc<RowMajorMatrix<F>>,
    /// Signatures per key group: the pointwise rows of each use every `Â` coefficient.
    pub per_key: u32,
}

impl Table for SampleTable {
    fn name(&self) -> &'static str {
        "expand_a"
    }
    fn width(&self) -> usize {
        W
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

impl SampleTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(PW, layout.keys() * SAMPLE_PER_KEY);
        let h = t.height();
        let mut r = 0;
        for g in 0..layout.keys() {
            let s = layout.leader(g);
            for i in 0..K {
                for j in 0..L {
                    for c in 0..EA_CANDIDATES {
                        t.setu(r, P_K, keys::ea(s, i, j, 3 * c));
                        t.setu(r, P_VBASE, keys::ahat(s, i, j, 0));
                        t.set(r, P_FIRST, F::from_bool(c == 0));
                        t.setu(r, P_REAL, 1);
                        r += 1;
                    }
                }
            }
        }
        for pr in r..h {
            t.setu(pr, P_FIRST, 1);
        }
        SampleTable { prep: Arc::new(t.matrix()), per_key: layout.per_key as u32 }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, mn, p, pn) = (&r.m, &r.mn, &r.p, &r.pn);
        let real = e(p[P_REAL]);
        for (o, c) in [B0, B1, B2].into_iter().enumerate() {
            b.push_interaction(B, [e(p[P_K]) + ex::<AB>(o as i64), e(m[c])], cnt(real.clone(), 1));
        }
        b.assert_eq(e(m[B1]), e(m[B1LO]) + e(m[B1HI]) * ex::<AB>(16));
        b.assert_eq(e(m[B2]), e(m[B2LO]) + e(m[B2TOP]) * ex::<AB>(128));
        range1(b, e(m[B1LO]), 4);
        range1(b, e(m[B1HI]), 4);
        range1(b, e(m[B2LO]), 7);
        b.assert_bool(m[B2TOP]);
        b.assert_bool(m[ACC]);
        b.assert_bool(m[ACT]);
        let lo = e(m[B0]) + e(m[B1LO]) * ex::<AB>(256);
        let hi = e(m[B1HI]) + e(m[B2LO]) * ex::<AB>(16);
        let cand = lo.clone() + hi.clone() * ex::<AB>(4096);
        let acc = e(m[ACC]);
        let d = acc.clone() * (ex::<AB>(Q as i64 - 1) - cand.clone())
            + (ex::<AB>(1) - acc.clone()) * (cand - ex::<AB>(Q as i64));
        b.assert_eq(d, e(m[D0]) + e(m[D1]) * ex::<AB>(4096));
        range1(b, e(m[D0]), 12);
        range1(b, e(m[D1]), 11);
        b.when(p[P_FIRST]).assert_zero(m[CNT]);
        b.when_transition()
            .assert_zero((ex::<AB>(1) - e(pn[P_FIRST])) * (e(mn[CNT]) - e(m[CNT]) - acc.clone()));
        let act = e(m[ACT]);
        range(b, ex::<AB>(255) - e(m[CNT]), 9, cnt(act.clone() * real.clone(), 1));
        range(b, e(m[CNT]) - ex::<AB>(256), 9, cnt((ex::<AB>(1) - act.clone()) * real.clone(), 1));
        b.assert_eq(e(m[SEND]), acc * act);
        let uses = self.per_key;
        b.push_interaction(
            V,
            [e(p[P_VBASE]) + e(m[CNT]), lo, hi],
            cnt(AB::Expr::ZERO - e(m[SEND]) * ex::<AB>(uses as i64), uses),
        );
    }
}

pub fn trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(W, layout.keys() * SAMPLE_PER_KEY);
    let mut r = 0;
    for g in 0..layout.keys() {
        for run in &batch.wits[layout.leader(g)].ea {
            let mut count = 0u32;
            for c in run.output.chunks(3) {
                let (b0, b1, b2) = (c[0] as u32, c[1] as u32, c[2] as u32);
                let cand = b0 | b1 << 8 | (b2 & 0x7f) << 16;
                let acc = cand < Q;
                let act = count < 256;
                let d = if acc { Q - 1 - cand } else { cand - Q };
                let row = t.row_mut(r);
                let vals = [
                    b0,
                    b1,
                    b2,
                    b1 & 15,
                    b1 >> 4,
                    b2 & 0x7f,
                    b2 >> 7,
                    acc as u32,
                    count,
                    act as u32,
                    d & 0xfff,
                    d >> 12,
                    (acc && act) as u32,
                ];
                for (i, v) in vals.into_iter().enumerate() {
                    row[i] = F::new(v);
                }
                count += acc as u32;
                r += 1;
            }
        }
    }
    // Padding rows: the all-zero candidate, accepted, with nothing sent.
    for pr in r..t.height() {
        t.setu(pr, ACC, 1);
        t.setu(pr, D1, (Q - 1) >> 12);
    }
    t.matrix()
}
