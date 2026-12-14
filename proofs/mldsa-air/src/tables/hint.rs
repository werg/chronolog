//! The hint: HintBitUnpack (FIPS 204 Algorithm 21) and UseHint (Algorithm 40) with w1Encode.
//!
//! - `hint`: one row per index byte `y[idx]`, `idx < ω`. The row carries the six cut bytes `y[ω+i]`,
//!   which are checked monotone and `≤ ω` once per signature. An active slot (`idx < cut5`) belongs
//!   to the polynomial `i` with `cut[i−1] ≤ idx < cut[i]`, and indices increase strictly within a
//!   polynomial. Inactive slots hold zero bytes. Each active slot owns byte memory
//!   `(HINT + 256·i + y, 1)`.
//! - `use_hint`: two coefficients per row. It takes `w` from the inverse NTT, writes
//!   `w = 2γ2·a + b` with `a ∈ [0, 16]`, `b ∈ (−γ2, γ2]` and `a = 16 ⇒ b ≤ 0` (Decompose, which forces
//!   `w < q`), takes `h` as a use of the hint memory, and outputs
//!   `w1' = (a + h·(2σ − 1)) mod 16` with `σ = [b > 0]`. The pair `w1'_0 + 16·w1'_1` is the owned
//!   w1Encode byte.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, keys, limbs, range, range1, Trace, B, F, V};
use crate::layout::{Batch, Layout, HINT_PER_SIG, USEHINT_PER_SIG};
use crate::mldsa::{decompose, GAMMA2, HINT_OFFSET, K, OMEGA};

#[derive(Clone)]
pub struct HintTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct UseHintTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

const Y: usize = 0;
const CUT: usize = 1;
const POLY: usize = 7;
const ACT: usize = 13;
const PY: usize = 14;
const PPOLY: usize = 15;
const HW: usize = 21;

const P_KY: usize = 0;
const P_KCUT: usize = 1;
const P_IDX: usize = 2;
const P_FIRST: usize = 3;
const P_HEAD: usize = 4;
const P_REAL: usize = 5;
const P_HBASE: usize = 6;
const HPW: usize = 7;

impl Table for HintTable {
    fn name(&self) -> &'static str {
        "hint_unpack"
    }
    fn width(&self) -> usize {
        HW
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}
impl Table for UseHintTable {
    fn name(&self) -> &'static str {
        "use_hint"
    }
    fn width(&self) -> usize {
        UW
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

impl HintTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(HPW, layout.n * HINT_PER_SIG);
        let h = t.height();
        for s in 0..layout.n {
            for idx in 0..OMEGA {
                let r = s * OMEGA + idx;
                t.setu(r, P_KY, keys::hint_byte(s, idx));
                t.setu(r, P_KCUT, keys::hint_byte(s, OMEGA));
                t.setu(r, P_IDX, idx as u32);
                t.set(r, P_FIRST, F::from_bool(idx == 0));
                t.set(r, P_HEAD, F::from_bool(idx == 0));
                t.setu(r, P_REAL, 1);
                t.setu(r, P_HBASE, keys::hint(s, 0, 0));
            }
        }
        for r in layout.n * OMEGA..h {
            t.setu(r, P_FIRST, 1);
        }
        HintTable { prep: Arc::new(t.matrix()) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, mn, p, pn) = (&r.m, &r.mn, &r.p, &r.pn);
        let one = ex::<AB>(1);
        let (real, head, act) = (e(p[P_REAL]), e(p[P_HEAD]), e(m[ACT]));
        b.push_interaction(B, [e(p[P_KY]), e(m[Y])], cnt(real.clone(), 1));
        for i in 0..K {
            b.push_interaction(B, [e(p[P_KCUT]) + ex::<AB>(i as i64), e(m[CUT + i])], cnt(head.clone(), 1));
        }
        range(b, e(m[CUT]), 6, cnt(head.clone(), 1));
        for i in 0..K - 1 {
            range(b, e(m[CUT + i + 1]) - e(m[CUT + i]), 6, cnt(head.clone(), 1));
        }
        range(b, ex::<AB>(OMEGA as i64) - e(m[CUT + K - 1]), 6, cnt(head, 1));
        let cont = one.clone() - e(pn[P_FIRST]);
        for i in 0..K {
            b.when_transition().assert_zero(cont.clone() * (e(mn[CUT + i]) - e(m[CUT + i])));
            b.when_transition().assert_zero(cont.clone() * (e(mn[PPOLY + i]) - e(m[POLY + i])));
            b.when(p[P_FIRST]).assert_zero(m[PPOLY + i]);
            b.assert_bool(m[POLY + i]);
        }
        b.when_transition().assert_zero(cont * (e(mn[PY]) - e(m[Y])));
        b.when(p[P_FIRST]).assert_zero(m[PY]);
        b.assert_bool(m[ACT]);
        b.assert_zero(act.clone() * (one.clone() - real.clone()));
        let poly_sum = (0..K).fold(AB::Expr::ZERO, |a, i| a + e(m[POLY + i]));
        b.assert_eq(poly_sum, act.clone());
        let mut lower = AB::Expr::ZERO;
        let mut upper = AB::Expr::ZERO;
        let mut which = AB::Expr::ZERO;
        let mut same = AB::Expr::ZERO;
        for i in 0..K {
            if i > 0 {
                lower += e(m[POLY + i]) * e(m[CUT + i - 1]);
            }
            upper += e(m[POLY + i]) * e(m[CUT + i]);
            which += e(m[POLY + i]) * ex::<AB>(256 * i as i64);
            same += e(m[POLY + i]) * e(m[PPOLY + i]);
        }
        let idx = e(p[P_IDX]);
        range(b, idx.clone() - lower, 6, cnt(act.clone(), 1));
        range(b, upper - idx.clone() - one.clone(), 6, cnt(act.clone(), 1));
        range(b, idx - e(m[CUT + K - 1]), 6, cnt(real - act.clone(), 1));
        b.assert_zero((one.clone() - act.clone()) * e(m[Y]));
        range(b, e(m[Y]) - e(m[PY]) - one.clone(), 8, cnt(same, 1));
        b.push_interaction(B, [e(p[P_HBASE]) + which + e(m[Y]), one], cnt(AB::Expr::ZERO - act, 1));
    }
}

pub fn hint_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(HW, layout.n * HINT_PER_SIG);
    for (s, w) in batch.wits.iter().enumerate() {
        let y = &w.sig[HINT_OFFSET..];
        let cuts: Vec<u32> = (0..K).map(|i| y[OMEGA + i] as u32).collect();
        let mut prev_y = 0u32;
        let mut prev_poly: Option<usize> = None;
        for idx in 0..OMEGA {
            let r = s * OMEGA + idx;
            t.setu(r, Y, y[idx] as u32);
            for (i, c) in cuts.iter().enumerate() {
                t.setu(r, CUT + i, *c);
            }
            t.setu(r, PY, prev_y);
            if let Some(pp) = prev_poly {
                t.setu(r, PPOLY + pp, 1);
            }
            let poly = if (idx as u32) < cuts[K - 1] { (0..K).find(|&i| (idx as u32) < cuts[i]) } else { None };
            if let Some(i) = poly {
                t.setu(r, ACT, 1);
                t.setu(r, POLY + i, 1);
            }
            prev_y = y[idx] as u32;
            prev_poly = poly;
        }
    }
    t.matrix()
}

const UC: usize = 9;
const UW: usize = 2 * UC;
const P_KW: usize = 0;
const P_KH: usize = 1;
const P_KB: usize = 2;
const P_UREAL: usize = 3;

impl UseHintTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(4, layout.n * USEHINT_PER_SIG);
        for s in 0..layout.n {
            for i in 0..K {
                for mm in 0..128 {
                    let r = s * USEHINT_PER_SIG + i * 128 + mm;
                    t.setu(r, P_KW, keys::inv(s, i, 8, 2 * mm));
                    t.setu(r, P_KH, keys::hint(s, i, 2 * mm));
                    t.setu(r, P_KB, keys::w1e(s, 128 * i + mm));
                    t.setu(r, P_UREAL, 1);
                }
            }
        }
        UseHintTable { prep: Arc::new(t.matrix()) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let real = e(p[P_UREAL]);
        let one = ex::<AB>(1);
        let mut w1p = Vec::new();
        for c in 0..2 {
            let o = UC * c;
            let (w0, w1, h, a, sg, t0, t1, g, out) =
                (e(m[o]), e(m[o + 1]), e(m[o + 2]), e(m[o + 3]), e(m[o + 4]), e(m[o + 5]), e(m[o + 6]), e(m[o + 7]), e(m[o + 8]));
            b.push_interaction(V, [e(p[P_KW]) + ex::<AB>(c as i64), w0.clone(), w1.clone()], cnt(real.clone(), 1));
            b.push_interaction(B, [e(p[P_KH]) + ex::<AB>(c as i64), one.clone()], cnt(h.clone(), 1));
            let w = w0 + w1 * ex::<AB>(4096);
            let bv = w - a.clone() * ex::<AB>(2 * GAMMA2 as i64);
            let t = sg.clone() * (bv.clone() - one.clone()) + (one.clone() - sg.clone()) * (AB::Expr::ZERO - bv);
            b.assert_eq(t, t0.clone() + t1.clone() * ex::<AB>(256));
            range1(b, t0, 8);
            range1(b, t1.clone(), 10);
            range1(b, ex::<AB>(GAMMA2 as i64 / 256 - 1) - t1, 10);
            range1(b, a.clone(), 5);
            range1(b, ex::<AB>(16) - a.clone() - sg.clone(), 5);
            b.assert_bool(m[o + 2]);
            b.assert_bool(m[o + 4]);
            b.assert_eq(g.clone(), h * (sg * ex::<AB>(2) - one.clone()));
            let d = a + g - out.clone();
            b.assert_zero(d.clone() * (d.clone() - ex::<AB>(16)) * (d + ex::<AB>(16)));
            range1(b, out.clone(), 4);
            w1p.push(out);
        }
        b.push_interaction(
            B,
            [e(p[P_KB]), w1p[0].clone() + w1p[1].clone() * ex::<AB>(16)],
            cnt(AB::Expr::ZERO - real, 1),
        );
    }
}

pub fn use_hint_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(UW, layout.n * USEHINT_PER_SIG);
    for (s, w) in batch.wits.iter().enumerate() {
        for i in 0..K {
            for mm in 0..128 {
                let r = s * USEHINT_PER_SIG + i * 128 + mm;
                for c in 0..2 {
                    let k = 2 * mm + c;
                    let wv = w.inv[i][8][k];
                    let (w0, w1) = limbs(wv);
                    let (r1, r0) = decompose(wv);
                    // a = (w − b)/2γ2 with b = r0, or b = r0 + 1 when Decompose took the q−1 branch.
                    let (a, bv) = if (wv as i64 - r0) == crate::mldsa::Q as i64 - 1 + 1 { (16i64, r0 + 1) } else { (r1 as i64, r0) };
                    debug_assert_eq!(wv as i64, 2 * GAMMA2 as i64 * a + bv);
                    let sg = (bv > 0) as i64;
                    let tv = if sg == 1 { bv - 1 } else { -bv };
                    let h = w.h[i][k] as i64;
                    let g = h * (2 * sg - 1);
                    let out = w.w1p[i][k] as i64;
                    debug_assert_eq!(out, (a + g).rem_euclid(16));
                    let o = UC * c;
                    for (col, v) in [(0, w0 as i64), (1, w1 as i64), (2, h), (3, a), (4, sg), (5, tv & 255), (6, tv >> 8), (7, g), (8, out)] {
                        t.seti(r, o + col, v);
                    }
                }
            }
        }
    }
    t.matrix()
}
