//! NTT butterflies and the pointwise products.
//!
//! A butterfly row takes `u`, `v` from the `V` bus and owns two outputs, each
//! `(c1·u + c2·v) mod q` for preprocessed constants: the forward butterfly is `(1, ζ)`, `(1, q−ζ)`;
//! the inverse one `(1, 1)`, `(ζ', q−ζ')`, times 256⁻¹ on the last layer. The pointwise row computes
//! `ŵ_i[k] = Σ_j Â_ij[k]·ẑ_j[k] + (−ĉ)[k]·t̂1_i[k] mod q` as one six-term inner product.
//!
//! The forward NTTs of `t1·2^d` run once per key group (under the leader's keys); their
//! outputs are used by the pointwise rows of every signature of the group, as are the leader's
//! `Â` coefficients.

use std::sync::Arc;

use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, ip_constraints, rows, Table, Term};
use crate::common::{ip_witness, keys, limbs, Trace, F, V};
use crate::layout::{Batch, Layout, BFLY_PER_KEY, BFLY_PER_SIG, PW_PER_SIG};
use crate::mldsa::{ntt_schedule, Butterfly, FWD_POLYS, K, L};

// Butterfly main columns.
const U0: usize = 0;
const U1: usize = 1;
const V0: usize = 2;
const V1: usize = 3;
const OU: usize = 4; // k0 k1 r0 r1 c0 c1
const OV: usize = 10;
const BW: usize = 16;
// Butterfly preprocessed columns.
const P_KU: usize = 0;
const P_KV: usize = 1;
const P_KOU: usize = 2;
const P_KOV: usize = 3;
const P_MOU: usize = 4;
const P_MOV: usize = 5;
const P_CU: usize = 6; // c1 lo, c1 hi, c2 lo, c2 hi
const P_CV: usize = 10;
const P_ACTIVE: usize = 14;
const BPW: usize = 15;

/// Uses of a forward stage-8 value: z and -c feed all six rows of the product, t1 one row per
/// signature of its key group.
fn fwd_out_uses(p: usize, per_key: usize) -> i64 {
    if is_t1(p) {
        per_key as i64
    } else {
        K as i64
    }
}

/// Forward polynomial `p` is `t1_i·2^d` (key-derived).
fn is_t1(p: usize) -> bool {
    (L..L + K).contains(&p)
}

struct BflyRow {
    s: usize,
    forward: bool,
    poly: usize,
    bf: Butterfly,
}

/// Per signature: the forward NTTs (t1 only on a key group's leader), then the inverse NTTs.
fn bfly_rows(layout: &Layout) -> Vec<BflyRow> {
    let fs = ntt_schedule(true);
    let is = ntt_schedule(false);
    let mut v = Vec::with_capacity(layout.n * BFLY_PER_SIG + layout.keys() * BFLY_PER_KEY);
    for s in 0..layout.n {
        for poly in 0..FWD_POLYS {
            if is_t1(poly) && layout.lead(s) != s {
                continue;
            }
            v.extend(fs.iter().map(|&bf| BflyRow { s, forward: true, poly, bf }));
        }
        for poly in 0..K {
            v.extend(is.iter().map(|&bf| BflyRow { s, forward: false, poly, bf }));
        }
    }
    v
}

#[derive(Clone)]
pub struct BflyTable {
    pub prep: Arc<RowMajorMatrix<F>>,
    /// Per-row bound on an output's owner count: K, or the key group size for `t̂1`.
    pub out_weight: u32,
}

impl Table for BflyTable {
    fn name(&self) -> &'static str {
        "bfly"
    }
    fn width(&self) -> usize {
        BW
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

impl BflyTable {
    pub fn new(layout: &Layout) -> Self {
        let rs = bfly_rows(layout);
        let mut t = Trace::new(BPW, rs.len());
        for (r, row) in rs.iter().enumerate() {
            let (s, p, bf) = (row.s, row.poly, row.bf);
            let key = |stage, idx| if row.forward { keys::fwd(s, p, stage, idx) } else { keys::inv(s, p, stage, idx) };
            t.setu(r, P_KU, key(bf.layer, bf.a));
            t.setu(r, P_KV, key(bf.layer, bf.b));
            t.setu(r, P_KOU, key(bf.layer + 1, bf.a));
            t.setu(r, P_KOV, key(bf.layer + 1, bf.b));
            let uses = if bf.layer < 7 || !row.forward { 1 } else { fwd_out_uses(p, layout.per_key) };
            t.seti(r, P_MOU, -uses);
            t.seti(r, P_MOV, -uses);
            for (base, (c1, c2)) in [(P_CU, bf.cu), (P_CV, bf.cv)] {
                let (a, b) = limbs(c1);
                let (c, d) = limbs(c2);
                t.setu(r, base, a);
                t.setu(r, base + 1, b);
                t.setu(r, base + 2, c);
                t.setu(r, base + 3, d);
            }
            t.setu(r, P_ACTIVE, 1);
        }
        BflyTable { prep: Arc::new(t.matrix()), out_weight: (K as u32).max(layout.per_key as u32) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let active = e(p[P_ACTIVE]);
        b.push_interaction(V, [e(p[P_KU]), e(m[U0]), e(m[U1])], cnt(active.clone(), 1));
        b.push_interaction(V, [e(p[P_KV]), e(m[V0]), e(m[V1])], cnt(active, 1));
        for (oc, pc, pk, pm) in [(OU, P_CU, P_KOU, P_MOU), (OV, P_CV, P_KOV, P_MOV)] {
            let terms: [Term<AB::Expr>; 2] = [
                (e(p[pc]), e(p[pc + 1]), e(m[U0]), e(m[U1])),
                (e(p[pc + 2]), e(p[pc + 3]), e(m[V0]), e(m[V1])),
            ];
            let w = core::array::from_fn(|i| e(m[oc + i]));
            ip_constraints(b, &terms, w, 12, 14, 14);
            b.push_interaction(V, [e(p[pk]), e(m[oc + 2]), e(m[oc + 3])], cnt(e(p[pm]), self.out_weight));
        }
    }
}

fn set_ip(t: &mut Trace, r: usize, col: usize, w: [i64; 6]) {
    for (i, x) in w.into_iter().enumerate() {
        t.seti(r, col + i, x);
    }
}

pub fn bfly_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let rs = bfly_rows(layout);
    let mut t = Trace::new(BW, rs.len());
    for (r, row) in rs.iter().enumerate() {
        let w = &batch.wits[row.s];
        let st = if row.forward { &w.fwd[row.poly] } else { &w.inv[row.poly] };
        let bf = row.bf;
        let (u, v) = (st[bf.layer][bf.a], st[bf.layer][bf.b]);
        let (u0, u1) = limbs(u);
        let (v0, v1) = limbs(v);
        t.setu(r, U0, u0);
        t.setu(r, U1, u1);
        t.setu(r, V0, v0);
        t.setu(r, V1, v1);
        let wu = ip_witness(&[(bf.cu.0, u), (bf.cu.1, v)]);
        let wv = ip_witness(&[(bf.cv.0, u), (bf.cv.1, v)]);
        debug_assert_eq!((wu[2] + 4096 * wu[3]) as u32, st[bf.layer + 1][bf.a]);
        debug_assert_eq!((wv[2] + 4096 * wv[3]) as u32, st[bf.layer + 1][bf.b]);
        set_ip(&mut t, r, OU, wu);
        set_ip(&mut t, r, OV, wv);
    }
    t.matrix()
}

// Pointwise main: 6 pairs of (a0, a1, b0, b1), then k0 k1 r0 r1 c0 c1.
const PWW: usize = 24 + 6;
// Pointwise preprocessed: 12 input keys (a_m, b_m alternating), the output key, active.
const P_POUT: usize = 12;
const P_PACT: usize = 13;
const PPW: usize = 14;

/// Signature `s` (key group led by `lead`): `Â` and `t̂1` are the leader's, `ẑ` and `−ĉ` its own.
fn pw_keys(s: usize, lead: usize, i: usize, k: usize) -> ([u32; 12], u32) {
    let mut ks = [0u32; 12];
    for j in 0..L {
        ks[2 * j] = keys::ahat(lead, i, j, k);
        ks[2 * j + 1] = keys::fwd(s, j, 8, k);
    }
    ks[10] = keys::fwd(s, FWD_POLYS - 1, 8, k);
    ks[11] = keys::fwd(lead, L + i, 8, k);
    (ks, keys::inv(s, i, 0, k))
}

#[derive(Clone)]
pub struct PwTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

impl Table for PwTable {
    fn name(&self) -> &'static str {
        "pointwise"
    }
    fn width(&self) -> usize {
        PWW
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

impl PwTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(PPW, layout.n * PW_PER_SIG);
        for s in 0..layout.n {
            for i in 0..K {
                for k in 0..256 {
                    let r = s * PW_PER_SIG + i * 256 + k;
                    let (ks, out) = pw_keys(s, layout.lead(s), i, k);
                    for (c, key) in ks.iter().enumerate() {
                        t.setu(r, c, *key);
                    }
                    t.setu(r, P_POUT, out);
                    t.setu(r, P_PACT, 1);
                }
            }
        }
        PwTable { prep: Arc::new(t.matrix()) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let act = e(p[P_PACT]);
        let mut terms: Vec<Term<AB::Expr>> = Vec::with_capacity(6);
        for t in 0..6 {
            let c = 4 * t;
            b.push_interaction(V, [e(p[2 * t]), e(m[c]), e(m[c + 1])], cnt(act.clone(), 1));
            b.push_interaction(V, [e(p[2 * t + 1]), e(m[c + 2]), e(m[c + 3])], cnt(act.clone(), 1));
            terms.push((e(m[c]), e(m[c + 1]), e(m[c + 2]), e(m[c + 3])));
        }
        let w = core::array::from_fn(|i| e(m[24 + i]));
        ip_constraints(b, &terms, w, 14, 15, 15);
        b.push_interaction(V, [e(p[P_POUT]), e(m[26]), e(m[27])], cnt(AB::Expr::ZERO - act, 1));
    }
}

/// Each signature's own `Â` and `t̂1` values: equal to its leader's when the group shares a key,
/// and otherwise unbalanced against the leader's owners.
pub fn pw_trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(PWW, layout.n * PW_PER_SIG);
    for (s, w) in batch.wits.iter().enumerate() {
        for i in 0..K {
            for k in 0..256 {
                let r = s * PW_PER_SIG + i * 256 + k;
                let mut pairs = [(0u32, 0u32); 6];
                for (j, pair) in pairs.iter_mut().enumerate().take(L) {
                    *pair = (w.a_hat[i][j][k], w.fwd[j][8][k]);
                }
                pairs[5] = (w.fwd[FWD_POLYS - 1][8][k], w.fwd[L + i][8][k]);
                for (tn, &(a, bb)) in pairs.iter().enumerate() {
                    let (a0, a1) = limbs(a);
                    let (b0, b1) = limbs(bb);
                    t.setu(r, 4 * tn, a0);
                    t.setu(r, 4 * tn + 1, a1);
                    t.setu(r, 4 * tn + 2, b0);
                    t.setu(r, 4 * tn + 3, b1);
                }
                let wit = ip_witness(&pairs);
                debug_assert_eq!((wit[2] + 4096 * wit[3]) as u32, w.inv[i][0][k]);
                set_ip(&mut t, r, 24, wit);
            }
        }
    }
    t.matrix()
}
