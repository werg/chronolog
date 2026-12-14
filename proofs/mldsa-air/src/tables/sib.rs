//! SampleInBall (FIPS 204 Algorithm 29) by offline memory checking.
//!
//! - `signs`: one row per signature splits the 8 sign bytes into 64 bits and owns bits 0..49 as
//!   byte memory.
//! - `sib_step`: one row per position byte. While `cnt < τ`, the byte `j` is accepted iff
//!   `j ≤ i = 256 − τ + cnt`. An accepted step makes three memory accesses at timestamps
//!   `3·cnt + 1..3`:
//!   - read `c[j] = v`, write it back;
//!   - read `c[i] = 0` (never written before step i), write `v`;
//!   - read `c[j]` (still `v`), write the sign `1 − 2·h[cnt]`.
//!
//!   Each read's timestamp is range-checked below its write's.
//! - `sib_mem`: one row per coefficient writes the initial `(x, 0, 0)` and reads the final
//!   `(x, c[x], t)`. It owns `−c[x] mod q` as forward-NTT input of the `−c` polynomial.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, keys, range, Trace, B, F, M, V};
use crate::layout::{Batch, Layout, MEM_PER_SIG, STEP_PER_SIG};
use crate::mldsa::{FWD_POLYS, TAU};

#[derive(Clone)]
pub struct SignsTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct StepTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct MemTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

const SIGNS_W: usize = 72;
const STEP_W: usize = 10;
const MEM_W: usize = 3;

impl Table for SignsTable {
    fn name(&self) -> &'static str {
        "sib_signs"
    }
    fn width(&self) -> usize {
        SIGNS_W
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}
impl Table for StepTable {
    fn name(&self) -> &'static str {
        "sib_step"
    }
    fn width(&self) -> usize {
        STEP_W
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}
impl Table for MemTable {
    fn name(&self) -> &'static str {
        "sib_mem"
    }
    fn width(&self) -> usize {
        MEM_W
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

impl SignsTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(3, layout.n);
        for s in 0..layout.n {
            t.setu(s, 0, keys::sib(s, 0));
            t.setu(s, 1, keys::sign(s, 0));
            t.setu(s, 2, 1);
        }
        SignsTable { prep: Arc::new(t.matrix()) }
    }
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let real = e(p[2]);
        for n in 0..8 {
            b.push_interaction(B, [e(p[0]) + ex::<AB>(n as i64), e(m[n])], cnt(real.clone(), 1));
            let mut acc = AB::Expr::ZERO;
            for bit in 0..8 {
                b.assert_bool(m[8 + 8 * n + bit]);
                acc += e(m[8 + 8 * n + bit]) * ex::<AB>(1 << bit);
            }
            b.assert_eq(e(m[n]), acc);
        }
        for t in 0..TAU {
            b.push_interaction(B, [e(p[1]) + ex::<AB>(t as i64), e(m[8 + t])], cnt(AB::Expr::ZERO - real.clone(), 1));
        }
    }
}

const J: usize = 0;
const CNT: usize = 1;
const ACT: usize = 2;
const ACC: usize = 3;
const E: usize = 4;
const SB: usize = 5;
const VAL: usize = 6;
const TA: usize = 7;
const TB: usize = 8;
const TC: usize = 9;

const P_KJ: usize = 0;
const P_FIRST: usize = 1;
const P_REAL: usize = 2;
const P_SK: usize = 3;
const P_AB: usize = 4;

impl StepTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(5, layout.n * STEP_PER_SIG);
        let h = t.height();
        for s in 0..layout.n {
            for k in 0..STEP_PER_SIG {
                let r = s * STEP_PER_SIG + k;
                t.setu(r, P_KJ, keys::sib(s, 8 + k));
                t.set(r, P_FIRST, F::from_bool(k == 0));
                t.setu(r, P_REAL, 1);
                t.setu(r, P_SK, keys::sign(s, 0));
                t.setu(r, P_AB, keys::mem(s, 0));
            }
        }
        for r in layout.n * STEP_PER_SIG..h {
            t.setu(r, P_FIRST, 1);
        }
        StepTable { prep: Arc::new(t.matrix()) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, mn, p, pn) = (&r.m, &r.mn, &r.p, &r.pn);
        let real = e(p[P_REAL]);
        let one = ex::<AB>(1);
        b.push_interaction(B, [e(p[P_KJ]), e(m[J])], cnt(real.clone(), 1));
        b.assert_bool(m[ACT]);
        b.assert_bool(m[ACC]);
        b.assert_bool(m[SB]);
        b.assert_eq(e(m[E]), e(m[ACC]) * e(m[ACT]));
        b.assert_zero(e(m[ACT]) * (one.clone() - real.clone()));
        b.when(p[P_FIRST]).assert_zero(m[CNT]);
        b.when_transition().assert_zero((one.clone() - e(pn[P_FIRST])) * (e(mn[CNT]) - e(m[CNT]) - e(m[E])));
        range(b, ex::<AB>(TAU as i64 - 1) - e(m[CNT]), 6, cnt(e(m[ACT]), 1));
        b.assert_zero((one.clone() - e(m[ACT])) * (e(m[CNT]) - ex::<AB>(TAU as i64)) * real);
        let i = e(m[CNT]) + ex::<AB>(256 - TAU as i64);
        let en = e(m[E]);
        range(b, i.clone() - e(m[J]), 8, cnt(en.clone(), 1));
        range(b, e(m[J]) - i.clone() - one.clone(), 8, cnt(e(m[ACT]) - en.clone(), 1));
        b.push_interaction(B, [e(p[P_SK]) + e(m[CNT]), e(m[SB])], cnt(en.clone(), 1));
        let sign = one.clone() - e(m[SB]) * ex::<AB>(2);
        let now = e(m[CNT]) * ex::<AB>(3);
        let aj = e(p[P_AB]) + e(m[J]);
        let ai = e(p[P_AB]) + i;
        let val = e(m[VAL]);
        let accesses = [
            (aj.clone(), val.clone(), e(m[TA]), val.clone(), 1),
            (ai, AB::Expr::ZERO, e(m[TB]), val.clone(), 2),
            (aj, val, e(m[TC]), sign, 3),
        ];
        for (addr, old, t_old, new, dt) in accesses {
            b.push_interaction(M, [addr.clone(), old, t_old.clone()], cnt(en.clone(), 1));
            b.push_interaction(M, [addr, new, now.clone() + ex::<AB>(dt)], cnt(AB::Expr::ZERO - en.clone(), 1));
            range(b, now.clone() + ex::<AB>(dt - 1) - t_old, 8, cnt(en.clone(), 1));
        }
    }
}

const P_ADDR: usize = 0;
const P_VK: usize = 1;
const P_MREAL: usize = 2;

impl MemTable {
    pub fn new(layout: &Layout) -> Self {
        let mut t = Trace::new(3, layout.n * MEM_PER_SIG);
        for s in 0..layout.n {
            for x in 0..256 {
                let r = s * 256 + x;
                t.setu(r, P_ADDR, keys::mem(s, x));
                t.setu(r, P_VK, keys::fwd(s, FWD_POLYS - 1, 0, x));
                t.setu(r, P_MREAL, 1);
            }
        }
        MemTable { prep: Arc::new(t.matrix()) }
    }
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let (m, p) = (&r.m, &r.p);
        let real = e(p[P_MREAL]);
        let (pos, neg) = (e(m[0]), e(m[1]));
        b.assert_bool(m[0]);
        b.assert_bool(m[1]);
        b.assert_zero(pos.clone() * neg.clone());
        b.push_interaction(M, [e(p[P_ADDR]), AB::Expr::ZERO, AB::Expr::ZERO], cnt(AB::Expr::ZERO - real.clone(), 1));
        b.push_interaction(M, [e(p[P_ADDR]), pos.clone() - neg.clone(), e(m[2])], cnt(real.clone(), 1));
        b.push_interaction(V, [e(p[P_VK]), neg, pos * ex::<AB>(2046)], cnt(AB::Expr::ZERO - real, 1));
    }
}

/// Main traces of the three SampleInBall tables.
pub fn traces(layout: &Layout, batch: &Batch) -> [RowMajorMatrix<F>; 3] {
    let n = layout.n;
    let mut signs = Trace::new(SIGNS_W, n);
    let mut step = Trace::new(STEP_W, n * STEP_PER_SIG);
    let mut mem_t = Trace::new(MEM_W, n * MEM_PER_SIG);
    for (s, w) in batch.wits.iter().enumerate() {
        let out = &w.sib.output;
        for (k, &byte) in out.iter().enumerate().take(8) {
            signs.setu(s, k, byte as u32);
            for bit in 0..8 {
                signs.setu(s, 8 + 8 * k + bit, (byte >> bit) as u32 & 1);
            }
        }
        let signs_word = u64::from_le_bytes(out[..8].try_into().unwrap());
        let mut mem = [(0i64, 0u32); 256];
        let mut count = 0usize;
        for k in 0..STEP_PER_SIG {
            let r = s * STEP_PER_SIG + k;
            let j = out[8 + k] as usize;
            step.setu(r, J, j as u32);
            step.setu(r, CNT, count as u32);
            if count == TAU {
                continue;
            }
            step.setu(r, ACT, 1);
            let i = 256 - TAU + count;
            if j > i {
                continue;
            }
            let sb = (signs_word >> count) & 1;
            let now = 3 * count as u32;
            let (v, ta) = mem[j];
            mem[j] = (v, now + 1);
            let (v2, tb) = mem[i];
            debug_assert_eq!(v2, 0);
            mem[i] = (v, now + 2);
            let (_, tc) = mem[j];
            mem[j] = (1 - 2 * sb as i64, now + 3);
            for (col, x) in [(ACC, 1), (E, 1), (SB, sb as u32), (TA, ta), (TB, tb), (TC, tc)] {
                step.setu(r, col, x);
            }
            step.seti(r, VAL, v);
            count += 1;
        }
        for (x, &(v, t)) in mem.iter().enumerate() {
            let r = s * 256 + x;
            debug_assert_eq!(v, w.c[x] as i64);
            mem_t.setu(r, 0, (v == 1) as u32);
            mem_t.setu(r, 1, (v == -1) as u32);
            mem_t.setu(r, 2, t);
        }
    }
    [signs.matrix(), step.matrix(), mem_t.matrix()]
}
