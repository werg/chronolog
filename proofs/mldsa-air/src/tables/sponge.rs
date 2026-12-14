//! SHAKE sponges, one row per (sponge run, lane, Keccak-f call), lane-major within a run so a
//! lane's consecutive calls sit on consecutive rows.
//!
//! Main columns, 8 bytes each: `in` (the lane entering Keccak-f), `out` (the lane leaving it),
//! `prev` (the lane before absorbing: zero on a run's first call, else the previous row's `out`)
//! and `blk` (the absorbed bytes; constant zero for squeezes and capacity lanes).
//!
//! - `in = prev ⊕ blk` per byte through the XOR table, which also range-checks all three;
//! - `out` bytes are range-checked to 8 bits;
//! - the row takes `(perm, lane, in limbs, out limbs)` from the `kf` bus, so the 25 lanes of a
//!   call are the 25 lanes of one Keccak-f permutation;
//! - `blk[b]` is byte memory `(key_in[b], blk[b])` with the preprocessed count (owner, use or
//!   constant zero), and `out[b]` is byte memory `(out_base + b, out[b])` with its count;
//! - on the statement call, lane `l < 8` binds `out` to public values `8l..8l+8`.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, f, keys, range1, Trace, B, F, KF, XOR};
use crate::layout::{Batch, Layout, SLOTS};
use crate::mldsa::state_bytes;

pub const LANES: usize = 25;

pub const IN: usize = 0;
pub const OUT: usize = 8;
pub const PREV: usize = 16;
pub const BLK: usize = 24;
pub const WIDTH: usize = 32;

pub const P_FIRST: usize = 0;
pub const P_REAL: usize = 1;
pub const P_PERM: usize = 2;
pub const P_LANE: usize = 3;
pub const P_OUTBASE: usize = 4;
pub const P_KEYIN: usize = 5;
pub const P_MIN: usize = P_KEYIN + 8;
pub const P_MOUT: usize = P_MIN + 8;
/// `P_DIGEST + l`: this is lane `l` of the statement's final call.
pub const P_DIGEST: usize = P_MOUT + 8;
pub const P_WIDTH: usize = P_DIGEST + 8;

/// One table row: (spec row index, which is also the permutation id, lane).
pub fn lane_rows(layout: &Layout) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(layout.sponge.len() * LANES);
    let mut start = 0;
    while start < layout.sponge.len() {
        let mut end = start + 1;
        while end < layout.sponge.len() && !layout.sponge[end].first {
            end += 1;
        }
        for lane in 0..LANES {
            for r in start..end {
                out.push((r, lane));
            }
        }
        start = end;
    }
    out
}

#[derive(Clone)]
pub struct SpongeTable {
    pub prep: Arc<RowMajorMatrix<F>>,
    /// Per-row bound on an output count: 64, or the key group size (a `tr` byte's uses).
    pub out_weight: u32,
}

impl Table for SpongeTable {
    fn name(&self) -> &'static str {
        "sponge"
    }
    fn width(&self) -> usize {
        WIDTH
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
    fn num_public_values(&self) -> usize {
        64
    }
}

impl SpongeTable {
    pub fn new(layout: &Layout) -> Self {
        let lr = lane_rows(layout);
        let mut t = Trace::new(P_WIDTH, lr.len());
        let h = t.height();
        for r in 0..h {
            let Some(&(s, lane)) = lr.get(r) else {
                // Padding rows start no chain and touch no bus but the unconditional XOR/range
                // lookups, which all-zero rows satisfy.
                t.set(r, P_FIRST, F::ONE);
                continue;
            };
            let row = &layout.sponge[s];
            t.set(r, P_FIRST, F::from_bool(row.first));
            t.set(r, P_REAL, F::ONE);
            t.setu(r, P_PERM, s as u32);
            t.setu(r, P_LANE, lane as u32);
            t.setu(r, P_OUTBASE, row.out_base + 8 * lane as u32);
            for b in 0..8 {
                let slot = 8 * lane + b;
                if slot < SLOTS {
                    t.setu(r, P_KEYIN + b, row.key_in[slot]);
                    t.seti(r, P_MIN + b, row.m_in[slot] as i64);
                    t.seti(r, P_MOUT + b, row.m_out[slot] as i64);
                } else {
                    // Capacity bytes absorb the constant zero.
                    t.setu(r, P_KEYIN + b, keys::konst(0));
                    t.seti(r, P_MIN + b, 1);
                }
            }
            if row.digest && lane < 8 {
                t.set(r, P_DIGEST + lane, F::ONE);
            }
        }
        SpongeTable { prep: Arc::new(t.matrix()), out_weight: 64.max(layout.per_key as u32) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let (m, mn, p, pn) = (&r.m, &r.mn, &r.p, &r.pn);
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|&v| v.into()).collect();
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        for s in 0..8 {
            b.push_interaction(XOR, [e(m[PREV + s]), e(m[BLK + s]), e(m[IN + s])], 1);
            range1(b, e(m[OUT + s]), 8);
            b.when(p[P_FIRST]).assert_zero(m[PREV + s]);
            b.when_transition().assert_zero((ex::<AB>(1) - e(pn[P_FIRST])) * (e(mn[PREV + s]) - e(m[OUT + s])));
            b.push_interaction(B, [e(p[P_KEYIN + s]), e(m[BLK + s])], cnt(e(p[P_MIN + s]), 64));
            b.push_interaction(B, [e(p[P_OUTBASE]) + ex::<AB>(s as i64), e(m[OUT + s])], cnt(e(p[P_MOUT + s]), self.out_weight));
        }
        let limbs = |base: usize| (0..4).map(move |l| e(m[base + 2 * l]) + e(m[base + 2 * l + 1]) * ex::<AB>(256));
        let mut fields = vec![e(p[P_PERM]), e(p[P_LANE])];
        fields.extend(limbs(IN));
        fields.extend(limbs(OUT));
        b.push_interaction(KF, fields, cnt(e(p[P_REAL]), 1));
        for l in 0..8 {
            for s in 0..8 {
                b.when(p[P_DIGEST + l]).assert_eq(e(m[OUT + s]), pv[8 * l + s].clone());
            }
        }
    }
}

pub fn trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let lr = lane_rows(layout);
    let mut t = Trace::new(WIDTH, lr.len());
    for (r, &(s, lane)) in lr.iter().enumerate() {
        let row = &layout.sponge[s];
        let run = batch.run(row.run);
        let perm = &run.perms[row.perm];
        let inb = state_bytes(&perm.input);
        let outb = state_bytes(&perm.output);
        let prev = if row.perm == 0 { [0u8; 200] } else { state_bytes(&run.perms[row.perm - 1].output) };
        let blk = &run.blocks[row.perm];
        let tr = t.row_mut(r);
        for b in 0..8 {
            let i = 8 * lane + b;
            tr[IN + b] = f(inb[i] as u32);
            tr[OUT + b] = f(outb[i] as u32);
            tr[PREV + b] = f(prev[i] as u32);
            tr[BLK + b] = f(*blk.get(i).unwrap_or(&0) as u32);
        }
    }
    t.matrix()
}
