//! SHAKE sponges, one row per Keccak-f call.
//!
//! Main columns: `in` bytes (168) and capacity limbs (16), `out` bytes and capacity limbs, `prev`
//! (the state's first 168 bytes before absorbing: zero on a sponge's first row, else the previous
//! row's `out`) and `blk` (the absorbed block, zero for squeezes and on SHAKE256 capacity bytes).
//!
//! - `in = prev ⊕ blk` per byte through the XOR table, which also range-checks all three;
//! - `out` bytes are range-checked to 8 bits;
//! - the row takes `(in, out)` from the `kf` bus;
//! - `blk[b]` is byte memory `(key_in[b], blk[b])` with the preprocessed count (owner, use or
//!   constant), and `out[b]` is byte memory `(out_base + b, out[b])` with its count;
//! - the statement row binds `out[0..64]` to the 64 public values.

use std::sync::Arc;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, rows, Table};
use crate::common::{ex, f, fi, range1, Trace, B, F, KF, XOR};
use crate::layout::{Batch, Layout, SLOTS};
use crate::mldsa::state_bytes;

pub const IN: usize = 0;
pub const INCAP: usize = IN + SLOTS;
pub const OUT: usize = INCAP + 16;
pub const OUTCAP: usize = OUT + SLOTS;
pub const PREV: usize = OUTCAP + 16;
pub const BLK: usize = PREV + SLOTS;
pub const WIDTH: usize = BLK + SLOTS;

pub const P_FIRST: usize = 0;
pub const P_REAL: usize = 1;
pub const P_DIGEST: usize = 2;
pub const P_OUTBASE: usize = 3;
pub const P_KEYIN: usize = 4;
pub const P_MIN: usize = P_KEYIN + SLOTS;
pub const P_MOUT: usize = P_MIN + SLOTS;
pub const P_WIDTH: usize = P_MOUT + SLOTS;

#[derive(Clone)]
pub struct SpongeTable {
    pub prep: Arc<RowMajorMatrix<F>>,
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
        let mut t = Trace::new(P_WIDTH, layout.sponge.len());
        let h = t.height();
        for r in 0..h {
            match layout.sponge.get(r) {
                Some(row) => {
                    t.set(r, P_FIRST, F::from_bool(row.first));
                    t.set(r, P_REAL, F::ONE);
                    t.set(r, P_DIGEST, F::from_bool(row.digest));
                    t.setu(r, P_OUTBASE, row.out_base);
                    for s in 0..SLOTS {
                        t.setu(r, P_KEYIN + s, row.key_in[s]);
                        t.seti(r, P_MIN + s, row.m_in[s] as i64);
                        t.seti(r, P_MOUT + s, row.m_out[s] as i64);
                    }
                }
                // Padding rows start no chain and touch no bus.
                None => t.set(r, P_FIRST, F::ONE),
            }
        }
        SpongeTable { prep: Arc::new(t.matrix()) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let (m, mn, p, pn) = (&r.m, &r.mn, &r.p, &r.pn);
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|&v| v.into()).collect();
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        for s in 0..SLOTS {
            b.push_interaction(XOR, [e(m[PREV + s]), e(m[BLK + s]), e(m[IN + s])], 1);
            range1(b, e(m[OUT + s]), 8);
            b.when(p[P_FIRST]).assert_zero(m[PREV + s]);
            b.when_transition().assert_zero((ex::<AB>(1) - e(pn[P_FIRST])) * (e(mn[PREV + s]) - e(m[OUT + s])));
            b.push_interaction(B, [e(p[P_KEYIN + s]), e(m[BLK + s])], cnt(e(p[P_MIN + s]), 64));
            b.push_interaction(B, [e(p[P_OUTBASE]) + ex::<AB>(s as i64), e(m[OUT + s])], cnt(e(p[P_MOUT + s]), 64));
        }
        for l in 0..16 {
            b.when(p[P_FIRST]).assert_zero(m[INCAP + l]);
            b.when_transition().assert_zero((ex::<AB>(1) - e(pn[P_FIRST])) * (e(mn[INCAP + l]) - e(m[OUTCAP + l])));
        }
        let pack = |base: usize, cap: usize| -> Vec<AB::Expr> {
            let mut v: Vec<AB::Expr> = (0..84).map(|l| e(m[base + 2 * l]) + e(m[base + 2 * l + 1]) * ex::<AB>(256)).collect();
            v.extend((0..16).map(|l| e(m[cap + l])));
            v
        };
        let mut fields = pack(IN, INCAP);
        fields.extend(pack(OUT, OUTCAP));
        b.push_interaction(KF, fields, cnt(e(p[P_REAL]), 1));
        for (s, v) in pv.iter().enumerate() {
            b.when(p[P_DIGEST]).assert_eq(e(m[OUT + s]), v.clone());
        }
    }
}

pub fn trace(layout: &Layout, batch: &Batch) -> RowMajorMatrix<F> {
    let mut t = Trace::new(WIDTH, layout.sponge.len());
    for (r, row) in layout.sponge.iter().enumerate() {
        let run = batch.run(row.run);
        let perm = &run.perms[row.perm];
        let inb = state_bytes(&perm.input);
        let outb = state_bytes(&perm.output);
        let prev = if row.perm == 0 { [0u8; 200] } else { state_bytes(&run.perms[row.perm - 1].output) };
        let blk = &run.blocks[row.perm];
        let tr = t.row_mut(r);
        for s in 0..SLOTS {
            tr[IN + s] = f(inb[s] as u32);
            tr[OUT + s] = f(outb[s] as u32);
            tr[PREV + s] = f(prev[s] as u32);
            tr[BLK + s] = f(*blk.get(s).unwrap_or(&0) as u32);
        }
        for l in 0..16 {
            let limb = |b: &[u8; 200]| b[168 + 2 * l] as u32 | (b[169 + 2 * l] as u32) << 8;
            tr[INCAP + l] = f(limb(&inb));
            tr[OUTCAP + l] = f(limb(&outb));
        }
        let _ = fi;
    }
    t.matrix()
}
