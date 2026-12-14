//! Fixed lookup tables: range `(v, bits)`, byte XOR `(a, b, a^b)` and byte constants
//! `(CONST + v, v)`. Each provides its preprocessed rows with a free multiplicity column.

use std::sync::Arc;

use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use super::{rows, Table};
use crate::common::{keys, Trace, B, F, RANGE, XOR};
use p3_field::PrimeCharacteristicRing;

pub const RANGE_MAX_BITS: u32 = 16;

/// Row of `(v, bits)` in the range table.
pub fn range_row(v: u32, bits: u32) -> usize {
    debug_assert!(bits <= RANGE_MAX_BITS && v < 1 << bits, "range {v} {bits}");
    ((1usize << bits) - 1) + v as usize
}

#[derive(Clone)]
pub struct RangeTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct XorTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}
#[derive(Clone)]
pub struct ConstTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

macro_rules! table_impl {
    ($t:ty, $name:expr) => {
        impl Table for $t {
            fn name(&self) -> &'static str {
                $name
            }
            fn width(&self) -> usize {
                1
            }
            fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
                Some(&self.prep)
            }
        }
    };
}
table_impl!(RangeTable, "range");
table_impl!(XorTable, "xor");
table_impl!(ConstTable, "const");

impl RangeTable {
    pub fn new() -> Self {
        let mut t = Trace::new(2, 1 << (RANGE_MAX_BITS + 1));
        for bits in 0..=RANGE_MAX_BITS {
            for v in 0..1u32 << bits {
                let r = range_row(v, bits);
                t.setu(r, 0, v);
                t.setu(r, 1, bits);
            }
        }
        // The last row repeats (0, 0).
        RangeTable { prep: Arc::new(t.matrix()) }
    }
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        b.push_interaction(RANGE, [e(r.p[0]), e(r.p[1])], Count::provided(AB::Expr::ZERO - e(r.m[0])));
    }
}

impl Default for RangeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl XorTable {
    pub fn new() -> Self {
        let mut t = Trace::new(3, 1 << 16);
        for a in 0..256u32 {
            for c in 0..256u32 {
                let r = (a * 256 + c) as usize;
                t.setu(r, 0, a);
                t.setu(r, 1, c);
                t.setu(r, 2, a ^ c);
            }
        }
        XorTable { prep: Arc::new(t.matrix()) }
    }
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        b.push_interaction(XOR, [e(r.p[0]), e(r.p[1]), e(r.p[2])], Count::provided(AB::Expr::ZERO - e(r.m[0])));
    }
}

impl Default for XorTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConstTable {
    pub fn new() -> Self {
        let mut t = Trace::new(2, 256);
        for v in 0..256u32 {
            t.setu(v as usize, 0, keys::konst(v as u8));
            t.setu(v as usize, 1, v);
        }
        ConstTable { prep: Arc::new(t.matrix()) }
    }
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        let r = rows(b);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        b.push_interaction(B, [e(r.p[0]), e(r.p[1])], Count::provided(AB::Expr::ZERO - e(r.m[0])));
    }
}

impl Default for ConstTable {
    fn default() -> Self {
        Self::new()
    }
}
