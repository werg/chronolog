//! Keccak-f[1600]: Plonky3's `keccak-air` (24 rows per permutation), exporting each real
//! permutation's `(input, output)` limbs on the `kf` bus from its final round row.

use std::borrow::Borrow;
use std::sync::Arc;

use p3_air::{Air, WindowAccess};
use p3_keccak_air::{generate_trace_rows, KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, Table};
use crate::common::{F, KF};
use p3_field::PrimeCharacteristicRing;

#[derive(Clone)]
pub struct KeccakTable;

impl Table for KeccakTable {
    fn name(&self) -> &'static str {
        "keccak"
    }
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        None
    }
}

impl KeccakTable {
    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        KeccakAir {}.eval(b);
        let main = b.main();
        let local: &KeccakCols<AB::Var> = main.current_slice().borrow();
        let mut fields: Vec<AB::Expr> = Vec::with_capacity(200);
        for y in 0..5 {
            for x in 0..5 {
                for limb in 0..U64_LIMBS {
                    fields.push(local.preimage[y][x][limb].into());
                }
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                for limb in 0..U64_LIMBS {
                    fields.push(local.a_prime_prime_prime(y, x, limb).into());
                }
            }
        }
        // keccak-air allows `export = 1` only on final-round rows.
        let export: AB::Expr = local.export.into();
        b.push_interaction(KF, fields, cnt(AB::Expr::ZERO - export, 1));
    }
}

/// The trace over the given permutation inputs, exporting each one.
pub fn trace(inputs: Vec<[u64; 25]>) -> RowMajorMatrix<F> {
    let n = inputs.len();
    let mut t = generate_trace_rows::<F>(inputs, 1);
    let w = NUM_KECCAK_COLS;
    // `export` follows the NUM_ROUNDS step flags.
    let export_col = NUM_ROUNDS;
    for p in 0..n {
        let row = p * NUM_ROUNDS + NUM_ROUNDS - 1;
        t.values[row * w + export_col] = F::ONE;
    }
    t
}
