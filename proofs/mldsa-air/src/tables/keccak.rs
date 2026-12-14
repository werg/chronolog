//! Keccak-f[1600]: Plonky3's `keccak-air` (24 rows per permutation). Each real permutation's
//! final round row exports its 25 lanes on the `kf` bus as `(perm, lane, input limbs, output
//! limbs)`, `perm` being a preprocessed column equal to `row / 24`.

use std::borrow::Borrow;
use std::sync::Arc;

use p3_air::{Air, WindowAccess};
use p3_keccak_air::{generate_trace_rows, KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use super::{cnt, Table};
use crate::common::{ex, F, KF};
use p3_field::PrimeCharacteristicRing;

#[derive(Clone)]
pub struct KeccakTable {
    pub prep: Arc<RowMajorMatrix<F>>,
}

impl Table for KeccakTable {
    fn name(&self) -> &'static str {
        "keccak"
    }
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>> {
        Some(&self.prep)
    }
}

/// Rows of the Keccak table for `perms` permutations.
pub fn height(perms: usize) -> usize {
    (perms * NUM_ROUNDS).next_power_of_two().max(crate::common::MIN_ROWS)
}

impl KeccakTable {
    pub fn new(perms: usize) -> Self {
        let h = height(perms);
        let col = (0..h).map(|r| F::from_usize(r / NUM_ROUNDS)).collect();
        KeccakTable { prep: Arc::new(RowMajorMatrix::new(col, 1)) }
    }

    pub fn eval<AB: InteractionBuilder<F = F>>(&self, b: &mut AB) {
        KeccakAir {}.eval(b);
        let main = b.main();
        let local: &KeccakCols<AB::Var> = main.current_slice().borrow();
        let perm: AB::Expr = b.preprocessed().current_slice()[0].into();
        // keccak-air allows `export = 1` only on final-round rows.
        let export: AB::Expr = local.export.into();
        for y in 0..5 {
            for x in 0..5 {
                let mut fields = vec![perm.clone(), ex::<AB>((5 * y + x) as i64)];
                fields.extend((0..U64_LIMBS).map(|l| local.preimage[y][x][l].into()));
                fields.extend((0..U64_LIMBS).map(|l| local.a_prime_prime_prime(y, x, l).into()));
                b.push_interaction(KF, fields, cnt(AB::Expr::ZERO - export.clone(), 1));
            }
        }
    }
}

/// The trace over the given permutation inputs, exporting each one.
pub fn trace(inputs: Vec<[u64; 25]>) -> RowMajorMatrix<F> {
    let n = inputs.len();
    let mut t = generate_trace_rows::<F>(inputs, 1);
    assert_eq!(t.values.len(), height(n) * NUM_KECCAK_COLS, "keccak height");
    let w = NUM_KECCAK_COLS;
    // `export` follows the NUM_ROUNDS step flags.
    let export_col = NUM_ROUNDS;
    for p in 0..n {
        let row = p * NUM_ROUNDS + NUM_ROUNDS - 1;
        t.values[row * w + export_col] = F::ONE;
    }
    t
}
