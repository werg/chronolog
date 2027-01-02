//! Hidden proofs over the records of `docs/PROOFS_BY_DESIGN.md`. A prototype to measure and to attack: NOT REVIEWED, neither the circuit nor the hiding.
// Circuit columns are addressed by their indices, and amounts are grouped as in cents
#![allow(clippy::needless_range_loop, clippy::inconsistent_digit_grouping)]
pub mod circuit;
pub mod ffi;
pub mod list;
pub mod plan;
#[cfg(feature = "trial")]
pub mod purse;
#[cfg(feature = "trial")]
pub mod sample;
pub mod seat;
#[cfg(feature = "trial")]
pub mod thin;

pub use circuit::{Opened, Secret, ShownAir, WIDTH, trace};
use p3_baby_bear::BabyBear;
use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::PrimeCharacteristicRing;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig};
pub use plan::{Public, Shape};
use rand::SeedableRng;
use rand::rngs::StdRng;

pub type Val = BabyBear;
pub type Ch = BinomialExtensionField<Val, 4>;
type FH = SerializingHasher<Blake3>;
type Cmp = CompressionFunctionFromHasher<Blake3, 2, 32>;
pub type Mmcs = MerkleTreeHidingMmcs<Val, u8, FH, Cmp, StdRng, 2, 32, 4>;
type Dft = Radix2DitParallel<Val>;
type Chal = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
type Pcs = HidingFriPcs<Val, Dft, Mmcs, ExtensionMmcs<Val, Ch, Mmcs>, StdRng>;
pub type Config = StarkConfig<Pcs, Ch, Chal>;

fn os_rng() -> StdRng {
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).expect("the system gives no random bytes");
    StdRng::from_seed(s)
}

/// How often the table is spread out (as a power of two), how many places a proof opens, and how much work goes before they are drawn (bits).
#[derive(Clone, Copy, Debug)]
pub struct Params { pub log_blowup: usize, pub queries: usize, pub work: usize }
/// At least 100 bits proven for every shape here (`shown sec`). The only setting a checker takes, for all sizes; others are for measuring.
pub const PARAMS: Params = Params { log_blowup: 4, queries: 46, work: 16 };
impl Params {
    /// The steps of a table, a power of two. A column has as many random values as the table has rows, 8 a step. What a proof shows of it takes
    /// two for each place it opens and for each of the 4 parts of its two points, by the library's own count (`check_hiding_budget`).
    pub fn steps(self, shape: Shape) -> usize { shape.plan().len().max((2 * (4 * 2 + self.queries)).div_ceil(8)).next_power_of_two() }
}
pub fn fri(params: Params) -> FriParameters<ExtensionMmcs<Val, Ch, Mmcs>> {
    let mmcs = Mmcs::new(FH::new(Blake3), Cmp::new(Blake3), 3, os_rng());
    FriParameters {
        log_blowup: params.log_blowup, log_final_poly_len: 0, max_log_arity: 3, num_queries: params.queries,
        batch_proof_of_work_bits: 16, commit_proof_of_work_bits: 8, query_proof_of_work_bits: params.work, mmcs: ExtensionMmcs::new(mmcs),
    }
}
pub fn config(params: Params, shape: Shape, public: &Public) -> Config {
    // shape and purpose go first, so a proof of one shape or for one purpose is none of another.
    // For seat shapes, context[28..32] is replaced by seat_u32_le inside TAG, so bind those 4 bytes in the transcript too.
    let mut start = format!("chronolog/shown/v1 {shape:?} ").into_bytes();
    if shape.seat() { start.extend_from_slice(&public.context[28..32]); }
    config_from(params, start, &public.purpose)
}
fn config_from(params: Params, mut start: Vec<u8>, purpose: &[u8; 32]) -> Config {
    let mmcs = Mmcs::new(FH::new(Blake3), Cmp::new(Blake3), 3, os_rng());
    let pcs = Pcs::new(Dft::default(), mmcs, fri(params), 4, os_rng());
    start.extend(purpose);
    StarkConfig::new(pcs, Chal::new(HashChallenger::new(start, Blake3)))
}
fn values(public: &Public) -> Vec<Val> {
    public.limbs().into_iter().map(Val::from_u32).collect()
}

/// The library refuses to prove only if the parameters do not hide enough. That is a mistake in here, so it stops with the reason.
pub fn prove_table(shape: Shape, public: &Public, table: RowMajorMatrix<Val>) -> Vec<u8> { prove_with(PARAMS, shape, public, table) }
pub fn prove_with(params: Params, shape: Shape, public: &Public, table: RowMajorMatrix<Val>) -> Vec<u8> {
    let proof = p3_uni_stark::prove(&config(params, shape, public), &ShownAir::<Val>::new(shape, params.steps(shape)), table, &values(public)).unwrap_or_else(|e| panic!("{shape:?}: {e}"));
    postcard::to_allocvec(&proof).expect("a proof can be written down")
}
/// Proves, or gives bytes that no checker takes if the statement is false.
pub fn prove(shape: Shape, public: &Public, secret: &Secret) -> Vec<u8> {
    prove_table(shape, public, trace(shape, public, secret).0)
}
pub fn verify(shape: Shape, public: &Public, proof: &[u8]) -> bool { verify_with(PARAMS, shape, public, proof) }
pub fn verify_with(params: Params, shape: Shape, public: &Public, proof: &[u8]) -> bool {
    if !public.fits(shape) { return false; }
    let Ok((proof, rest)) = postcard::take_from_bytes::<Proof<Config>>(proof) else { return false };
    let rows = 8 * params.steps(shape);
    // one more bit for the hiding rows
    rest.is_empty() && proof.degree_bits == rows.ilog2() as usize + 1
        && p3_uni_stark::verify(&config(params, shape, public), &ShownAir::<Val>::new(shape, params.steps(shape)), &proof, &values(public)).is_ok()
}

/// Whether a table satisfies the constraints on `rows`, asked directly, without a proof. For tests: it says what a checker would say, but shows nothing to anybody.
pub fn satisfied(shape: Shape, public: &Public, table: &RowMajorMatrix<Val>, rows: impl Iterator<Item = usize>) -> bool {
    use p3_air::{Air, BaseAir, DebugConstraintBuilder};
    use p3_matrix::dense::RowMajorMatrixView;
    use p3_matrix::stack::ViewPair;
    let air = ShownAir::<Val>::new(shape, table.values.len() / WIDTH / 8);
    let values = values(public);
    let height = table.values.len() / WIDTH;
    let row = |r: usize| RowMajorMatrixView::new_row(&table.values[r * WIDTH..][..WIDTH]);
    rows.into_iter().all(|r| {
        let periodic = air.periodic_values(r);
        let none = || RowMajorMatrixView::new(&[], 0);
        let mut b = DebugConstraintBuilder::<Val>::new(r, ViewPair::new(row(r), row((r + 1) % height)), ViewPair::new(none(), none()), &values,
            Val::from_bool(r == 0), Val::from_bool(r == height - 1), Val::from_bool(r != height - 1), &periodic);
        air.eval(&mut b);
        b.failures().is_empty()
    })
}
