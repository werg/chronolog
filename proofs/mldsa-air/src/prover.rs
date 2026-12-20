//! Setup, proving and verification of a batch.

use p3_air::symbolic::AirLayout;
use p3_batch_stark::common::{GlobalPreprocessed, PreprocessedInstanceMeta};
use p3_batch_stark::symbolic::get_log_num_quotient_chunks_for_domain;
use p3_batch_stark::{
    prove_batch, verify_batch, BatchProof, CommonData, ProverData, ProverOnlyData, StarkInstance,
};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_lookup::LogUpGadget;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, Poseidon2KoalaBear};
use p3_lookup::traits::LookupTraceBuilder;
use p3_lookup::{Kind, Lookups};
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::VerticalPair;
use p3_matrix::Matrix;
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::common::{keys, B, EF, F, RANGE, XOR};
use crate::layout::{Batch, Layout, Shape};
use crate::mldsa::{witness, Reject};
use crate::tables::{self, MlDsaAir};

type Perm = Poseidon2KoalaBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs = MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash, Compress, 2, 8>;
type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
/// Salt elements per hidden Merkle leaf: 4 × 31 bits.
const SALT: usize = 4;
type HidingValMmcs =
    MerkleTreeHidingMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash, Compress, StdRng, 2, 8, SALT>;
type HidingChallengeMmcs = ExtensionMmcs<F, EF, HidingValMmcs>;
type Challenger = DuplexChallenger<F, Perm, 16, 8>;
type Dft = Radix2DitParallel<F>;
type PublicPcs = TwoAdicFriPcs<F, Dft, ValMmcs, ChallengeMmcs>;
type ZkPcs = HidingFriPcs<F, Dft, HidingValMmcs, HidingChallengeMmcs, StdRng>;
/// Non-hiding configuration: openings reveal trace values (pk, signature bytes).
pub type PublicConfig = StarkConfig<PublicPcs, EF, Challenger>;
/// Hiding configuration: salted Merkle leaves, randomized traces and quotient.
pub type ZkConfig = StarkConfig<ZkPcs, EF, Challenger>;

/// A named, fixed parameter set. A proof names its set by `id`; a verifier accepts only the
/// sets in [`Params::ALL`], so neither the mode nor the FRI parameters are prover-chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub id: u8,
    pub name: &'static str,
    /// Hiding (zero-knowledge) proof. `false` is the explicit opt-in for public data.
    pub zk: bool,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow: usize,
    pub commit_pow: usize,
    pub lookup_pow: usize,
    /// Grinding before the opening-batching challenge.
    pub batch_pow: usize,
    /// Grinding before the out-of-domain point.
    pub ood_pow: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
    pub cap_height: usize,
    /// Fraction-pin degree floor for same-bus LogUp packing (0: only the free budget).
    pub lookup_budget: usize,
}

impl Params {
    /// Default: hiding, rate 1/4, 50 queries, 16 bits of grinding at every challenge.
    /// About 100 conjectured and 66 proven bits (see `security`).
    pub const ZK: Params = Params {
        id: 1,
        name: "zk-b2",
        zk: true,
        log_blowup: 2,
        num_queries: 50,
        query_pow: 16,
        commit_pow: 0,
        lookup_pow: 16,
        batch_pow: 16,
        ood_pow: 16,
        max_log_arity: 3,
        log_final_poly_len: 0,
        cap_height: 0,
        lookup_budget: 0,
    };
    /// Hiding, rate 1/8, 34 queries: same security, smaller proofs, twice the prover memory.
    pub const ZK_COMPACT: Params = Params { id: 2, name: "zk-b3", log_blowup: 3, num_queries: 34, ..Params::ZK };
    /// Explicit opt-in for public data: no hiding, rate 1/4.
    pub const PUBLIC: Params = Params { id: 3, name: "public-b2", zk: false, ..Params::ZK };
    /// Explicit opt-in for public data: no hiding, rate 1/2, 100 queries (the phase-1 shape).
    pub const PUBLIC_B1: Params =
        Params { id: 4, name: "public-b1", zk: false, log_blowup: 1, num_queries: 100, ..Params::ZK };
    /// Two queries: constraint and bus tests only; never accepted by [`verify_envelope`].
    pub const TESTING: Params = Params {
        id: 0xF0,
        name: "testing-zk",
        num_queries: 2,
        query_pow: 1,
        lookup_pow: 0,
        batch_pow: 0,
        ood_pow: 0,
        ..Params::ZK
    };
    pub const TESTING_PUBLIC: Params = Params { id: 0xF1, name: "testing-public", zk: false, ..Params::TESTING };

    /// High assurance, hiding: rate 1/4, 120 queries, 20 bits of grinding at every challenge.
    /// About 100 *proven* bits (unique decoding), so no proximity-gap conjecture is needed.
    pub const ZK_HA: Params = Params {
        id: 5,
        name: "zk-b2-ha",
        num_queries: 120,
        query_pow: 20,
        lookup_pow: 20,
        batch_pow: 20,
        ood_pow: 20,
        ..Params::ZK
    };
    /// High assurance for public data: [`Params::ZK_HA`] without hiding (about 101 proven bits).
    pub const PUBLIC_HA: Params = Params { id: 6, name: "public-b2-ha", zk: false, ..Params::ZK_HA };

    /// The default for hidden data: the fastest hiding set at about 100 conjectured bits.
    pub const DEFAULT_HIDDEN: Params = Params::ZK;
    /// The default for public data: the fastest set at about 100 conjectured bits.
    pub const DEFAULT_PUBLIC: Params = Params::PUBLIC_B1;

    /// The sets a verifier accepts.
    pub const ALL: &'static [Params] =
        &[Params::ZK, Params::ZK_COMPACT, Params::PUBLIC, Params::PUBLIC_B1, Params::ZK_HA, Params::PUBLIC_HA];

    /// The id whose pinned key this set uses: the first accepted set with the same committed
    /// preprocessed data (hiding, blowup and cap height). Queries and grinding do not change it.
    pub fn key_id(&self) -> u8 {
        Params::ALL
            .iter()
            .find(|p| p.zk == self.zk && p.log_blowup == self.log_blowup && p.cap_height == self.cap_height)
            .map_or(self.id, |p| p.id)
    }

    pub fn by_id(id: u8) -> Option<Params> {
        Params::ALL.iter().copied().find(|p| p.id == id)
    }

    /// Experimental sets for parameter sweeps: id 0xFF, never accepted by [`verify_envelope`].
    pub fn from_env(base: Params) -> Params {
        let get = |k: &str, d: usize| std::env::var(k).ok().map_or(d, |v| v.parse().unwrap());
        let p = Params {
            log_blowup: get("MLDSA_BLOWUP", base.log_blowup),
            num_queries: get("MLDSA_QUERIES", base.num_queries),
            query_pow: get("MLDSA_POW", base.query_pow),
            max_log_arity: get("MLDSA_ARITY", base.max_log_arity),
            log_final_poly_len: get("MLDSA_FINAL", base.log_final_poly_len),
            cap_height: get("MLDSA_CAP", base.cap_height),
            lookup_budget: get("MLDSA_LOOKUP_BUDGET", base.lookup_budget),
            zk: get("MLDSA_ZK", base.zk as usize) != 0,
            commit_pow: get("MLDSA_COMMIT_POW", base.commit_pow),
            lookup_pow: get("MLDSA_LOOKUP_POW", base.lookup_pow),
            batch_pow: get("MLDSA_BATCH_POW", base.batch_pow),
            ood_pow: get("MLDSA_OOD_POW", base.ood_pow),
            ..base
        };
        if p == base { p } else { Params { id: 0xFF, name: "experimental", ..p } }
    }

    fn fri<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow,
            commit_proof_of_work_bits: self.commit_pow,
            query_proof_of_work_bits: self.query_pow,
            mmcs,
        }
    }

    fn public_config(&self) -> PublicConfig {
        let perm = default_koalabear_poseidon2_16();
        let val_mmcs = ValMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), self.cap_height);
        let fri = self.fri(ChallengeMmcs::new(val_mmcs.clone()));
        StarkConfig::new(PublicPcs::new(Dft::default(), val_mmcs, fri), Challenger::new(perm))
            .with_lookup_proof_of_work_bits(self.lookup_pow)
            .with_ood_proof_of_work_bits(self.ood_pow)
    }

    /// `rng` seeds the salts and masks; a verifier never draws from it.
    fn zk_config(&self, mut rng: StdRng) -> ZkConfig {
        let perm = default_koalabear_poseidon2_16();
        let salts = StdRng::from_rng(&mut rng);
        let val_mmcs =
            HidingValMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), self.cap_height, salts);
        let fri = self.fri(HidingChallengeMmcs::new(val_mmcs.clone()));
        let pcs = ZkPcs::new(Dft::default(), val_mmcs, fri, ZK_RANDOM_CODEWORDS, rng);
        StarkConfig::new(pcs, Challenger::new(perm))
            .with_lookup_proof_of_work_bits(self.lookup_pow)
            .with_ood_proof_of_work_bits(self.ood_pow)
    }
}

/// Seed of the preprocessed commitment's salts (public data; see `Setup::with_rng`).
const PREPROCESSED_SALT_SEED: u64 = 0x6368726f6e6f6c6f;

/// Random codewords the hiding PCS appends per committed batch.
const ZK_RANDOM_CODEWORDS: usize = 4;

/// Fresh OS entropy for a prover's salts and masks.
#[cfg(feature = "prove")]
fn prover_rng() -> StdRng {
    rand::make_rng()
}
#[cfg(not(feature = "prove"))]
fn prover_rng() -> StdRng {
    StdRng::seed_from_u64(0)
}

/// Table indices in proof order.
pub const KECCAK: usize = 0;
pub const SPONGE: usize = 1;

pub enum Keys {
    Zk { config: ZkConfig, data: ProverData<ZkConfig> },
    Public { config: PublicConfig, data: ProverData<PublicConfig> },
}

pub enum Proof {
    Zk(BatchProof<ZkConfig>),
    Public(BatchProof<PublicConfig>),
}

/// Expands `$body` once per backend with `$config` and `$data` bound to that backend's types.
macro_rules! with_keys {
    ($keys:expr, |$config:ident, $data:ident| $body:expr) => {
        match $keys {
            Keys::Zk { config: $config, data: $data } => $body,
            Keys::Public { config: $config, data: $data } => $body,
        }
    };
}

pub struct Setup {
    pub shape: Shape,
    pub layout: Layout,
    pub airs: Vec<MlDsaAir>,
    /// Trace heights before any zk extension.
    pub log_heights: Vec<usize>,
    pub params: Params,
    pub keys: Keys,
}

fn log2(h: usize) -> usize {
    h.trailing_zeros() as usize
}

impl Setup {
    /// A prover's setup for a batch shape: `n` (distinct keys), [`Shape::distinct`] or
    /// [`Shape::single_key`].
    pub fn new(shape: impl Into<Shape>, params: Params) -> Self {
        Self::with_rng(shape.into(), params, prover_rng())
    }

    /// A verifier's setup: identical public data, no entropy drawn.
    pub fn verifier(shape: impl Into<Shape>, params: Params) -> Self {
        Self::with_rng(shape.into(), params, StdRng::seed_from_u64(0))
    }

    /// A verifier's setup from a pinned preprocessed commitment (see [`Setup::commitment_bytes`]):
    /// no preprocessed column is committed, so it costs only the AIR construction.
    pub fn from_commitment(shape: impl Into<Shape>, params: Params, commitment: &[u8]) -> Result<Self, String> {
        let shape = shape.into();
        let (layout, airs, log_heights) = Self::airs(shape, params);
        let ext: Vec<usize> = log_heights.iter().map(|h| h + params.zk as usize).collect();
        let budgets = vec![params.lookup_budget; airs.len()];
        let err = |e: postcard::Error| format!("commitment: {e}");
        macro_rules! common {
            ($config:expr) => {{
                let config = $config;
                let commitment = postcard::from_bytes(commitment).map_err(err)?;
                let common = common_data(&config, &airs, &ext, &budgets, commitment);
                (config, ProverData { common, prover_only: ProverOnlyData { preprocessed_prover_data: None } })
            }};
        }
        let keys = if params.zk {
            let (config, data) = common!(params.zk_config(StdRng::seed_from_u64(0)));
            Keys::Zk { config, data }
        } else {
            let (config, data) = common!(params.public_config());
            Keys::Public { config, data }
        };
        Ok(Setup { shape, layout, airs, log_heights, params, keys })
    }

    /// The preprocessed commitment, as pinned in a verifying-key table.
    pub fn commitment_bytes(&self) -> Vec<u8> {
        with_keys!(&self.keys, |_c, data| postcard::to_allocvec(
            &data.common.preprocessed.as_ref().expect("every table has preprocessed columns").commitment
        )
        .expect("serialize"))
    }

    fn airs(shape: Shape, _params: Params) -> (Layout, Vec<MlDsaAir>, Vec<usize>) {
        let layout = Layout::for_shape(shape);
        let airs = vec![
            MlDsaAir::Keccak(tables::keccak::KeccakTable::new(layout.perms())),
            MlDsaAir::Sponge(tables::sponge::SpongeTable::new(&layout)),
            MlDsaAir::Bfly(tables::ntt::BflyTable::new(&layout)),
            MlDsaAir::Pw(tables::ntt::PwTable::new(&layout)),
            MlDsaAir::Sample(tables::sample::SampleTable::new(&layout)),
            MlDsaAir::T1(tables::unpack::T1Table::new(&layout)),
            MlDsaAir::Z(tables::unpack::ZTable::new(&layout)),
            MlDsaAir::Signs(tables::sib::SignsTable::new(&layout)),
            MlDsaAir::Step(tables::sib::StepTable::new(&layout)),
            MlDsaAir::Mem(tables::sib::MemTable::new(&layout)),
            MlDsaAir::Hint(tables::hint::HintTable::new(&layout)),
            MlDsaAir::UseHint(tables::hint::UseHintTable::new(&layout)),
            MlDsaAir::Range(tables::lookup::RangeTable::new()),
            MlDsaAir::Xor(tables::lookup::XorTable::new()),
            MlDsaAir::Const(tables::lookup::ConstTable::new()),
        ];
        let log_heights: Vec<usize> = airs
            .iter()
            .map(|a| log2(p3_air::BaseAir::<F>::preprocessed_trace(a).unwrap().height()))
            .collect();
        (layout, airs, log_heights)
    }

    fn with_rng(shape: Shape, params: Params, rng: StdRng) -> Self {
        let (layout, airs, log_heights) = Self::airs(shape, params);
        if params.zk {
            let need = 2 * (4 * 2 + params.num_queries);
            assert!(log_heights.iter().all(|&h| 1 << h >= need), "tables too short to hide {need} openings");
        }
        let ext: Vec<usize> = log_heights.iter().map(|h| h + params.zk as usize).collect();
        let budgets = vec![params.lookup_budget; airs.len()];
        let keys = if params.zk {
            // The preprocessed columns are public, and every party must derive the same
            // commitment to them, so their Merkle salts come from a fixed seed. Main, lookup and
            // quotient commitments use `config`, salted from `rng`.
            let fixed = params.zk_config(StdRng::seed_from_u64(PREPROCESSED_SALT_SEED));
            let data = ProverData::from_airs_and_degrees_with_lookup_budgets(
                &fixed, &airs, &ext, &budgets, params.log_blowup,
            )
            .expect("setup");
            Keys::Zk { config: params.zk_config(rng), data }
        } else {
            let config = params.public_config();
            let data = ProverData::from_airs_and_degrees_with_lookup_budgets(
                &config, &airs, &ext, &budgets, params.log_blowup,
            )
            .expect("setup");
            Keys::Public { config, data }
        };
        Setup { shape, layout, airs, log_heights, params, keys }
    }

    pub fn n(&self) -> usize {
        self.layout.n
    }

    /// Committed LogUp columns per table after same-bus packing.
    pub fn lookup_columns(&self) -> Vec<usize> {
        with_keys!(&self.keys, |_c, data| data.common.lookups.iter().map(|l| l.len()).collect())
    }

    /// Rows and widths per table: (name, height, main width, preprocessed width).
    pub fn shape(&self) -> Vec<(&'static str, usize, usize, usize)> {
        self.airs
            .iter()
            .zip(&self.log_heights)
            .map(|(a, &h)| {
                (a.name(), 1 << h, p3_air::BaseAir::<F>::width(a), p3_air::BaseAir::<F>::preprocessed_width(a))
            })
            .collect()
    }
}

/// All main traces, the lookup tables' multiplicities computed from the others.
pub fn traces(setup: &Setup, batch: &Batch) -> Vec<RowMajorMatrix<F>> {
    traces_for(&setup.layout, &setup.airs, batch)
}

/// The batch's tables (layout and AIRs) without any commitment: for constraint-level checks.
pub fn tables_for(shape: impl Into<Shape>) -> (Layout, Vec<MlDsaAir>) {
    let (layout, airs, _) = Setup::airs(shape.into(), Params::TESTING);
    (layout, airs)
}

/// As [`traces`] for explicit tables.
pub fn traces_for(layout: &Layout, airs: &[MlDsaAir], batch: &Batch) -> Vec<RowMajorMatrix<F>> {
    let timing = std::env::var("MLDSA_TIMING").is_ok();
    let t0 = std::time::Instant::now();
    let mut perms = Vec::with_capacity(layout.perms());
    for row in &layout.sponge {
        perms.push(batch.run(row.run).perms[row.perm].input);
    }
    let [signs, step, mem] = tables::sib::traces(layout, batch);
    let mut ts = vec![
        tables::keccak::trace(perms),
        tables::sponge::trace(layout, batch),
        tables::ntt::bfly_trace(layout, batch),
        tables::ntt::pw_trace(layout, batch),
        tables::sample::trace(layout, batch),
        tables::unpack::t1_trace(layout, batch),
        tables::unpack::z_trace(layout, batch),
        signs,
        step,
        mem,
        tables::hint::hint_trace(layout, batch),
        tables::hint::use_hint_trace(layout, batch),
    ];
    if timing {
        eprintln!("  main traces {:.2}s", t0.elapsed().as_secs_f64());
    }
    let pv = public_values(&batch.digest);
    let mut range = vec![0u64; 1 << 17];
    let mut xor = vec![0u64; 1 << 16];
    let mut konst = vec![0u64; 256];
    for (i, t) in ts.iter().enumerate() {
        let air = &airs[i];
        let prep = p3_air::BaseAir::<F>::preprocessed_trace(air);
        let pvs: &[F] = if i == SPONGE { &pv } else { &[] };
        let t1 = std::time::Instant::now();
        count_queries(air, t, prep.as_ref(), pvs, &mut range, &mut xor, &mut konst);
        if timing {
            eprintln!("  count {} {:.2}s", air.name(), t1.elapsed().as_secs_f64());
        }
    }
    for counts in [range, xor, konst] {
        let col: Vec<F> = counts.into_iter().map(F::from_u64).collect();
        ts.push(RowMajorMatrix::new(col, 1));
    }
    ts
}

fn count_queries(
    air: &MlDsaAir,
    main: &RowMajorMatrix<F>,
    prep: Option<&RowMajorMatrix<F>>,
    pvs: &[F],
    range: &mut [u64],
    xor: &mut [u64],
    konst: &mut [u64],
) {
    let lookups = Lookups::<F>::from_air::<EF, _>(air);
    let targets: Vec<_> = lookups
        .iter()
        .filter_map(|l| match &l.kind {
            Kind::Global(name) if name == RANGE => Some((0u8, l)),
            Kind::Global(name) if name == XOR => Some((1u8, l)),
            Kind::Global(name) if name == B => Some((2u8, l)),
            _ => None,
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    let h = main.height();
    let empty: Vec<F> = Vec::new();
    let konst0 = keys::konst(0);
    let chunks = 64.min(h);
    let partial = (0..chunks)
        .into_par_iter()
        .map(|c| {
            let mut acc = (vec![0u64; range.len()], vec![0u64; xor.len()], vec![0u64; konst.len()]);
            for r in c * h / chunks..(c + 1) * h / chunks {
                let n = (r + 1) % h;
                let m0 = main.row_slice(r).unwrap();
                let m1 = main.row_slice(n).unwrap();
                let main_pair =
                    VerticalPair::new(RowMajorMatrixView::new_row(&m0), RowMajorMatrixView::new_row(&m1));
                let (p0, p1): (Vec<F>, Vec<F>) = match prep {
                    Some(p) => (p.row_slice(r).unwrap().to_vec(), p.row_slice(n).unwrap().to_vec()),
                    None => (empty.clone(), empty.clone()),
                };
                let prep_pair = if prep.is_some() {
                    VerticalPair::new(RowMajorMatrixView::new_row(&p0), RowMajorMatrixView::new_row(&p1))
                } else {
                    VerticalPair::new(RowMajorMatrixView::new(&[], 0), RowMajorMatrixView::new(&[], 0))
                };
                let builder = LookupTraceBuilder::<F, EF>::new(main_pair, prep_pair, pvs, &[], h, r);
                for (which, l) in &targets {
                    for (tuple, mult) in l.elements.iter().zip(&l.multiplicities) {
                        let mlt: F = mult.resolve(&builder);
                        if mlt.is_zero() {
                            continue;
                        }
                        let v: Vec<u32> = tuple.iter().map(|x| -> u32 { let y: F = x.resolve(&builder); y.as_canonical_u32() }).collect();
                        let mu = mlt.as_canonical_u32() as u64;
                        // A query outside a table is left uncounted: the bus then cannot
                        // balance, which is what a cheating prover faces too.
                        match which {
                            0 => {
                                if v[1] <= 16 && v[0] < 1 << v[1] {
                                    acc.0[tables::lookup::range_row(v[0], v[1])] += mu;
                                }
                            }
                            1 => {
                                if v[0] < 256 && v[1] < 256 {
                                    acc.1[(v[0] * 256 + v[1]) as usize] += mu;
                                }
                            }
                            _ => {
                                if v[0] >= konst0 && v[0] < konst0 + 256 {
                                    acc.2[(v[0] - konst0) as usize] += mu;
                                }
                            }
                        }
                    }
                }
            }
            acc
        })
        .collect::<Vec<_>>();
    for (a, b, c) in partial {
        for (x, y) in range.iter_mut().zip(a) {
            *x += y;
        }
        for (x, y) in xor.iter_mut().zip(b) {
            *x += y;
        }
        for (x, y) in konst.iter_mut().zip(c) {
            *x += y;
        }
    }
}

pub fn public_values(digest: &[u8; 64]) -> Vec<F> {
    digest.iter().map(|&b| F::from_u8(b)).collect()
}

fn all_public_values(setup: &Setup, digest: &[u8; 64]) -> Vec<Vec<F>> {
    (0..setup.airs.len()).map(|i| if i == SPONGE { public_values(digest) } else { vec![] }).collect()
}

/// Witness generation for `(pk, µ, sig)` triples under distinct keys; refuses what FIPS 204
/// refuses.
pub fn batch(entries: &[(Vec<u8>, [u8; 64], Vec<u8>)]) -> Result<Batch, (usize, Reject)> {
    batch_for(Shape::distinct(entries.len()), entries)
}

/// Witness generation for a batch of `shape` (whose size must be `entries.len()`). Refuses what
/// FIPS 204 refuses, and a single-key batch with a `pk` that differs from the first
/// ([`Reject::KeyMismatch`] at that index).
pub fn batch_for(shape: Shape, entries: &[(Vec<u8>, [u8; 64], Vec<u8>)]) -> Result<Batch, (usize, Reject)> {
    assert_eq!(entries.len(), shape.n, "batch size differs from the shape's");
    let per_key = shape.per_key();
    if let Some(i) = (0..entries.len()).find(|&i| entries[i].0 != entries[i - i % per_key].0) {
        return Err((i, Reject::KeyMismatch));
    }
    let wits = entries
        .par_iter()
        .enumerate()
        .map(|(i, (pk, mu, sig))| witness(pk, mu, sig).map_err(|e| (i, e)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Batch::new(wits))
}

pub fn prove_traces(setup: &Setup, batch: &Batch, ts: &[RowMajorMatrix<F>]) -> Proof {
    assert_eq!(batch.wits.len(), setup.n());
    let pvs = all_public_values(setup, &batch.digest);
    let refs: Vec<&RowMajorMatrix<F>> = ts.iter().collect();
    // On a pool sized to the free cores (src/threads.rs).
    crate::threads::run(|| match &setup.keys {
        Keys::Zk { config, data } => {
            let instances = StarkInstance::new_multiple(&setup.airs, &refs, &pvs);
            Proof::Zk(prove_batch(config, &instances, data).expect("prove"))
        }
        Keys::Public { config, data } => {
            let instances = StarkInstance::new_multiple(&setup.airs, &refs, &pvs);
            Proof::Public(prove_batch(config, &instances, data).expect("prove"))
        }
    })
}

pub fn prove(setup: &Setup, batch: &Batch) -> Proof {
    let ts = traces(setup, batch);
    prove_traces(setup, batch, &ts)
}

pub fn verify(setup: &Setup, proof: &Proof, digest: &[u8; 64]) -> Result<(), String> {
    let pvs = all_public_values(setup, digest);
    match (&setup.keys, proof) {
        (Keys::Zk { config, data }, Proof::Zk(p)) => verify_batch(config, &setup.airs, p, &pvs, &data.common),
        (Keys::Public { config, data }, Proof::Public(p)) => verify_batch(config, &setup.airs, p, &pvs, &data.common),
        _ => return Err("proof mode differs from the setup's".into()),
    }
    .map_err(|e| format!("{e:?}"))
}

/// Envelope: `MAGIC ‖ params id ‖ shape kind ‖ u16le(n) ‖ postcard(proof)`, the shape kind
/// being [`Shape::KIND_DISTINCT`] (0) or [`Shape::KIND_SINGLE_KEY`] (1).
pub const MAGIC: &[u8; 8] = b"CLMLDSA\x02";
/// Envelope header bytes before the proof.
pub const HEADER: usize = 12;

pub fn proof_bytes(setup: &Setup, proof: &Proof) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(setup.params.id);
    out.push(setup.shape.kind());
    out.extend_from_slice(&(setup.n() as u16).to_le_bytes());
    match proof {
        Proof::Zk(p) => postcard::to_extend(p, out),
        Proof::Public(p) => postcard::to_extend(p, out),
    }
    .expect("serialize")
}

/// The envelope header: (params, shape). Refuses unknown or experimental parameter sets,
/// unknown shape kinds and sizes outside `1..=MAX_SIGS`.
pub fn envelope_header(bytes: &[u8]) -> Result<(Params, Shape), String> {
    if bytes.len() < HEADER || &bytes[..8] != MAGIC {
        return Err("not an ML-DSA-65 batch proof".into());
    }
    let params = Params::by_id(bytes[8]).ok_or_else(|| format!("unaccepted parameter set {}", bytes[8]))?;
    let n = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    if n == 0 || n > crate::common::MAX_SIGS {
        return Err(format!("batch size {n}"));
    }
    let shape = Shape::from_kind(bytes[9], n).ok_or_else(|| format!("unknown batch shape kind {}", bytes[9]))?;
    Ok((params, shape))
}

/// Decodes an envelope for `setup` (whose params, shape and n must match the header).
pub fn decode(setup: &Setup, bytes: &[u8]) -> Result<Proof, String> {
    if bytes.len() < HEADER || &bytes[..8] != MAGIC || bytes[8] != setup.params.id {
        return Err("envelope does not match the setup".into());
    }
    if bytes[9] != setup.shape.kind() {
        return Err("batch shape does not match the setup".into());
    }
    if u16::from_le_bytes([bytes[10], bytes[11]]) as usize != setup.n() {
        return Err("batch size does not match the setup".into());
    }
    let body = &bytes[HEADER..];
    let err = |e: postcard::Error| format!("decode: {e}");
    // `postcard::from_bytes` ignores trailing bytes: one proof, one envelope.
    let whole = |rest: &[u8]| if rest.is_empty() { Ok(()) } else { Err(String::from("decode: trailing bytes")) };
    Ok(match setup.params.zk {
        true => {
            let (proof, rest) = postcard::take_from_bytes(body).map_err(err)?;
            whole(rest)?;
            Proof::Zk(proof)
        }
        false => {
            let (proof, rest) = postcard::take_from_bytes(body).map_err(err)?;
            whole(rest)?;
            Proof::Public(proof)
        }
    })
}

/// What a verified envelope establishes: every one of `n` signatures behind `digest` verifies,
/// proven under `params` (whose `zk` field says whether the proof hides its witness).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub params: Params,
    /// The proof's shape. Under one key it also establishes that the `n` statement entries share
    /// one `tr`; `D` alone already binds every entry's `tr`.
    pub shape: Shape,
    pub n: usize,
}

/// Verifies an envelope against the digest the caller expects, building the setup.
pub fn verify_envelope(bytes: &[u8], digest: &[u8; 64]) -> Result<Verified, String> {
    let (params, shape) = envelope_header(bytes)?;
    let setup = Setup::verifier(shape, params);
    verify_with(&setup, bytes, digest)
}

/// As [`verify_envelope`] with a cached setup, whose parameter set, shape and size the envelope
/// must name.
pub fn verify_with(setup: &Setup, bytes: &[u8], digest: &[u8; 64]) -> Result<Verified, String> {
    let proof = decode(setup, bytes)?;
    verify(setup, &proof, digest)?;
    Ok(Verified { params: setup.params, shape: setup.shape, n: setup.n() })
}

/// `CommonData` as `ProverData::from_airs_and_degrees_with_lookup_budgets` derives it, with the
/// preprocessed commitment supplied instead of computed: the same per-table metadata and the
/// same same-bus LogUp packing. `tests/prove.rs` checks the two agree.
fn common_data<SC>(
    config: &SC,
    airs: &[MlDsaAir],
    ext: &[usize],
    budgets: &[usize],
    commitment: p3_batch_stark::config::Commitment<SC>,
) -> CommonData<SC>
where
    SC: p3_batch_stark::StarkGenericConfig<Challenge = EF>,
    SC::Pcs: p3_commit::Pcs<EF, SC::Challenger, Domain = TwoAdicMultiplicativeCoset<F>>,
{
    use p3_commit::{Pcs as _, PolynomialSpace as _};
    let is_zk = config.is_zk();
    let pcs = config.pcs();
    let gadget = LogUpGadget::new();
    let instances = airs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            Some(PreprocessedInstanceMeta {
                matrix_index: i,
                width: p3_air::BaseAir::<F>::preprocessed_width(a),
                degree_bits: ext[i],
            })
        })
        .collect();
    let lookups = airs
        .iter()
        .zip(ext)
        .zip(budgets)
        .map(|((air, &ext_db), &over)| {
            let domain = pcs.natural_domain_for_degree(1usize << (ext_db - is_zk));
            let unpacked = Lookups::<F>::from_air::<EF, _>(air);
            let log_chunks = get_log_num_quotient_chunks_for_domain::<F, EF, _, _>(
                air,
                AirLayout::from_air(air),
                domain,
                &unpacked,
                is_zk,
                &gadget,
            );
            let budget = ((1usize << log_chunks) + 1 - is_zk).max(over);
            unpacked.pack_same_bus_with_degree(budget, |l| {
                gadget.constraint_degree_with_transition(l, domain.transition_degree_multiple())
            })
        })
        .collect();
    CommonData {
        preprocessed: Some(GlobalPreprocessed {
            commitment,
            instances,
            matrix_to_instance: (0..airs.len()).collect(),
        }),
        lookups,
    }
}

/// Why [`verify_pinned`] refused a proof.
#[derive(Debug)]
pub enum VerifyError {
    /// Not an envelope, or an unaccepted parameter set, shape kind or size.
    Header(String),
    /// No pinned verifying key for the envelope's parameter set, shape and size.
    NoKey,
    /// The proof does not verify for the digest.
    Invalid(String),
}

/// Verifies an envelope with the verifying key pinned in [`crate::vk`] (no preprocessing).
pub fn verify_pinned(bytes: &[u8], digest: &[u8; 64]) -> Result<Verified, VerifyError> {
    let (params, shape) = envelope_header(bytes).map_err(VerifyError::Header)?;
    let commitment = crate::vk::commitment(params.id, shape).ok_or(VerifyError::NoKey)?;
    let setup = Setup::from_commitment(shape, params, &commitment).map_err(VerifyError::Invalid)?;
    verify_with(&setup, bytes, digest).map_err(VerifyError::Invalid)
}
