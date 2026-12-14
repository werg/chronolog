//! Setup, proving and verification of a batch.

use p3_batch_stark::{prove_batch, verify_batch, BatchProof, CommonData, ProverData, StarkInstance};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, Poseidon2KoalaBear};
use p3_lookup::traits::LookupTraceBuilder;
use p3_lookup::{Kind, Lookups};
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::VerticalPair;
use p3_matrix::Matrix;
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;

use crate::common::{keys, B, EF, F, RANGE, XOR};
use crate::layout::{Batch, Layout};
use crate::mldsa::{witness, Reject};
use crate::tables::{self, MlDsaAir};

type Perm = Poseidon2KoalaBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs = MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash, Compress, 2, 8>;
type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
type Challenger = DuplexChallenger<F, Perm, 16, 8>;
type Dft = Radix2DitParallel<F>;
type Pcs = TwoAdicFriPcs<F, Dft, ValMmcs, ChallengeMmcs>;
pub type Config = StarkConfig<Pcs, EF, Challenger>;
pub type Proof = BatchProof<Config>;

/// FRI security level.
#[derive(Clone, Copy, Debug)]
pub enum Security {
    /// Rate 1/2, 100 queries, 16 bits of query grinding: 116 conjectured bits (ethSTARK).
    Standard,
    /// Two queries: for tests of constraint and bus soundness only.
    Testing,
}

pub fn config(sec: Security) -> Config {
    let perm = default_koalabear_poseidon2_16();
    let hash = Hash::new(perm.clone());
    let compress = Compress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let (num_queries, pow) = match sec {
        Security::Standard => (100, 16),
        Security::Testing => (2, 1),
    };
    let fri = FriParameters {
        log_blowup: 1,
        log_final_poly_len: 0,
        max_log_arity: 3,
        num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri);
    StarkConfig::new(pcs, Challenger::new(perm))
}

/// Table indices in proof order.
pub const KECCAK: usize = 0;
pub const SPONGE: usize = 1;
const FIRST_TABLE: usize = 12;

pub struct Setup {
    pub layout: Layout,
    pub airs: Vec<MlDsaAir>,
    pub log_heights: Vec<usize>,
    pub config: Config,
    pub data: ProverData<Config>,
}

fn log2(h: usize) -> usize {
    h.trailing_zeros() as usize
}

impl Setup {
    pub fn new(n: usize, sec: Security) -> Self {
        let layout = Layout::new(n);
        let airs = vec![
            MlDsaAir::Keccak(tables::keccak::KeccakTable),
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
        let keccak_rows = (layout.perms() * 24).next_power_of_two();
        let log_heights: Vec<usize> = airs
            .iter()
            .enumerate()
            .map(|(i, a)| {
                if i == KECCAK {
                    log2(keccak_rows)
                } else {
                    let prep = match a {
                        MlDsaAir::Keccak(_) => unreachable!(),
                        _ => p3_air::BaseAir::<F>::preprocessed_trace(a).unwrap(),
                    };
                    log2(prep.height())
                }
            })
            .collect();
        let config = config(sec);
        let data = ProverData::from_airs_and_degrees(&config, &airs, &log_heights).expect("setup");
        Setup { layout, airs, log_heights, config, data }
    }

    pub fn common(&self) -> &CommonData<Config> {
        &self.data.common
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
    let layout = &setup.layout;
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
        let air = &setup.airs[i];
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
                        match which {
                            0 => {
                                assert!(v[1] <= 16 && v[0] < 1 << v[1], "{}: row {r}: {} out of {} bits", air.name(), v[0], v[1]);
                                acc.0[tables::lookup::range_row(v[0], v[1])] += mu;
                            }
                            1 => acc.1[(v[0] * 256 + v[1]) as usize] += mu,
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

/// Witness generation for `(pk, µ, sig)` triples; refuses what FIPS 204 refuses.
pub fn batch(entries: &[(Vec<u8>, [u8; 64], Vec<u8>)]) -> Result<Batch, (usize, Reject)> {
    let wits = entries
        .par_iter()
        .enumerate()
        .map(|(i, (pk, mu, sig))| witness(pk, mu, sig).map_err(|e| (i, e)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Batch::new(wits))
}

pub fn prove_traces(setup: &Setup, batch: &Batch, ts: &[RowMajorMatrix<F>]) -> Proof {
    let pvs = all_public_values(setup, &batch.digest);
    let refs: Vec<&RowMajorMatrix<F>> = ts.iter().collect();
    let instances = StarkInstance::new_multiple(&setup.airs, &refs, &pvs);
    prove_batch(&setup.config, &instances, &setup.data).expect("prove")
}

pub fn prove(setup: &Setup, batch: &Batch) -> Proof {
    let ts = traces(setup, batch);
    prove_traces(setup, batch, &ts)
}

pub fn verify(setup: &Setup, proof: &Proof, digest: &[u8; 64]) -> Result<(), String> {
    let pvs = all_public_values(setup, digest);
    verify_batch(&setup.config, &setup.airs, proof, &pvs, setup.common()).map_err(|e| format!("{e:?}"))
}

pub fn proof_bytes(proof: &Proof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("serialize")
}

#[allow(dead_code)]
const _: usize = FIRST_TABLE;
