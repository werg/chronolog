//! A proof that some chips' rows satisfy their constraints and that the bus is balanced, with what the verifier puts on it.
//!
//! A hiding proof is the same argument inside of another: every number that the prover says is hidden under a random one, and a proof in the wrapper of Binius64 (Iron Spartan) shows that the verifier
//! would have been content with what is hidden. The tables themselves are masked. What it doesn't hide is how large they are.

use std::sync::Arc;

use binius_alloc::BufferPool;
use binius_core::{ValueTable, Word, constraint_system::InoutSegment};
use binius_field::field::FieldOps;
use binius_hash::StdHashSuite;
use binius_iop::{
    basefold::compiler::BaseFoldVerifierCompiler,
    channel::{
        IOPVerifierChannel,
        oracle_setup::{DummyElem, OracleSetupChannel},
    },
    fri::calculate_n_test_queries,
};
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::WordIPVerifierChannel;
use binius_ip_prover::channel::WordIPProverChannel;
use binius_m4_prover::pack_table;
use binius_m4_verifier::BatchCommitLayout;
use binius_math::{
    FieldBuffer, FieldSlice,
    ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded},
};
use binius_prover::protocols::shift::KeyCollection;
use binius_spartan_frontend::{compiler::compile, constraint_system::WitnessLayout};
use binius_spartan_prover::wrapper::{ReplayChannel, ZKWrappedProverChannel};
use binius_spartan_verifier::{
    constraint_system::ConstraintSystemPadded,
    wrapper::{IronSpartanBuilderChannel, ZKWrappedVerifierChannel},
};
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::{
    SECURITY_BITS,
    config::{B128, StdChallenger},
};
use rand::{CryptoRng, SeedableRng, rngs::StdRng};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::{
    Error, arith,
    bus::{self, Boundary, Known},
    chip::{Chip, Columns},
    opening,
    wide::{At, Committed, Shape},
};

pub type Packed = binius_field::arch::OptimalPackedB128;

/// Chips with the number of rows of each, as a power of two.
pub struct System {
    chips: Vec<(Chip, usize)>,
    setups: Vec<(arith::Setup, BatchCommitLayout)>,
    keys: Vec<KeyCollection>,
    wide: Shape,
    /// How many proofs of this kind make one.
    shards: usize,
    compiler: BaseFoldVerifierCompiler<B128>,
    /// For hiding: the proof around the proof.
    outer: Option<Outer>,
}

struct Outer {
    verifier: binius_spartan_verifier::IOPVerifier<B128>,
    layout: Arc<WitnessLayout<B128>>,
}

/// What is left to check about values that everybody knows.
struct Open<'a, E> {
    chips: Vec<arith::Known<'a, E>>,
    bus: Known<E>,
    tables: opening::Known<E>,
}

impl System {
    pub fn new(
        chips: Vec<(Chip, usize)>,
        log_inverse_rate: usize,
        hiding: bool,
        shards: usize,
    ) -> Self {
        assert!(shards > 0);
        let (setups, keys): (Vec<_>, Vec<_>) = chips
            .iter()
            .map(|(chip, log_rows)| {
                let cs = chip.constraint_system();
                let (layout, keys) = (
                    BatchCommitLayout::for_constraint_system(&cs, *log_rows),
                    KeyCollection::build(&cs, InoutSegment::Hidden),
                );
                ((arith::Setup::new(cs, *log_rows), layout), keys)
            })
            .unzip();
        let about = About {
            all: [0; 4],
            hiding,
            roots: (shards > 1).then_some([0; 4]),
        };
        let lens = setups.iter().map(|(_, layout)| layout.n_witness_elems);
        let wide = Shape::new(lens.collect(), log_inverse_rate);
        let mut dry = OracleSetupChannel::new(hiding);
        let outer = hiding.then(|| {
            let mut builder = IronSpartanBuilderChannel::new();
            drop(
                verify_iop(&chips, &setups, &wide, about, &mut builder)
                    .expect("a dry run accepts everything"),
            );
            let (cs, layout) = compile(builder.finish());
            if std::env::var_os("WASM_NATIVE_TIMES").is_some() {
                eprintln!(
                    "around it: {} public, {} random, {} private, {} products",
                    cs.n_public(),
                    cs.n_precommit(),
                    cs.n_private(),
                    cs.mul_constraints().len()
                );
            }
            Outer {
                verifier: binius_spartan_verifier::IOPVerifier::new(ConstraintSystemPadded::new(
                    cs,
                )),
                layout: Arc::new(layout.with_blinding()),
            }
        });
        // In the order in which they are committed: the random numbers that hide, then all of the inner proof, then the rest of the outer one
        if let Some(o) = &outer {
            <OracleSetupChannel as IOPVerifierChannel<B128>>::recv_oracle(
                &mut dry,
                o.verifier.constraint_system().precommit_len(),
                true,
            )
            .expect("a dry run");
        }
        drop(
            verify_iop(&chips, &setups, &wide, about, &mut dry)
                .expect("a dry run accepts everything"),
        );
        if let Some(o) = &outer {
            let _ = o.verifier.verify(
                (),
                &vec![
                    DummyElem::<B128>::default();
                    1 << o.verifier.constraint_system().log_public()
                ],
                &mut dry,
            );
        }
        let compiler = BaseFoldVerifierCompiler::new(
            &binius_iop::merkle_tree::BinaryMerkleTreeScheme::<B128, StdHashSuite>::new(),
            dry.into_oracle_schedule(),
            log_inverse_rate,
            calculate_n_test_queries(SECURITY_BITS, log_inverse_rate),
        );
        Self {
            chips,
            setups,
            keys,
            wide,
            shards,
            compiler,
            outer,
        }
    }

    /// How many words the commitment to all tables has room for. It is a power of two, and all of it costs.
    pub fn committed_words(&self) -> usize {
        2 << self.wide.log_len()
    }

    fn chips(&self) -> Vec<(&Chip, usize)> {
        self.chips.iter().map(|(c, n)| (c, *n)).collect()
    }

    /// All that a proof is about. The random numbers are drawn after it, so nobody can look for a claim that fits to them.
    fn about(&self, statement: &[u64], boundary: &Boundary) -> About {
        let mut h = Sha256::new();
        let mut put = |words: &[u64]| {
            h.update((words.len() as u64).to_le_bytes());
            words.iter().for_each(|w| h.update(w.to_le_bytes()));
        };
        put(&[
            u64::from_le_bytes(*b"wasm/v0\0"),
            self.outer.is_some() as u64,
            self.chips.len() as u64,
            self.shards as u64,
        ]);
        for (chip, log_rows) in &self.chips {
            put(&chip.name.bytes().map(u64::from).collect::<Vec<_>>());
            put(&[*log_rows as u64]);
        }
        put(statement);
        for side in [&boundary.push, &boundary.pull] {
            put(&[side.len() as u64]);
            for (tag, words) in side {
                put(&[*tag]);
                put(words);
            }
        }
        About {
            all: words(h),
            hiding: self.outer.is_some(),
            roots: None,
        }
    }

    /// The first random numbers of all shards, by the commitments of all.
    fn shared(&self, about: About, roots: &[&[u8]]) -> ([u64; 4], Vec<B128>) {
        let mut h = Sha256::new();
        h.update(b"wasm/v0 shards\0");
        about.all.iter().for_each(|w| h.update(w.to_le_bytes()));
        roots.iter().for_each(|r| h.update(r));
        let all = words(h);
        let numbers = (0..1 + bus::n_gammas(&self.chips()) as u64).map(|i| {
            let mut h = Sha256::new();
            h.update(b"wasm/v0 number\0");
            all.iter()
                .chain([&i])
                .for_each(|w| h.update(w.to_le_bytes()));
            let [a, b, ..] = words(h);
            B128::new(a as u128 | (b as u128) << 64)
        });
        (all, numbers.collect())
    }

    /// `statement` is anything else that the proof is to be bound to.
    pub fn verify(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        proof: &[Vec<u8>],
    ) -> Result<(), Error> {
        if proof.len() != self.shards || proof.iter().any(|p| p.len() < ROOT) {
            return Err("another number of shards".into());
        }
        let all = self.about(statement, boundary);
        // The tables are what a proof begins with, in one commitment
        let roots: Vec<_> = proof.iter().map(|p| &p[..ROOT]).collect();
        let (roots, numbers) = self.shared(all, &roots);
        let many = self.shards > 1;
        let about = |shard: usize| all.of(shard, many.then_some(roots));
        let shown = proof
            .par_iter()
            .enumerate()
            .map(|(i, p)| self.verify_one(about(i), p))
            .collect::<Result<Vec<_>, _>>()?;
        let n = numbers.len();
        if many && shown.iter().any(|(first, _)| *first != numbers) {
            return Err("other random numbers than those of all shards".into());
        }
        let first = &shown[0].0[..n];
        let ratios: Vec<_> = shown.iter().map(|s| s.1).collect();
        bus::balanced(&self.chips(), boundary, first[0], &first[1..], &ratios)
    }

    /// That one shard's rows are right. Returns `beta` and the `gammas`, and the ratio of its products.
    fn verify_one(&self, about: About, proof: &[u8]) -> Result<(Vec<B128>, B128), Error> {
        let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof.to_vec());
        let commitment = self.wide.receive(&mut transcript)?;
        let mut channel = self
            .compiler
            .create_channel_from_transcript::<StdHashSuite, _, _>(&mut transcript);
        let Open { chips, bus, tables } = match &self.outer {
            None => {
                let open = verify_iop(&self.chips, &self.setups, &self.wide, about, &mut channel)?;
                channel.finish()?;
                open
            }
            Some(outer) => {
                let mut channel =
                    ZKWrappedVerifierChannel::new(channel, &outer.verifier, outer.layout.clone())?;
                let open = time("inner", || {
                    verify_iop(&self.chips, &self.setups, &self.wide, about, &mut channel)
                })?;
                let value = |e: &_| channel.public_value(e);
                let values = |all: &[_]| all.iter().map(value).collect::<Option<Vec<_>>>();
                let bus = (|| {
                    Some(Known {
                        ratio: value(&open.bus.ratio)?,
                        drawn: values(&open.bus.drawn)?,
                        claimed: values(&open.bus.claimed)?,
                    })
                })();
                let chips = open
                    .chips
                    .into_iter()
                    .map(|c| c.open(value))
                    .collect::<Option<_>>();
                let tables = open.tables.open(value);
                time("wrapped", || channel.finish())?;
                chips
                    .zip(bus)
                    .zip(tables)
                    .map(|((chips, bus), tables)| Open { chips, bus, tables })
                    .ok_or("a value that should be in the open is hidden")?
            }
        };
        bus.check(&self.chips())?;
        for known in chips {
            known.check()?;
        }
        time("tables", || tables.check(&self.wide))?;
        time("open", || {
            self.wide.verify(commitment, &tables.at, &mut transcript)
        })?;
        transcript.finalize()?;
        let n = 1 + bus::n_gammas(&self.chips());
        Ok((bus.drawn[..n].to_vec(), bus.ratio))
    }

    /// Panics in a hiding system if the rows aren't those of a run that the boundary says: there is no proof of a proof that doesn't hold.
    /// `rng` makes the numbers that a hiding proof hides by. Whoever can guess them sees all.
    ///
    /// `columns` gives the tables of a shard, twice if there are several: all are committed before anything is proved, and no two are held at the same time.
    pub fn prove(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        mut rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        let domain = GaoMateerPreExpanded::generate(
            (self.compiler.max_log_domain_size()).max(self.wide.log_domain()),
        );
        let ntt =
            NeighborsLastMultiThread::new(domain, rayon::current_num_threads().ilog2() as usize);
        let compiler = Compiler::from_verifier_compiler(&self.compiler, ntt);
        let all = self.about(statement, boundary);
        let about = |shard| all.of(shard, None);
        // Buffers are used again from shard to shard
        let pool = BufferPool::new();
        if self.shards == 1 {
            let go_on = Some(None);
            return vec![self.prove_one(&compiler, about(0), &columns(0), go_on, &pool, &mut rng)];
        }
        let seeds: Vec<[u8; 32]> = (0..self.shards)
            .map(|_| {
                let mut seed = [0; 32];
                rng.fill_bytes(&mut seed);
                seed
            })
            .collect();
        let one = |shard: usize, go_on: Option<Option<&[B128]>>, about: About| {
            // The same numbers hide a table both times that it is committed
            let mut rng = StdRng::from_seed(seeds[shard]);
            self.prove_one(&compiler, about, &columns(shard), go_on, &pool, &mut rng)
        };
        let roots: Vec<Vec<u8>> = (0..self.shards).map(|i| one(i, None, about(i))).collect();
        assert!(roots.iter().all(|r| r.len() == ROOT), "one commitment");
        let (by_roots, numbers) =
            self.shared(all, &roots.iter().map(|r| &r[..]).collect::<Vec<_>>());
        (0..self.shards)
            .map(|i| {
                let proof = one(i, Some(Some(&numbers)), all.of(i, Some(by_roots)));
                assert_eq!(proof[..ROOT], roots[i], "the same tables again");
                proof
            })
            .collect()
    }

    /// `go_on`: with what first random numbers, if they come from outside. None: only commits.
    fn prove_one(
        &self,
        compiler: &Compiler,
        about: About,
        columns: &[Columns],
        go_on: Option<Option<&[B128]>>,
        alloc: &BufferPool,
        rng: &mut impl CryptoRng,
    ) -> Vec<u8> {
        let chips = self.chips();
        assert_eq!(chips.len(), columns.len());
        chips.iter().zip(columns).for_each(|((c, n), t)| {
            assert_eq!(
                (c.n_words() << n, *n),
                (t.words.len(), t.log_rows),
                "{}",
                c.name
            )
        });
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        let tables: Vec<_> = chips
            .iter()
            .zip(columns)
            .map(|((chip, _), c)| chip.table(c))
            .collect();
        let packed: Vec<_> = tables
            .iter()
            .map(|t| pack_table::<Packed, _, _>(t, &alloc))
            .collect();
        let views: Vec<_> = packed.iter().map(|t| t.as_view()).collect();
        let ntt = compiler.ntt();
        let committed = time("commit", || {
            (self.wide).commit(&views, &mut transcript, ntt, &mut *rng, &alloc)
        });
        let Some(shared) = go_on else {
            return transcript.finalize();
        };
        let run = Proving {
            system: self,
            columns,
            tables: &tables,
            packed: &views,
            committed: &committed,
            about,
            shared,
        };
        let at = match &self.outer {
            None => {
                let mut channel = compiler
                    .create_channel_without_zk_from_transcript::<StdHashSuite, _, _, _>(
                        &mut transcript,
                        alloc,
                    );
                let at = run.prove(&mut channel, &alloc);
                channel.finish();
                at
            }
            Some(outer) => {
                let prover = binius_spartan_prover::IOPProver::new(
                    outer.verifier.constraint_system().clone(),
                );
                let channel = compiler.create_channel_from_transcript::<StdHashSuite, _, _, _>(
                    &mut transcript,
                    &mut *rng,
                    alloc,
                );
                let replay = |channel: &mut ReplayChannel<B128>| {
                    drop(
                        verify_iop(&self.chips, &self.setups, &self.wide, about, channel)
                            .expect("the prover's own proof"),
                    )
                };
                let mut channel = time("hide", || {
                    ZKWrappedProverChannel::new(
                        channel,
                        &prover,
                        outer.layout.clone(),
                        &alloc,
                        &mut *rng,
                        replay,
                    )
                });
                let at = run.prove(&mut channel, &alloc);
                time("wrap", || channel.finish(&mut *rng)).expect("a proof of an own proof");
                at
            }
        };
        time("open", || {
            committed.open(&self.wide, &at, &mut transcript, ntt, &alloc)
        });
        transcript.finalize()
    }
}

/// Upstream's openings want something to open, and without the numbers that hide there may be nothing but the tables.
const NOTHING: usize = 128;
/// Bytes of a commitment.
const ROOT: usize = 32;
type Compiler =
    BaseFoldProverCompiler<Packed, NeighborsLastMultiThread<GaoMateerPreExpanded<B128>>>;

/// What a shard's random numbers depend on besides its own tables.
#[derive(Clone, Copy)]
struct About {
    all: [u64; 4],
    hiding: bool,
    /// Of the tables of all shards, if there are several.
    roots: Option<[u64; 4]>,
}
impl About {
    fn of(&self, shard: usize, roots: Option<[u64; 4]>) -> Self {
        let mut all = self.all;
        all[3] ^= shard as u64;
        Self {
            all,
            roots,
            ..*self
        }
    }
}

fn words(h: Sha256) -> [u64; 4] {
    let digest: [u8; 32] = h.finalize().into();
    std::array::from_fn(|i| {
        u64::from_le_bytes(digest[8 * i..][..8].try_into().expect("eight bytes"))
    })
}

pub fn time<T>(what: &str, f: impl FnOnce() -> T) -> T {
    // There is no clock there, and asking for one ends the program
    if cfg!(all(target_arch = "wasm32", target_os = "unknown")) {
        return f();
    }
    let start = std::time::Instant::now();
    let out = f();
    if std::env::var_os("WASM_NATIVE_TIMES").is_some() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let memory = |key: &str| {
            status
                .lines()
                .find_map(|l| {
                    l.strip_prefix(key)?
                        .trim()
                        .strip_suffix(" kB")?
                        .parse::<u64>()
                        .ok()
                })
                .unwrap_or(0)
                >> 10
        };
        eprintln!(
            "{what:>16} {:8.1} ms, {:6} MB now, {:6} MB at most",
            start.elapsed().as_secs_f64() * 1e3,
            memory("VmRSS:"),
            memory("VmHWM:")
        );
    }
    out
}

/// What the prover has of one shard when its tables are committed.
struct Proving<'a, 'p> {
    system: &'a System,
    columns: &'a [Columns],
    tables: &'a [ValueTable<&'a [Word]>],
    packed: &'a [FieldSlice<'a, Packed>],
    committed: &'a Committed<Packed, &'p BufferPool>,
    about: About,
    shared: Option<&'a [B128]>,
}
impl<'p> Proving<'_, 'p> {
    /// All but the opening of the tables. Returns where that is to be.
    fn prove<C>(&self, channel: &mut C, alloc: &&'p BufferPool) -> At<B128>
    where
        C: IOPProverChannel<Packed, &'p BufferPool> + WordIPProverChannel<B128, Word = Word>,
    {
        let chips = self.system.chips();
        channel.observe_words(&self.about.all.map(Word));
        if !self.about.hiding {
            channel.send_oracle(FieldBuffer::<Packed>::zeros(NOTHING.ilog2() as usize).as_view());
        }
        if let Some(roots) = self.about.roots {
            channel.observe_words(&roots.map(Word));
        }
        let mut claims = time("bus", || {
            bus::prove::<Packed, _, _>(
                &chips,
                &self.columns.iter().collect::<Vec<_>>(),
                self.shared,
                channel,
                alloc,
            )
        });
        for (i, ((setup, _), keys)) in self.system.setups.iter().zip(&self.system.keys).enumerate()
        {
            claims.push(time(chips[i].0.name, || {
                setup.prove::<Packed, _, _>(i, keys, &self.tables[i], channel, alloc)
            }));
        }
        time("claims", || {
            opening::prove(
                &claims,
                self.packed,
                &self.system.wide,
                self.committed,
                channel,
                alloc,
            )
        })
    }
}

fn verify_iop<'a, C>(
    chips: &[(Chip, usize)],
    setups: &'a [(arith::Setup, BatchCommitLayout)],
    wide: &Shape,
    about: About,
    channel: &mut C,
) -> Result<Open<'a, C::Elem>, Error>
where
    C: IOPVerifierChannel<B128> + WordIPVerifierChannel<B128>,
    C::Elem: FieldOps<Scalar = B128> + From<B128>,
{
    channel.observe_words(&about.all.map(Word));
    if !about.hiding {
        channel.recv_oracle(NOTHING, false)?;
    }
    if let Some(roots) = about.roots {
        channel.observe_words(&roots.map(Word));
    }
    let (mut claims, bus) = bus::verify(
        &chips.iter().map(|(c, n)| (c, *n)).collect::<Vec<_>>(),
        about.roots.is_some(),
        channel,
    )?;
    let mut open = vec![];
    for (i, (setup, _)) in setups.iter().enumerate() {
        let (claim, known) = setup.verify(i, channel)?;
        claims.push(claim);
        open.push(known);
    }
    Ok(Open {
        chips: open,
        bus,
        tables: opening::verify(claims, wide, channel)?,
    })
}
