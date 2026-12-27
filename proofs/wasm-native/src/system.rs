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
        grinding::GrindingVerifierChannel,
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
    chip::{Chip, Columns, field},
    opening,
    wide::{At, Committed, KnownRoots, Pinned, Root, Shape, hashes},
};

pub type Packed = binius_field::arch::OptimalPackedB128;

/// Chips with the number of rows of each, as a power of two.
pub struct System {
    chips: Vec<(Chip, usize)>,
    setups: Vec<(arith::Setup, BatchCommitLayout)>,
    keys: Vec<KeyCollection>,
    wide: Shape,
    /// The root of the pinned columns, if the chips have some.
    root: Option<Root>,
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

type Checked<C, E> = Result<(C, Vec<E>, E), Error>;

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
        // Two words make an element
        let lens = chips.iter().map(|(c, n)| c.n_committed() << (n - 1));
        let pins = chips.iter().map(|(c, n)| {
            let (len, begin) = c.pinned_words();
            (len << (n - 1), begin << (n - 1))
        });
        let wide = Shape::new(lens.collect(), pins.collect(), log_inverse_rate);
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
            root: None,
            shards,
            compiler,
            outer,
        }
    }

    /// The commitment to the pinned columns: `pins` has for each chip those of one row after the other. Whoever makes it from the same words gets the same root.
    pub fn pin(&self, pins: &[Vec<u64>]) -> Pinned<Packed> {
        assert_eq!(pins.len(), self.chips.len());
        let columns: Vec<Vec<B128>> = (self.chips.iter().zip(pins))
            .map(|((chip, n), pins)| {
                let words = chip.fill_pins(pins, *n);
                let two = words.as_chunks::<2>().0.par_iter();
                two.map(|[lo, hi]| field(*lo, *hi)).collect()
            })
            .collect();
        self.wide.pin(&columns, &self.code(self.wide.log_domain()))
    }

    /// Proofs are only of rows with these pinned columns.
    pub fn with_root(mut self, root: Root) -> Self {
        assert!(self.wide.log_pin_lanes().is_some(), "nothing to pin");
        self.root = Some(root);
        self
    }

    fn code(&self, log_domain: usize) -> NeighborsLastMultiThread<GaoMateerPreExpanded<B128>> {
        let domain = GaoMateerPreExpanded::generate(log_domain);
        NeighborsLastMultiThread::new(domain, rayon::current_num_threads().ilog2() as usize)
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
        put(&match self.root {
            Some(root) => root
                .as_chunks::<8>()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w))
                .collect(),
            None => vec![],
        });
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
        let shown = match &self.outer {
            None => {
                let (_, first, ratio) = self.check(about, hashes(&mut transcript))?;
                (first, ratio)
            }
            Some(outer) => {
                let commitment = self.wide.receive(&mut hashes(&mut transcript))?;
                let channel = self
                    .compiler
                    .create_channel_from_transcript::<StdHashSuite, _, _>(&mut transcript);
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
                let open = chips
                    .zip(bus)
                    .zip(tables)
                    .map(|((chips, bus), tables)| Open { chips, bus, tables })
                    .ok_or("a value that should be in the open is hidden")?;
                self.check_open(open, commitment, &mut hashes(&mut transcript))?
            }
        };
        transcript.finalize()?;
        Ok(shown)
    }

    /// All of the check of one shard that doesn't hide, but for whether the bus is balanced: returns `beta` and the `gammas`, and the ratio of the shard's products. The channel can be a proof's bytes,
    /// or whatever writes down what a check does.
    pub(crate) fn check<C>(&self, about: About, mut channel: C) -> Checked<C, C::Elem>
    where
        C: KnownRoots + GrindingVerifierChannel,
        C::Elem: FieldOps<Scalar = B128> + From<B128> + 'static,
    {
        assert!(self.outer.is_none(), "a proof that hides");
        let commitment = self.wide.receive(&mut channel)?;
        let mut channel = self.compiler.create_channel(channel);
        let open = verify_iop(&self.chips, &self.setups, &self.wide, about, &mut channel)?;
        let mut channel = channel.finish()?;
        let (first, ratio) = self.check_open(open, commitment, &mut channel)?;
        Ok((channel, first, ratio))
    }

    /// What is left of a check when all that it depends on is in the open.
    fn check_open<C>(
        &self,
        open: Open<'_, C::Elem>,
        commitment: C::Commitment,
        channel: &mut C,
    ) -> Result<(Vec<C::Elem>, C::Elem), Error>
    where
        C: KnownRoots,
        C::Elem: FieldOps<Scalar = B128> + From<B128>,
    {
        let Open { chips, bus, tables } = open;
        time("bus", || bus.check(&self.chips(), channel))?;
        time("wiring", || {
            chips.into_iter().try_for_each(|known| known.check(channel))
        })?;
        time("tables", || tables.check(&self.wide, channel))?;
        let pinned = match (self.root, self.wide.log_pin_lanes()) {
            (None, None) => None,
            (Some(root), Some(log)) => {
                Some(channel.known_root(root, 1 << log, self.wide.log_domain()))
            }
            _ => return Err("pinned columns, and no root to know them by".into()),
        };
        time("open", || {
            self.wide.verify(commitment, pinned, &tables.at, channel)
        })?;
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
        rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        self.prove_pinned(None, statement, boundary, columns, rng)
    }

    /// `prove` for chips with pinned columns: `pinned` is what `pin` made.
    pub fn prove_pinned(
        &self,
        pinned: Option<&Pinned<Packed>>,
        statement: &[u64],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        mut rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        assert_eq!(pinned.map(|p| p.root), self.root, "the columns that are pinned");
        let ntt = self.code((self.compiler.max_log_domain_size()).max(self.wide.log_domain()));
        let compiler = Compiler::from_verifier_compiler(&self.compiler, ntt);
        let all = self.about(statement, boundary);
        let about = |shard| all.of(shard, None);
        // Buffers are used again from shard to shard
        let pool = BufferPool::new();
        if self.shards == 1 {
            let go_on = Some(None);
            return vec![self.prove_one(&compiler, pinned, about(0), &columns(0), go_on, &pool, &mut rng)];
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
            self.prove_one(&compiler, pinned, about, &columns(shard), go_on, &pool, &mut rng)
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
        pinned: Option<&Pinned<Packed>>,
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
            pinned,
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
            committed.open(&self.wide, pinned, &at, &mut transcript, ntt, &alloc)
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
pub(crate) struct About {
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
    pinned: Option<&'a Pinned<Packed>>,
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
                self.pinned,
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
