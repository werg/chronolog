//! A proof that some chips' rows satisfy their constraints and that the bus is balanced, with what the verifier puts on it.
//!
//! A hiding proof is the same argument inside of another: every number that the prover says is hidden under a random one, and a proof in the wrapper of Binius64 (Iron Spartan) shows that the verifier
//! would have been content with what is hidden. The tables themselves are masked. What it doesn't hide is how large they are.

use std::sync::{Arc, OnceLock};

use binius_alloc::BufferPool;
use binius_core::{Word, constraint_system::InoutSegment};
use binius_field::field::FieldOps;
use binius_iop::{
    basefold::compiler::BaseFoldVerifierCompiler,
    channel::{
        IOPVerifierChannel,
        grinding::GrindingVerifierChannel,
        oracle_setup::{DummyElem, OracleSetupChannel},
    },
};
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::{IPVerifierChannel, WordIPVerifierChannel};
use binius_ip_prover::channel::WordIPProverChannel;
use binius_m4_verifier::BatchCommitLayout;
use binius_math::{
    FieldBuffer,
    ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded},
};
use binius_prover::protocols::shift::KeyCollection;
use binius_spartan_prover::wrapper::{ReplayChannel, ZKWrappedProverChannel};
use binius_spartan_verifier::wrapper::IronSpartanBuilderChannel;
use binius_transcript::{ProverTranscript, VerifierTranscript, fiat_shamir::Challenger};
use binius_verifier::{
    config::B128,
};
use bytes::{Buf, BufMut};
use rand::{CryptoRng, SeedableRng, rngs::StdRng};
use rayon::prelude::*;

use crate::{
    Error, arith,
    around::{Around, Hidden, Number, known},
    bus::{self, Boundary, Known, Tuples},
    chip::{Chip, Columns, field, halves},
    drawn::{Drawn, MOST_WORK, Suite, TARGET, n_queries},
    opening,
    record::{self, Channel, Num, Said},
    wide::{At, Committed, KnownRoots, Pinned, Pins, Root, Shape, hashes},
};

pub type Packed = binius_field::arch::OptimalPackedB128;

/// The error of a proof, term by term, as powers of two. What is below 2^-115 (sumchecks, products, switching, claims brought together) is left out.
#[derive(Clone, Copy, Debug)]
pub struct Soundness {
    /// `((1 + rate) / 2)^q`, for each of the two openings.
    pub queries: f64,
    /// Bringing the lanes together and folding the code: `8 n / |F|` for a code of length `n`.
    pub code: f64,
    /// `2 N / |F|` for `N` tuples on the longer side of all shards: once for a fingerprint that is zero, once for the products.
    pub bus: f64,
    /// How many hashes a try at the bus takes, as a power of two ([`drawn::MOST_WORK`]). It changes none of the errors, only what a forger pays for each try. The other steps have none.
    pub work: usize,
    /// Of one proof. Each has its queries and its code, and all of them one bus.
    pub shards: usize,
}
impl std::fmt::Display for Soundness {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Self { queries, code, bus, work, .. } = self;
        write!(f, "queries 2^{queries:.1}, code 2^{code:.1}, bus 2^{:.1} a try", bus - *work as f64)?;
        match work {
            0 => Ok(()),
            _ => write!(f, ", of it {work} bits by work (its error is 2^{bus:.1})"),
        }
    }
}
impl Soundness {
    /// `log_domain`: of the longest code.
    pub fn of(chips: &[(&Chip, usize)], shards: usize, log_inverse_rate: usize, log_domain: usize) -> Self {
        Self::by(bus::tuples(chips).map(|n| n * shards as u64), shards, log_inverse_rate, log_domain)
    }
    /// `tuples`: what all proofs of one bus push and pull together, of whatever kinds they are.
    fn by(tuples: [u64; 2], shards: usize, log_inverse_rate: usize, log_domain: usize) -> Self {
        let rate = (-(log_inverse_rate as f64)).exp2();
        let queries = n_queries(log_inverse_rate) as f64;
        Self {
            queries: queries * ((1.0 + rate) / 2.0).log2(),
            code: 3.0 + log_domain as f64 - 128.0,
            bus: 1.0 + (tuples[0].max(tuples[1]) as f64).log2() - 128.0,
            work: 0,
            shards,
        }
    }
    /// With as much work as the bus needs for the target, and one or two bits more. None if it's as good without, and [`Self::holds`] says whether it is enough.
    pub fn with_work(mut self) -> Self {
        let missing = (self.bus - TARGET).max(0.0).ceil() as usize;
        self.work = if missing > 0 { (missing + 1).min(MOST_WORK) } else { 0 };
        self
    }
    /// What a forger's try wins at the worst step, for each hash that it takes.
    pub fn worst(&self) -> f64 {
        self.queries.max(self.code).max(self.bus - self.work as f64)
    }
    /// All errors of all shards together, whatever a try costs. The folds that check them have their own.
    pub fn sum(&self) -> f64 {
        let each = 2.0 * self.queries.exp2() + self.code.exp2();
        (self.shards as f64 * each + self.bus.exp2()).log2()
    }
    /// Whether no step gives more than the target.
    pub fn holds(&self) -> Result<(), Error> {
        match self.worst() <= TARGET + 1e-9 {
            true => Ok(()),
            false => Err(format!("a proof that is sound to 2^{:.1} a try only: {self}", self.worst()).into()),
        }
    }

    /// Before a system is made: by the code of the tables, which is the longest. No array of pinned columns has more rows ([`Shape::new`]), however many there are.
    pub fn before(chips: &[(Chip, usize)], shards: usize, log_inverse_rate: usize) -> Self {
        let of: Vec<_> = chips.iter().map(|(c, n)| (c, *n)).collect();
        Self::of(&of, shards, log_inverse_rate, committed(chips, log_inverse_rate).log_domain())
    }
}

/// Whether places in the tables of a shard, and in the tuples of its rows, are numbers of 32 bits: the checker runs as WebAssembly, where larger ones would come out as small ones.
pub fn has_places(chips: &[(Chip, usize)]) -> bool {
    let sum = |of: &dyn Fn(&Chip) -> usize| -> u64 { chips.iter().map(|(c, n)| (of(c) as u64) << n).sum() };
    let tuples = |push| sum(&|c| c.flushes.iter().filter(|f| f.push == push).count());
    // The code allows for no more committed words than this either. What is pinned comes on top
    let within = [sum(&Chip::n_words), tuples(true), tuples(false)].iter().all(|n| *n <= 1 << 30);
    within && sum(&Chip::n_committed) <= 1 << 29
}

/// How many elements the pinned columns of each of these chips have, and after how many others.
fn pinned_lens(chips: impl Iterator<Item = (usize, (usize, usize))>) -> Vec<(usize, usize)> {
    // Two words make an element
    chips.map(|(n, (len, begin))| (len << (n - 1), begin << (n - 1))).collect()
}

/// The commitment to the pinned columns of these chips: `pins` has for each those of one row after the other. Whoever makes it from the same words gets the same root, whatever other tables a system
/// has: chips without pinned columns can as well be left out.
pub fn pin(chips: &[(&Chip, usize)], pins: &[Vec<u64>], log_inverse_rate: usize) -> Pinned<Packed> {
    assert_eq!(pins.len(), chips.len());
    let columns: Vec<Vec<B128>> = (chips.iter().zip(pins))
        .map(|((chip, n), pins)| {
            let words = chip.fill_pins(pins, *n);
            let two = words.as_chunks::<2>().0.par_iter();
            two.map(|[lo, hi]| field(*lo, *hi)).collect()
        })
        .collect();
    let lens = pinned_lens(chips.iter().map(|(c, n)| (*n, c.pinned_words())));
    let places = Pins::new(lens, log_inverse_rate).expect("pinned columns");
    places.pin(&columns, &ntt(places.log_domain()))
}

/// Only the root of the same, with room for hardly more than what is given: all rows that have something. They are the last ones of each `2^gap` rows of the code, and `nth` says which of those in `pins` a row is.
pub fn root(chips: &[(&Chip, usize)], pins: &[Vec<u64>], nth: impl Fn(usize) -> usize + Sync, gap: usize, log_inverse_rate: usize) -> Root {
    assert_eq!(pins.len(), chips.len());
    let of: Vec<(usize, usize)> = chips.iter().map(|(c, n)| (c.pinned_words().0, *n)).collect();
    for ((n, log), pins) in of.iter().zip(pins) {
        assert!(pins.len() <= n << log && (*n == 0 || pins.len().is_multiple_of(*n)));
    }
    let lens = pinned_lens(chips.iter().map(|(c, n)| (*n, c.pinned_words())));
    let places = Pins::new(lens, log_inverse_rate).expect("pinned columns");
    // They are given row by row
    let word = |t: usize, at: usize| {
        let (n, log) = of[t];
        pins[t].get(nth(at & ((1 << log) - 1)) * n + (at >> log)).copied().unwrap_or(0)
    };
    places.root::<Packed, _>(word, gap, &ntt(places.log_domain() - gap))
}

fn ntt(log_domain: usize) -> NeighborsLastMultiThread<GaoMateerPreExpanded<B128>> {
    let domain = GaoMateerPreExpanded::generate(log_domain);
    NeighborsLastMultiThread::new(domain, rayon::current_num_threads().ilog2() as usize)
}

/// How the tables of these chips are committed to. `arrays`: for each in which array its pinned columns are, if it has some.
fn shape(chips: &[(Chip, usize)], arrays: &[usize], log_inverse_rate: usize) -> Shape {
    // Two words make an element
    let lens = chips.iter().map(|(c, n)| c.n_committed() << (n - 1));
    let pins = pinned_lens(chips.iter().map(|(c, n)| (*n, c.pinned_words())));
    let n = (arrays.iter().zip(&pins)).filter(|(_, (len, _))| *len > 0).map(|(a, _)| a + 1).max();
    let of = |array| {
        let each = arrays.iter().zip(&pins);
        each.map(|(a, pins)| if *a == array { *pins } else { (0, 0) }).collect()
    };
    Shape::new(lens.collect(), (0..n.unwrap_or(0)).map(of).collect(), log_inverse_rate)
}

/// The form of what the tables of these chips commit to, whatever is pinned: pinned columns lie in arrays of their own, none of which is longer.
fn committed(chips: &[(Chip, usize)], log_inverse_rate: usize) -> Shape {
    let lens = chips.iter().map(|(c, n)| c.n_committed() << (n - 1));
    Shape::new(lens.collect(), vec![], log_inverse_rate)
}
/// How many words that is, as a power of two.
pub fn log_committed(chips: &[(Chip, usize)], log_inverse_rate: usize) -> usize {
    committed(chips, log_inverse_rate).log_len() + 1
}

/// So many products the outer circuit of a hiding proof may have. They are filled up to a power of two, and with twice as many a check takes more than the 96 MiB that a checker has in a Worker
/// (tools/test-wasm-native-checker-memory.ts). What one device can't check none takes.
pub const MOST_PRODUCTS: usize = 1 << 17;

/// Chips with the number of rows of each, as a power of two. A clone shares everything but the roots, so there can be one for each choice of modules ([`System::with_roots`]).
#[derive(Clone)]
pub struct System {
    made: Arc<Made>,
    /// The roots of the pinned columns, if the chips have some.
    roots: Vec<Root>,
}
impl std::ops::Deref for System {
    type Target = Made;
    fn deref(&self) -> &Made {
        &self.made
    }
}
/// What takes a while to make, and is the same for all proofs of a kind.
pub struct Made {
    pub soundness: Soundness,
    chips: Vec<(Chip, usize)>,
    setups: Vec<(arith::Setup, BatchCommitLayout)>,
    /// Of the prover alone, so they are made when it first needs them.
    keys: OnceLock<Vec<KeyCollection>>,
    wide: Shape,
    /// For each chip by which root its pinned columns are known.
    arrays: Vec<usize>,
    /// How many proofs make one: all of this kind, or some with one of another ([`Pair`]). If the bus needs work (`soundness`), what shows it comes after them.
    shards: usize,
    /// How many tuples all of them push and pull.
    tuples: [u64; 2],
    compiler: BaseFoldVerifierCompiler<B128>,
    /// For hiding: the proof around the proof.
    outer: Option<Around>,
}

impl Made {
    /// How many products the circuit around a hiding proof has.
    pub fn products(&self) -> usize {
        self.outer.as_ref().map_or(0, |o| o.products)
    }
}

type Checked<C, E> = Result<(C, Vec<E>, E), Error>;

/// What is left to check about values that everybody knows.
struct Open<'a, E> {
    chips: Vec<arith::Known<'a, E>>,
    bus: Known<E>,
    tables: opening::Known<E>,
}
impl<'a, E> Open<'a, E> {
    /// With every value in the open.
    fn open<T>(self, value: impl Fn(&E) -> Option<T>) -> Option<Open<'a, T>> {
        let all = |of: Vec<E>| of.iter().map(&value).collect::<Option<Vec<_>>>();
        let chips = self.chips.into_iter().map(|c| c.open(&value));
        Some(Open {
            chips: chips.collect::<Option<_>>()?,
            bus: Known {
                ratio: value(&self.bus.ratio)?,
                drawn: all(self.bus.drawn)?,
                claimed: all(self.bus.claimed)?,
            },
            tables: self.tables.open(&value)?,
        })
    }
}

impl System {
    pub fn new(
        chips: Vec<(Chip, usize)>,
        log_inverse_rate: usize,
        hiding: bool,
        shards: usize,
    ) -> Self {
        Self::with_work(chips, log_inverse_rate, hiding, shards, 0)
    }
    /// The same with so much work before the numbers are drawn that all shards have in common, as a power of two ([`Soundness::with_work`]). One shard alone draws them itself, and has none.
    pub fn with_work(
        chips: Vec<(Chip, usize)>,
        log_inverse_rate: usize,
        hiding: bool,
        shards: usize,
        work: usize,
    ) -> Self {
        let arrays = vec![0; chips.len()];
        Self::of_arrays(chips, arrays, log_inverse_rate, hiding, shards, work)
    }

    /// With several roots: `arrays` says for each chip by which of them its pinned columns are known.
    pub fn of_arrays(
        chips: Vec<(Chip, usize)>,
        arrays: Vec<usize>,
        log_inverse_rate: usize,
        hiding: bool,
        shards: usize,
        work: usize,
    ) -> Self {
        let of: Vec<_> = chips.iter().map(|(c, n)| (c, *n)).collect();
        let tuples = bus::tuples(&of).map(|n| n * shards as u64);
        Self::with_tuples(chips, arrays, log_inverse_rate, hiding, shards, work, tuples)
    }
    fn with_tuples(
        chips: Vec<(Chip, usize)>,
        arrays: Vec<usize>,
        log_inverse_rate: usize,
        hiding: bool,
        shards: usize,
        work: usize,
        tuples: [u64; 2],
    ) -> Self {
        assert!(shards > 0 && work <= if shards > 1 { MOST_WORK } else { 0 });
        assert_eq!(arrays.len(), chips.len());
        let setups: Vec<_> = chips
            .iter()
            .map(|(chip, log_rows)| {
                let cs = chip.constraint_system();
                let layout = BatchCommitLayout::for_constraint_system(&cs, *log_rows);
                (arith::Setup::new(cs, *log_rows), layout)
            })
            .collect();
        let about = About {
            all: [0; 4],
            hiding,
            roots: (shards > 1).then_some([0; 4]),
        };
        let wide = shape(&chips, &arrays, log_inverse_rate);
        let mut dry = OracleSetupChannel::new(hiding);
        let outer = hiding.then(|| {
            let mut builder = IronSpartanBuilderChannel::new();
            drop(
                verify_iop(&chips, &setups, &wide, about, &mut builder)
                    .expect("a dry run accepts everything"),
            );
            Around::new(builder)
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
            &binius_iop::merkle_tree::BinaryMerkleTreeScheme::<B128, Suite>::new(),
            dry.into_oracle_schedule(),
            log_inverse_rate,
            n_queries(log_inverse_rate),
        );
        let log_domain = compiler.max_log_domain_size().max(wide.log_domain());
        let soundness = Soundness {
            work,
            ..Soundness::by(tuples, shards, log_inverse_rate, log_domain)
        };
        // Nobody gets a system that is less sound: whoever makes proofs larger says so first, with `Soundness::before`
        soundness.holds().unwrap_or_else(|e| panic!("{e}"));
        let made = Made {
            soundness,
            chips,
            setups,
            keys: OnceLock::new(),
            wide,
            arrays,
            shards,
            tuples,
            compiler,
            outer,
        };
        Self {
            made: Arc::new(made),
            roots: vec![],
        }
    }

    /// See [`pin`]. For a system with one root.
    pub fn pin(&self, pins: &[Vec<u64>]) -> Pinned<Packed> {
        assert_eq!(self.wide.pin_sizes().len(), 1, "one root");
        pin(&self.chips(), pins, self.wide.log_inverse_rate())
    }

    /// Proofs are only of rows with these pinned columns.
    pub fn with_root(self, root: Root) -> Self {
        self.with_roots(vec![root])
    }
    /// One for each array.
    pub fn with_roots(mut self, roots: Vec<Root>) -> Self {
        assert_eq!(self.wide.pin_sizes().len(), roots.len(), "a root for all that is pinned");
        self.roots = roots;
        self
    }

    /// How many words the commitment to all tables has room for. It is a power of two, and all of it costs.
    pub fn committed_words(&self) -> usize {
        2 << self.wide.log_len()
    }

    pub fn n_chips(&self) -> usize {
        self.chips.len()
    }
    fn chips(&self) -> Vec<(&Chip, usize)> {
        self.chips.iter().map(|(c, n)| (c, *n)).collect()
    }

    /// What a proof is of: the chips, how many rows they have, and the form of what it says. The same for all proofs of a kind. Which pinned columns it has is said after it.
    fn form(&self, statement: usize, boundary: &[Tuples<impl Clone>; 2]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        let mut put = |words: &[u64]| {
            h.update(&(words.len() as u64).to_le_bytes());
            words.iter().for_each(|w| {
                h.update(&w.to_le_bytes());
            });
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
        // Which root is for which chip
        let arrays = self.arrays.iter().map(|a| *a as u64);
        put(&[&[self.roots.len() as u64][..], &arrays.collect::<Vec<_>>()].concat());
        if self.soundness.work > 0 {
            put(&[u64::from_le_bytes(*b"work\0\0\0\0"), self.soundness.work as u64]);
        }
        put(&[statement as u64]);
        for side in boundary {
            let each = side.iter().flat_map(|(tag, words)| [*tag, words.len() as u64]);
            put(&each.collect::<Vec<_>>());
        }
        h.finalize().into()
    }

    /// All that a proof is about. The random numbers are drawn after it, so nobody can look for a claim that fits to them.
    fn about(&self, statement: &[u64], boundary: &Boundary) -> About {
        let sides = boundary.numbers(|n| n);
        self.about_by(&[self.form(statement.len(), &sides)], &self.roots, statement, &sides)
    }
    fn about_by(&self, forms: &[[u8; 32]], roots: &[Root], statement: &[u64], sides: &[Tuples<B128>; 2]) -> About {
        let mut all = Drawn::default();
        forms.iter().chain(roots).for_each(|of| all.observer().put_slice(of));
        let words = sides.iter().flatten().flat_map(|(_, words)| words);
        let words = statement.iter().map(|w| field(*w, 0)).chain(words.copied());
        words.for_each(|w| all.observer().put_u128_le(w.into()));
        About {
            all: std::array::from_fn(|_| all.sampler().get_u64_le()),
            hiding: self.outer.is_some(),
            roots: None,
        }
    }

    /// All that the numbers depend on that all shards have in common, but for the work.
    fn before_work(about: About, roots: &[&[u8]]) -> Drawn {
        let mut all = Drawn::default();
        about
            .all
            .iter()
            .for_each(|w| all.observer().put_u64_le(*w));
        roots.iter().for_each(|r| all.observer().put_slice(r));
        all
    }
    /// The work for these commitments, if there has to be some: as [`Self::shared`] reads it.
    pub(crate) fn work(&self, about: About, roots: &[&[u8]]) -> Vec<u8> {
        let mut all = ProverTranscript::new(Self::before_work(about, roots));
        if self.soundness.work > 0 {
            all.grind(self.soundness.work);
        }
        all.finalize()
    }
    /// The first random numbers of all shards, by the commitments of all and then the work. Each try at other numbers takes the work once more, since nothing that they depend on comes after it. Also
    /// whether it was enough: whoever checks a proof asks [`Self::shared`].
    fn shared_by(&self, about: About, roots: &[&[u8]], work: &[u8]) -> Result<([u64; 4], Vec<B128>, bool), Error> {
        let mut all = VerifierTranscript::new(Self::before_work(about, roots), work.to_vec());
        let mut enough = true;
        if self.soundness.work > 0 {
            enough = match all.verify_grind(self.soundness.work) {
                Ok(_) => true,
                Err(binius_transcript::Error::InsufficientWork { .. }) => false,
                Err(_) => return Err("a proof without its work".into()),
            };
            // The next numbers begin at a hash of their own
            all.observe().write_scalar(B128::new(0));
        }
        let mut number = || -> B128 { IPVerifierChannel::sample(&mut all) };
        let [a, b] = [number(), number()].map(halves);
        let numbers = (0..self.n_shared()).map(|_| number()).collect();
        all.finalize().map_err(|_| "more than the work")?;
        Ok(([a[0], a[1], b[0], b[1]], numbers, enough))
    }
    fn shared(&self, about: About, roots: &[&[u8]], work: &[u8]) -> Result<([u64; 4], Vec<B128>), Error> {
        match self.shared_by(about, roots, work)? {
            (by_roots, numbers, true) => Ok((by_roots, numbers)),
            _ => Err(LITTLE.into()),
        }
    }
    /// Of a proof the proofs of the shards, and the work.
    pub(crate) fn parts_of<'a>(&self, proof: &'a [Vec<u8>]) -> Result<(&'a [Vec<u8>], &'a [u8]), Error> {
        let (shards, work) = match proof {
            [shards @ .., work] if self.soundness.work > 0 => (shards, &work[..]),
            _ => (proof, &[][..]),
        };
        if shards.len() != self.shards || shards.iter().any(|p| p.len() < ROOT) {
            return Err("another number of shards".into());
        }
        Ok((shards, work))
    }

    /// What the checks of all shards of a proof have in common, for whoever records them apart from each other: what the proof is about, the digest of the roots (two cells each) and the first random
    /// numbers.
    pub fn in_common(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        proof: &[Vec<u8>],
    ) -> Result<Vec<B128>, Error> {
        self.common_by(statement, boundary, proof, true)
    }
    /// The same if there was too little work, for tests.
    pub fn in_common_unchecked(&self, statement: &[u64], boundary: &Boundary, proof: &[Vec<u8>]) -> Result<Vec<B128>, Error> {
        self.common_by(statement, boundary, proof, false)
    }
    fn common_by(&self, statement: &[u64], boundary: &Boundary, proof: &[Vec<u8>], checked: bool) -> Result<Vec<B128>, Error> {
        self.common_of(self.about(statement, boundary), proof, checked)
    }
    fn common_of(&self, about: About, proof: &[Vec<u8>], checked: bool) -> Result<Vec<B128>, Error> {
        let (proof, work) = self.parts_of(proof)?;
        let roots: Vec<_> = proof.iter().map(|p| &p[..ROOT]).collect();
        let (by_roots, numbers, enough) = self.shared_by(about, &roots, work)?;
        if checked && !enough {
            return Err(LITTLE.into());
        }
        let cells = |w: [u64; 4]| [field(w[0], w[1]), field(w[2], w[3])];
        Ok([&cells(about.all)[..], &cells(by_roots), &numbers].concat())
    }

    /// `statement` is anything else that the proof is to be bound to.
    pub fn verify(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        proof: &[Vec<u8>],
    ) -> Result<(), Error> {
        let (proof, work) = self.parts_of(proof)?;
        let all = self.about(statement, boundary);
        // The tables are what a proof begins with, in one commitment
        let roots: Vec<_> = proof.iter().map(|p| &p[..ROOT]).collect();
        let (roots, numbers) = self.shared(all, &roots, work)?;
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
        bus::balanced(&self.chips(), self.tuples, boundary, first[0], &first[1..], &ratios)
    }

    /// `verify` once more, over numbers that write down what is done with them (`record`): in all of a check nothing else decides. Without a proof, the same steps over zeros. Whoever calls it has the
    /// statement and the boundary in cells: words, with zeros above.
    pub fn record(
        &self,
        statement: &[Num],
        boundary: &[Tuples<Num>; 2],
        proof: Option<&[Vec<u8>]>,
    ) -> Result<(), Error> {
        self.record_by(&self.known(), statement, boundary, proof)
    }
    /// The same of a proof with other pinned columns of the same form: `known` are their roots, which may be cells. So one circuit serves for all of them, and it says nothing of where the roots are from.
    pub fn record_by(
        &self,
        known: &[[Num; 2]],
        statement: &[Num],
        boundary: &[Tuples<Num>; 2],
        proof: Option<&[Vec<u8>]>,
    ) -> Result<(), Error> {
        assert_eq!(known.len(), self.roots.len());
        let (proof, work) = proof.map(|p| self.parts_of(p)).transpose()?.unzip();
        let about = self.record_about(statement, boundary, known);
        let roots: Vec<_> = (0..self.shards)
            .map(|shard| root_of(proof.map(|p| &p[shard][..]), Num::said))
            .collect();
        if self.shards == 1 {
            let none = Num::from(B128::new(0));
            let (first, ratio) =
                self.record_shard(about, None, none, &roots[0], known, proof.map(|p| &p[0][..]))?;
            self.record_balance(boundary, &first, &[ratio]);
            return Ok(());
        }
        let shared = self.record_shared(about, &roots, work)?;
        let ratio = self.record_shards(about, &shared, known, Num::from(B128::new(0)), &roots, proof)?;
        self.record_balance(boundary, &shared.numbers, &[ratio]);
        Ok(())
    }

    /// The roots of the pinned columns, as part of the check.
    pub(crate) fn known(&self) -> Vec<[Num; 2]> {
        self.roots.iter().map(|root| root_of(Some(root), Num::from)).collect()
    }

    /// `about` in cells.
    pub(crate) fn record_about(
        &self,
        statement: &[Num],
        boundary: &[Tuples<Num>; 2],
        known: &[[Num; 2]],
    ) -> [Num; 2] {
        Self::record_about_by(&[self.form(statement.len(), boundary)], statement, boundary, known)
    }
    fn record_about_by(forms: &[[u8; 32]], statement: &[Num], boundary: &[Tuples<Num>; 2], known: &[[Num; 2]]) -> [Num; 2] {
        let mut said = Said::default();
        for half in forms.as_flattened().as_chunks::<16>().0 {
            said.say(B128::new(u128::from_le_bytes(*half)).into());
        }
        known.iter().flatten().for_each(|n| said.say(*n));
        let tuples = boundary.iter().flatten().flat_map(|(_, words)| words);
        statement.iter().chain(tuples).for_each(|n| said.say(*n));
        [said.number(), said.number()]
    }

    /// `shared` in cells: `roots` are those of all shards. `work` is none if there is no proof yet.
    pub(crate) fn record_shared(&self, about: [Num; 2], roots: &[[Num; 2]], work: Option<&[u8]>) -> Result<Shared, Error> {
        assert_eq!(roots.len(), self.shards);
        let bits = self.soundness.work;
        let said = [&about[..], roots.as_flattened()].concat();
        let words = |cells: &[Num]| cells.iter().flat_map(|n| halves(n.value())).map(Word).collect::<Vec<_>>();
        let (first, zero) = (words(&said), [Num::from(B128::new(0))]);
        let all = [vec![said], if bits > 0 { vec![zero.to_vec()] } else { vec![] }].concat();
        let mut shared = Channel::new(work.map(<[u8]>::to_vec), all, vec![]);
        WordIPVerifierChannel::<B128>::observe_words(&mut shared, &first);
        if bits > 0 {
            shared.verify_grind(bits).map_err(|e| match e {
                binius_transcript::Error::InsufficientWork { .. } => LITTLE,
                _ => "a proof without its work",
            })?;
            WordIPVerifierChannel::<B128>::observe_words(&mut shared, &words(&zero));
        }
        let by_roots = [shared.sample(), shared.sample()];
        let numbers = (0..self.n_shared()).map(|_| shared.sample()).collect();
        shared.finish()?;
        Ok(Shared { by_roots, numbers })
    }

    /// How many random numbers all shards have in common.
    pub(crate) fn n_shared(&self) -> usize {
        1 + bus::n_gammas(&self.chips())
    }

    /// How many roots its pinned columns have.
    pub fn n_roots(&self) -> usize {
        self.roots.len()
    }

    /// How many numbers `in_common` has.
    pub fn n_in_common(&self) -> usize {
        4 + self.n_shared()
    }

    /// The checks of some shards of several, and the product of their ratios. Their places are `first` with 0, 1, … added into the upper word, so `first` is a multiple of a power of two that isn't less
    /// than their number (`place`).
    pub(crate) fn record_shards(
        &self,
        about: [Num; 2],
        shared: &Shared,
        known: &[[Num; 2]],
        first: Num,
        roots: &[[Num; 2]],
        proof: Option<&[Vec<u8>]>,
    ) -> Result<Num, Error> {
        assert!(proof.is_none_or(|p| p.len() == roots.len()));
        let mut all = Num::from(B128::new(1));
        for (i, root) in roots.iter().enumerate() {
            let at = first + Num::from(place(i));
            let proof = proof.map(|p| &p[i][..]);
            let (numbers, ratio) =
                self.record_shard(about, Some(shared.by_roots), at, root, known, proof)?;
            numbers.iter().zip(&shared.numbers).for_each(|(a, b)| a.equals(b));
            all *= ratio;
        }
        Ok(all)
    }

    /// The check of one shard, whose tables have this root: the first random numbers, and its ratio.
    fn record_shard(
        &self,
        about: [Num; 2],
        by_roots: Option<[Num; 2]>,
        place: Num,
        root: &[Num; 2],
        known: &[[Num; 2]],
        proof: Option<&[u8]>,
    ) -> Result<(Vec<Num>, Num), Error> {
        let words = |all: [Num; 2]| {
            let [a, b] = all.map(|n| halves(n.value()));
            [a[0], a[1], b[0], b[1]]
        };
        let own = [about[0], about[1] + place];
        let said = [Some(own), by_roots].into_iter().flatten();
        let said = said.map(|both| both.to_vec()).collect();
        let channel = record::Channel::new(proof.map(<[u8]>::to_vec), said, known.to_vec());
        // Only said to the channel, which has them in cells
        let about = About {
            all: words(own),
            hiding: self.outer.is_some(),
            roots: by_roots.map(words),
        };
        let (channel, first, ratio) = self.check(about, channel)?;
        record::both_equal(&channel.first_root(), root);
        channel.finish()?;
        Ok((first, ratio))
    }

    /// That the bus comes out even over the boundary and all shards. `ratios` can be of several shards each.
    pub(crate) fn record_balance(&self, boundary: &[Tuples<Num>; 2], numbers: &[Num], ratios: &[Num]) {
        assert!(ratios.len() <= self.shards);
        let excess = time("balance", || {
            bus::excess(self.tuples, boundary, &numbers[0], &numbers[1..], ratios)
        });
        excess.equals(&Num::from(B128::new(0)));
    }

    /// That one shard's rows are right. Returns `beta` and the `gammas`, and the ratio of its products.
    fn verify_one(&self, about: About, proof: &[u8]) -> Result<(Vec<B128>, B128), Error> {
        let mut transcript = VerifierTranscript::new(Drawn::default(), proof.to_vec());
        let (_, first, ratio) = self.check(about, hashes(&mut transcript))?;
        transcript.finalize()?;
        Ok((first, ratio))
    }

    /// All of the check of one shard, but for whether the bus is balanced: returns `beta` and the `gammas`, and the ratio of the shard's products. The channel can be a proof's bytes, or whatever writes
    /// down what a check does.
    pub(crate) fn check<C>(&self, about: About, mut channel: C) -> Checked<C, C::Elem>
    where
        C: KnownRoots + GrindingVerifierChannel,
        C::Elem: Number,
    {
        let commitment = self.wide.receive(&mut channel)?;
        let mut channel = self.compiler.create_channel(channel);
        let (mut channel, open) = match &self.outer {
            None => {
                let open = verify_iop(&self.chips, &self.setups, &self.wide, about, &mut channel)?;
                (time("own oracles", || channel.finish())?, open)
            }
            Some(around) => {
                let mut channel = Hidden::new(channel, around)?;
                let open = time("inner", || {
                    verify_iop(&self.chips, &self.setups, &self.wide, about, &mut channel)
                })?;
                let open = open.open(known);
                let open = open.ok_or("a value that should be in the open is hidden")?;
                (time("wrapped", || channel.finish())?, open)
            }
        };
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
        let sizes = self.wide.pin_sizes();
        if sizes.len() != self.roots.len() {
            return Err("pinned columns, and no root to know them by".into());
        }
        let pinned = sizes.iter().enumerate().map(|(i, size)| {
            let depth = size.log_rows + self.wide.log_inverse_rate();
            channel.known_root(i, self.roots[i], 1 << size.log_lanes, depth)
        });
        let pinned = pinned.collect();
        time("open", || {
            self.wide.verify(commitment, pinned, &tables.at, channel)
        })?;
        let n = 1 + bus::n_gammas(&self.chips());
        Ok((bus.drawn[..n].to_vec(), bus.ratio))
    }

    /// Panics in a hiding system if the rows aren't those of a run that the boundary says: there is no proof of a proof that doesn't hold.
    /// `rng` makes the numbers that a hiding proof hides by. Whoever can guess them sees all.
    ///
    /// `columns` gives the tables of a shard, twice if there are several: all are committed before anything is proved, and no two are held at the same time. A proof for each shard, and then the work if
    /// there is any.
    pub fn prove(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        self.prove_pinned(&[], statement, boundary, columns, rng)
    }

    /// `prove` for chips with pinned columns: `pinned` is what `pin` made for each root.
    pub fn prove_pinned(
        &self,
        pinned: &[&Pinned<Packed>],
        statement: &[u64],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        self.prove_by(pinned, statement, boundary, columns, None, rng)
    }
    /// The same after this work, be it any or none, so that tests can see what a check says of it.
    pub fn prove_by(
        &self,
        pinned: &[&Pinned<Packed>],
        statement: &[u64],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        work: Option<&dyn Fn(&dyn Fn(usize) -> Vec<u8>) -> Vec<u8>>,
        mut rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        let own = Own { system: self, pinned, n: self.shards, columns: &columns };
        prove_all(&[own], self.about(statement, boundary), work, &mut rng)
    }

    /// `go_on`: with what first random numbers, if they come from outside. None: only commits.
    fn prove_one(
        &self,
        compiler: &Compiler,
        pinned: &[&Pinned<Packed>],
        about: About,
        columns: Vec<Columns>,
        go_on: Option<Option<&[B128]>>,
        alloc: &BufferPool,
        rng: &mut impl CryptoRng,
    ) -> Vec<u8> {
        let chips = self.chips();
        assert_eq!(chips.len(), columns.len());
        chips.iter().zip(&columns).for_each(|((c, n), t)| {
            assert_eq!(
                (c.n_words() << n, *n),
                (t.words.len(), t.log_rows),
                "{}",
                c.name
            )
        });
        let mut transcript = ProverTranscript::new(Drawn::default());
        let ntt = compiler.ntt();
        let mut committed = time("commit", || {
            let words: Vec<_> = columns.iter().map(|c| c.as_words()).collect();
            (self.wide).commit::<Packed, _, _>(&words, &mut transcript, ntt, &mut *rng, &alloc)
        });
        let Some(shared) = go_on else {
            return transcript.finalize();
        };
        let run = Proving {
            system: self,
            columns,
            committed: &mut committed,
            pinned,
            about,
            shared,
        };
        let at = match &self.outer {
            None => {
                let mut channel = compiler
                    .create_channel_without_zk_from_transcript::<Suite, _, _, _>(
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
                let channel = compiler.create_channel_from_transcript::<Suite, _, _, _>(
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
            committed.open(&self.wide, pinned, &at, &mut transcript, ntt, &&BufferPool::new())
        });
        transcript.finalize()
    }
}

/// Some of the proofs that have one bus: `n` by one system, whose tables `columns` gives by their place among these.
struct Own<'a> {
    system: &'a System,
    pinned: &'a [&'a Pinned<Packed>],
    n: usize,
    columns: &'a dyn Fn(usize) -> Vec<Columns>,
}

/// All proofs that have one bus, one kind after the other, and the work that the first kind says. All tables are committed before anything is proved.
fn prove_all(
    kinds: &[Own],
    all: About,
    work: Option<&dyn Fn(&dyn Fn(usize) -> Vec<u8>) -> Vec<u8>>,
    rng: &mut impl CryptoRng,
) -> Vec<Vec<u8>> {
    let compilers: Vec<Compiler> = kinds
        .iter()
        .map(|Own { system, pinned, .. }| {
            assert!(pinned.iter().map(|p| p.root).eq(system.roots.iter().copied()), "the columns that are pinned");
            let ntt = ntt(system.compiler.max_log_domain_size().max(system.wide.log_domain()));
            Compiler::from_verifier_compiler(&system.compiler, ntt)
        })
        .collect();
    let each: Vec<(usize, usize)> = kinds.iter().enumerate().flat_map(|(k, own)| (0..own.n).map(move |i| (k, i))).collect();
    let first = kinds[0].system;
    assert!(kinds.iter().all(|own| own.system.shards == each.len()), "systems for another number of proofs");
    // Buffers are used again from shard to shard. A pool never gives any back, so what is only needed for a while has pools of its own
    let pool = BufferPool::new();
    if let [(0, 0)] = each[..] {
        let go_on = Some(None);
        return vec![first.prove_one(&compilers[0], kinds[0].pinned, all.of(0, None), (kinds[0].columns)(0), go_on, &pool, rng)];
    }
    let seeds: Vec<[u8; 32]> = each
        .iter()
        .map(|_| {
            let mut seed = [0; 32];
            rng.fill_bytes(&mut seed);
            seed
        })
        .collect();
    let one = |at: usize, go_on: Option<&[B128]>, about: About| {
        let (k, i) = each[at];
        let Own { system, pinned, columns, .. } = &kinds[k];
        // The same numbers hide a table both times that it is committed
        let mut rng = StdRng::from_seed(seeds[at]);
        let go_on = go_on.map(|numbers| Some(&numbers[..system.n_shared()]));
        system.prove_one(&compilers[k], pinned, about, columns(i), go_on, &pool, &mut rng)
    };
    let roots: Vec<Vec<u8>> = (0..each.len()).map(|i| one(i, None, all.of(i, None))).collect();
    assert!(roots.iter().all(|r| r.len() == ROOT), "one commitment");
    let own: Vec<_> = roots.iter().map(|r| &r[..]).collect();
    let work = match work {
        None => first.work(all, &own),
        Some(other) => other(&|shards| first.work(all, &own[..shards])),
    };
    let (by_roots, numbers, _) = first.shared_by(all, &own, &work).expect("work of this length");
    let mut proofs: Vec<_> = (0..each.len())
        .map(|i| {
            let proof = one(i, Some(&numbers), all.of(i, Some(by_roots)));
            assert_eq!(proof[..ROOT], roots[i], "the same tables again");
            proof
        })
        .collect();
    if first.soundness.work > 0 {
        proofs.push(work);
    }
    proofs
}

/// The shards of a run, and one proof more of another kind on the same bus: that of its modules. Which lines a run reads and what its cells have at first is on the bus once for all shards, so no shard has a table
/// of a module, and how many modules there are and how large they are costs a run once.
///
/// All proofs draw their first random numbers from the commitments of all, after the work: also how often which line is read is among them. There is just one proof of the second kind, and it is the last one.
#[derive(Clone)]
pub struct Pair {
    pub shards: System,
    pub modules: System,
}
impl Pair {
    /// `chips` with their rows in each of `n` shards, which have nothing pinned, and those of the proof beside them, with what array each has its pinned columns in ([`System::of_arrays`]).
    pub fn new(
        chips: Vec<(Chip, usize)>,
        n: usize,
        (others, arrays): (Vec<(Chip, usize)>, Vec<usize>),
        log_inverse_rate: usize,
    ) -> Result<Self, Error> {
        let of = |chips: &[(Chip, usize)]| bus::tuples(&chips.iter().map(|(c, n)| (c, *n)).collect::<Vec<_>>());
        let (own, beside) = (of(&chips), of(&others));
        let tuples = [0, 1].map(|side| own[side] * n as u64 + beside[side]);
        if !has_places(&chips) || !has_places(&others) || chips.iter().any(|(c, _)| c.pinned_words().0 > 0) {
            return Err("tables too large to be checked, or lines of a module in a shard".into());
        }
        // The bus is one, so its work is, too
        let sound = |chips: &[(Chip, usize)]| Soundness {
            bus: Soundness::by(tuples, n + 1, log_inverse_rate, 0).bus,
            ..Soundness::before(chips, n + 1, log_inverse_rate)
        }
        .with_work();
        let work = sound(&chips).work;
        for all in [&chips, &others] {
            sound(all).holds()?;
        }
        let none = vec![0; chips.len()];
        let shards = System::with_tuples(chips, none, log_inverse_rate, false, n + 1, work, tuples);
        let modules = System::with_tuples(others, arrays, log_inverse_rate, false, n + 1, work, tuples);
        if modules.n_shared() > shards.n_shared() {
            return Err("tuples that no shard could take".into());
        }
        Ok(Self { shards, modules })
    }
    pub fn with_roots(mut self, roots: Vec<Root>) -> Self {
        self.modules = self.modules.with_roots(roots);
        self
    }
    /// How many shards a run has, without the proof beside them.
    pub fn n_shards(&self) -> usize {
        self.shards.shards - 1
    }

    fn forms(&self, boundary: &[Tuples<impl Clone>; 2]) -> [[u8; 32]; 2] {
        [&self.shards, &self.modules].map(|of| of.form(0, boundary))
    }
    /// What all of these proofs are about: both kinds, the roots of the modules, and the boundary.
    fn about(&self, boundary: &Boundary) -> About {
        let sides = boundary.numbers(|n| n);
        self.shards.about_by(&self.forms(&sides), &self.modules.roots, &[], &sides)
    }
    /// The same in cells. `known`: the roots of the modules.
    pub(crate) fn record_about(&self, boundary: &[Tuples<Num>; 2], known: &[[Num; 2]]) -> [Num; 2] {
        System::record_about_by(&self.forms(boundary), &[], boundary, known)
    }

    /// The proofs of the shards, that of the modules, and the work, if there is any.
    pub fn prove(
        &self,
        pinned: &[&Pinned<Packed>],
        boundary: &Boundary,
        columns: impl Fn(usize) -> Vec<Columns>,
        of_modules: impl Fn() -> Vec<Columns>,
        mut rng: impl CryptoRng,
    ) -> Vec<Vec<u8>> {
        let of_modules = |_| of_modules();
        let shards = Own { system: &self.shards, pinned: &[], n: self.n_shards(), columns: &columns };
        let modules = Own { system: &self.modules, pinned, n: 1, columns: &of_modules };
        prove_all(&[shards, modules], self.about(boundary), None, &mut rng)
    }

    /// What the checks of all of these proofs have in common ([`System::in_common`]).
    pub fn in_common(&self, boundary: &Boundary, proof: &[Vec<u8>]) -> Result<Vec<B128>, Error> {
        self.shards.common_of(self.about(boundary), proof, true)
    }

    /// The check of all of them, as a fold makes it ([`crate::fold::whole_run`]).
    pub fn verify(&self, boundary: &Boundary, proof: &[Vec<u8>]) -> Result<(), Error> {
        let (proof, work) = self.shards.parts_of(proof)?;
        let all = self.about(boundary);
        let roots: Vec<_> = proof.iter().map(|p| &p[..ROOT]).collect();
        let (roots, numbers) = self.shards.shared(all, &roots, work)?;
        let mut ratios = vec![];
        for (i, proof) in proof.iter().enumerate() {
            let system = if i < self.n_shards() { &self.shards } else { &self.modules };
            let (first, ratio) = system.verify_one(all.of(i, Some(roots)), proof)?;
            if first != numbers[..system.n_shared()] {
                return Err("other random numbers than those of all shards".into());
            }
            ratios.push(ratio);
        }
        let of = &self.shards;
        bus::balanced(&of.chips(), of.tuples, boundary, numbers[0], &numbers[1..], &ratios)
    }
}

/// Upstream's openings want something to open, and without the numbers that hide there may be nothing but the tables.
const NOTHING: usize = 128;
const LITTLE: &str = "a proof with too little work";
/// Bytes of a commitment.
const ROOT: usize = 32;
type Compiler =
    BaseFoldProverCompiler<Packed, NeighborsLastMultiThread<GaoMateerPreExpanded<B128>>>;

/// What all shards draw in common, in cells: a digest of the roots, and the first random numbers.
pub(crate) struct Shared {
    pub by_roots: [Num; 2],
    pub numbers: Vec<Num>,
}
/// What the number of a shard adds to the second half of what it is about.
pub(crate) fn place(shard: usize) -> B128 {
    field(0, shard as u64)
}
/// The root that a proof begins with, or zeros.
pub(crate) fn root_of(proof: Option<&[u8]>, cell: fn(B128) -> Num) -> [Num; 2] {
    [0, 16].map(|at| {
        let half = proof.map_or([0; 16], |p| p[at..][..16].try_into().expect("16 bytes"));
        cell(B128::new(u128::from_le_bytes(half)))
    })
}

/// What a shard's random numbers depend on besides its own tables.
#[derive(Clone, Copy)]
pub(crate) struct About {
    all: [u64; 4],
    hiding: bool,
    /// Of the tables of all shards, if there are several.
    roots: Option<[u64; 4]>,
}
impl About {
    /// Whether the tables are all that is committed: products of integers have oracles, and so has what hides.
    fn nothing(&self, chips: &[(Chip, usize)]) -> bool {
        !self.hiding && !chips.iter().any(|(c, _)| c.multiplies())
    }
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

pub fn time<T>(what: &str, f: impl FnOnce() -> T) -> T {
    // A module without imports has no clock
    if cfg!(all(target_arch = "wasm32", target_os = "unknown")) {
        return f();
    }
    let shown = std::env::var_os("WASM_NATIVE_TIMES").is_some();
    let start = std::time::Instant::now();
    let out = if shown { record::counted(what, f) } else { f() };
    if shown {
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
    columns: Vec<Columns>,
    committed: &'a mut Committed<Packed, &'p BufferPool>,
    pinned: &'a [&'a Pinned<Packed>],
    about: About,
    shared: Option<&'a [B128]>,
}
impl<'p> Proving<'_, 'p> {
    /// All but the opening of the tables. Returns where that is to be.
    fn prove<C>(self, channel: &mut C, alloc: &&'p BufferPool) -> At<B128>
    where
        C: IOPProverChannel<Packed, &'p BufferPool> + WordIPProverChannel<B128, Word = Word>,
    {
        let chips = self.system.chips();
        channel.observe_words(&self.about.all.map(Word));
        if self.about.nothing(&self.system.chips) {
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
                &&BufferPool::new(),
            )
        });
        let setups = &self.system.setups;
        let keys = self.system.keys.get_or_init(|| {
            let each = setups.iter().map(|(s, _)| KeyCollection::build(s.cs(), InoutSegment::Hidden));
            each.collect()
        });
        let tables: Vec<_> =
            chips.iter().zip(&self.columns).map(|((chip, _), c)| chip.table(c)).collect();
        let own = BufferPool::new();
        for (i, ((setup, _), keys)) in setups.iter().zip(keys).enumerate()
        {
            claims.push(time(chips[i].0.name, || {
                setup.prove::<Packed, _, _, _>(i, keys, &tables[i], channel, alloc, &&own)
            }));
        }
        drop(own);
        let bits = time("bits", || opening::bits::<Packed>(&claims, &tables));
        drop(tables);
        let words: Vec<_> = self.columns.iter().map(|c| c.as_words()).collect();
        self.committed.lay_out(&self.system.wide, &words);
        drop(self.columns);
        time("claims", || {
            opening::prove(
                &claims,
                bits,
                &self.system.wide,
                self.committed,
                self.pinned,
                channel,
                &&BufferPool::new(),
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
    if about.nothing(chips) {
        channel.recv_oracle(NOTHING, false)?;
    }
    if let Some(roots) = about.roots {
        channel.observe_words(&roots.map(Word));
    }
    let of = chips.iter().map(|(c, n)| (c, *n)).collect::<Vec<_>>();
    let (mut claims, bus) = time("bus's argument", || {
        bus::verify(&of, about.roots.is_some(), channel)
    })?;
    let mut open = vec![];
    for (i, (setup, _)) in setups.iter().enumerate() {
        let (claim, known) = time(chips[i].0.name, || setup.verify(i, channel))?;
        claims.push(claim);
        open.push(known);
    }
    Ok(Open {
        chips: open,
        bus,
        tables: time("claims", || opening::verify(claims, wide, channel))?,
    })
}
