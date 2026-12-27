//! A proof that some chips' rows satisfy their constraints and that the bus is balanced, with what the verifier puts on it.
//!
//! A hiding proof is the same argument inside of another: every number that the prover says is hidden under a random one, and a proof in the wrapper of Binius64 (Iron Spartan) shows that the verifier
//! would have been content with what is hidden. The tables themselves are masked. What it doesn't hide is how large they are.

use std::sync::Arc;

use binius_alloc::{Allocator, BufferPool};
use binius_core::{Word, constraint_system::InoutSegment};
use binius_field::{PackedField, WideMul};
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
use binius_math::ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded};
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
use rand::CryptoRng;
use sha2::{Digest, Sha256};

use crate::{
    Error, arith,
    bus::{self, Boundary, Known},
    chip::{Chip, Columns},
    opening,
};

pub type Packed = binius_field::arch::OptimalPackedB128;

/// Chips with the number of rows of each, as a power of two.
pub struct System {
    chips: Vec<(Chip, usize)>,
    setups: Vec<(arith::Setup, BatchCommitLayout)>,
    keys: Vec<KeyCollection>,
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
}

impl System {
    pub fn new(chips: Vec<(Chip, usize)>, log_inverse_rate: usize, hiding: bool) -> Self {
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
        let about = [0; 4];
        let mut dry = OracleSetupChannel::new(hiding);
        let outer = hiding.then(|| {
            let mut builder = IronSpartanBuilderChannel::new();
            drop(
                verify_iop(&chips, &setups, about, &mut builder)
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
        drop(verify_iop(&chips, &setups, about, &mut dry).expect("a dry run accepts everything"));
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
            compiler,
            outer,
        }
    }

    fn chips(&self) -> Vec<(&Chip, usize)> {
        self.chips.iter().map(|(c, n)| (c, *n)).collect()
    }

    /// All that a proof is about. The random numbers are drawn after it, so nobody can look for a claim that fits to them.
    fn about(&self, statement: &[u64], boundary: &Boundary) -> [u64; 4] {
        let mut h = Sha256::new();
        let mut put = |words: &[u64]| {
            h.update((words.len() as u64).to_le_bytes());
            words.iter().for_each(|w| h.update(w.to_le_bytes()));
        };
        put(&[
            u64::from_le_bytes(*b"wasm/v0\0"),
            self.outer.is_some() as u64,
            self.chips.len() as u64,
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
        let digest: [u8; 32] = h.finalize().into();
        std::array::from_fn(|i| {
            u64::from_le_bytes(digest[8 * i..][..8].try_into().expect("eight bytes"))
        })
    }

    /// `statement` is anything else that the proof is to be bound to.
    pub fn verify(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        proof: &[u8],
    ) -> Result<(), Error> {
        let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof.to_vec());
        let mut channel = self
            .compiler
            .create_channel_from_transcript::<StdHashSuite, _, _>(&mut transcript);
        let about = self.about(statement, boundary);
        let Open { chips, bus } = match &self.outer {
            None => {
                let open = verify_iop(&self.chips, &self.setups, about, &mut channel)?;
                channel.finish()?;
                open
            }
            Some(outer) => {
                let mut channel =
                    ZKWrappedVerifierChannel::new(channel, &outer.verifier, outer.layout.clone())?;
                let open = time("inner", || {
                    verify_iop(&self.chips, &self.setups, about, &mut channel)
                })?;
                let value = |e: &_| channel.public_value(e);
                let values = |all: &[_]| all.iter().map(value).collect::<Option<Vec<_>>>();
                let bus = values(&open.bus.drawn)
                    .zip(values(&open.bus.claimed))
                    .map(|(drawn, claimed)| Known { drawn, claimed });
                let chips = open
                    .chips
                    .into_iter()
                    .map(|c| c.open(value))
                    .collect::<Option<_>>();
                time("open", || channel.finish())?;
                chips
                    .zip(bus)
                    .map(|(chips, bus)| Open { chips, bus })
                    .ok_or("a value that should be in the open is hidden")?
            }
        };
        bus.check(&self.chips(), boundary)?;
        for known in chips {
            known.check()?;
        }
        transcript.finalize()?;
        Ok(())
    }

    /// Panics in a hiding system if the rows aren't those of a run that the boundary says: there is no proof of a proof that doesn't hold.
    /// `rng` makes the numbers that a hiding proof hides by. Whoever can guess them sees all.
    pub fn prove(
        &self,
        statement: &[u64],
        boundary: &Boundary,
        columns: &[Columns],
        mut rng: impl CryptoRng,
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
        let domain = GaoMateerPreExpanded::generate(self.compiler.max_log_domain_size());
        let ntt =
            NeighborsLastMultiThread::new(domain, rayon::current_num_threads().ilog2() as usize);
        let compiler =
            BaseFoldProverCompiler::<Packed, _>::from_verifier_compiler(&self.compiler, ntt);
        let pool = BufferPool::new();
        let alloc = &pool;
        let about = self.about(statement, boundary);
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        match &self.outer {
            None => {
                let mut channel = compiler
                    .create_channel_without_zk_from_transcript::<StdHashSuite, _, _, _>(
                        &mut transcript,
                        alloc,
                    );
                prove_iop::<Packed, _, _>(self, columns, about, boundary, &mut channel, &alloc);
                time("open", || channel.finish());
            }
            Some(outer) => {
                let prover = binius_spartan_prover::IOPProver::new(
                    outer.verifier.constraint_system().clone(),
                );
                let channel = compiler.create_channel_from_transcript::<StdHashSuite, _, _, _>(
                    &mut transcript,
                    &mut rng,
                    alloc,
                );
                let replay = |channel: &mut ReplayChannel<B128>| {
                    drop(
                        verify_iop(&self.chips, &self.setups, about, channel)
                            .expect("the prover's own proof"),
                    )
                };
                let mut channel = time("hide", || {
                    ZKWrappedProverChannel::new(
                        channel,
                        &prover,
                        outer.layout.clone(),
                        &alloc,
                        &mut rng,
                        replay,
                    )
                });
                prove_iop::<Packed, _, _>(self, columns, about, boundary, &mut channel, &alloc);
                time("wrap and open", || channel.finish(&mut rng))
                    .expect("a proof of an own proof");
            }
        }
        transcript.finalize()
    }
}

pub fn time<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = std::time::Instant::now();
    let out = f();
    if std::env::var_os("WASM_NATIVE_TIMES").is_some() {
        eprintln!("{what:>16} {:8.1} ms", start.elapsed().as_secs_f64() * 1e3);
    }
    out
}

fn prove_iop<P, A, C>(
    system: &System,
    columns: &[Columns],
    about: [u64; 4],
    boundary: &Boundary,
    channel: &mut C,
    alloc: &A,
) where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
    C: IOPProverChannel<P, A> + WordIPProverChannel<B128, Word = Word>,
{
    let chips = system.chips();
    channel.observe_words(&about.map(Word));
    let tables: Vec<_> = chips
        .iter()
        .zip(columns)
        .map(|((chip, _), c)| chip.table(c))
        .collect();
    let packed: Vec<_> = tables
        .iter()
        .map(|t| pack_table::<P, _, _>(t, alloc))
        .collect();
    let oracles: Vec<_> = time("commit", || {
        packed
            .iter()
            .map(|p| channel.send_oracle(p.as_view()))
            .collect()
    });

    let mut claims = time("bus", || {
        bus::prove::<P, _, _>(
            &chips,
            &columns.iter().collect::<Vec<_>>(),
            boundary,
            channel,
            alloc,
        )
    });
    for (i, ((setup, _), keys)) in system.setups.iter().zip(&system.keys).enumerate() {
        claims.push(time(chips[i].0.name, || {
            setup.prove::<P, _, _>(i, keys, &tables[i], channel, alloc)
        }));
    }
    time("claims", || {
        let tables: Vec<_> = packed
            .iter()
            .zip(&system.setups)
            .zip(oracles)
            .map(|((p, (_, layout)), oracle)| (p.as_view(), layout.n_witness_elems, oracle))
            .collect();
        opening::prove::<P, _, _>(&claims, &tables, channel, alloc)
    });
}

fn verify_iop<'a, C>(
    chips: &[(Chip, usize)],
    setups: &'a [(arith::Setup, BatchCommitLayout)],
    about: [u64; 4],
    channel: &mut C,
) -> Result<Open<'a, C::Elem>, Error>
where
    C: IOPVerifierChannel<B128, Elem: opening::Number> + WordIPVerifierChannel<B128>,
{
    channel.observe_words(&about.map(Word));
    let tables = setups
        .iter()
        .map(|(_, layout)| {
            Ok((
                layout.n_witness_elems,
                channel.recv_oracle(layout.n_witness_elems, true)?,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let (mut claims, bus) = bus::verify(
        &chips.iter().map(|(c, n)| (c, *n)).collect::<Vec<_>>(),
        channel,
    )?;
    let mut open = vec![];
    for (i, (setup, _)) in setups.iter().enumerate() {
        let (claim, known) = setup.verify(i, channel)?;
        claims.push(claim);
        open.push(known);
    }
    opening::verify(claims, &tables, channel)?;
    Ok(Open { chips: open, bus })
}
