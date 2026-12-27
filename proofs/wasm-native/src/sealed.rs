//! Proofs of sealed runs: that a program has a run whose sealed journal (`chronolog-wasi-process-sealed/v1`) is this one. The journal is made inside of the proof by the code that the reference guest
//! makes it with (`seal/`), so arguments, input, outputs, exit code, fuel and limits are bound to it and stay hidden.
//!
//! The program is given in the open, or it is hidden too. Then the proof of a run shows what the program is known by: a salted hash of its module and of what that is lowered to. That the one comes from
//! the other is shown by a [`Translation`], which is proved once for each program and holds for all of its runs.

use std::sync::OnceLock;

use chronolog_wasi_proof_core::{cas::blob_dag_hash, statement::Invocation};
use chronolog_wasm_compiler::{TargetArch, compile_module};
use rand::CryptoRng;
use sha2::{Digest, Sha256};

use crate::{
    Error,
    lower::{self, Role},
    machine::{COMMITMENT, HIDDEN, Program, Run, Runs, Unit, chips},
    system::System,
};

/// Made by `seal/build.sh`.
const SEAL: &[u8] = include_bytes!("../seal.wasm");
const TRANSLATE: &[u8] = include_bytes!("../translate.wasm");
/// The memory that a module can have at most, so that only what it says itself keeps it from growing. A run that went over its limit isn't sealed.
const ALL_MEMORY: u64 = 1 << 32;

/// What a hidden program is known by.
pub type Commitment = [u8; 32];

#[derive(Clone, Debug)]
pub struct Proof {
    pub journal: Vec<u8>,
    /// Of a hidden program.
    pub program: Option<Commitment>,
    pub shards: Shards,
}

/// Shows that what a hidden program is known by belongs to a module that the rules take in, and to what it is lowered to.
#[derive(Clone, Debug)]
pub struct Translation {
    pub program: Commitment,
    pub shards: Shards,
}

#[derive(Clone, Debug)]
pub struct Shards {
    /// How many rows each chip has in every shard, as a power of two. It is in the open, and so is the number of shards.
    pub sizes: Vec<Option<usize>>,
    pub proofs: Vec<Vec<u8>>,
}

/// What only the prover has of a hidden program.
pub struct Secret {
    pub salt: [u8; 32],
    pub module: [u8; 32],
}

fn unit(module: &[u8], role: Role) -> Result<Unit, Error> {
    let module = compile_module(module, ALL_MEMORY, false, TargetArch::PortableIr)
        .map_err(|e| format!("not a module by the rules: {e:?}"))?;
    Ok(lower::unit(&module, role)?)
}

/// Our own modules, which are the same for all programs.
fn own(module: &'static [u8], once: &'static OnceLock<Unit>) -> Unit {
    once.get_or_init(|| unit(module, Role::Closing).expect("a module of our own"))
        .clone()
}
fn closing() -> Unit {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    own(SEAL, &ONCE)
}

/// A program that all may know: what a verifier has to have of a module.
pub fn program(module: &[u8]) -> Result<Program, Error> {
    Ok(Program {
        first: closing(),
        guest: Some(unit(module, Role::Guest)?),
        hidden: false,
        facts: lower::facts(Some(&blob_dag_hash(module))),
    })
}

/// What a verifier has to have of any hidden program.
pub fn hidden() -> Program {
    Program {
        first: closing(),
        guest: None,
        hidden: true,
        facts: lower::facts(None),
    }
}

/// A program that stays hidden, for its prover. The same salt gives the same commitment, and all runs with it can be seen to be of one program.
pub fn hide(module: &[u8], salt: [u8; 32]) -> Result<(Program, Secret), Error> {
    if salt == [0; 32] {
        return Err("a salt of zeros hides nothing".into());
    }
    let program = Program {
        guest: Some(unit(module, Role::Guest)?),
        ..hidden()
    };
    let module = blob_dag_hash(module);
    Ok((program, Secret { salt, module }))
}

/// What the program is known by.
pub fn commitment(program: &Program, secret: &Secret) -> Option<Commitment> {
    let mut file = Sha256::new();
    for block in program.guest.as_ref()?.file().iter().flatten() {
        block.0.iter().for_each(|w| file.update(w.to_le_bytes()));
    }
    let file: [u8; 32] = file.finalize().into();
    let mut all = Sha256::new();
    for part in [COMMITMENT, &secret.salt, &secret.module, &file] {
        all.update(part);
    }
    Some(all.finalize().into())
}

/// What makes a hidden program's commitment from its module.
pub fn translation() -> Program {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    Program {
        first: own(TRANSLATE, &ONCE),
        ..Default::default()
    }
}

fn system(program: &Program, sizes: &[Option<usize>], shards: usize) -> Result<System, Error> {
    let all = chips();
    if sizes.len() != all.len()
        || sizes.iter().flatten().any(|n| !(3..=30).contains(n))
        || !(1..=1 << 16).contains(&shards)
        // Nobody says anything about a program that is known but the verifier
        || sizes[HIDDEN].iter().any(|n| n.is_some() && !program.hidden)
    {
        return Err("sizes that no proof has".into());
    }
    Ok(System::new(
        all.into_iter()
            .zip(sizes)
            .filter_map(|(c, n)| Some((c, (*n)?)))
            .collect(),
        1,
        true,
        shards,
    ))
}

/// The run of `program` that `inv` asks for: its rows, and what it shows. A hidden program comes with its secret.
pub fn run(
    program: &Program,
    secret: Option<&Secret>,
    mut inv: Invocation,
    max_steps: u64,
) -> Result<(Run, Vec<u8>), Error> {
    if program.hidden != secret.is_some() {
        return Err("only a hidden program has a secret".into());
    }
    let (args, stdin) = (
        std::mem::take(&mut inv.args),
        std::mem::take(&mut inv.stdin),
    );
    for e in &mut inv.executables {
        e.module = blob_dag_hash(&e.module).to_vec();
    }
    let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let mut request = secret.map_or(vec![], |s| [s.salt, s.module].concat());
    request.extend(inv.encode(&[]));
    let given = [lower::input(&args, &stdin), lower::request(&request)].concat();
    let run = program
        .run(&given, max_steps)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let shown = lower::output(&run.shown, 0);
    Ok((run, shown))
}

fn prove_run(
    program: &Program,
    run: &Run,
    most_words: usize,
    mut rng: impl CryptoRng,
) -> Result<Shards, Error> {
    let shards = run.shards(most_words, &mut rng);
    let system = system(program, &shards.sizes, shards.count())?;
    let proofs = system.prove(
        &[],
        &program.boundary(&run.shown),
        |i| shards.columns(i),
        rng,
    );
    Ok(Shards {
        sizes: shards.sizes,
        proofs,
    })
}

/// `most_words`: how much of a run goes into one shard. A shard takes about 200 bytes of memory for each of these words.
pub fn prove(
    program: &Program,
    secret: Option<&Secret>,
    inv: Invocation,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<Proof, Error> {
    let (run, mut journal) = run(program, secret, inv, max_steps)?;
    let shards = prove_run(program, &run, most_words, rng)?;
    let known_by = match secret {
        None => None,
        Some(_) => {
            let at = journal.len() - 32;
            Some(journal.split_off(at).try_into().expect("32 bytes"))
        }
    };
    Ok(Proof {
        journal,
        program: known_by,
        shards,
    })
}

/// The steps that translate a module, and what they show.
pub fn run_translation(
    module: &[u8],
    secret: &Secret,
    max_steps: u64,
) -> Result<(Program, Run, Commitment), Error> {
    let program = translation();
    let given = lower::request(&[&secret.salt, module].concat());
    let run = program
        .run(&given, max_steps)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let shown = lower::output(&run.shown, 0);
    let known_by = shown.try_into().map_err(|_| "not a commitment")?;
    Ok((program, run, known_by))
}

pub fn prove_translation(
    module: &[u8],
    secret: &Secret,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<Translation, Error> {
    let (program, run, known_by) = run_translation(module, secret, max_steps)?;
    Ok(Translation {
        program: known_by,
        shards: prove_run(&program, &run, most_words, rng)?,
    })
}

fn holds(program: &Program, shows: &[u8], shards: &Shards) -> Result<(), Error> {
    system(program, &shards.sizes, shards.proofs.len())?.verify(
        &[],
        &program.boundary(&lower::shown(shows)),
        &shards.proofs,
    )
}

/// Whether this program has a run with this journal.
pub fn verify(program: &Program, proof: &Proof) -> Result<(), Error> {
    if program.hidden || proof.program.is_some() {
        return Err("a proof about a hidden program".into());
    }
    holds(program, &proof.journal, &proof.shards)
}

/// Whether the program of this translation has a run with this journal. The translation holds for every run, so its check is one of its own ([`verify_translation`]), done once.
pub fn verify_hidden(known_by: &Commitment, proof: &Proof) -> Result<(), Error> {
    if proof.program.as_ref() != Some(known_by) {
        return Err("a proof about another program".into());
    }
    holds(
        &hidden(),
        &[&proof.journal, &known_by[..]].concat(),
        &proof.shards,
    )
}

pub fn verify_translation(of: &Translation) -> Result<(), Error> {
    holds(&translation(), &of.program, &of.shards)
}
