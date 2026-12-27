//! A proof of a sealed run: that a program, given in the open, has a run whose sealed journal (`chronolog-wasi-process-sealed/v1`) is this one. The journal is made inside of the proof by the code that
//! the reference guest makes it with (`seal/`), so arguments, input, outputs, exit code, fuel and limits are bound to it and stay hidden.

use chronolog_wasi_proof_core::{cas::blob_dag_hash, statement::Invocation};
use chronolog_wasm_compiler::{TargetArch, compile_module};
use rand::CryptoRng;

use crate::{
    Error, lower,
    machine::{Program, chips},
    system::System,
};

/// Made by `seal/build.sh`.
const SEAL: &[u8] = include_bytes!("../seal.wasm");
/// The memory that a module can have at most, so that only what it says itself keeps it from growing. A run that went over its limit isn't sealed.
const ALL_MEMORY: u64 = 1 << 32;

#[derive(Clone, Debug)]
pub struct Proof {
    pub journal: Vec<u8>,
    /// How many rows each chip has, as a power of two. It is in the open.
    pub sizes: Vec<Option<usize>>,
    pub proof: Vec<u8>,
}

/// What a verifier has to know of a module.
pub fn program(module: &[u8]) -> Result<Program, Error> {
    let compile = |wasm, limit| {
        compile_module(wasm, limit, false, TargetArch::PortableIr)
            .map_err(|e| format!("not a module by the rules: {e:?}"))
    };
    Ok(lower::close(
        &compile(module, ALL_MEMORY)?,
        &compile(SEAL, ALL_MEMORY)?,
        &blob_dag_hash(module),
    )?)
}

fn system(sizes: &[Option<usize>]) -> Result<System, Error> {
    let all = chips();
    if sizes.len() != all.len() || sizes.iter().flatten().any(|n| !(3..=30).contains(n)) {
        return Err("sizes that no proof has".into());
    }
    Ok(System::new(
        all.into_iter()
            .zip(sizes)
            .filter_map(|(c, n)| Some((c, (*n)?)))
            .collect(),
        1,
        true,
    ))
}

/// The run of `program` that `inv` asks for: its rows, and the journal.
pub fn run(
    program: &Program,
    mut inv: Invocation,
    max_steps: u64,
) -> Result<(crate::machine::Run, Vec<u8>), Error> {
    let (args, stdin) = (
        std::mem::take(&mut inv.args),
        std::mem::take(&mut inv.stdin),
    );
    for e in &mut inv.executables {
        e.module = blob_dag_hash(&e.module).to_vec();
    }
    let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let given = [
        lower::input(&args, &stdin),
        lower::request(&inv.encode(&[])),
    ]
    .concat();
    let run = program
        .run(&given, max_steps)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let journal = lower::output(&run.shown, 0);
    Ok((run, journal))
}

pub fn prove(
    program: &Program,
    inv: Invocation,
    max_steps: u64,
    rng: impl CryptoRng,
) -> Result<Proof, Error> {
    let (run, journal) = run(program, inv, max_steps)?;
    let proof = system(&run.logs)?.prove(&[], &program.boundary(&run.shown), &run.columns(), rng);
    Ok(Proof {
        journal,
        sizes: run.logs,
        proof,
    })
}

pub fn verify(program: &Program, proof: &Proof) -> Result<(), Error> {
    system(&proof.sizes)?.verify(
        &[],
        &program.boundary(&lower::shown(&proof.journal)),
        &proof.proof,
    )
}
