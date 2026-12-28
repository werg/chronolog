//! A job that runs in slices, each from one saved state to the next (docs/WASM_NATIVE_JOBS.md). For now of one process that reads its input, writes its outputs and has nothing else open.
//!
//! A slice is stated like a run, by rules of its own, and its outcome says that it is a slice: nobody takes the last one for a whole run.

use alloc::string::String;
use alloc::vec::Vec;

use chronolog_run_statement::{self as run, Field, SliceEnd};

use crate::host::{Process, Shared, Stop};
use crate::state_format::ended_state;
use crate::statement::{sha256, Header, ModuleIdentity, Outcome, RunResult, Stated};

pub use run::SLICE_RULES as RULES;
/// The state before the first slice.
pub const NOTHING: [u8; 32] = [0; 32];

/// What a slice is asked beside what its job is.
#[derive(Clone, Debug)]
pub struct Asked {
    /// The name of the state that it goes on from.
    pub from: [u8; 32],
    /// It ends at the first stop at which it has used so much fuel.
    pub quantum: u64,
    /// Input that came since the slice before.
    pub arrived: Vec<u8>,
}
impl Asked {
    /// The field `input`.
    pub fn encode(&self) -> Vec<u8> {
        [&self.from[..], &self.quantum.to_le_bytes(), &self.arrived].concat()
    }
}

const JOB_DOMAIN: &[u8] = b"chronolog-wasm-job/v1\0";
const GAVE_DOMAIN: &[u8] = b"chronolog-wasm-gave/v1\0";
/// The bytes that a proof of a slice shows: the slice's run name, the state before, the state after, the job, and what the slice was given and gave. 32 bytes each.
pub const SHOWS: usize = 160;

/// What all slices of a job have in common, by the leaves of any of them: program, rules, arguments, environment, grants, limits and place. A chain of slices is of one job only.
pub fn job_digest(leaves: &[[u8; 32]; 16]) -> [u8; 32] {
    use Field::*;
    let [program, rules, args, environment, grants, limits, place] = [Program, Rules, Args, Environment, Grants, Limits, Place].map(|f| &leaves[f as usize][..]);
    sha256(&[JOB_DOMAIN, program, rules, args, environment, grants, limits, place])
}

/// What one slice was given and gave, without the states that it went between: its quantum and what arrived, how it ended, both outputs, its effects and reads, its fuel and the proofs that it took.
/// With the job and the states at both ends of a chain this is all that whoever checks one has to be told.
pub fn gave_digest(quantum: u64, arrived: &[u8], leaves: &[[u8; 32]; 16]) -> [u8; 32] {
    use Field::*;
    let [outcome, stdout, stderr, effects, reads, fuel, given] = [Outcome, Stdout, Stderr, Effects, Reads, Fuel, Given].map(|f| &leaves[f as usize][..]);
    sha256(&[GAVE_DOMAIN, &quantum.to_le_bytes(), &sha256(&[arrived]), outcome, stdout, stderr, effects, reads, fuel, given])
}

/// What a proof of this slice shows. The system says these bytes, and whoever checks makes them from what they were told.
pub fn shows(stated: &Stated, asked: &Asked, state: Option<&[u8; 32]>) -> [u8; SHOWS] {
    let job = job_digest(&stated.leaves);
    let to = state.copied().unwrap_or_else(|| ended_state(&job));
    let gave = gave_digest(asked.quantum, &asked.arrived, &stated.leaves);
    let mut out = [0; SHOWS];
    for (place, part) in out.as_chunks_mut::<32>().0.iter_mut().zip([stated.names.run, asked.from, to, job, gave]) {
        *place = part;
    }
    out
}

/// Calls that change nothing but the input's place and the outputs, and say nothing that another slice would hear otherwise.
const PLAIN: &[&str] = &[
    "args_get", "args_sizes_get", "environ_get", "environ_sizes_get", "fd_fdstat_get", "fd_prestat_dir_name", "fd_prestat_get", "fd_read", "fd_write", "proc_exit",
];
pub fn is_plain(module: &str, field: &str) -> bool {
    match module {
        "wasi_snapshot_preview1" => PLAIN.contains(&field),
        "chronolog_proc" => matches!(field, "sha256" | "sha1"),
        _ => false,
    }
}

impl Shared {
    /// What the slices before took of the run's fuel.
    pub fn went_before(&mut self, fuel: u64) -> Result<(), String> {
        let limit = self.limit;
        let left = limit.checked_sub(fuel).ok_or("more fuel than the job has")?;
        self.set_limit(left);
        self.limit = limit;
        Ok(())
    }
}
impl Process {
    /// SHA-256 of what the host keeps for such a job: the input that wasn't read yet, and how long the outputs are.
    pub fn kept(&self, sh: &Shared) -> [u8; 32] {
        let [out, err] = sh.written(self.sink);
        sha256(&[&sha256(&[self.unread(sh)]), &out.to_le_bytes(), &err.to_le_bytes()])
    }
}

/// How a slice ends: like a run, or in a state.
pub enum How {
    Ended(Result<i32, Stop>),
    /// By its name.
    Suspended([u8; 32]),
}

/// What a slice came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Came {
    /// [`run::slice_outcome`].
    pub outcome: [u8; 6],
    /// The name of the state after it, if the job goes on.
    pub state: Option<[u8; 32]>,
    /// Its own, and how many of them were instructions, if it didn't end badly.
    pub fuel: u64,
    pub instructions: u64,
    /// What was written in this slice.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Encoded `Field::Reads` of this step (None = empty reads).
    pub reads: Option<Vec<u8>>,
    /// Encoded `Field::Effects` of this step (None = empty effects).
    pub effects: Option<Vec<u8>>,
}

/// The names of a slice. The guest says them, and whoever checks a chain makes them again from what they were told.
pub fn state_slice(header: &Header, id: &ModuleIdentity, asked: &Asked, came: &Came) -> Stated {
    let of = |stdout, stderr| RunResult {
        outcome: Outcome::Exit(0),
        signal: None,
        stdout,
        stderr,
        cwd: None,
        commands: Vec::new(),
        writes: Vec::new(),
        wasm_ops: 0,
        fuel_used: 0,
        reads: crate::statement::reads_json(&Default::default(), &Default::default(), &[], &Default::default(), None),
    };
    let mut leaves = crate::statement::state(header, id, &of(Default::default(), Default::default()), &[]).leaves;
    for (field, bytes) in [
        (Field::Rules, RULES.as_bytes()),
        (Field::Input, &asked.encode()),
        (Field::Outcome, &came.outcome),
        (Field::Stdout, &came.stdout),
        (Field::Stderr, &came.stderr),
        (Field::State, came.state.as_ref().map_or(&[][..], |s| s)),
        (Field::Fuel, &run::fuel(came.fuel, came.instructions)),
    ] {
        leaves[field as usize] = run::leaf(sha256, &run::key(sha256, &header.salt, field), field, bytes);
    }
    if let Some(reads) = &came.reads {
        leaves[Field::Reads as usize] = run::leaf(sha256, &run::key(sha256, &header.salt, Field::Reads), Field::Reads, reads);
    }
    if let Some(effects) = &came.effects {
        leaves[Field::Effects as usize] = run::leaf(sha256, &run::key(sha256, &header.salt, Field::Effects), Field::Effects, effects);
    }
    Stated { leaves, names: run::names(sha256, &leaves) }
}

/// Ends a slice. `before`: the fuel of those before it.
pub fn conclude(header: &Header, id: &ModuleIdentity, sh: &mut Shared, sink: usize, asked: &Asked, before: u64, how: How) -> Result<(Stated, Came), String> {
    let (result, state) = match how {
        How::Ended(result) => (result, None),
        How::Suspended(state) => (Ok(0), Some(state)),
    };
    // Without its outputs: a slice may end inside of a character, so they are bytes and no text
    let done = crate::conclude(header, id, sh, None, result)?;
    let r = done.result;
    let ended = |end, code| run::slice_outcome(SliceEnd::Ended(end), code, 0);
    let outcome = match (&state, &r.outcome) {
        (Some(_), _) => run::slice_outcome(SliceEnd::Suspended, 0, 0),
        (None, Outcome::Exit(code)) => ended(run::End::Exit, *code),
        (None, Outcome::Trapped) => ended(run::End::Trapped, 0),
        (None, Outcome::FuelExhausted) => ended(run::End::FuelExhausted, 0),
        (None, Outcome::StackExhausted) => ended(run::End::StackExhausted, 0),
        (None, _) => return Err(String::from("an end that a slice of such a job hasn't")),
    };
    let exited = matches!(r.outcome, Outcome::Exit(_));
    let (stdout, stderr) = if exited { sh.sink_output(sink) } else { (&[][..], &[][..]) };
    let reads_bytes = crate::statement::reads(&r);
    let effects_bytes = if exited { crate::statement::effects(&r) } else { Vec::new() };
    let came = Came {
        outcome,
        state,
        fuel: r.fuel_used.checked_sub(before).ok_or("less fuel than before")?,
        instructions: if exited { r.wasm_ops } else { 0 },
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        reads: Some(reads_bytes),
        effects: Some(effects_bytes),
    };
    let stated = state_slice(header, id, asked, &came);
    for field in [Field::Reads, Field::Effects, Field::Given] {
        if stated.leaves[field as usize] != done.stated.leaves[field as usize] {
            return Err(String::from("a slice whose reads, effects, or given proofs diverge from the reference"));
        }
    }
    Ok((stated, came))
}
