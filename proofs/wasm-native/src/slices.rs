//! A long job, proved slice by slice (docs/WASM_NATIVE_JOBS.md). A slice goes from one saved state to the next, and its name says both, so that slices with fitting names are one job. For now of one
//! process that reads its input, writes its outputs and has no files.

use std::collections::BTreeMap;

use chronolog_run_statement::{Digest, SliceEnd, slice_outcome};
use chronolog_wasi_proof_core::{
    cas::blob_dag_hash,
    slices::state_slice,
    statement::{Invocation, ModuleIdentity, sha256},
};
use rand::CryptoRng;
use state::{Children, HOLE, Nodes, Page, Pages, State};

use crate::{
    Error,
    lower::{self, slices::at_border},
    machine::{
        ALONE, Border, GLOBALS, GUEST_PAGES, MEMORY_MASK, Program, Run, Runs, SYSTEM_MEMORY,
        memory_of,
    },
    stated::{self, Proof},
};

pub use chronolog_wasi_proof_core::slices::{Asked, Came, NOTHING, RULES};
pub use chronolog_wasm_lower::slices::FULL;

const PAGE: usize = 4096;

/// What a job goes on from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub salt: Digest,
    /// Pages of 64 KiB, and those of 4 KiB that aren't zero.
    pub memory_pages: u32,
    pub memory: BTreeMap<u32, Vec<u8>>,
    /// As the runtime has them: of the calls under way, innermost first, and of the globals that can change.
    pub frames: Vec<u8>,
    pub globals: Vec<u8>,
    pub slices: u64,
    pub fuel: u64,
    /// Input that wasn't read yet, and how long the outputs are.
    pub unread: Vec<u8>,
    pub written: [u64; 2],
}

/// A store that has nothing yet.
struct Empty;
impl Nodes for Empty {
    fn children(&mut self, _: &Digest) -> Children {
        [HOLE; _]
    }
}
impl Kept {
    /// Its memory as the runtime's tree.
    pub fn pages(&self) -> Pages {
        let page = |(number, bytes): (&u32, &Vec<u8>)| Page {
            number: *number,
            was: HOLE,
            is: state::page(sha256, bytes[..].try_into().expect("a page")),
        };
        let all: Vec<Page> = self.memory.iter().map(page).collect();
        let nothing = Pages {
            bytes: 0,
            root: HOLE,
        };
        let bytes = self.memory_pages as u64 * 65536;
        state::follow(sha256, &nothing, bytes, &all, &mut Empty).expect("pages in order")
    }

    /// What the runtime calls its memory.
    pub fn memory_name(&self) -> Digest {
        let name = self.pages().name(sha256);
        name.expect("a length that a memory has")
    }

    /// Its name, as the slices before and after it say it.
    pub fn name(&self) -> Digest {
        let [out, err] = self.written.map(u64::to_le_bytes);
        let state = State {
            salt: self.salt,
            memory: self.memory_name(),
            frames: &self.frames,
            globals: &self.globals,
            slices: self.slices,
            fuel: self.fuel,
            host: sha256(&[&sha256(&[&self.unread]), &out, &err]),
        };
        state.name(sha256)
    }
}

/// What a slice is asked: from where it goes on, and when it ends.
#[derive(Clone, Copy, Debug)]
pub struct Slice<'a> {
    pub from: Option<&'a Kept>,
    pub quantum: u64,
    /// For the state after it.
    pub salt: Digest,
}

/// What a verifier has to have of a module for the slices of its jobs.
pub fn program(module: &[u8]) -> Result<Program, Error> {
    stated::of_slices(module)
}

fn padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(bytes);
    out.resize(out.len().next_multiple_of(8), 0);
}
fn sized(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_le_bytes());
    padded(out, bytes);
}
/// What the system reads (`seal/system/src/slices.rs`).
fn asked(module: &[u8], mut of: Invocation, slice: &Slice) -> Vec<u8> {
    if let Some(was) = slice.from {
        of.stdin = was.unread.clone();
    }
    let mut out = vec![];
    sized(&mut out, &of.encode(&blob_dag_hash(module)));
    out.extend(slice.quantum.to_le_bytes());
    out.extend(slice.salt);
    let Some(was) = slice.from else {
        out.extend(0u64.to_le_bytes());
        return out;
    };
    out.extend(1u64.to_le_bytes());
    out.extend(was.salt);
    for word in [was.slices, was.fuel, was.written[0], was.written[1]] {
        out.extend(word.to_le_bytes());
    }
    sized(&mut out, &was.frames);
    sized(&mut out, &was.globals);
    for word in [was.memory_pages as usize, was.memory.len()] {
        out.extend((word as u64).to_le_bytes());
    }
    was.memory
        .keys()
        .for_each(|n| out.extend((*n as u64).to_le_bytes()));
    was.memory.values().for_each(|page| out.extend(page));
    out
}

/// Runs a slice: its rows, its name, what it came to, and what the job goes on from if it hasn't ended.
pub fn run(
    program: &Program,
    module: &[u8],
    of: Invocation,
    slice: &Slice,
    max_steps: u64,
) -> Result<(Run, Digest, Came, Option<Kept>), Error> {
    let whole = slice.from.map_or(&of.stdin, |was| &was.unread).clone();
    let given = lower::request(&asked(module, of, slice));
    let run = program
        .run_within(&given, max_steps, u64::MAX)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let name = lower::output(&run.shown, 0);
    let name = name.try_into().map_err(|_| "a slice without a name")?;
    let kept = left(&run, slice, &whole);
    let mut came = came(&run);
    came.state = kept.as_ref().map(Kept::name);
    Ok((run, name, came, kept))
}

fn at_the_border(run: &Run, word: u32) -> u64 {
    run.left(Border::Time.cell() + word as u64)
}
/// Bytes of a memory that begins at the cell `first`.
fn bytes_of(run: &Run, first: u64, at: u64, n: usize) -> Vec<u8> {
    let from = first * 8 + at;
    let byte = |at: u64| (run.left(at >> 3) >> ((at & 7) * 8)) as u8;
    (from..from + n as u64).map(byte).collect()
}

fn came(run: &Run) -> Came {
    let word = |i: usize| at_the_border(run, at_border::CAME + i as u32);
    let [outcome, fuel, instructions, out, n, err, m] = std::array::from_fn(word);
    let bytes = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, n as usize);
    Came {
        outcome: outcome.to_le_bytes()[..6].try_into().expect("six bytes"),
        state: None,
        fuel,
        instructions,
        stdout: bytes(out, n),
        stderr: bytes(err, m),
    }
}

/// What the system leaves of the state after the slice.
fn left(run: &Run, slice: &Slice, input: &[u8]) -> Option<Kept> {
    let word = |i: usize| at_the_border(run, at_border::LEFT + i as u32);
    let [frames, n, globals, m, unread, out, err, fuel] = std::array::from_fn(word);
    if n == 0 {
        return None;
    }
    let own = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, n as usize);
    let pages = run.left(GLOBALS | ALONE & MEMORY_MASK | GUEST_PAGES as u64) as u32;
    let memory = (0..pages * 16).filter_map(|n| {
        let page = bytes_of(run, memory_of(ALONE), n as u64 * PAGE as u64, PAGE);
        page.iter().any(|b| *b != 0).then_some((n, page))
    });
    Some(Kept {
        salt: slice.salt,
        memory_pages: pages,
        memory: memory.collect(),
        frames: own(frames, n),
        globals: own(globals, m),
        slices: slice.from.map_or(0, |was| was.slices) + 1,
        fuel,
        unread: input[input.len() - unread as usize..].to_vec(),
        written: [out, err],
    })
}

/// A slice as whoever checks it is told of it.
#[derive(Clone, Debug)]
pub struct Told {
    pub quantum: u64,
    pub came: Came,
    pub proof: Proof,
}

/// Proves a slice.
pub fn prove(
    program: &Program,
    module: &[u8],
    of: Invocation,
    slice: &Slice,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<(Told, Option<Kept>), Error> {
    let open = of.salt == [0; 32];
    let (run, name, came, kept) = run(program, module, of, slice, max_steps)?;
    let shards = stated::prove_run(program, &run, open, most_words, rng)?;
    let proof = Proof {
        run: name,
        program: None,
        shards,
    };
    let quantum = slice.quantum;
    Ok((
        Told {
            quantum,
            came,
            proof,
        },
        kept,
    ))
}

/// The name of a slice of the job `of` that goes on from the state `from`, or [`NOTHING`].
pub fn name(
    module: &[u8],
    of: &Invocation,
    from: Digest,
    quantum: u64,
    came: &Came,
) -> Result<Digest, Error> {
    let by = |bytes: &[u8]| blob_dag_hash(bytes);
    let id = ModuleIdentity { module: by(module) };
    // All input is there from the beginning
    let arrived = if from == NOTHING {
        of.stdin.clone()
    } else {
        vec![]
    };
    let asked = Asked {
        from,
        quantum,
        arrived,
    };
    Ok(state_slice(&of.header_by(&by)?, &id, &asked, came)
        .names
        .run)
}

/// What a job came to, by the slices up to here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    /// The state that it goes on from, or how it ended.
    pub now: Result<Digest, [u8; 6]>,
    pub slices: u64,
    pub fuel: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Checks slices from the first on by their names, each made here from the end of the one before, and by `holds`, which has to say whether there is a proof of the name.
pub fn follow<'a>(
    module: &[u8],
    of: &Invocation,
    slices: impl IntoIterator<Item = (u64, &'a Came)>,
    mut holds: impl FnMut(&Digest, usize) -> Result<(), Error>,
) -> Result<Job, Error> {
    let mut job = Job {
        now: Ok(NOTHING),
        slices: 0,
        fuel: 0,
        stdout: vec![],
        stderr: vec![],
    };
    for (i, (quantum, came)) in slices.into_iter().enumerate() {
        let from = job.now.map_err(|_| "a slice after the end")?;
        let suspended = came.outcome == slice_outcome(SliceEnd::Suspended, 0, 0);
        if suspended != came.state.is_some() || came.state == Some(NOTHING) {
            return Err("a slice that ends and goes on".into());
        }
        holds(&name(module, of, from, quantum, came)?, i)?;
        job.now = came.state.ok_or(came.outcome);
        job.slices += 1;
        job.fuel += came.fuel;
        job.stdout.extend(&came.stdout);
        job.stderr.extend(&came.stderr);
    }
    Ok(job)
}

/// The same with a proof for each.
pub fn verify(
    program: &Program,
    module: &[u8],
    of: &Invocation,
    slices: &[Told],
) -> Result<Job, Error> {
    let all = slices.iter().map(|t| (t.quantum, &t.came));
    follow(module, of, all, |name, i| {
        let proof = &slices[i].proof;
        if proof.run != *name {
            return Err("a proof about another slice".into());
        }
        stated::verify(program, proof)
    })
}
