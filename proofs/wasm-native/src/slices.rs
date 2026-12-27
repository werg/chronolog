//! A long job, proved slice by slice (docs/WASM_NATIVE_JOBS.md). A slice goes from one saved state to the next, and its name says both, so that slices with fitting names are one job. For now of one
//! process that reads its input, writes its outputs and has no files.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chronolog_run_statement::{Digest, SliceEnd, slice_outcome};
use chronolog_wasi_proof_core::{
    cas::blob_dag_hash,
    fit,
    slices::state_slice,
    statement::{Invocation, ModuleIdentity, sha256},
};
use rand::CryptoRng;
use state::{Children, HOLE, Nodes, Page, Pages, State};

use crate::{
    Error,
    lower::{self, slices::at_border},
    machine::{
        ALONE, Border, GLOBALS, GUEST_PAGES, MEMORY_MASK, Passes, Program, Run, Runs, SYSTEM_MEMORY,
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

/// The nodes of a memory's tree by their hashes, and those that a slice was asked for, in this order.
#[derive(Default)]
struct Tree {
    nodes: HashMap<Digest, Children>,
    asked: Vec<Children>,
}
impl Nodes for Tree {
    fn children(&mut self, of: &Digest) -> Children {
        self.asked.push(self.nodes[of]);
        self.nodes[of]
    }
    fn made(&mut self, hash: &Digest, children: &Children) {
        self.nodes.insert(*hash, *children);
    }
}
impl Kept {
    /// Its memory as the runtime's tree.
    pub fn pages(&self) -> Pages {
        self.tree().expect("pages in order").0
    }
    fn tree(&self) -> Result<(Pages, Tree), Error> {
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
        let mut tree = Tree::default();
        let pages = state::follow(sha256, &nothing, bytes, &all, &mut tree);
        Ok((pages.map_err(|e| format!("no memory: {e:?}"))?, tree))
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
/// What the system reads (`seal/system/src/slices.rs`). `of`: the invocation. `looked`: which pages of the memory it brings along, or has to look at after the slice.
fn asked(of: &[u8], slice: &Slice, looked: &BTreeSet<u32>) -> Result<Vec<u8>, Error> {
    let mut out = vec![];
    sized(&mut out, of);
    out.extend(slice.quantum.to_le_bytes());
    out.extend(slice.salt);
    let Some(was) = slice.from else {
        out.extend(0u64.to_le_bytes());
        out.extend((looked.len() as u64).to_le_bytes());
        looked.iter().for_each(|n| out.extend(((*n as u64) << 1).to_le_bytes()));
        return Ok(out);
    };
    out.extend(1u64.to_le_bytes());
    out.extend(was.salt);
    for word in [was.slices, was.fuel, was.written[0], was.written[1]] {
        out.extend(word.to_le_bytes());
    }
    sized(&mut out, &was.frames);
    sized(&mut out, &was.globals);
    let (memory, mut tree) = was.tree()?;
    out.extend(memory.bytes.to_le_bytes());
    out.extend(memory.root);
    out.extend((looked.len() as u64).to_le_bytes());
    for n in looked {
        out.extend(((*n as u64) << 1 | was.memory.contains_key(n) as u64).to_le_bytes());
    }
    let mut same = vec![];
    for number in looked {
        let page = was.memory.get(number);
        out.extend(page.into_iter().flatten());
        let was = page.map_or(HOLE, |page| state::page(sha256, page[..].try_into().expect("a page")));
        same.push(Page { number: *number, was, is: was });
    }
    // How far the memory grows makes no difference to which nodes of the tree before are asked for
    let least = looked.last().map_or(0, |n| (*n as u64 + 1) * PAGE as u64);
    state::follow(sha256, &memory, memory.bytes.max(least), &same, &mut tree).map_err(|e| format!("no memory: {e:?}"))?;
    tree.asked.iter().flatten().for_each(|child| out.extend(child));
    Ok(out)
}

/// Runs a slice: its rows, its name, what it came to, and what the job goes on from if it hasn't ended.
pub fn run(
    program: &Program,
    module: &[u8],
    mut of: Invocation,
    slice: &Slice,
    max_steps: u64,
) -> Result<(Run, Digest, Came, Option<Kept>), Error> {
    if let Some(was) = slice.from {
        of.stdin.clone_from(&was.unread);
    }
    let looked = looks(program, module, &of, slice, max_steps)?;
    run_looking(program, module, of, slice, &looked, max_steps)
}

/// The pages of 4 KiB that a slice has to look at: those that it uses, and those with what the program itself begins with. `of` has only the input that wasn't read yet.
#[doc(hidden)]
pub fn looks(program: &Program, module: &[u8], of: &Invocation, slice: &Slice, max_steps: u64) -> Result<BTreeSet<u32>, Error> {
    let guest = program.guest.as_ref().ok_or("no program")?;
    let first = memory_of(ALONE);
    let number = |cell: u64| u32::try_from((cell - first) >> 9).expect("a page of the memory");
    // Which others the slice uses, a run finds out in which all of them are simply there
    let memory = first..first + (1 << 29);
    let cells = guest.cells().filter(|(at, _)| memory.contains(at));
    let mut looked: BTreeSet<u32> = cells.map(|(at, _)| number(at)).collect();
    if let (None, Some(first), Some(last)) = (slice.from, looked.first().copied(), looked.last().copied()) {
        // The first slice has to say what lies between them, too
        looked.extend(first..=last);
    }
    let mut given = lower::request(&asked(&of.encode(&blob_dag_hash(module)), slice, &looked)?);
    let memory = slice.from.into_iter().flat_map(|was| &was.memory);
    for (n, page) in memory.filter(|(n, _)| !looked.contains(n)) {
        let words = page.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w));
        given.extend((first + ((*n as u64) << 9)..).zip(words).filter(|(_, w)| *w != 0));
    }
    let once = program.pass(&given, max_steps, u64::MAX, None, None, Default::default());
    let (once, _) = once.map_err(|e| format!("no proof: {e:?}"))?;
    looked.extend(once.opened_at_rest().into_iter().map(number));
    Ok(looked)
}

/// The run of a slice that looks at these pages, and shows that it opens no others. `of`: as for [`looks`].
#[doc(hidden)]
pub fn run_looking(
    program: &Program,
    module: &[u8],
    of: Invocation,
    slice: &Slice,
    looked: &BTreeSet<u32>,
    max_steps: u64,
) -> Result<(Run, Digest, Came, Option<Kept>), Error> {
    let given = lower::request(&asked(&of.encode(&blob_dag_hash(module)), slice, looked)?);
    let run = program
        .run_within(&given, max_steps, u64::MAX)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let name = lower::output(&run.shown, 0);
    let name = name.try_into().map_err(|_| "a slice without a name")?;
    let kept = left(&run, slice, looked, &of.stdin);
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
    let bytes = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, fit(n));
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
fn left(run: &Run, slice: &Slice, looked: &BTreeSet<u32>, input: &[u8]) -> Option<Kept> {
    let word = |i: usize| at_the_border(run, at_border::LEFT + i as u32);
    let [frames, n, globals, m, unread, out, err, fuel] = std::array::from_fn(word);
    if n == 0 {
        return None;
    }
    let own = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, fit(n));
    let pages = run.left(GLOBALS | ALONE & MEMORY_MASK | GUEST_PAGES as u64) as u32;
    // Nobody opened any others
    let mut memory = slice.from.map_or_else(BTreeMap::new, |was| was.memory.clone());
    for n in looked {
        let page = bytes_of(run, memory_of(ALONE), *n as u64 * PAGE as u64, PAGE);
        if page.iter().any(|b| *b != 0) {
            memory.insert(*n, page);
        } else {
            memory.remove(n);
        }
    }
    Some(Kept {
        salt: slice.salt,
        memory_pages: pages,
        memory,
        frames: own(frames, n),
        globals: own(globals, m),
        slices: slice.from.map_or(0, |was| was.slices) + 1,
        fuel,
        unread: input[input.len() - fit(unread)..].to_vec(),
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
