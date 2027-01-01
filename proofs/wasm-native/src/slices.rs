//! A long job, proved slice by slice (docs/WASM_NATIVE_JOBS.md). A slice goes from one saved state to the next, and its name says both, so that slices with fitting names are one job.
//! Supports one resident process with files, `/tmp`, `/mnt`, signals, mappings, and loaded dynamic libraries.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chronolog_run_statement::{Digest, SliceEnd, slice_outcome};
use chronolog_wasi_proof_core::{
    cas::blob_dag_hash,
    fit,
    host::HostRestoreData,
    slices::{self, state_slice},
    state_format::{HostProcessState, ProcessState},
    statement::{Invocation, ModuleIdentity, Stated, sha256},
};
use rand::CryptoRng;
use state::{Children, HOLE, Nodes, Page, Pages};

use crate::{
    Error,
    lower::{self, program::{OWNER, OWNER_MASK}, slices::at_border},
    machine::{
        ALONE, Border, GLOBALS, GUEST_PAGES, MEMORY_MASK, Passes, Program, Run, Runs, SYSTEM_MEMORY,
        memory_of,
    },
    stated::{self, Proof},
};

pub use chronolog_wasi_proof_core::slices::{Asked, At, Came, NOTHING, RULES, SHOWS};
pub use chronolog_wasi_proof_core::state_format::ended_state as slice_ended_state;
pub use chronolog_wasm_lower::slices::FULL;

const PAGE: usize = 4096;

/// What a job goes on from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub salt: Digest,
    /// SHA-256 of the input that the job began with. No part of the state, but of what the job is ([`Asked::began`]).
    pub began: Digest,
    /// Pages of 64 KiB, and those of 4 KiB that aren't zero.
    pub memory_pages: u32,
    pub memory: BTreeMap<u32, Vec<u8>>,
    /// As the runtime has them: of the calls under way, innermost first, and of the globals that can change.
    pub frames: Vec<u8>,
    pub globals: Vec<u8>,
    pub slices: u64,
    pub fuel: u64,
    /// Input that wasn't read yet, and how long the outputs are (mirrors `host.unread` / `host.written`).
    pub unread: Vec<u8>,
    pub written: [u64; 2],
    /// Canonical host-side process state (files, `/tmp`, `/mnt`, libraries, signals, locks, mappings).
    pub host: HostProcessState,
    /// Content blobs and `/tmp` nodes backing `host` (verified inside `slices.wasm`).
    pub restore: HostRestoreData,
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

    /// Its canonical `v2` state name, as the slices before and after it say it.
    pub fn name(&self) -> Digest {
        let mut host = self.host.clone();
        host.unread = self.unread.clone();
        host.written = self.written;
        ProcessState::name_parts(
            &self.salt,
            &self.memory_name(),
            &self.frames,
            &self.globals,
            self.slices,
            self.fuel,
            &host.digest(),
        )
    }
}

/// What a slice is asked: from where it goes on, and when it ends.
#[derive(Clone, Copy, Debug)]
pub struct Slice<'a> {
    pub from: Option<&'a Kept>,
    pub quantum: u64,
    pub at: &'a At,
    /// For the state after it.
    pub salt: Digest,
}

/// What a verifier has to have of a single module for the slices of its jobs.
pub fn program(module: &[u8]) -> Result<Program, Error> {
    stated::of_slices(module)
}

/// What a verifier has to have of a module and its libraries/other modules for the slices of its jobs.
pub fn program_with(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    stated::of_slices_with(module, others)
}

fn main_place_of(program: &Program) -> u64 {
    let unit = program.guest.as_ref().or_else(|| {
        program.others.iter().find(|u| u.image.iter().any(|(at, _)| *at >= crate::machine::Space::Sites.first_cell()))
    });
    match unit {
        Some(u) => u.who,
        None => ALONE,
    }
}

fn main_unit_of(program: &Program) -> Option<&crate::machine::Unit> {
    program.guest.as_ref().or_else(|| {
        program.others.iter().find(|u| u.image.iter().any(|(at, _)| *at >= crate::machine::Space::Sites.first_cell()))
    })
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
fn asked(of: &[u8], slice: &Slice, arrived: &[u8], looked: &BTreeSet<u32>) -> Result<Vec<u8>, Error> {
    let mut out = vec![];
    sized(&mut out, of);
    out.extend(slice.quantum.to_le_bytes());
    out.extend(slice.salt);
    out.extend(slice.at.time_ms.to_le_bytes());
    out.extend(slice.at.elapsed_ms.to_le_bytes());
    sized(&mut out, slice.at.intent_id.as_bytes());
    let Some(was) = slice.from else {
        out.extend(0u64.to_le_bytes());
        out.extend((looked.len() as u64).to_le_bytes());
        looked.iter().for_each(|n| out.extend(((*n as u64) << 1).to_le_bytes()));
        return Ok(out);
    };
    out.extend(1u64.to_le_bytes());
    sized(&mut out, arrived);
    out.extend(was.began);
    out.extend(was.salt);
    for word in [was.slices, was.fuel] {
        out.extend(word.to_le_bytes());
    }
    sized(&mut out, &was.frames);
    sized(&mut out, &was.globals);
    let (memory, mut tree) = was.tree()?;
    out.extend(memory.bytes.to_le_bytes());
    out.extend(memory.root);
    let mut host = was.host.clone();
    host.unread = was.unread.clone();
    host.written = was.written;
    sized(&mut out, &host.encode());
    sized(&mut out, &was.restore.encode());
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

fn prepare_invocation(of: &mut Invocation) {
    for e in &mut of.executables {
        e.module = blob_dag_hash(&e.module).to_vec();
    }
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
    prepare_invocation(&mut of);
    let looked = looks(program, module, &of, slice, max_steps)?;
    run_looking(program, module, of, slice, &looked, max_steps)
}

/// Runs a slice with additional arrived stdin bytes (for resuming interactive / notebook jobs).
pub fn run_with_arrived(
    program: &Program,
    module: &[u8],
    mut of: Invocation,
    slice: &Slice,
    arrived: &[u8],
    max_steps: u64,
) -> Result<(Run, Digest, Came, Option<Kept>), Error> {
    if let Some(was) = slice.from {
        of.stdin.clone_from(&was.unread);
    }
    prepare_invocation(&mut of);
    let looked = looks_with_arrived(program, module, &of, slice, arrived, max_steps)?;
    run_looking_with_arrived(program, module, of, slice, arrived, &looked, max_steps)
}

/// The pages of 4 KiB that a slice has to look at: those that it uses, and those with what the program itself begins with. `of` has only the input that wasn't read yet.
#[doc(hidden)]
pub fn looks(program: &Program, module: &[u8], of: &Invocation, slice: &Slice, max_steps: u64) -> Result<BTreeSet<u32>, Error> {
    looks_with_arrived(program, module, of, slice, &[], max_steps)
}

fn looks_with_arrived(program: &Program, module: &[u8], of: &Invocation, slice: &Slice, arrived: &[u8], max_steps: u64) -> Result<BTreeSet<u32>, Error> {
    let guest = main_unit_of(program).ok_or("no program")?;
    let who = main_place_of(program);
    let first = memory_of(who);
    let number = |cell: u64| u32::try_from((cell - first) >> 9).expect("a page of the memory");
    // Which others the slice uses, a run finds out in which all of them are simply there
    let memory = first..first + (1 << 29);
    let cells = guest.cells().filter(|(at, _)| memory.contains(at));
    let mut looked: BTreeSet<u32> = cells.map(|(at, _)| number(at)).collect();
    if let (None, Some(first), Some(last)) = (slice.from, looked.first().copied(), looked.last().copied()) {
        // The first slice has to say what lies between them, too
        looked.extend(first..=last);
    }
    let mut given = lower::request(&asked(&of.encode(&blob_dag_hash(module)), slice, arrived, &looked)?);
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
    run_looking_with_arrived(program, module, of, slice, &[], looked, max_steps)
}

fn run_looking_with_arrived(
    program: &Program,
    module: &[u8],
    of: Invocation,
    slice: &Slice,
    arrived: &[u8],
    looked: &BTreeSet<u32>,
    max_steps: u64,
) -> Result<(Run, Digest, Came, Option<Kept>), Error> {
    let who = main_place_of(program);
    let given = lower::request(&asked(&of.encode(&blob_dag_hash(module)), slice, arrived, looked)?);
    let run = program
        .run_within(&given, max_steps, u64::MAX)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let name: Digest = shown(&run)?[0..32].try_into().map_err(|_| "a slice without a name")?;
    let began = slice.from.map_or_else(|| sha256(&[&of.stdin]), |was| was.began);
    let kept = left(&run, who, slice, began, looked)?;
    let mut came = came(&run);
    came.state = kept.as_ref().map(Kept::name);
    Ok((run, name, came, kept))
}

/// The bytes that a run of `slices.wasm` showed, which a proof of it says: `[run_name, from_state, to_state, job, gave]` (`core::slices::shows`).
pub fn shown(run: &Run) -> Result<[u8; SHOWS], Error> {
    let shown = lower::output(&run.shown, 0);
    let len = shown.len();
    shown.try_into().map_err(|_| format!("a slice showed {len} bytes instead of {SHOWS}").into())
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
    let [outcome, fuel, instructions, out, n, err, m, rds_at, rds_n, eff_at, eff_n] = std::array::from_fn(word);
    let bytes = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, fit(n));
    Came {
        outcome: outcome.to_le_bytes()[..6].try_into().expect("six bytes"),
        state: None,
        fuel,
        instructions,
        stdout: bytes(out, n),
        stderr: bytes(err, m),
        reads: Some(bytes(rds_at, rds_n)),
        effects: Some(bytes(eff_at, eff_n)),
    }
}

/// What the system leaves of the state after the slice.
fn left(run: &Run, who: u64, slice: &Slice, began: Digest, looked: &BTreeSet<u32>) -> Result<Option<Kept>, Error> {
    let word = |i: usize| at_the_border(run, at_border::LEFT + i as u32);
    let [frames, n, globals, m, _unread, out, err, fuel, host_at, host_n, restore_at, restore_n] = std::array::from_fn(word);
    if n == 0 {
        return Ok(None);
    }
    let own = |at, n| bytes_of(run, SYSTEM_MEMORY >> 3, at, fit(n));
    let pages = run.left(GLOBALS | who & MEMORY_MASK | GUEST_PAGES as u64) as u32;
    let _place_num = ((who & OWNER_MASK) >> OWNER) as u32;
    // Nobody opened any others
    let mut memory = slice.from.map_or_else(BTreeMap::new, |was| was.memory.clone());
    for n in looked {
        let page = bytes_of(run, memory_of(who), *n as u64 * PAGE as u64, PAGE);
        if page.iter().any(|b| *b != 0) {
            memory.insert(*n, page);
        } else {
            memory.remove(n);
        }
    }
    let host_bytes = own(host_at, host_n);
    let host = HostProcessState::decode(&host_bytes).map_err(|e| format!("bad host state: {e}"))?;
    let restore_bytes = own(restore_at, restore_n);
    let restore = HostRestoreData::decode(&restore_bytes).map_err(|e| format!("bad host restore data: {e}"))?;
    let unread = host.unread.clone();
    Ok(Some(Kept {
        salt: slice.salt,
        began,
        memory_pages: pages,
        memory,
        frames: own(frames, n),
        globals: own(globals, m),
        slices: slice.from.map_or(0, |was| was.slices) + 1,
        fuel,
        unread,
        written: [out, err],
        host,
        restore,
    }))
}

/// A slice as whoever checks it is told of it.
#[derive(Clone, Debug)]
pub struct Told {
    pub quantum: u64,
    pub at: At,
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
    let (quantum, at) = (slice.quantum, slice.at.clone());
    Ok((
        Told {
            quantum,
            at,
            came,
            proof,
        },
        kept,
    ))
}

/// The statement of a slice of the job `of`, made from what somebody tells of it. `arrived`: input that came with it, if not that which the job begins with.
fn told(module: &[u8], of: &Invocation, from: Digest, quantum: u64, at: &At, arrived: Option<&[u8]>, came: &Came) -> Result<(Stated, Asked), Error> {
    let by = |bytes: &[u8]| blob_dag_hash(bytes);
    let id = ModuleIdentity { module: by(module) };
    let arrived = match arrived {
        Some(a) => a.to_vec(),
        None if from == NOTHING => of.stdin.clone(),
        None => vec![],
    };
    let asked = Asked {
        from,
        quantum,
        at: at.clone(),
        arrived,
        began: sha256(&[&of.stdin]),
    };
    Ok((state_slice(&of.job_header_by(&by)?, &id, &asked, came), asked))
}

/// The name of a slice of the job `of` that goes on from the state `from`, or [`NOTHING`].
pub fn name(
    module: &[u8],
    of: &Invocation,
    from: Digest,
    quantum: u64,
    at: &At,
    came: &Came,
) -> Result<Digest, Error> {
    name_with_arrived(module, of, from, quantum, at, None, came)
}

/// The same with explicit `arrived` stdin bytes for resumed slices.
pub fn name_with_arrived(
    module: &[u8],
    of: &Invocation,
    from: Digest,
    quantum: u64,
    at: &At,
    arrived: Option<&[u8]>,
    came: &Came,
) -> Result<Digest, Error> {
    Ok(told(module, of, from, quantum, at, arrived, came)?.0.names.run)
}

/// What a proof of that slice has to show ([`shown`]).
pub fn shows(
    module: &[u8],
    of: &Invocation,
    from: Digest,
    quantum: u64,
    at: &At,
    arrived: Option<&[u8]>,
    came: &Came,
) -> Result<[u8; SHOWS], Error> {
    let (stated, asked) = told(module, of, from, quantum, at, arrived, came)?;
    Ok(slices::shows(&stated, &asked, came.state.as_ref()))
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

/// Checks slices from the first on by what their proofs have to show, each made here from the end of the one before, and by `holds`, which has to say whether there is a proof that shows just that.
pub fn follow<'a>(
    module: &[u8],
    of: &Invocation,
    slices: impl IntoIterator<Item = (u64, &'a At, &'a Came)>,
    mut holds: impl FnMut(&[u8; SHOWS], usize) -> Result<(), Error>,
) -> Result<Job, Error> {
    let mut job = Job {
        now: Ok(NOTHING),
        slices: 0,
        fuel: 0,
        stdout: vec![],
        stderr: vec![],
    };
    for (i, (quantum, at, came)) in slices.into_iter().enumerate() {
        let from = job.now.map_err(|_| "a slice after the end")?;
        let suspended = came.outcome == slice_outcome(SliceEnd::Suspended, 0, 0);
        if suspended != came.state.is_some() || came.state == Some(NOTHING) {
            return Err("a slice that ends and goes on".into());
        }
        holds(&shows(module, of, from, quantum, at, None, came)?, i)?;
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
    let checked = stated::checked(program)?;
    let all = slices.iter().map(|t| (t.quantum, &t.at, &t.came));
    follow(module, of, all, |shown, i| {
        let proof = &slices[i].proof;
        if proof.run[..] != shown[..32] {
            return Err("a proof about another slice".into());
        }
        stated::verify_slice_by(&checked, shown, &proof.shards)
    })
}
