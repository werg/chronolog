//! Runs in the open that name what they used of their programs ([`crate::used`]). Who checks one needs a hash for each program, and of its file only the chunks that the run used.
//!
//! Such a proof shows which lines ran. So the system takes no salt with it ([`NAMED`]), and a run with a secret has no proof of this kind.
//!
//! The other way to check a run without lowering its modules is by their roots (`known`). Here a module is its file's hash, and no module has tables in the proof.

use std::sync::OnceLock;

use chronolog_run_statement::Digest;
use chronolog_wasi_proof_core::{cas::blob_dag_hash, fit, statement::Invocation};
use rand::CryptoRng;

use crate::{
    Error,
    known,
    lower::{
        self,
        open::{Head, Value, file},
        program::{FACTS_CELLS, NAMED, Space},
    },
    machine::{MOST_MODULES, OWNER, OWNER_MASK, Program, Unit},
    modules::{self, Checked, Outline},
    stated::{self, Shards},
    used::{self, Opened, Why},
};

/// The open file of a module. Its hash is all that a verifier has to know of it. `exceptions`: for a library, whether it is for programs with exceptions, whose lines are others.
pub fn file_of(module: &[u8], exceptions: bool) -> Result<Vec<u8>, Error> {
    let library = stated::is_library(module);
    let exceptions = exceptions && library;
    // Any place will do, but at the first one a module without lines is an error
    let (unit, facts) = stated::described(module, Some(2), exceptions)?;
    let (_, bare) = stated::described(module, None, exceptions)?;
    let form = if library { 1 + exceptions as u32 } else { 0 };
    let head = Head {
        form,
        facts,
        bare,
        ..Default::default()
    };
    match unit {
        Some(unit) => lowered(head, &unit, 2),
        None => Ok(head.write()),
    }
}
/// The forms that a module has: a library has one for programs without exceptions and one for those with them.
pub fn forms(module: &[u8]) -> &'static [bool] {
    if stated::is_library(module) { &[false, true] } else { &[false] }
}
/// The system's, which is the same for all runs.
pub fn system_file() -> &'static [u8] {
    static ONCE: OnceLock<Vec<u8>> = OnceLock::new();
    ONCE.get_or_init(|| lowered(Head::default(), &stated::system(), 0).expect("a module of our own"))
}
/// For tests: the file of a unit that was lowered for place `n`, without what only the module says.
#[doc(hidden)]
pub fn file_of_unit(unit: &Unit, n: u64) -> Result<Vec<u8>, Error> {
    lowered(Head::default(), unit, n)
}
/// The file of a module with lines, which was lowered for place `n`. It says what the tables of its root do ([`modules::one`]).
fn lowered(head: Head, unit: &Unit, n: u64) -> Result<Vec<u8>, Error> {
    let of_memory = unit.of_memory as u32;
    let head = Head {
        system: unit.system,
        memory_pages: unit.memory_pages,
        max_pages: unit.max_pages,
        table_len: unit.table_len,
        linked: unit.links.is_some(),
        globals: [of_memory, unit.globals.len() as u32 - of_memory],
        ..head
    };
    // By the head alone, as whoever reads it has them
    let spaces = used::extents(&lower::outline(&head, n), n);
    let mut values = vec![];
    for cell in modules::one(Some(unit), n, &[], false).cells {
        let within = spaces.iter().position(|s| s.of == cell.of && (s.first..s.end).contains(&cell.at));
        let space = within.ok_or("a cell outside of the module's spaces")?;
        values.push(Value {
            space,
            at: cell.at - spaces[space].first,
            value: cell.value,
            entry: cell.entry,
        });
    }
    values.sort_unstable_by_key(|v| (v.space, v.at));
    let lens: Vec<u64> = spaces.iter().map(|s| s.end - s.first).collect();
    Ok(file(head, &unit.lines, &lens, &values))
}

/// The hash of [`system_file`], which a checker has instead of it.
pub const SYSTEM: Digest = *include_bytes!("../system.open");

/// A [`stated::process`] whose runs say what they used, for its prover.
pub fn process(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    let mut program = stated::process(module, others)?;
    let mut files = vec![system_file().to_vec(), file_of(module, false)?];
    for (other, exceptions) in stated::in_order(module, others) {
        files.push(file_of(other, exceptions)?);
    }
    program.files = files.into();
    program.facts.push((Space::Facts.first_cell() + NAMED, 1));
    Ok(program)
}

#[derive(Clone, Debug)]
pub struct Proof {
    /// The run's name.
    pub run: Digest,
    /// What it used, as [`used::write`] has it.
    pub used: Vec<u8>,
    pub shards: Shards,
}

pub fn prove(
    program: &Program,
    module: &[u8],
    of: Invocation,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<Proof, Error> {
    if of.salt != [0; 32] {
        return Err("a run with a secret can't name what it used".into());
    }
    let (run, name) = stated::run_process(program, module, of, max_steps)?;
    if !run.claims.is_empty() {
        return Err("a run that takes other proofs has one only with them folded into it".into());
    }
    let listed = run
        .shown
        .listed
        .as_ref()
        .ok_or("a program without its files")?;
    Ok(Proof {
        run: name,
        used: used::write(&listed.used),
        shards: stated::prove_run(program, &run, true, most_words, rng)?,
    })
}

/// The hashes of the files that a verifier asks for, in their order: the program's, and those of the others by their modules' hashes.
pub fn hashes(program: &Program) -> Vec<Digest> {
    program.files[1..].iter().map(|f| hash_of(f)).collect()
}

/// The chunks that a check of this proof needs, from the whole files: the program's first, then those of the others by their modules' hashes.
pub fn supply(proof: &Proof, files: &[&[u8]]) -> Option<Vec<u8>> {
    let used = used::read(&proof.used, files.len() + 1)?;
    if used
        .iter()
        .any(|u| !u.is_sorted_by(|a, b| a.chunk < b.chunk))
    {
        return None;
    }
    let files = [system_file()].into_iter().chain(files.iter().copied());
    Some(
        files
            .zip(&used)
            .flat_map(|(file, used)| used::supply(file, used))
            .collect(),
    )
}

/// Whether the first of these programs has a run with this name, in which it may start the others. `system`: the hash of [`system_file`].
/// `supplied` may come from anybody. If it isn't what the hashes name, then this says that something is missing, and nothing of the proof.
pub fn verify(
    system: &Digest,
    files: &[Digest],
    proof: &Proof,
    supplied: &[u8],
) -> Result<(), Why> {
    let used = used::read(&proof.used, files.len() + 1).ok_or(Why::Refused)?;
    let mut rest = supplied;
    let hashes = [system].into_iter().chain(files);
    let opened = hashes
        .zip(&used)
        .map(|(hash, used)| Opened::check(hash, used, &mut rest));
    let opened: Vec<Opened> = opened.collect::<Result<_, _>>()?;
    let program = outline(&opened).ok_or(Why::Refused)?;
    // Those without lines have nothing that a run could use
    let lined: Vec<u64> = program.units().iter().map(|u| (u.who & OWNER_MASK) >> OWNER).collect();
    let mut all = vec![];
    for (n, file) in (0..).zip(opened) {
        if lined.contains(&n) {
            all.push((file, n));
        } else if !used[fit(n)].is_empty() {
            return Err(Why::Refused);
        }
    }
    let listed = std::sync::Arc::new(used::listed(&all, used.clone())?);
    let mut shown = lower::shown(&proof.run);
    shown.listed = Some(listed.clone());
    let boundary = modules::listed(&program, &listed, &shown);
    // No module has tables of its own
    let outline = Outline {
        modules: vec![],
        ..Outline::of(&program)
    };
    let checked = Checked {
        outline,
        roots: vec![],
    };
    let shards = &proof.shards;
    let system = stated::setup(&checked, &shards.sizes, shards.count(), stated::RATE, true);
    system
        .map_err(|_| Why::Refused)?
        .verify(&[], &boundary, &shards.proofs)
        .map_err(|_| Why::Refused)
}

/// What [`stated::process`] makes of the modules themselves, but for their lines and cells.
fn outline(files: &[Opened]) -> Option<Program> {
    let [system, files @ ..] = files else {
        return None;
    };
    if system.head.system.is_none()
        || files.is_empty()
        || files.len() > MOST_MODULES
        || files.iter().any(|f| f.head.system.is_some())
    {
        return None;
    }
    // A module is its hash, which its facts begin with
    let hash = |f: &Opened| {
        let words = f.head.facts.get(..4)?;
        Some(words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>())
    };
    let hashes = files.iter().map(hash).collect::<Option<Vec<_>>>()?;
    // The others are in the order of `stated::in_order`: libraries first, then by their hashes, and a library for programs with exceptions after the one for those without
    let key = |n: usize| (files[n].head.form == 0, &hashes[n], files[n].head.form);
    if (2..files.len()).any(|n| key(n - 1) >= key(n)) || hashes[1..].contains(&hashes[0]) {
        return None;
    }
    // The first one's lines have to be there for any other to begin
    let begins = files[0].head.lines > 0;
    let first = Space::Facts.first_cell();
    let mut facts = vec![(first, files.len() as u64), (first + NAMED, 1)];
    let mut units: Vec<Unit> = vec![];
    for (n, file) in (1..).zip(files) {
        let words = if n == 1 || begins {
            &file.head.facts
        } else {
            &file.head.bare
        };
        if words.len() as u64 > FACTS_CELLS {
            return None;
        }
        let cells = (first + FACTS_CELLS * n..).zip(words.iter().copied());
        facts.extend(cells.filter(|(_, v)| *v != 0));
        if begins && file.head.lines > 0 {
            units.push(lower::outline(&file.head, n));
        }
    }
    let system = lower::outline(&system.head, 0);
    // As for the tables of a root: every cell has one place in one chain
    for unit in [&system].into_iter().chain(&units) {
        known::lie_apart(&modules::spans(unit, (unit.who & OWNER_MASK) >> OWNER)).ok()?;
    }
    let mut units = units.into_iter();
    Some(Program {
        first: system,
        guest: units.next(),
        others: units.collect(),
        facts,
        ..Default::default()
    })
}
/// The hash by which a verifier knows a file.
pub fn hash_of(file: &[u8]) -> Digest {
    *blake3::hash(file).as_bytes()
}
/// The hash of a module, by which the others of a run are in order.
pub fn module_hash(module: &[u8]) -> Digest {
    blob_dag_hash(module)
}
