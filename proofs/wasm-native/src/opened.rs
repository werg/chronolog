//! Runs in the open that name what they used of their programs ([`crate::used`]). Who checks one needs a hash for each program, and of its file only the chunks that the run used.
//!
//! Such a proof shows which lines ran. So the system takes no salt with it ([`NAMED`]), and a run with a secret has no proof of this kind.

use std::sync::OnceLock;

use chronolog_run_statement::Digest;
use chronolog_wasi_proof_core::{cas::blob_dag_hash, statement::Invocation};
use rand::CryptoRng;

use crate::{
    Error,
    lower::{
        self, At,
        open::{Head, file},
        program::{NAMED, NOWHERE, Space},
    },
    machine::{Program, Runs, Unit},
    stated::{self, BEGINS, Setup, Shards},
    used::{self, Opened, Why},
};

/// The open file of a module. Its hash is all that a verifier has to know of it.
pub fn file_of(module: &[u8]) -> Result<Vec<u8>, Error> {
    let (unit, mut facts) = stated::known_at(module, Some(At::default()))?;
    facts[BEGINS].fill(0);
    Ok(match unit {
        Some(unit) => file(&unit, &facts),
        None => Head {
            facts,
            ..Default::default()
        }
        .write(),
    })
}
/// The system's, which is the same for all runs.
pub fn system_file() -> &'static [u8] {
    static ONCE: OnceLock<Vec<u8>> = OnceLock::new();
    ONCE.get_or_init(|| file(stated::system(), &[]))
}

/// The hash of [`system_file`], which a checker has instead of it.
pub const SYSTEM: Digest = *include_bytes!("../system.open");

/// A [`stated::process`] whose runs say what they used, for its prover.
pub fn process(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    let mut program = stated::process(module, others)?;
    let mut files = vec![system_file().to_vec(), file_of(module)?];
    for other in stated::in_order(module, others) {
        files.push(file_of(other)?);
    }
    program.pinned = false;
    program.files = files.into();
    let first = Space::Facts.first_cell();
    let count = program.facts.iter_mut().find(|(at, _)| *at == first);
    count.expect("how many modules there are").1 |= NAMED;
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
    // Those without lines have nothing that a run could use, and stand nowhere
    let mut places = program.units().into_iter().map(Unit::place);
    let mut all = vec![];
    for file in opened {
        if file.head.lines > 0 {
            all.push((file, places.next().ok_or(Why::Refused)?));
        }
    }
    let listed = used::listed(&all, used.clone())?;
    let mut shown = lower::shown(&proof.run);
    shown.listed = Some(listed.into());
    let shards = &proof.shards;
    let setup = Setup::new(&program, None, &shards.sizes, shards.proofs.len(), 1, true);
    let system = setup.map_err(|_| Why::Refused)?.system;
    system
        .verify(&[], &program.boundary(&shown), &shards.proofs)
        .map_err(|_| Why::Refused)
}

/// What [`stated::process`] makes of the modules themselves, but for their lines and cells.
fn outline(files: &[Opened]) -> Option<Program> {
    let [system, files @ ..] = files else {
        return None;
    };
    if system.head.system.is_none()
        || files.is_empty()
        || files.iter().any(|f| f.head.system.is_some())
    {
        return None;
    }
    let mut facts = vec![files.len() as u64 | NAMED];
    let mut units: Vec<Unit> = vec![];
    let mut missing = 0;
    let hash = |f: &Opened| {
        Some(
            f.head
                .facts
                .get(..4)?
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<u8>>(),
        )
    };
    let hashes = files.iter().map(hash).collect::<Option<Vec<_>>>()?;
    let [first, others @ ..] = &hashes[..] else {
        return None;
    };
    if !others.is_sorted_by(|a, b| a < b) || others.contains(first) {
        return None;
    }
    for (n, file) in files.iter().enumerate() {
        let head = &file.head;
        let mut of = head.facts.clone();
        let flags = of.get_mut(BEGINS.start - 3)?;
        if (*flags & stated::HAS_LINES != 0) != (head.lines > 0) {
            return None;
        }
        // The first one's lines have to be there for any other to begin
        if n > 0 && units.is_empty() {
            *flags &= !stated::HAS_LINES;
        } else if head.lines > 0 {
            let at = units.last().map_or(At::default(), |u| At {
                number: units.len() as u64 + 1,
                line: u.first_line,
                entries: units.iter().map(|u| u.table_len).sum(),
            });
            let line = units.last().map_or(at.line, |_| end_of(files, units.len()));
            let unit = lower::outline(head, At { line, ..at });
            of.get_mut(BEGINS)?
                .copy_from_slice(&[unit.first_line as u64, unit.first_frame()]);
            missing = missing.max(head.missing);
            units.push(unit);
        }
        facts.extend(of);
    }
    if end_of(files, units.len()) as u64 + missing as u64 + 1 >= NOWHERE as u64 {
        return None;
    }
    let mut units = units.into_iter();
    let cells = (Space::Facts.first_cell()..)
        .zip(facts)
        .filter(|(_, v)| *v != 0);
    Some(Program {
        first: lower::outline(&system.head, At::default()),
        guest: units.next(),
        others: units.collect(),
        facts: cells.collect(),
        ..Default::default()
    })
}
/// The line after the first `n` programs that have any.
fn end_of(files: &[Opened], n: usize) -> u32 {
    let lines = files
        .iter()
        .map(|f| f.head.lines)
        .filter(|n| *n > 0)
        .take(n);
    lines.fold(At::default().line, u32::saturating_add)
}

/// The hash by which a verifier knows a file.
pub fn hash_of(file: &[u8]) -> Digest {
    *blake3::hash(file).as_bytes()
}
/// The hash of a module, by which the others of a run are in order.
pub fn module_hash(module: &[u8]) -> Digest {
    blob_dag_hash(module)
}
