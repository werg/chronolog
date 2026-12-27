//! Proofs of runs by their names (docs/RUN_STATEMENT.md): that a program has a run whose name is this one. The name is made inside of the proof (`seal/`), so arguments, input, outputs, exit code, fuel
//! and limits are bound to it and stay hidden. Whoever checks a proof has its fields opened to them that they want to know.
//!
//! The program is given in the open, or it is hidden too. Then the proof of a run shows what the program is known by: a salted hash of its module and of what that is lowered to. That the one comes from
//! the other is shown by a [`Translation`], which is proved once for each program and holds for all of its runs.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

use chronolog_run_statement::{Digest, limits};
use chronolog_wasi_proof_core::{cas::blob_dag_hash, host, statement::Invocation};
use chronolog_wasm_compiler::{CompiledModule, TargetArch, compile_module};
use rand::CryptoRng;
use sha2::{Digest as _, Sha256};

use crate::{
    Error,
    bus::{Boundary, Tuples},
    chip::Chip,
    record::Num,
    lower::{self, At, Role},
    machine::{self, BLIND, COMMITMENT, HIDDEN, KnownLines, LINES, MOST_STEPS, OPEN, Passes, Program, Run, Runs, START, Space, Stop, TICK, Unit, chips, steps},
    sizes::{CLASSES, Kind, Sizes, class_for, of_class},
    system::{Packed, Soundness, System, has_places, log_committed, time},
    wide::{Pinned, Root},
};

/// Made by `seal/build.sh`.
const SEAL: &[u8] = include_bytes!("../seal.wasm");
/// The reference's own system, which answers the calls of programs (`seal/system`). It's part of what a verifier knows, like the other two.
const SYSTEM: &[u8] = include_bytes!("../system.wasm");
/// The same for one slice of a job.
const SLICES: &[u8] = include_bytes!("../slices.wasm");
const TRANSLATE: &[u8] = include_bytes!("../translate.wasm");
/// The memory that a module can have at most, so that only what it says itself keeps it from growing. A run that went over its limit has no proof.
const ALL_MEMORY: u64 = 1 << 32;

/// What a hidden program is known by.
pub type Commitment = Digest;

#[derive(Clone, Debug)]
pub struct Proof {
    /// The run's name.
    pub run: Digest,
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
    /// It is in the open, and so is the number of shards.
    pub sizes: Sizes,
    pub proofs: Vec<Vec<u8>>,
}

/// What a run is asked, but for its program.
#[derive(Clone, Debug, Default)]
pub struct Question {
    /// Zero for a public run.
    pub salt: Digest,
    pub args: Vec<Vec<u8>>,
    pub input: Vec<u8>,
    pub environment: Vec<u8>,
    pub place: Vec<u8>,
    pub max_fuel: u64,
    pub max_memory: u64,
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
        pinned: true,
        ..Default::default()
    })
}

/// A program that all may know, with the system: its runs may use whatever the reference has for them. `others`: the modules that the run may start.
pub fn process(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    let first = ONCE.get_or_init(|| unit(SYSTEM, Role::System).expect("a module of our own"));
    let mut all: Vec<&[u8]> = others.iter().copied().filter(|m| *m != module).collect();
    all.sort_unstable();
    all.dedup();
    let mut facts = Words::default();
    facts.word(all.len() as u64 + 1);
    let guest = known(module, Some(Place::At(At::default())), &mut facts)?;
    // The first one's lines have to be there for any other to begin, and where they all end is the room for the next
    let mut units: Vec<Unit> = vec![];
    for one in all {
        // Its number is its place among those that have lines
        let at = guest.as_ref().map(|_| At {
            number: units.len() as u64 + 2,
            entries: guest.iter().chain(&units).map(|u| u.table_len).sum(),
        });
        units.extend(known(one, at.map(Place::At), &mut facts)?);
    }
    if units.len() as u64 + 2 >= lower::program::LAST_NUMBERS[0] {
        return Err("too many programs".into());
    }
    Ok(Program {
        first: first.clone(),
        guest,
        others: units,
        hidden: false,
        facts: facts.cells(),
        pinned: true,
    })
}
/// The same for one slice of a job ([`crate::slices`]).
pub(crate) fn of_slices(module: &[u8]) -> Result<Program, Error> {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    let first = ONCE.get_or_init(|| unit(SLICES, Role::System).expect("a module of our own"));
    let stops = lower::stops::stops(module)?;
    let runs = |m: &CompiledModule| lower::slices::unit_of_slices(m, &stops);
    let mut facts = Words::default();
    facts.word(1);
    let guest = known(module, Some(Place::InSlices(&runs)), &mut facts)?;
    Ok(Program {
        first: first.clone(),
        guest: Some(guest.ok_or("a program that doesn't begin has no slices")?),
        others: vec![],
        hidden: false,
        facts: facts.cells(),
        pinned: true,
    })
}

/// Words, and texts by their length that fill whole words.
#[derive(Default)]
struct Words(Vec<u64>);
impl Words {
    /// As the first cells of [`Space::Facts`].
    fn cells(self) -> Vec<(u64, u64)> {
        let all = (Space::Facts.first_cell()..).zip(self.0);
        all.filter(|(_, v)| *v != 0).collect()
    }
    fn word(&mut self, word: u64) {
        self.0.push(word);
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend(bytes.chunks(8).map(|c| {
            let mut word = [0; 8];
            word[..c.len()].copy_from_slice(c);
            u64::from_le_bytes(word)
        }));
    }
}

/// What makes the lines of a program that runs in slices.
type Lines<'a> = &'a dyn Fn(&CompiledModule) -> Result<Unit, String>;
/// Where a program's lines are, and who makes them if it isn't [`lower::beside`].
#[derive(Clone, Copy)]
enum Place<'a> {
    At(At),
    InSlices(Lines<'a>),
}
/// Says what the system has to know of a module (`Facts::known` in `seal/system`). Its lines are there if there is a place for them.
fn known(module: &[u8], runs: Option<Place>, facts: &mut Words) -> Result<Option<Unit>, Error> {
    facts.bytes(&blob_dag_hash(module));
    let compiled = |child| compile_module(module, ALL_MEMORY, child, TargetArch::PortableIr);
    let (root, child) = match (compiled(false), compiled(true)) {
        (Ok(root), Ok(child)) => (root, child),
        (Err(host::Stop::ModuleRejected), _) => {
            facts.0.extend([0; 7]);
            return Ok(None);
        }
        (Err(e), _) | (_, Err(e)) => return Err(format!("not a module by the rules: {e:?}").into()),
    };
    let header = &root.header;
    let begins = header.segments_fit && header.start_func.is_some();
    let unit = match runs.filter(|_| begins) {
        None => None,
        Some(Place::InSlices(lines)) => Some(lines(&root)?),
        // Only a program that somebody started has others beside it from its first line on, and asks for them
        Some(Place::At(at)) => match lower::beside(if at.number == 1 { &root } else { &child }, at) {
            // One that has no proof may stand in the list. The system has nothing to begin it with then, so a run that does start it has none
            Err(_) if at.number > 1 => None,
            unit => Some(unit?),
        },
    };
    let flags = [
        true,
        header.segments_fit,
        header.start_func.is_some(),
        header.whole,
        child.header.whole,
        header.has_memory_export,
        header.has_memory,
        unit.is_some(),
    ];
    let flags = (0..).zip(flags).map(|(i, flag)| (flag as u64) << i);
    facts.word(flags.sum());
    let memory = root.memory.as_ref();
    let pages = memory.map_or([0; 2], |m| [m.initial_pages, m.max_pages]);
    facts.0.extend(pages.map(u64::from));
    let begins = unit.as_ref();
    let begins = begins.map_or([0; 2], |u| [u.first_line(), u.first_frame()]);
    facts.0.extend(begins);
    // What libraries would share of it: nothing, or a table and how long it is
    facts.word(header.linker_table.map_or(0, |n| 1 + n as u64));
    facts.word(root.imports.len() as u64);
    for (i, kind) in root.imports.iter().zip(&root.func_type_indices) {
        for text in [&i.module, &i.name] {
            facts.word(text.len() as u64);
            facts.bytes(text.as_bytes());
        }
        facts.word(root.types[*kind as usize].params.len() as u64);
    }
    Ok(unit)
}

/// The run of a [`process`] that `of` asks for, and its name.
pub fn run_process(
    program: &Program,
    module: &[u8],
    of: Invocation,
    max_steps: u64,
) -> Result<(Run, Digest), Error> {
    name_of(module, of, |asked| program.run(asked, max_steps))
}

/// The same run without its rows, which a long one has too many of: how many steps it takes, and its name.
pub fn look_at_process(
    program: &Program,
    module: &[u8],
    of: Invocation,
    max_steps: u64,
) -> Result<(u64, Digest), Error> {
    let run = |asked: &[(u64, u64)]| Ok(program.pass(asked, max_steps, u64::MAX, None, None, Default::default())?.0);
    name_of(module, of, run).map(|(run, name)| (run.steps, name))
}

fn name_of(
    module: &[u8],
    mut of: Invocation,
    run: impl FnOnce(&[(u64, u64)]) -> Result<Run, Stop>,
) -> Result<(Run, Digest), Error> {
    // The system knows modules by their hashes
    for e in &mut of.executables {
        e.module = blob_dag_hash(&e.module).to_vec();
    }
    let asked = lower::request(&of.encode(&blob_dag_hash(module)));
    let run = run(&asked).map_err(|e| format!("no proof: {e:?}"))?;
    let name = lower::output(&run.shown, 0);
    let name = name.try_into().map_err(|_| "a run without a name")?;
    Ok((run, name))
}

/// Proves a run of a [`process`].
pub fn prove_process(
    program: &Program,
    module: &[u8],
    of: Invocation,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<Proof, Error> {
    let open = of.salt == [0; 32];
    let (run, name) = run_process(program, module, of, max_steps)?;
    if !run.claims.is_empty() {
        return Err("a run that takes other proofs has one only with them folded into it".into());
    }
    Ok(Proof {
        run: name,
        program: None,
        shards: prove_run(program, &run, open, most_words, rng)?,
    })
}

/// What a verifier has to have of any hidden program.
pub fn hidden() -> Program {
    Program {
        first: closing(),
        guest: None,
        hidden: true,
        facts: lower::facts(None),
        pinned: true,
        ..Default::default()
    }
}

/// A program that stays hidden, for its prover. The same salt gives the same commitment, and all runs with it can be seen to be of one program.
pub fn hide(module: &[u8], salt: [u8; 32]) -> Result<(Program, Secret), Error> {
    if salt == [0; 32] {
        return Err("a salt of zeros hides nothing".into());
    }
    if salt == *OPEN {
        return Err("a salt that all may know hides nothing".into());
    }
    with_salt(module, salt)
}

fn with_salt(module: &[u8], salt: [u8; 32]) -> Result<(Program, Secret), Error> {
    let program = Program {
        guest: Some(unit(module, Role::Guest)?),
        ..hidden()
    };
    let module = blob_dag_hash(module);
    Ok((program, Secret { salt, module }))
}

/// A program that all may know, as a hidden one: for proofs whose circuits are the same for all programs. A verifier makes the commitment from the module itself ([`commitment`]).
pub fn in_the_open(module: &[u8]) -> Result<(Program, Secret), Error> {
    with_salt(module, *OPEN)
}

/// What the program is known by.
pub fn commitment(program: &Program, secret: &Secret) -> Option<Commitment> {
    let mut file = blake3::Hasher::new();
    for block in program.guest.as_ref()?.file().iter().flatten() {
        block.0.iter().for_each(|w| {
            file.update(&w.to_le_bytes());
        });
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
        pinned: true,
        ..Default::default()
    }
}

fn kind(program: &Program) -> Kind {
    match program {
        Program { hidden: true, .. } => Kind::Hidden,
        Program { guest: Some(_), .. } => Kind::Known,
        Program { first, .. } if first.system.is_some() => Kind::Known,
        _ => Kind::Translation,
    }
}

/// What the pinned lines of a program are known by: their hash, how much is committed to beside them, and the rate.
type Key = ([u8; 32], usize, usize);

/// The roots of programs' lines. Each takes a commitment to all of the program's lines, so it is made once.
static ROOTS: Mutex<Option<HashMap<Key, Root>>> = Mutex::new(None);
/// The commitments that a prover used last. They take some hundred bytes for each line.
static PINNED: Mutex<Vec<(Key, Arc<Pinned<Packed>>)>> = Mutex::new(vec![]);
/// The systems that were used last, by the program's lines and all that `system_at` goes by. To make one takes as long as a small proof does.
static SYSTEMS: Mutex<Vec<(Of, Arc<System>)>> = Mutex::new(vec![]);
type Of = (Option<[u8; 32]>, bool, Kind, Sizes, [usize; 2], bool);
const KEEP: usize = 4;

/// What was kept for this key, or what is made now. It's the first to be found then, and the one that wasn't used for longest goes.
fn kept<K: PartialEq, T>(
    all: &Mutex<Vec<(K, Arc<T>)>>,
    key: K,
    make: impl FnOnce() -> Result<T, Error>,
) -> Result<Arc<T>, Error> {
    let mut found = {
        let mut all = all.lock().unwrap();
        let at = all.iter().position(|(k, _)| *k == key);
        at.map(|at| all.remove(at).1)
    };
    // Others don't wait for it
    let one = match found.take() {
        Some(one) => one,
        None => Arc::new(make()?),
    };
    let mut all = all.lock().unwrap();
    all.retain(|(k, _)| *k != key);
    all.insert(0, (key, one.clone()));
    all.truncate(KEEP);
    Ok(one)
}

/// The lines that a verifier has pinned.
fn lines(program: &Program) -> Option<KnownLines> {
    program.pinned.then(|| KnownLines::new(program))
}

/// The chips that have rows, with how many, and after them those that have a second table.
fn with_rows(sizes: &[Option<usize>], seconds: &[(usize, usize)]) -> Vec<(Chip, usize)> {
    let chips = chips();
    let seconds: Vec<_> = seconds.iter().map(|(k, n)| (chips[*k].clone(), *n)).collect();
    let each = chips.into_iter().zip(sizes);
    let firsts = each.filter_map(|(c, n)| Some((c, (*n)?)));
    firsts.chain(seconds).collect()
}

/// All that proofs of a program's runs with tables of these sizes have in common.
struct Setup<'a> {
    system: Arc<System>,
    lines: Option<&'a KnownLines>,
    log_inverse_rate: usize,
}

impl<'a> Setup<'a> {
    fn new(
        program: &Program,
        lines: Option<&'a KnownLines>,
        sizes: &Sizes,
        shards: usize,
        log_inverse_rate: usize,
        hiding: bool,
    ) -> Result<Self, Error> {
        let of = (
            lines.map(|l| l.hash),
            program.hidden,
            kind(program),
            sizes.clone(),
            [shards, log_inverse_rate],
            hiding,
        );
        let system = kept(&SYSTEMS, of, || {
            let system = system_at(program, lines, sizes, shards, log_inverse_rate, hiding)?;
            let Some(lines) = lines else {
                return Ok(system);
            };
            let key = (lines.hash, system.committed_words(), log_inverse_rate);
            let known = ROOTS.lock().unwrap().get_or_insert_default().get(&key).copied();
            let root = match known {
                Some(root) => root,
                None => pinned(lines, &system, log_inverse_rate)?.root,
            };
            Ok(system.with_root(root))
        })?;
        Ok(Self {
            system,
            lines,
            log_inverse_rate,
        })
    }

    fn prove(&self, boundary: &Boundary, run: &Run, shards: &machine::Shards, rng: impl CryptoRng) -> Vec<Vec<u8>> {
        let columns = |shard| {
            let mut all = shards.columns(shard);
            all.extend(self.lines.map(|lines| lines.columns(run, shard)));
            all
        };
        let pinned = self.lines.map(|lines| {
            pinned(lines, &self.system, self.log_inverse_rate).expect("it can't fail")
        });
        self.system.prove_pinned(pinned.as_deref(), &[], boundary, columns, rng)
    }
}

/// Proofs of one class at one rate that a fold hides, so that they don't hide themselves.
pub(crate) struct Class {
    program: Program,
    lines: Option<KnownLines>,
    class: usize,
    pub(crate) shards: usize,
    log_inverse_rate: usize,
    pub(crate) system: Arc<System>,
}
impl Class {
    pub(crate) fn new(
        program: Program,
        class: usize,
        shards: usize,
        log_inverse_rate: usize,
    ) -> Result<Self, Error> {
        let lines = lines(&program);
        let sizes = Sizes::Class(class);
        let system = Setup::new(&program, lines.as_ref(), &sizes, shards, log_inverse_rate, false)?.system;
        Ok(Self {
            program,
            lines,
            class,
            shards,
            log_inverse_rate,
            system,
        })
    }

    /// `program`: the one that this is a run of. Unlike the one that a verifier has it knows its own lines.
    pub(crate) fn prove(&self, program: &Program, run: &Run, mut rng: impl CryptoRng) -> Vec<Vec<u8>> {
        let sizes = of_class(kind(&self.program), self.class, self.shards);
        let shards = run.split_into(program, self.shards, sizes, &mut rng);
        let setup = Setup {
            system: self.system.clone(),
            lines: self.lines.as_ref(),
            log_inverse_rate: self.log_inverse_rate,
        };
        setup.prove(&self.program.boundary(&run.shown), run, &shards, rng)
    }
}

fn system_at(
    program: &Program,
    lines: Option<&KnownLines>,
    given: &Sizes,
    shards: usize,
    log_inverse_rate: usize,
    hiding: bool,
) -> Result<System, Error> {
    let (sizes, seconds) = match given {
        Sizes::Class(class) if CLASSES.contains(class) => (of_class(kind(program), *class, shards), &[][..]),
        Sizes::Class(_) => return Err("a class that there isn't".into()),
        Sizes::Each(sizes, seconds) => (sizes.clone(), &seconds[..]),
    };
    if sizes.len() != chips().len()
        || sizes.iter().flatten().any(|n| !(3..=30).contains(n))
        || !(1..=1 << 16).contains(&shards)
        // Nobody says anything about a program that is known but the verifier
        || sizes[HIDDEN].iter().any(|n| n.is_some() && !program.hidden)
        // In one order, and at most one for each chip that has a first
        || !seconds.is_sorted_by(|a, b| a.0 < b.0)
        || seconds.iter().any(|(k, n)| {
            let first = sizes.get(*k).copied().flatten();
            let first = first.is_some_and(|first| (3..first).contains(n));
            // What is pinned lies in one table
            !first || *k == BLIND || HIDDEN.contains(k) || chips()[*k].pinned_words().0 > 0
        })
    {
        return Err("sizes that no proof has".into());
    }
    // Some would fit before the first one
    if steps(&sizes, seconds, shards) >= MOST_STEPS - START / TICK {
        return Err("more steps than the time has room for".into());
    }
    let known = lines.map(|l| (l.chip.clone(), l.log_rows));
    let chips: Vec<_> = with_rows(&sizes, seconds).into_iter().chain(known).collect();
    if chips.iter().any(|(_, n)| *n > 30) || !has_places(&chips) {
        return Err("tables too large to be checked".into());
    }
    let room = match given {
        Sizes::Class(class) => *class,
        Sizes::Each(..) => log_committed(&chips, log_inverse_rate),
    };
    if lines.is_some_and(|l| l.log_words() > room) {
        return Err("tables too small for so many lines of the program".into());
    }
    let sound = Soundness::before(&chips, shards, log_inverse_rate);
    // Only proofs that a fold takes have work: a proof that hides has every shard in it, so nobody sends one with so many
    let sound = if hiding || shards == 1 { sound } else { sound.with_work() };
    sound.holds()?;
    Ok(System::with_work(chips, log_inverse_rate, hiding, shards, sound.work))
}

/// The commitment to a program's lines beside tables of this system's size.
fn pinned(
    lines: &KnownLines,
    system: &System,
    log_inverse_rate: usize,
) -> Result<Arc<Pinned<Packed>>, Error> {
    let key = (lines.hash, system.committed_words(), log_inverse_rate);
    let one = kept(&PINNED, key, || {
        let mut pins = vec![vec![]; system.n_chips() - 1];
        pins.push(lines.pins.clone());
        Ok(time("known lines", || system.pin(&pins)))
    })?;
    ROOTS.lock().unwrap().get_or_insert_default().insert(key, one.root);
    Ok(one)
}

/// The run of `program` that `of` asks for: its rows, its name, and what a hidden program is known by. A hidden program comes with its secret.
pub fn run(
    program: &Program,
    secret: Option<&Secret>,
    of: &Question,
    max_steps: u64,
) -> Result<(Run, Digest, Option<Commitment>), Error> {
    if program.hidden != secret.is_some() {
        return Err("only a hidden program has a secret".into());
    }
    let run = program
        .run_within(&given(secret, of), max_steps, of.max_fuel)
        .map_err(|e| format!("no proof: {e:?}"))?;
    let shown = lower::output(&run.shown, 0);
    let (name, known_by) = shown.split_at_checked(32).ok_or("a run without a name")?;
    let name = name.try_into()?;
    let known_by = secret.map(|_| known_by.try_into()).transpose()?;
    Ok((run, name, known_by))
}

/// What a run finds in its memory: what it's asked, and what of its secret its name needs.
pub fn given(secret: Option<&Secret>, of: &Question) -> Vec<(u64, u64)> {
    let args: Vec<&[u8]> = of.args.iter().map(|a| &a[..]).collect();
    let (salt, module) = secret.map_or(([0; 32], [0; 32]), |s| (s.salt, s.module));
    let len = |field: &[u8]| (field.len() as u64).to_le_bytes();
    let request = [
        &of.salt[..],
        &salt,
        &module,
        &limits(of.max_fuel, of.max_memory),
        &len(&of.environment),
        &len(&of.place),
        &of.environment,
        &of.place,
    ];
    [
        lower::input(&args, &of.input),
        lower::request(&request.concat()),
    ]
    .concat()
}

/// Proves these rows, whatever they are: [`verify`] says whether they are a run. `open`: whoever knows what the proof says can run it again, so that the sizes of its tables tell nothing new.
pub fn prove_run(
    program: &Program,
    run: &Run,
    open: bool,
    most_words: usize,
    mut rng: impl CryptoRng,
) -> Result<Shards, Error> {
    let lines = lines(program);
    let lines = lines.as_ref();
    let least = lines.map_or(0, KnownLines::log_words);
    let (sizes, shards, setup) = 'made: {
        if !open {
            let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
            let (class, n) = class_for(kind(program), &rows, least, most_words)?;
            let shards = run.split_into(program, n, of_class(kind(program), class, n), &mut rng);
            let sizes = Sizes::Class(class);
            let setup = Setup::new(program, lines, &sizes, n, 1, true)?;
            break 'made (sizes, shards, setup);
        }
        let committed = |shards: &machine::Shards| {
            let known = lines.map(|l| (l.chip.clone(), l.log_rows));
            let tables = with_rows(&shards.sizes, &shards.seconds).into_iter().chain(known);
            log_committed(&tables.collect::<Vec<_>>(), 1)
        };
        let mut shards = run.shards(program, most_words, |s| 1 << committed(s) <= most_words, &mut rng);
        // Empty rows where the program is long and the run short
        while committed(&shards) < least {
            shards.sizes[LINES] = shards.sizes[LINES].map(|n| n + 1);
        }
        // What is committed to is a power of two, too
        let log = committed(&shards);
        if log > least {
            shards.fit(|s| s.words() < 1 << (log - 1) && committed(s) < log);
        }
        let sizes = Sizes::Each(shards.sizes.clone(), shards.seconds.clone());
        let setup = Setup::new(program, lines, &sizes, shards.count(), 1, true)?;
        (sizes, shards, setup)
    };
    let proofs = setup.prove(&program.boundary(&run.shown), run, &shards, rng);
    Ok(Shards { sizes, proofs })
}

/// Proofs for a fold, which hides them: they show all to whoever makes it. Also what they were made with, and what they are about.
pub fn prove_open(
    program: &Program,
    run: &Run,
    most_words: usize,
    log_inverse_rate: usize,
    mut rng: impl CryptoRng,
) -> Result<(Arc<System>, Boundary, Vec<Vec<u8>>), Error> {
    let kind = kind(program);
    let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
    let lines = lines(program);
    let lines = lines.as_ref();
    let least = lines.map_or(0, KnownLines::log_words);
    let (class, n) = class_for(kind, &rows, least, most_words)?;
    let shards = run.split_into(program, n, of_class(kind, class, n), &mut rng);
    let setup = Setup::new(program, lines, &Sizes::Class(class), n, log_inverse_rate, false)?;
    let boundary = program.boundary(&run.shown);
    let proofs = setup.prove(&boundary, run, &shards, rng);
    Ok((setup.system, boundary, proofs))
}

/// `most_words`: how much is committed to for each shard, a power of two. A shard takes about 100 bytes of memory for each of these words.
pub fn prove(
    program: &Program,
    secret: Option<&Secret>,
    of: &Question,
    max_steps: u64,
    most_words: usize,
    rng: impl CryptoRng,
) -> Result<Proof, Error> {
    let (run, name, known_by) = run(program, secret, of, max_steps)?;
    let open = of.salt == [0; 32] && !program.hidden;
    Ok(Proof {
        run: name,
        program: known_by,
        shards: prove_run(program, &run, open, most_words, rng)?,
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
        .run_within(&given, max_steps, u64::MAX)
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
        shards: prove_run(&program, &run, false, most_words, rng)?,
    })
}

fn holds(program: &Program, shows: &[u8], shards: &Shards) -> Result<(), Error> {
    // They would tell what a hidden program does, so nobody should get used to them
    if matches!(shards.sizes, Sizes::Each(..)) && kind(program) != Kind::Known {
        return Err("a proof with a secret and tables of just its size".into());
    }
    let lines = lines(program);
    let setup = Setup::new(program, lines.as_ref(), &shards.sizes, shards.proofs.len(), 1, true)?;
    setup.system.verify(
        &[],
        &program.boundary(&lower::shown(shows)),
        &shards.proofs,
    )
}

/// Whether this program has a run with this name.
pub fn verify(program: &Program, proof: &Proof) -> Result<(), Error> {
    if program.hidden || proof.program.is_some() {
        return Err("a proof about a hidden program".into());
    }
    holds(program, &proof.run, &proof.shards)
}

/// Whether the program of this translation has a run with this name. The translation holds for every run, so its check is one of its own ([`verify_translation`]), done once.
pub fn verify_hidden(known_by: &Commitment, proof: &Proof) -> Result<(), Error> {
    verify_hidden_by(&hidden(), known_by, proof)
}

/// The same by [`hidden`], or by that without pinned lines, if the proof was made so.
pub fn verify_hidden_by(
    hidden: &Program,
    known_by: &Commitment,
    proof: &Proof,
) -> Result<(), Error> {
    if !hidden.hidden || proof.program.as_ref() != Some(known_by) {
        return Err("a proof about another program".into());
    }
    holds(hidden, &[proof.run, *known_by].concat(), &proof.shards)
}

/// The boundary of a hidden program's run, as a fold has it: the outer statement is the name, then the commitment.
pub fn named(name: &Digest, known_by: &Commitment) -> [Tuples<Num>; 2] {
    showing(&hidden(), &[*name, *known_by].concat())
}

/// The boundary of a program's run, as a fold has it: all is the same for every run, but the words of what it shows, which are the outer statement's.
pub fn showing(program: &Program, shows: &[u8]) -> [Tuples<Num>; 2] {
    let of = |said: &[u8]| program.boundary(&lower::shown(said)).numbers(|n| n);
    let own = of(shows);
    // The words that the statement decides are those that differ where all of it does
    let [zeros, ones] = [0, 0xff].map(|byte| of(&vec![byte; shows.len()]));
    let sides = own.into_iter().zip(zeros.iter().zip(&ones));
    let mut public = 0;
    let all = sides.map(|(own, (zeros, ones))| {
        let tuples = own.into_iter().zip(zeros.iter().zip(ones));
        tuples
            .map(|((tag, words), ((_, a), (_, b)))| {
                let each = words.iter().zip(a.iter().zip(b));
                let words = each.map(|(w, (a, b))| match a == b {
                    true => Num::from(*w),
                    false => {
                        public += 1;
                        Num::public(*w)
                    }
                });
                (tag, words.collect())
            })
            .collect()
    });
    let all: Vec<Tuples<Num>> = all.collect();
    assert_eq!(8 * public, shows.len(), "the statement is the words of what is shown");
    [all[0].clone(), all[1].clone()]
}

pub fn verify_translation(of: &Translation) -> Result<(), Error> {
    holds(&translation(), &of.program, &of.shards)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of a program's lines has one word for 42 of them, and the classes leave room for that.
    #[test]
    fn known_lines_fit_into_every_class() {
        let module = wat::parse_str("(module (func (export \"_start\")))").unwrap();
        for program in [hidden(), translation(), process(&module, &[]).unwrap()] {
            let lines = KnownLines::new(&program);
            for class in CLASSES {
                let of = Sizes::Class(class);
                let system = system_at(&program, Some(&lines), &of, 1, 1, false);
                if class < lines.log_words() {
                    assert!(system.is_err());
                } else {
                    assert_eq!(system.unwrap().committed_words(), 1 << class);
                }
            }
        }
    }

    /// Each of these tables has a size that a proof may have, and their rows more tuples than a number of 32 bits counts.
    #[test]
    fn a_shard_has_places_for_all_of_its_rows() {
        let of = |large: &[usize]| {
            let mut each = vec![Some(3); chips().len()];
            each[HIDDEN].fill(None);
            large.iter().for_each(|k| each[*k] = Some(30));
            system_at(&translation(), None, &Sizes::Each(each, vec![]), 1, 1, false).err().map(|e| e.to_string())
        };
        assert_eq!(of(&[]), None);
        for k in (0..chips().len()).filter(|k| !HIDDEN.contains(k)) {
            let why = of(&[k]).unwrap();
            assert!(["tables too large to be checked", "more steps than the time has room for"].contains(&&why[..]), "{k}: {why}");
        }
    }

    /// With more rows the number of steps would run into the fuel.
    #[test]
    fn the_steps_fit_below_the_fuel() {
        let sizes = |log| {
            let mut each = vec![Some(3); chips().len()];
            each[HIDDEN].fill(None);
            each[0] = Some(log);
            Sizes::Each(each, vec![])
        };
        let refused = |log, shards| {
            system_at(&translation(), None, &sizes(log), shards, 1, true)
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(
            refused(29, 1).unwrap(),
            "more steps than the time has room for"
        );
        assert_eq!(
            refused(14, 1 << 15).unwrap(),
            "more steps than the time has room for"
        );
        let all = of_class(Kind::Known, 24, 1);
        assert!(steps(&all, &[], 512) < MOST_STEPS);
    }
}
