//! Proofs of runs by their names (docs/RUN_STATEMENT.md): that a program has a run whose name is this one. The name is made inside of the proof (`seal/`), so arguments, input, outputs, exit code, fuel
//! and limits are bound to it and stay hidden. Whoever checks a proof has its fields opened to them that they want to know.
//!
//! The program is given in the open, or it is hidden too. Then the proof of a run shows what the program is known by: a salted hash of its module and of what that is lowered to. That the one comes from
//! the other is shown by a [`Translation`], which is proved once for each program and holds for all of its runs.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
    sync::{Arc, Mutex, OnceLock},
};

use chronolog_run_statement::{Digest, limits};
use chronolog_wasi_proof_core::{admission, cas::blob_dag_hash, content::{CasNode, Content, Nodes, Stored}, dylink::{self, SideModule}, host, statement::Invocation};
use chronolog_wasm_compiler::{CompiledModule, TargetArch, compile_module, frontend::{NoLibrary, compile_library}};
use rand::CryptoRng;
use sha2::{Digest as _, Sha256};

use crate::{
    Error,
    bus::{Boundary, Tuples},
    chip::{Chip, Columns},
    record::Num,
    lower::{self, Link, Links, Role, program::{FACTS_CELLS, LINE_MASK, MEMORY_MASK, MOST_MODULES, OWNER_MASK, THREAD_START}},
    machine::{self, BLIND, COMMITMENT, HIDDEN, LINES, MOST_STEPS, OPEN, Passes, Program, Run, Runs, START, Space, Stop, TICK, Unit, chips, steps},
    drawn::WORK_BYTES,
    folded,
    known::{self, LINE_BITS, Module},
    listed::Beside,
    modules::{self, Checked, Modules, Outline, Parts, Rooted, Whose},
    sizes::{CLASSES, Sizes, class_for, of_class},
    system::{MOST_PRODUCTS, Packed, Pair, Soundness, System, has_places, log_committed, time},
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
    /// One of each shard, and after them the work of all, if they are so many that the bus needs some ([`Soundness::with_work`]).
    pub proofs: Vec<Vec<u8>>,
}
impl Shards {
    /// How many shards there are. Work is shorter than any proof, and a system that wants another number of proofs, or none or some work, says so by itself.
    pub fn count(&self) -> usize {
        self.proofs.len() - self.proofs.last().is_some_and(|p| p.len() == WORK_BYTES) as usize
    }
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
        ..Default::default()
    })
}

/// Whether a module says that it is there to be loaded by others: its first section is a custom one with that name, whatever else is in it.
pub(crate) fn is_library(module: &[u8]) -> bool {
    let Some(section) = module.strip_prefix(b"\0asm\x01\0\0\0\0") else { return false };
    let size = section.iter().take(5).position(|b| *b < 128);
    size.is_some_and(|last| section[last + 1..].starts_with(b"\x08dylink.0"))
}

/// Whether a program loads libraries, if it does, and has the global that the rules give one with exceptions.
fn loads(module: &[u8]) -> Option<bool> {
    let all = dylink::read_sections(module).ok()?;
    let has = |id: u8, name: &[u8]| all.iter().any(|s| s.id == id && s.body.windows(name.len()).any(|w| w == name));
    has(2, b"dlopen").then(|| has(7, dylink::WASM_EXCEPTION_GLOBAL.as_bytes()))
}

/// The modules that a run may start or load: what it can execute, and the libraries among the files that it is given.
pub fn modules(of: &Invocation) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = of.executables.iter().map(|e| e.module.clone()).collect();
    let mut nodes = Nodes::default();
    of.drive.nodes.iter().for_each(|(hash, node)| nodes.insert(*hash, CasNode { bytes: node.bytes.clone(), links: node.links.clone() }));
    let nodes = Rc::new(nodes);
    let pages = |hash: &[u8; 32]| {
        let name: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        Stored::pages(&nodes, &format!("cas:sha256-{name}"), None).ok()
    };
    let is_file = |hash: &[u8; 32]| pages(hash).is_some() || Stored::blob(&nodes, *hash).is_ok();
    // The first part of a file looks like a file of its own
    let parts: HashSet<[u8; 32]> = nodes.iter().filter(|(hash, n)| !n.links.is_empty() && is_file(hash)).flat_map(|(_, n)| n.links.clone()).collect();
    for (hash, _) in nodes.iter() {
        let blob = Stored::blob(&nodes, *hash).ok().filter(|_| !parts.contains(hash));
        for file in [blob, pages(hash)].into_iter().flatten() {
            // Whatever can't be read is no library either
            let file = Content::from(file);
            if file.start(32).is_ok_and(|start| is_library(&start)) && let Ok(whole) = file.whole() {
                all.push(whole);
            }
        }
    }
    all
}

/// The modules of a run in the order of their numbers, after its first program: which they are hangs on the modules alone. With each library stands whether its lines are for programs with exceptions.
///
/// Libraries come first, because there are fewer numbers for them, and those of a kind by their hash. A library's lines hang on how a program says that it threw, so it is there once for every kind of program that may
/// load it, without exceptions first, and not at all if no program loads any.
pub fn in_order<'a>(module: &'a [u8], others: &[&'a [u8]]) -> Vec<(&'a [u8], bool)> {
    let others = others.iter().copied().filter(|m| *m != module);
    let (libraries, programs): (Vec<&[u8]>, Vec<&[u8]>) = others.partition(|m| is_library(m));
    let kinds: BTreeSet<bool> = programs.iter().chain([&module]).filter_map(|m| loads(m)).collect();
    let mut all: Vec<(&[u8], bool)> = kinds.iter().flat_map(|kind| libraries.iter().map(|m| (*m, *kind))).collect();
    all.extend(programs.iter().map(|m| (*m, false)));
    all.sort_by_cached_key(|(m, kind)| (!is_library(m), blob_dag_hash(m), *kind));
    all.dedup();
    all
}

/// The system with these modules in places 1, 2 and so on, in any order, and some places empty. With each stands what [`in_order`] says of it. The system finds a module by its hash, so whichever place a program or a
/// library has, a run has the same name. It has none if it needs a module that isn't there.
pub fn in_places(places: &[Option<(&[u8], bool)>]) -> Result<Program, Error> {
    if places.len() > MOST_MODULES {
        return Err("too many programs".into());
    }
    let mut facts = Facts::of(places.len());
    let mut others = vec![];
    for one in places {
        let place = Place::Beside(facts.said + 1);
        match one {
            None => facts.said += 1,
            Some((module, exceptions)) => others.extend(facts.say(module, Some(place), *exceptions)?),
        }
    }
    Ok(Program { first: system(), others, facts: facts.cells, ..Default::default() })
}
pub(crate) fn system() -> Unit {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    ONCE.get_or_init(|| unit(SYSTEM, Role::System).expect("a module of our own")).clone()
}

/// A program that all may know, with the system: its runs may use whatever the reference has for them. `others`: the modules that the run may start, or load as libraries.
pub fn process(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    let all = in_order(module, others);
    if all.len() >= MOST_MODULES {
        return Err("too many programs".into());
    }
    let mut facts = Facts::of(all.len() + 1);
    let guest = facts.say(module, Some(Place::Beside(1)), false)?;
    let mut units: Vec<Unit> = vec![];
    for (n, (one, exceptions)) in all.into_iter().enumerate() {
        // Its number is its place, whether or not it has lines
        let at = guest.as_ref().map(|_| Place::Beside(n as u64 + 2));
        units.extend(facts.say(one, at, exceptions)?);
    }
    Ok(Program {
        first: system(),
        guest,
        others: units,
        hidden: false,
        facts: facts.cells,
        ..Default::default()
    })
}
fn slices_unit() -> Unit {
    static ONCE: OnceLock<Unit> = OnceLock::new();
    ONCE.get_or_init(|| unit(SLICES, Role::System).expect("a module of our own")).clone()
}

/// The slices system with these modules in places 1, 2 and so on, with `main_at` lowered for slicing.
pub fn in_places_slices(places: &[Option<(&[u8], bool)>], main_at: Option<usize>) -> Result<Program, Error> {
    if places.len() > MOST_MODULES {
        return Err("too many programs".into());
    }
    let mut facts = Facts::of(places.len());
    let mut others = vec![];
    for (idx, one) in places.iter().enumerate() {
        let place_num = facts.said + 1;
        match one {
            None => facts.said += 1,
            Some((module, exceptions)) => {
                if main_at == Some(idx) {
                    let runs = |m: &CompiledModule| {
                        lower::slices::unit_of_slices_at(m, &lower::stops::stops(module)?, place_num)
                    };
                    others.extend(facts.say(module, Some(Place::InSlices(&runs)), false)?);
                } else {
                    others.extend(facts.say(module, Some(Place::Beside(place_num)), *exceptions)?);
                }
            }
        }
    }
    Ok(Program { first: slices_unit(), others, facts: facts.cells, ..Default::default() })
}

/// The same for one slice of a job ([`crate::slices`]), single module.
pub(crate) fn of_slices(module: &[u8]) -> Result<Program, Error> {
    of_slices_with(module, &[])
}

/// The same for one slice of a job with libraries and/or other modules.
pub(crate) fn of_slices_with(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    let all = in_order(module, others);
    if all.len() >= MOST_MODULES {
        return Err("too many programs".into());
    }
    let runs = |m: &CompiledModule| lower::slices::unit_of_slices_at(m, &lower::stops::stops(module)?, 1);
    let mut facts = Facts::of(all.len() + 1);
    let guest = facts
        .say(module, Some(Place::InSlices(&runs)), false)?
        .ok_or("a program that doesn't begin has no slices")?;
    let mut units: Vec<Unit> = vec![];
    for (n, (one, exceptions)) in all.into_iter().enumerate() {
        let at = Place::Beside(n as u64 + 2);
        units.extend(facts.say(one, Some(at), exceptions)?);
    }
    Ok(Program {
        first: slices_unit(),
        guest: Some(guest),
        others: units,
        hidden: false,
        facts: facts.cells,
        ..Default::default()
    })
}

fn in_slices_at(module: &[u8], number: u64) -> Result<(Unit, Facts), Error> {
    // Only of a module that the rules take in: `stops` knows nothing of others
    let runs = |m: &CompiledModule| lower::slices::unit_of_slices_at(m, &lower::stops::stops(module)?, number);
    let mut facts = Facts::of(chronolog_wasi_proof_core::fit(number));
    facts.said = number - 1;
    let guest = facts.say(module, Some(Place::InSlices(&runs)), false)?;
    Ok((guest.ok_or("a program that doesn't begin has no slices")?, facts))
}

/// The root of a module, made from the module itself and nothing of what else a run knows. Whoever has it from a list ([`crate::listed`]) needs neither. `exceptions`: of a library, whether it's for programs with
/// exceptions, as [`in_order`] says.
pub fn rooted(beside: Beside, module: &[u8], exceptions: bool) -> Result<Rooted, Error> {
    match beside {
        Beside::Folded => folded::rooted(module, exceptions),
        Beside::FoldedSlice => folded::rooted_slice(module, exceptions),
        _ => Rooted::of(alone(beside, module, exceptions)?, RATE),
    }
}
/// The tables of a module by itself, as [`rooted`].
pub fn alone(beside: Beside, module: &[u8], exceptions: bool) -> Result<Parts, Error> {
    // Any place but the first will do. There only a module can be that has lines, and this has to be the root of others, too
    let n = if matches!(beside, Beside::System | Beside::Folded | Beside::FoldedSlice) { 2 } else { 1 };
    let (unit, facts) = match beside {
        Beside::Nothing => (Some(unit(module, Role::Guest)?), lower::facts(Some(&blob_dag_hash(module)))),
        Beside::System | Beside::Folded => {
            let mut facts = Facts::of(n);
            facts.said = n as u64 - 1;
            (facts.say(module, Some(Place::Beside(n as u64)), exceptions)?, facts.cells)
        }
        Beside::Slices => {
            if is_library(module) {
                let mut facts = Facts::of(2);
                facts.said = 1;
                (facts.say(module, Some(Place::Beside(2)), exceptions)?, facts.cells)
            } else {
                let (unit, facts) = in_slices_at(module, 1)?;
                (Some(unit), facts.cells)
            }
        }
        Beside::FoldedSlice => {
            if is_library(module) {
                let mut facts = Facts::of(n);
                facts.said = n as u64 - 1;
                (facts.say(module, Some(Place::Beside(n as u64)), exceptions)?, facts.cells)
            } else {
                let (unit, facts) = in_slices_at(module, n as u64)?;
                (Some(unit), facts.cells)
            }
        }
    };
    let place = if beside == Beside::Slices && is_library(module) { 2 } else { n as u64 };
    Ok(modules::one(unit.as_ref(), place, &facts, beside != Beside::Nothing))
}

/// The first cells of [`Space::Facts`]: how many modules there are, and then room of the same size for each.
struct Facts {
    cells: Vec<(u64, u64)>,
    said: u64,
}
impl Facts {
    fn of(modules: usize) -> Self {
        Self { cells: vec![(Space::Facts.first_cell(), modules as u64)], said: 0 }
    }
    /// Says what [`known`] does of the next one.
    fn say(&mut self, module: &[u8], runs: Option<Place>, exceptions: bool) -> Result<Option<Unit>, Error> {
        let mut words = Words::default();
        let unit = known(module, runs, exceptions, &mut words)?;
        if words.0.len() as u64 > FACTS_CELLS {
            return Err("a module with too many names".into());
        }
        self.said += 1;
        let first = Space::Facts.first_cell() + FACTS_CELLS * self.said;
        self.cells.extend((first..).zip(words.0).filter(|(_, v)| *v != 0));
        Ok(unit)
    }
}

/// Words, and texts by their length that fill whole words.
#[derive(Default)]
struct Words(Vec<u64>);
impl Words {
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
    fn text(&mut self, text: &str) {
        self.word(text.len() as u64);
        self.bytes(text.as_bytes());
    }
    /// How many there are, five words for each, in the order of the names, and then these: with their first letters on top, so that whole words compare as the names do.
    fn exports(&mut self, all: &[Link]) {
        self.word(all.len() as u64);
        let mut names: Vec<u64> = vec![];
        for link in all {
            self.0.extend([names.len() as u64, link.name.len() as u64, link.what.code(), link.value]);
            self.word(link.entry.map_or(0, |at| at as u64 + 1));
            names.extend(link.name.as_bytes().chunks(8).map(|c| {
                let mut word = [0; 8];
                word[..c.len()].copy_from_slice(c);
                u64::from_be_bytes(word)
            }));
        }
        self.word(names.len() as u64);
        self.0.extend(names);
    }
}

impl Words {
    /// `why`: what the runtime says if it refuses the library after it has found all names, or nothing.
    fn library(&mut self, side: &SideModule, links: &Links, why: &str) {
        self.word(LIBRARY | (links.exceptions as u64) << 2);
        self.text(why);
        self.exports(&links.exports);
        self.word(links.setup as u64);
        self.word(links.save_globals as u64);
        self.word(links.load_globals as u64);
        self.word(links.globals_bytes as u64);
        self.0.extend([side.dylink.mem_size, side.dylink.mem_align, side.dylink.table_size, side.dylink.table_align].map(u64::from));
        self.word(side.dylink.needed.len() as u64);
        side.dylink.needed.iter().for_each(|name| self.text(name));
        self.word(side.data.len() as u64);
        side.data.iter().for_each(|d| self.0.extend([d.offset as u64, d.bytes.len() as u64]));
        self.word(links.wanted.len() as u64);
        for want in &links.wanted {
            let from = ["env", "GOT.mem", "GOT.func"].iter().position(|m| *m == want.module);
            self.0.extend([from.expect("a library has no others") as u64, want.what.code()]);
            self.text(&want.name);
        }
    }
}
/// What stands before the names of a module that is a library, among other bits.
const LIBRARY: u64 = 1 << 8;

/// What [`known`] says of a module, and its lines if there is a place for them: beside the system in the place with this number.
pub(crate) fn described(module: &[u8], number: Option<u64>, exceptions: bool) -> Result<(Option<Unit>, Vec<u64>), Error> {
    let mut words = Words::default();
    let unit = known(module, number.map(Place::Beside), exceptions, &mut words)?;
    Ok((unit, words.0))
}

/// What makes the lines of a program that runs in slices.
type Lines<'a> = &'a dyn Fn(&CompiledModule) -> Result<Unit, String>;
/// Where a program's lines are, and who makes them if it isn't [`lower::beside`].
#[derive(Clone, Copy)]
enum Place<'a> {
    /// Beside the system, with this number.
    Beside(u64),
    InSlices(Lines<'a>),
}
/// Says what the system has to know of a module (`Facts::known` in `seal/system`). Its lines are there if there is a place for them.
fn known(module: &[u8], runs: Option<Place>, exceptions: bool, facts: &mut Words) -> Result<Option<Unit>, Error> {
    facts.bytes(&blob_dag_hash(module));
    if is_library(module) {
        // Nothing of it as a program, and that it is none
        facts.0.extend([1 << 9, 0, 0, 0, 0, 0, 0, 0]);
        return library(module, runs, exceptions, facts);
    }
    // As one that another program starts. The first of a run is the same but for its turns: if it can't start others, the rules have no place in it where it would make way, and nobody is there to make way for
    let compiled = match compile_module(module, ALL_MEMORY, true, TargetArch::PortableIr) {
        Ok(compiled) => compiled,
        Err(host::Stop::ModuleRejected) => {
            facts.0.extend([0; 8]);
            return library(module, runs, exceptions, facts);
        }
        Err(e) => return Err(format!("not a module by the rules: {e:?}").into()),
    };
    let whole_as_first = admission::asks(module, admission::is_dynamic_main(module), false).is_none();
    let header = &compiled.header;
    let begins = header.segments_fit && header.start_func.is_some();
    let unit = match runs.filter(|_| begins) {
        None => None,
        Some(Place::InSlices(lines)) => Some(lines(&compiled)?),
        Some(Place::Beside(number)) => match lower::beside(&compiled, number) {
            // One that has no proof may stand in the list. The system has nothing to begin it with then, so a run that does start it has none
            Err(_) if number > 1 => None,
            unit => Some(unit?),
        },
    };
    let flags = [
        true,
        header.segments_fit,
        header.start_func.is_some(),
        whole_as_first,
        header.whole,
        header.has_memory_export,
        header.has_memory,
        unit.is_some(),
        compiled.exports.iter().any(|e| e.function && e.name == THREAD_START),
    ];
    let flags = (0..).zip(flags).map(|(i, flag)| (flag as u64) << i);
    facts.word(flags.sum());
    let memory = compiled.memory.as_ref();
    let pages = memory.map_or([0; 2], |m| [m.initial_pages, m.max_pages]);
    facts.0.extend(pages.map(u64::from));
    // Without its number, which is its place: the first line, the first frame and where a thread begins
    let unit_or = |of: fn(&Unit) -> u64| unit.as_ref().map_or(0, of);
    facts.word(unit_or(|u| u.first_line() & LINE_MASK));
    facts.word(unit_or(|u| u.first_frame() & !(OWNER_MASK | MEMORY_MASK)));
    facts.word(unit_or(|u| u.thread.unwrap_or(0) as u64));
    // What libraries would share of it: nothing, or a table and how long it is
    facts.word(header.linker_table.map_or(0, |n| 1 + n as u64));
    facts.word(compiled.imports.len() as u64);
    for (i, kind) in compiled.imports.iter().zip(&compiled.func_type_indices) {
        facts.text(&i.module);
        facts.text(&i.name);
        facts.word(compiled.types[*kind as usize].params.len() as u64);
    }
    let mut about = Words::default();
    about.word(match unit.as_ref().and_then(|u| u.links.as_ref()) {
        Some(links) => 1 | (links.deep as u64) << 1 | (links.exceptions as u64) << 2,
        None => 0,
    });
    about.text(&dylink::parse_side_module(module).err().unwrap_or_default());
    if let Some(links) = unit.as_ref().and_then(|u| u.links.as_ref()) {
        about.exports(&links.exports);
    }
    facts.word(8 * about.0.len() as u64);
    facts.0.extend(about.0);
    Ok(unit)
}

/// Says what the linker has to know of a module that is no program (`Linkable` in `seal/system`).
fn library(module: &[u8], runs: Option<Place>, exceptions: bool, facts: &mut Words) -> Result<Option<Unit>, Error> {
    let number = runs.and_then(|place| match place {
        Place::Beside(number) => Some(number),
        Place::InSlices(_) => None,
    });
    let mut about = Words::default();
    // Whichever of the three it is, there may be one for each kind of program
    let form = (exceptions as u64) << 2;
    let mut unit = None;
    match compile_library(module, ALL_MEMORY, exceptions, TargetArch::PortableIr) {
        Err(NoLibrary::Refused(why)) => {
            about.word(form);
            about.text(&why);
        }
        // Runs that load it have no proof, and others do
        Err(NoLibrary::Unlike(_)) => about.word(LIBRARY << 1 | form),
        Err(NoLibrary::Unbuilt(side, why)) => about.library(&side, &lower::of_refused(&side, exceptions), &why),
        Ok(lib) => match number.map(|number| lower::library(&lib, number)) {
            None | Some(Err(_)) => about.word(LIBRARY << 1 | form),
            Some(Ok(of)) => {
                about.library(&lib.side, of.links.as_ref().expect("a library is there to be linked"), "");
                unit = Some(of);
            }
        },
    }
    facts.word(8 * about.0.len() as u64);
    facts.0.extend(about.0);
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
        ..Default::default()
    }
}

/// What the pinned lines of a program are known by: their hash, and the rate.
type Key = ([u8; 32], usize);

/// The roots of modules, by the hash of what is pinned. Each takes a commitment to all of the module's lines, so it is made once.
static ROOTS: Mutex<Option<HashMap<Key, Root>>> = Mutex::new(None);
/// The commitments that a prover used last. They take some hundred bytes for each line.
static PINNED: Mutex<Vec<(Key, Arc<Pinned<Packed>>)>> = Mutex::new(vec![]);
/// The systems that were used last, by all that `system_at` goes by. To make one takes as long as a small proof does.
static SYSTEMS: Mutex<Vec<(Of, Arc<System>)>> = Mutex::new(vec![]);
type Of = (Checked, Sizes, [usize; 2], bool);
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

/// The rate of every proof that somebody sends, as a power of a half.
pub(crate) const RATE: usize = 1;
/// Begins the reason if a proof is refused for nothing but its size: a folded one may still be made.
pub const TOO_LARGE: &str = "too large";

/// The modules of a program as whoever proves its runs has them: their tables, and what these are known by.
struct Known {
    checked: Checked,
    modules: Vec<(Module, [u8; 32])>,
    log_inverse_rate: usize,
}
impl Known {
    fn of(program: &Program, log_inverse_rate: usize) -> Result<Self, Error> {
        Self::by(Modules::of(program)?, log_inverse_rate)
    }
    /// Of a run that names what it used of its programs' files (`opened`): no module has tables.
    fn without_tables(program: &Program, log_inverse_rate: usize) -> Self {
        let outline = Outline { modules: vec![], ..Outline::of(program) };
        Self { checked: Checked { outline, roots: vec![] }, modules: vec![], log_inverse_rate }
    }
    fn by((outline, Modules(modules)): (Outline, Modules), log_inverse_rate: usize) -> Result<Self, Error> {
        let hash = |m: &Module| {
            let mut hash = blake3::Hasher::new();
            // The same rows have another root in larger tables
            m.log_rows.iter().for_each(|log| {
                hash.update(&(*log as u64).to_le_bytes());
            });
            for pins in &m.pins {
                hash.update(&(pins.len() as u64).to_le_bytes());
                pins.iter().for_each(|w| {
                    hash.update(&w.to_le_bytes());
                });
            }
            hash.finalize().into()
        };
        let modules: Vec<(Module, [u8; 32])> = modules.into_iter().map(|m| (hash(&m), m)).map(|(h, m)| (m, h)).collect();
        let roots = modules.iter().map(|(m, hash)| root(m, *hash, log_inverse_rate)).collect();
        Ok(Self { checked: Checked { outline, roots }, modules, log_inverse_rate })
    }
    /// The tables of all modules in a shard.
    fn columns(&self, run: &Run, shard: usize) -> Vec<Columns> {
        self.tables(&if shard == 0 { run.lines_read() } else { vec![] }, shard == 0)
    }
    /// `read`: the lines that they say somebody reads. `gives`: whether they give the cells.
    fn tables(&self, read: &[u64], gives: bool) -> Vec<Columns> {
        let each = (0..).zip(&self.modules).flat_map(|(n, (m, _))| {
            let own = read.iter().filter(|line| *line >> LINE_BITS == n);
            let own = own.map(|line| (line & ((1 << LINE_BITS) - 1)) as usize);
            m.columns(n, own, gives)
        });
        each.collect()
    }
}
/// How much the tables beside those of the modules have to take, as a power of two of words.
fn least(outline: &Outline) -> usize {
    outline.modules.iter().map(|rows| known::log_words(*rows)).max().unwrap_or(0)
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
pub(crate) fn setup(checked: &Checked, sizes: &Sizes, shards: usize, log_inverse_rate: usize, hiding: bool) -> Result<Arc<System>, Error> {
    let of = (checked.clone(), sizes.clone(), [shards, log_inverse_rate], hiding);
    kept(&SYSTEMS, of, || {
        let system = system_at(&checked.outline, sizes, shards, log_inverse_rate, hiding)?;
        Ok(system.with_roots(checked.roots.clone()))
    })
}

fn prove_shards(system: &System, known: &Known, boundary: &Boundary, run: &Run, shards: &machine::Shards, rng: impl CryptoRng) -> Vec<Vec<u8>> {
    let columns = |shard| {
        let mut all = shards.columns(shard);
        all.extend(known.columns(run, shard));
        all
    };
    let pinned: Vec<_> = known.modules.iter().map(|(m, hash)| pinned(m, *hash, known.log_inverse_rate)).collect();
    let pinned: Vec<&Pinned<Packed>> = pinned.iter().map(|p| &**p).collect();
    system.prove_pinned(&pinned, &[], boundary, columns, rng)
}

/// Proofs of one class at one rate that a fold hides, so that they don't hide themselves.
pub(crate) struct Class {
    known: Known,
    class: usize,
    pub(crate) shards: usize,
    pub(crate) system: Arc<System>,
}
impl Class {
    pub(crate) fn new(program: Program, class: usize, shards: usize, log_inverse_rate: usize) -> Result<Self, Error> {
        let known = Known::of(&program, log_inverse_rate)?;
        let system = setup(&known.checked, &Sizes::Class(class), shards, log_inverse_rate, false)?;
        Ok(Self {
            known,
            class,
            shards,
            system,
        })
    }
    pub(crate) fn outline(&self) -> &Outline {
        &self.known.checked.outline
    }

    /// `program`: the one that this is a run of. Unlike the one that a verifier has it knows its own lines.
    pub(crate) fn prove(&self, program: &Program, run: &Run, mut rng: impl CryptoRng) -> Vec<Vec<u8>> {
        let sizes = of_class(self.outline().kind(), self.class, self.shards);
        let shards = run.split_into(program, self.shards, sizes, &mut rng);
        prove_shards(&self.system, &self.known, &self.outline().boundary(&run.shown), run, &shards, rng)
    }
}

/// The same of runs with the system whose modules have a proof of their own ([`Pair`]): the shards are the same for all of them, whichever modules they know.
pub(crate) struct Apart {
    class: usize,
    pub(crate) shards: usize,
    /// The tables of the modules from place 1 on.
    pub(crate) modules: &'static [[usize; 2]],
    log_inverse_rate: usize,
    pub(crate) outline: Outline,
    /// Without roots, since these are others in each run.
    pub(crate) pair: Pair,
    /// Of the system, which is in place 0 of every run.
    pub(crate) own: Root,
}
/// The proofs of a run, and the pair that they are by: with the roots of the run's modules.
pub(crate) struct Proved {
    pub(crate) pair: Pair,
    pub(crate) roots: Vec<Root>,
    pub(crate) proofs: Vec<Vec<u8>>,
}
impl Apart {
    pub(crate) fn new(class: usize, shards: usize, modules: &'static [[usize; 2]], log_inverse_rate: usize) -> Result<Self, Error> {
        Self::new_beside(Beside::Folded, class, shards, modules, log_inverse_rate)
    }

    pub(crate) fn new_beside(beside: Beside, class: usize, shards: usize, modules: &'static [[usize; 2]], log_inverse_rate: usize) -> Result<Self, Error> {
        let empty_prog = match beside {
            Beside::FoldedSlice => in_places_slices(&vec![None; modules.len()], None)?,
            _ => in_places(&vec![None; modules.len()])?,
        };
        let (outline, Modules(all)) = Modules::within(&empty_prog, modules)?;
        let sizes = of_class(outline.kind(), class, shards);
        if steps(&sizes, &[], shards) >= MOST_STEPS - START / TICK {
            return Err("more steps than the time has room for".into());
        }
        let each = tables_of(&outline);
        let arrays = (0..each.len()).flat_map(|n| [n; 2]).collect();
        let pair = Pair::new(with_rows(&sizes, &[]), shards, (each.into_iter().flatten().collect(), arrays), log_inverse_rate)?;
        // Without a run nothing is in any place. A run brings the roots of its own modules, and so does the check of its proof
        let own = all[0].root(log_inverse_rate);
        let pair = pair.with_roots([own].into_iter().chain(modules.iter().map(|rows| empty_root(*rows).root)).collect());
        Ok(Self { class, shards, modules, log_inverse_rate, outline, pair, own })
    }

    /// The roots of these modules in the places of these tables.
    #[cfg(test)]
    pub(crate) fn roots(&self, program: &Program) -> Result<Vec<Root>, Error> {
        Ok(Known::by(Modules::within(program, self.modules)?, self.log_inverse_rate)?.checked.roots)
    }

    /// `program`: with its modules in the places of these tables.
    pub(crate) fn prove(&self, program: &Program, run: &Run, rng: impl CryptoRng) -> Result<Proved, Error> {
        self.prove_reading(program, run, &run.lines_read(), rng)
    }
    /// `read`: the lines that the modules' proof says the run reads. With any but those that it does there is no proof of it all.
    pub(crate) fn prove_reading(&self, program: &Program, run: &Run, read: &[u64], mut rng: impl CryptoRng) -> Result<Proved, Error> {
        let known = Known::by(Modules::within(program, self.modules)?, self.log_inverse_rate)?;
        if known.checked.outline != self.outline {
            return Err("a program of another kind".into());
        }
        let sizes = of_class(self.outline.kind(), self.class, self.shards);
        let shards = run.split_into(program, self.shards, sizes, &mut rng);
        let roots = known.checked.roots.clone();
        let pair = self.pair.clone().with_roots(roots.clone());
        let pinned: Vec<_> = known.modules.iter().map(|(m, hash)| pinned(m, *hash, self.log_inverse_rate)).collect();
        let pinned: Vec<&Pinned<Packed>> = pinned.iter().map(|p| &**p).collect();
        let proofs = pair.prove(&pinned, &self.outline.boundary(&run.shown), |shard| shards.columns(shard), || known.tables(read, true), rng);
        Ok(Proved { pair, roots, proofs })
    }
}

fn system_at(
    outline: &Outline,
    given: &Sizes,
    shards: usize,
    log_inverse_rate: usize,
    hiding: bool,
) -> Result<System, Error> {
    let (sizes, seconds) = match given {
        Sizes::Class(class) if CLASSES.contains(class) => (of_class(outline.kind(), *class, shards), &[][..]),
        Sizes::Class(_) => return Err("a class that there isn't".into()),
        Sizes::Each(sizes, seconds) => (sizes.clone(), &seconds[..]),
    };
    if sizes.len() != chips().len()
        || sizes.iter().flatten().any(|n| !(3..=30).contains(n))
        || !(1..=1 << 16).contains(&shards)
        // Nobody says anything about a program that is known but the verifier
        || sizes[HIDDEN].iter().any(|n| n.is_some() && outline.whose != Whose::Hidden)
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
    let mut chips = with_rows(&sizes, seconds);
    let mut arrays = vec![0; chips.len()];
    for (n, tables) in tables_of(outline).into_iter().enumerate() {
        arrays.extend([n; 2]);
        chips.extend(tables);
    }
    if chips.iter().any(|(_, n)| *n > 30) || !has_places(&chips) {
        return Err("tables too large to be checked".into());
    }
    let room = match given {
        Sizes::Class(class) => *class,
        Sizes::Each(..) => log_committed(&chips, log_inverse_rate),
    };
    if least(outline) > room {
        return Err("tables too small for so many lines of the program".into());
    }
    let sound = Soundness::before(&chips, shards, log_inverse_rate);
    // One shard alone draws its numbers itself
    let sound = if shards == 1 { sound } else { sound.with_work() };
    sound.holds()?;
    let system = System::of_arrays(chips, arrays, log_inverse_rate, hiding, shards, sound.work);
    let products = system.products();
    if products > MOST_PRODUCTS {
        return Err(format!("{TOO_LARGE}: {products} products check it, and a device takes {MOST_PRODUCTS}").into());
    }
    Ok(system)
}

/// The two tables of each module.
fn tables_of(outline: &Outline) -> Vec<[(Chip, usize); 2]> {
    (0..).zip(&outline.modules).map(|(n, rows)| known::chips(*rows, n)).collect()
}

/// The commitment to a module's tables, the same beside tables of any size and in every place.
fn pinned(module: &Module, hash: [u8; 32], log_inverse_rate: usize) -> Arc<Pinned<Packed>> {
    let key = (hash, log_inverse_rate);
    let one = kept(&PINNED, key, || Ok(time("known module", || module.pin(log_inverse_rate)))).expect("it can't fail");
    ROOTS.lock().unwrap().get_or_insert_default().insert(key, one.root);
    one
}

/// The root of it. It is made once for each module and rate.
fn root(module: &Module, hash: [u8; 32], log_inverse_rate: usize) -> Root {
    let known = ROOTS.lock().unwrap().get_or_insert_default().get(&(hash, log_inverse_rate)).copied();
    known.unwrap_or_else(|| pinned(module, hash, log_inverse_rate).root)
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
    let known = match run.shown.listed {
        Some(_) => Known::without_tables(program, RATE),
        None => Known::of(program, RATE)?,
    };
    let outline = &known.checked.outline;
    let (kind, least) = (outline.kind(), least(outline));
    let (sizes, shards, system) = 'made: {
        if !open {
            let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
            let (class, n) = class_for(kind, &rows, least, most_words)?;
            let shards = run.split_into(program, n, of_class(kind, class, n), &mut rng);
            let sizes = Sizes::Class(class);
            let system = setup(&known.checked, &sizes, n, RATE, true)?;
            break 'made (sizes, shards, system);
        }
        let tables = tables_of(outline).into_iter().flatten().collect::<Vec<_>>();
        let committed = |shards: &machine::Shards| {
            let tables = with_rows(&shards.sizes, &shards.seconds).into_iter().chain(tables.clone());
            log_committed(&tables.collect::<Vec<_>>(), RATE)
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
        let system = setup(&known.checked, &sizes, shards.count(), RATE, true)?;
        (sizes, shards, system)
    };
    let boundary = match &run.shown.listed {
        Some(listed) => modules::listed(program, listed, &run.shown),
        None => outline.boundary(&run.shown),
    };
    let proofs = prove_shards(&system, &known, &boundary, run, &shards, rng);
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
    let known = Known::of(program, log_inverse_rate)?;
    let outline = &known.checked.outline;
    let (kind, least) = (outline.kind(), least(outline));
    let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
    let (class, n) = class_for(kind, &rows, least, most_words)?;
    let shards = run.split_into(program, n, of_class(kind, class, n), &mut rng);
    let system = setup(&known.checked, &Sizes::Class(class), n, log_inverse_rate, false)?;
    let boundary = outline.boundary(&run.shown);
    let proofs = prove_shards(&system, &known, &boundary, run, &shards, rng);
    Ok((system, boundary, proofs))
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

fn holds(checked: &Checked, shows: &[u8], shards: &Shards) -> Result<(), Error> {
    let outline = &checked.outline;
    // They would tell what a hidden program does, so nobody should get used to them
    if matches!(shards.sizes, Sizes::Each(..)) && !outline.kind().is_known() {
        return Err("a proof with a secret and tables of just its size".into());
    }
    let system = setup(checked, &shards.sizes, shards.count(), RATE, true)?;
    system.verify(&[], &outline.boundary(&lower::shown(shows)), &shards.proofs)
}

/// What a check has of a program that somebody has in full.
pub fn checked(program: &Program) -> Result<Checked, Error> {
    Ok(Known::of(program, RATE)?.checked)
}
/// The same by the roots of its modules, in the order of their places. Of ours it takes the constants.
pub fn checked_by(beside: Beside, modules: &[Rooted]) -> Checked {
    let (first, whose) = match beside {
        Beside::Nothing => (own_root("seal"), Whose::Program),
        Beside::System | Beside::Folded => (own_root("system"), Whose::System(modules.len() as u64)),
        Beside::Slices | Beside::FoldedSlice => (own_root("slices"), Whose::System(modules.len() as u64)),
    };
    first.with(whose, modules)
}

/// One of our own modules, which are the same for all programs, as every check has it: the line and the frame where it begins, and its root.
struct OwnRoot {
    begins: [u64; 2],
    module: Rooted,
}
impl OwnRoot {
    fn with(self, whose: Whose, modules: &[Rooted]) -> Checked {
        let begins = match whose {
            Whose::Program | Whose::Hidden => [machine::GUEST_LINES, machine::ALONE | machine::GUEST_STACK.0],
            _ => self.begins,
        };
        let all = || [&self.module].into_iter().chain(modules);
        Checked {
            outline: Outline { whose, begins, modules: all().map(|m| m.log_rows).collect() },
            roots: all().map(|m| m.root).collect(),
        }
    }
}
/// `cargo run --release --example own_roots` makes the list from the modules, and a test compares them.
fn own_root(name: &str) -> OwnRoot {
    let line = include_str!("../own.roots").lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    let read = |line: &str| {
        let mut words = line.split(' ');
        let mut number = || words.next()?.parse::<u64>().ok();
        let [line, frame] = [number()?, number()?];
        let [lines, cells] = [number()?, number()?].map(|n| usize::try_from(n).ok());
        let root = words.next().filter(|root| root.len() == 64)?;
        let byte = |i: usize| u8::from_str_radix(root.get(2 * i..2 * i + 2)?, 16).ok();
        let root: Option<Vec<u8>> = (0..32).map(byte).collect();
        let module = Rooted { log_rows: [lines?, cells?], root: root?.try_into().ok()? };
        Some(OwnRoot { begins: [line, frame], module })
    };
    line.and_then(read).unwrap_or_else(|| panic!("no root of {name}: run the example own_roots"))
}
/// The list of [`own_root`], made from the modules.
pub fn own_roots() -> Result<String, Error> {
    let all = [("seal", SEAL, Role::Closing), ("translate", TRANSLATE, Role::Closing), ("system", SYSTEM, Role::System), ("slices", SLICES, Role::System)];
    let one = |(name, module, role)| {
        let program = Program { first: unit(module, role)?, ..Default::default() };
        let Checked { outline, roots } = checked(&program)?;
        let ([line, frame], [lines, cells]) = (outline.begins, outline.modules[0]);
        let root: String = roots[0].iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("{name} {line} {frame} {lines} {cells} {root}\n"))
    };
    let empty = folded::TABLES.into_iter().map(|log_rows| {
        let nothing = Parts { lines: vec![], cells: vec![], spans: vec![] };
        let root: String = Rooted::within(nothing, log_rows, folded::INNER)?.root.iter().map(|b| format!("{b:02x}")).collect();
        let [lines, cells] = log_rows;
        Ok(format!("empty-{lines}-{cells} 0 0 {lines} {cells} {root}\n"))
    });
    all.into_iter().map(one).chain(empty).collect()
}
/// The root of a place of a folded run that has no module, in tables of this size.
pub(crate) fn empty_root([lines, cells]: [usize; 2]) -> Rooted {
    own_root(&format!("empty-{lines}-{cells}")).module
}

/// Whether this program has a run with this name.
pub fn verify(program: &Program, proof: &Proof) -> Result<(), Error> {
    verify_by(&checked(program)?, proof)
}
/// The same for whoever only has the roots of its modules.
pub fn verify_by(checked: &Checked, proof: &Proof) -> Result<(), Error> {
    if !checked.outline.kind().is_known() || proof.program.is_some() {
        return Err("a proof about a hidden program".into());
    }
    holds(checked, &proof.run, &proof.shards)
}

/// Verifies an unfolded slice proof, whose closing module shows [`crate::slices::SHOWS`] bytes.
pub fn verify_slice_by(checked: &Checked, shows: &[u8; crate::slices::SHOWS], shards: &Shards) -> Result<(), Error> {
    if !checked.outline.kind().is_known() {
        return Err("a proof about a hidden program".into());
    }
    holds(checked, shows, shards)
}

/// Whether the program of this translation has a run with this name. The translation holds for every run, so its check is one of its own ([`verify_translation`]), done once.
pub fn verify_hidden(known_by: &Commitment, proof: &Proof) -> Result<(), Error> {
    if proof.program.as_ref() != Some(known_by) {
        return Err("a proof about another program".into());
    }
    holds(&own_root("seal").with(Whose::Hidden, &[]), &[proof.run, *known_by].concat(), &proof.shards)
}

/// The boundary of a hidden program's run, as a fold has it: the outer statement is the name, then the commitment.
pub fn named(name: &Digest, known_by: &Commitment) -> [Tuples<Num>; 2] {
    showing(&Outline::of(&hidden()), &[*name, *known_by].concat())
}

/// The boundary of a program's run, as a fold has it: all is the same for every run, but the words of what it shows, which are the outer statement's.
pub fn showing(outline: &Outline, shows: &[u8]) -> [Tuples<Num>; 2] {
    let of = |said: &[u8]| outline.boundary(&lower::shown(said)).numbers(|n| n);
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
    holds(&own_root("translate").with(Whose::Closing, &[]), &of.program, &of.shards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sizes::Kind;

    /// The table of a program's lines has one word for 42 of them, and the classes leave room for that.
    #[test]
    fn known_lines_fit_into_every_class() {
        let module = wat::parse_str("(module (func (export \"_start\")))").unwrap();
        for program in [hidden(), translation(), process(&module, &[]).unwrap()] {
            let outline = Outline::of(&program);
            for class in CLASSES {
                let of = Sizes::Class(class);
                let system = system_at(&outline, &of, 1, 1, false);
                if class < least(&outline) {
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
        // The tables of a module want room of their own
        let outline = Outline { modules: vec![], ..Outline::of(&translation()) };
        let of = |large: &[usize]| {
            let mut each = vec![Some(3); chips().len()];
            each[HIDDEN].fill(None);
            large.iter().for_each(|k| each[*k] = Some(30));
            system_at(&outline, &Sizes::Each(each, vec![]), 1, 1, false).err().map(|e| e.to_string())
        };
        assert_eq!(of(&[]), None);
        for k in (0..chips().len()).filter(|k| !HIDDEN.contains(k)) {
            let why = of(&[k]).unwrap();
            assert!(["tables too large to be checked", "more steps than the time has room for"].contains(&&why[..]), "{k}: {why}");
        }
    }

    /// A long run's proof has work, also if it hides, and its shards are counted without it.
    #[test]
    fn many_shards_of_a_run_have_work() {
        let outline = Outline::of(&process(&wat::parse_str("(module (func (export \"_start\")))").unwrap(), &[]).unwrap());
        for hiding in [false, true] {
            let work = |shards| system_at(&outline, &Sizes::Class(24), shards, RATE, hiding).map(|s| s.soundness.work);
            assert_eq!(work(1).unwrap(), 0);
            let some = (1..=1 << 10).find(|n| work(*n).is_ok_and(|bits| bits > 0)).expect("a run with work");
            println!("{some} shards");
            // So many bits are all that there are
            assert!(work(1 << 16).is_err());
        }
        let of = |last: usize| Shards { sizes: Sizes::Class(24), proofs: vec![vec![0; 100], vec![0; 100], vec![0; last]] }.count();
        assert_eq!([of(100), of(WORK_BYTES)], [3, 2]);
    }

    /// A device checks a run that knows dozens of modules, too, and one that no device could check is refused by the prover and by the checker.
    #[test]
    fn a_module_more_costs_a_check_little() {
        let program = process(&wat::parse_str("(module (func (export \"_start\")))").unwrap(), &[]).unwrap();
        let mut outline = Outline::of(&program);
        let mut with = |modules: usize| {
            outline.modules.truncate(1);
            outline.modules.resize(1 + modules, [10, 6]);
            outline.whose = Whose::System(modules as u64);
            system_at(&outline, &Sizes::Class(24), 1, RATE, true).map(|s| s.products())
        };
        let [one, many] = [1, 33].map(|n| with(n).unwrap());
        assert!((many - one) / 32 < 1000, "{one} products with one module, {many} with 33");
        let why = with(100).err().unwrap().to_string();
        assert!(why.starts_with(TOO_LARGE), "{why}");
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
            system_at(&Outline::of(&translation()), &sizes(log), shards, 1, true)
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
