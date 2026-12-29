//! `dlopen` and the calls that go with it, as in the reference (`proofs/system/core/src/dylink.rs`): the same charges and answers in the same order.
//!
//! A library is a module of the run, and the verifier says of each file whether it is one and what it has and wants. What the reference's engine does when it makes an instance of it, the library's own lines do
//! here (`setup`), with the values that this module finds. The program calls them, like its `aligned_alloc` and the constructors: it is told so where it waits for the answer.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use chronolog_wasi_proof_core::dylink::{
    normal_path, APPLY_GLOBAL_RELOCS, ERROR_BUFFER_BYTES, MAIN_HANDLE, MAX_DYNAMIC_TABLE_SLOTS, MAX_LOADED_MODULES, MAX_MODULE_SIZE, MAX_NAME_BYTES, NO_COUNT, RTLD_GLOBAL, RTLD_KNOWN, RTLD_LOCAL, RTLD_NOLOAD,
};
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::meter::{DL_FUNCTIONS, HOST_CALLED_DEPTH};
use chronolog_wasi_proof_core::{fit, End};
use chronolog_wasm_lower::program::{Border, Ended, Space, ENTRY_MODULE, FRAME, GUEST_STACK, MODULES, PLACE};
use runtime::{give, must, no, number, refuse, see, share, shared};

use super::{CoreHost, Digest, Facts, LiveInstance, Why, SEEN, WINDOW};

/// Whether a file is a library, and why not.
pub enum File {
    Library(Library),
    Refused(String),
}
pub struct Library {
    /// Of the module among those of the run, and the line that sets it up.
    number: u64,
    setup: u64,
    #[cfg(feature = "slices")]
    save_globals: u64,
    #[cfg(feature = "slices")]
    load_globals: u64,
    #[cfg(feature = "slices")]
    globals_bytes: u32,
    /// Why the runtime refuses it after it has found all that it wants, or nothing.
    refused: String,
    exports: Exports,
    memory: [u32; 2],
    table: [u32; 2],
    needed: Vec<String>,
    data: Vec<[u32; 2]>,
    wanted: Vec<Want>,
}
struct Want {
    from: u64,
    what: u64,
    name: String,
}
const ENV: u64 = 0;
const GOT_MEMORY: u64 = 1;
/// What a name stands for (`What::code`): these, or a function with a type's code.
const CONSTANT: u64 = 1;
const VARIABLE: u64 = 2;
const FOREIGN: u64 = 4;

/// The names of a module, in order: five words for each, and then the names.
#[derive(Clone, Copy)]
struct Exports {
    at: u32,
    n: u32,
}
#[derive(Clone, Copy)]
struct Found {
    what: u64,
    value: u64,
    entry: Option<u32>,
}
impl Found {
    fn is_function(self) -> bool {
        self.what >= FOREIGN
    }
    /// Nothing is said of the type of some functions, only that others in the same module have the same or not.
    fn code(self) -> u64 {
        must(self.what > FOREIGN && self.what >> 62 != 1);
        self.what
    }
}
impl Exports {
    fn word(self, i: u32) -> u64 {
        number(Space::Facts, self.at + 8 * i)
    }
    fn read(facts: &mut Facts) -> Self {
        let n = facts.word() as u32;
        let at = facts.0;
        facts.0 += 40 * n;
        let words = facts.word() as u32;
        facts.0 += 8 * words;
        Self { at, n }
    }
    fn find(self, name: &str) -> Option<Found> {
        let words: Vec<u64> = name.as_bytes().chunks(8).map(|c| {
            let mut word = [0; 8];
            word[..c.len()].copy_from_slice(c);
            u64::from_be_bytes(word)
        }).collect();
        let (mut low, mut high) = (0, self.n);
        while low < high {
            let middle = (low + high) / 2;
            let of = 5 * middle;
            let (at, len) = (5 * self.n + 1 + self.word(of) as u32, fit(self.word(of + 1)));
            let theirs = (0..len.div_ceil(8) as u32).map(|i| self.word(at + i));
            // Names that differ only by zeros at their end differ in length
            match words.iter().copied().cmp(theirs).then(name.len().cmp(&len)) {
                core::cmp::Ordering::Less => high = middle,
                core::cmp::Ordering::Greater => low = middle + 1,
                core::cmp::Ordering::Equal => {
                    let [what, value, entry] = [2, 3, 4].map(|i| self.word(of + i));
                    return Some(Found { what, value, entry: (entry != 0).then(|| entry as u32 - 1) });
                }
            }
        }
        None
    }
}

/// What the verifier says of a module for the linker.
#[derive(Clone, Copy, Default)]
pub struct Linkable {
    pub at: u32,
    pub number: u32,
}
impl Linkable {
    fn read(self) -> (u64, Facts) {
        let mut facts = Facts(self.at);
        (facts.word(), facts)
    }
    /// Whether a library's lines are for programs with exceptions.
    pub fn form(self) -> bool {
        self.read().0 >> 2 & 1 != 0
    }
    pub fn file(self) -> File {
        let (flags, mut facts) = self.read();
        match flags >> 8 {
            0 => File::Refused(facts.text()),
            1 => {
                // Its lines have nine bits for its number, and further on it would share its globals with another one
                if self.number as u64 >= MODULES {
                    refuse(&format!("a library in too high a place: a run can load those in places 2 to {}", MODULES - 1));
                }
                let refused = facts.text();
                let exports = Exports::read(&mut facts);
                let [setup, save_globals, load_globals, globals_bytes, mem_size, mem_align, table_size, table_align] = core::array::from_fn(|_| facts.word());
                let needed = (0..facts.word()).map(|_| facts.text()).collect();
                let data = (0..facts.word()).map(|_| [facts.word() as u32, facts.word() as u32]).collect();
                let wanted = (0..facts.word()).map(|_| Want { from: facts.word(), what: facts.word(), name: facts.text() }).collect();
                let (memory, table) = ([mem_size as u32, mem_align as u32], [table_size as u32, table_align as u32]);
                let _ = (save_globals, load_globals, globals_bytes);
                File::Library(Library {
                    number: self.number as u64,
                    setup,
                    #[cfg(feature = "slices")]
                    save_globals,
                    #[cfg(feature = "slices")]
                    load_globals,
                    #[cfg(feature = "slices")]
                    globals_bytes: globals_bytes as u32,
                    refused,
                    exports,
                    memory,
                    table,
                    needed,
                    data,
                    wanted,
                })
            }
            // The runtime may have it, and nothing here says how
            _ => no(),
        }
    }
    /// The names of a program that can load libraries, and whether it has the global for exceptions.
    fn main(self) -> (Exports, bool) {
        let (flags, mut facts) = self.read();
        // Its table may have calls of the system, and what is said of depths holds for functions only
        must(flags >> 8 == 0 && flags & 3 == 3);
        facts.text();
        (Exports::read(&mut facts), flags >> 2 & 1 != 0)
    }
}

struct Linked {
    path: String,
    #[cfg(feature = "slices")]
    hash: Digest,
    global: bool,
    refs: u32,
    base: u32,
    #[cfg(feature = "slices")]
    table_base: u32,
    needed: Vec<usize>,
    #[cfg(feature = "slices")]
    bindings: Vec<(String, i64)>,
    of: Rc<Library>,
}
/// What the linker of a program has done.
pub struct Linker {
    main: Exports,
    exceptions: bool,
    /// The number of the program's own module.
    number: u64,
    modules: Vec<Linked>,
    /// Entries of the table that were asked for, by the module and the name.
    entries: BTreeMap<(Option<usize>, String), u32>,
    /// How many entries the program has itself, how many the table has, and how many are said to be there, which may be more if a library's have to begin at a multiple of something.
    own: u32,
    len: u32,
    buffer: u32,
    error: Option<String>,
    /// Whether the system has called what runs: a library's constructor, say. Nobody else runs before that is through, so it starts no threads.
    pub inside: bool,
}

enum Fail {
    /// `dlerror` says this.
    Link(String),
    End(End),
}
impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::End(End::Stopped(stop))
    }
}
impl From<End> for Fail {
    fn from(end: End) -> Self {
        Fail::End(end)
    }
}
type Result<T> = core::result::Result<T, Fail>;
fn link<T>(why: String) -> Result<T> {
    Err(Fail::Link(why))
}

struct Planned {
    path: String,
    #[cfg(feature = "slices")]
    hash: Digest,
    of: Rc<Library>,
    needed: Vec<usize>,
}

impl LiveInstance {
    /// Answers one of the linker's calls.
    pub fn link(&mut self, host: &mut CoreHost<'_>, which: usize, args: &[u64]) -> core::result::Result<u32, End> {
        *host.linker.1 = true;
        if self.linker.is_none() {
            let Some(own) = self.module.header.linker_table else { no() };
            let (main, exceptions) = self.module.linkable.main();
            let number = self.thread.at.unwrap_or_else(|| no())[0] >> 24;
            self.linker = Some(alloc::boxed::Box::new(Linker {
                main, exceptions, number, own, len: own,
                modules: Vec::new(), entries: BTreeMap::new(), buffer: 0, error: None, inside: false,
            }));
        }
        // It goes on where it called this from, to call something else first or to take the answer (`Out::linker`)
        let back = number(Space::Border, 8 * Border::Back as u32);
        if let Some([_, frame]) = &mut self.thread.at {
            *frame -= FRAME;
        }
        let field = DL_FUNCTIONS[which].0;
        let arg = |i: usize| args.get(i).map_or(0, |v| *v as u32);
        let answer = match field {
            "dlopen" => self.dlopen(host, arg(0), arg(1)),
            "dlsym" => self.dlsym(host, arg(0), arg(1)),
            "dlclose" => self.dlclose(host, arg(0)),
            "dlerror" => self.dlerror(host),
            "dl_param_counts" => self.dl_param_counts(host, [arg(0), arg(1), arg(2)]),
            _ => no(),
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(Fail::End(end)) => return Err(end),
            Err(Fail::Link(why)) => {
                self.dl().error = Some(why);
                (field == "dlclose") as u32
            }
        };
        give(Border::Entry, &[0]);
        give(Border::Back, &[back]);
        Ok(answer)
    }
    fn dl(&mut self) -> &mut Linker {
        self.linker.as_mut().unwrap_or_else(|| no())
    }

    /// Has the program call this function, which nobody can interrupt. What it gives back.
    ///
    /// It begins in a frame from which on there are just as many as the runtime has room for there, so what goes deeper ends as [`Ended::TooDeep`]. The runtime has no proof of such a run, and ends it.
    fn guest(&mut self, host: &mut CoreHost<'_>, entry: u64, args: [u32; 2]) -> core::result::Result<u32, End> {
        const FIRST: u64 = GUEST_STACK.1 - (HOST_CALLED_DEPTH as u64 + 1) * FRAME;
        const PLACES: u64 = (1 << PLACE) - 1;
        let Some([line, frame]) = self.thread.at else { no() };
        // Those that are in use lie before it, and one that is called from in here has no other frames
        if frame & PLACES >= FIRST {
            refuse("dlopen where the calls nest deep");
        }
        self.thread.at = Some([line, frame & !PLACES | FIRST]);
        give(Border::Entry, &[entry, args[0] as u64, args[1] as u64]);
        let end = core::mem::replace(&mut self.turn_end, -1);
        let inside = core::mem::replace(&mut self.dl().inside, true);
        let answer = loop {
            let why = self.go();
            if self.fuel < 0 {
                return Err(End::Trap { depth: 0, grow_refused: false });
            }
            match why {
                Why::Done([answer, thrown]) => {
                    if thrown != 0 && self.dl().exceptions {
                        return Err(End::Stopped(Stop::Trapped));
                    }
                    break answer as u32;
                }
                // One that waits or starts a process there can't be gone on with, says the reference
                Why::Call(import, args) => must(self.call(host, import, args)?.is_none()),
                Why::Link(which, args) => self.thread.answer = self.link(host, which, &args)?,
                Why::Ended(Ended::TooDeep) => refuse("dlopen of a program that cannot stop"),
                Why::Asked => no(),
                other => return Err(self.ended(other)),
            }
        };
        let Some([line, _]) = self.thread.at else { no() };
        self.thread.at = Some([line, frame]);
        self.turn_end = end;
        self.dl().inside = inside;
        Ok(answer)
    }

    fn text(&mut self, at: u32) -> Option<String> {
        let memory = self.memory();
        let tail = memory.get(at as usize..).filter(|t| !t.is_empty())?;
        let end = tail.iter().position(|b| *b == 0)?;
        (end <= MAX_NAME_BYTES).then(|| String::from_utf8_lossy(&tail[..end]).into_owned())
    }

    /// The path of the file, and its hash unless it is loaded already.
    fn find(&mut self, host: &mut CoreHost<'_>, path: &str, from: Option<&str>) -> Result<Option<(String, Option<Digest>)>> {
        let mut all: Vec<String> = Vec::new();
        if path.starts_with('/') {
            all.push(path.to_string());
        } else if path.contains('/') {
            // Nothing is found from a directory that was removed
            let Some(cwd) = host.proc.cwd(host.sh) else { return Ok(None) };
            all.push(format!("{}/{path}", if cwd == "/" { "" } else { cwd }));
        } else {
            all.extend(from.filter(|d| d.starts_with('/')).map(|d| format!("{d}/{path}")));
            let paths = host.proc.env_var("LD_LIBRARY_PATH").unwrap_or_default();
            all.extend(paths.split(':').filter(|d| d.starts_with('/')).map(|d| format!("{d}/{path}")));
        }
        for one in all {
            let Some(normal) = normal_path(&one) else { continue };
            if self.dl().modules.iter().any(|m| m.path == normal) {
                return Ok(Some((normal, None)));
            }
            match host.sh.read_dl_file(self, &normal, MAX_MODULE_SIZE)? {
                Ok(Some(file)) => return Ok(Some((normal, Some(file.blob()?)))),
                Ok(None) => {}
                Err(why) => return link(why),
            }
        }
        Ok(None)
    }

    /// A name that a module offers. None: the program.
    fn offered(&mut self, plan: &[Planned], by: Option<usize>, name: &str) -> Option<Found> {
        let dl = self.dl();
        let Some(i) = by else {
            return if name.starts_with("__chronolog_") { None } else { dl.main.find(name) };
        };
        let of = match i.checked_sub(dl.modules.len()) {
            None => &dl.modules[i].of,
            Some(i) => &plan[i].of,
        };
        of.exports.find(name)
    }
    /// The number that a function's entry needs.
    fn number_of(&mut self, plan: &[Planned], by: Option<usize>) -> u64 {
        let dl = self.dl();
        let number = match by {
            None => dl.number,
            Some(i) => i.checked_sub(dl.modules.len()).map_or_else(|| dl.modules[i].of.number, |i| plan[i].of.number),
        };
        number << ENTRY_MODULE
    }

    fn put(&mut self, index: u32, words: [u64; 2]) {
        self.look();
        let dl = self.dl();
        dl.len = dl.len.max(index + 1);
        share(index, words, dl.len);
    }
    fn grow(&mut self, len: u32) {
        self.look();
        let dl = self.dl();
        if len > dl.len {
            // Nothing is there yet
            share(len, [0; 2], len);
            dl.len = len;
        }
    }
    /// The entry of the table for a function that is offered.
    fn entry(&mut self, by: Option<usize>, name: &str, found: Found) -> Result<u32> {
        let key = (by, name.to_string());
        if let Some(index) = self.dl().entries.get(&key) {
            return Ok(*index);
        }
        let index = match found.entry.filter(|_| by.is_none()) {
            Some(own) => own,
            None => {
                let index = self.dl().len;
                if index + 1 - self.dl().own > MAX_DYNAMIC_TABLE_SLOTS {
                    return link("table over the limit".into());
                }
                let whither = found.value | self.number_of(&[], by);
                self.put(index, [found.code(), whither]);
                index
            }
        };
        self.dl().entries.insert(key, index);
        Ok(index)
    }
    fn address(&mut self, by: Option<usize>, found: Found) -> u32 {
        // Whatever else it is, nothing here knows what it has now
        must(found.what == CONSTANT);
        let base = by.map_or(0, |i| self.dl().modules[i].base);
        base.wrapping_add(found.value as u32)
    }

    fn aligned_alloc(&mut self, host: &mut CoreHost<'_>, align: u32, size: u32) -> Result<u32> {
        match self.dl().main.find("aligned_alloc").filter(|f| f.is_function()) {
            None => link("the main does not export aligned_alloc".into()),
            Some(f) => {
                // Two numbers of 32 bits, and one comes back
                must(f.code() == 0o1_1_0_1_1);
                let entry = f.value | self.number_of(&[], None);
                Ok(self.guest(host, entry, [align, size])?)
            }
        }
    }

    fn dlopen(&mut self, host: &mut CoreHost<'_>, path: u32, flags: u32) -> Result<u32> {
        if path == 0 {
            host.sh.charge_host(self, 0)?;
            return Ok(MAIN_HANDLE);
        }
        let path = self.text(path);
        host.sh.charge_host(self, path.as_ref().map_or(0, |p| p.len() as u64))?;
        let Some(path) = path else { return link("file name too long".into()) };
        if flags & !RTLD_KNOWN != 0 || flags & RTLD_GLOBAL != 0 && flags & RTLD_LOCAL != 0 {
            return link(format!("{path}: invalid mode {}", flags as i32));
        }
        let global = flags & RTLD_GLOBAL != 0;
        let found = self.find(host, &path, None)?;
        if let Some((normal, None)) = &found {
            let i = self.dl().modules.iter().position(|m| m.path == *normal).unwrap_or_else(|| no());
            let of = &mut self.dl().modules[i];
            of.refs += 1;
            of.global |= global;
            return Ok(i as u32 + 2);
        }
        if flags & RTLD_NOLOAD != 0 {
            return Ok(0);
        }
        let Some((path, Some(hash))) = found else { return link(format!("{path}: cannot open shared object file")) };
        let mut plan = Vec::new();
        let root = self.visit(host, &mut plan, &mut BTreeSet::new(), path.clone(), hash)?;
        let first = self.dl().modules.len();
        if first + plan.len() > MAX_LOADED_MODULES {
            return link(format!("{path}: too many loaded libraries"));
        }

        // Where each import comes from, before anything changes
        let mut resolved: Vec<Vec<(Option<usize>, Found)>> = Vec::new();
        for (k, p) in plan.iter().enumerate() {
            let scope = self.scope(&plan, first + k, global);
            let mut all = Vec::new();
            for want in &p.of.wanted {
                // Entries are for functions, and so is what looks like one
                let function = want.from > GOT_MEMORY || want.from == ENV && want.what >= FOREIGN;
                let found = scope.iter().find_map(|by| Some((*by, self.offered(&plan, *by, &want.name).filter(|f| f.is_function() == function)?)));
                match found.filter(|(by, _)| want.from != ENV || by.is_none_or(|i| i < first + k)) {
                    Some(found) => all.push(found),
                    None => return link(format!("{}: symbol not found: {}", p.path, want.name)),
                }
            }
            resolved.push(all);
        }
        for (i, p) in plan.iter().enumerate() {
            // Its globals are there once for each program
            if !p.of.refused.is_empty() {
                return link(format!("{}: refused ({})", p.path, p.of.refused));
            }
            let others = self.dl().modules.iter().map(|m| m.of.number).chain(plan[..i].iter().map(|p| p.of.number));
            if others.into_iter().any(|n| n == p.of.number) {
                refuse("one library under two paths in a process");
            }
        }
        if self.dl().main.find("aligned_alloc").is_none_or(|f| !f.is_function()) {
            return link("the main does not export aligned_alloc".into());
        }

        let mut bases: Vec<[u32; 2]> = Vec::new();
        for p in &plan {
            let ([size, align], [entries, table_align]) = (p.of.memory, p.of.table);
            let base = if size == 0 { 0 } else { self.aligned_alloc(host, 1 << align, size)? };
            if size != 0 && base == 0 {
                return link(format!("{}: out of memory", p.path));
            }
            let len = self.dl().len;
            let table = len.wrapping_add(len.wrapping_neg() % (1 << table_align));
            if table + entries - self.dl().own > MAX_DYNAMIC_TABLE_SLOTS {
                return link(format!("{}: table over the limit", p.path));
            }
            self.grow(table + entries);
            let to = base as usize..(base as usize).saturating_add(size as usize);
            if to.end > self.len {
                return link(format!("{}: out of memory", p.path));
            }
            self.memory()[to.clone()].fill(0);
            for [offset, len] in &p.of.data {
                let bytes = self.brought(p.of.number, *offset as usize, *len as usize);
                self.memory()[to.start + *offset as usize..][..bytes.len()].copy_from_slice(&bytes);
            }
            bases.push([base, table]);
        }
        for (p, [base, table]) in plan.iter().zip(&bases) {
            let i = self.dl().modules.len();
            let linked = Linked {
                path: p.path.clone(),
                #[cfg(feature = "slices")]
                hash: p.hash,
                global,
                refs: (i == root) as u32,
                base: *base,
                #[cfg(feature = "slices")]
                table_base: *table,
                needed: p.needed.clone(),
                #[cfg(feature = "slices")]
                bindings: Vec::new(),
                of: p.of.clone(),
            };
            self.dl().modules.push(linked);
        }
        // Entries come in the order of the imports of all, behind those of the libraries themselves. The reference sets its cells up before it looks for them, which nobody sees
        let mut values: Vec<Vec<u64>> = Vec::new();
        #[cfg(feature = "slices")]
        let first_new = self.dl().modules.len() - plan.len();
        for (idx, ((p, all), [base, table])) in plan.iter().zip(&resolved).zip(&bases).enumerate() {
            let mut given = alloc::vec![p.of.number << ENTRY_MODULE, *table as u64, *base as u64];
            #[cfg(feature = "slices")]
            let mut bindings = Vec::new();
            for (want, (by, found)) in p.of.wanted.iter().zip(all) {
                let val = match want.from {
                    GOT_MEMORY => self.address(*by, *found) as u64,
                    ENV if want.what > FOREIGN => {
                        // The reference's engine would have refused it, in words that the runtime may not share
                        must(want.what == found.code());
                        found.value | self.number_of(&[], *by)
                    }
                    ENV => {
                        // A variable has its place in every program, and others have none
                        must(want.what == found.what && (want.what == CONSTANT || want.what == VARIABLE && by.is_none()));
                        found.value
                    }
                    _ => self.entry(*by, &want.name, *found).map_err(|_| no()).unwrap_or(0) as u64,
                };
                #[cfg(feature = "slices")]
                {
                    let prefix = match want.from {
                        ENV => "env",
                        GOT_MEMORY => "GOT.mem",
                        _ => "GOT.func",
                    };
                    let rec = if want.from == ENV {
                        // Record the provider index (-1 for main, >=0 for module) matching `wasm-dynamic-linking.ts`
                        by.map_or(-1i64, |i| i as i64)
                    } else {
                        val as i64
                    };
                    bindings.push((format!("{prefix}.{}", want.name), rec));
                }
                given.push(val);
            }
            #[cfg(feature = "slices")]
            {
                self.dl().modules[first_new + idx].bindings = bindings;
            }
            let _ = idx;
            values.push(given);
        }
        for (p, given) in plan.iter().zip(&values) {
            give(Border::Values, given);
            self.run_lib_setup(p.of.number, p.of.setup);
        }
        for p in &plan {
            for name in [APPLY_GLOBAL_RELOCS, "__wasm_apply_data_relocs", "__wasm_call_ctors"] {
                if let Some(f) = p.of.exports.find(name).filter(|f| f.is_function()) {
                    // The reference calls it with nothing and wants nothing, whatever it is
                    must(f.code() == 0o10);
                    self.guest(host, f.value | p.of.number << ENTRY_MODULE, [0; 2])?;
                }
            }
        }
        Ok(root as u32 + 2)
    }

    /// Plans a file and what it needs, which comes first. Its place among all modules.
    fn visit(&mut self, host: &mut CoreHost<'_>, plan: &mut Vec<Planned>, visiting: &mut BTreeSet<String>, path: String, hash: Digest) -> Result<usize> {
        let loaded = self.dl().modules.len();
        if let Some(i) = plan.iter().position(|p| p.path == path) {
            return Ok(loaded + i);
        }
        if !visiting.insert(path.clone()) {
            return link(format!("{path}: circular dependency"));
        }
        let exceptions = self.dl().exceptions;
        let of = match host.ctx.library(&hash, exceptions) {
            File::Refused(why) => return link(format!("{path}: {why}")),
            File::Library(of) => of,
        };
        let from = match path.rfind('/') {
            Some(0) | None => "/",
            Some(i) => &path[..i],
        };
        let mut needed = Vec::new();
        for name in &of.needed {
            needed.push(match self.find(host, name, Some(from))? {
                None => return link(format!("{name}: cannot open shared object file (needed by {path})")),
                Some((at, None)) => self.dl().modules.iter().position(|m| m.path == at).unwrap_or_else(|| no()),
                Some((at, Some(hash))) => self.visit(host, plan, visiting, at, hash)?,
            });
        }
        visiting.remove(&path);
        plan.push(Planned {
            path,
            #[cfg(feature = "slices")]
            hash,
            of: Rc::new(of),
            needed,
        });
        Ok(loaded + plan.len() - 1)
    }

    /// Where the imports of a module are looked for: the program, all that is there for everybody, and then what it needs.
    fn scope(&mut self, plan: &[Planned], of: usize, global: bool) -> Vec<Option<usize>> {
        let modules = &self.dl().modules;
        let first = modules.len();
        let mut scope = alloc::vec![None];
        scope.extend(modules.iter().enumerate().filter(|(_, m)| m.global).map(|(i, _)| Some(i)));
        if global {
            scope.extend((first..first + plan.len()).map(Some));
        }
        for i in needs(|i| if i < first { &modules[i].needed } else { &plan[i - first].needed }, of) {
            if !scope.contains(&Some(i)) {
                scope.push(Some(i));
            }
        }
        scope
    }

    /// Bytes that a library has in its data segments: its own memory at first.
    fn brought(&mut self, module: u64, from: usize, len: usize) -> Vec<u8> {
        // SAFETY: there is one thread, and nothing of this module lies in the window
        unsafe {
            SEEN = module as u32;
            see(SEEN);
            core::slice::from_raw_parts((WINDOW + from) as *const u8, len).to_vec()
        }
    }

    fn dlsym(&mut self, host: &mut CoreHost<'_>, handle: u32, name: u32) -> Result<u32> {
        let name = self.text(name);
        host.sh.charge_host(self, name.as_ref().map_or(0, |n| n.len() as u64))?;
        let Some(name) = name else { return link("symbol name too long".into()) };
        let missing = format!("symbol not found: {name}");
        if name.starts_with("__chronolog_") {
            return link(missing);
        }
        let modules = &self.dl().modules;
        let scope: Vec<Option<usize>> = if handle == 0 || handle == MAIN_HANDLE {
            let global = modules.iter().enumerate().filter(|(_, m)| m.global);
            core::iter::once(None).chain(global.map(|(i, _)| Some(i))).collect()
        } else {
            let i = handle.wrapping_sub(2) as usize;
            if i >= modules.len() {
                return link(format!("invalid handle {handle}"));
            }
            needs(|i| &modules[i].needed, i).into_iter().map(Some).collect()
        };
        for by in scope {
            if let Some(found) = self.offered(&[], by, &name) {
                return if found.is_function() { self.entry(by, &name, found) } else { Ok(self.address(by, found)) };
            }
        }
        link(missing)
    }

    fn dlclose(&mut self, host: &mut CoreHost<'_>, handle: u32) -> Result<u32> {
        host.sh.charge_host(self, 0)?;
        if handle == MAIN_HANDLE {
            return Ok(0);
        }
        match self.dl().modules.get_mut(handle.wrapping_sub(2) as usize).filter(|m| m.refs > 0) {
            Some(of) => {
                of.refs -= 1;
                Ok(0)
            }
            None => link(format!("invalid handle {handle}")),
        }
    }

    fn dlerror(&mut self, host: &mut CoreHost<'_>) -> Result<u32> {
        host.sh.charge_host(self, 0)?;
        let Some(message) = self.dl().error.take() else { return Ok(0) };
        if self.dl().buffer == 0 {
            match self.aligned_alloc(host, 1, ERROR_BUFFER_BYTES) {
                Ok(at) => self.dl().buffer = at,
                Err(Fail::Link(_)) => {}
                Err(end) => return Err(end),
            }
            if self.dl().buffer == 0 {
                return Ok(0);
            }
        }
        let at = self.dl().buffer;
        let n = message.len().min(ERROR_BUFFER_BYTES as usize - 1);
        if let Some(to) = self.memory().get_mut(at as usize..(at as usize).saturating_add(n + 1)) {
            to[..n].copy_from_slice(&message.as_bytes()[..n]);
            to[n] = 0;
        }
        Ok(at)
    }

    fn dl_param_counts(&mut self, host: &mut CoreHost<'_>, [from, count, out]: [u32; 3]) -> Result<u32> {
        let (own, len) = (self.dl().own, self.dl().len);
        let there = len.saturating_sub(from);
        let length = count.min(there);
        host.sh.charge_host(self, length as u64)?;
        self.look();
        let counts: Vec<u8> = (from..from + length).map(|at| if at < own { NO_COUNT } else { parameters(shared(at)) }).collect();
        match self.memory().get_mut(out as usize..(out as usize).saturating_add(length as usize)) {
            None => Ok(0),
            Some(to) => {
                to.copy_from_slice(&counts);
                Ok(there)
            }
        }
    }
}

/// How many parameters a function has by its type's code (`lower/src/tables.rs`): up to the first zero, three bits for each, or a byte for up to 32.
fn parameters(mut code: u64) -> u8 {
    if code == 0 {
        return NO_COUNT;
    }
    must(code >> 62 != 1);
    let mut n = 0;
    if code >> 63 == 1 {
        while code & 0xff != 0 {
            n += (code >> 3 & 31) as u8 + 1;
            code >>= 8;
        }
        return n;
    }
    while code & 7 != 0 {
        code >>= 3;
        n += 1;
    }
    n
}

/// A module and all that it needs, nearest first.
fn needs<'a>(of: impl Fn(usize) -> &'a Vec<usize>, first: usize) -> Vec<usize> {
    let mut all = alloc::vec![first];
    let mut at = 0;
    while at < all.len() {
        for i in of(all[at]) {
            if !all.contains(i) {
                all.push(*i);
            }
        }
        at += 1;
    }
    all
}

impl LiveInstance {
    /// Runs a library's zero-fuel `setup` function directly (ending in `End::Settle`), usable both during `dlopen` and during slice restore.
    fn run_lib_setup(&mut self, module_number: u64, line: u64) {
        use chronolog_wasm_lower::program::{LINE_BITS, NOWHERE, FUEL_BIT};
        const FIRST: u64 = GUEST_STACK.1 - (HOST_CALLED_DEPTH as u64 + 1) * FRAME;
        const PLACES: u64 = (1 << PLACE) - 1;
        must(line != 0 && line < NOWHERE as u64);
        let Some([_, frame]) = self.thread.at else { no() };
        if frame & PLACES >= FIRST {
            refuse("dlopen where the calls nest deep");
        }
        let setup_frame = (frame & !PLACES) | FIRST;
        // SAFETY: there is one thread
        let used = unsafe { super::USED };
        give(Border::Line, &[(module_number << LINE_BITS) | line, setup_frame]);
        give(Border::Allowed, &[used, u64::MAX]);
        runtime::enter();
        must(number(Space::Border, 8 * Border::Time as u32) >> FUEL_BIT == used);
    }

    /// Runs a zero-fuel helper (`save_globals` / `load_globals`) inside library `module_number`.
    #[cfg(feature = "slices")]
    fn run_lib_globals_fn(&mut self, module_number: u64, line: u64, first_frame: u64, buf_ptr: u64) {
        use chronolog_wasm_lower::program::{LINE_BITS, NOWHERE, FUEL_BIT};
        use chronolog_wasm_lower::slices::at_border;
        must(line != 0 && line < NOWHERE as u64);
        // SAFETY: there is one thread
        let used = unsafe { super::USED };
        give(Border::Line, &[(module_number << LINE_BITS) | line, first_frame]);
        give(Border::Allowed, &[used, u64::MAX]);
        runtime::give_at(at_border::TO, &[buf_ptr]);
        runtime::give_at(at_border::FROM, &[buf_ptr]);
        runtime::enter();
        must(number(Space::Border, 8 * Border::Time as u32) >> FUEL_BIT == used);
    }
}

#[cfg(feature = "slices")]
impl LiveInstance {

    /// Captures the dynamic linker's canonical `LinkState` (including every library's live own mutable globals) at a slice boundary.
    pub fn snapshot_link_state(&mut self, first_frame: u64) -> Option<chronolog_wasi_proof_core::state_format::LinkState> {
        use chronolog_wasi_proof_core::state_format::{LinkState, LinkedModuleState};
        // A program that can load libraries has a linker from its first instruction on (`wasm-dynamic-linking.ts`): one that has loaded nothing knows of its own table only
        let Some(linker) = self.linker.as_ref() else {
            let table_size = self.module.header.linker_table?;
            return Some(LinkState { table_size, error_buffer: 0, last_error: None, modules: Vec::new(), slots: Vec::new() });
        };
        let n_mods = linker.modules.len();
        let mut globals_list: Vec<Vec<u8>> = Vec::with_capacity(n_mods);
        for i in 0..n_mods {
            let (num, save_line, nbytes) = {
                let of = &self.dl().modules[i].of;
                (of.number, of.save_globals, of.globals_bytes as usize)
            };
            let mut buf = alloc::vec![0u8; nbytes];
            if nbytes > 0 {
                self.run_lib_globals_fn(num, save_line, first_frame, buf.as_mut_ptr() as u64);
            }
            globals_list.push(buf);
        }
        let dl = self.linker.as_ref()?;
        let modules = dl.modules.iter().zip(globals_list).map(|(m, globals)| LinkedModuleState {
            path: m.path.clone(),
            hash: m.hash,
            global: m.global,
            refs: m.refs,
            memory_base: m.base,
            table_base: m.table_base,
            needed: m.needed.iter().map(|&n| n as u32).collect(),
            bindings: m.bindings.clone(),
            globals,
        }).collect();
        let mut slots: Vec<(u32, i32, String)> = dl
            .entries
            .iter()
            .filter(|(_, &idx)| idx >= dl.own)
            .map(|((by, name), &idx)| (idx, by.map_or(-1i32, |i| i as i32), name.clone()))
            .collect();
        slots.sort_by_key(|(idx, _, _)| *idx);
        Some(LinkState {
            table_size: dl.len,
            error_buffer: dl.buffer,
            last_error: dl.error.clone(),
            modules,
            slots,
        })
    }

    /// Restores the dynamic linker state at the beginning of a resumed slice:
    /// re-links every loaded library's `setup` (imported globals + table entries), appended `slots`,
    /// and every library's own mutable globals without rewriting linear memory or re-running constructors.
    pub fn restore_link_state(
        &mut self,
        host: &mut CoreHost<'_>,
        first_frame: u64,
        state: &chronolog_wasi_proof_core::state_format::LinkState,
    ) {
        let Some(own) = self.module.header.linker_table else {
            refuse("resumed link state on a program without a linker table");
        };
        let (main, exceptions) = self.module.linkable.main();
        let number = self.thread.at.unwrap_or_else(|| no())[0] >> 24;
        self.linker = Some(alloc::boxed::Box::new(Linker {
            main,
            exceptions,
            number,
            own,
            len: own,
            modules: Vec::new(),
            entries: BTreeMap::new(),
            buffer: state.error_buffer,
            error: state.last_error.clone(),
            inside: false,
        }));
        self.grow(state.table_size);
        for m in &state.modules {
            let of = match host.ctx.library(&m.hash, exceptions) {
                File::Library(lib) => Rc::new(lib),
                File::Refused(why) => refuse(&why),
            };
            if m.globals.len() != of.globals_bytes as usize {
                refuse("restored library globals length mismatch");
            }
            let needed: Vec<usize> = m.needed.iter().map(|&n| n as usize).collect();
            self.dl().modules.push(Linked {
                path: m.path.clone(),
                hash: m.hash,
                global: m.global,
                refs: m.refs,
                base: m.memory_base,
                table_base: m.table_base,
                needed,
                bindings: m.bindings.clone(),
                of,
            });
        }
        // Restore appended table slots before re-running each library's `setup`
        for (idx, provider, name) in &state.slots {
            let by = if *provider < 0 { None } else { Some(*provider as usize) };
            let found = self.offered(&[], by, name).unwrap_or_else(|| refuse("missing symbol in restored link slot"));
            let entry_word = found.value | self.number_of(&[], by);
            self.put(*idx, [found.code(), entry_word]);
            self.dl().entries.insert((by, name.clone()), *idx);
        }
        // Re-apply each library's `setup` (imported globals + own table entries) and then restore its own mutable globals
        let n_mods = self.dl().modules.len();
        for i in 0..n_mods {
            let (of, table_base, memory_base, bindings) = {
                let m = &self.dl().modules[i];
                (m.of.clone(), m.table_base, m.base, m.bindings.clone())
            };
            must(of.wanted.len() == bindings.len());
            let mut given = alloc::vec![of.number << ENTRY_MODULE, table_base as u64, memory_base as u64];
            for (want, (_, rec)) in of.wanted.iter().zip(&bindings) {
                let val = if want.from == ENV {
                    let by = if *rec < 0 { None } else { Some(*rec as usize) };
                    let found = self.offered(&[], by, &want.name).unwrap_or_else(|| refuse("missing symbol in restored library binding"));
                    if want.what > FOREIGN {
                        must(want.what == found.code());
                        found.value | self.number_of(&[], by)
                    } else {
                        must(want.what == found.what && (want.what == CONSTANT || want.what == VARIABLE && by.is_none()));
                        found.value
                    }
                } else {
                    *rec as u64
                };
                given.push(val);
            }
            give(Border::Values, &given);
            self.run_lib_setup(of.number, of.setup);
            if of.globals_bytes > 0 {
                self.run_lib_globals_fn(of.number, of.load_globals, first_frame, state.modules[i].globals.as_ptr() as u64);
            }
        }
    }
}
