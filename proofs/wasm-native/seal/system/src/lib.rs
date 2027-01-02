//! The system of a run whose programs are proved as WebAssembly: this module comes first, starts the program, answers its calls, and says the run's name (docs/RUN_STATEMENT.md).
//!
//! What calls do is the reference's own code (`proofs/system/core`), and so is the loop over processes, turns and ends (`job`). Here is what an instance of a program is:
//! its lines run in the same machine, and it comes back for a call or at its end. What it cost is in the machine's time, and its memory lies in the upper half of this module's addresses.
//!
//! The verifier says in `Space::Facts` which programs there are and what the rules say of each. The prover brings the invocation, with the hash of each module in its place.

extern crate alloc;

mod linker;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use chronolog_wasi_proof_core::host::{depth_inside, Instance, Process, Shared, Stop, Turn, SIGXCPU};
use chronolog_wasi_proof_core::job::{self, run_job, run_nested, Engine, HostDispatch, Running, Steps};
use chronolog_wasi_proof_core::memory::Mem;
use chronolog_wasi_proof_core::meter::{DL_FUNCTIONS, WASM_MAX_CALL_DEPTH};
use chronolog_wasi_proof_core::schedule::ProcessEnd;
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
#[cfg(feature = "slices")]
use chronolog_wasi_proof_core::classify;
use chronolog_wasi_proof_core::{conclude, fit, root_process, setup_by, End};
use chronolog_wasm_lower::program::{ASKED, FACTS_CELLS, Border, DONE, Ended, Space, CALL, FRAME, FUEL_BIT, GUEST_STACK, LAST_NUMBERS, LINE_BITS, LINE_MASK, LINKER, MEMORY, MEMORY_MASK, MODULES, MOST_ARGUMENTS, OWNER, OWNER_MASK, PLACE};
use linker::{File, Linkable, Linker};
use runtime::{bear, bytes, claim, enter, give, must, no, number, refuse, room, say, see};

const PAGE_SIZE: u64 = 65_536;
/// The memory of the program lies from here on, as this module sees it.
const WINDOW: usize = 1 << 31;

/// What a program's calls go to.
type CoreHost<'a> = job::CoreHost<'a, CoreCtx>;

type Digest = [u8; 32];


/// A call that a program can make.
struct Import {
    module: String,
    field: String,
    params: usize,
}
/// What the verifier says of a module, whatever memory it may have.
struct Known {
    /// Whether the rules take it in at all.
    admitted: bool,
    /// Whether it says that it is one, and so nobody says how it would do as a program.
    library: bool,
    header: Header,
    /// The same for a program that another starts.
    whole_as_child: bool,
    has_memory: bool,
    pages: [u64; 2],
    /// Where it begins, if its lines are there.
    begins: Option<[u64; 2]>,
    /// The line where its threads begin, if it can start any. Zero: they begin in a way that isn't followed here.
    thread: Option<u64>,
    /// Whether an instance has the numbers that the module's own first state has.
    taken: Rc<Cell<bool>>,
    imports: Rc<Vec<Import>>,
    linkable: Linkable,
}
#[derive(Clone)]
struct Header {
    segments_fit: bool,
    start_func: Option<u32>,
    whole: bool,
    has_memory_export: bool,
    linker_table: Option<u32>,
}
/// The same with the memory that it may have.
struct CompiledModule {
    header: Header,
    /// How many pages its memory begins with, and how many it may have.
    #[cfg_attr(not(feature = "slices"), allow(dead_code))]
    first_pages: u64,
    most_pages: u64,
    begins: Option<[u64; 2]>,
    thread: Option<u64>,
    taken: Rc<Cell<bool>>,
    imports: Rc<Vec<Import>>,
    linkable: Linkable,
}

/// How many bytes of `Space::Facts` each module has. The first ones say how many modules there are.
const FACTS_ROOM: u32 = 8 * FACTS_CELLS as u32;

/// Reads `Space::Facts`: words, and texts by their length that fill whole words.
struct Facts(u32);
impl Facts {
    fn word(&mut self) -> u64 {
        self.0 += 8;
        number(Space::Facts, self.0 - 8)
    }
    fn text(&mut self) -> String {
        let n = self.word();
        let text = bytes(Space::Facts, self.0, n);
        self.0 += (n as u32).next_multiple_of(8);
        String::from_utf8(text).unwrap_or_else(|_| no())
    }
    /// What is said of the module with this number, which itself doesn't say it.
    fn known(&mut self, of: u32) -> Known {
        let flags = self.word();
        let flag = |i: u32| flags >> i & 1 != 0;
        let pages = [self.word(), self.word()];
        // Its first instance has the module's number as well
        let line = |line: u64| (of as u64) << LINE_BITS | line;
        let begins = [line(self.word()), with(of, of, self.word())];
        let thread = line(self.word());
        let table = self.word();
        let imports = (0..self.word())
            .map(|_| Import { module: self.text(), field: self.text(), params: fit(self.word()) })
            .collect();
        let more = self.word() as u32;
        let linkable = Linkable { at: self.0, number: of };
        self.0 += more;
        Known {
            admitted: flag(0),
            library: flag(9),
            header: Header {
                segments_fit: flag(1),
                start_func: flag(2).then_some(0),
                whole: flag(3),
                has_memory_export: flag(5),
                linker_table: (table != 0).then(|| table as u32 - 1),
            },
            whole_as_child: flag(4),
            has_memory: flag(6),
            begins: flag(7).then_some(begins),
            thread: flag(8).then_some(thread),
            taken: Rc::default(),
            pages,
            imports: Rc::new(imports),
            linkable,
        }
    }
}

const NOT_THERE: &str = "a module that isn't among those of the run";
const TWICE: &str = "a module that is there twice";

struct CoreCtx {
    /// What was asked for, by its place in the verifier's list. Nothing else of the list is read but hashes.
    known: RefCell<BTreeMap<u32, Rc<Known>>>,
    programs: RefCell<BTreeMap<usize, Result<Rc<CompiledModule>, Stop>>>,
}
impl CoreCtx {
    /// What the verifier says of the module with this hash. One that nobody says anything about has no proof.
    fn known(&self, hash: &[u8]) -> Rc<Known> {
        let mut all = self.all_known(hash);
        let one = all.next().unwrap_or_else(|| refuse(NOT_THERE));
        if all.next().is_some() {
            refuse(TWICE);
        }
        one
    }
    /// The same for a library, which may be there twice: with lines for programs with exceptions, and for those without. Whoever makes a proof may have brought others than there should be, so nothing is taken but the
    /// one that fits, and a run has no proof if that isn't there.
    fn library(&self, hash: &[u8], exceptions: bool) -> File {
        let all: Vec<Rc<Known>> = self.all_known(hash).collect();
        let forms: Vec<bool> = all.iter().map(|k| k.linkable.form()).collect();
        if all.is_empty() {
            refuse(NOT_THERE);
        }
        if all.iter().any(|k| !k.library) || all.len() > 2 || all.len() == 2 && forms[0] == forms[1] {
            refuse(TWICE);
        }
        let at = forms.iter().position(|form| *form == exceptions);
        all[at.unwrap_or_else(|| refuse("a library with lines for another kind of program: with exceptions and without"))].linkable.file()
    }
    fn all_known(&self, hash: &[u8]) -> impl Iterator<Item = Rc<Known>> + '_ {
        let words: Vec<u64> = hash.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or_else(|_| no()))).collect();
        must(words.len() == 4);
        let same = move |n: &u32| (0..4).all(|i| number(Space::Facts, FACTS_ROOM * (n + 1) + 8 * i) == words[i as usize]);
        // As many as there are numbers
        let all = (0..number(Space::Facts, 0) as u32).filter(same);
        all.map(|n| self.known.borrow_mut().entry(n).or_insert_with(|| Rc::new(Facts(FACTS_ROOM * (n + 1) + 32).known(n + 1))).clone())
    }
    /// What the reference's compiler says of a module that may have so much memory.
    fn compile(&self, hash: &[u8], memory: u64, child: bool) -> Result<Rc<CompiledModule>, Stop> {
        let of = self.known(hash);
        must(!of.library);
        let ([first, most], limit) = (of.pages, memory / PAGE_SIZE);
        if !of.admitted || of.has_memory && first > limit {
            return Err(Stop::ModuleRejected);
        }
        // One that says no maximum looks like one that says all there is, and may have more than that by such a limit
        must(!of.has_memory || limit <= 1 << 16 || most < 1 << 16);
        let whole = if child { of.whole_as_child } else { of.header.whole };
        Ok(Rc::new(CompiledModule {
            header: Header { whole, ..of.header.clone() },
            first_pages: first,
            most_pages: most.min(limit),
            begins: of.begins,
            thread: of.thread,
            taken: of.taken.clone(),
            imports: of.imports.clone(),
            linkable: of.linkable,
        }))
    }
    fn child(&self, sh: &Shared, exe: usize) -> Result<Rc<CompiledModule>, Stop> {
        let of = &sh.executables[exe];
        let mut programs = self.programs.borrow_mut();
        let program = programs.entry(exe);
        program.or_insert_with(|| self.compile(&of.module, sh.program_memory(&of.limits), true)).clone()
    }
}

impl Running for LiveInstance {
    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        LiveInstance::answer_pending(self, value, writes);
    }
}

impl Engine for CoreCtx {
    type Program = Rc<CompiledModule>;
    type Live = LiveInstance;
    const CUTS: bool = LiveInstance::CUTS;
    fn child(&self, sh: &Shared, exe: usize) -> Result<Rc<CompiledModule>, Stop> {
        CoreCtx::child(self, sh, exe)
    }
    fn facts(program: &Rc<CompiledModule>) -> job::Facts {
        let header = &program.header;
        job::Facts { whole: header.whole, segments_fit: header.segments_fit, begins: header.start_func.is_some(), linker_table: header.linker_table }
    }
    fn instantiate(&self, program: Rc<CompiledModule>) -> Result<LiveInstance, Stop> {
        LiveInstance::instantiate(program)
    }
    fn copy(&self, live: &LiveInstance) -> LiveInstance {
        live.clone()
    }
    fn spawn(this: &Rc<Self>, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        run_nested(this, sh, exe, child, caller)
    }
}

impl Steps for CoreCtx {
    fn step(&self, live: &mut LiveInstance, host: &mut CoreHost<'_>) -> Result<Option<Turn>, End> {
        live.step(host)
    }
}

/// A call that has to wait for others, and its answer once there is one.
struct Pending {
    import: usize,
    args: Vec<u64>,
    answer: Option<u32>,
}

/// A program that runs. Its slots, globals, tables and memory are cells of the machine.
struct Thread {
    /// Where it goes on, and with which frame. Nothing if it has no function to begin with.
    at: Option<[u64; 2]>,
    /// What a thread that another one started is called with, until it is.
    with: Option<[u64; 2]>,
    /// Whether it began at the program's `_start`, whose return ends all.
    first: bool,
    started: bool,
    pending: Option<Pending>,
    answer: u32,
}
struct LiveInstance {
    module: Rc<CompiledModule>,
    /// Whose memory and tables: it is alone with them. The slots and globals of a thread belong to a number of its own, which is in its frame.
    number: u32,
    /// Bytes of memory that it has.
    len: usize,
    fuel: i64,
    /// Its turn is over once no more fuel than this is left.
    turn_end: i64,
    /// The thread that runs, or did when others had their turn, and its number. 0: that one has ended. Nobody has asked for the first one's yet when it begins.
    thread: Thread,
    tid: Option<u32>,
    /// The others.
    threads: BTreeMap<u32, Thread>,
    /// What it has loaded, once it has asked for that.
    linker: Option<Box<Linker>>,
}

/// Fuel in the machine's time when a program came back for the last time. Nothing here costs any.
static mut USED: u64 = 0;
/// The last number that somebody has. Those of the modules' first states come first.
static mut LAST: u32 = 0;
/// Which memory the window shows. The first line of this module sees that of the first program.
static mut SEEN: u32 = 1;

/// A number for a new instance, which begins as another one is now, or as a module's first state was.
fn born(from: u32, first: bool) -> u32 {
    // SAFETY: there is one thread
    let number = unsafe {
        LAST += 1;
        LAST
    };
    if (number as u64) >= LAST_NUMBERS[0] {
        refuse("too many processes or threads for a proof");
    }
    // Times before the run are as many as there are numbers, so each has one that nobody else reads at
    bear(from, number, first.then_some(number));
    number
}
/// The number of a frame's owner.
fn owner(frame: u64) -> u32 {
    ((frame & OWNER_MASK) >> OWNER) as u32
}
/// The word of a frame like this one, with another owner and another memory.
fn with(owner: u32, memory: u32, frame: u64) -> u64 {
    frame & !(OWNER_MASK | MEMORY_MASK) | (owner as u64) << OWNER | (memory as u64) << MEMORY
}

impl Clone for LiveInstance {
    /// A copy has one thread, the one that runs.
    fn clone(&self) -> Self {
        // The reference doesn't fork a program with libraries, and here one that has asked the linker for anything
        if self.linker.is_some() {
            refuse("fork of a program with loaded libraries");
        }
        let Thread { at, first, started, answer, .. } = self.thread;
        let pending = self.thread.pending.as_ref();
        let pending = pending.map(|p| Pending { import: p.import, args: p.args.clone(), answer: p.answer });
        let mut number = self.number;
        let at = at.map(|[line, frame]| {
            number = born(self.number, false);
            // The memory may be another one's than the slots
            let of = if owner(frame) == self.number { number } else { born(owner(frame), false) };
            [line, with(of, number, frame)]
        });
        let thread = Thread { at, with: None, first, started, pending, answer };
        let Self { len, fuel, turn_end, .. } = *self;
        Self { module: self.module.clone(), number, len, fuel, turn_end, thread, tid: None, threads: BTreeMap::new(), linker: None }
    }
}
impl LiveInstance {
    pub fn memory(&mut self) -> &mut [u8] {
        if !self.module.header.has_memory_export || self.len == 0 {
            return &mut [];
        }
        self.look();
        // SAFETY: nothing of this module lies there, and while it runs the program doesn't
        unsafe { core::slice::from_raw_parts_mut(WINDOW as *mut u8, self.len) }
    }
}

impl Instance for LiveInstance {
    fn memory(&mut self) -> Mem<'_> {
        Mem::Here(self.memory())
    }
    fn fuel(&mut self) -> i64 {
        self.fuel
    }
    fn set_fuel(&mut self, value: i64) {
        self.fuel = value;
    }
    fn set_turn_end(&mut self, fuel: i64) {
        self.turn_end = fuel;
    }
    fn has_threads(&mut self) -> Result<bool, Stop> {
        if self.module.thread.is_some() && self.module.header.whole {
            return Err(Stop::Unsupported("wasi_ext.thread_start of a program that cannot stop".to_string()));
        }
        Ok(self.module.thread.is_some() && !self.is_called())
    }
    fn stays(&mut self) -> bool {
        self.module.header.whole || self.is_called()
    }
    fn start_thread(&mut self, tid: u32, arg: u32) {
        let line = self.module.thread.filter(|line| line & LINE_MASK != 0).unwrap_or_else(|| no());
        // It has the globals of the one that starts it, as they are now, and begins in the first frame
        let Some([_, now]) = self.thread.at else { no() };
        let Some([_, frame]) = self.module.begins else { no() };
        let at = Some([line, with(born(owner(now), false), self.number, frame)]);
        let thread = Thread { at, with: Some([tid as u64, arg as u64]), first: false, started: true, pending: None, answer: 0 };
        self.threads.insert(tid, thread);
    }
    fn call_depth(&mut self) -> Result<u64, Stop> {
        if self.is_called() {
            return depth_inside();
        }
        // A function's frame lies as many units further than its caller's as it counts for, and the one of a call of the system
        // one. The line that begins a program, or a thread, has the first
        let Some([_, frame]) = self.thread.at else { no() };
        let place = frame & ((1 << PLACE) - 1);
        Ok((place - GUEST_STACK.0) / FRAME - 1)
    }
}
impl LiveInstance {
    /// Its lines ask at every place where its turn can end.
    const CUTS: bool = true;

    /// Whether the system has called what runs.
    fn is_called(&self) -> bool {
        self.linker.as_ref().is_some_and(|linker| linker.inside)
    }

    fn instantiate(module: Rc<CompiledModule>) -> Result<Self, Stop> {
        if !module.header.segments_fit {
            return Err(Stop::Trapped);
        }
        let mut at = module.header.start_func.map(|_| module.begins.unwrap_or_else(|| no()));
        let mut number = 0;
        if let Some([_, frame]) = &mut at {
            number = owner(*frame);
            // The first instance is the first state itself, which costs nothing
            if module.taken.replace(true) {
                number = born(number, true);
                *frame = with(number, number, *frame);
            }
        }
        let thread = Thread { at, with: None, first: true, started: false, pending: None, answer: 0 };
        let mut this = Self { module, number, len: 0, fuel: 0, turn_end: -1, thread, tid: None, threads: BTreeMap::new(), linker: None };
        if at.is_some() {
            this.measure();
        }
        Ok(this)
    }
    /// Lets the window show its memory.
    fn look(&self) {
        // SAFETY: there is one thread
        unsafe {
            if SEEN != self.number {
                see(self.number);
                SEEN = self.number;
            }
        }
    }
    /// How much memory it has now. It may have as much as its module and its limit say.
    fn measure(&mut self) {
        self.look();
        let len = room(self.module.most_pages as u32) as u64 * PAGE_SIZE;
        // What lies further is out of this module's sight
        if len >= 1 << 31 {
            refuse("a process with 2 GiB of memory or more");
        }
        self.len = fit(len);
    }

    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (from, bytes) in writes {
            self.memory()[*from..*from + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(p) = &mut self.thread.pending {
            p.answer = Some(value);
        }
    }

    /// The thread whose turn it is goes on from here.
    fn turn_to(&mut self, tid: u32) {
        let was = self.tid.replace(tid);
        if was.is_none_or(|was| was == tid) {
            return;
        }
        let next = self.threads.remove(&tid).unwrap_or_else(|| no());
        let thread = core::mem::replace(&mut self.thread, next);
        if let Some(was) = was.filter(|was| *was != 0) {
            self.threads.insert(was, thread);
        }
    }

    /// The reference's `step`: on until the program ends, or until it has to let others run.
    fn step(&mut self, host: &mut CoreHost<'_>) -> Result<Option<Turn>, End> {
        self.turn_to(host.sh.schedule.thread().unwrap_or_else(|| no()));
        let how = self.go_on(host)?;
        if how == Some(Turn::Ended) {
            self.tid = Some(0);
        }
        Ok(how)
    }
    fn go_on(&mut self, host: &mut CoreHost<'_>) -> Result<Option<Turn>, End> {
        if !self.thread.started {
            self.thread.started = true;
            if self.thread.at.is_none() {
                return Err(End::Rejected);
            }
        } else if let Some(p) = self.thread.pending.take() {
            match p.answer {
                Some(value) => self.thread.answer = value,
                None => {
                    if let Some(how) = self.call(host, p.import, p.args)? {
                        return Ok(Some(how));
                    }
                }
            }
        }
        loop {
            let why = self.go();
            // It had less than it cost when it came there, so the rules had stopped it before, wherever that was
            if self.fuel < 0 {
                return Err(End::Trap { depth: 0, grow_refused: false });
            }
            match why {
                #[cfg(feature = "slices")]
                Why::Saved => no(),
                // It goes on right behind that place
                Why::Asked if host.turn_over(self) => return Ok(Some(Turn::After)),
                Why::Asked => continue,
                Why::Call(import, args) => {
                    match self.call(host, import, args)? {
                        Some(how) => return Ok(Some(how)),
                        None => continue,
                    }
                }
                // The first one's end is that of the program, and so is the last one's
                Why::Returned if !self.thread.first && !self.threads.is_empty() => return Ok(Some(Turn::Ended)),
                Why::Link(which, args) => self.thread.answer = self.link(host, which, &args)?,
                other => return Err(self.ended(other)),
            }
        }
    }
    /// How a program ends that came back for the last time.
    fn ended(&self, why: Why) -> End {
        let depth = match why {
            Why::Returned => return End::Returned,
            Why::Ended(Ended::Trapped) => 0,
            Why::Ended(Ended::TooDeep) => WASM_MAX_CALL_DEPTH + 1,
            // Whoever stopped it did so too early, and nothing else is an end
            _ => no(),
        };
        End::Trap { depth, grow_refused: false }
    }

    /// Calls the system for the program.
    fn call(&mut self, host: &mut CoreHost<'_>, import: usize, args: Vec<u64>) -> Result<Option<Turn>, End> {
        let module = self.module.clone();
        let Import { module, field, .. } = &module.imports[import];
        match host.call(self, module, field, &args) {
            Ok(value) => {
                self.thread.answer = value;
                Ok(None)
            }
            Err(Stop::Turn(how)) => {
                let answer = (*how == Turn::After).then_some(0);
                self.thread.pending = Some(Pending { import, args, answer });
                Ok(Some(*how))
            }
            Err(stop) => Err(End::Stopped(stop)),
        }
    }

    /// Runs the program from where it is until it comes back, and takes what that cost.
    fn go(&mut self) -> Why {
        let Some([line, frame]) = self.thread.at else { no() };
        // SAFETY: there is one thread
        let used = unsafe { USED };
        let most = used + self.fuel.max(0) as u64;
        give(Border::Line, &[line, frame]);
        if let Some(with) = self.thread.with.take() {
            give(Border::First, &with);
        }
        give(Border::Answer, &[self.thread.answer as u64]);
        // A turn without an end is over at a time that no run comes to, and so is one that ends beyond what the time holds
        let due = self.fuel.checked_sub(self.turn_end).filter(|_| self.turn_end >= 0);
        let due = due.map(|left| used + left.max(0) as u64).filter(|due| *due < 1 << (64 - FUEL_BIT));
        give(Border::Allowed, &[most, due.map_or(u64::MAX, |due| due << FUEL_BIT)]);
        enter();
        let [time, line, frame, why] = core::array::from_fn(|i| number(Space::Border, 8 * i as u32));
        let now = time >> FUEL_BIT;
        // SAFETY: there is one thread
        unsafe { USED = now };
        self.fuel -= (now - used) as i64;
        // Right after the line that it came from
        self.thread.at = Some([line + 1, frame]);
        self.measure();
        let arguments = |n: usize| -> Vec<u64> { (0..n as u32).map(|i| number(Space::Border, 8 * (Border::Arguments as u32 + i))).collect() };
        match why {
            0 => Why::Returned,
            ASKED => Why::Asked,
            DONE => Why::Done(arguments(2).try_into().unwrap_or_else(|_| no())),
            LINKER..CALL => {
                let which = fit(why - LINKER);
                Why::Link(which, arguments(DL_FUNCTIONS[which].1))
            }
            CALL.. => {
                let import = fit(why - CALL);
                let params = self.module.imports[import].params;
                must(params <= MOST_ARGUMENTS);
                Why::Call(import, arguments(params))
            }
            #[cfg(feature = "slices")]
            chronolog_wasm_lower::slices::SAVED => Why::Saved,
            _ => Why::Ended(Ended::ALL.into_iter().find(|e| *e as u64 == why).unwrap_or_else(|| no())),
        }
    }
}

/// Why a program came back.
enum Why {
    Returned,
    Asked,
    Ended(Ended),
    Call(usize, Vec<u64>),
    /// One of the linker's functions, by its place among them.
    Link(usize, Vec<u64>),
    /// What the linker had it call is through: what came back, and what was thrown.
    Done([u64; 2]),
    /// It stands at one of its stops, for a slice is over.
    #[cfg(feature = "slices")]
    Saved,
}

#[cfg(feature = "slices")]
mod slices;
/// The run has a proof of another one, if that is folded into its own. A run says so by its name, and nothing else counts as one here.
fn proven(_: &[u8], journal: &[u8], image: &[u8; 32]) -> bool {
    let Ok(name) = journal.try_into() else { return false };
    claim(image, name);
    true
}

#[no_mangle]
pub extern "C" fn _start() {
    #[cfg(feature = "slices")]
    slices::main();
    #[cfg(not(feature = "slices"))]
    whole();
}
/// A whole run, with all that the reference has for it.
#[cfg_attr(feature = "slices", allow(dead_code))]
fn whole() {
    let last = number(Space::Facts, 0);
    if last >= MODULES {
        refuse(&format!("a module in too high a place: a run can have modules in places 1 to {}", MODULES - 1));
    }
    // SAFETY: there is one thread
    unsafe { LAST = last as u32 };
    let ctx = Rc::new(CoreCtx { known: Default::default(), programs: Default::default() });
    let asked = bytes(Space::Request, 8, number(Space::Request, 0));
    let (mut inv, module) = Invocation::decode(&asked).unwrap_or_else(|| no());
    inv.proven = Some(proven);
    drop(asked);
    // In place of a module stands its hash
    let root = |hash: &[u8]| Digest::try_from(hash).unwrap_or_else(|_| no());
    let id = ModuleIdentity { module: root(&module) };
    let max_memory = inv.program_memory();
    let (header, mut sh, launch, stdin) = setup_by(inv, &root).unwrap_or_else(|why| refuse(&why));
    let finished = match ctx.compile(&module, max_memory, false) {
        Err(stop) => conclude(&header, &id, &mut sh, None, Err(stop)),
        Ok(program) => {
            let first = root_process(&mut sh, launch, stdin);
            let sink = first.sink;
            let (result, mut sh) = run_job(&ctx, sh, program, first, None);
            let result = result.and_then(|end| match end.signal {
                None => Ok(end.exit_code),
                Some(SIGXCPU) => Err(Stop::FuelLimit),
                Some(signal) => {
                    sh.root_signal = Some(signal);
                    Ok(128 + signal)
                }
            });
            conclude(&header, &id, &mut sh, Some(sink), result)
        }
    };
    // What the reference has no result for has no proof
    let finished = finished.unwrap_or_else(|why| refuse(&why));
    close(finished.stated.names.run);
}
/// Says the run's name, after which nothing comes.
fn close(name: Digest) {
    // Births come in the order of their numbers, and this says that there are no more
    let [from, to] = LAST_NUMBERS;
    bear(from as u32, to as u32, None);
    say(name.to_vec());
}
