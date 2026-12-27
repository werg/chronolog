//! The system of a run whose programs are proved as WebAssembly: this module comes first, starts the program, answers its calls, and says the run's name (docs/RUN_STATEMENT.md).
//!
//! What calls do is the reference's own code (`proofs/system/core`), and so is the loop over processes, turns and ends, which `build.rs` takes from the reference's executor. Here is what an instance of a program is:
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

use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Spawner, Stop, Turn, SIGXCPU};
use chronolog_wasi_proof_core::meter::{DL_FUNCTIONS, WASM_MAX_CALL_DEPTH};
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude, root_process, setup_by, End};
use chronolog_wasm_lower::program::{ASKED, Border, DONE, Ended, Space, CALL, FUEL_BIT, LAST_NUMBERS, LINKER, MEMORY, MOST_ARGUMENTS, OWNER, OWNER_MASK};
use linker::{Linkable, Linker};
use runtime::{bear, bytes, claim, enter, give, must, no, number, room, say, see};

const PAGE_SIZE: u64 = 65_536;
const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;
/// The memory of the program lies from here on, as this module sees it.
const WINDOW: usize = 1 << 31;

type Digest = [u8; 32];

#[derive(Clone, Default)]
struct ExecCounters {
    forks: u64,
}

/// A call that a program can make.
struct Import {
    module: String,
    field: String,
    params: usize,
}
/// What the verifier says of a module, whatever memory it may have.
struct Known {
    hash: Digest,
    /// Whether the rules take it in at all.
    admitted: bool,
    header: Header,
    /// The same for a program that another starts.
    whole_as_child: bool,
    has_memory: bool,
    pages: [u64; 2],
    /// Where it begins, if its lines are there.
    begins: Option<[u64; 2]>,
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
    most_pages: u64,
    begins: Option<[u64; 2]>,
    taken: Rc<Cell<bool>>,
    imports: Rc<Vec<Import>>,
    linkable: Linkable,
}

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
    fn known(&mut self) -> Known {
        let hash = bytes(Space::Facts, self.0, 32).try_into().unwrap_or_else(|_| no());
        self.0 += 32;
        let flags = self.word();
        let flag = |i: u32| flags >> i & 1 != 0;
        let pages = [self.word(), self.word()];
        let begins = [self.word(), self.word()];
        let table = self.word();
        let imports = (0..self.word())
            .map(|_| Import { module: self.text(), field: self.text(), params: self.word() as usize })
            .collect();
        let more = self.word() as u32;
        let linkable = Linkable(self.0);
        self.0 += more;
        Known {
            hash,
            admitted: flag(0),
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
            taken: Rc::default(),
            pages,
            imports: Rc::new(imports),
            linkable,
        }
    }
}

struct CoreCtx {
    known: Vec<Known>,
    programs: RefCell<BTreeMap<usize, Result<Rc<CompiledModule>, Stop>>>,
    counters: RefCell<ExecCounters>,
}
impl CoreCtx {
    /// What the reference's compiler says of a module that may have so much memory.
    fn compile(&self, hash: &[u8], memory: u64, child: bool) -> Result<Rc<CompiledModule>, Stop> {
        // A program that nobody says anything about has no proof
        let of = self.known.iter().find(|k| k.hash == hash).unwrap_or_else(|| no());
        // Of a library nobody says how it would do as a program
        must(!of.linkable.only_library());
        let ([first, most], limit) = (of.pages, memory / PAGE_SIZE);
        if !of.admitted || of.has_memory && first > limit {
            return Err(Stop::ModuleRejected);
        }
        // One that says no maximum looks like one that says all there is, and may have more than that by such a limit
        must(!of.has_memory || limit <= 1 << 16 || most < 1 << 16);
        let whole = if child { of.whole_as_child } else { of.header.whole };
        Ok(Rc::new(CompiledModule {
            header: Header { whole, ..of.header.clone() },
            most_pages: most.min(limit),
            begins: of.begins,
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

trait HostDispatch {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop>;
    /// The program has used its turn, at a place where it can stop. Whether it does.
    fn turn_over(&mut self, inst: &mut dyn Instance) -> bool;
}

/// A call that has to wait for others, and its answer once there is one.
struct Pending {
    import: usize,
    args: Vec<u64>,
    answer: Option<u32>,
}

/// A program that runs. Its slots, globals, tables and memory are cells of the machine.
struct LiveInstance {
    module: Rc<CompiledModule>,
    /// Whose slots and globals, and whose memory: it is alone with both.
    number: u32,
    /// Bytes of memory that it has.
    len: usize,
    fuel: i64,
    /// Its turn is over once no more fuel than this is left.
    turn_end: i64,
    /// Where it goes on, and with which frame. Nothing if it has no function to begin with.
    at: Option<[u64; 2]>,
    started: bool,
    pending: Option<Pending>,
    answer: u32,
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
    must((number as u64) < LAST_NUMBERS[0]);
    // Times before the run are as many as there are numbers, so each has one that nobody else reads at
    bear(from, number, first.then_some(number));
    number
}
/// The word of a frame like this one, with another number.
fn with(number: u32, frame: u64) -> u64 {
    let was = (frame & OWNER_MASK) >> OWNER;
    let change = was ^ number as u64;
    frame ^ change << OWNER ^ change << MEMORY
}

impl Clone for LiveInstance {
    fn clone(&self) -> Self {
        let pending = self.pending.as_ref();
        let pending = pending.map(|p| Pending { import: p.import, args: p.args.clone(), answer: p.answer });
        let number = if self.at.is_some() { born(self.number, false) } else { self.number };
        let at = self.at.map(|[line, frame]| [line, with(number, frame)]);
        // The reference doesn't fork a program that has asked the linker for anything
        must(self.linker.is_none());
        let Self { len, fuel, turn_end, started, answer, .. } = *self;
        Self { module: self.module.clone(), number, at, pending, len, fuel, turn_end, started, answer, linker: None }
    }
}
impl Instance for LiveInstance {
    fn memory(&mut self) -> &mut [u8] {
        if !self.module.header.has_memory_export || self.len == 0 {
            return &mut [];
        }
        self.look();
        // SAFETY: nothing of this module lies there, and while it runs the program doesn't
        unsafe { core::slice::from_raw_parts_mut(WINDOW as *mut u8, self.len) }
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
}
impl LiveInstance {
    /// Its lines ask at every place where its turn can end.
    const CUTS: bool = true;

    fn instantiate(module: Rc<CompiledModule>) -> Result<Self, Stop> {
        if !module.header.segments_fit {
            return Err(Stop::Trapped);
        }
        let mut at = module.header.start_func.map(|_| module.begins.unwrap_or_else(|| no()));
        let mut number = 0;
        if let Some([_, frame]) = &mut at {
            number = ((*frame & OWNER_MASK) >> OWNER) as u32;
            // The first instance is the first state itself, which costs nothing
            if module.taken.replace(true) {
                number = born(number, true);
                *frame = with(number, *frame);
            }
        }
        let mut this = Self { module, number, len: 0, fuel: 0, turn_end: -1, at, started: false, pending: None, answer: 0, linker: None };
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
        must(len < 1 << 31);
        self.len = len as usize;
    }

    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (from, bytes) in writes {
            self.memory()[*from..*from + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(p) = &mut self.pending {
            p.answer = Some(value);
        }
    }

    /// The reference's `step`: on until the program ends, or until it has to let others run.
    fn step(&mut self, host: &mut CoreHost<'_>, _: &mut ExecCounters) -> Result<Option<Turn>, End> {
        if !self.started {
            self.started = true;
            if self.at.is_none() {
                return Err(End::Rejected);
            }
        } else if let Some(p) = self.pending.take() {
            match p.answer {
                Some(value) => self.answer = value,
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
                // It goes on right behind that place
                Why::Asked if host.turn_over(self) => return Ok(Some(Turn::After)),
                Why::Asked => continue,
                Why::Call(import, args) => {
                    match self.call(host, import, args)? {
                        Some(how) => return Ok(Some(how)),
                        None => continue,
                    }
                }
                Why::Link(which, args) => self.answer = self.link(host, which, &args)?,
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
                self.answer = value;
                Ok(None)
            }
            Err(Stop::Turn(how)) => {
                let answer = (*how == Turn::After).then_some(0);
                self.pending = Some(Pending { import, args, answer });
                Ok(Some(*how))
            }
            Err(stop) => Err(End::Stopped(stop)),
        }
    }

    /// Runs the program from where it is until it comes back, and takes what that cost.
    fn go(&mut self) -> Why {
        let Some([line, frame]) = self.at else { no() };
        // SAFETY: there is one thread
        let used = unsafe { USED };
        let most = used + self.fuel.max(0) as u64;
        give(Border::Line, &[line, frame]);
        give(Border::Answer, &[self.answer as u64]);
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
        self.at = Some([line + 1, frame]);
        self.measure();
        let arguments = |n: usize| -> Vec<u64> { (0..n as u32).map(|i| number(Space::Border, 8 * (Border::Arguments as u32 + i))).collect() };
        match why {
            0 => Why::Returned,
            ASKED => Why::Asked,
            DONE => Why::Done(arguments(2).try_into().unwrap_or_else(|_| no())),
            LINKER..CALL => {
                let which = (why - LINKER) as usize;
                Why::Link(which, arguments(DL_FUNCTIONS[which].1))
            }
            CALL.. => {
                let import = (why - CALL) as usize;
                let params = self.module.imports[import].params;
                must(params <= MOST_ARGUMENTS);
                Why::Call(import, arguments(params))
            }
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
}

include!(concat!(env!("OUT_DIR"), "/job.rs"));

/// The run has a proof of another one, if that is folded into its own. A run says so by its name, and nothing else counts as one here.
fn proven(_: &[u8], journal: &[u8], image: &[u8; 32]) -> bool {
    let Ok(name) = journal.try_into() else { return false };
    claim(image, name);
    true
}

#[no_mangle]
pub extern "C" fn _start() {
    let mut facts = Facts(0);
    let known: Vec<Known> = (0..facts.word()).map(|_| facts.known()).collect();
    // SAFETY: there is one thread
    unsafe { LAST = known.len() as u32 };
    let ctx = Rc::new(CoreCtx { known, programs: Default::default(), counters: Default::default() });
    let asked = bytes(Space::Request, 8, number(Space::Request, 0));
    let (mut inv, module) = Invocation::decode(&asked).unwrap_or_else(|| no());
    inv.proven = Some(proven);
    drop(asked);
    // In place of a module stands its hash
    let root = |hash: &[u8]| Digest::try_from(hash).unwrap_or_else(|_| no());
    let id = ModuleIdentity { module: root(&module) };
    let max_memory = inv.program_memory();
    let Ok((header, mut sh, launch, stdin)) = setup_by(inv, &root) else { no() };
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
    let Ok(finished) = finished else { no() };
    // Births come in the order of their numbers, and this says that there are no more
    let [from, to] = LAST_NUMBERS;
    bear(from as u32, to as u32, None);
    say(finished.stated.names.run.to_vec());
}
