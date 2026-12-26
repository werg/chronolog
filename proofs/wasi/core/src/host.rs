//! The provable `wasi-proc-v3` host: a line-for-line port of the import handlers in
//! `runSingleWasmInstance` (`packages/materializer/src/wasi-proc-v3.ts`) and `WasiExt`
//! (`wasi-ext.ts`), profile `posix/v1`.
//!
//! One run is a process tree. [`Shared`] is the run: the fuel meter, the file namespace
//! ([`crate::vfs`]), open file descriptions, pipe namespaces, captured output, the package
//! programs, staged topic writes and the log, account and query reads. [`Process`] is one Wasm
//! instance: its arguments, environment, descriptor table and children. A child started with
//! `wasi_ext.posix_spawn` or `chronolog_proc.spawn` runs to completion inside the parent's call,
//! through [`Spawner`], exactly as the runtime runs it.
//!
//! Outside the profile (stops with [`Stop::Unsupported`]; the prover refuses instead of proving a
//! different program): files inside `/pkg/<name>`, the log as files (`/src` and the like, and
//! `/dev/chronolog`), `cas_get`/`cas_put`, `deflate_raw`/`inflate_raw`,
//! sockets, `map_shared`, `poll_oneoff`, spawning a CAS program by reference, and JSON numbers that are
//! not safe integers.

use crate::json::{decode_utf8, js_cmp, Json, ParseError};
use crate::schedule::{PROCESS_PIPE_ATOMIC, Blocked, End as PipeSide, Pick, PipeEnd, ProcessEnd, ProcessSchedule};
use crate::vfs::{self, NodeKind, Stat, Vfs};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use sha2::Digest;

pub const HOST_CALL_FUEL: u64 = 1;
pub const HOST_BYTES_PER_FUEL: u64 = 32 * 1024;
pub const MAX_STDIO_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SPAWN_DEPTH: u32 = 16;
const MAX_SPAWN_COUNT: u32 = 128;
const MAX_FDS: i32 = 1024;
const MAX_ENDPOINTS: usize = 8192;

const ERRNO_SUCCESS: u32 = 0;
const ERRNO_ACCES: u32 = 2;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_BADF: u32 = 8;
const ERRNO_CHILD: u32 = 12;
const ERRNO_SRCH: u32 = 71;
const ERRNO_DEADLK: u32 = 16;
const ERRNO_EXIST: u32 = 20;
const ERRNO_FAULT: u32 = 21;
const ERRNO_FBIG: u32 = 22;
const ERRNO_ILSEQ: u32 = 25;
const ERRNO_INVAL: u32 = 28;
const ERRNO_MFILE: u32 = 33;
const ERRNO_NOENT: u32 = 44;
const ERRNO_NOSPC: u32 = 51;
const ERRNO_NOSYS: u32 = 52;
const ERRNO_NOTDIR: u32 = 54;
const ERRNO_PERM: u32 = 63;
const ERRNO_NOTTY: u32 = 59;
const ERRNO_PIPE: u32 = 64;
const ERRNO_ROFS: u32 = 69;
const FILETYPE_UNKNOWN: u8 = 0;
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const FILETYPE_SYMBOLIC_LINK: u8 = 7;

/// The engine side of a running instance: linear memory and the injected fuel global.
pub trait Instance {
    fn memory(&mut self) -> &mut [u8];
    fn fuel(&mut self) -> i64;
    fn set_fuel(&mut self, value: i64);
    /// Whether the program can start threads (`docs/THREADS.md`), on an engine that knows them.
    fn has_threads(&mut self) -> Result<bool, Stop> {
        unsupported("wasi_ext.thread_start (the reference image proves runs with threads)")
    }
    /// The thread `tid` begins, with a copy of the globals: `wasi_thread_start(tid, arg)`.
    fn start_thread(&mut self, _tid: u32, _arg: u32) {}
}

/// Runs a job inside a call (`chronolog_proc.spawn`) on the same engine.
pub trait Spawner {
    /// Run `executables[exe]` as `child` and what it starts, with the running budget: how it ended. `caller`: the
    /// budget of the process that asked.
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop>;
}

/// The signal that stops a program which used its fuel budget, as `RLIMIT_CPU` does on Linux.
pub const SIGXCPU: i32 = 24;

/// Why a host call did not return to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// `proc_exit(code)`.
    Exit(i32),
    /// `FuelExhaustedError`.
    FuelExhausted,
    /// `ProgramFuelLimitError`: a process used its program's fuel budget. The process whose
    /// package set the budget stops with `SIGXCPU`; at the root the run ends as `FuelExhausted`.
    FuelLimit,
    /// `WasmStackExhaustedError` from a child.
    StackExhausted,
    /// A child's guest trap propagating through the parent's call (the engine's `RuntimeError`).
    Trapped,
    /// `WasmModuleRejectedError` (a child module the rewriter refused or without `_start`).
    ModuleRejected,
    /// Nobody can go on (`WasiDeadlockError`).
    Deadlock,
    /// The process stops for others (`ProcessTurn.stop`), which the job goes on with.
    Turn(Box<Turn>),
    /// The runtime would serve this import from state the `posix/v1` profile does not model.
    Unsupported(String),
    /// What the program passed cannot be used (`GuestCallError`): its call answers `errno`
    /// (`refusingCalls`). `read`: how many of its bytes were looked at to find out.
    Refused { errno: u32, read: u64 },
    /// The runtime would throw a host error, which is not an outcome.
    Fault(String),
}

/// Why a process stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Turn {
    /// It waits, and then makes the call again.
    Again,
    /// It goes on after the call.
    After,
    /// Its thread has ended, and others go on.
    Ended,
    Fork { pid_out: u32 },
    Start { exe: usize, launch: Launch, table: Table, max_fuel: Option<u64>, pid_out: u32 },
    /// `proc_exec`: the program takes the place of the one that called.
    Exec { exe: usize, launch: Launch, table: Table, max_fuel: Option<u64> },
}

/// What a poll finds.
enum Polled {
    Answers(u32),
    /// Nothing yet, but the end of so many nanoseconds, the only thing it waits for; `None`: nothing will ever be there.
    Waits(Option<u128>),
}

fn turn<T>(how: Turn) -> Result<T, Stop> {
    Err(Stop::Turn(Box::new(how)))
}

impl Stop {
    /// How a stop ends a run of an engine that has one process, and can start no other.
    pub fn alone(self) -> Stop {
        match self {
            Stop::Turn(how) if *how == Turn::Again => Stop::Deadlock,
            Stop::Turn(_) => Stop::Unsupported("a child process in a jet (the reference image proves runs with children)".into()),
            other => other,
        }
    }
}

type HostResult = Result<u32, Stop>;

/// A place outside the program's memory.
fn outside<T>() -> Result<T, Stop> {
    Err(Stop::Refused { errno: ERRNO_FAULT, read: 0 })
}

fn unsupported<T>(what: &str) -> Result<T, Stop> {
    Err(Stop::Unsupported(String::from(what)))
}

// --- Program and witness inputs -----------------------------------------------------------

/// A package's per-program limits (`tool.limits`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub max_memory_bytes: Option<u64>,
    pub max_fuel: Option<u64>,
}

impl Limits {
    pub fn is_empty(&self) -> bool {
        self.max_memory_bytes.is_none() && self.max_fuel.is_none()
    }
}

/// One resolved package program a child may run (`resolveProgram(ref, bin)`).
#[derive(Clone, Debug, Default)]
pub struct Executable {
    pub package: String,
    pub bin: String,
    pub module: Vec<u8>,
    /// The package's `tool.env` defaults.
    pub env: Vec<(String, String)>,
    /// The package's `tool.limits`.
    pub limits: Limits,
}

/// The fuel a program may use, itself and what it starts (`FuelBudget`): within the budget `above` it.
pub(crate) struct Budget {
    left: u64,
    above: Option<usize>,
}

/// A recorded user lookup answer: `null`, one account or the account list.
#[derive(Clone, Debug, PartialEq)]
pub enum UserAnswer {
    None,
    One(String, i64),
    All(Vec<(String, i64)>),
}

impl UserAnswer {
    fn user(u: &str, uid: i64, sorted: bool) -> Json {
        let (user, id) = ((String::from("user"), Json::Str(String::from(u))), (String::from("uid"), Json::Int(uid)));
        Json::Object(if sorted { alloc::vec![id, user] } else { alloc::vec![user, id] })
    }
    /// The value as `wasiProcUsers` builds it (`{user, uid}` insertion order) or canonical.
    pub fn json(&self, sorted: bool) -> Json {
        match self {
            UserAnswer::None => Json::Null,
            UserAnswer::One(u, id) => Self::user(u, *id, sorted),
            UserAnswer::All(list) => Json::Array(list.iter().map(|(u, id)| Self::user(u, *id, sorted)).collect()),
        }
    }
}

// --- Descriptions, pipes, output ----------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdKind {
    Stdin,
    Stdout,
    Stderr,
    Preopen,
    File,
    Dir,
    Device,
}

/// The descriptor by which a program's libc reaches every absolute path.
const ROOT_FD: i32 = 3;
const ALL_RIGHTS: u64 = 0x1fff_ffff;
const RIGHT_FD_WRITE: u64 = 0x40;

/// An open file description (`OpenFd`), shared by every descriptor that refers to it.
pub struct OpenFd {
    /// The descriptors of all processes that refer to it.
    refs: u32,
    kind: FdKind,
    path: String,
    writable: bool,
    append: bool,
    offset: i64,
    data: Rc<Vec<u8>>,
    /// A drive file as the run found it, which no write has changed yet: `PagedFile`'s base.
    base: bool,
    package_dir: Option<Vec<vfs::DirItem>>,
    /// Which file it is: descriptions with the same number share its content.
    file: usize,
    /// The file was removed or replaced: what is written now shows in no path.
    detached: bool,
}

impl OpenFd {
    fn new(kind: FdKind, path: &str, writable: bool, append: bool, data: Vec<u8>) -> OpenFd {
        OpenFd { refs: 1, kind, path: String::from(path), writable, append, offset: 0, data: Rc::new(data), base: false, package_dir: None, file: 0, detached: false }
    }
    /// The root directory, which a program has open at 3 when it starts.
    fn root() -> OpenFd {
        OpenFd::new(FdKind::Preopen, "/", true, false, Vec::new())
    }
    /// Whether it has the file at `path` open.
    fn opens(&self, path: &str) -> bool {
        self.refs > 0 && self.kind == FdKind::File && !self.detached && self.path == path
    }
    fn size(&self) -> u64 {
        self.data.len() as u64
    }
}

/// An end of a pipe of the job's schedule, which has its bytes.
struct Endpoint {
    at: PipeEnd,
    refs: u32,
}

/// `LocalNetwork`: the pipe ends the descriptors of a job's processes name.
pub struct Net {
    endpoints: BTreeMap<u32, Endpoint>,
    next_id: u32,
    /// `FileLocks`: the descriptions that hold a lock, by index, and whether it is exclusive.
    locks: BTreeMap<usize, bool>,
}

impl Net {
    fn new() -> Net {
        Net { endpoints: BTreeMap::new(), next_id: 1, locks: BTreeMap::new() }
    }
    fn create(&mut self, at: PipeEnd) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.endpoints.insert(id, Endpoint { at, refs: 1 });
        id
    }
    fn release(&mut self, id: u32) {
        let ep = self.endpoints.get_mut(&id).expect("endpoint");
        ep.refs -= 1;
        if ep.refs == 0 {
            self.endpoints.remove(&id);
        }
    }
}

#[derive(Default)]
pub(crate) struct Sink {
    stdout: Vec<u8>,
    stdout_total: u64,
    stderr: Vec<u8>,
    stderr_total: u64,
}

/// `ExtDescriptors`: a process's descriptor table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    files: BTreeMap<i32, usize>,
    handles: BTreeMap<i32, u32>,
    /// The pipe ends that answer `EAGAIN` instead of waiting (`O_NONBLOCK`).
    nonblock: BTreeSet<i32>,
    net: usize,
    pub pid: i32,
    pub ppid: i32,
}

impl Table {
    fn free(&self, start: i32) -> i32 {
        (start.max(0)..MAX_FDS).find(|fd| !self.files.contains_key(fd) && !self.handles.contains_key(fd)).unwrap_or(-1)
    }
    fn open_slot(&self, next_fd: i32) -> i32 {
        let slot = self.free(next_fd);
        if slot < 0 && next_fd > 4 {
            self.free(4)
        } else {
            slot
        }
    }
}

// --- The run ------------------------------------------------------------------------------

/// Everything one run shares across its process tree.
#[derive(Default)]
pub struct Shared {
    pub limit: u64,
    pub(crate) remaining: u64,
    /// The time the run slept through, counted in work.
    pub(crate) slept: u64,
    pub(crate) exhausted: bool,
    pub wasm_ops: u64,
    pub time_ms: i64,
    pub intent_id: String,
    pub max_memory_bytes: u64,
    pub(crate) budgets: Vec<Budget>,
    /// Whose budget is used now, the fuel there was when that began, and what of it the process has to leave.
    pub budget: Option<usize>,
    pub(crate) budget_from: u64,
    pub floor: u64,
    pub vfs: Vfs,
    pub(crate) descs: Vec<OpenFd>,
    pub(crate) nets: Vec<Net>,
    pub(crate) sinks: Vec<Sink>,
    /// The descriptor's package map (`name → ref`).
    pub packages: Vec<(String, String)>,
    pub executables: Vec<Executable>,
    pub(crate) spawn_count: u32,
    pub writes_allowed: Vec<String>,
    /// The run's first process was started with `UID=0`: it writes files whatever their mode.
    pub superuser: bool,
    /// Staged topic writes, in first-write topic order.
    pub staged: Vec<(String, Vec<Json>)>,
    pub queries_log: bool,
    /// Recorded topic query answers by `canonicalJson([topic, query])`.
    pub answers: BTreeMap<String, Json>,
    pub log_reads: Vec<Json>,
    pub(crate) log_seen: BTreeSet<String>,
    pub users: BTreeMap<String, UserAnswer>,
    pub user_reads: BTreeMap<String, String>,
    /// Of the job that runs.
    pub schedule: ProcessSchedule,
}

impl Shared {
    pub fn used(&self) -> u64 {
        self.limit - self.remaining
    }
    /// The time of the run, counted in work (`RunTime`): what it has done and what it slept through.
    pub fn now(&self) -> u64 {
        self.used() + self.slept
    }
    /// Sleeps until `due`. Beyond some 34 days the clock no longer follows, as the runtime could not count on exactly.
    fn reach(&mut self, due: u64) {
        self.slept = self.slept.max(due.min(1 << 52).saturating_sub(self.used()));
    }
    /// The time in so many nanoseconds.
    fn after(&self, nanoseconds: u128) -> u64 {
        let due = u128::from(self.now()) + (nanoseconds * WORK_PER_SECOND).div_ceil(1_000_000_000);
        due.min(crate::json::MAX_SAFE_INTEGER as u128) as u64
    }
    /// Whether it is `due`, as it is at once where nobody else can go on.
    fn over(&mut self, due: u64) -> bool {
        let alone = !self.schedule.contended();
        if alone {
            self.reach(due);
        }
        alone || self.now() >= due
    }
    /// Who runs now.
    pub fn next(&mut self) -> Pick {
        let mut now = self.now();
        let pick = self.schedule.next(&mut now);
        self.reach(now);
        pick
    }
    /// What a clock shows, in nanoseconds: 0 the time, 1 the time since the run began, the others that of the work it has done.
    fn clock(&self, id: u32) -> u64 {
        let nanoseconds = |work: u64| (u128::from(work) * 1_000_000_000 / WORK_PER_SECOND) as u64;
        match id {
            0 => (self.time_ms.wrapping_mul(1_000_000) as u64).wrapping_add(nanoseconds(self.now())),
            1 => nanoseconds(self.now()),
            _ => nanoseconds(self.used()),
        }
    }
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
        self.remaining = limit;
        self.budget_from = limit;
    }

    /// `wasiProgramMemory`: a program's memory maximum, at most the descriptor's cap.
    pub fn program_memory(&self, limits: &Limits) -> u64 {
        limits.max_memory_bytes.unwrap_or(self.max_memory_bytes).min(self.max_memory_bytes)
    }

    /// A budget of `max_fuel` within `above`, or `above`.
    pub fn within(&mut self, above: Option<usize>, max_fuel: Option<u64>) -> Option<usize> {
        match max_fuel {
            None => above,
            Some(left) => {
                self.budgets.push(Budget { left, above });
                Some(self.budgets.len() - 1)
            }
        }
    }
    /// The budgets a process with `budget` uses, the innermost first.
    pub fn budgets(&self, budget: Option<usize>) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(budget, |&b| self.budgets[b].above)
    }
    /// Counts the fuel used since the last call for whoever ran, and lets a process with `budget` run from here on.
    pub fn run_for(&mut self, budget: Option<usize>) {
        let used = self.budget_from - self.remaining;
        for b in self.budgets(self.budget).collect::<Vec<_>>() {
            self.budgets[b].left = self.budgets[b].left.saturating_sub(used);
        }
        let left = self.budgets(budget).map(|b| self.budgets[b].left).min();
        self.floor = left.map_or(0, |left| self.remaining.saturating_sub(left));
        (self.budget, self.budget_from) = (budget, self.remaining);
    }
    /// The outermost of the budgets a process with `budget` uses that is used up.
    pub fn used_up(&self, budget: Option<usize>) -> Option<usize> {
        self.budgets(budget).filter(|&b| self.budgets[b].left == 0).last()
    }

    /// How a process that ran out of its fuel ends: its budget's end, or the run's.
    pub fn exhausted(&self) -> Stop {
        if self.floor > 0 {
            Stop::FuelLimit
        } else {
            Stop::FuelExhausted
        }
    }

    /// What is left of the running process's budget.
    fn left(&self) -> u64 {
        self.remaining.saturating_sub(self.floor)
    }

    /// `FuelMeter.chargeResource('wasmOps', delta)`.
    pub(crate) fn charge_ops(&mut self, delta: u64) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::FuelExhausted);
        }
        self.wasm_ops += delta;
        if delta > self.remaining {
            self.remaining = 0;
            self.exhausted = true;
            return Err(Stop::FuelExhausted);
        }
        self.remaining -= delta;
        Ok(())
    }
    /// `chargeOps`: instructions' worth of work within the running budget.
    pub fn charge_work(&mut self, ops: u64) -> Result<(), Stop> {
        let left = self.left();
        self.charge_ops(if self.floor > 0 { ops.min(left) } else { ops })?;
        if ops > left { Err(self.exhausted()) } else { Ok(()) }
    }
    /// `FuelMeter.charge(units)`.
    fn charge(&mut self, units: u64) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::FuelExhausted);
        }
        if units > self.remaining {
            self.remaining = 0;
            self.exhausted = true;
            return Err(Stop::FuelExhausted);
        }
        self.remaining -= units;
        Ok(())
    }
    /// `syncFuelFromWasm`: settle the instructions the guest metered since the last host call.
    /// A process that used its own budget is charged exactly that budget.
    pub fn sync_from(&mut self, inst: &mut dyn Instance) -> Result<(), Stop> {
        let rem = inst.fuel();
        let cap = self.left() as i64;
        if rem >= cap {
            return Ok(());
        }
        if rem < 0 && self.floor > 0 {
            self.charge_ops(cap as u64)?;
            return Err(self.exhausted());
        }
        self.charge_ops((cap as i128 - rem as i128) as u64)
    }
    /// `syncFuelToWasm`.
    pub fn sync_to(&mut self, inst: &mut dyn Instance) {
        inst.set_fuel(self.left() as i64);
    }
    /// `chargeUnits`: a charge within the running budget.
    fn charge_units(&mut self, units: u64) -> Result<(), Stop> {
        let left = self.left();
        if self.floor > 0 && units > left {
            if left > 0 {
                self.charge(left)?;
            }
            return Err(self.exhausted());
        }
        self.charge(units)
    }
    fn charge_host(&mut self, inst: &mut dyn Instance, bytes: u64) -> Result<(), Stop> {
        self.charge_call(inst, bytes, 0)
    }
    /// `chargeHost(bytes, items)`: a call, the bytes it moves and the list it walks.
    fn charge_call(&mut self, inst: &mut dyn Instance, bytes: u64, items: u64) -> Result<(), Stop> {
        let extra = if bytes > 0 { HOST_CALL_FUEL + bytes / HOST_BYTES_PER_FUEL } else { 0 };
        self.pay(inst, HOST_CALL_FUEL + extra + list_fuel(items))
    }
    fn pay(&mut self, inst: &mut dyn Instance, units: u64) -> Result<(), Stop> {
        if units == 0 {
            return Ok(());
        }
        self.sync_from(inst)?;
        self.charge_units(units)?;
        self.sync_to(inst);
        Ok(())
    }

    fn output(&mut self, sink: usize, stdout: bool, chunk: &[u8]) {
        let s = &mut self.sinks[sink];
        let (buf, total) = if stdout { (&mut s.stdout, &mut s.stdout_total) } else { (&mut s.stderr, &mut s.stderr_total) };
        if *total + chunk.len() as u64 <= MAX_STDIO_BYTES {
            buf.extend_from_slice(chunk);
        }
        *total += chunk.len() as u64;
    }

    pub fn sink_output(&self, sink: usize) -> (&[u8], &[u8]) {
        (&self.sinks[sink].stdout, &self.sinks[sink].stderr)
    }

    fn package_ref(&self, name: &str) -> Option<&str> {
        self.packages.iter().find(|(n, _)| n == name).map(|(_, r)| r.as_str())
    }

    /// `resolveProgram(ref, bin)` from the recorded executables.
    fn resolve(&self, package: &str, bin: &str) -> Result<usize, Stop> {
        self.executables
            .iter()
            .position(|e| e.package == package && e.bin == bin)
            .ok_or_else(|| Stop::Fault(alloc::format!("WITNESS_MISSING: executable {package} {bin}")))
    }

    fn new_sink(&mut self) -> usize {
        self.sinks.push(Sink::default());
        self.sinks.len() - 1
    }

    /// The `/` preopen and standard streams of a fresh descriptor namespace.
    fn fresh_table(&mut self, stdin: Vec<u8>) -> Table {
        let base = self.descs.len();
        self.descs.push(OpenFd::new(FdKind::Stdin, "/dev/stdin", false, false, stdin));
        self.descs.push(OpenFd::new(FdKind::Stdout, "/dev/stdout", true, true, Vec::new()));
        self.descs.push(OpenFd::new(FdKind::Stderr, "/dev/stderr", true, true, Vec::new()));
        self.descs.push(OpenFd::root());
        self.nets.push(Net::new());
        let files = (0..4).map(|fd| (fd, base + fd as usize)).collect();
        Table { files, handles: BTreeMap::new(), nonblock: BTreeSet::new(), net: self.nets.len() - 1, pid: 1, ppid: 0 }
    }

    /// `FileLocks.take`: flock's operations on the description `desc`; with 16, whether it could be taken.
    fn lock(&mut self, net: usize, desc: usize, op: i32) -> u32 {
        let locks = &mut self.nets[net].locks;
        if op == 8 {
            locks.remove(&desc);
            return ERRNO_SUCCESS;
        }
        let exclusive = op & 2 != 0;
        let path = &self.descs[desc].path;
        if locks.iter().any(|(&holder, &holds)| holder != desc && (exclusive || holds) && &self.descs[holder].path == path) {
            return ERRNO_AGAIN;
        }
        if op & 16 == 0 {
            locks.insert(desc, exclusive);
        }
        ERRNO_SUCCESS
    }

    /// The file at `path` was removed or replaced: what comes there is another, which nothing holds.
    fn unlock_path(&mut self, net: usize, path: &str) {
        let descs = &self.descs;
        self.nets[net].locks.retain(|&desc, _| descs[desc].path != path);
    }

    fn endpoint(&self, table: &Table, fd: i32) -> Option<&Endpoint> {
        self.nets[table.net].endpoints.get(table.handles.get(&fd)?)
    }

    fn close(&mut self, table: &mut Table, fd: i32) -> u32 {
        match table.handles.remove(&fd) {
            Some(id) => {
                let at = self.nets[table.net].endpoints[&id].at;
                self.nets[table.net].release(id);
                table.nonblock.remove(&fd);
                self.schedule.close(table.pid as u32, at);
                ERRNO_SUCCESS
            }
            None => {
                if let Some(desc) = table.files.remove(&fd) {
                    self.descs[desc].refs -= 1;
                    // With its last descriptor a description gives up its lock
                    if self.descs[desc].refs == 0 {
                        self.nets[table.net].locks.remove(&desc);
                    }
                    ERRNO_SUCCESS
                } else {
                    ERRNO_BADF
                }
            }
        }
    }

    fn dup2(&mut self, table: &mut Table, from: i32, to: i32) -> u32 {
        let file = table.files.get(&from).copied();
        let id = table.handles.get(&from).copied();
        if !(0..MAX_FDS).contains(&to) || (file.is_none() && id.is_none()) {
            return ERRNO_BADF;
        }
        if from == to {
            return ERRNO_SUCCESS;
        }
        self.close(table, to);
        match (file, id) {
            (Some(f), _) => {
                self.descs[f].refs += 1;
                table.files.insert(to, f);
            }
            (None, Some(id)) => {
                let ep = self.nets[table.net].endpoints.get_mut(&id).expect("endpoint");
                ep.refs += 1;
                let at = ep.at;
                table.handles.insert(to, id);
                self.schedule.open(table.pid as u32, at);
            }
            _ => {}
        }
        ERRNO_SUCCESS
    }

    pub fn pipe_ends(&self, table: &Table) -> Vec<PipeEnd> {
        table.handles.values().map(|id| self.nets[table.net].endpoints[id].at).collect()
    }

    pub fn close_handles(&mut self, table: &mut Table) {
        let held = table.handles.keys().chain(table.files.keys()).copied().collect::<Vec<i32>>();
        for fd in held {
            self.close(table, fd);
        }
    }

    /// `table.inherit(pid)`: the slots are copied; every endpoint gains a reference.
    fn inherit(&mut self, table: &Table, pid: i32) -> Table {
        for id in table.handles.values() {
            self.nets[table.net].endpoints.get_mut(id).expect("endpoint").refs += 1;
        }
        for &desc in table.files.values() {
            self.descs[desc].refs += 1;
        }
        Table { files: table.files.clone(), handles: table.handles.clone(), nonblock: BTreeSet::new(), net: table.net, pid, ppid: table.pid }
    }

    /// `table.replacement()`: the table of the program that takes this process's place.
    fn replacement(&mut self, table: &Table) -> Table {
        let mut next = self.inherit(table, table.pid);
        (next.ppid, next.nonblock) = (table.ppid, table.nonblock.clone());
        next
    }

    fn askable(&self, topic: &str) -> bool {
        self.staged.iter().any(|(t, _)| t == topic)
    }

    /// `askTopic(topic, query)`.
    fn ask_topic(&mut self, topic: &str, query: Json) -> Result<Json, Stop> {
        let error = |e: &str| Json::Object(alloc::vec![(String::from("error"), Json::Str(String::from(e)))]);
        if !self.queries_log {
            return Ok(error("PROC_LOG_QUERY_DISABLED"));
        }
        if self.askable(topic) {
            return Ok(error("vm:read_after_write"));
        }
        let key = Json::Array(alloc::vec![Json::Str(String::from(topic)), query.clone()]).canonical_string();
        canonical_limits(&key)?;
        let ans = self.answers.get(&key).cloned().ok_or_else(|| Stop::Fault(alloc::format!("WITNESS_MISSING: answer {key}")))?;
        if self.log_seen.insert(key) {
            // `RepeatedQueries`: from here on the runtime counts the work they repeat
            if self.log_seen.len() > PROVEN_QUERIES {
                return unsupported("more than 255 questions to the log");
            }
            let digest = vfs::digest_str(&ans.canonical_string());
            self.log_reads.push(Json::Object(alloc::vec![
                (String::from("topic"), Json::Str(String::from(topic))),
                (String::from("query"), query),
                (String::from("answer"), Json::Str(digest)),
            ]));
        }
        Ok(ans)
    }

    fn stage(&mut self, topic: &str, entry: Json) {
        match self.staged.iter_mut().find(|(t, _)| t == topic) {
            Some((_, list)) => list.push(entry),
            None => self.staged.push((String::from(topic), alloc::vec![entry])),
        }
    }
}

/// The questions a run may ask before the runtime counts what they repeat (`FREE_QUERIES`).
const PROVEN_QUERIES: usize = 255;

/// `canonicalJson`'s default bounds (65,536 bytes; nesting and node counts are far above any
/// accepted request here): exceeding them throws.
fn canonical_limits(text: &str) -> Result<(), Stop> {
    if text.len() > 65_536 {
        return unsupported("a question of more than 64 KiB");
    }
    Ok(())
}

/// `guestJson(text)`: text that is no JSON is refused.
fn parse_json(text: &str) -> Result<Json, Stop> {
    if json_depth(text) > PROVEN_JSON_DEPTH {
        return unsupported("deeply nested JSON");
    }
    match crate::json::parse(text) {
        Ok(v) => Ok(v),
        Err(ParseError::Syntax) => Err(Stop::Refused { errno: ERRNO_ILSEQ, read: text.encode_utf16().count() as u64 }),
        Err(ParseError::Number) => unsupported("a JSON value outside the posix/v1 profile (non-integer number or lone surrogate)"),
    }
}

/// `guestObject(text)`: JSON that is no object is refused too.
fn parse_object(text: &str) -> Result<Json, Stop> {
    match parse_json(text)? {
        v @ Json::Object(_) => Ok(v),
        _ => Err(Stop::Refused { errno: ERRNO_ILSEQ, read: text.encode_utf16().count() as u64 }),
    }
}

/// Every JSON text no deeper than this is within the runtime's bounds, which it refuses beyond.
const PROVEN_JSON_DEPTH: usize = 30;

/// How deep arrays and objects lie in the JSON `text`.
fn json_depth(text: &str) -> usize {
    let (mut depth, mut deepest, mut quoted, mut escaped) = (0usize, 0usize, false, false);
    for c in text.bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                quoted = false;
            }
        } else {
            match c {
                b'"' => quoted = true,
                b'[' | b'{' => {
                    depth += 1;
                    deepest = deepest.max(depth);
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    deepest
}

/// `String(v)` for the JSON values this profile reproduces.
fn js_string(v: &Json) -> Result<String, Stop> {
    Ok(match v {
        Json::Null => String::from("null"),
        Json::Bool(b) => String::from(if *b { "true" } else { "false" }),
        Json::Int(n) => alloc::format!("{n}"),
        Json::Str(s) => s.clone(),
        _ => return unsupported("String() of an object or array"),
    })
}

/// `base64ToBytes`: standard or URL alphabet, optional padding, no other characters.
pub fn base64_decode(value: &str) -> Option<Vec<u8>> {
    let b = value.as_bytes();
    let mut end = b.len();
    while end > 0 && b[end - 1] == b'=' {
        end -= 1;
    }
    if b.len() - end > 2 || (b.len() != end && b.len() % 4 != 0) || end % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(end * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in &b[..end] {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// The calls a one-shot run has (`wasm-call-types.ts`): each parameter, `i` for an i32 and `I` for an
/// i64. Each returns an i32, except `proc_exit`, which returns nothing.
const CALLS: &[(&str, &[(&str, &str)])] = &[
    ("wasi_snapshot_preview1", &[
        ("args_get", "ii"), ("args_sizes_get", "ii"), ("environ_get", "ii"), ("environ_sizes_get", "ii"),
        ("clock_res_get", "ii"), ("clock_time_get", "iIi"), ("random_get", "ii"), ("poll_oneoff", "iiii"),
        ("proc_exit", "i"), ("proc_raise", "i"), ("sched_yield", ""),
        ("fd_advise", "iIIi"), ("fd_allocate", "iII"), ("fd_close", "i"), ("fd_datasync", "i"), ("fd_fdstat_get", "ii"),
        ("fd_fdstat_set_flags", "ii"), ("fd_filestat_get", "ii"), ("fd_filestat_set_size", "iI"), ("fd_filestat_set_times", "iIIi"),
        ("fd_pread", "iiiIi"), ("fd_prestat_dir_name", "iii"), ("fd_prestat_get", "ii"), ("fd_pwrite", "iiiIi"),
        ("fd_read", "iiii"), ("fd_readdir", "iiiIi"), ("fd_seek", "iIii"), ("fd_sync", "i"), ("fd_tell", "ii"), ("fd_write", "iiii"),
        ("path_create_directory", "iii"), ("path_filestat_get", "iiiii"), ("path_filestat_set_times", "iiiiIIi"),
        ("path_link", "iiiiiii"), ("path_open", "iiiiiIIii"), ("path_readlink", "iiiiii"), ("path_remove_directory", "iii"),
        ("path_rename", "iiiiii"), ("path_symlink", "iiiii"), ("path_unlink_file", "iii"),
        ("sock_accept", "iii"), ("sock_recv", "iiiiii"), ("sock_send", "iiiii"), ("sock_shutdown", "ii"),
    ]),
    ("chronolog_proc", &[
        ("log_query", "iiiiii"), ("sql_query", "iiiiii"), ("sql_exec", "iiii"), ("source_query", "iiiiii"), ("source_push", "iiii"),
        ("user_lookup", "iiiii"), ("topic_write", "iiii"), ("cas_get", "iiii"), ("cas_put", "iiiii"), ("sha256", "iii"), ("sha1", "iii"),
        ("deflate_raw", "iiii"), ("inflate_raw", "iiii"), ("spawn", "iiii"), ("last_out_len", ""), ("read_last_out", "ii"), ("zk_verify", "iiiii"),
    ]),
    ("wasi_ext", &[
        ("pipe", "i"), ("dup2", "ii"), ("posix_spawn", "iiiiiii"), ("proc_exec", "iiiiii"), ("waitpid", "iii"), ("map_shared", "iiiiI"), ("map_move", "iii"), ("munmap", "ii"),
        ("mprotect", "iii"), ("msync", "iii"), ("sock_open", "iii"), ("sock_pair", "ii"), ("sock_bind", "iii"), ("sock_listen", "ii"), ("sock_accept", "ii"),
        ("sock_connect", "iii"), ("sock_shutdown", "ii"), ("sock_name", "iiiii"), ("sock_send", "iiiiiii"), ("sock_recv", "iiiiiii"), ("fd_stat", "ii"), ("path_stat", "iiiii"), ("tty_get", "ii"), ("tty_set", "iii"),
        ("sig_next", "i"), ("proc_ids", "i"), ("fork", "ii"), ("setsid", "i"), ("path_chmod", "iiii"), ("fd_chmod", "ii"),
        ("proc_kill", "ii"), ("sig_catch", "ii"), ("fd_lock", "ii"),
        ("thread_start", "i"), ("thread_exit", ""), ("thread_interrupt", "i"), ("futex_wait", "iI"), ("futex_wake", "ii"),
    ]),
];

/// The parameters of a call a one-shot run has.
pub fn call_params(module: &str, field: &str) -> Option<&'static str> {
    let (_, calls) = CALLS.iter().find(|(name, _)| *name == module)?;
    calls.iter().find(|(name, _)| *name == field).map(|(_, params)| *params)
}

/// The work that stands for a second (`PROCESS_WORK_PER_SECOND`).
const WORK_PER_SECOND: u128 = 1_500_000_000;

/// `listFuel`: what a list of `count` items costs beside its call, which covers the first 16.
fn list_fuel(count: u64) -> u64 {
    count.saturating_sub(16) * 100
}

/// `GuestMemory.pieces`: the buffers listed at `ptr`, of which a call moves at most `most` bytes, and how
/// many it moves. The list is paid for before it is walked. A buffer to move bytes to or from must lie
/// within the memory.
fn pieces(sh: &mut Shared, inst: &mut dyn Instance, ptr: u32, count: u32, most: u64) -> Result<(Vec<Range<usize>>, u64), Stop> {
    let list = u64::from(ptr)..u64::from(ptr) + u64::from(count) * 8;
    if list.end > inst.memory().len() as u64 {
        return outside();
    }
    sh.pay(inst, list_fuel(u64::from(count)))?;
    let mem = inst.memory();
    let (mut parts, mut total) = (Vec::new(), 0);
    for at in list.step_by(8) {
        let (base, len) = (u64::from(get_u32(mem, at)?), u64::from(get_u32(mem, at + 4)?));
        let take = len.min(most - total);
        if take == 0 {
            continue;
        }
        if base + take > mem.len() as u64 {
            return outside();
        }
        parts.push(base as usize..(base + take) as usize);
        total += take;
    }
    Ok((parts, total))
}

// `GuestView` and `GuestBytes`: a place past the end of the memory is refused.
fn set_u8(mem: &mut [u8], ptr: u64, v: u8) -> Result<(), Stop> {
    set_bytes(mem, &[v], ptr)
}
fn set_u16(mem: &mut [u8], ptr: u64, v: u16) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn set_u32(mem: &mut [u8], ptr: u64, v: u32) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn set_u64(mem: &mut [u8], ptr: u64, v: u64) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn get_u32(mem: &[u8], ptr: u64) -> Result<u32, Stop> {
    if ptr + 4 > mem.len() as u64 {
        return outside();
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&mem[ptr as usize..ptr as usize + 4]);
    Ok(u32::from_le_bytes(b))
}
fn get_i32(mem: &[u8], ptr: u64) -> Result<i32, Stop> {
    get_u32(mem, ptr).map(|v| v as i32)
}
fn set_bytes(mem: &mut [u8], src: &[u8], ptr: u64) -> Result<(), Stop> {
    if src.len() as u64 + ptr > mem.len() as u64 {
        return outside();
    }
    mem[ptr as usize..ptr as usize + src.len()].copy_from_slice(src);
    Ok(())
}
/// `GuestMemory.range(ptr, len)`.
fn read_mem(mem: &[u8], ptr: u32, len: u32) -> Result<&[u8], Stop> {
    if u64::from(ptr) + u64::from(len) > mem.len() as u64 {
        return outside();
    }
    Ok(&mem[ptr as usize..ptr as usize + len as usize])
}
/// `GuestMemory.text(ptr, len)`.
fn read_str(mem: &[u8], ptr: u32, len: u32) -> Result<String, Stop> {
    let bytes = read_mem(mem, ptr, len)?;
    if bytes.len() > 1 << 27 {
        return unsupported("text of more than 128 MiB");
    }
    decode_utf8(bytes).map(String::from).ok_or(Stop::Refused { errno: ERRNO_ILSEQ, read: u64::from(len) })
}
/// `WasiExt.valid(ptr, length)`.
fn valid(mem: &[u8], ptr: i32, length: i64) -> bool {
    length >= 0 && u64::from(ptr as u32) + length as u64 <= mem.len() as u64
}
/// `WasiExt.text(ptr, len)`, of a place the caller found `valid`: undefined for invalid UTF-8.
fn ext_text(mem: &[u8], ptr: i32, len: i32) -> Option<String> {
    decode_utf8(read_mem(mem, ptr as u32, len as u32).ok()?).map(String::from)
}

/// `randomBytes` of the intent, from its block `counter` on.
pub fn deterministic_random_bytes(intent_id: &str, counter: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut block = counter;
    while out.len() < len {
        let mut h = sha2::Sha256::new();
        h.update(intent_id.as_bytes());
        h.update([0u8]);
        h.update(alloc::format!("{block}").as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        block += 1;
        let take = digest.len().min(len - out.len());
        out.extend_from_slice(&digest[..take]);
    }
    out
}

fn filetype(kind: NodeKind) -> u8 {
    match kind {
        NodeKind::Device => FILETYPE_CHARACTER_DEVICE,
        NodeKind::Dir => FILETYPE_DIRECTORY,
        NodeKind::Symlink => FILETYPE_SYMBOLIC_LINK,
        NodeKind::File => FILETYPE_REGULAR_FILE,
    }
}

fn write_filestat(mem: &mut [u8], ptr: u64, st: &Stat) -> Result<(), Stop> {
    set_u64(mem, ptr, 1)?;
    set_u64(mem, ptr + 8, st.ino as u64)?;
    set_u8(mem, ptr + 16, filetype(st.kind))?;
    set_u64(mem, ptr + 24, 1)?;
    set_u64(mem, ptr + 32, st.size as u64)?;
    let ns = (i128::from(st.updated_at_ms) * 1_000_000) as u64;
    set_u64(mem, ptr + 40, ns)?;
    set_u64(mem, ptr + 48, ns)?;
    set_u64(mem, ptr + 56, ns)
}

/// `length` bytes of the vectors in a row, from the one at `from`.
fn gather(mem: &[u8], vectors: &[(u64, u64)], from: u64, length: u64) -> Vec<u8> {
    let (mut skip, mut bytes) = (from, Vec::with_capacity(length as usize));
    for &(base, len) in vectors {
        let part = len.saturating_sub(skip).min(length - bytes.len() as u64);
        let at = base + skip.min(len);
        bytes.extend_from_slice(&mem[at as usize..(at + part) as usize]);
        skip = skip.saturating_sub(len);
    }
    bytes
}

/// How a spawned child is launched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub args: Vec<String>,
    /// `{ ...defaults, ...env }`, insertion order with later keys overriding.
    pub env: Vec<(String, String)>,
    pub cwd: String,
}

fn merge_env(base: &[(String, String)], over: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = base.to_vec();
    for (k, v) in over {
        match out.iter_mut().find(|(ok, _)| ok == k) {
            Some(slot) => slot.1 = v.clone(),
            None => out.push((k.clone(), v.clone())),
        }
    }
    out
}

/// `Object.entries({ PWD: cwd, ...env }).sort().map(([k, v]) => `${k}=${v}`)`.
pub fn env_list(cwd: &str, env: &[(String, String)]) -> Vec<String> {
    let mut entries = merge_env(&[(String::from("PWD"), String::from(cwd))], env);
    entries.sort_by(|a, b| js_cmp(&a.0, &b.0));
    entries.into_iter().map(|(k, v)| alloc::format!("{k}={v}")).collect()
}

/// One instance of the process tree.
pub struct Process {
    args: Vec<Vec<u8>>,
    env_bytes: Vec<Vec<u8>>,
    /// `invocation.env` (without `PWD`) for children that inherit it.
    env: Vec<(String, String)>,
    cwd: String,
    rng_counter: u64,
    last_out: Vec<u8>,
    table: Table,
    next_fd: i32,
    pub sink: usize,
    depth: u32,
    /// What the write of a thread to a pipe has put in, while it waits.
    sent: BTreeMap<u32, u64>,
}

impl Process {
    pub fn build(launch: Launch, table: Table, sink: usize, depth: u32) -> Process {
        Process {
            args: launch.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env_bytes: env_list(&launch.cwd, &launch.env).into_iter().map(String::into_bytes).collect(),
            env: launch.env,
            cwd: launch.cwd,
            rng_counter: 0,
            last_out: Vec::new(),
            table,
            next_fd: 4,
            sink,
            depth,
            sent: BTreeMap::new(),
        }
    }

    pub fn fork_clone(&self, sh: &mut Shared, child_pid: i32) -> Process {
        let mut table = sh.inherit(&self.table, child_pid);
        table.nonblock = self.table.nonblock.clone();
        Process {
            args: self.args.clone(),
            env_bytes: self.env_bytes.clone(),
            env: self.env.clone(),
            cwd: self.cwd.clone(),
            rng_counter: 0,
            last_out: self.last_out.clone(),
            table,
            next_fd: self.next_fd,
            sink: self.sink,
            depth: self.depth,
            sent: BTreeMap::new(),
        }
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// What `proc_exec` keeps of this process's part in the host, for the program that takes its place.
    pub fn keep(&mut self, was: &Process) {
        (self.next_fd, self.rng_counter) = (was.next_fd, was.rng_counter);
    }

    pub fn table_mut(&mut self) -> &mut Table {
        &mut self.table
    }

    /// The first process of a run: fresh standard streams over `stdin`, a fresh output sink.
    pub fn root(sh: &mut Shared, launch: Launch, stdin: Vec<u8>) -> Process {
        let table = sh.fresh_table(stdin);
        let sink = sh.new_sink();
        Process::build(launch, table, sink, 0)
    }

    fn entry<'a>(&self, sh: &'a Shared, fd: i32) -> Option<&'a OpenFd> {
        self.table.files.get(&fd).map(|&i| &sh.descs[i])
    }

    /// Whether `fd` is the root directory to a libc that looks for it (`isRoot`): also where the program
    /// closed the number, or put something other than a directory there.
    fn is_root(&self, sh: &Shared, fd: i32) -> bool {
        match self.entry(sh, fd).map(|e| e.kind) {
            Some(FdKind::Preopen) => true,
            kind => fd == ROOT_FD && kind != Some(FdKind::Dir),
        }
    }

    fn write_out(&mut self, inst: &mut dyn Instance, bytes: Vec<u8>, out_ptr: u32, out_cap: u32) -> HostResult {
        let n = bytes.len();
        let copy = n.min(out_cap as usize);
        if copy > 0 {
            set_bytes(inst.memory(), &bytes[..copy], u64::from(out_ptr))?;
        }
        self.last_out = bytes;
        Ok(n as u32)
    }

    /// `resolveRel`: the path a call names and whether it is written as a directory's, or the errno.
    fn resolve_rel(&self, sh: &mut Shared, mem: &[u8], dir_fd: i32, ptr: u32, len: u32) -> Result<Result<(String, bool), u32>, Stop> {
        let base = match self.entry(sh, dir_fd) {
            _ if self.is_root(sh, dir_fd) => "/",
            Some(dir) if dir.kind == FdKind::Dir => &dir.path,
            _ => return Ok(Err(ERRNO_INVAL)),
        };
        let rel = read_str(mem, ptr, len)?;
        if rel.is_empty() {
            return Ok(Err(ERRNO_NOENT));
        }
        let slash = vfs::names_directory(&rel);
        let combined = if rel.starts_with('/') {
            rel
        } else if base == "/" {
            alloc::format!("/{rel}")
        } else {
            alloc::format!("{base}/{rel}")
        };
        // `..` steps out of a directory that is there
        let mut parts: Vec<String> = combined.split('/').map(String::from).collect();
        while let Some(up) = parts.iter().position(|p| p == "..").filter(|&up| up > 0) {
            let Some(before) = vfs::norm_path(&parts[..up].join("/")) else { return Ok(Err(ERRNO_INVAL)) };
            match sh.vfs.stat(&before)? {
                None => return Ok(Err(ERRNO_NOENT)),
                Some(st) if st.kind != NodeKind::Dir => return Ok(Err(ERRNO_NOTDIR)),
                Some(_) => {}
            }
            let mut left: Vec<String> = vfs::parent_of(&before).split('/').map(String::from).collect();
            if left.iter().all(String::is_empty) {
                left = alloc::vec![String::new()];
            }
            parts.splice(0..=up, left);
        }
        Ok(vfs::norm_path(&parts.join("/")).map(|full| (full, slash)).ok_or(ERRNO_INVAL))
    }

    /// `resolveRel` for a call that looks at what is there: a directory's name names no file.
    fn resolve_there(&self, sh: &mut Shared, mem: &[u8], dir_fd: i32, ptr: u32, len: u32) -> Result<Result<String, u32>, Stop> {
        let (full, slash) = match self.resolve_rel(sh, mem, dir_fd, ptr, len)? {
            Ok(found) => found,
            Err(errno) => return Ok(Err(errno)),
        };
        if slash && sh.vfs.stat(&full)?.is_some_and(|st| st.kind != NodeKind::Dir) {
            return Ok(Err(ERRNO_NOTDIR));
        }
        Ok(Ok(full))
    }

    /// Install a description at the next free slot (`table.openSlot(nextFd)`).
    fn install(&mut self, sh: &mut Shared, fd: i32, desc: OpenFd) {
        sh.descs.push(desc);
        self.table.files.insert(fd, sh.descs.len() - 1);
        self.next_fd = fd + 1;
    }

    /// The other descriptions of the file that the one at `index` has open.
    fn sharers(sh: &Shared, index: usize) -> Vec<usize> {
        let file = sh.descs[index].file;
        (0..sh.descs.len()).filter(|&i| i != index && sh.descs[i].file == file && sh.descs[i].kind == FdKind::File && sh.descs[i].refs > 0).collect()
    }

    /// What has the file at `path` open keeps it, apart from the tree: it is removed or replaced.
    fn detach(&self, sh: &mut Shared, path: &str) {
        for d in &mut sh.descs {
            if d.opens(path) {
                d.detached = true;
            }
        }
        sh.unlock_path(self.table.net, path);
    }

    /// Change the content of the file and of all who have it open.
    fn mutate_file(sh: &mut Shared, index: usize, f: impl FnOnce(&mut Vec<u8>)) {
        let path = sh.descs[index].path.clone();
        let sharers = Self::sharers(sh, index);
        // The others and the overlay hold the same bytes. They let go of them, so that the change
        // does not copy the whole file.
        for &i in &sharers {
            sh.descs[i].data = Rc::default();
        }
        if let (false, Some((ns_tmp, sub))) = (sh.descs[index].detached, overlay_slot(&path)) {
            let map = if ns_tmp { &mut sh.vfs.tmp_nodes } else { &mut sh.vfs.mnt_overlay };
            if let Some(node) = map.get_mut(&sub) {
                if Rc::ptr_eq(&node.bytes, &sh.descs[index].data) {
                    node.bytes = Rc::new(Vec::new());
                }
            }
        }
        let d = &mut sh.descs[index];
        f(Rc::make_mut(&mut d.data));
        d.base = false;
        let data = d.data.clone();
        for i in sharers {
            sh.descs[i].data = data.clone();
            sh.descs[i].base = false;
        }
    }

    /// The file `fd` when the program may change it, or the error for that.
    fn writable_file(&self, sh: &Shared, fd: i32) -> Result<usize, u32> {
        match self.table.files.get(&fd) {
            Some(&i) if sh.descs[i].kind == FdKind::File => if sh.descs[i].writable { Ok(i) } else { Err(ERRNO_ACCES) },
            _ => Err(ERRNO_BADF),
        }
    }

    /// `resize`: what a file gains costs what writing it would.
    fn resize(sh: &mut Shared, inst: &mut dyn Instance, index: usize, size: u64) -> HostResult {
        let gained = size.saturating_sub(sh.descs[index].size());
        Self::change_file(sh, inst, index, size, gained, |_, data| data.resize(size as usize, 0))
    }

    /// `changeFile`: `change` a file, which then has `size` bytes: `bytes` of content written, paid here,
    /// before anything is changed. The first change of a drive file pays for what stays of it too. The
    /// runtime counts what a run writes, with holes for free. The guest holds a file whole, so it proves
    /// files whose size is within the run's memory limit: they fit there too, whatever of them is written.
    fn change_file(sh: &mut Shared, inst: &mut dyn Instance, index: usize, size: u64, bytes: u64, change: impl FnOnce(&[u8], &mut Vec<u8>)) -> HostResult {
        if size > sh.max_memory_bytes.min(vfs::PROVEN_FILE_BYTES) {
            return unsupported("large_file (a changed file past the memory limit or 16 MiB)");
        }
        let d = &sh.descs[index];
        let stays = if d.base { d.size().min(size) } else { 0 };
        // A file set to the size it has stays as it was found
        let changed = bytes > 0 || size != d.size();
        sh.charge_host(inst, bytes + stays)?;
        if changed {
            Self::mutate_file(sh, index, |data| change(inst.memory(), data));
        }
        let OpenFd { path, data, base, detached, .. } = &sh.descs[index];
        if *detached {
            return Ok(ERRNO_SUCCESS);
        }
        sh.vfs.write_file_shared(path, data.clone(), *base, 0o644)
    }

    /// Call one import. `args` hold the raw bits of each parameter (i32 zero-extended). What the
    /// program passed and cannot be used is its call's answer, as in `refusingCalls`.
    pub fn call(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> HostResult {
        if field != "proc_exit" && inst.memory().is_empty() {
            return unsupported("a call of a program without memory");
        }
        match self.answer(sh, sp, inst, module, field, args) {
            Err(Stop::Refused { errno, read }) => {
                sh.charge_host(inst, read)?;
                Ok(if module == "chronolog_proc" { -2i32 as u32 } else { errno })
            }
            answer => answer,
        }
    }

    fn answer(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> HostResult {
        let a = |i: usize| args.get(i).copied().unwrap_or(0);
        let u = |i: usize| a(i) as u32; // `x >>> 0`
        let s = |i: usize| a(i) as u32 as i32; // a JavaScript number from an i32
        let big = |i: usize| a(i) as i64; // a BigInt from an i64
        match (module, field) {
            ("wasi_snapshot_preview1", "args_sizes_get") | ("wasi_snapshot_preview1", "environ_sizes_get") => {
                sh.charge_host(inst, 0)?;
                let list = if field == "args_sizes_get" { &self.args } else { &self.env_bytes };
                let count = list.len() as u32;
                let size: u64 = list.iter().map(|b| b.len() as u64 + 1).sum();
                let mem = inst.memory();
                set_u32(mem, u64::from(u(0)), count)?;
                set_u32(mem, u64::from(u(1)), size as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "args_get") | ("wasi_snapshot_preview1", "environ_get") => {
                sh.charge_host(inst, 0)?;
                let list = if field == "args_get" { &self.args } else { &self.env_bytes };
                let mem = inst.memory();
                let mut ptr = u64::from(u(1));
                for (i, item) in list.iter().enumerate() {
                    set_u32(mem, u64::from(u(0)) + i as u64 * 4, ptr as u32)?;
                    set_bytes(mem, item, ptr)?;
                    let nul = ptr + item.len() as u64;
                    if nul < mem.len() as u64 {
                        mem[nul as usize] = 0;
                    }
                    ptr += item.len() as u64 + 1;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_res_get") => {
                sh.charge_host(inst, 0)?;
                set_u64(inst.memory(), u64::from(u(1)), 1_000_000)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_time_get") => {
                sh.charge_host(inst, 0)?;
                let ns = sh.clock(u(0));
                set_u64(inst.memory(), u64::from(u(2)), ns)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "random_get") => {
                let n = u(1);
                read_mem(inst.memory(), u(0), n)?;
                sh.charge_call(inst, u64::from(n), u64::from(n).div_ceil(32))?;
                let bytes = self.random(sh, n as usize);
                set_bytes(inst.memory(), &bytes, u64::from(u(0)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_get") => {
                sh.charge_host(inst, 0)?;
                if !self.is_root(sh, s(0)) {
                    return Ok(ERRNO_BADF);
                }
                let mem = inst.memory();
                set_u8(mem, u64::from(u(1)), 0)?;
                set_u32(mem, u64::from(u(1)) + 4, 1)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_dir_name") => {
                sh.charge_host(inst, 0)?;
                if !self.is_root(sh, s(0)) {
                    return Ok(ERRNO_BADF);
                }
                let n = (u(2) as usize).min(1);
                set_bytes(inst.memory(), &b"/"[..n], u64::from(u(1)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_get") => {
                sh.charge_host(inst, 0)?;
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_fdstat(sh, inst, s(0), s(1));
                }
                let Some(e) = self.entry(sh, s(0)) else { return Ok(ERRNO_BADF) };
                let ft = match e.kind {
                    FdKind::Device | FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => FILETYPE_CHARACTER_DEVICE,
                    FdKind::Preopen | FdKind::Dir => FILETYPE_DIRECTORY,
                    FdKind::File => FILETYPE_REGULAR_FILE,
                };
                let append = u16::from(e.append);
                let rights = if e.kind == FdKind::File && !e.writable { ALL_RIGHTS & !RIGHT_FD_WRITE } else { ALL_RIGHTS };
                let p = u64::from(u(1));
                let mem = inst.memory();
                set_u8(mem, p, ft)?;
                set_u16(mem, p + 2, append)?;
                set_u64(mem, p + 8, rights)?;
                set_u64(mem, p + 16, rights)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_set_flags") => {
                sh.charge_host(inst, 0)?;
                if self.table.handles.contains_key(&s(0)) {
                    if s(1) & 4 != 0 { self.table.nonblock.insert(s(0)); } else { self.table.nonblock.remove(&s(0)); }
                    return Ok(ERRNO_SUCCESS);
                }
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind == FdKind::File {
                    sh.descs[i].append = (s(1) & 1) != 0;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_allocate") => {
                let (offset, length) = (big(1) as i128, big(2) as i128);
                let end = offset + length;
                let errno = match self.writable_file(sh, s(0)) {
                    Err(errno) => errno,
                    Ok(_) if offset < 0 || length <= 0 => ERRNO_INVAL,
                    Ok(_) if end > i128::from(crate::json::MAX_SAFE_INTEGER) => ERRNO_FBIG,
                    Ok(i) if end > sh.descs[i].size() as i128 => return Self::resize(sh, inst, i, end as u64),
                    Ok(_) => ERRNO_SUCCESS,
                };
                sh.charge_host(inst, 0)?;
                Ok(errno)
            }
            ("wasi_snapshot_preview1", "fd_filestat_get") => {
                sh.charge_host(inst, 0)?;
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_filestat(sh, inst, s(0), s(1));
                }
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                let path = sh.descs[i].path.clone();
                let p = u64::from(u(1));
                if sh.descs[i].kind == FdKind::File {
                    let there = if sh.descs[i].detached { None } else { sh.vfs.stat(&path)? };
                    let st = there.unwrap_or(Stat {
                        kind: NodeKind::File,
                        ino: 10,
                        size: sh.descs[i].size() as i64,
                        mode: 0o644,
                        updated_at_ms: sh.time_ms,
                        target: None,
                        read_only: !sh.descs[i].writable,
                        committed: false,
                    });
                    let size = sh.descs[i].size();
                    let mem = inst.memory();
                    write_filestat(mem, p, &st)?;
                    set_u64(mem, p + 32, size)?;
                    return Ok(ERRNO_SUCCESS);
                }
                let Some(st) = sh.vfs.stat(&path)? else { return Ok(vfs::ERRNO_NOENT) };
                write_filestat(inst.memory(), p, &st)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_filestat_set_size") => {
                let size = big(1);
                let errno = match self.writable_file(sh, s(0)) {
                    Err(errno) => errno,
                    Ok(_) if size < 0 || size > crate::json::MAX_SAFE_INTEGER => ERRNO_INVAL,
                    Ok(i) => return Self::resize(sh, inst, i, size as u64),
                };
                sh.charge_host(inst, 0)?;
                Ok(errno)
            }
            ("wasi_snapshot_preview1", "fd_read") => {
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_transfer(sh, inst, s(0), s(1), s(2), s(3), false);
                }
                self.fd_read(sh, inst, s(0), u(1), u(2), u(3), None)
            }
            ("wasi_snapshot_preview1", "fd_pread") => {
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind != FdKind::File {
                    return Ok(ERRNO_BADF);
                }
                let offset = big(3);
                if offset < 0 || offset > crate::json::MAX_SAFE_INTEGER {
                    return Ok(ERRNO_INVAL);
                }
                self.fd_read(sh, inst, s(0), u(1), u(2), u(4), Some(offset))
            }
            ("wasi_snapshot_preview1", "fd_write") => {
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_transfer(sh, inst, s(0), s(1), s(2), s(3), true);
                }
                self.fd_write(sh, inst, s(0), u(1), u(2), u(3), None)
            }
            ("wasi_snapshot_preview1", "fd_pwrite") => {
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind != FdKind::File || !sh.descs[i].writable {
                    return Ok(ERRNO_BADF);
                }
                let offset = big(3);
                if offset < 0 || offset > crate::json::MAX_SAFE_INTEGER {
                    return Ok(ERRNO_INVAL);
                }
                self.fd_write(sh, inst, s(0), u(1), u(2), u(4), Some(offset))
            }
            ("wasi_snapshot_preview1", "fd_seek") => {
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind == FdKind::Device {
                    set_u64(inst.memory(), u64::from(u(3)), 0)?;
                    return Ok(ERRNO_SUCCESS);
                }
                if sh.descs[i].kind != FdKind::File {
                    return Ok(ERRNO_BADF);
                }
                // `Number(delta)` of an i64 BigInt, then a safe-integer check on the sum.
                let d = big(1) as f64;
                let next = match s(2) {
                    0 => d,
                    1 => sh.descs[i].offset as f64 + d,
                    2 => sh.descs[i].size() as f64 + d,
                    _ => -1.0,
                };
                if !(next >= 0.0 && next <= crate::json::MAX_SAFE_INTEGER as f64 && next == (next as i64) as f64) {
                    return Ok(ERRNO_INVAL);
                }
                sh.descs[i].offset = next as i64;
                set_u64(inst.memory(), u64::from(u(3)), next as u64)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_tell") => {
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if !matches!(sh.descs[i].kind, FdKind::File | FdKind::Device) {
                    return Ok(ERRNO_BADF);
                }
                let offset = sh.descs[i].offset as u64;
                set_u64(inst.memory(), u64::from(u(1)), offset)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_readdir") => self.fd_readdir(sh, inst, s(0), u(1), u(2), big(3), u(4)),
            ("wasi_snapshot_preview1", "fd_close") => {
                sh.charge_host(inst, 0)?;
                Ok(sh.close(&mut self.table, s(0)))
            }
            ("wasi_snapshot_preview1", "fd_sync" | "fd_datasync") => {
                Ok(if self.table.files.contains_key(&s(0)) || self.table.handles.contains_key(&s(0)) { ERRNO_SUCCESS } else { ERRNO_BADF })
            }
            ("wasi_snapshot_preview1", "fd_advise")
            | ("wasi_snapshot_preview1", "path_filestat_set_times")
            | ("wasi_snapshot_preview1", "fd_filestat_set_times") => Ok(ERRNO_SUCCESS),
            ("wasi_snapshot_preview1", "sched_yield") => {
                sh.charge_host(inst, 0)?;
                if !sh.schedule.contended() {
                    return Ok(ERRNO_SUCCESS);
                }
                sh.schedule.pass(self.table.pid as u32);
                turn(Turn::After)
            }
            ("wasi_snapshot_preview1", "path_symlink")
            | ("wasi_snapshot_preview1", "sock_accept")
            | ("wasi_snapshot_preview1", "sock_recv")
            | ("wasi_snapshot_preview1", "sock_send")
            | ("wasi_snapshot_preview1", "sock_shutdown")
            | ("wasi_snapshot_preview1", "proc_raise") => Ok(ERRNO_NOSYS),
            // A drive holds no two names of one file
            ("wasi_snapshot_preview1", "path_link") => Ok(ERRNO_PERM),
            ("wasi_snapshot_preview1", "path_open") => self.path_open(sh, inst, s(0), u(2), u(3), s(4), big(5) as u64, s(7), u(8)),
            ("wasi_snapshot_preview1", "path_filestat_get") => {
                sh.charge_host(inst, u64::from(u(3)))?;
                let full = match self.resolve_there(sh, inst.memory(), s(0), u(2), u(3))? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                let Some(st) = sh.vfs.stat(&full)? else { return Ok(ERRNO_NOENT) };
                write_filestat(inst.memory(), u64::from(u(4)), &st)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "path_create_directory")
            | ("wasi_snapshot_preview1", "path_remove_directory")
            | ("wasi_snapshot_preview1", "path_unlink_file") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                // A file written as a directory is not unlinked; the others take the name as it is
                let found = if field == "path_unlink_file" {
                    self.resolve_there(sh, inst.memory(), s(0), u(1), u(2))?
                } else {
                    self.resolve_rel(sh, inst.memory(), s(0), u(1), u(2))?.map(|(full, _)| full)
                };
                let full = match found {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                match field {
                    "path_create_directory" => sh.vfs.mkdir(&full, 0o755),
                    "path_remove_directory" => sh.vfs.unlink(&full, true),
                    _ => {
                        let rc = sh.vfs.unlink(&full, false)?;
                        if rc == vfs::ERRNO_SUCCESS {
                            self.detach(sh, &full);
                        }
                        Ok(rc)
                    }
                }
            }
            ("wasi_snapshot_preview1", "path_rename") => {
                sh.charge_host(inst, u64::from(u(2)) + u64::from(u(5)))?;
                let from = self.resolve_there(sh, inst.memory(), s(0), u(1), u(2))?;
                let to = match self.resolve_rel(sh, inst.memory(), s(3), u(4), u(5))? {
                    // Only a directory goes to a directory's name
                    Ok((to, true)) => match &from {
                        Err(errno) => Err(*errno),
                        Ok(from) => match sh.vfs.stat(from)? {
                            None => Err(ERRNO_NOENT),
                            Some(moved) if moved.kind != NodeKind::Dir => Err(ERRNO_NOTDIR),
                            Some(_) if sh.vfs.stat(&to)?.is_some_and(|st| st.kind != NodeKind::Dir) => Err(ERRNO_NOTDIR),
                            Some(_) => Ok(to),
                        },
                    },
                    other => other.map(|(to, _)| to),
                };
                let (from, to) = match (from, to) {
                    (Ok(from), Ok(to)) => (from, to),
                    (Err(errno), _) | (_, Err(errno)) => return Ok(errno),
                };
                let rc = sh.vfs.rename(&from, &to)?;
                if rc == vfs::ERRNO_SUCCESS && from != to {
                    self.detach(sh, &to);
                    // What is open of what moved goes with it
                    for d in sh.descs.iter_mut().filter(|d| d.refs > 0 && !d.detached) {
                        if let Some(next) = vfs::moved_path(&d.path, &from, &to) {
                            d.path = next;
                        }
                    }
                }
                Ok(rc)
            }
            ("wasi_snapshot_preview1", "path_readlink") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                let full = match self.resolve_there(sh, inst.memory(), s(0), u(1), u(2))? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                let Some(st) = sh.vfs.stat(&full)? else { return Ok(ERRNO_NOENT) };
                let (NodeKind::Symlink, Some(target)) = (st.kind, st.target) else { return Ok(ERRNO_INVAL) };
                let tb = target.into_bytes();
                let n = tb.len().min(u(4) as usize);
                let mem = inst.memory();
                set_bytes(mem, &tb[..n], u64::from(u(3)))?;
                set_u32(mem, u64::from(u(5)), n as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "poll_oneoff") => match self.poll(sh, inst, [s(0), s(1), s(2), s(3)], 0)? {
                Polled::Answers(errno) => Ok(errno),
                Polled::Waits(None) => Ok(ERRNO_DEADLK),
                Polled::Waits(Some(left)) => match self.poll(sh, inst, [s(0), s(1), s(2), s(3)], left)? {
                    Polled::Answers(errno) => Ok(errno),
                    Polled::Waits(_) => Ok(ERRNO_SUCCESS),
                },
            },
            ("wasi_snapshot_preview1", "proc_exit") => {
                sh.sync_from(inst)?;
                Err(Stop::Exit(s(0)))
            }
            ("chronolog_proc", "sha256") | ("chronolog_proc", "sha1") => {
                let data = read_mem(inst.memory(), u(0), u(1))?.to_vec();
                sh.charge_host(inst, data.len() as u64)?;
                let hex = if field == "sha256" { crate::cas::hex(&sha2::Sha256::digest(&data)) } else { crate::cas::hex(&sha1::Sha1::digest(&data)) };
                let n = hex.len() as u32;
                set_bytes(inst.memory(), hex.as_bytes(), u64::from(u(2)))?;
                Ok(n)
            }
            ("chronolog_proc", "last_out_len") => Ok(self.last_out.len() as u32),
            ("chronolog_proc", "read_last_out") => {
                let n = self.last_out.len().min(u(1) as usize);
                sh.charge_host(inst, n as u64)?;
                if n > 0 {
                    let out = self.last_out[..n].to_vec();
                    set_bytes(inst.memory(), &out, u64::from(u(0)))?;
                }
                Ok(n as u32)
            }
            ("chronolog_proc", "user_lookup") => {
                let n = u(1);
                if n > 0 && u64::from(u(0)) + u64::from(n) > inst.memory().len() as u64 {
                    return Ok(-2i32 as u32);
                }
                sh.charge_host(inst, u64::from(n))?;
                let key = if n > 0 {
                    alloc::format!("user:name:{}", read_str(inst.memory(), u(0), n)?)
                } else if s(2) < 0 {
                    String::from("user:*")
                } else {
                    alloc::format!("user:uid:{}", s(2))
                };
                let answer = sh.users.get(&key).cloned().ok_or_else(|| Stop::Fault(alloc::format!("WITNESS_MISSING: user {key}")))?;
                let mut text = String::from("{\"ok\":true,\"value\":");
                answer.json(false).stringify(&mut text);
                text.push('}');
                sh.charge_host(inst, text.len() as u64)?;
                if !sh.user_reads.contains_key(&key) {
                    sh.user_reads.insert(key, vfs::digest_str(&answer.json(true).canonical_string()));
                }
                self.write_out(inst, text.into_bytes(), u(3), u(4))
            }
            ("chronolog_proc", "topic_write") => {
                let (tl, rl) = (s(1), s(3));
                let size = inst.memory().len() as u64;
                if tl <= 0 || rl <= 0 || u64::from(u(0)) + tl as u64 > size || u64::from(u(2)) + rl as u64 > size {
                    return Ok(-2i32 as u32);
                }
                sh.charge_host(inst, (tl + rl) as u64)?;
                let topic = read_str(inst.memory(), u(0), u(1))?;
                if !sh.writes_allowed.iter().any(|t| *t == topic) {
                    return Ok(-3i32 as u32);
                }
                let Ok(text) = read_str(inst.memory(), u(2), u(3)) else { return Ok(-2i32 as u32) };
                let req = match crate::json::parse(&text) {
                    Ok(v) => v,
                    Err(ParseError::Syntax) => return Ok(-2i32 as u32),
                    Err(ParseError::Number) => return unsupported("topic_write of a JSON value outside the posix/v1 profile"),
                };
                if req.canonical_string().len() > 65_536 {
                    return Ok(-2i32 as u32);
                }
                let command = match req.get("command") {
                    Some(Json::Str(c)) if !c.is_empty() => c.clone(),
                    _ => return Ok(-2i32 as u32),
                };
                let Some(arguments) = req.get("arguments").cloned() else { return Ok(-2i32 as u32) };
                sh.stage(&topic, write_entry(&command, arguments));
                Ok(0)
            }
            ("chronolog_proc", "log_query") => {
                let topic = read_str(inst.memory(), u(0), u(1))?;
                let query = if s(3) > 0 { parse_json(&read_str(inst.memory(), u(2), u(3))?)? } else { Json::Null };
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                let ans = sh.ask_topic(&topic, query)?;
                self.write_out(inst, answer_bytes(&ans), u(4), u(5))
            }
            ("chronolog_proc", "sql_query") | ("chronolog_proc", "source_query") => {
                let sql = field == "sql_query";
                let raw = read_str(inst.memory(), u(0), u(1))?;
                let topic = if raw.is_empty() { String::from(if sql { "db" } else { "source" }) } else { raw };
                if !topic_ok(&topic, if sql { "db" } else { "source" }) {
                    let code = if sql { "db:invalid_topic" } else { "source:invalid_topic" };
                    return self.write_out(inst, alloc::format!("{{\"ok\":false,\"code\":\"{code}\"}}").into_bytes(), u(4), u(5));
                }
                let text = read_str(inst.memory(), u(2), u(3))?;
                let req = if sql { parse_object(&text)? } else { parse_json(&text)? };
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                let query = if sql {
                    let text = match req.get("sql") {
                        None | Some(Json::Null) => String::new(),
                        Some(v) => js_string(v)?,
                    };
                    let params = match req.get("params") {
                        Some(Json::Array(p)) => Json::Array(p.clone()),
                        _ => Json::Array(Vec::new()),
                    };
                    Json::Object(alloc::vec![
                        (String::from("query"), Json::Str(String::from("sql"))),
                        (String::from("arguments"), Json::Object(alloc::vec![(String::from("sql"), Json::Str(text)), (String::from("params"), params)])),
                    ])
                } else {
                    req
                };
                let ans = sh.ask_topic(&topic, query)?;
                self.write_out(inst, answer_bytes(&ans), u(4), u(5))
            }
            ("chronolog_proc", "sql_exec") | ("chronolog_proc", "source_push") => {
                let sql = field == "sql_exec";
                let raw = read_str(inst.memory(), u(0), u(1))?;
                let topic = if raw.is_empty() { String::from(if sql { "db" } else { "source" }) } else { raw };
                if !topic_ok(&topic, if sql { "db" } else { "source" }) {
                    return Ok(-2i32 as u32);
                }
                if !sh.writes_allowed.iter().any(|t| *t == topic) {
                    return Ok(-3i32 as u32);
                }
                let req = parse_object(&read_str(inst.memory(), u(2), u(3))?)?;
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                if sql {
                    sh.stage(&topic, write_entry("exec", req));
                } else {
                    let Json::Object(members) = req else { return unsupported("source_push of a non-object request") };
                    let action = match members.iter().find(|(k, _)| k == "action") {
                        Some((_, Json::Str(a))) if a == "deleteRef" => "deleteRef",
                        _ => "push",
                    };
                    let rest = members.into_iter().filter(|(k, _)| k != "action").collect();
                    sh.stage(&topic, write_entry(action, Json::Object(rest)));
                }
                Ok(0)
            }
            ("chronolog_proc", "spawn") => self.proc_spawn(sh, sp, inst, u(0), u(1), u(2), u(3)),
            // Verifying a receipt inside a proof would need recursion: outside the profile.
            ("chronolog_proc", "deflate_raw") | ("chronolog_proc", "inflate_raw") | ("chronolog_proc", "cas_get") | ("chronolog_proc", "cas_put") | ("chronolog_proc", "zk_verify") => {
                Err(Stop::Unsupported(alloc::format!("chronolog_proc.{field}")))
            }
            ("wasi_ext", "pipe") => {
                sh.charge_host(inst, 0)?;
                if !valid(inst.memory(), s(0), 8) {
                    return Ok(ERRNO_FAULT);
                }
                let r = self.table.free(4);
                let w = self.table.free(r + 1);
                let net = self.table.net;
                if r < 0 || w < 0 || sh.nets[net].endpoints.len() + 2 > MAX_ENDPOINTS {
                    return Ok(ERRNO_MFILE);
                }
                let pipe = sh.schedule.pipe(self.table.pid as u32);
                let reader = sh.nets[net].create((pipe, PipeSide::Read));
                let writer = sh.nets[net].create((pipe, PipeSide::Write));
                self.table.handles.insert(r, reader);
                self.table.handles.insert(w, writer);
                let mem = inst.memory();
                set_u32(mem, u64::from(u(0)), r as u32)?;
                set_u32(mem, u64::from(u(0)) + 4, w as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "dup2") => {
                sh.charge_host(inst, 0)?;
                // No `flush` host hook in a run: the replaced description needs no write-back.
                Ok(sh.dup2(&mut self.table, s(0), s(1)))
            }
            ("wasi_ext", "posix_spawn") => self.posix_spawn(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), Some(s(6))),
            ("wasi_ext", "proc_exec") => self.posix_spawn(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), None),
            ("wasi_ext", "waitpid") => {
                sh.charge_host(inst, 0)?;
                if s(2) & !1 != 0 {
                    return Ok(ERRNO_INVAL);
                }
                // Any child (-1) answers with its status and then its PID
                let (me, any) = (self.table.pid as u32, s(0) == -1);
                if !valid(inst.memory(), s(1), if any { 8 } else { 4 }) {
                    return Ok(ERRNO_FAULT);
                }
                let wait = s(2) & 1 == 0;
                let Some(child) = (if any { sh.schedule.first_ended(me) } else { Some(s(0) as u32) }) else {
                    return Ok(ERRNO_CHILD);
                };
                match sh.schedule.reap(me, child, wait) {
                    None => Ok(ERRNO_CHILD),
                    Some(None) if wait => turn(Turn::Again),
                    Some(None) => Ok(ERRNO_AGAIN),
                    Some(Some(end)) => {
                        let status = end.signal.map_or((end.exit_code & 255) << 8, |signal| signal & 0x7f);
                        set_u32(inst.memory(), u64::from(u(1)), status as u32)?;
                        if any {
                            set_u32(inst.memory(), u64::from(u(1)) + 4, child)?;
                        }
                        Ok(ERRNO_SUCCESS)
                    }
                }
            }
            ("wasi_ext", "fork") => {
                sh.charge_host(inst, 0)?;
                if !valid(inst.memory(), s(1), 4) {
                    return Ok(ERRNO_INVAL);
                }
                turn(Turn::Fork { pid_out: u(1) })
            }
            ("wasi_ext", "thread_start") => {
                sh.charge_host(inst, 0)?;
                if !inst.has_threads()? {
                    return Ok(ERRNO_AGAIN.wrapping_neg());
                }
                Ok(match sh.schedule.start_thread(self.table.pid as u32) {
                    Ok(tid) => {
                        inst.start_thread(tid, u(0));
                        tid
                    }
                    Err(_) => ERRNO_AGAIN.wrapping_neg(),
                })
            }
            ("wasi_ext", "thread_exit") => {
                sh.charge_host(inst, 0)?;
                if sh.schedule.threads_of(self.table.pid as u32) > 1 {
                    return turn(Turn::Ended);
                }
                sh.sync_from(inst)?;
                Err(Stop::Exit(0))
            }
            ("wasi_ext", "thread_interrupt") => {
                sh.charge_host(inst, 0)?;
                Ok(if sh.schedule.interrupt_thread(self.table.pid as u32, u(0)) { 0 } else { ERRNO_SRCH })
            }
            // 0: `futex_wake` ended the wait, 2: its time was over
            ("wasi_ext", "futex_wait") => {
                sh.charge_host(inst, 0)?;
                let (pid, nanoseconds) = (self.table.pid as u32, big(1));
                let timer = sh.schedule.timer(pid);
                if sh.schedule.interrupted(pid) {
                    sh.schedule.awake(pid);
                    return Ok(0);
                }
                let due = (nanoseconds >= 0).then(|| timer.map_or_else(|| sh.after(nanoseconds as u128), |t| t.due));
                if due.is_some_and(|due| timer.is_some_and(|t| t.elapsed) || sh.over(due)) {
                    sh.schedule.awake(pid);
                    return Ok(2);
                }
                sh.schedule.wait_at(pid, u(0), due);
                turn(Turn::Again)
            }
            ("wasi_ext", "futex_wake") => {
                let woken = sh.schedule.wake_at(self.table.pid as u32, u(0), u(1));
                sh.charge_call(inst, 0, u64::from(woken))?;
                Ok(woken)
            }
            // Signals between processes are `posix-processes-v1`'s, which no proof covers.
            ("wasi_ext", "proc_kill") | ("wasi_ext", "sig_catch") => {
                sh.charge_host(inst, 0)?;
                Ok(ERRNO_NOSYS)
            }
            ("wasi_ext", "fd_lock") => {
                sh.charge_host(inst, 0)?;
                let op = s(1);
                let Some(&desc) = self.table.files.get(&s(0)) else {
                    return Ok(if self.table.handles.contains_key(&s(0)) { ERRNO_INVAL } else { ERRNO_BADF });
                };
                if !matches!(sh.descs[desc].kind, FdKind::File | FdKind::Dir) || !matches!(op, 1 | 2 | 8 | 17 | 18) {
                    return Ok(ERRNO_INVAL);
                }
                Ok(sh.lock(self.table.net, desc, op))
            }
            ("wasi_ext", "setsid") => {
                sh.charge_host(inst, 0)?;
                if !valid(inst.memory(), s(0), 4) {
                    return Ok(ERRNO_FAULT);
                }
                set_u32(inst.memory(), u64::from(u(0)), self.table.pid as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "munmap") | ("wasi_ext", "mprotect") | ("wasi_ext", "msync") => {
                // `map_shared` is outside the profile, so there is never a map to name.
                sh.charge_host(inst, 0)?;
                Ok(ERRNO_INVAL)
            }
            ("wasi_ext", "proc_ids") | ("wasi_ext", "sig_next") => {
                sh.charge_host(inst, 0)?;
                let len = if field == "proc_ids" { 8 } else { 4 };
                if !valid(inst.memory(), s(0), len) {
                    return Ok(ERRNO_FAULT);
                }
                let mem = inst.memory();
                if field == "proc_ids" {
                    set_u32(mem, u64::from(u(0)), self.table.pid as u32)?;
                    set_u32(mem, u64::from(u(0)) + 4, self.table.ppid as u32)?;
                } else {
                    set_u32(mem, u64::from(u(0)), 0)?;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "tty_get") | ("wasi_ext", "tty_set") => {
                // No terminal host hook in a run: every descriptor answers ENOTTY.
                sh.charge_host(inst, 0)?;
                let fd = s(0);
                Ok(if self.table.files.contains_key(&fd) || self.table.handles.contains_key(&fd) { ERRNO_NOTTY } else { ERRNO_BADF })
            }
            _ if call_params(module, field).is_some() => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
            _ => Err(Stop::Fault(alloc::format!("LinkError: {module}.{field}"))),
        }
    }

    /// The process's next random bytes. One that another started draws its own: with its parent's it would pick the names
    /// its parent picks.
    fn random(&mut self, sh: &Shared, len: usize) -> Vec<u8> {
        let bytes = match self.table.pid {
            1 => deterministic_random_bytes(&sh.intent_id, self.rng_counter, len),
            pid => deterministic_random_bytes(&alloc::format!("{}\0fork\0{pid}", sh.intent_id), self.rng_counter, len),
        };
        self.rng_counter += len.div_ceil(32) as u64;
        bytes
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_read(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, iovs: u32, iovs_len: u32, nread: u32, at: Option<i64>) -> HostResult {
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        let kind = sh.descs[i].kind;
        if !matches!(kind, FdKind::Stdin | FdKind::File | FdKind::Device) {
            return Ok(if at.is_none() && kind == FdKind::Dir { vfs::ERRNO_ISDIR } else { ERRNO_BADF });
        }
        let saved = sh.descs[i].offset;
        if let Some(o) = at {
            sh.descs[i].offset = o;
        }
        let result = (|| {
            let d = &sh.descs[i];
            if kind == FdKind::Device {
                let (none, draws) = (d.path == "/dev/null", d.path.ends_with("random"));
                let (parts, total) = pieces(sh, inst, iovs, iovs_len, if none { 0 } else { u64::MAX })?;
                sh.charge_call(inst, total, if draws { total.div_ceil(32) } else { 0 })?;
                let bytes = if draws { self.random(sh, total as usize) } else { Vec::new() };
                let (mem, mut at) = (inst.memory(), 0);
                for part in parts {
                    if draws {
                        let len = part.len();
                        mem[part].copy_from_slice(&bytes[at..at + len]);
                        at += len;
                    } else {
                        mem[part].fill(0);
                    }
                }
                set_u32(mem, u64::from(nread), total as u32)?;
                return Ok(ERRNO_SUCCESS);
            }
            let most = (d.size() as i64).saturating_sub(d.offset).max(0) as u64;
            let (parts, total) = pieces(sh, inst, iovs, iovs_len, most)?;
            sh.charge_host(inst, total)?;
            let mem = inst.memory();
            for part in parts {
                let d = &mut sh.descs[i];
                let (from, len) = (d.offset as usize, part.len());
                mem[part].copy_from_slice(&d.data[from..from + len]);
                d.offset += len as i64;
            }
            set_u32(mem, u64::from(nread), total as u32)?;
            Ok(ERRNO_SUCCESS)
        })();
        if at.is_some() {
            sh.descs[i].offset = saved;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_write(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, iovs: u32, iovs_len: u32, nwritten: u32, at: Option<i64>) -> HostResult {
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        if !sh.descs[i].writable {
            return Ok(ERRNO_BADF);
        }
        let saved = sh.descs[i].offset;
        if let Some(o) = at {
            sh.descs[i].offset = o;
        }
        let kind = sh.descs[i].kind;
        let result = (|| {
            let (parts, total) = pieces(sh, inst, iovs, iovs_len, u64::MAX)?;
            if kind == FdKind::File && total > 0 {
                let d = &sh.descs[i];
                let (old, start) = (d.size(), if d.append { d.size() } else { d.offset as u64 });
                let end = start + total;
                let rc = Self::change_file(sh, inst, i, old.max(end), total, |mem, data| {
                    data.resize(old.max(end) as usize, 0);
                    let mut at = start as usize;
                    for part in parts {
                        data[at..at + part.len()].copy_from_slice(&mem[part.clone()]);
                        at += part.len();
                    }
                })?;
                sh.descs[i].offset = end as i64;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
            } else {
                sh.charge_host(inst, total)?;
                if sh.descs[i].path == "/dev/full" && total > 0 {
                    return Ok(ERRNO_NOSPC);
                }
                for part in parts {
                    if matches!(kind, FdKind::Stdout | FdKind::Stderr) {
                        sh.output(self.sink, kind == FdKind::Stdout, &inst.memory()[part]);
                    }
                }
            }
            set_u32(inst.memory(), u64::from(nwritten), total as u32)?;
            Ok(ERRNO_SUCCESS)
        })();
        if at.is_some() {
            sh.descs[i].offset = saved;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_readdir(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, buf: u32, buf_len: u32, cookie: i64, used: u32) -> HostResult {
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        if !matches!(sh.descs[i].kind, FdKind::Dir | FdKind::Preopen) {
            return Ok(ERRNO_BADF);
        }
        if cookie < 0 {
            return Ok(ERRNO_INVAL);
        }
        let path = sh.descs[i].path.clone();
        let items = match sh.descs[i].package_dir.clone() {
            Some(items) => items,
            None => match sh.vfs.readdir(&path)? {
                Some(items) => items,
                None => return Ok(vfs::ERRNO_NOENT),
            },
        };
        if path == "/pkg" || path.starts_with("/pkg/") {
            sh.descs[i].package_dir = Some(items.clone());
        }
        let cap = buf_len as u64;
        let mut off: u64 = 0;
        {
            let mem = inst.memory();
            let mut k = cookie as u64;
            while k < items.len() as u64 && off < cap {
                let it = &items[k as usize];
                let name = it.name.as_bytes();
                let mut header = [0u8; 24];
                header[0..8].copy_from_slice(&(k + 1).to_le_bytes());
                header[8..16].copy_from_slice(&(it.ino as u64).to_le_bytes());
                header[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
                header[20..24].copy_from_slice(&u32::from(filetype(it.kind)).to_le_bytes());
                if cap - off < 24 {
                    // A truncated final dirent, even inside its header.
                    set_bytes(mem, &header[..(cap - off) as usize], u64::from(buf) + off)?;
                    off = cap;
                    break;
                }
                set_bytes(mem, &header, u64::from(buf) + off)?;
                off += 24;
                let copy = (name.len() as u64).min(cap - off);
                set_bytes(mem, &name[..copy as usize], u64::from(buf) + off)?;
                off += copy;
                if copy < name.len() as u64 {
                    break;
                }
                k += 1;
            }
        }
        sh.charge_host(inst, off)?;
        set_u32(inst.memory(), u64::from(used), off as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn path_open(&mut self, sh: &mut Shared, inst: &mut dyn Instance, dir_fd: i32, path_ptr: u32, path_len: u32, oflags: i32, rights: u64, fdflags: i32, out_fd: u32) -> HostResult {
        sh.charge_host(inst, u64::from(path_len))?;
        // `O_CREAT` of a directory's name makes nothing
        let found = if oflags & 1 == 0 {
            self.resolve_there(sh, inst.memory(), dir_fd, path_ptr, path_len)?
        } else {
            match self.resolve_rel(sh, inst.memory(), dir_fd, path_ptr, path_len)? {
                Ok((full, true)) => Err(match sh.vfs.stat(&vfs::parent_of(&full))? {
                    None => ERRNO_NOENT,
                    Some(above) if above.kind == NodeKind::Dir => vfs::ERRNO_ISDIR,
                    Some(_) => ERRNO_NOTDIR,
                }),
                other => other.map(|(full, _)| full),
            }
        };
        let full = match found {
            Ok(full) => full,
            Err(errno) => return Ok(errno),
        };
        let fd = self.table.open_slot(self.next_fd);
        if fd < 0 {
            return Ok(ERRNO_MFILE);
        }
        let creat = oflags & 1 != 0;
        let want_dir = oflags & 2 != 0;
        let excl = oflags & 4 != 0;
        let trunc = oflags & 8 != 0;
        let append = fdflags & 1 != 0;
        let mut st = sh.vfs.stat(&full)?;
        if st.is_some() && creat && excl {
            return Ok(ERRNO_EXIST);
        }
        if st.is_none() {
            if !creat {
                return Ok(ERRNO_NOENT);
            }
            let rc = sh.vfs.write_file(&full, Vec::new(), 0o644)?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
            st = sh.vfs.stat(&full)?;
        }
        let Some(st) = st else { return Ok(ERRNO_NOENT) };
        if want_dir && st.kind != NodeKind::Dir {
            return Ok(ERRNO_NOTDIR);
        }
        if st.kind == NodeKind::Dir {
            if creat || trunc {
                return Ok(vfs::ERRNO_ISDIR);
            }
            self.install(sh, fd, OpenFd::new(FdKind::Dir, &full, !st.read_only, false, Vec::new()));
            set_u32(inst.memory(), u64::from(out_fd), fd as u32)?;
            return Ok(ERRNO_SUCCESS);
        }
        if st.kind == NodeKind::Device {
            let target = match full.as_str() {
                "/dev/stdin" => Some(0),
                "/dev/stdout" => Some(1),
                "/dev/stderr" => Some(2),
                "/dev/chronolog" => return unsupported("/dev/chronolog"),
                _ => None,
            };
            match target {
                None => self.install(sh, fd, OpenFd::new(FdKind::Device, &full, true, false, Vec::new())),
                Some(t) => {
                    let Some(&desc) = self.table.files.get(&t) else { return Ok(ERRNO_BADF) };
                    sh.descs[desc].refs += 1;
                    self.table.files.insert(fd, desc);
                    self.next_fd = fd + 1;
                }
            }
            set_u32(inst.memory(), u64::from(out_fd), fd as u32)?;
            return Ok(ERRNO_SUCCESS);
        }
        if trunc && st.read_only {
            return Ok(ERRNO_ROFS);
        }
        // A file without its owner's write bit is opened to read. One made here is written through this descriptor
        let sealed = !st.read_only && st.mode & 0o200 == 0 && !sh.superuser;
        if sealed && (trunc || rights & RIGHT_FD_WRITE != 0) {
            return Ok(ERRNO_ACCES);
        }
        // Those who have the file open see what is written through this descriptor, and it sees what they write
        let shared = sh.descs.iter().position(|d| d.opens(&full));
        let (data, base) = match shared {
            _ if trunc => Default::default(),
            Some(i) => (sh.descs[i].data.clone(), sh.descs[i].base),
            None => match sh.vfs.open_committed(&full)? {
                Some(bytes) => (Rc::new(bytes), true),
                None => sh.vfs.read_overlay(&full),
            },
        };
        if trunc {
            for d in sh.descs.iter_mut().filter(|d| d.opens(&full)) {
                d.data = data.clone();
                d.base = false;
            }
            let rc = sh.vfs.write_file(&full, Vec::new(), 0o644)?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
        }
        let writable = !st.read_only && !sealed && (rights == 0 || rights & RIGHT_FD_WRITE != 0);
        let file = shared.map_or(sh.descs.len(), |i| sh.descs[i].file);
        let desc = OpenFd { data, base, file, ..OpenFd::new(FdKind::File, &full, writable, append, Vec::new()) };
        self.install(sh, fd, desc);
        set_u32(inst.memory(), u64::from(out_fd), fd as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_fdstat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        let Some(ep) = sh.endpoint(&self.table, fd) else { return Ok(ERRNO_BADF) };
        let side = ep.at.1;
        if !valid(inst.memory(), ptr, 24) {
            return Ok(ERRNO_FAULT);
        }
        let p = u64::from(ptr as u32);
        let mem = inst.memory();
        mem[p as usize..p as usize + 24].fill(0);
        set_u8(mem, p, FILETYPE_UNKNOWN)?;
        set_u16(mem, p + 2, if self.table.nonblock.contains(&fd) { 4 } else { 0 })?;
        let rights: u64 = (1 << 27) | if side == PipeSide::Read { 2 } else { 64 };
        set_u64(mem, p + 8, rights)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_filestat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        let Some(&id) = self.table.handles.get(&fd) else { return Ok(ERRNO_BADF) };
        let Some(ep) = sh.nets[self.table.net].endpoints.get(&id) else { return Ok(ERRNO_BADF) };
        let used = sh.schedule.length(ep.at.0) as u64;
        if !valid(inst.memory(), ptr, 64) {
            return Ok(ERRNO_FAULT);
        }
        let p = u64::from(ptr as u32);
        let mem = inst.memory();
        mem[p as usize..p as usize + 64].fill(0);
        set_u64(mem, p + 8, u64::from(id))?;
        set_u8(mem, p + 16, FILETYPE_UNKNOWN)?;
        set_u64(mem, p + 24, 1)?;
        set_u64(mem, p + 32, used)?;
        Ok(ERRNO_SUCCESS)
    }

    /// `WasiExt.poll`, once that much time more has passed: the events, or that none is there yet.
    fn poll(&mut self, sh: &mut Shared, inst: &mut dyn Instance, [subscriptions, out, count, events_out]: [i32; 4], elapse: u128) -> Result<Polled, Stop> {
        struct Event {
            userdata: u64,
            error: u32,
            kind: u8,
            nbytes: u64,
            hangup: bool,
        }
        sh.charge_host(inst, 0)?;
        if count <= 0 || count > MAX_FDS {
            return Ok(Polled::Answers(ERRNO_INVAL));
        }
        let mem = inst.memory();
        if !valid(mem, subscriptions, i64::from(count) * 48) || !valid(mem, out, i64::from(count) * 32) || !valid(mem, events_out, 4) {
            return Ok(Polled::Answers(ERRNO_FAULT));
        }
        sh.charge_call(inst, count as u64 * 48, count as u64)?;
        let pid = self.table.pid as u32;
        let (mut events, mut expired, mut ends, mut left) = (Vec::new(), Vec::new(), Vec::new(), None);
        for k in 0..count as usize {
            let at = subscriptions as u32 as usize + k * 48;
            let asks: [u8; 48] = inst.memory()[at..at + 48].try_into().expect("48 bytes");
            let long = |from: usize| u64::from_le_bytes(asks[from..from + 8].try_into().expect("8 bytes"));
            let word = |from: usize| u32::from_le_bytes(asks[from..from + 4].try_into().expect("4 bytes"));
            let event = |error: u32, nbytes: u64, hangup: bool| Event { userdata: long(0), error, kind: asks[8], nbytes, hangup };
            match asks[8] {
                0 if word(16) > 3 => events.push(event(ERRNO_INVAL, 0, false)),
                0 => {
                    let now = if asks[40] & 1 == 0 { 0 } else { sh.clock(word(16)) };
                    let rest = i128::from(long(24)) - i128::from(now) - elapse as i128;
                    if rest <= 0 {
                        expired.push(event(0, 0, false));
                    } else {
                        left = Some(left.map_or(rest as u128, |least: u128| least.min(rest as u128)));
                    }
                }
                1 | 2 => {
                    let fd = word(16) as i32;
                    if let Some(&id) = self.table.handles.get(&fd) {
                        let (pipe, side) = sh.nets[self.table.net].endpoints[&id].at;
                        ends.push((pipe, side));
                        let (length, room, readers, writers) = sh.schedule.state(pipe);
                        match (asks[8], side) {
                            (1, PipeSide::Read) if length > 0 || !writers => events.push(event(0, length as u64, !writers)),
                            (2, PipeSide::Write) if !readers || room >= PROCESS_PIPE_ATOMIC => {
                                events.push(event(if readers { 0 } else { ERRNO_PIPE }, room as u64, !readers));
                            }
                            // Asked for what the other end is for, it only tells that nobody has that any more
                            (1, PipeSide::Write) if !readers => events.push(event(ERRNO_PIPE, 0, true)),
                            (2, PipeSide::Read) if !writers => events.push(event(ERRNO_PIPE, 0, true)),
                            _ => {}
                        }
                    } else {
                        events.push(match self.entry(sh, fd) {
                            None => event(ERRNO_BADF, 0, false),
                            Some(e) if matches!(e.kind, FdKind::Stdin | FdKind::File) => event(0, e.size().saturating_sub(e.offset as u64), false),
                            Some(_) => event(0, 0, false),
                        });
                    }
                }
                _ => events.push(event(ERRNO_INVAL, 0, false)),
            }
        }
        if events.is_empty() {
            events = expired;
        }
        if events.is_empty() {
            // Of a wait that has a time limit, that comes first: it lets the others go on, and is over once they have done the work
            let timer = sh.schedule.timer(pid);
            let due = left.map(|left| timer.map_or_else(|| sh.after(left), |t| t.due));
            let over = match due {
                Some(due) => timer.is_some_and(|t| t.elapsed) || sh.over(due),
                None => ends.is_empty(),
            };
            if over {
                return Ok(Polled::Waits(left));
            }
            sh.schedule.wait_for(pid, ends, due);
            return turn(Turn::Again);
        }
        sh.schedule.awake(pid);
        let mem = inst.memory();
        for (k, event) in events.iter().enumerate() {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&event.userdata.to_le_bytes());
            bytes[8..10].copy_from_slice(&(event.error as u16).to_le_bytes());
            bytes[10] = event.kind;
            bytes[16..24].copy_from_slice(&event.nbytes.to_le_bytes());
            bytes[24] = u8::from(event.hangup);
            set_bytes(mem, &bytes, u64::from(out as u32) + k as u64 * 32)?;
        }
        set_u32(mem, u64::from(events_out as u32), events.len() as u32)?;
        Ok(Polled::Answers(ERRNO_SUCCESS))
    }

    /// `WasiExt.transfer` for a pipe end.
    #[allow(clippy::too_many_arguments)]
    fn ext_transfer(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, count: i32, out: i32, write: bool) -> HostResult {
        sh.charge_call(inst, 0, if count > 1024 { 0 } else { count.max(0) as u64 })?;
        let net = self.table.net;
        let Some(&id) = self.table.handles.get(&fd) else { return Ok(ERRNO_BADF) };
        let (pipe, side) = sh.nets[net].endpoints[&id].at;
        if write != (side == PipeSide::Write) {
            return Ok(ERRNO_BADF);
        }
        if !(0..=1024).contains(&count) {
            return Ok(ERRNO_INVAL);
        }
        let mem = inst.memory();
        if !valid(mem, ptr, i64::from(count) * 8) || !valid(mem, out, 4) {
            return Ok(ERRNO_FAULT);
        }
        let mut vectors: Vec<(u64, u64)> = Vec::new();
        let mut total: u64 = 0;
        for k in 0..count as u64 {
            let at = u64::from(ptr as u32) + k * 8;
            let base = get_u32(mem, at)?;
            let len = get_u32(mem, at + 4)?;
            if !valid(mem, base as i32, i64::from(len)) {
                return Ok(ERRNO_FAULT);
            }
            vectors.push((u64::from(base), u64::from(len)));
            total += u64::from(len);
        }
        let (pid, wait) = (self.table.pid as u32, !self.table.nonblock.contains(&fd));
        let mut size = 0u64;
        if write {
            // A write that waits goes in as room comes, and answers with all of it, as on Linux
            let thread = sh.schedule.thread().unwrap_or(pid);
            size = self.sent.remove(&thread).unwrap_or(0);
            loop {
                let room = match sh.schedule.may_write(pid, pipe, total - size, wait) {
                    Ok(room) => room as u64,
                    Err(Blocked::BrokenPipe) if size == 0 => return Ok(ERRNO_PIPE),
                    Err(Blocked::BrokenPipe) => break,
                    Err(Blocked::Waits) if !wait => return Ok(ERRNO_AGAIN),
                    Err(Blocked::Waits) => {
                        self.sent.insert(thread, size);
                        return turn(Turn::Again);
                    }
                };
                sh.schedule.put(pipe, &gather(inst.memory(), &vectors, size, room));
                size += room;
                if !wait || size == total {
                    break;
                }
            }
        } else {
            let Some(bytes) = sh.schedule.read(pid, pipe, total, wait) else {
                return if wait { turn(Turn::Again) } else { Ok(ERRNO_AGAIN) };
            };
            let mem = inst.memory();
            for (base, len) in vectors {
                let part = len.min(bytes.len() as u64 - size);
                mem[base as usize..(base + part) as usize].copy_from_slice(&bytes[size as usize..(size + part) as usize]);
                size += part;
            }
        }
        sh.charge_host(inst, size + count as u64 * 8)?;
        set_u32(inst.memory(), u64::from(out as u32), size as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn posix_spawn(&mut self, sh: &mut Shared, inst: &mut dyn Instance, path_ptr: i32, path_len: i32, argv: i32, len: i32, actions: i32, count: i32, out: Option<i32>) -> HostResult {
        sh.charge_host(inst, 0)?;
        if !(1..=4096).contains(&path_len) || !(0..=65536).contains(&len) || !(0..=4096).contains(&count) {
            return Ok(ERRNO_INVAL);
        }
        {
            let mem = inst.memory();
            if !valid(mem, path_ptr, i64::from(path_len)) || !valid(mem, argv, i64::from(len)) || !valid(mem, actions, i64::from(count) * 12) || out.is_some_and(|out| !valid(mem, out, 4)) {
                return Ok(ERRNO_FAULT);
            }
        }
        sh.charge_host(inst, (path_len + len + count * 12) as u64)?;
        let Some(path) = ext_text(inst.memory(), path_ptr, path_len) else { return Ok(ERRNO_INVAL) };
        // An absolute path, as the caller resolved it against its own working directory.
        if !path.starts_with('/') || path.contains('\0') {
            return Ok(ERRNO_NOENT);
        }
        let Some(arg_text) = ext_text(inst.memory(), argv, len) else { return Ok(ERRNO_INVAL) };
        let mut args: Vec<String> = if len > 0 { arg_text.split('\0').map(String::from).collect() } else { alloc::vec![path.clone()] };
        if args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        if args.len() > 1024 {
            return Ok(ERRNO_INVAL);
        }
        // It has its PID, and the job counts its pipe ends, once it is started (`reference.rs`)
        let mut child = match out {
            Some(_) => sh.inherit(&self.table, 0),
            None => sh.replacement(&self.table),
        };
        let mut env: Option<Vec<(String, String)>> = None;
        let mut cwd: Option<String> = None;
        let mut max_fuel: Option<u64> = None;
        let mut started = None;
        let result = (|| -> HostResult {
            for k in 0..count as u64 {
                let at = u64::from(actions as u32) + k * 12;
                let (op, from, to) = {
                    let mem = inst.memory();
                    (get_i32(mem, at)?, get_i32(mem, at + 4)?, get_i32(mem, at + 8)?)
                };
                let rc = if op == 1 {
                    sh.dup2(&mut child, from, to)
                } else if op == 2 && to == 0 {
                    sh.close(&mut child, from)
                } else if op == 3 || op == 4 {
                    launch_option(sh, inst, op, from, to, &mut env, &mut cwd)?
                } else if op == 5 {
                    let fuel = u64::from(to as u32) << 32 | u64::from(from as u32);
                    max_fuel = Some(fuel);
                    if (1..=crate::json::MAX_SAFE_INTEGER as u64).contains(&fuel) { 0 } else { ERRNO_INVAL }
                } else {
                    ERRNO_INVAL
                };
                if rc != 0 {
                    return Ok(rc);
                }
            }
            // A libc looks for its files there, and asks what it may do with them
            if !child.files.contains_key(&ROOT_FD) && !child.handles.contains_key(&ROOT_FD) {
                child.files.insert(ROOT_FD, sh.descs.len());
                sh.descs.push(OpenFd::root());
            }
            let Some(name) = package_command(&path) else {
                // The runtime runs a program file by its path; posix/v1 proves no such run.
                return match sh.vfs.stat(&path)? {
                    None => Ok(ERRNO_NOENT),
                    Some(_) => unsupported("wasi_ext.posix_spawn of a program file"),
                };
            };
            let Some(pkg) = sh.package_ref(name).map(String::from) else {
                return Ok(ERRNO_NOENT);
            };
            let exe = sh.resolve(&pkg, name)?;
            let launch = Launch {
                args: args.clone(),
                env: merge_env(&sh.executables[exe].env, env.as_deref().unwrap_or(&self.env)),
                cwd: cwd.clone().unwrap_or_else(|| self.cwd.clone()),
            };
            started = Some((exe, launch));
            Ok(ERRNO_SUCCESS)
        })();
        match started {
            Some((exe, launch)) => turn(match out {
                Some(out) => Turn::Start { exe, launch, table: child, max_fuel, pid_out: out as u32 },
                None => Turn::Exec { exe, launch, table: child, max_fuel },
            }),
            None => {
                sh.close_handles(&mut child);
                result
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn proc_spawn(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, req_ptr: u32, req_len: u32, out_ptr: u32, out_cap: u32) -> HostResult {
        if self.depth >= MAX_SPAWN_DEPTH || sh.spawn_count >= MAX_SPAWN_COUNT {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:spawn_limit\"}".to_vec(), out_ptr, out_cap);
        }
        let text = read_str(inst.memory(), req_ptr, req_len)?;
        let req = parse_object(&text)?;
        // `guestFuelLimit`: anything but a positive safe integer makes the request malformed.
        let max_fuel = match req.get("maxFuel") {
            None => None,
            Some(Json::Int(n)) if *n > 0 => Some(*n as u64),
            Some(_) => return Err(Stop::Refused { errno: ERRNO_ILSEQ, read: text.encode_utf16().count() as u64 }),
        };
        sh.charge_host(inst, u64::from(req_len))?;
        let package = req.get("package").and_then(Json::as_str).map(String::from);
        let target = match &package {
            Some(p) => sh.package_ref(p).map(String::from),
            None => {
                if req.get("program").is_some_and(|p| p.as_str().is_some()) {
                    return unsupported("chronolog_proc.spawn of a CAS program by reference");
                }
                None
            }
        };
        let Some(target) = target else {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:unknown_package\"}".to_vec(), out_ptr, out_cap);
        };
        sh.spawn_count += 1;
        let args: Vec<String> = match req.get("args") {
            Some(Json::Array(items)) => items.iter().map(js_string).collect::<Result<_, _>>()?,
            _ => alloc::vec![package.clone().unwrap_or_else(|| String::from("child"))],
        };
        let bin = package.clone().unwrap_or_else(|| args.first().cloned().unwrap_or_default());
        let exe = sh.resolve(&target, &bin)?;
        let stdin = match (req.get("stdinBase64"), req.get("stdin")) {
            (Some(Json::Str(b)), _) => base64_decode(b).ok_or(Stop::Refused { errno: ERRNO_ILSEQ, read: 0 })?,
            (_, Some(Json::Str(t))) => t.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        let base_env: Vec<(String, String)> = match req.get("env") {
            Some(Json::Object(m)) => m.iter().map(|(k, v)| Ok((k.clone(), js_string(v)?))).collect::<Result<_, Stop>>()?,
            _ => self.env.clone(),
        };
        let cwd = match req.get("cwd") {
            Some(Json::Str(c)) => c.clone(),
            _ => self.cwd.clone(),
        };
        let launch = Launch { args, env: merge_env(&sh.executables[exe].env, &base_env), cwd };
        let child = Process::root(sh, launch, stdin);
        let child = Process { depth: self.depth + 1, ..child };
        let sink = child.sink;
        let caller = sh.budget;
        let own = sh.within(caller, sh.executables[exe].limits.max_fuel.into_iter().chain(max_fuel).min());
        sh.run_for(own);
        let ended = sp.spawn(sh, exe, child, caller);
        sh.run_for(caller);
        // The parent's counter holds what is left however the child ended.
        sh.sync_to(inst);
        // A child stopped by a signal exits as a shell reports it: 128 plus the signal.
        let end = ended?;
        let (code, signal) = match end.signal {
            None => (end.exit_code, String::new()),
            Some(signal) => (128 + signal, alloc::format!(",\"signal\":{signal}")),
        };
        let (out, err) = sh.sink_output(sink);
        let payload = alloc::format!(
            "{{\"ok\":true,\"exitCode\":{code}{signal},\"stdoutBase64\":\"{}\",\"stderrBase64\":\"{}\"}}",
            crate::json::base64(out),
            crate::json::base64(err)
        );
        self.write_out(inst, payload.into_bytes(), out_ptr, out_cap)
    }
}

/// `WasiExt.launchOption`: a replaced environment (3) or working directory (4).
fn launch_option(sh: &mut Shared, inst: &mut dyn Instance, op: i32, ptr: i32, len: i32, env: &mut Option<Vec<(String, String)>>, cwd: &mut Option<String>) -> HostResult {
    if len < 0 || len > (if op == 3 { 65536 } else { 4096 }) || (op == 4 && len < 1) {
        return Ok(ERRNO_INVAL);
    }
    if !valid(inst.memory(), ptr, i64::from(len)) {
        return Ok(ERRNO_FAULT);
    }
    sh.charge_host(inst, len as u64)?;
    let Some(text) = ext_text(inst.memory(), ptr, len) else { return Ok(ERRNO_INVAL) };
    if op == 3 && len > 0 && !text.ends_with('\0') {
        return Ok(ERRNO_INVAL);
    }
    if op == 4 {
        if !text.starts_with('/') || text.contains('\0') {
            return Ok(ERRNO_INVAL);
        }
        *cwd = Some(text);
        return Ok(ERRNO_SUCCESS);
    }
    let mut map: Vec<(String, String)> = Vec::new();
    if len > 0 {
        for entry in text[..text.len() - 1].split('\0') {
            let Some(eq) = entry.find('=').filter(|&e| e >= 1) else { return Ok(ERRNO_INVAL) };
            let (k, v) = (String::from(&entry[..eq]), String::from(&entry[eq + 1..]));
            match map.iter_mut().find(|(ok, _)| *ok == k) {
                Some(slot) => slot.1 = v,
                None => map.push((k, v)),
            }
        }
    }
    *env = Some(map);
    Ok(ERRNO_SUCCESS)
}

/// `packageCommand`: the package `/pkg/<name>` names, or none for any other path.
fn package_command(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/pkg/")?;
    let ok = (1..=64).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'));
    (ok && name != "." && name != "..").then_some(name)
}

fn topic_ok(topic: &str, base: &str) -> bool {
    match topic.strip_prefix(base) {
        Some("") => true,
        Some(rest) => rest.strip_prefix('/').is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))),
        None => false,
    }
}

fn write_entry(command: &str, arguments: Json) -> Json {
    Json::Object(alloc::vec![(String::from("command"), Json::Str(String::from(command))), (String::from("arguments"), arguments)])
}

/// `JSON.stringify(ans.error !== undefined ? {ok: false, error} : {ok: true, value: value ?? null})`.
fn answer_bytes(ans: &Json) -> Vec<u8> {
    let mut out = String::new();
    match ans.get("error") {
        Some(e) => {
            out.push_str("{\"ok\":false,\"error\":");
            e.stringify(&mut out);
        }
        None => {
            out.push_str("{\"ok\":true,\"value\":");
            ans.get("value").unwrap_or(&Json::Null).stringify(&mut out);
        }
    }
    out.push('}');
    out.into_bytes()
}

/// The overlay map and key that hold a description's path, if it is in `/tmp` or `/mnt`.
fn overlay_slot(path: &str) -> Option<(bool, String)> {
    let p = vfs::norm_path(path)?;
    for (prefix, tmp) in [("/tmp", true), ("/mnt", false)] {
        if p == prefix {
            return Some((tmp, String::from("/")));
        }
        if let Some(rest) = p.strip_prefix(prefix) {
            if rest.starts_with('/') {
                return Some((tmp, String::from(rest)));
            }
        }
    }
    None
}

#[allow(dead_code)]
const _UNUSED: [u32; 3] = [ERRNO_EXIST, ERRNO_NOTDIR, ERRNO_ROFS];
