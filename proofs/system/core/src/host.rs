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
//! different program): what is in `/proc`, `/sys/procs` and writes to the log as files, `deflate_raw`/`inflate_raw`, and JSON numbers that are not
//! safe integers.

use crate::content::{Content, Hash, Stored};
use crate::json::{decode_utf8, js_cmp, Json, ParseError};
use crate::memory::Mem;
use crate::schedule::{PROCESS_PIPE_ATOMIC, PROCESS_PIPE_CAPACITY, Blocked, End as PipeSide, FutexWord, Pick, PipeEnd, ProcessEnd, ProcessSchedule, ReapOutcome, NEWS_CONTINUED, NEWS_STOPPED, PROCESS_TURN_FUEL};
use crate::script::{program_of, starts_another, Holds, Not, ProgramFiles, SCRIPT_HEAD};
use crate::shared_maps::{self, ProcessMaps, SharedMap, SharedTarget};
use crate::signals::{Begins, Signals};
use crate::sockets::{self, Passed, Endpoint, EndpointKind, Net};
use crate::vfs::{self, NodeKind, Stat, Vfs};
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use sha2::Digest;

pub const HOST_CALL_FUEL: u64 = 1;
/// What `chronolog_proc.zk_verify` costs beside its bytes (`ZK_VERIFY_FUEL` of `process-proof-verifier.ts`).
const ZK_VERIFY_FUEL: u64 = 20_000_000;
pub const HOST_BYTES_PER_FUEL: u64 = 32 * 1024;
pub const MAX_STDIO_BYTES: u64 = 4 * 1024 * 1024;
/// The jobs that a run may have inside one another (`chronolog_proc.spawn`), what those that wait for one may have on the host's
/// stack in units of call depth, and what the host itself has there for each.
const MAX_SPAWN_DEPTH: u32 = 64;
const MAX_STACKED_UNITS: u64 = 1024;
const HOST_FRAME_UNITS: u64 = 8;
const MAX_FDS: i32 = 1024;
const MAX_ENDPOINTS: usize = 8192;

const ERRNO_SUCCESS: u32 = 0;
const ERRNO_ACCES: u32 = 2;
const ERRNO_ADDRINUSE: u32 = 3;
const ERRNO_AFNOSUPPORT: u32 = 5;
pub(crate) const ERRNO_AGAIN: u32 = 6;
const ERRNO_BADF: u32 = 8;
const ERRNO_CHILD: u32 = 12;
const ERRNO_CONNREFUSED: u32 = 14;
const ERRNO_DESTADDRREQ: u32 = 17;
const ERRNO_SRCH: u32 = 71;
const ERRNO_DEADLK: u32 = 16;
const ERRNO_EXIST: u32 = 20;
const ERRNO_FAULT: u32 = 21;
const ERRNO_FBIG: u32 = 22;
const ERRNO_ILSEQ: u32 = 25;
const ERRNO_INVAL: u32 = 28;
const ERRNO_ISCONN: u32 = 30;
const ERRNO_MFILE: u32 = 33;
const ERRNO_MSGSIZE: u32 = 35;
const ERRNO_NOEXEC: u32 = 45;
const ERRNO_NOENT: u32 = 44;
pub(crate) const ERRNO_NOMEM: u32 = 48;
const ERRNO_NOSPC: u32 = 51;
const ERRNO_NOSYS: u32 = 52;
const ERRNO_NOTCONN: u32 = 53;
const ERRNO_NOTDIR: u32 = 54;
const ERRNO_NOTSOCK: u32 = 57;
const ERRNO_OPNOTSUPP: u32 = 58;
const ERRNO_NXIO: u32 = 60;
const ERRNO_PERM: u32 = 63;
const ERRNO_NOTTY: u32 = 59;
const ERRNO_CONNRESET: u32 = 15;
const ERRNO_PIPE: u32 = 64;
const ERRNO_ROFS: u32 = 69;
const ERRNO_RANGE: u32 = 68;
pub const SIGCHLD: i32 = 17;
pub(crate) const SIGKILL: i32 = 9;
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const FILETYPE_SYMBOLIC_LINK: u8 = 7;

/// The engine side of a running instance: linear memory and the injected fuel global.
pub trait Instance {
    fn memory(&mut self) -> Mem<'_>;
    fn fuel(&mut self) -> i64;
    fn set_fuel(&mut self, value: i64);
    /// The program asks whether its turn is over (`Shared::turn_over`) at the next place for it once no more fuel than this is left.
    fn set_turn_end(&mut self, _fuel: i64) {}
    /// Whether the program can't stop where it is: it may have to run whole, or the host has called what runs. The runtime then has others go on from within its call.
    fn stays(&mut self) -> bool;
    /// Whether the program can start threads (`docs/THREADS.md`) where it is, on an engine that knows them.
    fn has_threads(&mut self) -> Result<bool, Stop> {
        unsupported("wasi_ext.thread_start (the reference image proves runs with threads)")
    }
    /// The thread `tid` begins, with a copy of the globals: `wasi_thread_start(tid, arg)`.
    fn start_thread(&mut self, _tid: u32, _arg: u32) {}
    /// How deep the program's calls are where it makes this one of the host, in the units that bound them (`frameUnits`). Not
    /// known of code that the host has called, a library's constructor.
    fn call_depth(&mut self) -> Result<u64, Stop>;
}

/// What [`Instance::call_depth`] says where the host has called what runs.
pub fn depth_inside<T>() -> Result<T, Stop> {
    unsupported("chronolog_proc.spawn in a library's constructor")
}

/// Runs a job inside a call (`chronolog_proc.spawn`) on the same engine.
pub trait Spawner {
    /// Whether `executables[exe]` is a program that can start.
    fn starts(&mut self, sh: &Shared, exe: usize) -> Result<bool, Stop>;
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
    /// `group`: the process group it starts in (`ProcessSchedule::starts_in`), where that is not its parent's.
    Start { exe: usize, launch: Launch, table: Table, max_fuel: Option<u64>, group: Option<i32>, pid_out: u32 },
    /// `proc_exec`: the program takes the place of the one that called.
    Exec { exe: usize, launch: Launch, table: Table, max_fuel: Option<u64> },
    /// The process killed itself with an uncaught signal (`proc_kill`).
    KillSelf(i32),
    /// It ended another (`proc_kill`), and goes on at once with the answer 0 when that has given back its descriptors.
    Killed,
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
            Stop::Turn(how) if matches!(*how, Turn::KillSelf(_)) => Stop::Turn(how),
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
    /// `/dev/chronolog`: `data` is the answer that it gives, `request` what was written of the next request.
    Chronolog,
}

/// The descriptor by which a program's libc reaches every absolute path.
const ROOT_FD: i32 = 3;
const ALL_RIGHTS: u64 = 0x1fff_ffff;
const RIGHT_FD_READ: u64 = 0x2;
const RIGHT_FD_WRITE: u64 = 0x40;

/// An open file description (`OpenFd`), shared by every descriptor that refers to it.
pub struct OpenFd {
    /// The descriptors of all processes that refer to it.
    refs: u32,
    kind: FdKind,
    path: String,
    writable: bool,
    /// Opened without the right to read: reads and maps are refused.
    write_only: bool,
    append: bool,
    offset: i64,
    data: Content,
    /// A drive file as the run found it, which no write has changed yet: `PagedFile`'s base.
    base: bool,
    /// Unflushed `/mnt` write pending flush on close (matching `QuantumFd.dirty` in `wasi-proc-v3-quantum.ts`).
    dirty: bool,
    package_dir: Option<Vec<vfs::DirItem>>,
    /// Which file it is: descriptions with the same number share its content.
    file: usize,
    /// The file was removed or replaced: what is written now shows in no path.
    detached: bool,
    request: Vec<u8>,
}

impl OpenFd {
    fn new(kind: FdKind, path: &str, writable: bool, append: bool, data: Vec<u8>) -> OpenFd {
        OpenFd { refs: 1, kind, path: String::from(path), writable, write_only: false, append, offset: 0, data: data.into(), base: false, dirty: false, package_dir: None, file: 0, detached: false, request: Vec::new() }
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
        self.data.len()
    }
}

#[derive(Default)]
pub(crate) struct Sink {
    stdout: Vec<u8>,
    stdout_total: u64,
    stderr: Vec<u8>,
    stderr_total: u64,
}

/// In place of a descriptor: the directory of the process, as on Linux.
const AT_FDCWD: i32 = -100;
/// The descriptor is closed for a program that takes the place of the one that has it, or that is started.
const CLOEXEC: i32 = 0x80000;
/// `dup2`: only onto a number that no descriptor has.
const ONLY_FREE: i32 = 2;
/// The umask that every run begins with.
const FIRST_UMASK: i32 = 0o022;
/// `WASM_ENGINE_LIMITS.module_size`: no longer file starts anything.
const MODULE_BYTES: i64 = 1 << 30;

/// `ExtDescriptors`: a process's descriptor table, and what else a process hands on to one that it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    files: BTreeMap<i32, usize>,
    handles: BTreeMap<i32, u32>,
    /// The pipe ends that answer `EAGAIN` instead of waiting (`O_NONBLOCK`).
    nonblock: BTreeSet<i32>,
    /// Those that a program which takes this one's place, or is started, does not get.
    cloexec: BTreeSet<i32>,
    /// The description of the directory where paths begin that don't begin with `/`: a rename moves it. A process and its copies may have one.
    cwd: usize,
    /// The permissions that nothing gets which the process makes.
    umask: i32,
    /// For a table that no program has yet: the signals that it begins with.
    begins: Begins,
    net: usize,
    pub pid: i32,
    pub ppid: i32,
    pub first: i32,
}

impl Table {
    /// The signals that the program begins with which gets it.
    pub fn begins(&self) -> Begins {
        self.begins
    }
    fn free(&self, start: i32) -> i32 {
        (start.max(0)..MAX_FDS).find(|&fd| fd != ROOT_FD && !self.files.contains_key(&fd) && !self.handles.contains_key(&fd)).unwrap_or(-1)
    }
    fn open_slot(&self, next_fd: i32) -> i32 {
        if self.first == 0 {
            return self.free(0);
        }
        let slot = self.free(next_fd);
        if slot < 0 && next_fd > 4 {
            self.free(4)
        } else {
            slot
        }
    }
}

/// What a call of the host costs that moves `bytes` and `items`.
fn host_fuel(bytes: u64, items: u64) -> u64 {
    HOST_CALL_FUEL + if bytes > 0 { HOST_CALL_FUEL + bytes / HOST_BYTES_PER_FUEL } else { 0 } + list_fuel(items)
}

// --- The run ------------------------------------------------------------------------------

/// What [`Shared`] has of one job, whose processes are numbered from 1.
#[derive(Default)]
pub(crate) struct OfJob {
    schedule: ProcessSchedule,
    signals: BTreeMap<i32, Signals>,
    all_maps: BTreeMap<i32, ProcessMaps>,
    killed_pids: Vec<u32>,
    turn_end: i64,
    mid_turn: bool,
}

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
    /// How long a job in slices has run when this step begins.
    pub elapsed_ms: u64,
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
    /// How deep the calls are of each process that waits for a job of its own, the outermost first.
    pub(crate) stacked: Vec<u64>,
    /// The run's first process was started with `UID=0`: it writes files whatever their mode.
    pub superuser: bool,
    /// POSIX descriptor allocation, signals, modes and spawn limits, as every whole run has them. Not a job that is proved in slices (`as_slices_prove`).
    pub posix_processes: bool,
    /// Anonymous `MAP_SHARED` backing buffers shared across `fork`.
    pub(crate) anon_buffers: Vec<Vec<u8>>,
    /// Per-process `MAP_SHARED` mapping tables, keyed by PID.
    pub(crate) all_maps: BTreeMap<i32, ProcessMaps>,
    /// What each process does with signals, by PID: none that does nothing special.
    pub(crate) signals: BTreeMap<i32, Signals>,
    /// The directory in which the run's first process ended, if it is there and not `/`, where every run begins.
    pub(crate) last: Option<String>,
    /// PIDs killed by another process via `proc_kill` since the last turn check.
    pub killed_pids: Vec<u32>,
    /// Signal that ended the root process (other than `SIGXCPU`), if any.
    pub root_signal: Option<i32>,
    pub users: BTreeMap<String, UserAnswer>,
    pub user_reads: BTreeMap<String, String>,
    /// Of the job that runs.
    pub schedule: ProcessSchedule,
    /// How other proofs are made sure of, and by which image (`Invocation::by`).
    pub(crate) proven: Option<(crate::statement::Proven, [u8; 32])>,
    /// The proofs that the run took, each once: the image and the SHA-256 of the journal.
    pub(crate) given: Vec<([u8; 32], [u8; 32])>,
    /// Optional slice fuel floor for quantum-stepped execution: when set, `turn_over` stops the slice
    /// as soon as `inst.fuel() <= floor`.
    pub quantum_floor: Option<i64>,
    /// Set to `true` by `turn_over` when the slice reached `quantum_floor`.
    pub slice_stopped: bool,
    /// The fuel at which the turn that is under way ends.
    pub(crate) turn_end: i64,
    /// `turn_over` stopped a program only since the step is over: its turn goes on in the next one.
    pub(crate) mid_turn: bool,
}

impl Shared {
    /// Another job goes on from here: what the one has that ran until now.
    pub(crate) fn change_job(&mut self, to: OfJob) -> OfJob {
        let OfJob { schedule, signals, all_maps, killed_pids, turn_end, mid_turn } = to;
        OfJob {
            schedule: core::mem::replace(&mut self.schedule, schedule),
            signals: core::mem::replace(&mut self.signals, signals),
            all_maps: core::mem::replace(&mut self.all_maps, all_maps),
            killed_pids: core::mem::replace(&mut self.killed_pids, killed_pids),
            turn_end: core::mem::replace(&mut self.turn_end, turn_end),
            mid_turn: core::mem::replace(&mut self.mid_turn, mid_turn),
        }
    }
    /// `stackFull`: whether one more job, or a process that cannot stop, would take more of the host's stack than there may be.
    fn stack_full(&self) -> bool {
        self.stacked.iter().fold(HOST_FRAME_UNITS, |units, depth| units + HOST_FRAME_UNITS + depth) > MAX_STACKED_UNITS
    }
    /// Notes that the run was told that a proof holds. A guest does so only where it made sure, and the statement names each once.
    pub fn take_proof(&mut self, image: [u8; 32], journal: &[u8]) {
        let taken = (image, crate::statement::sha256(&[journal]));
        if !self.given.contains(&taken) {
            self.given.push(taken);
        }
    }

    #[doc(hidden)]
    pub fn open_file_for_test(&mut self, path: &str, bytes: Vec<u8>) -> usize {
        let idx = self.descs.len();
        self.descs.push(OpenFd {
            refs: 1,
            kind: FdKind::File,
            path: String::from(path),
            writable: true,
            write_only: false,
            append: false,
            offset: 0,
            data: Content::from(bytes),
            base: false,
            dirty: false,
            package_dir: None,
            file: idx,
            detached: false,
            request: Vec::new(),
        });
        idx
    }

    #[doc(hidden)]
    pub fn insert_maps_for_test(&mut self, pid: i32, pm: ProcessMaps) {
        self.all_maps.insert(pid, pm);
    }

    #[doc(hidden)]
    pub fn mapping_file_desc_for_test(&self, pid: i32, addr: u32) -> Option<usize> {
        let pm = self.all_maps.get(&pid)?;
        match pm.maps.get(&addr)?.target {
            SharedTarget::File { desc, .. } => Some(desc),
            SharedTarget::Anon(_) => None,
        }
    }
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
    fn clock(&mut self, id: u32) -> u64 {
        let nanoseconds = |work: u64| (u128::from(work) * 1_000_000_000 / WORK_PER_SECOND) as u64;
        match id {
            // A step of a job in slices: the time is the step's own, or that of the last change to a file, if later
            0 if self.vfs.in_slices => self.vfs.step_ns(),
            1 if self.vfs.in_slices => (u128::from(self.elapsed_ms) * 1_000_000 + u128::from(nanoseconds(self.used()))) as u64,
            0 if self.posix_processes => {
                self.vfs.passed_ns = nanoseconds(self.now());
                self.vfs.now_ns()
            }
            0 => (self.time_ms.wrapping_mul(1_000_000) as u64).wrapping_add(nanoseconds(self.now())),
            1 => nanoseconds(self.now()),
            _ => nanoseconds(self.used()),
        }
    }
    /// For a job that is proved in slices. A program's signals arrive between instructions, which no slice does. Without POSIX
    /// processes nothing queues one, so what the runtime runs to raise them does nothing: the calls that would are `NOSYS` here.
    pub fn as_slices_prove(&mut self) {
        self.posix_processes = false;
        self.vfs.posix = false;
        self.vfs.nix_nodes.clear();
    }
    /// Keep `vfs.passed_ns` in sync with the run's monotonic clock before any VFS mutation.
    fn sync_vfs_clock(&mut self) {
        if self.posix_processes {
            self.vfs.passed_ns = (u128::from(self.now()) * 1_000_000_000 / WORK_PER_SECOND) as u64;
        }
    }
    /// What was written through this open file goes out, at its close or sync (`wasi-proc-v3-quantum.ts` `flush`). `/tmp` is written through, and the drive sees it there too.
    fn flush(&mut self, desc: usize) {
        let d = &mut self.descs[desc];
        if d.dirty && !d.detached && d.kind == FdKind::File {
            if let Some((false, sub)) = overlay_slot(&d.path) {
                if !self.vfs.drive.mounted {
                    self.vfs.flushed_paths.insert(sub);
                }
            }
            d.dirty = false;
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
    /// `beginTurn`: a process has a whole turn from here on, once it has paid for what it takes (`take_shared`).
    pub fn begin_turn(&mut self, inst: &mut dyn Instance) {
        let left = inst.fuel();
        self.turn_end = if left > PROCESS_TURN_FUEL as i64 { left - PROCESS_TURN_FUEL as i64 } else { -1 };
        self.mark_turn(inst);
    }
    /// Has `inst` ask at the end of its turn, or of the step if that is sooner.
    pub(crate) fn mark_turn(&mut self, inst: &mut dyn Instance) {
        inst.set_turn_end(self.step_end().map_or(self.turn_end, |step| self.turn_end.max(step)));
    }
    /// Where the step ends, as the running program's counter says it. The step is of the job's fuel, and a program with a
    /// budget of its own counts what is left of that, which is less.
    fn step_end(&self) -> Option<i64> {
        self.quantum_floor.map(|left| left - self.floor as i64)
    }
    /// `poll`: `pid`, which is at a place where it may stop, has used its turn. Whether it stops, since others wait for theirs.
    pub fn turn_over(&mut self, pid: u32, inst: &mut dyn Instance) -> bool {
        let step = self.step_end().is_some_and(|end| inst.fuel() <= end);
        if step {
            self.sync_from(inst).expect("no more used than was there");
            self.slice_stopped = true;
            // A step that ends inside of a turn changes nothing about it. Where the turn is over too, it ends as it would have
            if inst.fuel() > self.turn_end {
                self.mid_turn = true;
                return true;
            }
        }
        if !self.schedule.contended() {
            self.begin_turn(inst);
            self.mid_turn = step;
            return step;
        }
        self.sync_from(inst).expect("no more used than was there");
        self.schedule.pass(pid);
        true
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
    pub fn charge_host(&mut self, inst: &mut dyn Instance, bytes: u64) -> Result<(), Stop> {
        self.charge_call(inst, bytes, 0)
    }

    /// `dl_param_counts` of a program without libraries: how many entries its table has from one on, and for each that fits that nothing is known of it, since it is the program's own (`dylink.rs`).
    pub fn param_counts_of_none(&mut self, inst: &mut dyn Instance, table: u32, args: &[u64]) -> HostResult {
        let [from, count, out] = [0, 1, 2].map(|i| args.get(i).map_or(0, |&v| v as u32));
        let there = table.saturating_sub(from);
        let length = count.min(there);
        self.charge_host(inst, u64::from(length))?;
        if inst.memory().change(out as usize, length as usize, |counts| counts.fill(255)).is_none() {
            return Ok(0);
        }
        Ok(there)
    }

    /// Read a file from the VFS for `dlopen` (`DynamicLinkHost.readFile`), recording VFS reads and
    /// charging `HOST_CALL_FUEL + hostBytesFuel(st.size)` exactly as `wasi-proc-v3.ts` does.
    pub fn read_dl_file(
        &mut self,
        inst: &mut dyn Instance,
        named: &str,
        max_module_size: u64,
    ) -> Result<Result<Option<Content>, alloc::string::String>, Stop> {
        let path = match self.vfs.resolve(named, true)? {
            Ok(p) => p,
            Err(_) => return Ok(Ok(None)),
        };
        let Some(st) = self.vfs.stat(&path)? else {
            return Ok(Ok(None));
        };
        if st.kind != NodeKind::File {
            return Ok(Ok(None));
        }
        if st.size < 0 || (st.size as u64) > max_module_size {
            return Ok(Err(alloc::format!("{path}: file too large")));
        }
        self.charge_host(inst, st.size as u64)?;
        if let Some(d) = self.descs.iter().find(|d| d.opens(&path)) {
            return Ok(Ok(Some(d.data.clone())));
        }
        if let Some(file) = self.vfs.open_stored(&path)? {
            return Ok(Ok(Some(file)));
        }
        let (overlay, _) = self.vfs.read_overlay(&path);
        Ok(Ok(Some(overlay)))
    }
    /// `chargeHost(bytes, items)`: a call, the bytes it moves and the list it walks.
    fn charge_call(&mut self, inst: &mut dyn Instance, bytes: u64, items: u64) -> Result<(), Stop> {
        self.pay(inst, host_fuel(bytes, items))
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
    /// Takes stdout/stderr written during the current slice while preserving cumulative totals.
    pub fn take_sink_delta(&mut self, sink: usize) -> (Vec<u8>, Vec<u8>) {
        let s = &mut self.sinks[sink];
        (core::mem::take(&mut s.stdout), core::mem::take(&mut s.stderr))
    }
    /// Whether more was written to one of them than the runtime takes.
    pub fn sink_overflows(&self, sink: usize) -> bool {
        self.sinks[sink].stdout_total.max(self.sinks[sink].stderr_total) > MAX_STDIO_BYTES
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

    /// How much was written to both outputs, also by the slices before.
    pub fn written(&self, sink: usize) -> [u64; 2] {
        [self.sinks[sink].stdout_total, self.sinks[sink].stderr_total]
    }
    pub fn wrote_before(&mut self, sink: usize, written: [u64; 2]) {
        [self.sinks[sink].stdout_total, self.sinks[sink].stderr_total] = written;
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
        // Every run begins there
        self.descs.push(OpenFd::new(FdKind::Dir, "/", true, false, Vec::new()));
        self.nets.push(Net::new());
        let files = (0..4).map(|fd| (fd, base + fd as usize)).collect();
        Table { files, handles: BTreeMap::new(), nonblock: BTreeSet::new(), cloexec: BTreeSet::new(), cwd: base + 4, umask: FIRST_UMASK, begins: Begins::default(), net: self.nets.len() - 1, pid: 1, ppid: 0, first: if self.posix_processes { 0 } else { 4 } }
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
        for ep in self.nets[net].endpoints.values_mut().filter(|ep| ep.fifo.as_deref() == Some(path)) {
            ep.fifo = Some(String::new());
        }
    }

    fn endpoint(&self, table: &Table, fd: i32) -> Option<&Endpoint> {
        self.nets[table.net].endpoints.get(table.handles.get(&fd)?)
    }

    fn close(&mut self, table: &mut Table, fd: i32) -> u32 {
        table.cloexec.remove(&fd);
        match table.handles.remove(&fd) {
            Some(id) => {
                let schedule = &self.schedule;
                self.nets[table.net].closing(id, false, &|pipe| schedule.state(pipe).0 > 0);
                let ends = self.nets[table.net].endpoints.get(&id).map(Endpoint::ends).unwrap_or_default();
                for end in ends {
                    self.schedule.close(table.pid as u32, end);
                }
                table.nonblock.remove(&fd);
                let ep = self.nets[table.net].endpoints.get_mut(&id).expect("endpoint");
                *ep.holders.get_mut(&table.pid).expect("holder") -= 1;
                self.let_go(table.net, Passed::Handle(id), false);
                ERRNO_SUCCESS
            }
            None => {
                if let Some(desc) = table.files.remove(&fd) {
                    self.flush(desc);
                    self.let_go(table.net, Passed::File(desc), false);
                    ERRNO_SUCCESS
                } else {
                    ERRNO_BADF
                }
            }
        }
    }

    /// One descriptor less for an endpoint or an open file. `kept`: it was on its way, and no process had it.
    fn let_go(&mut self, net: usize, fd: Passed, kept: bool) {
        let (ends, files) = match fd {
            Passed::Handle(id) => {
                let schedule = &self.schedule;
                self.nets[net].release(id, kept, &|pipe| schedule.state(pipe).0 > 0)
            }
            Passed::File(desc) => (Vec::new(), Vec::from([desc])),
        };
        for end in ends {
            self.schedule.leave(end);
        }
        for desc in files {
            self.descs[desc].refs -= 1;
            // With its last descriptor a description gives up its lock
            if self.descs[desc].refs == 0 {
                self.nets[net].locks.remove(&desc);
            }
        }
    }

    /// `fd` of `table` is a new endpoint's, or one more of an endpoint that `refs` counts it for already.
    fn hold(&mut self, table: &mut Table, fd: i32, id: u32) {
        *self.nets[table.net].endpoints.get_mut(&id).expect("endpoint").holders.entry(table.pid).or_default() += 1;
        table.handles.insert(fd, id);
    }

    /// The process that `table` was made for has its PID now.
    pub fn belongs_to(&mut self, table: &mut Table, pid: i32) {
        for id in table.handles.values() {
            let holders = &mut self.nets[table.net].endpoints.get_mut(id).expect("endpoint").holders;
            *holders.get_mut(&table.pid).expect("holder") -= 1;
            *holders.entry(pid).or_default() += 1;
        }
        table.pid = pid;
    }

    /// `WasiExt.pass`: `fds` go to `to` with the `length` bytes that are put into its pipe next.
    fn pass(&mut self, net: usize, to: u32, fds: &[Passed], length: usize) {
        if fds.is_empty() {
            return;
        }
        let ahead = self.schedule.state(self.nets[net].endpoints[&to].reads.expect("reads")).0;
        self.nets[net].pass(to, fds, ahead, length);
        for fd in fds {
            match fd {
                Passed::Handle(id) => {
                    for end in self.nets[net].endpoints[id].ends() {
                        self.schedule.keep(end);
                    }
                }
                Passed::File(desc) => self.descs[*desc].refs += 1,
            }
        }
    }

    /// `WasiExt.shares`: the process has `ends` once, for the descriptor that the call was made with. They are those of
    /// every descriptor for the endpoint, also of one on its way.
    fn shares(&mut self, table: &Table, id: u32, ends: &[PipeEnd]) {
        let ep = &self.nets[table.net].endpoints[&id];
        let held: u32 = ep.holders.values().sum();
        for (&pid, &count) in &ep.holders {
            for _ in 0..count - u32::from(pid == table.pid) {
                for &end in ends {
                    self.schedule.open(pid as u32, end);
                }
            }
        }
        for _ in held..ep.refs {
            for &end in ends {
                self.schedule.keep(end);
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
                let ends = {
                    let ep = self.nets[table.net].endpoints.get_mut(&id).expect("endpoint");
                    ep.refs += 1;
                    ep.ends()
                };
                self.hold(table, to, id);
                for end in ends {
                    self.schedule.open(table.pid as u32, end);
                }
            }
            _ => {}
        }
        ERRNO_SUCCESS
    }

    pub fn pipe_ends(&self, table: &Table) -> Vec<PipeEnd> {
        table.handles.values().flat_map(|id| self.nets[table.net].endpoints[id].ends()).collect()
    }

    pub fn close_handles(&mut self, table: &mut Table) {
        let held = table.handles.keys().chain(table.files.keys()).copied().collect::<Vec<i32>>();
        for fd in held {
            self.close(table, fd);
        }
        // The first job's network is the first
        if table.pid == 1 && table.net == 0 {
            self.last = Some(&self.descs[table.cwd]).filter(|dir| !dir.detached && dir.path != "/").map(|dir| dir.path.clone());
        }
        self.descs[table.cwd].refs -= 1;
    }

    /// The process of `table` goes on in the directory at `path`.
    fn enter(&mut self, table: &mut Table, path: &str, detached: bool) {
        let dir = OpenFd { detached, ..OpenFd::new(FdKind::Dir, path, true, false, Vec::new()) };
        if self.descs[table.cwd].refs == 1 {
            self.descs[table.cwd] = dir;
        } else {
            self.descs[table.cwd].refs -= 1;
            self.descs.push(dir);
            table.cwd = self.descs.len() - 1;
        }
    }
    /// The same in the directory `found`, if it is one: an errno.
    fn enters(&mut self, table: &mut Table, found: Result<String, u32>) -> HostResult {
        let path = match found {
            Ok(path) => path,
            Err(errno) => return Ok(errno),
        };
        Ok(match self.vfs.shown_kind(&path)? {
            None => ERRNO_NOENT,
            Some(NodeKind::Dir) => {
                self.enter(table, &path, false);
                ERRNO_SUCCESS
            }
            Some(_) => ERRNO_NOTDIR,
        })
    }

    /// `table.inherit(pid)`: the slots are copied; every endpoint gains a reference.
    fn inherit(&mut self, table: &Table, pid: i32) -> Table {
        for id in table.handles.values() {
            let ep = self.nets[table.net].endpoints.get_mut(id).expect("endpoint");
            ep.refs += 1;
            *ep.holders.entry(pid).or_default() += 1;
        }
        for &desc in table.files.values().chain([&table.cwd]) {
            self.descs[desc].refs += 1;
        }
        let begins = self.hands_on(table.pid);
        Table { files: table.files.clone(), handles: table.handles.clone(), nonblock: BTreeSet::new(), cloexec: table.cloexec.clone(), cwd: table.cwd, umask: table.umask, begins, net: table.net, pid, ppid: table.pid, first: table.first }
    }

    /// Copy `parent`'s shared memory mappings to `child` on `fork`.
    pub fn fork_maps(&mut self, parent: i32, child: i32) {
        if let Some(pm) = self.all_maps.get(&parent).cloned() {
            self.all_maps.insert(child, pm);
        }
    }

    /// Drop per-process shared maps when a process ends or calls `proc_exec`.
    pub fn drop_maps(&mut self, pid: i32) {
        self.all_maps.remove(&pid);
    }

    /// Resolve a guest address to a local or shared futex word.
    pub(crate) fn futex_word(&self, pid: i32, at: u32) -> FutexWord {
        self.all_maps.get(&pid).map_or(FutexWord::Local(at), |pm| pm.word(at))
    }

    /// How many of the `len` bytes at `from` a mapped file or buffer has. A place may lie past 4 GiB, where a `usize` of a guest ends.
    fn target_has(&self, target: SharedTarget, from: u64, len: u64) -> usize {
        let size = match target {
            SharedTarget::File { desc, .. } => self.descs[desc].size(),
            SharedTarget::Anon(idx) => self.anon_buffers[idx].len() as u64,
        };
        crate::fit(len.min(size.saturating_sub(from)))
    }
    /// What a mapped file or buffer has at `from`, all of which must be there.
    fn target_part(&self, target: SharedTarget, from: u64, len: usize) -> Result<Vec<u8>, Stop> {
        match target {
            SharedTarget::File { desc, .. } => {
                let mut out = alloc::vec![0; len];
                self.descs[desc].data.read(from, &mut out)?;
                Ok(out)
            }
            SharedTarget::Anon(idx) => Ok(self.anon_buffers[idx][crate::fit(from)..][..len].to_vec()),
        }
    }

    fn mark_all_behind(&mut self, target: SharedTarget, skip: Option<(i32, u32)>, from: u64, to: u64) {
        if from >= to {
            return;
        }
        for (&pid, pm) in self.all_maps.iter_mut() {
            let skip_addr = skip.and_then(|(sp, sa)| (sp == pid).then_some(sa));
            pm.mark_behind(target, skip_addr, from, to);
        }
    }

    /// Pull changes made by other processes (or file writes) into `pid`'s linear memory. Says where they went.
    pub fn take_shared(&mut self, pid: i32, inst: &mut dyn Instance) -> Result<Vec<core::ops::Range<usize>>, Stop> {
        let Some(pm) = self.all_maps.get_mut(&pid) else { return Ok(Vec::new()) };
        let mut todo: Vec<(u32, u64, SharedTarget, u64, u64)> = Vec::new();
        for m in pm.maps.values_mut() {
            let Some((b_from, b_to)) = m.behind.take() else { continue };
            let from = b_from.max(m.offset);
            let to = b_to.min(m.reach());
            if from < to {
                todo.push((m.addr, m.offset, m.target, from, to));
            }
        }
        let mut taken = Vec::new();
        for (addr, offset, target, from, to) in todo {
            self.charge_host(inst, to - from)?;
            let at = crate::fit(u64::from(addr) + (from - offset));
            let len = crate::fit(to - from);
            let there = self.target_has(target, from, to - from);
            let slice = if there > 0 { self.target_part(target, from, there)? } else { Vec::new() };
            let mem = &mut inst.memory();
            if there > 0 {
                assert!(mem.put(at, &slice[..there]));
            }
            if there < len {
                assert!(mem.zero(at + there, len - there));
            }
            taken.push(at..at + len);
        }
        Ok(taken)
    }

    /// Flush writable `MAP_SHARED` changes from `pid`'s linear memory back to backing files/buffers.
    pub fn give_shared(&mut self, pid: i32, inst: &mut dyn Instance, only: Option<SharedTarget>) -> Result<u32, Stop> {
        let written: Vec<(SharedMap, usize)> = {
            let Some(pm) = self.all_maps.get(&pid) else { return Ok(ERRNO_SUCCESS) };
            let mut out = Vec::new();
            for m in pm.maps.values() {
                if (m.prot & ProcessMaps::prot_write()) == 0 {
                    continue;
                }
                if let Some(t) = only {
                    if !m.target.same_content(t) {
                        continue;
                    }
                }
                let shown = self.target_has(m.target, m.offset, u64::from(m.len));
                if shown > 0 {
                    out.push((m.clone(), shown));
                }
            }
            out
        };
        if written.is_empty() {
            return Ok(ERRNO_SUCCESS);
        }
        let scan_bytes: u64 = written.iter().map(|(_, s)| *s as u64).sum();
        self.charge_host(inst, scan_bytes)?;
        let mut changes: Vec<(SharedMap, usize, usize, Vec<u8>)> = Vec::new();
        {
            let mem = &mut inst.memory();
            for (m, shown) in &written {
                let start = m.addr as usize;
                let slice = mem.bytes(start, *shown).expect("inside");
                let content = self.target_part(m.target, m.offset, *shown)?;
                for (from, to) in shared_maps::diff_blocks(&content, &slice) {
                    changes.push((m.clone(), from, to, slice[from..to].to_vec()));
                }
            }
        }
        let mut failed = ERRNO_SUCCESS;
        for (m, from, _to, bytes) in changes {
            let off = m.offset + from as u64;
            let len = bytes.len() as u64;
            self.holds_pages(off, len);
            let rc = match m.target {
                SharedTarget::Anon(idx) => {
                    self.charge_host(inst, len)?;
                    let buf = &mut self.anon_buffers[idx];
                    let end = crate::fit(off + len);
                    if end > buf.len() {
                        buf.resize(end, 0);
                    }
                    buf[crate::fit(off)..end].copy_from_slice(&bytes);
                    ERRNO_SUCCESS
                }
                SharedTarget::File { desc, .. } => {
                    let old = self.descs[desc].size();
                    let end = off + len;
                    Process::change_file(self, inst, desc, old.max(end), len, |_, data| {
                        if crate::fit(end) > data.len() {
                            data.resize(crate::fit(end), 0);
                        }
                        data[crate::fit(off)..crate::fit(end)].copy_from_slice(&bytes);
                    })?
                }
            };
            if rc != ERRNO_SUCCESS {
                failed = rc;
            } else {
                self.mark_all_behind(m.target, Some((pid, m.addr)), off, off + len);
            }
        }
        self.take_shared(pid, inst)?;
        Ok(failed)
    }

    fn on_file_read(&mut self, pid: i32, desc: usize, inst: &mut dyn Instance) -> Result<u32, Stop> {
        if self.all_maps.get(&pid).is_none_or(|pm| pm.maps.is_empty()) {
            return Ok(ERRNO_SUCCESS);
        }
        let target = SharedTarget::File { desc, file_id: self.descs[desc].file };
        self.give_shared(pid, inst, Some(target))
    }

    fn on_file_changed(&mut self, pid: i32, desc: usize, inst: &mut dyn Instance, before: u64, after: u64, off: u64, len: u64) -> Result<(), Stop> {
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        if before != after {
            lo = lo.min(before.min(after));
            hi = hi.max(before.max(after));
        }
        if len > 0 {
            lo = lo.min(off);
            hi = hi.max(off + len);
        }
        if lo < hi {
            let target = SharedTarget::File { desc, file_id: self.descs[desc].file };
            self.mark_all_behind(target, None, lo, hi);
            self.take_shared(pid, inst)?;
        }
        Ok(())
    }

    /// `table.replacement()`: the table of the program that takes this process's place.
    fn replacement(&mut self, table: &Table) -> Table {
        let mut next = self.inherit(table, table.pid);
        (next.ppid, next.nonblock) = (table.ppid, table.nonblock.clone());
        next
    }

    /// What was written to `/dev/chronolog` of a request that isn't whole yet.
    pub(crate) fn device_request(&mut self, desc: usize) -> &mut Vec<u8> {
        &mut self.descs[desc].request
    }
    /// What `/dev/chronolog` gives from now on.
    pub(crate) fn device_answers(&mut self, desc: usize, answer: Vec<u8>) {
        if self.posix_processes {
            self.vfs.held += answer.len() as u64;
        }
        (self.descs[desc].data, self.descs[desc].offset) = (answer.into(), 0);
    }

    /// `askTopic(topic, query)`.
    pub(crate) fn ask_topic(&mut self, topic: &str, query: Json) -> Result<Json, Stop> {
        self.vfs.log.ask(topic, query)
    }

    /// The program that a process starts (`startable`), whose start is paid here. It hears of one that cannot start, or that cannot
    /// stop where the host's stack is full, and goes on: that is not proved. `about`: whether it can start, and whether it cannot stop.
    pub fn started<T>(&mut self, program: Result<T, Stop>, about: impl FnOnce(&T) -> (bool, bool)) -> Result<T, Stop> {
        if !self.posix_processes {
            return program;
        }
        let about = program.as_ref().ok().map(about);
        match program {
            Err(Stop::ModuleRejected) => unsupported("the start of a program that cannot start"),
            Ok(_) if about.is_some_and(|(can, _)| !can) => unsupported("the start of a program that cannot start"),
            Ok(_) if about.is_some_and(|(_, whole)| whole) && self.stack_full() => unsupported("the start of a program that cannot stop so deep inside other jobs"),
            Err(stop) => Err(stop),
            Ok(program) => self.charge_work(1_000_000).map(|()| program),
        }
    }

    /// The pages of a file that `len` bytes at `off` lie in (`PagedFile.allocates`).
    fn holds_pages(&mut self, off: u64, len: u64) {
        if len > 0 {
            self.vfs.held += ((off + len - 1) / PAGE - off / PAGE + 1) * (PAGE + 256);
        }
    }

    /// Whether the runtime may have counted what the run holds, for which it charges and which may refuse it more (`HeldMemory`).
    /// `Vfs::held` takes a page that is written for a new one each time, and the two streams have grown to 24 MiB at most.
    pub(crate) fn holds_much(&self) -> bool {
        self.posix_processes && self.vfs.held + (24 << 20) > self.max_memory_bytes + (1 << 30)
    }

    pub(crate) fn stage(&mut self, topic: &str, entry: Json) {
        if self.posix_processes {
            self.vfs.held += json_bytes(&entry) + 2 * topic.len() as u64;
        }
        match self.vfs.log.staged.iter_mut().find(|(t, _)| t == topic) {
            Some((_, list)) => list.push(entry),
            None => self.vfs.log.staged.push((String::from(topic), alloc::vec![entry])),
        }
    }
}

/// `jsonBytes`, or more: UTF-8 has at least as many bytes as UTF-16 has units.
fn json_bytes(value: &Json) -> u64 {
    fn of(value: &Json) -> u64 {
        match value {
            Json::Str(s) => 32 + 2 * s.len() as u64,
            Json::Array(items) => 64 + items.iter().map(of).sum::<u64>(),
            Json::Object(members) => 64 + members.iter().map(|(k, v)| 32 + 2 * k.len() as u64 + of(v)).sum::<u64>(),
            _ => 32,
        }
    }
    1024 + of(value)
}

/// `guestJson(text)`: text that is no JSON is refused.
pub(crate) fn parse_json(text: &str) -> Result<Json, Stop> {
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
pub(crate) fn js_string(v: &Json) -> Result<String, Stop> {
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

/// The work that stands for a second (`PROCESS_WORK_PER_SECOND`).
const WORK_PER_SECOND: u128 = 1_500_000_000;

/// `listFuel`: what a list of `count` items costs beside its call, which covers the first 16.
fn list_fuel(count: u64) -> u64 {
    count.saturating_sub(16) * 100
}

/// Where a process has room for the descriptors that come with what it receives, and how many came.
struct Room {
    ptr: i32,
    cap: i32,
    /// Of the call, `CLOEXEC` among them.
    flags: i32,
    received: u32,
    /// Some had no room.
    lost: bool,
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
    let mem = &mut inst.memory();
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
        parts.push(crate::fit(base)..crate::fit(base + take));
        total += take;
    }
    Ok((parts, total))
}

// `GuestView` and `GuestBytes`: a place past the end of the memory is refused.
fn set_u8(mem: &mut Mem, ptr: u64, v: u8) -> Result<(), Stop> {
    set_bytes(mem, &[v], ptr)
}
fn set_u16(mem: &mut Mem, ptr: u64, v: u16) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn set_u32(mem: &mut Mem, ptr: u64, v: u32) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn set_u64(mem: &mut Mem, ptr: u64, v: u64) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr)
}
fn get_u32(mem: &Mem, ptr: u64) -> Result<u32, Stop> {
    if ptr + 4 > mem.len() as u64 {
        return outside();
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&mem.bytes(crate::fit(ptr), 4).expect("inside"));
    Ok(u32::from_le_bytes(b))
}
fn get_i32(mem: &Mem, ptr: u64) -> Result<i32, Stop> {
    get_u32(mem, ptr).map(|v| v as i32)
}
fn set_bytes(mem: &mut Mem, src: &[u8], ptr: u64) -> Result<(), Stop> {
    if src.len() as u64 + ptr > mem.len() as u64 {
        return outside();
    }
    mem.put(crate::fit(ptr), src);
    Ok(())
}
/// `GuestMemory.range(ptr, len)`.
fn read_mem<'a>(mem: &'a Mem, ptr: u32, len: u32) -> Result<Cow<'a, [u8]>, Stop> {
    if u64::from(ptr) + u64::from(len) > mem.len() as u64 {
        return outside();
    }
    Ok(mem.bytes(ptr as usize, len as usize).expect("inside"))
}
/// `GuestMemory.text(ptr, len)`.
fn read_str(mem: &Mem, ptr: u32, len: u32) -> Result<String, Stop> {
    let bytes = read_mem(mem, ptr, len)?;
    if bytes.len() > 1 << 27 {
        return unsupported("text of more than 128 MiB");
    }
    decode_utf8(&bytes).map(String::from).ok_or(Stop::Refused { errno: ERRNO_ILSEQ, read: u64::from(len) })
}
/// `WasiExt.valid(ptr, length)`.
fn valid(mem: &Mem, ptr: i32, length: i64) -> bool {
    length >= 0 && u64::from(ptr as u32) + length as u64 <= mem.len() as u64
}
/// `WasiExt.text(ptr, len)`, of a place the caller found `valid`: undefined for invalid UTF-8.
fn ext_text(mem: &Mem, ptr: i32, len: i32) -> Option<String> {
    decode_utf8(&read_mem(mem, ptr as u32, len as u32).ok()?).map(String::from)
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

/// Preview 1 has no type for a FIFO.
fn filetype(kind: NodeKind, fifo: bool) -> u8 {
    match kind {
        _ if fifo => sockets::FILETYPE_UNKNOWN,
        NodeKind::Device => FILETYPE_CHARACTER_DEVICE,
        NodeKind::Dir => FILETYPE_DIRECTORY,
        NodeKind::Symlink => FILETYPE_SYMBOLIC_LINK,
        NodeKind::File => FILETYPE_REGULAR_FILE,
    }
}

fn write_filestat(mem: &mut Mem, ptr: u64, st: &Stat) -> Result<(), Stop> {
    // The runtime clears all 64 bytes, also those between the fields
    set_bytes(mem, &[0; 64], ptr)?;
    set_u64(mem, ptr, st.dev)?;
    set_u64(mem, ptr + 8, st.ino as u64)?;
    set_u8(mem, ptr + 16, filetype(st.kind, vfs::is_fifo(st.kind, st.mode)))?;
    set_u64(mem, ptr + 24, 1)?;
    set_u64(mem, ptr + 32, st.size as u64)?;
    let ns = st.mtime_ns.unwrap_or_else(|| (i128::from(st.updated_at_ms) * 1_000_000) as u64);
    set_u64(mem, ptr + 40, ns)?;
    set_u64(mem, ptr + 48, ns)?;
    set_u64(mem, ptr + 56, ns)
}

/// The descriptor `/dev/fd/<n>` or a standard stream's name stands for, else `None`.
fn named_descriptor(path: &str) -> Option<i32> {
    match path {
        "/dev/stdin" => Some(0),
        "/dev/stdout" => Some(1),
        "/dev/stderr" => Some(2),
        _ => {
            let rest = path.strip_prefix("/dev/fd/")?;
            if rest == "0" {
                return Some(0);
            }
            if !(1..=5).contains(&rest.len()) || rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest.parse::<i32>().ok()
        }
    }
}

/// Resolve `..` components through existing directories (and symlinks).
fn resolve_path(sh: &mut Shared, path: &str, follow: bool) -> Result<Result<String, u32>, Stop> {
    let mut parts: Vec<String> = path.split('/').map(String::from).collect();
    while let Some(up) = parts.iter().position(|p| p == "..").filter(|&up| up > 0) {
        let before = parts[..up].join("/");
        let before = if before.is_empty() { "/" } else { before.as_str() };
        let at = match resolve_path(sh, before, true)? {
            Ok(at) => at,
            Err(errno) => return Ok(Err(errno)),
        };
        match sh.vfs.shown_kind(&at)? {
            None => return Ok(Err(ERRNO_NOENT)),
            Some(kind) if kind != NodeKind::Dir => return Ok(Err(ERRNO_NOTDIR)),
            Some(_) => {}
        }
        let mut left: Vec<String> = vfs::parent_of(&at).split('/').map(String::from).collect();
        if left.iter().all(String::is_empty) {
            left = alloc::vec![String::new()];
        }
        parts.splice(0..=up, left);
    }
    let joined = parts.join("/");
    let joined = if joined.is_empty() { "/" } else { joined.as_str() };
    let Some(plain) = vfs::norm_path(joined) else { return Ok(Err(vfs::unnameable(joined))) };
    sh.vfs.resolve(&plain, follow)
}

/// A page of a file that the runtime writes to.
const PAGE: u64 = 65536;

/// `length` bytes of the vectors in a row, from the one at `from`.
fn gather(mem: &Mem, vectors: &[(u64, u64)], from: u64, length: u64) -> Vec<u8> {
    let (mut skip, mut bytes) = (from, Vec::with_capacity(crate::fit(length)));
    for &(base, len) in vectors {
        let part = len.saturating_sub(skip).min(length - bytes.len() as u64);
        let at = base + skip.min(len);
        bytes.extend_from_slice(&mem.bytes(crate::fit(at), crate::fit(part)).expect("the vectors are inside"));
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

/// `Object.entries(env).sort().map(([k, v]) => `${k}=${v}`)`.
pub fn env_list(env: &[(String, String)]) -> Vec<String> {
    let mut entries = env.to_vec();
    entries.sort_by(|a, b| js_cmp(&a.0, &b.0));
    entries.into_iter().map(|(k, v)| alloc::format!("{k}={v}")).collect()
}

/// One instance of the process tree.
pub struct Process {
    args: Vec<Vec<u8>>,
    env_bytes: Vec<Vec<u8>>,
    /// The variables, for children that inherit them.
    env: Vec<(String, String)>,
    rng_counter: u64,
    last_out: Vec<u8>,
    table: Table,
    next_fd: i32,
    pub sink: usize,
    depth: u32,
    /// What the write of a thread to a pipe has put in, while it waits.
    sent: BTreeMap<u32, u64>,
}

/// First `/tmp` inode allocated in sliced/quantum jobs (matches `TMP_FIRST_INO = 2 ** 30` in `wasi-proc-v3-quantum.ts`).
pub const TMP_FIRST_INO: i64 = 1 << 30;
const BLOB_FILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Computes the exact `chronolog-proc-tmp/v4` CAS node hash matching `writeProcTmp` in `wasi-proc-v3-quantum.ts`.
/// Returns `Ok(None)` when `/tmp` holds no files, directories, or symlinks (ignoring `"/"`).
pub fn compute_tmp_root(
    tmp_next_ino: i64,
    nodes: &BTreeMap<String, crate::vfs::OverlayNode>,
) -> Result<Option<[u8; 32]>, &'static str> {
    use crate::cas::{blob_dag_hash, cas_node_hash, cas_ref};
    use crate::json::Json;
    use crate::vfs::NodeKind;

    let mut dirs: Vec<Json> = Vec::new();
    let mut files: Vec<Json> = Vec::new();
    let mut symlinks: Vec<Json> = Vec::new();
    let mut links: Vec<[u8; 32]> = Vec::new();

    for (path, node) in nodes {
        if path == "/" {
            continue;
        }
        let mtime_str = alloc::format!(
            "{}",
            node.mtime_ns.unwrap_or_else(|| (i128::from(node.updated_at_ms) * 1_000_000) as u64)
        );
        match node.kind {
            NodeKind::Dir => {
                dirs.push(Json::Array(alloc::vec![
                    Json::Str(path.clone()),
                    Json::Int(node.ino),
                    Json::Int(node.mode),
                    Json::Str(mtime_str),
                ]));
            }
            NodeKind::File => {
                let bytes = node.bytes.start(u64::MAX).map_err(|_| "tmp_file_read")?;
                if bytes.len() > BLOB_FILE_MAX_BYTES {
                    return Err("unsupported_large_tmp_file");
                }
                let hash = blob_dag_hash(&bytes);
                let len = bytes.len() as i64;
                let mode_json = if node.unset {
                    // As `isProgram` there: from what the file holds, however it came here
                    if vfs::holds_program(&node.bytes).map_err(|_| "tmp_file_read")? {
                        Json::Str(String::from("program"))
                    } else {
                        Json::Null
                    }
                } else {
                    Json::Int(node.mode)
                };
                files.push(Json::Array(alloc::vec![
                    Json::Str(path.clone()),
                    Json::Int(node.ino),
                    Json::Str(cas_ref(&hash)),
                    Json::Int(len),
                    Json::Int(len),
                    mode_json,
                    Json::Str(mtime_str),
                ]));
                links.push(hash);
            }
            NodeKind::Symlink => {
                let target = node.target.as_ref().ok_or("tmp_symlink_missing_target")?;
                symlinks.push(Json::Array(alloc::vec![
                    Json::Str(path.clone()),
                    Json::Int(node.ino),
                    Json::Str(target.clone()),
                    Json::Str(mtime_str),
                ]));
            }
            NodeKind::Device => return Err("unsupported_tmp_device"),
        }
    }

    if dirs.is_empty() && files.is_empty() && symlinks.is_empty() {
        return Ok(None);
    }

    links.sort();
    links.dedup();
    let doc = Json::Object(alloc::vec![
        (String::from("dirs"), Json::Array(dirs)),
        (String::from("files"), Json::Array(files)),
        (String::from("format"), Json::Str(String::from("chronolog-proc-tmp/v4"))),
        (String::from("nextIno"), Json::Int(tmp_next_ino)),
        (String::from("symlinks"), Json::Array(symlinks)),
    ]);
    let bytes = doc.canonical_string().into_bytes();
    Ok(Some(cas_node_hash(&bytes, &links)))
}

/// One `/tmp` node supplied by the prover to restore `Vfs::tmp_nodes`, verified against `tmp_root` (`chronolog-proc-tmp/v4`).
/// It has the fields of a manifest's row and no others: what the root doesn't bind, the prover would be free to choose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmpNodeSnapshot {
    pub path: String,
    pub ino: i64,
    pub mtime_ns: u64,
    pub node: TmpNodeKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TmpNodeKind {
    /// `mode` is none where nobody gave the file one (the manifest's `null` and `"program"`).
    File { bytes: Vec<u8>, mode: Option<i64> },
    Dir { mode: i64 },
    Symlink { target: String },
}

/// Content blobs and `/tmp` nodes brought by the prover to restore a `HostProcessState`.
/// Every content blob is verified against its `ContentRef.hash`, and `tmp_nodes` + `tmp_next_ino` against `tmp_root` (`chronolog-proc-tmp/v4`).
/// An empty `/tmp` has no root, so nothing binds `tmp_next_ino` there: it has to be `TMP_FIRST_INO`, where the runtime begins again too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRestoreData {
    pub blobs: BTreeMap<[u8; 32], Vec<u8>>,
    pub tmp_next_ino: i64,
    pub tmp_nodes: Vec<TmpNodeSnapshot>,
}

impl Default for HostRestoreData {
    fn default() -> Self {
        Self {
            blobs: BTreeMap::new(),
            tmp_next_ino: TMP_FIRST_INO,
            tmp_nodes: Vec::new(),
        }
    }
}

impl HostRestoreData {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.blobs.len() as u32).to_le_bytes());
        for (hash, bytes) in &self.blobs {
            out.extend_from_slice(hash);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&self.tmp_next_ino.to_le_bytes());
        out.extend_from_slice(&(self.tmp_nodes.len() as u32).to_le_bytes());
        for node in &self.tmp_nodes {
            out.extend_from_slice(&(node.path.len() as u32).to_le_bytes());
            out.extend_from_slice(node.path.as_bytes());
            out.extend_from_slice(&node.ino.to_le_bytes());
            out.extend_from_slice(&node.mtime_ns.to_le_bytes());
            let mut text = |bytes: &[u8]| {
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            };
            match &node.node {
                TmpNodeKind::File { bytes, mode: None } => {
                    text(bytes);
                    out.push(0);
                }
                TmpNodeKind::File { bytes, mode: Some(mode) } => {
                    text(bytes);
                    out.push(1);
                    out.extend_from_slice(&mode.to_le_bytes());
                }
                TmpNodeKind::Dir { mode } => {
                    text(&[]);
                    out.push(2);
                    out.extend_from_slice(&mode.to_le_bytes());
                }
                TmpNodeKind::Symlink { target } => {
                    text(target.as_bytes());
                    out.push(3);
                }
            }
        }
        out
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, &'static str> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
            let (h, t) = b.split_at_checked(n).ok_or("host_restore_eof")?;
            *b = t;
            Ok(h)
        }
        let u32_le = |b: &mut &[u8]| -> Result<u32, &'static str> {
            Ok(u32::from_le_bytes(take(b, 4)?.try_into().unwrap()))
        };
        let u64_le = |b: &mut &[u8]| -> Result<u64, &'static str> {
            Ok(u64::from_le_bytes(take(b, 8)?.try_into().unwrap()))
        };
        let i64_le = |b: &mut &[u8]| -> Result<i64, &'static str> {
            Ok(i64::from_le_bytes(take(b, 8)?.try_into().unwrap()))
        };
        let n_blobs = u32_le(&mut bytes)? as usize;
        let mut blobs = BTreeMap::new();
        for _ in 0..n_blobs {
            let hash: [u8; 32] = take(&mut bytes, 32)?.try_into().unwrap();
            let len = u32_le(&mut bytes)? as usize;
            let data = take(&mut bytes, len)?.to_vec();
            blobs.insert(hash, data);
        }
        let tmp_next_ino = i64_le(&mut bytes)?;
        let n_tmp = u32_le(&mut bytes)? as usize;
        let mut tmp_nodes = Vec::with_capacity(n_tmp.min(4096));
        for _ in 0..n_tmp {
            let plen = u32_le(&mut bytes)? as usize;
            let path = String::from_utf8(take(&mut bytes, plen)?.to_vec()).map_err(|_| "host_restore_utf8")?;
            let ino = i64_le(&mut bytes)?;
            let mtime_ns = u64_le(&mut bytes)?;
            let len = u32_le(&mut bytes)? as usize;
            let data = take(&mut bytes, len)?.to_vec();
            let node = match take(&mut bytes, 1)?[0] {
                0 => TmpNodeKind::File { bytes: data, mode: None },
                1 => TmpNodeKind::File { bytes: data, mode: Some(i64_le(&mut bytes)?) },
                2 if data.is_empty() => TmpNodeKind::Dir { mode: i64_le(&mut bytes)? },
                3 => TmpNodeKind::Symlink { target: String::from_utf8(data).map_err(|_| "host_restore_utf8")? },
                _ => return Err("host_restore_tag"),
            };
            tmp_nodes.push(TmpNodeSnapshot { path, ino, mtime_ns, node });
        }
        if !bytes.is_empty() {
            return Err("host_restore_trailing");
        }
        Ok(Self { blobs, tmp_next_ino, tmp_nodes })
    }
}

impl Process {
    /// Captures the content blobs and `/tmp` nodes needed to restore a `snapshot_host_state` checkpoint.
    pub fn snapshot_restore_data(&self, sh: &Shared) -> HostRestoreData {
        use crate::cas::blob_dag_hash;
        use crate::vfs::NodeKind;
        let mut blobs = BTreeMap::new();
        for (&fd, &desc_idx) in &self.table.files {
            if fd < 0 { continue; }
            let d = &sh.descs[desc_idx];
            if d.kind == FdKind::File && !matches!(d.data, Content::Stored(_)) {
                let bytes = d.data.start(u64::MAX).unwrap_or_default();
                let hash = blob_dag_hash(&bytes);
                blobs.entry(hash).or_insert(bytes);
            }
        }
        if let Some(pm) = sh.all_maps.get(&self.table.pid) {
            for m in pm.maps.values() {
                if let crate::shared_maps::SharedTarget::File { desc, .. } = m.target {
                    if let Some(d) = sh.descs.get(desc) {
                        if d.kind == FdKind::File && !matches!(d.data, Content::Stored(_)) {
                            let bytes = d.data.start(u64::MAX).unwrap_or_default();
                            let hash = blob_dag_hash(&bytes);
                            blobs.entry(hash).or_insert(bytes);
                        }
                    }
                }
            }
        }
        for node in sh.vfs.mnt_overlay.values() {
            if node.kind == NodeKind::File && !matches!(node.bytes, Content::Stored(_)) {
                let bytes = node.bytes.start(u64::MAX).unwrap_or_default();
                let hash = blob_dag_hash(&bytes);
                blobs.entry(hash).or_insert(bytes);
            }
        }
        let mut tmp_nodes = Vec::new();
        for (path, node) in &sh.vfs.tmp_nodes {
            if path == "/" {
                continue;
            }
            let shown = match node.kind {
                NodeKind::File => TmpNodeKind::File {
                    bytes: node.bytes.start(u64::MAX).unwrap_or_default(),
                    mode: (!node.unset).then_some(node.mode),
                },
                NodeKind::Dir => TmpNodeKind::Dir { mode: node.mode },
                NodeKind::Symlink => TmpNodeKind::Symlink { target: node.target.clone().unwrap_or_default() },
                // No state with one has a name (`compute_tmp_root`)
                NodeKind::Device => continue,
            };
            tmp_nodes.push(TmpNodeSnapshot {
                path: path.clone(),
                ino: node.ino,
                mtime_ns: node.mtime_ns.unwrap_or_else(|| (i128::from(node.updated_at_ms) * 1_000_000) as u64),
                node: shown,
            });
        }
        let tmp_next_ino = if tmp_nodes.is_empty() { TMP_FIRST_INO } else { sh.vfs.tmp_next_ino.unwrap_or(TMP_FIRST_INO) };
        HostRestoreData { blobs, tmp_next_ino, tmp_nodes }
    }

    /// The run is a slice of a long job, which the runtime's other engine runs (`wasi-proc-v3-quantum.ts`): it gives a new
    /// descriptor the lowest free number and counts none up, and `fd_filestat_get` costs nothing there.
    pub fn runs_in_slices(&mut self, sh: &mut Shared) {
        self.table.first = 0;
        sh.vfs.in_slices = true;
    }

    /// Restores this process's host-side state from a canonical `HostProcessState` and verified `HostRestoreData`.
    /// Refuses any unsupported field by name; verifies every content blob against its `ContentRef.hash`
    /// and `/tmp` against its `chronolog-proc-tmp/v4` `tmp_root`.
    pub fn restore_host_state(
        &mut self,
        sh: &mut Shared,
        state: &crate::state_format::HostProcessState,
        data: &HostRestoreData,
    ) -> Result<(), &'static str> {
        use crate::cas::blob_dag_hash;
        use crate::state_format::BuiltinFd;
        use crate::vfs::{NodeKind, OverlayNode};

        if state.terminal.is_some() {
            return Err("unsupported_terminal_state");
        }
        if !state.locks.is_empty() {
            return Err("unsupported_locks_state");
        }
        if state.poll_since.is_some() {
            return Err("unsupported_poll_since_state");
        }
        if state.cwd_name.is_some() {
            return Err("unsupported_cwd_name_state");
        }
        sh.vfs.flushed_paths = state.flushed_paths.iter().cloned().collect();

        // 1. Verify and restore /tmp nodes against exact `chronolog-proc-tmp/v4` tmp_root
        sh.vfs.tmp_nodes.clear();
        sh.vfs.tmp_nodes.insert(
            String::from("/"),
            OverlayNode {
                kind: NodeKind::Dir,
                ino: 2,
                mode: 0o777,
                bytes: Content::default(),
                base: false,
                target: None,
                updated_at_ms: sh.time_ms,
                mtime_ns: None,
                unset: false,
                program: false,
                phase: None,
            },
        );
        if data.tmp_nodes.is_empty() && data.tmp_next_ino != TMP_FIRST_INO {
            return Err("tmp_next_ino_unbound");
        }
        sh.vfs.tmp_next_ino = Some(data.tmp_next_ino);
        let mut prev_path: Option<&str> = None;
        for node in &data.tmp_nodes {
            if node.path == "/" {
                return Err("tmp_root_invalid_entry");
            }
            if prev_path.is_some_and(|p| p >= node.path.as_str()) {
                return Err("tmp_nodes_unsorted");
            }
            prev_path = Some(&node.path);
            // What the root doesn't say has the value that the file system gives it itself
            let (kind, bytes, mode, target) = match &node.node {
                TmpNodeKind::File { bytes, mode } => (NodeKind::File, bytes.clone(), *mode, None),
                TmpNodeKind::Dir { mode } => (NodeKind::Dir, Vec::new(), Some(*mode), None),
                TmpNodeKind::Symlink { target } => (NodeKind::Symlink, Vec::new(), Some(0o777), Some(target.clone())),
            };
            sh.vfs.tmp_nodes.insert(
                node.path.clone(),
                OverlayNode {
                    kind,
                    ino: node.ino,
                    mode: mode.unwrap_or(0o644),
                    bytes: Content::from(bytes),
                    // As of every file that is reopened from a state: what stays of it is paid for again at its first change
                    base: kind == NodeKind::File,
                    target,
                    updated_at_ms: sh.time_ms,
                    mtime_ns: Some(node.mtime_ns),
                    unset: mode.is_none(),
                    // Only of content by reference (`mode_of`)
                    program: false,
                    phase: None,
                },
            );
        }
        let computed_tmp_root = compute_tmp_root(data.tmp_next_ino, &sh.vfs.tmp_nodes)?;
        if computed_tmp_root != state.tmp_root {
            return Err("tmp_root_mismatch");
        }

        // 2. Verify and restore /mnt overlay files, dirs, symlinks, modes, times, and deletes
        // What was written comes along as bytes. A file that nobody changed since it was opened by its reference is opened by it again
        let nodes = sh.vfs.packages.nodes.clone();
        let fetch_blob = |cref: &crate::state_format::ContentRef| -> Result<Content, &'static str> {
            let content = match data.blobs.get(&cref.hash) {
                Some(bytes) if !cref.paged => {
                    if blob_dag_hash(bytes) != cref.hash {
                        return Err("content_blob_hash_mismatch");
                    }
                    Content::from(bytes.clone())
                }
                _ if cref.paged => Content::from(Stored::pages(&nodes, &alloc::format!("cas:sha256-{}", crate::cas::hex(&cref.hash)), None).map_err(|_| "content_pages_missing")?),
                _ => Content::from(Stored::blob(&nodes, cref.hash).map_err(|_| "missing_content_blob")?),
            };
            if content.len() != cref.size {
                return Err("content_size_mismatch");
            }
            Ok(content)
        };
        sh.vfs.mnt_overlay.clear();
        sh.vfs.mnt_deleted.clear();
        sh.vfs.modes.clear();
        sh.vfs.times.clear();
        sh.vfs.inodes = state.inodes.iter().map(|(p, ino)| (p.clone(), *ino as i64)).collect();
        sh.vfs.inodes_chosen = state.inodes_chosen;
        for (p, m) in &state.modes {
            sh.vfs.modes.insert(p.clone(), i64::from(*m));
        }
        for (p, t) in &state.times {
            sh.vfs.times.insert(p.clone(), *t);
        }
        match state.changed_ns {
            Some(ns) => {
                sh.vfs.shown_ns = ns;
                sh.vfs.changed = true;
            }
            None => {
                sh.vfs.changed = false;
            }
        }
        let mut next_ino = 1000i64;
        for (path, cref) in &state.overlay_files {
            let bytes = fetch_blob(cref)?;
            let mode = sh.vfs.modes.get(path).copied();
            let mtime_ns = sh.vfs.times.get(path).copied();
            sh.vfs.mnt_overlay.insert(
                path.clone(),
                OverlayNode {
                    kind: NodeKind::File,
                    ino: next_ino,
                    mode: mode.unwrap_or(if cref.program { 0o755 } else { 0o644 }),
                    bytes,
                    base: true,
                    target: None,
                    updated_at_ms: sh.time_ms,
                    mtime_ns,
                    unset: mode.is_none(),
                    program: cref.program,
                    // With a drive mounted this is a file that was open and not written: the step writes it when it closes it
                    phase: Some(0),
                },
            );
            next_ino += 1;
        }
        for path in &state.overlay_dirs {
            let mode = sh.vfs.modes.get(path).copied().unwrap_or(0o755);
            let mtime_ns = sh.vfs.times.get(path).copied();
            sh.vfs.mnt_overlay.insert(
                path.clone(),
                OverlayNode {
                    kind: NodeKind::Dir,
                    ino: next_ino,
                    mode,
                    bytes: Content::from(Vec::new()),
                    base: false,
                    target: None,
                    updated_at_ms: sh.time_ms,
                    mtime_ns,
                    unset: false,
                    program: false,
                    phase: Some(0),
                },
            );
            next_ino += 1;
        }
        for (path, target) in &state.symlinks {
            let mtime_ns = sh.vfs.times.get(path).copied();
            sh.vfs.mnt_overlay.insert(
                path.clone(),
                OverlayNode {
                    kind: NodeKind::Symlink,
                    ino: next_ino,
                    mode: 0o777,
                    bytes: Content::from(Vec::new()),
                    base: false,
                    target: Some(target.clone()),
                    updated_at_ms: sh.time_ms,
                    mtime_ns,
                    unset: false,
                    program: false,
                    phase: Some(0),
                },
            );
            next_ino += 1;
        }
        for path in &state.deleted_paths {
            sh.vfs.mnt_deleted.insert(path.clone());
        }

        // 3. Streams, counters, cwd, umask, nonblock, cloexec
        sh.wrote_before(self.sink, state.written);
        self.rng_counter = state.rng_counter;
        self.next_fd = if state.next_fd == 0 { 4 } else { state.next_fd as i32 };
        // A saved state is a long-running job's
        self.runs_in_slices(sh);
        self.table.umask = state.umask as i32;
        self.table.nonblock = state.nonblock.iter().map(|&f| f as i32).collect();
        if state.stdin_nonblock {
            self.table.nonblock.insert(0);
        }
        self.table.cloexec = state.cloexec.iter().map(|&f| f as i32).collect();
        if let Some(cwd_desc) = sh.descs.get_mut(self.table.cwd) {
            match &state.cwd {
                Some(path) => {
                    cwd_desc.path = path.clone();
                    cwd_desc.detached = false;
                }
                None => {
                    cwd_desc.detached = true;
                }
            }
        }

        // 4. Open file descriptors and aliases
        // When `state.open_fds` has no builtin 0..=3 entries (plain non-ext snapshot), keep fresh stdio/preopen 0..=3
        // with `state.unread` on stdin, and add any extra `fd > 3` or negative backing fds.
        let has_builtins = state.open_fds.iter().any(|f| f.fd >= 0 && f.fd <= 3);
        let mut fd_to_desc: BTreeMap<i32, usize> = BTreeMap::new();
        if has_builtins {
            self.table.files.clear();
        } else {
            // Update fd 0 with unread stdin and keep 0..=3, clearing any higher fds
            self.table.files.retain(|&fd, _| (0..=3).contains(&fd));
            if let Some(&stdin_idx) = self.table.files.get(&0) {
                sh.descs[stdin_idx].data = Content::from(state.unread.clone());
                sh.descs[stdin_idx].offset = 0;
            }
            for (&fd, &desc_idx) in &self.table.files {
                fd_to_desc.insert(fd, desc_idx);
            }
        }
        for f in &state.open_fds {
            let none = Content::default;
            let (kind, bytes) = match f.builtin {
                BuiltinFd::Stdin => (FdKind::Stdin, Content::from(state.unread.clone())),
                BuiltinFd::Stdout => (FdKind::Stdout, none()),
                BuiltinFd::Stderr => (FdKind::Stderr, none()),
                BuiltinFd::Preopen => (FdKind::Preopen, none()),
                BuiltinFd::Chronolog => (FdKind::Chronolog, none()),
                BuiltinFd::Device => (FdKind::Device, none()),
                BuiltinFd::None if f.directory => (FdKind::Dir, none()),
                BuiltinFd::None => {
                    if let Some(prior_fd) = f.content_of {
                        let &prior_idx = fd_to_desc.get(&prior_fd).ok_or("invalid_content_of_fd")?;
                        (FdKind::File, sh.descs[prior_idx].data.clone())
                    } else if let Some(cref) = f.content.as_ref() {
                        (FdKind::File, fetch_blob(cref)?)
                    } else if f.path.starts_with("/pkg/") {
                        // Read-only package files are stored in-place (`inPlace: true` in TS): reopen from packages.
                        let c = sh.vfs.open_stored(&f.path).map_err(|_| "missing_pkg_open_fd")?.ok_or("missing_pkg_open_fd")?;
                        (FdKind::File, c)
                    } else {
                        return Err("missing_open_fd_content");
                    }
                }
            };
            let desc_idx = sh.descs.len();
            sh.descs.push(OpenFd {
                refs: 1,
                kind,
                path: f.path.clone(),
                writable: f.writable,
                write_only: f.write_only,
                append: f.append,
                offset: if f.builtin == BuiltinFd::Stdin { 0 } else { f.offset as i64 },
                data: bytes,
                base: kind == FdKind::File,
                dirty: f.dirty,
                package_dir: None,
                file: desc_idx,
                detached: f.detached,
                request: Vec::new(),
            });
            if f.fd >= 0 {
                self.table.files.insert(f.fd, desc_idx);
            }
            fd_to_desc.insert(f.fd, desc_idx);
        }
        for &(alias_fd, target_fd) in &state.aliases {
            let &desc_idx = fd_to_desc.get(&(target_fd as i32)).ok_or("invalid_fd_alias")?;
            sh.descs[desc_idx].refs += 1;
            self.table.files.insert(alias_fd as i32, desc_idx);
        }

        // 5. Signals
        match &state.signals {
            Some(sigs) => {
                sh.signals.insert(self.table.pid, Signals::from_state(sigs));
            }
            None => {
                sh.signals.remove(&self.table.pid);
            }
        }

        // 6. Shared memory mappings — resolve every `m.shared_fd` through `fd_to_desc` (never raw old internal indices)
        if state.mappings.is_empty() {
            sh.all_maps.remove(&self.table.pid);
        } else {
            let mut pm = ProcessMaps::default();
            for m in &state.mappings {
                let &desc = fd_to_desc.get(&m.shared_fd).ok_or("invalid_mapping_shared_fd")?;
                pm.maps.insert(
                    m.addr,
                    SharedMap {
                        addr: m.addr,
                        len: m.len,
                        prot: m.prot,
                        offset: m.offset,
                        target: SharedTarget::File { desc, file_id: desc },
                        writable: (m.prot & 2) != 0,
                        region: m.region,
                        behind: m.behind,
                    },
                );
            }
            sh.all_maps.insert(self.table.pid, pm);
        }

        Ok(())
    }

    /// The files of the drive that are open and have changes that are not written: the runtime writes such a file when it is closed or synced.
    fn unwritten(&self, sh: &Shared) -> BTreeSet<String> {
        let maps = sh.all_maps.get(&self.table.pid).into_iter().flat_map(|pm| pm.maps.values()).filter_map(|m| match m.target {
            SharedTarget::File { desc, .. } => Some(desc),
            _ => None,
        });
        self.table.files.values().copied().chain(maps)
            .map(|i| &sh.descs[i])
            .filter(|d| d.dirty && !d.detached)
            .filter_map(|d| d.path.strip_prefix("/mnt"))
            .map(String::from)
            .collect()
    }

    /// Before a job in slices stages writes that are not its last: what it holds open and has not written stays out of them.
    pub fn hold_unwritten(&self, sh: &mut Shared) {
        if sh.vfs.drive.mounted {
            sh.vfs.left_open = self.unwritten(sh);
        }
    }

    /// Snapshots this process's host-side state into canonical `HostProcessState` for slice checkpoints.
    /// Refuses with a named error if any live state cannot be represented faithfully in the format.
    pub fn snapshot_host_state(
        &self,
        sh: &Shared,
        link: Option<crate::state_format::LinkState>,
    ) -> Result<crate::state_format::HostProcessState, &'static str> {
        use crate::cas::blob_dag_hash;
        use crate::state_format::{BuiltinFd, ContentRef, HostProcessState, OpenFdState, SharedMapState};
        use crate::vfs::NodeKind;

        // With a drive mounted the next step sees there what this one wrote, renamed and removed: of the drive only a file that is open and not written yet stays the job's own
        let mounted = sh.vfs.drive.mounted;
        let unwritten = self.unwritten(sh);
        let stays = |path: &str| !mounted || unwritten.contains(path);
        // Refuse any live state that the binary format cannot represent faithfully
        if !mounted && !sh.vfs.moves.is_empty() {
            return Err("unsupported_drive_moves");
        }
        if !mounted && !sh.vfs.sealed.is_empty() {
            return Err("unsupported_sealed_phases");
        }
        if sh.vfs.nix_nodes.keys().any(|k| k != "/") {
            return Err("unsupported_nix_nodes");
        }
        if !sh.anon_buffers.is_empty() {
            return Err("unsupported_anon_shared_maps");
        }
        if !self.sent.is_empty() {
            return Err("unsupported_pending_pipe_write");
        }
        if !self.table.handles.is_empty() {
            return Err("unsupported_ext_handles");
        }

        let content_ref = |c: &crate::content::Content, program: bool| -> Result<ContentRef, &'static str> {
            let program = program || crate::vfs::holds_program(c).map_err(|_| "content_read_failed")?;
            if let Content::Stored(file) = c {
                let (hash, paged) = file.named();
                return Ok(ContentRef { hash, size: c.len(), stored: c.len(), paged, program });
            }
            let bytes = c.start(u64::MAX).map_err(|_| "content_read_failed")?;
            if bytes.len() > BLOB_FILE_MAX_BYTES {
                return Err("unsupported_paged_file_in_slice_state");
            }
            let hash = blob_dag_hash(&bytes);
            Ok(ContentRef {
                hash,
                size: bytes.len() as u64,
                stored: bytes.len() as u64,
                paged: false,
                program,
            })
        };

        let cwd = self.cwd(sh).map(String::from);
        let signals = sh.signals.get(&self.table.pid).map(|s| s.to_state());
        let has_maps = sh.all_maps.get(&self.table.pid).is_some_and(|pm| !pm.maps.is_empty());
        let stdin_nonblock = self.table.nonblock.contains(&0);
        let nonblock: Vec<u32> = self.table.nonblock.iter().filter(|&&f| f >= 0).map(|&f| f as u32).collect();
        let cloexec: Vec<u32> = self.table.cloexec.iter().filter(|&&f| f >= 0).map(|&f| f as u32).collect();

        // Check whether any default 0..=3 descriptor was altered/closed/aliased or any ext feature was used
        let standard_stdio = (0..=3i32).all(|fd| {
            self.table.files.get(&fd).is_some_and(|&i| match fd {
                0 => sh.descs[i].kind == FdKind::Stdin,
                1 => sh.descs[i].kind == FdKind::Stdout,
                2 => sh.descs[i].kind == FdKind::Stderr,
                3 => sh.descs[i].kind == FdKind::Preopen,
                _ => false,
            })
        });
        let has_aliases = {
            let mut seen = alloc::collections::BTreeSet::new();
            self.table.files.values().any(|&idx| !seen.insert(idx))
        };
        let ext_used = sh.posix_processes
            || !standard_stdio
            || has_aliases
            || !nonblock.is_empty()
            || !cloexec.is_empty()
            || cwd.as_deref() != Some("/")
            || self.table.umask != 0o022
            || signals.is_some()
            || has_maps;

        let mut open_fds = Vec::new();
        let mut seen_desc: BTreeMap<usize, i32> = BTreeMap::new();
        let mut aliases = Vec::new();
        let push_desc = |fd_num: i32,
                         desc_idx: usize,
                         open_fds: &mut Vec<OpenFdState>,
                         seen_desc: &mut BTreeMap<usize, i32>|
         -> Result<(), &'static str> {
            let d = &sh.descs[desc_idx];
            if !d.request.is_empty() {
                return Err("unsupported_chronolog_request");
            }
            if d.package_dir.is_some() {
                return Err("unsupported_package_dir_fd");
            }
            seen_desc.insert(desc_idx, fd_num);
            let builtin = match d.kind {
                FdKind::Stdin => BuiltinFd::Stdin,
                FdKind::Stdout => BuiltinFd::Stdout,
                FdKind::Stderr => BuiltinFd::Stderr,
                FdKind::Preopen => BuiltinFd::Preopen,
                FdKind::Chronolog => BuiltinFd::Chronolog,
                FdKind::Device => BuiltinFd::Device,
                FdKind::File | FdKind::Dir => BuiltinFd::None,
            };
            let is_dir = d.kind == FdKind::Dir;
            // Read-only `/pkg/...` files are saved in-place (`inPlace: true` in TS), with `content: None`.
            let in_place = d.kind == FdKind::File && d.path.starts_with("/pkg/");
            let content = if d.kind == FdKind::File && !in_place {
                Some(content_ref(&d.data, false)?)
            } else {
                None
            };
            open_fds.push(OpenFdState {
                fd: fd_num,
                builtin,
                path: d.path.clone(),
                name: None,
                read_only: false,
                writable: d.writable,
                write_only: d.write_only,
                append: d.append,
                dirty: d.dirty,
                directory: is_dir,
                detached: d.detached,
                offset: d.offset.max(0) as u64,
                content,
                content_of: None,
            });
            Ok(())
        };

        for (&fd, &desc_idx) in &self.table.files {
            if fd < 0 {
                continue;
            }
            if !ext_used && fd <= 3 {
                continue;
            }
            if let Some(&first_fd) = seen_desc.get(&desc_idx) {
                aliases.push((fd as u32, first_fd as u32));
                continue;
            }
            push_desc(fd, desc_idx, &mut open_fds, &mut seen_desc)?;
        }

        // Snapshot shared memory mappings via `seen_desc`, adding negative backing fds for closed-after-mmap files
        let mut mappings = Vec::new();
        if let Some(pm) = sh.all_maps.get(&self.table.pid) {
            for m in pm.maps.values() {
                let shared_fd = match m.target {
                    crate::shared_maps::SharedTarget::Anon(_) => return Err("unsupported_anon_shared_maps"),
                    crate::shared_maps::SharedTarget::File { desc, .. } => {
                        if let Some(&existing) = seen_desc.get(&desc) {
                            existing
                        } else {
                            let neg_fd = -1 - open_fds.len() as i32;
                            push_desc(neg_fd, desc, &mut open_fds, &mut seen_desc)?;
                            neg_fd
                        }
                    }
                };
                mappings.push(SharedMapState {
                    addr: m.addr,
                    len: m.len,
                    prot: m.prot,
                    offset: m.offset,
                    shared_fd,
                    region: m.region,
                    behind: m.behind,
                });
            }
        }
        // Keep open_fds sorted by fd ascending (matching TS `encodeCheckpointProcessState`)
        open_fds.sort_by_key(|f| f.fd);

        let mut overlay_files = Vec::new();
        let mut overlay_dirs = Vec::new();
        let mut symlinks = Vec::new();
        for (path, node) in &sh.vfs.mnt_overlay {
            if mounted && (node.kind != NodeKind::File || !stays(path)) {
                continue;
            }
            match node.kind {
                NodeKind::File => overlay_files.push((path.clone(), content_ref(&node.bytes, node.program)?)),
                NodeKind::Dir => overlay_dirs.push(path.clone()),
                NodeKind::Symlink => {
                    if let Some(target) = &node.target {
                        symlinks.push((path.clone(), target.clone()));
                    }
                }
                NodeKind::Device => return Err("unsupported_mnt_device"),
            }
        }
        let deleted_paths: Vec<String> = sh.vfs.mnt_deleted.iter().filter(|_| !mounted).cloned().collect();
        let tmp_root = compute_tmp_root(sh.vfs.tmp_next_ino.unwrap_or(TMP_FIRST_INO), &sh.vfs.tmp_nodes)?;

        let mut modes_map: BTreeMap<String, u32> = sh
            .vfs
            .modes
            .iter()
            .filter(|(p, _)| sh.vfs.mnt_overlay.contains_key(*p) && stays(p))
            .map(|(p, &m)| (p.clone(), m as u32))
            .collect();
        for (p, node) in &sh.vfs.mnt_overlay {
            if !node.unset && node.kind == NodeKind::File && stays(p) {
                modes_map.insert(p.clone(), node.mode as u32);
            }
        }
        let modes: Vec<(String, u32)> = modes_map.into_iter().collect();
        let times: Vec<(String, u64)> = sh
            .vfs
            .times
            .iter()
            .filter(|(p, _)| sh.vfs.mnt_overlay.contains_key(*p) && stays(p))
            .map(|(p, &t)| (p.clone(), t))
            .collect();
        let inodes: Vec<(String, u64)> = sh
            .vfs
            .inodes
            .iter()
            .filter(|(p, _)| sh.vfs.mnt_overlay.contains_key(*p) && stays(p))
            .map(|(p, &ino)| (p.clone(), ino as u64))
            .collect();
        let flushed_paths: Vec<String> = sh.vfs.flushed_paths.iter().filter(|_| !mounted).cloned().collect();
        let changed_ns = sh.vfs.changed.then_some(sh.vfs.shown_ns);

        // A table that gives the lowest free number counts none up
        let next_fd = if self.table.first == 0 || open_fds.is_empty() && !ext_used {
            0
        } else {
            self.next_fd.max(0) as u32
        };

        Ok(HostProcessState {
            unread: self.unread(sh).to_vec(),
            written: sh.written(self.sink),
            stdin_nonblock,
            terminal: None,
            link,
            cwd,
            cwd_name: None,
            umask: self.table.umask as u32,
            next_fd,
            aliases,
            nonblock,
            cloexec,
            open_fds,
            overlay_files,
            deleted_paths,
            overlay_dirs,
            flushed_paths,
            modes,
            times,
            symlinks,
            inodes,
            inodes_chosen: sh.vfs.inodes_chosen,
            tmp_root,
            locks: Vec::new(),
            changed_ns,
            rng_counter: self.rng_counter,
            poll_since: None,
            signals,
            mappings,
        })
    }

    /// The path of its directory, if that was not removed.
    pub fn cwd<'a>(&self, sh: &'a Shared) -> Option<&'a str> {
        let dir = &sh.descs[self.table.cwd];
        (!dir.detached).then_some(&*dir.path)
    }
    pub fn env_var(&self, key: &str) -> Option<&str> {
        self.env.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn build(launch: Launch, table: Table, sink: usize, depth: u32) -> Process {
        Process {
            args: launch.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env_bytes: env_list(&launch.env).into_iter().map(String::into_bytes).collect(),
            env: launch.env,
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

    pub fn pid(&self) -> i32 {
        self.table.pid
    }
    #[doc(hidden)]
    pub fn insert_fd_for_test(&mut self, fd: i32, desc: usize) {
        self.table.files.insert(fd, desc);
    }

    #[doc(hidden)]
    pub fn get_fd_for_test(&self, fd: i32) -> Option<usize> {
        self.table.files.get(&fd).copied()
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

    /// What it hasn't read of its input. It has that as its first descriptor.
    pub fn unread<'a>(&self, sh: &'a Shared) -> &'a [u8] {
        match self.entry(sh, 0).map(|e| (&e.data, e.offset)) {
            Some((Content::Held(bytes), at)) => bytes.get(crate::fit(at.max(0) as u64)..).unwrap_or(&[]),
            // Of a job in slices neither is so
            _ => unreachable!("input that isn't held"),
        }
    }

    /// Appends newly arrived bytes to stdin (fd 0) when resuming a slice with additional input.
    pub fn append_stdin(&self, sh: &mut Shared, more: &[u8]) {
        if more.is_empty() {
            return;
        }
        if let Some(&idx) = self.table.files.get(&0) {
            let desc = &mut sh.descs[idx];
            if let Content::Held(bytes) = &desc.data {
                let mut next = bytes.as_ref().to_vec();
                next.extend_from_slice(more);
                desc.data = Content::from(next);
            }
        }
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
        // Kept first: a program whose buffer lies outside its memory can still ask for it (`last_out_len`)
        self.last_out = bytes;
        let n = self.last_out.len();
        let copy = n.min(out_cap as usize);
        if copy > 0 {
            set_bytes(&mut inst.memory(), &self.last_out[..copy], u64::from(out_ptr))?;
        }
        Ok(n as u32)
    }

    /// `resolveRel`: the path a call names and whether it is written as a directory's, or the errno.
    #[allow(clippy::too_many_arguments)]
    fn resolve_rel(&self, sh: &mut Shared, mem: &Mem, dir_fd: i32, ptr: u32, len: u32, follow: bool, follow_slash: bool) -> Result<Result<(String, bool), u32>, Stop> {
        let base = match self.entry(sh, dir_fd) {
            _ if dir_fd == AT_FDCWD => Some(self.table.cwd),
            _ if self.is_root(sh, dir_fd) => None,
            Some(dir) if dir.kind == FdKind::Dir => Some(self.table.files[&dir_fd]),
            _ => return Ok(Err(ERRNO_INVAL)),
        };
        let rel = read_str(mem, ptr, len)?;
        Self::resolve_from(sh, base, rel, follow, follow_slash)
    }

    /// The same for the path `rel` that counts from the directory `base`, or from the root.
    fn resolve_from(sh: &mut Shared, base: Option<usize>, rel: String, follow: bool, follow_slash: bool) -> Result<Result<(String, bool), u32>, Stop> {
        let (base, removed) = base.map_or(("/", false), |i| (&*sh.descs[i].path, sh.descs[i].detached));
        if rel.is_empty() || removed && !rel.starts_with('/') {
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
        let full = match resolve_path(sh, &combined, follow || (slash && follow_slash))? {
            Ok(full) => full,
            Err(errno) => return Ok(Err(errno)),
        };
        Ok(Ok((full, slash)))
    }

    /// `resolveRel` for a call that looks at what is there: a directory's name names no file.
    #[allow(clippy::too_many_arguments)]
    fn resolve_there(&self, sh: &mut Shared, mem: &Mem, dir_fd: i32, ptr: u32, len: u32, follow: bool, follow_slash: bool) -> Result<Result<String, u32>, Stop> {
        let found = self.resolve_rel(sh, mem, dir_fd, ptr, len, follow, follow_slash)?;
        Self::there(sh, found)
    }
    fn there(sh: &mut Shared, found: Result<(String, bool), u32>) -> Result<Result<String, u32>, Stop> {
        let (full, slash) = match found {
            Ok(found) => found,
            Err(errno) => return Ok(Err(errno)),
        };
        if slash && sh.vfs.shown_kind(&full)?.is_some_and(|kind| kind != NodeKind::Dir) {
            return Ok(Err(ERRNO_NOTDIR));
        }
        Ok(Ok(full))
    }

    fn set_time(sh: &mut Shared, path: &str, mtim: u64, flags: i32) -> Result<u32, Stop> {
        if (flags & 3) == 3 || (flags & 12) == 12 {
            return Ok(ERRNO_INVAL);
        }
        if (flags & 12) == 0 {
            return Ok(ERRNO_SUCCESS);
        }
        // The runtime counts with a signed number, and stages it as one
        if (flags & 4) != 0 && mtim > i64::MAX as u64 {
            return Err(Stop::Unsupported(String::from("a file time before 1970")));
        }
        sh.sync_vfs_clock();
        sh.vfs.set_time(path, if (flags & 4) != 0 { Some(mtim) } else { None })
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
    /// The directory at `path` is removed or replaced: nothing is found from it any more.
    fn detach_directory(sh: &mut Shared, path: &str) {
        for d in sh.descs.iter_mut().filter(|d| d.refs > 0 && d.kind == FdKind::Dir && d.path == path) {
            d.detached = true;
        }
    }
    /// What is known of the directory or device that the description `i` is of.
    fn stat_open(sh: &mut Shared, i: usize) -> Result<Option<Stat>, Stop> {
        if sh.descs[i].detached {
            return Ok(Some(Stat { kind: NodeKind::Dir, ino: 10, size: 0, mode: 0o755, updated_at_ms: 0, mtime_ns: None, target: None, read_only: false, dev: 1, committed: false }));
        }
        let path = sh.descs[i].path.clone();
        sh.vfs.shown(&path)
    }

    /// `fd` is new: whether a program that takes this one's place gets it.
    fn made(&mut self, fd: i32, flags: i32) {
        if flags & CLOEXEC != 0 {
            self.table.cloexec.insert(fd);
        }
    }
    /// The process that runs ends by `signal`, if there is one, in place of the answer of its call.
    fn unless(sh: &mut Shared, inst: &mut dyn Instance, signal: Option<i32>) -> HostResult {
        match signal {
            None => Ok(ERRNO_SUCCESS),
            Some(signal) => {
                sh.sync_from(inst)?;
                turn(Turn::KillSelf(signal))
            }
        }
    }

    /// Change the content of the file and of all who have it open: `keep` bytes of it stay at most.
    fn mutate_file(sh: &mut Shared, index: usize, keep: u64, f: impl FnOnce(&mut Vec<u8>)) -> Result<(), Stop> {
        let path = sh.descs[index].path.clone();
        let sharers = Self::sharers(sh, index);
        // The others and the overlay hold the same bytes. They let go of them, so that the change
        // does not copy the whole file.
        for &i in &sharers {
            sh.descs[i].data = Content::default();
        }
        if let (false, Some((ns_tmp, sub))) = (sh.descs[index].detached, overlay_slot(&path)) {
            let map = if ns_tmp { &mut sh.vfs.tmp_nodes } else { &mut sh.vfs.mnt_overlay };
            if let Some(node) = map.get_mut(&sub) {
                if node.bytes.shares(&sh.descs[index].data) {
                    node.bytes = Content::default();
                }
            }
        }
        let is_mnt = matches!(overlay_slot(&path), Some((false, _)));
        // A job in slices keeps of every file, `/tmp` too, that it was written and not closed or synced since (`wasi-proc-v3-quantum.ts`)
        let marked = is_mnt || sh.vfs.in_slices;
        let d = &mut sh.descs[index];
        f(d.data.to_change(keep)?);
        d.base = false;
        if marked {
            d.dirty = true;
        }
        let data = d.data.clone();
        for i in sharers {
            sh.descs[i].data = data.clone();
            sh.descs[i].base = false;
            if marked {
                sh.descs[i].dirty = true;
            }
        }
        Ok(())
    }

    /// The file `fd` when the program may change it, or the error for that.
    fn writable_file(&self, sh: &Shared, fd: i32) -> Result<usize, u32> {
        match self.table.files.get(&fd) {
            Some(&i) if sh.descs[i].kind == FdKind::File => if sh.descs[i].writable { Ok(i) } else { Err(ERRNO_ACCES) },
            _ => Err(ERRNO_BADF),
        }
    }

    /// `resize`: what a file gains costs what writing it would.
    fn resize(&self, sh: &mut Shared, inst: &mut dyn Instance, index: usize, size: u64) -> HostResult {
        let before = sh.descs[index].size();
        let gained = size.saturating_sub(before);
        let rc = sh.on_file_read(self.table.pid, index, inst)?;
        if rc != ERRNO_SUCCESS {
            return Ok(rc);
        }
        let rc = Self::change_file(sh, inst, index, size, gained, |_, data| data.resize(crate::fit(size), 0))?;
        if rc == ERRNO_SUCCESS {
            let after = sh.descs[index].size();
            sh.on_file_changed(self.table.pid, index, inst, before, after, size, 0)?;
        }
        Ok(rc)
    }

    /// `changeFile`: `change` a file, which then has `size` bytes: `bytes` of content written, paid here,
    /// before anything is changed. The first change of a drive file pays for what stays of it too. The
    /// runtime counts what a run writes, with holes for free. The guest holds a file whole, so it proves
    /// files whose size is within the run's memory limit: they fit there too, whatever of them is written.
    fn change_file(sh: &mut Shared, inst: &mut dyn Instance, index: usize, size: u64, bytes: u64, change: impl FnOnce(&Mem, &mut Vec<u8>)) -> HostResult {
        if size > sh.max_memory_bytes.min(vfs::PROVEN_FILE_BYTES) {
            return unsupported("large_file (a changed file past the memory limit or 16 MiB)");
        }
        let d = &sh.descs[index];
        let stays = if d.base { d.size().min(size) } else { 0 };
        // A file set to the size it has stays as it was found
        let changed = bytes > 0 || size != d.size();
        sh.charge_host(inst, bytes + stays)?;
        sh.vfs.held += stays + if size < sh.descs[index].size() { PAGE } else { 0 };
        if changed {
            Self::mutate_file(sh, index, size, |data| change(&inst.memory(), data))?;
        }
        sh.sync_vfs_clock();
        let OpenFd { path, data, base, detached, .. } = &sh.descs[index];
        if *detached {
            return Ok(ERRNO_SUCCESS);
        }
        sh.vfs.write_file_shared(path, data.clone(), *base, None)
    }

    /// Call one import. `args` hold the raw bits of each parameter (i32 zero-extended). What the
    /// program passed and cannot be used is its call's answer, as in `refusingCalls`.
    pub fn call(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> HostResult {
        if field != "proc_exit" && inst.memory().is_empty() {
            return unsupported("a call of a program without memory");
        }
        let owed = |sh: &mut Shared| core::mem::take(&mut sh.vfs.log.files.owed);
        if !owed(sh).is_empty() {
            return unsupported("source that is read outside of a call");
        }
        let answer = self.answer(sh, sp, inst, module, field, args);
        if sh.vfs.log.uncounted() {
            let used = sh.used() + sh.left().saturating_sub(inst.fuel().max(0) as u64);
            sh.vfs.log.count(used);
        }
        // The runtime charges for each directory of `/src` as it reads it, and where the fuel ends there it has read no more
        let units: u64 = owed(sh).into_iter().map(|bytes| host_fuel(bytes, 0)).sum();
        if units > 0 {
            if matches!(answer, Err(Stop::FuelExhausted | Stop::FuelLimit)) || sh.sync_from(inst).is_err() || units > sh.left() {
                return unsupported("the end of the fuel while /src is read");
            }
            sh.pay(inst, units)?;
        }
        match answer {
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
                let mem = &mut inst.memory();
                set_u32(mem, u64::from(u(0)), count)?;
                set_u32(mem, u64::from(u(1)), size as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "args_get") | ("wasi_snapshot_preview1", "environ_get") => {
                sh.charge_host(inst, 0)?;
                let list = if field == "args_get" { &self.args } else { &self.env_bytes };
                let mem = &mut inst.memory();
                let mut ptr = u64::from(u(1));
                for (i, item) in list.iter().enumerate() {
                    set_u32(mem, u64::from(u(0)) + i as u64 * 4, ptr as u32)?;
                    set_bytes(mem, item, ptr)?;
                    let nul = ptr + item.len() as u64;
                    if nul < mem.len() as u64 {
                        assert!(mem.put(crate::fit(nul), &[0]));
                    }
                    ptr += item.len() as u64 + 1;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_res_get") => {
                sh.charge_host(inst, 0)?;
                set_u64(&mut inst.memory(), u64::from(u(1)), 1_000_000)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_time_get") => {
                sh.charge_host(inst, 0)?;
                let ns = sh.clock(u(0));
                set_u64(&mut inst.memory(), u64::from(u(2)), ns)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "random_get") => {
                let n = u(1);
                read_mem(&inst.memory(), u(0), n)?;
                sh.charge_call(inst, u64::from(n), u64::from(n).div_ceil(32))?;
                let bytes = self.random(sh, n as usize);
                set_bytes(&mut inst.memory(), &bytes, u64::from(u(0)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_get") => {
                sh.charge_host(inst, 0)?;
                if !self.is_root(sh, s(0)) {
                    return Ok(ERRNO_BADF);
                }
                let mem = &mut inst.memory();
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
                set_bytes(&mut inst.memory(), &b"/"[..n], u64::from(u(1)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_get") => {
                sh.charge_host(inst, 0)?;
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_fdstat(sh, inst, s(0), s(1));
                }
                let Some(e) = self.entry(sh, s(0)) else { return Ok(ERRNO_BADF) };
                let ft = match e.kind {
                    FdKind::Device | FdKind::Chronolog | FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => FILETYPE_CHARACTER_DEVICE,
                    FdKind::Preopen | FdKind::Dir => FILETYPE_DIRECTORY,
                    FdKind::File => FILETYPE_REGULAR_FILE,
                };
                let append = u16::from(e.append);
                let mut rights = ALL_RIGHTS;
                if e.kind == FdKind::File && !e.writable { rights &= !RIGHT_FD_WRITE; }
                if e.kind == FdKind::File && e.write_only { rights &= !RIGHT_FD_READ; }
                let root = self.is_root(sh, s(0));
                let p = u64::from(u(1));
                let mem = &mut inst.memory();
                set_u8(mem, p, ft)?;
                set_u16(mem, p + 2, append)?;
                set_u64(mem, p + 8, rights)?;
                // What a libc opens from the root has every right, whatever lies on its number
                set_u64(mem, p + 16, if root { ALL_RIGHTS } else { rights })?;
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
                    Ok(i) if end > sh.descs[i].size() as i128 => return self.resize(sh, inst, i, end as u64),
                    Ok(_) => ERRNO_SUCCESS,
                };
                sh.charge_host(inst, 0)?;
                Ok(errno)
            }
            ("wasi_snapshot_preview1", "fd_filestat_get") => {
                if !sh.vfs.in_slices {
                    sh.charge_host(inst, 0)?;
                }
                if self.table.handles.contains_key(&s(0)) {
                    return self.ext_filestat(sh, inst, s(0), s(1));
                }
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                let path = sh.descs[i].path.clone();
                let p = u64::from(u(1));
                if sh.descs[i].kind == FdKind::File {
                    let there = if sh.descs[i].detached { None } else { sh.vfs.shown(&path)? };
                    let st = there.unwrap_or(Stat {
                        kind: NodeKind::File,
                        ino: 10,
                        size: sh.descs[i].size() as i64,
                        mode: 0o644,
                        updated_at_ms: sh.time_ms,
                        mtime_ns: None,
                        target: None,
                        read_only: !sh.descs[i].writable,
                        dev: 1,
                        committed: false,
                    });
                    let size = sh.descs[i].size();
                    let mem = &mut inst.memory();
                    write_filestat(mem, p, &st)?;
                    set_u64(mem, p + 32, size)?;
                    return Ok(ERRNO_SUCCESS);
                }
                let Some(st) = Self::stat_open(sh, i)? else { return Ok(vfs::ERRNO_NOENT) };
                write_filestat(&mut inst.memory(), p, &st)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_filestat_set_size") => {
                let size = big(1);
                let errno = match self.writable_file(sh, s(0)) {
                    Err(errno) => errno,
                    Ok(_) if size < 0 || size > crate::json::MAX_SAFE_INTEGER => ERRNO_INVAL,
                    Ok(i) => return self.resize(sh, inst, i, size as u64),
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
                let refused = self.position_errno(sh, s(0), false);
                if refused != ERRNO_SUCCESS {
                    return Ok(refused);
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
                let refused = self.position_errno(sh, s(0), true);
                if refused != ERRNO_SUCCESS {
                    return Ok(refused);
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
                    set_u64(&mut inst.memory(), u64::from(u(3)), 0)?;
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
                set_u64(&mut inst.memory(), u64::from(u(3)), next as u64)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_tell") => {
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if !matches!(sh.descs[i].kind, FdKind::File | FdKind::Device) {
                    return Ok(ERRNO_BADF);
                }
                let offset = sh.descs[i].offset as u64;
                set_u64(&mut inst.memory(), u64::from(u(1)), offset)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_readdir") => self.fd_readdir(sh, inst, s(0), u(1), u(2), big(3), u(4)),
            ("wasi_snapshot_preview1", "fd_close") => {
                sh.charge_host(inst, 0)?;
                Ok(sh.close(&mut self.table, s(0)))
            }
            ("wasi_snapshot_preview1", "fd_sync" | "fd_datasync") => {
                // In a job in slices the file goes out, whichever descriptor wrote to it
                if let Some(&desc) = self.table.files.get(&s(0)).filter(|_| sh.vfs.in_slices) {
                    let path = sh.descs[desc].path.clone();
                    let of_it: Vec<usize> = self.table.files.values().copied().filter(|&i| sh.descs[i].path == path && !sh.descs[i].detached).collect();
                    for i in of_it {
                        sh.flush(i);
                    }
                }
                Ok(if self.table.files.contains_key(&s(0)) || self.table.handles.contains_key(&s(0)) { ERRNO_SUCCESS } else { ERRNO_BADF })
            }
            ("wasi_snapshot_preview1", "fd_advise") => Ok(ERRNO_SUCCESS),
            ("wasi_snapshot_preview1", "path_filestat_set_times") => {
                if !sh.posix_processes {
                    return Ok(ERRNO_SUCCESS);
                }
                sh.charge_host(inst, u64::from(u(3)))?;
                let full = match self.resolve_there(sh, &inst.memory(), s(0), u(2), u(3), (s(1) & 1) != 0, true)? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                Self::set_time(sh, &full, big(5) as u64, s(6))
            }
            ("wasi_snapshot_preview1", "fd_filestat_set_times") => {
                if !sh.posix_processes {
                    return Ok(ERRNO_SUCCESS);
                }
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].detached {
                    return Ok(ERRNO_SUCCESS);
                }
                let path = sh.descs[i].path.clone();
                Self::set_time(sh, &path, big(2) as u64, s(3))
            }
            ("wasi_snapshot_preview1", "sched_yield") => {
                sh.charge_host(inst, 0)?;
                if !sh.schedule.contended() {
                    return Ok(ERRNO_SUCCESS);
                }
                sh.schedule.pass(self.table.pid as u32);
                turn(Turn::After)
            }
            ("wasi_snapshot_preview1", "path_symlink") => {
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(4)))?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                let target = read_str(&inst.memory(), u(0), u(1))?;
                if target.is_empty() {
                    return Ok(ERRNO_NOENT);
                }
                if target.encode_utf16().count() > 4095 {
                    return Ok(vfs::ERRNO_NAMETOOLONG);
                }
                let full = match self.resolve_rel(sh, &inst.memory(), s(2), u(3), u(4), false, false)? {
                    Ok((full, true)) => return Ok(if sh.vfs.stat(&full)?.is_none() { ERRNO_NOENT } else { ERRNO_EXIST }),
                    Ok((full, false)) => full,
                    Err(errno) => return Ok(errno),
                };
                sh.sync_vfs_clock();
                sh.vfs.symlink(&target, &full)
            }
            ("wasi_snapshot_preview1", "sock_accept")
            | ("wasi_snapshot_preview1", "sock_recv")
            | ("wasi_snapshot_preview1", "sock_send")
            | ("wasi_snapshot_preview1", "sock_shutdown")
            | ("wasi_snapshot_preview1", "proc_raise") => Ok(ERRNO_NOSYS),
            // A drive holds no two names of one file
            ("wasi_snapshot_preview1", "path_link") => Ok(ERRNO_PERM),
            ("wasi_snapshot_preview1", "path_open") => self.path_open(sh, inst, s(0), s(1), u(2), u(3), s(4), big(5) as u64, s(7), u(8)),
            ("wasi_snapshot_preview1", "path_filestat_get") => {
                sh.charge_host(inst, u64::from(u(3)))?;
                let full = match self.resolve_there(sh, &inst.memory(), s(0), u(2), u(3), (s(1) & 1) != 0, true)? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                if let Some(own) = sh.posix_processes.then(|| named_descriptor(&full)).flatten() {
                    if self.table.handles.contains_key(&own) {
                        sh.charge_host(inst, 0)?;
                        return self.ext_filestat(sh, inst, own, s(4));
                    }
                    if let Some(&i) = self.table.files.get(&own) {
                        sh.charge_host(inst, 0)?;
                        let path = sh.descs[i].path.clone();
                        let p = u64::from(u(4));
                        if sh.descs[i].kind == FdKind::File {
                            let there = if sh.descs[i].detached { None } else { sh.vfs.shown(&path)? };
                            let st = there.unwrap_or(Stat {
                                kind: NodeKind::File,
                                ino: 10,
                                size: sh.descs[i].size() as i64,
                                mode: 0o644,
                                updated_at_ms: sh.time_ms,
                                mtime_ns: None,
                                target: None,
                                read_only: !sh.descs[i].writable,
                                dev: 1,
                                committed: false,
                            });
                            let size = sh.descs[i].size();
                            let mem = &mut inst.memory();
                            write_filestat(mem, p, &st)?;
                            set_u64(mem, p + 32, size)?;
                            return Ok(ERRNO_SUCCESS);
                        }
                        let Some(st) = Self::stat_open(sh, i)? else { return Ok(vfs::ERRNO_NOENT) };
                        write_filestat(&mut inst.memory(), p, &st)?;
                        return Ok(ERRNO_SUCCESS);
                    }
                    return Ok(ERRNO_NOENT);
                }
                let Some(st) = sh.vfs.shown(&full)? else { return Ok(ERRNO_NOENT) };
                write_filestat(&mut inst.memory(), u64::from(u(4)), &st)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "path_create_directory")
            | ("wasi_snapshot_preview1", "path_remove_directory")
            | ("wasi_snapshot_preview1", "path_unlink_file") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                // A file written as a directory is not unlinked; the others take the name as it is
                let found = if field == "path_unlink_file" {
                    self.resolve_there(sh, &inst.memory(), s(0), u(1), u(2), false, false)?
                } else {
                    self.resolve_rel(sh, &inst.memory(), s(0), u(1), u(2), false, false)?.map(|(full, _)| full)
                };
                let full = match found {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                match field {
                    "path_create_directory" => {
                        sh.sync_vfs_clock();
                        sh.vfs.mkdir(&full, i64::from(0o777 & !self.table.umask))
                    }
                    "path_remove_directory" => {
                        let rc = sh.vfs.unlink(&full, true)?;
                        if rc == vfs::ERRNO_SUCCESS {
                            Self::detach_directory(sh, &full);
                        }
                        Ok(rc)
                    }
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
                if sh.vfs.in_slices {
                    // A call for each name, as the engine that runs a job in slices pays
                    sh.charge_host(inst, u64::from(u(2)))?;
                    sh.charge_host(inst, u64::from(u(5)))?;
                } else {
                    sh.charge_host(inst, u64::from(u(2)) + u64::from(u(5)))?;
                }
                let from = self.resolve_there(sh, &inst.memory(), s(0), u(1), u(2), false, false)?;
                let to = match self.resolve_rel(sh, &inst.memory(), s(3), u(4), u(5), false, false)? {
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
                sh.sync_vfs_clock();
                if sh.vfs.in_slices {
                    self.hold_unwritten(sh);
                }
                let moves = sh.vfs.moves.len();
                let rc = sh.vfs.rename(&from, &to)?;
                sh.vfs.left_open.clear();
                // In slices a move that the drive makes itself is a call of its own
                if sh.vfs.in_slices && sh.vfs.moves.len() > moves {
                    sh.charge_host(inst, 0)?;
                }
                if rc == vfs::ERRNO_SUCCESS && from != to {
                    self.detach(sh, &to);
                    Self::detach_directory(sh, &to);
                    // What is open of what moved goes with it
                    for ep in sh.nets[self.table.net].endpoints.values_mut() {
                        if let Some(next) = ep.fifo.as_deref().and_then(|at| vfs::moved_path(at, &from, &to)) {
                            ep.fifo = Some(next);
                        }
                    }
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
                let full = match self.resolve_there(sh, &inst.memory(), s(0), u(1), u(2), false, true)? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                let Some(st) = sh.vfs.stat(&full)? else { return Ok(ERRNO_NOENT) };
                let (NodeKind::Symlink, Some(target)) = (st.kind, st.target) else { return Ok(ERRNO_INVAL) };
                let tb = target.into_bytes();
                let n = tb.len().min(u(4) as usize);
                let mem = &mut inst.memory();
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
                let data = read_mem(&inst.memory(), u(0), u(1))?.to_vec();
                sh.charge_host(inst, data.len() as u64)?;
                let hex = if field == "sha256" { crate::cas::hex(&sha2::Sha256::digest(&data)) } else { crate::cas::hex(&sha1::Sha1::digest(&data)) };
                let n = hex.len() as u32;
                set_bytes(&mut inst.memory(), hex.as_bytes(), u64::from(u(2)))?;
                Ok(n)
            }
            ("chronolog_proc", "last_out_len") => Ok(self.last_out.len() as u32),
            ("chronolog_proc", "read_last_out") => {
                let n = self.last_out.len().min(u(1) as usize);
                sh.charge_host(inst, n as u64)?;
                if n > 0 {
                    let out = self.last_out[..n].to_vec();
                    set_bytes(&mut inst.memory(), &out, u64::from(u(0)))?;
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
                    alloc::format!("user:name:{}", read_str(&inst.memory(), u(0), n)?)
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
                let topic = read_str(&inst.memory(), u(0), u(1))?;
                if !sh.vfs.log.may_write(&topic) {
                    return Ok(-3i32 as u32);
                }
                let Ok(text) = read_str(&inst.memory(), u(2), u(3)) else { return Ok(-2i32 as u32) };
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
                let topic = read_str(&inst.memory(), u(0), u(1))?;
                let query = if s(3) > 0 { parse_json(&read_str(&inst.memory(), u(2), u(3))?)? } else { Json::Null };
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                let ans = sh.ask_topic(&topic, query)?;
                self.write_out(inst, answer_bytes(&ans), u(4), u(5))
            }
            ("chronolog_proc", "sql_query") | ("chronolog_proc", "source_query") => {
                let sql = field == "sql_query";
                let raw = read_str(&inst.memory(), u(0), u(1))?;
                let topic = if raw.is_empty() { String::from(if sql { "db" } else { "source" }) } else { raw };
                if !topic_ok(&topic, if sql { "db" } else { "source" }) {
                    let code = if sql { "db:invalid_topic" } else { "source:invalid_topic" };
                    return self.write_out(inst, alloc::format!("{{\"ok\":false,\"code\":\"{code}\"}}").into_bytes(), u(4), u(5));
                }
                let text = read_str(&inst.memory(), u(2), u(3))?;
                let req = if sql { parse_object(&text)? } else { parse_json(&text)? };
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                let query = if sql { sql_topic_query(&req)? } else { req };
                let ans = sh.ask_topic(&topic, query)?;
                self.write_out(inst, answer_bytes(&ans), u(4), u(5))
            }
            ("chronolog_proc", "sql_exec") | ("chronolog_proc", "source_push") => {
                let sql = field == "sql_exec";
                let raw = read_str(&inst.memory(), u(0), u(1))?;
                let topic = if raw.is_empty() { String::from(if sql { "db" } else { "source" }) } else { raw };
                if !topic_ok(&topic, if sql { "db" } else { "source" }) {
                    return Ok(-2i32 as u32);
                }
                if !sh.vfs.log.may_write(&topic) {
                    return Ok(-3i32 as u32);
                }
                let req = parse_object(&read_str(&inst.memory(), u(2), u(3))?)?;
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
            // zk_verify(receipt, receiptLen, journal, journalLen, image): 1 it holds, -2 bad arguments. Only where the journal names the image that such an answer rests on, and of a
            // proof that holds: no guest can show that there is none. SP1's receipts have another verifier.
            ("chronolog_proc", "zk_verify") => {
                let unsupported = || Err(Stop::Unsupported(String::from("chronolog_proc.zk_verify")));
                let (rl, jl) = (u(1) as usize, u(3) as usize);
                let mem = &mut inst.memory();
                // Our own proofs may be larger, and are for another checker
                if valid(mem, s(0), rl as i64) && mem.bytes(u(0) as usize, rl).expect("inside").starts_with(b"wasm-native/") {
                    return unsupported();
                }
                if rl == 0 || rl > 1024 * 1024 || jl > 32 * 1024 || !valid(mem, s(0), rl as i64) || !valid(mem, s(2), jl as i64) || (s(4) != 0 && !valid(mem, s(4), 32)) {
                    return Ok(-2i32 as u32);
                }
                let sp1 = rl >= 8 && mem.bytes(u(0) as usize, 4).expect("inside").starts_with(b"CGZ1");
                if sp1 && s(4) == 0 {
                    return Ok(-2i32 as u32);
                }
                sh.charge_host(inst, (rl + jl) as u64)?;
                sh.pay(inst, ZK_VERIFY_FUEL)?;
                // Up to here, also where the fuel is out, what the program is told rests on no image
                let Some((proven, by)) = sh.proven else { return unsupported() };
                let mem = &mut inst.memory();
                let (receipt, journal) = (mem.bytes(u(0) as usize, rl).expect("inside"), mem.bytes(u(2) as usize, jl).expect("inside"));
                let (receipt, journal) = (&receipt[..], &journal[..]);
                let image: [u8; 32] = if s(4) == 0 { by } else { (*mem.bytes(u(4) as usize, 32).expect("inside")).try_into().unwrap() };
                if sp1 || image == [0; 32] || !chronolog_run_statement::stands_by(journal, &by) || !proven(receipt, journal, &image) {
                    return unsupported();
                }
                sh.take_proof(image, journal);
                Ok(1)
            }
            ("chronolog_proc", "cas_get") => {
                let name = read_str(&inst.memory(), u(0), u(1))?;
                let Some(hash) = vfs::parse_cas_ref(&name).or_else(|| vfs::parse_hex32(&name)) else { return Ok(-2i32 as u32) };
                if !sh.vfs.log.heard.contains(&hash) {
                    return Ok(-3i32 as u32);
                }
                // The runtime has it or gives no answer, and so it is with the witness
                let node = sh.vfs.packages.nodes.get(&hash)?.clone();
                sh.vfs.log.heard.extend(&node.links);
                sh.charge_host(inst, node.bytes.len() as u64)?;
                self.write_out(inst, node.bytes.clone(), u(2), u(3))
            }
            ("chronolog_proc", "cas_put") => {
                let bytes = read_mem(&inst.memory(), u(0), u(1))?.to_vec();
                let links = if s(3) > 0 { parse_json(&read_str(&inst.memory(), u(2), u(3))?)? } else { Json::Array(Vec::new()) };
                let links = match &links {
                    Json::Array(links) => links.iter().map(|link| link.as_str().and_then(vfs::parse_hex32)).collect::<Option<Vec<Hash>>>(),
                    _ => None,
                };
                let Some(mut links) = links else { return Ok(-2i32 as u32) };
                if links.iter().any(|link| !sh.vfs.log.heard.contains(link)) {
                    return Ok(-3i32 as u32);
                }
                if bytes.len() > MAX_NODE_BYTES {
                    return Ok(-2i32 as u32);
                }
                sh.charge_host(inst, bytes.len() as u64)?;
                links.sort_unstable();
                links.dedup();
                let hash = crate::cas::cas_node_hash(&bytes, &links);
                sh.vfs.log.heard.insert(hash);
                set_bytes(&mut inst.memory(), crate::cas::hex(&hash).as_bytes(), u64::from(u(4)))?;
                Ok(64)
            }
            ("chronolog_proc", "deflate_raw") | ("chronolog_proc", "inflate_raw") => {
                Err(Stop::Unsupported(alloc::format!("chronolog_proc.{field}")))
            }
            ("wasi_ext", "pipe") => {
                sh.charge_host(inst, 0)?;
                if s(1) & !CLOEXEC != 0 {
                    return Ok(ERRNO_INVAL);
                }
                if !valid(&inst.memory(), s(0), 8) {
                    return Ok(ERRNO_FAULT);
                }
                let r = self.table.free(self.table.first);
                let w = if r >= 0 { self.table.free(r + 1) } else { -1 };
                let net = self.table.net;
                if r < 0 || w < 0 || sh.nets[net].endpoints.len() + 2 > MAX_ENDPOINTS {
                    return Ok(ERRNO_MFILE);
                }
                let pipe = sh.schedule.pipe(self.table.pid as u32);
                let reader = sh.nets[net].create_pipe_end((pipe, PipeSide::Read));
                let writer = sh.nets[net].create_pipe_end((pipe, PipeSide::Write));
                sh.hold(&mut self.table, r, reader);
                sh.hold(&mut self.table, w, writer);
                self.made(r, s(1));
                self.made(w, s(1));
                let mem = &mut inst.memory();
                set_u32(mem, u64::from(u(0)), r as u32)?;
                set_u32(mem, u64::from(u(0)) + 4, w as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "dup2") => {
                sh.charge_host(inst, 0)?;
                let only_free = s(2) & ONLY_FREE != 0;
                if s(2) & !(CLOEXEC | ONLY_FREE) != 0 || !only_free && s(2) != 0 && s(0) == s(1) {
                    return Ok(ERRNO_INVAL);
                }
                let has = |fd: i32| self.table.files.contains_key(&fd) || self.table.handles.contains_key(&fd);
                // What `from` and `to` are is asked first, by `sh.dup2` otherwise
                if only_free && has(s(0)) && (0..MAX_FDS).contains(&s(1)) && self.table.free(s(1)) != s(1) {
                    return Ok(ERRNO_EXIST);
                }
                // No `flush` host hook in a run: the replaced description needs no write-back.
                let rc = sh.dup2(&mut self.table, s(0), s(1));
                if rc == ERRNO_SUCCESS {
                    self.made(s(1), s(2));
                }
                Ok(rc)
            }
            ("wasi_ext", "posix_spawn") => self.posix_spawn(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), Some(s(6))),
            ("wasi_ext", "proc_exec") => self.posix_spawn(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), None),
            ("wasi_ext", "waitpid") => {
                // One that only looks has the others go on first there, which nothing here can
                if s(2) & 1 != 0 && sh.schedule.contended() && inst.stays() {
                    return unsupported("wait of a program that cannot stop");
                }
                sh.charge_host(inst, 0)?;
                if s(2) & !(1 | NEWS_STOPPED as i32 | NEWS_CONTINUED as i32) != 0 {
                    return Ok(ERRNO_INVAL);
                }
                // Any child (-1) and any of a process group (0: the caller's; -group) answer with the status and then the PID
                let (me, any) = (self.table.pid as u32, s(0) <= 0);
                if !valid(&inst.memory(), s(1), if any { 8 } else { 4 }) {
                    return Ok(ERRNO_FAULT);
                }
                if (s(2) & 1) == 0 && sh.schedule.interrupted(me) {
                    return Ok(ERRNO_AGAIN);
                }
                let group = match s(0) {
                    0 => sh.schedule.place_of(me).map(|(_, group)| group),
                    pid if pid < -1 => Some(pid.unsigned_abs()),
                    _ => None,
                };
                let news = u(2) & (NEWS_STOPPED | NEWS_CONTINUED);
                let wait = (s(2) & 1) == 0 && !sh.signalled(self.table.pid);
                let Some(child) = (if any { sh.schedule.first_to_tell(me, group, news) } else { Some(s(0) as u32) }) else {
                    return Ok(ERRNO_CHILD);
                };
                match sh.schedule.reap_ext(me, child, wait, group, news).map_err(Stop::Fault)? {
                    None => Ok(ERRNO_CHILD),
                    Some(None) if wait => turn(Turn::Again),
                    Some(None) => Ok(ERRNO_AGAIN),
                    Some(Some(told)) => {
                        let status = match told {
                            ReapOutcome::Stopped(signal) => signal << 8 | 0x7f,
                            ReapOutcome::Continued => 0xffff,
                            ReapOutcome::End(end) => end.signal.map_or((end.exit_code & 255) << 8, |signal| signal & 0x7f),
                        };
                        set_u32(&mut inst.memory(), u64::from(u(1)), status as u32)?;
                        if any {
                            set_u32(&mut inst.memory(), u64::from(u(1)) + 4, child)?;
                        }
                        Ok(ERRNO_SUCCESS)
                    }
                }
            }
            ("wasi_ext", "fork") => {
                sh.charge_host(inst, 0)?;
                if !valid(&inst.memory(), s(1), 4) {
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
                        sh.thread_begins(self.table.pid, tid);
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
                if sh.schedule.interrupted(pid) || sh.signalled(self.table.pid) {
                    sh.schedule.awake(pid);
                    return Ok(0);
                }
                let due = (nanoseconds >= 0).then(|| timer.map_or_else(|| sh.after(nanoseconds as u128), |t| t.due));
                if due.is_some_and(|due| timer.is_some_and(|t| t.elapsed) || sh.over(due)) {
                    sh.schedule.awake(pid);
                    return Ok(2);
                }
                let word = sh.futex_word(self.table.pid, u(0));
                sh.schedule.wait_at(pid, word, due);
                turn(Turn::Again)
            }
            ("wasi_ext", "futex_wake") => {
                let word = sh.futex_word(self.table.pid, u(0));
                let woken = sh.schedule.wake_at(self.table.pid as u32, word, u(1));
                sh.charge_call(inst, 0, u64::from(woken))?;
                Ok(woken)
            }
            ("wasi_ext", "proc_kill") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                let (target, sig) = (s(0), s(1));
                if !(0..=64).contains(&sig) {
                    return Ok(ERRNO_INVAL);
                }
                let Some(targets) = sh.schedule.targets(self.table.pid as u32, target) else { return Ok(ERRNO_SRCH) };
                if sig == 0 {
                    return Ok(ERRNO_SUCCESS);
                }
                // To a process that takes it, one to stop also takes back one to go on
                if (19..=22).contains(&sig) {
                    return unsupported("a signal to stop");
                }
                // The one that runs comes last
                for at in targets {
                    if !sh.send_signal(at as i32, sig) {
                        continue;
                    }
                    if at as i32 == self.table.pid {
                        return Self::unless(sh, inst, Some(sig));
                    }
                    let parent = sh.schedule.parent_of(at);
                    if sh.schedule.kill_other(at, sig) {
                        if let Some(p) = parent {
                            sh.send_signal(p as i32, SIGCHLD);
                        }
                        sh.killed_pids.push(at);
                    }
                }
                if sh.killed_pids.is_empty() { Ok(ERRNO_SUCCESS) } else { turn(Turn::Killed) }
            }
            ("wasi_ext", "sig_catch") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                let ends = sh.dispose(self.table.pid, halves(u(0), u(1)), halves(u(2), u(3)));
                Self::unless(sh, inst, ends)
            }
            ("wasi_ext", "sig_mask") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if !(0..=2).contains(&s(0)) {
                    return Ok(ERRNO_INVAL);
                }
                if !valid(&inst.memory(), s(3), 8) {
                    return Ok(ERRNO_FAULT);
                }
                let (before, ends) = sh.mask(self.table.pid, s(0), halves(u(1), u(2)));
                set_u64(&mut inst.memory(), u64::from(u(3)), before)?;
                Self::unless(sh, inst, ends)
            }
            ("wasi_ext", "sig_state") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if !valid(&inst.memory(), s(0), 16) {
                    return Ok(ERRNO_FAULT);
                }
                let (waiting, ignored) = sh.signals.get(&self.table.pid).map_or((0, 0), Signals::state);
                set_u64(&mut inst.memory(), u64::from(u(0)), waiting)?;
                set_u64(&mut inst.memory(), u64::from(u(0)) + 8, ignored)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "proc_chdir") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                let fd = s(0);
                if u(2) != 0 || fd == AT_FDCWD {
                    // A job charges its lookup of the path besides the call, from a directory that it has
                    if sh.vfs.in_slices && (fd == AT_FDCWD || self.is_root(sh, fd) || self.entry(sh, fd).is_some_and(|dir| dir.kind == FdKind::Dir)) {
                        sh.charge_host(inst, u64::from(u(2)))?;
                    }
                    let found = self.resolve_there(sh, &inst.memory(), fd, u(1), u(2), true, true)?;
                    return sh.enters(&mut self.table, found);
                }
                if self.is_root(sh, fd) {
                    return sh.enters(&mut self.table, Ok(String::from("/")));
                }
                match self.entry(sh, fd) {
                    Some(dir) if dir.kind == FdKind::Dir => {
                        let (path, detached) = (dir.path.clone(), dir.detached);
                        sh.enter(&mut self.table, &path, detached);
                        Ok(ERRNO_SUCCESS)
                    }
                    None if !self.table.handles.contains_key(&fd) => Ok(ERRNO_BADF),
                    _ => Ok(ERRNO_NOTDIR),
                }
            }
            ("wasi_ext", "proc_getcwd") => {
                let path = self.cwd(sh).map(|path| path.as_bytes().to_vec());
                let fits = path.as_ref().filter(|path| path.len() as u64 <= u64::from(u(1)));
                sh.charge_host(inst, fits.map_or(0, |path| path.len() as u64))?;
                if !valid(&inst.memory(), s(0), i64::from(u(1))) || !valid(&inst.memory(), s(2), 4) {
                    return Ok(ERRNO_FAULT);
                }
                let Some(bytes) = &path else { return Ok(ERRNO_NOENT) };
                set_u32(&mut inst.memory(), u64::from(u(2)), bytes.len() as u32)?;
                let Some(path) = fits else { return Ok(ERRNO_RANGE) };
                set_bytes(&mut inst.memory(), path, u64::from(u(0)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "proc_umask") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if s(0) != -1 && s(0) & !0o777 != 0 {
                    return Ok(ERRNO_INVAL);
                }
                if !valid(&inst.memory(), s(1), 4) {
                    return Ok(ERRNO_FAULT);
                }
                set_u32(&mut inst.memory(), u64::from(u(1)), self.table.umask as u32)?;
                if s(0) != -1 {
                    self.table.umask = s(0);
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "fd_flags") => {
                sh.charge_host(inst, 0)?;
                let (fd, flags) = (s(0), s(1));
                if !self.table.files.contains_key(&fd) && !self.table.handles.contains_key(&fd) {
                    return Ok(ERRNO_BADF);
                }
                if !(-1..=1).contains(&flags) {
                    return Ok(ERRNO_INVAL);
                }
                if !valid(&inst.memory(), s(2), 4) {
                    return Ok(ERRNO_FAULT);
                }
                set_u32(&mut inst.memory(), u64::from(u(2)), u32::from(self.table.cloexec.contains(&fd)))?;
                match flags {
                    0 => self.table.cloexec.remove(&fd),
                    1 => self.table.cloexec.insert(fd),
                    _ => false,
                };
                Ok(ERRNO_SUCCESS)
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
                if !valid(&inst.memory(), s(0), 4) {
                    return Ok(ERRNO_FAULT);
                }
                if !sh.schedule.setsid(self.table.pid as u32) {
                    return Ok(ERRNO_PERM);
                }
                set_u32(&mut inst.memory(), u64::from(u(0)), self.table.pid as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "proc_group") => {
                sh.charge_host(inst, 0)?;
                if !valid(&inst.memory(), s(1), 8) {
                    return Ok(ERRNO_FAULT);
                }
                let pid = if u(0) == 0 { self.table.pid as u32 } else { u(0) };
                let Some((session, group)) = sh.schedule.place_of(pid) else { return Ok(ERRNO_SRCH) };
                set_u32(&mut inst.memory(), u64::from(u(1)), group)?;
                set_u32(&mut inst.memory(), u64::from(u(1)) + 4, session)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "setpgid") => {
                sh.charge_host(inst, 0)?;
                if s(1) < 0 {
                    return Ok(ERRNO_INVAL);
                }
                let pid = self.table.pid as u32;
                let target = if u(0) == 0 { pid } else { u(0) };
                Ok(match sh.schedule.setpgid(pid, target, if u(1) == 0 { target } else { u(1) }) {
                    Ok(()) => ERRNO_SUCCESS,
                    Err(true) => ERRNO_SRCH,
                    Err(false) => ERRNO_PERM,
                })
            }
            ("wasi_ext", "map_shared") => self.ext_map_shared(sh, inst, u(0), u(1), u(2), s(3), big(4)),
            ("wasi_ext", "map_move") => self.ext_map_move(sh, inst, u(0), u(1), u(2)),
            ("wasi_ext", "munmap") => self.ext_munmap(sh, inst, u(0), u(1)),
            ("wasi_ext", "mprotect") => self.ext_mprotect(sh, inst, u(0), u(1), u(2)),
            ("wasi_ext", "msync") => self.ext_msync(sh, inst, u(0), u(1), u(2)),
            ("wasi_ext", "sock_open") => self.ext_sock_open(sh, inst, s(0), s(1), s(2)),
            ("wasi_ext", "sock_pair") => self.ext_sock_pair(sh, inst, s(0), s(1)),
            ("wasi_ext", "sock_bind") => self.ext_sock_bind(sh, inst, s(0), s(1), s(2)),
            ("wasi_ext", "sock_connect") => self.ext_sock_connect(sh, inst, s(0), s(1), s(2)),
            ("wasi_ext", "sock_listen") => self.ext_sock_listen(sh, inst, s(0), s(1)),
            ("wasi_ext", "sock_accept") => self.ext_sock_accept(sh, inst, s(0), s(1), s(2)),
            ("wasi_ext", "sock_shutdown") => self.ext_sock_shutdown(sh, inst, s(0), s(1)),
            ("wasi_ext", "sock_name") => self.ext_sock_name(sh, inst, s(0), s(1), s(2), s(3), s(4)),
            ("wasi_ext", "sock_send") => self.ext_sock_send(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), 0, 0, s(6)),
            ("wasi_ext", "sock_recv") => self.ext_sock_recv(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), 0, 0, s(6), false),
            ("wasi_ext", "sock_send_fds") => self.ext_sock_send(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), s(6), s(7), s(8)),
            ("wasi_ext", "sock_recv_fds") => self.ext_sock_recv(sh, inst, s(0), s(1), s(2), s(3), s(4), s(5), s(6), s(7), s(8), true),
            ("wasi_ext", "fd_stat") => {
                if !valid(&inst.memory(), s(1), 68) {
                    return Ok(ERRNO_FAULT);
                }
                self.ext_fd_stat(sh, inst, s(0), u(1))
            }
            ("wasi_ext", "path_stat") => {
                if !valid(&inst.memory(), s(4), 68) || !valid(&inst.memory(), s(2), i64::from(u(3))) {
                    return Ok(ERRNO_FAULT);
                }
                if s(1) & !1 != 0 {
                    return Ok(ERRNO_INVAL);
                }
                if u(3) == 0 {
                    return Ok(ERRNO_NOENT);
                }
                self.ext_path_stat(sh, inst, s(0), s(1), u(2), u(3), u(4))
            }
            ("wasi_ext", "path_chmod") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if u(3) > 0o777 {
                    return Ok(ERRNO_INVAL);
                }
                let full = match self.resolve_there(sh, &inst.memory(), s(0), u(1), u(2), true, true)? {
                    Ok(full) => full,
                    Err(errno) => return Ok(errno),
                };
                sh.vfs.chmod(&full, i64::from(u(3)))
            }
            ("wasi_ext", "path_mkfifo") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if u(3) > 0o777 {
                    return Ok(ERRNO_INVAL);
                }
                let full = match self.resolve_rel(sh, &inst.memory(), s(0), u(1), u(2), false, false)? {
                    // Written as a directory's name, it cannot be made
                    Ok((full, true)) => return Ok(if sh.vfs.stat(&full)?.is_none() { ERRNO_NOENT } else { ERRNO_EXIST }),
                    Ok((full, false)) => full,
                    Err(errno) => return Ok(errno),
                };
                if sh.vfs.stat(&full)?.is_some() {
                    return Ok(ERRNO_EXIST);
                }
                if sh.vfs.shows_log(&full) {
                    return Ok(ERRNO_PERM);
                }
                sh.sync_vfs_clock();
                sh.vfs.write_file_shared(&full, Content::default(), false, Some(vfs::MODE_FIFO | i64::from(s(3) & !self.table.umask)))
            }
            ("wasi_ext", "fifo_opened") => {
                sh.charge_host(inst, 0)?;
                let Some(&id) = self.table.handles.get(&s(0)) else { return Ok(ERRNO_BADF) };
                self.met(sh, id, true)
            }
            ("wasi_ext", "fd_chmod") => {
                sh.charge_host(inst, 0)?;
                if !sh.posix_processes {
                    return Ok(ERRNO_NOSYS);
                }
                if u(1) > 0o777 {
                    return Ok(ERRNO_INVAL);
                }
                if let Some(fifo) = self.fifo_path(sh, s(0)) {
                    return sh.vfs.chmod(&fifo, i64::from(u(1)));
                }
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].detached {
                    return Ok(ERRNO_SUCCESS);
                }
                let path = sh.descs[i].path.clone();
                sh.vfs.chmod(&path, i64::from(u(1)))
            }
            ("wasi_ext", "proc_ids") | ("wasi_ext", "sig_next") => {
                sh.charge_host(inst, 0)?;
                let len = if field == "proc_ids" { 8 } else { 4 };
                if !valid(&inst.memory(), s(0), len) {
                    return Ok(ERRNO_FAULT);
                }
                let sig = if field == "sig_next" {
                    sh.next_signal(self.table.pid) as u32
                } else {
                    0
                };
                let mem = &mut inst.memory();
                if field == "proc_ids" {
                    set_u32(mem, u64::from(u(0)), self.table.pid as u32)?;
                    set_u32(mem, u64::from(u(0)) + 4, self.table.ppid as u32)?;
                } else {
                    set_u32(mem, u64::from(u(0)), sig)?;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "tty_get" | "tty_set" | "tty_group" | "tty_set_group" | "tty_info" | "tty_size_set" | "tty_control") => {
                // No terminal host hook in a run: every descriptor answers ENOTTY.
                sh.charge_host(inst, 0)?;
                let fd = s(0);
                Ok(if self.table.files.contains_key(&fd) || self.table.handles.contains_key(&fd) { ERRNO_NOTTY } else { ERRNO_BADF })
            }
            ("env", "dlopen" | "dlsym" | "dlclose" | "dlerror" | "dl_param_counts") => {
                unsupported("dynamic_linking (the reference image proves dynamically linked runs)")
            }
            _ if crate::calls::call_params(module, field).is_some() => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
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

    /// `positionErrno` of `wasi-devices.ts`: whether a descriptor can be read (or written) at a position, as on Linux. 0, or why not.
    fn position_errno(&self, sh: &Shared, fd: i32, writing: bool) -> u32 {
        const ERRNO_SPIPE: u32 = 70;
        if self.table.handles.contains_key(&fd) {
            return ERRNO_SPIPE;
        }
        let Some(&i) = self.table.files.get(&fd) else { return ERRNO_BADF };
        let d = &sh.descs[i];
        match d.kind {
            FdKind::Dir | FdKind::Preopen if writing => ERRNO_BADF,
            FdKind::Dir | FdKind::Preopen => vfs::ERRNO_ISDIR,
            FdKind::File | FdKind::Device if (if writing { !d.writable } else { d.write_only }) => ERRNO_BADF,
            FdKind::File | FdKind::Device => ERRNO_SUCCESS,
            _ => ERRNO_SPIPE,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_read(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, iovs: u32, iovs_len: u32, nread: u32, at: Option<i64>) -> HostResult {
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        let kind = sh.descs[i].kind;
        if !matches!(kind, FdKind::Stdin | FdKind::File | FdKind::Device | FdKind::Chronolog) {
            return Ok(if kind == FdKind::Dir { vfs::ERRNO_ISDIR } else { ERRNO_BADF });
        }
        if sh.descs[i].write_only {
            return Ok(ERRNO_BADF);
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
                let bytes = if draws { self.random(sh, crate::fit(total)) } else { Vec::new() };
                let (mem, mut at) = (&mut inst.memory(), 0);
                for part in parts {
                    let len = part.len();
                    if draws {
                        assert!(mem.put(part.start, &bytes[at..at + len]));
                        at += len;
                    } else {
                        assert!(mem.zero(part.start, len));
                    }
                }
                set_u32(mem, u64::from(nread), total as u32)?;
                return Ok(ERRNO_SUCCESS);
            }
            if kind == FdKind::File {
                let rc = sh.on_file_read(self.table.pid, i, inst)?;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
            }
            let d = &sh.descs[i];
            let most = (d.size() as i64).saturating_sub(d.offset).max(0) as u64;
            let (parts, total) = pieces(sh, inst, iovs, iovs_len, most)?;
            sh.charge_host(inst, total)?;
            let mem = &mut inst.memory();
            for part in parts {
                let d = &mut sh.descs[i];
                let (from, len) = (d.offset as u64, part.len());
                mem.change(part.start, len, |into| d.data.read(from, into)).expect("inside")?;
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
                let rc = sh.on_file_read(self.table.pid, i, inst)?;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
                let d = &sh.descs[i];
                let (old, start) = (d.size(), if d.append { d.size() } else { d.offset as u64 });
                let end = start + total;
                sh.holds_pages(start, total);
                let rc = Self::change_file(sh, inst, i, old.max(end), total, |mem, data| {
                    data.resize(crate::fit(old.max(end)), 0);
                    let mut at = crate::fit(start);
                    for part in parts {
                        data[at..at + part.len()].copy_from_slice(&mem.bytes(part.start, part.len()).expect("inside"));
                        at += part.len();
                    }
                })?;
                sh.descs[i].offset = end as i64;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
                let after = sh.descs[i].size();
                sh.on_file_changed(self.table.pid, i, inst, old, after, start, total)?;
            } else {
                sh.charge_host(inst, total)?;
                if sh.descs[i].path == "/dev/full" && total > 0 {
                    return Ok(ERRNO_NOSPC);
                }
                for part in parts {
                    if matches!(kind, FdKind::Stdout | FdKind::Stderr) {
                        sh.output(self.sink, kind == FdKind::Stdout, &inst.memory().bytes(part.start, part.len()).expect("inside"));
                    } else if kind == FdKind::Chronolog {
                        let chunk = inst.memory().bytes(part.start, part.len()).expect("inside").into_owned();
                        crate::device::write(sh, inst, i, &chunk)?;
                    }
                }
            }
            set_u32(&mut inst.memory(), u64::from(nwritten), total as u32)?;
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
        if sh.descs[i].detached {
            return Ok(ERRNO_NOENT);
        }
        let path = sh.descs[i].path.clone();
        let items = match sh.descs[i].package_dir.clone() {
            Some(items) => items,
            None => match sh.vfs.listed(&path)? {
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
            let mem = &mut inst.memory();
            let mut k = cookie as u64;
            while k < items.len() as u64 && off < cap {
                let it = &items[crate::fit(k)];
                let name = it.name.as_bytes();
                let mut header = [0u8; 24];
                header[0..8].copy_from_slice(&(k + 1).to_le_bytes());
                header[8..16].copy_from_slice(&(it.ino as u64).to_le_bytes());
                header[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
                header[20..24].copy_from_slice(&u32::from(filetype(it.kind, it.fifo)).to_le_bytes());
                if cap - off < 24 {
                    // A truncated final dirent, even inside its header.
                    set_bytes(mem, &header[..crate::fit(cap - off)], u64::from(buf) + off)?;
                    off = cap;
                    break;
                }
                set_bytes(mem, &header, u64::from(buf) + off)?;
                off += 24;
                let copy = (name.len() as u64).min(cap - off);
                set_bytes(mem, &name[..crate::fit(copy)], u64::from(buf) + off)?;
                off += copy;
                if copy < name.len() as u64 {
                    break;
                }
                k += 1;
            }
        }
        sh.charge_host(inst, off)?;
        set_u32(&mut inst.memory(), u64::from(used), off as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn path_open(&mut self, sh: &mut Shared, inst: &mut dyn Instance, dir_fd: i32, lookup: i32, path_ptr: u32, path_len: u32, oflags: i32, rights: u64, fdflags: i32, out_fd: u32) -> HostResult {
        sh.charge_host(inst, u64::from(path_len))?;
        let rc = self.opens(sh, &inst.memory(), dir_fd, lookup, path_ptr, path_len, oflags, rights, fdflags)?;
        if rc != ERRNO_SUCCESS {
            return Ok(rc);
        }
        let fd = self.next_fd - 1;
        self.made(fd, fdflags);
        set_u32(&mut inst.memory(), u64::from(out_fd), fd as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    /// Opens what a path leads to as the descriptor before `next_fd`: an errno.
    #[allow(clippy::too_many_arguments)]
    fn opens(&mut self, sh: &mut Shared, mem: &Mem, dir_fd: i32, lookup: i32, path_ptr: u32, path_len: u32, oflags: i32, rights: u64, fdflags: i32) -> HostResult {
        let exclusive = (oflags & 5) == 5;
        let follow = (lookup & 1) != 0 && !exclusive;
        // `O_CREAT` of a directory's name makes nothing
        let found = if oflags & 1 == 0 {
            self.resolve_there(sh, mem, dir_fd, path_ptr, path_len, follow, true)?
        } else {
            match self.resolve_rel(sh, mem, dir_fd, path_ptr, path_len, follow, false)? {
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
        if let Some(own) = sh.posix_processes.then(|| named_descriptor(&full)).flatten() {
            if sh.dup2(&mut self.table, own, fd) != ERRNO_SUCCESS {
                return Ok(ERRNO_NOENT);
            }
            self.next_fd = fd + 1;
            return Ok(ERRNO_SUCCESS);
        }
        let creat = oflags & 1 != 0;
        let want_dir = oflags & 2 != 0;
        let excl = oflags & 4 != 0;
        let trunc = oflags & 8 != 0;
        let append = fdflags & 1 != 0;
        let writes = rights == 0 || rights & RIGHT_FD_WRITE != 0;
        let reads = rights == 0 || rights & RIGHT_FD_READ != 0;
        if let Some(device) = sh.vfs.job_device(&full) {
            if creat && excl {
                return Ok(ERRNO_EXIST);
            }
            if device.kind != NodeKind::Dir {
                // What is behind it is not in the statement: a terminal, or an exchange with the outside
                return if want_dir { Ok(ERRNO_NOTDIR) } else { unsupported(&full) };
            }
            if creat || trunc {
                return Ok(vfs::ERRNO_ISDIR);
            }
            self.install(sh, fd, OpenFd::new(FdKind::Dir, &full, false, false, Vec::new()));
            return Ok(ERRNO_SUCCESS);
        }
        if sh.vfs.shows_log(&full) {
            let opened = match sh.vfs.open_log(&full, oflags, writes)? {
                Ok(opened) => opened,
                Err(errno) => return Ok(errno),
            };
            let kind = if opened.stat.kind == NodeKind::Dir { FdKind::Dir } else { FdKind::File };
            let desc = OpenFd { data: opened.content, base: true, file: sh.descs.len(), write_only: !reads, ..OpenFd::new(kind, &full, false, append, Vec::new()) };
            self.install(sh, fd, desc);
            return Ok(ERRNO_SUCCESS);
        }
        let mut st = sh.vfs.stat(&full)?;
        let is_new = st.is_none();
        if st.is_some() && creat && excl {
            return Ok(ERRNO_EXIST);
        }
        if st.is_none() {
            if !creat {
                return Ok(ERRNO_NOENT);
            }
            sh.sync_vfs_clock();
            // By the first umask it has the mode of any new file, by which a linked program can run (`madeWith`)
            let mode = (self.table.umask != FIRST_UMASK).then(|| i64::from(0o666 & !self.table.umask));
            let rc = sh.vfs.write_file_shared(&full, Content::default(), false, mode)?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
            st = sh.vfs.stat(&full)?;
        }
        let Some(st) = st else { return Ok(ERRNO_NOENT) };
        if sh.posix_processes && st.kind == NodeKind::Symlink {
            return Ok(vfs::ERRNO_LOOP);
        }
        if want_dir && st.kind != NodeKind::Dir {
            return Ok(ERRNO_NOTDIR);
        }
        if st.kind == NodeKind::Dir {
            if creat || trunc {
                return Ok(vfs::ERRNO_ISDIR);
            }
            // The engine that runs a job in slices saves no directory as writable
            self.install(sh, fd, OpenFd::new(FdKind::Dir, &full, !st.read_only && !sh.vfs.in_slices, false, Vec::new()));
            return Ok(ERRNO_SUCCESS);
        }
        if st.kind == NodeKind::Device {
            let target = match full.as_str() {
                "/dev/stdin" => Some(0),
                "/dev/stdout" => Some(1),
                "/dev/stderr" => Some(2),
                _ => None,
            };
            match target {
                None => {
                    let kind = if full == "/dev/chronolog" { FdKind::Chronolog } else { FdKind::Device };
                    self.install(sh, fd, OpenFd::new(kind, &full, true, false, Vec::new()));
                }
                Some(t) => {
                    let Some(&desc) = self.table.files.get(&t) else { return Ok(ERRNO_BADF) };
                    sh.descs[desc].refs += 1;
                    self.table.files.insert(fd, desc);
                    self.next_fd = fd + 1;
                }
            }
            return Ok(ERRNO_SUCCESS);
        }
        if trunc && st.read_only {
            return Ok(ERRNO_ROFS);
        }
        // A file without its owner's write bit is opened to read. One made here is written through this descriptor
        let sealed = !is_new && !st.read_only && st.mode & 0o200 == 0 && !sh.superuser;
        if sealed && (trunc || rights & RIGHT_FD_WRITE != 0) {
            return Ok(ERRNO_ACCES);
        }
        if sh.posix_processes && vfs::is_fifo(st.kind, st.mode) {
            let writes = !sealed && writes;
            let rc = self.open_fifo(sh, &full, fd, reads, writes, fdflags & 4 != 0);
            if rc == ERRNO_SUCCESS {
                self.next_fd = fd + 1;
            }
            return Ok(rc);
        }
        if !trunc && reads {
            sh.vfs.note_read(&full);
        }
        // Those who have the file open see what is written through this descriptor, and it sees what they write
        let shared = sh.descs.iter().position(|d| d.opens(&full));
        let (data, base) = match shared {
            _ if trunc => Default::default(),
            Some(i) => (sh.descs[i].data.clone(), sh.descs[i].base),
            None => match sh.vfs.open_stored(&full)? {
                Some(file) => (file, true),
                None => sh.vfs.read_overlay(&full),
            },
        };
        if trunc && !is_new {
            for d in sh.descs.iter_mut().filter(|d| d.opens(&full)) {
                d.data = data.clone();
                d.base = false;
            }
            sh.sync_vfs_clock();
            let rc = sh.vfs.write_file(&full, Vec::new())?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
        }
        let writable = !st.read_only && !sealed && writes;
        let file = shared.map_or(sh.descs.len(), |i| sh.descs[i].file);
        let dirty = (is_new || trunc) && matches!(overlay_slot(&full), Some((false, _)));
        let desc = OpenFd { data, base, dirty, file, write_only: !reads, ..OpenFd::new(FdKind::File, &full, writable, append, Vec::new()) };
        self.install(sh, fd, desc);
        Ok(ERRNO_SUCCESS)
    }

    fn ext_fdstat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        let Some(ep) = sh.endpoint(&self.table, fd) else { return Ok(ERRNO_BADF) };
        let (kind, sock_type) = (ep.kind, ep.sock_type);
        if !valid(&inst.memory(), ptr, 24) {
            return Ok(ERRNO_FAULT);
        }
        let p = u64::from(ptr as u32);
        let mem = &mut inst.memory();
        assert!(mem.zero(crate::fit(p), 24));
        let ft = if kind != EndpointKind::Socket {
            sockets::FILETYPE_UNKNOWN
        } else if sock_type == sockets::DGRAM {
            sockets::FILETYPE_SOCKET_DGRAM
        } else {
            sockets::FILETYPE_SOCKET_STREAM
        };
        set_u8(mem, p, ft)?;
        set_u16(mem, p + 2, if self.table.nonblock.contains(&fd) { 4 } else { 0 })?;
        let mut rights: u64 = 1 << 27;
        if kind != EndpointKind::Write {
            rights |= 2;
        }
        if kind != EndpointKind::Read {
            rights |= 64;
        }
        set_u64(mem, p + 8, rights)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_filestat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        self.ext_filestat_inner(sh, inst, fd, ptr, false)
    }

    fn ext_filestat_inner(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, extended: bool) -> HostResult {
        let Some(&id) = self.table.handles.get(&fd) else { return Ok(ERRNO_BADF) };
        let Some(ep) = sh.nets[self.table.net].endpoints.get(&id) else { return Ok(ERRNO_BADF) };
        let (kind, sock_type, pipe) = (ep.kind, ep.sock_type, if ep.kind == EndpointKind::Write { ep.writes } else { ep.reads });
        let used = pipe.map_or(0, |p| sh.schedule.length(p) as u64);
        if let Some(path) = self.fifo_path(sh, fd) {
            if let Some(st) = sh.vfs.shown(&path)? {
                if extended {
                    Self::write_posix_mode(&mut inst.memory(), u64::from(ptr as u32), &st)?;
                }
                write_filestat(&mut inst.memory(), u64::from(ptr as u32), &st)?;
                return Ok(ERRNO_SUCCESS);
            }
        }
        if !valid(&inst.memory(), ptr, if extended { 68 } else { 64 }) {
            return Ok(ERRNO_FAULT);
        }
        let p = u64::from(ptr as u32);
        let mem = &mut inst.memory();
        assert!(mem.zero(crate::fit(p), 64));
        set_u64(mem, p + 8, u64::from(id))?;
        let ft = if kind != EndpointKind::Socket {
            sockets::FILETYPE_UNKNOWN
        } else if sock_type == sockets::DGRAM {
            sockets::FILETYPE_SOCKET_DGRAM
        } else {
            sockets::FILETYPE_SOCKET_STREAM
        };
        set_u8(mem, p + 16, ft)?;
        set_u64(mem, p + 24, 1)?;
        set_u64(mem, p + 32, used)?;
        if extended {
            set_u32(mem, p + 64, 0o666)?;
        }
        Ok(ERRNO_SUCCESS)
    }

    fn write_posix_mode(mem: &mut Mem, out: u64, st: &Stat) -> Result<(), Stop> {
        let mask = if st.read_only { 0o555 } else { 0o777 };
        set_u32(mem, out + 64, (st.mode as u32) & mask)
    }

    fn ext_fd_stat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, out_ptr: u32) -> HostResult {
        sh.charge_host(inst, 0)?;
        if self.table.handles.contains_key(&fd) {
            return self.ext_filestat_inner(sh, inst, fd, out_ptr as i32, true);
        }
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        let path = sh.descs[i].path.clone();
        let p = u64::from(out_ptr);
        if sh.descs[i].kind == FdKind::File {
            let there = if sh.descs[i].detached { None } else { sh.vfs.shown(&path)? };
            let st = there.unwrap_or(Stat {
                kind: NodeKind::File,
                ino: 10,
                size: sh.descs[i].size() as i64,
                mode: 0o644,
                updated_at_ms: sh.time_ms,
                mtime_ns: None,
                target: None,
                read_only: !sh.descs[i].writable,
                dev: 1,
                committed: false,
            });
            let size = sh.descs[i].size();
            let mem = &mut inst.memory();
            Self::write_posix_mode(mem, p, &st)?;
            write_filestat(mem, p, &st)?;
            set_u64(mem, p + 32, size)?;
            return Ok(ERRNO_SUCCESS);
        }
        let Some(st) = Self::stat_open(sh, i)? else { return Ok(vfs::ERRNO_NOENT) };
        let mem = &mut inst.memory();
        Self::write_posix_mode(mem, p, &st)?;
        write_filestat(mem, p, &st)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn ext_path_stat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, dir_fd: i32, flags: i32, path_ptr: u32, path_len: u32, out_ptr: u32) -> HostResult {
        sh.charge_host(inst, u64::from(path_len))?;
        let full = match self.resolve_there(sh, &inst.memory(), dir_fd, path_ptr, path_len, (flags & 1) != 0, true)? {
            Ok(full) => full,
            Err(errno) => return Ok(errno),
        };
        if let Some(own) = sh.posix_processes.then(|| named_descriptor(&full)).flatten() {
            if self.table.handles.contains_key(&own) || self.table.files.contains_key(&own) {
                return self.ext_fd_stat(sh, inst, own, out_ptr);
            }
            return Ok(ERRNO_NOENT);
        }
        let Some(st) = sh.vfs.shown(&full)? else { return Ok(ERRNO_NOENT) };
        let mem = &mut inst.memory();
        Self::write_posix_mode(mem, u64::from(out_ptr), &st)?;
        write_filestat(mem, u64::from(out_ptr), &st)?;
        Ok(ERRNO_SUCCESS)
    }

    fn connected_dgram(&self, sh: &Shared, ep: &Endpoint) -> Option<u32> {
        let net = &sh.nets[self.table.net];
        if ep.domain == sockets::INET {
            if let Some(peer_addr) = &ep.peer_address {
                return net.at(sockets::INET, sockets::DGRAM, peer_addr);
            }
        }
        ep.peer.filter(|id| net.endpoints.contains_key(id))
    }

    fn ext_events(&self, sh: &Shared, fd: i32) -> u32 {
        const POLLIN: u32 = 1;
        const POLLOUT: u32 = 4;
        const POLLERR: u32 = 8;
        const POLLHUP: u32 = 16;
        const POLLNVAL: u32 = 32;
        if fd < 0 {
            return 0;
        }
        let Some(ep) = sh.endpoint(&self.table, fd) else {
            return if self.table.files.contains_key(&fd) { POLLIN | POLLOUT } else { POLLNVAL };
        };
        let mut mask = 0u32;
        if let Some(rp) = ep.reads {
            let (len, _, _, writers) = sh.schedule.state(rp);
            if len > 0 { mask |= POLLIN; }
            if !writers { mask |= POLLHUP; }
        }
        if ep.kind == EndpointKind::Socket && ep.sock_type == sockets::DGRAM {
            let peer_ready = match self.connected_dgram(sh, ep) {
                None => true,
                Some(pid) => sh.nets[self.table.net].endpoints[&pid].reads.is_some_and(|rp| sh.schedule.state(rp).1 >= PROCESS_PIPE_ATOMIC),
            };
            if peer_ready { mask |= POLLOUT; }
            return mask;
        }
        if let Some(wp) = ep.writes {
            let (_, room, readers, _) = sh.schedule.state(wp);
            if !readers {
                mask |= if ep.kind == EndpointKind::Socket { POLLOUT } else { POLLERR };
            } else if room >= PROCESS_PIPE_ATOMIC {
                mask |= POLLOUT;
            }
        }
        if ep.kind == EndpointKind::Socket && ep.backlog.is_none() {
            if ep.peer_address.is_none() {
                mask |= POLLOUT | POLLHUP;
            } else {
                if ep.reads.is_none() { mask |= POLLIN; }
                if ep.writes.is_none() { mask |= POLLOUT; }
            }
        }
        if ep.broken { mask |= POLLIN | POLLOUT | POLLERR; }
        mask
    }

    /// Whether nothing more comes, and whether that is a hang-up: that nothing more goes out, either. What has no halves is only the second.
    fn ends(sh: &Shared, ep: &sockets::Endpoint, mask: u32) -> (bool, bool) {
        const POLLERR: u32 = 8;
        const POLLHUP: u32 = 16;
        let stream = ep.kind == EndpointKind::Socket && ep.sock_type == sockets::STREAM;
        if matches!(ep.kind, EndpointKind::Read | EndpointKind::Write) {
            return (false, mask & (POLLHUP | POLLERR) != 0);
        }
        if ep.kind == EndpointKind::Socket && ep.peer_address.is_none() {
            return (false, stream && ep.backlog.is_none());
        }
        let ended = mask & POLLHUP != 0 || ep.reads.is_none() && stream;
        let closed = match ep.writes {
            None => true,
            Some(_) if ep.domain == sockets::INET => ep.lost,
            Some(wp) => !sh.schedule.state(wp).2,
        };
        (ended, ended && closed)
    }

    /// `WasiExt.poll`, once that much time more has passed: the events, or that none is there yet.
    fn poll(&mut self, sh: &mut Shared, inst: &mut dyn Instance, [subscriptions, out, count, events_out]: [i32; 4], elapse: u128) -> Result<Polled, Stop> {
        const POLLIN: u32 = 1;
        const POLLOUT: u32 = 4;
        const POLLERR: u32 = 8;
        const POLLHUP: u32 = 16;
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
        let mem = &mut inst.memory();
        if !valid(mem, subscriptions, i64::from(count) * 48) || !valid(mem, out, i64::from(count) * 32) || !valid(mem, events_out, 4) {
            return Ok(Polled::Answers(ERRNO_FAULT));
        }
        sh.charge_call(inst, count as u64 * 48, count as u64)?;
        let pid = self.table.pid as u32;
        if sh.schedule.interrupted(pid) {
            sh.schedule.awake(pid);
            return Ok(Polled::Answers(ERRNO_AGAIN));
        }
        let (mut events, mut expired, mut ends, mut left) = (Vec::new(), Vec::new(), Vec::new(), None);
        for k in 0..count as usize {
            let at = subscriptions as u32 as usize + k * 48;
            let asks: [u8; 48] = (*inst.memory().bytes(at, 48).expect("inside")).try_into().expect("48 bytes");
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
                    let write = asks[8] == 2;
                    if let Some(ep) = sh.endpoint(&self.table, fd).cloned() {
                        if ep.turned(write) {
                            ends.extend(ep.ends());
                        } else if !write {
                            if let Some(rp) = ep.reads {
                                ends.push((rp, PipeSide::Read));
                            }
                        } else {
                            let to = if ep.kind == EndpointKind::Socket && ep.sock_type == sockets::DGRAM {
                                ep.peer.and_then(|id| sh.nets[self.table.net].endpoints.get(&id).and_then(|p| p.reads))
                            } else {
                                ep.writes
                            };
                            if let Some(wp) = to {
                                ends.push((wp, PipeSide::Write));
                            }
                        }
                        let mask = self.ext_events(sh, fd);
                        if ep.turned(write) {
                            if mask & (POLLERR | POLLHUP) != 0 {
                                events.push(event(ERRNO_PIPE, 0, true));
                            }
                        } else if mask & (if write { POLLOUT | POLLERR } else { POLLIN | POLLHUP }) != 0 {
                            let pipe_id = if write { ep.writes } else { ep.reads }.unwrap_or(0);
                            let (len, room, _, _) = sh.schedule.state(pipe_id);
                            let nbytes = if write { room as u64 } else { len as u64 };
                            let (_, closed) = Self::ends(sh, &ep, mask);
                            let error = if ep.broken {
                                ERRNO_CONNRESET
                            } else if mask & POLLERR != 0 {
                                ERRNO_PIPE
                            } else if closed && ep.peer_address.is_none() && ep.kind == EndpointKind::Socket {
                                ERRNO_NOTCONN
                            } else {
                                0
                            };
                            events.push(event(error, nbytes, closed || mask & POLLERR != 0));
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
            let timer = sh.schedule.timer(pid);
            if left.is_some() && timer.is_some_and(|t| t.elapsed) {
                return Ok(Polled::Waits(left));
            }
            if sh.signalled(self.table.pid) {
                sh.schedule.awake(pid);
                return Ok(Polled::Answers(ERRNO_AGAIN));
            }
            let due = left.map(|left| timer.map_or_else(|| sh.after(left), |t| t.due));
            let over = match due {
                Some(due) => sh.over(due),
                None => ends.is_empty(),
            };
            if over {
                return Ok(Polled::Waits(left));
            }
            sh.schedule.wait_for(pid, ends, due);
            return turn(Turn::Again);
        }
        sh.schedule.awake(pid);
        let mem = &mut inst.memory();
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

    /// `WasiExt.transfer` for a pipe end or socket.
    #[allow(clippy::too_many_arguments)]
    fn ext_transfer(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, count: i32, out: i32, write: bool) -> HostResult {
        sh.charge_call(inst, 0, if count > 1024 { 0 } else { count.max(0) as u64 })?;
        let Some(&id) = self.table.handles.get(&fd) else { return Ok(ERRNO_BADF) };
        let (kind, sock_type) = {
            let ep = &sh.nets[self.table.net].endpoints[&id];
            (ep.kind, ep.sock_type)
        };
        if if write { kind == EndpointKind::Read } else { kind == EndpointKind::Write } {
            return Ok(ERRNO_BADF);
        }
        if !(0..=1024).contains(&count) {
            return Ok(ERRNO_INVAL);
        }
        let mem = &mut inst.memory();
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
        if kind == EndpointKind::Socket && sock_type == sockets::DGRAM {
            if write {
                // A longer one than a pipe holds is refused, however long it is
                let bytes = gather(&inst.memory(), &vectors, 0, total.min(PROCESS_PIPE_CAPACITY as u64 + 1));
                return self.send_dgram(sh, inst, id, fd, &bytes, out, None, 0, &[]);
            }
            return self.recv_dgram(sh, inst, id, fd, &vectors, out, 0, None, None);
        }
        self.stream_transfer(sh, inst, id, fd, &vectors, total, out, write, 0, &[], None)
    }

    /// The path of the FIFO that `fd` is of, while it is there.
    fn fifo_path(&self, sh: &Shared, fd: i32) -> Option<String> {
        sh.endpoint(&self.table, fd)?.fifo.clone().filter(|path| !path.is_empty())
    }

    /// `WasiExt.met`: 0 once somebody has had the FIFO's other side open; until then the call waits.
    fn met(&mut self, sh: &mut Shared, id: u32, wait: bool) -> HostResult {
        let pid = self.table.pid as u32;
        let Some(alone) = sh.nets[self.table.net].endpoints[&id].alone else { return Ok(ERRNO_SUCCESS) };
        if !wait || sh.schedule.interrupted(pid) || sh.signalled(self.table.pid) {
            return Ok(ERRNO_AGAIN);
        }
        sh.schedule.wait_for(pid, alloc::vec![(alone, PipeSide::Read)], None);
        turn(Turn::Again)
    }

    /// `WasiExt.openFifo`: opens the FIFO at `path` as `fd`, without waiting for its other side.
    fn open_fifo(&mut self, sh: &mut Shared, path: &str, fd: i32, reads: bool, writes: bool, nonblock: bool) -> u32 {
        let (pid, net) = (self.table.pid as u32, self.table.net);
        let kind = match (reads, writes) {
            (_, false) => EndpointKind::Read,
            (true, true) => EndpointKind::Both,
            (false, true) => EndpointKind::Write,
        };
        let there = sh.nets[net].fifo(path);
        let others = there.iter().copied().filter(|id| {
            let other = sh.nets[net].endpoints[id].kind;
            other == EndpointKind::Both || other != kind
        }).collect::<Vec<u32>>();
        if kind == EndpointKind::Write && nonblock && others.is_empty() {
            return ERRNO_NXIO;
        }
        if sh.nets[net].endpoints.len() >= MAX_ENDPOINTS {
            return ERRNO_MFILE;
        }
        let known = there.first().and_then(|id| {
            let ep = &sh.nets[net].endpoints[id];
            ep.reads.or(ep.writes)
        });
        let pipe = known.unwrap_or_else(|| sh.schedule.pipe(pid));
        let id = sh.nets[net].create_fifo_end(kind, path, pipe);
        sh.hold(&mut self.table, fd, id);
        if nonblock {
            self.table.nonblock.insert(fd);
        }
        if known.is_some() {
            for end in sh.nets[net].endpoints[&id].ends() {
                sh.schedule.open(pid, end);
            }
        }
        if kind != EndpointKind::Both && others.is_empty() {
            let alone = sh.schedule.pipe(pid);
            let ep = sh.nets[net].endpoints.get_mut(&id).expect("endpoint");
            ep.alone = Some(alone);
            for end in ep.alone_ends() {
                sh.schedule.keep(end);
            }
            for side in [PipeSide::Read, PipeSide::Write] {
                sh.schedule.close(pid, (alone, side));
            }
        }
        // A new pipe has both its ends with who made it
        if known.is_none() && kind != EndpointKind::Both {
            sh.schedule.close(pid, (pipe, if kind == EndpointKind::Read { PipeSide::Write } else { PipeSide::Read }));
        }
        for other in others {
            let ep = sh.nets[net].endpoints.get_mut(&other).expect("endpoint");
            let ends = ep.alone_ends();
            ep.alone = None;
            for end in ends {
                sh.schedule.leave(end);
            }
        }
        ERRNO_SUCCESS
    }

    /// `fds` go with what is written. The process gets what came with what is read as far as `room` takes it.
    #[allow(clippy::too_many_arguments)]
    fn stream_transfer(&mut self, sh: &mut Shared, inst: &mut dyn Instance, ep_id: u32, fd: i32, vectors: &[(u64, u64)], total: u64, out: i32, write: bool, flags: i32, fds: &[Passed], room: Option<&mut Room>) -> HostResult {
        let net = self.table.net;
        let (kind, domain, peer, peer_set, listening, lost, pipe) = {
            let ep = &sh.nets[net].endpoints[&ep_id];
            (ep.kind, ep.domain, ep.peer, ep.peer_address.is_some(), ep.backlog.is_some(), ep.lost, if write { ep.writes } else { ep.reads })
        };
        if sh.nets[net].endpoints[&ep_id].alone.is_some() {
            let nonblock = self.table.nonblock.contains(&fd);
            if write {
                // One that was opened without waiting for the other side waits here to write
                let rc = self.met(sh, ep_id, !nonblock)?;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
            } else if nonblock {
                set_u32(&mut inst.memory(), u64::from(out as u32), 0)?;
                return Ok(ERRNO_SUCCESS);
            }
        }
        if kind == EndpointKind::Socket && (!peer_set || listening) {
            return Ok(ERRNO_NOTCONN);
        }
        // `WasiExt.hears`: a Unix socket's writes don't tell, what came before is read first, and a write that had put something in answers with that
        if sh.nets[net].endpoints[&ep_id].broken {
            let pid = self.table.pid as u32;
            let hears = if write {
                domain == sockets::INET && self.sent.get(&sh.schedule.thread().unwrap_or(pid)).is_none_or(|&size| size == 0)
            } else {
                pipe.is_none_or(|p| sh.schedule.state(p).0 == 0)
            };
            if hears {
                sh.nets[net].endpoints.get_mut(&ep_id).expect("ep").broken = false;
                sh.schedule.interrupted(pid);
                return Ok(ERRNO_CONNRESET);
            }
        }
        if write && domain == sockets::INET && !lost {
            if let Some(p) = pipe {
                if !sh.schedule.state(p).2 {
                    sh.nets[net].endpoints.get_mut(&ep_id).expect("ep").lost = true;
                    set_u32(&mut inst.memory(), u64::from(out as u32), total as u32)?;
                    return Ok(ERRNO_SUCCESS);
                }
            }
        }
        let Some(pipe) = pipe else {
            if write {
                return Ok(ERRNO_PIPE);
            }
            set_u32(&mut inst.memory(), u64::from(out as u32), 0)?;
            return Ok(ERRNO_SUCCESS);
        };
        let wait = (flags & sockets::DONT_WAIT) == 0 && !self.table.nonblock.contains(&fd);
        let keep = (flags & sockets::RECV_PEEK) != 0;
        let total = if write { total } else { sh.nets[net].up_to(ep_id, total) };
        let peer = peer.filter(|id| sh.nets[net].endpoints.contains_key(id));
        let rc = self.pipe_transfer(sh, inst, pipe, vectors, total, out, write, wait, keep, peer.map(|id| (id, fds)))?;
        if rc == ERRNO_SUCCESS && !write && !sh.nets[net].endpoints[&ep_id].passed.is_empty() {
            let size = get_u32(&inst.memory(), u64::from(out as u32))? as usize;
            self.arrive(sh, inst, ep_id, size, keep, room)?;
        }
        Ok(rc)
    }

    /// `WasiExt.arrive`: `size` bytes were read from `ep_id`, or looked at (`keep`): the process has what came with them
    /// that there is `room` for.
    fn arrive(&mut self, sh: &mut Shared, inst: &mut dyn Instance, ep_id: u32, size: usize, keep: bool, room: Option<&mut Room>) -> Result<(), Stop> {
        let net = self.table.net;
        let fds = sh.nets[net].arrive(ep_id, size, keep);
        if let Some(room) = room {
            self.take(sh, inst, &fds, room)?;
        }
        if !keep {
            for fd in fds {
                sh.let_go(net, fd, true);
            }
        }
        Ok(())
    }

    /// `WasiExt.take`: gives the process descriptors for `fds`, as many as there is room for.
    fn take(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fds: &[Passed], room: &mut Room) -> Result<(), Stop> {
        if fds.is_empty() {
            return Ok(());
        }
        sh.charge_call(inst, 0, fds.len() as u64)?;
        for &fd in fds.iter().take(room.cap as usize) {
            let slot = self.table.free(self.table.first);
            if slot < 0 {
                break;
            }
            match fd {
                Passed::Handle(id) => {
                    let ends = {
                        let ep = sh.nets[self.table.net].endpoints.get_mut(&id).expect("endpoint");
                        ep.refs += 1;
                        ep.ends()
                    };
                    sh.hold(&mut self.table, slot, id);
                    for end in ends {
                        sh.schedule.open(self.table.pid as u32, end);
                    }
                }
                Passed::File(desc) => {
                    sh.descs[desc].refs += 1;
                    self.table.files.insert(slot, desc);
                }
            }
            self.made(slot, room.flags);
            set_u32(&mut inst.memory(), u64::from(room.ptr as u32) + u64::from(room.received) * 4, slot as u32)?;
            room.received += 1;
        }
        room.lost = (room.received as usize) < fds.len();
        Ok(())
    }

    /// `passes`: what goes with the first bytes that are put in, and to whom.
    #[allow(clippy::too_many_arguments)]
    fn pipe_transfer(&mut self, sh: &mut Shared, inst: &mut dyn Instance, pipe: u32, vectors: &[(u64, u64)], total: u64, out: i32, write: bool, wait: bool, keep: bool, passes: Option<(u32, &[Passed])>) -> HostResult {
        let pid = self.table.pid as u32;
        let thread = sh.schedule.thread().unwrap_or(pid);
        if wait && sh.schedule.interrupted(pid) {
            let size = if write { self.sent.get(&thread).copied().unwrap_or(0) } else { 0 };
            if size == 0 {
                return Ok(ERRNO_AGAIN);
            }
            self.sent.remove(&thread);
            sh.charge_host(inst, size + vectors.len() as u64 * 8)?;
            set_u32(&mut inst.memory(), u64::from(out as u32), size as u32)?;
            return Ok(ERRNO_SUCCESS);
        }
        let waits = wait && !sh.signalled(self.table.pid);
        let mut size = 0u64;
        if write {
            size = self.sent.remove(&thread).unwrap_or(0);
            loop {
                let room = match sh.schedule.may_write(pid, pipe, total - size, waits) {
                    Ok(room) => room as u64,
                    Err(Blocked::BrokenPipe) if size == 0 => return Ok(ERRNO_PIPE),
                    Err(Blocked::BrokenPipe) => break,
                    Err(Blocked::Waits) if !waits => {
                        if size == 0 {
                            self.sent.remove(&thread);
                            return Ok(ERRNO_AGAIN);
                        }
                        break;
                    }
                    Err(Blocked::Waits) => {
                        self.sent.insert(thread, size);
                        return turn(Turn::Again);
                    }
                };
                if let (0, 1.., Some((to, fds))) = (size, room, passes) {
                    sh.pass(self.table.net, to, fds, crate::fit(room));
                }
                sh.schedule.put(pipe, &gather(&inst.memory(), vectors, size, room));
                size += room;
                if !wait || size == total {
                    break;
                }
            }
        } else {
            let Some(bytes) = sh.schedule.read_ext(pid, pipe, total, waits, keep) else {
                return if waits { turn(Turn::Again) } else { Ok(ERRNO_AGAIN) };
            };
            let mem = &mut inst.memory();
            for &(base, len) in vectors {
                let part = len.min(bytes.len() as u64 - size);
                assert!(mem.put(crate::fit(base), &bytes[crate::fit(size)..crate::fit(size + part)]));
                size += part;
            }
        }
        sh.charge_host(inst, size + vectors.len() as u64 * 8)?;
        set_u32(&mut inst.memory(), u64::from(out as u32), size as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_dgram(&mut self, sh: &mut Shared, inst: &mut dyn Instance, ep_id: u32, fd: i32, bytes: &[u8], out: i32, to: Option<&str>, flags: i32, fds: &[Passed]) -> HostResult {
        let net_idx = self.table.net;
        let (domain, ep_peer_addr_some, ep_addr_none) = {
            let ep = &sh.nets[net_idx].endpoints[&ep_id];
            (ep.domain, ep.peer_address.is_some(), ep.address.is_none())
        };
        let target_id = match to {
            None => self.connected_dgram(sh, &sh.nets[net_idx].endpoints[&ep_id]),
            Some(addr) => sh.nets[net_idx].at(domain, sockets::DGRAM, addr),
        };
        let Some(target_id) = target_id else {
            return Ok(if to.is_some() || ep_peer_addr_some { ERRNO_CONNREFUSED } else { ERRNO_DESTADDRREQ });
        };
        if ep_addr_none && domain == sockets::INET && !sh.nets[net_idx].bind(ep_id, "0.0.0.0:0") {
            return Ok(ERRNO_ADDRINUSE);
        }
        let from_str = {
            let ep = &sh.nets[net_idx].endpoints[&ep_id];
            let name = ep.address.as_deref().unwrap_or("");
            if domain == sockets::INET { sockets::reached(name) } else { String::from(name) }
        };
        let target_connected_other = {
            let target = &sh.nets[net_idx].endpoints[&target_id];
            target.peer_address.is_some() && self.connected_dgram(sh, target) != Some(ep_id)
        };
        if target_connected_other {
            return Ok(if domain == sockets::INET { ERRNO_CONNREFUSED } else { ERRNO_PERM });
        }
        let target_reads = sh.nets[net_idx].endpoints[&target_id].reads.expect("dgram reads");
        let from_bytes = from_str.as_bytes();
        let frame_len = 8 + from_bytes.len() + bytes.len();
        if frame_len > PROCESS_PIPE_CAPACITY {
            return Ok(ERRNO_MSGSIZE);
        }
        let pid = self.table.pid as u32;
        if PROCESS_PIPE_CAPACITY - sh.schedule.state(target_reads).0 < frame_len {
            if (flags & sockets::DONT_WAIT) != 0 || self.table.nonblock.contains(&fd) || sh.schedule.interrupted(pid) || sh.signalled(self.table.pid) {
                return Ok(ERRNO_AGAIN);
            }
            sh.schedule.wait_for_room(pid, target_reads, frame_len);
            return turn(Turn::Again);
        }
        sh.charge_host(inst, frame_len as u64)?;
        let mut frame = Vec::with_capacity(frame_len);
        frame.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(from_bytes.len() as u32).to_le_bytes());
        frame.extend_from_slice(from_bytes);
        frame.extend_from_slice(bytes);
        sh.pass(net_idx, target_id, fds, frame.len());
        sh.schedule.put(target_reads, &frame);
        set_u32(&mut inst.memory(), u64::from(out as u32), bytes.len() as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn recv_dgram(&mut self, sh: &mut Shared, inst: &mut dyn Instance, ep_id: u32, fd: i32, vectors: &[(u64, u64)], out: i32, flags: i32, addr_out: Option<(i32, i32)>, room: Option<&mut Room>) -> HostResult {
        let wait = (flags & sockets::DONT_WAIT) == 0 && !self.table.nonblock.contains(&fd);
        let Some(reads) = sh.nets[self.table.net].endpoints[&ep_id].reads else {
            set_u32(&mut inst.memory(), u64::from(out as u32), 0)?;
            if addr_out.is_some() {
                set_u32(&mut inst.memory(), u64::from(out as u32) + 4, 0)?;
                set_u32(&mut inst.memory(), u64::from(out as u32) + 8, 0)?;
            }
            return Ok(ERRNO_SUCCESS);
        };
        let pid = self.table.pid as u32;
        if wait && sh.schedule.interrupted(pid) {
            return Ok(ERRNO_AGAIN);
        }
        let waits = wait && !sh.signalled(self.table.pid);
        let Some(head) = sh.schedule.read_ext(pid, reads, 8, waits, true) else {
            return if waits { turn(Turn::Again) } else { Ok(ERRNO_AGAIN) };
        };
        let length = u32::from_le_bytes(head[0..4].try_into().expect("4")) as usize;
        let addr_len = u32::from_le_bytes(head[4..8].try_into().expect("4")) as usize;
        let keep = (flags & sockets::RECV_PEEK) != 0;
        let frame = sh.schedule.read_ext(pid, reads, (8 + addr_len + length) as u64, false, keep).expect("frame");
        sh.charge_host(inst, frame.len() as u64)?;
        let mem = &mut inst.memory();
        let mut size = 0usize;
        for &(base, len) in vectors {
            let take = crate::fit(len.min(length.saturating_sub(size) as u64));
            let src_start = 8 + addr_len + size;
            assert!(mem.put(crate::fit(base), &frame[src_start..src_start + take]));
            size += take;
        }
        set_u32(mem, u64::from(out as u32), size as u32)?;
        self.arrive(sh, inst, ep_id, frame.len(), keep, room)?;
        let mem = &mut inst.memory();
        if let Some((addr_ptr, cap)) = addr_out {
            let from = &frame[8..8 + addr_len];
            let copy = from.len().min(cap.max(0) as usize);
            if copy > 0 {
                set_bytes(mem, &from[..copy], u64::from(addr_ptr as u32))?;
            }
            set_u32(mem, u64::from(out as u32) + 4, from.len() as u32)?;
            set_u32(mem, u64::from(out as u32) + 8, length as u32)?;
        }
        Ok(ERRNO_SUCCESS)
    }

    fn socket_ep(&self, sh: &Shared, fd: i32) -> Result<u32, u32> {
        if let Some(&id) = self.table.handles.get(&fd) {
            if sh.nets[self.table.net].endpoints.get(&id).is_some_and(|e| e.kind == EndpointKind::Socket) {
                return Ok(id);
            }
            return Err(ERRNO_NOTSOCK);
        }
        Err(if self.table.files.contains_key(&fd) { ERRNO_NOTSOCK } else { ERRNO_BADF })
    }

    fn read_sock_addr(&self, mem: &Mem, domain: i32, ptr: i32, len: i32) -> Result<String, u32> {
        if len <= 0 || len as usize > sockets::MAX_ADDRESS {
            return Err(ERRNO_INVAL);
        }
        if !valid(mem, ptr, i64::from(len)) {
            return Err(ERRNO_FAULT);
        }
        let Some(address) = ext_text(mem, ptr, len) else { return Err(ERRNO_INVAL) };
        if domain == sockets::UNIX {
            return Ok(address);
        }
        if sockets::valid_inet_address(&address) {
            Ok(address)
        } else {
            Err(ERRNO_ACCES)
        }
    }

    fn two_free(&self, sh: &Shared) -> Option<(i32, i32)> {
        let a = self.table.free(self.table.first);
        let b = if a >= 0 { self.table.free(a + 1) } else { -1 };
        if a < 0 || b < 0 || sh.nets[self.table.net].endpoints.len() + 2 > MAX_ENDPOINTS {
            None
        } else {
            Some((a, b))
        }
    }

    fn ext_sock_open(&mut self, sh: &mut Shared, inst: &mut dyn Instance, domain: i32, kind: i32, out: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let sock_type = kind & !CLOEXEC;
        if domain != sockets::UNIX && domain != sockets::INET {
            return Ok(ERRNO_AFNOSUPPORT);
        }
        if sock_type != sockets::STREAM && sock_type != sockets::DGRAM {
            return Ok(ERRNO_INVAL);
        }
        if !valid(&inst.memory(), out, 4) {
            return Ok(ERRNO_FAULT);
        }
        let fd = self.table.free(self.table.first);
        let net = self.table.net;
        if fd < 0 || sh.nets[net].endpoints.len() >= MAX_ENDPOINTS {
            return Ok(ERRNO_MFILE);
        }
        let reads = (sock_type == sockets::DGRAM).then(|| sh.schedule.pipe(self.table.pid as u32));
        let id = sh.nets[net].create_socket(domain, sock_type, reads, None);
        sh.hold(&mut self.table, fd, id);
        self.made(fd, kind);
        set_u32(&mut inst.memory(), u64::from(out as u32), fd as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_pair(&mut self, sh: &mut Shared, inst: &mut dyn Instance, kind: i32, out: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let sock_type = kind & !CLOEXEC;
        if sock_type != sockets::STREAM && sock_type != sockets::DGRAM {
            return Ok(ERRNO_INVAL);
        }
        if !valid(&inst.memory(), out, 8) {
            return Ok(ERRNO_FAULT);
        }
        let Some((fa, fb)) = self.two_free(sh) else { return Ok(ERRNO_MFILE) };
        let pid = self.table.pid as u32;
        let there = sh.schedule.pipe(pid);
        let back = sh.schedule.pipe(pid);
        let net = &mut sh.nets[self.table.net];
        let a_id = net.create_socket(sockets::UNIX, sock_type, Some(back), (sock_type == sockets::STREAM).then_some(there));
        let b_id = net.create_socket(sockets::UNIX, sock_type, Some(there), (sock_type == sockets::STREAM).then_some(back));
        {
            let a = net.endpoints.get_mut(&a_id).expect("a");
            a.address = Some(String::new());
            a.peer_address = Some(String::new());
            a.peer = Some(b_id);
        }
        {
            let b = net.endpoints.get_mut(&b_id).expect("b");
            b.address = Some(String::new());
            b.peer_address = Some(String::new());
            b.peer = Some(a_id);
        }
        sh.hold(&mut self.table, fa, a_id);
        sh.hold(&mut self.table, fb, b_id);
        let mem = &mut inst.memory();
        set_u32(mem, u64::from(out as u32), fa as u32)?;
        set_u32(mem, u64::from(out as u32) + 4, fb as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_bind(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, len: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        let (domain, bound, peer_set) = {
            let ep = &sh.nets[self.table.net].endpoints[&ep_id];
            (ep.domain, ep.bound, ep.peer_address.is_some())
        };
        let address = match self.read_sock_addr(&inst.memory(), domain, ptr, len) {
            Ok(a) => a,
            Err(e) => return Ok(e),
        };
        if bound || peer_set {
            return Ok(ERRNO_INVAL);
        }
        Ok(if sh.nets[self.table.net].bind(ep_id, &address) { ERRNO_SUCCESS } else { ERRNO_ADDRINUSE })
    }

    fn ext_sock_connect(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, len: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        let net_idx = self.table.net;
        let (domain, sock_type, peer_set, listening) = {
            let ep = &sh.nets[net_idx].endpoints[&ep_id];
            (ep.domain, ep.sock_type, ep.peer_address.is_some(), ep.backlog.is_some())
        };
        let address = match self.read_sock_addr(&inst.memory(), domain, ptr, len) {
            Ok(a) => a,
            Err(e) => return Ok(e),
        };
        if sock_type == sockets::STREAM && (peer_set || listening) {
            return Ok(if listening { ERRNO_INVAL } else { ERRNO_ISCONN });
        }
        let to_id = sh.nets[net_idx].at(domain, sock_type, &address);
        match to_id {
            None if sock_type == sockets::STREAM || domain == sockets::UNIX => return Ok(ERRNO_CONNREFUSED),
            Some(tid) if sock_type == sockets::STREAM && sh.nets[net_idx].endpoints[&tid].backlog.is_none() => return Ok(ERRNO_CONNREFUSED),
            _ => {}
        }
        if sock_type == sockets::STREAM {
            let to = &sh.nets[net_idx].endpoints[&to_id.unwrap()];
            if to.pending.len() >= to.backlog.unwrap() {
                return Ok(ERRNO_AGAIN);
            }
        }
        if sh.nets[net_idx].endpoints[&ep_id].address.is_none() && domain == sockets::INET && !sh.nets[net_idx].bind(ep_id, "0.0.0.0:0") {
            return Ok(ERRNO_ADDRINUSE);
        }
        let (own_addr, peer_addr) = {
            let ep = sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep");
            if domain == sockets::INET {
                if let Some(a) = ep.address.take() {
                    ep.address = Some(sockets::reached(&a));
                }
            }
            let pa = if domain == sockets::INET { sockets::reached(&address) } else { address };
            ep.peer_address = Some(pa.clone());
            (ep.address.clone().unwrap_or_default(), pa)
        };
        if sock_type == sockets::DGRAM {
            if domain == sockets::UNIX {
                sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep").peer = to_id;
            }
            return Ok(ERRNO_SUCCESS);
        }
        if sh.nets[net_idx].endpoints.len() >= MAX_ENDPOINTS {
            sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep").peer_address = None;
            return Ok(ERRNO_MFILE);
        }
        let pid = self.table.pid as u32;
        let there = sh.schedule.pipe(pid);
        let back = sh.schedule.pipe(pid);
        let other_id = sh.nets[net_idx].create_socket(domain, sockets::STREAM, Some(there), Some(back));
        // An accepted socket takes `SO_LINGER` over from the one that listens
        let breaks = to_id.is_some_and(|id| sh.nets[net_idx].endpoints[&id].breaks);
        let other_ends = {
            let other = sh.nets[net_idx].endpoints.get_mut(&other_id).expect("other");
            other.breaks = breaks;
            other.address = Some(peer_addr);
            other.peer_address = Some(own_addr);
            other.peer = Some(ep_id);
            other.ends()
        };
        for end in other_ends {
            sh.schedule.keep(end);
            sh.schedule.close(pid, end);
        }
        {
            let ep = sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep");
            ep.reads = Some(back);
            ep.writes = Some(there);
            ep.peer = Some(other_id);
        }
        // Another descriptor for this socket, here or in another process, is one of the connection too
        sh.shares(&self.table, ep_id, &[(back, PipeSide::Read), (there, PipeSide::Write)]);
        let tid = to_id.unwrap();
        let to_reads = {
            let to = sh.nets[net_idx].endpoints.get_mut(&tid).expect("to");
            to.pending.push(other_id);
            to.reads.expect("listen reads")
        };
        sh.schedule.put(to_reads, &[0u8]);
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_listen(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, backlog: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        let net_idx = self.table.net;
        let (domain, sock_type, peer_set, bound, has_backlog) = {
            let ep = &sh.nets[net_idx].endpoints[&ep_id];
            (ep.domain, ep.sock_type, ep.peer_address.is_some(), ep.bound, ep.backlog.is_some())
        };
        if sock_type != sockets::STREAM {
            return Ok(ERRNO_OPNOTSUPP);
        }
        if peer_set {
            return Ok(ERRNO_INVAL);
        }
        if !bound && (domain == sockets::UNIX || !sh.nets[net_idx].bind(ep_id, "0.0.0.0:0")) {
            return Ok(if domain == sockets::UNIX { ERRNO_INVAL } else { ERRNO_ADDRINUSE });
        }
        if !has_backlog {
            let pipe = sh.schedule.pipe(self.table.pid as u32);
            let ends = {
                let ep = sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep");
                ep.reads = Some(pipe);
                ep.backlog = Some(1);
                ep.ends()
            };
            sh.shares(&self.table, ep_id, &ends);
        }
        let clamped = (backlog.max(1) as usize).min(sockets::MAX_BACKLOG);
        sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep").backlog = Some(clamped);
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_accept(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, out: i32, flags: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        let net_idx = self.table.net;
        let (sock_type, listening, reads) = {
            let ep = &sh.nets[net_idx].endpoints[&ep_id];
            (ep.sock_type, ep.backlog.is_some(), ep.reads)
        };
        if sock_type != sockets::STREAM {
            return Ok(ERRNO_OPNOTSUPP);
        }
        if !listening || flags & !CLOEXEC != 0 {
            return Ok(ERRNO_INVAL);
        }
        if !valid(&inst.memory(), out, 4) {
            return Ok(ERRNO_FAULT);
        }
        let accepted = self.table.free(self.table.first);
        if accepted < 0 {
            return Ok(ERRNO_MFILE);
        }
        let pid = self.table.pid as u32;
        let wait = !self.table.nonblock.contains(&fd);
        if wait && sh.schedule.interrupted(pid) {
            return Ok(ERRNO_AGAIN);
        }
        let waits = wait && !sh.signalled(self.table.pid);
        if sh.schedule.read_ext(pid, reads.expect("listen reads"), 1, waits, false).is_none() {
            return if waits { turn(Turn::Again) } else { Ok(ERRNO_AGAIN) };
        }
        let other_id = sh.nets[net_idx].endpoints.get_mut(&ep_id).expect("ep").pending.remove(0);
        let other_ends = sh.nets[net_idx].endpoints[&other_id].ends();
        sh.hold(&mut self.table, accepted, other_id);
        self.made(accepted, flags);
        for end in other_ends {
            sh.schedule.open(pid, end);
            sh.schedule.leave(end);
        }
        set_u32(&mut inst.memory(), u64::from(out as u32), accepted as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_shutdown(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, how: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        let ep = sh.nets[self.table.net].endpoints.get_mut(&ep_id).expect("ep");
        match how {
            0 | 4 => {
                ep.breaks = how == 4;
                return Ok(ERRNO_SUCCESS);
            }
            8 => return Ok(if core::mem::take(&mut ep.broken) { ERRNO_CONNRESET } else { ERRNO_SUCCESS }),
            1..=3 => {}
            _ => return Ok(ERRNO_INVAL),
        }
        if ep.peer_address.is_none() {
            return Ok(ERRNO_NOTCONN);
        }
        if ep.sock_type == sockets::DGRAM {
            return Ok(ERRNO_SUCCESS);
        }
        let reads = if (how & sockets::SHUT_READ) != 0 { ep.reads.take() } else { None };
        let writes = if (how & sockets::SHUT_WRITE) != 0 { ep.writes.take() } else { None };
        if let Some(p) = reads {
            sh.schedule.shut((p, PipeSide::Read));
        }
        if let Some(p) = writes {
            sh.schedule.shut((p, PipeSide::Write));
        }
        Ok(ERRNO_SUCCESS)
    }

    fn ext_sock_name(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, peer: i32, ptr: i32, cap: i32, out: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        if !valid(&inst.memory(), ptr, i64::from(cap)) || !valid(&inst.memory(), out, 8) {
            return Ok(ERRNO_FAULT);
        }
        let ep = &sh.nets[self.table.net].endpoints[&ep_id];
        if peer != 0 && ep.peer_address.is_none() {
            return Ok(ERRNO_NOTCONN);
        }
        let name = if peer != 0 { ep.peer_address.as_deref() } else { ep.address.as_deref() }.unwrap_or("");
        let domain = ep.domain as u32;
        let bytes = name.as_bytes();
        let copy = bytes.len().min(cap.max(0) as usize);
        let mem = &mut inst.memory();
        if copy > 0 {
            set_bytes(mem, &bytes[..copy], u64::from(ptr as u32))?;
        }
        set_u32(mem, u64::from(out as u32), bytes.len() as u32)?;
        set_u32(mem, u64::from(out as u32) + 4, domain)?;
        Ok(ERRNO_SUCCESS)
    }

    /// `sock_send`, and with descriptors `sock_send_fds`.
    #[allow(clippy::too_many_arguments)]
    fn ext_sock_send(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, len: i32, flags: i32, addr_ptr: i32, addr_len: i32, fds_ptr: i32, fds_count: i32, out: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        if (flags & !sockets::DONT_WAIT) != 0 || fds_count < 0 || fds_count as usize > sockets::MAX_SCM_RIGHTS {
            return Ok(ERRNO_INVAL);
        }
        if !valid(&inst.memory(), ptr, i64::from(len)) || !valid(&inst.memory(), fds_ptr, i64::from(fds_count) * 4) || !valid(&inst.memory(), out, 4) {
            return Ok(ERRNO_FAULT);
        }
        let (domain, sock_type) = {
            let ep = &sh.nets[self.table.net].endpoints[&ep_id];
            (ep.domain, ep.sock_type)
        };
        if fds_count > 0 && domain != sockets::UNIX {
            return Ok(ERRNO_OPNOTSUPP);
        }
        let mut fds = Vec::with_capacity(fds_count as usize);
        for k in 0..fds_count as u64 {
            let sent = get_i32(&inst.memory(), u64::from(fds_ptr as u32) + k * 4)?;
            fds.push(match (self.table.handles.get(&sent), self.table.files.get(&sent)) {
                (Some(&id), _) => Passed::Handle(id),
                (None, Some(&desc)) => Passed::File(desc),
                (None, None) => return Ok(ERRNO_BADF),
            });
        }
        if !fds.is_empty() {
            if sh.nets[self.table.net].under_way + fds.len() > sockets::MAX_PASSED {
                return Ok(ERRNO_MFILE);
            }
            sh.charge_call(inst, 0, fds.len() as u64)?;
        }
        if sock_type == sockets::STREAM {
            if addr_len != 0 {
                return Ok(ERRNO_ISCONN);
            }
            let vectors = [(u64::from(ptr as u32), len as u64)];
            return self.stream_transfer(sh, inst, ep_id, fd, &vectors, len as u64, out, true, flags, &fds, None);
        }
        let to = if addr_len == 0 {
            None
        } else {
            match self.read_sock_addr(&inst.memory(), domain, addr_ptr, addr_len) {
                Ok(a) => Some(a),
                Err(e) => return Ok(e),
            }
        };
        let bytes = inst.memory().bytes(ptr as u32 as usize, len as usize).expect("inside").into_owned();
        self.send_dgram(sh, inst, ep_id, fd, &bytes, out, to.as_deref(), flags, &fds)
    }

    /// `sock_recv`, and where it says how many descriptors came (`counts`) `sock_recv_fds`.
    #[allow(clippy::too_many_arguments)]
    fn ext_sock_recv(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, len: i32, flags: i32, addr_ptr: i32, cap: i32, fds_ptr: i32, fds_cap: i32, out: i32, counts: bool) -> HostResult {
        sh.charge_host(inst, 0)?;
        let ep_id = match self.socket_ep(sh, fd) {
            Ok(id) => id,
            Err(e) => return Ok(e),
        };
        if (flags & !(sockets::RECV_PEEK | sockets::DONT_WAIT | if counts { CLOEXEC } else { 0 })) != 0 || fds_cap < 0 || fds_cap as usize > sockets::MAX_SCM_RIGHTS {
            return Ok(ERRNO_INVAL);
        }
        if !valid(&inst.memory(), ptr, i64::from(len)) || !valid(&inst.memory(), addr_ptr, i64::from(cap))
            || !valid(&inst.memory(), fds_ptr, i64::from(fds_cap) * 4) || !valid(&inst.memory(), out, if counts { 16 } else { 12 }) {
            return Ok(ERRNO_FAULT);
        }
        let sock_type = sh.nets[self.table.net].endpoints[&ep_id].sock_type;
        let vectors = [(u64::from(ptr as u32), len as u64)];
        let mut room = Room { ptr: fds_ptr, cap: fds_cap, flags, received: 0, lost: false };
        if sock_type == sockets::DGRAM {
            let rc = self.recv_dgram(sh, inst, ep_id, fd, &vectors, out, flags, Some((addr_ptr, cap)), Some(&mut room))?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
        } else {
            let rc = self.stream_transfer(sh, inst, ep_id, fd, &vectors, len as u64, out, false, flags, &[], Some(&mut room))?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
            let got = get_u32(&inst.memory(), u64::from(out as u32))?;
            let mem = &mut inst.memory();
            set_u32(mem, u64::from(out as u32) + 4, 0)?;
            set_u32(mem, u64::from(out as u32) + 8, got)?;
        }
        if counts {
            set_u32(&mut inst.memory(), u64::from(out as u32) + 12, room.received | u32::from(room.lost) << 31)?;
        }
        Ok(ERRNO_SUCCESS)
    }

    fn ext_map_shared(&mut self, sh: &mut Shared, inst: &mut dyn Instance, addr: u32, len: u32, prot: u32, fd: i32, offset: i64) -> HostResult {
        sh.charge_host(inst, 0)?;
        let file_desc = if fd == -1 {
            None
        } else {
            let Some(&desc) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
            if sh.descs[desc].kind != FdKind::File {
                return Ok(ERRNO_BADF);
            }
            Some(desc)
        };
        if offset < 0 || offset > crate::json::MAX_SAFE_INTEGER - (1i64 << 32) {
            return Ok(ERRNO_INVAL);
        }
        let off = offset as u64;
        let size = match ProcessMaps::validate_map_args(addr, len, prot, off, inst.memory().len()) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
        let pid = self.table.pid;
        let (target, writable) = match file_desc {
            Some(desc) => (SharedTarget::File { desc, file_id: sh.descs[desc].file }, sh.descs[desc].writable),
            None => {
                if let Some(pm) = sh.all_maps.get(&pid) {
                    if let Err(e) = pm.check_insert(addr, size, false) {
                        return Ok(e);
                    }
                }
                let idx = sh.anon_buffers.len();
                sh.anon_buffers.push(shared_maps::anon_buffer(size as usize));
                (SharedTarget::Anon(idx), true)
            }
        };
        let refused = file_desc.is_some_and(|desc| sh.descs[desc].write_only) || (prot & ProcessMaps::prot_write()) != 0 && !writable;
        if let Some(pm) = sh.all_maps.get(&pid) {
            if let Err(e) = pm.check_insert(addr, size, refused) {
                return Ok(e);
            }
            if let Some(existing_addr) = pm.find_existing(target, off, size, prot) {
                set_u32(&mut inst.memory(), u64::from(addr), existing_addr)?;
                return Ok(ProcessMaps::err_exist());
            }
        } else if refused {
            return Ok(ERRNO_ACCES);
        }
        let rc = sh.give_shared(pid, inst, Some(target))?;
        if rc != ERRNO_SUCCESS {
            return Ok(rc);
        }
        let region = ProcessMaps::region_for(sh.all_maps.values(), target);
        sh.all_maps.entry(pid).or_default().maps.insert(addr, SharedMap {
            addr,
            len: size,
            prot: prot & ProcessMaps::prot_rw(),
            offset: off,
            target,
            writable,
            region,
            behind: Some((off, off + u64::from(size))),
        });
        sh.take_shared(pid, inst)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_map_move(&mut self, sh: &mut Shared, inst: &mut dyn Instance, addr: u32, to: u32, len: u32) -> HostResult {
        sh.charge_host(inst, 0)?;
        let size = shared_maps::whole_blocks(u64::from(len));
        let pid = self.table.pid;
        let Some(map) = sh.all_maps.get(&pid).and_then(|pm| pm.maps.get(&addr)).cloned() else {
            return Ok(ERRNO_INVAL);
        };
        if u64::from(to) % shared_maps::MAP_BLOCK != 0 || len == 0 {
            return Ok(ERRNO_INVAL);
        }
        if u64::from(to) + size > inst.memory().len() as u64 {
            return Ok(ERRNO_FAULT);
        }
        if sh.all_maps[&pid].within(u64::from(to), u64::from(to) + size).iter().any(|&a| a != addr) {
            return Ok(ERRNO_INVAL);
        }
        let rc = sh.give_shared(pid, inst, Some(map.target))?;
        if rc != ERRNO_SUCCESS {
            return Ok(rc);
        }
        let pm = sh.all_maps.get_mut(&pid).expect("maps");
        pm.maps.remove(&addr);
        pm.maps.insert(to, SharedMap {
            addr: to,
            len: size as u32,
            behind: Some((map.offset, map.offset + size)),
            ..map
        });
        sh.take_shared(pid, inst)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_munmap(&mut self, sh: &mut Shared, inst: &mut dyn Instance, addr: u32, len: u32) -> HostResult {
        sh.charge_host(inst, 0)?;
        if u64::from(addr) % shared_maps::MAP_BLOCK != 0 || len == 0 {
            return Ok(ERRNO_INVAL);
        }
        let end = u64::from(addr) + shared_maps::whole_blocks(u64::from(len));
        let pid = self.table.pid;
        let targets: Vec<SharedTarget> = sh.all_maps.get(&pid).map_or_else(Vec::new, |pm| {
            pm.within(u64::from(addr), end).into_iter().map(|a| pm.maps[&a].target).collect()
        });
        let mut rc = ERRNO_SUCCESS;
        if !targets.is_empty() {
            let mut seen: Vec<SharedTarget> = Vec::new();
            for t in targets {
                if !seen.iter().any(|s| s.same_content(t)) {
                    seen.push(t);
                    let r = sh.give_shared(pid, inst, Some(t))?;
                    if r != ERRNO_SUCCESS {
                        rc = r;
                    }
                }
            }
        }
        if let Some(pm) = sh.all_maps.get_mut(&pid) {
            for a in pm.cut(u64::from(addr), end) {
                pm.maps.remove(&a);
            }
        }
        Ok(rc)
    }

    fn ext_mprotect(&mut self, sh: &mut Shared, inst: &mut dyn Instance, addr: u32, len: u32, prot: u32) -> HostResult {
        sh.charge_host(inst, 0)?;
        if u64::from(addr) % shared_maps::MAP_BLOCK != 0 || (prot & !7) != 0 {
            return Ok(ERRNO_INVAL);
        }
        let end = u64::from(addr) + shared_maps::whole_blocks(u64::from(len));
        let pid = self.table.pid;
        let targets: Vec<SharedTarget> = {
            let Some(pm) = sh.all_maps.get(&pid) else { return Ok(ERRNO_SUCCESS) };
            let within = pm.within(u64::from(addr), end);
            if (prot & ProcessMaps::prot_write()) != 0 && within.iter().any(|a| !pm.maps[a].writable) {
                return Ok(ERRNO_ACCES);
            }
            within.into_iter().map(|a| pm.maps[&a].target).collect()
        };
        let mut seen: Vec<SharedTarget> = Vec::new();
        for t in targets {
            if !seen.iter().any(|s| s.same_content(t)) {
                seen.push(t);
                let rc = sh.give_shared(pid, inst, Some(t))?;
                if rc != ERRNO_SUCCESS {
                    return Ok(rc);
                }
            }
        }
        if let Some(pm) = sh.all_maps.get_mut(&pid) {
            for a in pm.cut(u64::from(addr), end) {
                if let Some(m) = pm.maps.get_mut(&a) {
                    m.prot = prot & ProcessMaps::prot_rw();
                }
            }
        }
        Ok(ERRNO_SUCCESS)
    }

    fn ext_msync(&mut self, sh: &mut Shared, inst: &mut dyn Instance, addr: u32, len: u32, flags: u32) -> HostResult {
        sh.charge_host(inst, 0)?;
        if (flags & !7) != 0 || (flags & 5) == 5 || u64::from(addr) % shared_maps::MAP_BLOCK != 0 {
            return Ok(ERRNO_INVAL);
        }
        let end = u64::from(addr) + shared_maps::whole_blocks(u64::from(len));
        let pid = self.table.pid;
        let (mapped, targets) = match sh.all_maps.get(&pid) {
            None => (0u64, Vec::new()),
            Some(pm) => {
                let within = pm.within(u64::from(addr), end);
                let mut sum = 0u64;
                let mut ts = Vec::new();
                for a in within {
                    let m = &pm.maps[&a];
                    sum += end.min(u64::from(m.addr) + u64::from(m.len)) - u64::from(addr).max(u64::from(m.addr));
                    ts.push(m.target);
                }
                (sum, ts)
            }
        };
        if mapped < end - u64::from(addr) {
            return Ok(ERRNO_NOMEM);
        }
        let mut rc = ERRNO_SUCCESS;
        let mut seen: Vec<SharedTarget> = Vec::new();
        for t in targets {
            if !seen.iter().any(|s| s.same_content(t)) {
                seen.push(t);
                let r = sh.give_shared(pid, inst, Some(t))?;
                if r != ERRNO_SUCCESS {
                    rc = r;
                }
            }
        }
        Ok(rc)
    }

    #[allow(clippy::too_many_arguments)]
    fn posix_spawn(&mut self, sh: &mut Shared, inst: &mut dyn Instance, path_ptr: i32, path_len: i32, argv: i32, len: i32, actions: i32, count: i32, out: Option<i32>) -> HostResult {
        sh.charge_host(inst, 0)?;
        let (max_arg_bytes, max_args, max_env_bytes, max_children) = if sh.posix_processes {
            (2 * 1024 * 1024, 65536usize, 2 * 1024 * 1024, 4096usize)
        } else {
            (65536, 1024usize, 65536, 128usize)
        };
        if !(1..=4096).contains(&path_len) || !(0..=max_arg_bytes).contains(&len) || !(0..=4096).contains(&count) {
            return Ok(ERRNO_INVAL);
        }
        {
            let mem = &mut inst.memory();
            if !valid(mem, path_ptr, i64::from(path_len)) || !valid(mem, argv, i64::from(len)) || !valid(mem, actions, i64::from(count) * 12) || out.is_some_and(|out| !valid(mem, out, 4)) {
                return Ok(ERRNO_FAULT);
            }
        }
        if out.is_some() && sh.schedule.children_of(self.table.pid as u32) >= max_children {
            return Ok(ERRNO_AGAIN);
        }
        sh.charge_host(inst, (path_len + len + count * 12) as u64)?;
        let Some(path) = ext_text(&inst.memory(), path_ptr, path_len) else { return Ok(ERRNO_INVAL) };
        if path.contains('\0') {
            return Ok(ERRNO_NOENT);
        }
        let Some(arg_text) = ext_text(&inst.memory(), argv, len) else { return Ok(ERRNO_INVAL) };
        let mut args: Vec<String> = if len > 0 { arg_text.split('\0').map(String::from).collect() } else { alloc::vec![path.clone()] };
        if args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        if args.len() > max_args {
            return Ok(ERRNO_INVAL);
        }
        // It has its PID, and the job counts its pipe ends, once it is started (`reference.rs`)
        let mut child = match out {
            Some(_) => sh.inherit(&self.table, 0),
            None => sh.replacement(&self.table),
        };
        let mut env: Option<Vec<(String, String)>> = None;
        let mut max_fuel: Option<u64> = None;
        let mut group: Option<i32> = None;
        let mut started = None;
        let result = (|| -> HostResult {
            for k in 0..count as u64 {
                let at = u64::from(actions as u32) + k * 12;
                let (op, from, to) = {
                    let mem = &mut inst.memory();
                    (get_i32(mem, at)?, get_i32(mem, at + 4)?, get_i32(mem, at + 8)?)
                };
                let signals = halves(from as u32, to as u32);
                let rc = if op == 1 {
                    let rc = sh.dup2(&mut child, from, to);
                    child.cloexec.remove(&to);
                    rc
                } else if op == 2 && to == 0 {
                    sh.close(&mut child, from)
                } else if op == 3 {
                    launch_environment(sh, inst, from, to, max_env_bytes, &mut env)?
                } else if op == 4 {
                    starts_at(sh, inst, from, to, &mut child)?
                } else if op == 5 {
                    let fuel = u64::from(to as u32) << 32 | u64::from(from as u32);
                    max_fuel = Some(fuel);
                    if (1..=crate::json::MAX_SAFE_INTEGER as u64).contains(&fuel) { 0 } else { ERRNO_INVAL }
                } else if op == 6 && to == 0 && from >= -1 && out.is_some() {
                    group = Some(from);
                    if sh.schedule.may_start_in(self.table.pid as u32, from) { 0 } else { ERRNO_PERM }
                } else if op == 7 && sh.posix_processes {
                    child.begins.blocked = signals;
                    0
                } else if op == 8 && sh.posix_processes {
                    child.begins.ignored &= !signals;
                    0
                } else {
                    ERRNO_INVAL
                };
                if rc != 0 {
                    return Ok(rc);
                }
            }
            for fd in core::mem::take(&mut child.cloexec) {
                sh.close(&mut child, fd);
            }
            // A libc looks for its files there, and asks what it may do with them
            if !child.files.contains_key(&ROOT_FD) && !child.handles.contains_key(&ROOT_FD) {
                child.files.insert(ROOT_FD, sh.descs.len());
                sh.descs.push(OpenFd::root());
            }
            let mut files = Startable { sh: &mut *sh, inst: &mut *inst, cwd: child.cwd };
            let (exe, args) = match program_of(&path, args.clone(), &mut files) {
                Ok(found) => found,
                Err(Not::Found(errno)) => return Ok(errno),
                Err(Not::Stop(stop)) => return Err(stop),
            };
            let launch = Launch { args, env: merge_env(&sh.executables[exe].env, env.as_deref().unwrap_or(&self.env)) };
            started = Some((exe, launch));
            Ok(ERRNO_SUCCESS)
        })();
        match started {
            Some((exe, launch)) => turn(match out {
                Some(out) => Turn::Start { exe, launch, table: child, max_fuel, group, pid_out: out as u32 },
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
        if !sh.posix_processes {
            // In a job in slices: no step could be stopped in it
            parse_object(&read_str(&inst.memory(), req_ptr, req_len)?)?;
            sh.charge_host(inst, u64::from(req_len))?;
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:spawn_unavailable\"}".to_vec(), out_ptr, out_cap);
        }
        let depth = inst.call_depth()?;
        if self.depth >= MAX_SPAWN_DEPTH || depth + HOST_FRAME_UNITS > MAX_STACKED_UNITS || sh.stack_full() {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:spawn_limit\"}".to_vec(), out_ptr, out_cap);
        }
        let text = read_str(&inst.memory(), req_ptr, req_len)?;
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
            None => match req.get("program").and_then(Json::as_str).and_then(|named| vfs::parse_cas_ref(named).or_else(|| vfs::parse_hex32(named))) {
                Some(hash) if sh.vfs.log.heard.contains(&hash) => {
                    let named = crate::cas::cas_ref(&hash);
                    // The statement says of the programs of packages what they are, and of no others
                    if !sh.packages.iter().any(|(_, package)| *package == named) {
                        return unsupported("program_by_reference: chronolog_proc.spawn of a program that is no package of the run");
                    }
                    Some(named)
                }
                _ => None,
            },
        };
        let Some(target) = target else {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:unknown_package\"}".to_vec(), out_ptr, out_cap);
        };
        // Its start is paid whether it can start or not
        sh.sync_from(inst)?;
        sh.charge_work(1_000_000)?;
        sh.sync_to(inst);
        let args: Vec<String> = match req.get("args") {
            Some(Json::Array(items)) => items.iter().map(js_string).collect::<Result<_, _>>()?,
            _ => alloc::vec![package.clone().unwrap_or_else(|| String::from("child"))],
        };
        let bin = package.clone().unwrap_or_else(|| args.first().cloned().unwrap_or_default());
        let mounted = sh.packages.iter().find(|(name, at)| package.as_ref().map_or(*at == target, |package| package == name)).map(|(name, _)| name.clone());
        let exe = match (sh.resolve(&target, &bin), mounted) {
            (Err(_), Some(name)) if sh.vfs.packages.only_files(&name)? => {
                return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:not_executable\"}".to_vec(), out_ptr, out_cap);
            }
            (exe, _) => exe?,
        };
        if !sp.starts(sh, exe)? {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:not_executable\"}".to_vec(), out_ptr, out_cap);
        }
        let stdin = match (req.get("stdinBase64"), req.get("stdin")) {
            (Some(Json::Str(b)), _) => base64_decode(b).ok_or(Stop::Refused { errno: ERRNO_ILSEQ, read: 0 })?,
            (_, Some(Json::Str(t))) => t.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        let base_env: Vec<(String, String)> = match req.get("env") {
            Some(Json::Object(m)) => m.iter().map(|(k, v)| Ok((k.clone(), js_string(v)?))).collect::<Result<_, Stop>>()?,
            _ => self.env.clone(),
        };
        let launch = Launch { args, env: merge_env(&sh.executables[exe].env, &base_env) };
        let child = Process::root(sh, launch, stdin);
        let child = Process { depth: self.depth + 1, ..child };
        let sink = child.sink;
        let caller = sh.budget;
        let own = sh.within(caller, sh.executables[exe].limits.max_fuel.into_iter().chain(max_fuel).min());
        sh.run_for(own);
        sh.stacked.push(depth);
        let above = sh.change_job(OfJob::default());
        let ended = sp.spawn(sh, exe, child, caller);
        sh.change_job(above);
        sh.stacked.pop();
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
        // A stream's buffers up to the last, each at least twice as large as the one before (`CapturedOutput`)
        let buffers = 4 * (out.len() + err.len()) as u64;
        let payload = alloc::format!(
            "{{\"ok\":true,\"exitCode\":{code}{signal},\"stdoutBase64\":\"{}\",\"stderrBase64\":\"{}\"}}",
            crate::json::base64(out),
            crate::json::base64(err)
        );
        sh.vfs.held += buffers;
        self.write_out(inst, payload.into_bytes(), out_ptr, out_cap)
    }
}

/// `WasiExt.actionText`: the text of a start's action, whose bytes are paid, or an errno.
fn action_text(sh: &mut Shared, inst: &mut dyn Instance, ptr: i32, len: i32, bounds: core::ops::RangeInclusive<i32>) -> Result<Result<String, u32>, Stop> {
    if !bounds.contains(&len) {
        return Ok(Err(ERRNO_INVAL));
    }
    if !valid(&inst.memory(), ptr, i64::from(len)) {
        return Ok(Err(ERRNO_FAULT));
    }
    sh.charge_host(inst, len as u64)?;
    Ok(ext_text(&inst.memory(), ptr, len).ok_or(ERRNO_INVAL))
}

/// `WasiExt.startsAt`: the child starts in another directory (4), which counts from the one that it would have.
fn starts_at(sh: &mut Shared, inst: &mut dyn Instance, ptr: i32, len: i32, child: &mut Table) -> HostResult {
    let text = match action_text(sh, inst, ptr, len, 1..=4096)? {
        Ok(text) if text.contains('\0') => return Ok(ERRNO_INVAL),
        Ok(text) => text,
        Err(errno) => return Ok(errno),
    };
    let found = Process::resolve_from(sh, Some(child.cwd), text, true, true)?;
    let found = Process::there(sh, found)?;
    sh.enters(child, found)
}

/// `WasiExt.environment`: replaced variables (3).
fn launch_environment(sh: &mut Shared, inst: &mut dyn Instance, ptr: i32, len: i32, max_env_bytes: i32, env: &mut Option<Vec<(String, String)>>) -> HostResult {
    let text = match action_text(sh, inst, ptr, len, 0..=max_env_bytes)? {
        Ok(text) => text,
        Err(errno) => return Ok(errno),
    };
    if len > 0 && !text.ends_with('\0') {
        return Ok(ERRNO_INVAL);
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

/// Signals 1-32 and 33-64 as one mask.
fn halves(low: u32, high: u32) -> u64 {
    u64::from(low) | u64::from(high) << 32
}

/// What a process starts: the programs of packages, and scripts that such a program reads (`startOf`).
struct Startable<'a> {
    sh: &'a mut Shared,
    inst: &'a mut dyn Instance,
    /// The description of the directory where paths begin that don't begin with `/`.
    cwd: usize,
}

struct Place {
    path: String,
    called: String,
    command: Option<String>,
}

impl From<Stop> for Not<Stop> {
    fn from(stop: Stop) -> Self {
        Not::Stop(stop)
    }
}

impl Startable<'_> {
    /// Whether a file with this mode may be run.
    fn may_run(&self, mode: i64) -> bool {
        !self.sh.posix_processes || mode & if self.sh.superuser { 0o111 } else { 0o100 } != 0
    }
    /// The first bytes of the file at `path`.
    fn head(&mut self, path: &str) -> Result<Vec<u8>, Stop> {
        let sh = &mut *self.sh;
        let file = match sh.descs.iter().find(|d| d.opens(path)) {
            Some(open) => open.data.clone(),
            None => match sh.vfs.open_stored(path)? {
                Some(file) => file,
                None => sh.vfs.read_overlay(path).0,
            },
        };
        let mut head = alloc::vec![0; crate::fit(file.len().min(SCRIPT_HEAD as u64))];
        file.read(0, &mut head)?;
        sh.vfs.note_read(path);
        Ok(head)
    }
}

impl ProgramFiles for Startable<'_> {
    type Place = Place;
    type Program = usize;
    type Stop = Stop;

    fn find(&mut self, called: &str, interpreter: bool) -> Result<Place, Not<Stop>> {
        let found = Process::resolve_from(self.sh, Some(self.cwd), String::from(called), true, true)?;
        let path = Process::there(self.sh, found)??;
        let bin = path.strip_prefix("/usr/bin/").or_else(|| path.strip_prefix("/bin/")).filter(|_| self.sh.posix_processes);
        let command = package_command(&bin.map_or_else(|| path.clone(), |rest| alloc::format!("/pkg/{rest}"))).map(String::from);
        if let Some(name) = &command {
            self.sh.package_ref(name).ok_or(ERRNO_NOENT)?;
        } else {
            let st = self.sh.vfs.stat(&path)?.ok_or(ERRNO_NOENT)?;
            if st.kind != NodeKind::File || vfs::is_fifo(st.kind, st.mode) || interpreter && !self.may_run(st.mode) {
                return Err(ERRNO_ACCES.into());
            }
        }
        Ok(Place { path, called: String::from(called), command })
    }

    fn read(&mut self, Place { path, called, command }: Place) -> Result<Holds<usize>, Not<Stop>> {
        let Some(name) = command else {
            let st = self.sh.vfs.stat(&path)?.ok_or(ERRNO_NOENT)?;
            let mode = st.mode;
            if st.size > MODULE_BYTES {
                return Err(if self.may_run(mode) { ERRNO_NOEXEC } else { ERRNO_ACCES }.into());
            }
            let head = self.head(&path)?;
            self.sh.charge_host(self.inst, head.len() as u64)?;
            return if head.starts_with(b"\0asm") {
                // The runtime runs a program file by its path; posix/v1 proves no such run.
                unsupported("wasi_ext.posix_spawn of a program file").map_err(Not::Stop)
            } else if !self.may_run(mode) {
                Err(ERRNO_ACCES.into())
            } else if starts_another(&head) {
                Ok(Holds::Another { head, path: called })
            } else {
                Err(ERRNO_NOEXEC.into())
            };
        };
        let package = self.sh.package_ref(&name).map(String::from).ok_or(ERRNO_NOENT)?;
        let exe = self.sh.resolve(&package, &name);
        // A command that is no program may be a script, whose file its interpreter finds in `/bin`
        let file = alloc::format!("/bin/{name}");
        let no_program = match exe {
            Ok(exe) => return Ok(Holds::Program(exe)),
            Err(stop) => stop,
        };
        if self.sh.vfs.stat(&file)?.is_none_or(|st| st.kind != NodeKind::File) {
            return Err(if self.sh.vfs.packages.only_files(&name)? { ERRNO_NOEXEC.into() } else { Not::Stop(no_program) });
        }
        let head = self.head(&file)?;
        // A program that whoever proves this didn't name
        if head.starts_with(b"\0asm") {
            return Err(Not::Stop(no_program));
        }
        if !starts_another(&head) {
            return Err(ERRNO_NOEXEC.into());
        }
        self.sh.charge_host(self.inst, head.len() as u64)?;
        Ok(Holds::Another { head, path: if path.starts_with("/pkg/") { file } else { called } })
    }
}

/// `packageCommand`: the package `/pkg/<name>` names, or none for any other path.
fn package_command(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/pkg/")?;
    let ok = (1..=64).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'));
    (ok && name != "." && name != "..").then_some(name)
}

/// `sqlTopicQuery`.
pub(crate) fn sql_topic_query(request: &Json) -> Result<Json, Stop> {
    let text = match request.get("sql") {
        None | Some(Json::Null) => String::new(),
        Some(v) => js_string(v)?,
    };
    let params = match request.get("params") {
        Some(Json::Array(p)) => Json::Array(p.clone()),
        _ => Json::Array(Vec::new()),
    };
    Ok(Json::Object(alloc::vec![
        (String::from("query"), Json::Str(String::from("sql"))),
        (String::from("arguments"), Json::Object(alloc::vec![(String::from("sql"), Json::Str(text)), (String::from("params"), params)])),
    ]))
}

pub(crate) fn topic_ok(topic: &str, base: &str) -> bool {
    match topic.strip_prefix(base) {
        Some("") => true,
        Some(rest) => rest.strip_prefix('/').is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))),
        None => false,
    }
}

pub(crate) fn write_entry(command: &str, arguments: Json) -> Json {
    Json::Object(alloc::vec![(String::from("command"), Json::Str(String::from(command))), (String::from("arguments"), arguments)])
}

/// `JSON.stringify(ans.error !== undefined ? {ok: false, error} : {ok: true, value: value ?? null})`.
/// `DEFAULT_CAS_MAX_CHUNK_BYTES`.
const MAX_NODE_BYTES: usize = 4 * 1024 * 1024;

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

saved!(Budget { left, above });
saved_enum!(FdKind { 0 => Stdin, 1 => Stdout, 2 => Stderr, 3 => Preopen, 4 => File, 5 => Dir, 6 => Device, 7 => Chronolog });
saved!(OpenFd { refs, kind, path, writable, write_only, append, offset, data, base, dirty, package_dir, file, detached, request });
saved!(Sink { stdout, stdout_total, stderr, stderr_total });
saved!(Table { files, handles, nonblock, cloexec, cwd, umask, begins, net, pid, ppid, first });
saved!(Process { args, env_bytes, env, rng_counter, last_out, table, next_fd, sink, depth, sent });
saved_in_place!(Shared {
    remaining, slept, exhausted, wasm_ops, budgets, budget, budget_from, floor, descs, nets, sinks, stacked, superuser, anon_buffers,
    all_maps, signals, last, killed_pids, root_signal, user_reads, schedule, given, turn_end, mid_turn,
} inner { vfs } kept {
    limit, time_ms, elapsed_ms, intent_id, max_memory_bytes, packages, executables, posix_processes, proven, quantum_floor, slice_stopped,
    users,
});
