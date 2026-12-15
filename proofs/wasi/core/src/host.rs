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
//! different program): files inside `/pkg/<name>`, `cas_get`/`cas_put`, `deflate_raw`/`inflate_raw`,
//! sockets, `mmap`, `poll_oneoff`, spawning a CAS program by reference, and JSON numbers that are
//! not safe integers.

use crate::json::{decode_utf8, js_cmp, Json, ParseError};
use crate::vfs::{self, NodeKind, Stat, Vfs};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest;

pub const HOST_CALL_FUEL: u64 = 1;
pub const HOST_BYTES_PER_FUEL: u64 = 32 * 1024;
pub const MAX_STDIO_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SPAWN_DEPTH: u32 = 16;
const MAX_SPAWN_COUNT: u32 = 128;
const MAX_FDS: i32 = 1024;
const MAX_ENDPOINTS: usize = 128;
const PIPE_CAPACITY: u64 = 4 * 1024 * 1024;

const ERRNO_SUCCESS: u32 = 0;
const ERRNO_ACCES: u32 = 2;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_BADF: u32 = 8;
const ERRNO_CHILD: u32 = 12;
const ERRNO_EXIST: u32 = 20;
const ERRNO_FAULT: u32 = 21;
const ERRNO_FBIG: u32 = 22;
const ERRNO_INVAL: u32 = 28;
const ERRNO_MFILE: u32 = 33;
const ERRNO_NOENT: u32 = 44;
const ERRNO_NOSPC: u32 = 51;
const ERRNO_NOSYS: u32 = 52;
const ERRNO_NOTCONN: u32 = 53;
const ERRNO_NOTDIR: u32 = 54;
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
}

/// Runs a child process to completion on the same engine.
pub trait Spawner {
    /// Run `executables[exe]` as `child`: its exit code or how it ended, and the finished child
    /// (`None` only when it never existed). The child's descriptor table is released by the caller.
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process) -> (Result<i32, Stop>, Option<Process>);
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
    /// The runtime would serve this import from state the `posix/v1` profile does not model.
    Unsupported(String),
    /// The runtime would throw a host error (an out-of-range pointer), which is not an outcome.
    Fault(String),
}

type HostResult = Result<u32, Stop>;

fn fault<T>(what: &str) -> Result<T, Stop> {
    Err(Stop::Fault(String::from(what)))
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

/// The part of the run's fuel the running process may use: down to `floor` remaining. `own` when
/// its program's `maxFuel` set it; otherwise it is the rest of its parent's (`FuelBudget`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Budget {
    pub floor: u64,
    pub own: bool,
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

/// An open file description (`OpenFd`), shared by every descriptor that refers to it.
pub struct OpenFd {
    kind: FdKind,
    path: String,
    writable: bool,
    append: bool,
    offset: i64,
    data: Rc<Vec<u8>>,
    /// A committed drive file keeps the snapshot it had at open until its first mutation.
    reader: Option<Rc<Vec<u8>>>,
    package_dir: Option<Vec<vfs::DirItem>>,
}

impl OpenFd {
    fn new(kind: FdKind, path: &str, writable: bool, append: bool, data: Vec<u8>) -> OpenFd {
        OpenFd { kind, path: String::from(path), writable, append, offset: 0, data: Rc::new(data), reader: None, package_dir: None }
    }
    fn size(&self) -> u64 {
        self.reader.as_ref().map(|r| r.len()).unwrap_or(self.data.len()) as u64
    }
    fn bytes(&self) -> &[u8] {
        self.reader.as_deref().unwrap_or(&self.data)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EpKind {
    Read,
    Write,
}

struct Endpoint {
    kind: EpKind,
    refs: u32,
    peer: u32,
    queue: VecDeque<u8>,
}

/// `LocalNetwork`: one namespace of pipes per synchronous process tree.
pub struct Net {
    endpoints: BTreeMap<u32, Endpoint>,
    next_id: u32,
    next_pid: i32,
}

impl Net {
    fn new() -> Net {
        Net { endpoints: BTreeMap::new(), next_id: 1, next_pid: 2 }
    }
    fn create(&mut self, kind: EpKind) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.endpoints.insert(id, Endpoint { kind, refs: 1, peer: 0, queue: VecDeque::new() });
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
#[derive(Clone)]
struct Table {
    files: BTreeMap<i32, usize>,
    handles: BTreeMap<i32, u32>,
    net: usize,
    pid: i32,
    ppid: i32,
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
    pub(crate) exhausted: bool,
    pub wasm_ops: u64,
    pub time_ms: i64,
    pub intent_id: String,
    pub max_memory_bytes: u64,
    /// The running process's fuel budget.
    pub budget: Budget,
    pub vfs: Vfs,
    pub(crate) descs: Vec<OpenFd>,
    pub(crate) nets: Vec<Net>,
    pub(crate) sinks: Vec<Sink>,
    /// The descriptor's package map (`name → ref`).
    pub packages: Vec<(String, String)>,
    pub executables: Vec<Executable>,
    pub(crate) spawn_count: u32,
    pub writes_allowed: Vec<String>,
    /// Staged topic writes, in first-write topic order.
    pub staged: Vec<(String, Vec<Json>)>,
    pub queries_log: bool,
    /// Recorded topic query answers by `canonicalJson([topic, query])`.
    pub answers: BTreeMap<String, Json>,
    pub log_reads: Vec<Json>,
    pub(crate) log_seen: BTreeSet<String>,
    pub users: BTreeMap<String, UserAnswer>,
    pub user_reads: BTreeMap<String, String>,
}

impl Shared {
    pub fn used(&self) -> u64 {
        self.limit - self.remaining
    }
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
        self.remaining = limit;
    }

    /// `wasiProgramMemory`: a program's memory maximum, at most the descriptor's cap.
    pub fn program_memory(&self, limits: &Limits) -> u64 {
        limits.max_memory_bytes.unwrap_or(self.max_memory_bytes).min(self.max_memory_bytes)
    }

    /// `childBudget`: make the running budget that of a program with `max_fuel` started now, and
    /// return the starting process's, to restore when it ends.
    pub fn enter(&mut self, max_fuel: Option<u64>) -> Budget {
        let parent = self.budget;
        self.budget = match max_fuel {
            Some(f) if f < self.remaining.saturating_sub(parent.floor) => Budget { floor: self.remaining - f, own: true },
            _ => Budget { floor: parent.floor, own: false },
        };
        parent
    }

    /// How a process that ran out of its fuel ends: its budget's end, or the run's.
    pub fn exhausted(&self) -> Stop {
        if self.budget.floor > 0 {
            Stop::FuelLimit
        } else {
            Stop::FuelExhausted
        }
    }

    /// What is left of the running process's budget.
    fn left(&self) -> u64 {
        self.remaining.saturating_sub(self.budget.floor)
    }

    /// `FuelMeter.chargeResource('wasmOps', delta)`.
    fn charge_ops(&mut self, delta: u64) -> Result<(), Stop> {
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
        if rem < 0 && self.budget.floor > 0 {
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
        if self.budget.floor > 0 && units > left {
            if left > 0 {
                self.charge(left)?;
            }
            return Err(self.exhausted());
        }
        self.charge(units)
    }
    fn charge_host(&mut self, inst: &mut dyn Instance, bytes: u64) -> Result<(), Stop> {
        self.sync_from(inst)?;
        let extra = if bytes > 0 { HOST_CALL_FUEL + bytes / HOST_BYTES_PER_FUEL } else { 0 };
        self.charge_units(HOST_CALL_FUEL + extra)?;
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
        self.descs.push(OpenFd::new(FdKind::Preopen, "/", true, false, Vec::new()));
        self.nets.push(Net::new());
        let files = (0..4).map(|fd| (fd, base + fd as usize)).collect();
        Table { files, handles: BTreeMap::new(), net: self.nets.len() - 1, pid: 1, ppid: 0 }
    }

    fn endpoint(&self, table: &Table, fd: i32) -> Option<&Endpoint> {
        self.nets[table.net].endpoints.get(table.handles.get(&fd)?)
    }

    fn close(&mut self, table: &mut Table, fd: i32) -> u32 {
        match table.handles.remove(&fd) {
            Some(id) => {
                self.nets[table.net].release(id);
                ERRNO_SUCCESS
            }
            None => {
                if table.files.remove(&fd).is_some() {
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
                table.files.insert(to, f);
            }
            (None, Some(id)) => {
                self.nets[table.net].endpoints.get_mut(&id).expect("endpoint").refs += 1;
                table.handles.insert(to, id);
            }
            _ => {}
        }
        ERRNO_SUCCESS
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

/// `canonicalJson`'s default bounds (65,536 bytes; nesting and node counts are far above any
/// accepted request here): exceeding them throws.
fn canonical_limits(text: &str) -> Result<(), Stop> {
    if text.len() > 65_536 {
        return fault("SCHEMA_INVALID: JSON payload is too large");
    }
    Ok(())
}

/// `JSON.parse` of guest text, mapping the parse outcome onto the runtime's behaviour.
fn parse_json(text: &str) -> Result<Json, Stop> {
    match crate::json::parse(text) {
        Ok(v) => Ok(v),
        Err(ParseError::Syntax) => fault("SyntaxError: JSON.parse"),
        Err(ParseError::Number) => unsupported("a JSON value outside the posix/v1 profile (non-integer number or lone surrogate)"),
    }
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

/// Every name the runtime's import objects define for a run. Any other import fails to link.
pub fn runtime_defines(module: &str, field: &str) -> bool {
    match module {
        "wasi_snapshot_preview1" => matches!(field,
            "args_sizes_get" | "args_get" | "environ_sizes_get" | "environ_get" | "clock_res_get" | "clock_time_get"
            | "random_get" | "fd_prestat_get" | "fd_prestat_dir_name" | "fd_fdstat_get" | "fd_fdstat_set_flags"
            | "fd_allocate" | "fd_filestat_get" | "fd_filestat_set_size" | "fd_read" | "fd_pread" | "fd_write"
            | "fd_pwrite" | "fd_seek" | "fd_tell" | "fd_readdir" | "fd_close" | "fd_sync" | "fd_datasync"
            | "fd_advise" | "path_open" | "path_filestat_get" | "path_create_directory" | "path_remove_directory"
            | "path_unlink_file" | "path_rename" | "path_readlink" | "path_symlink" | "path_link"
            | "path_filestat_set_times" | "fd_filestat_set_times" | "poll_oneoff" | "sched_yield" | "sock_accept"
            | "sock_recv" | "sock_send" | "sock_shutdown" | "proc_exit" | "proc_raise"),
        "chronolog_proc" => matches!(field,
            "last_out_len" | "read_last_out" | "sha256" | "sha1" | "deflate_raw" | "inflate_raw" | "cas_get"
            | "cas_put" | "user_lookup" | "topic_write" | "log_query" | "sql_query" | "sql_exec" | "source_query"
            | "source_push" | "spawn" | "zk_verify"),
        "wasi_ext" => matches!(field,
            "pipe" | "dup2" | "posix_spawn" | "waitpid" | "mmap" | "munmap" | "mprotect" | "msync" | "tty_get"
            | "tty_set" | "sig_next" | "proc_ids" | "sock_open" | "sock_bind" | "sock_connect" | "sock_listen"
            | "sock_accept" | "sock_poll"),
        _ => false,
    }
}

/// The signature (params, results; `i` = i32, `I` = i64) of every import this host implements.
/// The runtime's JavaScript functions accept any signature; a module that declares a different
/// one is refused rather than coerced.
pub fn implemented_signature(module: &str, field: &str) -> Option<(&'static str, &'static str)> {
    Some(match (module, field) {
        ("wasi_snapshot_preview1", f) => match f {
            "args_sizes_get" | "args_get" | "environ_sizes_get" | "environ_get" | "clock_res_get" | "random_get"
            | "fd_prestat_get" | "fd_fdstat_get" | "fd_fdstat_set_flags" | "fd_filestat_get" | "fd_tell" => ("ii", "i"),
            "clock_time_get" => ("iIi", "i"),
            "fd_prestat_dir_name" => ("iii", "i"),
            "fd_allocate" => ("iII", "i"),
            "fd_filestat_set_size" => ("iI", "i"),
            "fd_read" | "fd_write" => ("iiii", "i"),
            "fd_pread" | "fd_pwrite" => ("iiiIi", "i"),
            "fd_seek" => ("iIii", "i"),
            "fd_readdir" => ("iiiIi", "i"),
            "fd_close" | "fd_sync" | "fd_datasync" => ("i", "i"),
            "fd_advise" => ("iIIi", "i"),
            "path_open" => ("iiiiiIIii", "i"),
            "path_filestat_get" => ("iiiii", "i"),
            "path_create_directory" | "path_remove_directory" | "path_unlink_file" => ("iii", "i"),
            "path_rename" => ("iiiiii", "i"),
            "path_readlink" => ("iiiiii", "i"),
            "path_symlink" => ("iiiii", "i"),
            "path_link" => ("iiiiiii", "i"),
            "path_filestat_set_times" => ("iiiiIIi", "i"),
            "fd_filestat_set_times" => ("iIIi", "i"),
            "sched_yield" => ("", "i"),
            "sock_accept" => ("iii", "i"),
            "sock_recv" => ("iiiiii", "i"),
            "sock_send" => ("iiiii", "i"),
            "sock_shutdown" => ("ii", "i"),
            "proc_exit" => ("i", ""),
            "proc_raise" => ("i", "i"),
            _ => return None,
        },
        ("chronolog_proc", f) => match f {
            "sha256" | "sha1" => ("iii", "i"),
            "last_out_len" => ("", "i"),
            "read_last_out" => ("ii", "i"),
            "user_lookup" => ("iiiii", "i"),
            "topic_write" | "sql_exec" | "source_push" | "spawn" => ("iiii", "i"),
            "zk_verify" => ("iiiii", "i"),
            "log_query" | "sql_query" | "source_query" => ("iiiiii", "i"),
            _ => return None,
        },
        ("wasi_ext", f) => match f {
            "dup2" | "munmap" => ("ii", "i"),
            "pipe" | "proc_ids" | "sig_next" => ("i", "i"),
            "tty_get" => ("ii", "i"),
            "tty_set" | "waitpid" | "mprotect" | "msync" => ("iii", "i"),
            "posix_spawn" => ("iiiiiii", "i"),
            _ => return None,
        },
        _ => return None,
    })
}

// DataView and TypedArray accessors: an index past the end throws a RangeError.
fn set_u8(mem: &mut [u8], ptr: u64, v: u8) -> Result<(), Stop> {
    if ptr + 1 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    mem[ptr as usize] = v;
    Ok(())
}
fn set_u16(mem: &mut [u8], ptr: u64, v: u16) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr).map_err(|_| Stop::Fault(String::from("RangeError: DataView offset")))
}
fn set_u32(mem: &mut [u8], ptr: u64, v: u32) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr).map_err(|_| Stop::Fault(String::from("RangeError: DataView offset")))
}
fn set_u64(mem: &mut [u8], ptr: u64, v: u64) -> Result<(), Stop> {
    set_bytes(mem, &v.to_le_bytes(), ptr).map_err(|_| Stop::Fault(String::from("RangeError: DataView offset")))
}
fn get_u32(mem: &[u8], ptr: u64) -> Result<u32, Stop> {
    if ptr + 4 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&mem[ptr as usize..ptr as usize + 4]);
    Ok(u32::from_le_bytes(b))
}
fn get_i32(mem: &[u8], ptr: u64) -> Result<i32, Stop> {
    get_u32(mem, ptr).map(|v| v as i32)
}
/// `Uint8Array.prototype.set(src, offset)`.
fn set_bytes(mem: &mut [u8], src: &[u8], ptr: u64) -> Result<(), Stop> {
    if src.len() as u64 + ptr > mem.len() as u64 {
        return fault("RangeError: offset is out of bounds");
    }
    mem[ptr as usize..ptr as usize + src.len()].copy_from_slice(src);
    Ok(())
}
/// `u8().subarray(ptr >>> 0, (ptr >>> 0) + (len >>> 0))`: clamped, never throws.
fn read_mem(mem: &[u8], ptr: u32, len: u32) -> &[u8] {
    let size = mem.len() as u64;
    let start = u64::from(ptr).min(size);
    let end = (u64::from(ptr) + u64::from(len)).min(size).max(start);
    &mem[start as usize..end as usize]
}
/// `readStr(ptr, len)`: `decodeUtf8` of the clamped span; invalid UTF-8 throws.
fn read_str(mem: &[u8], ptr: u32, len: u32) -> Result<String, Stop> {
    decode_utf8(read_mem(mem, ptr, len)).map(String::from).ok_or_else(|| Stop::Fault(String::from("INVALID_UTF8")))
}
/// `WasiExt.valid(ptr, length)`.
fn valid(mem: &[u8], ptr: i32, length: i64) -> bool {
    length >= 0 && u64::from(ptr as u32) + length as u64 <= mem.len() as u64
}
/// `WasiExt.text(ptr, len)`: undefined for invalid UTF-8.
fn ext_text(mem: &[u8], ptr: i32, len: i32) -> Option<String> {
    decode_utf8(read_mem(mem, ptr as u32, len as u32)).map(String::from)
}

/// `deterministicRandomBytes(intentId, counter, len)`.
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

/// How a spawned child is launched.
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
    children: BTreeMap<i32, i32>,
    pub sink: usize,
    depth: u32,
}

impl Process {
    fn build(launch: Launch, table: Table, sink: usize, depth: u32) -> Process {
        Process {
            args: launch.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env_bytes: env_list(&launch.cwd, &launch.env).into_iter().map(String::into_bytes).collect(),
            env: launch.env,
            cwd: launch.cwd,
            rng_counter: 0,
            last_out: Vec::new(),
            table,
            next_fd: 4,
            children: BTreeMap::new(),
            sink,
            depth,
        }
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

    fn write_out(&mut self, inst: &mut dyn Instance, bytes: Vec<u8>, out_ptr: u32, out_cap: u32) -> HostResult {
        let n = bytes.len();
        let copy = n.min(out_cap as usize);
        if copy > 0 {
            set_bytes(inst.memory(), &bytes[..copy], u64::from(out_ptr))?;
        }
        self.last_out = bytes;
        Ok(n as u32)
    }

    fn resolve_rel(&self, sh: &Shared, mem: &[u8], dir_fd: i32, ptr: u32, len: u32) -> Result<Option<String>, Stop> {
        let Some(base) = self.entry(sh, dir_fd) else { return Ok(None) };
        if base.kind != FdKind::Preopen && base.kind != FdKind::Dir {
            return Ok(None);
        }
        let rel = read_str(mem, ptr, len)?;
        let combined = if rel.starts_with('/') {
            rel
        } else if base.path == "/" {
            alloc::format!("/{rel}")
        } else {
            alloc::format!("{}/{rel}", base.path)
        };
        Ok(vfs::norm_path(&combined))
    }

    /// Install a description at the next free slot (`table.openSlot(nextFd)`).
    fn install(&mut self, sh: &mut Shared, fd: i32, desc: OpenFd) {
        sh.descs.push(desc);
        self.table.files.insert(fd, sh.descs.len() - 1);
        self.next_fd = fd + 1;
    }

    /// `prepareWrite(entry, end)` then the bytes, keeping the overlay copy unshared.
    fn mutate_file(sh: &mut Shared, index: usize, f: impl FnOnce(&mut Vec<u8>)) {
        let path = sh.descs[index].path.clone();
        // The overlay holds this description's last written view; take it back so the write
        // below does not copy the whole file.
        if let Some((ns_tmp, sub)) = overlay_slot(&path) {
            let map = if ns_tmp { &mut sh.vfs.tmp_nodes } else { &mut sh.vfs.mnt_overlay };
            if let Some(node) = map.get_mut(&sub) {
                if Rc::ptr_eq(&node.bytes, &sh.descs[index].data) {
                    node.bytes = Rc::new(Vec::new());
                }
            }
        }
        let d = &mut sh.descs[index];
        if let Some(r) = d.reader.take() {
            d.data = Rc::new((*r).clone());
        }
        f(Rc::make_mut(&mut d.data));
    }

    fn prepare_write(sh: &mut Shared, index: usize, end: u64) {
        let old = sh.descs[index].size();
        if sh.descs[index].reader.is_none() && end <= old {
            return;
        }
        let length = old.max(end) as usize;
        Self::mutate_file(sh, index, |data| data.resize(length, 0));
    }

    fn resize(sh: &mut Shared, index: usize, length: usize) {
        Self::mutate_file(sh, index, |data| data.resize(length, 0));
    }

    fn write_back(sh: &mut Shared, index: usize) -> Result<u32, Stop> {
        let path = sh.descs[index].path.clone();
        let data = sh.descs[index].data.clone();
        sh.vfs.write_file_shared(&path, data, 0o644)
    }

    /// Call one import. `args` hold the raw bits of each parameter (i32 zero-extended).
    pub fn call(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> HostResult {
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
                let ns = if s(0) == 0 { sh.time_ms.wrapping_mul(1_000_000) as u64 } else { sh.used().wrapping_mul(1_000) };
                set_u64(inst.memory(), u64::from(u(2)), ns)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "random_get") => {
                let n = u(1);
                sh.charge_host(inst, u64::from(n))?;
                if u64::from(u(0)) + u64::from(n) > inst.memory().len() as u64 {
                    return fault("RangeError: offset is out of bounds");
                }
                let bytes = deterministic_random_bytes(&sh.intent_id, self.rng_counter, n as usize);
                self.rng_counter += 1;
                set_bytes(inst.memory(), &bytes, u64::from(u(0)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_get") => {
                sh.charge_host(inst, 0)?;
                let Some(e) = self.entry(sh, s(0)) else { return Ok(ERRNO_BADF) };
                if e.kind != FdKind::Preopen {
                    return Ok(ERRNO_BADF);
                }
                let len = e.path.len() as u32;
                let mem = inst.memory();
                set_u8(mem, u64::from(u(1)), 0)?;
                set_u32(mem, u64::from(u(1)) + 4, len)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_dir_name") => {
                sh.charge_host(inst, 0)?;
                let Some(e) = self.entry(sh, s(0)) else { return Ok(ERRNO_BADF) };
                if e.kind != FdKind::Preopen {
                    return Ok(ERRNO_BADF);
                }
                let path = e.path.as_bytes().to_vec();
                let n = (u(2) as usize).min(path.len());
                set_bytes(inst.memory(), &path[..n], u64::from(u(1)))?;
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
                let p = u64::from(u(1));
                let mem = inst.memory();
                set_u8(mem, p, ft)?;
                set_u16(mem, p + 2, append)?;
                set_u64(mem, p + 8, 0x1fff_ffff)?;
                set_u64(mem, p + 16, 0x1fff_ffff)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_set_flags") => {
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind == FdKind::File {
                    sh.descs[i].append = (s(1) & 1) != 0;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_allocate") => {
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind != FdKind::File {
                    return Ok(ERRNO_BADF);
                }
                if !sh.descs[i].writable {
                    return Ok(ERRNO_ACCES);
                }
                let (offset, length) = (big(1) as i128, big(2) as i128);
                if offset < 0 || length <= 0 {
                    return Ok(ERRNO_INVAL);
                }
                let end = offset + length;
                if end <= sh.descs[i].size() as i128 {
                    return Ok(ERRNO_SUCCESS);
                }
                if end > sh.max_memory_bytes as i128 {
                    return Ok(ERRNO_FBIG);
                }
                Self::resize(sh, i, end as usize);
                Self::write_back(sh, i)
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
                    let st = sh.vfs.stat(&path)?.unwrap_or(Stat {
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
                sh.charge_host(inst, 0)?;
                let Some(&i) = self.table.files.get(&s(0)) else { return Ok(ERRNO_BADF) };
                if sh.descs[i].kind != FdKind::File {
                    return Ok(ERRNO_BADF);
                }
                if !sh.descs[i].writable {
                    return Ok(ERRNO_ACCES);
                }
                let size = big(1);
                if size < 0 || size > crate::json::MAX_SAFE_INTEGER {
                    return Ok(ERRNO_INVAL);
                }
                if size as u64 > sh.max_memory_bytes.max(1 << 32) {
                    return unsupported("fd_filestat_set_size beyond the memory bound");
                }
                // resizeFd allocates a fresh, zero-filled store.
                Self::mutate_file(sh, i, |data| {
                    data.truncate(size as usize);
                    data.resize(size as usize, 0);
                });
                Self::write_back(sh, i)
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
                if sh.descs[i].kind != FdKind::File {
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
            ("wasi_snapshot_preview1", "fd_sync")
            | ("wasi_snapshot_preview1", "fd_datasync")
            | ("wasi_snapshot_preview1", "fd_advise")
            | ("wasi_snapshot_preview1", "path_filestat_set_times")
            | ("wasi_snapshot_preview1", "fd_filestat_set_times")
            | ("wasi_snapshot_preview1", "sched_yield") => Ok(ERRNO_SUCCESS),
            ("wasi_snapshot_preview1", "path_symlink")
            | ("wasi_snapshot_preview1", "path_link")
            | ("wasi_snapshot_preview1", "sock_accept")
            | ("wasi_snapshot_preview1", "sock_recv")
            | ("wasi_snapshot_preview1", "sock_send")
            | ("wasi_snapshot_preview1", "sock_shutdown")
            | ("wasi_snapshot_preview1", "proc_raise") => Ok(ERRNO_NOSYS),
            ("wasi_snapshot_preview1", "path_open") => self.path_open(sh, inst, s(0), u(2), u(3), s(4), s(7), u(8)),
            ("wasi_snapshot_preview1", "path_filestat_get") => {
                sh.charge_host(inst, u64::from(u(3)))?;
                let Some(full) = self.resolve_rel(sh, inst.memory(), s(0), u(2), u(3))? else { return Ok(ERRNO_INVAL) };
                let Some(st) = sh.vfs.stat(&full)? else { return Ok(ERRNO_NOENT) };
                write_filestat(inst.memory(), u64::from(u(4)), &st)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "path_create_directory")
            | ("wasi_snapshot_preview1", "path_remove_directory")
            | ("wasi_snapshot_preview1", "path_unlink_file") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                let Some(full) = self.resolve_rel(sh, inst.memory(), s(0), u(1), u(2))? else { return Ok(ERRNO_INVAL) };
                match field {
                    "path_create_directory" => sh.vfs.mkdir(&full, 0o755),
                    "path_remove_directory" => sh.vfs.unlink(&full, true),
                    _ => sh.vfs.unlink(&full, false),
                }
            }
            ("wasi_snapshot_preview1", "path_rename") => {
                sh.charge_host(inst, u64::from(u(2)) + u64::from(u(5)))?;
                let from = self.resolve_rel(sh, inst.memory(), s(0), u(1), u(2))?;
                let to = self.resolve_rel(sh, inst.memory(), s(3), u(4), u(5))?;
                let (Some(from), Some(to)) = (from, to) else { return Ok(ERRNO_INVAL) };
                let rc = sh.vfs.rename(&from, &to)?;
                // This process's descriptions of what moved go with it
                if rc == vfs::ERRNO_SUCCESS {
                    for &i in self.table.files.values() {
                        if let Some(next) = vfs::moved_path(&sh.descs[i].path, &from, &to) {
                            sh.descs[i].path = next;
                        }
                    }
                }
                Ok(rc)
            }
            ("wasi_snapshot_preview1", "path_readlink") => {
                sh.charge_host(inst, u64::from(u(2)))?;
                let Some(full) = self.resolve_rel(sh, inst.memory(), s(0), u(1), u(2))? else { return Ok(ERRNO_INVAL) };
                let Some(st) = sh.vfs.stat(&full)? else { return Ok(ERRNO_NOENT) };
                let (NodeKind::Symlink, Some(target)) = (st.kind, st.target) else { return Ok(ERRNO_INVAL) };
                let tb = target.into_bytes();
                let n = tb.len().min(u(4) as usize);
                let mem = inst.memory();
                set_bytes(mem, &tb[..n], u64::from(u(3)))?;
                set_u32(mem, u64::from(u(5)), n as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "poll_oneoff") => unsupported("wasi_snapshot_preview1.poll_oneoff"),
            ("wasi_snapshot_preview1", "proc_exit") => {
                sh.sync_from(inst)?;
                Err(Stop::Exit(s(0)))
            }
            ("chronolog_proc", "sha256") | ("chronolog_proc", "sha1") => {
                let data = read_mem(inst.memory(), u(0), u(1)).to_vec();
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
                let req = parse_json(&read_str(inst.memory(), u(2), u(3))?)?;
                sh.charge_host(inst, u64::from(u(1)) + u64::from(u(3)))?;
                let query = if sql {
                    if req == Json::Null {
                        return fault("TypeError: Cannot read properties of null");
                    }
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
                let req = parse_json(&read_str(inst.memory(), u(2), u(3))?)?;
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
                let reader = sh.nets[net].create(EpKind::Read);
                let writer = sh.nets[net].create(EpKind::Write);
                sh.nets[net].endpoints.get_mut(&reader).expect("endpoint").peer = writer;
                sh.nets[net].endpoints.get_mut(&writer).expect("endpoint").peer = reader;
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
            ("wasi_ext", "posix_spawn") => self.posix_spawn(sh, sp, inst, s(0), s(1), s(2), s(3), s(4), s(5), s(6)),
            ("wasi_ext", "waitpid") => {
                sh.charge_host(inst, 0)?;
                if s(2) & !1 != 0 {
                    return Ok(ERRNO_INVAL);
                }
                if !valid(inst.memory(), s(1), 4) {
                    return Ok(ERRNO_FAULT);
                }
                let Some(status) = self.children.remove(&s(0)) else { return Ok(ERRNO_CHILD) };
                set_u32(inst.memory(), u64::from(u(1)), status as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "munmap") | ("wasi_ext", "mprotect") | ("wasi_ext", "msync") => {
                // `mmap` is outside the profile, so there is never a mapping to name.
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
            _ if runtime_defines(module, field) => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
            _ => Err(Stop::Fault(alloc::format!("LinkError: {module}.{field}"))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_read(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, iovs: u32, iovs_len: u32, nread: u32, at: Option<i64>) -> HostResult {
        let Some(&i) = self.table.files.get(&fd) else { return Ok(ERRNO_BADF) };
        let kind = sh.descs[i].kind;
        if !matches!(kind, FdKind::Stdin | FdKind::File | FdKind::Device) {
            return Ok(ERRNO_BADF);
        }
        let saved = sh.descs[i].offset;
        if let Some(o) = at {
            sh.descs[i].offset = o;
        }
        let r = (|| {
            let mut total: u64 = 0;
            {
                let mem = inst.memory();
                for k in 0..u64::from(iovs_len) {
                    let base = u64::from(get_u32(mem, u64::from(iovs) + k * 8)?);
                    let len = u64::from(get_u32(mem, u64::from(iovs) + k * 8 + 4)?);
                    let d = &sh.descs[i];
                    let avail = if kind == FdKind::Device && d.path != "/dev/null" { len } else { (d.size() as i64 - d.offset).max(0) as u64 };
                    let take = len.min(avail);
                    if take > 0 {
                        if base + take > mem.len() as u64 {
                            return Ok(Err(ERRNO_INVAL));
                        }
                        let dst = &mut mem[base as usize..(base + take) as usize];
                        if kind == FdKind::Device {
                            dst.fill(0);
                        } else {
                            let src = d.bytes();
                            let off = d.offset as usize;
                            dst.copy_from_slice(&src[off..off + take as usize]);
                        }
                        sh.descs[i].offset += take as i64;
                        total += take;
                    }
                }
            }
            Ok::<_, Stop>(Ok(total))
        })();
        let result = match r {
            Err(e) => Err(e),
            Ok(Err(errno)) => Ok(errno),
            Ok(Ok(total)) => match sh.charge_host(inst, total).and_then(|_| set_u32(inst.memory(), u64::from(nread), total as u32)) {
                Ok(()) => Ok(ERRNO_SUCCESS),
                Err(e) => Err(e),
            },
        };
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
        let r: Result<Option<u32>, Stop> = (|| {
            let mut total: u64 = 0;
            for k in 0..u64::from(iovs_len) {
                let (base, len) = {
                    let mem = inst.memory();
                    (u64::from(get_u32(mem, u64::from(iovs) + k * 8)?), u64::from(get_u32(mem, u64::from(iovs) + k * 8 + 4)?))
                };
                if base + len > inst.memory().len() as u64 {
                    return Ok(Some(ERRNO_INVAL));
                }
                if len == 0 {
                    continue;
                }
                if kind == FdKind::Device && sh.descs[i].path == "/dev/full" {
                    sh.charge_host(inst, 0)?;
                    return Ok(Some(ERRNO_NOSPC));
                }
                let chunk = inst.memory()[base as usize..(base + len) as usize].to_vec();
                match kind {
                    FdKind::Stdout | FdKind::Stderr => sh.output(self.sink, kind == FdKind::Stdout, &chunk),
                    FdKind::File => {
                        let pos = if sh.descs[i].append { sh.descs[i].size() } else { sh.descs[i].offset as u64 };
                        let end = pos + len;
                        Self::prepare_write(sh, i, end);
                        Self::mutate_file(sh, i, |data| data[pos as usize..end as usize].copy_from_slice(&chunk));
                        sh.descs[i].offset = end as i64;
                    }
                    _ => {}
                }
                total += len;
            }
            sh.charge_host(inst, total)?;
            if kind == FdKind::File && total > 0 {
                let rc = Self::write_back(sh, i)?;
                if rc != ERRNO_SUCCESS {
                    return Ok(Some(rc));
                }
            }
            set_u32(inst.memory(), u64::from(nwritten), total as u32)?;
            Ok(None)
        })();
        if at.is_some() {
            sh.descs[i].offset = saved;
        }
        r.map(|rc| rc.unwrap_or(ERRNO_SUCCESS))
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
    fn path_open(&mut self, sh: &mut Shared, inst: &mut dyn Instance, dir_fd: i32, path_ptr: u32, path_len: u32, oflags: i32, fdflags: i32, out_fd: u32) -> HostResult {
        sh.charge_host(inst, u64::from(path_len))?;
        let Some(full) = self.resolve_rel(sh, inst.memory(), dir_fd, path_ptr, path_len)? else { return Ok(ERRNO_INVAL) };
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
            self.install(sh, fd, OpenFd::new(FdKind::Dir, &full, !st.read_only, false, Vec::new()));
            set_u32(inst.memory(), u64::from(out_fd), fd as u32)?;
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
                None => self.install(sh, fd, OpenFd::new(FdKind::Device, &full, true, false, Vec::new())),
                Some(t) => {
                    let Some(&desc) = self.table.files.get(&t) else { return Ok(ERRNO_BADF) };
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
        let reader = if trunc { None } else { sh.vfs.open_committed(&full)? };
        let data = if trunc || reader.is_some() { Vec::new() } else { sh.vfs.read_overlay(&full) };
        if trunc {
            let rc = sh.vfs.write_file(&full, Vec::new(), 0o644)?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
        }
        let mut desc = OpenFd::new(FdKind::File, &full, !st.read_only, append, data);
        desc.reader = reader.map(Rc::new);
        self.install(sh, fd, desc);
        set_u32(inst.memory(), u64::from(out_fd), fd as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_fdstat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        let Some(ep) = sh.endpoint(&self.table, fd) else { return Ok(ERRNO_BADF) };
        let kind = ep.kind;
        if !valid(inst.memory(), ptr, 24) {
            return Ok(ERRNO_FAULT);
        }
        let p = u64::from(ptr as u32);
        let mem = inst.memory();
        mem[p as usize..p as usize + 24].fill(0);
        set_u8(mem, p, FILETYPE_UNKNOWN)?;
        set_u16(mem, p + 2, 4)?;
        let rights: u64 = (1 << 27) | if kind != EpKind::Write { 2 } else { 0 } | if kind != EpKind::Read { 64 } else { 0 };
        set_u64(mem, p + 8, rights)?;
        Ok(ERRNO_SUCCESS)
    }

    fn ext_filestat(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32) -> HostResult {
        let Some(&id) = self.table.handles.get(&fd) else { return Ok(ERRNO_BADF) };
        let Some(ep) = sh.nets[self.table.net].endpoints.get(&id) else { return Ok(ERRNO_BADF) };
        let used = ep.queue.len() as u64;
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

    /// `WasiExt.transfer` for a pipe end.
    #[allow(clippy::too_many_arguments)]
    fn ext_transfer(&mut self, sh: &mut Shared, inst: &mut dyn Instance, fd: i32, ptr: i32, count: i32, out: i32, write: bool) -> HostResult {
        sh.charge_host(inst, 0)?;
        let net = self.table.net;
        let id = *self.table.handles.get(&fd).expect("handle");
        let (kind, peer_id) = {
            let ep = sh.nets[net].endpoints.get(&id).expect("endpoint");
            (ep.kind, ep.peer)
        };
        if (write && kind == EpKind::Read) || (!write && kind == EpKind::Write) {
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
        let peer_alive = sh.nets[net].endpoints.contains_key(&peer_id);
        if write && !peer_alive {
            return Ok(ERRNO_PIPE);
        }
        let target = if write { peer_id } else { id };
        let used = sh.nets[net].endpoints.get(&target).expect("endpoint").queue.len() as u64;
        let mut size = total.min(if write { PIPE_CAPACITY - used } else { used });
        if size == 0 && total > 0 && peer_alive {
            return Ok(ERRNO_AGAIN);
        }
        sh.charge_host(inst, size + count as u64 * 8)?;
        let transferred = size;
        let mem = inst.memory();
        let queue = &mut sh.nets[net].endpoints.get_mut(&target).expect("endpoint").queue;
        for (base, len) in vectors {
            if size == 0 {
                break;
            }
            let part = len.min(size);
            let span = &mut mem[base as usize..(base + part) as usize];
            if write {
                queue.extend(span.iter().copied());
            } else {
                for b in span.iter_mut() {
                    *b = queue.pop_front().expect("queued byte");
                }
            }
            size -= part;
        }
        let _ = ERRNO_NOTCONN;
        set_u32(mem, u64::from(out as u32), transferred as u32)?;
        Ok(ERRNO_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    fn posix_spawn(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, path_ptr: i32, path_len: i32, argv: i32, len: i32, actions: i32, count: i32, out: i32) -> HostResult {
        sh.charge_host(inst, 0)?;
        if !(1..=4096).contains(&path_len) || !(0..=65536).contains(&len) || !(0..=256).contains(&count) {
            return Ok(ERRNO_INVAL);
        }
        {
            let mem = inst.memory();
            if !valid(mem, path_ptr, i64::from(path_len)) || !valid(mem, argv, i64::from(len)) || !valid(mem, actions, i64::from(count) * 12) || !valid(mem, out, 4) {
                return Ok(ERRNO_FAULT);
            }
        }
        let net = self.table.net;
        if sh.nets[net].next_pid > 129 {
            return Ok(ERRNO_AGAIN);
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
        let pid = sh.nets[net].next_pid;
        // `table.inherit(pid)`: the slots are copied; every endpoint gains a reference.
        let mut child = Table { files: self.table.files.clone(), handles: self.table.handles.clone(), net, pid, ppid: self.table.pid };
        for id in child.handles.values() {
            sh.nets[net].endpoints.get_mut(id).expect("endpoint").refs += 1;
        }
        let mut env: Option<Vec<(String, String)>> = None;
        let mut cwd: Option<String> = None;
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
                } else {
                    ERRNO_INVAL
                };
                if rc != 0 {
                    return Ok(rc);
                }
            }
            sh.nets[net].next_pid += 1;
            // host.spawn(path, args, child, options)
            if self.depth >= MAX_SPAWN_DEPTH || sh.spawn_count >= MAX_SPAWN_COUNT {
                sh.nets[net].next_pid -= 1;
                return Ok(ERRNO_AGAIN);
            }
            let Some(name) = package_command(&path) else {
                // The runtime runs a program file by its path; posix/v1 proves no such run.
                sh.nets[net].next_pid -= 1;
                return match sh.vfs.stat(&path)? {
                    None => Ok(ERRNO_NOENT),
                    Some(_) => unsupported("wasi_ext.posix_spawn of a program file"),
                };
            };
            let Some(pkg) = sh.package_ref(name).map(String::from) else {
                sh.nets[net].next_pid -= 1;
                return Ok(ERRNO_NOENT);
            };
            let exe = sh.resolve(&pkg, name)?;
            sh.spawn_count += 1;
            let launch = Launch {
                args: args.clone(),
                env: merge_env(&sh.executables[exe].env, env.as_deref().unwrap_or(&self.env)),
                cwd: cwd.clone().unwrap_or_else(|| self.cwd.clone()),
            };
            // The child runs on the inherited table itself; whatever it still holds when it
            // finishes is released below, as `host.spawn(name, args, child)` then `finally`.
            let table = core::mem::replace(&mut child, Table { files: BTreeMap::new(), handles: BTreeMap::new(), net, pid, ppid: self.table.pid });
            let proc = Process::build(launch, table, self.sink, self.depth + 1);
            let (status, finished) = run_child(sh, sp, exe, proc);
            if let Some(finished) = finished {
                child = finished.table;
            }
            // The parent's counter holds what is left also when the child's ending ends the run.
            sh.sync_to(inst);
            let status = match status? {
                Ending::Exit(code) => (code & 255) << 8,
                Ending::Signal(signal) => signal & 0x7f,
            };
            self.children.insert(pid, status);
            set_u32(inst.memory(), u64::from(out as u32), pid as u32)?;
            Ok(ERRNO_SUCCESS)
        })();
        for id in child.handles.values() {
            if sh.nets[net].endpoints.contains_key(id) {
                sh.nets[net].release(*id);
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn proc_spawn(&mut self, sh: &mut Shared, sp: &mut dyn Spawner, inst: &mut dyn Instance, req_ptr: u32, req_len: u32, out_ptr: u32, out_cap: u32) -> HostResult {
        if self.depth >= MAX_SPAWN_DEPTH || sh.spawn_count >= MAX_SPAWN_COUNT {
            return self.write_out(inst, b"{\"ok\":false,\"code\":\"proc:spawn_limit\"}".to_vec(), out_ptr, out_cap);
        }
        let req = parse_json(&read_str(inst.memory(), req_ptr, req_len)?)?;
        if req == Json::Null {
            return fault("TypeError: Cannot read properties of null");
        }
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
            (Some(Json::Str(b)), _) => base64_decode(b).ok_or_else(|| Stop::Fault(String::from("SCHEMA_INVALID: Base64 text is malformed")))?,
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
        let (ending, _) = run_child(sh, sp, exe, child);
        sh.sync_to(inst);
        // A child stopped by a signal exits as a shell reports it: 128 plus the signal.
        let (code, signal) = match ending? {
            Ending::Exit(code) => (code, String::new()),
            Ending::Signal(signal) => (128 + signal, alloc::format!(",\"signal\":{signal}")),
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

/// How a child ended, as its parent sees it.
enum Ending {
    Exit(i32),
    Signal(i32),
}

/// Run `executables[exe]` as `child` within its program's budget (`runSingleWasmInstance` of a
/// child): a child that used its own budget stops with `SIGXCPU`, and its parent pays exactly
/// that budget. Any other ending of the run passes on.
fn run_child(sh: &mut Shared, sp: &mut dyn Spawner, exe: usize, child: Process) -> (Result<Ending, Stop>, Option<Process>) {
    let max_fuel = sh.executables[exe].limits.max_fuel;
    let parent = sh.enter(max_fuel);
    let own = sh.budget.own;
    let (ended, finished) = sp.spawn(sh, exe, child);
    sh.budget = parent;
    let ending = match ended {
        Ok(code) => Ok(Ending::Exit(code)),
        Err(Stop::FuelLimit) if own => Ok(Ending::Signal(SIGXCPU)),
        Err(stop) => Err(stop),
    };
    (ending, finished)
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
