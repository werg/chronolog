//! Reference engine: a job of `wasmi` instances, run by the rules of `ProcessSchedule` as the runtime runs it
//! (`runJob`, docs/WASI_PROCESSES.md).
//!
//! What proofs are compared with (feature `reference`). A process that waits
//! or starts another stops at that call (`call_resumable`) and goes on from it. The engine cannot copy a stopped
//! instance, so a forked process runs its parent's program from the start, with the answers its parent got, up to the
//! `fork`: the same instructions give it the same memory and the same frames.
//!
//! The threads of a process (docs/THREADS.md) are stopped calls in one instance. Each has the globals of its own, which
//! take their place there while it runs. A forked process repeats their turns too, as they came.

use crate::memory::Mem;
use crate::host::{depth_inside, Instance, Process, Shared, Spawner, Stop, Turn, SIGCHLD, SIGXCPU};
use crate::admission::{constant, sections};
use crate::meter::{encode_u32, Rejected, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH, WASM_TURN_END_GLOBAL_EXPORT, WASM_TURN_TABLE_EXPORT};
use crate::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use crate::statement::{Invocation, ModuleIdentity};
use crate::{classify, conclude, setup, End};
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;
use wasmi::{
    AsContextMut, Caller, CompilationMode, Config, Engine, Error, Extern, ExternType, Func, FuncType, Global, Linker, Memory, Module, ResumableCall,
    Instance as Linked, Nullable, Ref, ResumableCallHostTrap, Store, TrapCode, Val, ValType,
};

const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;
/// What a process that repeats its parent's steps may use: they are paid for.
const REPEATED_FUEL: i64 = i64::MAX / 2;

/// Why a program leaves its engine in a call.
#[derive(Debug)]
enum HostStop {
    By(Stop),
    /// Its turn is over, between two instructions.
    Over,
    /// It repeats its parent's steps, and the next is another thread's. This one goes on with the answer, or with the call.
    Turned(Option<u32>),
}
impl fmt::Display for HostStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl wasmi::errors::HostError for HostStop {}

/// A program the engine compiled.
struct Program {
    module: Module,
    segments_fit: bool,
    /// Whether this is a dynamically-linked main (`env.{dlopen,...}`).
    dynamic: bool,
    max_memory_bytes: u64,
    /// The runtime may have to run it whole (`may_run_whole`).
    whole: bool,
    forks: bool,
    /// The exports that name the globals each thread has of its own, for a program that starts threads.
    globals: Vec<String>,
}

impl Program {
    fn starts(&self) -> bool {
        matches!(self.module.get_export("_start"), Some(ExternType::Func(_)))
    }
}

struct Ctx {
    engine: Engine,
    /// Child programs by executable index (`Err` when the rewriter rejected one).
    programs: RefCell<BTreeMap<usize, Result<Rc<Program>, Stop>>>,
}

impl Ctx {
    fn compile(&self, bytes: &[u8], memory: u64, child: bool) -> Result<Rc<Program>, Stop> {
        let admitted = crate::admission::admit(bytes, memory)?;
        let compile = |bytes: &[u8]| Module::new(&self.engine, bytes).map_err(|e| Stop::Fault(alloc::format!("ENGINE_COMPILE: {e}")));
        let calls = |module: &Module, name: &str| module.imports().any(|i| i.module() == "wasi_ext" && i.name() == name);
        let mut metered = admitted.metered.bytes;
        let asks = crate::admission::asks(bytes, admitted.dynamic, child);
        let whole = asks.is_none();
        let asks = asks.filter(|asks| !asks.is_empty());
        if let Some(asks) = &asks {
            let linking = if admitted.dynamic { crate::meter::LinkingMode::Main } else { crate::meter::LinkingMode::None };
            metered = crate::meter::instrument_asking(bytes, memory, linking, asks).map_err(|Rejected(why)| Stop::Fault(alloc::format!("ASKS: {why}")))?.bytes;
        }
        let mut module = compile(&metered)?;
        let mut globals = Vec::new();
        if calls(&module, "thread_start") {
            let (shared, names) = share_globals(&metered).map_err(|Rejected(why)| Stop::Fault(alloc::format!("GLOBALS: {why}")))?;
            (module, globals) = (compile(&shared)?, names);
        }
        let forks = calls(&module, "fork");
        Ok(Rc::new(Program {
            module,
            segments_fit: admitted.segments_fit,
            dynamic: admitted.dynamic,
            max_memory_bytes: memory,
            whole,
            forks,
            globals,
        }))
    }
    fn child(&self, sh: &Shared, exe: usize) -> Result<Rc<Program>, Stop> {
        let of = &sh.executables[exe];
        self.programs.borrow_mut().entry(exe).or_insert_with(|| self.compile(&of.module, sh.program_memory(&of.limits), true)).clone()
    }
}

/// A host call as the program made it.
#[derive(Clone)]
struct Call {
    module: Arc<str>,
    field: Arc<str>,
    args: Vec<u64>,
}

/// What a program that can fork did with its host so far, for its copy to repeat.
enum Step {
    /// A host call's answer, and what it wrote into the program's memory. `stopped`: it stopped there, so another thread may
    /// have run before it went on.
    Answer { value: u32, writes: Vec<(usize, Vec<u8>)>, stopped: bool },
    /// What others had written into the memory that they share, taken as a turn began. `in_call`: which goes on in a call without an answer.
    Taken { writes: Vec<(usize, Vec<u8>)>, in_call: bool },
    /// The call it is in starts a thread.
    Starts { tid: u32, arg: u32 },
    /// Its turn was over between two calls, where it had used so much fuel since the step before.
    Over { used: i64 },
    /// The thread that runs is another one from here on.
    Turns(u32),
    /// The thread that ran has ended.
    Ended,
    /// The process is a copy from here on, with the one thread that called.
    Copied(u32),
}

/// What a forked process repeats: its parent's steps, and then its own of the `fork`.
struct Repeat {
    steps: Vec<Rc<Step>>,
    next: usize,
}

impl Repeat {
    fn turns(&self) -> Option<u32> {
        match self.steps.get(self.next).map(|step| &**step) {
            Some(Step::Turns(tid)) => Some(*tid),
            _ => None,
        }
    }
}

/// How a thread goes on from the call it stopped at.
enum GoesOn {
    With(u32),
    /// It makes the call again.
    Makes(Call),
    /// It repeats the step that is next then.
    Repeats,
}

struct Thread {
    /// What `wasi_thread_start` is called with; `None` for the one that runs `_start`.
    arg: Option<u32>,
    /// The call it stopped at, once it has begun.
    at: Option<(ResumableCallHostTrap, GoesOn)>,
    globals: Vec<Val>,
}

struct Data {
    process: Option<Process>,
    /// The job's state, while this process runs.
    shared: Option<Shared>,
    memory: Option<Memory>,
    fuel: Option<Global>,
    /// How deep its calls are.
    depth: Option<Global>,
    ctx: Rc<Ctx>,
    /// The call it stopped in to make it again.
    again: Option<Call>,
    /// The steps so far of a program that can fork.
    steps: Option<Vec<Rc<Step>>>,
    repeat: Option<Repeat>,
    /// The thread that runs or did last, 0 once that has ended, and what it was started with.
    tid: u32,
    arg: Option<u32>,
    /// The others.
    threads: BTreeMap<u32, Thread>,
    /// What each thread has of its own, the depth of its calls last. None for a program that starts no threads.
    globals: Vec<Global>,
    /// In each module of the process: the fuel at which it asks whether its turn is over.
    turn_ends: Vec<Global>,
    /// The fuel with which the program went on after the last step.
    from: i64,
    /// The program's `wasi_thread_start`.
    entry: Option<Func>,
    whole: bool,
    /// Dynamic linker runtime for a `dylink.0` main program.
    dylink: Option<crate::dylink::runtime::DynamicLinkRuntime>,
}

impl Data {
    /// Whether the host has called what runs: a library's constructor, say.
    fn is_called(&self) -> bool {
        self.dylink.as_ref().is_some_and(|dl| dl.is_calling())
    }
}

fn dl_call_dlopen(caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]) -> Result<(), Error> {
    crate::dylink::runtime::call_dl(caller, "dlopen", params, results)
}
fn dl_call_dlsym(caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]) -> Result<(), Error> {
    crate::dylink::runtime::call_dl(caller, "dlsym", params, results)
}
fn dl_call_dlclose(caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]) -> Result<(), Error> {
    crate::dylink::runtime::call_dl(caller, "dlclose", params, results)
}
fn dl_call_dlerror(caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]) -> Result<(), Error> {
    crate::dylink::runtime::call_dl(caller, "dlerror", params, results)
}
fn dl_call_dl_param_counts(caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]) -> Result<(), Error> {
    crate::dylink::runtime::call_dl(caller, "dl_param_counts", params, results)
}

impl crate::dylink::runtime::DlStoreData for Data {
    fn dl_take_state(&mut self) -> (Shared, Process, crate::dylink::runtime::DynamicLinkRuntime) {
        (
            self.shared.take().expect("shared"),
            self.process.take().expect("process"),
            self.dylink.take().expect("dylink"),
        )
    }
    fn dl_put_state(&mut self, sh: Shared, proc: Process, dl: crate::dylink::runtime::DynamicLinkRuntime) {
        self.shared = Some(sh);
        self.process = Some(proc);
        self.dylink = Some(dl);
    }
    fn dl_engine(&self) -> Engine {
        self.ctx.engine.clone()
    }
    fn dl_make_host_error(stop: Stop) -> Error {
        Error::host(HostStop::By(stop))
    }
    fn dl_left(e: Error) -> Error {
        let call = match e.downcast_ref::<HostStop>() {
            Some(HostStop::By(Stop::Turn(how))) => match **how {
                Turn::Fork { .. } => "fork",
                Turn::Start { .. } => "posix_spawn",
                _ => "wait",
            },
            _ => return e,
        };
        Error::host(HostStop::By(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop"))))
    }
    fn dl_loaded(caller: &mut Caller<'_, Self>, instance: &Linked) {
        lets_ask(caller, instance);
    }
    fn dl_alone(caller: &mut Caller<'_, Self>, end: Option<i64>) -> i64 {
        let was = match caller.data().turn_ends.first().map(|g| g.get(&*caller)) {
            Some(Val::I64(end)) => end,
            _ => -1,
        };
        Within(caller).set_turn_end(end.unwrap_or(-1));
        was
    }
    fn dl_dl_import_handler(name: &'static str) -> fn(Caller<'_, Self>, &[Val], &mut [Val]) -> Result<(), Error> {
        match name {
            "dlopen" => dl_call_dlopen,
            "dlsym" => dl_call_dlsym,
            "dlclose" => dl_call_dlclose,
            "dlerror" => dl_call_dlerror,
            "dl_param_counts" => dl_call_dl_param_counts,
            _ => unreachable!("unknown dl function {name}"),
        }
    }
}

impl Data {
    fn step(&mut self, step: Step) {
        if let Some(steps) = &mut self.steps {
            steps.push(Rc::new(step));
        }
    }
    fn taken(&mut self, writes: Vec<(usize, Vec<u8>)>, in_call: bool) {
        if !writes.is_empty() {
            self.step(Step::Taken { writes, in_call });
        }
    }
}

/// A thread begins with a copy of the globals, in no call.
fn begin<C: AsContextMut<Data = Data>>(at: &mut C, tid: u32, arg: u32) {
    let of = at.as_context().data().globals.clone();
    let mut globals: Vec<Val> = of.iter().map(|g| g.get(&*at)).collect();
    if let Some(depth) = globals.last_mut() {
        *depth = Val::I32(0);
    }
    at.as_context_mut().data_mut().threads.insert(tid, Thread { arg: Some(arg), at: None, globals });
}

/// Has each global that a program changes exported, but the three of the metering, which come last. Their exports' names.
fn share_globals(metered: &[u8]) -> Result<(Vec<u8>, Vec<String>), Rejected> {
    let (mut names, mut entries) = (Vec::new(), Vec::new());
    let mut out = metered[..8].to_vec();
    for (id, mut r) in sections(metered)? {
        let mut body = r.bytes.to_vec();
        if id == 6 {
            let n = r.u32()?;
            for i in 0..n {
                r.byte()?;
                let changes = r.byte()? == 1;
                constant(&mut r, &[])?;
                if changes && i + 3 < n {
                    let name = alloc::format!("__chronolog_global_{i}");
                    encode_u32(&mut entries, name.len() as u32);
                    entries.extend_from_slice(name.as_bytes());
                    entries.push(3);
                    encode_u32(&mut entries, i);
                    names.push(name);
                }
            }
        } else if id == 7 {
            let n = r.u32()?;
            body.clear();
            encode_u32(&mut body, n + names.len() as u32);
            body.extend_from_slice(&r.bytes[r.pos..]);
            body.append(&mut entries);
        }
        out.push(id);
        encode_u32(&mut out, body.len() as u32);
        out.append(&mut body);
    }
    Ok((out, names))
}

/// The program's memory and fuel, from within a call or from outside.
struct Within<'a, C>(&'a mut C);

impl<C: AsContextMut<Data = Data>> Within<'_, C> {
    fn memory(&mut self) -> &mut [u8] {
        match self.0.as_context().data().memory {
            Some(m) => m.data_mut(&mut *self.0),
            None => &mut [],
        }
    }
}

impl<C: AsContextMut<Data = Data>> Instance for Within<'_, C> {
    fn memory(&mut self) -> Mem<'_> {
        Mem::Here(self.memory())
    }
    fn fuel(&mut self) -> i64 {
        match self.0.as_context().data().fuel.map(|g| g.get(&*self.0)) {
            Some(Val::I64(v)) => v,
            _ => 0,
        }
    }
    fn set_fuel(&mut self, value: i64) {
        if let Some(g) = self.0.as_context().data().fuel {
            let _ = g.set(&mut *self.0, Val::I64(value));
        }
    }
    fn set_turn_end(&mut self, fuel: i64) {
        for end in self.0.as_context().data().turn_ends.clone() {
            let _ = end.set(&mut *self.0, Val::I64(fuel));
        }
    }
    fn has_threads(&mut self) -> Result<bool, Stop> {
        let store = self.0.as_context();
        let data = store.data();
        if data.entry.is_some() && data.whole {
            return Err(Stop::Unsupported("wasi_ext.thread_start of a program that cannot stop".to_string()));
        }
        Ok(data.entry.is_some() && !data.is_called())
    }
    fn stays(&mut self) -> bool {
        let store = self.0.as_context();
        store.data().whole || store.data().is_called()
    }
    fn start_thread(&mut self, tid: u32, arg: u32) {
        begin(self.0, tid, arg);
        self.0.as_context_mut().data_mut().step(Step::Starts { tid, arg });
    }
    fn call_depth(&mut self) -> Result<u64, Stop> {
        let data = self.0.as_context();
        if data.data().is_called() {
            return depth_inside();
        }
        match data.data().depth.map(|g| g.get(&*self.0)) {
            Some(Val::I32(units)) => Ok(units as u32 as u64),
            _ => Err(Stop::Fault("LINK: missing depth global".to_string())),
        }
    }
}

struct WasmiSpawner {
    ctx: Rc<Ctx>,
}

impl Spawner for WasmiSpawner {
    fn starts(&mut self, sh: &Shared, exe: usize) -> Result<bool, Stop> {
        match self.ctx.child(sh, exe) {
            Ok(program) => Ok(program.segments_fit && program.starts()),
            Err(Stop::ModuleRejected) => Ok(false),
            Err(stop) => Err(stop),
        }
    }
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        let program = self.ctx.child(sh, exe)?;
        let (result, owned) = run_job(&self.ctx, core::mem::take(sh), program, child, caller);
        *sh = owned;
        result
    }
}

/// Makes `call`, and keeps its answer if the program may fork.
fn make<C: AsContextMut<Data = Data>>(at: &mut C, call: &Call) -> Result<u32, Stop> {
    let mut store = at.as_context_mut();
    let data = store.data_mut();
    let mut process = data.process.take().expect("process");
    let mut shared = data.shared.take().expect("shared");
    let (mut spawner, keeps) = (WasmiSpawner { ctx: data.ctx.clone() }, data.steps.is_some());
    let mut inst = Within(at);
    let before = keeps.then(|| inst.memory().to_vec());
    let result = process.call(&mut shared, &mut spawner, &mut inst, &call.module, &call.field, &call.args);
    let writes = match (&before, &result) {
        (Some(before), Ok(_)) => written(before, inst.memory()),
        _ => Vec::new(),
    };
    let mut store = at.as_context_mut();
    let data = store.data_mut();
    (data.process, data.shared) = (Some(process), Some(shared));
    match &result {
        Ok(value) => data.step(Step::Answer { value: *value, writes, stopped: false }),
        Err(Stop::Turn(how)) if **how == Turn::Again => data.again = Some(call.clone()),
        Err(_) => {}
    }
    result
}

/// What a call gives a forked process that repeats its parent's steps; `None`: it repeats none any more.
fn repeated<C: AsContextMut<Data = Data>>(at: &mut C) -> Option<Result<u32, HostStop>> {
    loop {
        let mut store = at.as_context_mut();
        let data = store.data_mut();
        let repeat = data.repeat.as_mut()?;
        let step = repeat.steps[repeat.next].clone();
        if !matches!(*step, Step::Turns(_)) {
            repeat.next += 1;
        }
        match &*step {
            Step::Turns(_) => return Some(Err(HostStop::Turned(None))),
            Step::Over { .. } => unreachable!("no call"),
            Step::Starts { tid, arg } => begin(at, *tid, *arg),
            Step::Copied(pid) => {
                data.threads.clear();
                data.tid = *pid;
            }
            Step::Taken { writes, .. } => write(at, writes),
            // In a call: `thread_exit`
            Step::Ended => return Some(Err(HostStop::By(Stop::Turn(alloc::boxed::Box::new(Turn::Ended))))),
            Step::Answer { value, writes, stopped } => {
                write(at, writes);
                if *stopped {
                    take_again(at, false);
                }
                let repeat = at.as_context_mut().data_mut().repeat.as_ref().map(|r| (r.next == r.steps.len(), r.turns().is_some()));
                let (done, turns) = repeat.expect("steps to repeat");
                let mut inst = Within(at);
                if done {
                    let mut shared = inst.0.as_context_mut().data_mut().shared.take().expect("shared");
                    let pid = inst.0.as_context().data().tid as i32;
                    shared.sync_to(&mut inst);
                    let taken = shared.take_shared(pid, &mut inst).map(|all| copied(inst.memory(), all));
                    shared.begin_turn(&mut inst);
                    let mut store = at.as_context_mut();
                    let data = store.data_mut();
                    data.shared = Some(shared);
                    data.steps = data.repeat.take().map(|r| r.steps);
                    match taken {
                        Ok(writes) => data.taken(writes, false),
                        Err(stop) => return Some(Err(HostStop::By(stop))),
                    }
                }
                return Some(if *stopped && turns { Err(HostStop::Turned(Some(*value))) } else { Ok(*value) });
            }
        }
    }
}

fn write<C: AsContextMut<Data = Data>>(at: &mut C, writes: &[(usize, Vec<u8>)]) {
    let mut inst = Within(at);
    for (from, bytes) in writes {
        inst.memory()[*from..*from + bytes.len()].copy_from_slice(bytes);
    }
}

fn copied(memory: &[u8], all: Vec<core::ops::Range<usize>>) -> Vec<(usize, Vec<u8>)> {
    all.into_iter().map(|of| (of.start, memory[of].to_vec())).collect()
}

/// A turn that begins here takes what its parent's took. `in_call`: also if that goes on in a call.
fn take_again<C: AsContextMut<Data = Data>>(at: &mut C, in_call: bool) {
    loop {
        let mut store = at.as_context_mut();
        let repeat = store.data_mut().repeat.as_mut().expect("steps to repeat");
        let Some(step) = repeat.steps.get(repeat.next).cloned() else { return };
        let Step::Taken { writes, in_call: its } = &*step else { return };
        if *its && !in_call {
            return;
        }
        repeat.next += 1;
        write(at, writes);
    }
}

/// The runs of bytes that differ. A host call never grows the memory.
fn written(before: &[u8], after: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut runs = Vec::new();
    for (page, (was, is)) in before.chunks(COPY_PAGE).zip(after.chunks(COPY_PAGE)).enumerate() {
        if was == is {
            continue;
        }
        let first = was.iter().zip(is).position(|(a, b)| a != b).expect("a difference");
        let last = was.iter().zip(is).rposition(|(a, b)| a != b).expect("a difference");
        runs.push((page * COPY_PAGE + first, is[first..=last].to_vec()));
    }
    runs
}

pub fn config() -> Config {
    let mut c = Config::default();
    c.wasm_mutable_global(true)
        .wasm_sign_extension(true)
        .wasm_saturating_float_to_int(true)
        .wasm_multi_value(true)
        .wasm_bulk_memory(true)
        .wasm_reference_types(true)
        .wasm_simd(true)
        .wasm_relaxed_simd(false)
        .wasm_multi_memory(false)
        .wasm_tail_call(false)
        .wasm_extended_const(true)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false)
        .floats(true)
        .consume_fuel(false)
        .compilation_mode(CompilationMode::LazyTranslation)
        // The injected depth meter ends a program first. The engine's own limit is no outcome of the program's (`enter`)
        .set_max_recursion_depth(WASM_MAX_CALL_DEPTH as usize + 64)
        .set_max_stack_height(64 * 1024 * 1024);
    c
}

/// Execute the invocation's root `module` (original bytes): identify it, meter it, run it and
/// every process it starts. Returns the journal, or an error when the runtime would not
/// report an outcome.
pub fn run(inv: Invocation, module: &[u8]) -> Result<crate::Finished, String> {
    let id = ModuleIdentity { module: crate::cas::blob_dag_hash(module) };
    let max_memory = inv.program_memory();
    let (header, mut sh, launch, stdin) = setup(inv)?;
    let ctx = Rc::new(Ctx { engine: Engine::new(&config()), programs: RefCell::new(BTreeMap::new()) });
    let program = match ctx.compile(module, max_memory, false) {
        Ok(program) => program,
        Err(stop) => return conclude(&header, &id, &mut sh, None, Err(stop)),
    };
    let root = crate::root_process(&mut sh, launch, stdin);
    let sink = root.sink;
    let (result, mut sh) = run_job(&ctx, sh, program, root, None);
    let result = result.and_then(|end| match end.signal {
        None => Ok(end.exit_code),
        Some(sig) if sig == SIGXCPU => Err(Stop::FuelLimit),
        Some(sig) => {
            sh.root_signal = Some(sig);
            Ok(128 + sig)
        }
    });
    conclude(&header, &id, &mut sh, Some(sink), result)
}

/// One step of a sliced job executed by the reference engine (`run_slices`).
#[derive(Clone, Debug)]
pub struct ReferenceSlice {
    pub index: u64,
    pub fuel: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub suspended: bool,
    pub exit_code: Option<i32>,
    pub host_state: Option<crate::state_format::HostProcessState>,
    pub memory_bytes: u64,
}

/// Executes a single-process job step by step across `quantum_fuel` boundaries using the exact
/// `stops::asks` stop sites and `WASM_TURN_END_GLOBAL_EXPORT` check, returning every slice's
/// delta outputs, fuel, and canonical `HostProcessState`. `posix`: with what no proof of a slice has yet (`Shared::as_slices_prove`).
pub fn run_slices(inv: Invocation, module: &[u8], quantum_fuel: u64, posix: bool) -> Result<Vec<ReferenceSlice>, String> {
    if quantum_fuel == 0 {
        return Err(String::from("quantum_fuel must be positive"));
    }
    let max_memory = inv.program_memory();
    let (_header, mut sh, mut launch, stdin) = setup(inv)?;
    if !posix {
        sh.as_slices_prove();
    }
    if !launch.env.iter().any(|(k, _)| k == "HOME") {
        launch.env.push((String::from("HOME"), String::from("/tmp")));
    }
    let ctx = Rc::new(Ctx { engine: Engine::new(&config()), programs: RefCell::new(BTreeMap::new()) });
    // Lower Wasm exceptions first (matching `compileWasmContinuation` / `wasi-proc-v3.ts`), then admit + instrument with stop sites.
    let is_dyn = crate::admission::is_dynamic_main(module);
    let init_linking = if is_dyn { crate::meter::LinkingMode::Main } else { crate::meter::LinkingMode::None };
    let lowered_exn = crate::exceptions::lower_exceptions(module, init_linking)
        .map_err(|Rejected(why)| alloc::format!("LOWER_EXN: {why}"))?;
    let module = lowered_exn.as_ref();
    let admitted = crate::admission::admit(module, max_memory).map_err(|s| alloc::format!("{s:?}"))?;
    let linking = if admitted.dynamic { crate::meter::LinkingMode::Main } else { crate::meter::LinkingMode::None };
    let asks = crate::stops::asks_job(module).map_err(|why| alloc::format!("STOPS: {why}"))?;
    let metered = crate::meter::instrument_asking(module, max_memory, linking, &asks)
        .map_err(|Rejected(why)| alloc::format!("ASKS: {why}"))?
        .bytes;
    let compiled_mod = Module::new(&ctx.engine, &metered).map_err(|e| alloc::format!("ENGINE_COMPILE: {e}"))?;
    let program = Rc::new(Program {
        module: compiled_mod,
        segments_fit: admitted.segments_fit,
        dynamic: admitted.dynamic,
        max_memory_bytes: max_memory,
        whole: false,
        forks: false,
        globals: Vec::new(),
    });

    sh.vfs.tmp_next_ino = Some(crate::host::TMP_FIRST_INO);
    let mut root = crate::root_process(&mut sh, launch, stdin);
    root.runs_in_slices(&mut sh);
    let sink = root.sink;
    sh.schedule = ProcessSchedule::default();
    let mut job = Job { ctx: ctx.clone(), sh, procs: BTreeMap::from([(1, JobProcess::new(program, None, root))]), caller: None };
    let mut slices = Vec::new();
    let mut index = 0u64;

    loop {
        let fuel_before = job.sh.used();
        let left_now = job.sh.remaining() as i64;
        job.sh.quantum_floor = Some((left_now - quantum_fuel as i64).max(0));
        job.sh.slice_stopped = false;

        let ended = loop {
            match job.sh.next() {
                Pick::Done(end) => break Some(Ok(end)),
                Pick::Deadlock => break Some(Err(Stop::Deadlock)),
                Pick::Run(pid, tid) => {
                    if let Err(stop) = job.turn(pid, tid) {
                        break Some(Err(stop));
                    }
                    if job.sh.slice_stopped {
                        break None;
                    }
                }
            }
        };

        index += 1;
        let fuel_used = job.sh.used().saturating_sub(fuel_before);
        let (stdout, stderr) = job.sh.take_sink_delta(sink);
        match ended {
            None => {
                // Suspended cleanly at a quantum stop boundary: snapshot canonical host state
                let proc = job.procs.get_mut(&1).ok_or("root process missing at slice stop")?;
                let live = proc.live.as_mut().ok_or("root live instance missing")?;
                let memory_bytes = live.memory_bytes();
                let link_state = live.store.data().dylink.as_ref().and_then(|dl| dl.snapshot_link_state(&live.store));
                let host_state = live.process().snapshot_host_state(&job.sh, link_state).map_err(String::from)?;
                slices.push(ReferenceSlice {
                    index,
                    fuel: fuel_used,
                    stdout,
                    stderr,
                    suspended: true,
                    exit_code: None,
                    host_state: Some(host_state),
                    memory_bytes,
                });
            }
            Some(Ok(end)) => {
                slices.push(ReferenceSlice {
                    index,
                    fuel: fuel_used,
                    stdout,
                    stderr,
                    suspended: false,
                    exit_code: Some(end.signal.map_or(end.exit_code, |s| 128 + s)),
                    host_state: None,
                    memory_bytes: 0,
                });
                break;
            }
            Some(Err(stop)) => return Err(alloc::format!("slice {index} failed: {stop:?}")),
        }
    }
    Ok(slices)
}

/// One process of a job.
struct JobProcess {
    program: Rc<Program>,
    budget: Option<usize>,
    /// Until it runs.
    process: Option<Process>,
    repeat: Option<Repeat>,
    live: Option<Live>,
}

struct Live {
    store: Store<Data>,
    start: Option<Func>,
    depth: Option<Global>,
    grow: Option<Global>,
    /// The call at which the thread that runs or did last stopped (`Thread`).
    at: Option<(ResumableCallHostTrap, GoesOn)>,
}

impl JobProcess {
    fn new(program: Rc<Program>, budget: Option<usize>, process: Process) -> Self {
        Self { program, budget, process: Some(process), repeat: None, live: None }
    }
    fn into_process(mut self) -> Option<Process> {
        self.live.as_mut().and_then(|l| l.store.data_mut().process.take()).or(self.process)
    }
}

impl Live {
    fn inst(&mut self) -> Within<'_, Store<Data>> {
        Within(&mut self.store)
    }
    fn memory_bytes(&mut self) -> u64 {
        self.inst().memory().len() as u64
    }
    fn process(&mut self) -> &mut Process {
        self.store.data_mut().process.as_mut().expect("process")
    }
    fn trap(&self) -> End {
        let read = |g: Option<Global>| match g.map(|g| g.get(&self.store)) {
            Some(Val::I32(v)) => i64::from(v),
            _ => 0,
        };
        End::Trap { depth: read(self.depth), grow_refused: read(self.grow) != 0 }
    }
    /// The call it stopped at is answered.
    fn answer(&mut self, value: u32, writes: Vec<(usize, Vec<u8>)>) {
        let memory = self.inst().0.data().memory;
        if let Some(m) = memory {
            for (from, bytes) in &writes {
                m.data_mut(&mut self.store)[*from..*from + bytes.len()].copy_from_slice(bytes);
            }
        }
        self.store.data_mut().step(Step::Answer { value, writes, stopped: true });
        self.at.as_mut().expect("a call").1 = GoesOn::With(value);
    }
    /// The thread `tid` runs next: its globals take the place of those of the one that did.
    fn turn_to(&mut self, tid: u32) {
        if self.store.data().tid == tid {
            return;
        }
        let globals = self.store.data().globals.clone();
        let were = globals.iter().map(|g| g.get(&self.store)).collect();
        let data = self.store.data_mut();
        data.step(Step::Turns(tid));
        let next = data.threads.remove(&tid).expect("a thread");
        let (was, arg) = (core::mem::replace(&mut data.tid, tid), core::mem::replace(&mut data.arg, next.arg));
        let at = core::mem::replace(&mut self.at, next.at);
        if was != 0 {
            data.threads.insert(was, Thread { arg, at, globals: were });
        }
        for (global, value) in globals.iter().zip(next.globals) {
            global.set(&mut self.store, value).expect("a global of the program");
        }
    }
}

fn instantiate(ctx: &Rc<Ctx>, proc: &mut JobProcess, tid: u32) -> Result<Live, Stop> {
    let program = &proc.program;
    if !program.segments_fit {
        return Err(Stop::Trapped);
    }
    let mut store = Store::new(
        &ctx.engine,
        Data {
            process: proc.process.take(),
            shared: None,
            memory: None,
            fuel: None,
            depth: None,
            ctx: ctx.clone(),
            again: None,
            steps: program.forks.then(|| Vec::from([Rc::new(Step::Turns(tid))])),
            // Its first step says which thread began
            tid: proc.repeat.as_mut().map_or(tid, |r| {
                let first = r.turns().expect("the first thread");
                r.next = 1;
                first
            }),
            repeat: proc.repeat.take(),
            arg: None,
            threads: BTreeMap::new(),
            globals: Vec::new(),
            turn_ends: Vec::new(),
            from: 0,
            entry: None,
            whole: program.whole,
            dylink: None,
        },
    );
    let mut linker = <Linker<Data>>::new(store.engine());
    let mut linked: BTreeMap<(&str, &str), FuncType> = BTreeMap::new();
    for import in program.module.imports() {
        let (module, field) = (import.module(), import.name());
        let ExternType::Func(ty) = import.ty() else {
            return Err(Stop::Fault(alloc::format!("LinkError: non-function import {module}.{field}")));
        };
        // A module may import one function twice
        if let Some(before) = linked.insert((module, field), ty.clone()) {
            if before != *ty {
                return Err(Stop::Unsupported(alloc::format!("{module}.{field}, imported with two types,")));
            }
            continue;
        }
        if program.dynamic && module == "env" && crate::dylink::is_dl_import(field) {
            let static_name = match field {
                "dlopen" => "dlopen",
                "dlsym" => "dlsym",
                "dlclose" => "dlclose",
                "dlerror" => "dlerror",
                "dl_param_counts" => "dl_param_counts",
                _ => unreachable!(),
            };
            linker
                .func_new(module, field, ty.clone(), <Data as crate::dylink::runtime::DlStoreData>::dl_dl_import_handler(static_name))
                .map_err(|e| Stop::Fault(alloc::format!("LINK: {e}")))?;
            continue;
        }
        if program.dynamic && module == "wasi_snapshot_preview1" && crate::calls::call_params(module, field).is_none() {
            linker
                .func_new(module, field, ty.clone(), |_caller: Caller<'_, Data>, _params: &[Val], results: &mut [Val]| {
                    if let Some(slot) = results.first_mut() {
                        *slot = Val::I32(52); // ERRNO_NOSYS (completeWasiImports)
                    }
                    Ok(())
                })
                .map_err(|e| Stop::Fault(alloc::format!("LINK: {e}")))?;
            continue;
        }
        let (m, f): (Arc<str>, Arc<str>) = (module.into(), field.into());
        linker
            .func_new(module, field, ty.clone(), move |mut caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]| {
                let value = match repeated(&mut caller) {
                    Some(answer) => answer.map_err(Error::host)?,
                    None => {
                        let args = params
                            .iter()
                            .map(|v| match v {
                                Val::I32(x) => u64::from(*x as u32),
                                Val::I64(x) => *x as u64,
                                _ => 0,
                            })
                            .collect();
                        make(&mut caller, &Call { module: m.clone(), field: f.clone(), args }).map_err(|stop| Error::host(HostStop::By(stop)))?
                    }
                };
                if let Some(slot) = results.first_mut() {
                    *slot = Val::I32(value as i32);
                }
                goes_on(&mut caller);
                Ok(())
            })
            .map_err(|e| Stop::Fault(alloc::format!("LINK: {e}")))?;
    }
    let instance = linker.instantiate_and_start(&mut store, &program.module).map_err(|e| Stop::Fault(alloc::format!("INSTANTIATE: {e}")))?;
    let memory = instance.get_memory(&store, "memory");
    let fuel = instance.get_global(&store, WASM_FUEL_GLOBAL_EXPORT);
    let depth = instance.get_global(&store, WASM_DEPTH_GLOBAL_EXPORT);
    let grow = instance.get_global(&store, WASM_GROW_REFUSED_GLOBAL_EXPORT);
    (store.data_mut().memory, store.data_mut().fuel, store.data_mut().depth) = (memory, fuel, depth);
    lets_ask(&mut store, &instance);
    if let Some(d) = depth {
        let _ = d.set(&mut store, Val::I32(0));
    }
    if program.dynamic {
        let mem = memory.ok_or_else(|| Stop::ModuleRejected)?;
        let table = instance.get_table(&store, "__indirect_function_table").ok_or_else(|| Stop::ModuleRejected)?;
        let fuel_g = fuel.ok_or_else(|| Stop::Fault("LINK: missing fuel global".into()))?;
        let depth_g = depth.ok_or_else(|| Stop::Fault("LINK: missing depth global".into()))?;
        let grow_g = grow.ok_or_else(|| Stop::Fault("LINK: missing grow global".into()))?;
        let exn_g = instance.get_global(&store, crate::dylink::WASM_EXCEPTION_GLOBAL);
        let table_len = table.size(&store) as u32;
        store.data_mut().dylink = Some(crate::dylink::runtime::DynamicLinkRuntime::new(
            instance,
            mem,
            table,
            fuel_g,
            depth_g,
            grow_g,
            exn_g,
            table_len,
            program.max_memory_bytes,
        ));
    }
    let function = |name| match instance.get_export(&store, name) {
        Some(Extern::Func(f)) => Some(f),
        _ => None,
    };
    let (start, entry) = (function("_start"), function("wasi_thread_start"));
    let mut globals: Vec<Global> = program.globals.iter().filter_map(|name| instance.get_global(&store, name)).collect();
    if !globals.is_empty() || entry.is_some() {
        globals.extend(depth);
    }
    (store.data_mut().globals, store.data_mut().entry) = (globals, entry);
    Ok(Live { store, start, depth, grow, at: None })
}

/// The module `instance` asks `turn_over`, if it does.
fn lets_ask<C: AsContextMut<Data = Data>>(at: &mut C, instance: &Linked) {
    let (Some(end), Some(table)) = (instance.get_global(&*at, WASM_TURN_END_GLOBAL_EXPORT), instance.get_table(&*at, WASM_TURN_TABLE_EXPORT)) else { return };
    // One that comes later has the end that the others have
    if let Some(now) = at.as_context().data().turn_ends.first().map(|g| g.get(&*at)) {
        end.set(&mut *at, now).expect("a global of ours");
    }
    let asked = Func::wrap(&mut *at, turn_over);
    table.set(&mut *at, 0, Ref::Func(Nullable::Val(asked))).expect("a table of ours");
    at.as_context_mut().data_mut().turn_ends.push(end);
}

/// The program goes on. One that repeats does so up to the next step, which can be where its parent's turn was over: no place before
/// that had used as much.
fn goes_on<C: AsContextMut<Data = Data>>(at: &mut C) {
    let store = at.as_context();
    let data = store.data();
    if data.steps.is_none() && data.repeat.is_none() {
        return;
    }
    let over = data.repeat.as_ref().map(|r| match r.steps.get(r.next).map(|step| &**step) {
        Some(Step::Over { used }) => Some(*used),
        _ => None,
    });
    let mut inst = Within(at);
    let fuel = inst.fuel();
    match over {
        Some(used) => inst.set_turn_end(used.map_or(-1, |used| fuel - used)),
        None => at.as_context_mut().data_mut().from = fuel,
    }
}

/// `poll`: the program has used its turn, and is at a place where the runtime can stop it.
fn turn_over(mut caller: Caller<'_, Data>) -> Result<(), Error> {
    let used = caller.data().from - Within(&mut caller).fuel();
    let data = caller.data_mut();
    if let Some(repeat) = &mut data.repeat {
        repeat.next += 1;
        take_again(&mut caller, false);
        if caller.data().repeat.as_ref().is_some_and(|r| r.turns().is_some()) {
            return Err(Error::host(HostStop::Turned(Some(0))));
        }
        goes_on(&mut caller);
        return Ok(());
    }
    let mut shared = data.shared.take().expect("shared");
    let pid = data.process.as_ref().expect("process").pid();
    let over = shared.turn_over(pid as u32, &mut Within(&mut caller));
    let data = caller.data_mut();
    if over {
        data.step(Step::Over { used });
    }
    data.shared = Some(shared);
    if over { Err(Error::host(HostStop::Over)) } else { Ok(()) }
}

/// Runs the thread that is next in `live` until it stops, or ends the process.
fn go_on(live: &mut Live) -> Result<Turn, End> {
    let stop = |e: &Error| match e.downcast_ref::<HostStop>() {
        Some(HostStop::By(stop)) => Some(stop.clone()),
        _ => None,
    };
    loop {
        let ran = match live.at.take() {
            None => {
                let arg = live.store.data().arg;
                let Some(entry) = (if arg.is_some() { live.store.data().entry } else { live.start }) else { return Err(End::Rejected) };
                if live.store.data().repeat.is_some() {
                    live.inst().set_fuel(REPEATED_FUEL);
                }
                let ty = entry.ty(&live.store);
                let args: Vec<Val> = match arg {
                    Some(arg) => Vec::from([Val::I32(live.store.data().tid as i32), Val::I32(arg as i32)]),
                    None => ty.params().iter().map(|t| Val::default_for_ty(*t)).collect(),
                };
                if arg.is_some() && (ty.params() != [ValType::I32; 2] || !ty.results().is_empty()) {
                    return Err(End::Stopped(Stop::Unsupported("a wasi_thread_start of another type".to_string())));
                }
                let mut results: Vec<Val> = ty.results().iter().map(|t| Val::default_for_ty(*t)).collect();
                goes_on(&mut live.store);
                entry.call_resumable(&mut live.store, &args, &mut results)
            }
            Some((trap, how)) => {
                let answer = match how {
                    GoesOn::With(value) => Ok(value),
                    GoesOn::Repeats => repeated(&mut live.store).expect("a step to repeat"),
                    GoesOn::Makes(call) => make(&mut live.store, &call).map_err(HostStop::By),
                };
                match answer {
                    Ok(value) => {
                        let value = [Val::I32(value as i32)];
                        let results = trap.host_func().ty(&live.store).results().len();
                        let entry = if live.store.data().arg.is_some() { live.store.data().entry } else { live.start }.expect("an entry");
                        let mut out: Vec<Val> = entry.ty(&live.store).results().iter().map(|t| Val::default_for_ty(*t)).collect();
                        goes_on(&mut live.store);
                        trap.resume(&mut live.store, &value[..results], &mut out)
                    }
                    Err(HostStop::By(Stop::Turn(how))) => {
                        let call = live.store.data_mut().again.take().expect("a call to make again");
                        live.at = Some((trap, GoesOn::Makes(call)));
                        return Ok(*how);
                    }
                    Err(HostStop::By(stop)) => return Err(End::Stopped(stop)),
                    Err(HostStop::Over) => unreachable!("no call"),
                    Err(HostStop::Turned(answer)) => {
                        live.at = Some((trap, answer.map_or(GoesOn::Repeats, GoesOn::With)));
                        repeat_turn(live);
                        continue;
                    }
                }
            }
        };
        return match ran {
            Ok(ResumableCall::Finished) => {
                let data = live.store.data_mut();
                // The return of `_start` ends the process, as that of the last thread does
                if data.arg.is_none() || data.threads.is_empty() {
                    return Err(End::Returned);
                }
                data.step(Step::Ended);
                data.tid = 0;
                if let Some(repeat) = &mut data.repeat {
                    assert!(matches!(*repeat.steps[repeat.next], Step::Ended), "a thread that ends as its parent's did");
                    repeat.next += 1;
                    repeat_turn(live);
                    continue;
                }
                Ok(Turn::Ended)
            }
            Ok(ResumableCall::HostTrap(trap)) => {
                if let Some(HostStop::Over) = trap.host_error().downcast_ref::<HostStop>() {
                    live.at = Some((trap, GoesOn::With(0)));
                    return Ok(Turn::After);
                }
                if let Some(HostStop::Turned(answer)) = trap.host_error().downcast_ref::<HostStop>() {
                    let goes_on = answer.map_or(GoesOn::Repeats, GoesOn::With);
                    live.at = Some((trap, goes_on));
                    repeat_turn(live);
                    continue;
                }
                match stop(trap.host_error()) {
                    Some(Stop::Turn(how)) if *how == Turn::Ended => {
                        let data = live.store.data_mut();
                        data.tid = 0;
                        if data.repeat.is_some() {
                            repeat_turn(live);
                            continue;
                        }
                        data.step(Step::Ended);
                        Ok(*how)
                    }
                    Some(Stop::Turn(how)) => {
                        let data = live.store.data_mut();
                        let goes_on = match data.again.take() {
                            Some(call) => GoesOn::Makes(call),
                            // Whoever started or copied something answers (`Live::answer`)
                            None => GoesOn::With(0),
                        };
                        if *how == Turn::After {
                            data.step(Step::Answer { value: 0, writes: Vec::new(), stopped: true });
                        }
                        live.at = Some((trap, goes_on));
                        Ok(*how)
                    }
                    Some(stop) => Err(End::Stopped(stop)),
                    // A function that `dlopen` called did
                    None => match trap.host_error().as_trap_code() {
                        Some(TrapCode::StackOverflow) => Err(End::Stopped(Stop::Fault("ENGINE: no room for the frames of a program".to_string()))),
                        Some(_) => Err(live.trap()),
                        None => Err(End::Stopped(Stop::Fault("ENGINE: unexpected host trap".to_string()))),
                    },
                }
            }
            Ok(ResumableCall::OutOfFuel(_)) => Err(End::Stopped(Stop::Fault("ENGINE: fuel is the program's own".to_string()))),
            Err(e) => match stop(&e) {
                Some(stop) => Err(End::Stopped(stop)),
                None if e.as_trap_code() == Some(TrapCode::StackOverflow) => Err(End::Stopped(Stop::Fault("ENGINE: no room for the frames of a program".to_string()))),
                None if e.as_trap_code().is_some() => Err(live.trap()),
                None => Err(End::Stopped(Stop::Fault(alloc::format!("ENGINE: {e}")))),
            },
        };
    }
}

/// The next step that a forked process repeats is another thread's.
fn repeat_turn(live: &mut Live) {
    let repeat = live.store.data_mut().repeat.as_mut().expect("steps to repeat");
    let tid = repeat.turns().expect("another thread's turn");
    repeat.next += 1;
    live.turn_to(tid);
    take_again(&mut live.store, true);
}

struct Job {
    ctx: Rc<Ctx>,
    sh: Shared,
    /// Those that live, but the one whose turn it is.
    procs: BTreeMap<u32, JobProcess>,
    /// Whose fuel the job uses.
    caller: Option<usize>,
}

/// Runs `program` as `first` and every process it and they start, with the running budget (`runJob`).
fn run_job(ctx: &Rc<Ctx>, mut sh: Shared, program: Rc<Program>, first: Process, caller: Option<usize>) -> (Result<ProcessEnd, Stop>, Shared) {
    sh.schedule = ProcessSchedule::default();
    let first = JobProcess::new(program, sh.budget, first);
    let mut job = Job { ctx: ctx.clone(), sh, procs: BTreeMap::from([(1, first)]), caller };
    let ended = loop {
        match job.sh.next() {
            Pick::Done(end) => break Ok(end),
            Pick::Deadlock => break Err(Stop::Deadlock),
            Pick::Run(pid, tid) => {
                if let Err(stop) = job.turn(pid, tid) {
                    break Err(stop);
                }
            }
        }
    };
    (ended, job.sh)
}

impl Job {
    fn finish(&mut self, pid: u32, proc: Option<JobProcess>, end: ProcessEnd) {
        let parent = self.sh.schedule.parent_of(pid);
        self.sh.schedule.end(pid, end);
        if let Some(p) = parent {
            self.sh.send_signal(p as i32, SIGCHLD);
        }
        if let Some(mut process) = proc.and_then(JobProcess::into_process) {
            self.sh.close_handles(process.table_mut());
        }
        self.sh.drop_maps(pid as i32);
        self.sh.drop_signals(pid as i32);
    }

    fn drain_killed(&mut self) {
        let killed = core::mem::take(&mut self.sh.killed_pids);
        for kpid in killed {
            if let Some(mut process) = self.procs.remove(&kpid).and_then(JobProcess::into_process) {
                self.sh.close_handles(process.table_mut());
            }
            self.sh.drop_maps(kpid as i32);
            self.sh.drop_signals(kpid as i32);
        }
    }

    fn flush_shares(&mut self, pid: u32, live: &mut Live, ends: bool) -> Result<bool, Stop> {
        if !self.sh.schedule.live(pid) || (!ends && self.sh.schedule.living_count() == 1) {
            return Ok(false);
        }
        let rc = self.sh.give_shared(pid as i32, &mut live.inst(), None)?;
        Ok(rc != 0)
    }

    /// `measure`: counts the memory `pid` has, and ends the youngest while there is too much. Whether `pid` still lives.
    fn measure(&mut self, pid: u32, bytes: u64) -> bool {
        let mut youngest = self.sh.schedule.holds(pid, bytes);
        while let Some(victim) = youngest {
            let proc = self.procs.remove(&victim);
            self.finish(victim, proc, ProcessEnd { exit_code: 0, signal: Some(SIGKILL) });
            youngest = self.sh.schedule.over();
        }
        self.sh.schedule.live(pid)
    }

    /// One turn of the thread `tid` of `pid`. `Err`: how the run ends.
    fn turn(&mut self, pid: u32, tid: u32) -> Result<(), Stop> {
        let mut proc = self.procs.remove(&pid).expect("a process that runs");
        self.sh.run_for(proc.budget);
        let (from, whole) = (self.sh.remaining(), proc.program.whole);
        let result = self.run(pid, tid, &mut proc);
        self.drain_killed();
        // The runtime may have a form of it that stops, or none
        if whole && self.sh.schedule.crowded() && from - self.sh.remaining() >= PROCESS_TURN_FUEL {
            return Err(Stop::Unsupported("a long turn of a program that cannot stop".to_string()));
        }
        let ended = match result {
            Ok(None) => {
                if self.sh.schedule.live(pid) {
                    self.procs.insert(pid, proc);
                } else if let Some(mut process) = proc.into_process() {
                    self.sh.close_handles(process.table_mut());
                }
                return Ok(());
            }
            Ok(Some(end)) => end,
            Err(Stop::FuelLimit) => return self.spent(pid, proc),
            Err(stop) => return Err(stop),
        };
        self.finish(pid, Some(proc), ended);
        Ok(())
    }

    /// Those whose budget is used up end with SIGXCPU. Not this job's to decide when it is its caller's budget.
    fn spent(&mut self, pid: u32, proc: JobProcess) -> Result<(), Stop> {
        self.sh.run_for(proc.budget);
        let out = self.sh.used_up(proc.budget).filter(|&out| !self.sh.budgets(self.caller).any(|b| b == out)).ok_or(Stop::FuelLimit)?;
        self.procs.insert(pid, proc);
        let users: Vec<u32> = self.procs.iter().filter(|(_, p)| self.sh.budgets(p.budget).any(|b| b == out)).map(|(&pid, _)| pid).collect();
        for pid in users.into_iter().rev() {
            let proc = self.procs.remove(&pid);
            self.finish(pid, proc, ProcessEnd { exit_code: 0, signal: Some(SIGXCPU) });
        }
        Ok(())
    }

    /// Runs the thread `tid` of `proc` until it stops, or ends the process by itself.
    fn run(&mut self, pid: u32, tid: u32, proc: &mut JobProcess) -> Result<Option<ProcessEnd>, Stop> {
        const SIGBUS: i32 = 7;
        if proc.live.is_none() {
            proc.live = Some(instantiate(&self.ctx, proc, tid)?);
        }
        let bytes = proc.live.as_mut().map_or(0, Live::memory_bytes);
        if !self.measure(pid, bytes) {
            return Ok(None);
        }
        let live = proc.live.as_mut().expect("an instance");
        if live.store.data().repeat.is_none() {
            live.turn_to(tid);
        }
        self.sh.sync_to(&mut live.inst());
        // One that repeats has its turn after that
        if live.store.data().repeat.is_none() {
            let taken = self.sh.take_shared(pid as i32, &mut live.inst())?;
            if live.store.data().steps.is_some() {
                let writes = copied(live.inst().memory(), taken);
                let in_call = matches!(live.at, Some((_, GoesOn::Makes(_))));
                live.store.data_mut().taken(writes, in_call);
            }
            self.sh.begin_turn(&mut live.inst());
        }
        let ran = loop {
            live.store.data_mut().shared = Some(core::mem::take(&mut self.sh));
            let ran = go_on(live);
            self.sh = live.store.data_mut().shared.take().expect("shared");
            self.drain_killed();
            if !matches!(ran, Ok(Turn::Killed)) {
                break ran;
            }
            live.answer(0, Vec::new());
        };
        let how = match ran {
            Ok(how) => how,
            Err(end) => {
                let is_child = self.sh.posix_processes && (live.process().depth() > 0 || pid > 1);
                let ended = match classify(&mut self.sh, &mut live.inst(), end) {
                    Ok(code) => ProcessEnd { exit_code: code, signal: None },
                    Err(Stop::StackExhausted) if is_child => ProcessEnd { exit_code: 0, signal: Some(11) }, // SIGSEGV
                    Err(Stop::Trapped) if is_child => ProcessEnd { exit_code: 0, signal: Some(4) }, // SIGILL
                    Err(stop) => return Err(stop),
                };
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ended));
            }
        };
        // Taking its place or killing itself ends the program, so one that cannot stop may
        if proc.program.whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop")));
        }
        match how {
            Turn::Again | Turn::After | Turn::Killed => {
                self.measure(pid, live.memory_bytes());
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Ended => {
                self.sh.sync_from(&mut live.inst())?;
                self.sh.schedule.end_thread(pid);
                let ends = self.sh.thread_ends(pid as i32, tid);
                self.measure(pid, live.memory_bytes());
                if self.flush_shares(pid, live, ends.is_some())? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                if let Some(signal) = ends.filter(|_| self.sh.schedule.live(pid)) {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(signal) }));
                }
            }
            Turn::KillSelf(sig) => {
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(sig) }));
            }
            Turn::Start { exe, launch, mut table, max_fuel, group, pid_out } => {
                let program = self.ctx.child(&self.sh, exe);
                let program = self.sh.started(program, |p| (p.segments_fit && p.starts(), p.whole))?;
                let ends = self.sh.pipe_ends(&table);
                match self.sh.schedule.start(pid, Some(&ends)) {
                    Err(refused) => {
                        self.sh.close_handles(&mut table);
                        live.answer(errno(refused), Vec::new());
                    }
                    Ok(child) => {
                        if let Some(group) = group {
                            self.sh.schedule.starts_in(child, group);
                        }
                        self.sh.belongs_to(&mut table, child as i32);
                        self.sh.start_signals(child as i32, table.begins());
                        let limits = self.sh.executables[exe].limits.max_fuel;
                        let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                        let (sink, depth) = (live.process().sink, live.process().depth());
                        self.procs.insert(child, JobProcess::new(program, budget, Process::build(launch, table, sink, depth)));
                        live.answer(0, Vec::from([(pid_out as usize, child.to_le_bytes().to_vec())]));
                    }
                }
                self.measure(pid, live.memory_bytes());
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let program = self.ctx.child(&self.sh, exe);
                let program = self.sh.started(program, |p| (p.segments_fit && p.starts(), p.whole))?;
                if self.flush_shares(pid, live, true)? {
                    self.sh.close_handles(&mut table);
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                self.sh.schedule.holds(pid, 0);
                self.sh.drop_maps(pid as i32);
                let ends = self.sh.exec_signals(pid as i32, table.begins());
                // The new ends first: a pipe that only this process holds stays
                for end in self.sh.pipe_ends(&table) {
                    self.sh.schedule.open(pid, end);
                }
                table.pid = pid as i32;
                let limits = self.sh.executables[exe].limits.max_fuel;
                let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                let (sink, depth) = (live.process().sink, live.process().depth());
                self.sh.schedule.alone(pid);
                let new = JobProcess::new(program, budget, Process::build(launch, table, sink, depth));
                let mut was = core::mem::replace(proc, new).into_process().expect("process");
                self.sh.close_handles(was.table_mut());
                proc.process.as_mut().expect("process").keep(&was);
                // One that waited for it, and that it no longer takes itself
                if let Some(signal) = ends {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(signal) }));
                }
            }
            Turn::Fork { pid_out } => {
                // The copy repeats its parent's steps, and what the linker did is not among them
                if live.store.data().dylink.as_ref().is_some_and(|dl| dl.used()) {
                    return Err(Stop::Unsupported("fork of a program with loaded libraries".to_string()));
                }
                if self.measure(pid, live.memory_bytes()) {
                    self.fork(pid, tid, live, &proc.program, proc.budget, pid_out as usize)?;
                    if self.flush_shares(pid, live, false)? {
                        return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Copies the process that stopped at its `fork`. The copy runs first.
    fn fork(&mut self, pid: u32, by: u32, live: &mut Live, program: &Rc<Program>, budget: Option<usize>, pid_out: usize) -> Result<(), Stop> {
        let memory = live.memory_bytes();
        if self.sh.posix_processes {
            self.sh.charge_work(1_000_000)?;
        }
        // One per byte of its memory: what of it a copy has to hold is not counted, which a proof would have to do
        self.sh.charge_work(memory)?;
        let child = match self.sh.schedule.start(pid, None) {
            Ok(child) => child,
            Err(refused) => {
                live.answer(errno(refused), Vec::new());
                return Ok(());
            }
        };
        let mut steps = live.store.data().steps.clone().expect("the steps of a program that forks");
        steps.push(Rc::new(Step::Copied(child)));
        steps.push(Rc::new(Step::Answer { value: 0, writes: Vec::from([(pid_out, Vec::from([0; 4]))]), stopped: true }));
        let process = live.process().fork_clone(&mut self.sh, child as i32);
        self.sh.fork_maps(pid as i32, child as i32);
        self.sh.fork_signals(pid as i32, by, child as i32);
        let copy = JobProcess { repeat: Some(Repeat { steps, next: 0 }), ..JobProcess::new(program.clone(), budget, process) };
        self.procs.insert(child, copy);
        live.answer(0, Vec::from([(pid_out, child.to_le_bytes().to_vec())]));
        Ok(())
    }
}

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}
