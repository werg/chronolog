//! Reference engine: a job of `wasmi` instances, run by the rules of `ProcessSchedule` as the runtime runs it
//! (`runJob`, docs/WASI_PROCESSES.md).
//!
//! Used by the RISC Zero reference guest (`#![no_std]`) and natively by `chronolog-wasi-prover`. A process that waits
//! or starts another stops at that call (`call_resumable`) and goes on from it. The engine cannot copy a stopped
//! instance, so a forked process runs its parent's program from the start, with the answers its parent got, up to the
//! `fork`: the same instructions give it the same memory and the same frames.

use crate::host::{Instance, Process, Shared, Spawner, Stop, Turn, SIGXCPU};
use crate::meter::{WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH};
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
    AsContextMut, Caller, CompilationMode, Config, Engine, Error, Extern, ExternType, Func, Global, Linker, Memory, Module, ResumableCall,
    ResumableCallHostTrap, Store, TrapCode, Val,
};

const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;
/// What a process that repeats its parent's steps may use: they are paid for.
const REPEATED_FUEL: i64 = i64::MAX / 2;

#[derive(Debug)]
struct HostStop(Stop);
impl fmt::Display for HostStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
impl wasmi::errors::HostError for HostStop {}

/// A program the engine compiled.
struct Program {
    module: Module,
    segments_fit: bool,
    /// The runtime may have to run it whole (`may_run_whole`).
    whole: bool,
    forks: bool,
}

struct Ctx {
    engine: Engine,
    /// Child programs by executable index (`Err` when the rewriter rejected one).
    programs: RefCell<BTreeMap<usize, Result<Rc<Program>, Stop>>>,
}

impl Ctx {
    fn compile(&self, bytes: &[u8], memory: u64, child: bool) -> Result<Rc<Program>, Stop> {
        let admitted = crate::admission::admit(bytes, memory)?;
        let module = Module::new(&self.engine, &admitted.metered.bytes[..]).map_err(|e| Stop::Fault(alloc::format!("ENGINE_COMPILE: {e}")))?;
        let forks = module.imports().any(|i| i.module() == "wasi_ext" && i.name() == "fork");
        let whole = crate::admission::may_run_whole(bytes, child).unwrap_or(true);
        Ok(Rc::new(Program { module, segments_fit: admitted.segments_fit, whole, forks }))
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

/// A host call's answer, and what it wrote into the program's memory.
struct Answer {
    value: u32,
    writes: Vec<(usize, Vec<u8>)>,
}

/// What a forked process repeats: its parent's answers, and then its own of the `fork`.
struct Repeat {
    answers: Vec<Rc<Answer>>,
    next: usize,
}

struct Data {
    process: Option<Process>,
    /// The job's state, while this process runs.
    shared: Option<Shared>,
    memory: Option<Memory>,
    fuel: Option<Global>,
    ctx: Rc<Ctx>,
    /// The call it stopped in to make it again.
    again: Option<Call>,
    /// The answers so far of a program that can fork.
    answers: Option<Vec<Rc<Answer>>>,
    repeat: Option<Repeat>,
}

/// The program's memory and fuel, from within a call or from outside.
struct Within<'a, C>(&'a mut C);

impl<C: AsContextMut<Data = Data>> Instance for Within<'_, C> {
    fn memory(&mut self) -> &mut [u8] {
        match self.0.as_context().data().memory {
            Some(m) => m.data_mut(&mut *self.0),
            None => &mut [],
        }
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
}

struct WasmiSpawner {
    ctx: Rc<Ctx>,
}

impl Spawner for WasmiSpawner {
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        let program = self.ctx.child(sh, exe)?;
        let schedule = core::mem::take(&mut sh.schedule);
        let (result, mut owned) = run_job(&self.ctx, core::mem::take(sh), program, child, caller);
        owned.schedule = schedule;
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
    let (mut spawner, keeps) = (WasmiSpawner { ctx: data.ctx.clone() }, data.answers.is_some());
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
        Ok(value) => {
            if let Some(answers) = &mut data.answers {
                answers.push(Rc::new(Answer { value: *value, writes }));
            }
        }
        Err(Stop::Turn(how)) if **how == Turn::Again => data.again = Some(call.clone()),
        Err(_) => {}
    }
    result
}

/// The answer a forked process repeats its parent's steps with, the last of which is its own of the `fork`.
fn repeated<C: AsContextMut<Data = Data>>(at: &mut C) -> Option<u32> {
    let mut store = at.as_context_mut();
    let repeat = store.data_mut().repeat.as_mut()?;
    let answer = repeat.answers[repeat.next].clone();
    repeat.next += 1;
    let done = repeat.next == repeat.answers.len();
    let mut inst = Within(at);
    for (from, bytes) in &answer.writes {
        inst.memory()[*from..*from + bytes.len()].copy_from_slice(bytes);
    }
    if done {
        let mut shared = inst.0.as_context_mut().data_mut().shared.take().expect("shared");
        shared.sync_to(&mut inst);
        let mut store = at.as_context_mut();
        let data = store.data_mut();
        data.shared = Some(shared);
        data.answers = data.repeat.take().map(|r| r.answers);
    }
    Some(answer.value)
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
        .wasm_extended_const(false)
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
    let (header, mut sh, launch, stdin) = setup(inv);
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
        // Only its own budget ends a run's first process
        Some(_) => Err(Stop::FuelLimit),
    });
    conclude(&header, &id, &mut sh, Some(sink), result)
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
    results: Vec<Val>,
    /// The call it stopped at, and the answer it goes on with; `None`: it makes the call again.
    at: Option<(ResumableCallHostTrap, Option<u32>)>,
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
        if let Some(answers) = &mut self.store.data_mut().answers {
            answers.push(Rc::new(Answer { value, writes }));
        }
        self.at.as_mut().expect("a call").1 = Some(value);
    }
}

fn instantiate(ctx: &Rc<Ctx>, proc: &mut JobProcess) -> Result<Live, Stop> {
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
            ctx: ctx.clone(),
            again: None,
            answers: program.forks.then(Vec::new),
            repeat: proc.repeat.take(),
        },
    );
    let mut linker = <Linker<Data>>::new(store.engine());
    for import in program.module.imports() {
        let (module, field) = (import.module(), import.name());
        let ExternType::Func(ty) = import.ty() else {
            return Err(Stop::Fault(alloc::format!("LinkError: non-function import {module}.{field}")));
        };
        let (m, f): (Arc<str>, Arc<str>) = (module.into(), field.into());
        linker
            .func_new(module, field, ty.clone(), move |mut caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]| {
                let value = match repeated(&mut caller) {
                    Some(value) => value,
                    None => {
                        let args = params
                            .iter()
                            .map(|v| match v {
                                Val::I32(x) => u64::from(*x as u32),
                                Val::I64(x) => *x as u64,
                                _ => 0,
                            })
                            .collect();
                        make(&mut caller, &Call { module: m.clone(), field: f.clone(), args }).map_err(|stop| Error::host(HostStop(stop)))?
                    }
                };
                if let Some(slot) = results.first_mut() {
                    *slot = Val::I32(value as i32);
                }
                Ok(())
            })
            .map_err(|e| Stop::Fault(alloc::format!("LINK: {e}")))?;
    }
    let instance = linker.instantiate_and_start(&mut store, &program.module).map_err(|e| Stop::Fault(alloc::format!("INSTANTIATE: {e}")))?;
    let memory = instance.get_memory(&store, "memory");
    let fuel = instance.get_global(&store, WASM_FUEL_GLOBAL_EXPORT);
    let depth = instance.get_global(&store, WASM_DEPTH_GLOBAL_EXPORT);
    let grow = instance.get_global(&store, WASM_GROW_REFUSED_GLOBAL_EXPORT);
    (store.data_mut().memory, store.data_mut().fuel) = (memory, fuel);
    if let Some(d) = depth {
        let _ = d.set(&mut store, Val::I32(0));
    }
    let start = match instance.get_export(&store, "_start") {
        Some(Extern::Func(f)) => Some(f),
        _ => None,
    };
    let results = start.map_or_else(Vec::new, |f| f.ty(&store).results().iter().map(|t| Val::default_for_ty(*t)).collect());
    Ok(Live { store, start, depth, grow, results, at: None })
}

/// Runs `live` until it stops (`None`) or ends.
fn go_on(live: &mut Live) -> Result<Option<Turn>, End> {
    let ran = match live.at.take() {
        None => {
            let Some(start) = live.start else { return Err(End::Rejected) };
            if live.store.data().repeat.is_some() {
                live.inst().set_fuel(REPEATED_FUEL);
            }
            let args: Vec<Val> = start.ty(&live.store).params().iter().map(|t| Val::default_for_ty(*t)).collect();
            start.call_resumable(&mut live.store, &args, &mut live.results)
        }
        Some((trap, answer)) => {
            let value = match answer {
                Some(value) => value,
                None => {
                    let call = live.store.data_mut().again.take().expect("a call to make again");
                    match make(&mut live.store, &call) {
                        Ok(value) => value,
                        Err(Stop::Turn(how)) => {
                            live.at = Some((trap, None));
                            return Ok(Some(*how));
                        }
                        Err(stop) => return Err(End::Stopped(stop)),
                    }
                }
            };
            let value = [Val::I32(value as i32)];
            let results = trap.host_func().ty(&live.store).results().len();
            trap.resume(&mut live.store, &value[..results], &mut live.results)
        }
    };
    let stopped = |e: &Error| e.downcast_ref::<HostStop>().map(|s| s.0.clone());
    match ran {
        Ok(ResumableCall::Finished) => Err(End::Returned),
        Ok(ResumableCall::HostTrap(trap)) => match stopped(trap.host_error()) {
            Some(Stop::Turn(how)) => {
                live.at = Some((trap, (*how == Turn::After).then_some(0)));
                Ok(Some(*how))
            }
            Some(stop) => Err(End::Stopped(stop)),
            None => Err(End::Stopped(Stop::Fault("ENGINE: unexpected host trap".to_string()))),
        },
        Ok(ResumableCall::OutOfFuel(_)) => Err(End::Stopped(Stop::Fault("ENGINE: fuel is the program's own".to_string()))),
        Err(e) => match stopped(&e) {
            Some(stop) => Err(End::Stopped(stop)),
            None if e.as_trap_code() == Some(TrapCode::StackOverflow) => Err(End::Stopped(Stop::Fault("ENGINE: no room for the frames of a program".to_string()))),
            None if e.as_trap_code().is_some() => Err(live.trap()),
            None => Err(End::Stopped(Stop::Fault(alloc::format!("ENGINE: {e}")))),
        },
    }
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
        match job.sh.schedule.next() {
            Pick::Done(end) => break Ok(end),
            Pick::Deadlock => break Err(Stop::Deadlock),
            Pick::Run(pid) => {
                if let Err(stop) = job.turn(pid) {
                    break Err(stop);
                }
            }
        }
    };
    (ended, job.sh)
}

impl Job {
    fn finish(&mut self, pid: u32, proc: Option<JobProcess>, end: ProcessEnd) {
        self.sh.schedule.end(pid, end);
        if let Some(mut process) = proc.and_then(JobProcess::into_process) {
            self.sh.close_handles(process.table_mut());
        }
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

    /// One turn of `pid`. `Err`: how the run ends.
    fn turn(&mut self, pid: u32) -> Result<(), Stop> {
        let mut proc = self.procs.remove(&pid).expect("a process that runs");
        self.sh.run_for(proc.budget);
        let from = self.sh.remaining();
        let result = self.run(pid, &mut proc);
        // The runtime lets another go on inside so long a turn, at a place the guest does not know
        if self.sh.schedule.crowded() && from - self.sh.remaining() >= PROCESS_TURN_FUEL {
            return Err(Stop::Unsupported("a long turn of a process that others wait for".to_string()));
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
            Ok(Some(code)) => ProcessEnd { exit_code: code, signal: None },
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

    /// Runs `proc` until it stops, or ends by itself (its exit code).
    fn run(&mut self, pid: u32, proc: &mut JobProcess) -> Result<Option<i32>, Stop> {
        if proc.live.is_none() {
            proc.live = Some(instantiate(&self.ctx, proc)?);
        }
        let bytes = proc.live.as_mut().map_or(0, Live::memory_bytes);
        if !self.measure(pid, bytes) {
            return Ok(None);
        }
        let live = proc.live.as_mut().expect("an instance");
        self.sh.sync_to(&mut live.inst());
        live.store.data_mut().shared = Some(core::mem::take(&mut self.sh));
        let ran = go_on(live);
        self.sh = live.store.data_mut().shared.take().expect("shared");
        let how = match ran {
            Ok(Some(how)) => how,
            Ok(None) => return Ok(None),
            Err(end) => return classify(&mut self.sh, &mut live.inst(), end).map(Some),
        };
        // Taking its place ends the program, so one that cannot stop may
        if proc.program.whole && !matches!(how, Turn::Exec { .. }) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Exec { .. } => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop")));
        }
        match how {
            Turn::Again | Turn::After => {
                self.measure(pid, live.memory_bytes());
            }
            Turn::Start { exe, launch, mut table, max_fuel, pid_out } => {
                let program = self.ctx.child(&self.sh, exe)?;
                let ends = self.sh.pipe_ends(&table);
                match self.sh.schedule.start(pid, Some(&ends)) {
                    Err(refused) => {
                        self.sh.close_handles(&mut table);
                        live.answer(errno(refused), Vec::new());
                    }
                    Ok(child) => {
                        table.pid = child as i32;
                        let limits = self.sh.executables[exe].limits.max_fuel;
                        let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                        let (sink, depth) = (live.process().sink, live.process().depth());
                        self.procs.insert(child, JobProcess::new(program, budget, Process::build(launch, table, sink, depth)));
                        live.answer(0, Vec::from([(pid_out as usize, child.to_le_bytes().to_vec())]));
                    }
                }
                self.measure(pid, live.memory_bytes());
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let program = self.ctx.child(&self.sh, exe)?;
                self.sh.schedule.holds(pid, 0);
                // The new ends first: a pipe that only this process holds stays
                for end in self.sh.pipe_ends(&table) {
                    self.sh.schedule.open(pid, end);
                }
                table.pid = pid as i32;
                let limits = self.sh.executables[exe].limits.max_fuel;
                let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                let (sink, depth) = (live.process().sink, live.process().depth());
                let new = JobProcess::new(program, budget, Process::build(launch, table, sink, depth));
                let mut was = core::mem::replace(proc, new).into_process().expect("process");
                self.sh.close_handles(was.table_mut());
                proc.process.as_mut().expect("process").keep(&was);
            }
            Turn::Fork { pid_out } => {
                if self.measure(pid, live.memory_bytes()) {
                    self.fork(pid, live, &proc.program, proc.budget, pid_out as usize)?;
                }
            }
        }
        Ok(None)
    }

    /// Copies the process that stopped at its `fork`. The copy runs first.
    fn fork(&mut self, pid: u32, live: &mut Live, program: &Rc<Program>, budget: Option<usize>, pid_out: usize) -> Result<(), Stop> {
        let memory = live.memory_bytes();
        let pages = live.inst().memory().chunks(COPY_PAGE).filter(|page| page.iter().any(|&b| b != 0)).count();
        self.sh.charge_work((pages * COPY_PAGE) as u64 + memory / 64)?;
        let child = match self.sh.schedule.start(pid, None) {
            Ok(child) => child,
            Err(refused) => {
                live.answer(errno(refused), Vec::new());
                return Ok(());
            }
        };
        let mut answers = live.store.data().answers.clone().expect("the answers of a program that forks");
        answers.push(Rc::new(Answer { value: 0, writes: Vec::from([(pid_out, Vec::from([0; 4]))]) }));
        let process = live.process().fork_clone(&mut self.sh, child as i32);
        let copy = JobProcess { repeat: Some(Repeat { answers, next: 0 }), ..JobProcess::new(program.clone(), budget, process) };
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
