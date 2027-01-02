//! Runs a job: its processes, whose turn it is, and what a program's stop brings with it (`docs/JOB_ENGINE.md`).
//!
//! What runs a program is an [`Engine`]. One that runs programs itself, as the reference's compiler and the proof system's
//! guest do, is [`Steps`] and goes through [`run_job`]. A device runs each program as a module of its own and drives a
//! [`Job`] from outside: [`Job::enter`], then the program, whose calls go to [`Job::host`], then [`Job::leave`]. No
//! method of this module runs a program, so none is entered while another of it runs.

use alloc::collections::BTreeMap;
use crate::saved::{Reader, Saved, Writer};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use crate::host::{Instance, Launch, Process, Shared, Spawner, Stop, Turn, ERRNO_AGAIN, ERRNO_NOMEM, SIGCHLD, SIGKILL, SIGXCPU};
use crate::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use crate::{classify, End};

const SIGBUS: i32 = 7;
const SIGILL: i32 = 4;
const SIGSEGV: i32 = 11;

/// A program that runs, or waits to go on.
pub trait Running: Instance {
    /// The answer of the call it stopped in, and what the host writes into its memory with it.
    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]);
}

/// What the job needs to know of a program's module.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    /// It can't stop where it is.
    pub whole: bool,
    pub segments_fit: bool,
    /// It has a start function.
    pub begins: bool,
    /// How long the table is that a library would share.
    pub linker_table: Option<u32>,
}
impl Facts {
    fn starts(&self) -> bool {
        self.segments_fit && self.begins
    }
}

pub trait Engine: Sized + 'static {
    type Program: Clone;
    type Live: Running;
    /// Its programs ask at every place where a turn can end.
    const CUTS: bool;
    /// The module of `sh.executables[exe]`.
    fn child(&self, sh: &Shared, exe: usize) -> Result<Self::Program, Stop>;
    fn facts(program: &Self::Program) -> Facts;
    fn instantiate(&self, program: Self::Program) -> Result<Self::Live, Stop>;
    /// A copy of the program as it is, at its `fork`.
    fn copy(&self, live: &Self::Live) -> Self::Live;
    /// A job inside of a call (`chronolog_proc.spawn`). One that is [`Steps`] does this with [`run_nested`].
    fn spawn(this: &Rc<Self>, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop>;
}

/// An engine that runs programs itself.
pub trait Steps: Engine {
    /// On until the program ends, or until it has to let others run. Its calls go to `host`.
    fn step(&self, live: &mut Self::Live, host: &mut CoreHost<'_, Self>) -> Result<Option<Turn>, End>;
}

/// What a program's calls go to while it has its turn.
pub trait HostDispatch {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop>;
    /// Whether the program's turn is over.
    fn turn_over(&mut self, _inst: &mut dyn Instance) -> bool {
        false
    }
}

struct Nested<E: Engine> {
    engine: Rc<E>,
}

impl<E: Engine> Spawner for Nested<E> {
    fn starts(&mut self, sh: &Shared, exe: usize) -> Result<bool, Stop> {
        match self.engine.child(sh, exe) {
            Ok(program) => Ok(E::facts(&program).starts()),
            Err(Stop::ModuleRejected) => Ok(false),
            Err(stop) => Err(stop),
        }
    }
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        E::spawn(&self.engine, sh, exe, child, caller)
    }
}

pub struct CoreHost<'a, E: Engine> {
    pub sh: &'a mut Shared,
    pub proc: &'a mut Process,
    pub ctx: Rc<E>,
    /// How long the table is that a library would share, and whether the program has asked the linker for anything.
    pub linker: (Option<u32>, &'a mut bool),
}

impl<E: Engine> HostDispatch for CoreHost<'_, E> {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop> {
        if let (Some(table), "env", "dl_param_counts") = (self.linker.0, module, field) {
            // No library is there: this is all of the linker that a program needs which loads none
            *self.linker.1 = true;
            return self.sh.param_counts_of_none(inst, table, args);
        }
        let mut spawner = Nested { engine: self.ctx.clone() };
        self.proc.call(self.sh, &mut spawner, inst, module, field, args)
    }
    fn turn_over(&mut self, inst: &mut dyn Instance) -> bool {
        self.sh.turn_over(self.proc.pid() as u32, inst)
    }
}

pub struct JobProcess<E: Engine> {
    pub program: E::Program,
    /// Which of the executables that is. None: the program that the job was given.
    exe: Option<usize>,
    pub budget: Option<usize>,
    pub process: Process,
    pub live: Option<E::Live>,
    pub asked_linker: bool,
}

impl<E: Engine> JobProcess<E> {
    fn new(exe: Option<usize>, program: E::Program, budget: Option<usize>, process: Process) -> Self {
        Self { program, exe, budget, process, live: None, asked_linker: false }
    }
}

/// The process whose turn it is, taken out of the job until it leaves.
pub struct Turning<E: Engine> {
    pub pid: u32,
    pub proc: JobProcess<E>,
    /// The fuel there was when its turn began.
    from: u64,
}

impl<E: Engine> Turning<E> {
    pub fn live(&mut self) -> &mut E::Live {
        self.proc.live.as_mut().expect("an instance")
    }
}

/// Whose turn it is now.
pub enum Next<E: Engine> {
    Run(Turning<E>),
    /// The job's first process ended this way.
    Done(ProcessEnd),
}

pub struct Job<E: Engine> {
    pub engine: Rc<E>,
    pub sh: Shared,
    procs: BTreeMap<u32, JobProcess<E>>,
    caller: Option<usize>,
    /// The process whose turn a step ended inside of, and the fuel there was when that turn began.
    cut: Option<(u32, u64)>,
}

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}

const fn ended_by(signal: i32) -> ProcessEnd {
    ProcessEnd { exit_code: 0, signal: Some(signal) }
}

impl<E: Engine> Job<E> {
    /// A job of one process, which runs `program`. `caller`: the budget of the process that asked for the job.
    pub fn new(engine: Rc<E>, mut sh: Shared, program: E::Program, first: Process, caller: Option<usize>) -> Self {
        sh.schedule = ProcessSchedule::default();
        let first = JobProcess::new(None, program, sh.budget, first);
        Job { engine, sh, procs: BTreeMap::from([(1, first)]), caller, cut: None }
    }

    /// The job as it is between two turns, for [`Job::load`]. `image` writes a program that has begun: its memory, globals and
    /// frames are the engine's to say how.
    pub fn save(&self, w: &mut Writer, image: &mut dyn FnMut(&E::Live, &mut Writer)) {
        self.sh.save_state(w);
        self.caller.save(w);
        self.cut.save(w);
        self.procs.len().save(w);
        for (pid, proc) in &self.procs {
            let JobProcess { program: _, exe, budget, process, live, asked_linker } = proc;
            pid.save(w);
            exe.save(w);
            budget.save(w);
            process.save(w);
            asked_linker.save(w);
            live.is_some().save(w);
            if let Some(live) = live {
                image(live, w);
            }
        }
    }

    /// The job that [`Job::save`] wrote. `sh` is set up as for the job's first step, `first` is the program that the job was
    /// given, and `image` reads a program back.
    pub fn load(
        engine: Rc<E>,
        mut sh: Shared,
        first: E::Program,
        r: &mut Reader,
        image: &mut dyn FnMut(Option<usize>, &E::Program, &mut Reader) -> Option<E::Live>,
    ) -> Option<Self> {
        sh.load_state(r)?;
        let caller = Saved::read(r)?;
        let cut = Saved::read(r)?;
        let mut procs = BTreeMap::new();
        for _ in 0..usize::read(r)? {
            let pid = u32::read(r)?;
            let exe = Option::<usize>::read(r)?;
            let program = match exe {
                None => first.clone(),
                Some(exe) if exe < sh.executables.len() => engine.child(&sh, exe).ok()?,
                Some(_) => return None,
            };
            let mut proc = JobProcess::new(exe, program, Saved::read(r)?, Saved::read(r)?);
            proc.asked_linker = Saved::read(r)?;
            if bool::read(r)? {
                proc.live = Some(image(exe, &proc.program, r)?);
            }
            procs.insert(pid, proc);
        }
        Some(Job { engine, sh, procs, caller, cut })
    }

    pub fn next(&mut self) -> Result<Next<E>, Stop> {
        // Nothing has happened since the step ended, so it goes on as it was
        if let Some((pid, from)) = self.cut.take() {
            let mut turning = Turning { pid, proc: self.procs.remove(&pid).expect("a process that runs"), from };
            self.sh.mark_turn(turning.live());
            return Ok(Next::Run(turning));
        }
        loop {
            match self.sh.next() {
                Pick::Done(end) => return Ok(Next::Done(end)),
                Pick::Deadlock => return Err(Stop::Deadlock),
                Pick::Run(pid, _) => {
                    if let Some(turning) = self.enter(pid)? {
                        return Ok(Next::Run(turning));
                    }
                }
            }
        }
    }

    /// Gets `pid` ready for its turn. None: it has none, for it ended first.
    fn enter(&mut self, pid: u32) -> Result<Option<Turning<E>>, Stop> {
        let proc = self.procs.remove(&pid).expect("a process that runs");
        self.sh.run_for(proc.budget);
        let mut turning = Turning { pid, proc, from: self.sh.remaining() };
        match self.prepare(&mut turning) {
            Ok(true) => Ok(Some(turning)),
            Ok(false) => self.turn_ends(turning, Ok(None)).map(|()| None),
            Err(stop) => self.turn_ends(turning, Err(stop)).map(|()| None),
        }
    }

    fn prepare(&mut self, turning: &mut Turning<E>) -> Result<bool, Stop> {
        let (pid, proc) = (turning.pid, &mut turning.proc);
        if proc.live.is_none() {
            proc.live = Some(self.engine.instantiate(proc.program.clone())?);
        }
        let bytes = proc.live.as_mut().map_or(0, |live| live.memory().len() as u64);
        if !self.measure(pid, bytes) {
            return Ok(false);
        }
        let live = proc.live.as_mut().expect("an instance");
        self.sh.sync_to(live);
        self.sh.take_shared(pid as i32, live)?;
        self.sh.begin_turn(live);
        Ok(true)
    }

    /// The program and what its calls go to, for as long as it has its turn.
    pub fn host<'a>(&'a mut self, turning: &'a mut Turning<E>) -> (CoreHost<'a, E>, &'a mut E::Live) {
        let proc = &mut turning.proc;
        let host = CoreHost { sh: &mut self.sh, proc: &mut proc.process, ctx: self.engine.clone(), linker: (E::facts(&proc.program).linker_table, &mut proc.asked_linker) };
        (host, proc.live.as_mut().expect("an instance"))
    }

    /// The program has stopped. Whether its turn goes on: what stopped it was a process that another call ended.
    pub fn goes_on(&mut self, turning: &mut Turning<E>, ran: &Result<Option<Turn>, End>) -> bool {
        self.drain_killed();
        let killed = matches!(ran, Ok(Some(Turn::Killed)));
        if killed {
            turning.live().answer_pending(0, &[]);
        }
        killed
    }

    /// The turn is over, and the program stopped this way. None: it went back to who asked for it, with more to do.
    pub fn leave(&mut self, mut turning: Turning<E>, ran: Result<Option<Turn>, End>) -> Result<(), Stop> {
        if core::mem::take(&mut self.sh.mid_turn) && matches!(ran, Ok(Some(Turn::After))) {
            self.cut = Some((turning.pid, turning.from));
            self.procs.insert(turning.pid, turning.proc);
            return Ok(());
        }
        let result = self.stopped(&mut turning, ran);
        self.turn_ends(turning, result)
    }

    fn turn_ends(&mut self, turning: Turning<E>, result: Result<Option<ProcessEnd>, Stop>) -> Result<(), Stop> {
        let Turning { pid, mut proc, from } = turning;
        self.drain_killed();
        if (E::facts(&proc.program).whole || !E::CUTS) && self.sh.schedule.crowded() && from - self.sh.remaining() >= PROCESS_TURN_FUEL {
            return Err(Stop::Unsupported(String::from("a long turn of a program that cannot stop")));
        }
        let ended = match result {
            Ok(None) => {
                if self.sh.schedule.live(pid) {
                    self.procs.insert(pid, proc);
                } else {
                    self.sh.close_handles(proc.process.table_mut());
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

    fn finish(&mut self, pid: u32, proc: Option<JobProcess<E>>, end: ProcessEnd) {
        let parent = self.sh.schedule.parent_of(pid);
        self.sh.schedule.end(pid, end);
        if let Some(p) = parent {
            self.sh.send_signal(p as i32, SIGCHLD);
        }
        if let Some(mut jp) = proc {
            self.sh.close_handles(jp.process.table_mut());
        }
        self.sh.drop_maps(pid as i32);
        self.sh.drop_signals(pid as i32);
    }

    fn drain_killed(&mut self) {
        let killed = core::mem::take(&mut self.sh.killed_pids);
        for pid in killed {
            if let Some(mut jp) = self.procs.remove(&pid) {
                self.sh.close_handles(jp.process.table_mut());
            }
            self.sh.drop_maps(pid as i32);
            self.sh.drop_signals(pid as i32);
        }
    }

    fn flush_shares(&mut self, pid: u32, live: &mut E::Live, ends: bool) -> Result<bool, Stop> {
        if !self.sh.schedule.live(pid) || (!ends && self.sh.schedule.living_count() == 1) {
            return Ok(false);
        }
        let rc = self.sh.give_shared(pid as i32, live, None)?;
        Ok(rc != 0)
    }

    fn measure(&mut self, pid: u32, bytes: u64) -> bool {
        let mut youngest = self.sh.schedule.holds(pid, bytes);
        while let Some(victim) = youngest {
            let proc = self.procs.remove(&victim);
            self.finish(victim, proc, ended_by(SIGKILL));
            youngest = self.sh.schedule.over();
        }
        self.sh.schedule.live(pid)
    }

    /// Ends every process of the budget that this one used up.
    fn spent(&mut self, pid: u32, proc: JobProcess<E>) -> Result<(), Stop> {
        self.sh.run_for(proc.budget);
        let out = self.sh.used_up(proc.budget).filter(|&out| !self.sh.budgets(self.caller).any(|b| b == out)).ok_or(Stop::FuelLimit)?;
        self.procs.insert(pid, proc);
        let users: Vec<u32> = self.procs.iter().filter(|(_, p)| self.sh.budgets(p.budget).any(|b| b == out)).map(|(&pid, _)| pid).collect();
        for pid in users.into_iter().rev() {
            let proc = self.procs.remove(&pid);
            self.finish(pid, proc, ended_by(SIGXCPU));
        }
        Ok(())
    }

    /// What the program's stop brings with it: how its process ended, if it did.
    fn stopped(&mut self, turning: &mut Turning<E>, ran: Result<Option<Turn>, End>) -> Result<Option<ProcessEnd>, Stop> {
        let (pid, proc) = (turning.pid, &mut turning.proc);
        let live = proc.live.as_mut().expect("an instance");
        let how = match ran {
            Ok(Some(how)) => how,
            Ok(None) => return Ok(None),
            Err(end) => {
                let is_child = self.sh.posix_processes && (proc.process.depth() > 0 || pid > 1);
                let ended = match classify(&mut self.sh, live, end) {
                    Ok(code) => ProcessEnd { exit_code: code, signal: None },
                    Err(Stop::StackExhausted) if is_child => ended_by(SIGSEGV),
                    Err(Stop::Trapped) if is_child => ended_by(SIGILL),
                    Err(stop) => return Err(stop),
                };
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ended_by(SIGBUS)));
                }
                return Ok(Some(ended));
            }
        };
        // Taking its place or killing itself ends the program, so one that cannot stop may
        if E::facts(&proc.program).whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop")));
        }
        match how {
            // Only an engine whose programs start threads (`Instance::has_threads`) has this
            Turn::Ended => {
                self.sh.sync_from(live)?;
                self.sh.schedule.end_thread(pid);
                let bytes = live.memory().len() as u64;
                self.measure(pid, bytes);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ended_by(SIGBUS)));
                }
            }
            Turn::Again | Turn::After | Turn::Killed => {
                let bytes = live.memory().len() as u64;
                self.measure(pid, bytes);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ended_by(SIGBUS)));
                }
            }
            Turn::KillSelf(sig) => {
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ended_by(SIGBUS)));
                }
                return Ok(Some(ended_by(sig)));
            }
            Turn::Start { exe, launch, mut table, max_fuel, group, pid_out } => {
                let program = self.executable(exe)?;
                let ends = self.sh.pipe_ends(&table);
                match self.sh.schedule.start(pid, Some(&ends)) {
                    Err(refused) => {
                        self.sh.close_handles(&mut table);
                        live.answer_pending(errno(refused), &[]);
                    }
                    Ok(child) => {
                        if let Some(group) = group {
                            self.sh.schedule.starts_in(child, group);
                        }
                        self.sh.belongs_to(&mut table, child as i32);
                        self.sh.start_signals(child as i32, table.begins());
                        let budget = self.budget(proc.budget, exe, max_fuel);
                        let (sink, depth) = (proc.process.sink, proc.process.depth());
                        self.procs.insert(child, JobProcess::new(Some(exe), program, budget, Process::build(launch, table, sink, depth)));
                        live.answer_pending(0, &[(pid_out as usize, &child.to_le_bytes())]);
                    }
                }
                let bytes = live.memory().len() as u64;
                self.measure(pid, bytes);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ended_by(SIGBUS)));
                }
            }
            Turn::Exec { exe, launch, table, max_fuel } => return self.exec(pid, proc, exe, launch, table, max_fuel),
            Turn::Fork { pid_out } => {
                // The reference with libraries repeats a parent's steps for its copy, and what the linker did is not among them
                if proc.asked_linker {
                    return Err(Stop::Unsupported(String::from("fork of a program with loaded libraries")));
                }
                let bytes = live.memory().len() as u64;
                if self.measure(pid, bytes) {
                    self.fork(pid, proc, pid_out as usize)?;
                    let live = proc.live.as_mut().expect("an instance");
                    if self.flush_shares(pid, live, false)? {
                        return Ok(Some(ended_by(SIGBUS)));
                    }
                }
            }
        }
        Ok(None)
    }

    fn executable(&mut self, exe: usize) -> Result<E::Program, Stop> {
        let program = self.engine.child(&self.sh, exe);
        self.sh.started(program, |program| {
            let facts = E::facts(program);
            (facts.starts(), facts.whole)
        })
    }

    fn budget(&mut self, within: Option<usize>, exe: usize, max_fuel: Option<u64>) -> Option<usize> {
        let limit = self.sh.executables[exe].limits.max_fuel;
        self.sh.within(within, limit.into_iter().chain(max_fuel).min())
    }

    /// The process runs another program from here on.
    fn exec(&mut self, pid: u32, proc: &mut JobProcess<E>, exe: usize, launch: Launch, mut table: crate::host::Table, max_fuel: Option<u64>) -> Result<Option<ProcessEnd>, Stop> {
        let program = self.executable(exe)?;
        if self.flush_shares(pid, proc.live.as_mut().expect("an instance"), true)? {
            self.sh.close_handles(&mut table);
            return Ok(Some(ended_by(SIGBUS)));
        }
        self.sh.schedule.holds(pid, 0);
        self.sh.drop_maps(pid as i32);
        let ends = self.sh.exec_signals(pid as i32, table.begins());
        // The new ends first: a pipe that only this process holds stays
        for end in self.sh.pipe_ends(&table) {
            self.sh.schedule.open(pid, end);
        }
        table.pid = pid as i32;
        let budget = self.budget(proc.budget, exe, max_fuel);
        let (sink, depth) = (proc.process.sink, proc.process.depth());
        let new = JobProcess::new(Some(exe), program, budget, Process::build(launch, table, sink, depth));
        let mut was = core::mem::replace(proc, new).process;
        self.sh.close_handles(was.table_mut());
        proc.process.keep(&was);
        // One that waited for it, and that it no longer takes itself
        Ok(ends.map(ended_by))
    }

    fn fork(&mut self, pid: u32, parent: &mut JobProcess<E>, pid_out: usize) -> Result<(), Stop> {
        let live = parent.live.as_mut().expect("parent live");
        let memory = live.memory().len() as u64;
        if self.sh.posix_processes {
            self.sh.charge_work(1_000_000)?;
        }
        // One per byte of its memory: what of it a copy has to hold is not counted, which a proof would have to do
        self.sh.charge_work(memory)?;
        let child = match self.sh.schedule.start(pid, None) {
            Ok(child) => child,
            Err(refused) => {
                live.answer_pending(errno(refused), &[]);
                return Ok(());
            }
        };
        let mut copy = self.engine.copy(live);
        copy.answer_pending(0, &[(pid_out, &[0u8; 4])]);
        let process = parent.process.fork_clone(&mut self.sh, child as i32);
        self.sh.fork_maps(pid as i32, child as i32);
        self.sh.fork_signals(pid as i32, pid, child as i32);
        self.procs.insert(child, JobProcess { program: parent.program.clone(), exe: parent.exe, budget: parent.budget, process, live: Some(copy), asked_linker: false });
        live.answer_pending(0, &[(pid_out, &child.to_le_bytes())]);
        Ok(())
    }
}

/// Runs a job to the end of its first process.
pub fn run_job<E: Steps>(engine: &Rc<E>, sh: Shared, program: E::Program, first: Process, caller: Option<usize>) -> (Result<ProcessEnd, Stop>, Shared) {
    let mut job = Job::new(engine.clone(), sh, program, first, caller);
    let ended = loop {
        let mut turning = match job.next() {
            Ok(Next::Run(turning)) => turning,
            Ok(Next::Done(end)) => break Ok(end),
            Err(stop) => break Err(stop),
        };
        let ran = loop {
            let (mut host, live) = job.host(&mut turning);
            let ran = engine.step(live, &mut host);
            if !job.goes_on(&mut turning, &ran) {
                break ran;
            }
        };
        if let Err(stop) = job.leave(turning, ran) {
            break Err(stop);
        }
    };
    (ended, job.sh)
}

/// [`Engine::spawn`] of an engine that runs programs itself.
pub fn run_nested<E: Steps>(engine: &Rc<E>, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
    let program = engine.child(sh, exe)?;
    let (result, owned) = run_job(engine, core::mem::take(sh), program, child, caller);
    *sh = owned;
    result
}
