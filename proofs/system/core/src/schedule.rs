//! Which process of a job runs, and what each waits for: the single authoritative schedule for
//! both the TypeScript runtime (`process-schedule.ts` via `passes-wasm`) and the proof system
//! (docs/WASI_PROCESSES.md; `specs/tla/ProcessSchedule.tla`). Every program the guest runs in a
//! job stops where it waits.
//!
//! A process has one thread or several (docs/THREADS.md), and it is they that take turns and wait.
//! What is said here of a process that runs or waits is said of the thread that does.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const PROCESS_TURN_FUEL: u64 = 100_000_000;
pub const PROCESS_PIPE_CAPACITY: usize = 65_536;
/// What a pipe takes from a program that has no form that stops, where that would have to wait for another process to read.
pub const UNSTOPPED_PIPE_BYTES: usize = 64 * 1024 * 1024;
/// Bytes a write puts in together or not at all.
pub const PROCESS_PIPE_ATOMIC: usize = 4096;
pub const MAX_JOB_PROCS: usize = 4096;
pub const MAX_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub const NEWS_STOPPED: u32 = 2;
pub const NEWS_CONTINUED: u32 = 8;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;
pub const SIGTTIN: i32 = 21;
pub const SIGTTOU: i32 = 22;

pub fn is_stop(signal: i32) -> bool {
    (SIGSTOP..=SIGTTOU).contains(&signal)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessEnd {
    pub exit_code: i32,
    pub signal: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum End {
    Read,
    Write,
}
pub type PipeEnd = (u32, End);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FutexWord {
    /// An address in the calling process's own linear memory.
    Local(u32),
    /// An offset inside a `MAP_SHARED` region shared across processes (or a runtime-assigned shared key).
    Shared(u32, u64),
}

/// What a process waits for that no other process of its job can give it (long-running jobs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutsideWait {
    pub stdin: bool,
    pub until: Option<u64>,
    pub http: Option<String>,
    pub event: bool,
    pub fed: bool,
    pub news: bool,
}

impl OutsideWait {
    pub fn is_empty(&self) -> bool {
        !self.stdin && self.until.is_none() && self.http.is_none() && !self.event && !self.fed && !self.news
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    Child { pid: u32, group: Option<u32>, news: u32 },
    /// Until one of these can be read, or takes so many bytes.
    Pipe { ends: Vec<PipeEnd>, room: usize, outside: Option<OutsideWait> },
    Futex { at: FutexWord, outside: Option<OutsideWait> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Ready,
    Running,
    Waiting(Wait),
}

/// The time limit of a wait: `due`, the time of the run (`Shared::now`) at which it is over, and whether it has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timer {
    pub due: u64,
    pub elapsed: bool,
}

struct Thread {
    of: u32,
    state: State,
    timer: Option<Timer>,
    /// Another thread woke it, and it has not heard of it yet.
    interrupted: bool,
}

struct Scheduled {
    parent: u32,
    /// Each named by the process that began it. A child is in its parent's.
    session: u32,
    group: u32,
    end: Option<ProcessEnd>,
    /// The signal that stopped it, or 0. None of its threads runs until it is continued.
    stopped: i32,
    /// Of a stopped one: the signal that ends it once it is continued, or 0.
    ending: i32,
    /// What its parent has not been told (`NEWS_STOPPED`, `NEWS_CONTINUED`), or 0.
    news: u32,
    /// Those that live, by their IDs, of the same numbers as the PIDs. The first one's is the process's PID.
    threads: BTreeSet<u32>,
    memory: u64,
    /// Of one that ended: which of the job's ends it was.
    ended_at: u64,
    /// How many descriptors it has for each pipe end.
    ends: BTreeMap<PipeEnd, u32>,
}

/// How a pipe is fed from outside the job (`0` = no, `1` = `true`, `2` = `'news'`).
pub const FED_NONE: u8 = 0;
pub const FED_ANSWERS: u8 = 1;
pub const FED_NEWS: u8 = 2;

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
    /// External byte count tracked when the runtime holds pipe payloads (`Uint8Array | StoredBytes`) outside Wasm.
    extra_len: usize,
    fed: u8,
    readers: BTreeSet<u32>,
    writers: BTreeSet<u32>,
    /// How often each end is kept though no process has it: a connection's that nobody has accepted, or a descriptor's on its way.
    kept_read: u32,
    kept_write: u32,
}

impl Pipe {
    fn len(&self) -> usize {
        self.bytes.len() + self.extra_len
    }
    fn has_readers(&self) -> bool {
        !self.readers.is_empty() || self.kept_read > 0
    }
    fn has_writers(&self) -> bool {
        !self.writers.is_empty() || self.kept_write > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The process and its thread.
    Run(u32, u32),
    Done(ProcessEnd),
    Deadlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickExt {
    Run(u32, u32),
    Done(ProcessEnd),
    Deadlock,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Again,
    NoMemory,
}

/// Why nothing can be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    Waits,
    BrokenPipe,
}

/// Result of `reap_ext`: an exit/signal end, a stop/continue notification, `None` while waiting/nothing yet, or `Err(())` for `ECHILD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReapOutcome {
    End(ProcessEnd),
    Stopped(i32),
    Continued,
}

/// Snapshot representation of a `ProcessSchedule` between turns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadSnapshot {
    pub tid: u32,
    pub wait: Option<Wait>,
    pub interrupted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent: u32,
    pub wait: Option<Wait>,
    pub end: Option<ProcessEnd>,
    pub memory: u64,
    pub ended_at: Option<u64>,
    pub interrupted: bool,
    pub group: u32,
    pub session: u32,
    pub stopped: i32,
    pub ending: i32,
    pub news: u32,
    pub left: bool,
    pub threads: Vec<ThreadSnapshot>,
    pub ends: Vec<(PipeEnd, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleSnapshot {
    pub next_pid: u32,
    pub next_pipe: u32,
    pub cut: Option<(u32, u64)>,
    pub ready: Vec<u32>,
    pub waiting: Option<Vec<u32>>,
    pub processes: Vec<ProcessSnapshot>,
    /// `(pipe_id, byte_length)`
    pub pipes: Vec<(u32, usize)>,
    pub kept: Vec<PipeEnd>,
}

pub struct ProcessSchedule {
    next_pid: u32,
    next_pipe: u32,
    cut: Option<(u32, u64)>,
    /// The thread.
    running: Option<u32>,
    memory: u64,
    ready: VecDeque<u32>,
    /// The threads that wait, the one that has for longest first.
    waiting: Vec<u32>,
    threads: BTreeMap<u32, Thread>,
    procs: BTreeMap<u32, Scheduled>,
    pipes: BTreeMap<u32, Pipe>,
    limit_memory: u64,
    limit_processes: usize,
    /// Whether another thread was ready, or waited until a time, at some time since the running one's turn began.
    crowded: bool,
    /// How many processes have ended.
    ends: u64,
    /// How many processes are currently stopped.
    halted: usize,
    /// The pipes of which one end has lost its last holder while the other has one, in that order, until `take_released`.
    released: Vec<u32>,
}

/// The child of a wait for any one.
pub const ANY_CHILD: u32 = u32::MAX;

impl Default for ProcessSchedule {
    fn default() -> Self {
        Self::new(MAX_JOB_MEMORY_BYTES, MAX_JOB_PROCS)
    }
}

impl ProcessSchedule {
    pub fn new(limit_memory: u64, limit_processes: usize) -> Self {
        let mut first = Self {
            next_pid: 2,
            next_pipe: 1,
            cut: None,
            running: None,
            memory: 0,
            ready: VecDeque::from([1]),
            waiting: Vec::new(),
            threads: BTreeMap::new(),
            procs: BTreeMap::new(),
            pipes: BTreeMap::new(),
            limit_memory,
            limit_processes,
            crowded: false,
            ends: 0,
            halted: 0,
            released: Vec::new(),
        };
        first.process(1, 0, 0);
        first.thread_of(1, 1, State::Ready);
        first
    }

    fn process(&mut self, pid: u32, parent: u32, memory: u64) {
        let (session, group) = self.place_of(parent).unwrap_or((pid, pid));
        self.procs.insert(
            pid,
            Scheduled {
                parent,
                session,
                group,
                end: None,
                stopped: 0,
                ending: 0,
                news: 0,
                threads: BTreeSet::new(),
                memory,
                ended_at: 0,
                ends: BTreeMap::new(),
            },
        );
    }

    fn thread_of(&mut self, pid: u32, tid: u32, state: State) {
        self.procs.get_mut(&pid).expect("process").threads.insert(tid);
        self.threads.insert(tid, Thread { of: pid, state, timer: None, interrupted: false });
    }

    fn may_run(&self, tid: u32) -> bool {
        self.halted == 0 || self.procs[&self.threads[&tid].of].stopped == 0
    }

    fn try_one(&self, pid: u32) -> Result<&Scheduled, String> {
        match self.procs.get(&pid) {
            Some(p) if p.end.is_none() => Ok(p),
            _ => Err(format!("PROCESS_SCHEDULE_NOT_LIVE:{pid}")),
        }
    }

    fn try_runs(&self, pid: u32) -> Result<u32, String> {
        self.running
            .filter(|tid| self.threads[tid].of == pid)
            .ok_or_else(|| format!("PROCESS_SCHEDULE_NOT_RUNNING:{pid}"))
    }

    fn asks(&self, pid: u32) -> u32 {
        match self.running {
            Some(tid) if self.threads[&tid].of == pid => tid,
            _ => pid,
        }
    }

    pub fn next_pid(&self) -> u32 {
        self.next_pid
    }
    pub fn memory(&self) -> u64 {
        self.memory
    }
    pub fn limit_memory(&self) -> u64 {
        self.limit_memory
    }
    pub fn limit_processes(&self) -> usize {
        self.limit_processes
    }
    pub fn size(&self) -> usize {
        self.procs.len()
    }
    pub fn pipe_count(&self) -> usize {
        self.pipes.len()
    }
    pub fn ready_pids(&self) -> Vec<u32> {
        self.ready.iter().copied().filter(|&tid| self.may_run(tid)).map(|tid| self.threads[&tid].of).collect()
    }
    pub fn running_pid(&self) -> Option<u32> {
        self.running.map(|tid| self.threads[&tid].of)
    }
    pub fn untold(&self) -> bool {
        self.threads.values().any(|t| t.interrupted)
    }

    /// Whether another could run after a turn: one is ready, or waits until a time.
    pub fn contended(&self) -> bool {
        self.ready.iter().any(|&tid| self.may_run(tid))
            || self.waiting.iter().any(|&tid| self.threads[&tid].timer.is_some() && self.may_run(tid))
    }
    pub fn crowded(&self) -> bool {
        self.crowded
    }
    pub fn live(&self, pid: u32) -> bool {
        self.procs.get(&pid).is_some_and(|p| p.end.is_none())
    }
    pub fn waits(&self, pid: u32) -> bool {
        self.procs.get(&pid).is_some_and(|p| {
            p.end.is_none() && p.threads.iter().all(|tid| matches!(self.threads[tid].state, State::Waiting(_)))
        })
    }
    pub fn has(&self, pid: u32) -> bool {
        self.procs.contains_key(&pid)
    }
    pub fn single(&self) -> bool {
        let mut count = 0usize;
        for p in self.procs.values() {
            if p.end.is_none() {
                count += 1;
                if count > 1 {
                    return false;
                }
            }
        }
        count == 1
    }
    pub fn living(&self) -> Vec<u32> {
        self.procs.iter().filter(|(_, p)| p.end.is_none()).map(|(&pid, _)| pid).collect()
    }
    pub fn living_count(&self) -> usize {
        self.procs.values().filter(|p| p.end.is_none()).count()
    }
    pub fn end_of(&self, pid: u32) -> Option<ProcessEnd> {
        self.procs.get(&pid).and_then(|p| p.end)
    }
    pub fn wait_of(&self, tid: u32) -> Option<&Wait> {
        match self.threads.get(&tid).map(|t| &t.state) {
            Some(State::Waiting(w)) => Some(w),
            _ => None,
        }
    }
    pub fn parent_of(&self, pid: u32) -> Option<u32> {
        self.procs.get(&pid).map(|p| p.parent).filter(|&p| p != 0)
    }
    /// The session and process group of a process that lives or that nobody has asked about.
    pub fn place_of(&self, pid: u32) -> Option<(u32, u32)> {
        self.procs.get(&pid).map(|p| (p.session, p.group))
    }
    pub fn members(&self, group: u32) -> Vec<u32> {
        self.procs.iter().filter(|(_, p)| p.end.is_none() && p.group == group).map(|(&pid, _)| pid).collect()
    }
    pub fn within(&self, session: u32, group: u32) -> bool {
        self.procs.values().any(|p| p.end.is_none() && p.group == group && p.session == session)
    }
    /// `pid` begins a session and a process group of its own, or leads one already. Not one that leads a group alone: others may be in that.
    pub fn setsid(&mut self, pid: u32) -> bool {
        let p = self.procs.get_mut(&pid).expect("process");
        if p.session != pid {
            if p.group == pid {
                return false;
            }
            (p.session, p.group) = (pid, pid);
        }
        true
    }
    pub fn try_setsid(&mut self, pid: u32) -> Result<bool, String> {
        self.try_one(pid)?;
        Ok(self.setsid(pid))
    }
    /// `pid` puts `target`, itself or a child, into the process group `group`, or into one that this begins. `Err(true)`: there is no such process.
    pub fn setpgid(&mut self, pid: u32, target: u32, group: u32) -> Result<(), bool> {
        let session = self.procs[&pid].session;
        let Some(p) = self.procs.get(&target).filter(|p| p.end.is_none() && (target == pid || p.parent == pid)) else {
            return Err(true);
        };
        if p.session != session || p.session == target || (group != target && !self.within(session, group)) {
            return Err(false);
        }
        self.procs.get_mut(&target).expect("process").group = group;
        Ok(())
    }
    pub fn try_setpgid(&mut self, pid: u32, target: u32, group: u32) -> Result<Result<(), bool>, String> {
        self.try_one(pid)?;
        Ok(self.setpgid(pid, target, group))
    }
    /// Whether `pid` may start a child in the process group `group` (`starts_in`).
    pub fn may_start_in(&self, pid: u32, group: i32) -> bool {
        group == 0 || group == -1 || (group > 0 && self.within(self.procs[&pid].session, group as u32))
    }
    pub fn try_may_start_in(&self, pid: u32, group: i32) -> Result<bool, String> {
        self.try_one(pid)?;
        Ok(self.may_start_in(pid, group))
    }
    /// `child` has just started: into the process group `group`, or one of its own (0), or a session of its own (-1).
    pub fn starts_in(&mut self, child: u32, group: i32) {
        let p = self.procs.get_mut(&child).expect("process");
        p.group = if group > 0 { group as u32 } else { child };
        if group == -1 {
            p.session = child;
        }
    }
    pub fn try_starts_in(&mut self, child: u32, group: i32) -> Result<(), String> {
        self.try_one(child)?;
        self.starts_in(child, group);
        Ok(())
    }
    /// Whom a signal is for that `pid` sends to `to`, as `kill` has it: a process, the group of `pid` (0), all but `pid` and the first
    /// (-1), or the group -`to`. Those that live, by PID and `pid` last, since it may end. `None` where nobody is, not even one that has
    /// ended and nobody has asked about.
    pub fn targets(&self, pid: u32, to: i32) -> Option<Vec<u32>> {
        let group = if to == 0 { self.procs[&pid].group } else { to.unsigned_abs() };
        let mut some = false;
        let mut live = Vec::new();
        for (&at, p) in &self.procs {
            if if to > 0 {
                at == group
            } else if to == -1 {
                at != pid && at != 1
            } else {
                p.group == group
            } {
                some = true;
                if p.end.is_none() && at != pid {
                    live.push(at);
                }
            }
        }
        if some && (to > 0 && group == pid || to <= 0 && to != -1 && self.procs[&pid].group == group) {
            if self.procs.get(&pid).is_some_and(|p| p.end.is_none()) {
                live.push(pid);
            }
        }
        some.then_some(live)
    }
    pub fn try_targets(&self, pid: u32, to: i32) -> Result<Option<Vec<u32>>, String> {
        if to == 0 {
            self.try_one(pid)?;
        }
        Ok(self.targets(pid, to))
    }
    pub fn children_of(&self, pid: u32) -> usize {
        self.procs.values().filter(|p| p.parent == pid).count()
    }

    /// The thread of `pid` that runs.
    fn runs(&self, pid: u32) -> u32 {
        let tid = self.running.filter(|tid| self.threads[tid].of == pid);
        tid.expect("PROCESS_SCHEDULE_NOT_RUNNING")
    }
    fn running(&mut self, pid: u32) -> &mut Thread {
        let tid = self.runs(pid);
        self.threads.get_mut(&tid).expect("thread")
    }
    /// The thread that runs.
    pub fn thread(&self) -> Option<u32> {
        self.running
    }

    fn outside_of(&self, wait: &Wait) -> Option<OutsideWait> {
        match wait {
            Wait::Child { .. } => None,
            Wait::Futex { outside, .. } => outside.clone(),
            Wait::Pipe { ends, outside, .. } => {
                let mut answers = false;
                let mut news = false;
                for &(pipe, end) in ends {
                    if end == End::Read {
                        if let Some(p) = self.pipes.get(&pipe) {
                            if p.fed == FED_ANSWERS {
                                answers = true;
                            } else if p.fed == FED_NEWS {
                                news = true;
                            }
                        }
                    }
                }
                if answers || news {
                    let mut o = outside.clone().unwrap_or_default();
                    if answers {
                        o.fed = true;
                    }
                    if news {
                        o.news = true;
                    }
                    Some(o)
                } else {
                    outside.clone()
                }
            }
        }
    }

    /// The threads that wait for something outside the job, sorted by `tid`.
    pub fn outside(&self) -> Vec<(u32, u32, OutsideWait)> {
        let mut out = Vec::new();
        for (&tid, t) in &self.threads {
            if let State::Waiting(wait) = &t.state {
                if let Some(o) = self.outside_of(wait) {
                    out.push((t.of, tid, o));
                }
            }
        }
        out
    }

    /// Who runs `now`. That is set on to when the first is due, where nobody can go on before.
    pub fn next(&mut self, now: &mut u64) -> Pick {
        match self.next_ext(&[], Some(now)) {
            PickExt::Run(pid, tid) => Pick::Run(pid, tid),
            PickExt::Done(end) => Pick::Done(end),
            PickExt::Deadlock | PickExt::Idle => Pick::Deadlock,
        }
    }

    /// Extended `next` supporting `below` (threads blocked on the host stack) and `OutsideWait` (`PickExt::Idle`).
    pub fn next_ext(&mut self, below: &[u32], mut now: Option<&mut u64>) -> PickExt {
        if let Some(tid) = self.running {
            return PickExt::Run(self.threads[&tid].of, tid);
        }
        let mut sleepers: Vec<(u64, u32)> = self
            .waiting
            .iter()
            .filter_map(|&tid| Some((self.threads[&tid].timer?.due, tid)))
            .collect();
        sleepers.sort_unstable();
        let current_now = now.as_deref().copied().unwrap_or(0);
        for &(due, tid) in &sleepers {
            if due <= current_now {
                self.elapse(tid);
            }
        }
        let mut at = self.ready.iter().position(|&tid| !below.contains(&tid) && self.may_run(tid));
        if at.is_none() {
            if let Some(&(due, tid)) = sleepers
                .iter()
                .find(|&&(_, tid)| !self.threads[&tid].timer.is_some_and(|t| t.elapsed) && !below.contains(&tid) && self.may_run(tid))
            {
                if let Some(now_ref) = now.as_deref_mut() {
                    *now_ref = due;
                }
                self.elapse(tid);
                at = self.ready.iter().position(|&tid| !below.contains(&tid) && self.may_run(tid));
            }
        }
        if let Some(idx) = at {
            let tid = self.ready.remove(idx).expect("ready index");
            let thread = self.threads.get_mut(&tid).expect("thread");
            thread.state = State::Running;
            let pid = thread.of;
            self.running = Some(tid);
            self.crowded = self.contended();
            return PickExt::Run(pid, tid);
        }
        let end = self.procs[&1].end;
        if self.ready.iter().any(|&tid| self.may_run(tid)) {
            return PickExt::Deadlock;
        }
        for (pid, tid, outside) in self.outside() {
            if self.may_run(tid)
                && (end.is_none()
                    || outside.until.is_some()
                    || outside.http.is_some()
                    || outside.fed
                    || self.procs[&pid].session != 1)
            {
                return PickExt::Idle;
            }
        }
        end.map_or(PickExt::Deadlock, PickExt::Done)
    }

    fn elapse(&mut self, tid: u32) {
        self.threads.get_mut(&tid).expect("thread").timer.as_mut().expect("a time limit").elapsed = true;
        self.wake(tid);
    }

    /// Something happened outside the job: the thread `tid` looks whether it is what it waits for.
    pub fn wake_tid(&mut self, tid: u32) {
        if self.threads.get(&tid).is_some_and(|t| matches!(t.state, State::Waiting(_))) {
            self.wake(tid);
        }
    }

    /// The process that has just begun to wait does not after all.
    pub fn unblock(&mut self, pid: u32) -> Result<(), String> {
        if self.running.is_some() {
            return Err(format!("PROCESS_SCHEDULE_NOT_WAITING:{pid}"));
        }
        let Some(pos) = self.waiting.iter().rposition(|&tid| self.threads[&tid].of == pid) else {
            return Err(format!("PROCESS_SCHEDULE_NOT_WAITING:{pid}"));
        };
        let tid = self.waiting.remove(pos);
        self.threads.get_mut(&tid).expect("thread").state = State::Running;
        self.running = Some(tid);
        Ok(())
    }

    /// The turn of the process that runs is over: it goes on after those that are ready.
    pub fn pass(&mut self, pid: u32) {
        self.try_pass(pid).expect("PROCESS_SCHEDULE_NOT_RUNNING");
    }
    pub fn try_pass(&mut self, pid: u32) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        self.threads.get_mut(&tid).expect("thread").state = State::Ready;
        self.running = None;
        self.ready.push_back(tid);
        Ok(())
    }

    /// The step is over within a turn of `pid`, which has used `used` of it. It goes on first in the next step.
    pub fn cut(&mut self, pid: u32, used: u64) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        self.threads.get_mut(&tid).expect("thread").state = State::Ready;
        self.running = None;
        self.ready.push_front(tid);
        self.cut = Some((tid, used));
        Ok(())
    }

    /// What the process that `next` has picked used of its turn before, in the last step.
    pub fn taken(&mut self, pid: u32) -> u64 {
        let tid = self.asks(pid);
        let used = match self.cut {
            Some((cut_tid, u)) if cut_tid == tid => u,
            _ => 0,
        };
        self.cut = None;
        used
    }

    /// Starts a child of the process that runs: it runs now, and its parent next. A `fork` (`None`) has its
    /// parent's pipe ends and memory, another the `ends` given.
    pub fn start(&mut self, parent: u32, ends: Option<&[PipeEnd]>) -> Result<u32, Refused> {
        self.start_ext(parent, ends, false).expect("PROCESS_SCHEDULE_NOT_RUNNING")
    }

    pub fn start_ext(&mut self, parent: u32, ends: Option<&[PipeEnd]>, later: bool) -> Result<Result<u32, Refused>, String> {
        self.try_one(parent)?;
        let by = self.try_runs(parent)?;
        let from = &self.procs[&parent];
        let fork = ends.is_none();
        let later = !fork && later;
        let memory = if fork { from.memory } else { 0 };
        if self.threads.len() >= self.limit_processes {
            return Ok(Err(Refused::Again));
        }
        if self.memory + memory > self.limit_memory {
            return Ok(Err(Refused::NoMemory));
        }
        let held: Vec<(PipeEnd, u32)> = match ends {
            None => from.ends.iter().map(|(&at, &count)| (at, count)).collect(),
            Some(ends) => ends.iter().map(|&at| (at, 1)).collect(),
        };
        for &(at, _) in &held {
            if !self.pipes.contains_key(&at.0) {
                return Err(format!("PROCESS_SCHEDULE_UNKNOWN_PIPE:{}", at.0));
            }
        }
        let pid = self.next_pid;
        self.next_pid += 1;
        self.process(pid, parent, memory);
        self.thread_of(pid, pid, if later { State::Ready } else { State::Running });
        self.memory += memory;
        for (at, count) in held {
            self.hold(pid, at, count);
        }
        if later {
            self.ready.push_back(pid);
        } else {
            self.threads.get_mut(&by).expect("thread").state = State::Ready;
            self.ready.push_front(by);
            self.running = Some(pid);
        }
        self.crowded = true;
        Ok(Ok(pid))
    }

    /// Starts a thread of the process that runs. It runs after those that are ready, and the one that started it goes on.
    pub fn start_thread(&mut self, pid: u32) -> Result<u32, Refused> {
        self.try_start_thread(pid).expect("PROCESS_SCHEDULE_NOT_RUNNING")
    }
    pub fn try_start_thread(&mut self, pid: u32) -> Result<Result<u32, Refused>, String> {
        self.try_runs(pid)?;
        if self.threads.len() >= self.limit_processes {
            return Ok(Err(Refused::Again));
        }
        let tid = self.next_pid;
        self.next_pid += 1;
        self.thread_of(pid, tid, State::Ready);
        self.ready.push_back(tid);
        self.crowded = true;
        Ok(Ok(tid))
    }

    /// The threads of `pid`.
    pub fn tids(&self, pid: u32) -> impl Iterator<Item = u32> + '_ {
        self.procs.get(&pid).into_iter().flat_map(|p| p.threads.iter().copied())
    }
    pub fn threads_of(&self, pid: u32) -> usize {
        self.procs.get(&pid).map_or(0, |p| p.threads.len())
    }

    /// Ends the wait that the thread `tid` of `pid` may be in. Whether there is such a thread.
    pub fn interrupt_thread(&mut self, pid: u32, tid: u32) -> bool {
        let Some(thread) = self.threads.get_mut(&tid).filter(|t| t.of == pid) else {
            return false;
        };
        if matches!(thread.state, State::Waiting(_)) {
            thread.interrupted = true;
            self.wake(tid);
        }
        true
    }

    /// The thread of `pid` that runs has ended, which is not the last.
    pub fn end_thread(&mut self, pid: u32) {
        self.try_end_thread(pid).expect("PROCESS_SCHEDULE_LAST_THREAD");
    }
    pub fn try_end_thread(&mut self, pid: u32) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        if self.procs[&pid].threads.len() < 2 {
            return Err(format!("PROCESS_SCHEDULE_LAST_THREAD:{pid}"));
        }
        self.running = None;
        self.forget(tid);
        Ok(())
    }

    /// Another program takes the place of the one in `pid`: the thread that runs is its first from here on, and the only one.
    pub fn alone(&mut self, pid: u32) {
        self.try_alone(pid).expect("PROCESS_SCHEDULE_NOT_RUNNING");
    }
    pub fn try_alone(&mut self, pid: u32) -> Result<(), String> {
        self.try_runs(pid)?;
        self.forget_all(pid);
        self.thread_of(pid, pid, State::Running);
        self.running = Some(pid);
        Ok(())
    }

    fn forget_all(&mut self, pid: u32) {
        for tid in self.procs[&pid].threads.clone() {
            self.forget(tid);
        }
    }
    /// The thread `tid` is no more.
    fn forget(&mut self, tid: u32) {
        self.ready.retain(|&other| other != tid);
        self.waiting.retain(|&other| other != tid);
        let of = self.threads.remove(&tid).expect("thread").of;
        self.procs.get_mut(&of).expect("process").threads.remove(&tid);
    }

    /// The memory of `pid` is `bytes` now. The process that has to end for the job to be within its limit, if
    /// one has to: the youngest but the first.
    pub fn holds(&mut self, pid: u32, bytes: u64) -> Option<u32> {
        self.try_holds(pid, bytes).expect("PROCESS_SCHEDULE_NOT_LIVE")
    }
    pub fn try_holds(&mut self, pid: u32, bytes: u64) -> Result<Option<u32>, String> {
        self.try_one(pid)?;
        let p = self.procs.get_mut(&pid).expect("process");
        self.memory = self.memory - p.memory + bytes;
        p.memory = bytes;
        Ok(self.over())
    }
    pub fn over(&self) -> Option<u32> {
        if self.memory <= self.limit_memory {
            return None;
        }
        self.procs.keys().rev().copied().find(|&pid| pid > 1 && self.live(pid))
    }

    /// `pid` ended: its pipe ends close, and its parent may go on.
    pub fn end(&mut self, pid: u32, end: ProcessEnd) {
        let _ = self.end_ext(pid, end);
    }

    /// `pid` ended. Returns sorted process groups with stopped processes that became orphaned.
    pub fn end_ext(&mut self, pid: u32, end: ProcessEnd) -> Result<Vec<u32>, String> {
        self.try_one(pid)?;
        let watched: Vec<u32> = if self.halted == 0 {
            Vec::new()
        } else {
            let mut groups = BTreeSet::new();
            groups.insert(self.procs[&pid].group);
            for p in self.procs.values() {
                if p.parent == pid && p.end.is_none() {
                    groups.insert(p.group);
                }
            }
            groups.into_iter().filter(|&g| !self.orphaned(g)).collect()
        };
        if self.procs[&pid].stopped != 0 {
            self.halted -= 1;
        }
        if let Some(p) = self.procs.get_mut(&pid) {
            p.stopped = 0;
            p.ending = 0;
            p.news = 0;
        }
        if self.running.is_some_and(|tid| self.threads[&tid].of == pid) {
            self.running = None;
        }
        self.forget_all(pid);
        let p = self.procs.get_mut(&pid).expect("process");
        p.end = Some(end);
        self.ends += 1;
        p.ended_at = self.ends;
        self.memory -= p.memory;
        let (parent, ends) = (p.parent, core::mem::take(&mut p.ends));
        for at in ends.into_keys() {
            self.drop_end(pid, at);
        }
        // Nobody waits for the children it leaves
        let left: Vec<u32> = self.procs.iter().filter(|(_, c)| c.parent == pid).map(|(&c, _)| c).collect();
        for child in left {
            if self.live(child) {
                let c = self.procs.get_mut(&child).expect("process");
                c.parent = 0;
                c.news = 0;
            } else {
                self.procs.remove(&child);
            }
        }
        if self.procs.contains_key(&parent) {
            self.tell(pid);
        } else if pid != 1 {
            self.procs.remove(&pid);
        }
        let orphaned_stopped = watched
            .into_iter()
            .filter(|&g| self.orphaned(g) && self.members(g).iter().any(|&at| self.procs[&at].stopped != 0))
            .collect();
        Ok(orphaned_stopped)
    }

    /// The parent of `pid` goes on if it waits for what has happened to it.
    fn tell(&mut self, pid: u32) {
        let Some(p) = self.procs.get(&pid) else {
            return;
        };
        let (parent, p_group, ended, p_news) = (p.parent, p.group, p.end.is_some(), p.news);
        self.wake_all(|t| {
            t.of == parent
                && matches!(
                    t.state,
                    State::Waiting(Wait::Child { pid: w_pid, group: w_group, news: w_news })
                        if (w_pid == pid || (w_pid == ANY_CHILD && w_group.unwrap_or(p_group) == p_group))
                            && (ended || (w_news & p_news) != 0)
                )
        });
    }

    /// `signal` stops `pid`: none of its threads is picked any more. Whether it was not stopped yet.
    pub fn stop(&mut self, pid: u32, signal: i32) -> Result<bool, String> {
        self.try_one(pid)?;
        let p = self.procs.get_mut(&pid).expect("process");
        if p.stopped != 0 {
            return Ok(false);
        }
        p.stopped = signal;
        p.news = if p.parent == 0 { 0 } else { NEWS_STOPPED };
        self.halted += 1;
        self.tell(pid);
        Ok(true)
    }

    /// `pid` goes on where it was. Returns `Some(ending_signal_or_0)` if stopped, `None` if not stopped.
    pub fn continue_proc(&mut self, pid: u32) -> Result<Option<i32>, String> {
        self.try_one(pid)?;
        let p = self.procs.get_mut(&pid).expect("process");
        if p.stopped == 0 {
            return Ok(None);
        }
        let ending = p.ending;
        p.stopped = 0;
        p.ending = 0;
        p.news = if p.parent == 0 { 0 } else { NEWS_CONTINUED };
        self.halted -= 1;
        self.wake_all(|t| t.of == pid && matches!(t.state, State::Waiting(Wait::Pipe { .. })));
        self.tell(pid);
        Ok(Some(ending))
    }

    pub fn stopped_by(&self, pid: u32) -> i32 {
        if self.halted == 0 {
            0
        } else {
            self.procs.get(&pid).map_or(0, |p| p.stopped)
        }
    }

    pub fn ends_later(&mut self, pid: u32, signal: i32) -> Result<(), String> {
        self.try_one(pid)?;
        let p = self.procs.get_mut(&pid).expect("process");
        p.ending = if p.ending == 0 { signal } else { p.ending.min(signal) };
        Ok(())
    }

    pub fn orphaned(&self, group: u32) -> bool {
        !self.members(group).into_iter().any(|pid| {
            let p = &self.procs[&pid];
            self.procs
                .get(&p.parent)
                .is_some_and(|from| from.end.is_none() && from.session == p.session && from.group != group)
        })
    }

    pub fn abandon(&mut self, child: u32) -> Result<(), String> {
        self.end_ext(child, ProcessEnd { exit_code: 127, signal: None })?;
        self.procs.remove(&child);
        Ok(())
    }

    /// How child `child` ended, which can be asked once: `None` for no child of `pid`'s, `Some(None)` while it
    /// lives; `wait`: then the process waits for it.
    pub fn reap(&mut self, pid: u32, child: u32, wait: bool) -> Option<Option<ProcessEnd>> {
        match self.reap_ext(pid, child, wait, None, 0).expect("PROCESS_SCHEDULE_NOT_LIVE") {
            None => None,
            Some(None) => Some(None),
            Some(Some(ReapOutcome::End(end))) => Some(Some(end)),
            Some(Some(_)) => Some(None),
        }
    }

    pub fn reap_ext(
        &mut self,
        pid: u32,
        child: u32,
        wait: bool,
        group: Option<u32>,
        news_mask: u32,
    ) -> Result<Option<Option<ReapOutcome>>, String> {
        self.try_one(pid)?;
        if child != ANY_CHILD {
            let Some(c) = self.procs.get(&child).filter(|c| c.parent == pid) else {
                return Ok(None);
            };
            if let Some(end) = c.end {
                self.procs.remove(&child);
                return Ok(Some(Some(ReapOutcome::End(end))));
            }
            let news = c.news & news_mask;
            if news != 0 {
                let stopped = c.stopped;
                self.procs.get_mut(&child).expect("child").news = 0;
                return Ok(Some(Some(if news == NEWS_STOPPED {
                    ReapOutcome::Stopped(stopped)
                } else {
                    ReapOutcome::Continued
                })));
            }
        }
        if wait {
            self.try_block(pid, Wait::Child { pid: child, group, news: news_mask })?;
        }
        Ok(Some(None))
    }

    /// What `reap` of any child of `pid` is about: of those that have ended the one that did first, `ANY_CHILD`
    /// while it has children and all live (which `reap` waits for), and `None` without any.
    pub fn first_ended(&self, pid: u32) -> Option<u32> {
        self.first_to_tell(pid, None, 0)
    }

    /// What `reap_ext` of any child of `pid` (optionally in `group`, with `news_mask`) is about.
    pub fn first_to_tell(&self, pid: u32, group: Option<u32>, news_mask: u32) -> Option<u32> {
        let mut first_ended: Option<(u32, u64)> = None;
        let mut first_news: Option<u32> = None;
        let mut any = false;
        for (&cid, c) in &self.procs {
            if c.parent != pid || group.is_some_and(|g| c.group != g) {
                continue;
            }
            any = true;
            if c.end.is_some() && first_ended.is_none_or(|(_, t)| c.ended_at < t) {
                first_ended = Some((cid, c.ended_at));
            }
            if (c.news & news_mask) != 0 && first_news.is_none() {
                first_news = Some(cid);
            }
        }
        first_ended
            .map(|(cid, _)| cid)
            .or(first_news)
            .or(if any { Some(ANY_CHILD) } else { None })
    }

    /// A new pipe, both ends of which `pid` holds.
    pub fn pipe(&mut self, pid: u32) -> u32 {
        self.try_pipe(pid).expect("PROCESS_SCHEDULE_NOT_LIVE")
    }
    pub fn try_pipe(&mut self, pid: u32) -> Result<u32, String> {
        self.try_one(pid)?;
        let pipe = self.next_pipe;
        self.next_pipe += 1;
        self.pipes.insert(pipe, Pipe::default());
        self.hold(pid, (pipe, End::Read), 1);
        self.hold(pid, (pipe, End::Write), 1);
        Ok(pipe)
    }

    /// `pid` has one more descriptor for an end. One that is not part of the job yet, or no longer, has none to count.
    pub fn open(&mut self, pid: u32, at: PipeEnd) {
        if self.live(pid) {
            self.hold(pid, at, 1);
        }
    }
    pub fn try_open(&mut self, pid: u32, at: PipeEnd) -> Result<(), String> {
        self.try_one(pid)?;
        if !self.pipes.contains_key(&at.0) {
            return Err(format!("PROCESS_SCHEDULE_UNKNOWN_PIPE:{}", at.0));
        }
        self.hold(pid, at, 1);
        Ok(())
    }

    /// `pid` has one less.
    pub fn close(&mut self, pid: u32, at: PipeEnd) {
        let Some(count) = self.procs.get_mut(&pid).and_then(|p| p.ends.get_mut(&at)) else { return };
        *count -= 1;
        if *count == 0 {
            self.procs.get_mut(&pid).expect("process").ends.remove(&at);
            self.drop_end(pid, at);
        }
    }

    fn hold(&mut self, pid: u32, at: PipeEnd, count: u32) {
        *self.procs.get_mut(&pid).expect("process").ends.entry(at).or_insert(0) += count;
        let pipe = self.pipes.get_mut(&at.0).expect("pipe");
        if at.1 == End::Read { &mut pipe.readers } else { &mut pipe.writers }.insert(pid);
    }

    /// `pid` no longer holds the end `at`. Whoever waits at the other one goes on when nobody does.
    fn drop_end(&mut self, pid: u32, at: PipeEnd) {
        let pipe = self.pipes.get_mut(&at.0).expect("pipe");
        let holders = if at.1 == End::Read { &mut pipe.readers } else { &mut pipe.writers };
        holders.remove(&pid);
        if if at.1 == End::Read { pipe.has_readers() } else { pipe.has_writers() } {
            return;
        }
        let gone = !pipe.has_readers() && !pipe.has_writers();
        self.changed(at.0);
        if gone {
            self.pipes.remove(&at.0);
        } else {
            self.released.push(at.0);
        }
    }

    /// What a pipe holds, how much more goes into it, and whether anyone holds its reading and its writing end.
    pub fn state(&self, pipe: u32) -> (usize, usize, bool, bool) {
        let Some(p) = self.pipes.get(&pipe) else {
            return (0, PROCESS_PIPE_CAPACITY, false, false);
        };
        let len = p.len();
        (len, PROCESS_PIPE_CAPACITY.saturating_sub(len), p.has_readers(), p.has_writers())
    }

    /// The bytes a pipe holds.
    pub fn length(&self, pipe: u32) -> usize {
        self.pipes.get(&pipe).map_or(0, Pipe::len)
    }

    /// Alias of `state`.
    pub fn pipe_state(&self, pipe: u32) -> (usize, usize, bool, bool) {
        self.state(pipe)
    }

    /// Hold a pipe end outside any process (e.g. pending accept queue or in-flight SCM_RIGHTS).
    pub fn keep(&mut self, (pipe, end): PipeEnd) {
        if let Some(p) = self.pipes.get_mut(&pipe) {
            match end {
                End::Read => p.kept_read += 1,
                End::Write => p.kept_write += 1,
            }
        }
    }

    /// Release an unattached hold on a pipe end.
    pub fn leave(&mut self, (pipe, end): PipeEnd) {
        let Some(p) = self.pipes.get_mut(&pipe) else { return };
        let kept = if end == End::Read { &mut p.kept_read } else { &mut p.kept_write };
        if *kept == 0 {
            return;
        }
        *kept -= 1;
        if if end == End::Read { p.has_readers() } else { p.has_writers() } {
            return;
        }
        let gone = !p.has_readers() && !p.has_writers();
        self.changed(pipe);
        if gone {
            self.pipes.remove(&pipe);
        } else {
            self.released.push(pipe);
        }
    }

    /// Close a side of a stream pipe for all holders (`sock_shutdown`).
    pub fn shut(&mut self, at: PipeEnd) {
        let (pipe, end) = at;
        let Some(p) = self.pipes.get_mut(&pipe) else { return };
        let (holders, kept) = if end == End::Read { (&mut p.readers, &mut p.kept_read) } else { (&mut p.writers, &mut p.kept_write) };
        if holders.is_empty() && *kept == 0 {
            return;
        }
        *kept = 0;
        for pid in core::mem::take(holders) {
            if let Some(process) = self.procs.get_mut(&pid) {
                process.ends.remove(&at);
            }
        }
        let gone = !p.has_readers() && !p.has_writers();
        self.changed(pipe);
        if gone {
            self.pipes.remove(&pipe);
        } else {
            self.released.push(pipe);
        }
    }

    pub fn take_released(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.released)
    }

    pub fn fed_at(&self, pipe: u32) -> u8 {
        self.pipes.get(&pipe).map_or(0, |p| p.fed)
    }

    /// The pipe holds `bytes` bytes, kept by the runtime, in the place of all it did.
    pub fn replace_len(&mut self, pipe: u32, bytes: usize) {
        let Some(p) = self.pipes.get_mut(&pipe) else { return };
        p.bytes.clear();
        p.extra_len = bytes;
        self.changed(pipe);
    }

    /// The pipes that somebody waits to read.
    pub fn awaited(&self) -> Vec<u32> {
        let mut pipes = BTreeSet::new();
        for tid in &self.waiting {
            if let State::Waiting(Wait::Pipe { ends, .. }) = &self.threads[tid].state {
                pipes.extend(ends.iter().filter(|&&(_, end)| end == End::Read).map(|&(at, _)| at));
            }
        }
        pipes.into_iter().collect()
    }

    /// All processes, those too that ended and nobody has asked about.
    pub fn pids(&self) -> Vec<u32> {
        self.procs.keys().copied().collect()
    }

    /// What the others see of `pid`, by its thread `tid`: parent, group, session, threads, memory, end, state.
    pub fn about(&self, pid: u32, tid: u32) -> Option<(u32, u32, u32, u32, u64, Option<ProcessEnd>, u8)> {
        let p = self.procs.get(&pid)?;
        let asked = p.threads.contains(&tid);
        if !asked && tid != pid {
            return None;
        }
        let waits = |t: &u32| matches!(self.threads[t].state, State::Waiting(_));
        let state = if p.end.is_some() {
            b'Z'
        } else if p.stopped != 0 {
            b'T'
        } else if if asked { !waits(&tid) } else { p.threads.iter().any(|t| !waits(t)) } {
            b'R'
        } else {
            b'S'
        };
        Some((p.parent, p.group, p.session, p.threads.len() as u32, p.memory, p.end, state))
    }

    pub fn feed(&mut self, pipe: u32, fed: u8) {
        if let Some(p) = self.pipes.get_mut(&pipe) {
            p.fed = fed;
        }
    }

    /// Wait until `pipe` has at least `room` free bytes (or no readers left).
    pub fn wait_for_room(&mut self, pid: u32, pipe: u32, room: usize) {
        self.block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Write)]), room, outside: None });
    }
    pub fn try_wait_for_room(&mut self, pid: u32, pipe: u32, room: usize) -> Result<(), String> {
        self.try_block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Write)]), room, outside: None })
    }

    /// The threads of `pid` that are currently waiting: its first thread first if waiting, then in waiting order.
    pub fn waiting_tids_of(&self, pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        if self.threads.get(&pid).is_some_and(|t| matches!(t.state, State::Waiting(_))) {
            out.push(pid);
        }
        for &tid in &self.waiting {
            if tid != pid && self.threads[&tid].of == pid {
                out.push(tid);
            }
        }
        out
    }

    fn listener(&self, pid: u32, may: &impl Fn(u32) -> bool) -> Option<u32> {
        if self.threads.get(&pid).is_some_and(|t| matches!(t.state, State::Waiting(_))) && may(pid) {
            return Some(pid);
        }
        self.waiting.iter().copied().find(|&tid| self.threads[&tid].of == pid && may(tid))
    }

    /// A signal is there that `pid` takes itself: a wait it is in ends, of a thread that `may` take it. That is its first thread if that waits, as on
    /// Linux, or the one that has waited for longest.
    pub fn interrupt_process(&mut self, pid: u32, may: impl Fn(u32) -> bool) {
        if let Some(tid) = self.listener(pid, &may) {
            self.interrupt_thread(pid, tid);
        }
    }

    /// That thread looks again whether it has to wait.
    pub fn rouse_process(&mut self, pid: u32, may: impl Fn(u32) -> bool) {
        if let Some(tid) = self.listener(pid, &may) {
            self.wake_tid(tid);
        }
    }

    /// Ends another process that lives, by a signal. Whether it did.
    pub fn kill_other(&mut self, pid: u32, signal: i32) -> bool {
        let lives = self.live(pid);
        if lives {
            self.end(pid, ProcessEnd { exit_code: 0, signal: Some(signal) });
        }
        lives
    }

    pub fn room_for(&self, pid: u32, pipe: u32, stays: bool) -> usize {
        let Some(p) = self.pipes.get(&pipe) else {
            return 0;
        };
        let total_readers = p.readers.len() + usize::from(p.kept_read > 0);
        let others = total_readers > usize::from(p.readers.contains(&pid));
        let cap = if stays && others { UNSTOPPED_PIPE_BYTES } else { PROCESS_PIPE_CAPACITY };
        cap.saturating_sub(p.len())
    }

    pub fn may_write(&mut self, pid: u32, pipe: u32, bytes: u64, wait: bool) -> Result<usize, Blocked> {
        self.may_write_ext(pid, pipe, bytes, wait, false).expect("PROCESS_SCHEDULE_NOT_RUNNING")
    }

    pub fn may_write_ext(&mut self, pid: u32, pipe: u32, bytes: u64, wait: bool, stays: bool) -> Result<Result<usize, Blocked>, String> {
        if !self.pipes.get(&pipe).is_some_and(|p| p.has_readers()) {
            return Ok(Err(Blocked::BrokenPipe));
        }
        let room = self.room_for(pid, pipe, wait && stays);
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        let whole = bytes.min(PROCESS_PIPE_ATOMIC);
        if room >= whole {
            return Ok(Ok(room.min(bytes)));
        }
        if wait {
            self.try_block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Write)]), room: whole, outside: None })?;
        }
        Ok(Err(Blocked::Waits))
    }

    /// Puts in what `may_write` allowed.
    pub fn put(&mut self, pipe: u32, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.pipes.get_mut(&pipe).expect("pipe").bytes.extend(bytes);
            self.changed(pipe);
        }
    }

    /// Records `bytes` added to an externally stored pipe buffer.
    pub fn put_len(&mut self, pipe: u32, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some(p) = self.pipes.get_mut(&pipe) {
            p.extra_len += bytes;
            self.changed(pipe);
        }
    }

    /// Empties a pipe buffer (both internal and external length).
    pub fn empty(&mut self, pipe: u32) {
        let Some(p) = self.pipes.get_mut(&pipe) else { return };
        if p.len() == 0 {
            return;
        }
        p.bytes.clear();
        p.extra_len = 0;
        self.changed(pipe);
    }

    /// Wakes readers of `pipe` without changing its bytes.
    pub fn stir(&mut self, pipe: u32) {
        self.wake_all(|t| match &t.state {
            State::Waiting(Wait::Pipe { ends, .. }) => ends.iter().any(|&(at, end)| at == pipe && end == End::Read),
            _ => false,
        });
    }

    /// Up to `most` bytes; empty at the end of the pipe. `None`: there are none yet, and with `wait` the process waits for them.
    pub fn read(&mut self, pid: u32, pipe: u32, most: u64, wait: bool) -> Option<Vec<u8>> {
        self.read_ext(pid, pipe, most, wait, false)
    }

    pub fn read_ext(&mut self, pid: u32, pipe: u32, most: u64, wait: bool, keep: bool) -> Option<Vec<u8>> {
        let Some(at) = self.pipes.get_mut(&pipe) else { return Some(Vec::new()) };
        if most == 0 || at.bytes.is_empty() && !at.has_writers() {
            return Some(Vec::new());
        }
        if at.bytes.is_empty() {
            if wait {
                self.block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Read)]), room: 0, outside: None });
            }
            return None;
        }
        let n = usize::try_from(most).unwrap_or(usize::MAX).min(at.bytes.len());
        let out = if keep {
            at.bytes.iter().take(n).copied().collect()
        } else {
            let v = at.bytes.drain(..n).collect();
            self.changed(pipe);
            v
        };
        Some(out)
    }

    /// Checks how many bytes can be read from an externally stored pipe; blocks if empty and `wait` is true.
    /// Does not subtract from `extra_len` yet so the runtime can abort if lazy CAS bytes need loading.
    pub fn read_check(&mut self, pid: u32, pipe: u32, most: usize, wait: bool) -> Result<Option<usize>, String> {
        let Some(at) = self.pipes.get(&pipe) else {
            return Ok(Some(0));
        };
        let len = at.len();
        if most == 0 || (len == 0 && !at.has_writers()) {
            return Ok(Some(0));
        }
        if len == 0 {
            if wait {
                self.try_block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Read)]), room: 0, outside: None })?;
            }
            return Ok(None);
        }
        Ok(Some(most.min(len)))
    }

    /// Commits a non-peeking external read of `taken` bytes and wakes writers if room opened.
    pub fn read_commit(&mut self, pipe: u32, taken: usize) {
        if taken == 0 {
            return;
        }
        if let Some(p) = self.pipes.get_mut(&pipe) {
            p.extra_len = p.extra_len.saturating_sub(taken);
            self.changed(pipe);
        }
    }

    /// The thread of `pid` that runs waits until one of `ends` can be read or written, or until `due`, a time of the run.
    pub fn wait_for(&mut self, pid: u32, ends: Vec<PipeEnd>, due: Option<u64>) {
        self.until(pid, due);
        self.block(pid, Wait::Pipe { ends, room: PROCESS_PIPE_ATOMIC, outside: None });
    }

    pub fn wait_for_ext(&mut self, pid: u32, ends: Vec<PipeEnd>, due: Option<u64>, outside: Option<OutsideWait>) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        if let Some(due) = due {
            self.threads.get_mut(&tid).expect("thread").timer = Some(Timer { due, elapsed: false });
        }
        self.try_block(pid, Wait::Pipe { ends, room: PROCESS_PIPE_ATOMIC, outside })
    }

    /// The thread of `pid` that runs waits at the word `at` until one wakes it (`interrupted`), or until the run has used
    /// `due` fuel.
    pub fn wait_at(&mut self, pid: u32, at: FutexWord, due: Option<u64>) {
        self.until(pid, due);
        self.block(pid, Wait::Futex { at, outside: None });
    }

    pub fn wait_at_ext(&mut self, pid: u32, at: FutexWord, due: Option<u64>, outside: Option<OutsideWait>) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        self.try_block(pid, Wait::Futex { at, outside })?;
        if let Some(due) = due {
            self.threads.get_mut(&tid).expect("thread").timer = Some(Timer { due, elapsed: false });
        }
        Ok(())
    }

    fn until(&mut self, pid: u32, due: Option<u64>) {
        if let Some(due) = due {
            self.running(pid).timer = Some(Timer { due, elapsed: false });
        }
    }

    /// Wakes up to `count` threads waiting at `at` (any process for a shared region, `pid` alone for local memory).
    pub fn wake_at(&mut self, pid: u32, at: FutexWord, count: u32) -> u32 {
        let shared = matches!(at, FutexWord::Shared(_, _));
        let there = |tid: &u32| {
            let t = &self.threads[tid];
            (shared || t.of == pid) && matches!(&t.state, State::Waiting(Wait::Futex { at: w, .. }) if *w == at)
        };
        let woken: Vec<u32> = self.waiting.iter().copied().filter(there).take(count as usize).collect();
        for &tid in &woken {
            self.threads.get_mut(&tid).expect("thread").interrupted = true;
            self.wake(tid);
        }
        woken.len() as u32
    }

    /// Whether a thread ended the wait of the one of `pid` that runs (or its first thread), which is told once.
    pub fn interrupted(&mut self, pid: u32) -> bool {
        let tid = self.asks(pid);
        self.threads.get_mut(&tid).is_some_and(|t| core::mem::take(&mut t.interrupted))
    }
    /// The time limit of the wait it has been woken from and not left (`awake`).
    pub fn timer(&mut self, pid: u32) -> Option<Timer> {
        let tid = self.asks(pid);
        self.threads.get(&tid).and_then(|t| t.timer)
    }
    /// Its wait is over.
    pub fn awake(&mut self, pid: u32) {
        let tid = self.asks(pid);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.timer = None;
        }
    }

    fn block(&mut self, pid: u32, wait: Wait) {
        self.try_block(pid, wait).expect("PROCESS_SCHEDULE_NOT_RUNNING");
    }

    fn try_block(&mut self, pid: u32, wait: Wait) -> Result<(), String> {
        let tid = self.try_runs(pid)?;
        self.threads.get_mut(&tid).expect("thread").state = State::Waiting(wait);
        self.running = None;
        self.waiting.push(tid);
        Ok(())
    }

    fn wake(&mut self, tid: u32) {
        self.threads.get_mut(&tid).expect("thread").state = State::Ready;
        self.waiting.retain(|&other| other != tid);
        self.ready.push_back(tid);
        self.crowded = true;
    }

    /// By their IDs.
    fn wake_all(&mut self, which: impl Fn(&Thread) -> bool) {
        let woken: Vec<u32> = self.threads.iter().filter(|(_, t)| which(t)).map(|(&tid, _)| tid).collect();
        for tid in woken {
            self.wake(tid);
        }
    }

    /// Whoever waits at `pipe` and has got what it waits for goes on.
    fn changed(&mut self, pipe: u32) {
        let p = &self.pipes[&pipe];
        let (length, room) = (p.len(), PROCESS_PIPE_CAPACITY.saturating_sub(p.len()));
        let (readers, writers) = (p.has_readers(), p.has_writers());
        self.wake_all(|t| match &t.state {
            State::Waiting(Wait::Pipe { ends, room: needed, .. }) => ends
                .iter()
                .any(|&(at, end)| at == pipe && if end == End::Read { length > 0 || !writers } else { room >= *needed || !readers }),
            _ => false,
        });
    }

    /// Captures the schedule state between turns. Refuses while a thread is running.
    pub fn snapshot(&self) -> Result<ScheduleSnapshot, String> {
        if let Some(tid) = self.running {
            return Err(format!("PROCESS_SCHEDULE_RUNNING:{tid}"));
        }
        let has_multi_thread = self.procs.values().any(|p| p.threads.len() > 1);
        let mut kept = Vec::new();
        for (&pipe, p) in &self.pipes {
            for _ in 0..p.kept_read {
                kept.push((pipe, End::Read));
            }
            for _ in 0..p.kept_write {
                kept.push((pipe, End::Write));
            }
        }
        let mut processes = Vec::with_capacity(self.procs.len());
        for (&pid, p) in &self.procs {
            let main_t = p.threads.get(&pid).map(|tid| &self.threads[tid]);
            let wait = main_t.and_then(|t| match &t.state {
                State::Waiting(w) => Some(w.clone()),
                _ => None,
            });
            let interrupted = main_t.is_some_and(|t| t.interrupted);
            let left = p.end.is_none() && !p.threads.contains(&pid);
            let threads = if p.threads.len() < 2 && !left {
                Vec::new()
            } else {
                p.threads
                    .iter()
                    .copied()
                    .filter(|&tid| tid != pid)
                    .map(|tid| {
                        let t = &self.threads[&tid];
                        ThreadSnapshot {
                            tid,
                            wait: match &t.state {
                                State::Waiting(w) => Some(w.clone()),
                                _ => None,
                            },
                            interrupted: t.interrupted,
                        }
                    })
                    .collect()
            };
            let ends: Vec<(PipeEnd, u32)> = p.ends.iter().map(|(&at, &count)| (at, count)).collect();
            processes.push(ProcessSnapshot {
                pid,
                parent: p.parent,
                wait,
                end: p.end,
                memory: if p.end.is_some() { 0 } else { p.memory },
                ended_at: if p.ended_at > 0 { Some(p.ended_at) } else { None },
                interrupted,
                group: p.group,
                session: p.session,
                stopped: p.stopped,
                ending: p.ending,
                news: p.news,
                left,
                threads,
                ends,
            });
        }
        let pipes = self.pipes.iter().map(|(&pipe, p)| (pipe, p.len())).collect();
        Ok(ScheduleSnapshot {
            next_pid: self.next_pid,
            next_pipe: self.next_pipe,
            cut: self.cut,
            ready: self.ready.iter().copied().collect(),
            waiting: has_multi_thread.then(|| self.waiting.clone()),
            processes,
            pipes,
            kept,
        })
    }

    /// Restores a validated schedule snapshot. Refuses any state no schedule can be in (`PROCESS_SCHEDULE_STATE_INVALID`).
    pub fn restore(state: ScheduleSnapshot, limit_memory: u64, limit_processes: usize) -> Result<Self, &'static str> {
        const INVALID: &str = "PROCESS_SCHEDULE_STATE_INVALID";
        let mut s = Self {
            next_pid: state.next_pid,
            next_pipe: state.next_pipe,
            cut: None,
            running: None,
            memory: 0,
            ready: VecDeque::new(),
            waiting: Vec::new(),
            threads: BTreeMap::new(),
            procs: BTreeMap::new(),
            pipes: BTreeMap::new(),
            limit_memory,
            limit_processes,
            crowded: false,
            ends: 0,
            halted: 0,
            released: Vec::new(),
        };
        let mut ready_set = BTreeSet::new();
        for &tid in &state.ready {
            if !ready_set.insert(tid) {
                return Err(INVALID);
            }
        }
        let mut waiting_set = BTreeSet::new();
        for (pipe, len) in state.pipes {
            if pipe == 0 || pipe >= state.next_pipe || s.pipes.contains_key(&pipe) {
                return Err(INVALID);
            }
            s.pipes.insert(pipe, Pipe { extra_len: len, ..Pipe::default() });
        }
        for p in state.processes {
            if p.pid == 0 || p.pid >= state.next_pid || s.procs.contains_key(&p.pid) {
                return Err(INVALID);
            }
            if let Some(ended_at) = p.ended_at {
                if p.end.is_none() || ended_at == 0 {
                    return Err(INVALID);
                }
                if ended_at > s.ends {
                    s.ends = ended_at;
                }
            }
            let stopped_ok = p.stopped == 0 || is_stop(p.stopped);
            let ending_ok = p.ending == 0 || (p.stopped != 0 && p.ending > 0 && p.ending <= 64);
            let expected_news = if p.stopped != 0 { NEWS_STOPPED } else { NEWS_CONTINUED };
            let news_ok = p.news == 0 || (p.parent != 0 && p.news == expected_news);
            if !stopped_ok || !ending_ok || !news_ok {
                return Err(INVALID);
            }
            if p.end.is_some() && (p.stopped != 0 || p.news != 0) {
                return Err(INVALID);
            }
            if p.stopped != 0 {
                s.halted += 1;
            }
            if p.left && (p.threads.is_empty() || p.wait.is_some() || p.interrupted) {
                return Err(INVALID);
            }
            s.procs.insert(
                p.pid,
                Scheduled {
                    parent: p.parent,
                    session: p.session,
                    group: p.group,
                    end: p.end,
                    stopped: p.stopped,
                    ending: p.ending,
                    news: p.news,
                    threads: BTreeSet::new(),
                    memory: if p.end.is_some() { 0 } else { p.memory },
                    ended_at: p.ended_at.unwrap_or(0),
                    ends: BTreeMap::new(),
                },
            );
            if p.end.is_some() {
                if !p.ends.is_empty() || !p.threads.is_empty() || p.wait.is_some() || p.interrupted || ready_set.contains(&p.pid) {
                    return Err(INVALID);
                }
                continue;
            }
            let mut all_threads = Vec::with_capacity(p.threads.len() + usize::from(!p.left));
            if !p.left {
                all_threads.push(ThreadSnapshot { tid: p.pid, wait: p.wait, interrupted: p.interrupted });
            }
            all_threads.extend(p.threads);
            for t in all_threads {
                if t.tid == 0 || t.tid >= state.next_pid || s.threads.contains_key(&t.tid) {
                    return Err(INVALID);
                }
                if t.wait.is_some() == ready_set.contains(&t.tid) {
                    return Err(INVALID);
                }
                if t.interrupted && t.wait.is_some() {
                    return Err(INVALID);
                }
                let is_wait = t.wait.is_some();
                let st = match t.wait {
                    Some(w) => State::Waiting(w),
                    None => State::Ready,
                };
                s.procs.get_mut(&p.pid).expect("proc").threads.insert(t.tid);
                s.threads.insert(t.tid, Thread { of: p.pid, state: st, timer: None, interrupted: t.interrupted });
                if is_wait {
                    waiting_set.insert(t.tid);
                }
            }
            s.memory += p.memory;
            for (at, count) in p.ends {
                if count == 0 || !s.pipes.contains_key(&at.0) {
                    return Err(INVALID);
                }
                s.hold(p.pid, at, count);
            }
        }
        if !s.procs.contains_key(&1) || !state.ready.iter().all(|tid| s.threads.contains_key(tid)) {
            return Err(INVALID);
        }
        for (&tid, t) in &s.threads {
            if tid != t.of && s.procs.contains_key(&tid) {
                return Err(INVALID);
            }
        }
        let order = match state.waiting {
            Some(order) => order,
            None => waiting_set.iter().copied().collect(),
        };
        let mut order_seen = BTreeSet::new();
        if order.len() != waiting_set.len() || !order.iter().all(|&tid| waiting_set.contains(&tid) && order_seen.insert(tid)) {
            return Err(INVALID);
        }
        s.waiting = order;
        for at in state.kept {
            if !s.pipes.contains_key(&at.0) {
                return Err(INVALID);
            }
            s.keep(at);
        }
        if s.pipes.values().any(|p| !p.has_readers() && !p.has_writers()) {
            return Err(INVALID);
        }
        if let Some((cut_pid, _)) = state.cut {
            if state.ready.first().copied() != Some(cut_pid) {
                return Err(INVALID);
            }
        }
        s.ready = state.ready.into_iter().collect();
        s.cut = state.cut;
        Ok(s)
    }
}

saved!(ProcessEnd { exit_code, signal });
saved_enum!(End { 0 => Read, 1 => Write });
saved_enum!(FutexWord { 0 => Local(at), 1 => Shared(region, at) });
saved!(OutsideWait { stdin, until, http, event, fed, news });
saved_enum!(Wait { 0 => Child { pid, group, news }, 1 => Pipe { ends, room, outside }, 2 => Futex { at, outside } });
saved_enum!(State { 0 => Ready, 1 => Running, 2 => Waiting(wait) });
saved!(Timer { due, elapsed });
saved!(Thread { of, state, timer, interrupted });
saved!(Scheduled { parent, session, group, end, stopped, ending, news, threads, memory, ended_at, ends });
saved!(Pipe { bytes, extra_len, fed, readers, writers, kept_read, kept_write });
saved!(ProcessSchedule {
    next_pid, next_pipe, cut, running, memory, ready, waiting, threads, procs, pipes, limit_memory, limit_processes, crowded, ends, halted,
    released,
});

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT: ProcessEnd = ProcessEnd { exit_code: 0, signal: None };

    // The cases of `process-schedule.test.ts` for the calls there are here
    #[test]
    fn runs_a_child_first_and_wakes_by_pid() {
        let mut s = ProcessSchedule::default();
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        let pipe = s.pipe(1);
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.next(&mut 0), Pick::Run(2, 2));
        assert_eq!(s.read(2, pipe, 16, true), None);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert!(!s.crowded());
        assert_eq!(s.start(1, None), Ok(3));
        assert_eq!(s.read(3, pipe, 16, true), None);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert_eq!(s.may_write(1, pipe, 5, true), Ok(5));
        s.put(pipe, b"hello");
        assert_eq!(s.ready, [2, 3]);
        assert!(s.crowded());
        s.pass(1);
        assert_eq!(s.next(&mut 0), Pick::Run(2, 2));
        assert_eq!(s.read(2, pipe, 16, true), Some(b"hello".to_vec()));
        assert_eq!(s.ready, [3, 1]);
    }

    #[test]
    fn goes_on_after_the_first_process_and_ends_with_its_code() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        assert_eq!(s.start(1, None), Ok(2));
        s.pass(2);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        s.end(1, ProcessEnd { exit_code: 3, signal: None });
        assert_eq!(s.next(&mut 0), Pick::Run(2, 2));
        s.end(2, EXIT);
        assert_eq!(s.next(&mut 0), Pick::Done(ProcessEnd { exit_code: 3, signal: None }));
    }

    #[test]
    fn writes_up_to_4096_bytes_whole_or_not_at_all() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        let pipe = s.pipe(1);
        assert_eq!(s.may_write(1, pipe, 100_000, true), Ok(65_536));
        s.put(pipe, &[0; 65_000]);
        assert_eq!(s.may_write(1, pipe, 536, true), Ok(536));
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.may_write(2, pipe, 5000, true), Err(Blocked::Waits));
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert_eq!(s.read(1, pipe, 3000, true).map(|b| b.len()), Some(3000));
        assert!(!s.contended());
        assert_eq!(s.read(1, pipe, 1000, true).map(|b| b.len()), Some(1000));
        assert!(s.contended());
    }

    #[test]
    fn says_when_nobody_can_go_on_and_who_may_be_asked_for() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        let pipe = s.pipe(1);
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.start(2, None), Ok(3));
        s.end(3, EXIT);
        assert_eq!(s.next(&mut 0), Pick::Run(2, 2));
        assert_eq!(s.reap(2, 3, true), Some(Some(EXIT)));
        assert_eq!(s.reap(2, 3, true), None);
        assert_eq!(s.read(2, pipe, 1, true), None);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert_eq!(s.reap(1, 2, false), Some(None));
        assert_eq!(s.reap(1, 2, true), Some(None));
        assert_eq!(s.next(&mut 0), Pick::Deadlock);
    }

    #[test]
    fn ends_the_youngest_when_there_is_too_much_memory() {
        let mut s = ProcessSchedule::new(100, 3);
        s.next(&mut 0);
        assert_eq!(s.holds(1, 40), None);
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.start(2, None), Err(Refused::NoMemory));
        assert_eq!(s.start(2, Some(&[])), Ok(3));
        assert_eq!(s.start(3, Some(&[])), Err(Refused::Again));
        assert_eq!(s.holds(3, 20), None);
        assert_eq!(s.holds(3, 21), Some(3));
        s.end(3, ProcessEnd { exit_code: 0, signal: Some(9) });
        assert_eq!(s.over(), None);
    }

    #[test]
    fn has_threads_take_turns_wait_at_words_and_end() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        assert_eq!((s.start_thread(1), s.start_thread(1), s.start_thread(1)), (Ok(2), Ok(3), Ok(4)));
        assert!(s.crowded());
        s.pass(1);
        // They wake in the order in which they began to wait, and only those of the word
        for (tid, at) in [(2, 40), (3, 44), (4, 40)] {
            assert_eq!(s.next(&mut 0), Pick::Run(1, tid));
            s.wait_at(1, FutexWord::Local(at), None);
        }
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert_eq!((s.wake_at(1, FutexWord::Local(40), 1), s.wake_at(1, FutexWord::Local(40), 9), s.wake_at(1, FutexWord::Local(40), 9)), (1, 1, 0));
        s.end_thread(1);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 2));
        assert_eq!((s.interrupted(1), s.interrupted(1)), (true, false));
        // A child of one is any one's to wait for, and has one thread
        assert_eq!(s.start(1, None), Ok(5));
        s.end(5, EXIT);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 2));
        s.end_thread(1);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 4));
        assert_eq!(s.reap(1, 5, true), Some(Some(EXIT)));
        s.alone(1);
        assert_eq!((s.next(&mut 0), s.contended()), (Pick::Run(1, 1), false));
        s.wait_at(1, FutexWord::Local(40), None);
        assert_eq!(s.next(&mut 0), Pick::Deadlock);
    }

    #[test]
    fn ends_a_wait_by_the_time_which_goes_on_when_nobody_can() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        s.start_thread(1).unwrap();
        s.start_thread(1).unwrap();
        s.wait_at(1, FutexWord::Local(40), Some(900));
        assert_eq!(s.next(&mut 0), Pick::Run(1, 2));
        s.wait_at(1, FutexWord::Local(40), Some(500));
        assert_eq!(s.next(&mut 0), Pick::Run(1, 3));
        assert!(s.crowded());
        s.pass(1);
        assert_eq!(s.next(&mut 499), Pick::Run(1, 3));
        s.pass(1);
        // One that is due goes behind those that are ready
        assert_eq!(s.next(&mut 500), Pick::Run(1, 3));
        s.wait_at(1, FutexWord::Local(44), None);
        assert_eq!(s.next(&mut 500), Pick::Run(1, 2));
        assert_eq!(s.timer(1), Some(Timer { due: 500, elapsed: true }));
        s.awake(1);
        s.end_thread(1);
        assert_eq!(s.next(&mut 500), Pick::Run(1, 1));
        assert_eq!((s.timer(1), s.interrupted(1)), (Some(Timer { due: 900, elapsed: true }), false));
        s.awake(1);
        // Nobody can go on before 6000, so it is 6000
        s.wait_at(1, FutexWord::Local(40), Some(6000));
        let mut now = 5000;
        assert_eq!((s.next(&mut now), now), (Pick::Run(1, 1), 6000));
        s.awake(1);
        s.wait_at(1, FutexWord::Local(40), None);
        assert_eq!(s.next(&mut 5000), Pick::Deadlock);
    }

    #[test]
    fn stop_continue_orphans_and_snapshot_roundtrip() {
        let mut s = ProcessSchedule::default();
        s.next(&mut 0);
        let pipe = s.pipe(1);
        let a = s.start(1, None).unwrap();
        assert_eq!(s.read_check(a, pipe, 1, true).unwrap(), None);
        s.next(&mut 0);
        let b = s.start(1, None).unwrap();
        assert_eq!(s.stop(a, SIGTSTP).unwrap(), true);
        assert_eq!(s.stop(a, SIGSTOP).unwrap(), false);
        assert_eq!(s.stopped_by(a), SIGTSTP);
        s.put_len(pipe, 1);
        s.pass(b);
        assert_eq!(s.ready_pids(), alloc::vec![1, b]);
        assert_eq!(s.next(&mut 0), Pick::Run(1, 1));
        assert_eq!(s.reap_ext(1, a, false, None, NEWS_STOPPED | NEWS_CONTINUED).unwrap(), Some(Some(ReapOutcome::Stopped(SIGTSTP))));
        s.cut(1, 42).unwrap();
        let snap = s.snapshot().unwrap();
        let mut restored = ProcessSchedule::restore(snap.clone(), MAX_JOB_MEMORY_BYTES, MAX_JOB_PROCS).unwrap();
        assert_eq!(restored.snapshot().unwrap(), snap);
        assert_eq!(restored.next(&mut 0), Pick::Run(1, 1));
        assert_eq!(restored.taken(1), 42);
        assert_eq!(restored.taken(1), 0);
        assert_eq!(restored.continue_proc(a).unwrap(), Some(0));
        assert_eq!(restored.continue_proc(a).unwrap(), None);
    }
}
