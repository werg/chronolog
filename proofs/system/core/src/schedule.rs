//! Which process of a job runs, and what each waits for: the rules of `process-schedule.ts`, call for call
//! (docs/WASI_PROCESSES.md; `specs/tla/ProcessSchedule.tla`). Every program the
//! guest runs in a job stops where it waits.
//!
//! A process has one thread or several (docs/THREADS.md), and it is they that take turns and wait. What is said here of a
//! process that runs or waits is said of the thread that does.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

pub const PROCESS_TURN_FUEL: u64 = 100_000_000;
pub const PROCESS_PIPE_CAPACITY: usize = 65_536;
/// Bytes a write puts in together or not at all.
pub const PROCESS_PIPE_ATOMIC: usize = 4096;
pub const MAX_JOB_PROCS: usize = 4096;
pub const MAX_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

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
    /// An offset inside a `MAP_SHARED` region shared across processes.
    Shared(u32, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Wait {
    Child(u32),
    /// Until one of these can be read, or takes so many bytes.
    Pipe { ends: Vec<PipeEnd>, room: usize },
    Futex(FutexWord),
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
    /// Those that live, by their IDs, of the same numbers as the PIDs. The first one's is the process's PID.
    threads: BTreeSet<u32>,
    memory: u64,
    /// Of one that ended: which of the job's ends it was.
    ended_at: u64,
    /// How many descriptors it has for each pipe end.
    ends: BTreeMap<PipeEnd, u32>,
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
    readers: BTreeSet<u32>,
    writers: BTreeSet<u32>,
    /// How often each end is kept though no process has it: a connection's that nobody has accepted, or a descriptor's on its way.
    kept_read: u32,
    kept_write: u32,
}

impl Pipe {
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

pub struct ProcessSchedule {
    next_pid: u32,
    next_pipe: u32,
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
        };
        first.process(1, 0, 0);
        first.thread_of(1, 1, State::Ready);
        first
    }

    fn process(&mut self, pid: u32, parent: u32, memory: u64) {
        let (session, group) = self.place_of(parent).unwrap_or((pid, pid));
        self.procs.insert(pid, Scheduled { parent, session, group, end: None, threads: BTreeSet::new(), memory, ended_at: 0, ends: BTreeMap::new() });
    }
    fn thread_of(&mut self, pid: u32, tid: u32, state: State) {
        self.procs.get_mut(&pid).expect("process").threads.insert(tid);
        self.threads.insert(tid, Thread { of: pid, state, timer: None, interrupted: false });
    }

    /// Whether another could run after a turn: one is ready, or waits until a time.
    pub fn contended(&self) -> bool {
        !self.ready.is_empty() || self.waiting.iter().any(|tid| self.threads[tid].timer.is_some())
    }
    pub fn crowded(&self) -> bool {
        self.crowded
    }
    pub fn live(&self, pid: u32) -> bool {
        self.procs.get(&pid).is_some_and(|p| p.end.is_none())
    }
    pub fn has(&self, pid: u32) -> bool {
        self.procs.contains_key(&pid)
    }
    pub fn living_count(&self) -> usize {
        self.procs.values().filter(|p| p.end.is_none()).count()
    }
    pub fn parent_of(&self, pid: u32) -> Option<u32> {
        self.procs.get(&pid).map(|p| p.parent).filter(|&p| p != 0)
    }
    /// The session and process group of a process that lives or that nobody has asked about.
    pub fn place_of(&self, pid: u32) -> Option<(u32, u32)> {
        self.procs.get(&pid).map(|p| (p.session, p.group))
    }
    fn within(&self, session: u32, group: u32) -> bool {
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
    /// `pid` puts `target`, itself or a child, into the process group `group`, or into one that this begins. `Err(true)`: there is no such process.
    pub fn setpgid(&mut self, pid: u32, target: u32, group: u32) -> Result<(), bool> {
        let session = self.procs[&pid].session;
        let Some(p) = self.procs.get(&target).filter(|p| p.end.is_none() && (target == pid || p.parent == pid)) else { return Err(true) };
        if p.session != session || p.session == target || (group != target && !self.within(session, group)) {
            return Err(false);
        }
        self.procs.get_mut(&target).expect("process").group = group;
        Ok(())
    }
    /// Whether `pid` may start a child in the process group `group` (`starts_in`).
    pub fn may_start_in(&self, pid: u32, group: i32) -> bool {
        group == 0 || group == -1 || (group > 0 && self.within(self.procs[&pid].session, group as u32))
    }
    /// `child` has just started: into the process group `group`, or one of its own (0), or a session of its own (-1).
    pub fn starts_in(&mut self, child: u32, group: i32) {
        let p = self.procs.get_mut(&child).expect("process");
        p.group = if group > 0 { group as u32 } else { child };
        if group == -1 {
            p.session = child;
        }
    }
    /// Whom a signal is for that `pid` sends to `to`, as `kill` has it: a process, the group of `pid` (0), all but `pid` and the first
    /// (-1), or the group -`to`. Those that live, by PID and `pid` last, since it may end. `None` where nobody is, not even one that has
    /// ended and nobody has asked about.
    pub fn targets(&self, pid: u32, to: i32) -> Option<Vec<u32>> {
        let group = if to == 0 { self.procs[&pid].group } else { to.unsigned_abs() };
        let mut some = false;
        let mut live = Vec::new();
        for (&at, p) in &self.procs {
            if if to > 0 { at == group } else if to == -1 { at != pid && at != 1 } else { p.group == group } {
                some = true;
                if p.end.is_none() && at != pid {
                    live.push(at);
                }
            }
        }
        if some && (to > 0 && group == pid || to <= 0 && to != -1 && self.procs[&pid].group == group) {
            live.push(pid);
        }
        some.then_some(live)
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

    /// Who runs `now`. That is set on to when the first is due, where nobody can go on before.
    pub fn next(&mut self, now: &mut u64) -> Pick {
        if let Some(tid) = self.running {
            return Pick::Run(self.threads[&tid].of, tid);
        }
        let mut sleepers: Vec<(u64, u32)> = self.waiting.iter().filter_map(|&tid| Some((self.threads[&tid].timer?.due, tid))).collect();
        sleepers.sort_unstable();
        for &(due, tid) in &sleepers {
            if due <= *now {
                self.elapse(tid);
            }
        }
        if let (true, Some(&(due, tid))) = (self.ready.is_empty(), sleepers.first()) {
            *now = due;
            self.elapse(tid);
        }
        if let Some(tid) = self.ready.pop_front() {
            let thread = self.threads.get_mut(&tid).expect("thread");
            thread.state = State::Running;
            let pid = thread.of;
            self.running = Some(tid);
            self.crowded = self.contended();
            return Pick::Run(pid, tid);
        }
        self.procs[&1].end.map_or(Pick::Deadlock, Pick::Done)
    }

    fn elapse(&mut self, tid: u32) {
        self.threads.get_mut(&tid).expect("thread").timer.as_mut().expect("a time limit").elapsed = true;
        self.wake(tid);
    }

    /// The turn of the process that runs is over: it goes on after those that are ready.
    pub fn pass(&mut self, pid: u32) {
        let tid = self.runs(pid);
        self.running(pid).state = State::Ready;
        self.running = None;
        self.ready.push_back(tid);
    }

    /// Starts a child of the process that runs: it runs now, and its parent next. A `fork` (`None`) has its
    /// parent's pipe ends and memory, another the `ends` given.
    pub fn start(&mut self, parent: u32, ends: Option<&[PipeEnd]>) -> Result<u32, Refused> {
        let by = self.runs(parent);
        let from = &self.procs[&parent];
        let memory = if ends.is_none() { from.memory } else { 0 };
        if self.threads.len() >= self.limit_processes {
            return Err(Refused::Again);
        }
        if self.memory + memory > self.limit_memory {
            return Err(Refused::NoMemory);
        }
        let held: Vec<(PipeEnd, u32)> = match ends {
            None => from.ends.iter().map(|(&at, &count)| (at, count)).collect(),
            Some(ends) => ends.iter().map(|&at| (at, 1)).collect(),
        };
        let pid = self.next_pid;
        self.next_pid += 1;
        self.process(pid, parent, memory);
        self.thread_of(pid, pid, State::Running);
        self.memory += memory;
        for (at, count) in held {
            self.hold(pid, at, count);
        }
        self.running(parent).state = State::Ready;
        self.ready.push_front(by);
        self.running = Some(pid);
        self.crowded = true;
        Ok(pid)
    }

    /// Starts a thread of the process that runs. It runs after those that are ready, and the one that started it goes on.
    pub fn start_thread(&mut self, pid: u32) -> Result<u32, Refused> {
        self.runs(pid);
        if self.threads.len() >= self.limit_processes {
            return Err(Refused::Again);
        }
        let tid = self.next_pid;
        self.next_pid += 1;
        self.thread_of(pid, tid, State::Ready);
        self.ready.push_back(tid);
        self.crowded = true;
        Ok(tid)
    }

    /// The threads of `pid`.
    pub fn tids(&self, pid: u32) -> impl Iterator<Item = u32> + '_ {
        self.procs.get(&pid).into_iter().flat_map(|p| p.threads.iter().copied())
    }
    pub fn threads_of(&self, pid: u32) -> usize {
        self.procs[&pid].threads.len()
    }

    /// Ends the wait that the thread `tid` of `pid` may be in. Whether there is such a thread.
    pub fn interrupt_thread(&mut self, pid: u32, tid: u32) -> bool {
        let Some(thread) = self.threads.get_mut(&tid).filter(|t| t.of == pid) else { return false };
        if matches!(thread.state, State::Waiting(_)) {
            thread.interrupted = true;
            self.wake(tid);
        }
        true
    }

    /// The thread of `pid` that runs has ended, which is not the last.
    pub fn end_thread(&mut self, pid: u32) {
        let tid = self.runs(pid);
        assert!(self.procs[&pid].threads.len() > 1, "PROCESS_SCHEDULE_LAST_THREAD");
        self.running = None;
        self.forget(tid);
    }

    /// Another program takes the place of the one in `pid`: the thread that runs is its first from here on, and the only one.
    pub fn alone(&mut self, pid: u32) {
        self.runs(pid);
        self.forget_all(pid);
        self.thread_of(pid, pid, State::Running);
        self.running = Some(pid);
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
        let p = self.procs.get_mut(&pid).expect("process");
        self.memory = self.memory - p.memory + bytes;
        p.memory = bytes;
        self.over()
    }
    pub fn over(&self) -> Option<u32> {
        if self.memory <= self.limit_memory {
            return None;
        }
        self.procs.keys().rev().copied().find(|&pid| pid > 1 && self.live(pid))
    }

    /// `pid` ended: its pipe ends close, and its parent may go on.
    pub fn end(&mut self, pid: u32, end: ProcessEnd) {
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
                self.procs.get_mut(&child).expect("process").parent = 0;
            } else {
                self.procs.remove(&child);
            }
        }
        if self.procs.contains_key(&parent) {
            self.wake_all(|t| t.of == parent && matches!(t.state, State::Waiting(Wait::Child(child)) if child == pid || child == ANY_CHILD));
        } else if pid != 1 {
            self.procs.remove(&pid);
        }
    }

    /// How child `child` ended, which can be asked once: `None` for no child of `pid`'s, `Some(None)` while it
    /// lives; `wait`: then the process waits for it.
    pub fn reap(&mut self, pid: u32, child: u32, wait: bool) -> Option<Option<ProcessEnd>> {
        if child == ANY_CHILD {
            if wait {
                self.block(pid, Wait::Child(ANY_CHILD));
            }
            return Some(None);
        }
        let c = self.procs.get(&child).filter(|c| c.parent == pid)?;
        if let Some(end) = c.end {
            self.procs.remove(&child);
            return Some(Some(end));
        }
        if wait {
            self.block(pid, Wait::Child(child));
        }
        Some(None)
    }

    /// What `reap` of any child of `pid` is about: of those that have ended the one that did first, `ANY_CHILD`
    /// while it has children and all live (which `reap` waits for), and `None` without any.
    pub fn first_ended(&self, pid: u32) -> Option<u32> {
        let children = || self.procs.iter().filter(|(_, c)| c.parent == pid);
        children()
            .filter(|(_, c)| c.end.is_some())
            .min_by_key(|(_, c)| c.ended_at)
            .map(|(&child, _)| child)
            .or_else(|| children().next().map(|_| ANY_CHILD))
    }

    /// A new pipe, both ends of which `pid` holds.
    pub fn pipe(&mut self, pid: u32) -> u32 {
        let pipe = self.next_pipe;
        self.next_pipe += 1;
        self.pipes.insert(pipe, Pipe::default());
        self.hold(pid, (pipe, End::Read), 1);
        self.hold(pid, (pipe, End::Write), 1);
        pipe
    }

    /// `pid` has one more descriptor for an end. One that is not part of the job yet, or no longer, has none to count.
    pub fn open(&mut self, pid: u32, at: PipeEnd) {
        if self.live(pid) {
            self.hold(pid, at, 1);
        }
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
        }
    }

    /// What a pipe holds, how much more goes into it, and whether anyone holds its reading and its writing end.
    pub fn state(&self, pipe: u32) -> (usize, usize, bool, bool) {
        let Some(p) = self.pipes.get(&pipe) else { return (0, PROCESS_PIPE_CAPACITY, false, false) };
        (p.bytes.len(), PROCESS_PIPE_CAPACITY.saturating_sub(p.bytes.len()), p.has_readers(), p.has_writers())
    }

    /// The bytes a pipe holds.
    pub fn length(&self, pipe: u32) -> usize {
        self.pipes.get(&pipe).map_or(0, |p| p.bytes.len())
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
        }
    }

    /// Wait until `pipe` has at least `room` free bytes (or no readers left).
    pub fn wait_for_room(&mut self, pid: u32, pipe: u32, room: usize) {
        self.block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Write)]), room });
    }

    /// A signal is there that `pid` takes itself: a wait it is in ends, of a thread that `may` take it. That is its first thread if that waits, as on
    /// Linux, or the one that has waited for longest.
    pub fn interrupt_process(&mut self, pid: u32, may: impl Fn(u32) -> bool) {
        let first = self.waiting.iter().find(|&&tid| tid == pid && may(tid));
        if let Some(&tid) = first.or_else(|| self.waiting.iter().find(|tid| self.threads[tid].of == pid && may(**tid))) {
            self.interrupt_thread(pid, tid);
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

    pub fn may_write(&mut self, pid: u32, pipe: u32, bytes: u64, wait: bool) -> Result<usize, Blocked> {
        let Some(at) = self.pipes.get(&pipe).filter(|p| p.has_readers()) else { return Err(Blocked::BrokenPipe) };
        let (room, bytes) = (PROCESS_PIPE_CAPACITY.saturating_sub(at.bytes.len()), usize::try_from(bytes).unwrap_or(usize::MAX));
        let whole = bytes.min(PROCESS_PIPE_ATOMIC);
        if room >= whole {
            return Ok(room.min(bytes));
        }
        if wait {
            self.block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Write)]), room: whole });
        }
        Err(Blocked::Waits)
    }
    /// Puts in what `may_write` allowed.
    pub fn put(&mut self, pipe: u32, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.pipes.get_mut(&pipe).expect("pipe").bytes.extend(bytes);
            self.changed(pipe);
        }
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
                self.block(pid, Wait::Pipe { ends: Vec::from([(pipe, End::Read)]), room: 0 });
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

    /// The thread of `pid` that runs waits until one of `ends` can be read or written, or until `due`, a time of the run.
    pub fn wait_for(&mut self, pid: u32, ends: Vec<PipeEnd>, due: Option<u64>) {
        self.until(pid, due);
        self.block(pid, Wait::Pipe { ends, room: PROCESS_PIPE_ATOMIC });
    }

    /// The thread of `pid` that runs waits at the word `at` until one wakes it (`interrupted`), or until the run has used
    /// `due` fuel.
    pub fn wait_at(&mut self, pid: u32, at: FutexWord, due: Option<u64>) {
        self.until(pid, due);
        self.block(pid, Wait::Futex(at));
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
            (shared || t.of == pid) && t.state == State::Waiting(Wait::Futex(at))
        };
        let woken: Vec<u32> = self.waiting.iter().copied().filter(there).take(count as usize).collect();
        for &tid in &woken {
            self.threads.get_mut(&tid).expect("thread").interrupted = true;
            self.wake(tid);
        }
        woken.len() as u32
    }

    /// Whether a thread ended the wait of the one of `pid` that runs, which is told once.
    pub fn interrupted(&mut self, pid: u32) -> bool {
        core::mem::take(&mut self.running(pid).interrupted)
    }
    /// The time limit of the wait it has been woken from and not left (`awake`).
    pub fn timer(&mut self, pid: u32) -> Option<Timer> {
        self.running(pid).timer
    }
    /// Its wait is over.
    pub fn awake(&mut self, pid: u32) {
        self.running(pid).timer = None;
    }

    fn block(&mut self, pid: u32, wait: Wait) {
        let tid = self.runs(pid);
        self.running(pid).state = State::Waiting(wait);
        self.running = None;
        self.waiting.push(tid);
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
        let (length, room) = (p.bytes.len(), PROCESS_PIPE_CAPACITY.saturating_sub(p.bytes.len()));
        let (readers, writers) = (p.has_readers(), p.has_writers());
        self.wake_all(|t| match &t.state {
            State::Waiting(Wait::Pipe { ends, room: needed }) => {
                ends.iter().any(|&(at, end)| at == pipe && if end == End::Read { length > 0 || !writers } else { room >= *needed || !readers })
            }
            _ => false,
        });
    }
}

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
}
