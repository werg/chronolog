//! Which process of a job runs, and what each waits for: the rules of `process-schedule.ts`, call for call
//! (docs/WASI_PROCESSES.md; `specs/tla/ProcessSchedule.tla`). The guest has no poll of pipes, and every
//! program it runs in a job stops where it waits.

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Child(u32),
    Pipe { at: PipeEnd, room: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ready,
    Running,
    Waiting(Wait),
    Ended(ProcessEnd),
}

struct Scheduled {
    parent: u32,
    state: State,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Run(u32),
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
    running: Option<u32>,
    memory: u64,
    live: usize,
    ready: VecDeque<u32>,
    procs: BTreeMap<u32, Scheduled>,
    pipes: BTreeMap<u32, Pipe>,
    limit_memory: u64,
    limit_processes: usize,
    /// Whether another process was ready at some time since the running one's turn began.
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
        let first = Scheduled { parent: 0, state: State::Ready, memory: 0, ended_at: 0, ends: BTreeMap::new() };
        Self {
            next_pid: 2,
            next_pipe: 1,
            running: None,
            memory: 0,
            live: 1,
            ready: VecDeque::from([1]),
            procs: BTreeMap::from([(1, first)]),
            pipes: BTreeMap::new(),
            limit_memory,
            limit_processes,
            crowded: false,
            ends: 0,
        }
    }

    pub fn others_ready(&self) -> bool {
        !self.ready.is_empty()
    }
    pub fn crowded(&self) -> bool {
        self.crowded
    }
    pub fn live(&self, pid: u32) -> bool {
        self.procs.get(&pid).is_some_and(|p| !matches!(p.state, State::Ended(_)))
    }

    /// Who runs now.
    pub fn next(&mut self) -> Pick {
        if let Some(pid) = self.running {
            return Pick::Run(pid);
        }
        if let Some(pid) = self.ready.pop_front() {
            self.procs.get_mut(&pid).expect("process").state = State::Running;
            self.running = Some(pid);
            self.crowded = !self.ready.is_empty();
            return Pick::Run(pid);
        }
        match self.procs[&1].state {
            State::Ended(end) => Pick::Done(end),
            _ => Pick::Deadlock,
        }
    }

    /// The turn of the process that runs is over: it goes on after those that are ready.
    pub fn pass(&mut self, pid: u32) {
        assert_eq!(self.running, Some(pid), "PROCESS_SCHEDULE_NOT_RUNNING");
        self.procs.get_mut(&pid).expect("process").state = State::Ready;
        self.running = None;
        self.ready.push_back(pid);
    }

    /// Starts a child of the process that runs: it runs now, and its parent next. A `fork` (`None`) has its
    /// parent's pipe ends and memory, another the `ends` given.
    pub fn start(&mut self, parent: u32, ends: Option<&[PipeEnd]>) -> Result<u32, Refused> {
        assert_eq!(self.running, Some(parent), "PROCESS_SCHEDULE_NOT_RUNNING");
        let from = &self.procs[&parent];
        let memory = if ends.is_none() { from.memory } else { 0 };
        if self.live >= self.limit_processes {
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
        self.procs.insert(pid, Scheduled { parent, state: State::Running, memory, ended_at: 0, ends: BTreeMap::new() });
        self.live += 1;
        self.memory += memory;
        for (at, count) in held {
            self.hold(pid, at, count);
        }
        self.procs.get_mut(&parent).expect("process").state = State::Ready;
        self.ready.push_front(parent);
        self.running = Some(pid);
        self.crowded = true;
        Ok(pid)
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
        if self.running == Some(pid) {
            self.running = None;
        }
        self.ready.retain(|&other| other != pid);
        let p = self.procs.get_mut(&pid).expect("process");
        p.state = State::Ended(end);
        self.ends += 1;
        p.ended_at = self.ends;
        self.memory -= p.memory;
        self.live -= 1;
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
        match self.procs.get(&parent).map(|p| p.state) {
            None => {
                if pid != 1 {
                    self.procs.remove(&pid);
                }
            }
            Some(State::Waiting(Wait::Child(child))) if child == pid || child == ANY_CHILD => self.wake(parent),
            Some(_) => {}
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
        if let State::Ended(end) = c.state {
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
            .filter(|(_, c)| matches!(c.state, State::Ended(_)))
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
        if !holders.is_empty() {
            return;
        }
        let gone = pipe.readers.is_empty() && pipe.writers.is_empty();
        self.changed(at.0);
        if gone {
            self.pipes.remove(&at.0);
        }
    }

    /// The bytes a pipe holds.
    pub fn length(&self, pipe: u32) -> usize {
        self.pipes.get(&pipe).map_or(0, |p| p.bytes.len())
    }

    /// How many of `bytes` the process may write now (`put`); with `wait` it waits when that is none.
    pub fn may_write(&mut self, pid: u32, pipe: u32, bytes: u64, wait: bool) -> Result<usize, Blocked> {
        let Some(at) = self.pipes.get(&pipe).filter(|p| !p.readers.is_empty()) else { return Err(Blocked::BrokenPipe) };
        let (room, bytes) = (PROCESS_PIPE_CAPACITY.saturating_sub(at.bytes.len()), usize::try_from(bytes).unwrap_or(usize::MAX));
        let whole = bytes.min(PROCESS_PIPE_ATOMIC);
        if room >= whole {
            return Ok(room.min(bytes));
        }
        if wait {
            self.block(pid, Wait::Pipe { at: (pipe, End::Write), room: whole });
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
        let Some(at) = self.pipes.get_mut(&pipe) else { return Some(Vec::new()) };
        if most == 0 || at.bytes.is_empty() && at.writers.is_empty() {
            return Some(Vec::new());
        }
        if at.bytes.is_empty() {
            if wait {
                self.block(pid, Wait::Pipe { at: (pipe, End::Read), room: 0 });
            }
            return None;
        }
        let out = at.bytes.drain(..usize::try_from(most).unwrap_or(usize::MAX).min(at.bytes.len())).collect();
        self.changed(pipe);
        Some(out)
    }

    fn block(&mut self, pid: u32, wait: Wait) {
        assert_eq!(self.running, Some(pid), "PROCESS_SCHEDULE_NOT_RUNNING");
        self.running = None;
        self.procs.get_mut(&pid).expect("process").state = State::Waiting(wait);
    }

    fn wake(&mut self, pid: u32) {
        self.procs.get_mut(&pid).expect("process").state = State::Ready;
        self.ready.push_back(pid);
        self.crowded = true;
    }

    /// Whoever waits at `pipe` and has got what it waits for goes on, by PID.
    fn changed(&mut self, pipe: u32) {
        let p = &self.pipes[&pipe];
        let (length, room) = (p.bytes.len(), PROCESS_PIPE_CAPACITY.saturating_sub(p.bytes.len()));
        let (readers, writers) = (!p.readers.is_empty(), !p.writers.is_empty());
        let woken: Vec<u32> = self
            .procs
            .iter()
            .filter(|(_, p)| match p.state {
                State::Waiting(Wait::Pipe { at: (at, End::Read), .. }) => at == pipe && (length > 0 || !writers),
                State::Waiting(Wait::Pipe { at: (at, End::Write), room: needed }) => at == pipe && (room >= needed || !readers),
                _ => false,
            })
            .map(|(&pid, _)| pid)
            .collect();
        for pid in woken {
            self.wake(pid);
        }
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
        assert_eq!(s.next(), Pick::Run(1));
        let pipe = s.pipe(1);
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.next(), Pick::Run(2));
        assert_eq!(s.read(2, pipe, 16, true), None);
        assert_eq!(s.next(), Pick::Run(1));
        assert!(!s.crowded());
        assert_eq!(s.start(1, None), Ok(3));
        assert_eq!(s.read(3, pipe, 16, true), None);
        assert_eq!(s.next(), Pick::Run(1));
        assert_eq!(s.may_write(1, pipe, 5, true), Ok(5));
        s.put(pipe, b"hello");
        assert_eq!(s.ready, [2, 3]);
        assert!(s.crowded());
        s.pass(1);
        assert_eq!(s.next(), Pick::Run(2));
        assert_eq!(s.read(2, pipe, 16, true), Some(b"hello".to_vec()));
        assert_eq!(s.ready, [3, 1]);
    }

    #[test]
    fn goes_on_after_the_first_process_and_ends_with_its_code() {
        let mut s = ProcessSchedule::default();
        s.next();
        assert_eq!(s.start(1, None), Ok(2));
        s.pass(2);
        assert_eq!(s.next(), Pick::Run(1));
        s.end(1, ProcessEnd { exit_code: 3, signal: None });
        assert_eq!(s.next(), Pick::Run(2));
        s.end(2, EXIT);
        assert_eq!(s.next(), Pick::Done(ProcessEnd { exit_code: 3, signal: None }));
    }

    #[test]
    fn writes_up_to_4096_bytes_whole_or_not_at_all() {
        let mut s = ProcessSchedule::default();
        s.next();
        let pipe = s.pipe(1);
        assert_eq!(s.may_write(1, pipe, 100_000, true), Ok(65_536));
        s.put(pipe, &[0; 65_000]);
        assert_eq!(s.may_write(1, pipe, 536, true), Ok(536));
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.may_write(2, pipe, 5000, true), Err(Blocked::Waits));
        assert_eq!(s.next(), Pick::Run(1));
        assert_eq!(s.read(1, pipe, 3000, true).map(|b| b.len()), Some(3000));
        assert!(!s.others_ready());
        assert_eq!(s.read(1, pipe, 1000, true).map(|b| b.len()), Some(1000));
        assert!(s.others_ready());
    }

    #[test]
    fn says_when_nobody_can_go_on_and_who_may_be_asked_for() {
        let mut s = ProcessSchedule::default();
        s.next();
        let pipe = s.pipe(1);
        assert_eq!(s.start(1, None), Ok(2));
        assert_eq!(s.start(2, None), Ok(3));
        s.end(3, EXIT);
        assert_eq!(s.next(), Pick::Run(2));
        assert_eq!(s.reap(2, 3, true), Some(Some(EXIT)));
        assert_eq!(s.reap(2, 3, true), None);
        assert_eq!(s.read(2, pipe, 1, true), None);
        assert_eq!(s.next(), Pick::Run(1));
        assert_eq!(s.reap(1, 2, false), Some(None));
        assert_eq!(s.reap(1, 2, true), Some(None));
        assert_eq!(s.next(), Pick::Deadlock);
    }

    #[test]
    fn ends_the_youngest_when_there_is_too_much_memory() {
        let mut s = ProcessSchedule::new(100, 3);
        s.next();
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
}
