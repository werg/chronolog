//! What a process does with signals, and those that wait for it: `ProcessSignals` and `JobSignals` (`process-signals.ts`). A signal that stops a
//! process is not proved, and so none waits here.
use crate::host::Shared;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// SIGCHLD, SIGCONT, SIGURG and SIGWINCH do nothing unless the process takes them itself, nor do these end it: the signals to stop.
const DROPPED: u64 = 1 << 16 | 1 << 17 | 1 << 22 | 1 << 27;
const NOT_ENDING: u64 = DROPPED | 1 << 18 | 1 << 19 | 1 << 20 | 1 << 21;
/// Every signal but SIGKILL and SIGSTOP, which no process takes, blocks or ignores.
const MAY_CHANGE: u64 = !(1 << 8 | 1 << 18);

fn bit(signal: i32) -> u64 {
    1 << (signal - 1)
}

/// Bit n-1 for signal n.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Signals {
    /// Those it takes itself, and those that do nothing (`sig_catch`).
    caught: u64,
    ignored: u64,
    /// Of each thread that blocks any: which (`sig_mask`).
    blocked: BTreeMap<u32, u64>,
    /// The oldest first.
    pending: Vec<i32>,
}

/// What a program begins with that a process starts, or that takes its place.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Begins {
    pub blocked: u64,
    pub ignored: u64,
}

impl Signals {
    /// Converts to canonical `SignalsState` for checkpoint hashing.
    pub fn to_state(&self) -> crate::state_format::SignalsState {
        crate::state_format::SignalsState {
            caught: self.caught,
            ignored: self.ignored,
            blocked: self.blocked.iter().map(|(&t, &m)| (t, m)).collect(),
            pending: self.pending.iter().map(|&s| s as u32).collect(),
        }
    }
    /// Restores from canonical `SignalsState`.
    pub fn from_state(s: &crate::state_format::SignalsState) -> Self {
        Self {
            caught: s.caught,
            ignored: s.ignored,
            blocked: s.blocked.iter().copied().collect(),
            pending: s.pending.iter().map(|&sig| sig as i32).collect(),
        }
    }
    /// `sig_state`: those that wait, and those that it ignores.
    pub(crate) fn state(&self) -> (u64, u64) {
        (self.pending.iter().fold(0, |all, &signal| all | bit(signal)), self.ignored)
    }
    fn blocked_by(&self, tid: u32) -> u64 {
        self.blocked.get(&tid).copied().unwrap_or(0)
    }
    fn block(&mut self, tid: u32, signals: u64) {
        match signals & MAY_CHANGE {
            0 => self.blocked.remove(&tid),
            may => self.blocked.insert(tid, may),
        };
    }
    fn begun(pid: u32, begins: Begins) -> Signals {
        let mut signals = Signals { ignored: begins.ignored & MAY_CHANGE, ..Signals::default() };
        signals.block(pid, begins.blocked);
        signals
    }
    /// The oldest signal that is there for the thread `tid` to take.
    fn next(&self, tid: u32) -> Option<usize> {
        let takes = self.caught & !self.blocked_by(tid);
        self.pending.iter().position(|&signal| takes & bit(signal) != 0)
    }
}

impl Shared {
    /// The thread that runs, of `pid`.
    fn thread(&self, pid: i32) -> u32 {
        self.schedule.thread().unwrap_or(pid as u32)
    }
    /// Whether a signal is there that the thread of `pid` that runs takes itself: none of its calls waits then.
    pub(crate) fn signalled(&self, pid: i32) -> bool {
        self.signals.get(&pid).is_some_and(|s| s.next(self.thread(pid)).is_some())
    }
    /// `sig_next`: takes the oldest of them, or 0.
    pub(crate) fn next_signal(&mut self, pid: i32) -> i32 {
        let tid = self.thread(pid);
        self.signals.get_mut(&pid).and_then(|s| s.next(tid).map(|at| s.pending.remove(at))).unwrap_or(0)
    }

    /// Whether all threads of `pid` block `signal`: then it waits, whatever would become of it.
    fn held(&self, pid: i32, signals: &Signals, signal: i32) -> bool {
        !signals.blocked.is_empty() && self.schedule.tids(pid as u32).all(|tid| signals.blocked_by(tid) & bit(signal) != 0)
    }

    /// Sends `signal`, none that stops, to `pid`. Whether the process ends by it.
    pub fn send_signal(&mut self, pid: i32, signal: i32) -> bool {
        const SIGKILL: i32 = 9;
        if !self.schedule.live(pid as u32) {
            return false;
        }
        let none = Signals::default();
        let signals = self.signals.get(&pid).unwrap_or(&none);
        let held = signal != SIGKILL && self.held(pid, signals, signal);
        if !held && signals.caught & bit(signal) == 0 {
            return (signals.ignored | NOT_ENDING) & bit(signal) == 0;
        }
        let blocked = signals.blocked.clone();
        let pending = &mut self.signals.entry(pid).or_default().pending;
        if !pending.contains(&signal) {
            pending.push(signal);
        }
        if !held {
            self.schedule.interrupt_process(pid as u32, |tid| blocked.get(&tid).is_none_or(|by| by & bit(signal) == 0));
        }
        false
    }

    /// What waits for `pid` and is held no more comes now, if the process doesn't take it itself. The signal that ends it.
    fn look(&mut self, pid: i32) -> Option<i32> {
        let mut signals = self.signals.remove(&pid)?;
        let mut ends = None;
        let waiting = core::mem::take(&mut signals.pending);
        for signal in waiting {
            if signals.caught & bit(signal) != 0 || self.held(pid, &signals, signal) {
                signals.pending.push(signal);
            } else if (signals.ignored | NOT_ENDING) & bit(signal) == 0 {
                ends = ends.or(Some(signal));
            }
        }
        self.signals.insert(pid, signals);
        ends
    }

    /// `sig_catch`: the signals that the process takes itself from now on, and those that it ignores. The signal that ends it now.
    pub(crate) fn dispose(&mut self, pid: i32, caught: u64, ignored: u64) -> Option<i32> {
        let signals = self.signals.entry(pid).or_default();
        let hears = |s: &Signals| s.caught | !s.ignored & !DROPPED;
        let before = hears(signals);
        signals.caught = caught & MAY_CHANGE;
        signals.ignored = ignored & MAY_CHANGE & !caught;
        // One that now does nothing is forgotten, also where it is blocked
        let deaf = before & !hears(signals);
        signals.pending.retain(|&signal| deaf & bit(signal) == 0);
        self.look(pid)
    }

    /// `sig_mask` of the thread that runs: the signals that it blocked before, and the one that ends the process now.
    pub(crate) fn mask(&mut self, pid: i32, how: i32, signals: u64) -> (u64, Option<i32>) {
        let tid = self.thread(pid);
        let of = self.signals.entry(pid).or_default();
        let before = of.blocked_by(tid);
        of.block(tid, match how {
            0 => before | signals,
            1 => before & !signals,
            _ => signals,
        });
        (before, self.look(pid))
    }

    /// What a program begins with that the thread of `pid` which runs starts.
    pub(crate) fn hands_on(&self, pid: i32) -> Begins {
        self.signals.get(&pid).map_or(Begins::default(), |s| Begins { blocked: s.blocked_by(self.thread(pid)), ignored: s.ignored })
    }
    /// The program in the new process `pid` begins.
    pub fn start_signals(&mut self, pid: i32, begins: Begins) {
        self.signals.insert(pid, Signals::begun(pid as u32, begins));
    }
    /// The copy `child` of `parent`, whose thread `tid` made it, takes the same signals itself, and none waits for it.
    pub fn fork_signals(&mut self, parent: i32, tid: u32, child: i32) {
        if let Some(from) = self.signals.get(&parent) {
            let begins = Begins { blocked: from.blocked_by(tid), ignored: from.ignored };
            let copy = Signals { caught: from.caught, ..Signals::begun(child as u32, begins) };
            self.signals.insert(child, copy);
        }
    }
    /// Another program has taken the place of the one in `pid`: what waited goes on waiting. The signal that ends it now.
    pub fn exec_signals(&mut self, pid: i32, begins: Begins) -> Option<i32> {
        let pending = self.signals.remove(&pid).map(|s| s.pending).unwrap_or_default();
        self.signals.insert(pid, Signals { pending, ..Signals::begun(pid as u32, begins) });
        self.look(pid)
    }
    pub fn drop_signals(&mut self, pid: i32) {
        self.signals.remove(&pid);
    }
    /// The thread `tid` of `pid` has begun: it blocks what the one that started it does.
    pub(crate) fn thread_begins(&mut self, pid: i32, tid: u32) {
        let from = self.thread(pid);
        if let Some(signals) = self.signals.get_mut(&pid) {
            signals.block(tid, signals.blocked_by(from));
        }
    }
    /// The thread `tid` of `pid` has ended. The signal that ends the process now.
    pub fn thread_ends(&mut self, pid: i32, tid: u32) -> Option<i32> {
        self.signals.get_mut(&pid)?.blocked.remove(&tid)?;
        self.look(pid)
    }
}

saved!(Signals { caught, ignored, blocked, pending });
saved!(Begins { blocked, ignored });
