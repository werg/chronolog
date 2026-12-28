//! What a pipe or a stream says of itself, and the numbers that say whether that is new.
//!
//! A job has one clock of events ([`crate::epoll::Epolls::ring`]). Whatever may make a descriptor ready takes the clock's next number and leaves it at the pipe. An entry of an epoll that
//! is reported at a change only is due when such a number is higher than the clock was at its last report.
use crate::events::*;

/// The last event of each sort at a pipe; 0 for none since an epoll was opened. The kernel keeps it with the pipe, and in the checkpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rang {
    /// A write, also of an eventfd's 0.
    pub came: u64,
    /// A read that made room: at a pipe one that made it writable again, at a stream or an eventfd every one.
    pub room: u64,
    /// A side closed or was shut down.
    pub shut: u64,
}

/// What an open description says when an epoll asks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    /// What it is ready for, `ERR` and `HUP` too.
    pub ready: u32,
    /// The last event that is news to all, whatever they wait for.
    pub any: u64,
    /// The last events that are news to those who wait for one of these.
    pub of: [(u32, u64); 2],
}
impl Now {
    /// The last event that is news to an entry with these events.
    pub fn news(&self, events: u32) -> u64 {
        self.of.iter().filter(|(of, _)| of & events != 0).map(|(_, number)| *number).fold(self.any, u64::max)
    }
}

const READ: u32 = IN | RDNORM;
const WRITE: u32 = OUT | WRNORM;
fn when(is: bool, events: u32) -> u32 {
    if is { events } else { 0 }
}

/// What of a description an epoll waits for. A regular file is none of these: whoever adds one is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Kind {
    /// The end of a pipe that reads. `filled`; `closed`: nobody can write any more.
    Reader,
    /// The end that writes. `room`: `PIPE_BUF` bytes would not wait; `closed`: nobody can read any more.
    Writer,
    /// A stream socket. `ended`: nothing more comes, by its own `shutdown` or the other's; `closed`: nothing more goes out, either, or it has no
    /// connection; `broken`: the other side broke the connection off, and nobody was told yet.
    Stream,
    /// An eventfd: `filled` and `room` as [`crate::count::ready`] has them.
    Counter,
    /// A signalfd. `filled`: a signal of its set is pending for the process that asks.
    Signals,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Side {
    pub kind: Kind,
    pub filled: bool,
    pub room: bool,
    pub ended: bool,
    pub closed: bool,
    pub broken: bool,
}
impl Side {
    pub fn new(kind: Kind) -> Side {
        Side { kind, filled: false, room: false, ended: false, closed: false, broken: false }
    }
    /// `rang` is its pipe's; of a stream it is `came` of what comes in, `room` of what goes out, and the later `shut`; of a signalfd `shut` is the last event at which a signal became pending
    /// for the process that asks.
    pub fn now(self, rang: Rang) -> Now {
        let Side { filled, room, ended, closed, broken, .. } = self;
        let any = rang.shut;
        match self.kind {
            Kind::Reader => Now { ready: when(filled, READ) | when(closed, HUP), any, of: [(READ, rang.came), (0, 0)] },
            Kind::Writer => Now { ready: when(room, WRITE) | when(closed, ERR), any, of: [(WRITE, rang.room), (0, 0)] },
            Kind::Stream => Now {
                ready: when(filled || ended, READ) | when(ended, RDHUP) | when(room, WRITE | WRBAND) | when(closed, HUP) | when(broken, ERR),
                any,
                of: [(READ | PRI | RDBAND, rang.came), (WRITE | WRBAND, rang.room)],
            },
            Kind::Counter => Now { ready: when(filled, IN) | when(room, OUT), any, of: [(IN, rang.came), (OUT, rang.room)] },
            Kind::Signals => Now { ready: when(filled, IN), any, of: [(0, 0); 2] },
        }
    }
}
