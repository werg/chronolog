//! Local socket and pipe endpoint table (`LocalNetwork` from `packages/materializer/src/wasi-ext.ts`):
//! supports pipes, `AF_UNIX` stream/datagram sockets, `AF_INET` loopback TCP/UDP sockets,
//! and `SCM_RIGHTS` descriptor passing (`sock_send_fds` / `sock_recv_fds`).

use crate::schedule::{End as PipeSide, PipeEnd};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const UNIX: i32 = 1;
pub const INET: i32 = 2;
pub const STREAM: i32 = 1;
pub const DGRAM: i32 = 2;
pub const RECV_PEEK: i32 = 1;
pub const DONT_WAIT: i32 = 2;
pub const SHUT_READ: i32 = 1;
pub const SHUT_WRITE: i32 = 2;
pub const MAX_BACKLOG: usize = 4096;
pub const MAX_ADDRESS: usize = 256;
/// The descriptors that go in one message, and that may be on their way at once in a job.
pub const MAX_SCM_RIGHTS: usize = 253;
pub const MAX_PASSED: usize = 8192;
pub const FIRST_PORT: u16 = 49152;
pub const LAST_PORT: u16 = 65535;

pub const FILETYPE_UNKNOWN: u8 = 0;
pub const FILETYPE_SOCKET_DGRAM: u8 = 5;
pub const FILETYPE_SOCKET_STREAM: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    Read,
    Write,
    /// A FIFO that is open to read and to write.
    Both,
    Socket,
}

/// A descriptor on its way to who receives it: of an endpoint, by its ID, or of an open file, by its description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passed {
    Handle(u32),
    File(usize),
}

/// Descriptors that were sent together (`SCM_RIGHTS`). They come with the first byte of what they were sent with, which
/// begins and ends there in what comes to the socket, counted from where its `taken` does.
#[derive(Clone, Debug)]
pub struct PassedWith {
    pub at: u64,
    pub end: u64,
    pub fds: Vec<Passed>,
}

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub id: u32,
    pub kind: EndpointKind,
    pub domain: i32,
    pub sock_type: i32,
    pub refs: u32,
    pub reads: Option<u32>,
    pub writes: Option<u32>,
    pub address: Option<String>,
    pub bound: bool,
    pub peer_address: Option<String>,
    pub lost: bool,
    /// Its last close breaks the connection (`SO_LINGER` of no time over TCP).
    pub breaks: bool,
    /// The other side has broken the connection off, and nobody was told yet.
    pub broken: bool,
    pub peer: Option<u32>,
    pub backlog: Option<usize>,
    pub pending: Vec<u32>,
    /// The descriptors on their way to it, the first ones first, and how much has been read since there were any.
    pub passed: VecDeque<PassedWith>,
    pub taken: u64,
    /// The path of the FIFO it is of, empty once that is removed.
    pub fifo: Option<String>,
    /// Nobody has had the FIFO's other side open since this one is, and so its end of the pipe is kept. The number of a
    /// pipe that is written to by nobody once somebody has, for which `fifo_opened` waits.
    pub alone: Option<u32>,
    /// How many descriptors each process has for it (0: one that is about to start). `refs` counts those on their way, too.
    pub holders: BTreeMap<i32, u32>,
}

impl Endpoint {
    pub fn ends(&self) -> Vec<PipeEnd> {
        let mut out = Vec::new();
        let both = (self.kind == EndpointKind::Socket && (self.sock_type == DGRAM || self.backlog.is_some()))
            .then_some(self.reads)
            .flatten();
        if let Some(p) = self.reads {
            out.push((p, PipeSide::Read));
        }
        if let Some(p) = both {
            out.push((p, PipeSide::Write));
        }
        if let Some(p) = self.writes {
            out.push((p, PipeSide::Write));
        }
        out
    }

    /// The ends that are kept for it while it is alone at its FIFO.
    pub fn alone_ends(&self) -> Vec<PipeEnd> {
        let Some(alone) = self.alone else { return Vec::new() };
        let other = if self.kind == EndpointKind::Read { (self.reads.expect("reads"), PipeSide::Write) } else { (self.writes.expect("writes"), PipeSide::Read) };
        alloc::vec![(alone, PipeSide::Write), other]
    }

    pub fn turned(&self, write: bool) -> bool {
        self.kind == if write { EndpointKind::Read } else { EndpointKind::Write }
    }
}

pub fn reached(address: &str) -> String {
    if let Some(rest) = address.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else {
        String::from(address)
    }
}

pub fn place_of(domain: i32, sock_type: i32, address: &str) -> String {
    if domain == INET {
        format!("{domain}:{sock_type}:{}", reached(address))
    } else {
        format!("{domain}:{sock_type}:{address}")
    }
}

/// Validate a socket address string for `domain`: `AF_UNIX` takes any non-empty UTF-8 up to 256 bytes,
/// `AF_INET` takes `127.0.0.1:<port>` or `0.0.0.0:<port>` with `0 <= port <= 65535`.
pub fn valid_inet_address(address: &str) -> bool {
    let rest = address.strip_prefix("127.0.0.1:").or_else(|| address.strip_prefix("0.0.0.0:"));
    let Some(port_str) = rest else { return false };
    if port_str == "0" {
        return true;
    }
    if port_str.is_empty() || port_str.len() > 5 || port_str.starts_with('0') || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    port_str.parse::<u32>().is_ok_and(|p| p <= u32::from(LAST_PORT))
}

/// `LocalNetwork`: pipe ends, sockets, bound addresses, and advisory file locks of a job.
pub struct Net {
    pub endpoints: BTreeMap<u32, Endpoint>,
    pub next_id: u32,
    pub next_port: u16,
    bound: BTreeMap<String, u32>,
    /// How many descriptors are on their way between processes.
    pub under_way: usize,
    /// `FileLocks`: the descriptions that hold a lock, by index, and whether it is exclusive.
    pub locks: BTreeMap<usize, bool>,
}

impl Net {
    pub fn new() -> Net {
        Net {
            endpoints: BTreeMap::new(),
            next_id: 1,
            next_port: FIRST_PORT,
            bound: BTreeMap::new(),
            under_way: 0,
            locks: BTreeMap::new(),
        }
    }

    pub fn create_pipe_end(&mut self, at: PipeEnd) -> u32 {
        let (kind, reads, writes) = match at.1 {
            PipeSide::Read => (EndpointKind::Read, Some(at.0), None),
            PipeSide::Write => (EndpointKind::Write, None, Some(at.0)),
        };
        let id = self.next_id;
        self.next_id += 1;
        self.endpoints.insert(id, Endpoint {
            id, kind, domain: 0, sock_type: STREAM, refs: 1, reads, writes,
            address: None, bound: false, peer_address: None, lost: false, breaks: false, broken: false,
            peer: None, backlog: None, pending: Vec::new(), passed: VecDeque::new(), taken: 0, fifo: None, alone: None, holders: BTreeMap::new(),
        });
        id
    }

    /// An endpoint of the FIFO at `path`, whose pipe is `pipe`.
    pub fn create_fifo_end(&mut self, kind: EndpointKind, path: &str, pipe: u32) -> u32 {
        let id = self.create_socket(0, STREAM, (kind != EndpointKind::Write).then_some(pipe), (kind != EndpointKind::Read).then_some(pipe));
        let ep = self.endpoints.get_mut(&id).expect("endpoint");
        ep.kind = kind;
        ep.fifo = Some(String::from(path));
        id
    }

    /// `LocalNetwork.fifo`: those of the FIFO at `path`.
    pub fn fifo(&self, path: &str) -> Vec<u32> {
        self.endpoints.values().filter(|ep| ep.fifo.as_deref() == Some(path)).map(|ep| ep.id).collect()
    }

    pub fn create_socket(&mut self, domain: i32, sock_type: i32, reads: Option<u32>, writes: Option<u32>) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.endpoints.insert(id, Endpoint {
            id, kind: EndpointKind::Socket, domain, sock_type, refs: 1, reads, writes,
            address: None, bound: false, peer_address: None, lost: false, breaks: false, broken: false,
            peer: None, backlog: None, pending: Vec::new(), passed: VecDeque::new(), taken: 0, fifo: None, alone: None, holders: BTreeMap::new(),
        });
        id
    }

    pub fn at(&self, domain: i32, sock_type: i32, address: &str) -> Option<u32> {
        let id = *self.bound.get(&place_of(domain, sock_type, address))?;
        self.endpoints.contains_key(&id).then_some(id)
    }

    pub fn bind(&mut self, id: u32, address: &str) -> bool {
        let (domain, sock_type) = {
            let Some(ep) = self.endpoints.get(&id) else { return false };
            (ep.domain, ep.sock_type)
        };
        let own = if domain == INET && address.ends_with(":0") {
            let prefix = &address[..address.len() - 1];
            let mut found = None;
            for _ in 0..=(LAST_PORT - FIRST_PORT) {
                let candidate = format!("{prefix}{}", self.next_port);
                self.next_port = if self.next_port == LAST_PORT { FIRST_PORT } else { self.next_port + 1 };
                if self.at(domain, sock_type, &candidate).is_none() {
                    found = Some(candidate);
                    break;
                }
            }
            match found {
                Some(a) => a,
                None => return false,
            }
        } else {
            if self.at(domain, sock_type, address).is_some() {
                return false;
            }
            String::from(address)
        };
        let key = place_of(domain, sock_type, &own);
        let ep = self.endpoints.get_mut(&id).expect("endpoint");
        ep.address = Some(own);
        ep.bound = true;
        self.bound.insert(key, id);
        true
    }

    /// `LocalNetwork.pass`: `fds` go to `to` with the next `length` bytes that come to it, of which it has `ahead` before.
    pub fn pass(&mut self, to: u32, fds: &[Passed], ahead: usize, length: usize) {
        let ep = self.endpoints.get_mut(&to).expect("endpoint");
        if ep.passed.is_empty() {
            ep.taken = 0;
        }
        let at = ep.taken + ahead as u64;
        ep.passed.push_back(PassedWith { at, end: at + length as u64, fds: fds.to_vec() });
        self.under_way += fds.len();
        for fd in fds {
            if let Passed::Handle(id) = fd {
                self.endpoints.get_mut(id).expect("endpoint").refs += 1;
            }
        }
    }

    /// `LocalNetwork.upTo`: how much of `most` a read of `id` may have. It ends with what the descriptors were sent
    /// with that it brings, so that it brings those of one message.
    pub fn up_to(&self, id: u32, most: u64) -> u64 {
        let ep = &self.endpoints[&id];
        ep.passed.front().filter(|first| ep.taken + most > first.at).map_or(most, |first| most.min(first.end - ep.taken))
    }

    /// `LocalNetwork.arrive`: the descriptors that come with the next `size` bytes of `id`. `keep`: the bytes stay there,
    /// and so do these; otherwise they are no longer on their way.
    pub fn arrive(&mut self, id: u32, size: usize, keep: bool) -> Vec<Passed> {
        let ep = self.endpoints.get_mut(&id).expect("endpoint");
        let Some(first) = ep.passed.front() else { return Vec::new() };
        let comes = size > 0 && ep.taken + size as u64 > first.at;
        if keep {
            return if comes { first.fds.clone() } else { Vec::new() };
        }
        ep.taken += size as u64;
        if !comes {
            return Vec::new();
        }
        let fds = ep.passed.pop_front().expect("first").fds;
        self.under_way -= fds.len();
        fds
    }

    /// `LocalNetwork.closing`: one descriptor for an endpoint closes, whose ends are open yet. The last one breaks a connection off where something came
    /// that nobody has read, where the socket is to, and where nobody had accepted it (`waited`).
    pub fn closing(&mut self, id: u32, waited: bool, filled: &dyn Fn(u32) -> bool) {
        let Some(ep) = self.endpoints.get(&id) else { return };
        if ep.refs != 1 || ep.kind != EndpointKind::Socket || ep.sock_type != STREAM {
            return;
        }
        let breaks = waited || (ep.breaks && ep.domain == INET) || ep.reads.is_some_and(filled);
        let Some(peer) = ep.peer.filter(|_| breaks).and_then(|peer| self.endpoints.get_mut(&peer)) else { return };
        peer.broken = true;
        if peer.domain == INET {
            peer.lost = true;
        }
    }

    /// `LocalNetwork.release`: one descriptor less for an endpoint. Answers the pipe ends that nobody keeps any more, and
    /// the open files that one descriptor less has: with its last descriptor go the connections that nobody can accept
    /// now, and what was on its way to it. `kept`: no process had that descriptor, so its own ends were kept, too.
    /// `filled`: whether a pipe has bytes in it.
    pub fn release(&mut self, id: u32, kept: bool, filled: &dyn Fn(u32) -> bool) -> (Vec<PipeEnd>, Vec<usize>) {
        let (mut ends, mut files) = (Vec::new(), Vec::new());
        let mut less = VecDeque::from([(id, kept, false)]);
        while let Some((id, kept, waited)) = less.pop_front() {
            if kept {
                self.closing(id, waited, filled);
            }
            let Some(ep) = self.endpoints.get_mut(&id) else { continue };
            if kept {
                ends.extend(ep.ends());
            }
            ep.refs -= 1;
            if ep.refs > 0 {
                continue;
            }
            let ep = self.endpoints.remove(&id).expect("endpoint");
            if ep.bound {
                if let Some(address) = &ep.address {
                    self.bound.remove(&place_of(ep.domain, ep.sock_type, address));
                }
            }
            ends.extend(ep.alone_ends());
            less.extend(ep.pending.iter().map(|&queued| (queued, true, true)));
            for fd in ep.passed.into_iter().flat_map(|batch| batch.fds) {
                self.under_way -= 1;
                match fd {
                    Passed::Handle(id) => less.push_back((id, true, false)),
                    Passed::File(desc) => files.push(desc),
                }
            }
        }
        (ends, files)
    }
}

saved_enum!(EndpointKind { 0 => Read, 1 => Write, 2 => Both, 3 => Socket });
saved_enum!(Passed { 0 => Handle(handle), 1 => File(file) });
saved!(PassedWith { at, end, fds });
saved!(Endpoint {
    id, kind, domain, sock_type, refs, reads, writes, address, bound, peer_address, lost, breaks, broken, peer, backlog, pending, passed, taken,
    fifo, alone, holders,
});
saved!(Net { endpoints, next_id, next_port, bound, under_way, locks });
