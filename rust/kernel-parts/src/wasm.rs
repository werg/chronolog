//! The calls of a JavaScript host (packages/materializer/src/kernel-parts.ts). It asks for room with `input`, which it keeps until it asks again, writes there what a call takes, and reads
//! what comes back at `output`. A module has the epolls of one job. Below 0 is an errno of WASI. Texts have a zero between them; numbers of events are doubles, which are exact up to 2^53.
#![allow(static_mut_refs)]
use crate::epoll::{Epolls, Target};
use crate::proc::*;
use crate::ready::{Kind as Sort, Now, Rang, Side};
use crate::signals::{self, Pending};
use crate::{count, Refused};
use alloc::string::String;
use alloc::vec::Vec;

struct Held {
    epolls: Option<Epolls>,
    /// Of words, so that the host can write numbers there as such.
    input: Vec<u64>,
    output: Vec<u8>,
}
static mut STATE: Held = Held { epolls: None, input: Vec::new(), output: Vec::new() };

/// One call at a time: a module has one thread, and no call goes back into it.
fn state() -> &'static mut Held {
    unsafe { &mut STATE }
}
fn epolls() -> &'static mut Epolls {
    state().epolls.get_or_insert_default()
}
fn given(size: usize) -> &'static [u8] {
    let input = &state().input;
    assert!(size <= input.len() * 8);
    unsafe { core::slice::from_raw_parts(input.as_ptr().cast(), size) }
}
fn say(bytes: &[u8]) {
    state().output.clear();
    state().output.extend_from_slice(bytes);
}
fn no(refused: Refused) -> i32 {
    -(refused as i32)
}
fn done(result: Result<(), Refused>) -> i32 {
    result.map_or_else(no, |()| 0)
}
fn word(bytes: &[u8], n: usize) -> u32 {
    u32::from_le_bytes(bytes[4 * n..4 * n + 4].try_into().unwrap())
}

#[no_mangle]
pub extern "C" fn input(size: usize) -> *mut u8 {
    let input = &mut state().input;
    if input.len() * 8 < size {
        input.resize(size.div_ceil(8), 0);
    }
    input.as_mut_ptr().cast()
}
#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    state().output.as_ptr()
}
#[no_mangle]
pub extern "C" fn output_size() -> usize {
    state().output.len()
}

/// Input: what the pipe holds. Output: the 8 bytes that the reader gets, and what the pipe holds then.
#[no_mangle]
pub extern "C" fn count_read(held: usize, semaphore: i32, room: usize) -> i32 {
    done(count::from_bytes(given(held)).and_then(|n| count::read(n, semaphore != 0, room)).map(|(read, left)| {
        say(&[&read.to_le_bytes()[..], count::bytes(left).as_ref().map_or(&[][..], |b| &b[..])].concat());
    }))
}
/// Input: what the pipe holds, and what is written. Output: what it holds then.
#[no_mangle]
pub extern "C" fn count_write(held: usize, size: usize) -> i32 {
    let (held, written) = given(held + size).split_at(held);
    done(count::from_bytes(held).and_then(|n| count::write(n, written)).map(|n| say(count::bytes(n).as_ref().map_or(&[][..], |b| &b[..]))))
}
/// `epoll`'s bits for a pipe that holds this.
#[no_mangle]
pub extern "C" fn count_ready(held: usize) -> i32 {
    count::from_bytes(given(held)).map_or_else(no, |n| count::ready(n) as i32)
}

/// Input: the pending signals, 8 words each (signal, code, pid, uid, status, user, system, 0). Output: the records, then a word for each: which signal it took.
#[no_mangle]
pub extern "C" fn signals_read(pending: usize, low: u32, high: u32, room: usize) -> i32 {
    let pending: Vec<Pending> = given(pending * 32).chunks(32).map(|p| Pending {
        signal: word(p, 0), code: word(p, 1) as i32, pid: word(p, 2), uid: word(p, 3), status: word(p, 4) as i32, user: word(p, 5).into(), system: word(p, 6).into(),
    }).collect();
    signals::read(signals::set(low, high), &pending, room).map_or_else(no, |taken| {
        let mut out: Vec<u8> = taken.iter().flat_map(|n| signals::record(&pending[*n])).collect();
        out.extend(taken.iter().flat_map(|n| (*n as u32).to_le_bytes()));
        say(&out);
        taken.len() as i32
    })
}

#[no_mangle]
pub extern "C" fn epoll_ring() -> f64 {
    epolls().ring() as f64
}
#[no_mangle]
pub extern "C" fn epoll_open(description: u32) -> i32 {
    done(epolls().open(description))
}
/// Descriptions below 0 are none. `waits`: 0 for a regular file.
#[no_mangle]
pub extern "C" fn epoll_ctl(epoll: i32, op: u32, fd: u32, target: i32, waits: i32, events: u32, low: u32, high: u32) -> i32 {
    let target = u32::try_from(target).ok().map(|description| Target { description, waits: waits != 0 });
    done(epolls().ctl(u32::try_from(epoll).ok(), op, fd, target, events, u64::from(high) << 32 | u64::from(low)))
}
#[no_mangle]
pub extern "C" fn epoll_nesting(epoll: u32, target: u32) -> usize {
    epolls().nesting(epoll, target)
}
#[no_mangle]
pub extern "C" fn epoll_gone(description: u32) -> usize {
    epolls().gone(description)
}
/// Output: the descriptions that `epoll_wait` and `epoll_ready` want to know of, a word each.
#[no_mangle]
pub extern "C" fn epoll_looked(epoll: u32) -> usize {
    let (asked, looked) = epolls().looked(epoll);
    say(&asked.iter().flat_map(|d| d.to_le_bytes()).collect::<Vec<u8>>());
    looked
}
/// Input: for each of those, in that order, 40 bytes: the description, `Kind`, 1 for filled, 2 room, 4 ended, 8 closed, 16 broken, 0; then `came`, `room`, `shut`.
fn told(count: usize) -> impl Fn(u32) -> Now {
    let all: Vec<(u32, Now)> = given(count * 40).chunks(40).map(|one| {
        let kind = [Sort::Reader, Sort::Writer, Sort::Stream, Sort::Counter, Sort::Signals][word(one, 1) as usize];
        let (is, number) = (word(one, 2), |at: usize| f64::from_le_bytes(one[at..at + 8].try_into().unwrap()) as u64);
        let side = Side { kind, filled: is & 1 != 0, room: is & 2 != 0, ended: is & 4 != 0, closed: is & 8 != 0, broken: is & 16 != 0 };
        (word(one, 0), side.now(Rang { came: number(16), room: number(24), shut: number(32) }))
    }).collect();
    move |description| all.binary_search_by_key(&description, |(d, _)| *d).map(|at| all[at].1).unwrap_or_default()
}
/// Output: `struct epoll_event` of this ABI, 16 bytes each.
#[no_mangle]
pub extern "C" fn epoll_wait(epoll: u32, max: usize, count: usize) -> usize {
    let due = epolls().wait(epoll, max, &told(count));
    say(&due.iter().flat_map(|d| (u128::from(d.data) << 64 | u128::from(d.events)).to_le_bytes()).collect::<Vec<u8>>());
    due.len()
}
#[no_mangle]
pub extern "C" fn epoll_ready(epoll: u32, count: usize) -> u32 {
    epolls().ready(epoll, &told(count)).ready
}
/// Input: the epolls at which somebody waits, a word each. Output: those that have to look again.
#[no_mangle]
pub extern "C" fn epoll_woken(description: u32, of: u32, waiting: usize) -> usize {
    let waiting = given(waiting * 4);
    let (woken, looked) = epolls().woken(description, of, &|id| waiting.chunks(4).any(|w| word(w, 0) == id));
    say(&woken.iter().flat_map(|d| d.to_le_bytes()).collect::<Vec<u8>>());
    looked
}
#[no_mangle]
pub extern "C" fn epoll_text() {
    say(epolls().text().as_bytes());
}
#[no_mangle]
pub extern "C" fn epoll_read(size: usize) -> i32 {
    match core::str::from_utf8(given(size)).ok().and_then(Epolls::read) {
        Some(read) => {
            state().epolls = Some(read);
            0
        }
        None => no(Refused::Invalid),
    }
}
/// Output: the descriptions that are watched, a word each.
#[no_mangle]
pub extern "C" fn epoll_descriptions() {
    say(&epolls().descriptions().iter().flat_map(|d| d.to_le_bytes()).collect::<Vec<u8>>());
}
/// Output: its lines in `fdinfo`.
#[no_mangle]
pub extern "C" fn epoll_info(epoll: u32) -> usize {
    let (text, entries) = epolls().info(epoll);
    say(text.as_bytes());
    entries
}

/// The texts of a call, each once and in order. What is no number where one belongs, or too few or too many of them, is a fault of the host.
struct Fields(core::str::SplitTerminator<'static, char>);
impl Fields {
    fn text(&mut self) -> Result<&'static str, Refused> {
        self.0.next().ok_or(Refused::Invalid)
    }
    fn n<T: core::str::FromStr>(&mut self) -> Result<T, Refused> {
        self.text()?.parse().map_err(|_| Refused::Invalid)
    }
    fn is(&mut self) -> Result<bool, Refused> {
        Ok(self.n::<u8>()? != 0)
    }
    /// How many, and then those.
    fn all<T>(&mut self, one: impl Fn(&mut Fields) -> Result<T, Refused>) -> Result<Vec<T>, Refused> {
        (0..self.n::<usize>()?).map(|_| one(self)).collect()
    }
    /// All that are left.
    fn rest<T>(&mut self, one: impl Fn(&mut Fields) -> Result<T, Refused>) -> Result<Vec<T>, Refused> {
        let mut out = Vec::new();
        while self.0.clone().next().is_some() {
            out.push(one(self)?);
        }
        Ok(out)
    }
    fn job(&mut self) -> Result<Job<'static>, Refused> {
        Ok(Job {
            now: self.n()?, busy: self.n()?, began: self.n()?, memory: self.n()?, used: self.n()?, made: self.n()?, last: self.n()?, running: self.n()?, threads: self.n()?,
            system: self.text()?, host: self.text()?, release: self.text()?, version: self.text()?, machine: self.text()?,
            boot_id: u128::from_str_radix(self.text()?, 16).map_err(|_| Refused::Invalid)?.to_be_bytes(),
            limits: Limits { files: self.n()?, pipe: self.n()?, pid: self.n()?, backlog: self.n()?, inotify_queue: self.n()?, inotify_instances: self.n()?, inotify_watches: self.n()? },
        })
    }
    fn process(&mut self) -> Result<Process<'static>, Refused> {
        Ok(Process {
            pids: self.all(Fields::n)?, tids: self.all(Fields::n)?, groups: self.all(Fields::n)?, sessions: self.all(Fields::n)?, parent: self.n()?,
            terminal: self.all(|f| Ok((f.n()?, f.n()?)))?.first().copied(),
            state: match self.text()? { "R" => State::Running, "S" => State::Waiting, "T" => State::Stopped, "Z" => State::Zombie, _ => return Err(Refused::Invalid) },
            threads: self.n()?, comm: self.text()?, memory: self.n()?, most: self.n()?, shared: self.n()?, limit: self.n()?, page: self.n()?, ran: self.n()?, children: self.n()?,
            began: self.n()?, own: self.n()?, pending: self.n()?, blocked: self.n()?, ignored: self.n()?, caught: self.n()?, umask: self.n()?, uid: self.n()?, gid: self.n()?,
            files: self.n()?, exit: self.n()?,
        })
    }
    fn mounts(&mut self) -> Result<Vec<Mount<'static>>, Refused> {
        self.rest(|f| Mount::of(f.text()?, f.text()?, f.is()?).ok_or(Refused::Invalid))
    }
    fn descriptor(&mut self) -> Result<String, Refused> {
        let d = Descriptor {
            position: self.n()?, read: self.is()?, write: self.is()?, append: self.is()?, nonblock: self.is()?, cloexec: self.is()?, directory: self.is()?, path_only: self.is()?,
            mount: self.n()?, inode: self.n()?,
        };
        let more = match self.0.next() {
            None => String::new(),
            Some("counter") => counter_info(self.n()?, self.is()?, self.n()?),
            Some("signals") => signals_info(self.n()?),
            Some("epoll") => epolls().info(self.n()?).0,
            _ => return Err(Refused::Invalid),
        };
        Ok(descriptor_text(&d, &more))
    }
}
/// The path below `/proc` that a call is about, and the texts behind it.
fn asked(size: usize) -> Result<(&'static str, Fields), Refused> {
    let mut fields = Fields(core::str::from_utf8(given(size)).map_err(|_| Refused::Invalid)?.split_terminator('\0'));
    Ok((fields.text()?, fields))
}

/// Input: a path. Output: what it is (`top`, `self`, `thread-self`, `folder`, `job`, a process's `itself`, the name of its part, `descriptor`, `info` or `namespace`), the process, the thread or
/// nothing, the descriptor or namespace or nothing, the mode, the inode, and what is left of the path. 0 for a directory, 1 for a link, 2 for a file.
#[no_mangle]
pub extern "C" fn proc_walk(size: usize) -> i32 {
    let found = asked(size).and_then(|(path, _)| walk(path));
    found.map_or_else(no, |(place, rest)| {
        let (what, pid, thread, n) = match place {
            Place::Top => ("top", None, None, None),
            Place::Myself => ("self", None, None, None),
            Place::MyThread => ("thread-self", None, None, None),
            Place::MyMounts => ("mounts", None, None, None),
            Place::Folder(..) => ("folder", None, None, None),
            Place::Job(_) => ("job", None, None, None),
            Place::Part { pid, thread, of } => (part_name(of), Some(pid), thread, None),
            Place::Descriptor { pid, thread, info, fd } => (if info { "info" } else { "descriptor" }, Some(pid), thread, Some(fd)),
            Place::Namespace { pid, thread, n } => ("namespace", Some(pid), thread, Some(n as u32)),
        };
        let number = |n: Option<u32>| n.map_or(String::new(), |n| alloc::format!("{n}"));
        say(alloc::format!("{what}\0{}\0{}\0{}\0{}\0{}\0{rest}", number(pid), number(thread), number(n), place.mode(), place.inode()).as_bytes());
        place.kind() as i32
    })
}
/// Input: a directory, and the numbers in it. Output: a letter (`d`, `l` or `f`) and a name for each.
#[no_mangle]
pub extern "C" fn proc_names(size: usize) -> i32 {
    let found = asked(size).and_then(|(path, mut fields)| Ok((walk(path)?.0, fields.rest(Fields::n)?)));
    found.map_or_else(no, |(place, numbers)| {
        let names = names(place, &numbers);
        let letter = |kind| match kind { Kind::Directory => 'd', Kind::Link => 'l', Kind::File => 'f' };
        say(names.iter().map(|(kind, name)| alloc::format!("{}{name}\0", letter(*kind))).collect::<String>().as_bytes());
        names.len() as i32
    })
}
/// Input: a file, and what its text is made of.
#[no_mangle]
pub extern "C" fn proc_text(size: usize) -> i32 {
    done(asked(size).and_then(|(path, mut f)| {
        let bytes = match walk(path)?.0 {
            Place::Job(file) => job_text(file, &f.job()?).into_bytes(),
            Place::Descriptor { info: true, .. } => f.descriptor()?.into_bytes(),
            Place::Part { of, .. } => match of {
                Of::Stat => stat_text(&f.process()?),
                Of::Statm => statm_text(&f.process()?).into_bytes(),
                Of::Status => status_text(&f.process()?),
                Of::Comm => comm_text(&f.process()?),
                Of::Account => account_text(f.rest(Fields::text)?.first().copied()).into_bytes(),
                Of::CmdLine | Of::Environ => list_text(f.rest(Fields::text)?).into_bytes(),
                Of::Maps | Of::Smaps => {
                    let (memory, page) = (f.n()?, f.n()?);
                    let maps = f.rest(|f| Ok(Map {
                        start: f.n()?, end: f.n()?, write: f.is()?, shared: f.is()?, holders: f.n()?, offset: f.n()?, device: f.n()?, inode: f.n()?, path: f.text()?,
                    }))?;
                    maps_text(memory, page, &maps, of == Of::Smaps)?.into_bytes()
                }
                Of::Mounts => mounts_text(&f.mounts()?).into_bytes(),
                Of::MountInfo => mountinfo_text(&f.mounts()?).into_bytes(),
                Of::UidMap | Of::GidMap => id_map_text(&f.rest(|f| Ok([f.n()?, f.n()?, f.n()?]))?).into_bytes(),
                Of::SetGroups => setgroups_text(f.is()?).into(),
                Of::Cgroup => CGROUP.into(),
                _ => return Err(Refused::Invalid),
            },
            _ => return Err(Refused::Invalid),
        };
        if f.0.next().is_some() {
            return Err(Refused::Invalid);
        }
        say(&bytes);
        Ok(())
    }))
}
/// Input: `pipe`, `socket`, `counter`, `signals`, `epoll`, `inotify` or a namespace's name, and its inode or 0.
#[no_mangle]
pub extern "C" fn proc_nameless(size: usize) -> i32 {
    done(asked(size).and_then(|(what, mut f)| {
        let inode = f.n()?;
        say(match what {
            "pipe" => nameless(Nameless::Pipe(inode)),
            "socket" => nameless(Nameless::Socket(inode)),
            "counter" => nameless(Nameless::Counter),
            "signals" => nameless(Nameless::Signals),
            "epoll" => nameless(Nameless::Epoll),
            "inotify" => nameless(Nameless::Inotify),
            _ => namespace(NAMESPACES.iter().position(|n| *n == what).ok_or(Refused::Invalid)?, inode),
        }.as_bytes());
        Ok(())
    }))
}
