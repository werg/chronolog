//! What a real Linux did with pipes, streams, eventfds, signalfds and epolls (linux/play.c), and what this crate says of the same calls. `linux/played.txt` is a recorded play;
//! CHRONOLOG_LINUX_PLAY names another one.
use chronolog_kernel_parts::epoll::{Due, Epolls, Target, ADD};
use chronolog_kernel_parts::events::*;
use chronolog_kernel_parts::ready::{Kind, Now, Rang, Side};
use chronolog_kernel_parts::signals::{self, Pending};
use chronolog_kernel_parts::{count, Refused};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq)]
enum What {
    Reader(usize),
    Writer(usize),
    /// What comes in, what goes out.
    Stream(usize, usize),
    Counter(usize),
    Signals(u64),
    Epoll,
}
#[derive(Clone, Default)]
struct Pipe {
    rang: Rang,
    bytes: usize,
    room: bool,
    /// Of a stream: nothing goes in any more.
    ended: bool,
    count: u64,
    semaphore: bool,
    /// Of a stream: its writes. Linux tells the writer of room when all of one is read; and whether that is so and the writer does not know yet.
    writes: VecDeque<usize>,
    freed: bool,
}
#[derive(Default)]
struct Played {
    epolls: Epolls,
    pipes: Vec<Pipe>,
    /// Open descriptions, and by which descriptors.
    what: BTreeMap<u32, What>,
    fds: HashMap<u32, u32>,
    made: u32,
    pending: Vec<Pending>,
    arrived: u64,
    /// Entries by epoll, when each was last reported or changed, and when each epoll's own entries last changed: a watched epoll counts any such change as news.
    entries: BTreeMap<(u32, u32, u32), usize>,
    changed: HashMap<u32, usize>,
    step: usize,
    /// What Linux did not say again.
    more: usize,
    waits: usize,
    events: usize,
}

fn errno(refused: Refused) -> i64 {
    -match refused {
        Refused::Again => 11,
        Refused::BadDescriptor => 9,
        Refused::Exists => 17,
        Refused::Invalid => 22,
        Refused::Loop => 40,
        Refused::Missing => 2,
        Refused::NotPermitted => 1,
        other => panic!("{other:?}"),
    }
}
impl Played {
    fn open(&mut self, fd: u32, what: What) {
        self.made += 1;
        self.what.insert(self.made, what);
        self.fds.insert(fd, self.made);
    }
    fn pipe(&mut self) -> usize {
        self.pipes.push(Pipe { room: true, ..Default::default() });
        self.pipes.len() - 1
    }
    fn is_open(&self, is: impl Fn(&What) -> bool) -> bool {
        self.what.values().any(is)
    }
    fn now(&self, description: u32) -> Now {
        let side = Side::new;
        match self.what[&description] {
            What::Reader(p) => Side { filled: self.pipes[p].bytes > 0, closed: !self.is_open(|w| *w == What::Writer(p)), ..side(Kind::Reader) }.now(self.pipes[p].rang),
            What::Writer(p) => Side { room: self.pipes[p].room, closed: !self.is_open(|w| *w == What::Reader(p)), ..side(Kind::Writer) }.now(self.pipes[p].rang),
            What::Stream(i, o) => {
                let (i, o) = (&self.pipes[i], &self.pipes[o]);
                let rang = Rang { came: i.rang.came, room: o.rang.room, shut: i.rang.shut.max(o.rang.shut) };
                Side { kind: Kind::Stream, filled: i.bytes > 0, room: o.room, ended: i.ended, closed: i.ended && o.ended, broken: false }.now(rang)
            }
            What::Counter(p) => {
                let ready = count::ready(self.pipes[p].count);
                Side { filled: ready & IN != 0, room: ready & OUT != 0, ..side(Kind::Counter) }.now(self.pipes[p].rang)
            }
            What::Signals(set) => Side { filled: signals::ready(set, &self.pending) != 0, ..side(Kind::Signals) }.now(Rang { shut: self.arrived, ..Rang::default() }),
            What::Epoll => unreachable!(),
        }
    }
    fn close(&mut self, fd: u32) {
        let Some(description) = self.fds.remove(&fd) else { return };
        if self.fds.values().any(|d| *d == description) {
            return;
        }
        self.epolls.gone(description);
        for (id, _, d) in self.entries.keys() {
            if *d == description {
                self.changed.insert(*id, self.step);
            }
        }
        self.entries.retain(|(id, _, d), _| *id != description && *d != description);
        match self.what.remove(&description).unwrap() {
            What::Reader(p) | What::Writer(p) => self.pipes[p].rang.shut = self.epolls.ring(),
            What::Stream(i, o) => self.end(i, o, true, true),
            _ => {}
        }
    }
    fn end(&mut self, i: usize, o: usize, no_more_in: bool, no_more_out: bool) {
        let now = self.epolls.ring();
        for (pipe, is) in [(i, no_more_in), (o, no_more_out)] {
            self.pipes[pipe].ended |= is;
            self.pipes[pipe].rang.shut = now;
        }
    }
    fn kill(&mut self, signal: u32, pid: u32) {
        if !self.pending.iter().any(|p| p.signal == signal) {
            self.pending.push(Pending { signal, pid, ..Default::default() });
            self.arrived = self.epolls.ring();
        }
    }
    /// A read made room in this side of a stream: its writer hears of it once it can write.
    fn freed(&mut self, p: usize) {
        if self.pipes[p].room && std::mem::take(&mut self.pipes[p].freed) {
            self.pipes[p].rang.room = self.epolls.ring();
        }
    }
    /// Whether the entries of this epoll, or of one in it, changed since.
    fn changed_since(&self, epoll: u32, step: usize) -> bool {
        self.changed.get(&epoll).is_some_and(|at| *at > step)
            || self.entries.range((epoll, 0, 0)..=(epoll, u32::MAX, u32::MAX)).any(|((_, _, d), _)| self.what[d] == What::Epoll && self.changed_since(*d, step))
    }

    fn play(&mut self, line: &str) {
        self.step += 1;
        let words: Vec<&str> = line.split_whitespace().collect();
        let n = |i: usize| words[i].parse::<i64>().unwrap_or_else(|_| panic!("{line}"));
        let fd = |i: usize| n(i) as u32;
        match words[0] {
            "#" => {}
            "new" => *self = Played { more: self.more, waits: self.waits, events: self.events, ..Default::default() },
            "pipe" => {
                let p = self.pipe();
                self.open(fd(1), What::Reader(p));
                self.open(fd(2), What::Writer(p));
            }
            "pair" => {
                let (a, b) = (self.pipe(), self.pipe());
                self.open(fd(1), What::Stream(a, b));
                self.open(fd(2), What::Stream(b, a));
            }
            "event" => {
                let p = self.pipe();
                (self.pipes[p].count, self.pipes[p].semaphore) = (n(2) as u64, n(3) == 1);
                self.open(fd(1), What::Counter(p));
            }
            "signals" => self.open(fd(1), What::Signals(signals::set(u64::from_str_radix(words[2], 16).unwrap() as u32, 0))),
            "epoll" => {
                self.open(fd(1), What::Epoll);
                self.epolls.open(self.made).unwrap();
            }
            "dup" => {
                self.fds.insert(fd(2), self.fds[&fd(1)]);
            }
            "close" => self.close(fd(1)),
            "shut" => {
                let What::Stream(i, o) = self.what[&self.fds[&fd(1)]] else { panic!() };
                if n(3) == 0 {
                    self.end(i, o, n(2) != 1, n(2) != 0);
                }
            }
            "room" => match self.what[&self.fds[&fd(1)]] {
                What::Writer(p) => {
                    // The only thing that makes room in a pipe is a read
                    let had = std::mem::replace(&mut self.pipes[p].room, n(2) == 1);
                    if !had && n(2) == 1 {
                        self.pipes[p].rang.room = self.epolls.ring();
                    }
                }
                What::Stream(_, o) => {
                    self.pipes[o].room = n(2) == 1;
                    self.freed(o);
                }
                _ => panic!(),
            },
            "write" if n(3) > 0 => {
                let (What::Writer(p) | What::Stream(_, p)) = self.what[&self.fds[&fd(1)]] else { panic!() };
                self.pipes[p].bytes += n(3) as usize;
                self.pipes[p].writes.push_back(n(3) as usize);
                self.pipes[p].rang.came = self.epolls.ring();
            }
            "read" if n(3) > 0 => {
                let what = self.what[&self.fds[&fd(1)]];
                let (What::Reader(p) | What::Stream(p, _)) = what else { panic!() };
                let (pipe, mut read) = (&mut self.pipes[p], n(3) as usize);
                pipe.bytes -= read;
                while read > 0 && what != What::Reader(p) {
                    let first = pipe.writes.front_mut().unwrap();
                    let part = read.min(*first);
                    (*first, read) = (*first - part, read - part);
                    if *first == 0 {
                        pipe.writes.pop_front();
                        pipe.freed = true;
                    }
                }
                self.freed(p);
            }
            // Linux tells the reader of a pipe also of a write for which there was no room. Nothing came, and our kernel need not say so
            "write" if n(3) == errno(Refused::Again) => {
                if let What::Writer(p) = self.what[&self.fds[&fd(1)]] {
                    self.pipes[p].rang.came = self.epolls.ring();
                }
            }
            // PIPE, which is blocked like all others, and so pending
            "write" if n(3) == -32 => self.kill(13, 0),
            "write" | "read" => {}
            "add" => {
                let What::Counter(p) = self.what[&self.fds[&fd(1)]] else { panic!() };
                let bytes = [words[2].parse::<u64>().unwrap().to_le_bytes(), [0; 8]].concat();
                let said = count::write(self.pipes[p].count, &bytes[..n(3) as usize]);
                assert_eq!(said.map_or_else(errno, |_| 8), n(4), "{line}");
                if let Ok(count) = said {
                    self.pipes[p].count = count;
                    self.pipes[p].rang.came = self.epolls.ring();
                }
            }
            "take" => {
                let What::Counter(p) = self.what[&self.fds[&fd(1)]] else { panic!() };
                let said = count::read(self.pipes[p].count, self.pipes[p].semaphore, n(2) as usize);
                assert_eq!(said.map_or_else(errno, |_| 8), n(3), "{line}");
                if let Ok((given, left)) = said {
                    assert_eq!(given.to_string(), words[4], "{line}");
                    self.pipes[p].count = left;
                    self.pipes[p].rang.room = self.epolls.ring();
                }
            }
            "kill" => self.kill(fd(1), fd(2)),
            "sigread" => {
                let What::Signals(set) = self.what[&self.fds[&fd(1)]] else { panic!() };
                let said = signals::read(set, &self.pending, n(2) as usize);
                assert_eq!(said.as_ref().map_or_else(|e| errno(*e), |taken| taken.len() as i64 * 128), n(3), "{line}");
                let taken = said.unwrap_or_default();
                for (n, record) in taken.iter().zip(&words[4..]) {
                    let theirs: Vec<u8> = (0..128).map(|i| u8::from_str_radix(&record[2 * i..2 * i + 2], 16).unwrap()).collect();
                    // Who played it is nobody we know
                    let ours = signals::record(&Pending { uid: u32::from_le_bytes(theirs[16..20].try_into().unwrap()), ..self.pending[*n] });
                    assert_eq!(theirs, ours, "{line}");
                }
                let taken: BTreeSet<usize> = taken.into_iter().collect();
                let mut at = 0;
                self.pending.retain(|_| (!taken.contains(&at), at += 1).0);
            }
            "ctl" => {
                let find = |fd: u32| self.fds.get(&fd).copied();
                let (epoll, target) = (find(fd(1)), find(fd(3)));
                let events = u32::from_str_radix(words[4], 16).unwrap();
                let said = self.epolls.ctl(epoll, fd(2), fd(3), target.map(|description| Target { description, waits: true }), events, n(5) as u64);
                assert_eq!(said.map_or_else(errno, |()| 0), n(6), "{line}");
                if said.is_ok() {
                    let (epoll, target) = (epoll.unwrap(), target.unwrap());
                    self.changed.insert(epoll, self.step);
                    if fd(2) == 2 {
                        self.entries.remove(&(epoll, fd(3), target));
                    } else {
                        assert!(fd(2) != ADD || !self.entries.contains_key(&(epoll, fd(3), target)));
                        self.entries.insert((epoll, fd(3), target), self.step);
                    }
                }
            }
            "wait" => {
                let id = self.fds[&fd(1)];
                let (asked, _) = self.epolls.looked(id);
                let now: BTreeMap<u32, Now> = asked.into_iter().map(|d| (d, self.now(d))).collect();
                let ours = self.epolls.due(id, &|d| now[&d]);
                let mut reported: Vec<Due> = Vec::new();
                for theirs in &words[4..] {
                    let (events, data) = theirs.split_once(':').unwrap();
                    let (events, data) = (u32::from_str_radix(events, 16).unwrap(), data.parse().unwrap());
                    let found = ours.iter().find(|due| due.data == data && due.events == events);
                    reported.push(*found.unwrap_or_else(|| panic!("Linux alone reports {theirs}\n{line}\n{ours:x?}\n{now:x?}\n{:?}\n{}", self.what, self.epolls.text())));
                }
                if (n(3)) < n(2) {
                    for due in &ours {
                        if !reported.contains(due) {
                            let last = self.entries[&(id, due.fd, due.description)];
                            let is_epoll = self.what[&due.description] == What::Epoll;
                            assert!(is_epoll && self.changed_since(due.description, last), "only we report {due:x?}\n{line}\n{}", self.epolls.text());
                            self.more += 1;
                            reported.push(*due);
                        }
                    }
                }
                self.waits += 1;
                self.events += reported.len();
                for due in &reported {
                    self.entries.insert((id, due.fd, due.description), self.step);
                }
                self.epolls.reported(id, &reported, &|d| now[&d]);
            }
            "poll" => {
                let d = self.fds[&fd(1)];
                let now = self.epolls.ready(d, &|d| self.now(d));
                // As in a wait: what we alone report of an epoll in this one makes this one ready
                let more = words[2] == "0" && self.entries.range((d, 0, 0)..=(d, u32::MAX, u32::MAX)).any(|((_, _, d), last)| self.what[d] == What::Epoll && self.changed_since(*d, *last));
                self.more += (more && now.ready != 0) as usize;
                assert!(more || format!("{:x}", now.ready) == words[2], "{line}: we say {:x}\n{}", now.ready, self.epolls.text());
            }
            "crowd" => crowd(line),
            _ => panic!("{line}"),
        }
        // Whoever goes on from a checkpoint goes on as this one
        if words[0] != "room" {
            let text = self.epolls.text();
            self.epolls = Epolls::read(&text).unwrap_or_else(|| panic!("{text}"));
        }
    }
}

fn crowd(line: &str) {
    let (all, woke) = line[6..].split_once(" : ").unwrap();
    let (mut epolls, mut asleep) = (Epolls::default(), Vec::new());
    for (n, one) in all.split(' ').enumerate() {
        let (events, is) = one.split_once(':').unwrap();
        let id = n as u32 + 2;
        epolls.open(id).unwrap();
        epolls.ctl(Some(id), ADD, 3, Some(Target { description: 1, waits: true }), u32::from_str_radix(events, 16).unwrap(), 0).unwrap();
        asleep.push(is == "1");
    }
    let woken = epolls.woken(1, IN, &|id| asleep[id as usize - 2]).0;
    let ours: Vec<&str> = (0..asleep.len()).map(|n| if woken.contains(&(n as u32 + 2)) { "1" } else { "0" }).collect();
    assert_eq!(ours.join(" "), woke, "{line}");
}

#[test]
fn linux_does_the_same() {
    let path = std::env::var("CHRONOLOG_LINUX_PLAY").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/linux/played.txt").into());
    let play = std::fs::read_to_string(&path).unwrap();
    let mut played = Played::default();
    let mut seed = "";
    let mut wrong = Vec::new();
    // An episode that went wrong says nothing after that
    let mut skip = false;
    for (n, line) in play.lines().enumerate() {
        if line.starts_with('#') || line.starts_with("crowd") {
            (seed, skip) = (line, false);
        }
        if !skip && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| played.play(line))).is_err() {
            wrong.push(format!("line {} of {seed}", n + 1));
            skip = true;
        }
    }
    println!("{} waits, {} events, {} reported by us alone after a change of an epoll in another, {} episodes wrong", played.waits, played.events, played.more, wrong.len());
    assert!(played.waits > 0 && wrong.is_empty(), "{wrong:?}");
}
