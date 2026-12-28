//! The epolls of a job. An epoll is known by the number of its open description, and so is what it watches.
//!
//! An entry is a descriptor number together with an open description, and goes with the description, not with the number. Whether one is due follows from what its description says
//! ([`Now`]) and from numbers, never from who asked before; so an epoll that was read back from a checkpoint reports what the first one would have.
//!
//! What a call costs its caller is counted in entries that it goes through: `looked` and `nesting` say how many, before anything is done. The rest finds an entry by its key.
use crate::events::*;
use crate::ready::Now;
use crate::Refused;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

pub const ADD: u32 = 1;
pub const DELETE: u32 = 2;
pub const MODIFY: u32 = 3;
/// The most entries of a job, over all its epolls.
pub const MAX_ENTRIES: usize = 65_536;
/// As many epolls can be in one another.
pub const DEEPEST: usize = 5;

const HOW: u32 = EDGE | ONESHOT | WAKEUP | EXCLUSIVE;
const WITH_EXCLUSIVE: u32 = IN | OUT | ERR | HUP | WAKEUP | EDGE | EXCLUSIVE;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    fd: u32,
    description: u32,
    events: u32,
    data: u64,
    /// The clock at the last report, of an entry that is reported at changes only. 0: not reported since it was added or changed.
    seen: u64,
    /// The clock when it was added or changed.
    since: u64,
}
impl Entry {
    /// `ONESHOT` leaves nothing to wait for, not even `ERR` and `HUP`.
    fn armed(&self) -> bool {
        self.events & !HOW != 0
    }
    /// What it is to be reported with; 0 where it is not due.
    fn due(&self, now: &Now) -> u32 {
        let new = self.events & EDGE == 0 || self.seen == 0 || now.news(self.events) > self.seen;
        if new { now.ready & self.events & !HOW } else { 0 }
    }
}

#[derive(Clone, Debug, Default)]
struct Epoll {
    /// Which of its entries are epolls themselves, by description and descriptor, in order.
    inner: Vec<(u32, u32)>,
    /// The last one added, and the last one reported, by their numbers.
    added: u64,
    last: u64,
    /// The last event that is news to those who watch this epoll and does not come of an entry that is still there.
    came: u64,
}

/// A small map, in the order of its keys.
fn put<K: Ord + Copy, V>(all: &mut Vec<(K, V)>, key: K, value: V) {
    let at = all.partition_point(|(k, _)| *k < key);
    all.insert(at, (key, value));
}
fn find<K: Ord + Copy, V>(all: &[(K, V)], key: K) -> Option<usize> {
    let at = all.partition_point(|(k, _)| *k < key);
    all.get(at).is_some_and(|(k, _)| *k == key).then_some(at)
}

/// What `epoll_ctl`'s descriptor `fd` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub description: u32,
    /// A regular file or a directory cannot be waited for.
    pub waits: bool,
}

/// One that is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Due {
    pub fd: u32,
    pub description: u32,
    pub events: u32,
    pub data: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Epolls {
    clock: u64,
    /// By description. There are few maps in here, and few sorts of them: each has its code once more in the module.
    epolls: Vec<(u32, Epoll)>,
    /// By epoll and by when they were added.
    entries: BTreeMap<(u32, u64), Entry>,
    /// The number of each entry twice: by epoll, descriptor and description, and by description, epoll and descriptor.
    places: BTreeMap<[u32; 3], u64>,
    watched: BTreeMap<[u32; 3], u64>,
}

impl Epolls {
    /// The number of an event that happens now. 0 while no epoll is open: nobody asks for the numbers then, and what a job without epolls keeps does not change.
    pub fn ring(&mut self) -> u64 {
        if self.epolls.is_empty() {
            return 0;
        }
        self.clock += 1;
        self.clock
    }

    /// `epoll_open`: this new open description is an epoll.
    pub fn open(&mut self, description: u32) -> Result<(), Refused> {
        if self.is_epoll(description) {
            return Err(Refused::Invalid);
        }
        put(&mut self.epolls, description, Epoll::default());
        self.ring();
        Ok(())
    }
    fn epoll(&self, id: u32) -> Option<&Epoll> {
        find(&self.epolls, id).map(|at| &self.epolls[at].1)
    }
    fn epoll_mut(&mut self, id: u32) -> Option<&mut Epoll> {
        find(&self.epolls, id).map(|at| &mut self.epolls[at].1)
    }
    pub fn is_epoll(&self, description: u32) -> bool {
        self.epoll(description).is_some()
    }
    /// Its entries, by when they were added.
    fn entries(&self, id: u32) -> impl Iterator<Item = (u64, &Entry)> {
        self.entries.range((id, 0)..=(id, u64::MAX)).map(|((_, n), entry)| (*n, entry))
    }
    fn is_watched(&self, description: u32) -> bool {
        self.watchers(description).next().is_some()
    }
    /// The entries for a description: epoll, descriptor and number.
    fn watchers(&self, description: u32) -> impl Iterator<Item = (u32, u32, u64)> + '_ {
        self.watched.range([description, 0, 0]..=[description, u32::MAX, u32::MAX]).map(|([_, epoll, fd], n)| (*epoll, *fd, *n))
    }
    /// All that is watched, each once: a checkpoint is good only if the job has these descriptions.
    pub fn descriptions(&self) -> Vec<u32> {
        let mut all: Vec<u32> = self.watched.keys().map(|[description, ..]| *description).collect();
        all.dedup();
        all
    }
    fn put(&mut self, id: u32, entry: Entry) {
        let nested = self.is_epoll(entry.description);
        let Some(epoll) = self.epoll_mut(id) else { return };
        epoll.added += 1;
        let (n, Entry { fd, description, .. }) = (epoll.added, &entry);
        if nested {
            let at = epoll.inner.partition_point(|key| *key < (*description, *fd));
            epoll.inner.insert(at, (*description, *fd));
        }
        self.places.insert([id, *fd, *description], n);
        self.watched.insert([*description, id, *fd], n);
        self.entries.insert((id, n), entry);
    }
    fn take(&mut self, id: u32, fd: u32, description: u32) {
        let Some(n) = self.places.remove(&[id, fd, description]) else { return };
        self.watched.remove(&[description, id, fd]);
        self.entries.remove(&(id, n));
        if let Some(epoll) = self.epoll_mut(id) {
            epoll.inner.retain(|key| *key != (description, fd));
        }
    }

    /// The epolls above one (that watch it), or below it, itself included, in steps; and over how many entries that goes. None: more than fit in one another, or a circle.
    fn steps(&self, from: u32, up: bool) -> (Option<Vec<Vec<u32>>>, usize) {
        let (mut steps, mut looked) = (alloc::vec![alloc::vec![from]], 0);
        loop {
            let mut next = Vec::new();
            for id in &steps[steps.len() - 1] {
                if up {
                    next.extend(self.watchers(*id).map(|(above, ..)| above));
                } else if let Some(epoll) = self.epoll(*id) {
                    next.extend(epoll.inner.iter().map(|(below, _)| *below));
                }
            }
            looked += next.len();
            if next.is_empty() {
                return (Some(steps), looked);
            }
            if steps.len() == DEEPEST {
                return (None, looked);
            }
            next.sort_unstable();
            next.dedup();
            steps.push(next);
        }
    }
    /// Over how many entries `ctl` goes to see how deep the epolls would be in one another. 0 where `target` is none.
    pub fn nesting(&self, epoll: u32, target: u32) -> usize {
        if self.is_epoll(target) { self.steps(target, false).1 + self.steps(epoll, true).1 } else { 0 }
    }
    fn fits(&self, epoll: u32, target: u32) -> bool {
        let (Some(below), Some(above)) = (self.steps(target, false).0, self.steps(epoll, true).0) else { return false };
        below.len() + above.len() <= DEEPEST && !below.iter().any(|step| step.contains(&epoll))
    }

    /// `epoll_ctl`. `epoll` and `target` are what the caller's descriptors lead to, None where they lead nowhere. Refuses in the order in which Linux does.
    pub fn ctl(&mut self, epoll: Option<u32>, op: u32, fd: u32, target: Option<Target>, events: u32, data: u64) -> Result<(), Refused> {
        let (Some(id), Some(target)) = (epoll, target) else { return Err(Refused::BadDescriptor) };
        if !target.waits {
            return Err(Refused::NotPermitted);
        }
        let nested = self.is_epoll(target.description);
        if id == target.description || !self.is_epoll(id) {
            return Err(Refused::Invalid);
        }
        if events & EXCLUSIVE != 0 && (op == MODIFY || op == ADD && (nested || events & !WITH_EXCLUSIVE != 0)) {
            return Err(Refused::Invalid);
        }
        if op == ADD && nested && !self.fits(id, target.description) {
            return Err(Refused::Loop);
        }
        let place = self.places.get(&[id, fd, target.description]).map(|n| (id, *n));
        let there = place.map(|key| self.entries[&key].events);
        // Nothing here sleeps with the machine
        let events = (events | ERR | HUP) & !WAKEUP;
        match (op, there) {
            (ADD, Some(_)) => return Err(Refused::Exists),
            (ADD, None) if self.entries.len() >= MAX_ENTRIES => return Err(Refused::Full),
            (DELETE | MODIFY, None) => return Err(Refused::Missing),
            (MODIFY, Some(had)) if had & EXCLUSIVE != 0 => return Err(Refused::Invalid),
            (ADD | DELETE | MODIFY, _) => {}
            _ => return Err(Refused::Invalid),
        }
        let since = self.ring();
        match op {
            ADD => self.put(id, Entry { fd, description: target.description, events, data, seen: 0, since }),
            DELETE => self.take(id, fd, target.description),
            _ => {
                let entry = place.and_then(|key| self.entries.get_mut(&key)).unwrap();
                (entry.events, entry.data, entry.seen, entry.since) = (events, data, 0, since);
            }
        }
        self.changed(id, since);
        Ok(())
    }
    /// Whoever watches this epoll hears of a change of its entries.
    fn changed(&mut self, id: u32, now: u64) {
        if self.is_watched(id) {
            self.epoll_mut(id).unwrap().came = now;
        }
    }

    /// An open description is gone, by its last reference; it may have been an epoll. How many entries went.
    pub fn gone(&mut self, description: u32) -> usize {
        let before = self.entries.len();
        let own: Vec<(u32, u32, u32)> = self.entries(description).map(|(_, entry)| (description, entry.fd, entry.description)).collect();
        let watching: Vec<_> = self.watchers(description).map(|(id, fd, _)| (id, fd, description)).collect();
        own.into_iter().for_each(|(id, fd, description)| self.take(id, fd, description));
        for (id, fd, description) in watching {
            self.take(id, fd, description);
            let now = self.ring();
            self.changed(id, now);
        }
        if let Some(at) = find(&self.epolls, description) {
            self.epolls.remove(at);
        }
        before - self.entries.len()
    }

    /// The descriptions that a wait at this epoll has to know the state of, each once and in order, and over how many entries it goes: its own, and those of the epolls in it.
    pub fn looked(&self, epoll: u32) -> (Vec<u32>, usize) {
        let mut below: Vec<u32> = self.steps(epoll, false).0.into_iter().flatten().flatten().collect();
        below.sort_unstable();
        below.dedup();
        let (mut asked, mut looked) = (Vec::new(), 0);
        for (_, entry) in below.iter().flat_map(|id| self.entries(*id)) {
            looked += 1;
            if !self.is_epoll(entry.description) {
                asked.push(entry.description);
            }
        }
        asked.sort_unstable();
        asked.dedup();
        (asked, looked)
    }

    /// What a description says, where that may be an epoll. `known` has the epolls that were asked before.
    fn now(&self, description: u32, ask: &dyn Fn(u32) -> Now, known: &mut Vec<(u32, Now)>) -> Now {
        let Some(epoll) = self.epoll(description) else { return ask(description) };
        if let Some(at) = find(known, description) {
            return known[at].1;
        }
        let (mut ready, mut came) = (0, epoll.came);
        for (_, entry) in self.entries(description).filter(|(_, entry)| entry.armed()) {
            let now = self.now(entry.description, ask, known);
            let news = now.news(entry.events);
            if news > entry.since {
                came = came.max(news);
            }
            if entry.due(&now) != 0 {
                ready = IN | RDNORM;
            }
        }
        let now = Now { ready, any: 0, of: [(IN, came), (0, 0)] };
        put(known, description, now);
        now
    }
    /// What `poll` and an epoll above hear of this one: it can be read while something in it is due.
    pub fn ready(&self, epoll: u32, ask: &dyn Fn(u32) -> Now) -> Now {
        self.now(epoll, ask, &mut Vec::new())
    }

    /// All that is due now, in the order in which it was added, beginning behind the last one reported. Changes nothing.
    pub fn due(&self, epoll: u32, ask: &dyn Fn(u32) -> Now) -> Vec<Due> {
        let Some(last) = self.epoll(epoll).map(|epoll| epoll.last) else { return Vec::new() };
        let mut known = Vec::new();
        let behind = self.entries.range((epoll, last + 1)..=(epoll, u64::MAX));
        behind.chain(self.entries.range((epoll, 0)..=(epoll, last))).filter(|(_, entry)| entry.armed()).filter_map(|(_, entry)| {
            let events = entry.due(&self.now(entry.description, ask, &mut known));
            (events != 0).then_some(Due { fd: entry.fd, description: entry.description, events, data: entry.data })
        }).collect()
    }
    /// These were reported, the last of them last.
    pub fn reported(&mut self, id: u32, which: &[Due], ask: &dyn Fn(u32) -> Now) {
        let (clock, is_watched) = (self.clock, self.is_watched(id));
        for due in which {
            let Some(n) = self.places.get(&[id, due.fd, due.description]).copied() else { continue };
            // What is reported once says nothing more itself of what it heard; the epoll keeps it for whoever watches it
            let once = Some(&self.entries[&(id, n)]).filter(|entry| is_watched && entry.events & ONESHOT != 0);
            let news = once.map(|entry| self.now(due.description, ask, &mut Vec::new()).news(entry.events)).filter(|news| *news > self.entries[&(id, n)].since);
            let entry = self.entries.get_mut(&(id, n)).unwrap();
            if entry.events & ONESHOT != 0 {
                (entry.events, entry.seen) = (entry.events & HOW, 0);
            } else if entry.events & EDGE != 0 {
                entry.seen = clock;
            }
            let epoll = self.epoll_mut(id).unwrap();
            (epoll.last, epoll.came) = (n, epoll.came.max(news.unwrap_or(0)));
        }
    }
    /// `epoll_wait` that does not wait: at most `max` of those that are due, which count as reported. Whoever finds none waits.
    pub fn wait(&mut self, epoll: u32, max: usize, ask: &dyn Fn(u32) -> Now) -> Vec<Due> {
        let mut due = self.due(epoll, ask);
        due.truncate(max);
        self.reported(epoll, &due, ask);
        due
    }

    /// The epolls at which somebody waits (`waits`) who has to look again after an event at this description, and over how many entries that went. `of` says what the event is news for, 0 for
    /// all, as when a side closes. Of the entries that are `EXCLUSIVE` only the first one whose epoll has somebody waiting hears of it, unless `of` is 0.
    pub fn woken(&self, description: u32, of: u32, waits: &dyn Fn(u32) -> bool) -> (Vec<u32>, usize) {
        let (mut told, mut next, mut looked): (Vec<(u32, ())>, _, _) = (Vec::new(), alloc::vec![(description, of)], 0);
        while let Some((description, of)) = next.pop() {
            let hears = |(id, _, n): &(u32, u32, u64)| {
                let entry = &self.entries[&(*id, *n)];
                (entry.armed() && (of == 0 || of & entry.events != 0)).then_some((*id, entry.since, of != 0 && entry.events & EXCLUSIVE != 0))
            };
            // Of those that are exclusive, those up to the first at whose epoll somebody waits
            let first = self.watchers(description).filter_map(|w| hears(&w)).filter(|(id, _, alone)| *alone && waits(*id)).map(|(_, since, _)| since).min().unwrap_or(u64::MAX);
            for one in self.watchers(description) {
                looked += 1;
                if let Some((id, _, _)) = hears(&one).filter(|(id, since, alone)| (!alone || *since <= first) && find(&told, *id).is_none()) {
                    put(&mut told, id, ());
                    next.push((id, IN));
                }
            }
        }
        (told.into_iter().map(|(id, _)| id).filter(|id| waits(*id)).collect(), looked)
    }

    /// `fdinfo`'s lines about an epoll, in the order of its entries, and how many they are.
    pub fn info(&self, epoll: u32) -> (String, usize) {
        let mut out = String::new();
        let mut count = 0;
        for (_, entry) in self.entries(epoll) {
            count += 1;
            let _ = writeln!(out, "tfd: {:8} events: {:8x} data: {:16x}  pos:0 ino:{:x} sdev:0", entry.fd, entry.events, entry.data, entry.description);
        }
        (out, count)
    }

    /// As a checkpoint has it: the clock, then each epoll (`e`, its number, `came`, how many entries stand before the next wait's first), each with its entries in their order (descriptor,
    /// description, events, data, `seen`, `since`). One state has one text.
    pub fn text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{}", self.clock);
        for (id, epoll) in &self.epolls {
            let _ = writeln!(out, "e {id} {} {}", epoll.came, self.entries(*id).take_while(|(n, _)| *n <= epoll.last).count());
            for (_, e) in self.entries(*id) {
                let _ = writeln!(out, "{} {} {:x} {:x} {} {}", e.fd, e.description, e.events, e.data, e.seen, e.since);
            }
        }
        out
    }
    /// The epolls of which `text` was written. None where no epolls have that text: it comes from outside, and is not believed.
    pub fn read(text: &str) -> Option<Epolls> {
        let mut lines = text.lines();
        // No job counts farther than what a double holds exactly, as which JavaScript has these numbers
        let clock = lines.next()?.parse().ok().filter(|clock| *clock < 1 << 53)?;
        let mut read = Epolls { clock, ..Default::default() };
        // Which of the descriptions are epolls has to be known first
        for line in text.lines().filter_map(|line| line.strip_prefix("e ")) {
            let mut words = line.split(' ');
            let id = words.next()?.parse().ok()?;
            let came = words.next()?.parse::<u64>().ok().filter(|came| *came <= read.clock)?;
            if read.is_epoll(id) {
                return None;
            }
            // Entries are numbered from 1 on
            put(&mut read.epolls, id, Epoll { came, last: words.next()?.parse().ok()?, ..Default::default() });
        }
        let mut last = None;
        for line in lines {
            let mut words = line.split(' ');
            if let Some(line) = line.strip_prefix("e ") {
                last = line.split(' ').next()?.parse().ok();
                continue;
            }
            let id = last?;
            let entry = Entry {
                fd: words.next()?.parse().ok()?,
                description: words.next()?.parse().ok()?,
                events: u32::from_str_radix(words.next()?, 16).ok()?,
                data: u64::from_str_radix(words.next()?, 16).ok()?,
                seen: words.next()?.parse().ok()?,
                since: words.next()?.parse().ok()?,
            };
            let nested = read.is_epoll(entry.description);
            let events = match entry.armed() {
                true => entry.events & (ERR | HUP) == ERR | HUP,
                false => entry.events & ONESHOT != 0 && entry.seen == 0,
            };
            let exclusive = entry.events & EXCLUSIVE == 0 || !nested && entry.events & !WITH_EXCLUSIVE == 0;
            let seen = entry.seen == 0 || entry.events & EDGE != 0 && (entry.since..=read.clock).contains(&entry.seen);
            if !(events && exclusive && seen && entry.events & WAKEUP == 0 && (1..=read.clock).contains(&entry.since)) || read.entries.len() == MAX_ENTRIES {
                return None;
            }
            if read.places.contains_key(&[id, entry.fd, entry.description]) {
                return None;
            }
            read.put(id, entry);
        }
        if read.epolls.iter().any(|(id, epoll)| epoll.last > epoll.added || read.steps(*id, false).0.is_none()) {
            return None;
        }
        (read.text() == text).then_some(read)
    }
}
