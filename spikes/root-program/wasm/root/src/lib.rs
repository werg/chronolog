//! The root's program: may this person do this there, are the conditions met, and is what came of it all right.
//!
//! Rows (`WHO`): flags (1), for a key also its person (32); the sets it is in: a number (1) of set (4) and end (8); what it may: a number (1) of
//! words (8, a bit each), end (8) and place (a name). A place is `/`, a topic and all below it, or `shop/*`, only what is below.
//! Rows (`CONDITION`), by place: a number (1) of words (8) and ways: a number (1) of how many (1) of which set (4). Set 0 is no set but a way by what the
//! author holds themselves. 0 of it: the power, given at this place or below. 1 of it: `govern` on the page.
//!
//! A visitor is somebody signed in to whom no row of their own gives anything on the page (`/`). Sets don't count: whoever is only in a group is a visitor too.
#![no_std]
#![allow(static_mut_refs)]
use kit::bytes::Reader;
use kit::hash::Hasher;
use kit::kernel::*;
use kit::nodes::{self, price, At, Got};

const GONE: u8 = 1;
const BANNED: u8 = 2;
/// Signed in as somebody, not just a key.
const ACCOUNT: u8 = 4;
/// The bit of `govern`, the seventh of the words.
const GOVERN: u64 = 1 << 6;

const ANYONE: u32 = 1;
const SIGNED_IN: u32 = 2;
const VISITORS: u32 = 3;

const MOST: usize = 64;

/// The sets somebody is in now, each with its row.
struct Sets {
    n: usize,
    id: [u32; MOST],
    row: [&'static [u8]; MOST],
}
impl Sets {
    fn put(&mut self, set: u32) {
        if self.id[..self.n].contains(&set) {
            return;
        }
        if self.n == MOST {
            core::arch::wasm32::unreachable()
        }
        self.id[self.n] = set;
        self.n += 1;
    }
    /// Those named in a row, and the rest of it: what it may.
    fn join(&mut self, r: &mut Reader, at: i64) {
        for _ in 0..r.u8() {
            let (set, until) = (r.u32(), r.i64());
            if at <= until {
                self.put(set)
            }
        }
    }
    /// All that these sets are in, however deep. What is lacking is noted level by level.
    fn all(&mut self, top: At, at: i64) -> Got<()> {
        let mut from = 0;
        while from < self.n {
            let to = self.n;
            let mut lacks = false;
            for i in from..to {
                let mut key = [SET, 0, 0, 0, 0];
                key[1..].copy_from_slice(&self.id[i].to_le_bytes());
                match nodes::row(top, WHO, &key) {
                    Ok(Some(row)) => {
                        let mut r = Reader::new(&row[1..]);
                        self.join(&mut r, at);
                        self.row[i] = r.rest;
                    }
                    Ok(None) => self.row[i] = &[0],
                    Err(_) => lacks = true,
                }
            }
            if lacks {
                return Err(nodes::stopped());
            }
            from = to;
        }
        Ok(())
    }
}

/// A place, and those above it from `/` down.
struct Way<'a> {
    n: usize,
    at: [(&'a [u8], bool); 34],
}
impl<'a> Way<'a> {
    fn to(topic: &'a [u8]) -> Self {
        let mut w = Way { n: 1, at: [(b"/", false); 34] };
        for (i, c) in topic.iter().enumerate() {
            if *c == b'/' {
                w.at[w.n] = (&topic[..i], false);
                w.at[w.n + 1] = (&topic[..i], true);
                w.n += 2;
            }
        }
        w.at[w.n] = (topic, false);
        w.n += 1;
        w
    }
    fn page() -> Self {
        Way { n: 1, at: [(b"/", false); 34] }
    }
    fn is(&self, i: usize, place: &[u8]) -> bool {
        let (name, kind) = self.at[i];
        if kind { place.len() == name.len() + 2 && place.ends_with(b"/*") && place.starts_with(name) } else { place == name }
    }
    /// The lowest of them where one of these rows gives `what`.
    fn lowest(&self, may: &[u8], what: u64, at: i64, mut best: Option<usize>) -> Option<usize> {
        let mut r = Reader::new(may);
        for _ in 0..r.u8() {
            let (words, until, place) = (r.u64(), r.i64(), r.name());
            if words & what != 0 && at <= until {
                let from = best.map_or(0, |b| b + 1);
                if let Some(i) = (from..self.n).find(|i| self.is(*i, place)) {
                    best = Some(i)
                }
            }
        }
        best
    }
}

struct Person {
    id: &'static [u8],
    sets: Sets,
    /// What is given to the key and to the person themselves.
    own: [&'static [u8]; 2],
}
/// Whether one of these rows is about the page, in force or over.
fn on_page(may: &[u8]) -> bool {
    let mut r = Reader::new(may);
    (0..r.u8()).any(|_| {
        r.take(16);
        r.name() == b"/"
    })
}
fn person(top: At, key: &[u8], at: i64) -> Step<Person> {
    let mut p = Person { id: &[0; 32], sets: Sets { n: 0, id: [0; MOST], row: [&[0]; MOST] }, own: [&[0]; 2] };
    let mut name = [KEY; 33];
    name[1..].copy_from_slice(key);
    if let Some(row) = nodes::row(top, WHO, &name)? {
        let mut r = Reader::new(row);
        if r.u8() & (GONE | BANNED) != 0 {
            return Err(End::No(Why::Removed));
        }
        p.id = r.take(32);
        p.sets.join(&mut r, at);
        p.own[0] = r.rest;
        name[0] = PERSON;
        name[1..].copy_from_slice(p.id);
        if let Some(row) = nodes::row(top, WHO, &name)? {
            let mut r = Reader::new(row);
            let flags = r.u8();
            if flags & (GONE | BANNED) != 0 {
                return Err(End::No(Why::Removed));
            }
            if flags & ACCOUNT != 0 {
                p.sets.put(SIGNED_IN)
            }
            p.sets.join(&mut r, at);
            p.own[1] = r.rest;
            if flags & ACCOUNT != 0 && !on_page(r.rest) {
                p.sets.put(VISITORS)
            }
        }
    }
    p.sets.put(ANYONE);
    p.sets.all(top, at)?;
    Ok(p)
}

/// The bit of the fact that `key` signed this entry.
fn signed(g: &Given, hash: &[u8; 32], key: &[u8]) -> Option<u32> {
    g.facts.chunks_exact(64).position(|f| f[..32] == *key && f[32..] == *hash).map(|i| 1 << i)
}

/// Let in or not. Yes: what is handed on lies in `DOWN`; how many bytes, whose name, and the facts used.
fn admit(g: &Given) -> Step<(usize, Below, u32)> {
    let e = &g.entry;
    let mut hash = [0; 32];
    nodes::charge(price::BLOCK * (e.bytes.len() as u64 / 64 + 1));
    for (i, w) in Hasher::plain().put(e.bytes).done().iter().enumerate() {
        hash[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes())
    }
    let Some(mut facts) = signed(g, &hash, e.author) else { return Err(End::No(Why::NotSigned)) };
    let (rights, topics) = nodes::record(&g.root)?;
    let (rights, topics) = (nodes::top(rights), nodes::top(topics));
    let (rights, topics) = (rights?, topics?);

    // Three strands that need nothing of each other: what each lacks is noted before the call ends
    let way = Way::to(e.topic);
    let mut asked: [&[u8]; 34] = [&[0]; 34];
    let mut lacks = false;
    for i in 0..way.n {
        let (name, kind) = way.at[i];
        let mut place = [0; 130];
        place[..name.len()].copy_from_slice(name);
        place[name.len()..name.len() + 2].copy_from_slice(b"/*");
        match nodes::row(rights, CONDITION, &place[..name.len() + 2 * kind as usize]) {
            Ok(row) => asked[i] = row.unwrap_or(&[0]),
            Err(_) => lacks = true,
        }
    }
    let topic = below(topics, g.own, e.topic);
    let who = person(rights, e.author, e.at)?;
    let topic = topic?;
    if lacks {
        return Err(nodes::stopped().into());
    }

    let what = 1u64 << e.what;
    // The lowest place on the way at which anything gives this person `what`
    let lowest = |way: &Way, what| who.own.iter().chain(&who.sets.row[..who.sets.n]).fold(None, |best, may| way.lowest(may, what, e.at, best));
    let Some(given) = lowest(&way, what) else { return Err(End::No(Why::NoPower)) };

    for (i, row) in asked[..way.n].iter().enumerate() {
        let mut r = Reader::new(row);
        for _ in 0..r.u8() {
            let (words, ways) = (r.u64(), r.u8());
            let mut met = words & what == 0;
            for _ in 0..ways {
                let (need, of) = (r.u8() as usize, r.u32());
                met = met
                    || match (of, need) {
                        (0, 0) => given >= i,
                        (0, _) => lowest(&Way::page(), GOVERN).is_some(),
                        _ => enough(g, rights, &hash, &who, need, of, &mut facts)?,
                    };
            }
            if !met {
                return Err(End::No(Why::Condition));
            }
        }
    }
    let Some(topic) = topic else { return Err(End::No(Why::NoTopic)) };
    // Nobody below is called for something that isn't settled here (`end`)
    if nodes::lacking() || nodes::over() {
        return Err(nodes::stopped().into());
    }
    Ok((hand_on(g, who.id, &topic), topic, facts))
}

/// Whether so many people of a set agree: the author and whoever signed along. Two keys of one person are one.
#[inline(never)]
fn enough(g: &Given, rights: At, hash: &[u8; 32], who: &Person, need: usize, of: u32, facts: &mut u32) -> Step<bool> {
    let mut counted: [&[u8]; 16] = [&[]; 16];
    let mut n = 0;
    if who.sets.id[..who.sets.n].contains(&of) {
        (counted[0], n) = (who.id, 1)
    }
    let mut lacks = false;
    for key in g.entry.along.chunks_exact(32) {
        if n >= need || n == counted.len() {
            break;
        }
        let Some(fact) = signed(g, hash, key) else { return Err(End::No(Why::NotSigned)) };
        match person(rights, key, g.entry.at) {
            Ok(p) => {
                if p.sets.id[..p.sets.n].contains(&of) && !counted[..n].contains(&p.id) {
                    (counted[n], n) = (p.id, n + 1);
                    *facts |= fact;
                }
            }
            Err(End::Lack) => lacks = true,
            Err(_) => {}
        }
    }
    if lacks { Err(End::Lack) } else { Ok(n >= need) }
}

/// All of it: let in, ask the topic below, look at the result.
#[no_mangle]
pub extern "C" fn step(len: u32) -> u32 {
    let g = start(len);
    end(admit(&g).and_then(|(n, topic, facts)| settle(&g, &topic, facts, ask(n))))
}

/// The same in two calls, where the host calls the topic below in between. The first gives how many bytes for it lie at `down()`.
#[no_mangle]
pub extern "C" fn admit_only(len: u32) -> u32 {
    let g = start(len);
    match admit(&g) {
        Ok((n, topic, facts)) => {
            unsafe { NOTE = (topic, facts) };
            (n as u32) << 2 | YES
        }
        Err(e) => end(Err(e)),
    }
}
static mut NOTE: (Below, u32) = (Below { name: 0, row: &[], steps: 0 }, 0);
#[no_mangle]
pub extern "C" fn settle_only(len: u32, back: u32) -> u32 {
    let (topic, facts) = unsafe { NOTE };
    end(settle(&given(len), &topic, facts, back as usize))
}
#[no_mangle]
pub extern "C" fn down() -> *const u8 {
    unsafe { kit::DOWN.as_ptr() }
}
#[no_mangle]
pub extern "C" fn back() -> *mut u8 {
    unsafe { kit::BACK.as_mut_ptr() }
}
