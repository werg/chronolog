//! What every program with topics below it does alike: read what came, find the topic, hand it on, look at what comes back.
//!
//! A step's input: the state's root (32), how many bytes of the topic's name are this program's own (1), whom the program above says it is (32),
//! how much fuel is left (8),
//! the entry with its length (2) before it, the facts: a number (1) of `key K signed H` (64 each). Its answer: `Answer`.
use crate::bytes::{Reader, Writer};
use crate::hash::Words;
use crate::nodes::{self, price, Change, Got, Lack, Stop};
use crate::{host, mode, BACK, DOWN, INPUT, OUTPUT, ROOTS};

/// Rows of a kernel's state, by table.
pub const WHO: u8 = 1;
pub const CONDITION: u8 = 2;
pub const TOPIC: u8 = 3;
/// Keys in `WHO`: a set by its number, a person or a key by 32 bytes.
pub const SET: u8 = 1;
pub const PERSON: u8 = 2;
pub const KEY: u8 = 3;

pub const NO: u32 = 0;
pub const YES: u32 = 1;
pub const LACKS: u32 = 2;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Why {
    NotSigned = 1,
    Removed,
    NoPower,
    Condition,
    NoTopic,
    Below,
    Fuel,
    Message,
}
pub enum End {
    No(Why),
    Lack,
}
impl From<Stop> for End {
    fn from(s: Stop) -> Self {
        match s {
            Stop::Lack => End::Lack,
            Stop::Fuel => End::No(Why::Fuel),
        }
    }
}
pub type Step<T> = Result<T, End>;

/// What somebody signed.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub bytes: &'a [u8],
    pub author: &'a [u8],
    pub at: i64,
    pub fuel: u64,
    pub what: u8,
    pub topic: &'a [u8],
    /// Keys of those who signed along.
    pub along: &'a [u8],
    pub input: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct Given<'a> {
    pub root: Words,
    pub own: usize,
    pub person: &'a [u8],
    pub left: u64,
    pub entry: Entry<'a>,
    pub facts: &'a [u8],
    /// Entry and facts as they stand, to be handed on.
    pub rest: &'a [u8],
}
pub fn given(len: u32) -> Given<'static> {
    let mut r = Reader::new(unsafe { &INPUT[..len as usize] });
    let (root, own, person, left, rest) = (r.digest(), r.u8() as usize, r.take(32), r.u64(), r.rest);
    let n = r.u16() as usize;
    let bytes = r.take(n);
    let n = r.u8() as usize;
    let facts = r.take(64 * n);
    let mut e = Reader::new(bytes);
    if e.u8() != 1 {
        core::arch::wasm32::unreachable()
    }
    e.take(32);
    let (author, at, fuel, what, topic) = (e.take(32), e.i64(), e.u64(), e.u8(), e.name());
    let n = e.u8() as usize;
    let along = e.take(32 * n);
    let n = e.u16() as usize;
    let input = e.take(n);
    Given { root, own, person, left, entry: Entry { bytes, author, at, fuel, what, topic, along, input }, facts, rest }
}

/// The beginning of every step.
pub fn start(len: u32) -> Given<'static> {
    let g = given(len);
    nodes::begin(g.left.min(g.entry.fuel));
    nodes::charge(price::CALL + price::BYTE * len as u64);
    g
}

/// What a program says at the end: yes or no and why, the facts it used, fuel, the new root of its state, messages, and a result.
pub struct Answer<'a> {
    pub yes: bool,
    pub why: u8,
    pub facts: u32,
    /// Filled in at the end.
    pub fuel: u64,
    pub root: Words,
    /// Each: the topic it goes to, and what.
    pub messages: u8,
    pub sent: &'a [u8],
    pub result: &'a [u8],
}
impl<'a> Answer<'a> {
    pub fn read(bytes: &'a [u8]) -> Self {
        let mut r = Reader::new(bytes);
        let (yes, why, facts, fuel, root, messages) = (r.u8() == 1, r.u8(), r.u32(), r.u64(), r.digest(), r.u8());
        let n = r.u16() as usize;
        let sent = r.take(n);
        let n = r.u16() as usize;
        Answer { yes, why, facts, fuel, root, messages, sent, result: r.take(n) }
    }
    /// Into the output; how many bytes.
    pub fn write(&self) -> usize {
        let mut w = Writer::new(unsafe { &mut OUTPUT });
        w.put(&[self.yes as u8, self.why]).put(&self.facts.to_le_bytes()).put(&self.fuel.to_le_bytes()).digest(&self.root).put(&[self.messages]);
        w.put(&(self.sent.len() as u16).to_le_bytes()).put(self.sent).put(&(self.result.len() as u16).to_le_bytes()).put(self.result);
        w.at
    }
}

/// `len << 2 | status`, with the answer or what is lacking in the output.
///
/// Whatever was concluded while something was lacking doesn't count, a no as little as a yes: the call comes again with all of it. Else a device that
/// lacks nodes would name another reason, other facts or less fuel than one that has them.
pub fn end(done: Step<Answer>) -> u32 {
    let done = if nodes::lacking() { Err(End::Lack) } else if nodes::over() { Err(End::No(Why::Fuel)) } else { done };
    match done {
        Ok(a) => (Answer { fuel: nodes::used(), ..a }.write() as u32) << 2 | YES,
        Err(End::No(why)) => {
            let len = Answer { yes: false, why: why as u8, facts: 0, fuel: nodes::used(), root: [0; 8], messages: 0, sent: &[], result: &[] }.write();
            (len as u32) << 2 | NO
        }
        Err(End::Lack) => {
            let n = unsafe { nodes::LACKING } as usize * core::mem::size_of::<Lack>();
            unsafe { core::ptr::copy_nonoverlapping(nodes::LACKS.as_ptr() as *const u8, OUTPUT.as_mut_ptr(), n) };
            (n as u32) << 2 | LACKS
        }
    }
}

/// The program right below: how long its name is, the row with its hash and its state's root, and how many nodes lie on the way to that.
#[derive(Clone, Copy)]
pub struct Below {
    pub name: usize,
    pub row: &'static [u8],
    pub steps: u32,
}
/// The topic nearest to this one comes first.
pub fn below(top: nodes::At, own: usize, topic: &[u8]) -> Got<Option<Below>> {
    let from = if own == 0 { 0 } else { own + 1 };
    for to in from..topic.len() + 1 {
        if to == topic.len() || topic[to] == b'/' {
            if let (Some(row), steps) = nodes::row_and_steps(top, TOPIC, &topic[..to])? {
                return Ok(Some(Below { name: to, row, steps }));
            }
        }
    }
    Ok(None)
}

/// What the program below gets. How many bytes.
pub fn hand_on(g: &Given, person: &[u8], to: &Below) -> usize {
    let mut w = Writer::new(unsafe { &mut DOWN });
    w.put(&to.row[32..64]).put(&[to.name as u8]).put(person).put(&nodes::left().to_le_bytes()).put(g.rest);
    w.at
}
pub fn ask(len: usize) -> usize {
    unsafe { host::call(DOWN.as_ptr(), len as u32, BACK.as_mut_ptr()) as usize }
}

/// Look at what came back, and take it over. `from`: the topic below it came from; `facts`: those used here.
pub fn settle<'a>(g: &Given, from: &Below, facts: u32, back: usize) -> Step<Answer<'a>> {
    let mut a = Answer::read(unsafe { &BACK[..back] });
    // Used is used, whatever came of it
    nodes::charge(a.fuel);
    if !a.yes {
        return Err(End::No(if a.why == Why::Fuel as u8 { Why::Fuel } else { Why::Below }));
    }
    // What was sent has to go to a topic that the entry named, or below it
    let mut r = Reader::new(a.sent);
    for _ in 0..a.messages {
        let to = r.name();
        r.u8();
        if !(to.starts_with(g.entry.topic) && matches!(to.get(g.entry.topic.len()), None | Some(b'/'))) {
            return Err(End::No(Why::Message));
        }
    }
    a.facts |= facts;
    nodes::wrote(from.steps, 64);
    a.root = if mode(ROOTS) {
        let (rights, topics) = nodes::record(&g.root)?;
        let top = nodes::top(topics)?;
        let mut new = [0; 64];
        new[..32].copy_from_slice(&from.row[..32]);
        Writer::new(&mut new[32..]).digest(&a.root);
        let place = nodes::place_of(TOPIC, &g.entry.topic[..from.name]);
        let Some(top) = nodes::replace(top, &mut [Change { place, value: Some(&new) }])? else { return Err(End::No(Why::NoTopic)) };
        *nodes::digest(nodes::pair(nodes::RECORD, rights, nodes::digest(top)))
    } else {
        g.root
    };
    Ok(a)
}
