//! A `match` topic in memory: its rows, and entries that go into it as the runner would bring them.
#![allow(dead_code)]
use chronolog_he::codec::Record;
use chronolog_he::matching::MatchShape;
use chronolog_match_program::cbor::{decode, encode, map, Val};
use chronolog_match_program::entry::Entry;
use chronolog_match_program::message;
use chronolog_match_program::state::{State, Step};
use std::collections::BTreeMap;

pub type Id = [u8; 32];
pub const MINUTE: u64 = 60_000;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
/// The beginning of a period, and of everything here. A period is an hour, and an ask lives a day.
pub const START: u64 = 500_000 * HOUR;
pub const BOB: Id = [1; 32];
pub const BOB2: Id = [2; 32];
pub const ANN: Id = [3; 32];
pub const EVE: Id = [4; 32];
pub const NONCE: Id = [7; 32];
/// A file that the entry declares: every one that begins with 0xf0. And one that none does.
pub fn file(n: u8) -> Id {
    let mut f = [0xf0; 32];
    f[1] = n;
    f
}
pub const NOT_DECLARED: Id = [0xee; 32];

#[derive(Default)]
pub struct Mem(pub BTreeMap<Vec<Step>, Vec<u8>>);
impl State for Mem {
    fn get(&self, at: &[Step]) -> Option<Vec<u8>> {
        self.0.get(at).cloned()
    }
    fn keys(&self, at: &[Step], most: u32) -> Vec<Vec<u8>> {
        let below = self.0.keys().filter(|p| p.len() > at.len() && p.starts_with(at));
        let mut keys: Vec<Vec<u8>> = below.filter_map(|p| if let Step::Bytes(b) = &p[at.len()] { Some(b.clone()) } else { None }).collect();
        keys.dedup();
        keys.truncate(most as usize);
        keys
    }
    fn declared(&self, hash: &Id) -> bool {
        hash[0] == 0xf0
    }
    fn set(&mut self, at: &[Step], value: &[u8]) {
        assert!(value.len() <= 4_100 && decode(value).is_some(), "a row of {} bytes at {at:?}", value.len());
        self.cut(at);
        self.0.insert(at.to_vec(), value.to_vec());
    }
    fn cut(&mut self, at: &[Step]) {
        self.0.retain(|p, _| !p.starts_with(at));
    }
}

/// A shape that §10.4 takes: int4 items of four entries, three of them.
pub fn shape() -> Vec<u8> {
    MatchShape { t: 1 << 16, d: 4, blocks: 3, most: 7, query_most: 7 }.encode()
}
pub fn offer(nonce: Id, cap: u64, all: u64, by: &[Id]) -> Entry {
    Entry::Offer { nonce, shape: shape(), cap, all, ek: vec![5; 1184], by: by.to_vec() }
}

pub struct World {
    pub mem: Mem,
    pub config: Vec<u8>,
}
impl World {
    pub fn fresh() -> Self {
        World { mem: Mem::default(), config: encode(&Val::Array(vec![HOUR.into(), DAY.into()])) }
    }
    pub fn message(&mut self, kind: &str, more: Vec<(&str, Val)>) -> Val {
        let place = map(vec![("log", (&[9u8; 32]).into()), ("domain", "/".into())]);
        let mut fields = vec![("kind", kind.into()), ("config", Val::Bytes(self.config.clone())), ("place", place)];
        fields.extend(more);
        decode(&message::answer(&encode(&map(fields)), &mut self.mem)).expect("an answer")
    }
    fn field(answer: &Val, name: &str) -> Val {
        let Val::Map(fields) = answer else { panic!("a map: {answer:?}") };
        fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("no {name} in {answer:?}"))
    }
    /// What the program says of a payload by `who` at `at`.
    pub fn bytes(&mut self, who: &Id, at: u64, payload: Vec<u8>) -> String {
        let fact = map(vec![("id", (&[8u8; 32]).into()), ("author", who.into()), ("atMs", at.into()), ("payload", Val::Bytes(payload)), ("seal", Val::Bytes(Vec::new()))]);
        let answer = self.message("run", vec![("fact", fact)]);
        Self::field(&answer, "code").text().unwrap()
    }
    pub fn says(&mut self, who: &Id, at: u64, entry: &Entry) -> String {
        self.bytes(who, at, entry.encode())
    }
    pub fn query(&mut self, interface: &str, ask: Val) -> Vec<u8> {
        let answer = self.message("query", vec![("interface", interface.into()), ("ask", Val::Bytes(encode(&ask)))]);
        Self::field(&answer, "bytes").bytes().unwrap()
    }
    /// A row, as whoever reads the topic gets it.
    pub fn row(&mut self, table: &str, keys: &[&Id]) -> Option<Val> {
        let mut ask = vec![Val::from(table)];
        ask.extend(keys.iter().map(|k| Val::from(*k)));
        let bytes = self.query("match/read/1", Val::Array(ask));
        if bytes.is_empty() { None } else { decode(&bytes) }
    }
    pub fn open(&mut self, answerer: &Id) -> Vec<Vec<u8>> {
        decode(&self.query("match/open/1", answerer.into())).unwrap().array().unwrap().into_iter().map(|v| v.bytes().unwrap()).collect()
    }
    pub fn refused(&mut self, ask: &Id) -> Option<String> {
        self.row("refused", &[ask]).map(|v| v.text().unwrap())
    }
    pub fn count(&mut self, ask: &Id) -> Option<u64> {
        self.row("count", &[ask]).map(|v| v.uint().unwrap())
    }
    /// `[period, used]` of an asker, or of all with `None`.
    pub fn used(&mut self, asker: Option<&Id>) -> Option<(u64, u64)> {
        let row = match asker {
            Some(asker) => self.row("used", &[&BOB, asker]),
            None => self.row("all", &[&BOB]),
        };
        row.map(|v| {
            let [period, used] = v.of().unwrap();
            (period.uint().unwrap(), used.uint().unwrap())
        })
    }
}
