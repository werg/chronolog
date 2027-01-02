//! A `tasks` domain in memory: its rows, and entries that go into it as the runner would bring them.
#![allow(dead_code)]
use chronolog_tasks_program::cbor::{decode, encode, map, Val};
use chronolog_tasks_program::entry::{act_hash, task_id, Entry, Opening};
use chronolog_tasks_program::message;
use chronolog_tasks_program::state::{at, within, State, Step};
use chronolog_tasks_program::task::Task;
use chronolog_tree::{layout, Store};
use std::collections::BTreeMap;

pub type Id = [u8; 32];
pub const LOG: Id = [9; 32];
pub const MINUTE: u64 = 60_000;
pub const HOUR: u64 = 60 * MINUTE;
/// The beginning of a period, and of everything here. A beat is an hour long.
pub const START: u64 = 500_000 * HOUR;
pub const FIRST: u64 = START / HOUR;
pub const ANSWER: u64 = 24 * HOUR;
pub const OWNER: Id = [1; 32];
pub const ANN: Id = [2; 32];
pub const BOB: Id = [3; 32];
pub const FILE: Id = [0xfe; 32];
pub const NONE: Id = [0; 32];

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
        *hash == FILE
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

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub const ACTS: &str = r#"{"lateMs":7200000,"most":64,"waitMs":0}"#;
/// A task of these seats, each hour from ten minutes after `START`, with a grace of ten minutes.
pub fn hourly(seats: &[Id], act: &str) -> String {
    json(seats, act, START + 1_000 * HOUR, &format!(r#"{{"every":{HOUR},"first":{}}}"#, START + 10 * MINUTE))
}
pub fn json(seats: &[Id], act: &str, until: u64, when: &str) -> String {
    let standby: Vec<String> = seats[1..].iter().map(|s| format!("\"{}\"", hex(s))).collect();
    format!(
        r#"{{"act":{act},"base":"{}","carry":false,"fetch":[],"graceMs":600000,"maxFuel":1000,"reads":[],"runs":{{"executor":"{}","mode":"trusted","standby":[{}]}},"sealed":true,"untilMs":{until},"when":{when},"work":"cas:sha256-{}"}}"#,
        hex(&[6; 32]), hex(&seats[0]), standby.join(","), hex(&[5; 32]),
    )
}

pub struct World {
    pub mem: Mem,
    pub owners: Vec<Id>,
}
impl World {
    pub fn new() -> Self {
        World { mem: Mem::default(), owners: Vec::new() }
    }
    fn ask(&mut self, kind: &str, more: Vec<(&str, Val)>) -> Val {
        let config = encode(&Val::Array(vec![HOUR.into(), ANSWER.into(), Val::Array(self.owners.iter().map(Val::from).collect())]));
        let place = map(vec![("log", (&LOG).into()), ("domain", "/".into()), ("creator", (&OWNER).into()), ("module", (&[8u8; 32]).into())]);
        let mut fields = vec![("kind", kind.into()), ("config", Val::Bytes(config)), ("place", place)];
        fields.extend(more);
        decode(&message::answer(&encode(&map(fields)), &mut self.mem)).expect("an answer")
    }
    pub fn says_with(&mut self, who: &Id, at_ms: u64, entry: &Entry, shown: Vec<Val>) -> String {
        let payload = entry.encode();
        assert_eq!(Entry::decode(&payload).as_ref(), Some(entry));
        let before = self.mem.0.clone();
        let fact = map(vec![("id", (&[4u8; 32]).into()), ("author", who.into()), ("atMs", at_ms.into()), ("payload", Val::Bytes(payload)), ("seal", Val::Bytes(vec![])), ("shown", Val::Array(shown))]);
        let Val::Map(said) = self.ask("run", vec![("fact", fact)]) else { panic!("a map") };
        let code = said.into_iter().find(|(name, _)| name == "code").and_then(|(_, code)| code.text()).expect("a code");
        if code != "accepted" {
            assert!(self.mem.0 == before, "{code} and something changed");
        }
        code
    }
    pub fn says(&mut self, who: &Id, at_ms: u64, entry: &Entry) -> String {
        self.says_with(who, at_ms, entry, Vec::new())
    }
    pub fn begin(&mut self, json: &str) -> Id {
        assert_eq!(self.says(&OWNER, START, &Entry::Begin { json: json.into() }), "accepted");
        task_id(json.as_bytes())
    }
    pub fn read(&mut self, table: &str, keys: &[&[u8]]) -> Option<Val> {
        let mut list: Vec<Val> = vec![table.into()];
        list.extend(keys.iter().map(|key| Val::from(*key)));
        let Val::Map(said) = self.ask("query", vec![("interface", "tasks/read/1".into()), ("ask", Val::Bytes(encode(&Val::Array(list))))]) else { panic!("a map") };
        let bytes = said.into_iter().find(|(name, _)| name == "bytes").and_then(|(_, b)| b.bytes()).expect("bytes");
        if bytes.is_empty() { None } else { decode(&bytes) }
    }
    pub fn task(&mut self, id: &Id) -> Task {
        Task::from_val(self.read("task", &[id]).expect("a task")).expect("as it is written")
    }
    pub fn holds(&self, table: &'static str, id: &Id, key: &[u8]) -> bool {
        self.mem.0.contains_key(&within(table, id, key))
    }
    pub fn count(&self, table: &'static str, key: &[u8]) -> u64 {
        self.mem.0.get(&at(table, key)).map_or(0, |n| decode(n).unwrap().uint().unwrap())
    }
    /// The seat's beat of a period, with these leaves.
    pub fn beat(&mut self, who: &Id, period: u64, leaves: &Leaves) -> String {
        self.says(who, (period + 1) * HOUR + MINUTE, &Entry::Beat { period, count: leaves.0.len() as u64, root: leaves.root(), file: FILE })
    }
}

pub fn opening(n: u8) -> Opening {
    Opening { salt: [n; 32], fresh: [n ^ 0x10; 32], result: [n ^ 0x20; 32], units: 7, output: [n ^ 0x40; 32] }
}
pub fn what_hash(task: &Id, n: u64, what: &str) -> Id {
    act_hash(task, n, what)
}

pub struct Leaves(pub Vec<Id>);
impl Leaves {
    /// Those, and some of other tasks.
    pub fn with(mut leaves: Vec<Id>) -> Self {
        leaves.extend([[0x11; 32], [0x77; 32], [0xee; 32]]);
        leaves.sort();
        Leaves(leaves)
    }
    fn built(&self) -> (Store, chronolog_tree::Id) {
        let mut store = Store::new();
        let list = encode(&Val::Array(self.0.iter().map(Val::from).collect()));
        let tree = store.build(&list, None).unwrap();
        (store, tree)
    }
    pub fn root(&self) -> Id {
        let (store, tree) = self.built();
        store.digest(tree)
    }
    /// Where the leaf stands, and the proof of it.
    pub fn show(&self, leaf: &Id) -> (u64, Vec<u8>) {
        let index = self.0.iter().position(|l| l == leaf).expect("it is there");
        let (mut store, tree) = self.built();
        (index as u64, store.prove(tree, &[layout::number(index as i64)], false).unwrap())
    }
}
pub fn answer(task: &Id, n: u64, opening: &Opening, act: &Id, leaves: &Leaves) -> Entry {
    let (index, proof) = leaves.show(&opening.leaf(task, n, act));
    Entry::Answer { task: *task, n, opening: opening.clone(), act: *act, index, proof }
}
pub fn act(task: &Id, n: u64, what: &str, o: &Opening) -> Entry {
    Entry::Act { task: *task, n, what: what.into(), opening: o.clone() }
}
/// One signed state of another domain that has `value` at the path `["price"]`.
pub fn shown(log: &Id, at: u64, value: Option<u64>) -> Val {
    let found = if value.is_some() { "value".into() } else { Val::Bool(false) };
    let row = map(vec![("path", Val::Array(vec!["price".into()])), ("found", found), ("value", value.into()), ("taken", Val::Null)]);
    map(vec![("of", Val::Array(vec![log.into(), "/prices".into()])), ("root", (&[7u8; 32]).into()), ("by", map(vec![("throughMs", at.into())])), ("rows", Val::Array(vec![row]))])
}
