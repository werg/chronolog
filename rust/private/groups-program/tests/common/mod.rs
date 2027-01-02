//! A `groups` domain in memory: its rows, and entries that go into it as the runner would bring them.
#![allow(dead_code)]
use chronolog_groups_program::cbor::{decode, encode, map, Val};
use chronolog_groups_program::message;
use chronolog_groups_program::state::{Run, State, Step};
use std::collections::BTreeMap;

pub type Id = [u8; 32];
pub const MINUTE: u64 = 60_000;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
pub const START: u64 = 500_000 * HOUR;
/// How long owners have to deal, and seats to compute.
pub const DEAL: u64 = HOUR;
pub const RUN: u64 = 2 * HOUR;
/// So long after its date an entry is taken to be final.
pub const MARGIN: u64 = 10 * MINUTE;
pub const ANN: Id = [1; 32];
pub const BOB: Id = [2; 32];
pub const SEATS: [Id; 3] = [[3; 32], [4; 32], [5; 32]];
pub const WORK: Id = [0xf0; 32];
pub const CIRCUIT: Id = [0xf1; 32];
/// Where the program runs.
pub const LOG: Id = [7; 32];
pub const DOMAIN: &str = "work";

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
    /// An entry here declares just what begins with such a byte.
    fn declared(&self, hash: &Id) -> bool {
        hash[0] >= 0xe0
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
fn quoted(ids: &[Id]) -> String {
    ids.iter().map(|id| format!("\"{}\"", hex(id))).collect::<Vec<_>>().join(",")
}
pub fn runs(owners: &[Id], redos: u32) -> String {
    format!(r#"{{"group":{{"named":[{}]}},"mode":"split","opens":[{{"name":"out","to":"reply"}}],"owners":[{}],"redos":{redos},"scheme":"rep3-v1"}}"#, quoted(&SEATS), quoted(owners))
}
/// Two inputs from each owner.
pub fn gives(owners: usize) -> String {
    format!("\"gives\":[{}]", vec!["2"; owners].join(","))
}
/// `mark` makes it another request: it stands in the key for the answer, which nobody uses twice.
pub fn request(mark: char, runs: &str) -> String {
    let owners = runs.split_once("\"owners\":[").map_or(1, |(_, rest)| rest.split(']').next().expect("a list").split(',').count());
    let reply = format!("{}=", mark.to_string().repeat(1_579));
    format!(r#"{{"circuit":"cas:sha256-{}",{},"maxFuel":1000,"reply":"{reply}","run":"{}","runs":{runs},"sealed":false,"work":"cas:sha256-{}"}}"#, hex(&CIRCUIT), gives(owners), hex(&[7; 32]), hex(&WORK))
}

pub struct World {
    pub mem: Mem,
    pub askers: Vec<Id>,
    /// How many have to be withstood, whether seats may be named, and their providers.
    pub minimum: (u64, bool, u64),
    /// The most risk of a drawn group.
    pub risk5: u128,
    /// People don't say who they are.
    pub hidden: bool,
    /// Colluders, dropouts and redos of each.
    pub offers: Vec<[u64; 3]>,
}
impl World {
    pub fn new() -> Self {
        World { mem: Mem::default(), askers: Vec::new(), minimum: (1, true, 0), risk5: u128::MAX, hidden: false, offers: Vec::new() }
    }
    /// One in which the three seats serve, the first two at the same provider.
    pub fn serving() -> Self {
        let mut w = Self::new();
        for (seat, provider) in SEATS.iter().zip([0xa1, 0xa1, 0xa2]) {
            assert_eq!(w.says(seat, START, serve(Some([provider; 32]))), "accepted");
        }
        w
    }
    /// As the domain was bound with it.
    pub fn config(&self) -> Vec<u8> {
        let (c, named, providers) = self.minimum;
        encode(&Val::Array(vec![DEAL.into(), RUN.into(), Val::Array(self.askers.iter().map(Val::from).collect()), Val::Array(vec![c.into(), Val::Bool(named), providers.into(), (&self.risk5.to_be_bytes()[..]).into()]), MARGIN.into(), Val::Bool(self.hidden), Val::Array(self.offers.iter().map(|o| Val::Array(o.iter().map(|n| (*n).into()).collect())).collect())]))
    }
    fn message(&mut self, kind: &str, more: Vec<(&str, Val)>) -> Val {
        let config = self.config();
        let place = map(vec![("log", (&LOG).into()), ("domain", DOMAIN.into()), ("creator", (&ANN).into()), ("module", (&[8; 32]).into())]);
        let mut fields = vec![("kind", kind.into()), ("config", Val::Bytes(config)), ("place", place)];
        fields.extend(more);
        decode(&message::answer(&encode(&map(fields)), &mut self.mem)).expect("an answer")
    }
    pub fn says(&mut self, who: &Id, at_ms: u64, entry: Val) -> String {
        self.says_showing(who, at_ms, entry, None)
    }
    /// With rows of other domains, as the runner tells them.
    pub fn says_showing(&mut self, who: &Id, at_ms: u64, entry: Val, shown: Option<Val>) -> String {
        let before = self.mem.0.clone();
        let mut fields = vec![("id", (&[4u8; 32]).into()), ("author", who.into()), ("atMs", at_ms.into()), ("payload", Val::Bytes(encode(&entry))), ("seal", Val::Bytes(vec![]))];
        fields.extend(shown.map(|shown| ("shown", shown)));
        let fact = map(fields);
        let Val::Map(said) = self.message("run", vec![("fact", fact)]) else { panic!("a map") };
        let code = said.into_iter().find(|(name, _)| name == "code").and_then(|(_, code)| code.text()).expect("a code");
        if code != "accepted" {
            assert!(self.mem.0 == before, "{code} and something changed");
        }
        code
    }
    /// Asked by Ann at `START`, and its id.
    pub fn asked(&mut self, json: &str) -> Id {
        assert_eq!(self.says(&ANN, START, ask(json)), "accepted");
        chronolog_groups_program::ask::read(json.as_bytes()).expect("a request").id
    }
    pub fn read(&mut self, table: &str, keys: &[&[u8]]) -> Option<Val> {
        let mut list: Vec<Val> = vec![table.into()];
        list.extend(keys.iter().map(|key| Val::from(*key)));
        self.query("groups/read/1", Val::Array(list))
    }
    pub fn query(&mut self, interface: &str, ask: Val) -> Option<Val> {
        let Val::Map(said) = self.message("query", vec![("interface", interface.into()), ("ask", Val::Bytes(encode(&ask)))]) else { panic!("a map") };
        let bytes = said.into_iter().find(|(name, _)| name == "bytes").and_then(|(_, b)| b.bytes()).expect("bytes");
        if bytes.is_empty() { None } else { decode(&bytes) }
    }
    pub fn run(&mut self, id: &Id) -> Run {
        Run::from_val(self.read("run", &[id]).expect("a request")).expect("as it is written")
    }
    /// Whom both others miss in this try.
    pub fn missed(&mut self, id: &Id, attempt: u8) -> Val {
        let [_, missed] = self.read("words", &[id, &[attempt]]).expect("words").of().expect("two");
        missed
    }
}

pub fn serve(provider: Option<Id>) -> Val {
    serve_with(9, provider)
}
/// A key of which every byte is `key`.
pub fn serve_with(key: u8, provider: Option<Id>) -> Val {
    Val::Array(vec!["serve".into(), (&[key; 1_184][..]).into(), provider.as_ref().into()])
}
pub fn leave() -> Val {
    Val::Array(vec!["leave".into()])
}
pub fn ask(json: &str) -> Val {
    Val::Array(vec!["ask".into(), json.as_bytes().into()])
}
/// A dealing whose three keys are called after `keys`.
pub fn names(keys: u8) -> [Id; 3] {
    [[keys; 32], [keys + 1; 32], [keys + 2; 32]]
}
pub fn deal_of(id: &Id, attempt: u64, names: &[Id; 3], file: u8) -> Val {
    Val::Array(vec!["deal".into(), id.into(), attempt.into(), Val::Array(names.iter().map(Val::from).collect()), (&[file; 32]).into()])
}
pub fn deal(id: &Id, attempt: u64, keys: u8) -> Val {
    deal_of(id, attempt, &names(keys), 0xe0)
}
/// What the seats give out if all goes well (0), or otherwise.
pub fn outputs(which: u8) -> [Id; 3] {
    [0xe1, 0xe2, 0xe3].map(|first| std::array::from_fn(|i| if i == 1 { which } else { first }))
}
pub fn done(id: &Id, attempt: u64, which: u8) -> Val {
    Val::Array(vec!["done".into(), id.into(), attempt.into(), Val::Array(outputs(which).iter().map(Val::from).collect())])
}
pub fn fail(id: &Id, attempt: u64, why: &str) -> Val {
    Val::Array(vec!["fail".into(), id.into(), attempt.into(), why.into()])
}
pub fn gone(id: &Id, attempt: u64, seat: u64) -> Val {
    Val::Array(vec!["gone".into(), id.into(), attempt.into(), seat.into()])
}
pub fn again(id: &Id, attempt: u64) -> Val {
    Val::Array(vec!["again".into(), id.into(), attempt.into()])
}
pub fn give(id: &Id) -> Val {
    Val::Array(vec!["give".into(), id.into()])
}
pub fn clear(id: &Id) -> Val {
    Val::Array(vec!["clear".into(), id.into()])
}
