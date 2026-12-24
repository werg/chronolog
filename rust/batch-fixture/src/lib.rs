//! A batch program for the tests of its host (packages/materializer/src/batch-program.ts).
//!
//! The state of a topic is rows of bytes in a tree of its own. Which topic a row stands in follows from the config: with `split` n there are the
//! topics `t0` to `t<n-1>`, and the hash of a row's key says which; without it there is one. So the same facts can be run over one topic or many.
//!
//! A payload is CBOR: `["pay", from, to, amount]` works like a payment (it reads and writes two balances, and adds a receipt and a request where the
//! payer is; one that is refused for want of money still costs a unit), `["give", from, to, amount]` is the same without reading what the other has,
//! so that it only adds to that topic. The other words are in `judge`.
//! `["set", key, value]` writes a row; a value of `0xc0` and 32 bytes names a content by its hash.
//! `["put", name, value]` adds to the table `notes`, and `["empty"]` empties it: the rows of earlier rounds stay in the tree, out of sight.
//! `["ask", hash, message, instructions, program]` answers what that program says to the message; with an empty `program` it asks without giving it.
//! `["bad", when, what, n]` misbehaves on purpose: `when` is `bound`, `read`, `more`, `judge` or `done`, `what` is in `misbehave`.
#![allow(static_mut_refs)]
mod cbor;
mod tree;

use cbor::{map, message, V};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tree::{Digest, Keys, Link, Need, New, Node, Tree};

/// Rows that one step of a conversion takes.
const STEP: usize = 64;
/// Rows of a part of `changes`.
const PART: usize = 64;
/// The row with the round of the table `notes`, and what the keys of its rows begin with, before the round.
const ROUND: &[u8] = b"round";
const NOTE: &[u8] = b"note/";
/// Nodes an instance keeps between calls.
const CACHE: usize = 20_000;

#[derive(Default)]
struct Program {
    input: Vec<u8>,
    output: Vec<u8>,
    /// By the name of the topic: what is known of one is never used for another.
    trees: HashMap<String, Tree>,
    open: Option<Open>,
    asked: Vec<(usize, Need)>,
    /// Signatures and verdicts that the host brought, by what was asked.
    known: BTreeMap<Vec<u8>, V>,
    asked_known: Vec<(bool, Vec<u8>)>,
    /// The programs that the host was given in this call.
    given: BTreeSet<Vec<u8>>,
    held: Vec<Vec<u8>>,
}
static mut PROGRAM: Option<Program> = None;

#[no_mangle]
pub extern "C" fn alloc(length: u32) -> *mut u8 {
    let p = unsafe { PROGRAM.get_or_insert_with(Program::default) };
    p.input = vec![0; length as usize];
    p.input.as_mut_ptr()
}
#[no_mangle]
pub extern "C" fn call(_: u32, _: u32) -> u64 {
    let p = unsafe { PROGRAM.as_mut().unwrap() };
    let input = std::mem::take(&mut p.input);
    let answer = p.answer(&input).unwrap_or_else(|stop| match stop {
        Stop::Fault(code) => message("fault", [("code", V::T(code.into()))]),
        Stop::Topic(name) => message("fault", [("code", V::T("topics".into())), ("name", V::T(name))]),
        Stop::Key(digest) => message("fault", [("code", V::T("key".into())), ("digest", V::B(digest.into()))]),
        Stop::Say(answer) => answer,
    });
    p.output.clear();
    match answer {
        // Not a message at all, as it stands
        V::B(raw) => p.output = raw,
        V::U(length) => return length,
        answer => answer.write(&mut p.output),
    }
    (p.output.as_ptr() as u64) << 32 | p.output.len() as u64
}

/// Why a call has another answer than it looked for.
enum Stop {
    Fault(&'static str),
    Key(Digest),
    /// A topic that is needed and was not given.
    Topic(String),
    Say(V),
}
type Res<T> = Result<T, Stop>;
const MESSAGE: Stop = Stop::Fault("message");

#[derive(Clone)]
struct Fact {
    at_ms: u64,
    id: Vec<u8>,
    request: Vec<u8>,
    payload: Vec<u8>,
    seal: Vec<u8>,
}
struct Topic {
    name: String,
    root: Option<Digest>,
    unseen: bool,
}
type Rows = BTreeMap<(usize, Vec<u8>), Option<Vec<u8>>>;
type Changes = BTreeMap<Vec<u8>, Option<Vec<u8>>>;
/// Not yet: a node of a topic is not here.
type Lack<T> = Result<T, (usize, Need)>;
/// What a fact did, by topic and row.
#[derive(Clone, Default)]
struct Done {
    rows: Rows,
    adds: Vec<(usize, Vec<u8>, u64)>,
}
struct Open {
    kind: &'static str,
    args: V,
    split: u64,
    topics: Vec<Topic>,
    /// Their places in that list.
    numbers: BTreeMap<String, usize>,
    facts: Vec<Fact>,
    judged: Vec<Done>,
    /// The rows that the judged facts wrote, as they are now, and what was added to others since the call began.
    now: Rows,
    owed: BTreeMap<(usize, Vec<u8>), u64>,
    /// Rows that a row led to.
    wanted: BTreeSet<(usize, Vec<u8>)>,
    /// For `changes`: what is still to be told.
    rows: Option<Vec<V>>,
    /// For `changes`: whether the first part has to say that `notes` was emptied.
    emptied: bool,
    ready: bool,
    more: u32,
}
#[derive(Clone, Copy, PartialEq)]
enum How {
    Read,
    /// Read, and never anything else once it is there.
    Fixed,
    Write,
    /// Written, and nothing that is added before it can make it fail.
    Spend,
    Add,
}

fn fact(v: &V) -> Option<Fact> {
    Some(Fact {
        at_ms: v.get("atMs")?.u()?,
        id: v.get("id")?.digest()?.into(),
        request: v.get("request")?.digest()?.into(),
        payload: v.get("payload")?.b()?.into(),
        seal: v.get("seal")?.b()?.into(),
    })
}
fn op(payload: &[u8]) -> Option<(String, Vec<V>)> {
    let v = V::read(payload)?;
    let l = v.l()?;
    Some((l.first()?.t()?.into(), l[1..].to_vec()))
}
/// The modules that this one follows. A test writes the hash of a real one over it, and so makes the next version of that.
static FOLLOWS: [[u8; 32]; 2] = [[0x11; 32], [0x22; 32]];
const SAME: fn() -> [u8; 32] = || follows(0);
const CONVERTS: fn() -> [u8; 32] = || follows(1);
/// Read as it stands in the module: the compiler may not put the value in its place.
fn follows(at: usize) -> [u8; 32] {
    core::hint::black_box(&FOLLOWS)[at]
}

/// A verdict is for one fact: another with the same payload may not have declared the module.
fn asked(number: usize, fact: &Fact) -> Vec<u8> {
    [&(number as u64).to_le_bytes()[..], &fact.payload].concat()
}
fn bytes(args: &[V], at: usize) -> Vec<u8> {
    args.get(at).and_then(|v| v.b()).unwrap_or(&[]).into()
}
fn number(args: &[V], at: usize) -> u64 {
    args.get(at).and_then(|v| v.u()).unwrap_or(0)
}
fn prefixed(prefix: u8, id: &[u8]) -> Vec<u8> {
    [&[prefix], id].concat()
}
/// The most rows of one `many`, the memory of any fact, and that of a row. This is enough for the small rows of the tests. A program for others has to reckon with
/// its largest row and with the longest way down to one.
const MANY: u64 = 1 << 20;
const ROOM: u64 = 2 << 20;
const ROW_ROOM: u64 = 16 << 10;
/// The topic of a row.
fn topic(key: &[u8], split: u64) -> String {
    let hash = blake3::hash(key);
    // With the highest bit they are called as a log's template `row/*` makes them
    let (kind, split) = if split >> 63 == 1 { ("row/", split & !(1 << 63)) } else { ("t", split) };
    format!("{kind}{}", u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap()) % split)
}
fn split(config: &V) -> u64 {
    config.get("split").and_then(|s| s.u()).unwrap_or(1).max(1)
}
/// The rows a fact names, with their topics. Which rows those of a receipt are depends on more than the payload, which topic does not.
fn names(fact: &Fact, split: u64) -> Vec<(String, Vec<u8>, How)> {
    let Some((word, args)) = op(&fact.payload) else { return Vec::new() };
    let row = |key: Vec<u8>, how: How| (topic(&key, split), key, how);
    let one = |how: How| vec![row(bytes(&args, 0), how)];
    match &*word {
        "pay" | "give" => {
            let from = bytes(&args, 0);
            let to = if word == "pay" { How::Write } else { How::Add };
            let beside = |key: Vec<u8>| (topic(&from, split), key, How::Spend);
            vec![beside(from.clone()), beside(prefixed(b'r', &fact.id)), beside(prefixed(b'q', &fact.request)), row(bytes(&args, 1), to)]
        }
        "set" | "del" => one(How::Write),
        "get" => one(How::Read),
        "chase" => one(How::Fixed),
        "put" | "empty" => vec![row(ROUND.to_vec(), How::Write)],
        // Its fourth word is a row, so that it is handed nodes
        "judge" if args.len() > 2 => vec![row(bytes(&args, 2), How::Read)],
        "signed" | "unnamed" if args.len() > 3 => vec![row(bytes(&args, 3), How::Read)],
        "bad" if args.len() > 3 => vec![row(bytes(&args, 3), How::Read)],
        "many" => many(&args).map(|key| row(key, How::Write)).collect(),
        _ => Vec::new(),
    }
}
/// Whose signatures a payload holds: that of `["signed", by, message, signature, row]`, and those that `["judge", module, message, row, …]` names after its
/// row. `unnamed` is a `signed` that hides whom it will ask about.
fn signers(payload: &[u8]) -> BTreeSet<Vec<u8>> {
    let args = match op(payload) {
        Some((word, args)) if word == "signed" => args[..1.min(args.len())].to_vec(),
        Some((word, args)) if word == "judge" => args[3.min(args.len())..].to_vec(),
        _ => Vec::new(),
    };
    args.iter().filter_map(|id| Some(id.digest()?.to_vec())).collect()
}
/// The topics a fact uses, in the order of their names.
fn uses(fact: &Fact, split: u64) -> BTreeMap<String, How> {
    let mut all = BTreeMap::new();
    for (name, _, how) in names(fact, split) {
        all.entry(name).and_modify(|was| *was = if *was == how { how } else { How::Write }).or_insert(how);
    }
    all
}
/// Whoever is paid comes after whoever pays: what can't be paid keeps nobody else waiting.
fn turn(fact: &Fact, split: u64, name: &str) -> u64 {
    match op(&fact.payload) {
        Some((word, args)) if word == "pay" && name != topic(&bytes(&args, 0), split) => 1,
        _ => 0,
    }
}
/// The rows of `["many", name, how many]`.
fn many(args: &[V]) -> impl Iterator<Item = Vec<u8>> {
    let name = bytes(args, 0);
    (0..number(args, 1).min(MANY)).map(move |i| [&name[..], i.to_string().as_bytes()].concat())
}
/// The most memory a fact can take: `ROOM` for the module and the fact, and `ROW_ROOM` for each row with all the nodes above it, old and new.
fn room(payload: &[u8], rows: usize) -> u64 {
    ROOM + 8 * payload.len() as u64 + ROW_ROOM * rows as u64
}
/// The most a payload can count, which here is what it does count.
fn count(payload: &[u8]) -> u64 {
    let extra = match op(payload) {
        Some((word, args)) => match &*word {
            "pay" | "give" => 4_000,
            "set" | "del" | "get" | "put" | "empty" => 1_000,
            "chase" => 2_000,
            "many" => 1_000 * number(&args, 1).min(MANY),
            "spin" | "walk" => number(&args, 0),
            "judge" => 4_000_000,
            // The guard has 2,000 instructions for each
            "ask" => number(&args, 2).div_ceil(2_000),
            "bad" if matches!(args.get(1).and_then(|v| v.t()), Some("memory" | "room")) => number(&args, 2).saturating_mul(1_000),
            _ => 0,
        },
        None => 0,
    };
    100u64.saturating_add(payload.len() as u64).saturating_add(extra)
}
fn config(m: &V) -> Res<V> {
    m.get("config").and_then(|c| c.b()).and_then(V::read).filter(|c| matches!(c, V::M(_))).ok_or(Stop::Fault("config"))
}
/// `["own", by, dated, after]` with the seal `[signer, signature]`: an entry of its own. An empty `after` is left out. None with another seal.
fn entry(fact: &Fact) -> Option<V> {
    let payload = &fact.payload;
    let (word, args) = op(payload)?;
    if word != "own" {
        return None;
    }
    let id = V::B(blake3::hash(payload).as_bytes().to_vec());
    let (by, after) = (bytes(&args, 0), bytes(&args, 2));
    let seal = V::read(&fact.seal)?;
    let [V::B(signer), V::B(signature)] = seal.l()? else { return None };
    let chain = map([("card", V::B(by.clone()))].into_iter().chain((!after.is_empty()).then(|| ("after", V::B(after)))));
    let signed = V::L(vec![map([("by", V::B(signer.clone())), ("message", V::B(payload.clone())), ("signature", V::B(signature.clone()))])]);
    Some(map([("id", id.clone()), ("request", id), ("by", V::B(by)), ("datedMs", V::U(number(&args, 1))), ("chain", chain), ("signatures", signed)]))
}
fn balance(value: &Option<Vec<u8>>) -> u64 {
    value.as_ref().and_then(|v| v.get(..8)).map_or(0, |v| u64::from_le_bytes(v.try_into().unwrap()))
}

/// What is added to a row with this name breaks the program when it is put in, and not before.
const POISON: &[u8] = b"poison";
fn put_in(key: &[u8], was: Option<Vec<u8>>, amount: u64) -> Option<Vec<u8>> {
    assert!(key != POISON);
    plus(was, Some(amount))
}
fn plus(value: Option<Vec<u8>>, amount: Option<u64>) -> Option<Vec<u8>> {
    amount.map_or(value.clone(), |n| Some((balance(&value) + n).to_le_bytes().into()))
}

#[inline(never)]
fn spin(units: u64) -> u64 {
    // About a thousand instructions a unit
    (0..units.saturating_mul(67)).fold(1, |x: u64, i| core::hint::black_box(x.rotate_left(7) ^ i))
}
/// So many steps through 64 MiB, each to a place that only the one before it names: the slowest an instruction can be.
#[inline(never)]
fn walk(steps: u64) -> u32 {
    const PLACES: u32 = 1 << 24;
    let next: Vec<u32> = (0..PLACES).map(|x| x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223) % PLACES).collect();
    (0..steps).fold(0, |at, _| next[at as usize])
}
#[inline(never)]
fn deep(n: u64) -> u64 {
    if n == 0 { 0 } else { core::hint::black_box(deep(core::hint::black_box(n - 1))) + 1 }
}

impl Program {
    fn misbehave(&mut self, fact: &Fact, when: &str) -> Res<()> {
        let Some((word, args)) = op(&fact.payload) else { return Ok(()) };
        if word != "bad" || args.first().and_then(|v| v.t()) != Some(when) {
            return Ok(());
        }
        let n = number(&args, 2);
        match args.get(1).and_then(|v| v.t()).unwrap_or("") {
            "trap" => panic!(),
            "spin" => drop(spin(if n == 0 { u64::MAX } else { n })),
            "deep" => drop(deep(if n == 0 { u64::MAX } else { n })),
            // n MiB, kept until the instance goes; there is no way back from too much
            "memory" => self.held.push(vec![1; (n as usize) << 20]),
            // The same from a program that looks first
            "room" => {
                let mut some: Vec<u8> = Vec::new();
                some.try_reserve_exact((n as usize) << 20).map_err(|_| Stop::Fault("memory"))?;
                self.held.push(some)
            }
            "garbage" => return Err(Stop::Say(V::B(vec![0xff, 0x00]))),
            "unknown" => return Err(Stop::Say(message("ready", [("extra", V::U(1))]))),
            "huge" => return Err(Stop::Say(V::U(0xffff_ffff))),
            "outside" => return Err(Stop::Say(V::U(0xffff_0000 << 32 | 1000))),
            "again" => {
                let need = Need { digest: self.first(), link: None };
                return Err(self.needs(vec![(0, need)], Vec::new(), BTreeSet::new()));
            }
            "stray" => return Err(self.needs(vec![(0, Need { digest: [1; 32], link: Some(([2; 32], 0)) })], Vec::new(), BTreeSet::new())),
            "link" => {
                let need = Need { digest: [1; 32], link: Some((self.first(), 200)) };
                return Err(self.needs(vec![(0, need)], Vec::new(), BTreeSet::new()));
            }
            "nowhere" => return Err(self.needs(vec![(99, Need { digest: [1; 32], link: None })], Vec::new(), BTreeSet::new())),
            "nothing" => return Err(Stop::Say(message("needs", []))),
            _ => {}
        }
        Ok(())
    }

    /// The root of the first topic that has one.
    fn first(&self) -> Digest {
        self.open.as_ref().and_then(|o| o.topics.iter().find_map(|t| t.root)).unwrap()
    }
    fn tree(&mut self, topic: usize) -> &mut Tree {
        let name = &self.open.as_ref().unwrap().topics[topic].name;
        self.trees.get_mut(name).unwrap()
    }
    /// The number of a topic in this call.
    fn number(&self, name: &str) -> Res<usize> {
        self.open.as_ref().unwrap().numbers.get(name).copied().ok_or_else(|| Stop::Topic(name.into()))
    }

    fn needs(&mut self, mut nodes: Vec<(usize, Need)>, known: Vec<(bool, Vec<u8>, V)>, mut modules: BTreeSet<Vec<u8>>) -> Stop {
        nodes.truncate(1024);
        let node = |(topic, n): &(usize, Need)| {
            let link = n.link.iter().flat_map(|(from, at)| [("from", V::B(from.to_vec())), ("at", V::U(*at as u64))]);
            map([("topic", V::U(*topic as u64)), ("digest", V::B(n.digest.into()))].into_iter().chain(link))
        };
        let mut fields = Vec::new();
        if !nodes.is_empty() {
            fields.push(("nodes", V::L(nodes.iter().map(node).collect())));
        }
        for (ask, name) in [(false, "signatures"), (true, "asks")] {
            let some: Vec<V> = known.iter().filter(|k| k.0 == ask).map(|k| k.2.clone()).collect();
            if !some.is_empty() {
                fields.push((name, V::L(some)));
            }
        }
        modules.retain(|program| self.given.insert(program.clone()));
        if !modules.is_empty() {
            fields.push(("modules", V::L(modules.into_iter().map(V::B).collect())));
        }
        self.asked = nodes;
        self.asked_known = known.into_iter().map(|k| (k.0, k.1)).collect();
        Stop::Say(message("needs", fields))
    }

    fn take_node(&mut self, topic: usize, need: Need, bytes: &[u8], content: &[Digest]) -> Res<()> {
        let number = bytes.get(..4).map(|n| u32::from_le_bytes(n.try_into().unwrap()));
        let tree = self.tree(topic);
        if tree.take(need.digest, bytes, Some(content)) {
            return Ok(());
        }
        if number.is_some_and(|n| n != 0 && !tree.keys.all.contains_key(&n)) {
            return Err(Stop::Key(need.digest));
        }
        // These bytes are something else
        let Stop::Say(V::M(mut m)) = self.needs(vec![(topic, need)], Vec::new(), BTreeSet::new()) else { unreachable!() };
        if let Some(V::L(nodes)) = m.get_mut(&cbor::Name("nodes".into())) {
            if let V::M(node) = &mut nodes[0] {
                node.insert(cbor::Name("wrong".into()), V::Is(true));
            }
        }
        Err(Stop::Say(V::M(m)))
    }

    fn answer(&mut self, input: &[u8]) -> Res<V> {
        let m = V::read(input).ok_or(MESSAGE)?;
        let kind = m.get("kind").and_then(|k| k.t()).ok_or(MESSAGE)?.to_string();
        match &*kind {
            "more" => {
                let empty = Vec::new();
                let list = |name| m.get(name).and_then(|l| l.l()).unwrap_or(&empty).to_vec();
                let (nodes, mut signatures, mut asks) = (list("nodes"), list("signatures").into_iter(), list("asks").into_iter());
                let asked = std::mem::take(&mut self.asked);
                if nodes.len() != asked.len() {
                    return Err(MESSAGE);
                }
                for ((topic, need), node) in asked.into_iter().zip(nodes) {
                    let content = node.get("content").and_then(|c| c.l()).unwrap_or(&empty);
                    let content = content.iter().map(|c| c.b()?.try_into().ok()).collect::<Option<Vec<_>>>().ok_or(MESSAGE)?;
                    self.take_node(topic, need, node.get("bytes").and_then(|b| b.b()).ok_or(MESSAGE)?, &content)?;
                }
                for (ask, key) in std::mem::take(&mut self.asked_known) {
                    let answer = if ask { asks.next() } else { signatures.next() };
                    self.known.insert(key, answer.ok_or(MESSAGE)?);
                }
                let open = self.open.as_mut().ok_or(MESSAGE)?;
                open.more += 1;
                self.go_on(false)
            }
            "next" => self.go_on(true),
            "about" => Ok(message("about", [
                ("interfaces", V::L(vec![V::T("fixture/read/1".into()), V::T("fixture/rows/1".into())])),
                ("adopts", V::L([(SAME, "same"), (CONVERTS, "converts")].map(|(of, how)| map([("module", V::B(of().to_vec())), ("how", V::T(how.into()))])).into())),
                ("guard", V::U(2_000)),
            ])),
            "bound" => {
                let split = split(&config(&m)?);
                let mut facts = Vec::new();
                for f in m.get("facts").and_then(|f| f.l()).ok_or(MESSAGE)? {
                    let part = |name| f.get(name).and_then(|b| b.b()).map(|b| b.to_vec()).ok_or(MESSAGE);
                    let fact = Fact { at_ms: 0, id: Vec::new(), request: Vec::new(), payload: part("payload")?, seal: part("seal")? };
                    self.misbehave(&fact, "bound")?;
                    let how = |h: How| match h { How::Read => "read", How::Fixed => "fixed", How::Write => "write", How::Spend => "spend", How::Add => "add" };
                    let uses = uses(&fact, split).into_iter().map(|(name, h)| {
                            let turn = Some(turn(&fact, split, &name)).filter(|turn| *turn > 0).map(V::U);
                            V::L([V::T(name), V::T(how(h).into())].into_iter().chain(turn).collect())
                        })
                        .collect();
                    let rows = names(&fact, split).len() + 1;
                    facts.push(map([("fuel", V::U(count(&fact.payload))), ("room", V::U(room(&fact.payload, rows))), ("uses", V::L(uses)), ("signers", V::L(signers(&fact.payload).into_iter().map(V::B).collect()))].into_iter().chain(entry(&fact).map(|e| ("entry", e)))));
                }
                Ok(message("bounds", [("facts", V::L(facts))]))
            }
            _ => self.begin(&kind, m),
        }
    }

    fn begin(&mut self, kind: &str, m: V) -> Res<V> {
        let kind = ["start", "run", "merge", "judge", "query", "changes", "adopt"].into_iter().find(|k| *k == kind).ok_or(MESSAGE)?;
        let config = config(&m)?;
        for name in ["log", "module", "creator"] {
            m.get("place").and_then(|p| p.get(name)).and_then(|v| v.digest()).ok_or(MESSAGE)?;
        }
        let write = m.get("stateKey").and_then(|n| n.u()).unwrap_or(0) as u32;
        let one = [m.get("topic").cloned().unwrap_or(V::U(0))];
        let list = match m.get("topics") {
            Some(list) => list.l().ok_or(MESSAGE)?,
            None if m.get("topic").is_some() => &one[..],
            None => &[],
        };
        // Nodes stay for the next call, unless they would mean something else there or are too many
        let chosen = config.get("chosen") == Some(&V::Is(true));
        if self.trees.values().map(|t| t.nodes.len()).sum::<usize>() + self.trees.len() > CACHE {
            self.trees.clear();
        }
        let mut topics = Vec::new();
        for t in list {
            let name = t.get("name").and_then(|n| n.t()).ok_or(MESSAGE)?.to_string();
            let mut keys = Keys { write, ..Keys::default() };
            for k in t.get("keys").and_then(|k| k.l()).unwrap_or(&[]) {
                let number = k.get("number").and_then(|n| n.u()).ok_or(MESSAGE)? as u32;
                keys.all.insert(number, k.get("secret").and_then(|s| s.digest()).ok_or(MESSAGE)?);
            }
            let tree = self.trees.entry(name.clone()).or_default();
            if tree.chosen != chosen {
                tree.nodes.clear();
            }
            (tree.chosen, tree.keys, tree.read) = (chosen, keys, None);
            topics.push(Topic { name, root: t.get("root").and_then(|r| r.digest()), unseen: t.get("unseen").is_some() });
        }
        self.known.clear();
        let facts: Option<Vec<Fact>> = match kind {
            "run" => m.get("facts").and_then(|f| f.l()).ok_or(MESSAGE)?.iter().map(fact).collect(),
            "judge" if m.get("adopt").is_none() => m.get("fact").map(|f| fact(f).into_iter().collect()),
            _ => Some(Vec::new()),
        };
        let facts = facts.ok_or(MESSAGE)?;
        if kind == "run" {
            let since = m.get("sinceMs").and_then(|t| t.u()).ok_or(MESSAGE)?;
            if facts.iter().map(|f| f.at_ms).try_fold(since, |last, at| (at >= last).then_some(at)).is_none() {
                return Err(Stop::Fault("time"));
            }
        }
        for f in &facts {
            self.misbehave(f, "read")?;
        }
        let numbers = topics.iter().enumerate().map(|(at, t)| (t.name.clone(), at)).collect();
        self.given.clear();
        self.open = Some(Open { kind, args: m, split: split(&config), topics, numbers, facts, judged: Vec::new(), now: Rows::new(), owed: BTreeMap::new(), wanted: BTreeSet::new(), rows: None, emptied: false, ready: false, more: 0 });
        if kind == "judge" {
            self.evidence()?;
        }
        self.go_on(false)
    }

    /// Take the evidence of a judged step for the only nodes there are.
    fn evidence(&mut self) -> Res<()> {
        let none = || Stop::Say(message("verdict", [("says", V::T("none".into()))]));
        self.trees.values_mut().for_each(|t| t.nodes.clear());
        let open = self.open.as_ref().unwrap();
        let count = open.topics.len();
        let args = open.args.clone();
        if let Some(keys) = args.get("editKeys").and_then(|k| k.b()) {
            if args.get("committed").and_then(|c| c.digest()) != Some(*blake3::hash(keys).as_bytes()) {
                return Err(none());
            }
            let list = V::read(keys).ok_or_else(none)?;
            for k in list.l().ok_or_else(none)? {
                let [topic, n, secret] = k.l().ok_or_else(none)? else { return Err(none()) };
                let (topic, number) = (topic.u().ok_or_else(none)? as usize, n.u().ok_or_else(none)? as u32);
                if topic >= count {
                    return Err(none());
                }
                let keys = &mut self.tree(topic).keys;
                keys.all.insert(number, secret.digest().ok_or_else(none)?);
                keys.write = keys.write.max(number);
            }
        }
        let nodes = args.get("evidence").and_then(|e| e.b()).and_then(V::read).ok_or_else(none)?;
        for node in nodes.l().ok_or_else(none)? {
            let [topic, bytes] = node.l().ok_or_else(none)? else { return Err(none()) };
            let (topic, bytes) = (topic.u().ok_or_else(none)? as usize, bytes.b().ok_or_else(none)?);
            if topic >= count {
                return Err(none());
            }
            let number = bytes.get(..4).map_or(0, |n| u32::from_le_bytes(n.try_into().unwrap()));
            let tree = self.tree(topic);
            let key = tree.keys.all.get(&number).copied().unwrap_or_default();
            tree.take(*blake3::keyed_hash(&key, bytes).as_bytes(), bytes, None);
        }
        Ok(())
    }

    fn missing(&mut self, (topic, need): (usize, Need)) -> Stop {
        let open = self.open.as_mut().unwrap();
        open.ready = false;
        if open.kind == "judge" {
            return Stop::Say(message("verdict", [("says", V::T("short".into()))]));
        }
        self.needs(vec![(topic, need)], Vec::new(), BTreeSet::new())
    }

    fn go_on(&mut self, next: bool) -> Res<V> {
        let kind = self.open.as_ref().ok_or(MESSAGE)?.kind;
        match kind {
            "judge" if self.open.as_ref().unwrap().args.get("adopt").is_some() => self.adopt(),
            "run" | "judge" if next => {
                if !self.open.as_ref().unwrap().ready {
                    return Err(MESSAGE);
                }
                let (at, all) = self.open.as_ref().map(|o| (o.judged.len(), o.facts.len())).unwrap();
                if at < all { self.judge(at) } else { self.done() }
            }
            "run" | "judge" => self.collect(),
            "start" => self.start(),
            "query" => self.query(),
            "changes" => self.changes(),
            "merge" => self.merge(),
            _ => self.adopt(),
        }
    }

    /// Everything the facts that are not judged yet are known to need.
    fn collect(&mut self) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        let (at, more, judging, split) = (open.judged.len(), open.more, open.kind == "judge", open.split);
        let (facts, mut rows) = (open.facts[at.min(open.facts.len())..].to_vec(), open.wanted.clone());
        let (mut nodes, mut known, mut modules) = (Vec::new(), Vec::new(), BTreeSet::new());
        for (number, f) in facts.iter().enumerate().map(|(i, f)| (at + i, f)) {
            if more > 0 {
                self.misbehave(f, "more")?;
            }
            for (name, key, how) in names(f, split) {
                let topic = self.number(&name)?;
                if !self.open.as_ref().unwrap().topics[topic].unseen {
                    rows.insert((topic, key));
                } else if how != How::Add {
                    return Err(Stop::Topic(name));
                }
            }
            match op(&f.payload) {
                Some((word, args)) if matches!(&*word, "signed" | "unnamed") && !self.known.contains_key(&f.payload) => {
                    let ask = map([("by", V::B(bytes(&args, 0))), ("message", V::B(bytes(&args, 1))), ("signature", V::B(bytes(&args, 2)))]);
                    known.push((false, f.payload.clone(), ask));
                }
                Some((word, args)) if word == "judge" && !self.known.contains_key(&asked(number, f)) => {
                    known.push((true, asked(number, f), map([("fact", V::U(number as u64)), ("module", V::B(bytes(&args, 0))), ("message", V::B(bytes(&args, 1)))])));
                }
                Some((word, args)) if word == "ask" && !self.known.contains_key(&asked(number, f)) => {
                    let ask = [("fact", V::U(number as u64)), ("module", V::B(bytes(&args, 0))), ("message", V::B(bytes(&args, 1))), ("instructions", V::U(crate::number(&args, 2)))];
                    known.push((true, asked(number, f), map(ask)));
                    modules.extend(Some(bytes(&args, 3)).filter(|program| !program.is_empty()));
                }
                _ => {}
            }
        }
        if !judging {
            // Only what a fact names needs nodes, so that one that names no row is judged without any
            for (topic, key) in rows {
                match self.read(topic, &key) {
                    Err(need) if !nodes.contains(&need) => nodes.push(need),
                    _ => {}
                }
            }
        }
        if !nodes.is_empty() || !known.is_empty() {
            return Err(self.needs(nodes, known, modules));
        }
        self.open.as_mut().unwrap().ready = true;
        Ok(message("ready", []))
    }

    /// A row as it was before the call.
    fn read(&mut self, topic: usize, key: &[u8]) -> Lack<Option<Vec<u8>>> {
        let root = self.open.as_ref().unwrap().topics[topic].root;
        self.read_at(topic, root, key)
    }
    fn read_at(&mut self, topic: usize, root: Option<Digest>, key: &[u8]) -> Lack<Option<Vec<u8>>> {
        root.map_or(Ok(None), |root| self.tree(topic).get(root, key).map_err(|need| (topic, need)))
    }
    /// A state after `changes`, and its new nodes. Without rows there is none.
    fn change(&mut self, topic: usize, root: Option<Digest>, changes: &Changes) -> Lack<(Option<Digest>, Vec<New>)> {
        if changes.is_empty() {
            return Ok((root, Vec::new()));
        }
        let tree = self.tree(topic);
        let (after, new) = tree.change(root, changes).map_err(|need| (topic, need))?;
        let empty = matches!(tree.nodes.get(&after), Some(Node::Bucket(rows)) if rows.is_empty());
        Ok(if empty { (None, Vec::new()) } else { (Some(after), new) })
    }

    /// A row as the facts before this one left it.
    fn row(&mut self, topic: usize, key: &[u8]) -> Res<Option<Vec<u8>>> {
        let open = self.open.as_ref().unwrap();
        let place = (topic, key.to_vec());
        if let Some(value) = open.now.get(&place) {
            return Ok(value.clone());
        }
        if open.topics[topic].unseen {
            return Err(Stop::Topic(open.topics[topic].name.clone()));
        }
        let owed = open.owed.get(&place).copied();
        match self.read(topic, key) {
            Ok(value) => Ok(plus(value, owed)),
            Err(need) => {
                self.open.as_mut().unwrap().wanted.insert(place);
                Err(self.missing(need))
            }
        }
    }

    fn judge(&mut self, at: usize) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        let (f, split, judging) = (open.facts[at].clone(), open.split, open.kind == "judge");
        self.misbehave(&f, "judge")?;
        let mut named = Vec::new();
        for (name, key, how) in names(&f, split) {
            named.push((self.number(&name)?, key, how));
        }
        let mut done = Done::default();
        let changes = &mut done.rows;
        let (mut code, mut answer, mut fuel) = ("accepted", Vec::new(), count(&f.payload));
        match op(&f.payload) {
            None => code = "malformed",
            Some((word, args)) => match &*word {
                "pay" | "give" => {
                    let (amount, [from, receipt, request, to]) = (number(&args, 2), [0, 1, 2, 3].map(|n| (named[n].0, named[n].1.clone())));
                    // Where both have one topic, or are one, it is written anyway
                    let adds = word == "give" && from.0 != to.0;
                    if self.row(request.0, &request.1)?.is_some() {
                        code = "again";
                    } else {
                        let has = balance(&self.row(from.0, &from.1)?);
                        if has < amount {
                            code = "short";
                            if has > 0 {
                                changes.insert(from, Some((has - 1).to_le_bytes().into()));
                            }
                        } else {
                            changes.insert(from, Some((has - amount).to_le_bytes().into()));
                            if adds {
                                done.adds.push((to.0, to.1, amount));
                            } else {
                                let had = match changes.get(&to) {
                                    Some(value) => balance(value),
                                    None => balance(&self.row(to.0, &to.1)?),
                                };
                                changes.insert(to, Some((had + amount).to_le_bytes().into()));
                            }
                            changes.insert(receipt, Some([&f.request[..], &amount.to_le_bytes()].concat()));
                            changes.insert(request, Some(f.id.clone()));
                        }
                    }
                }
                "set" => drop(changes.insert((named[0].0, named[0].1.clone()), Some(bytes(&args, 1)))),
                "many" => {
                    for (topic, key, _) in &named {
                        let had = balance(&self.row(*topic, key)?);
                        changes.insert((*topic, key.clone()), Some((had + 1).to_le_bytes().into()));
                    }
                }
                "until" if f.at_ms > number(&args, 0) => code = "late",
                "put" => {
                    let round = balance(&self.row(named[0].0, ROUND)?);
                    changes.insert((named[0].0, [NOTE, &round.to_le_bytes(), &bytes(&args, 0)].concat()), Some(bytes(&args, 1)));
                }
                "empty" => {
                    let round = balance(&self.row(named[0].0, ROUND)?);
                    changes.insert((named[0].0, ROUND.into()), Some((round + 1).to_le_bytes().into()));
                }
                "del" => {
                    code = if self.row(named[0].0, &named[0].1)?.is_some() { "accepted" } else { "absent" };
                    changes.insert((named[0].0, named[0].1.clone()), None);
                }
                "get" => answer = self.row(named[0].0, &named[0].1)?.unwrap_or_default(),
                "chase" => {
                    let next = self.row(named[0].0, &named[0].1)?.unwrap_or_default();
                    // Where a row leads is not known from the bytes
                    if topic(&next, split) == topic(&named[0].1, split) {
                        answer = self.row(named[0].0, &next)?.unwrap_or_default();
                    } else {
                        code = "not_named";
                    }
                }
                "signed" | "unnamed" => code = if self.known.get(&f.payload) == Some(&V::Is(true)) { "accepted" } else { "signature" },
                word @ ("judge" | "ask") => match self.known.get(&asked(at, &f)) {
                    Some(V::B(said)) => answer = said.clone(),
                    _ => code = if word == "ask" { "no_answer" } else { "no_verdict" },
                },
                "own" if entry(&f).is_none() => code = "seal",
                "walk" => answer = walk(number(&args, 1)).to_le_bytes().into(),
                "spin" => drop(spin(number(&args, 1))),
                "over" => fuel += 1,
                _ => {}
            },
        }
        let open = self.open.as_mut().unwrap();
        for (place, value) in &done.rows {
            open.owed.remove(place);
            open.now.insert(place.clone(), value.clone());
        }
        for (topic, key, amount) in &done.adds {
            let place = (*topic, key.clone());
            match open.now.get_mut(&place) {
                Some(value) => *value = plus(value.take(), Some(*amount)),
                None => *open.owed.entry(place).or_default() += amount,
            }
        }
        open.judged.push(done);
        let outcome = [("code", V::T(code.into())), ("stage", V::T("rules".into())), ("fuel", V::U(fuel)), ("answer", V::B(answer))];
        if judging {
            let mut roots: Vec<_> = self.open.as_ref().unwrap().topics.iter().map(|t| t.root).collect();
            let step = self.step(0, &mut Rows::new()).map_err(|need| self.missing(need))?;
            for (topic, changes) in step {
                roots[topic] = self.change(topic, roots[topic], &changes).map_err(|need| self.missing(need))?.0;
            }
            let roots = roots.into_iter().map(|root| map(root.map(|r| ("root", V::B(r.into()))))).collect();
            return Ok(message("verdict", outcome.into_iter().chain([("says", V::T("outcome".into())), ("topics", V::L(roots))])));
        }
        Ok(message("judged", outcome))
    }

    /// The rows that one fact leaves behind it, by topic, with what it added. `now` has those of the facts before it.
    fn step(&mut self, at: usize, now: &mut Rows) -> Lack<BTreeMap<usize, Changes>> {
        let done = self.open.as_ref().unwrap().judged[at].clone();
        let mut rows = done.rows;
        for (topic, key, amount) in done.adds {
            if self.open.as_ref().unwrap().topics[topic].unseen {
                continue;
            }
            let place = (topic, key);
            let was = match now.get(&place) {
                Some(value) => value.clone(),
                None => self.read(topic, &place.1)?,
            };
            let is = put_in(&place.1, was, amount);
            rows.insert(place, is);
        }
        now.extend(rows.clone());
        Ok(by_topic(rows))
    }

    fn done(&mut self) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        let (facts, count) = (open.facts.clone(), open.facts.len());
        let each = open.args.get("each") == Some(&V::Is(true));
        let trace = open.args.get("trace").and_then(|t| t.t()).map(|t| t == "evidence");
        for f in &facts {
            self.misbehave(f, "done")?;
        }
        let (mut roots, new, list, traces) = self.states(count, each, trace).map_err(|need| self.missing(need))?;
        let open = self.open.as_ref().unwrap();
        let mut adds: Vec<Vec<V>> = open.judged.iter().map(|d| {
            d.adds.iter().map(|(topic, key, amount)| {
                map([("at", V::U(*topic as u64)), ("add", V::B(V::L(vec![V::B(key.clone()), V::U(*amount)]).bytes()))])
            }).collect()
        }).collect();
        for (at, f) in facts.iter().enumerate() {
            // Two ways to change what it did not say it would
            match op(&f.payload) {
                Some((w, args)) if w == "bad" && args.get(1).and_then(|v| v.t()) == Some("adds") => adds[at].push(map([("at", V::U(0)), ("add", V::B(vec![1]))])),
                Some((w, args)) if w == "bad" && args.get(1).and_then(|v| v.t()) == Some("root") => roots[0] = Some([1; 32]),
                _ => {}
            }
        }
        let seen = (0..roots.len()).filter(|t| !open.topics[*t].unseen).map(|t| root(t, roots[t])).collect();
        let mut fields = vec![("topics", V::L(seen)), ("adds", V::L(adds.into_iter().map(V::L).collect())), ("nodes", V::L(new))];
        if each {
            fields.push(("each", V::L(list)));
        }
        if trace.is_some() {
            fields.push(("trace", V::L(traces)));
        }
        Ok(message("done", fields))
    }

    /// The last roots of all topics, the new nodes, and for each fact the roots of what it wrote (with a trace also of what it only added
    /// to) and its trace, if somebody wants them.
    #[allow(clippy::type_complexity)]
    fn states(&mut self, count: usize, each: bool, trace: Option<bool>) -> Lack<(Vec<Option<Digest>>, Vec<V>, Vec<V>, Vec<V>)> {
        let open = self.open.as_ref().unwrap();
        let mut roots: Vec<_> = open.topics.iter().map(|t| t.root).collect();
        let (mut new, mut list, mut traces) = (Vec::new(), Vec::new(), Vec::new());
        if !each && trace.is_none() {
            let (mut rows, owed) = (open.now.clone(), open.owed.clone());
            for ((topic, key), amount) in owed {
                if !self.open.as_ref().unwrap().topics[topic].unseen {
                    let was = self.read(topic, &key)?;
                    let is = put_in(&key, was, amount);
                    rows.insert((topic, key), is);
                }
            }
            for (topic, changes) in by_topic(rows) {
                let (after, some) = self.change(topic, roots[topic], &changes)?;
                roots[topic] = after;
                nodes(topic, &some, &mut new);
            }
            return Ok((roots, new, list, traces));
        }
        let mut now = Rows::new();
        for at in 0..count {
            let step = self.step(at, &mut now)?;
            if let Some(evidence) = trace {
                traces.push(self.trace(at, &roots, &step, evidence)?);
            }
            let wrote: BTreeSet<usize> = self.open.as_ref().unwrap().judged[at].rows.keys().map(|place| place.0).collect();
            let mut some = Vec::new();
            for (topic, changes) in step {
                let (after, made) = self.change(topic, roots[topic], &changes)?;
                let grew = trace.is_some() && after != roots[topic];
                roots[topic] = after;
                nodes(topic, &made, &mut new);
                if grew || wrote.contains(&topic) {
                    some.push(root(topic, after));
                }
            }
            list.push(V::L(some));
        }
        Ok((roots, new, list, traces))
    }

    /// What a judge needs of a fact: the nodes and keys of its topics, each with the topic's number among those the fact uses.
    fn trace(&mut self, at: usize, roots: &[Option<Digest>], step: &BTreeMap<usize, Changes>, evidence: bool) -> Lack<V> {
        let open = self.open.as_ref().unwrap();
        let (f, split) = (open.facts[at].clone(), open.split);
        let topics: Vec<usize> = uses(&f, split).keys().map(|name| open.numbers[name]).collect();
        self.shown(&topics, evidence, |p| p.touch(&f, split, roots, step))
    }
    /// The keys of an edit in these topics, and with `evidence` all that `touch` reads there.
    fn shown(&mut self, topics: &[usize], evidence: bool, touch: impl FnOnce(&mut Self) -> Lack<()>) -> Lack<V> {
        let (mut fields, mut keys, mut witness) = (Vec::new(), Vec::new(), Vec::new());
        for (n, topic) in topics.iter().enumerate() {
            keys.extend(self.tree(*topic).keys.all.iter().map(|(number, k)| V::L(vec![V::U(n as u64), V::U(*number as u64), V::B(k.to_vec())])));
        }
        let private = !keys.is_empty();
        let keys = V::L(keys).bytes();
        if private {
            fields.push(("editKeys", V::B(blake3::hash(&keys).as_bytes().to_vec())));
        }
        if evidence {
            topics.iter().for_each(|topic| self.tree(*topic).read = Some(BTreeMap::new()));
            let done = touch(self);
            for (n, topic) in topics.iter().enumerate() {
                let read = self.tree(*topic).read.take().unwrap();
                witness.extend(read.into_values().map(|bytes| V::L(vec![V::U(n as u64), V::B(bytes)])));
            }
            done?;
            fields.push(("witness", V::B(V::L(witness).bytes())));
            if private {
                fields.push(("keys", V::B(keys)));
            }
        }
        Ok(map(fields))
    }
    /// Read and change all that a fact does.
    fn touch(&mut self, f: &Fact, split: u64, roots: &[Option<Digest>], step: &BTreeMap<usize, Changes>) -> Lack<()> {
        for (name, key, _) in names(f, split) {
            let at = self.open.as_ref().unwrap().numbers[&name];
            let value = self.read_at(at, roots[at], &key)?.unwrap_or_default();
            if op(&f.payload).is_some_and(|o| o.0 == "chase") && topic(&value, split) == name {
                self.read_at(at, roots[at], &value)?;
            }
        }
        step.iter().try_for_each(|(topic, changes)| self.change(*topic, roots[*topic], changes).map(drop))
    }

    fn start(&mut self) -> Res<V> {
        let genesis = self.open.as_ref().unwrap().args.get("genesis").and_then(|g| g.b()).ok_or(MESSAGE)?.to_vec();
        let genesis = V::read(&genesis);
        let Some(rows) = genesis.as_ref().and_then(|g| g.l()) else {
            return Ok(message("refused", [("code", V::T("genesis".into()))]));
        };
        let split = self.open.as_ref().unwrap().split;
        let mut by: BTreeMap<String, Changes> = BTreeMap::new();
        for r in rows {
            let r = r.l().ok_or(MESSAGE)?;
            by.entry(topic(&bytes(r, 0), split)).or_default().insert(bytes(r, 0), Some(bytes(r, 1)));
        }
        if self.open.as_ref().unwrap().args.get("topics").is_none() {
            return Ok(message("topics", [("names", V::L(by.into_keys().map(V::T).collect()))]));
        }
        let mut rows = Rows::new();
        for (name, changes) in by {
            let at = self.number(&name)?;
            rows.extend(changes.into_iter().map(|(key, value)| ((at, key), value)));
        }
        self.made(rows)
    }
    /// The answer to a call that has no facts: its topics after `rows`.
    fn made(&mut self, rows: Rows) -> Res<V> {
        let mut roots: Vec<_> = self.open.as_ref().unwrap().topics.iter().map(|t| t.root).collect();
        let mut new = Vec::new();
        for (topic, changes) in by_topic(rows) {
            let (after, some) = self.change(topic, roots[topic], &changes).map_err(|need| self.missing(need))?;
            roots[topic] = after;
            nodes(topic, &some, &mut new);
        }
        let topics = roots.into_iter().enumerate().map(|(topic, after)| root(topic, after)).collect();
        Ok(message("done", [("topics", V::L(topics)), ("nodes", V::L(new))]))
    }

    fn query(&mut self) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        if open.args.get("interface").and_then(|i| i.t()) != Some("fixture/read/1") {
            return Err(Stop::Fault("interface"));
        }
        let (ask, split) = (open.args.get("ask").and_then(|a| a.b()).ok_or(MESSAGE)?.to_vec(), open.split);
        let at = self.number(&topic(&ask, split))?;
        match self.read(at, &ask) {
            Ok(value) => Ok(message("answer", [("bytes", V::B(value.unwrap_or_default()))])),
            Err(need) => Err(self.missing(need)),
        }
    }

    fn adopt(&mut self) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        let all = open.args.clone();
        let judging = all.get("adopt").is_some();
        let args = all.get("adopt").unwrap_or(&all);
        let was = args.get("was").and_then(|w| w.b()).ok_or(MESSAGE)?;
        let so = args.get("so");
        let root = so.map_or(open.topics[0].root, |so| so.get("root").and_then(|r| r.digest()));
        let from = args.get("from").and_then(|f| f.b()).ok_or(MESSAGE)?;
        let what = match from.first() {
            _ if from == CONVERTS() => "",
            Some(0x44) => "trap",
            Some(0x45) => "spin",
            Some(0x46) => "garbage",
            Some(0x47) => "memory",
            Some(0x48) => "again",
            Some(0x49) => "stay",
            _ if judging => return Ok(message("verdict", [("says", V::T("none".into()))])),
            _ => return Ok(message("refused", [("code", V::T("unknown".into()))])),
        };
        // It behaves for a while, so that the topic is half done
        if so.is_some() && !what.is_empty() && what != "stay" {
            let payload = V::L(vec![V::T("bad".into()), V::T("adopt".into()), V::T(what.into()), V::U(if what == "memory" { 100 } else { 0 })]).bytes();
            self.misbehave(&Fact { at_ms: 0, id: Vec::new(), request: Vec::new(), payload, seal: Vec::new() }, "adopt")?;
        }
        let Some(root) = root else { return self.made(Rows::new()) };
        // Row by row in the order of their places: those up to `at` are done
        let at: Option<Digest> = so.map(|so| so.get("at").and_then(|a| a.digest()).ok_or(MESSAGE)).transpose()?;
        let (mut rows, mut missing) = (Vec::new(), Vec::new());
        self.tree(0).after(Need { digest: root, link: None }, 0, at.as_ref(), STEP, &mut rows, &mut missing);
        if !missing.is_empty() {
            return Err(if judging { self.missing((0, missing[0])) } else { self.needs(missing.into_iter().map(|need| (0, need)).collect(), Vec::new(), BTreeSet::new()) });
        }
        if rows.iter().any(|(_, (key, _))| &key[..] == b"no") {
            return Ok(if judging { message("verdict", [("says", V::T("none".into()))]) } else { message("refused", [("code", V::T("row".into()))]) });
        }
        let left = match so.and_then(|so| so.get("left")).and_then(|l| l.u()) {
            Some(left) => left - (what != "stay") as u64,
            None => self.tree(0).count(&root).div_ceil(STEP as u64) - 1,
        };
        // A step takes at least `STEP` rows while there are as many
        let last = rows.last().filter(|_| rows.len() >= STEP).map(|r| r.0);
        let changes = rows.into_iter().map(|(_, (key, value))| (key, Some([&value[..], was].concat()))).collect();
        let (after, new) = self.change(0, Some(root), &changes).map_err(|need| self.missing(need))?;
        let mut out = Vec::new();
        nodes(0, &new, &mut out);
        // The same again, to see what it reads
        let trace = all.get("trace").and_then(|t| t.t()).map(|t| t == "evidence").map(|evidence| self.shown(&[0], evidence, |p| {
            p.tree(0).after(Need { digest: root, link: None }, 0, at.as_ref(), STEP, &mut Vec::new(), &mut Vec::new());
            p.change(0, Some(root), &changes).map(drop)
        }));
        let trace = trace.transpose().map_err(|need| self.missing(need))?.map(|t| ("trace", V::L(vec![t])));
        let next = last.filter(|_| left > 0).map(|last| ("next", map([("at", V::B(last.to_vec())), ("left", V::U(left))])));
        if judging {
            let root = map(after.map(|r| ("root", V::B(r.into()))));
            let outcome = [("says", V::T("outcome".into())), ("code", V::T("accepted".into())), ("stage", V::T("adopt".into())), ("fuel", V::U(0)), ("answer", V::B(vec![])), ("topics", V::L(vec![root]))];
            return Ok(message("verdict", outcome.into_iter().chain(next)));
        }
        Ok(message("done", [("topics", V::L(vec![self::root(0, after)])), ("nodes", V::L(out))].into_iter().chain(next).chain(trace)))
    }

    fn merge(&mut self) -> Res<V> {
        let adds = self.open.as_ref().unwrap().args.get("adds").and_then(|a| a.l()).ok_or(MESSAGE)?.to_vec();
        let mut owed: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for add in adds {
            let add = add.b().and_then(V::read).ok_or(MESSAGE)?;
            let args = add.l().ok_or(MESSAGE)?;
            *owed.entry(bytes(args, 0)).or_default() += number(args, 1);
        }
        let mut rows = Rows::new();
        for (key, amount) in owed {
            let was = self.read(0, &key).map_err(|need| self.missing(need))?;
            let is = put_in(&key, was, amount);
            rows.insert((0, key), is);
        }
        self.made(rows)
    }

    fn changes(&mut self) -> Res<V> {
        let open = self.open.as_ref().unwrap();
        if open.args.get("interface").and_then(|i| i.t()) != Some("fixture/rows/1") {
            return Err(Stop::Fault("interface"));
        }
        if open.rows.is_none() {
            let top = |digest| Need { digest, link: None };
            let (from, to) = (open.args.get("from").and_then(|f| f.digest()).map(top), open.topics[0].root.map(top));
            let (mut out, mut missing) = (Vec::new(), Vec::new());
            let mut rounds = [0; 2];
            for (need, round) in [from, to].iter().zip(&mut rounds) {
                match self.read_at(0, need.map(|n| n.digest), ROUND) {
                    Ok(value) => *round = balance(&value),
                    Err(need) => missing.push(need),
                }
            }
            if !missing.is_empty() {
                missing.dedup();
                return Err(self.needs(missing, Vec::new(), BTreeSet::new()));
            }
            self.differ(from, to, rounds[1], &mut out, &mut missing);
            self.open.as_mut().unwrap().emptied = from.is_some() && rounds[0] != rounds[1];
            if !missing.is_empty() {
                return Err(self.needs(missing, Vec::new(), BTreeSet::new()));
            }
            self.open.as_mut().unwrap().rows = Some(out);
        }
        let rows = self.open.as_mut().unwrap().rows.as_mut().unwrap();
        let some: Vec<V> = rows.drain(..rows.len().min(PART)).collect();
        let last = rows.is_empty();
        let mut fields = vec![("rows", V::L(some)), ("last", V::Is(last))];
        if std::mem::take(&mut self.open.as_mut().unwrap().emptied) {
            fields.push(("emptied", V::L(vec![V::T("notes".into())])));
        }
        Ok(message("rows", fields))
    }
    fn differ(&mut self, from: Option<Need>, to: Option<Need>, round: u64, out: &mut Vec<V>, missing: &mut Vec<(usize, Need)>) {
        if from.map(|n| n.digest) == to.map(|n| n.digest) {
            return;
        }
        let parts = |tree: &Tree, need: &Option<Need>| match need {
            None => Some([None; 16]),
            Some(need) => match tree.nodes.get(&need.digest) {
                Some(Node::Branch { parts, .. }) => {
                    let mut all = [None; 16];
                    parts.iter().enumerate().for_each(|(at, p)| all[p.0 as usize] = Some(Need { digest: p.1, link: Some((need.digest, at)) }));
                    Some(all)
                }
                _ => None,
            },
        };
        let absent: Vec<Need> = [from, to].into_iter().flatten().filter(|n| !self.tree(0).nodes.contains_key(&n.digest)).collect();
        if !absent.is_empty() {
            return missing.extend(absent.into_iter().map(|need| (0, need)));
        }
        if let (Some(a), Some(b)) = (parts(self.tree(0), &from), parts(self.tree(0), &to)) {
            return (0..16).for_each(|n| self.differ(a[n], b[n], round, out, missing));
        }
        let mut rows = [BTreeMap::new(), BTreeMap::new()];
        for (need, rows) in [from, to].into_iter().zip(&mut rows) {
            let mut list = Vec::new();
            match need.map_or(Ok(()), |need| self.tree(0).rows(need, &mut list)) {
                Ok(()) => rows.extend(list.into_iter().map(|r| r.1)),
                Err(need) => return missing.push((0, need)),
            }
        }
        let [a, b] = &rows;
        for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            if a.get(key) != b.get(key) {
                // A note is told without its round, and one of an earlier round is out of sight. The round itself is no row
                let (table, name) = match key.strip_prefix(NOTE) {
                    Some(note) if note.len() >= 8 && note[..8] == round.to_le_bytes() => ("notes", &note[8..]),
                    None if key != ROUND => ("rows", &key[..]),
                    _ => continue,
                };
                let labels = V::M([(cbor::Name("first".into()), V::L(vec![V::B(name.iter().take(1).copied().collect())]))].into());
                let value = b.get(key).map(|v| ("value", V::B(v.clone())));
                out.push(map([("table", V::T(table.into())), ("key", V::B(name.into())), ("labels", labels)].into_iter().chain(value)));
            }
        }
    }
}

fn by_topic(rows: Rows) -> BTreeMap<usize, Changes> {
    let mut out: BTreeMap<usize, Changes> = BTreeMap::new();
    for ((topic, key), value) in rows {
        out.entry(topic).or_default().insert(key, value);
    }
    out
}
fn root(topic: usize, root: Option<Digest>) -> V {
    map([("at", V::U(topic as u64))].into_iter().chain(root.map(|r| ("root", V::B(r.into())))))
}
/// Write new nodes of a topic behind those in `out`.
fn nodes(topic: usize, new: &[New], out: &mut Vec<V>) {
    let first = out.len();
    let link = |l: &(&Link, usize)| match l {
        (Link::New(at), _) => map([("new", V::U((first + at) as u64))]),
        (Link::Old(from, at), count) => {
            let count = (*count > 1).then_some(("count", V::U(*count as u64)));
            map([("from", V::B(from.to_vec())), ("at", V::U(*at as u64))].into_iter().chain(count))
        }
    };
    // Links of one node that stand side by side are named at once
    let runs = |links: &[Link]| {
        let mut runs: Vec<V> = Vec::new();
        let mut open: Option<(usize, usize)> = None;
        for (i, l) in links.iter().enumerate() {
            let next = open.is_some_and(|(first, count)| match (&links[first], l) {
                (Link::Old(a, from), Link::Old(b, at)) => a == b && *at == from + count,
                _ => false,
            });
            if next {
                open.as_mut().unwrap().1 += 1;
            } else {
                runs.extend(open.replace((i, 1)).map(|(first, count)| link(&(&links[first], count))));
            }
        }
        runs.extend(open.map(|(first, count)| link(&(&links[first], count))));
        runs
    };
    out.extend(new.iter().map(|n| {
        let content = (!n.content.is_empty()).then(|| ("content", V::L(n.content.iter().map(|c| V::B(c.to_vec())).collect())));
        let (digest, bytes) = (V::B(n.digest.into()), V::B(n.bytes.clone()));
        let fields = [("topic", V::U(topic as u64)), ("digest", digest), ("bytes", bytes), ("level", V::U(n.level.into())), ("links", V::L(runs(&n.links))), ("near", V::U(n.near.into()))];
        map(fields.into_iter().chain(content))
    }));
}
