//! A batch program for the tests of its runner (packages/materializer/src/batch-program.ts).
//!
//! The state of a topic is a map: rows by their keys, and the table `notes`. Which topic a row stands in follows from the config: with `split` n there are the
//! topics `t0` to `t<n-1>`, and the hash of a row's key says which; without it there is one. So the same facts can be run over one topic or many.
//!
//! A payload is CBOR: `["pay", from, to, amount]` works like a payment (it reads and writes two balances, and adds a receipt and a mark where the
//! payer is; one that is refused for want of money still costs a unit), `["give", from, to, amount]` is the same without reading what the other has,
//! so that it only adds to that topic. The other words are in `run`.
//! What anybody has is an amount in the table `money`, and all else is a row beside it, also one of the same name.
//! `["set", key, value]` writes a row; a value of `0xc0` and 32 bytes names a content by its hash, and one of 8 bytes is an amount.
//! `["offer", key, value]` leaves a row in a topic that it only adds to.
//! `["cap", key, most, amount]` adds the amount to a row that has `most` or less. `["put", name, value]` adds to the table `notes`, and `["empty"]` empties it.
//! `["look", key, what, n, fuel]` asks how long a row is, or for `n` names or all of the table `notes`.
//! `["ask", hash, message, instructions, program]` answers what that program says to the message.
//! `["spin", fuel, units, row]` reads the row and works; it may take so much fuel. `["keep", …, row]` tries to know how often it was called.
//! `["all", …]` is in below.rs.
//! `["bad", when, what, n, row]` misbehaves on purpose: `when` is `bound`, `run` or, after it has read and written the row, `late`; `what` is in `misbehave`.
#![allow(static_mut_refs)]
mod below;
mod cbor;
mod room;
mod words;

use cbor::{map, message, V};
use std::collections::{BTreeMap, BTreeSet};
use words::{amount, Step, Topic};

/// Rows that one step of a conversion takes.
const STEP: u32 = 64;
/// Rows of a part of `changes`.
const PART: u32 = 64;
/// The table beside the rows.
const NOTES: &str = "notes";
/// Its table of amounts, and one of the version before it from which it takes all. A test writes other names over these, too.
static TABLES: [[u8; 8]; 2] = [*b"money   ", *b"        "];
fn table(at: usize) -> &'static str {
    let name = &core::hint::black_box(&TABLES)[at];
    std::str::from_utf8(name).unwrap().trim_end()
}
fn money(key: &[u8]) -> [Step<'_>; 2] {
    amount(table(0), key)
}

static mut INPUT: Vec<u8> = Vec::new();
static mut OUTPUT: Vec<u8> = Vec::new();
/// How often it was called, if it could know.
static mut CALLS: u64 = 0;

#[no_mangle]
pub extern "C" fn alloc(length: u32) -> *mut u8 {
    unsafe {
        INPUT = vec![0; length as usize];
        INPUT.as_mut_ptr()
    }
}
#[no_mangle]
pub extern "C" fn call(_: u32, _: u32) -> u64 {
    let input = unsafe { std::mem::take(&mut INPUT) };
    let answer = answer(&input).unwrap_or_else(|stop| match stop {
        Stop::Fault(code) => message("fault", [("code", V::T(code.into()))]),
        Stop::Say(answer) => answer,
    });
    let output = unsafe { &mut OUTPUT };
    match answer {
        // Not a message at all, as it stands
        V::B(raw) => *output = raw,
        V::U(length) => return length,
        answer => answer.write(output),
    }
    (output.as_ptr() as u64) << 32 | output.len() as u64
}

/// Why a call has another answer than it looked for.
enum Stop {
    Fault(&'static str),
    Say(V),
}
type Res<T> = Result<T, Stop>;
const MESSAGE: Stop = Stop::Fault("message");

struct Fact {
    at_ms: u64,
    id: Vec<u8>,
    payload: Vec<u8>,
    seal: Vec<u8>,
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

fn bytes(args: &[V], at: usize) -> Vec<u8> {
    args.get(at).and_then(|v| v.b()).unwrap_or(&[]).into()
}
fn number(args: &[V], at: usize) -> u64 {
    args.get(at).and_then(|v| v.u()).unwrap_or(0)
}
fn prefixed(prefix: u8, id: &[u8]) -> Vec<u8> {
    [&[prefix], id].concat()
}
/// The most rows of one `many`.
const MANY: u64 = 1 << 20;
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
            vec![beside(from.clone()), beside(prefixed(b'r', &fact.id)), beside(prefixed(b'q', &fact.id)), row(bytes(&args, 1), to)]
        }
        "set" | "del" | "cap" => one(How::Write),
        "offer" => one(How::Add),
        "get" | "look" => one(How::Read),
        "chase" => one(How::Fixed),
        "put" | "empty" => vec![row(NOTES.as_bytes().to_vec(), How::Write)],
        "judge" if args.len() > 2 => vec![row(bytes(&args, 2), How::Read)],
        "signed" | "unnamed" if args.len() > 3 => vec![row(bytes(&args, 3), How::Read)],
        "own" if args.len() > 3 => vec![row(bytes(&args, 3), How::Write)],
        "bad" | "keep" | "spin" if args.len() > 3 => vec![row(bytes(&args, 3), How::Write)],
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
/// The most fuel a payload can take, in 10,000 instructions.
fn count(payload: &[u8]) -> u64 {
    let extra = match op(payload) {
        Some((word, args)) => match &*word {
            "pay" | "give" => 900,
            "set" | "offer" | "del" | "cap" | "get" | "put" | "empty" | "chase" | "keep" | "signed" | "unnamed" => 900,
            "many" => 900 + 200 * number(&args, 1).min(MANY),
            "spin" | "walk" => return number(&args, 0),
            "judge" => 250_000,
            "look" => return number(&args, 3),
            "all" => 8_000,
            "ask" => number(&args, 2).div_ceil(10_000) + 100 + bytes(&args, 3).len() as u64 / 10,
            "bad" if matches!(args.get(1).and_then(|v| v.t()), Some("memory")) => 1_000 + number(&args, 2).saturating_mul(1_000),
            "bad" => 1_000,
            _ => 900,
        },
        None => 900,
    };
    100u64.saturating_add(payload.len() as u64 / 10).saturating_add(extra)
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

/// What stands in the tree for the bytes of a row.
fn value(row: &[u8]) -> V {
    match (row.first(), row.len()) {
        (Some(0xc0), 33) => V::T(row[1..].iter().fold("cas:sha256-".into(), |text, byte| format!("{text}{byte:02x}"))),
        _ => V::B(row.into()),
    }
}
fn row(value: &[u8]) -> Vec<u8> {
    match V::read(value) {
        Some(V::U(n)) => n.to_le_bytes().into(),
        Some(V::B(bytes)) => bytes,
        Some(V::T(text)) => text.into_bytes(),
        Some(V::Other(number)) => number,
        _ => Vec::new(),
    }
}
/// The amount of this name, or else the row.
fn get(topic: Topic, key: &[u8]) -> Option<Vec<u8>> {
    topic.get(&money(key)).or_else(|| topic.get(&[Step::Bytes(key)])).map(|value| row(&value))
}
/// Only the row.
fn plain(topic: Topic, key: &[u8]) -> Vec<u8> {
    topic.get(&[Step::Bytes(key)]).map_or(Vec::new(), |value| row(&value))
}
/// 8 bytes are an amount, all else is a row.
fn set(topic: Topic, key: &[u8], row: &[u8]) {
    match row.try_into() {
        Ok(amount) => {
            topic.get(&money(key));
            pays(topic, key, u64::from_le_bytes(amount));
        }
        Err(_) => topic.set(&[Step::Bytes(key)], &value(row).bytes()),
    }
}
/// Writes an amount that it has read.
fn pays(topic: Topic, key: &[u8], amount: u64) {
    topic.set(&money(key), &V::U(amount).bytes());
}
fn has(topic: Topic, key: &[u8]) -> u64 {
    balance(topic.get(&money(key)).map(|value| row(&value)))
}
fn balance(row: Option<Vec<u8>>) -> u64 {
    row.as_ref().and_then(|v| v.get(..8)).map_or(0, |v| u64::from_le_bytes(v.try_into().unwrap()))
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


fn misbehave(fact: &Fact, when: &str) -> Res<()> {
    let Some((word, args)) = op(&fact.payload) else { return Ok(()) };
    if word != "bad" || args.first().and_then(|v| v.t()) != Some(when) {
        return Ok(());
    }
    break_off(args.get(1).and_then(|v| v.t()).unwrap_or(""), number(&args, 2))
}
fn break_off(what: &str, n: u64) -> Res<()> {
    let here = || Topic::named("t0");
    match what {
        "trap" => panic!(),
        "spin" => drop(spin(if n == 0 { u64::MAX } else { n })),
        "deep" => drop(deep(if n == 0 { u64::MAX } else { n })),
        // n MiB; there is no way back from too much
        "memory" => drop(core::hint::black_box(vec![1u8; (n as usize) << 20])),
        "garbage" => return Err(Stop::Say(V::B(vec![0xff, 0x00]))),
        "unknown" => return Err(Stop::Say(message("judged", [("extra", V::U(1))]))),
        "huge" => return Err(Stop::Say(V::U(0xffff_ffff))),
        "outside" => return Err(Stop::Say(V::U(0xffff_0000 << 32 | 1000))),
        "stranger" => drop(Topic::named("nobody")),
        "number" => drop(Topic(99).has(&[])),
        "path" => words::raw_get(0, &[1, 0, 0, 0, 1, 0, 0, 0, 9]),
        "pointer" => words::raw_get(0, unsafe { core::slice::from_raw_parts(0xffff_0000 as *const u8, 1000) }),
        "value" => here().set(&[Step::Text("x")], &[0x18, 0x01]),
        "whole" => here().set(&[], &[0xa0]),
        "below" => here().set(&[Step::Bytes(b"row"), Step::Text("x")], &[1]),
        "map" => here().add(&money(b"x"), &[0xa0]),
        // Each writes an amount as none may be written
        "plain" => here().add(&[Step::Bytes(b"x")], &[1]),
        "text" => {
            here().get(&money(b"x"));
            here().set(&money(b"x"), &[0x61, b'x'])
        }
        "negative" => here().add(&money(b"x"), &[0x20]),
        "offered" => here().offer(&money(b"x"), &[1]),
        "undeclared" => here().add(&amount("other", b"x"), &[1]),
        "unread" => here().set(&money(b"p1"), &[1]),
        "dropped" => here().cut(&money(b"p1")),
        "since" => {
            here().get(&money(b"p1"));
            here().add(&money(b"p1"), &[1]);
            here().set(&money(b"p1"), &[1])
        }
        "table" => here().cut(&[Step::Table(table(0))]),
        "tableset" => here().set(&[Step::Table(table(0))], &[0xa0]),
        "tableget" => drop(here().get(&[Step::Table(table(0))])),
        "topicget" => drop(here().get(&[])),
        // An amount is the last step, and stands in a table
        "alone" => words::raw_get(0, &[1, 0, 0, 0, 3, 0, 0, 0, 4, 2, 9]),
        "beyond" => drop(here().get(&[Step::Table(table(0)), Step::Amount(b"x"), Step::Amount(b"y")])),
        "within" => drop(here().get(&[Step::Table(table(0)), Step::Bytes(b"x")])),
        _ => {}
    }
    Ok(())
}

fn answer(input: &[u8]) -> Res<V> {
    let m = V::read(input).ok_or(MESSAGE)?;
    let kind = m.get("kind").and_then(|k| k.t()).ok_or(MESSAGE)?;
    if kind == "about" {
        return Ok(message("about", [
            ("interfaces", V::L(vec![V::T("fixture/read/1".into()), V::T("fixture/rows/1".into())])),
            ("amounts", V::L(vec![V::T(table(0).into())])),
            ("adopts", V::L([(SAME, "same", ""), (CONVERTS, "converts", table(1))].map(|(of, how, moves)| {
                let moves = (!moves.is_empty()).then(|| ("moves", V::L(vec![V::T(moves.into())])));
                map([("module", V::B(of().to_vec())), ("how", V::T(how.into()))].into_iter().chain(moves))
            }).into())),
        ].into_iter().chain(below::about())));
    }
    let split = split(&config(&m)?);
    for name in ["log", "module", "creator"] {
        m.get("place").and_then(|p| p.get(name)).and_then(|v| v.digest()).ok_or(MESSAGE)?;
    }
    let part = |of: &V, name| of.get(name).and_then(|b| b.b()).map(|b| b.to_vec()).ok_or(MESSAGE);
    match kind {
        "bound" => {
            let fact = Fact { at_ms: 0, id: Vec::new(), payload: part(&m, "payload")?, seal: part(&m, "seal")? };
            misbehave(&fact, "bound")?;
            let how = |h: How| match h { How::Read => "read", How::Fixed => "fixed", How::Write => "write", How::Spend => "spend", How::Add => "add" };
            let all = below::all(&fact.payload);
            let uses = all.as_ref().map_or_else(|| uses(&fact, split), |all| all.uses()).into_iter().map(|(name, h)| {
                    let turn = Some(turn(&fact, split, &name)).filter(|turn| *turn > 0).map(V::U);
                    V::L([V::T(name), V::T(how(h).into())].into_iter().chain(turn).collect())
                })
                .collect();
            let signers = V::L(signers(&fact.payload).into_iter().map(V::B).collect());
            Ok(message("bound", [("fuel", V::U(count(&fact.payload))), ("uses", V::L(uses)), ("signers", signers)].into_iter().chain(entry(&fact).map(|e| ("entry", e))).chain(all.and_then(|all| all.asks()).map(|asks| ("asks", asks)))))
        }
        "admit" | "run" | "settle" => {
            let f = m.get("fact").ok_or(MESSAGE)?;
            let fact = Fact { at_ms: f.get("atMs").and_then(|t| t.u()).ok_or(MESSAGE)?, id: part(f, "id")?, payload: part(f, "payload")?, seal: part(f, "seal")? };
            match below::all(&fact.payload) {
                Some(all) => all.answer(kind, &m, &fact),
                None if kind == "admit" => Ok(message("admitted", [])),
                // It has the last word, and says what its work said
                None if kind == "settle" => {
                    let ran = m.get("ran").and_then(|r| r.get("answer")).cloned().ok_or(MESSAGE)?;
                    Ok(message("judged", [("code", V::T("accepted".into())), ("stage", V::T("rules".into())), ("answer", ran)]))
                }
                None => run(&fact, split),
            }
        }
        "start" => start(&part(&m, "genesis")?, split),
        "query" => {
            // How often a function of `below.rs` counted, in the topic that is given
            if m.get("interface").and_then(|i| i.t()) == Some("fixture/count/1") {
                let ask = part(&m, "ask")?;
                return Ok(message("answer", [("bytes", V::B(get(Topic(0), &ask).unwrap_or_default()))]));
            }
            if m.get("interface").and_then(|i| i.t()) != Some("fixture/read/1") {
                return Err(Stop::Fault("interface"));
            }
            let ask = part(&m, "ask")?;
            Ok(message("answer", [("bytes", V::B(get(Topic::named(&topic(&ask, split)), &ask).unwrap_or_default()))]))
        }
        "changes" => changes(&m),
        "adopt" => adopt(&m),
        _ => Err(MESSAGE),
    }
}

fn run(f: &Fact, split: u64) -> Res<V> {
    misbehave(f, "run")?;
    let named: Vec<(Topic, Vec<u8>)> = names(f, split).into_iter().map(|(name, key, _)| (Topic::named(&name), key)).collect();
    let (mut code, mut answer) = ("accepted", Vec::new());
    match op(&f.payload) {
        None => code = "malformed",
        Some((word, args)) => match &*word {
            "pay" | "give" => {
                let (amount, [from, receipt, mark, to]) = (number(&args, 2), [0, 1, 2, 3].map(|n| (named[n].0, &named[n].1[..])));
                // All that it will look at, so that a device without it fetches it at once
                from.0.soon(&money(from.1));
                [receipt, mark].iter().for_each(|(topic, key)| topic.soon(&[Step::Bytes(key)]));
                if word == "pay" {
                    to.0.soon(&money(to.1));
                }
                let has = has(from.0, from.1);
                if mark.0.has(&[Step::Bytes(mark.1)]) {
                    code = "again";
                } else if has < amount {
                    code = "short";
                    if has > 0 {
                        pays(from.0, from.1, has - 1);
                    }
                } else {
                    pays(from.0, from.1, has - amount);
                    if word == "give" {
                        to.0.add(&money(to.1), &V::U(amount).bytes());
                    } else {
                        let had = self::has(to.0, to.1);
                        pays(to.0, to.1, had + amount);
                    }
                    set(receipt.0, receipt.1, &[&f.id[..], &amount.to_le_bytes()].concat());
                    set(mark.0, mark.1, &f.id);
                }
            }
            "set" => set(named[0].0, &named[0].1, &bytes(&args, 1)),
            "cap" => {
                let (topic, at) = (named[0].0, money(&named[0].1));
                let [most, amount] = [1, 2].map(|n| args.get(n).unwrap_or(&V::Null).bytes());
                if topic.at_most(&at, &most) {
                    topic.add(&at, &amount);
                } else {
                    code = "full";
                }
            }
            "many" => {
                for (topic, key) in &named {
                    let had = has(*topic, key);
                    pays(*topic, key, had + 1);
                }
            }
            "offer" => named[0].0.offer(&[Step::Bytes(&named[0].1)], &value(&bytes(&args, 1)).bytes()),
            "until" if f.at_ms > number(&args, 0) => code = "late",
            "put" => named[0].0.set(&[Step::Text(NOTES), Step::Bytes(&bytes(&args, 0))], &V::B(bytes(&args, 1)).bytes()),
            "empty" => named[0].0.cut(&[Step::Text(NOTES)]),
            "del" => {
                let (topic, key) = (named[0].0, &named[0].1);
                let found = [&money(key)[..], &[Step::Bytes(key)]].into_iter().filter(|at| topic.get(at).is_some()).map(|at| topic.cut(at)).count();
                code = if found > 0 { "accepted" } else { "absent" };
            }
            "get" => answer = get(named[0].0, &named[0].1).unwrap_or_default(),
            "look" => {
                let (topic, notes) = (named[0].0, [Step::Text(NOTES)]);
                let n = match args[1].t() {
                    Some("size") => topic.size(&[Step::Bytes(&named[0].1)]) as usize,
                    Some("list") => topic.list(&notes, number(&args, 2) as u32, &[]).map_or(0, |all| all.len()),
                    _ => topic.get(&notes).map_or(0, |all| all.len()),
                };
                answer = (n as u64).to_le_bytes().into();
            }
            "chase" => {
                let next = plain(named[0].0, &named[0].1);
                // Where a row leads is not known from the bytes
                if topic(&next, split) == topic(&named[0].1, split) {
                    answer = get(named[0].0, &next).unwrap_or_default();
                } else {
                    code = "not_named";
                }
            }
            "signed" | "unnamed" => code = if words::signed(&bytes(&args, 0), &bytes(&args, 1), &bytes(&args, 2)) { "accepted" } else { "signature" },
            "declared" => code = if words::declared(&bytes(&args, 0)) { "accepted" } else { "undeclared" },
            "judge" => match words::verdict(&bytes(&args, 0), &bytes(&args, 1)) {
                Some(said) => answer = said,
                None => code = "no_verdict",
            },
            "ask" => match words::ask(&bytes(&args, 3), &bytes(&args, 1), number(&args, 2)) {
                Some(said) => answer = said,
                None => code = "no_answer",
            },
            "own" if entry(f).is_none() => code = "seal",
            "walk" => answer = walk(number(&args, 1)).to_le_bytes().into(),
            "spin" => {
                let _ = spin(number(&args, 1));
                if let Some((topic, key)) = named.first() {
                    answer = get(*topic, key).unwrap_or_default();
                    set(*topic, key, b"spun");
                }
            }
            "keep" => {
                let calls = unsafe {
                    CALLS += 1;
                    core::ptr::read_volatile(&CALLS)
                };
                // And in memory that wasn't there before
                let more = vec![calls as u8; (number(&args, 0) as usize) << 16];
                answer = [&calls.to_le_bytes()[..], &(core::arch::wasm32::memory_size(0) as u64).to_le_bytes(), &more[..more.len().min(1)]].concat();
                if let Some((topic, key)) = named.first() {
                    answer.extend(get(*topic, key).unwrap_or_default());
                }
            }
            "bad" => {
                if let Some((topic, key)) = named.first() {
                    get(*topic, key);
                    set(*topic, key, b"half done");
                }
                misbehave(f, "late")?;
            }
            _ => {}
        },
    }
    Ok(message("judged", [("code", V::T(code.into())), ("stage", V::T("rules".into())), ("answer", V::B(answer))]))
}

fn start(genesis: &[u8], split: u64) -> Res<V> {
    let genesis = V::read(genesis);
    if let Some(V::M(_)) = genesis.as_ref() {
        let g = genesis.as_ref().unwrap();
        if let Some(own) = g.get("own").and_then(|v| v.l()) {
            let topic = Topic::named("");
            for r in own {
                let r = r.l().ok_or(MESSAGE)?;
                set(topic, &bytes(r, 0), &bytes(r, 1));
            }
        }
        if let Some(rows) = g.get("rows").and_then(|v| v.l()) {
            let mut by: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();
            for r in rows {
                let r = r.l().ok_or(MESSAGE)?;
                by.entry(topic(&bytes(r, 0), split)).or_default().insert(bytes(r, 0), bytes(r, 1));
            }
            for (name, rows) in by {
                let topic = Topic::named(&name);
                rows.iter().for_each(|(key, row)| set(topic, key, row));
            }
        }
        let begins = g.get("begins").map(|b| ("begins", b.clone()));
        return Ok(message("done", begins));
    }
    let Some(rows) = genesis.as_ref().and_then(|g| g.l()) else {
        return Ok(message("refused", [("code", V::T("genesis".into()))]));
    };
    let mut by: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();
    for r in rows {
        let r = r.l().ok_or(MESSAGE)?;
        by.entry(topic(&bytes(r, 0), split)).or_default().insert(bytes(r, 0), bytes(r, 1));
    }
    for (name, rows) in by {
        let topic = Topic::named(&name);
        rows.iter().for_each(|(key, row)| set(topic, key, row));
    }
    Ok(message("done", []))
}

/// First the rows, then the notes, then the amounts, which are rows to whoever asks. The place to go on is which of them, and the last step.
fn changes(m: &V) -> Res<V> {
    if m.get("interface").and_then(|i| i.t()) != Some("fixture/rows/1") {
        return Err(Stop::Fault("interface"));
    }
    let (now, was, notes) = (Topic(0), Topic(1), [Step::Text(NOTES)]);
    let at = m.get("at").and_then(|at| at.b()).unwrap_or(&[0]);
    let amounts = [Step::Table(table(0))];
    let (table, path) = match at[0] { 0 => ("rows", &notes[..0]), 1 => (NOTES, &notes[..]), _ => ("rows", &amounts[..]) };
    let emptied = m.get("at").is_none() && was.has(&notes) && !now.has(&notes);
    let steps = if at[0] == 1 && !now.has(&notes) { Vec::new() } else { words::differ(path, PART, &at[1..]) };
    let mut rows = Vec::new();
    for step in &steps {
        // The table itself is no row
        let ([2, name @ ..] | [4, 2, name @ ..]) = &step[..] else { continue };
        let labels = V::M([(cbor::Name("first".into()), V::L(vec![V::B(name.iter().take(1).copied().collect())]))].into());
        let found = if table == NOTES { now.get(&[path, &[Step::Bytes(name)]].concat()).map(|value| row(&value)) } else { get(now, name) };
        let value = found.map(|row| ("value", V::B(row)));
        rows.push(map([("table", V::T(table.into())), ("key", V::B(name.into())), ("labels", labels)].into_iter().chain(value)));
    }
    let next = match steps.last() {
        Some(last) if steps.len() == PART as usize => Some([&at[..1], last].concat()),
        _ if at[0] < 2 => Some(vec![at[0] + 1]),
        _ => None,
    };
    let emptied = emptied.then(|| ("emptied", V::L(vec![V::T(NOTES.into())])));
    Ok(message("rows", [("rows", V::L(rows))].into_iter().chain(emptied).chain(next.map(|next| ("next", V::B(next))))))
}

/// Writes behind each row under which config it was. Then it moves the amounts of the table that it doesn't have: those whose key begins with `+` are added to the one without it.
fn adopt(m: &V) -> Res<V> {
    let was = m.get("was").and_then(|w| w.b()).ok_or(MESSAGE)?;
    let from = m.get("from").and_then(|f| f.b()).ok_or(MESSAGE)?;
    let so = m.get("so");
    let what = match from.first() {
        _ if from == CONVERTS() => "",
        Some(0x44) => "trap",
        Some(0x45) => "spin",
        Some(0x46) => "garbage",
        Some(0x47) => "memory",
        Some(0x49) => "stay",
        _ => return Ok(message("refused", [("code", V::T("unknown".into()))])),
    };
    // It behaves for a while, so that the topic is half done
    if so.is_some() {
        break_off(what, if what == "memory" { 100 } else { 0 })?;
    }
    let (now, before) = (Topic(0), Topic(1));
    let at = so.map_or(Some(&[][..]), |so| so.get("at").and_then(|at| at.b())).ok_or(MESSAGE)?;
    let parts = |size: i64| (size.max(0) as u64).div_ceil(STEP as u64);
    let (old, all) = (Step::Table(table(1)), parts(before.size(&[]).max(1)));
    let moving = if table(1).is_empty() { 0 } else { parts(before.size(&[old])) };
    let left = match so.and_then(|so| so.get("left")).and_then(|l| l.u()) {
        Some(left) => left - (what != "stay") as u64,
        None => all + moving - 1,
    };
    let next = |at: &[u8]| (left > 0).then(|| ("next", map([("at", V::B(at.into())), ("left", V::U(left))])));
    if left < moving {
        for step in now.list(&[old], STEP, &[]).unwrap_or_default() {
            // It forgets this one
            if &step[2..] == b"left" {
                continue;
            }
            now.shift(&[old, Step::Amount(&step[2..])], &money(step[2..].strip_prefix(b"+").unwrap_or(&step[2..])));
        }
        return Ok(message("adopted", next(at)));
    }
    let steps = now.list(&[], STEP, at).unwrap_or_default();
    for step in &steps {
        let (2, key) = (step[0], &step[1..]) else { continue };
        if key == b"no" {
            return Ok(message("refused", [("code", V::T("row".into()))]));
        }
        // It makes something else of an amount
        if key == b"mint" {
            now.add(&money(b"p1"), &[1]);
        }
        if key == b"melt" && now.get(&money(b"p1")).is_some() {
            now.cut(&money(b"p1"));
        }
        set(now, key, &[&plain(now, key), was].concat());
    }
    Ok(message("adopted", next(steps.last().map_or(at, |last| &last[..]))))
}
