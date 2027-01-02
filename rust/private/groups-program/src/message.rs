//! What the runner asks, and what it is answered (docs/BATCH_PROGRAMS.md, "The messages").
//!
//! Three things can be asked of the state, each in canonical CBOR:
//!
//! | Interface | Asked | Answered |
//! |---|---|---|
//! | `groups/read/1` | `[table, key, …]`, as the table in lib.rs has them | the row, or nothing |
//! | `groups/all/1` | null | the ids of all requests: those with named seats, then those with drawn ones |
//! | `groups/config/1` | null | the config of the domain, as it was bound (lib.rs). So a host reckons when a try's time is up by the numbers that the program goes by |
use crate::cbor::{decode, encode, map, Parts, Val};
use crate::entry::Entry;
use crate::fold::{run, Ctx, Fact, MOST_OF_ALL};
use crate::state::{State, Step};
use crate::{work, MALFORMED};

/// What the program calls its topic.
pub const TOPIC: &str = "groups";
const READ: &str = "groups/read/1";
const ALL: &str = "groups/all/1";
const CONFIG: &str = "groups/config/1";
/// Each with how many keys lead to a row of it.
const TABLES: [(&str, usize); 31] = [
    ("run", 1), ("keys", 1), ("past", 1), ("count", 1), ("seat", 1), ("request", 2), ("dealt", 2), ("words", 2), ("given", 2), ("stand", 1), ("chain", 1), ("person", 1), ("barred", 1), ("pass", 2), ("call", 2), ("last", 1), ("seed", 1), ("group", 1), ("queue", 1),
    ("basis", 1), ("outputs", 1), ("sits", 2), ("sealing", 2), ("whose", 2), ("shared", 2), ("halts", 1), ("told", 2), ("word", 2), ("found", 2), ("took", 2), ("renewed", 3),
];

/// Ends a call without an answer. The runner's own fault, or the config's.
struct Fault(&'static str);
const MESSAGE: Fault = Fault("message");

/// A field that has to be there and of its kind.
fn field<T>(m: &Parts, name: &str, of: fn(Val) -> Option<T>) -> Result<T, Fault> {
    m.value(name).and_then(of).ok_or(MESSAGE)
}

/// The answer to a message. `state` is asked only where the message is about one.
pub fn answer(message: &[u8], state: &mut dyn State) -> Vec<u8> {
    let said = said(message, state).unwrap_or_else(|Fault(code)| map(vec![("kind", "fault".into()), ("code", code.into())]));
    encode(&said)
}
fn said(message: &[u8], state: &mut dyn State) -> Result<Val, Fault> {
    let m = Parts::of(message).ok_or(MESSAGE)?;
    let kind = field(&m, "kind", Val::text)?;
    if kind == "about" {
        return Ok(map(vec![("kind", "about".into()), ("interfaces", Val::Array(vec![READ.into(), ALL.into(), CONFIG.into()])), ("adopts", Val::Array(Vec::new()))]));
    }
    let config = field(&m, "config", Val::bytes)?;
    let place = m.raw("place").and_then(Parts::of).ok_or(MESSAGE)?;
    let ctx = Ctx::new(&config, field(&place, "log", Val::id)?, field(&place, "domain", Val::text)?).ok_or(Fault("config"))?;
    match &kind[..] {
        "bound" => {
            let payload = field(&m, "payload", Val::bytes)?;
            let (fuel, uses) = match Entry::decode(&payload) {
                Some(entry) => (work::most(config.len(), payload.len(), &entry), vec![Val::Array(vec![TOPIC.into(), "write".into()])]),
                None => (work::reading(config.len(), payload.len()), Vec::new()),
            };
            Ok(map(vec![("kind", "bound".into()), ("fuel", fuel.into()), ("uses", uses.into()), ("signers", Val::Array(Vec::new()))]))
        }
        // All that it is told lies in its config
        "start" => Ok(match decode(&field(&m, "genesis", Val::bytes)?) {
            Some(Val::Map(fields)) if fields.is_empty() => map(vec![("kind", "done".into())]),
            _ => map(vec![("kind", "refused".into()), ("code", "genesis".into())]),
        }),
        "run" => {
            let f = m.raw("fact").and_then(Parts::of).ok_or(MESSAGE)?;
            let author = match f.raw("author") {
                Some(_) => Some(field(&f, "author", Val::id)?),
                None => None,
            };
            let (at_ms, payload) = (field(&f, "atMs", Val::uint)?, field(&f, "payload", Val::bytes)?);
            let result = run(&ctx, &*state, &Fact { author, at_ms, payload: &payload, shown: f.raw("shown").unwrap_or_default() });
            let code = match &result {
                Ok(writes) => {
                    writes.apply(state);
                    "accepted"
                }
                Err(no) => no.0,
            };
            let mut out = vec![("kind", "judged".into()), ("code", code.into()), ("stage", "rules".into()), ("answer", Val::Bytes(Vec::new()))];
            if result == Err(MALFORMED) {
                out.push(("lasts", Val::Bool(true)));
            }
            Ok(map(out))
        }
        "query" => {
            let (name, ask) = (field(&m, "interface", Val::text)?, field(&m, "ask", Val::bytes)?);
            let bytes = match &name[..] {
                READ => read(&ask, state).unwrap_or_default(),
                ALL => encode(&Val::Array(["run", "group"].iter().flat_map(|table| state.keys(&[Step::Text(table)], MOST_OF_ALL as u32)).map(Val::Bytes).collect())),
                CONFIG => config,
                _ => return Err(Fault("interface")),
            };
            Ok(map(vec![("kind", "answer".into()), ("bytes", Val::Bytes(bytes))]))
        }
        "changes" => Err(Fault("interface")),
        _ => Err(MESSAGE),
    }
}

fn read(ask: &[u8], state: &dyn State) -> Option<Vec<u8>> {
    let mut list = decode(ask)?.array()?.into_iter();
    let table = list.next()?.text()?;
    let (name, keys) = TABLES.into_iter().find(|(name, _)| *name == table)?;
    let mut path = vec![Step::Text(name)];
    for key in list {
        path.push(Step::Bytes(key.bytes()?));
    }
    // A table or a part of one isn't a row, and may be as large as it likes
    if path.len() != 1 + keys { None } else { state.get(&path) }
}
