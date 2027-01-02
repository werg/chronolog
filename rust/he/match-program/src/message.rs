//! What the runner asks, and what it is answered (docs/BATCH_PROGRAMS.md, "The messages").
//!
//! Two things can be asked of the state, each in canonical CBOR:
//!
//! | Interface | Asked | Answered |
//! |---|---|---|
//! | `match/read/1` | `[table, key, …]`, as the table in lib.rs has them | the row, or nothing |
//! | `match/open/1` | an answerer's id | the ids of its open asks, 1,024 at most |
use crate::cbor::{decode, encode, map, Parts, Val};
use crate::entry::Entry;
use crate::fold::{run, Ctx, Fact, MOST_OPEN};
use crate::state::{State, Step};
use crate::{work, MALFORMED};

/// What the program calls its topic.
pub const TOPIC: &str = "match";
const READ: &str = "match/read/1";
const OPEN: &str = "match/open/1";
/// Each with how many keys a row of it has.
const TABLES: [(&str, usize); 9] = [("offer", 1), ("ask", 1), ("count", 1), ("answer", 1), ("refused", 1), ("used", 2), ("all", 1), ("many", 1), ("mine", 2)];

/// Ends a call without an answer. The runner's own fault, or the config's.
struct Fault(&'static str);
const MESSAGE: Fault = Fault("message");

/// A field that has to be there and of its kind.
fn field<T>(m: &Parts, name: &str, of: fn(Val) -> Option<T>) -> Result<T, Fault> {
    m.value(name).and_then(of).ok_or(MESSAGE)
}
fn inner<'a>(m: &Parts<'a>, name: &str) -> Result<Parts<'a>, Fault> {
    m.raw(name).and_then(Parts::of).ok_or(MESSAGE)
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
        return Ok(map(vec![("kind", "about".into()), ("interfaces", Val::Array(vec![READ.into(), OPEN.into()])), ("adopts", Val::Array(Vec::new()))]));
    }
    let config = field(&m, "config", Val::bytes)?;
    let ctx = Ctx::new(&config).ok_or(Fault("config"))?;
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
            let f = inner(&m, "fact")?;
            let author = match f.raw("author") {
                Some(_) => Some(field(&f, "author", Val::id)?),
                None => None,
            };
            let (at_ms, payload) = (field(&f, "atMs", Val::uint)?, field(&f, "payload", Val::bytes)?);
            let result = run(&ctx, &*state, &Fact { author, at_ms, payload: &payload });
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
                OPEN => match decode(&ask).and_then(Val::id) {
                    Some(answerer) => {
                        let open = state.keys(&[Step::Text("open"), Step::Bytes(answerer.to_vec())], MOST_OPEN as u32);
                        encode(&Val::Array(open.into_iter().map(Val::Bytes).collect()))
                    }
                    None => Vec::new(),
                },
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
    let (name, keys) = TABLES.into_iter().find(|(t, _)| *t == table)?;
    let mut path = vec![Step::Text(name)];
    for key in list {
        path.push(Step::Bytes(key.bytes()?));
    }
    // A part of a table isn't a row
    if path.len() != 1 + keys { None } else { state.get(&path) }
}
