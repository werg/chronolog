//! What the runner asks, and what it is answered (docs/BATCH_PROGRAMS.md, "The messages").
//!
//! Two things can be asked of the state, each in canonical CBOR:
//!
//! | Interface | Asked | Answered |
//! |---|---|---|
//! | `tasks/read/1` | `[table, key, …]`, as the table in lib.rs has them | the row, or nothing |
//! | `tasks/all/1` | null | the ids of all tasks |
use crate::cbor::{decode, encode, map, Parts, Val};
use crate::entry::Entry;
use crate::fold::{run, Ctx, Fact, MOST_OF_ALL};
use crate::state::{State, Step};
use crate::{shown, work, MALFORMED};

/// What the program calls its topic.
pub const TOPIC: &str = "tasks";
const READ: &str = "tasks/read/1";
const ALL: &str = "tasks/all/1";
const TABLES: [&str; 10] = ["task", "record", "past", "count", "serves", "beats", "slot", "acted", "asked", "proved"];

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
        return Ok(map(vec![("kind", "about".into()), ("interfaces", Val::Array(vec![READ.into(), ALL.into()])), ("adopts", Val::Array(Vec::new()))]));
    }
    let (place, config) = (inner(&m, "place")?, field(&m, "config", Val::bytes)?);
    let ctx = Ctx::new(field(&place, "log", Val::id)?, &config).ok_or(Fault("config"))?;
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
            let shown = f.raw("shown").map(shown::read).unwrap_or_default();
            let result = run(&ctx, &*state, &Fact { author, at_ms, payload: &payload, shown });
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
                ALL => encode(&Val::Array(state.keys(&[Step::Text("task")], MOST_OF_ALL as u32).into_iter().map(Val::Bytes).collect())),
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
    let mut path = vec![Step::Text(TABLES.into_iter().find(|t| *t == table)?)];
    for key in list {
        path.push(Step::Bytes(key.bytes()?));
    }
    // A table or a part of one isn't a row, and may be as large as it likes
    let keys = if matches!(&table[..], "task" | "past" | "count" | "serves") { 1 } else { 2 };
    if path.len() != 1 + keys { None } else { state.get(&path) }
}
