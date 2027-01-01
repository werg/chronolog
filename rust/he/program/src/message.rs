//! What the runner asks, and what it is answered (docs/BATCH_PROGRAMS.md, "The messages").
//!
//! Three things can be asked of the state, each in canonical CBOR (`HeState` in packages/he/src/state.ts asks them):
//!
//! | Interface | Asked | Answered |
//! |---|---|---|
//! | `he/read/1` | `[table, key]` of §12.3 | the row, or nothing |
//! | `he/ceremony/1` | the number of an epoch | null, or `{phase, convicted, checked, next, slots, complaints, lacks}` |
//! | `he/settled/1` | `[name, kind]` with a kid, lid or jobRef | null if it was not taken in, or what is settled of each of its tallies, null where nothing is |
//!
//! `slots` has for each subset `[dealer, deal, commitment]`, or `[dealer]` for whose turn it is, or nothing if nobody is left. A complaint is `[dealer, deal, to, who passed]`,
//! a lack `[seat, ranks]`. A seat knows from this and the rows all that it has to do next, and keeps no state of its own but its seeds.
use crate::entry::Entry;
use crate::fold::{reader, run, Ctx, Fact, Kind};
use crate::state::{at, State};
use crate::subject::Phase;
use crate::tally::seats;
use crate::{work, MALFORMED};
use chronolog_he::codec::{decode, encode, map, Val};

/// What the program calls its topic.
pub const TOPIC: &str = "he";
const READ: &str = "he/read/1";
const CEREMONY: &str = "he/ceremony/1";
const SETTLED: &str = "he/settled/1";
/// The tables of §12.3.
const ROWS: [&str; 11] = ["epoch", "failed", "convicted", "root", "key", "label", "open", "result", "values", "refused", "dissent"];

/// Ends a call without an answer. The runner's own fault, or the config's.
struct Fault(&'static str);
const MESSAGE: Fault = Fault("message");

/// The fields of a map with their bytes as they stand. What other logs showed beside an entry may be nested deeper and have longer numbers than any record here, and is none of
/// this program's business, so nothing is read before somebody asks for it.
struct Parts<'a>(Vec<(&'a str, &'a [u8])>);
impl<'a> Parts<'a> {
    fn of(b: &'a [u8]) -> Option<Self> {
        let (5, count, size) = head(b, 0)? else { return None };
        let (mut place, mut all) = (size, Vec::new());
        for _ in 0..count {
            let from = place;
            place = end(b, from)?;
            let (3, _, size) = head(b, from)? else { return None };
            let name = core::str::from_utf8(&b[from + size..place]).ok()?;
            let from = place;
            place = end(b, from)?;
            all.push((name, &b[from..place]));
        }
        (place == b.len()).then_some(Parts(all))
    }
    fn raw(&self, name: &str) -> Result<&'a [u8], Fault> {
        self.maybe(name).ok_or(MESSAGE)
    }
    fn maybe(&self, name: &str) -> Option<&'a [u8]> {
        self.0.iter().find(|(n, _)| *n == name).map(|(_, b)| *b)
    }
    fn map(&self, name: &str) -> Result<Parts<'a>, Fault> {
        Parts::of(self.raw(name)?).ok_or(MESSAGE)
    }
    fn value(&self, name: &str) -> Result<Val<'a>, Fault> {
        decode(self.raw(name)?).map_err(|_| MESSAGE)
    }
    fn bytes(&self, name: &str) -> Result<Vec<u8>, Fault> {
        Ok(self.value(name)?.bytes().map_err(|_| MESSAGE)?.into_owned())
    }
    fn hash(&self, name: &str) -> Result<[u8; 32], Fault> {
        self.value(name)?.fixed().map_err(|_| MESSAGE)
    }
    fn text(&self, name: &str) -> Result<String, Fault> {
        self.value(name)?.text().map_err(|_| MESSAGE)
    }
}
fn head(b: &[u8], at: usize) -> Option<(u8, u64, usize)> {
    chronolog_tree::cbor::head(b, at).ok()
}
/// Where the item at `at` ends.
fn end(b: &[u8], at: usize) -> Option<usize> {
    let (mut place, mut left) = (at, 1u64);
    while left > 0 {
        let (major, n, size) = head(b, place)?;
        place += size;
        left -= 1;
        // Each item has a byte at least
        let more = match major {
            2 | 3 => {
                place = place.checked_add(usize::try_from(n).ok()?)?;
                0
            }
            4 => n,
            5 => n.checked_mul(2)?,
            6 => 1,
            _ => 0,
        };
        if place > b.len() || more > (b.len() - place) as u64 {
            return None;
        }
        left += more;
    }
    Some(place)
}

/// The answer to a message. `state` is asked only where the message is about one.
pub fn answer(message: &[u8], state: &mut dyn State) -> Vec<u8> {
    let said = said(message, state).unwrap_or_else(|Fault(code)| map(vec![("kind", "fault".into()), ("code", code.into())]));
    encode(&said)
}
fn said(message: &[u8], state: &mut dyn State) -> Result<Val<'static>, Fault> {
    let m = Parts::of(message).ok_or(MESSAGE)?;
    let kind = m.text("kind")?;
    if kind == "about" {
        return Ok(map(vec![("kind", "about".into()), ("interfaces", Val::Array(vec![READ.into(), CEREMONY.into(), SETTLED.into()])), ("adopts", Val::Array(Vec::new()))]));
    }
    let (place, config) = (m.map("place")?, m.bytes("config")?);
    let ctx = Ctx::new(place.hash("log")?, &place.text("domain")?, &config).map_err(|_| Fault("config"))?;
    match kind.as_str() {
        "bound" => {
            let payload = m.bytes("payload")?;
            let (fuel, uses) = match Entry::decode(&payload) {
                Ok(entry) => (work::most(&ctx, config.len(), payload.len(), &entry), vec![Val::Array(vec![TOPIC.into(), "write".into()])]),
                Err(_) => (work::reading(config.len(), payload.len()), Vec::new()),
            };
            Ok(map(vec![("kind", "bound".into()), ("fuel", fuel.into()), ("uses", uses.into()), ("signers", Val::Array(Vec::new()))]))
        }
        // All that it is told lies in its config
        "start" => Ok(match decode(&m.bytes("genesis")?) {
            Ok(Val::Map(fields)) if fields.is_empty() => map(vec![("kind", "done".into())]),
            _ => map(vec![("kind", "refused".into()), ("code", "genesis".into())]),
        }),
        "run" => {
            let f = m.map("fact")?;
            let author = f.maybe("author").map(|_| f.hash("author")).transpose()?;
            let at_ms = f.value("atMs")?.uint().map_err(|_| MESSAGE)?;
            let result = run(&ctx, &*state, &Fact { author, at_ms, payload: &f.bytes("payload")? });
            let code = match &result {
                Ok(writes) => {
                    writes.apply(state);
                    "accepted"
                }
                Err(no) => no.0,
            };
            let mut out = vec![("kind", "judged".into()), ("code", code.into()), ("stage", "rules".into()), ("answer", Vec::<u8>::new().into())];
            if result == Err(MALFORMED) {
                out.push(("lasts", Val::Bool(true)));
            }
            Ok(map(out))
        }
        "query" => {
            let (name, ask) = (m.text("interface")?, m.bytes("ask")?);
            let bytes = match name.as_str() {
                READ => read(&ask, state),
                CEREMONY => decode(&ask).and_then(Val::uint).ok().map(|number| ceremony(&ctx, number, state)),
                SETTLED => settled(&ctx, &ask, state),
                _ => return Err(Fault("interface")),
            };
            Ok(map(vec![("kind", "answer".into()), ("bytes", bytes.unwrap_or_default().into())]))
        }
        "changes" => Err(Fault("interface")),
        _ => Err(MESSAGE),
    }
}

fn read(ask: &[u8], state: &dyn State) -> Option<Vec<u8>> {
    let (table, key) = decode(ask).ok()?.pair().ok()?;
    let table = table.text().ok()?;
    let table = ROWS.into_iter().find(|t| *t == table)?;
    state.get(&at(table, key.bytes().ok()?.into_owned()))
}

fn numbers<T: Into<Val<'static>>>(all: impl IntoIterator<Item = T>) -> Val<'static> {
    Val::Array(all.into_iter().map(Into::into).collect())
}
fn ceremony(ctx: &Ctx, number: u64, state: &dyn State) -> Vec<u8> {
    let f = reader(ctx, state);
    let Some(c) = f.ceremony(number) else { return encode(&Val::Null) };
    let phase = match c.epoch.phase {
        Phase::Dealing => "dealing",
        Phase::Ready => "ready",
        Phase::Failed => "failed",
    };
    let slots = c.slots.iter().zip(0u32..).map(|(slot, rank)| {
        Val::Array(match &slot.dealt {
            Some(d) => vec![d.dealer.into(), d.deal.into(), (&d.commit).into()],
            None => c.turn(rank).map(Val::from).into_iter().collect(),
        })
    });
    let complaints = c.complaints.iter().map(|o| Val::Array(vec![o.dealer.into(), o.deal.into(), o.to.into(), numbers(seats(o.passes))]));
    let lacks = (0..c.epoch.n()).map(|seat| (seat, f.lacks(number, seat))).filter(|(_, ranks)| !ranks.is_empty());
    encode(&map(vec![
        ("phase", phase.into()),
        ("convicted", numbers(seats(c.epoch.convicted))),
        ("checked", numbers(seats(c.epoch.checked))),
        ("next", numbers(c.epoch.next.iter().copied())),
        ("slots", Val::Array(slots.collect())),
        ("complaints", Val::Array(complaints.collect())),
        ("lacks", Val::Array(lacks.map(|(seat, ranks)| Val::Array(vec![seat.into(), numbers(ranks)])).collect())),
    ]))
}
fn settled(ctx: &Ctx, ask: &[u8], state: &dyn State) -> Option<Vec<u8>> {
    let (name, kind) = decode(ask).ok()?.pair().ok()?;
    let (name, asked) = (name.fixed::<32>().ok()?, kind.text().ok()?);
    let (_, kind) = Kind::ASKED.into_iter().find(|(kind, _)| *kind == asked)?;
    let Some(all) = reader(ctx, state).settled_of(&name, kind) else { return Some(encode(&Val::Null)) };
    Some(encode(&Val::Array(all.iter().map(|d| d.as_ref().map_or(Val::Null, |d| d.into())).collect())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_others_showed_is_passed_over() {
        // {"a": 1, "shown": [[2^64 as a bignum, 1.5], ...nested 40 deep], "z": h'07'}
        let mut b = vec![0xa3, 0x61, b'a', 1, 0x65];
        b.extend(b"shown");
        b.extend([0x82, 0x82, 0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
        b.extend([0x81; 40]);
        b.extend([0xf6, 0x61, b'z', 0x41, 7]);
        let Some(p) = Parts::of(&b) else { panic!("a map") };
        assert_eq!(p.bytes("z").ok(), Some(vec![7]));
        assert_eq!(p.raw("shown").ok().map(<[u8]>::len), Some(22 + 41));
        assert!((1..b.len()).all(|n| Parts::of(&b[..n]).is_none()));
        // A length beyond all memory
        assert!(Parts::of(&[0xa1, 0x61, b'a', 0x9b, 255, 255, 255, 255, 255, 255, 255, 255]).is_none());
    }
}
