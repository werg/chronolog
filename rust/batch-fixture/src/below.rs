//! The part of the program that has others below it. Only a module over whose `ROLE` a test wrote `above` has it.
//!
//! `["all", own, says, asks]`: `own` is what it calls its own topic, `asks` goes into `bound` as it stands. In `says`: `no` and `trap` name the function that says no or
//! breaks off, `changes` goes into what `settle` says, `looks` lists `[topic, key]` that each function reads, and `quiet` keeps a change out of the uses.
//! Each function adds 1 to the amount of its name in the topic. `settle` answers with all that it was told, and with what each function read.
use crate::cbor::{map, message, V};
use crate::words::{Step, Topic};
use crate::{bytes, get, has, op, pays, Fact, How, Res, MESSAGE};
use std::collections::BTreeMap;

static ROLE: [u8; 8] = *b"alone   ";
pub fn is_above() -> bool {
    core::hint::black_box(&ROLE).starts_with(b"above")
}
pub fn about() -> Vec<(&'static str, V)> {
    let texts = |all: &[&str]| V::L(all.iter().map(|t| V::T((*t).into())).collect());
    if is_above() { vec![("functions", texts(&["admit", "run", "settle"])), ("below", texts(&["book", "deal/*"]))] } else { Vec::new() }
}

pub struct All {
    own: String,
    says: V,
    asks: V,
}
pub fn all(payload: &[u8]) -> Option<All> {
    let (word, args) = op(payload)?;
    let [own, says, asks] = &args[..] else { return None };
    (is_above() && word == "all").then(|| All { own: own.t().unwrap_or_default().into(), says: says.clone(), asks: asks.clone() })
}
impl All {
    fn list(&self, name: &str) -> &[V] {
        self.says.get(name).and_then(|l| l.l()).unwrap_or(&[])
    }
    fn is(&self, what: &str, function: &str) -> bool {
        self.says.get(what).and_then(|w| w.t()) == Some(function)
    }
    fn looks(&self) -> impl Iterator<Item = (String, Vec<u8>)> + '_ {
        self.list("looks").iter().filter_map(|l| l.l()).map(|l| (l[0].t().unwrap_or_default().into(), bytes(l, 1)))
    }
    pub fn uses(&self) -> BTreeMap<String, How> {
        let mut uses: BTreeMap<_, _> = self.looks().map(|(topic, _)| (topic, How::Read)).collect();
        if self.says.get("quiet").is_none() {
            uses.extend(self.list("changes").iter().filter_map(|c| Some((c.get("topic")?.t()?.into(), How::Write))));
        }
        uses.insert(self.own.clone(), How::Write);
        uses
    }
    pub fn asks(&self) -> Option<V> {
        self.asks.l().is_some_and(|l| !l.is_empty()).then(|| self.asks.clone())
    }
    pub fn answer(&self, kind: &str, m: &V, fact: &Fact) -> Res<V> {
        let own = Topic::named(&self.own);
        let count = has(own, kind.as_bytes()) + 1;
        pays(own, kind.as_bytes(), count);
        let seen: Vec<V> = self.looks().map(|(topic, key)| get(Topic::named(&topic), &key).map_or(V::Null, V::B)).collect();
        own.set(&[Step::Bytes(&[b"seen ", kind.as_bytes()].concat())], &V::L(seen).bytes());
        if self.is("trap", kind) {
            panic!()
        }
        let judged = |code: &str, answer: Vec<u8>| vec![("code", V::T(code.into())), ("stage", V::T(kind.into())), ("answer", V::B(answer))];
        if self.is("no", kind) {
            return Ok(message("judged", judged("no", Vec::new())));
        }
        let here = |what: &str| V::B([what.as_bytes(), b" ", self.own.as_bytes()].concat());
        match kind {
            "admit" => {
                let each = self.asks.l().ok_or(MESSAGE)?.iter().filter_map(|a| Some(map([("topic", a.get("topic")?.clone()), ("given", V::B(a.get("topic")?.t()?.into()))])));
                let each: Vec<V> = each.collect();
                let each = (!each.is_empty()).then_some(("each", V::L(each)));
                Ok(message("admitted", [("all", here("all")), ("note", here("note"))].into_iter().chain(each)))
            }
            "run" => Ok(message("judged", judged("accepted", b"ran".to_vec()).into_iter().chain([("up", here("ran"))]))),
            _ => {
                let told = ["given", "note", "ran", "below"].iter().filter_map(|name| Some((*name, m.get(name)?.clone())));
                let seen = ["admit", "run", "settle"].iter().map(|kind| own.get(&[Step::Bytes(&[b"seen ", kind.as_bytes()].concat())]).map_or(V::Null, V::B));
                let size = V::U(own.size(&[]) as u64);
                let shown = m.get("fact").and_then(|f| f.get("shown")).map(|shown| ("shown", shown.clone()));
                let answer = map(told.chain(shown).chain([("seen", V::L(seen.collect())), ("size", size), ("id", V::B(fact.id.clone()))])).bytes();
                let changes = self.says.get("changes").map(|c| ("changes", c.clone()));
                Ok(message("judged", judged("accepted", answer).into_iter().chain([("up", here("settled"))]).chain(changes)))
            }
        }
    }
}
