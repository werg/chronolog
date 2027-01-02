//! What is kept of a request and of its tries. How rows are written and changed is the same as in the program `tasks`.
use crate::cbor::Val;
use crate::entry::{done_hash, seat, three, why, Said};
use crate::rules::{Hash, Word, Words};
use crate::Id;

#[path = "../../tasks-program/src/state.rs"]
mod rows;
pub use rows::*;

/// A request as it is kept. What its text says beside this stands in the rows `request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub asker: Id,
    pub seats: [Id; 3],
    pub owners: Vec<Id>,
    pub circuit: Id,
    pub redos: u32,
    /// Which try this is, from 0 on, and when it began.
    pub attempt: u32,
    pub began: u64,
    /// When it had the dealings of all owners.
    pub dealt: Option<u64>,
    /// How many owners have dealt for each try.
    pub deals: Vec<u64>,
    /// The hashes of what the seats give out. There is one list for a request, and it stays.
    pub outputs: Option<[Id; 3]>,
}
fn ids(all: &[Id]) -> Val {
    Val::Array(all.iter().map(Val::from).collect())
}
impl Run {
    pub fn seat_of(&self, who: &Id) -> Option<usize> {
        self.seats.iter().position(|seat| seat == who)
    }
    /// Whether every owner has dealt for this try.
    pub fn all_dealt(&self) -> bool {
        self.deals[self.attempt as usize] == self.owners.len() as u64
    }
    /// `[asker, [seat, …], [owner, …], circuit, redos, attempt, began, dealt or null, [deals, …], null or [hash, …]]`
    pub fn to_val(&self) -> Val {
        Val::Array(vec![
            (&self.asker).into(), ids(&self.seats), ids(&self.owners), (&self.circuit).into(), u64::from(self.redos).into(), u64::from(self.attempt).into(), self.began.into(), self.dealt.into(),
            Val::Array(self.deals.iter().map(|n| (*n).into()).collect()), self.outputs.as_ref().map(|all| ids(all)).into(),
        ])
    }
    pub fn from_val(value: Val) -> Option<Run> {
        let [asker, seats, owners, circuit, redos, attempt, began, dealt, deals, outputs] = value.of()?;
        Some(Run {
            asker: asker.id()?,
            seats: three(seats)?,
            owners: owners.array()?.into_iter().map(Val::id).collect::<Option<_>>()?,
            circuit: circuit.id()?,
            redos: redos.uint()?.try_into().ok()?,
            attempt: attempt.uint()?.try_into().ok()?,
            began: began.uint()?,
            dealt: dealt.maybe().map(|t| t.uint().expect("a time")),
            deals: deals.array()?.into_iter().map(Val::uint).collect::<Option<_>>()?,
            outputs: outputs.maybe().map(|all| three(all).expect("three hashes")),
        })
    }
}

/// What the seats said of one try, in their order.
pub type Sayings = [Option<Said>; 3];
/// `[[null or ["done", hash, hash, hash], ["fail", why] or ["gone", seat], …], null or the seat that both others miss]`
pub fn sayings_to_val(all: &Sayings, missed: Option<u8>) -> Val {
    let one = |said: &Option<Said>| match said {
        None => Val::Null,
        Some(Said::Done([a, b, c])) => Val::Array(vec!["done".into(), a.into(), b.into(), c.into()]),
        Some(Said::Fail(why)) => Val::Array(vec!["fail".into(), (*why).into()]),
        Some(Said::Gone(seat)) => Val::Array(vec!["gone".into(), u64::from(*seat).into()]),
    };
    Val::Array(vec![Val::Array(all.iter().map(one).collect()), missed.map(u64::from).into()])
}
pub fn sayings_from_val(value: Val) -> Option<Sayings> {
    let [all, _] = value.of()?;
    let [a, b, c] = all.of()?;
    Some([said_from(a)?, said_from(b)?, said_from(c)?])
}
fn said_from(value: Val) -> Option<Option<Said>> {
    let Some(value) = value.maybe() else { return Some(None) };
    let mut list = value.array()?;
    if list.len() < 2 {
        return None;
    }
    let name = list.remove(0).text()?;
    Some(Some(match &name[..] {
        "done" => Said::Done(three(Val::Array(list))?),
        "fail" => Said::Fail(why(&list.remove(0).text()?)?),
        _ => Said::Gone(seat(list.remove(0))?),
    }))
}

pub fn hash(id: &Id) -> Hash {
    let half = |part: &[u8]| part.iter().fold(0u128, |n, b| n << 8 | u128::from(*b));
    Hash { high: half(&id[..16]), low: half(&id[16..]) }
}
/// The same as the rules have it.
pub fn words(request: &Id, run: &Run, all: &Sayings) -> Words {
    let [a, b, c] = all;
    let one = |said: &Option<Said>| said.as_ref().map_or(Word::Silent, |said| word(request, run, said));
    Words { a: one(a), b: one(b), c: one(c) }
}
pub fn word(request: &Id, run: &Run, said: &Said) -> Word {
    match said {
        Said::Done(outputs) => Word::Done(hash(&done_hash(request, run.attempt, &run.seats, &run.circuit, outputs))),
        Said::Fail(_) => Word::Failed,
        Said::Gone(seat) => Word::Gone(*seat),
    }
}
