//! What an entry brings: canonical CBOR of `[name, …]`, as in the table in lib.rs.
use crate::cbor::{decode, encode, Val};
use crate::Id;

/// Why an answerer says that it won't answer.
/// `unreadable`: the query doesn't open with the offer's key, or isn't one. `shape`: it doesn't fit the shape offered. `offer`: it asks items that are offered no more.
pub const REASONS: [&str; 3] = ["unreadable", "shape", "offer"];
/// Other devices that answer for an offer.
pub const MOST_BY: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Offer { nonce: Id, shape: Vec<u8>, cap: u64, all: u64, ek: Vec<u8>, by: Vec<Id> },
    Withdraw,
    Ask { answerer: Id, nonce: Id, file: Id },
    Count { ask: Id, n: u64 },
    Answer { ask: Id, file: Id },
    Refuse { ask: Id, reason: &'static str },
    Clear { ask: Id },
}
impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        let list: Vec<Val> = match self {
            Entry::Offer { nonce, shape, cap, all, ek, by } => {
                vec!["offer".into(), nonce.into(), Val::from(&shape[..]), (*cap).into(), (*all).into(), Val::from(&ek[..]), Val::Array(by.iter().map(Val::from).collect())]
            }
            Entry::Withdraw => vec!["withdraw".into()],
            Entry::Ask { answerer, nonce, file } => vec!["ask".into(), answerer.into(), nonce.into(), file.into()],
            Entry::Count { ask, n } => vec!["count".into(), ask.into(), (*n).into()],
            Entry::Answer { ask, file } => vec!["answer".into(), ask.into(), file.into()],
            Entry::Refuse { ask, reason } => vec!["refuse".into(), ask.into(), (*reason).into()],
            Entry::Clear { ask } => vec!["clear".into(), ask.into()],
        };
        encode(&list.into())
    }
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut list = decode(payload)?.array()?;
        if list.is_empty() {
            return None;
        }
        let name = list.remove(0).text()?;
        let rest = Val::Array(list);
        Some(match &name[..] {
            "offer" => {
                let [nonce, shape, cap, all, ek, by] = rest.of()?;
                let by: Vec<Id> = by.array()?.into_iter().map(Val::id).collect::<Option<_>>()?;
                if by.len() > MOST_BY {
                    return None;
                }
                Entry::Offer { nonce: nonce.id()?, shape: shape.bytes()?, cap: cap.uint()?, all: all.uint()?, ek: ek.bytes()?, by }
            }
            "withdraw" => {
                rest.of::<0>()?;
                Entry::Withdraw
            }
            "ask" => {
                let [answerer, nonce, file] = rest.of()?;
                Entry::Ask { answerer: answerer.id()?, nonce: nonce.id()?, file: file.id()? }
            }
            "count" => {
                let [ask, n] = rest.of()?;
                Entry::Count { ask: ask.id()?, n: n.uint()? }
            }
            "answer" => {
                let [ask, file] = rest.of()?;
                Entry::Answer { ask: ask.id()?, file: file.id()? }
            }
            "refuse" => {
                let [ask, reason] = rest.of()?;
                let reason = reason.text()?;
                Entry::Refuse { ask: ask.id()?, reason: REASONS.into_iter().find(|r| *r == reason)? }
            }
            "clear" => {
                let [ask] = rest.of()?;
                Entry::Clear { ask: ask.id()? }
            }
            _ => return None,
        })
    }
}
