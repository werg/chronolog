//! What an entry brings: canonical CBOR of `[name, …]`, as in the table in lib.rs.
use crate::cbor::{decode, Val};
use crate::Id;
use sha2::{Digest, Sha256};

/// An ML-KEM-768 key.
pub const KEY_BYTES: usize = 1_184;
/// Why a seat doesn't go on: a check in the engine failed; its box or the body doesn't open, or isn't as the entry says; the circuit isn't that of the work's program; the work doesn't hold what it
/// needs; more than it takes on; not on these terms; not now.
pub const WHY: [&str; 7] = ["check", "unreadable", "other_circuit", "incomplete", "too_much", "terms", "busy"];

/// What a seat says of a try.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// The hashes of what the three seats give out, in their order: their names as content, or no `give` could declare them.
    Done([Id; 3]),
    Fail(&'static str),
    Gone(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Serve { key: Vec<u8>, provider: Option<Id> },
    Leave,
    Ask { json: Vec<u8> },
    /// `names`: those of the keys of the three parts, as they stand in the file.
    Deal { request: Id, attempt: u32, names: [Id; 3], file: Id },
    Say { request: Id, attempt: u32, said: Said },
    Again { request: Id, attempt: u32 },
    Give { request: Id },
    Clear { request: Id },
}
fn number(value: Val) -> Option<u32> {
    value.uint()?.try_into().ok()
}
pub(crate) fn three(value: Val) -> Option<[Id; 3]> {
    let [a, b, c] = value.of()?;
    Some([a.id()?, b.id()?, c.id()?])
}
impl Entry {
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut list = decode(payload)?.array()?;
        if list.is_empty() {
            return None;
        }
        let name = list.remove(0).text()?;
        let rest = Val::Array(list);
        Some(match &name[..] {
            "serve" => {
                let [key, provider] = rest.of()?;
                let provider = match provider.maybe() {
                    None => None,
                    Some(id) => Some(id.id()?),
                };
                Entry::Serve { key: key.bytes().filter(|key| key.len() == KEY_BYTES)?, provider }
            }
            "leave" => {
                let [] = rest.of()?;
                Entry::Leave
            }
            "ask" => {
                let [json] = rest.of()?;
                Entry::Ask { json: json.bytes()? }
            }
            "deal" => {
                let [request, attempt, names, file] = rest.of()?;
                Entry::Deal { request: request.id()?, attempt: number(attempt)?, names: three(names)?, file: file.id()? }
            }
            "done" | "fail" | "gone" => {
                let [request, attempt, said] = rest.of()?;
                let said = match &name[..] {
                    "done" => Said::Done(three(said)?),
                    "fail" => Said::Fail(why(&said.text()?)?),
                    _ => Said::Gone(seat(said)?),
                };
                Entry::Say { request: request.id()?, attempt: number(attempt)?, said }
            }
            "again" => {
                let [request, attempt] = rest.of()?;
                Entry::Again { request: request.id()?, attempt: number(attempt)? }
            }
            "give" | "clear" => {
                let [request] = rest.of()?;
                let request = request.id()?;
                if name == "give" { Entry::Give { request } } else { Entry::Clear { request } }
            }
            _ => return None,
        })
    }
}
pub(crate) fn why(text: &str) -> Option<&'static str> {
    WHY.into_iter().find(|why| *why == text)
}
pub(crate) fn seat(value: Val) -> Option<u8> {
    value.uint()?.try_into().ok().filter(|seat| *seat < 3)
}

/// What two seats have to agree on (§5.5, 3): which request and try, who the three are, the circuit, and the hashes of what each of them gives out.
pub fn done_hash(request: &Id, attempt: u32, seats: &[Id; 3], circuit: &Id, outputs: &[Id; 3]) -> Id {
    let mut h = Sha256::new().chain_update(b"chronolog-split-done/v1\0").chain_update(request).chain_update(attempt.to_be_bytes());
    for part in seats.iter().chain([circuit]).chain(outputs) {
        h.update(part);
    }
    h.finalize().into()
}
