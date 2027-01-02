//! What an entry brings: canonical CBOR of `[name, …]`, as in the table in lib.rs.
use crate::cbor::{decode, encode, Val};
use crate::Id;
use sha2::{Digest, Sha256};

/// An ML-KEM-768 key.
pub const KEY_BYTES: usize = 1_184;
/// Why a seat doesn't go on. The sessions have the same words (`SPLIT_REASONS` of `packages/derivations/src/split/reasons.ts`), and packages/verify/src/groups-program-seats.test.ts holds the two together.
///
/// What came of computing: a check failed, so somebody lied or is broken, and nobody knows who; what another seat sent is no message; another seat said that it stopped; its own engine broke down. What it saw before: its box or
/// the body doesn't open, or isn't as the entry says; the circuit isn't that of the work's program; the work doesn't hold what it needs; more than it takes on; not on these terms; not now.
pub const WHY: [&str; 10] = ["check", "message", "told", "broken", "unreadable", "other_circuit", "incomplete", "too_much", "terms", "busy"];

/// What a seat says of a try.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// The hashes of what the three seats give out, in their order: their names as content, or no `give` could declare them.
    Done([Id; 3]),
    Fail(&'static str),
    Gone(u8),
}

/// What a seat of a drawn group says of a try, or of an epoch. Seats are in order, and each once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Heard {
    /// The hash of what each seat gives out, or none where it has nothing.
    Done(Vec<Option<Id>>),
    /// These are out.
    Out { why: Out, seats: Vec<u8> },
    /// What these holders dealt is right, and the shares of this epoch are made from it.
    Took(Vec<u8>),
}

/// Why seats are out of a group, as it worked out (§6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Out {
    /// One of the two lied, and nobody knows which.
    Pair,
    /// This one did.
    Cheat,
    /// They said nothing in time, or what they have doesn't fit, which can be another's fault.
    Gone,
}
impl Out {
    pub fn name(self) -> &'static str {
        match self {
            Out::Pair => "pair",
            Out::Cheat => "cheat",
            Out::Gone => "gone",
        }
    }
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
    // Drawn groups
    Stand { steady: bool, key: Vec<u8>, provider: Option<Id>, number: Id },
    /// Of whoever stands already: a newer proof that they are in the log.
    Prove,
    Lapsed { name: Id },
    There { hour: u64, numbers: Vec<(Id, Id)> },
    Seed,
    Draw { request: Id },
    Share { request: Id, file: Id },
    /// `rounds`: after how many it stopped or waited in vain. None: others did.
    Halt { request: Id, attempt: u32, rounds: Option<u32> },
    Tell { request: Id, attempt: u32, file: Id },
    /// `what`: the hash of `heard`, by which two words are compared.
    Word { request: Id, epoch: u32, attempt: u32, heard: Heard, what: Id },
    Renew { request: Id, epoch: u32, file: Id },
    Keep { request: Id, until: u64 },
}
/// Of one entry `there`.
pub const MOST_NUMBERS: usize = 64;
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
                Entry::Serve { key: sealing(key)?, provider: id_or_null(provider)? }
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
            "stand" => {
                let [class, key, provider, number] = rest.of()?;
                let steady = match &class.text()?[..] {
                    "short" => false,
                    "steady" => true,
                    _ => return None,
                };
                Entry::Stand { steady, key: sealing(key)?, provider: id_or_null(provider)?, number: number.id()? }
            }
            "prove" => {
                let [] = rest.of()?;
                Entry::Prove
            }
            "lapsed" => {
                let [name] = rest.of()?;
                Entry::Lapsed { name: name.id()? }
            }
            "there" => {
                let [hour, numbers] = rest.of()?;
                let numbers = numbers.array()?.into_iter().map(|one| {
                    let [name, number] = one.of()?;
                    Some((name.id()?, number.id()?))
                }).collect::<Option<Vec<_>>>()?;
                Entry::There { hour: hour.uint()?, numbers: Some(numbers).filter(|all| (1..=MOST_NUMBERS).contains(&all.len()))? }
            }
            "seed" => {
                let [] = rest.of()?;
                Entry::Seed
            }
            "draw" => {
                let [request] = rest.of()?;
                Entry::Draw { request: request.id()? }
            }
            "share" => {
                let [request, file] = rest.of()?;
                Entry::Share { request: request.id()?, file: file.id()? }
            }
            "halt" => {
                let [request, attempt, rounds] = rest.of()?;
                let rounds = match rounds.maybe() {
                    None => None,
                    Some(rounds) => Some(number(rounds)?),
                };
                Entry::Halt { request: request.id()?, attempt: number(attempt)?, rounds }
            }
            "tell" => {
                let [request, attempt, file] = rest.of()?;
                Entry::Tell { request: request.id()?, attempt: number(attempt)?, file: file.id()? }
            }
            "word" => {
                let [request, epoch, attempt, said] = rest.of()?;
                let what = Sha256::digest(encode(&said)).into();
                Entry::Word { request: request.id()?, epoch: number(epoch)?, attempt: number(attempt)?, heard: heard(said)?, what }
            }
            "renew" => {
                let [request, epoch, file] = rest.of()?;
                Entry::Renew { request: request.id()?, epoch: number(epoch)?, file: file.id()? }
            }
            "keep" => {
                let [request, until] = rest.of()?;
                Entry::Keep { request: request.id()?, until: until.uint()? }
            }
            _ => return None,
        })
    }
}
fn sealing(key: Val) -> Option<Vec<u8>> {
    key.bytes().filter(|key| key.len() == KEY_BYTES)
}
fn id_or_null(value: Val) -> Option<Option<Id>> {
    match value.maybe() {
        None => Some(None),
        Some(id) => Some(Some(id.id()?)),
    }
}
/// `["done", hash or null, …]`, `["pair", seat, seat]`, `["cheat", seat]`, `["gone", seat, …]` or `["took", seat, …]`. There is one way to say a thing.
fn heard(said: Val) -> Option<Heard> {
    let mut list = said.array()?;
    if list.len() < 2 || list.len() > 32 {
        return None;
    }
    let name = list.remove(0).text()?;
    if name == "done" {
        return Some(Heard::Done(list.into_iter().map(id_or_null).collect::<Option<_>>()?));
    }
    let seats = list.into_iter().map(|seat| seat.uint()?.try_into().ok()).collect::<Option<Vec<u8>>>()?;
    if !seats.is_sorted_by(|a, b| a < b) {
        return None;
    }
    match (&name[..], seats.len()) {
        ("pair", 2) => Some(Heard::Out { why: Out::Pair, seats }),
        ("cheat", 1) => Some(Heard::Out { why: Out::Cheat, seats }),
        ("gone", _) => Some(Heard::Out { why: Out::Gone, seats }),
        ("took", _) => Some(Heard::Took(seats)),
        _ => None,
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
