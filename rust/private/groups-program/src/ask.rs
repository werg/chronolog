//! A split request: `chronolog-run-request/v1` with the `runs` of docs/PRIVATE_COMPUTE_PHASE2-4.md §5.1, read from the canonical JSON that its id is the hash of. Fields in order, no spaces, each value
//! written the one way there is. `runs` itself is read by the crate `runs`, as everywhere. The sessions write it: `splitRequestText` of `@chronolog/derivations/split`.
//!
//! ```text
//! {"circuit":"cas:sha256-…","gives":[1…2^53-1,…],"maxFuel":1…2^53-1,"reply":"base64 of 1,184 B","run":"64 hex","runs":{…},"sealed":false,"work":"cas:sha256-…"}
//! ```
//!
//! `gives` says how many of the circuit's inputs come from each of the owners of `runs`, in their order. Whether the circuit has so many the seats see.
//!
//! The work is public: it holds the program, sizes and public inputs, and hidden ones come as dealings. There is no seal of a work to three seats.
use crate::cbor::Val;
use crate::fold::{Fold, ALL, MOST_OF_ALL, MOST_OF_ONE, PIECE};
use crate::state::{at, within, Run};
use crate::{Id, No, AUTHOR, BELOW, CONTENT, FULL, KNOWN, MALFORMED, MODE, OPENS, SEAT};
use runs::form::{Cursor, Place, Read, To};
use runs::readers::{meets, Seen};
use runs::Runs;
use sha2::{Digest, Sha256};

pub const MOST_JSON: usize = 8_192;
/// What JavaScript counts exactly.
const MOST: u128 = (1 << 53) - 1;
/// The base64 of 1,184 bytes, with one `=` at its end.
const REPLY_CHARS: usize = 1_580;
const WORK: &[u8] = b",\"work\":\"cas:sha256-";
const SEALED: &str = ",\"sealed\":false";

pub struct Asked {
    pub id: Id,
    /// What dealings are bound to: the id of the request without its work.
    pub draft: Id,
    pub circuit: Id,
    pub work: Id,
    pub how: Read,
}

fn named(tag: &[u8], parts: &[&[u8]]) -> Id {
    let mut h = Sha256::new().chain_update(tag).chain_update([0]);
    parts.iter().for_each(|part| h.update(part));
    h.finalize().into()
}
pub fn id_of(id: &runs::Id) -> Id {
    let mut out = [0; 32];
    out[..16].copy_from_slice(&id.high.to_be_bytes());
    out[16..].copy_from_slice(&id.low.to_be_bytes());
    out
}

/// None: it isn't in this form, or can't be.
pub fn read(json: &[u8]) -> Option<Asked> {
    if json.len() > MOST_JSON {
        return None;
    }
    let mut t = Text(json);
    t.word(b"{\"circuit\":\"cas:sha256-")?;
    let circuit = t.hash()?;
    t.word(b"\",\"gives\":[")?;
    t.count()?;
    let mut gives = 1;
    while t.word(b",").is_some() {
        t.count()?;
        gives += 1;
    }
    t.word(b"],\"maxFuel\":")?;
    t.count()?;
    t.word(b",\"reply\":\"")?;
    t.reply()?;
    t.word(b"\",\"run\":\"")?;
    t.hash()?;
    t.word(b"\",\"runs\":")?;
    // All that comes after `runs` has one length
    let after = SEALED.len() + WORK.len() + 64 + 2;
    let how = runs::form::read(t.take(t.0.len().checked_sub(after)?)?, Place::Request)?;
    // Another mode names no owners, and is refused for its mode
    if !how.owners.is_empty() && gives != how.owners.len() {
        return None;
    }
    t.word(SEALED.as_bytes())?;
    let without_work = &json[..json.len() - t.0.len()];
    t.word(WORK)?;
    let work = t.hash()?;
    (t.0 == b"\"}").then(|| Asked { id: named(b"chronolog-run-request/v1", &[json]), draft: named(b"chronolog-run-draft/v1", &[without_work, b"}"]), circuit, work, how })
}

/// What is left of a text of which every byte is expected.
struct Text<'a>(&'a [u8]);
impl<'a> Text<'a> {
    fn word(&mut self, word: &[u8]) -> Option<()> {
        self.0 = self.0.strip_prefix(word)?;
        Some(())
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(part)
    }
    fn hash(&mut self) -> Option<Id> {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut out = [0; 32];
        for (to, two) in out.iter_mut().zip(self.take(64)?.chunks_exact(2)) {
            *to = digit(two[0])? << 4 | digit(two[1])?;
        }
        Some(out)
    }
    /// A whole number from 1 on.
    fn count(&mut self) -> Option<()> {
        let digits = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
        let mut number = Cursor::new(self.take(digits)?);
        let n = number.number(MOST)?;
        number.end()?;
        (n > 0).then_some(())
    }
    /// Canonical base64: what is left over in the last character is zero.
    fn reply(&mut self) -> Option<()> {
        let (end, text) = self.take(REPLY_CHARS)?.split_last()?;
        let fits = *end == b'=' && text.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')) && b"AEIMQUYcgkosw048".contains(text.last()?);
        fits.then_some(())
    }
}

impl Fold<'_> {
    pub(crate) fn ask(&mut self, json: &[u8]) -> Result<(), No> {
        if !self.ctx.askers.is_empty() && !self.ctx.askers.contains(&self.who) {
            return Err(AUTHOR);
        }
        // Keys cost nothing. So where nobody says who they are, each person has a few requests a day, and nobody sees which of them are whose
        if self.ctx.hidden && self.ctx.askers.is_empty() {
            self.take_pass()?;
        }
        let asked = read(json).ok_or(MALFORMED)?;
        let (seats, redos) = match &asked.how.runs {
            Runs::Named { seats, redos } => ([0, 1, 2].map(|i| id_of(&seats.ids[i])), *redos),
            Runs::Drawn { .. } => return self.ask_drawn(&asked, json),
            _ => return Err(MODE),
        };
        // No seat gives an output to anybody else yet, so such a request would only run out of time
        if !asked.how.opens.iter().all(|open| matches!(open.to, To::Reply)) {
            return Err(OPENS);
        }
        let owners = self.owners(&asked)?;
        // Whoever declared no provider may be at any of them, so they count for none
        let mut providers: Vec<Id> = Vec::new();
        let mut keys = Vec::new();
        for seat in &seats {
            let [key, provider] = self.rows.get(&at("seat", seat)).ok_or(SEAT)?.of().expect("a seat");
            keys.push(key);
            if let Some(provider) = provider.maybe().and_then(Val::id) {
                if !providers.contains(&provider) {
                    providers.push(provider);
                }
            }
        }
        // For named seats nobody asks about the risk of a draw
        if !meets(&self.ctx.minimum, &asked.how.runs, &Seen { risk5: 0, providers: providers.len() as u32 }) {
            return Err(BELOW);
        }
        self.take_in(&asked, json)?;
        let run = Run { asker: self.who, seats, owners, circuit: asked.circuit, redos, attempt: 0, began: self.now, dealt: None, deals: vec![0; redos as usize + 1], outputs: None };
        self.keep(&asked.id, &run);
        // A row of its own, since that of the run is written anew with each entry
        self.rows.set(at("keys", &asked.id), Val::Array(keys));
        Ok(())
    }
    /// Whose data it is. This draft wasn't asked before.
    pub(crate) fn owners(&self, asked: &Asked) -> Result<Vec<Id>, No> {
        let owners: Vec<Id> = asked.how.owners.iter().map(id_of).collect();
        // With one owner that is the asker. With several each says yes by dealing, whoever asks
        if matches!(&owners[..], [one] if *one != self.who) {
            return Err(AUTHOR);
        }
        // By the draft, since that is what the keys of its dealings are bound to. So a draft stands in one request, for good
        if self.rows.has(&at("past", &asked.draft)) { Err(KNOWN) } else { Ok(owners) }
    }
    /// The request itself, if there is room for it.
    pub(crate) fn take_in(&mut self, asked: &Asked, json: &[u8]) -> Result<(), No> {
        if !self.rows.declared(&asked.work) || !self.rows.declared(&asked.circuit) {
            return Err(CONTENT);
        }
        let who = self.who;
        if self.add("count", &who, true) > MOST_OF_ONE || self.add("count", &ALL, true) > MOST_OF_ALL {
            return Err(FULL);
        }
        self.rows.set(at("past", &asked.draft), Val::Bool(true));
        for (i, piece) in json.chunks(PIECE).enumerate() {
            self.rows.set(within("request", &asked.id, &[i as u8]), piece);
        }
        Ok(())
    }
}
