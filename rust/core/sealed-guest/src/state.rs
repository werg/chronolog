//! States that a log knows only as commitments (docs/PRIVATE_STATE.md). `packages/canonical/src/private-state.ts` has the same for the owner and for the log.
//!
//! What a program says is one line of JSON, so its own part (`says`) has to be JSON too.
use alloc::{format, string::String, vec::Vec};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];
pub const FORMAT: &str = "chronolog-private-state/v1";
/// How many notes a topic has room for, as a power of two.
pub const DEPTH: usize = 32;
/// The most notes that one run spends, and that it makes.
pub const MOST_NOTES: usize = 16;

fn hash(use_: u8, parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update([use_]);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}
/// What the log knows of a value. `key`: 32 random bytes, new for each value.
pub fn commit(key: &Hash, value: &[u8]) -> Hash {
    hash(0, &[key, value])
}
fn node(left: &Hash, right: &Hash) -> Hash {
    hash(1, &[left, right])
}
/// That a note was spent. Only its owner can work it out, and nobody can tell from it which note it was.
fn mark(secret: &Hash, place: u32) -> Hash {
    hash(2, &[secret, &place.to_le_bytes()])
}
/// By what others name the owner of a secret when they make a note for them.
pub fn owner(secret: &Hash) -> Hash {
    hash(3, &[secret])
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().flat_map(|b| [b >> 4, b & 15]).map(|d| char::from(b"0123456789abcdef"[d as usize])).collect()
}
/// 64 small digits.
pub fn from_hex(text: &str) -> Option<Hash> {
    let digit = |b: u8| char::from(b).to_digit(16).filter(|_| !b.is_ascii_uppercase()).map(|d| d as u8);
    let mut out = [0; 32];
    if text.len() != 64 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}
fn list(all: &[Hash]) -> String {
    all.iter().map(|h| format!("\"{}\"", hex(h))).collect::<Vec<_>>().join(",")
}

/// Reads an input: numbers of 4 bytes, little-endian, hashes, and values with their length before them.
pub struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (now, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(now)
    }
    pub fn number(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn hash(&mut self) -> Option<Hash> {
        self.take(32)?.try_into().ok()
    }
    pub fn value(&mut self) -> Option<&'a [u8]> {
        let n = self.number()?;
        self.take(n as usize)
    }
}

/// One step of a state with one owner. Input: key, state, next key, what the owner asks. `step(state, asks)` gives the next state and what may be known of the step.
pub fn advance<E: From<&'static str>>(input: &[u8], step: impl FnOnce(&[u8], &[u8]) -> Result<(Vec<u8>, String), E>) -> Result<Vec<u8>, E> {
    let mut r = Reader(input);
    let mut read = || Some((r.hash()?, r.value()?, r.hash()?, r.value().filter(|_| r.0.is_empty())?));
    let (key, state, next_key, asks) = read().ok_or("private-state:input")?;
    let (next, says) = step(state, asks)?;
    Ok(format!("{{\"format\":\"{FORMAT}\",\"was\":\"{}\",\"is\":\"{}\",\"says\":{says}}}\n", hex(&commit(&key, state)), hex(&commit(&next_key, &next))).into_bytes())
}

/// A note that is made: for whom, and its value.
pub struct Made<'a> {
    pub owner: Hash,
    pub value: &'a [u8],
}

/// Spends notes and makes others. Input: root; how many are spent, then for each secret, key, value, place and the 32 hashes beside its way up; how many are made,
/// then for each key, owner and value; what the owner asks. `rule(spent, made, asks)` says whether that is in order, and what may be known of it.
pub fn spend<E: From<&'static str>>(input: &[u8], rule: impl FnOnce(&[&[u8]], &[Made], &[u8]) -> Result<String, E>) -> Result<Vec<u8>, E> {
    let bad = "private-state:input";
    let mut r = Reader(input);
    let root = r.hash().ok_or(bad)?;
    let (mut spent, mut marks) = (Vec::new(), Vec::new());
    for _ in 0..r.number().filter(|n| *n as usize <= MOST_NOTES).ok_or(bad)? {
        let mut read = || Some((r.hash()?, r.hash()?, r.value()?, r.number()?));
        let (secret, key, value, place) = read().ok_or(bad)?;
        let mut at = hash(NOTE, &[&key, &owner(&secret), value]);
        for level in 0..DEPTH {
            let beside = r.hash().ok_or(bad)?;
            at = if place >> level & 1 == 1 { node(&beside, &at) } else { node(&at, &beside) };
        }
        if at != root {
            return Err("private-state:note".into());
        }
        let mark = mark(&secret, place);
        // The log compares marks of other runs, and here is the one place where a note is seen twice in the same run
        if marks.contains(&mark) {
            return Err("private-state:twice".into());
        }
        marks.push(mark);
        spent.push(value);
    }
    let (mut made, mut notes) = (Vec::new(), Vec::new());
    for _ in 0..r.number().filter(|n| *n as usize <= MOST_NOTES).ok_or(bad)? {
        let mut read = || Some((r.hash()?, r.hash()?, r.value()?));
        let (key, owner, value) = read().ok_or(bad)?;
        notes.push(hash(NOTE, &[&key, &owner, value]));
        made.push(Made { owner, value });
    }
    let asks = r.value().filter(|_| r.0.is_empty()).ok_or(bad)?;
    let says = rule(&spent, &made, asks)?;
    Ok(format!("{{\"format\":\"{FORMAT}\",\"root\":\"{}\",\"marks\":[{}],\"notes\":[{}],\"says\":{says}}}\n", hex(&root), list(&marks), list(&notes)).into_bytes())
}

/// An amount as a value: 8 bytes, little-endian.
pub fn amount(value: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(value.try_into().ok()?))
}

/// What a note is hashed with: its key, owner and value. No note is a state too (`commit`).
const NOTE: u8 = 4;
