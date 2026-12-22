//! The nodes of a tree as bytes, whole or in part. The proof of one path is the witness that opens one path. Its form is a byte (1 with salts, 0
//! without), then the tree from the top, every part before what is inside it. Numbers are little-endian:
//!
//! ```text
//! 0 stub    digest                            a part that is not opened
//! 1 value   [salt] length (4) bytes           2 record  64 bytes
//! 3 map     count (8) [salt] part of a map    4 list    count (8) [salt] part of a list, unless empty
//! 5 text    count (8) [salt] root             6 bytes   the same
//!
//! part of a map:   0 stub | 7 empty | 8 leaf: place, what it holds | 9 inner: left part, right part
//! part of a list:  0 stub | 9 inner: left part, right part unless it lies past the end | at the bottom what the item is
//! ```

use crate::layout::{self, Kind, Salt, Salted, PIECE};
use crate::store::{Body, Id, Long, Store, NONE};
use crate::{cbor, Digest, Error, Result, EMPTY};
use alloc::boxed::Box;
use alloc::vec::Vec;

const STUB: u8 = 0;
const VALUE: u8 = 1;
const RECORD: u8 = 2;
const MAP: u8 = 3;
const LIST: u8 = 4;
const TEXT: u8 = 5;
const BYTES: u8 = 6;
const NOTHING: u8 = 7;
const LEAF: u8 = 8;
const INNER: u8 = 9;

/// The most parts inside each other. A map of a million entries takes about 22, and calls must not run out of stack.
const MAX_DEPTH: u32 = 1000;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: usize,
    pub nodes: usize,
}

/// What a state has at a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    Nothing,
    /// A plain value in canonical CBOR.
    Value(Digest, &'a [u8]),
    Record(Digest, &'a [u8; 64]),
    /// A container, with its count.
    Container(Digest, Kind, u64),
}

impl Store {
    /// What the tree has at `path`, a list of steps.
    pub fn get(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Answer<'_>> {
        let node = self.at(tree, path)?;
        if node == NONE {
            return Ok(Answer::Nothing);
        }
        let digest = self.digest(node);
        Ok(match self.body(node) {
            Body::Short { size, bytes } => Answer::Value(digest, &bytes[..*size as usize]),
            Body::Value { bytes, .. } => Answer::Value(digest, bytes),
            Body::Record(bytes) => Answer::Record(digest, bytes),
            Body::Map { count, .. } => Answer::Container(digest, Kind::Map, *count),
            Body::List { count, .. } => Answer::Container(digest, Kind::List, *count),
            Body::Long(long) => Answer::Container(digest, long.kind, long.count),
            _ => return Err(Error::Edit("not a value")),
        })
    }

    /// The state with `root`, as far as `witness` shows it. Refused unless it leads to `root` within `limits`.
    pub fn open_witness(&mut self, root: &Digest, witness: &[u8], limits: Limits) -> Result<Id> {
        if witness.len() > limits.bytes {
            return Err(Error::Witness("it has too many bytes"));
        }
        let salted = match witness.first() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::Witness("unknown form")),
        };
        let tree = self.change(|store| {
            let mut reader = Reader { store, input: witness, at: 1, salted, nodes: limits.nodes, depth: 0, entries: 0, stubs: false };
            let tree = reader.tag().and_then(|tag| reader.node(tag))?;
            need(reader.at == witness.len(), "something follows its end")?;
            Ok(tree)
        })?;
        if self.digest(tree) != *root {
            self.release(tree);
            return Err(Error::Witness("it does not lead to this root"));
        }
        Ok(tree)
    }

    /// From here on, notes what is looked into.
    pub fn start_recording(&mut self) {
        self.seen = Some(alloc::vec![false; self.bodies.len()]);
    }

    /// The witness for all that was looked into below `tree` since `start_recording`.
    pub fn recorded(&mut self, tree: Id, salted: Option<&Salted>) -> Vec<u8> {
        let seen = self.seen.take().unwrap_or_default();
        let mut writer = Writer { store: self, seen, out: alloc::vec![salted.is_some() as u8] };
        writer.node(tree, salted);
        writer.out
    }

    /// The proof of what the tree has at `path`.
    pub fn prove(&mut self, tree: Id, path: &[Vec<u8>], salted: Option<&Salted>) -> Result<Vec<u8>> {
        self.start_recording();
        let found = self.get(tree, path).map(|_| ());
        let proof = self.recorded(tree, salted);
        found.map(|()| proof)
    }
}

fn need(ok: bool, reason: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Witness(reason)) }
}

struct Writer<'a> {
    store: &'a Store,
    seen: Vec<bool>,
    out: Vec<u8>,
}

impl Writer<'_> {
    fn seen(&self, id: Id) -> bool {
        self.seen.get(id as usize).copied().unwrap_or(false)
    }
    fn stub(&mut self, id: Id) {
        self.out.push(STUB);
        self.out.extend_from_slice(&self.store.digest(id));
    }

    fn node(&mut self, id: Id, salts: Option<&Salted>) {
        if !self.seen(id) {
            return self.stub(id);
        }
        let container = |out: &mut Vec<u8>, tag: u8, count: u64| {
            out.push(tag);
            out.extend_from_slice(&count.to_le_bytes());
            out.extend(salts.iter().flat_map(|s| s.salt));
        };
        let value = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.push(VALUE);
            out.extend(salts.iter().flat_map(|s| s.salt));
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        };
        match self.store.body(id) {
            Body::Short { size, bytes } => value(&mut self.out, &bytes[..*size as usize]),
            Body::Value { bytes, .. } => value(&mut self.out, bytes),
            Body::Record(bytes) => {
                self.out.push(RECORD);
                self.out.extend_from_slice(&**bytes);
            }
            Body::Long(long) => {
                container(&mut self.out, if long.kind == Kind::Text { TEXT } else { BYTES }, long.count);
                self.out.extend_from_slice(&long.root);
            }
            Body::Map { root, count, .. } => {
                container(&mut self.out, MAP, *count);
                self.map(*root, salts, false);
            }
            Body::List { root, count, .. } => {
                container(&mut self.out, LIST, *count);
                if *root != NONE {
                    self.list(*root, layout::depth(*count), 0, salts);
                }
            }
            _ => self.stub(id),
        }
    }

    /// `opened`: the part beside it is empty, so it has to show that it is no single entry.
    fn map(&mut self, id: Id, salts: Option<&Salted>, opened: bool) {
        if id == NONE {
            return self.out.push(NOTHING);
        }
        match self.store.body(id) {
            Body::MapInner { left, right } if opened || self.seen(id) => {
                self.out.push(INNER);
                self.map(*left, salts, *right == NONE);
                self.map(*right, salts, *left == NONE);
            }
            Body::Leaf { value, place } if self.seen(id) => {
                self.out.push(LEAF);
                self.out.extend_from_slice(place);
                self.node(*value, salts.map(|s| s.member(place)).as_ref());
            }
            _ => self.stub(id),
        }
    }

    fn list(&mut self, id: Id, level: u32, start: u64, salts: Option<&Salted>) {
        if level == 0 {
            return self.node(id, salts.map(|s| s.item(start)).as_ref());
        }
        match self.store.body(id) {
            Body::ListInner { left, right, .. } if self.seen(id) => {
                self.out.push(INNER);
                self.list(*left, level - 1, start, salts);
                if *right != NONE {
                    self.list(*right, level - 1, start + (1 << (level - 1)), salts);
                }
            }
            _ => self.stub(id),
        }
    }
}

struct Reader<'a> {
    store: &'a mut Store,
    input: &'a [u8],
    at: usize,
    salted: bool,
    nodes: usize,
    depth: u32,
    /// Entries seen in the map being read, and whether a part of it is a stub (which has at least one).
    entries: u64,
    stubs: bool,
}

impl Reader<'_> {
    fn take(&mut self, size: usize) -> Result<&[u8]> {
        let to = self.at.checked_add(size).filter(|to| *to <= self.input.len());
        let to = to.ok_or(Error::Witness("it ends too early"))?;
        let bytes = &self.input[self.at..to];
        self.at = to;
        Ok(bytes)
    }
    fn tag(&mut self) -> Result<u8> {
        need(self.nodes > 0, "it has too many nodes")?;
        self.nodes -= 1;
        Ok(self.take(1)?[0])
    }
    fn digest(&mut self) -> Result<Digest> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn count(&mut self) -> Result<u64> {
        let n = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        // JavaScript counts no further
        need(n < 1 << 53, "a number is too large")?;
        Ok(n)
    }
    fn salt(&mut self) -> Result<Option<Salt>> {
        Ok(if self.salted { Some(self.take(16)?.try_into().unwrap()) } else { None })
    }
    fn stub(&mut self) -> Result<Id> {
        let digest = self.digest()?;
        need(digest != EMPTY, "an empty part is written out")?;
        Ok(self.store.add_known(Body::Stub, digest))
    }
    fn deeper(&mut self) -> Result<()> {
        self.depth += 1;
        need(self.depth <= MAX_DEPTH, "it is too deep")
    }

    fn node(&mut self, tag: u8) -> Result<Id> {
        match tag {
            STUB => return self.stub(),
            VALUE => {
                let salt = self.salt()?;
                let size = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
                let at = self.at;
                self.take(size)?;
                let input = self.input;
                let bytes = &input[at..at + size];
                need(cbor::plain(bytes) && !long(bytes), "a value is not written as a plain value is")?;
                return Ok(self.store.plain(bytes, salt));
            }
            RECORD => {
                let bytes: [u8; 64] = self.take(64)?.try_into().unwrap();
                return Ok(self.store.add(Body::Record(Box::new(bytes))));
            }
            MAP | LIST | TEXT | BYTES => {}
            _ => return Err(Error::Witness("unknown part")),
        }
        let count = self.count()?;
        let salt = self.salt()?;
        let body = match tag {
            MAP => {
                let outer = (core::mem::take(&mut self.entries), core::mem::take(&mut self.stubs));
                let root = self.map(&mut [0; 32], 0)?;
                need(if self.stubs { count >= self.entries } else { count == self.entries }, "a count is wrong")?;
                (self.entries, self.stubs) = outer;
                Body::Map { root, count, salt: salt.map(Box::new) }
            }
            LIST => {
                let root = if count == 0 { NONE } else { self.list(layout::depth(count), 0, count)? };
                Body::List { root, count, salt: salt.map(Box::new) }
            }
            _ => {
                need(count > PIECE as u64, "a short text or byte string is cut in pieces")?;
                let kind = if tag == TEXT { Kind::Text } else { Kind::Bytes };
                Body::Long(Box::new(Long { kind, count, root: self.digest()?, salt }))
            }
        };
        Ok(self.store.add(body))
    }

    /// The part of a map that the first `depth` bits of `turns` lead to.
    fn map(&mut self, turns: &mut Digest, depth: usize) -> Result<Id> {
        let tag = self.tag()?;
        match tag {
            NOTHING => Ok(NONE),
            INNER => {
                self.deeper()?;
                need(depth < 256, "a map is too deep")?;
                let left = self.map(turns, depth + 1)?;
                turns[depth >> 3] |= 128 >> (depth & 7);
                let right = self.map(turns, depth + 1)?;
                turns[depth >> 3] &= !(128 >> (depth & 7));
                if left == NONE || right == NONE {
                    // Beside an empty part there must be more than one entry, and that has to be shown
                    let one = if left == NONE { right } else { left };
                    need(one != NONE && matches!(self.store.body(one), Body::MapInner { .. }), "an entry that is alone in its part is not written as one")?;
                }
                self.depth -= 1;
                Ok(self.store.add(Body::MapInner { left, right }))
            }
            STUB => {
                self.entries += 1;
                self.stubs = true;
                self.stub()
            }
            LEAF => {
                self.entries += 1;
                let place = self.digest()?;
                need(agree(&place, turns, depth), "an entry stands where its key does not belong")?;
                self.deeper()?;
                let tag = self.tag()?;
                let value = self.node(tag)?;
                self.depth -= 1;
                Ok(self.store.add(Body::Leaf { place, value }))
            }
            _ => Err(Error::Witness("unknown part")),
        }
    }

    fn list(&mut self, level: u32, start: u64, count: u64) -> Result<Id> {
        let tag = self.tag()?;
        self.deeper()?;
        let part = if level == 0 {
            self.node(tag)?
        } else if tag == STUB {
            self.stub()?
        } else {
            need(tag == INNER, "unknown part")?;
            let half = start + (1 << (level - 1));
            let left = self.list(level - 1, start, count)?;
            let right = if half < count { self.list(level - 1, half, count)? } else { NONE };
            self.store.add(Body::ListInner { left, right, level: level as u8 })
        };
        self.depth -= 1;
        Ok(part)
    }
}

/// Whether a plain text or byte string should have been cut in pieces.
fn long(item: &[u8]) -> bool {
    matches!(cbor::head(item, 0), Ok((2 | 3, n, _)) if n > PIECE as u64)
}

/// Whether the first `bits` bits are the same.
fn agree(a: &Digest, b: &Digest, bits: usize) -> bool {
    let whole = bits >> 3;
    a[..whole] == b[..whole] && (bits & 7 == 0 || (a[whole] ^ b[whole]) >> (8 - (bits & 7)) == 0)
}
