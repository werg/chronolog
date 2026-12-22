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

/// A place has 256 bits, so no path through one map is longer, whatever keys other people choose.
const MAP_LEVELS: usize = 256;
/// The most containers inside each other, as in any value.
const MAX_CONTAINERS: u32 = cbor::MAX_NESTING;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub bytes: usize,
    pub nodes: usize,
}

impl Limits {
    /// The most that a witness for some paths can take, from what is asked alone: how many keys are looked up in maps, how many levels the lists on
    /// the way have (`layout::depth` of each count), and how many bytes the plain values have that are read. It holds for reading, for showing that nothing is
    /// there, for setting and for removing, whatever anybody else keeps beside those places. So a longer witness was not needed, and nobody can make an honest
    /// one be refused. Paths to the same map share nodes, which only makes the witness smaller.
    pub const fn of(paths: usize, map_keys: usize, list_items: usize, list_levels: usize, value_bytes: usize) -> Self {
        // A level: the inner node, and the digest of the part beside it
        const LEVEL: usize = 1 + 33;
        // The end: an entry's place, then up to two parts that a removal or an empty place has to show
        const END: usize = 33 + 3 * 33 + 2;
        // The form, and a container with its count and salt
        const TOP: usize = 1 + 8 + 16;
        // What a path ends in: a value with its salt and size, a record, or a closed container
        const LAST: usize = 1 + 64;
        Self {
            bytes: 1 + map_keys * (TOP + MAP_LEVELS * LEVEL + END) + list_items * TOP + list_levels * LEVEL + paths * (TOP + LAST) + value_bytes,
            nodes: map_keys * (2 * MAP_LEVELS + 6) + list_items + 2 * list_levels + 2 * paths,
        }
    }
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
            let mut reader = Reader { store, input: witness, at: 1, salted, nodes: limits.nodes, containers: 0, entries: 0, stubs: false };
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
                self.map(*root, salts);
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

    /// A map can be 256 levels deep, so no part calls for the next one here.
    fn map(&mut self, root: Id, salts: Option<&Salted>) {
        // `opened`: the part beside it is empty, so it has to show that it is no single entry
        let mut parts = alloc::vec![(root, false)];
        while let Some((id, opened)) = parts.pop() {
            if id == NONE {
                self.out.push(NOTHING);
                continue;
            }
            match self.store.body(id) {
                Body::MapInner { left, right } if opened || self.seen(id) => {
                    self.out.push(INNER);
                    parts.push((*right, *left == NONE));
                    parts.push((*left, *right == NONE));
                }
                Body::Leaf { value, place } if self.seen(id) => {
                    self.out.push(LEAF);
                    self.out.extend_from_slice(place);
                    self.node(*value, salts.map(|s| s.member(place)).as_ref());
                }
                _ => self.stub(id),
            }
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
    /// The containers that are open.
    containers: u32,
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
        self.containers += 1;
        need(self.containers <= MAX_CONTAINERS, "it is nested too deep")?;
        let count = self.count()?;
        let salt = self.salt()?;
        let body = match tag {
            MAP => {
                let outer = (core::mem::take(&mut self.entries), core::mem::take(&mut self.stubs));
                let root = self.map()?;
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
        self.containers -= 1;
        Ok(self.store.add(body))
    }

    /// The parts of one map. It can be 256 levels deep, so no part calls for the next one here.
    fn map(&mut self) -> Result<Id> {
        // The inner nodes that are open, each with its left part once that is read, and the turns that lead here
        let mut open: Vec<Option<Id>> = Vec::new();
        let mut turns: Digest = [0; 32];
        loop {
            let mut part = match self.tag()? {
                NOTHING => NONE,
                INNER => {
                    need(open.len() < MAP_LEVELS, "a map is too deep")?;
                    open.push(None);
                    continue;
                }
                STUB => {
                    self.entries += 1;
                    self.stubs = true;
                    self.stub()?
                }
                LEAF => {
                    self.entries += 1;
                    let place = self.digest()?;
                    need(agree(&place, &turns, open.len()), "an entry stands where its key does not belong")?;
                    let tag = self.tag()?;
                    let value = self.node(tag)?;
                    self.store.add(Body::Leaf { place, value })
                }
                _ => return Err(Error::Witness("unknown part")),
            };
            // Closes every inner node this part was the last of
            loop {
                let Some(last) = open.len().checked_sub(1) else { return Ok(part) };
                let bit = 128 >> (last & 7);
                let Some(left) = open[last] else {
                    open[last] = Some(part);
                    turns[last >> 3] |= bit;
                    break;
                };
                if left == NONE || part == NONE {
                    // Beside an empty part there must be more than one entry, and that has to be shown
                    let one = if left == NONE { part } else { left };
                    need(one != NONE && matches!(self.store.body(one), Body::MapInner { .. }), "an entry that is alone in its part is not written as one")?;
                }
                part = self.store.add(Body::MapInner { left, right: part });
                turns[last >> 3] &= !bit;
                open.pop();
            }
        }
    }

    fn list(&mut self, level: u32, start: u64, count: u64) -> Result<Id> {
        let tag = self.tag()?;
        if level == 0 {
            return self.node(tag);
        }
        if tag == STUB {
            return self.stub();
        }
        need(tag == INNER, "unknown part")?;
        let half = start + (1 << (level - 1));
        let left = self.list(level - 1, start, count)?;
        let right = if half < count { self.list(level - 1, half, count)? } else { NONE };
        Ok(self.store.add(Body::ListInner { left, right, level: level as u8 }))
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

#[cfg(test)]
mod tests {
    //! Places that nobody can find keys for: the worst neighbours there could be. The hash of a key is one of these for a price of two to the number of
    //! bits it shares with somebody's place.
    use super::*;
    use crate::store::{Edit, Entry, What};
    use alloc::vec;

    /// `place` with bit `at` turned, and other bits after it.
    fn beside(place: &Digest, at: usize, other: u8) -> Digest {
        let mut out = *place;
        out[at >> 3] ^= 128 >> (at & 7);
        if at < 240 {
            out[31] ^= other;
        }
        out
    }

    /// A map with these places, each holding a value of the greatest size, and the key's own if it `has` it.
    fn map(store: &mut Store, places: &[Digest], own: &Digest, has: bool) -> Id {
        let big = [&[0x59, 0x10, 0x00][..], &[7; 4096]].concat();
        store
            .change(|s| {
                let mut entries: Vec<Entry> = places.iter().map(|p| (*p, s.plain(&big, None))).map(|(place, value)| Entry { place, value, leaf: NONE }).collect();
                if has {
                    entries.push(Entry { place: *own, value: s.plain(&[1], None), leaf: NONE });
                }
                entries.sort_by_key(|e| e.place);
                let root = s.map_of(0, &entries)?;
                Ok(s.close_map(root, entries.len() as u64, None))
            })
            .unwrap()
    }

    #[test]
    fn nobody_makes_a_proof_longer_than_its_request_allows() {
        let key = layout::text("victim");
        let place = layout::place(&key);
        let path = [key];
        let limits = Limits::of(1, 1, 0, 0, 1);
        let every: Vec<Digest> = (0..256).map(|at| beside(&place, at, 0)).collect();
        // Two that part at the last bit, beside the empty place of the key: a chain with nothing else in it
        let chain = |at: usize| { let mut a = beside(&place, at, 0); a[31] ^= 2; let mut b = a; b[31] ^= 1; vec![a, b] };
        let mut cases: Vec<Vec<Digest>> = vec![vec![], every.clone(), every[..255].to_vec(), every[..100].to_vec()];
        cases.extend((0..250).step_by(7).map(|at| [every[..at].to_vec(), chain(at)].concat()));
        cases.push(every.iter().enumerate().filter(|(i, _)| i % 2 == 0).map(|(_, p)| *p).collect());
        let mut most = 0;
        let (mut most_opened, mut most_made) = (0, 0);
        for places in &cases {
            for has in [false, true] {
                let mut store = Store::new();
                let tree = map(&mut store, places, &place, has);
                let root = store.digest(tree);
                for what in [None, Some(What::Value(&[2])), Some(What::Gone)] {
                    let before = store.nodes();
                    store.start_recording();
                    let edit = what.map(|what| Edit { path: &path, what });
                    let after = match &edit {
                        None => { store.get(tree, &path).unwrap(); None }
                        Some(edit) => { let after = store.edit(tree, &[*edit], None).unwrap(); Some(store.digest(after)) }
                    };
                    let witness = store.recorded(tree, None);
                    most_made = most_made.max(store.nodes() - before);
                    most = most.max(witness.len());
                    assert!(witness.len() <= limits.bytes, "{} neighbours, {has}: {} bytes", places.len(), witness.len());
                    // And a reader who allows no more takes it
                    let mut reader = Store::new();
                    let part = reader.open_witness(&root, &witness, limits).unwrap();
                    most_opened = most_opened.max(reader.bodies.iter().filter(|b| !matches!(b, Body::Stub)).count());
                    match &edit {
                        None => assert_eq!(matches!(reader.get(part, &path).unwrap(), Answer::Value(_, [1])), has),
                        Some(edit) => { let end = reader.edit(part, &[*edit], None).unwrap(); assert_eq!(Some(reader.digest(end)), after) }
                    }
                }
            }
        }
        // The nodes read: one a level, then the map itself, an entry with its value, and for a removal the entry beside it. The nodes made: no more
        assert!(most_opened <= MAP_LEVELS + 4, "{most_opened} opened");
        assert!(most_made <= MAP_LEVELS + 3, "{most_made} made");
        // The bound is no larger than it has to be
        assert!(most > limits.bytes * 95 / 100, "{most} of {}", limits.bytes);
    }

    #[test]
    fn a_deep_place_in_every_one_of_many_maps_is_still_shown() {
        // 64 maps inside each other, each with neighbours at every bit: 16,384 levels in one proof
        let key = layout::text("victim");
        let place = layout::place(&key);
        let mut store = Store::new();
        let tree = store
            .change(|s| {
                let mut value = s.plain(&[1], None);
                for _ in 0..64 {
                    let mut entries: Vec<Entry> = (0..256).map(|at| Entry { place: beside(&place, at, 0), value: s.plain(&[7], None), leaf: NONE }).collect();
                    entries.push(Entry { place, value, leaf: NONE });
                    entries.sort_by_key(|e| e.place);
                    let root = s.map_of(0, &entries)?;
                    value = s.close_map(root, 257, None);
                }
                Ok(value)
            })
            .unwrap();
        let path = vec![key; 64];
        let proof = store.prove(tree, &path, None).unwrap();
        let limits = Limits::of(1, 64, 0, 0, 1);
        assert!(proof.len() <= limits.bytes);
        let mut reader = Store::new();
        let part = reader.open_witness(&store.digest(tree), &proof, limits).unwrap();
        assert!(matches!(reader.get(part, &path).unwrap(), Answer::Value(_, [1])));
    }

    #[test]
    fn two_keys_in_one_place_are_an_error_and_not_a_crash() {
        let mut store = Store::new();
        let failed = store.change(|s| {
            let value = s.plain(&[1], None);
            let entry = Entry { place: [7; 32], value, leaf: NONE };
            let root = s.map_of(0, &[entry, entry])?;
            Ok(s.close_map(root, 2, None))
        });
        assert_eq!(failed, Err(Error::Edit("two keys have one place")));
        assert_eq!(store.nodes(), 0);
    }

    #[test]
    fn an_exit_fits_whatever_others_store() {
        // Nine keys touched and three put in, each three maps deep, all of them crowded at every bit, with values of the greatest size; and the 66 KB of
        // programs and 6.5 KB for the exit itself
        let hard = Limits::of(12, 36, 0, 0, 12 * 4099).bytes + 66 * 1024 + 6656;
        assert!(hard < 512 * 1024, "{hard}");
        let step = |levels: usize| 25 + 34 * levels + 134;
        assert_eq!(step(256) + 91, Limits::of(1, 1, 0, 0, 0).bytes);
        assert_eq!((12 * step(30), 12 * step(32)), (14_148, 14_964));
    }

    #[test]
    fn a_list_is_as_deep_as_its_count_says() {
        for count in [1u64, 2, 3, 1000] {
            let mut store = Store::new();
            let state = [&[0x19][..], &(count as u16).to_be_bytes()].concat();
            let state = [&[state[0] - 0x19 + 0x99][..], &state[1..], &alloc::vec![1; count as usize]].concat();
            let state = if count < 24 { [&[0x80 | count as u8][..], &alloc::vec![1; count as usize]].concat() } else { state };
            let tree = store.build(&state, None).unwrap();
            let limits = Limits::of(1, 0, 1, layout::depth(count) as usize, 1);
            for index in [0, count - 1, count] {
                assert!(store.prove(tree, &[layout::number(index as i64)], None).unwrap().len() <= limits.bytes);
            }
        }
    }
}
