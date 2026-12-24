//! The nodes of a tree as bytes, whole or in part (docs/STATE_TREE.md §8.7). The proof of one path is the witness that opens one path. Its form is a
//! byte (0 public, 1 private), then the tree from the top, every part before what is inside it. Numbers are little-endian:
//!
//! ```text
//! a place:         0 digest                          not opened
//!                  1 [salt] length (4) bytes         a plain value
//!                  2 [salt] 64 bytes                 a record
//!                  3 [salt] count (8) part of a map
//!                  4 [salt] count (8) part of a list, unless empty
//!                  5 [salt] count (8) root           a long text; 6 the same for bytes
//! part of a map:   0 digest | 7 empty | 8 place of the key, then a place | 9 left part, right part
//! part of a list:  0 digest | 9 left part, right part unless it lies past the end | at the bottom a place
//! ```

use crate::layout::{self, Kind, MAX_COUNT, MAX_DEPTH, PIECE};
use crate::store::{Body, Id, Long, Recording, Store, NONE};
use crate::{cbor, room, Digest, Error, Result, EMPTY};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub bytes: usize,
    pub nodes: usize,
}

impl Limits {
    /// The most that a witness for some paths can take, from what is asked alone: how many keys are looked up in maps, how many levels the lists on
    /// the way have (`layout::depth` of each count), and how many bytes the plain values have in which paths end. It holds for reading, for showing that nothing is
    /// there, for setting and for removing, whatever anybody else keeps beside those places. So a longer witness was not needed, and nobody can make an honest
    /// one be refused. Paths to the same map share nodes, which only makes the witness smaller.
    pub const fn of(paths: usize, map_keys: usize, list_items: usize, list_levels: usize, value_bytes: usize) -> Self {
        // A level: the inner node, and the digest of the part beside it
        const LEVEL: usize = 1 + 33;
        // A map or list with its salt and count
        const TOP: usize = 1 + 32 + 8;
        // The entry a key ends in, before its value; and the one beside it that a removal has to show, in place of its digest
        const END: usize = 33 + 33;
        // What a path ends in: a record with its salt. All else but a plain value's bytes is shorter
        const LAST: usize = 1 + 32 + 64;
        Self {
            bytes: 1 + map_keys * (TOP + MAP_LEVELS * LEVEL + END) + list_items * TOP + list_levels * LEVEL + paths * LAST + value_bytes,
            nodes: map_keys * (2 * MAP_LEVELS + 4) + list_items + 2 * list_levels + 2 * paths,
        }
    }
}

/// What a state has at a path. The digest is that of the place, so in a private state its blind.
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
        self.answer(node)
    }

    /// What stands at `place`, one of this tree.
    pub fn answer(&self, place: Id) -> Result<Answer<'_>> {
        if place == NONE {
            return Ok(Answer::Nothing);
        }
        let digest = self.digest(place);
        let content = self.content(place);
        Ok(match self.body(content) {
            Body::Short { size, bytes } => Answer::Value(digest, &bytes[..*size as usize]),
            Body::Value(bytes) => Answer::Value(digest, bytes),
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
        let private = match witness.first() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::Witness("unknown form")),
        };
        let tree = self.change(|store| {
            let mut reader = Reader { store, input: witness, at: 1, private, nodes: limits.nodes };
            let tree = reader.tag().and_then(|tag| reader.place(tag, 0))?;
            need(reader.at == witness.len(), "something follows its end")?;
            Ok(tree)
        })?;
        if self.digest(tree) != *root {
            self.release(tree);
            return Err(Error::Witness("it does not lead to this root"));
        }
        Ok(tree)
    }

    /// From here on, notes what is looked into. One recording may lie inside another, which then has all of it too.
    pub fn start_recording(&mut self) {
        self.recordings.push(Recording::default());
    }

    /// Ends the recording: the witness for all that was looked into below `tree`. If it shows neighbours in a private state, only with `neighbours`.
    pub fn recorded(&mut self, tree: Id, neighbours: bool) -> Result<Vec<u8>> {
        let recording = self.recordings.pop().unwrap_or_default();
        let private = self.is_private(tree);
        let witness = if private && recording.neighbours && !neighbours {
            Err(Error::Neighbour)
        } else {
            let mut writer = Writer { store: self, seen: &recording.seen, out: Vec::new() };
            writer.put(&[private as u8]).and_then(|()| writer.place(tree)).map(|()| writer.out)
        };
        if let Some(outer) = self.recordings.last_mut() {
            outer.neighbours |= recording.neighbours;
            if let Some(more) = recording.seen.len().checked_sub(outer.seen.len()) {
                room(&mut outer.seen, more)?;
                outer.seen.resize(recording.seen.len(), false);
            }
            for (outer, inner) in outer.seen.iter_mut().zip(&recording.seen) {
                *outer |= inner;
            }
        }
        witness
    }

    /// The proof of what the tree has at `path`.
    pub fn prove(&mut self, tree: Id, path: &[Vec<u8>], neighbours: bool) -> Result<Vec<u8>> {
        self.start_recording();
        let found = self.get(tree, path).map(|_| ());
        let proof = self.recorded(tree, neighbours);
        found.and(proof)
    }
}

pub(crate) fn need(ok: bool, reason: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Witness(reason)) }
}

struct Writer<'a> {
    store: &'a Store,
    seen: &'a [bool],
    out: Vec<u8>,
}

impl Writer<'_> {
    fn seen(&self, id: Id) -> bool {
        self.seen.get(id as usize).copied().unwrap_or(false)
    }
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        room(&mut self.out, bytes.len())?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }
    fn stub(&mut self, id: Id) -> Result<()> {
        self.put(&[STUB])?;
        self.put(&self.store.digest(id))
    }

    fn place(&mut self, id: Id) -> Result<()> {
        if !self.seen(id) {
            return self.stub(id);
        }
        let (content, salt) = match self.store.body(id) {
            Body::Blind { content, salt } => (*content, &salt[..]),
            _ => (id, &[][..]),
        };
        let tag = match self.store.body(content) {
            Body::Short { .. } | Body::Value(_) => VALUE,
            Body::Record(_) => RECORD,
            Body::Map { .. } => MAP,
            Body::List { .. } => LIST,
            Body::Long(long) => if long.kind == Kind::Text { TEXT } else { BYTES },
            _ => return self.stub(id),
        };
        self.put(&[tag])?;
        self.put(salt)?;
        match self.store.body(content) {
            Body::Short { size, bytes } => self.value(&bytes[..*size as usize]),
            Body::Value(bytes) => self.value(bytes),
            Body::Record(bytes) => self.put(&**bytes),
            Body::Long(long) => {
                self.put(&long.count.to_le_bytes())?;
                self.put(&long.root)
            }
            Body::Map { root, count } => {
                self.put(&count.to_le_bytes())?;
                self.map(*root)
            }
            Body::List { root, count } => {
                self.put(&count.to_le_bytes())?;
                if *root == NONE { Ok(()) } else { self.list(*root, layout::depth(*count)) }
            }
            _ => Ok(()),
        }
    }
    fn value(&mut self, bytes: &[u8]) -> Result<()> {
        self.put(&(bytes.len() as u32).to_le_bytes())?;
        self.put(bytes)
    }

    /// A map can be 256 levels deep, so no part calls for the next one here.
    fn map(&mut self, root: Id) -> Result<()> {
        // `opened`: the part beside it is empty, so it has to show that it is no single entry
        let mut parts = alloc::vec![(root, false)];
        while let Some((id, opened)) = parts.pop() {
            if id == NONE {
                self.put(&[NOTHING])?;
                continue;
            }
            match self.store.body(id) {
                Body::MapInner { left, right } if opened || self.seen(id) => {
                    self.put(&[INNER])?;
                    parts.push((*right, *left == NONE));
                    parts.push((*left, *right == NONE));
                }
                Body::Leaf { value, place } if self.seen(id) => {
                    self.put(&[LEAF])?;
                    self.put(place)?;
                    self.place(*value)?;
                }
                _ => self.stub(id)?,
            }
        }
        Ok(())
    }

    fn list(&mut self, root: Id, depth: u32) -> Result<()> {
        let mut parts = alloc::vec![(root, depth)];
        while let Some((id, level)) = parts.pop() {
            match self.store.body(id) {
                _ if level == 0 => self.place(id)?,
                Body::ListInner { left, right, .. } if self.seen(id) => {
                    self.put(&[INNER])?;
                    if *right != NONE {
                        parts.push((*right, level - 1));
                    }
                    parts.push((*left, level - 1));
                }
                _ => self.stub(id)?,
            }
        }
        Ok(())
    }
}

struct Reader<'a> {
    store: &'a mut Store,
    input: &'a [u8],
    at: usize,
    private: bool,
    nodes: usize,
}

/// Places call for the places in them, at most 256 deep. The parts of one map or list do not: together they could be many times that.
impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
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
    fn stub(&mut self) -> Result<Id> {
        let digest = self.digest()?;
        need(digest != EMPTY, "an empty part is written out")?;
        self.store.add_known(Body::Stub { private: self.private }, digest)
    }

    /// A place `depth` steps below the root.
    fn place(&mut self, tag: u8, depth: usize) -> Result<Id> {
        if tag == STUB {
            return self.stub();
        }
        need(tag <= BYTES, "unknown part")?;
        let salt = if self.private { Some(self.digest()?) } else { None };
        let content = match tag {
            VALUE => {
                let size = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
                let bytes = self.take(size)?;
                need(cbor::plain(bytes) && !long(bytes), "a value is not written as a plain value is")?;
                self.store.plain(bytes)?
            }
            RECORD => {
                let bytes: [u8; 64] = self.take(64)?.try_into().unwrap();
                self.store.add(Body::Record(Box::new(bytes)))?
            }
            _ => self.container(tag, depth)?,
        };
        match salt {
            Some(salt) => self.store.add(Body::Blind { content, salt }),
            None => Ok(content),
        }
    }

    fn container(&mut self, tag: u8, depth: usize) -> Result<Id> {
        let count = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        need(count <= MAX_COUNT, "a number is too large")?;
        need(count == 0 || depth < MAX_DEPTH || matches!(tag, TEXT | BYTES), "it is nested too deep")?;
        let body = match tag {
            MAP => Body::Map { root: self.map(count, depth)?, count },
            LIST => Body::List { root: if count == 0 { NONE } else { self.list(count, depth)? }, count },
            _ => {
                need(count > PIECE as u64, "a short text or byte string is cut in pieces")?;
                let kind = if tag == TEXT { Kind::Text } else { Kind::Bytes };
                Body::Long(Box::new(Long { kind, count, root: self.digest()? }))
            }
        };
        self.store.add(body)
    }

    /// The parts of one map.
    fn map(&mut self, count: u64, depth: usize) -> Result<Id> {
        // The inner nodes that are open, each with its left part once that is read, and the turns that lead here
        let mut open: Vec<Option<Id>> = Vec::new();
        let mut turns: Digest = [0; 32];
        // Entries, and whether a part is closed, which has at least one
        let (mut entries, mut stubs) = (0, false);
        loop {
            let mut part = match self.tag()? {
                NOTHING => NONE,
                INNER => {
                    need(open.len() < MAP_LEVELS, "a map is too deep")?;
                    open.push(None);
                    continue;
                }
                STUB => {
                    entries += 1;
                    stubs = true;
                    self.stub()?
                }
                LEAF => {
                    entries += 1;
                    let place = self.digest()?;
                    need(agree(&place, &turns, open.len()), "an entry stands where its key does not belong")?;
                    // Before what is in it, so that no entry lies too deep
                    need(count > 0, "a count is wrong")?;
                    let tag = self.tag()?;
                    let value = self.place(tag, depth + 1)?;
                    self.store.add(Body::Leaf { place, value })?
                }
                _ => return Err(Error::Witness("unknown part")),
            };
            // Closes every inner node this part was the last of
            loop {
                let Some(last) = open.len().checked_sub(1) else {
                    need(if stubs { count >= entries } else { count == entries }, "a count is wrong")?;
                    return Ok(part);
                };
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
                part = self.store.add(Body::MapInner { left, right: part })?;
                turns[last >> 3] &= !bit;
                open.pop();
            }
        }
    }

    /// The parts of one list, which has items.
    fn list(&mut self, count: u64, depth: usize) -> Result<Id> {
        // The inner nodes that are open, from the top, each with its left part once that is read. `start` is the first item of the part to come
        let mut open: Vec<Option<Id>> = Vec::new();
        let mut start = 0;
        let levels = layout::depth(count);
        loop {
            let level = levels - open.len() as u32;
            let tag = self.tag()?;
            let mut part = if level == 0 {
                self.place(tag, depth + 1)?
            } else if tag == STUB {
                self.stub()?
            } else {
                need(tag == INNER, "unknown part")?;
                open.push(None);
                continue;
            };
            loop {
                let Some(last) = open.len().checked_sub(1) else { return Ok(part) };
                let level = levels - last as u32;
                let half = 1 << (level - 1);
                let right = match open[last] {
                    None if start + half < count => {
                        open[last] = Some(part);
                        start += half;
                        break;
                    }
                    None => NONE,
                    Some(_) => {
                        start -= half;
                        part
                    }
                };
                let left = open[last].unwrap_or(part);
                part = self.store.add(Body::ListInner { left, right, level: level as u8 })?;
                open.pop();
            }
        }
    }
}

/// Whether a plain text or byte string should have been cut in pieces.
pub(crate) fn long(item: &[u8]) -> bool {
    matches!(cbor::head(item, 0), Ok((2 | 3, n, _)) if n > PIECE as u64)
}

/// Whether the first `bits` bits are the same.
pub(crate) fn agree(a: &Digest, b: &Digest, bits: usize) -> bool {
    let whole = bits >> 3;
    a[..whole] == b[..whole] && (bits & 7 == 0 || (a[whole] ^ b[whole]) >> (8 - (bits & 7)) == 0)
}

#[cfg(test)]
mod tests {
    //! Places that nobody can find keys for: the worst neighbours there could be. The hash of a key is one of these for a price of two to the number of
    //! bits it shares with somebody's place.
    use super::*;
    use crate::layout::Key;
    use crate::store::{Edit, Entry, Keys, StateKeys, What};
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

    const PRIVATE: [u8; 32] = [9; 32];

    /// A map with these places, each holding a value of the greatest size, and the key's own if it `has` it.
    fn map(store: &mut Store, places: &[Digest], own: &Digest, has: bool, key: Option<&Key>) -> Id {
        let inside = key.map(|k| k.inside);
        let big = [&[0x59, 0x10, 0x00][..], &[7; 4096]].concat();
        store
            .change(|s| {
                let mut entries: Vec<Entry> = places.iter().map(|p| Entry { place: *p, value: s.plain(&big).unwrap(), leaf: NONE }).collect();
                if has {
                    entries.push(Entry { place: *own, value: s.plain(&[1])?, leaf: NONE });
                }
                entries.sort_by_key(|e| e.place);
                for e in &mut entries {
                    e.value = s.blinded(e.value, inside.map(|i| layout::secret(&i, &layout::At::Member(e.place))).as_ref())?;
                }
                let root = s.map_of(0, &entries)?;
                let map = s.add(Body::Map { root, count: entries.len() as u64 })?;
                s.blinded(map, key.map(|k| &k.secret))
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
        let key = Key::root(&PRIVATE);
        let keys = StateKeys::new(&[key]).unwrap();
        let keys = Keys::State(&keys);
        for private in [false, true] {
        let mut most = 0;
        let (mut most_opened, mut most_made) = (0, 0);
        let (key, keys) = (private.then_some(&key), private.then_some(keys));
        for places in &cases {
            for has in [false, true] {
                let mut store = Store::new();
                let tree = map(&mut store, places, &place, has, key);
                let root = store.digest(tree);
                for what in [None, Some(What::Value(&[2])), Some(What::Gone)] {
                    let before = store.nodes();
                    store.start_recording();
                    let edit = what.map(|what| Edit { path: &path, what });
                    let after = match &edit {
                        None => { store.get(tree, &path).unwrap(); None }
                        Some(edit) => { let after = store.edit(tree, core::slice::from_ref(edit), keys).unwrap(); Some(store.digest(after)) }
                    };
                    let witness = store.recorded(tree, true).unwrap();
                    most_made = most_made.max(store.nodes() - before);
                    most = most.max(witness.len());
                    assert!(witness.len() <= limits.bytes, "{} neighbours, {has}: {} bytes", places.len(), witness.len());
                    // And a reader who allows no more takes it
                    let mut reader = Store::new();
                    let part = reader.open_witness(&root, &witness, limits).unwrap();
                    most_opened = most_opened.max(reader.bodies.iter().filter(|b| !matches!(b, Body::Stub { .. })).count());
                    match &edit {
                        None => assert_eq!(matches!(reader.get(part, &path).unwrap(), Answer::Value(_, [1])), has),
                        Some(edit) => { let end = reader.edit(part, core::slice::from_ref(edit), keys).unwrap(); assert_eq!(Some(reader.digest(end)), after) }
                    }
                }
            }
        }
        // The nodes read: one a level, then the map itself, an entry with its value, and for a removal the entry beside it. The nodes made: no more.
        // In a private state also the blinds of the map and the value
        let blinds = 2 * private as usize;
        assert!(most_opened <= MAP_LEVELS + 4 + blinds, "{most_opened} opened");
        assert!(most_made <= MAP_LEVELS + 3 + blinds, "{most_made} made");
        // The bound is no larger than it has to be
        assert!(most > limits.bytes * 98 / 100, "{most} of {}", limits.bytes);
        }
    }

    #[test]
    fn a_deep_place_in_every_one_of_many_maps_is_still_shown() {
        // 256 maps inside each other, each with neighbours at every bit: 65,536 levels in one proof
        let key = layout::text("victim");
        let place = layout::place(&key);
        let mut store = Store::new();
        let tree = store
            .change(|s| {
                let mut value = s.plain(&[1])?;
                for _ in 0..256 {
                    let mut entries: Vec<Entry> = (0..256).map(|at| Entry { place: beside(&place, at, 0), value: s.plain(&[7]).unwrap(), leaf: NONE }).collect();
                    entries.push(Entry { place, value, leaf: NONE });
                    entries.sort_by_key(|e| e.place);
                    let root = s.map_of(0, &entries)?;
                    value = s.add(Body::Map { root, count: 257 })?;
                }
                Ok(value)
            })
            .unwrap();
        let path = vec![key; 256];
        let proof = store.prove(tree, &path, true).unwrap();
        let limits = Limits::of(1, 256, 0, 0, 1);
        assert!(proof.len() <= limits.bytes);
        let mut reader = Store::new();
        let part = reader.open_witness(&store.digest(tree), &proof, limits).unwrap();
        assert!(matches!(reader.get(part, &path).unwrap(), Answer::Value(_, [1])));
    }

    #[test]
    fn two_keys_in_one_place_are_an_error_and_not_a_crash() {
        let mut store = Store::new();
        let failed = store.change(|s| {
            let value = s.plain(&[1])?;
            let entry = Entry { place: [7; 32], value, leaf: NONE };
            let root = s.map_of(0, &[entry, entry])?;
            s.add(Body::Map { root, count: 2 })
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
        // The numbers of docs/STATE_TREE.md §1
        let key = |levels: usize| Limits::of(1, 1, 0, 0, 0).bytes - 34 * (256 - levels);
        assert_eq!([30, 32, 64, 256].map(key), [1225, 1293, 2381, 8909]);
        assert_eq!([30, 32].map(|levels| Limits::of(1, 0, 1, levels, 0).bytes), [1159, 1227]);
        let exit = |levels: usize| Limits::of(12, 12, 0, 0, 0).bytes - 12 * 34 * (256 - levels);
        assert_eq!([30, 32, 96, 256].map(exit), [14_689, 15_505, 41_617, 106_897]);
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
                assert!(store.prove(tree, &[layout::number(index as i64)], true).unwrap().len() <= limits.bytes);
            }
        }
    }
}
