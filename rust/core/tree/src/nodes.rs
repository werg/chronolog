//! A large tree in nodes of a few KB each, for a store of content that keeps each under its own hash and follows its links. Only as much of
//! the tree is loaded as somebody looks at, and only what changed is written.
//!
//! A node is one part of the tree, written out down to where the next nodes begin. Numbers are little-endian. `[k]` is there in a private
//! state only: 4 bytes, the number of the state key with which the place was written.
//!
//! ```text
//! node:            1 part of a map | 2 place (the top one: the root; an item of a list too) | 3 a piece's bytes | 4 part of a list | 5 row
//! place:           1 [k] length (4) bytes          a plain value
//!                  2 [k] 64 bytes                  a record
//!                  3 [k] count (8) part of a map, unless empty
//!                  4 [k] count (8) part of a list, unless empty
//!                  5 [k] length (8) row: a long text; 6 the same for bytes
//!                  10 digest                       a place in a node of its own: a state by its root (`What::Known`), or a value that was cut off
//! part of a map:   link | 7 empty | 8 length (4) the key's step, then a place | 9 left part, right part
//! part of a list:  link | 9 left part, right part unless it lies past the end | at the bottom a place
//! row:             for each piece `0 digest`; with more than 128 pieces for each 128 of them `0 digest`, a row in a node of its own
//! link:            0 level (1) size (2) digest     a part in a node of its own
//! ```
//!
//! **The links of a node** are the parts, rows, pieces and states it names, in this order. A node never names another one's content hash: whoever stores
//! them keeps those hashes beside the bytes, in the same order.
//!
//! **The cut follows from the content.** `size` is a part's bytes, with 64 for each link in it. From below, every part of at most 4,096
//! whose next part above has more becomes a node, and so does an entry of any size; then the same again with links in their place, which is the next
//! `level`. A link tells level and size, so the cut is found again without looking behind it. A reader takes any other cut.
//!
//! In a map that stands in the outermost one, a value of more than an eighth of that is a node of its own whatever lies beside it, and no value there counts
//! for a level. So the names in such a map are found close together: a page knows its topics without having loaded one.
//!
//! **Nothing here is trusted.** A node counts only if the digests made from it lead to the one that names it. No root depends on the cut.

use crate::layout::{self, At, Key, Kind, MAX_COUNT, PIECE, ROW};
use crate::store::{Body, Edit, Id, Keys, Long, StateKeys, Store, What, NONE};
use crate::witness::{agree, long, need};
use crate::{cbor, Digest, Error, Result, EMPTY};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// What a node holds as a rule, and what a link in it counts.
pub const CUT: usize = 4096;
const LINK: usize = 64;
/// A longer node is none.
pub const MAX_NODE: usize = 8192;
/// So long a text can be: as many rows as a row has pieces, 64 MiB.
const MAX_LONG: u64 = (ROW * ROW * PIECE) as u64;
/// Parts inside parts, all together. A map has 256 levels at most, so this is room for three crowded ones inside each other.
const MAX_PARTS: usize = 1024;

const MAP_PART: u8 = 1;
const TOP: u8 = 2;
const A_PIECE: u8 = 3;
const LIST_PART: u8 = 4;
const A_ROW: u8 = 5;

const CLOSED: u8 = 0;
const VALUE: u8 = 1;
const RECORD: u8 = 2;
const MAP: u8 = 3;
const LIST: u8 = 4;
const TEXT: u8 = 5;
const BYTES: u8 = 6;
const NOTHING: u8 = 7;
const LEAF: u8 = 8;
const INNER: u8 = 9;
const STATE: u8 = 10;

mod differ;
#[cfg(test)]
mod tests;
mod whole;
pub use differ::{Change, Differ};
pub use whole::Whole;

/// A new node, to be kept under its content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub digest: Digest,
    pub bytes: Vec<u8>,
    pub links: Vec<Link>,
    /// For whoever wants to keep together what is read together: how many levels of nodes lie below it, counted as links do, and where it begins, by the first 16 bits
    /// of the places in the outermost map. Not more of them, since a place tells which key it belongs to.
    pub level: u8,
    pub near: u16,
}
/// Where the store of content finds what a link names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// The new node with this number, from the same answer.
    New(u32),
    /// What link `at` of the node with this digest names.
    From { node: Digest, at: u32 },
    /// The top node of the state with this root, which somebody else has written.
    Root(Digest),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cut {
    level: u8,
    size: usize,
}

/// A map or list on the way to a place, for the keys of a private state.
struct Around {
    up: usize,
    at: At,
    /// By the state key's number.
    insides: BTreeMap<u32, Digest>,
}
/// Where a closed part stands.
#[derive(Clone, Copy)]
enum Spot {
    Top,
    /// A state of its own in the map `around`.
    State { around: usize, at: At },
    /// `turns` lead here through the map `around`. `alone`: the part beside it is empty, so it is no single entry.
    Map { around: usize, depth: usize, turns: Digest, alone: bool },
    /// `2^level` items from `start`, as far as there are any.
    List { around: usize, level: u32, start: u64, count: u64 },
}

/// What is known of a state's nodes beside the tree itself. It goes with one `Store`. Trees of it are given back with `Nodes::release`
/// and not past it: a part that is loaded later is filled in where it stands.
pub struct Nodes {
    /// By number, and the one to write with.
    keys: Option<(BTreeMap<u32, Key>, u32, StateKeys)>,
    cut: usize,
    around: Vec<Around>,
    inner: BTreeMap<(usize, At), usize>,
    /// Parts that are not loaded, by digest. Two of a public state can be alike.
    closed: BTreeMap<Digest, Vec<(Id, Spot)>>,
    /// Every part that has a node of its own.
    parts: BTreeMap<Digest, Cut>,
    /// Roots of the states that stand in this one with nodes of their own.
    states: BTreeSet<Digest>,
    /// Those of them that are values cut off here (`Writer::entry`).
    values: BTreeSet<Digest>,
    /// Nodes that were made here with what they name, and that nobody may have kept.
    made: BTreeMap<Digest, Vec<Digest>>,
    /// Where a part, a row or a piece was first named.
    from: BTreeMap<Digest, (Digest, u32)>,
    /// The keys of maps by their places.
    steps: BTreeMap<Digest, Box<[u8]>>,
    /// The number of the key behind a salt, where it is not the last one.
    older: BTreeMap<Digest, u32>,
    /// The pieces of a long value by its root, or its rows if it has more than one, and the pieces of a row by its digest.
    long: BTreeMap<Digest, Vec<Digest>>,
    pieces: BTreeMap<Digest, Box<[u8]>>,
}

impl Nodes {
    /// For a public state.
    pub fn public() -> Self {
        Self {
            keys: None, cut: CUT, around: Vec::new(), inner: BTreeMap::new(), closed: BTreeMap::new(), parts: BTreeMap::new(), states: BTreeSet::new(), values: BTreeSet::new(), made: BTreeMap::new(), from: BTreeMap::new(),
            steps: BTreeMap::new(), older: BTreeMap::new(), long: BTreeMap::new(), pieces: BTreeMap::new(),
        }
    }
    /// For a private state: the keys it has had by number, of its root or of the place where it stands, and the number to write with. Later ones are not used.
    pub fn private(keys: &[(u32, Key)], write: u32) -> Result<Self> {
        let known: BTreeMap<u32, Key> = keys.iter().copied().filter(|(n, _)| *n <= write).collect();
        if !known.contains_key(&write) {
            return Err(Error::Edit("a private state is changed only with its keys"));
        }
        let all: Vec<Key> = known.values().copied().collect();
        let mut nodes = Self::public();
        nodes.around.push(Around { up: 0, at: At::Item(0), insides: BTreeMap::new() });
        nodes.keys = Some((known, write, StateKeys::new(&all)?));
        Ok(nodes)
    }
    /// Cuts smaller parts, for tests: no root and no reader may depend on it.
    #[doc(hidden)]
    pub fn with_cut(mut self, cut: usize) -> Self {
        self.cut = cut;
        self
    }
    /// What an edit of a private state takes.
    pub fn keys(&self) -> Option<Keys<'_>> {
        self.keys.as_ref().map(|(_, _, all)| Keys::State(all))
    }

    /// The state with `root`, of which nothing is loaded yet.
    pub fn open(&mut self, store: &mut Store, root: &Digest) -> Result<Id> {
        let private = self.keys.is_some();
        let tree = store.change(|s| s.add_known(Body::Stub { private }, *root))?;
        self.closed.entry(*root).or_default().push((tree, Spot::Top));
        Ok(tree)
    }

    /// Begins with the state `tree`, or with none. Whoever has a state has all of its nodes. Of the others that were made here they may have thrown away any,
    /// so each of them is handed over again when a state needs it.
    pub fn begin(&mut self, store: &Store, tree: Option<Id>) -> Result<()> {
        let made = core::mem::take(&mut self.made);
        for value in core::mem::take(&mut self.values) {
            if made.contains_key(&value) {
                self.states.remove(&value);
            }
        }
        for (node, links) in &made {
            self.parts.remove(node);
            for link in links {
                if self.from.get(link).is_some_and(|(from, _)| from == node) {
                    self.from.remove(link);
                }
            }
        }
        if let Some(tree) = tree.filter(|tree| made.contains_key(&store.digest(*tree))) {
            self.write(store, tree)?;
            self.made.clear();
            self.values.clear();
        }
        Ok(())
    }

    /// Where the node of a missing part is to be found: link `at` of a node that was handed over. None for the top one.
    pub fn place_of(&self, missing: &Digest) -> Option<(Digest, u32)> {
        self.from.get(missing).copied()
    }

    /// Takes the node of the part, row or piece `digest`. `Error::Witness`: this is not that node.
    pub fn load(&mut self, store: &mut Store, digest: &Digest, bytes: &[u8]) -> Result<()> {
        need(bytes.len() <= MAX_NODE, "a node is too long")?;
        let Some(mut spots) = self.closed.remove(digest) else {
            // It may have come before
            if !self.parts.contains_key(digest) {
                need(self.from.contains_key(digest), "nobody asked for this node")?;
                let other = "it is not the node that was asked for";
                match bytes.split_first() {
                    Some((&A_PIECE, piece)) => {
                        need(layout::piece(piece) == *digest, other)?;
                        self.pieces.insert(*digest, piece.into());
                    }
                    Some((&A_ROW, row)) => {
                        let pieces = pieces_of(row)?;
                        need(layout::row(&pieces) == *digest, other)?;
                        self.named(digest, pieces.iter().map(|piece| (*piece, None)).collect());
                        self.long.insert(*digest, pieces);
                    }
                    _ => return Err(Error::Witness(other)),
                }
            }
            return Ok(());
        };
        while let Some(&(stub, spot)) = spots.last() {
            if let Err(error) = self.fill(store, digest, bytes, stub, spot) {
                self.closed.insert(*digest, spots);
                return Err(if let Error::Key(_) = error { Error::Key(*digest) } else { error });
            }
            spots.pop();
        }
        Ok(())
    }

    fn fill(&mut self, store: &mut Store, digest: &Digest, bytes: &[u8], stub: Id, spot: Spot) -> Result<()> {
        let mut found = Found::default();
        let made = store.change(|store| {
            let mut reader = Reader { nodes: self, store, input: bytes, at: 1, found: &mut found, left: MAX_PARTS };
            let part = match (bytes.first(), spot) {
                (Some(&TOP), Spot::Top) => reader.place(None)?,
                (Some(&TOP), Spot::State { around, at }) => reader.place(Some((around, at)))?,
                (Some(&MAP_PART), Spot::Map { around, depth, turns, .. }) => reader.map(around, depth, turns)?,
                (Some(&kind), Spot::List { around, level, start, count }) if kind == if level == 0 { TOP } else { LIST_PART } => reader.list(around, level, start, count)?,
                _ => return Err(Error::Witness("another kind of node")),
            };
            need(reader.at == bytes.len(), "something follows its end")?;
            let single = matches!(spot, Spot::Map { alone: true, .. }) && !matches!(reader.store.body(part_ok(part)?), Body::MapInner { .. });
            need(!single, "an entry that is alone in its part is not written as one")?;
            need(!matches!(reader.store.body(part), Body::Stub { .. }), "a node has nothing but a link")?;
            Ok(part)
        })?;
        if store.digest(made) != *digest {
            store.release(made);
            return Err(Error::Witness("it is not the node that was asked for"));
        }
        store.fill(stub, made);
        for (id, spot) in found.closed {
            // `made` itself is no link, so every one of these stays where it is
            self.closed.entry(store.digest(id)).or_default().push((id, spot));
        }
        // An item of a list can be the same as a value that was cut off, whose link tells no size. Either way it is counted as when it was written
        let (level, size) = found.links.iter().fold((0, bytes.len() - 1), |(level, size), (_, cut)| match cut {
            Some(cut) => (level.max(cut.level.saturating_add(1)), size + LINK - 36),
            None => (level, size + LINK - 33),
        });
        self.named(digest, found.links);
        for (place, number) in found.older {
            if let Body::Blind { salt, .. } = store.body(if place == made { stub } else { place }) {
                self.older.insert(*salt, number);
            }
        }
        self.states.extend(found.states);
        self.steps.extend(found.steps);
        self.long.extend(found.long);
        self.parts.entry(*digest).or_insert(Cut { level, size });
        Ok(())
    }

    /// Whoever has a node has what it names.
    fn named(&mut self, node: &Digest, links: Vec<(Digest, Option<Cut>)>) {
        self.made.remove(node);
        for (at, (link, cut)) in links.into_iter().enumerate() {
            let from = self.from.entry(link).or_insert((*node, at as u32));
            if self.made.contains_key(&from.0) {
                *from = (*node, at as u32);
            }
            if let Some(cut) = cut {
                self.parts.entry(link).or_insert(cut);
            }
        }
    }

    /// The bytes of a long text or byte string that stands at `path`. A piece that was not loaded is `Error::Missing`.
    pub fn long(&mut self, store: &mut Store, tree: Id, path: &[Vec<u8>]) -> Result<Vec<u8>> {
        let place = store.at(tree, path)?;
        self.long_of(store, place)
    }
    /// The same of a place itself.
    pub fn long_of(&self, store: &Store, place: Id) -> Result<Vec<u8>> {
        let content = if place == NONE { return Err(Error::Edit("no place is there")) } else { store.content(place) };
        let Body::Long(value) = store.body(content) else { return Err(Error::Edit("not a long value")) };
        let mut out = Vec::with_capacity(value.count as usize);
        for piece in self.pieces_by_row(value)? {
            let piece = piece.map_err(Error::Missing)?;
            out.extend_from_slice(self.pieces.get(&piece).ok_or(Error::Missing(piece))?);
        }
        need(out.len() as u64 == value.count, "a text of another length")?;
        Ok(out)
    }

    /// The parts that have to be loaded next to read what stands at `path`, with the pieces of a long value if it is one. None, if it can be read.
    pub fn lacking(&self, store: &mut Store, tree: Id, path: &[Vec<u8>]) -> Result<Vec<Digest>> {
        match store.at(tree, path) {
            Ok(NONE) => Ok(Vec::new()),
            Ok(place) => Ok(self.pieces_lacking(store, place)),
            Err(Error::Missing(digest)) => Ok(Vec::from([digest])),
            Err(error) => Err(error),
        }
    }
    fn pieces_lacking(&self, store: &Store, place: Id) -> Vec<Digest> {
        let Body::Long(value) = store.body(store.content(place)) else { return Vec::new() };
        let pieces = self.pieces_by_row(value).into_iter().flatten();
        pieces.filter_map(|piece| match piece {
            Ok(piece) => (!self.pieces.contains_key(&piece)).then_some(piece),
            Err(row) => Some(row),
        }).collect()
    }
    /// The pieces of a long value, and in place of those in a row that is not loaded the row.
    fn pieces_by_row(&self, value: &Long) -> Result<impl Iterator<Item = core::result::Result<Digest, Digest>> + '_> {
        let all = self.long.get(&value.root).ok_or(Error::Edit("a long value that did not come from a node"))?;
        let rows = in_rows(value.count);
        Ok(all.iter().flat_map(move |one| {
            let (missing, pieces) = match self.long.get(one) {
                _ if !rows => (None, core::slice::from_ref(one)),
                Some(pieces) => (None, &pieces[..]),
                None => (Some(Err(*one)), &[][..]),
            };
            missing.into_iter().chain(pieces.iter().copied().map(Ok))
        }))
    }

    /// A new state from a value in canonical CBOR.
    pub fn build(&mut self, store: &mut Store, value: &[u8]) -> Result<Id> {
        let tree = store.build(value, self.keys.as_ref().map(|(_, _, all)| all.last()))?;
        self.note(value, 0)?;
        Ok(tree)
    }

    /// The tree after `edits` (`Store::edit`). A state of its own that is changed from here is one no longer: what was in it lies in the nodes of this one.
    pub fn edit(&mut self, store: &mut Store, tree: Id, edits: &[Edit]) -> Result<Id> {
        let made = store.edit(tree, edits, self.keys())?;
        for edit in edits {
            for step in edit.path {
                self.steps.entry(layout::place(step)).or_insert_with(|| step.as_slice().into());
            }
            match edit.what {
                What::Value(value) => _ = self.note(value, 0)?,
                What::Known { root, .. } => {
                    let (id, way) = store.state_at(made, edit.path)?;
                    let (last, up) = way.split_last().ok_or(Error::Edit("a whole state"))?;
                    let around = up.iter().fold(0, |around, at| self.within(around, *at));
                    self.closed.entry(*root).or_default().push((id, Spot::State { around, at: *last }));
                    self.states.insert(*root);
                    self.values.remove(root);
                }
                _ => {}
            }
        }
        Ok(made)
    }

    /// Keeps what a written value has that the tree does not: the keys of maps, and the pieces of long values. Gives the end of the item at `at`.
    fn note(&mut self, value: &[u8], at: usize) -> Result<usize> {
        let (major, n, size) = cbor::head(value, at)?;
        let mut to = at + size;
        match major {
            4 => for _ in 0..n {
                to = self.note(value, to)?;
            },
            5 => for _ in 0..n {
                let end = cbor::end(value, to)?;
                let step = cbor::key_step(&value[to..end])?;
                self.steps.entry(layout::place(&step)).or_insert_with(|| step.into());
                to = self.note(value, end)?;
            },
            2 | 3 if n > PIECE as u64 => {
                let from = to;
                to = cbor::end(value, at)?;
                let mut all = Vec::new();
                for piece in value[from..to].chunks(PIECE) {
                    all.push(layout::piece(piece));
                    self.pieces.entry(all[all.len() - 1]).or_insert_with(|| piece.into());
                }
                if in_rows(n) {
                    let rows: Vec<Digest> = all.chunks(ROW).map(|pieces| {
                        let row = layout::row(pieces);
                        self.long.insert(row, pieces.to_vec());
                        row
                    }).collect();
                    self.long.insert(layout::rows_root(rows.clone()), rows);
                } else {
                    self.long.insert(layout::list_root(all.clone()), all);
                }
            }
            _ => to = cbor::end(value, at)?,
        }
        Ok(to)
    }

    /// The nodes of `tree` that were not there when it began (`begin`) and were not given since, the lower ones first and the top one last.
    ///
    /// It can lack a part (`Error::Missing`): where so much went that two nodes become one.
    pub fn write(&mut self, store: &Store, tree: Id) -> Result<Vec<Node>> {
        if self.parts.contains_key(&store.digest(tree)) {
            return Ok(Vec::new());
        }
        let mut writer = Writer { nodes: self, store, out: Vec::new(), links: Vec::new(), made: Vec::new(), new: BTreeMap::new(), left: MAX_PARTS, near: 0, turns: None, entries: 0, values: Vec::new() };
        if let Body::Map { .. } = store.body(store.content(tree)) {
            writer.turns = Some(0);
        }
        let cut = writer.place(tree, 0)?;
        writer.near = 0;
        writer.seal(TOP, store.digest(tree), cut, 0, 0)?;
        let Writer { made, new, values, .. } = writer;
        let mut nodes = Vec::with_capacity(made.len());
        for (node, links) in made {
            for (at, link) in links.iter().enumerate() {
                self.from.entry(*link).or_insert((node.digest, at as u32));
            }
            self.made.insert(node.digest, links);
            nodes.push(node);
        }
        self.values.extend(values.iter().filter(|value| !self.states.contains(*value)));
        self.states.extend(values);
        self.parts.extend(new.into_iter().filter_map(|(digest, (_, cut))| Some((digest, cut?))));
        Ok(nodes)
    }

    // ----------------------------------------------------------------------------------------
    // Keys of a private state

    /// The map or list at the place `at` of another one.
    fn within(&mut self, up: usize, at: At) -> usize {
        if self.keys.is_none() {
            return 0;
        }
        let next = self.around.len();
        let here = *self.inner.entry((up, at)).or_insert(next);
        if here == next {
            self.around.push(Around { up, at, insides: BTreeMap::new() });
        }
        here
    }
    /// What the keys of all places in this map or list are made from.
    fn inside(&mut self, around: usize, number: u32) -> Option<Digest> {
        if let Some(inside) = self.around[around].insides.get(&number) {
            return Some(*inside);
        }
        let inside = if around == 0 {
            self.keys.as_ref()?.0.get(&number)?.inside
        } else {
            let Around { up, at, .. } = self.around[around];
            layout::inside(&self.inside(up, number)?, &at)
        };
        self.around[around].insides.insert(number, inside);
        Some(inside)
    }
    fn secret(&mut self, place: Option<(usize, At)>, number: u32) -> Option<Digest> {
        match place {
            None => Some(self.keys.as_ref()?.0.get(&number)?.secret),
            Some((around, at)) => Some(layout::secret(&self.inside(around, number)?, &at)),
        }
    }
}

/// Whether a long value of so many bytes has too many pieces for one row.
fn in_rows(count: u64) -> bool {
    count > (ROW * PIECE) as u64
}
fn pieces_of(row: &[u8]) -> Result<Vec<Digest>> {
    let pieces = row.chunks(33).map(|link| match link.split_first() {
        Some((&CLOSED, digest)) => digest.try_into().map_err(|_| Error::Witness("it ends too early")),
        _ => Err(Error::Witness("unknown part")),
    }).collect::<Result<Vec<Digest>>>()?;
    need((1..=ROW).contains(&pieces.len()) && !pieces.contains(&EMPTY), "a row has 1 to 128 pieces")?;
    Ok(pieces)
}

fn part_ok(part: Id) -> Result<Id> {
    if part == NONE { Err(Error::Witness("a node has nothing in it")) } else { Ok(part) }
}

/// What a node tells beside its part of the tree.
#[derive(Default)]
struct Found {
    links: Vec<(Digest, Option<Cut>)>,
    closed: Vec<(Id, Spot)>,
    steps: Vec<(Digest, Box<[u8]>)>,
    older: Vec<(Id, u32)>,
    long: Vec<(Digest, Vec<Digest>)>,
    states: Vec<Digest>,
}

struct Reader<'a, 'n> {
    nodes: &'n mut Nodes,
    store: &'n mut Store,
    input: &'a [u8],
    at: usize,
    found: &'n mut Found,
    /// How many parts may still lie inside each other.
    left: usize,
}

impl<'a> Reader<'a, '_> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let to = self.at.checked_add(size).filter(|to| *to <= self.input.len());
        let to = to.ok_or(Error::Witness("it ends too early"))?;
        let bytes = &self.input[self.at..to];
        self.at = to;
        Ok(bytes)
    }
    fn tag(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn digest(&mut self) -> Result<Digest> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn deeper<T>(&mut self, run: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        need(self.left > 0, "it is nested too deep")?;
        self.left -= 1;
        let result = run(self);
        self.left += 1;
        result
    }

    fn link(&mut self, spot: Spot) -> Result<Id> {
        let level = self.tag()?;
        let size = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        let digest = self.digest()?;
        need(digest != EMPTY, "an empty part is written out")?;
        let private = self.nodes.keys.is_some();
        let id = self.store.add_known(Body::Stub { private }, digest)?;
        self.found.links.push((digest, Some(Cut { level, size })));
        self.found.closed.push((id, spot));
        Ok(id)
    }

    /// The part of the map `around` to which the first `depth` bits of `turns` lead.
    fn map(&mut self, around: usize, depth: usize, turns: Digest) -> Result<Id> {
        match self.tag()? {
            CLOSED => self.link(Spot::Map { around, depth, turns, alone: false }),
            NOTHING => Ok(NONE),
            LEAF => {
                let size = self.u32()? as usize;
                let step = self.take(size)?;
                need(layout::step_ok(step), "a key is text, bytes or a whole number")?;
                let place = layout::place(step);
                need(agree(&place, &turns, depth), "an entry stands where its key does not belong")?;
                let value = self.deeper(|r| r.place(Some((around, At::Member(place)))))?;
                self.found.steps.push((place, step.into()));
                self.store.add(Body::Leaf { place, value })
            }
            INNER => {
                need(depth < 256, "a map is too deep")?;
                let left = self.deeper(|r| r.map(around, depth + 1, turns))?;
                let mut other = turns;
                other[depth >> 3] |= 128 >> (depth & 7);
                let right = self.deeper(|r| r.map(around, depth + 1, other))?;
                if left == NONE || right == NONE {
                    // Beside an empty part there must be more than one entry. Behind a link that shows only when it is loaded
                    let one = part_ok(if left == NONE { right } else { left })?;
                    need(matches!(self.store.body(one), Body::MapInner { .. } | Body::Stub { .. }), "an entry that is alone in its part is not written as one")?;
                    if let Some((_, Spot::Map { alone, .. })) = self.found.closed.last_mut().filter(|(id, _)| *id == one) {
                        *alone = true;
                    }
                }
                self.store.add(Body::MapInner { left, right })
            }
            _ => Err(Error::Witness("unknown part")),
        }
    }

    /// The part of the list `around` that has `2^level` items from `start`, as far as there are `count`.
    fn list(&mut self, around: usize, level: u32, start: u64, count: u64) -> Result<Id> {
        let spot = Spot::List { around, level, start, count };
        if self.input.get(self.at) == Some(&CLOSED) {
            self.at += 1;
            return self.link(spot);
        }
        if level == 0 {
            return self.deeper(|r| r.place(Some((around, At::Item(start)))));
        }
        need(self.tag()? == INNER, "unknown part")?;
        let half = start + (1 << (level - 1));
        let left = self.deeper(|r| r.list(around, level - 1, start, count))?;
        let right = if half < count { self.deeper(|r| r.list(around, level - 1, half, count))? } else { NONE };
        self.store.add(Body::ListInner { left, right, level: level as u8 })
    }

    /// A place: `at` in the map or list around it, or the root.
    fn place(&mut self, at: Option<(usize, At)>) -> Result<Id> {
        let tag = self.tag()?;
        if let (STATE, Some((around, at @ At::Member(_)))) = (tag, at) {
            let digest = self.digest()?;
            let id = self.store.add_known(Body::Stub { private: self.nodes.keys.is_some() }, digest)?;
            self.found.links.push((digest, None));
            self.found.states.push(digest);
            self.found.closed.push((id, Spot::State { around, at }));
            return Ok(id);
        }
        need((VALUE..=BYTES).contains(&tag), "unknown part")?;
        let number = if self.nodes.keys.is_some() { Some(self.u32()?) } else { None };
        // A device that lacks a key says nothing about the state
        let secret = number.map(|n| self.nodes.secret(at, n).ok_or(Error::Key(EMPTY))).transpose()?;
        let content = match tag {
            VALUE => {
                let size = self.u32()? as usize;
                let bytes = self.take(size)?;
                need(cbor::plain(bytes) && !long(bytes), "a value is not written as a plain value is")?;
                self.store.plain(bytes)?
            }
            RECORD => {
                let bytes: [u8; 64] = self.take(64)?.try_into().unwrap();
                self.store.add(Body::Record(Box::new(bytes)))?
            }
            MAP | LIST => {
                let count = self.u64()?;
                need(count <= MAX_COUNT, "a number is too large")?;
                let around = match at {
                    None => 0,
                    Some((up, at)) => self.nodes.within(up, at),
                };
                // The places inside are made with the key that wrote each of them, so this one's number says nothing about theirs
                let root = match (count, tag) {
                    (0, _) => NONE,
                    (_, MAP) => part_ok(self.deeper(|r| r.map(around, 0, EMPTY))?)?,
                    _ => self.deeper(|r| r.list(around, layout::depth(count), 0, count))?,
                };
                self.store.add(if tag == MAP { Body::Map { root, count } } else { Body::List { root, count } })?
            }
            _ => {
                let count = self.u64()?;
                need(count > PIECE as u64 && count <= MAX_LONG, "a short text or byte string is cut in pieces")?;
                let each = if in_rows(count) { ROW * PIECE } else { PIECE } as u64;
                let all = pieces_of(self.take(count.div_ceil(each) as usize * 33)?)?;
                self.found.links.extend(all.iter().map(|one| (*one, None)));
                let root = if in_rows(count) { layout::rows_root(all.clone()) } else { layout::list_root(all.clone()) };
                self.found.long.push((root, all));
                self.store.add(Body::Long(Box::new(Long { kind: if tag == TEXT { Kind::Text } else { Kind::Bytes }, count, root })))?
            }
        };
        let place = self.store.blinded(content, secret.as_ref())?;
        if let (Some(number), Some((_, last, _))) = (number, &self.nodes.keys) {
            if number != *last {
                self.found.older.push((place, number));
            }
        }
        Ok(place)
    }
}

/// What a part belongs to.
#[derive(Clone, Copy)]
enum Of {
    Map,
    /// So many levels above the items.
    List(u32),
}
/// A part as it was written: where its bytes and its links begin, and whether it is only a link to a node that is there.
struct Part {
    cut: Cut,
    from: usize,
    links: usize,
    linked: bool,
}

struct Writer<'a> {
    nodes: &'a mut Nodes,
    store: &'a Store,
    /// The part under way, with everything that lies in the same node.
    out: Vec<u8>,
    links: Vec<Digest>,
    made: Vec<(Node, Vec<Digest>)>,
    /// The new nodes by digest. A piece has no cut.
    new: BTreeMap<Digest, (u32, Option<Cut>)>,
    left: usize,
    /// Where it is in the outermost map: the turns that lead there, and how many. None inside an entry, whose place `near` then is.
    near: u16,
    turns: Option<u32>,
    /// How many entries of maps it is in.
    entries: usize,
    values: Vec<Digest>,
}

impl Writer<'_> {
    /// Writes a part: as a link if it has a node already, unless `open`.
    fn part(&mut self, id: Id, of: Of, open: bool) -> Result<Part> {
        let (from, links, digest) = (self.out.len(), self.links.len(), self.store.digest(id));
        let known = self.new.get(&digest).map_or_else(|| self.nodes.parts.get(&digest).copied(), |(_, cut)| *cut);
        if let Some(cut) = known.filter(|_| !open) {
            self.link(&digest, cut);
            return Ok(Part { cut, from, links, linked: true });
        }
        if self.left == 0 {
            return Err(Error::Value("it is nested too deep for nodes"));
        }
        self.left -= 1;
        let cut = match (self.store.body(id), of) {
            (Body::Stub { .. }, _) => Err(Error::Missing(digest)),
            (_, Of::List(0)) => self.place(id, 0),
            (&Body::MapInner { left, right }, Of::Map) => {
                self.out.push(INNER);
                self.with(1, &[left, right], Of::Map)
            }
            (&Body::Leaf { value, place }, Of::Map) => {
                let step = self.nodes.steps.get(&place).ok_or(Error::Edit("a key that nobody named"))?;
                self.out.push(LEAF);
                self.out.extend((step.len() as u32).to_le_bytes());
                self.out.extend(step);
                let own = 5 + step.len();
                let turns = self.turns.take();
                if turns.is_some() {
                    self.near = u16::from_be_bytes([place[0], place[1]]);
                }
                self.entries += 1;
                let cut = if self.entries == 2 { self.entry(value, own) } else { self.place(value, own) };
                self.entries -= 1;
                self.turns = turns;
                cut
            }
            (&Body::ListInner { left, right, .. }, Of::List(level)) => {
                self.out.push(INNER);
                let both = [left, right];
                self.with(1, if right == NONE { &both[..1] } else { &both }, Of::List(level - 1))
            }
            _ => Err(Error::Edit("not a part of a map or list")),
        }?;
        self.left += 1;
        Ok(Part { cut, from, links, linked: false })
    }

    fn link(&mut self, digest: &Digest, cut: Cut) {
        self.out.push(CLOSED);
        self.out.push(cut.level);
        self.out.extend((cut.size.min(u16::MAX as usize) as u16).to_le_bytes());
        self.out.extend(digest);
        self.links.push(*digest);
    }

    /// Writes the parts that lie directly in one that has `own` bytes beside them, and cuts off what has to be a node of its own.
    fn with(&mut self, own: usize, inside: &[Id], of: Of) -> Result<Cut> {
        let (from, links) = (self.out.len(), self.links.len());
        let mut open = [false; 2];
        loop {
            self.out.truncate(from);
            self.links.truncate(links);
            let mut parts: [Option<Part>; 2] = [None, None];
            let (near, turns) = (self.near, self.turns);
            let mut begin = [near; 2];
            for (i, &id) in inside.iter().enumerate() {
                if let Some(depth) = turns.filter(|_| inside.len() == 2) {
                    begin[i] = near | if i == 1 { 0x8000u16.checked_shr(depth).unwrap_or(0) } else { 0 };
                    self.turns = Some(depth + 1);
                }
                self.near = begin[i];
                if id == NONE {
                    self.out.push(NOTHING);
                } else {
                    parts[i] = Some(self.part(id, of, open[i])?);
                }
            }
            (self.near, self.turns) = (near, turns);
            let level = parts.iter().flatten().map(|p| p.cut.level).max().unwrap_or(0);
            let empty = inside.iter().filter(|id| **id == NONE).count();
            let size: usize = parts.iter().flatten().map(|p| if p.cut.level == level { p.cut.size } else { LINK }).sum();
            let fits = own + empty + size <= self.nodes.cut;
            // What has a node now and needs none any more is written out
            let mut again = false;
            for (part, open) in parts.iter().zip(&mut open) {
                if part.as_ref().is_some_and(|p| fits && p.linked && p.cut.level == level) {
                    (*open, again) = (true, true);
                }
            }
            if again {
                continue;
            }
            // The right one first, so that the left one stays where it is
            let mut to = (self.out.len(), self.links.len());
            for ((part, &id), begin) in parts.iter().zip(inside).zip(begin).rev() {
                let Some(part) = part else {
                    to.0 -= 1;
                    continue;
                };
                if !part.linked && !(fits && part.cut.level == level) {
                    let kind = match of { Of::Map => MAP_PART, Of::List(0) => TOP, _ => LIST_PART };
                    self.near = begin;
                    self.cut_off(kind, self.store.digest(id), part, to)?;
                    self.near = near;
                }
                to = (part.from, part.links);
            }
            let whole = own + empty + parts.iter().flatten().count() * LINK;
            return Ok(if fits { Cut { level, size: own + empty + size } } else { Cut { level: level.saturating_add(1), size: whole } });
        }
    }

    /// Makes a node of a part whose bytes and links end at `to`, and puts a link in its place.
    fn cut_off(&mut self, kind: u8, digest: Digest, part: &Part, to: (usize, usize)) -> Result<()> {
        let (rest, links) = (self.out.split_off(to.0), self.links.split_off(to.1));
        // One that was cut at another size keeps the node it has: a digest names one node only
        let cut = match self.nodes.parts.get(&digest) {
            Some(&cut) => {
                self.out.truncate(part.from);
                self.links.truncate(part.links);
                cut
            }
            None => {
                self.seal(kind, digest, part.cut, part.from, part.links)?;
                part.cut
            }
        };
        self.link(&digest, cut);
        self.out.extend(rest);
        self.links.extend(links);
        Ok(())
    }

    /// Makes a node of all bytes and links from here on.
    fn seal(&mut self, kind: u8, digest: Digest, cut: Cut, from: usize, links: usize) -> Result<()> {
        let mut bytes = Vec::with_capacity(1 + self.out.len() - from);
        bytes.push(kind);
        bytes.extend(self.out.drain(from..));
        let links: Vec<Digest> = self.links.drain(links..).collect();
        if bytes.len() > MAX_NODE {
            return Err(Error::Value("a key or a value is too long for a node"));
        }
        self.add(digest, bytes, links, Some(cut));
        Ok(())
    }
    fn add(&mut self, digest: Digest, bytes: Vec<u8>, links: Vec<Digest>, cut: Option<Cut>) {
        // Two parts of a public state can be alike
        if self.new.contains_key(&digest) {
            return;
        }
        let named = links.iter().map(|link| match (self.new.get(link), self.nodes.from.get(link)) {
            (Some((n, _)), _) => Link::New(*n),
            (None, Some((node, at))) => Link::From { node: *node, at: *at },
            // Every other link leads to a node that is there or was just made
            (None, None) => Link::Root(*link),
        });
        let node = Node { digest, bytes, links: named.collect(), level: cut.map_or(0, |cut| cut.level), near: self.near };
        self.new.insert(digest, (self.made.len() as u32, cut));
        self.made.push((node, links));
    }

    /// Writes the place of a value in a map that stands in the outermost one: as a node of its own, unless it is short.
    fn entry(&mut self, id: Id, own: usize) -> Result<Cut> {
        let (from, links) = (self.out.len(), self.links.len());
        let cut = self.place(id, own)?;
        if self.out[from] == STATE || cut.size - own <= self.nodes.cut / 8 {
            return Ok(Cut { level: 0, size: cut.size });
        }
        let digest = self.store.digest(id);
        // An item of a list can be the same, and have its node already
        if self.nodes.parts.contains_key(&digest) {
            self.out.truncate(from);
            self.links.truncate(links);
        } else {
            self.seal(TOP, digest, Cut { level: cut.level, size: cut.size - own }, from, links)?;
        }
        self.values.push(digest);
        self.out.push(STATE);
        self.out.extend(digest);
        self.links.push(digest);
        Ok(Cut { level: 0, size: own + LINK })
    }

    /// Writes a place that has `own` bytes before it in the same part.
    fn place(&mut self, id: Id, own: usize) -> Result<Cut> {
        let mut own = own;
        let digest = self.store.digest(id);
        // Only in the entry of a map: this whole state, or an item of a list, can be the same as one of them
        if own > 0 && self.nodes.states.contains(&digest) {
            self.out.push(STATE);
            self.out.extend(digest);
            self.links.push(digest);
            return Ok(Cut { level: 0, size: own + LINK });
        }
        let (content, tag) = (self.store.content(id), self.out.len());
        self.out.push(0);
        if let Body::Blind { salt, .. } = self.store.body(id) {
            let last = self.nodes.keys.as_ref().map_or(0, |(_, last, _)| *last);
            self.out.extend(self.nodes.older.get(salt).copied().unwrap_or(last).to_le_bytes());
            own += 4;
        }
        self.out[tag] = match self.store.body(content) {
            Body::Record(_) => RECORD,
            Body::Map { .. } => MAP,
            Body::List { .. } => LIST,
            Body::Long(long) => if long.kind == Kind::Text { TEXT } else { BYTES },
            _ => VALUE,
        };
        let whole = |size: usize| Ok(Cut { level: 0, size });
        match self.store.body(content) {
            Body::Short { size, bytes } => { self.value(&bytes[..*size as usize]); whole(own + 5 + *size as usize) }
            Body::Value(bytes) => { self.value(bytes); whole(own + 5 + bytes.len()) }
            Body::Record(bytes) => {
                self.out.extend(&**bytes);
                whole(own + 65)
            }
            Body::Map { root, count } => self.container(*count, *root, Of::Map, own + 9),
            Body::List { root, count } => self.container(*count, *root, Of::List(layout::depth(*count)), own + 9),
            Body::Long(long) => {
                self.out.extend(long.count.to_le_bytes());
                if long.count > MAX_LONG {
                    return Err(Error::Value("a text or byte string is too long for nodes"));
                }
                let own = own + 9 + self.row(&long.root, in_rows(long.count))? * LINK;
                whole(own)
            }
            Body::Stub { .. } => Err(Error::Missing(self.store.digest(content))),
            _ => Err(Error::Edit("not a value")),
        }
    }
    /// Writes the pieces that `of` names, or the rows of them, and makes the nodes that are not there.
    fn row(&mut self, of: &Digest, rows: bool) -> Result<usize> {
        let all = self.nodes.long.get(of).ok_or(Error::Edit("a long value that did not come from a node"))?.clone();
        for one in &all {
            if !self.new.contains_key(one) && !self.nodes.from.contains_key(one) {
                let (from, links) = (self.out.len(), self.links.len());
                if rows {
                    self.out.push(A_ROW);
                    self.row(one, false)?;
                } else {
                    self.out.push(A_PIECE);
                    self.out.extend(&**self.nodes.pieces.get(one).ok_or(Error::Missing(*one))?);
                }
                let (bytes, links) = (self.out.split_off(from), self.links.split_off(links));
                self.add(*one, bytes, links, None);
            }
            self.out.push(CLOSED);
            self.out.extend(one);
            self.links.push(*one);
        }
        Ok(all.len())
    }
    fn value(&mut self, bytes: &[u8]) {
        self.out.extend((bytes.len() as u32).to_le_bytes());
        self.out.extend(bytes);
    }
    fn container(&mut self, count: u64, root: Id, of: Of, own: usize) -> Result<Cut> {
        self.out.extend(count.to_le_bytes());
        if count == 0 {
            return Ok(Cut { level: 0, size: own });
        }
        // Behind a list nothing stands in the outermost map any more
        let entries = self.entries;
        if let Of::List(_) = of {
            self.entries = 2;
        }
        let cut = self.with(own, &[root], of);
        self.entries = entries;
        cut
    }
}
