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
//! link:            0 level (1) size (2) digest     a part in a node of its own. In the level 128 if a map or a list stands in it
//! ```
//!
//! **The links of a node** are the parts, rows, pieces and states it names, in this order. A node never names another one's content hash: whoever stores
//! them keeps those hashes beside the bytes, in the same order.
//!
//! **The cut follows from the content.** `size` is a part's bytes, with 64 for each link in it. From below, every part of at most 4,096
//! whose next part above has more becomes a node, and so does an entry of any size; then the same again with links in their place, which is the next
//! `level`. It is counted within one map or list: an entry or item is of the lowest, whatever is in it. A link tells level and size, so the cut is found
//! again without looking behind it.
//!
//! In any map, a value of more than a quarter of that is a node of its own if it holds a map or a list. So what stands beside it is found without it: a page knows
//! its topics without having loaded one. This asks only what the value is and never where it stands, since the same part
//! can stand in several places of a public state, and a digest names one node.
//!
//! **Nothing here is trusted.** A node counts only if the digests made from it lead to the one that names it, and if it is cut as it would be here: then
//! whoever reads a state loads the same nodes and has the same work, whoever served them. No root depends on the cut.
//!
//! That a link lied about level or size shows once the node behind it is loaded. Which of the two is wrong nobody can tell, so whoever takes another
//! copy takes both.
//!
//! **A place in a node of its own (10) is a value that was cut off,** and is refused where none would be. A state by its root could as well be written out
//! where it stands, so such a one is refused too, unless whoever opened the tree says that some stand in it (`with_states`). There 10 is taken for either.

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
const OTHER: &str = "it is not cut as the tree cuts it";
/// In a link's level: whether a map or a list stands in the part.
const HOLDS: u8 = 0x80;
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
mod list;
#[cfg(test)]
mod tests;
mod whole;
pub use differ::{Change, Differ};
pub use list::Listed;
pub use whole::Whole;

/// A new node, to be kept under its content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub digest: Digest,
    pub bytes: Vec<u8>,
    pub links: Vec<Link>,
    /// For whoever wants to keep together what is read together: how many levels of nodes of the same map or list lie below it, and where it begins, by the first 16 bits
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
    /// Of a place: whether it is a map or a list. Of a part of one: whether such a place stands in it.
    holds: bool,
}
impl Cut {
    fn plain(size: usize) -> Self {
        Self { level: 0, size, holds: false }
    }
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
    /// A place in the map `around`: a value that was `cut` off, or a state of its own.
    State { around: usize, at: At, cut: bool },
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
    /// Roots of the states that stand in this one with nodes of their own, and whether a node may name one.
    states: BTreeSet<Digest>,
    /// Those of them that are values cut off here (`Writer::entry`).
    values: BTreeSet<Digest>,
    takes_states: bool,
    /// Nodes that were made here with what they name, and that nobody may have kept.
    made: BTreeMap<Digest, Vec<Digest>>,
    /// Nodes that were loaded with what they name, since the last `begin`.
    loaded: BTreeMap<Digest, Vec<Digest>>,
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
            keys: None, cut: CUT, around: Vec::new(), inner: BTreeMap::new(), closed: BTreeMap::new(), parts: BTreeMap::new(), states: BTreeSet::new(), takes_states: false, values: BTreeSet::new(), made: BTreeMap::new(), loaded: BTreeMap::new(), from: BTreeMap::new(),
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
    /// For a state in which others stand that have nodes of their own (`What::Known`).
    pub fn with_states(mut self) -> Self {
        self.takes_states = true;
        self
    }
    /// Cuts smaller parts, for tests: no root may depend on it. Whoever reads them has to cut alike.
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

    /// Begins with the state `tree`, or with none, for a program that is told to go on from there. Whoever has a state has all of its nodes. Of the others that
    /// were made here they may have thrown away any, so each of them is handed over again when a state needs it. This costs what was made since the last time
    /// and no more, so nodes of states from before that still count as kept. Whoever throws nodes away says so with `keep`.
    pub fn begin(&mut self, store: &Store, tree: Option<Id>) -> Result<()> {
        let made = core::mem::take(&mut self.made);
        self.loaded.clear();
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

    /// From here on the caller keeps the nodes of the states with these roots, and may have thrown away any other. So another one that was made here is handed
    /// over again when a state needs it, and what is kept is found by a node that is kept too. One that was only loaded can't be made again. It looks at all
    /// nodes that are known, and is not for somebody who uses `begin`.
    pub fn keep(&mut self, roots: &[Digest]) {
        let (mut kept, mut from, mut next) = (BTreeSet::new(), BTreeMap::new(), roots.to_vec());
        while let Some(node) = next.pop() {
            if !kept.insert(node) {
                continue;
            }
            for (at, link) in self.made.get(&node).or_else(|| self.loaded.get(&node)).into_iter().flatten().enumerate() {
                from.entry(*link).or_insert((node, at as u32));
                next.push(*link);
            }
        }
        self.from = from;
        self.parts.retain(|part, _| kept.contains(part));
        self.made.retain(|node, _| kept.contains(node));
        self.loaded.retain(|node, _| kept.contains(node));
        let states = &mut self.states;
        self.values.retain(|value| kept.contains(value) || !states.remove(value));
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
        let mut cut = Cut::plain(0);
        let made = store.change(|store| {
            let mut reader = Reader { nodes: self, store, input: bytes, at: 1, found: &mut found, left: MAX_PARTS };
            let part = match (bytes.first(), spot) {
                (Some(&TOP), Spot::Top) => reader.place(None, 0)?.0,
                (Some(&TOP), Spot::State { around, at, cut }) => {
                    let (place, alone) = reader.place(Some((around, at)), 0)?;
                    need(!cut || reader.nodes.cuts_off(alone), OTHER)?;
                    place
                }
                (Some(&TOP), Spot::List { around, level: 0, start, .. }) => reader.place(Some((around, At::Item(start))), 0)?.0,
                (Some(&MAP_PART), Spot::Map { around, depth, turns, .. }) => reader.map(around, depth, turns)?,
                (Some(&LIST_PART), Spot::List { around, level, start, count }) if level > 0 => reader.list(around, level, start, count)?,
                _ => return Err(Error::Witness("another kind of node")),
            };
            need(reader.at == bytes.len(), "something follows its end")?;
            let single = matches!(spot, Spot::Map { alone: true, .. }) && !matches!(reader.store.body(part_ok(part.id)?), Body::MapInner { .. });
            need(!single, "an entry that is alone in its part is not written as one")?;
            need(!part.linked, "a node has nothing but a link")?;
            cut = part.cut;
            part_ok(part.id)
        })?;
        let known = found.links.iter().all(|(link, cut)| cut.is_none() || self.parts.get(link).is_none_or(|known| Some(*known) == *cut));
        let right = if store.digest(made) != *digest {
            Err(Error::Witness("it is not the node that was asked for"))
        } else {
            need(self.parts.get(digest).is_none_or(|told| *told == cut) && known, OTHER)
        };
        if let Err(error) = right {
            store.release(made);
            return Err(error);
        }
        store.fill(stub, made);
        for (id, spot) in found.closed {
            // `made` itself is no link, so every one of these stays where it is
            self.closed.entry(store.digest(id)).or_default().push((id, spot));
        }
        self.named(digest, found.links);
        for (place, number) in found.older {
            if let Body::Blind { salt, .. } = store.body(if place == made { stub } else { place }) {
                self.older.insert(*salt, number);
            }
        }
        self.states.extend(found.states);
        self.steps.extend(found.steps);
        self.long.extend(found.long);
        self.parts.insert(*digest, cut);
        Ok(())
    }

    /// Whoever has a node has what it names.
    fn named(&mut self, node: &Digest, links: Vec<(Digest, Option<Cut>)>) {
        self.made.remove(node);
        self.loaded.insert(*node, links.iter().map(|(link, _)| *link).collect());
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
        self.edited(store, made, edits)
    }
    /// The same for a judge: `tree` came from a witness, and `keys` are those of this one edit.
    pub fn edit_with(&mut self, store: &mut Store, tree: Id, edits: &[Edit], keys: Option<Keys>) -> Result<Id> {
        let made = store.edit(tree, edits, keys)?;
        self.edited(store, made, edits)
    }
    fn edited(&mut self, store: &mut Store, made: Id, edits: &[Edit]) -> Result<Id> {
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
                    self.closed.entry(*root).or_default().push((id, Spot::State { around, at: *last, cut: false }));
                    self.states.insert(*root);
                    self.values.remove(root);
                }
                _ => {}
            }
        }
        Ok(made)
    }

    /// Takes in what a witness doesn't have, for whoever opens one: the keys of maps and the pieces of long values, all from one value that has them. What is
    /// told wrong stays without effect, since each is found by its digest.
    pub fn told(&mut self, value: &[u8]) -> Result<()> {
        cbor::given(value, 64)?;
        self.note(value, 0).map(|_| ())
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
                let (end, step) = cbor::any_key(value, to)?;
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

    /// The nodes of `tree` that were not there when it began (`begin`, `keep`) and were not given since, the lower ones first and the top one last.
    ///
    /// It can lack a part (`Error::Missing`): where so much went that two nodes become one.
    pub fn write(&mut self, store: &Store, tree: Id) -> Result<Vec<Node>> {
        if self.parts.contains_key(&store.digest(tree)) {
            return Ok(Vec::new());
        }
        self.written(store, tree, Before::Any)
    }

    /// The nodes of `tree` that the state `before` doesn't have at the same place, for whoever has all of that one and maybe nothing else: a part that an
    /// earlier state had, and that came back since, is handed over again. `before` has to be a tree of these nodes, and none of the two may be `with_states`.
    /// It can lack a part, like `write`.
    pub fn write_after(&mut self, store: &Store, tree: Id, before: Option<Id>) -> Result<Vec<Node>> {
        match before {
            Some(before) if store.digest(before) == store.digest(tree) => Ok(Vec::new()),
            Some(part) => self.written(store, tree, Before::State(part)),
            None => self.written(store, tree, Before::Nothing),
        }
    }

    fn written(&mut self, store: &Store, tree: Id, before: Before) -> Result<Vec<Node>> {
        let was = match before {
            Before::Any => Was::Any,
            Before::Nothing => Was::NOTHING,
            Before::State(part) => Was::Here { part, node: store.digest(part), links: self.links_of(&store.digest(part)) },
        };
        let mut writer = Writer { nodes: self, store, out: Vec::new(), links: Vec::new(), made: Vec::new(), new: BTreeMap::new(), left: MAX_PARTS, near: 0, turns: None, values: Vec::new() };
        if let Body::Map { .. } = store.body(store.content(tree)) {
            writer.turns = Some(0);
        }
        let (cut, inside) = writer.place(tree, 0, was)?;
        writer.near = 0;
        writer.seal(TOP, store.digest(tree), cut, inside.level, 0, 0)?;
        let Writer { made, new, values, .. } = writer;
        let mut nodes = Vec::with_capacity(made.len());
        for (node, links) in made {
            for (at, link) in links.iter().enumerate() {
                let here = (node.digest, at as u32);
                let from = self.from.entry(*link).or_insert(here);
                // An earlier node that names it may be gone
                if !matches!(before, Before::Any) {
                    *from = here;
                }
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

    /// Whether an entry's value has to be a node of its own, by what is in it.
    fn cuts_off(&self, inside: Cut) -> bool {
        inside.holds && inside.size > self.cut / 4
    }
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

/// A part as it was read. `linked`: only a link to its node is there.
struct Seen {
    id: Id,
    cut: Cut,
    linked: bool,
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

    fn link(&mut self, spot: Spot) -> Result<Seen> {
        let level = self.tag()?;
        let (level, holds) = (level & !HOLDS, level & HOLDS > 0);
        let size = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        let digest = self.digest()?;
        need(digest != EMPTY, "an empty part is written out")?;
        let private = self.nodes.keys.is_some();
        let id = self.store.add_known(Body::Stub { private }, digest)?;
        let cut = Cut { level, size, holds };
        // Two links to the same part in one node
        let other = self.found.links.iter().any(|(link, told)| *link == digest && told.is_some_and(|told| told != cut));
        need(!other, OTHER)?;
        self.found.links.push((digest, Some(cut)));
        self.found.closed.push((id, spot));
        Ok(Seen { id, cut, linked: true })
    }
    /// The cut of a part with `own` bytes beside those in it: what has to be a node of its own is a link, and nothing else is.
    fn around(&self, own: usize, inside: &[Seen]) -> Result<Cut> {
        let (cut, fits) = around(own, inside.iter().filter(|part| part.id != NONE).map(|part| part.cut), self.nodes.cut);
        let right = inside.iter().all(|part| part.id == NONE || part.linked != (fits && part.cut.level == cut.level));
        need(right, OTHER)?;
        Ok(cut)
    }

    /// The part of the map `around` to which the first `depth` bits of `turns` lead.
    fn map(&mut self, around: usize, depth: usize, turns: Digest) -> Result<Seen> {
        match self.tag()? {
            CLOSED => self.link(Spot::Map { around, depth, turns, alone: false }),
            NOTHING => Ok(Seen { id: NONE, cut: Cut::plain(0), linked: false }),
            LEAF => {
                let size = self.u32()? as usize;
                let step = self.take(size)?;
                need(layout::step_ok(step), "a key is text, bytes or a whole number")?;
                let place = layout::place(step);
                need(agree(&place, &turns, depth), "an entry stands where its key does not belong")?;
                self.found.steps.push((place, step.into()));
                let at = At::Member(place);
                let own = 5 + size;
                let mut value = if self.input.get(self.at) == Some(&STATE) {
                    self.at += 1;
                    self.state(around, at, own)?
                } else {
                    let (value, alone) = self.deeper(|r| r.place(Some((around, at)), own))?;
                    need(!self.nodes.cuts_off(alone), OTHER)?;
                    value
                };
                value.id = self.store.add(Body::Leaf { place, value: value.id })?;
                Ok(value)
            }
            INNER => {
                need(depth < 256, "a map is too deep")?;
                let left = self.deeper(|r| r.map(around, depth + 1, turns))?;
                let mut other = turns;
                other[depth >> 3] |= 128 >> (depth & 7);
                let right = self.deeper(|r| r.map(around, depth + 1, other))?;
                let mut own = 1;
                if left.id == NONE || right.id == NONE {
                    own += 1;
                    // Beside an empty part there must be more than one entry. Behind a link that shows only when it is loaded
                    let one = part_ok(if left.id == NONE { right.id } else { left.id })?;
                    need(matches!(self.store.body(one), Body::MapInner { .. } | Body::Stub { .. }), "an entry that is alone in its part is not written as one")?;
                    if let Some((_, Spot::Map { alone, .. })) = self.found.closed.last_mut().filter(|(id, _)| *id == one) {
                        *alone = true;
                    }
                }
                let id = self.store.add(Body::MapInner { left: left.id, right: right.id })?;
                Ok(Seen { id, cut: self.around(own, &[left, right])?, linked: false })
            }
            _ => Err(Error::Witness("unknown part")),
        }
    }

    /// The part of the list `around` that has `2^level` items from `start`, as far as there are `count`.
    fn list(&mut self, around: usize, level: u32, start: u64, count: u64) -> Result<Seen> {
        let spot = Spot::List { around, level, start, count };
        if self.input.get(self.at) == Some(&CLOSED) {
            self.at += 1;
            return self.link(spot);
        }
        if level == 0 {
            return self.deeper(|r| r.place(Some((around, At::Item(start))), 0)).map(|(item, _)| item);
        }
        need(self.tag()? == INNER, "unknown part")?;
        let half = start + (1 << (level - 1));
        let left = self.deeper(|r| r.list(around, level - 1, start, count))?;
        let right = if half < count { Some(self.deeper(|r| r.list(around, level - 1, half, count))?) } else { None };
        let id = self.store.add(Body::ListInner { left: left.id, right: right.as_ref().map_or(NONE, |part| part.id), level: level as u8 })?;
        let inside: Vec<Seen> = core::iter::once(left).chain(right).collect();
        Ok(Seen { id, cut: self.around(1, &inside)?, linked: false })
    }

    /// A place in a node of its own, by its digest.
    fn state(&mut self, around: usize, at: At, own: usize) -> Result<Seen> {
        let digest = self.digest()?;
        let id = self.store.add_known(Body::Stub { private: self.nodes.keys.is_some() }, digest)?;
        self.found.links.push((digest, None));
        self.found.states.push(digest);
        self.found.closed.push((id, Spot::State { around, at, cut: !self.nodes.takes_states }));
        Ok(Seen { id, cut: Cut { level: 0, size: own + LINK, holds: true }, linked: false })
    }
    /// A place with `own` bytes before it in the same part: `at` in the map or list around it, or the root. Also what is in it, counted without those bytes.
    fn place(&mut self, at: Option<(usize, At)>, own: usize) -> Result<(Seen, Cut)> {
        let tag = self.tag()?;
        need((VALUE..=BYTES).contains(&tag), "unknown part")?;
        let number = if self.nodes.keys.is_some() { Some(self.u32()?) } else { None };
        let head = if number.is_some() { 4 } else { 0 };
        let whole = |size: usize| (Cut::plain(own + head + size), Cut::plain(head + size));
        // A device that lacks a key says nothing about the state
        let secret = number.map(|n| self.nodes.secret(at, n).ok_or(Error::Key(EMPTY))).transpose()?;
        let (content, (cut, alone)) = match tag {
            VALUE => {
                let size = self.u32()? as usize;
                let bytes = self.take(size)?;
                need(cbor::plain(bytes) && !long(bytes), "a value is not written as a plain value is")?;
                (self.store.plain(bytes)?, whole(5 + size))
            }
            RECORD => {
                let bytes: [u8; 64] = self.take(64)?.try_into().unwrap();
                (self.store.add(Body::Record(Box::new(bytes)))?, whole(65))
            }
            MAP | LIST => {
                let count = self.u64()?;
                need(count <= MAX_COUNT, "a number is too large")?;
                let here = match at {
                    None => 0,
                    Some((up, at)) => self.nodes.within(up, at),
                };
                // The places inside are made with the key that wrote each of them, so this one's number says nothing about theirs
                let (root, (cut, alone)) = if count == 0 {
                    (NONE, whole(9))
                } else {
                    let part = if tag == MAP { self.deeper(|r| r.map(here, 0, EMPTY))? } else { self.deeper(|r| r.list(here, layout::depth(count), 0, count))? };
                    let root = part_ok(part.id)?;
                    (root, (self.around(own + head + 9, core::slice::from_ref(&part))?, around(head + 9, core::iter::once(part.cut), self.nodes.cut).0))
                };
                (self.store.add(if tag == MAP { Body::Map { root, count } } else { Body::List { root, count } })?, (Cut { level: 0, size: cut.size, holds: true }, alone))
            }
            _ => {
                let count = self.u64()?;
                need(count > PIECE as u64 && count <= MAX_LONG, "a short text or byte string is cut in pieces")?;
                let each = if in_rows(count) { ROW * PIECE } else { PIECE } as u64;
                let all = pieces_of(self.take(count.div_ceil(each) as usize * 33)?)?;
                let cut = whole(9 + all.len() * LINK);
                self.found.links.extend(all.iter().map(|one| (*one, None)));
                let root = if in_rows(count) { layout::rows_root(all.clone()) } else { layout::list_root(all.clone()) };
                self.found.long.push((root, all));
                (self.store.add(Body::Long(Box::new(Long { kind: if tag == TEXT { Kind::Text } else { Kind::Bytes }, count, root })))?, cut)
            }
        };
        let place = self.store.blinded(content, secret.as_ref())?;
        if let (Some(number), Some((_, last, _))) = (number, &self.nodes.keys) {
            if number != *last {
                self.found.older.push((place, number));
            }
        }
        Ok((Seen { id: place, cut, linked: false }, alone))
    }
}

/// The cut of a part that has these in it and `own` bytes beside them, and whether they fit into one node with it: then those of the highest level are
/// written out. All others are nodes of their own.
fn around(own: usize, inside: impl Iterator<Item = Cut> + Clone, most: usize) -> (Cut, bool) {
    let level = inside.clone().map(|cut| cut.level).max().unwrap_or(0);
    let size = own + inside.clone().map(|cut| if cut.level == level { cut.size } else { LINK }).sum::<usize>();
    let fits = size <= most;
    let holds = inside.clone().any(|cut| cut.holds);
    (if fits { Cut { level, size, holds } } else { Cut { level: level + 1, size: own + inside.count() * LINK, holds } }, fits)
}

/// The state before the one that is written.
#[derive(Clone, Copy)]
enum Before {
    /// Nobody asks: every node that was ever known is there.
    Any,
    Nothing,
    State(Id),
}

/// What stood in the state before where a part is written now.
#[derive(Clone, Copy)]
enum Was<'a> {
    /// Nobody asks: every node that was ever known is there.
    Any,
    /// `part`, or NONE, inside the node with this digest and these links. They are carried along since every entry of a node that is written asks for them. That a part is the same doesn't mean that it had a node of its own: that is for what stands beside it to say.
    Here { part: Id, node: Digest, links: &'a [Digest] },
}
impl Was<'_> {
    const NOTHING: Self = Self::Here { part: NONE, node: EMPTY, links: &[] };
}

/// What a part belongs to.
#[derive(Clone, Copy)]
enum Of {
    /// So many turns down.
    Map(usize),
    /// So many levels above the items.
    List(u32),
}
/// A part as it was written: where its bytes and its links begin, and whether it is only a link to a node that is there.
struct Part {
    cut: Cut,
    from: usize,
    links: usize,
    linked: bool,
    /// Whether the node is there that it would be.
    there: bool,
}

struct Writer<'a> {
    nodes: &'a Nodes,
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
    values: Vec<Digest>,
}

impl<'a> Writer<'a> {
    /// Writes a part: as a link if it has a node already, unless `open`.
    fn part(&mut self, id: Id, of: Of, open: bool, was: Was<'a>) -> Result<Part> {
        let (from, links, digest) = (self.out.len(), self.links.len(), self.store.digest(id));
        let there = self.is_there(&digest, was);
        let known = || self.new.get(&digest).map_or_else(|| self.nodes.parts.get(&digest).copied(), |(_, cut)| *cut);
        if let Some(cut) = if there && !open { known() } else { None } {
            self.link(&digest, cut);
            return Ok(Part { cut, from, links, linked: true, there });
        }
        if self.left == 0 {
            return Err(Error::Value("it is nested too deep for nodes"));
        }
        self.left -= 1;
        let cut = match (self.store.body(id), of) {
            (Body::Stub { .. }, _) => Err(Error::Missing(digest)),
            (_, Of::List(0)) => self.place(id, 0, was).map(|(cut, _)| cut),
            (&Body::MapInner { left, right }, Of::Map(depth)) => {
                self.out.push(INNER);
                let both = [self.side(was, false, depth), self.side(was, true, depth)];
                self.with(1, &[left, right], Of::Map(depth + 1), &both)
            }
            (&Body::Leaf { value, place }, Of::Map(depth)) => {
                let step = self.nodes.steps.get(&place).ok_or(Error::Edit("a key that nobody named"))?;
                self.out.push(LEAF);
                self.out.extend((step.len() as u32).to_le_bytes());
                self.out.extend(step);
                let own = 5 + step.len();
                let turns = self.turns.take();
                if turns.is_some() {
                    self.near = u16::from_be_bytes([place[0], place[1]]);
                }
                let cut = self.entry(value, own, self.entry_in(was, &place, depth));
                self.turns = turns;
                cut
            }
            (&Body::ListInner { left, right, .. }, Of::List(level)) => {
                self.out.push(INNER);
                let both = [left, right];
                let before = [self.half(was, false, level), self.half(was, true, level)];
                self.with(1, if right == NONE { &both[..1] } else { &both }, Of::List(level - 1), &before)
            }
            _ => Err(Error::Edit("not a part of a map or list")),
        }?;
        self.left += 1;
        Ok(Part { cut, from, links, linked: false, there })
    }
    /// Whether nobody has to be given the node with this digest, if it is one.
    fn is_there(&self, digest: &Digest, was: Was<'a>) -> bool {
        match was {
            Was::Any => true,
            // What stood here had a node of its own, and it is the same one
            Was::Here { node, links, .. } => node == *digest || links.contains(digest) || self.new.contains_key(digest),
        }
    }
    /// What `find` finds one step inside of what stood here.
    fn inside(&self, was: Was<'a>, find: impl FnOnce(&Store, Id) -> Id) -> Was<'a> {
        let Was::Here { part, node, links } = was else { return was };
        let part = if part == NONE { NONE } else { find(self.store, part) };
        if part == NONE {
            return Was::NOTHING;
        }
        let digest = self.store.digest(part);
        if links.contains(&digest) { Was::Here { part, node: digest, links: self.nodes.links_of(&digest) } } else { Was::Here { part, node, links } }
    }
    /// What a part at `depth` of a map has on one side.
    fn side(&self, was: Was<'a>, right: bool, depth: usize) -> Was<'a> {
        self.inside(was, |store, was| match store.body(was) {
            Body::MapInner { left, right: other } => if right { *other } else { *left },
            Body::Leaf { place, .. } if layout::turn(place, depth) == right => was,
            _ => NONE,
        })
    }
    /// The value of the entry `place` in a part of a map.
    fn entry_in(&self, mut was: Was<'a>, place: &Digest, mut depth: usize) -> Was<'a> {
        while let Was::Here { part, .. } = was {
            if part == NONE || !matches!(self.store.body(part), Body::MapInner { .. }) {
                break;
            }
            was = self.side(was, layout::turn(place, depth), depth);
            depth += 1;
        }
        self.inside(was, |store, was| match store.body(was) {
            Body::Leaf { place: at, value } if at == place => *value,
            _ => NONE,
        })
    }
    /// One half of a list part that is so many levels above the items.
    fn half(&self, was: Was<'a>, second: bool, level: u32) -> Was<'a> {
        self.inside(was, |store, was| match store.body(was) {
            Body::ListInner { left, right, level: at } if *at as u32 == level => if second { *right } else { *left },
            // The list was shorter
            _ => if second { NONE } else { was },
        })
    }
    /// What is in a place, if it is the same kind of thing. Of a list its first part that is not above `level`.
    fn root_in(&self, was: Was<'a>, list: Option<u32>) -> Was<'a> {
        let mut was = self.inside(was, |store, was| match store.body(store.content(was)) {
            Body::Map { root, .. } if list.is_none() => *root,
            Body::List { root, .. } if list.is_some() => *root,
            _ => NONE,
        });
        while let (Was::Here { part, .. }, Some(most)) = (was, list) {
            match (part != NONE).then(|| self.store.body(part)) {
                Some(Body::ListInner { level, .. }) if *level as u32 > most => was = self.inside(was, |store, was| match store.body(was) {
                    Body::ListInner { left, .. } => *left,
                    _ => NONE,
                }),
                _ => break,
            }
        }
        was
    }

    fn link(&mut self, digest: &Digest, cut: Cut) {
        self.out.push(CLOSED);
        self.out.push(cut.level | if cut.holds { HOLDS } else { 0 });
        self.out.extend((cut.size.min(u16::MAX as usize) as u16).to_le_bytes());
        self.out.extend(digest);
        self.links.push(*digest);
    }

    /// Writes the parts that lie directly in one that has `own` bytes beside them, and cuts off what has to be a node of its own.
    fn with(&mut self, own: usize, inside: &[Id], of: Of, was: &[Was<'a>]) -> Result<Cut> {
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
                    parts[i] = Some(self.part(id, of, open[i], was[i])?);
                }
            }
            (self.near, self.turns) = (near, turns);
            let empty = inside.iter().filter(|id| **id == NONE).count();
            let (cut, fits) = around(own + empty, parts.iter().flatten().map(|part| part.cut), self.nodes.cut);
            // What has a node now and needs none any more is written out
            let mut again = false;
            for (part, open) in parts.iter().zip(&mut open) {
                if part.as_ref().is_some_and(|p| fits && p.linked && p.cut.level == cut.level) {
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
                if !(part.linked || fits && part.cut.level == cut.level) {
                    let kind = match of { Of::Map(_) => MAP_PART, Of::List(0) => TOP, Of::List(_) => LIST_PART };
                    self.near = begin;
                    self.cut_off(kind, self.store.digest(id), part, to)?;
                    self.near = near;
                }
                to = (part.from, part.links);
            }
            return Ok(cut);
        }
    }

    /// Makes a node of a part whose bytes and links end at `to`, and puts a link in its place.
    fn cut_off(&mut self, kind: u8, digest: Digest, part: &Part, to: (usize, usize)) -> Result<()> {
        let (rest, links) = (self.out.split_off(to.0), self.links.split_off(to.1));
        // One that was cut at another size keeps the node it has: a digest names one node only
        let cut = match self.nodes.parts.get(&digest).filter(|_| part.there) {
            Some(&cut) => {
                self.out.truncate(part.from);
                self.links.truncate(part.links);
                cut
            }
            None => {
                self.seal(kind, digest, part.cut, part.cut.level, part.from, part.links)?;
                part.cut
            }
        };
        self.link(&digest, cut);
        self.out.extend(rest);
        self.links.extend(links);
        Ok(())
    }

    /// Makes a node of all bytes and links from here on. `level`: of what is in it.
    fn seal(&mut self, kind: u8, digest: Digest, cut: Cut, level: u8, from: usize, links: usize) -> Result<()> {
        let mut bytes = Vec::with_capacity(1 + self.out.len() - from);
        bytes.push(kind);
        bytes.extend(self.out.drain(from..));
        let links: Vec<Digest> = self.links.drain(links..).collect();
        if bytes.len() > MAX_NODE {
            return Err(Error::Value("a key or a value is too long for a node"));
        }
        self.add(digest, bytes, links, Some(cut), level);
        Ok(())
    }
    fn add(&mut self, digest: Digest, bytes: Vec<u8>, links: Vec<Digest>, cut: Option<Cut>, level: u8) {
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
        let node = Node { digest, bytes, links: named.collect(), level, near: self.near };
        self.new.insert(digest, (self.made.len() as u32, cut));
        self.made.push((node, links));
    }

    /// Writes the place of an entry's value. A state of its own is only named, and so is what the cut takes off.
    fn entry(&mut self, id: Id, own: usize, was: Was<'a>) -> Result<Cut> {
        let (digest, from, links) = (self.store.digest(id), self.out.len(), self.links.len());
        let there = self.is_there(&digest, was);
        // Named by its digest alone only where its node can be found: one of this write or one that a node names, or else nothing of it is here to write it from.
        // `states` also has what loaded nodes named, and `keep` may have let go of such a node since
        let found = self.new.contains_key(&digest) || self.nodes.from.contains_key(&digest) || matches!(self.store.body(self.store.content(id)), Body::Stub { .. });
        if !(there && found && self.nodes.states.contains(&digest)) {
            // Counted without the key: in a node of its own there is none
            let (cut, alone) = self.place(id, 0, was)?;
            if !self.nodes.cuts_off(alone) {
                if own + cut.size <= self.nodes.cut {
                    return Ok(Cut { size: own + cut.size, ..cut });
                }
                self.out.truncate(from);
                self.links.truncate(links);
                return Ok(self.place(id, own, was)?.0);
            }
            // An item of a list can be the same, and have its node already
            if there && self.nodes.parts.contains_key(&digest) {
                self.out.truncate(from);
                self.links.truncate(links);
            } else {
                self.seal(TOP, digest, cut, alone.level, from, links)?;
            }
            self.values.push(digest);
        }
        self.out.push(STATE);
        self.out.extend(digest);
        self.links.push(digest);
        Ok(Cut { level: 0, size: own + LINK, holds: true })
    }

    /// Writes a place that has `own` bytes before it in the same part. Its cut, and with `own` 0 that of what is in it.
    fn place(&mut self, id: Id, own: usize, was: Was<'a>) -> Result<(Cut, Cut)> {
        let mut own = own;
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
        let whole = |size: usize| Ok((Cut::plain(size), Cut::plain(size)));
        match self.store.body(content) {
            Body::Short { size, bytes } => { self.value(&bytes[..*size as usize]); whole(own + 5 + *size as usize) }
            Body::Value(bytes) => { self.value(bytes); whole(own + 5 + bytes.len()) }
            Body::Record(bytes) => {
                self.out.extend(&**bytes);
                whole(own + 65)
            }
            Body::Map { root, count } => self.container(*count, *root, Of::Map(0), own + 9, self.root_in(was, None)),
            Body::List { root, count } => {
                let level = layout::depth(*count);
                self.container(*count, *root, Of::List(level), own + 9, self.root_in(was, Some(level)))
            }
            Body::Long(long) => {
                self.out.extend(long.count.to_le_bytes());
                if long.count > MAX_LONG {
                    return Err(Error::Value("a text or byte string is too long for nodes"));
                }
                let had = match was {
                    Was::Here { part, .. } => Some(self.pieces_in(part)),
                    Was::Any => None,
                };
                let own = own + 9 + self.row(&long.root, in_rows(long.count), had.as_ref())? * LINK;
                whole(own)
            }
            Body::Stub { .. } => Err(Error::Missing(self.store.digest(content))),
            _ => Err(Error::Edit("not a value")),
        }
    }
    /// The rows and pieces of the long value at `was`, if one stands there.
    fn pieces_in(&self, was: Id) -> BTreeSet<Digest> {
        let mut all = BTreeSet::new();
        if let Some(Body::Long(long)) = (was != NONE).then(|| self.store.body(self.store.content(was))) {
            for one in self.nodes.long.get(&long.root).into_iter().flatten() {
                all.insert(*one);
                if in_rows(long.count) {
                    all.extend(self.nodes.long.get(one).into_iter().flatten());
                }
            }
        }
        all
    }
    /// Writes the pieces that `of` names, or the rows of them, and makes the nodes that are not there. `had`: only these are, and not all that were ever named.
    fn row(&mut self, of: &Digest, rows: bool, had: Option<&BTreeSet<Digest>>) -> Result<usize> {
        let all = self.nodes.long.get(of).ok_or(Error::Edit("a long value that did not come from a node"))?.clone();
        for one in &all {
            if !(self.new.contains_key(one) || self.nodes.from.contains_key(one) && had.is_none_or(|had| had.contains(one))) {
                let (from, links) = (self.out.len(), self.links.len());
                if rows {
                    self.out.push(A_ROW);
                    self.row(one, false, had)?;
                } else {
                    self.out.push(A_PIECE);
                    self.out.extend(&**self.nodes.pieces.get(one).ok_or(Error::Missing(*one))?);
                }
                let (bytes, links) = (self.out.split_off(from), self.links.split_off(links));
                self.add(*one, bytes, links, None, 0);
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
    fn container(&mut self, count: u64, root: Id, of: Of, own: usize, was: Was<'a>) -> Result<(Cut, Cut)> {
        self.out.extend(count.to_le_bytes());
        let inside = if count == 0 { Cut::plain(own) } else { self.with(own, &[root], of, &[was])? };
        Ok((Cut { level: 0, size: inside.size, holds: true }, inside))
    }
}
