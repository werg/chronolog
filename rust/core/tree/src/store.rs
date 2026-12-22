//! Trees in one arena. Nodes are never changed: a new version shares every part that stayed the same, and `release` gives back what no
//! version uses any more. A change first builds the new nodes without hashing them, then `commit` hashes them level by level, side by
//! side. If it fails half way, nothing of it stays.

use crate::layout::{self, Kind, Salt, Salted, PIECE};
use crate::{cbor, hash, keys, Digest, Error, Result, EMPTY};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// A node of a `Store`.
pub type Id = u32;
/// No node: an empty part.
pub(crate) const NONE: Id = Id::MAX;
/// Longer plain values get memory of their own.
const INLINE: usize = 37;

#[derive(Clone, Debug)]
pub(crate) enum Body {
    Free,
    /// Only the digest is known.
    Stub,
    MapInner { left: Id, right: Id },
    Leaf { value: Id, place: Digest },
    /// `level` steps above the items.
    ListInner { left: Id, right: Id, level: u8 },
    Map { root: Id, count: u64, salt: Option<Box<Salt>> },
    List { root: Id, count: u64, salt: Option<Box<Salt>> },
    /// A text or byte string that is cut in pieces. They are hashed and not kept.
    Long(Box<Long>),
    Short { size: u8, bytes: [u8; INLINE] },
    Value { bytes: Box<[u8]>, salt: Option<Box<Salt>> },
    Record(Box<[u8; 64]>),
}

#[derive(Clone, Debug)]
pub(crate) struct Long {
    pub kind: Kind,
    pub count: u64,
    pub root: Digest,
    pub salt: Option<Salt>,
}

#[derive(Default)]
pub struct Store {
    pub(crate) digests: Vec<Digest>,
    pub(crate) bodies: Vec<Body>,
    refs: Vec<u32>,
    /// While a node waits for its hash: 1 above the highest of its children.
    ranks: Vec<u16>,
    free: Vec<Id>,
    /// Made by the change that is under way.
    fresh: Vec<Id>,
    empties: Vec<Digest>,
    /// The nodes looked into, while a witness is recorded.
    pub(crate) seen: Option<Vec<bool>>,
}

/// One change at `path`, a list of steps (layout::step_ok).
#[derive(Clone, Copy, Debug)]
pub struct Edit<'a> {
    pub path: &'a [Vec<u8>],
    pub what: What<'a>,
}

#[derive(Clone, Copy, Debug)]
pub enum What<'a> {
    /// A value in canonical CBOR. A list grows by an edit right after its end.
    Value(&'a [u8]),
    Record(&'a [u8; 64]),
    /// Only a map's entry can go.
    Gone,
}

/// What a map's entry becomes: `value` is NONE when it goes.
#[derive(Clone, Copy)]
struct Entry {
    place: Digest,
    value: Id,
    /// The leaf that has it already.
    leaf: Id,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn digest(&self, id: Id) -> Digest {
        self.digests[id as usize]
    }
    /// Nodes in use, for limits and measurements.
    pub fn nodes(&self) -> usize {
        self.bodies.len() - self.free.len()
    }
    pub(crate) fn body(&self, id: Id) -> &Body {
        &self.bodies[id as usize]
    }

    /// Gives up a tree. What other trees share stays.
    pub fn release(&mut self, id: Id) {
        let mut stack = alloc::vec![id];
        while let Some(id) = stack.pop() {
            let at = id as usize;
            self.refs[at] -= 1;
            if self.refs[at] == 0 {
                stack.extend(children(&self.bodies[at]).into_iter().filter(|c| *c != NONE));
                self.bodies[at] = Body::Free;
                self.free.push(id);
            }
        }
    }

    // ----------------------------------------------------------------------------------------
    // One change

    pub(crate) fn add(&mut self, body: Body) -> Id {
        self.add_known(body, EMPTY)
    }

    pub(crate) fn add_known(&mut self, body: Body, digest: Digest) -> Id {
        let id = match self.free.pop() {
            Some(id) => {
                self.bodies[id as usize] = body;
                self.digests[id as usize] = digest;
                id
            }
            None => {
                self.bodies.push(body);
                self.digests.push(digest);
                self.refs.push(0);
                self.ranks.push(0);
                (self.bodies.len() - 1) as Id
            }
        };
        if let Some(seen) = &mut self.seen {
            seen.resize(self.bodies.len().max(seen.len()), false);
            seen[id as usize] = false;
        }
        self.fresh.push(id);
        id
    }

    /// Runs one change: its nodes are hashed and kept if it succeeds, and gone if it does not.
    pub(crate) fn change(&mut self, run: impl FnOnce(&mut Self) -> Result<Id>) -> Result<Id> {
        let result = run(self);
        match result {
            Ok(root) => self.commit(root),
            Err(_) => {
                for id in core::mem::take(&mut self.fresh) {
                    self.bodies[id as usize] = Body::Free;
                    self.free.push(id);
                }
            }
        }
        result
    }

    fn commit(&mut self, root: Id) {
        // Counts every use from a new node, and finds the new nodes in an order where each comes before what it holds
        let mut order = Vec::with_capacity(self.fresh.len());
        let mut stack = alloc::vec![root];
        while let Some(id) = stack.pop() {
            self.refs[id as usize] += 1;
            if self.refs[id as usize] == 1 {
                order.push(id);
                stack.extend(children(&self.bodies[id as usize]).into_iter().filter(|c| *c != NONE));
            }
        }
        for id in core::mem::take(&mut self.fresh) {
            if self.refs[id as usize] == 0 {
                self.bodies[id as usize] = Body::Free;
                self.free.push(id);
            }
        }
        // By rank, so that all nodes of one rank can be hashed at once
        let mut ranks: Vec<Vec<Id>> = Vec::new();
        for &id in order.iter().rev() {
            let body = &self.bodies[id as usize];
            if matches!(body, Body::Stub) {
                continue;
            }
            if let Body::ListInner { right: NONE, level, .. } = *body {
                if self.empties.len() < level as usize {
                    self.empties = layout::empties(level as u32);
                }
            }
            let below = children(body).into_iter().filter(|c| *c != NONE).map(|c| self.ranks[c as usize]).max().unwrap_or(0);
            self.ranks[id as usize] = below + 1;
            if ranks.len() <= below as usize {
                ranks.resize(below as usize + 1, Vec::new());
            }
            ranks[below as usize].push(id);
        }
        let mut work = [Batch::new(&keys::MAP_INNER), Batch::new(&keys::MAP_LEAF), Batch::new(&keys::LIST_INNER), Batch::new(&keys::TOP), Batch::new(&keys::RECORD)];
        for rank in ranks {
            for &id in &rank {
                self.queue(id, &mut work);
            }
            for batch in &mut work {
                batch.flush(&mut self.digests);
            }
        }
        for id in order {
            self.ranks[id as usize] = 0;
        }
    }

    /// The digest of `id`, whose children have theirs: right away, or with others of its use.
    fn queue(&mut self, id: Id, work: &mut [Batch; 5]) {
        let of = |id: Id| if id == NONE { EMPTY } else { self.digests[id as usize] };
        let (batch, block) = match &self.bodies[id as usize] {
            Body::MapInner { left, right } => (0, hash::join(&of(*left), &of(*right))),
            Body::Leaf { value, place } => (1, hash::join(place, &of(*value))),
            Body::ListInner { left, right, level } => {
                let right = if *right == NONE { self.empties[*level as usize - 1] } else { of(*right) };
                (2, hash::join(&self.digests[*left as usize], &right))
            }
            Body::Map { root, count, salt } => (3, layout::top_block(&of(*root), Kind::Map, *count, salt.as_deref())),
            Body::List { root, count, salt } => (3, layout::top_block(&of(*root), Kind::List, *count, salt.as_deref())),
            Body::Long(l) => (3, layout::top_block(&l.root, l.kind, l.count, l.salt.as_ref())),
            Body::Record(bytes) => (4, **bytes),
            Body::Short { size, bytes } => {
                self.digests[id as usize] = layout::value(&bytes[..*size as usize], None);
                return;
            }
            Body::Value { bytes, salt } => {
                self.digests[id as usize] = layout::value(bytes, salt.as_deref());
                return;
            }
            Body::Stub | Body::Free => return,
        };
        work[batch].add(id, block, &mut self.digests);
    }

    /// `id`, about to be looked into.
    pub(crate) fn open(&mut self, id: Id) -> Result<&Body> {
        if let Some(seen) = &mut self.seen {
            seen[id as usize] = true;
        }
        match &self.bodies[id as usize] {
            Body::Stub => Err(Error::Missing(self.digests[id as usize])),
            body => Ok(body),
        }
    }

    // ----------------------------------------------------------------------------------------
    // Maps

    pub(crate) fn join_map(&mut self, left: Id, right: Id) -> Result<Id> {
        if left == NONE || right == NONE {
            let one = if left == NONE { right } else { left };
            // What stands alone moves up if it is a leaf, so one has to look
            if one == NONE || matches!(self.open(one)?, Body::Leaf { .. }) {
                return Ok(one);
            }
        }
        Ok(self.add(Body::MapInner { left, right }))
    }

    /// The part `node` of a map at `depth` after `changes`, which rise by place. `grown` counts entries that came, less those that went.
    fn map_with(&mut self, node: Id, depth: usize, changes: &[Entry], grown: &mut i64) -> Result<Id> {
        if changes.is_empty() {
            return Ok(node);
        }
        let old = match if node == NONE { None } else { Some(self.open(node)?) } {
            Some(&Body::MapInner { left, right }) => {
                let (l, r) = changes.split_at(changes.partition_point(|c| !layout::turn(&c.place, depth)));
                let new_left = self.map_with(left, depth + 1, l, grown)?;
                let new_right = self.map_with(right, depth + 1, r, grown)?;
                return if new_left == left && new_right == right { Ok(node) } else { self.join_map(new_left, new_right) };
            }
            Some(&Body::Leaf { value, place }) => Some(Entry { place, value, leaf: node }),
            Some(_) => return Err(Error::Edit("not a map")),
            None => None,
        };
        // A part that has one entry at most: what it has afterwards
        let mut entries: Vec<Entry> = Vec::with_capacity(changes.len() + 1);
        entries.extend(changes.iter().filter(|c| c.value != NONE));
        if let Some(old) = old {
            match changes.binary_search_by(|c| c.place.cmp(&old.place)) {
                // Set to what it was
                Ok(i) if changes[i].value == old.value => return self.with_only(changes, i, old, depth, grown),
                Ok(_) => {}
                Err(_) => {
                    let at = entries.partition_point(|e| e.place < old.place);
                    entries.insert(at, old);
                }
            }
            *grown -= 1;
        }
        *grown += entries.len() as i64;
        self.map_of(depth, &entries)
    }

    /// `map_with` for a leaf whose own change keeps its value.
    fn with_only(&mut self, changes: &[Entry], at: usize, old: Entry, depth: usize, grown: &mut i64) -> Result<Id> {
        let mut entries: Vec<Entry> = changes.to_vec();
        entries[at] = old;
        entries.retain(|e| e.value != NONE);
        *grown += entries.len() as i64 - 1;
        self.map_of(depth, &entries)
    }

    fn map_of(&mut self, depth: usize, entries: &[Entry]) -> Result<Id> {
        match entries {
            [] => Ok(NONE),
            [e] => Ok(if e.leaf != NONE { e.leaf } else { self.add(Body::Leaf { place: e.place, value: e.value }) }),
            _ => {
                let (l, r) = entries.split_at(entries.partition_point(|e| !layout::turn(&e.place, depth)));
                let left = self.map_of(depth + 1, l)?;
                let right = self.map_of(depth + 1, r)?;
                self.join_map(left, right)
            }
        }
    }

    fn close_map(&mut self, root: Id, count: u64, salt: Option<Salt>) -> Id {
        self.add(Body::Map { root, count, salt: salt.map(Box::new) })
    }

    fn map_get(&mut self, root: Id, place: &Digest) -> Result<Id> {
        let mut node = root;
        let mut depth = 0;
        while node != NONE {
            match self.open(node)? {
                Body::MapInner { left, right } => node = if layout::turn(place, depth) { *right } else { *left },
                Body::Leaf { value, place: at } => return Ok(if at == place { *value } else { NONE }),
                _ => return Err(Error::Edit("not a map")),
            }
            depth += 1;
        }
        Ok(NONE)
    }

    // ----------------------------------------------------------------------------------------
    // Lists

    /// The list under `root` with `before` items, cut or grown to `count`, with `changes`, which rise by number. Every item past the old end
    /// must be among them.
    fn list_with(&mut self, mut root: Id, before: u64, count: u64, changes: &[(u64, Id)]) -> Result<Id> {
        if changes.last().is_some_and(|c| c.0 >= count) {
            return Err(Error::Edit("a change past the end of a list"));
        }
        let first_new = changes.partition_point(|c| c.0 < before);
        if changes[first_new..].iter().zip(before..).any(|(c, i)| c.0 != i) || (changes.len() - first_new) as u64 != count.saturating_sub(before) {
            return Err(Error::Edit("a new item is missing"));
        }
        if count == 0 {
            return Ok(NONE);
        }
        let depth = layout::depth(count);
        let mut height = layout::depth(before);
        // Shorter: the part that stays is the leftmost
        while height > depth {
            root = self.list_inner(root)?.0;
            height -= 1;
        }
        self.list_part(root, height, depth, 0, count, before, changes)
    }

    fn list_inner(&mut self, node: Id) -> Result<(Id, Id)> {
        match self.open(node)? {
            Body::ListInner { left, right, .. } => Ok((*left, *right)),
            _ => Err(Error::Edit("not a list")),
        }
    }

    /// The part of `2^level` items from `start`. `node` is the old one, `height` levels high (lower than `level` only at the left edge of a list that
    /// grows).
    #[allow(clippy::too_many_arguments)]
    fn list_part(&mut self, node: Id, height: u32, level: u32, start: u64, count: u64, before: u64, changes: &[(u64, Id)]) -> Result<Id> {
        if level == 0 {
            return Ok(changes.first().map_or(node, |c| c.1));
        }
        let same_height = node != NONE && height == level;
        if changes.is_empty() && same_height && (count == before || count.min(before) - start >= 1 << level) {
            return Ok(node);
        }
        let half = start + (1 << (level - 1));
        let (l, r) = changes.split_at(changes.partition_point(|c| c.0 < half));
        let (left, right) = if same_height { self.list_inner(node)? } else { (node, NONE) };
        let new_left = self.list_part(left, if same_height { level - 1 } else { height }, level - 1, start, count, before, l)?;
        let new_right = if half >= count { NONE } else { self.list_part(right, if right == NONE { 0 } else { level - 1 }, level - 1, half, count, before, r)? };
        if same_height && new_left == left && new_right == right {
            return Ok(node);
        }
        Ok(self.add(Body::ListInner { left: new_left, right: new_right, level: level as u8 }))
    }

    fn list_get(&mut self, root: Id, count: u64, index: u64) -> Result<Id> {
        let mut node = root;
        for level in (0..layout::depth(count)).rev() {
            let (left, right) = self.list_inner(node)?;
            node = if index >> level & 1 == 1 { right } else { left };
        }
        Ok(node)
    }

    // ----------------------------------------------------------------------------------------
    // Values

    /// The tree of a value in canonical CBOR; in a private domain with the salts of its place.
    pub fn build(&mut self, value: &[u8], salted: Option<&Salted>) -> Result<Id> {
        self.change(|s| s.value(value, salted))
    }

    fn value(&mut self, item: &[u8], salted: Option<&Salted>) -> Result<Id> {
        let (major, n, size) = cbor::head(item, 0)?;
        if cbor::end(item, 0, cbor::MAX_NESTING)? != item.len() {
            return Err(Error::Value("something follows its end"));
        }
        match major {
            4 => {
                let mut items = Vec::new();
                let mut at = size;
                for index in 0..n {
                    let to = cbor::end(item, at, cbor::MAX_NESTING)?;
                    items.push((index, self.value(&item[at..to], salted.map(|s| s.item(index)).as_ref())?));
                    at = to;
                }
                let root = self.list_with(NONE, 0, n, &items)?;
                Ok(self.add(Body::List { root, count: n, salt: salted.map(|s| Box::new(s.salt)) }))
            }
            5 if cbor::f64_text(item).is_none() => {
                let mut entries = Vec::new();
                let mut members = cbor::Members::new(item)?;
                while let Some((key, value)) = members.next()? {
                    let place = layout::place(&cbor::key_step(key)?);
                    entries.push(Entry { place, value: self.value(value, salted.map(|s| s.member(&place)).as_ref())?, leaf: NONE });
                }
                entries.sort_unstable_by_key(|e| e.place);
                let root = self.map_of(0, &entries)?;
                Ok(self.close_map(root, n, salted.map(|s| s.salt)))
            }
            _ if !cbor::plain(item) => Err(Error::Value("not a plain value in its one form")),
            2 | 3 if n > PIECE as u64 => {
                let pieces = item[size..].chunks(PIECE).enumerate().map(|(i, p)| layout::piece(p, salted.map(|s| s.item(i as u64).salt).as_ref()));
                let root = layout::list_root(pieces.collect());
                let kind = if major == 3 { Kind::Text } else { Kind::Bytes };
                Ok(self.add(Body::Long(Box::new(Long { kind, count: n, root, salt: salted.map(|s| s.salt) }))))
            }
            _ => Ok(self.plain(item, salted.map(|s| s.salt))),
        }
    }

    pub(crate) fn plain(&mut self, item: &[u8], salt: Option<Salt>) -> Id {
        if salt.is_none() && item.len() <= INLINE {
            let mut bytes = [0; INLINE];
            bytes[..item.len()].copy_from_slice(item);
            return self.add(Body::Short { size: item.len() as u8, bytes });
        }
        self.add(Body::Value { bytes: item.into(), salt: salt.map(Box::new) })
    }

    /// The tree of `new`, made from `tree`, which is the one of `old`. Only what differs is hashed.
    pub fn update(&mut self, tree: Id, old: &[u8], new: &[u8], salted: Option<&Salted>) -> Result<Id> {
        self.change(|s| s.next(tree, old, new, salted))
    }

    fn next(&mut self, node: Id, old: &[u8], new: &[u8], salted: Option<&Salted>) -> Result<Id> {
        if old == new {
            return Ok(node);
        }
        let (was, before, old_at) = cbor::head(old, 0)?;
        let (is, count, new_at) = cbor::head(new, 0)?;
        let number = cbor::f64_text(old).is_some() || cbor::f64_text(new).is_some();
        if was != is || number || !matches!(is, 4 | 5) {
            return self.value(new, salted);
        }
        if cbor::end(new, 0, cbor::MAX_NESTING)? != new.len() {
            return Err(Error::Value("something follows its end"));
        }
        let mismatch = Err(Error::Edit("this is not the tree of the value it is said to come from"));
        if is == 4 {
            let Body::List { root, count: had, .. } = *self.open(node)? else { return mismatch };
            if had != before {
                return mismatch;
            }
            let (mut a, mut b) = (old_at, new_at);
            let mut changes = Vec::new();
            for index in 0..count {
                let to = cbor::end(new, b, cbor::MAX_NESTING)?;
                let item = &new[b..to];
                b = to;
                let below = salted.map(|s| s.item(index));
                if index < before {
                    let to = cbor::end(old, a, cbor::MAX_NESTING)?;
                    let was = &old[a..to];
                    a = to;
                    if was != item {
                        let node = self.list_get(root, before, index)?;
                        changes.push((index, self.next(node, was, item, below.as_ref())?));
                    }
                } else {
                    changes.push((index, self.value(item, below.as_ref())?));
                }
            }
            let root = self.list_with(root, before, count, &changes)?;
            return Ok(self.add(Body::List { root, count, salt: salted.map(|s| Box::new(s.salt)) }));
        }
        let Body::Map { root, count: had, .. } = *self.open(node)? else { return mismatch };
        if had != before {
            return mismatch;
        }
        let (mut olds, mut news) = (cbor::Members::new(old)?, cbor::Members::new(new)?);
        let (mut a, mut b) = (olds.next()?, news.next()?);
        let mut changes = Vec::new();
        loop {
            // Both rise in the same order
            let order = match (&a, &b) {
                (None, None) => break,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => cbor::order(a.0, b.0),
            };
            if order == Ordering::Less {
                changes.push(Entry { place: layout::place(&cbor::key_step(a.unwrap().0)?), value: NONE, leaf: NONE });
                a = olds.next()?;
                continue;
            }
            let (key, value) = b.unwrap();
            let was = if order == Ordering::Equal { a.map(|a| a.1) } else { None };
            if was != Some(value) {
                let place = layout::place(&cbor::key_step(key)?);
                let below = salted.map(|s| s.member(&place));
                let value = match was {
                    None => self.value(value, below.as_ref())?,
                    Some(was) => match self.map_get(root, &place)? {
                        NONE => return mismatch,
                        node => self.next(node, was, value, below.as_ref())?,
                    },
                };
                changes.push(Entry { place, value, leaf: NONE });
            }
            if order == Ordering::Equal {
                a = olds.next()?;
            }
            b = news.next()?;
        }
        self.map_changed(root, before, changes, salted)
    }

    fn map_changed(&mut self, root: Id, count: u64, mut changes: Vec<Entry>, salted: Option<&Salted>) -> Result<Id> {
        changes.sort_unstable_by_key(|e| e.place);
        let mut grown = 0;
        let root = self.map_with(root, 0, &changes, &mut grown)?;
        Ok(self.close_map(root, count.wrapping_add_signed(grown), salted.map(|s| s.salt)))
    }

    // ----------------------------------------------------------------------------------------
    // Paths

    /// The node at `path`, or NONE.
    pub(crate) fn at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Id> {
        if !path.iter().all(|s| layout::step_ok(s)) {
            return Err(Error::Edit("a step of a path is text, bytes or a whole number"));
        }
        let mut node = tree;
        for step in path {
            node = match *self.open(node)? {
                Body::Map { root, .. } => self.map_get(root, &layout::place(step))?,
                Body::List { root, count, .. } => match layout::index(step, count) {
                    Some(index) => self.list_get(root, count, index)?,
                    None => NONE,
                },
                _ => NONE,
            };
            if node == NONE {
                break;
            }
        }
        if node != NONE {
            self.open(node)?;
        }
        Ok(node)
    }

    /// The salts of the place at `path` below a tree with `salted`.
    pub fn salted_at(&mut self, tree: Id, path: &[Vec<u8>], salted: &Salted) -> Result<Salted> {
        let mut at = *salted;
        for (i, step) in path.iter().enumerate() {
            let node = self.at(tree, &path[..i])?;
            at = match (node != NONE).then(|| self.body(node)) {
                Some(Body::List { count, .. }) => at.item(layout::index(step, *count).ok_or(Error::Edit("no such item"))?),
                _ => at.member(&layout::place(step)),
            };
        }
        Ok(at)
    }

    /// The tree after `edits`, all at once. Every place an edit goes through must exist, and no edit may lie inside another.
    pub fn edit(&mut self, tree: Id, edits: &[Edit], salted: Option<&Salted>) -> Result<Id> {
        if !edits.iter().all(|e| e.path.iter().all(|s| layout::step_ok(s))) {
            return Err(Error::Edit("a step of a path is text, bytes or a whole number"));
        }
        let mut sorted: Vec<&Edit> = edits.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(b.path));
        self.change(|s| if sorted.is_empty() { Ok(tree) } else { s.edited(tree, 0, &sorted, salted) })
    }

    /// `edits` agree in the first `depth` steps, which lead to `node`, and rise by path.
    fn edited(&mut self, node: Id, depth: usize, edits: &[&Edit], salted: Option<&Salted>) -> Result<Id> {
        if edits[0].path.len() == depth {
            if edits.len() > 1 {
                return Err(Error::Edit("one place is changed twice"));
            }
            return match edits[0].what {
                What::Value(item) => self.value(item, salted),
                What::Record(bytes) => Ok(self.add(Body::Record(Box::new(*bytes)))),
                What::Gone => Err(Error::Edit("a state cannot go")),
            };
        }
        if node == NONE {
            return Err(Error::Edit("an edit goes through a place that is not there"));
        }
        let (list, root, count, private) = match self.open(node)? {
            Body::Map { root, count, salt } => (false, *root, *count, salt.is_some()),
            Body::List { root, count, salt } => (true, *root, *count, salt.is_some()),
            _ => return Err(Error::Edit("an edit goes through a place that has nothing inside")),
        };
        if private && salted.is_none() {
            return Err(Error::Edit("a private state is changed only with its secret"));
        }
        let mut entries = Vec::new();
        let mut items = Vec::new();
        for group in edits.chunk_by(|a, b| a.path[depth] == b.path[depth]) {
            let step = &group[0].path[depth];
            // An edit that ends here sets this member, whatever it was
            let ends = group[0].path.len() == depth + 1;
            let gone = ends && matches!(group[0].what, What::Gone);
            if gone && group.len() > 1 {
                return Err(Error::Edit("one place is changed twice"));
            }
            if list {
                if gone {
                    return Err(Error::Edit("an item of a list cannot go"));
                }
                let index = layout::index(step, u64::MAX).ok_or(Error::Edit("an item of a list has a number"))?;
                let old = if ends || index >= count { NONE } else { self.list_get(root, count, index)? };
                items.push((index, self.edited(old, depth + 1, group, salted.map(|s| s.item(index)).as_ref())?));
            } else {
                let place = layout::place(step);
                let old = if ends { NONE } else { self.map_get(root, &place)? };
                let value = if gone { NONE } else { self.edited(old, depth + 1, group, salted.map(|s| s.member(&place)).as_ref())? };
                entries.push(Entry { place, value, leaf: NONE });
            }
        }
        if !list {
            return self.map_changed(root, count, entries, salted);
        }
        items.sort_unstable_by_key(|i| i.0);
        let after = count.max(items.last().map_or(0, |i| i.0.saturating_add(1)));
        let root = self.list_with(root, count, after, &items)?;
        Ok(self.add(Body::List { root, count: after, salt: salted.map(|s| Box::new(s.salt)) }))
    }
}

pub(crate) fn children(body: &Body) -> [Id; 2] {
    match *body {
        Body::MapInner { left, right } | Body::ListInner { left, right, .. } => [left, right],
        Body::Leaf { value, .. } => [value, NONE],
        Body::Map { root, .. } | Body::List { root, .. } => [root, NONE],
        _ => [NONE, NONE],
    }
}

/// Nodes of one use that can be hashed at once.
struct Batch {
    key: &'static Digest,
    size: usize,
    ids: [Id; 16],
    blocks: [hash::Block; 16],
}

impl Batch {
    fn new(key: &'static Digest) -> Self {
        Self { key, size: 0, ids: [0; 16], blocks: [[0; 64]; 16] }
    }
    fn add(&mut self, id: Id, block: hash::Block, digests: &mut [Digest]) {
        self.ids[self.size] = id;
        self.blocks[self.size] = block;
        self.size += 1;
        if self.size == 16 {
            self.flush(digests);
        }
    }
    fn flush(&mut self, digests: &mut [Digest]) {
        if self.size > 0 {
            hash::nodes(self.key, &self.blocks[..self.size], |i, digest| digests[self.ids[i] as usize] = *digest);
            self.size = 0;
        }
    }
}
