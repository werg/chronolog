//! Trees in one arena. Nodes are never changed: a new version shares every part that stayed the same, and `release` gives back what no
//! version uses any more. A change first builds the new nodes without hashing them, then `commit` hashes them level by level, side by
//! side. If it fails half way, also for want of memory, nothing of it stays.

use crate::layout::{self, At, Key, Kind, MAX_COUNT, MAX_DEPTH, PIECE};
use crate::{cbor, hash, keys, push, room, Digest, Error, Result, EMPTY};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// A node of a `Store`.
pub type Id = u32;
/// No node: an empty part.
pub(crate) const NONE: Id = Id::MAX;
/// Longer plain values get memory of their own.
const INLINE: usize = 37;

#[derive(Clone, Debug)]
pub(crate) enum Body {
    /// Not in use, and the next one that is not.
    Free(Id),
    /// Only the digest is known. `private`: it comes from a private state.
    Stub { private: bool },
    MapInner { left: Id, right: Id },
    Leaf { value: Id, place: Digest },
    /// `level` steps above the items.
    ListInner { left: Id, right: Id, level: u8 },
    Map { root: Id, count: u64 },
    List { root: Id, count: u64 },
    /// A text or byte string that is cut in pieces. They are hashed and not kept.
    Long(Box<Long>),
    Short { size: u8, bytes: [u8; INLINE] },
    Value(Box<[u8]>),
    Record(Box<[u8; 64]>),
    /// A place of a private state, over what stands there. Until its hash is made it has the secret instead of the salt, and then for one step
    /// neither: the salt is in place of its digest.
    Blind { content: Id, salt: Digest },
    Secret { content: Id, secret: Digest },
    Salting { content: Id },
}

#[derive(Clone, Debug)]
pub(crate) struct Long {
    pub kind: Kind,
    pub count: u64,
    pub root: Digest,
}

/// What was looked into while a witness is recorded.
#[derive(Default)]
pub(crate) struct Recording {
    pub seen: Vec<bool>,
    /// It shows entries of a private map that nobody asked for.
    pub neighbours: bool,
}

pub struct Store {
    pub(crate) digests: Vec<Digest>,
    pub(crate) bodies: Vec<Body>,
    /// While a tree is given up: the next node to go.
    refs: Vec<u32>,
    free: Id,
    used: usize,
    /// The most nodes there may be.
    most: usize,
    /// Made by the change that is under way.
    fresh: Vec<Id>,
    empties: Vec<Digest>,
    /// The innermost comes last.
    pub(crate) recordings: Vec<Recording>,
}

impl Default for Store {
    fn default() -> Self {
        Self::with_most(NONE as usize)
    }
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
    /// A state of its own of which only the root is known: what stands there is `Missing`. Nothing checks the root, so it has to come from someone who made it.
    /// It stands in a map. `private` tells whether it is that of a private state, which has to have its keys from this place (`keys_at`).
    Known { root: &'a Digest, private: bool },
    /// Nothing is there any more: a map's entry, or items at the end of a list.
    Gone,
}

impl Edit<'_> {
    /// Whether that may stand under such a key: an amount, a map of amounts that has none yet, or anything else.
    fn fits(&self) -> Result<()> {
        let fits = match (self.path.last().and_then(|step| step.first()), self.what) {
            (Some(&(layout::AMOUNT | layout::AMOUNTS)), What::Gone) => true,
            (Some(&layout::AMOUNT), What::Value(value)) => cbor::amount(value),
            (Some(&layout::AMOUNTS), What::Value(value)) => value == [0xa0],
            (Some(&(layout::AMOUNT | layout::AMOUNTS)), _) => false,
            _ => true,
        };
        if fits { Ok(()) } else { Err(Error::Edit("something else than an amount in place of one")) }
    }
    /// Whether it sets a map or a list that is not empty, by the head alone.
    fn holds_something(&self) -> bool {
        matches!(self.what, What::Value(value) if matches!(cbor::head(value, 0), Ok((4 | 5, 1.., _))))
    }
}

/// The keys a private state has had, oldest first: for each state key both keys of its root (`Key::root`), or of the place where it stands in a larger
/// state (`Store::keys_at`). What an edit writes gets the last one. Which of them a place was written with is told by its salt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateKeys(Vec<Key>);

impl StateKeys {
    pub fn new(keys: &[Key]) -> Result<Self> {
        if keys.is_empty() { Err(Error::Edit("a private state has a key")) } else { Ok(Self(keys.to_vec())) }
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Key> + ExactSizeIterator {
        self.0.iter()
    }
    /// The one to write with.
    pub fn last(&self) -> &Key {
        &self.0[self.0.len() - 1]
    }
}

/// What one edit needs at one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditKey {
    /// Of the key that the edit writes with.
    pub secret: Digest,
    /// The same key's, where the edit sets a map or a list with something in it.
    pub inside: Option<Digest>,
    /// The one that made the salt which stands there, if it is another.
    pub old: Option<Digest>,
}

impl EditKey {
    fn known(&self) -> (Digest, Inside, Option<Digest>) {
        (self.secret, self.inside.map_or(Inside::Unknown, Inside::Known), self.old)
    }
}

/// The keys that one edit needs and no more, for a judge who must not become a reader.
///
/// **The tree cannot tell every wrong key.** Only an old secret is checked. A wrong new one gives another root and no error. So keys from somebody else count
/// only if whoever answers for the step has committed to their `hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditKeys(Vec<(Vec<Vec<u8>>, EditKey)>);

impl EditKeys {
    /// Those of some places by their paths, each once.
    pub fn new(mut all: Vec<(Vec<Vec<u8>>, EditKey)>) -> Result<Self> {
        all.sort_by(|a, b| a.0.cmp(&b.0));
        if all.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Edit("two keys for one place"));
        }
        Ok(Self(all))
    }

    pub fn iter(&self) -> impl Iterator<Item = &(Vec<Vec<u8>>, EditKey)> {
        self.0.iter()
    }

    /// As they are handed over and hashed: by path, each `steps (4) ‖ (length (4) ‖ step) ‖ form ‖ secret ‖ [inside] ‖ [old]`, where the form is 1, and 1 more
    /// with an inside, and 2 more with an old secret.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, key) in &self.0 {
            out.extend((path.len() as u32).to_le_bytes());
            for step in path {
                out.extend((step.len() as u32).to_le_bytes());
                out.extend(step);
            }
            out.push(1 + key.inside.is_some() as u8 + 2 * key.old.is_some() as u8);
            out.extend(key.secret.iter().chain(key.inside.iter().flatten()).chain(key.old.iter().flatten()));
        }
        out
    }

    /// Reads `bytes` in the one form there is.
    pub fn read(bytes: &[u8]) -> Result<Self> {
        const BAD: Error = Error::Edit("these are no keys");
        fn take<'a>(b: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
            let some = b.get(..size).ok_or(BAD)?;
            *b = &b[size..];
            Ok(some)
        }
        fn size(b: &mut &[u8]) -> Result<usize> {
            Ok(u32::from_le_bytes(take(b, 4)?.try_into().unwrap()) as usize)
        }
        fn digest(b: &mut &[u8]) -> Result<Digest> {
            Ok(take(b, 32)?.try_into().unwrap())
        }
        let mut b = bytes;
        let mut all: Vec<(Vec<Vec<u8>>, EditKey)> = Vec::new();
        while !b.is_empty() {
            let mut path = Vec::new();
            for _ in 0..size(&mut b)? {
                let size = size(&mut b)?;
                path.push(take(&mut b, size)?.to_vec());
            }
            steps_ok(&path)?;
            let form = take(&mut b, 1)?[0];
            if !(1..=4).contains(&form) || all.last().is_some_and(|last| last.0 >= path) {
                return Err(BAD);
            }
            let secret = digest(&mut b)?;
            let inside = if form % 2 == 0 { Some(digest(&mut b)?) } else { None };
            let old = if form > 2 { Some(digest(&mut b)?) } else { None };
            // One that does not differ is not written
            if old == Some(secret) {
                return Err(BAD);
            }
            all.push((path, EditKey { secret, inside, old }));
        }
        Ok(Self(all))
    }

    /// What the maker of a private step commits to, so that nobody can hand a judge other keys.
    pub fn hash(&self) -> Digest {
        hash::bytes(&keys::EDIT_KEYS, &self.bytes())
    }

    fn at(&self, path: &[Vec<u8>]) -> Result<&EditKey> {
        self.0.binary_search_by(|k| k.0.as_slice().cmp(path)).map(|i| &self.0[i].1).map_err(|_| Error::Edit("a key is missing"))
    }
}

/// What opens a private state for an edit.
#[derive(Clone, Copy, Debug)]
pub enum Keys<'a> {
    State(&'a StateKeys),
    Edit(&'a EditKeys),
}

/// The inside of a place for what is written there: known, or made only when something is found there.
#[derive(Clone, Copy)]
enum Inside {
    Known(Digest),
    /// The inside around it, and its own place or number.
    Of(Digest, At),
    /// Nobody gave it.
    Unknown,
}

impl Inside {
    fn get(&self) -> Result<Digest> {
        match self {
            Self::Known(inside) => Ok(*inside),
            Self::Of(around, at) => Ok(layout::inside(around, at)),
            Self::Unknown => Err(Error::Edit("a key is missing")),
        }
    }
}

/// Where an edit is in a private state.
struct Within<'u, 'a> {
    keys: Keys<'a>,
    /// The place around it, and its own place or number in that.
    up: Option<(&'u Within<'u, 'a>, At)>,
    /// Both of the key that the edit writes with.
    secret: Digest,
    inside: Inside,
    /// The secret that made the salt here, if it is another: given, or with the state keys found once the place is open.
    old: Option<Digest>,
    /// Which of the state keys that is, or the last one, and its keys here.
    wrote: Option<(usize, Key)>,
}

impl<'a> Within<'_, 'a> {
    fn root(keys: Keys<'a>) -> Result<Self> {
        let (secret, inside, old) = match keys {
            Keys::State(all) => (all.last().secret, Inside::Known(all.last().inside), None),
            Keys::Edit(some) => some.at(&[])?.known(),
        };
        Ok(Self { keys, up: None, secret, inside, old, wrote: None })
    }
    /// The place at `path`, which is `at` (its place or number) in this one.
    fn next(&mut self, path: &[Vec<u8>], at: &At) -> Result<Within<'_, 'a>> {
        let (secret, inside, old) = match self.keys {
            Keys::State(_) => {
                let around = self.inside.get()?;
                self.inside = Inside::Known(around);
                (layout::secret(&around, at), Inside::Of(around, *at), None)
            }
            Keys::Edit(some) => some.at(path)?.known(),
        };
        Ok(Within { keys: self.keys, up: Some((self, *at)), secret, inside, old, wrote: None })
    }
    /// The keys here of the state key `n`.
    fn of(&self, all: &StateKeys, n: usize) -> Key {
        match (self.wrote, self.up) {
            (Some((wrote, key)), _) if wrote == n => key,
            (_, Some((up, at))) => up.of(all, n).member(&at),
            (_, None) => all.0[n],
        }
    }
    /// Whether `salt`, which stands here over `digest`, is made with one of the keys.
    fn opens(&mut self, salt: &Digest, digest: &Digest) -> bool {
        match self.keys {
            Keys::Edit(_) => *salt == layout::salt(&self.old.unwrap_or(self.secret), digest),
            Keys::State(all) => {
                // Mostly it is the last one, or the one that wrote the place around
                let around = self.up.and_then(|(up, _)| up.wrote).map(|(n, _)| n);
                self.wrote = around.into_iter().chain((0..all.0.len()).rev()).map(|n| (n, self.of(all, n))).find(|(_, key)| *salt == layout::salt(&key.secret, digest));
                self.old = self.wrote.map(|(_, key)| key.secret).filter(|old| *old != self.secret);
                self.wrote.is_some()
            }
        }
    }
    /// Whether these keys are enough to set what `edit` sets here.
    fn holds(&self, edit: &Edit) -> bool {
        !edit.holds_something() || !matches!(self.inside, Inside::Unknown)
    }
}

/// What a map's entry becomes: `value` is NONE when it goes.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub place: Digest,
    pub value: Id,
    /// The leaf that has it already, if it stays.
    pub leaf: Id,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }
    /// With room for so many nodes. A change that needs more is `Error::Memory`.
    pub fn with_most(nodes: usize) -> Self {
        Self {
            digests: Vec::new(), bodies: Vec::new(), refs: Vec::new(), free: NONE, used: 0, most: nodes.min(NONE as usize), fresh: Vec::new(), empties: Vec::new(),
            recordings: Vec::new(),
        }
    }

    pub fn digest(&self, id: Id) -> Digest {
        self.digests[id as usize]
    }
    /// Nodes in use, for limits and measurements.
    pub fn nodes(&self) -> usize {
        self.used
    }
    pub(crate) fn body(&self, id: Id) -> &Body {
        &self.bodies[id as usize]
    }
    /// Whether a tree is a private state's.
    pub fn is_private(&self, tree: Id) -> bool {
        matches!(self.body(tree), Body::Blind { .. } | Body::Stub { private: true })
    }

    /// Gives up a tree. What other trees share stays. It needs no memory, so it works when there is none left.
    pub fn release(&mut self, id: Id) {
        let mut gone = NONE;
        self.drop(id, &mut gone);
        while gone != NONE {
            let id = gone;
            gone = core::mem::take(&mut self.refs[id as usize]);
            for child in children(&self.bodies[id as usize]) {
                self.drop(child, &mut gone);
            }
            self.give(id);
        }
    }
    fn drop(&mut self, id: Id, gone: &mut Id) {
        if id != NONE {
            let refs = &mut self.refs[id as usize];
            *refs -= 1;
            if *refs == 0 {
                *refs = core::mem::replace(gone, id);
            }
        }
    }
    fn give(&mut self, id: Id) {
        self.bodies[id as usize] = Body::Free(self.free);
        self.free = id;
        self.used -= 1;
    }

    // ----------------------------------------------------------------------------------------
    // One change

    pub(crate) fn add(&mut self, body: Body) -> Result<Id> {
        self.add_known(body, EMPTY)
    }

    pub(crate) fn add_known(&mut self, body: Body, digest: Digest) -> Result<Id> {
        if self.used >= self.most {
            return Err(Error::Memory);
        }
        push(&mut self.fresh, self.free)?;
        let id = if let Some(Body::Free(next)) = self.bodies.get(self.free as usize) {
            let id = core::mem::replace(&mut self.free, *next);
            self.bodies[id as usize] = body;
            self.digests[id as usize] = digest;
            for recording in &mut self.recordings {
                if let Some(seen) = recording.seen.get_mut(id as usize) {
                    *seen = false;
                }
            }
            id
        } else {
            let id = self.bodies.len() as Id;
            if let Err(full) = room_for(&mut self.bodies).and(room_for(&mut self.digests)).and(room_for(&mut self.refs)) {
                self.fresh.pop();
                return Err(full);
            }
            self.bodies.push(body);
            self.digests.push(digest);
            self.refs.push(0);
            id
        };
        *self.fresh.last_mut().unwrap() = id;
        self.used += 1;
        Ok(id)
    }

    /// Runs one change: its nodes are hashed and kept if it succeeds, and gone if it does not.
    pub(crate) fn change(&mut self, run: impl FnOnce(&mut Self) -> Result<Id>) -> Result<Id> {
        let result = run(self).and_then(|root| self.commit(root).map(|()| root));
        // All that no tree uses: everything, if it failed
        for id in core::mem::take(&mut self.fresh) {
            if self.refs[id as usize] == 0 {
                self.give(id);
            }
        }
        result
    }

    fn commit(&mut self, root: Id) -> Result<()> {
        // Counts every use from a new node, and finds the new nodes level by level from the root. Each has one node above it
        let mut order: Vec<Id> = Vec::new();
        room(&mut order, self.fresh.len())?;
        let mut levels: Vec<usize> = Vec::new();
        self.refs[root as usize] += 1;
        if self.refs[root as usize] == 1 {
            order.push(root);
        }
        let mut from = 0;
        while from < order.len() {
            if let Err(full) = push(&mut levels, from) {
                self.refs[root as usize] -= 1;
                for &id in &order[..from] {
                    for child in children(&self.bodies[id as usize]).into_iter().filter(|c| *c != NONE) {
                        self.refs[child as usize] -= 1;
                    }
                }
                return Err(full);
            }
            let to = order.len();
            for i in from..to {
                let body = &self.bodies[order[i] as usize];
                if let Body::ListInner { right: NONE, level, .. } = *body {
                    if self.empties.len() < level as usize {
                        self.empties = layout::empties(level as u32);
                    }
                }
                for child in children(body).into_iter().filter(|c| *c != NONE) {
                    self.refs[child as usize] += 1;
                    if self.refs[child as usize] == 1 {
                        order.push(child);
                    }
                }
            }
            from = to;
        }
        // From the lowest level up, so that all nodes of one level can be hashed at once
        let mut work = USES.map(Batch::new);
        for from in levels.into_iter().rev() {
            // A blind takes two steps more than what stands beside it
            let mut blinds = false;
            for &id in &order[from..] {
                blinds |= self.queue(id, &mut work);
            }
            for batch in &mut work {
                batch.flush(&mut self.digests);
            }
            if blinds {
                for &id in &order[from..] {
                    if let Body::Salting { content } = self.bodies[id as usize] {
                        let salt = self.digests[id as usize];
                        self.bodies[id as usize] = Body::Blind { content, salt };
                        self.queue(id, &mut work);
                    }
                }
                work[BLIND].flush(&mut self.digests);
            }
            order.truncate(from);
        }
        Ok(())
    }

    /// The digest of `id`, whose children have theirs: right away, or with others of its use. Whether only its salt is under way.
    fn queue(&mut self, id: Id, work: &mut [Batch; 7]) -> bool {
        let of = |id: Id| if id == NONE { EMPTY } else { self.digests[id as usize] };
        let (batch, block) = match &self.bodies[id as usize] {
            Body::MapInner { left, right } => (0, hash::join(&of(*left), &of(*right))),
            Body::Leaf { value, place } => (1, hash::join(place, &of(*value))),
            Body::ListInner { left, right, level } => {
                let right = if *right == NONE { self.empties[*level as usize - 1] } else { of(*right) };
                (2, hash::join(&self.digests[*left as usize], &right))
            }
            Body::Map { root, count } => (3, layout::top_block(&of(*root), Kind::Map, *count)),
            Body::List { root, count } => (3, layout::top_block(&of(*root), Kind::List, *count)),
            Body::Long(l) => (3, layout::top_block(&l.root, l.kind, l.count)),
            Body::Record(bytes) => (4, **bytes),
            &Body::Secret { content, secret } => {
                let block = hash::join(&secret, &of(content));
                self.bodies[id as usize] = Body::Salting { content };
                work[5].add(id, block, &mut self.digests);
                return true;
            }
            Body::Blind { content, salt } => (BLIND, hash::join(salt, &of(*content))),
            Body::Short { size, bytes } => {
                self.digests[id as usize] = layout::value(&bytes[..*size as usize]);
                return false;
            }
            Body::Value(bytes) => {
                self.digests[id as usize] = layout::value(bytes);
                return false;
            }
            Body::Stub { .. } | Body::Free(_) | Body::Salting { .. } => return false,
        };
        work[batch].add(id, block, &mut self.digests);
        false
    }

    /// Puts the part `made` in the place of `stub`, which has the same digest: from now on all trees with it know what is there.
    pub(crate) fn fill(&mut self, stub: Id, made: Id) {
        self.bodies[stub as usize] = core::mem::replace(&mut self.bodies[made as usize], Body::Free(NONE));
        self.refs[made as usize] = 0;
        self.give(made);
    }
    /// What stands at a place, under its blind if it has one.
    pub(crate) fn content(&self, place: Id) -> Id {
        match self.body(place) {
            Body::Blind { content, .. } => *content,
            _ => place,
        }
    }

    /// `id`, about to be looked into.
    pub(crate) fn open(&mut self, id: Id) -> Result<&Body> {
        if let Some(Recording { seen, .. }) = self.recordings.last_mut() {
            if seen.len() <= id as usize {
                room(seen, self.bodies.len() - seen.len())?;
                seen.resize(self.bodies.len(), false);
            }
            seen[id as usize] = true;
        }
        match &self.bodies[id as usize] {
            Body::Stub { .. } => Err(Error::Missing(self.digests[id as usize])),
            body => Ok(body),
        }
    }

    /// What stands at a place, under its blind if it has one.
    fn enter(&mut self, place: Id) -> Result<Id> {
        match *self.open(place)? {
            Body::Blind { content, .. } => self.open(content).map(|_| content),
            _ => Ok(place),
        }
    }

    /// `enter` for an edit, which needs the right key.
    fn unlock(&mut self, place: Id, key: Option<&mut Within>) -> Result<Id> {
        let content = self.enter(place)?;
        match (self.body(place), key) {
            (Body::Blind { salt, .. }, Some(key)) => {
                if key.opens(salt, &self.digest(content)) {
                    return Ok(content);
                }
                Err(match key.keys {
                    // A device that lacks a key says nothing about the state
                    Keys::State(_) => Error::Key(self.digest(place)),
                    Keys::Edit(_) => Error::Edit("a key is not the one of its place"),
                })
            }
            (Body::Blind { .. }, None) => Err(Error::Edit("a private state is changed only with its keys")),
            (_, Some(_)) => Err(Error::Edit("a public state has no keys")),
            (_, None) => Ok(content),
        }
    }

    /// A place with `content`: under a blind in a private state.
    pub(crate) fn blinded(&mut self, content: Id, secret: Option<&Digest>) -> Result<Id> {
        match secret {
            Some(secret) => self.add(Body::Secret { content, secret: *secret }),
            None => Ok(content),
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
        self.add(Body::MapInner { left, right })
    }

    /// The part `node` of a map at `depth` after `changes`, which rise by place. `found` counts the changes whose key was there, `grown` the entries that came, less those that went.
    fn map_with(&mut self, node: Id, depth: usize, changes: &[Entry], found: &mut u64, grown: &mut i64) -> Result<Id> {
        if changes.is_empty() {
            return Ok(node);
        }
        let old = match if node == NONE { None } else { Some(self.open(node)?) } {
            Some(&Body::MapInner { left, right }) => {
                let (l, r) = changes.split_at(changes.partition_point(|c| !layout::turn(&c.place, depth)));
                let new_left = self.map_with(left, depth + 1, l, found, grown)?;
                let new_right = self.map_with(right, depth + 1, r, found, grown)?;
                return if new_left == left && new_right == right { Ok(node) } else { self.join_map(new_left, new_right) };
            }
            Some(&Body::Leaf { value, place }) => Some(Entry { place, value, leaf: node }),
            Some(_) => return Err(Error::Edit("not a map")),
            None => None,
        };
        // A part that has one entry at most: what it has afterwards
        let mut entries: Vec<Entry> = Vec::new();
        room(&mut entries, changes.len() + 1)?;
        entries.extend(changes.iter().filter(|c| c.value != NONE));
        if let Some(old) = old {
            match changes.binary_search_by(|c| c.place.cmp(&old.place)) {
                Ok(_) => *found += 1,
                Err(_) => entries.insert(entries.partition_point(|e| e.place < old.place), old),
            }
            *grown -= 1;
        }
        *grown += entries.len() as i64;
        self.map_of(depth, &entries)
    }

    pub(crate) fn map_of(&mut self, depth: usize, entries: &[Entry]) -> Result<Id> {
        match entries {
            [] => Ok(NONE),
            [e] => Ok(if e.leaf != NONE { e.leaf } else { self.add(Body::Leaf { place: e.place, value: e.value })? }),
            // Two keys with one hash of 256 bits. No change can bring this about for less than breaking the hash
            _ if depth == 256 => Err(Error::Edit("two keys have one place")),
            _ => {
                let (l, r) = entries.split_at(entries.partition_point(|e| !layout::turn(&e.place, depth)));
                let left = self.map_of(depth + 1, l)?;
                let right = self.map_of(depth + 1, r)?;
                self.join_map(left, right)
            }
        }
    }

    /// The place of a member, or NONE.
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
        self.add(Body::ListInner { left: new_left, right: new_right, level: level as u8 })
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

    /// The tree of a value in canonical CBOR; for a private state with the keys of its place, under which all of it is written.
    pub fn build(&mut self, value: &[u8], key: Option<&Key>) -> Result<Id> {
        let inside = key.map(|key| Inside::Known(key.inside));
        self.change(|s| {
            let content = s.value(value, inside.as_ref(), MAX_DEPTH)?;
            s.blinded(content, key.map(|key| &key.secret))
        })
    }

    /// Whether exactly `value` stands at `path`, with nothing missing and nothing added. In a private state that needs no key, but all of the place open: a witness
    /// recorded over this call has it. A record is no value, not even the byte string with the same bytes.
    pub fn holds(&mut self, tree: Id, path: &[Vec<u8>], value: &[u8]) -> Result<bool> {
        let place = self.at(tree, path)?;
        let model = self.build(value, None)?;
        let holds = if place == NONE { Ok(false) } else if self.is_private(tree) { self.same(model, place) } else { Ok(self.digest(model) == self.digest(place)) };
        self.release(model);
        if holds == Ok(false) && self.is_private(tree) {
            self.shows_neighbours();
        }
        holds
    }

    /// Whether a private `place` has what the public tree `model` has. The shape follows from the content, so the two go side by side.
    fn same(&mut self, model: Id, place: Id) -> Result<bool> {
        let mut parts = alloc::vec![(model, place, true)];
        while let Some((model, node, is_place)) = parts.pop() {
            if model == NONE || node == NONE {
                if model != node { return Ok(false) }
                continue;
            }
            let node = if is_place { self.enter(node)? } else { self.open(node).map(|_| node)? };
            let two = match (self.body(model), self.body(node)) {
                (Body::MapInner { left, right }, Body::MapInner { left: l, right: r }) => [(*left, *l, false), (*right, *r, false)],
                (Body::Leaf { value, place }, Body::Leaf { value: v, place: p }) if place == p => [(*value, *v, true), (NONE, NONE, false)],
                (Body::ListInner { left, right, level }, Body::ListInner { left: l, right: r, .. }) => [(*left, *l, *level == 1), (*right, *r, *level == 1)],
                (Body::Map { root, count }, Body::Map { root: r, count: c }) if count == c => [(*root, *r, false), (NONE, NONE, false)],
                (Body::List { root, count }, Body::List { root: r, count: c }) if count == c => [(*root, *r, *count == 1), (NONE, NONE, false)],
                // Nothing inside either: what stands there has the digest it has in a public state
                (Body::Short { .. } | Body::Value(_) | Body::Long(_), Body::Short { .. } | Body::Value(_) | Body::Long(_)) if self.digest(model) == self.digest(node) => continue,
                _ => return Ok(false),
            };
            // The left one first, so that everybody stops at the same difference
            for part in two.into_iter().rev() {
                push(&mut parts, part)?;
            }
        }
        Ok(true)
    }

    /// `item` is one whole value, `below` how many steps may go into it. This is what stands at a place, without its blind.
    fn value(&mut self, item: &[u8], inside: Option<&Inside>, below: usize) -> Result<Id> {
        let (node, end) = self.item(item, 0, inside, below)?;
        if end == item.len() { Ok(node) } else { Err(Error::Value("something follows its end")) }
    }

    /// The value at `at`, and where it ends.
    fn item(&mut self, b: &[u8], at: usize, inside: Option<&Inside>, below: usize) -> Result<(Id, usize)> {
        let (major, n, size) = cbor::head(b, at)?;
        if !matches!(major, 4 | 5) {
            return self.plain_item(b, at);
        }
        if n > 0 && below == 0 {
            return Err(Error::Value("nested too deep"));
        }
        let mut to = at + size;
        // Only where something is inside
        let inside = if n > 0 { inside.map(|i| i.get()).transpose()? } else { None };
        if major == 4 {
            let mut items = Vec::new();
            for index in 0..n {
                let (value, end) = self.item(b, to, inside.map(|i| Inside::Of(i, At::Item(index))).as_ref(), below - 1)?;
                push(&mut items, (index, value))?;
                to = end;
            }
            self.blind_all(inside, &mut items, |i| At::Item(i.0), |i| &mut i.1)?;
            let root = self.list_with(NONE, 0, n, &items)?;
            return Ok((self.add(Body::List { root, count: n })?, to));
        }
        let mut entries: Vec<Entry> = Vec::new();
        let mut last: &[u8] = &[];
        for _ in 0..n {
            let from = to;
            to = cbor::end(b, from)?;
            let key = &b[from..to];
            // Keys rise: shorter first, then by their bytes
            if (last.len(), last) >= (key.len(), key) {
                return Err(Error::Value("the keys of a map are not in order"));
            }
            last = key;
            let place = layout::place(&cbor::key_step(key)?);
            let (value, end) = self.item(b, to, inside.map(|i| Inside::Of(i, At::Member(place))).as_ref(), below - 1)?;
            push(&mut entries, Entry { place, value, leaf: NONE })?;
            to = end;
        }
        self.blind_all(inside, &mut entries, |e| At::Member(e.place), |e| &mut e.value)?;
        entries.sort_unstable_by_key(|e| e.place);
        let root = self.map_of(0, &entries)?;
        Ok((self.add(Body::Map { root, count: n })?, to))
    }

    fn plain_item(&mut self, b: &[u8], at: usize) -> Result<(Id, usize)> {
        let to = cbor::end(b, at)?;
        let item = &b[at..to];
        if !cbor::plain(item) {
            return Err(Error::Value("not a plain value in its one form"));
        }
        let (major, n, size) = cbor::head(item, 0)?;
        if !matches!(major, 2 | 3) || n <= PIECE as u64 {
            return Ok((self.plain(item)?, to));
        }
        let mut pieces = Vec::new();
        room(&mut pieces, (item.len() - size).div_ceil(PIECE))?;
        pieces.extend(item[size..].chunks(PIECE).map(layout::piece));
        let kind = if major == 3 { Kind::Text } else { Kind::Bytes };
        Ok((self.add(Body::Long(Box::new(Long { kind, count: n, root: layout::list_root(pieces) })))?, to))
    }

    /// The members of one map or list of a private state, each under its blind. A map's secrets are made side by side.
    fn blind_all<T>(&mut self, inside: Option<Digest>, all: &mut [T], at: impl Fn(&T) -> At, value: impl Fn(&mut T) -> &mut Id) -> Result<()> {
        let Some(inside) = inside else { return Ok(()) };
        for some in all.chunks_mut(16) {
            let (mut places, mut ids) = ([At::Item(0); 16], [NONE; 16]);
            for (i, one) in some.iter_mut().enumerate() {
                (places[i], ids[i]) = (at(one), *value(one));
            }
            self.blind_some(&inside, &places[..some.len()], &mut ids)?;
            for (one, id) in some.iter_mut().zip(ids) {
                *value(one) = id;
            }
        }
        Ok(())
    }
    fn blind_some(&mut self, inside: &Digest, places: &[At], ids: &mut [Id; 16]) -> Result<()> {
        let (mut blocks, mut secrets) = ([[0; 64]; 16], [EMPTY; 16]);
        for (i, at) in places.iter().enumerate() {
            match at {
                At::Member(place) => blocks[i] = hash::join(inside, place),
                At::Item(_) => secrets[i] = layout::secret(inside, at),
            }
        }
        if let Some(At::Member(_)) = places.first() {
            hash::nodes(&keys::SECRET, &blocks[..places.len()], |i, secret| secrets[i] = *secret);
        }
        for (id, secret) in ids[..places.len()].iter_mut().zip(&secrets) {
            *id = self.blinded(*id, Some(secret))?;
        }
        Ok(())
    }

    pub(crate) fn plain(&mut self, item: &[u8]) -> Result<Id> {
        if item.len() <= INLINE {
            let mut bytes = [0; INLINE];
            bytes[..item.len()].copy_from_slice(item);
            return self.add(Body::Short { size: item.len() as u8, bytes });
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(item.len()).map_err(|_| Error::Memory)?;
        bytes.extend_from_slice(item);
        self.add(Body::Value(bytes.into()))
    }

    /// `count` entries, and what they become.
    fn map_changed(&mut self, root: Id, count: u64, mut changes: Vec<Entry>, private: bool) -> Result<Id> {
        changes.sort_unstable_by_key(|e| e.place);
        let (mut found, mut grown) = (0, 0);
        let root = self.map_with(root, 0, &changes, &mut found, &mut grown)?;
        // Where every key stays, the others' leaves are not looked into
        if private && count > found && (found < changes.len() as u64 || changes.iter().any(|c| c.value == NONE)) {
            self.shows_neighbours();
        }
        let count = count.checked_add_signed(grown).filter(|n| *n <= MAX_COUNT).ok_or(Error::Edit("too many entries"))?;
        self.add(Body::Map { root, count })
    }

    fn shows_neighbours(&mut self) {
        if let Some(recording) = self.recordings.last_mut() {
            recording.neighbours = true;
        }
    }

    // ----------------------------------------------------------------------------------------
    // Paths

    /// The place at `path`, for `answer` and `Nodes::differ`.
    pub fn place(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Option<Id>> {
        self.at(tree, path).map(|place| Some(place).filter(|place| *place != NONE))
    }

    /// The place at `path`, or NONE.
    pub(crate) fn at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Id> {
        let place = self.closed_at(tree, path)?;
        if place != NONE {
            self.enter(place)?;
        }
        Ok(place)
    }

    /// The digest of what stands at `path`, which itself may be missing.
    pub fn digest_at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Option<Digest>> {
        self.closed_at(tree, path).map(|place| (place != NONE).then(|| self.digest(place)))
    }

    /// The witness for what stands at `path`, made as if the place `start` steps down that path were a state of its own: it leads to the digest that stands there.
    /// None if nothing does.
    pub fn proof_at(&mut self, tree: Id, start: usize, path: &[Vec<u8>], neighbours: bool) -> Result<Option<Vec<u8>>> {
        let (above, below) = path.split_at(start.min(path.len()));
        let place = self.closed_at(tree, above)?;
        if place == NONE {
            return Ok(None);
        }
        self.start_recording();
        let looked = self.get(place, below).map(|_| ());
        let witness = self.recorded(place, neighbours);
        looked.and(witness).map(Some)
    }

    /// The place at `path`, not looked into, or NONE.
    fn closed_at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Id> {
        steps_ok(path)?;
        // Nothing lies deeper
        if path.len() > MAX_DEPTH {
            return Ok(NONE);
        }
        let private = self.is_private(tree);
        let mut node = tree;
        for step in path {
            let content = self.enter(node)?;
            node = match *self.body(content) {
                Body::Map { root, count } => {
                    let found = self.map_get(root, &layout::place(step))?;
                    if private && found == NONE && count > 0 {
                        self.shows_neighbours();
                    }
                    found
                }
                Body::List { root, count, .. } => match layout::index(step, count) {
                    Some(index) => self.list_get(root, count, index)?,
                    None => NONE,
                },
                _ => NONE,
            };
            if node == NONE {
                return Ok(NONE);
            }
        }
        Ok(node)
    }

    /// The root of the pieces and the length of the long text or byte string at `path`, for whoever has its bytes from elsewhere.
    pub fn long_at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<(Digest, u64)> {
        let place = self.at(tree, path)?;
        match (place != NONE).then(|| self.body(self.content(place))) {
            Some(Body::Long(long)) => Ok((long.root, long.count)),
            _ => Err(NO_PLACE),
        }
    }

    /// The root of the state of its own that stands at `path`, a place in a map, without a look inside. None, if nothing is there.
    pub fn root_at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Option<Digest>> {
        steps_ok(path)?;
        let (step, up) = path.split_last().ok_or(NO_PLACE)?;
        let around = self.at(tree, up)?;
        let Some(&Body::Map { root, count }) = (around != NONE).then(|| self.body(self.content(around))) else { return Err(NO_PLACE) };
        let place = self.map_get(root, &layout::place(step))?;
        if place == NONE && count > 0 && self.is_private(around) {
            self.shows_neighbours();
        }
        Ok((place != NONE).then(|| self.digest(place)))
    }

    /// `path` as places and numbers, as keys are made with them. A place that is not there yet has keys too, if a map or list is around it.
    fn way(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<Vec<At>> {
        steps_ok(path)?;
        let mut way = Vec::new();
        for (i, step) in path.iter().enumerate() {
            let node = self.at(tree, &path[..i])?;
            let content = if node == NONE { NONE } else { self.enter(node)? };
            way.push(match (content != NONE).then(|| self.body(content)) {
                Some(Body::Map { .. }) => At::Member(layout::place(step)),
                Some(Body::List { .. }) => At::Item(layout::index(step, u64::MAX).ok_or(NO_PLACE)?),
                _ => return Err(NO_PLACE),
            });
        }
        Ok(way)
    }

    /// The place at `path` in a map and the way there, whether it is closed or not.
    pub(crate) fn state_at(&mut self, tree: Id, path: &[Vec<u8>]) -> Result<(Id, Vec<At>)> {
        self.aside(|s| {
            let way = s.way(tree, path)?;
            let around = s.at(tree, &path[..path.len().saturating_sub(1)])?;
            match (way.last(), s.body(s.content(around))) {
                (Some(At::Member(place)), &Body::Map { root, .. }) => Ok((s.map_get(root, place)?, way)),
                _ => Err(NO_PLACE),
            }
        })
    }

    /// Runs what is no look that a witness would have to show.
    fn aside<T>(&mut self, run: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let recordings = core::mem::take(&mut self.recordings);
        let result = run(self);
        self.recordings = recordings;
        result
    }

    /// All keys of the place at `path`, as if it were a state of its own: for someone who may read all of it until there is a new state key.
    pub fn keys_at(&mut self, tree: Id, path: &[Vec<u8>], keys: &StateKeys) -> Result<StateKeys> {
        self.aside(|s| {
            s.unlock(tree, Some(&mut Within::root(Keys::State(keys))?))?;
            let way = s.way(tree, path)?;
            Ok(StateKeys(keys.iter().map(|key| way.iter().fold(*key, |key, at| key.member(at))).collect()))
        })
    }

    /// Which of the keys the place at `path` was last written with, from 0.
    pub fn written_with(&mut self, tree: Id, path: &[Vec<u8>], keys: &StateKeys) -> Result<usize> {
        self.aside(|s| {
            let place = s.at(tree, path)?;
            if place == NONE {
                return Err(NO_PLACE);
            }
            let here = s.keys_at(tree, path, keys)?;
            let mut within = Within::root(Keys::State(&here))?;
            s.unlock(place, Some(&mut within))?;
            within.wrote.map(|(n, _)| n).ok_or(NO_PLACE)
        })
    }

    /// The keys that `edits` need and no more, for someone who is to make this one step again: just those that `covered` asks for.
    pub fn keys_of_edit(&mut self, tree: Id, edits: &[Edit], keys: &StateKeys) -> Result<EditKeys> {
        let sorted = in_order(edits)?;
        self.aside(|s| {
            let mut cover = Cover { ok: true, made: Some(Vec::new()) };
            s.covers_all(tree, &sorted, Some(Keys::State(keys)), &mut cover)?;
            let keys = EditKeys(cover.made.unwrap_or_default());
            // They cover every edit, as far as anybody has found. If not, the signer learns it here and not from a judge
            let mut cover = Cover { ok: true, made: None };
            s.covers_all(tree, &sorted, Some(Keys::Edit(&keys)), &mut cover)?;
            if cover.ok { Ok(keys) } else { Err(Error::Edit("the keys made for this edit do not cover it")) }
        })
    }

    /// Whether `keys` cover `edits`. If they do and the edit is refused, that is not because of them: they have a secret for every place it goes through or
    /// sets, and the right one at every place it goes through. A judge asks this before the edit. It looks at every such place, so a closed one is `Missing`
    /// whatever the keys are.
    pub fn covered(&mut self, tree: Id, edits: &[Edit], keys: Option<Keys>) -> Result<bool> {
        let sorted = in_order(edits)?;
        let mut cover = Cover { ok: true, made: None };
        self.covers_all(tree, &sorted, keys, &mut cover)?;
        Ok(cover.ok)
    }

    fn covers_all(&mut self, tree: Id, edits: &[&Edit], keys: Option<Keys>, cover: &mut Cover) -> Result<()> {
        if edits.is_empty() {
            return Ok(());
        }
        cover.ok = self.is_private(tree) == keys.is_some();
        let within = keys.and_then(|keys| Within::root(keys).ok());
        self.covers(tree, 0, edits, within, cover)
    }

    /// `edits` agree in the first `depth` steps, which lead to `place`. `within` is that place as far as its secret is known.
    fn covers(&mut self, place: Id, depth: usize, edits: &[&Edit], mut within: Option<Within>, cover: &mut Cover) -> Result<()> {
        let content = self.enter(place)?;
        let private = matches!(self.body(place), Body::Blind { .. });
        if let Body::Blind { salt, .. } = self.body(place) {
            let opened = within.as_mut().is_some_and(|w| w.opens(salt, &self.digest(content)));
            if !opened && cover.made.is_some() {
                return Err(Error::Key(self.digest(place)));
            }
            cover.ok &= opened;
        }
        let own = (edits[0].path.len() == depth).then_some(edits[0]);
        if private {
            cover.place(&edits[0].path[..depth], within.as_ref(), own)?;
        }
        if own.is_some() {
            return Ok(());
        }
        for group in edits.chunk_by(|a, b| a.path[depth] == b.path[depth]) {
            let path = &group[0].path[..depth + 1];
            // An edit that ends here is alone, and what it sets is not looked at
            let ends = group[0].path.len() == depth + 1;
            let (found, at) = match *self.body(content) {
                Body::Map { root, .. } => {
                    let at = layout::place(&path[depth]);
                    (if ends { NONE } else { self.map_get(root, &at)? }, At::Member(at))
                }
                Body::List { root, count, .. } => match layout::index(&path[depth], u64::MAX) {
                    Some(index) => (if ends || index >= count { NONE } else { self.list_get(root, count, index)? }, At::Item(index)),
                    None => continue,
                },
                _ => continue,
            };
            let next = within.as_mut().filter(|_| private).and_then(|w| w.next(path, &at).ok());
            if found != NONE {
                self.covers(found, depth + 1, group, next, cover)?;
            } else if private && !(ends && matches!(group[0].what, What::Gone)) {
                cover.place(path, next.as_ref(), ends.then_some(group[0]))?;
                if !ends && matches!(self.body(content), Body::Map { count: 1.., .. }) {
                    self.shows_neighbours();
                }
            }
        }
        Ok(())
    }

    /// The tree after `edits`, all at once. Every place an edit goes through must exist, and no edit may lie inside another. A private state needs `keys`.
    pub fn edit(&mut self, tree: Id, edits: &[Edit], keys: Option<Keys>) -> Result<Id> {
        let sorted = in_order(edits)?;
        let made = self.edit_whole(tree, &sorted, keys);
        // The witness of a refused edit has to be enough for `covered`, which also notes the neighbours that this shows
        if matches!(made, Err(Error::Edit(_) | Error::Value(_))) && !self.recordings.is_empty() && self.is_private(tree) {
            if let Err(Error::Memory) = self.covers_all(tree, &sorted, keys, &mut Cover { ok: true, made: None }) {
                return Err(Error::Memory);
            }
        }
        made
    }

    fn edit_whole(&mut self, tree: Id, edits: &[&Edit], keys: Option<Keys>) -> Result<Id> {
        self.change(|s| {
            if edits.is_empty() {
                return Ok(tree);
            }
            // What is closed is missing, whatever the keys are
            s.enter(tree)?;
            let mut within = keys.map(Within::root).transpose()?;
            let content = s.unlock(tree, within.as_mut())?;
            s.edited(content, 0, edits, within.as_mut())
        })
    }

    /// `edits` agree in the first `depth` steps, which lead to a place with `content`, and rise by path. `within` is that place in a private state. Gives the
    /// place anew.
    fn edited(&mut self, content: Id, depth: usize, edits: &[&Edit], mut within: Option<&mut Within>) -> Result<Id> {
        let secret = within.as_ref().map(|w| w.secret);
        if edits[0].path.len() == depth {
            let content = match edits[0].what {
                What::Value(item) => self.value(item, within.map(|w| &w.inside), MAX_DEPTH - depth)?,
                What::Record(bytes) => self.add(Body::Record(Box::new(*bytes)))?,
                What::Known { root, private } if depth > 0 && private == secret.is_some() => return self.add_known(Body::Stub { private }, *root),
                What::Known { .. } => return Err(Error::Edit("a root of another kind of state, or in place of a whole one")),
                What::Gone => return Err(Error::Edit("a state cannot go")),
            };
            return self.blinded(content, secret.as_ref());
        }
        let (list, root, count) = match (content != NONE).then(|| self.body(content)) {
            Some(Body::Map { root, count }) => (false, *root, *count),
            Some(Body::List { root, count }) => (true, *root, *count),
            _ => return Err(Error::Edit("an edit goes through a place that has nothing inside")),
        };
        let mut entries: Vec<Entry> = Vec::new();
        let mut items = Vec::new();
        let mut went = Vec::new();
        for group in edits.chunk_by(|a, b| a.path[depth] == b.path[depth]) {
            let path = &group[0].path[..depth + 1];
            // An edit that ends here sets this member, whatever it was
            let ends = group[0].path.len() == depth + 1;
            let gone = ends && matches!(group[0].what, What::Gone);
            if list && ends && matches!(group[0].what, What::Known { .. }) {
                return Err(Error::Edit("a state of its own stands in a map"));
            }
            let (index, place, at) = if list {
                let index = layout::index(&path[depth], u64::MAX).ok_or(Error::Edit("an item of a list has a number"))?;
                (index, EMPTY, At::Item(index))
            } else {
                let place = layout::place(&path[depth]);
                (0, place, At::Member(place))
            };
            let value = if gone {
                NONE
            } else {
                let mut next = within.as_mut().map(|w| w.next(path, &at)).transpose()?;
                let old = if ends {
                    NONE
                } else {
                    let old = if !list { self.map_get(root, &place)? } else if index < count { self.list_get(root, count, index)? } else { NONE };
                    if old == NONE {
                        return Err(Error::Edit("an edit goes through a place that is not there"));
                    }
                    self.unlock(old, next.as_mut())?
                };
                self.edited(old, depth + 1, group, next.as_mut())?
            };
            match (list, gone) {
                (false, _) => push(&mut entries, Entry { place, value, leaf: NONE })?,
                (true, true) => push(&mut went, index)?,
                (true, false) => push(&mut items, (index, value))?,
            }
        }
        let content = if list {
            items.sort_unstable_by_key(|i| i.0);
            went.sort_unstable();
            let after = match went.first() {
                // Only the end of a list can go
                Some(&first) if went.iter().copied().ne(first..count) => return Err(Error::Edit("an item goes from the middle of a list")),
                Some(&first) => first,
                None => count.max(items.last().map_or(0, |i| i.0.saturating_add(1))),
            };
            if after > MAX_COUNT {
                return Err(Error::Edit("too many items"));
            }
            let root = self.list_with(root, count, after, &items)?;
            self.add(Body::List { root, count: after })?
        } else {
            self.map_changed(root, count, entries, secret.is_some())?
        };
        self.blinded(content, secret.as_ref())
    }
}

const NO_PLACE: Error = Error::Edit("no place is there");

/// Whether keys cover some edits, and the keys that would, if they are made.
struct Cover {
    ok: bool,
    made: Option<Vec<(Vec<Vec<u8>>, EditKey)>>,
}

impl Cover {
    /// A place that an edit goes through, or that `sets` sets. The way to it goes up by path.
    fn place(&mut self, path: &[Vec<u8>], within: Option<&Within>, sets: Option<&Edit>) -> Result<()> {
        self.ok &= within.is_some_and(|w| sets.is_none_or(|edit| w.holds(edit)));
        if let (Some(made), Some(w)) = (&mut self.made, within) {
            let inside = if sets.is_some_and(Edit::holds_something) { Some(w.inside.get()?) } else { None };
            made.push((path.to_vec(), EditKey { secret: w.secret, inside, old: w.old }));
        }
        Ok(())
    }
}

/// The edits by their paths. What makes no sense in any state is refused here, before anything is looked at.
fn in_order<'e, 'a>(edits: &'e [Edit<'a>]) -> Result<Vec<&'e Edit<'a>>> {
    let mut sorted: Vec<&Edit> = Vec::new();
    room(&mut sorted, edits.len())?;
    for edit in edits {
        steps_ok(edit.path)?;
        edit.fits()?;
        if edit.path.len() > MAX_DEPTH {
            return Err(Error::Edit("a path is too long"));
        }
        sorted.push(edit);
    }
    sorted.sort_unstable_by(|a, b| a.path.cmp(b.path));
    // Between a path and one that begins with it there are only others that do
    if sorted.windows(2).any(|w| w[1].path.starts_with(w[0].path)) {
        return Err(Error::Edit("one place is changed twice"));
    }
    Ok(sorted)
}

fn steps_ok(path: &[Vec<u8>]) -> Result<()> {
    if layout::path_ok(path) { Ok(()) } else { Err(Error::Edit("a step of a path is text, bytes or a whole number, and an amount stands in a map of amounts")) }
}

fn room_for<T>(all: &mut Vec<T>) -> Result<()> {
    if all.len() == all.capacity() { room(all, 1) } else { Ok(()) }
}

pub(crate) fn children(body: &Body) -> [Id; 2] {
    match *body {
        Body::MapInner { left, right } | Body::ListInner { left, right, .. } => [left, right],
        Body::Leaf { value: one, .. } | Body::Map { root: one, .. } | Body::List { root: one, .. } => [one, NONE],
        Body::Blind { content, .. } | Body::Secret { content, .. } | Body::Salting { content } => [content, NONE],
        _ => [NONE, NONE],
    }
}

const USES: [&Digest; 7] = [&keys::MAP_INNER, &keys::MAP_LEAF, &keys::LIST_INNER, &keys::TOP, &keys::RECORD, &keys::SALT, &keys::BLIND];
const BLIND: usize = 6;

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
