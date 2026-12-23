//! What differs between two maps, for whoever follows a state and must not read all of it again.
use super::{layout, Body, Digest, Error, Id, Nodes, Result, Store, Vec, EMPTY, NONE};

/// One entry that differs, with the places it stands at in both trees, for `Store::answer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub step: Vec<u8>,
    pub at: Digest,
    pub was: Option<Id>,
    pub is: Option<Id>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Differ {
    /// In the order of their places. `more`: go on after this one.
    Changes { changes: Vec<Change>, more: Option<Digest> },
    /// Load these first.
    Lacking(Vec<Digest>),
}

/// Two parts at the same place of their maps.
struct Pair {
    was: Id,
    is: Id,
    depth: usize,
    turns: Digest,
}
impl Pair {
    /// Whether everything in it comes before `after` or is that.
    fn is_done(&self, after: &Digest) -> bool {
        let mut upto = *after;
        for (i, byte) in upto.iter_mut().enumerate() {
            *byte &= !(0xffu32 >> self.depth.saturating_sub(8 * i).min(8)) as u8;
        }
        self.turns < upto
    }
}

impl Nodes {
    /// How the map at the place `is` differs from the one at `was`, after the entry `after`, up to `most` entries. A place that is not there counts as an empty map.
    /// Entries that only have another key of the state are no change.
    pub fn differ(&self, store: &Store, was: Option<Id>, is: Option<Id>, after: Option<&Digest>, most: usize) -> Result<Differ> {
        let root = |place: Option<Id>| match place.map(|p| store.body(store.content(p))) {
            None => Ok(NONE),
            Some(Body::Map { root, .. }) => Ok(*root),
            Some(Body::Stub { .. }) => Err(Error::Missing(store.digest(place.unwrap_or(NONE)))),
            Some(_) => Err(Error::Edit("not a map")),
        };
        let digest = |id: Id| if id == NONE { EMPTY } else { store.digest(id) };
        let (mut changes, mut lacking) = (Vec::new(), Vec::new());
        let mut open = Vec::from([Pair { was: root(was)?, is: root(is)?, depth: 0, turns: EMPTY }]);
        while let Some(pair) = open.pop() {
            if digest(pair.was) == digest(pair.is) || after.is_some_and(|after| pair.is_done(after)) {
                continue;
            }
            let body = |id: Id| (id != NONE).then(|| store.body(id));
            let before = lacking.len();
            for id in [pair.was, pair.is] {
                if let Some(Body::Stub { .. }) = body(id) {
                    lacking.push(digest(id));
                }
            }
            if lacking.len() > before {
                if lacking.len() >= most {
                    break;
                }
                continue;
            }
            let sides = |id: Id| match body(id) {
                None => Ok((NONE, NONE)),
                Some(Body::MapInner { left, right }) => Ok((*left, *right)),
                // An entry goes on down on the side where its place belongs
                Some(Body::Leaf { place, .. }) => Ok(if layout::turn(place, pair.depth) { (NONE, id) } else { (id, NONE) }),
                Some(_) => Err(Error::Edit("not a part of a map")),
            };
            if [pair.was, pair.is].into_iter().any(|id| matches!(body(id), Some(Body::MapInner { .. }))) {
                let (was, is, mut right) = (sides(pair.was)?, sides(pair.is)?, pair.turns);
                right[pair.depth >> 3] |= 128 >> (pair.depth & 7);
                open.push(Pair { was: was.1, is: is.1, depth: pair.depth + 1, turns: right });
                open.push(Pair { was: was.0, is: is.0, depth: pair.depth + 1, turns: pair.turns });
                continue;
            }
            let leaf = |id: Id| match body(id) {
                Some(Body::Leaf { place, value }) => Some((*place, *value)),
                _ => None,
            };
            let (was, is) = (leaf(pair.was), leaf(pair.is));
            // A value in a node of its own
            let before = lacking.len();
            lacking.extend([was, is].into_iter().flatten().map(|(_, value)| value).filter(|value| matches!(store.body(*value), Body::Stub { .. })).map(digest));
            if lacking.len() > before {
                continue;
            }
            let mut found = Vec::from([(was, None), (None, is)]);
            if let (Some(a), Some(b)) = (was, is) {
                if a.0 == b.0 {
                    if store.digest(store.content(a.1)) == store.digest(store.content(b.1)) {
                        continue;
                    }
                    found = Vec::from([(was, is)]);
                } else if b.0 < a.0 {
                    found.reverse();
                }
            }
            for (was, is) in found {
                let Some((at, _)) = was.or(is).filter(|(at, _)| after.is_none_or(|after| at > after)) else { continue };
                // What comes after a part that is not here is told the next time
                if lacking.is_empty() {
                    let step = self.steps.get(&at).ok_or(Error::Edit("a key that nobody named"))?.to_vec();
                    changes.push(Change { step, at, was: was.map(|x| x.1), is: is.map(|x| x.1) });
                }
            }
            if changes.len() >= most {
                break;
            }
        }
        if changes.len() >= most {
            lacking.clear();
        }
        for change in &changes {
            lacking.extend(change.is.into_iter().flat_map(|place| self.pieces_lacking(store, place)));
        }
        if !lacking.is_empty() {
            lacking.sort_unstable();
            lacking.dedup();
            return Ok(Differ::Lacking(lacking));
        }
        let more = if changes.len() >= most { changes.last().map(|c| c.at) } else { None };
        Ok(Differ::Changes { changes, more })
    }
}
