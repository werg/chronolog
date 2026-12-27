//! The keys of a map, a few at a time and always in the same order, for a program that goes through one.
use super::{layout, Body, Digest, Error, Id, Nodes, Result, Store, Vec, EMPTY, NONE};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listed {
    /// No map stands there.
    Nothing,
    /// Fewer than were asked for: there are no more.
    Keys(Vec<Vec<u8>>),
    /// Load these first. With a tree from a witness: this is not in it, or the key at this place was not told (`Nodes::told`).
    Lacking(Vec<Digest>),
}

/// A part of the map, `depth` turns down.
struct Part {
    id: Id,
    depth: usize,
    turns: Digest,
}

impl Nodes {
    /// Up to `most` keys of the map at `path`, in the order of their places: those after the key `after`, which needn't be in it. Whoever goes on after the last one
    /// sees each key once. Nothing is said while a part is missing that could have one of them.
    pub fn list(&self, store: &mut Store, tree: Id, path: &[Vec<u8>], after: Option<&[u8]>, most: usize) -> Result<Listed> {
        let place = match store.at(tree, path) {
            Ok(NONE) => return Ok(Listed::Nothing),
            Ok(place) => place,
            Err(Error::Missing(digest)) => return Ok(Listed::Lacking(Vec::from([digest]))),
            Err(error) => return Err(error),
        };
        let &Body::Map { root, .. } = store.body(store.content(place)) else { return Ok(Listed::Nothing) };
        let after = after.map(layout::place);
        let (mut keys, mut lacking) = (Vec::new(), Vec::new());
        let mut open = Vec::from([Part { id: root, depth: 0, turns: EMPTY }]);
        while let Some(Part { id, depth, turns }) = open.pop() {
            // Behind each missing part there is a key at least
            if id == NONE || after.is_some_and(|after| ends_before(&turns, depth, &after)) {
                continue;
            }
            if keys.len() + lacking.len() >= most {
                break;
            }
            match store.open(id) {
                Ok(&Body::MapInner { left, right }) => {
                    let mut other = turns;
                    other[depth >> 3] |= 128 >> (depth & 7);
                    open.push(Part { id: right, depth: depth + 1, turns: other });
                    open.push(Part { id: left, depth: depth + 1, turns });
                }
                Ok(&Body::Leaf { place, .. }) => {
                    if after.is_none_or(|after| place > after) {
                        match self.steps.get(&place) {
                            Some(step) => keys.push(step.to_vec()),
                            None => lacking.push(place),
                        }
                    }
                }
                Ok(_) => return Err(Error::Edit("not a part of a map")),
                Err(Error::Missing(digest)) => lacking.push(digest),
                Err(error) => return Err(error),
            }
        }
        Ok(if lacking.is_empty() { Listed::Keys(keys) } else { Listed::Lacking(lacking) })
    }
}

/// Whether every place that begins with the first `depth` bits of `turns` comes before `after`.
fn ends_before(turns: &Digest, depth: usize, after: &Digest) -> bool {
    let mut upto = *after;
    for (i, byte) in upto.iter_mut().enumerate() {
        *byte &= !(0xffu32 >> depth.saturating_sub(8 * i).min(8)) as u8;
    }
    *turns < upto
}
