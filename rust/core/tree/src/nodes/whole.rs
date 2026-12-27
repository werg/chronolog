//! All that stands at a place, as one value, for whoever works with it as a value: a page's reducer gets a topic's state this way.
use super::{cbor, layout, Body, Digest, Error, Id, Kind, Nodes, Result, Store, Vec, NONE};

/// Deeper than a path leads nobody looks.
const MAX_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whole {
    Nothing,
    /// In canonical CBOR. A record is the byte string with its 64 bytes.
    Value(Vec<u8>),
    /// Load these first, then look again.
    Lacking(Vec<Digest>),
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    match n {
        0..=23 => out.push(major | n as u8),
        24..=0xff => out.extend([major | 24, n as u8]),
        0x100..=0xffff => { out.push(major | 25); out.extend((n as u16).to_be_bytes()) }
        0x1_0000..=0xffff_ffff => { out.push(major | 26); out.extend((n as u32).to_be_bytes()) }
        _ => { out.push(major | 27); out.extend(n.to_be_bytes()) }
    }
}
/// A step of a path as the key of a map in CBOR: the way back from `cbor::any_key`.
fn key(step: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(step.len() + 8);
    match step.split_first() {
        Some((&kind @ (1 | 2), rest)) => {
            head(&mut out, if kind == 1 { 3 } else { 2 }, rest.len() as u64);
            out.extend(rest);
        }
        Some((3, rest)) => {
            let n = i64::from_le_bytes(rest.try_into().map_err(|_| Error::Edit("a step that is none"))?);
            if n < 0 { head(&mut out, 1, !n as u64) } else { head(&mut out, 0, n as u64) }
        }
        Some((&kind @ (layout::AMOUNT | layout::AMOUNTS), inner)) if matches!(inner.first(), Some(1..=3)) => {
            out.push(if kind == layout::AMOUNT { cbor::AMOUNT_TAG } else { cbor::AMOUNTS_TAG });
            out.extend(key(inner)?);
        }
        _ => return Err(Error::Edit("a step that is none")),
    }
    Ok(out)
}

impl Nodes {
    /// The value at `path`, or all the parts of it that are not loaded and can be named now. Behind those there may be more.
    pub fn whole(&self, store: &mut Store, tree: Id, path: &[Vec<u8>]) -> Result<Whole> {
        let place = match store.at(tree, path) {
            Ok(NONE) => return Ok(Whole::Nothing),
            Ok(place) => place,
            Err(Error::Missing(digest)) => return Ok(Whole::Lacking(Vec::from([digest]))),
            Err(error) => return Err(error),
        };
        let (mut out, mut lacking) = (Vec::new(), Vec::new());
        self.put(store, place, 0, &mut out, &mut lacking)?;
        Ok(if lacking.is_empty() { Whole::Value(out) } else { Whole::Lacking(lacking) })
    }

    /// The keys of the map at `path` as a list, without a look at what stands under them. Lacking parts are named as by `whole`.
    pub fn keys_in(&self, store: &mut Store, tree: Id, path: &[Vec<u8>]) -> Result<Whole> {
        let place = match store.at(tree, path) {
            Ok(NONE) => return Ok(Whole::Nothing),
            Ok(place) => place,
            Err(Error::Missing(digest)) => return Ok(Whole::Lacking(Vec::from([digest]))),
            Err(error) => return Err(error),
        };
        let (mut out, mut lacking) = (Vec::new(), Vec::new());
        match store.body(store.content(place)) {
            Body::Stub { .. } => lacking.push(store.digest(store.content(place))),
            &Body::Map { root, count } => {
                head(&mut out, 4, count);
                for id in parts(store, root, &mut lacking)? {
                    let Body::Leaf { place, .. } = store.body(id) else { return Err(Error::Edit("not a part of a map")) };
                    match self.steps.get(place) {
                        Some(step) => out.extend(key(step)?),
                        None => lacking.push(*place),
                    }
                }
            }
            _ => return Err(Error::Edit("not a map")),
        }
        Ok(if lacking.is_empty() { Whole::Value(out) } else { Whole::Lacking(lacking) })
    }

    /// What the links of a node name, in their order, if it was made here (`write`) or loaded.
    pub fn links_of(&self, node: &Digest) -> &[Digest] {
        self.made.get(node).or_else(|| self.loaded.get(node)).map_or(&[], |names| names)
    }

    /// It looks into all of it with `Store::open`, so a witness recorded meanwhile shows it. What such a witness can't have is told apart (`Nodes::told`), and where
    /// nobody did, that is lacking too: a key by its place, a long value by its root.
    fn put(&self, store: &mut Store, place: Id, depth: usize, out: &mut Vec<u8>, lacking: &mut Vec<Digest>) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Value("nested too deep"));
        }
        let content = store.content(place);
        for id in [place, content] {
            match store.open(id) {
                // Told below
                Ok(_) | Err(Error::Missing(_)) => {}
                Err(error) => return Err(error),
            }
        }
        match store.body(content) {
            // A place that is closed itself, or a private one whose content is
            Body::Stub { .. } => lacking.push(store.digest(content)),
            Body::Short { size, bytes } => out.extend(&bytes[..*size as usize]),
            Body::Value(bytes) => out.extend(&**bytes),
            Body::Record(bytes) => {
                head(out, 2, 64);
                out.extend(&**bytes);
            }
            Body::Long(long) if !self.long.contains_key(&long.root) => lacking.push(long.root),
            Body::Long(long) => {
                let pieces = self.pieces_lacking(store, place);
                if pieces.is_empty() {
                    head(out, if long.kind == Kind::Text { 3 } else { 2 }, long.count);
                    out.extend(self.long_of(store, place)?);
                }
                lacking.extend(pieces);
            }
            &Body::Map { root, count } => {
                let mut members = Vec::new();
                for id in parts(store, root, lacking)? {
                    let Body::Leaf { place, value } = store.body(id) else { return Err(Error::Edit("not a part of a map")) };
                    match self.steps.get(place) {
                        Some(step) => members.push((key(step)?, *value)),
                        None => lacking.push(*place),
                    }
                }
                members.sort_unstable_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
                head(out, 5, count);
                for (key, value) in members {
                    out.extend(key);
                    self.put(store, value, depth + 1, out, lacking)?;
                }
            }
            &Body::List { root, count } => {
                head(out, 4, count);
                for id in parts(store, root, lacking)? {
                    self.put(store, id, depth + 1, out, lacking)?;
                }
            }
            _ => return Err(Error::Edit("not a place")),
        }
        Ok(())
    }

    /// Gives a tree back that nobody needs any more, while others go on. What stood only in it is no longer waited for.
    pub fn release(&mut self, store: &mut Store, tree: Id) {
        store.release(tree);
        // At once: the next change may use the numbers for something else
        self.closed.retain(|_, spots| {
            spots.retain(|(id, _)| matches!(store.body(*id), Body::Stub { .. }));
            !spots.is_empty()
        });
    }
}

/// The entries of a map or the items of a list, in the order of the tree. What is closed is noted instead.
fn parts(store: &mut Store, root: Id, lacking: &mut Vec<Digest>) -> Result<Vec<Id>> {
    let (mut open, mut found) = (Vec::from([root]), Vec::new());
    while let Some(id) = open.pop() {
        if id == NONE {
            continue;
        }
        match store.open(id) {
            Ok(Body::MapInner { left, right } | Body::ListInner { left, right, .. }) => open.extend([*right, *left]),
            Ok(_) => found.push(id),
            Err(Error::Missing(digest)) => lacking.push(digest),
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}
