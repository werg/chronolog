//! A small tree with everything the host has to deal with: nodes that are linked by digest, keys with numbers, and one shape for each content.
//!
//! A part with at most `FULL` rows is one bucket, a larger one a branch with 16 parts, by the next four bits of the row's place. A node is
//! `key number (4) ‖ 0 ‖ rows` or `key number (4) ‖ 1 ‖ rows below (8) ‖ which parts (2) ‖ their digests`, and its digest a keyed hash of that.
use std::collections::{BTreeMap, HashMap};

pub type Digest = [u8; 32];
pub type Row = (Vec<u8>, Vec<u8>);
const FULL: u64 = 16;

pub enum Node {
    /// By place, so that all devices write one order.
    Bucket(Vec<(Digest, Row)>),
    Branch { rows: u64, parts: Vec<(u8, Digest)> },
}

/// A node that is not here, which is also why there is no answer yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Need {
    pub digest: Digest,
    pub link: Option<(Digest, usize)>,
}
pub enum Link {
    New(usize),
    Old(Digest, usize),
}
pub struct New {
    pub digest: Digest,
    pub bytes: Vec<u8>,
    pub links: Vec<Link>,
    /// The contents its rows name, sorted, each once.
    pub content: Vec<Digest>,
    /// How far above the lowest parts, by its rows, and the first 16 bits of the place where it begins.
    pub level: u8,
    pub near: u16,
}

/// The keys of a private state, by number. None for a public one, which writes under number 0.
#[derive(Clone, Default, PartialEq)]
pub struct Keys {
    pub all: BTreeMap<u32, Digest>,
    pub write: u32,
}
/// A row's place: the hash of its key, or with `chosen` the key itself, so that a test can crowd one.
pub fn place(key: &[u8], chosen: bool) -> Digest {
    match key.try_into() {
        Ok(place) if chosen => place,
        _ => *blake3::hash(key).as_bytes(),
    }
}
/// Where the part at `depth` begins that has this place in it.
fn near(place: &Digest, depth: usize) -> u16 {
    let kept = 4 * depth.min(4) as u32;
    u16::from_be_bytes([place[0], place[1]]) & !(0xffffu32 >> kept) as u16
}
fn part(place: &Digest, depth: usize) -> u8 {
    (place[depth / 2] >> (4 - 4 * (depth % 2))) & 15
}

#[derive(Default)]
pub struct Tree {
    pub nodes: HashMap<Digest, Node>,
    pub keys: Keys,
    pub chosen: bool,
    /// The bytes of what was read, while somebody wants to know.
    pub read: Option<BTreeMap<Digest, Vec<u8>>>,
}
/// What a row's value names, if it is `0xc0` and a hash: a content that whoever keeps the row keeps too.
fn named(value: &[u8]) -> Option<Digest> {
    value.strip_prefix(&[0xc0])?.try_into().ok()
}
fn contents(node: &Node) -> Vec<Digest> {
    let mut all: Vec<Digest> = match node {
        Node::Bucket(rows) => rows.iter().filter_map(|(_, (_, value))| named(value)).collect(),
        Node::Branch { .. } => Vec::new(),
    };
    all.sort();
    all.dedup();
    all
}
/// What stands at a place of the tree while it is changed.
enum At {
    Old(Need),
    Rows(Vec<(Digest, Row)>),
    New(usize),
}

impl Tree {
    fn digest(&self, bytes: &[u8]) -> Option<Digest> {
        let number = u32::from_le_bytes(bytes.get(..4)?.try_into().unwrap());
        let key = if number == 0 && self.keys.all.is_empty() { [0; 32] } else { *self.keys.all.get(&number)? };
        Some(*blake3::keyed_hash(&key, bytes).as_bytes())
    }
    /// Take a node in. False if these bytes are not the one with this digest, or its rows name other contents (None: nobody keeps it, as in a
    /// witness).
    pub fn take(&mut self, digest: Digest, bytes: &[u8], content: Option<&[Digest]>) -> bool {
        if self.digest(bytes) != Some(digest) {
            return false;
        }
        let node = parse(&bytes[4..], self.chosen).filter(|node| content.is_none_or(|content| contents(node) == content));
        node.map(|node| self.nodes.insert(digest, node)).is_some()
    }
    fn node(&mut self, need: &Need) -> Result<&Node, Need> {
        if !self.nodes.contains_key(&need.digest) {
            return Err(*need);
        }
        let node = &self.nodes[&need.digest];
        if let Some(read) = &mut self.read {
            // Written under the number it is known by: the one whose digest fits
            for number in self.keys.all.keys().copied().chain([0]) {
                let bytes = write(node, number);
                let key = self.keys.all.get(&number).copied().unwrap_or_default();
                if *blake3::keyed_hash(&key, &bytes).as_bytes() == need.digest {
                    read.insert(need.digest, bytes);
                }
            }
        }
        Ok(node)
    }
    pub fn get(&mut self, root: Digest, key: &[u8]) -> Result<Option<Vec<u8>>, Need> {
        let place = place(key, self.chosen);
        let mut need = Need { digest: root, link: None };
        for depth in 0.. {
            match self.node(&need)? {
                Node::Bucket(rows) => return Ok(rows.iter().find(|r| r.0 == place).map(|r| r.1 .1.clone())),
                Node::Branch { parts, .. } => match parts.iter().position(|p| p.0 == part(&place, depth)) {
                    None => return Ok(None),
                    Some(at) => need = Need { digest: parts[at].1, link: Some((need.digest, at)) },
                },
            }
        }
        unreachable!()
    }
    /// Every row below, for a part that gets small, and for `changes`.
    pub fn rows(&mut self, need: Need, out: &mut Vec<(Digest, Row)>) -> Result<(), Need> {
        let parts = match self.node(&need)? {
            Node::Bucket(rows) => return Ok(out.extend(rows.iter().cloned())),
            Node::Branch { parts, .. } => parts.clone(),
        };
        parts.iter().enumerate().try_for_each(|(at, p)| self.rows(Need { digest: p.1, link: Some((need.digest, at)) }, out))
    }
    /// The first rows whose places come after `from`, about `most` of them, or the nodes that are missing for that.
    pub fn after(&mut self, need: Need, depth: usize, from: Option<&Digest>, most: usize, out: &mut Vec<(Digest, Row)>, missing: &mut Vec<Need>) {
        if out.len() + missing.len() * FULL as usize / 2 >= most {
            return;
        }
        let parts = match self.node(&need) {
            Err(need) => return missing.push(need),
            Ok(Node::Bucket(rows)) => return out.extend(rows.iter().filter(|r| from.is_none_or(|from| r.0 > *from)).cloned()),
            Ok(Node::Branch { parts, .. }) => parts.clone(),
        };
        let first = from.map_or(0, |from| part(from, depth));
        for (at, p) in parts.iter().enumerate().filter(|(_, p)| p.0 >= first) {
            let from = if p.0 == first { from } else { None };
            self.after(Need { digest: p.1, link: Some((need.digest, at)) }, depth + 1, from, most, out, missing);
        }
    }
    /// How many rows are under a node that is here.
    pub fn count(&self, digest: &Digest) -> u64 {
        match &self.nodes[digest] {
            Node::Bucket(rows) => rows.len() as u64,
            Node::Branch { rows, .. } => *rows,
        }
    }
    /// The state after `changes`, and its new nodes, the lower ones first. None: from nothing.
    pub fn change(&mut self, root: Option<Digest>, changes: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<(Digest, Vec<New>), Need> {
        let chosen = self.chosen;
        let mut by_place: Vec<(Digest, Vec<u8>, Option<Vec<u8>>)> = changes.iter().map(|(k, v)| (place(k, chosen), k.clone(), v.clone())).collect();
        by_place.sort();
        let mut new = Vec::new();
        let at = match root {
            Some(digest) => At::Old(Need { digest, link: None }),
            None => At::Rows(Vec::new()),
        };
        let (after, _) = self.part(at, 0, &by_place, &mut new)?;
        let top = match after {
            At::Old(need) => return Ok((need.digest, Vec::new())),
            At::New(at) => at,
            At::Rows(rows) => self.make(Node::Bucket(rows), Vec::new(), 0, &mut new),
        };
        let digest = new[top].digest;
        if Some(digest) == root {
            new.clear();
        }
        Ok((digest, new))
    }
    fn make(&mut self, node: Node, links: Vec<Link>, near: u16, new: &mut Vec<New>) -> usize {
        let mut level = 0;
        if let Node::Branch { rows, .. } = &node {
            let mut holds = FULL as u128;
            while holds < *rows as u128 {
                holds *= 16;
                level += 1;
            }
        }
        let bytes = write(&node, self.keys.write);
        let digest = self.digest(&bytes).unwrap();
        let content = contents(&node);
        self.nodes.insert(digest, node);
        new.push(New { digest, bytes, links, content, level, near });
        new.len() - 1
    }
    /// A part after its changes, and how many rows it has.
    fn part(&mut self, at: At, depth: usize, changes: &[(Digest, Vec<u8>, Option<Vec<u8>>)], new: &mut Vec<New>) -> Result<(At, u64), Need> {
        let rows = match &at {
            At::Rows(rows) => rows.clone(),
            At::New(_) => unreachable!(),
            At::Old(need) => match self.node(need)? {
                Node::Bucket(rows) if changes.is_empty() => return Ok((At::Old(*need), rows.len() as u64)),
                Node::Branch { rows, .. } if changes.is_empty() => return Ok((At::Old(*need), *rows)),
                Node::Bucket(rows) => rows.clone(),
                Node::Branch { rows, parts } => {
                    let (before, parts) = (*rows, parts.clone());
                    return self.branch(*need, before, &parts, depth, changes, new);
                }
            },
        };
        let mut all: BTreeMap<Digest, Row> = rows.iter().cloned().collect();
        for (place, key, value) in changes {
            match value {
                Some(value) => all.insert(*place, (key.clone(), value.clone())),
                None => all.remove(place),
            };
        }
        let after: Vec<_> = all.into_iter().collect();
        let count = after.len() as u64;
        if let (At::Old(need), true) = (&at, after == rows) {
            return Ok((At::Old(*need), count));
        }
        if count <= FULL {
            return Ok((At::Rows(after), count));
        }
        let start = near(&after[0].0, depth);
        let mut parts = Vec::new();
        for nibble in 0..16 {
            let some: Vec<_> = after.iter().filter(|r| part(&r.0, depth) == nibble).cloned().collect();
            if !some.is_empty() {
                parts.push((nibble, self.part(At::Rows(some), depth + 1, &[], new)?.0));
            }
        }
        Ok((self.join(count, parts, start, depth, new), count))
    }
    fn branch(&mut self, need: Need, before: u64, parts: &[(u8, Digest)], depth: usize, changes: &[(Digest, Vec<u8>, Option<Vec<u8>>)], new: &mut Vec<New>) -> Result<(At, u64), Need> {
        let (mut out, mut count, mut same) = (Vec::new(), before, true);
        for nibble in 0..16 {
            let some = changes.iter().position(|c| part(&c.0, depth) == nibble).map_or(&changes[..0], |first| {
                &changes[first..first + changes[first..].iter().take_while(|c| part(&c.0, depth) == nibble).count()]
            });
            let at = parts.iter().position(|p| p.0 == nibble);
            let old = at.map(|at| Need { digest: parts[at].1, link: Some((need.digest, at)) });
            if some.is_empty() {
                out.extend(old.map(|need| (nibble, At::Old(need))));
                continue;
            }
            let was = match &old {
                None => 0,
                Some(need) => match self.node(need)? {
                    Node::Bucket(rows) => rows.len() as u64,
                    Node::Branch { rows, .. } => *rows,
                },
            };
            let (after, now) = self.part(old.map_or(At::Rows(Vec::new()), At::Old), depth + 1, some, new)?;
            count = count - was + now;
            same &= matches!(after, At::Old(_)) || (was == 0 && now == 0);
            if now > 0 {
                out.push((nibble, after));
            }
        }
        if same {
            return Ok((At::Old(need), count));
        }
        if count > FULL {
            return Ok((self.join(count, out, near(&changes[0].0, depth), depth, new), count));
        }
        // Few enough for one bucket, for which the parts beside have to be known too
        let mut rows = Vec::new();
        for (_, at) in out {
            match at {
                At::Old(need) => self.rows(need, &mut rows)?,
                At::Rows(some) => rows.extend(some),
                At::New(_) => unreachable!("a part of a small part is small"),
            }
        }
        Ok((At::Rows(rows), count))
    }
    fn join(&mut self, rows: u64, parts: Vec<(u8, At)>, start: u16, depth: usize, new: &mut Vec<New>) -> At {
        let (mut digests, mut links) = (Vec::new(), Vec::new());
        for (nibble, at) in parts {
            let (digest, link) = match at {
                At::Old(need) => (need.digest, need.link.map(|(from, at)| Link::Old(from, at)).unwrap()),
                At::New(at) => (new[at].digest, Link::New(at)),
                At::Rows(rows) => {
                    let near = near(&rows[0].0, depth + 1);
                    let at = self.make(Node::Bucket(rows), Vec::new(), near, new);
                    (new[at].digest, Link::New(at))
                }
            };
            digests.push((nibble, digest));
            links.push(link);
        }
        At::New(self.make(Node::Branch { rows, parts: digests }, links, start, new))
    }
}

fn write(node: &Node, number: u32) -> Vec<u8> {
    let mut out = number.to_le_bytes().to_vec();
    match node {
        Node::Bucket(rows) => {
            out.push(0);
            for (_, (key, value)) in rows {
                for field in [key, value] {
                    out.extend((field.len() as u16).to_le_bytes());
                    out.extend(field);
                }
            }
        }
        Node::Branch { rows, parts } => {
            out.push(1);
            out.extend(rows.to_le_bytes());
            out.extend(parts.iter().fold(0u16, |all, p| all | 1 << p.0).to_le_bytes());
            parts.iter().for_each(|p| out.extend(p.1));
        }
    }
    out
}
fn parse(bytes: &[u8], chosen: bool) -> Option<Node> {
    let mut rest = bytes.get(1..)?;
    let mut take = |n: usize| {
        let some = rest.get(..n)?;
        rest = &rest[n..];
        Some(some)
    };
    match bytes[0] {
        0 => {
            let mut rows = Vec::new();
            while let Some(size) = take(2) {
                let key = take(u16::from_le_bytes(size.try_into().unwrap()) as usize)?.to_vec();
                let size = take(2)?;
                let value = take(u16::from_le_bytes(size.try_into().unwrap()) as usize)?.to_vec();
                rows.push((place(&key, chosen), (key, value)));
            }
            Some(Node::Bucket(rows))
        }
        1 => {
            let rows = u64::from_le_bytes(take(8)?.try_into().unwrap());
            let which = u16::from_le_bytes(take(2)?.try_into().unwrap());
            let parts = (0..16).filter(|n| which >> n & 1 == 1).map(|n| Some((n, take(32)?.try_into().unwrap()))).collect::<Option<_>>()?;
            Some(Node::Branch { rows, parts })
        }
        _ => None,
    }
}
