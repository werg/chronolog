//! Entries that are shown in parts (docs/ENTRY_FORMAT.md §2, §4): from some parts to the root, the id, and what the author signed.

use crate::value::Item;
use crate::Verify;
use alloc::vec::Vec;
use chronolog_signers::Id;

const MAX_TOGETHER: u64 = 1024;
const MAX_WAY: usize = 10;
const SIGNATURE: usize = 3309;

/// The key of one use of BLAKE3 in this format.
fn key(name: &str) -> Id {
    *blake3::hash(&[&b"chronolog/entry/v2/"[..], name.as_bytes()].concat()).as_bytes()
}
/// One hash step over two digests, for one use.
pub fn pair(name: &str, left: &Id, right: &Id) -> Id {
    chronolog_tree::hash::pair(&key(name), left, right)
}
pub fn plain(bytes: &[u8]) -> Id {
    *blake3::hash(bytes).as_bytes()
}

/// A part with what connects it to the entry's root.
pub struct Part<'i, 'a> {
    pub values: &'i [Item<'a>],
    raw: &'a [u8],
    salt: Id,
    place: u64,
    way: Vec<Id>,
}
impl<'i, 'a> Part<'i, 'a> {
    pub fn read(item: &'i Item<'a>) -> Option<Self> {
        let [part, salt, place, way] = item.items()?;
        let values = part.list()?;
        values.first()?.text()?;
        Some(Part {
            values,
            raw: part.raw,
            salt: salt.digest()?,
            place: place.count()?,
            way: way.digests()?,
        })
    }
    pub fn name(&self) -> &'a str {
        self.values[0].text().unwrap_or("")
    }
    pub fn root(&self) -> Option<Id> {
        if !(2..=MAX_WAY).contains(&self.way.len()) || self.place >= 1 << self.way.len() {
            return None;
        }
        let leaf = pair("part", &self.salt, &plain(self.raw));
        Some(
            self.way
                .iter()
                .enumerate()
                .fold(leaf, |digest, (up, beside)| {
                    if self.place >> up & 1 == 1 {
                        pair("inner", beside, &digest)
                    } else {
                        pair("inner", &digest, beside)
                    }
                }),
        )
    }
}

/// Whether the genesis of the log `log` has this value in its part `name`.
pub fn in_genesis(log: &Id, part: &Part, name: &str) -> bool {
    part.values.len() == 2
        && part.name() == name
        && part
            .root()
            .is_some_and(|root| blake3::keyed_hash(&key("genesis"), &root).as_bytes() == log)
}

/// Some parts of an entry with its author's signature.
pub struct Entry<'i, 'a> {
    head: &'a [u8],
    log: Id,
    pub domain: &'a str,
    pub by: Id,
    pub at: Option<u64>,
    pub parts: Vec<Part<'i, 'a>>,
    signature: &'a [u8],
    count: u64,
    index: u64,
    path: Vec<Id>,
    sealing: Option<Id>,
}
impl<'i, 'a> Entry<'i, 'a> {
    pub fn read(item: &'i Item<'a>) -> Option<Self> {
        let [head, parts, seal, sealing] = item.items()?;
        let [format, log, domain, by, at] = head.items()?;
        if format.count()? != 2
            || domain.text()?.is_empty()
            || !(1..=4).contains(&parts.list()?.len())
        {
            return None;
        }
        let (signatures, (count, index, path)) = match seal.list()? {
            [signatures] => (signatures, (1, 0, Vec::new())),
            [signatures, count, index, path] => (
                signatures,
                (count.count()?, index.count()?, path.digests()?),
            ),
            _ => return None,
        };
        if seal.list()?.len() == 4
            && (!(2..=MAX_TOGETHER).contains(&count) || index >= count || path.len() > MAX_WAY)
        {
            return None;
        }
        // Only its author's word is asked for
        let [signature] = signatures.items()?;
        let signature = signature.bytes().filter(|s| s.len() == SIGNATURE)?;
        Some(Entry {
            head: head.raw,
            log: log.digest()?,
            domain: domain.text()?,
            by: by.digest()?,
            at: at.or_null(Item::count)?,
            parts: parts
                .list()?
                .iter()
                .map(Part::read)
                .collect::<Option<_>>()?,
            signature,
            count,
            index,
            path,
            sealing: sealing.or_null(Item::digest)?,
        })
    }

    /// Its id, if its author signed these parts in this log.
    pub fn opened(&self, log: &Id, keys: &crate::Keys, verify: Verify) -> Option<Id> {
        let key = keys.get(&self.by)?;
        let root = self.parts[0].root()?;
        if self.log != *log || !self.parts.iter().all(|p| p.root() == Some(root)) {
            return None;
        }
        let id = pair("id", &plain(self.head), &root);
        let copy = self
            .sealing
            .map_or(id, |sealing| pair("sent", &id, &sealing));
        let signed = together(copy, self.index, self.count, &self.path)?;
        let message = [
            &b"chronolog/entries/v2"[..],
            &(self.count as u32).to_le_bytes(),
            &signed,
        ]
        .concat();
        verify(key, &message, self.signature).then_some(id)
    }
}

/// The root over `count` copies that `path` leads to from one of them.
fn together(copy: Id, index: u64, count: u64, path: &[Id]) -> Option<Id> {
    if count == 1 {
        return path.is_empty().then_some(copy);
    }
    let (beside, rest) = path.split_last()?;
    let left = count.next_power_of_two() / 2;
    Some(if index < left {
        pair("together", &together(copy, index, left, rest)?, beside)
    } else {
        pair(
            "together",
            beside,
            &together(copy, index - left, count - left, rest)?,
        )
    })
}
