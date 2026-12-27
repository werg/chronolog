//! What a node is, in bytes (docs/STATE_TREE.md §1).

use crate::{hash, keys, Digest};
use alloc::vec::Vec;

/// An empty part of a map, and a list's item that is not there. No input is known that hashes to it.
pub const EMPTY: Digest = [0; 32];

/// What a `top` closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Map = 1,
    List = 2,
    Text = 3,
    Bytes = 4,
}

/// A text or byte string longer than this is a list of pieces of this size.
pub const PIECE: usize = 4096;
/// A list or map has at most this many entries: JavaScript counts no further.
pub const MAX_COUNT: u64 = (1 << 53) - 1;
/// Every value lies at most this many steps below the root, as in the kernel's encoder. A map or list that deep is empty.
pub const MAX_DEPTH: usize = 256;

/// `root ‖ kind (1) | count (8, little-endian) | zeros (23)`, as `keys::TOP` hashes it.
pub fn top_block(root: &Digest, kind: Kind, count: u64) -> hash::Block {
    let mut block = [0; 64];
    block[..32].copy_from_slice(root);
    block[32] = kind as u8;
    block[33..41].copy_from_slice(&count.to_le_bytes());
    block
}

pub fn top(root: &Digest, kind: Kind, count: u64) -> Digest {
    hash::node(&keys::TOP, &top_block(root, kind, count))
}

pub fn value(bytes: &[u8]) -> Digest {
    hash::bytes(&keys::VALUE, bytes)
}

pub fn piece(bytes: &[u8]) -> Digest {
    hash::bytes(&keys::PIECE, bytes)
}

/// Exactly 64 bytes laid out by someone's own rules.
pub fn record(bytes: &[u8; 64]) -> Digest {
    hash::node(&keys::RECORD, bytes)
}

/// The steps from a list of `count` items to its root.
pub fn depth(count: u64) -> u32 {
    if count < 2 { 0 } else { 64 - (count - 1).leading_zeros() }
}

/// Empty parts of a list, `level` steps above the items.
pub fn empties(levels: u32) -> Vec<Digest> {
    let mut all = alloc::vec![EMPTY];
    for level in 0..levels as usize {
        all.push(hash::pair(&keys::LIST_INNER, &all[level], &all[level]));
    }
    all
}

/// The root of a list of digests.
pub fn list_root(row: Vec<Digest>) -> Digest {
    folded(row, EMPTY)
}
/// The root over parts of a list, where one that is not there is `empty`.
fn folded(mut row: Vec<Digest>, mut empty: Digest) -> Digest {
    while row.len() > 1 {
        row = hash::level(&keys::LIST_INNER, &row, &empty);
        empty = hash::pair(&keys::LIST_INNER, &empty, &empty);
    }
    row.first().copied().unwrap_or(EMPTY)
}
/// So many pieces of a long text stand in one row: a part of the list of them, seven levels above its items.
pub const ROW: usize = 128;
const ROW_LEVELS: u32 = ROW.trailing_zeros();
/// The digest of a row, of at least one piece.
pub fn row(pieces: &[Digest]) -> Digest {
    let (mut row, empties) = (pieces.to_vec(), empties(ROW_LEVELS));
    for empty in &empties[..ROW_LEVELS as usize] {
        row = hash::level(&keys::LIST_INNER, &row, empty);
    }
    row[0]
}
/// The root of the list that these rows make up.
pub fn rows_root(rows: Vec<Digest>) -> Digest {
    folded(rows, empties(ROW_LEVELS)[ROW_LEVELS as usize])
}

/// One step of a path as bytes: its kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes
/// little-endian. So `1` and `"1"` are two keys, and nothing ever splits a string into steps. `AMOUNT` or `AMOUNTS` before one of these makes other keys of them.
pub fn step_ok(step: &[u8]) -> bool {
    match step.split_first() {
        Some((1, text)) => core::str::from_utf8(text).is_ok(),
        Some((2, _)) => true,
        Some((3, number)) => number.len() == 8,
        Some((&(AMOUNT | AMOUNTS), key)) => matches!(key.first(), Some(1..=3)) && step_ok(key),
        _ => false,
    }
}

/// The key of an amount: only a whole number that isn't below zero stands under it. So who adds to it needn't look what is there.
pub const AMOUNT: u8 = 4;
/// The key of a map with nothing in it but amounts and more such maps. So the names alone say of every place whether there are amounts below it.
pub const AMOUNTS: u8 = 5;

/// Whether these are the steps of a path. An amount is its last step, and from the first map of amounts on there are no others on the way.
pub fn path_ok(path: &[Vec<u8>]) -> bool {
    let kind = |step: &Vec<u8>| step.first().copied().unwrap_or(0);
    path.iter().all(|step| step_ok(step))
        && path.windows(2).all(|two| match kind(&two[0]) {
            AMOUNT => false,
            AMOUNTS => kind(&two[1]) >= AMOUNT,
            _ => kind(&two[1]) != AMOUNT,
        })
        && path.first().is_none_or(|first| kind(first) != AMOUNT)
}

pub fn text(step: &str) -> Vec<u8> {
    [&[1], step.as_bytes()].concat()
}

pub fn number(step: i64) -> Vec<u8> {
    [&[3][..], &step.to_le_bytes()].concat()
}

/// The item of a list of `count` that `step` names.
pub fn index(step: &[u8], count: u64) -> Option<u64> {
    if step.first() != Some(&3) {
        return None;
    }
    let n = i64::from_le_bytes(step[1..].try_into().ok()?);
    u64::try_from(n).ok().filter(|n| *n < count)
}

/// Where a map keeps the entry of `step`.
pub fn place(step: &[u8]) -> Digest {
    hash::bytes(&keys::KEY, step)
}

/// The turn a map takes at `depth`: the bits of the place's bytes in order, highest first. `false` is left.
#[inline]
pub fn turn(place: &Digest, depth: usize) -> bool {
    place[depth >> 3] >> (7 - (depth & 7)) & 1 == 1
}

/// Where something stands in a map or list, as its keys are made with it: 32 bytes for a member, eight for an item. So the one is never the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum At {
    /// The `place` of its key.
    Member(Digest),
    /// Its number.
    Item(u64),
}

/// Both keys of one place in a private state, of one state key: the root, a member of a map, or an item of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// Makes the salt of what stands there, and leads nowhere else.
    pub secret: Digest,
    /// Gives both keys of each place in the map or list that stands there.
    pub inside: Digest,
}

impl Key {
    /// The keys of a whole state, from the 32-byte key its readers hold.
    pub fn root(state_key: &[u8; 32]) -> Self {
        Self { secret: hash::bytes(&keys::SECRET, state_key), inside: hash::bytes(&keys::INSIDE, state_key) }
    }
    /// Those of the place `at` in the map or list that stands here.
    pub fn member(&self, at: &At) -> Self {
        Self { secret: secret(&self.inside, at), inside: inside(&self.inside, at) }
    }
}

/// The secret of the place `at` in a map or list with this `inside`.
pub fn secret(inside: &Digest, at: &At) -> Digest {
    within(&keys::SECRET, inside, at)
}
pub fn inside(inside: &Digest, at: &At) -> Digest {
    within(&keys::INSIDE, inside, at)
}
#[inline(never)]
fn within(key: &Digest, inside: &Digest, at: &At) -> Digest {
    match at {
        At::Member(place) => hash::pair(key, inside, place),
        At::Item(index) => {
            let mut both = [0; 40];
            both[..32].copy_from_slice(inside);
            both[32..].copy_from_slice(&index.to_le_bytes());
            hash::bytes(key, &both)
        }
    }
}
pub fn salt(secret: &Digest, digest: &Digest) -> Digest {
    hash::pair(&keys::SALT, secret, digest)
}
pub fn blind(salt: &Digest, digest: &Digest) -> Digest {
    hash::pair(&keys::BLIND, salt, digest)
}
