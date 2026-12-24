//! What a step's hash covers: SHA-256 over canonical CBOR of `["chronolog/<use>/v1", value]`, with objects as maps by name and ids as hex text.

use crate::{Change, Helpers, Id, List, Now, Proof, Quorum, Settings, Signer};
use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use sha2::{Digest, Sha256};

pub fn head(major: u8, n: u64) -> Vec<u8> {
    let first = major << 5;
    match n {
        0..=23 => vec![first | n as u8],
        24..=0xff => vec![first | 24, n as u8],
        0x100..=0xffff => [&[first | 25][..], &(n as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[first | 26][..], &(n as u32).to_be_bytes()].concat(),
        _ => [&[first | 27][..], &n.to_be_bytes()].concat(),
    }
}
pub const NULL: u8 = 0xf6;
pub fn number(n: u64) -> Vec<u8> {
    head(0, n)
}
pub fn text(t: &str) -> Vec<u8> {
    [&head(3, t.len() as u64)[..], t.as_bytes()].concat()
}
pub fn hex(id: &Id) -> Vec<u8> {
    let digit = |n: u8| b"0123456789abcdef"[n as usize];
    [
        head(3, 64),
        id.iter()
            .flat_map(|b| [digit(b >> 4), digit(b & 15)])
            .collect(),
    ]
    .concat()
}
pub fn or_null<T>(value: &Option<T>, write: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    value.as_ref().map_or(vec![NULL], write)
}
pub fn list(items: Vec<Vec<u8>>) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}
/// The shorter key first, then by its bytes.
fn map(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by(|(a, _), (b, _)| (a.len(), a).cmp(&(b.len(), b)));
    let mut out = head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend(key);
        out.extend(value);
    }
    out
}
pub fn fields<const N: usize>(all: [(&str, Vec<u8>); N]) -> Vec<u8> {
    map(all.into_iter().map(|(k, v)| (text(k), v)).collect())
}
fn by_id<T>(all: &BTreeMap<Id, T>, write: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    map(all.iter().map(|(k, v)| (hex(k), write(v))).collect())
}
fn by_name<T>(all: &BTreeMap<String, T>, write: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    map(all.iter().map(|(k, v)| (text(k), write(v))).collect())
}

fn hashed(name: &str, value: Vec<u8>) -> Id {
    Sha256::digest(list(vec![text(name), value])).into()
}

fn settings(s: &Settings) -> Vec<u8> {
    let quorum = match s.quorum {
        Quorum::Majority => text("majority"),
        Quorum::All => text("all"),
        Quorum::Any => text("any"),
        Quorum::Weight(n) => number(n),
    };
    fields([
        ("quorum", quorum),
        ("least", or_null(&s.least, |n| number(*n))),
        ("liars", number(s.liars)),
        ("spanMs", or_null(&s.span_ms, |n| number(*n))),
        ("tie", text(if s.tie_in { "in" } else { "out" })),
    ])
}
fn proofs(all: &BTreeMap<Id, Proof>) -> Vec<u8> {
    by_id(all, |p| {
        text(if *p == Proof::Passkey {
            "passkey"
        } else {
            "code"
        })
    })
}
fn helpers(h: &Option<Helpers>) -> Vec<u8> {
    or_null(h, |h| {
        fields([
            ("weights", by_id(&h.weights, |w| number(*w))),
            ("threshold", number(h.threshold)),
        ])
    })
}

/// One signer in the tree of a list: id, then weight, end and step in eight bytes each, little-endian, and eight zeros.
pub fn member((id, s): (&Id, &Signer)) -> Id {
    let mut block = [0; 64];
    block[..32].copy_from_slice(id);
    for (at, n) in [s.weight, s.until, s.since].into_iter().enumerate() {
        block[32 + 8 * at..40 + 8 * at].copy_from_slice(&n.to_le_bytes());
    }
    keyed("member", &block)
}
/// One step of the tree over a list's signers.
pub fn inner(left: &Id, right: &Id) -> Id {
    let mut block = [0; 64];
    block[..32].copy_from_slice(left);
    block[32..].copy_from_slice(right);
    keyed("inner", &block)
}
fn keyed(name: &str, block: &[u8; 64]) -> Id {
    let key = blake3::hash(&[&b"chronolog/signer-list/v1/"[..], name.as_bytes()].concat());
    *blake3::keyed_hash(key.as_bytes(), block).as_bytes()
}
/// The root over signers in the order of their ids, where the left half has the largest power of two below their number.
fn members_root(members: &[Id]) -> Id {
    match members {
        [] => [0; 32],
        [one] => *one,
        _ => {
            let (left, right) = members.split_at(members.len().next_power_of_two() / 2);
            inner(&members_root(left), &members_root(right))
        }
    }
}

pub fn list_hash(l: &List) -> Id {
    let root = members_root(&l.signers.iter().map(member).collect::<Vec<_>>());
    list_head_hash(l, l.signers.len() as u64, &root)
}
/// The same for a list of which only some signers are known: with how many are on it, and the root over them.
pub fn list_head_hash(l: &List, count: u64, root: &Id) -> Id {
    let value = fields([
        ("rules", text(&l.rules)),
        ("settings", settings(&l.settings)),
        ("need", number(l.need)),
        ("least", number(l.least)),
        ("liars", number(l.liars)),
        ("total", number(l.total)),
        ("count", number(count)),
        ("root", hex(root)),
    ]);
    hashed("chronolog/signer-list/v1", value)
}

pub fn now_hash(n: &Now) -> Id {
    let value = fields([
        ("devices", by_id(&n.devices, |s| number(*s))),
        ("proofs", proofs(&n.proofs)),
        ("helpers", helpers(&n.helpers)),
        ("by", list(n.by.iter().map(hex).collect())),
        ("waitMs", number(n.wait_ms)),
        ("need", or_null(&n.need, |n| number(*n))),
        ("handed", by_id(&n.handed, hex)),
    ]);
    hashed("chronolog/signers/v1", value)
}

pub fn changes_hash(changes: &[Change]) -> Id {
    let write = |c: &Change| match c {
        Change::Remove(keys) => fields([("remove", list(keys.iter().map(hex).collect()))]),
        Change::Admit {
            key,
            lists,
            until: None,
        } => fields([
            ("admit", hex(key)),
            ("lists", by_name(lists, |w| number(*w))),
        ]),
        Change::Admit {
            key,
            lists,
            until: Some(until),
        } => fields([
            ("admit", hex(key)),
            ("lists", by_name(lists, |w| number(*w))),
            ("until", number(*until)),
        ]),
        Change::Proofs {
            proofs: p,
            helpers: h,
        } => fields([("proofs", proofs(p)), ("helpers", helpers(h))]),
        Change::Service { key, with } => {
            fields([("service", hex(key)), ("with", or_null(with, hex))])
        }
        Change::Days { by, wait_ms } => fields([
            ("by", list(by.iter().map(hex).collect())),
            ("waitMs", number(*wait_ms)),
        ]),
        Change::Need(need) => fields([("need", or_null(need, |n| number(*n)))]),
        Change::List { list, settings: s } => {
            fields([("list", text(list)), ("settings", settings(s))])
        }
        Change::Orders(orders) => fields([("orders", by_name(orders, |o| text(o)))]),
        Change::GoesOn(ends) => {
            let end = |(at, votes): &(u64, Vec<Id>)| {
                list(vec![number(*at), list(votes.iter().map(hex).collect())])
            };
            fields([("goesOn", by_name(ends, end))])
        }
    };
    hashed(
        "chronolog/signer-changes/v1",
        list(changes.iter().map(write).collect()),
    )
}

/// What the genesis has of the lists that a log begins with (`lists` as in `step_hash`).
pub fn start_hash(lists: &BTreeMap<String, Id>) -> Id {
    hashed("chronolog/signers-start/v1", by_name(lists, hex))
}

/// `lists`: the hash of each list by its purpose, and under the empty name `now_hash`.
pub fn step_hash(log: &Id, at: u64, before: &Id, changes: &Id, lists: &BTreeMap<String, Id>) -> Id {
    let value = fields([
        ("log", hex(log)),
        ("number", number(at)),
        ("before", hex(before)),
        ("changes", hex(changes)),
        ("lists", by_name(lists, hex)),
    ]);
    hashed("chronolog/signers-step/v1", value)
}
