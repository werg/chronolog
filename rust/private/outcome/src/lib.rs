//! Prepared secrets (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.6): how a log knows that an act is what a split run gave, without a signature of the seats.
//!
//! Every owner of data makes two random secrets for each bit of an act, one for 0 and one for 1, and names them by their hashes before the run. The secrets are hidden
//! inputs. The circuit gives out, for each bit of its result, the one that belongs to it. Whoever shows those shows what the circuit gave.
//!
//! ```text
//! lib.rs       which secrets go into which run, and whether an act counts. What programs and contracts call. Proved in proof/
//! standard.rs  SHA-256, and the list of leaves as the state tree has it                                 feature `standard`
//! prepared.rs  an owner's secrets and the file of their names; the act, from what a run opened          feature `prepared`
//! circuit.rs   what is added to a circuit, so that it gives secrets instead of its result               feature `prepared`
//! ```
//!
//! # What an act is
//!
//! Its **word** is the slot's number in 4 bytes, the lowest first, then the payload. *Place* `p` is bit `p mod 8` of byte `p / 8`, the lowest first. So an act that was
//! held back is worth nothing once another slot has its turn.
//!
//! ```text
//! name     = sha256(secret)
//! leaf     = sha256('chronolog-outcome/v1' ‖ 0 ‖ draft id ‖ owner ‖ u64be(index) ‖ for each place the name for 0, the name for 1)
//! root     = the state tree's digest of the list of all leaves
//! ```
//!
//! **The id in a leaf is the draft's,** which is made without the roots: a request that has the roots in it can't be named by them.
//!
//! # What has to be kept to
//!
//! - **Each run has an index of its own (`index`), a redo too.** If two runs open secrets of one index for two words, then whoever saw both can mix them bit by bit. With
//!   several owners one of them could bring that about, by dealing another input for the redo. An honest seat takes no other index than `index` says.
//! - The program asks `standing::may_act` whether the slot may act now, and keeps a row for each slot that acted and each index that was used.
//! - The secrets are dealt like any other hidden input, and nothing is opened before the engine's check.
//!
//! # What it rests on
//!
//! Nobody finds a secret from its name, or two texts with one SHA-256 or BLAKE3. The engine shows `t` seats nothing (argued, not proved: engine/README.md). Random numbers of each
//! owner are good. **An owner knows their own secrets,** so with one owner an act says no more than that owner could say by themselves. With several it takes all of them, or more
//! than `t` seats. Any owner can spoil an act by dealing other secrets than they named, and then nothing counts. This is a composition of our own, and nobody outside has reviewed it.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

#[cfg(feature = "prepared")]
pub mod circuit;
#[cfg(feature = "prepared")]
pub mod prepared;
#[cfg(feature = "standard")]
mod standard;
#[cfg(feature = "standard")]
pub use standard::Standard;

pub type Id = [u8; 32];

/// What the caller has: a program its own, a contract the host's.
pub trait Hashes {
    /// SHA-256 of a secret.
    fn secret(&self, secret: &Id) -> Id;
    /// SHA-256 of a leaf's text.
    fn text(&self, text: &[u8]) -> Id;
    /// Whether `path` shows `leaf` as item `index` of the list under `root`.
    fn under(&self, root: &Id, index: u64, leaf: &Id, path: &[u8]) -> bool;
}

/// Somebody whose data is in the run, and the root of the secrets that they made.
#[cfg_attr(feature = "standard", derive(Clone, Debug, PartialEq, Eq))]
pub struct Owner { pub id: Id, pub root: Id }
/// What an act shows of one owner's secrets: for each place the one that was opened, and the name of the other.
#[cfg_attr(feature = "standard", derive(Clone, Debug, PartialEq, Eq))]
pub struct Shown { pub secrets: Vec<Id>, pub others: Vec<Id>, pub path: Vec<u8> }
/// `shown` goes by the order of the owners.
#[cfg_attr(feature = "standard", derive(Clone, Debug, PartialEq, Eq))]
pub struct Act { pub index: u64, pub word: Vec<u8>, pub shown: Vec<Shown> }

/// The slots that secrets were made for, and how often each may be tried: once more than there may be redos.
#[cfg_attr(feature = "standard", derive(Clone, Copy, Debug, PartialEq, Eq))]
pub struct Batch { pub first: u64, pub slots: u64, pub attempts: u64 }

pub const MOST_SLOTS: u64 = 65_536;
pub const MOST_ATTEMPTS: u64 = 8;
/// Bytes of a word, the slot's four with them.
pub const MOST_WORD: usize = 132;

/// Which secrets go into a run: those of no other slot, and of no other attempt. None: none were made for it. The first attempt is 0.
pub fn index(b: &Batch, slot: u64, attempt: u64) -> Option<u64> {
    if b.slots > MOST_SLOTS { return None }
    if b.attempts > MOST_ATTEMPTS { return None }
    if slot < b.first { return None }
    let on = slot - b.first;
    if on >= b.slots { return None }
    if attempt >= b.attempts { return None }
    Some(on * b.attempts + attempt)
}

/// `chronolog-outcome/v1` and a zero byte.
pub const LEAF_TAG: [u8; 21] =
    [b'c', b'h', b'r', b'o', b'n', b'o', b'l', b'o', b'g', b'-', b'o', b'u', b't', b'c', b'o', b'm', b'e', b'/', b'v', b'1', 0];

// One function for each length: so they are simple to prove
fn add21(mut out: Vec<u8>, bytes: &[u8; 21]) -> Vec<u8> {
    let mut i = 0;
    while i < 21 {
        out.push(bytes[i]);
        i += 1;
    }
    out
}
fn add32(mut out: Vec<u8>, bytes: &[u8; 32]) -> Vec<u8> {
    let mut i = 0;
    while i < 32 {
        out.push(bytes[i]);
        i += 1;
    }
    out
}
fn add8(mut out: Vec<u8>, bytes: &[u8; 8]) -> Vec<u8> {
    let mut i = 0;
    while i < 8 {
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn leaf_start(draft: &Id, owner: &Id, index: u64) -> Vec<u8> {
    let tag = LEAF_TAG;
    let out = add21(Vec::new(), &tag);
    let out = add32(out, draft);
    let out = add32(out, owner);
    let n = index.to_be_bytes();
    add8(out, &n)
}

/// What a leaf is the hash of. `names` are, place by place, that for 0 and that for 1.
pub fn leaf_text(draft: &Id, owner: &Id, index: u64, names: &[Id]) -> Vec<u8> {
    let mut out = leaf_start(draft, owner, index);
    let mut i = 0;
    while i < names.len() {
        let name = names[i];
        out = add32(out, &name);
        i += 1;
    }
    out
}

/// 2 to the power of `i`, which is below 8.
fn power(i: usize) -> u8 {
    if i == 0 { return 1 }
    if i == 1 { return 2 }
    if i == 2 { return 4 }
    if i == 3 { return 8 }
    if i == 4 { return 16 }
    if i == 5 { return 32 }
    if i == 6 { return 64 }
    128
}
/// The bit at a place of a word.
fn bit(word: &[u8], place: usize) -> bool {
    let byte = word[place / 8];
    let way = power(place % 8);
    byte / way % 2 == 1
}
/// The two names of a place in their order. `own` is that of the secret which was shown.
fn placed(out: Vec<u8>, on: bool, own: &Id, other: &Id) -> Vec<u8> {
    if on {
        let out = add32(out, other);
        add32(out, own)
    } else {
        let out = add32(out, own);
        add32(out, other)
    }
}
/// The names as the word and the secrets say they are, after `start`.
fn text_of<H: Hashes>(hashes: &H, start: Vec<u8>, word: &[u8], secrets: &[Id], others: &[Id]) -> Vec<u8> {
    let mut out = start;
    let mut p = 0;
    while p < secrets.len() {
        let secret = secrets[p];
        let other = others[p];
        let own = hashes.secret(&secret);
        let on = bit(word, p);
        out = placed(out, on, &own, &other);
        p += 1;
    }
    out
}

/// Whether the secrets shown are this owner's for just this word.
fn fits<H: Hashes>(hashes: &H, draft: &Id, owner: &Owner, index: u64, word: &[u8], shown: &Shown) -> bool {
    if word.len() > MOST_WORD { return false }
    let places = 8 * word.len();
    if shown.secrets.len() != places { return false }
    if shown.others.len() != shown.secrets.len() { return false }
    let start = leaf_start(draft, &owner.id, index);
    let text = text_of(hashes, start, word, &shown.secrets, &shown.others);
    let leaf = hashes.text(&text);
    hashes.under(&owner.root, index, &leaf, &shown.path)
}
fn all_fit<H: Hashes>(hashes: &H, draft: &Id, owners: &[Owner], index: u64, word: &[u8], shown: &[Shown]) -> bool {
    let mut k = 0;
    while k < owners.len() {
        if !fits(hashes, draft, &owners[k], index, word, &shown[k]) { return false }
        k += 1;
    }
    true
}

fn number(a: u8, b: u8, c: u8, d: u8) -> u64 {
    let low = a as u64 + 256 * (b as u64);
    let high = c as u64 + 256 * (d as u64);
    low + 65_536 * high
}
/// Whether the word is one for this slot.
pub fn says(word: &[u8], slot: u64) -> bool {
    if word.len() < 4 { return false }
    number(word[0], word[1], word[2], word[3]) == slot
}

/// **Whether an act counts.** `owners` and their roots are the request's, never the act's. `slot` is the one whose turn it is now: the caller has asked
/// `standing::may_act`. `acted`: the state has a row for this draft and slot. `used`: it has one for this draft and `act.index`. Once it counts, both are written.
pub fn accepted<H: Hashes>(hashes: &H, draft: &Id, owners: &[Owner], slot: u64, acted: bool, used: bool, act: &Act) -> bool {
    if acted { return false }
    if used { return false }
    if !says(&act.word, slot) { return false }
    if owners.len() == 0 { return false }
    if act.shown.len() != owners.len() { return false }
    all_fit(hashes, draft, owners, act.index, &act.word, &act.shown)
}
