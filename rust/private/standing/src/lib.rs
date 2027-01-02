//! What every program about standing tasks goes by (docs/PRIVATE_COMPUTE_PHASE2-4.md §4): when a slot is due, whose turn it is, whether it may act, and the
//! bytes of its leaf. Times are whole milliseconds. Who wrote an entry, and which rows a state has, the program sees to. What is proved about these functions
//! stands in `proof/`. The forms, ids and keys of a task are in `packages/derivations/src/standing`, which gives the same numbers on the same vectors.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

/// A task that runs again and again.
pub struct Every { pub first_ms: u64, pub every_ms: u64, pub until_ms: u64 }

/// When slot `n` is due. None: never, since the task has ended by then.
pub fn due(w: &Every, n: u64) -> Option<u64> {
    if w.every_ms == 0 { return None }
    if w.first_ms > w.until_ms { return None }
    let most = (w.until_ms - w.first_ms) / w.every_ms;
    if n > most { return None }
    Some(w.first_ms + n * w.every_ms)
}

/// A task that runs when a row has changed: at most so often in each period. Periods are counted from 0, as a right's limits are.
pub struct OnChange { pub at_most: u64, pub per_ms: u64, pub until_ms: u64 }
/// Its slots so far. It begins with no slot, and `last_ms` the time of its beginning.
pub struct Slots {
    /// How many there were, so the number of the next one.
    pub next: u64,
    pub last_ms: u64,
    /// How many of them lie in the period of `last_ms`.
    pub here: u64,
}

/// The row has another value in the state that was finished at `at_ms`: slot `s.next` is due then. None: this change makes no slot, since the period has all
/// that it may have, the task has ended, or the state is no later than the last one.
pub fn changed(w: &OnChange, s: &Slots, at_ms: u64) -> Option<Slots> {
    if w.per_ms == 0 { return None }
    if at_ms > w.until_ms { return None }
    if at_ms <= s.last_ms { return None }
    if s.next == u64::MAX { return None }
    let here = if at_ms / w.per_ms > s.last_ms / w.per_ms { 0 } else { s.here };
    if here >= w.at_most { return None }
    Some(Slots { next: s.next + 1, last_ms: at_ms, here: here + 1 })
}

/// Whose turn a slot is: seat 0 is the executor, those after it its standbys. Each has `grace_ms`, and the last one keeps it. None: it isn't due yet.
pub fn turn(due_ms: u64, grace_ms: u64, seats: u64, now_ms: u64) -> Option<u64> {
    if seats == 0 { return None }
    if grace_ms == 0 { return None }
    if now_ms < due_ms { return None }
    let passed = (now_ms - due_ms) / grace_ms;
    if passed < seats { Some(passed) } else { Some(seats - 1) }
}

/// Whether a slot may act now: from when it is due, and before `late_ms` have passed. `acted`: the state has a row for this task and slot.
pub fn may_act(due_ms: u64, late_ms: u64, now_ms: u64, acted: bool) -> bool {
    if acted { return false }
    if now_ms < due_ms { return false }
    now_ms - due_ms < late_ms
}

/// What a leaf stands for. Each is a hash but the two numbers.
pub struct Leaf {
    /// From the slot's key. Without it a leaf says nothing.
    pub salt: [u8; 32],
    pub task: [u8; 32],
    pub n: u64,
    /// Which rows, receipts and carried file the slot read.
    pub fresh: [u8; 32],
    pub result: [u8; 32],
    pub units: u64,
    /// Of the output as it was delivered.
    pub output: [u8; 32],
    /// Of what it asks to be done, or zeros.
    pub act: [u8; 32],
}
/// `chronolog-task-leaf/v1` and a zero byte.
pub const LEAF_TAG: [u8; 23] = [
    b'c', b'h', b'r', b'o', b'n', b'o', b'l', b'o', b'g', b'-', b't', b'a', b's', b'k', b'-', b'l', b'e', b'a', b'f', b'/', b'v', b'1', 0,
];

// One function for each length: so they are simple to prove
fn add23(mut out: Vec<u8>, bytes: &[u8; 23]) -> Vec<u8> {
    let mut i = 0;
    while i < 23 {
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

/// The bytes of a leaf. The leaf is their SHA-256, by the hash that the caller has: a program its own, a contract the host's.
pub fn leaf_text(l: &Leaf) -> Vec<u8> {
    let tag = LEAF_TAG;
    let out = add23(Vec::new(), &tag);
    let out = add32(out, &l.salt);
    let out = add32(out, &l.task);
    let n = l.n.to_be_bytes();
    let out = add8(out, &n);
    let out = add32(out, &l.fresh);
    let out = add32(out, &l.result);
    let units = l.units.to_be_bytes();
    let out = add8(out, &units);
    let out = add32(out, &l.output);
    add32(out, &l.act)
}
