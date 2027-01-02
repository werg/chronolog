//! How much fuel an entry may take (docs/BATCH_PROGRAMS.md, "What work costs"), from its bytes and the config alone. More than that stops it, so this is rather too much. What it did take is counted by the runner.
use crate::entry::Entry;
use crate::fold::{MOST_STATES, PIECE};

/// A row read and written again, with the evidence of the steps to it. That of a task has up to 2.5 kB.
const ROW: u64 = 400;
/// What an entry shows beside itself is no part of its bytes: reading it, and hashing the values that count.
const SHOWN: u64 = 6_000;
/// The nodes of a proof opened and hashed.
const PROOF: u64 = 600;

/// The message alone: an entry that is none is refused with it.
pub fn reading(config: usize, payload: usize) -> u64 {
    500 + (config / 40 + payload / 25) as u64
}
pub fn most(config: usize, payload: usize, entry: &Entry) -> u64 {
    let rows = match entry {
        // The task, its id, two counts, four seats, and its JSON
        Entry::Begin { json } => 8 + json.len().div_ceil(PIECE) as u64,
        Entry::End { .. } => 2,
        // Six tables of the task, its row, two counts, and for four seats a count and their beats
        Entry::Clear { .. } => 24,
        Entry::Change { .. } => 2 + MOST_STATES as u64,
        Entry::Beat { .. } => 4,
        // With the beats of the seats before
        Entry::Question { .. } => 10,
        Entry::Answer { .. } => 8,
        Entry::Announce { .. } | Entry::Act { .. } | Entry::Stop { .. } => 5,
    };
    let more = match entry {
        Entry::Change { .. } => SHOWN,
        Entry::Answer { .. } => PROOF,
        _ => 0,
    };
    reading(config, payload) + rows * ROW + more
}
