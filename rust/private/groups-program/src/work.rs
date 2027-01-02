//! How much fuel an entry may take (docs/BATCH_PROGRAMS.md, "What work costs"), from its bytes and the config alone. More than that stops it, so this is rather too much. What it did take is counted by the runner.
use crate::entry::Entry;
use crate::fold::PIECE;
use runs::MOST_REDOS;

/// A row read and written again, with the evidence of the steps to it.
const ROW: u64 = 400;

/// The message alone: an entry that is none is refused with it.
pub fn reading(config: usize, payload: usize) -> u64 {
    500 + (config / 40 + payload / 25) as u64
}
pub fn most(config: usize, payload: usize, entry: &Entry) -> u64 {
    let (rows, more) = match entry {
        Entry::Serve { .. } | Entry::Leave => (3, 0),
        // The request, its draft, two counts, three seats, and its JSON, which is read and hashed twice
        Entry::Ask { json } => (8 + json.len().div_ceil(PIECE) as u64, payload as u64 / 10),
        // With the owner's dealings for all tries
        Entry::Deal { .. } => (4 + u64::from(MOST_REDOS), 0),
        Entry::Say { .. } | Entry::Again { .. } | Entry::Give { .. } => (4, 0),
        // Four tables of the request, its row, and two counts
        Entry::Clear { .. } => (10, 0),
    };
    reading(config, payload) + rows * ROW + more
}
