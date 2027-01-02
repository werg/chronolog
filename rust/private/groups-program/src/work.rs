//! How much fuel an entry may take (docs/BATCH_PROGRAMS.md, "What work costs"), from its bytes and the config alone. More than that stops it, so this is rather too much. What it did take is counted by the runner.
use crate::entry::Entry;
use crate::fold::PIECE;
use crate::stand::{AWAY, IN_ROW, MOST_HOURS, MOST_STANDS};
use runs::MOST_REDOS;

/// A row read and written again, with the evidence of the steps to it.
const ROW: u64 = 400;
/// Seats of a drawn group. No more than a quarter of them are replaced.
const MOST_DRAWN: u64 = 31;
/// What an entry shows beside itself is no part of its bytes.
const SHOWN: u64 = 6_000;
/// A number hashed once.
const STEP: u64 = 1;
/// The names of the hours of two tables, and a few of them taken away.
const TIDY: u64 = 2 * (ROW + MOST_HOURS as u64 * 20) + 4 * ROW;
/// Everybody of a class put in order, and the risk of the group. It is the sum over how 52 liars of 1,024 are spread over the parts of a group: some 2.3 million means of two numbers of 128 bits, if five providers have six seats each.
const DRAWING: u64 = 300_000;

/// The message alone: an entry that is none is refused with it.
pub fn reading(config: usize, payload: usize) -> u64 {
    500 + (config / 40 + payload / 25) as u64
}
pub fn most(config: usize, payload: usize, entry: &Entry) -> u64 {
    let (rows, more) = match entry {
        Entry::Serve { .. } | Entry::Leave => (3, 0),
        // The request, its draft, two counts, three seats, their keys (3.5 KB, so counted as two), and its JSON, which is read and hashed twice. In a domain with `hidden` a pass, which is kept, and the days whose passes go
        Entry::Ask { json } => (11 + json.len().div_ceil(PIECE) as u64, payload as u64 / 10 + SHOWN + TIDY),
        // With the owner's dealings for all tries
        Entry::Deal { .. } => (4 + u64::from(MOST_REDOS), 0),
        Entry::Say { .. } | Entry::Again { .. } | Entry::Give { .. } => (4, 0),
        // The tables of the request, its row, the seats' keys, and two counts
        Entry::Clear { .. } => (24, 0),
        // Three rows each of up to three names, two counts, and if the person is barred
        Entry::Stand { .. } => (14, SHOWN),
        Entry::Prove => (4, SHOWN),
        Entry::Lapsed { .. } => (6, SHOWN),
        // And the rows of two calls, which grow with each entry
        Entry::There { numbers, .. } => (6 + numbers.len() as u64, TIDY + numbers.len() as u64 * AWAY * STEP),
        Entry::Seed => (4, SHOWN + TIDY),
        // Each seat's key and person are read where it stands, and kept
        Entry::Draw { .. } => (8 + MOST_STANDS.div_ceil(IN_ROW) + 3 * MOST_DRAWN, TIDY + DRAWING),
        Entry::Share { .. } => (5, 0),
        // Whether each of the others told what it saw
        Entry::Halt { .. } | Entry::Tell { .. } => (6 + MOST_DRAWN, 0),
        // With a renewal of each seat, or with what was told of the try, who comes after them, the keys of those who do and whose they are
        Entry::Word { .. } => (70 + 2 * MOST_DRAWN, 0),
        Entry::Renew { .. } => (20 + MOST_DRAWN, 0),
        Entry::Keep { .. } => (2, 0),
    };
    reading(config, payload) + rows * ROW + more
}
