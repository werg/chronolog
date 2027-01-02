//! How much fuel an entry may take (docs/BATCH_PROGRAMS.md, "What work costs"), from its bytes and the config alone. More than that stops it, so this is rather too much. What it did take is counted by the runner.
use crate::entry::Entry;

/// A row read and written again, with the evidence of the steps to it. An offer has 1.3 kB.
const ROW: u64 = 600;
/// Reading a shape and working out its bounds in 128-bit numbers.
const SHAPE: u64 = 20_000;

/// The message alone: an entry that is none is refused with it.
pub fn reading(config: usize, payload: usize) -> u64 {
    500 + (config / 40 + payload / 25) as u64
}
pub fn most(config: usize, payload: usize, entry: &Entry) -> u64 {
    let rows = match entry {
        Entry::Offer { .. } | Entry::Withdraw => 2,
        // The offer, the ask, its place among the open ones and two counts
        Entry::Ask { .. } => 8,
        // The ask, the offer, whether it is closed or counted, two tallies and the count; or a refusal that shuts it
        Entry::Count { .. } => 14,
        // The ask, the offer, whether it is closed or counted, and what shuts it
        Entry::Answer { .. } | Entry::Refuse { .. } => 12,
        Entry::Clear { .. } => 12,
    };
    let more = if matches!(entry, Entry::Offer { .. }) { SHAPE } else { 0 };
    reading(config, payload) + rows * ROW + more
}
