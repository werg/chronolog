//! Units that somebody has free in each window of time, such as what a ledger does for an account before it takes a fee. All windows of one length begin at the
//! same moments, whoever spends, so anybody can name one beforehand: number `at / window`. packages/kernel/src/allowance.ts has the same rules, and
//! packages/kernel/vectors/allowance-v1.json holds the two to them.
//!
//! **Who is charged is the program's to check.** An entry can name any account as the one that pays. Take the named account only if the entry's author belongs
//! to it, or one of its `signers`: those are the ids of everybody whose signature the log checked. In every other case charge the author's own account.
//! Without that check, anybody can use up a stranger's units.
//!
//! **Spend for a refused entry too**, by what it made the program do, and write the row with the refusal. Otherwise refused entries are free without limit.

/// The number of the window somebody last spent in, and how much, each as 8 bytes little-endian. No row: nothing spent yet.
pub type Row = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spent {
    /// What to keep now: the row as it was where nothing was spent.
    pub row: Option<Row>,
    /// How many of the units were free. The others cost something.
    pub free: u64,
    /// How many are left after it, until `again`.
    pub left: u64,
    /// When the next window begins, in which `most` are free again.
    pub again: u64,
}

/// 366 days in milliseconds.
pub const MAX_WINDOW: u64 = 31_622_400_000;
/// The last moment a date can name in JavaScript, and the largest whole number there.
const MAX_TIME: u64 = 8_640_000_000_000_000;
const MAX_UNITS: u64 = (1 << 53) - 1;

/// Spend `units` at `at`, the time that counts for the entry in its domain, where `most` are free in each `window` (milliseconds both). With no units it only
/// says what is left. None: a number is out of range, which no setting of a log can be.
pub fn spend(row: Option<&Row>, at: u64, units: u64, window: u64, most: u64) -> Option<Spent> {
    if at > MAX_TIME || units > MAX_UNITS || most > MAX_UNITS || window == 0 || window > MAX_WINDOW {
        return None;
    }
    let number = at / window;
    let half = |row: &Row, from: usize| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&row[from..from + 8]);
        u64::from_le_bytes(bytes)
    };
    let used = row.filter(|row| half(row, 0) == number).map_or(0, |row| half(row, 8));
    let left = most.saturating_sub(used);
    let free = units.min(left);
    let row = if free == 0 {
        row.copied()
    } else {
        let mut next = [0; 16];
        next[..8].copy_from_slice(&number.to_le_bytes());
        next[8..].copy_from_slice(&(used + free).to_le_bytes());
        Some(next)
    };
    Some(Spent { row, free, left: left - free, again: (number + 1) * window })
}
