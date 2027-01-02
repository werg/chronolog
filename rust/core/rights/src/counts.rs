//! One use, taken from every counter of a line (`rows::COUNTED`, docs/POWERS.md §7). Whether there is room, and what a count is after it, says `chronolog_grants`.
//! Where the counters stand, and what is given back, is for whoever asks.
use crate::small::list;
use alloc::vec;
use chronolog_grants::{self as grants, Count, Limit};

/// No date: no time helps.
pub const NEVER_AGAIN: i64 = -1;

/// Takes one use dated `at` from all of them, or from none. Then it says from when on there is room, if nobody else uses any: where the period of each that is used up ends.
pub fn take(limits: &[Limit], counts: &mut [Count], at: u64) -> Result<(), i64> {
    if grants::take_all(limits, counts, &vec![1; limits.len()], at) {
        return Ok(());
    }
    let full = limits.iter().zip(counts.iter()).map(|(l, c)| (l, grants::now_of(*l, *c, at))).filter(|(l, now)| !grants::has_room(**l, *now, 1));
    let again = |(l, now): (&Limit, Count)| {
        if l.per == 0 || l.n == 0 {
            return NEVER_AGAIN;
        }
        now.period.checked_add(1).and_then(|p| p.checked_mul(l.per)).and_then(|at| i64::try_from(at).ok()).unwrap_or(NEVER_AGAIN)
    };
    let all = list(full.map(again));
    Err(if all.contains(&NEVER_AGAIN) { NEVER_AGAIN } else { all.into_iter().max().unwrap_or(NEVER_AGAIN) })
}
