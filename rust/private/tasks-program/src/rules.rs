//! Which beat a slot belongs to, when that beat may be written, and until when a question about it can be answered. Numbers alone, without any state: what is proved about them stands in `proof/`. Times are whole milliseconds, and
//! a period is a number of beats since 0.

/// In which period the turn of `seat` begins: the leaf stands in that seat's beat of it. None: numbers that no task has.
pub fn place(due_ms: u64, grace_ms: u64, seat: u64, beat_ms: u64) -> Option<u64> {
    if beat_ms == 0 { return None }
    if due_ms > 9_007_199_254_740_992 { return None }
    if grace_ms > 9_007_199_254_740_992 { return None }
    if seat > 3 { return None }
    Some((due_ms + seat * grace_ms) / beat_ms)
}

/// Whether the beat of `period` may be written now: in the period after it, so once all its slots are due, and never later.
pub fn in_beat(period: u64, beat_ms: u64, now_ms: u64) -> bool {
    if beat_ms == 0 { return false }
    let now = now_ms / beat_ms;
    if now == 0 { return false }
    now - 1 == period
}

/// Until when somebody who is asked now may answer. `first` is the slot's place for seat 0, `last` that for the seat that is asked: the question goes by the beats from the one to the other. None: a beat may still come, or one that it
/// goes by could give way to a later one before the time is over. A seat keeps its beats of 256 periods.
pub fn ask_until(first: u64, last: u64, beat_ms: u64, answer_ms: u64, now_ms: u64) -> Option<u64> {
    if beat_ms == 0 { return None }
    if now_ms > 9_007_199_254_740_992 { return None }
    if answer_ms > 9_007_199_254_740_992 { return None }
    if first > last { return None }
    let now = now_ms / beat_ms;
    if now < 2 { return None }
    if now - 2 < last { return None }
    let until_ms = now_ms + answer_ms;
    let until = until_ms / beat_ms;
    if until - first > 256 { return None }
    Some(until_ms)
}
