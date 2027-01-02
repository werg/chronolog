//! What becomes of one try at a split run, by what its three seats say of it; when there may be another; and that no key of a dealing serves twice. Without any state or
//! other code, so that the translator to Lean can follow it: what is proved about these functions stands in `proof/`.

/// 32 bytes, as two numbers.
#[derive(Clone, Copy)]
pub struct Hash { pub high: u128, pub low: u128 }

/// What a seat said of the try.
#[derive(Clone, Copy)]
pub enum Word {
    Silent,
    /// Its checks passed, and this is the hash of all that came out (`entry::done_hash`).
    Done(Hash),
    /// It won't go on, or a check failed. Whose fault that is it doesn't say.
    Failed,
    /// It won't go on, since this seat is gone.
    Gone(u8),
}
/// The words of seats 0, 1 and 2.
#[derive(Clone, Copy)]
pub struct Words { pub a: Word, pub b: Word, pub c: Word }

#[derive(Clone, Copy)]
pub enum Outcome { Running, Failed, Done(Hash) }

pub fn same(a: &Hash, b: &Hash) -> bool { a.high == b.high && a.low == b.low }

/// What both say came out.
fn both(x: &Word, y: &Word) -> Option<Hash> {
    match x {
        Word::Done(h) => match y {
            Word::Done(k) => if same(h, k) { Some(*h) } else { None },
            _ => None,
        },
        _ => None,
    }
}
fn says_no(x: &Word) -> bool { matches!(x, Word::Failed | Word::Gone(_)) }
fn is_silent(x: &Word) -> bool { matches!(x, Word::Silent) }
fn names(x: &Word, seat: u8) -> bool {
    match x {
        Word::Gone(s) => *s == seat,
        _ => false,
    }
}

/// Done by two who say the same, since one of them is honest. Failed by one who says no, since whoever wants to stop a run can do it anyway.
pub fn outcome(w: &Words) -> Outcome {
    match both(&w.a, &w.b) {
        Some(h) => Outcome::Done(h),
        None => match both(&w.a, &w.c) {
            Some(h) => Outcome::Done(h),
            None => match both(&w.b, &w.c) {
                Some(h) => Outcome::Done(h),
                None => {
                    if says_no(&w.a) { return Outcome::Failed }
                    if says_no(&w.b) { return Outcome::Failed }
                    if says_no(&w.c) { return Outcome::Failed }
                    Outcome::Running
                }
            },
        },
    }
}

/// Nothing is said after a try is done. Once it failed the others can still say no too, and whom they miss.
fn may_say(w: &Words, word: &Word) -> bool {
    match outcome(w) {
        Outcome::Running => true,
        Outcome::Failed => says_no(word),
        Outcome::Done(_) => false,
    }
}
/// The words with that of `seat` among them. None: it isn't taken. A seat has one word for each try, and doesn't miss itself.
pub fn say(w: &Words, seat: u8, word: Word) -> Option<Words> {
    if !may_say(w, &word) { return None }
    if is_silent(&word) { return None }
    if names(&word, seat) { return None }
    if seat == 0 {
        if is_silent(&w.a) { Some(Words { a: word, b: w.b, c: w.c }) } else { None }
    } else if seat == 1 {
        if is_silent(&w.b) { Some(Words { a: w.a, b: word, c: w.c }) } else { None }
    } else if seat == 2 {
        if is_silent(&w.c) { Some(Words { a: w.a, b: w.b, c: word }) } else { None }
    } else {
        None
    }
}

fn both_miss(x: &Word, y: &Word, seat: u8) -> bool { names(x, seat) && names(y, seat) }
/// The seat that both others miss. One alone could say it of anybody.
pub fn missed(w: &Words) -> Option<u8> {
    if both_miss(&w.b, &w.c, 0) { return Some(0) }
    if both_miss(&w.a, &w.c, 1) { return Some(1) }
    if both_miss(&w.a, &w.b, 2) { return Some(2) }
    None
}

fn is_over(w: &Words, late: bool) -> bool {
    match outcome(w) {
        Outcome::Running => late,
        Outcome::Failed => true,
        Outcome::Done(_) => false,
    }
}
/// The number of the next try: after one that failed or ran out of time, and never after one that is done. There are `redos + 1` at most.
pub fn again(w: &Words, attempt: u32, redos: u32, late: bool) -> Option<u32> {
    if !is_over(w, late) { return None }
    if attempt >= redos { return None }
    Some(attempt + 1)
}

fn has(used: &[Hash], x: &Hash) -> bool {
    let mut i = 0;
    while i < used.len() {
        let one = used[i];
        if same(&one, x) { return true }
        i += 1;
    }
    false
}
/// Whether none of the keys that a dealing names was named before.
pub fn fresh(used: &[Hash], a: &Hash, b: &Hash, c: &Hash) -> bool {
    if has(used, a) { return false }
    if has(used, b) { return false }
    if has(used, c) { return false }
    true
}
