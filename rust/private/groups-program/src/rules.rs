//! What becomes of one try at a split run, by what its three seats say of it; when there may be another; and that no key of a dealing serves twice. At the end what a drawn group goes by: from which seed it is drawn, what its
//! seats agree on, how many may be replaced, and until when a name without a person holds. Without any state or other code, so that the translator to Lean can follow it: what is proved about these functions stands in `proof/`.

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

// ---- Drawn groups ----

/// A period of those who vote while they are there, for which there is a seed (`VOTING_PERIODS` of packages/peer-session).
pub const HOUR: u64 = 3_600_000;
/// The numbers that make the seed from `t` on are shown this long before the period before `t` begins, and not earlier (`nextCall`: notice and call).
pub const LEAD: u64 = 360_000;

/// The first period whose seed nobody knew until `margin` after `at`. What is dated `at` may be drawn by this seed or a later one. Who is there for a period is counted in the hour that ends `margin` before its seed opens,
/// and that is the hour of all `at` with this answer.
pub fn seed_after(at: u64, margin: u64) -> u64 { ((at + margin + LEAD) / HOUR + 2) * HOUR }

/// What the log's authority says of its draw: from when on it holds, and how many seeds before it had numbers in them.
#[derive(Clone, Copy)]
pub struct Draw { pub from: u64, pub made: u64 }
#[derive(Clone, Copy)]
pub enum News {
    Old,
    /// Later than what was known. That its numbers came in its own hour doesn't follow.
    Later,
    /// The next one, with numbers in it. So nobody knew it before its hour.
    Opened,
}
/// A seed without numbers follows from the one before, and then everybody knows it in advance: that is so in a log of fewer than 16 who validate, and whenever none of those drawn was there.
pub fn news(last: &Option<Draw>, now: &Draw) -> News {
    match last {
        None => News::Later,
        Some(l) => {
            if now.from <= l.from { return News::Old }
            if now.from - l.from != HOUR { return News::Later }
            if l.made < now.made { News::Opened } else { News::Later }
        }
    }
}

/// What a seat of a drawn group said last, by its hash. `there`: it said something.
#[derive(Clone, Copy)]
pub struct Ballot { pub there: bool, pub what: Hash }
fn says(b: &Ballot, what: &Hash) -> bool { if b.there { same(&b.what, what) } else { false } }
/// How many seats say this.
pub fn voices(all: &[Ballot], what: &Hash) -> usize {
    let (mut n, mut i) = (0, 0);
    while i < all.len() {
        let one = all[i];
        if says(&one, what) { n += 1 }
        i += 1;
    }
    n
}
/// Settled by as many as could read, since an honest one is among them.
pub fn agreed(all: &[Ballot], what: &Hash, k: usize) -> bool { k <= voices(all, what) }

/// A quarter of the group at most. After that whoever asked is asked again, and that is a new draw.
pub fn may_replace(before: u32, more: u32, n: u32) -> bool {
    let most = n / 4;
    if more > most { return false }
    before <= most - more
}

// ---- Names without a person ----

pub const DAY: u64 = 86_400_000;
pub const WEEK: u64 = 604_800_000;
pub const SEASON: u64 = 2_419_200_000;
/// Until when a name holds that is proved at `now`: the end of this season of four weeks, and in its last week that of the next. It is one moment for all who prove theirs within four weeks, so it tells nobody apart, and whoever
/// renews has a week for it.
pub fn season_end(now: u64) -> u64 { ((now + WEEK) / SEASON + 1) * SEASON }
/// Since when somebody has to be in the log who proves that at `now`. It changes once a week, so nobody is told apart by when they came. Whoever is new waits a day at least and eight at most.
pub fn member_by(now: u64) -> u64 { if now < DAY { 0 } else { (now - DAY) / WEEK * WEEK } }
