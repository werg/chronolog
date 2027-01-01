//! Groups for private runs (docs/PRIVATE_COMPUTE_PHASE2-4.md §6): who is drawn, who takes a seat that fell empty, and how likely such a group can read. What is
//! proved about these functions stands in `proof/`. `check.sh` runs everything.
//!
//! **What `risk` doesn't count:** it is for groups in which each set of people is as likely as any other. The limit for one provider bends that: where most of the
//! honest are at one provider, those elsewhere get the seats that it may not have, and the liars with them. A provider is only declared, so nobody can reckon that
//! away. `tests/draw.rs` has such a pool (`the_limit_can_favour_liars`). Nothing is declared about who lies, so this has to be said beside the number.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;

#[cfg(feature = "places")]
mod places;
#[cfg(feature = "places")]
pub use places::{in_order, key_of, place};

/// 32 bytes, as two numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key { pub high: u128, pub low: u128 }
/// Somebody who is there and may be drawn. `place`: where the seed puts their name (`place`). `provider`: what they declared, which nobody can check.
/// Whoever declared none all have the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stand { pub place: Key, pub name: Key, pub provider: Key }
/// A group, and who is left for the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drawn { pub sits: Vec<Stand>, pub rest: Vec<Stand> }
/// The groups of an hour, and who sits in none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hour { pub groups: Vec<Vec<Stand>>, pub rest: Vec<Stand> }

fn alike(a: &Key, b: &Key) -> bool { a.high == b.high && a.low == b.low }
fn below(a: &Key, b: &Key) -> bool { a.high < b.high || (a.high == b.high && a.low < b.low) }

/// How many seats of a group one provider may have, where `k` can read: always fewer than half of those. With `k` under 3 that is none, so such groups aren't drawn.
pub fn of_one_provider(k: usize) -> usize { if k == 0 { 0 } else { (k - 1) / 2 } }

/// Each place is above the one before. So nobody is there twice, and there is one order for the same people.
pub fn ordered(pool: &[Stand]) -> bool {
    let mut i = 1;
    while i < pool.len() {
        if !below(&pool[i - 1].place, &pool[i].place) { return false }
        i += 1;
    }
    true
}

/// They don't sit there yet, and their provider has fewer than `most` seats.
fn room(sits: &[Stand], s: &Stand, most: usize) -> bool {
    let (mut same, mut i) = (0, 0);
    while i < sits.len() {
        let o = sits[i];
        if alike(&o.name, &s.name) { return false }
        if alike(&o.provider, &s.provider) { same += 1 }
        i += 1;
    }
    same < most
}
fn takes(sits: &[Stand], n: usize, s: &Stand, most: usize) -> bool {
    if sits.len() >= n { return false }
    room(sits, s, most)
}
fn is_gone(gone: &[Key], name: &Key) -> bool {
    let mut i = 0;
    while i < gone.len() {
        if alike(&gone[i], name) { return true }
        i += 1;
    }
    false
}
fn may_sit(sits: &[Stand], gone: &[Key], s: &Stand, most: usize) -> bool {
    if is_gone(gone, &s.name) { return false }
    room(sits, s, most)
}

/// One group of `n`, where `k` can read: in the order of the places, each who may still sit with those before. None if it doesn't fill, or the pool isn't in order.
pub fn drawn(pool: &[Stand], n: usize, k: usize) -> Option<Drawn> {
    if !ordered(pool) { return None }
    let most = of_one_provider(k);
    let (mut sits, mut rest, mut i) = (Vec::new(), Vec::new(), 0);
    while i < pool.len() {
        let s = pool[i];
        if takes(&sits, n, &s, most) { sits.push(s) } else { rest.push(s) }
        i += 1;
    }
    if sits.len() == n { Some(Drawn { sits, rest }) } else { None }
}

/// At most `many` groups, each drawn from those whom the ones before left. That is the same as putting one person after the other into the first group with room for
/// them, and dropping the groups that don't fill: whoever a group that isn't full has left is at a provider with all its seats there, and of those nobody fills another.
pub fn groups(pool: Vec<Stand>, n: usize, k: usize, many: usize) -> Hour {
    let (mut groups, mut rest) = (Vec::new(), pool);
    while groups.len() < many {
        match drawn(&rest, n, k) {
            None => return Hour { groups, rest },
            Some(d) => { groups.push(d.sits); rest = d.rest }
        }
    }
    Hour { groups, rest }
}

/// Who takes an empty seat beside `sits`: where they stand in `pool`. `gone`: whoever held a seat of this group before, or is barred from it. `pool` is who sits in no
/// other group, in order. None if there is nobody, and then the run waits.
pub fn next_seat(pool: &[Stand], sits: &[Stand], gone: &[Key], k: usize) -> Option<usize> {
    if !ordered(pool) { return None }
    let most = of_one_provider(k);
    let mut i = 0;
    while i < pool.len() {
        let s = pool[i];
        if may_sit(sits, gone, &s, most) { return Some(i) }
        i += 1;
    }
    None
}

/// A chance of one: 2^95. All chances here are parts of it, and always rounded up.
pub const ONE: u128 = 39_614_081_257_132_168_796_771_975_168;
/// More people than that aren't reckoned with. Their chance is said to be one.
pub const PEOPLE: usize = 4_000_000_000;
/// Nor are larger groups.
pub const SEATS: usize = 1_024;

/// So many of `enrolled` are `percent` in a hundred, rounded up. Liars are always awake, so it is a part of the enrolled and not of who is there.
pub fn part(enrolled: u32, percent: u32) -> u64 { (enrolled as u64 * percent as u64 + 99) / 100 }

/// The chance at the end, for each number of liars that were drawn: the group can read, or it can't.
fn at_the_end(n: usize, k: usize) -> Vec<u128> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i <= n {
        let chance = if k <= i { ONE } else { 0 };
        out.push(chance);
        i += 1;
    }
    out
}
/// How many honest ones there are to draw when `had` were drawn, of `left` people. More liars drawn than there are: nothing leads there, and the chance only has to stay one.
fn honest_left(honest: usize, had: usize, left: usize) -> usize {
    if had >= honest { return 0 }
    let more = honest - had;
    if more < left { more } else { left }
}
/// `a` for `good` of `left` and `b` for the others, rounded up.
fn mean(a: u128, b: u128, good: usize, left: usize) -> u128 {
    let all = left as u128;
    let of_a = good as u128;
    (a * of_a + b * (all - of_a) + (all - 1)) / all
}
/// The chances when `drawn` are, from those with one more (`after`), where `left` people are left: each of them is as likely to be next.
fn one_before(after: &[u128], drawn: usize, honest: usize, left: usize) -> Vec<u128> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i <= drawn {
        let good = honest_left(honest, drawn - i, left);
        out.push(mean(after[i], after[i + 1], good, left));
        i += 1;
    }
    out
}
/// The chance that of `n` different people, drawn from the `awake`, `k` or more are among the `bad`. Never too small.
pub fn risk(n: usize, k: usize, awake: usize, bad: usize) -> u128 {
    if n > SEATS || awake > PEOPLE || n > awake || bad > awake { return ONE }
    let (mut chances, mut drawn) = (at_the_end(n, k), n);
    while drawn > 0 {
        drawn -= 1;
        chances = one_before(&chances, drawn, awake - bad, awake - drawn);
    }
    chances[0]
}
/// The chance that a run is read at any time, which is what people are shown. It is tried `redos` times more, each time with another group, and in each group up to
/// `replaced` seats pass to others. Somebody who sat there counts for good, as if they had kept their share.
pub fn risk_of_run(n: usize, k: usize, awake: usize, bad: usize, redos: u32, replaced: usize) -> u128 {
    if n > SEATS || replaced > SEATS { return ONE }
    let once = risk(n + replaced, k, awake, bad);
    let all = once * (redos as u128 + 1);
    if all < ONE { all } else { ONE }
}
