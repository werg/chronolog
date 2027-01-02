//! Groups for private runs (docs/PRIVATE_COMPUTE_PHASE2-4.md §6): who is drawn, who takes a seat that fell empty, and how likely such a group can read. What is
//! proved about these functions stands in `proof/`. `check.sh` runs everything.
//!
//! **The limit for one provider bends the chances.** Where most of the honest are at one provider, those elsewhere get the seats that it may not have, and the liars
//! among them. So there are two figures. `risk` is for a pool in which the limit never binds, and compares shapes before anybody is drawn. **`risk_of` is the one that
//! people are shown before they seal:** it takes the group that was drawn, by `parts`, and is right whatever providers the liars declared and however they are spread.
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
/// The mean of `ends`, where `seats` are drawn from `people`, of whom `bad` are bad: `ends` has a chance for each number of bad ones who were drawn.
fn back(ends: Vec<u128>, seats: usize, people: usize, bad: usize) -> u128 {
    let (mut chances, mut drawn) = (ends, seats);
    while drawn > 0 {
        drawn -= 1;
        chances = one_before(&chances, drawn, people - bad, people - drawn);
    }
    chances[0]
}
/// The chance that of `n` different people, drawn from the `awake`, `k` or more are among the `bad`. Never too small, where each set of `n` is as likely as any other:
/// where no provider has more people than seats it may have. For a group that was drawn there is `risk_of`.
pub fn risk(n: usize, k: usize, awake: usize, bad: usize) -> u128 {
    if n > SEATS || awake > PEOPLE || n > awake || bad > awake { return ONE }
    back(at_the_end(n, k), n, awake, bad)
}

/// People of whom each is as likely as any other to have one of their `seats` in a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part { pub people: usize, pub seats: usize }

/// How many of them are at that provider.
fn how_many(of: &[Stand], provider: &Key) -> usize {
    let (mut n, mut i) = (0, 0);
    while i < of.len() {
        let at = of[i].provider;
        if alike(&at, provider) { n += 1 }
        i += 1;
    }
    n
}
/// Nobody before number `who` has their provider.
fn is_first(pool: &[Stand], who: usize) -> bool {
    let mut i = 0;
    while i < who {
        if alike(&pool[i].provider, &pool[who].provider) { return false }
        i += 1;
    }
    true
}
/// So many more seats, and no more than there are people.
fn more_seats(seats: usize, more: usize, people: usize) -> usize {
    if seats >= people { return seats }
    if more < people - seats { seats + more } else { people }
}
/// What the draw of a group says about who sits in it. `pool` is everybody whom the groups of the hour were drawn from, and `sits` is any one of those groups.
///
/// The draw looks at nothing but the order and the providers. A provider with no more people than it may have seats never meets the limit, so all at such providers
/// are alike to the draw: one part, the last. Each larger provider is a part of its own. Whoever swaps two people of one part gets the same seats with those two swapped.
/// So once it is known where each part's people stand, each set of them is as likely as any other to have that part's seats.
///
/// `replaced`: how many people were or may be taken from those left over, or passed over there, for all groups of the hour together, since all take from the same queue.
/// Each part counts so many more, because whoever gives up a seat may choose when, and so which part the next one is from. Who sat there once counts for good.
pub fn parts(pool: &[Stand], sits: &[Stand], k: usize, replaced: usize) -> Vec<Part> {
    let most = of_one_provider(k);
    let (mut out, mut people, mut seats, mut i) = (Vec::new(), pool.len(), sits.len(), 0);
    while i < pool.len() {
        if is_first(pool, i) {
            let provider = pool[i].provider;
            let (there, here) = (how_many(pool, &provider), how_many(sits, &provider));
            if there > most {
                people -= there;
                seats -= here;
                let here = more_seats(here, replaced, there);
                if here > 0 { out.push(Part { people: there, seats: here }) }
            }
        }
        i += 1;
    }
    out.push(Part { people, seats: more_seats(seats, replaced, people) });
    out
}

/// From so many bad ones on they are reckoned with in heaps, so that it takes no longer for a large pool. Each part's heaps are rounded up.
const GRAINS: usize = 64;
/// How many heaps there are, over `parts` parts. Each part may have one that isn't full.
fn heaps_of(bad: usize, grain: usize, parts: usize) -> usize { if grain == 1 { bad } else { bad / grain + parts } }
/// How many bad ones `heaps` are, and no more than there are people.
fn in_heaps(heaps: usize, grain: usize, people: usize) -> usize { if heaps > people / grain { people } else { heaps * grain } }
fn less(a: usize, b: usize) -> usize { if a > b { a - b } else { 0 } }
fn higher(a: u128, b: u128) -> u128 { if a < b { b } else { a } }

/// Whether these numbers can be reckoned with.
fn sound(parts: &[Part]) -> bool {
    let mut i = 0;
    while i < parts.len() {
        let p = parts[i];
        if p.seats > SEATS || p.people > PEOPLE || p.seats > p.people { return false }
        i += 1;
    }
    true
}
// A table has a row for each number of heaps, up to `units`, and in it a cell for each number of bad seats that are still needed, up to `width - 1`: the highest
// chance that the parts so far have those seats, over every way to spread those heaps on them.
/// The table before any part: what needs nobody is certain.
fn of_none(units: usize, width: usize) -> Vec<u128> {
    let (cells, mut out, mut i) = ((units + 1) * width, Vec::new(), 0);
    while i < cells {
        let chance = if i % width == 0 { ONE } else { 0 };
        out.push(chance);
        i += 1;
    }
    out
}
/// For each number of bad ones in the next part's `seats`, the chance that the parts before have the others, with `units` heaps.
fn ends(before: &[u128], width: usize, units: usize, need: usize, seats: usize) -> Vec<u128> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i <= seats {
        out.push(before[units * width + less(need, i)]);
        i += 1;
    }
    out
}
/// The highest chance over how many heaps of the `units` are in this part. The parts before have the others.
fn highest(before: &[u128], width: usize, part: &Part, units: usize, need: usize, grain: usize) -> u128 {
    let (mut most, mut heaps) = (0, 0);
    while heaps <= units {
        let ends = ends(before, width, units - heaps, need, part.seats);
        most = higher(most, back(ends, part.seats, part.people, in_heaps(heaps, grain, part.people)));
        heaps += 1;
    }
    most
}
fn with_part(before: &[u128], width: usize, part: &Part, units: usize, grain: usize) -> Vec<u128> {
    let (cells, mut out, mut i) = ((units + 1) * width, Vec::new(), 0);
    while i < cells {
        out.push(highest(before, width, part, i / width, i % width, grain));
        i += 1;
    }
    out
}
/// The chance that a group can read, which is what people are shown: that `k` or more of its seats are with bad ones, of whom there are at most `bad`. It is the
/// highest over every way in which the bad ones may be spread over the parts, so they may have declared whatever they like. Never too small. With one part it is `risk`.
pub fn risk_of(parts: &[Part], k: usize, bad: usize) -> u128 {
    if parts.len() == 0 || parts.len() > SEATS || k > SEATS { return ONE }
    if !sound(parts) { return ONE }
    let last = parts[parts.len() - 1];
    if parts.len() == 1 { return risk(last.seats, k, last.people, in_heaps(bad, 1, last.people)) }
    let (grain, width) = (bad / GRAINS + 1, k + 1);
    let units = heaps_of(bad, grain, parts.len());
    let (mut table, mut i) = (of_none(units, width), 0);
    while i < parts.len() - 1 {
        table = with_part(&table, width, &parts[i], units, grain);
        i += 1;
    }
    highest(&table, width, &last, units, k, grain)
}

/// The chance that a run is read at any time is at most the sum over its tries, each with the `risk_of` its own group. A person agrees to the highest that it may come to,
/// and no try is sealed that would take `spent`, the sum so far, above it.
pub fn adds(spent: u128, now: u128) -> u128 {
    if spent >= ONE || now >= ONE - spent { ONE } else { spent + now }
}
