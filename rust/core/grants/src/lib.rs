//! The conditions on which rights rest (docs/POWERS.md §2.3, §3, §5), each a function with the name of what it guards. They see numbers and no rows:
//! no strings, no memory of their own and nothing from outside, so that whatever judges rights calls the same ones, and they can be translated and proved.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// The id of a row of the authority.
pub type Id = [u8; 32];
/// How far down a place stands. The caller compares paths and only asks about places on one way down; `/` is 0.
pub type Depth = u32;

/// Whether `a` stands strictly above `b`. A place isn't above itself: whoever governs it goes by its own rule.
pub fn is_above(a: Depth, b: Depth) -> bool {
    a < b
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asked {
    /// Where the rule stands.
    pub place: Depth,
    /// The nearest place at or above the act that governs itself. Without any it is `/`.
    pub own: Depth,
    /// Where the power was given.
    pub given: Depth,
    /// The rule has no ways.
    pub sealed: bool,
}
/// What a place that governs itself decides asks nothing of those above it.
pub fn is_within_own(a: Asked) -> bool {
    a.place >= a.own
}
/// What was given above such a place goes by all rules on the way: one governor of `/` does nothing below that takes two at `/`.
pub fn comes_from_above(a: Asked) -> bool {
    is_above(a.given, a.own)
}
/// Whether a rule is asked for a power. One without ways always is, or somebody could begin a place to get out of a seal.
pub fn is_asked(a: Asked) -> bool {
    is_within_own(a) || comes_from_above(a) || a.sealed
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// The power is given at the rule's place or below it.
    Here,
    /// The power gives `govern` too, and is given strictly above the rule's place.
    Above,
    /// Enough of a set agree. Who counts them says so: `met`.
    Agree,
    /// Whoever comes in is known by name: `named`.
    Named,
}
/// Whether a power given at `given` meets a way of a rule at `place`. `governs`: it gives `govern` as well.
pub fn meets(way: Way, place: Depth, given: Depth, governs: bool, met: bool, named: bool) -> bool {
    match way {
        Way::Here => !is_above(given, place),
        Way::Above => governs && is_above(given, place),
        Way::Agree => met,
        Way::Named => named,
    }
}

/// Whether `govern` given at `given` is enough to write a rule at `place`. One that has ways and no `above` among them would shut out those who govern above,
/// so below `/` only they write it. A seal is written at its own place: they can lift it.
pub fn may_write(place: Depth, given: Depth, above: bool, sealed: bool) -> bool {
    above || sealed || place == 0 || is_above(given, place)
}
/// Whether a rule holds against those at its own place and below: it says so, or it has no ways.
pub fn holds_fast(sealed: bool, fixed: bool) -> bool {
    sealed || fixed
}
/// Whether `govern` given at `given` can end or replace a rule at `place`. One that holds fast takes somebody strictly above it, so at `/` nobody.
pub fn may_end(place: Depth, given: Depth, fast: bool) -> bool {
    !fast || is_above(given, place)
}

/// Whether somebody who was given a word at `given` is among those who have it (`has:<word>`) for a rule at a place where `own` governs itself. Else whoever
/// has a word at `/` would have a voice in every place below.
pub fn has_voice(own: Depth, given: Depth) -> bool {
    !is_above(given, own)
}
/// Whether a change may not leave fewer than a rule needs. Anywhere else those above name others, and a removal that waited for it would be a veto.
pub fn must_keep_enough(place: Depth, about_govern: bool) -> bool {
    place == 0 && about_govern
}

/// The fewest that are enough of `among`: `need` of them, or with `of` the least number that is more than `need` in `of` parts. Whether so many have agreed is counted
/// where the voices stand (`packages/authority/src/deciding.ts`).
pub fn fewest(need: u64, of: u64, among: u64) -> u64 {
    if of == 0 {
        return need;
    }
    let least = need as u128 * among as u128 / of as u128 + 1;
    if least > u64::MAX as u128 { u64::MAX } else { least as u64 }
}

// ---- Lines ----

/// So many loans may follow on a power that was given. It bounds what an answer costs.
pub const MAX_LOANS: u8 = 8;
/// As many more as a line may have.
pub const ANY: u8 = MAX_LOANS;

/// What a line of powers comes to for one word at one place. The caller has looked that each link has the word and stands at or above the place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Line {
    /// Where its first power was given. Rules look at this.
    pub first: Depth,
    pub until: i64,
    /// How many loans may still follow.
    pub left: u8,
    pub loans: u8,
    /// Every link gives `govern` too.
    pub governs: bool,
    pub tied: bool,
}
/// One power of a line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link {
    pub until: i64,
    pub lends: u8,
    pub governs: bool,
    pub tied: bool,
}
/// How far a program lets a word of its own be lent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lend {
    Any,
    Once,
    Never,
}

fn sooner(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}
fn fewer(a: u8, b: u8) -> u8 {
    if a < b { a } else { b }
}
/// The line of a power that was given. It is tied for whoever has it only by being in where a tied loan let them in.
pub fn given(place: Depth, link: Link) -> Line {
    Line { first: place, until: link.until, left: fewer(link.lends, MAX_LOANS), loans: 0, governs: link.governs, tied: link.tied }
}
/// The line with one more loan, or none if it may have none.
pub fn lent(line: Line, link: Link) -> Option<Line> {
    if line.left == 0 || line.loans >= MAX_LOANS {
        return None;
    }
    Some(Line {
        first: line.first,
        until: sooner(line.until, link.until),
        left: fewer(line.left - 1, link.lends),
        loans: line.loans + 1,
        governs: line.governs && link.governs,
        tied: line.tied || link.tied,
    })
}
pub fn lives(line: Line, at: i64) -> bool {
    at <= line.until
}
pub fn may_lend(line: Line) -> bool {
    line.left > 0
}
/// What was lent can only be lent on, and what may not be lent isn't given either: else each lock would be off after one gift. Nor does anybody give what they have by a tied
/// loan that let them in: the gift would stay when it ends.
pub fn may_give(line: Line) -> bool {
    line.loans == 0 && line.left > 0 && !line.tied
}
/// Nobody names by a tied loan who decides: that would stay when it ends.
pub fn may_decide(line: Line) -> bool {
    !line.tied
}
/// A device is a way to pass on, as a loan is, and it stays.
pub fn may_make_device(line: Line) -> bool {
    !line.tied && line.left > 0
}
/// Whether the program that declares a word lets this line have it. `named`: the power says the word itself and not `*`. `agent`: whoever asks is one.
pub fn carries(lend: Lend, line: Line, named: bool, agent: bool) -> bool {
    match lend {
        Lend::Any => true,
        Lend::Once => line.loans <= 1,
        Lend::Never => line.loans == 0 && named && !agent,
    }
}
/// Whether whoever has `a` can do all that `b` lets them, whatever the rules are. Only lines from the same place can be compared: a rule may want either.
pub fn at_least(a: Line, b: Line) -> bool {
    a.first == b.first && a.until >= b.until && a.left >= b.left && a.loans <= b.loans && (a.governs || !b.governs) && (!a.tied || b.tied)
}

/// Whether somebody let in at `came` is among those who joined, for a row at `place`. Who came in further down isn't.
pub fn is_among_joined(came: Depth, place: Depth) -> bool {
    !is_above(place, came)
}
/// Who ends a power: it names them alone, they have one above it on its line, they govern its place, or they could give it now.
pub fn may_end_power(named: bool, above: bool, governs: bool, could_give: bool) -> bool {
    named || above || governs || could_give
}
/// Whether what was given to an agent rests: it counts only while whoever answers is in at its place or above (`person`: where), and the agent has a key.
pub fn rests(has_key: bool, person: Option<Depth>, place: Depth) -> bool {
    match person {
        Some(came) => !has_key || !is_among_joined(came, place),
        None => true,
    }
}

#[cfg(test)]
mod tests;
