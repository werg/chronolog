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

/// Whether `yes` are enough. `of` 0: at least `need`. Else strictly more than `need` in `of` parts of `among`.
pub fn enough(need: u64, of: u64, yes: u64, among: u64) -> bool {
    if of == 0 {
        yes >= need
    } else {
        yes as u128 * of as u128 > need as u128 * among as u128
    }
}
/// The least number that is `enough` of `among`.
pub fn fewest(need: u64, of: u64, among: u64) -> u64 {
    if of == 0 {
        return need;
    }
    let least = need as u128 * among as u128 / of as u128 + 1;
    if least > u64::MAX as u128 { u64::MAX } else { least as u64 }
}

#[cfg(test)]
mod tests;
