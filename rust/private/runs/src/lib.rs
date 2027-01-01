//! How a run may be done, and who can read its input then (docs/PRIVATE_COMPUTE.md §3.2 and §12.7, docs/PRIVATE_COMPUTE_PHASE2-4.md §5.1 and §6). Devices ask it
//! before they seal, and programs and contracts before they take a request. What is proved about these functions stands in `proof/`, and is about this very source:
//! all but `form.rs` and `wasm.rs`, which only turn text into these types and back.
//!
//! There is no field for what a run leaks by design (docs/PRIVATE_COMPUTE.md §11): a request that has one is refused. Whoever adds it has to say in `Readers` who learns it.
#![cfg_attr(not(feature = "module"), no_std)]
// A range's `contains` is a call that the proofs would have to go through
#![allow(clippy::manual_range_contains)]

#[cfg(feature = "form")]
extern crate alloc;

#[cfg(feature = "form")]
pub mod form;
pub mod readers;
pub mod shape;
#[cfg(test)]
mod tests;
#[cfg(feature = "module")]
pub mod wasm;

use shape::{shape, Shape, Withstand};

/// 32 bytes, as two numbers, the first 16 bytes in `high`.
#[derive(Clone, Copy)]
pub struct Id { pub high: u128, pub low: u128 }
/// Up to four people by their ids: the first `len` of `ids`.
#[derive(Clone, Copy)]
pub struct Few { pub ids: [Id; 4], pub len: usize }

/// The pool that a group is drawn from.
#[derive(Clone, Copy)]
pub enum Class { Short, Steady }
/// `Now`: one of the groups drawn for this hour. `Next`: the group follows from the first seed made after the request.
#[derive(Clone, Copy)]
pub enum When { Now, Next }
/// The keyholders of an epoch: `3f + 1` seats, of which `f + 1` can open what is sealed to them.
#[derive(Clone, Copy)]
pub struct Keepers { pub epoch: Id, pub f: u8 }

/// How a run may be done, as far as it says who can read.
#[derive(Clone, Copy)]
pub enum Runs {
    /// The first of the seats does it, and the others stand by in their order.
    Trusted { seats: Few },
    /// Split among three who were named.
    Named { seats: Few, redos: u32 },
    /// Split among a group that is drawn.
    Drawn { shape: Shape, class: Class, when: When, redos: u32 },
    /// Under the asker's own key, and so for the asker's own data alone.
    Own,
    /// Under a key that keyholders made for this task.
    Task { keepers: Keepers },
    /// By rounds of the keyholders.
    Strict { keepers: Keepers },
}
/// What a claim says it was done in.
#[derive(Clone, Copy)]
pub enum Mode { Trusted, Split, Keyed, Strict }

pub const MOST_REDOS: u32 = 7;
/// A group of `3f + 1 = 13` is the largest that the keyholders' seeds are made for.
pub const MOST_F: u8 = 4;

pub fn same(a: &Id, b: &Id) -> bool { a.high == b.high && a.low == b.low }

/// Whether `id` is among them, from `start` on.
pub fn has(who: &Few, start: usize, id: &Id) -> bool {
    let mut i = start;
    while i < who.len && i < 4 {
        if same(&who.ids[i], id) { return true }
        i += 1;
    }
    false
}
/// Nobody is among them twice.
pub fn distinct(who: &Few) -> bool {
    let mut i = 0;
    while i < who.len && i < 4 {
        let id = who.ids[i];
        let rest = i + 1;
        if has(who, rest, &id) { return false }
        i = rest;
    }
    true
}
fn so_many(who: &Few, least: usize, most: usize) -> bool { least <= who.len && who.len <= most && distinct(who) }
fn kept(k: &Keepers) -> bool { k.f != 0 && k.f <= MOST_F }
fn shaped(s: &Shape) -> bool {
    match shape(Withstand { colluders: s.c, dropouts: s.d }) {
        None => false,
        Some(t) => t.n == s.n && t.k == s.k,
    }
}

/// Whether it can be at all. Nothing else here is asked about a `Runs` that isn't valid: `within` and `may_follow` say no to it, and the reader gives none.
/// A drawn group withstands at least two: with fewer no provider could have a seat in it.
pub fn valid(r: &Runs) -> bool {
    match r {
        Runs::Trusted { seats } => so_many(seats, 1, 4),
        Runs::Named { seats, redos } => *redos <= MOST_REDOS && so_many(seats, 3, 3),
        Runs::Drawn { shape: s, redos, .. } => *redos <= MOST_REDOS && s.c >= 2 && shaped(s),
        Runs::Own => true,
        Runs::Task { keepers } => kept(keepers),
        Runs::Strict { keepers } => kept(keepers),
    }
}

/// A claim counts only if it was done as was asked.
pub fn counts(asked: &Runs, said: Mode) -> bool {
    match asked {
        Runs::Trusted { .. } => matches!(said, Mode::Trusted),
        Runs::Named { .. } => matches!(said, Mode::Split),
        Runs::Drawn { .. } => matches!(said, Mode::Split),
        Runs::Own => matches!(said, Mode::Keyed),
        Runs::Task { .. } => matches!(said, Mode::Keyed),
        Runs::Strict { .. } => matches!(said, Mode::Strict),
    }
}
