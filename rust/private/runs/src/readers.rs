//! Who can read a run's input, and which of two ways to run lets nobody new read (docs/PRIVATE_COMPUTE_PROOFS.md §5.1). Modes have no order. What is compared is
//! every set of people who can read if they work together.
use crate::shape::Shape;
use crate::{same, has, valid, Class, Few, Id, Keepers, Runs};

/// Whose order the seats are in: that of a pool by the draw, or that of an epoch's keyholders.
#[derive(Clone, Copy)]
pub enum Source { Short, Steady, Epoch(Id) }
/// Who can read, beside those whose data it is.
#[derive(Clone, Copy)]
pub enum Readers {
    Nobody,
    /// Any `k` of these.
    Named { who: Few, k: u32 },
    /// Any `k` of the first `n`, in any one of `redos + 1` draws.
    Seats { of: Source, n: u32, k: u32, redos: u32 },
}

fn of_keepers(k: &Keepers) -> Readers {
    let f = k.f as u32;
    Readers::Seats { of: Source::Epoch(k.epoch), n: 3 * f + 1, k: f + 1, redos: 0 }
}
/// Of a valid one. `when` isn't told apart: for the asker's own data the group of this hour is as good, and for others' the form asks for the next.
pub fn readers(r: &Runs) -> Readers {
    match r {
        Runs::Trusted { seats } => Readers::Named { who: *seats, k: 1 },
        // The same three in every try
        Runs::Named { seats, .. } => Readers::Named { who: *seats, k: 2 },
        Runs::Drawn { shape: s, class: Class::Short, redos, .. } => Readers::Seats { of: Source::Short, n: s.n, k: s.k, redos: *redos },
        Runs::Drawn { shape: s, class: Class::Steady, redos, .. } => Readers::Seats { of: Source::Steady, n: s.n, k: s.k, redos: *redos },
        Runs::Own => Readers::Nobody,
        Runs::Task { keepers } => of_keepers(keepers),
        Runs::Strict { keepers } => of_keepers(keepers),
    }
}

/// At most `spare` of `who` aren't among the `other`.
fn fits_in(who: &Few, other: &Few, spare: u32) -> bool {
    let mut left = spare;
    let mut i = 0;
    while i < who.len && i < 4 {
        let id = who.ids[i];
        let one = if has(other, 0, &id) { 0 } else { 1 };
        if left < one { return false }
        left -= one;
        i += 1;
    }
    true
}
/// However `k` of the first `n` are chosen, `least` of them are among the first `m`.
fn reaches(n: u32, k: u32, m: u32, least: u32) -> bool {
    if least > k { return false }
    let spare = k - least;
    if n <= m { return true }
    n - m <= spare
}
fn same_source(a: &Source, b: &Source) -> bool {
    match a {
        Source::Short => matches!(b, Source::Short),
        Source::Steady => matches!(b, Source::Steady),
        Source::Epoch(x) => match b {
            Source::Epoch(y) => same(x, y),
            _ => false,
        },
    }
}

/// Whether everybody who can read under `a`, alone or together, can under `b` too. Two may each let somebody read whom the other doesn't: then it is no both ways.
pub fn no_weaker(a: &Readers, b: &Readers) -> bool {
    match a {
        Readers::Nobody => true,
        Readers::Named { who, k } => match b {
            Readers::Named { who: other, k: least } => {
                if *least > *k { return false }
                let spare = *k - *least;
                fits_in(who, other, spare)
            }
            _ => false,
        },
        Readers::Seats { of, n, k, redos } => match b {
            Readers::Seats { of: other, n: m, k: least, redos: most } => same_source(of, other) && *redos <= *most && reaches(*n, *k, *m, *least),
            _ => false,
        },
    }
}
/// The same of two ways to run. No, if one of them can't be.
pub fn under(a: &Runs, b: &Runs) -> bool {
    if !valid(a) { return false }
    if !valid(b) { return false }
    let ra = readers(a);
    let rb = readers(b);
    no_weaker(&ra, &rb)
}

/// What somebody lets be done with one kind of their data: anything no weaker than one of these. Empty lets nothing.
pub fn within(floor: &[Runs], asked: &Runs) -> bool {
    let mut i = 0;
    while i < floor.len() {
        if under(asked, &floor[i]) { return true }
        i += 1;
    }
    false
}
/// What an input is sealed under. Only `seal_for` makes one, so a caller that needs it can't have forgotten to ask.
pub struct SealFor { draft: Id }
impl SealFor {
    /// The request it is for.
    pub fn request(&self) -> Id { self.draft }
}
/// `draft` names the request that `asked` stands in.
pub fn seal_for(floor: &[Runs], asked: &Runs, draft: Id) -> Option<SealFor> {
    if within(floor, asked) { Some(SealFor { draft }) } else { None }
}

fn spares(r: &Runs) -> u32 {
    match r {
        Runs::Drawn { shape: s, .. } => s.d,
        _ => 0,
    }
}
/// Whether a redo, a replacement, a resharing or a child may be done as `to`, where it was asked for as `from`: nobody new can read, and no fewer may be away.
pub fn may_follow(from: &Runs, to: &Runs) -> bool { under(to, from) && spares(from) <= spares(to) }

/// What a domain asks of runs over its rows at least (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.6).
#[derive(Clone, Copy)]
pub struct Minimum {
    pub trusted: bool,
    pub split: bool,
    pub keyed: bool,
    pub strict: bool,
    /// So many have to be withstood, wherever a group can read. It says nothing of `trusted`, which a domain allows or doesn't.
    pub c: u32,
    /// The greatest chance of a drawn group that can read, if 5% are dishonest. In parts of 2^95, as `risk` of the crate `draw` gives it.
    pub risk5: u128,
    /// Whether the three may be named.
    pub named: bool,
    /// So many providers have to be in a split group.
    pub providers: u32,
}
/// What the program works out for a split request: `risk5` of the pool it would be drawn from, and how many providers its group has at least. For a drawn one that
/// is `shape::providers`, for a named one what the three declared.
#[derive(Clone, Copy)]
pub struct Seen { pub risk5: u128, pub providers: u32 }

/// Whether `r` is valid and not below what the domain asks.
pub fn meets(min: &Minimum, r: &Runs, seen: &Seen) -> bool {
    if !valid(r) { return false }
    match r {
        Runs::Trusted { .. } => min.trusted,
        Runs::Named { .. } => min.split && min.named && min.c <= 1 && min.providers <= seen.providers,
        Runs::Drawn { shape: Shape { c, .. }, .. } => min.split && min.c <= *c && seen.risk5 <= min.risk5 && min.providers <= seen.providers,
        Runs::Own => min.keyed,
        Runs::Task { keepers } => min.keyed && min.c <= keepers.f as u32,
        Runs::Strict { keepers } => min.strict && min.c <= keepers.f as u32,
    }
}
