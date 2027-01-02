//! Who lied, from numbers that fit together if nobody did. `proof/LifeProof.lean` speaks of these functions, made into Lean from this very file. So its loops are plain, and it
//! uses only the rings and sums of `chronolog_shares`.
use crate::ring::{add, same, zero, Elem};
use crate::shamir::{dot, opened};
use crate::word::Word;
use alloc::vec::Vec;

/// Two seats of which one lied. If they are the same, that one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named {
    pub one: usize,
    pub other: usize,
}

/// What the seats say of one element. The first number is the place of who says it, the second that of the other seat.
pub struct Line<W> {
    /// Random numbers: from the other's dealing to this seat, and from this seat's to the other.
    pub held: Vec<Vec<Elem<W>>>,
    pub gave: Vec<Vec<Elem<W>>>,
    /// Shares of 0, in the same way.
    pub zeros: Vec<Vec<Elem<W>>>,
    pub gave_zeros: Vec<Vec<Elem<W>>>,
    /// To the other, for what it opened, and from the other, for what this seat opened.
    pub sent: Vec<Vec<Elem<W>>>,
    pub got: Vec<Vec<Elem<W>>>,
    /// What everybody heard of each seat (`chronolog_engine::audit::Known`).
    pub total: Vec<Elem<W>>,
    pub due: Vec<Elem<W>>,
    pub said: Vec<Elem<W>>,
}
/// What the seats' points give: from all shares to the value at 0 of a polynomial of degree up to `2t`, and what `shamir::opened` takes for one of degree `need - 1`.
pub struct Rows<W> {
    pub all: Vec<Elem<W>>,
    pub first: Vec<Elem<W>>,
    pub others: Vec<Vec<Elem<W>>>,
    pub need: usize,
}

// ---- Two seats about one thing ----

/// The first place about which row `i` of `a` says something else than that place says about `i`.
fn row_differs<W: Word>(a: &[Vec<Elem<W>>], b: &[Vec<Elem<W>>], i: usize) -> Option<usize> {
    let mut j = 0;
    while j < b.len() {
        let mine: &[Elem<W>] = &a[i];
        let theirs: &[Elem<W>] = &b[j];
        if !same(&mine[j], &theirs[i]) {
            return Some(j);
        }
        j += 1;
    }
    None
}
/// Somebody says something about a message or a dealing, and the other one something else. What a seat says about itself counts too.
pub fn differ<W: Word>(a: &[Vec<Elem<W>>], b: &[Vec<Elem<W>>]) -> Option<Named> {
    let mut i = 0;
    while i < a.len() {
        match row_differs(a, b, i) {
            Some(j) => return Some(Named { one: i, other: j }),
            None => {}
        }
        i += 1;
    }
    None
}

// ---- One seat against what everybody heard ----

pub fn sum<W: Word>(parts: &[Elem<W>]) -> Elem<W> {
    let mut all = zero();
    let mut i = 0;
    while i < parts.len() {
        all = add(&all, &parts[i]);
        i += 1;
    }
    all
}
/// It holds what the dealers say it was dealt. Where the owner's shares are missing in it, `off` looks instead.
fn holds<W: Word>(held: &[Vec<Elem<W>>], total: &[Elem<W>], inputs: bool, i: usize) -> bool {
    if inputs {
        return true;
    }
    let row: &[Elem<W>] = &held[i];
    same(&sum(row), &total[i])
}
/// What it sent is its products, its masks and its shares of 0.
fn sends<W: Word>(sent: &[Vec<Elem<W>>], zeros: &[Vec<Elem<W>>], due: &[Elem<W>], i: usize) -> bool {
    let nothing: &[Elem<W>] = &zeros[i];
    let out: &[Elem<W>] = &sent[i];
    let all = add(&sum(nothing), &due[i]);
    same(&sum(out), &all)
}
/// What it told all is what it got.
fn opens<W: Word>(got: &[Vec<Elem<W>>], said: &[Elem<W>], weights: &[Elem<W>], i: usize) -> bool {
    let row: &[Elem<W>] = &got[i];
    match dot(weights, row) {
        None => false,
        Some(value) => same(&value, &said[i]),
    }
}
/// The random numbers that it dealt lie on one polynomial.
fn deals<W: Word>(gave: &[Vec<Elem<W>>], first: &[Elem<W>], others: &[Vec<Elem<W>>], need: usize, i: usize) -> bool {
    let row: &[Elem<W>] = &gave[i];
    match opened(first, others, need, row) {
        None => false,
        Some(_) => true,
    }
}
/// What it dealt as shares of 0 are some.
fn deals_nothing<W: Word>(gave_zeros: &[Vec<Elem<W>>], weights: &[Elem<W>], i: usize) -> bool {
    let row: &[Elem<W>] = &gave_zeros[i];
    match dot(weights, row) {
        None => false,
        Some(value) => same(&value, &zero()),
    }
}
/// All that an honest seat's words have to be by themselves.
fn fits<W: Word>(l: &Line<W>, rows: &Rows<W>, inputs: bool, i: usize) -> bool {
    if !holds(&l.held, &l.total, inputs, i) {
        return false;
    }
    if !sends(&l.sent, &l.zeros, &l.due, i) {
        return false;
    }
    if !opens(&l.got, &l.said, &rows.all, i) {
        return false;
    }
    if !deals(&l.gave, &rows.first, &rows.others, rows.need, i) {
        return false;
    }
    deals_nothing(&l.gave_zeros, &rows.all, i)
}
fn alone<W: Word>(l: &Line<W>, rows: &Rows<W>, inputs: bool) -> Option<Named> {
    let seats = l.total.len();
    let mut i = 0;
    while i < seats {
        if !fits(l, rows, inputs, i) {
            return Some(Named { one: i, other: i });
        }
        i += 1;
    }
    None
}

/// First whoever contradicts somebody else, then whoever contradicts what everybody heard. Each list has one row for each seat, as long as there are seats. None if all fits.
pub fn judge<W: Word>(l: &Line<W>, rows: &Rows<W>, inputs: bool) -> Option<Named> {
    match differ(&l.sent, &l.got) {
        Some(named) => return Some(named),
        None => {}
    }
    match differ(&l.held, &l.gave) {
        Some(named) => return Some(named),
        None => {}
    }
    match differ(&l.zeros, &l.gave_zeros) {
        Some(named) => return Some(named),
        None => {}
    }
    alone(l, rows, inputs)
}

// ---- Shares that the owner dealt ----

/// Whether seat `i` lies on the polynomial that the values at `base` give, where `rows[i]` are the weights from there to seat `i`.
fn on<W: Word>(rows: &[Vec<Elem<W>>], base: &[Elem<W>], said: &[Elem<W>], i: usize) -> bool {
    let row: &[Elem<W>] = &rows[i];
    match dot(row, base) {
        None => false,
        Some(value) => same(&value, &said[i]),
    }
}
/// The first who is off a polynomial on which at least `enough` are. With `2t + 1` of them, `t + 1` are honest. So it is the one on which all honest ones are.
pub fn off<W: Word>(rows: &[Vec<Elem<W>>], base: &[Elem<W>], said: &[Elem<W>], enough: usize) -> Option<usize> {
    let mut count = 0;
    let mut first = None;
    let mut i = 0;
    while i < said.len() {
        if on(rows, base, said, i) {
            count += 1;
        } else if first.is_none() {
            first = Some(i);
        }
        i += 1;
    }
    if count >= enough {
        first
    } else {
        None
    }
}

// ---- What the group says ----

fn says(verdict: &Option<Named>, named: &Named) -> bool {
    match verdict {
        None => false,
        Some(v) => {
            if v.one == named.one {
                v.other == named.other
            } else {
                false
            }
        }
    }
}
fn votes(verdicts: &[Option<Named>], named: &Named) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < verdicts.len() {
        if says(&verdicts[i], named) {
            count += 1;
        }
        i += 1;
    }
    count
}
/// What at least `k` seats say, one verdict of each. With fewer than `k` liars an honest one is among them.
pub fn agreed(verdicts: &[Option<Named>], k: usize) -> Option<Named> {
    let mut i = 0;
    while i < verdicts.len() {
        let verdict = verdicts[i];
        match verdict {
            None => {}
            Some(named) => {
                if votes(verdicts, &named) >= k {
                    return Some(named);
                }
            }
        }
        i += 1;
    }
    None
}
