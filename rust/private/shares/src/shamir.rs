//! Shares for up to 31 seats: a seat's share is the value at its point of a polynomial of degree `t`, whose value at 0 is the word.
//!
//! **Dealing, opening and resharing are one thing:** the values of a polynomial at `need = t + 1` seats, each times a number that everybody knows (`weights`), add up to
//! its value at any other seat (`dot`).
//! - *Dealing:* from seats `0, 1 … t`, of which 0 has the word and the others random elements, to each seat above `t`.
//! - *Opening:* from any `t + 1` seats to seat 0. What further seats sent has to be what the first `t + 1` give for them (`opened`).
//! - *Resharing:* each holder deals its own share as if it were the word. A new seat's share is `dot` of the weights of the holders for seat 0 with what it got from
//!   them in the same order.
use crate::ring::{add, inverse, mul, one, point, same, sub, zero, Elem};
use crate::word::Word;
use alloc::vec::Vec;

/// Seat `i` of the list isn't among those before it.
fn fresh(seats: &[u8], i: usize) -> bool {
    let mut j = 0;
    while j < i {
        if seats[j] == seats[i] {
            return false;
        }
        j += 1;
    }
    true
}

/// The first `need` seats are there, have a point each, and are different.
pub fn fit(seats: &[u8], need: usize) -> bool {
    if need > seats.len() {
        return false;
    }
    let mut i = 0;
    while i < need {
        if seats[i] > 31 {
            return false;
        }
        if !fresh(seats, i) {
            return false;
        }
        i += 1;
    }
    true
}

fn ratio<W: Word>(seats: &[u8], i: usize, j: usize, x: u8) -> Elem<W> {
    if i == j {
        return one();
    }
    let other = point(seats[j]);
    mul(&sub(&point(x), &other), &inverse(&sub(&point(seats[i]), &other)))
}

fn weight<W: Word>(seats: &[u8], need: usize, i: usize, x: u8) -> Elem<W> {
    let mut all = one();
    let mut j = 0;
    while j < need {
        all = mul(&all, &ratio(seats, i, j, x));
        j += 1;
    }
    all
}

/// What the values at the first `need` seats have to be multiplied with to give the value at seat `x`. Nothing of it is secret.
pub fn weights<W: Word>(seats: &[u8], need: usize, x: u8) -> Option<Vec<Elem<W>>> {
    if x > 31 || !fit(seats, need) {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < need {
        out.push(weight(seats, need, i, x));
        i += 1;
    }
    Some(out)
}

/// The sum of the products. `values` may be longer, and what is over doesn't count. Refused if it is shorter.
pub fn dot<W: Word>(weights: &[Elem<W>], values: &[Elem<W>]) -> Option<Elem<W>> {
    if weights.len() > values.len() {
        return None;
    }
    let mut sum = zero();
    let mut i = 0;
    while i < weights.len() {
        sum = add(&sum, &mul(&weights[i], &values[i]));
        i += 1;
    }
    Some(sum)
}

/// The word behind opened shares: one of each seat, in the order of the seats for which the weights are. `row` is for seat 0, and `others` for the seats after the
/// first `need`, in their order. Refused unless all shares lie on one polynomial of degree below `need`.
pub fn opened<W: Word>(row: &[Elem<W>], others: &[Vec<Elem<W>>], need: usize, shares: &[Elem<W>]) -> Option<Elem<W>> {
    if shares.len() < need || shares.len() - need != others.len() {
        return None;
    }
    let mut k = 0;
    while k < others.len() {
        match dot(&others[k], shares) {
            None => return None,
            Some(value) => {
                if !same(&value, &shares[need + k]) {
                    return None;
                }
            }
        }
        k += 1;
    }
    dot(row, shares)
}

fn more<W: Word>(on: bool, sum: &Elem<W>, share: &Elem<W>) -> Elem<W> {
    if on {
        add(sum, share)
    } else {
        add(sum, &zero())
    }
}

/// One line of the check of a dealing: a seat's shares of the words that `picks` names, and its share of a random word of the dealer's. The seats open this.
pub fn combined<W: Word>(picks: &[bool], shares: &[Elem<W>], cover: &Elem<W>) -> Option<Elem<W>> {
    if picks.len() != shares.len() {
        return None;
    }
    let mut sum = add(cover, &zero());
    let mut i = 0;
    while i < picks.len() {
        sum = more(picks[i], &sum, &shares[i]);
        i += 1;
    }
    Some(sum)
}

/// For resharing, a new seat's share of 0 if holder `of` dealt its own share, as the first holders' say it has to be. `row` are their weights for that holder.
pub fn excess<W: Word>(row: &[Elem<W>], dealt: &[Elem<W>], of: usize) -> Option<Elem<W>> {
    if of >= dealt.len() {
        return None;
    }
    match dot(row, dealt) {
        None => None,
        Some(value) => Some(sub(&value, &dealt[of])),
    }
}
