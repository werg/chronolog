//! Each rule by itself, on words that are all right but for one. What comes out is exact, so that a test sees if another rule took its place.
mod common;
use chronolog_engine_life::judge::{agreed, judge, off, Line, Named, Rows};
use chronolog_shares::ring::{add, mul, one, point, sub, zero, Elem};
use chronolog_shares::shamir::{dot, weights};
use common::Made;

const SEATS: [u8; 3] = [1, 2, 3];
type Table = Vec<Vec<Elem<u64>>>;

fn rows() -> Rows<u64> {
    Rows { all: weights(&SEATS, 3, 0).unwrap(), first: weights(&SEATS, 2, 0).unwrap(), others: vec![weights(&SEATS, 2, 3).unwrap()], need: 2 }
}
fn turned(t: &Table) -> Table {
    (0..3).map(|i| (0..3).map(|j| t[j][i]).collect()).collect()
}
fn sum(all: &[Elem<u64>]) -> Elem<u64> {
    all.iter().fold(zero(), |s, e| add(&s, e))
}
/// What three honest seats say.
fn right(m: &mut Made) -> Line<u64> {
    let all = rows().all;
    let gave: Table = (0..3).map(|_| (m.elem(), m.elem())).map(|(a, b)| SEATS.iter().map(|s| add(&a, &mul(&b, &point(*s)))).collect()).collect();
    let gave_zeros: Table = (0..3)
        .map(|_| {
            let (a, b) = (m.elem(), m.elem());
            // The last one makes the sum 0: its weight is a unit
            let so_far = add(&mul(&all[0], &a), &mul(&all[1], &b));
            vec![a, b, sub(&zero(), &mul(&so_far, &chronolog_shares::ring::inverse(&all[2])))]
        })
        .collect();
    let sent: Table = (0..3).map(|_| (0..3).map(|_| m.elem()).collect()).collect();
    let (held, zeros, got) = (turned(&gave), turned(&gave_zeros), turned(&sent));
    Line {
        total: held.iter().map(|r| sum(r)).collect(),
        due: sent.iter().zip(&zeros).map(|(s, z)| sub(&sum(s), &sum(z))).collect(),
        said: got.iter().map(|r| dot(&all, r).unwrap()).collect(),
        held,
        gave,
        zeros,
        gave_zeros,
        sent,
        got,
    }
}
fn more(e: &mut Elem<u64>) {
    *e = add(e, &one());
}
fn with(change: impl Fn(&mut Line<u64>), inputs: bool) -> Option<Named> {
    let mut line = right(&mut Made(50));
    assert_eq!(judge(&line, &rows(), inputs), None);
    change(&mut line);
    judge(&line, &rows(), inputs)
}
fn pair(one: usize, other: usize) -> Option<Named> {
    Some(Named { one, other })
}

#[test]
fn what_was_sent_is_compared() {
    assert_eq!(with(|l| more(&mut l.got[1][0]), false), pair(0, 1));
}
#[test]
fn what_was_dealt_is_compared() {
    assert_eq!(with(|l| more(&mut l.held[1][0]), false), pair(1, 0));
}
#[test]
fn shares_of_nothing_are_compared() {
    assert_eq!(with(|l| more(&mut l.zeros[1][0]), false), pair(1, 0));
}
#[test]
fn a_seat_holds_what_it_was_dealt() {
    assert_eq!(with(|l| more(&mut l.total[1]), false), pair(1, 1));
}
#[test]
fn the_owners_shares_are_looked_at_apart() {
    assert_eq!(with(|l| more(&mut l.total[1]), true), None);
}
#[test]
fn a_seat_sends_what_it_has_to() {
    assert_eq!(with(|l| more(&mut l.due[2]), false), pair(2, 2));
}
#[test]
fn a_seat_says_what_it_got() {
    assert_eq!(with(|l| more(&mut l.said[1]), false), pair(1, 1));
}
#[test]
fn what_is_dealt_lies_on_one_polynomial() {
    let change = |l: &mut Line<u64>| {
        more(&mut l.gave[1][2]);
        more(&mut l.held[2][1]);
        more(&mut l.total[2]);
    };
    assert_eq!(with(change, false), pair(1, 1));
}
#[test]
fn shares_of_nothing_are_some() {
    let change = |l: &mut Line<u64>| {
        more(&mut l.gave_zeros[1][2]);
        more(&mut l.zeros[2][1]);
        l.due[2] = sub(&l.due[2], &one());
    };
    assert_eq!(with(change, false), pair(1, 1));
}

/// Five shares on a line, and the weights of two of them for each.
fn owners(m: &mut Made, base: [u8; 2]) -> (Table, Vec<Elem<u64>>, Vec<Elem<u64>>) {
    let (a, b) = (m.elem(), m.elem());
    let said: Vec<_> = (1..=5).map(|s| add(&a, &mul(&b, &point(s)))).collect();
    let rows = (1..=5).map(|s| weights(&base, 2, s).unwrap()).collect();
    (rows, base.iter().map(|s| said[*s as usize - 1]).collect(), said)
}
#[test]
fn who_is_off_the_owners_polynomial() {
    let (rows, base, mut said) = owners(&mut Made(51), [1, 4]);
    assert_eq!(off(&rows, &base, &said, 3), None);
    more(&mut said[2]);
    assert_eq!(off(&rows, &base, &said, 3), Some(2));
}
/// From a wrong share in the base comes another polynomial, and only those two are on it.
#[test]
fn a_few_say_nothing_about_the_others() {
    let (rows, mut base, mut said) = owners(&mut Made(52), [1, 4]);
    more(&mut said[0]);
    base[0] = said[0];
    assert_eq!(off(&rows, &base, &said, 3), None);
}

#[test]
fn as_many_as_it_needs_say_the_same() {
    let (a, b) = (Named { one: 1, other: 2 }, Named { one: 2, other: 1 });
    assert_eq!(agreed(&[Some(b), Some(a), None, Some(a)], 2), Some(a));
    assert_eq!(agreed(&[Some(a), None, Some(b), None], 2), None);
    assert_eq!(agreed(&[Some(a), Some(Named { one: 1, other: 3 })], 2), None);
    assert_eq!(agreed(&[], 1), None);
}
