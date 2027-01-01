//! Shares for three seats: a word is the sum of three parts, and seat `i` has parts `i` and `i + 1`, seat 3 parts 3 and 1.
use crate::word::Word;

/// The third part. The first two are random.
pub fn last<W: Word>(hidden: &W, first: &W, second: &W) -> W {
    hidden.minus(first).minus(second)
}

/// What seat `i` has of a word.
#[derive(Clone, Copy)]
pub struct Pair<P> {
    pub own: P,
    pub next: P,
}

/// The word behind what the three seats sent, in their order. Refused unless each part came twice and alike.
pub fn opened<W: Word>(one: &Pair<W>, two: &Pair<W>, three: &Pair<W>) -> Option<W> {
    if one.next.same(&two.own) && two.next.same(&three.own) && three.next.same(&one.own) {
        Some(one.own.plus(&two.own).plus(&three.own))
    } else {
        None
    }
}

/// How a seat gets from a key to a part: whether a key is the one that the dealing names for a part, and what part it gives.
pub trait Ways<K, P> {
    fn fits(&self, part: u8, key: &K) -> bool;
    fn part(&self, part: u8, key: &K) -> Option<P>;
}

pub fn after(seat: u8) -> u8 {
    if seat == 3 {
        1
    } else {
        seat + 1
    }
}

/// What a seat takes from a dealing with the two keys of its box. Refused if one isn't the key that the dealing names.
pub fn held<K, P, T: Ways<K, P>>(ways: &T, seat: u8, own: &K, next: &K) -> Option<Pair<P>> {
    if seat == 0 || seat > 3 {
        return None;
    }
    let second = after(seat);
    if !ways.fits(seat, own) {
        return None;
    }
    if !ways.fits(second, next) {
        return None;
    }
    match ways.part(seat, own) {
        None => None,
        Some(a) => match ways.part(second, next) {
            None => None,
            Some(b) => Some(Pair { own: a, next: b }),
        },
    }
}
