//! The Galois ring `GR(2^k, 5) = Z_2^k[X] / (X^5 + X^2 + 1)`. Modulo 2 it is the field of 32 elements.
use crate::word::Word;

/// `c0 + c1 X + c2 X^2 + c3 X^3 + c4 X^4`
#[derive(Clone, Copy)]
pub struct Elem<W> {
    pub c0: W,
    pub c1: W,
    pub c2: W,
    pub c3: W,
    pub c4: W,
}

pub fn zero<W: Word>() -> Elem<W> {
    Elem { c0: W::zero(), c1: W::zero(), c2: W::zero(), c3: W::zero(), c4: W::zero() }
}

pub fn one<W: Word>() -> Elem<W> {
    Elem { c0: W::one(), c1: W::zero(), c2: W::zero(), c3: W::zero(), c4: W::zero() }
}

/// A word as an element.
pub fn embed<W: Word>(w: W) -> Elem<W> {
    Elem { c0: w, c1: W::zero(), c2: W::zero(), c3: W::zero(), c4: W::zero() }
}

pub fn add<W: Word>(a: &Elem<W>, b: &Elem<W>) -> Elem<W> {
    Elem { c0: a.c0.plus(&b.c0), c1: a.c1.plus(&b.c1), c2: a.c2.plus(&b.c2), c3: a.c3.plus(&b.c3), c4: a.c4.plus(&b.c4) }
}

pub fn sub<W: Word>(a: &Elem<W>, b: &Elem<W>) -> Elem<W> {
    Elem { c0: a.c0.minus(&b.c0), c1: a.c1.minus(&b.c1), c2: a.c2.minus(&b.c2), c3: a.c3.minus(&b.c3), c4: a.c4.minus(&b.c4) }
}

/// An element times a word.
pub fn scale<W: Word>(a: &Elem<W>, w: &W) -> Elem<W> {
    Elem { c0: a.c0.times(w), c1: a.c1.times(w), c2: a.c2.times(w), c3: a.c3.times(w), c4: a.c4.times(w) }
}

pub fn mul<W: Word>(a: &Elem<W>, b: &Elem<W>) -> Elem<W> {
    let d0 = a.c0.times(&b.c0);
    let d1 = a.c0.times(&b.c1).plus(&a.c1.times(&b.c0));
    let d2 = a.c0.times(&b.c2).plus(&a.c1.times(&b.c1)).plus(&a.c2.times(&b.c0));
    let d3 = a.c0.times(&b.c3).plus(&a.c1.times(&b.c2)).plus(&a.c2.times(&b.c1)).plus(&a.c3.times(&b.c0));
    let d4 = a.c0.times(&b.c4).plus(&a.c1.times(&b.c3)).plus(&a.c2.times(&b.c2)).plus(&a.c3.times(&b.c1)).plus(&a.c4.times(&b.c0));
    let d5 = a.c1.times(&b.c4).plus(&a.c2.times(&b.c3)).plus(&a.c3.times(&b.c2)).plus(&a.c4.times(&b.c1));
    let d6 = a.c2.times(&b.c4).plus(&a.c3.times(&b.c3)).plus(&a.c4.times(&b.c2));
    let d7 = a.c3.times(&b.c4).plus(&a.c4.times(&b.c3));
    let d8 = a.c4.times(&b.c4);
    // X^5 = -X^2 - 1, so X^6 = -X^3 - X, X^7 = -X^4 - X^2 and X^8 = -X^3 + X^2 + 1
    Elem {
        c0: d0.minus(&d5).plus(&d8),
        c1: d1.minus(&d6),
        c2: d2.minus(&d5).minus(&d7).plus(&d8),
        c3: d3.minus(&d6).minus(&d8),
        c4: d4.minus(&d7),
    }
}

/// If `a y = 1 + e`, then `a` times this is `1 - e^2`.
fn closer<W: Word>(a: &Elem<W>, y: &Elem<W>) -> Elem<W> {
    mul(y, &sub(&add(&one(), &one()), &mul(a, y)))
}

/// What `a` has to be multiplied with to give 1, for every `a` that isn't 0 modulo 2. For others the result means nothing.
/// `a^30` is right modulo 2, and each step doubles how many bits are.
pub fn inverse<W: Word>(a: &Elem<W>) -> Elem<W> {
    let a2 = mul(a, a);
    let a4 = mul(&a2, &a2);
    let a8 = mul(&a4, &a4);
    let a16 = mul(&a8, &a8);
    let y1 = mul(&mul(&a16, &a8), &mul(&a4, &a2));
    let y2 = closer(a, &y1);
    let y4 = closer(a, &y2);
    let y8 = closer(a, &y4);
    let y16 = closer(a, &y8);
    let y32 = closer(a, &y16);
    let y64 = closer(a, &y32);
    closer(a, &y64)
}

fn bit<W: Word>(on: bool) -> W {
    if on {
        W::one()
    } else {
        W::zero()
    }
}

/// The point of a seat, from 1 to 31: its number's five bits are the coefficients. Seat 0 is nobody's. Its point is 0, where the hidden word lies.
pub fn point<W: Word>(seat: u8) -> Elem<W> {
    Elem {
        c0: bit(seat % 2 == 1),
        c1: bit(seat / 2 % 2 == 1),
        c2: bit(seat / 4 % 2 == 1),
        c3: bit(seat / 8 % 2 == 1),
        c4: bit(seat / 16 % 2 == 1),
    }
}

/// For opened values.
pub fn same<W: Word>(a: &Elem<W>, b: &Elem<W>) -> bool {
    a.c0.same(&b.c0) && a.c1.same(&b.c1) && a.c2.same(&b.c2) && a.c3.same(&b.c3) && a.c4.same(&b.c4)
}

/// For opened values: whether it is a word and nothing else.
pub fn is_word<W: Word>(a: &Elem<W>) -> bool {
    let none = W::zero();
    a.c1.same(&none) && a.c2.same(&none) && a.c3.same(&none) && a.c4.same(&none)
}
