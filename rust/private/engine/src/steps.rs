//! What a seat does by itself, on shares. `proof/EngineProof.lean` speaks of these functions, made into Lean from this very file. So it has no loops and uses only the
//! rings of `chronolog_shares`.
use crate::rep3::Pair;
use crate::ring::{add, embed, mul, one, same, scale, sub, Elem};
use crate::word::Word;

// ---- Three seats (Araki and others 2016) ----

/// A seat's part of a product. The three seats' add up to it.
pub fn term<W: Word>(x: &Pair<W>, y: &Pair<W>) -> W {
    x.own.times(&y.own.plus(&y.next)).plus(&x.next.times(&y.own))
}

/// The same under a mask: `own` and `next` are random words that the seat has in common with the seat before it, and with the one after it. What a seat sends is this.
pub fn masked<W: Word>(term: &W, own: &W, next: &W) -> W {
    term.plus(own).minus(next)
}

/// Opens to a seat: the two others have told it the part that it lacks. Refused if they say different things, since one of them is honest.
pub fn told<W: Word>(mine: &Pair<W>, from_next: &W, from_before: &W) -> Option<W> {
    if from_next.same(from_before) {
        Some(mine.own.plus(&mine.next).plus(from_next))
    } else {
        None
    }
}

// ---- Drawn seats (Damgård and Nielsen 2007) ----

/// What a seat sends of a sum of products: `product` lies on a polynomial of degree `2t`, `r` on one of degree `t`, and `zero` on one of degree `2t` whose value is 0.
pub fn sent<W: Word>(product: &Elem<W>, r: &Elem<W>, zero: &Elem<W>) -> Elem<W> {
    add(&add(product, r), zero)
}

/// A seat's share of the product, after `product + r` was opened.
pub fn kept<W: Word>(opened: &Elem<W>, r: &Elem<W>) -> Elem<W> {
    sub(opened, r)
}

/// A solution of `v^2 + v = q`, and `w = 1 / (1 + 2v)`.
#[derive(Clone, Copy)]
pub struct Root<W> {
    pub v: Elem<W>,
    pub w: Elem<W>,
}

/// Twice as many of the lower bits of `v` and `w` are right afterwards (Newton).
fn better<W: Word>(q: &Elem<W>, r: &Root<W>) -> Root<W> {
    let over = sub(&add(&mul(&r.v, &r.v), &r.v), q);
    let v = sub(&r.v, &mul(&over, &r.w));
    let slope = add(&one(), &add(&v, &v));
    let w = mul(&r.w, &sub(&add(&one(), &one()), &mul(&slope, &r.w)));
    Root { v, w }
}

/// Modulo 2 a solution is `q + q^4 + q^16`, the half trace of the field of 32 elements, if there is one. Six times twice as many bits are 64.
fn guess<W: Word>(q: &Elem<W>) -> Root<W> {
    let q2 = mul(q, q);
    let q4 = mul(&q2, &q2);
    let q8 = mul(&q4, &q4);
    let q16 = mul(&q8, &q8);
    let r0 = Root { v: add(&add(q, &q4), &q16), w: one() };
    let r1 = better(q, &r0);
    let r2 = better(q, &r1);
    let r3 = better(q, &r2);
    let r4 = better(q, &r3);
    let r5 = better(q, &r4);
    better(q, &r5)
}

fn sure<W: Word>(q: &Elem<W>, r: Root<W>) -> Option<Root<W>> {
    if same(&add(&mul(&r.v, &r.v), &r.v), q) {
        if same(&mul(&r.w, &add(&one(), &add(&r.v, &r.v))), &one()) {
            Some(r)
        } else {
            None
        }
    } else {
        None
    }
}

/// For an opened `q = u^2 + u`: one of its two solutions, `u` or `-1 - u`, the same one for everybody. None if there is none, and then somebody lied.
pub fn root<W: Word>(q: &Elem<W>) -> Option<Root<W>> {
    let r = guess(q);
    sure(q, r)
}

/// A share of a random bit: 1 if the hidden `u` is the solution that was found, 0 if it is the other one.
pub fn random_bit<W: Word>(r: &Root<W>, u: &Elem<W>) -> Elem<W> {
    mul(&add(&add(&one(), &r.v), u), &r.w)
}

/// A share of `c xor b` as a number, for a known bit `c` and a share of the bit `b`.
pub fn blend<W: Word>(c: &W, b: &Elem<W>) -> Elem<W> {
    add(&embed(c.plus(&W::zero())), &scale(b, &W::one().minus(c).minus(c)))
}

// ---- The check ----

/// `a + l b`. The check folds with nothing else: sums `x0 y0 + x1 y1 = z` become one `x y = z'` with `x = near(x0, x1, l)`, `y = near(y1, y0, l)` and
/// `z' = near(x0 y1, near(z, x1 y0, l), l)`.
pub fn near<W: Word>(a: &W, b: &W, l: &W) -> W {
    a.plus(&b.times(l))
}
