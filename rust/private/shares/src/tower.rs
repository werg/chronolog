//! `GR(2^k, 45)`, in which the engine's check of products draws its numbers: `GR(2^k, 5)[Y] / (Y^9 + Y^4 + 1)`. That polynomial is irreducible modulo 2, and stays so
//! over the field of 32 elements because 5 and 9 have no common factor. An element of the small ring is one here whose other eight parts are 0.
use crate::ring::{add, mul as times, one, same, sub, zero, Elem};
use crate::word::Word;

#[derive(Clone, Copy)]
pub struct Big<W> {
    pub parts: [Elem<W>; 9],
}

pub fn embed<W: Word + Copy>(a: &Elem<W>) -> Big<W> {
    let mut parts = [zero(); 9];
    parts[0] = *a;
    Big { parts }
}

pub fn plus<W: Word + Copy>(a: &Big<W>, b: &Big<W>) -> Big<W> {
    Big { parts: core::array::from_fn(|i| add(&a.parts[i], &b.parts[i])) }
}

pub fn minus<W: Word + Copy>(a: &Big<W>, b: &Big<W>) -> Big<W> {
    Big { parts: core::array::from_fn(|i| sub(&a.parts[i], &b.parts[i])) }
}

/// By an element of the small ring.
pub fn scale<W: Word + Copy>(a: &Big<W>, b: &Elem<W>) -> Big<W> {
    Big { parts: core::array::from_fn(|i| times(&a.parts[i], b)) }
}

pub fn mul<W: Word + Copy>(a: &Big<W>, b: &Big<W>) -> Big<W> {
    let mut d = [zero::<W>(); 17];
    for (i, x) in a.parts.iter().enumerate() {
        for (j, y) in b.parts.iter().enumerate() {
            d[i + j] = add(&d[i + j], &times(x, y));
        }
    }
    // Y^k = -Y^(k-5) - Y^(k-9), from the top down
    for k in (9..17).rev() {
        d[k - 5] = sub(&d[k - 5], &d[k]);
        d[k - 9] = sub(&d[k - 9], &d[k]);
    }
    Big { parts: core::array::from_fn(|i| d[i]) }
}

/// So that what is written over `Word` holds for this ring too. In it 2 to the power of 128 is 0, as in `W`.
impl<W: Word + Copy> Word for Big<W> {
    fn zero() -> Big<W> {
        Big { parts: [zero(); 9] }
    }
    fn one() -> Big<W> {
        embed(&one())
    }
    fn plus(&self, other: &Big<W>) -> Big<W> {
        plus(self, other)
    }
    fn minus(&self, other: &Big<W>) -> Big<W> {
        minus(self, other)
    }
    fn times(&self, other: &Big<W>) -> Big<W> {
        mul(self, other)
    }
    fn same(&self, other: &Big<W>) -> bool {
        self.parts.iter().zip(&other.parts).all(|(a, b)| same(a, b))
    }
}
