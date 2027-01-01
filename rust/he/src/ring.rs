//! Arithmetic in `Z_q[X]/(X^N + 1)` for the primes of §4.5, and the packing of §4.4 (docs/HOMOMORPHIC.md).
//!
//! Every prime is below 2^31, so a product of two residues fits in 64 bits. Nothing here branches on a residue or uses one as an index,
//! but for `unpack`, which reads what is public. Residues of a `Poly` always lie in [0, q).
//!
//! **Levels.** A `Poly` of level `ℓ` has residues for the first `ℓ` primes of `modulus(set, ·)`. Those are the primes of `Q` and, for B13 alone,
//! the special prime `P` after them: level 5 is `Q`, and level 6 is `QP`. So whoever reads a ciphertext must refuse a level above
//! `params(set).q.len()`; `unpack` takes up to `primes(set)`.
//!
//! What gives no `Result` panics when two operands differ in set, level or domain: callers check what comes from outside before.

use crate::params::{params, Set};
use crate::HeError;
use alloc::vec::Vec;

/// A factor and ⌊factor·2^32/q⌋, which makes products with it cheap (Shoup).
type Shoup = [u32; 2];

const fn shoup(w: u32, q: u32) -> Shoup {
    [w, (((w as u64) << 32) / q as u64) as u32]
}

/// `x·w mod q` in [0, 2q), for any `x` below 2^32 and `w < q`.
///
/// With w' = ⌊w·2^32/q⌋, x·w/q − x·w'/2^32 lies in [0, x/2^32), so below 1, and rounding down takes less than 1 more: what is left is below 2q.
/// 2q < 2^32, so computing modulo 2^32 is exact.
#[inline(always)]
fn mul_shoup(x: u32, [w, w1]: Shoup, q: u32) -> u32 {
    let quotient = ((x as u64 * w1 as u64) >> 32) as u32;
    x.wrapping_mul(w).wrapping_sub(quotient.wrapping_mul(q))
}

/// `x − m` if `x ≥ m`, else `x`, for x < 2m or any x that may stay where it is: a smaller x wraps around to something larger than it was.
#[inline(always)]
fn csub(x: u32, m: u32) -> u32 {
    x.min(x.wrapping_sub(m))
}

/// A prime and what is worked out from it once.
pub struct Modulus {
    pub q: u32,
    /// `k`, with 2^(k−1) < q < 2^k: 26, 30 or 31.
    pub bits: u32,
    /// ⌊2^(2k)/q⌋, below 2^(k+1).
    mu: u64,
    /// 2^128 mod q.
    wrap: u32,
    /// 1/N.
    n_inv: Shoup,
    /// At `i`, ψ^brv(i).
    powers: &'static [Shoup],
}

impl Modulus {
    const fn new(q: u32, powers: &'static [Shoup]) -> Self {
        let bits = 32 - q.leading_zeros();
        let (mut wrap, mut i) = (1u64, 0);
        while i < 128 {
            wrap = wrap * 2 % q as u64;
            i += 1;
        }
        // N·(q − (q−1)/N) = −(q − 1) = 1 modulo q
        let n_inv = shoup(q - (q - 1) / powers.len() as u32, q);
        Modulus { q, bits, mu: (1u64 << (2 * bits)) / q as u64, wrap: wrap as u32, n_inv, powers }
    }

    /// `x mod q` for x < 2^(2k), which every product of two residues is (Barrett).
    ///
    /// The quotient taken is at most ⌊x/q⌋. It is short by less than 2^(k−1)/q from cutting x, x/2^(2k) from cutting 2^(2k)/q, and 1 from
    /// the last cut: less than 3 in all, so less than 3q is left and two subtractions do. That may be more than 2^32, hence 64 bits.
    /// The product inside is below 2^(k+1)·2^(k+1) ≤ 2^64.
    #[inline(always)]
    pub fn reduce(&self, x: u64) -> u32 {
        debug_assert!(x >> (2 * self.bits) == 0);
        let q = self.q as u64;
        let quotient = (x >> (self.bits - 1)).wrapping_mul(self.mu) >> (self.bits + 1);
        let r = x.wrapping_sub(quotient.wrapping_mul(q));
        let r = r.min(r.wrapping_sub(q));
        r.min(r.wrapping_sub(q)) as u32
    }
    /// `x mod q` for |x| ≤ 2^(2k−2): that is 2^50 in L10 and B12, 2^58 in B13. With q·2^(k−1) added, which is at least 2^(2k−2) and below
    /// 2^(2k−1), it is not negative and below 2^(2k).
    #[inline(always)]
    pub fn reduce_i64(&self, x: i64) -> u32 {
        debug_assert!(x.unsigned_abs() <= 1 << (2 * self.bits - 2));
        self.reduce((x as u64).wrapping_add((self.q as u64) << (self.bits - 1)))
    }
    /// `x mod q` for any x. Digits of 24 bits, the highest first: a residue and a digit are below 2^(k+24) ≤ 2^(2k).
    pub fn reduce_u128(&self, x: u128) -> u32 {
        (0..6).rev().fold(0u32, |r, i| self.reduce((r as u64) << 24 | ((x >> (24 * i)) as u64 & 0xff_ffff)))
    }
    /// `x mod q` for any x. Read as unsigned, a negative one is 2^128 too much.
    pub fn reduce_i128(&self, x: i128) -> u32 {
        let negative = (x >> 127) as u32;
        self.sub(self.reduce_u128(x as u128), self.wrap & negative)
    }

    // Of residues
    #[inline(always)]
    pub fn add(&self, a: u32, b: u32) -> u32 {
        csub(a.wrapping_add(b), self.q)
    }
    #[inline(always)]
    pub fn sub(&self, a: u32, b: u32) -> u32 {
        csub(a.wrapping_add(self.q).wrapping_sub(b), self.q)
    }
    #[inline(always)]
    pub fn neg(&self, a: u32) -> u32 {
        self.sub(0, a)
    }
    #[inline(always)]
    pub fn mul(&self, a: u32, b: u32) -> u32 {
        self.reduce(a as u64 * b as u64)
    }
    /// The representative in [−(q−1)/2, (q−1)/2], without a branch.
    #[inline(always)]
    pub fn center(&self, a: u32) -> i32 {
        // All ones if a > (q−1)/2. Both sides are below 2^31
        let high = ((self.q / 2) as i32 - a as i32) >> 31;
        (a as i32).wrapping_sub(self.q as i32 & high)
    }
    /// 1/a. Only for public `a`: how long it takes depends on nothing but q, yet nobody checked that for every machine.
    pub fn inv(&self, a: u32) -> u32 {
        let (mut r, mut base, mut e) = (1, a, self.q - 2);
        while e > 0 {
            if e & 1 == 1 {
                r = self.mul(r, base);
            }
            base = self.mul(base, base);
            e >>= 1;
        }
        r
    }

    /// The NTT of §4.4 of one residue polynomial, in place; `inverse` undoes it.
    pub fn forward(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.powers.len());
        if self.bits <= 30 { self.forward_as::<true>(a) } else { self.forward_as::<false>(a) }
    }
    pub fn inverse(&self, a: &mut [u32]) {
        assert_eq!(a.len(), self.powers.len());
        if self.bits <= 30 { self.inverse_as::<true>(a) } else { self.inverse_as::<false>(a) }
    }

    /// Cooley-Tukey. At block `i` of `m`, X^(2h) − ζ² splits by ζ = ψ^brv(m+i) into X^h − ζ and X^h + ζ, which gives the order of §4.4.
    ///
    /// With `LAZY` (4q < 2^32) values stay below 4q between the layers (Harvey): x is brought below 2q and the product is below 2q, so both
    /// x + t and x − t + 2q are below 4q. Without, all stay below q, and no sum reaches 2q < 2^32.
    #[inline(always)]
    fn forward_as<const LAZY: bool>(&self, a: &mut [u32]) {
        let q = self.q;
        let bound = if LAZY { 2 * q } else { q };
        let (mut blocks, mut half) = (1, a.len() / 2);
        while half > 0 {
            for (block, w) in a.chunks_exact_mut(2 * half).zip(&self.powers[blocks..2 * blocks]) {
                let (lo, hi) = block.split_at_mut(half);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = mul_shoup(*y, *w, q);
                    if LAZY {
                        let u = csub(*x, bound);
                        *x = u.wrapping_add(t);
                        *y = u.wrapping_add(bound).wrapping_sub(t);
                    } else {
                        let (u, t) = (*x, csub(t, q));
                        *x = csub(u.wrapping_add(t), q);
                        *y = csub(u.wrapping_add(q).wrapping_sub(t), q);
                    }
                }
            }
            blocks *= 2;
            half /= 2;
        }
        if LAZY {
            a.iter_mut().for_each(|x| *x = csub(csub(*x, bound), q));
        }
    }

    /// Gentleman-Sande, the layers in the other order. 1/ψ^brv(m+i) is −ψ^brv(2m−1−i): the exponents add up to N, and ψ^N = −1. So the table
    /// of the forward transform is read backwards and y − x taken in place of x − y.
    ///
    /// With `LAZY` values stay below 2q: x + y and y − x + 2q are below 4q, and the product of anything is below 2q. Without, all stay below q.
    #[inline(always)]
    fn inverse_as<const LAZY: bool>(&self, a: &mut [u32]) {
        let q = self.q;
        let bound = if LAZY { 2 * q } else { q };
        let (mut blocks, mut half) = (a.len() / 2, 1);
        while blocks > 0 {
            for (block, w) in a.chunks_exact_mut(2 * half).zip(self.powers[blocks..2 * blocks].iter().rev()) {
                let (lo, hi) = block.split_at_mut(half);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let (u, v) = (*x, *y);
                    *x = csub(u.wrapping_add(v), bound);
                    let t = mul_shoup(v.wrapping_add(bound).wrapping_sub(u), *w, q);
                    *y = if LAZY { t } else { csub(t, q) };
                }
            }
            blocks /= 2;
            half *= 2;
        }
        a.iter_mut().for_each(|x| *x = csub(mul_shoup(*x, self.n_inv, q), q));
    }
}

/// The table of `Modulus::powers`, worked out by the compiler.
const fn powers<const N: usize>(q: u32, psi: u32) -> [Shoup; N] {
    let mut out = [[0; 2]; N];
    let shift = usize::BITS - N.trailing_zeros();
    let (mut i, mut power) = (0usize, 1u64);
    while i < N {
        out[i.reverse_bits() >> shift] = shoup(power as u32, q);
        power = power * psi as u64 % q as u64;
        i += 1;
    }
    out
}

/// One `Modulus` for each prime, with its table in a static of its own.
macro_rules! moduli {
    ($name:ident, $n:literal: $($table:ident = $q:literal, $psi:literal;)*) => {
        $(static $table: [Shoup; $n] = powers::<$n>($q, $psi);)*
        static $name: &[Modulus] = &[$(Modulus::new($q, &$table)),*];
    };
}
moduli!(L10, 1024: L10_0 = 67104769, 195478;);
moduli!(B12, 4096:
    B12_0 = 67043329, 21389;
    B12_1 = 65929217, 17863;
    B12_2 = 65077249, 29916;
    B12_3 = 64946177, 33917;
);
moduli!(B13, 8192:
    B13_0 = 1073479681, 32138;
    B13_1 = 1072496641, 25310;
    B13_2 = 1071513601, 107122;
    B13_3 = 1070727169, 111642;
    B13_4 = 1069219841, 392486;
    B13_P = 2147352577, 44302;
);

/// The primes of the set: those of `Q`, then `P` if there is one.
pub fn moduli(set: Set) -> &'static [Modulus] {
    match set {
        Set::L10 => L10,
        Set::B12 => B12,
        Set::B13 => B13,
    }
}
pub fn modulus(set: Set, prime: usize) -> &'static Modulus {
    &moduli(set)[prime]
}
/// The highest level of a `Poly`: 1, 4, and 6 for `QP` of B13.
pub fn primes(set: Set) -> u8 {
    moduli(set).len() as u8
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poly {
    pub set: Set,
    pub level: u8,
    /// Whether the values are those of the NTT domain.
    pub ntt: bool,
    /// Prime-major residues, `level · N` of them.
    pub r: Vec<u32>,
}

impl Poly {
    pub fn zero(set: Set, level: u8, ntt: bool) -> Self {
        assert!((1..=primes(set)).contains(&level), "no such level");
        Poly { set, level, ntt, r: alloc::vec![0; level as usize * params(set).n] }
    }
    /// The uniform polynomial whose residues for prime `i` are read from `stream(i)`, in the NTT domain.
    pub fn uniform(set: Set, level: u8, mut stream: impl FnMut(u8) -> crate::hash::Xof) -> Self {
        assert!((1..=primes(set)).contains(&level), "no such level");
        let r = (0..level).flat_map(|i| crate::sample::uniform_ntt(set, i as usize, &mut stream(i))).collect();
        Poly { set, level, ntt: true, r }
    }
    /// Lifts coefficients, each within the bounds of `Modulus::reduce_i64`. Coefficients that are not given are zero.
    pub fn lift<T: Copy + Into<i64>>(set: Set, level: u8, coeffs: &[T]) -> Self {
        let mut p = Poly::zero(set, level, false);
        assert!(coeffs.len() <= params(set).n, "more coefficients than there are");
        for (m, r) in p.parts_mut() {
            r.iter_mut().zip(coeffs).for_each(|(r, c)| *r = m.reduce_i64((*c).into()));
        }
        p
    }
    /// The residues for prime `i`.
    pub fn part(&self, i: usize) -> &[u32] {
        let n = params(self.set).n;
        &self.r[i * n..(i + 1) * n]
    }
    pub fn parts(&self) -> impl Iterator<Item = (&'static Modulus, &[u32])> {
        moduli(self.set).iter().zip(self.r.chunks_exact(params(self.set).n))
    }
    pub fn parts_mut(&mut self) -> impl Iterator<Item = (&'static Modulus, &mut [u32])> {
        moduli(self.set).iter().zip(self.r.chunks_exact_mut(params(self.set).n))
    }
    /// The same modulo the first `level` primes.
    pub fn truncated(&self, level: u8) -> Self {
        assert!((1..=self.level).contains(&level), "no such level");
        Poly { set: self.set, level, ntt: self.ntt, r: self.r[..level as usize * params(self.set).n].to_vec() }
    }
    fn same(&self, b: &Poly) {
        assert!((self.set, self.level, self.ntt, self.r.len()) == (b.set, b.level, b.ntt, b.r.len()), "polynomials of different rings");
    }
    fn zip_with(&mut self, b: &Poly, f: impl Fn(&Modulus, u32, u32) -> u32) {
        self.same(b);
        for ((m, x), (_, y)) in self.parts_mut().zip(b.parts()) {
            x.iter_mut().zip(y).for_each(|(x, y)| *x = f(m, *x, *y));
        }
    }
    pub fn add_assign(&mut self, b: &Poly) {
        self.zip_with(b, |m, x, y| m.add(x, y));
    }
    pub fn sub_assign(&mut self, b: &Poly) {
        self.zip_with(b, |m, x, y| m.sub(x, y));
    }
    /// Adds `a ⊙ b`, all in the NTT domain.
    pub fn add_product(&mut self, a: &Poly, b: &Poly) {
        assert!(self.ntt, "products are pointwise in the NTT domain alone");
        self.same(a);
        self.same(b);
        for (((m, z), (_, x)), (_, y)) in self.parts_mut().zip(a.parts()).zip(b.parts()) {
            z.iter_mut().zip(x.iter().zip(y)).for_each(|(z, (x, y))| *z = m.add(*z, m.mul(*x, *y)));
        }
    }
    /// Times a public whole number within the bounds of `Modulus::reduce_i64`, such as `t`.
    pub fn scale(&mut self, k: i64) {
        for (m, x) in self.parts_mut() {
            let k = shoup(m.reduce_i64(k), m.q);
            x.iter_mut().for_each(|x| *x = csub(mul_shoup(*x, k, m.q), m.q));
        }
    }
    pub fn negate(&mut self) {
        for (m, x) in self.parts_mut() {
            x.iter_mut().for_each(|x| *x = m.neg(*x));
        }
    }
}

/// Into the NTT domain.
pub fn ntt(p: &mut Poly) {
    assert!(!p.ntt, "already in the NTT domain");
    p.parts_mut().for_each(|(m, a)| m.forward(a));
    p.ntt = true;
}
/// Out of it.
pub fn intt(p: &mut Poly) {
    assert!(p.ntt, "not in the NTT domain");
    p.parts_mut().for_each(|(m, a)| m.inverse(a));
    p.ntt = false;
}
pub fn add(a: &Poly, b: &Poly) -> Poly {
    let mut r = a.clone();
    r.add_assign(b);
    r
}
pub fn sub(a: &Poly, b: &Poly) -> Poly {
    let mut r = a.clone();
    r.sub_assign(b);
    r
}
pub fn pointwise(a: &Poly, b: &Poly) -> Poly {
    assert!(a.ntt, "products are pointwise in the NTT domain alone");
    let mut r = a.clone();
    r.zip_with(b, |m, x, y| m.mul(x, y));
    r
}

fn bit_length(q: u32) -> u32 {
    32 - q.leading_zeros()
}

/// `pack_w` for residues of `q`, `w` its length in bits.
pub fn pack_words(q: u32, v: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity((v.len() * bit_length(q) as usize).div_ceil(8));
    pack_into(q, v, &mut out);
    out
}
fn pack_into(q: u32, v: &[u32], out: &mut Vec<u8>) {
    let w = bit_length(q);
    // Fewer than 32 bits wait at the start of each step, and at most 31 come: 64 hold them
    let (mut acc, mut bits) = (0u64, 0);
    for x in v {
        acc |= (*x as u64) << bits;
        bits += w;
        if bits >= 32 {
            out.extend_from_slice(&(acc as u32).to_le_bytes());
            acc >>= 32;
            bits -= 32;
        }
    }
    out.extend_from_slice(&acc.to_le_bytes()[..bits.div_ceil(8) as usize]);
}
/// `count` residues of `q`. Refuses another length, a value of `q` or more, and bits that are set after the last value.
pub fn unpack_words(q: u32, count: usize, b: &[u8]) -> Result<Vec<u32>, HeError> {
    let w = bit_length(q);
    if b.len() != (count * w as usize).div_ceil(8) {
        return Err(HeError::NotCanonical);
    }
    let mut out = Vec::with_capacity(count);
    let (mut acc, mut bits) = (0u64, 0);
    for byte in b {
        acc |= (*byte as u64) << bits;
        bits += 8;
        if bits >= w && out.len() < count {
            let x = (acc & ((1 << w) - 1)) as u32;
            if x >= q {
                return Err(HeError::NotCanonical);
            }
            out.push(x);
            acc >>= w;
            bits -= w;
        }
    }
    if acc == 0 { Ok(out) } else { Err(HeError::NotCanonical) }
}

/// How many bytes `pack` gives: 3,328 for L10; 13,312 per prime for B12; 30,720 per prime of `Q` and 31,744 for `P` in B13.
pub fn packed_len(set: Set, level: u8) -> usize {
    moduli(set)[..level as usize].iter().map(|m| params(set).n * m.bits as usize / 8).sum()
}
/// The residues, prime-major, each prime's in its own width.
pub fn pack(p: &Poly) -> Vec<u8> {
    let mut out = Vec::with_capacity(packed_len(p.set, p.level));
    p.parts().for_each(|(m, a)| pack_into(m.q, a, &mut out));
    out
}
pub fn unpack(set: Set, level: u8, ntt: bool, b: &[u8]) -> Result<Poly, HeError> {
    if !(1..=primes(set)).contains(&level) {
        return Err(HeError::Level);
    }
    if b.len() != packed_len(set, level) {
        return Err(HeError::NotCanonical);
    }
    let (n, mut r, mut rest) = (params(set).n, Vec::with_capacity(level as usize * params(set).n), b);
    for m in &moduli(set)[..level as usize] {
        let (part, after) = rest.split_at(n * m.bits as usize / 8);
        r.extend(unpack_words(m.q, n, part)?);
        rest = after;
    }
    Ok(Poly { set, level, ntt, r })
}
