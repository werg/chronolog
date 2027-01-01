//! What a contributor's plaintext must satisfy (docs/HOMOMORPHIC.md §9.3). Coefficients that a predicate does not name are zero.
//!
//! The plaintext is secret, and whoever watches the contributor's device may see how long this takes: every coefficient is looked at, and
//! nothing but the answer depends on them.

use crate::bgv::Plaintext;
use crate::params::params;
use crate::HeError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Predicate {
    /// Coefficients `0..count` lie in `[lo, hi]`.
    Range { lo: i32, hi: i32, count: u16 },
    /// Coefficients `0..k` are 0 or `w`, and from `least` to `most` of them are `w`.
    Choose { k: u16, w: u16, least: u16, most: u16 },
    /// Numbers `most ≥ d_0 ≥ d_1 ≥ … ≥ 0`, each as `limbs` limbs of `bits` bits, the lowest first, with `d_p·(first + p·step) ≤ budget·scale` for
    /// each: the budget covers the demand at whatever price it is filled.
    Monotone { levels: u16, limbs: u8, bits: u8, most: u32, first: u64, step: u64, scale: u64, budget: u64 },
    /// `x < 2^bits` in `limbs` limbs, then `x²` in twice as many, all of ⌈bits/limbs⌉ bits.
    Square { bits: u8, limbs: u8 },
}

/// The largest coefficient for t = 2^16.
const TOP: u16 = (1 << 15) - 1;

impl Predicate {
    /// What it says of every coefficient (§8.4): the largest absolute value, and whether one may be below zero.
    pub fn bound(&self) -> (u128, bool) {
        match *self {
            Predicate::Range { lo, hi, .. } => (lo.unsigned_abs().max(hi.unsigned_abs()) as u128, lo < 0),
            Predicate::Choose { w, .. } => (w as u128, false),
            Predicate::Monotone { bits, .. } => ((1 << bits) - 1, false),
            Predicate::Square { bits, limbs } => ((1 << bits.div_ceil(limbs)) - 1, false),
        }
    }
    /// How many coefficients it names.
    pub fn names(&self) -> usize {
        match *self {
            Predicate::Range { count, .. } => count as usize,
            Predicate::Choose { k, .. } => k as usize,
            Predicate::Monotone { levels, limbs, .. } => levels as usize * limbs as usize,
            Predicate::Square { limbs, .. } => 3 * limbs as usize,
        }
    }
    /// Refuses one that makes no sense for any set: that names nothing, or that no plaintext or a wrapped one would satisfy.
    pub fn check(&self) -> Result<(), HeError> {
        let good = match *self {
            Predicate::Range { lo, hi, .. } => -(TOP as i32) - 1 <= lo && lo <= hi && hi <= TOP as i32,
            // With w = 0 every vote would be none
            Predicate::Choose { k, w, least, most } => (1..=TOP).contains(&w) && least <= most && (1..=k).contains(&most),
            // Numbers below 2^32, as `most` is, and limbs that are coefficients
            Predicate::Monotone { limbs, bits, scale, .. } => (1..=15).contains(&bits) && limbs as u32 * bits as u32 <= 32 && scale >= 1,
            // x² is below 2^62; and with no more limbs than bits, limbs·⌈bits/limbs⌉ < bits + limbs ≤ 62, so the limbs of x say less than 2^62
            Predicate::Square { bits, limbs } => (1..=31).contains(&bits) && (1..=bits).contains(&limbs) && bits.div_ceil(limbs) <= 15,
        };
        if good && self.names() > 0 { Ok(()) } else { Err(HeError::NotCanonical) }
    }
}

/// Below zero if `x` is not in [lo, hi]. All three are below 2^62 in absolute value.
fn outside(x: i64, lo: i64, hi: i64) -> i64 {
    (x - lo) | (hi - x)
}
/// The number that limbs of `bits` bits say. Wraps if a limb is out of range, which `limbs_outside` finds.
fn number(limbs: &[i32], bits: u32) -> i64 {
    limbs.iter().rev().fold(0i64, |x, l| x.wrapping_shl(bits).wrapping_add(*l as i64))
}
fn limbs_outside(limbs: &[i32], bits: u32) -> i64 {
    limbs.iter().fold(0, |bad, l| bad | outside(*l as i64, 0, (1 << bits) - 1))
}

pub fn holds(p: &Predicate, m: &Plaintext) -> bool {
    let names = p.names();
    if p.check().is_err() || names > params(m.set()).n {
        return false;
    }
    let (named, rest) = m.coeffs().split_at(names);
    // Below zero once something is outside its range
    let bad = match *p {
        Predicate::Range { lo, hi, .. } => named.iter().fold(0, |bad, c| bad | outside(*c as i64, lo as i64, hi as i64)),
        Predicate::Choose { w, least, most, .. } => {
            let w = w as i64;
            // c·(c − w) is 0 for 0 and w alone, and at most 2^63 − 1 in absolute value
            let other = named.iter().fold(0, |x, c| x | (*c as i64 * (*c as i64 - w)));
            // Then the sum is w times how many there are
            let sum: i64 = named.iter().map(|c| *c as i64).sum();
            not_zero(other) | outside(sum, least as i64 * w, most as i64 * w)
        }
        Predicate::Monotone { limbs, bits, most, first, step, scale, budget, .. } => {
            let mut above = most as i64;
            let paid = budget as u128 * scale as u128;
            named.chunks_exact(limbs as usize).zip(0u128..).fold(0, |bad, (limbs, p)| {
                let d = number(limbs, bits as u32);
                // d < 2^32 if its limbs are in range, p < 2^16: all of it is below 2^113
                let costs = (d as u32) as u128 * (first as u128 + p * step as u128);
                let wrong = limbs_outside(limbs, bits as u32) | less(above, d) | beyond(costs, paid);
                above = d;
                bad | wrong
            })
        }
        Predicate::Square { bits, limbs } => {
            let width = bits.div_ceil(limbs) as u32;
            let (x, square) = named.split_at(limbs as usize);
            let x = number(x, width);
            // Limb by limb: all of them together may say more than 64 bits hold
            let squared = x.wrapping_mul(x);
            let limb = |i: usize| squared.checked_shr(i as u32 * width).unwrap_or(0) & ((1 << width) - 1);
            let wrong = square.iter().enumerate().fold(0, |bad, (i, l)| bad | (*l as i64 ^ limb(i)));
            limbs_outside(named, width) | less((1 << bits) - 1, x) | not_zero(wrong)
        }
    };
    let rest = rest.iter().fold(0, |x, c| x | *c);
    (bad >= 0) & (rest == 0)
}
/// Below zero if a < b. Where a limb was out of range they may be anything, and the answer does not matter.
fn less(a: i64, b: i64) -> i64 {
    a.wrapping_sub(b)
}
/// Below zero if a > b: the borrow of b − a.
fn beyond(a: u128, b: u128) -> i64 {
    let borrow = ((!b & a) | ((!b | a) & b.wrapping_sub(a))) >> 127;
    -(borrow as i64)
}
/// Below zero if x is not 0.
fn not_zero(x: i64) -> i64 {
    x | x.wrapping_neg()
}
