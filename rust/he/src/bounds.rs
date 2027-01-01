//! The whole-number rules of matching and scoring under a person's own key (docs/HOMOMORPHIC.md §10.4): the noise of an honest answer, the
//! flood, what one answer can tell, and the cap on answers for each person. Nothing here allocates or reads a secret, so the functions can be
//! translated as they stand (docs/PRIVATE_COMPUTE_PROOFS.md §5.9); `tests/matching.rs` checks their laws.
//!
//! B12's `Q` has 103.9 bits, so everything fits in `u128`, and every operation is checked: what would overflow is refused.

use crate::HeError;

/// The primes of B12 (§4.5), and their product.
pub const PRIMES: [u128; 4] = [67043329, 65929217, 65077249, 64946177];
pub const Q: u128 = PRIMES[0] * PRIMES[1] * PRIMES[2] * PRIMES[3];
/// The coefficients of a B12 polynomial.
pub const N: u32 = 4096;
/// `ν` of a fresh encryption under a person's own key: `L_e + 21·L_s + 21` (§10.1).
pub const NU: u128 = 11_538 + 21 * 2_973 + 21;
/// The distance of an honest asker's view from one without the answerer's noise is at most 2^−PRIVACY (§10.4).
pub const PRIVACY: u32 = 40;

/// What asker and answerer agree on beforehand (§10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchShape {
    pub t: u64,
    /// The length of the query and of each item.
    pub d: u32,
    /// How many items.
    pub blocks: u32,
    /// What no entry of an item exceeds in absolute value.
    pub most: u32,
    /// What no entry of the query exceeds.
    pub query_most: u32,
}

/// What follows from a shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// `X`: the noise of an honest answer's coefficient before the flood.
    pub x: u128,
    /// `R`: the largest noise that decrypts, 2t·R + t < Q.
    pub room: u128,
    /// `B = R − X`: the flood is uniform in [−B, B].
    pub flood: u128,
}

/// `R = ⌊(Q − t − 1) / (2t)⌋`: the largest ν with 2t·ν + t < Q, the rule (D) of `bgv.rs`.
pub fn room(t: u64) -> u128 {
    (Q - t as u128 - 1) / (2 * t as u128)
}

/// `X = L·ν + ⌈(L + 1)/2⌉ + ν + 1`: `mul_plain` by a plaintext of norm `L` (`bgv::nu_mul`), then adding a fresh encryption of zero
/// (`bgv::nu_add`). `None` if it does not fit.
pub fn answer_noise(l: u128) -> Option<u128> {
    l.checked_mul(NU)?.checked_add(l / 2 + 1)?.checked_add(NU + 1)
}

fn plaintext_modulus(t: u64) -> bool {
    t == 1 << 16 || t == 1 << 24 || t == 1 << 32
}

impl MatchShape {
    /// Its bounds, or `Set` for a shape that §10.4 refuses: one whose scores would not decode, whose items do not fit in one polynomial, or
    /// whose flood would not hide the answerer's noise to 2^−40.
    pub fn bounds(&self) -> Result<Bounds, HeError> {
        let MatchShape { t, d, blocks, most, query_most } = *self;
        if !plaintext_modulus(t) || d == 0 || blocks == 0 || most == 0 || query_most == 0 {
            return Err(HeError::Set);
        }
        if d as u64 * blocks as u64 > N as u64 {
            return Err(HeError::Set);
        }
        // d·most·queryMost ≤ t/2 − 1: |score| ≤ that, so it lies in [−t/2, t/2 − 1]
        if d as u128 * most as u128 * query_most as u128 > (t / 2 - 1) as u128 {
            return Err(HeError::Set);
        }
        // L ≤ 4096·2^31 = 2^43, so X < 2^61 and X·2^40 < 2^101
        let l = d as u128 * blocks as u128 * most as u128;
        let x = answer_noise(l).ok_or(HeError::Set)?;
        let room = room(t);
        let flood = room.checked_sub(x).ok_or(HeError::Set)?;
        if x.checked_shl(PRIVACY).ok_or(HeError::Set)? > 2 * flood + 1 {
            return Err(HeError::Set);
        }
        Ok(Bounds { x, room, flood })
    }
}

impl Bounds {
    /// How many values the flood takes: 2B + 1. Each value of an answer's numbers has probability `1/values` or 0, whatever was asked (§10.4).
    pub fn values(&self) -> u128 {
        2 * self.flood + 1
    }
    /// `(Q, 2B + 1)`: guessing after one answer succeeds at most `Q/(2B + 1)` times as often as before, `log2` of it being the bits an answer
    /// can tell.
    pub fn leak(&self) -> (u128, u128) {
        (Q, self.values())
    }
    /// `(X, 2B + 1)`: the distance of an honest asker's view from one without the answerer's noise is at most `X/(2B + 1)`.
    pub fn distance(&self) -> (u128, u128) {
        (self.x, self.values())
    }
}

/// The answerer's own row for one person mark (Spec 13): how many answers it gave in which period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchTally {
    pub period: u64,
    pub used: u32,
}

/// The row after `count` more answers in `period`, or `Budget`: more than `cap` in one period, or a row of a later period than `period` (a
/// clock that went back). The row is to be written before any of these answers goes out, so that a crash between the two loses answers and
/// never gives more.
pub fn take(tally: Option<MatchTally>, period: u64, cap: u32, count: u32) -> Result<MatchTally, HeError> {
    let used = match tally {
        None => 0,
        Some(t) if t.period < period => 0,
        Some(t) if t.period == period => t.used,
        Some(_) => return Err(HeError::Budget),
    };
    match used.checked_add(count) {
        Some(used) if used <= cap => Ok(MatchTally { period, used }),
        _ => Err(HeError::Budget),
    }
}
