//! What a contribution may be, and what an opening may ask for (docs/HOMOMORPHIC.md §8.2, §9.4). Without `prio`, so the program of the `he` domain and
//! contracts can use it.

use crate::committee::Committee;
use crate::round_records::{HeHeader, Opening, Round};
use crate::HeError;

/// The circuit that a contribution has to pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// At most `most` of `k` options.
    Choose { k: u32, most: u32 },
    /// `len` numbers from 0 to `most`.
    Numbers { len: u32, most: u64 },
    /// A number below `2^bits`, and its square.
    Spread { bits: u8 },
    /// At most `most` units at one price of `first, first + step, …`, covered by a budget of so many times `scale`.
    Order { levels: u32, first: u64, step: u64, scale: u64, most: u32 },
}

/// More seats have more subsets than Prio3 can number.
pub const MOST_SEATS: u8 = 10;
/// The most elements of a contribution's encoding.
pub const MOST_ELEMENTS: u64 = 4_096;
/// The most numbers of one opening.
pub const MOST_NUMBERS: u64 = 4_096;

pub(crate) fn bitlen(x: u128) -> u32 {
    128 - x.leading_zeros()
}

/// Whatever follows is for a kind in the ranges of `check`, and gives some number for any other.
impl Kind {
    pub fn check(&self) -> Result<(), HeError> {
        let good = match *self {
            Kind::Choose { k, most } => (1..=k).contains(&most),
            Kind::Numbers { len, most } => len >= 1 && most >= 1,
            Kind::Spread { bits } => (1..=31).contains(&bits),
            Kind::Order { levels, scale, most, .. } => (1..=1_024).contains(&levels) && most >= 1 && scale >= 1 && self.highest() >> 64 == 0,
        };
        if good && self.elements() <= MOST_ELEMENTS { Ok(()) } else { Err(HeError::NotCanonical) }
    }

    /// The highest price of an order.
    pub(crate) fn highest(&self) -> u128 {
        match *self {
            Kind::Order { levels, first, step, .. } => first as u128 + levels.saturating_sub(1) as u128 * step as u128,
            _ => 0,
        }
    }
    /// What the largest order at the highest price costs. No budget counts for more.
    pub(crate) fn dearest(&self) -> u128 {
        match *self {
            Kind::Order { most, .. } => self.highest().saturating_mul(most as u128),
            _ => 0,
        }
    }

    /// `M`, how many field elements a contribution is encoded in.
    pub fn elements(&self) -> u64 {
        match *self {
            Kind::Choose { k, most } => k as u64 + bitlen(most as u128) as u64,
            Kind::Numbers { len, most } => len as u64 * bitlen(most as u128) as u64,
            Kind::Spread { bits } => bits as u64 + 1,
            Kind::Order { levels, most, .. } => levels as u64 + bitlen(most as u128) as u64 + bitlen(self.dearest()) as u64,
        }
    }
    /// `c = ⌈√M⌉`, how many products one call of the gadget adds up.
    pub fn chunk(&self) -> usize {
        let m = self.elements();
        (1..).find(|c: &u64| c.saturating_mul(*c) >= m).unwrap_or(1) as usize
    }
    pub fn calls(&self) -> usize {
        (self.elements() as usize).div_ceil(self.chunk())
    }
    /// How many elements the proof has.
    pub(crate) fn proof_len(&self) -> usize {
        2 * self.chunk() + 2 * ((1 + self.calls()).next_power_of_two() - 1) + 1
    }

    /// The length of the output vector, from which an opening takes ranges.
    pub fn outputs(&self) -> u32 {
        match *self {
            Kind::Choose { k, .. } => k,
            Kind::Numbers { len, .. } => len,
            Kind::Spread { .. } => 2,
            Kind::Order { levels, .. } => levels,
        }
    }
    /// The most that the places `lo..=hi` of one valid contribution add up to (§9.4).
    pub fn most_in(&self, lo: u32, hi: u32) -> u128 {
        match *self {
            Kind::Choose { most, .. } | Kind::Order { most, .. } => most as u128,
            Kind::Numbers { most, .. } => (hi as u128 + 1).saturating_sub(lo as u128) * most as u128,
            Kind::Spread { bits } => (1 << bits.min(63)) + (1 << (2 * bits.min(63))),
        }
    }
    /// The bytes of `share`: the joint randomness parts of all `S + 1` aggregators, then the encoded contribution, its proof and the blind of aggregator 0.
    pub fn share_len(&self, c: &Committee) -> usize {
        32 * (c.subsets() as usize + 1) + 16 * (self.elements() as usize + self.proof_len()) + 32
    }
    /// The bytes of one verifier share.
    pub fn verifier_len(&self) -> usize {
        16 * (2 + 2 * self.chunk()) + 32
    }
}

/// Why nothing will come of a request or an opening (§8.1, §9.4, §12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It stood elsewhere than its round's scope says, or there is no such round.
    Scope,
    Ended,
    /// Something is out of range, or a sum could reach 2^64.
    Bound,
    /// Its inputs are not those of the round's first opening.
    Inputs,
    /// Fewer counted than the round asks for.
    Few,
    /// More numbers than are left or than come at once, or single contributions where the round has none.
    Budget,
}
impl Why {
    pub fn name(self) -> &'static str {
        match self {
            Why::Scope => "scope",
            Why::Ended => "ended",
            Why::Bound => "bound",
            Why::Inputs => "inputs",
            Why::Few => "few",
            Why::Budget => "budget",
        }
    }
}

impl Opening {
    /// How many numbers this opening takes of the `left` ones, or why it is refused (§9.4), by the round and its settled header.
    ///
    /// **Whoever calls has seen the rest:** that the opening is of this round and stands in its scope, that its inputs are those of the first, and that
    /// the round has not ended.
    pub fn judge(&self, round: &Round, header: &HeHeader, left: u32) -> Result<u32, Why> {
        if header.included < round.min_contributions {
            return Err(Why::Few);
        }
        let of = if self.each { header.inputs as u64 } else { 1 };
        let numbers = (self.ranges.len() as u64).saturating_mul(of);
        if (self.each && !round.each) || numbers > MOST_NUMBERS || numbers > left as u64 {
            return Err(Why::Budget);
        }
        let weight = if self.each { 1 } else { header.weight as u128 };
        let fits = |&(lo, hi): &(u32, u32)| {
            lo <= hi && hi < round.kind.outputs() && weight.saturating_mul(round.kind.most_in(lo, hi)) >> 64 == 0
        };
        if self.ranges.is_empty() || !self.ranges.iter().all(fits) {
            return Err(Why::Bound);
        }
        Ok(numbers as u32)
    }
}
