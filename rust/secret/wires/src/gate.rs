//! The gates. A value has 1 to 64 bits, and is a whole number modulo 2 to the power of its width.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gate<V> {
    /// These five: both operands and the result have `width` bits.
    Add { width: u8, a: V, b: V },
    Sub { width: u8, a: V, b: V },
    Mul { width: u8, a: V, b: V },
    And { width: u8, a: V, b: V },
    Xor { width: u8, a: V, b: V },
    /// The operands have `width` bits, and the result has one. `Less` is of numbers without a sign.
    Equal { width: u8, a: V, b: V },
    Less { width: u8, a: V, b: V },
    /// `then` where the bit `on` is 1, `other` where it is 0.
    Select { width: u8, on: V, then: V, other: V },
    /// `width` bits of it, from bit `low`.
    Slice { of: V, low: u8, width: u8 },
    /// `low` with `high` above it.
    Concat { low: V, low_width: u8, high: V, high_width: u8 },
    /// One bit, `width` times.
    Spread { bit: V, width: u8 },
}

pub fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// What a gate gives. This is the meaning of every circuit.
pub fn apply(g: Gate<u64>) -> u64 {
    match g {
        Gate::Add { width, a, b } => a.wrapping_add(b) & mask(width),
        Gate::Sub { width, a, b } => a.wrapping_sub(b) & mask(width),
        Gate::Mul { width, a, b } => a.wrapping_mul(b) & mask(width),
        Gate::And { a, b, .. } => a & b,
        Gate::Xor { a, b, .. } => a ^ b,
        Gate::Equal { a, b, .. } => {
            if a == b {
                1
            } else {
                0
            }
        }
        Gate::Less { a, b, .. } => {
            if a < b {
                1
            } else {
                0
            }
        }
        Gate::Select { on, then, other, .. } => {
            if on == 0 {
                other
            } else {
                then
            }
        }
        Gate::Slice { of, low, width } => (of >> low) & mask(width),
        Gate::Concat { low, low_width, high, .. } => low | (high << low_width),
        Gate::Spread { bit, width } => {
            if bit == 0 {
                0
            } else {
                mask(width)
            }
        }
    }
}

/// A kind of value that a program can run on.
pub trait Values {
    type V: Copy;
    /// A number that everybody may know.
    fn number(&mut self, n: u64) -> Self::V;
    /// The number, if it is known.
    fn known(&self, v: Self::V) -> Option<u64>;
    fn gate(&mut self, g: Gate<Self::V>) -> Self::V;
    /// Whether it has no room for more.
    fn full(&self) -> bool;
}

/// Plain numbers: an ordinary run, in which everything is known.
pub struct Numbers;

impl Values for Numbers {
    type V = u64;
    fn number(&mut self, n: u64) -> u64 {
        n
    }
    fn known(&self, v: u64) -> Option<u64> {
        Some(v)
    }
    fn gate(&mut self, g: Gate<u64>) -> u64 {
        apply(g)
    }
    fn full(&self) -> bool {
        false
    }
}
