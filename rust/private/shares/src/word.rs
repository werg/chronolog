//! What a share is made of: numbers modulo a power of two. All that follows is written once over this trait.

/// A commutative ring in which 2 to the power of 128 is 0. Each operation takes the same time for all values.
pub trait Word: Sized {
    fn zero() -> Self;
    fn one() -> Self;
    fn plus(&self, other: &Self) -> Self;
    fn minus(&self, other: &Self) -> Self;
    fn times(&self, other: &Self) -> Self;
    /// For values that everybody may know.
    fn same(&self, other: &Self) -> bool;
}

/// Words of 64 bits. Those of fewer bits are their lower bits: cut off what is above before sending them.
impl Word for u64 {
    fn zero() -> u64 {
        0
    }
    fn one() -> u64 {
        1
    }
    fn plus(&self, other: &u64) -> u64 {
        self.wrapping_add(*other)
    }
    fn minus(&self, other: &u64) -> u64 {
        self.wrapping_sub(*other)
    }
    fn times(&self, other: &u64) -> u64 {
        self.wrapping_mul(*other)
    }
    fn same(&self, other: &u64) -> bool {
        *self == *other
    }
}

/// For the 66 bits that the engine needs to make random bits. Their lower 66 bits count.
impl Word for u128 {
    fn zero() -> u128 {
        0
    }
    fn one() -> u128 {
        1
    }
    fn plus(&self, other: &u128) -> u128 {
        self.wrapping_add(*other)
    }
    fn minus(&self, other: &u128) -> u128 {
        self.wrapping_sub(*other)
    }
    fn times(&self, other: &u128) -> u128 {
        self.wrapping_mul(*other)
    }
    fn same(&self, other: &u128) -> bool {
        *self == *other
    }
}

/// 64 single bits side by side, each a number modulo 2.
#[derive(Clone, Copy)]
pub struct Bits {
    pub lanes: u64,
}

impl Word for Bits {
    fn zero() -> Bits {
        Bits { lanes: 0 }
    }
    fn one() -> Bits {
        Bits { lanes: 0xffff_ffff_ffff_ffff }
    }
    fn plus(&self, other: &Bits) -> Bits {
        Bits { lanes: self.lanes ^ other.lanes }
    }
    fn minus(&self, other: &Bits) -> Bits {
        Bits { lanes: self.lanes ^ other.lanes }
    }
    fn times(&self, other: &Bits) -> Bits {
        Bits { lanes: self.lanes & other.lanes }
    }
    fn same(&self, other: &Bits) -> bool {
        self.lanes == other.lanes
    }
}
