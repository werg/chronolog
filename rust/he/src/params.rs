//! The parameter sets (docs/HOMOMORPHIC.md §4.5).

pub use crate::committee::Committee;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    /// Labelled keys and sealing.
    L10,
    /// Computation keys, additive.
    B12,
    /// Computation keys, one multiplication.
    B13,
}

impl Set {
    pub fn name(self) -> &'static str {
        match self {
            Set::L10 => "L10",
            Set::B12 => "B12",
            Set::B13 => "B13",
        }
    }
    pub fn from_name(name: &str) -> Result<Set, crate::HeError> {
        [Set::L10, Set::B12, Set::B13].into_iter().find(|s| s.name() == name).ok_or(crate::HeError::Set)
    }
}

pub struct Params {
    pub set: Set,
    pub n: usize,
    /// The primes of `Q`, in order.
    pub q: &'static [u32],
    /// The special prime for key switching.
    pub p: Option<u32>,
    /// `ψ` of each prime of `q`, then that of `p`: the smallest `x > 1` with `x^n = −1`.
    pub psi: &'static [u32],
    /// What the sum of absolute values of a subset's secret, and of its error, never exceeds (§4.3).
    pub l_s: u32,
    pub l_e: u32,
}

static L10: Params = Params { set: Set::L10, n: 1024, q: &[67104769], p: None, psi: &[195478], l_s: 804, l_e: 3_137 };
static B12: Params = Params {
    set: Set::B12,
    n: 4096,
    q: &[67043329, 65929217, 65077249, 64946177],
    p: None,
    psi: &[21389, 17863, 29916, 33917],
    l_s: 2_973,
    l_e: 11_538,
};
static B13: Params = Params {
    set: Set::B13,
    n: 8192,
    q: &[1073479681, 1072496641, 1071513601, 1070727169, 1069219841],
    p: Some(2147352577),
    psi: &[32138, 25310, 107122, 111642, 392486, 44302],
    l_s: 5_803,
    l_e: 22_484,
};

pub fn params(set: Set) -> &'static Params {
    match set {
        Set::L10 => &L10,
        Set::B12 => &B12,
        Set::B13 => &B13,
    }
}
