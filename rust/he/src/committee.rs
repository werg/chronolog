//! Seats and subsets (docs/HOMOMORPHIC.md §5.2).

use crate::HeError;
use alloc::vec::Vec;

pub const MAX_SEATS: u8 = 13;
/// `C(13, 4)`.
pub const MAX_SUBSETS: u32 = 715;
/// How many subsets the committees have, with 4, 7, 10 and 13 seats.
pub const SUBSETS: [u32; 4] = [4, 21, 120, MAX_SUBSETS];

/// `n = 3f + 1` seats. A subset is the complement of `f` seats, and its rank is the place of those among all such `f`, in lexicographic order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committee {
    n: u8,
    f: u8,
}

impl Committee {
    pub fn new(n: u8, f: u8) -> Result<Self, HeError> {
        // f ≤ 4 first, so 3f + 1 cannot overflow
        if (1..=4).contains(&f) && n == 3 * f + 1 { Ok(Committee { n, f }) } else { Err(HeError::Committee) }
    }
    pub fn n(&self) -> u8 {
        self.n
    }
    pub fn f(&self) -> u8 {
        self.f
    }
    /// How many have to post the same bytes (§5.5).
    pub fn quorum(&self) -> usize {
        self.f as usize + 1
    }
    pub fn subsets(&self) -> u32 {
        choose(self.n, self.f)
    }

    /// The seats that the subset leaves out, ascending.
    fn left_out(&self, rank: u32) -> Vec<u8> {
        assert!(rank < self.subsets(), "no subset has this rank");
        let (mut rank, mut out) = (rank, Vec::with_capacity(self.f as usize));
        for seat in 0..self.n {
            let more = self.f - out.len() as u8;
            if more == 0 {
                break;
            }
            // Tuples that go on with `seat` come before those that go on with a later one
            let with = choose(self.n - 1 - seat, more - 1);
            if rank < with {
                out.push(seat);
            } else {
                rank -= with;
            }
        }
        out
    }

    /// The `2f + 1` seats of the subset, ascending. Panics if there is no such rank.
    pub fn members(&self, rank: u32) -> Vec<u8> {
        let out = self.left_out(rank);
        (0..self.n).filter(|s| !out.contains(s)).collect()
    }
    pub fn is_member(&self, rank: u32, seat: u8) -> bool {
        rank < self.subsets() && seat < self.n && !self.left_out(rank).contains(&seat)
    }
    /// The subsets that the seat is in, ascending; none if there is no such seat.
    pub fn ranks_of(&self, seat: u8) -> Vec<u32> {
        (0..self.subsets()).filter(|r| self.is_member(*r, seat)).collect()
    }
    /// Panics if there is no such rank.
    pub fn first_dealer(&self, rank: u32) -> u8 {
        self.members(rank)[(rank % (2 * self.f as u32 + 1)) as usize]
    }
    /// Who deals the subset once `skip` may not: convicted seats, those who dealt it before, and those who were passed over (`HePass`, §5.4). None if
    /// nobody is left.
    pub fn dealer(&self, rank: u32, skip: &[u8]) -> Option<u8> {
        let members = self.members(rank);
        let first = rank as usize % members.len();
        (0..members.len()).map(|i| members[(first + i) % members.len()]).find(|s| !skip.contains(s))
    }
}

/// `C(n, k)`, at most `C(13, 4)` here, so nothing overflows.
fn choose(n: u8, k: u8) -> u32 {
    if k > n {
        return 0;
    }
    // After step i the product is C(n, i + 1), a whole number
    (0..k as u32).fold(1, |c, i| c * (n as u32 - i) / (i + 1))
}
