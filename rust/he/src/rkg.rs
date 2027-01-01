//! The relinearisation key of B13 (docs/HOMOMORPHIC.md §8.5), in two rounds with each subset as one party.
//!
//! With `s = Σ s_A`, `u = Σ u_A`, `e_i = Σ e_{i,A}`, and everything modulo `QP`, for each digit `j`:
//!
//! ```text
//! h0 = −u·a + P·w·s + t·e0        h1 = s·a + t·e1
//! rlk0 = s·h0 + t·e2 + (u − s)·h1 + t·e3        rlk1 = h1
//! rlk0 + s·rlk1 = s·h0 + u·h1 + t·(e2 + e3) = P·w·s² + t·(s·e0 + u·e1 + e2 + e3)        since −s·u·a and u·s·a cancel
//! ```
//!
//! which is the error that `bgv::nu_rlk` bounds. It needs ‖u‖_1 ≤ S·L_s, so `u_A` is capped, and only ‖e_i‖∞ ≤ 21·S, so the errors are not.
//!
//! What a subset posts is a function of its seed, the key's id and the settled sum of round 1, so asking twice gives the same bytes. A subset
//! must answer round 2 for the settled sum alone: for two different sums it would give two samples with the same errors.

use crate::bgv::{lifted, noise, RelinKey, T16};
use crate::hash::{h, prf_xof, xof};
use crate::params::{params, Set};
use crate::ring::{modulus, pack, packed_len, primes, unpack, Poly};
use crate::sample::{capped_ternary, cbd21, subset_secret};
use crate::HeError;
use alloc::vec::Vec;

const SET: Set = Set::B13;
type Result<T> = core::result::Result<T, HeError>;

/// How many digits, which are the primes of `Q`.
fn digits() -> usize {
    params(SET).q.len()
}

/// What a subset posts in round 1, or the sum of it over all subsets: `h0_j, h1_j` over `QP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rkg1 {
    kid: [u8; 32],
    r: Vec<[Poly; 2]>,
}
/// What a subset posts in round 2: `h0'_j, h1'_j` over `QP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rkg2 {
    kid: [u8; 32],
    r: Vec<[Poly; 2]>,
}

/// Content is the packed polynomials, digit by digit: 1,853,440 bytes.
macro_rules! message {
    ($t:ident, $tag:literal) => {
        impl $t {
            pub fn kid(&self) -> &[u8; 32] {
                &self.kid
            }
            pub fn to_bytes(&self) -> Vec<u8> {
                pack_pairs(&self.r)
            }
            pub fn from_bytes(kid: &[u8; 32], b: &[u8]) -> Result<Self> {
                Ok($t { kid: *kid, r: unpack_pairs(b)? })
            }
            /// What a member of the subset posts for it.
            pub fn digest(&self, rank: u32) -> [u8; 32] {
                h($tag, &[&(rank as u16).to_le_bytes()[..], &self.to_bytes()].concat())
            }
        }
    };
}
message!(Rkg1, "rkg1");
message!(Rkg2, "rkg2");
impl Rkg1 {
    /// What a seat confirms of the sum of round 1 (§11.2). Nobody answers round 2 for a sum that `f + 1` seats did not confirm.
    pub fn sum_digest(&self) -> [u8; 32] {
        h("rkg-sum", &self.to_bytes())
    }
}

pub(crate) fn pack_pairs(r: &[[Poly; 2]]) -> Vec<u8> {
    r.iter().flatten().flat_map(pack).collect()
}
pub(crate) fn unpack_pairs(b: &[u8]) -> Result<Vec<[Poly; 2]>> {
    let (all, one) = (primes(SET), packed_len(SET, primes(SET)));
    if b.len() != 2 * digits() * one {
        return Err(HeError::NotCanonical);
    }
    b.chunks_exact(2 * one).map(|two| Ok([unpack(SET, all, true, &two[..one])?, unpack(SET, all, true, &two[one..])?])).collect()
}

/// `NTT(s_A)` and `NTT(u_A)` modulo every prime of `QP`.
fn secrets(seed_k: &[u8; 32]) -> (Poly, Poly) {
    let (s, _) = subset_secret(SET, seed_k);
    (lifted(SET, primes(SET), &s), lifted(SET, primes(SET), &capped_ternary(SET, seed_k, "rkg-u", &[])))
}
/// `t·e` of digit `j`.
fn error(seed_k: &[u8; 32], tag: &str, j: usize) -> Poly {
    noise(SET, primes(SET), T16, &cbd21(params(SET).n, &mut prf_xof(seed_k, tag, &[j as u8])))
}

pub fn rkg_round1(kid: &[u8; 32], seed_k: &[u8; 32]) -> Rkg1 {
    let (s, mut minus_u) = secrets(seed_k);
    minus_u.negate();
    let special = modulus(SET, digits()).q as u64;
    let of_digit = |j: usize| {
        let a = Poly::uniform(SET, primes(SET), |i| xof("rkg-crs", &[&kid[..], &[j as u8, i]].concat()));
        let mut h0 = error(seed_k, "rkg-e0", j);
        h0.add_product(&a, &minus_u);
        // P·w_j is P modulo q_j, and 0 modulo every other prime of Q and modulo P
        let (q, n) = (modulus(SET, j), params(SET).n);
        let p = q.reduce(special);
        h0.r[j * n..(j + 1) * n].iter_mut().zip(s.part(j)).for_each(|(x, s)| *x = q.add(*x, q.mul(*s, p)));
        let mut h1 = error(seed_k, "rkg-e1", j);
        h1.add_product(&a, &s);
        [h0, h1]
    };
    Rkg1 { kid: *kid, r: (0..digits()).map(of_digit).collect() }
}

/// The sum over all subsets; that these are all is for the caller to see to.
pub fn rkg_sum1(parts: &[Rkg1]) -> Result<Rkg1> {
    let (first, rest) = parts.split_first().ok_or(HeError::Committee)?;
    let mut sum = first.clone();
    for p in rest {
        if p.kid != sum.kid {
            return Err(HeError::Set);
        }
        add_pairs(&mut sum.r, &p.r);
    }
    Ok(sum)
}
fn add_pairs(sum: &mut [[Poly; 2]], r: &[[Poly; 2]]) {
    sum.iter_mut().flatten().zip(r.iter().flatten()).for_each(|(x, y)| x.add_assign(y));
}

pub fn rkg_round2(kid: &[u8; 32], seed_k: &[u8; 32], sum1: &Rkg1) -> Result<Rkg2> {
    if sum1.kid != *kid {
        return Err(HeError::Set);
    }
    let (s, mut u_minus_s) = secrets(seed_k);
    u_minus_s.sub_assign(&s);
    let of_digit = |(j, [h0, h1]): (usize, &[Poly; 2])| {
        let mut x0 = error(seed_k, "rkg-e2", j);
        x0.add_product(h0, &s);
        let mut x1 = error(seed_k, "rkg-e3", j);
        x1.add_product(h1, &u_minus_s);
        [x0, x1]
    };
    Ok(Rkg2 { kid: *kid, r: sum1.r.iter().enumerate().map(of_digit).collect() })
}

/// `rlk_j = (Σ_A h0'_{A,j} + Σ_A h1'_{A,j}, h1_j)`, from round 2 of all subsets.
pub fn rkg_finish(sum1: &Rkg1, parts: &[Rkg2]) -> Result<RelinKey> {
    if parts.is_empty() {
        return Err(HeError::Committee);
    }
    if parts.iter().any(|p| p.kid != sum1.kid) {
        return Err(HeError::Set);
    }
    let mut r: Vec<[Poly; 2]> = sum1.r.iter().map(|[_, h1]| [Poly::zero(SET, primes(SET), true), h1.clone()]).collect();
    for p in parts {
        for ([x, _], [h0, h1]) in r.iter_mut().zip(&p.r) {
            x.add_assign(h0);
            x.add_assign(h1);
        }
    }
    Ok(RelinKey { kid: sum1.kid, r })
}

/// A person's own key: the same with one party.
pub fn rkg_single(sk: &crate::bgv::SecretKey) -> Result<RelinKey> {
    if sk.shape().set != SET {
        return Err(HeError::Set);
    }
    let (kid, seed) = (sk.kid(), sk.sigma());
    let sum1 = rkg_round1(kid, seed);
    let two = rkg_round2(kid, seed, &sum1)?;
    rkg_finish(&sum1, &[two])
}
