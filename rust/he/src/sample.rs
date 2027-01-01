//! Samplers (docs/HOMOMORPHIC.md §4.3): each reads its stream in order and is a function of it alone.
//!
//! Rejections depend only on bytes that are then thrown away. What is kept decides no branch and no index.

use crate::hash::{prf_xof, Xof};
use crate::params::{params, Set};
use crate::ring::modulus;
use alloc::vec::Vec;

/// `N` values below the prime, in the NTT domain. They are public, so their rejections may show. `prime` as in `ring::modulus`.
pub fn uniform_ntt(set: Set, prime: usize, x: &mut Xof) -> Vec<u32> {
    let (n, m) = (params(set).n, modulus(set, prime));
    let mask = (1u32 << m.bits) - 1;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let v = u32::from_le_bytes(x.take()) & mask;
        if v < m.q {
            out.push(v);
        }
    }
    out
}

/// `n` coefficients in {−1, 0, 1}, five of each byte below 3^5 = 243.
pub fn ternary(n: usize, x: &mut Xof) -> Vec<i8> {
    let mut out = Vec::with_capacity(n + 4);
    while out.len() < n {
        let [b] = x.take();
        if b >= 243 {
            continue;
        }
        let mut b = b as u32;
        for _ in 0..5 {
            // ⌊b/3⌋ = ⌊171b/512⌋ for every b < 256. Written out, since a division may take a time that depends on what it divides
            let third = (b * 171) >> 9;
            out.push((b - 3 * third) as i8 - 1);
            b = third;
        }
    }
    out.truncate(n);
    out
}

/// The difference of two sums of 21 bits each: at most 21 in absolute value, variance 10.5.
pub fn cbd21(count: usize, x: &mut Xof) -> Vec<i8> {
    const MASK: u32 = (1 << 21) - 1;
    (0..count)
        .map(|_| {
            let [a, b, c, d, e, f] = x.take();
            let z = u64::from_le_bytes([a, b, c, d, e, f, 0, 0]);
            let (plus, minus) = (z as u32 & MASK, (z >> 21) as u32 & MASK);
            plus.count_ones() as i8 - minus.count_ones() as i8
        })
        .collect()
}

/// Uniform on [−2^bits, 2^bits − 1]. `bits` is public and at most 126, so that the value fits; the largest here is `b` of §8.6, below 104.
pub fn smudge(bits: u32, x: &mut Xof) -> i128 {
    assert!(bits <= 126, "smudging noise does not fit");
    let mut le = [0; 16];
    x.fill(&mut le[..(bits as usize + 1).div_ceil(8)]);
    let low = u128::from_le_bytes(le) & ((1 << (bits + 1)) - 1);
    low as i128 - (1 << bits)
}

/// The sum of absolute values. At most 128·8192 here.
pub fn norm1(v: &[i8]) -> u32 {
    v.iter().map(|x| {
        let (x, sign) = (*x as i32, *x as i32 >> 31);
        ((x ^ sign) - sign) as u32
    }).sum()
}

/// The first of the draws `c = 0, 1, …` whose sum of absolute values is at most `cap`. What a draw that is thrown away had says nothing
/// about the one that is kept, each being from a stream of its own.
fn capped(cap: u32, k: &[u8; 32], tag: &str, x: &[u8], draw: impl Fn(&mut Xof) -> Vec<i8>) -> Vec<i8> {
    (0u32..)
        .map(|c| draw(&mut prf_xof(k, tag, &[x, &c.to_le_bytes()].concat())))
        .find(|y| norm1(y) <= cap)
        .expect("a draw passes with probability 1 − 10^-15")
}

/// `Capped(Ternary, L_s, k, tag, x)`: absolute values at most 1, their sum at most `L_s`.
pub fn capped_ternary(set: Set, k: &[u8; 32], tag: &str, x: &[u8]) -> Vec<i8> {
    let p = params(set);
    capped(p.l_s, k, tag, x, |s| ternary(p.n, s))
}
/// `Capped(Cbd21(·, N), L_e, k, tag, x)`: absolute values at most 21, their sum at most `L_e`.
pub fn capped_cbd21(set: Set, k: &[u8; 32], tag: &str, x: &[u8]) -> Vec<i8> {
    let p = params(set);
    capped(p.l_e, k, tag, x, |s| cbd21(p.n, s))
}

/// `s_A` and `e_A` from a subset's seed for a key or a label (§5.6).
pub fn subset_secret(set: Set, seed: &[u8; 32]) -> (Vec<i8>, Vec<i8>) {
    (capped_ternary(set, seed, "sk-s", &[]), capped_cbd21(set, seed, "sk-e", &[]))
}
