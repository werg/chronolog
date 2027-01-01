//! What the tests of computation keys share: a plain model of the ring of plaintexts, and a second decryption that is written apart from the crate's.
#![allow(dead_code)]

use chronolog_he::bgv::*;
use chronolog_he::ceremony::key_seed;
use chronolog_he::hash::{h, xof, Xof};
use chronolog_he::params::{params, Set};
use chronolog_he::ring::{intt, modulus, ntt, Poly};
use chronolog_he::sample::subset_secret;

pub const LOW: i32 = -(1 << 15);
pub const HIGH: i32 = (1 << 15) - 1;

pub fn seed(name: &str, i: u32) -> [u8; 32] {
    h(name, &i.to_le_bytes())
}
pub fn stream(name: &str) -> Xof {
    xof(name, b"test")
}
pub fn below(x: &mut Xof, n: u64) -> u64 {
    u64::from_le_bytes(x.take()) % n
}
pub fn random(n: usize, lo: i32, hi: i32, x: &mut Xof) -> Vec<i32> {
    (0..n).map(|_| (lo as i64 + below(x, (hi as i64 - lo as i64 + 1) as u64) as i64) as i32).collect()
}
pub fn plain(set: Set, c: &[i32]) -> Plaintext {
    Plaintext::new(set, T16, c).unwrap()
}

/// `[x]_t`.
pub fn wrap(x: i64, t: u64) -> i64 {
    let r = (x as i128).rem_euclid(t as i128) as i64;
    if r >= (t / 2) as i64 { r - t as i64 } else { r }
}
pub fn wrapped(v: impl IntoIterator<Item = i64>, t: u64) -> Vec<i64> {
    v.into_iter().map(|x| wrap(x, t)).collect()
}
pub fn wide(v: &[i32]) -> Vec<i64> {
    v.iter().map(|x| *x as i64).collect()
}
/// The product in Z_t[X]/(X^N + 1) by the schoolbook. Modulo 2^64 first, which t divides.
pub fn product(a: &[i64], b: &[i64], t: u64) -> Vec<i64> {
    let n = a.len();
    let mut out = vec![0i64; n];
    for (i, x) in a.iter().enumerate().filter(|(_, x)| **x != 0) {
        let (to_end, around) = b.split_at(n - i);
        out[i..].iter_mut().zip(to_end).for_each(|(o, y)| *o = o.wrapping_add(x.wrapping_mul(*y)));
        out[..i].iter_mut().zip(around).for_each(|(o, y)| *o = o.wrapping_sub(x.wrapping_mul(*y)));
    }
    wrapped(out, t)
}

/// Message and noise by the definition, for up to 120 bits of modulus: c0 + c1·s, each coefficient put together in u128.
pub fn measure(ct: &Ciphertext, s: &[i32]) -> (Vec<i64>, u128) {
    assert!(ct.level <= 4);
    let mut s = Poly::lift(ct.set, ct.level, s);
    ntt(&mut s);
    let mut x = ct.c0.clone();
    x.add_product(&ct.c1, &s);
    intt(&mut x);
    let q: Vec<u128> = (0..ct.level as usize).map(|i| modulus(ct.set, i).q as u128).collect();
    let all: u128 = q.iter().product();
    let parts: Vec<(u128, u128)> = q.iter().map(|q| (all / q, inverse(all / q % q, *q))).collect();
    let n = params(ct.set).n;
    let mut most = 0;
    let values = (0..n).map(|j| {
        let x = parts.iter().enumerate().map(|(i, (hat, inv))| hat * (x.r[i * n + j] as u128 * inv % q[i])).sum::<u128>() % all;
        let x = if x > all / 2 { x as i128 - all as i128 } else { x as i128 };
        let t = ct.t as i128;
        let m = (x + t / 2).rem_euclid(t) - t / 2;
        most = most.max(((x - m) / t).unsigned_abs());
        m as i64
    });
    (values.collect(), most)
}
fn inverse(a: u128, q: u128) -> u128 {
    let (mut r, mut b, mut e) = (1, a, q - 2);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    r
}

/// A committee's key, with everything that no one knows in truth.
pub struct Committee {
    pub shape: KeyShape,
    pub kid: [u8; 32],
    /// `seed_{A,kid}` by rank.
    pub seeds: Vec<[u8; 32]>,
    pub pk: PublicKey,
    pub s: Vec<i32>,
}
pub fn committee(set: Set, subsets: u32, dmax: u32) -> Committee {
    let shape = KeyShape::threshold(set, subsets, dmax).unwrap();
    let kid = seed("a key", subsets);
    let seeds: Vec<_> = (0..subsets).map(|r| key_seed(&seed("a subset", r), &kid)).collect();
    let parts: Vec<_> = seeds.iter().map(|s| bgv_part(&shape, &kid, s).unwrap()).collect();
    let mut s = vec![0i32; params(set).n];
    for k in &seeds {
        s.iter_mut().zip(subset_secret(set, k).0).for_each(|(s, x)| *s += x as i32);
    }
    Committee { shape, kid, pk: bgv_public(&shape, &kid, &parts).unwrap(), seeds, s }
}
impl Committee {
    pub fn shares(&self, ct: &Ciphertext, j: &[u16]) -> Result<Vec<Vec<u32>>, chronolog_he::HeError> {
        self.seeds.iter().map(|k| share(&self.shape, ct, k, j)).collect()
    }
    pub fn open(&self, ct: &Ciphertext, j: &[u16]) -> Vec<i32> {
        let shares = self.shares(ct, j).unwrap();
        combine(ct, j, &shares.iter().map(|s| &s[..]).collect::<Vec<_>>()).unwrap()
    }
}

/// A ciphertext whose noise is `v` in every coefficient and no more: c1 is uniform and c0 = m + t·v − c1·s.
pub fn with_noise(pk: &PublicKey, s: &[i32], level: u8, m: &[i32], v: i128) -> Ciphertext {
    let (set, t) = (pk.set(), pk.t());
    let c1 = Poly::uniform(set, level, |i| xof("any", &[i]));
    let mut s = Poly::lift(set, level, s);
    ntt(&mut s);
    s.negate();
    let mut c0 = Poly::zero(set, level, false);
    for (q, r) in c0.parts_mut() {
        r.iter_mut().enumerate().for_each(|(j, r)| *r = q.reduce_i128(m.get(j).copied().unwrap_or(0) as i128 + t as i128 * v));
    }
    ntt(&mut c0);
    c0.add_product(&c1, &s);
    Ciphertext { set, t, s: pk.s(), kid: *pk.kid(), level, nu: Nu(v.unsigned_abs()), c0, c1 }
}
