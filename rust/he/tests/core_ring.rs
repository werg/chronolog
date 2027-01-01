//! The ring against its definition in docs/HOMOMORPHIC.md §4.4.

use chronolog_he::hash::xof;
use chronolog_he::params::{params, Set};
use chronolog_he::ring::*;
use chronolog_he::sample::uniform_ntt;

const SETS: [Set; 3] = [Set::L10, Set::B12, Set::B13];

fn pow(mut b: u64, mut e: u64, q: u64) -> u64 {
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    r
}
fn random(set: Set, level: u8, ntt: bool, seed: u8) -> Poly {
    let mut p = Poly::uniform(set, level, |i| xof("test", &[seed, i]));
    p.ntt = ntt;
    p
}

#[test]
fn constants_are_those_of_the_text() {
    for set in SETS {
        let p = params(set);
        assert_eq!(primes(set) as usize, p.q.len() + p.p.is_some() as usize);
        for (i, q) in p.q.iter().copied().chain(p.p).enumerate() {
            assert_eq!(modulus(set, i).q, q);
            assert_eq!((q - 1) as usize % (2 * p.n), 0);
            let first = (2..).find(|x| pow(*x, p.n as u64, q as u64) == q as u64 - 1).unwrap();
            assert_eq!(first, p.psi[i] as u64);
        }
    }
}

#[test]
fn transform_is_the_sum_it_is_defined_as() {
    for set in SETS {
        let (n, log) = (params(set).n, params(set).n.trailing_zeros());
        let a = random(set, primes(set), false, 1);
        let mut b = a.clone();
        ntt(&mut b);
        for i in 0..primes(set) as usize {
            let q = modulus(set, i).q as u64;
            for k in [0, 1, 2, 3, n / 2, n / 2 + 1, n - 2, n - 1, 77, 500] {
                let brv = (k as u32).reverse_bits() >> (32 - log);
                let x = pow(params(set).psi[i] as u64, 2 * brv as u64 + 1, q);
                let sum = a.part(i).iter().rev().fold(0, |s, c| (s * x + *c as u64) % q);
                assert_eq!(b.part(i)[k] as u64, sum, "{set:?}, prime {i}, {k}");
            }
        }
        intt(&mut b);
        assert_eq!(a, b);
    }
}

/// All residues at their largest: whatever could run over does here.
#[test]
fn extremes_stay_in_range() {
    for set in SETS {
        let mut a = Poly::zero(set, primes(set), false);
        a.parts_mut().for_each(|(m, r)| r.fill(m.q - 1));
        let before = a.clone();
        ntt(&mut a);
        assert!(a.parts().all(|(m, r)| r.iter().all(|x| *x < m.q)));
        intt(&mut a);
        assert_eq!(a, before);
        for (m, _) in before.parts() {
            let q = m.q as u64;
            for a in [0, 1, 2, q / 2, q / 2 + 1, q - 2, q - 1] {
                for b in [0, 1, 2, q / 2, q - 2, q - 1] {
                    assert_eq!(m.mul(a as u32, b as u32) as u64, a * b % q);
                    assert_eq!(m.add(a as u32, b as u32) as u64, (a + b) % q);
                    assert_eq!(m.sub(a as u32, b as u32) as u64, (a + q - b) % q);
                }
            }
            let top = (1u64 << (2 * m.bits)) - 1;
            for x in (0..1000).map(|i| top - i).chain((1..1000).map(|i| ((1 << m.bits) - i) * q - 1)) {
                assert_eq!(m.reduce(x) as u64, x % q);
            }
            let edge = 1i64 << (2 * m.bits - 2);
            for x in [-edge, -1, 0, 1, edge, q as i64, -(q as i64)] {
                assert_eq!(m.reduce_i64(x) as i64, x.rem_euclid(q as i64));
            }
            for x in [i128::MIN, i128::MIN + 1, -1, 0, 1, i128::MAX, -(1 << 100), (1 << 100) + 12345] {
                assert_eq!(m.reduce_i128(x) as i128, x.rem_euclid(q as i128));
            }
            assert_eq!(m.reduce_u128(u128::MAX) as u128, u128::MAX % q as u128);
            assert_eq!(m.center((q / 2) as u32) as i64, (q / 2) as i64);
            assert_eq!(m.center((q / 2) as u32 + 1) as i64, -((q / 2) as i64));
            assert_eq!(m.center(0), 0);
            assert_eq!(m.center(m.q - 1), -1);
            assert_eq!(m.mul(m.inv(12345), 12345), 1);
        }
    }
}

#[test]
fn products_are_negacyclic() {
    for set in SETS {
        let n = params(set).n;
        let a = random(set, primes(set), false, 2);
        // Few terms, one of them the last, so that it wraps
        let terms: [(usize, i64); 4] = [(0, 3), (5, -1), (n / 2, 21), (n - 1, -32768)];
        let mut coeffs = vec![0i64; n];
        terms.iter().for_each(|(at, c)| coeffs[*at] = *c);
        let (mut x, mut y) = (a.clone(), Poly::lift(set, primes(set), &coeffs));
        ntt(&mut x);
        ntt(&mut y);
        let mut z = pointwise(&x, &y);
        let mut twice = z.clone();
        twice.add_product(&x, &y);
        assert_eq!(twice, add(&z, &z));
        intt(&mut z);
        for i in 0..primes(set) as usize {
            let q = modulus(set, i).q as i64;
            for k in 0..n {
                let sum: i64 = terms.iter().map(|(at, c)| {
                    let v = a.part(i)[(k + n - at) % n] as i64 * c % q;
                    if *at > k { -v } else { v }
                }).sum();
                assert_eq!(z.part(i)[k] as i64, sum.rem_euclid(q));
            }
        }
    }
}

#[test]
fn sums_and_scales() {
    for set in SETS {
        let (a, b) = (random(set, primes(set), true, 3), random(set, primes(set), true, 4));
        assert_eq!(sub(&add(&a, &b), &b), a);
        let mut minus = a.clone();
        minus.negate();
        assert_eq!(add(&a, &minus), Poly::zero(set, primes(set), true));
        let mut three = a.clone();
        three.scale(-3);
        assert_eq!(add(&add(&add(&three, &a), &a), &a), Poly::zero(set, primes(set), true));
        assert_eq!(a.truncated(1).r, a.part(0));
    }
}

#[test]
fn packing_has_one_spelling() {
    assert_eq!(pack_words(67104769, &[1, 2, 3, 67104768]).len(), 13);
    assert_eq!(pack_words(67104769, &[1, 1])[..7], [1, 0, 0, 4, 0, 0, 0]);
    assert_eq!([packed_len(Set::L10, 1), packed_len(Set::B12, 4), packed_len(Set::B13, 5), packed_len(Set::B13, 6)], [3328, 53248, 153600, 185344]);
    for set in SETS {
        for level in 1..=primes(set) {
            let a = random(set, level, true, 5);
            let b = pack(&a);
            assert_eq!(b.len(), packed_len(set, level));
            assert_eq!(unpack(set, level, true, &b).unwrap(), a);
            assert!(unpack(set, level, true, &b[1..]).is_err());
            let full = vec![0xff; b.len()];
            assert!(unpack(set, level, true, &full).is_err());
        }
        assert!(unpack(set, 0, true, &[]).is_err());
        assert!(unpack(set, primes(set) + 1, true, &[]).is_err());
    }
    let q = 67104769;
    assert!(unpack_words(q, 4, &pack_words(q, &[q, 0, 0, 0])).is_err());
    assert!(unpack_words(q, 4, &pack_words(q, &[0, 0, 0, q - 1])).is_ok());
    // One value leaves six bits over, which must be zero
    assert!(unpack_words(q, 1, &[1, 0, 0, 0]).is_ok());
    assert!(unpack_words(q, 1, &[1, 0, 0, 4]).is_err());
}

#[test]
fn uniform_reads_the_stream_as_told() {
    let got = uniform_ntt(Set::B12, 1, &mut xof("test", b"u"));
    let (q, mut x) = (modulus(Set::B12, 1).q, xof("test", b"u"));
    let mut want = vec![];
    while want.len() < 4096 {
        let v = u32::from_le_bytes(x.take()) & ((1 << 26) - 1);
        if v < q {
            want.push(v);
        }
    }
    assert_eq!(got, want);
}
