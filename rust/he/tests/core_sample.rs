//! Hashes, samplers and subsets (docs/HOMOMORPHIC.md §4.2, §4.3, §5.2).

use chronolog_he::committee::{Committee, MAX_SUBSETS};
use chronolog_he::hash::*;
use chronolog_he::params::{params, Set};
use chronolog_he::sample::*;

#[test]
fn hashes_are_blake3_under_the_tag() {
    let key = *blake3::hash(b"chronolog/he/v1/eid").as_bytes();
    assert_eq!(h("eid", b"abc"), *blake3::keyed_hash(&key, b"abc").as_bytes());
    let k = [7; 32];
    assert_eq!(prf(&k, "eid", b"abc"), *blake3::keyed_hash(&k, &[&key[..], b"abc"].concat()).as_bytes());
    // The first 32 bytes of a stream are the hash, and how it is read changes nothing
    assert_eq!(xof("eid", b"abc").take::<32>(), h("eid", b"abc"));
    assert_eq!(prf_xof(&k, "eid", b"abc").take::<32>(), prf(&k, "eid", b"abc"));
    let (mut whole, mut pieces) = ([0; 5000], vec![]);
    xof("eid", b"x").fill(&mut whole);
    let mut x = xof("eid", b"x");
    while pieces.len() < 4990 {
        pieces.extend(x.take::<7>());
    }
    assert_eq!(pieces, whole[..pieces.len()]);
}

#[test]
fn ternary_by_its_rule() {
    for n in [1, 3, 1024, 4096] {
        let (got, mut x) = (ternary(n, &mut xof("test", b"t")), xof("test", b"t"));
        let mut want = vec![];
        while want.len() < n {
            let [b] = x.take();
            if b < 243 {
                (0..5).for_each(|k| want.push((b / 3u8.pow(k) % 3) as i8 - 1));
            }
        }
        assert_eq!(got, want[..n]);
    }
}

#[test]
fn cbd_by_its_rule() {
    let (got, mut x) = (cbd21(5000, &mut xof("test", b"c")), xof("test", b"c"));
    let mut squares = 0;
    for v in got {
        let b: [u8; 6] = x.take();
        let bit = |i: usize| (b[i / 8] >> (i % 8) & 1) as i8;
        assert_eq!(v, (0..21).map(bit).sum::<i8>() - (21..42).map(bit).sum::<i8>());
        squares += v as i64 * v as i64;
    }
    assert!((9 * 5000..12 * 5000).contains(&squares), "variance 10.5: {squares}");
}

#[test]
fn smudge_by_its_rule() {
    for bits in [0, 6, 7, 8, 63, 64, 88, 126] {
        let (mut a, mut b) = (xof("test", b"s"), xof("test", b"s"));
        for _ in 0..200 {
            let got = smudge(bits, &mut a);
            let mut le = [0; 16];
            b.fill(&mut le[..(bits as usize + 8) / 8]);
            let low = u128::from_le_bytes(le) % (1 << (bits + 1));
            assert_eq!(got, low as i128 - (1i128 << bits));
            assert!((-(1i128 << bits)..1i128 << bits).contains(&got));
        }
    }
}

#[test]
fn secrets_keep_their_caps() {
    for set in [Set::L10, Set::B12, Set::B13] {
        let p = params(set);
        for i in 0..20 {
            let (s, e) = subset_secret(set, &[i; 32]);
            assert_eq!((s.len(), e.len()), (p.n, p.n));
            assert!(norm1(&s) <= p.l_s && s.iter().all(|x| x.abs() <= 1));
            assert!(norm1(&e) <= p.l_e && e.iter().all(|x| x.abs() <= 21));
        }
        // The first draw is the one of c = 0
        let k = [3; 32];
        assert_eq!(subset_secret(set, &k).0, ternary(p.n, &mut prf_xof(&k, "sk-s", &[0; 4])));
    }
    assert_eq!(norm1(&[-21, 21, 0, -1]), 43);
}

#[test]
fn subsets_go_in_order() {
    for (n, f, s, each) in [(4, 1, 4, 3), (7, 2, 21, 15), (10, 3, 120, 84), (13, 4, 715, 495)] {
        let c = Committee::new(n, f).unwrap();
        assert_eq!(c.subsets(), s);
        let out: Vec<Vec<u8>> = (0..s).map(|r| {
            let members = c.members(r);
            assert_eq!(members.len(), 2 * f as usize + 1);
            assert!(members.is_sorted());
            (0..n).filter(|x| !members.contains(x)).collect()
        }).collect();
        assert!(out.windows(2).all(|w| w[0] < w[1]), "the left out are in lexicographic order");
        for seat in 0..n {
            let ranks = c.ranks_of(seat);
            assert_eq!(ranks.len(), each);
            assert!(ranks.iter().all(|r| c.members(*r).contains(&seat)));
        }
        assert!(c.ranks_of(n).is_empty());
        for r in 0..s {
            let m = c.members(r);
            let first = c.first_dealer(r);
            assert_eq!(first, m[r as usize % m.len()]);
            assert_eq!(c.dealer(r, &[]), Some(first));
            assert_eq!(c.dealer(r, &[first]), Some(m[(r as usize + 1) % m.len()]));
            assert_eq!(c.dealer(r, &m), None);
        }
    }
    assert_eq!(MAX_SUBSETS, 715);
    for (n, f) in [(1, 0), (5, 1), (16, 5), (4, 2), (2, 86), (0, 0)] {
        assert!(Committee::new(n, f).is_err());
    }
}
