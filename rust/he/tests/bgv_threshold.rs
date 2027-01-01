//! Keys of committees: shares, combining, smudging and what is refused (docs/HOMOMORPHIC.md §8.3, §8.6, §16.4).

mod bgv_common;
use bgv_common::*;
use chronolog_he::bgv::*;
use chronolog_he::params::Set;
use chronolog_he::HeError;

const J: [u16; 5] = [0, 1, 7, 2048, 4095];

fn picked(v: &[i64]) -> Vec<i32> {
    J.iter().map(|j| v[*j as usize] as i32).collect()
}

/// The table of §8.7.
#[test]
fn capacity_is_what_the_text_says() {
    let table: [(u32, [u128; 4]); 5] =
        [(16, [3_715_746, 176_950, 3_870, 162]), (64, [928_936, 44_237, 967, 40]), (256, [232_234, 11_059, 241, 10]), (1024, [58_058, 2_764, 60, 2]), (4096, [14_514, 691, 15, 0])];
    for (dmax, row) in table {
        for (s, count) in [4, 21, 120, 715].into_iter().zip(row) {
            let shape = KeyShape::threshold(Set::B12, s, dmax).unwrap();
            assert_eq!(nu_max(&shape).0 / (nu_fresh(Set::B12, s).0 + 1), count, "{shape:?}");
        }
    }
    // Whether one fresh ciphertext could be decrypted at all
    let possible = |set, s, dmax| chronolog_he::bgv::possible(&KeyShape::threshold(set, s, dmax).unwrap());
    assert!(possible(Set::B12, 715, 1024) && !possible(Set::B12, 715, 4096));
    assert!(possible(Set::B13, 120, 16) && !possible(Set::B12, 715, 1 << 24));
    assert_eq!([1, 2, 3, 16, 17].map(|d| kappa(d).unwrap()), [40, 41, 42, 44, 45]);
    assert!(kappa(0).is_err() && KeyShape::threshold(Set::B12, 4, (1 << 24) + 1).is_err() && KeyShape::threshold(Set::B12, 5, 16).is_err());
}

#[test]
fn shares_of_four_and_of_seven_seats_combine() {
    for subsets in [4, 21] {
        let c = committee(Set::B12, subsets, 256);
        let mut x = stream("messages");
        let messages = [vec![LOW; 4096], vec![HIGH; 4096], vec![LOW; 4096], random(4096, LOW, HIGH, &mut x), random(4096, LOW, HIGH, &mut x)];
        let mut sum: Option<Ciphertext> = None;
        for (i, m) in messages.iter().enumerate() {
            let ct = encrypt(&c.pk, &plain(Set::B12, m), &seed("vote", i as u32)).unwrap();
            let (values, noise) = measure(&ct, &c.s);
            assert!(values == wide(m) && noise <= ct.nu.0);
            sum = Some(sum.map_or(ct.clone(), |s| add(&s, &ct).unwrap()));
        }
        let sum = mul_scalar(&sum.unwrap(), -3).unwrap();
        let want = wrapped((0..4096).map(|j| messages.iter().map(|m| m[j] as i64).sum::<i64>() * -3), T16);
        let (values, noise) = measure(&sum, &c.s);
        assert!(values == want && noise <= sum.nu.0 && sum.nu <= nu_max(&c.shape));
        assert_eq!(c.open(&sum, &J), picked(&want));

        // The order of the subsets does not matter, and no subset can be left out
        let shares = c.shares(&sum, &J).unwrap();
        let mut of: Vec<&[u32]> = shares.iter().map(|s| &s[..]).collect();
        of.reverse();
        assert_eq!(combine(&sum, &J, &of).unwrap(), picked(&want));
        assert_eq!(combine(&sum, &J, &of[1..]), Err(HeError::Committee));
    }
}

/// The largest noise a share is given for, together with the smudging of every subset, still decrypts.
#[test]
fn right_at_the_largest_noise() {
    for (subsets, dmax) in [(4, 16), (4, 4096), (21, 1), (21, 1024)] {
        let c = committee(Set::B12, subsets, dmax);
        let most = nu_max(&c.shape).0 as i128;
        for (m, v) in [(LOW, -most), (HIGH, most), (LOW, most), (HIGH, -most)] {
            let ct = with_noise(&c.pk, &c.s, 4, &[m; 4096], v);
            assert_eq!(c.open(&ct, &J), [m; 5]);
        }
        let over = with_noise(&c.pk, &c.s, 4, &[], most + 1);
        assert_eq!(c.shares(&over, &J), Err(HeError::Bound));
    }
}

/// Every noise from 0 to ν_max gives a share, and the smudging is of the width that §8.6 says: no value is beyond it.
#[test]
fn smudging_is_as_wide_as_it_should_be() {
    use chronolog_he::ring::{intt, modulus, ntt, Poly};
    let c = committee(Set::B12, 4, 16);
    let ct = encrypt(&c.pk, &plain(Set::B12, &[5]), &seed("smudged", 0)).unwrap();
    let all: Vec<u16> = (0..4096).collect();
    let got = share(&c.shape, &ct, &c.seeds[0], &all).unwrap();
    let mut s = Poly::lift(Set::B12, 4, &chronolog_he::sample::subset_secret(Set::B12, &c.seeds[0]).0);
    ntt(&mut s);
    let mut bare = chronolog_he::ring::pointwise(&ct.c1, &s);
    intt(&mut bare);
    // share − c1·s_A = t·E, and E is put together from its residues
    let q: Vec<u128> = (0..4).map(|i| modulus(Set::B12, i).q as u128).collect();
    let product: u128 = q.iter().product();
    let bits = smudge_bits(&c.shape);
    assert_eq!(bits, 44 + (128 - nu_max(&c.shape).0.leading_zeros()));
    let mut largest = 0;
    for j in 0..4096 {
        let x = (0..4).fold(0u128, |x, i| {
            let m = modulus(Set::B12, i);
            let e = m.mul(m.sub(got[i * 4096 + j], bare.r[i * 4096 + j]), m.inv(m.reduce(T16)));
            let hat = product / q[i];
            (x + hat * m.mul(e, m.inv(m.reduce_u128(hat))) as u128) % product
        });
        let e = x.min(product - x);
        assert!(e <= 1 << bits);
        largest = largest.max(e);
    }
    assert!(largest > 1 << (bits - 1), "4,096 draws that all lie in the inner half");
}

/// §16.4: asked twice gives the same bytes, whatever else is asked with it; another ciphertext gives other noise.
#[test]
fn the_same_question_has_the_same_answer() {
    let c = committee(Set::B12, 4, 16);
    let again = committee(Set::B12, 4, 16);
    assert!(c.pk == again.pk);
    let ct = encrypt(&c.pk, &plain(Set::B12, &[9]), &seed("vote", 0)).unwrap();
    assert!(ct == encrypt(&again.pk, &plain(Set::B12, &[9]), &seed("vote", 0)).unwrap());
    let one = share(&c.shape, &ct, &c.seeds[1], &J).unwrap();
    assert_eq!(one, share(&c.shape, &ct, &c.seeds[1], &J).unwrap());
    let alone = share(&c.shape, &ct, &c.seeds[1], &J[1..2]).unwrap();
    assert_eq!(alone, (0..4).map(|i| one[i * J.len() + 1]).collect::<Vec<_>>());
    let shifted = add_plain(&ct, &plain(Set::B12, &[1])).unwrap();
    // c1 is the same, so what differs is the smudging
    assert!(share(&c.shape, &shifted, &c.seeds[1], &J).unwrap().iter().zip(&one).all(|(a, b)| a != b));
}

#[test]
fn what_no_share_is_given_for() {
    let c = committee(Set::B12, 4, 16);
    let ct = encrypt(&c.pk, &plain(Set::B12, &[1]), &seed("vote", 0)).unwrap();
    let ask = |ct: &Ciphertext, j: &[u16]| share(&c.shape, ct, &c.seeds[0], j);
    assert_eq!(ask(&mod_switch(&ct, 1).unwrap(), &J), Err(HeError::Level));
    for j in [&[][..], &[1, 1], &[2, 1], &[4096]] {
        assert_eq!(ask(&ct, j), Err(HeError::Job));
    }
    let single = KeyShape::single(Set::B12, T16).unwrap();
    assert_eq!(share(&single, &ct, &c.seeds[0], &J), Err(HeError::Set));
    let seven = KeyShape::threshold(Set::B12, 21, 16).unwrap();
    assert_eq!(share(&seven, &ct, &c.seeds[0], &J), Err(HeError::Set));
    // A person's key has nobody who smudges
    let (_, pk) = single_keygen(Set::B12, T16, &seed("person", 0)).unwrap();
    let own = encrypt(&pk, &plain(Set::B12, &[1]), &seed("vote", 0)).unwrap();
    assert_eq!(share(&single, &own, &seed("person", 0), &J), Err(HeError::Set));

    let shares = c.shares(&ct, &J).unwrap();
    let mut short: Vec<&[u32]> = shares.iter().map(|s| &s[..]).collect();
    short[2] = &shares[2][1..];
    assert_eq!(combine(&ct, &J, &short), Err(HeError::NotCanonical));
    let wrong = vec![u32::MAX; shares[2].len()];
    short[2] = &wrong;
    assert_eq!(combine(&ct, &J, &short), Err(HeError::NotCanonical));
    assert!(bgv_public(&c.shape, &c.kid, &[]).is_err());
}

/// §2.3: what (0, 1) does to a tally that lets it in. `bgv_jobs.rs` shows that it is left out.
#[test]
fn a_crafted_ciphertext_would_show_the_key() {
    use chronolog_he::ring::{ntt, Poly};
    let c = committee(Set::B12, 4, 4096);
    let honest = encrypt(&c.pk, &plain(Set::B12, &[3; 4096]), &seed("vote", 0)).unwrap();
    let mut one = Poly::lift(Set::B12, 4, &[1]);
    ntt(&mut one);
    let crafted = Ciphertext { c0: Poly::zero(Set::B12, 4, true), c1: one, ..honest.clone() };
    let all: Vec<u16> = (0..4096).collect();
    let tally = c.open(&add(&honest, &crafted).unwrap(), &all);
    assert!(tally.iter().zip(&c.s).all(|(v, s)| v - 3 == *s));
}
