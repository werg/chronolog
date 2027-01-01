//! B13: the relinearisation key in two rounds, products, and the way down to the level of decryption (docs/HOMOMORPHIC.md §8.5).

mod bgv_common;
use bgv_common::*;
use chronolog_he::bgv::*;
use chronolog_he::codec::Record;
use chronolog_he::params::Set;
use chronolog_he::rkg::*;
use chronolog_he::HeError;

const N: usize = 8192;

fn relin(c: &Committee) -> RelinKey {
    let ones: Vec<_> = c.seeds.iter().map(|k| rkg_round1(&c.kid, k)).collect();
    let sum = rkg_sum1(&ones).unwrap();
    let twos: Vec<_> = c.seeds.iter().map(|k| rkg_round2(&c.kid, k, &sum).unwrap()).collect();
    rkg_finish(&sum, &twos).unwrap()
}

#[test]
fn products_at_every_level_with_the_worst_plaintexts() {
    let (sk, pk) = single_keygen(Set::B13, T16, &seed("products", 0)).unwrap();
    let rlk = rkg_single(&sk).unwrap();
    let mut x = stream("factors");
    // Coefficient 0 of a product is a_0·b_0 − Σ a_i·b_{N−i}: with these signs all its terms add up
    let mut aligned = vec![HIGH; N];
    aligned[0] = LOW;
    let pairs = [
        (vec![LOW; N], vec![LOW; N]),
        (vec![HIGH; N], vec![LOW; N]),
        (vec![LOW; N], aligned),
        (random(N, LOW, HIGH, &mut x), random(N, LOW, HIGH, &mut x)),
        (vec![3, 1, 4], vec![2, 7, 1]),
    ];
    for (i, (a, b)) in pairs.iter().enumerate() {
        let (pa, pb) = (plain(Set::B13, a), plain(Set::B13, b));
        let want = product(&wide(pa.coeffs()), &wide(pb.coeffs()), T16);
        let mut ca = encrypt(&pk, &pa, &seed("left", i as u32)).unwrap();
        let mut cb = encrypt(&pk, &pb, &seed("right", i as u32)).unwrap();
        for level in (3..=5).rev() {
            assert_eq!(ca.level, level);
            let mut ab = mul(&ca, &cb, &rlk).unwrap();
            loop {
                let (values, noise) = decrypt_single(&sk, &ab).unwrap();
                assert!(values == want, "pair {i}, made at level {level}, at {}", ab.level);
                assert!(noise <= ab.nu.0, "pair {i}: {noise} above {}", ab.nu.0);
                if ab.level == 3 {
                    break;
                }
                ab = mod_switch(&ab, 1).unwrap();
            }
            if level > 3 {
                (ca, cb) = (mod_switch(&ca, 1).unwrap(), mod_switch(&cb, 1).unwrap());
            }
        }
    }
}

#[test]
fn a_committee_opens_a_sum_of_products() {
    let c = committee(Set::B13, 4, 256);
    let rlk = relin(&c);
    assert!(rlk == relin(&c), "the same seeds gave another key");
    let mut x = stream("vectors");
    let (mut sum, mut want): (Option<Ciphertext>, _) = (None, vec![0i64; N]);
    for i in 0..3 {
        let (a, b) = (random(N, LOW, HIGH, &mut x), random(N, LOW, HIGH, &mut x));
        let enc = |m: &[i32], who| encrypt(&c.pk, &plain(Set::B13, m), &seed(who, i)).unwrap();
        let ab = mul(&enc(&a, "left"), &enc(&b, "right"), &rlk).unwrap();
        sum = Some(sum.map_or(ab.clone(), |s| add(&s, &ab).unwrap()));
        want = wrapped(want.iter().zip(product(&wide(&a), &wide(&b), T16)).map(|(x, y)| x + y), T16);
    }
    let sum = sum.unwrap();
    let at = mod_switch(&sum, 2).unwrap();
    let (values, noise) = measure(&at, &c.s);
    assert!(values == want && noise <= at.nu.0);
    let j = [0, 17, 8191];
    assert_eq!(c.open(&at, &j), j.map(|j| want[j as usize] as i32));
    // Not before it is at its level
    assert_eq!(c.shares(&sum, &j), Err(HeError::Level));
}

/// §8.7: a second multiplication does not fit. At the top level the modulus alone would allow any bound that 128 bits hold.
#[test]
fn a_second_multiplication_is_refused() {
    let (sk, pk) = single_keygen(Set::B13, T16, &seed("twice", 0)).unwrap();
    let rlk = rkg_single(&sk).unwrap();
    let a = encrypt(&pk, &plain(Set::B13, &[2]), &seed("coins", 0)).unwrap();
    let mut square = mul(&a, &a, &rlk).unwrap();
    assert_eq!(mul(&square, &square, &rlk), Err(HeError::Bound));
    square = mod_switch(&square, 1).unwrap();
    assert!(mul(&square, &square, &rlk).is_err() || decrypt_single(&sk, &mul(&square, &square, &rlk).unwrap()).unwrap().0[0] == 16);
}

#[test]
fn what_has_no_product() {
    let (sk, pk) = single_keygen(Set::B13, T16, &seed("one", 0)).unwrap();
    let (other, _) = single_keygen(Set::B13, T16, &seed("other", 0)).unwrap();
    let a = encrypt(&pk, &plain(Set::B13, &[2]), &seed("coins", 0)).unwrap();
    assert_eq!(mul(&a, &a, &rkg_single(&other).unwrap()), Err(HeError::Set));
    let rlk = rkg_single(&sk).unwrap();
    assert_eq!(mul(&a, &mod_switch(&a, 1).unwrap(), &rlk), Err(HeError::Level));
    let (small, small_pk) = single_keygen(Set::B12, T16, &seed("small", 0)).unwrap();
    let b = encrypt(&small_pk, &plain(Set::B12, &[2]), &seed("coins", 0)).unwrap();
    assert_eq!(mul(&b, &b, &rlk), Err(HeError::Set));
    assert!(rkg_single(&small).is_err());
}

#[test]
fn messages_of_both_rounds_go_through_content() {
    let (kid, key) = (seed("kid", 0), seed("sigma", 0));
    let one = rkg_round1(&kid, &key);
    let bytes = one.to_bytes();
    assert_eq!(bytes.len(), 1_853_440);
    assert!(Rkg1::from_bytes(&kid, &bytes).unwrap() == one);
    assert!(Rkg1::from_bytes(&kid, &bytes[1..]).is_err());
    assert_ne!(one.digest(0), one.digest(1));
    assert_eq!(one.sum_digest(), chronolog_he::hash::h("rkg-sum", &bytes));
    assert!(rkg_round2(&seed("kid", 1), &key, &one).is_err());
    assert!(rkg_sum1(&[]).is_err() && rkg_sum1(&[one.clone(), rkg_round1(&seed("kid", 1), &key)]).is_err());
    let two = rkg_round2(&kid, &key, &one).unwrap();
    assert!(Rkg2::from_bytes(&kid, &two.to_bytes()).unwrap() == two);
    let rlk = rkg_finish(&one, &[two]).unwrap();
    assert!(RelinKey::decode(&rlk.encode()).unwrap() == rlk);
    assert_eq!(rlk.id(), chronolog_he::hash::h("rlk", &rlk.encode()));
}
