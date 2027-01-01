//! Every operation on a person's own key: right values, and noise that is never above the bound (docs/HOMOMORPHIC.md §8, §16.2).

mod bgv_common;
use bgv_common::*;
use chronolog_he::bgv::*;
use chronolog_he::params::{params, Set};
use chronolog_he::ring::{ntt, Poly};
use chronolog_he::sample::subset_secret;
use chronolog_he::HeError;

fn secret(sk: &SecretKey) -> Vec<i32> {
    subset_secret(sk.shape().set, sk.sigma()).0.iter().map(|x| *x as i32).collect()
}
/// Decrypts both ways, and holds values and noise against the model.
fn check(sk: &SecretKey, ct: &Ciphertext, want: &[i64], what: &str) {
    let (values, noise) = decrypt_single(sk, ct).unwrap();
    assert!(values == want, "{what}: wrong values");
    assert!(noise <= ct.nu.0, "{what}: noise {noise} above the bound {}", ct.nu.0);
    if ct.level <= 4 {
        assert!(measure(ct, &secret(sk)) == (values, noise), "{what}: the two decryptions differ");
    }
}

#[test]
fn fresh_noise_is_what_the_text_says() {
    for (s, nu) in [(1, 73_992), (4, 295_905), (21, 1_553_412), (120, 8_876_541), (715, 52_889_286)] {
        assert_eq!(nu_fresh(Set::B12, s), Nu(nu));
    }
}

#[test]
fn each_operation_at_the_worst_plaintexts() {
    for (set, t) in [(Set::B12, T16), (Set::B12, 1 << 24), (Set::B12, 1 << 32), (Set::B13, T16)] {
        let (sk, pk) = single_keygen(set, t, &seed("worst", 0)).unwrap();
        let n = params(set).n;
        let (low, high) = (-((t / 2) as i64) as i32, ((t / 2) - 1) as i32);
        let edges = [vec![low; n], vec![high; n], (0..n).map(|i| if i % 2 == 0 { low } else { high }).collect::<Vec<_>>()];
        let cts: Vec<_> = edges.iter().enumerate().map(|(i, m)| encrypt(&pk, &Plaintext::new(set, t, m).unwrap(), &seed("coins", i as u32)).unwrap()).collect();
        for (a, x) in cts.iter().zip(&edges) {
            check(&sk, a, &wide(x), "fresh");
            check(&sk, &neg(a).unwrap(), &wrapped(x.iter().map(|x| -(*x as i64)), t), "neg");
            for k in [0, 1, -1, 2, 32767, 32768, -32768] {
                check(&sk, &mul_scalar(a, k).unwrap(), &wrapped(x.iter().map(|x| *x as i64 * k as i64), t), "scalar");
            }
            for (b, y) in cts.iter().zip(&edges) {
                let both = |f: fn(i64, i64) -> i64| wrapped(x.iter().zip(y).map(|(x, y)| f(*x as i64, *y as i64)), t);
                check(&sk, &add(a, b).unwrap(), &both(|x, y| x + y), "add");
                check(&sk, &sub(a, b).unwrap(), &both(|x, y| x - y), "sub");
                let p = Plaintext::new(set, t, y).unwrap();
                check(&sk, &add_plain(a, &p).unwrap(), &both(|x, y| x + y), "add_plain");
            }
        }
    }
}

#[test]
fn plaintext_products_whose_terms_all_add_up() {
    let (sk, pk) = single_keygen(Set::B12, T16, &seed("aligned", 0)).unwrap();
    let n = params(Set::B12).n;
    // Coefficient 0 of p·m is p_0·m_0 − Σ p_i·m_{N−i}: every term positive
    let mut p = vec![HIGH; n];
    p[0] = LOW;
    for m in [vec![LOW; n], vec![HIGH; n]] {
        let a = encrypt(&pk, &plain(Set::B12, &m), &seed("coins", 0)).unwrap();
        for p in [p.clone(), vec![LOW; n], vec![HIGH; n], vec![LOW], vec![0; n]] {
            let p = plain(Set::B12, &p);
            check(&sk, &mul_plain(&a, &p).unwrap(), &product(&wide(p.coeffs()), &wide(&m), T16), "aligned product");
        }
    }
    // A plaintext with the signs of the noise itself, so that the noise of the product is the sum of its absolute values: the rule's ‖p‖_1·ν with the real ‖v‖_1
    let a = encrypt(&pk, &plain(Set::B12, &vec![LOW; n]), &seed("coins", 1)).unwrap();
    let signs: Vec<i32> = (0..n).map(|i| if i == 0 { 1 } else { -1 } * if secret(&sk)[(n - i) % n] < 0 { -1 } else { 1 }).collect();
    let p = plain(Set::B12, &signs);
    check(&sk, &mul_plain(&a, &p).unwrap(), &product(&wide(&signs), &vec![LOW as i64; n], T16), "signs of the secret");
}

/// The text had `ν` for `neg`. With noise 0 and m = −2^15 the noise of −m is 1.
#[test]
fn neg_costs_one() {
    let (sk, pk) = single_keygen(Set::B12, T16, &seed("neg", 0)).unwrap();
    let a = with_noise(&pk, &secret(&sk), 4, &[LOW; 4096], 0);
    assert_eq!(decrypt_single(&sk, &a).unwrap().1, 0);
    let minus = neg(&a).unwrap();
    assert_eq!(decrypt_single(&sk, &minus).unwrap(), (vec![LOW as i64; 4096], 1));
    assert_eq!(minus.nu, Nu(1));
}

#[test]
fn modulus_switching_at_every_level() {
    for set in [Set::B12, Set::B13] {
        let (sk, pk) = single_keygen(set, T16, &seed("switch", 0)).unwrap();
        for m in [vec![LOW; params(set).n], vec![HIGH; params(set).n]] {
            let a = encrypt(&pk, &plain(set, &m), &seed("coins", 0)).unwrap();
            let mut one_by_one = a.clone();
            for drop in 1..a.level {
                // Where the last primes leave no room for the rounding, the bound refuses and no wrong value comes out
                let (at_once, step) = (mod_switch(&a, drop), mod_switch(&one_by_one, 1));
                match step {
                    Ok(step) => {
                        check(&sk, &step, &wide(&m), "switched");
                        assert_eq!(at_once.unwrap(), step);
                        one_by_one = step;
                    }
                    Err(e) => {
                        assert_eq!((e, at_once), (HeError::Bound, Err(HeError::Bound)));
                        break;
                    }
                }
            }
            assert!(one_by_one.level < a.level);
            assert_eq!(mod_switch(&a, 0), Err(HeError::Level));
            assert_eq!(mod_switch(&a, a.level), Err(HeError::Level));
        }
    }
    // Needs every prime to be 1 modulo t
    let (_, pk) = single_keygen(Set::B12, 1 << 24, &seed("switch", 1)).unwrap();
    let a = encrypt(&pk, &Plaintext::new(Set::B12, 1 << 24, &[1]).unwrap(), &seed("coins", 0)).unwrap();
    assert_eq!(mod_switch(&a, 1), Err(HeError::Set));
}

/// Noise near the end of the range comes out right, and no operation goes past it.
#[test]
fn right_up_to_the_bound_and_refused_after_it() {
    let (sk, pk) = single_keygen(Set::B12, T16, &seed("edge", 0)).unwrap();
    for level in 1..=4 {
        let room = nu_room(Set::B12, level, T16);
        for (m, v) in [(LOW, room as i128), (HIGH, room as i128), (LOW, -(room as i128)), (HIGH, -(room as i128))] {
            let a = with_noise(&pk, &secret(&sk), level, &vec![m; 4096], v);
            check(&sk, &a, &vec![m as i64; 4096], "at the bound");
            assert_eq!(decrypt_single(&sk, &a).unwrap().1, room);
            assert_eq!(neg(&a), Err(HeError::Bound));
            assert_eq!(add(&a, &a), Err(HeError::Bound));
            assert_eq!(add_plain(&a, &plain(Set::B12, &[0])), Err(HeError::Bound));
            assert_eq!(mul_scalar(&a, 1), Err(HeError::Bound));
            assert_eq!(mul_plain(&a, &plain(Set::B12, &[1])), Err(HeError::Bound));
        }
        // One more and decryption may be wrong, so the ciphertext itself is refused
        let mut a = with_noise(&pk, &secret(&sk), level, &[], room as i128);
        a.nu.0 += 1;
        assert_eq!(a.check(), Err(HeError::Bound));
        assert_eq!(decrypt_single(&sk, &a), Err(HeError::Bound));
    }
}

/// At level 5 of B13 the modulus has 150 bits and allows noise up to 2^133. A bound that has stuck at 2^128 − 1 says nothing and is refused.
#[test]
fn a_saturated_bound_is_refused() {
    let (_, pk) = single_keygen(Set::B13, T16, &seed("saturated", 0)).unwrap();
    let mut a = encrypt(&pk, &plain(Set::B13, &[1]), &seed("coins", 0)).unwrap();
    assert_eq!(nu_room(Set::B13, 5, T16), u128::MAX - 1);
    a.nu = Nu(1 << 127);
    assert_eq!(add(&a, &a), Err(HeError::Bound));
    assert_eq!(mul_scalar(&a, 2), Err(HeError::Bound));
    a.nu = Nu(u128::MAX);
    assert_eq!(mod_switch(&a, 2), Err(HeError::Bound));
}

#[test]
fn random_circuits_stay_within_their_bounds() {
    for set in [Set::B12, Set::B13] {
        let (sk, pk) = single_keygen(set, T16, &seed("random", 0)).unwrap();
        let (n, mut x) = (params(set).n, stream("circuits"));
        let fresh = |i: u32, x: &mut _| {
            let m = match i % 4 {
                0 => vec![LOW; n],
                1 => vec![HIGH; n],
                _ => random(n, LOW, HIGH, x),
            };
            (encrypt(&pk, &plain(set, &m), &seed("step", i)).unwrap(), wide(&m))
        };
        let mut a = fresh(0, &mut x);
        for step in 1..120 {
            let b = fresh(step, &mut x);
            let k = random(1, LOW, 1 << 15, &mut x)[0] >> below(&mut x, 16);
            let next = match below(&mut x, 6) {
                0 => add(&a.0, &b.0).map(|c| (c, wrapped(a.1.iter().zip(&b.1).map(|(x, y)| x + y), T16))),
                1 => sub(&a.0, &b.0).map(|c| (c, wrapped(a.1.iter().zip(&b.1).map(|(x, y)| x - y), T16))),
                2 => neg(&a.0).map(|c| (c, wrapped(a.1.iter().map(|x| -x), T16))),
                3 => mul_scalar(&a.0, k).map(|c| (c, wrapped(a.1.iter().map(|x| x * k as i64), T16))),
                4 => {
                    let p = random(40, -9, 9, &mut x);
                    let p = plain(set, &p);
                    mul_plain(&a.0, &p).map(|c| (c, product(&wide(p.coeffs()), &a.1, T16)))
                }
                _ => {
                    let p = plain(set, &random(n, LOW, HIGH, &mut x));
                    add_plain(&a.0, &p).map(|c| (c, wrapped(a.1.iter().zip(wide(p.coeffs())).map(|(x, y)| x + y), T16)))
                }
            };
            a = match next {
                Ok(next) => {
                    check(&sk, &next.0, &next.1, "random step");
                    next
                }
                Err(e) => {
                    assert_eq!(e, HeError::Bound);
                    b
                }
            };
        }
    }
}

#[test]
fn what_does_not_go_together_is_refused() {
    let (sk, pk) = single_keygen(Set::B12, T16, &seed("one", 0)).unwrap();
    let (other_sk, other) = single_keygen(Set::B12, T16, &seed("other", 0)).unwrap();
    let (a, b) = (encrypt(&pk, &plain(Set::B12, &[1]), &seed("coins", 0)).unwrap(), encrypt(&other, &plain(Set::B12, &[1]), &seed("coins", 0)).unwrap());
    assert_eq!(add(&a, &b), Err(HeError::Set));
    assert_eq!(decrypt_single(&other_sk, &a), Err(HeError::Set));
    assert_eq!(add(&a, &mod_switch(&a, 1).unwrap()), Err(HeError::Level));
    assert_eq!(mul_scalar(&a, 32769), Err(HeError::NotCanonical));
    assert_eq!(encrypt(&pk, &plain(Set::B13, &[1]), &seed("coins", 0)), Err(HeError::Set));
    assert_eq!(encrypt(&pk, &Plaintext::new(Set::B12, 1 << 24, &[1]).unwrap(), &seed("coins", 0)), Err(HeError::Set));
    assert_eq!(Plaintext::new(Set::B12, T16, &[1 << 15]), Err(HeError::NotCanonical));
    assert_eq!(Plaintext::new(Set::B12, T16, &[LOW - 1]), Err(HeError::NotCanonical));
    assert_eq!(Plaintext::new(Set::B12, T16, &[0; 4097]), Err(HeError::NotCanonical));
    assert!(KeyShape::single(Set::B13, 1 << 24).is_err() && KeyShape::single(Set::L10, T16).is_err());
    drop(sk);
}

/// §8.9 and §16.4: one seed may serve for two plaintext moduli and for two sets, since both are in `σ`. Without that the difference of two public keys
/// would be (t' − t)·e, which is the error, and then the secret.
#[test]
fn one_seed_for_two_moduli_or_sets_is_as_good_as_two() {
    let seed = seed("twice", 0);
    let (a, pk) = single_keygen(Set::B12, T16, &seed).unwrap();
    for (set, t) in [(Set::B12, 1 << 24), (Set::B12, 1 << 32), (Set::B13, T16)] {
        let (b, _) = single_keygen(set, t, &seed).unwrap();
        assert!(a.sigma() != b.sigma() && a.kid() != b.kid() && a.seed() == b.seed());
        let (one, two) = (subset_secret(a.shape().set, a.sigma()), subset_secret(set, b.sigma()));
        assert!(one.0[..4096] != two.0[..4096] && one.1[..4096] != two.1[..4096]);
    }

    // With one σ for both
    let other = bgv_part(&KeyShape::single(Set::B12, 1 << 24).unwrap(), a.kid(), a.sigma()).unwrap();
    let mut d = chronolog_he::ring::sub(&other, pk.b());
    chronolog_he::ring::intt(&mut d);
    let (m, e) = (chronolog_he::ring::modulus(Set::B12, 0), subset_secret(Set::B12, a.sigma()).1);
    let by = m.inv(m.reduce((1 << 24) - T16));
    assert!(d.part(0).iter().zip(e).all(|(d, e)| m.center(m.mul(*d, by)) == e as i32));
}

/// §8.9 and §16.4: an answer with more noise than the computation allows is refused. That is no defence against one that somebody made up: (0, 1) is
/// without noise and decrypts to the secret key, also when it is added to an honest answer.
#[test]
fn what_the_noise_check_of_a_person_catches_and_what_not() {
    let (sk, pk) = single_keygen(Set::B12, T16, &seed("query", 0)).unwrap();
    let asked = encrypt(&pk, &plain(Set::B12, &[3, 1, 4]), &seed("coins", 0)).unwrap();
    let items = plain(Set::B12, &[2, 7, 1]);
    let answer = mul_plain(&asked, &items).unwrap();
    let allowed = Nu(nu_mul(items.norm1(), nu_fresh(Set::B12, 1).0));
    assert_eq!(decrypt_within(&sk, &answer, allowed).unwrap()[..3], [6, 23, 18]);

    let noisy = with_noise(&pk, &secret(&sk), 4, &[], allowed.0 as i128 + 1);
    assert_eq!(decrypt_within(&sk, &noisy, allowed), Err(HeError::Bound));

    let mut one = Poly::lift(Set::B12, 4, &[1]);
    ntt(&mut one);
    let crafted = Ciphertext { c0: Poly::zero(Set::B12, 4, true), c1: one, nu: Nu(0), ..asked.clone() };
    let s = wide(&secret(&sk));
    assert_eq!(decrypt_within(&sk, &crafted, allowed).unwrap(), s);
    let honest = decrypt_within(&sk, &answer, allowed).unwrap();
    let leaking = decrypt_within(&sk, &add(&answer, &crafted).unwrap(), Nu(allowed.0 + 1)).unwrap();
    assert!(leaking.iter().zip(honest).zip(s).all(|((l, h), s)| *l == h + s));
}
