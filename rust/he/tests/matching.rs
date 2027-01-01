//! Matching and scoring under a person's own key (docs/HOMOMORPHIC.md §10.4): the laws of the whole-number rules, honest runs, an asker who
//! cheats with crafted and malformed queries, an answerer who cheats, and the cap on answers.

use chronolog_he::bgv::{self, nu_fresh, nu_room, single_keygen, Ciphertext, KeyShape, Nu, Plaintext, PublicKey, SecretKey, T16};
use chronolog_he::bounds::{answer_noise, room, Bounds, MatchShape, MatchTally, NU, PRIMES, Q};
use chronolog_he::codec::Record;
use chronolog_he::hash::{h, prf_xof};
use chronolog_he::matching::{answer, ask, check_query, extract, flood, open, take, MatchAnswer, MatchQuery};
use chronolog_he::params::Set;
use chronolog_he::ring::{intt, ntt, Poly};
use chronolog_he::sample::subset_secret;
use chronolog_he::HeError;

fn seed(name: &str, i: u32) -> [u8; 32] {
    h(name, &i.to_le_bytes())
}
const INT4: MatchShape = MatchShape { t: 1 << 16, d: 512, blocks: 1, most: 7, query_most: 7 };
const INT8: MatchShape = MatchShape { t: 1 << 24, d: 512, blocks: 1, most: 127, query_most: 127 };
const MANY: MatchShape = MatchShape { t: 1 << 24, d: 512, blocks: 8, most: 127, query_most: 127 };
const WIDE: MatchShape = MatchShape { t: 1 << 32, d: 256, blocks: 1, most: 127, query_most: 127 };
const SCORES: MatchShape = MatchShape { t: 1 << 16, d: 32, blocks: 128, most: 7, query_most: 7 };
const SHAPES: [MatchShape; 5] = [INT4, INT8, MANY, WIDE, SCORES];

fn entries(n: usize, most: u32, salt: u32) -> Vec<i32> {
    let span = 2 * most as i64 + 1;
    (0..n).map(|i| ((i as i64 * 7919 + salt as i64 * 104_729) % span - most as i64) as i32).collect()
}
fn keys(shape: &MatchShape, i: u32) -> (SecretKey, PublicKey) {
    single_keygen(Set::B12, shape.t, &seed("asker", i)).unwrap()
}
fn secret(sk: &SecretKey) -> Vec<i32> {
    subset_secret(Set::B12, sk.sigma()).0.iter().map(|x| *x as i32).collect()
}
fn dot(q: &[i32], v: &[i32]) -> i64 {
    q.iter().zip(v).map(|(a, b)| *a as i64 * *b as i64).sum()
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// The laws of bounds.rs

#[test]
fn q_and_nu_are_those_of_b12() {
    assert_eq!(PRIMES.to_vec(), chronolog_he::params::params(Set::B12).q.iter().map(|q| *q as u128).collect::<Vec<_>>());
    assert_eq!(Nu(NU), nu_fresh(Set::B12, 1));
    const { assert!(Q >> 103 == 1, "Q has 104 bits") };
}

/// The room is the largest bound that decrypts, and is the crate's own `nu_room`; X is what the crate's rules give for the same operations.
#[test]
fn room_and_noise_agree_with_the_rules_of_bgv() {
    for t in [1u64 << 16, 1 << 24, 1 << 32] {
        let r = room(t);
        assert_eq!(r, nu_room(Set::B12, 4, t));
        assert!(2 * t as u128 * r + (t as u128) < Q && 2 * t as u128 * (r + 1) + t as u128 >= Q);
    }
    for l in [0u128, 1, 2, 3, 3_584, 65_024, 520_192, 1 << 43] {
        let by_rules = bgv::nu_add(bgv::nu_mul(l, NU), NU);
        assert_eq!(answer_noise(l), Some(by_rules), "L = {l}");
    }
}

/// For every shape that is taken: an honest answer at the largest flood decrypts, and one more value of flood would not; the honest asker's
/// distance is at most 2^−40; one answer tells at most log2 t bits and a little (below 2^−30 of t more).
#[test]
fn every_shape_that_is_taken_decrypts_and_hides() {
    for s in SHAPES {
        let Bounds { x, room, flood } = s.bounds().unwrap();
        let t = s.t as u128;
        assert_eq!(x + flood, room);
        assert!(2 * t * (x + flood) + t < Q, "{s:?}");
        assert!(2 * t * (x + flood + 1) + t >= Q, "{s:?}");
        let b = s.bounds().unwrap();
        let (noise, values) = b.distance();
        assert!(noise << 40 <= values);
        let (q, values) = b.leak();
        assert!(q > t * values - ((t * values) >> 30) && q < t * values + ((t * values) >> 30), "{s:?}");
        // The score fits
        assert!((s.d as u128 * s.most as u128 * s.query_most as u128) < t / 2);
    }
}

/// The numbers of the table of §10.4.
#[test]
fn the_table_of_the_text() {
    let log2 = |x: u128| 127 - x.leading_zeros();
    let b = INT8.bounds().unwrap();
    assert_eq!((log2(b.x), log2(b.flood)), (32, 78));
    // X/(2B + 1) is below 2^−47 and above 2^−48
    assert!(b.x << 47 < b.values() && b.x << 48 > b.values());
    assert_eq!(log2(INT4.bounds().unwrap().flood), 86);
    assert!(MatchShape { t: 1 << 32, d: 512, blocks: 1, most: 127, query_most: 127 }.bounds().is_err(), "2^−39.7 is refused");
}

#[test]
fn shapes_that_are_refused() {
    let bad = [
        MatchShape { t: 1 << 20, ..INT8 },
        MatchShape { d: 0, ..INT8 },
        MatchShape { blocks: 0, ..INT8 },
        MatchShape { d: 4097, ..INT8 },
        MatchShape { d: 512, blocks: 9, ..INT8 },
        MatchShape { most: 0, ..INT8 },
        MatchShape { query_most: 0, ..INT8 },
        MatchShape { most: 8, query_most: 8, ..INT4 },
        MatchShape { d: 512, ..WIDE },
        MatchShape { most: u32::MAX, query_most: 1, d: 1, ..WIDE },
    ];
    for s in bad {
        assert_eq!(s.bounds(), Err(HeError::Set), "{s:?}");
        assert!(MatchShape::decode(&s.encode()).is_err());
    }
    for s in SHAPES {
        assert_eq!(MatchShape::decode(&s.encode()), Ok(s));
    }
}

/// The law behind "bits an answer": with everything else fixed, β = c + t·F (mod Q), and the 2B + 1 values of F give 2B + 1 different residues,
/// because t is invertible modulo the odd Q. So no value of β is more likely than 1/(2B + 1), whatever c, and so whatever the query was. Counted in
/// full over small odd moduli.
#[test]
fn each_value_of_an_answer_is_equally_likely_or_impossible() {
    for (q, t) in [(10_007u64, 16u64), (4_099, 8), (65_537, 64)] {
        let room = (q - t - 1) / (2 * t);
        for flood in [0, 1, room / 3, room] {
            for c in [0, 1, q / 2, q - 1] {
                let mut seen = vec![0u32; q as usize];
                for f in 0..=2 * flood {
                    let f = f as i64 - flood as i64;
                    seen[(c as i64 + t as i64 * f).rem_euclid(q as i64) as usize] += 1;
                }
                assert!(seen.iter().all(|n| *n <= 1), "q = {q}, B = {flood}, c = {c}");
                assert_eq!(seen.iter().sum::<u32>() as u64, 2 * flood + 1);
            }
        }
    }
}

#[test]
fn the_flood_is_within_its_bound_and_takes_both_ends() {
    for b in [1u128, 2, 3, 5] {
        let mut hit = vec![false; 2 * b as usize + 1];
        for i in 0..400u32 {
            let f = flood(b, &mut prf_xof(&seed("flood", i), "match-flood", &[0, 0]));
            assert!(f.unsigned_abs() <= b);
            hit[(f + b as i128) as usize] = true;
        }
        assert!(hit.iter().all(|h| *h), "B = {b}");
    }
    let b = INT8.bounds().unwrap().flood;
    for i in 0..100 {
        assert!(flood(b, &mut prf_xof(&seed("flood", i), "match-flood", &[7, 1])).unsigned_abs() <= b);
    }
}

#[test]
fn the_cap_counts_by_period_and_never_goes_over() {
    let row = |period, used| Some(MatchTally { period, used });
    assert_eq!(take(None, 5, 10, 3), Ok(MatchTally { period: 5, used: 3 }));
    assert_eq!(take(row(5, 3), 5, 10, 7), Ok(MatchTally { period: 5, used: 10 }));
    assert_eq!(take(row(5, 10), 5, 10, 1), Err(HeError::Budget));
    assert_eq!(take(row(5, 10), 5, 10, 0), Ok(MatchTally { period: 5, used: 10 }));
    assert_eq!(take(row(5, 10), 6, 10, 4), Ok(MatchTally { period: 6, used: 4 }));
    assert_eq!(take(row(6, 0), 5, 10, 1), Err(HeError::Budget), "a clock that went back");
    assert_eq!(take(row(5, u32::MAX), 5, u32::MAX, 1), Err(HeError::Budget));
    assert_eq!(take(None, 0, 3, 4), Err(HeError::Budget));
    // However the answers are split into calls, no more than `cap` go out in a period
    let mut tally = None;
    let mut given = 0;
    for (i, count) in [1u32, 4, 2, 7, 1, 1, 3, 2].iter().enumerate() {
        if let Ok(next) = take(tally, 9, 8, *count) {
            tally = Some(next);
            given += count;
        }
        assert!(given <= 8, "after call {i}");
    }
    assert_eq!(given, 8);
    let t = MatchTally { period: 1 << 40, used: 17 };
    assert_eq!(MatchTally::decode(&t.encode()), Ok(t));
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Honest runs

#[test]
fn honest_answers_open_to_the_scores() {
    for (n, s) in SHAPES.iter().enumerate() {
        let (sk, pk) = keys(s, n as u32);
        let q = entries(s.d as usize, s.query_most, 1);
        let items = entries((s.blocks * s.d) as usize, s.most, 2);
        let query = ask(&pk, s, &q, &seed("query", n as u32)).unwrap();
        let query = MatchQuery::decode(&query.encode()).unwrap();
        let asked: Vec<u32> = if s.blocks == 1 { vec![0] } else { vec![0, 1, s.blocks / 2, s.blocks - 1] };
        let answers = answer(s, &query, &items, &asked, &seed("coins", n as u32)).unwrap();
        let answers: Vec<MatchAnswer> = answers.iter().map(|a| MatchAnswer::decode(&a.encode()).unwrap()).collect();
        assert!(answers.iter().all(|a| a.encode().len() < 53_350), "an answer is 53 KB");
        let room = s.bounds().unwrap().room;
        let opened = open(sk, s, &answers, &asked).unwrap();
        for (i, (score, noise)) in asked.iter().zip(opened) {
            let d = s.d as usize;
            assert_eq!(score, dot(&q, &items[*i as usize * d..(*i as usize + 1) * d]), "{s:?}, item {i}");
            assert!(noise <= room);
        }
    }
}

/// The extraction alone, with no flood, gives coefficient k of the ciphertext with its very noise: β + ⟨α, s⟩ = (c0 + c1·s)_k.
#[test]
fn extraction_is_one_coefficient_of_the_product() {
    let (sk, pk) = keys(&INT4, 9);
    let s = secret(&sk);
    let m: Vec<i32> = entries(4096, 30_000, 5);
    let ct = bgv::encrypt(&pk, &Plaintext::new(Set::B12, INT4.t, &m).unwrap(), &seed("e", 0)).unwrap();
    let (mut c0, mut c1) = (ct.c0.clone(), ct.c1.clone());
    intt(&mut c0);
    intt(&mut c1);
    let mut phase = ct.c0.clone();
    let mut sp = Poly::lift(Set::B12, 4, &s);
    ntt(&mut sp);
    phase.add_product(&ct.c1, &sp);
    intt(&mut phase);
    for k in [0u16, 1, 511, 2048, 4095] {
        for f in [0i128, 1, -1, 1 << 60] {
            let (a, b) = extract(&c0, &c1, k, INT4.t, f);
            for (i, (m, a)) in a.parts().enumerate() {
                let x = a.iter().zip(&s).fold(b[i], |x, (a, s)| m.add(x, m.mul(*a, m.reduce_i64(*s as i64))));
                let want = m.add(phase.part(i)[k as usize], m.mul(m.reduce(INT4.t), m.reduce_i128(f)));
                assert_eq!(x, want, "k = {k}, prime {i}");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// An asker who cheats

fn query_of(s: &MatchShape, i: u32) -> (SecretKey, MatchQuery) {
    let (sk, pk) = keys(s, i);
    let q = ask(&pk, s, &entries(s.d as usize, s.query_most, 3), &seed("q", i)).unwrap();
    (sk, q)
}

#[test]
fn malformed_queries_are_refused() {
    let s = INT8;
    let (_, good) = query_of(&s, 20);
    assert_eq!(check_query(&s, &good), Ok(()));
    let items = entries(512, 127, 4);
    let refused = |q: &MatchQuery| answer(&s, q, &items, &[0], &seed("c", 0)).unwrap_err();

    let mut nu = good.clone();
    nu.ct.nu = Nu(nu.ct.nu.0 + 1);
    assert_eq!(refused(&nu), HeError::Bound);
    nu.ct.nu = Nu(0);
    assert_eq!(refused(&nu), HeError::Bound);

    // Another key's ciphertext beside this key
    let (_, other) = query_of(&s, 21);
    assert_eq!(refused(&MatchQuery { pk: good.pk.clone(), ct: other.ct.clone() }), HeError::Set);

    // A key of another t, and one of a committee
    let (_, small) = query_of(&INT4, 22);
    assert_eq!(refused(&small), HeError::Set);
    let shape = KeyShape::threshold(Set::B12, 4, 16).unwrap();
    let kid = seed("committee", 0);
    let parts: Vec<Poly> = (0..4).map(|r| bgv::bgv_part(&shape, &kid, &seed("subset", r)).unwrap()).collect();
    let committee = bgv::bgv_public(&shape, &kid, &parts).unwrap();
    let ct = bgv::encrypt(&committee, &Plaintext::new(Set::B12, T16, &[1]).unwrap(), &seed("e", 1)).unwrap();
    assert_eq!(check_query(&INT4, &MatchQuery { pk: committee, ct }), Err(HeError::Set));

    // Below the top level
    let (_, q16) = query_of(&INT4, 23);
    let low = MatchQuery { ct: bgv::mod_switch(&q16.ct, 1).unwrap(), ..q16.clone() };
    assert!(check_query(&INT4, &low).is_err());

    // Bytes: a byte after the end, a field that nobody knows, bytes changed at the end
    let bytes = good.encode();
    assert!(MatchQuery::decode(&[&bytes[..], &[0]].concat()).is_err());
    let mut fields = chronolog_he::codec::Fields::of(chronolog_he::codec::decode(&bytes).unwrap()).unwrap();
    let extra = chronolog_he::codec::map(vec![
        ("v", 1u8.into()),
        ("pk", fields.take("pk").unwrap()),
        ("ct", fields.take("ct").unwrap()),
        ("d", 512u32.into()),
    ]);
    assert!(MatchQuery::decode(&chronolog_he::codec::encode(&extra)).is_err());
    let mut ct = good.ct.encode();
    let at = ct.len() - 4;
    ct[at..].copy_from_slice(&[0xff; 4]);
    assert!(Ciphertext::decode(&ct).is_err());

    // What the answerer refuses of its own side: items out of range, too many, items asked out of order or beyond the blocks
    assert_eq!(answer(&s, &good, &[128], &[0], &seed("c", 0)), Err(HeError::Value));
    assert_eq!(answer(&s, &good, &vec![0; 513], &[0], &seed("c", 0)), Err(HeError::Value));
    assert_eq!(answer(&MANY, &query_of(&MANY, 24).1, &[], &[2, 1], &seed("c", 0)), Err(HeError::Job));
    assert_eq!(answer(&MANY, &query_of(&MANY, 24).1, &[], &[], &seed("c", 0)), Err(HeError::Job));
    assert_eq!(answer(&MANY, &query_of(&MANY, 24).1, &[], &[8], &seed("c", 0)), Err(HeError::Job));
    // And the asker of its own
    let (_, pk) = keys(&s, 25);
    assert_eq!(ask(&pk, &s, &[128; 512], &seed("q", 0)).unwrap_err(), HeError::Value);
    assert_eq!(ask(&pk, &s, &[1; 511], &seed("q", 0)).unwrap_err(), HeError::Value);
    assert_eq!(ask(&pk, &INT4, &[1; 512], &seed("q", 0)).unwrap_err(), HeError::Set);
}

/// A ciphertext made up so that the whole product would show the items: c1 = 0 and c0 = Δ with Δ ≈ Q/2^8 gives Δ·V in every coefficient, above
/// any noise that still decrypts. The answer is one flooded coefficient, so whatever the asker reads of it is of the one coefficient alone,
/// and two answers with other coins differ where the items don't.
#[test]
fn a_crafted_query_reads_one_flooded_number() {
    let s = INT8;
    let (sk, good) = query_of(&s, 30);
    let items = entries(512, 127, 6);
    let mut c0 = Poly::zero(Set::B12, 4, false);
    for (m, r) in c0.parts_mut() {
        // Q/2^8 modulo each prime: the low 8 bits of nothing, so (Q >> 8) mod q
        r[0] = ((Q >> 8) % m.q as u128) as u32;
    }
    ntt(&mut c0);
    let crafted = MatchQuery { ct: Ciphertext { c0, c1: Poly::zero(Set::B12, 4, true), ..good.ct.clone() }, ..good.clone() };
    assert_eq!(check_query(&s, &crafted), Ok(()), "the answerer cannot tell");

    // Without extraction the product would be Δ·V: every entry, to 8 bits
    let whole = bgv::mul_plain(&crafted.ct, &Plaintext::new(Set::B12, s.t, &items).unwrap()).unwrap();
    let mut shown = whole.c0.clone();
    intt(&mut shown);
    let m0 = &chronolog_he::ring::modulus(Set::B12, 0);
    let scale = m0.inv(((Q >> 8) % m0.q as u128) as u32);
    assert!(items.iter().enumerate().take(64).all(|(j, v)| m0.center(m0.mul(shown.part(0)[j], scale)) == *v));

    // With it: one LWE sample at k = d − 1, whose β is uniform over 2B + 1 values around what the asker could predict
    let one = answer(&s, &crafted, &items, &[0], &seed("c", 1)).unwrap();
    let two = answer(&s, &crafted, &items, &[0], &seed("c", 2)).unwrap();
    assert_eq!((one.len(), one[0].k), (1, 511));
    assert_ne!(one[0].b, two[0].b);
    // β − Δ·(item entry at k) is t·F plus B's zero encryption: at most t·(B + X) + Q-small, far from anything that singles an entry out
    let opened = open(sk, &s, &one, &[0]);
    assert!(opened.is_ok() || opened == Err(HeError::Bound));
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// An answerer who cheats

#[test]
fn what_the_asker_refuses_and_what_it_cannot() {
    let s = INT8;
    let (sk, query) = query_of(&s, 40);
    let items = entries(512, 127, 7);
    let honest = answer(&s, &query, &items, &[0], &seed("c", 3)).unwrap().remove(0);
    let opens = |a: MatchAnswer| open(sk.clone(), &s, &[a], &[0]);

    assert!(opens(honest.clone()).is_ok());
    assert_eq!(opens(MatchAnswer { kid: [0; 32], ..honest.clone() }), Err(HeError::Set));
    assert_eq!(opens(MatchAnswer { t: 1 << 16, ..honest.clone() }), Err(HeError::Set));
    assert_eq!(opens(MatchAnswer { k: 510, ..honest.clone() }), Err(HeError::Job));
    assert_eq!(open(sk.clone(), &s, &[honest.clone(), honest.clone()], &[0]), Err(HeError::Job));

    // Noise above R: α = 0 and β = (Q − 1)/2. With m = [β]_t, 2t·noise + t = Q − 1 − 2m + t ≥ Q, as m ≤ t/2 − 1
    let far = MatchAnswer { a: Poly::zero(Set::B12, 4, false), b: PRIMES.map(|q| ((Q - 1) / 2 % q) as u32), ..honest.clone() };
    assert_eq!(opens(far), Err(HeError::Bound));

    // No defence, as §10.3 says: α = e_j and β = 0 has no noise and opens to s_j
    let s_key = secret(&sk);
    for j in [0usize, 1, 4095] {
        let mut a = Poly::zero(Set::B12, 4, false);
        a.parts_mut().for_each(|(_, r)| r[j] = 1);
        let made_up = MatchAnswer { a, b: [0; 4], ..honest.clone() };
        assert_eq!(opens(made_up), Ok(vec![(s_key[j] as i64, 0)]));
    }

    // Bytes that are no answer
    let bytes = honest.encode();
    assert_eq!(MatchAnswer::decode(&bytes), Ok(honest.clone()));
    assert!(MatchAnswer::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(MatchAnswer::decode(&MatchAnswer { k: 4095, ..honest.clone() }.encode()).is_ok());
    let mut high = honest.clone();
    high.b[3] = PRIMES[3] as u32;
    assert!(MatchAnswer::decode(&high.encode()).is_err());
}

/// A key opens the answers to one query, once: `open` takes it by value.
#[test]
fn the_key_is_used_up() {
    type Open = fn(SecretKey, &MatchShape, &[MatchAnswer], &[u32]) -> Result<Vec<(i64, u128)>, HeError>;
    fn takes_by_value(_: Open) {}
    takes_by_value(open);
}
