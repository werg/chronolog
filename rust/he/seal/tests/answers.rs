//! What `he-seal` says, and that it says nothing else. The predicates themselves are tested at all their edges in rust/he/tests/bgv_jobs.rs.

use chronolog_he::bgv::{bgv_part, bgv_public, encrypt, KeyShape, Plaintext, PublicKey, T16};
use chronolog_he::codec::Record;
use chronolog_he::hash::h;
use chronolog_he::params::Set;
use chronolog_he::pred::Predicate;
use chronolog_he::records::SealInput;
use chronolog_he_seal::answer;

fn key(set: Set) -> PublicKey {
    let shape = KeyShape::threshold(set, 4, 16).unwrap();
    let parts: Vec<_> = (0u32..4).map(|r| bgv_part(&shape, &[5; 32], &h("test", &r.to_le_bytes())).unwrap()).collect();
    bgv_public(&shape, &[5; 32], &parts).unwrap()
}
fn input(pk: &PublicKey, pred: Predicate, m: &[i32]) -> SealInput {
    let m = Plaintext::new(pk.set(), T16, m).unwrap();
    SealInput { pk: pk.encode(), m: m.encode(), seed: [3; 32], pred: pred.encode(), ctx: [4; 32] }
}
/// Each kind, with the last plaintext that it takes and the first that it does not.
fn cases() -> [(Predicate, Vec<i32>, Vec<i32>); 4] {
    [
        (Predicate::Range { lo: -3, hi: 7, count: 2 }, vec![-3, 7], vec![-3, 8]),
        (Predicate::Choose { k: 3, w: 9, least: 1, most: 1 }, vec![0, 0, 9], vec![0, 9, 9]),
        // d = 300, 44 in limbs of 8 bits. 300·2 and 44·3 are covered by 600
        (
            Predicate::Monotone { levels: 2, limbs: 2, bits: 8, most: 300, first: 2, step: 1, scale: 1, budget: 600 },
            vec![44, 1, 44, 0],
            vec![45, 1, 44, 0],
        ),
        (Predicate::Square { bits: 8, limbs: 2 }, vec![15, 15, 1, 0, 14, 15], vec![15, 15, 2, 0, 14, 15]),
    ]
}

#[test]
fn the_output_is_the_statement_about_this_ciphertext() {
    for set in [Set::B12, Set::B13] {
        let pk = key(set);
        for (pred, good, _) in cases() {
            let asked = input(&pk, pred, &good);
            let ct = encrypt(&pk, &Plaintext::new(set, T16, &good).unwrap(), &asked.seed).unwrap();
            let said = answer(&[], &asked.encode()).unwrap();
            assert_eq!(said, [pk.id(), ct.id(), pred.id(), asked.ctx].concat(), "{pred:?}");
        }
    }
}

#[test]
fn whatever_fails_says_nothing() {
    let pk = key(Set::B12);
    for (pred, _, bad) in cases() {
        assert_eq!(answer(&[], &input(&pk, pred, &bad).encode()), Err(""), "{pred:?}");
    }
    let (pred, good, _) = cases()[0].clone();
    let whole = input(&pk, pred, &good).encode();
    assert!(answer(&[], &whole).is_ok());
    for bytes in [&whole[..0], &whole[..whole.len() - 1], &[&whole[..], &[0]].concat()[..]] {
        assert_eq!(answer(&[], bytes), Err(""));
    }
    // A plaintext of the other set
    let other = SealInput { m: Plaintext::new(Set::B13, T16, &good).unwrap().encode(), ..input(&pk, pred, &good) };
    assert_eq!(answer(&[], &other.encode()), Err(""));
    // One residue of the key that is its prime or more
    let mut wide = input(&pk, pred, &good);
    let at = wide.pk.windows(4).position(|w| w == [0x61, b'b', 0x59, 0xd0]).expect("the field b, 53,248 bytes long") + 5;
    wide.pk[at..at + 4].fill(0xff);
    assert_eq!(answer(&[], &wide.encode()), Err(""));
}
