//! Proofs that contain proofs of their own kind: a computation of any number of parts, each of which takes the proof of all before it.

mod steps;

use binius_field::Field;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    Error,
    bus::Tuples,
    family::{Family, Kin, Taken},
    fold::Fold,
    record::{Num, Tape},
    system::System,
};
use rand::{SeedableRng, rngs::StdRng};
use steps::{STATE, run_from};

const RATE: usize = 1;

fn word(x: u64) -> B128 {
    B128::new(x as u128)
}
/// From one state to another, as a part has it.
fn sides(from: [Num; 2], to: &[Num]) -> [Tuples<Num>; 2] {
    [vec![(STATE, from.to_vec())], vec![(STATE, to.to_vec())]]
}
fn says(to: [u64; 2]) -> Vec<Num> {
    to.map(|x| Num::public(word(x))).to_vec()
}
/// The beginning: from the state (0, 3).
fn first(of: &System, to: [u64; 2], proof: Option<&[Vec<u8>]>) -> Result<(), Error> {
    of.record(&[], &sides([0, 3].map(|x| word(x).into()), &says(to)), proof)
}
/// Another part: from wherever a proof of the family got to.
fn next(
    of: &System,
    kin: &Kin,
    from: [u64; 2],
    to: [u64; 2],
    proof: Option<(&[Vec<u8>], &Taken)>,
) -> Result<(), Error> {
    let to = says(to);
    let from = from.map(|x| Num::said(word(x)));
    of.record(&[], &sides(from, &to), proof.map(|p| p.0))?;
    kin.take(&from, proof.map(|p| p.1))
}
fn numbers(tape: &Tape) -> Vec<B128> {
    tape.public.iter().map(|c| tape.values[*c as usize]).collect()
}
fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

#[test]
fn a_chain_of_proofs_is_as_long_as_one_wants() {
    let mut at = [0, 3];
    let mut parts = vec![];
    for seed in 0..3 {
        let (system, to, proof) = run_from(at, seed);
        parts.push((system, at, to, proof));
        at = to;
    }
    let of = &parts[0].0;
    let zero = [0; 2];
    let family = Family::new(
        RATE,
        2,
        &[&|_| first(of, zero, None), &|kin| next(of, kin, zero, zero, None)],
    )
    .unwrap();
    eprintln!("{:?}, {} words", family.form(), family.committed_words());
    let (_, _, to, proof) = &parts[0];
    let one = family.prove(0, |_| first(of, *to, Some(proof)), rng(1)).unwrap();
    let (_, from, to, proof) = &parts[1];
    let two = family.prove(1, |kin| next(of, kin, *from, *to, Some((proof, &one))), rng(2)).unwrap();
    // The third takes a proof by the same member as its own
    let (_, from, to, proof) = &parts[2];
    let three = family.prove(1, |kin| next(of, kin, *from, *to, Some((proof, &two))), rng(3)).unwrap();
    eprintln!("{} {} {} bytes", one.proof.len(), two.proof.len(), three.proof.len());

    // The last fold says only where it got to
    let last = Fold::new(&family.last(&[B128::ZERO; 2], None).unwrap(), 2, true);
    let real = family.last(&to.map(word), Some(&three)).unwrap();
    let outer = last.prove(&real, rng(4)).unwrap();
    assert_eq!(numbers(&real), to.map(word));
    let checker = last.checker();
    checker.verify(&to.map(word), &outer).unwrap();
    assert!(checker.verify(&[word(to[0]), word(to[1] ^ 1)], &outer).is_err());
    eprintln!("last: {} bytes, {} words", outer.len(), last.system.committed_words());

    // What doesn't hold is wrong in a check, whoever takes it
    let refused = |to: [u64; 2], proof: &Taken| match family.last(&to.map(word), Some(proof)) {
        Ok(tape) => assert!(tape.wrong().is_some()),
        Err(_) => (),
    };
    refused(parts[1].2, &three);
    refused(*to, &two);
    // A step from a state that the taken proof doesn't say
    let wrong = |from: [u64; 2], taken: &Taken| {
        family
            .prove(1, |kin| next(of, kin, from, *to, Some((proof, taken))), rng(5))
            .is_err()
    };
    assert!(wrong(*from, &one));
    assert!(wrong(parts[0].2, &one));
    // The first part's proof as if the other member had made it
    let mut of_other = two.clone();
    of_other.proof = one.proof.clone();
    refused(parts[0].2, &of_other);
    // Another family, which has the first part begin elsewhere. Its proof is right, and says its own family
    let begin = |to: [u64; 2], proof: Option<&[Vec<u8>]>| {
        of.record(&[], &sides(parts[1].1.map(|x| word(x).into()), &says(to)), proof)
    };
    let others = Family::new(
        RATE,
        2,
        &[&|_| begin(zero, None), &|kin| next(of, kin, zero, zero, None)],
    )
    .unwrap();
    assert_ne!(others.name(), family.name());
    let (_, _, to, proof) = &parts[1];
    let foreign = others.prove(0, |_| begin(*to, Some(proof)), rng(6)).unwrap();
    refused(*to, &foreign);
    // The same proof by a member that says our family: its circuit isn't in it
    let liar = others
        .prove_unchecked(0, family.name(), |_| begin(*to, Some(proof)), rng(7))
        .unwrap();
    refused(*to, &liar);
}
