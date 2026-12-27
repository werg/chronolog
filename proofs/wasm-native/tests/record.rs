//! What a check does, written down: it is the same for every proof, right for a proof that holds, and wrong somewhere for any other.

mod steps;

use chronolog_wasm_native::{
    bus::Boundary,
    record::{Num, Step, Tape, record},
};
use binius_verifier::config::B128;
use steps::run;

#[test]
fn a_check_is_the_same_for_all_and_holds_for_a_proof() {
    for (products, shards) in [(false, 1), (true, 1), (true, 3)] {
        let (system, boundary, proof) = run(products, shards);
        let tape = |b: &Boundary, proof: Option<&[Vec<u8>]>| -> (bool, Tape) {
            let (out, tape) = record(|| system.record(&[B128::new(7).into()], &b.numbers(Num::public), proof));
            (out.is_ok(), tape)
        };
        let (_, dry) = tape(&boundary, None);
        let (holds, real) = tape(&boundary, Some(&proof));
        assert!(holds);
        assert_eq!(real.wrong(), None);
        assert_eq!(dry.steps, real.steps);
        assert_eq!(dry.equal, real.equal);
        assert_eq!(dry.constants, real.constants);
        assert_eq!(dry.public, real.public);
        let count = |f: fn(&Step) -> bool| real.steps.iter().filter(|s| f(s)).count();
        eprintln!(
            "{} hashes, {} levels, {} sums, {} products",
            count(|s| matches!(s, Step::Hash { .. })),
            count(|s| matches!(s, Step::Climb { .. })),
            count(|s| matches!(s, Step::Add(_))),
            count(|s| matches!(s, Step::Mul(_)))
        );
        // Another end, and any other byte of a proof
        let mut other = boundary.clone();
        other.pull[0].1[1] ^= 1;
        let (holds, bad) = tape(&other, Some(&proof));
        assert!(!holds || bad.wrong().is_some());
        for at in (0..proof[0].len()).step_by(proof[0].len() / 23 + 1) {
            let mut other = proof.clone();
            other[0][at] ^= 0x10;
            assert!(system.verify(&[7], &boundary, &other).is_err());
            let (holds, bad) = tape(&boundary, Some(&other));
            assert!(!holds || bad.wrong().is_some(), "byte {at}");
        }
    }
}
