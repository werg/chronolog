//! One proof of a hidden program's run, that hides and says only the run's name and what the program is known by.

mod asked;

use asked::case;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    fold::Fold,
    folded::{self, SetUp, What},
    record::{Num, record},
    stated,
};
use rand::rng;

#[test]
fn a_folded_run_holds_for_its_name_alone() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (run, name, known_by) = stated::run(&program, Some(&secret), &of, 1 << 24).unwrap();
    let known_by = known_by.unwrap();
    let says = |name: &[u8; 32], known_by: &[u8; 32]| [*name, *known_by].concat();
    let size = What::Run.size_for(&run).unwrap();
    let with = SetUp::new(What::Run, size).unwrap();
    let sizes = What::Run.sizes().len();
    let proof = with.prove(&run, &says(&name, &known_by), rng()).unwrap();
    assert_eq!(proof.size as usize, size);
    folded::verify(What::Run, &says(&name, &known_by), &proof).unwrap();
    // The same proof isn't one of a translation
    assert!(folded::verify(What::Translation, &name, &proof).is_err());
    eprintln!("size {size}: {} bytes", proof.proof.len());

    let refused = |name: &_, known_by: &_, proof: &folded::Folded| {
        assert!(folded::verify(What::Run, &says(name, known_by), proof).is_err());
    };
    for at in [0, 31] {
        let mut other = name;
        other[at] ^= 1;
        refused(&other, &known_by, &proof);
        let mut other = known_by;
        other[at] ^= 1;
        refused(&name, &other, &proof);
    }
    refused(&known_by, &name, &proof);
    // Another size, one that there isn't, and bytes that were changed, left out or added
    let mut other = proof.clone();
    for size in (0..=sizes).filter(|other| *other != size) {
        other.size = size as u8;
        refused(&name, &known_by, &other);
    }

    // A circuit that accepts whatever is said, in tables of the same sizes. Its proof holds by its own root, and the checker has another one
    let anything = |says: &[u8]| {
        let words = says.as_chunks::<8>().0.iter();
        let says: Vec<_> = words.map(|w| B128::new(u64::from_le_bytes(*w) as u128)).collect();
        let ((), tape) = record(|| {
            says.iter().for_each(|x| {
                let _ = Num::public(*x) * Num::said(*x);
            });
            // Rows that are empty need them
            [0, 1].iter().for_each(|x| {
                Num::from(B128::new(*x)).cell();
            });
        });
        (says, tape)
    };
    let (words, tape) = anything(&says(&[7; 32], &[8; 32]));
    let theirs = Fold::within(&tape, 3, true, &with.form().tables);
    let lie = theirs.prove(&tape, rng()).unwrap();
    theirs.verify(&words, &lie).unwrap();
    assert_eq!(lie.len(), proof.proof.len());
    let lie = folded::Folded { size: size as u8, proof: lie };
    let why = folded::verify(What::Run, &says(&[7; 32], &[8; 32]), &lie).unwrap_err();
    assert!(why.to_string().contains("in its list"), "{why}");
    let len = proof.proof.len();
    for at in [0, 100, len / 2, len - 1] {
        let mut other = proof.clone();
        other.proof[at] ^= 1;
        refused(&name, &known_by, &other);
    }
    let mut other = proof.clone();
    other.proof.pop();
    refused(&name, &known_by, &other);
    other.proof.extend([0; 2]);
    refused(&name, &known_by, &other);

    // Nobody gets a proof of another name, or of another run by this name
    let mut wrong = name;
    wrong[0] ^= 1;
    assert!(with.prove(&run, &says(&wrong, &known_by), rng()).is_err());
    // Two proofs of the same are different
    let again = with.prove(&run, &says(&name, &known_by), rng()).unwrap();
    assert_ne!(again, proof);
    assert_eq!(again.proof.len(), len);
}

/// The list that checkers have is that of this source. If it isn't: `cargo run --release --example folded`.
#[test]
fn the_list_of_circuits_is_that_of_the_source() {
    let listed = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/folded.pins")).unwrap();
    assert!(folded::make_pins().unwrap() == listed, "folded.pins is of another source");
}
