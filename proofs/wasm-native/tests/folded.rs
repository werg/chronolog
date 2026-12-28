//! One proof of a hidden program's run, that hides and says only the run's name and what the program is known by.

mod asked;

use asked::{case, system_case};
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    fold::Fold,
    folded::{self, SetUp, What},
    machine::{Keep, Passes},
    record::{Num, record},
    stated,
    listed::{self, Beside},
};
use rand::rng;

#[test]
fn a_folded_run_holds_for_its_name_alone() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (run, name, known_by) = stated::run(&program, Some(&secret), &of, 1 << 24).unwrap();
    let known_by = known_by.unwrap();
    let says = |name: &[u8; 32], known_by: &[u8; 32]| [*name, *known_by].concat();
    let size = What::Run.size_for(&program, &run).unwrap();
    let with = SetUp::new(What::Run, size).unwrap();
    let sizes = What::Run.sizes().len();
    let proof = with.prove(&program, &run, &says(&name, &known_by), rng()).unwrap();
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
    assert!(with.prove(&program, &run, &says(&wrong, &known_by), rng()).is_err());
    // Two proofs of the same are different
    let again = with.prove(&program, &run, &says(&name, &known_by), rng()).unwrap();
    assert_ne!(again, proof);
    assert_eq!(again.proof.len(), len);
}

/// A command that works on files, and one that starts another program: by one proof that says the run's name and which modules it has.
#[test]
fn a_folded_run_with_the_system_holds_for_its_name_and_its_modules() {
    let (_, theirs) = system_case("filter-count");
    let theirs = folded::rooted(&theirs, false).unwrap();
    for (case, n) in [("spawn-program", 2), ("drive-mv-dir", 1)] {
        let (of, module) = system_case(case);
        let others = stated::modules(&of);
        let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
        let modules = folded::modules(&module, &others);
        assert_eq!(modules.len(), n);
        let program = folded::process(&modules).unwrap();
        let (run, name) = stated::run_process(&program, &module, of, 1 << 24).unwrap();
        let roots: Vec<_> = modules.iter().map(|(m, exceptions)| folded::rooted(m, *exceptions).unwrap()).collect();
        let size = What::Process.size_for(&program, &run).unwrap();
        let with = SetUp::new(What::Process, size).unwrap();
        let proof = with.prove_process(&program, &run, &name, rng()).unwrap();
        let holds = |name: &[u8; 32], roots: &[_], proof: &folded::Folded| {
            let says = |list: listed::List| [*name, list.known_by()].concat();
            folded::list(proof.size.into(), roots).is_ok_and(|list| folded::verify(What::Process, &says(list), proof).is_ok())
        };
        assert!(holds(&name, &roots, &proof));
        eprintln!("{case}: size {size}, {} steps: {} bytes", run.steps, proof.proof.len());

        // Another run, and other modules: one less, one more, one twice, another one, and in another order
        let mut other = name;
        other[31] ^= 1;
        assert!(!holds(&other, &roots, &proof));
        let mut wrong = vec![roots[1..].to_vec(), [&roots[..], &[theirs]].concat(), [&roots[..], &roots[..1]].concat(), [&[theirs], &roots[1..]].concat()];
        if n > 1 {
            wrong.push(roots.iter().rev().copied().collect());
        }
        for (i, wrong) in wrong.iter().enumerate() {
            assert!(!holds(&name, wrong, &proof), "{case} {i}");
        }
        // The same module as it is for proofs that aren't folded
        let unfolded = stated::rooted(Beside::System, &module, false).unwrap();
        assert!(!holds(&name, &[&[unfolded], &roots[1..]].concat(), &proof));
        let mut sized = proof.clone();
        for other in (0..=What::Process.sizes().len()).filter(|other| *other != size) {
            sized.size = other as u8;
            assert!(!holds(&name, &roots, &sized));
        }
        let list = folded::list(size, &roots).unwrap();
        assert!(folded::verify(What::Run, &[name, list.known_by()].concat(), &proof).is_err());
        assert!(with.prove_process(&program, &run, &other, rng()).is_err());
    }
}

/// Which place a module has is for its size and the order to say, and a run is the same in all of them. Without a module that it needs it has no name, and no proof.
#[test]
fn a_run_is_the_same_wherever_its_modules_are() {
    for case in ["spawn-program", "fuel-limits", "libraries-called"] {
        let (of, module) = system_case(case);
        let others = stated::modules(&of);
        let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
        let all = folded::modules(&module, &others);
        assert!(all.len() > 1, "{case}");
        let name = |program| stated::run_process(&program, &module, system_case(case).0, 1 << 26).map(|(run, name)| (run.steps, name));
        let (_, own) = name(stated::process(&module, &others).unwrap()).unwrap();
        assert_eq!(name(folded::process(&all).unwrap()).unwrap().1, own, "{case}");
        let places: Vec<_> = all.iter().copied().map(Some).collect();
        let turned: Vec<_> = places.iter().rev().copied().collect();
        let apart: Vec<_> = places.iter().rev().flat_map(|one| [None, *one, None]).collect();
        for places in [turned, apart] {
            assert_eq!(name(stated::in_places(&places).unwrap()).unwrap().1, own, "{case}");
        }
        for left in 0..all.len() {
            let mut places = places.clone();
            places[left] = None;
            assert!(name(stated::in_places(&places).unwrap()).is_err(), "{case} without {left}");
        }
    }
}

#[test]
fn a_run_with_more_modules_than_places_is_refused_and_told_why() {
    let modules: Vec<Vec<u8>> = (0..33u8).map(|n| [&b"\0asm\x01\0\0\0"[..], &[0, 2, 1, n]].concat()).collect();
    let all: Vec<_> = modules.iter().map(|m| (&m[..], false)).collect();
    let why = folded::process(&all).err().unwrap().to_string();
    println!("{why}");
    assert!(why.starts_with("too many modules for a folded proof") || why.contains("begin"), "{why}");
}

/// A run that doesn't keep its rows makes them again while it is proved. It is one that would have few enough to keep them, so it only takes the smallest circuit.
#[test]
fn a_run_without_its_rows_folds_like_any_other() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (kept, name, known_by) = stated::run(&program, Some(&secret), &of, 1 << 24).unwrap();
    let given = stated::given(Some(&secret), &of);
    let long = program.passes(&given, 1 << 24, of.max_fuel, None, Keep { rows: 0, snaps: 2 }).unwrap();
    assert_eq!((long.steps, long.n_rows()), (kept.steps, kept.n_rows()));
    let size = What::Run.size_for(&program, &long).unwrap();
    assert_eq!(What::Run.size_for(&program, &kept), Some(size));
    let with = SetUp::new(What::Run, size).unwrap();
    let says = [name, known_by.unwrap()].concat();
    let proof = with.prove(&program, long, &says, rng()).unwrap();
    folded::verify(What::Run, &says, &proof).unwrap();
}

/// Any of these programs can be a hidden one.
#[test]
fn a_translation_has_a_size() {
    for name in ["private-balance", "private-notes"] {
        let (module, _) = case(name);
        let (_, secret) = stated::hide(&module, [7; 32]).unwrap();
        let (program, run, _) = stated::run_translation(&module, &secret, 1 << 28).unwrap();
        let size = What::Translation.size_for(&program, &run);
        println!("{name}: {} steps, {size:?}", run.steps);
        assert!(size.is_some(), "{name}: {:?}", run.n_rows());
    }
}

/// The list that checkers have is that of this source. If it isn't: `cargo run --release --example folded`.
#[test]
fn the_list_of_circuits_is_that_of_the_source() {
    let listed = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/folded.pins")).unwrap();
    assert!(folded::make_pins().unwrap() == listed, "folded.pins is of another source");
}
