//! The proofs in `../fixtures` hold, and nothing near them does. All devices take these proofs without being told to, so this is what stands between them and a false one.

use std::{panic::AssertUnwindSafe, path::Path};

use chronolog_wasm_native::{sizes::Sizes, stated::Shards};
use chronolog_wasm_native_checker::{
    By, holds,
    wire::{self, With},
};

const PUBLIC: &str = "private-balance-public";
const HIDDEN_RUN: &str = "private-balance-hidden-run";
const HIDDEN_PROGRAM: &str = "private-balance-hidden-program";
const NOTES: &str = "private-notes-public";
const ALL: [&str; 4] = [PUBLIC, HIDDEN_RUN, HIDDEN_PROGRAM, NOTES];

struct Fixture {
    proof: Vec<u8>,
    run: Vec<u8>,
    program: Option<[u8; 32]>,
    module: Vec<u8>,
}

fn fixture(name: &str) -> Fixture {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let file = |file: &str| std::fs::read(here.join("../fixtures").join(name).join(file));
    Fixture {
        proof: file("proof.bin").unwrap(),
        run: file("run.bin").unwrap(),
        program: file("program.bin").ok().map(|p| p.try_into().unwrap()),
        module: module(&name[..name.find("-public").or(name.find("-hidden")).unwrap()]),
    }
}
fn module(name: &str) -> Vec<u8> {
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../packages/peer-session/wasm");
    std::fs::read(wasm.join(format!("{name}.wasm"))).unwrap()
}
impl Fixture {
    fn by(&self) -> By<'_> {
        self.program.map_or(By::Module(&self.module), By::Hidden)
    }
}

/// A panic is no yes: as WebAssembly it ends the checker.
fn takes(proof: &[u8], run: &[u8], by: By) -> bool {
    std::panic::catch_unwind(AssertUnwindSafe(|| holds(proof, run, by))).unwrap_or(false)
}
/// Quiet about the panics that are expected, those inside of the check.
fn quiet() {
    std::panic::set_hook(Box::new(|panic| {
        if panic
            .location()
            .is_some_and(|l| l.file().ends_with("refusals.rs"))
        {
            eprintln!("{panic}");
        }
    }));
}

#[test]
fn each_holds_for_its_run_and_its_program() {
    for name in ALL {
        let f = fixture(name);
        assert!(takes(&f.proof, &f.run, f.by()), "{name}");
    }
}

/// Somebody stopped the program, enlarged the balance in its memory, and proved its last slice from there. That proof is right (docs/WASM_NATIVE_JOBS.md), and it is of no run.
#[test]
fn the_last_slice_of_a_job_is_no_run() {
    quiet();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/private-balance-last-slice");
    let [proof, run] = ["proof.bin", "run.bin"].map(|f| std::fs::read(here.join(f)).unwrap());
    let module = module("private-balance");
    let slices = chronolog_wasm_native::slices::program(&module).unwrap();
    let (_, shards) = wire::read(&proof).unwrap();
    let as_slice = chronolog_wasm_native::stated::Proof {
        run: run[..].try_into().unwrap(),
        program: None,
        shards,
    };
    chronolog_wasm_native::stated::verify(&slices, &as_slice).unwrap();
    assert!(!takes(&proof, &run, By::Module(&module)));
    let whole = fixture(PUBLIC);
    assert!(!takes(&proof, &whole.run, By::Module(&module)));
    for name in [HIDDEN_RUN, HIDDEN_PROGRAM] {
        let f = fixture(name);
        assert!(!takes(&proof, &f.run, f.by()) && !takes(&proof, &run, f.by()));
    }
}

#[test]
fn none_holds_for_another_run_or_another_program() {
    quiet();
    let all = ALL.map(fixture);
    for (i, f) in all.iter().enumerate() {
        for (j, g) in all.iter().enumerate().filter(|(j, _)| *j != i) {
            // The same run by a program that is shown and by one that isn't has one name
            if f.run != g.run {
                assert!(!takes(&f.proof, &g.run, f.by()), "{i} with the run of {j}");
            }
            assert!(
                !takes(&g.proof, &f.run, f.by()),
                "{i} with the proof of {j}"
            );
        }
        for at in [0, 13, 31] {
            let mut run = f.run.clone();
            run[at] ^= 1;
            assert!(!takes(&f.proof, &run, f.by()), "{i}, byte {at} of the run");
        }
        for run in [&f.run[..31], &[&f.run[..], &[0]].concat(), &[]] {
            assert!(!takes(&f.proof, run, f.by()));
        }
    }
    let [public, hidden_run, _, notes] = &all;
    for f in [public, hidden_run] {
        assert!(!takes(&f.proof, &f.run, By::Module(&notes.module)));
        // The same code with something behind it that never runs is another program, too
        let other = [&f.module[..], &[0, 2, 1, b'x']].concat();
        assert!(!takes(&f.proof, &f.run, By::Module(&other)));
        assert!(!takes(&f.proof, &f.run, By::Module(&[])));
    }
}

#[test]
fn a_known_program_is_not_shown_as_a_hidden_one_nor_the_reverse() {
    quiet();
    let [known, hidden] = [PUBLIC, HIDDEN_PROGRAM].map(fixture);
    let commitment = hidden.program.unwrap();
    for by in [[0; 32], commitment, known.run.clone().try_into().unwrap()] {
        assert!(!takes(&known.proof, &known.run, By::Hidden(by)));
    }
    assert!(!takes(
        &hidden.proof,
        &hidden.run,
        By::Module(&hidden.module)
    ));
    for at in 0..32 {
        let mut other = commitment;
        other[at] ^= 1;
        // Without the sums it would take a second for each
        if at % 8 == 0 {
            assert!(
                !takes(&hidden.proof, &hidden.run, By::Hidden(other)),
                "{at}"
            );
        }
    }
    // The other kind of sizes, so that the sizes alone don't decide it
    let [(_, a), (_, b)] = [&known, &hidden].map(|f| wire::read(&f.proof).unwrap());
    let swapped = |sizes: &Sizes, proofs: &Shards| {
        let (sizes, proofs) = (sizes.clone(), proofs.proofs.clone());
        wire::write(With::Names, &Shards { sizes, proofs })
    };
    assert!(!takes(
        &swapped(&b.sizes, &a),
        &known.run,
        By::Hidden(commitment)
    ));
    assert!(!takes(
        &swapped(&b.sizes, &a),
        &known.run,
        By::Module(&known.module)
    ));
    assert!(!takes(
        &swapped(&a.sizes, &b),
        &hidden.run,
        By::Hidden(commitment)
    ));
}

/// Which module of ours a proof is made with is in the open, and nobody can take one for the other.
#[test]
fn a_proof_with_the_system_is_not_taken() {
    quiet();
    for name in ALL {
        let f = fixture(name);
        let (with, shards) = wire::read(&f.proof).unwrap();
        assert_eq!(with, With::Names);
        let other = wire::write(With::System, &shards);
        assert!(!takes(&other, &f.run, f.by()), "{name}");
    }
}

#[test]
fn no_byte_can_be_changed() {
    quiet();
    for (name, places) in [
        (PUBLIC, 48),
        (HIDDEN_RUN, 24),
        (HIDDEN_PROGRAM, 48),
        (NOTES, 16),
    ] {
        let f = fixture(name);
        let (_, shards) = wire::read(&f.proof).unwrap();
        let head = f.proof.len() - shards.proofs[0].len();
        // All of what stands before the proof itself, its first bytes and its last ones, and places all over it
        let body = f.proof.len() - head;
        let all = (0..head)
            .chain((0..places).map(|i| head + body * i / places + i % 16))
            .chain([
                head,
                head + 31,
                head + 32,
                f.proof.len() - 17,
                f.proof.len() - 1,
            ]);
        for at in all {
            for bit in [1, 0x80] {
                let mut proof = f.proof.clone();
                proof[at] ^= bit;
                assert!(!takes(&proof, &f.run, f.by()), "{name}: byte {at}, {bit}");
            }
        }
    }
}

#[test]
fn no_bytes_can_be_missing_or_more() {
    quiet();
    for name in [PUBLIC, HIDDEN_PROGRAM] {
        let f = fixture(name);
        let n = f.proof.len();
        for cut in [0, 1, 14, 15, 16, 17, 60, 64, n / 2, n - 16, n - 1] {
            assert!(
                !takes(&f.proof[..cut], &f.run, f.by()),
                "{name} cut at {cut}"
            );
        }
        for more in [&[0][..], &[0; 16], &f.proof] {
            assert!(!takes(&[&f.proof[..], more].concat(), &f.run, f.by()));
        }
        // More bytes that the length counts
        let (with, mut shards) = wire::read(&f.proof).unwrap();
        for more in [1, 16, 32] {
            let mut longer = shards.clone();
            longer.proofs[0].resize(shards.proofs[0].len() + more, 0);
            assert!(
                !takes(&wire::write(with, &longer), &f.run, f.by()),
                "{more} more"
            );
        }
        // Another number of shards, also with the same proof twice
        let one = shards.proofs[0].clone();
        for proofs in [vec![], vec![one.clone(), one.clone()], vec![one, vec![]]] {
            shards.proofs = proofs;
            assert!(!takes(&wire::write(with, &shards), &f.run, f.by()));
        }
    }
}

#[test]
fn a_proof_in_another_form_is_not_read() {
    let f = fixture(PUBLIC);
    let rest = f.proof.strip_prefix(wire::FORMAT).unwrap();
    assert!(wire::read(&f.proof).is_some());
    for other in [
        &b"wasm-native/v0\0"[..],
        b"wasm-native/v2\0",
        b"wasm-native/v1",
        b"",
    ] {
        assert!(wire::read(&[other, rest].concat()).is_none());
    }
    // What is read is written in the same way: there is one form of each proof
    for name in ALL {
        let f = fixture(name);
        let (with, shards) = wire::read(&f.proof).unwrap();
        assert_eq!(wire::write(with, &shards), f.proof, "{name}");
    }
    assert!(wire::read(&[&f.proof[..], &vec![0; wire::MAX_BYTES]].concat()).is_none());
}

#[test]
fn a_table_of_another_size_is_refused() {
    quiet();
    let f = fixture(PUBLIC);
    let (with, shards) = wire::read(&f.proof).unwrap();
    let Sizes::Each(each, seconds) = &shards.sizes else {
        panic!("a public run has each table's size")
    };
    let with = |sizes: Sizes| {
        let proofs = shards.proofs.clone();
        takes(
            &wire::write(with, &Shards { sizes, proofs }),
            &f.run,
            f.by(),
        )
    };
    assert!(with(shards.sizes.clone()));
    for k in 0..each.len() {
        let others = match each[k] {
            Some(n) => vec![Some(n - 1), Some(n + 1), None],
            None => vec![Some(3)],
        };
        for other in others {
            let mut sizes = each.clone();
            sizes[k] = other;
            assert!(!with(Sizes::Each(sizes, seconds.clone())), "{k} {other:?}");
        }
        // Another second table, or one where there is none
        for other in [3, each[k].map_or(4, |n| n.saturating_sub(1))] {
            let mut sizes = seconds.clone();
            sizes.retain(|(of, _)| *of != k);
            sizes.push((k, other));
            sizes.sort();
            assert!(sizes == *seconds || !with(Sizes::Each(each.clone(), sizes)), "{k} {other}");
        }
    }
    for sizes in [
        vec![],
        each[1..].to_vec(),
        [&each[..], &[None]].concat(),
        vec![Some(31); each.len()],
    ] {
        assert!(!with(Sizes::Each(sizes, seconds.clone())));
    }
    for i in 0..seconds.len() {
        let mut less = seconds.clone();
        less.remove(i);
        assert!(!with(Sizes::Each(each.clone(), less)));
    }
    assert!(!with(Sizes::Each(each.clone(), [&seconds[..], &[(255, 3)]].concat())));
    let f = fixture(HIDDEN_PROGRAM);
    let (with, shards) = wire::read(&f.proof).unwrap();
    let Sizes::Class(class) = shards.sizes else {
        panic!("a hidden run has a class")
    };
    for other in (0..=40).chain([254]).filter(|c| *c != class) {
        let sizes = Sizes::Class(other);
        let proofs = shards.proofs.clone();
        assert!(
            !takes(
                &wire::write(with, &Shards { sizes, proofs }),
                &f.run,
                f.by()
            ),
            "{other}"
        );
    }
}
