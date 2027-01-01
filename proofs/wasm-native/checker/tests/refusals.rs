//! The proofs in `../fixtures` hold, and nothing near them does. All devices take these proofs without being told to, so this is what stands between them and a false one.

use std::{panic::AssertUnwindSafe, path::Path};

use chronolog_wasm_native::{
    batch::Entry,
    listed::Beside,
    sizes::Sizes,
    stated::{self, Shards},
};
use chronolog_wasm_native_checker::{
    By, Listed, all_hold, holds, known_by, slice_chain_holds, translated,
    wire::{self, Read, With},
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
        module: module(
            &name[..["-folded", "-public", "-hidden"].iter().find_map(|end| name.find(end)).unwrap()],
        ),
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
/// A proof of one shard after another, as it is read.
fn read(proof: &[u8]) -> (With, Shards) {
    match wire::read(proof) {
        Some(Read::Shards(with, shards)) => (with, shards),
        other => panic!("not shards: {}", other.is_some()),
    }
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
    let [proof, run, shown] = ["proof.bin", "run.bin", "shown.bin"].map(|f| std::fs::read(here.join(f)).unwrap());
    let module = module("private-balance");
    let slices = chronolog_wasm_native::slices::program(&module).unwrap();
    let checked = chronolog_wasm_native::stated::checked(&slices).unwrap();
    let (_, shards) = read(&proof);
    let shown: [u8; chronolog_wasm_native::slices::SHOWS] = shown.try_into().unwrap();
    chronolog_wasm_native::stated::verify_slice_by(&checked, &shown, &shards).unwrap();
    assert!(!takes(&proof, &run, By::Module(&module)));
    let whole = fixture(PUBLIC);
    assert!(!takes(&proof, &whole.run, By::Module(&module)));
    for name in [HIDDEN_RUN, HIDDEN_PROGRAM] {
        let f = fixture(name);
        assert!(!takes(&proof, &f.run, f.by()) && !takes(&proof, &run, f.by()));
    }
}

/// A run beside the system, and a slice of a job, by the roots of the modules that they know.
#[test]
fn roots_are_taken_for_what_they_are_of() {
    quiet();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let file = |name: &str| std::fs::read(here.join(name)).unwrap();
    let slices: serde_json::Value = serde_json::from_slice(&file("private-balance-job/slices.json")).unwrap();
    let hex = slices["slices"][1]["statement"].as_str().unwrap();
    let slice: Vec<u8> = (0..160).map(|i| u8::from_str_radix(&hex[2 * i..][..2], 16).unwrap()).collect();
    let (module, other) = (module("private-balance"), module("private-notes"));
    let listed = |beside, module: &[u8]| Listed { beside, root: stated::rooted(beside, module, false).unwrap() };
    for (beside, proof, run) in [
        (Beside::Nothing, file("private-balance-public/proof.bin"), file("private-balance-public/run.bin")),
        (Beside::System, file("private-balance-system/proof.bin"), file("private-balance-system/run.bin")),
        (Beside::Slices, file("private-balance-job/proof-1.bin"), slice),
    ] {
        let by = |roots: &[Listed]| takes(&proof, &run, By::Roots(roots));
        let root = listed(beside, &module);
        assert!(by(&[root]), "{beside:?}");
        // How many modules a run knows is part of what is proved
        assert!(!by(&[]) && !by(&[root, root]) && !by(&[root, listed(beside, &other)]));
        assert!(!by(&[listed(beside, &other)]));
        // As a root of something else it isn't looked at, and one of something else isn't one of this
        for wrong in [Beside::Nothing, Beside::System, Beside::Slices].into_iter().filter(|b| *b != beside) {
            assert!(!by(&[Listed { beside: wrong, ..root }]) && !by(&[listed(wrong, &module)]));
            assert!(!by(&[Listed { beside, ..listed(wrong, &module) }]), "{beside:?} {wrong:?}");
        }
        for table in [0, 1] {
            for more in [true, false] {
                let mut changed = root;
                changed.root.log_rows[table] = if more { root.root.log_rows[table] + 1 } else { root.root.log_rows[table] - 1 };
                assert!(!by(&[changed]));
            }
        }
        let mut changed = root;
        changed.root.root[31] ^= 1;
        assert!(!by(&[changed]));
        // Without its roots a proof with the system says nothing, and one of a slice holds by the module, too
        assert_eq!(takes(&proof, &run, By::Module(&module)), beside != Beside::System);
        // What stands before a proof doesn't make it one of something else
        for with in [With::Names, With::System, With::Slice] {
            let of = [Beside::Nothing, Beside::System, Beside::Slices][with as usize % 4];
            let said = wire::write(with, &read(&proof).1);
            if said != proof {
                assert!(!takes(&said, &run, By::Roots(&[root])) && !takes(&said, &run, By::Roots(&[listed(of, &module)])));
            }
        }
        let bytes = wire::write_root(&root);
        assert_eq!(wire::read_roots(&[bytes, bytes].concat()), Some(vec![root, root]));
        assert!(wire::read_roots(&bytes[1..]).is_none());
        for (at, wrong) in [(0, 0), (0, 6), (1, 2), (1, 25), (2, 2), (2, 25)] {
            let mut bytes = bytes;
            bytes[at] = wrong;
            assert!(wire::read_roots(&bytes).is_none(), "{at} {wrong}");
        }
    }
}

#[test]
fn slice_chain_holds_and_refuses_tampering() {
    quiet();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/private-balance-slice-chain");
    let proof = std::fs::read(here.join("proof.bin")).unwrap();
    let statement = std::fs::read(here.join("statement.bin")).unwrap();
    let roots_bytes = std::fs::read(here.join("roots.bin")).unwrap();
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(here.join("meta.json")).unwrap()).unwrap();
    let step_count = meta["stepCount"].as_u64().unwrap() as u32;
    let size = meta["size"].as_u64().unwrap() as u8;
    let roots = wire::read_roots(&roots_bytes).unwrap();
    let check = |p: &[u8], s: &[u8], n: u32, sz: u8, r: &[Listed]| {
        std::panic::catch_unwind(AssertUnwindSafe(|| slice_chain_holds(p, s, n, sz, r))).unwrap_or(false)
    };
    assert!(check(&proof, &statement, step_count, size, &roots), "honest slice chain must hold");
    // Wrong statement fields (job, from_state, to_state, gave)
    for at in [0, 31, 32, 63, 64, 95, 96, 127] {
        let mut bad = statement.clone();
        bad[at] ^= 1;
        assert!(!check(&proof, &bad, step_count, size, &roots), "tampered statement byte {at} refused");
    }
    // Wrong statement length
    assert!(!check(&proof, &statement[..32], step_count, size, &roots));
    // Wrong step count
    assert!(!check(&proof, &statement, 0, size, &roots));
    assert!(!check(&proof, &statement, step_count - 1, size, &roots));
    assert!(!check(&proof, &statement, step_count + 1, size, &roots));
    // Wrong roots / flipped proof byte / truncated proof
    let mut bad_roots = roots.clone();
    bad_roots[0].root.root[0] ^= 1;
    assert!(!check(&proof, &statement, step_count, size, &bad_roots));
    for at in [0, 15, 16, proof.len() / 2, proof.len() - 1] {
        let mut bad = proof.clone();
        bad[at] ^= 1;
        assert!(!check(&bad, &statement, step_count, size, &roots), "flipped proof byte {at} refused");
    }
    assert!(!check(&proof[..proof.len() - 1], &statement, step_count, size, &roots));
}

/// A command by a folded proof: only by the roots of its modules as folded proofs have them, and by no others, none more and none less.
#[test]
fn a_folded_command_is_taken_for_its_modules_alone() {
    quiet();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/spawn-program-folded");
    let [proof, run] = ["proof.bin", "run.bin"].map(|f| std::fs::read(dir.join(f)).unwrap());
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system/fixtures");
    let [content, tool] = ["wat/content.wasm", "tool.wasm"].map(|f| std::fs::read(fixtures.join(f)).unwrap());
    let listed = |beside, module: &[u8]| Listed { beside, root: stated::rooted(beside, module, false).unwrap() };
    let (own, started, other) = (listed(Beside::Folded, &content), listed(Beside::Folded, &tool), listed(Beside::Folded, &module("private-balance")));
    let by = |run: &[u8], roots: &[Listed]| takes(&proof, run, By::Roots(roots));
    assert!(by(&run, &[own, started]));
    assert_eq!(std::fs::read(dir.join("roots.bin")).unwrap(), [wire::write_root(&own), wire::write_root(&started)].concat());
    let unfolded = |module: &[u8]| listed(Beside::System, module);
    let relabelled = Listed { beside: Beside::System, ..started };
    for wrong in [
        &[][..],
        &[own],
        &[started],
        &[started, own],
        &[own, other],
        &[own, started, other],
        &[own, started, started],
        &[own, started, other, other, other],
        &[unfolded(&content), unfolded(&tool)],
        &[own, relabelled],
    ] {
        assert!(!by(&run, wrong), "{wrong:?}");
    }
    let mut changed = run.clone();
    changed[0] ^= 1;
    assert!(!by(&changed, &[own, started]) && !takes(&proof, &run, By::Module(&content)));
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
    let [(_, a), (_, b)] = [&known, &hidden].map(|f| read(&f.proof));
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
        let (with, shards) = read(&f.proof);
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
        let (_, shards) = read(&f.proof);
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
        let (with, mut shards) = read(&f.proof);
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
    // Nor one that says it is of a kind that there isn't, or isn't any more (3)
    for kind in [3, 10, u8::MAX] {
        assert!(wire::read(&[wire::FORMAT, &[kind], &rest[1..]].concat()).is_none(), "{kind}");
    }
    // What is read is written in the same way: there is one form of each proof
    for name in ALL {
        let f = fixture(name);
        let (with, shards) = read(&f.proof);
        assert_eq!(wire::write(with, &shards), f.proof, "{name}");
    }
    assert!(wire::read(&[&f.proof[..], &vec![0; wire::MAX_BYTES]].concat()).is_none());
}

#[test]
fn no_proof_is_handed_out_that_a_device_refuses_for_its_size() {
    let (with, mut shards) = read(&fixture(ALL[0]).proof);
    let rest = wire::write(with, &shards).len() - shards.proofs[0].len();
    shards.proofs[0].resize(wire::MAX_BYTES - rest, 0);
    let bytes = wire::hand_out(with, &shards).expect("just as many as a device takes");
    assert!(wire::read(&bytes).is_some());
    shards.proofs[0].push(0);
    let why = wire::hand_out(with, &shards).unwrap_err().to_string();
    assert!(why.starts_with(chronolog_wasm_native::stated::TOO_LARGE), "{why}");
    assert!(wire::read(&wire::write(with, &shards)).is_none());
}

#[test]
fn a_table_of_another_size_is_refused() {
    quiet();
    let f = fixture(PUBLIC);
    let (with, shards) = read(&f.proof);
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
    let (with, shards) = read(&f.proof);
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

/// Folded: a run of a program that is known, and one of a hidden program with that program's translation.
const FOLDED: &str = "private-balance-folded-public";
const FOLDED_HIDDEN: &str = "private-balance-folded-hidden-program";

fn translation() -> Fixture {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let proof = std::fs::read(here.join(FOLDED_HIDDEN).join("translation.bin")).unwrap();
    Fixture {
        proof,
        ..fixture(FOLDED_HIDDEN)
    }
}
fn is_translated(proof: &[u8], program: &[u8]) -> bool {
    std::panic::catch_unwind(AssertUnwindSafe(|| translated(proof, program))).unwrap_or(false)
}

#[test]
fn folded_proofs_hold_for_what_they_say() {
    quiet();
    let [known, hidden] = [FOLDED, FOLDED_HIDDEN].map(fixture);
    let translation = translation();
    let image = hidden.program.unwrap();
    // The same program with the same salt, as in the proof that isn't folded
    assert_eq!(fixture(HIDDEN_PROGRAM).program, Some(image));
    assert!(takes(&known.proof, &known.run, By::Module(&known.module)));
    assert!(takes(&hidden.proof, &hidden.run, By::Hidden(image)));
    assert!(is_translated(&translation.proof, &image));
    for f in [&known, &hidden, &translation] {
        let Some(Read::Folded(what, folded)) = wire::read(&f.proof) else { panic!("folded") };
        assert_eq!(wire::write_folded(what, &folded), f.proof);
    }

    // Another program, whether it is shown or not. The commitment to a known program is one of a hidden program to whoever is asked about one: to trust it is up to them
    let notes = module("private-notes");
    let longer = [&known.module[..], &[0, 2, 1, b'x']].concat();
    for module in [&notes[..], &longer, &[]] {
        assert!(!takes(&known.proof, &known.run, By::Module(module)));
    }
    assert!(!takes(&hidden.proof, &hidden.run, By::Module(&hidden.module)));
    assert!(!takes(&known.proof, &known.run, By::Hidden(image)));
    let (program, secret) = stated::in_the_open(&known.module).unwrap();
    let open = stated::commitment(&program, &secret).unwrap();
    assert!(takes(&known.proof, &known.run, By::Hidden(open)));
    for at in 0..32 {
        let mut other = image;
        other[at] ^= 1;
        assert!(!takes(&hidden.proof, &hidden.run, By::Hidden(other)));
        assert!(!is_translated(&translation.proof, &other));
        let [mut a, mut b] = [&known.run, &hidden.run].map(|run| run.clone());
        a[at] ^= 1;
        b[at] ^= 1;
        assert!(!takes(&known.proof, &a, By::Module(&known.module)));
        assert!(!takes(&hidden.proof, &b, By::Hidden(image)));
    }

    // A translation as a run, and a run as a translation: by its number, and with the other's number
    assert!(!takes(&translation.proof, &hidden.run, By::Hidden(image)));
    assert!(!is_translated(&hidden.proof, &image));
    let (kind, n) = (wire::FORMAT.len(), |k: usize| [&hidden, &translation][k].proof[wire::FORMAT.len()]);
    assert_ne!(n(0), n(1));
    let [mut run, mut other] = [&hidden, &translation].map(|f| f.proof.clone());
    run[kind] = n(1);
    other[kind] = n(0);
    assert!(!is_translated(&run, &image));
    assert!(!takes(&other, &hidden.run, By::Hidden(image)));
    assert!(!is_translated(&translation.proof, &image[..31]));
    assert!(!is_translated(&fixture(HIDDEN_PROGRAM).proof, &image));
}

#[test]
fn no_byte_of_a_folded_proof_can_be_changed() {
    quiet();
    for (name, f, of_run) in [
        (FOLDED, fixture(FOLDED), true),
        (FOLDED_HIDDEN, fixture(FOLDED_HIDDEN), true),
        ("its translation", translation(), false),
    ] {
        let holds = |proof: &[u8]| match of_run {
            true => takes(proof, &f.run, f.by()),
            false => is_translated(proof, &f.program.unwrap()),
        };
        let (n, head) = (f.proof.len(), wire::FORMAT.len() + 2);
        for at in (0..head + 2).chain((0..64).map(|i| head + (n - head) * i / 64 + i % 16)).chain([n - 17, n - 1]) {
            for bit in [1, 0x80] {
                let mut proof = f.proof.clone();
                proof[at] ^= bit;
                assert!(!holds(&proof), "{name}: byte {at}, {bit}");
            }
        }
        for size in 0..=u8::MAX {
            let mut proof = f.proof.clone();
            proof[head - 1] = size;
            assert_eq!(holds(&proof), size == f.proof[head - 1], "{name}: size {size}");
        }
        for cut in [0, 1, 14, 15, 16, 17, 60, n / 2, n - 16, n - 1] {
            assert!(!holds(&f.proof[..cut]), "{name} cut at {cut}");
        }
        for more in [&[0][..], &[0; 16], &f.proof] {
            assert!(!holds(&[&f.proof[..], more].concat()));
        }
    }
}

/// One proof for all of the folded ones above.
#[test]
fn a_batch_holds_for_its_list_alone() {
    quiet();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/private-balance-folded-batch");
    let [proof, list] = ["proof.bin", "list.bin"].map(|f| std::fs::read(here.join(f)).unwrap());
    let holds = |proof: &[u8], list: &[u8]| {
        std::panic::catch_unwind(AssertUnwindSafe(|| all_hold(proof, list))).unwrap_or(false)
    };
    let [known, hidden] = [FOLDED, FOLDED_HIDDEN].map(fixture);
    let program = hidden.program.unwrap();
    let run = |f: &Fixture, program| Entry::Run {
        name: f.run.clone().try_into().unwrap(),
        program,
    };
    // What a checker makes himself: a known program's place in the list is by its module
    let known_by = known_by(&known.module).unwrap();
    let all = [run(&known, known_by), run(&hidden, program), Entry::Translation { program }];
    assert_eq!(wire::write_list(&all), list);
    assert_eq!(wire::read_list(&list).unwrap(), all);
    assert!(holds(&proof, &list));

    let [a, b, c] = all;
    for wrong in [
        &[][..],
        &[a, b],
        &[b, a, c],
        &[a, b, c, c],
        &[run(&known, program), b, c],
        &[a, run(&hidden, known_by), c],
        &[a, b, Entry::Translation { program: known_by }],
    ] {
        assert!(!holds(&proof, &wire::write_list(wrong)), "{wrong:?}");
    }
    for at in 0..list.len() {
        let mut other = list.clone();
        other[at] ^= 1;
        assert!(!holds(&proof, &other), "byte {at} of the list");
    }
    for cut in [0, 1, 64, 65, list.len() - 1] {
        assert!(!holds(&proof, &list[..cut]));
    }
    assert!(!holds(&proof, &[&list[..], &[0]].concat()));
    let n = proof.len();
    for at in (0..18).chain((0..64).map(|i| 18 + (n - 18) * i / 64)).chain([n - 1]) {
        let mut other = proof.clone();
        other[at] ^= 1;
        assert!(!holds(&other, &list), "byte {at}");
    }
    assert!(!holds(&proof[..n - 16], &list));
    assert!(!holds(&[&proof[..], &[0; 16]].concat(), &list));

    // A proof of one thing is none of a list, and the reverse
    for f in [&known, &hidden, &translation()] {
        assert!(!holds(&f.proof, &list));
        assert!(!takes(&proof, &f.run, f.by()));
    }
    assert!(!is_translated(&proof, &program));
}
