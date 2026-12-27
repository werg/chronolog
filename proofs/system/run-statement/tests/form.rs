//! The same runs are named in `packages/canonical/src/run-statement.test.ts`.

use chronolog_run_statement::*;
use sha2::{Digest as _, Sha256};

fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}
const FUEL: [u8; 16] = [9, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0];
fn run(salt: &Digest) -> [Digest; 16] {
    run_with(salt, PROCESS_RULES, &outcome(End::Exit, -2, 0))
}
fn run_with(salt: &Digest, rules: &str, outcome: &[u8; 6]) -> [Digest; 16] {
    let args = args([&b"add"[..], "ü".as_bytes()]).unwrap();
    let environment =
        environment(1_700_000_000_000, "id", "/", &[("B", "2"), ("A", "1=1")]).unwrap();
    let limits = limits(1 << 40, 1 << 26);
    leaves(hash, salt, |f| match f {
        Field::Program => &[7; 32],
        Field::Rules => rules.as_bytes(),
        Field::Args => &args,
        Field::Input => &[0, 255],
        Field::Environment => &environment,
        Field::Limits => &limits,
        Field::Outcome => outcome,
        Field::Stdout => b"done\n",
        Field::Fuel => &FUEL,
        _ => &[],
    })
}

#[test]
fn a_run_has_the_name_that_all_give_it() {
    let public = names(hash, &run(&[0; 32]));
    let sealed = names(hash, &run(&[3; 32]));
    assert_eq!(
        [public.question, public.answer, public.run, sealed.run].map(|d| hex(&d)),
        [
            "ec9ee512759c519fd9b03ae0750df9dab990fce765af1ba8d8babe66eebcd360",
            "0587b01695b7c0e66319714650aaab70d5f3a39075ec2e087fc0b3a39f5e8f4a",
            "4c6a904300c0e7512af8cf71f2d01d958d7ebac4c9c09e7544d8a19f40f1fdb1",
            "6d2f729fe520fdd508a42662efdbb4067e618796b176692801569101d8fad885",
        ]
    );
}

#[test]
fn a_slice_says_that_it_is_one_whatever_it_ended_with() {
    let ends = [
        End::Exit,
        End::Signal,
        End::Trapped,
        End::FuelExhausted,
        End::StackExhausted,
        End::ModuleRejected,
        End::Deadlock,
    ];
    for (n, end) in ends.into_iter().enumerate() {
        assert_eq!(outcome(end, 0, 0), [n as u8, 0, 0, 0, 0, 0]);
        let slice = slice_outcome(SliceEnd::Ended(end), 0, 0);
        assert_eq!(slice, [0x80 | n as u8, 0, 0, 0, 0, 0]);
    }
    let suspended = |code| slice_outcome(SliceEnd::Suspended, code, 0);
    assert_eq!(suspended(0), [0x87, 0, 0, 0, 0, 0]);
    let last = slice_outcome(SliceEnd::Ended(End::Exit), -2, 0);
    let name = |o| hex(&names(hash, &run_with(&[3; 32], "a slice", &o)).run);
    assert_eq!(
        [name(last), name(suspended(1))],
        [
            "af542f7cdb227a132396cea0438977556af050d7c66ac64d8ecbde85335de5f6",
            "7669309dfe65820396edb08a3fc17b22765271bfb766f7a3abda513f22a4b4c7"
        ]
    );
}

#[test]
fn fields_that_no_run_can_have_are_refused() {
    assert_eq!(args([&b"a\0b"[..]]), None);
    assert_eq!(environment(0, "", "", &[("A=", "1")]), None);
    assert_eq!(environment(0, "", "", &[("A", "1"), ("A", "2")]), None);
}

#[test]
fn a_run_is_handed_over_with_the_fields_that_are_open() {
    let (salt, leaves) = ([3; 32], run(&[3; 32]));
    let open = |f: Field| match f {
        Field::Stdout => Some(&b"done\n"[..]),
        Field::Stderr => Some(&[][..]),
        _ => None,
    };
    let all = hand_over(hash, &salt, &leaves, open);
    assert_eq!(fuel(9, 7), FUEL);
    assert_eq!(
        hex(&hash(&[&all])),
        "436ddabe60568f3116373334a9ca87c503c1aa965ebd068819281c284c841b93"
    );
    let read = OpenRun::read(hash, &all).unwrap();
    assert_eq!(read.names, names(hash, &leaves));
    assert_eq!(FIELDS.map(|f| read.field(f)), FIELDS.map(open));
    // Any other byte, one more and one less. Another leaf that isn't open is another run
    for at in 0..all.len() {
        let mut other = all.clone();
        other[at] ^= 1;
        let read = OpenRun::read(hash, &other);
        assert!(
            read.is_none_or(|r| r.names.run != names(hash, &leaves).run),
            "{at}"
        );
    }
    assert!(OpenRun::read(hash, &all[..all.len() - 1]).is_none());
    assert!(OpenRun::read(hash, &[&all[..], &[0]].concat()).is_none());
    // The same field twice, and in another order
    let (head, stdout, stderr) = (&all[..512], &all[516..561], &all[561..]);
    for parts in [[stdout, stdout], [stderr, stdout]] {
        assert!(OpenRun::read(hash, &[head, &[2, 0, 0, 0], parts[0], parts[1]].concat()).is_none());
    }
}

#[test]
fn a_journal_says_by_which_image_a_run_took_other_proofs() {
    let (run, by) = ([1; 32], [2; 32]);
    assert_eq!(journal(&run, &[0; 32]), run);
    assert_eq!(journal(&run, &by), [run, by].concat());
    assert!(stands_by(&journal(&run, &[0; 32]), &by) && stands_by(&journal(&run, &by), &by));
    assert!(
        !stands_by(&journal(&run, &by), &[3; 32]) && !stands_by(&[run, [0; 32]].concat(), &[0; 32])
    );
    assert!(!stands_by(&[], &by) && !stands_by(&[0; 33], &by) && !stands_by(&[2; 96], &by));
}

#[test]
fn the_rules_of_slices_change_with_those_of_runs() {
    let of_runs = chronolog_run_statement::PROCESS_RULES;
    assert_eq!(chronolog_run_statement::SLICE_RULES, of_runs.replacen(' ', " quantum ", 1));
}
