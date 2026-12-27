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
fn run(salt: &Digest) -> [Digest; 16] {
    let args = args([&b"add"[..], "ü".as_bytes()]).unwrap();
    let environment =
        environment(1_700_000_000_000, "id", "/", &[("B", "2"), ("A", "1=1")]).unwrap();
    let limits = limits(1 << 40, 1 << 26);
    let outcome = outcome(End::Exit, -2, 0);
    leaves(hash, salt, |f| match f {
        Field::Program => &[7; 32],
        Field::Rules => PROCESS_RULES.as_bytes(),
        Field::Args => &args,
        Field::Input => &[0, 255],
        Field::Environment => &environment,
        Field::Limits => &limits,
        Field::Outcome => &outcome,
        Field::Stdout => b"done\n",
        Field::Fuel => &[9, 0, 0, 0, 0, 0, 0, 0],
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
            "d82a2b3ad60aae4a5dd6b4d76bcd3d40362ba4367798ee021c9e3ef24647313e",
            "0d3a61d804f65282a9c224fe365f71bc4c5b9e6554b936b9ba4cfdd94e22cf6e",
            "1a674fb52c1462f7ee9665fa7acbc9e8ed0eac0a3d9ae961d0af3a5f041c691f",
        ]
    );
}

#[test]
fn fields_that_no_run_can_have_are_refused() {
    assert_eq!(args([&b"a\0b"[..]]), None);
    assert_eq!(environment(0, "", "", &[("A=", "1")]), None);
    assert_eq!(environment(0, "", "", &[("A", "1"), ("A", "2")]), None);
}
