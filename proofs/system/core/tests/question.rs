//! What a run was asked is what its statement says: no two invocations that a program can tell apart have one question.
use chronolog_wasi_proof_core::{reference, statement::Invocation};

mod common;
use common::case;

/// The question's leaves, and the output.
fn asked(name: &str, change: impl FnOnce(&mut Invocation)) -> Result<(Vec<[u8; 32]>, String), String> {
    let (mut inv, module) = case(name);
    change(&mut inv);
    let (inv, module) = Invocation::decode(&inv.encode(&module)).ok_or("no invocation")?;
    reference::run(inv, &module).map(|f| (f.stated.leaves[1..8].to_vec(), f.output()))
}
fn env(of: &[(&str, &str)]) -> Vec<(String, String)> {
    of.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}
/// `other` has no run, or another question than `honest`, or the same output.
fn told_apart(name: &str, honest: impl FnOnce(&mut Invocation), other: impl FnOnce(&mut Invocation)) {
    let honest = asked(name, honest).unwrap();
    if let Ok(other) = asked(name, other) {
        assert!(other.0 != honest.0 || other.1 == honest.1, "{name}: one question, and\n{}\n{}", honest.1, other.1);
    }
}

/// Is the request of `name` read, once `twice` has named something there again?
fn read(name: &str, twice: impl FnOnce(&mut Invocation)) -> bool {
    let (mut inv, module) = case(name);
    assert!(Invocation::decode(&inv.encode(&module)).is_some(), "{name}");
    twice(&mut inv);
    Invocation::decode(&inv.encode(&module)).is_some()
}

#[test]
fn no_list_names_anything_twice() {
    // With `UID` as 0 and then as 1000 the statement said 1000, and the run wrote what only user 0 may write
    assert!(!read("spawn-program", |inv| inv.env = env(&[("UID", "0"), ("UID", "1000")])));
    assert!(!read("spawn-program", |inv| inv.packages.push(inv.packages[0].clone())));
    assert!(!read("spawn-program", |inv| inv.executables.push(inv.executables[0].clone())));
    assert!(!read("spawn-program", |inv| inv.executables[0].env = env(&[("A", "1"), ("A", "1")])));
    assert!(!read("spawn-program", |inv| inv.writes = vec!["t".into(), "t".into()]));
    assert!(!read("device-asks", |inv| inv.answers.push(inv.answers[0].clone())));
    assert!(!read("drive-ls-stat", |inv| {
        let names = inv.drive.dirs.values_mut().find(|names| !names.is_empty()).unwrap();
        names.push(names[0].clone());
    }));
}
#[test]
fn a_variable_given_twice_names_no_content() {
    let note = case("content-environment").0.env[0].1.clone();
    told_apart("content-environment", |inv| inv.env = env(&[("NOTE", "")]), |inv| inv.env = env(&[("NOTE", &note), ("NOTE", "")]));
}
#[test]
fn a_child_elsewhere_has_the_folder_that_its_parent_was_given() {
    let ask = |inv: &mut Invocation| inv.args = vec!["content".into(), "s:{\"package\":\"tool\",\"args\":[\"tool\",\"env\",\"PWD\"],\"cwd\":\"/tmp\",\"stdin\":\"\"}".into()];
    told_apart("spawn-program", ask, |inv| { ask(inv); inv.env = env(&[("PWD", "/mnt")]) });
}
