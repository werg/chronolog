//! The kernel's part of `#!`: what a first line says, as Linux reads it, and that a proof takes the line from the file that the statement names.
use chronolog_wasi_proof_core::content::{CasNode, Hash};
use chronolog_wasi_proof_core::host::Executable;
use chronolog_wasi_proof_core::script::{script_line, ScriptLine};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::reference;

mod common;
use common::{node, text, without};

/// `guests/process-state/script-lines.py` made them on Linux, and `packages/materializer/src/wasi-proc-v3-own-state.test.ts` reads them too.
#[test]
fn a_first_line_says_what_it_says_on_linux() {
    let lines: serde_json::Value = serde_json::from_str(include_str!("../../fixtures/script-lines.json")).unwrap();
    let lines = lines.as_array().unwrap();
    assert!(lines.len() > 20);
    for line in lines {
        let file: Vec<u8> = (0..line["file"].as_str().unwrap().len()).step_by(2).map(|i| u8::from_str_radix(&line["file"].as_str().unwrap()[i..i + 2], 16).unwrap()).collect();
        let said = script_line(&file[..file.len().min(256)]).ok().map(|ScriptLine { interpreter, argument }| (interpreter, argument));
        let expected = line["interpreter"].as_str().map(|interpreter| (interpreter.to_string(), line["argument"].as_str().map(String::from)));
        assert_eq!(said, expected, "{}", line["file"]);
    }
}

const GREET: &str = "#!/bin/process-calls  told by a package \nnobody reads this\n";
fn run(change: impl FnOnce(&mut Invocation)) -> Result<(String, Vec<u8>), String> {
    let (mut inv, module) = common::case("calls-scripts");
    change(&mut inv);
    let (inv, module) = Invocation::decode(&inv.encode(&module)).unwrap();
    reference::run(inv, &module).map(|f| (String::from_utf8_lossy(&f.result.stdout.bytes).into_owned(), f.journal))
}
fn refused(change: impl FnOnce(&mut Invocation), why: &str) {
    let said = run(change).expect_err("a refusal");
    assert!(said.contains(why), "{said}");
}

#[test]
fn a_prover_gives_no_other_script_than_the_one_that_is_named() {
    let (said, journal) = run(|_| {}).unwrap();
    assert!(said.contains("told by a package"), "{said}");
    // Another line, in a package and on the drive
    refused(|inv| { let at = text(inv, GREET); inv.drive.nodes.insert(at, CasNode { bytes: GREET.replace("told", "sold").into(), links: vec![] }) }, "WITNESS_FORGED");
    refused(|inv| { let at = text(inv, GREET); without(inv, &at) }, "WITNESS_MISSING");
    let on_drive = |inv: &Invocation| -> Hash { *inv.drive.nodes.iter().find(|(_, n)| n.bytes.starts_with(b"#!/bin/process-calls told\n")).expect("the drive's script").0 };
    refused(|inv| { let at = on_drive(inv); let mut other = node(inv, &at); other.bytes[21] = b's'; inv.drive.nodes.insert(at, other) }, "WITNESS_FORGED");
    // Not a program either: the run that says so has another name
    let as_program = run(|inv| {
        let package = inv.packages.iter().find(|(name, _)| name == "greet").unwrap().1.clone();
        let module = inv.executables[0].module.clone();
        inv.executables.push(Executable { package, bin: "greet".into(), module, env: vec![], limits: Default::default() });
    });
    assert!(as_program.is_err() || as_program.unwrap().1 != journal);
}
