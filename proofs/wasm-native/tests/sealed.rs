//! A sealed run's journal is the one that the reference makes, a proof of it holds, and for nothing else.

use std::path::Path;

use chronolog_wasi_proof_core::{host::Executable, statement::Invocation};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{lower, sealed};
use rand::rng;
use serde_json::Value;

fn hex(v: &Value) -> [u8; 32] {
    let s = v.as_str().unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn base64(s: &str) -> Vec<u8> {
    let of = |c: u8| {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            .iter()
            .position(|x| *x == c)
            .unwrap() as u32
    };
    let s = s.trim_end_matches('=').as_bytes();
    s.chunks(4)
        .flat_map(|c| {
            (c.iter()
                .enumerate()
                .fold(0, |n, (i, c)| n | of(*c) << (18 - 6 * i))
                .to_be_bytes())[1..c.len()]
                .to_vec()
        })
        .collect()
}
/// A case of the other provers' tests.
fn case(name: &str) -> (Vec<u8>, Invocation) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let cases: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("cases.json")).unwrap()).unwrap();
    let v = &cases
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()["input"];
    let module = std::fs::read(fixtures.join(v["module"].as_str().unwrap())).unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let inv = Invocation {
        args: v["args"].as_array().unwrap().iter().map(text).collect(),
        env: v["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), text(v)))
            .collect(),
        cwd: text(&v["cwd"]),
        stdin: base64(v["stdinBase64"].as_str().unwrap()),
        time_ms: v["timeMs"].as_i64().unwrap(),
        intent_id: text(&v["intentId"]),
        max_fuel: v["maxFuel"].as_u64().unwrap(),
        max_memory_bytes: v["maxMemoryBytes"].as_u64().unwrap(),
        salt: hex(&v["saltHex"]),
        purpose: hex(&v["purposeHex"]),
        reference: hex(&v["referenceHex"]),
        executables: v["executables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Executable {
                package: text(&e["package"]),
                bin: text(&e["bin"]),
                module: module.clone(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    (module, inv)
}
fn copy(inv: &Invocation) -> Invocation {
    Invocation::decode(&inv.encode(&[])).unwrap().0
}

#[test]
fn a_journal_is_the_one_of_the_reference_and_has_a_proof() {
    let (module, inv) = case("private-balance");
    let by_reference = String::from_utf8(exec::run(copy(&inv), &module).unwrap().journal).unwrap();
    let program = sealed::program(&module).unwrap();
    let (run, _) = sealed::run(&program, copy(&inv), 1 << 24).unwrap();
    println!(
        "{} lines, {} steps: {:?}",
        program.lines.len(),
        run.steps,
        run.n_rows()
    );
    let proof = sealed::prove(&program, inv, 1 << 24, 1 << 25, rng()).unwrap();
    assert_eq!(
        String::from_utf8(proof.journal.clone()).unwrap(),
        by_reference
    );
    sealed::verify(&program, &proof).unwrap();
    for at in [proof.journal.len() / 2, proof.journal.len() - 4] {
        let mut other = proof.clone();
        other.journal[at] ^= 1;
        assert!(sealed::verify(&program, &other).is_err());
    }
}

/// Only journals: the same code runs in every one of these.
#[test]
fn journals_agree_at_the_limits() {
    let (module, inv) = case("private-notes");
    let program = sealed::program(&module).unwrap();
    let same = |inv: &Invocation| {
        let mine = sealed::run(&program, copy(inv), 1 << 24).map(|(_, journal)| journal);
        (mine.ok(), exec::run(copy(inv), &module).unwrap().journal)
    };
    let (mine, theirs) = same(&inv);
    assert_eq!(mine.unwrap(), theirs);
    // Refused input: another exit code, and an error output
    let mut bad = copy(&inv);
    bad.stdin.truncate(100);
    bad.args.push("ünïcode \"quoted\"".into());
    let (mine, theirs) = same(&bad);
    assert_eq!(mine.unwrap(), theirs);
    // As much fuel as it needs, and one less
    let mut tight = copy(&inv);
    let run = lower::lower(
        &chronolog_wasm_compiler::compile_module(
            &module,
            1 << 32,
            false,
            chronolog_wasm_compiler::TargetArch::PortableIr,
        )
        .unwrap(),
    )
    .unwrap();
    let args: Vec<&[u8]> = inv.args.iter().map(|a| a.as_bytes()).collect();
    let shown = run
        .run(&lower::input(&args, &inv.stdin), 1 << 24)
        .unwrap()
        .shown;
    tight.max_fuel = shown.fuel
        + shown
            .values
            .iter()
            .find(|(k, _)| *k == lower::SHOWN_FUEL)
            .unwrap()
            .1;
    let (mine, theirs) = same(&tight);
    assert_eq!(mine.unwrap(), theirs);
    tight.max_fuel -= 1;
    assert!(same(&tight).0.is_none());
    // Less memory than it takes
    let mut small = copy(&inv);
    small.max_memory_bytes = 65536;
    assert!(same(&small).0.is_none());
}

/// A list of arguments that no list has: five bytes, though there are none.
#[test]
fn arguments_that_nobody_can_give_are_refused() {
    let (module, inv) = case("private-balance");
    let program = sealed::program(&module).unwrap();
    let mut request = copy(&inv);
    let stdin = std::mem::take(&mut request.stdin);
    let args = std::mem::take(&mut request.args);
    request.executables.clear();
    let run = |change: fn(&mut Vec<(u64, u64)>)| {
        let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
        let mut given = lower::input(&args, &stdin);
        change(&mut given);
        program.run(
            &[given, lower::request(&request.encode(&[]))].concat(),
            1 << 24,
        )
    };
    assert!(run(|_| ()).is_ok());
    // The size of all, then where the second one begins
    assert!(run(|given| given[1].1 += 1).is_err());
    assert!(run(|given| given[2].1 += 1 << 32).is_err());
}
