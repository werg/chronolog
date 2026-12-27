//! A run's name is the one that the reference's result has, a proof of it holds, and for nothing else.

use std::path::Path;

use chronolog_run_statement::{self as statement, Digest, End, Field, PROCESS_RULES, outcome};
use chronolog_wasi_proof_core::{
    cas::blob_dag_hash,
    statement::{Invocation, RULES_VERSION},
};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    lower,
    machine::{Run, Runs, Space, chips},
    sizes::Sizes,
    stated::{self, Question},
    system::System,
};
use rand::rng;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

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
/// A case of the other provers' tests: its module, and what it is asked.
fn case(name: &str) -> (Vec<u8>, Question) {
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
    let args = v["args"].as_array().unwrap();
    let of = Question {
        salt: hex(&v["saltHex"]),
        args: args.iter().map(|a| text(a).into_bytes()).collect(),
        input: base64(v["stdinBase64"].as_str().unwrap()),
        environment: statement::environment(
            v["timeMs"].as_u64().unwrap(),
            v["intentId"].as_str().unwrap(),
            v["cwd"].as_str().unwrap(),
            &[("LANG", "C")],
        )
        .unwrap(),
        place: b"a log, a topic".to_vec(),
        max_fuel: v["maxFuel"].as_u64().unwrap(),
        max_memory: v["maxMemoryBytes"].as_u64().unwrap(),
    };
    (module, of)
}
fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
/// The run's name by what the reference interpreter does, and the fuel that it took.
fn by_reference(module: &[u8], of: &Question) -> (Digest, u64) {
    let done = exec::run(
        Invocation {
            args: of
                .args
                .iter()
                .map(|a| String::from_utf8(a.clone()).unwrap())
                .collect(),
            cwd: "/".into(),
            stdin: of.input.clone(),
            max_fuel: of.max_fuel,
            max_memory_bytes: of.max_memory,
            ..Default::default()
        },
        module,
    )
    .unwrap();
    let output: Value = serde_json::from_str(&done.output).unwrap();
    let journal: Value = serde_json::from_slice(&done.journal).unwrap();
    let fuel = journal["fuel"]["used"].as_u64().unwrap();
    let args = statement::args(of.args.iter().map(|a| &a[..])).unwrap();
    let limits = statement::limits(of.max_fuel, of.max_memory);
    let end = match output["rejected"].as_str() {
        None => End::Exit,
        Some("wasi:fuel_exhausted") => End::FuelExhausted,
        other => panic!("{other:?}"),
    };
    let code = output["exitCode"].as_i64().unwrap_or(0) as i32;
    let leaves = statement::leaves(hash, &of.salt, |f| match f {
        Field::Program => blob_dag_hash(module).to_vec().leak(),
        Field::Rules => PROCESS_RULES.as_bytes(),
        Field::Args => args.clone().leak(),
        Field::Input => &of.input,
        Field::Environment => &of.environment,
        Field::Limits => limits.to_vec().leak(),
        Field::Place => &of.place,
        Field::Outcome => outcome(end, code, 0).to_vec().leak(),
        Field::Stdout => output["stdout"]
            .as_str()
            .unwrap_or("")
            .as_bytes()
            .to_vec()
            .leak(),
        Field::Stderr => output["stderr"]
            .as_str()
            .unwrap_or("")
            .as_bytes()
            .to_vec()
            .leak(),
        Field::Fuel => fuel.to_le_bytes().to_vec().leak(),
        Field::Grants | Field::Effects | Field::Reads | Field::State | Field::Given => &[],
    });
    (statement::names(hash, &leaves).run, fuel)
}

#[test]
fn a_run_has_the_name_that_the_reference_gives_it_and_a_proof() {
    assert!(PROCESS_RULES.ends_with(RULES_VERSION));
    let (module, of) = case("private-balance");
    let program = stated::program(&module).unwrap();
    let (run, ..) = stated::run(&program, None, &of, 1 << 24).unwrap();
    println!(
        "{} lines, {} steps: {:?}",
        program.guest.as_ref().unwrap().lines.len(),
        run.steps,
        run.n_rows()
    );
    let proof = stated::prove(&program, None, &of, 1 << 24, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, by_reference(&module, &of).0);
    stated::verify(&program, &proof).unwrap();
    let mut other = proof.clone();
    other.run[31] ^= 1;
    assert!(stated::verify(&program, &other).is_err());
}

/// A program that nobody but the prover knows: the proof of a run and the proof of its translation name the same one.
#[test]
fn a_hidden_program_has_proofs() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let known_by = stated::commitment(&program, &secret).unwrap();
    // It takes the machine's own lowering to the same file
    let (_, run, by_translation) = stated::run_translation(&module, &secret, 1 << 30).unwrap();
    println!("{} steps to translate", run.steps);
    assert_eq!(by_translation, known_by);
    let proof = stated::prove(&program, Some(&secret), &of, 1 << 24, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, by_reference(&module, &of).0);
    stated::verify_hidden(&known_by, &proof).unwrap();
    let no = |known_by, proof| assert!(stated::verify_hidden(known_by, proof).is_err());
    let mut other = proof.clone();
    other.program.as_mut().unwrap()[3] ^= 1;
    no(&known_by, &other);
    let another = other.program.unwrap();
    no(&another, &other);
    let mut other = proof.clone();
    other.run[9] ^= 1;
    no(&known_by, &other);
    // It says nothing about a program that all know
    let known = stated::program(&module).unwrap();
    let mut other = proof.clone();
    assert!(stated::verify(&known, &other).is_err());
    other.program = None;
    assert!(stated::verify(&known, &other).is_err());
    // In a public run everybody could try which program it is
    let public = Question {
        salt: [0; 32],
        ..of
    };
    assert!(stated::run(&program, Some(&secret), &public, 1 << 24).is_err());
    assert!(stated::run(&known, None, &public, 1 << 24).is_ok());
}

/// Rows of a hidden program that its file doesn't have, or that say something else.
#[test]
fn a_hidden_program_is_the_one_that_was_hashed() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (run, ..) = stated::run(&program, Some(&secret), &of, 1 << 24).unwrap();
    let holds = |run: &Run| {
        let shards = run.split(1, &mut rng());
        let used = chips().into_iter().zip(&shards.sizes);
        let used = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
        let boundary = stated::hidden().boundary(&run.shown);
        let system = System::new(used, 1, false, 1);
        let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
        system.verify(&[], &boundary, &proof).is_ok()
    };
    assert!(holds(&run));
    let changed = |chip: &str, change: &dyn Fn(&mut Vec<u64>)| {
        let mut run = run.clone();
        change(run.rows_of(chip));
        holds(&run)
    };
    // A constant of a line, one line more, one cell more, one cell with another value, and a longer memory
    assert!(!changed("hidden lines", &|r| r[4] ^= 1));
    assert!(!changed("hidden lines", &|r| {
        let n = r.len() as u64 / 7;
        r.extend([1, n, 0, 0, 0, 0, 0])
    }));
    assert!(!changed("hidden cells", &|r| {
        let n = r.len() as u64 / 4;
        r.extend([1, n, Space::Memory.first_cell() + 5, 1])
    }));
    assert!(!changed("hidden cells", &|r| r[3] ^= 1));
    assert!(!changed("hidden ends", &|r| r[3] += 1));
}

/// Only names: the same code runs in every one of these.
#[test]
fn names_agree_at_the_limits() {
    let (module, of) = case("private-notes");
    let program = stated::program(&module).unwrap();
    let mine = |of: &Question| stated::run(&program, None, of, 1 << 24).map(|(_, name, _)| name);
    let (name, fuel) = by_reference(&module, &of);
    assert_eq!(mine(&of).unwrap(), name);
    // Refused input: another exit code, and an error output
    let mut bad = of.clone();
    bad.input.truncate(100);
    bad.args.push("ünïcode \"quoted\"".into());
    bad.args.push(vec![]);
    assert_eq!(mine(&bad).unwrap(), by_reference(&module, &bad).0);
    // No arguments and no input at all
    let none = Question {
        max_fuel: of.max_fuel,
        max_memory: of.max_memory,
        ..Default::default()
    };
    assert_eq!(mine(&none).unwrap(), by_reference(&module, &none).0);
    // As much fuel as it needs, and one less: then the name says so
    let mut tight = of.clone();
    tight.max_fuel = fuel;
    assert_eq!(mine(&tight).unwrap(), by_reference(&module, &tight).0);
    tight.max_fuel -= 1;
    let (short, all) = by_reference(&module, &tight);
    assert_eq!(all, fuel - 1);
    assert_eq!(mine(&tight).unwrap(), short);
    // Less memory than it takes
    let mut small = of.clone();
    small.max_memory = 65536;
    assert!(mine(&small).is_err());
}

/// Lists of arguments that no list has: one byte more, a second one that begins elsewhere, and two that are given as one.
#[test]
fn arguments_that_nobody_can_give_are_refused() {
    let (module, of) = case("private-balance");
    let program = stated::program(&module).unwrap();
    let args: Vec<&[u8]> = of.args.iter().map(|a| &a[..]).collect();
    assert!(args.len() > 1);
    let mut request = [[0; 32]; 3].concat();
    request.extend(statement::limits(1 << 40, 1 << 26));
    request.extend([0; 16]);
    let run = |given: Vec<(u64, u64)>| {
        let given = [given, lower::request(&request)].concat();
        program.run(&given, 1 << 24)
    };
    let changed = |change: fn(&mut Vec<(u64, u64)>)| {
        let mut given = lower::input(&args, &of.input);
        change(&mut given);
        run(given)
    };
    assert!(changed(|_| ()).is_ok());
    // The size of all, then where the second one begins
    assert!(changed(|given| given[1].1 += 1).is_err());
    assert!(changed(|given| given[2].1 += 1 << 32).is_err());
    assert!(run(lower::input(&[&args.join(&0)], &of.input)).is_err());
}

/// Whoever sees proofs of private runs can't tell which of them did more of what.
#[test]
fn proofs_of_different_runs_look_the_same() {
    let body = r#"(local $n i32) (local $a i64)
      (drop (call $size (i32.const 0) (i32.const 4)))
      (local.set $n (i32.load (i32.const 4)))
      (loop $l
        (local.set $a (i64.div_u (i64.mul (local.get $a) (i64.const 77)) (i64.const 3)))
        (br_if $l (i32.gt_s (local.tee $n (i32.sub (local.get $n) (i32.const 1))) (i32.const 0))))"#;
    let module = wat::parse_str(format!(
        r#"(module (import "wasi_snapshot_preview1" "args_sizes_get" (func $size (param i32 i32) (result i32)))
          (memory (export "memory") 1) (func (export "_start") {body}))"#
    ))
    .unwrap();
    let run = |salt: [u8; 32], n: usize, most: usize| {
        let of = Question {
            salt,
            args: vec![vec![b'x'; n]],
            max_fuel: 1 << 30,
            max_memory: 1 << 20,
            ..Default::default()
        };
        let program = stated::program(&module).unwrap();
        let proof = stated::prove(&program, None, &of, 1 << 24, 1 << most, rng()).unwrap();
        stated::verify(&program, &proof).unwrap();
        let bytes: Vec<usize> = proof.shards.proofs.iter().map(Vec::len).collect();
        (proof, bytes)
    };
    let (one, bytes) = run([1; 32], 3, 24);
    let (other, others) = run([2; 32], 300, 24);
    assert!(matches!(one.shards.sizes, Sizes::Class(_)));
    assert_eq!((&one.shards.sizes, bytes), (&other.shards.sizes, others));
    // More of one thing than a small class has room for, in shards
    let (many, bytes) = run([1; 32], 3000, 20);
    assert_eq!(many.shards.sizes, Sizes::Class(20));
    assert!(bytes.len() > 1);
    let program = stated::program(&module).unwrap();
    for sizes in [Sizes::Class(19), Sizes::Class(21), Sizes::Class(31)] {
        let mut wrong = many.clone();
        wrong.shards.sizes = sizes;
        assert!(stated::verify(&program, &wrong).is_err());
    }
    // Anybody can count what a public run did
    assert!(matches!(run([0; 32], 3, 24).0.shards.sizes, Sizes::Each(_)));
}

/// The way that the closing modules hash a file gives its BLAKE3, however long its two parts are.
#[test]
fn files_have_their_blake3() {
    use chronolog_wasm_native::lower::program::{Space, blake};
    let bytes: Vec<u8> = (0..64 * 1200u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let platform = blake3::platform::Platform::detect();
    let ours = |parts: [usize; 2]| {
        let of = [
            (Space::Lines, 0, parts[0] as u32),
            (Space::Image, 0, parts[1] as u32),
        ];
        blake::hash(&of, |state, blocks, number, n, first, last| {
            let mut words: [u32; 8] =
                std::array::from_fn(|i| (state.0[i / 2] >> (32 * (i % 2))) as u32);
            for i in 0..n {
                let block: Vec<u8> = match blocks {
                    blake::Blocks::Pair(both) => {
                        assert_eq!(n, 1);
                        both.0
                            .iter()
                            .flat_map(|s| s.0)
                            .flat_map(u64::to_le_bytes)
                            .collect()
                    }
                    blake::Blocks::At(space, from) => {
                        let part = if matches!(space, Space::Lines) {
                            0
                        } else {
                            parts[0] * 64
                        };
                        bytes[part + from as usize + 64 * i as usize..][..64].to_vec()
                    }
                };
                let flags = if i == 0 { first } else { 0 } | if i + 1 == n { last } else { 0 };
                let block = &block.as_chunks::<64>().0[0];
                platform.compress_in_place(&mut words, block, 64, number as u64, flags as u8);
            }
            state.0 =
                std::array::from_fn(|i| words[2 * i] as u64 | (words[2 * i + 1] as u64) << 32);
        })
    };
    assert_eq!(ours([0, 0]), None);
    let sizes = (1..=130).chain([255, 256, 257, 511, 512, 513, 1008, 1024, 1025, 1200]);
    for all in sizes {
        let whole = *blake3::hash(&bytes[..64 * all]).as_bytes();
        for first in [0, 1, 15, 16, 17, all / 2, all - 1, all] {
            let first = first.min(all);
            assert_eq!(
                ours([first, all - first]),
                Some(whole),
                "{first} of {all} blocks"
            );
        }
    }
}
