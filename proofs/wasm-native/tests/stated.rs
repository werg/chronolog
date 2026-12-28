//! A run's name is the one that the reference's result has, a proof of it holds, and for nothing else.

use std::path::Path;

use chronolog_run_statement::{self as statement, Digest};
use chronolog_wasi_proof_core::{request, statement::Invocation};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    lower,
    machine::{Run, Runs, Space, chips},
    sizes::{Kind, Sizes, of_class},
    stated::{self, Question},
    system::System,
};
use rand::rng;
use serde_json::Value;

/// A case of the other provers' tests: its module, and what it is asked.
fn case(name: &str) -> (Vec<u8>, Question) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../system/fixtures");
    let cases: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("../cases.json")).unwrap()).unwrap();
    let mut cases = cases.as_array().unwrap().iter();
    let input = &cases.find(|c| c["name"] == name).unwrap()["input"];
    let (asked, module) = request::read(&input.to_string(), &fixtures).unwrap();
    let all = asked.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let time = asked.time_ms as u64;
    let of = Question {
        salt: asked.salt,
        args: asked.args.into_iter().map(String::into_bytes).collect(),
        input: asked.stdin,
        environment: statement::environment(time, &asked.intent_id, &variables)
            .unwrap(),
        place: b"a log, a topic".to_vec(),
        max_fuel: asked.max_fuel,
        max_memory: asked.max_memory_bytes,
    };
    (module, of)
}
/// The name that the older provers give the run, and the fuel that it took. The question has the environment as bytes, of which this reads the parts.
fn by_reference(module: &[u8], of: &Question) -> (Digest, u64) {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let (time, rest) = of.environment.split_at(8);
    let mut rest = rest.split(|b| *b == 0).map(text);
    let intent_id = rest.next().unwrap();
    let variables = rest.filter(|v| !v.is_empty());
    let asked = Invocation {
        args: of.args.iter().map(|a| text(a)).collect(),
        env: variables
            .map(|v| {
                v.split_once('=')
                    .map(|(k, v)| (k.into(), v.into()))
                    .unwrap()
            })
            .collect(),
        intent_id,
        time_ms: i64::from_le_bytes(time.try_into().unwrap()),
        stdin: of.input.clone(),
        salt: of.salt,
        place: of.place.clone(),
        max_fuel: of.max_fuel,
        max_memory_bytes: of.max_memory,
        ..Default::default()
    };
    let done = exec::run(asked, module).unwrap();
    (done.stated.names.run, done.result.fuel_used)
}

#[test]
fn a_run_has_the_name_that_the_reference_gives_it_and_a_proof() {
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
    // The same tables, but said one by one, as only a run in the open may have them
    let Sizes::Class(class) = proof.shards.sizes else {
        panic!("a class")
    };
    let mut other = proof.clone();
    let each = of_class(Kind::Hidden, class, proof.shards.count());
    other.shards.sizes = Sizes::Each(each, vec![]);
    let said = stated::verify_hidden(&known_by, &other).unwrap_err().to_string();
    assert!(said.contains("tables of just its size"), "{said}");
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
    let (_, name, _) = stated::run(&known, None, &public, 1 << 24).unwrap();
    // But for one that nobody hides, whose run has the same name as if it were known
    let (open, by_all) = stated::in_the_open(&module).unwrap();
    let (_, same, known_by) = stated::run(&open, Some(&by_all), &public, 1 << 24).unwrap();
    assert_eq!((same, known_by), (name, stated::commitment(&open, &by_all)));
    assert!(stated::hide(&module, *b"a program that everybody may see").is_err());
}

/// Rows of a hidden program that its file doesn't have, or that say something else.
#[test]
fn a_hidden_program_is_the_one_that_was_hashed() {
    let (module, of) = case("private-balance");
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (run, ..) = stated::run(&program, Some(&secret), &of, 1 << 24).unwrap();
    let holds = |run: &Run| {
        let shards = run.split(&program, 1, &mut rng());
        let used = chips().into_iter().zip(&shards.sizes);
        let used = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
        let boundary = stated::hidden().boundary(run, &run.shown);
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
        let n = r.len() as u64 / 8;
        r.extend([1, n, 0, 0, 0, 0, 0, 0])
    }));
    // A line that the run reads and is said not to be, and the other way around
    for read in [0, 1] {
        assert!(!changed("hidden lines", &|r| {
            let row = r.chunks_mut(8).find(|row| row[7] == read);
            row.expect("a line like that")[7] ^= 1;
        }));
    }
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
        environment: of.environment.clone(),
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
    let (other, others) = run([2; 32], 100, 24);
    assert!(matches!(one.shards.sizes, Sizes::Class(_)));
    assert_eq!((&one.shards.sizes, bytes), (&other.shards.sizes, others));
    // More of one thing than a small class has room for, in shards
    let (many, bytes) = run([1; 32], 400, 20);
    assert_eq!(many.shards.sizes, Sizes::Class(20));
    assert!(bytes.len() > 1);
    let program = stated::program(&module).unwrap();
    for sizes in [Sizes::Class(19), Sizes::Class(21), Sizes::Class(31)] {
        let mut wrong = many.clone();
        wrong.shards.sizes = sizes;
        assert!(stated::verify(&program, &wrong).is_err());
    }
    // Anybody can count what a public run did
    assert!(matches!(run([0; 32], 3, 24).0.shards.sizes, Sizes::Each(..)));
}

/// Where some tables are just too small, a run that anybody can repeat has second ones for them. It isn't for the prover to say more with that.
#[test]
fn a_chip_can_have_a_second_table() {
    use chronolog_wasm_native::machine::{BLIND, HIDDEN, LEAST};
    let module = |n: usize| {
        let body = "(local.set $a (i64.add (i64.mul (local.get $a) (i64.const 77)) (i64.const 3)))".repeat(8);
        let text = format!(
            r#"(module (memory (export "memory") 1) (func (export "_start") (local $a i64) (local $n i32)
              (local.set $n (i32.const {n}))
              (loop $l {body} (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#
        );
        wat::parse_str(text).unwrap()
    };
    let of = Question {
        max_fuel: 1 << 30,
        max_memory: 1 << 20,
        ..Default::default()
    };
    // Which lengths need it follows from the tables, so this looks for one
    let (program, proof) = [1100, 1300, 1700, 2100, 2500]
        .into_iter()
        .find_map(|n| {
            let program = stated::program(&module(n)).unwrap();
            let proof = stated::prove(&program, None, &of, 1 << 24, 1 << 24, rng()).unwrap();
            stated::verify(&program, &proof).unwrap();
            let split = matches!(&proof.shards.sizes, Sizes::Each(_, seconds) if !seconds.is_empty());
            split.then_some((program, proof))
        })
        .expect("a run with tables just too small");
    let Sizes::Each(firsts, seconds) = &proof.shards.sizes else { unreachable!() };
    let (chip, second) = seconds[0];
    // It's only done where it halves what is committed to
    let committed = |firsts: &[Option<usize>], seconds: &[(usize, usize)]| {
        let all = chips();
        let each = firsts.iter().enumerate().filter_map(|(k, log)| Some((k, (*log)?)));
        let tables = each.chain(seconds.iter().copied()).map(|(k, log)| (all[k].clone(), log));
        chronolog_wasm_native::system::log_committed(&tables.collect::<Vec<_>>(), 1)
    };
    let mut whole = firsts.clone();
    for (chip, _) in seconds {
        whole[*chip] = whole[*chip].map(|log| log + 1);
    }
    assert_eq!(committed(firsts, seconds) + 1, committed(&whole, &[]));
    let refused = |firsts: &[Option<usize>], seconds: Vec<(usize, usize)>, why: &str| {
        let mut wrong = proof.clone();
        wrong.shards.sizes = Sizes::Each(firsts.to_vec(), seconds);
        let said = stated::verify(&program, &wrong).unwrap_err().to_string();
        assert!(said.contains(why), "{said}");
    };
    const NONE: &str = "sizes that no proof has";
    refused(firsts, vec![(chip, second), (chip, second)], NONE);
    refused(firsts, vec![(chip, firsts[chip].unwrap())], NONE);
    refused(firsts, vec![(chip, LEAST - 1)], NONE);
    refused(firsts, vec![(firsts.len(), LEAST)], NONE);
    refused(firsts, vec![(HIDDEN.start, LEAST)], NONE);
    let mut blind = firsts.clone();
    blind[BLIND] = Some(LEAST + 1);
    refused(&blind, vec![(BLIND, LEAST)], NONE);
    // Sizes that there could be, but not those of this proof
    let mut wrong = proof.clone();
    wrong.shards.sizes = Sizes::Each(firsts.clone(), vec![(chip, second + 1)]);
    assert!(stated::verify(&program, &wrong).is_err());
    wrong.shards.sizes = Sizes::Each(firsts.clone(), vec![]);
    assert!(stated::verify(&program, &wrong).is_err());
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

/// What a run of this module has to say for a proof of it, beside the reference's name for it.
fn begun(module: &[u8], variables: &[(&str, &str)]) -> (Result<Digest, String>, Digest) {
    let of = Question {
        environment: statement::environment(0, &"0".repeat(64), variables).unwrap(),
        max_fuel: 1 << 24,
        max_memory: 1 << 20,
        ..Default::default()
    };
    let program = stated::program(module).unwrap();
    let ran = stated::run(&program, None, &of, 1 << 22);
    (ran.map(|(_, name, _)| name).map_err(|e| e.to_string()), by_reference(module, &of).0)
}

/// Every C program of the OS asks where it is, of its environment and of the root before it does anything.
#[test]
fn a_c_program_begins_as_under_the_reference() {
    let module = wat::parse_str(include_str!("begins.wat")).unwrap();
    let (mine, theirs) = begun(&module, &[]);
    assert_eq!(mine.unwrap(), theirs);
    let of = Question {
        environment: statement::environment(0, &"0".repeat(64), &[]).unwrap(),
        max_fuel: 1 << 24,
        max_memory: 1 << 20,
        ..Default::default()
    };
    let program = stated::program(&module).unwrap();
    let proof = stated::prove(&program, None, &of, 1 << 22, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, theirs);
    stated::verify(&program, &proof).unwrap();
}

/// Where the machine has no answer of its own, there is no proof, though the reference runs on.
#[test]
fn what_only_a_run_with_files_answers_has_no_proof() {
    let program = |call: &str| {
        wat::parse_str(format!(
            r#"(module
              (import "wasi_snapshot_preview1" "environ_sizes_get" (func $environ_sizes (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
              (import "wasi_ext" "proc_chdir" (func $chdir (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 8) "/tmp x . /")
              (func (export "_start") (drop {call})))"#
        ))
        .unwrap()
    };
    let chdir = |fd: i32, at: u32, len: u32| format!("(call $chdir (i32.const {fd}) (i32.const {at}) (i32.const {len}))");
    let stat = |fd: i32, at: u32, len: u32| format!("(call $stat (i32.const {fd}) (i32.const 1) (i32.const {at}) (i32.const {len}) (i32.const 64))");
    let sizes = String::from("(call $environ_sizes (i32.const 64) (i32.const 68))");
    // The root, under each of its names, has one
    for call in [chdir(-100, 17, 1), stat(3, 15, 1), sizes.clone()] {
        let (mine, theirs) = begun(&program(&call), &[]);
        assert_eq!(mine.as_ref(), Ok(&theirs), "{call}");
    }
    for call in [chdir(-100, 8, 4), chdir(-100, 13, 1), chdir(9, 15, 1), stat(3, 13, 1), stat(3, 8, 4), stat(1, 15, 1)] {
        let (mine, _) = begun(&program(&call), &[]);
        assert!(mine.as_ref().is_err_and(|why| why.contains("no proof")), "{call}: {mine:?}");
    }
    // A name from the private use area sorts otherwise for the runtime than in the statement, when another is from beyond the first 65,536 characters
    let (mine, _) = begun(&program(&sizes), &[("\u{e000}", "1"), ("\u{10000}", "2")]);
    assert!(mine.as_ref().is_err_and(|why| why.contains("no proof")), "{mine:?}");
    // Where the list of the variables lies on their text
    let over = wat::parse_str(
        r#"(module
          (import "wasi_snapshot_preview1" "environ_get" (func $environ (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "_start") (drop (call $environ (i32.const 64) (i32.const 66)))))"#,
    )
    .unwrap();
    let (mine, _) = begun(&over, &[("PWD", "/")]);
    assert!(mine.as_ref().is_err_and(|why| why.contains("no proof")), "{mine:?}");
}

/// The variables lie in memory as the runtime puts them there, in the order of their names.
#[test]
fn a_run_with_variables_is_named_as_under_the_reference() {
    let module = wat::parse_str(include_str!("begins.wat")).unwrap();
    let many = [("PWD", "/"), ("HOME", "/tmp"), ("A", "1=2"), ("EMPTY", ""), ("a", "\u{e9} \u{e000}")];
    for variables in [&many[..1], &many] {
        let (mine, theirs) = begun(&module, variables);
        assert_eq!(mine.as_ref(), Ok(&theirs), "{variables:?}");
    }
}

/// What a standard file is, and that it is closed, as `base64` asks before it ends. What was closed answers as any number without a file.
#[test]
fn a_program_that_closes_its_standard_files_is_named_as_under_the_reference() {
    let (mine, theirs) = begun(&wat::parse_str(include_str!("closes.wat")).unwrap(), &[]);
    assert_eq!(mine.unwrap(), theirs);
    // The root stays open
    let close = wat::parse_str(
        r#"(module
          (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "_start") (drop (call $close (i32.const 3)))))"#,
    )
    .unwrap();
    let (mine, _) = begun(&close, &[]);
    assert!(mine.as_ref().is_err_and(|why| why.contains("no proof")), "{mine:?}");
}

/// Writes so many bytes of one value to standard output, and then to the error output.
fn writes((byte, n): (u8, u32), (other, m): (u8, u32)) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 3)
          (func $put (param $fd i32) (param $byte i32) (param $n i32)
            (memory.fill (i32.const 1024) (local.get $byte) (local.get $n))
            (i32.store (i32.const 0) (i32.const 1024))
            (i32.store (i32.const 4) (local.get $n))
            (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
          (func (export "_start")
            (call $put (i32.const 1) (i32.const {byte}) (i32.const {n}))
            (call $put (i32.const 2) (i32.const {other}) (i32.const {m}))))"#
    ))
    .unwrap()
}

/// Whether the reference records the standard output of this run in its output, and not as a blob that the output names.
fn inline(module: &[u8]) -> bool {
    let asked = Invocation { intent_id: "0".repeat(64), max_fuel: 1 << 24, max_memory_bytes: 1 << 20, ..Default::default() };
    exec::run(asked, module).unwrap().result.stdout.root.is_none()
}

/// An output that is no text, or too large for an output of 64 KiB with it, is named by reference, and the run's name says which were.
#[test]
fn what_a_run_wrote_is_named_as_under_the_reference_also_by_reference() {
    let same = |out: (u8, u32), err: (u8, u32)| {
        let (mine, theirs) = begun(&writes(out, err), &[]);
        assert_eq!(mine.as_ref(), Ok(&theirs), "{out:?} {err:?}");
    };
    let none = (0, 0);
    same((0xaa, 8), none);
    same((b'a', 5), (0xff, 3));
    same((0x80, 1), (0x80, 1));
    // What is no text takes no room in the output, though it counts when the output is long enough to be looked at
    same((b'a', 100), (0x80, 20_000));
    // The last length that the reference keeps in the output, and the first that it doesn't: as it is, with six bytes for each in JSON, and with the error output taking the room
    let cases: [(fn(u32) -> ((u8, u32), (u8, u32)), u32, u32); 3] = [
        (|n| ((b'a', n), (0, 0)), 60_000, 66_000),
        (|n| ((1, n), (0, 0)), 10_000, 11_000),
        (|n| ((b'a', 10), (b'\n', n)), 30_000, 34_000),
    ];
    for (of, mut fits, mut not) in cases {
        while not - fits > 1 {
            let at = (fits + not) / 2;
            let (out, err) = of(at);
            if inline(&writes(out, err)) { fits = at } else { not = at }
        }
        for n in [fits, not] {
            let (out, err) = of(n);
            same(out, err);
        }
    }
}
