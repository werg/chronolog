//! Programs with several threads: the reference's names, and a thread begins with the globals of the one that started it.

use std::path::Path;

use chronolog_wasi_proof_core::{cas::blob_dag_hash, request, statement::{Invocation, Outcome}};
use chronolog_wasm_native::{
    bus::leftovers,
    lower,
    machine::{Keep, Lie, Passes, Program, REGIONS, Run, Runs, chips},
    stated,
};
use rand::rng;
use serde_json::Value;

const MOST: u64 = 1 << 26;

fn cases() -> Vec<Value> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(here.join("../system/cases.json")).unwrap()).unwrap()
}
fn read(case: &Value) -> (Vec<u8>, Invocation) {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (of, module) = request::read(&case["input"].to_string(), &here.join("../wasi/fixtures")).unwrap();
    (module, of)
}
fn program(module: &[u8], of: &Invocation) -> Program {
    let others = stated::modules(of);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    Program { pinned: false, ..stated::process(module, &others).unwrap() }
}
fn hex(name: &[u8]) -> String {
    name.iter().map(|b| format!("{b:02x}")).collect()
}
fn fits(program: &Program, run: &Run) -> bool {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(&run.shown));
    left.iter().take(6).for_each(|l| println!("left: {l:x?}"));
    left.is_empty()
}
fn accepted(program: &Program, run: &Run) -> [Option<bool>; 2] {
    let program = Program { pinned: true, ..program.clone() };
    let name = lower::output(&run.shown, 0).try_into().unwrap();
    [true, false].map(|open| {
        let make = || stated::prove_run(&program, run, open, 1 << 24, rng());
        let shards = std::panic::catch_unwind(std::panic::AssertUnwindSafe(make)).ok()?.ok()?;
        let proof = stated::Proof { run: name, program: None, shards };
        Some(stated::verify(&program, &proof).is_ok())
    })
}

#[test]
fn threads_run_as_by_the_reference() {
    let cases = cases();
    let of_threads = cases.iter().filter(|c| c["name"].as_str().unwrap().starts_with("threads-"));
    // This one takes a billion steps
    let mut wrong = vec![];
    for case in of_threads.filter(|c| c["name"] != "threads-long-turns") {
        let (module, of) = read(case);
        let program = program(&module, &of);
        let looked = stated::look_at_process(&program, &module, of, MOST);
        let how = match looked {
            Ok((steps, name)) if hex(&name) == case["journal"].as_str().unwrap()[..64] => {
                println!("{}: {steps} steps", case["name"]);
                continue;
            }
            Ok(_) => "another name".to_string(),
            Err(e) => e.to_string(),
        };
        wrong.push(format!("{}: {how}", case["name"]));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The program's first thread sets a global, starts another one, and sets it again. The other one ends the run with what it finds there.
#[test]
fn a_thread_begins_with_the_globals_of_the_one_that_started_it() {
    let module = wat::parse_str(
        r#"(module
          (import "wasi_ext" "thread_start" (func $start (param i32) (result i32)))
          (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (global $g (mut i32) (i32.const 1))
          (func (export "wasi_thread_start") (param i32 i32)
            (call $exit (i32.add (i32.add (global.get $g) (local.get 1)) (i32.load (i32.const 8)))))
          (func (export "_start")
            (global.set $g (i32.const 7))
            (if (i32.lt_s (call $start (i32.const 30)) (i32.const 0)) (then (call $exit (i32.const 99))))
            (global.set $g (i32.const 9)) (i32.store (i32.const 8) (i32.const 5))
            (loop $l (drop (call $yield)) (br $l))))"#,
    )
    .unwrap();
    let asked = || Invocation {
        args: vec!["prog".into()],
        cwd: "/".into(),
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 1 << 20,
        max_memory_bytes: 1 << 20,
        processes: Some("posix-processes-v1".into()),
        ..Default::default()
    };
    let theirs = chronolog_wasi_proof_core::reference::run(asked(), &module).unwrap();
    assert!(matches!(theirs.result.outcome, Outcome::Exit(42)));
    let program = program(&module, &asked());
    let request = lower::request(&asked().encode(&blob_dag_hash(&module)));
    let honest = program.run(&request, MOST).unwrap();
    let name = |run: &Run| lower::output(&run.shown, 0);
    assert_eq!(name(&honest), theirs.stated.names.run);
    assert!(fits(&program, &honest));
    assert_eq!(accepted(&program, &honest), [Some(true); 2]);
    // The first of the program's own globals, in the region of the second owner: as it is when the thread looks, or as if nobody had set it
    let unit = program.guest.as_ref().unwrap();
    let cell = REGIONS[1].0 ^ 2 << REGIONS[1].1 | (unit.first_global as u64 + lower::program::FIRST_GLOBAL as u64 + unit.of_memory as u64);
    for lie in [Lie::Late(cell), Lie::Fresh(cell)] {
        let run = program.passes(&request, MOST, u64::MAX, Some(lie), Keep { rows: usize::MAX, snaps: 1 }).unwrap();
        assert_ne!(name(&run), name(&honest), "{lie:?}");
        assert!(!fits(&program, &run), "{lie:?}");
        assert_eq!(accepted(&program, &run), [Some(false); 2], "{lie:?}");
    }
}
