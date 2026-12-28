//! Programs that load libraries: the reference's names, and nobody calls what another module has, or goes on there, but by the lines and the table that all agree on.

use std::path::Path;

use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, cas_node_hash, cas_ref},
    content::CasNode,
    host::Executable,
    reference, request,
    statement::{Invocation, Outcome},
    vfs::VfsEntry,
};
use chronolog_wasm_native::{
    bus::leftovers,
    listed::Beside,
    lower,
    machine::{Class, Program, Run, Runs, Space, chips},
    stated,
};
use rand::rng;
use serde_json::Value;

const MOST: u64 = 1 << 25;

/// A run of `main` with these files under `/mnt`.
fn asked(files: &[(&str, &[u8])]) -> Invocation {
    let mut of = Invocation {
        args: vec!["prog".into()],
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 20_000_000,
        max_memory_bytes: 1 << 24,
        processes: Some("posix-processes-v1".into()),
        ..Default::default()
    };
    of.drive.mounted = true;
    for (name, bytes) in files {
        let hash = cas_node_hash(bytes, &[]);
        let entry = VfsEntry { kind: "file".into(), size: Some(bytes.len() as i64), blob: Some(cas_ref(&hash)), ..Default::default() };
        of.drive.entries.insert(format!("/{name}"), Some(entry));
        of.drive.nodes.insert(hash, CasNode { bytes: bytes.to_vec(), links: vec![] });
    }
    of
}
fn program(module: &[u8], of: &Invocation) -> Program {
    let others = stated::modules(of);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    stated::process(module, &others).unwrap()
}
fn run_of(program: &Program, module: &[u8], of: Invocation) -> Run {
    program.run(&lower::request(&of.encode(&blob_dag_hash(module))), MOST).unwrap()
}
fn sound(program: &Program, run: &Run) -> bool {
    let used = chips().into_iter().zip(&run.logs).filter_map(|(c, log)| log.map(|_| c));
    let wrong = used.zip(run.columns()).find_map(|(c, t)| c.check(&t).err());
    if let Some(wrong) = wrong {
        println!("a row: {wrong}");
        return false;
    }
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(run, &run.shown));
    left.iter().take(6).for_each(|l| println!("left: {l:x?}"));
    left.is_empty()
}
/// Whether a verifier takes a proof of it, open and hiding. `None`: there is no such proof.
fn accepted(program: &Program, run: &Run) -> [Option<bool>; 2] {
    let name = lower::output(&run.shown, 0).try_into().unwrap();
    [true, false].map(|open| {
        let make = || stated::prove_run(&program, run, open, 1 << 24, rng());
        let shards = std::panic::catch_unwind(std::panic::AssertUnwindSafe(make)).ok()?.ok()?;
        let proof = stated::Proof { run: name, program: None, shards };
        Some(stated::verify(&program, &proof).is_ok())
    })
}
fn case(name: &str) -> (Vec<u8>, Invocation, String) {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases: Value = serde_json::from_slice(&std::fs::read(here.join("../system/cases.json")).unwrap()).unwrap();
    let case = cases.as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
    let (of, module) = request::read(&case["input"].to_string(), &here.join("../system/fixtures")).unwrap();
    (module, of, case["run"].as_str().unwrap().into())
}

#[test]
fn a_library_is_called_as_by_the_reference() {
    let mut wrong = vec![];
    for name in ["libraries-called", "libraries-missing", "libraries-trapping", "libraries-atomics", "libraries-atomics-all", "libraries-waits", "libraries-threads", "libraries-throw", "libraries-uncaught", "libraries-throw-early", "libraries-throw-alloc", "libraries-start-inside", "libraries-nest-inside", "libraries-throw-cxx"] {
        let (module, of, theirs) = case(name);
        let program = program(&module, &of);
        match stated::run_process(&program, &module, of, MOST) {
            Err(e) => wrong.push(format!("{name}: {e}")),
            Ok((run, mine)) => {
                println!("{name}: {} steps", run.steps);
                if mine.iter().map(|b| format!("{b:02x}")).collect::<String>() != theirs {
                    wrong.push(format!("{name}: another name"));
                } else if !sound(&program, &run) {
                    wrong.push(format!("{name}: rows that don't fit"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The reference has no proofs of these
    for name in ["libraries-forked", "libraries-other-type"] {
        let (module, of, _) = case(name);
        assert!(stated::run_process(&program(&module, &of), &module, of, MOST).is_err(), "{name}");
    }
    // Nor has the runtime of these
    for (name, args) in [("looks-inside", &["prog"][..]), ("nests-inside", &["prog", "deeper"])] {
        let module = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../system/fixtures/libraries/{name}.wasm"))).unwrap();
        let of = || Invocation { args: args.iter().map(|arg| arg.to_string()).collect(), ..asked(&[]) };
        assert!(reference::run(of(), &module).is_err(), "{name}");
        assert!(stated::run_process(&program(&module, &of()), &module, of(), MOST).is_err(), "{name}");
    }
}

/// A program for libraries that want something of it, which says with its exit code what the body makes of them.
fn main(body: &str) -> Vec<u8> {
    main_with("", "", body)
}
fn main_with(imports: &str, items: &str, body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
          (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
          (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
          (import "env" "dlclose" (func $dlclose (param i32) (result i32)))
          (import "env" "dlerror" (func $dlerror (result i32)))
          (import "env" "dl_param_counts" (func $counts (param i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          {imports}
          (type $none (func)) (type $get (func (result i32))) (type $one (func (param i32) (result i32))) (type $two (func (param i32 i32) (result i32)))
          (memory (export "memory") 1 8)
          (table (export "__indirect_function_table") 3 funcref) (elem (i32.const 1) $twice $other)
          (global $__stack_pointer (export "__stack_pointer") (mut i32) (i32.const 65536))
          (global (export "stamp") i32 (i32.const 2048))
          (global $heap (mut i32) (i32.const 4096))
          (data (i32.const 64) "/mnt/one.so\00") (data (i32.const 96) "/mnt/two.so\00")
          (data (i32.const 128) "f\00") (data (i32.const 132) "g\00") (data (i32.const 136) "cell\00") (data (i32.const 144) "none\00") (data (i32.const 152) "twice\00")
          (data (i32.const 2048) "\0b\00\00\00")
          (func (export "aligned_alloc") (param $align i32) (param $size i32) (result i32) (local $at i32)
            (local.set $at (i32.and (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1))) (i32.sub (i32.const 0) (local.get $align))))
            (global.set $heap (i32.add (local.get $at) (local.get $size)))
            (local.get $at))
          (func $twice (export "twice") (type $one) (i32.mul (local.get 0) (i32.const 2)))
          (func $other (type $one) (i32.add (local.get 0) (i32.const 1)))
          {items}
          (func (export "_start") (local $a i32) (local $b i32) (local $c i32) {body}))"#
    ))
    .unwrap()
}
/// A library: how much memory and how many entries of the table it has, what it needs, and the rest.
fn library(memory: u8, table: u8, needed: &str, rest: &str) -> Vec<u8> {
    let module = wat::parse_str(format!(r#"(module (import "env" "memory" (memory 0)) {rest})"#)).unwrap();
    // How much it has, and what it needs
    let mut parts = vec![1, 4, memory, 4, table, 0];
    if !needed.is_empty() {
        parts.extend([2, needed.len() as u8 + 2, 1, needed.len() as u8]);
        parts.extend(needed.as_bytes());
    }
    let mut section = vec![0, parts.len() as u8 + 9, 8];
    section.extend(b"dylink.0");
    section.extend(parts);
    let mut all = module[..8].to_vec();
    all.extend(section);
    all.extend(&module[8..]);
    all
}
/// It calls the program by a name, by the table, and what it has itself through both, and it has cells of its own that begin with addresses.
fn one() -> Vec<u8> {
    library(32, 2, "", r#"
        (import "env" "__indirect_function_table" (table 0 funcref))
        (import "env" "__memory_base" (global $at i32)) (import "env" "__table_base" (global $entries i32))
        (import "env" "__stack_pointer" (global $sp (mut i32)))
        (import "GOT.mem" "stamp" (global $stamp (mut i32))) (import "GOT.func" "twice" (global $twice (mut i32))) (import "GOT.func" "f" (global $mine (mut i32)))
        (import "env" "twice" (func $by_name (param i32) (result i32)))
        (type $one (func (param i32) (result i32)))
        (global $count (mut i32) (i32.const 3)) (global (export "cell") i32 (i32.const 8))
        (elem (global.get $entries) $plus $f) (data (global.get $at) "\05\00\00\00\00\00\00\00\2a\00\00\00")
        (func $plus (type $one) (i32.add (local.get 0) (global.get $count)))
        (func (export "__wasm_apply_data_relocs") (i32.store offset=4 (global.get $at) (i32.add (global.get $at) (i32.const 8))))
        (func (export "__wasm_call_ctors") (global.set $count (call $by_name (global.get $count))))
        (func $f (export "f") (type $one)
          (global.set $sp (i32.sub (global.get $sp) (i32.const 16)))
          (i32.store (global.get $sp) (call_indirect (type $one) (local.get 0) (global.get $entries)))
          (i32.store (global.get $sp) (i32.add (i32.load (global.get $sp)) (call_indirect (type $one) (i32.load (global.get $stamp)) (global.get $twice))))
          (i32.store (global.get $sp) (i32.add (i32.load (global.get $sp)) (i32.load (i32.load offset=4 (global.get $at)))))
          (i32.store (global.get $sp) (i32.add (i32.load (global.get $sp)) (i32.ne (global.get $mine) (i32.const 0))))
          (global.set $sp (i32.add (global.get $sp) (i32.const 16)))
          (i32.load (i32.sub (global.get $sp) (i32.const 16))))"#)
}
/// It needs the other one, calls it by its name and sees its cell.
fn two() -> Vec<u8> {
    library(16, 0, "one.so", r#"
        (import "env" "__memory_base" (global $at i32)) (import "GOT.mem" "cell" (global $cell (mut i32)))
        (import "env" "f" (func $f (param i32) (result i32)))
        (func (export "g") (param i32) (result i32) (i32.add (call $f (local.get 0)) (i32.load (global.get $cell))))"#)
}

#[test]
fn libraries_share_what_the_reference_lets_them() {
    let (one, two) = (one(), two());
    let open = |at: u32, how: u32| format!("(call $dlopen (i32.const {at}) (i32.const {how}))");
    let call = |lib: &str, name: u32, with: u32| format!("(call_indirect (type $one) (i32.const {with}) (call $dlsym (local.get {lib}) (i32.const {name})))");
    let bodies = [
        // Loaded for both: what the second needs comes first
        format!("(local.set $a {}) (call $exit {})", open(96, 2), call("$a", 132, 4)),
        // The same file again is the same library, and has its cells still
        format!("(local.set $a {}) (local.set $b {}) (call $exit (i32.add (i32.sub (local.get $a) (local.get $b)) (i32.add {} {})))", open(64, 2), open(64, 2), call("$a", 128, 1), call("$b", 128, 2)),
        // A name that everybody sees, and one that nobody has
        format!("(drop {}) (call $exit (i32.add {} (i32.eqz (call $dlsym (i32.const 0) (i32.const 144)))))", open(64, 258), call("$c", 128, 3)),
        format!("(drop {}) (call $exit (i32.add (i32.eqz (call $dlsym (i32.const 0) (i32.const 128))) (i32.load8_u (call $dlerror))))", open(64, 2)),
        // Its program's own function has the entry that it had, and a cell its address
        format!("(local.set $a {}) (call $exit (i32.add (call $dlsym (i32.const 0) (i32.const 152)) (i32.load (call $dlsym (local.get $a) (i32.const 136)))))", open(64, 2)),
        // How many parameters what is in the table has
        format!("(local.set $a {}) (drop (call $dlsym (local.get $a) (i32.const 128))) (call $exit (i32.add (call $counts (i32.const 1) (i32.const 8) (i32.const 200)) (i32.add (i32.load8_u (i32.const 201)) (i32.load8_u (i32.const 202)))))", open(64, 2)),
        // Closed as often as it was opened
        format!("(local.set $a {}) (call $exit (i32.add (call $dlclose (local.get $a)) (i32.shl (call $dlclose (local.get $a)) (i32.const 1))))", open(64, 2)),
        // A mode that there isn't, one that only looks, and the program itself
        format!("(call $exit (i32.add (call $dlopen (i32.const 0) (i32.const 2)) (i32.add {} {})))", open(64, 6), open(64, 65536)),
    ];
    for (n, body) in bodies.iter().enumerate() {
        let module = main(body);
        let of = || asked(&[("one.so", &one), ("two.so", &two)]);
        let theirs = reference::run(of(), &module).unwrap_or_else(|e| panic!("{n}: {e}"));
        println!("{n}: {}, fuel {}", theirs.result.outcome.name(), theirs.result.fuel_used);
        assert!(matches!(theirs.result.outcome, Outcome::Exit(_)), "{n}");
        let program = program(&module, &of());
        let (run, name) = stated::run_process(&program, &module, of(), MOST).unwrap_or_else(|e| panic!("{n}: {e}"));
        assert_eq!(name, theirs.stated.names.run, "{n}");
        assert!(sound(&program, &run), "{n}");
    }
}

/// What the linker calls has the last frames for itself. Where the program or another constructor is in those there is no proof, though the reference has one, and never one of something else.
#[test]
fn a_constructor_takes_no_frames_that_are_in_use() {
    let one = one();
    let loads = library(0, 0, "", r#"(import "env" "dlopen" (func $dlopen (param i32 i32) (result i32))) (func (export "__wasm_call_ctors") (drop (call $dlopen (i32.const 64) (i32.const 2))))"#);
    let load = "(local.set $a (call $dlopen (i32.const 96) (i32.const 2))) (call $exit (i32.const 7))";
    let deep = |calls: u32| {
        let items = format!(r#"(func $go (param i32) (local $a i32) (if (local.get 0) (then (call $go (i32.sub (local.get 0) (i32.const 1))))) {load})"#);
        main_with("", &items, &format!("(call $go (i32.const {calls}))"))
    };
    // The first ones have all their frames before those
    let cases = [(deep(3), &one, true), (deep(65_000), &one, true), (deep(65_100), &one, false), (deep(3), &loads, false)];
    for (n, (module, two, proved)) in cases.iter().enumerate() {
        let of = || asked(&[("one.so", &one), ("two.so", two)]);
        let theirs = reference::run(of(), module).unwrap();
        assert!(matches!(theirs.result.outcome, Outcome::Exit(7)), "{n}: {}", theirs.result.outcome.name());
        match stated::run_process(&program(module, &of()), module, of(), MOST) {
            Ok((_, name)) => assert!(*proved && name == theirs.stated.names.run, "{n}"),
            Err(why) => assert!(!proved, "{n}: {why}"),
        }
    }
}

/// A type that is too long to be spelled out in an entry is told apart from another module's all the same.
#[test]
fn long_types_are_told_apart_between_modules() {
    let long = |last: &str| format!("(func (param {} {last}) (result i32))", ["i32"; 24].join(" "));
    let ones = "(i32.const 1)".repeat(24);
    let mut wrong = vec![];
    for (what, own, theirs, how) in [
        ("another type in the table", "i32", "f32", "entry"),
        ("the same type in the table", "i32", "i32", "entry"),
        ("the same by its name", "f64", "f64", "name"),
        ("how many parameters", "i32", "i64", "count"),
    ] {
        let of_library = library(0, 1, "", &format!(
            r#"(import "env" "__indirect_function_table" (table 0 funcref)) (import "env" "__table_base" (global $entries i32))
            (type $long {}) (type $one (func (param i32) (result i32))) (elem (global.get $entries) $far)
            (func $far (export "g") (type $long) (i32.add (local.get 0) (i32.const 6)))
            (func (export "f") (type $one) (global.get $entries))"#,
            long(theirs)
        ));
        let call = |entry: &str| format!("(call $exit (call_indirect (type $long) {ones} ({own}.const 1) {entry}))");
        let body = match how {
            "entry" => call("(call_indirect (type $one) (i32.const 0) (call $dlsym (local.get $a) (i32.const 128)))"),
            "name" => call("(call $dlsym (local.get $a) (i32.const 132))"),
            _ => "(drop (call $counts (call $dlsym (local.get $a) (i32.const 132)) (i32.const 1) (i32.const 200))) (call $exit (i32.load8_u (i32.const 200)))".into(),
        };
        let module = main_with("", &format!("(type $long {})", long(own)), &format!("(local.set $a (call $dlopen (i32.const 64) (i32.const 2))) {body}"));
        let of = || asked(&[("one.so", &of_library)]);
        let theirs = reference::run(of(), &module).unwrap_or_else(|e| panic!("{what}: {e}"));
        let program = program(&module, &of());
        let run = stated::run_process(&program, &module, of(), MOST);
        println!("{what}: {}, mine {:?}", theirs.result.outcome.name(), run.as_ref().map(|r| r.0.steps).map_err(|e| e.to_string()));
        match run {
            Ok((run, name)) if name == theirs.stated.names.run && sound(&program, &run) => {}
            Ok((run, name)) => wrong.push(format!("{what}: the same name: {}, theirs {:?} with {} fuel, mine {:x?}", name == theirs.stated.names.run, theirs.result.outcome, theirs.result.fuel_used, run.shown)),
            Err(e) => wrong.push(format!("{what}: {e}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The runtime refuses a library that waits by itself, but only after it has found every name that it and all the others want. Until then its own names count.
#[test]
fn a_library_is_refused_after_its_names_are_found() {
    let waits = |wants: &str| library(16, 0, "", &format!(r#"
        (import "env" "{wants}" (func (param i32) (result i32))) (global (export "cell") i32 (i32.const 8))
        (func (export "f") (param i32) (result i32) (memory.atomic.wait32 (i32.const 0) (local.get 0) (i64.const 0)))"#));
    let (refused, missing, two) = (waits("twice"), waits("nobody"), two());
    // It ends with the letter by which the message goes on after the file's name
    let body = |at: u32| format!("(if (call $dlopen (i32.const {at}) (i32.const 2)) (then (call $exit (i32.const 1)))) (call $exit (i32.load8_u offset=13 (call $dlerror)))");
    for (what, one, at, letter) in [
        ("by itself", &refused, 64, b'r'),
        ("a name is missing", &missing, 64, b's'),
        ("another one needs it", &refused, 96, b'r'),
        ("another one needs it and a name is missing", &missing, 96, b's'),
    ] {
        let module = main(&body(at));
        let of = || asked(&[("one.so", one), ("two.so", &two)]);
        let theirs = reference::run(of(), &module).unwrap();
        assert!(matches!(theirs.result.outcome, Outcome::Exit(code) if code == i32::from(letter)), "{what}: {}", theirs.result.outcome.name());
        let program = program(&module, &of());
        let (run, name) = stated::run_process(&program, &module, of(), MOST).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(name, theirs.stated.names.run, "{what}");
        assert!(sound(&program, &run), "{what}");
    }
}

/// A library has other lines for programs with exceptions than for those without, and both forms go by one hash. A run with the wrong one has no proof, whatever it would come to.
#[test]
fn a_library_has_the_form_that_its_program_wants() {
    const EXCEPTIONS: &str = r#"(global (export "__chronolog_exn") (mut i64) (i64.const 0))"#;
    let missing = library(16, 0, "", r#"(import "env" "nobody" (func (param i32) (result i32))) (func (export "f") (param i32) (result i32) (local.get 0))"#);
    let loads = "(local.set $a (call $dlopen (i32.const 64) (i32.const 2)))";
    let calls = format!("{loads} (call $exit (call_indirect (type $one) (i32.const 1) (call $dlsym (local.get $a) (i32.const 128))))");
    let fails = format!("{loads} (call $exit (i32.load8_u offset=13 (call $dlerror)))");
    for (what, one, body) in [("a call", &one(), &calls), ("a name is missing", &missing, &fails)] {
        let all = [EXCEPTIONS, ""].map(|items| {
            let module = main_with("", items, body);
            let of = || asked(&[("one.so", one)]);
            let program = program(&module, &of());
            let (_, name) = stated::run_process(&program, &module, of(), MOST).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(name, reference::run(of(), &module).unwrap().stated.names.run, "{what}");
            (program, module, of())
        });
        for (n, (program, module, of)) in all.iter().enumerate() {
            let theirs = &all[1 - n].0;
            // The library is the only other module, with all that is said of it
            let first = Space::Facts.first_cell() + 2 * lower::program::FACTS_CELLS;
            let of_library = |cell: &(u64, u64)| cell.0 >= first;
            let mut wrong = program.clone();
            wrong.others = theirs.others.clone();
            wrong.facts.retain(|f| !of_library(f));
            wrong.facts.extend(theirs.facts.iter().filter(|f| of_library(f)));
            assert!(wrong.facts != program.facts, "{what}");
            let request = lower::request(&of.encode(&blob_dag_hash(module)));
            let why = format!("{:?}", wrong.run(&request, MOST).err());
            assert!(why.contains("with exceptions and without"), "{what} {n}: {why}");
        }
    }
}

/// All threads of a process have a library's cells together, whichever thread loaded it and when.
#[test]
fn threads_share_a_library() {
    let imports = r#"(import "wasi_ext" "thread_start" (func $start (param i32) (result i32))) (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))"#;
    // A thread waits until it knows the function, calls it and says that it's through
    let items = r#"
        (func $wait (param $at i32) (loop $on (if (i32.eqz (i32.load (local.get $at))) (then (drop (call $yield)) (br $on)))))
        (func (export "wasi_thread_start") (param $id i32) (param $with i32)
          (call $wait (i32.const 300))
          (drop (call_indirect (type $one) (local.get $with) (i32.load (i32.const 300))))
          (i32.store (i32.const 304) (i32.const 1)))"#;
    let one = library(16, 0, "", r#"
        (global $sum (mut i32) (i32.const 100))
        (func (export "f") (param i32) (result i32) (global.set $sum (i32.add (global.get $sum) (local.get 0))) (global.get $sum))"#);
    let load = "(i32.store (i32.const 300) (call $dlsym (call $dlopen (i32.const 64) (i32.const 2)) (i32.const 128)))";
    let start = "(drop (call $start (i32.const 20)))";
    let call = |with: u32| format!("(call_indirect (type $one) (i32.const {with}) (i32.load (i32.const 300)))");
    for (what, before) in [("loaded first", [load, start]), ("loaded while there are two", [start, load])] {
        let module = main_with(imports, items, &format!("{} (drop {}) (call $wait (i32.const 304)) (call $exit {})", before.join(" "), call(3), call(4)));
        let of = || asked(&[("one.so", &one)]);
        let theirs = reference::run(of(), &module).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(matches!(theirs.result.outcome, Outcome::Exit(127)), "{what}: {}", theirs.result.outcome.name());
        let program = program(&module, &of());
        let (run, name) = stated::run_process(&program, &module, of(), MOST).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(name, theirs.stated.names.run, "{what}");
        assert!(sound(&program, &run), "{what}");
    }
}

/// Programs with exceptions and without them load the same library in one run, each in its own form.
#[test]
fn a_run_has_both_forms_of_a_library() {
    let one = one();
    let body = "(local.set $a (call $dlopen (i32.const 64) (i32.const 2))) (call $exit (call_indirect (type $one) (i32.const 1) (call $dlsym (local.get $a) (i32.const 128))))";
    let both = [main(body), main_with("", r#"(global (export "__chronolog_exn") (mut i64) (i64.const 0))"#, body)];
    for (n, first) in both.iter().enumerate() {
        let of = || {
            let mut of = asked(&[("one.so", &one)]);
            of.executables.push(Executable { module: both[1 - n].clone(), ..Default::default() });
            of
        };
        let program = program(first, &of());
        assert_eq!(program.others.len(), 3);
        // Each has the root that it has by itself, whatever else is there
        let others = stated::in_order(first, &[&one, &both[1 - n]]);
        let all = [(&first[..], false)].into_iter().chain(others);
        let roots: Vec<_> = all.map(|(m, exceptions)| stated::rooted(Beside::System, m, exceptions).unwrap()).collect();
        assert_eq!(stated::checked(&program).unwrap(), stated::checked_by(Beside::System, &roots));
        let (run, name) = stated::run_process(&program, first, of(), MOST).unwrap();
        assert_eq!(name, reference::run(of(), first).unwrap().stated.names.run);
        assert!(sound(&program, &run));
    }
}

/// Whoever folds a proof picks its modules in secret. One that is missing or there twice, and a library whose form was changed, never gives a run another name than the reference's.
#[test]
fn modules_that_should_not_be_there_change_nothing() {
    const ROOM: u64 = lower::program::FACTS_CELLS;
    let base = Space::Facts.first_cell();
    let one = one();
    let body = "(local.set $a (call $dlopen (i32.const 64) (i32.const 2))) (call $exit (call_indirect (type $one) (i32.const 1) (call $dlsym (local.get $a) (i32.const 128))))";
    let [plain, other] = [main(body), main_with("", r#"(global (export "__chronolog_exn") (mut i64) (i64.const 0))"#, body)];
    let of = || asked(&[("one.so", &one)]);
    let name = reference::run(of(), &plain).unwrap().stated.names.run;
    let request = lower::request(&of().encode(&blob_dag_hash(&plain)));
    let honest = program(&plain, &of());
    // Place 0 is the program's, and 1 the library's
    let copy = |p: &mut Program, from: u64, to: u64| {
        let of = |(cell, v): &(u64, u64)| (cell.wrapping_sub(base) / ROOM == from + 1).then(|| (cell + (to - from) * ROOM, *v));
        let copied: Vec<_> = p.facts.iter().filter_map(of).collect();
        p.facts.extend(copied);
        p.facts.iter_mut().find(|(cell, _)| *cell == base).unwrap().1 += 1;
    };
    let refused = |what: &str, p: &Program, why: &str| {
        let said = format!("{:?}", p.run(&request, MOST).err());
        assert!(said.contains(why), "{what}: {said}");
    };
    let mut twice = honest.clone();
    copy(&mut twice, 1, 2);
    refused("a library twice in one form", &twice, "there twice");
    let mut twice = honest.clone();
    copy(&mut twice, 0, 2);
    refused("a program twice", &twice, "there twice");
    let mut without = honest.clone();
    without.facts.iter_mut().find(|(cell, _)| *cell == base).unwrap().1 = 1;
    refused("a library that is missing", &without, "isn't among");

    // Both forms, though only one kind of program is there to load it
    let mut with = of();
    with.executables.push(Executable { module: other, ..Default::default() });
    let both = program(&plain, &with);
    assert_eq!(both.others.len(), 3);
    let run = both.run(&request, MOST).unwrap();
    assert_eq!(lower::output(&run.shown, 0)[..], name[..]);
    assert!(sound(&both, &run));
    // Each says that it is the other one
    let word = |p: &Program, at: u64| p.facts.iter().find(|(cell, _)| *cell == at).map(|(_, v)| *v);
    let same = |at: &u64| word(&both, base + 2 * ROOM + at) == Some(256) && word(&both, base + 3 * ROOM + at) == Some(256 | 4);
    let form = (0..ROOM).find(same).unwrap();
    let mut wrong = both.clone();
    for place in [2, 3] {
        wrong.facts.iter_mut().find(|(cell, _)| *cell == base + place * ROOM + form).unwrap().1 ^= 4;
    }
    match wrong.run(&request, MOST) {
        Ok(run) => assert!(!sound(&both, &run)),
        Err(e) => println!("no run: {e:?}"),
    }
}

/// Whoever proves says in which order the modules stand, and a module has one root for all places. A line has five bits for the number of its library, so one in place 34 would have its globals where the one in place 2 has them.
#[test]
fn libraries_in_far_places_dont_share_their_globals() {
    const FAR: u64 = 34;
    let lib = |first: u32| library(16, 0, "", &format!(r#"
        (global $own (mut i32) (i32.const {first}))
        (func (export "f") (param i32) (result i32) (global.set $own (i32.add (global.get $own) (local.get 0))) (global.get $own))"#));
    let (one, two) = (lib(100), lib(7));
    let load = |at: u32| format!("(call $dlopen (i32.const {at}) (i32.const 2))");
    let body = format!("(local.set $a {}) (drop {}) (call $exit (call_indirect (type $one) (i32.const 1) (call $dlsym (local.get $a) (i32.const 128))))", load(64), load(96));
    let module = main(&body);
    let unused = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
    let of = || {
        let mut of = asked(&[("one.so", &one), ("two.so", &two)]);
        of.executables.push(Executable { module: unused.clone(), ..Default::default() });
        of
    };
    let theirs = reference::run(of(), &module).unwrap();
    assert!(matches!(theirs.result.outcome, Outcome::Exit(101)), "{}", theirs.result.outcome.name());
    let near = program(&module, &of());
    let asked = lower::request(&of().encode(&blob_dag_hash(&module)));
    assert_eq!(lower::output(&near.run(&asked, MOST).unwrap().shown, 0)[..], theirs.stated.names.run[..]);

    // Places 1 to 4 are the program's, the libraries' and that of the one that nobody starts, which now has all from 3 to 33
    let base = Space::Facts.first_cell();
    let room = lower::program::FACTS_CELLS;
    let in_place = |far: &mut Program, from: u64, to: u64| {
        let mut unit = near.others[from as usize - 2].clone();
        let (was, is) = (unit.first_cell(), lower::who(to));
        unit.who = is;
        let moved = was ^ unit.first_cell();
        unit.image.iter_mut().for_each(|(at, _)| *at ^= moved);
        far.others.push(unit);
        far.facts.extend(near.facts.iter().filter(|(at, _)| (at - base) / room == from).map(|(at, v)| (at + (to - from) * room, *v)));
    };
    let mut far = near.clone();
    far.others.truncate(1);
    far.facts.retain(|(at, _)| (at - base) / room <= 2);
    far.facts.iter_mut().find(|(at, _)| *at == base).unwrap().1 = FAR;
    (3..FAR).for_each(|to| in_place(&mut far, 4, to));
    in_place(&mut far, 3, FAR);

    // A checker that has nothing but the roots takes them for the same
    let others = stated::in_order(&module, &[&one, &two, &unused]);
    assert_eq!(others.len(), 3);
    let root = |(m, exceptions): (&[u8], bool)| stated::rooted(Beside::System, m, exceptions).unwrap();
    let [first, second, third] = [others[0], others[1], others[2]].map(root);
    let mut roots = vec![root((&module, false)), first];
    roots.extend((3..FAR).map(|_| third));
    roots.push(second);
    let by = stated::checked_by(Beside::System, &roots);
    assert_eq!(stated::checked(&far).unwrap(), by);

    let run = far.run(&asked, MOST).unwrap();
    let name: [u8; 32] = lower::output(&run.shown, 0).try_into().unwrap();
    assert_eq!(name, theirs.stated.names.run);
    assert!(sound(&far, &run));

    // Beyond the 9-bit module limit (512), a library in too high a place is refused by name
    const TOO_FAR: u64 = lower::program::MODULES + 2;
    let mut too_far = near.clone();
    too_far.others.truncate(1);
    too_far.facts.retain(|(at, _)| (at - base) / room <= 2);
    too_far.facts.iter_mut().find(|(at, _)| *at == base).unwrap().1 = TOO_FAR;
    (3..TOO_FAR).for_each(|to| in_place(&mut too_far, 4, to));
    in_place(&mut too_far, 3, TOO_FAR);
    let err = too_far.run(&asked, MOST).err().expect("expected refusal for module beyond 9-bit limit");
    assert!(format!("{err:?}").contains("too high a place"), "{err:?}");

    // 31+ libraries (also beside a program of the other exception kind) have a valid proof,
    // and more than MOST_MODULES (510) is refused by name.
    let many_libs: Vec<Vec<u8>> = (0..31u32).map(lib).collect();
    let mut all_others: Vec<&[u8]> = many_libs.iter().map(|m| &m[..]).collect();
    // Add a lowered exception-using executable that loads libraries (exports __chronolog_exn) so each
    // library is lowered in BOTH exception forms (> 60 modules total!).
    let exc_prog = wat::parse_str(r#"(module
        (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 1)
        (global (export "__chronolog_exn") (mut i64) (i64.const 0))
        (func (export "_start")
            (drop (call $dlopen (i32.const 0) (i32.const 2)))
            (call $exit (i32.const 0))
        )
    )"#).unwrap();
    all_others.push(&exc_prog);
    let ordered = stated::in_order(&module, &all_others);
    assert!(ordered.len() > 60, "expected both exception forms (> 60 modules), got {}", ordered.len());
    let lib_names: Vec<String> = (0..many_libs.len()).map(|i| if i == 0 { "one.so".into() } else if i == 1 { "two.so".into() } else { format!("lib{i}.so") }).collect();
    let lib_files: Vec<(&str, &[u8])> = lib_names.iter().zip(&many_libs).map(|(n, m)| (n.as_str(), m.as_slice())).collect();
    let make_of_many = || {
        let mut of_many = crate::asked(&lib_files);
        of_many.executables.push(Executable { module: exc_prog.clone(), ..Default::default() });
        of_many
    };
    let expected_many = reference::run(make_of_many(), &module).unwrap();
    let prog_many = stated::process(&module, &all_others).unwrap();
    let (run_many, name_many) = stated::run_process(&prog_many, &module, make_of_many(), MOST).unwrap();
    assert_eq!(name_many, expected_many.stated.names.run);
    assert!(sound(&prog_many, &run_many));
    let all_roots: Vec<_> = [(&module[..], false)].into_iter().chain(ordered).map(root).collect();
    assert_eq!(stated::checked(&prog_many).unwrap(), stated::checked_by(Beside::System, &all_roots));

    // Exceeding MOST_MODULES (510) is refused by name
    let too_many_mods: Vec<Vec<u8>> = (0..515u32).map(lib).collect();
    let too_many_refs: Vec<&[u8]> = too_many_mods.iter().map(|m| &m[..]).collect();
    let too_many_err = stated::process(&module, &too_many_refs).unwrap_err();
    assert!(format!("{too_many_err}").contains("too many"), "{too_many_err}");
}

/// Nobody but the lines that all agree on says which module goes on.
#[test]
fn modules_call_each_other_only_by_their_entries() {
    let (module, of, _) = case("libraries-called");
    let program = program(&module, &of);
    let asked = lower::request(&{
        let (_, of, _) = case("libraries-called");
        of.encode(&blob_dag_hash(&module))
    });
    let honest = run_of(&program, &module, of);
    assert!(sound(&program, &honest));
    assert_eq!(accepted(&program, &honest), [Some(true); 2]);
    // What the library's lines are, what the linker puts into a cell of it, and where a call goes or comes back to
    let at = program.others.iter().position(|u| u.links.as_ref().is_some_and(|l| l.setup > 0)).unwrap();
    let find = |class: Class| program.others[at].lines.iter().rposition(|i| i.class == class).unwrap();
    // A line that ran and reads a cell of the library's own: the number of its module is part of where that is
    let own = {
        let width = chips().iter().find(|c| c.name == "get").unwrap().n_inputs;
        let rows = honest.clone().rows_of("get").clone();
        let [pc, whose] = [1, 7];
        let first = program.others[at].first_line();
        let row = rows.chunks(width).find(|r| r[pc] & !lower::program::LINE_MASK == first && r[whose] >> lower::program::MODULE != 0);
        (row.unwrap()[pc] - first) as usize
    };
    let changes: [(&str, Box<dyn Fn(&mut Program)>); 5] = [
        ("another constant in the library", Box::new(|p| { let l = find(Class::Get); p.others[at].lines[l].c[0] ^= 1 })),
        ("a cell of the program instead of its own", Box::new(|p| p.others[at].lines[own].c[1] &= (1 << lower::program::MODULE) - 1)),
        ("a place in the program to go back to", Box::new(|p| { let l = p.others[at].lines.iter().position(|i| i.class == Class::Ret).unwrap(); p.others[at].lines[l].c[0] ^= 4096 })),
        ("another image", Box::new(|p| p.others[at].image[0].1 ^= 1)),
        ("another place where a function of it begins", Box::new(|p| {
            let begins = p.others[at].links.as_ref().unwrap().exports.iter().find(|e| e.name == "add").unwrap().value;
            let room = |cell: u64| (cell - Space::Facts.first_cell()) / lower::program::FACTS_CELLS;
            let number = p.others[at].first_line() >> lower::program::LINE_BITS;
            p.facts.iter_mut().filter(|(cell, v)| room(*cell) == number && *v == begins).for_each(|f| f.1 += 1)
        })),
    ];
    for (what, change) in &changes {
        let mut other = program.clone();
        change(&mut other);
        assert!(other.others[at].lines != program.others[at].lines || other.others[at].image != program.others[at].image || other.facts != program.facts, "{what}");
        match other.run(&asked, MOST) {
            Ok(run) => assert!(!sound(&program, &run), "{what}"),
            Err(e) => println!("no run: {what}: {e:?}"),
        }
    }
    // Calls and returns whose words say another module than the ones that were written
    let mut n = 0;
    for chip in ["call indirect", "return"] {
        let rows = honest.clone().rows_of(chip).clone();
        for at in 0..rows.len() {
            // The number of a module, above a line or in an entry
            for bit in [24, 40] {
                let word = rows[at];
                let is_far = word >> bit & 0xfff == 2 && word & 0xff_ffff != 0 && word >> 52 <= 1 && (bit == 40) == (chip == "call indirect");
                if !is_far || n >= 6 {
                    continue;
                }
                n += 1;
                let mut run = honest.clone();
                run.rows_of(chip)[at] ^= 3 << bit;
                assert!(!sound(&program, &run), "{chip} at {at}");
                assert!(accepted(&program, &run).iter().all(|a| *a != Some(true)), "{chip} at {at}");
            }
        }
    }
    assert!(n >= 2, "{n} calls between modules");
}

/// Spawning/forking more processes than `LAST_NUMBERS[0]` (4094) in a single proof must refuse cleanly
/// with "too many processes or threads for a proof" instead of wrapping or colliding owner IDs.
#[test]
fn owner_limit_refuses_too_many_processes_or_threads() {
    let parent = wat::parse_str(
        r#"(module
          (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
          (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1)
          (func (export "_start")
            (local $i i32)
            (loop $L
              (if (call $fork (i32.const 0) (i32.const 16)) (then (call $exit (i32.const 99))))
              (if (i32.eqz (i32.load (i32.const 16))) (then (call $exit (i32.const 0))))
              (drop (call $wait (i32.load (i32.const 16)) (i32.const 32) (i32.const 0)))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $L (i32.lt_u (local.get $i) (i32.const 4100)))
            )
            (call $exit (i32.const 0))))"#,
    )
    .unwrap();
    let mut of = asked(&[]);
    // Some 4,100 forks have to run before the numbers give out: each takes about 385,000 steps, and fuel by the million
    of.max_fuel = 8_000_000_000;
    let prog = program(&parent, &of);
    let err = match stated::look_at_process(&prog, &parent, of, 1 << 32) {
        Ok((steps, _)) => panic!("expected owner limit refusal, ran {steps} steps"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("too many processes or threads for a proof"), "unexpected error: {err}");
}
