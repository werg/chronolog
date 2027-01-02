//! Runs of a program and the system that answers its calls, in one proof: they have the reference's names, and a prover who changes either of the two for themselves finds nobody to close the run.

use std::path::Path;

use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, cas_ref},
    content::CasNode,
    host::Executable,
    request,
    statement::{Invocation, Outcome},
};
use chronolog_wasm_compiler::{TargetArch, compile_module, exec};
use chronolog_wasm_native::{
    bus::leftovers,
    lower,
    machine::{CLAIMED, Class, GLOBALS, Keep, Lie, MEMORY_MASK, OWNER_MASK, Passes, Program, REGION, REGIONS, Run, Runs, SLOTS, SLOT_MASK, Space, TABLES, chips},
    stated,
    system::System,
};
use lower::program::{Border, CALL, OWNER, Unit, WINDOW};
use rand::{SeedableRng, rng, rngs::StdRng};
use serde_json::Value;

const MOST: u64 = 1 << 24;
const KEPT: Keep = Keep { rows: usize::MAX, snaps: 1 };

fn module(items: &str, body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
          (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) {items}
          (func (export "_start") {body}))"#
    ))
    .unwrap()
}
fn asked() -> Invocation {
    Invocation {
        args: ["prog", "one"].map(String::from).to_vec(),
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        // A program that starts or a process that forks costs 1,000,000, and a fork the bytes of its memory as well
        max_fuel: 1 << 24,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    }
}
/// A shared case: its program, and what it is asked.
fn case(name: &str) -> (Vec<u8>, Invocation) {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = std::fs::read(here.join("../system/cases.json")).unwrap();
    let cases: Value = serde_json::from_slice(&cases).unwrap();
    let mut cases = cases.as_array().unwrap().iter();
    let input = &cases.find(|c| c["name"] == name).unwrap()["input"];
    let (of, module) = request::read(&input.to_string(), &here.join("../system/fixtures")).unwrap();
    (module, of)
}
/// The verifier gives the lines by itself here, so that every number is there to be looked at.
fn program(module: &[u8], of: &Invocation) -> Program {
    let others = stated::modules(of);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    stated::process(module, &others).unwrap()
}
/// What the prover brings, as an honest one would.
fn request_of(module: &[u8], mut of: Invocation) -> Vec<(u64, u64)> {
    for e in &mut of.executables {
        e.module = blob_dag_hash(&e.module).to_vec();
    }
    lower::request(&of.encode(&blob_dag_hash(module)))
}

/// Whether all that rows say to each other comes out even.
fn fits(program: &Program, run: &Run) -> bool {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(run, &run.shown));
    left.iter().take(6).for_each(|l| println!("left: {l:x?}"));
    left.is_empty()
}
fn holds(program: &Program, run: &Run, hiding: bool) -> bool {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    let boundary = program.boundary(run, &run.shown);
    let system = System::new(used, 1, hiding, 1);
    let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
    system.verify(&[], &boundary, &proof).is_ok()
}
/// Whether the verifier that everybody uses takes a proof of these rows, open and hiding. `None`: the prover gets none out of them, as where a row by itself is wrong.
fn accepted(program: &Program, run: &Run) -> [Option<bool>; 2] {
    let name = lower::output(&run.shown, 0).try_into().unwrap();
    [true, false].map(|open| {
        let make = || stated::prove_run(&program, run, open, 1 << 24, rng());
        let shards = std::panic::catch_unwind(std::panic::AssertUnwindSafe(make)).ok()?.ok()?;
        let proof = stated::Proof { run: name, program: None, shards };
        Some(stated::verify(&program, &proof).is_ok())
    })
}
fn change(program: &Program, change: impl Fn(&mut Unit)) -> Program {
    let mut other = program.clone();
    change(other.guest.as_mut().unwrap());
    other
}

/// Two calls whose answers and results in memory decide how it ends.
fn calls() -> (Vec<u8>, Invocation) {
    let body = "(call $exit (i32.add (call $sizes (i32.const 0) (i32.const 4)) (i32.add (global.get $g) (i32.add (i32.load (i32.const 0)) (i32.load (i32.const 4))))))";
    (module("(global $g (mut i32) (i32.const 3))", body), asked())
}

#[test]
fn a_call_is_answered_by_the_system() {
    let (module, of) = calls();
    let honest = program(&module, &of);
    let asked = request_of(&module, of);
    let run = honest.run(&asked, MOST).unwrap();
    assert!(fits(&honest, &run));
    // Lines of the import: its arguments, which call it is, the way to the system, the answer
    let lines = &honest.guest.as_ref().unwrap().lines;
    let which = |i: &lower::program::Inst| i.class == Class::Li && i.c[0] == CALL;
    let at = lines.iter().position(which).unwrap();
    assert_eq!(lines[at + 2].class, Class::Settle);
    assert_eq!(lines[at + 3].class, Class::Get);
    let li = |u: &mut Unit, at: usize, k: u64| {
        let (d, next) = (u.lines[at].d, at as u32 + 1);
        u.lines[at].class = Class::Li;
        (u.lines[at].a, u.lines[at].b, u.lines[at].d) = (0, 0, d);
        (u.lines[at].c, u.lines[at].next) = ([k, 0, 0], next);
    };
    let cheats: [(&str, Box<dyn Fn(&mut Unit)>); 8] = [
        ("an answer of its own", Box::new(|u| li(u, at + 3, 7))),
        ("a call left out", Box::new(|u| li(u, at + 2, 0))),
        ("another call", Box::new(|u| u.lines[at].c[0] += 1)),
        ("another argument", Box::new(|u| u.lines[at - 1].a = 0)),
        ("a word of the system's memory", Box::new(move |u| u.lines[at + 3].c[0] = SYSTEM_CELL)),
        ("what the system left at the border", Box::new(|u| u.lines[at + 3].c[0] = Border::SystemLine.cell())),
        ("a write to the system's memory", Box::new(move |u| u.lines[at - 1].c[0] = SYSTEM_CELL)),
        ("other numbers for the owner", Box::new(|u| u.who ^= 3 << OWNER)),
    ];
    for (what, cheat) in &cheats {
        let other = change(&honest, cheat);
        // Many of them come to a run of the changed program. None is one of this
        if let Ok(run) = other.run(&asked, MOST) {
            assert!(!fits(&honest, &run), "{what}");
        } else {
            println!("no run: {what}");
        }
    }
    for hiding in [false, true] {
        assert!(holds(&honest, &run, hiding));
        let wrong = change(&honest, &cheats[0].1).run(&asked, MOST).unwrap();
        let wrong = std::panic::AssertUnwindSafe(|| holds(&honest, &wrong, hiding));
        assert!(!std::panic::catch_unwind(wrong).unwrap_or(false));
    }
    // Nor is it by a system that hears another call, or that has other facts
    let begins = honest.first.system.unwrap() as usize;
    // A program comes back to the lines before the one where the system begins. There it reads which call it was, from the cell where the import has put that
    let said = &lines[at + 1];
    assert_eq!(said.class, Class::Put);
    let hears = |i: &lower::program::Inst| i.class == Class::Get && i.c == said.c;
    let why = honest.first.lines[..begins].iter().position(hears).unwrap();
    let mut deaf = honest.clone();
    let line = &mut deaf.first.lines[why];
    (line.class, line.c) = (Class::Li, [CALL + 2, 0, 0]);
    let other = deaf.run(&asked, MOST).unwrap();
    // It hears `proc_exit` at the first call, so the run is another one: the changed line was among those that it went through
    assert_ne!(other.shown, run.shown);
    assert!(!fits(&honest, &other));
    let mut facts = honest.clone();
    // The frame that the program begins in. The system adds the numbers of the owner to it
    let frame = honest.guest.as_ref().unwrap().first_frame() & !(OWNER_MASK | MEMORY_MASK);
    let begins = facts.facts.iter().position(|(_, v)| *v == frame);
    facts.facts[begins.unwrap()].1 ^= 3 << OWNER;
    if let Ok(run) = facts.run(&asked, MOST) {
        assert!(!fits(&honest, &run));
    }
}
/// The first word that the system keeps for itself.
const SYSTEM_CELL: u64 = lower::program::SYSTEM_MEMORY / 8 + 200;

/// A program from `proofs`.
fn wasm(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../{name}.wasm"))).unwrap()
}

/// Wherever a program writes or reads, it is in its own frames, globals, tables and memory, and nowhere does it go on but in its own lines. Only imports and ends reach the border.
#[test]
fn lines_of_a_program_name_only_what_is_its_own() {
    let modules = ["system/fixtures/tool", "system/fixtures/pipeline", "system/fixtures/sum", "system/fixtures/notes", "system/fixtures/filter"].map(wasm);
    let far = module("", "(drop (i64.load offset=4294967295 (i32.const -1))) (i64.store offset=4294967295 (i32.const -1) (i64.const 1))");
    for module in modules.iter().chain([&far]) {
        let program = stated::process(module, &[]).unwrap();
        let u = program.guest.as_ref().unwrap();
        // The last one goes on by what it reads
        let own = |line: u32| (0..=u.lines.len() as u32).contains(&line);
        // Behind the last way to the system
        let functions = u.lines.iter().rposition(|i| i.class == Class::Settle).unwrap() + 3;
        for (n, i) in u.lines.iter().enumerate() {
            let what = format!("line {n}: {i:?}");
            assert!(!matches!(i.class, Class::Go | Class::Bear), "{what}");
            match i.class {
                Class::Settle => assert_eq!(i.next, 0, "{what}"),
                _ => assert!(own(i.next) || i.next >= lower::program::NOWHERE - 64, "{what}"),
            }
            if matches!(i.class, Class::Call | Class::CallR) {
                let back = i.c[0] as u32;
                assert!(own(back) || back >= lower::program::NOWHERE - 64, "{what}");
            }
            if matches!(i.class, Class::Load | Class::Store) {
                let memory = Space::Memory.base() | 1 << WINDOW;
                let ours = (memory..memory + (1 << 32)).contains(&i.c[0]);
                let table = i.c[0] >> TABLES == (memory | 1 << TABLES) >> TABLES;
                assert!(ours || table && i.class == Class::Load, "{what}");
            }
            if matches!(i.class, Class::Put | Class::Get) && n >= functions {
                let slot = i.c[0] >> 60 == SLOTS >> 60 && i.c[1] == SLOT_MASK;
                let global = i.c[0] >> 60 == GLOBALS >> 60 && i.c[0] & SLOT_MASK < 1 << 30;
                assert!(slot || global, "{what}");
            }
        }
    }
    // An address that is as large as they get traps like in the reference
    let of = asked();
    let theirs = exec::run(asked(), &far).unwrap();
    let program = program(&far, &of);
    let (_, name) = stated::run_process(&program, &far, of, MOST).unwrap();
    assert_eq!(name, theirs.stated.names.run);
}

/// A file has the bytes that its hash says, or there is no run.
#[test]
fn files_are_those_under_the_root() {
    let (module, of) = case("drive-cat");
    let program = program(&module, &of);
    let (_, name) = stated::run_process(&program, &module, of, MOST).unwrap();
    let nodes = case("drive-cat").1.drive.nodes.len();
    assert!(nodes > 0);
    for i in 0..nodes {
        let mut of = case("drive-cat").1;
        let (hash, node) = of.drive.nodes.iter().nth(i).unwrap();
        let (bytes, links) = (node.bytes.clone(), node.links.clone());
        let (hash, mut node) = (*hash, CasNode { bytes, links });
        *node.bytes.last_mut().unwrap() ^= 1;
        of.drive.nodes.insert(hash, node);
        assert!(stated::run_process(&program, &module, of, MOST).is_err());
    }
    // One of another size or time is another file, which the run says that it has read
    for change in [0, 1] {
        let mut of = case("drive-cat").1;
        let entry = of.drive.entries.values_mut().flatten().next().unwrap();
        if change == 0 {
            entry.mode = Some(0o600)
        } else {
            entry.version = Some(9)
        }
        if let Ok((_, other)) = stated::run_process(&program, &module, of, MOST) {
            assert_ne!(other, name);
        }
    }
}

/// The system has 32 bits for a size, and the runtime 64: neither a place past 4 GiB nor a sum that is as large is cut off there.
#[test]
fn sizes_past_4_gib_are_the_runtimes() {
    let cases = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../system/cases.json")).unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&cases).unwrap();
    for name in ["shared-from-4-gib", "far-sums", "carries-pwd"] {
        named_by_the_runtime(&cases, name);
    }
}
/// The log as files and asked much, a job's devices, and pipes that are full.
#[test]
fn folders_of_the_log_are_the_runtimes() {
    let cases = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../system/cases.json")).unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&cases).unwrap();
    for name in ["log-in-the-root", "log-source", "log-source-branches", "log-site", "log-database", "log-topics", "own-pipe", "own-pipe-stops", "job-devices", "asks-300", "asks-long"] {
        named_by_the_runtime(&cases, name);
    }
}
fn named_by_the_runtime(cases: &[Value], name: &str) {
    let (module, of) = case(name);
    let (_, said) = stated::run_process(&program(&module, &of), &module, of, MOST).unwrap();
    let theirs = cases.iter().find(|c| c["name"] == name).unwrap()["run"].as_str().unwrap();
    assert_eq!(said.iter().map(|b| format!("{b:02x}")).collect::<String>(), theirs, "{name}");
}

/// The limit may be as large as the rules let it be: only what was used has to fit into the time.
#[test]
fn a_limit_may_be_beyond_what_the_time_holds() {
    let (module, _) = calls();
    for max_fuel in [1 << 31, 1 << 34, (1 << 53) - 1] {
        let of = || Invocation { max_fuel, ..asked() };
        let theirs = exec::run(of(), &module).unwrap();
        let program = program(&module, &of());
        let (run, name) = stated::run_process(&program, &module, of(), MOST).unwrap();
        assert_eq!(name, theirs.stated.names.run);
        assert!(fits(&program, &run));
    }
}

/// Nobody stops a program that still has fuel.
#[test]
fn a_program_is_not_stopped_early() {
    let body = "(local i32) (loop (br_if 0 (i32.lt_u (local.tee 0 (i32.add (local.get 0) (i32.const 1))) (i32.const 1000))))";
    let module = module("", body);
    let spent = Invocation { max_fuel: 500, ..asked() };
    let theirs = exec::run(Invocation { max_fuel: 500, ..asked() }, &module).unwrap();
    let program = program(&module, &spent);
    let (run, name) = stated::run_process(&program, &module, spent, MOST).unwrap();
    assert_eq!(name, theirs.stated.names.run);
    assert!(fits(&program, &run));
    let request = request_of(&module, asked());
    assert!(program.run(&request, MOST).is_ok());
    assert!(program.run_within(&request, MOST, 500).is_err());
}

/// A program that forks. Both write to the same cell of the memory and to the same global afterwards, and each of them ends with what it sees: the child with 5 + 7 and the 10 of its own, the parent with that and what it wrote itself.
fn forks() -> (Vec<u8>, Invocation) {
    let module = wat::parse_str(
        r#"(module
          (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
          (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (global $g (mut i32) (i32.const 1))
          (func (export "_start") (local $kept i32)
            (i32.store (i32.const 64) (i32.const 5)) (global.set $g (i32.const 7)) (local.set $kept (i32.const 10))
            (if (call $fork (i32.const 0) (i32.const 16)) (then (call $exit (i32.const 99))))
            (if (i32.eqz (i32.load (i32.const 16))) (then
              (drop (call $yield))
              (call $exit (i32.add (local.get $kept) (i32.add (i32.load (i32.const 64)) (global.get $g))))))
            (i32.store (i32.const 64) (i32.const 6)) (global.set $g (i32.const 8))
            (if (call $wait (i32.load (i32.const 16)) (i32.const 32) (i32.const 0)) (then (call $exit (i32.const 98))))
            (call $exit (i32.add (i32.shl (i32.load8_u (i32.const 33)) (i32.const 2)) (i32.load (i32.const 64))))))"#,
    )
    .unwrap();
    (module, asked())
}

/// Every process that begins with a program has the tables that this has at first, and what one of them writes there stays with it. A program that writes to tables can't fork by the rules.
#[test]
fn processes_have_tables_of_their_own() {
    let items = r#"(type $i (func (param i32) (result i32))) (table $t 2 funcref) (elem (table $t) (i32.const 0) func $one $two)
        (func $one (type $i) (i32.add (local.get 0) (i32.const 1))) (func $two (type $i) (i32.add (local.get 0) (i32.const 2)))"#;
    // It ends with 0 if the first entry was as it is in the module, and then what was put there
    let entry = "(call_indirect $t (type $i) (i32.const 40) (i32.const 0))";
    let body = format!("(i32.store (i32.const 0) (i32.sub {entry} (i32.const 41))) (table.set $t (i32.const 0) (ref.func $two)) (call $exit (i32.add (i32.load (i32.const 0)) (i32.sub {entry} (i32.const 42))))");
    let child = module(items, &body);
    // This starts it three times
    let started = || {
        let (tool, mut of) = case("spawn-json");
        of.executables.iter_mut().for_each(|e| e.module = child.clone());
        (tool, of)
    };
    let (tool, of) = started();
    let program = program(&tool, &of);
    let theirs = exec::run(started().1, &tool).unwrap();
    let (run, name) = stated::run_process(&program, &tool, of, MOST).unwrap();
    assert_eq!(name, theirs.stated.names.run);
    assert!(fits(&program, &run));
    // The first of them is the program's first state itself, and at the end comes a birth of nobody
    let bear = chips().into_iter().find(|c| c.name == "bear").unwrap();
    assert_eq!(run.clone().rows_of("bear").len() / bear.n_inputs, REGIONS.len() * 3);
}

/// Every row by itself, and all that they say to each other.
fn sound(program: &Program, run: &Run) -> bool {
    let used = chips().into_iter().zip(&run.logs).filter_map(|(c, log)| log.map(|_| c));
    let wrong = used.zip(run.columns()).find_map(|(c, t)| c.check(&t).err());
    wrong.iter().for_each(|e| println!("a row: {e}"));
    wrong.is_none() && fits(program, run)
}

/// A child has what its parent had when it was born: nothing of what the parent wrote before that and had changed, nothing of what it wrote later, and nothing that it had never written.
#[test]
fn a_child_begins_as_its_parent_was() {
    let (module, of) = forks();
    let theirs = exec::run(forks().1, &module).unwrap();
    // Both got to their ends, so there is a child to lie about
    assert_eq!(theirs.result.outcome, Outcome::Exit(4 * (5 + 7 + 10) + 6));
    let program = program(&module, &of);
    let asked = request_of(&module, of);
    let honest = program.run(&asked, MOST).unwrap();
    assert!(sound(&program, &honest));
    // A long run makes the same rows again
    let tables = |run: &Run| -> Vec<Vec<u64>> {
        let shards = run.split(&program, 3, &mut StdRng::seed_from_u64(1));
        let all = (0..3).flat_map(|i| shards.columns(i));
        all.map(|c| c.words).collect()
    };
    for snaps in [512, 1] {
        let long = program.passes(&asked, MOST, u64::MAX, None, Keep { rows: 0, snaps }).unwrap();
        assert!(tables(&honest) == tables(&long));
    }
    let name = |run: &Run| lower::output(&run.shown, 0);
    assert_eq!(name(&honest), theirs.stated.names.run);
    assert_eq!(accepted(&program, &honest), [Some(true); 2]);
    let refused = |run: &Run, what: &str| {
        let got = accepted(&program, run);
        println!("{what}: {got:?}");
        assert!(got.iter().all(|a| *a != Some(true)), "{what}");
    };
    // The cell that both write, in the child's memory
    let region = |number: u64| REGIONS[3].0 ^ number << REGIONS[3].1;
    let cell = region(2) ^ 64 / 8;
    // A prover who lets it begin otherwise has a run of another name, where all but one thing fits
    const CHAIN: u64 = 4;
    const BIRTH: u64 = 14;
    for (lie, stops) in [(Lie::Late(cell), BIRTH), (Lie::Fresh(cell), CHAIN)] {
        let run = program.passes(&asked, MOST, u64::MAX, Some(lie), KEPT).unwrap();
        assert_ne!(name(&run), name(&honest), "{lie:?}");
        assert_eq!(uneven(&program, &run), [stops].into(), "{lie:?}");
        // Each row is right by itself, so there is a proof, and it is the verifier that refuses it
        assert_eq!(accepted(&program, &run), [Some(false); 2], "{lie:?}");
    }
    // The columns of a row: whether it says something, and these
    const WIDTH: usize = 10;
    let [to, at_time, low, value, before, seen] = [2, 3, 4, 5, 6, 9];
    let rows = honest.clone().rows_of("inherited").clone();
    let at = rows.chunks(WIDTH).position(|r| r[to] ^ r[low] == cell).unwrap() * WIDTH;
    assert_eq!(rows[at + value], 5);
    let changed = |change: &dyn Fn(&mut Vec<u64>)| {
        let mut run = honest.clone();
        change(run.rows_of("inherited"));
        run
    };
    for (what, run) in [
        ("another value", changed(&|r| r[at + value] = 6)),
        ("another time", changed(&|r| r[at + at_time] += 16)),
        ("another cell", changed(&|r| r[at + low] += 1)),
        ("a cell of another region", changed(&|r| r[at + low] ^= 1 << REGION)),
        ("a value from later", changed(&|r| r[at + before] = r[at + at_time])),
        ("a cell that nobody has begun", changed(&|r| drop(r.drain(at..at + WIDTH)))),
    ] {
        assert!(!sound(&program, &run), "{what}");
        refused(&run, what);
    }
    // Every birth is above the one before it, and what it says of that one is true
    let bears = honest.clone().rows_of("bear").clone();
    let width = bears.len() / (2 * REGIONS.len());
    let [at_to, at_before] = [9, width - 2];
    // One kind after the other: the child, and the end
    let end = REGIONS.len() * width;
    assert_eq!(bears[end + at_before], bears[at_to]);
    let changed = |change: &dyn Fn(&mut Vec<u64>)| {
        let mut run = honest.clone();
        change(run.rows_of("bear"));
        // Room for one more
        let bear = chips().iter().position(|c| c.name == "bear").unwrap();
        run.logs[bear] = run.logs[bear].map(|log| log + 1);
        run
    };
    for (what, run) in [
        ("a child is left out", changed(&|r| r[end + at_before] = r[at_before])),
        ("an end that isn't above", changed(&|r| r[end + at_before] = r[end + at_to])),
        ("a region below those that are there", changed(&|r| r[at_to] = r[at_before])),
        ("two that say to be the first", changed(&|r| r.extend_from_within(..width))),
        ("a region that begins in the middle", changed(&|r| r[at_to] += 8)),
    ] {
        assert!(!sound(&program, &run), "{what}");
        refused(&run, what);
    }
    // Twice, with the count of lookups to go with it
    let mut run = honest.clone();
    let row = rows[at..at + WIDTH].to_vec();
    let of = |r: &[u64]| [r[1], r[to], r[at_time]] == [row[1], row[to], row[at_time]];
    let n = rows.chunks(WIDTH).filter(|r| of(r)).count() as u64;
    let inherited = run.rows_of("inherited");
    inherited.extend(&row);
    let last = inherited.len() - WIDTH;
    inherited[last + seen] = n;
    let bear = run.rows_of("bear");
    let width = bear.len() / (2 * REGIONS.len());
    let line = bear.chunks_mut(width).find(|r| r[9] == row[to]).unwrap();
    assert_eq!(line[width - 1], n);
    line[width - 1] += 1;
    assert!(!sound(&program, &run));
    refused(&run, "a cell that is begun twice");
}

/// What finds nobody to take it, by kind.
fn uneven(program: &Program, run: &Run) -> std::collections::BTreeSet<u64> {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(run, &run.shown));
    left.into_iter().map(|(tag, ..)| tag).collect()
}

/// A program goes on until its turn is over. Whoever cuts it earlier lets the other one write first.
#[test]
fn a_turn_ends_where_it_is_over() {
    let module = wat::parse_str(
        r#"(module
          (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
          (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (data (i32.const 0) "pc")
          (func $say (param i32)
            (i32.store (i32.const 64) (local.get 0)) (i32.store (i32.const 68) (i32.const 1))
            (drop (call $write (i32.const 1) (i32.const 64) (i32.const 1) (i32.const 72))))
          (func (export "_start") (local $n i32)
            (drop (call $fork (i32.const 0) (i32.const 16)))
            (loop $l (local.set $n (i32.add (local.get $n) (i32.const 1))) (br_if $l (i32.lt_u (local.get $n) (i32.const 10))))
            (if (i32.eqz (i32.load (i32.const 16))) (then (call $say (i32.const 1)) (call $exit (i32.const 0))))
            (call $say (i32.const 0))
            (drop (call $wait (i32.load (i32.const 16)) (i32.const 32) (i32.const 0)))))"#,
    )
    .unwrap();
    let theirs = exec::run(asked(), &module).unwrap();
    assert_eq!(theirs.result.outcome, Outcome::Exit(0));
    let program = program(&module, &asked());
    let request = request_of(&module, asked());
    let honest = program.run(&request, MOST).unwrap();
    let name = |run: &Run| lower::output(&run.shown, 0);
    assert_eq!(name(&honest), theirs.stated.names.run);
    assert!(sound(&program, &honest));
    let places = honest.clone().rows_of("due").len() / 11;
    println!("{places} places");
    assert!(places >= 10);
    const STATE: u64 = 1;
    let mut others = 0;
    for n in 0..places {
        let run = program.passes(&request, MOST, u64::MAX, Some(Lie::Turn(n)), KEPT).unwrap();
        assert_eq!(uneven(&program, &run), [STATE].into(), "place {n}");
        if [0, places - 1].contains(&n) {
            assert_eq!(accepted(&program, &run), [Some(false); 2], "place {n}");
        }
        others += (name(&run) != name(&honest)) as usize;
    }
    println!("{others} of them give another name");
    assert!(others > 0);
}

/// A run that was told that another proof holds has the name that the reference gives it, and says to whoever folds that proof into its own what has to be in it. By itself it says something that nobody has checked,
/// and has no proof.
#[test]
fn a_proof_in_a_run_is_for_who_folds_it() {
    let journal = |n: u32| {
        wat::parse_str(format!(
            r#"(module
              (import "chronolog_proc" "zk_verify" (func $holds (param i32 i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1) (data (i32.const 3) "{}") (data (i32.const 101) "{}")
              (func (export "_start")
                (if (i32.ne (call $holds (i32.const 200) (i32.const 5) (i32.const 3) (i32.const {n}) (i32.const 101)) (i32.const 1)) (then (call $exit (i32.const 9))))
                (call $exit (call $holds (i32.const 200) (i32.const 5) (i32.const 3) (i32.const {n}) (i32.const 101)))))"#,
            "N".repeat(32) + &"b".repeat(32),
            "I".repeat(32),
        ))
        .unwrap()
    };
    let of = || Invocation { by: [b'b'; 32], proven: Some(|_, _, _| true), max_fuel: 100_000_000, ..asked() };
    let module = journal(32);
    let theirs = exec::run(of(), &module).unwrap();
    assert_eq!(format!("{:?}", theirs.result.outcome), "Exit(1)");
    let program = program(&module, &of());
    let run = program.run(&request_of(&module, of()), MOST).unwrap();
    assert_eq!(lower::output(&run.shown, 0), theirs.stated.names.run);
    // Once for each time that it asked
    let word = |c: u8| u64::from_le_bytes([c; 8]);
    let [i, n] = [b'I', b'N'].map(word);
    assert_eq!(run.claims, [[1, i, i, i, i, n, n, n, n]; 2]);
    let used = chips().into_iter().zip(&run.logs).filter_map(|(c, log)| log.map(|_| c));
    used.zip(run.columns()).for_each(|(c, t)| c.check(&t).unwrap());
    assert_eq!(uneven(&program, &run), [CLAIMED].into());
    assert_eq!(accepted(&program, &run), [Some(false); 2]);
    assert!(stated::prove_process(&program, &module, of(), MOST, 1 << 24, rng()).is_err());
    // Without the rows that say so, the system's line has nobody
    let mut quiet = run.clone();
    quiet.rows_of("claim").clear();
    assert!(!fits(&program, &quiet));
    assert!(accepted(&program, &quiet).iter().all(|a| *a != Some(true)));
    // Who is told nothing of itself takes no proof, and one that says more than a run's name isn't of this kind
    let none = |of: Invocation, module: &[u8]| stated::run_process(&self::program(module, &of), module, of, MOST).is_err();
    assert!(none(Invocation { by: [0; 32], ..of() }, &module));
    assert!(none(of(), &journal(64)));
}

/// A module's lines are the same wherever it stands among those of a run, so one table of them serves every run that may start it.
#[test]
fn lines_say_nothing_of_their_modules_place() {
    for name in ["system/fixtures/tool", "system/fixtures/filter"] {
        let module = compile_module(&wasm(name), 1 << 32, true, TargetArch::PortableIr).unwrap();
        let [first, other] = [1, 77].map(|number| lower::beside(&module, number).unwrap());
        assert_eq!(first.lines, other.lines, "{name}");
        assert_ne!(first.first_line(), other.first_line());
        assert_ne!(first.first_frame(), other.first_frame());
    }
}

/// Calls go as deep as the rules let them. From the last frame of all a call of the system has no proof, since it takes a frame itself here. One frame less and one more are as in the reference.
#[test]
fn calls_at_the_greatest_depth() {
    let deep = |n: u32| {
        wat::parse_str(format!(
            r#"(module
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (func $down (param i32)
                (if (local.get 0) (then (call $down (i32.sub (local.get 0) (i32.const 1)))) (else (call $exit (i32.const 7)))))
              (func (export "_start") (call $down (i32.const {n}))))"#
        ))
        .unwrap()
    };
    let mut none = vec![];
    for n in 65_532..=65_537 {
        let module = deep(n);
        let theirs = exec::run(asked(), &module).unwrap();
        match stated::run_process(&program(&module, &asked()), &module, asked(), MOST) {
            Ok((_, name)) => assert_eq!(name, theirs.stated.names.run, "{n}"),
            Err(_) => none.push((n, format!("{:?}", theirs.result.outcome))),
        }
    }
    println!("no proof: {none:?}");
    assert_eq!(none.len(), 1);
    assert!(none[0].1.contains('7'));
}

/// The first instance of a module is its first state, and the next one begins as that was before the run. What the first one's memory grew by isn't in it: the next one grows by itself, and has nothing there.
#[test]
fn a_program_started_again_grows_by_itself() {
    let child = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1)
          (func (export "_start")
            (drop (memory.grow (i32.const 1)))
            (if (i32.load (i32.const 70000)) (then (call $exit (i32.const 9))))
            (i32.store (i32.const 70000) (i32.const 3))
            (call $exit (i32.load (i32.const 70000)))))"#,
    )
    .unwrap();
    // Starts it twice, one after the other, and ends with what both ended with
    let module = wat::parse_str(
        r#"(module
          (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
          (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (data (i32.const 64) "/pkg/other") (data (i32.const 80) "other")
          (func $ends (result i32)
            (if (call $spawn (i32.const 64) (i32.const 10) (i32.const 80) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 16)) (then (call $exit (i32.const 99))))
            (if (call $wait (i32.load (i32.const 16)) (i32.const 32) (i32.const 0)) (then (call $exit (i32.const 98))))
            (i32.load8_u (i32.const 33)))
          (func (export "_start") (call $exit (i32.add (i32.shl (call $ends) (i32.const 2)) (call $ends)))))"#,
    )
    .unwrap();
    let of = || {
        let hash = blob_dag_hash(&child);
        let other = cas_ref(&hash);
        let (env, limits) = (vec![], Default::default());
        let start = Executable { package: other.clone(), bin: "other".into(), module: child.clone(), env, limits };
        let mut of = Invocation { packages: vec![("other".into(), other)], executables: vec![start], ..asked() };
        // The package is one node, the program itself
        of.drive.nodes.insert(hash, CasNode { bytes: child.clone(), links: vec![] });
        of
    };
    let theirs = exec::run(of(), &module).unwrap();
    assert_eq!(theirs.result.outcome, Outcome::Exit(15));
    let program = program(&module, &of());
    let run = program.run(&request_of(&module, of()), MOST).unwrap();
    assert_eq!(lower::output(&run.shown, 0), theirs.stated.names.run);
    assert!(sound(&program, &run));
}

/// A module that the lowering refuses may be one that a run could start. The system is told that its lines aren't there, and a run that does start it has no proof.
#[test]
fn a_program_without_a_proof_is_not_started() {
    let child = module("", "(call $exit (i32.const 3))");
    let (tool, mut of) = case("spawn-json");
    of.executables.iter_mut().for_each(|e| e.module = child.clone());
    let mut program = program(&tool, &of);
    let asked = request_of(&tool, of);
    assert_eq!(program.others.len(), 1);
    program.run(&asked, MOST).unwrap();
    let hash = u64::from_le_bytes(blob_dag_hash(&child)[..8].try_into().unwrap());
    let at = program.facts.iter().find(|(_, v)| *v == hash).unwrap().0;
    const LINES: u64 = 1 << 7;
    let flags = program.facts.iter_mut().find(|(cell, _)| *cell == at + 4).unwrap();
    assert!(flags.1 & LINES != 0);
    flags.1 ^= LINES;
    program.others.clear();
    assert!(program.run(&asked, MOST).is_err());
}
