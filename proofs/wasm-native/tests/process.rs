//! Runs of a program and the system that answers its calls, in one proof: they have the reference's names, and a prover who changes either of the two for themselves finds nobody to close the run.

use std::path::Path;

use chronolog_wasi_proof_core::{cas::blob_dag_hash, request, statement::Invocation, content::CasNode};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    bus::leftovers,
    lower,
    machine::{ALONE, Class, GLOBALS, OWNER_MASK, Program, Run, Runs, SLOTS, SLOT_MASK, Space, chips},
    stated,
    system::System,
};
use lower::program::{Border, CALL, OWNER, Unit, WINDOW};
use rand::rng;
use serde_json::Value;

const MOST: u64 = 1 << 24;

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
        cwd: "/".into(),
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 1 << 20,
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
    let (of, module) = request::read(&input.to_string(), &here.join("../wasi/fixtures")).unwrap();
    (module, of)
}
/// The verifier gives the lines by itself here, so that every number is there to be looked at.
fn program(module: &[u8], of: &Invocation) -> Program {
    let others: Vec<&[u8]> = of.executables.iter().map(|e| &e.module[..]).collect();
    Program {
        pinned: false,
        ..stated::process(module, &others).unwrap()
    }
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
    let shards = run.split(1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(&run.shown));
    left.iter().take(6).for_each(|l| println!("left: {l:x?}"));
    left.is_empty()
}
fn holds(program: &Program, run: &Run, hiding: bool) -> bool {
    let shards = run.split(1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    let boundary = program.boundary(&run.shown);
    let system = System::new(used, 1, hiding, 1);
    let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
    system.verify(&[], &boundary, &proof).is_ok()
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
    let first = honest.guest.as_ref().unwrap().first_line;
    let li = |u: &mut Unit, at: usize, k: u64| {
        let (d, next) = (u.lines[at].d, first + at as u32 + 1);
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
    let landing = honest.first.system.unwrap() as usize;
    let mut deaf = honest.clone();
    let why = (landing..).find(|i| deaf.first.lines[*i].class == Class::Get).unwrap();
    let line = &mut deaf.first.lines[why];
    (line.class, line.c) = (Class::Li, [CALL + 2, 0, 0]);
    let run = deaf.run(&asked, MOST).unwrap();
    assert!(!fits(&honest, &run));
    let mut facts = honest.clone();
    let begins = facts.facts.iter().position(|(_, v)| *v & OWNER_MASK != 0 && *v >> 58 == ALONE >> 58);
    facts.facts[begins.unwrap()].1 ^= 3 << OWNER;
    if let Ok(run) = facts.run(&asked, MOST) {
        assert!(!fits(&honest, &run));
    }
}
/// The first word that the system keeps for itself.
const SYSTEM_CELL: u64 = lower::program::SYSTEM_MEMORY / 8 + 200;

/// Wherever a program writes or reads, it is in its own frames, globals, tables and memory, and nowhere does it go on but in its own lines. Only imports and ends reach the border.
#[test]
fn lines_of_a_program_name_only_what_is_its_own() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let modules = ["tool", "pipeline", "sum", "notes", "filter"].map(|n| std::fs::read(here.join(format!("{n}.wasm"))).unwrap());
    let far = module("", "(drop (i64.load offset=4294967295 (i32.const -1))) (i64.store offset=4294967295 (i32.const -1) (i64.const 1))");
    for module in modules.iter().chain([&far]) {
        let program = stated::process(module, &[]).unwrap();
        let u = program.guest.as_ref().unwrap();
        // The last one goes on by what it reads
        let own = |line: u32| (u.first_line..=u.first_line + u.lines.len() as u32).contains(&line);
        // Behind the last way to the system
        let functions = u.lines.iter().rposition(|i| i.class == Class::Settle).unwrap() + 3;
        for (n, i) in u.lines.iter().enumerate() {
            let what = format!("line {n}: {i:?}");
            assert_ne!(i.class, Class::Go, "{what}");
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
                let table = i.c[0] >> 56 == Space::Table as u64;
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
