//! Runs that end otherwise than by an exit: their names are those that the reference's results have, a proof of each holds, and none is there for an end that didn't come.

use chronolog_run_statement::{self as statement, Digest, End, FIELDS, Field};
use chronolog_wasi_proof_core::{
    Finished,
    statement::{Invocation, Outcome},
};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    bus::leftovers,
    lower::{
        self,
        program::{GUEST_LINES, PROGRAM},
    },
    machine::{
        CALLS_DEEPER, Class, DEEPER, Ended, FRAME, FUEL_BIT, GLOBALS, GUEST_CALLS, GUEST_STACK,
        Inst, LOAD_TRAPS, Program, Run, Runs, STORE_TRAPS, Space, WINDOW, chips,
    },
    sizes::Sizes,
    stated::{self, Question},
};
use rand::rng;
use sha2::{Digest as _, Sha256};

fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
/// What the reference interpreter does with it.
fn finished(module: &[u8], of: &Question) -> Finished {
    let asked = Invocation {
        cwd: "/".into(),
        salt: of.salt,
        max_fuel: of.max_fuel,
        max_memory_bytes: of.max_memory,
        ..Default::default()
    };
    exec::run(asked, module).unwrap()
}
/// The run's name by it, how it ended, and all the fuel that it took.
fn by_reference(module: &[u8], of: &Question) -> (Digest, End, u64) {
    let done = finished(module, of);
    let end = match done.result.outcome {
        Outcome::Exit(_) => End::Exit,
        Outcome::Trapped => End::Trapped,
        Outcome::FuelExhausted => End::FuelExhausted,
        Outcome::StackExhausted => End::StackExhausted,
        other => panic!("{}", other.name()),
    };
    (done.stated.names.run, end, done.result.fuel_used)
}
fn asked(max_fuel: u64) -> Question {
    // With what the reference adds to it
    let of = Invocation {
        cwd: "/".into(),
        ..Default::default()
    };
    let all = of.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    Question {
        max_fuel,
        max_memory: 1 << 20,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    }
}
fn module(items: &str, body: &str) -> Vec<u8> {
    let text = format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (type $n (func)) (type $i (func (param i32) (result i32))) (type $w (func (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 3)
  {items}
  (func (export "_start") {body}))"#
    );
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}
const MOST: u64 = 1 << 24;
/// A program whose lines the verifier gives, so that proofs can be made of chosen rows.
fn open(module: &[u8]) -> Program {
    Program {
        pinned: false,
        ..stated::program(module).unwrap()
    }
}
fn mine(module: &[u8], of: &Question) -> Result<(Run, Digest), String> {
    let program = stated::program(module).unwrap();
    let (run, name, _) = stated::run(&program, None, of, MOST).map_err(|e| e.to_string())?;
    // A long one makes its rows again
    let shards = run.split(1, &mut rng()).of(&program);
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    for ((c, _), table) in used.iter().zip(shards.columns(0)) {
        c.check(&table).unwrap_or_else(|e| panic!("{e}"));
    }
    Ok((run, name))
}
/// It ends like this by the reference, and here too.
fn ends(what: &str, module: &[u8], end: End) -> u64 {
    let of = asked(1 << 23);
    let (name, by, fuel) = by_reference(module, &of);
    assert_eq!(by, end, "{what}");
    let (_, ours) = mine(module, &of).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(ours, name, "{what}");
    fuel
}
fn proved(module: &[u8], of: &Question) {
    let program = stated::program(module).unwrap();
    let proof = stated::prove(&program, None, of, MOST, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, by_reference(module, of).0);
    stated::verify(&program, &proof).unwrap();
}

#[test]
fn what_traps_by_the_reference_traps_here() {
    for (what, body) in [
        ("unreachable", "unreachable"),
        (
            "after an output",
            "(i32.store (i32.const 0) (i32.const 1000)) (i32.store (i32.const 4) (i32.const 9)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))) (unreachable)",
        ),
        (
            "0 below",
            "(drop (i32.div_u (i32.const 5) (i32.load (i32.const 0))))",
        ),
        (
            "0 below, signed",
            "(drop (i64.div_s (i64.const 5) (i64.load (i32.const 0))))",
        ),
        (
            "a rest by 0",
            "(drop (i32.rem_s (i32.const 5) (i32.load (i32.const 0))))",
        ),
        (
            "a wide rest by 0",
            "(drop (i64.rem_u (i64.const 5) (i64.load (i32.const 0))))",
        ),
        (
            "too large",
            "(drop (i32.div_s (i32.const 0x80000000) (i32.sub (i32.load (i32.const 0)) (i32.const 1))))",
        ),
        (
            "too large and wide",
            "(drop (i64.div_s (i64.const 0x8000000000000000) (i64.sub (i64.load (i32.const 0)) (i64.const 1))))",
        ),
        (
            "a fill",
            "(memory.fill (i32.const 65530) (i32.const 1) (i32.const 7))",
        ),
        (
            "a copy from outside",
            "(memory.copy (i32.const 0) (i32.const 65530) (i32.const 7))",
        ),
        (
            "a copy to outside",
            "(memory.copy (i32.const 65530) (i32.const 0) (i32.const 7))",
        ),
    ] {
        ends(what, &module("", body), End::Trapped);
    }
    // What just doesn't trap
    for body in [
        "(drop (i32.rem_s (i32.const 0x80000000) (i32.sub (i32.load (i32.const 0)) (i32.const 1))))",
        "(memory.fill (i32.const 65530) (i32.const 1) (i32.const 6)) (memory.copy (i32.const 65536) (i32.const 65536) (i32.const 0))",
    ] {
        ends(body, &module("", body), End::Exit);
    }
}

#[test]
fn accesses_trap_where_the_memory_ends() {
    let kinds = [
        ("i32.load8_u", "i32.store8", 1, 32),
        ("i32.load16_s", "i32.store16", 2, 32),
        ("i32.load", "i32.store", 4, 32),
        ("i64.load", "i64.store", 8, 64),
        ("i64.load8_s", "i64.store8", 1, 64),
        ("i64.load32_u", "i64.store32", 4, 64),
    ];
    for (load, store, bytes, bits) in kinds {
        // One byte too far, and just not; in a page that was added too; far away, by the address and by the offset
        for (grow, end) in [(0, 65536u64), (1, 131072)] {
            for (at, offset, end) in [
                (end - bytes, 0, End::Exit),
                (end - bytes + 1, 0, End::Trapped),
                (end, 0, End::Trapped),
                (end - 100, 100 - bytes, End::Exit),
                (end - 100, 101 - bytes, End::Trapped),
                (0xffff_ffff, 0, End::Trapped),
                (0xffff_ffff, 0xffff_ffff, End::Trapped),
                (0, 0xffff_ffff, End::Trapped),
            ] {
                let grow = format!("(drop (memory.grow (i32.const {grow})))");
                // The address isn't known before the run
                let at = format!("(i32.add (i32.load (i32.const 0)) (i32.const {at}))");
                let read = format!("{grow} (drop ({load} offset={offset} {at}))");
                let write = format!("{grow} ({store} offset={offset} {at} (i{bits}.const 5))");
                for body in [read, write] {
                    ends(&body, &module("", &body), end);
                }
            }
        }
    }
}

#[test]
fn calls_trap_where_nothing_is_that_can_be_called() {
    let items = "(table 5 funcref) (elem (i32.const 0) $no $id $write) (elem (i32.const 3) $no) (func $no) (func $id (param i32) (result i32) (local.get 0))";
    for (at, kind, end) in [
        (0, "$n", End::Exit),
        (1, "$n", End::Trapped),
        (2, "$n", End::Trapped),
        (4, "$n", End::Trapped),
        (5, "$n", End::Trapped),
        (0xffff_ffffu32, "$n", End::Trapped),
        (1, "$i", End::Exit),
        (0, "$i", End::Trapped),
    ] {
        let at = format!("(i32.add (i32.load (i32.const 0)) (i32.const {at}))");
        let body = match kind {
            "$n" => format!("(call_indirect (type $n) {at})"),
            _ => format!("(drop (call_indirect (type $i) (i32.const 7) {at}))"),
        };
        ends(&body, &module(items, &body), end);
    }
}

#[test]
fn bytes_of_the_program_are_copied_until_they_are_dropped() {
    let items =
        r#"(data $a "0123456789abcdefghij") (data $b (i32.const 200) "there") (data $c "xyz")"#;
    let show = "(i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 30)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))";
    let init = |to: u32, from: u32, n: u32| {
        format!("(memory.init $a (i32.const {to}) (i32.const {from}) (i32.const {n}))")
    };
    for (body, end) in [
        (init(103, 1, 19), End::Exit),
        (init(65520, 0, 16), End::Exit),
        (init(65536, 20, 0), End::Exit),
        (init(100, 1, 20), End::Trapped),
        (init(100, 21, 0), End::Trapped),
        (init(65521, 0, 16), End::Trapped),
        (init(65537, 0, 0), End::Trapped),
        (init(100, 0xffff_ffff, 2), End::Trapped),
        (init(100, 0, 9) + "(data.drop $a)" + &init(100, 0, 0), End::Exit),
        (init(100, 0, 9) + "(data.drop $a)" + &init(100, 0, 1), End::Trapped),
        ("(memory.init $c (i32.const 100) (i32.const 1) (i32.const 2)) (data.drop $c) (data.drop $c)".into(), End::Exit),
        // One that is there from the start has nothing left
        ("(memory.init $b (i32.const 100) (i32.const 0) (i32.const 0))".into(), End::Exit),
        ("(memory.init $b (i32.const 100) (i32.const 0) (i32.const 1))".into(), End::Trapped),
    ] {
        ends(&body, &module(items, &(body.clone() + show)), end);
    }
    let copied = module(items, &(init(103, 1, 19) + show));
    proved(&copied, &asked(1 << 20));
}

/// Calls in each other until there are too many: with arguments and without, with frames that count for more than one, and through a table.
#[test]
fn calls_that_lie_too_deep_end_the_run() {
    let locals =
        "(local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)"
            .repeat(4);
    for (what, items, body) in [
        ("plain", "(func $f (call $f))".to_string(), "(call $f)"),
        ("an argument", "(func $f (param i32) (call $f (i32.add (local.get 0) (i32.const 1))))".into(), "(call $f (i32.const 1))"),
        ("heavy", format!("(func $f (param i32) {locals} (call $f (local.get 0)))"), "(call $f (i32.const 1))"),
        ("a table", "(table 1 funcref) (elem (i32.const 0) $f) (func $f (param i32) (result i32) (call_indirect (type $i) (local.get 0) (i32.const 0)))".into(), "(drop (call $f (i32.const 0)))"),
        ("a table, without arguments", "(table 1 funcref) (elem (i32.const 0) $f) (func $f (call_indirect (type $n) (i32.const 0)))".into(), "(call $f)"),
        ("a table, heavy", format!("(table 1 funcref) (elem (i32.const 0) $f) (func $f (param i32) (result i32) {locals} (call_indirect (type $i) (local.get 0) (i32.const 0)))"), "(drop (call $f (i32.const 0)))"),
        ("a table of both", format!("(table 2 funcref) (elem (i32.const 0) $f $g) (func $g (param i32) (result i32) (call_indirect (type $i) (local.get 0) (i32.const 0))) (func $f (param i32) (result i32) {locals} (call_indirect (type $i) (local.get 0) (i32.const 1)))"), "(drop (call $f (i32.const 0)))"),
    ] {
        ends(what, &module(&items, body), End::StackExhausted);
    }
    // As deep as may be, and one more
    let down = |n: u32| {
        let items = "(func $f (param i32) (if (local.get 0) (then (call $f (i32.sub (local.get 0) (i32.const 1))))))";
        module(items, &format!("(call $f (i32.const {n}))"))
    };
    let deepest =
        (65_500..65_540).find(|n| by_reference(&down(*n), &asked(1 << 23)).1 != End::Exit);
    let deepest = deepest.unwrap();
    ends("the deepest", &down(deepest - 1), End::Exit);
    ends("one more", &down(deepest), End::StackExhausted);
    // The system's calls have no depth by the rules. Here they need a frame, and without one there is no proof, rather than one of something else
    let call = "(func $f (param i32) (if (local.get 0) (then (call $f (i32.sub (local.get 0) (i32.const 1)))) (else (drop (call $write (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 8))))))";
    let call = |n: u32| module(call, &format!("(call $f (i32.const {n}))"));
    ends("room for a call", &call(deepest - 2), End::Exit);
    assert_eq!(
        by_reference(&call(deepest - 1), &asked(1 << 23)).1,
        End::Exit
    );
    assert!(mine(&call(deepest - 1), &asked(1 << 23)).is_err());
}

#[test]
fn a_run_ends_where_its_fuel_does() {
    let write = "(i32.store (i32.const 0) (i32.const 1000)) (i32.store (i32.const 4) (i32.const 6400)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))";
    let bulk = "(memory.fill (i32.const 1000) (i32.const 65) (i32.const 6400))";
    let turn = "(local $n i32) (loop $l (local.set $n (i32.add (local.get $n) (i32.const 1))) (br_if $l (i32.lt_u (local.get $n) (i32.const 4))))";
    let all = |end: &str| module("", &format!("{turn} {bulk} {write} {end}"));
    for (what, module, end) in [
        ("an exit", all(""), End::Exit),
        ("a trap", all("(unreachable)"), End::Trapped),
        (
            "an access outside",
            all("(drop (i32.load (i32.const 65536)))"),
            End::Trapped,
        ),
        (
            "a bulk one",
            all("(memory.fill (i32.const 0) (i32.const 0) (i32.const 65537))"),
            End::Trapped,
        ),
    ] {
        let fuel = ends(what, &module, end);
        // With every amount of it. A trap with none left is an end of the fuel
        for most in 0..=fuel + 1 {
            let of = asked(most);
            let (name, by, _) = by_reference(&module, &of);
            let enough = if end == End::Exit {
                most >= fuel
            } else {
                most > fuel
            };
            assert_eq!(
                by,
                if enough { end } else { End::FuelExhausted },
                "{what}: {most} of {fuel}"
            );
            assert_eq!(
                mine(&module, &of).unwrap().1,
                name,
                "{what}: {most} of {fuel}"
            );
        }
    }
    let forever = module("", "(loop $l (br $l))");
    let of = asked(1000);
    assert_eq!(by_reference(&forever, &of).1, End::FuelExhausted);
    assert_eq!(
        mine(&forever, &of).unwrap().1,
        by_reference(&forever, &of).0
    );
}

/// The last fuel goes to a call of the system, or to an instruction: all of it is what the run took, and it says nothing of the instructions.
#[test]
fn calls_and_instructions_can_each_use_up_the_fuel() {
    let write = "(memory.fill (i32.const 1000) (i32.const 65) (i32.const 40000)) (i32.store (i32.const 0) (i32.const 1000)) (i32.store (i32.const 4) (i32.const 40000)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))";
    let stores = "(i32.store (i32.const 0) (i32.const 1))".repeat(9);
    let of = asked(1 << 20);
    let until_call = module("", write);
    let done = finished(&until_call, &of).result;
    let (all, instructions) = (done.fuel_used, done.wasm_ops);
    assert_eq!(all - instructions, 3);
    let name = |module: &[u8], most: u64| {
        let of = asked(most);
        let (name, end, fuel) = by_reference(module, &of);
        assert_eq!(mine(module, &of).unwrap().1, name, "{most}");
        let done = finished(module, &of);
        let of_instructions = if end == End::Exit {
            done.result.wasm_ops
        } else {
            0
        };
        let said = statement::fuel(fuel, of_instructions);
        let at = FIELDS.iter().position(|f| *f == Field::Fuel).unwrap();
        let leaves = statement::leaves(hash, &of.salt, |_| &said);
        assert_eq!(done.stated.leaves[at], leaves[at], "{most}");
        (end, fuel)
    };
    // There is enough for all instructions, but not for the call
    for most in instructions..all {
        assert_eq!(name(&until_call, most), (End::FuelExhausted, most));
    }
    assert_eq!(name(&until_call, all), (End::Exit, all));
    // There is enough for the call and all before it, but not for what comes then. A trap there finds some left, or none
    for (last, end) in [("", End::Exit), ("(unreachable)", End::Trapped)] {
        let more = module("", &format!("{write} (loop {stores}) {last}"));
        let (_, by, full) = by_reference(&more, &of);
        assert_eq!(by, end);
        assert!(full > all + 9);
        for most in [all, full - 1] {
            assert_eq!(name(&more, most), (End::FuelExhausted, most));
        }
        let at_full = if end == End::Exit {
            end
        } else {
            End::FuelExhausted
        };
        assert_eq!(name(&more, full), (at_full, full));
        assert_eq!(name(&more, full + 1), (end, full));
    }
    // A proof of each
    proved(&until_call, &asked(all - 1));
    proved(&until_call, &asked(all));
}

/// What bulk instructions and calls cost can't be left out, and what lines cost can't be less where the program ends.
#[test]
fn fuel_stays_with_what_took_it() {
    let body = "(memory.fill (i32.const 1000) (i32.const 65) (i32.const 640)) (i32.store (i32.const 0) (i32.const 1000)) (i32.store (i32.const 4) (i32.const 640)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))";
    let calls = GLOBALS | GUEST_CALLS as u64;
    let deep = "(func $f (call $f))";
    for (items, last, most, end) in [
        ("", "", 1 << 20, End::Exit),
        ("", "(unreachable)", 1 << 20, End::Trapped),
        ("", "(loop $l (br $l))", 1000, End::FuelExhausted),
        (deep, "(call $f)", 1 << 20, End::StackExhausted),
    ] {
        let module = module(items, &format!("{body} {last}"));
        let program = open(&module);
        let of = asked(most);
        let (name, by, _) = by_reference(&module, &of);
        assert_eq!(by, end);
        let run_of = |program: &Program| stated::run(program, None, &of, MOST).unwrap();
        let (run, honest, _) = run_of(&program);
        assert_eq!(honest, name);
        assert!(holds(&program, &run));
        let elsewhere: fn(&mut Inst, u64) -> bool = |i, calls| {
            let is = matches!(i.class, Class::Get | Class::Put) && i.c[0] == calls;
            i.c[0] -= is as u64;
            is
        };
        let free: fn(&mut Inst, u64) -> bool = |i, _| {
            let is = i.class == Class::Pay;
            if is {
                (i.class, i.d) = (Class::Mov, i.a);
            }
            is
        };
        for change in [elsewhere, free] {
            let mut other = program.clone();
            let lines = &mut other.guest.as_mut().unwrap().lines;
            assert!(
                lines
                    .iter_mut()
                    .map(|i| change(i, calls) as usize)
                    .sum::<usize>()
                    >= 1
            );
            let (run, said, _) = run_of(&other);
            // A run without fuel says only what it had
            assert_eq!(said != name, end != End::FuelExhausted);
            assert!(!holds(&program, &run), "{end:?}");
        }
        // Less for the lines than they cost, where the program ends
        let mut run = run;
        run.rows_of("settle")[3] -= 1 << FUEL_BIT;
        assert!(!fits(&program, &run));
    }
}

#[test]
fn every_end_has_a_proof() {
    let deep = module("(func $f (call $f))", "(call $f)");
    let load = module("", "(drop (i32.load (i32.const 65533)))");
    let forever = module("", "(loop $l (br $l))");
    for (module, end) in [
        (&load, End::Trapped),
        (&forever, End::FuelExhausted),
        (&deep, End::StackExhausted),
    ] {
        let of = asked(1 << 19);
        assert_eq!(by_reference(module, &of).1, end);
        proved(module, &of);
    }
    // Of a hidden program too, and the proofs of a private run look the same whatever became of it
    let mut looks = vec![];
    for wat in [
        "(drop (i32.load (i32.const 65533)))",
        "(drop (i32.load (i32.const 65532)))",
        "(loop $l (br $l))",
    ] {
        let module = module("", wat);
        let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
        let known_by = stated::commitment(&program, &secret).unwrap();
        let of = Question {
            salt: [3; 32],
            ..asked(500)
        };
        let proof = stated::prove(&program, Some(&secret), &of, MOST, 1 << 25, rng()).unwrap();
        assert_eq!(proof.run, by_reference(&module, &of).0);
        stated::verify_hidden(&known_by, &proof).unwrap();
        assert!(matches!(proof.shards.sizes, Sizes::Class(_)));
        let lens: Vec<usize> = proof.shards.proofs.iter().map(Vec::len).collect();
        looks.push((proof.shards.sizes, lens));
    }
    assert!(looks.iter().all(|l| *l == looks[0]));
}

/// Whether all that rows say to each other comes out even.
fn fits(program: &Program, run: &Run) -> bool {
    let shards = run.split(1, &mut rng()).of(program);
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(&run.shown));
    left.iter().take(6).for_each(|l| println!("left: {l:x?}"));
    left.is_empty()
}
fn holds(program: &Program, run: &Run) -> bool {
    let shards = run.split(1, &mut rng()).of(program);
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    let boundary = program.boundary(&run.shown);
    let system = chronolog_wasm_native::system::System::new(used, 1, false, 1);
    let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
    system.verify(&[], &boundary, &proof).is_ok()
}

/// Rows that lead to an end which didn't come: no chip takes them, whatever the others say.
#[test]
fn rows_of_an_end_that_did_not_come_do_not_pass() {
    let all = chips();
    let passes = |name: &str, row: &[u64]| {
        let c = all.iter().find(|c| c.name == name).unwrap();
        assert_eq!(row.len(), c.n_inputs, "{name}");
        c.check(&c.fill(row, 3)).is_ok()
    };
    // on, pc, frame, time, fields, reads, three constants, whether it is a store, address, time before, pages, time before
    let fault = |fields: u64, last: u64, store: u64, at: u64, pages: u64| {
        let row = [
            1,
            9,
            0,
            64,
            fields,
            0,
            (Space::Memory.base() | 1 << WINDOW) + 8,
            u64::MAX,
            last,
            store,
            at,
            1,
            pages,
            1,
        ];
        passes("fault", &row)
    };
    let load = |bytes: u64| (bytes - 1) << 24 | 1 << LOAD_TRAPS;
    let store = 1 << STORE_TRAPS;
    for bytes in 1..=8 {
        let first = 131072 - 8 - bytes + 1;
        assert!(fault(load(bytes), 0, 0, first, 2));
        assert!(fault(store, bytes - 1, 1, first, 2));
        // Within the memory, or by a line that says nothing of a trap
        assert!(!fault(load(bytes), 0, 0, first - 1, 2));
        assert!(!fault(store, bytes - 1, 1, first - 1, 2));
        assert!(!fault(load(bytes), 0, 0, first, 3));
        assert!(!fault(load(bytes) ^ 1 << LOAD_TRAPS, 0, 0, first, 2));
        assert!(!fault(0, bytes - 1, 1, first, 2));
    }
    // The mark of the other class, and a class that there isn't
    assert!(!fault(store, 7, 0, 1 << 20, 2));
    assert!(!fault(load(8), 7, 1, 1 << 20, 2));
    assert!(!fault(load(8), 7, 2, 1 << 20, 2));

    // on, pc, frame, time, fields, reads, two constants, whether it is a call, and one through a table
    let deep = |frame: u64, fields: u64, kinds: [u64; 2]| {
        passes(
            "too deep",
            &[1, 9, frame, 64, fields, 0, 5, 5, kinds[0], kinds[1]],
        )
    };
    let last = GUEST_STACK.1 - FRAME;
    let mark = 1u64 << CALLS_DEEPER;
    let further = |n: u64| mark | n << DEEPER.start;
    for kinds in [[0, 0], [1, 0], [0, 1]] {
        assert!(deep(last, further(1), kinds));
        assert!(deep(last - 6 * FRAME, further(7), kinds));
        assert!(!deep(last - FRAME, further(1), kinds));
        assert!(!deep(last - 7 * FRAME, further(7), kinds));
        assert!(!deep(last, further(1) ^ mark, kinds));
    }
    assert!(!deep(last, further(1), [1, 1]));
    assert!(!deep(last, further(1), [2, 0]));
}

/// A whole run by somebody who changes the program for themselves: every number on the bus fits but for what was changed.
#[test]
fn a_run_ends_only_as_the_program_does() {
    let of = asked(1 << 20);
    let run_of = |program: &Program| stated::run(program, None, &of, MOST).unwrap().0;
    let change = |program: &Program, change: &dyn Fn(&mut lower::program::Unit)| {
        let mut other = program.clone();
        change(other.guest.as_mut().unwrap());
        other
    };
    let within = open(&module("", "(drop (i32.load (i32.const 65532)))"));
    let beyond = open(&module("", "(drop (i32.load (i32.const 65533)))"));
    assert!(holds(&within, &run_of(&within)));
    assert!(holds(&beyond, &run_of(&beyond)));
    // A trap that is said to be an exit
    let at = beyond.guest.as_ref().unwrap().lines.iter();
    let at = at
        .clone()
        .position(|i| i.class == Class::Li && i.c[0] == Ended::Trapped as u64)
        .unwrap();
    let exits = change(&beyond, &|u| u.lines[at].c[0] = 0);
    assert!(!holds(&beyond, &run_of(&exits)));
    // A load that is said to be one of more bytes, and so to trap
    let more = change(&within, &|u| {
        u.lines
            .iter_mut()
            .filter(|i| i.class == Class::Load && i.b == 3 | 8)
            .for_each(|i| i.b = 4 | 8)
    });
    assert!(!holds(&within, &run_of(&more)));
    // One page more, where the access finds something
    let larger = change(&beyond, &|u| {
        u.memory_pages += 1;
        u.globals[0] += 1;
    });
    assert!(!holds(&beyond, &run_of(&larger)));
    // The row of a trap for an access that lies within the memory, in a run where all else is as if it had trapped: only that row's own condition isn't met
    let further = |which: &dyn Fn(u64) -> bool| {
        change(&within, &|u| {
            let lines = (u.first_line()..).zip(&mut u.lines);
            let loads = lines.filter(|(line, i)| i.class == Class::Load && which(*line));
            loads.for_each(|(_, i)| i.c[0] += 1)
        })
    };
    // The system's calls have loads as well, and those stay as they are
    let traps = run_of(&further(&|_| true)).rows_of("fault")[1];
    let mut run = run_of(&further(&|line| line == traps));
    assert_eq!(run.rows_of("fault").len(), 14);
    // Its address and the line that it is
    run.rows_of("fault")[6] -= 1;
    let line = run.rows_of("fault")[1];
    let lines = run.rows_of("lines");
    let at = lines.chunks(8).position(|r| r[1] == line).unwrap();
    lines[8 * at + 4] -= 1;
    assert!(fits(&within, &run));
    assert!(!holds(&within, &run));
}

/// Whoever stops a run before its fuel is gone finds nobody to close it.
#[test]
fn a_run_is_not_stopped_early() {
    let module = module(
        "",
        "(local $n i32) (loop $l (local.set $n (i32.add (local.get $n) (i32.const 1))) (br_if $l (i32.lt_u (local.get $n) (i32.const 100))))",
    );
    let program = open(&module);
    let (_, _, fuel) = by_reference(&module, &asked(1 << 20));
    let run = |most: u64, stop_at: u64| {
        let mut request = [[0; 32]; 3].concat();
        request.extend(statement::limits(most, 1 << 20));
        request.extend([0; 16]);
        let given = [lower::input(&[], &[]), lower::request(&request)].concat();
        program.run_within(&given, MOST, stop_at)
    };
    assert!(run(fuel, u64::MAX).is_ok());
    for stop_at in [0, 1, fuel / 2, fuel - 1] {
        assert!(run(fuel, stop_at).is_err());
        assert!(run(1 << 20, stop_at).is_err());
    }
    // With less fuel it is stopped, and can't be said to have come to its end
    let stopped = run(fuel - 1, fuel - 1).unwrap();
    assert!(run(fuel - 1, u64::MAX).is_err());
    assert!(holds(&program, &stopped));
    // A row of it more is a second end
    let mut twice = stopped.clone();
    let row = twice.rows_of("stopped").clone();
    twice.rows_of("stopped").extend(row);
    assert!(!holds(&program, &twice));
}

/// The modules that close a run and answer its calls: none of their lines can be where a run stops, traps or gets too deep, though with the mark or the frame of a program each of them could.
#[test]
fn our_own_modules_neither_stop_nor_trap() {
    let all = chips();
    let passes = |name: &str, row: &[u64]| {
        let c = all.iter().find(|c| c.name == name).unwrap();
        assert_eq!(row.len(), c.n_inputs, "{name}");
        c.check(&c.fill(row, 3)).is_ok()
    };
    let module = module("", "(drop (i32.load (i32.const 65532)))");
    let program = open(&module);
    let memory = Space::Memory.base() | 1 << WINDOW;
    for unit in [
        &program.first,
        &stated::process(&module, &[]).unwrap().first,
    ] {
        let frame = unit.first_frame();
        assert_eq!(frame & PROGRAM, 0);
        let mut seen = [0; 3];
        // Each kind of line once, as what is asked of it hangs on nothing else
        let mut kinds = std::collections::BTreeSet::new();
        for (line, i) in (unit.first_line()..).zip(&unit.lines) {
            let stop = |frame: u64| passes("stopped", &[1, line, frame, 64]);
            if kinds.insert((i.class as u64, i.b, i.d, 0)) {
                assert!(!stop(frame) && stop(frame | PROGRAM));
                seen[0] += 1;
            }
            let store = (i.class == Class::Store) as u64;
            if i.class == Class::Load || i.class == Class::Store {
                // An access that lies beyond the program's memory, whatever the line adds to it
                let far = (memory + (1 << 32)).wrapping_sub(i.c[0]);
                let trap = |fields: u64| {
                    let row = [1, line, frame, 64, fields, 0, i.c[0], i.c[1], i.c[2]];
                    passes("fault", &[&row[..], &[store, far, 1, 2, 1]].concat())
                };
                let mark = 1 << [LOAD_TRAPS, STORE_TRAPS][store as usize];
                if kinds.insert((i.class as u64, i.b, i.d, 1)) {
                    assert!(!trap(i.fields()), "{i:?}");
                    seen[1] += trap(i.fields() | mark) as usize;
                }
            }
            let calls = [Class::Call, Class::CallR].map(|c| (c == i.class) as u64);
            if i.class == Class::Put || calls != [0, 0] {
                let last = frame & !(GUEST_STACK.1 * 2 - 1) | GUEST_STACK.1 - FRAME;
                let deep = |fields: u64| {
                    let row = [1, line, last, 64, fields, 0, i.c[0], i.c[1]];
                    passes("too deep", &[&row[..], &calls].concat())
                };
                if kinds.insert((i.class as u64, i.b, i.d, 2)) {
                    assert!(!deep(i.fields()), "{i:?}");
                    seen[2] += deep(i.fields() | 1 << CALLS_DEEPER | 1 << DEEPER.start) as usize;
                }
            }
        }
        println!(
            "{} lines, rows that a mark would let through: {seen:?}",
            unit.lines.len()
        );
        assert!(seen.iter().all(|n| *n > 0));
    }
    // In a whole run: a stop where the closing module is, by its own frame or by a program's
    let run = stated::run(&program, None, &asked(1 << 20), MOST)
        .unwrap()
        .0;
    let width = all.iter().find(|c| c.name == "load").unwrap().n_inputs;
    let mut rows = run.clone();
    let loads = rows.rows_of("load").chunks(width);
    let state = loads.filter(|r| r[1] < GUEST_LINES as u64).last().unwrap()[1..4].to_vec();
    assert_eq!(state[1] & PROGRAM, 0);
    for frame in [state[1], state[1] | PROGRAM] {
        let mut stopped = run.clone();
        stopped
            .rows_of("stopped")
            .extend([1, state[0], frame, state[2]]);
        assert!(!fits(&program, &stopped));
        assert!(!holds(&program, &stopped));
    }
}

/// Functions of the program and calls of the system in one table. Where a call gets too deep there, a proof is refused or says so, and never says anything else.
#[test]
fn calls_through_a_table_with_calls_of_the_system() {
    let locals = |n: usize| format!("(local {})", "i64 ".repeat(n));
    let mut refused = vec![];
    for (what, weight) in [("light", 0), ("heavy", 700), ("heavier", 3000)] {
        let items = format!(
            "(table 2 funcref) (elem (i32.const 0) $f $write) (func $f (param i32) (result i32) {} (if (result i32) (local.get 0) (then (call_indirect (type $i) (i32.sub (local.get 0) (i32.const 1)) (i32.const 0))) (else (call_indirect (type $w) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 8) (i32.const 1)))))",
            locals(weight)
        );
        let of = asked(1 << 23);
        let down = |n: u32| module(&items, &format!("(drop (call $f (i32.const {n})))"));
        ends(what, &down(9), End::Exit);
        // The first depth that is too much by the reference
        let (mut fits, mut not) = (9, 70_000);
        while not - fits > 1 {
            let mid = (fits + not) / 2;
            match by_reference(&down(mid), &of).1 {
                End::Exit => fits = mid,
                End::StackExhausted => not = mid,
                other => panic!("{other:?}"),
            }
        }
        let mut say = String::new();
        for n in fits - 3..not + 4 {
            let module = down(n);
            match mine(&module, &of) {
                Ok((_, name)) => {
                    assert_eq!(name, by_reference(&module, &of).0, "{what} {n}");
                    say.push('+');
                }
                Err(_) => say.push('-'),
            }
        }
        println!("{what}: {fits} is the deepest: {say}");
        refused.push(say);
    }
    println!("{refused:?}");
}
