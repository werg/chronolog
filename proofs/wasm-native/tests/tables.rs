//! Programs that read and write their tables: what they get, what they call and where they trap is as by the reference, and nobody who changes a table for themselves has a proof.

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::statement::{Invocation, Outcome};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    lower::program::Unit,
    machine::{ALONE, Class, Program, Run, Runs, WHERE_CELLS, chips, tables_of},
    stated::{self, Question},
    system::System,
};
use rand::{Rng, SeedableRng, rng, rngs::StdRng};

const MOST: u64 = 1 << 24;

fn of() -> Invocation {
    Invocation {
        cwd: "/".into(),
        max_fuel: 1 << 20,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    }
}
fn asked() -> Question {
    let all = of().env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    Question {
        max_fuel: 1 << 20,
        max_memory: 1 << 20,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    }
}
/// Functions of three weights and four types. `body` leaves a number, and the run ends with the lower bits of it.
fn module(body: &str) -> Vec<u8> {
    let locals = |n: usize| format!("(local {})", "i64 ".repeat(n));
    let text = format!(
        r#"(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (type $i (func (param i32) (result i32))) (type $n (func)) (type $w (func (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (table $t 4 funcref) (table $u 3 funcref) (table $read 2 funcref) (table $x 2 externref)
  (elem (table $t) (i32.const 0) func $one $two) (elem (table $u) (i32.const 1) func $heavy)
  (elem (table $read) (i32.const 0) func $two $heavier) (elem declare func $three $none $write $heavier)
  (global $g funcref (ref.func $three))
  (func $one (type $i) (i32.add (local.get 0) (i32.const 1)))
  (func $two (type $i) (i32.mul (local.get 0) (i32.const 2)))
  (func $three (type $i) (i32.add (local.get 0) (i32.const 3)))
  (func $heavy (type $i) {} (i32.xor (local.get 0) (i32.const 21)))
  (func $heavier (type $i) {} (i32.sub (local.get 0) (i32.const 9)))
  (func $none (type $n))
  (func (export "_start") (call $exit (i32.and (i32.const 63) {body}))))"#,
        locals(700),
        locals(1500)
    );
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{body}"))
}
fn call(table: &str, at: u32) -> String {
    format!("(call_indirect {table} (type $i) (i32.const 11) (i32.const {at}))")
}
/// How it ends by the reference, if it does so here too.
fn agree(what: &str, module: &[u8]) -> Outcome {
    let done = exec::run(of(), module).unwrap();
    let program = stated::program(module).unwrap();
    let ours = stated::run(&program, None, &asked(), MOST);
    let (_, name, _) = ours.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(
        name, done.stated.names.run,
        "{what}: {:?}",
        done.result.outcome
    );
    done.result.outcome
}

#[test]
fn tables_are_read_and_written() {
    let one = "(ref.func $one)";
    let set = |t: &str, at: &str, v: &str| format!("(table.set {t} {at} {v})");
    let get = |t: &str, at: u32| format!("(table.get {t} (i32.const {at}))");
    let at = |i: u32| format!("(i32.const {i})");
    let null = "(ref.null func)";
    let is_null = |v: &str| format!("(ref.is_null {v})");
    for (body, code) in [
        // A new entry in place of nothing and of an old one
        (set("$t", &at(3), "(ref.func $three)") + &call("$t", 3), Some(14)),
        (set("$t", &at(0), "(ref.func $two)") + &call("$t", 0), Some(22)),
        (set("$t", &at(0), "(ref.func $two)") + &set("$t", &at(0), one) + &call("$t", 0), Some(12)),
        // The others stay
        (set("$t", &at(0), "(ref.func $two)") + &call("$t", 1), Some(22)),
        // Into a table where frames lie elsewhere, and back
        (set("$t", &at(2), &get("$u", 1)) + &call("$t", 2), Some(30)),
        (set("$u", &at(0), &get("$t", 0)) + &call("$u", 0), Some(12)),
        (set("$u", &at(2), &get("$read", 1)) + &call("$u", 2), Some(2)),
        (set("$t", &at(2), &get("$u", 1)) + &set("$u", &at(0), &get("$t", 2)) + &call("$u", 0), Some(30)),
        (call("$read", 1), Some(2)),
        (set("$t", &at(2), "(global.get $g)") + &call("$t", 2), Some(14)),
        // Of another type, though it was one of this type before
        (set("$t", &at(0), "(ref.func $none)") + &call("$t", 0), None),
        (set("$t", &at(0), "(ref.func $none)") + "(call_indirect $t (type $n) (i32.const 0)) (i32.const 5)", Some(5)),
        // A call of the system, which nothing was before
        (set("$t", &at(0), "(ref.func $write)") + "(call_indirect $t (type $w) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 8) (i32.const 0))", Some(0)),
        // Null, from the start and by a set
        (call("$t", 2), None),
        (set("$t", &at(0), null) + &call("$t", 0), None),
        (set("$t", &at(0), &get("$t", 2)) + &call("$t", 0), None),
        (set("$t", &at(0), null) + &set("$t", &at(0), one) + &call("$t", 0), Some(12)),
        (is_null(&get("$t", 0)), Some(0)),
        (is_null(&get("$t", 3)), Some(1)),
        (is_null(&get("$read", 1)), Some(0)),
        (set("$t", &at(0), null) + &is_null(&get("$t", 0)), Some(1)),
        (set("$t", &at(3), one) + &is_null(&get("$t", 3)), Some(0)),
        ("(table.set $x (i32.const 1) (ref.null extern)) (ref.is_null (table.get $x (i32.const 1)))".into(), Some(1)),
        // The last entry, the next one, and one that wraps around
        (set("$u", &at(2), one) + &call("$u", 2), Some(12)),
        (set("$u", &at(3), one) + &at(0), None),
        (set("$t", &at(4), null) + &at(0), None),
        (set("$t", &at(1 << 29), one) + &at(0), None),
        (set("$t", &at(u32::MAX), one) + &at(0), None),
        (is_null(&get("$t", 4)), None),
        (is_null(&get("$t", u32::MAX)), None),
        (is_null(&get("$read", 2)), None),
        ("(table.set $x (i32.const 2) (ref.null extern)) (i32.const 0)".into(), None),
        (call("$u", 3), None),
    ] {
        match (agree(&body, &module(&body)), code) {
            (Outcome::Exit(c), Some(code)) => assert_eq!(c, code, "{body}"),
            (Outcome::Trapped, None) => {}
            (other, _) => panic!("{body}: {}", other.name()),
        }
    }
}

/// Long sequences by chance, where every call says which function it reached.
#[test]
fn many_sets_in_a_row() {
    let mut rng = StdRng::seed_from_u64(77);
    let mut pick = |n: u32| rng.next_u32() % n;
    let mut exits = 0;
    for seed in 0..60 {
        let mut body = "(global.set $sum (i32.const 1))".to_string();
        for _ in 0..40 {
            let (table, len) = [("$t", 4), ("$u", 3)][pick(2) as usize];
            let from = [("$t", 4), ("$u", 3), ("$read", 2)][pick(3) as usize];
            let v = match pick(6) {
                0 => "(ref.func $one)".into(),
                1 => "(ref.func $heavier)".into(),
                2 => "(global.get $g)".into(),
                _ => format!("(table.get {} (i32.const {}))", from.0, pick(from.1)),
            };
            body += &match pick(3) {
                0 => {
                    let at = pick(len);
                    format!(
                        "(if (i32.eqz (ref.is_null (table.get {table} (i32.const {at})))) (then (global.set $sum (call_indirect {table} (type $i) (global.get $sum) (i32.const {at})))))"
                    )
                }
                _ => format!("(table.set {table} (i32.const {}) {v})", pick(len)),
            };
        }
        let text = body + "(global.get $sum)";
        let module = module_with_sum(&text);
        exits += matches!(agree(&format!("{seed}"), &module), Outcome::Exit(_)) as u32;
    }
    assert_eq!(exits, 60);
}
fn module_with_sum(body: &str) -> Vec<u8> {
    // The folded text names a global that `module` doesn't have
    let wat = body.replace("(global.set $sum ", "(i32.store (i32.const 0) ");
    module(&wat.replace("(global.get $sum)", "(i32.load (i32.const 0))"))
}

fn open(module: &[u8]) -> Program {
    Program {
        pinned: false,
        ..stated::program(module).unwrap()
    }
}
fn holds(program: &Program, run: &Run) -> bool {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    let boundary = program.boundary(&run.shown);
    let system = System::new(used, 1, false, 1);
    let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
    system.verify(&[], &boundary, &proof).is_ok()
}
fn run_of(program: &Program) -> Run {
    stated::run(program, None, &asked(), MOST).unwrap().0
}

/// The prover runs a program with other tables than the one that the verifier knows. Each time another function is called than by the reference, or one is called where it traps.
#[test]
fn nobody_changes_a_table_for_themselves() {
    let change = |program: &Program, change: &dyn Fn(&mut Unit)| {
        let mut other = program.clone();
        change(other.guest.as_mut().unwrap());
        other
    };
    // Where functions are, by the entries. What else there is of the tables lies in the other half
    let table = tables_of(ALONE) + WHERE_CELLS;
    // Null has no type either, so whoever puts a function there has to say one
    let types = tables_of(ALONE);
    let typed = |u: &mut Unit, from: u64, to: u64| {
        let kind = u.image.iter().find(|(c, _)| *c == types + from).unwrap().1;
        assert!(u.image.iter().all(|(c, _)| *c != types + to));
        u.image.push((types + to, kind));
    };
    let cell = |u: &Unit, at: u64| u.image.iter().find(|(c, _)| *c == table + at).unwrap().1;
    let put = |u: &mut Unit, at: u64, v: u64| {
        u.image.retain(|(c, _)| *c != table + at);
        u.image.push((table + at, v));
        u.image.sort_unstable();
    };
    let differs = |what: &str, honest: &Program, other: &Program| {
        let (a, b) = (run_of(honest), run_of(other));
        assert!(holds(honest, &a), "{what}");
        assert!(holds(other, &b), "{what}: a run of the other program");
        assert_ne!(a.shown, b.shown, "{what}");
        assert!(!holds(honest, &b), "{what}");
    };
    let set = "(table.set $t (i32.const 0) (ref.func $three))";
    let honest = open(&module(&(set.to_string() + &call("$t", 0))));
    // What a table's entry for a function is
    let one = cell(honest.guest.as_ref().unwrap(), 0);
    let two = cell(honest.guest.as_ref().unwrap(), 1);
    assert_ne!(one, two);
    // $t, $u, $read and $x have 11 entries, then come the references in $t, then its entries for null and all functions, of which $three is the fifth
    let three = 11 + 4 + 1 + 4;
    let other = change(&honest, &|u| {
        let names = table - WHERE_CELLS + 11;
        assert!(u.image.contains(&(names, 3)), "a reference to $one");
        assert_eq!(cell(u, 11 + 4 + 3), one);
        put(u, three, two)
    });
    differs("another function's entry", &honest, &other);
    // The old entry is still there, for the new one went to the next place
    let other = change(&honest, &|u| {
        let stores = u.lines.iter_mut().filter(|i| i.class == Class::Store);
        let at = (tables_of(0) + WHERE_CELLS) << 3;
        let mut stores: Vec<_> = stores.filter(|i| i.c[0] == at).collect();
        assert_eq!(stores.len(), 1);
        stores[0].c[0] += 8;
    });
    differs("an old entry", &honest, &other);
    // An entry as another table has it, with its frame elsewhere
    let honest = open(&module(
        &("(table.set $t (i32.const 2) (table.get $u (i32.const 1)))".to_string() + &call("$t", 2)),
    ));
    let other = change(&honest, &|u| {
        let at = 11 + 4 + 1 + 5;
        let (mine, first) = (cell(u, at), cell(u, 0));
        assert_ne!(mine, first);
        put(u, at, first)
    });
    differs("another entry for a heavy one", &honest, &other);
    // Null, that is called
    let honest = open(&module(&call("$t", 2)));
    let other = change(&honest, &|u| {
        let one = cell(u, 0);
        typed(u, 0, 2);
        put(u, 2, one)
    });
    differs("an entry in place of null", &honest, &other);
    let honest = open(&module(
        &("(table.set $t (i32.const 0) (ref.null func))".to_string() + &call("$t", 0)),
    ));
    let other = change(&honest, &|u| {
        let one = cell(u, 0);
        typed(u, 0, 11 + 4);
        put(u, 11 + 4, one)
    });
    differs("an entry for null", &honest, &other);
    // Past the end of $t lies $u, whose second entry is a function
    let honest = open(&module(&call("$t", 5)));
    let other = change(&honest, &|u| {
        let ends = u.lines.iter_mut().filter(|i| i.c.contains(&4));
        ends.for_each(|i| i.c.iter_mut().filter(|c| **c == 4).for_each(|c| *c = 6));
    });
    differs("a longer table", &honest, &other);
}

#[test]
fn a_run_that_writes_to_a_table_has_a_proof() {
    let body = "(table.set $u (i32.const 0) (table.get $t (i32.const 1))) (table.set $t (i32.const 3) (table.get $u (i32.const 1)))";
    let module = module(&format!(
        "{body} (i32.add {} {})",
        call("$u", 0),
        call("$t", 3)
    ));
    let name = exec::run(of(), &module).unwrap().stated.names.run;
    let program = stated::program(&module).unwrap();
    let proof = stated::prove(&program, None, &asked(), MOST, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, name);
    stated::verify(&program, &proof).unwrap();
    // A hidden one, which the machine lowers to the same
    let (hidden, secret) = stated::hide(&module, [7; 32]).unwrap();
    let known_by = stated::commitment(&hidden, &secret).unwrap();
    let (_, _, translated) = stated::run_translation(&module, &secret, 1 << 30).unwrap();
    assert_eq!(translated, known_by);
    let salted = Question {
        salt: [3; 32],
        ..asked()
    };
    let name = exec::run(
        Invocation {
            salt: [3; 32],
            ..of()
        },
        &module,
    );
    let proof = stated::prove(&hidden, Some(&secret), &salted, MOST, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, name.unwrap().stated.names.run);
    stated::verify_hidden(&known_by, &proof).unwrap();
}

/// The same with the system, where a program's lines reach the tables that go with its memory.
#[test]
fn a_program_beside_the_system_writes_to_its_tables() {
    let set = "(table.set $t (i32.const 2) (ref.func $three))".to_string();
    let module = module(&(set + &call("$t", 2)));
    let theirs = exec::run(of(), &module).unwrap();
    assert!(matches!(theirs.result.outcome, Outcome::Exit(14)));
    let program = stated::process(&module, &[]).unwrap();
    let (_, name) = stated::run_process(&program, &module, of(), MOST).unwrap();
    assert_eq!(name, theirs.stated.names.run);
}
