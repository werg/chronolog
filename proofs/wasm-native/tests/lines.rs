//! Where all that is known of a program comes from: its modules' tables, each by one root that is the same for every run. A run takes the lines that it reads and gets every first cell and every space.

use std::path::Path;

use chronolog_wasi_proof_core::{request, statement::Invocation};
use chronolog_wasm_native::{
    bus::leftovers,
    chip::{Chip, Columns},
    known::{self, Module},
    listed::Beside,
    machine::{Class, FRAME, Inst, Program, Run, Runs, Unit, chips},
    modules::{Modules, Outline, parts},
    slices, stated,
    system::System,
};
use rand::rng;

const TAKEN: u64 = 1 << 63;

/// Shows a number and ends. `n` more lines are never read.
fn program(number: u64, n: usize) -> Program {
    let inst = |class, d, b, next, c| Inst {
        class,
        a: 0,
        d,
        b,
        next,
        c,
        fuel: 1,
    };
    let mut lines = vec![
        inst(Class::Li, 1, 0, 1, [number, 0, 0]),
        inst(Class::Show, 0, 1, 2, [0; 3]),
        inst(Class::Halt, 0, 0, 3, [0; 3]),
    ];
    lines.extend((0..n as u64).map(|i| inst(Class::Li, 1, 0, 1, [i, 0, 0])));
    Program {
        first: Unit {
            lines,
            stack: (0, 2 * FRAME),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The chips of a run with its modules' tables behind them.
fn tables(outline: &Outline, sizes: &[Option<usize>]) -> Vec<(Chip, usize)> {
    let used = chips().into_iter().zip(sizes).filter_map(|(c, log)| Some((c, (*log)?)));
    let known = (0..).zip(&outline.modules).flat_map(|(n, rows)| known::chips(*rows, n));
    used.chain(known).collect()
}
fn read(run: &Run) -> Vec<usize> {
    run.clone().rows_of("lines").chunks(8).filter(|r| r[0] == 1).map(|r| r[1] as usize).collect()
}
/// Whether every row holds by itself, and whether the bus comes out even.
fn fits(program: &Program, run: &Run, words: &dyn Fn(&mut [u64])) -> [bool; 2] {
    let (outline, Modules(modules)) = Modules::of(program).unwrap();
    let shards = run.split(program, 1, &mut rng());
    let used = tables(&outline, &shards.sizes);
    let mut columns = shards.columns(0);
    for (n, module) in (0..).zip(&modules) {
        let of_module = read(run).into_iter().filter(|line| line >> known::LINE_BITS == n as usize);
        let own = of_module.map(|line| line & ((1 << known::LINE_BITS) - 1));
        // A line that the module hasn't isn't in its table either
        let lines = parts(program)[n as usize].1.lines.len();
        let [mut table, cells] = module.columns(n, own.filter(|line| *line < lines), true);
        words(&mut table.words[..1 << module.log_rows[0]]);
        columns.extend([table, cells]);
    }
    let all: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let rows = all.iter().all(|(c, t)| c.check(t).is_ok());
    [rows, leftovers(&all, &outline.boundary(&run.shown)).is_empty()]
}

#[test]
fn a_run_takes_the_lines_that_it_reads() {
    for n in [0, 1, 5, 200, 1000] {
        let program = program(5, n);
        let run = program.run(&[], 10).unwrap();
        assert_eq!(fits(&program, &run, &|_| ()), [true, true], "{n}");
        // Only those that were read are in the table of a run
        assert_eq!(run.clone().rows_of("lines").len(), 3 * 8);
    }
}

#[test]
fn only_the_programs_own_lines_are_there() {
    let honest = program(5, 100);
    let run = honest.run(&[], 10).unwrap();
    let no = |what: &str, run: &Run, words: &dyn Fn(&mut [u64])| {
        assert_ne!(fits(&honest, run, words), [true, true], "{what}");
    };
    // Another program's run: its first line has another number
    no("another line", &program(6, 100).run(&[], 10).unwrap(), &|_| ());
    no("a line that isn't taken", &run, &|read| read[0] ^= 1);
    no("a line that is taken and not read", &run, &|read| read[1] ^= 1);
    let changed = |change: &dyn Fn(&mut Vec<u64>)| {
        let mut run = run.clone();
        change(run.rows_of("lines"));
        run
    };
    no("a line without its row", &changed(&|r| r.truncate(16)), &|read| read[0] |= 4);
    // The row's own line would be even with itself, if it could be read as often as a taken one is
    let forged = changed(&|r| r.extend([1, 5000, 1, 0, 9, 0, 0, TAKEN]));
    assert_eq!(fits(&honest, &forged, &|_| ()), [false, true]);
    // A line that is taken twice: its rows are even only if the program gives it twice
    let twice = changed(&|r| {
        let mut again = r[..8].to_vec();
        again[7] = 0;
        r.extend(again);
    });
    no("a line that is taken twice", &twice, &|_| ());
}

/// The same with proofs, by the root.
#[test]
fn a_proof_is_of_the_module_with_this_root() {
    let honest = program(5, 100);
    let (outline, Modules(modules)) = Modules::of(&honest).unwrap();
    let pinned = modules[0].pin(1);
    let run = honest.run(&[], 10).unwrap();
    let of = |run: &Run, shards: usize| {
        let all = tables(&outline, &run.split(&honest, shards, &mut rng()).sizes);
        System::new(all, 1, false, shards).with_root(pinned.root)
    };
    for (shards, other, holds) in [(1, 5, true), (2, 5, true), (1, 6, false), (2, 6, false)] {
        let system = of(&run, shards);
        // It shows five, whatever its lines say
        let forged = program(other, 100);
        let mut run = forged.run(&[], 10).unwrap();
        run.shown = honest.run(&[], 10).unwrap().shown;
        let boundary = outline.boundary(&run.shown);
        let split = run.split(&forged, shards, &mut rng());
        let columns = |shard| -> Vec<Columns> {
            let mut all = split.columns(shard);
            let read = if shard == 0 { read(&run) } else { vec![] };
            all.extend(modules[0].columns(0, read, shard == 0));
            all
        };
        let proof = system.prove_pinned(&[&pinned], &[], &boundary, columns, rng());
        assert_eq!(system.verify(&[], &boundary, &proof).is_ok(), holds, "{shards} {other}");
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let of = if ["tool.wasm", "pipeline.wasm"].contains(&name) { "../system/fixtures" } else { "../wasi/fixtures" };
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(of).join(name)).unwrap()
}

/// Whoever checks a run has nothing of our own modules but their constants, and of the program its root.
#[test]
fn a_check_goes_by_roots_alone() {
    assert_eq!(stated::own_roots().unwrap(), include_str!("../own.roots"), "run the example own_roots");
    let module = fixture("tool.wasm");
    let programs = [
        (Beside::Nothing, stated::program(&module)),
        (Beside::System, stated::process(&module, &[])),
        (Beside::Slices, slices::program(&module)),
    ];
    let mut roots = vec![];
    for (beside, program) in programs {
        let Ok(program) = program else { continue };
        let own = stated::rooted(beside, &module, false).unwrap();
        assert_eq!(stated::checked_by(beside, &[own]), stated::checked(&program).unwrap(), "{beside:?}");
        roots.push(own.root);
    }
    // Its lines are others each time
    assert!(roots.len() > 1 && (1..roots.len()).all(|n| !roots[..n].contains(&roots[n])));
}

/// Whoever only checks makes no commitment, for which it has no room.
#[test]
fn a_root_is_the_one_of_the_commitment() {
    let mut all: Vec<Module> = [0, 5, 3000].map(|n| Modules::of(&program(5, n)).unwrap().1.0.remove(0)).into();
    all.extend(Modules::of(&stated::program(&fixture("tool.wasm")).unwrap()).unwrap().1.0);
    for module in all {
        for rate in [1, 2, 3] {
            assert_eq!(module.root(rate), module.pin(rate).root, "{:?} at {rate}", module.log_rows);
        }
    }
}

/// A root in much larger tables is made without most of their rows, and it is that of the whole tables all the same. Whichever rows a module has something in, none is there twice.
#[test]
fn a_small_module_has_its_root_in_large_tables() {
    let tool = Modules::of(&stated::program(&fixture("tool.wasm")).unwrap()).unwrap().1.0;
    let of_tool: Vec<[u64; 6]> = tool.last().unwrap().pins[0].as_chunks::<6>().0.iter().map(|line| [line[0], !line[1], line[2], line[3], line[4], line[5]]).collect();
    for n in [0, 1, 42, 43, 1344, 1345, 20_000, of_tool.len()] {
        let lines = &of_tool[..n];
        for log_rows in [[9, 3], [10, 5], [11, 7], [13, 11]] {
            let Ok(module) = Module::within(lines, &[], &[], log_rows) else { continue };
            for rate in [1, 2] {
                assert_eq!(module.root(rate), module.pin(rate).root, "{n} lines in {log_rows:?} at {rate}");
            }
            let rows: std::collections::BTreeSet<_> = (0..n.div_ceil(42)).map(|i| module.row(i)).collect();
            assert!(rows.len() == n.div_ceil(42) && rows.iter().all(|row| *row < 1 << log_rows[0]));
        }
    }
}

/// What is said of a module depends on nothing else that the run knows, wherever it stands.
#[test]
fn a_module_has_the_same_tables_in_every_place() {
    let [main, a, b] = ["tool.wasm", "filter.wasm", "notes.wasm"].map(fixture);
    let of = |others: &[&[u8]]| {
        let program = stated::process(&main, others).unwrap();
        let (_, Modules(all)) = Modules::of(&program).unwrap();
        all.into_iter().map(|m: Module| m.pins).collect::<Vec<_>>()
    };
    let [one, other, both] = [of(&[&a]), of(&[&b]), of(&[&a, &b])];
    assert_eq!(both.len(), 4);
    assert!([&one, &other].iter().all(|all| all[..2] == both[..2]));
    let by_itself = |module: &[u8]| stated::rooted(Beside::System, module, false).unwrap().root;
    let program = stated::process(&main, &[&a, &b]).unwrap();
    let all = stated::in_order(&main, &[&a, &b]);
    let roots: Vec<_> = [&main[..]].into_iter().chain(all.iter().map(|(m, _)| *m)).map(by_itself).collect();
    assert_eq!(stated::checked(&program).unwrap().roots[1..], roots);
    // One of the two has another number now
    assert!(both[2..].contains(&one[2]) && both[2..].contains(&other[2]));
    assert_ne!(one[2], other[2]);
}

/// Each module has an array of its own, so a short run has a proof however many it knows.
#[test]
fn a_short_run_can_know_many_modules() {
    let module = |n: u32| wat::parse_str(format!(r#"(module (memory (export "memory") 1) (func (export "_start") (drop (i32.const {n}))))"#)).unwrap();
    let main = module(0);
    let others: Vec<_> = (1..=33).map(module).collect();
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let of = Invocation {
        args: vec!["prog".into()],
        intent_id: "42".repeat(32),
        max_fuel: 20_000_000,
        max_memory_bytes: 1 << 24,
        processes: Some("posix-processes-v1".into()),
        ..Default::default()
    };
    let program = stated::process(&main, &others).unwrap();
    let (run, name) = stated::run_process(&program, &main, of, 1 << 22).unwrap();
    for open in [true, false] {
        let shards = stated::prove_run(&program, &run, open, 1 << 24, rng()).unwrap();
        stated::verify(&program, &stated::Proof { run: name, program: None, shards }).unwrap();
    }
}

/// With the tables of its modules a run is even just as it is with everything on the bus itself.
#[test]
fn both_boundaries_say_the_same() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(here.join("../system/cases.json")).unwrap()).unwrap();
    let input = &cases.as_array().unwrap().iter().find(|c| c["name"] == "private-balance").unwrap()["input"];
    let (of, module) = request::read(&input.to_string(), &here.join("../wasi/fixtures")).unwrap();
    let program = stated::process(&module, &[]).unwrap();
    let (run, _) = stated::run_process(&program, &module, of, 1 << 22).unwrap();
    assert_eq!(fits(&program, &run, &|_| ()), [true, true]);
    let shards = run.split(&program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes).filter(|(_, log)| log.is_some());
    let (used, columns): (Vec<_>, _) = (used.map(|(c, _)| c).collect(), shards.columns(0));
    let all: Vec<_> = used.iter().zip(&columns).collect();
    assert!(leftovers(&all, &program.boundary(&run, &run.shown)).is_empty());
}
