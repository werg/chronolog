//! Where the lines of a program come from: a pinned table that all know, of which a run takes those that it reads.

use chronolog_wasm_native::{
    bus::leftovers,
    chip::Chip,
    machine::{Class, FRAME, Inst, KnownLines, Program, Run, Runs, Unit, chips},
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
        pinned: true,
        ..Default::default()
    }
}

/// Whether every row holds by itself, and whether the bus comes out even.
fn fits(known: &KnownLines, program: &Program, run: &Run, words: &dyn Fn(&mut [u64])) -> [bool; 2] {
    let shards = run.split(program, 1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let mut used: Vec<Chip> = used.filter(|(_, log)| log.is_some()).map(|(c, _)| c).collect();
    used.push(known.chip.clone());
    let mut columns = shards.columns(0);
    let mut table = known.columns(run, 0);
    words(&mut table.words[..1 << known.log_rows]);
    columns.push(table);
    let all: Vec<_> = used.iter().zip(&columns).collect();
    let rows = all.iter().all(|(c, t)| c.check(t).is_ok());
    [rows, leftovers(&all, &program.boundary(&run.shown)).is_empty()]
}

#[test]
fn a_run_takes_the_lines_that_it_reads() {
    for n in [0, 1, 5, 200, 1000] {
        let program = program(5, n);
        let known = KnownLines::new(&program);
        let run = program.run(&[], 10).unwrap();
        assert_eq!(fits(&known, &program, &run, &|_| ()), [true, true], "{n}");
        // Only those that were read are in the table of a run
        assert_eq!(run.clone().rows_of("lines").len(), 3 * 8);
    }
}

#[test]
fn only_the_programs_own_lines_are_there() {
    let honest = program(5, 100);
    let known = KnownLines::new(&honest);
    let run = honest.run(&[], 10).unwrap();
    let no = |what: &str, run: &Run, words: &dyn Fn(&mut [u64])| {
        assert_ne!(fits(&known, &honest, run, words), [true, true], "{what}");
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
    no("a line without its row", &changed(&|r| r.truncate(16)), &|_| ());
    // The row's own line would be even with itself, if it could be read as often as a taken one is
    let forged = changed(&|r| r.extend([1, 5000, 1, 0, 9, 0, 0, TAKEN]));
    assert_eq!(fits(&known, &honest, &forged, &|_| ()), [false, true]);
    // A line that is taken twice: its rows are even only if the program gives it twice
    let twice = changed(&|r| {
        let mut again = r[..8].to_vec();
        again[7] = 0;
        r.extend(again);
    });
    no("a line that is taken twice", &twice, &|_| ());
}

/// The same with proofs, by the commitment to the pinned lines.
#[test]
fn a_proof_is_of_the_pinned_lines() {
    let honest = program(5, 100);
    let of = |known: &KnownLines, run: &Run, shards: usize| {
        let sizes = run.split(&honest, shards, &mut rng()).sizes;
        let used = chips().into_iter().zip(sizes);
        let used = used.filter_map(|(c, log)| Some((c, log?)));
        let known = (known.chip.clone(), known.log_rows);
        System::new(used.chain([known]).collect(), 1, false, shards)
    };
    let known = KnownLines::new(&honest);
    let run = honest.run(&[], 10).unwrap();
    for (shards, other, holds) in [(1, 5, true), (2, 5, true), (1, 6, false), (2, 6, false)] {
        let system = of(&known, &run, shards);
        let mut pins = vec![vec![]; system.n_chips() - 1];
        pins.push(known.pins.clone());
        let pinned = system.pin(&pins);
        let system = system.with_root(pinned.root);
        // It shows five, whatever its lines say
        let forged = Program {
            pinned: true,
            ..program(other, 100)
        };
        let mut run = forged.run(&[], 10).unwrap();
        run.shown = honest.run(&[], 10).unwrap().shown;
        let boundary = honest.boundary(&run.shown);
        let split = run.split(&forged, shards, &mut rng());
        let columns = |shard| {
            let mut all = split.columns(shard);
            all.push(known.columns(&run, shard));
            all
        };
        let proof = system.prove_pinned(Some(&pinned), &[], &boundary, columns, rng());
        assert_eq!(system.verify(&[], &boundary, &proof).is_ok(), holds, "{shards} {other}");
    }
}
