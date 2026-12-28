//! Runs that never happened, by whoever may choose every row freely: none has a proof.

use chronolog_wasm_native::chip::Chip;
use chronolog_wasm_native::lower;
use chronolog_wasm_native::machine::{
    Class, FRAME, FUEL_BIT, Inst, Program, Run, Runs, Shards, Shown, Space, Unit, WINDOW, chips,
};
use chronolog_wasm_native::system::System;
use rand::{Rng, SeedableRng, rng, rngs::StdRng};

/// Where the memory of whoever has no number begins.
const MEMORY: u64 = Space::Memory.base() | 1 << WINDOW;
/// Inputs of a row of `cells`.
const CELL: usize = 9;

fn inst(class: Class, a: u32, d: u32, b: u32, next: u32, c: [u64; 3]) -> Inst {
    Inst {
        class,
        a,
        d,
        b,
        next,
        c,
        fuel: 1,
    }
}
fn program(lines: Vec<Inst>, memory_pages: u32) -> Program {
    let first = Unit {
        lines,
        stack: (0, 2 * FRAME),
        memory_pages,
        max_pages: memory_pages,
        // How many pages there are, and may be
        globals: vec![memory_pages as u64; 2 * (memory_pages > 0) as usize],
        of_memory: 2,
        ..Default::default()
    };
    Program {
        first,
        ..Default::default()
    }
}
/// Tables that are large enough for the rows that were added.
fn with_room(run: &mut Run) {
    let rows = run.n_rows();
    for (log, n) in run.logs.iter_mut().zip(rows.into_iter().map(|(_, n)| n)) {
        *log = log.map(|log| log.max(n.next_power_of_two().ilog2() as usize));
    }
}
fn used(run: &Run) -> Vec<(Chip, usize)> {
    chips()
        .into_iter()
        .zip(&run.logs)
        .filter_map(|(c, log)| Some((c, (*log)?)))
        .collect()
}
fn sharded<'a>(program: &'a Program, run: &'a Run, n: usize, hiding: bool) -> (System, Shards<'a>) {
    let shards = run.split(program, n, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    (System::new(used, 1, hiding, n), shards)
}
fn holds(program: &Program, run: &Run, shown: &Shown) -> bool {
    let boundary = program.boundary(run, shown);
    let holds = |hiding| {
        let system = System::new(used(run), 1, hiding, 1);
        let proof = system.prove(&[], &boundary, |_| run.columns(), rng());
        system.verify(&[], &boundary, &proof).is_ok()
    };
    let open = holds(false);
    if !open && std::env::var("LOOK").is_ok() {
        let (chips, columns) = (used(run), run.columns());
        let all: Vec<_> = chips.iter().map(|(c, _)| c).zip(&columns).collect();
        all.iter().filter_map(|(c, t)| c.check(t).err()).for_each(|e| println!("row: {e}"));
        chronolog_wasm_native::bus::leftovers(&all, &boundary).iter().take(8).for_each(|l| println!("left: {l:x?}"));
    }
    // The same rows in three proofs
    let (system, shards) = sharded(program, run, 3, false);
    let proof = system.prove(&[], &boundary, |i| shards.columns(i), rng());
    assert_eq!(open, system.verify(&[], &boundary, &proof).is_ok());
    // With hiding nobody gets a proof out of the honest prover if there is none
    assert_eq!(
        open,
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| holds(true))).unwrap_or(false)
    );
    open
}
/// Shows slot 1 under key 0.
fn five() -> Program {
    program(
        vec![
            inst(Class::Li, 0, 1, 0, 1, [5, 0, 0]),
            inst(Class::Show, 0, 0, 1, 2, [0; 3]),
            inst(Class::Halt, 0, 0, 0, 3, [0; 3]),
        ],
        0,
    )
}
/// Shows the first word of the memory.
fn first_word(pages: u32) -> Program {
    let load = inst(Class::Load, 0, 1, 7, 1, [MEMORY, u64::MAX, 0]);
    program(
        vec![
            load,
            inst(Class::Show, 0, 0, 1, 2, [0; 3]),
            inst(Class::Halt, 0, 0, 0, 3, [0; 3]),
        ],
        pages,
    )
}

#[test]
fn an_honest_run_holds_and_shows_only_what_it_did() {
    let (p, run) = (five(), five().run(&[], 10).unwrap());
    assert_eq!(
        run.shown,
        Shown {
            listed: None,
            values: vec![(0, 5)]
        }
    );
    assert!(holds(&p, &run, &run.shown));
    assert!(!holds(
        &p,
        &run,
        &Shown {
            listed: None,
            values: vec![(0, 4)]
        }
    ));
    assert!(!holds(
        &p,
        &run,
        &Shown {
            listed: None,
            values: vec![]
        }
    ));
}

/// The time says what all lines before have cost: by themselves, by a constant, and by what a slot has.
#[test]
fn fuel_is_in_the_time() {
    let (li, look) = (Class::Li, Class::Look);
    let free = |class, a, d, b, next, c| Inst {
        fuel: 0,
        ..inst(class, a, d, b, next, c)
    };
    let lines = vec![
        inst(li, 0, 1, 0, 1, [1000, 0, 0]),
        Inst {
            fuel: 15,
            ..inst(li, 0, 3, 0, 2, [0; 3])
        },
        free(Class::Pay, 1, 0, 0, 3, [0; 3]),
        free(look, 0, 3, 0, 4, [0, 0, 200 << FUEL_BIT]),
        free(look, 0, 2, 0, 5, [u64::MAX << FUEL_BIT, 0, 0]),
        free(Class::Show, 1, 0, 2, 6, [0; 3]),
        free(Class::Halt, 0, 0, 0, 7, [0; 3]),
    ];
    let p = program(lines.clone(), 0);
    let run = p.run(&[], 10).unwrap();
    let says = |fuel: u64| Shown {
        listed: None,
        values: vec![(1000, fuel << FUEL_BIT)],
    };
    assert_eq!(run.shown, says(1216));
    assert!(holds(&p, &run, &run.shown));
    assert!(!holds(&p, &run, &says(1215)));
    // Who takes a line for one that costs less
    for (at, change) in [
        (0, inst(li, 0, 1, 0, 1, [1, 0, 0])),
        (1, free(li, 0, 3, 0, 2, [0; 3])),
        (2, free(Class::Mov, 1, 3, 0, 3, [0; 3])),
        (3, free(look, 0, 3, 0, 4, [0; 3])),
    ] {
        let mut lines = lines.clone();
        lines[at] = change;
        let run = program(lines, 0).run(&[], 10).unwrap();
        assert_ne!(run.shown, says(1216));
        assert!(!holds(&p, &run, &run.shown));
    }
    // More than there is room for: the sum begins again, and no row takes it
    let much = |n: u64| {
        let mut lines = lines.clone();
        lines[0].c[0] = (1 << 31) - n;
        program(lines, 0)
    };
    let most = much(1 + 1 + 15 + 200);
    let run = most.run(&[], 10).unwrap();
    assert!(holds(&most, &run, &run.shown));
    let over = much(1 + 15 + 200);
    assert!(over.run(&[], 10).is_err());
}

#[test]
fn a_cell_has_one_history() {
    let (p, mut run) = (five(), five().run(&[], 10).unwrap());
    // What is shown comes from a second slot 1, in which nothing was ever written
    let show = run.rows_of("show");
    let n = show.len();
    let time = show[3] + 1;
    let written = std::mem::replace(&mut show[n - 1], 0);
    show[n - 2] = 0;
    // on, used, image, cell, cell before, first, last, last time, whether the one before was used
    let cells = run.rows_of("cells");
    let at = cells.chunks(CELL).position(|r| r[6] == 5).unwrap() * CELL;
    cells[at + 7] = written;
    let cell = cells[at + 3];
    // Outside of the chain, or in it as the one after itself
    let mut others = vec![];
    for on in [0, 1] {
        let mut other = run.clone();
        other
            .rows_of("cells")
            .extend([on, 1, 0, cell, cell, 0, 0, time, 1]);
        with_room(&mut other);
        others.push(other);
    }
    for run in others {
        assert!(!holds(
            &p,
            &run,
            &Shown {
                listed: None,
                values: vec![(0, 0)],
                ..run.shown.clone()
            }
        ));
    }
}

#[test]
fn the_end_of_a_space_is_not_a_cell_of_it() {
    assert!(first_word(0).run(&[], 10).is_err());
    let mut run = first_word(1).run(&[], 10).unwrap();
    assert!(holds(&first_word(1), &run, &run.shown));
    // The chain of a memory without cells ends where the first one would be
    let end = MEMORY / 8 + 8192;
    let cells = run.rows_of("cells");
    let at = cells.chunks(CELL).position(|r| r[3] == end).unwrap();
    cells.drain(at * CELL..(at + 1) * CELL);
    let grown = run.rows_of("grown cells");
    let first = grown[2] - 8192;
    (grown[2], grown[3]) = (first, first - 1);
    let shown = run.shown.clone();
    assert!(!holds(&first_word(0), &run, &shown));
}

/// Whoever knows the random numbers can look for another output that they fit to, so they have to depend on all that is claimed.
#[test]
fn what_is_drawn_depends_on_what_is_shown() {
    let (p, run) = (five(), five().run(&[], 10).unwrap());
    let system = System::new(used(&run), 1, false, 1);
    // The same mask each time, so that only what is claimed can make a difference
    let same = || StdRng::seed_from_u64(1);
    let prove = |shown: &Shown| system.prove(&[], &p.boundary(&run, shown), |_| run.columns(), same());
    let proof = prove(&run.shown);
    assert!(proof == prove(&run.shown));
    assert!(
        proof
            != prove(&Shown {
                listed: None,
                values: vec![(0, 6)],
                ..run.shown.clone()
            })
    );
}

/// Two hiding proofs of one run have nothing in common but their size.
#[test]
fn a_hiding_proof_is_another_one_each_time() {
    let (p, run) = (five(), five().run(&[], 10).unwrap());
    let system = System::new(used(&run), 1, true, 1);
    let [a, b] =
        [(); 2].map(|()| system.prove(&[], &p.boundary(&run, &run.shown), |_| run.columns(), rng()));
    let (a, b) = (&a[0], &b[0]);
    let same = a
        .as_chunks::<8>()
        .0
        .iter()
        .zip(b.as_chunks::<8>().0)
        .filter(|(x, y)| x == y && **x != [0; 8])
        .count();
    assert!(same < a.len() / 8 / 100, "{same} of {}", a.len() / 8);
}

/// Hashes one block, which holds "abc" and its end, and shows the state.
#[test]
fn a_block_is_hashed_and_not_otherwise() {
    let base = MEMORY + 128;
    let mut block = [0u8; 64];
    block[..4].copy_from_slice(b"abc\x80");
    block[63] = 24;
    let first = [
        0x6a09e667u64,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut image: Vec<(u64, u64)> = first
        .chunks(2)
        .enumerate()
        .map(|(i, w)| (base / 8 + i as u64, w[0] | w[1] << 32))
        .collect();
    image.extend(
        block
            .chunks(8)
            .enumerate()
            .map(|(i, b)| {
                (
                    base / 8 + 8 + i as u64,
                    u64::from_le_bytes(b.try_into().unwrap()),
                )
            })
            .filter(|(_, v)| *v != 0),
    );
    let mut lines = vec![
        inst(Class::Li, 0, 1, 0, 1, [base, 0, 0]),
        inst(Class::Li, 0, 4, 0, 2, [base + 64, 0, 0]),
        inst(Class::Sha, 1, 0, 4, 3, [0; 3]),
    ];
    for i in 0..4 {
        let at = lines.len() as u32;
        lines.push(inst(Class::Li, 0, 2, 0, at + 1, [i, 0, 0]));
        lines.push(inst(Class::Load, 1, 3, 7, at + 2, [8 * i, u64::MAX, 0]));
        lines.push(inst(Class::Show, 2, 0, 3, at + 3, [0; 3]));
    }
    lines.push(inst(Class::Halt, 0, 0, 0, 0, [0; 3]));
    let mut p = program(lines, 1);
    p.first.image = image;
    let mut run = p.run(&[], 100).unwrap();
    let state: Vec<u32> = run
        .shown
        .values
        .iter()
        .flat_map(|(_, v)| [*v as u32, (*v >> 32) as u32])
        .collect();
    assert_eq!(
        state,
        [
            0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
            0xf20015ad
        ]
    );
    let shown = run.shown.clone();
    for (chip, table) in used(&run).iter().zip(run.columns()) {
        chip.0.check(&table).unwrap();
    }
    assert!(holds(&p, &run, &shown));
    // Another state to begin with, though the memory has this one
    run.rows_of("sha256")[10 + 16] ^= 1;
    assert!(!holds(&p, &run, &shown));
}

/// One step of BLAKE3 with any number, length and flags is that of the crate, and the row of another state doesn't pass.
#[test]
fn a_step_of_blake3_is_done_and_not_otherwise() {
    use chronolog_wasm_native::lower::program::blake;
    let base = MEMORY + 128;
    let only = blake::START | blake::END | blake::ROOT;
    // The first hashes three bytes and nothing else
    let steps = [
        (blake::BEGIN, 0u32, 3u32, only, true),
        ([0xffff_ffff; 8], u32::MAX, 64, 0xff, false),
        (std::array::from_fn(|_| rng().next_u32()), 77, 31, 16, false),
    ];
    for (state, number, len, flags, hash) in steps {
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        if !hash {
            rng().fill_bytes(&mut block);
        }
        let words = state.chunks(2).map(|w| w[0] as u64 | (w[1] as u64) << 32);
        let mut image: Vec<(u64, u64)> = (base / 8..).zip(words).collect();
        let bytes = block
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b));
        image.extend((base / 8 + 8..).zip(bytes));
        image.retain(|(_, v)| *v != 0);
        let with = number as u64 | (len as u64) << 32 | (flags as u64) << 48;
        let mut lines = vec![
            inst(Class::Li, 0, 1, 0, 1, [base, 0, 0]),
            inst(Class::Li, 0, 4, 0, 2, [base + 64, 0, 0]),
            inst(Class::Li, 0, 5, 0, 3, [with, 0, 0]),
            inst(Class::Blake, 1, 0, 4, 4, [5, 0, 0]),
        ];
        for i in 0..4 {
            let at = lines.len() as u32;
            lines.push(inst(Class::Li, 0, 2, 0, at + 1, [i, 0, 0]));
            lines.push(inst(Class::Load, 1, 3, 7, at + 2, [8 * i, u64::MAX, 0]));
            lines.push(inst(Class::Show, 2, 0, 3, at + 3, [0; 3]));
        }
        lines.push(inst(Class::Halt, 0, 0, 0, 0, [0; 3]));
        let mut p = program(lines, 1);
        p.first.image = image;
        let mut run = p.run(&[], 100).unwrap();
        let shown = run.shown.clone();
        if hash {
            let state = shown.values.iter().flat_map(|(_, v)| v.to_le_bytes());
            assert_eq!(state.collect::<Vec<_>>(), blake3::hash(b"abc").as_bytes());
        }
        for (chip, table) in used(&run).iter().zip(run.columns()) {
            chip.0.check(&table).unwrap();
        }
        assert!(holds(&p, &run, &shown));
        // The state before, after what every row has, a constant, three operands and the block
        run.rows_of("blake3")[7 + 6 + 16] ^= 1;
        assert!(!holds(&p, &run, &shown));
    }
}

/// Every shard is one of its place in one proof, and no part of another.
#[test]
fn shards_belong_together() {
    let p = five();
    let run = p.run(&[], 10).unwrap();
    let boundary = p.boundary(&run, &run.shown);
    for hiding in [false, true] {
        let (system, shards) = sharded(&p, &run, 3, hiding);
        let [a, b] = [(); 2].map(|()| system.prove(&[], &boundary, |i| shards.columns(i), rng()));
        system.verify(&[], &boundary, &a).unwrap();
        let no = |proof: Vec<Vec<u8>>| assert!(system.verify(&[], &boundary, &proof).is_err());
        no(a[..2].to_vec());
        no(vec![a[1].clone(), a[0].clone(), a[2].clone()]);
        no(vec![a[0].clone(), a[1].clone(), a[1].clone()]);
        // The commitments of one, and the rest of another
        let mut mixed = a.clone();
        let blinds = run.split(&p, 3, &mut rng());
        let other = system.prove(&[], &boundary, |i| blinds.columns(i), rng());
        mixed[1] = other[1].clone();
        no(mixed);
        if hiding {
            assert_ne!(a, b);
        }
    }
}

/// Whoever answers for others may let regions begin, each one once, and says at the end that there are no more.
#[test]
fn a_region_is_born_once() {
    use chronolog_wasm_native::{
        lower::program::{LAST_NUMBERS, REGIONS},
        machine::{Lie, Passes},
    };
    // These numbers begin as the last but one is, one after the other
    let births = |numbers: &[u64]| {
        let mut lines = vec![inst(Class::Li, 0, 3, 0, 1, [1 << 4, 0, 0])];
        for n in numbers {
            for (first, bit) in REGIONS {
                let at = lines.len() as u32;
                let [from, to] = [LAST_NUMBERS[0], *n].map(|n| first ^ n << bit);
                lines.push(inst(Class::Li, 0, 1, 0, at + 1, [from, 0, 0]));
                lines.push(inst(Class::Li, 0, 2, 0, at + 2, [to, 0, 0]));
                lines.push(inst(Class::Bear, 1, 0, 2, at + 3, [3, 0, 0]));
            }
        }
        let at = lines.len() as u32;
        lines.push(inst(Class::Halt, 0, 0, 0, at + 1, [0; 3]));
        let mut program = program(lines, 0);
        program.first.own = true;
        program.first.system = Some(0);
        // There is one module besides, of which nothing is said
        program.facts = vec![(Space::Facts.first_cell(), 1)];
        program
    };
    let end = LAST_NUMBERS[1];
    let run = |numbers: &[u64]| {
        let program = births(numbers);
        let run = program.passes(&[], 1 << 10, u64::MAX, Some(Lie::Twice), Default::default()).unwrap();
        (program, run)
    };
    for numbers in [&[end][..], &[2, 3, 7, end]] {
        let (program, run) = run(numbers);
        assert!(holds(&program, &run, &run.shown), "{numbers:?}");
    }
    for numbers in [
        &[2, 2, end][..],
        &[2, 3, 2, end],
        &[3, 2, end],
        // One that is there at first, and nobody's
        &[1, end],
        &[0, end],
        // Without an end, or with something after it
        &[2],
        &[end, 2],
        &[end, end],
    ] {
        let (program, mut run) = run(numbers);
        assert!(!holds(&program, &run, &run.shown), "{numbers:?}");
        // The same with the line of births as it would have to be, whatever order they had
        let rows = run.rows_of("bear");
        let width = rows.len() / REGIONS.len() / numbers.len();
        for (kind, (first, bit)) in REGIONS.into_iter().enumerate() {
            let mut of: Vec<usize> = (kind..REGIONS.len() * numbers.len()).step_by(REGIONS.len()).collect();
            of.sort_by_key(|n| rows[n * width + 9]);
            let mut before = first ^ 1 << bit;
            for n in of {
                rows[n * width + width - 2] = before;
                before = rows[n * width + 9];
            }
        }
        // Then only those have a proof of whom none comes twice, and the end is there. When each was born makes no difference
        let mut sorted = numbers.to_vec();
        sorted.sort();
        let once = sorted.is_sorted_by(|a, b| a < b);
        let fine = once && sorted[0] > 1 && sorted.last() == Some(&end);
        assert_eq!(
            holds(&program, &run, &run.shown),
            fine,
            "{numbers:?}, in order"
        );
    }
}

/// Lines that say of these cells that nobody opens them, each from its first to its last one and whether they are of added pages, and then `then`.
fn resting(ranges: &[(u64, u64, u64)], then: Vec<Inst>, pages: (u32, u32)) -> Program {
    let mut lines = vec![];
    let mut add = |i: Inst| {
        let next = lines.len() as u32 + 1;
        lines.push(Inst { next, ..i });
    };
    for (first, last, added) in ranges {
        for (slot, v) in [(4, first), (5, last), (6, added)] {
            add(inst(Class::Li, 0, slot, 0, 0, [*v, 0, 0]));
        }
        add(inst(Class::Rest, 4, 0, 5, 0, [6, 0, 0]));
    }
    then.into_iter().for_each(add);
    let mut program = program(lines, pages.0);
    program.first.max_pages = pages.1;
    program.first.globals = vec![pages.1 as u64; 2 * (pages.1 > 0) as usize];
    program
}
fn opened(program: &Program) -> Run {
    use chronolog_wasm_native::machine::{Lie, Passes};
    program.passes(&[], 1 << 10, u64::MAX, Some(Lie::Opened), Default::default()).unwrap()
}

/// Whoever says that nobody opens some cells says it for the whole run, and of cells that a memory has.
#[test]
fn cells_at_rest_are_not_opened() {
    let first = MEMORY / 8;
    let (added, end) = (first + 2 * 8192, first + 3 * 8192);
    // Reads the memory at this cell, after it added its third page
    let load = |cell: u64| {
        vec![
            inst(Class::Li, 0, 2, 0, 0, [added >> 13, 0, 0]),
            inst(Class::Grow, 2, 0, 0, 0, [0; 3]),
            inst(Class::Load, 0, 1, 7, 0, [cell * 8, u64::MAX, 0]),
            inst(Class::Show, 0, 0, 1, 0, [0; 3]),
            inst(Class::Halt, 0, 0, 0, 0, [0; 3]),
        ]
    };
    let check = |ranges: &[(u64, u64, u64)], cell: u64, fine: bool| {
        let p = resting(ranges, load(cell), (2, 3));
        let run = opened(&p);
        assert_eq!(holds(&p, &run, &run.shown), fine, "{ranges:x?} {cell:x}");
        // The honest prover sees it too, unless it lies in no memory or on the other chain
        if fine {
            p.run(&[], 1 << 10).unwrap();
        }
    };
    let at = first + 5000;
    // All others, in any order, up to both ends and right beside the one that is opened
    check(&[(first, at - 1, 0), (at + 1, added - 1, 0), (added, end - 1, 1)], at, true);
    check(&[(at + 1, at + 9, 0), (at + 10, added - 1, 0), (first, at - 1, 0)], at, true);
    check(&[(at, at, 0)], at + 1, true);
    check(&[(first, added - 1, 0), (added, added + 6, 1), (added + 8, end - 1, 1)], added + 7, true);
    // The one that is opened is among them: alone, as the first, in the middle or as the last one
    for (from, to) in [(at, at), (at, at + 7), (at - 7, at + 7), (at - 7, at), (first, added - 1)] {
        check(&[(from, to, 0)], at, false);
        let p = resting(&[(from, to, 0)], load(at), (2, 3));
        assert!(p.run(&[], 1 << 10).is_err());
        // The same with the row before the cell's in the chain, and not after it
        let mut run = opened(&p);
        let before = {
            let cells = run.rows_of("cells");
            let n = cells.chunks(CELL).position(|r| r[3] == at).unwrap() * CELL;
            let after = cells.chunks(CELL).position(|r| r[4] == at).unwrap() * CELL;
            let before = std::mem::replace(&mut cells[n + 4], first - 1);
            cells[n + 8] = 0;
            (cells[after + 4], cells[after + 8]) = (to, 1);
            assert_eq!(before, to);
            [at, 1]
        };
        run.rows_of("rest")[13..15].copy_from_slice(&before);
        assert!(!holds(&p, &run, &run.shown));
    }
    let new = added + 7;
    for range in [(new, new, 1), (added, end - 1, 1)] {
        check(&[range], new, false);
    }
    // Over the borders of the memory, and outside of all
    check(&[(first - 1, at - 1, 0)], at, false);
    check(&[(at + 1, added, 0)], at, false);
    check(&[(at + 1, end - 1, 0)], at, false);
    check(&[(end, end + 7, 0)], at, false);
    // Of pages that are added there is one chain, over all memories ([`Outline::grown`]). It holds that nobody opens these, since no memory gets there; and it ends where the last memory does
    let all = first + (lower::program::NUMBERS << (WINDOW + 1 - 3));
    check(&[(added, end, 1)], at, true);
    check(&[(added, all - 1, 1)], at, true);
    check(&[(added, all, 1)], at, false);
    check(&[(added, all + 1, 1)], at, false);
    check(&[(first - 1, at, 1)], at, false);
    // Nor does it help to go beyond the memory with a cell that is opened
    check(&[(added, all - 1, 1)], new, false);
    // Two that share a cell
    check(&[(at + 1, at + 9, 0), (at + 9, at + 12, 0)], at, false);
    // Neither of the chains, and that of the other pages
    check(&[(at + 1, at + 9, 2)], at, false);
    check(&[(added, added + 6, 0)], new, false);
    // A page that was there at first isn't in the other chain, so this holds and says nothing of the cell that is opened: whoever takes the line has to know which pages were there (seal/system/src/slices.rs)
    let p = resting(&[(at, at, 1)], load(at), (2, 3));
    let run = opened(&p);
    assert!(holds(&p, &run, &run.shown) && p.run(&[], 1 << 10).is_err());
    // Nor are there cells between nowhere and nowhere
    check(&[(at + 1, at, 0)], at, false);
    check(&[(at + 9, at + 1, 0)], at, false);
}

/// A range that ends before it begins would lead the chain back, to a cell that was opened already.
#[test]
fn the_chain_of_cells_does_not_go_back() {
    let slot = |n: u64| chronolog_wasm_native::lower::program::SLOTS | n;
    // Beyond slot 1 nobody opens the next one, up to the one before it
    for (from, to, fine) in [(slot(2), slot(2), true), (slot(2), slot(0), false)] {
        let p = resting(&[(from, to, 0)], five().first.lines, (0, 0));
        let mut run = opened(&p);
        if fine {
            assert!(holds(&p, &run, &run.shown));
            continue;
        }
        // What is shown comes from a second slot 1, as in `a_cell_has_one_history`
        let show = run.rows_of("show");
        let (n, time) = (show.len(), show[3] + 1);
        let written = std::mem::replace(&mut show[n - 1], 0);
        show[n - 2] = 0;
        run.rows_of("rest")[13..15].copy_from_slice(&[slot(1), 1]);
        let cells = run.rows_of("cells");
        let at = cells.chunks(CELL).position(|r| r[3] == slot(1)).unwrap() * CELL;
        cells[at + 7] = written;
        (cells[at + 4], cells[at + 8]) = (slot(0) - 1, 0);
        let after = cells.chunks(CELL).position(|r| r[3] == slot(4)).unwrap() * CELL;
        (cells[after + 4], cells[after + 8]) = (slot(1), 1);
        cells.extend([1, 1, 0, slot(1), slot(0), 0, 0, time, 1]);
        let shown = Shown { values: vec![(0, 0)], listed: None };
        // All fits but for the one row
        for ((chip, _), table) in used(&run).iter().zip(run.columns()) {
            assert_eq!(chip.check(&table).is_err(), chip.name == "rest", "{}", chip.name);
        }
        assert!(!holds(&p, &run, &shown));
    }
}
