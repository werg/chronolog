//! Modules that all know, each by a root of its own: a run takes the lines that it reads and gets all first cells, and of no other module. And folds that say only of which list the modules are.

use binius_field::Field;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    Error,
    bus::{Boundary, leftovers},
    chip::{Chip, Columns, Lin},
    fold::{self, Fold, Part},
    known::{CELLS, Cell, ENTRY_MODULE, LINE_BITS, Module, Of, Span},
    listed::{self, Beside, Entry, Form, List},
    machine::{GLOBALS, MEMORY, OWNER, memory_of},
    record::{Num, Tape, record},
    system::{Pair, System},
};
use rand::{SeedableRng, rng, rngs::StdRng};

const ROM: u64 = 2;
const CHAIN: u64 = 4;
const IMAGE: u64 = 5;
const TAKEN: u64 = 1 << 63;

/// `of` tells modules apart.
fn module_lines(of: u64, n: u64) -> Vec<[u64; 6]> {
    (0..n).map(|line| [line, 3, of, line * line, 1, u64::MAX]).collect()
}
fn module_cells(of: u64, n: u64) -> Vec<Cell> {
    let cell = |i: u64| {
        let (at, kind) = match i % 5 {
            0 => (GLOBALS | i, Some(Of::Owner)),
            1 => (GLOBALS | 1 << 60 >> 2 | i, Some(Of::Memory)),
            2 => (memory_of(0) + i, Some(Of::Window)),
            3 => ((13 << 53) + i, Some(Of::Facts)),
            // The same in every place
            _ => ((15 << 53) + i, None),
        };
        Cell { at, value: of << 8 | i | 1, of: kind, entry: i.is_multiple_of(8) }
    };
    (0..n).map(cell).collect()
}
/// A memory, globals and tables, whose sizes are those of this module.
fn module_spans(of: u64) -> Vec<Span> {
    let memory = memory_of(0);
    let tables = (0..3).map(|i| (memory + (1 << 48) + (i << 20), 1 + of + i));
    let all = [(memory, (1 + of) << 13), (GLOBALS + 1024, 1 << 20)].into_iter().chain(tables);
    let of = |at| if at < GLOBALS { Of::Window } else { Of::Memory };
    all.map(|(first, n)| Span { first, end: first + n, of: Some(of(first)) }).collect()
}
fn module(of: u64, lines: u64, cells: u64) -> Module {
    Module::new(&module_lines(of, lines), &module_cells(of, cells), &module_spans(of)).unwrap()
}

/// What whoever reads these lines and has all of these cells and spaces leaves on the bus, with the ends that the verifier gives. `of`: which modules stand there.
fn boundary(modules: &[(u64, &Module)], of: &[u64], lines: &[[u64; 6]], cells: &[[u64; 2]]) -> Boundary {
    let mut b = Boundary::default();
    for (n, module) in modules {
        let [first, last] = module.ends(*n);
        b.push.push(first);
        b.pull.push(last);
    }
    for line in lines {
        let with = |reads: u64| (ROM, [&line[..], &[reads]].concat());
        b.pull.push(with(0));
        b.push.push(with(TAKEN));
    }
    b.pull.extend(cells.iter().map(|c| (IMAGE, c.to_vec())));
    for ((n, _), of) in modules.iter().zip(of) {
        for [before, end] in module_spans(*of).iter().map(|s| s.ends(*n)) {
            b.pull.push((CHAIN, vec![before, 0, 0]));
            b.push.push((CHAIN, vec![end, 0, 0]));
        }
    }
    b
}
fn in_place(line: [u64; 6], n: u64) -> [u64; 6] {
    let mut line = line;
    line[0] ^= n << LINE_BITS;
    line
}

/// The tables of some modules in some shards, and whether they hold: each row, and the bus.
struct Tables {
    chips: Vec<Chip>,
    shards: Vec<Vec<Columns>>,
}
impl Tables {
    fn of(modules: &[(u64, &Module)], read: &[usize], gives: &[bool]) -> Self {
        let chips = modules.iter().flat_map(|(n, m)| m.chips(*n).map(|(c, _)| c)).collect();
        let shards = gives.iter().enumerate().map(|(shard, gives)| {
            let read = if shard == 0 { read } else { &[] };
            let each = modules.iter().flat_map(|(n, m)| m.columns(*n, read.iter().copied(), *gives));
            each.collect()
        });
        Self { shards: shards.collect(), chips }
    }
    fn rows_hold(&self) -> bool {
        let check = |all: &Vec<Columns>| self.chips.iter().zip(all).all(|(c, t)| c.check(t).is_ok());
        self.shards.iter().all(check)
    }
    fn even(&self, boundary: &Boundary) -> bool {
        let each = self.shards.iter().flat_map(|all| self.chips.iter().zip(all));
        leftovers(&each.collect::<Vec<_>>(), boundary).is_empty()
    }
}

#[test]
fn a_run_gets_all_cells_and_the_lines_that_it_reads() {
    let read = [0, 41, 42, 99];
    for n in [0, 1, 2, 5, 7] {
        for cells in [0, 1, CELLS as u64 - 1, CELLS as u64, CELLS as u64 + 1, 500] {
            let one = module(9, 100, cells);
            let of = module_cells(9, cells);
            let cells: Vec<_> = of.iter().map(|c| c.in_place(n)).collect();
            let all = module_lines(9, 100);
            let lines: Vec<_> = read.iter().map(|i| in_place(all[*i], n)).collect();
            let b = boundary(&[(n, &one)], &[9], &lines, &cells);
            for gives in [&[true][..], &[true, false], &[false, true, false]] {
                let tables = Tables::of(&[(n, &one)], &read, gives);
                assert!(tables.rows_hold() && tables.even(&b), "{n} {} {gives:?}", cells.len());
            }
            // Nobody gives them twice, or keeps them back
            for gives in [&[false][..], &[true, true], &[false, false]] {
                let tables = Tables::of(&[(n, &one)], &read, gives);
                assert!(tables.rows_hold() && !tables.even(&b), "{n} {} {gives:?}", cells.len());
                assert!(!tables.even(&boundary(&[(n, &one)], &[9], &lines, &[])) );
            }
        }
    }
}

/// Where the number of a module goes, against the places that the machine has.
#[test]
fn a_number_goes_where_the_machine_has_it() {
    let at = |of, n| Cell { at: 1 << 60, value: 77, of: Some(of), entry: false }.in_place(n)[0] ^ 1 << 60;
    assert_eq!(at(Of::Owner, 5), 5 << OWNER);
    assert_eq!(at(Of::Memory, 5), 5 << MEMORY);
    assert_eq!(at(Of::Window, 5), memory_of(5 << MEMORY) ^ memory_of(0));
    let same = Cell { at: 1 << 60, value: 77, of: None, entry: false };
    assert_eq!(same.in_place(5), [1 << 60, 77]);
    let entry = Cell { at: 0, value: 77, of: Some(Of::Window), entry: true };
    assert_eq!(entry.in_place(3)[1], 77 | 3 << ENTRY_MODULE);
}

/// Some rows alone aren't enough: whoever keeps some back would have zeros in their cells.
#[test]
fn a_row_of_cells_cant_be_kept_back() {
    let one = module(9, 1, 500);
    let given: Vec<_> = module_cells(9, 500).iter().map(|c| c.in_place(1)).collect();
    let lines = [in_place(module_lines(9, 1)[0], 1)];
        let whole = Tables::of(&[(1, &one)], &[0], &[true]);
    assert!(whole.even(&boundary(&[(1, &one)], &[9], &lines, &given)));
    // Its spaces are in the first three rows, and its cells in all nine
    for back in [0, 3, 8] {
        let mut on = vec![1; 1 << one.log_rows[1]];
        on[one.row(back)] = 0;
        let mut tables = Tables::of(&[(1, &one)], &[0], &[true]);
        tables.shards[0][1] = tables.chips[1].fill_pinned(&one.table(1), &on, one.log_rows[1]);
        let left = given.chunks(CELLS).enumerate().filter(|(row, _)| *row != back);
        let left: Vec<_> = left.flat_map(|(_, cells)| cells.to_vec()).collect();
        assert!(tables.rows_hold());
        assert!(!tables.even(&boundary(&[(1, &one)], &[9], &lines, &left)), "{back}");
    }
}

/// The rows that a module has nothing in give nothing, whether they are switched on or not, and a line of them can't be read.
#[test]
fn what_is_left_empty_says_nothing() {
    let one = Module::within(&module_lines(9, 50), &module_cells(9, 70), &module_spans(9), [6, 6]).unwrap();
    let cells: Vec<_> = module_cells(9, 70).iter().map(|c| c.in_place(1)).collect();
    let lines = [in_place(module_lines(9, 50)[7], 1)];
    let honest = boundary(&[(1, &one)], &[9], &lines, &cells);
    let whole = Tables::of(&[(1, &one)], &[7], &[true]);
    assert!(whole.rows_hold() && whole.even(&honest));
    let used: Vec<usize> = (0..one.pins[1].len() / 128).map(|i| one.row(i)).collect();
    for off in [&(0..64).filter(|row| !used.contains(row)).collect::<Vec<_>>()[..], &[63], &[used[0]], &used] {
        let mut on = vec![1; 64];
        off.iter().for_each(|row| on[*row] = 0);
        let mut tables = Tables::of(&[(1, &one)], &[7], &[true]);
        tables.shards[0][1] = tables.chips[1].fill_pinned(&one.table(1), &on, 6);
        assert!(tables.rows_hold());
        assert_eq!(tables.even(&honest), off.iter().all(|row| !used.contains(row)), "{off:?}");
    }
    // The rest of the last row with lines, and a row that has none
    for (row, bit) in [(one.row(1), 41), (63, 0), (one.row(2), 5)] {
        let mut read = vec![0; 64];
        read[one.row(0)] = 1 << 7;
        read[row] |= 1 << bit;
        let mut tables = Tables::of(&[(1, &one)], &[7], &[true]);
        tables.shards[0][0] = tables.chips[0].fill_pinned(&one.table(0), &read, 6);
        assert!(tables.rows_hold());
        // Nor is there anything that a run could do with it: no table takes a line that does nothing known
        assert!(!tables.even(&honest), "{row} {bit}");
    }
}

/// How far a space goes is the module's to say: nobody has another end for it, or one of another module.
#[test]
fn a_space_ends_where_the_module_says() {
    let one = module(9, 1, 5);
    let cells: Vec<_> = module_cells(9, 5).iter().map(|c| c.in_place(3)).collect();
    let lines = [in_place(module_lines(9, 1)[0], 3)];
    let tables = Tables::of(&[(3, &one)], &[0], &[true]);
    let honest = boundary(&[(3, &one)], &[9], &lines, &cells);
    assert!(tables.even(&honest));
    let first = honest.push.iter().position(|(tag, _)| *tag == CHAIN).unwrap();
    for change in [1, 1 << 13, 1 << 30, 1 << 33] {
        let mut other = honest.clone();
        other.push[first].1[0] ^= change;
        assert!(!tables.even(&other), "{change:x}");
    }
    assert!(!tables.even(&boundary(&[(3, &one)], &[8], &lines, &cells)));
}

/// Two spaces that touch would be one chain, in which a cell of the one could stand for one of the other.
#[test]
fn spaces_lie_apart() {
    let span = |first: u64, end: u64| Span { first: GLOBALS + first, end: GLOBALS + end, of: Some(Of::Owner) };
    let made = |spans: &[Span]| Module::new(&[], &[], spans).err().map(|e| e.to_string());
    assert_eq!(made(&[span(20, 30), span(8, 19)]), None);
    // Of another kind, so in every place somewhere else
    assert_eq!(made(&[span(8, 20), Span { of: Some(Of::Memory), ..span(8, 20) }]), None);
    for wrong in [[span(20, 30), span(8, 20)], [span(20, 30), span(8, 21)], [span(20, 30), span(22, 23)], [span(8, 9), span(8, 9)]] {
        assert!(made(&wrong).unwrap().contains("touch"), "{wrong:?}");
    }
    let one = 1 << OWNER;
    for wrong in [span(8, 8), span(9, 8), span(0, 8), span(8, one), span(8, one + 9), span(8 + one, 9 + one)] {
        // The third one would have another module's last cell before it
        assert!(made(&[wrong]).unwrap().contains("beyond"), "{wrong:?}");
    }
}

/// A place that is left empty has a module with nothing in it, whose one line no row can read.
#[test]
fn an_empty_place() {
    let (one, none) = (module(9, 100, 70), Module::new(&[], &[], &[]).unwrap());
    let modules = [(1, &one), (2, &none)];
    let lines = [in_place(module_lines(9, 100)[5], 1)];
    let cells: Vec<_> = module_cells(9, 70).iter().map(|c| c.in_place(1)).collect();
    let mut tables = Tables::of(&modules[..1], &[5], &[true]);
    let nothing = Tables::of(&modules[1..], &[], &[true]);
    tables.chips.extend(nothing.chips);
    tables.shards[0].extend(nothing.shards.into_iter().flatten());
    assert!(tables.rows_hold() && tables.even(&boundary(&modules, &[9], &lines, &cells)));
}

/// The same with proofs, by a root for each module.
#[test]
fn a_proof_is_of_the_modules_with_these_roots() {
    let [a, b] = [module(1, 100, 70), module(2, 300, 10)];
    let system = |places: &[(u64, &Module)], shards: usize| {
        let chips = places.iter().flat_map(|(n, m)| m.chips(*n));
        let arrays = (0..places.len()).flat_map(|i| [i, i]).collect();
        let roots = places.iter().map(|(_, m)| m.pin(1).root).collect();
        System::of_arrays(chips.collect(), arrays, 1, false, shards, 0).with_roots(roots)
    };
    let of = |of: u64, lines: u64, cells: u64, n: u64| {
        let line = in_place(module_lines(of, lines)[7], n);
        (line, module_cells(of, cells).iter().map(|c| c.in_place(n)).collect::<Vec<_>>())
    };
    let both = |[x, y]: [(u64, u64, u64); 2], places: &[(u64, &Module)]| {
        let (first, second) = (of(x.0, x.1, x.2, 1), of(y.0, y.1, y.2, 2));
        boundary(places, &[x.0, y.0], &[first.0, second.0], &[first.1, second.1].concat())
    };
    let (own_a, own_b) = ((1, 100, 70), (2, 300, 10));
    for shards in [1, 2] {
        let prove = |places: &[(u64, &Module)], boundary: &Boundary| {
            let columns = |shard: usize| {
                let read = (shard == 0).then_some(7);
                places.iter().flat_map(|(n, m)| m.columns(*n, read, shard == 0)).collect()
            };
            let pinned: Vec<_> = places.iter().map(|(_, m)| m.pin(1)).collect();
            let pinned: Vec<_> = pinned.iter().collect();
            system(places, shards).prove_pinned(&pinned, &[], boundary, columns, rng())
        };
        let places = [(1, &a), (2, &b)];
        let honest = both([own_a, own_b], &places);
        let proof = prove(&places, &honest);
        system(&places, shards).verify(&[], &honest, &proof).unwrap();
        // The other way around: the same roots, but each is of the module in its place alone
        let other = [(1, &b), (2, &a)];
        let turned = both([own_b, own_a], &other);
        let proof = prove(&other, &turned);
        system(&other, shards).verify(&[], &turned, &proof).unwrap();
        assert!(system(&places, shards).verify(&[], &turned, &proof).is_err());
        assert!(system(&places, shards).verify(&[], &honest, &proof).is_err());
        // A module of the same size with another line
        let c = module(3, 100, 70);
        let forged = [(1, &c), (2, &b)];
        let boundary = both([(3, 100, 70), own_b], &forged);
        let proof = prove(&forged, &boundary);
        system(&forged, shards).verify(&[], &boundary, &proof).unwrap();
        assert!(system(&places, shards).verify(&[], &boundary, &proof).is_err());
    }
}

/// A table of a run that reads lines, one in each row, and has nothing of a module.
fn reader() -> Chip {
    let mut c = Chip::new("reader");
    let on = c.input();
    c.assert_zero(&on.shr(1));
    let every = on.mask(0);
    let line: Vec<Lin> = (0..6).map(|_| c.input()).collect();
    let line: Vec<Lin> = line.iter().map(|w| c.and(&every, w)).collect();
    for (push, reads) in [(false, Lin::default()), (true, on.shl(63))] {
        c.flush(push, ROM, &on, line.iter().cloned().chain([reads]).collect());
    }
    c
}
/// The same with lines that it gives itself, as no table of a run may.
fn giver() -> Chip {
    let mut c = Chip::new("giver");
    let on = c.input();
    c.assert_zero(&on.shr(1));
    let every = on.mask(0);
    let line: Vec<Lin> = (0..6).map(|_| c.input()).collect();
    let line: Vec<Lin> = line.iter().map(|w| c.and(&every, w)).collect();
    for (push, reads) in [(true, Lin::default()), (false, on.shl(63))] {
        c.flush(push, ROM, &on, line.iter().cloned().chain([reads]).collect());
    }
    c
}
const ROWS: usize = 4;
fn rows(chip: &Chip, lines: &[[u64; 6]]) -> Columns {
    let mut all: Vec<u64> = lines.iter().flat_map(|line| [&[1][..], line].concat()).collect();
    all.resize(7 << ROWS, 0);
    chip.fill(&all, ROWS)
}

/// A run in some shards that knows two modules and has a third place empty, whose modules have a proof of their own.
struct Knows {
    of: [u64; 2],
    modules: [Module; 3],
}
impl Knows {
    fn new(of: [u64; 2]) -> Self {
        let empty = Module::within(&[], &[], &[], module(0, 100, 3).log_rows).unwrap();
        Self { of, modules: [module(of[0], 100, 3), module(of[1], 100, 3), empty] }
    }
    fn places(&self) -> impl Iterator<Item = (u64, &Module)> {
        (1..).zip(&self.modules)
    }
    fn pair(&self, chips: &[Chip], shards: usize) -> Result<Pair, Error> {
        let arrays = (0..3).flat_map(|i| [i; 2]).collect();
        let modules = self.places().flat_map(|(n, m)| m.chips(n)).collect();
        let pair = Pair::new(chips.iter().map(|c| (c.clone(), ROWS)).collect(), shards, (modules, arrays), 1)?;
        Ok(pair.with_roots(self.modules.iter().map(|m| m.root(1)).collect()))
    }
    fn line(&self, place: usize, line: usize) -> [u64; 6] {
        in_place(module_lines(self.of[place - 1], 100)[line], place as u64)
    }
    /// What is outside of all tables: first cells and spaces. The lines are the shards' to read.
    fn boundary(&self) -> Boundary {
        let cells: Vec<_> = (1..).zip(self.of).flat_map(|(n, of)| module_cells(of, 3).iter().map(move |c| c.in_place(n)).collect::<Vec<_>>()).collect();
        let all: Vec<_> = self.places().collect();
        boundary(&all, &self.of, &[], &cells)
    }
    /// `read`: which line of which place each shard reads. `counted`: which ones the modules' proof says that somebody read.
    fn prove(&self, read: &[[usize; 2]], counted: &[[usize; 2]]) -> Vec<Vec<u8>> {
        let chip = reader();
        let pinned: Vec<_> = self.modules.iter().map(|m| m.pin(1)).collect();
        let columns = |shard: usize| vec![rows(&chip, &[self.line(read[shard][0], read[shard][1])])];
        let of_modules = || {
            let one = |(n, m): (u64, &Module)| m.columns(n, counted.iter().filter(|[at, _]| *at as u64 == n).map(|[_, line]| *line), true);
            self.places().flat_map(one).collect()
        };
        self.pair(&[reader()], read.len()).unwrap().prove(&pinned.iter().collect::<Vec<_>>(), &self.boundary(), columns, of_modules, StdRng::seed_from_u64(1))
    }
    fn holds(&self, proof: &[Vec<u8>]) -> Result<(), Error> {
        self.pair(&[reader()], proof.len() - 1)?.verify(&self.boundary(), proof)
    }
}

#[test]
fn modules_have_one_proof_beside_the_shards() {
    let run = Knows::new([1, 2]);
    for read in [&[[1, 7]][..], &[[1, 7], [2, 7]], &[[1, 0], [1, 1], [2, 99], [2, 5]]] {
        let proof = run.prove(read, read);
        assert_eq!(proof.len(), read.len() + 1);
        run.holds(&proof).unwrap();
        // It is of these modules in these places, and what it is known by is among what all proofs are about
        assert!(Knows::new([2, 1]).holds(&proof).is_err() && Knows::new([1, 3]).holds(&proof).is_err());
        // There is one, and it is the last
        assert!(run.holds(&proof[..read.len()]).is_err());
        let mut two = proof.clone();
        two.push(proof[read.len()].clone());
        assert!(run.holds(&two).is_err());
        let mut instead = proof.clone();
        instead[0] = proof[read.len()].clone();
        assert!(run.holds(&instead).is_err());
        instead = proof.clone();
        instead[read.len()] = proof[0].clone();
        assert!(run.holds(&instead).is_err());
        // Every byte counts, also of its commitment
        for (at, byte) in [(0, 0), (read.len(), 0), (read.len(), 31), (read.len(), 5000)] {
            let mut other = proof.clone();
            other[at][byte] ^= 1;
            assert!(run.holds(&other).is_err());
        }
    }
    // Lines that nobody read, and one that a shard read and the modules' proof doesn't know of
    let read = [[1, 7], [2, 7]];
    for counted in [&[[1, 7]][..], &[], &[[1, 7], [2, 8]], &[[1, 7], [2, 7], [2, 8]]] {
        assert!(run.holds(&run.prove(&read, counted)).is_err(), "{counted:?}");
    }
}

/// The random numbers of the bus come after all commitments. So nobody says how often a line was read, or what a shard did, once they are known.
#[test]
fn nothing_changes_after_the_numbers_are_drawn() {
    let run = Knows::new([1, 2]);
    let (here, there) = ([[1, 7], [2, 7]], [[1, 7], [2, 8]]);
    let (a, b) = (run.prove(&here, &here), run.prove(&there, &there));
    run.holds(&a).unwrap();
    run.holds(&b).unwrap();
    // The first shards are alike in both, down to what hides them. All else hangs on numbers of its own
    for at in 0..3 {
        let mut mixed = a.clone();
        mixed[at] = b[at].clone();
        assert!(run.holds(&mixed).is_err(), "{at}");
        // Only what comes after the commitment, and only the commitment
        let mut mixed = a.clone();
        mixed[at][32..].copy_from_slice(&b[at][32..]);
        assert!(run.holds(&mixed).is_err(), "{at}");
    }
}

/// What a module says is in its own proof alone: no table of a shard has a place for it, and one that has isn't one of a run.
#[test]
fn no_shard_gives_lines() {
    let run = Knows::new([1, 2]);
    let refused = run.pair(&run.modules[0].chips(1).map(|(c, _)| c), 2).err().unwrap();
    assert!(refused.to_string().contains("lines of a module in a shard"), "{refused}");
    // A line that no module has, by a table which gives it. By their own system these proofs hold
    let forged = [1 << LINE_BITS | 5, 3, 77, 77, 1, 0];
    let chips = [reader(), giver()];
    let pinned: Vec<_> = run.modules.iter().map(|m| m.pin(1)).collect();
    let columns = |_: usize| chips.iter().map(|c| rows(c, &[forged])).collect::<Vec<_>>();
    let of_modules = || run.places().flat_map(|(n, m)| m.columns(n, [], true)).collect::<Vec<_>>();
    let theirs = run.pair(&chips, 2).unwrap();
    let proof = theirs.prove(&pinned.iter().collect::<Vec<_>>(), &run.boundary(), columns, of_modules, rng());
    theirs.verify(&run.boundary(), &proof).unwrap();
    assert!(run.holds(&proof).is_err());
}

fn numbers(tape: &Tape) -> Vec<B128> {
    tape.public.iter().map(|c| tape.values[*c as usize]).collect()
}
fn cells(of: &[u8; 32]) -> [B128; 2] {
    [0, 1].map(|at| B128::new(u128::from_le_bytes(of.as_chunks::<16>().0[at])))
}
/// The same in folds: of each shard, of the modules, and of both, as `folded` puts them together. It says the list of the modules and the boundary.
struct Folds {
    shard: Fold,
    modules: Fold,
}
type Said = Vec<(Vec<B128>, Vec<u8>)>;
impl Folds {
    fn new(run: &Knows, shards: usize) -> Self {
        let pair = run.pair(&[reader()], shards).unwrap();
        let dry = |of: &System, more: usize| {
            let zeros = vec![B128::ZERO; pair.in_common(&run.boundary(), &run.prove(&vec![[1, 7]; shards], &[])).unwrap().len()];
            let zeros = [&zeros[..of.n_in_common()], &vec![B128::ZERO; more]].concat();
            let (out, dry) = record(|| fold::part(of, &zeros, 0, 1, None));
            out.unwrap();
            Fold::new(&dry, 1, false)
        };
        Self { shard: dry(&pair.shards, 0), modules: dry(&pair.modules, 6) }
    }
    /// The parts of a run's proof. `common`: what they are made to believe that all have in common, if it isn't what this proof says.
    fn parts(&self, run: &Knows, proof: &[Vec<u8>], common: Option<&[B128]>) -> Result<Said, Error> {
        let shards = proof.len() - 1;
        let pair = run.pair(&[reader()], shards)?;
        let own = pair.in_common(&run.boundary(), proof)?;
        let common = common.unwrap_or(&own);
        let roots: Vec<B128> = run.modules.iter().flat_map(|m| cells(&m.root(1))).collect();
        let of_modules = [&common[..pair.modules.n_in_common()], &roots].concat();
        let one = |at: usize| {
            let (of, fold, common) = if at < shards { (&pair.shards, &self.shard, common) } else { (&pair.modules, &self.modules, &of_modules[..]) };
            let (out, tape) = record(|| fold::part(of, common, at, 1, Some(&proof[at..][..1])));
            out?;
            Ok((numbers(&tape), fold.prove(&tape, StdRng::seed_from_u64(2))?))
        };
        (0..=shards).map(one).collect()
    }
    fn whole(&self, run: &Knows, form: Form, said: &Said, real: bool) -> Result<Tape, Error> {
        let pair = run.pair(&[reader()], said.len() - 1)?;
        let (out, tape) = record(|| {
            let known: Vec<_> = run.modules.iter().map(|m| cells(&m.root(1)).map(Num::said)).collect();
            listed::record([form; 3].into_iter(), &known).iter().for_each(|n| Num::public(n.value()).equals(n));
            let boundary = run.boundary().numbers(Num::public);
            let (shard, modules) = (self.shard.checker(), self.modules.checker());
            let part = |fold, (says, proof): &'_ (Vec<B128>, Vec<u8>)| (fold, says.clone(), proof.clone());
            let all: Vec<_> = said.iter().enumerate().map(|(i, one)| part(if i + 1 < said.len() { &shard } else { &modules }, one)).collect();
            let parts: Vec<_> = all.iter().map(|(fold, says, proof)| Part { fold, shards: 1, proof: real.then_some((&says[..], &proof[..])) }).collect();
            let (last, first) = parts.split_last().unwrap();
            fold::whole_run(&pair, &known, &boundary, first, last, real.then_some(&[][..]))
        });
        out.map(|()| tape)
    }
}

#[test]
fn a_fold_says_which_modules_its_run_has() {
    let run = Knows::new([1, 2]);
    let form = Form { beside: Beside::System, log_rows: run.modules[0].log_rows, log_inverse_rate: 1 };
    let list = |run: &Knows| List(run.modules.iter().map(|m| Entry::new(Beside::System, m, 1)).collect());
    let folds = Folds::new(&run, 2);
    let read = [[1, 7], [2, 7]];
    let proof = run.prove(&read, &read);
    let parts = folds.parts(&run, &proof, None).unwrap();
    let dry = folds.whole(&run, form, &parts, false).unwrap();
    // The same circuit, whichever modules they are
    for of in [[1, 2], [2, 1], [3, 3]] {
        let run = Knows::new(of);
        let real = folds.whole(&run, form, &folds.parts(&run, &run.prove(&read, &read), None).unwrap(), true).unwrap();
        assert_eq!(real.wrong(), None, "{of:?}");
        assert_eq!((&dry.steps, &dry.constants), (&real.steps, &real.constants));
        assert_eq!(numbers(&real)[..2], cells(&list(&run).known_by()));
    }
    let fold = Fold::new(&dry, 1, false);
    let real = folds.whole(&run, form, &parts, true).unwrap();
    let outer = fold.prove(&real, StdRng::seed_from_u64(3)).unwrap();
    let said = numbers(&real);
    fold.verify(&said, &outer).unwrap();
    for other in [Knows::new([2, 1]), Knows::new([1, 3])] {
        let mut lie = said.clone();
        lie[..2].copy_from_slice(&cells(&list(&other).known_by()));
        assert!(fold.verify(&lie, &outer).is_err());
        // The modules' own part says their roots, and the rest goes by the same ones
        let tape = folds.whole(&other, form, &parts, true);
        assert!(tape.map_or(true, |tape| tape.wrong().is_some()));
    }

    // Each part of another proof holds by itself, for what that one has in common. Together with those of this one it doesn't
    let there = [[1, 7], [2, 8]];
    let other = run.prove(&there, &there);
    let theirs = folds.parts(&run, &other, None).unwrap();
    for at in 0..3 {
        let mut mixed = parts.clone();
        mixed[at] = theirs[at].clone();
        let tape = folds.whole(&run, form, &mixed, true);
        assert!(tape.map_or(true, |tape| tape.wrong().is_some()), "{at}");
    }
    // Nor is there a part for numbers that aren't its proof's
    let pair = run.pair(&[reader()], 2).unwrap();
    let common = pair.in_common(&run.boundary(), &proof).unwrap();
    assert!(folds.parts(&run, &other, Some(&common)).is_err());
}

/// The list has its entries in the order of the places, and nothing about any of them is left open.
#[test]
fn a_list_is_of_its_places() {
    let of = |n: u64| Entry::new(Beside::System, &module(n, 100, 3), 1);
    let own = List(vec![of(1), of(2), of(3)]);
    let mut all = vec![own.clone(), List(vec![of(2), of(1), of(3)]), List(vec![of(1), of(2)]), List(vec![of(1), of(2), of(3), of(3)]), List(vec![])];
    for change in 0..4 {
        let mut other = own.clone();
        let entry = &mut other.0[1];
        match change {
            0 => entry.root[31] ^= 1,
            1 => entry.form.log_rows[1] += 1,
            2 => entry.form.log_inverse_rate += 1,
            _ => entry.form.beside = Beside::Slices,
        }
        all.push(other);
    }
    let known: std::collections::BTreeSet<_> = all.iter().map(List::known_by).collect();
    assert_eq!(known.len(), all.len());
}
