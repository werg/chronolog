//! Modules that all know, each by a root of its own: a run takes the lines that it reads and gets all first cells, and of no other module. And folds that say only of which list the modules are.

use binius_field::Field;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    Error,
    bus::{Boundary, leftovers},
    chip::{Chip, Columns},
    fold::{self, Fold, Part},
    known::{CELLS, Cell, ENTRY_MODULE, LINE_BITS, Module, Of, Span},
    listed::{self, Beside, Entry, Form, List, Shown},
    machine::{GLOBALS, MEMORY, OWNER, memory_of},
    record::{Num, Tape, record},
    system::System,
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
    // Its spaces are in the first three rows, and its cells in the first nine
    for back in [0, 3, 8, 15] {
        let mut on = vec![1; 1 << one.log_rows[1]];
        on[back] = 0;
        let mut tables = Tables::of(&[(1, &one)], &[0], &[true]);
        tables.shards[0][1] = tables.chips[1].fill_pinned(&one.pins[1], &on, one.log_rows[1]);
        let left = given.chunks(CELLS).enumerate().filter(|(row, _)| *row != back);
        let left: Vec<_> = left.flat_map(|(_, cells)| cells.to_vec()).collect();
        assert!(tables.rows_hold());
        assert!(!tables.even(&boundary(&[(1, &one)], &[9], &lines, &left)), "{back}");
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

/// Runs of two modules in some shards, whatever modules they are, and folds of their proofs.
struct Folds {
    shards: usize,
    any: System,
    form: Form,
    /// The fold of one shard, if there are several.
    part: Option<Fold>,
}
struct Proved {
    boundary: Boundary,
    /// Of all shards, or of their folds, with what these say.
    proofs: Vec<(Vec<B128>, Vec<u8>)>,
}
fn numbers(tape: &Tape) -> Vec<B128> {
    tape.public.iter().map(|c| tape.values[*c as usize]).collect()
}
fn half(of: &[u8; 32], at: usize) -> B128 {
    B128::new(u128::from_le_bytes(of.as_chunks::<16>().0[at]))
}
impl Folds {
    fn new(shards: usize) -> Self {
        let like = module(0, 100, 3);
        let chips = [1, 2].into_iter().flat_map(|n| like.chips(n)).collect();
        let any = System::of_arrays(chips, vec![0, 0, 1, 1], 1, false, shards, 0).with_roots(vec![[0; 32]; 2]);
        let form = Form { beside: Beside::System, log_rows: like.log_rows, log_inverse_rate: 1 };
        let mut this = Self { shards, any, form, part: None };
        if shards > 1 {
            let (_, _, common) = this.run([1, 2]);
            let zeros = vec![B128::ZERO; common.len()];
            let (out, dry) = record(|| fold::part(&this.any, &zeros, 0, 1, None));
            out.unwrap();
            this.part = Some(Fold::new(&dry, 1, false));
        }
        this
    }
    /// The proofs of the shards, and what the folds of them have in common.
    fn run(&self, of: [u64; 2]) -> (Boundary, Vec<Vec<u8>>, Vec<B128>) {
        let modules = of.map(|of| module(of, 100, 3));
        let places = [(1, &modules[0]), (2, &modules[1])];
        let lines = [0, 1].map(|i| in_place(module_lines(of[i], 100)[7], i as u64 + 1));
        let cells = [0, 1].map(|i| module_cells(of[i], 3).iter().map(|c| c.in_place(i as u64 + 1)).collect::<Vec<_>>());
        let boundary = boundary(&places, &of, &lines, &cells.concat());
        let pinned = modules.each_ref().map(|m| m.pin(1));
        let system = self.any.clone().with_roots(pinned.iter().map(|p| p.root).collect());
        let columns = |shard: usize| {
            let read = (shard == 0).then_some(7);
            places.iter().flat_map(|(n, m)| m.columns(*n, read, shard == 0)).collect()
        };
        let proof = system.prove_pinned(&pinned.each_ref(), &[], &boundary, columns, StdRng::seed_from_u64(1));
        system.verify(&[], &boundary, &proof).unwrap();
        let mut common = vec![];
        if self.shards > 1 {
            common = system.in_common(&[], &boundary, &proof).unwrap();
            common.extend(pinned.iter().flat_map(|p| [half(&p.root, 0), half(&p.root, 1)]));
        }
        (boundary, proof, common)
    }
    fn prove(&self, of: [u64; 2]) -> Proved {
        let (boundary, proof, common) = self.run(of);
        let proofs = match &self.part {
            None => proof.into_iter().map(|p| (vec![], p)).collect(),
            Some(fold) => (0..self.shards)
                .map(|at| {
                    let (out, tape) = record(|| fold::part(&self.any, &common, at, 1, Some(&proof[at..][..1])));
                    out.unwrap();
                    (numbers(&tape), fold.prove(&tape, StdRng::seed_from_u64(2)).unwrap())
                })
                .collect(),
        };
        Proved { boundary, proofs }
    }
    /// The check of all: it says the list's digest and the boundary.
    fn check(&self, digest: [B128; 2], of: &Proved, shown: Option<&[Shown]>) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let digest = digest.map(Num::public);
            let one = |i: usize| Ok(listed::record(&digest, self.form, shown.map(|s| &s[i]))?.root);
            let known = (0..2).map(one).collect::<Result<Vec<_>, Error>>()?;
            let boundary = of.boundary.numbers(Num::public);
            let Some(fold) = &self.part else {
                let proofs: Vec<_> = of.proofs.iter().map(|p| p.1.clone()).collect();
                return self.any.record_by(&known, &[], &boundary, shown.map(|_| &proofs[..]));
            };
            let checker = fold.checker();
            let parts = of.proofs.iter().map(|(says, proof)| Part {
                fold: &checker,
                shards: 1,
                proof: shown.map(|_| (&says[..], &proof[..])),
            });
            let parts: Vec<_> = parts.collect();
            fold::whole(&self.any, Some(&known), &boundary, &parts, shown.map(|_| &[][..]))
        });
        out.map(|()| tape)
    }
}

#[test]
fn a_fold_takes_all_modules_of_a_list_and_no_others() {
    let hash = |of: u64| [of as u8; 32];
    let entry = |of: u64| Entry::new(hash(of), Beside::System, &module(of, 100, 3), 1);
    let form = entry(1).form;
    // One is there with another rate, too, and the last one has other sizes
    let other_rate = Entry::new(hash(1), Beside::System, &module(1, 100, 3), 2);
    let larger = Entry::new(hash(4), Beside::System, &module(4, 1000, 3), 1);
    assert_ne!(larger.form, form);
    let list = List::new(vec![entry(1), entry(2), other_rate, entry(3), larger]).unwrap();
    let at = |of: u64| list.find(form, &entry(of).root).unwrap();
    assert_eq!((at(1), at(2), at(3), list.find(form, &larger.root)), (0, 1, 3, None));
    let show = |of: [u64; 2]| list.show(&of.map(at)).unwrap();
    assert!(list.show(&[5]).is_err());

    for shards in [1, 2] {
        let folds = Folds::new(shards);
        let first = folds.prove([1, 2]);
        let dry = folds.check([B128::ZERO; 2], &first, None).unwrap();
        // The same circuit, whichever they are
        let pairs = [[1, 2], [2, 1], [3, 3]].map(|of| (of, folds.prove(of)));
        for (of, proved) in &pairs {
            let real = folds.check(list.digest(), proved, Some(&show(*of))).unwrap();
            assert_eq!(real.wrong(), None, "{of:?}");
            assert_eq!(dry.steps, real.steps);
            assert_eq!(dry.constants, real.constants);
        }
        let fold = Fold::new(&dry, 1, false);
        let real = folds.check(list.digest(), &first, Some(&show([1, 2]))).unwrap();
        let outer = fold.prove(&real, StdRng::seed_from_u64(3)).unwrap();
        let said = numbers(&real);
        fold.verify(&said, &outer).unwrap();
        for i in [0, 1] {
            assert_eq!(said[i], list.digest()[i]);
            let mut other = said.clone();
            other[i] += B128::ONE;
            assert!(fold.verify(&other, &outer).is_err());
        }

        let refused = |digest: [B128; 2], of: &Proved, shown: &[Shown], what: &str| {
            let tape = folds.check(digest, of, Some(shown));
            let Ok(tape) = tape else { return };
            assert!(tape.wrong().is_some(), "{shards} {what}");
        };
        refused(list.digest(), &first, &show([2, 1]), "in each other's places");
        refused(list.digest(), &first, &show([1, 3]), "another one of the list");
        for change in 0..4 {
            let mut shown = show([1, 2]);
            match change {
                0 => shown[1].entry.module[31] ^= 1,
                1 => shown[1].entry.root[0] ^= 1,
                2 => shown[1].place ^= 1,
                _ => shown[1].others[listed::LEVELS - 1][0] += B128::ONE,
            }
            refused(list.digest(), &first, &shown, &format!("change {change}"));
        }
        // Its root is right, but the list has it for another form, and the circuit says which it is of
        for other in [other_rate.form, Form { beside: Beside::Slices, ..form }, larger.form] {
            let same = Entry { form: other, ..entry(1) };
            let wrong_form = List::new(vec![same, entry(2)]).unwrap();
            refused(wrong_form.digest(), &first, &wrong_form.show(&[0, 1]).unwrap(), "another form");
        }

        // A module that isn't on the list. Its run holds, and a list that has it is taken, but it has another digest
        let forged = folds.prove([1, 9]);
        let own = List::new(vec![entry(1), entry(9)]).unwrap();
        let shown = own.show(&[0, 1]).unwrap();
        assert_eq!(folds.check(own.digest(), &forged, Some(&shown)).unwrap().wrong(), None);
        let mut lie = folds.check(list.digest(), &forged, Some(&shown)).unwrap();
        assert!(lie.wrong().is_some());
        let outer = fold.prove_unchecked(&lie, StdRng::seed_from_u64(3));
        assert!(fold.verify(&numbers(&lie), &outer).is_err());
        // The digest is the one thing that is wrong, once for each of the two
        let is = lie.equal.len();
        lie.equal.retain(|[a, b]| lie.values[*a as usize] == lie.values[*b as usize]);
        assert_eq!((lie.equal.len(), lie.wrong()), (is - 4, None));
    }
}
