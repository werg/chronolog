//! The rows of a recorded check (`record`): a proof that these rows are right is a proof that the check accepts.
//!
//! What the check does is in pinned columns: which cells a row reads and makes, constants, lengths. A cell is wherever its number is: every place of every row has a slot, and pushes its value with the
//! slot and pulls it with the next slot of the same cell, in a ring. Slots are pinned and each is there once, so all places of a ring have the same value. Whoever has the root of the pinned columns
//! knows which check it is, and what is left to say are the cells that the statement gives.

use std::collections::HashMap;

use binius_verifier::config::B128;
use rand::CryptoRng;
use rayon::prelude::*;

use crate::{
    Error,
    bus::{Boundary, Tuples},
    chip::{Chip, Columns, Lin, field, halves},
    drawn::{CHUNK_END, CHUNK_START, HASH_ROOT, IV},
    machine::blake3_rounds,
    record::{Cell, Num, Step, Tape},
    system::{self, Packed, Pair, Shared, System},
    wide::{Pinned, Root},
};

const CELL: u64 = 1;
const TABLE: u64 = 2;

/// A cell in a row: two words, and the pinned word that says its slot and the next one.
fn cell(c: &mut Chip, value: [&Lin; 2]) {
    let ring = c.pinned();
    let on = Lin::constant(1);
    let tuple = |slot: Lin| vec![slot, value[0].clone(), value[1].clone()];
    c.flush(true, CELL, &on, tuple(ring.shr(32)));
    c.flush(false, CELL, &on, tuple(ring.shl(32).shr(32)));
}
fn inputs<const N: usize>(c: &mut Chip) -> [[Lin; 2]; N] {
    std::array::from_fn(|_| [c.input(), c.input()])
}

/// The kinds of rows. Their cells come in the order in which `Line` has them, and after them the other pinned words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Field,
    Hash,
    Climb,
    Bits,
    Terms,
    Zip,
    Put,
    Look,
    Constant,
}
use Kind::*;
pub(crate) const KINDS: [Kind; 9] = [
    Field, Hash, Climb, Bits, Terms, Zip, Put, Look, Constant,
];

impl Kind {
    pub fn chip(self) -> Chip {
        let one = Lin::constant(1);
        let nothing = Lin::default();
        match self {
            // d = (a + e) * b + c
            Field => {
                let mut c = Chip::new("field");
                let [a, e, b, add] = inputs(&mut c);
                let sum = [&a[0] ^ &e[0], &a[1] ^ &e[1]];
                let p = c.mul_field(&sum, &b);
                let d = [&p[0] ^ &add[0], &p[1] ^ &add[1]];
                for n in [&a, &e, &b, &add, &d] {
                    cell(&mut c, n.each_ref());
                }
                c
            }
            Hash => {
                let mut c = Chip::new("hash");
                let cv: [Lin; 4] = std::array::from_fn(|_| c.input());
                let block: [Lin; 8] = std::array::from_fn(|_| c.input());
                for two in cv.as_chunks::<2>().0.iter().chain(block.as_chunks::<2>().0) {
                    cell(&mut c, two.each_ref());
                }
                // The flags have 24 bits, the length 8, the counter 32
                let how = c.pinned();
                let with = [how.shr(32), &how.bits(24, 8) ^ &how.shl(40).shr(8)];
                let out = blake3_rounds(&mut c, &block, &cv, with);
                for two in out.as_chunks::<2>().0 {
                    cell(&mut c, two.each_ref());
                }
                c
            }
            Climb => {
                let mut c = Chip::new("climb");
                let block: [Lin; 8] = std::array::from_fn(|_| c.input());
                let index = c.input();
                // Where the index is odd, the own digest is the second one
                let side = index.mask(0);
                let own: [Lin; 4] = std::array::from_fn(|i| {
                    let other = c.and(&side, &(&block[i] ^ &block[i + 4]));
                    &block[i] ^ &other
                });
                for two in own.as_chunks::<2>().0 {
                    cell(&mut c, two.each_ref());
                }
                cell(&mut c, [&index, &nothing]);
                cell(&mut c, [&index.shr(1), &nothing]);
                let two = |i: usize| Lin::constant(IV[i] as u64 | (IV[i + 1] as u64) << 32);
                let flags = (CHUNK_START | CHUNK_END | HASH_ROOT) as u64;
                let with = [nothing.clone(), Lin::constant(64 | flags << 32)];
                let out = blake3_rounds(&mut c, &block, &[0, 2, 4, 6].map(two), with);
                for two in out.as_chunks::<2>().0 {
                    cell(&mut c, two.each_ref());
                }
                c
            }
            Bits => {
                let mut c = Chip::new("bits");
                let [of] = inputs(&mut c);
                cell(&mut c, of.each_ref());
                let (from, mask) = (c.pinned(), c.pinned());
                let high = c.and(&from.mask(6), &(&of[0] ^ &of[1]));
                let mut x = c.word(&(&of[0] ^ &high));
                for i in 0..6 {
                    let moved = c.and(&from.mask(i), &(&x ^ &x.shr(1 << i)));
                    x = c.word(&(&x ^ &moved));
                }
                let out = c.and(&x, &mask);
                cell(&mut c, [&out, &nothing]);
                c
            }
            Terms => {
                let mut c = Chip::new("terms");
                let word = c.input();
                let [sum] = inputs(&mut c);
                let of: [[Lin; 2]; 4] = inputs(&mut c);
                cell(&mut c, [&word, &nothing]);
                cell(&mut c, sum.each_ref());
                let mut out = sum;
                for (i, n) in of.iter().enumerate() {
                    cell(&mut c, n.each_ref());
                    for (out, half) in out.iter_mut().zip(n) {
                        *out = &*out ^ &c.and(&word.mask(i), half);
                    }
                }
                cell(&mut c, [&word.shr(4), &nothing]);
                cell(&mut c, out.each_ref());
                c
            }
            // A square of 64 bits is nowhere reduced: the same bits with zeros between
            Zip => {
                let mut c = Chip::new("zip");
                let [a, b] = inputs(&mut c);
                cell(&mut c, a.each_ref());
                cell(&mut c, b.each_ref());
                for i in 0..2 {
                    let [a, b] = [&a[i], &b[i]].map(|x| {
                        let x = [x.clone(), Lin::default()];
                        c.mul_field(&x, &x)
                    });
                    let out = [&a[0] ^ &b[0].shl(1), &a[1] ^ &b[1].shl(1)];
                    cell(&mut c, out.each_ref());
                }
                c
            }
            // A table's entry is pushed with the count 0. Whoever looks pulls it and pushes it with the next count, and at the end the entry's row pulls it with whatever count it came to. Counts
            // never go down, so nobody can look at an entry that has no row.
            Put => {
                let mut c = Chip::new("put");
                let [value] = inputs(&mut c);
                let count = c.input();
                cell(&mut c, value.each_ref());
                let place = c.pinned();
                let place = [place.shr(32), place.shl(32).shr(32)];
                for (push, count) in [(true, &nothing), (false, &count)] {
                    let words = [&place[0], &place[1], count, &value[0], &value[1]];
                    c.flush(push, TABLE, &one, words.map(Lin::clone).to_vec());
                }
                c
            }
            Look => {
                let mut c = Chip::new("look");
                let at = c.input();
                let [value] = inputs(&mut c);
                let count = c.input();
                cell(&mut c, [&at, &nothing]);
                cell(&mut c, value.each_ref());
                // The bit above the table's number says that there is a row
                let table = c.pinned();
                let next = c.add_carries(&count, &nothing, &table.shr(32)).0;
                for (push, count) in [(false, &count), (true, &next)] {
                    let words = [&table.shl(32).shr(32), &at, count, &value[0], &value[1]];
                    c.flush(push, TABLE, &one, words.map(Lin::clone).to_vec());
                }
                c
            }
            Constant => {
                let mut c = Chip::new("constant");
                // A table without a word of its own has nothing to commit to
                c.input();
                let value = [c.pinned(), c.pinned()];
                cell(&mut c, value.each_ref());
                c
            }
        }
        .finish()
    }

    /// The cells of a row, as it pushes them or pulls them: slot and value.
    pub fn cells(self, columns: &Columns, row: usize, push: bool) -> Vec<(u64, B128)> {
        let chip = self.chip();
        let all = chip.flushes.iter().filter(|f| f.push == push && f.tag == CELL);
        all.map(|f| {
            let [slot, lo, hi] = [0, 1, 2].map(|i| columns.eval(&f.words[i], row));
            (slot, field(lo, hi))
        })
        .collect()
    }

    /// Whether the other pinned words come before the cells, as they do in `chip`: `Some(n)` after how many cells.
    fn others_after(self) -> usize {
        match self {
            Hash => 6,
            Bits => 1,
            Constant => 0,
            _ => usize::MAX,
        }
    }
}

/// One row: its cells and its other pinned words.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Line {
    cells: Vec<Cell>,
    pins: Vec<u64>,
}

/// The rows of a check, without the values.
pub struct Program {
    lines: Vec<(Kind, Vec<Line>)>,
    /// Which rows are in which table, as its kind, its first line, and its size as a power of two.
    tables: Vec<(Kind, usize, usize)>,
    /// Of each table the pinned words, row by row.
    pins: Vec<Vec<u64>>,
    n_public: usize,
}

/// Rows that a table of its own is worth. A table has a power of two, so a second one can take what is over.
const SMALLEST: usize = 3;
pub(crate) fn split(n: usize) -> Vec<usize> {
    let whole = n.next_power_of_two().ilog2() as usize;
    let half = whole.saturating_sub(1);
    let rest = n.saturating_sub(1 << half);
    let second = (rest.next_power_of_two().ilog2() as usize).max(SMALLEST);
    if whole > SMALLEST + 8 && second < half {
        vec![half, second]
    } else {
        vec![whole.max(SMALLEST)]
    }
}

/// `d = (a + e) * b + c`, of which some may be missing.
#[derive(Clone, Copy)]
struct Sum {
    a: Cell,
    e: Option<Cell>,
    b: Option<Cell>,
    c: Option<Cell>,
    d: Cell,
}

impl Program {
    /// The rows of what `tape` has. Sums and products go together where nobody else reads what is between.
    pub fn new(tape: &Tape) -> Self {
        Self::within(tape, &[]).expect("tables that fit")
    }
    /// The same in tables of these sizes, the rest of them empty. None if there are more rows than they have. Without any, the sizes that fit.
    pub fn within(tape: &Tape, sizes: &[(Kind, usize)]) -> Option<Self> {
        let mut uses = vec![0u32; tape.values.len()];
        let mut count = |all: &[Cell]| all.iter().for_each(|c| uses[*c as usize] += 1);
        for step in &tape.steps {
            match step {
                Step::Add([a, b, _]) | Step::Mul([a, b, _]) => count(&[*a, *b]),
                Step::Hash { cv, block, .. } => {
                    count(cv);
                    count(block);
                }
                Step::Climb { own, index, .. } => {
                    count(own);
                    count(&[*index]);
                }
                Step::Bits { of, .. } => count(&[*of]),
                Step::Terms { word, sum, of, .. } => {
                    count(&[*word, *sum]);
                    count(of);
                }
                Step::Zip { from, .. } => count(from),
                Step::Put { value, .. } => count(&[*value]),
                Step::Look { at, .. } => count(&[*at]),
            }
        }
        tape.equal.iter().for_each(|both| count(both));

        let constant = |value: u128| {
            let found = tape.constants.iter().find(|(v, _)| u128::from(*v) == value);
            found.map(|(_, c)| *c).expect("a constant that rows need")
        };
        let mut lines: HashMap<Kind, Vec<Line>> = HashMap::new();
        let mut sums: Vec<Sum> = vec![];
        let mut made_by: HashMap<Cell, usize> = HashMap::new();
        let mut put = |kind: Kind, cells: Vec<Cell>, pins: Vec<u64>| {
            lines.entry(kind).or_default().push(Line { cells, pins });
        };
        for step in &tape.steps {
            match step {
                Step::Add([a, b, d]) | Step::Mul([a, b, d]) => {
                    let product = matches!(step, Step::Mul(_));
                    let open = [(a, b), (b, a)].into_iter().find_map(|(x, y)| {
                        let i = *made_by.get(x)?;
                        let s = &sums[i];
                        let free = s.c.is_none() && (!product || s.b.is_none());
                        (uses[*x as usize] == 1 && free).then_some((i, *y))
                    });
                    let i = match open {
                        Some((i, y)) => {
                            let s = &mut sums[i];
                            if product {
                                s.b = Some(y);
                            } else {
                                s.c = Some(y);
                            }
                            s.d = *d;
                            i
                        }
                        None => {
                            let (e, b) = if product { (None, Some(*b)) } else { (Some(*b), None) };
                            sums.push(Sum {
                                a: *a,
                                e,
                                b,
                                c: None,
                                d: *d,
                            });
                            sums.len() - 1
                        }
                    };
                    made_by.insert(*d, i);
                }
                Step::Hash {
                    cv,
                    block,
                    how,
                    out,
                } => {
                    assert!(how.flags < 1 << 24 && how.len <= 64);
                    let pin = how.flags as u64 | (how.len as u64) << 24 | (how.counter as u64) << 32;
                    put(Hash, [&cv[..], block, out].concat(), vec![pin]);
                }
                // The sibling is nobody else's to know
                Step::Climb {
                    own,
                    index,
                    up,
                    out,
                    ..
                } => put(Climb, [&own[..], &[*index, *up], out].concat(), vec![]),
                Step::Bits {
                    of,
                    from,
                    bits,
                    out,
                } => put(
                    Bits,
                    vec![*of, *out],
                    vec![*from as u64, u64::MAX >> (64 - bits)],
                ),
                Step::Terms {
                    word,
                    sum,
                    of,
                    rest,
                    out,
                } => put(
                    Terms,
                    [&[*word, *sum], &of[..], &[*rest, *out]].concat(),
                    vec![],
                ),
                Step::Zip { from, out } => put(Zip, [&from[..], out].concat(), vec![]),
                Step::Put { table, at, value } => put(
                    Put,
                    vec![*value],
                    vec![(*table as u64 + 1) << 32 | *at as u64],
                ),
                Step::Look { table, at, value } => {
                    put(Look, vec![*at, *value], vec![1 << 32 | (*table as u64 + 1)])
                }
            }
        }
        for (value, cell) in &tape.constants {
            put(Constant, vec![*cell], halves(*value).to_vec());
        }
        if !sums.is_empty() {
            let (zero, one) = (constant(0), constant(1));
            for s in sums {
                let of = |c: Option<Cell>, idle| c.unwrap_or(idle);
                let cells = vec![s.a, of(s.e, zero), of(s.b, one), of(s.c, zero), s.d];
                put(Field, cells, vec![]);
            }
        }
        let lines: Vec<(Kind, Vec<Line>)> = KINDS
            .iter()
            .filter_map(|k| Some((*k, lines.remove(k)?)))
            .collect();

        // Equal cells are one
        let mut same: Vec<Cell> = (0..tape.values.len() as Cell).collect();
        fn find(same: &mut [Cell], mut c: Cell) -> Cell {
            while same[c as usize] != c {
                same[c as usize] = same[same[c as usize] as usize];
                c = same[c as usize];
            }
            c
        }
        for [a, b] in &tape.equal {
            let (a, b) = (find(&mut same, *a), find(&mut same, *b));
            same[a as usize] = b;
        }

        let own: Vec<(Kind, usize)>;
        let sizes = if sizes.is_empty() {
            let each = lines.iter().flat_map(|(kind, l)| split(l.len()).into_iter().map(|n| (*kind, n)));
            own = each.collect();
            &own
        } else {
            sizes
        };
        let mut room: HashMap<Kind, usize> = HashMap::new();
        let mut tables = vec![];
        for (kind, log) in sizes {
            let begin = room.entry(*kind).or_default();
            tables.push((*kind, *begin, *log));
            *begin += 1 << log;
        }
        if lines.iter().any(|(kind, l)| room.get(kind).copied().unwrap_or(0) < l.len()) {
            return None;
        }
        // The rings: the statement's cells have the first slots, and the slots right after these come next
        let n_public = tape.public.len() as u64;
        let mut public: HashMap<Cell, u64> = HashMap::new();
        for (i, c) in tape.public.iter().enumerate() {
            let other = public.insert(find(&mut same, *c), i as u64 + 1);
            assert!(other.is_none(), "two numbers of the statement in one cell");
        }
        let rows = |(kind, begin, log): &(Kind, usize, usize)| {
            let lines = lines.iter().find(|(k, _)| k == kind).map_or(&[][..], |(_, l)| l);
            &lines[lines.len().min(*begin)..lines.len().min(begin + (1 << log))]
        };
        let mut rings: HashMap<Cell, Vec<u64>> = HashMap::new();
        let mut slots = 2 * n_public;
        for c in tables.iter().flat_map(rows).flat_map(|line| &line.cells) {
            let c = find(&mut same, *c);
            let ring = rings.entry(c).or_default();
            let slot = match public.get(&c) {
                Some(public) if ring.is_empty() => public + n_public,
                _ => {
                    slots += 1;
                    slots
                }
            };
            ring.push(slot);
        }
        assert!(slots < 1 << 32);
        for c in public.keys() {
            assert!(rings.contains_key(c), "a number of the statement that nobody reads");
        }
        let mut done: HashMap<Cell, usize> = HashMap::new();
        let pins = tables
            .iter()
            .map(|table| {
                let mut words = vec![];
                for line in rows(table) {
                    for (i, c) in line.cells.iter().enumerate() {
                        if i == table.0.others_after() {
                            words.extend(&line.pins);
                        }
                        let c = find(&mut same, *c);
                        let (ring, at) = (&rings[&c], done.entry(c).or_default());
                        let slot = ring[*at];
                        *at += 1;
                        let last = || public.get(&c).copied().unwrap_or(ring[0]);
                        words.push(slot << 32 | ring.get(*at).copied().unwrap_or_else(last));
                    }
                    if table.0.others_after() >= line.cells.len() {
                        words.extend(&line.pins);
                    }
                }
                words
            })
            .collect();
        Some(Self {
            lines,
            tables,
            pins,
            n_public: usize::try_from(n_public).ok()?,
        })
    }

    pub fn system(&self, log_inverse_rate: usize, hiding: bool) -> System {
        self.form().system(log_inverse_rate, hiding)
    }
    pub fn form(&self) -> Form {
        Form {
            tables: self.sizes(),
            n_public: self.n_public,
        }
    }
    pub fn boundary(&self, numbers: &[B128]) -> Boundary {
        self.form().boundary(numbers)
    }

    /// The tables with the values of `tape`, which has the same steps.
    pub fn columns(&self, tape: &Tape) -> Vec<Columns> {
        let words = |c: &Cell| halves(tape.values[*c as usize]);
        // How often each entry is looked at, and as which time each row does it
        let mut counts: HashMap<(u64, u64), u64> = HashMap::new();
        let lines = |kind: Kind| self.lines.iter().filter(move |(k, _)| *k == kind);
        let mut times = vec![];
        for line in lines(Look).flat_map(|(_, l)| l) {
            let n = (counts.entry((line.pins[0] & 0xffff_ffff, words(&line.cells[0])[0]))).or_default();
            times.push(*n);
            *n += 1;
        }
        // The siblings are in no line
        let others: Vec<_> = (tape.steps.iter())
            .filter_map(|s| match s {
                Step::Climb { other, .. } => Some(other),
                _ => None,
            })
            .collect();
        self.tables
            .par_iter()
            .zip(&self.pins)
            .map(|((kind, begin, log), pins)| {
                let all = lines(*kind).next().map_or(&[][..], |(_, l)| l);
                let rows = &all[all.len().min(*begin)..all.len().min(begin + (1 << log))];
                let mut inputs = vec![];
                for (i, line) in rows.iter().enumerate() {
                    let cells = &line.cells;
                    let mut put = |cells: &[Cell]| cells.iter().for_each(|c| inputs.extend(words(c)));
                    match kind {
                        Field => put(&cells[..4]),
                        Hash => put(&cells[..6]),
                        Climb => {
                            let other = others[begin + i];
                            let index = words(&cells[2])[0];
                            let (a, b) = (&cells[..2], &other[..]);
                            let (a, b) = if index & 1 == 0 { (a, b) } else { (b, a) };
                            put(a);
                            put(b);
                            inputs.push(index);
                        }
                        Bits => put(&cells[..1]),
                        Terms => {
                            inputs.push(words(&cells[0])[0]);
                            cells[1..6].iter().for_each(|c| inputs.extend(words(c)));
                        }
                        Zip => put(&cells[..2]),
                        Put => {
                            put(&cells[..1]);
                            let place = line.pins[0];
                            let place = (place >> 32, place & 0xffff_ffff);
                            inputs.push(counts.get(&place).copied().unwrap_or(0));
                        }
                        Look => {
                            inputs.push(words(&cells[0])[0]);
                            inputs.extend(words(&cells[1]));
                            inputs.push(times[begin + i]);
                        }
                        Constant => inputs.push(0),
                    }
                }
                kind.chip().fill_pinned(pins, &inputs, *log)
            })
            .collect()
    }

    /// The cells that rows take the value of. What a row makes, it works out.
    pub fn read(&self) -> std::collections::HashSet<Cell> {
        let each = self.lines.iter().flat_map(|(kind, lines)| {
            let n = match kind {
                Field => 4,
                Hash | Terms => 6,
                Climb => 3,
                Zip | Look => 2,
                Bits | Put => 1,
                Constant => 0,
            };
            lines.iter().flat_map(move |l| &l.cells[..n])
        });
        each.copied().collect()
    }
    /// Each table's kind and size, as a power of two.
    pub fn sizes(&self) -> Vec<(Kind, usize)> {
        self.tables.iter().map(|(k, _, log)| (*k, *log)).collect()
    }
    pub fn n_lines(&self) -> Vec<(Kind, usize)> {
        self.lines.iter().map(|(k, l)| (*k, l.len())).collect()
    }
}

/// What a checker of outer proofs needs besides the root: the tables, and how many numbers the statement has. Not the check itself, which the root stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    pub tables: Vec<(Kind, usize)>,
    pub n_public: usize,
}
impl Form {
    pub fn system(&self, log_inverse_rate: usize, hiding: bool) -> System {
        let chips = self.tables.iter().map(|(k, log)| (k.chip(), *log));
        System::new(chips.collect(), log_inverse_rate, hiding, 1)
    }
    /// What the checker puts on the bus: the numbers of the statement in their cells.
    pub fn boundary(&self, numbers: &[B128]) -> Boundary {
        let [push, pull] = self.sides(numbers, |x| halves(*x), |slot| slot);
        Boundary { push, pull }
    }
    /// The same in cells.
    pub(crate) fn boundary_of(&self, numbers: &[Num]) -> [Tuples<Num>; 2] {
        self.sides(numbers, Num::halves, |at| Num::from(B128::new(at.into())))
    }
    fn sides<N, W: Clone>(
        &self,
        numbers: &[N],
        halves: impl Fn(&N) -> [W; 2],
        slot: impl Fn(u64) -> W,
    ) -> [Vec<(u64, Vec<W>)>; 2] {
        assert_eq!(numbers.len(), self.n_public);
        let halves: Vec<_> = numbers.iter().map(halves).collect();
        [1, 1 + self.n_public as u64].map(|first| {
            let all = halves.iter().zip(first..);
            all.map(|([lo, hi], at)| (CELL, vec![slot(at), lo.clone(), hi.clone()]))
                .collect()
        })
    }
    /// As bytes: one for each table's kind and one for its size, then the count. Read back by `read`.
    pub fn bytes(&self) -> Vec<u8> {
        let kinds = self.tables.iter().flat_map(|(k, log)| [*k as u8, *log as u8]);
        let mut out: Vec<u8> = kinds.collect();
        out.extend((self.n_public as u32).to_le_bytes());
        out
    }
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let (tables, count) = bytes.split_at_checked(bytes.len().checked_sub(4)?)?;
        let tables = tables.as_chunks::<2>();
        if !tables.1.is_empty() {
            return None;
        }
        let tables = tables.0.iter().map(|[k, log]| Some((*KINDS.get(*k as usize)?, *log as usize)));
        Some(Self {
            tables: tables.collect::<Option<_>>()?,
            n_public: u32::from_le_bytes(count.try_into().ok()?) as usize,
        })
    }
}

/// Outer proofs of one kind, for whoever only checks them. The root has to be one that the checker made or that comes with its program: a circuit that accepts everything has a root as well. So there is
/// one only by [`Fold::checker`], and by the list in `folded`.
pub struct Checker {
    pub(crate) form: Form,
    pub(crate) system: System,
}
impl Checker {
    pub(crate) fn new(form: Form, root: Root, log_inverse_rate: usize, hiding: bool) -> Self {
        let system = form.system(log_inverse_rate, hiding).with_root(root);
        Self { form, system }
    }
    pub fn verify(&self, numbers: &[B128], proof: &[u8]) -> Result<(), Error> {
        if numbers.len() != self.form.n_public {
            return Err("another number of numbers".into());
        }
        let boundary = self.form.boundary(numbers);
        self.system.verify(&[], &boundary, &[proof.to_vec()])
    }
}

/// A check that is to be proved, set up: everybody who has the same check has the same root.
pub struct Fold {
    pub program: Program,
    pub system: System,
    pinned: Pinned<Packed>,
    rate: usize,
    hiding: bool,
}
impl Fold {
    /// `dry`: the check over zeros.
    pub fn new(dry: &Tape, log_inverse_rate: usize, hiding: bool) -> Self {
        Self::of(Program::new(dry), log_inverse_rate, hiding)
    }
    /// In tables of these sizes. Panics if they are too small.
    pub fn within(dry: &Tape, log_inverse_rate: usize, hiding: bool, sizes: &[(Kind, usize)]) -> Self {
        let program = Program::within(dry, sizes).expect("tables that fit");
        Self::of(program, log_inverse_rate, hiding)
    }
    fn of(program: Program, log_inverse_rate: usize, hiding: bool) -> Self {
        let system = program.system(log_inverse_rate, hiding);
        let pinned = system.pin(&program.pins);
        let system = system.with_root(pinned.root);
        Self {
            program,
            system,
            pinned,
            rate: log_inverse_rate,
            hiding,
        }
    }
    pub fn root(&self) -> Root {
        self.pinned.root
    }
    /// What checks its proofs without the check that they are of.
    pub fn checker(&self) -> Checker {
        Checker::new(self.program.form(), self.root(), self.rate, self.hiding)
    }
    /// A proof that the check accepts, of what `tape` has.
    pub fn prove(&self, tape: &Tape, rng: impl CryptoRng) -> Result<Vec<u8>, Error> {
        match tape.wrong() {
            Some(wrong) => Err(wrong.into()),
            None => Ok(self.prove_unchecked(tape, rng)),
        }
    }
    /// The same of whatever `tape` has, so that tests can see what a check of the proof says of it.
    pub fn prove_unchecked(&self, tape: &Tape, rng: impl CryptoRng) -> Vec<u8> {
        let numbers: Vec<B128> = tape.public.iter().map(|c| tape.values[*c as usize]).collect();
        let columns = std::cell::Cell::new(self.program.columns(tape));
        let boundary = self.program.boundary(&numbers);
        // There is one shard
        let columns = |_| columns.take();
        let mut proof = (self.system).prove_pinned(&[&self.pinned], &[], &boundary, columns, rng);
        proof.remove(0)
    }
    /// `numbers`: those of the statement, in the order in which the check has them.
    pub fn verify(&self, numbers: &[B128], proof: &[u8]) -> Result<(), Error> {
        let boundary = self.program.boundary(numbers);
        self.system.verify(&[], &boundary, &[proof.to_vec()])
    }
}

/// The check of some shards of a proof that has several, so that each fold has only as much to do as fits into memory and into the bus. What such a fold says has a fixed form: what the proof is about,
/// the digest of all roots and the random numbers that all shards share (`System::in_common`), the place of its first shard, the roots of its shards, and the product of their ratios. It says nothing
/// about whether the shared numbers are the right ones or the bus comes out even. That is for whoever puts the parts together (`whole`).
///
/// If the roots of the pinned columns aren't those of `of`, but differ from proof to proof, they follow in `in_common`, and it says them, too.
///
/// `first` is a multiple of a power of two that isn't less than the number of shards here.
pub fn part(
    of: &System,
    in_common: &[B128],
    first: usize,
    n: usize,
    proof: Option<&[Vec<u8>]>,
) -> Result<(), Error> {
    assert!(first.is_multiple_of(n.next_power_of_two()), "shards that begin elsewhere");
    let common: Vec<Num> = in_common.iter().map(|x| Num::public(*x)).collect();
    let (common, known) = common.split_at(of.n_in_common());
    let (about, shared) = shared_of(common);
    let known = match known {
        [] => of.known(),
        roots => {
            assert_eq!(roots.len(), 2 * of.n_roots());
            roots.as_chunks().0.to_vec()
        }
    };
    let place = Num::public(system::place(first));
    let roots: Vec<_> = (0..n)
        .map(|i| system::root_of(proof.map(|p| &p[i][..]), Num::public))
        .collect();
    let ratio = of.record_shards(about, &shared, &known, place, &roots, proof)?;
    Num::public(ratio.value()).equals(&ratio);
    Ok(())
}
fn shared_of(common: &[Num]) -> ([Num; 2], Shared) {
    let shared = Shared {
        by_roots: [common[2], common[3]],
        numbers: common[4..].to_vec(),
    };
    ([common[0], common[1]], shared)
}

/// A part as whoever puts parts together has it: the kind of fold (which stands for the number of its shards), and the proof with its numbers.
pub struct Part<'a> {
    pub fold: &'a Checker,
    pub shards: usize,
    pub proof: Option<(&'a [B128], &'a [u8])>,
}

impl Part<'_> {
    /// What only this part says: the roots of its shards, two numbers each, and the product of their ratios.
    fn own(&self) -> Result<Vec<B128>, Error> {
        let n = 2 * self.shards + 1;
        match self.proof {
            None => Ok(vec![B128::new(0); n]),
            Some((numbers, _)) if numbers.len() == self.fold.form.n_public => {
                Ok(numbers[numbers.len() - n..].to_vec())
            }
            Some(_) => Err("another number of numbers".into()),
        }
    }
    /// That there is a proof which says this, for the shards from `place` on.
    fn check(&self, common: &[Num], place: Num, own: &[Num]) -> Result<(), Error> {
        let numbers = [common, &[place], own].concat();
        let boundary = self.fold.form.boundary_of(&numbers);
        let proof = self.proof.map(|(_, proof)| [proof.to_vec()]);
        self.fold.system.record(&[], &boundary, proof.as_ref().map(|p| &p[..]))
    }
}
/// The shard that each of some parts begins with, if the first one begins with shard 0.
fn begins<'a>(parts: impl Iterator<Item = &'a Part<'a>>) -> impl Iterator<Item = usize> {
    parts.scan(0usize, |at, part| {
        let first = *at;
        assert!(first.is_multiple_of(part.shards.next_power_of_two()));
        *at += part.shards;
        Some(first)
    })
}

/// Some parts, one after the other from shard `first` on, as one part: says what [`part`] would say of all their shards.
pub fn join(in_common: &[B128], first: usize, parts: &[Part]) -> Result<(), Error> {
    let shards: usize = parts.iter().map(|p| p.shards).sum();
    assert!(first.is_multiple_of(shards.next_power_of_two()), "shards that begin elsewhere");
    let common: Vec<Num> = in_common.iter().map(|x| Num::public(*x)).collect();
    let place = Num::public(system::place(first));
    let own = parts.iter().map(Part::own).collect::<Result<Vec<_>, _>>()?;
    let roots: Vec<Vec<Num>> = own
        .iter()
        .map(|own| own[..own.len() - 1].iter().map(|x| Num::public(*x)).collect())
        .collect();
    let mut all = Num::from(B128::new(1));
    for (i, (part, at)) in parts.iter().zip(begins(parts.iter())).enumerate() {
        let ratio = Num::said(own[i][own[i].len() - 1]);
        part.check(&common, place + Num::from(system::place(at)), &[&roots[i][..], &[ratio]].concat())?;
        all *= ratio;
    }
    Num::public(all.value()).equals(&all);
    Ok(())
}

/// The whole check of a proof whose shards are checked in folds of their own: `parts` in the order of the shards. Everything that a part takes for granted is made here, from the statement and the roots.
/// `work`: what comes after the shards' proofs, if there are proofs.
pub fn whole(of: &System, boundary: &[Tuples<Num>; 2], parts: &[Part], work: Option<&[u8]>) -> Result<(), Error> {
    let about = of.record_about(&[], boundary, &of.known());
    together(of, about, boundary, parts.iter().map(|part| (part, of.n_shared(), &[][..])), work)
}

/// The same of a run whose modules have a proof of their own ([`Pair`]). `parts`: of its shards. `modules`: of the one proof beside them, which comes last and says the roots of the modules.
pub fn whole_run(
    of: &Pair,
    known: &[[Num; 2]],
    boundary: &[Tuples<Num>; 2],
    parts: &[Part],
    modules: &Part,
    work: Option<&[u8]>,
) -> Result<(), Error> {
    assert_eq!(known.len(), of.modules.n_roots());
    assert_eq!((parts.iter().map(|p| p.shards).sum(), modules.shards), (of.n_shards(), 1), "all shards, and one proof beside them");
    let about = of.record_about(boundary, known);
    let shards = parts.iter().map(|part| (part, of.shards.n_shared(), &[][..]));
    together(&of.shards, about, boundary, shards.chain([(modules, of.modules.n_shared(), known)]), work)
}

/// `parts`: with each how many of the random numbers that all have in common it takes, and the roots of pinned columns that it says.
fn together<'a>(
    of: &System,
    about: [Num; 2],
    boundary: &[Tuples<Num>; 2],
    parts: impl Iterator<Item = (&'a Part<'a>, usize, &'a [[Num; 2]])>,
    work: Option<&[u8]>,
) -> Result<(), Error> {
    let parts: Vec<_> = parts.collect();
    let own = parts.iter().map(|(part, ..)| Ok(part.own()?.into_iter().map(Num::said).collect()));
    let own = own.collect::<Result<Vec<Vec<Num>>, Error>>()?;
    let roots: Vec<[Num; 2]> = own
        .iter()
        .flat_map(|own| own[..own.len() - 1].as_chunks::<2>().0)
        .copied()
        .collect();
    if parts.iter().any(|(p, ..)| p.proof.is_some() != work.is_some()) {
        return Err("proofs without what comes after them".into());
    }
    let shared = of.record_shared(about, &roots, work)?;
    let mut ratios = vec![];
    for (((part, n, known), at), own) in parts.iter().zip(begins(parts.iter().map(|p| p.0))).zip(&own) {
        let common = [&about[..], &shared.by_roots, &shared.numbers[..*n], known.as_flattened()].concat();
        part.check(&common, Num::from(system::place(at)), own)?;
        ratios.push(own[own.len() - 1]);
    }
    of.record_balance(boundary, &shared.numbers, &ratios);
    Ok(())
}
