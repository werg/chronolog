//! A module that all know, as two tables of a run: its lines, and what its cells have at first and how far its spaces go. Everything about the module is in pinned columns, which one root stands for.
//!
//! The root is of the module alone. A run with several modules has a place for each, and the place's number is a constant of its two chips: they add it to the numbers of lines, and to the cells and values that
//! have the number of their module in them. So whoever has a module's root once has it for every run, wherever the module stands in it and however long the run is.

use crate::{
    Error,
    chip::{Chip, Columns, Lin},
    machine::{LEAST, MEMORY, NUMBERS, OWNER, WINDOW, tag},
    system::{Packed, pin, root},
    wide::{PinSize, Pinned, Root},
};

/// Above so many bits of a line's number is that of its module.
pub const LINE_BITS: u32 = 24;
/// Where a table's entry has the number of its function's module.
pub const ENTRY_MODULE: u32 = 40;

/// Always the same number, so that the tables of two programs differ in nothing but how many rows they have. Of 256 words this leaves four empty: what is committed to has to be as large as what is
/// pinned, so with 64 the smallest proofs of a program with 328,000 lines would be twice as large.
const LINES: usize = 42;
/// Two words for a cell or a space, and eight for the row: 128 in all.
pub const CELLS: usize = 58;
const SPANS: usize = 2;
const ROW: usize = 8;
const WIDTH: usize = ROW + 2 * (CELLS + SPANS);

/// Where the number of its module begins in a cell: slots and globals that go with an owner, globals that go with a memory, memory itself, and what the system has to know of a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Of {
    Owner,
    Memory,
    Window,
    Facts,
}
const BITS: [u32; 4] = [OWNER, MEMORY, WINDOW + 1 - 3, 20];

/// A cell that isn't zero at first, as the module in place 0 would have it.
#[derive(Clone, Copy, Debug)]
pub struct Cell {
    pub at: u64,
    pub value: u64,
    /// None: it is the same in every place, like the table of a program that runs in slices, which says where the lines for each of its stops are (`Space::Sites`).
    pub of: Option<Of>,
    /// Whether the value is the entry of a table, which has the module's number in it, too.
    pub entry: bool,
}
impl Cell {
    /// Where it is in the module with this number, and what it has.
    pub fn in_place(&self, n: u64) -> [u64; 2] {
        let entry = if self.entry { n << ENTRY_MODULE } else { 0 };
        [self.at ^ self.of.map_or(0, |of| n << BITS[of as usize]), self.value ^ entry]
    }
}

/// Cells of the module that are there at first, zero or not: from the first one to the one after the last, as the module in place 0 would have them. How far its memory goes, for example.
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub first: u64,
    pub end: u64,
    /// None: it is the same in every place, as for a cell.
    pub of: Option<Of>,
}
impl Span {
    /// Whether it lies between the bits that a number has, for every number: then the cell before it and the one after it get the number like the cells between.
    fn is_of_one_module(&self) -> bool {
        let Some(of) = self.of else {
            return self.first > 0 && self.first < self.end;
        };
        let bit = BITS[of as usize];
        let numbers = (NUMBERS - 1) << bit;
        self.first > 0
            && self.first < self.end
            && self.end - self.first < 1 << bit
            && [self.first - 1, self.first, self.end].iter().all(|at| at & numbers == 0)
    }
    /// What the chain of cells begins and ends with: the cell before the first one, and the one after the last.
    pub fn ends(&self, n: u64) -> [u64; 2] {
        [self.first - 1, self.end].map(|at| at ^ self.of.map_or(0, |of| n << BITS[of as usize]))
    }
}
/// Every cell has one place in one chain. So no space is empty, and between any two there is a cell that neither has. Those of different modules lie apart by their numbers.
pub(crate) fn lie_apart(spans: &[Span]) -> Result<(), Error> {
    if !spans.iter().all(Span::is_of_one_module) {
        return Err("a space that is empty or goes beyond its module".into());
    }
    // In some place that a module can have
    let mut all: Vec<_> = spans.iter().map(|s| s.ends(1)).collect();
    all.sort_unstable();
    match all.windows(2).all(|two| two[0][1] <= two[1][0]) {
        true => Ok(()),
        false => Err("spaces that touch each other".into()),
    }
}

/// The bits of `n` from `to` on, where the flag has a 1 at `i`.
fn number(flag: &Lin, i: usize, n: u64, to: u32) -> Lin {
    let bits = (0..64 - to).filter(|b| n >> b & 1 == 1);
    bits.fold(Lin::default(), |sum, b| &sum ^ &flag.bit_at(i, (to + b) as usize))
}

/// All lines of the module in this place, `LINES` in each row. The input has a bit for each line of the row: whether the run reads it.
fn lines(n: u64) -> Chip {
    let mut c = Chip::new("known lines");
    let read = c.input();
    let on = Lin::constant(1);
    for i in 0..LINES {
        let mut line: [Lin; 6] = std::array::from_fn(|_| c.pinned());
        line[0] = &line[0] ^ n << LINE_BITS;
        // So a line with nothing pinned is `NOTHING`
        line[1] = &line[1] ^ NOTHING[1];
        for (push, reads) in [(true, Lin::default()), (false, read.shr(i).shl(63))] {
            let words = line.iter().cloned().chain([reads]).collect();
            c.flush(push, tag::ROM, &on, words);
        }
    }
    c.finish()
}

/// All cells of the module in this place, `CELLS` in each row, and the ends of its spaces, `SPANS` in each. The input says whether this table gives them: one of a run's shards does, with all rows, since the
/// rows form a chain whose ends the verifier has. Nobody can keep a cell back, which would be zero then, or a space, or give one twice.
fn cells(n: u64) -> Chip {
    let mut c = Chip::new("known cells");
    let on = c.input();
    c.assert_zero(&on.shr(1));
    let every = on.mask(0);
    let [row, next, there, entry]: [Lin; 4] = std::array::from_fn(|_| c.pinned());
    let flags: [Lin; 4] = std::array::from_fn(|_| c.pinned());
    // A tuple that isn't there has to be zero
    let place = number(&on, 0, n, 0);
    for (push, row) in [(false, row), (true, next)] {
        let row = c.and(&every, &row);
        c.flush(push, tag::KNOWN, &on, vec![place.clone(), row]);
    }
    let there = c.and(&every, &there);
    let numbered = |at: Lin, i: usize| (flags.iter().zip(BITS)).fold(at, |at, (flag, to)| &at ^ &number(flag, i, n, to));
    for i in 0..CELLS {
        let [at, value] = std::array::from_fn(|_| c.pinned());
        let at = numbered(at, i);
        let value = &value ^ &number(&entry, i, n, ENTRY_MODULE);
        let mask = there.mask(i);
        let words = [at, value].map(|w| c.and(&mask, &w));
        c.flush(true, tag::IMAGE, &there.bits(i, 1), words.to_vec());
    }
    for i in CELLS..CELLS + SPANS {
        let mask = there.mask(i);
        for push in [true, false] {
            let end = c.pinned();
            let end = c.and(&mask, &numbered(end, i));
            c.flush(push, tag::CHAIN, &there.bits(i, 1), vec![end, Lin::default(), Lin::default()]);
        }
    }
    c.finish()
}

/// A line that no row can read. A table has it wherever the module has none.
const NOTHING: [u64; 6] = [0, u64::MAX, 0, 0, 0, 0];

/// The smallest tables with room for so many lines, cells and spaces.
pub fn log_rows([lines, cells, spans]: [usize; 3]) -> [usize; 2] {
    let rows = [lines.div_ceil(LINES), cells.div_ceil(CELLS).max(spans.div_ceil(SPANS))];
    rows.map(|n| (n.next_power_of_two().ilog2() as usize).max(LEAST))
}
/// Both chips for a module with tables of this size in place `n`, with how many rows they have.
pub fn chips(log_rows: [usize; 2], n: u64) -> [(Chip, usize); 2] {
    [(lines(n), log_rows[0]), (cells(n), log_rows[1])]
}
/// How much the tables beside it have to take, as a power of two of words: they need as many rows of their array as the pinned one has.
pub fn log_words(log_rows: [usize; 2]) -> usize {
    pin_size(log_rows).beside()
}
fn pin_size(log_rows: [usize; 2]) -> PinSize {
    PinSize::of_tables(&[(LINES * 6) << log_rows[0], WIDTH << log_rows[1]]).expect("pinned columns")
}
/// The ends of its chain of rows: what the verifier pushes, and what it pulls.
pub fn ends(log_rows: [usize; 2], n: u64) -> [(u64, Vec<u64>); 2] {
    [0, 1 << log_rows[1]].map(|row| (tag::KNOWN, vec![n, row]))
}

/// What is pinned of a module.
pub struct Module {
    /// Rows of both tables, as powers of two.
    pub log_rows: [usize; 2],
    /// Of both tables, row by row, but for those that have nothing. Where a row is says [`Module::row`].
    pub pins: [Vec<u64>; 2],
    n_lines: usize,
    spread: Spread,
}

/// Which rows of its tables a module has something in, if it is much smaller than they are: as many as make a row of the code, then a gap of `2^gap - 1` times as many before each of those. In such an order the codeword
/// has each number `2^gap` times, one after the other (see [`crate::wide::Pins`]), so a root takes as long as the module is large, and not as its tables.
#[derive(Clone, Copy, Debug)]
struct Spread {
    log_few: usize,
    gap: usize,
}
impl Spread {
    fn new(log_rows: [usize; 2], rows: [usize; 2]) -> Self {
        // Two rows are in each number
        let log_few = pin_size(log_rows).log_lanes + 1;
        let gaps = log_rows.iter().zip(rows).map(|(log, rows)| {
            let used = rows.div_ceil(1 << log_few).next_power_of_two().ilog2() as usize;
            log.saturating_sub(log_few + used)
        });
        Self { log_few, gap: gaps.min().unwrap_or(0) }
    }
    fn row(self, i: usize) -> usize {
        let Self { log_few, gap } = self;
        (((i >> log_few) + 1 << gap) - 1) << log_few | i & ((1 << log_few) - 1)
    }
}
impl Module {
    /// The row of the table that has the module's `i`th row.
    pub fn row(&self, i: usize) -> usize {
        self.spread.row(i)
    }

    /// `lines`: as the tuples have them but for how often they were read, with their numbers in the module. In tables that are as small as they can be.
    pub fn new(lines: &[[u64; 6]], cells: &[Cell], spans: &[Span]) -> Result<Self, Error> {
        Self::within(lines, cells, spans, log_rows([lines.len(), cells.len(), spans.len()]))
    }

    /// The same in tables of this size, so that those of modules of about the same size are alike.
    pub fn within(lines: &[[u64; 6]], cells: &[Cell], spans: &[Span], log_rows: [usize; 2]) -> Result<Self, Error> {
        lie_apart(spans)?;
        let room = [LINES << log_rows[0], CELLS << log_rows[1]];
        if lines.len() > room[0] || cells.len() > room[1] || spans.len() > SPANS << log_rows[1] {
            return Err("tables that are too small for the module".into());
        }
        let mut of_lines: Vec<u64> = lines.iter().flat_map(|line| (0..6).map(|i| line[i] ^ NOTHING[i])).collect();
        of_lines.resize(lines.len().div_ceil(LINES) * LINES * 6, 0);
        // At least one, since the chain has to come to its end. A row that has nothing leads from 0 to 0, so it is in no chain
        let rows = cells.len().div_ceil(CELLS).max(spans.len().div_ceil(SPANS)).max(1);
        let mut of_cells = Vec::with_capacity(WIDTH * rows);
        for row in 0..rows {
            let from = (row * CELLS).min(cells.len());
            let cells = &cells[from..(from + CELLS).min(cells.len())];
            let mut words = [0; ROW];
            [words[0], words[1]] = [row as u64, if row + 1 < rows { row as u64 + 1 } else { 1 << log_rows[1] }];
            for (i, cell) in cells.iter().enumerate() {
                words[2] |= 1 << i;
                words[3] |= (cell.entry as u64) << i;
                if let Some(of) = cell.of {
                    words[4 + of as usize] |= 1 << i;
                }
            }
            let spans = &spans[(row * SPANS).min(spans.len())..((row + 1) * SPANS).min(spans.len())];
            for (i, span) in (CELLS..).zip(spans) {
                words[2] |= 1 << i;
                if let Some(of) = span.of {
                    words[4 + of as usize] |= 1 << i;
                }
            }
            of_cells.extend(words);
            of_cells.extend(cells.iter().flat_map(|cell| [cell.at, cell.value]));
            of_cells.resize(WIDTH * row + ROW + 2 * CELLS, 0);
            of_cells.extend(spans.iter().flat_map(|span| span.ends(0)));
            of_cells.resize(WIDTH * (row + 1), 0);
        }
        Ok(Self {
            log_rows,
            spread: Spread::new(log_rows, [lines.len().div_ceil(LINES), rows]),
            pins: [of_lines, of_cells],
            n_lines: lines.len(),
        })
    }

    /// Both chips for the module in place `n`, with how many rows they have.
    pub fn chips(&self, n: u64) -> [(Chip, usize); 2] {
        chips(self.log_rows, n)
    }

    /// What the root stands for. It is the same for every place.
    pub fn pin(&self, log_inverse_rate: usize) -> Pinned<Packed> {
        let chips = self.chips(0);
        pin(&chips.each_ref().map(|(c, n)| (c, *n)), &[0, 1].map(|t| self.table(t)), log_inverse_rate)
    }

    /// All rows of a table.
    pub fn table(&self, t: usize) -> Vec<u64> {
        let width = [LINES * 6, WIDTH][t];
        let mut all = vec![0; width << self.log_rows[t]];
        for (i, row) in self.pins[t].chunks_exact(width).enumerate() {
            all[self.row(i) * width..][..width].copy_from_slice(row);
        }
        all
    }

    /// Its root alone, for whoever proves nothing. It takes as long as the module is large.
    pub fn root(&self, log_inverse_rate: usize) -> Root {
        let chips = self.chips(0);
        let Spread { log_few, gap } = self.spread;
        // Only the rows that `row` gives are asked for
        let nth = |row: usize| row >> (log_few + gap) << log_few | row & ((1 << log_few) - 1);
        root(&chips.each_ref().map(|(c, n)| (c, *n)), &self.pins, nth, gap, log_inverse_rate)
    }

    /// Both tables in place `n` of a shard. `read`: which lines the run reads, by their numbers in the module; `gives`: whether this shard gives the cells. The first does both, and the others neither.
    pub fn columns(&self, n: u64, read: impl IntoIterator<Item = usize>, gives: bool) -> [Columns; 2] {
        let mut lines = vec![0; 1 << self.log_rows[0]];
        for line in read {
            assert!(line < self.n_lines, "a line of the module");
            lines[self.row(line / LINES)] |= 1 << (line % LINES);
        }
        let cells = vec![gives as u64; 1 << self.log_rows[1]];
        let [(a, log_a), (b, log_b)] = self.chips(n);
        [a.fill_pinned(&self.table(0), &lines, log_a), b.fill_pinned(&self.table(1), &cells, log_b)]
    }

    /// See [`ends`].
    pub fn ends(&self, n: u64) -> [(u64, Vec<u64>); 2] {
        ends(self.log_rows, n)
    }
}
