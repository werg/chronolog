//! The open file of a program: all that a checker has to know of a module, in chunks of 1,024 bytes of which it needs only those that a run used. BLAKE3 hashes such chunks as the leaves of a tree, so the
//! file's plain hash is enough to check any of them.
//!
//! Every chunk stands for itself. A module is lowered to the same file wherever it lies among those of a run: a line says where it leads and not by which number, and a cell which of its module's it is.
//! [`Lines::at`] and [`Cells::at`] give both their numbers.
//!
//! ```text
//! head    words: FORMAT, 1 for the system itself and else 0, where the system begins, chunks of the head, of lines, of cells, how many lines, how many that can't be proved; pages, most pages, table; the program's globals of its memory and of itself; how many facts, facts
//! lines   first line u32, how many u16, 0 u16; the lines
//! cells   kind u8, 0 u8, runs u16, from u32, to u32; runs: how many zeros u32, how many values u16, the values
//! ```
//! The cells between `from` and `to` that no run names are zero, and those of the chunks of one kind follow on each other without a gap. A run whose number has the highest bit is of entries of tables,
//! which have a line in their lowest bits.

use crate::program::{
    Class, Ended, FIRST_GLOBAL, GLOBALS, Inst, LINE_FUEL, MEMORY_MASK, OWNER_MASK, Unit,
    floats::sum::WHERE,
};

pub const CHUNK: usize = 1024;
/// The first word. It changes with whatever changes the file.
pub const FORMAT: u64 = u64::from_le_bytes(*b"wn-open1");
/// Words of the head before the facts.
const HEAD: usize = 14;
const LINES_HEAD: usize = 8;
const CELLS_HEAD: usize = 12;
/// Of how many values a run has: they are entries.
const ENTRIES: u64 = 1 << 15;

/// Bytes that aren't a part of such a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;
type Read<T> = Result<T, Broken>;

/// Where a program lies in a run: its first line, and the first cells of its globals, of its memory and of its tables.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub first_line: u32,
    /// Its owner and its memory, as in a frame's word.
    pub who: u64,
    pub globals: u64,
    pub memory: u64,
    pub table: u64,
}
impl Unit {
    pub fn place(&self) -> Place {
        Place {
            first_line: self.first_line,
            who: self.who,
            globals: GLOBALS + (self.first_global + FIRST_GLOBAL) as u64,
            memory: self.first_cell(),
            table: self.first_entry,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// What the program has as an owner, and with its memory.
    Own = 0,
    OfMemory = 1,
    Memory = 2,
    /// Entries of tables, and whatever else lies there.
    Table = 3,
}
impl Kind {
    pub const ALL: [Self; 4] = [Self::Own, Self::OfMemory, Self::Memory, Self::Table];

    /// The first cell of this kind.
    pub fn first(self, of_memory: u64, at: &Place) -> u64 {
        match self {
            Self::Own => at.globals + of_memory + (at.who & OWNER_MASK),
            Self::OfMemory => at.globals + (at.who & MEMORY_MASK),
            Self::Memory => at.memory,
            Self::Table => at.table,
        }
    }
}

/// Where a line leads: so many lines further, or to a number that is the same for all programs. Those are the ends that the first one has for all, what closes a run, and what has no proof.
fn way(from: u32, to: u32, own: &core::ops::Range<u32>) -> u64 {
    if own.contains(&to) && !Ended::LINES.contains(&to) {
        let by = to as i64 - from as i64;
        ((by << 1 ^ by >> 63) as u64) << 1
    } else {
        (to as u64) << 1 | 1
    }
}
fn led(from: u32, way: u64) -> Read<u32> {
    let to = way >> 1;
    let to = if way & 1 == 1 {
        to as i64
    } else {
        from as i64 + ((to >> 1) as i64 ^ -((to & 1) as i64))
    };
    u32::try_from(to)
        .ok()
        .filter(|t| *t < 1 << 26)
        .ok_or(Broken)
}

fn len(v: u64) -> usize {
    (64 - v.leading_zeros() as usize).div_ceil(8)
}

/// Class, a mark for fuel and two bits for what `next` takes; two bits for each slot and a mark for constants; slots; lengths of constants and these; fuel; next.
fn pack(i: &Inst, line: u32, own: &core::ops::Range<u32>, to: &mut Vec<u8>) {
    let mut c = i.c;
    match i.class {
        Class::BrI | Class::BrR => c[1] = way(line, c[1] as u32 ^ i.next, own),
        Class::Call | Class::CallR => c[0] = way(line, c[0] as u32, own),
        Class::FSum => {
            // Zero is no other way
            let other = (c[0] >> WHERE) as u32 & 0xff_ffff;
            c[0] &= !(0xff_ffff << WHERE);
            c[1] = if other == 0 {
                0
            } else {
                way(line, other ^ i.next, own) + 1
            };
        }
        _ => {}
    }
    let next = if i.next == line + 1 {
        0
    } else {
        way(line, i.next, own)
    };
    let wide = match (i.next == line + 1, len(next)) {
        (true, _) => 0u8,
        (_, 0 | 1) => 1,
        (_, 2) => 2,
        _ => 3,
    };
    let slots = [i.a, i.d, i.b];
    let some = (c != [0; 3]) as u8;
    let kinds = slots.map(|s| len(s as u64) as u8);
    to.push(i.class as u8 | ((i.fuel != 0) as u8) << 5 | wide << 6);
    to.push(kinds[0] | kinds[1] << 2 | kinds[2] << 4 | some << 6);
    for (s, n) in slots.iter().zip(kinds) {
        to.extend(&s.to_le_bytes()[..n as usize]);
    }
    if some == 1 {
        let n = c.map(len);
        to.extend([(n[0] | n[1] << 4) as u8, n[2] as u8]);
        for (c, n) in c.iter().zip(n) {
            to.extend(&c.to_le_bytes()[..n]);
        }
    }
    if i.fuel != 0 {
        to.push(i.fuel as u8);
    }
    to.extend(&next.to_le_bytes()[..[0, 1, 2, 4][wide as usize]]);
}

struct Bytes<'a>(&'a [u8]);
impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Read<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Broken)?;
        self.0 = tail;
        Ok(head)
    }
    fn number(&mut self, n: usize) -> Read<u64> {
        let mut word = [0; 8];
        word.get_mut(..n)
            .ok_or(Broken)?
            .copy_from_slice(self.take(n)?);
        Ok(u64::from_le_bytes(word))
    }
    fn line(&mut self, line: u32) -> Read<Inst> {
        let [head, kinds] = [self.number(1)?, self.number(1)?];
        let class = *Class::ALL.get(head as usize & 31).ok_or(Broken)?;
        let mut slots = [0; 3];
        for (i, s) in slots.iter_mut().enumerate() {
            *s = self.number(kinds as usize >> (2 * i) & 3)? as u32;
        }
        let mut c = [0; 3];
        if kinds >> 6 & 1 == 1 {
            let n = self.number(2)? as usize;
            for (i, c) in c.iter_mut().enumerate() {
                *c = self.number(n >> (4 * i) & 15)?;
            }
        }
        let fuel = if head >> 5 & 1 == 1 {
            self.number(1)?
        } else {
            0
        };
        let next = match head >> 6 {
            0 => line + 1,
            n => led(line, self.number([0, 1, 2, 4][n as usize])?)?,
        };
        match class {
            Class::BrI | Class::BrR => c[1] = (led(line, c[1])? ^ next) as u64,
            Class::Call | Class::CallR => c[0] = led(line, c[0])? as u64,
            Class::FSum if c[1] != 0 => {
                let other = led(line, c[1] - 1)? ^ next;
                if other >> 24 != 0 {
                    return Err(Broken);
                }
                c[0] |= (other as u64) << WHERE;
                c[1] = 0;
            }
            _ => {}
        }
        let [a, d, b] = slots;
        if slots.iter().any(|s| *s > 0xfff) || fuel > LINE_FUEL {
            return Err(Broken);
        }
        Ok(Inst {
            class,
            a,
            d,
            b,
            next,
            c,
            fuel,
        })
    }
}

/// A chunk of lines.
pub struct Lines<'a> {
    pub first: u32,
    pub count: u16,
    rest: Bytes<'a>,
}
impl<'a> Lines<'a> {
    pub fn read(chunk: &'a [u8]) -> Read<Self> {
        let mut rest = Bytes(chunk);
        let (first, count) = (rest.number(4)? as u32, rest.number(4)?);
        let count = u16::try_from(count)
            .ok()
            .filter(|n| *n > 0 && first < 1 << 26)
            .ok_or(Broken)?;
        Ok(Self { first, count, rest })
    }
    /// Each line with its number, for a program that lies there.
    pub fn at(mut self, at: &Place) -> impl Iterator<Item = Read<(u32, Inst)>> + use<'a> {
        let first = at.first_line + self.first;
        (0..self.count as u32).map(move |i| Ok((first + i, self.rest.line(first + i)?)))
    }
}

/// A chunk of cells.
pub struct Cells<'a> {
    pub kind: Kind,
    /// The cells of this kind that it speaks for.
    pub from: u32,
    pub to: u32,
    runs: u16,
    rest: Bytes<'a>,
}
impl<'a> Cells<'a> {
    pub fn read(chunk: &'a [u8]) -> Read<Self> {
        let mut rest = Bytes(chunk);
        let kind = *Kind::ALL.get(rest.number(2)? as usize).ok_or(Broken)?;
        let runs = rest.number(2)? as u16;
        let [from, to] = [rest.number(4)? as u32, rest.number(4)? as u32];
        if from >= to {
            return Err(Broken);
        }
        Ok(Self {
            kind,
            from,
            to,
            runs,
            rest,
        })
    }
    /// Every cell that isn't zero, in order, for a program that lies there.
    pub fn at(mut self, of_memory: u64, at: &Place) -> Read<Vec<(u64, u64)>> {
        let (first, line) = (self.kind.first(of_memory, at), at.first_line as u64);
        let mut cell = self.from as u64;
        let mut all = vec![];
        for _ in 0..self.runs {
            cell += self.rest.number(4)?;
            let count = self.rest.number(2)?;
            let line = if count & ENTRIES != 0 { line } else { 0 };
            for _ in 0..count & !ENTRIES {
                let v = self.rest.number(8)?;
                if v == 0 || cell >= self.to as u64 {
                    return Err(Broken);
                }
                all.push((first + cell, v.checked_add(line).ok_or(Broken)?));
                cell += 1;
            }
        }
        Ok(all)
    }
}

/// What the head says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// The line where the system begins, if it is that.
    pub system: Option<u32>,
    /// Chunks of the head, of lines and of cells.
    pub chunks: [u32; 3],
    pub lines: u32,
    /// Lines that aren't there have numbers too, from above. Nobody else's may be among them.
    pub missing: u32,
    pub memory_pages: u32,
    pub max_pages: u32,
    pub table_len: u64,
    /// How many globals the program has with its memory, and as an owner.
    pub globals: [u32; 2],
    pub facts: Vec<u64>,
}
impl Head {
    /// The head of a file, which is all of it for a module that isn't lowered: then the rules refuse it, or it has nowhere to begin.
    pub fn write(&self) -> Vec<u8> {
        let head = (8 * (HEAD + self.facts.len())).div_ceil(CHUNK);
        let [_, lines, cells] = self.chunks.map(u64::from);
        let [of_memory, own] = self.globals.map(u64::from);
        let words = [
            FORMAT,
            self.system.is_some() as u64,
            self.system.unwrap_or(0) as u64,
            head as u64,
            lines,
            cells,
            self.lines as u64,
            self.missing as u64,
            self.memory_pages as u64,
            self.max_pages as u64,
            self.table_len,
            of_memory,
            own,
            self.facts.len() as u64,
        ];
        let words = words.iter().chain(&self.facts);
        let mut out: Vec<u8> = words.flat_map(|w| w.to_le_bytes()).collect();
        out.resize(head * CHUNK, 0);
        out
    }
    /// How many chunks the head has, by the first of them.
    pub fn len(first: &[u8]) -> Read<usize> {
        let mut words = Bytes(first);
        if words.number(8)? != FORMAT {
            return Err(Broken);
        }
        words.number(8)?;
        words.number(8)?;
        usize::try_from(words.number(8)?)
            .ok()
            .filter(|n| (1..1 << 12).contains(n))
            .ok_or(Broken)
    }
    pub fn read(bytes: &[u8]) -> Read<Self> {
        if bytes.len() != Self::len(bytes)? * CHUNK {
            return Err(Broken);
        }
        let mut rest = Bytes(&bytes[8..]);
        let which = [rest.number(8)?, rest.number(8)?];
        let mut small = || u32::try_from(rest.number(8)?).map_err(|_| Broken);
        let chunks = [small()?, small()?, small()?];
        let [lines, missing] = [small()?, small()?];
        let [memory_pages, max_pages, table_len] = [small()?, small()?, small()?];
        let globals = [small()?, small()?];
        let n = small()? as usize;
        if n > rest.0.len() / 8
            || lines >= 1 << 26
            || memory_pages > max_pages
            || missing >= 1 << 20
        {
            return Err(Broken);
        }
        let system = match which {
            [0, 0] => None,
            [1, line] => Some(u32::try_from(line).map_err(|_| Broken)?),
            _ => return Err(Broken),
        };
        let facts = (0..n).map(|_| rest.number(8)).collect::<Read<_>>()?;
        Ok(Self {
            system,
            chunks,
            lines,
            missing,
            memory_pages,
            max_pages,
            table_len: table_len as u64,
            globals,
            facts,
        })
    }
    /// How many cells of a kind there are at first.
    pub fn cells(&self, kind: Kind) -> u64 {
        match kind {
            Kind::Own => self.globals[1] as u64,
            Kind::OfMemory => self.globals[0] as u64,
            Kind::Memory => self.memory_pages as u64 * 8192,
            Kind::Table => self.table_len,
        }
    }
    pub fn total(&self) -> u64 {
        self.chunks.iter().map(|n| *n as u64).sum()
    }
}

/// The whole file. `facts`: what the system has to know of the module, where it lies left out.
pub fn file(unit: &Unit, facts: &[u64]) -> Vec<u8> {
    let own = unit.first_line..unit.first_line + unit.lines.len() as u32;
    let mut lines: Vec<u8> = vec![];
    let (mut chunk, mut first, mut one) = (vec![], 0u32, vec![]);
    let mut count = 0u32;
    let mut close = |chunk: &mut Vec<u8>, first: u32, count: u32| {
        lines.extend(first.to_le_bytes());
        lines.extend(count.to_le_bytes());
        lines.append(chunk);
        lines.resize(lines.len().next_multiple_of(CHUNK), 0);
    };
    for (n, i) in (0..).zip(&unit.lines) {
        one.clear();
        pack(i, own.start + n, &own, &mut one);
        if LINES_HEAD + chunk.len() + one.len() > CHUNK {
            close(&mut chunk, first, count);
            (first, count) = (n, 0);
        }
        chunk.append(&mut one);
        count += 1;
    }
    close(&mut chunk, first, count);

    let place = unit.place();
    let of_memory = unit.of_memory as u64;
    let entries = |cell: u64| {
        unit.entries
            .iter()
            .any(|(first, n)| (*first..first + n).contains(&cell))
    };
    let mut cells: Vec<u8> = vec![];
    for kind in Kind::ALL {
        let first = kind.first(of_memory, &place);
        let end = match kind {
            Kind::Own => (unit.globals.len() - unit.of_memory) as u64,
            Kind::OfMemory => of_memory,
            Kind::Memory => unit.memory_pages as u64 * 8192,
            Kind::Table => unit.table_len,
        };
        let all = unit
            .cells()
            .filter(|(at, _)| (first..first + end).contains(at));
        let mut all = all.map(|(at, v)| (at - first, v)).peekable();
        let mut from = 0;
        while from < end {
            // Zeros before, whether they are entries, values
            let mut runs: Vec<(u32, bool, Vec<u64>)> = vec![];
            let (mut cell, mut used) = (from, CELLS_HEAD);
            while let Some((at, v)) = all.peek().copied() {
                let entry = kind == Kind::Table && entries(at);
                let joins = at == cell && runs.last().is_some_and(|r| r.1 == entry);
                used += if joins { 8 } else { 14 };
                if used > CHUNK {
                    break;
                }
                if !joins {
                    runs.push(((at - cell) as u32, entry, vec![]));
                }
                let line = if entry { own.start as u64 } else { 0 };
                runs.last_mut().unwrap().2.push(v - line);
                cell = at + 1;
                all.next();
            }
            // Up to the next one that isn't zero
            let to = all.peek().map_or(end, |(at, _)| *at);
            cells.extend([kind as u8, 0]);
            cells.extend((runs.len() as u16).to_le_bytes());
            cells.extend((from as u32).to_le_bytes());
            cells.extend((to as u32).to_le_bytes());
            for (zeros, entry, values) in runs {
                cells.extend(zeros.to_le_bytes());
                let count = values.len() as u16 | if entry { ENTRIES as u16 } else { 0 };
                cells.extend(count.to_le_bytes());
                values.iter().for_each(|v| cells.extend(v.to_le_bytes()));
            }
            cells.resize(cells.len().next_multiple_of(CHUNK), 0);
            from = to;
        }
    }
    let of_memory = of_memory as u32;
    let mut out = Head {
        system: unit.system,
        chunks: [
            0,
            (lines.len() / CHUNK) as u32,
            (cells.len() / CHUNK) as u32,
        ],
        lines: unit.lines.len() as u32,
        missing: unit.missing.len() as u32,
        memory_pages: unit.memory_pages,
        max_pages: unit.max_pages,
        table_len: unit.table_len,
        globals: [of_memory, unit.globals.len() as u32 - of_memory],
        facts: facts.to_vec(),
    }
    .write();
    out.append(&mut lines);
    out.append(&mut cells);
    out
}

/// What a run used of its programs' files, for a boundary that has nothing else of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// The chunks by each file, the system's first.
    pub used: Vec<Vec<Used>>,
    /// The lines that were read, and the cells that aren't zero at first in the chunks that were used.
    pub lines: Vec<(u32, Inst)>,
    pub cells: Vec<(u64, u64)>,
    /// The cells that other chunks speak for, from and to, in order. The run has none of them.
    pub closed: Vec<[u64; 2]>,
}

/// A chunk that a run used. Those of the head aren't named, as every check needs them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    pub chunk: u32,
    /// A bit for each line that was read, without zeros at the end. None if it is a chunk of cells.
    pub lines: Vec<u8>,
}
