//! What a run says of the files that it used ([`lower::open`]), so that who checks it needs only these chunks of them.
//!
//! - **Lines.** The verifier puts the lines that were read on the bus, with what the file has for them. A line that the list leaves out isn't there, and a run that reads it has no proof.
//! - **Cells.** A cell that the image leaves out is zero, so leaving one out says something. The chunks of a file speak for all cells that its program has at first, zero or not. Those of a chunk that isn't
//!   listed are cut out of the chain of cells, and no run can have them, whatever it says of their value.

use crate::{
    content::{self, Missing},
    known::{Cell, Of, Span},
    lower::{
        self,
        open::{Broken, Cells, Head, Lines, Listed, Used},
    },
    machine::{FIRST_GLOBAL, GLOBALS, LINE_BITS, Unit},
    modules,
};

pub use crate::content::CHUNK;

/// Why a proof isn't taken, or nothing can be said of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Content that a hash names isn't there: that is no verdict.
    Missing,
    /// The list is none of a run of these programs.
    Refused,
}
impl From<Missing> for Why {
    fn from(_: Missing) -> Self {
        Self::Missing
    }
}
/// Content under the right hash that is no file: whoever made the hash didn't lower a module.
impl From<Broken> for Why {
    fn from(_: Broken) -> Self {
        Self::Refused
    }
}

/// The spaces of the module in place `n` that the chunks of its file speak for, as the module in place 0 has them: those that are its own ([`modules::spans`]), and its globals, which lie in spaces that every
/// place has.
pub(crate) fn extents(unit: &Unit, n: u64) -> Vec<Span> {
    let mut all = modules::spans(unit, n);
    if n > 0 {
        let first = GLOBALS + (unit.first_global + FIRST_GLOBAL) as u64;
        let [own, end] = [unit.of_memory, unit.globals.len()].map(|i| first + i as u64);
        for (first, end, of) in [(first, own, Of::Memory), (own, end, Of::Owner)] {
            if first < end {
                all.push(Span { first, end, of: Some(of) });
            }
        }
    }
    all
}
/// Where it is in the module's place: its first cell, and the one after its last.
fn placed(space: &Span, n: u64) -> [u64; 2] {
    let [before, end] = space.ends(n);
    [before + 1, end]
}

/// A file of which some chunks are there: all of the head, and those that a run used.
pub struct Opened<'a> {
    pub head: Head,
    chunks: Vec<(&'a [u8], &'a Used)>,
}

/// So many bytes come before the chunks of each file: how many chunks it has.
const COUNT: usize = 4;

/// The chunks that a check of this list needs, in order: the head, and what there is of the others.
fn wanted(head: usize, total: u32, used: &[Used]) -> Vec<u32> {
    let head = head as u32;
    let others = used
        .iter()
        .map(|u| u.chunk)
        .filter(|c| (head..total).contains(c));
    (0..head).chain(others).collect()
}

/// What [`Opened::check`] takes of a whole file.
pub fn supply(file: &[u8], used: &[Used]) -> Vec<u8> {
    let total = (file.len() / CHUNK) as u32;
    let mut out = total.to_le_bytes().to_vec();
    out.extend(content::supply(
        file,
        &wanted(Head::len(file).expect("a file"), total, used),
    ));
    out
}

impl<'a> Opened<'a> {
    /// `supplied`: what whoever has the file gives of it. It is taken away from there.
    pub fn check(hash: &[u8; 32], used: &'a [Used], supplied: &mut &'a [u8]) -> Result<Self, Why> {
        if !used.is_sorted_by(|a, b| a.chunk < b.chunk) {
            return Err(Why::Refused);
        }
        let (total, mut rest) = supplied.split_at_checked(COUNT).ok_or(Missing)?;
        let total = u32::from_le_bytes(total.try_into().unwrap());
        // Nothing of it is known yet. If the head has another length, then the hash doesn't fit either
        let head = Head::len(rest).map_err(|_| Missing)?;
        let wanted = wanted(head, total, used);
        let chunks = content::check(hash, total, &wanted, &mut rest)?;
        *supplied = rest;
        let (first, chunks) = chunks.split_at_checked(head).ok_or(Why::Refused)?;
        let read = Head::read(&first.concat())?;
        // The hash doesn't bind the count where the end of the file isn't asked for, and the head, which it does, says it. A wrong one is the supplier's and says nothing of the list
        if read.total() != total as u64 {
            return Err(Why::Missing);
        }
        if chunks.len() != used.len() {
            // The list names the head, or what there isn't
            return Err(Why::Refused);
        }
        let head = read;
        Ok(Self {
            head,
            chunks: chunks.iter().copied().zip(used).collect(),
        })
    }

    /// The same of a file that is there.
    pub fn of(file: &'a [u8], used: &'a [Used]) -> Result<Self, Broken> {
        let head = Head::read(file.get(..Head::len(file)? * CHUNK).ok_or(Broken)?)?;
        let chunk = |u: &'a Used| Some((file.get(u.chunk as usize * CHUNK..)?.get(..CHUNK)?, u));
        let chunks = used
            .iter()
            .map(chunk)
            .collect::<Option<_>>()
            .ok_or(Broken)?;
        Ok(Self { head, chunks })
    }

    /// What this says of the module in place `n`.
    fn put(&self, n: u64, to: &mut Listed, closed: &mut Vec<[u64; 2]>) -> Result<(), Broken> {
        let [head, lines, _] = self.head.chunks;
        let spaces = extents(&lower::outline(&self.head, n), n);
        let mut open: Vec<[u64; 2]> = vec![];
        for (chunk, used) in &self.chunks {
            if (head..head + lines).contains(&used.chunk) {
                let chunk = Lines::read(chunk)?;
                let count = chunk.count as usize;
                let bit = |i: usize| used.lines.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1);
                // One list for what was read: some bit, none too many, and no zeros at the end
                if used.lines.last().is_none_or(|b| *b == 0)
                    || (count..used.lines.len() * 8).any(bit)
                {
                    return Err(Broken);
                }
                for (i, line) in chunk.at(n << LINE_BITS).enumerate() {
                    let line = line?;
                    if bit(i) {
                        to.lines.push(line);
                    }
                }
            } else {
                let chunk = Cells::read(chunk)?;
                let space = spaces.get(chunk.space).ok_or(Broken)?;
                if !used.lines.is_empty() || chunk.to as u64 > space.end - space.first {
                    return Err(Broken);
                }
                let [first, _] = placed(space, n);
                open.push([chunk.from, chunk.to].map(|at| first + at as u64));
                for v in chunk.values()? {
                    let cell = Cell { at: space.first + v.at, value: v.value, of: space.of, entry: v.entry };
                    let [at, value] = cell.in_place(n);
                    to.cells.push((at, value));
                }
            }
        }
        open.sort_unstable();
        for space in &spaces {
            let [first, end] = placed(space, n);
            let mut from = first;
            for [start, to] in open.iter().filter(|[start, _]| (first..end).contains(start)) {
                closed.push([from, *start]);
                from = *to;
            }
            closed.push([from, end]);
        }
        Ok(())
    }
}

/// What the list of a run says, by the files and the place of each. A list that isn't in its one form is refused.
pub fn listed(files: &[(Opened, u64)], used: Vec<Vec<Used>>) -> Result<Listed, Broken> {
    let mut all = Listed::default();
    let mut closed = vec![];
    for (file, n) in files {
        file.put(*n, &mut all, &mut closed)?;
    }
    closed.retain(|[from, to]| from < to);
    closed.sort_unstable();
    for [from, to] in closed {
        match all.closed.last_mut() {
            Some(last) if last[1] == from => last[1] = to,
            _ => all.closed.push([from, to]),
        }
    }
    // The chain before such a cell ends with what the one after it begins with. So the two are one, which can have the cell
    if all.closed.iter().any(|[from, to]| to - from == 1) {
        return Err(Broken);
    }
    all.used = used;
    Ok(all)
}

/// The chunks of a file that a run used, of the module in place `n`: `read` says which lines, and `touched` has the cells in order.
pub fn chunks_of(
    file: &[u8],
    n: u64,
    read: impl Fn(u64) -> bool,
    touched: &[u64],
) -> Vec<Used> {
    let head = Head::read(&file[..Head::len(file).unwrap() * CHUNK]).unwrap();
    let spaces = extents(&lower::outline(&head, n), n);
    let [first, lines, _] = head.chunks;
    let mut all = vec![];
    for (number, chunk) in (0..).zip(file.chunks(CHUNK)).skip(first as usize) {
        if number < first + lines {
            let chunk = Lines::read(chunk).unwrap();
            let mut bits = vec![0; (chunk.count as usize).div_ceil(8)];
            for i in (0..chunk.count as usize)
                .filter(|i| read((n << LINE_BITS) + chunk.first as u64 + *i as u64))
            {
                bits[i / 8] |= 1 << (i % 8);
            }
            while bits.last() == Some(&0) {
                bits.pop();
            }
            if !bits.is_empty() {
                all.push(Used {
                    chunk: number,
                    lines: bits,
                });
            }
        } else {
            let chunk = Cells::read(chunk).unwrap();
            let [first, _] = placed(&spaces[chunk.space], n);
            let [from, to] = [chunk.from, chunk.to].map(|at| first + at as u64);
            let at = touched.partition_point(|c| *c < from);
            // One that speaks for a single cell can't be left out
            if touched.get(at).is_some_and(|c| *c < to) || to - from == 1 {
                all.push(Used {
                    chunk: number,
                    lines: vec![],
                });
            }
        }
    }
    all
}

/// The part of a proof that says it: for each file how many chunks, then for each how many further it is than the one before, and how many bytes and which for its lines.
pub fn write(used: &[Vec<Used>]) -> Vec<u8> {
    let mut out = vec![];
    let mut number = |mut n: u32, bytes: &[u8]| {
        while n > 0x7f {
            out.push(n as u8 | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend(bytes);
    };
    for file in used {
        number(file.len() as u32, &[]);
        let mut next = 0;
        for u in file {
            number(u.chunk - next, &[]);
            number(u.lines.len() as u32, &u.lines);
            next = u.chunk + 1;
        }
    }
    out
}
/// So many files' lists, if these are all the bytes of what [`write`] gives.
pub fn read(bytes: &[u8], files: usize) -> Option<Vec<Vec<Used>>> {
    fn number(rest: &mut &[u8]) -> Option<u32> {
        let mut n = 0;
        for i in 0..5 {
            let (b, tail) = rest.split_first()?;
            *rest = tail;
            n |= ((*b & 0x7f) as u64) << (7 * i);
            if b & 0x80 == 0 {
                // Written in one way only
                return if i > 0 && *b == 0 {
                    None
                } else {
                    n.try_into().ok()
                };
            }
        }
        None
    }
    let rest = &mut &bytes[..];
    let mut all = vec![];
    for _ in 0..files {
        let mut file = vec![];
        let mut next = 0u32;
        for _ in 0..number(rest)? {
            let chunk = next.checked_add(number(rest)?)?;
            next = chunk.checked_add(1)?;
            let bytes = number(rest)? as usize;
            let (lines, tail) = rest.split_at_checked(bytes)?;
            *rest = tail;
            file.push(Used {
                chunk,
                lines: lines.to_vec(),
            });
        }
        all.push(file);
    }
    rest.is_empty().then_some(all)
}
