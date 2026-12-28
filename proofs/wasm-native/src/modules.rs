//! What a check has of a program. Every module that all may know is in the tables of `known`, by a root of its own, and what is left is the same for all programs of a kind: where a run begins, how many modules
//! it knows, and the spaces that go by a module's place.

use crate::{
    Error,
    bus::Boundary,
    known::{self, Cell, Module, Of, Span},
    lower::open::Listed,
    lower::program::{FACTS_CELLS, LINKED, LINKED_ROOM, MEMORY_ROOM, MOST_MODULES, SYSTEM_MEMORY, WHERE_CELLS, memory_of, tables_of},
    machine::{
        ALONE, FIRST_GLOBAL, GLOBALS, GUEST_GLOBALS, GUEST_LINES, GUEST_ROOM, GUEST_STACK, MEMORY, MEMORY_MASK, NUMBERS, OWNER, OWNER_MASK, PLACE, Program, REGION, REGIONS, SLOTS, START, Shown,
        Space, Unit, WINDOW, tag,
    },
    sizes::Kind,
    wide::Root,
};

/// From one cell to another, exclusive, that are there at first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub end: u64,
    /// Whether only the file of a hidden program says where it ends.
    pub by_file: bool,
}

/// A module as its tables have it, numbered as the module in place 0.
pub struct Parts {
    pub lines: Vec<[u64; 6]>,
    pub cells: Vec<Cell>,
    pub spans: Vec<Span>,
}
impl Parts {
    /// `n`: the place that the unit was lowered for, and that `facts` are said of. The one in place 0 is there once in a run, so nothing of it has a number.
    fn of(unit: Option<&Unit>, n: u64, facts: impl Iterator<Item = (u64, u64)>, facts_of: Option<Of>) -> Self {
        // To put a number in and to take it out is the same
        let own = |at, value, of: Option<Of>, entry| {
            let of = of.filter(|_| n > 0);
            let [at, value] = Cell { at, value, of, entry }.in_place(n);
            Cell { at, value, of, entry }
        };
        let mut cells: Vec<Cell> = facts.map(|(at, v)| own(at, v, facts_of, false)).collect();
        let Some(u) = unit else {
            return Self { lines: vec![], cells, spans: vec![] };
        };
        let first = GLOBALS + (u.first_global + FIRST_GLOBAL) as u64;
        for (i, v) in u.globals.iter().enumerate().filter(|(_, v)| **v != 0) {
            let (of, mask) = if i < u.of_memory { (Of::Memory, MEMORY_MASK) } else { (Of::Owner, OWNER_MASK) };
            cells.push(own(first + (u.who & mask) + i as u64, *v, Some(of), false));
        }
        for (at, v) in &u.image {
            let of = (*at < Space::Sites.first_cell()).then_some(Of::Window);
            // The upper half of its tables says where functions are
            let entry = n > 0 && (tables_of(u.who) + WHERE_CELLS..tables_of(u.who) + (1 << REGION)).contains(at);
            cells.push(own(*at, *v, of, entry));
        }
        let lines = (0..).zip(&u.lines).map(|(line, i)| i.tuple(line, 0)[..6].try_into().expect("six words"));
        Self {
            lines: lines.collect(),
            cells,
            spans: spans(u, n),
        }
    }
}

/// The spaces of a module whose ends only it knows, in place 0.
pub(crate) fn spans(u: &Unit, n: u64) -> Vec<Span> {
    let mut all = vec![];
    let mut span = |first: u64, cells: u64, of: Option<Of>| {
        // None is empty: it would be a link that opens nothing
        if cells > 0 {
            all.push(Span { first, end: first + cells, of });
        }
    };
    let window = (n > 0).then_some(Of::Window);
    if n == 0 {
        // From the first of all frames on, whichever this module begins with: there a program leaves where it was
        span(SLOTS, u.stack.1, None);
        span(GLOBALS, FIRST_GLOBAL as u64 + u.globals.len() as u64, None);
    }
    let (memory, tables) = match (u.own, u.system) {
        (true, Some(_)) => (SYSTEM_MEMORY >> 3, Space::OwnTable.first_cell()),
        (true, None) => (Space::OwnMemory.first_cell(), Space::OwnTable.first_cell()),
        _ => (memory_of(0), tables_of(0)),
    };
    span(memory, u.memory_pages as u64 * 8192, window);
    for half in [0, WHERE_CELLS] {
        span(tables + half, u.table_len, window);
        if u.links.is_some() {
            span(tables + half + LINKED, LINKED_ROOM, window);
        }
    }
    let sites = Space::Sites.first_cell();
    if u.image.iter().any(|(at, _)| *at >= sites) {
        span(sites, crate::lower::slices::sites::ALL, None);
    }
    all
}

/// The modules of a program that all may know, each with its place: what closes the run comes first, or the program itself where nothing does.
pub fn parts(program: &Program) -> Vec<(u64, Parts)> {
    let first = Space::Facts.first_cell();
    let system = program.first.system.is_some();
    // Beside the system the facts of a module are where its place is, and before them is only how many there are. Without it there is one module that they can be about
    let facts = |n: u64| {
        let of = move |at: u64| if system { (at - first) / FACTS_CELLS } else { 1 };
        program.facts.iter().copied().filter(move |(at, _)| of(*at) == n)
    };
    let kind = system.then_some(Of::Facts);
    let mut all = vec![(0, Parts::of(Some(&program.first), 0, std::iter::empty(), None))];
    if program.hidden {
        return all;
    }
    let number = |u: &Unit| (u.who & OWNER_MASK) >> OWNER;
    let units = || program.guest.iter().chain(&program.others);
    for n in 1..=places(program) {
        // One without lines only has facts
        let unit = units().find(|u| number(u) == n);
        all.push((n, Parts::of(unit, n, facts(n), kind)));
    }
    all
}
/// The module in place `n`, by itself.
pub fn one(unit: Option<&Unit>, n: u64, facts: &[(u64, u64)], system: bool) -> Parts {
    let own = |at: u64| !system || (at - Space::Facts.first_cell()) / FACTS_CELLS == n;
    let facts = facts.iter().copied().filter(|(at, _)| own(*at));
    Parts::of(unit, n, facts, system.then_some(Of::Facts))
}
/// How many modules a run knows besides what closes it.
fn places(program: &Program) -> u64 {
    match program.first.system {
        Some(_) => program.facts.first().map_or(0, |(_, n)| *n),
        None => program.guest.is_some() as u64,
    }
}

/// The same ranges without the cells that `closed` names, each from one to the one after the last, in order and apart from each other. A space that was empty to begin
/// with stays: its chain begins all the same, and its file ends it.
pub(crate) fn open(ranges: impl IntoIterator<Item = Range>, closed: &[[u64; 2]]) -> Vec<Range> {
    let mut all = vec![];
    for s in ranges {
        if s.start >= s.end {
            all.push(s);
            continue;
        }
        let mut open = |start: u64, end: u64| {
            if start < end {
                all.push(Range { start, end, ..s });
            }
        };
        let mut start = s.start;
        let first = closed.partition_point(|[_, to]| *to <= start);
        for [from, to] in closed[first..].iter().take_while(|[from, _]| *from < s.end) {
            open(start, *from);
            start = *to;
        }
        open(start, s.end);
    }
    all
}

/// Whose runs they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Those of a module that nothing closes.
    Own,
    /// Those of a module of ours that only shows something.
    Closing,
    /// Of a program, with what closes its runs.
    Program,
    /// The same if the program is hidden.
    Hidden,
    /// Of a program beside the system, which knows so many modules.
    System(u64),
}

/// What a boundary goes by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outline {
    pub whose: Whose,
    /// The line and the frame with which a run begins.
    pub begins: [u64; 2],
    /// The rows of each module's tables, as powers of two, by the place that it has.
    pub modules: Vec<[usize; 2]>,
}
impl Outline {
    pub fn of(program: &Program) -> Self {
        Self::with(program, &parts(program))
    }
    pub(crate) fn with(program: &Program, parts: &[(u64, Parts)]) -> Self {
        let rows = |p: &Parts| known::log_rows([p.lines.len(), p.cells.len(), p.spans.len()]);
        let first = &program.first;
        let whose = match first.system {
            Some(_) => Whose::System(places(program)),
            None if program.hidden => Whose::Hidden,
            None if program.guest.is_some() => Whose::Program,
            None if first.own => Whose::Closing,
            None => Whose::Own,
        };
        let begins = match whose {
            Whose::Program | Whose::Hidden => [GUEST_LINES, ALONE | GUEST_STACK.0],
            _ => [first.system.map_or(first.first_line(), u64::from), first.first_frame()],
        };
        Self {
            whose,
            begins,
            modules: parts.iter().map(|(_, p)| rows(p)).collect(),
        }
    }

    pub fn kind(&self) -> Kind {
        match self.whose {
            Whose::Hidden => Kind::Hidden,
            Whose::Program => Kind::Known,
            Whose::System(_) => Kind::Beside,
            Whose::Own | Whose::Closing => Kind::Translation,
        }
    }

    /// The regions of each kind between which all births lie: the last one that has something at first, and the last of all, which the system bears when there will be no more. As those of one kind all lie before
    /// those of the next, no line goes from one kind to another: as many end before a gap as have begun there.
    pub fn lineages(&self) -> [[u64; 2]; REGIONS.len()] {
        let least = match self.whose {
            Whose::System(places) => places,
            _ => 1,
        };
        REGIONS.map(|(first, bit)| [least, NUMBERS - 1].map(|n| first ^ n << bit))
    }

    /// The cells of memory that aren't there at first, for every module that has some. Only pages that weren't there are ever added, and the program's lines compare with the most that it may have, whatever this
    /// says. That of a hidden program ends where its file says.
    pub fn grown(&self) -> Option<Range> {
        let first = match self.whose {
            Whose::Closing | Whose::Hidden => return None,
            Whose::Own => memory_of(0),
            Whose::Program | Whose::System(_) => memory_of(ALONE),
        };
        Some(Range {
            start: first,
            end: memory_of(0) + (NUMBERS << (WINDOW + 1 - 3)),
            by_file: false,
        })
    }

    /// The spaces that no module has under its root: those that go by a place alone, and those that are the same for all.
    pub fn spaces(&self) -> Vec<Range> {
        let mut all = vec![];
        let mut span = |start: u64, cells: u64, by_file: bool| all.push(Range { start, end: start + cells, by_file });
        let most = 1 << 32;
        for s in [Space::Stdin, Space::Args, Space::Stdout, Space::Stderr] {
            span(s.first_cell(), most, false);
        }
        if self.whose == Whose::Own {
            return all;
        }
        span(Space::Facts.first_cell(), FACTS_CELLS * (MOST_MODULES as u64 + 1), false);
        span(Space::Border.first_cell(), 1 << 20, false);
        span(Space::Request.first_cell(), most, false);
        span(GLOBALS + GUEST_GLOBALS as u64, GUEST_ROOM as u64, false);
        // Those of a program, though there may be none
        let places = match self.whose {
            Whose::System(places) => places.max(1),
            _ => 1,
        };
        for n in 1..=places {
            // Its slots end where no slot can be, at the next owner's
            let (from, _) = GUEST_STACK;
            span(SLOTS + (n << OWNER) + from, (1 << PLACE) - from, false);
            for (whose, room) in [(n << OWNER, GUEST_ROOM as u64), (n << MEMORY, MEMORY_ROOM)] {
                span(GLOBALS + whose + GUEST_GLOBALS as u64, room, false);
            }
        }
        if self.whose == Whose::Hidden {
            for first in hidden_spaces() {
                span(first, 0, true);
            }
        }
        all
    }

    /// What the verifier puts on the bus for a run that shows this.
    pub fn boundary(&self, shown: &Shown) -> Boundary {
        let mut b = self.without_modules(shown, &[]);
        for (n, rows) in (0..).zip(&self.modules) {
            let [first, last] = known::ends(*rows, n);
            b.push.push(first);
            b.pull.push(last);
        }
        b
    }
    /// `closed`: cells that no space of the run has ([`open`]).
    fn without_modules(&self, shown: &Shown, closed: &[[u64; 2]]) -> Boundary {
        let mut b = Boundary::default();
        let [line, frame] = self.begins;
        b.push.push((tag::STATE, vec![line, frame, START]));
        b.pull.push((tag::END, vec![]));
        let mut told = vec![];
        match self.whose {
            Whose::System(places) => {
                for [first, last] in self.lineages() {
                    b.push.push((tag::LINEAGE, vec![first]));
                    b.pull.push((tag::LINEAGE, vec![last]));
                }
                told.push((Space::Facts.first_cell(), places));
            }
            Whose::Hidden => told = crate::lower::facts(None),
            _ => (),
        }
        for s in open(self.spaces(), closed) {
            b.push.push((tag::CHAIN, vec![s.start - 1, 0, 0]));
            if !s.by_file {
                b.pull.push((tag::CHAIN, vec![s.end, 0, 0]));
            }
        }
        if let Some(s) = self.grown() {
            b.push.push((tag::CHAIN, vec![s.start - 1, 0, 1]));
            b.pull.push((tag::CHAIN, vec![s.end, 0, 1]));
        }
        b.push.extend(told.into_iter().map(|(at, v)| (tag::IMAGE, vec![at, v])));
        b.pull.extend(shown.values.iter().map(|(k, v)| (tag::SHOWN, vec![*k, *v])));
        b
    }
}
/// Where those spaces of a hidden program begin whose ends its file says: its memory, its tables, and the file.
pub(crate) fn hidden_spaces() -> [u64; 5] {
    let tables = tables_of(ALONE);
    [memory_of(ALONE), tables, tables + WHERE_CELLS, Space::Lines.first_cell(), Space::Image.first_cell()]
}

/// The boundary where the modules' tables are left out: the lines that this run reads, and all first cells and ends of spaces, are on the bus themselves. For whoever looks at a run without a proof.
pub(crate) fn in_full(program: &Program, read: &[u64], shown: &Shown) -> Boundary {
    let parts = parts(program);
    let mut b = Outline::with(program, &parts).without_modules(shown, &[]);
    let read: std::collections::BTreeSet<u64> = read.iter().copied().collect();
    for (n, p) in &parts {
        for line in read.iter().filter(|line| *line >> known::LINE_BITS == *n) {
            let own = (line & ((1 << known::LINE_BITS) - 1)) as usize;
            // The others would be given and taken back as they are
            let Some(words) = p.lines.get(own) else { continue };
            let tuple = |reads| (tag::ROM, [&[*line][..], &words[1..], &[reads]].concat());
            b.push.push(tuple(0));
            b.pull.push(tuple(crate::machine::TAKEN));
        }
        b.push.extend(p.cells.iter().map(|c| (tag::IMAGE, c.in_place(*n).to_vec())));
        for [before, end] in p.spans.iter().map(|s| s.ends(*n)) {
            b.push.push((tag::CHAIN, vec![before, 0, 0]));
            b.pull.push((tag::CHAIN, vec![end, 0, 0]));
        }
    }
    b
}

/// The boundary of a run that names what it used of its programs' files (`opened`). No module has tables: the lines that it read and the first cells that it was shown are on the bus themselves, and no space has
/// the cells for which chunks speak that it didn't name. All else goes by what the heads of the files say, which `program` has.
pub(crate) fn listed(program: &Program, listed: &Listed, shown: &Shown) -> Boundary {
    let parts = parts(program);
    let mut b = Outline::with(program, &parts).without_modules(shown, &listed.closed);
    for (line, i) in &listed.lines {
        b.push.push((tag::ROM, i.tuple(*line, 0)));
        b.pull.push((tag::ROM, i.tuple(*line, crate::machine::TAKEN)));
    }
    // How many modules there are is said already
    let first = Space::Facts.first_cell();
    let mut facts: Vec<(u64, u64)> = program.facts.iter().copied().filter(|(at, _)| *at != first).collect();
    facts.sort_unstable();
    b.push.extend(listed.cells.iter().chain(&facts).map(|(at, v)| (tag::IMAGE, vec![*at, *v])));
    let own = parts.iter().flat_map(|(n, p)| p.spans.iter().map(|s| s.ends(*n)));
    for s in open(own.map(|[before, end]| Range { start: before + 1, end, by_file: false }), &listed.closed) {
        b.push.push((tag::CHAIN, vec![s.start - 1, 0, 0]));
        b.pull.push((tag::CHAIN, vec![s.end, 0, 0]));
    }
    b
}

/// The tables of all modules of a program, for whoever proves its runs.
pub struct Modules(pub Vec<Module>);
impl Modules {
    pub fn of(program: &Program) -> Result<(Outline, Self), Error> {
        let parts = parts(program);
        let outline = Outline::with(program, &parts);
        let all = parts.iter().map(|(_, p)| Module::new(&p.lines, &p.cells, &p.spans));
        Ok((outline, Self(all.collect::<Result<_, _>>()?)))
    }
    /// The same with those from place 1 on in tables of these sizes, so that programs with other modules have the same outline.
    pub fn within(program: &Program, sizes: &[[usize; 2]]) -> Result<(Outline, Self), Error> {
        let parts = parts(program);
        if parts.len() != sizes.len() + 1 {
            return Err(format!("a run that knows {} modules, and places for {}", parts.len() - 1, sizes.len()).into());
        }
        let mut outline = Outline::with(program, &parts);
        outline.modules.splice(1.., sizes.iter().copied());
        let all = parts.iter().zip(&outline.modules).map(|((_, p), rows)| Module::within(&p.lines, &p.cells, &p.spans, *rows));
        let all = all.collect::<Result<_, _>>()?;
        Ok((outline, Self(all)))
    }
}

/// A module as a check has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rooted {
    pub log_rows: [usize; 2],
    pub root: Root,
}
impl Rooted {
    pub fn of(parts: Parts, log_inverse_rate: usize) -> Result<Self, Error> {
        let rows = known::log_rows([parts.lines.len(), parts.cells.len(), parts.spans.len()]);
        Self::within(parts, rows, log_inverse_rate)
    }
    /// The same in tables of this size.
    pub fn within(parts: Parts, log_rows: [usize; 2], log_inverse_rate: usize) -> Result<Self, Error> {
        let module = Module::within(&parts.lines, &parts.cells, &parts.spans, log_rows)?;
        drop(parts);
        Ok(Self {
            log_rows: module.log_rows,
            root: module.root(log_inverse_rate),
        })
    }
}

/// All that a check goes by: the outline, and the root of each module at one rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub outline: Outline,
    pub roots: Vec<Root>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_space_stays_and_a_closed_one_goes() {
        let range = |start, end, by_file| Range { start, end, by_file };
        let of = |closed: &[[u64; 2]]| {
            let spaces = [range(4, 4, true), range(10, 12, false)];
            open(spaces, closed).iter().map(|r| (r.start, r.end, r.by_file)).collect::<Vec<_>>()
        };
        assert_eq!(of(&[]), [(4, 4, true), (10, 12, false)]);
        assert_eq!(of(&[[10, 12]]), [(4, 4, true)]);
        assert_eq!(of(&[[11, 12]]), [(4, 4, true), (10, 11, false)]);
    }
}
