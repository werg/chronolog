//! By which powers somebody has a word at a place (docs/POWERS.md §2.1): lines that begin with one that was given, each other one lent by who has it by the one
//! before. What a line comes to says `chronolog_grants`.
//!
//! They are worked out in rounds over how many loans a line has, from none: each round follows all lines of a lender by one loan. So what rests on nothing but
//! itself isn't there, and what there is is the least set (`Solve` in specs/tla/PowersModel.tla). Of two lines that end in the same power, one that can do nothing
//! that the other can't is left out. A line that names a power twice is always such a one, so nobody has to look for it.
//!
//! No rule is asked here: whether a loan lives goes by powers alone, and rules look at the lines that come out (`may.rs`).
use crate::may::{Has, Reach};
use crate::rows::*;
use crate::small::{sort_by, Map, Set};
use crate::state::Side;
use alloc::{rc::Rc, vec::Vec};
use chronolog_grants::{self as grants, Line, Link, MAX_LOANS};
use core::cmp::Reverse;

/// So many lines are kept of one power and number of loans, and of one lender for a loan of all that they have, where lines differ by their laws (`Sought::laws`) or conditions.
pub const MAX_LINES: usize = 64;
#[cfg(test)]
std::thread_local! {
    /// How many lines were made longer by a loan, and how often somebody's lines were worked out: what either costs, for the tests.
    pub static WORK: core::cell::Cell<(usize, usize)> = const { core::cell::Cell::new((0, 0)) };
}
/// In place of a power's id: what everybody has for themselves.
const NO_POWER: Id = [0; 32];

/// Which conditions a line may have to count (`Power::only`), narrowings and counts of uses alike.
#[derive(Clone, Copy)]
pub enum Narrowed<'a> {
    /// Those of the kinds that whoever asks reads. Whoever takes the uses reads `COUNTED`.
    Read(&'a [Vec<u8>]),
    /// Those that what is given has too.
    Kept(&'a [Rc<Narrowing>]),
    /// Whatever they are: it goes on along the line, or is compared by whoever asks.
    Any,
}
impl Narrowed<'_> {
    /// Nobody reads any kind: a line with conditions doesn't count.
    pub const NONE: Self = Narrowed::Read(&[]);
    fn takes(&self, p: &Power) -> bool {
        p.only.iter().all(|n| match self {
            Narrowed::Read(kinds) => kinds.contains(&n.of),
            Narrowed::Kept(these) => these.contains(n),
            Narrowed::Any => true,
        })
    }
}

/// What a line is looked for.
#[derive(Clone, Copy)]
pub struct Sought<'a> {
    pub word: Word,
    pub at: &'a [u8],
    /// Of `EVERY`: what may be left out of it.
    pub but: &'a [Word],
    /// Each power has to say the word by its name. So it is with the names of acts, which are no part of `*`.
    pub named: bool,
    /// The laws of lines are told, and keep them apart. Without it they say nothing of any.
    pub laws: bool,
    /// Lines on which this one lent something are kept apart too.
    pub through: Option<&'a Who>,
    pub only: Narrowed<'a>,
}
impl<'a> Sought<'a> {
    pub fn of(word: Word, at: &'a [u8]) -> Self {
        Sought { word, at, but: &[], named: false, laws: false, through: None, only: Narrowed::NONE }
    }
    fn is_had_by(&self, p: &Power) -> bool {
        (if self.named { p.names(self.word) } else { p.gives(self.word) })
            && above(&p.place, self.at)
            && self.only.takes(p)
            && (self.word != EVERY || p.but_apps.iter().all(|w| self.but.contains(w)))
    }
}

/// A line that ends with somebody who has the word by it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Chain {
    pub line: Line,
    /// Where its first power was given: the place of `line.first`.
    pub first: Vec<u8>,
    /// Its powers, from the one that was given. None: it is what everybody has for themselves.
    pub links: Vec<Id>,
    /// Who lent, the first of them in front.
    pub lenders: Vec<Who>,
    pub laws: Vec<Id>,
    /// The conditions of all its powers, each once: it lets do what all of them let.
    pub only: Vec<Rc<Narrowing>>,
    /// Its last power says the word itself, and not only by `*`.
    named: bool,
    /// The set by which they have the last power, or 0: it names them.
    pub via: u32,
    /// The tied loan by which they are in that set (`Has::tie`).
    tie: Id,
}
impl Chain {
    pub fn last(&self) -> Id {
        self.links.last().copied().unwrap_or(NO_POWER)
    }
    /// What whoever is let in by a tied line hangs on: its last loan, or if nothing was lent on it the one that let in whoever has it.
    pub fn tie(&self) -> Id {
        if self.line.loans == 0 && self.line.tied { self.tie } else { self.last() }
    }
    /// Whether something is used up by it.
    fn is_counted(&self) -> bool {
        self.only.iter().any(|n| n.of == COUNTED)
    }
    /// Which one is used if several do: those that count no uses first, given before lent, untied before tied, with fewer loans, for longer, then by the ids.
    #[allow(clippy::type_complexity)] // an order, field by field
    pub fn rank(&self) -> (bool, bool, bool, u8, Reverse<i64>, Reverse<u8>, bool, Depth, &[Id]) {
        let l = &self.line;
        (self.is_counted(), l.loans > 0, l.tied, l.loans, Reverse(l.until), Reverse(l.left), !l.governs, l.first, &self.links[..])
    }
    fn link(h: &Has) -> Link {
        let p = &h.power;
        Link { until: h.until, lends: p.lends, governs: p.governs(), tied: h.tie != NO_TIE || p.loan.as_ref().is_some_and(|l| l.tied) }
    }
    fn given(h: &Has, s: &Sought) -> Chain {
        let p = &h.power;
        Chain {
            line: grants::given(depth(&p.place), Chain::link(h)),
            first: p.place.clone(),
            links: Vec::from([h.id]),
            lenders: Vec::new(),
            laws: if s.laws { p.laws.clone() } else { Vec::new() },
            only: p.only.clone(),
            named: p.names(s.word),
            via: h.via,
            tie: h.tie,
        }
    }
    /// A device of one's own person is made by nobody's leave (`DEVICE`), with a keyring of theirs too.
    fn own() -> Chain {
        let line = grants::given(depth(ROOT), Link { until: NEVER, lends: grants::ANY, governs: false, tied: false });
        Chain { line, first: ROOT.to_vec(), links: Vec::new(), lenders: Vec::new(), laws: Vec::new(), only: Vec::new(), named: true, via: 0, tie: NO_TIE }
    }
    fn lent(&self, h: &Has, lender: &Who, s: &Sought) -> Option<Chain> {
        #[cfg(test)]
        WORK.with(|w| w.set((w.get().0 + 1, w.get().1)));
        let line = grants::lent(self.line, Chain::link(h))?;
        let mut laws = self.laws.clone();
        if s.laws {
            laws.extend(h.power.laws.iter());
            laws = Set::from(laws).into_vec()
        }
        let mut only = self.only.clone();
        if !h.power.only.is_empty() {
            only.extend(h.power.only.iter().cloned());
            only = Set::from(only).into_vec()
        }
        let mut links = self.links.clone();
        links.push(h.id);
        let mut lenders = self.lenders.clone();
        lenders.push(lender.clone());
        Some(Chain { line, first: self.first.clone(), links, lenders, laws, only, named: h.power.names(s.word), via: h.via, tie: h.tie })
    }
    fn is_through(&self, s: &Sought) -> bool {
        s.through.is_some_and(|who| self.lenders.contains(who))
    }
    /// By which those come first that are left out last, where there are too many.
    #[allow(clippy::type_complexity)] // an order, field by field
    fn order(&self) -> (Reverse<i64>, usize, usize, (bool, bool, bool, u8, Reverse<i64>, Reverse<u8>, bool, Depth, &[Id])) {
        // Those that last longest first, or lines that have lapsed would crowd out one that hasn't
        (Reverse(self.line.until), self.only.len(), self.laws.len(), self.rank())
    }
    /// Whether there may be no end of such lines: laws or conditions keep them apart.
    fn is_apart(&self, s: &Sought) -> bool {
        s.laws || !self.only.is_empty()
    }
    /// Whether `o` says nothing beside this one, where both end in the same power or are followed by the same loan.
    fn beats(&self, o: &Chain, s: &Sought) -> bool {
        self.laws == o.laws && self.only.iter().all(|n| o.only.contains(n)) && self.is_through(s) == o.is_through(s) && grants::at_least(self.line, o.line)
    }
}

/// Whether of some last power there are as many lines as are kept apart, so that some may be missing.
pub fn is_full(lines: &[Chain]) -> bool {
    lines.iter().any(|c| lines.iter().filter(|o| o.last() == c.last()).count() >= MAX_LINES)
}

/// Of somebody's lines those that say something where all of them are followed by one loan, in whatever powers they end: then that loan is the last of each, and what a line
/// can't do that another can it can't do after it either (`grants::at_least`). So somebody with a thousand powers who lent a thousand times by all that they have makes no
/// million lines: what is left differs by where it was given, its end, and how far it goes. At most `MAX_LINES` where laws or conditions keep them apart. By the same order as in `best`.
fn of_all<'c>(lines: &'c [Chain], s: &Sought) -> Vec<&'c Chain> {
    let mut all: Vec<&Chain> = lines.iter().collect();
    sort_by(&mut all, |a, b| a.order().cmp(&b.order()));
    let mut out: Vec<&Chain> = Vec::new();
    for c in all {
        if (!c.is_apart(s) || out.len() < MAX_LINES) && !out.iter().any(|o| o.beats(c, s)) {
            out.push(c)
        }
    }
    out
}

/// Somebody on the way: what they have the word by, and the lines of the last round.
struct Node {
    holds: Vec<Has>,
    lines: Vec<Chain>,
}
impl Node {
    fn of(side: &Side, r: &Reach, s: &Sought) -> Node {
        if r.gone || lacks(r, s.word) {
            return Node { holds: Vec::new(), lines: Vec::new() };
        }
        let mine = |h: &&Has| {
            s.is_had_by(&h.power)
                && (r.only.is_empty() || r.only.contains(&h.id))
                // What the owner of a topic has, whoever it is
                && (h.via != OWNERS || r.person.is_none() || r.person == side.owner(s.at))
        };
        let holds: Vec<Has> = r.has.iter().filter(mine).cloned().collect();
        let own = s.word == DEVICE && !s.named && !r.agent && r.only.is_empty() && (r.flags & KEYRING != 0 || matches!(r.person, Some(Who::Person(_))));
        let lines = holds.iter().filter(|h| h.power.given()).map(|h| Chain::given(h, s)).chain(own.then(Chain::own)).collect();
        Node { holds, lines }
    }
    fn loans(&self) -> impl Iterator<Item = (&Has, &Loan)> {
        self.holds.iter().filter_map(|h| Some((h, h.power.loan.as_ref()?)))
    }
}
fn lacks(r: &Reach, w: Word) -> bool {
    w < 32 && r.lacks >> w & 1 == 1
}

/// Those of them that say something beside the others and beside `kept`, which are added there, by the id of their last power. They are the same whatever order they come in.
fn best(mut new: Vec<Chain>, kept: &mut Map<Id, Vec<Chain>>, s: &Sought) -> Vec<Chain> {
    sort_by(&mut new, |a, b| (a.last(), a.order()).cmp(&(b.last(), b.order())));
    let mut out: Vec<Chain> = Vec::new();
    let (mut last, mut some) = (NO_POWER, 0);
    for c in new {
        if c.last() != last {
            (last, some) = (c.last(), 0)
        }
        let others = kept.or_default(last);
        if (c.is_apart(s) && some >= MAX_LINES) || others.iter().any(|o| o.beats(&c, s)) {
            continue;
        }
        others.push(c.clone());
        out.push(c);
        some += 1
    }
    out
}

impl Side<'_> {
    /// All lines by which somebody has a word at a place, whatever the rules say: in no order, and each power's without those that say nothing beside others.
    pub fn lines(&self, r: &Reach, s: &Sought) -> Vec<Chain> {
        let lend = self.lend(s.word, s.at);
        let mut all = self.worked_out(r, s);
        // (asked at each use: the loan may be older than the program that says so)
        all.retain(|c| grants::carries(lend, c.line, c.named, r.agent));
        all
    }
    fn worked_out(&self, r: &Reach, s: &Sought) -> Vec<Chain> {
        #[cfg(test)]
        WORK.with(|w| w.set((w.get().0, w.get().1 + 1)));
        let mut nodes = Vec::from([Node::of(self, r, s)]);
        if nodes[0].loans().next().is_none() {
            return nodes.remove(0).lines;
        }
        // Everybody who lent something on the way, as many loans up as a line can have
        let mut of: Map<Who, usize> = Map::new();
        let mut from = 0;
        for _ in 0..MAX_LOANS {
            let to = nodes.len();
            for i in from..to {
                let lenders: Vec<Who> = nodes[i].loans().map(|(_, loan)| loan.lender.clone()).collect();
                for who in lenders {
                    if of.get(&who).is_none() {
                        nodes.push(Node::of(self, &self.reach(&who), s));
                        of.insert(who, nodes.len() - 1)
                    }
                }
            }
            from = to
        }
        let mut kept: Vec<Map<Id, Vec<Chain>>> = Vec::new();
        for n in &mut nodes {
            let mut all = Map::new();
            n.lines = best(core::mem::take(&mut n.lines), &mut all, s);
            kept.push(all)
        }
        for _ in 0..MAX_LOANS {
            let all: Vec<Vec<&Chain>> = nodes.iter().map(|n| of_all(&n.lines, s)).collect();
            let next: Vec<Vec<Chain>> = nodes.iter().map(|n| self.follow_loans(n, &nodes, &all, &of, s)).collect();
            if next.iter().all(Vec::is_empty) {
                break;
            }
            for (i, new) in next.into_iter().enumerate() {
                nodes[i].lines = best(new, &mut kept[i], s)
            }
        }
        let mut all = Vec::new();
        for (_, some) in kept.swap_remove(0) {
            all.extend(some)
        }
        all
    }
    /// The lines of each lender in the last round, one loan further. `all`: of each what is lent with all that they have (`of_all`).
    fn follow_loans(&self, n: &Node, nodes: &[Node], all: &[Vec<&Chain>], of: &Map<Who, usize>, s: &Sought) -> Vec<Chain> {
        let mut new = Vec::new();
        for (h, loan) in n.loans() {
            let Some(i) = of.get(&loan.lender) else { continue };
            let on = |c: &Chain| c.lent(h, &loan.lender, s);
            match &loan.from {
                LentFrom::Row(id) => {
                    // (`best` leaves them in the order of their last powers)
                    let lines = &nodes[*i].lines;
                    let first = lines.partition_point(|c| c.last() < *id);
                    new.extend(lines[first..].iter().take_while(|c| c.links.last() == Some(id)).filter_map(on))
                }
                LentFrom::Me => new.extend(all[*i].iter().filter_map(|c| on(c))),
            }
        }
        new
    }
    /// Everybody who lent something that somebody has, or that one of these has, as many loans up as a line can have.
    pub fn lenders(&self, r: &Reach) -> Set<Who> {
        let of = |r: &Reach| -> Vec<Who> { r.has.iter().filter_map(|h| Some(h.power.loan.as_ref()?.lender.clone())).collect() };
        let (mut all, mut next) = (Set::new(), of(r));
        for _ in 0..MAX_LOANS {
            let new: Vec<Who> = next.into_iter().filter(|who| all.insert(who.clone())).collect();
            next = new.iter().flat_map(|who| of(&self.reach(who))).collect()
        }
        all
    }
    /// Until when a loan has a line with `admit` at a place, whomever it names.
    pub(crate) fn lets_in(&self, loan: &Id, place: &[u8]) -> i64 {
        self.lines_of(loan, &Sought::of(ADMIT, place)).iter().map(|c| c.line.until).max().unwrap_or(NOT_HELD)
    }
    /// Who lent first on a line that is used here. Of what a tied guest has by being in it is who lent first what let them in. None: nobody lent anything.
    pub fn head(&self, c: &Chain, at: &[u8]) -> Option<Who> {
        if c.line.loans == 0 && c.line.tied {
            return self.lines_of(&c.tie, &Sought::of(ADMIT, at)).into_iter().min_by(|a, b| a.rank().cmp(&b.rank())).and_then(|c| c.lenders.first().cloned());
        }
        c.lenders.first().cloned()
    }
    /// The lines that end in one power, whomever it names.
    pub fn lines_of(&self, id: &Id, s: &Sought) -> Vec<Chain> {
        let Some(power) = self.power(id) else { return Vec::new() };
        let has = Has { id: *id, until: power.until, via: 0, power, tie: NO_TIE };
        self.lines(&Reach { has: Vec::from([has]), ..Reach::default() }, s)
    }
    /// The same of one that isn't written yet.
    pub fn lines_by(&self, id: &Id, p: &Rc<Power>, s: &Sought) -> Vec<Chain> {
        let has = Has { id: *id, until: p.until, via: 0, power: p.clone(), tie: NO_TIE };
        self.lines(&Reach { has: Vec::from([has]), ..Reach::default() }, s)
    }
}
