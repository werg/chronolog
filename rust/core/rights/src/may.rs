//! What somebody may do: their rows and those of all sets they are in, however deep, under the rules on the way to a place.
use crate::rows::*;
use crate::state::Side;
use crate::voters::uses;
use alloc::{boxed::Box, collections::{BTreeMap, BTreeSet}, rc::Rc, vec::Vec};
use chronolog_grants::{self as grants, is_above, Asked};
use core::cmp::Reverse;

/// A power that somebody has, and by which row: `via` (a set, or 0 for a row of their own) and its place there.
#[derive(Clone, Debug)]
pub struct Has {
    pub power: Power,
    pub via: u32,
    /// The power itself never ends, as far as the row says: `power.until` counts the way to it too.
    pub row_until: i64,
}

/// All that somebody has.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    pub flags: u16,
    pub gone: bool,
    /// Who they are: a person, or a key that acts for nobody.
    pub person: Option<Who>,
    /// Words that this key lacks whatever its person has.
    pub lacks: u32,
    pub sets: Vec<(u32, i64)>,
    pub has: Vec<Has>,
    /// For whom it works: it has nothing that they don't.
    pub lent: Option<Box<Reach>>,
}

/// What is taken for agreed where a rule takes the word of several people.
#[derive(Clone, Copy)]
pub enum Counting<'a> {
    /// All of it: what somebody could do once enough agree.
    Aside,
    /// What stands at the place where a power was given or above it. A rule further down asks its own people, and by that they give nobody anything.
    Below,
    /// The rules with these ids.
    Met(&'a [Id]),
    /// Both: whether whoever gives something stands no worse further down than whom they give it to.
    BelowOr(&'a [Id]),
}
impl Counting<'_> {
    fn agreed(&self, id: &Id, place: Depth, given: Depth) -> bool {
        match self {
            Counting::Aside => true,
            Counting::Below => !is_above(given, place),
            Counting::Met(ids) => ids.contains(id),
            Counting::BelowOr(ids) => !is_above(given, place) || ids.contains(id),
        }
    }
    fn decided(&self, id: &Id) -> bool {
        matches!(self, Counting::Met(ids) | Counting::BelowOr(ids) if ids.contains(id))
    }
}

/// The rules on the way to a place that are about some words, each with its place, from `/` down.
pub struct Asking {
    /// The nearest place on the way that governs itself.
    pub own: Depth,
    pub rules: Vec<(Vec<u8>, Rule)>,
    /// All on the way that are about `govern`. What they decide is decided by who governs there, so it meets `above` in all that stands below them.
    pub heads: Vec<(Vec<u8>, Rule)>,
}

/// What was agreed, and who shall be asked first: those at this place.
#[derive(Clone, Copy)]
pub struct Given<'a> {
    pub met: &'a [Id],
    pub from: Option<&'a [u8]>,
    /// It is only to be proposed: a rule that whoever acts meets by using a word is asked like any other, so that there is a ballot in which they say yes.
    pub proposed: bool,
}

/// A rule that somebody still has to meet, in the order of `asks`: by place from `/` down, and then by id. Of places that are as far down the name decides.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Seat {
    pub depth: Depth,
    pub place: Vec<u8>,
    pub id: Id,
}
impl Seat {
    pub fn of(place: &[u8], rule: &Rule) -> Seat {
        Seat { depth: depth(place), place: place.to_vec(), id: rule.id }
    }
}

/// What has to be had at a place.
#[derive(Clone)]
pub struct Question<'a> {
    /// A word, and the acts that are done by it: a power gives one of them, and the rules about each are asked.
    pub words: Vec<Word>,
    pub at: &'a [u8],
    /// For as long at least.
    pub least: i64,
    /// Only by what was given strictly above this.
    pub under: Option<Depth>,
    /// Rules that aren't asked, since they are the ones to be ended by who stands above them.
    pub but: Vec<Id>,
    /// A rule that is asked too, whatever it is about.
    pub too: Option<(&'a [u8], &'a Rule)>,
}
impl<'a> Question<'a> {
    pub fn of(w: Word, at: &'a [u8], least: i64) -> Self {
        Question { words: alloc::vec![w], at, least, under: None, but: Vec::new(), too: None }
    }
}

/// One way to have something: until when, and the rules that have to agree to it yet.
type Found = (i64, BTreeSet<Seat>);
/// The one that holds for long enough and takes the fewest others.
fn best(ways: Vec<Found>, least: i64) -> Option<Found> {
    ways.into_iter().min_by(|a, b| (a.0 < least, a.1.len(), Reverse(a.0), &a.1).cmp(&(b.0 < least, b.1.len(), Reverse(b.0), &b.1)))
}

impl Asking {
    /// The rules that are asked for a power given there.
    fn of(&self, given: Depth) -> impl Iterator<Item = &(Vec<u8>, Rule)> + '_ {
        self.rules.iter().filter(move |(place, rule)| grants::is_asked(Asked { place: depth(place), own: self.own, given, sealed: rule.sealed() }))
    }
    fn meets(&self, place: &[u8], rule: &Rule, given: Depth, governs: bool, counting: &Counting) -> bool {
        let at = depth(place);
        rule.ways.iter().any(|way| {
            // (`named` is only for who comes in, `gained.rs`. Of who changes such a rule, and so lets in or governs, the log knows the name)
            grants::meets(way.kind(), at, given, governs, counting.agreed(&rule.id, at, given), true)
                || (*way == Way::Above && self.heads.iter().any(|(head, h)| counting.decided(&h.id) && grants::meets(grants::Way::Above, at, depth(head), true, true, false)))
        })
    }
    /// Whether a power given there passes all that are asked.
    pub fn passes(&self, given: Depth, governs: bool, counting: &Counting) -> bool {
        self.of(given).all(|(place, rule)| self.meets(place, rule, given, governs, counting))
    }
    /// What else has to agree before it does, or `None` where no agreement helps.
    fn needs(&self, given: Depth, governs: bool, g: &Given) -> Option<BTreeSet<Seat>> {
        let (mut met, mut all) = (g.met.to_vec(), BTreeSet::new());
        for (place, rule) in self.of(given) {
            if self.meets(place, rule, given, governs, &Counting::Met(&met)) {
                continue;
            }
            // Who governs above may decide it too, where the rule says so
            let heads: Vec<(&Vec<u8>, &Rule)> =
                self.heads.iter().filter(|(head, h)| h.counts() && rule.ways.contains(&Way::Above) && is_above(depth(head), depth(place))).map(|(head, h)| (head, h)).collect();
            let first = heads.iter().copied().find(|(head, _)| Some(&head[..]) == g.from);
            let nearest = heads.iter().copied().min_by_key(|(head, h)| (Reverse(depth(head)), h.id));
            let (at, r) = first.or(rule.counts().then_some((place, rule))).or(nearest)?;
            met.push(r.id);
            all.insert(Seat::of(at, r));
        }
        Some(all)
    }
}

/// These rules, and those on the way that whoever acts meets by using the word that they have.
pub fn with_used(side: &Side, r: &Reach, asking: &Asking, met: &[Id], now: i64) -> Vec<Id> {
    let mut all = met.to_vec();
    for (place, rule) in asking.rules.iter().chain(&asking.heads) {
        if !all.contains(&rule.id) && uses(side, r, place, rule, now) {
            all.push(rule.id)
        }
    }
    all
}

/// Whom a question is about: somebody of the log, or somebody as a row would make them that is not there. So whoever is about to come in is judged by the
/// same rules, and so is all that one role gives, whoever has it.
pub enum Subject {
    Of(Who),
    /// A person's row, or that of a key that acts for nobody. Of a set: only what the row gives, and nothing for being anybody.
    As(Who, Row),
}

impl Side<'_> {
    pub fn reach_of(&self, subject: &Subject) -> Reach {
        match subject {
            Subject::Of(who) => self.reach(who),
            Subject::As(who, row) => self.reached(who, Some(Rc::new(row.clone()))),
        }
    }
    pub fn reach(&self, who: &Who) -> Reach {
        self.reached(who, None)
    }
    fn reached(&self, who: &Who, given: Option<Rc<Row>>) -> Reach {
        let row_of = |who: &Who| given.clone().unwrap_or_else(|| self.row(who));
        let mut r = Reach::default();
        match who {
            Who::Set(n) => match given {
                // What a row of this kind gives, whoever has it
                Some(row) => {
                    r.sets.extend(row.sets.iter());
                    r.has.extend(row.may.iter().map(|p| Has { power: p.clone(), via: 0, row_until: p.until }))
                }
                None => r.sets.push((*n, NEVER)),
            },
            Who::Key(_) => {
                let row = row_of(who);
                r.flags = row.flags;
                if row.flags & (GONE | BANNED) != 0 {
                    r.gone = true;
                    return r;
                }
                if row.flags & ACTS != 0 {
                    let mut p = self.reach(&Who::Person(row.whose.unwrap_or_default()));
                    p.flags |= row.flags;
                    p.lacks = lacks(row.flags);
                    return p;
                }
                r.lacks = lacks(row.flags);
                self.own(&mut r, who, &row)
            }
            Who::Person(_) => {
                let row = row_of(who);
                r.flags = row.flags;
                if row.flags & (GONE | BANNED) != 0 {
                    r.gone = true;
                    return r;
                }
                self.own(&mut r, who, &row)
            }
        }
        self.go_up(&mut r.sets);
        for (set, until) in &r.sets {
            for p in &self.row(&Who::Set(*set)).may {
                r.has.push(Has { row_until: p.until, via: *set, power: Power { until: p.until.min(*until), ..p.clone() } })
            }
        }
        r
    }
    /// Everything that these sets are in, too. A set found again with a later end is gone through again.
    pub fn go_up(&self, sets: &mut Vec<(u32, i64)>) {
        let mut i = 0;
        while i < sets.len() {
            let (set, until) = sets[i];
            i += 1;
            for (above, end) in self.row(&Who::Set(set)).sets.iter() {
                put_in(sets, &mut i, *above, until.min(*end))
            }
        }
    }
    fn own(&self, r: &mut Reach, who: &Who, row: &Row) {
        r.person = Some(who.clone());
        r.sets.push((ANYONE, NEVER));
        r.sets.extend(row.sets.iter().filter(|s| s.0 != ANYONE));
        r.has.extend(row.may.iter().map(|p| Has { power: p.clone(), via: 0, row_until: p.until }));
        if row.flags & LENT != 0 {
            r.lent = Some(Box::new(match row.whose {
                Some(p) => self.reach(&Who::Person(p)),
                None => Reach { gone: true, ..Reach::default() },
            }));
        } else if matches!(who, Who::Person(_)) {
            // Signed in, whether or not any row says so
            r.sets.push((SIGNED_IN, NEVER));
            // In force or over: whoever was let in until Friday is no visitor from Saturday on
            if !row.may.iter().any(|p| p.place == ROOT) {
                r.sets.push((VISITORS, NEVER))
            }
        }
    }

    /// The rules on the way to `at` that are about `w`: the same for every power there.
    pub fn asked(&self, w: Word, at: &[u8]) -> Asking {
        self.asked_for(&[w], at)
    }
    fn asked_for(&self, words: &[Word], at: &[u8]) -> Asking {
        let mut all = Asking { own: 0, rules: Vec::new(), heads: Vec::new() };
        for place in way(at) {
            for rule in self.rules(&place).iter() {
                if rule.about(GOVERN) {
                    all.own = depth(&place);
                    all.heads.push((place.clone(), rule.clone()))
                }
                if words.iter().any(|w| rule.about(*w)) {
                    all.rules.push((place.clone(), rule.clone()))
                }
            }
        }
        all
    }
    /// The rules that have to be met by whoever does this at a place by a power given there, whoever it is: from `/` down, and then by id. `words` are as in `Question`.
    pub fn asks(&self, words: &[Word], at: &[u8], given: Depth) -> Vec<Id> {
        let all = self.asked_for(words, at);
        all.of(given).map(|(_, rule)| rule.id).collect()
    }

    /// Until when `r` has `w` at this place without a limit, or `NOT_HELD`.
    pub fn until(&self, r: &Reach, w: Word, at: &[u8], counting: &Counting) -> i64 {
        self.under(r, w, at, &self.asked(w, at), counting)
    }
    pub fn under(&self, r: &Reach, w: Word, at: &[u8], asked: &Asking, counting: &Counting) -> i64 {
        r.has.iter().filter(|h| h.power.limit == Limit::None).map(|h| self.by(r, h, w, at, asked, counting)).max().unwrap_or(NOT_HELD)
    }
    /// The same by this one row, whatever its limit.
    pub fn by(&self, r: &Reach, h: &Has, w: Word, at: &[u8], asked: &Asking, counting: &Counting) -> i64 {
        if r.gone || !h.power.gives(w) || r.misses(w) || !above(&h.power.place, at) || !asked.passes(depth(&h.power.place), h.power.gives(GOVERN), counting) {
            return NOT_HELD;
        }
        match &r.lent {
            Some(boss) => h.power.until.min(self.under(boss, w, at, asked, counting)),
            None => h.power.until,
        }
    }

    /// Until when somebody may do this there, if the rules in `g.met` are met. If they may not at `now`, the rules that have to be met too, in their order
    /// (`Seat`): none where no agreement helps.
    pub fn may(&self, r: &Reach, w: Word, at: &[u8], g: &Given, now: i64) -> (i64, Vec<Id>) {
        self.may_act(r, w, &[], at, g, now)
    }
    /// The same for acts that are done by a word: whoever has the word may, or whom a rule about one of these acts lets.
    pub fn may_act(&self, r: &Reach, w: Word, acts: &[Word], at: &[u8], g: &Given, now: i64) -> (i64, Vec<Id>) {
        let words = core::iter::once(w).chain(acts.iter().copied()).collect();
        let (until, asks) = self.find(r, &Question { words, ..Question::of(w, at, now) }, g, now);
        (until, asks.into_iter().map(|s| s.id).collect())
    }
    /// What a rule decides is a power of its own beside those that somebody has: its words, at its place, without end. It adds nothing to theirs, and has to
    /// pass what is asked as any other. If nothing is enough, each rule that could agree is tried as if it had: those at `g.from` first, then the lowest,
    /// then by id. So the answer is the same on all devices. A rule that asks for one who has a word is met by whoever acts and has it at `now` (`voters::uses`), unless it is only to be proposed.
    pub fn find(&self, r: &Reach, q: &Question, g: &Given, now: i64) -> Found {
        let mut asking = self.asked_for(&q.words, q.at);
        asking.rules.retain(|(_, rule)| !q.but.contains(&rule.id));
        if let Some((place, rule)) = q.too {
            if !asking.rules.iter().any(|(_, o)| o.id == rule.id) {
                asking.rules.push((place.to_vec(), rule.clone()))
            }
        }
        let met = if g.proposed { g.met.to_vec() } else { with_used(self, r, &asking, g.met, now) };
        let g = &Given { met: &met, from: g.from, proposed: g.proposed };
        let mut ways = self.rows(r, q, &asking, g);
        for (place, rule) in asking.rules.iter().filter(|(place, rule)| rule.counts() && q.words.iter().any(|w| rule.about(*w)) && q.reaches(depth(place))) {
            let (mut met, new) = (g.met.to_vec(), !g.met.contains(&rule.id));
            met.push(rule.id);
            if let Some(mut needs) = asking.needs(depth(place), rule.about(GOVERN), &Given { met: &met, from: g.from, proposed: g.proposed }) {
                if new {
                    needs.insert(Seat::of(place, rule));
                }
                ways.push((NEVER, needs))
            }
        }
        let sure = ways.iter().filter(|w| w.1.is_empty()).map(|w| w.0).max().unwrap_or(NOT_HELD);
        if sure >= q.least {
            return (sure, BTreeSet::new());
        }
        ways.retain(|w| w.0 >= q.least);
        let first = ways.iter().flat_map(|w| &w.1).min_by_key(|s| (Some(&s.place[..]) != g.from, Reverse(s.depth), s.id)).cloned();
        match first {
            Some(first) => {
                ways.retain(|w| w.1.contains(&first));
                (NOT_HELD, best(ways, q.least).map(|w| w.1).unwrap_or_default())
            }
            None => (sure, BTreeSet::new()),
        }
    }
    /// What the rows of somebody give, with what each takes yet.
    fn rows(&self, r: &Reach, q: &Question, asking: &Asking, g: &Given) -> Vec<Found> {
        let gives = |p: &Power| p.limit == Limit::None && q.words.iter().any(|w| p.gives(*w) && !r.misses(*w));
        let mut all = Vec::new();
        for p in r.has.iter().map(|h| &h.power).filter(|p| !r.gone && gives(p) && above(&p.place, q.at) && q.reaches(depth(&p.place))) {
            let Some(mut needs) = asking.needs(depth(&p.place), p.gives(GOVERN), g) else { continue };
            let mut until = p.until;
            if let Some(boss) = &r.lent {
                let met: Vec<Id> = g.met.iter().copied().chain(needs.iter().map(|s| s.id)).collect();
                let Some((theirs, more)) = best(self.rows(boss, q, asking, &Given { met: &met, from: g.from, proposed: g.proposed }), q.least) else { continue };
                until = until.min(theirs);
                needs.extend(more)
            }
            all.push((until, needs))
        }
        all
    }
}
impl Question<'_> {
    fn reaches(&self, given: Depth) -> bool {
        self.under.is_none_or(|place| is_above(given, place))
    }
}
impl Reach {
    /// Whether this key lacks a word whatever its person has, or nobody lends it.
    fn misses(&self, w: Word) -> bool {
        w < 32 && (self.lacks | if self.lent.is_some() { OWN } else { 0 }) >> w & 1 == 1
    }
}
/// Whether the log names somebody with this row: they were given `read` somewhere, themselves or in a set that doesn't take in everybody.
pub fn named(side: &Side, row: &Row, at: i64) -> bool {
    row.may.iter().any(|p| p.gives(READ) && p.until >= at) || row.sets.iter().any(|(s, u)| *u >= at && *s > INVITED && reads(side, *s, at))
}
/// Whether a set was given `read` somewhere, and not by a set that takes in everybody.
pub fn reads(side: &Side, set: u32, at: i64) -> bool {
    side.reach(&Who::Set(set)).has.iter().any(|h| h.power.gives(READ) && h.power.until >= at && !matches!(h.via, ANYONE | SIGNED_IN | VISITORS))
}
/// Every place where somebody was given a word, by which set (0: themselves), and until when they have it there.
pub fn given<'a>(side: &Side, r: &'a Reach, w: Word) -> Vec<(u32, &'a [u8], i64)> {
    let mut all: Vec<(u32, &[u8], i64)> = Vec::new();
    for h in r.has.iter().filter(|h| h.power.limit == Limit::None && h.power.gives(w)) {
        let until = side.by(r, h, w, &h.power.place, &side.asked(w, &h.power.place), &Counting::Aside);
        if until != NOT_HELD {
            all.push((h.via, &h.power.place, until))
        }
    }
    all
}
/// Each word that somebody has at a place without a limit, and until when.
pub fn words(side: &Side, r: &Reach, at: &[u8]) -> Vec<(Word, i64)> {
    let mut all: BTreeMap<Word, i64> = BTreeMap::new();
    for h in r.has.iter().filter(|h| h.power.limit == Limit::None && above(&h.power.place, at)) {
        for w in h.power.each() {
            all.entry(w).or_insert(NOT_HELD);
        }
    }
    all.keys().map(|w| (*w, side.until(r, *w, at, &Counting::Aside))).filter(|(_, until)| *until != NOT_HELD).collect()
}
/// By which rows somebody has a word at a place: the set that has it (0: they themselves), where it was given, and until when it holds.
pub fn by_what<'a>(side: &Side, r: &'a Reach, w: Word, at: &[u8]) -> Vec<(u32, &'a [u8], i64)> {
    let asked = side.asked(w, at);
    let found = r.has.iter().filter(|h| h.power.limit == Limit::None).map(|h| (h.via, &h.power.place[..], side.by(r, h, w, at, &asked, &Counting::Aside)));
    found.filter(|f| f.2 != NOT_HELD).collect()
}
pub fn governs_page(p: &Power) -> bool {
    p.place == ROOT && p.gives(GOVERN) && p.limit == Limit::None
}
/// Until when somebody governs the page.
pub fn governs(r: &Reach) -> i64 {
    if r.gone || r.lent.is_some() || r.lacks >> GOVERN & 1 == 1 {
        return NOT_HELD;
    }
    r.has.iter().filter(|h| governs_page(&h.power)).map(|h| h.power.until).max().unwrap_or(NOT_HELD)
}
/// What a key with these flags lacks, whatever its person has.
pub fn lacks(flags: u16) -> u32 {
    match flags & (ACTS | UNCONFIRMED | KEPT) {
        f if f & ACTS != 0 => if f & UNCONFIRMED != 0 { UNCONFIRMED_LACKS } else { 0 },
        f if f & KEPT != 0 => KEPT_LACKS,
        _ => 0,
    }
}
fn put_in(sets: &mut Vec<(u32, i64)>, i: &mut usize, set: u32, until: i64) {
    match sets.iter().position(|s| s.0 == set) {
        Some(j) if sets[j].1 >= until => {}
        Some(j) => {
            sets[j].1 = until;
            // Go through it again, and all that came after it
            *i = (*i).min(j)
        }
        None => sets.push((set, until)),
    }
}
