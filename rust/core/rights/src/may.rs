//! What somebody may do: by the lines of powers that they have (`lines.rs`), under the rules on the way to a place.
use crate::index::theirs;
use crate::lines::{Chain, Narrowed, Sought};
use crate::rows::*;
use crate::small::{sort_by, Set};
use crate::state::Side;
use crate::voters::uses;
use alloc::{rc::Rc, vec::Vec};
use chronolog_grants::{self as grants, is_above, Asked};
use core::cmp::Reverse;

/// A power that names somebody, and by what: `via` (a set, or 0 for themselves).
#[derive(Clone, Debug)]
pub struct Has {
    pub id: Id,
    pub power: Rc<Power>,
    pub via: u32,
    /// Its own end or that of the way to it, whichever comes first.
    pub until: i64,
    /// They have it by being in, and are in by this tied loan alone. So it is as little theirs to give as if it had been lent to them so. Else `NO_TIE`.
    pub tie: Id,
}

/// Where somebody is in, until when, and by which tied loan (`NO_TIE`: by none).
pub type Inside = (Vec<u8>, i64, Id);

/// What names somebody, and what they are.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    pub flags: u16,
    pub gone: bool,
    /// Who they are: a person, or a key that acts for nobody.
    pub person: Option<Who>,
    /// Words that this key lacks whatever its person has.
    pub lacks: u32,
    /// An agent, or a key that a loan let in: nobody's voice and nobody's device.
    pub agent: bool,
    pub sets: Vec<(u32, i64)>,
    /// Where they were let in, until when they are in there, and the tied loan that this hangs on, or zeros.
    pub inside: Vec<Inside>,
    pub has: Vec<Has>,
    /// They go by these powers and no others. None: by any.
    pub only: Vec<Id>,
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

/// What something is done by. Not every line is good for everything.
#[derive(Clone, Copy)]
pub enum Use<'a> {
    Act,
    /// To do it by this line alone, whose powers these are: who does something that only some of their lines are good for asks each of those by itself.
    Line(&'a [Id]),
    /// To give it to others, who then have it under these laws: by nothing that was lent or may not be passed on, and under no law that the gift leaves out.
    Give(&'a [Id]),
    /// To lend it, by this power or by any.
    Lend(Option<&'a Id>),
    /// To put somebody among those whom a loan with these laws is for: by what may be lent, and under no law that the loan leaves out.
    PassOn(&'a [Id]),
    /// To say who decides, which would stay when a tied loan ends.
    Decide,
    /// To let somebody in for as long as this loan lasts.
    Tie(&'a Id),
    /// To make a device of whoever lent first, or of oneself.
    Device(Option<&'a Who>),
}
/// What has to be had at a place.
#[derive(Clone)]
pub struct Question<'a> {
    /// A word, and the acts that are done by it: a power gives one of them, and the rules about each are asked.
    pub words: Vec<Word>,
    pub at: &'a [u8],
    /// For as long at least.
    pub least: i64,
    pub by: Use<'a>,
    /// Of `EVERY`: what may be left out of it.
    pub apps: &'a [Word],
    /// Words that aren't needed, and whose rules are asked too.
    pub also: Vec<Word>,
    /// Only by what was given strictly above this.
    pub under: Option<Depth>,
    /// Rules that aren't asked, since they are the ones to be ended by who stands above them.
    pub but: Vec<Id>,
    /// A rule that is asked too, whatever it is about.
    pub too: Option<(&'a [u8], &'a Rule)>,
    /// Which lines with conditions count too: those whose conditions go on in what is done by them.
    pub only: Narrowed<'a>,
}
impl<'a> Question<'a> {
    pub fn of(w: Word, at: &'a [u8], least: i64) -> Self {
        Question { words: Vec::from([w]), at, least, by: Use::Act, apps: &[], also: Vec::new(), under: None, but: Vec::new(), too: None, only: Narrowed::NONE }
    }
    fn takes(&self, c: &Chain) -> bool {
        self.reaches(c.line.first)
            && match self.by {
                Use::Act => true,
                Use::Line(links) => c.links == links,
                Use::Give(laws) => grants::may_give(c.line) && c.laws.iter().all(|l| laws.contains(l)),
                Use::Lend(from) => grants::may_lend(c.line) && from.is_none_or(|id| c.links.last() == Some(id)),
                Use::PassOn(laws) => grants::may_lend(c.line) && c.laws.iter().all(|l| laws.contains(l)),
                Use::Decide => grants::may_decide(c.line),
                Use::Tie(id) => c.tie() == *id,
                Use::Device(head) => grants::may_make_device(c.line) && c.lenders.first() == head,
            }
    }
    /// What a rule decides is as good for everything that isn't done by one power.
    fn is_decided(&self) -> bool {
        matches!(self.by, Use::Act | Use::Line(_) | Use::Give(_) | Use::Decide)
    }
    fn reaches(&self, given: Depth) -> bool {
        self.under.is_none_or(|place| is_above(given, place))
    }
}

/// Whether somebody has something, as `Side::find` says it.
pub struct Found {
    /// Until when they have it, if nothing is asked.
    pub until: i64,
    /// The rules that have to agree to it yet.
    pub asks: Set<Seat>,
    /// The line of powers by which they have it, or would. None by a decision, and by what everybody has.
    pub links: Vec<Id>,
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
    fn needs(&self, given: Depth, governs: bool, g: &Given) -> Option<Set<Seat>> {
        let (mut met, mut all) = (g.met.to_vec(), Set::new());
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

/// Whether what is given to this set is for everybody who is somebody. It says nothing of anybody.
fn is_everybodys(set: u32) -> bool {
    matches!(set, ANYONE | SIGNED_IN | VISITORS)
}
/// The latest of these places that is the one asked about or above it: until when somebody is in there.
pub(crate) fn in_at<'a>(inside: &'a [Inside], place: &[u8]) -> Option<&'a Inside> {
    inside.iter().filter(|i| above(&i.0, place)).max_by_key(|i| i.1)
}
/// Until when somebody has what those have who are in at a place, and by which tied loan: as long as they are in by more than one, by none, and where one lasts longer, by that
/// too.
fn stays_at(inside: &[Inside], place: &[u8]) -> Vec<(i64, Id)> {
    let most = |tied: bool| inside.iter().filter(|i| (i.2 != NO_TIE) == tied && above(&i.0, place)).map(|i| (i.1, i.2)).max_by_key(|(until, tie)| (*until, Reverse(*tie)));
    let own = most(false);
    own.into_iter().chain(most(true).filter(|t| own.is_none_or(|o| t.0 > o.0))).collect()
}

impl Side<'_> {
    pub fn reach_of(&self, subject: &Subject) -> Reach {
        match subject {
            Subject::Of(who) => Reach::clone(&self.reach(who)),
            Subject::As(who, row) => self.reached(who, Some(row)),
        }
    }
    /// `given`: as if this were their row. Its powers are theirs, whomever they name.
    pub(crate) fn reached(&self, who: &Who, given: Option<&Row>) -> Reach {
        let kept = self.row(who);
        let row = given.unwrap_or(&kept);
        let named = || -> Vec<(Id, Rc<Power>)> {
            if given.is_some() { row.may.iter().filter_map(|id| Some((*id, self.power(id)?))).collect() } else { self.powers_of(who) }
        };
        let mut r = Reach::default();
        if let Who::Set(n) = who {
            // What a row of this kind gives, whoever has it
            if given.is_some() { r.sets.extend(&row.sets) } else { r.sets.push((*n, NEVER)) }
        } else {
            r.flags = row.flags;
            if row.flags & (GONE | BANNED) != 0 {
                r.gone = true;
                return r;
            }
            if row.flags & ACTS != 0 && matches!(who, Who::Key(_)) {
                let mut p = Reach::clone(&self.reach(&Who::Person(row.whose.unwrap_or_default())));
                p.flags |= row.flags;
                p.lacks = lacks(row.flags);
                return p;
            }
            r.lacks = lacks(row.flags);
            r.person = Some(who.clone());
            r.agent = row.flags & (AGENT | HOSTED | DEPUTY) != 0;
        }
        let own = if matches!(who, Who::Set(_)) && given.is_none() { Vec::new() } else { named() };
        let person = matches!(who, Who::Person(_)) && row.flags & AGENT == 0;
        // In force or over: whoever was let in until Friday is no stranger from Saturday on
        let unnamed = |place: &[u8]| !own.iter().any(|(_, p)| p.given() && above(&p.place, place));
        if r.person.is_some() {
            r.inside = self.inside(row, &own);
            r.sets.push((ANYONE, NEVER));
            r.sets.extend(row.sets.iter().filter(|s| s.0 != ANYONE));
            let page = in_at(&r.inside, ROOT).map(|i| i.1);
            // Signed in, whether or not any row says so
            r.sets.extend(person.then_some((SIGNED_IN, NEVER)));
            let here = if person { Some(NEVER) } else { page };
            r.sets.extend(here.filter(|_| unnamed(ROOT)).map(|until| (VISITORS, until)));
            r.sets.extend(page.map(|until| (JOINED_HERE, until)));
        }
        self.go_up(&mut r.sets);
        r.has.extend(own.iter().map(|(id, p)| Has { id: *id, via: 0, until: p.until, power: p.clone(), tie: NO_TIE }));
        // Who is in these goes by the place of each power
        let by_place = |set: u32| r.person.is_some() && matches!(set, VISITORS | JOINED_HERE | OWNERS);
        for (set, until) in r.sets.iter().filter(|s| !by_place(s.0)) {
            for (id, power) in self.powers_of(&Who::Set(*set)) {
                r.has.push(Has { id, via: *set, until: power.until.min(*until), power, tie: NO_TIE })
            }
        }
        if r.person.is_some() {
            for via in [VISITORS, JOINED_HERE, OWNERS] {
                for (id, power) in self.powers_of(&Who::Set(via)) {
                    let stays = match via {
                        // (whose the place is that is asked about is looked at then, `lines.rs`)
                        OWNERS => Vec::from([(NEVER, NO_TIE)]),
                        VISITORS if !unnamed(&power.place) => Vec::new(),
                        VISITORS if person => Vec::from([(NEVER, NO_TIE)]),
                        _ => stays_at(&r.inside, &power.place),
                    };
                    r.has.extend(stays.into_iter().map(|(until, tie)| Has { id, via, until: power.until.min(until), power: power.clone(), tie }))
                }
            }
        }
        if row.flags & AGENT != 0 {
            let key = given.is_some() || matches!(who, Who::Person(p) if self.has_key(p));
            self.let_rest(&mut r, row, key)
        }
        r
    }
    /// Where a row says that somebody was let in, and where a power was given to them by name.
    fn inside(&self, row: &Row, own: &[(Id, Rc<Power>)]) -> Vec<Inside> {
        let admitted = row.inside.iter().map(|(place, tie)| (place.clone(), if *tie == NO_TIE { NEVER } else { self.tied_until(tie, place) }, *tie));
        let named = own.iter().filter(|(_, p)| p.given()).map(|(_, p)| (p.place.clone(), p.until, NO_TIE));
        admitted.chain(named).filter(|i| i.1 != NOT_HELD).collect()
    }
    fn has_key(&self, agent: &[u8; 32]) -> bool {
        theirs(self, agent).iter().any(|k| matches!(k, Who::Key(_)) && self.row(k).flags & (ACTS | GONE | BANNED) == ACTS)
    }
    /// An agent has what it was given, by name or by a set, only while whoever answers for it is in where that was given (docs/POWERS.md §6.1). Without a key it
    /// has nothing at all, and so lends nothing. What it was lent ends with its lender.
    fn let_rest(&self, r: &mut Reach, row: &Row, key: bool) {
        if !key {
            r.has.clear();
            return;
        }
        let boss = row.whose.map(Who::Person);
        let inside = boss.map_or_else(Vec::new, |boss| {
            let row = self.row(&boss);
            // (an agent that answers for another is in where it was let in: what was given to it may rest itself)
            let own = if row.flags & AGENT == 0 { self.powers_of(&boss) } else { Vec::new() };
            if row.flags & (GONE | BANNED) != 0 { Vec::new() } else { self.inside(&row, &own) }
        });
        let mut has = Vec::new();
        for h in core::mem::take(&mut r.has) {
            if !h.power.given() || h.via == ANYONE {
                has.push(h);
                continue;
            }
            let came = in_at(&inside, &h.power.place);
            if grants::rests(key, came.map(|c| depth(&c.0)), depth(&h.power.place)) {
                continue;
            }
            // What it has by being in is as tied as its person is there: by the one of the two loans that ends first
            if matches!(h.via, VISITORS | JOINED_HERE) {
                has.extend(stays_at(&inside, &h.power.place).into_iter().map(|(until, tie)| {
                    let theirs = tie != NO_TIE && (h.tie == NO_TIE || until < h.until);
                    Has { until: h.until.min(until), tie: if theirs { tie } else { h.tie }, ..h.clone() }
                }))
            } else {
                has.push(Has { until: h.until.min(came.map_or(NOT_HELD, |c| c.1)), ..h })
            }
        }
        r.has = has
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

    /// Until when `r` has `w` at this place, or `NOT_HELD`.
    pub fn until(&self, r: &Reach, w: Word, at: &[u8], counting: &Counting) -> i64 {
        self.until_by(r, &Sought::of(w, at), counting)
    }
    /// The same by the lines that are looked for.
    pub fn until_by(&self, r: &Reach, s: &Sought, counting: &Counting) -> i64 {
        latest(&self.lines(r, s), &self.asked(s.word, s.at), counting)
    }
    pub fn under(&self, r: &Reach, w: Word, at: &[u8], asked: &Asking, counting: &Counting) -> i64 {
        latest(&self.lines(r, &Sought::of(w, at)), asked, counting)
    }

    /// Until when somebody may do this there, if the rules in `g.met` are met. If they may not at `now`, the rules that have to be met too, in their order
    /// (`Seat`): none where no agreement helps.
    pub fn may(&self, r: &Reach, w: Word, at: &[u8], g: &Given, now: i64) -> (i64, Vec<Id>) {
        self.may_act(r, w, &[], at, g, now)
    }
    /// The same for acts that are done by a word: whoever has the word may, or whom a rule about one of these acts lets.
    pub fn may_act(&self, r: &Reach, w: Word, acts: &[Word], at: &[u8], g: &Given, now: i64) -> (i64, Vec<Id>) {
        self.may_by(r, w, acts, at, g, now, Use::Act)
    }
    /// The same by what `by` leaves of their lines.
    #[allow(clippy::too_many_arguments)] // all that is asked of somebody
    pub fn may_by(&self, r: &Reach, w: Word, acts: &[Word], at: &[u8], g: &Given, now: i64, by: Use) -> (i64, Vec<Id>) {
        let words = core::iter::once(w).chain(acts.iter().copied()).collect();
        let found = self.find(r, &Question { words, by, ..Question::of(w, at, now) }, g, now);
        (found.until, found.asks.into_iter().map(|s| s.id).collect())
    }
    /// What a rule decides is a power of its own beside those that somebody has: its words, at its place, without end. It adds nothing to theirs, and has to
    /// pass what is asked as any other. If nothing is enough, each rule that could agree is tried as if it had: those at `g.from` first, then the lowest,
    /// then by id. So the answer is the same on all devices. A rule that asks for one who has a word is met by whoever acts and has it at `now` (`voters::uses`), unless it is only to be proposed.
    pub fn find(&self, r: &Reach, q: &Question, g: &Given, now: i64) -> Found {
        let words: Vec<Word> = q.words.iter().chain(&q.also).copied().collect();
        let mut asking = self.asked_for(&words, q.at);
        asking.rules.retain(|(_, rule)| !q.but.contains(&rule.id));
        if let Some((place, rule)) = q.too {
            if !asking.rules.iter().any(|(_, o)| o.id == rule.id) {
                asking.rules.push((place.to_vec(), rule.clone()))
            }
        }
        let agreed = g.met;
        let met = if g.proposed { g.met.to_vec() } else { with_used(self, r, &asking, g.met, now) };
        let g = &Given { met: &met, from: g.from, proposed: g.proposed };
        // Each way to have it, in the order in which one is used: until when, the rules that have to agree to it yet, and by which powers
        let mut lines: Vec<Chain> = Vec::new();
        for (i, word) in q.words.iter().enumerate() {
            let s = Sought { but: q.apps, named: i > 0, laws: matches!(q.by, Use::Give(_) | Use::Line(_) | Use::PassOn(_)), only: q.only, ..Sought::of(*word, q.at) };
            lines.extend(self.lines(r, &s).into_iter().filter(|c| q.takes(c)))
        }
        by_rank(&mut lines);
        let mut ways: Vec<Found> =
            lines.into_iter().filter_map(|c| Some(Found { until: c.line.until, asks: asking.needs(c.line.first, c.line.governs, g)?, links: c.links })).collect();
        let decides = |place: &[u8], rule: &Rule| q.is_decided() && rule.counts() && q.words.iter().any(|w| rule.about(*w)) && q.reaches(depth(place));
        for (place, rule) in asking.rules.iter().filter(|(place, rule)| decides(place, rule)) {
            let (mut met, new) = (g.met.to_vec(), !g.met.contains(&rule.id));
            met.push(rule.id);
            if let Some(mut asks) = asking.needs(depth(place), rule.about(GOVERN), &Given { met: &met, from: g.from, proposed: g.proposed }) {
                if new {
                    asks.insert(Seat::of(place, rule));
                }
                let decided = Found { until: NEVER, asks, links: Vec::new() };
                // What enough have agreed to is done by that, and by no power of whoever brings it
                if agreed.contains(&rule.id) { ways.insert(0, decided) } else { ways.push(decided) }
            }
        }
        let sure = ways.iter().filter(|w| w.asks.is_empty()).map(|w| w.until).max().unwrap_or(NOT_HELD);
        let here = |links: Vec<Id>| Found { until: sure, asks: Set::new(), links };
        if sure >= q.least {
            return here(ways.into_iter().find(|w| w.asks.is_empty() && w.until >= q.least).map(|w| w.links).unwrap_or_default());
        }
        ways.retain(|w| w.until >= q.least);
        let first = ways.iter().flat_map(|w| w.asks.iter()).min_by_key(|s| (Some(&s.place[..]) != g.from, Reverse(s.depth), s.id)).cloned();
        let Some(first) = first else { return here(Vec::new()) };
        ways.retain(|w| w.asks.contains(&first));
        // The one that takes the fewest others, and then the one that holds longest
        let best = ways.into_iter().min_by(|a, b| (a.asks.len(), Reverse(a.until), &a.asks).cmp(&(b.asks.len(), Reverse(b.until), &b.asks)));
        best.map_or_else(|| here(Vec::new()), |w| Found { until: NOT_HELD, ..w })
    }
    /// By which lines somebody may do something there at a time, in the order in which they are used. `only`: for whom those with conditions count.
    pub fn via(&self, r: &Reach, w: Word, at: &[u8], now: i64, only: Narrowed) -> Vec<Chain> {
        let asked = self.asked(w, at);
        let mut all = self.lines(r, &Sought { laws: true, only, ..Sought::of(w, at) });
        all.retain(|c| grants::lives(c.line, now) && asked.passes(c.line.first, c.line.governs, &Counting::Aside));
        by_rank(&mut all);
        all
    }
}
/// In the order in which they are used (`Chain::rank`).
fn by_rank(lines: &mut [Chain]) {
    sort_by(lines, |a, b| a.rank().cmp(&b.rank()))
}
/// Until when the line lasts that lasts longest, of those that pass what is asked.
pub fn latest(lines: &[Chain], asked: &Asking, counting: &Counting) -> i64 {
    lines.iter().filter(|c| asked.passes(c.line.first, c.line.governs, counting)).map(|c| c.line.until).max().unwrap_or(NOT_HELD)
}
impl Reach {
    /// The same going by these powers alone, if any are named.
    pub fn limited(self, by: &[Id]) -> Reach {
        Reach { only: by.to_vec(), ..self }
    }
}
/// Whether the log names somebody with this row: they were given `read` somewhere, and all of it, themselves or in a set that doesn't take in everybody.
pub fn named(side: &Side, row: &Row, at: i64) -> bool {
    row.may.iter().filter_map(|id| side.power(id)).any(|p| p.given() && p.only.is_empty() && p.gives(READ) && p.until >= at)
        || row.sets.iter().any(|(s, u)| *u >= at && *s > INVITED && reads(side, *s, at))
}
/// Whether a set was given `read` somewhere, and not by a set that takes in everybody.
pub fn reads(side: &Side, set: u32, at: i64) -> bool {
    side.reach(&Who::Set(set)).has.iter().any(|h| h.power.given() && h.power.only.is_empty() && h.power.gives(READ) && h.until >= at && !is_everybodys(h.via))
}
/// Every place from which on somebody has a word, until when they have it there, and where the first power of that line was given. What is lent is theirs from the lowest
/// place on its line on, be that the loan's or one of whoever lent. What the owner of a topic has is found at the topic alone. `only`: for whom lines with conditions count.
pub fn given(side: &Side, r: &Reach, w: Word, only: Narrowed) -> Vec<(Vec<u8>, i64, Vec<u8>)> {
    let at = |r: &Reach| -> Vec<Vec<u8>> { r.has.iter().filter(|h| h.power.gives(w)).map(|h| h.power.place.clone()).collect() };
    let mut places = at(r);
    places.extend(side.lenders(r).iter().flat_map(|who| at(&side.reach(who))));
    let mut all = Vec::new();
    for place in Set::from(places) {
        let asked = side.asked(w, &place);
        let here = |c: &Chain| c.links.iter().filter_map(|id| side.power(id)).any(|p| p.place == place);
        for c in side.lines(r, &Sought { only, ..Sought::of(w, &place) }) {
            if here(&c) && asked.passes(c.line.first, c.line.governs, &Counting::Aside) {
                all.push((place.clone(), c.line.until, c.first))
            }
        }
    }
    all
}
/// Each word that somebody has at a place, and until when. `only`: for whom lines with conditions count.
pub fn words(side: &Side, r: &Reach, at: &[u8], only: Narrowed) -> Vec<(Word, i64)> {
    let mut all = Set::from(Vec::from([DEVICE]));
    let mut declared = false;
    let mut add = |r: &Reach| {
        for h in r.has.iter().filter(|h| above(&h.power.place, at)) {
            all.extend(h.power.each());
            if h.power.all && !declared {
                let words: Vec<Word> = way(at).iter().filter_map(|p| side.topic(p)).flat_map(|t| t.words.iter().map(|d| d.0).collect::<Vec<_>>()).collect();
                all.extend(words);
                declared = true
            }
        }
    };
    add(r);
    for who in side.lenders(r) {
        add(&side.reach(&who))
    }
    all.into_iter().map(|w| (w, side.until_by(r, &Sought { only, ..Sought::of(w, at) }, &Counting::Aside))).filter(|(_, until)| *until != NOT_HELD).collect()
}
/// A power by which whoever has it governs the page.
pub fn governs_page(p: &Power) -> bool {
    p.given() && p.place == ROOT && p.governs()
}
/// Until when somebody governs the page. What was lent doesn't count, and no agent does.
pub fn governs(r: &Reach) -> i64 {
    if r.gone || r.agent || r.lacks >> GOVERN & 1 == 1 {
        return NOT_HELD;
    }
    r.has.iter().filter(|h| governs_page(&h.power)).map(|h| h.until).max().unwrap_or(NOT_HELD)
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
