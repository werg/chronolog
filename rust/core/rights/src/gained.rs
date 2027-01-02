//! The law of rights: nobody gives what they don't have, for as long, there; and nobody takes what they don't have.
//!
//! A change is judged by its effect and not by its kind. Three steps lead from the rights before it to those after, and each is looked at alone:
//!
//! 1. *Rules* that are gone or new, under the old rows. Whoever ends one meets it, and has what it kept from others.
//! 2. *Rows* that are gone or new, under the new rules. For each set, person or key with another row or another power: what it has now by all that leads from it,
//!    and had not. That is enough for everybody: somebody who got a right got it along a chain of sets, and the first of them whose row changed got it too.
//!    What is lent gives nobody anything that its lender hasn't, so it is enough that they may lend it (`lend`).
//! 3. *Voices*: who counts where several have to agree, or may stop it. To let somebody in among them or to take somebody out is a change of the rule, and takes what it asks.
//!
//! A keyring that takes the place of one of the same person, and is no more than it, gives nothing and is no new voice (`heirs`).
//!
//! The author is always judged by the rows and rules from before the change, so nothing that it does helps it along. A right that a rule holds back from
//! its author until others agree is none that they can give: then the answer names that rule (`Verdict::asks`). Who has agreed is counted elsewhere. The
//! change says which rules are met by it, and each of them gives what it is about, at its place and below, and nothing anywhere else. By which powers the author may
//! make it is said too (`Verdict::used`).
//!
//! What a change costs doesn't grow with the number of places that govern themselves: what is given high up is judged there (`covers`), and whose voice
//! counts where is found by the index (`heard`). `walked` looks at all places instead, for the tests to compare.
use crate::index::{self, empty, go_through, held_at, is_held, on_the_way, signs_in, untaken, IN};
use crate::lines::{Chain, Narrowed, Sought};
use crate::may::{in_at, latest, named, reads, Asking, Counting, Found, Given, Has, Question, Reach, Seat, Use};
use crate::rows::*;
use crate::state::{Edits, Side, State};
use crate::voters::{uses, voice, Seen};
use alloc::{collections::BTreeSet, rc::Rc, vec, vec::Vec};
use chronolog_grants as grants;
use core::cell::RefCell;

/// What was checked before (signatures, another log's rows), and what it is worth here.
#[derive(Clone, PartialEq, Debug)]
pub enum Fact {
    /// Somebody who may vouch says that this key is this person's, and the key asks for it.
    Vouched { key: [u8; 32], person: [u8; 32] },
    /// The same was said before, and the key waits: the author lets it in.
    Asked { key: [u8; 32], person: [u8; 32] },
    /// They showed what brings them into this set: an invitation's secret, or a seat in another log.
    Shown { who: Who, set: u32 },
    /// This person was asked to answer for this agent, and now says yes. The rows don't say who was asked.
    Answers { agent: [u8; 32], person: [u8; 32] },
}

#[derive(Clone)]
pub struct Change {
    pub author: [u8; 32],
    /// The powers that the author goes by, and no others. None: by any.
    pub by: Vec<Id>,
    pub at: i64,
    /// Keys that signed along. Which rules their signatures meet is said in `met`.
    pub along: Vec<[u8; 32]>,
    pub facts: Vec<Fact>,
    pub edits: Edits,
    /// The rules that enough have agreed by, to this change.
    pub met: Vec<Id>,
    /// The place whose people are to be asked first.
    pub from: Option<Vec<u8>>,
    /// `Given::proposed`.
    pub proposed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Why {
    /// The author may not give or take here at all.
    Door = 1,
    /// Somebody would get what the author hasn't got, or for longer.
    Gives,
    /// Somebody would lose what the author hasn't got.
    Takes,
    /// A rule would go or change that the author doesn't meet.
    Rule,
    /// Somebody would count where people have to agree, or not count any more.
    Voice,
    /// This is its person's, or the founder's, to do.
    Theirs,
    /// Somebody would come in whom a rule holds back.
    Enter,
    /// Nobody could govern the page ever again.
    Nobody,
    /// Too few would be left of those who decide who governs the page.
    Few,
    /// A rule without `above` is for whoever governs above to write.
    Above,
    /// The author has it as a loan, or as what may not be passed on, and that is no way to give it.
    Lent,
    /// By a tied loan something would stay.
    Tied,
    /// The author has it under laws that the gift leaves out.
    Laws,
    /// The author has it narrowed alone, and what they do by it isn't.
    Only,
}
#[derive(Clone, PartialEq, Debug)]
pub struct Refusal {
    pub why: Why,
    pub who: Option<Who>,
    pub word: Word,
    pub place: Vec<u8>,
}

/// Whether the author may make a change. `refused`: the first thing found that they may not do, and no agreement would let them. Else the ids of the rules
/// that have to be met besides those that are, in their order (`Seat`), each once. Without any the change is theirs to make.
#[derive(Clone, PartialEq, Debug)]
pub struct Verdict {
    pub refused: Option<Refusal>,
    pub asks: Vec<Id>,
    /// The powers by which the author may make it, of each the whole line, ascending. None for what is somebody's own to do.
    pub used: Vec<Id>,
}

struct Judge<'a> {
    c: &'a Change,
    before: Side<'a>,
    after: Side<'a>,
    me: Reach,
    /// The rules that are met, and those that were found to be asked: what one agreement gives isn't asked for twice.
    met: RefCell<Vec<Id>>,
    asks: RefCell<BTreeSet<Seat>>,
    /// Rules that hold fast and that the author ends from above, while the place where they stand is judged. What they held back is had as if without them.
    lifted: RefCell<Vec<Id>>,
    /// Look at all places, as the tests do to compare.
    everywhere: bool,
    used: RefCell<BTreeSet<Id>>,
    /// Keyrings that stand in the place of one which goes by this change, each with how that one came in.
    heirs: Vec<Heir>,
}

/// Where somebody was let in, each with the loan that it hangs on.
type Places = Vec<(Vec<u8>, Id)>;
/// A keyring that stands in another one's place, with how that one came in.
type Heir = (Who, Option<([u8; 32], i64)>);

pub fn gained(state: &dyn State, c: &Change) -> Verdict {
    judged(state, c, false)
}
/// The same without what is known beforehand: at every place below a gift, and with every rule of the log that counts people.
#[cfg(test)]
pub fn walked(state: &dyn State, c: &Change) -> Verdict {
    judged(state, c, true)
}
fn judged(state: &dyn State, c: &Change, everywhere: bool) -> Verdict {
    // (with what follows from the new rows, or nobody would find them)
    let mut all = index::follow(state, &c.edits).0;
    all.extend(c.edits.iter().map(|(k, v)| (k.clone(), v.clone())));
    let under = |met: Vec<Id>| -> Result<(BTreeSet<Seat>, BTreeSet<Id>), Refusal> {
        let (before, after) = (Side::new(state, None), Side::new(state, Some(&all)));
        let me = Reach::clone(&before.reach(&Who::Key(c.author))).limited(&c.by);
        let mut j = Judge { c, before, after, me, met: RefCell::new(met), asks: RefCell::default(), lifted: RefCell::default(), everywhere, used: RefCell::default(), heirs: Vec::new() };
        j.judge().map(|()| (j.asks.take(), j.used.take()))
    };
    let met = |asks: &BTreeSet<Seat>| -> Vec<Id> { c.met.iter().copied().chain(asks.iter().map(|s| s.id)).collect() };
    let worked_out = || -> Result<(BTreeSet<Seat>, BTreeSet<Id>), Refusal> {
        let (mut asks, mut used) = under(c.met.clone())?;
        // What one row asks for is met for the next, and the rows of sets stand in the order of numbers that each device gives by itself. So whatever hangs on that order goes: first
        // the rules that the others make needless, those from above first (as `find` prefers the nearest), and then the powers that one row used before another one asked
        if asks.len() > 1 {
            let mut order: Vec<Seat> = asks.iter().cloned().collect();
            order.sort_by(|a, b| (Some(&a.place) == c.from.as_ref(), a.depth, b.id).cmp(&(Some(&b.place) == c.from.as_ref(), b.depth, a.id)));
            for seat in order {
                let mut others = asks.clone();
                others.remove(&seat);
                if under(met(&others)).is_ok_and(|(more, _)| more.is_empty()) {
                    asks = others
                }
            }
        }
        if !asks.is_empty() {
            used = under(met(&asks))?.1
        }
        Ok((asks, used))
    };
    match worked_out() {
        Err(refused) => Verdict { refused: Some(refused), asks: Vec::new(), used: Vec::new() },
        Ok((asks, used)) => Verdict { refused: None, asks: asks.into_iter().map(|s| s.id).collect(), used: used.into_iter().collect() },
    }
}

/// Somebody's or a set's own powers alone.
fn alone(has: impl IntoIterator<Item = Has>) -> Reach {
    Reach { has: has.into_iter().collect(), ..Reach::default() }
}
/// Whether the first power counts as the same under another name, as far as its words and its end go: nothing else makes it less than the second.
fn stands_for(o: &Has, p: &Has) -> bool {
    o.power.loan == p.power.loan && o.power.lends >= p.power.lends && o.power.laws.iter().all(|l| p.power.laws.contains(l)) && o.power.only.iter().all(|n| p.power.only.contains(n))
}
/// For what the same power would be given or lent once more.
fn use_of(p: &Power) -> Use<'_> {
    if p.given() { Use::Give(&p.laws) } else { Use::Lend(None) }
}
/// The words that a power gives and that one of these rules is about. Of all that it has of apps by `*` those that a rule names are told too.
fn held_back(rules: &[Rule], w: Word, p: &Power) -> Vec<Word> {
    let mut all: Vec<Word> = rules.iter().any(|r| r.about(w)).then_some(w).into_iter().collect();
    if w == EVERY {
        for r in rules.iter().filter(|r| r.to == 0) {
            if let Apps::These(some) = &r.apps {
                all.extend(some.iter().filter(|x| p.gives(**x) && !p.names(**x)))
            }
        }
    }
    all
}

fn changed_in(old: &Row, new: &Row) -> u16 {
    (old.flags ^ new.flags) & new.flags
}
fn no<T>(why: Why, who: Option<&Who>, word: Word, place: &[u8]) -> Result<T, Refusal> {
    Err(Refusal { why, who: who.cloned(), word, place: place.to_vec() })
}

impl Judge<'_> {
    fn judge(&mut self) -> Result<(), Refusal> {
        let c = self.c;
        let mut who = index::touched(&c.edits, &self.before, &self.after);
        let places: Vec<&[u8]> = c.edits.keys().filter(|k| k[0] == CONDITION).map(|k| &k[1..]).collect();
        self.heirs = self.heirs(&who);
        for name in c.edits.keys().filter(|k| k[0] == TOPIC) {
            self.topic(&name[1..])?
        }
        for p in &places {
            self.rules(p)?
        }
        for w in &who {
            self.row(w)?
        }
        let all = who.clone();
        who.retain(|w| !self.heirs.iter().any(|h| h.0 == *w));
        self.voices(&who)?;
        self.receivers(&who, &places)?;
        match index::shuts_out(&self.before, &self.after, &all, c.at) {
            Some((why, place)) => no(why, None, GOVERN, &place),
            None => Ok(()),
        }
    }

    /// Whether enough agreed by this rule, or the author meets it by using the word that it asks for.
    fn is_met(&self, place: &[u8], rule: &Rule) -> bool {
        self.met.borrow().contains(&rule.id) || (!self.c.proposed && uses(&self.before, &self.me, place, rule, self.c.at))
    }
    fn ask(&self, seat: Seat) {
        self.met.borrow_mut().push(seat.id);
        self.asks.borrow_mut().insert(seat);
    }
    fn find(&self, r: &Reach, q: &Question) -> Found {
        let mut q = q.clone();
        q.but.extend(self.lifted.borrow().iter());
        self.before.find(r, &q, &Given { met: &self.met.borrow(), from: self.c.from.as_deref(), proposed: self.c.proposed }, self.c.at)
    }
    /// Whether the author has one of these now, by the rules that are met.
    fn surely(&self, any: &[Question]) -> bool {
        self.has_now(&self.me, any)
    }
    fn has_now(&self, r: &Reach, any: &[Question]) -> bool {
        let found = any.iter().map(|q| (q.least, self.find(r, q))).find(|(least, f)| f.until >= *least);
        found.map(|(_, f)| self.used.borrow_mut().extend(f.links)).is_some()
    }
    /// Whether the author has one of these, or would if some rules were met: then they are asked.
    fn has(&self, any: &[Question]) -> bool {
        self.has_as(&self.me, any)
    }
    fn has_as(&self, r: &Reach, any: &[Question]) -> bool {
        if self.has_now(r, any) {
            return true;
        }
        let Some(found) = any.iter().map(|q| self.find(r, q)).find(|f| !f.asks.is_empty()) else { return false };
        self.used.borrow_mut().extend(found.links);
        for seat in found.asks {
            self.ask(seat)
        }
        true
    }
    /// What it takes to give a word at a place, or to lend it. An app's words, and what acts are called, are for whoever governs there to give, who need not have
    /// them: nobody has a new one yet. Who somebody is, who keeps the log and who comes in, is said for the whole log. `apps`: what is left out of `EVERY`.
    /// `only`: the narrowings that go along with the word. To have another one in its place, they don't.
    fn to_give<'q>(&self, w: Word, at: &'q [u8], least: i64, by: Use<'q>, apps: &'q [Word], only: Narrowed<'q>) -> Vec<Question<'q>> {
        let of = |w: Word, at: &'q [u8]| Question { by, apps, ..Question::of(w, at, least) };
        let itself = Question { only, ..of(w, at) };
        match w {
            _ if matches!(by, Use::Lend(_) | Use::PassOn(_)) => vec![itself],
            VOUCH | HOST => vec![itself, of(GOVERN, ROOT)],
            ENTER => vec![of(ADMIT, at)],
            RENEW => vec![of(GOVERN, at)],
            w if w >= EVERY => vec![itself, of(GOVERN, at)],
            _ => vec![itself],
        }
    }
    /// Whether the author may say that a vote has this word from now on, or whoever a rule kept it from. No tied loan is enough.
    fn lets_have(&self, w: Word, at: &[u8], least: i64) -> bool {
        self.has(&self.to_give(w, at, least, Use::Decide, &[], Narrowed::NONE))
    }
    /// The same, also (`below`) at a place further down than where it is given: there it is enough to stand as those do who get it, under `rules`. What the
    /// author has to have is looked at where it is given, and what becomes of a rule down there where that is changed. `any`: what is else enough.
    fn hands(&self, rules: &Side, w: Word, at: &[u8], least: i64, below: bool, any: &[Question]) -> bool {
        let stands = |w: Word| {
            let (asked, met) = (rules.asked(w, at), self.met.borrow());
            let counting = Counting::BelowOr(&met);
            rules.under(&self.me, w, at, &asked, &counting) >= least
                || asked.rules.iter().any(|(place, r)| r.counts() && met.contains(&r.id) && asked.passes(depth(place), r.about(GOVERN), &counting))
        };
        (below && (stands(w) || ((w == VOUCH || w == HOST || w >= EVERY) && stands(GOVERN)))) || self.has(any)
    }
    /// Why something isn't enough that the author has: they haven't got it at all (`otherwise`), or not in a way that is good for this.
    fn why_not(&self, otherwise: Why, r: &Reach, q: &Question) -> Why {
        let had = self.find(r, &Question { by: Use::Act, ..q.clone() });
        if had.until < q.least && had.asks.is_empty() {
            let narrowed = self.find(r, &Question { by: Use::Act, only: Narrowed::Any, ..q.clone() });
            return if narrowed.until < q.least && narrowed.asks.is_empty() { otherwise } else { Why::Only };
        }
        match q.by {
            Use::Give(_) => {
                let mut lines: Vec<Chain> = q.words.iter().flat_map(|w| self.before.lines(r, &Sought { but: q.apps, only: q.only, ..Sought::of(*w, q.at) })).collect();
                lines.retain(|c| c.line.until >= q.least);
                if lines.iter().any(|c| grants::may_give(c.line)) {
                    Why::Laws
                } else if lines.iter().any(|c| c.line.loans == 0 && c.line.left > 0) {
                    // (they were let in by a tied loan, and have it by being in)
                    Why::Tied
                } else {
                    Why::Lent
                }
            }
            Use::Lend(_) => Why::Lent,
            Use::PassOn(_) => {
                let lines = q.words.iter().flat_map(|w| self.before.lines(r, &Sought { but: q.apps, only: q.only, ..Sought::of(*w, q.at) }));
                if lines.filter(|c| c.line.until >= q.least).any(|c| grants::may_lend(c.line)) { Why::Laws } else { Why::Lent }
            }
            Use::Decide => Why::Tied,
            _ => otherwise,
        }
    }
    fn refused<T>(&self, otherwise: Why, who: Option<&Who>, w: Word, place: &[u8], any: &[Question]) -> Result<T, Refusal> {
        let why = any.iter().map(|q| self.why_not(otherwise, &self.me, q)).find(|why| *why != otherwise).unwrap_or(otherwise);
        no(why, who, w, place)
    }
    /// Whether the author may do one of these there, by a power on which nothing rests that would go with it.
    fn door(&self, words: &[Word], at: &[u8], who: Option<&Who>) -> Result<(), Refusal> {
        self.door_by(Use::Decide, words, at, who)
    }
    fn door_by(&self, by: Use, words: &[Word], at: &[u8], who: Option<&Who>) -> Result<(), Refusal> {
        let any: Vec<Question> = words.iter().map(|w| Question { by, ..Question::of(*w, at, self.c.at) }).collect();
        if self.has(&any) { Ok(()) } else { self.refused(Why::Door, who, words[0], at, &any) }
    }
    /// To take a word from somebody at a place: whoever could give it may, and whoever governs there and passes what is asked for the word.
    fn to_take<'q>(&self, w: Word, at: &'q [u8], least: i64, p: &'q Power, lent: bool, only: Narrowed<'q>) -> Vec<Question<'q>> {
        let mut any = if lent { Vec::new() } else { self.to_give(w, at, least, use_of(p), &p.but_apps, only) };
        any.push(Question { also: vec![w], ..Question::of(GOVERN, at, self.c.at) });
        any
    }
    /// Until when somebody has a word, or an app's power `EVERY`, as it is had by this power or more freely: by it, and by every line with no narrowing that it hasn't.
    fn until(rules: &Side, r: &Reach, w: Word, at: &[u8], h: &Has, counting: &Counting) -> i64 {
        let mut lines = rules.lines(r, &Sought { but: &h.power.but_apps, only: Narrowed::Any, ..Sought::of(w, at) });
        lines.retain(|c| c.links.last() == Some(&h.id) || c.only.iter().all(|n| h.power.only.contains(n)));
        latest(&lines, &rules.asked(w, at), counting)
    }
    /// Whether the author meets a rule, for a change of what it is about or of who counts in it: by its own agreement, which is enough whatever it is about,
    /// or with this word at `at` by another of its ways.
    fn takes(&self, w: Word, at: &[u8], place: &[u8], rule: &Rule) -> bool {
        let any = [Question { too: Some((place, rule)), by: Use::Decide, ..Question::of(w, at, self.c.at) }];
        if self.is_met(place, rule) || self.surely(&any) {
            return true;
        }
        let above = self.c.from.as_deref().is_some_and(|from| from != place && above(from, place)) && rule.ways.contains(&Way::Above);
        if rule.counts() && !above {
            self.ask(Seat::of(place, rule));
            return true;
        }
        if self.has(&any) {
            return true;
        }
        if rule.counts() {
            self.ask(Seat::of(place, rule))
        }
        rule.counts()
    }

    /// Whether the author stands everywhere below the place of this row as those do who have it, under `rules`: then `hands` holds at each place down
    /// there. A rule below is passed from here by nothing but `govern` beside the word, and by that of everybody alike. So it is enough to have both here or
    /// above, and to pass what is asked here. `shown`: who else is known to have it.
    fn covers(&self, rules: &Side, shown: &[Reach], w: Word, p: &Power, least: i64) -> bool {
        if self.everywhere {
            return false;
        }
        let met = self.met.borrow();
        let has = |r: &Reach, w: Word, asked: &Asking, decided: bool, counting: &Counting, least: i64| {
            let mut lines = rules.lines(r, &Sought { but: &p.but_apps, ..Sought::of(w, &p.place) });
            lines.retain(|c| decided || c.line.governs);
            latest(&lines, asked, counting) >= least
        };
        let mine = |w: Word| {
            let (asked, counting) = (rules.asked(w, &p.place), Counting::BelowOr(&met));
            let decided = asked.heads.iter().any(|(_, h)| met.contains(&h.id));
            has(&self.me, w, &asked, decided, &counting, least)
                || asked.rules.iter().any(|(at, r)| r.counts() && met.contains(&r.id) && (decided || r.about(GOVERN)) && asked.passes(depth(at), r.about(GOVERN), &counting))
        };
        mine(w) || ((w == VOUCH || w == HOST || w >= EVERY) && mine(GOVERN)) || shown.iter().any(|s| has(s, w, &rules.asked(w, &p.place), false, &Counting::Below, p.until))
    }

    /// What `is` has and `was` hadn't, or not for as long, under these rules: by which power, `(word, place, until, below)`. `below`: it was given further up.
    /// `least`: how long the author has to have what somebody has until then. `shown`: who has it too.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)] // what changed and what to do with it, for one caller's two sides
    fn more(
        &self, rules: &Side, was: &Reach, is: &Reach, shown: &[Reach], least: &dyn Fn(i64) -> i64,
        each: &mut dyn FnMut(&Has, Word, &[u8], i64, bool) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let all = was.lacks & !is.lacks != 0 || was.agent != is.agent || was.gone != is.gone;
        let mut new = |h: &Has, w: Word, place: &[u8], below: bool| {
            let until = |r: &Reach| Self::until(rules, r, w, place, h, &Counting::Below);
            let now = until(is);
            if now >= self.c.at && now > until(was) { each(h, w, place, now, below) } else { Ok(()) }
        };
        let (mut governing, mut others) = (Vec::new(), Vec::new());
        for h in &is.has {
            let p = &h.power;
            if !all && was.has.iter().any(|o| p.within(&o.power) && o.until >= h.until) {
                continue;
            }
            for w in p.each() {
                new(h, w, &p.place, false)?;
                if w == EVERY {
                    for x in way(&p.place).iter().flat_map(|q| held_back(&rules.rules(q), EVERY, p)).filter(|x| *x != EVERY) {
                        new(h, x, &p.place, false)?
                    }
                }
            }
            if p.governs() { governing.push(h) } else { others.push(h) }
        }
        // Without `govern` beside it nothing passes a rule that stands below it
        if !self.everywhere {
            others.clear()
        }
        for h in governing.into_iter().chain(others) {
            let p = &h.power;
            let mut places: Option<Vec<Vec<u8>>> = None;
            for w in p.each().filter(|w| !self.covers(rules, shown, *w, p, least(h.until))) {
                for place in places.get_or_insert_with(|| rules.ruled(&p.place)).iter().filter(|place| **place != p.place) {
                    for x in held_back(&rules.rules(place), w, p) {
                        new(h, x, place, true)?
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether somebody else agreed too, whose word a rule of the page about who is let in asks for, or has to agree first.
    fn others(&self) -> bool {
        let several = |w: &Way| matches!(w, Way::Agree(a) if a.need > 1 || a.of > 0);
        let rules = self.before.rules(ROOT);
        let them: Vec<&Rule> = rules.iter().filter(|r| (r.about(ADMIT) || r.about(GOVERN)) && r.counts() && r.ways.iter().all(several)).collect();
        if them.iter().any(|r| self.is_met(ROOT, r)) {
            return true;
        }
        let Some(first) = them.first() else { return false };
        self.ask(Seat::of(ROOT, first));
        true
    }
    /// Whether a key of the author's person came back after the author's key: whoever holds the older one may be who took it.
    fn came_back(&self, who: &Who, row: &Row) -> bool {
        let my_key = Who::Key(self.c.author);
        let since = |r: &Row| r.came.map_or(NOT_HELD, |c| c.1);
        let mine = self.before.row(&my_key);
        if *who == my_key || row.whose.is_none() || row.whose != mine.whose || since(row) <= since(&mine) {
            return false;
        }
        // What came in through the author stays theirs to remove
        let (mut at, mut steps) = (row.came, 0);
        while let Some((through, _)) = at {
            if through == self.c.author {
                return false;
            }
            if steps == 16 {
                break;
            }
            let ring = Who::Key(through);
            let was = self.before.row(&ring);
            // With the keyring that let it in it goes too: somebody else may have used that. Then the keyring is what counts
            if was.flags & GONE == 0 && self.after.row(&ring).flags & GONE != 0 {
                return self.came_back(&ring, &was);
            }
            at = was.came;
            steps += 1;
        }
        !self.others()
    }
    /// The powers that name somebody no more, and those that do so now. Each goes by its id: one that says the same under another id is another power, on which nothing hangs
    /// that hung on the first, and which its author made. So that one went and one came, and whoever puts it in the place of the other may do both.
    fn exchanged(&self, who: &Who) -> (Vec<Has>, Vec<Has>) {
        let own = |(id, power): (Id, Rc<Power>)| Has { id, until: power.until, via: 0, power, tie: NO_TIE };
        let (mut gone, mut come) = (self.before.powers_of(who), Vec::new());
        for (id, p) in self.after.powers_of(who) {
            match gone.iter().position(|(was, o)| *was == id && (o.same(&p) || self.follows(o, &p))) {
                Some(i) => {
                    gone.swap_remove(i);
                }
                None => come.push((id, p)),
            }
        }
        gone.retain(|(id, o)| !self.after.power(id).is_some_and(|p| self.goes_along(o, &p)));
        come.retain(|(id, p)| !self.before.power(id).is_some_and(|o| self.goes_along(&o, p)));
        (gone.into_iter().map(own).collect(), come.into_iter().map(own).collect())
    }
    /// Whether a loan only hangs on another power now, which takes the place of the one that is gone. Where nothing does, it names one that isn't there and gives
    /// nothing: no id is used twice.
    fn follows(&self, o: &Power, p: &Power) -> bool {
        let (Some(a), Some(b)) = (&o.loan, &p.loan) else { return false };
        let (LentFrom::Row(was), LentFrom::Row(is)) = (a.from, b.from) else { return false };
        let same = o.same(&Power { loan: Some(Loan { from: a.from, ..b.clone() }), ..p.clone() });
        same && self.before.power(&was).is_some() && self.after.power(&was).is_none() && self.before.power(&is).is_none()
    }
    /// Whether a power goes along with a key that is known now to be this person's.
    fn goes_along(&self, o: &Power, p: &Power) -> bool {
        let (Who::Key(k), Who::Person(n)) = (&o.who, &p.who) else { return false };
        o.same(p) && self.c.facts.iter().any(|f| matches!(f, Fact::Vouched { key, person } | Fact::Asked { key, person } if key == k && person == n))
    }

    /// Whether it is shown of somebody that they are in this set until then, or not any more: by what they showed, or since a key that was in it, and was nobody's, is theirs now.
    fn shows(&self, who: &Who, (set, until): (u32, i64)) -> bool {
        self.c.facts.iter().any(|f| match f {
            Fact::Shown { who: w, set: s } => w == who && *s == set,
            Fact::Vouched { key, person } if *who == Who::Person(*person) => {
                let key = self.before.row(&Who::Key(*key));
                key.flags & ACTS == 0 && key.sets.iter().any(|s| s.0 == set && s.1 >= until)
            }
            _ => false,
        })
    }
    /// Of the powers that somebody has now, those that were given and that come neither from an invitation of theirs nor from a key that is theirs now and has them no more: each
    /// that is there lets them have one.
    fn given_besides(&self, who: &Who, come: &[Has]) -> Vec<Has> {
        let taken = self.c.facts.iter().filter_map(|f| match f {
            Fact::Shown { who: w, set } if w == who && self.before.row(&Who::Set(*set)).flags & INVITATION != 0 => Some(self.before.powers_of(&Who::Set(*set))),
            _ => None,
        });
        let moved = self.c.facts.iter().filter_map(|f| match f {
            Fact::Vouched { key, person } if *who == Who::Person(*person) => Some(self.before.powers_of(&Who::Key(*key)).into_iter().filter(|(id, _)| self.after.power(id).is_none()).collect::<Vec<_>>()),
            _ => None,
        });
        let mut left: Vec<Rc<Power>> = taken.flatten().chain(moved.flatten()).map(|(_, p)| p).collect();
        let brought = |h: &Has, left: &mut Vec<Rc<Power>>| {
            let fits = |o: &Rc<Power>| h.power.within(o) && o.until >= h.until;
            left.iter().position(|o| h.power.same(o)).or_else(|| left.iter().position(fits)).map(|i| left.swap_remove(i)).is_some()
        };
        come.iter().filter(|h| h.power.given() && !brought(h, &mut left)).cloned().collect()
    }
    /// Whether nothing changes about somebody but what is shown of them. Then nobody is asked who they are; whatever else the same entry says of them is judged as if nothing
    /// were shown. `key`: what is shown is whose this key is, and what it had goes to them.
    fn is_shown_alone(&self, who: &Who, key: bool) -> bool {
        let (old, new) = (self.before.row(who), self.after.row(who));
        let (gone, come) = self.exchanged(who);
        let moved = |a: &Row, b: &Row| a.sets.iter().filter(|s| !b.sets.contains(s)).all(|s| self.shows(who, *s));
        new.flags & GONE == 0
            && (old.flags ^ new.flags) & BANNED == 0
            && moved(&new, &old)
            && (key || (moved(&old, &new) && gone.iter().all(|h| !h.power.given() || h.power.ends)))
            && self.given_besides(who, &come).is_empty()
    }

    fn is_mine(&self, person: Option<[u8; 32]>) -> bool {
        person.is_some() && person.map(Who::Person) == self.me.person && !self.me.gone
    }
    fn is_confirmed(&self) -> bool {
        self.me.flags & UNCONFIRMED == 0
    }
    /// Whether the author speaks for their person about the agents that these answer for. Where a sign-in is enough to come in it is enough for that too:
    /// an agent that they make or give a key has no more by it than such a device (`row`).
    fn is_believed(&self) -> bool {
        self.is_confirmed() || signs_in(&self.before)
    }
    /// Who the author lends as: their person, or the key itself where nobody confirmed yet that it is theirs, or it is a keyring of theirs.
    fn as_lender(&self) -> Who {
        match &self.me.person {
            Some(person) if self.is_confirmed() => person.clone(),
            _ => Who::Key(self.c.author),
        }
    }
    /// Whether a sign-in begins this agent, whose key signed along: as somebody's who signs in by this very change (`true`), or who asked before and is let in now.
    fn is_signed_for(&self, agent: &Who) -> Option<bool> {
        let Who::Person(id) = agent else { return None };
        let boss = self.after.row(agent).whose.filter(|_| self.is_new_agent(agent))?;
        let its = |key: &[u8; 32]| self.after.row(&Who::Key(*key)).whose == Some(*id);
        self.c.facts.iter().find_map(|f| match f {
            Fact::Vouched { key, person } if *person == boss && *key == self.c.author && its(key) => Some(true),
            Fact::Asked { key, person } if *person == boss && its(key) => Some(false),
            _ => None,
        })
    }
    /// Whether nobody knew of this agent before.
    fn is_new_agent(&self, agent: &Who) -> bool {
        let old = self.before.row(agent);
        self.after.row(agent).flags & AGENT != 0 && old.flags & !KINDS == 0 && old.whose.is_none() && old.may.is_empty() && old.sets.is_empty() && old.inside.is_empty()
    }
    /// Whether the author answers for this agent, or now begins to, which `row` judges.
    fn answers_for(&self, agent: &Who) -> bool {
        let boss = |s: &Side| Some(s.row(agent)).filter(|r| r.flags & AGENT != 0).and_then(|r| r.whose);
        let (was, is) = (self.is_mine(boss(&self.before)), self.is_mine(boss(&self.after)));
        (self.is_believed() && (was || is)) || (is && self.is_new_agent(agent)) || self.is_signed_for(agent) == Some(true)
    }
    /// Whether somebody lends only what the author answers for: it is them, an agent of theirs, or a device that one of these made by a loan, as far down as loans go.
    fn is_under_me(&self, who: &Who, steps: u8) -> bool {
        let row = self.before.row(who);
        *who == Who::Key(self.c.author)
            || *who == self.as_lender()
            || (row.flags & AGENT != 0 && self.answers_for(who))
            || (row.flags & DEPUTY != 0
                && steps > 0
                && ((self.is_confirmed() && self.is_mine(row.whose))
                    || self.before.powers_of(who).iter().any(|(_, p)| p.loan.as_ref().is_some_and(|l| self.is_under_me(&l.lender, steps - 1)))))
    }
    /// Whether an agent comes in here where whoever answers for it is: then nobody is asked.
    fn comes_along(&self, agent: &Who, place: &[u8]) -> bool {
        let row = self.after.row(agent);
        let Some(boss) = row.whose.filter(|_| row.flags & AGENT != 0 && self.answers_for(agent)) else { return false };
        // (by a sign-in both come in at `/`, if that is enough there: `enter`)
        in_at(&self.after.reach(&Who::Person(boss)).inside, place).is_some_and(|i| i.1 >= self.c.at) || (place == ROOT && self.is_signed_for(agent) == Some(true))
    }
    /// Whether nobody changes at this place what anybody has. Whoever lifts it from above may.
    fn is_frozen(&self, place: &[u8]) -> bool {
        let lifted = self.lifted.borrow();
        way(place).iter().any(|p| self.before.rules(p).iter().any(|r| r.sealed() && r.about(ADMIT) && !lifted.contains(&r.id)))
    }
    /// Whether the author may end a power whatever it says: it names nobody but them, or they have one above it on its line. What ends with who answers for an agent
    /// goes along with them.
    fn ends_freely(&self, h: &Has) -> bool {
        let p = &h.power;
        // (a set that takes in everybody makes nobody stand above anything, and neither does what is over, or what the author doesn't go by)
        let mine = |id: &Id| self.me.has.iter().any(|o| o.id == *id && o.until >= self.c.at && (self.me.only.is_empty() || self.me.only.contains(id)) && !index::is_open(o.via));
        let on_its_line = |w: Word| self.before.lines_of(&h.id, &Sought { only: Narrowed::Any, ..Sought::of(w, &p.place) }).iter().any(|c: &Chain| c.links.iter().any(|id| *id != h.id && mine(id)));
        let above = p.loan.as_ref().is_some_and(|l| self.is_under_me(&l.lender, grants::MAX_LOANS) || p.each().any(on_its_line));
        let boss = || self.before.row(&p.who).whose.map(Who::Person);
        let along = p.ends && boss().is_some_and(|b| in_at(&self.after.reach(&b).inside, &p.place).is_none());
        let itself = p.who == Who::Key(self.c.author) || p.who == self.as_lender();
        along || (grants::may_end_power(itself, above, false, false) && !self.is_frozen(&p.place))
    }

    /// A power that is lent (docs/POWERS.md §2.2): whoever lends it has each word that it names, and may pass it on. Its end, its laws, its narrowings and the rules are looked at
    /// whenever it is used, since the line of its lender goes with it.
    fn lend(&self, who: &Who, h: &Has) -> Result<(), Refusal> {
        let (p, at) = (&h.power, self.c.at);
        let Some(loan) = &p.loan else { return Ok(()) };
        // By a sign-in somebody lends to an agent that they make with it. Nobody confirmed that it is them, so it is as little as such a device of theirs has
        let signed = self.is_signed_for(who).is_some() && self.after.row(who).whose.map(Who::Person).as_ref() == Some(&loan.lender);
        let me = if signed {
            let mut r = Reach::clone(&self.before.reach(&loan.lender));
            r.lacks |= UNCONFIRMED_LACKS;
            r
        } else if loan.lender == self.as_lender() {
            self.me.clone()
        } else {
            return no(Why::Theirs, Some(who), p.each().next().unwrap_or(READ), &p.place);
        };
        let plain = match who {
            Who::Set(n) => *n >= FIRST_SET && self.after.row(who).flags & (ORG | INVITATION | ELSEWHERE) == 0,
            _ => true,
        };
        if !plain {
            return no(Why::Door, Some(who), ADMIT, &p.place);
        }
        let deputy = matches!(who, Who::Key(_)) && self.after.row(who).flags & DEPUTY != 0 && self.before.row(who).flags & DEPUTY == 0;
        if !signed && !self.answers_for(who) && !deputy && !self.has_as(&me, &[Question::of(ADMIT, &p.place, at)]) {
            return no(Why::Door, Some(who), ADMIT, &p.place);
        }
        let from = match &loan.from {
            LentFrom::Me => None,
            LentFrom::Row(id) => Some(id),
        };
        let q = |w: Word| Question { by: Use::Lend(from), apps: &p.but_apps, only: Narrowed::Any, ..Question::of(w, &p.place, at) };
        let may = |w: Word| {
            let first = |c: &Chain| c.line.loans == 0 && grants::may_lend(c.line);
            match self.before.lend(w, &p.place) {
                grants::Lend::Any => true,
                grants::Lend::Once => self.before.lines(&me, &Sought { only: Narrowed::Any, ..Sought::of(w, &p.place) }).iter().any(first),
                grants::Lend::Never => false,
            }
        };
        // `*` is whatever there is to lend, now and later: one word is enough
        if p.all {
            if p.each().filter(|w| may(*w)).any(|w| self.has_now(&me, &[q(w)])) || p.each().filter(|w| may(*w)).any(|w| self.has_as(&me, &[q(w)])) {
                return Ok(());
            }
            return no(Why::Lent, Some(who), p.each().next().unwrap_or(EVERY), &p.place);
        }
        for w in p.each() {
            if !may(w) {
                return no(Why::Lent, Some(who), w, &p.place);
            }
            if !self.has_as(&me, &[q(w)]) {
                return no(self.why_not(Why::Gives, &me, &q(w)), Some(who), w, &p.place);
            }
        }
        Ok(())
    }

    /// Who answers for an agent: whoever says so for themselves, by a new one or where they were asked. `true`: it is theirs to say.
    fn answerer(&self, who: &Who, old: &Row, new: &Row) -> Result<bool, Refusal> {
        let Who::Person(agent) = who else { return Ok(false) };
        if (old.flags | new.flags) & AGENT == 0 || new.flags & GONE != 0 {
            return Ok(false);
        }
        let newly = self.is_new_agent(who);
        // Nobody becomes an agent who was somebody, and no agent ceases to be one
        if new.flags & AGENT == 0 || (old.flags & AGENT == 0 && !newly) {
            return no(Why::Theirs, Some(who), ADMIT, ROOT);
        }
        if !newly && old.whose == new.whose {
            return Ok(false);
        }
        let Some(person) = new.whose else {
            // Whoever answers lets it rest, and it does when they are gone. Whoever lets people in begins one that nobody answers for yet
            let left = || old.whose.is_some_and(|p| self.after.row(&Who::Person(p)).flags & (GONE | BANNED) != 0);
            // (so does whoever lets people in and could give it all that it was given)
            return if self.answers_for(who) { Ok(true) } else if newly || left() || self.could_give_all(who, old) { Ok(false) } else { no(Why::Theirs, Some(who), ADMIT, ROOT) };
        };
        let asked = self.c.facts.contains(&Fact::Answers { agent: *agent, person }) && self.is_mine(new.whose) && self.is_believed();
        if self.after.row(&Who::Person(person)).flags & AGENT == 0 {
            if asked || (newly && self.answers_for(who)) {
                return Ok(true);
            }
            // (they asked for it when they signed in, and whoever lets people in says yes)
            if newly && self.is_signed_for(who).is_some() {
                return Ok(false);
            }
        }
        no(Why::Theirs, Some(who), ADMIT, ROOT)
    }
    /// Whether the author could give somebody all that they were given, by name or by the sets that they are in, also while it rests.
    fn could_give_all(&self, who: &Who, row: &Row) -> bool {
        let mut sets = row.sets.clone();
        self.before.go_up(&mut sets);
        let all = [who.clone()].into_iter().chain(sets.iter().map(|s| Who::Set(s.0))).flat_map(|w| self.before.powers_of(&w));
        all.filter(|(_, p)| p.given() && p.until >= self.c.at)
            .all(|(_, p)| p.each().all(|w| self.has(&self.to_give(w, &p.place, p.until, use_of(&p), &p.but_apps, Narrowed::Kept(&p.only)))))
    }
    /// Where somebody is let in by this row, or isn't any more.
    fn places_of(old: &Row, new: &Row) -> (Places, Places) {
        let left = |a: &Row, b: &Row| a.inside.iter().filter(|i| !b.inside.contains(i)).cloned().collect();
        (left(new, old), left(old, new))
    }

    /// A set, person or key whose row is another one, or whom another power names.
    fn row(&self, who: &Who) -> Result<(), Refusal> {
        let (old, new) = (self.before.row(who), self.after.row(who));
        let (was, is) = (self.before.reach(who), self.after.reach(who));
        let at = self.c.at;
        // A set gets its name by whoever is shown to be in it
        if let Who::Set(n) = who {
            if *old == Row::default() && *new == (Row { flags: ORG, ..Row::default() }) && self.c.facts.iter().any(|f| matches!(f, Fact::Shown { set, .. } if set == n)) {
                return Ok(());
            }
        }
        // What this key or person shows for themselves. It says that they are in these sets, or not any more, and lets them in by it. For whatever else the entry makes of them
        // it stands for nothing
        let mut shown: Vec<Reach> = Vec::new();
        let (mut vouched, mut asked) = (false, false);
        for f in &self.c.facts {
            match f {
                Fact::Vouched { key, person } if *who == Who::Key(*key) && new.whose == Some(*person) => vouched = new.flags & ACTS != 0,
                Fact::Vouched { key, person } if *who == Who::Person(*person) => shown.push(Reach::clone(&self.before.reach(&Who::Key(*key)))),
                Fact::Asked { key, person } if *who == Who::Key(*key) && new.whose == Some(*person) => asked = true,
                Fact::Shown { who: w, set } if w == who => shown.push(Reach::clone(&self.before.reach(&Who::Set(*set)))),
                _ => {}
            }
        }
        // What a key lacks until somebody confirms it, it will have: whoever gives it that has it now. (Not where a sign-in is
        // enough to come in, or a keyring that a host has lets it in: these say only who it is, and whoever confirms it later is judged then.)
        let (mut had, mut will) = (Reach::clone(&was), Reach::clone(&is));
        let sure = vouched || (asked && signs_in(&self.before));
        if !sure && self.me.flags & KEPT == 0 {
            if was.lacks & !is.lacks == 0 {
                had.lacks = 0
            }
            will.lacks = 0
        }
        let confirmed = self.is_confirmed();
        let key = matches!(who, Who::Key(_));
        let itself = *who == Who::Key(self.c.author);
        let ends = new.flags & GONE != 0;
        // The key of an agent is changed by itself, and by whoever answers for it. Nobody else makes one, or they would be that agent
        let agent_of = |r: &Row| r.whose.filter(|_| key && r.flags & ACTS != 0).map(Who::Person).filter(|p| [&self.before, &self.after].iter().any(|s| s.row(p).flags & AGENT != 0));
        let agents = agent_of(&old).or_else(|| agent_of(&new));
        // (whom only a sign-in service vouches for confirms none by it)
        let as_sure = confirmed || ends || new.flags & UNCONFIRMED != 0 || old.flags & (ACTS | UNCONFIRMED) == ACTS;
        let agents_key = as_sure && agents.as_ref().is_some_and(|a| self.answers_for(a) || (self.is_believed() && self.me.person.as_ref() == Some(a)));
        let signed = agents.as_ref().is_some_and(|a| self.is_signed_for(a).is_some());
        if agents.is_some() && !ends && old.whose != new.whose && (old.whose.is_some() || !(agents_key || signed || vouched)) {
            return no(Why::Theirs, Some(who), ADMIT, ROOT);
        }
        let begun = self.answerer(who, &old, &new)?;
        // One's own: a key of the same person, their agents and the keys that those let in for them
        let my_key = key && old.flags & (ACTS | KEYRING | DEPUTY) != 0 && (old.whose == new.whose || ends) && self.is_mine(old.whose) && (confirmed || old.flags & UNCONFIRMED != 0);
        let my_agent = old.flags & AGENT != 0 && matches!(who, Who::Person(_)) && self.is_believed() && self.is_mine(old.whose) && (old.whose == new.whose || ends || begun);
        // (a device that a loan made is for whoever lent it that to take away)
        let my_deputy = old.flags & DEPUTY != 0 && ends && self.is_under_me(who, grants::MAX_LOANS);
        let my_self = matches!(who, Who::Person(p) if self.is_mine(Some(*p))) && ends && confirmed;
        let own = my_key || my_agent || my_deputy || my_self || agents_key || begun || (itself && ends);
        // An agent is another user, also to whoever answers for it: what it is given takes what it takes for anybody
        let agent = (old.flags | new.flags) & AGENT != 0;
        let owned = own && !agent;
        if key && old.flags & GONE == 0 && (ends || (old.whose.is_some() && old.whose != new.whose)) && self.came_back(who, &old) {
            return no(Why::Theirs, Some(who), ADMIT, ROOT);
        }
        // How a key came in is said when it comes in, and then only taken back, or passed on: when the keyring goes by which it came, it counts as come
        // in by the one that let that keyring in, as late as before
        let through = |k: &[u8; 32]| *k == self.c.author || self.before.row(&Who::Key(self.c.author)).came.is_some_and(|c| c.0 == *k);
        let new_here = changed_in(&old, &new) & (JOINED | KEYRING) != 0;
        let passed_on = |(k, t): ([u8; 32], i64)| {
            let mut at = old.came.filter(|c| c.1 == t);
            for _ in 0..16 {
                let Some((ring, _)) = at else { return false };
                let ring = Who::Key(ring);
                if self.after.row(&ring).flags & GONE == 0 {
                    return false;
                }
                at = self.before.row(&ring).came;
                if at.is_some_and(|c| c.0 == k) {
                    return true;
                }
            }
            false
        };
        let heir = self.heirs.iter().find(|h| h.0 == *who);
        // (an heir may stand where the one before it stood)
        if heir.is_none_or(|h| h.1 != new.came) && new.came != old.came && new.came.is_some_and(|c| (c.1 > at || !through(&c.0) || !new_here) && !passed_on(c)) {
            return no(Why::Theirs, Some(who), ADMIT, ROOT);
        }
        // Nobody who was removed gets keys or agents
        let out = |p: &[u8; 32]| self.after.row(&Who::Person(*p)).flags & (GONE | BANNED) != 0;
        if new.whose != old.whose && !ends && new.whose.is_some_and(|p| out(&p) || self.after.row(&Who::Person(p)).whose.is_some_and(|p| out(&p))) {
            return no(Why::Door, Some(who), ADMIT, ROOT);
        }
        // It holds nothing that the keyring it replaces didn't: nothing of what follows is new
        if heir.is_some() {
            return self.enter(who, &is, vouched || asked);
        }

        // What an invitation gives is no gift of the author's
        let (gone, come) = self.exchanged(who);
        let lent: Vec<Has> = come.iter().filter(|h| !h.power.given()).cloned().collect();
        let given = self.given_besides(who, &come);
        let evidence = vouched || !shown.is_empty();
        // Whoever was removed and shows what brings them back has again what everybody has by signing in: nobody gives them that
        let brings = |set: u32| new.sets.iter().any(|s| s.0 == set) || self.before.row(&Who::Set(set)).flags & INVITATION != 0;
        let returns = old.flags & (GONE | BANNED) == GONE && self.c.facts.iter().any(|f| matches!(f, Fact::Shown { who: w, set } if w == who && brings(*set)));
        let freely: Vec<Id> = gone.iter().filter(|h| self.ends_freely(h)).map(|h| h.id).collect();
        let (comes, leaves) = Self::places_of(&old, &new);

        // Whether the author may touch it at all
        let changed = (old.flags ^ new.flags) & !KINDS;
        // A device of one's own person takes no leave, and one that an agent makes is for whoever lent it that
        // (nor does one that a keyring of theirs lets in: it has that word as they do)
        let author = self.before.row(&Who::Key(self.c.author));
        let my_ring = author.flags & KEYRING != 0 && !self.me.gone && author.whose.is_some() && author.whose == new.whose;
        let device = key && new.flags & (ACTS | KEYRING) == ACTS && old.whose.is_none() && agents.is_none();
        let my_new = device && self.is_mine(new.whose) && !self.me.agent;
        let deputy = key && new.flags & DEPUTY != 0 && (old.flags & DEPUTY == 0 || old.whose != new.whose);
        if deputy {
            let person = new.whose.map(Who::Person);
            let may = |place: &[u8]| self.has(&[Question { by: Use::Device(person.as_ref()), ..Question::of(DEVICE, place, at) }]);
            // (it is let in nowhere by itself: then the loan may stand at any place)
            let there: Vec<&[u8]> = self.me.has.iter().filter(|h| !h.power.given() && h.power.gives(DEVICE)).map(|h| &h.power.place[..]).collect();
            let fits = old.whose.is_none() && new.flags & (ACTS | KEYRING) == 0 && person.is_some();
            if !fits || !(if comes.is_empty() { there.into_iter().any(may) } else { comes.iter().all(|i| may(&i.0)) }) {
                return no(Why::Theirs, Some(who), DEVICE, comes.first().map_or(ROOT, |i| &i.0[..]));
            }
        }
        // Nobody lifts a ban from themselves, their keys or their agents, whatever they show: it would hold nobody back
        if old.flags & BANNED > new.flags & BANNED || (changed & BANNED != 0 && !own) {
            self.door(&[ADMIT, MODERATE], ROOT, Some(who))?
        }
        // Who was removed was removed from the whole log, and comes back to the whole of it: no place below decides that by giving them something
        if old.flags & GONE > new.flags & GONE && !returns {
            self.door_by(Use::Act, &[ADMIT], ROOT, Some(who))?
        }
        if !own {
            // Coming in by oneself is a rule's to hold back, below
            let alone = itself && old.whose == new.whose && changed & !JOINED == 0;
            let comes_by_it = !ends && (vouched || (evidence && old.whose == new.whose));
            if !alone && !deputy && !comes_by_it && (changed & !BANNED != 0 || old.whose != new.whose) {
                // Whose a key is, is said for the whole log. A key that is somebody by itself, a person by one of their keys, and an agent come in where they are let in
                let person = [&self.before, &self.after].map(|s| new.whose.map(|p| s.row(&Who::Person(p))));
                let theirs: Vec<(Vec<u8>, Id)> = match &person {
                    [Some(a), Some(b)] if key && old.whose == new.whose && changed & !BANNED == JOINED => Self::places_of(a, b).0,
                    _ => Vec::new(),
                };
                // (by a tied loan somebody lets in for as long as it lasts)
                let into = comes.iter().chain(&theirs).map(|(place, tie)| (&place[..], if *tie == NO_TIE { Use::Decide } else { Use::Tie(tie) }));
                let mut doors: Vec<(&[u8], Use)> = into.chain(given.iter().map(|h| (&h.power.place[..], Use::Decide))).collect();
                if doors.is_empty() || ends || (key && old.whose != new.whose) {
                    doors = vec![(ROOT, Use::Decide)]
                }
                let words: &[Word] = if my_new || (device && my_ring) { &[ADMIT, DEVICE] } else { &[ADMIT] };
                for (place, by) in doors {
                    self.door_by(by, words, place, Some(who))?
                }
            }
            // Whoever is out of the page has nothing anywhere: taking what stands there out of their row changes nothing more
            // (and what a key had that is somebody's now is theirs)
            if !matches!(who, Who::Set(_)) && !vouched {
                for (place, _) in leaves.iter().filter(|l| !ends && !new.inside.iter().any(|i| i.0 == l.0)) {
                    let any = [Question::of(ADMIT, place, at), Question { also: vec![ADMIT], ..Question::of(GOVERN, place, at) }];
                    if Some(who) != self.me.person.as_ref() && !self.has(&any) {
                        return no(Why::Door, Some(who), ADMIT, place);
                    }
                }
            }
            for (set, _) in old.sets.iter().filter(|s| !ends && !vouched && !new.sets.contains(s) && !self.shows(who, **s)) {
                self.door(&[ADMIT], &self.stands_at(*set), Some(who))?
            }
            for h in gone.iter().filter(|h| !ends && !freely.contains(&h.id)) {
                let p = &h.power;
                // What is over is cleared away by whoever lets people in on the page, also behind a cut
                if p.until < at && self.has(&[Question::of(ADMIT, ROOT, at)]) {
                    continue;
                }
                if !self.has(&self.to_take(ADMIT, &p.place, p.until.max(at), p, !p.given(), Narrowed::NONE)) {
                    return no(if p.given() { Why::Door } else { Why::Takes }, Some(who), ADMIT, &p.place);
                }
            }
        }
        if !owned {
            // By what they show somebody comes in at `/`, and wherever a key of theirs was in that was nobody's
            let was_in = |i: &(Vec<u8>, Id)| {
                self.c.facts.iter().any(|f| matches!(f, Fact::Vouched { key, person } if *who == Who::Person(*person) && self.before.row(&Who::Key(*key)).inside.contains(i)))
            };
            let by_it = |i: &(Vec<u8>, Id)| evidence && (i.0 == ROOT || was_in(i));
            for (place, tie) in comes.iter().filter(|i| !deputy && !matches!(who, Who::Set(_)) && !by_it(i)) {
                let by = if *tie == NO_TIE { Use::Decide } else { Use::Tie(tie) };
                let any = [Question { by, ..Question::of(ADMIT, place, at) }];
                if !(itself && *place == ROOT || self.comes_along(who, place) || self.has(&any)) {
                    return self.refused(Why::Door, Some(who), ADMIT, place, &any);
                }
            }
            // Who is in a set is for whoever lets people in where its name stands
            for (set, _) in new.sets.iter().filter(|s| !old.sets.contains(s) && !self.shows(who, **s)) {
                self.door(&[ADMIT], &self.stands_at(*set), Some(who))?
            }
            for h in &given {
                let p = &h.power;
                if p.until < at && self.has(&[Question::of(ADMIT, ROOT, at)]) {
                    continue;
                }
                // (whether somebody gets more by it to whom a rule holds giving back is looked at at the end)
                let any = self.to_give(ADMIT, &p.place, at, Use::Give(&p.laws), &[], Narrowed::NONE);
                if !self.has(&any) {
                    return self.refused(Why::Door, Some(who), ADMIT, &p.place, &any);
                }
            }
        }
        for h in &lent {
            self.lend(who, h)?
        }
        // Whom somebody lets in below `/` comes in there alone
        let person = self.after.row(&if key && new.flags & ACTS != 0 { Who::Person(new.whose.unwrap_or_default()) } else { who.clone() });
        let below = !itself && !evidence && !asked && !signed && !person.inside.is_empty() && !person.inside.iter().any(|i| i.0 == ROOT);
        if changed & new.flags & JOINED != 0 && !below {
            self.enter(who, &is, vouched || asked)?
        }

        // What it has now and hadn't
        let banned = changed == BANNED;
        if !vouched {
            let least = |until: i64| if asked { at } else { until };
            let covered = |h: &Has, w: Word, place: &[u8], until: i64| shown.iter().any(|s| Self::until(&self.after, s, w, place, h, &Counting::Aside) >= until);
            let mut each = |h: &Has, w: Word, place: &[u8], until: i64, below: bool| -> Result<(), Refusal> {
                let (p, is) = (&h.power, |some: &[Has]| some.iter().any(|o| o.id == h.id));
                // (a loan to them is looked at by itself, and what is given has to be theirs as it is, and not only its words)
                // What everybody has who is let in stands for that alone, and what a loan gives more that was there is for whoever gives it to the lender
                if is(&lent)
                    || (!p.given() && h.via == 0 && !is(&come))
                    || (h.via == JOINED_HERE && !matches!(who, Who::Set(_)))
                    || (returns && matches!(h.via, ANYONE | SIGNED_IN | VISITORS))
                    || (is(&come) && !is(&given))
                    || (!is(&given) && covered(h, w, place, until))
                {
                    return Ok(());
                }
                // A key has nothing that its person hasn't: who lets it in lets in nobody at the places where they have something
                let acts = key && will.person.as_ref().is_some_and(|p| p != who);
                // (letting in is asked for where something is given, and not at each place below that it reaches)
                if !owned && !banned && !acts && !below {
                    let any = self.to_give(ADMIT, place, at, use_of(p), &[], Narrowed::NONE);
                    if !self.has(&any) {
                        return self.refused(Why::Door, Some(who), ADMIT, place, &any);
                    }
                }
                // Who joins a set gets the loan that it has. Whoever passes on another's loan so keeps the laws that it names, and its narrowings: what their own loan
                // carries is on its line anyway
                let (by, only) = match &p.loan {
                    Some(loan) if loan.lender != self.as_lender() => (Use::PassOn(&p.laws), Narrowed::Kept(&p.only)),
                    Some(_) => (Use::Lend(None), Narrowed::Any),
                    None => (use_of(p), Narrowed::Kept(&p.only)),
                };
                let any = self.to_give(w, place, least(until), by, &p.but_apps, only);
                // That takes who has it too, and the vote it takes, unless the key is their own, or was that person's before and is only confirmed
                let has = if acts && (own || my_new || old.whose == new.whose) {
                    Self::until(&self.before, &self.me, w, place, h, &Counting::Aside) >= least(until)
                } else {
                    self.hands(&self.after, w, place, least(until), below, &any)
                };
                if has { Ok(()) } else { self.refused(Why::Gives, Some(who), w, place, &any) }
            };
            // (whether what an agent was given rests is nobody's gift, and its key has what it has)
            // (nor what a key has whose person the log names, where a sign-in is enough to come in: they would have it by signing in once more, as a device that nobody confirmed)
            let anyway = asked && new.flags & UNCONFIRMED != 0 && signs_in(&self.before) && new.whose.is_some_and(|p| self.named(&Who::Person(p)));
            if !agent && !agents_key && !signed && !anyway {
                self.more(&self.after, &had, &will, &shown, &least, &mut each)?
            }
            // Somebody who has it already would keep it by this power when the other one is taken away. What stands in place of something else is new as far as it is more
            for h in &given {
                self.more(&self.after, &alone(gone.iter().filter(|o| stands_for(o, h)).cloned()), &alone([h.clone()]), &shown, &least, &mut each)?
            }
            self.more(&self.after, &Reach::default(), &self.by_new_sets(&self.after, &old, &new), &shown, &least, &mut each)?
        }

        // What it had and hasn't any more
        if own || (itself && vouched) {
            return Ok(());
        }
        // What goes with a set that it is shown they left, and what those have whom the log doesn't name, once an invitation or a key of theirs brings them something there
        let mut left: Vec<(u32, i64)> = old.sets.iter().filter(|s| !new.sets.contains(s) && self.shows(who, **s)).copied().collect();
        self.before.go_up(&mut left);
        let named: Vec<Rc<Power>> = self.after.powers_of(who).into_iter().filter(|(id, p)| evidence && p.given() && !old.may.contains(id) && !given.iter().any(|h| h.id == *id)).map(|(_, p)| p).collect();
        let follows = |h: &Has| left.iter().any(|s| s.0 == h.via) || (h.via == VISITORS && named.iter().any(|p| above(&p.place, &h.power.place)));
        // The founder's rights are theirs: by the key that made the log, and once that is gone by any other of theirs
        let made = |k: &[u8; 32]| self.before.row(&Who::Key(*k)).flags & (FOUNDER | GONE) == FOUNDER;
        let heir = || made(&self.c.author) || (Some(who) == self.me.person.as_ref() && matches!(who, Who::Person(p) if confirmed && !index::theirs(&self.before, p).iter().any(|k| matches!(k, Who::Key(k) if made(k)))));
        let founder = old.flags & FOUNDER != 0 && !heir();
        // Also where everybody governs, and it would lose nothing: another's key is no longer the founder's
        if key && founder && old.whose != new.whose {
            return no(Why::Theirs, Some(who), GOVERN, ROOT);
        }
        let anothers = |r: &Row| r.flags & KEYRING != 0 && r.whose.is_some() && !self.is_mine(r.whose);
        let keyring = anothers(&old);
        let mut each = |h: &Has, w: Word, place: &[u8], _: i64, below: bool| -> Result<(), Refusal> {
            let p = &h.power;
            if founder && p.given() && w == GOVERN && place == ROOT {
                return no(Why::Theirs, Some(who), w, place);
            }
            // By it its person comes back: whoever takes that away governs
            let governs = [Question::of(GOVERN, ROOT, at)];
            if w == ADMIT && place == ROOT && !self.surely(&governs) {
                let mut any = keyring;
                if let Who::Set(n) = who {
                    go_through(&self.before, vec![*n], Vec::new(), |k| {
                        any |= matches!(k, Who::Key(_)) && anothers(&self.before.row(&k)) && self.after.until(&self.after.reach(&k), ADMIT, ROOT, &Counting::Aside) < self.before.until(&self.before.reach(&k), ADMIT, ROOT, &Counting::Aside);
                        any
                    });
                }
                if any && !self.has(&governs) {
                    return no(Why::Theirs, Some(who), w, place);
                }
            }
            let itself = !ends && gone.iter().any(|o| o.id == h.id);
            let stays = !p.given() && h.via == 0 && !gone.iter().any(|o| o.id == h.id);
            if stays || freely.contains(&h.id) || (h.via == JOINED_HERE && !matches!(who, Who::Set(_))) {
                return Ok(());
            }
            // Whoever could give it takes it back, for as long as it was given. What was lent ends by who stands above it or governs there, and along with more by
            // whoever could take the same from them
            let least = if itself { p.until.max(at) } else { at };
            let any = self.to_take(w, place, least, p, itself && !p.given(), Narrowed::Kept(&p.only));
            if self.hands(&self.before, w, place, at, below, &any) { Ok(()) } else { no(Why::Takes, Some(who), w, place) }
        };
        // Also what they keep by something else: once that is gone, they would have lost it by whom it was never to take
        for h in &gone {
            self.more(&self.before, &alone(come.iter().filter(|o| stands_for(o, h)).cloned()), &alone([h.clone()]), &[], &|_| at, &mut each)?
        }
        let unshown = Row { sets: old.sets.iter().filter(|s| new.sets.contains(s) || !self.shows(who, **s)).copied().collect(), ..Row::default() };
        self.more(&self.before, &Reach::default(), &self.by_new_sets(&self.before, &new, &unshown), &[], &|_| at, &mut each)?;
        // (an agent may rest since somebody else is gone)
        if agent && !is.gone {
            return Ok(());
        }
        self.more(&self.before, &is, &was, &[], &|_| at, &mut |h: &Has, w: Word, place: &[u8], until: i64, below: bool| {
            if !ends && follows(h) { Ok(()) } else { each(h, w, place, until, below) }
        })
    }
    /// Where the name of a set stands.
    fn stands_at(&self, set: u32) -> Vec<u8> {
        let place = |s: &Side| s.row(&Who::Set(set)).inside.first().map(|i| i.0.clone());
        place(&self.before).or_else(|| place(&self.after)).unwrap_or_else(|| ROOT.to_vec())
    }
    /// What a row has by the sets that the other one isn't in, or not for as long.
    fn by_new_sets(&self, side: &Side, old: &Row, new: &Row) -> Reach {
        let mut all = Reach::default();
        for (set, end) in new.sets.iter().filter(|s| !old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1)) {
            all.has.extend(side.reach(&Who::Set(*set)).has.iter().map(|h| Has { until: h.until.min(*end), ..h.clone() }))
        }
        // (what a set gave once and is over nobody gets by coming into it)
        all.has.retain(|h| h.until >= self.c.at);
        all
    }

    /// The keyrings of this change that take the place of another one of their person's, like for like: each new one with one that goes, which nothing else
    /// in the change takes the place of. The person says so with a confirmed device of theirs, or with the keyring that goes, and asks nobody, but for a
    /// rule at `/` about `renew`. A new one that holds anything more, or that was here before, is judged like any other, and so is each where nobody can
    /// meet that rule.
    fn heirs(&self, changed: &[Who]) -> Vec<Heir> {
        let mut heirs = Vec::new();
        let ring = |r: &Row| r.flags & (KEYRING | JOINED | GONE | BANNED) == KEYRING | JOINED;
        let confirmed = self.is_confirmed();
        let mut gone: Vec<(&Who, Rc<Row>)> = changed
            .iter()
            .filter_map(|w| match w {
                Who::Key(k) => {
                    let old = self.before.row(w);
                    let by = *k == self.c.author || (confirmed && self.is_mine(old.whose));
                    (by && old.whose.is_some() && ring(&old) && self.after.row(w).flags & GONE != 0).then_some((w, old))
                }
                _ => None,
            })
            .collect();
        for who in changed.iter().filter(|w| matches!(w, Who::Key(_))) {
            let new = self.after.row(who);
            if *self.before.row(who) != Row::default() || !ring(&new) {
                continue;
            }
            if let Some(i) = gone.iter().position(|(w, old)| self.is_like(who, &new, w, old)) {
                heirs.push((who.clone(), gone.swap_remove(i).1.came));
            }
        }
        let locked = self.before.rules(ROOT).iter().any(|r| r.about(RENEW));
        if locked && !heirs.is_empty() && !self.has(&[Question::of(RENEW, ROOT, self.c.at)]) {
            heirs.clear()
        }
        heirs
    }

    /// Whether a keyring with the row `new` is the same person's and no more than one with the row `old`: nothing given that the old one hadn't,
    /// or for longer, in no set and at no place that it wasn't in (also not one of another scope), held back at least as much, and standing no higher.
    fn is_like(&self, who: &Who, new: &Row, was: &Who, old: &Row) -> bool {
        let mut may = self.before.powers_of(was);
        new.whose == old.whose
            // Whatever holds the old one back holds the new one back
            && old.flags & !new.flags == 0
            && new.flags & !old.flags & !(KEPT | UNCONFIRMED) == 0
            // What goes with a keyring of theirs goes on doing so
            && (old.came.is_none() || new.came == old.came)
            && new.inside.iter().all(|i| old.inside.contains(i))
            && new.sets.iter().all(|s| old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1))
            && self.after.powers_of(who).iter().all(|(_, p)| p.given() && may.iter().position(|(_, o)| p.within(o) && o.until >= p.until).map(|i| may.swap_remove(i)).is_some())
    }

    /// Whether a rule holds back whoever comes in.
    fn enter(&self, who: &Who, is: &Reach, signed_in: bool) -> Result<(), Refusal> {
        for rule in self.before.rules(ROOT).iter().filter(|r| r.about(ENTER)) {
            let named = || {
                // (an agent, or a device that a loan made, is known by its person)
                let boss = || Some(self.after.row(is.person.as_ref()?)).filter(|r| r.flags & (AGENT | DEPUTY) != 0)?.whose.map(Who::Person);
                let person = boss().or(is.person.clone());
                // Another log shows who they are, and names them by it
                let shown = self.c.facts.iter().any(|f| matches!(f, Fact::Shown { who: w, set } if (w == who || Some(w) == person.as_ref()) && reads(&self.before, *set, self.c.at)));
                shown || ((signed_in || is.agent) && person.is_some_and(|p| self.named(&p)))
            };
            if self.is_met(ROOT, rule) || (rule.ways.contains(&Way::Named) && named()) {
                continue;
            }
            if !rule.counts() {
                return no(Why::Enter, Some(who), ENTER, ROOT);
            }
            self.ask(Seat::of(ROOT, rule))
        }
        Ok(())
    }
    fn named(&self, who: &Who) -> bool {
        named(&self.before, &self.before.row(who), self.c.at)
    }

    /// The words that a rule is about, as far as anybody was given one on the way there.
    fn words_of(&self, r: &Rule, place: &[u8]) -> Vec<Word> {
        let mut words: Vec<Word> = (0..32).filter(|w| r.about(*w)).collect();
        match &r.apps {
            _ if r.to != 0 => {}
            Apps::These(some) => words.extend(some),
            Apps::All => {
                for p in way(place) {
                    words.extend(held_at(&self.before, &p).into_iter().filter(|w| *w >= EVERY))
                }
            }
        }
        words.retain(|w| way(place).iter().any(|p| is_held(&self.before, p, *w)));
        words.sort_unstable();
        words.dedup();
        words
    }
    /// The words that a rule names, as far as they are given: everybody has `device` for themselves, by no decision. For all of an app's goes `govern`, by which they
    /// are given.
    fn named_by(r: &Rule) -> Vec<Word> {
        let mut words: Vec<Word> = (0..EVERY).filter(|w| *w != DEVICE && r.names(*w)).collect();
        match &r.apps {
            Apps::These(some) => words.extend(some),
            Apps::All if !words.contains(&GOVERN) => words.push(GOVERN),
            Apps::All => {}
        }
        words
    }

    /// Whether the author ends a rule: one that holds fast by `govern` from strictly above it, or what is decided there, and any other by meeting it.
    fn ends(&self, w: Word, place: &[u8], r: &Rule) -> bool {
        if grants::holds_fast(r.sealed(), r.fixed) { self.has(&[self.governing(place, r, true)]) } else { self.takes(w, place, place, r) }
    }
    /// The `govern` that it takes to write (`ends`: to end) this rule at its place.
    fn governing<'q>(&self, place: &'q [u8], r: &Rule, ends: bool) -> Question<'q> {
        let (d, fast) = (depth(place), grants::holds_fast(r.sealed(), r.fixed));
        let here = if ends { grants::may_end(d, d, fast) } else { grants::may_write(d, d, r.ways.contains(&Way::Above), r.sealed()) };
        // (who stands above a rule that holds fast isn't asked to meet it)
        Question { by: Use::Decide, under: (!here).then_some(d), but: if ends && fast { vec![r.id] } else { Vec::new() }, ..Question::of(GOVERN, place, self.c.at) }
    }

    /// A topic that begins, ends or gets another program. That it begins gets it out of no rule: a rule about `govern` there would, and is judged as such.
    fn topic(&self, name: &[u8]) -> Result<(), Refusal> {
        let (old, new) = (self.before.topic(name), self.after.topic(name));
        if name.is_empty() || name.contains(&b' ') || matches!((&old, &new), (Some(a), Some(b)) if a.own && !b.own) {
            return no(Why::Rule, None, BIND, name);
        }
        // Whoever puts a program there or takes one away, says what its words are, or ends the topic, decides about all that is in it. By a tied loan too: it is its person's then
        let runs = |t: &Option<Rc<Topic>>| t.as_ref().map(|t| (t.program, t.words.clone())).unwrap_or_default();
        if new.as_ref().is_some_and(|t| t.sets) && !old.as_ref().is_some_and(|t| t.sets) {
            self.door_by(Use::Act, &[GOVERN], name, None)?
        } else {
            let words: &[Word] = if runs(&old) != runs(&new) || new.is_none() { &[BIND] } else { &[INTRODUCE, BIND] };
            let any: Vec<Question> = words.iter().map(|w| Question::of(*w, name, self.c.at)).collect();
            if !self.has(&any) {
                return no(Why::Door, None, words[0], name);
            }
        }
        let owner = |t: &Option<Rc<Topic>>| t.as_ref().and_then(|t| t.owner.clone());
        if owner(&old) != owner(&new) {
            self.owns(name, owner(&old), owner(&new))?
        }
        if new.is_none() {
            // With it goes what its rules keep
            for p in self.before.ruled(name) {
                for r in self.before.rules(&p).iter().filter(|r| r.counts() || grants::holds_fast(r.sealed(), r.fixed)) {
                    if !self.ends(GOVERN, &p, r) {
                        return no(Why::Rule, None, r.first(), &p);
                    }
                }
            }
        }
        Ok(())
    }

    /// Whose a topic is: whoever begins it, or whoever lent them that first, and always by a tied loan. Else whoever governs there says so, and whose it was gives it up.
    fn owns(&self, name: &[u8], old: Option<Who>, new: Option<Who>) -> Result<(), Refusal> {
        let words = [INTRODUCE, BIND];
        let lasting = || self.surely(&words.map(|w| Question { by: Use::Decide, ..Question::of(w, name, self.c.at) }));
        // (so is what those begin who are here by a tied loan alone, and go with it)
        let lent = |who: &Who| {
            let lines = |w: &Word| self.before.lines(&self.me, &Sought::of(*w, name));
            words.iter().flat_map(lines).any(|c| grants::lives(c.line, self.c.at) && self.before.head(&c, name).as_ref() == Some(who))
        };
        let begins = old.is_none() && new.as_ref().is_some_and(|who| (*who == self.as_lender() && lasting()) || lent(who));
        if begins || (new.is_none() && old == Some(self.as_lender())) { Ok(()) } else { self.door(&[GOVERN], name, None) }
    }

    /// Other rules at a place (docs/POWERS.md §2.3).
    fn rules(&self, place: &[u8]) -> Result<(), Refusal> {
        let all = self.ended_and_written(place);
        self.lifted.borrow_mut().clear();
        all
    }
    fn ended_and_written(&self, place: &[u8]) -> Result<(), Refusal> {
        let at = self.c.at;
        let fast = |r: &Rule| grants::holds_fast(r.sealed(), r.fixed);
        let (old, new) = (self.before.rules(place), self.after.rules(place));
        let (mut gone, come): (Vec<&Rule>, Vec<&Rule>) = (old.iter().filter(|r| !new.contains(r)).collect(), new.iter().filter(|r| !old.contains(r)).collect());
        // First those that hold fast: who stands above them goes by none of what they say
        gone.sort_by_key(|r| !fast(r));
        // Holding people back at the door is for whoever lets them in
        let enters = |r: &Rule| place == ROOT && r.to == 0 && !r.fixed && !r.sealed() && r.words == 1 << ENTER && r.apps == Apps::These(Vec::new());
        let fewer = |a: &Rule, b: &Rule| enters(a) && enters(b) && a.ways.iter().all(|w| b.ways.contains(w));
        let tighter = |r: &Rule| enters(r) && if come.contains(&r) { gone.iter().all(|o| fewer(r, o)) } else { come.iter().any(|n| fewer(n, r)) };
        for r in &gone {
            let word = if tighter(r) { ADMIT } else { GOVERN };
            if word == ADMIT {
                self.door(&[ADMIT], ROOT, None)?
            } else {
                let any = [self.governing(place, r, true)];
                if !self.has(&any) {
                    return self.refused(if fast(r) { Why::Rule } else { Why::Door }, None, r.first(), place, &any);
                }
            }
            if !self.ends(word, place, r) {
                return no(Why::Rule, None, r.first(), place);
            }
            if fast(r) {
                self.lifted.borrow_mut().push(r.id)
            }
        }
        for r in &come {
            // Nothing is above `/`
            if new.len() > MAX_RULES || (place == ROOT && r.ways.contains(&Way::Above)) {
                return no(Why::Rule, None, r.first(), place);
            }
            if tighter(r) {
                self.door(&[ADMIT], ROOT, None)?
            } else {
                let govern = self.governing(place, r, false);
                let any = if r.sealed() { vec![Question { by: Use::Decide, ..Question::of(SEAL, place, at) }, govern.clone()] } else { vec![govern.clone()] };
                if !self.has(&any) {
                    let found = self.find(&self.me, &Question { under: None, ..govern.clone() });
                    let here = found.until >= at || !found.asks.is_empty();
                    return if here && govern.under.is_some() { no(Why::Above, None, GOVERN, place) } else { self.refused(Why::Door, None, GOVERN, place, &any) };
                }
            }
            // Whoever agrees by it will have these words, for good and under no law: nobody gives them to a vote who hasn't got them, or couldn't give them
            if r.counts() {
                for w in Self::named_by(r) {
                    // (who comes in, and whose keyring is renewed, is decided and nobody has it)
                    let by = if matches!(w, ENTER | RENEW) { Use::Decide } else { Use::Give(&[]) };
                    let any = self.to_give(w, place, NEVER, by, &[], Narrowed::NONE);
                    if !self.has(&any) {
                        return self.refused(Why::Gives, None, w, place, &any);
                    }
                }
            }
            // Where nobody gives anything any more, nobody takes it away either: whoever freezes what is given there has all of it
            if r.sealed() && r.about(ADMIT) {
                if let Some(w) = held_at(&self.before, place).into_iter().find(|w| *w != DEVICE && !self.lets_have(*w, place, at)) {
                    return no(Why::Takes, None, w, place);
                }
            }
        }
        // What governs itself goes by no rule above it any more, but for seals. That is as if those ended for whoever was given something there or below: it
        // is for whoever has what they hold back. (`here` held nothing of that back)
        let governs = |rules: &[Rule]| rules.iter().any(|r| r.about(GOVERN));
        let own = self.before.asked(GOVERN, place).own;
        if governs(&new) && !governs(&old) {
            for p in way(place).into_iter().filter(|p| p != place && depth(p) >= own) {
                for r in self.before.rules(&p).iter().filter(|r| !r.sealed() && !r.ways.contains(&Way::Here)) {
                    if let Some(w) = Self::named_by(r).into_iter().find(|w| !matches!(*w, ENTER | RENEW) && !self.lets_have(*w, place, NEVER)) {
                        return no(Why::Rule, None, w, &p);
                    }
                }
            }
        }
        // Whom it lets through now, and whom it doesn't any more, of those who were given something on the way here. What was given below was given by
        // whoever has it there
        let mut words: Vec<Word> = gone.iter().chain(&come).flat_map(|r| self.words_of(r, place)).collect();
        if governs(&new) != governs(&old) {
            for p in way(place) {
                words.extend(self.before.rules(&p).iter().flat_map(|r| self.words_of(r, place)))
            }
        }
        words.sort_unstable();
        words.dedup();
        words.retain(|w| !self.surely(&self.to_give(*w, place, NEVER, Use::Decide, &[], Narrowed::NONE)));
        if words.is_empty() {
            return Ok(());
        }
        for w in words {
            let (was, is) = (self.before.asked(w, place), self.after.asked(w, place));
            for (first, governs, until) in on_the_way(&self.before, w, place, at) {
                let by = |counting: Counting| [&was, &is].map(|a| a.passes(first, governs, &counting));
                let [passed, passes] = by(Counting::Met(&[]));
                // Also what they have once others agree, as it is looked at where something is given (`more`): a power here would take that vote too
                let more = (!passed && passes) || by(Counting::Below) == [false, true];
                if more && !self.lets_have(w, place, until) {
                    return no(Why::Gives, None, w, place);
                }
                if passed && !passes && !self.lets_have(w, place, at) {
                    return no(Why::Takes, None, w, place);
                }
            }
        }
        Ok(())
    }

    /// The places of the rules in which somebody may have got a voice by this change, or lost one.
    fn heard(&self, who: &Who, was: &Seen, is: &Seen, other: bool) -> BTreeSet<Vec<u8>> {
        if self.everywhere {
            return self.before.ruled(ROOT).into_iter().collect();
        }
        let mut places = BTreeSet::new();
        for set in was.own().chain(is.own()) {
            places.extend(index::counting_set(&self.before, set))
        }
        // Whoever has another key has no other voice, but for the one that this key had or has alone
        if was.voice == is.voice && is.voice != *who {
            return places;
        }
        let (was, is) = (&was.reach, &is.reach);
        for (set, _) in was.sets.iter().chain(&is.sets).filter(|s| other || !was.sets.contains(s) || !is.sets.contains(s)) {
            places.extend(index::counting_set(&self.before, *set))
        }
        // (what is lent is no voice)
        let same = |r: &Reach, h: &Has| r.has.iter().any(|o| o.until == h.until && o.power.same(&h.power));
        let moved = was.has.iter().filter(|h| other || !same(is, h)).chain(is.has.iter().filter(|h| other || !same(was, h))).filter(|h| h.power.given());
        let given: BTreeSet<(Word, &[u8])> = moved.flat_map(|h| h.power.each().map(move |w| (w, &h.power.place[..]))).collect();
        for (w, place) in given {
            places.extend(index::counting_word(&self.before, w, place))
        }
        places
    }
    /// Who counts where people have to agree, and who may stop it or takes the place of those who count.
    fn voices(&self, changed: &[Who]) -> Result<(), Refusal> {
        let at = self.c.at;
        // Whoever may say who somebody is can be anybody, but no key that isn't theirs. That is believed for the whole log, and so goes by those who decide at `/`
        let vouches = changed.iter().any(|w| self.after.until(&self.after.reach(w), VOUCH, ROOT, &Counting::Aside) > self.before.until(&self.before.reach(w), VOUCH, ROOT, &Counting::Aside));
        if vouches {
            let anybody = |r: &Rule| r.ways.iter().flat_map(|w| w.voices()).any(|whom| !index::keys_alone(&self.before, whom));
            for rule in self.before.rules(ROOT).iter().filter(|r| r.counts() && anybody(r)) {
                if !self.takes(GOVERN, ROOT, ROOT, rule) {
                    return no(Why::Voice, None, VOUCH, ROOT);
                }
            }
        }
        // Whoever comes into a set in which nobody is yet is looked at then
        let nobody = |who: &Who| matches!(who, Who::Set(n) if empty(&self.before, *n) && empty(&self.after, *n));
        // Where a sign-in is enough to come in it is enough to speak; where somebody lets each key in, they would choose who speaks
        let sure = signs_in(&self.before);
        for who in changed {
            // (and that only for what is shown: who comes into a group besides, by the same entry, is one more who counts)
            let evidence = self.c.facts.iter().any(|f| match f {
                Fact::Vouched { key, .. } => *who == Who::Key(*key) && self.is_shown_alone(who, true),
                Fact::Asked { key, .. } => sure && *who == Who::Key(*key) && self.is_shown_alone(who, true),
                Fact::Shown { who: w, .. } => w == who && self.is_shown_alone(who, false),
                Fact::Answers { agent, .. } => *who == Who::Person(*agent) && self.is_shown_alone(who, false),
            });
            let (old, new) = (self.before.row(who), self.after.row(who));
            // What kind of account it is changes nobody: one that is new here has been of that kind before
            let kind = (old.flags | new.flags) & HOSTED;
            let (was, is) = (Seen::known(&self.before, who, kind), Seen::known(&self.after, who, kind));
            // A person counts once, whichever key speaks: a key that goes takes no voice away but the one by which a rule names it, and one that is made theirs
            // has one. A keyring that they make themselves is no more than they are, and one that only brings them back says nothing anywhere
            let passed = matches!(who, Who::Key(_)) && was.voice != is.voice;
            // One that goes is still what it was: neither its person nor its mark stays on what is left of it
            let (ring, going) = if new.flags & GONE == 0 { (&new, false) } else { (&old, true) };
            let keyring = ring.flags & KEYRING != 0 && ring.whose.is_some();
            let confirmed = self.is_confirmed();
            // Everybody may leave, and take back a key or a keyring of their own; so may that key itself. Whether there are enough without them is looked at
            // at the end
            let theirs = old.flags & (ACTS | KEYRING) != 0 && (*who == Who::Key(self.c.author) || (confirmed && self.is_mine(old.whose)));
            let leaves = self.me.person.as_ref() == Some(who) || theirs;
            if evidence || (leaves && is.reach.gone) || (passed && keyring && confirmed && old.whose.is_none() && voice(&self.before, &Who::Key(self.c.author)) == is.voice) {
                continue;
            }
            // Nobody has a voice by an invitation before they take it, so whoever may take it back asks nobody
            let untaken = matches!(who, Who::Set(n) if untaken(&self.before, *n));
            // A key that is somebody else's now takes one voice and gives another
            let (a, b) = (&was.reach, &is.reach);
            let other = passed || a.gone != b.gone || a.lacks != b.lacks || a.agent || b.agent;
            // The person whose key it was and is
            let person = (!passed && is.voice != *who).then(|| Seen::of(&self.before, &is.voice));
            for place in self.heard(who, &was, &is, other) {
                for rule in self.before.rules(&place).iter().filter(|r| r.counts()) {
                    // (by the rules as they stand: a change of them is judged by itself)
                    let moves = |way: &Way, whom: &[Whom]| {
                        let Way::Agree(agree) = way else { return false };
                        let until = |seen: &Seen| match &person {
                            // By the signatures of one entry each key that is named is one
                            Some(_) if agree.is(TOGETHER) => seen.named(whom),
                            Some(person) => person.counted(&self.before, whom, &place).max(seen.named(whom)),
                            None => seen.counted(&self.before, whom, &place),
                        };
                        let (a, b) = (until(&was), until(&is));
                        let named = if going { was.named(whom) } else { is.named(whom) };
                        let silent = passed && keyring && (ring.flags & KEPT != 0 || (ring.flags & PASSKEY == 0 && agree.keys & BY_CODE == 0 && named < at));
                        // In or out: one voice less is a majority for others, and one that is missing blocks a vote
                        !(silent || untaken && b <= a) && (b >= at || a >= at) && (a != b || passed) && !(leaves && b < a)
                    };
                    if rule.ways.iter().any(|way| way.voices().iter().any(|whom| moves(way, whom))) && !nobody(who) && !self.takes(GOVERN, &place, &place, rule) {
                        return no(Why::Voice, Some(who), rule.first(), &place);
                    }
                }
            }
        }
        Ok(())
    }

    /// Rules about giving something to somebody (`Rule::to`), whoever gives it and by whatever way: with `admit` among its words a rule is about anything that
    /// they get. They are asked where something is given, or where a rule that kept it back goes.
    fn receivers(&self, changed: &[Who], places: &[&[u8]]) -> Result<(), Refusal> {
        let at = self.c.at;
        for who in changed {
            let (was, is) = (self.before.reach(who), self.after.reach(who));
            for h in is.has.iter().filter(|h| h.until >= at && !was.has.iter().any(|o| h.power.within(&o.power) && o.until >= h.until)) {
                let place = &h.power.place;
                let itself = h.via == 0 || *who == Who::Set(h.via);
                for (q, rule) in self.about_giving(place) {
                    if !self.meant(rule.to, who, &is, itself) {
                        continue;
                    }
                    // What everybody has already is nothing new to them
                    let all = everybody(rule.to);
                    let apps = match &rule.apps {
                        Apps::These(some) => &some[..],
                        Apps::All => &[],
                    };
                    let words: BTreeSet<Word> = h.power.each().filter(|w| rule.names(ADMIT) || rule.names(*w)).chain(apps.iter().copied().filter(|w| h.power.gives(*w))).collect();
                    for w in words {
                        let had = all.iter().map(|n| self.before.reach(&Who::Set(*n))).chain([was.clone()]).map(|r| Self::until(&self.before, &r, w, place, h, &Counting::Below)).max();
                        if Some(Self::until(&self.after, &is, w, place, h, &Counting::Below)) > had && !self.takes(ADMIT, place, &q, &rule) {
                            return no(Why::Voice, Some(who), w, place);
                        }
                    }
                }
            }
        }
        for place in places {
            let (old, new) = (self.before.rules(place), self.after.rules(place));
            let lifted: Vec<&Rule> = old.iter().filter(|r| !new.contains(r)).collect();
            if lifted.is_empty() {
                continue;
            }
            // Everybody comes in now whom somebody had to let in: they get what their sets have
            let open = *place == ROOT && lifted.iter().any(|r| r.about(ENTER));
            for (q, rule) in self.about_giving(place) {
                for set in self.such(rule.to, None) {
                    let who = Who::Set(set);
                    let [was, is] = [&self.before, &self.after].map(|s| everybody(rule.to).iter().map(|n| s.reach(&Who::Set(*n))).chain([s.reach(&who)]).collect::<Vec<_>>());
                    let lines = |s: &Side, all: &[Rc<Reach>], w: Word| -> Vec<Chain> {
                        let (asked, sought) = (s.asked(w, place), Sought { only: Narrowed::Any, ..Sought::of(w, place) });
                        all.iter().flat_map(|r| s.lines(r, &sought)).filter(|c| asked.passes(c.line.first, c.line.governs, &Counting::Below)).collect()
                    };
                    let words: BTreeSet<Word> = is.iter().flat_map(|r| &r.has).filter(|h| above(&h.power.place, place)).flat_map(|h| h.power.each()).collect();
                    // Each line by itself: one with other narrowings that lasts as long is another thing that they get
                    let gets = |w: Word| {
                        let (had, has) = (lines(&self.before, &was, w), lines(&self.after, &is, w));
                        // (where some lines may be missing, what they get is taken to be more)
                        crate::lines::is_full(&has) || has.iter().any(|c| !had.iter().any(|o| o.line.until >= c.line.until && o.only.iter().all(|n| c.only.contains(n))))
                    };
                    let more = |w: &Word| (rule.names(ADMIT) || rule.names(*w)) && gets(*w);
                    let some = is.last().is_some_and(|r| r.has.iter().any(|h| h.until >= at));
                    if ((open && some) || words.iter().any(more)) && !self.takes(ADMIT, place, &q, &rule) {
                        return no(Why::Voice, Some(&who), if open { ENTER } else { rule.first() }, place);
                    }
                }
            }
        }
        Ok(())
    }
    /// The rules about giving on the way to a place, each with its own.
    fn about_giving(&self, place: &[u8]) -> Vec<(Vec<u8>, Rule)> {
        let mut all = Vec::new();
        for p in way(place) {
            all.extend(self.before.rules(&p).iter().filter(|r| r.to != 0).map(|r| (p.clone(), r.clone())))
        }
        all
    }
    /// The sets that are meant by one that a rule names: itself, or each organization, or each invitation, `new` among them if it is one now. What all get who
    /// sign in stands with the visitors if it is given for the page.
    fn such(&self, to: u32, new: Option<u32>) -> Vec<u32> {
        let kind = match to {
            ORGS => ORG,
            INVITED => INVITATION,
            SIGNED_IN => return vec![SIGNED_IN, VISITORS],
            _ => return vec![to],
        };
        let group = [&[IN], &to.to_le_bytes()[..]].concat();
        let mut all: Vec<u32> = self.before.list(&group).iter().filter_map(|k| Some(u32::from_le_bytes(k[group.len() + 1..].try_into().ok()?))).collect();
        all.extend(new.filter(|n| self.after.row(&Who::Set(*n)).flags & kind != 0 && !all.contains(n)));
        all
    }
    /// Whether what `who` gets is given to those whom a rule names: to them, to a set that they are in, or (`itself`) to one of them by name.
    fn meant(&self, to: u32, who: &Who, is: &Reach, itself: bool) -> bool {
        // (a rule may mean somebody by one of their keys)
        let by_key = |p: &[u8; 32]| index::theirs(&self.after, p).iter().map(|k| self.after.row(k)).any(|k| k.flags & ACTS != 0 && k.sets.iter().any(|s| s.0 == to));
        let among = itself && to > INVITED && (is.sets.iter().any(|s| s.0 == to) || matches!(who, Who::Person(p) if by_key(p)));
        match who {
            Who::Set(n) => {
                let in_it = |s: u32| s == *n || self.after.reach(&Who::Set(s)).sets.iter().any(|o| o.0 == *n);
                among || everybody(to).contains(n) || self.such(to, Some(*n)).into_iter().any(in_it)
            }
            // (a key that is made somebody's gets what they have, and is given nothing)
            _ => among && is.person.as_ref() == Some(who),
        }
    }
}
/// The sets that take in whomever a rule names: what they get who signs in, whoever an organization vouches for gets too.
fn everybody(to: u32) -> &'static [u32] {
    match to {
        ANYONE => &[],
        INVITED | SIGNED_IN | VISITORS => &[ANYONE],
        _ => &[ANYONE, SIGNED_IN, VISITORS],
    }
}
