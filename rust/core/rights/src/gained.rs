//! The law of rights: nobody gives what they don't have, for as long, there; and nobody takes what they don't have.
//!
//! A change is judged by its effect and not by its kind. Three steps lead from the rights before it to those after, and each is looked at alone:
//!
//! 1. *Rules* that are gone or new, under the old rows. Whoever ends one meets it, and has what it kept from others.
//! 2. *Rows* that are gone or new, under the new rules. For each set, person or key with another row: what it has now by all that leads from it, and had not.
//!    That is enough for everybody: somebody who got a right got it along a chain of sets, and the first of them whose row changed got it too.
//! 3. *Voices*: who counts where several have to agree, or may stop it. To let somebody in among them or to take somebody out is a change of the rule, and takes what it asks.
//!
//! A keyring that takes the place of one of the same person, and is no more than it, gives nothing and is no new voice (`heirs`).
//!
//! The author is always judged by the rows and rules from before the change, so nothing that it does helps it along. A right that a rule holds back from
//! its author until others agree is none that they can give: then the answer names that rule (`Verdict::asks`). Who has agreed is counted elsewhere. The
//! change says which rules are met by it, and each of them gives what it is about, at its place and below, and nothing anywhere else.
//!
//! What a change costs doesn't grow with the number of places that govern themselves: what is given high up is judged there (`covers`), and whose voice
//! counts where is found by the index (`heard`). `walked` looks at all places instead, for the tests to compare.
use crate::index::{self, empty, go_through, on_the_way, signs_in, untaken, IN};
use crate::may::{named, reads, Asking, Counting, Given, Has, Question, Reach, Seat};
use crate::rows::*;
use crate::state::{Edits, Side, State};
use crate::voters::{uses, voice, Seen};
use alloc::{collections::BTreeSet, vec, vec::Vec};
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
}

pub struct Change {
    pub author: [u8; 32],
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
    /// A part of a limit was given that the author didn't give up.
    Limit,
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
    /// Limits given out of the author's own, to be weighed against what they gave up.
    shares: Vec<Power>,
    /// Keyrings that stand in the place of one which goes by this change, each with how that one came in.
    heirs: Vec<Heir>,
}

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
    let (before, after) = (Side::new(state, None), Side::new(state, Some(&c.edits)));
    let me = before.reach(&Who::Key(c.author));
    let mut j = Judge { c, before, after, me, met: RefCell::new(c.met.clone()), asks: RefCell::default(), lifted: RefCell::default(), everywhere, shares: Vec::new(), heirs: Vec::new() };
    match j.judge(state) {
        Err(refused) => Verdict { refused: Some(refused), asks: Vec::new() },
        Ok(()) => Verdict { refused: None, asks: j.asks.into_inner().into_iter().map(|s| s.id).collect() },
    }
}

/// Whether a keyring with the row `new` is the same person's and no more than one with the row `old`: nothing given that the old one hadn't,
/// or for longer, in no set that it wasn't in (also not one of another scope), held back at least as much, and standing no higher.
fn like(new: &Row, old: &Row) -> bool {
    let mut may = old.may.clone();
    new.whose == old.whose
        // Whatever holds the old one back holds the new one back
        && old.flags & !new.flags == 0
        && new.flags & !old.flags & !(KEPT | UNCONFIRMED) == 0
        // What goes with a keyring of theirs goes on doing so
        && (old.came.is_none() || new.came == old.came)
        && new.sets.iter().all(|s| old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1))
        && new.may.iter().all(|p| may.iter().position(|o| o.same_but_end(p) && o.until >= p.until).map(|i| may.swap_remove(i)).is_some())
}

fn changed_in(old: &Row, new: &Row) -> u16 {
    (old.flags ^ new.flags) & new.flags
}
fn no<T>(why: Why, who: Option<&Who>, word: Word, place: &[u8]) -> Result<T, Refusal> {
    Err(Refusal { why, who: who.cloned(), word, place: place.to_vec() })
}

impl Judge<'_> {
    fn judge(&mut self, state: &dyn State) -> Result<(), Refusal> {
        let c = self.c;
        let (mut who, mut places) = (Vec::new(), Vec::new());
        for key in c.edits.keys() {
            if let Some(w) = Who::read(key) {
                who.push(w)
            } else if key[0] == CONDITION {
                places.push(&key[1..])
            }
        }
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
        self.split()?;
        who.retain(|w| !self.heirs.iter().any(|h| h.0 == *w));
        self.voices(&who)?;
        self.receivers(&who, &places)?;
        match index::shuts_out(state, &c.edits, c.at) {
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
    fn find(&self, q: &Question) -> (i64, BTreeSet<Seat>) {
        let mut q = q.clone();
        q.but.extend(self.lifted.borrow().iter());
        self.before.find(&self.me, &q, &Given { met: &self.met.borrow(), from: self.c.from.as_deref(), proposed: self.c.proposed }, self.c.at)
    }
    /// Whether the author has one of these now, by the rules that are met.
    fn surely(&self, any: &[Question]) -> bool {
        any.iter().any(|q| self.find(q).0 >= q.least)
    }
    /// Whether the author has one of these, or would if some rules were met: then they are asked.
    fn has(&self, any: &[Question]) -> bool {
        if self.surely(any) {
            return true;
        }
        let Some(asks) = any.iter().map(|q| self.find(q).1).find(|asks| !asks.is_empty()) else { return false };
        for seat in asks {
            self.ask(seat)
        }
        true
    }
    /// What it takes to give a word at a place. An app's words, and what acts are called, are for whoever governs there to give, who need not have them:
    /// nobody has a new one yet. Who somebody is, and who comes in, is said for the whole log.
    fn to_give<'q>(&self, w: Word, at: &'q [u8], least: i64) -> Vec<Question<'q>> {
        match w {
            VOUCH => vec![Question::of(w, at, least), Question::of(GOVERN, ROOT, least)],
            ENTER => vec![Question::of(ADMIT, at, least)],
            RENEW => vec![Question::of(GOVERN, at, least)],
            w if w >= FIRST_APP => vec![Question::of(w, at, least), Question::of(GOVERN, at, least)],
            w => vec![Question::of(w, at, least)],
        }
    }
    fn gives(&self, w: Word, at: &[u8], least: i64) -> bool {
        self.has(&self.to_give(w, at, least))
    }
    /// The same, also (`below`) at a place further down than where it is given: there it is enough to stand as those do who get it, under `rules`. What the
    /// author has to have is looked at where it is given, and what becomes of a rule down there where that is changed.
    fn hands(&self, rules: &Side, w: Word, at: &[u8], least: i64, below: bool) -> bool {
        let stands = |w: Word| {
            let (asked, met) = (rules.asked(w, at), self.met.borrow());
            let counting = Counting::BelowOr(&met);
            rules.under(&self.me, w, at, &asked, &counting) >= least
                || asked.rules.iter().any(|(place, r)| r.counts() && met.contains(&r.id) && asked.passes(depth(place), r.about(GOVERN), &counting))
        };
        (below && (stands(w) || ((w == VOUCH || w >= FIRST_APP) && stands(GOVERN)))) || self.gives(w, at, least)
    }
    fn door(&self, words: &[Word], at: &[u8], who: Option<&Who>) -> Result<(), Refusal> {
        let any: Vec<Question> = words.iter().map(|w| Question::of(*w, at, self.c.at)).collect();
        if self.has(&any) { Ok(()) } else { no(Why::Door, who, words[0], at) }
    }
    /// Whether the author meets a rule, for a change of what it is about or of who counts in it: by its own agreement, which is enough whatever it is about,
    /// or with this word at `at` by another of its ways.
    fn takes(&self, w: Word, at: &[u8], place: &[u8], rule: &Rule) -> bool {
        let any = [Question { too: Some((place, rule)), ..Question::of(w, at, self.c.at) }];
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
            r.lent.is_none() && r.has.iter().any(|o| o.power.limit == Limit::None && (decided || o.power.gives(GOVERN)) && rules.by(r, o, w, &p.place, asked, counting) >= least)
        };
        let mine = |w: Word| {
            let (asked, counting) = (rules.asked(w, &p.place), Counting::BelowOr(&met));
            let decided = asked.heads.iter().any(|(_, h)| met.contains(&h.id));
            has(&self.me, w, &asked, decided, &counting, least)
                || asked.rules.iter().any(|(at, r)| r.counts() && met.contains(&r.id) && (decided || r.about(GOVERN)) && asked.passes(depth(at), r.about(GOVERN), &counting))
        };
        mine(w) || ((w == VOUCH || w >= FIRST_APP) && mine(GOVERN)) || shown.iter().any(|s| has(s, w, &rules.asked(w, &p.place), false, &Counting::Below, p.until))
    }

    /// What `is` has and `was` hadn't, or not for as long, under these rules: `(word, place, until, below)` without a limit, and the rows with one. `below`:
    /// the row was given further up. `least`: how long the author has to have what somebody has until then. `shown`: who has it too.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)] // what changed and what to do with it, for one caller's two sides
    fn more(
        &self, rules: &Side, was: &Reach, is: &Reach, shown: &[Reach], least: &dyn Fn(i64) -> i64,
        free: &mut dyn FnMut(Word, &[u8], i64, bool) -> Result<(), Refusal>, limited: &mut dyn FnMut(&Has) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let all = was.lacks & !is.lacks != 0 || was.lent.is_some() != is.lent.is_some() || was.gone != is.gone || is.lent.is_some();
        let mut new = |w: Word, place: &[u8], below: bool| {
            let asked = rules.asked(w, place);
            let until = rules.under(is, w, place, &asked, &Counting::Below);
            if until >= self.c.at && until > rules.under(was, w, place, &asked, &Counting::Below) { free(w, place, until, below) } else { Ok(()) }
        };
        let (mut governing, mut others) = (Vec::new(), Vec::new());
        for h in &is.has {
            let p = &h.power;
            if !all && was.has.iter().any(|o| o.power.same_but_end(p) && o.power.until >= p.until) {
                continue;
            }
            if p.limit != Limit::None {
                if p.until >= self.c.at && !was.has.iter().any(|o| o.power.same_but_end(p) && o.via == h.via && o.power.until >= p.until) {
                    limited(h)?
                }
                continue;
            }
            for w in p.each() {
                new(w, &p.place, false)?
            }
            if p.gives(GOVERN) { governing.push(p) } else { others.push(p) }
        }
        // Without `govern` beside it nothing passes a rule that stands below it
        if !self.everywhere {
            others.clear()
        }
        for p in governing.into_iter().chain(others) {
            let mut places: Option<Vec<Vec<u8>>> = None;
            for w in p.each().filter(|w| !self.covers(rules, shown, *w, p, least(p.until))) {
                for place in places.get_or_insert_with(|| rules.ruled(&p.place)).iter() {
                    if *place != p.place && rules.rules(place).iter().any(|r| r.about(w)) {
                        new(w, place, true)?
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
    /// What a row says now that it didn't, whatever they have besides: what went, what came in place of it, and what is new by its new sets. What stands in
    /// place of something else is new as far as it is more.
    fn said(&self, side: &Side, old: &Row, new: &Row) -> (Reach, Reach, Reach) {
        let (mut went, mut came) = (old.may.clone(), Vec::new());
        for p in &new.may {
            // The same row once more is a second one
            match went.iter().position(|o| o == p) {
                Some(i) => {
                    went.swap_remove(i);
                }
                None => came.push(p.clone()),
            }
        }
        let alone = |may: Vec<Power>| Reach { has: may.into_iter().filter(|p| p.limit == Limit::None).map(|power| Has { via: 0, row_until: power.until, power }).collect(), ..Reach::default() };
        let mut sets = Reach::default();
        for (set, end) in new.sets.iter().filter(|s| !old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1)) {
            sets.has.extend(side.reach(&Who::Set(*set)).has.into_iter().map(|h| Has { power: Power { until: h.power.until.min(*end), ..h.power }, ..h }))
        }
        // (what a set gave once and is over nobody gets by coming into it)
        sets.has.retain(|h| h.power.until >= self.c.at);
        (alone(went), alone(came), sets)
    }

    fn is_mine(&self, person: Option<[u8; 32]>) -> bool {
        person.is_some() && person.map(Who::Person) == self.me.person && self.me.lent.is_none() && !self.me.gone
    }

    /// A set, person or key whose row is another one.
    fn row(&mut self, who: &Who) -> Result<(), Refusal> {
        let (old, new) = (self.before.row(who), self.after.row(who));
        let (was, is) = (self.before.reach(who), self.after.reach(who));
        let at = self.c.at;
        // A set gets its name by whoever is shown to be in it
        if let Who::Set(n) = who {
            if *old == Row::default() && *new == (Row { flags: ORG, ..Row::default() }) && self.c.facts.iter().any(|f| matches!(f, Fact::Shown { set, .. } if set == n)) {
                return Ok(());
            }
        }
        // What this key or person shows for themselves
        let mut shown: Vec<Reach> = Vec::new();
        let (mut vouched, mut asked) = (false, false);
        for f in &self.c.facts {
            match f {
                Fact::Vouched { key, person } if *who == Who::Key(*key) && new.whose == Some(*person) => vouched = true,
                Fact::Vouched { key, person } if *who == Who::Person(*person) => shown.push(self.before.reach(&Who::Key(*key))),
                Fact::Asked { key, person } if *who == Who::Key(*key) && new.whose == Some(*person) => asked = true,
                Fact::Shown { who: w, set } if w == who => shown.push(self.before.reach(&Who::Set(*set))),
                _ => {}
            }
        }
        let evidence = vouched || !shown.is_empty();
        // What a key lacks until somebody confirms it, it will have: whoever gives it that has it now. (Not where a sign-in is
        // enough to come in, or a keyring that a host has lets it in: these say only who it is, and whoever confirms it later is judged then.)
        let (mut had, mut will) = (was.clone(), is.clone());
        let sure = vouched || (asked && signs_in(&self.before));
        if !sure && self.me.flags & KEPT == 0 {
            if was.lacks & !is.lacks == 0 {
                had.lacks = 0
            }
            will.lacks = 0
        }
        // One's own: a key of the same person, or what works for them
        let confirmed = self.me.flags & UNCONFIRMED == 0;
        let theirs = old.whose.or(new.whose);
        let key = matches!(who, Who::Key(_));
        let itself = *who == Who::Key(self.c.author);
        let ends = new.flags & GONE != 0;
        let my_key = key && old.flags & (ACTS | KEYRING) != 0 && (old.whose == new.whose || ends) && self.is_mine(old.whose) && (confirmed || old.flags & UNCONFIRMED != 0);
        let one = old.whose == new.whose || old.whose.is_none() || new.whose.is_none();
        // A job is a person's too, and so is its key
        let job = theirs.map(|p| [&self.before, &self.after].map(|s| s.row(&Who::Person(p)))).filter(|j| key && j.iter().all(|j| j.flags & LENT != 0));
        let my_worker = one && (((old.flags | new.flags) & LENT != 0 && self.is_mine(theirs)) || job.is_some_and(|j| j.iter().all(|j| self.is_mine(j.whose))));
        let my_self = matches!(who, Who::Person(p) if self.is_mine(Some(*p))) && ends && confirmed;
        let own = my_key || my_worker || my_self || (itself && ends);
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
        // A key that works for a person speaks in their name: they let it in themselves, it shows that they signed in with it, or it is let in by who
        // has all that they have
        if key && !evidence && !asked && new.flags & LENT != 0 && (old.flags & LENT == 0 || old.whose != new.whose) && !self.is_mine(new.whose) {
            if let Some(p) = new.whose.map(Who::Person) {
                let all = self.before.reach(&p);
                self.more(
                    &self.before, &Reach::default(), &all, &[], &|_| at,
                    &mut |w, place, _, below| if self.hands(&self.before, w, place, at, below) { Ok(()) } else { no(Why::Theirs, Some(who), w, place) },
                    &mut |_| Ok(()),
                )?
            }
        }
        // Nobody who was removed gets keys or jobs
        let out = |p: &[u8; 32]| self.after.row(&Who::Person(*p)).flags & (GONE | BANNED) != 0;
        if new.whose != old.whose && !ends && new.whose.is_some_and(|p| out(&p) || self.after.row(&Who::Person(p)).whose.is_some_and(|p| out(&p))) {
            return no(Why::Door, Some(who), ADMIT, ROOT);
        }
        // It holds nothing that the keyring it replaces didn't: nothing of what follows is new
        if heir.is_some() {
            return self.enter(who, &is, vouched || asked);
        }

        // Whether the author may touch it at all
        let changed = (old.flags ^ new.flags) & !KINDS;
        if !own && !evidence {
            if changed & BANNED != 0 {
                self.door(&[ADMIT, MODERATE], ROOT, Some(who))?
            }
            // Coming in by oneself is a rule's to hold back, below
            let alone = itself && old.whose == new.whose && changed & !JOINED == 0;
            if !alone && (changed & !BANNED != 0 || old.whose != new.whose) {
                self.door(&[ADMIT], ROOT, Some(who))?
            }
            // Whoever is out of the page has nothing anywhere: taking what stands there out of their row changes nothing more.
            // Who is in a set is said for the whole log
            if old.sets.iter().any(|s| !ends && !new.sets.contains(s)) || new.sets.iter().any(|s| !old.sets.contains(s)) {
                self.door(&[ADMIT], ROOT, Some(who))?
            }
            for p in old.may.iter().filter(|p| !ends && !new.may.contains(p)).chain(new.may.iter().filter(|p| !old.may.contains(p))) {
                // Everybody may give up a limit of their own, in part or all
                if p.limit != Limit::None && Some(who) == self.me.person.as_ref() {
                    continue;
                }
                // What is over is cleared away by whoever lets people in on the page, also behind a cut
                if p.until < at && self.has(&[Question::of(ADMIT, ROOT, at)]) {
                    continue;
                }
                // (whether somebody gets more by it to whom a rule holds giving back is looked at at the end)
                self.door(&[ADMIT], &p.place, Some(who))?
            }
        }
        if changed & new.flags & JOINED != 0 {
            self.enter(who, &is, vouched || asked)?
        }

        // What it has now and hadn't
        let banned = changed == BANNED;
        let mut shares = Vec::new();
        // What works for the author ends with what they have themselves, whatever the row says
        let lends = new.flags & LENT != 0 && self.is_mine(new.whose);
        if !vouched {
            let least = |until: i64| if asked || lends { at } else { until };
            let covered = |w: Word, place: &[u8], until: i64| -> bool { shown.iter().any(|s| self.after.until(s, w, place, &Counting::Aside) >= until) };
            let mut free = |w: Word, place: &[u8], until: i64, below: bool| -> Result<(), Refusal> {
                if covered(w, place, until) {
                    return Ok(());
                }
                // A key has nothing that its person hasn't: who lets it in lets in nobody at the places where they have something
                let acts = key && will.person.as_ref().is_some_and(|p| p != who);
                // (letting in is asked for where something is given, and not at each place below that it reaches)
                if !own && !banned && !acts && !below {
                    self.door(&[ADMIT], place, Some(who))?
                }
                // That takes who has it too, and the vote it takes, unless the key is their own, or was that person's before and is only confirmed
                let has = if acts && (own || old.whose == new.whose) {
                    self.before.until(&self.me, w, place, &Counting::Aside) >= least(until)
                } else {
                    self.hands(&self.after, w, place, least(until), below)
                };
                if has { Ok(()) } else { no(Why::Gives, Some(who), w, place) }
            };
            self.more(
                &self.after,
                &had,
                &will,
                &shown,
                &least,
                &mut free,
                &mut |h| {
                    let p = &h.power;
                    if shown.iter().any(|s| s.has.iter().any(|o| o.power.same_but_end(p))) {
                        return Ok(());
                    }
                    if !own {
                        self.door(&[ADMIT], &p.place, Some(who))?
                    }
                    // Whoever has it without a limit gives any. Whoever is among those who share one lets others share it
                    let all = matches!(p.limit, Limit::Tries { all: true, .. } | Limit::Times { all: true, .. });
                    if p.each().all(|w| self.surely(&self.to_give(w, &p.place, p.until))) || (all && self.me.has.iter().any(|o| o.via == h.via && h.via != 0 && o.power.same_but_end(p) && o.power.until >= p.until)) {
                        return Ok(());
                    }
                    match p.limit {
                        // For each of a set it would be as many shares as there are people
                        Limit::Tries { all, .. } if all || (h.via == 0 && !matches!(who, Who::Set(_))) => {
                            shares.push(p.clone());
                            Ok(())
                        }
                        _ if p.each().all(|w| self.gives(w, &p.place, p.until)) => Ok(()),
                        _ => no(Why::Limit, Some(who), p.each().next().unwrap_or(0), &p.place),
                    }
                },
            )?;
            // Somebody who has it already would keep it by this row when the other one is taken away
            let (went, came, sets) = self.said(&self.after, &old, &new);
            self.more(&self.after, &went, &came, &shown, &least, &mut free, &mut |_| Ok(()))?;
            self.more(&self.after, &Reach::default(), &sets, &shown, &least, &mut free, &mut |_| Ok(()))?
        }
        self.shares.extend(shares);
        // Whoever lets a key work for them with their sign-in gives it what they have, too
        if let (true, Some(p)) = (vouched && new.flags & LENT != 0, new.whose.map(Who::Person)) {
            let (theirs, (went, came, sets)) = ([self.before.reach(&p)], self.said(&self.after, &old, &new));
            let mut has = |w: Word, place: &[u8], _: i64, below: bool| {
                let rules = if below { &self.after } else { &self.before };
                if rules.until(&theirs[0], w, place, &Counting::Aside) >= at { Ok(()) } else { no(Why::Gives, Some(who), w, place) }
            };
            self.more(&self.after, &went, &came, &theirs, &|_| at, &mut has, &mut |_| Ok(()))?;
            self.more(&self.after, &Reach::default(), &sets, &theirs, &|_| at, &mut has, &mut |_| Ok(()))?
        }

        // What it had and hasn't any more
        if own || (itself && evidence) {
            return Ok(());
        }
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
        let mut free = |w: Word, place: &[u8], _: i64, below: bool| -> Result<(), Refusal> {
            if founder && w == GOVERN && place == ROOT {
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
            if evidence || self.hands(&self.before, w, place, at, below) { Ok(()) } else { no(Why::Takes, Some(who), w, place) }
        };
        // Also what they keep by something else: once that is gone, they would have lost it by whom it was never to take
        let (less, more, sets) = self.said(&self.before, &new, &old);
        self.more(&self.before, &less, &more, &[], &|_| at, &mut free, &mut |_| Ok(()))?;
        self.more(&self.before, &Reach::default(), &sets, &[], &|_| at, &mut free, &mut |_| Ok(()))?;
        self.more(
            &self.before,
            &is,
            &was,
            &[],
            &|_| at,
            &mut free,
            &mut |h| {
                let p = &h.power;
                if Some(who) == self.me.person.as_ref() || evidence || p.each().all(|w| self.gives(w, &p.place, at)) { Ok(()) } else { no(Why::Takes, Some(who), p.each().next().unwrap_or(0), &p.place) }
            },
        )
    }

    /// The keyrings of this change that take the place of another one of their person's, like for like: each new one with one that goes, which nothing else
    /// in the change takes the place of. The person says so with a confirmed device of theirs, or with the keyring that goes, and asks nobody, but for a
    /// rule at `/` about `renew`. A new one that holds anything more, or that was here before, is judged like any other, and so is each where nobody can
    /// meet that rule.
    fn heirs(&self, changed: &[Who]) -> Vec<Heir> {
        let mut heirs = Vec::new();
        let ring = |r: &Row| r.flags & (KEYRING | JOINED | GONE | BANNED) == KEYRING | JOINED;
        let confirmed = self.me.flags & UNCONFIRMED == 0;
        let mut gone: Vec<(&Who, alloc::rc::Rc<Row>)> = changed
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
            if let Some(i) = gone.iter().position(|(_, old)| like(&new, old)) {
                heirs.push((who.clone(), gone.swap_remove(i).1.came));
            }
        }
        let locked = self.before.rules(ROOT).iter().any(|r| r.about(RENEW));
        if locked && !heirs.is_empty() && !self.has(&[Question::of(RENEW, ROOT, self.c.at)]) {
            heirs.clear()
        }
        heirs
    }

    /// Whether a rule holds back whoever comes in.
    fn enter(&self, who: &Who, is: &Reach, signed_in: bool) -> Result<(), Refusal> {
        for rule in self.before.rules(ROOT).iter().filter(|r| r.about(ENTER)) {
            let named = || {
                let person = is.lent.as_deref().unwrap_or(is).person.clone();
                // Another log shows who they are, and names them by it
                let shown = self.c.facts.iter().any(|f| matches!(f, Fact::Shown { who: w, set } if (w == who || Some(w) == person.as_ref()) && reads(&self.before, *set, self.c.at)));
                shown || ((signed_in || is.lent.is_some()) && person.is_some_and(|p| self.named(&p)))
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

    /// The parts of limits that were given, against what the author gave up of their own.
    fn split(&mut self) -> Result<(), Refusal> {
        if self.shares.is_empty() {
            return Ok(());
        }
        let mut left: Vec<Power> = Vec::new();
        if let Some(me) = &self.me.person {
            let (old, new) = (self.before.row(me), self.after.row(me));
            // What they keep of it for themselves is one of the shares
            left.extend(old.may.iter().filter(|p| matches!(p.limit, Limit::Tries { .. }) && !new.may.contains(p)).cloned())
        }
        for s in &self.shares {
            let Limit::Tries { n: want, per, .. } = s.limit else { continue };
            let from = left.iter_mut().find(|p| {
                matches!(p.limit, Limit::Tries { n, per: x, .. } if n >= want && x <= per)
                    && s.words & !p.words == 0 && (s.app == 0 || s.app == p.app) && above(&p.place, &s.place) && p.until >= s.until
                    && s.each().all(|w| self.before.asked(w, &s.place).rules.is_empty())
            });
            match from {
                Some(p) => {
                    if let Limit::Tries { n, .. } = &mut p.limit {
                        *n -= want
                    }
                }
                None => return no(Why::Limit, None, s.each().next().unwrap_or(0), &s.place),
            }
        }
        Ok(())
    }

    /// The words that a rule is about, as far as anybody was given one on the way there.
    fn words_of(&self, r: &Rule, place: &[u8]) -> Vec<Word> {
        let mut words: Vec<Word> = (0..32).filter(|w| r.about(*w)).collect();
        match &r.apps {
            _ if r.to != 0 => {}
            Apps::These(some) => words.extend(some),
            Apps::All => {
                for p in way(place) {
                    words.extend(self.given_at(&p).filter(|w| *w >= FIRST_APP))
                }
            }
        }
        words.retain(|w| way(place).iter().any(|p| self.before.get(&index::held(p, *w)).is_some()));
        words.sort_unstable();
        words.dedup();
        words
    }
    /// The words that were given at a place.
    fn given_at(&self, place: &[u8]) -> impl Iterator<Item = Word> {
        let group = [&[HELD], place, &[0]].concat();
        let size = group.len();
        self.before.list(&group).into_iter().filter_map(move |k| Some(u32::from_le_bytes(k[size..].try_into().ok()?)))
    }
    /// The words that a rule names. For all of an app's goes `govern`, by which they are given.
    fn named_by(r: &Rule) -> Vec<Word> {
        let mut words: Vec<Word> = (0..32).filter(|w| r.names(*w)).collect();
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
        Question { under: (!here).then_some(d), but: if ends && fast { vec![r.id] } else { Vec::new() }, ..Question::of(GOVERN, place, self.c.at) }
    }

    /// A topic that begins, ends or gets another program. That it begins gets it out of no rule: a rule about `govern` there would, and is judged as such.
    fn topic(&self, name: &[u8]) -> Result<(), Refusal> {
        let read = |s: &Side| s.get(&[&[TOPIC], name].concat()).map(|b| Topic::read(&b).expect("a topic"));
        let (old, new) = (read(&self.before), read(&self.after));
        if name.is_empty() || name.contains(&b' ') || matches!((old, new), (Some(a), Some(b)) if a.own != b.own) {
            return no(Why::Rule, None, BIND, name);
        }
        // Whoever puts a program there or takes one away, or ends the topic, decides about all that is in it
        let runs = |t: Option<Topic>| t.and_then(|t| t.program);
        if new.is_some_and(|t| t.sets) && !old.is_some_and(|t| t.sets) {
            self.door(&[GOVERN], name, None)?
        } else if runs(old) != runs(new) || new.is_none() {
            self.door(&[BIND], name, None)?
        } else {
            self.door(&[INTRODUCE, BIND], name, None)?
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
            } else if !self.has(&[self.governing(place, r, true)]) {
                return no(if fast(r) { Why::Rule } else { Why::Door }, None, r.first(), place);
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
                let any = if r.sealed() { vec![Question::of(SEAL, place, at), govern.clone()] } else { vec![govern.clone()] };
                if !self.has(&any) {
                    let (until, asks) = self.find(&Question { under: None, ..govern.clone() });
                    let here = until >= at || !asks.is_empty();
                    return no(if here && govern.under.is_some() { Why::Above } else { Why::Door }, None, GOVERN, place);
                }
            }
            // Whoever agrees by it will have these words, for good: nobody gives them to a vote who hasn't got them
            if r.counts() {
                if let Some(w) = Self::named_by(r).into_iter().find(|w| !self.gives(*w, place, NEVER)) {
                    return no(Why::Gives, None, w, place);
                }
            }
            // Where nobody gives anything any more, nobody takes it away either: whoever freezes what is given there has all of it
            if r.sealed() && r.about(ADMIT) {
                if let Some(w) = self.given_at(place).find(|w| !self.gives(*w, place, at)) {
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
                    if let Some(w) = Self::named_by(r).into_iter().find(|w| !matches!(*w, ENTER | RENEW) && !self.gives(*w, place, NEVER)) {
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
        words.retain(|w| !self.surely(&self.to_give(*w, place, NEVER)));
        if words.is_empty() {
            return Ok(());
        }
        let given = on_the_way(&self.before, place, at);
        for w in words {
            let (was, is) = (self.before.asked(w, place), self.after.asked(w, place));
            for p in given.iter().filter(|p| p.gives(w)) {
                let by = |counting: Counting| [&was, &is].map(|a| a.passes(depth(&p.place), p.gives(GOVERN), &counting));
                let [passed, passes] = by(Counting::Met(&[]));
                // Also what they have once others agree, as it is looked at where something is given (`more`): a grant here would take that vote too
                let more = (!passed && passes) || by(Counting::Below) == [false, true];
                if more && !self.gives(w, place, p.until) {
                    return no(Why::Gives, None, w, place);
                }
                if passed && !passes && !self.gives(w, place, at) {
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
        let same = |r: &Reach, h: &Has| r.has.iter().any(|o| o.power == h.power);
        let moved = was.has.iter().filter(|h| other || !same(is, h)).chain(is.has.iter().filter(|h| other || !same(was, h)));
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
            let evidence = self.c.facts.iter().any(|f| match f {
                Fact::Vouched { key, .. } => *who == Who::Key(*key),
                Fact::Asked { key, .. } => sure && *who == Who::Key(*key),
                Fact::Shown { who: w, .. } => w == who,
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
            let confirmed = self.me.flags & UNCONFIRMED == 0;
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
            let other = passed || a.gone != b.gone || a.lacks != b.lacks || a.lent.is_some() || b.lent.is_some();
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
            for h in is.has.iter().filter(|h| h.power.limit == Limit::None && h.power.until >= at && !was.has.iter().any(|o| o.power.same_but_end(&h.power) && o.power.until >= h.power.until)) {
                let place = &h.power.place;
                let itself = h.via == 0 || *who == Who::Set(h.via);
                for (q, rule) in self.about_giving(place) {
                    if !self.meant(rule.to, who, &is, itself) {
                        continue;
                    }
                    // What everybody has already is nothing new to them
                    let all = everybody(rule.to);
                    for w in h.power.each().filter(|w| rule.names(ADMIT) || rule.names(*w)) {
                        let had = all.iter().map(|n| self.before.reach(&Who::Set(*n))).chain([was.clone()]).map(|r| self.before.until(&r, w, place, &Counting::Below)).max();
                        if Some(self.after.until(&is, w, place, &Counting::Below)) > had && !self.takes(ADMIT, place, &q, &rule) {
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
                    let most = |s: &Side, all: &[Reach], w: Word| all.iter().map(|r| s.until(r, w, place, &Counting::Below)).max();
                    let words: BTreeSet<Word> = is.iter().flat_map(|r| &r.has).filter(|h| above(&h.power.place, place)).flat_map(|h| h.power.each()).collect();
                    let more = |w: &Word| (rule.names(ADMIT) || rule.names(*w)) && most(&self.after, &is, *w) > most(&self.before, &was, *w);
                    let some = is.last().is_some_and(|r| r.has.iter().any(|h| h.power.until >= at));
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
