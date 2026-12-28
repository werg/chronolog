//! The law of rights: nobody gives what they don't have, for as long, there; and nobody takes what they don't have.
//!
//! A change is judged by its effect and not by its kind. Three steps lead from the rights before it to those after, and each is looked at alone:
//!
//! 1. *Rules* (cuts, votes, seals) that are gone or new, under the old rows. Whoever lifts one has to be able to do what it kept from others.
//! 2. *Rows* that are gone or new, under the new rules. For each set, person or key with another row: what it has now by all that leads from it, and had not.
//!    That is enough for everybody: somebody who got a right got it along a chain of sets, and the first of them whose row changed got it too.
//! 3. *Voices*: who counts where several have to agree. To let somebody in among them or to take somebody out is a change of the rule, and takes what it asks.
//!
//! Where the page's rule says so (`RENEWS`), a keyring that takes the place of one of the same person, and is no more than it, gives nothing and is no
//! new voice (`heirs`).
//!
//! The author is always judged by the rows and rules from before the change, so nothing that it does helps it along. A right that a rule holds back from
//! its author until others agree is none that they can give.
use crate::index::{empty, untaken, silenced, kept_back, go_through, signs_in, voter, IN};
use crate::may::{named, past_cuts, reads, within, Counting, Has, Reach};
use crate::rows::*;
use crate::state::{Edits, Side, State};
use alloc::{vec, vec::Vec};

/// What was checked before (signatures, another log's rows), and what it is worth here.
#[derive(Clone, PartialEq, Debug)]
pub enum Fact {
    /// Somebody who may vouch says that this key is this person's, and the key asks for it.
    Vouched { key: [u8; 32], person: [u8; 32] },
    /// The same was said before, and the key waits: the author lets it in.
    Asked { key: [u8; 32], person: [u8; 32] },
    /// They showed what brings them into this set: an invitation's secret, or a seat in another log.
    Shown { who: Who, set: u32 },
    /// As many as the rules at this place ask for have agreed. Together they have what these rules are about.
    Agreed { place: Vec<u8> },
}

pub struct Change {
    pub author: [u8; 32],
    pub at: i64,
    /// Keys that signed along.
    pub along: Vec<[u8; 32]>,
    pub facts: Vec<Fact>,
    pub edits: Edits,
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
    /// Too few would be left where several have to agree.
    Few,
}
#[derive(Clone, PartialEq, Debug)]
pub struct Refusal {
    pub why: Why,
    pub who: Option<Who>,
    pub word: Word,
    pub place: Vec<u8>,
}

struct Judge<'a> {
    c: &'a Change,
    before: Side<'a>,
    after: Side<'a>,
    me: Reach,
    /// The people who signed, each with all their keys once.
    signed: Vec<(Who, Reach)>,
    /// Limits given out of the author's own, to be weighed against what they gave up.
    shares: Vec<Power>,
    /// Keyrings that stand in the place of one which goes by this change, each with how that one came in.
    heirs: Vec<Heir>,
}

/// A keyring that stands in another one's place, with how that one came in.
type Heir = (Who, Option<([u8; 32], i64)>);

/// Whether the author may make this change. An error names the first thing found that they may not do.
pub fn gained(state: &dyn State, c: &Change) -> Result<(), Refusal> {
    let (before, after) = (Side::new(state, None), Side::new(state, Some(&c.edits)));
    let mut me = before.reach(&Who::Key(c.author));
    let mut signed: Vec<(Who, Reach)> = Vec::new();
    for key in core::iter::once(&c.author).chain(&c.along) {
        let (r, voter) = (before.reach(&Who::Key(*key)), voter(&before, &Who::Key(*key)));
        if !r.gone && r.lent.is_none() && !signed.iter().any(|s| s.0 == voter) {
            signed.push((voter, r))
        }
    }
    for f in &c.facts {
        if let Fact::Agreed { place } = f {
            for rule in before.rules(place).iter().filter(|r| r.counts()) {
                me.gone = false;
                me.lacks &= !rule.words;
                me.has.push(Has { via: 0, row_until: NEVER, power: Power { words: rule.words, app: 0, until: NEVER, limit: Limit::None, place: place.clone() } })
            }
        }
    }
    let mut j = Judge { c, before, after, me, signed, shares: Vec::new(), heirs: Vec::new() };
    let (mut who, mut places) = (Vec::new(), Vec::new());
    for key in c.edits.keys() {
        if let Some(w) = Who::read(key) {
            who.push(w)
        } else if key[0] == CONDITION {
            places.push(&key[1..])
        }
    }
    j.heirs = j.heirs(&who);
    for name in c.edits.keys().filter(|k| k[0] == TOPIC) {
        j.topic(&name[1..])?
    }
    for p in &places {
        j.rules(p)?
    }
    for w in &who {
        j.row(w)?
    }
    j.split()?;
    who.retain(|w| !j.heirs.iter().any(|h| h.0 == *w));
    j.voices(&who)?;
    j.receivers(&who, &places)?;
    match crate::index::shuts_out(state, &c.edits, c.at) {
        Some((why, place)) => no(why, None, GOVERN, &place),
        None => Ok(()),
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
    /// Whether enough of those who sign agree, or have.
    fn met(&self, place: &[u8], way: &Way) -> bool {
        let in_it = |r: &&Reach| match way {
            Way::Agree { set, .. } => within(r, *set) >= self.c.at,
            Way::Holders { word, .. } => self.before.until(r, *word, ROOT, &Counting::Aside) >= self.c.at,
            _ => false,
        };
        self.c.facts.iter().any(|f| matches!(f, Fact::Agreed { place: p } if p == place))
            || matches!(way, Way::Agree { need, of: 0, wait: 0, .. } | Way::Holders { need, of: 0, wait: 0, .. } if self.signed.iter().map(|s| &s.1).filter(in_it).count() >= *need as usize)
    }
    /// Whether the author meets a rule that counts people.
    fn agreed(&self, place: &[u8], rule: &Rule) -> bool {
        rule.ways.iter().any(|w| w.counts() && self.met(place, w))
    }
    /// Until when the author can use this word there now, all rules met.
    fn mine(&self, w: Word, at: &[u8]) -> i64 {
        self.before.until(&self.me, w, at, &Counting::Agreed(&|p, way| self.met(p, way)))
    }
    /// Until when they have it to give. An app's words are for whoever governs to give, who need not have them: nobody has a new one yet.
    fn give(&self, w: Word, at: &[u8]) -> i64 {
        let own = self.mine(w, at);
        if w >= FIRST_APP || w == VOUCH { own.max(self.mine(GOVERN, ROOT)) } else { own }
    }
    /// Whether something given on the page asks for nothing more at the cuts of single topics, which may be very many: it stops at all of them, or the
    /// author has the same past each of them, and lets people in there.
    fn no_further(&self, is: &Reach, h: &Has) -> bool {
        let past = |w: Word| {
            let asked = self.before.asked(w, ROOT);
            let by = |o: &Has| self.before.by(&self.me, o, w, ROOT, &asked, &Counting::Agreed(&|p, way| self.met(p, way))).min(past_cuts(&self.me, o));
            let own = self.me.has.iter().filter(|o| o.power.limit == Limit::None && o.power.place == ROOT).map(by).max().unwrap_or(NOT_HELD);
            if w >= FIRST_APP || w == VOUCH { own.max(self.mine(GOVERN, ROOT)) } else { own }
        };
        past_cuts(is, h) < self.c.at || (self.me.lent.is_none() && past(ADMIT) >= self.c.at && h.power.each().all(|w| past(w) >= h.power.until))
    }
    fn door(&self, words: &[Word], at: &[u8], who: Option<&Who>) -> Result<(), Refusal> {
        if words.iter().any(|w| self.mine(*w, at) >= self.c.at) { Ok(()) } else { no(Why::Door, who, words[0], at) }
    }

    /// What `is` has and `was` hadn't, or not for as long, under these rules: `(word, place, until)` without a limit, and the rows with one.
    fn more(&self, rules: &Side, was: &Reach, is: &Reach, mut free: impl FnMut(Word, &[u8], i64) -> Result<(), Refusal>, mut limited: impl FnMut(&Has) -> Result<(), Refusal>) -> Result<(), Refusal> {
        // (a set that governs now is on the other side of every cut with all that it gives)
        let rules_page = |h: &Has| h.via != 0 && h.power.place == ROOT && h.power.gives(GOVERN) && !was.has.iter().any(|o| o.via == h.via && o.power.same_but_end(&h.power) && o.power.until >= h.power.until);
        let all = is.has.iter().any(rules_page) || was.lacks & !is.lacks != 0 || was.lent.is_some() != is.lent.is_some() || was.gone != is.gone || is.lent.is_some();
        for h in &is.has {
            if !all && was.has.iter().any(|o| o.power.same_but_end(&h.power) && o.power.until >= h.power.until) {
                continue;
            }
            if h.power.limit != Limit::None {
                if h.power.until >= self.c.at && !was.has.iter().any(|o| o.power.same_but_end(&h.power) && o.via == h.via && o.power.until >= h.power.until) {
                    limited(h)?
                }
                continue;
            }
            let mut places = vec![h.power.place.clone()];
            // A row stops at every cut below it, and from there on others may lead further
            let below = if h.power.place == ROOT && self.no_further(is, h) {
                rules.firm(ROOT).iter().filter(|p| *p != ROOT).flat_map(|p| rules.ruled(p)).collect()
            } else {
                rules.ruled(&h.power.place)
            };
            places.extend(below.into_iter().filter(|p| *p != h.power.place));
            for place in &places {
                let there = rules.rules(place);
                for w in h.power.each() {
                    let mut about = there.iter().filter(|r| r.about(w)).peekable();
                    if *place != h.power.place && (about.peek().is_none() || (h.power.place == ROOT && about.all(|r| r.ways.contains(&Way::Page)))) {
                        continue;
                    }
                    let asked = rules.asked(w, place);
                    let now = rules.under(is, w, place, &asked, &Counting::Aside);
                    if now >= self.c.at && now > rules.under(was, w, place, &asked, &Counting::Aside) {
                        free(w, place, now)?
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether somebody else agreed too, whose word a rule asks for.
    fn others(&self) -> bool {
        let several = |w: &Way| matches!(w, Way::Agree { need, of, .. } | Way::Holders { need, of, .. } if *need > 1 || *of > 0);
        self.c.facts.iter().any(|f| matches!(f, Fact::Agreed { place } if self.before.rules(place).iter().any(|r| r.counts() && r.ways.iter().all(several))))
    }
    /// Whether a key of the author's person came back after the author's key: whoever holds the older one may be who took it.
    fn came_back(&self, who: &Who, row: &Row) -> bool {
        let my_key = Who::Key(self.c.author);
        let since = |r: &Row| r.came.map_or(NOT_HELD, |c| c.1);
        let mine = self.before.row(&my_key);
        if *who == my_key || row.whose.is_none() || row.whose != mine.whose || since(row) <= since(&mine) || self.others() {
            return false;
        }
        // What came in through the author stays theirs to remove
        let (mut at, mut steps) = (row.came, 0);
        while let Some((through, _)) = at {
            if through == self.c.author || steps == 16 {
                return through != self.c.author;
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
        true
    }
    /// The place where it is said who is in a set and what it has. A rule there that takes several people's word is about who comes in.
    fn at_set(&self, set: u32, added: bool) -> Vec<u8> {
        let place = set_place(set);
        if !added && self.before.rules(&place).iter().any(Rule::counts) { ROOT.to_vec() } else { place }
    }

    /// What a row says now that it didn't, whatever they have besides: before and after, and what is new by itself (`govern`, and all by its
    /// new sets). What stands in place of something else is
    /// new as far as it is more. (Before and after say whether the row governs: with that it reaches over cuts.)
    fn said(&self, side: &Side, who: &Who, old: &Row, new: &Row) -> (Reach, Reach, Reach) {
        let via = if let Who::Set(n) = who { *n } else { 0 };
        let own = |power: Power| Has { via, row_until: power.until, power };
        let governs = |r: &Row| -> Vec<Has> { r.may.iter().filter(|p| p.place == ROOT && p.gives(GOVERN) && p.limit == Limit::None).map(|p| own(Power { words: 1 << GOVERN, app: 0, ..p.clone() })).collect() };
        let (was, mut is) = (Reach { has: governs(old), ..Reach::default() }, Reach { has: governs(new), ..Reach::default() });
        let gone: Vec<&Power> = old.may.iter().filter(|o| !new.may.contains(o)).collect();
        let mut old_ones = old.may.clone();
        let mut alone = Reach::default();
        for p in new.may.iter().filter(|p| p.limit == Limit::None) {
            // The same row once more is a second one
            if let Some(i) = old_ones.iter().position(|o| o == p) {
                old_ones.swap_remove(i);
                continue;
            }
            let before = |w: Word| gone.iter().any(|o| o.limit == Limit::None && o.place == p.place && o.gives(w) && o.until >= p.until);
            let mut words = (0..32).filter(|w| p.gives(*w) && !before(*w)).fold(0, |m, w| m | 1 << w);
            if words >> GOVERN & 1 == 1 {
                words &= !(1 << GOVERN);
                alone.has.push(own(Power { words: 1 << GOVERN, app: 0, ..p.clone() }))
            }
            is.has.push(own(Power { words, app: if before(p.app) { 0 } else { p.app }, ..p.clone() }))
        }
        for (set, end) in new.sets.iter().filter(|s| !old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1)) {
            alone.has.extend(side.reach(&Who::Set(*set)).has.into_iter().map(|h| Has { power: Power { until: h.power.until.min(*end), ..h.power }, ..h }))
        }
        // (what a set gave once and is over nobody gets by coming into it)
        alone.has.retain(|h| h.power.until >= self.c.at);
        (was, is, alone)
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
                self.more(
                    &self.before,
                    &Reach::default(),
                    &self.before.reach(&p),
                    |w, place, _| if self.give(w, place) >= at { Ok(()) } else { no(Why::Theirs, Some(who), w, place) },
                    |_| Ok(()),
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
        let changed = old.flags ^ new.flags;
        if !own && !evidence {
            if changed & BANNED != 0 {
                self.door(&[ADMIT, MODERATE], ROOT, Some(who))?
            }
            // Coming in by oneself is a rule's to hold back, below
            let alone = itself && old.whose == new.whose && changed & !JOINED == 0;
            if !alone && (changed & !BANNED != 0 || old.whose != new.whose) {
                self.door(&[ADMIT], ROOT, Some(who))?
            }
            let more = |s: &(u32, i64)| new.sets.contains(s) && !old.sets.iter().any(|o| o.0 == s.0 && o.1 >= s.1);
            // Whoever is out of the page has nothing anywhere: taking what stands there out of their row changes nothing more
            for s in old.sets.iter().filter(|s| !ends && !new.sets.contains(s)).chain(new.sets.iter().filter(|s| !old.sets.contains(s))) {
                self.door(&[ADMIT], &self.at_set(s.0, more(s)), Some(who))?
            }
            for p in old.may.iter().filter(|p| !ends && !new.may.contains(p)).chain(new.may.iter().filter(|p| !old.may.contains(p))) {
                // Everybody may give up a limit of their own, in part or all
                if p.limit != Limit::None && Some(who) == self.me.person.as_ref() {
                    continue;
                }
                // What is over is cleared away by whoever lets people in on the page, also behind a cut
                if p.until < at && self.mine(ADMIT, ROOT) >= at {
                    continue;
                }
                // (whether a set gets more by it whose gains take a vote is looked at at the end)
                self.door(&[ADMIT], &p.place, Some(who))?
            }
        }
        if changed & new.flags & JOINED != 0 {
            self.enter(who, &is, vouched || asked)?
        }

        // What it has now and hadn't
        let banned = changed == BANNED;
        let mut shares = Vec::new();
        if !vouched {
            let covered = |w: Word, place: &[u8], until: i64| -> bool { shown.iter().any(|s| self.after.until(s, w, place, &Counting::Aside) >= until) };
            let mut free = |w: Word, place: &[u8], until: i64| -> Result<(), Refusal> {
                    if covered(w, place, until) {
                        return Ok(());
                    }
                    // Who gets something in a set by a vote, whoever may let people in there has to ask too
                    let asks = place.starts_with(b"set ");
                    // A key has nothing that its person hasn't: who lets it in lets in nobody at the places where they have something
                    let acts = key && will.person.as_ref().is_some_and(|p| p != who);
                    if !own && !banned && !acts && !asks {
                        self.door(&[ADMIT], place, Some(who))?
                    }
                    // That takes who has it too, and the vote it takes, unless the key is their own, or was that person's before and is only confirmed
                    let has = if (acts && (own || old.whose == new.whose)) || asks { self.before.until(&self.me, w, place, &Counting::Aside) } else { self.give(w, place) };
                    // What works for the author ends with what they have themselves, whatever the row says
                    let lends = new.flags & LENT != 0 && self.is_mine(new.whose);
                    if has >= if asked || lends { at } else { until } { Ok(()) } else { no(Why::Gives, Some(who), w, place) }
            };
            self.more(
                &self.after,
                &had,
                &will,
                &mut free,
                |h| {
                    let p = &h.power;
                    if shown.iter().any(|s| s.has.iter().any(|o| o.power.same_but_end(p))) {
                        return Ok(());
                    }
                    if !own {
                        self.door(&[ADMIT], &p.place, Some(who))?
                    }
                    // Whoever has it without a limit gives any. Whoever is among those who share one lets others share it
                    let all = matches!(p.limit, Limit::Tries { all: true, .. } | Limit::Times { all: true, .. });
                    if p.each().all(|w| self.give(w, &p.place) >= p.until) || (all && self.me.has.iter().any(|o| o.via == h.via && h.via != 0 && o.power.same_but_end(p) && o.power.until >= p.until)) {
                        return Ok(());
                    }
                    match p.limit {
                        // For each of a set it would be as many shares as there are people
                        Limit::Tries { all, .. } if all || (h.via == 0 && !matches!(who, Who::Set(_))) => {
                            shares.push(p.clone());
                            Ok(())
                        }
                        _ => no(Why::Limit, Some(who), p.each().next().unwrap_or(0), &p.place),
                    }
                },
            )?;
            // Somebody who has it already would keep it by this row when the other one is taken away
            let (was, is, sets) = self.said(&self.after, who, &old, &new);
            self.more(&self.after, &was, &is, &mut free, |_| Ok(()))?;
            self.more(&self.after, &Reach::default(), &sets, &mut free, |_| Ok(()))?
        }
        self.shares.extend(shares);
        // Whoever lets a key work for them with their sign-in gives it what they have, too
        if let (true, Some(p)) = (vouched && new.flags & LENT != 0, new.whose.map(Who::Person)) {
            let (theirs, (was, is, sets)) = (self.before.reach(&p), self.said(&self.after, who, &old, &new));
            let has = |w: Word, place: &[u8], _: i64| if self.before.until(&theirs, w, place, &Counting::Aside) >= at { Ok(()) } else { no(Why::Gives, Some(who), w, place) };
            self.more(&self.after, &was, &is, has, |_| Ok(()))?;
            self.more(&self.after, &Reach::default(), &sets, has, |_| Ok(()))?
        }

        // What it had and hasn't any more
        if own || (itself && evidence) {
            return Ok(());
        }
        // The founder's rights are theirs: by the key that made the log, and once that is gone by any other of theirs
        let made = |k: &[u8; 32]| self.before.row(&Who::Key(*k)).flags & (FOUNDER | GONE) == FOUNDER;
        let heir = || made(&self.c.author) || (Some(who) == self.me.person.as_ref() && matches!(who, Who::Person(p) if confirmed && !crate::index::keys_of(&self.before, p).iter().any(made)));
        let founder = old.flags & FOUNDER != 0 && !heir();
        // Also where everybody governs, and it would lose nothing: another's key is no longer the founder's
        if key && founder && old.whose != new.whose {
            return no(Why::Theirs, Some(who), GOVERN, ROOT);
        }
        let anothers = |r: &Row| r.flags & KEYRING != 0 && r.whose.is_some() && !self.is_mine(r.whose);
        let keyring = anothers(&old);
        let mut free = |w: Word, place: &[u8], _: i64| -> Result<(), Refusal> {
                if founder && w == GOVERN && place == ROOT {
                    return no(Why::Theirs, Some(who), w, place);
                }
                // By it its person comes back: whoever takes that away governs
                if w == ADMIT && place == ROOT && self.mine(GOVERN, ROOT) < at {
                    let mut any = keyring;
                    if let Who::Set(n) = who {
                        go_through(&self.before, vec![*n], Vec::new(), |k| {
                            any |= matches!(k, Who::Key(_)) && anothers(&self.before.row(&k)) && self.after.until(&self.after.reach(&k), ADMIT, ROOT, &Counting::Aside) < self.before.until(&self.before.reach(&k), ADMIT, ROOT, &Counting::Aside);
                            any
                        });
                    }
                    if any {
                        return no(Why::Theirs, Some(who), w, place);
                    }
                }
                let has = if place.starts_with(b"set ") { self.before.until(&self.me, w, place, &Counting::Aside) } else { self.give(w, place) };
                if evidence || has >= at { Ok(()) } else { no(Why::Takes, Some(who), w, place) }
        };
        // Also what they keep by something else: once that is gone, they would have lost it by whom it was never to take
        let (less, more, sets) = self.said(&self.before, who, &new, &old);
        self.more(&self.before, &less, &more, &mut free, |_| Ok(()))?;
        self.more(&self.before, &Reach::default(), &sets, &mut free, |_| Ok(()))?;
        self.more(
            &self.before,
            &is,
            &was,
            &mut free,
            |h| {
                let p = &h.power;
                if Some(who) == self.me.person.as_ref() || evidence || p.each().all(|w| self.give(w, &p.place) >= at) { Ok(()) } else { no(Why::Takes, Some(who), p.each().next().unwrap_or(0), &p.place) }
            },
        )
    }

    /// The keyrings of this change that take the place of another one of their person's, like for like, where the page's quorum leaves that to the
    /// person: each new one with one that goes, which nothing else in the change takes the place of. The person says so with a confirmed device of
    /// theirs, or with the keyring that goes. A new one that holds anything more, or that was here before, is judged like any other.
    fn heirs(&self, changed: &[Who]) -> Vec<Heir> {
        let mut heirs = Vec::new();
        if !self.before.rules(ROOT).iter().any(|r| r.kind == RENEWS && r.counts()) {
            return heirs;
        }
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
            if !rule.ways.iter().any(|w| match w {
                Way::Named => named(),
                w => self.met(ROOT, w),
            }) {
                return no(Why::Enter, Some(who), ENTER, ROOT);
            }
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
                    && s.each().all(|w| self.before.asked(w, &s.place).is_empty())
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

    /// Whether anybody was given this word above a place: then a cut there keeps it from them.
    /// Until when, or `NOT_HELD`.
    fn held_above(&self, w: Word, place: &[u8], r: &Rule, kept: &mut Option<Vec<(Word, i64)>>) -> i64 {
        if !way(place).iter().any(|p| p != place && self.before.get(&[&[HELD], &p[..], &[0], &w.to_le_bytes()].concat()).is_some()) {
            return NOT_HELD;
        }
        if !r.ways.contains(&Way::Governs) {
            return NEVER;
        }
        kept.get_or_insert_with(|| kept_back(&self.before, place, self.c.at)).iter().find(|k| k.0 == w).map_or(NOT_HELD, |k| k.1)
    }
    fn words_of(&self, r: &Rule, place: &[u8]) -> Vec<Word> {
        let mut words: Vec<Word> = (0..32).filter(|w| r.words >> w & 1 == 1).collect();
        if r.apps {
            for p in way(place) {
                words.extend(self.before.list(&[&[HELD], &p[..], &[0]].concat()).iter().filter_map(|k| Some(u32::from_le_bytes(k[k.len() - 4..].try_into().ok()?))).filter(|w| *w >= FIRST_APP))
            }
        }
        words
    }

    /// Where several have to agree on something, nothing around it changes without them: no topic begins or ends below that place, and none above it goes.
    fn inside(&self, place: &[u8]) -> Result<(), Refusal> {
        for p in way(place) {
            if let Some(o) = self.before.rules(&p).iter().find(|o| p != ROOT && o.counts() && !self.agreed(&p, o)) {
                return no(Why::Rule, None, o.words.trailing_zeros(), &p);
            }
        }
        Ok(())
    }
    /// A topic that begins, ends or gets another program.
    fn topic(&self, name: &[u8]) -> Result<(), Refusal> {
        let read = |s: &Side| s.get(&[&[TOPIC], name].concat()).map(|b| Topic::read(&b).expect("a topic"));
        let (old, new) = (read(&self.before), read(&self.after));
        if name.is_empty() || name.contains(&b' ') || matches!((old, new), (Some(a), Some(b)) if a.own != b.own) {
            return no(Why::Rule, None, BIND, name);
        }
        self.inside(name)?;
        // Whoever puts a program there or takes one away, or ends the topic, decides about all that is in it
        let runs = |t: Option<Topic>| t.and_then(|t| t.program);
        if new.is_some_and(|t| t.sets) && !old.is_some_and(|t| t.sets) {
            self.door(&[GOVERN], ROOT, None)?
        } else if runs(old) != runs(new) || new.is_none() {
            self.door(&[BIND], name, None)?
        } else {
            self.door(&[INTRODUCE, BIND], name, None)?
        }
        if new.is_none() {
            for p in self.before.ruled(name) {
                if let Some(o) = self.before.rules(&p).iter().find(|o| o.ways.is_empty() || (o.counts() && !self.agreed(&p, o))) {
                    return no(Why::Rule, None, o.words.trailing_zeros(), &p);
                }
            }
        }
        Ok(())
    }

    /// Other rules at a place.
    fn rules(&mut self, place: &[u8]) -> Result<(), Refusal> {
        let (old, new) = (self.before.rules(place), self.after.rules(place));
        let (gone, come): (Vec<&Rule>, Vec<&Rule>) = (old.iter().filter(|r| !new.contains(r)).collect(), new.iter().filter(|r| !old.contains(r)).collect());
        for r in gone.iter().chain(&come) {
            if r.kind == BEGINS {
                self.inside(place)?;
                // What is given above stops here. Where a rule says so for all that begins beside it, whoever may introduce one may begin it
                if self.mine(GOVERN, ROOT) >= self.c.at || !r.ways.contains(&Way::Beside) { self.door(&[GOVERN], ROOT, None)? } else { self.door(&[INTRODUCE], place, None)? }
                continue;
            }
            // Holding people back is for whoever lets them in; whoever may seal a place may seal it
            let fewer = |a: &Rule, b: &Rule| a.about(ENTER) && b.about(ENTER) && a.ways.iter().all(|w| b.ways.contains(w));
            let tighter = r.about(ENTER) && if come.contains(r) { gone.iter().all(|o| fewer(r, o)) } else { come.iter().any(|n| fewer(n, r)) };
            if tighter {
                self.door(&[ADMIT], ROOT, None)?;
                continue;
            }
            let may = come.contains(r) && r.ways.is_empty() && self.mine(SEAL, place) >= self.c.at;
            if !may {
                self.door(&[GOVERN], ROOT, None)?
            }
        }
        let mut kept = None;
        for r in gone.iter().filter(|r| r.kind != BEGINS) {
            // Whoever changes a rule meets it
            if r.ways.is_empty() || (r.counts() && !self.agreed(place, r)) {
                return no(Why::Rule, None, self.words_of(r, place).first().copied().unwrap_or(0), place);
            }
            for w in self.words_of(r, place) {
                let same = |o: &&Rule| o.about(w) && !o.counts();
                if r.counts() || (new.iter().filter(same).any(|n| n.ways == r.ways)) {
                    continue;
                }
                let mine = self.give(w, place);
                if mine < NEVER && mine < self.held_above(w, place, r, &mut kept) {
                    return no(Why::Gives, None, w, place);
                }
            }
        }
        for r in come.iter().filter(|r| r.kind != BEGINS) {
            // Where nobody gives anything any more, nobody takes it away either: whoever freezes what is given there has all of it
            if r.ways.is_empty() && r.about(ADMIT) {
                let group = [&[HELD], place, &[0]].concat();
                for w in self.before.list(&group).iter().filter_map(|k| Some(u32::from_le_bytes(k[group.len()..].try_into().ok()?))) {
                    if self.give(w, place) < self.c.at {
                        return no(Why::Takes, None, w, place);
                    }
                }
            }
            for w in self.words_of(r, place) {
                if !old.iter().any(|o| o.about(w) && o.ways == r.ways) && self.give(w, place) < self.c.at && self.held_above(w, place, r, &mut kept) >= self.c.at {
                    return no(Why::Takes, None, w, place);
                }
            }
        }
        Ok(())
    }

    /// Who counts where people have to agree.
    fn voices(&self, changed: &[Who]) -> Result<(), Refusal> {
        let at = self.c.at;
        // (also who can't read the page yet: they are asked as soon as they can, and nobody votes again then)
        let speaks = |side: &Side, r: &Reach, way: &Way| match way {
            _ if r.gone => NOT_HELD,
            Way::Agree { set, .. } => within(r, *set),
            Way::Holders { word, .. } => side.until(r, *word, ROOT, &Counting::Aside),
            _ => NOT_HELD,
        };
        // Whoever may say who somebody is can be anybody
        let vouches = changed.iter().any(|w| self.after.until(&self.after.reach(w), VOUCH, ROOT, &Counting::Aside) > self.before.until(&self.before.reach(w), VOUCH, ROOT, &Counting::Aside));
        // Whoever comes into a set in which nobody is yet is looked at then
        let nobody = |who: &Who| matches!(who, Who::Set(n) if empty(&self.before, *n) && empty(&self.after, *n));
        // Where a sign-in is enough to come in it is enough to speak; where somebody lets each key in, they would choose who speaks
        let sure = signs_in(&self.before);
        for key in self.before.list(&[VOICES]) {
            let place = &key[1..];
            for rule in self.before.rules(place).iter().filter(|r| r.counts()) {
                if self.agreed(place, rule) {
                    continue;
                }
                if vouches {
                    return no(Why::Voice, None, VOUCH, place);
                }
                for who in changed {
                    let evidence = self.c.facts.iter().any(|f| match f {
                        Fact::Vouched { key, .. } => *who == Who::Key(*key),
                        Fact::Asked { key, .. } => sure && *who == Who::Key(*key),
                        Fact::Shown { who: w, .. } => w == who,
                        Fact::Agreed { .. } => false,
                    });
                    let (was, is) = (self.before.reach(who), self.after.reach(who));
                    // A person counts once, whichever key speaks: a key that goes takes no voice away, and one that is made theirs has one
                    let same = matches!(who, Who::Key(_)) && was.person == is.person;
                    // Everybody may leave, and take back their own keyring, which counts as they do (`voter`); so may the keyring itself. Whether
                    // there are enough without them is looked at at the end
                    let row = self.before.row(who);
                    let ring = row.flags & KEYRING != 0 && (*who == Who::Key(self.c.author) || (self.me.flags & UNCONFIRMED == 0 && self.is_mine(row.whose)));
                    let leaves = self.me.person.as_ref() == Some(who) || ring;
                    if evidence || (leaves && is.gone) || (same && !matches!(was.person, Some(Who::Key(_)))) || (is.gone && is.flags & ACTS != 0) {
                        continue;
                    }
                    // Nobody has a voice by an invitation before they take it, so whoever may take it back asks nobody
                    let untaken = matches!(who, Who::Set(n) if untaken(&self.before, *n));
                    for way in rule.ways.iter().filter(|w| w.counts()) {
                        let (a, b) = (speaks(&self.before, &was, way), speaks(&self.after, &is, way));
                        if untaken && b <= a {
                            continue;
                        }
                        // In or out: one voice less is a majority for others, and one that is missing blocks a vote
                        // A key that is somebody else's now takes one voice and gives another
                        let passed = matches!(who, Who::Key(_)) && was.person != is.person;
                        if (b >= at || a >= at) && (a != b || passed) && !(leaves && b < a) && !nobody(who) {
                            return no(Why::Voice, Some(who), rule.words.trailing_zeros(), place);
                        }
                        // Whoever can't read the page any more never sees what there is to agree to, also when a set lost it that they are in
                        let reads = [(&self.before, &was), (&self.after, &is)].map(|(s, r)| s.until(r, READ, ROOT, &Counting::Aside));
                        let quiet = if matches!(who, Who::Set(_)) { silenced(&self.before, &self.after, way, at, self.me.person.as_ref()) } else { a >= at && !leaves };
                        if reads[0] >= at && reads[1] < reads[0] && quiet {
                            return no(Why::Voice, Some(who), READ, place);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Sets that a rule guards, whoever gives them something and by whatever way (`set …`, give).
    fn receivers(&self, changed: &[Who], places: &[&[u8]]) -> Result<(), Refusal> {
        for key in self.before.list(&[VOICES]).iter().filter(|k| k[1..].starts_with(b"set ")) {
            let place = &key[1..];
            let Some(set) = core::str::from_utf8(&place[4..]).ok().and_then(|s| u32::from_str_radix(s, 16).ok()) else { continue };
            if self.before.rules(place).iter().filter(|r| r.about(ADMIT) && r.counts()).all(|r| self.agreed(place, r)) {
                continue;
            }
            let kind = match set {
                ORGS => ORG,
                INVITED => INVITATION,
                _ => 0,
            };
            let lifted = places.iter().any(|p| self.before.rules(p).iter().any(|r| r.kind != BEGINS && !self.after.rules(p).contains(r)));
            // Everybody comes in now whom somebody had to let in: they get what their sets have
            let open = places.contains(&ROOT) && self.before.rules(ROOT).iter().any(|r| r.about(ENTER) && !self.after.rules(ROOT).contains(r));
            let sets: Vec<u32> = if kind == 0 {
                vec![set]
            } else if lifted || changed.iter().any(|w| matches!(w, Who::Set(_))) {
                // Also those that are in a set which gets something, however deep
                let group = [&[IN], &set.to_le_bytes()[..]].concat();
                let mut all: Vec<u32> = self.before.list(&group).iter().filter_map(|k| Some(u32::from_le_bytes(k[group.len() + 1..].try_into().ok()?))).collect();
                all.extend(changed.iter().filter_map(|w| match w { Who::Set(n) if self.after.row(w).flags & kind != 0 && !all.contains(n) => Some(*n), _ => None }).collect::<Vec<_>>());
                all
            } else {
                Vec::new()
            };
            // What everybody has already is nothing new to them, and what everybody gets who has signed in, as whoever an organization vouches for has,
            // is new to them too
            let all: &[u32] = if set == ANYONE { &[] } else if matches!(set, INVITED | SIGNED_IN | VISITORS) { &[ANYONE] } else { &[ANYONE, SIGNED_IN, VISITORS] };
            let everybody = |s: &Side| all.iter().map(|n| s.reach(&Who::Set(*n))).collect::<Vec<_>>();
            let (had, have) = (everybody(&self.before), everybody(&self.after));
            for n in sets {
                let who = Who::Set(n);
                let (was, is) = (self.before.reach(&who), self.after.reach(&who));
                if open && is.has.iter().any(|h| h.power.until >= self.c.at) {
                    return no(Why::Voice, Some(&who), ENTER, place);
                }
                for h in have.iter().chain([&is]).flat_map(|r| &r.has).filter(|h| h.power.until >= self.c.at) {
                    let mut at: Vec<Vec<u8>> = vec![h.power.place.clone()];
                    at.extend(self.before.ruled(&h.power.place));
                    at.extend(self.after.ruled(&h.power.place));
                    for p in &at {
                        for w in h.power.each() {
                            let most = |s: &Side, all: &[Reach], one: &Reach| all.iter().chain([one]).map(|r| s.until(r, w, p, &Counting::Aside)).max();
                            if most(&self.after, &have, &is) > most(&self.before, &had, &was) {
                                return no(Why::Voice, Some(&who), w, p);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
