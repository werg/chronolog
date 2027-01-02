//! Who counts where enough of them have to agree (docs/POWERS.md §5), and for whom a key speaks there. The module answers it for everybody: for the ballots
//! of a log, for a change that lets somebody in among those who count or takes somebody out (`gained.rs`), and for one that would leave too few of them
//! (`can_pass`). Counting who said yes is for others.
//!
//! - A person counts once, whatever they are named by, and each of their keys speaks for them. So does a keyring that is kept for them, within limits
//!   (`Poll::speaks`): a person has no voice by what their keyring alone was given.
//! - Where a rule names a key, or a group that a key is in, it means that key and no other of its person's.
//! - An agent, whoever runs it, and a key that a loan let in are none of a crowd: only what names them, or a list that they were put into, counts them.
//!   Where a rule doesn't, an agent speaks for its person if they lent it their voice, or for itself beside them where agents count by the head.
//! - Nobody counts by what they have: what is lent or given to ten keys is no vote of theirs. Whom a rule means is on its list.
use crate::index::{go_through, theirs};
use crate::lines::Sought;
use crate::may::{in_at, lacks, Reach};
use crate::rows::*;
use crate::small::{list, Set};
use crate::state::Side;
use alloc::vec::Vec;
use chronolog_grants as grants;

/// Somebody as a rule looks at them.
pub struct Seen {
    /// Whose voice it is: a person's, by each key of theirs, or that of the key or the set itself.
    pub voice: Who,
    /// What they have and are in.
    pub reach: Reach,
    /// Nobody's agent: they are one of those who are in at a place.
    crowd: bool,
    sets: Vec<(u32, i64)>,
    /// The sets of a key that stands for a person: who is counted by them is that key.
    own: Vec<(u32, i64)>,
}
impl Seen {
    pub fn of(side: &Side, who: &Who) -> Seen {
        Seen::known(side, who, 0)
    }
    /// The same where it is known what they are, and their row doesn't say so.
    pub fn known(side: &Side, who: &Who, flags: u16) -> Seen {
        let row = side.row(who);
        let voice = voice(side, who);
        let mut reach = Reach::clone(&side.reach(who));
        if row.flags & KEYRING != 0 && voice != *who {
            let gone = reach.gone;
            reach = Reach::clone(&side.reach(&voice));
            reach.gone |= gone;
            reach.lacks |= lacks(row.flags & KEPT)
        }
        let agent = reach.agent || flags & HOSTED != 0;
        // A keyring that is nobody's is no person
        let crowd = !agent && (voice != *who || row.flags & KEYRING == 0);
        let sets = if crowd { reach.sets.clone() } else { by_name(side, &side.row(&voice)) };
        let own = if voice == *who { Vec::new() } else { by_name(side, &row) };
        Seen { voice, reach, crowd, sets, own }
    }
    /// Until when they are one of these for a rule at this place, by whichever lasts longest. Whoever was let in can give their voice, whatever they may read.
    pub fn counted(&self, counted: &[u32], place: &[u8]) -> i64 {
        // (who is in at a place is a member there, and in no list for that)
        let member = || in_at(&self.reach.inside, place).filter(|_| self.crowd).map_or(NOT_HELD, |i| i.1);
        let until = |set: &u32| if *set == MEMBERS { member() } else { within(&self.sets, *set) };
        if self.reach.gone { NOT_HELD } else { counted.iter().map(until).max().unwrap_or(NOT_HELD).max(self.named(counted)) }
    }
    /// The same where the key itself is meant, and not its person.
    pub fn named(&self, counted: &[u32]) -> i64 {
        if self.reach.gone { NOT_HELD } else { counted.iter().map(|set| within(&self.own, *set)).max().unwrap_or(NOT_HELD) }
    }
    /// The sets that a key which stands for a person is in itself.
    pub fn own(&self) -> impl Iterator<Item = u32> + '_ {
        self.own.iter().map(|s| s.0)
    }
}
fn within(sets: &[(u32, i64)], set: u32) -> i64 {
    sets.iter().find(|s| s.0 == set).map_or(NOT_HELD, |s| s.1)
}

/// The sets that somebody was put into, and all that these are in: none that takes in whoever is anybody, or whoever an organization vouches for.
fn by_name(side: &Side, row: &Row) -> Vec<(u32, i64)> {
    let mut sets: Vec<(u32, i64)> = row.sets.iter().filter(|(s, _)| *s > INVITED && side.row(&Who::Set(*s)).flags & ORG == 0).copied().collect();
    side.go_up(&mut sets);
    sets
}

/// Whose voice it is when this key or person speaks.
pub fn voice(side: &Side, who: &Who) -> Who {
    let row = side.row(who);
    match (who, row.whose) {
        (Who::Key(_), Some(p)) if row.flags & (ACTS | KEYRING) != 0 => Who::Person(p),
        _ => who.clone(),
    }
}
/// Who answers for this agent, or for whom a loan let this key in, if they are still here.
fn boss(side: &Side, who: &Who) -> Option<Who> {
    let row = side.row(who);
    let person = Who::Person(row.whose.filter(|_| row.flags & (AGENT | DEPUTY) != 0)?);
    (!out(side, &person)).then_some(person)
}
fn out(side: &Side, who: &Who) -> bool {
    side.row(who).flags & (GONE | BANNED) != 0
}
/// All agents that a person answers for, and with `DEPUTY` the keys that loans let in for them.
fn workers(side: &Side, person: &Who, kinds: u16) -> Vec<Who> {
    let Who::Person(p) = person else { return Vec::new() };
    list(theirs(side, p).into_iter().filter(|w| side.row(w).flags & kinds != 0))
}
/// Who counts as the author of what this key asks for: they, who answers for them, and all that this person answers for.
fn authors(side: &Side, key: &[u8; 32]) -> Set<Who> {
    let author = voice(side, &Who::Key(*key));
    let person = boss(side, &author).unwrap_or_else(|| author.clone());
    let mut all = workers(side, &person, AGENT | DEPUTY);
    all.extend([author, person]);
    Set::from(all)
}

/// An `agree` of a rule, at its place and at a time. The rule need not be in force: those whom it names have to be in its sets.
pub struct Poll<'a> {
    pub side: &'a Side<'a>,
    pub rule: &'a Rule,
    pub agree: &'a Agree,
    pub place: &'a [u8],
    pub now: i64,
}
impl Poll<'_> {
    fn counts(&self, seen: &Seen) -> bool {
        seen.counted(&self.agree.counted, self.place) >= self.now
    }
    /// Whether the rule names this one, and no set that they are in. Those who sign for the log stand for themselves in no rule.
    fn names(&self, who: &Who) -> bool {
        self.side.row(who).sets.iter().any(|(s, _)| *s != SIGNERS && self.agree.counted.contains(s))
    }
    /// Whether somebody was let in, or the rule names them: they count also while they have no device here, so nobody gains by taking away the only one.
    fn knows(&self, who: &Who) -> bool {
        self.names(who)
            || match who {
                Who::Key(_) => self.side.row(who).flags & JOINED != 0,
                Who::Person(p) => theirs(self.side, p).iter().any(|k| self.side.row(k).flags & ACTS != 0),
                Who::Set(_) => false,
            }
    }
    /// Everybody who counts, each once: people, and agents that the rule names or counts by the head. `author`: the key that asks for it.
    pub fn voters(&self, author: Option<&[u8; 32]>) -> Set<Who> {
        let side = self.side;
        let mut all = Set::new();
        let mut each = |who: Who| {
            let seen = Seen::of(side, &who);
            if self.counts(&seen) && (self.knows(&seen.voice) || self.names(&who)) {
                all.insert(seen.voice);
            }
            false
        };
        let sets = go_through(side, self.agree.counted.clone(), Vec::new(), &mut each);
        // Nobody lists everybody: where they all count, it is whoever has a key here
        if sets.iter().any(|s| matches!(*s, ANYONE | SIGNED_IN | MEMBERS)) {
            for k in side.list(&[WHO, 3]) {
                each(Who::read(&k).expect("a key"));
            }
        }
        if self.agree.is(EACH_AGENT) {
            let agents = list(all.iter().flat_map(|p| workers(side, p, AGENT)).filter(|w| !out(side, w) && self.knows(w)));
            all.extend(agents)
        }
        if let Some(key) = author.filter(|_| self.agree.is(NOT_AUTHOR)) {
            let own = authors(side, key);
            all.retain(|w| !own.contains(w))
        }
        all
    }

    /// For whom a key speaks: itself or its person, if they count now. `back`: what is said only lets a device of that person back in. A sign-in service is
    /// believed whose a key is.
    pub fn speaks(&self, key: &[u8; 32], back: bool) -> Option<Who> {
        let who = Who::Key(*key);
        let row = self.side.row(&who);
        let kind = match row.flags {
            f if f & PASSKEY != 0 => BY_PASSKEY,
            f if f & (CODE | KEYRING) != 0 => BY_CODE,
            _ => BY_DEVICE,
        };
        let me = Seen::of(self.side, &who);
        if row.flags & JOINED == 0 || me.reach.gone || (self.agree.keys != 0 && self.agree.keys & kind == 0) {
            return None;
        }
        // A keyring of a person is for coming back. A passkey votes too, and a recovery code where the rule asks for one or names it; never with a secret that a
        // host has, which could speak with it
        let silent = row.flags & KEPT != 0 || (kind == BY_CODE && self.agree.keys == 0 && me.named(&self.agree.counted) < self.now);
        if row.flags & KEYRING != 0 && me.voice != who && !back && silent {
            return None;
        }
        if self.counts(&me) {
            return Some(me.voice);
        }
        // (a key that a loan let in is nobody's voice)
        let person = boss(self.side, &me.voice).filter(|_| row.flags & DEPUTY == 0)?;
        if !self.counts(&Seen::of(self.side, &person)) {
            return None;
        }
        if self.agree.is(EACH_AGENT) { Some(me.voice) } else { self.lent(&me, &person).then_some(person) }
    }
    /// Whether an agent was lent its person's voice: by a line on which they lent, it has `govern` there, or every word that the rule holds back.
    fn lent(&self, agent: &Seen, person: &Who) -> bool {
        let has = |w: Word| {
            let lines = self.side.lines(&agent.reach, &Sought { through: Some(person), ..Sought::of(w, self.place) });
            lines.iter().any(|c| c.lenders.contains(person) && grants::lives(c.line, self.now))
        };
        has(GOVERN) || matches!(&self.rule.apps, Apps::These(some) if (0..32).filter(|w| self.rule.names(*w)).chain(some.iter().copied()).all(has))
    }

    /// With fewer voices than this nothing could pass, if so many count.
    fn fewest(&self, people: u64) -> u64 {
        let a = self.agree;
        let need = if a.is(OF_VOICES) { 1 } else { grants::fewest(a.need as u64, a.of as u64, people) };
        need.max(if a.least_of == 0 { a.least as u64 } else { (a.least as u64 * people).div_ceil(a.least_of as u64) })
    }
    /// Whether enough could ever agree to another rule, by the keys that there are.
    fn can_pass(&self) -> bool {
        if self.agree.is(NO_RULES) {
            return false;
        }
        let all = self.voters(None);
        // Each voice that there is a key for: two keys of one person are one, also where a group has both
        let mut voices = Set::new();
        for key in all.iter().flat_map(|w| keys(self.side, w)) {
            voices.extend(self.speaks(&key, false));
        }
        let without = |own: &Set<Who>| {
            let people = all.iter().filter(|w| !own.contains(w)).count() as u64;
            voices.iter().filter(|w| !own.contains(w)).count() as u64 >= self.fewest(people)
        };
        if !self.agree.is(NOT_AUTHOR) {
            return without(&Set::new());
        }
        // Whoever was let in may ask for it
        self.side.list(&[WHO, 3]).iter().filter_map(|k| Who::read(k)).any(|who| {
            let Who::Key(k) = &who else { return false };
            self.side.row(&who).flags & JOINED != 0 && !self.side.reach(&who).gone && without(&authors(self.side, k))
        })
    }
}
/// The keys by which somebody can speak, those of their agents among them.
fn keys(side: &Side, who: &Who) -> Vec<[u8; 32]> {
    let more = |p: &[u8; 32]| theirs(side, p).into_iter();
    let all: Vec<Who> = match who {
        Who::Person(p) => more(p).flat_map(|w| match &w {
            Who::Person(agent) => more(agent).collect(),
            _ => Vec::from([w]),
        }).collect(),
        _ => Vec::from([who.clone()]),
    };
    list(all.iter().filter_map(|w| match w { Who::Key(k) => Some(*k), _ => None }))
}
/// Whether anybody could ever meet this rule, to write or to end a rule at its place.
pub fn can_pass(side: &Side, place: &[u8], rule: &Rule, now: i64) -> bool {
    rule.ways.iter().any(|way| match way {
        Way::Agree(agree) => Poll { side, rule, agree, place, now }.can_pass(),
        _ => true,
    })
}
/// Whether somebody counts by one of these ways on one side of a change and not on the other.
pub fn moved(rule: &Rule, place: &[u8], now: i64, was: &Seen, is: &Seen) -> bool {
    rule.ways.iter().map(|way| way.voices()[0]).any(|sets| (was.counted(sets, place) >= now) != (is.counted(sets, place) >= now))
}
