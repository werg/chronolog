//! What follows from the rows and is kept beside them, so that nobody has to look through all people: who is in a set, which powers give a word at a place, and
//! how many, what was lent by a power or by somebody, which keys a person has, and where people are counted. Nobody writes these rows but `follow`.
use crate::gained::Why;
use crate::lines::{Narrowed, Sought};
use crate::may::{governs, latest, Counting};
use crate::rows::*;
use crate::small::{list, Map, Set};
use crate::state::{Edits, Side, State};
use crate::voters::{can_pass, moved, Seen};
use alloc::{vec, vec::Vec};
use chronolog_grants as grants;
use core::cmp::Ordering;

/// Who is in a set directly: `IN`, set (4), the member's key without its table.
pub const IN: u8 = 5;
/// The powers, given and lent, that say a word at a place: `GIVEN`, the place, a space and the number of the word in digits, 0, the id of the power (32). Those with
/// `*` stand under `EVERY`, whatever they leave out, and besides under each word that they name.
pub const GIVEN: u8 = 6;
/// The keys of a person, and all that works for them: `KEYS`, person (32), the key of its row without its table.
pub const KEYS: u8 = 7;

/// What was lent by a power: `FROM`, its id (32), the id of the loan. And by somebody with all that they have: `FROM`, the key of their row without its table (33),
/// the id of the loan.
pub const FROM: u8 = 10;
/// Where a voice is counted: `VOICES`, this, a set (4), and the place of a rule that counts who is in it.
pub const IN_SET: u8 = 4;
/// `VOICES`, this, a word (4), a place, 0, and the place of a rule that counts whoever was given the word at the first place. That is each place from the
/// rule up to `/`, or the rule's alone if a rule there is about `govern`: then nobody further up has a voice in it. So whoever is given something high up
/// finds the rules that this is a voice in, however many places below govern themselves. A word of an app stands under `EVERY` too, for whoever is given `*`.
const BY_WORD: u8 = 5;

fn key(table: u8, group: &[u8], zero: bool, name: &[u8]) -> Vec<u8> {
    let mut k = alloc::vec![table];
    k.extend(group);
    if zero {
        k.push(0)
    }
    k.extend(name);
    k
}
pub fn held(place: &[u8], w: Word) -> Vec<u8> {
    key(HELD, place, true, &w.to_le_bytes())
}
fn given_as(place: &[u8], w: Word) -> Vec<u8> {
    // (the number in digits, without the formatting of the library)
    let (mut digits, mut at, mut left) = ([0; 10], 10, w);
    loop {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    key(GIVEN, &[place, b" ", &digits[at..]].concat(), true, &[])
}
fn sides(who: &Who, row: &Row) -> Set<Vec<u8>> {
    let name = &who.key()[1..];
    let mut all = list(row.sets.iter().map(|(s, _)| key(IN, &s.to_le_bytes(), false, name)));
    // All organizations, and all invitations, for the rules about every one of them
    for (kind, set) in [(ORG, ORGS), (INVITATION, INVITED)] {
        if row.flags & kind != 0 {
            all.push(key(IN, &set.to_le_bytes(), false, name))
        }
    }
    if let Some(person) = &row.whose {
        all.push(key(KEYS, person, false, name))
    }
    Set::from(all)
}
/// The words that a power is found under.
fn said(p: &Power) -> Set<Word> {
    Set::from(list((0..EVERY).chain(p.apps.iter().copied()).filter(|w| p.names(*w)).chain(p.all.then_some(EVERY))))
}
fn sides_of(id: &Id, p: &Power) -> Set<Vec<u8>> {
    let mut all = list(said(p).into_iter().map(|w| [&given_as(&p.place, w)[..], id].concat()));
    if let Some(loan) = &p.loan {
        all.push(match &loan.from {
            LentFrom::Row(from) => key(FROM, from, false, id),
            LentFrom::Me => key(FROM, &loan.lender.key()[1..], false, id),
        });
    }
    Set::from(all)
}
/// The words that are there at a place by whatever power.
pub fn held_at(side: &Side, place: &[u8]) -> Set<Word> {
    let group = key(HELD, place, true, &[]);
    let mut all = list(side.list(&group).iter().filter_map(|k| Some(u32::from_le_bytes(k[group.len()..].try_into().ok()?))));
    if all.contains(&EVERY) {
        all.extend((0..EVERY).filter(|w| starred(*w) && *w != DEVICE))
    }
    Set::from(all)
}
pub fn is_held(side: &Side, place: &[u8], w: Word) -> bool {
    side.get(&held(place, w)).is_some() || (starred(w) && side.get(&held(place, EVERY)).is_some())
}
/// Everybody whose row is another one, and whom a power names that is another one.
pub fn touched(edits: &Edits, before: &Side, after: &Side) -> Vec<Who> {
    let mut all = list(edits.keys().filter_map(|k| Who::read(k)));
    for id in edits.keys().filter_map(|k| power_of(k)) {
        for p in [before, after].into_iter().filter_map(|s| s.power(&id)) {
            if !all.contains(&p.who) {
                all.push(p.who.clone())
            }
        }
    }
    all
}
/// The power whose row has this key.
pub fn power_of(key: &[u8]) -> Option<Id> {
    key.strip_prefix(&[POWER])?.try_into().ok()
}

/// Where to look for the rules of a place that count people or guard them.
fn heard_at(place: &[u8], rules: &[Rule]) -> Set<Vec<u8>> {
    let from = if rules.iter().any(|r| r.about(GOVERN)) { vec![place.to_vec()] } else { way(place) };
    let mut all = Vec::new();
    for whom in rules.iter().flat_map(|r| &r.ways).flat_map(|w| w.voices()).flatten() {
        match whom {
            Whom::Set(set) => {
                all.push([&in_set(*set)[..], place].concat())
            }
            Whom::Word(word) => {
                for w in [*word].into_iter().chain((*word >= FIRST_APP).then_some(EVERY)) {
                    all.extend(from.iter().map(|p| [&by_word(w, p)[..], place].concat()))
                }
            }
        }
    }
    Set::from(all)
}
fn in_set(set: u32) -> Vec<u8> {
    [&[VOICES, IN_SET][..], &set.to_le_bytes()].concat()
}
fn by_word(w: Word, place: &[u8]) -> Vec<u8> {
    [&[VOICES, BY_WORD][..], &w.to_le_bytes(), place, &[0]].concat()
}
/// The places of rules that count who is in this set.
pub fn counting_set(side: &Side, set: u32) -> Vec<Vec<u8>> {
    listed(side, &in_set(set))
}
/// The places of rules that may count who was given this word there.
pub fn counting_word(side: &Side, w: Word, place: &[u8]) -> Vec<Vec<u8>> {
    listed(side, &by_word(w, place))
}
fn listed(side: &Side, group: &[u8]) -> Vec<Vec<u8>> {
    list(side.list(group).iter().map(|k| k[group.len()..].to_vec()))
}

/// What is in one of these alone: of the first it goes, and of the second it comes. Both are gone along once.
fn differ(a: &Set<Vec<u8>>, b: &Set<Vec<u8>>, out: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>) {
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        let first = match (a.get(i), b.get(j)) {
            (None, None) => return,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(x), Some(y)) => x.cmp(y),
        };
        match first {
            Ordering::Less => out.push((a[i].clone(), None)),
            Ordering::Greater => out.push((b[j].clone(), Some(Vec::new()))),
            Ordering::Equal => {}
        }
        i += (first != Ordering::Greater) as usize;
        j += (first != Ordering::Less) as usize
    }
}
/// The changes of the kept rows that go with these, and by how much each count of `HELD` moves.
pub fn follow(state: &dyn State, edits: &Edits) -> (Edits, Vec<(Vec<u8>, i64)>) {
    let (before, after) = (Side::new(state, None), Side::new(state, Some(edits)));
    let (mut out, mut counts) = (Vec::new(), Map::<Vec<u8>, i64>::new());
    for k in edits.keys() {
        if let Some(who) = Who::read(k) {
            differ(&sides(&who, &before.row(&who)), &sides(&who, &after.row(&who)), &mut out)
        } else if k[0] == CONDITION {
            let [a, b] = [&before, &after].map(|s| heard_at(&k[1..], &s.rules(&k[1..])));
            differ(&a, &b, &mut out)
        } else if let Some(id) = power_of(k) {
            let [old, new] = [&before, &after].map(|s| s.power(&id));
            let [a, b] = [&old, &new].map(|p| p.as_ref().map(|p| sides_of(&id, p)).unwrap_or_default());
            differ(&a, &b, &mut out);
            for (power, by) in [(old, -1), (new, 1)] {
                for p in power.iter() {
                    for w in said(p) {
                        *counts.or_default(held(&p.place, w)) += by
                    }
                }
            }
        }
    }
    (Edits::from(out), list(counts.into_iter().filter(|c| c.1 != 0)))
}

/// Everybody in these sets, however deep, and `some`, until one of them is enough: `each` says so.
pub fn go_through(side: &Side, mut sets: Vec<u32>, some: Vec<Who>, each: &mut dyn FnMut(Who) -> bool) -> Vec<u32> {
    let mut seen: Set<Who> = Set::new();
    let mut i = 0;
    for who in some {
        if !seen.contains(&who) && (seen.insert(who.clone()) && each(who)) {
            return sets;
        }
    }
    while i < sets.len() {
        let group = key(IN, &sets[i].to_le_bytes(), false, &[]);
        i += 1;
        for k in side.list(&group) {
            match somebody(&k[group.len()..]) {
                Who::Set(n) if !sets.contains(&n) => sets.push(n),
                Who::Set(_) => {}
                who if seen.contains(&who) => {}
                who => {
                    seen.insert(who.clone());
                    if each(who) {
                        return sets;
                    }
                }
            }
        }
    }
    sets
}
fn somebody(name: &[u8]) -> Who {
    Who::read(&[&[WHO], name].concat()).expect("somebody")
}
/// The powers that may have a word and stand at one of these places.
fn powers_at(side: &Side, w: Word, places: &[Vec<u8>]) -> Vec<(Id, alloc::rc::Rc<Power>)> {
    let mut all = Vec::new();
    for place in places {
        for w in [w].into_iter().chain((starred(w) && w != EVERY).then_some(EVERY)) {
            let group = given_as(place, w);
            for k in side.list(&group) {
                let Ok(id) = <Id>::try_from(&k[group.len()..]) else { continue };
                if let Some(p) = side.power(&id) {
                    all.push((id, p))
                }
            }
        }
    }
    list(Map::from(all).into_iter().filter(|(_, p)| p.gives(w)))
}
/// Whoever these powers name: sets, and people and keys.
fn named_by(powers: &[(Id, alloc::rc::Rc<Power>)]) -> (Vec<u32>, Vec<Who>) {
    let (mut sets, mut some) = (Vec::new(), Vec::new());
    for (_, p) in powers {
        match &p.who {
            Who::Set(n) if !sets.contains(n) => sets.push(*n),
            Who::Set(_) => {}
            who => some.push(who.clone()),
        }
    }
    (sets, some)
}
/// Whoever was given this word at one of these places. To be lent it is another matter.
pub fn given(side: &Side, w: Word, places: &[Vec<u8>]) -> (Vec<u32>, Vec<Who>) {
    let mut all = powers_at(side, w, places);
    all.retain(|(_, p)| p.given());
    named_by(&all)
}

/// By what somebody may have a word that was given on the way to a place, and still holds: where that was, whether each power on the line gives `govern` too, and until
/// when. One with conditions is there as any other: whoever reads them asks the same rules. Each once, whoever it is. It looks at every power there, so only somebody who hasn't got a word themselves makes a change of rules ask.
pub fn on_the_way(side: &Side, w: Word, place: &[u8], now: i64) -> Set<(Depth, bool, i64)> {
    let mut all = Vec::new();
    for (id, p) in powers_at(side, w, &way(place)) {
        if p.given() {
            all.push((depth(&p.place), p.governs(), p.until))
        } else {
            all.extend(side.lines_of(&id, &Sought { only: Narrowed::Any, ..Sought::of(w, place) }).iter().map(|c| (c.line.first, c.line.governs, c.line.until)))
        }
    }
    all.retain(|p| p.2 >= now);
    Set::from(all)
}

/// Whether a set takes in whoever fits, and nobody lists them.
pub fn is_open(set: u32) -> bool {
    matches!(set, ANYONE | SIGNED_IN | VISITORS | JOINED_HERE | OWNERS)
}
/// Whether nobody is in a set, nor may come into it by showing something.
pub fn empty(side: &Side, set: u32) -> bool {
    let mut any = false;
    let sets = go_through(side, vec![set], Vec::new(), &mut |_| {
        any = true;
        true
    });
    !any && !sets.iter().any(|n| is_open(*n) || side.row(&Who::Set(*n)).flags & (ORG | INVITATION) != 0)
}

/// Whether these are nobody but keys that a set names one by one. Who says whose a key is makes nobody one of them. By a word or a person, a group, an
/// organization or a set of everybody they can.
pub fn keys_alone(side: &Side, whom: &[Whom]) -> bool {
    whom.iter().all(|w| match w {
        Whom::Word(_) => false,
        Whom::Set(n) => {
            let group = key(IN, &n.to_le_bytes(), false, &[]);
            let names = side.list(&group);
            *n > INVITED && side.row(&Who::Set(*n)).flags & ORG == 0 && !names.is_empty() && names.iter().all(|k| matches!(somebody(&k[group.len()..]), Who::Key(_)))
        }
    })
}

/// Whether this is an invitation that nobody has taken.
pub fn untaken(side: &Side, set: u32) -> bool {
    let mut any = false;
    go_through(side, vec![set], Vec::new(), &mut |_| {
        any = true;
        true
    });
    !any && side.row(&Who::Set(set)).flags & INVITATION != 0
}

/// Who may do something at a place, and until when, by powers that were given or lent: people, keys that act for nobody, agents, and sets that nobody lists. Each
/// key of a person is theirs (`theirs`), as far as `may` says so.
pub fn holders(side: &Side, w: Word, at: &[u8], now: i64) -> Vec<(Who, i64)> {
    let (asked, mut all) = (side.asked(w, at), Vec::new());
    let until = |who: &Who| latest(&side.lines(&side.reach(who), &Sought::of(w, at)), &asked, &Counting::Aside);
    let (sets, mut some) = named_by(&powers_at(side, w, &way(at)));
    some.extend(side.owner(at).filter(|_| sets.contains(&OWNERS)));
    let sets = go_through(side, sets, some, &mut |who| {
        let until = until(&who);
        if until >= now {
            all.push((who, until))
        }
        false
    });
    for n in sets.into_iter().filter(|n| (is_open(*n) && *n != OWNERS) || side.row(&Who::Set(*n)).flags & ORG != 0) {
        let until = until(&Who::Set(n));
        if until >= now {
            all.push((Who::Set(n), until))
        }
    }
    all
}
/// A person's keys and keyrings, and the agents that they answer for. Of an agent: its key.
pub fn theirs(side: &Side, person: &[u8; 32]) -> Vec<Who> {
    let group = key(KEYS, person, false, &[]);
    list(side.list(&group).iter().map(|k| somebody(&k[group.len()..])))
}
/// Whether anybody governs the page for good, with a key that can.
fn governed(side: &Side) -> bool {
    let (sets, some) = given(side, GOVERN, &[ROOT.to_vec()]);
    let mut found = false;
    let good = |who: &Who| governs(&side.reach(who)) == NEVER;
    go_through(side, sets, some, &mut |who| {
        found = match &who {
            // Without a key here they can still come by signing in, where that is enough
            Who::Person(p) => good(&who) && (signs_in(side) || theirs(side, p).iter().any(good)),
            who => good(who),
        };
        found
    });
    found
}
/// Whether a sign-in is enough to come in as somebody whom the page knows.
pub fn signs_in(side: &Side) -> bool {
    !side.rules(ROOT).iter().any(|r| r.about(ENTER) && !r.ways.contains(&Way::Named))
}
/// Whether a change shuts everybody out: nobody governs the page for good any more, or nobody could ever meet the rule that says who governs it.
/// It is no question of the author's rights: nobody could take it back. Anywhere else those above name others.
pub fn shuts_out(before: &Side, after: &Side, who: &[Who], now: i64) -> Option<(Why, Vec<u8>)> {
    if who.iter().any(|w| governs(&after.reach(w)) < governs(&before.reach(w))) && governed(before) && !governed(after) {
        return Some((Why::Nobody, ROOT.to_vec()));
    }
    let (old, rules) = (before.rules(ROOT), after.rules(ROOT));
    let seen: Vec<(Seen, Seen)> = who.iter().map(|w| (Seen::of(before, w), Seen::of(after, w))).collect();
    // With a key that was here goes what it could say, whoever counts
    let keys = who.iter().any(|w| matches!(w, Who::Key(_)) && before.row(w).flags & JOINED != 0);
    for rule in rules.iter().filter(|r| r.counts() && grants::must_keep_enough(depth(ROOT), r.about(GOVERN))) {
        // (where nobody could before, it shuts nobody out)
        let new = !old.contains(rule);
        let other = old != rules || keys || seen.iter().any(|(was, is)| moved(rule, ROOT, now, [(before, was), (after, is)]));
        if other && !can_pass(after, ROOT, rule, now) && (new || can_pass(before, ROOT, rule, now)) {
            return Some((Why::Few, ROOT.to_vec()));
        }
    }
    None
}
