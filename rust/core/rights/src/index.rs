//! What follows from the rows and is kept beside them, so that nobody has to look through all people: who is in a set, who was given something at a place,
//! how many rows give a word there, which keys a person has, and where people are counted. Nobody writes these rows but `follow`.
use crate::gained::Why;
use crate::may::{governs, within, Counting, Reach};
use crate::rows::*;
use crate::state::{Edits, Side, State};
use alloc::{collections::BTreeSet, vec, vec::Vec};
use chronolog_grants as grants;

/// Who is in a set directly: `IN`, set (4), the member's key without its table.
pub const IN: u8 = 5;
/// Who was given something at a place: `GIVEN`, place, 0, the key as above.
pub const GIVEN: u8 = 6;
/// The keys of a person, those that work for them too: `KEYS`, person (32), key (32).
pub const KEYS: u8 = 7;

/// Who was given `govern` at a place, apart from all others who were given something there: `GIVEN`, place, ` govern`, 0, the key as above. (A key group may
/// have that name too. Whoever looks there reads the rows, which say what was given where.)
const GOVERNORS: &[u8] = b" govern";
/// Where a voice is counted: `VOICES`, this, a set (4), and the place of a rule that counts who is in it.
pub const IN_SET: u8 = 4;
/// `VOICES`, this, a word (4), a place, 0, and the place of a rule that counts whoever was given the word at the first place. That is each place from the
/// rule up to `/`, or the rule's alone if a rule there is about `govern`: then nobody further up has a voice in it. So whoever is given something high up
/// finds the rules that this is a voice in, however many places below govern themselves.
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
fn sides(who: &Who, row: &Row) -> BTreeSet<Vec<u8>> {
    let name = &who.key()[1..];
    let mut all: BTreeSet<Vec<u8>> = row.sets.iter().map(|(s, _)| key(IN, &s.to_le_bytes(), false, name)).collect();
    all.extend(row.may.iter().map(|p| key(GIVEN, &p.place, true, name)));
    all.extend(row.may.iter().filter(|p| p.gives(GOVERN)).map(|p| key(GIVEN, &[&p.place[..], GOVERNORS].concat(), true, name)));
    // All organizations, and all invitations, for the rules about every one of them
    for (kind, set) in [(ORG, ORGS), (INVITATION, INVITED)] {
        if row.flags & kind != 0 {
            all.insert(key(IN, &set.to_le_bytes(), false, name));
        }
    }
    if let (Who::Key(id), Some(person)) = (who, &row.whose) {
        all.insert(key(KEYS, person, false, id));
    }
    all
}
/// Where to look for the rules of a place that count people or guard them.
fn heard_at(place: &[u8], rules: &[Rule]) -> BTreeSet<Vec<u8>> {
    let from = if rules.iter().any(|r| r.about(GOVERN)) { vec![place.to_vec()] } else { way(place) };
    let mut all = BTreeSet::new();
    for whom in rules.iter().flat_map(|r| &r.ways).flat_map(|w| w.voices()).flatten() {
        match whom {
            Whom::Set(set) => {
                all.insert([&in_set(*set)[..], place].concat());
            }
            Whom::Word(word) => all.extend(from.iter().map(|p| [&by_word(*word, p)[..], place].concat())),
        }
    }
    all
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
    side.list(group).iter().map(|k| k[group.len()..].to_vec()).collect()
}

/// The changes of the kept rows that go with these, and by how much each count of `HELD` moves.
pub fn follow(state: &dyn State, edits: &Edits) -> (Edits, Vec<(Vec<u8>, i64)>) {
    let (before, after) = (Side::new(state, None), Side::new(state, Some(edits)));
    let (mut out, mut counts) = (Edits::new(), alloc::collections::BTreeMap::<Vec<u8>, i64>::new());
    for k in edits.keys() {
        if let Some(who) = Who::read(k) {
            let (old, new) = (before.row(&who), after.row(&who));
            let (a, b) = (sides(&who, &old), sides(&who, &new));
            out.extend(a.difference(&b).map(|k| (k.clone(), None)));
            out.extend(b.difference(&a).map(|k| (k.clone(), Some(Vec::new()))));
            for (row, by) in [(&old, -1), (&new, 1)] {
                for p in &row.may {
                    for w in p.each() {
                        *counts.entry(held(&p.place, w)).or_default() += by
                    }
                }
            }
        } else if k[0] == CONDITION {
            let [a, b] = [&before, &after].map(|s| heard_at(&k[1..], &s.rules(&k[1..])));
            out.extend(a.difference(&b).map(|k| (k.clone(), None)));
            out.extend(b.difference(&a).map(|k| (k.clone(), Some(Vec::new()))));
        }
    }
    (out, counts.into_iter().filter(|c| c.1 != 0).collect())
}

/// Everybody in these sets, however deep, and `some`, until one of them is enough: `each` says so.
pub fn go_through(side: &Side, mut sets: Vec<u32>, some: Vec<Who>, mut each: impl FnMut(Who) -> bool) -> Vec<u32> {
    let mut seen: BTreeSet<Who> = BTreeSet::new();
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
/// Whoever was given this word at one of these places.
fn given(side: &Side, w: Word, places: &[Vec<u8>]) -> (Vec<u32>, Vec<Who>) {
    let (mut sets, mut some) = (Vec::new(), Vec::new());
    for place in places {
        let group = if w == GOVERN { key(GIVEN, &[&place[..], GOVERNORS].concat(), true, &[]) } else { key(GIVEN, place, true, &[]) };
        for k in side.list(&group) {
            let who = somebody(&k[group.len()..]);
            if side.row(&who).may.iter().any(|p| p.place == *place && p.gives(w)) {
                match who {
                    Who::Set(n) if !sets.contains(&n) => sets.push(n),
                    Who::Set(_) => {}
                    who => some.push(who),
                }
            }
        }
    }
    (sets, some)
}

/// What was given on the way to a place, and still holds: each power once, whoever has it. It looks at every row that was given something there, so only
/// somebody who hasn't got a word themselves makes a change of rules ask.
pub fn on_the_way(side: &Side, place: &[u8], now: i64) -> Vec<Power> {
    let mut all: Vec<Power> = Vec::new();
    for at in way(place) {
        let group = key(GIVEN, &at, true, &[]);
        for k in side.list(&group) {
            for p in side.row(&somebody(&k[group.len()..])).may.iter().filter(|p| p.place == at && p.until >= now && p.limit == Limit::None) {
                if !all.contains(p) {
                    all.push(p.clone())
                }
            }
        }
    }
    all
}

/// Whether nobody is in a set, nor may come into it by showing something.
pub fn empty(side: &Side, set: u32) -> bool {
    let mut any = false;
    let sets = go_through(side, vec![set], Vec::new(), |_| {
        any = true;
        true
    });
    !any && !sets.iter().any(|n| matches!(*n, ANYONE | SIGNED_IN | VISITORS) || side.row(&Who::Set(*n)).flags & (ORG | INVITATION) != 0)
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
    go_through(side, vec![set], Vec::new(), |_| {
        any = true;
        true
    });
    !any && side.row(&Who::Set(set)).flags & INVITATION != 0
}

/// Who may do something at a place, and until when: people, keys that act for nobody or work for somebody, and sets that nobody lists.
/// Each key of a person is theirs (`keys_of`), as far as `may` says so.
pub fn holders(side: &Side, w: Word, at: &[u8], now: i64) -> Vec<(Who, i64)> {
    let (asked, mut all) = (side.asked(w, at), Vec::new());
    let until = |who: &Who| side.under(&side.reach(who), w, at, &asked, &Counting::Aside);
    let (sets, some) = given(side, w, &way(at));
    let sets = go_through(side, sets, some, |who| {
        let until = until(&who);
        if until >= now {
            all.push((who, until))
        }
        false
    });
    for n in sets.into_iter().filter(|n| matches!(*n, ANYONE | SIGNED_IN | VISITORS) || side.row(&Who::Set(*n)).flags & ORG != 0) {
        let until = until(&Who::Set(n));
        if until >= now {
            all.push((Who::Set(n), until))
        }
    }
    all
}
pub fn keys_of(side: &Side, person: &[u8; 32]) -> Vec<[u8; 32]> {
    let group = key(KEYS, person, false, &[]);
    side.list(&group).iter().filter_map(|k| k[group.len()..].try_into().ok()).collect()
}
/// Whether anybody governs the page for good, with a key that can.
fn governed(side: &Side) -> bool {
    let (sets, some) = given(side, GOVERN, &[ROOT.to_vec()]);
    let mut found = false;
    let good = |who: &Who| governs(&side.reach(who)) == NEVER;
    go_through(side, sets, some, |who| {
        found = match &who {
            // Without a key here they can still come by signing in, where that is enough
            Who::Person(p) => good(&who) && (signs_in(side) || keys_of(side, p).iter().any(|k| good(&Who::Key(*k)))),
            who => good(who),
        };
        found
    });
    found
}
/// Whether as many are left as this asks for, of a rule at `/`.
fn enough(side: &Side, way: &Way, now: i64) -> bool {
    let need = match way {
        // (a part takes one of whoever there is)
        Way::Agree { need, of, .. } => grants::fewest(*need as u64, *of as u64, 1),
        _ => return true,
    };
    let mut voters: BTreeSet<Who> = BTreeSet::new();
    let mut found = |voter| {
        voters.insert(voter);
        voters.len() as u64 >= need
    };
    heard(side, way, now, &mut found);
    voters.len() as u64 >= need
}
/// Goes through all who have a voice in a rule at `/` and can give it, until `found` says that it is enough.
fn heard(side: &Side, way: &Way, now: i64, found: &mut dyn FnMut(Who) -> bool) {
    let [whom, _] = way.voices();
    let (mut sets, mut some) = (Vec::new(), Vec::new());
    for w in whom {
        let (more, by_name) = match w {
            Whom::Set(set) => (vec![*set], Vec::new()),
            Whom::Word(word) => given(side, *word, &[ROOT.to_vec()]),
        };
        sets.extend(more);
        some.extend(by_name)
    }
    // A person counts once, with all their keys and keyrings, and only as long as they have one
    let mut each = |who: Who| {
        if counted(side, &side.reach(&who), whom, ROOT) < now {
            return false;
        }
        let voter = voter(side, &who);
        let there = match &voter {
            Who::Person(p) => who != voter || keys_of(side, p).iter().any(|k| is(side, k, JOINED | LENT) == JOINED),
            Who::Key(k) => is(side, k, JOINED) != 0,
            _ => false,
        };
        there && found(voter)
    };
    let sets = go_through(side, sets, some, &mut each);
    // Nobody lists everybody: where they all count, it is whoever has a row
    if sets.iter().any(|s| matches!(*s, ANYONE | SIGNED_IN | VISITORS)) {
        for k in side.list(&[WHO, 2]) {
            if each(Who::read(&k).expect("a person")) {
                break;
            }
        }
    }
}
/// Which of these a key is that isn't out.
fn is(side: &Side, key: &[u8; 32], flags: u16) -> u16 {
    let has = side.row(&Who::Key(*key)).flags;
    if has & (GONE | BANNED) != 0 { 0 } else { has & flags }
}
/// Whether a sign-in is enough to come in as somebody whom the page knows.
pub fn signs_in(side: &Side) -> bool {
    !side.rules(ROOT).iter().any(|r| r.about(ENTER) && !r.ways.contains(&Way::Named))
}
/// Whose voice it is when this key or person speaks.
pub fn voter(side: &Side, who: &Who) -> Who {
    let row = side.row(who);
    match (who, row.whose) {
        (Who::Key(_), Some(p)) if row.flags & (ACTS | KEYRING) != 0 => Who::Person(p),
        _ => who.clone(),
    }
}
/// Until when somebody is one of these for a rule at this place, by whichever lasts longest. Whoever was let in can give their voice, whatever they may read.
/// What works for somebody speaks for itself where a set names it, and for its person anywhere else.
pub fn counted(side: &Side, r: &Reach, whom: &[Whom], place: &[u8]) -> i64 {
    let until = |whom: &Whom| match whom {
        Whom::Set(set) => within(r, *set),
        Whom::Word(_) if r.lent.is_some() => NOT_HELD,
        Whom::Word(word) => {
            let asked = side.asked(*word, place);
            let here = r.has.iter().filter(|h| h.power.limit == Limit::None && grants::has_voice(asked.own, depth(&h.power.place)));
            let until = here.map(|h| side.by(r, h, *word, place, &asked, &Counting::Aside)).max();
            until.unwrap_or(NOT_HELD)
        }
    };
    whom.iter().map(until).max().unwrap_or(NOT_HELD)
}

/// Whether a change shuts everybody out: nobody governs the page for good any more, or so few are left who decide who governs it that they never can.
/// It is no question of the author's rights: nobody could take it back. Anywhere else those above name others.
pub fn shuts_out(state: &dyn State, edits: &Edits, now: i64) -> Option<(Why, Vec<u8>)> {
    let mut all = follow(state, edits).0;
    all.extend(edits.iter().map(|(k, v)| (k.clone(), v.clone())));
    let (before, after) = (Side::new(state, None), Side::new(state, Some(&all)));
    let who: Vec<(Reach, Reach)> = edits.keys().filter_map(|k| Who::read(k)).map(|w| (before.reach(&w), after.reach(&w))).collect();
    if who.iter().any(|(was, is)| governs(is) < governs(was)) && governed(&before) && !governed(&after) {
        return Some((Why::Nobody, ROOT.to_vec()));
    }
    let old = before.rules(ROOT);
    for rule in after.rules(ROOT).iter().filter(|r| r.counts() && grants::must_keep_enough(depth(ROOT), r.about(GOVERN))) {
        let fewer = |way: &Way| {
            let [whom, _] = way.voices();
            who.iter().any(|(was, is)| counted(&before, was, whom, ROOT) >= now && counted(&after, is, whom, ROOT) < now)
        };
        // (where they never could before, it shuts nobody out)
        let new = !old.contains(rule);
        if (new || rule.ways.iter().any(fewer)) && !rule.ways.iter().any(|way| enough(&after, way, now)) && (new || rule.ways.iter().any(|way| enough(&before, way, now))) {
            return Some((Why::Few, ROOT.to_vec()));
        }
    }
    None
}
