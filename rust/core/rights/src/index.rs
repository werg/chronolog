//! What follows from the rows and is kept beside them, so that nobody has to look through all people: who is in a set, who was given something at a place,
//! how many rows give a word there, which keys a person has, and where people are counted. Nobody writes these rows but `follow`.
use crate::gained::Why;
use crate::may::{governs, governs_page, within, Counting, Reach};
use crate::rows::*;
use crate::state::{Edits, Side, State};
use alloc::{collections::BTreeSet, vec, vec::Vec};

/// Who is in a set directly: `IN`, set (4), the member's key without its table.
pub const IN: u8 = 5;
/// Who was given something at a place: `GIVEN`, place, 0, the key as above.
pub const GIVEN: u8 = 6;
/// The keys of a person, those that work for them too: `KEYS`, person (32), key (32).
pub const KEYS: u8 = 7;

/// Who was given `govern` on the page, apart from all others who were given something there: no topic's name has a space.
const GOVERNORS: &[u8] = b"/ govern";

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
    if row.may.iter().any(|p| p.place == ROOT && p.gives(GOVERN)) {
        all.insert(key(GIVEN, GOVERNORS, true, name));
    }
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
            let counted = |s: &Side| s.rules(&k[1..]).iter().any(Rule::firm);
            if counted(&before) != counted(&after) {
                out.insert(key(VOICES, &k[1..], false, &[]), counted(&after).then(Vec::new));
            }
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
fn given(side: &Side, w: Word, places: &[Vec<u8>], from: impl Fn(&[u8]) -> Vec<u8>) -> (Vec<u32>, Vec<Who>) {
    let (mut sets, mut some) = (Vec::new(), Vec::new());
    for place in places {
        let group = from(place);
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

/// What a cut at a place keeps back that was given above it, and until when: not what comes with `govern` on the page, which no cut stops. It
/// looks at every row that was given something there, so only somebody who hasn't got a word themselves makes it ask.
pub fn kept_back(side: &Side, place: &[u8], now: i64) -> Vec<(Word, i64)> {
    let mut all: Vec<(Word, i64)> = Vec::new();
    let between: Vec<Vec<u8>> = way(place).into_iter().filter(|p| p != place).collect();
    for above in between.iter().cloned() {
        let group = key(GIVEN, &above, true, &[]);
        for k in side.list(&group) {
            let who = somebody(&k[group.len()..]);
            let row = side.row(&who);
            for p in row.may.iter().filter(|p| p.place == above && p.until >= now) {
                if (p.place == ROOT && p.gives(GOVERN)) || (matches!(who, Who::Set(_)) && row.may.iter().any(|o| governs_page(o) && o.until >= p.until)) {
                    continue;
                }
                // (nor what another cut between the two stops anyway)
                let stopped = |w: Word| between.iter().any(|q| depth(q) > depth(&above) && side.rules(q).iter().any(|r| r.kind != BEGINS && r.about(w) && r.ways.contains(&Way::Governs)));
                for w in p.each().filter(|w| !stopped(*w)) {
                    match all.iter_mut().find(|a| a.0 == w) {
                        Some(a) => a.1 = a.1.max(p.until),
                        None => all.push((w, p.until)),
                    }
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
    let (sets, some) = given(side, w, &way(at), |place| key(GIVEN, place, true, &[]));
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
    let (sets, some) = given(side, GOVERN, &[ROOT.to_vec()], |_| key(GIVEN, GOVERNORS, true, &[]));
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
/// Whether there are as many as this asks for.
fn enough(side: &Side, way: &Way, now: i64) -> bool {
    let need = match way {
        Way::Agree { need, of, .. } | Way::Holders { need, of, .. } => if *of > 0 { 1 } else { *need },
        _ => return true,
    };
    let mut voters: BTreeSet<Who> = BTreeSet::new();
    heard(side, way, now, |voter, _| {
        voters.insert(voter);
        voters.len() >= need as usize
    });
    voters.len() >= need as usize
}
/// Whether somebody else than `me` who is asked now can't read any more what there is to agree to, or not for as long.
pub fn silenced(before: &Side, after: &Side, way: &Way, now: i64, me: Option<&Who>) -> bool {
    let until = |side: &Side, who: &Who| side.until(&side.reach(who), READ, ROOT, &Counting::Aside);
    let mut any = false;
    heard(before, way, now, |voter, who| {
        any = any || (Some(&voter) != me && until(after, who) < until(before, who));
        any
    });
    any
}
/// Goes through all who are asked and can answer, with whom each speaks for, until `each` says that it is enough.
fn heard(side: &Side, way: &Way, now: i64, mut found: impl FnMut(Who, &Who) -> bool) {
    let (sets, some) = match way {
        Way::Agree { set, .. } => (vec![*set], Vec::new()),
        Way::Holders { word, .. } => given(side, *word, &[ROOT.to_vec()], |place| key(GIVEN, place, true, &[])),
        _ => return,
    };
    // A person counts once, with all their keys and keyrings, and only as long as they have one
    let mut each = |who: Who| {
        if can_speak(side, &side.reach(&who), way, now) {
            let voter = voter(side, &who);
            let there = match &voter {
                Who::Person(p) => who != voter || keys_of(side, p).iter().any(|k| here(side, k)),
                Who::Key(k) => here(side, k),
                _ => false,
            };
            return there && found(voter, &who);
        }
        false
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
/// A key that was let in, and speaks for its person or itself.
fn here(side: &Side, key: &[u8; 32]) -> bool {
    side.row(&Who::Key(*key)).flags & (GONE | BANNED | LENT | JOINED) == JOINED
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
fn speaks(side: &Side, r: &Reach, way: &Way, now: i64) -> bool {
    r.lent.is_none() && match way {
        Way::Agree { set, .. } => within(r, *set) >= now,
        Way::Holders { word, .. } => side.until(r, *word, ROOT, &Counting::Aside) >= now,
        _ => false,
    }
}
/// Whether they would be heard: whoever can't read the page never sees what there is to agree to.
fn can_speak(side: &Side, r: &Reach, way: &Way, now: i64) -> bool {
    speaks(side, r, way, now) && side.until(r, READ, ROOT, &Counting::Aside) >= now
}

/// Whether a change shuts everybody out: nobody governs the page for good any more, or so few are left where several have to agree that they never can.
/// It is no question of the author's rights: nobody could take it back.
pub fn shuts_out(state: &dyn State, edits: &Edits, now: i64) -> Option<(Why, Vec<u8>)> {
    let mut all = follow(state, edits).0;
    all.extend(edits.iter().map(|(k, v)| (k.clone(), v.clone())));
    let (before, after) = (Side::new(state, None), Side::new(state, Some(&all)));
    let who: Vec<(Reach, Reach)> = edits.keys().filter_map(|k| Who::read(k)).map(|w| (before.reach(&w), after.reach(&w))).collect();
    if who.iter().any(|(was, is)| governs(is) < governs(was)) && governed(&before) && !governed(&after) {
        return Some((Why::Nobody, ROOT.to_vec()));
    }
    for k in after.list(&[VOICES]) {
        let old = before.rules(&k[1..]);
        for rule in after.rules(&k[1..]).iter().filter(|r| r.counts()) {
            // (also when a set can't read any more: whoever is asked may read by it)
            let reads = |side: &Side, r: &Reach| side.until(r, READ, ROOT, &Counting::Aside) >= now;
            let fewer = |way: &Way| who.iter().any(|(was, is)| (can_speak(&before, was, way, now) && !can_speak(&after, is, way, now)) || (reads(&before, was) && !reads(&after, is)));
            // (where they never could before, it shuts nobody out)
            let new = !old.contains(rule);
            if (new || rule.ways.iter().any(fewer)) && !rule.ways.iter().any(|way| enough(&after, way, now)) && (new || rule.ways.iter().any(|way| enough(&before, way, now))) {
                return Some((Why::Few, k[1..].to_vec()));
            }
        }
    }
    None
}
