//! Names that nobody can connect with a person (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7): what the program asks of a proof, and what it keeps. The proofs here are only what the runner tells of one. With real ones, on a log that checks them, it is
//! tested in packages/verify/src/groups-program-hidden.test.ts.
mod common;
use chronolog_groups_program::cbor::{encode, map, Val};
use chronolog_groups_program::stand::before;
use chronolog_groups_program::state::{State, Step};
use common::*;
use sha2::{Digest, Sha256};

/// At `START` a proof holds until then, and is of somebody who was there by then.
const UNTIL: u64 = 745 * 28 * DAY;
const WEEK: u64 = 7 * DAY;
const CUT: u64 = 2_976 * WEEK;

fn sha(parts: &[&[u8]]) -> Id {
    Sha256::digest(parts.concat()).into()
}
fn person_scope() -> Id {
    sha(&[b"chronolog/groups/person\0", &LOG, DOMAIN.as_bytes()])
}
fn pass_scope(day: u64, which: u8) -> Id {
    sha(&[b"chronolog/groups/pass\0", &LOG, &day.to_be_bytes(), &[which], DOMAIN.as_bytes()])
}
/// As the circuit makes them from somebody's secret: one for each scope.
fn mark(person: u8, scope: &Id) -> Id {
    sha(&[&[person; 32], scope])
}
/// What a proof of somebody says to whoever reads the entry.
#[derive(Clone)]
struct Said { verifier: &'static str, shape: &'static str, list: &'static str, scope: Id, cohorts: u64, forbidden: u64, valid_at: u64, secret_before: u64, member_by: u64, purpose: Id, mark: Id }
fn said(person: u8, scope: Id, until: u64, cut: u64, who: &Id, entry: &Val) -> Said {
    let purpose = sha(&[b"chronolog/groups/purpose\0", who, &sha(&[&encode(entry)])]);
    Said { verifier: "zk-shown", shape: "lasting", list: "seats", scope, cohorts: 8, forbidden: 2, valid_at: until / MINUTE, secret_before: 0xffff_ffff, member_by: cut / MINUTE, purpose, mark: mark(person, &scope) }
}
/// Under a state of the log that has everything up to `at`.
fn shown(at: u64, s: &Said) -> Val {
    let by = map(vec![("throughMs", at.into()), ("authorityMs", at.into()), ("weight", 1u64.into())]);
    let zk = map(vec![
        ("verifier", s.verifier.into()), ("shape", s.shape.into()), ("anchorPath", Val::Array(vec![s.list.into()])), ("depth", 5u64.into()), ("listRoot", (&[6u8; 32]).into()), ("mark", (&s.mark).into()), ("scope", (&s.scope).into()),
        ("cohortsMask", s.cohorts.into()), ("forbiddenCohortsMask", s.forbidden.into()), ("validAtMinute", s.valid_at.into()), ("secretBeforeMinute", s.secret_before.into()), ("memberSinceMaxMinute", s.member_by.into()),
        ("least", 0u64.into()), ("msgKind", 0u64.into()), ("to", 0u64.into()), ("purpose", (&s.purpose).into()), ("taken", Val::Null),
    ]);
    Val::Array(vec![map(vec![("of", Val::Array(vec!["self".into(), "authority".into()])), ("root", (&[6u8; 32]).into()), ("by", by), ("rows", Val::Array(vec![])), ("zk", zk)])])
}

/// The number for so many hours after the first.
fn number(hours: u64) -> Id {
    (hours..400).fold([1; 32], |number, _| before(&number))
}
fn stand() -> Val {
    Val::Array(vec!["stand".into(), "short".into(), (&[9u8; 1_184][..]).into(), Val::Null, (&number(0)).into()])
}
fn prove() -> Val {
    Val::Array(vec!["prove".into()])
}
fn lapsed(name: &Id) -> Val {
    Val::Array(vec!["lapsed".into(), name.into()])
}
fn there(hour: u64, name: &Id, number: Id) -> Val {
    Val::Array(vec!["there".into(), hour.into(), Val::Array(vec![Val::Array(vec![name.into(), (&number).into()])])])
}
/// The account of whose device that is, or that it is none.
fn account(at: u64, name: &Id, account: Option<&str>) -> Val {
    let path = Val::Array(vec!["registers".into(), format!("m/accounts/{}", hex(name)).as_str().into()]);
    let row = map(vec![("path", path), ("found", if account.is_some() { "value".into() } else { Val::Bool(false) }), ("value", account.map_or(Val::Null, Val::from)), ("taken", Val::Null)]);
    let by = map(vec![("throughMs", at.into()), ("authorityMs", at.into()), ("weight", 1u64.into())]);
    Val::Array(vec![map(vec![("of", Val::Array(vec!["self".into(), "authority".into()])), ("root", (&[6u8; 32]).into()), ("by", by), ("rows", Val::Array(vec![row]))])])
}
fn hidden() -> World {
    World { hidden: true, ..World::new() }
}
impl World {
    fn stands(&mut self, who: &Id, at: u64, s: &Said) -> String {
        self.says_showing(who, at, stand(), Some(shown(at, s)))
    }
}

#[test]
fn whoever_is_in_the_log_stands_without_saying_who_it_is() {
    let mut w = hidden();
    let (one, two) = ([0x51; 32], [0x52; 32]);
    let good = |who: &Id, person: u8| said(person, person_scope(), UNTIL, CUT, who, &stand());
    // An account in the open is of no use here: with both ways each person could stand twice
    assert_eq!([w.says(&one, START, stand()), w.says_showing(&one, START, stand(), Some(account(START, &one, Some("ann"))))], ["person", "person"]);
    // Nobody stands with another's proof, nor with their own for something else that they said
    assert_eq!([w.stands(&two, START, &good(&one, 1)), w.stands(&one, START, &said(1, person_scope(), UNTIL, CUT, &one, &prove()))], ["person", "person"]);
    // A proof that says less isn't enough, and one that says more would tell its person apart
    let changes: [fn(&mut Said); 14] = [
        |s| s.verifier = "another", |s| s.shape = "seat", |s| s.list = "others", |s| s.scope = pass_scope(START / DAY, 0), |s| s.cohorts = 1, |s| s.cohorts = 9, |s| s.forbidden = 0, |s| s.forbidden = 6, |s| s.valid_at -= 1, |s| s.valid_at += 1,
        |s| s.secret_before = 5, |s| s.member_by += 1, |s| s.member_by -= 1, |s| s.purpose = [0; 32],
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut s = good(&one, 1);
        change(&mut s);
        assert_eq!(w.stands(&one, START, &s), "person", "{i}");
    }
    let old = Some(shown(START - DAY - 1, &good(&one, 1)));
    assert_eq!(w.says_showing(&one, START, stand(), old), "person");
    assert_eq!(w.says_showing(&one, START, stand(), Some(shown(START - DAY, &good(&one, 1)))), "accepted");

    // What is kept is the key, the mark and until when it holds
    let person = mark(1, &person_scope());
    assert_eq!(w.read("stand", &[&one]), Some(Val::Array(vec![(&[9u8; 1_184][..]).into(), (&person).into()])));
    assert_eq!(w.read("chain", &[&one]).and_then(Val::array).and_then(|mut row| row.pop()), Some(UNTIL.into()));
    // One person, one name: with the second the first stands no more
    assert_eq!([w.stands(&two, START, &good(&two, 1)), w.stands(&[0x53; 32], START, &good(&[0x53; 32], 2))], ["accepted", "accepted"]);
    assert!(w.read("stand", &[&one]).is_none() && w.read("person", &[&person]) == Some((&two).into()));
    assert_eq!(w.read("count", &[b"short"]), Some(2u64.into()));
    // And whoever is barred stays so, whatever name they take
    w.mem.set(&[Step::Text("barred"), Step::Bytes(person.into())], &encode(&(START + 1).into()));
    let three = [0x54; 32];
    assert_eq!([w.stands(&three, START, &good(&three, 1)), w.stands(&three, START + 1, &good(&three, 1))], ["barred", "accepted"]);

    // Where people stand in the open no proof takes the place of the account
    let mut open = World::new();
    assert_eq!(open.stands(&one, START, &good(&one, 1)), "person");
}

#[test]
fn a_name_holds_to_the_end_of_the_season_unless_it_is_proved_again() {
    // An hour before the last week of this season
    let (at, name, other) = (UNTIL - WEEK - HOUR, [0x51; 32], [0x52; 32]);
    let cut = (at - DAY) / WEEK * WEEK;
    let mut w = hidden();
    for (who, person) in [(&name, 1), (&other, 2)] {
        assert_eq!(w.stands(who, at, &said(person, person_scope(), UNTIL, cut, who, &stand())), "accepted");
    }
    let proves = |w: &mut World, who: &Id, person: u8, at: u64, until: u64| {
        let s = said(person, person_scope(), until, (at - DAY) / WEEK * WEEK, who, &prove());
        w.says_showing(who, at, prove(), Some(shown(at, &s)))
    };
    let week = UNTIL - WEEK;
    let next = UNTIL + 28 * DAY;
    assert_eq!(proves(&mut w, &name, 1, week - 1, UNTIL), "again");
    // In the last week that of this season doesn't count any more. Nobody goes on for somebody else, or without standing
    assert_eq!([proves(&mut w, &name, 1, week, UNTIL), proves(&mut w, &name, 2, week, next), proves(&mut w, &[0x53; 32], 3, week, next)], ["person", "person", "unknown"]);
    assert_eq!([proves(&mut w, &name, 1, week, next), proves(&mut w, &name, 1, week, next)], ["accepted", "again"]);

    // The other one can still be there an hour before the end. The first hour for which they can is four after they stood
    let hours = |hour: u64| (hour - at) / HOUR - 4;
    let first = UNTIL + HOUR;
    assert_eq!(w.says(&BOB, first - 2 * HOUR, there(first, &other, number(hours(first)))), "accepted");
    // That it is no device of the log says nothing about a name without a person
    assert_eq!(w.says_showing(&BOB, UNTIL - 1, lapsed(&other), Some(account(UNTIL - 1, &other, None))), "time");
    let late = first + HOUR;
    assert_eq!([w.says(&BOB, UNTIL, there(late, &other, number(hours(late)))), w.says(&BOB, UNTIL, there(late, &name, number(hours(late))))], ["unknown", "accepted"]);
    assert_eq!([w.says(&BOB, UNTIL, lapsed(&other)), w.says(&BOB, UNTIL, lapsed(&name))], ["accepted", "time"]);
}

#[test]
fn nobody_goes_on_who_stood_in_the_other_way() {
    let (one, two, hour) = ([0x51; 32], [0x52; 32], START + 5 * HOUR);
    let mut w = World::new();
    assert_eq!(w.says_showing(&one, START, stand(), Some(account(START, &one, Some("ann")))), "accepted");
    w.hidden = true;
    assert_eq!(w.stands(&two, START, &said(1, person_scope(), UNTIL, CUT, &two, &stand())), "accepted");
    let now = hour - 2 * HOUR;
    for (is_hidden, holds, other) in [(true, &two, &one), (false, &one, &two)] {
        w.hidden = is_hidden;
        assert_eq!([w.says(&BOB, now, there(hour, holds, number(1))), w.says(&BOB, now, there(hour, other, number(1)))], ["accepted", "unknown"]);
        assert_eq!(w.says(&BOB, now, lapsed(holds)), "time");
    }
    // Ann's account, which is another person than her mark, can't be proved anew
    w.hidden = true;
    let s = said(1, person_scope(), UNTIL, CUT, &one, &prove());
    assert_eq!([w.says_showing(&one, now, prove(), Some(shown(now, &s))), w.says(&BOB, now, lapsed(&one))], ["person", "accepted"]);
    w.hidden = false;
    assert_eq!([w.says_showing(&two, now, prove(), Some(account(now, &two, Some("ann")))), w.says(&BOB, now, lapsed(&two))], ["person", "accepted"]);
}

#[test]
fn each_person_asks_eight_times_a_day_and_nobody_sees_who() {
    let mut w = World::serving();
    w.hidden = true;
    let day = START / DAY;
    // Each with a key of its own, which is also the only owner of the data
    let asks = |w: &mut World, which: u8, pass: u8, person: u8, at: u64| {
        let key = [0x60 + which; 32];
        let entry = ask(&request(['A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'][usize::from(which)], &runs(&[key], 0)));
        let s = said(person, pass_scope(at / DAY, pass), (at / DAY + 1) * DAY, (at - DAY) / WEEK * WEEK, &key, &entry);
        w.says_showing(&key, at, entry, Some(shown(at, &s)))
    };
    let plain = ask(&request('A', &runs(&[[0x60; 32]], 0)));
    assert_eq!(w.says(&[0x60; 32], START, plain.clone()), "person");
    for pass in 0..8 {
        assert_eq!(asks(&mut w, pass, pass, 1, START), "accepted");
    }
    // There is no ninth, and none serves twice. What another person has is theirs
    assert_eq!([asks(&mut w, 8, 8, 1, START), asks(&mut w, 8, 3, 1, START), asks(&mut w, 8, 3, 2, START)], ["person", "again", "accepted"]);
    // The eight marks have nothing in common that anybody sees
    let marks: Vec<Id> = (0..8).map(|pass| mark(1, &pass_scope(day, pass))).collect();
    assert!(marks.iter().all(|mark| w.read("pass", &[&day.to_be_bytes(), mark]) == Some(Val::Bool(true))));

    // A request that isn't taken costs none: this one was asked already
    let json = request('k', &runs(&[BOB], 0));
    let entry = ask(&json);
    let again = said(2, pass_scope(day, 5), (day + 1) * DAY, CUT, &ANN, &entry);
    assert_eq!(w.says_showing(&ANN, START, entry, Some(shown(START, &again))), "author");
    assert_eq!(asks(&mut w, 9, 5, 2, START), "accepted");

    // The next day there are eight more. Those of the day before yesterday are gone
    assert_eq!(asks(&mut w, 10, 0, 1, START + DAY), "accepted");
    assert!(w.read("pass", &[&day.to_be_bytes(), &marks[0]]).is_some());
    assert_eq!(asks(&mut w, 11, 0, 1, START + 2 * DAY), "accepted");
    assert!(w.read("pass", &[&day.to_be_bytes(), &marks[0]]).is_none());

    // Whoever is named as asker needs none, and then nobody else asks
    w.askers = vec![[0x60 + 12; 32]];
    let entry = ask(&request('w', &runs(&[[0x60 + 12; 32]], 0)));
    assert_eq!([w.says(&[0x60 + 12; 32], START, entry), asks(&mut w, 13, 6, 1, START)], ["accepted", "author"]);
    // And where nobody hides, keys are as good as people
    let mut open = World::serving();
    assert_eq!(open.says(&[0x60; 32], START, plain), "accepted");
}
