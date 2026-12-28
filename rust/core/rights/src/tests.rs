//! The detours by which somebody could get what nobody may give them, each with the nearest change that is allowed.
use crate::{gained::*, index, may::Counting, rows::*, state::*};
use std::collections::BTreeMap;

#[derive(Default, Clone)]
struct Map(BTreeMap<Vec<u8>, Vec<u8>>);
impl State for Map {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).cloned()
    }
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.0.keys().filter(|k| k.starts_with(prefix)).cloned().collect()
    }
}
impl Map {
    fn put(&mut self, edits: Edits) {
        let (more, counts) = index::follow(self, &edits);
        for (k, v) in edits.into_iter().chain(more) {
            match v {
                Some(v) => self.0.insert(k, v),
                None => self.0.remove(&k),
            };
        }
        for (k, by) in counts {
            let n = self.0.get(&k).map_or(0, |v| i64::from_le_bytes(v[..].try_into().unwrap())) + by;
            if n == 0 { self.0.remove(&k) } else { self.0.insert(k, n.to_le_bytes().to_vec()) };
        }
    }
    fn change(&self, by: u8, facts: Vec<Fact>, edits: Edits) -> Result<(), Why> {
        gained(self, &Change { author: [by; 32], at: NOW, along: vec![], facts, edits }).map_err(|r| r.why)
    }
    fn until(&self, who: Who, w: Word, at: &str) -> i64 {
        let s = Side::new(self, None);
        s.until(&s.reach(&who), w, at.as_bytes(), &Counting::Aside)
    }
}
const NOW: i64 = 1000;
const TEAM: u32 = 16;
const GUESTS: u32 = 17;
const VOTERS: u32 = 18;
// Key n is person 100 + n's
const OWNER: u8 = 1;
const ADMIN: u8 = 2;
const ANN: u8 = 3;
const BEN: u8 = 4;
const ALL: u32 = 0x7ff;
const EDIT: u32 = 1 << READ | 1 << WRITE;
const LETS: u32 = EDIT | 1 << ADMIT;

fn key(n: u8) -> Who {
    Who::Key([n; 32])
}
fn person(n: u8) -> Who {
    Who::Person([100 + n; 32])
}
fn gives(words: u32, place: &str, until: i64) -> Power {
    Power { words, app: 0, until, limit: Limit::None, place: place.into() }
}
fn tries(n: u32, all: bool) -> Power {
    Power { limit: Limit::Tries { n, per: 60, all }, ..gives(EDIT, "/", NEVER) }
}
fn has(sets: &[(u32, i64)], may: Vec<Power>) -> Row {
    Row { sets: sets.to_vec(), may, ..Row::default() }
}
fn acts(n: u8) -> Row {
    Row { flags: ACTS | JOINED, whose: Some([100 + n; 32]), ..Row::default() }
}
fn to(rows: Vec<(Who, Row)>) -> Edits {
    rows.into_iter().map(|(w, r)| (w.key(), Some(r.write()))).collect()
}
fn rule(place: &str, rules: Vec<Rule>) -> Edits {
    Edits::from([([&[CONDITION], place.as_bytes()].concat(), (!rules.is_empty()).then(|| write_rules(&rules)))])
}
fn plain(words: u32, ways: Vec<Way>) -> Rule {
    Rule { kind: PLAIN, words, apps: true, ways }
}
fn cut() -> Rule {
    plain(ALL & !1, vec![Way::Here, Way::Governs])
}
/// The owner; an admin, who lets in and writes; Ann, who writes; Ben, who only reads. The team may write.
fn page() -> Map {
    let mut m = Map::default();
    m.put(to(vec![
        (key(OWNER), acts(OWNER)), (key(ADMIN), acts(ADMIN)), (key(ANN), acts(ANN)), (key(BEN), acts(BEN)),
        (person(OWNER), has(&[], vec![gives(ALL, "/", NEVER)])), (person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER)])),
        (person(ANN), has(&[], vec![gives(EDIT, "/", NEVER)])), (person(BEN), has(&[], vec![gives(1, "/", NEVER)])),
        (Who::Set(TEAM), has(&[], vec![gives(EDIT, "/", NEVER)])),
    ]));
    m
}
const OK: Result<(), Why> = Ok(());

#[test]
fn only_who_lets_in_gives_and_only_what_they_have() {
    let m = page();
    let write = || to(vec![(person(BEN), has(&[], vec![gives(EDIT, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], write()), OK);
    assert_eq!(m.change(ANN, vec![], write()), Err(Why::Door));
    let govern = || to(vec![(person(BEN), has(&[], vec![gives(EDIT | 1 << GOVERN, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], govern()), Err(Why::Gives));
    assert_eq!(m.change(OWNER, vec![], govern()), OK);
}

#[test]
fn a_set_within_sets_gives_what_the_last_one_has() {
    let mut m = page();
    m.put(to(vec![(Who::Set(GUESTS), has(&[(TEAM, NEVER)], vec![])), (Who::Set(TEAM), has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)])), (Who::Set(VOTERS), has(&[], vec![gives(1 << GOVERN, "/", NEVER)]))]));
    let into = |set| to(vec![(person(BEN), has(&[(set, NEVER)], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], into(GUESTS)), Err(Why::Gives));
    assert_eq!(m.change(OWNER, vec![], into(GUESTS)), OK);
    // An empty set into it is no gain for anybody yet, and one for all who come
    assert_eq!(m.change(ADMIN, vec![], to(vec![(Who::Set(40), has(&[(GUESTS, NEVER)], vec![]))])), Err(Why::Gives));
}

#[test]
fn an_end_moved_is_a_gain() {
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", 5000)]))]));
    let write = |until| to(vec![(person(BEN), has(&[], vec![gives(1, "/", NEVER), gives(1 << WRITE, "/", until)]))]);
    assert_eq!(m.change(ADMIN, vec![], write(5000)), OK);
    assert_eq!(m.change(ADMIN, vec![], write(5001)), Err(Why::Gives));
    // Nor by a set that they are in for longer
    let into = |until| to(vec![(person(BEN), has(&[(TEAM, until)], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], into(5000)), OK);
    assert_eq!(m.change(ADMIN, vec![], into(NEVER)), Err(Why::Gives));
}

#[test]
fn a_cut_is_lifted_by_who_has_what_it_kept_back() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    assert_eq!(m.until(key(ANN), WRITE, "vault"), NOT_HELD);
    assert_eq!(m.until(key(OWNER), WRITE, "vault/x"), NEVER);
    // Somebody who governs and may not write
    m.put(to(vec![(person(BEN), has(&[], vec![gives(1 | 1 << GOVERN | 1 << ADMIT, "/", NEVER)]))]));
    assert_eq!(m.change(BEN, vec![], rule("vault", vec![])), Err(Why::Gives));
    assert_eq!(m.change(ADMIN, vec![], rule("vault", vec![])), Err(Why::Door));
    assert_eq!(m.change(OWNER, vec![], rule("vault", vec![])), OK);
    // The admin lets nobody write behind it, by no set either
    assert_eq!(m.change(ADMIN, vec![], to(vec![(Who::Set(TEAM), has(&[], vec![gives(EDIT, "/", NEVER), gives(EDIT, "vault", NEVER)]))])), Err(Why::Door));
}

#[test]
fn a_key_bound_to_a_person_gets_all_they_have() {
    let m = page();
    let bind = |n: u8| to(vec![(key(9), acts(n))]);
    assert_eq!(m.change(ADMIN, vec![], bind(ANN)), OK);
    assert_eq!(m.change(ADMIN, vec![], bind(OWNER)), Err(Why::Gives));
    assert_eq!(m.change(9, vec![], bind(ANN)), Err(Why::Door));
    assert_eq!(m.change(9, vec![Fact::Vouched { key: [9; 32], person: [100 + ANN; 32] }], bind(ANN)), OK);
    // The word is for this person and no other
    assert_eq!(m.change(9, vec![Fact::Vouched { key: [9; 32], person: [100 + ANN; 32] }], bind(OWNER)), Err(Why::Door));
}

#[test]
fn several_changes_that_give_nothing_alone() {
    let mut m = page();
    m.put(to(vec![(Who::Set(VOTERS), has(&[], vec![gives(1 << GOVERN, "/", NEVER)]))]));
    // Ben into an empty set, and that set into the one that governs
    let both = to(vec![(person(BEN), has(&[(40, NEVER)], vec![gives(1, "/", NEVER)])), (Who::Set(40), has(&[(VOTERS, NEVER)], vec![]))]);
    assert_eq!(m.change(ADMIN, vec![], both.clone()), Err(Why::Gives));
    assert_eq!(m.change(OWNER, vec![], both), OK);
    // To give oneself the right in the same entry helps nobody
    let mut own = to(vec![(person(ADMIN), has(&[], vec![gives(LETS | 1 << GOVERN, "/", NEVER)]))]);
    own.extend(rule("vault", vec![]));
    assert_eq!(m.change(ADMIN, vec![], own), Err(Why::Gives));
}

#[test]
fn a_topic_that_begins_takes_no_cut_away() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    m.put(rule("vault/x", vec![Rule { kind: BEGINS, ..plain(ALL, vec![Way::Here, Way::Page]) }]));
    assert_eq!(m.until(key(ANN), WRITE, "vault/x"), NOT_HELD);
    // Where two have to agree, nothing begins without them
    m.put(rule("bank", vec![plain(1 << WRITE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 0 }])]));
    let begins = |at| rule(at, vec![Rule { kind: BEGINS, ..plain(ALL, vec![Way::Here, Way::Page]) }]);
    assert_eq!(m.change(OWNER, vec![], begins("bank/x")), Err(Why::Rule));
    assert_eq!(m.change(OWNER, vec![Fact::Agreed { place: b"bank".to_vec() }], begins("bank/x")), OK);
    assert_eq!(m.change(OWNER, vec![], begins("shop")), OK);
}

#[test]
fn a_topic_ends_with_the_word_of_all_who_vote_in_it() {
    let mut m = page();
    let topic = |name: &str, t: Option<Topic>| Edits::from([([&[TOPIC], name.as_bytes()].concat(), t.map(|t| t.write()))]);
    let (empty, runs) = (Topic { program: None, own: false, sets: false }, Topic { program: Some([7; 32]), own: false, sets: false });
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << INTRODUCE, "/", NEVER)]))]));
    assert_eq!(m.change(ANN, vec![], topic("bank", Some(empty))), OK);
    assert_eq!(m.change(BEN, vec![], topic("bank", Some(empty))), Err(Why::Door));
    assert_eq!(m.change(ANN, vec![], topic("bank", Some(runs))), Err(Why::Door));
    assert_eq!(m.change(OWNER, vec![], topic("bank", Some(runs))), OK);
    m.put(topic("bank", Some(runs)));
    assert_eq!(m.change(OWNER, vec![], topic("bank", Some(Topic { own: true, ..runs }))), Err(Why::Rule));
    m.put(rule("bank/vault", vec![plain(1 << WRITE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 0 }])]));
    assert_eq!(m.change(OWNER, vec![], topic("bank", None)), Err(Why::Rule));
    assert_eq!(m.change(OWNER, vec![Fact::Agreed { place: b"bank/vault".to_vec() }], topic("bank", None)), OK);
}

#[test]
fn a_share_is_passed_on_once() {
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(1 << ADMIT, "/", NEVER), tries(10, false)]))]));
    let split = |keeps: u32, ann: u32, ben: u32| to(vec![
        (person(ADMIN), has(&[], vec![gives(1 << ADMIT, "/", NEVER), tries(keeps, false)])),
        (person(ANN), has(&[], vec![gives(EDIT, "/", NEVER), tries(ann, false)])),
        (person(BEN), has(&[], vec![gives(1, "/", NEVER), tries(ben, false)])),
    ]);
    assert_eq!(m.change(ADMIN, vec![], split(4, 3, 3)), OK);
    assert_eq!(m.change(ADMIN, vec![], split(4, 6, 6)), Err(Why::Limit));
    assert_eq!(m.change(ADMIN, vec![], split(10, 1, 1)), Err(Why::Limit));
    // To a set it would be as many as there are people
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(1 << ADMIT, "/", NEVER)])), (Who::Set(GUESTS), has(&[], vec![tries(10, false)]))])), Err(Why::Limit));
}

#[test]
fn who_votes_is_the_voters_to_say() {
    let mut m = page();
    m.put(rule("bank", vec![plain(1 << WRITE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 0 }])]));
    m.put(to(vec![(person(ANN), has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)])), (person(ADMIN), has(&[(VOTERS, NEVER)], vec![gives(LETS, "/", NEVER)]))]));
    let agreed = || vec![Fact::Agreed { place: b"bank".to_vec() }];
    let into = to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(OWNER, vec![], into.clone()), Err(Why::Voice));
    assert_eq!(m.change(OWNER, agreed(), into), OK);
    let out = to(vec![(person(ANN), has(&[], vec![gives(EDIT, "/", NEVER)]))]);
    assert_eq!(m.change(OWNER, vec![], out.clone()), Err(Why::Voice));
    // Not even they themselves leave one where two are asked; of three one can go
    assert_eq!(m.change(OWNER, agreed(), out.clone()), Err(Why::Few));
    let mut three = m.clone();
    three.put(to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]));
    assert_eq!(three.change(OWNER, agreed(), out), OK);
    // The rule itself, too; and two who sign one entry have agreed
    assert_eq!(m.change(OWNER, vec![], rule("bank", vec![])), Err(Why::Rule));
    let along = Change { author: [ADMIN; 32], at: NOW, along: vec![[ANN; 32]], facts: vec![], edits: to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]) };
    assert_eq!(gained(&m, &along), Ok(()));
}

#[test]
fn the_kept_rows_say_who_reads() {
    let mut m = page();
    m.put(to(vec![(Who::Set(GUESTS), has(&[], vec![gives(1, "shop", NEVER)])), (person(5), has(&[(GUESTS, 2000)], vec![])), (key(5), acts(5))]));
    m.put(rule("shop/till", vec![plain(ALL, vec![Way::Here, Way::Governs])]));
    let who = |m: &Map, at: &str| index::holders(&Side::new(m, None), READ, at.as_bytes(), NOW);
    assert_eq!(who(&m, "shop"), vec![(person(OWNER), NEVER), (person(ADMIN), NEVER), (person(ANN), NEVER), (person(BEN), NEVER), (person(5), 2000)]);
    assert_eq!(who(&m, "shop/till"), vec![(person(OWNER), NEVER)]);
}

#[test]
fn nobody_is_shut_out_of_everything() {
    let mut m = page();
    let ends = to(vec![(person(OWNER), has(&[], vec![gives(ALL, "/", 2000)]))]);
    assert_eq!(m.change(OWNER, vec![], ends.clone()), Err(Why::Nobody));
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)]))]));
    assert_eq!(m.change(OWNER, vec![], ends), OK);
    // Two are asked where there is one
    let two = |set| rule("bank", vec![plain(1 << WRITE, vec![Way::Agree { set, need: 2, of: 0, wait: 0 }])]);
    m.put(to(vec![(person(ANN), has(&[(VOTERS, NEVER), (GUESTS, NEVER)], vec![gives(ALL, "/", NEVER)])), (person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]));
    assert_eq!(m.change(OWNER, vec![], two(GUESTS)), Err(Why::Few));
    assert_eq!(m.change(OWNER, vec![], two(VOTERS)), OK);
    // Where two could never agree before, nothing that somebody loses is held up by it
    let quiet = to(vec![(person(BEN), has(&[], vec![]))]);
    let mut never = page();
    never.put(two(GUESTS));
    assert_eq!(never.change(OWNER, vec![], quiet.clone()), OK);
    never.put(to(vec![(person(ANN), has(&[(GUESTS, NEVER)], vec![gives(EDIT, "/", NEVER)])), (person(BEN), has(&[(GUESTS, NEVER)], vec![gives(1, "/", NEVER)]))]));
    assert_eq!(never.change(OWNER, vec![Fact::Agreed { place: b"bank".to_vec() }], quiet), Err(Why::Few));
}

/// An old key that somebody else may hold now doesn't shut out the person who came back.
#[test]
fn who_came_back_stands_above_the_older_keys() {
    let (new, ring) = (key(30), [31; 32]);
    let mut m = page();
    m.put(to(vec![(new.clone(), Row { came: Some((ring, 500)), ..acts(ANN) })]));
    let gone = |k: &Who| to(vec![(k.clone(), Row { flags: GONE, ..Row::default() })]);
    assert_eq!(m.change(ANN, vec![], gone(&new)), Err(Why::Theirs));
    assert_eq!(m.change(30, vec![], gone(&key(ANN))), OK);
    // Nobody makes their own key a newer one
    assert_eq!(m.change(ANN, vec![], to(vec![(key(ANN), Row { came: Some((ring, 900)), ..acts(ANN) })])), Err(Why::Theirs));
}

/// One person with two keys, or with a keyring, is one voice.
#[test]
fn a_person_counts_once() {
    let mut m = page();
    m.put(to(vec![(key(30), Row { flags: KEYRING | JOINED, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(ALL, "/", NEVER)]) })]));
    let two = |m: &Map| m.change(OWNER, vec![], rule("/", vec![plain(1 << GOVERN, vec![Way::Holders { word: GOVERN, need: 2, of: 0, wait: 1 }])]));
    assert_eq!(two(&m), Err(Why::Few));
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)]))]));
    assert_eq!(two(&m), OK);
}

/// A keyring counts as its person, so its person takes it back though several have to agree. Nobody else does that alone.
#[test]
fn a_person_takes_back_their_own_keyring_under_a_quorum() {
    let ring = |words, flags| Row { flags, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(words, "/", NEVER)]) };
    // Two who govern have to agree: on governing itself, or on something that the keyring hasn't got
    for (gated, words, another) in [(GOVERN, ALL, Why::Theirs), (MODERATE, 1 << READ | 1 << GOVERN, Why::Voice)] {
        let mut m = page();
        m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), ring(words, KEYRING | JOINED))]));
        m.put(rule("/", vec![plain(1 << gated, vec![Way::Holders { word: GOVERN, need: 2, of: 0, wait: 0 }])]));
        let gone = || to(vec![(key(30), ring(words, KEYRING | JOINED | GONE))]);
        assert_eq!(m.change(OWNER, vec![], gone()), OK);
        assert_eq!(m.change(ANN, vec![], gone()), Err(another));
        // Nor a key of the owner's that nobody has confirmed yet
        m.put(to(vec![(key(31), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) })]));
        assert_ne!(m.change(31, vec![], gone()), OK);
    }
}

/// Under a quorum on governing, a keyring may go by its own word. A new one that governs is given, and that takes the others, whoever's it is.
#[test]
fn a_keyring_goes_by_its_own_word_and_a_new_one_that_governs_takes_the_quorum() {
    let ring = |words, flags| Row { flags, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(words, "/", NEVER)]) };
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), ring(ALL, KEYRING | JOINED))]));
    m.put(rule("/", vec![plain(1 << GOVERN, vec![Way::Holders { word: GOVERN, need: 2, of: 0, wait: 0 }])]));
    let new = |words| to(vec![(key(31), ring(words, KEYRING | JOINED))]);
    for by in [30, OWNER] {
        assert_eq!(m.change(by, vec![], new(ALL)), Err(Why::Gives));
        assert_eq!(m.change(by, vec![], new(LETS)), OK);
    }
    assert_eq!(m.change(30, vec![], to(vec![(key(30), ring(ALL, KEYRING | JOINED | GONE))])), OK);
}

/// An organization in a set within the set that gets something: neither half alone opens the page.
#[test]
fn a_rule_about_every_organization_finds_it_inside_other_sets() {
    let (org, inner) = (40, 41);
    let mut m = page();
    m.put(to(vec![(Who::Set(org), Row { flags: ORG, ..has(&[(inner, NEVER)], vec![]) }), (Who::Set(inner), has(&[], vec![]))]));
    m.put(rule("set 00000004", vec![plain(1 << ADMIT, vec![Way::Holders { word: ADMIT, need: 2, of: 0, wait: 1 }])]));
    let reads = |set: u32| to(vec![(Who::Set(set), has(&[], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], reads(inner)), Err(Why::Voice));
    assert_eq!(m.change(ADMIN, vec![], reads(GUESTS)), OK);
    m.put(reads(GUESTS));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(Who::Set(inner), has(&[(GUESTS, NEVER)], vec![]))])), Err(Why::Voice));
}

/// An owner's new device writes below a cut before anybody confirmed it, and still governs nothing.
#[test]
fn a_key_to_be_confirmed_is_on_its_persons_side_of_a_cut() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    m.put(to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) }), (key(31), acts(ANN))]));
    assert_eq!(m.until(key(30), WRITE, "vault/x"), NEVER);
    assert_eq!(m.until(key(30), GOVERN, "vault/x"), NOT_HELD);
    assert_eq!(m.until(key(31), WRITE, "vault/x"), NOT_HELD);
}

fn asks(k: u8, who: u8) -> Vec<Fact> {
    vec![Fact::Asked { key: [k; 32], person: [100 + who; 32] }]
}
fn comes_in(ways: Vec<Way>) -> Edits {
    rule("/", vec![Rule { apps: false, ..plain(1 << ENTER, ways) }])
}

/// A key that says it is the owner's. Where each one is approved, letting it in says that this is so.
#[test]
fn who_approves_a_key_has_what_its_person_has() {
    let admits = Way::Holders { word: ADMIT, need: 1, of: 0, wait: 0 };
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(ALL & !OWN | 1 << ADMIT, "/", NEVER)]))]));
    m.put(comes_in(vec![admits]));
    let new = to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) })]);
    assert_eq!(m.change(ADMIN, asks(30, OWNER), new.clone()), Err(Why::Gives));
    assert_eq!(m.change(OWNER, asks(30, OWNER), new.clone()), OK);
    // Where a sign-in is enough the page has the service's word, and the key still governs nothing
    m.put(comes_in(vec![Way::Named, admits]));
    assert_eq!(m.change(ADMIN, asks(30, OWNER), new), OK);
}

/// The way back of somebody else, taken by an end on the set that gives it.
#[test]
fn an_end_takes_a_recovery_code_away_too() {
    let mut m = page();
    m.put(to(vec![
        (Who::Set(TEAM), has(&[], vec![gives(LETS, "/", NEVER)])),
        (Who::Set(GUESTS), has(&[(TEAM, NEVER)], vec![])),
        (key(30), Row { flags: KEYRING | JOINED, whose: Some([100 + ANN; 32]), ..has(&[(GUESTS, NEVER)], vec![]) }),
    ]));
    let end = to(vec![(Who::Set(GUESTS), has(&[(TEAM, NOW + 50)], vec![]))]);
    assert_eq!(m.change(ADMIN, vec![], end.clone()), Err(Why::Theirs));
    assert_eq!(m.change(OWNER, vec![], end), OK);
}

/// Whoever an organization vouches for has signed in.
#[test]
fn what_all_get_who_sign_in_an_organization_gets() {
    let mut m = page();
    m.put(rule("set 00000028", vec![plain(1 << ADMIT, vec![Way::Holders { word: ADMIT, need: 2, of: 0, wait: 1 }])]));
    m.put(to(vec![(Who::Set(40), Row { flags: ORG, ..Row::default() })]));
    let reads = |set: u32| to(vec![(Who::Set(set), has(&[], vec![gives(1, "/", NEVER)]))]);
    for all in [SIGNED_IN, VISITORS, ANYONE] {
        assert_eq!(m.change(ADMIN, vec![], reads(all)), Err(Why::Voice));
    }
    assert_eq!(m.change(ADMIN, vec![], reads(TEAM)), OK);
    // It has that already when everybody does
    m.put(reads(ANYONE));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(Who::Set(40), Row { flags: ORG, ..has(&[], vec![gives(1, "/", NEVER)]) })])), OK);
}

/// A job for somebody who is banned would work as soon as they are back.
#[test]
fn nobody_who_is_out_gets_a_job() {
    let mut m = page();
    let job = |n: u8| to(vec![(person(50), Row { flags: LENT, whose: Some([100 + n; 32]), ..Row::default() })]);
    assert_eq!(m.change(OWNER, vec![], job(ANN)), OK);
    m.put(job(ANN));
    m.put(to(vec![(person(ANN), Row { flags: BANNED, ..has(&[], vec![gives(EDIT, "/", NEVER)]) })]));
    assert_eq!(m.change(OWNER, vec![], job(ANN)), OK);
    assert_eq!(m.change(OWNER, vec![], to(vec![(key(30), acts(50))])), Err(Why::Door));
    m.0.remove(&person(50).key());
    assert_eq!(m.change(OWNER, vec![], job(ANN)), Err(Why::Door));
}

/// Whoever begins one of many topics goes by what is said for all of them; to say who orders it is the owner's.
#[test]
fn a_topic_that_says_things_itself_is_begun_by_who_governs() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << INTRODUCE, "/", NEVER)]))]));
    let begins = |sets: bool| {
        let mut e = rule("game/8", vec![Rule { kind: BEGINS, ..plain(ALL, vec![Way::Here, Way::Page, Way::Beside]) }]);
        e.insert([&[TOPIC], &b"game/8"[..]].concat(), Some(Topic { program: None, own: true, sets }.write()));
        e
    };
    assert_eq!(m.change(ANN, vec![], begins(false)), OK);
    assert_eq!(m.change(ANN, vec![], begins(true)), Err(Why::Door));
    assert_eq!(m.change(OWNER, vec![], begins(true)), OK);
}

/// Keys that are named as those who agree, and were never let in, can agree on nothing.
#[test]
fn only_who_is_here_can_agree() {
    let mut m = page();
    let vote = rule("/", vec![plain(1 << GOVERN, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 1 }])]);
    let named = |flags: u16| to([30, 31].iter().map(|n| (key(*n), Row { flags, ..has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]) })).collect());
    m.put(named(0));
    assert_eq!(m.change(OWNER, vec![], vote.clone()), Err(Why::Few));
    m.put(named(JOINED));
    assert_eq!(m.change(OWNER, vec![], vote), OK);
}

/// An owner without a key here can still sign in, unless each key is approved.
#[test]
fn an_owner_who_has_to_sign_in_first_governs() {
    let mut m = page();
    m.put(to(vec![(person(50), has(&[], vec![gives(ALL, "/", NEVER)]))]));
    let leave = to(vec![(person(OWNER), Row::default())]);
    assert_eq!(m.change(OWNER, vec![], leave.clone()), OK);
    m.put(comes_in(vec![Way::Holders { word: ADMIT, need: 1, of: 0, wait: 0 }]));
    assert_eq!(m.change(OWNER, vec![], leave), Err(Why::Nobody));
}

/// Taking a stolen recovery code back takes out who came in by it, also by an older key.
#[test]
fn with_a_keyring_goes_who_came_in_by_it() {
    let mut m = page();
    m.put(to(vec![
        (key(30), Row { flags: KEYRING | JOINED, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(ALL, "/", NEVER)]) }),
        (key(31), Row { came: Some(([30; 32], 500)), ..acts(OWNER) }),
    ]));
    let gone = |keys: &[u8]| to(keys.iter().map(|k| (key(*k), Row { flags: GONE, ..Row::default() })).collect());
    assert_eq!(m.change(OWNER, vec![], gone(&[31])), Err(Why::Theirs));
    assert_eq!(m.change(OWNER, vec![], gone(&[30, 31])), OK);
}

/// To confirm the key of somebody who governs gives them nothing, so it takes no vote; to make them govern does.
#[test]
fn a_key_is_confirmed_without_a_vote() {
    let mut m = page();
    m.put(to(vec![
        (person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(ANN) }),
        (person(OWNER), has(&[(VOTERS, NEVER)], vec![gives(ALL, "/", NEVER)])), (person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)])),
    ]));
    m.put(rule("/", vec![plain(1 << GOVERN, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 1 }])]));
    let sure = to(vec![(key(30), acts(ANN))]);
    assert_eq!(m.change(OWNER, vec![], sure.clone()), OK);
    assert_eq!(m.change(ADMIN, vec![], sure), Err(Why::Gives));
    assert_eq!(m.change(OWNER, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(ALL, "/", NEVER)]))])), Err(Why::Gives));
}

/// With a seal on what is given nobody can take it back: whoever could seal alone would keep an owner, or a thief, in for good.
#[test]
fn who_seals_has_all_that_it_freezes() {
    let mut m = page();
    let seal = rule("/", vec![plain(1 << ADMIT, vec![])]);
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << SEAL, "/", NEVER)]))]));
    assert_eq!(m.change(ANN, vec![], seal.clone()), Err(Why::Takes));
    assert_eq!(m.change(OWNER, vec![], seal), OK);
}

/// `govern` beside `write` in one set takes both over a cut; from two places they stay above it.
#[test]
fn a_cut_is_passed_by_what_is_given_with_the_word_that_governs() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    m.put(to(vec![
        (person(ANN), has(&[(TEAM, NEVER)], vec![gives(1 << GOVERN, "/", NEVER)])), (person(BEN), has(&[(GUESTS, NEVER)], vec![])),
        (Who::Set(GUESTS), has(&[], vec![gives(EDIT, "/", NEVER), gives(1 << GOVERN, "/", NOW + 50)])),
    ]));
    assert_eq!([m.until(person(ANN), WRITE, "vault/x"), m.until(person(BEN), WRITE, "vault/x")], [NOT_HELD, NOW + 50]);
    // So whoever makes the team govern gives it more than that one word
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER), gives(1 << GOVERN, "/", NEVER)]))]));
    let governs = to(vec![(Who::Set(TEAM), has(&[], vec![gives(EDIT, "/", NEVER), gives(1 << GOVERN, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], governs.clone()), Err(Why::Door));
    assert_eq!(m.change(OWNER, vec![], governs), OK);
}

/// Somebody who governs gets the same once more from an admin: when the owner takes it away, they would keep it by whom it was never to give.
#[test]
fn nobody_gives_a_spare_of_what_they_have_not() {
    let mut m = page();
    let governs = || gives(1 << GOVERN, "/", NEVER);
    m.put(to(vec![(Who::Set(TEAM), has(&[], vec![governs()])), (person(ANN), has(&[(TEAM, NEVER)], vec![]))]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[(TEAM, NEVER)], vec![governs()]))])), Err(Why::Gives));
    m.put(to(vec![(person(ANN), has(&[], vec![governs()]))]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[(TEAM, NEVER)], vec![governs()]))])), Err(Why::Gives));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[], vec![governs(), gives(EDIT | 1 << GOVERN, "/", NEVER)]))])), Err(Why::Gives));
    // Beside what never ends, a second one that does is judged by its own end
    m.put(to(vec![(person(BEN), has(&[], vec![gives(ALL, "/", NOW + 20)]))]));
    let until = |n: i64| to(vec![(person(ANN), has(&[], vec![governs(), gives(1 << GOVERN, "/", NOW + n)]))]);
    assert_eq!([m.change(BEN, vec![], until(10)), m.change(BEN, vec![], until(30))], [OK, Err(Why::Gives)]);
    // What they have themselves they give once more, and what stands in place of the same is no gift
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[], vec![governs(), gives(EDIT, "/", NEVER)]))])), OK);
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[], vec![gives(1 << GOVERN | EDIT, "/", NEVER)]))])), OK);
}

/// Somebody whose own rights end lends them without saying so: they end with theirs. To anybody else it would be longer than they have it.
#[test]
fn what_is_lent_ends_with_what_its_person_has() {
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", 5000)])), (person(90), Row { flags: LENT, whose: Some([100 + ADMIN; 32]), ..has(&[], vec![gives(LETS, "/", NEVER)]) })]));
    let more = |whose| Row { flags: LENT, whose: Some([100 + whose; 32]), ..has(&[], vec![gives(LETS, "/", NEVER), gives(1, "shop", NEVER)]) };
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(90), more(ADMIN))])), OK);
    let mut after = m.clone();
    after.put(to(vec![(person(90), more(ADMIN))]));
    assert_eq!(after.until(person(90), READ, "shop"), 5000);
    m.put(to(vec![(person(90), Row { flags: LENT, whose: Some([100 + ANN; 32]), ..has(&[], vec![gives(LETS, "/", NEVER)]) })]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(90), more(ANN))])), Err(Why::Gives));
}

/// Who has to agree and can't read the page any more never sees what about.
#[test]
fn who_can_not_read_can_not_agree() {
    let mut m = page();
    let (reads, only_writes) = (has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)]), has(&[(VOTERS, NEVER)], vec![gives(1 << WRITE, "/", NEVER)]));
    m.put(to(vec![(person(ANN), reads.clone()), (person(BEN), reads)]));
    m.put(rule("/", vec![plain(1 << MODERATE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 0 }])]));
    // It takes their vote, and with that it would be the last one
    let change = to(vec![(person(ANN), only_writes)]);
    assert_eq!(m.change(OWNER, vec![], change.clone()), Err(Why::Voice));
    assert_eq!(m.change(OWNER, vec![Fact::Agreed { place: ROOT.to_vec() }], change), Err(Why::Few));
    // It takes the vote to name somebody, also while they can't read: a group that reads would make them a voice later
    let dan = |may: u32| to(vec![(person(33), has(&[(VOTERS, NEVER)], if may == 0 { vec![] } else { vec![gives(may, "/", NEVER)] }))]);
    assert_eq!(m.change(OWNER, vec![], dan(0)), Err(Why::Voice));
    m.put(dan(0));
    assert_eq!(m.change(OWNER, vec![], dan(1)), OK);
}

/// Voters who read only by a group are silent when the group can't read any more.
#[test]
fn a_group_takes_the_voices_of_its_voters_along() {
    let mut m = page();
    let both = || has(&[(VOTERS, NEVER), (TEAM, NEVER)], vec![]);
    m.put(to(vec![(Who::Set(TEAM), has(&[], vec![gives(EDIT, "/", NEVER)])), (person(ANN), both()), (person(BEN), both())]));
    m.put(rule("/", vec![plain(1 << MODERATE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 0 }])]));
    let team = |may: Vec<Power>| to(vec![(Who::Set(TEAM), has(&[], may))]);
    let agreed = || vec![Fact::Agreed { place: ROOT.to_vec() }];
    assert_eq!([m.change(OWNER, vec![], team(vec![])), m.change(OWNER, vec![], team(vec![gives(EDIT, "/", NOW + 9)])), m.change(OWNER, vec![], team(vec![gives(1, "/", NEVER)]))], [Err(Why::Voice), Err(Why::Voice), OK]);
    assert_eq!(m.change(OWNER, agreed(), team(vec![])), Err(Why::Few));
}

/// Who lets people in at a topic gives a whole team something there, though who is in the team is not theirs to say.
#[test]
fn a_topic_is_shared_with_a_team_by_whoever_lets_in_there() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(LETS, "shop", NEVER)]))]));
    let shares = |at: &str| to(vec![(Who::Set(GUESTS), has(&[], vec![gives(EDIT, at, NEVER)]))]);
    assert_eq!(m.change(ANN, vec![], shares("shop/a")), OK);
    assert_eq!(m.change(ANN, vec![], shares("bank")), Err(Why::Door));
    assert_eq!(m.change(ANN, vec![], to(vec![(person(BEN), has(&[(GUESTS, NEVER)], vec![gives(1, "/", NEVER)]))])), Err(Why::Door));
}

/// A key that works for somebody is theirs to let in, or anybody's who has all that they have.
#[test]
fn nobody_makes_a_key_that_works_for_somebody_else() {
    let mut m = page();
    let works = |n: u8| to(vec![(key(30), Row { flags: LENT | JOINED, whose: Some([100 + n; 32]), ..has(&[], vec![gives(1, "/", NEVER)]) })]);
    assert_eq!(m.change(ADMIN, vec![], works(OWNER)), Err(Why::Theirs));
    assert_eq!(m.change(ADMIN, vec![], works(ADMIN)), OK);
    assert_eq!(m.change(OWNER, vec![], works(ADMIN)), OK);
    m.put(works(ADMIN));
    assert_eq!(m.change(ADMIN, vec![], works(OWNER)), Err(Why::Theirs));
}

/// Somebody has a right twice, and one of them goes: it takes who could take it from them.
#[test]
fn nobody_takes_half_of_what_they_could_not_take() {
    let mut m = page();
    let governs = || gives(1 << GOVERN, "/", NEVER);
    m.put(to(vec![(Who::Set(TEAM), has(&[], vec![governs()])), (person(ANN), has(&[(TEAM, NEVER)], vec![governs()])), (person(BEN), has(&[], vec![gives(EDIT, "/", NOW - 1), gives(1, "/", NEVER)]))]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[(TEAM, NEVER)], vec![]))])), Err(Why::Takes));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[], vec![governs()]))])), Err(Why::Takes));
    assert_eq!(m.change(OWNER, vec![], to(vec![(person(ANN), has(&[], vec![governs()]))])), OK);
    // What is over takes nobody's right to clear away
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(BEN), has(&[], vec![gives(1, "/", NEVER)]))])), OK);
}

/// A key that votes for Ben is made Ann's: as many vote as before, and not the same.
#[test]
fn a_voice_does_not_change_hands_without_the_voters() {
    let mut m = page();
    let reads = has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)]);
    m.put(to(vec![(person(ANN), reads.clone()), (person(BEN), reads)]));
    m.put(rule("/", vec![plain(1 << MODERATE, vec![Way::Agree { set: VOTERS, need: 1, of: 0, wait: 1 }])]));
    assert_eq!(m.change(OWNER, vec![], to(vec![(key(BEN), acts(ANN))])), Err(Why::Voice));
    // Whoever votes may leave
    assert_eq!(m.change(ANN, vec![], to(vec![(person(ANN), Row { flags: GONE, ..Row::default() })])), OK);
}

/// Holding people back at the door is for whoever lets them in, with the vote that this takes.
#[test]
fn who_lets_in_shuts_the_door() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(1 << GOVERN, "/", NEVER)]))]));
    let shuts = || vec![plain(1 << ENTER, vec![Way::Named])];
    assert_eq!([m.change(ANN, vec![], rule("/", shuts())), m.change(ADMIN, vec![], rule("/", shuts()))], [Err(Why::Door), OK]);
    m.put(to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)])), (person(ADMIN), has(&[(VOTERS, NEVER)], vec![gives(LETS, "/", NEVER)]))]));
    let vote = plain(1 << ADMIT, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 1 }]);
    m.put(rule("/", vec![vote.clone()]));
    let both = rule("/", [vec![vote], shuts()].concat());
    assert_eq!([m.change(ADMIN, vec![], both.clone()), m.change(ADMIN, vec![Fact::Agreed { place: ROOT.to_vec() }], both)], [Err(Why::Door), OK]);
}

/// The keyring goes by which a device came back, and the device stays: it counts as come in by whoever let the keyring in, and no later.
#[test]
fn what_stays_when_a_keyring_goes_is_as_old_as_before() {
    let mut m = page();
    let ring = |came| Row { flags: KEYRING, whose: Some([100 + OWNER; 32]), came, ..Row::default() };
    let device = |came| Row { came: Some(came), ..acts(OWNER) };
    m.put(to(vec![(key(40), ring(None)), (key(41), ring(Some(([40; 32], NOT_HELD)))), (key(42), device(([41; 32], 500)))]));
    let goes = |came| to(vec![(key(41), Row { flags: GONE, ..Row::default() }), (key(42), device(came))]);
    assert_eq!(m.change(OWNER, vec![], goes(([40; 32], 500))), OK);
    assert_eq!([m.change(OWNER, vec![], goes(([40; 32], 900))), m.change(OWNER, vec![], goes(([44; 32], 500)))], [Err(Why::Theirs); 2]);
    // Whoever came back lets a new keyring in as what they came with
    assert_eq!(m.change(42, vec![], to(vec![(key(43), ring(Some(([41; 32], 500))))])), OK);
}

/// A second `govern` counts where it is given, whatever they have on the page.
#[test]
fn govern_on_a_topic_is_given_by_who_has_it() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)]))]));
    let more = to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER), gives(1 << GOVERN, "shop", NEVER)]))]);
    assert_eq!([m.change(ADMIN, vec![], more.clone()), m.change(OWNER, vec![], more)], [Err(Why::Gives), OK]);
}

/// Somebody else's key is made Ann's, who has what takes a vote: so the key would have it without one.
#[test]
fn a_key_gets_by_its_person_only_what_a_vote_gave() {
    let mut m = page();
    let voter = |w: u32| has(&[(VOTERS, NEVER)], vec![gives(w, "/", NEVER)]);
    m.put(to(vec![(person(OWNER), voter(ALL)), (person(ADMIN), voter(LETS)), (person(ANN), has(&[], vec![gives(EDIT | 1 << MODERATE, "/", NEVER)]))]));
    m.put(rule("/", vec![plain(1 << MODERATE, vec![Way::Agree { set: VOTERS, need: 2, of: 0, wait: 1 }])]));
    let hers = to(vec![(key(30), acts(ANN))]);
    assert_eq!([m.change(OWNER, vec![], hers.clone()), m.change(OWNER, vec![Fact::Agreed { place: ROOT.to_vec() }], hers)], [Err(Why::Gives), OK]);
    // A voter may stop to be one
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER)]))])), Err(Why::Few));
}

/// A cut keeps nothing back from whoever governs: to lift it takes only what others have above, and for as long as they have it.
#[test]
fn lifting_a_cut_takes_what_it_kept_back() {
    let mut m = page();
    let (team, heads) = (Who::Set(TEAM), Who::Set(40));
    m.put(rule("vault", vec![cut()]));
    m.put(to(vec![(heads.clone(), has(&[], vec![gives(1 | 1 << GOVERN, "/", NEVER)])), (person(ANN), has(&[(40, NOW + 50)], vec![]))]));
    // (the owner passes the cut by what they were given themselves)
    m.put(to([ADMIN, BEN].iter().map(|n| (person(*n), has(&[], vec![]))).collect()));
    let lift = |m: &Map| m.change(ANN, vec![], rule("vault", vec![]));
    let team_has = |until: i64| to(vec![(team.clone(), has(&[], vec![gives(EDIT, "/", until)]))]);
    m.put(team_has(NOW - 1));
    assert_eq!(lift(&m), OK);
    m.put(team_has(NEVER));
    assert_eq!(lift(&m), Err(Why::Gives));
    // For as long as the team has it, and no longer
    m.put(to(vec![(heads, has(&[], vec![gives(EDIT | 1 << GOVERN, "/", NEVER)]))]));
    assert_eq!(lift(&m), Err(Why::Gives));
    m.put(team_has(NOW + 40));
    assert_eq!(lift(&m), OK);
}

/// Whoever comes into a set gets what it gives now, and nothing that is over: nobody has to let them in there.
#[test]
fn a_set_gives_nothing_that_is_over() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    let into = |m: &Map| m.change(ADMIN, vec![], to(vec![(person(BEN), has(&[(40, NEVER)], vec![gives(1, "/", NEVER)]))]));
    let set = |until: i64| to(vec![(Who::Set(40), has(&[], vec![gives(1, "/", NEVER), gives(EDIT, "vault", until)]))]);
    m.put(set(NOW - 1));
    assert_eq!(into(&m), OK);
    m.put(set(NOW + 1));
    assert_eq!(into(&m), Err(Why::Door));
}

/// The key that made the log stays its founder's, also where everybody governs and it would lose nothing.
#[test]
fn nobody_makes_the_founders_key_another_ones() {
    let mut m = page();
    m.put(to(vec![(Who::Set(ANYONE), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), Row { flags: ACTS | JOINED | FOUNDER, ..acts(OWNER) })]));
    let anns = to(vec![(key(30), Row { flags: ACTS | JOINED | FOUNDER, ..acts(ANN) })]);
    assert_eq!([m.change(ANN, vec![], anns.clone()), m.change(OWNER, vec![], anns.clone()), m.change(30, vec![], anns)], [Err(Why::Theirs), Err(Why::Theirs), OK]);
    assert_eq!(m.change(ANN, vec![], to(vec![(key(ADMIN), acts(ANN))])), OK);
}

/// Of two cuts the upper one still holds when the lower one goes.
#[test]
fn a_cut_below_another_keeps_nothing_back() {
    let mut m = page();
    m.put([rule("a", vec![cut()]), rule("a/b", vec![cut()])].into_iter().flatten().collect());
    m.put(to(vec![(person(ADMIN), has(&[], vec![])), (person(BEN), has(&[], vec![gives(EDIT, "/", NEVER)])), (person(ANN), has(&[], vec![gives(1 | 1 << GOVERN, "/", NEVER)]))]));
    let lift = |m: &Map, at: &str| m.change(ANN, vec![], rule(at, vec![]));
    assert_eq!([lift(&m, "a/b"), lift(&m, "a")], [OK, Err(Why::Gives)]);
    m.put(rule("a", vec![]));
    assert_eq!(lift(&m, "a/b"), Err(Why::Gives));
}

/// A set in which nobody is has no voice; whoever comes into it gets one, and an invitation is for somebody.
#[test]
fn an_empty_set_has_no_voice() {
    let mut m = page();
    m.put(rule("/", vec![plain(1 << MODERATE, vec![Way::Holders { word: ADMIT, need: 1, of: 0, wait: 1 }])]));
    let admins = |flags: u16| to(vec![(Who::Set(41), Row { flags, ..has(&[], vec![gives(LETS | 1, "/", NEVER)]) })]);
    let into = to(vec![(person(33), has(&[(41, NEVER)], vec![]))]);
    assert_eq!([m.change(OWNER, vec![], admins(0)), m.change(OWNER, vec![], admins(INVITATION))], [OK, Err(Why::Voice)]);
    assert_eq!(m.change(OWNER, vec![], admins(0).into_iter().chain(into.clone()).collect()), Err(Why::Voice));
    // One who governs takes an invitation back that nobody has taken. Whoever came by it is among those who are asked
    let mut invited = m.clone();
    invited.put(admins(INVITATION));
    let back = Edits::from([(Who::Set(41).key(), None)]);
    assert_eq!(invited.change(OWNER, vec![], back.clone()), OK);
    invited.put(into.clone());
    assert_eq!(invited.change(OWNER, vec![], back), Err(Why::Voice));
    m.put(admins(0));
    assert_eq!(m.change(OWNER, vec![], into), Err(Why::Voice));
}

/// Removing somebody from the page is one act: it takes letting people in there, and having all that they lose, also behind a cut.
#[test]
fn who_is_removed_loses_what_they_had_in_the_vault() {
    let mut m = page();
    m.put(rule("vault", vec![cut()]));
    m.put(to(vec![(person(ANN), has(&[], vec![gives(1 << WRITE, "vault", NEVER)])), (person(ADMIN), has(&[], vec![gives(LETS | EDIT, "/", NEVER)]))]));
    let out = || to(vec![(person(ANN), Row { flags: GONE, ..Row::default() })]);
    assert_eq!(m.change(ADMIN, vec![], out()), Err(Why::Takes));
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS | EDIT, "/", NEVER), gives(1 << WRITE, "vault", NEVER)]))]));
    assert_eq!(m.change(ADMIN, vec![], out()), OK);
    // To take it from somebody who stays takes letting people in there, and so does putting something into the row of somebody who is out
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), has(&[], vec![]))])), Err(Why::Door));
    m.put(out());
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ANN), Row { flags: GONE, ..has(&[], vec![gives(1 << WRITE, "vault", NEVER)]) })])), Err(Why::Door));
}

/// Somebody who isn't there yet is judged by the same rules as whoever is, and what they have is told with the row it comes from.
#[test]
fn whoever_is_about_to_come_in_is_judged_as_if_they_were_there() {
    use crate::may::{by_what, given, named, words, Subject};
    let s = page();
    let side = Side::new(&s, None);
    let row = |sets: Vec<(u32, i64)>, may: Vec<Power>| Row { sets, may, ..Row::default() };
    // A stranger who shows a seat in the team until 5000, against the same person with nothing
    let shown = side.reach_of(&Subject::As(person(90), row(vec![(TEAM, 5000)], vec![])));
    let bare = side.reach_of(&Subject::Of(person(90)));
    let place = b"/";
    let team: Vec<_> = words(&side, &side.reach(&Who::Set(TEAM)), place);
    assert!(!team.is_empty());
    for (w, _) in &team {
        assert!(side.until(&shown, *w, place, &Counting::Aside) >= 5000.min(side.until(&bare, *w, place, &Counting::Aside)));
        assert!(by_what(&side, &shown, *w, place).iter().any(|(set, _, until)| *set == TEAM && *until == 5000));
    }
    // One role alone, whoever has it: only what it gives, and only where
    let role = side.reach_of(&Subject::As(person(90), row(vec![], vec![gives(EDIT, "shop", 7000)])));
    assert_eq!(side.until(&role, WRITE, b"shop/7", &Counting::Aside), 7000);
    assert_eq!(by_what(&side, &role, WRITE, b"shop/7"), vec![(0, &b"shop"[..], 7000)]);
    assert_eq!(side.until(&role, WRITE, b"market", &Counting::Aside), side.until(&bare, WRITE, b"market", &Counting::Aside));
    assert_eq!(given(&side, &role, WRITE), vec![(0, &b"shop"[..], 7000)]);
    let only = side.reach_of(&Subject::As(Who::Set(0), row(vec![], vec![gives(EDIT, "shop", 7000)])));
    assert!(only.sets.is_empty() && only.has.len() == 1);
    // The log names whoever has a role or is in the team, for as long as they are, and nobody for being signed in
    let is = |sets, may| named(&side, &row(sets, may), NOW);
    assert!(is(vec![(TEAM, NOW)], vec![]) && is(vec![], vec![gives(EDIT, "shop", NOW)]));
    assert!(!is(vec![(TEAM, NOW - 1)], vec![]) && !is(vec![(SIGNED_IN, NEVER)], vec![]) && !is(vec![], vec![gives(1 << WRITE, "/", NEVER)]));
}

/// Two govern and both have to agree. `kind`: whether each may put a keyring of theirs in the place of another alone.
fn two_of_two(kind: u8) -> (Map, Vec<Rule>) {
    let mut m = page();
    let rules = vec![Rule { kind, ..plain(1 << GOVERN, vec![Way::Holders { word: GOVERN, need: 2, of: 0, wait: 0 }]) }];
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), ring_of(OWNER, &owns()))]));
    m.put(rule("/", rules.clone()));
    (m, rules)
}
fn owns() -> Row {
    has(&[(TEAM, 5000)], vec![gives(ALL, "/", NEVER)])
}
fn ring_of(n: u8, what: &Row) -> Row {
    Row { flags: KEYRING | JOINED | what.flags, whose: Some([100 + n; 32]), ..what.clone() }
}
/// The keyring `old` of `n`'s goes, and `new` comes, with these rows.
fn renews(old: u8, was: &Row, new: u8, is: &Row) -> Edits {
    to(vec![(key(old), Row { flags: was.flags | GONE, ..was.clone() }), (key(new), is.clone())])
}

/// A person puts a keyring of theirs in the place of another alone where the page's rule says so: a confirmed device of theirs does, or the old one.
#[test]
fn a_person_renews_their_keyring_alone_where_the_rule_says_so() {
    let (m, _) = two_of_two(RENEWS);
    let old = ring_of(OWNER, &owns());
    for by in [OWNER, 30] {
        assert_eq!(m.change(by, vec![], renews(30, &old, 31, &old)), OK);
    }
    // With less in it too, which keeps enough who agree
    let less = ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)]));
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &less)), OK);
    let kept = Row { flags: old.flags | KEPT, ..old.clone() };
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &kept)), OK);
    // Off, it takes the other one, as before
    let (off, _) = two_of_two(PLAIN);
    for by in [OWNER, 30] {
        assert_eq!(off.change(by, vec![], renews(30, &old, 31, &old)), Err(Why::Gives));
    }
}

/// The nearest changes to a renewal, each refused alone.
#[test]
fn what_is_no_renewal_takes_the_quorum() {
    let (mut m, _) = two_of_two(RENEWS);
    let old = ring_of(OWNER, &owns());
    let is = |m: &Map, new: Row| m.change(OWNER, vec![], renews(30, &old, 31, &new));
    // More than the old one: a word, for longer, a set it wasn't in (another scope is another set), at another place
    assert_eq!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5000)], vec![gives(ALL, "/", NEVER), gives(1 << MODERATE | 1 << VOUCH, "/", NEVER)]))), Err(Why::Gives));
    assert_ne!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5001)], old.may.clone()))), OK);
    assert_ne!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5000), (VOTERS, NEVER)], old.may.clone()))), OK);
    // A keyring that acts for its person besides, or that made the page
    for flag in [ACTS, FOUNDER, LENT] {
        assert_ne!(is(&m, Row { flags: old.flags | flag, ..old.clone() }), OK, "{flag}");
    }
    // Somebody else's, and nobody's
    assert_ne!(is(&m, ring_of(ANN, &owns())), OK);
    assert_ne!(is(&m, Row { whose: None, ..old.clone() }), OK);
    // An addition: the old one stays; or one goes and two come
    assert_eq!(m.change(OWNER, vec![], to(vec![(key(31), old.clone())])), Err(Why::Gives));
    let mut two = renews(30, &old, 31, &old);
    two.extend(to(vec![(key(32), old.clone())]));
    assert_eq!(m.change(OWNER, vec![], two), Err(Why::Gives));
    // The old one stays, changed: that is an addition too
    let mut narrowed = to(vec![(key(30), ring_of(OWNER, &has(&[], vec![gives(ALL, "/", NEVER)]))), (key(31), old.clone())]);
    assert_ne!(m.change(OWNER, vec![], narrowed.clone()), OK);
    narrowed.remove(&key(31).key());
    assert_eq!(m.change(OWNER, vec![], narrowed), OK);
    // An unconfirmed device of theirs, a key that works for them, another person, another keyring of theirs
    m.put(to(vec![
        (key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) }),
        (key(41), Row { flags: LENT | JOINED, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(ALL, "/", NEVER)]) }),
        (key(42), ring_of(OWNER, &has(&[], vec![gives(LETS, "/", NEVER)]))),
    ]));
    for by in [40, 41, ANN, 42] {
        assert_ne!(m.change(by, vec![], renews(30, &old, 31, &old)), OK, "{by}");
    }
    // Another's keyring taken back with one of one's own
    let mut theirs = m.clone();
    theirs.put(to(vec![(key(33), ring_of(ANN, &owns()))]));
    assert_ne!(theirs.change(OWNER, vec![], renews(33, &ring_of(ANN, &owns()), 31, &old)), OK);
    // One that was taken back already, or that was here before
    let mut gone = m.clone();
    gone.put(to(vec![(key(30), Row { flags: old.flags | GONE, ..old.clone() })]));
    assert_ne!(gone.change(OWNER, vec![], to(vec![(key(31), old.clone())])), OK);
    let mut there = m.clone();
    there.put(to(vec![(key(31), ring_of(OWNER, &has(&[], vec![gives(1, "/", NEVER)])))]));
    assert_ne!(there.change(OWNER, vec![], renews(30, &old, 31, &old)), OK);
}

/// Whoever else may take a keyring back puts none in its place: they only need to hold now what they take, and would give it for good.
#[test]
fn only_its_person_renews_a_keyring() {
    let mut m = page();
    let old = ring_of(ANN, &has(&[], vec![gives(LETS, "/", NEVER)]));
    // Ben lets in and governs until 5000, and the quorum is about something that nobody here does with it
    m.put(to(vec![(person(BEN), has(&[], vec![gives(LETS | 1 << GOVERN, "/", 5000)])), (person(ANN), has(&[], vec![gives(LETS, "/", NEVER)])), (key(30), old.clone())]));
    m.put(rule("/", vec![Rule { kind: RENEWS, ..plain(1 << MODERATE, vec![Way::Holders { word: GOVERN, need: 1, of: 0, wait: 0 }]) }]));
    assert_eq!(m.change(BEN, vec![], to(vec![(key(30), Row { flags: old.flags | GONE, ..old.clone() })])), OK);
    assert_eq!(m.change(BEN, vec![], renews(30, &old, 31, &old)), Err(Why::Gives));
    assert_eq!(m.change(ANN, vec![], renews(30, &old, 31, &old)), OK);
    // Not for longer than the old one had it
    let ends = ring_of(ANN, &has(&[], vec![gives(LETS, "/", 5000)]));
    m.put(to(vec![(key(30), ends.clone())]));
    let (mut two, _) = two_of_two(RENEWS);
    two.put(to(vec![(key(30), ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)])))]));
    let was = ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)]));
    assert_ne!(two.change(OWNER, vec![], renews(30, &was, 31, &ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5001)])))), OK);
    assert_eq!(two.change(OWNER, vec![], renews(30, &was, 31, &was)), OK);
}

/// A device nobody confirmed takes back a keyring nobody confirmed, and puts none in its place.
#[test]
fn an_unconfirmed_device_renews_nothing() {
    let mut m = page();
    m.put(rule("/", vec![Rule { kind: RENEWS, ..plain(1 << MODERATE, vec![Way::Holders { word: GOVERN, need: 1, of: 0, wait: 0 }]) }]));
    let old = Row { flags: KEYRING | JOINED | UNCONFIRMED, ..ring_of(OWNER, &has(&[], vec![gives(LETS, "/", NEVER)])) };
    m.put(to(vec![(key(30), old.clone()), (key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) })]));
    assert_eq!(m.change(40, vec![], to(vec![(key(30), Row { flags: old.flags | GONE, ..old.clone() })])), OK);
    assert_ne!(m.change(40, vec![], renews(30, &old, 31, &old)), OK);
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &old)), OK);
}

/// Whatever held the old keyring back holds the new one back, and it stands no higher.
#[test]
fn a_renewal_gets_out_of_nothing() {
    let (mut m, _) = two_of_two(RENEWS);
    let kept = Row { flags: KEYRING | JOINED | KEPT, ..ring_of(OWNER, &owns()) };
    m.put(to(vec![(key(30), kept.clone())]));
    assert_ne!(m.change(OWNER, vec![], renews(30, &kept, 31, &ring_of(OWNER, &owns()))), OK);
    assert_eq!(m.change(OWNER, vec![], renews(30, &kept, 31, &kept)), OK);
    let higher = Row { came: Some(([9; 32], 900)), ..kept.clone() };
    assert_ne!(m.change(OWNER, vec![], renews(30, &kept, 31, &higher)), OK);
    // Who came in by a keyring lets in by it, as ever: the new one then goes with that one
    m.put(to(vec![(key(OWNER), Row { flags: ACTS | JOINED, came: Some(([9; 32], 400)), ..acts(OWNER) })]));
    let along = Row { came: Some(([9; 32], 400)), ..kept.clone() };
    assert_eq!(m.change(OWNER, vec![], renews(30, &kept, 31, &along)), OK);
    // One that came back stands above the older devices as before: they don't renew it, and it does itself
    let came = Row { came: Some(([9; 32], 500)), ..kept.clone() };
    m.put(to(vec![(key(30), came.clone())]));
    // What goes with a keyring of theirs goes on doing so
    assert_ne!(m.change(30, vec![], renews(30, &came, 31, &kept)), OK);
    assert_eq!(m.change(OWNER, vec![], renews(30, &came, 31, &came)), Err(Why::Theirs));
    assert_eq!(m.change(30, vec![], renews(30, &came, 31, &came)), OK);
}

/// The rule is the quorum's: nobody turns it on alone, also not together with the renewal; who counts stays as many.
#[test]
fn renewing_changes_who_counts_by_nobody() {
    let (off, rules) = two_of_two(PLAIN);
    let on = rule("/", vec![Rule { kind: RENEWS, ..rules[0].clone() }]);
    assert_eq!(off.change(OWNER, vec![], on.clone()), Err(Why::Door));
    assert_eq!(off.change(OWNER, vec![Fact::Agreed { place: b"/".to_vec() }], on.clone()), OK);
    let old = ring_of(OWNER, &owns());
    let mut both = on;
    both.extend(renews(30, &old, 31, &old));
    assert_ne!(off.change(OWNER, vec![], both), OK);
    // The keyring is all that its person has here: in its place one that doesn't govern would leave one of the two
    let (mut m, _) = two_of_two(RENEWS);
    m.put(to(vec![(person(OWNER), Row::default())]));
    let reads = ring_of(OWNER, &has(&[], vec![gives(1, "/", NEVER)]));
    assert_eq!(m.change(30, vec![], renews(30, &old, 31, &reads)), Err(Why::Few));
    assert_eq!(m.change(30, vec![], renews(30, &old, 31, &old)), OK);
    // Nor does the new one agree beside the person's other keys: a person counts once
    m.put(renews(30, &old, 31, &old));
    let along = Change { author: [31; 32], at: NOW, along: vec![[31; 32]], facts: vec![], edits: rule("/", vec![]) };
    assert!(gained(&m, &along).is_err());
}
