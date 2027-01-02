//! The detours by which somebody could get what nobody may give them, each with the nearest change that is allowed.
use crate::{gained::{self, Change, Fact, Verdict, Why}, index, lines::{Chain, Narrowed, Sought, MAX_LINES}, may::{Counting, Given, Use}, rows::*, small, state::*, voters::{Poll, Seen}};
use chronolog_grants::{self as grants, Lend, Line, Link, ANY, MAX_LOANS};
use std::{cell::{Cell, RefCell}, collections::{hash_map::DefaultHasher, BTreeMap, BTreeSet}, hash::{Hash, Hasher}, rc::Rc};

#[derive(Default, Clone)]
struct Map(BTreeMap<Vec<u8>, Vec<u8>>);
impl State for Map {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).cloned()
    }
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.0.range(prefix.to_vec()..).map(|(k, _)| k).take_while(|k| k.starts_with(prefix)).cloned().collect()
    }
}
impl Map {
    fn put(&mut self, edits: Edits) {
        let edits = full(self, &edits);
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
    /// Somebody, or a set, in this set too.
    fn put_into(&self, set: u32, who: Who) -> Edits {
        let mut row = self.get(&who.key()).map(|b| Row::read(&b).expect("a row")).unwrap_or_default();
        row.sets.push((set, NEVER));
        Edits::from([(who.key(), Some(row.write()))])
    }
    /// These people are in this set, whatever else they have.
    fn join(&mut self, set: u32, people: &[u8]) {
        for n in people {
            self.put(self.put_into(set, person(*n)))
        }
    }
    /// The rules that have to agree yet, each by the number of its id.
    fn change(&self, by: u8, facts: Vec<Fact>, edits: Edits) -> Result<Vec<u8>, Why> {
        said(gained(self, &Change { facts, ..asked(by, &[], edits) }))
    }
    /// The same where these rules are met.
    fn agreed(&self, by: u8, met: &[u8], edits: Edits) -> Result<Vec<u8>, Why> {
        said(gained(self, &asked(by, met, edits)))
    }
    fn may(&self, who: Who, w: Word, at: &str, met: &[u8], from: Option<&str>) -> (i64, Vec<u8>) {
        let side = Side::new(self, None);
        let met: Vec<Id> = met.iter().map(|n| [*n; 32]).collect();
        let (until, asks) = side.may(&side.reach(&who), w, at.as_bytes(), &Given { met: &met, from: from.map(str::as_bytes) }, NOW);
        (until, asks.iter().map(|id| id[0]).collect())
    }
    /// The change goes by these powers and no others.
    fn change_by(&self, by: u8, goes_by: &[u8], edits: Edits) -> Verdict {
        gained(self, &Change { by: goes_by.iter().map(|n| [*n; 32]).collect(), ..asked(by, &[], edits) })
    }
    fn via(&self, who: Who, w: Word, at: &str) -> Vec<Chain> {
        let s = Side::new(self, None);
        s.via(&s.reach(&who), w, at.as_bytes(), NOW, Narrowed::NONE)
    }
    /// Of each line that counts for whoever reads these kinds what it is narrowed to.
    fn only(&self, who: Who, w: Word, at: &str, kinds: &[&str]) -> Vec<Vec<Rc<Narrowing>>> {
        let (s, kinds) = (Side::new(self, None), kinds.iter().map(|k| k.as_bytes().to_vec()).collect::<Vec<_>>());
        s.via(&s.reach(&who), w, at.as_bytes(), NOW, Narrowed::Read(&kinds)).into_iter().map(|c| c.only).collect()
    }
    fn until(&self, who: Who, w: Word, at: &str) -> i64 {
        let s = Side::new(self, None);
        s.until(&s.reach(&who), w, at.as_bytes(), &Counting::Aside)
    }
}
fn asked(by: u8, met: &[u8], edits: Edits) -> Change {
    Change { author: [by; 32], by: vec![], at: NOW, along: vec![], facts: vec![], edits, met: met.iter().map(|n| [*n; 32]).collect(), from: None }
}
thread_local! {
    /// Powers as tests say them, by what they say: whom they name and which id they have follows from the row that they stand in (`to`).
    static SAID: RefCell<BTreeMap<Id, Power>> = const { RefCell::new(BTreeMap::new()) };
}
fn id_of(what: &[u8]) -> Id {
    let mut h = DefaultHasher::new();
    what.hash(&mut h);
    let mut id = [0xee; 32];
    id[..8].copy_from_slice(&h.finish().to_be_bytes());
    id
}
/// With each power that a row names no more goes its own row, as the fold writes it.
fn full(state: &dyn State, edits: &Edits) -> Edits {
    let mut all = edits.clone();
    for (k, v) in edits.iter().filter(|(k, _)| k[0] == WHO) {
        let may = |b: &[u8]| Row::read(b).expect("a row").may;
        let now = v.as_deref().map(may).unwrap_or_default();
        for id in state.get(k).as_deref().map(may).unwrap_or_default().iter().filter(|id| !now.contains(id)) {
            if all.get(&Power::key(id)).is_none() {
                all.insert(Power::key(id), None)
            }
        }
    }
    all
}
fn whole(state: &dyn State, c: &Change) -> Change {
    Change { edits: full(state, &c.edits), ..c.clone() }
}
fn gained(state: &dyn State, c: &Change) -> Verdict {
    gained::gained(state, &whole(state, c))
}
fn walked(state: &dyn State, c: &Change) -> Verdict {
    gained::walked(state, &whole(state, c))
}
fn said(v: Verdict) -> Result<Vec<u8>, Why> {
    match v.refused {
        Some(no) => Err(no.why),
        None => Ok(v.asks.iter().map(|id| id[0]).collect()),
    }
}
const NOW: i64 = 1000;
const TEAM: u32 = 16;
const GUESTS: u32 = 17;
const VOTERS: u32 = 18;
/// Those who decide, where a test puts them (`Map::join`): a rule names people by a group, and never by what they have.
const GOVERNORS: u32 = 19;
/// The same for the page, where `GOVERNORS` decide about a place.
const HEADS: u32 = 20;
// Key n is person 100 + n's
const OWNER: u8 = 1;
const ADMIN: u8 = 2;
const ANN: u8 = 3;
const BEN: u8 = 4;
/// All that `*` has of the runtime's words. Nobody is given `device`.
const ALL: u32 = 0xfff & !(1 << DEVICE);
const EDIT: u32 = 1 << READ | 1 << WRITE;
const LETS: u32 = EDIT | 1 << ADMIT;

fn key(n: u8) -> Who {
    Who::Key([n; 32])
}
fn person(n: u8) -> Who {
    Who::Person([100 + n; 32])
}
fn gives(words: u32, place: &str, until: i64) -> Power {
    Power { who: Who::Set(0), all: false, words, apps: vec![], but: 0, but_apps: vec![], until, lends: ANY, ends: false, role: false, place: place.into(), laws: vec![], only: vec![], loan: None }
}
/// The same, lent by this one: by all that they have, or by the power with this number.
fn lends(lender: Who, from: Option<u8>, p: Power) -> Power {
    Power { loan: Some(Loan { lender, from: from.map_or(LentFrom::Me, |n| LentFrom::Row([n; 32])), tied: false }), ..p }
}
fn tied(p: Power) -> Power {
    Power { loan: p.loan.map(|l| Loan { tied: true, ..l }), ..p }
}
fn has(sets: &[(u32, i64)], may: Vec<Power>) -> Row {
    let may = may.into_iter().map(|p| {
        let id = id_of(&p.write());
        SAID.with(|all| all.borrow_mut().insert(id, p));
        id
    });
    Row { sets: sets.to_vec(), may: may.collect(), ..Row::default() }
}
/// What a row of `has` says that somebody may.
fn may_of(row: &Row) -> Vec<Power> {
    row.may.iter().map(|id| SAID.with(|all| all.borrow()[id].clone())).collect()
}
/// Their row with one power more, which has this number.
fn with(m: &Map, n: u8, who: Who, p: Power) -> Edits {
    let mut row = m.get(&who.key()).map(|b| Row::read(&b).expect("a row")).unwrap_or_default();
    if !row.may.contains(&[n; 32]) {
        row.may.push([n; 32])
    }
    Edits::from([(who.key(), Some(row.write())), (Power::key(&[n; 32]), Some(Power { who, ..p }.write()))])
}
/// Their row without that one.
fn without(m: &Map, n: u8, who: Who) -> Edits {
    let mut row = Row::read(&m.get(&who.key()).expect("somebody")).expect("a row");
    row.may.retain(|id| *id != [n; 32]);
    Edits::from([(who.key(), Some(row.write()))])
}
fn topic(name: &str, t: Option<Topic>) -> Edits {
    Edits::from([([&[TOPIC], name.as_bytes()].concat(), t.map(|t| t.write()))])
}
fn acts(n: u8) -> Row {
    Row { flags: ACTS | JOINED, whose: Some([100 + n; 32]), ..Row::default() }
}
/// The account of an agent, for whom person `boss` answers, and its key with the same number. It was let in at `/`.
fn agent(n: u8, boss: u8, what: Row) -> Vec<(Who, Row)> {
    vec![(person(n), Row { flags: AGENT, whose: Some([100 + boss; 32]), inside: vec![(ROOT.to_vec(), NO_TIE)], ..what }), (key(n), acts(n))]
}
/// The same power once more in a row is another one.
fn to(rows: Vec<(Who, Row)>) -> Edits {
    let mut all = Edits::new();
    for (who, mut row) in rows {
        let mut ids: Vec<Id> = Vec::new();
        for id in &row.may {
            let Some(p) = SAID.with(|all| all.borrow().get(id).cloned()) else {
                ids.push(*id);
                continue;
            };
            let p = Power { who: who.clone(), ..p };
            let id = (0u8..).map(|n| id_of(&[&p.write()[..], &[n]].concat())).find(|id| !ids.contains(id)).expect("an id");
            all.insert(Power::key(&id), Some(p.write()));
            ids.push(id)
        }
        row.may = ids;
        all.insert(who.key(), Some(row.write()));
    }
    all
}
fn rule(place: &str, mut rules: Vec<Rule>) -> Edits {
    rules.sort_by_key(|r| r.id);
    Edits::from([([&[CONDITION], place.as_bytes()].concat(), (!rules.is_empty()).then(|| write_rules(&rules)))])
}
/// A rule with this number, about some words of the runtime and all of apps.
fn plain(n: u8, words: u32, ways: Vec<Way>) -> Rule {
    Rule { id: [n; 32], words, apps: Apps::All, to: 0, fixed: false, ways }
}
/// The same about these words alone.
fn only(n: u8, words: u32, ways: Vec<Way>) -> Rule {
    Rule { apps: Apps::These(vec![]), ..plain(n, words, ways) }
}
fn cut(n: u8) -> Rule {
    plain(n, ALL & !1, vec![Way::Here, Way::Above])
}
fn agree(set: u32, need: u16) -> Way {
    of_these(need, vec![set], vec![])
}
fn of_these(need: u16, counted: Vec<u32>, guarded: Vec<u32>) -> Way {
    Way::Agree(Agree { need, counted, guarded, ..Agree::default() })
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
const OK: Result<Vec<u8>, Why> = Ok(Vec::new());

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
    m.put(rule("vault", vec![cut(1)]));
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

/// Who has a word from above doesn't have it where a rule asks for a power given there. So to give it to them there is a gift like any other, and takes who has it there.
#[test]
fn what_is_had_from_above_is_not_had_behind_a_rule() {
    let mut m = page();
    m.put(to(vec![(Who::Set(TEAM), has(&[], vec![gives(1 << GOVERN | 1 << WRITE, "/", NEVER)]))]));
    let here = |m: &Map, who: Who| with(m, 9, who, gives(1 << WRITE, "g", NEVER));
    assert_eq!([m.change(ADMIN, vec![], here(&m, person(ANN))), m.change(ADMIN, vec![], here(&m, Who::Set(TEAM)))], [OK, OK]);
    m.put(rule("g", vec![only(4, 1 << GOVERN | 1 << WRITE, vec![Way::Here])]));
    for who in [person(ANN), Who::Set(TEAM)] {
        let (c, mut m) = (asked(ADMIN, &[], here(&m, who.clone())), m.clone());
        assert_eq!([said(gained(&m, &c)), said(walked(&m, &c))], [Err(Why::Gives), Err(Why::Gives)], "{who:?}");
        m.put(with(&m, 8, person(ADMIN), gives(1 << WRITE, "g", NEVER)));
        assert_eq!([said(gained(&m, &c)), said(walked(&m, &c))], [OK, OK], "{who:?}");
    }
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
    let begins = |at| rule(at, vec![cut(2)]);
    m.put(rule("vault", vec![cut(1)]));
    m.put(begins("vault/x"));
    assert_eq!(m.until(key(ANN), WRITE, "vault/x"), NOT_HELD);
    // Where two have to agree, no place begins to govern itself without them: what they hold back would be its own to say
    m.put(rule("bank", vec![plain(7, 1 << WRITE, vec![agree(VOTERS, 2)])]));
    assert_eq!(m.change(OWNER, vec![], begins("bank/x")), Ok(vec![7]));
    assert_eq!(m.agreed(OWNER, &[7], begins("bank/x")), OK);
    assert_eq!(m.change(OWNER, vec![], begins("shop")), OK);
}

#[test]
fn a_topic_ends_with_the_word_of_all_who_vote_in_it() {
    let mut m = page();
    let (empty, runs) = (Topic::default(), Topic { program: Some([7; 32]), ..Topic::default() });
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << INTRODUCE, "/", NEVER)]))]));
    assert_eq!(m.change(ANN, vec![], topic("bank", Some(empty.clone()))), OK);
    assert_eq!(m.change(BEN, vec![], topic("bank", Some(empty.clone()))), Err(Why::Door));
    assert_eq!(m.change(ANN, vec![], topic("bank", Some(runs.clone()))), Err(Why::Door));
    assert_eq!(m.change(OWNER, vec![], topic("bank", Some(runs.clone()))), OK);
    m.put(topic("bank", Some(runs.clone())));
    // What was only bound begins later, and no history goes back into the one above
    let own = Topic { own: true, ..runs.clone() };
    assert_eq!(m.change(OWNER, vec![], topic("bank", Some(own.clone()))), OK);
    m.put(topic("bank", Some(own)));
    assert_eq!(m.change(OWNER, vec![], topic("bank", Some(runs.clone()))), Err(Why::Rule));
    m.put(rule("bank/vault", vec![plain(7, 1 << WRITE, vec![agree(VOTERS, 2)])]));
    assert_eq!(m.change(OWNER, vec![], topic("bank", None)), Ok(vec![7]));
    assert_eq!(m.agreed(OWNER, &[7], topic("bank", None)), OK);
}

#[test]
fn who_votes_is_the_voters_to_say() {
    let mut m = page();
    m.put(rule("bank", vec![plain(7, 1 << WRITE, vec![agree(VOTERS, 2)])]));
    m.put(to(vec![(person(ANN), has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)])), (person(ADMIN), has(&[(VOTERS, NEVER)], vec![gives(LETS, "/", NEVER)]))]));
    let into = to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(OWNER, vec![], into.clone()), Ok(vec![7]));
    assert_eq!(m.agreed(OWNER, &[7], into.clone()), OK);
    let out = to(vec![(person(ANN), has(&[], vec![gives(EDIT, "/", NEVER)]))]);
    assert_eq!(m.change(OWNER, vec![], out.clone()), Ok(vec![7]));
    assert_eq!(m.agreed(OWNER, &[7], out), OK);
    // The rule itself, too
    assert_eq!(m.change(OWNER, vec![], rule("bank", vec![])), Ok(vec![7]));
    assert_eq!(m.agreed(OWNER, &[7], rule("bank", vec![])), OK);
    // That two sign one entry says nothing here: whoever counts them says that the rule is met
    let along = Change { along: vec![[ANN; 32]], ..asked(ADMIN, &[], into) };
    assert_eq!(said(gained(&m, &along)), Ok(vec![7]));
}

#[test]
fn the_kept_rows_say_who_reads() {
    let mut m = page();
    m.put(to(vec![(Who::Set(GUESTS), has(&[], vec![gives(1, "shop", NEVER)])), (person(5), has(&[(GUESTS, 2000)], vec![])), (key(5), acts(5))]));
    m.put(rule("shop/till", vec![plain(1, ALL, vec![Way::Here, Way::Above])]));
    let who = |m: &Map, at: &str| {
        let mut all = index::holders(&Side::new(m, None), READ, at.as_bytes(), NOW);
        all.sort();
        all
    };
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
    let two = |at: &str, set| rule(at, vec![plain(7, 1 << GOVERN, vec![agree(set, 2)])]);
    m.put(to(vec![(person(ANN), has(&[(VOTERS, NEVER), (GUESTS, NEVER)], vec![gives(ALL, "/", NEVER)])), (person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)]))]));
    assert_eq!(m.change(OWNER, vec![], two("/", GUESTS)), Err(Why::Few));
    assert_eq!(m.change(OWNER, vec![], two("/", VOTERS)), OK);
    // Anywhere else those above can name others
    assert_eq!(m.change(OWNER, vec![], two("bank", GUESTS)), OK);
    // Where two could never agree before, nothing that somebody loses is held up by it
    let quiet = to(vec![(person(BEN), has(&[], vec![]))]);
    let mut never = page();
    never.put(two("/", GUESTS));
    assert_eq!(never.change(OWNER, vec![], quiet.clone()), OK);
    never.put(to(vec![(person(ANN), has(&[(GUESTS, NEVER)], vec![gives(EDIT, "/", NEVER)])), (person(BEN), has(&[(GUESTS, NEVER)], vec![gives(1, "/", NEVER)]))]));
    assert_eq!(never.agreed(OWNER, &[7], quiet), Err(Why::Few));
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
    m.put(to(vec![(key(30), Row { flags: KEYRING | JOINED, whose: Some([100 + OWNER; 32]), ..has(&[(GOVERNORS, NEVER)], vec![gives(ALL, "/", NEVER)]) })]));
    m.join(GOVERNORS, &[OWNER]);
    let two = |m: &Map| m.change(OWNER, vec![], rule("/", vec![plain(7, 1 << GOVERN, vec![agree(GOVERNORS, 2)])]));
    assert_eq!(two(&m), Err(Why::Few));
    m.join(GOVERNORS, &[ANN]);
    assert_eq!(two(&m), OK);
}

/// A keyring counts as its person, so its person takes it back though several have to agree. Nobody else takes away alone what it governs by.
#[test]
fn a_person_takes_back_their_own_keyring_under_a_quorum() {
    let ring = |words, flags| Row { flags, whose: Some([100 + OWNER; 32]), ..has(&[(GOVERNORS, NEVER)], vec![gives(words, "/", NEVER)]) };
    // Two have to agree: on governing itself, or on something that the keyring hasn't got
    for (gated, words) in [(GOVERN, ALL), (MODERATE, 1 << READ | 1 << GOVERN)] {
        let mut m = page();
        m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), ring(words, KEYRING | JOINED))]));
        m.join(GOVERNORS, &[OWNER, ANN]);
        m.put(rule("/", vec![plain(7, 1 << gated, vec![agree(GOVERNORS, 2)])]));
        let gone = || to(vec![(key(30), ring(words, KEYRING | JOINED | GONE))]);
        assert_eq!(m.change(OWNER, vec![], gone()), OK);
        // (the owner counts without it, so it takes their vote only where it governs)
        assert_eq!(m.change(ANN, vec![], gone()), if gated == GOVERN { Ok(vec![7]) } else { OK });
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
    m.join(GOVERNORS, &[OWNER, ANN]);
    m.put(rule("/", vec![plain(7, 1 << GOVERN, vec![agree(GOVERNORS, 2)])]));
    let new = |words| to(vec![(key(31), ring(words, KEYRING | JOINED))]);
    for by in [30, OWNER] {
        assert_eq!(m.change(by, vec![], new(ALL)), Ok(vec![7]));
        assert_eq!(m.change(by, vec![], new(LETS)), OK);
    }
    assert_eq!(m.change(30, vec![], to(vec![(key(30), ring(ALL, KEYRING | JOINED | GONE))])), OK);
}

/// An organization in a set within the set that gets something: neither half alone opens the page.
#[test]
fn a_rule_about_every_organization_finds_it_inside_other_sets() {
    let (org, inner, any) = (40, 41, 42);
    let mut m = page();
    m.put(to(vec![(Who::Set(org), Row { flags: ORG, ..has(&[(inner, NEVER)], vec![]) }), (Who::Set(inner), has(&[], vec![])), (Who::Set(ORGS), has(&[(any, NEVER)], vec![]))]));
    m.put(rule("/", vec![Rule { to: any, ..plain(7, 1 << ADMIT, vec![agree(GOVERNORS, 2)]) }]));
    let reads = |set: u32| to(vec![(Who::Set(set), has(&[], vec![gives(1, "/", NEVER)]))]);
    assert_eq!(m.change(ADMIN, vec![], reads(inner)), Ok(vec![7]));
    assert_eq!(m.change(ADMIN, vec![], reads(GUESTS)), OK);
    m.put(reads(GUESTS));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(Who::Set(inner), has(&[(GUESTS, NEVER)], vec![]))])), Ok(vec![7]));
}

/// An owner's new device writes below a cut before anybody confirmed it, and still governs nothing.
#[test]
fn a_key_to_be_confirmed_is_on_its_persons_side_of_a_cut() {
    let mut m = page();
    m.put(rule("vault", vec![cut(1)]));
    m.put(to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) }), (key(31), acts(ANN))]));
    assert_eq!(m.until(key(30), WRITE, "vault/x"), NEVER);
    assert_eq!(m.until(key(30), GOVERN, "vault/x"), NOT_HELD);
    assert_eq!(m.until(key(31), WRITE, "vault/x"), NOT_HELD);
}

fn asks(k: u8, who: u8) -> Vec<Fact> {
    vec![Fact::Asked { key: [k; 32], person: [100 + who; 32] }]
}
fn comes_in(ways: Vec<Way>) -> Edits {
    rule("/", vec![only(7, 1 << ENTER, ways)])
}

/// A key that says it is the owner's. Where each one is approved, letting it in says that this is so.
#[test]
fn who_approves_a_key_has_what_its_person_has() {
    let admits = agree(GOVERNORS, 2);
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(ALL & !UNCONFIRMED_LACKS | 1 << ADMIT, "/", NEVER)]))]));
    m.put(comes_in(vec![admits.clone()]));
    let new = to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) })]);
    assert_eq!(m.change(ADMIN, asks(30, OWNER), new.clone()), Err(Why::Gives));
    assert_eq!(m.change(OWNER, asks(30, OWNER), new.clone()), Ok(vec![7]));
    assert_eq!(said(gained(&m, &Change { facts: asks(30, OWNER), ..asked(OWNER, &[7], new.clone()) })), OK);
    // Where a sign-in is enough the page has the service's word, and the key still governs nothing
    m.put(comes_in(vec![Way::Named, admits]));
    assert_eq!(m.change(ADMIN, asks(30, OWNER), new.clone()), OK);
    // Also where its person has all there is, words of apps too, which who lets it in hasn't
    m.put(to(vec![(person(OWNER), has(&[], vec![Power { all: true, ..gives(0, "/", NEVER) }]))]));
    assert_eq!(m.change(ADMIN, asks(30, OWNER), new), OK);
}

/// Whoever is put into a group gets what it has further down, and that takes the same vote as if it were given to them.
#[test]
fn who_comes_into_a_group_gets_what_it_has_below() {
    let mut m = page();
    m.put(rule("/", vec![only(7, 1 << MODERATE, vec![agree(GOVERNORS, 2)])]));
    let ben = |sets: &[(u32, i64)]| to(vec![(person(BEN), has(sets, vec![gives(1, "/", NEVER)]))]);
    let has_there = |words: u32| to(vec![(Who::Set(GUESTS), has(&[], vec![gives(words, "g", NEVER)]))]);
    m.put(has_there(EDIT));
    assert_eq!(m.change(OWNER, vec![], ben(&[(GUESTS, NEVER)])), OK);
    m.put(has_there(1 << READ | 1 << MODERATE));
    assert_eq!(m.change(OWNER, vec![], ben(&[(GUESTS, NEVER)])), Ok(vec![7]));
    m.put(ben(&[(GUESTS, NEVER)]));
    assert_eq!(m.change(OWNER, vec![], ben(&[])), Ok(vec![7]));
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
    let (org, staff, accounts) = (40, 41, 42);
    let mut m = page();
    m.put(rule("/", vec![Rule { to: staff, ..plain(7, 1 << ADMIT, vec![agree(GOVERNORS, 2)]) }]));
    m.put(to(vec![(Who::Set(org), Row { flags: ORG, ..has(&[(staff, NEVER)], vec![]) })]));
    let reads = |set: u32| to(vec![(Who::Set(set), has(&[], vec![gives(1, "/", NEVER)]))]);
    for all in [staff, SIGNED_IN, ANYONE] {
        assert_eq!(m.change(ADMIN, vec![], reads(all)), Ok(vec![7]));
    }
    // So it is by a list that whoever signs in fills, and by making them fill one that has it
    let mut filled = m.clone();
    filled.put(m.put_into(accounts, Who::Set(SIGNED_IN)));
    assert_eq!(filled.change(ADMIN, vec![], reads(accounts)), Ok(vec![7]));
    filled = m.clone();
    filled.put(reads(accounts));
    assert_eq!(filled.change(ADMIN, vec![], filled.put_into(accounts, Who::Set(SIGNED_IN))), Ok(vec![7]));
    assert_eq!(m.change(ADMIN, vec![], reads(TEAM)), OK);
    // It has that already when everybody does
    m.put(reads(ANYONE));
    assert_eq!(m.change(ADMIN, vec![], reads(staff)), OK);
}

/// A rule about a list that whoever signs in fills is about all who sign in: by that list or another, on the page or anywhere else.
#[test]
fn a_rule_about_all_who_sign_in_holds_for_every_list_of_them() {
    let (accounts, other) = (40, 41);
    let mut m = page();
    m.put(to(vec![(Who::Set(SIGNED_IN), has(&[(accounts, NEVER), (other, NEVER)], vec![]))]));
    m.put(rule("/", vec![Rule { to: accounts, ..plain(7, 1 << ADMIT, vec![agree(GOVERNORS, 2)]) }]));
    let reads = |set: u32, at: &str| to(vec![(Who::Set(set), has(&[], vec![gives(1, at, NEVER)]))]);
    for (set, at) in [(accounts, "/"), (accounts, "shop"), (other, "/"), (ANYONE, "/")] {
        assert_eq!(m.change(ADMIN, vec![], reads(set, at)), Ok(vec![7]), "{set} {at}");
    }
    assert_eq!(m.change(ADMIN, vec![], reads(GUESTS, "/")), OK);
    // Nobody is meant by name for having signed in, or it would be about everybody
    assert_eq!(m.change(ADMIN, vec![], dan(1, "/")), OK);
    // Also where a rule goes that kept it from them
    m.put(reads(other, "/"));
    m.put(rule("shop", vec![only(3, 1 << READ, vec![Way::Here, Way::Above])]));
    assert_eq!(m.change(OWNER, vec![], rule("shop", vec![])), Ok(vec![7]));
}

/// A rule about a list that an organization fills means whoever is in it, by name too. If all organizations fill it, or whoever takes an invitation, it means their sets, and nobody by name.
#[test]
fn a_rule_means_whoever_fills_its_list() {
    let (list, org, invitation) = (40, 41, 43);
    for (from, by_name, signs_in) in [(org, Ok(vec![7]), Ok(vec![7])), (ORGS, OK, Ok(vec![7])), (INVITED, OK, OK)] {
        let mut m = page();
        m.put(to(vec![
            (Who::Set(org), Row { flags: ORG, ..Row::default() }), (Who::Set(invitation), Row { flags: INVITATION, ..Row::default() }),
            (key(33), acts(33)), (person(33), has(&[(org, NEVER), (invitation, NEVER)], vec![])),
        ]));
        m.put(m.put_into(list, Who::Set(from)));
        m.put(rule("/", vec![Rule { to: list, ..plain(7, 1 << ADMIT, vec![agree(GOVERNORS, 2)]) }]));
        let reads = |who: Who| m.change(ADMIN, vec![], with(&m, 9, who, gives(1, "/", NEVER)));
        assert_eq!([reads(Who::Set(list)), reads(person(33)), reads(Who::Set(SIGNED_IN)), reads(Who::Set(GUESTS))], [Ok(vec![7]), by_name, signs_in, OK], "{from}");
    }
}

/// What fills a list is in it like anybody: whoever it takes in has what the list has, for as long. So to let it fill the list takes what it takes to give them that.
#[test]
fn whoever_fills_a_list_has_what_it_has() {
    let (list, org, invitation) = (40, 41, 43);
    let mut m = page();
    m.put(to(vec![
        (Who::Set(org), Row { flags: ORG, ..Row::default() }), (Who::Set(invitation), Row { flags: INVITATION, ..Row::default() }),
        (key(33), acts(33)), (person(33), has(&[(org, 5000), (invitation, 6000)], vec![])),
    ]));
    for (from, until) in [(SIGNED_IN, NEVER), (org, 5000), (ORGS, 5000), (INVITED, 6000)] {
        let has_list = |words: u32| to(vec![(Who::Set(list), has(&[], vec![gives(words, "g", NEVER)]))]);
        let mut m = m.clone();
        m.put(has_list(LETS | 1 << GOVERN));
        assert_eq!(m.change(ADMIN, vec![], m.put_into(list, Who::Set(from))), Err(Why::Gives), "{from}");
        m.put(has_list(LETS));
        assert_eq!([BEN, ADMIN].map(|by| m.change(by, vec![], m.put_into(list, Who::Set(from)))), [Err(Why::Door), OK], "{from}");
        assert_eq!(m.until(key(33), WRITE, "g"), NOT_HELD);
        m.put(m.put_into(list, Who::Set(from)));
        assert_eq!([m.until(key(33), WRITE, "g/x"), m.until(key(33), WRITE, "/")], [until, NOT_HELD], "{from}");
        // It is told by the name of the list, and what fills it has none
        let all = index::holders(&Side::new(&m, None), WRITE, b"g", NOW);
        assert_eq!(all.iter().filter(|(who, _)| matches!(who, Who::Set(_))).collect::<Vec<_>>(), vec![&(Who::Set(list), NEVER)], "{from}");
        // It is lent to like any other list, whoever fills it
        let loan = |set: u32| m.change(OWNER, vec![], with(&m, 9, Who::Set(set), lends(person(OWNER), None, gives(EDIT, "g", NEVER))));
        assert_eq!([loan(list), loan(TEAM)], [OK, OK], "{from}");
    }
}

/// An organization of which nobody was here yet: whoever signs in and is shown to be in it has what all organizations have, and the entry says nothing else of it.
#[test]
fn the_first_of_an_organization_has_what_all_have() {
    let (list, org) = (40, 41);
    let mut m = page();
    m.put(to(vec![(Who::Set(ORGS), has(&[(list, NEVER)], vec![])), (Who::Set(list), has(&[], vec![gives(EDIT, "/", NEVER)]))]));
    let comes = |new: Row| {
        let boss = Row { inside: vec![(ROOT.to_vec(), NO_TIE)], ..has(&[(org, NEVER)], vec![]) };
        to(vec![(Who::Set(org), new), (key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(33) }), (person(33), boss)])
    };
    let named = || Row { flags: ORG, ..Row::default() };
    let (signs_in, shows) = (Fact::Vouched { key: [30; 32], person: [133; 32] }, Fact::Shown { who: person(33), set: org });
    // (also where only those come in who were given `read`)
    for door in [rule("/", vec![]), comes_in(vec![Way::Named])] {
        m.put(door);
        assert_eq!(m.change(30, vec![signs_in.clone(), shows.clone()], comes(named())), OK);
        assert_ne!(m.change(30, vec![signs_in.clone()], comes(named())), OK);
        assert_ne!(m.change(30, vec![signs_in.clone(), shows.clone()], comes(Row { flags: ORG, ..has(&[(TEAM, NEVER)], vec![]) })), OK);
    }
}

/// A group may hold people and groups: they are one body, in which each person counts once.
#[test]
fn whoever_is_in_a_group_twice_is_counted_once() {
    let quorum = |w: Word| rule("/", vec![only(7, 1 << w, vec![agree(GOVERNORS, 2)])]);
    let is_in = |n: u8, sets: &[u32], may: u32| to(vec![(person(n), has(&sets.iter().map(|s| (*s, NEVER)).collect::<Vec<_>>(), vec![gives(may, "/", NEVER)]))]);
    let mut body = page();
    body.put(to(vec![(Who::Set(VOTERS), has(&[(GOVERNORS, NEVER)], vec![]))]));
    body.join(GOVERNORS, &[OWNER]);
    // The owner is in it, and Ann by a group: two. An owner who is in both is one
    let (mut two, mut one) = (body.clone(), body);
    two.put(is_in(ANN, &[VOTERS], EDIT));
    one.put(is_in(OWNER, &[GOVERNORS, VOTERS], ALL));
    assert_eq!([two.change(OWNER, vec![], quorum(GOVERN)), one.change(OWNER, vec![], quorum(GOVERN))], [OK, Err(Why::Few)]);
    // So whoever is one of them already gets no voice by being in it once more, and loses none
    two.put(quorum(MODERATE));
    assert_eq!(two.change(OWNER, vec![], is_in(ANN, &[VOTERS, GOVERNORS], EDIT)), OK);
    assert_eq!(two.change(OWNER, vec![], is_in(BEN, &[GOVERNORS], 1)), Ok(vec![7]));
    two.put(is_in(ANN, &[VOTERS, GOVERNORS], EDIT));
    assert_eq!(two.change(OWNER, vec![], is_in(ANN, &[VOTERS], EDIT)), OK);
    assert_eq!(two.change(OWNER, vec![], is_in(ANN, &[GOVERNORS], EDIT)), OK);
    assert_eq!(two.change(OWNER, vec![], is_in(ANN, &[], EDIT)), Ok(vec![7]));
}

/// Who may stop what was agreed, or votes once the voters are gone, is the rule's to say like who votes now. Nobody counts for it.
#[test]
fn nobody_fills_a_group_that_a_rule_guards() {
    let mut m = page();
    let guards = |w: Word, need: u16| rule("/", vec![only(7, 1 << w, vec![of_these(need, vec![GOVERNORS], vec![GUESTS, 40])])]);
    m.join(GOVERNORS, &[OWNER]);
    m.put(guards(MODERATE, 2));
    let into = |n: u8, set: u32| to(vec![(person(n), has(&[(set, NEVER)], vec![gives(1, "/", NEVER)]))]);
    assert_eq!([m.change(ADMIN, vec![], into(BEN, GUESTS)), m.agreed(ADMIN, &[7], into(BEN, GUESTS))], [Ok(vec![7]), OK]);
    assert_eq!(m.change(ADMIN, vec![], into(BEN, VOTERS)), OK);
    // The other group that it guards too, and by a group within the group
    assert_eq!(m.change(ADMIN, vec![], into(BEN, 40)), Ok(vec![7]));
    let mut within = m.clone();
    within.put(to(vec![(Who::Set(TEAM), has(&[(GUESTS, NEVER)], vec![gives(EDIT, "/", NEVER)]))]));
    assert_eq!(within.change(ADMIN, vec![], into(BEN, TEAM)), Ok(vec![7]));
    // Out again, but for whoever leaves
    m.put(into(BEN, GUESTS));
    m.put(to(vec![(person(ADMIN), has(&[(GUESTS, NEVER)], vec![gives(LETS, "/", NEVER)]))]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(BEN), has(&[], vec![gives(1, "/", NEVER)]))])), Ok(vec![7]));
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER)]))])), OK);
    // They are none of the two who have to be there
    assert_eq!([m.change(OWNER, vec![], guards(GOVERN, 1)), m.change(OWNER, vec![], guards(GOVERN, 2))], [Ok(vec![7]), Err(Why::Few)]);
}

/// Whoever says whose a key is can be any person, and so have the voice of one. They can't be a key that isn't theirs.
#[test]
fn who_vouches_is_asked_for_where_people_count_and_not_where_keys_do() {
    let counts = |counted: Vec<u32>, guarded: Vec<u32>| rule("/", vec![only(7, 1 << MODERATE, vec![of_these(1, counted, guarded)])]);
    let named = |n: u8, set: u32| to(vec![(key(n), Row { flags: JOINED, ..has(&[(set, NEVER)], vec![]) })]);
    let vouches = |m: &Map| m.change(OWNER, vec![], to(vec![(person(BEN), has(&[], vec![gives(1 | 1 << VOUCH, "/", NEVER)]))]));
    let (voters, guests) = (|| vec![VOTERS], || vec![GUESTS]);
    let mut keys = page();
    keys.put([named(30, VOTERS), named(31, GUESTS), named(32, 41)].into_iter().flatten().collect());
    keys.put(counts(voters(), guests()));
    assert_eq!(vouches(&keys), OK);
    // One person, a group or everybody among them, whether they count or are guarded
    for set in [VOTERS, GUESTS] {
        for (who, may) in [(person(ANN), vec![gives(EDIT, "/", NEVER)]), (Who::Set(TEAM), vec![gives(EDIT, "/", NEVER)]), (Who::Set(ANYONE), vec![])] {
            let mut m = keys.clone();
            m.put(to(vec![(who.clone(), has(&[(set, NEVER)], may))]));
            assert_eq!(vouches(&m), Ok(vec![7]), "{who:?} in {set}");
        }
    }
    // Or the members, all there are, or a list whose people a sign-in service names
    keys.put(to(vec![(Who::Set(40), Row { flags: ORG, ..has(&[(41, NEVER)], vec![]) }), (Who::Set(SIGNED_IN), has(&[(42, NEVER)], vec![]))]));
    for other in [MEMBERS, ANYONE, 41, 42] {
        for (counted, guarded) in [(vec![VOTERS, other], guests()), (voters(), vec![GUESTS, other])] {
            let mut m = keys.clone();
            m.put(counts(counted, guarded));
            assert_eq!(vouches(&m), Ok(vec![7]), "{other}");
        }
    }
}

/// Whoever answers for an agent says so themselves, and nobody does who is banned.
#[test]
fn nobody_answers_for_an_agent_but_who_says_so() {
    let mut m = page();
    let new = |boss: u8| to(agent(50, boss, has(&[], vec![])));
    assert_eq!([m.change(ANN, vec![], new(ANN)), m.change(OWNER, vec![], new(ANN)), m.change(ANN, vec![], new(OWNER))], [OK, Err(Why::Theirs), Err(Why::Theirs)]);
    let mut out = m.clone();
    out.put(to(vec![(person(ANN), Row { flags: BANNED, ..has(&[], vec![gives(EDIT, "/", NEVER)]) })]));
    assert_eq!(out.change(ANN, vec![], new(ANN)), Err(Why::Theirs));
    // Another person takes it over only where they were asked to
    m.put(new(ANN));
    let over = || to(vec![(person(50), Row { flags: AGENT, whose: Some([100 + ADMIN; 32]), inside: vec![(ROOT.to_vec(), NO_TIE)], ..Row::default() })]);
    let yes = |n: u8| vec![Fact::Answers { agent: [150; 32], person: [100 + n; 32] }];
    assert_eq!([m.change(ADMIN, vec![], over()), m.change(ANN, vec![], over()), m.change(OWNER, yes(ADMIN), over())], [Err(Why::Theirs), Err(Why::Theirs), Err(Why::Theirs)]);
    assert_eq!(m.change(ADMIN, yes(ADMIN), over()), OK);
    // Nobody makes another key that agent's, but for whoever answers for it and its own key
    let rekeyed = || to(vec![(key(50), Row { flags: GONE, ..Row::default() }), (key(51), acts(50))]);
    assert_eq!([m.change(ANN, vec![], rekeyed()), m.change(50, vec![], rekeyed()), m.change(OWNER, vec![], rekeyed())], [OK, OK, Err(Why::Theirs)]);
    // The agent's key gets nobody else's rights by becoming theirs
    assert_eq!(m.change(50, vec![], to(vec![(key(50), acts(OWNER))])), Err(Why::Theirs));
}

/// Whoever begins one of many topics goes by what is said for all of them; to say who orders it is the owner's.
#[test]
fn a_topic_that_says_things_itself_is_begun_by_who_governs() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << INTRODUCE, "/", NEVER)]))]));
    let begins = |sets: bool| Edits::from([([&[TOPIC], &b"game/8"[..]].concat(), Some(Topic { own: true, sets, ..Topic::default() }.write()))]);
    let governed = || begins(false).into_iter().chain(rule("game/8", vec![cut(1)])).collect();
    assert_eq!(m.change(ANN, vec![], begins(false)), OK);
    assert_eq!([m.change(ANN, vec![], begins(true)), m.change(ANN, vec![], governed())], [Err(Why::Door), Err(Why::Door)]);
    assert_eq!([m.change(OWNER, vec![], begins(true)), m.change(OWNER, vec![], governed())], [OK, OK]);
}

/// Keys that are named as those who agree, and were never let in, can agree on nothing.
#[test]
fn only_who_is_here_can_agree() {
    let mut m = page();
    let vote = rule("/", vec![plain(7, 1 << GOVERN, vec![agree(VOTERS, 2)])]);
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
    m.put(comes_in(vec![Way::Here]));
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
    m.put(rule("/", vec![plain(7, 1 << GOVERN, vec![agree(VOTERS, 2)])]));
    let sure = to(vec![(key(30), acts(ANN))]);
    assert_eq!(m.change(OWNER, vec![], sure.clone()), OK);
    assert_eq!(m.change(ADMIN, vec![], sure), Err(Why::Gives));
    assert_eq!(m.change(OWNER, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(ALL, "/", NEVER)]))])), Ok(vec![7]));
}

/// With a seal on what is given nobody can take it back: whoever could seal alone would keep an owner, or a thief, in for good.
#[test]
fn who_seals_has_all_that_it_freezes() {
    let mut m = page();
    let seal = rule("/", vec![plain(1, 1 << ADMIT, vec![])]);
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT | 1 << SEAL, "/", NEVER)]))]));
    assert_eq!(m.change(ANN, vec![], seal.clone()), Err(Why::Takes));
    assert_eq!(m.change(OWNER, vec![], seal), OK);
}

/// `govern` beside `write` in one power takes both over a cut; from two they stay above it.
#[test]
fn a_cut_is_passed_by_what_is_given_with_the_word_that_governs() {
    let mut m = page();
    m.put(rule("vault", vec![cut(1)]));
    m.put(to(vec![
        (person(ANN), has(&[(TEAM, NEVER)], vec![gives(1 << GOVERN, "/", NEVER)])), (person(BEN), has(&[(GUESTS, NEVER)], vec![])),
        (Who::Set(GUESTS), has(&[], vec![gives(EDIT, "/", NEVER), gives(EDIT | 1 << GOVERN, "/", NOW + 50)])),
    ]));
    assert_eq!([m.until(person(ANN), WRITE, "vault/x"), m.until(person(BEN), WRITE, "vault/x")], [NOT_HELD, NOW + 50]);
    // So whoever makes the team govern gives it more than that one word
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER), gives(1 << GOVERN, "/", NEVER)]))]));
    let governs = |together: u32| to(vec![(Who::Set(TEAM), has(&[], vec![gives(EDIT, "/", NEVER), gives(together | 1 << GOVERN, "/", NEVER)]))]);
    assert_eq!([m.change(ADMIN, vec![], governs(0)), m.change(ADMIN, vec![], governs(EDIT))], [OK, Err(Why::Gives)]);
    assert_eq!(m.change(OWNER, vec![], governs(EDIT)), OK);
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

/// Somebody whose own rights end lends them without saying so: they end with theirs. To give them for longer than they have them is no one's.
#[test]
fn what_is_lent_ends_with_what_its_person_has() {
    let mut m = page();
    m.put(to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", 5000)]))]));
    m.put(to(agent(50, ADMIN, has(&[], vec![]))));
    let loan = |p: Power| with(&m, 9, person(50), p);
    assert_eq!(m.change(ADMIN, vec![], loan(lends(person(ADMIN), None, gives(LETS, "/", NEVER)))), OK);
    assert_eq!(m.change(ADMIN, vec![], loan(gives(EDIT, "/", NEVER))), Err(Why::Gives));
    let mut after = m.clone();
    after.put(loan(lends(person(ADMIN), None, gives(LETS, "/", NEVER))));
    assert_eq!([after.until(key(50), READ, "shop"), after.until(key(50), GOVERN, "/")], [5000, NOT_HELD]);
    // Nobody lends for somebody else, nor what they haven't got
    assert_eq!(m.change(OWNER, vec![], loan(lends(person(ADMIN), None, gives(EDIT, "/", NEVER)))), Err(Why::Theirs));
    assert_eq!(m.change(ADMIN, vec![], loan(lends(person(ADMIN), None, gives(EDIT | 1 << GOVERN, "/", NEVER)))), Err(Why::Gives));
}

/// Whoever was let in has a voice where a rule names them, whatever they may read.
#[test]
fn who_can_not_read_can_agree() {
    let mut m = page();
    let (reads, only_writes) = (has(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)]), has(&[(VOTERS, NEVER)], vec![gives(1 << WRITE, "/", NEVER)]));
    m.put(to(vec![(person(ANN), reads.clone()), (person(BEN), reads)]));
    m.put(rule("/", vec![plain(7, 1 << GOVERN, vec![agree(VOTERS, 2)])]));
    // It takes no voice, and leaves as many as before
    assert_eq!(m.change(OWNER, vec![], to(vec![(person(ANN), only_writes)])), OK);
    // So naming somebody takes the vote, and letting them read later doesn't
    let dan = |may: u32| to(vec![(person(33), has(&[(VOTERS, NEVER)], if may == 0 { vec![] } else { vec![gives(may, "/", NEVER)] }))]);
    assert_eq!(m.change(OWNER, vec![], dan(0)), Ok(vec![7]));
    m.put(dan(0));
    assert_eq!(m.change(OWNER, vec![], dan(1)), OK);
}

/// A group that leaves those who vote takes the voices of all in it along. What it has is none of its voices.
#[test]
fn a_group_takes_the_voices_of_its_voters_along() {
    let mut m = page();
    let both = || has(&[(TEAM, NEVER)], vec![]);
    let team = |sets: &[(u32, i64)], may: Vec<Power>| to(vec![(Who::Set(TEAM), has(sets, may))]);
    m.put(to(vec![(person(ANN), both()), (person(BEN), both())]));
    m.put(team(&[(VOTERS, NEVER)], vec![gives(EDIT, "/", NEVER)]));
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(VOTERS, 2)])]));
    for less in [vec![], vec![(VOTERS, NOW + 9)]] {
        assert_eq!(m.change(OWNER, vec![], team(&less, vec![gives(EDIT, "/", NEVER)])), Ok(vec![7]));
    }
    for less in [vec![], vec![gives(EDIT, "/", NOW + 9)], vec![gives(1, "/", NEVER)], vec![gives(1 << WRITE, "/", NEVER)]] {
        assert_eq!(m.change(OWNER, vec![], team(&[(VOTERS, NEVER)], less)), OK);
    }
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

/// A device that an agent makes is its person's by name alone, and for that it has to have been lent `device` for good.
#[test]
fn a_device_made_by_a_loan_has_what_the_loan_gives() {
    let mut m = page();
    m.put(to(agent(50, ANN, has(&[], vec![]))));
    let device = |n: u8| to(vec![(key(60), Row { flags: DEPUTY | JOINED, whose: Some([100 + n; 32]), ..Row::default() })]);
    assert_eq!(m.change(50, vec![], device(ANN)), Err(Why::Theirs));
    let lent = || lends(person(ANN), None, gives(1 << READ | 1 << DEVICE, "/", NEVER));
    for less in [tied(lent()), Power { lends: 0, ..lent() }] {
        let mut m = m.clone();
        m.put(with(&m, 9, person(50), less));
        assert_eq!(m.change(50, vec![], device(ANN)), Err(Why::Theirs));
    }
    m.put(with(&m, 9, person(50), lent()));
    assert_eq!([m.change(50, vec![], device(ANN)), m.change(50, vec![], device(OWNER)), m.change(ADMIN, vec![], device(ANN))], [OK, Err(Why::Theirs), Err(Why::Theirs)]);
    m.put(device(ANN));
    assert_eq!(m.until(key(60), READ, "/"), NOT_HELD);
    m.put(with(&m, 8, key(60), lends(person(50), None, gives(1 << READ, "/", NEVER))));
    assert_eq!([m.until(key(60), READ, "/"), m.until(key(60), WRITE, "/"), m.until(key(60), DEVICE, "/")], [NEVER, NOT_HELD, NOT_HELD]);
    // Of a vote it is nobody
    assert_eq!(speaks(&m, "/", &governs_by(of_set(1, MEMBERS)), 60, false), None);
    // The person, and the agent that made it, take it away
    let gone = || to(vec![(key(60), Row { flags: GONE, ..Row::default() })]);
    assert_eq!([m.change(ANN, vec![], gone()), m.change(50, vec![], gone()), m.change(BEN, vec![], gone())], [OK, OK, Err(Why::Door)]);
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
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(VOTERS, 1)])]));
    assert_eq!(m.change(OWNER, vec![], to(vec![(key(BEN), acts(ANN))])), Ok(vec![7]));
    // Whoever votes may leave
    assert_eq!(m.change(ANN, vec![], to(vec![(person(ANN), Row { flags: GONE, ..Row::default() })])), OK);
}

/// Holding people back at the door is for whoever lets them in, with the vote that this takes.
#[test]
fn who_lets_in_shuts_the_door() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(1 << GOVERN, "/", NEVER)]))]));
    let shuts = || vec![only(8, 1 << ENTER, vec![Way::Named])];
    assert_eq!([m.change(ANN, vec![], rule("/", shuts())), m.change(ADMIN, vec![], rule("/", shuts()))], [Err(Why::Door), OK]);
    m.put(to(vec![(person(BEN), has(&[(VOTERS, NEVER)], vec![gives(1, "/", NEVER)])), (person(ADMIN), has(&[(VOTERS, NEVER)], vec![gives(LETS, "/", NEVER)]))]));
    let vote = plain(7, 1 << ADMIT, vec![agree(VOTERS, 2)]);
    m.put(rule("/", vec![vote.clone()]));
    let both = rule("/", [vec![vote], shuts()].concat());
    assert_eq!([m.change(ADMIN, vec![], both.clone()), m.agreed(ADMIN, &[7], both)], [Ok(vec![7]), OK]);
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
    assert_eq!([m.change(OWNER, vec![], goes(([40; 32], 900))), m.change(OWNER, vec![], goes(([44; 32], 500)))], [Err(Why::Theirs), Err(Why::Theirs)]);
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
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(VOTERS, 2)])]));
    let hers = to(vec![(key(30), acts(ANN))]);
    assert_eq!([m.change(OWNER, vec![], hers.clone()), m.agreed(OWNER, &[7], hers)], [Ok(vec![7]), OK]);
    // A voter may stop to be one, and asks nobody
    assert_eq!(m.change(ADMIN, vec![], to(vec![(person(ADMIN), has(&[], vec![gives(LETS, "/", NEVER)]))])), OK);
}

/// A cut keeps nothing back from whoever governs: to lift it takes only what others have above, and for as long as they have it.
#[test]
fn lifting_a_cut_takes_what_it_kept_back() {
    let mut m = page();
    let (team, heads) = (Who::Set(TEAM), Who::Set(40));
    m.put(rule("vault", vec![cut(1)]));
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
    m.put(rule("vault", vec![cut(1)]));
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

/// What a grant at a place takes a vote for, the end of a rule there takes it for too, if somebody gets it by that.
#[test]
fn a_rule_that_ends_gives_nothing_without_the_vote_for_it() {
    let mut m = page();
    m.put([rule("/", vec![only(1, 1 << MODERATE, vec![agree(GOVERNORS, 2)])]), rule("b", vec![cut(2)])].into_iter().flatten().collect());
    let lift = || rule("b", vec![]);
    // Nobody but the owner moderates, and the owner passed the cut
    assert_eq!(m.change(OWNER, vec![], lift()), OK);
    let moderates = |at: &str| to(vec![(person(BEN), has(&[], vec![gives(1, "/", NEVER), gives(1 << MODERATE, at, NEVER)]))]);
    assert_eq!(m.change(OWNER, vec![], moderates("b")), Ok(vec![1]));
    m.put(moderates("/"));
    for instead in [vec![], vec![only(2, 1 << WRITE, vec![Way::Here, Way::Above])]] {
        assert_eq!(m.change(OWNER, vec![], rule("b", instead.clone())), Ok(vec![1]));
        assert_eq!(m.agreed(OWNER, &[1], rule("b", instead)), OK);
    }
    // The page ends its own rule by that rule's vote
    assert_eq!([m.change(OWNER, vec![], rule("/", vec![])), m.agreed(OWNER, &[1], rule("/", vec![]))], [Ok(vec![1]), OK]);
    // A rule that kept nothing of it back ends without that vote
    m.put(rule("b", vec![only(2, 1 << WRITE, vec![Way::Here, Way::Above])]));
    assert_eq!(m.change(OWNER, vec![], lift()), OK);
}
/// What a place that governs itself decides is its own to give, so its vote is enough to end its rule.
#[test]
fn a_place_ends_its_own_rule_by_its_own_vote() {
    let mut m = tenant();
    m.put(rule("/", vec![only(1, 1 << MODERATE, vec![agree(GOVERNORS, 2)])]));
    m.put(dan(1 << MODERATE, "/"));
    assert_eq!([m.change(ANN, vec![], rule("g", vec![])), m.agreed(ANN, &[20], rule("g", vec![]))], [Ok(vec![20]), OK]);
}

/// Of two cuts the upper one still holds when the lower one goes.
#[test]
fn a_cut_below_another_keeps_nothing_back() {
    let mut m = page();
    m.put([rule("a", vec![cut(1)]), rule("a/b", vec![cut(2)])].into_iter().flatten().collect());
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
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(VOTERS, 2)])]));
    let admins = |flags: u16| to(vec![(Who::Set(41), Row { flags, ..has(&[(VOTERS, NEVER)], vec![gives(LETS | 1, "/", NEVER)]) })]);
    let into = to(vec![(person(33), has(&[(41, NEVER)], vec![]))]);
    assert_eq!([m.change(OWNER, vec![], admins(0)), m.change(OWNER, vec![], admins(INVITATION))], [OK, Ok(vec![7])]);
    assert_eq!(m.change(OWNER, vec![], admins(0).into_iter().chain(into.clone()).collect()), Ok(vec![7]));
    // One who governs takes an invitation back that nobody has taken. Whoever came by it is among those who are asked
    let mut invited = m.clone();
    invited.put(admins(INVITATION));
    let back = Edits::from([(Who::Set(41).key(), None)]);
    assert_eq!(invited.change(OWNER, vec![], back.clone()), OK);
    invited.put(into.clone());
    assert_eq!(invited.change(OWNER, vec![], back), Ok(vec![7]));
    m.put(admins(0));
    assert_eq!(m.change(OWNER, vec![], into), Ok(vec![7]));
}

/// Removing somebody from the page is one act: it takes letting people in there, and having all that they lose, also behind a cut.
#[test]
fn who_is_removed_loses_what_they_had_in_the_vault() {
    let mut m = page();
    m.put(rule("vault", vec![cut(1)]));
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
    use crate::may::{given, named, words, Subject};
    let mut s = page();
    // (as the row of a power that isn't anybody's stands beside those that are)
    let mut lay = |p: Power| -> Id {
        let id = id_of(&p.write());
        s.0.insert(Power::key(&id), p.write());
        id
    };
    let shop = lay(gives(EDIT, "shop", 7000));
    let (now, writes) = (lay(gives(EDIT, "shop", NOW)), lay(gives(1 << WRITE, "/", NEVER)));
    let side = Side::new(&s, None);
    let row = |sets: Vec<(u32, i64)>, may: Vec<Id>| Row { sets, may, ..Row::default() };
    // A stranger who shows a seat in the team until 5000, against the same person with nothing
    let shown = side.reach_of(&Subject::As(person(90), row(vec![(TEAM, 5000)], vec![])));
    let bare = side.reach_of(&Subject::Of(person(90)));
    let place = b"/";
    let team: Vec<_> = words(&side, &side.reach(&Who::Set(TEAM)), place, Narrowed::NONE);
    assert!(!team.is_empty());
    for (w, _) in &team {
        assert!(side.until(&shown, *w, place, &Counting::Aside) >= 5000.min(side.until(&bare, *w, place, &Counting::Aside)));
        assert!(side.via(&shown, *w, place, NOW, Narrowed::NONE).iter().any(|c| c.via == TEAM && c.line.until == 5000));
    }
    // One power alone, whoever has it: only what it gives, and only where
    let role = side.reach_of(&Subject::As(person(90), row(vec![], vec![shop])));
    assert_eq!(side.until(&role, WRITE, b"shop/7", &Counting::Aside), 7000);
    let lines: Vec<_> = side.via(&role, WRITE, b"shop/7", NOW, Narrowed::NONE).into_iter().map(|c| (c.via, c.first, c.line.until)).collect();
    assert_eq!(lines, vec![(0, b"shop".to_vec(), 7000)]);
    assert_eq!(side.until(&role, WRITE, b"market", &Counting::Aside), side.until(&bare, WRITE, b"market", &Counting::Aside));
    assert_eq!(given(&side, &role, WRITE, Narrowed::NONE), vec![(b"shop".to_vec(), 7000, b"shop".to_vec())]);
    let only = side.reach_of(&Subject::As(Who::Set(0), row(vec![], vec![shop])));
    assert!(only.sets.is_empty() && only.has.len() == 1);
    // The log names whoever has a power to read or is in the team, for as long as they are, and nobody for being signed in
    let is = |sets, may| named(&side, &row(sets, may), NOW);
    assert!(is(vec![(TEAM, NOW)], vec![]) && is(vec![], vec![now]));
    assert!(!is(vec![(TEAM, NOW - 1)], vec![]) && !is(vec![(SIGNED_IN, NEVER)], vec![]) && !is(vec![], vec![writes]));
    // A list that whoever signs in fills names nobody either, and one that an organization fills does
    let mut filled = page();
    let reads = || has(&[], vec![gives(1, "/", NEVER)]);
    filled.put(to(vec![(Who::Set(SIGNED_IN), has(&[(40, NEVER)], vec![])), (Who::Set(40), reads()), (Who::Set(41), Row { flags: ORG, ..has(&[(42, NEVER)], vec![]) }), (Who::Set(42), reads())]));
    let side = Side::new(&filled, None);
    assert_eq!([SIGNED_IN, 41].map(|set| named(&side, &row(vec![(set, NEVER)], vec![]), NOW)), [false, true]);
}

/// Two govern and decide, and both have to agree. `locked`: also to put a keyring in the place of another.
fn two_of_two(locked: bool) -> Map {
    let mut m = page();
    let both = || vec![agree(GOVERNORS, 2)];
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)])), (key(30), ring_of(OWNER, &owns()))]));
    m.join(GOVERNORS, &[OWNER, ANN]);
    m.put(rule("/", [plain(7, 1 << GOVERN, both())].into_iter().chain(locked.then(|| only(8, 1 << RENEW, both()))).collect()));
    m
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

/// A person puts a keyring of theirs in the place of another alone, unless a rule holds that back: a confirmed device of theirs does, or the old one.
#[test]
fn a_person_renews_their_keyring_alone_where_no_rule_holds_it_back() {
    let m = two_of_two(false);
    let old = ring_of(OWNER, &owns());
    for by in [OWNER, 30] {
        assert_eq!(m.change(by, vec![], renews(30, &old, 31, &old)), OK);
    }
    // With less in it too, which keeps enough who agree
    let less = ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)]));
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &less)), OK);
    let kept = Row { flags: old.flags | KEPT, ..old.clone() };
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &kept)), OK);
    // Locked, it takes the other one too. That is asked of the rule about renewing, and of nothing that the keyring has
    let locked = two_of_two(true);
    for by in [OWNER, 30] {
        assert_eq!(locked.change(by, vec![], renews(30, &old, 31, &old)), Ok(vec![8]));
        assert_eq!(locked.agreed(by, &[8], renews(30, &old, 31, &old)), OK);
    }
    // Where nobody can, the new one is judged like any other
    let mut shut = two_of_two(false);
    shut.put(rule("/", vec![plain(7, 1 << GOVERN, vec![agree(GOVERNORS, 2)]), only(8, 1 << RENEW, vec![])]));
    assert_eq!(shut.change(OWNER, vec![], renews(30, &old, 31, &old)), Ok(vec![7]));
}

/// The nearest changes to a renewal, each refused alone.
#[test]
fn what_is_no_renewal_takes_the_quorum() {
    let mut m = two_of_two(false);
    let old = ring_of(OWNER, &owns());
    let is = |m: &Map, new: Row| m.change(OWNER, vec![], renews(30, &old, 31, &new));
    // More than the old one: a word, for longer, a set it wasn't in (another scope is another set), at another place
    assert_eq!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5000)], vec![gives(ALL, "/", NEVER), gives(1 << MODERATE | 1 << VOUCH, "/", NEVER)]))), Ok(vec![7]));
    assert_ne!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5001)], may_of(&old)))), OK);
    assert_ne!(is(&m, ring_of(OWNER, &has(&[(TEAM, 5000), (VOTERS, NEVER)], may_of(&old)))), OK);
    // A keyring that acts for its person besides, or that made the page
    for flag in [ACTS, FOUNDER, DEPUTY] {
        assert_ne!(is(&m, Row { flags: old.flags | flag, ..old.clone() }), OK, "{flag}");
    }
    // Somebody else's, and nobody's
    assert_ne!(is(&m, ring_of(ANN, &owns())), OK);
    assert_ne!(is(&m, Row { whose: None, ..old.clone() }), OK);
    // An addition: the old one stays; or one goes and two come
    assert_eq!(m.change(OWNER, vec![], to(vec![(key(31), old.clone())])), Ok(vec![7]));
    let mut two = renews(30, &old, 31, &old);
    two.extend(to(vec![(key(32), old.clone())]));
    assert_eq!(m.change(OWNER, vec![], two), Ok(vec![7]));
    // The old one stays, changed: that is an addition too
    let mut narrowed = to(vec![(key(30), ring_of(OWNER, &has(&[], vec![gives(ALL, "/", NEVER)]))), (key(31), old.clone())]);
    assert_ne!(m.change(OWNER, vec![], narrowed.clone()), OK);
    narrowed.remove(&key(31).key());
    assert_eq!(m.change(OWNER, vec![], narrowed), OK);
    // An unconfirmed device of theirs, a key that a loan let in, another person, another keyring of theirs
    m.put(to(vec![
        (key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) }),
        (key(41), Row { flags: DEPUTY | JOINED, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(ALL, "/", NEVER)]) }),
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
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(GOVERNORS, 1)])]));
    assert_eq!(m.change(BEN, vec![], to(vec![(key(30), Row { flags: old.flags | GONE, ..old.clone() })])), OK);
    assert_eq!(m.change(BEN, vec![], renews(30, &old, 31, &old)), Err(Why::Gives));
    assert_eq!(m.change(ANN, vec![], renews(30, &old, 31, &old)), OK);
    // Not for longer than the old one had it
    let ends = ring_of(ANN, &has(&[], vec![gives(LETS, "/", 5000)]));
    m.put(to(vec![(key(30), ends.clone())]));
    let mut two = two_of_two(false);
    two.put(to(vec![(key(30), ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)])))]));
    let was = ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5000)]));
    assert_ne!(two.change(OWNER, vec![], renews(30, &was, 31, &ring_of(OWNER, &has(&[], vec![gives(ALL, "/", 5001)])))), OK);
    assert_eq!(two.change(OWNER, vec![], renews(30, &was, 31, &was)), OK);
}

/// A device nobody confirmed takes back a keyring nobody confirmed, and puts none in its place.
#[test]
fn an_unconfirmed_device_renews_nothing() {
    let mut m = page();
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(GOVERNORS, 1)])]));
    let old = Row { flags: KEYRING | JOINED | UNCONFIRMED, ..ring_of(OWNER, &has(&[], vec![gives(LETS, "/", NEVER)])) };
    m.put(to(vec![(key(30), old.clone()), (key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) })]));
    assert_eq!(m.change(40, vec![], to(vec![(key(30), Row { flags: old.flags | GONE, ..old.clone() })])), OK);
    assert_ne!(m.change(40, vec![], renews(30, &old, 31, &old)), OK);
    assert_eq!(m.change(OWNER, vec![], renews(30, &old, 31, &old)), OK);
}

/// Whatever held the old keyring back holds the new one back, and it stands no higher.
#[test]
fn a_renewal_gets_out_of_nothing() {
    let mut m = two_of_two(false);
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
    // One that came back stands above the older devices as before: they don't renew it alone, and it does itself
    let came = Row { came: Some(([9; 32], 500)), ..kept.clone() };
    m.put(to(vec![(key(30), came.clone())]));
    // What goes with a keyring of theirs goes on doing so
    assert_ne!(m.change(30, vec![], renews(30, &came, 31, &kept)), OK);
    assert_eq!(m.change(OWNER, vec![], renews(30, &came, 31, &came)), Ok(vec![7]));
    assert_eq!(m.change(30, vec![], renews(30, &came, 31, &came)), OK);
}

/// The lock is the quorum's: nobody puts it on or takes it off alone, also not together with the renewal; who counts stays as many.
#[test]
fn renewing_changes_who_counts_by_nobody() {
    let (free, locked) = (two_of_two(false), two_of_two(true));
    let quorum = || plain(7, 1 << GOVERN, vec![agree(GOVERNORS, 2)]);
    let (on, off) = (rule("/", vec![quorum(), only(8, 1 << RENEW, vec![agree(GOVERNORS, 2)])]), rule("/", vec![quorum()]));
    assert_eq!([free.change(OWNER, vec![], on.clone()), free.agreed(OWNER, &[7], on)], [Ok(vec![7]), OK]);
    assert_eq!([locked.change(OWNER, vec![], off.clone()), locked.agreed(OWNER, &[7, 8], off.clone())], [Ok(vec![7, 8]), OK]);
    let old = ring_of(OWNER, &owns());
    let mut both = off;
    both.extend(renews(30, &old, 31, &old));
    assert_eq!(locked.change(OWNER, vec![], both), Ok(vec![7, 8]));
    // What their keyring has is no voice of its person's: with one in its place that doesn't govern as many count as before
    let mut m = two_of_two(false);
    m.put(to(vec![(person(OWNER), Row::default())]));
    let reads = ring_of(OWNER, &has(&[], vec![gives(1, "/", NEVER)]));
    assert_eq!(m.change(30, vec![], renews(30, &old, 31, &reads)), OK);
    assert_eq!(m.change(30, vec![], renews(30, &old, 31, &old)), OK);
    // The new one alone ends no rule that takes two
    m.put(renews(30, &old, 31, &old));
    assert_eq!(said(gained(&m, &Change { along: vec![[31; 32]], ..asked(31, &[], rule("/", vec![])) })), Ok(vec![7]));
}

// Who counts (`voters.rs`)

/// Who counts by the first way of this rule at a place, and for whom a key speaks there.
fn voters(m: &Map, at: &str, rule: &Rule, author: Option<u8>) -> Vec<Who> {
    asked_of(m, at, rule, |poll| poll.voters(author.map(|n| [n; 32]).as_ref()).into_iter().collect())
}
fn speaks(m: &Map, at: &str, rule: &Rule, n: u8, back: bool) -> Option<Who> {
    asked_of(m, at, rule, |poll| poll.speaks(&[n; 32], back))
}
fn asked_of<T>(m: &Map, at: &str, rule: &Rule, ask: impl Fn(&Poll) -> T) -> T {
    let side = Side::new(m, None);
    let agree = rule.ways.iter().find_map(|w| match w { Way::Agree(a) => Some(a), _ => None }).expect("a way to agree");
    ask(&Poll { side: &side, rule, agree, place: at.as_bytes(), now: NOW })
}
fn governs_by(agree: Agree) -> Rule {
    only(7, 1 << GOVERN, vec![Way::Agree(agree)])
}
fn of_set(need: u16, set: u32) -> Agree {
    Agree { need, counted: vec![set], ..Agree::default() }
}
/// Whom a rule means is in its group: nobody counts by what they have, and nothing that is given to anybody asks those who do.
#[test]
fn nobody_counts_by_what_they_have() {
    let mut m = page();
    let of_group = governs_by(of_set(1, GOVERNORS));
    assert_eq!((voters(&m, "/", &of_group, None), speaks(&m, "/", &of_group, OWNER, false)), (vec![], None));
    m.join(GOVERNORS, &[BEN]);
    assert_eq!((voters(&m, "/", &of_group, None), speaks(&m, "/", &of_group, BEN, false)), (vec![person(BEN)], Some(person(BEN))));
    m.put(rule("/", vec![only(7, 1 << MODERATE, vec![agree(GOVERNORS, 1)])]));
    assert_eq!(m.change(OWNER, vec![], with(&m, 9, person(ANN), gives(1 << GOVERN, "/", NEVER))), OK);
    assert_eq!(m.change(OWNER, vec![], m.put_into(GOVERNORS, person(ANN))), Ok(vec![7]));
}

/// `grp:members` of a rule are those who are in at its place: whoever was let in there or above it, and nobody who is in below it or beside it.
#[test]
fn the_members_of_a_rule_are_those_of_its_place() {
    let mut m = page();
    let comes = |n: u8, at: &str| to(vec![(key(n), acts(n)), (person(n), Row { inside: vec![(at.into(), NO_TIE)], ..Row::default() })]);
    m.put(comes(33, "games"));
    let all = governs_by(of_set(1, MEMBERS));
    let page_has = vec![person(OWNER), person(ADMIN), person(ANN), person(BEN)];
    let games_has = [page_has.clone(), vec![person(33)]].concat();
    assert_eq!(["/", "h", "games", "games/7"].map(|at| voters(&m, at, &all, None)), [page_has.clone(), page_has, games_has.clone(), games_has]);
    assert_eq!(["/", "games"].map(|at| speaks(&m, at, &all, 33, false)), [None, Some(person(33))]);
    // So whoever lets somebody in asks where that makes one more of them
    m.put(rule("games", vec![only(7, 1 << MODERATE, vec![agree(MEMBERS, 2)])]));
    assert_eq!(["/", "games", "h"].map(|at| m.change(ADMIN, vec![], comes(34, at))), [Ok(vec![7]), Ok(vec![7]), OK]);
}

/// Whoever lets people in by a power of their own meets `here` where a rule is about who comes in. Nobody does who comes by themselves, nor an agent, whatever it was lent.
#[test]
fn who_lets_people_in_is_enough_where_they_come_in() {
    let mut m = page();
    m.put(to(agent(50, ADMIN, has(&[], vec![]))));
    m.put(with(&m, 9, person(50), lends(person(ADMIN), None, gives(LETS, "/", NEVER))));
    let comes = || to(vec![(key(30), acts(33)), (person(33), Row { inside: vec![(ROOT.to_vec(), NO_TIE)], ..Row::default() })]);
    let signs_in = || vec![Fact::Vouched { key: [30; 32], person: [133; 32] }];
    assert_eq!([m.change(30, signs_in(), comes()), m.change(50, vec![], comes())], [OK, OK]);
    for ways in [vec![Way::Here], vec![Way::Named, Way::Here]] {
        m.put(comes_in(ways));
        assert_eq!([m.change(ADMIN, vec![], comes()), m.change(30, signs_in(), comes())], [OK, Err(Why::Enter)]);
        assert_eq!([m.change(50, vec![], comes()), m.change(BEN, vec![], comes())], [Err(Why::Enter), Err(Why::Door)]);
    }
    // Where several have to agree, letting people in is not enough
    m.put(comes_in(vec![agree(GOVERNORS, 2)]));
    assert_eq!(m.change(ADMIN, vec![], comes()), Ok(vec![7]));
}

/// What is kept for a person brings back devices of that person also where somebody has to let each one in and a host has its secret: and nobody else.
#[test]
fn a_keyring_that_a_host_has_lets_in_its_own_person_alone() {
    let mut m = page();
    m.put(to(vec![(key(30), Row { flags: KEYRING | JOINED | KEPT, whose: Some([100 + OWNER; 32]), ..has(&[], vec![gives(ALL, "/", NEVER)]) })]));
    m.put(comes_in(vec![Way::Here]));
    let back = |n: u8| m.change(30, vec![Fact::Asked { key: [40; 32], person: [100 + n; 32] }], to(vec![(key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(n) })]));
    assert_eq!([back(OWNER), back(BEN)], [OK, Err(Why::Enter)]);
}

/// Where a sign-in is enough to come in, whoever signs in is one of those who are in, also where these decide. Whom somebody lets in takes those who decide.
#[test]
fn a_sign_in_makes_one_more_of_those_who_are_in() {
    let mut m = page();
    m.put(rule("/", vec![governs_by(of_set(2, MEMBERS))]));
    let comes = || to(vec![(key(30), acts(33)), (person(33), Row { inside: vec![(ROOT.to_vec(), NO_TIE)], ..Row::default() })]);
    let signs_in = || vec![Fact::Vouched { key: [30; 32], person: [133; 32] }];
    assert_eq!([m.change(30, signs_in(), comes()), m.change(ADMIN, vec![], comes())], [OK, Ok(vec![7])]);
    // Not who was removed
    let gone = || Row { flags: GONE, ..Row::default() };
    m.put(to(vec![(person(33), gone())]));
    assert_ne!(m.change(30, signs_in(), comes()), OK);
}

/// A rule at `/` that nobody could ever meet: by the kind of key that it takes, by what it is for, and by whom it leaves out.
#[test]
fn nobody_locks_the_page_by_what_a_rule_asks_besides() {
    let mut m = page();
    m.join(GOVERNORS, &[OWNER]);
    let writes = |m: &Map, a: Agree| m.change(OWNER, vec![], rule("/", vec![governs_by(a)]));
    let by_passkey = || Agree { keys: BY_PASSKEY, ..of_set(1, GOVERNORS) };
    assert_eq!([writes(&m, of_set(1, GOVERNORS)), writes(&m, by_passkey())], [OK, Err(Why::Few)]);
    assert_eq!(writes(&m, Agree { says: NO_RULES | MORE, ..of_set(1, GOVERNORS) }), Err(Why::Few));
    assert_eq!(writes(&m, Agree { says: NOT_AUTHOR, ..of_set(1, VOTERS) }), Err(Why::Few));
    assert_eq!(writes(&m, Agree { least: 2, ..of_set(1, GOVERNORS) }), Err(Why::Few));
    // Whoever isn't one of them may ask for it, so one is enough
    assert_eq!(writes(&m, Agree { says: NOT_AUTHOR, ..of_set(1, GOVERNORS) }), OK);
    // With a passkey it works, and who takes the last one away locks it
    let passkey = |flags: u16| Row { flags: KEYRING | JOINED | PASSKEY | flags, whose: Some([100 + OWNER; 32]), ..Row::default() };
    m.put(to(vec![(key(30), passkey(0))]));
    assert_eq!(writes(&m, by_passkey()), OK);
    m.put(rule("/", vec![governs_by(by_passkey())]));
    let gone = || to(vec![(key(30), passkey(GONE))]);
    assert_eq!(m.change(OWNER, vec![], gone()), Err(Why::Few));
    m.put(to(vec![(key(31), passkey(0))]));
    assert_eq!(m.change(OWNER, vec![], gone()), OK);
    // One that a host has too says nothing
    let mut kept = page();
    kept.join(GOVERNORS, &[OWNER]);
    kept.put(to(vec![(key(30), passkey(KEPT))]));
    assert_eq!(writes(&kept, by_passkey()), Err(Why::Few));
}

/// One person and two agents are three heads where a rule counts them so, and one where it doesn't.
#[test]
fn agents_count_by_the_head_where_a_rule_says_so() {
    let mut m = page();
    m.put(to([30, 31].into_iter().flat_map(|n| agent(n, OWNER, has(&[], vec![]))).collect()));
    m.join(GOVERNORS, &[OWNER]);
    let heads = |need: u16, says: u8| governs_by(Agree { says, ..of_set(need, GOVERNORS) });
    let writes = |r: Rule| m.change(OWNER, vec![], rule("/", vec![r]));
    assert_eq!([writes(heads(3, EACH_AGENT)), writes(heads(4, EACH_AGENT)), writes(heads(3, 0))], [OK, Err(Why::Few), Err(Why::Few)]);
    assert_eq!(voters(&m, "/", &heads(3, EACH_AGENT), None), vec![person(OWNER), person(30), person(31)]);
    assert_eq!(voters(&m, "/", &heads(3, EACH_AGENT | NOT_AUTHOR), Some(30)), vec![]);
    assert_eq!([speaks(&m, "/", &heads(3, EACH_AGENT), 30, false), speaks(&m, "/", &heads(3, 0), 30, false)], [Some(person(30)), None]);
}

/// An agent, also one that a host runs, is none of a crowd: neither of all there are nor of the members.
#[test]
fn an_agent_counts_where_it_is_named() {
    let mut m = page();
    m.put(to(agent(30, ANN, has(&[(VOTERS, NEVER)], vec![gives(ALL, "/", NEVER)]))));
    m.put(to(vec![
        (key(31), acts(50)),
        (person(50), Row { flags: HOSTED, ..has(&[], vec![gives(ALL, "/", NEVER)]) }),
    ]));
    let people = || vec![person(OWNER), person(ADMIN), person(ANN), person(BEN)];
    for (set, all) in [(ANYONE, people()), (MEMBERS, people()), (VOTERS, vec![person(30)])] {
        assert_eq!(voters(&m, "/", &governs_by(of_set(1, set)), None), all);
    }
    assert_eq!(speaks(&m, "/", &governs_by(of_set(1, MEMBERS)), 31, false), None);
    m.join(GOVERNORS, &[ANN]);
    // Who was lent every word that a rule holds back speaks for their person where that one counts, and by what it was given for nobody
    let writing = only(7, 1 << WRITE, vec![Way::Agree(of_set(1, GOVERNORS))]);
    assert_eq!(speaks(&m, "/", &writing, 30, false), None);
    m.put(with(&m, 9, person(30), lends(person(ANN), None, gives(EDIT, "/", NEVER))));
    assert_eq!([speaks(&m, "/", &writing, 30, false), speaks(&m, "/", &governs_by(of_set(1, GOVERNORS)), 30, false)], [Some(person(ANN)), None]);
    m.put(to(vec![(person(50), Row { flags: HOSTED, ..has(&[(VOTERS, NEVER)], vec![]) })]));
    assert_eq!(voters(&m, "/", &governs_by(of_set(1, VOTERS)), None), vec![person(30), person(50)]);
}

/// A key that a rule names is that key: no other of its person's speaks in its place, and it goes with the vote that it has.
#[test]
fn a_rule_that_names_a_key_means_no_other() {
    let mut m = page();
    let named = |flags: u16| to(vec![(key(30), Row { flags: ACTS | JOINED | flags, sets: vec![(VOTERS, NEVER)], ..acts(ANN) })]);
    let of_key = governs_by(of_set(1, VOTERS));
    m.put(named(0));
    m.put(rule("g", vec![of_key.clone()]));
    assert_eq!(voters(&m, "g", &of_key, None), vec![person(ANN)]);
    assert_eq!([30, ANN].map(|n| speaks(&m, "g", &of_key, n, false)), [Some(person(ANN)), None]);
    assert_eq!([m.change(ADMIN, vec![], named(GONE)), m.change(ANN, vec![], named(GONE))], [Ok(vec![7]), OK]);
}

/// A keyring of a person brings them back. A passkey speaks for them, and a code where the rule takes one or names it.
#[test]
fn a_recovery_code_speaks_where_it_is_asked_for() {
    let mut m = page();
    m.join(GOVERNORS, &[OWNER]);
    let ring = |flags: u16, sets: &[(u32, i64)]| Row { flags: KEYRING | JOINED | flags, whose: Some([100 + OWNER; 32]), ..has(sets, vec![]) };
    m.put(to(vec![(key(30), ring(0, &[])), (key(31), ring(PASSKEY, &[])), (key(32), ring(KEPT, &[])), (key(33), ring(0, &[(VOTERS, NEVER)]))]));
    let (all, codes) = (governs_by(of_set(1, GOVERNORS)), governs_by(Agree { keys: BY_CODE, ..of_set(1, GOVERNORS) }));
    let owner = Some(person(OWNER));
    assert_eq!([30, 31, 32].map(|n| speaks(&m, "/", &all, n, false)), [None, owner.clone(), None]);
    assert_eq!([30, 31, 32].map(|n| speaks(&m, "/", &all, n, true)), [owner.clone(), owner.clone(), owner.clone()]);
    assert_eq!([30, 31, OWNER].map(|n| speaks(&m, "/", &codes, n, false)), [owner.clone(), None, None]);
    assert_eq!([33, OWNER].map(|n| speaks(&m, "/", &governs_by(of_set(1, VOTERS)), n, false)), [owner, None]);
}

// Places that govern themselves. The names in brackets are the guards of specs/tla/PowersRules.tla.

/// Ann and Ben govern `g` together: rule 20 takes both, or whoever governs above.
fn tenant() -> Map {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT, "/", NEVER), gives(ALL, "g", NEVER)])), (person(BEN), has(&[], vec![gives(1, "/", NEVER), gives(ALL, "g", NEVER)]))]));
    m.join(GOVERNORS, &[ANN, BEN]);
    m.put(rule("g", vec![both_of_g()]));
    m
}
fn both_of_g() -> Rule {
    plain(20, ALL, vec![agree(GOVERNORS, 2), Way::Above])
}
/// Two of the heads have to agree about all: rule 1.
fn two_above() -> Rule {
    plain(1, ALL, vec![agree(HEADS, 2)])
}
fn dan(words: u32, place: &str) -> Edits {
    to(vec![(person(33), has(&[], vec![gives(words, place, NEVER)]))])
}

/// (OwnPlace)
#[test]
fn what_a_place_decides_gives_nothing_outside_of_it() {
    let m = tenant();
    assert_eq!(m.may(key(ANN), GOVERN, "g", &[], None), (NOT_HELD, vec![20]));
    for at in ["g", "g/x"] {
        assert_eq!(m.may(key(ANN), GOVERN, at, &[20], None), (NEVER, vec![]));
    }
    for at in ["/", "h", "*"] {
        assert_eq!(m.may(key(ANN), GOVERN, at, &[20], None), (NOT_HELD, vec![]), "{at}");
    }
    assert_eq!([m.change(ANN, vec![], dan(1 << WRITE, "g")), m.agreed(ANN, &[20], dan(1 << WRITE, "g"))], [Ok(vec![20]), OK]);
    for at in ["/", "h"] {
        assert_eq!(m.agreed(ANN, &[20], dan(1 << WRITE, at)), Err(Why::Door), "{at}");
    }
}

/// Whoever brings a decision has what was decided, and nothing else by it: no word that their key lacks, and none that the rule doesn't name.
#[test]
fn a_decision_gives_its_words_and_no_others() {
    let mut m = page();
    m.put(rule("/", vec![plain(7, 1 << GOVERN, vec![agree(GOVERNORS, 1)])]));
    m.put(to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(OWNER) }), (key(31), Row { flags: GONE, ..Row::default() })]));
    for k in [30, 31] {
        assert_eq!(m.may(key(k), GOVERN, "h", &[7], None), (NEVER, vec![]));
        assert_eq!(m.may(key(k), ADMIT, "h", &[7], None), (NOT_HELD, vec![]));
    }
}

/// (AboveStrict)
#[test]
fn who_governs_a_place_is_not_above_it() {
    let mut m = tenant();
    m.put(rule("g", vec![plain(20, ALL, vec![Way::Above])]));
    assert_eq!(m.may(key(ANN), WRITE, "g", &[], None), (NOT_HELD, vec![]));
    assert_eq!(m.may(key(OWNER), WRITE, "g", &[], None), (NEVER, vec![]));
}

/// (AskAbove) One who governs `/`, where that takes two, does nothing in `g` alone. Whose people are asked follows from where the asking begins, and is
/// else for those who stand lowest.
#[test]
fn one_who_governs_above_goes_by_the_rules_above() {
    let mut m = tenant();
    assert_eq!(m.may(key(OWNER), GOVERN, "g", &[], None), (NEVER, vec![]));
    m.put(rule("/", vec![two_above()]));
    assert_eq!(m.may(key(OWNER), GOVERN, "g", &[], Some("/")), (NOT_HELD, vec![1]));
    assert_eq!(m.may(key(OWNER), GOVERN, "g", &[], None), (NOT_HELD, vec![20]));
    for met in [1, 20] {
        assert_eq!(m.may(key(OWNER), GOVERN, "g", &[met], None), (NEVER, vec![]));
    }
}

/// (StopsAtOwn)
#[test]
fn what_a_place_decides_asks_nobody_above() {
    let mut m = tenant();
    m.put(rule("/", vec![two_above()]));
    assert_eq!(m.may(key(ANN), GOVERN, "g", &[20], None), (NEVER, vec![]));
    assert_eq!(m.agreed(ANN, &[20], dan(1 << WRITE, "g")), OK);
    // Without a rule of its own about `govern` the place is one of those above
    m.put(rule("g", vec![plain(20, ALL & !(1 << GOVERN), vec![agree(GOVERNORS, 2), Way::Above])]));
    assert_eq!(m.may(key(ANN), WRITE, "g", &[20], None), (NOT_HELD, vec![1]));
}

/// (RowsBefore) The entry by which a place begins to govern itself goes by the rules above.
#[test]
fn nobody_begins_a_place_of_their_own_to_get_out_of_a_quorum() {
    let mut m = tenant();
    m.put(rule("g", vec![]));
    m.put(rule("/", vec![two_above()]));
    assert_eq!([m.change(ANN, vec![], rule("g", vec![cut(20)])), m.agreed(ANN, &[1], rule("g", vec![cut(20)]))], [Ok(vec![1]), OK]);
}

/// (VoicesByRule)
#[test]
fn only_whom_the_rule_counts_has_a_voice() {
    let mut m = tenant();
    m.put(rule("g", vec![only(20, 1 << GOVERN, vec![agree(GOVERNORS, 2), Way::Above])]));
    assert_eq!(m.change(ANN, vec![], dan(LETS, "g")), OK);
    assert_eq!(m.change(ANN, vec![], dan(1 << GOVERN, "g")), Ok(vec![20]));
    let side = Side::new(&m, None);
    let voice = |n: u8| Seen::of(&side, &person(n)).counted(&[GOVERNORS], b"g");
    // Whoever governs above has no voice among them: they have a say of their own
    assert_eq!([voice(ANN), voice(BEN), voice(OWNER)], [NEVER, NEVER, NOT_HELD]);
}

/// (FixedHolds)
#[test]
fn a_fixed_rule_is_ended_from_above_alone() {
    let mut m = tenant();
    assert_eq!(m.agreed(ANN, &[20], rule("g", vec![])), OK);
    let fixed = || Rule { fixed: true, ..both_of_g() };
    m.put(rule("g", vec![fixed()]));
    for instead in [vec![], vec![both_of_g()], vec![Rule { ways: vec![Way::Here, Way::Above], ..fixed() }]] {
        assert_eq!(m.agreed(ANN, &[20], rule("g", instead.clone())), Err(Why::Rule));
        assert_eq!(m.change(OWNER, vec![], rule("g", instead)), OK);
    }
    // Another rule beside it takes nothing away
    assert_eq!(m.agreed(ANN, &[20], rule("g", vec![fixed(), plain(21, 1 << WRITE, vec![Way::Here, Way::Above])])), OK);
    // What `/` decides is above it, too
    m.put(rule("/", vec![Rule { fixed: true, ..two_above() }]));
    assert_eq!([m.change(OWNER, vec![], rule("g", vec![])), m.agreed(OWNER, &[1], rule("g", vec![]))], [Ok(vec![1]), OK]);
    // Nobody stands above `/`
    assert_eq!(m.agreed(OWNER, &[1, 20], rule("/", vec![])), Err(Why::Rule));
}

/// Somebody who may seal at `g`, and Ben, who governs there and not above.
fn sealing() -> Map {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(1 << SEAL | 1 << WRITE, "g", NEVER)])), (person(BEN), has(&[], vec![gives(1 << GOVERN | 1 << WRITE, "g", NEVER)]))]));
    m
}
/// The first half: whoever has `seal` or `govern` at a place seals it, and nobody above has to do it for them.
#[test]
fn a_place_seals_itself() {
    let m = sealing();
    let seal = || rule("g", vec![plain(23, 1 << WRITE, vec![])]);
    assert_eq!([m.change(ANN, vec![], seal()), m.change(BEN, vec![], seal()), m.change(ADMIN, vec![], seal())], [OK, OK, Err(Why::Door)]);
    // A rule with ways that leaves out those above is theirs to write
    let here = |at: &str| rule(at, vec![plain(24, 1 << WRITE, vec![Way::Here])]);
    assert_eq!([m.change(BEN, vec![], here("g")), m.change(OWNER, vec![], here("g")), m.change(OWNER, vec![], here("/"))], [Err(Why::Above), OK, OK]);
    assert_eq!(m.change(BEN, vec![], rule("g", vec![plain(24, 1 << WRITE, vec![Way::Here, Way::Above])])), OK);
}
/// The second half: a seal holds as if it said `fixed`. Somebody strictly above lifts it, or what is decided there, and at `/` nobody.
#[test]
fn a_seal_is_lifted_from_above_alone() {
    let mut m = sealing();
    m.put(rule("g", vec![plain(23, 1 << WRITE, vec![])]));
    assert_eq!(m.may(key(OWNER), WRITE, "g", &[], None), (NOT_HELD, vec![]));
    for less in [vec![], vec![plain(23, 1 << WRITE, vec![Way::Here, Way::Above])]] {
        assert_eq!([m.change(ANN, vec![], rule("g", less.clone())), m.change(BEN, vec![], rule("g", less.clone()))], [Err(Why::Rule), Err(Why::Rule)]);
        assert_eq!(m.change(OWNER, vec![], rule("g", less)), OK);
    }
    m.put(rule("/", vec![plain(1, 1 << GOVERN, vec![agree(GOVERNORS, 2)]), plain(2, 1 << MODERATE, vec![])]));
    assert_eq!([m.change(OWNER, vec![], rule("g", vec![])), m.agreed(OWNER, &[1], rule("g", vec![]))], [Ok(vec![1]), OK]);
    assert_eq!(m.agreed(OWNER, &[1, 2], rule("/", vec![plain(1, 1 << GOVERN, vec![agree(GOVERNORS, 2)])])), Err(Why::Rule));
}
#[test]
fn a_seal_above_holds_in_a_place_that_governs_itself() {
    let mut m = tenant();
    m.put(rule("/", vec![plain(2, 1 << WRITE, vec![])]));
    assert_eq!(m.may(key(ANN), WRITE, "g", &[20], None), (NOT_HELD, vec![]));
    assert_eq!(m.may(key(ANN), MODERATE, "g", &[20], None), (NEVER, vec![]));
}

/// (NoLockVeto) Whoever is removed from the page is removed, though a place is left with one of the two that it asks.
#[test]
fn no_place_holds_up_a_removal() {
    let m = tenant();
    assert_eq!(m.change(OWNER, vec![], to(vec![(person(BEN), Row { flags: GONE, ..Row::default() })])), OK);
}

/// (RootKeeps) At `/` it is refused, unless the same entry asks for fewer.
#[test]
fn the_page_keeps_enough_who_decide_who_governs_it() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(ALL, "/", NEVER)]))]));
    m.join(HEADS, &[OWNER, ANN]);
    m.put(rule("/", vec![two_above()]));
    let gone = || to(vec![(person(ANN), Row { flags: GONE, ..Row::default() })]);
    assert_eq!([m.change(OWNER, vec![], gone()), m.agreed(OWNER, &[1], gone())], [Err(Why::Few), Err(Why::Few)]);
    let fewer = rule("/", vec![plain(2, ALL, vec![agree(HEADS, 1)])]);
    assert_eq!(m.agreed(OWNER, &[1], gone().into_iter().chain(fewer).collect()), OK);
}

/// All that is asked is said at once: from `/` down, and by id. What is met already isn't asked again.
#[test]
fn what_is_asked_comes_in_one_order() {
    let mut m = page();
    m.put(rule("/", vec![only(9, 1 << ADMIT, vec![agree(GOVERNORS, 2)]), only(3, 1 << MODERATE, vec![agree(GOVERNORS, 2)])]));
    m.put(rule("g", vec![only(1, 1 << WRITE, vec![agree(TEAM, 2)])]));
    let gift = || dan(1 << MODERATE | 1 << WRITE, "g");
    assert_eq!(m.change(OWNER, vec![], gift()), Ok(vec![3, 9, 1]));
    assert_eq!(m.agreed(OWNER, &[3], gift()), Ok(vec![9, 1]));
    assert_eq!(m.agreed(OWNER, &[1, 9, 3], gift()), OK);
    // No agreement helps whoever lacks a word that no rule gives, and then nobody is asked
    assert_eq!(m.change(ADMIN, vec![], dan(1 << BIND, "g")), Err(Why::Gives));
}

/// An act goes by the rules about its word and about its own name, and by a power that gives either.
#[test]
fn an_act_has_rules_of_its_own() {
    let mut m = page();
    let act = 40;
    let may = |m: &Map, n: u8| {
        let side = Side::new(m, None);
        side.may_act(&side.reach(&key(n)), GOVERN, &[act], b"g", &Given { met: &[], from: None }, NOW)
    };
    m.put(to(vec![(person(BEN), has(&[], vec![Power { apps: vec![act], ..gives(0, "/", NEVER) }]))]));
    assert_eq!([may(&m, OWNER), may(&m, BEN), may(&m, ADMIN)], [(NEVER, vec![]), (NEVER, vec![]), (NOT_HELD, vec![])]);
    assert_eq!(m.may(key(BEN), GOVERN, "g", &[], None), (NOT_HELD, vec![]));
    m.put(rule("/", vec![Rule { apps: Apps::These(vec![act]), ..plain(5, 0, vec![agree(GOVERNORS, 2)]) }]));
    assert_eq!([may(&m, OWNER), m_id(m.may(key(OWNER), GOVERN, "g", &[], None))], [(NOT_HELD, vec![[5; 32]]), (NEVER, vec![])]);
}
/// Who governs gives a word of an app without having it, and passes the rules about that word all the same: at its place, below it, and by `*`. So it is with who keeps the log.
#[test]
fn a_rule_about_a_word_of_an_app_is_asked_when_it_is_given() {
    let (mut m, app) = (page(), 40);
    let sudo = |place: &str| Power { apps: vec![app], ..gives(0, place, NEVER) };
    let about = |words: u32, apps: Vec<Word>| Rule { apps: Apps::These(apps), ..plain(5, words, vec![agree(GOVERNORS, 2)]) };
    let all = |place: &str| Power { all: true, ..gives(0, place, NEVER) };
    m.put(to(vec![(person(OWNER), has(&[(GOVERNORS, NEVER)], vec![all("/")])), (person(ADMIN), has(&[(GOVERNORS, NEVER)], vec![all("/")]))]));
    let at = |m: &Map, place: &str| with(m, 9, person(BEN), sudo(place));
    assert_eq!(m.agreed(OWNER, &[], at(&m, "g")), OK);
    for place in ["g", "/"] {
        let mut m = m.clone();
        m.put(rule(place, vec![about(0, vec![app])]));
        assert_eq!(m.agreed(OWNER, &[], at(&m, "g")), Ok(vec![5]));
        assert_eq!(m.agreed(OWNER, &[5], at(&m, "g")), OK);
        assert_eq!(m.agreed(OWNER, &[], with(&m, 9, person(BEN), all("g"))), Ok(vec![5]));
        // Also further up, from where it would reach the place of the rule: nobody is asked when it is used. Whoever is to govern up there is above the rule
        assert_eq!(m.agreed(OWNER, &[], at(&m, "/")), Ok(vec![5]));
        assert_eq!(m.agreed(OWNER, &[5], at(&m, "/")), OK);
        assert_eq!(m.agreed(OWNER, &[], with(&m, 9, person(BEN), all("/"))), if place == "/" { Ok(vec![5]) } else { OK });
        // Who has it from further up goes on using it there, and it is taken from them without asking
        let mut m = m.clone();
        m.put(at(&m, "/"));
        let uses = |n: u8| { let side = Side::new(&m, None); side.until(&side.reach(&key(n)), app, b"g", &Counting::Aside) };
        assert_eq!([uses(BEN), uses(OWNER)], [NEVER, NEVER]);
        assert_eq!(m.agreed(OWNER, &[], without(&m, 9, person(BEN))), if place == "/" { Ok(vec![5]) } else { OK });
    }
    // To keep the log is given at `/` by who governs too
    m.put(rule("/", vec![about(1 << HOST, vec![])]));
    assert_eq!(m.agreed(OWNER, &[], with(&m, 9, person(BEN), gives(1 << HOST, "/", NEVER))), Ok(vec![5]));
}
/// A rule about an act is asked when that is done: powers with `*` are given and more rules about it written without it.
#[test]
fn a_rule_about_an_act_is_not_asked_when_powers_are_given() {
    let (mut m, act) = (page(), FIRST_ACT + 1);
    let about = |n: u8| Rule { apps: Apps::These(vec![act]), ..plain(n, 0, vec![agree(GOVERNORS, 2)]) };
    let all = |place: &str| Power { all: true, ..gives(0, place, NEVER) };
    m.put(to(vec![(person(OWNER), has(&[(GOVERNORS, NEVER)], vec![all("/")])), (person(ADMIN), has(&[(GOVERNORS, NEVER)], vec![all("/")]))]));
    m.put(rule("/", vec![about(5)]));
    for place in ["/", "g"] {
        assert_eq!(m.agreed(OWNER, &[], with(&m, 9, person(BEN), all(place))), OK, "{place}");
    }
    assert_eq!(m.agreed(OWNER, &[], rule("/", vec![about(5), about(6)])), OK);
    let side = Side::new(&m, None);
    assert_eq!(side.asks(&[GOVERN, act], b"/", 0).len(), 1);
}
fn m_id((until, asks): (i64, Vec<u8>)) -> (i64, Vec<Id>) {
    (until, asks.iter().map(|n| [*n; 32]).collect())
}

/// Those from the nearest place that governs itself down, for a power from above it those above too, and a seal always.
#[test]
fn which_rules_are_asked_goes_by_where_the_power_was_given() {
    let mut m = page();
    m.put(rule("/", vec![only(1, 1 << GOVERN, vec![agree(GOVERNORS, 2)]), only(2, 1 << WRITE, vec![])]));
    m.put(rule("g", vec![only(3, 1 << GOVERN, vec![Way::Here]), Rule { apps: Apps::These(vec![40]), ..plain(4, 0, vec![Way::Here]) }, Rule { to: TEAM, ..only(5, 1 << GOVERN, vec![]) }]));
    let asks = |words: &[Word], at: &str, given: &str| -> Vec<u8> { Side::new(&m, None).asks(words, at.as_bytes(), depth(given.as_bytes())).iter().map(|id| id[0]).collect() };
    assert_eq!([asks(&[GOVERN], "g/x", "g/x"), asks(&[GOVERN], "g/x", "g"), asks(&[GOVERN], "g/x", "/"), asks(&[GOVERN], "h", "h")], [vec![3], vec![3], vec![1, 3], vec![1]]);
    assert_eq!([asks(&[GOVERN, 40], "g", "g"), asks(&[40], "g", "g"), asks(&[WRITE], "g/x", "g/x"), asks(&[BIND], "g", "/")], [vec![3, 4], vec![4], vec![2], vec![]]);
}

#[test]
fn so_many_rules_stand_at_one_place() {
    let m = page();
    let many = |n: usize| rule("g", (1..=n as u8).map(|i| plain(i, 1 << MODERATE, vec![Way::Here, Way::Above])).collect());
    assert_eq!([m.change(OWNER, vec![], many(MAX_RULES)), m.change(OWNER, vec![], many(MAX_RULES + 1))], [OK, Err(Why::Rule)]);
}

/// The bytes that `authority-rows.ts` writes.
#[test]
fn a_rule_has_one_form() {
    let some = Way::Agree(Agree {
        need: 2, of: 3, least: 1, least_of: 4, keys: BY_CODE | BY_PASSKEY, says: NOT_AUTHOR | OF_VOICES,
        counted: vec![18, MEMBERS], guarded: vec![17],
    });
    let ways = vec![Way::Here, some, Way::Above, Way::Named];
    let one = Rule { id: [7; 32], words: 1 << GOVERN, apps: Apps::These(vec![40]), to: 5, fixed: true, ways };
    let all = Rule { id: [8; 32], ..plain(8, 1 << ENTER, vec![]) };
    let mut bytes = vec![2];
    bytes.extend([7; 32]);
    bytes.extend([1, 128, 0, 0, 0, 5, 0, 0, 0, 1, 40, 0, 0, 0, 4, 0]);
    bytes.extend([2, 2, 0, 3, 0, 1, 0, 4, 0, 5, 34, 2, 18, 0, 0, 0, 6, 0, 0, 0, 1, 17, 0, 0, 0, 1, 4]);
    bytes.extend([8; 32]);
    bytes.extend([2, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(write_rules(&[one.clone(), all.clone()]), bytes);
    assert_eq!(read_rules(&bytes), Some(vec![one.clone(), all.clone()]));
    // Out of order, twice, cut short, with something behind it, or with a way that isn't known
    assert_eq!([read_rules(&write_rules(&[all, one.clone()])), read_rules(&write_rules(&[one.clone(), one])), read_rules(&bytes[..bytes.len() - 1])], [None, None, None]);
    assert_eq!(read_rules(&[&bytes[..], &[0]].concat()), None);
    let mut unknown = write_rules(&[plain(1, 1, vec![Way::Named])]);
    for kind in [3, 5] {
        *unknown.last_mut().unwrap() = kind;
        assert_eq!(read_rules(&unknown), None);
    }
    // Nor with more sets said than there are: here two at the end, where one stands
    let mut fewer = write_rules(&[plain(1, 1, vec![of_these(1, vec![], vec![17])])]);
    let many = fewer.len() - 5;
    fewer[many] = 2;
    assert_eq!(read_rules(&fewer), None);
}

// The indexes against a look at every place

/// Numbers that are the same each time (xorshift).
struct Dice(u64);
impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % n
    }
    fn one<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize].clone()
    }
}
const PLACES: [&str; 3] = ["/", "g", "g/h"];
fn some_power(d: &mut Dice) -> Power {
    let words = d.one(&[ALL, LETS, EDIT, 1 << GOVERN, 1 << GOVERN | 1 << WRITE, 1 << ADMIT | 1 << GOVERN, 1 << WRITE]);
    gives(words, d.one(&PLACES), d.one(&[NEVER, NEVER, NOW + 5]))
}
fn some_row(d: &mut Dice) -> Row {
    let sets: Vec<(u32, i64)> = [TEAM, GOVERNORS].into_iter().filter(|_| d.below(3) == 0).map(|set| (set, NEVER)).collect();
    has(&sets, (0..d.below(3)).map(|_| some_power(d)).collect())
}
fn some_rules(d: &mut Dice, at: usize) -> Edits {
    let all = (0..d.below(3)).map(|i| {
        let ways = [vec![Way::Here], vec![Way::Above], vec![Way::Here, Way::Above], vec![agree(GOVERNORS, 1)], vec![agree(MEMBERS, 2), Way::Above], vec![agree(TEAM, 1)], vec![agree(TEAM, 1), Way::Here], vec![of_these(2, vec![TEAM, MEMBERS], vec![GOVERNORS]), Way::Above], vec![]];
        let ways = d.one(&ways).into_iter().filter(|w| at > 0 || *w != Way::Above).collect();
        Rule { fixed: d.below(5) == 0, ..only(1 + 3 * at as u8 + i as u8, d.one(&[ALL, 1 << GOVERN, 1 << WRITE, 1 << ADMIT, 1 << GOVERN | 1 << WRITE]), ways) }
    });
    let all = all.collect();
    rule(PLACES[at], all)
}
fn some_change(d: &mut Dice) -> Edits {
    let mut edits = Edits::new();
    for _ in 0..1 + d.below(2) {
        edits.extend(match d.below(4) {
            0 => to(vec![(Who::Set(TEAM), Row { sets: vec![], ..some_row(d) })]),
            1 => {
                let at = d.below(3) as usize;
                some_rules(d, at)
            }
            _ => to(vec![(person(d.one(&[OWNER, ANN, BEN])), some_row(d))]),
        })
    }
    // (a second row of somebody is instead of the first, and so are its powers)
    let named: Vec<Id> = edits.iter().filter(|(k, _)| k[0] == WHO).flat_map(|(_, v)| Row::read(v.as_ref().expect("a row")).expect("a row").may).collect();
    edits.retain(|k, _| k[0] != POWER || named.iter().any(|id| Power::key(id) == *k));
    edits
}

/// What is known beforehand finds what a walk over all places finds. And whoever gets all that they were told to ask for may do it.
#[test]
fn the_short_way_finds_what_the_long_one_does() {
    let mut d = Dice(0x9e37_79b9_7f4a_7c15);
    let (mut allowed, mut asked_for, mut refused) = (0, 0, 0);
    for round in 0..20_000 {
        let mut m = Map::default();
        m.put(to([OWNER, ANN, BEN].iter().map(|n| (key(*n), acts(*n))).collect()));
        m.put(to(vec![(person(OWNER), some_row(&mut d)), (person(ANN), some_row(&mut d)), (person(BEN), some_row(&mut d)), (Who::Set(TEAM), Row { sets: vec![], ..some_row(&mut d) })]));
        for at in 0..PLACES.len() {
            m.put(some_rules(&mut d, at))
        }
        let met: Vec<u8> = (1..=9).filter(|_| d.below(4) == 0).collect();
        let c = asked(d.one(&[OWNER, ANN, BEN]), &met, some_change(&mut d));
        let (short, long) = (gained(&m, &c), walked(&m, &c));
        // (which of several faults is found first may differ)
        assert_eq!((short.refused.is_some(), &short.asks), (long.refused.is_some(), &long.asks), "round {round}: {short:?}, and {long:?}");
        if short.refused.is_some() {
            refused += 1;
            continue;
        }
        if short.asks.is_empty() {
            allowed += 1;
            continue;
        }
        asked_for += 1;
        let all = Change { met: c.met.iter().chain(&short.asks).copied().collect(), edits: c.edits.clone(), ..asked(0, &[], Edits::new()) };
        let then = gained(&m, &Change { author: c.author, ..all });
        assert_eq!((then.refused, then.asks), (None, vec![]), "round {round}, after {:?}", short.asks);
    }
    assert!(allowed > 100 && asked_for > 100 && refused > 100, "{allowed}, {asked_for}, {refused}");
}

/// How much is read: each row, and each key that is listed.
struct Counted<'a>(&'a Map, Cell<usize>);
impl State for Counted<'_> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.1.set(self.1.get() + 1);
        self.0.get(key)
    }
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        let all = self.0.list(prefix);
        self.1.set(self.1.get() + 1 + all.len());
        all
    }
}
/// However many places govern themselves, somebody who is given something high up, or comes in, costs the same.
#[test]
fn places_that_govern_themselves_cost_a_grant_and_a_join_nothing() {
    let reads = |n: u32| {
        let mut m = page();
        for i in 0..n {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            m.put(rule(&format!("t{i}"), vec![Rule { id, ..plain(0, ALL, vec![agree(GOVERNORS, 1), Way::Above]) }]));
        }
        let changes = [dan(ALL, "/"), dan(EDIT, "/"), to(vec![(person(BEN), has(&[(TEAM, NEVER)], vec![gives(1, "/", NEVER)]))]), to(vec![(key(40), acts(OWNER))])];
        let cost = |judge: fn(&dyn State, &Change) -> Verdict, edits: &Edits| {
            let state = Counted(&m, Cell::new(0));
            assert_eq!(said(judge(&state, &asked(OWNER, &[], edits.clone()))), OK);
            state.1.get()
        };
        (changes.iter().map(|e| cost(gained, e)).collect::<Vec<_>>(), cost(walked, &changes[0]))
    };
    let ((few, _), (many, walk)) = (reads(10), reads(10_000));
    assert_eq!(few, many);
    assert!(walk > 10_000);
}

// Lines

/// What is lent goes as soon as its lender has it no more, by whatever way they had it.
#[test]
fn a_loan_goes_with_the_group_that_its_lender_is_in() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[(TEAM, NEVER)], vec![])), (person(BEN), has(&[], vec![]))]));
    m.put(with(&m, 9, person(BEN), lends(person(ANN), None, gives(EDIT, "g", NEVER))));
    assert_eq!([m.until(key(BEN), WRITE, "g/x"), m.until(key(BEN), WRITE, "/")], [NEVER, NOT_HELD]);
    let line = &m.via(key(BEN), WRITE, "g")[0];
    assert_eq!((&line.first[..], line.line.loans, &line.lenders[..], line.links.len()), (ROOT, 1, &[person(ANN)][..], 2));
    m.put(to(vec![(person(ANN), has(&[], vec![]))]));
    assert_eq!(m.until(key(BEN), WRITE, "g/x"), NOT_HELD);
}

/// People who lend each other in a ring have nothing by it, and with one of them who was given it each has it over the fewest loans.
#[test]
fn a_ring_of_loans_holds_up_nobody() {
    for n in [2, 9] {
        let mut m = Map::default();
        for i in 0..n {
            m.put(with(&m, 1 + i, person(50 + (i + 1) % n), lends(person(50 + i), None, gives(EDIT, "/", NEVER))));
        }
        assert!((0..n).all(|i| m.until(person(50 + i), WRITE, "/") == NOT_HELD));
        m.put(with(&m, 100, person(50), gives(EDIT, "/", 5000)));
        for i in 0..n {
            let lines = m.via(person(50 + i), WRITE, "/");
            assert_eq!((lines[0].line.loans, lines[0].line.until), (i, 5000), "{i} of {n}");
            // (round the ring it comes back once to whoever has it, and then no more)
            assert_eq!(lines.len(), if i == 0 && n == 2 { 2 } else { 1 }, "{i} of {n}");
        }
    }
}

/// The rules look at where the first power was given and at every link: none is passed by a loan that its first power doesn't pass.
#[test]
fn rules_look_at_where_a_line_begins() {
    let mut m = page();
    m.put(to(vec![(person(BEN), has(&[], vec![]))]));
    m.put(rule("g", vec![only(1, 1 << WRITE, vec![Way::Here])]));
    let to_ben = |m: &Map, lender: u8, words: u32| {
        let mut m = m.clone();
        m.put(with(&m, 9, person(BEN), lends(person(lender), None, gives(words, "g", NEVER))));
        m.until(key(BEN), WRITE, "g")
    };
    // `here`: the loan stands at `g`, and what it comes from above it
    assert_eq!(to_ben(&m, ANN, EDIT), NOT_HELD);
    let mut at_g = m.clone();
    at_g.put(with(&m, 8, person(ANN), gives(EDIT, "g", NEVER)));
    assert_eq!(to_ben(&at_g, ANN, EDIT), NEVER);
    // `above`: `govern` in every link
    m.put(rule("g", vec![only(1, 1 << WRITE, vec![Way::Above])]));
    assert_eq!([to_ben(&m, OWNER, EDIT), to_ben(&m, OWNER, EDIT | 1 << GOVERN)], [NOT_HELD, NEVER]);
    // A rule where one link stands is asked there and not below another place
    m.put(rule("g", vec![only(1, 1 << WRITE, vec![])]));
    m.put(with(&m, 9, person(BEN), lends(person(OWNER), None, gives(EDIT, "/", NEVER))));
    assert_eq!([m.until(key(BEN), WRITE, "g"), m.until(key(BEN), WRITE, "h")], [NOT_HELD, NEVER]);
    // The soonest end counts, wherever on the line it is
    let mut ends = page();
    for (n, lender, who, until) in [(7, OWNER, 50, NEVER), (8, 50, 51, 5000), (9, 51, 52, NEVER)] {
        ends.put(with(&ends, n, person(who), lends(person(lender), None, gives(EDIT, "/", until))))
    }
    assert_eq!([50, 51, 52].map(|n| ends.until(person(n), WRITE, "/")), [NEVER, 5000, 5000]);
}

/// Who has something by a loan gives it, and invites with it, as if it were their own. What may not be passed on goes nowhere: by a gift, by an invitation, or by a loan.
#[test]
fn a_loan_gives_unless_it_is_locked() {
    let mut m = page();
    m.put(with(&m, 9, person(BEN), lends(person(OWNER), None, gives(LETS, "/", NEVER))));
    m.put(to(vec![(person(ANN), has(&[], vec![Power { lends: 0, ..gives(LETS, "/", NEVER) }]))]));
    let invites = || to(vec![(Who::Set(41), Row { flags: INVITATION, ..has(&[], vec![gives(EDIT, "/", NEVER)]) })]);
    let gives_both = |m: &Map, by: u8| [m.change(by, vec![], dan(EDIT, "/")), m.change(by, vec![], invites())];
    assert_eq!([gives_both(&m, BEN), gives_both(&m, ANN)], [[OK, OK], [Err(Why::Lent), Err(Why::Lent)]]);
    let loan = || lends(person(OWNER), None, gives(LETS, "/", NEVER));
    for (lock, why) in [(tied(loan()), Why::Tied), (Power { lends: 0, ..loan() }, Why::Lent)] {
        let mut locked = page();
        locked.put(with(&locked, 9, person(BEN), lock));
        assert_eq!(gives_both(&locked, BEN), [Err(why), Err(why)]);
    }
    let on = |lender: u8, from| with(&m, 8, person(33), lends(person(lender), from, gives(EDIT, "/", NEVER)));
    assert_eq!([m.change(BEN, vec![], on(BEN, None)), m.change(ANN, vec![], on(ANN, None))], [OK, Err(Why::Lent)]);
    // By the one that is named, and no other
    assert_eq!([m.change(BEN, vec![], on(BEN, Some(9))), m.change(BEN, vec![], on(BEN, Some(99)))], [OK, Err(Why::Lent)]);
}

/// Laws go along with what is given. Of two lines the one without is enough.
#[test]
fn a_gift_keeps_the_laws_of_what_it_comes_from() {
    let mut m = page();
    let law = |p: Power| Power { laws: vec![[200; 32]], ..p };
    m.put(to(vec![(person(ANN), has(&[], vec![law(gives(LETS, "/", NEVER))]))]));
    let gift = |p: Power| to(vec![(person(33), has(&[], vec![p]))]);
    assert_eq!([m.change(ANN, vec![], gift(gives(EDIT, "/", NEVER))), m.change(ANN, vec![], gift(law(gives(EDIT, "/", NEVER))))], [Err(Why::Laws), OK]);
    // A loan carries them by itself
    m.put(with(&m, 9, person(BEN), lends(person(ANN), None, gives(EDIT, "/", NEVER))));
    assert!(m.via(key(BEN), WRITE, "/").iter().all(|c| c.laws == vec![[200; 32]]));
    m.put(with(&m, 8, person(ANN), gives(LETS, "g", NEVER)));
    assert_eq!(m.change(ANN, vec![], gift(gives(EDIT, "g", NEVER))), OK);
}

fn narrowing(of: &str, any: &str) -> Rc<Narrowing> {
    Rc::new(Narrowing { of: of.into(), any: any.into() })
}
fn narrowed(only: &[&Rc<Narrowing>], p: Power) -> Power {
    Power { only: only.iter().map(|n| Rc::clone(n)).collect(), ..p }
}
/// What is narrowed counts for whoever reads its kind, along the whole line, and for nobody else. Of two lines each is enough.
#[test]
fn a_narrowed_power_counts_where_its_kind_is_read() {
    let mut m = page();
    let (docs, apps, run) = (narrowing("path", "docs"), narrowing("path", "apps"), narrowing("command", "run"));
    m.put(to(vec![(person(ANN), has(&[], vec![]))]));
    m.put(with(&m, 1, person(ANN), narrowed(&[&docs], gives(LETS | 1 << GOVERN, "/", NEVER))));
    assert_eq!([WRITE, ADMIT, GOVERN].map(|w| m.until(key(ANN), w, "/")), [NOT_HELD; 3]);
    assert_eq!(m.may(key(ANN), WRITE, "/", &[], None), (NOT_HELD, vec![]));
    assert!(m.via(key(ANN), WRITE, "/").is_empty() && m.only(key(ANN), WRITE, "/", &["command"]).is_empty());
    assert_eq!(m.only(key(ANN), WRITE, "g", &["command", "path"]), vec![vec![docs.clone()]]);
    // A loan adds its own: whoever reads one of the two kinds alone isn't told that there is another
    m.put(with(&m, 2, person(BEN), narrowed(&[&run], lends(person(ANN), Some(1), gives(EDIT, "/", NEVER)))));
    m.put(to(vec![(person(33), has(&[], vec![lends(person(BEN), Some(2), gives(EDIT, "/", NEVER))]))]));
    assert!(["path", "command"].iter().all(|kind| m.only(person(33), WRITE, "/", &[*kind]).is_empty()));
    assert_eq!(m.only(person(33), WRITE, "/", &["command", "path"]), vec![vec![run.clone(), docs.clone()]]);
    // Two lines are two ways to have it, and by one without narrowings somebody has it whole
    m.put(with(&m, 3, person(ANN), narrowed(&[&apps], gives(EDIT, "/", NEVER))));
    m.put(to(vec![(person(34), has(&[], vec![lends(person(ANN), None, gives(EDIT, "/", NEVER))]))]));
    let mut both = m.only(person(34), WRITE, "/", &["path"]);
    both.sort();
    assert_eq!(both, vec![vec![apps], vec![docs]]);
    m.put(with(&m, 4, person(ANN), gives(EDIT, "/", NEVER)));
    assert_eq!(m.only(person(34), WRITE, "/", &["path"]), vec![Vec::new()]);
    assert_eq!(m.until(person(34), WRITE, "/"), NEVER);
}
/// Nobody gets rid of a narrowing by giving on what they have, nor by a group, nor by a loan.
#[test]
fn a_gift_keeps_the_narrowings_of_what_it_comes_from() {
    let mut m = page();
    let (docs, run) = (narrowing("path", "docs"), narrowing("command", "run"));
    let small = |p: Power| narrowed(&[&docs], p);
    m.put(to(vec![(person(ANN), has(&[], vec![small(gives(EDIT, "/", NEVER)), gives(1 << ADMIT, "/", NEVER)]))]));
    let gift = |p: Power| m.change(ANN, vec![], to(vec![(person(33), has(&[], vec![p]))]));
    let edit = || gives(EDIT, "/", NEVER);
    assert_eq!([gift(edit()), gift(narrowed(&[&run], edit()))], [Err(Why::Only), Err(Why::Only)]);
    assert_eq!([gift(small(edit())), gift(narrowed(&[&run, &docs], edit()))], [OK, OK]);
    // To get more is a gain also for whoever has it narrowed already
    let after = |p: Power| { let mut m = m.clone(); m.put(with(&m, 9, person(33), small(edit()))); m.change(ANN, vec![], with(&m, 8, person(33), p)) };
    assert_eq!([after(edit()), after(small(edit()))], [Err(Why::Only), OK]);
    // Who is put into a group gets what it has
    let into = to(vec![(person(33), has(&[(TEAM, NEVER)], vec![]))]);
    assert_eq!(m.change(ANN, vec![], into.clone()), Err(Why::Only));
    let mut team = m.clone();
    team.put(to(vec![(Who::Set(TEAM), has(&[], vec![small(edit())]))]));
    assert_eq!(team.change(ANN, vec![], into.clone()), OK);
    assert_eq!(team.change(ANN, vec![], to(vec![(Who::Set(TEAM), has(&[], vec![edit()]))])), Err(Why::Only));
    team.put(with(&team, 7, Who::Set(TEAM), lends(person(OWNER), None, edit())));
    assert_eq!(team.change(ANN, vec![], into), Err(Why::Only));
    // A loan keeps it by itself
    m.put(to(vec![(person(BEN), has(&[], vec![]))]));
    let loan = with(&m, 9, person(BEN), lends(person(ANN), None, edit()));
    assert_eq!(m.change(ANN, vec![], loan.clone()), OK);
    m.put(loan);
    assert_eq!((m.until(key(BEN), WRITE, "/"), m.only(key(BEN), WRITE, "/", &["path"])), (NOT_HELD, vec![vec![docs.clone()]]));
}
/// Who gets something for other things than before, since a rule goes that kept it back, gets something new, however long the two last.
#[test]
fn what_a_lifted_rule_kept_back_is_looked_at_line_by_line() {
    let mut m = page();
    let (docs, apps) = (narrowing("path", "docs"), narrowing("path", "apps"));
    m.put(rule("/", vec![Rule { to: TEAM, ..plain(7, 1 << ADMIT, vec![agree(GOVERNORS, 2)]) }]));
    m.put(rule("shop", vec![only(3, 1 << WRITE, vec![Way::Here, Way::Above])]));
    let lifted = |above: &Rc<Narrowing>| {
        let mut m = m.clone();
        m.put(to(vec![(Who::Set(TEAM), has(&[], vec![narrowed(&[above], gives(EDIT, "/", NEVER)), narrowed(&[&docs], gives(EDIT, "shop", NEVER))]))]));
        m.change(OWNER, vec![], rule("shop", vec![]))
    };
    assert_eq!([lifted(&apps), lifted(&docs)], [Ok(vec![7]), OK]);
}
/// Nor of a law, by putting somebody into a group that a loan is for.
#[test]
fn who_passes_a_loan_on_by_a_group_keeps_their_laws() {
    let mut m = page();
    let held = |mut p: Power| {
        p.laws = vec![[200; 32]];
        p
    };
    let edit = || gives(EDIT, "/", NEVER);
    m.put(to(vec![(person(ANN), has(&[], vec![held(edit()), gives(1 << ADMIT, "/", NEVER)]))]));
    // (the group has the loan and nothing else)
    m.put(to(vec![(Who::Set(TEAM), has(&[], vec![]))]));
    m.put(with(&m, 7, Who::Set(TEAM), lends(person(OWNER), None, edit())));
    let into = to(vec![(person(33), has(&[(TEAM, NEVER)], vec![]))]);
    assert_eq!(m.change(ANN, vec![], into.clone()), Err(Why::Laws));
    m.put(with(&m, 7, Who::Set(TEAM), lends(person(OWNER), None, held(edit()))));
    assert_eq!(m.change(ANN, vec![], into.clone()), OK);

    // Taking somebody out passes nothing on, so the laws that the loan leaves out don't stand in the way
    m.put(with(&m, 7, Who::Set(TEAM), lends(person(OWNER), None, edit())));
    m.put(into.clone());
    assert_eq!(m.change(ANN, vec![], to(vec![(person(33), has(&[], vec![]))])), OK);

    // Nor does anybody repeat their own laws to pass on what they lent themselves: they are on its line
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![held(edit()), gives(1 << ADMIT, "/", NEVER)])), (Who::Set(TEAM), has(&[], vec![]))]));
    m.put(with(&m, 7, Who::Set(TEAM), lends(person(ANN), None, edit())));
    assert_eq!(m.change(ANN, vec![], into), OK);
}
/// Lines that have lapsed don't crowd out one that hasn't, however many there are.
#[test]
fn lapsed_lines_hide_no_live_one() {
    let mut m = Map::default();
    // (each narrowed by another value, so that none says what another says; the live one by two)
    for n in 0..MAX_LINES as u8 + 6 {
        m.put(with(&m, n + 1, person(ANN), narrowed(&[&narrowing("path", &format!("p{n}"))], gives(EDIT, "/", 1000))));
    }
    m.put(with(&m, 200, person(ANN), narrowed(&[&narrowing("path", "live"), &narrowing("table", "t")], gives(EDIT, "/", NEVER))));
    m.put(with(&m, 201, person(BEN), lends(person(ANN), None, gives(EDIT, "/", NEVER))));
    let side = Side::new(&m, None);
    let lines = side.via(&side.reach(&person(BEN)), WRITE, b"/", 5000, Narrowed::Any);
    assert_eq!(lines.len(), 1);
}
/// What the log judges itself reads no kind, and takes no uses.
#[test]
fn nothing_is_said_by_a_power_with_conditions() {
    for n in [narrowing("path", "docs"), uses(10, 1)] {
        says_nothing(narrowed(&[&n], gives(ALL, "/", NEVER)))
    }
}
fn says_nothing(p: Power) {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![p.clone()]))]));
    let mine = || narrowed(&[&p.only[0]], gives(EDIT, "/", NEVER));
    assert_eq!(m.change(ANN, vec![], to(vec![(person(33), has(&[], vec![mine()]))])), Err(Why::Only));
    assert!(m.change(ANN, vec![], to(vec![(person(33), has(&[], vec![lends(person(ANN), None, gives(EDIT, "/", NEVER))]))])).is_err());
    assert!(m.change(ANN, vec![], topic("shop", Some(Topic { own: true, ..Topic::default() }))).is_err());
    assert!(m.change(ANN, vec![], rule("g", vec![cut(1)])).is_err());
    assert!(m.change(ANN, vec![], to(vec![(person(BEN), has(&[], vec![]))])).is_err());
    let side = Side::new(&m, None);
    assert!([READ, WRITE, GOVERN].iter().all(|w| index::holders(&side, *w, b"/", NOW).iter().all(|(who, _)| *who != person(ANN))));
    assert!(!crate::may::named(&side, &side.row(&person(ANN)), NOW));
}

/// So many uses in all, counted under this number.
fn uses(n: u64, count: u8) -> Rc<Narrowing> {
    Rc::new(Narrowing { of: COUNTED.to_vec(), any: [&n.to_le_bytes()[..], &[0; 9], &[count; 32]].concat() })
}
/// A power that counts uses counts for whoever takes them, as any with conditions does for whoever reads them. A use is taken from every such power on the line.
#[test]
fn a_counted_power_counts_where_its_uses_are_taken() {
    let mut m = page();
    let counted = |m: &Map, who: Who| m.only(who, WRITE, "g", &[""]).iter().map(|only| only.iter().map(|n| n.any[COUNT - 1]).collect::<Vec<_>>()).collect::<Vec<_>>();
    m.put(to(vec![(person(ANN), has(&[], vec![]))]));
    m.put(with(&m, 1, person(ANN), narrowed(&[&uses(10, 1)], gives(LETS | 1 << GOVERN, "/", NEVER))));
    assert_eq!([WRITE, ADMIT, GOVERN].map(|w| m.until(key(ANN), w, "/")), [NOT_HELD; 3]);
    assert_eq!(m.only(key(ANN), WRITE, "g", &["path"]), Vec::<Vec<Rc<Narrowing>>>::new());
    assert_eq!(counted(&m, key(ANN)), vec![vec![1]]);
    // A loan of it counts on both, and one that adds none on the first alone
    m.put(with(&m, 2, person(BEN), narrowed(&[&uses(3, 2)], lends(person(ANN), Some(1), gives(EDIT, "/", NEVER)))));
    m.put(to(vec![(person(33), has(&[], vec![lends(person(BEN), Some(2), gives(EDIT, "/", NEVER))])), (person(34), has(&[], vec![lends(person(ANN), None, gives(EDIT, "/", NEVER))]))]));
    let mut both = counted(&m, person(33));
    both[0].sort();
    assert_eq!((both, counted(&m, person(34)), m.until(person(33), WRITE, "/")), (vec![vec![1, 2]], vec![vec![1]], NOT_HELD));
    // The one that uses nothing up comes first, though it was lent and ends sooner
    m.put(with(&m, 3, person(ANN), lends(person(OWNER), None, gives(EDIT, "/", 5000))));
    assert_eq!(counted(&m, key(ANN)), vec![vec![], vec![1]]);
    assert_eq!(m.until(key(ANN), WRITE, "/"), 5000);
}
/// A gift would begin a count of its own. A loan stays on the line and is counted there.
#[test]
fn what_is_counted_is_lent_and_not_given() {
    let mut m = page();
    let edit = || gives(EDIT, "/", NEVER);
    m.put(to(vec![(person(ANN), has(&[], vec![narrowed(&[&uses(10, 1)], edit()), gives(1 << ADMIT, "/", NEVER)])), (person(BEN), has(&[], vec![gives(1 << ADMIT, "/", NEVER)]))]));
    let gift = |p: Power| m.change(ANN, vec![], to(vec![(person(33), has(&[], vec![p]))]));
    assert_eq!([gift(edit()), gift(narrowed(&[&uses(10, 9)], edit())), gift(narrowed(&[&uses(1, 9)], edit()))], [Err(Why::Only), Err(Why::Only), Err(Why::Only)]);
    assert_eq!([gift(lends(person(ANN), None, edit())), gift(narrowed(&[&uses(20, 9)], lends(person(ANN), None, edit())))], [OK, OK]);
    // Once more the same is twice as much, and so is a higher number
    m.put(with(&m, 9, person(33), narrowed(&[&uses(10, 9)], edit())));
    let more = |by: u8, n: u8, most: u64| m.change(by, vec![], with(&m, n, person(33), narrowed(&[&uses(most, n)], edit())));
    assert!([more(BEN, 8, 10), more(BEN, 9, 11), more(ANN, 8, 10), more(ANN, 9, 11)].iter().all(|v| v.is_err()));
    assert_eq!([more(OWNER, 8, 10), more(OWNER, 9, 11)], [OK, OK]);
}
#[test]
fn a_use_is_taken_from_every_counter_or_from_none() {
    use chronolog_grants::{Count, Limit};
    let limit = |n, per| Limit { n, per };
    let (limits, mut counts) = ([limit(2, 0), limit(1, 100)], [Count { period: 0, used: 0 }; 2]);
    let mut take = |at: u64| {
        let took = crate::counts::take(&limits, &mut counts, at);
        (took, counts.map(|c| (c.period, c.used)))
    };
    assert_eq!(take(250), (Ok(()), [(0, 1), (2, 1)]));
    // There is room again when the period ends. An earlier date gets no fresh count
    assert_eq!([take(299), take(100)], [(Err(300), [(0, 1), (2, 1)]); 2]);
    assert_eq!(take(300), (Ok(()), [(0, 2), (3, 1)]));
    assert_eq!([take(301), take(900)], [(Err(-1), [(0, 2), (3, 1)]); 2]);
    assert_eq!(crate::counts::take(&[limit(0, 100)], &mut counts[..1], 250), Err(-1));
}

/// All lines of somebody by a search that leaves nothing out, each with the last power. `once`: none that names a power twice.
fn searched(all: &[(Id, Power)], who: &Who, w: Word, at: &[u8], loans: u8, once: Option<&[Id]>) -> Vec<(Id, Line)> {
    let mut out = Vec::new();
    for (id, p) in all.iter().filter(|(id, p)| p.who == *who && p.gives(w) && above(&p.place, at) && once.is_none_or(|ids| !ids.contains(id))) {
        let link = Link { until: p.until, lends: p.lends, governs: p.gives(GOVERN), tied: p.loan.as_ref().is_some_and(|l| l.tied) };
        let Some(loan) = &p.loan else {
            out.push((*id, grants::given(depth(&p.place), link)));
            continue;
        };
        if loans == 0 {
            continue;
        }
        let passed = once.map(|ids| [ids, &[*id]].concat());
        for (last, line) in searched(all, &loan.lender, w, at, loans - 1, passed.as_deref()) {
            if loan.from == LentFrom::Me || loan.from == LentFrom::Row(last) {
                out.extend(grants::lent(line, link).map(|line| (*id, line)))
            }
        }
    }
    out
}
#[test]
fn lines_are_those_that_a_search_finds() {
    let mut d = Dice(0x1234_5678_9abc_def1);
    let mut found = 0;
    for round in 0..1_000 {
        let mut m = Map::default();
        let mut all: Vec<(Id, Power)> = Vec::new();
        for n in 1..=3 + d.below(5) as u8 {
            let p = Power { lends: d.one(&[ANY, ANY, 2, 1, 0]), ..gives(d.one(&[EDIT, EDIT | 1 << GOVERN]), d.one(&PLACES), d.one(&[NEVER, 5000, 6000])) };
            let p = if d.below(3) == 0 { p } else { lends(person(50 + d.below(4) as u8), (d.below(3) == 0).then(|| 1 + d.below(8) as u8), p) };
            let p = if p.loan.is_some() && d.below(4) == 0 { tied(p) } else { p };
            let who = person(50 + d.below(4) as u8);
            m.put(with(&m, n, who.clone(), p.clone()));
            all.push(([n; 32], Power { who, ..p }));
        }
        let side = Side::new(&m, None);
        for who in (50..54).map(person) {
            for at in PLACES {
                let lines = side.lines(&side.reach(&who), &Sought::of(WRITE, at.as_bytes()));
                let (every, once) = (searched(&all, &who, WRITE, at.as_bytes(), MAX_LOANS, None), searched(&all, &who, WRITE, at.as_bytes(), MAX_LOANS, Some(&[])));
                found += lines.len();
                // Each line that there is has one that does all that it does, and nothing is made up
                let finds = |some: &[(Id, Line)]| some.iter().all(|(id, line)| lines.iter().any(|c| c.last() == *id && grants::at_least(c.line, *line)));
                assert!(finds(&every) && finds(&once), "round {round}, {who:?} at {at}: {lines:?}, {every:?}");
                assert!(lines.iter().all(|c| once.contains(&(c.last(), c.line))), "round {round}, {who:?} at {at}: {lines:?}, {once:?}");
            }
        }
    }
    assert!(found > 1_000);
}

/// Of very many lines that differ by their laws the same are kept in whatever order the rows name them, and whether somebody may doesn't rest on it.
#[test]
fn so_many_lines_are_kept_whatever_order_they_come_in() {
    let many = |back: bool| {
        let mut m = Map::default();
        let n = MAX_LINES as u8 + 6;
        let mut order: Vec<u8> = (1..=n).collect();
        if back {
            order.reverse()
        }
        for i in order {
            m.put(with(&m, i, person(ANN), Power { laws: vec![[i; 32]], ..gives(EDIT, "/", if i == n { NEVER } else { 5000 }) }));
        }
        m.put(with(&m, 200, person(BEN), lends(person(ANN), None, gives(EDIT, "/", NEVER))));
        m
    };
    let (a, b) = (many(false), many(true));
    assert_eq!(a.via(person(BEN), WRITE, "/").len(), MAX_LINES);
    assert_eq!(a.via(person(BEN), WRITE, "/"), b.via(person(BEN), WRITE, "/"));
    assert_eq!([a.until(person(BEN), WRITE, "/"), b.until(person(BEN), WRITE, "/")], [NEVER, NEVER]);
}

/// How far a program lets its word be lent is looked at whenever it is used: also for what was lent before.
#[test]
fn a_program_says_how_far_its_word_is_lent() {
    let mut m = page();
    let pay = 40;
    let word = |p: Power| Power { apps: vec![pay], ..p };
    let says = |lend: Lend| topic("g", Some(Topic { program: Some([7; 32]), own: true, words: vec![(pay, lend)], ..Topic::default() }));
    m.put(with(&m, 1, person(ANN), word(gives(0, "g", NEVER))));
    m.put(with(&m, 2, person(BEN), lends(person(ANN), None, word(gives(0, "g", NEVER)))));
    m.put(with(&m, 3, person(33), lends(person(BEN), None, word(gives(0, "g", NEVER)))));
    m.put(with(&m, 4, person(34), Power { all: true, ..gives(0, "/", NEVER) }));
    let have = |m: &Map| [ANN, BEN, 33, 34].map(|n| m.until(person(n), pay, "g") == NEVER);
    assert_eq!(have(&m), [true; 4]);
    for (lend, who) in [(Lend::Any, [true; 4]), (Lend::Once, [true, true, false, true]), (Lend::Never, [true, false, false, false])] {
        m.put(says(lend));
        assert_eq!(have(&m), who, "{lend:?}");
    }
    let lent = |m: &Map, by: u8| m.change(by, vec![], with(m, 9, person(35), lends(person(by), None, word(gives(0, "g", NEVER)))));
    m.put(with(&m, 5, person(ANN), gives(1 << ADMIT, "g", NEVER)));
    m.put(with(&m, 6, person(BEN), gives(1 << ADMIT, "g", NEVER)));
    assert_eq!(lent(&m, ANN), Err(Why::Lent));
    m.put(says(Lend::Once));
    assert_eq!([lent(&m, ANN), lent(&m, BEN)], [OK, Err(Why::Lent)]);
    // Nor does who was lent it get around that by a gift
    let given = |m: &Map, by: u8| m.change(by, vec![], with(m, 9, person(35), word(gives(0, "g", NEVER))));
    assert_eq!([given(&m, ANN), given(&m, BEN)], [OK, Err(Why::Lent)]);
    // To an agent it isn't even given
    m.put(says(Lend::Never));
    m.put(to(agent(50, ANN, has(&[], vec![]))));
    m.put(with(&m, 7, person(50), word(gives(0, "g", NEVER))));
    assert_eq!(m.until(key(50), pay, "g"), NOT_HELD);
}

// Agents, and who is in

/// What an agent was given counts only while whoever answers for it is in there, and while it has a key. What it lent goes with it.
#[test]
fn what_an_agent_was_given_rests_without_its_person() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT, "g", NEVER)]))]));
    m.put(to(agent(50, ANN, has(&[(TEAM, NEVER)], vec![gives(EDIT, "g", NEVER)]))));
    m.put(with(&m, 9, person(33), lends(person(50), None, gives(EDIT, "g", NEVER))));
    let have = |m: &Map| [(key(50), "g"), (key(50), "/"), (person(33), "g")].map(|(who, at)| m.until(who, WRITE, at) == NEVER);
    // (the team writes on the page, where Ann isn't)
    assert_eq!(have(&m), [true, false, true]);
    let mut away = m.clone();
    away.put(to(vec![(person(ANN), has(&[], vec![gives(EDIT, "h", NEVER)]))]));
    assert_eq!(have(&away), [false; 3]);
    away.put(to(vec![(person(ANN), Row { inside: vec![(ROOT.to_vec(), NO_TIE)], ..Row::default() })]));
    assert_eq!(have(&away), [true; 3]);
    for gone in [to(vec![(key(50), Row { flags: GONE, ..Row::default() })]), to(vec![(person(ANN), Row { flags: GONE, ..Row::default() })])] {
        let mut m = m.clone();
        m.put(gone);
        assert_eq!(have(&m), [false; 3]);
    }
}

/// An agent is another user: its person gives it nothing by making it, and lends it what they have.
#[test]
fn an_agent_gets_nothing_by_being_made() {
    let m = page();
    let with_it = |what: Row| m.change(ANN, vec![], to(agent(50, ANN, what)));
    assert_eq!(with_it(has(&[], vec![lends(person(ANN), None, Power { all: true, ..gives(0, "/", NEVER) })])), OK);
    assert_eq!([with_it(has(&[], vec![gives(EDIT, "/", NEVER)])), with_it(has(&[(TEAM, NEVER)], vec![]))], [Err(Why::Door), Err(Why::Door)]);
    assert_eq!(with_it(has(&[], vec![lends(person(OWNER), None, gives(1 << GOVERN, "/", NEVER))])), Err(Why::Theirs));
}

/// A sign-in makes an agent and lends it what an unconfirmed device has: no service makes itself somebody's governor.
#[test]
fn an_agent_made_by_a_sign_in_has_what_such_a_device_has() {
    let m = page();
    let made = |words: u32| to(agent(50, OWNER, has(&[], vec![lends(person(OWNER), None, gives(words, "/", NEVER))])));
    let says = || vec![Fact::Vouched { key: [50; 32], person: [100 + OWNER; 32] }];
    assert_eq!([m.change(50, says(), made(EDIT)), m.change(50, says(), made(EDIT | 1 << GOVERN)), m.change(50, vec![], made(EDIT))], [OK, Err(Why::Gives), Err(Why::Theirs)]);
    // Where somebody lets it in, they need no more than that
    let waits = || vec![Fact::Asked { key: [50; 32], person: [100 + OWNER; 32] }];
    assert_eq!([m.change(ADMIN, waits(), made(EDIT)), m.change(ANN, waits(), made(EDIT))], [OK, Err(Why::Door)]);
}

/// Where a sign-in is enough to come in, it is enough to give one's agent another key, which is then as unsure.
#[test]
fn a_device_that_only_signed_in_answers_for_an_agent() {
    let mut m = page();
    m.put(to(agent(50, ANN, has(&[], vec![]))));
    m.put(to(vec![(key(40), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(ANN) })]));
    let rekeyed = |unsure: u16| to(vec![(key(50), Row { flags: GONE, ..Row::default() }), (key(51), Row { flags: ACTS | JOINED | unsure, ..acts(50) })]);
    assert_eq!([m.change(40, vec![], rekeyed(UNCONFIRMED)), m.change(40, vec![], rekeyed(0))], [OK, Err(Why::Theirs)]);
    // Nor does it confirm the one that there is
    let mut unsure = m.clone();
    unsure.put(rekeyed(UNCONFIRMED));
    assert_ne!(unsure.change(40, vec![], to(vec![(key(51), acts(50))])), OK);
    assert_eq!(unsure.change(ANN, vec![], to(vec![(key(51), acts(50))])), OK);
    // Where somebody has to let each device in, its word is none
    m.put(rule("/", vec![only(7, 1 << ENTER, vec![Way::Here])]));
    assert_ne!(m.change(40, vec![], rekeyed(UNCONFIRMED)), OK);
}

/// An agent is let rest by whoever lets people in and could give it all that it was given, and by nobody who couldn't.
#[test]
fn who_could_give_it_all_lets_an_agent_rest() {
    for (words, admin) in [(EDIT, OK), (EDIT | 1 << GOVERN, Err(Why::Theirs))] {
        let mut m = page();
        let given = || has(&[], vec![gives(words, "/", NEVER)]);
        m.put(to(agent(50, ANN, given())));
        let rests = || to(vec![(person(50), Row { flags: AGENT, inside: vec![(ROOT.to_vec(), NO_TIE)], ..given() })]);
        assert_eq!([OWNER, ADMIN, BEN].map(|by| m.change(by, vec![], rests())), [OK, admin, Err(Why::Theirs)]);
    }
}

/// Whoever was removed and comes back by an invitation has what it gives, and what everybody has by signing in.
#[test]
fn whoever_comes_back_has_what_all_have_who_sign_in() {
    let mut m = page();
    m.put(to(vec![(Who::Set(SIGNED_IN), has(&[(40, NEVER)], vec![])), (Who::Set(40), has(&[], vec![gives(EDIT, "/", NEVER)])), (Who::Set(41), Row { flags: INVITATION, ..has(&[], vec![gives(1, "/", NEVER)]) })]));
    m.put(to(vec![(person(33), Row { flags: GONE, ..Row::default() })]));
    let back = || to(vec![(key(60), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(33) }), (person(33), has(&[], vec![gives(1, "/", NEVER)]))]);
    let (signs_in, shows) = (Fact::Vouched { key: [60; 32], person: [133; 32] }, Fact::Shown { who: person(33), set: 41 });
    assert_eq!(m.change(60, vec![signs_in.clone(), shows], back()), OK);
    assert_ne!(m.change(60, vec![signs_in], back()), OK);
}

/// The last of several powers that stood in one place ends, and what was lent from them names the first again, which is gone too: nobody lends that anew.
#[test]
fn a_loan_from_what_is_gone_is_no_new_one() {
    let mut m = page();
    m.put(with(&m, 2, person(ANN), gives(LETS, "g", NEVER)));
    m.put(with(&m, 9, person(BEN), lends(person(ANN), Some(2), gives(1 << WRITE, "g", NEVER))));
    let mut ends = without(&m, 2, person(ANN));
    ends.extend(with(&m, 9, person(BEN), lends(person(ANN), Some(1), gives(1 << WRITE, "g", NEVER))));
    assert_eq!(m.change(OWNER, vec![], ends.clone()), OK);
    m.put(ends);
    assert_eq!(m.until(key(BEN), WRITE, "g"), NOT_HELD);
}

/// By a loan somebody says how people come in and what others agree to, as its person would, and by a tied one nothing that stays.
#[test]
fn a_loan_is_enough_to_make_a_rule() {
    let mut m = page();
    m.put(to(agent(50, OWNER, has(&[], vec![]))));
    m.put(with(&m, 9, person(50), lends(person(OWNER), None, gives(ALL, "/", NEVER))));
    let asks = |word: Word| rule("/", vec![only(7, 1 << word, vec![agree(GOVERNORS, 1)])]);
    assert_eq!([m.change(50, vec![], asks(ENTER)), m.change(50, vec![], asks(WRITE))], [OK, OK]);
    m.put(with(&m, 9, person(50), tied(lends(person(OWNER), None, gives(ALL, "/", NEVER)))));
    assert_eq!([m.change(50, vec![], asks(ENTER)), m.change(50, vec![], asks(WRITE))], [Err(Why::Tied), Err(Why::Tied)]);
}

/// Whoever is let in by a tied loan is in for as long as it has a line, and two that hold up only each other are in nowhere.
#[test]
fn a_tied_admission_ends_with_its_loan() {
    let mut m = page();
    m.put(to(vec![(Who::Set(MEMBERS), has(&[], vec![gives(1 << WRITE, "g", NEVER)]))]));
    m.put(to(agent(50, ADMIN, has(&[], vec![]))));
    m.put(with(&m, 9, person(50), tied(lends(person(ADMIN), None, gives(LETS, "/", NEVER)))));
    let into = |tie: Id| to(vec![(key(60), Row { flags: JOINED, inside: vec![(b"g".to_vec(), tie)], ..Row::default() })]);
    assert_eq!([m.change(50, vec![], into([9; 32])), m.change(50, vec![], into(NO_TIE)), m.change(50, vec![], into([8; 32]))], [OK, Err(Why::Tied), Err(Why::Door)]);
    m.put(into([9; 32]));
    assert_eq!([m.until(key(60), WRITE, "g"), m.until(key(60), WRITE, "h")], [NEVER, NOT_HELD]);
    m.put(without(&m, 9, person(50)));
    assert_eq!(m.until(key(60), WRITE, "g"), NOT_HELD);
    // Each was let in by what the other lent, and has `admit` only by being in
    let mut ring = page();
    ring.put(to(vec![(Who::Set(MEMBERS), has(&[], vec![gives(1 << ADMIT, "g", NEVER)]))]));
    for (a, b) in [(60, 61), (61, 60)] {
        ring.put(to(vec![(key(a), Row { flags: JOINED, inside: vec![(b"g".to_vec(), [a; 32])], ..Row::default() })]));
        ring.put(with(&ring, a, key(a), tied(lends(key(b), None, gives(1 << ADMIT, "g", NEVER)))))
    }
    assert_eq!([60, 61].map(|n| ring.until(key(n), ADMIT, "g")), [NOT_HELD, NOT_HELD]);
}

/// Nobody who decides is named by a tied loan.
#[test]
fn a_tied_loan_says_nothing_that_stays() {
    let mut m = page();
    m.put(to(agent(50, OWNER, has(&[], vec![]))));
    let lent = || lends(person(OWNER), None, gives(ALL, "/", NEVER));
    let writes = || rule("g", vec![only(3, 1 << WRITE, vec![Way::Here, Way::Above])]);
    m.put(with(&m, 9, person(50), tied(lent())));
    assert_eq!([m.change(50, vec![], writes()), m.change(50, vec![], with(&m, 8, person(33), lends(person(50), None, gives(EDIT, "/", NEVER))))], [Err(Why::Tied), OK]);
    // What it begins is its person's
    let begins = |who: Who| topic("g", Some(Topic { own: true, owner: Some(who), ..Topic::default() }));
    assert_eq!([m.change(50, vec![], begins(person(OWNER))), m.change(50, vec![], begins(person(50)))], [OK, Err(Why::Tied)]);
    // Who reads it may be said by it too: of a topic's settings only its order names who decides, and that the fold looks at
    assert_eq!(m.change(50, vec![], topic("g", Some(Topic { own: true, sets: true, owner: Some(person(OWNER)), ..Topic::default() }))), OK);
    m.put(with(&m, 9, person(50), lent()));
    assert_eq!([m.change(50, vec![], writes()), m.change(50, vec![], begins(person(50)))], [OK, OK]);
}

/// What everybody has whose topic it is, they have there and below it, and nowhere else.
#[test]
fn whose_a_topic_is_has_what_the_owner_has() {
    let mut m = page();
    m.put(to(vec![(Who::Set(OWNERS), has(&[], vec![gives(ALL, "*", NEVER)]))]));
    m.put(topic("g", Some(Topic { own: true, owner: Some(person(BEN)), ..Topic::default() })));
    m.put(topic("g/a", Some(Topic { own: true, owner: Some(person(ANN)), ..Topic::default() })));
    assert_eq!(["g", "g/x", "g/a", "h"].map(|at| m.until(key(BEN), GOVERN, at)), [NEVER, NEVER, NOT_HELD, NOT_HELD]);
    assert_eq!(index::holders(&Side::new(&m, None), GOVERN, b"g/a/b", NOW).iter().filter(|h| h.0 == person(ANN)).count(), 1);
}

/// The verdict says by which powers, each with its whole line; and whoever names some goes by no other.
#[test]
fn a_change_goes_by_the_powers_that_it_names() {
    let mut m = page();
    m.put(with(&m, 1, person(ANN), gives(LETS, "g", NEVER)));
    m.put(with(&m, 2, person(ANN), gives(1 << READ, "/", NEVER)));
    let used = |v: Verdict| (v.refused.map(|no| no.why), v.used.iter().map(|id| id[0]).collect::<Vec<_>>());
    assert_eq!(used(m.change_by(ANN, &[1], dan(EDIT, "g"))), (None, vec![1]));
    assert_eq!(used(m.change_by(ANN, &[2], dan(EDIT, "g"))), (Some(Why::Door), vec![]));
    // A loan with what it comes from
    m.put(with(&m, 3, person(BEN), lends(person(ANN), Some(1), gives(LETS, "g", NEVER))));
    let on = with(&m, 4, person(33), lends(person(BEN), None, gives(1 << WRITE, "g", NEVER)));
    assert_eq!(used(m.change_by(BEN, &[], on)), (None, vec![1, 3]));
    // What is decided goes by no power of whoever brings it
    m.put(rule("h", vec![only(7, 1 << WRITE | 1 << ADMIT, vec![agree(GOVERNORS, 2)])]));
    let decided = gained(&m, &asked(BEN, &[7], dan(1 << WRITE, "h")));
    assert_eq!(used(decided), (None, vec![]));
    // Also where they have it themselves
    m.put(with(&m, 5, person(ANN), gives(LETS, "h", NEVER)));
    let own = gained(&m, &asked(ANN, &[7], dan(1 << WRITE, "h")));
    assert_eq!(used(own), (None, vec![]));
}

/// Each device numbers sets by itself. So a verdict is the same whichever of two sets has the lower number.
#[test]
fn a_verdict_says_nothing_of_the_numbers_of_sets() {
    let verdicts = |m: &Map, by: u8, one: (u32, &str), two: (u32, &str)| {
        [(GUESTS, VOTERS), (VOTERS, GUESTS)].map(|(a, b)| {
            let set = |n: u8, set: u32, (words, at): (u32, &str)| with(m, n, Who::Set(set), gives(words, at, NEVER));
            let v = gained(m, &asked(by, &[], set(8, a, one).into_iter().chain(set(9, b, two)).collect()));
            (v.refused.map(|no| no.why), v.asks.iter().map(|id| id[0]).collect::<Vec<_>>(), v.used)
        })
    };
    // By two powers under one agreement: whichever comes first asks for it, and would be all that used a power
    let mut m = page();
    m.put(rule("h", vec![only(7, 1 << WRITE | 1 << ADMIT, vec![agree(GOVERNORS, 2)])]));
    m.put(with(&m, 5, person(ANN), gives(LETS, "h/a", NEVER)));
    m.put(with(&m, 6, person(ANN), gives(LETS, "h/b", NEVER)));
    let [low, high] = verdicts(&m, ANN, (1 << WRITE, "h/a"), (1 << WRITE, "h/b"));
    assert_eq!((low.0, &low.1), (None, &vec![7]));
    assert_eq!(low, high);
    // `write` at `g` is for who decides there or above, and `bind` for those above alone: so these are enough, whoever was asked first
    let mut m = page();
    m.put(to(vec![(key(50), acts(50)), (person(50), has(&[], vec![gives(1 << ADMIT, "/", NEVER)]))]));
    m.put(rule("/", vec![only(2, 1 << WRITE | 1 << BIND | 1 << GOVERN, vec![agree(GOVERNORS, 2)])]));
    m.put(rule("g", vec![only(1, 1 << WRITE, vec![Way::Above, agree(GOVERNORS, 2)]), only(3, 1 << GOVERN, vec![Way::Here, Way::Above])]));
    let [low, high] = verdicts(&m, 50, (1 << WRITE, "g"), (1 << BIND, "g"));
    assert_eq!((low.0, &low.1), (None, &vec![2]));
    assert_eq!(low, high);
}

/// What somebody may do by one line of theirs says nothing of another one, also where both end in the same loan.
#[test]
fn a_line_is_asked_by_itself() {
    let mut m = page();
    // (who governs from above asks nobody here: by the first power they do, by the second they don't)
    m.put(with(&m, 1, person(34), gives(1 << BIND | 1 << GOVERN, "/", NEVER)));
    m.put(with(&m, 2, person(34), gives(1 << BIND, "g", NEVER)));
    m.put(with(&m, 3, person(35), lends(person(34), None, gives(1 << BIND | 1 << GOVERN, "/", NEVER))));
    m.put(to(vec![(key(34), acts(34)), (key(35), acts(35))]));
    m.put(rule("g", vec![only(7, 1 << BIND, vec![Way::Above, agree(GOVERNORS, 2)])]));
    let side = Side::new(&m, None);
    let may = |n: u8, line: Option<&[u8]>| {
        let links: Option<Vec<Id>> = line.map(|l| l.iter().map(|n| [*n; 32]).collect());
        let by = links.as_ref().map_or(Use::Act, |links| Use::Line(links));
        m_id_of(side.may_by(&side.reach(&key(n)), BIND, &[], b"g", &Given { met: &[], from: None }, NOW, by))
    };
    let (free, asks) = ((NEVER, vec![]), (NOT_HELD, vec![7]));
    assert_eq!([may(34, None), may(34, Some(&[1])), may(34, Some(&[2]))], [free.clone(), free.clone(), asks.clone()]);
    assert_eq!([may(35, None), may(35, Some(&[1, 3])), may(35, Some(&[2, 3]))], [free.clone(), free, asks]);
}
fn m_id_of((until, asks): (i64, Vec<Id>)) -> (i64, Vec<u8>) {
    (until, asks.iter().map(|id| id[0]).collect())
}

/// A power ends by whom it names, by who stands above it on its line, by who governs there, and by who could give it. Nobody else ends it.
#[test]
fn who_may_end_a_power() {
    let mut m = page();
    m.put(with(&m, 1, person(ANN), gives(EDIT, "g", NEVER)));
    m.put(with(&m, 2, person(BEN), lends(person(ANN), Some(1), gives(EDIT, "g", NEVER))));
    m.put(with(&m, 3, person(33), lends(person(BEN), None, gives(EDIT, "g", NEVER))));
    m.put(to(vec![(key(33), acts(33)), (key(34), acts(34)), (person(34), has(&[], vec![gives(EDIT, "/", NEVER)]))]));
    let ends = |by: u8, n: u8, who: u8| m.change(by, vec![], without(&m, n, person(who)));
    assert_eq!([33, BEN, ANN, OWNER].map(|by| ends(by, 3, 33)), [OK, OK, OK, OK]);
    // (who lets in there could give no loan of somebody else's)
    assert_eq!([ADMIN, 34].map(|by| ends(by, 3, 33)), [Err(Why::Takes), Err(Why::Takes)]);
    // What was given, an administrator takes back who could give it, and nobody below it does
    assert_eq!([ANN, ADMIN, OWNER].map(|by| ends(by, 1, ANN)), [OK, OK, OK]);
    assert_eq!([BEN, 34].map(|by| ends(by, 1, ANN)), [Err(Why::Door), Err(Why::Door)]);
    // `grp:members` names nobody: no newcomer ends it for all
    m.put(with(&m, 5, Who::Set(MEMBERS), gives(EDIT, "/", NEVER)));
    assert_ne!(m.change(ANN, vec![], without(&m, 5, Who::Set(MEMBERS))), OK);
    // Where a seal stands on what is given, nobody ends anything, their own neither
    m.put(rule("g", vec![only(7, 1 << ADMIT, vec![])]));
    for (by, n, who) in [(ANN, 1, ANN), (33, 3, 33), (OWNER, 1, ANN)] {
        assert_ne!(m.change(by, vec![], without(&m, n, person(who))), OK, "{by}");
    }
}

// What somebody shows, and what it is no word for

/// Whoever shows that they are in a set, or were invited, is believed that and nothing else: the rest of what the entry says of them takes what it takes from anybody.
#[test]
fn what_is_shown_stands_for_itself_alone() {
    let mut m = page();
    let mine = || gives(1, "/", NEVER);
    m.put(to(vec![
        (Who::Set(41), Row { flags: INVITATION, ..has(&[], vec![gives(1, "g", NEVER)]) }), (Who::Set(40), Row { flags: ELSEWHERE, ..has(&[(42, NEVER)], vec![]) }), (Who::Set(42), has(&[], vec![gives(1 << MODERATE, "h", NEVER)])),
        (Who::Set(VOTERS), has(&[], vec![])), (person(OWNER), has(&[(VOTERS, NEVER)], vec![gives(ALL, "/", NEVER)])), (person(ANN), has(&[(40, NEVER)], vec![gives(EDIT, "/", NEVER)])),
    ]));
    m.put(rule("/", vec![plain(7, 1 << MODERATE, vec![agree(VOTERS, 1)])]));
    let shown = |who: Who, set: u32| vec![Fact::Shown { who, set }];
    // An invitation gives once what it gives, and puts nobody among those who vote
    let ben = |sets: &[(u32, i64)], times: usize| to(vec![(person(BEN), has(sets, [vec![mine()], vec![gives(1, "g", NEVER); times]].concat()))]);
    let takes = |by: u8, sets: &[(u32, i64)], times: usize| m.change(by, shown(person(BEN), 41), ben(sets, times));
    assert_eq!([takes(BEN, &[], 1), takes(BEN, &[], 2), takes(BEN, &[(VOTERS, NEVER)], 1)], [OK, Err(Why::Door), Err(Why::Door)]);
    // (by whoever lets people in neither, without a word of those who vote)
    let votes = takes(ADMIN, &[(VOTERS, NEVER)], 1);
    assert!(votes != OK && votes == m.change(ADMIN, vec![], ben(&[(VOTERS, NEVER)], 1)), "{votes:?}");
    // Who shows what another log says now takes somebody out of its set, and nothing else from them
    let ann = |sets: &[(u32, i64)], may: Vec<Power>| to(vec![(person(ANN), has(sets, may))]);
    let out = |facts: Vec<Fact>, sets: &[(u32, i64)], may: Vec<Power>| m.change(BEN, facts, ann(sets, may));
    assert_eq!([out(shown(person(ANN), 40), &[], vec![gives(EDIT, "/", NEVER)]), out(vec![], &[], vec![gives(EDIT, "/", NEVER)])], [OK, Err(Why::Door)]);
    assert_eq!([out(shown(person(ANN), 40), &[], vec![]), out(shown(person(ANN), 40), &[(40, NEVER)], vec![])], [Err(Why::Door), Err(Why::Door)]);
    // Nor does whoever confirms a device of theirs put themselves anywhere by it
    m.put(to(vec![(key(30), Row { flags: ACTS | JOINED | UNCONFIRMED, ..acts(ANN) })]));
    let confirms = |sets: &[(u32, i64)]| {
        let mut edits = to(vec![(key(30), acts(ANN))]);
        edits.extend(ann(sets, vec![gives(EDIT, "/", NEVER)]));
        m.change(ANN, vec![Fact::Vouched { key: [30; 32], person: [100 + ANN; 32] }], edits)
    };
    assert_eq!([confirms(&[(40, NEVER)]), confirms(&[(40, NEVER), (VOTERS, NEVER)])], [OK, Err(Why::Door)]);
}

/// What a key had that was nobody's goes along to whoever signs in with it, its groups too.
#[test]
fn what_a_key_had_goes_to_who_signs_in_with_it() {
    let mut m = page();
    m.put(to(vec![(key(30), Row { flags: JOINED, inside: vec![(b"g".to_vec(), NO_TIE)], sets: vec![(TEAM, NEVER)], ..Row::default() })]));
    m.put(with(&m, 9, key(30), gives(1 << READ, "h", NEVER)));
    let signs_in = |sets: &[(u32, i64)]| {
        let mut edits = to(vec![(key(30), acts(33))]);
        edits.insert(person(33).key(), Some(Row { inside: vec![(ROOT.to_vec(), NO_TIE), (b"g".to_vec(), NO_TIE)], sets: sets.to_vec(), may: vec![[9; 32]], ..Row::default() }.write()));
        edits.insert(Power::key(&[9; 32]), Some(Power { who: person(33), ..gives(1 << READ, "h", NEVER) }.write()));
        m.change(30, vec![Fact::Vouched { key: [30; 32], person: [133; 32] }], edits)
    };
    assert_eq!([signs_in(&[(TEAM, NEVER)]), signs_in(&[(TEAM, NEVER), (GUESTS, NEVER)])], [OK, Err(Why::Door)]);
}

/// Whoever lets in a device that only signed in says by it that it is its person's only if they have what that person has. Where a sign-in is enough they let it in all the same.
#[test]
fn letting_in_a_device_confirms_it_by_who_has_what_its_person_has() {
    let mut m = page();
    m.put(comes_in(vec![Way::Named, agree(GOVERNORS, 2)]));
    let new = |unsure: u16| to(vec![(key(30), Row { flags: ACTS | JOINED | unsure, ..acts(OWNER) })]);
    assert_eq!([m.change(ADMIN, asks(30, OWNER), new(UNCONFIRMED)), m.change(ADMIN, asks(30, OWNER), new(0))], [OK, Err(Why::Gives)]);
    assert_eq!(m.change(OWNER, asks(30, OWNER), new(0)), OK);
}

/// A power that says the same as one that ends is another one: who may do neither does not do both.
#[test]
fn a_power_is_not_put_in_the_place_of_its_like_by_anybody() {
    let mut m = page();
    m.put(with(&m, 1, person(ANN), gives(EDIT, "g", NEVER)));
    let again = |by: u8| {
        let mut row = Row::read(&m.get(&person(ANN).key()).unwrap()).unwrap();
        row.may.iter_mut().filter(|id| **id == [1; 32]).for_each(|id| *id = [7; 32]);
        let power = Power { who: person(ANN), ..gives(EDIT, "g", NEVER) };
        m.change(by, vec![], Edits::from([(person(ANN).key(), Some(row.write())), (Power::key(&[7; 32]), Some(power.write()))]))
    };
    assert_eq!([BEN, ADMIN, OWNER].map(again), [Err(Why::Door), OK, OK]);
}

/// A ban holds whoever it is about: they don't lift it from a key or an agent of theirs, and who lets people in does.
#[test]
fn nobody_lifts_a_ban_from_their_own() {
    let mut m = page();
    let device = |ban: u16| to(vec![(key(30), Row { flags: ACTS | JOINED | ban, ..acts(ANN) })]);
    m.put(device(BANNED));
    assert_eq!([m.change(ANN, vec![], device(0)), m.change(ADMIN, vec![], device(0))], [Err(Why::Door), OK]);
    m.put(device(0));
    assert_eq!(m.change(ANN, vec![], device(BANNED)), OK);
    let robot = |ban: u16| to(vec![(person(50), Row { flags: AGENT | ban, whose: Some([100 + ANN; 32]), inside: vec![(ROOT.to_vec(), NO_TIE)], ..Row::default() })]);
    m.put(to(agent(50, ANN, has(&[], vec![]))));
    m.put(robot(BANNED));
    assert_eq!([m.change(ANN, vec![], robot(0)), m.change(ADMIN, vec![], robot(0))], [Err(Why::Door), OK]);
}

/// Who was removed was removed from the whole log: to be given something at a place brings back nobody, unless who gives it lets people in at `/`.
#[test]
fn a_place_brings_back_nobody_who_was_removed() {
    let mut m = page();
    m.put(to(vec![(person(ANN), has(&[], vec![gives(LETS, "g", NEVER)]))]));
    let given = || to(vec![(person(33), has(&[], vec![gives(EDIT, "g", NEVER)]))]);
    assert_eq!(m.change(ANN, vec![], given()), OK);
    m.put(to(vec![(person(33), Row { flags: GONE, ..Row::default() })]));
    assert_eq!([ANN, ADMIN].map(|by| m.change(by, vec![], given())), [Err(Why::Door), OK]);
}

/// Who stands above a loan by a power ends it while that power holds, and while they go by it.
#[test]
fn what_is_over_stands_above_no_loan() {
    for (until, by, ends) in [(NEVER, 1, OK), (NEVER, 8, Err(Why::Takes)), (NOW - 1, 1, Err(Why::Takes))] {
        let mut m = page();
        m.put(with(&m, 1, person(ANN), gives(EDIT, "g", until)));
        m.put(with(&m, 8, person(ANN), gives(EDIT, "h", NEVER)));
        m.put(with(&m, 2, person(BEN), lends(person(ANN), Some(1), gives(EDIT, "g", NEVER))));
        m.put(with(&m, 5, person(BEN), gives(EDIT, "/", NEVER)));
        m.put(with(&m, 3, person(33), lends(person(BEN), None, gives(EDIT, "g", NEVER))));
        assert_eq!(said(m.change_by(ANN, &[by], without(&m, 3, person(33)))), ends, "{until} by {by}");
    }
}

/// Whoever is in by a tied loan alone has what those have who are in, and leaves nothing behind by it: no gift, and nobody let in for longer than they are.
#[test]
fn a_guest_by_a_tied_loan_leaves_nothing() {
    let mut m = page();
    m.put(to(vec![(Who::Set(MEMBERS), has(&[], vec![gives(LETS | 1 << INTRODUCE, "g", NEVER)]))]));
    m.put(to(agent(50, ADMIN, has(&[], vec![]))));
    m.put(with(&m, 9, person(50), tied(lends(person(ADMIN), None, gives(LETS, "/", NEVER)))));
    let into = |n: u8, tie: Id| to(vec![(key(n), Row { flags: JOINED, inside: vec![(b"g".to_vec(), tie)], ..Row::default() })]);
    let gift = || to(vec![(person(33), has(&[], vec![gives(EDIT, "g", NEVER)]))]);
    let mut lasting = m.clone();
    lasting.put(into(60, NO_TIE));
    assert_eq!([lasting.change(60, vec![], gift()), lasting.change(60, vec![], into(61, NO_TIE))], [OK, OK]);
    m.put(into(60, [9; 32]));
    assert_eq!([m.until(key(60), WRITE, "g"), m.until(key(60), ADMIT, "g")], [NEVER, NEVER]);
    assert_eq!([m.change(60, vec![], gift()), m.change(60, vec![], into(61, NO_TIE))], [Err(Why::Tied), Err(Why::Tied)]);
    // They lend it, and let in others for as long as they are in themselves
    let loan = || with(&m, 8, person(33), lends(key(60), None, gives(EDIT, "g", NEVER)));
    assert_eq!([m.change(60, vec![], loan()), m.change(60, vec![], into(61, [9; 32]))], [OK, OK]);
    // What they begin is of whom that loan came from
    let begins = |who: Who| m.change(60, vec![], topic("g/t", Some(Topic { owner: Some(who), ..Topic::default() })));
    assert_eq!([begins(person(ADMIN)), begins(key(60))], [OK, Err(Why::Door)]);
    let mut after = m.clone();
    after.put(loan());
    after.put(into(61, [9; 32]));
    let have = |m: &Map| [key(60), key(61), person(33)].map(|who| m.until(who, WRITE, "g"));
    assert_eq!(have(&after), [NEVER; 3]);
    after.put(without(&after, 9, person(50)));
    assert_eq!(have(&after), [NOT_HELD; 3]);
}

/// How many lines are made longer by a loan, and how often lines are worked out, for this.
fn work_of(ask: impl FnOnce()) -> (usize, usize) {
    crate::lines::WORK.with(|w| w.set((0, 0)));
    ask();
    crate::lines::WORK.with(|w| w.get())
}

/// Somebody with many powers lends many times by all that they have: each loan follows the lines that say something, and not every power.
#[test]
fn loans_by_all_that_somebody_has_cost_no_square() {
    let n = 80;
    let mut m = Map::default();
    for i in 1..=n {
        m.put(with(&m, i, person(50), gives(EDIT, "/", 5000 + i as i64)));
        m.put(with(&m, 100 + i, person(51), lends(person(50), None, gives(EDIT, "/", NEVER))));
    }
    let (longer, _) = work_of(|| assert_eq!(m.until(person(51), WRITE, "/"), 5000 + n as i64));
    assert!(longer <= 4 * n as usize, "{longer}");
}

/// Many who each let in the next by a tied loan: each is worked out a few times, however long the row is.
#[test]
fn a_row_of_tied_admissions_costs_no_square() {
    let n = 160;
    let mut m = page();
    m.put(to(vec![(Who::Set(MEMBERS), has(&[], vec![gives(1 << ADMIT, "g", NEVER)]))]));
    for i in 0..n {
        // (the first has the highest id: whoever goes through them by their ids meets each before the one that it hangs on)
        let (who, tie) = (key(60 + i), 255 - i);
        m.put(to(vec![(who.clone(), Row { flags: JOINED, inside: vec![(b"g".to_vec(), [tie; 32])], ..Row::default() })]));
        m.put(with(&m, tie, who, tied(lends(if i == 0 { person(ADMIN) } else { key(59 + i) }, None, gives(1 << ADMIT, "g", NEVER)))));
    }
    let last = || m.until(key(59 + n), ADMIT, "g");
    let (_, worked) = work_of(|| assert_eq!(last(), NEVER));
    assert!(worked <= 12 * n as usize, "{worked}");
}

// The bytes that `packages/authority/src/rights.ts` writes (its tests have the same)

#[test]
fn rows_have_one_form() {
    let ids = |all: &[u8]| -> Vec<u8> { [all.len() as u8, 0].into_iter().chain(all.iter().flat_map(|n| [*n; 32])).collect() };
    let one = Row {
        flags: JOINED | ACTS, whose: Some([5; 32]), came: None, inside: vec![(b"/".to_vec(), [6; 32]), (b"games".to_vec(), NO_TIE)],
        sets: vec![(18, NEVER), (20, 7)], may: vec![[3; 32], [9; 32]],
    };
    let bytes = [
        &[8u8, 2, 1][..], &[5; 32], &[2, 0, 1, 0, 47], &[6; 32], &[5, 0], b"games", &[0; 32], &[2, 0, 18, 0, 0, 0], &NEVER.to_le_bytes(),
        &[20, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0], &ids(&[3, 9]),
    ].concat();
    assert_eq!((one.write(), Row::read(&bytes)), (bytes.clone(), Some(one)));
    assert_eq!(Row::read(&bytes[..bytes.len() - 1]), None);

    let given = Power {
        who: Who::Set(18), all: true, role: true, apps: vec![40, 41], but: 1 << WRITE, but_apps: vec![50], lends: 0, laws: vec![[7; 32], [8; 32]], only: vec![narrowing("path", "\u{1}\0a")], ..gives(1 << READ, "/", 9)
    };
    let bytes = [&[1u8, 18, 0, 0, 0, 33, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 40, 0, 0, 0, 41, 0, 0, 0, 2, 0, 0, 0, 1, 0, 50, 0, 0, 0, 1, 0, 47][..], &ids(&[7, 8]), &[1, 0, 4, 0], b"path", &[3, 0, 1, 0, 97]].concat();
    assert_eq!((given.write(), Power::read(&bytes)), (bytes, Some(given)));
    // What counts uses has one size
    let counts = |any: usize| Power::read(&narrowed(&[&Rc::new(Narrowing { of: vec![], any: vec![1; any] })], gives(1, "/", 9)).write()).is_some();
    assert_eq!([counts(COUNT), counts(COUNT - 1), counts(0)], [true, false, false]);
    // Narrowings have a bound: every line that is told carries them
    let wide = |n: usize| Power::read(&narrowed(&[&narrowing("path", &"a".repeat(n))], gives(1, "/", 9)).write()).is_some();
    assert_eq!([wide(MAX_ONLY_BYTES - 8), wide(MAX_ONLY_BYTES - 7)], [true, false]);
    let words = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 97];
    let lent = Power { who: key(1), lends: 3, ..tied(lends(key(2), Some(4), gives(1 << WRITE, "a", 9))) };
    let bytes = [&[3u8][..], &[1; 32], &[12, 3, 9, 0, 0, 0, 0, 0, 0, 0], &words, &[3], &[2; 32], &[4; 32], &[0, 0, 0, 0]].concat();
    assert_eq!((lent.write(), Power::read(&bytes)), (bytes, Some(lent.clone())));
    let mine = Power { loan: lent.loan.clone().map(|l| Loan { from: LentFrom::Me, ..l }), ..lent };
    let bytes = [&[3u8][..], &[1; 32], &[10, 3, 9, 0, 0, 0, 0, 0, 0, 0], &words, &[3], &[2; 32], &[0, 0, 0, 0]].concat();
    assert_eq!((mine.write(), Power::read(&bytes)), (bytes, Some(mine)));

    let owned = Topic { own: true, owner: Some(key(1)), words: vec![(40, Lend::Any), (41, Lend::Never)], ..Topic::default() };
    let bytes = [&[9u8, 3][..], &[1; 32], &[2, 0, 40, 0, 0, 0, 0, 41, 0, 0, 0, 2]].concat();
    assert_eq!((owned.write(), Topic::read(&bytes)), (bytes, Some(owned)));
    assert_eq!(Topic { sets: true, ..Topic::default() }.write(), vec![2, 0, 0]);
}

// The lists that stand in place of the library's (`small.rs`)

/// Each has its number beside what it is sorted by, so ties that change places are seen.
#[test]
fn a_sort_gives_what_the_librarys_gives() {
    let mut d = Dice(0x9e37_79b9_7f4a_7c15);
    for n in (0..70).chain([127, 128, 129, 1000, 4097]) {
        for most in [1, 2, 5, 50, 1 << 40] {
            let mut all: Vec<(u64, usize)> = (0..n).map(|i| (d.below(most), i)).collect();
            let mut same = all.clone();
            same.sort_by(|a, b| a.0.cmp(&b.0));
            small::sort_by(&mut all, |a, b| a.0.cmp(&b.0));
            assert_eq!(all, same, "{n} below {most}");
            // In order already, and the other way round
            small::sort_by(&mut all, |a, b| a.0.cmp(&b.0));
            assert_eq!(all, same, "{n} below {most}");
            same.sort_by(|a, b| b.0.cmp(&a.0));
            small::sort_by(&mut all, |a, b| b.0.cmp(&a.0));
            assert_eq!(all, same, "{n} below {most}");
        }
    }
}

/// Of two values for one key the last stays, also where many are collected at once.
#[test]
fn a_map_does_what_the_librarys_does() {
    let mut d = Dice(7);
    for most in [1, 3, 20, 400] {
        let some = |d: &mut Dice| -> Vec<(Vec<u8>, u64)> { (0..d.below(2 * most)).map(|_| (d.below(most).to_be_bytes().to_vec(), d.below(1000))).collect() };
        let same = |mine: &small::Map<Vec<u8>, u64>, tree: &BTreeMap<Vec<u8>, u64>| {
            assert_eq!(mine.clone().into_vec(), tree.clone().into_iter().collect::<Vec<_>>());
            assert!(mine.keys().eq(tree.keys()));
        };
        for _ in 0..50 {
            let all = some(&mut d);
            let (mut mine, mut tree) = (small::Map::from(all.clone()), all.into_iter().collect::<BTreeMap<_, _>>());
            same(&mine, &tree);
            for _ in 0..100 {
                let (k, v) = (d.below(most).to_be_bytes().to_vec(), d.below(1000));
                match d.below(5) {
                    0 => assert_eq!(mine.remove(&k[..]), tree.remove(&k[..])),
                    1 => {
                        *mine.or_default(k.clone()) += v;
                        *tree.entry(k).or_default() += v
                    }
                    2 => assert_eq!(mine.get(&k[..]), tree.get(&k[..])),
                    _ => {
                        mine.insert(k.clone(), v);
                        tree.insert(k, v);
                    }
                }
            }
            same(&mine, &tree);
            let more = some(&mut d);
            mine.extend(more.clone());
            tree.extend(more);
            same(&mine, &tree);
            mine.retain(|_, v| *v % 3 != 0);
            tree.retain(|_, v| *v % 3 != 0);
            same(&mine, &tree);
        }
    }
}

#[test]
fn a_set_does_what_the_librarys_does() {
    let mut d = Dice(11);
    for most in [1, 3, 20, 400] {
        let some = |d: &mut Dice| -> Vec<u64> { (0..d.below(2 * most)).map(|_| d.below(most)).collect() };
        let mut before: Option<(small::Set<u64>, BTreeSet<u64>)> = None;
        for _ in 0..50 {
            let all = some(&mut d);
            let (mut mine, mut tree) = (small::Set::from(all.clone()), all.into_iter().collect::<BTreeSet<_>>());
            for _ in 0..100 {
                let k = d.below(most);
                match d.below(3) {
                    0 => assert_eq!(mine.remove(&k), tree.remove(&k)),
                    1 => assert_eq!(mine.contains(&k), tree.contains(&k)),
                    _ => assert_eq!(mine.insert(k), tree.insert(k)),
                }
            }
            let more = some(&mut d);
            mine.extend(more.clone());
            tree.extend(more);
            mine.retain(|k| *k % 3 != 0);
            tree.retain(|k| *k % 3 != 0);
            assert!(mine.iter().eq(tree.iter()));
            // Which of two comes first is said alike (`Side::find` compares what is asked)
            if let Some((m, t)) = &before {
                assert_eq!(mine.cmp(m), tree.cmp(t))
            }
            before = Some((mine, tree))
        }
    }
}

#[test]
fn a_list_is_what_collect_gives() {
    let sevens = || (0..100u32).filter(|n| *n % 7 == 0);
    assert_eq!(small::list(sevens()), sevens().collect::<Vec<_>>());
    assert_eq!(small::list(["a", "bc"].iter().map(|s| s.len())), vec![1, 2]);
}
