//! Drawn groups (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.3, §6.6), from people who stand to shares that are dealt anew. The shares are those of the crate `shares`, among the seats that the program names. That a log shows its members' seed in the form
//! that is made up here is tested in packages/verify/src/groups-program-drawn.test.ts, on a real one.
mod common;
use chronolog_groups_program::cbor::{map, Val};
use chronolog_groups_program::drawn::{pool_of, seats, Group, Phase, Seat};
use chronolog_groups_program::fold::Ctx;
use chronolog_groups_program::stand::before;
use chronolog_shares::dealing::{deal, dealing_rows, Opener, Renewal};
use chronolog_shares::ring::{embed, same, Elem};
use common::*;

/// Eight seats of which any three can read and five compute. So one provider has one seat, and two may be replaced.
const N: usize = 8;
const C: u8 = 2;
/// Everybody stands at `START`, and this is the first hour for which they can be there.
const FIRST: u64 = START + 5 * HOUR;
/// Within the call for an hour, and once its seed is open.
fn call(hour: u64) -> u64 {
    hour - 2 * HOUR
}
fn open(hour: u64) -> u64 {
    hour - HOUR
}

fn person(i: u8) -> Id {
    [0x20 + i; 32]
}
/// The number for so many hours after the one before `FIRST`.
fn number(i: u8, hours: u64) -> Id {
    (hours..400).fold([i; 32], |number, _| before(&number))
}
fn rows(at: u64, rows: Vec<(Vec<&str>, Option<Val>)>) -> Val {
    let rows = rows.into_iter().map(|(path, value)| {
        let path = Val::Array(path.into_iter().map(Val::from).collect());
        let found = if value.is_some() { "value".into() } else { Val::Bool(false) };
        map(vec![("path", path), ("found", found), ("value", value.unwrap_or(Val::Null)), ("taken", Val::Null)])
    }).collect();
    let by = map(vec![("throughMs", at.into()), ("authorityMs", at.into()), ("weight", 1u64.into())]);
    Val::Array(vec![map(vec![("of", Val::Array(vec!["self".into(), "authority".into()])), ("root", (&[6u8; 32]).into()), ("by", by), ("rows", Val::Array(rows))])])
}
fn account(at: u64, name: &Id, account: Option<&str>) -> Val {
    rows(at, vec![(vec!["registers", format!("m/accounts/{}", hex(name)).as_str()], account.map(Val::from))])
}
fn draw_row(from: u64, made: u64) -> Val {
    let part = |name, value| (vec!["registers", "v/validators", "draw", name], Some(value));
    rows(from - HOUR, vec![part("from", from.into()), part("made", made.into()), part("seed", hex(&seed_for(from)).as_str().into())])
}
fn seed_for(from: u64) -> Id {
    before(&[(from / HOUR % 251) as u8; 32])
}

fn list(items: Vec<Val>) -> Val {
    Val::Array(items)
}
fn stand(class: &str, provider: Option<Id>, number: Id) -> Val {
    stand_with(9, class, provider, number)
}
/// With a key of which every byte is `key`.
fn stand_with(key: u8, class: &str, provider: Option<Id>, number: Id) -> Val {
    list(vec!["stand".into(), class.into(), (&[key; 1_184][..]).into(), provider.as_ref().into(), (&number).into()])
}
fn there(hour: u64, all: &[(Id, Id)]) -> Val {
    list(vec!["there".into(), hour.into(), list(all.iter().map(|(name, number)| list(vec![name.into(), number.into()])).collect())])
}
fn one(name: &str, id: &Id) -> Val {
    list(vec![name.into(), id.into()])
}
fn share(id: &Id, file: u8) -> Val {
    list(vec!["share".into(), id.into(), (&[file; 32]).into()])
}
fn renew(id: &Id, epoch: u64, file: u8) -> Val {
    list(vec!["renew".into(), id.into(), epoch.into(), (&[file; 32]).into()])
}
/// In the try with this number, and for the epoch with this one.
fn word_of(id: &Id, epoch: u64, attempt: u64, name: &str, seats: &[usize]) -> Val {
    let mut said: Vec<Val> = vec![name.into()];
    said.extend(seats.iter().map(|seat| Val::from(*seat as u64)));
    list(vec!["word".into(), id.into(), epoch.into(), attempt.into(), list(said)])
}
fn word(id: &Id, attempt: u64, name: &str, seats: &[usize]) -> Val {
    word_of(id, 0, attempt, name, seats)
}
fn halt(id: &Id, attempt: u64, rounds: Option<u64>) -> Val {
    list(vec!["halt".into(), id.into(), attempt.into(), rounds.into()])
}
fn tell(id: &Id, attempt: u64, file: u8) -> Val {
    list(vec!["tell".into(), id.into(), attempt.into(), (&[file; 32]).into()])
}
/// The seats in `none` have nothing to give out.
fn outputs_word(id: &Id, attempt: u64, none: &[usize]) -> Val {
    let mut said: Vec<Val> = vec!["done".into()];
    said.extend((0..N).map(|seat| if none.contains(&seat) { Val::Null } else { Val::from(&[0xe0 + seat as u8; 32]) }));
    list(vec!["word".into(), id.into(), 0u64.into(), attempt.into(), list(said)])
}
fn keep(id: &Id, until: u64) -> Val {
    list(vec!["keep".into(), id.into(), until.into()])
}
fn drawn_runs(when: &str, class: &str, owners: &[Id], to: &str, redos: u32) -> String {
    let owners = owners.iter().map(|id| format!("\"{}\"", hex(id))).collect::<Vec<_>>().join(",");
    format!(r#"{{"group":{{"drawn":{{"c":{C},"class":"{class}","d":3,"n":{N},"when":"{when}"}}}},"mode":"split","opens":[{{"name":"out","to":{to}}}],"owners":[{owners}],"redos":{redos},"scheme":"gr32-v1"}}"#)
}

fn id_of(json: &str) -> Id {
    chronolog_groups_program::ask::read(json.as_bytes()).expect("a request").id
}

/// `people` stand for a class, each at a provider of their own, and the draw before the one for `FIRST` was shown.
fn standing(people: u8, class: &str) -> World {
    let mut w = World::new();
    for i in 0..people {
        let who = person(i);
        assert_eq!(w.says_showing(&who, START, stand(class, Some([i + 1; 32]), number(i, 0)), Some(account(START, &who, Some(&format!("person {i}"))))), "accepted");
    }
    assert_eq!(w.says_showing(&ANN, open(FIRST - HOUR), one_seed(), Some(draw_row(FIRST - HOUR, 10))), "accepted");
    w
}
fn one_seed() -> Val {
    list(vec!["seed".into()])
}
/// Those are there for `hour`, and its seed is opened.
fn an_hour(w: &mut World, hour: u64, who: std::ops::Range<u8>) {
    let n = (hour - FIRST) / HOUR + 1;
    let all: Vec<(Id, Id)> = who.map(|i| (person(i), number(i, n))).collect();
    assert_eq!(w.says(&BOB, call(hour), there(hour, &all)), "accepted");
    assert_eq!(w.says_showing(&BOB, open(hour), one_seed(), Some(draw_row(hour, 10 + n))), "accepted");
}
impl World {
    fn group(&mut self, id: &Id) -> Group {
        Group::from_val(self.read("group", &[id]).expect("a group")).expect("as it is written")
    }
    fn sits(&mut self, id: &Id, epoch: u32) -> Vec<Seat> {
        seats(&self.read("sits", &[id, &epoch.to_be_bytes()]).expect("seats").bytes().expect("bytes"))
    }
    /// The first of these seats say it, each once, and it is settled by the last.
    fn all_say(&mut self, at: u64, sits: &[Seat], who: &[usize], said: &Val) {
        for seat in who {
            assert_eq!(self.says(&sits[*seat].name, at, said.clone()), "accepted", "{seat}");
        }
    }
}
/// A group of `next` that Ann asked for at the start of the call for `FIRST`, once her dealing is there.
fn running(people: u8, class: &str, redos: u32) -> (World, Id, Vec<Seat>, u64) {
    let mut w = standing(people, class);
    let asked = call(FIRST);
    let json = request('E', &drawn_runs("next", class, &[ANN], "\"reply\"", redos));
    assert_eq!(w.says(&ANN, asked, ask(&json)), "accepted");
    let id = id_of(&json);
    an_hour(&mut w, FIRST, 0..people);
    let now = open(FIRST);
    assert_eq!([w.says(&BOB, now, one("draw", &id)), w.says(&BOB, now, one("draw", &id))], ["accepted", "again"]);
    assert_eq!([w.says(&BOB, now, share(&id, 0xe0)), w.says(&ANN, now, share(&id, 1)), w.says(&ANN, now, share(&id, 0xe0)), w.says(&ANN, now, share(&id, 0xe0))], ["author", "content", "accepted", "over"]);
    let sits = w.sits(&id, 0);
    (w, id, sits, now)
}

#[test]
fn a_person_stands_once_and_shows_whose_device_it_is() {
    let mut w = World::new();
    let (a, b, entry) = (person(0), person(1), stand("short", None, number(0, 0)));
    assert_eq!(w.says(&a, START, entry.clone()), "person");
    for (shown, code) in [(account(START, &b, Some("ann")), "person"), (account(START, &a, None), "person"), (account(START, &a, Some("agent:1")), "person"), (account(START, &a, Some("mcp:1")), "person"), (account(START - DAY - 1, &a, Some("ann")), "person"), (account(START - DAY, &a, Some("ann")), "accepted")] {
        assert_eq!(w.says_showing(&a, START, entry.clone(), Some(shown)), code);
    }
    // With another device the first one stands no more
    assert_eq!(w.says_showing(&b, START, entry.clone(), Some(account(START, &b, Some("ann")))), "accepted");
    assert!(w.read("stand", &[&a]).is_none() && w.read("chain", &[&a]).is_none() && w.read("stand", &[&b]).is_some());
    assert_eq!(w.read("count", &[b"short"]), Some(1u64.into()));
    // Nobody takes another's place away, unless they are gone for a week or the log let go of them since
    let lapsed = one("lapsed", &b);
    assert_eq!([w.says(&a, START + 8 * DAY - 2 * HOUR, lapsed.clone()), w.says_showing(&a, START + 1, lapsed.clone(), Some(account(START, &b, None)))], ["accepted", "unknown"]);
    assert_eq!(w.says_showing(&b, START, entry, Some(account(START, &b, Some("ann")))), "accepted");
    assert_eq!([w.says_showing(&a, START + 1, lapsed.clone(), Some(account(START, &b, None))), w.says_showing(&a, START + 2, lapsed, Some(account(START + 1, &b, None)))], ["time", "accepted"]);
    assert!(w.read("count", &[b"short"]).is_none() && w.says(&b, START, leave()) == "unknown");
}

#[test]
fn who_is_there_is_settled_before_the_seed_opens() {
    let mut w = standing(3, "short");
    let (a, b) = ((person(0), number(0, 1)), (person(1), number(1, 1)));
    // The window ends the margin before anybody shows a number for the seed, and is an hour long
    let end = FIRST - HOUR - 6 * MINUTE - MARGIN;
    for (at, code) in [(end, "time"), (end - HOUR - 1, "time"), (end - 1, "accepted")] {
        assert_eq!(w.says(&BOB, at, there(FIRST, &[a])), code, "{at}");
    }
    assert_eq!(w.says(&BOB, end - 1, there(FIRST, &[a])), "again");
    assert_eq!(w.says(&BOB, end - 1, there(FIRST, &[a, (b.0, number(1, 2))])), "number");
    // Nobody can leave others out: whoever brings them adds them, whether or not somebody is there already
    assert_eq!(w.says(&ANN, end - 1, there(FIRST, &[a, b, b])), "accepted");
    assert_eq!(w.read("call", &[&FIRST.to_be_bytes(), &[0]]), Some(2u64.into()));
    assert_eq!(w.read("call", &[&FIRST.to_be_bytes(), &[0, 0]]).and_then(Val::bytes).map(|b| seats(&b)), Some(vec![Seat { name: a.0, provider: [1; 32] }, Seat { name: b.0, provider: [2; 32] }]));
    // Nobody was asked to show a number before three more seeds
    let mut early = standing(1, "short");
    assert_eq!(early.says(&BOB, call(FIRST - HOUR), there(FIRST - HOUR, &[(person(0), number(0, 0))])), "again");
    // After hours away the next number still goes on from the last
    assert_eq!(w.says(&BOB, call(FIRST + 7 * HOUR), there(FIRST + 7 * HOUR, &[(person(2), number(2, 8)), (person(0), number(0, 8))])), "accepted");
}

#[test]
fn a_seed_counts_only_if_nobody_had_it_before() {
    let mut w = World::new();
    let says = |w: &mut World, from: u64, made: u64| w.says_showing(&BOB, from, one_seed(), Some(draw_row(from, made)));
    assert_eq!(w.says(&BOB, START, one_seed()), "no_seed");
    let hour = |n: u64| START + n * HOUR;
    for (n, made, kept) in [(0, 5, false), (1, 6, true), (2, 6, false), (3, 7, true), (5, 9, false), (6, 10, true)] {
        assert_eq!(says(&mut w, hour(n), made), "accepted");
        assert_eq!(w.read("seed", &[&hour(n).to_be_bytes()]), kept.then(|| Val::from(&seed_for(hour(n)))), "{n}");
    }
    assert_eq!([says(&mut w, hour(6), 11), says(&mut w, hour(4), 8)], ["again", "again"]);
    // Another log's, or another domain's
    let Val::Array(mut parts) = draw_row(hour(7), 11) else { panic!() };
    let Val::Map(fields) = &mut parts[0] else { panic!() };
    fields.iter_mut().find(|(name, _)| name == "of").expect("whose").1 = list(vec![(&[3u8; 32]).into(), "authority".into()]);
    assert_eq!(w.says_showing(&BOB, hour(7), one_seed(), Some(Val::Array(parts))), "no_seed");
    // After two days they go
    assert_eq!([says(&mut w, hour(54), 20), says(&mut w, hour(55), 21)], ["accepted", "accepted"]);
    assert!(w.read("seed", &[&hour(6).to_be_bytes()]).is_none() && w.read("seed", &[&hour(55).to_be_bytes()]).is_some());
}

#[test]
fn a_group_follows_from_the_first_seed_after_the_request() {
    let mut w = standing(14, "short");
    let others = format!("\"{}\"", hex(&BOB));
    let next = |mark: char| request(mark, &drawn_runs("next", "short", &[ANN], "\"reply\"", 1));
    let late = FIRST - HOUR - 6 * MINUTE - MARGIN;
    assert_eq!([w.says(&ANN, late - 1, ask(&next('A'))), w.says(&ANN, late, ask(&next('I')))], ["accepted", "accepted"]);
    let (a, b) = (id_of(&next('A')), id_of(&next('I')));
    an_hour(&mut w, FIRST, 0..14);
    let now = open(FIRST);
    // The second was asked when somebody might have known this seed
    assert_eq!([w.says(&BOB, now, one("draw", &a)), w.says(&BOB, now, one("draw", &b))], ["accepted", "no_seed"]);
    an_hour(&mut w, FIRST + HOUR, 0..14);
    assert_eq!(w.says(&BOB, open(FIRST + HOUR), one("draw", &b)), "accepted");
    let people: Vec<Seat> = (0..14).map(|i| Seat { name: person(i), provider: [i + 1; 32] }).collect();
    for (id, hour) in [(a, FIRST), (b, FIRST + HOUR)] {
        let (g, sits) = (w.group(&id), w.sits(&id, 0));
        assert_eq!((g.phase, g.hour, sits.len()), (Phase::Dealing, hour, N));
        // Everybody is at a provider of their own, so it is the first ones in the order of that draw
        let order: Vec<Id> = pool_of(&seed_for(hour), &id, false, &people).iter().map(|s| people.iter().find(|p| chronolog_draw::key_of(p.name) == s.name).expect("one of them").name).collect();
        assert_eq!(sits.iter().map(|s| s.name).collect::<Vec<_>>(), order[..N]);
        assert_eq!(seats(&w.read("queue", &[&id]).unwrap().bytes().unwrap()).iter().map(|s| s.name).collect::<Vec<_>>(), order[N..]);
    }

    // At once only for the asker's own, and by the seed of this hour
    let now_runs = |mark: char, to: &str| request(mark, &drawn_runs("now", "short", &[ANN], to, 1));
    let at = FIRST + HOUR;
    assert_eq!([w.says(&ANN, at, ask(&now_runs('M', "\"log\""))), w.says(&ANN, at, ask(&now_runs('M', &others))), w.says(&ANN, at, ask(&now_runs('M', "\"reply\"")))], ["now", "now", "accepted"]);
    let c = id_of(&now_runs('M', "\"reply\""));
    assert_eq!(w.says(&ANN, at + HOUR, one("draw", &c)), "no_seed");
    assert_eq!(w.says(&ANN, at, one("draw", &c)), "accepted");
    assert_eq!(w.group(&c).hour, at);
    // Two owners: the form itself knows no such group of this hour
    assert_eq!(w.says(&ANN, at, ask(&request('U', &drawn_runs("now", "short", &[ANN, BOB], "\"reply\"", 1)))), "malformed");
}

#[test]
fn an_hour_that_gives_no_group_is_passed_over() {
    let mut w = standing(14, "short");
    let json = request('A', &drawn_runs("next", "short", &[ANN], "\"reply\"", 1));
    w.minimum = (3, false, 0);
    assert_eq!(w.says(&ANN, call(FIRST), ask(&json)), "below");
    w.minimum = (2, false, 8);
    assert_eq!(w.says(&ANN, call(FIRST), ask(&json)), "accepted");
    let id = id_of(&json);
    // Seven aren't enough for eight seats
    an_hour(&mut w, FIRST, 0..7);
    assert_eq!([w.says(&BOB, open(FIRST), one("draw", &id)), w.says(&BOB, open(FIRST), one("draw", &id))], ["accepted", "no_seed"]);
    assert_eq!((w.group(&id).phase, w.group(&id).hour), (Phase::Waiting, FIRST));
    // Nor does it take one with more risk than the domain allows
    an_hour(&mut w, FIRST + HOUR, 0..14);
    w.risk5 = 0;
    // One of 14 lies at most, and three would have to: that risk is 0
    assert_eq!(w.says(&BOB, open(FIRST + HOUR), one("draw", &id)), "accepted");
    assert_eq!(w.group(&id).phase, Phase::Dealing);
    let mut many = World::new();
    many.risk5 = chronolog_draw::ONE / 1_000_000;
    for i in 0..50 {
        let who = person(i);
        assert_eq!(many.says_showing(&who, START, stand("short", Some([i + 1; 32]), number(i, 0)), Some(account(START, &who, Some(&format!("person {i}"))))), "accepted");
    }
    assert_eq!(many.says_showing(&ANN, open(FIRST - HOUR), one_seed(), Some(draw_row(FIRST - HOUR, 10))), "accepted");
    assert_eq!(many.says(&ANN, call(FIRST), ask(&json)), "accepted");
    an_hour(&mut many, FIRST, 0..50);
    assert_eq!(many.says(&BOB, open(FIRST), one("draw", &id)), "accepted");
    // Three of 50 lie, and all three have a seat in 56 of 19,600 cases
    assert_eq!((many.group(&id).phase, many.group(&id).hour), (Phase::Waiting, FIRST));
}

#[test]
fn where_tolerances_are_offered_nobody_shows_another() {
    let mut w = standing(14, "short");
    let of = |mark: char, redos: u32| request(mark, &drawn_runs("next", "short", &[ANN], "\"reply\"", redos));
    w.minimum = (2, false, 8);
    // Of the same shape with other tries, and the other way round
    w.offers = vec![[2, 3, 1], [3, 1, 2]];
    assert_eq!([w.says(&ANN, call(FIRST), ask(&of('A', 2))), w.says(&ANN, call(FIRST), ask(&of('A', 0))), w.says(&ANN, call(FIRST), ask(&of('A', 1)))], ["offer", "offer", "accepted"]);
    w.offers = vec![[3, 1, 2]];
    assert_eq!(w.says(&ANN, call(FIRST), ask(&of('E', 2))), "offer");
    // None of them: as the asker likes
    w.offers = Vec::new();
    assert_eq!(w.says(&ANN, call(FIRST), ask(&of('E', 2))), "accepted");
}

#[test]
fn a_domain_offers_only_what_can_be_asked_for() {
    let takes = |minimum: (u64, bool, u64), offers: &[[u64; 3]]| {
        let w = World { minimum, offers: offers.to_vec(), ..World::new() };
        Ctx::new(&w.config(), LOG, DOMAIN.into()).is_some()
    };
    assert!(takes((2, false, 6), &[[13, 4, 2]]) && takes((2, false, 0), &[[2, 0, 0], [5, 2, 1], [10, 0, 7], [15, 0, 0]]));
    // Five of them; seats that are named beside one; one that nobody is withstood by, that has more seats than there can be, or more tries; below what the domain asks
    /// A wish, and the offers it is asked to fit into.
    type Bad<'a> = ((u64, bool, u64), &'a [[u64; 3]]);
    let bad: [Bad; 9] = [
        ((2, false, 0), &[[2, 0, 0]; 5]), ((1, true, 0), &[[13, 4, 2]]), ((1, false, 0), &[[1, 0, 0]]), ((2, false, 0), &[[0, 3, 0]]), ((2, false, 0), &[[13, 5, 0]]), ((2, false, 0), &[[1 << 32, 0, 0]]), ((2, false, 0), &[[13, 4, 8]]),
        ((6, false, 0), &[[13, 4, 2], [5, 2, 1]]), ((2, false, 7), &[[13, 4, 2]]),
    ];
    for (minimum, offers) in bad {
        assert!(!takes(minimum, offers), "{minimum:?} {offers:?}");
    }
}

#[test]
fn what_k_seats_say_alike_is_settled() {
    let (mut w, id, sits, now) = running(14, "short", 1);
    let done = outputs_word(&id, 0, &[7]);
    assert_eq!([w.says(&ANN, now, done.clone()), w.says(&sits[0].name, now, outputs_word(&id, 1, &[])), w.says(&sits[0].name, now, outputs_word(&id, 0, &[0, 1, 2, 3]))], ["author", "try", "few"]);
    w.all_say(now, &sits, &[0, 1], &done);
    // A seat has one voice however often it speaks, and may think again
    w.all_say(now, &sits, &[1, 1], &done);
    w.all_say(now, &sits, &[2], &outputs_word(&id, 0, &[]));
    assert_eq!((w.group(&id).phase, w.says(&sits[0].name, now, one("give", &id))), (Phase::Running, "running".into()));
    assert_eq!(w.says(&sits[2].name, now + RUN + 1, done.clone()), "time");
    w.all_say(now + RUN, &sits, &[2], &done);
    assert_eq!(w.group(&id).phase, Phase::Done);
    assert_eq!([w.says(&sits[3].name, now, word(&id, 0, "gone", &[1])), w.says(&sits[3].name, now, done)], ["over", "over"]);
    assert_eq!([w.says(&sits[0].name, now, one("give", &id)), w.says(&sits[0].name, now, one("give", &id)), w.says(&sits[7].name, now, one("give", &id)), w.says(&ANN, now, one("give", &id))], ["accepted", "again", "content", "author"]);
    assert_eq!(w.read("given", &[&id, &[0]]), Some(Val::from(&format!("cas:sha256-{}", hex(&[0xe0; 32]))[..])));
    assert_eq!([w.says(&BOB, now + RUN + 30 * DAY, clear(&id)), w.says(&ANN, now, clear(&id))], ["author", "accepted"]);
    for table in ["request", "sits", "sealing", "whose", "queue", "shared", "renewed", "halts", "told", "word", "found", "took", "basis", "outputs", "given", "group"] {
        assert!(!w.mem.0.keys().any(|path| path[0] == chronolog_groups_program::state::Step::Text(table)), "{table}");
    }
}

/// Owners seal to these keys, and the seats know each other by them. So they can't change under a run.
#[test]
fn a_seat_has_the_key_with_which_it_stood_when_it_got_the_seat() {
    let (mut w, id, sits, now) = running(14, "short", 1);
    let key = |w: &mut World, seat: u8| w.read("sealing", &[&id, &[seat]]).map(|key| key.bytes().expect("a key")[0]);
    let again = |w: &mut World, who: &Id| {
        let i = who[0] - 0x20;
        w.says_showing(who, now, stand_with(5, "short", Some([i + 1; 32]), number(i, 0)), Some(account(now, who, Some(&format!("person {i}")))))
    };
    assert_eq!([again(&mut w, &sits[1].name), w.says(&sits[2].name, now, leave())], ["accepted", "accepted"]);
    assert!((0..N as u8).all(|seat| key(&mut w, seat) == Some(9)));

    // Half of them lie down after they were there, and before the draw
    let mut w = standing(14, "short");
    let json = request('E', &drawn_runs("next", "short", &[ANN], "\"reply\"", 1));
    assert_eq!(w.says(&ANN, call(FIRST), ask(&json)), "accepted");
    an_hour(&mut w, FIRST, 0..14);
    for i in 0..7 {
        assert_eq!(w.says(&person(i), open(FIRST), leave()), "accepted");
    }
    assert_eq!(w.says(&BOB, open(FIRST), one("draw", &id)), "accepted");
    let sits = w.sits(&id, 0);
    let without: Vec<u8> = (0..N as u8).filter(|seat| key(&mut w, *seat).is_none()).collect();
    assert_eq!(without, (0..N as u8).filter(|seat| sits[usize::from(*seat)].name[0] < 0x27).collect::<Vec<_>>());
    assert!((1..N).contains(&without.len()));
    // They are out from the beginning
    assert_eq!(w.group(&id).out, without.iter().fold(0, |out, seat| out | 1 << seat));
    assert_eq!(w.says(&ANN, open(FIRST), share(&id, 0xe0)), "accepted");
    assert_eq!(w.group(&id).phase, if without.len() > 3 { Phase::Failed } else { Phase::Running });
}

type Shares = Vec<Elem<u64>>;
/// What eight seats get of a word, by somebody whose other numbers are made from `mark`.
fn dealt(word: Elem<u64>, mark: u64) -> Shares {
    let mut values = vec![word];
    values.extend((1..=u64::from(C)).map(|i| {
        let n = (mark + i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        Elem { c0: n, c1: n.rotate_left(9), c2: n.rotate_left(21), c3: n.rotate_left(33), c4: n.rotate_left(45) }
    }));
    [&values[1..], &deal(&dealing_rows(C, N as u8).unwrap(), &values).unwrap()[..]].concat()
}
/// What those seats read together, in the order of their places.
fn read_by(at: &[usize], shares: &Shares) -> Option<u64> {
    let points: Vec<u8> = at.iter().map(|seat| *seat as u8 + 1).collect();
    let word = Opener::new(&points, C)?.open(&at.iter().map(|seat| shares[*seat]).collect::<Vec<_>>())?;
    same(&word, &embed(word.c0)).then_some(word.c0)
}

/// Eight seats of which five compute, so three can go.
#[test]
fn who_stood_by_steps_in_with_the_shares_they_have() {
    let (mut w, id, sits, now) = running(14, "short", 7);
    let secret = 0x0123_4567_89ab_cdef;
    let first = dealt(embed(secret), 1);
    assert_eq!(w.group(&id).computing(), [0, 1, 2, 3, 4]);

    // Two contradict each other. Whoever they are, three seats say so
    let pair = word(&id, 0, "pair", &[2, 4]);
    assert_eq!([w.says(&sits[0].name, now, word(&id, 0, "gone", &[8])), w.says(&sits[0].name, now, word(&id, 0, "pair", &[4, 2])), w.says(&sits[0].name, now, word(&id, 1, "pair", &[2, 4]))], ["malformed", "malformed", "try"]);
    w.all_say(now, &sits, &[0, 1, 2], &pair);
    let g = w.group(&id);
    assert_eq!((g.phase, g.epoch, g.replaced, g.tries, g.began, g.gone.len()), (Phase::Running, 0, 0, 1, now, 0));
    assert_eq!(g.computing(), [0, 1, 3, 5, 6]);
    assert_eq!(read_by(&g.computing(), &first), Some(secret));
    assert_eq!(w.read("found", &[&id, &0u32.to_be_bytes()]), Some(list(vec!["pair".into(), 2u64.into(), 4u64.into()])));
    // Nobody is barred, since one of the two is honest, and no seat went to anybody
    assert!(w.read("stand", &[&sits[2].name]).is_some() && w.read("stand", &[&sits[4].name]).is_some() && w.read("sits", &[&id, &1u32.to_be_bytes()]).is_none());

    // What was said of the last try counts for nothing in this one
    assert_eq!([w.says(&sits[3].name, now, pair), w.says(&sits[3].name, now, outputs_word(&id, 0, &[]))], ["try", "try"]);
    assert!(w.read("word", &[&id, &0u32.to_be_bytes()]).is_none());
    // Nobody is out twice. One who is has a say all the same: three are needed, and no more than two lie
    assert_eq!(w.says(&sits[0].name, now, word(&id, 1, "gone", &[2, 3])), "again");
    w.all_say(now, &sits, &[2, 0, 1], &word(&id, 1, "gone", &[6]));
    let g = w.group(&id);
    assert_eq!((g.phase, g.tries, g.computing()), (Phase::Running, 2, vec![0, 1, 3, 5, 7]));
    w.all_say(now, &sits, &[0, 1, 3], &outputs_word(&id, 2, &[2, 4, 6]));
    assert_eq!(w.group(&id).phase, Phase::Done);
    assert_eq!([w.says(&sits[7].name, now, one("give", &id)), w.says(&sits[2].name, now, one("give", &id))], ["accepted", "content"]);
}

#[test]
fn without_enough_seats_or_tries_it_has_failed() {
    // Four can't go
    let (mut w, id, sits, now) = running(14, "short", 7);
    w.all_say(now, &sits, &[5, 6, 7], &word(&id, 0, "gone", &[0, 1, 2, 3]));
    assert_eq!(w.group(&id).phase, Phase::Failed);
    assert_eq!([w.says(&sits[5].name, now, word(&id, 1, "gone", &[4])), w.says(&sits[5].name, now, outputs_word(&id, 1, &[])), w.says(&sits[5].name, now, halt(&id, 1, Some(1))), w.says(&sits[5].name, now, renew(&id, 0, 0xe0)), w.says(&sits[5].name, now, one("give", &id))], ["over", "over", "over", "over", "running"]);
    assert_eq!([w.says(&BOB, now + RUN + 30 * DAY, clear(&id)), w.says(&BOB, now + RUN + 30 * DAY + 1, clear(&id))], ["author", "accepted"]);
    // Nor is there a try more than the request allows, and who lies in the last one is named all the same
    let (mut w, id, sits, now) = running(14, "short", 0);
    w.all_say(now, &sits, &[0, 1, 2], &word(&id, 0, "cheat", &[4]));
    assert_eq!(w.group(&id).phase, Phase::Failed);
    assert!(w.read("stand", &[&sits[4].name]).is_none());
}

#[test]
fn all_halt_before_anybody_tells() {
    let (mut w, id, sits, now) = running(14, "short", 1);
    let say = |w: &mut World, seat: usize, said: Val| w.says(&sits[seat].name, now, said);
    // Somebody has to have stopped. Who stands by has nothing to stop
    assert_eq!([say(&mut w, 0, halt(&id, 0, None)), say(&mut w, 5, halt(&id, 0, Some(3))), say(&mut w, 0, halt(&id, 1, Some(3))), w.says(&ANN, now, halt(&id, 0, Some(3)))], ["running", "author", "try", "author"]);
    assert_eq!([say(&mut w, 1, halt(&id, 0, Some(3))), say(&mut w, 1, halt(&id, 0, Some(2))), say(&mut w, 1, tell(&id, 0, 0xe1))], ["accepted", "again", "running"]);
    for seat in [0, 2, 3] {
        assert_eq!(say(&mut w, seat, halt(&id, 0, None)), "accepted");
    }
    assert_eq!([say(&mut w, 1, tell(&id, 0, 0xe1)), say(&mut w, 4, halt(&id, 0, Some(9))), say(&mut w, 1, tell(&id, 0, 1)), say(&mut w, 1, tell(&id, 0, 0xe1)), say(&mut w, 1, tell(&id, 0, 0xe2))], ["running", "accepted", "content", "accepted", "again"]);
    let halts: Vec<Val> = [None, Some(3), None, None, Some(9)].into_iter().map(|rounds: Option<u64>| list(vec![rounds.into()])).chain([Val::Null, Val::Null, Val::Null]).collect();
    assert_eq!(w.read("halts", &[&id]), Some(list(halts)));
    // Those who stand by speak about what the others said
    assert_eq!(say(&mut w, 6, tell(&id, 0, 0xe6)), "running");
    for seat in [0, 2, 3, 4] {
        assert_eq!(say(&mut w, seat, tell(&id, 0, 0xe0)), "accepted");
    }
    assert_eq!(say(&mut w, 6, tell(&id, 0, 0xe6)), "accepted");
    assert_eq!(w.read("told", &[&id, &[1]]), Some(Val::from(&format!("cas:sha256-{}", hex(&[0xe1; 32]))[..])));
    w.all_say(now, &sits, &[5, 6, 7], &word(&id, 0, "cheat", &[1]));
    // All of that was about the last try. Who is out says nothing of the next one
    assert!(w.read("halts", &[&id]).is_none() && (0..8).all(|seat| w.read("told", &[&id, &[seat]]).is_none()));
    assert_eq!([say(&mut w, 1, halt(&id, 1, Some(1))), say(&mut w, 1, tell(&id, 1, 0xe0)), say(&mut w, 5, halt(&id, 1, Some(1)))], ["author", "author", "accepted"]);
}

#[test]
fn who_cheated_alone_stands_for_none_a_month_long() {
    let (mut w, id, sits, now) = running(14, "short", 1);
    w.all_say(now, &sits, &[0, 1, 2], &word(&id, 0, "cheat", &[4]));
    let (cheat, shown) = (sits[4].name, |at: u64, who: &Id| account(at, who, Some(&format!("person {}", who[0] - 0x20))));
    assert!(w.read("stand", &[&cheat]).is_none());
    let entry = stand("short", None, [1; 32]);
    assert_eq!([w.says_showing(&cheat, now, entry.clone(), Some(shown(now, &cheat))), w.says_showing(&cheat, now + 30 * DAY, entry, Some(shown(now + 30 * DAY, &cheat)))], ["barred", "accepted"]);
}
/// Whoever sees that the others found them out can't get out of it by laying down first, or by standing with another device.
#[test]
fn who_cheated_is_barred_also_if_they_stood_otherwise_meanwhile() {
    for leaves in [true, false] {
        let (mut w, id, sits, now) = running(14, "short", 1);
        w.all_say(now, &sits, &[0, 1], &word(&id, 0, "cheat", &[4]));
        let (cheat, other) = (sits[4].name, [0x77; 32]);
        let account_of = format!("person {}", cheat[0] - 0x20);
        let stands = |w: &mut World| w.says_showing(&other, now, stand("short", None, [1; 32]), Some(account(now, &other, Some(&account_of))));
        assert_eq!(if leaves { w.says(&cheat, now, leave()) } else { stands(&mut w) }, "accepted");
        w.all_say(now, &sits, &[2], &word(&id, 0, "cheat", &[4]));
        assert_eq!((w.read("stand", &[&other]), stands(&mut w)), (None, "barred".into()));
    }
}

/// So many people stand for what stays, and were there for nine of ten calls and a week. The group of one of them's request, which has its dealing and stays for 100 days, and when that was.
fn staying(people: u8) -> (World, Id, Vec<Seat>, u64) {
    let mut w = World::new();
    for i in 0..people {
        let who = person(i);
        assert_eq!(w.says_showing(&who, START, stand("steady", Some([i + 1; 32]), number(i, 0)), Some(account(START, &who, Some(&format!("person {i}"))))), "accepted");
    }
    let week = FIRST + 7 * DAY;
    let hours = (week - FIRST) / HOUR + 1;
    for back in (0..10).rev() {
        let all: Vec<(Id, Id)> = (0..people).map(|i| (person(i), number(i, hours - back))).collect();
        assert_eq!(w.says(&BOB, call(week - back * HOUR), there(week - back * HOUR, &all)), "accepted");
        if back < 2 {
            assert_eq!(w.says_showing(&BOB, open(week - back * HOUR), one_seed(), Some(draw_row(week - back * HOUR, 50 - back))), "accepted");
        }
    }
    let json = request('Y', &drawn_runs("now", "steady", &[ANN], "\"reply\"", 0));
    let (id, now) = (id_of(&json), open(week));
    assert_eq!([w.says(&ANN, now, ask(&json)), w.says(&ANN, now, one("draw", &id)), w.says(&ANN, now, share(&id, 0xe0)), w.says(&ANN, now, keep(&id, now + 100 * DAY))], ["accepted"; 4]);
    let sits = w.sits(&id, 0);
    (w, id, sits, now)
}

#[test]
fn a_seat_goes_to_another_only_with_new_shares() {
    let (mut w, id, sits, now) = staying(14);
    let secret = 0x0123_4567_89ab_cdef;
    let first = dealt(embed(secret), 1);
    // One spare is left after this, and nobody new comes
    w.all_say(now, &sits, &[0, 1, 2], &word(&id, 0, "pair", &[2, 5]));
    assert_eq!((w.group(&id).phase, w.group(&id).tries, w.group(&id).computing()), (Phase::Running, 1, vec![0, 1, 3, 4, 6]));
    // The first of the queue takes another key meanwhile, and the next one lies down
    let queue = seats(&w.read("queue", &[&id]).unwrap().bytes().unwrap());
    let person_of = |who: &Id| format!("person {}", who[0] - 0x20);
    let (i, other) = (queue[0].name[0] - 0x20, stand_with(5, "steady", Some(queue[0].provider), number(queue[0].name[0] - 0x20, 0)));
    assert!(i < 14);
    assert_eq!([w.says_showing(&queue[0].name, now, other, Some(account(now, &queue[0].name, Some(&person_of(&queue[0].name))))), w.says(&queue[1].name, now, leave())], ["accepted", "accepted"]);
    // And this was the last spare. Now two of the three who are out make room, since that is a quarter of the group
    w.all_say(now, &sits, &[0, 1, 3], &word(&id, 1, "gone", &[4]));
    let g = w.group(&id);
    assert_eq!((g.phase, g.epoch, g.replaced, g.tries, g.out, g.gone), (Phase::Renewing, 0, 2, 2, 1 << 5, vec![sits[2].name, sits[4].name]));
    let next = w.sits(&id, 1);
    for (seat, now) in next.iter().enumerate() {
        assert_eq!(now, match seat { 2 => &queue[0], 4 => &queue[2], _ => &sits[seat] }, "{seat}");
    }
    assert_eq!([0u8, 2, 4].map(|seat| w.read("sealing", &[&id, &[seat]]).map(|key| key.bytes().expect("a key")[0])), [Some(9), Some(5), Some(9)]);

    // Who went deals nothing, nor who is out, and who came has nothing to deal yet
    assert_eq!([w.says(&sits[2].name, now, renew(&id, 0, 0xe0)), w.says(&sits[5].name, now, renew(&id, 0, 0xe0)), w.says(&next[2].name, now, renew(&id, 0, 0xe0)), w.says(&sits[0].name, now, renew(&id, 1, 0xe0))], ["author", "author", "author", "try"]);
    let (holders, took) = ([0, 1, 3, 6, 7], |from: &[usize]| word_of(&id, 1, 2, "took", from));
    for (i, seat) in holders.iter().enumerate() {
        assert_eq!(w.says(&next[*seat].name, now, took(&holders)), "few", "{i} dealt");
        assert_eq!(w.says(&sits[*seat].name, now, renew(&id, 0, 0xe0 + *seat as u8)), "accepted");
    }
    assert_eq!([w.says(&sits[0].name, now, renew(&id, 0, 0xe0)), w.says(&next[2].name, now, took(&holders[..4])), w.says(&next[2].name, now, word_of(&id, 1, 2, "gone", &[0]))], ["again", "few", "try"]);
    // By the seats of the next epoch, and so the new ones too. Who went has no say
    assert_eq!(w.says(&sits[4].name, now, took(&holders)), "author");
    w.all_say(now, &next, &[2, 4, 0], &took(&holders));
    let g = w.group(&id);
    assert_eq!((g.phase, g.epoch, g.computing()), (Phase::Running, 1, vec![0, 1, 2, 3, 4]));
    assert_eq!(w.read("basis", &[&id]), Some(list(holders.iter().map(|seat| Val::from(*seat as u64)).collect())));
    assert!(w.read("sits", &[&id, &0u32.to_be_bytes()]).is_none() && w.read("renewed", &[&id, &0u32.to_be_bytes(), &[3]]).is_some());

    // The same with shares: what the program named is what the crate takes
    let points: Vec<u8> = holders.iter().map(|seat| *seat as u8 + 1).collect();
    let renewal = Renewal::new(&points, C).expect("enough holders");
    let given: Vec<Shares> = holders.iter().map(|seat| dealt(first[*seat], 100 + *seat as u64)).collect();
    let second: Shares = (0..N).map(|seat| renewal.share(&given.iter().map(|d| d[seat]).collect::<Vec<_>>()).expect("a share")).collect();
    assert_eq!([read_by(&[2, 4, 7], &second), read_by(&[0, 1, 2, 3, 4, 5, 6, 7], &second)], [Some(secret); 2]);
    // The two who went and one of the new epoch have three shares, and read nothing
    let mixed: Shares = (0..N).map(|seat| if seat == 2 || seat == 4 { first[seat] } else { second[seat] }).collect();
    assert_ne!(read_by(&[2, 4, 7], &mixed), Some(secret));

    // That was a quarter of the group. So nobody comes any more, and the last spares step in
    w.all_say(now, &next, &[0, 1, 2], &word_of(&id, 1, 2, "gone", &[6, 7]));
    assert_eq!((w.group(&id).phase, w.group(&id).replaced, w.group(&id).out), (Phase::Running, 2, 0b1110_0000));
    w.all_say(now, &next, &[0, 1, 2], &word_of(&id, 1, 3, "gone", &[0]));
    assert_eq!(w.group(&id).phase, Phase::Failed);
}

#[test]
fn a_group_that_stays_deals_anew_each_day() {
    // Nine of ten calls, and a week
    let mut w = World::new();
    for i in 0..10 {
        let who = person(i);
        assert_eq!(w.says_showing(&who, START, stand("steady", Some([i + 1; 32]), number(i, 0)), Some(account(START, &who, Some(&format!("person {i}"))))), "accepted");
    }
    let week = FIRST + 7 * DAY;
    let hours = (week - FIRST) / HOUR + 1;
    for back in (0..10).rev() {
        // The last one misses two
        let all: Vec<(Id, Id)> = (0..if back == 3 || back == 5 { 9 } else { 10 }).map(|i| (person(i), number(i, hours - back))).collect();
        assert_eq!(w.says(&BOB, call(week - back * HOUR), there(week - back * HOUR, &all)), "accepted");
        if back < 2 {
            assert_eq!(w.says_showing(&BOB, open(week - back * HOUR), one_seed(), Some(draw_row(week - back * HOUR, 50 - back))), "accepted");
        }
    }
    assert_eq!(w.read("call", &[&week.to_be_bytes(), &[1]]), Some(9u64.into()));
    let json = request('Y', &drawn_runs("now", "steady", &[ANN], "\"reply\"", 0));
    let (id, now) = (id_of(&json), open(week));
    assert_eq!([w.says(&ANN, now, ask(&json)), w.says(&ANN, now, one("draw", &id)), w.says(&ANN, now, share(&id, 0xe0))], ["accepted", "accepted", "accepted"]);
    let (sits, end) = (w.sits(&id, 0), now + 100 * DAY);
    assert_eq!([w.says(&sits[0].name, now, renew(&id, 0, 0xe0)), w.says(&BOB, now, keep(&id, end)), w.says(&ANN, now, keep(&id, now + 366 * DAY + 1)), w.says(&ANN, now, keep(&id, end)), w.says(&ANN, now, keep(&id, end - 1))], ["kept", "author", "time", "accepted", "time"]);
    assert_eq!(w.says(&sits[0].name, now, outputs_word(&id, 0, &[])), "kept");

    // Long after the time of one run. The first who deals begins the next epoch
    let day = now + DAY;
    assert_eq!([w.says(&sits[0].name, day - 1, renew(&id, 0, 0xe0)), w.says(&sits[0].name, day, renew(&id, 0, 0xe0))], ["time", "accepted"]);
    assert_eq!((w.group(&id).phase, w.sits(&id, 1)), (Phase::Renewing, sits.clone()));
    for holder in &sits[1..5] {
        assert_eq!(w.says(&holder.name, day, renew(&id, 0, 0xe0)), "accepted");
    }
    w.all_say(day, &sits, &[5, 6, 7], &word_of(&id, 1, 0, "took", &[0, 1, 2, 3, 4]));
    // Tries aren't counted in a group that stays. Two spares are left, and the seat is empty until the shares are dealt anew
    w.all_say(day, &sits, &[5, 6, 7], &word_of(&id, 1, 0, "gone", &[0]));
    assert_eq!((w.group(&id).phase, w.group(&id).tries, w.group(&id).replaced, w.group(&id).computing()), (Phase::Running, 1, 0, vec![1, 2, 3, 4, 5]));
    let second = day + DAY;
    assert_eq!([w.says(&sits[0].name, second, renew(&id, 1, 0xe0)), w.says(&sits[1].name, second, renew(&id, 1, 0xe0))], ["author", "accepted"]);
    assert_eq!((w.group(&id).phase, w.group(&id).replaced, w.group(&id).out), (Phase::Renewing, 1, 0));
    let next = w.sits(&id, 2);
    assert!(next[0].name != sits[0].name && next[1..] == sits[1..]);
    for holder in &sits[2..6] {
        assert_eq!(w.says(&holder.name, second, renew(&id, 1, 0xe0)), "accepted");
    }
    w.all_say(second, &next, &[0, 1, 7], &word_of(&id, 2, 1, "took", &[1, 2, 3, 4, 5]));
    // What was dealt for the epoch before last is nobody's business any more
    assert!(w.read("renewed", &[&id, &0u32.to_be_bytes(), &[1]]).is_none() && w.read("renewed", &[&id, &1u32.to_be_bytes(), &[1]]).is_some());
    assert_eq!(w.says(&next[1].name, end + 1, renew(&id, 2, 0xe0)), "time");
    assert_eq!([w.says(&BOB, end + 30 * DAY, clear(&id)), w.says(&BOB, end + 30 * DAY + 1, clear(&id))], ["author", "accepted"]);
}
