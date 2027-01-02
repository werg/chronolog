//! Each rule of the program `match` by itself. That the devices' sessions keep to what it leaves to them is packages/he/src/match-step.tla.ts, and all of it
//! together on a log is packages/verify/src/match-program.test.ts.
mod common;
use chronolog_match_program::cbor::{encode, map, Val};
use chronolog_match_program::entry::Entry;
use common::*;

/// Bob offers, with his second device, a cap of 4 for each asker and 6 for all.
fn offered() -> World {
    let mut w = World::fresh();
    assert_eq!(w.says(&BOB, START, &offer(NONCE, 4, 6, &[BOB2])), "accepted");
    w
}
fn ask(n: u8) -> Entry {
    Entry::Ask { answerer: BOB, nonce: NONCE, file: file(n) }
}
fn count(n: u8, answers: u64) -> Entry {
    Entry::Count { ask: file(n), n: answers }
}

#[test]
fn an_offer_has_a_shape_that_is_taken_and_a_key() {
    let mut w = World::fresh();
    let Entry::Offer { shape, .. } = offer(NONCE, 1, 1, &[]) else { unreachable!() };
    let with = |f: &dyn Fn(&mut Vec<Val>)| -> Vec<u8> {
        let mut list = vec!["offer".into(), (&NONCE).into(), Val::from(&shape[..]), 4u64.into(), 6u64.into(), (&[5u8; 1184][..]).into(), Val::Array(vec![])];
        f(&mut list);
        encode(&Val::Array(list))
    };
    // A shape whose scores don't decode, and bytes that are none
    let wide = chronolog_he::codec::Record::encode(&chronolog_he::matching::MatchShape { t: 1 << 16, d: 512, blocks: 1, most: 127, query_most: 127 });
    assert_eq!(w.bytes(&BOB, START, with(&|l: &mut Vec<Val>| l[2] = Val::from(&wide[..]))), "shape");
    assert_eq!(w.bytes(&BOB, START, with(&|l: &mut Vec<Val>| l[2] = (&[1u8, 2][..]).into())), "shape");
    for bad in [
        with(&|l: &mut Vec<Val>| l[5] = (&[5u8; 1183][..]).into()),
        with(&|l: &mut Vec<Val>| l[3] = 0u64.into()),
        with(&|l: &mut Vec<Val>| l[3] = 7u64.into()),
        with(&|l: &mut Vec<Val>| l[4] = (1u64 << 32).into()),
        with(&|l: &mut Vec<Val>| l[6] = Val::Array(vec![(&BOB).into()])),
        with(&|l: &mut Vec<Val>| l[6] = Val::Array(vec![(&BOB2).into(), (&BOB2).into()])),
        with(&|l: &mut Vec<Val>| l[6] = Val::Array(vec![(&BOB2).into(); 9])),
        with(&|l: &mut Vec<Val>| l.truncate(6)),
    ] {
        assert_eq!(w.bytes(&BOB, START, bad), "malformed");
    }
    assert!(w.row("offer", &[&BOB]).is_none());
    assert_eq!(w.bytes(&BOB, START, with(&|_: &mut Vec<Val>| ())), "accepted");
    assert_eq!(w.row("offer", &[&BOB]).unwrap().of::<6>().unwrap()[2], Val::Int(4));
    // Another stands in its place, and it can be withdrawn once
    assert_eq!(w.says(&BOB, START, &offer([8; 32], 1, 2, &[])), "accepted");
    assert_eq!(w.row("offer", &[&BOB]).unwrap().of::<6>().unwrap()[0], Val::Bytes(vec![8; 32]));
    assert_eq!([w.says(&BOB, START, &Entry::Withdraw), w.says(&BOB, START, &Entry::Withdraw)], ["accepted", "unknown"]);
}

#[test]
fn an_ask_names_the_offer_as_it_stands_and_a_file_that_is_there() {
    let mut w = offered();
    assert_eq!(w.says(&BOB, START, &ask(0)), "author");
    assert_eq!(w.says(&ANN, START, &Entry::Ask { answerer: BOB, nonce: [8; 32], file: file(0) }), "offer");
    assert_eq!(w.says(&ANN, START, &Entry::Ask { answerer: EVE, nonce: NONCE, file: file(0) }), "offer");
    assert_eq!(w.says(&ANN, START, &Entry::Ask { answerer: BOB, nonce: NONCE, file: NOT_DECLARED }), "content");
    assert_eq!([w.says(&ANN, START, &ask(0)), w.says(&EVE, START, &ask(0))], ["accepted", "again"]);
    assert_eq!(w.open(&BOB), [file(0).to_vec()]);
    let [asker, answerer, nonce, at] = w.row("ask", &[&file(0)]).unwrap().of().unwrap();
    assert_eq!([asker, answerer, nonce, at], [Val::from(&ANN), Val::from(&BOB), Val::from(&NONCE), Val::from(START)]);
    // Sixteen of one asker are open at most
    for n in 1..16 {
        assert_eq!(w.says(&ANN, START, &ask(n)), "accepted");
    }
    assert_eq!([w.says(&ANN, START, &ask(16)), w.says(&EVE, START, &ask(16))], ["full", "accepted"]);
    assert_eq!(w.open(&BOB).len(), 17);
    assert_eq!(w.row("many", &[&BOB]), Some(Val::Int(17)));
    assert_eq!(w.row("mine", &[&BOB, &ANN]), Some(Val::Int(16)));
}

#[test]
fn answers_are_counted_for_each_asker_and_for_all_before_they_come() {
    let mut w = offered();
    for n in 0..5 {
        assert_eq!(w.says(if n < 3 { &ANN } else { &EVE }, START, &ask(n)), "accepted");
    }
    // Only the answerer and its other device count, one to 4,096 answers, once
    assert_eq!([w.says(&ANN, START, &count(0, 1)), w.says(&EVE, START, &count(0, 1))], ["author", "author"]);
    assert_eq!([w.says(&BOB, START, &count(0, 0)), w.says(&BOB, START, &count(0, 4_097))], ["malformed", "malformed"]);
    assert_eq!(w.says(&BOB, START, &Entry::Count { ask: file(9), n: 1 }), "unknown");
    assert_eq!([w.says(&BOB, START, &count(0, 2)), w.says(&BOB2, START, &count(0, 2))], ["accepted", "again"]);
    assert_eq!(w.count(&file(0)), Some(2));
    // Ann's cap is 4: two more, and then nothing in this hour. The ask is closed by it, and no refusal of the entry
    assert_eq!(w.says(&BOB2, START + 1, &count(1, 2)), "accepted");
    assert_eq!(w.says(&BOB, START + 2, &count(2, 1)), "accepted");
    assert_eq!((w.refused(&file(2)), w.count(&file(2))), (Some("budget".into()), None));
    assert_eq!(w.used(Some(&ANN)), Some((START / HOUR, 4)));
    // All together have 6: Eve gets two, and no third
    assert_eq!([w.says(&BOB, START, &count(3, 2)), w.says(&BOB, START, &count(4, 1))], ["accepted", "accepted"]);
    assert_eq!((w.refused(&file(4)), w.used(None)), (Some("budget".into()), Some((START / HOUR, 6))));
    // Closed asks count no more, and aren't open
    assert_eq!(w.says(&BOB, START, &count(4, 1)), "again");
    assert_eq!(w.open(&BOB), [file(0).to_vec(), file(1).to_vec(), file(3).to_vec()]);
    // The next hour begins again
    assert_eq!(w.says(&ANN, START + HOUR, &ask(5)), "accepted");
    assert_eq!(w.says(&BOB, START + HOUR, &count(5, 3)), "accepted");
    assert_eq!((w.used(Some(&ANN)), w.used(None)), (Some((START / HOUR + 1, 3)), Some((START / HOUR + 1, 3))));
}

#[test]
fn a_count_comes_in_the_life_of_the_ask_and_for_the_offer_that_was_asked() {
    let mut w = offered();
    assert_eq!([w.says(&ANN, START, &ask(0)), w.says(&ANN, START, &ask(1)), w.says(&ANN, START, &ask(2))], ["accepted"; 3]);
    assert_eq!(w.says(&BOB, START + DAY + 1, &count(0, 1)), "accepted");
    assert_eq!(w.refused(&file(0)), Some("late".into()));
    assert_eq!(w.says(&BOB, START + DAY, &count(1, 1)), "accepted");
    assert_eq!(w.count(&file(1)), Some(1));
    // Bob offers other items: what asked the first gets no count
    assert_eq!(w.says(&BOB, START, &offer([8; 32], 4, 6, &[BOB2])), "accepted");
    assert_eq!(w.says(&BOB, START, &count(2, 1)), "accepted");
    assert_eq!((w.refused(&file(2)), w.count(&file(2))), (Some("offer".into()), None));
    // Without an offer his second device may no longer say anything of them
    assert_eq!(w.says(&ANN, START, &Entry::Ask { answerer: BOB, nonce: [8; 32], file: file(3) }), "accepted");
    assert_eq!(w.says(&BOB, START, &Entry::Withdraw), "accepted");
    assert_eq!(w.says(&BOB2, START, &count(3, 1)), "author");
    assert_eq!(w.says(&BOB, START, &count(3, 1)), "accepted");
    assert_eq!(w.refused(&file(3)), Some("offer".into()));
}

#[test]
fn there_is_one_answer_or_one_refusal_and_an_answer_after_a_count() {
    let mut w = offered();
    assert_eq!([w.says(&ANN, START, &ask(0)), w.says(&ANN, START, &ask(1))], ["accepted"; 2]);
    let answer = |n: u8, f: Id| Entry::Answer { ask: file(n), file: f };
    assert_eq!(w.says(&BOB, START, &answer(0, file(100))), "count");
    assert_eq!(w.says(&BOB, START, &count(0, 1)), "accepted");
    assert_eq!([w.says(&ANN, START, &answer(0, file(100))), w.says(&BOB, START, &answer(0, NOT_DECLARED))], ["author", "content"]);
    assert_eq!([w.says(&BOB2, START, &answer(0, file(100))), w.says(&BOB, START, &answer(0, file(101)))], ["accepted", "again"]);
    assert_eq!(w.row("answer", &[&file(0)]), Some(Val::from(&file(100))));
    assert_eq!(w.says(&BOB, START, &Entry::Refuse { ask: file(0), reason: "offer" }), "again");
    // A refusal, in the answerer's words alone
    let mut bad = Entry::Refuse { ask: file(1), reason: "shape" }.encode();
    let at = bad.len() - 5;
    bad[at..].copy_from_slice(b"shake");
    assert_eq!(w.bytes(&BOB, START, bad), "malformed");
    assert_eq!(w.says(&EVE, START, &Entry::Refuse { ask: file(1), reason: "shape" }), "author");
    assert_eq!(w.says(&BOB2, START, &Entry::Refuse { ask: file(1), reason: "shape" }), "accepted");
    assert_eq!(w.refused(&file(1)), Some("shape".into()));
    assert_eq!([w.says(&BOB, START, &count(1, 1)), w.says(&BOB, START, &answer(1, file(100)))], ["again", "again"]);
    assert!(w.open(&BOB).is_empty());
    assert_eq!((w.row("many", &[&BOB]), w.row("mine", &[&BOB, &ANN])), (None, None));
}

#[test]
fn an_ask_is_cleared_by_its_asker_once_closed_and_by_anybody_once_over() {
    let mut w = offered();
    assert_eq!([w.says(&ANN, START, &ask(0)), w.says(&ANN, START, &ask(1))], ["accepted"; 2]);
    let clear = |n: u8| Entry::Clear { ask: file(n) };
    assert_eq!([w.says(&ANN, START, &clear(0)), w.says(&BOB, START, &clear(0))], ["open", "open"]);
    assert_eq!([w.says(&BOB, START, &count(0, 1)), w.says(&BOB, START, &Entry::Answer { ask: file(0), file: file(100) })], ["accepted"; 2]);
    assert_eq!([w.says(&EVE, START, &clear(0)), w.says(&ANN, START, &clear(0)), w.says(&ANN, START, &clear(0))], ["open", "accepted", "unknown"]);
    assert!(w.row("ask", &[&file(0)]).is_none() && w.row("answer", &[&file(0)]).is_none() && w.count(&file(0)).is_none());
    // The count that it took stays taken
    assert_eq!(w.used(Some(&ANN)), Some((START / HOUR, 1)));
    // Nobody answered the other in its life
    assert_eq!([w.says(&EVE, START + DAY, &clear(1)), w.says(&EVE, START + DAY + 1, &clear(1))], ["open", "accepted"]);
    assert!(w.open(&BOB).is_empty());
    assert_eq!(w.row("mine", &[&BOB, &ANN]), None);
    // Its file can be asked again
    assert_eq!(w.says(&EVE, START + DAY + 1, &ask(1)), "accepted");
}

#[test]
fn the_runner_is_told_what_an_entry_may_cost_and_touch() {
    let mut w = World::fresh();
    let bound = |w: &mut World, payload: Vec<u8>| w.message("bound", vec![("payload", Val::Bytes(payload))]);
    let Val::Map(good) = bound(&mut w, offer(NONCE, 1, 1, &[]).encode()) else { panic!() };
    assert!(good.contains(&("uses".into(), Val::Array(vec![Val::Array(vec!["match".into(), "write".into()])]))));
    let Val::Map(bad) = bound(&mut w, vec![0x80]) else { panic!() };
    assert!(bad.contains(&("uses".into(), Val::Array(vec![]))));
    // Periods of less than a minute, and lives of more than 30 days, are no config
    let fault = encode(&map(vec![("kind", "fault".into()), ("code", "config".into())]));
    w.config = encode(&Val::Array(vec![59_999u64.into(), DAY.into()]));
    assert_eq!(encode(&bound(&mut w, vec![0x80])), fault);
    w.config = encode(&Val::Array(vec![HOUR.into(), (30 * DAY + 1).into()]));
    assert_eq!(encode(&w.message("start", vec![("genesis", Val::Bytes(vec![0xa0]))])), fault);
    w.config = encode(&Val::Array(vec![HOUR.into(), DAY.into()]));
    assert_eq!(encode(&w.message("start", vec![("genesis", Val::Bytes(vec![0xa0]))])), encode(&map(vec![("kind", "done".into())])));
}
