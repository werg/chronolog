//! Each rule by itself. That all of them together say what the document says is checked against a second writing in packages/verify/src/groups-program.property.test.ts.
mod common;
use chronolog_groups_program::ask::{read, MOST_JSON};
use chronolog_groups_program::cbor::Val;
use chronolog_groups_program::entry::{done_hash, WHY};
use chronolog_shares::dealing::part_name;
use common::*;
use sha2::{Digest, Sha256};

const A: &Id = &SEATS[0];
const B: &Id = &SEATS[1];
const C: &Id = &SEATS[2];

#[test]
fn reads_one_writing_of_a_request_and_no_other() {
    let good = request('A', &runs(&[ANN], 2));
    let asked = read(good.as_bytes()).expect("a request");
    assert_eq!((asked.circuit, asked.work), (CIRCUIT, WORK));
    let sha = |text: String| -> Id { Sha256::digest(text).into() };
    assert_eq!(asked.id, sha(format!("chronolog-run-request/v1\0{good}")));
    let draft = good.replace(&format!(",\"work\":\"cas:sha256-{}\"", hex(&WORK)), "");
    assert_eq!(asked.draft, sha(format!("chronolog-run-draft/v1\0{draft}")));

    assert!((0..good.len()).all(|n| read(&good.as_bytes()[..n]).is_none()));
    for (from, to) in [
        ("\"maxFuel\":1000", "\"maxFuel\":0"), ("\"maxFuel\":1000", "\"maxFuel\":01000"), ("\"maxFuel\":1000", "\"maxFuel\":9007199254740992"), ("\"maxFuel\":1000", "\"maxFuel\": 1000"),
        ("\"sealed\":false", "\"sealed\":true"), ("A=\"", "B=\""), ("A=\"", "==\""), ("A=\"", "AA\""), ("\"redos\":2", "\"redos\":8"), ("\"rep3-v1\"", "\"gr32-v1\""), ("cas:sha256-f1", "cas:sha256-F1"),
        ("\"owners\":[", "\"more\":1,\"owners\":["), ("\"gives\":[2],", ""), ("\"gives\":[2]", "\"gives\":[]"), ("\"gives\":[2]", "\"gives\":[0]"), ("\"gives\":[2]", "\"gives\":[02]"),
        ("\"gives\":[2]", "\"gives\":[2,]"), ("\"gives\":[2]", "\"gives\":[2, 2]"), ("\"gives\":[2]", "\"gives\":[9007199254740992]"), ("\"gives\":[2]", "\"gives\":2"),
        // One number for each owner
        ("\"gives\":[2]", "\"gives\":[2,2]"),
    ] {
        assert!(good.contains(from) && read(good.replacen(from, to, 1).as_bytes()).is_none(), "{to}");
    }
    assert!(read(format!("{good} ").as_bytes()).is_none());
    // The largest that the form of `runs` allows
    let owners: Vec<Id> = (1..=16).map(|i| [i; 32]).collect();
    let opens: Vec<String> = (10..26).map(|i| format!(r#"{{"name":"{}{i}","to":"{}"}}"#, "n".repeat(62), hex(&ANN))).collect();
    let large = request('A', &runs(&owners, 7).replace(r#"{"name":"out","to":"reply"}"#, &opens.join(","))).replace(&gives(16), &format!("\"gives\":[{}]", vec!["9007199254740991"; 16].join(",")));
    assert!(large.contains("[9007199254740991,"));
    assert!(large.len() <= MOST_JSON && read(large.as_bytes()).is_some(), "{}", large.len());
    let mut w = World::serving();
    assert_eq!(w.says(&ANN, START, ask(&large)), "opens");
    w.asked(&large.replace(&format!("\"to\":\"{}\"", hex(&ANN)), "\"to\":\"reply\""));
}

#[test]
fn outputs_go_to_whoever_asked_and_to_nobody_else() {
    let mut w = World::serving();
    let to = |all: &str| request('A', &runs(&[ANN], 1).replace(r#"{"name":"out","to":"reply"}"#, all));
    let (log, bob) = (r#"{"name":"b","to":"log"}"#.to_string(), format!(r#"{{"name":"b","to":"{}"}}"#, hex(&BOB)));
    for other in [&log, &bob] {
        for all in [other.clone(), format!(r#"{{"name":"a","to":"reply"}},{other}"#)] {
            assert!(read(to(&all).as_bytes()).is_some(), "{all}");
            assert_eq!(w.says(&ANN, START, ask(&to(&all))), "opens", "{all}");
        }
    }
    w.asked(&to(r#"{"name":"a","to":"reply"},{"name":"b","to":"reply"}"#));
}

#[test]
fn a_run_keeps_the_keys_with_which_its_seats_served_when_it_was_asked() {
    let keys = |all: [u8; 3]| Some(Val::Array(all.iter().map(|key| Val::from(&[*key; 1_184][..])).collect()));
    let mut w = World::serving();
    let first = w.asked(&request('A', &runs(&[ANN], 1)));
    assert_eq!(w.read("keys", &[&first]), keys([9, 9, 9]));
    assert_eq!([w.says(A, START, leave()), w.says(B, START, serve_with(8, None))], ["accepted", "accepted"]);
    assert_eq!(w.says(&ANN, START, ask(&request('E', &runs(&[ANN], 1)))), "seat");
    assert_eq!(w.says(A, START, serve_with(7, None)), "accepted");
    let second = w.asked(&request('E', &runs(&[ANN], 1)));
    assert_eq!([w.read("keys", &[&first]), w.read("keys", &[&second])], [keys([9, 9, 9]), keys([7, 8, 9])]);
    // And the first goes on, also where one of its seats left since
    assert_eq!([w.says(&ANN, START, deal(&first, 0, 0x10)), w.says(A, START, leave())], ["accepted", "accepted"]);
    assert_eq!([w.says(A, START, done(&first, 0, 0)), w.says(B, START, done(&first, 0, 0)), w.says(A, START, give(&first))], ["accepted", "accepted", "accepted"]);
    assert_eq!(w.read("keys", &[&first]), keys([9, 9, 9]));
    assert_eq!(w.says(&ANN, START, clear(&first)), "accepted");
    assert_eq!([w.read("keys", &[&first]), w.read("keys", &[&second])], [None, keys([7, 8, 9])]);
}

#[test]
fn a_seat_says_why_it_stops_in_words_that_are_known() {
    for why in WHY {
        let mut w = World::serving();
        let id = w.asked(&request('A', &runs(&[ANN], 1)));
        assert_eq!([w.says(A, START, fail(&id, 0, why)), w.says(B, START, fail(&id, 0, &why.to_uppercase()))], ["accepted", "malformed"]);
        let [said, _] = w.read("words", &[&id, &[0]]).expect("words").of().expect("two");
        assert_eq!(said, Val::Array(vec![Val::Array(vec!["fail".into(), why.into()]), Val::Null, Val::Null]));
    }
}

#[test]
fn everybody_can_read_the_config() {
    let mut w = World::new();
    w.askers = vec![BOB];
    let Some(Val::Array(config)) = w.query("groups/config/1", Val::Null) else { panic!("a config") };
    assert_eq!(config[..2], [Val::from(DEAL), Val::from(RUN)]);
    assert_eq!(config[2], Val::Array(vec![Val::from(&BOB)]));
    assert_eq!((config.len(), &config[4], &config[5], &config[6]), (7, &Val::from(MARGIN), &Val::Bool(false), &Val::Array(Vec::new())));
}

#[test]
fn takes_only_what_it_can_see_through() {
    let good = request('A', &runs(&[ANN], 1));
    let mut w = World::new();
    assert_eq!(w.says(&ANN, START, ask(&good)), "seat");
    w = World::serving();
    assert_eq!([w.says(&BOB, START, ask(&good)), w.says(&ANN, START, ask("{}"))], ["author", "malformed"]);
    assert_eq!(w.says(&ANN, START, ask(&good.replacen("cas:sha256-f1", "cas:sha256-01", 1))), "content");
    assert_eq!(w.says(&ANN, START, ask(&good.replace("\"work\":\"cas:sha256-f0", "\"work\":\"cas:sha256-00"))), "content");
    let drawn = r#"{"group":{"drawn":{"c":13,"class":"steady","d":4,"n":31,"when":"now"}},"mode":"split","opens":[{"name":"out","to":"reply"}],"owners":[OWNER],"redos":1,"scheme":"gr32-v1"}"#;
    assert_eq!(w.says(&ANN, START, ask(&request('A', &drawn.replace("OWNER", &format!("\"{}\"", hex(&ANN)))))), "no_seed");
    assert_eq!(w.says(&ANN, START, ask(&request('A', &format!(r#"{{"executor":"{}","mode":"trusted"}}"#, hex(A))))), "mode");

    // What the domain asks at least
    for (minimum, code) in [((1, true, 3), "below"), ((1, false, 0), "below"), ((2, true, 0), "below"), ((1, true, 2), "accepted")] {
        w.minimum = minimum;
        assert_eq!(w.says(&ANN, START, ask(&good)), code, "{minimum:?}");
    }
    // Who declares no provider counts for none
    w.minimum = (1, true, 2);
    assert_eq!(w.says(C, START, serve(None)), "accepted");
    assert_eq!(w.says(&ANN, START, ask(&request('Q', &runs(&[ANN], 1)))), "below");

    assert_eq!(w.says(&ANN, START, ask(&good)), "known");
    // The same draft with another work would have keys that fit both
    assert_eq!(w.says(&ANN, START, ask(&good.replace("\"work\":\"cas:sha256-f0", "\"work\":\"cas:sha256-ff"))), "known");
    w.askers = vec![BOB];
    assert_eq!(w.says(&ANN, START, ask(&good)), "author");
    assert_eq!([w.says(A, START, leave()), w.says(A, START, leave())], ["accepted", "unknown"]);
}

#[test]
fn a_run_goes_from_the_ask_to_what_the_seats_give_out() {
    let mut w = World::serving();
    let id = w.asked(&request('A', &runs(&[ANN, BOB], 1)));
    assert_eq!([w.says(A, START, deal(&id, 0, 0x10)), w.says(&ANN, START, deal(&id, 2, 0x10)), w.says(&ANN, START, deal_of(&id, 0, &names(0x10), 0x01))], ["author", "try", "content"]);
    assert_eq!([w.says(&ANN, START, deal(&id, 0, 0x10)), w.says(&ANN, START, deal(&id, 0, 0x20))], ["accepted", "again"]);
    // Bob hasn't dealt yet
    assert_eq!(w.says(A, START, done(&id, 0, 0)), "dealt");
    assert_eq!([w.says(&BOB, START + DEAL + 1, deal(&id, 0, 0x10)), w.says(&BOB, START + DEAL, deal(&id, 0, 0x10))], ["time", "accepted"]);
    let dealt = START + DEAL;
    assert_eq!([w.says(&ANN, dealt, done(&id, 0, 0)), w.says(A, dealt, done(&id, 1, 0)), w.says(A, dealt, give(&id))], ["author", "try", "running"]);
    assert_eq!([w.says(A, dealt, done(&id, 0, 0)), w.says(A, dealt, done(&id, 0, 1)), w.says(A, dealt, fail(&id, 0, "check"))], ["accepted", "again", "again"]);
    // One alone settles nothing, nor do two who say different things
    assert_eq!([w.says(C, dealt, done(&id, 0, 1)), w.says(A, dealt, give(&id))], ["accepted", "running"]);
    assert_eq!([w.says(B, dealt + RUN + 1, done(&id, 0, 0)), w.says(B, dealt + RUN, done(&id, 0, 0))], ["time", "accepted"]);
    assert_eq!(w.run(&id).outputs, Some(outputs(0)));
    assert_eq!([w.says(&ANN, dealt + DAY, again(&id, 0)), w.says(&ANN, dealt, deal(&id, 1, 0x40))], ["over", "over"]);
    assert_eq!([w.says(C, dealt, give(&id)), w.says(C, dealt, give(&id)), w.says(&ANN, dealt, give(&id)), w.says(A, dealt, give(&id))], ["accepted", "again", "author", "accepted"]);
    assert_eq!(w.read("given", &[&id, &[2]]), Some(Val::from(&format!("cas:sha256-{}", hex(&outputs(0)[2]))[..])));
    assert!(w.read("given", &[&id, &[1]]).is_none());
}

#[test]
fn a_try_that_is_done_neither_fails_nor_comes_again() {
    let mut w = World::serving();
    let id = w.asked(&request('A', &runs(&[ANN], 3)));
    assert_eq!(w.says(&ANN, START, deal(&id, 0, 0x10)), "accepted");
    assert_eq!([w.says(A, START, done(&id, 0, 0)), w.says(B, START, done(&id, 0, 0))], ["accepted", "accepted"]);
    assert_eq!([w.says(C, START, fail(&id, 0, "check")), w.says(C, START, gone(&id, 0, 0)), w.says(C, START, done(&id, 0, 0)), w.says(C, START + 9 * DAY, again(&id, 0))], ["over", "over", "over", "over"]);
}

#[test]
fn one_no_ends_a_try_and_the_next_has_new_keys() {
    let mut w = World::serving();
    let id = w.asked(&request('A', &runs(&[ANN], 2)));
    // One ahead, so that Ann can be away
    assert_eq!([w.says(&ANN, START, deal(&id, 0, 0x10)), w.says(&ANN, START, deal(&id, 1, 0x12)), w.says(&ANN, START, deal(&id, 1, 0x20))], ["accepted", "reused", "accepted"]);
    assert_eq!([w.says(A, START, again(&id, 0)), w.says(A, START, done(&id, 0, 0)), w.says(C, START, fail(&id, 0, "no reason"))], ["running", "accepted", "malformed"]);
    assert_eq!([w.says(C, START, fail(&id, 0, "check")), w.says(B, START, done(&id, 0, 0)), w.says(A, START, give(&id))], ["accepted", "over", "running"]);
    assert_eq!([w.says(&BOB, START, again(&id, 0)), w.says(B, START, again(&id, 1)), w.says(B, START + 5, again(&id, 0)), w.says(C, START + 5, again(&id, 0))], ["author", "try", "accepted", "try"]);
    let run = w.run(&id);
    assert_eq!((run.attempt, run.began, run.dealt, run.outputs), (1, START + 5, Some(START + 5), None));
    assert_eq!(w.says(A, START, done(&id, 0, 0)), "try");

    // The second runs out of time, and for the third she has to deal once more
    let late = START + 5 + RUN + 1;
    assert_eq!([w.says(A, late - 1, again(&id, 1)), w.says(A, late, again(&id, 1))], ["running", "accepted"]);
    assert_eq!([w.says(&ANN, late, deal(&id, 2, 0x10)), w.says(&ANN, late, deal(&id, 2, 0x22)), w.says(&ANN, late, deal(&id, 1, 0x30)), w.says(&ANN, late, deal(&id, 2, 0x30))], ["reused", "reused", "try", "accepted"]);
    // And there is no fourth
    assert_eq!([w.says(B, late, fail(&id, 2, "busy")), w.says(&ANN, late, again(&id, 2)), w.says(&ANN, late, deal(&id, 3, 0x40))], ["accepted", "redos", "try"]);
    assert_eq!(w.run(&id).attempt, 2);
}

#[test]
fn a_seat_is_missed_only_if_both_others_say_so() {
    let mut w = World::serving();
    let id = w.asked(&request('A', &runs(&[ANN], 1)));
    assert_eq!(w.says(&ANN, START, deal(&id, 0, 0x10)), "accepted");
    assert_eq!([w.says(A, START, gone(&id, 0, 0)), w.says(A, START, gone(&id, 0, 3)), w.says(C, START, gone(&id, 0, 0))], ["malformed", "malformed", "accepted"]);
    assert_eq!(w.missed(&id, 0), Val::Null);
    // The try has failed, but what the others have to say still counts, also when its time is over
    assert_eq!([w.says(A, START + DAY, gone(&id, 0, 1)), w.says(B, START + DAY, gone(&id, 0, 0))], ["accepted", "accepted"]);
    assert_eq!(w.missed(&id, 0), Val::from(0u64));
}

#[test]
fn what_is_cleared_makes_room_and_stays_used() {
    let mut w = World::serving();
    let first = request('A', &runs(&[ANN], 0));
    let id = w.asked(&first);
    assert_eq!([w.says(&ANN, START, deal(&id, 0, 0x10)), w.says(A, START, fail(&id, 0, "busy"))], ["accepted", "accepted"]);
    let marks: Vec<char> = ('A'..='Z').chain('a'..='z').chain('0'..='9').filter(|c| "AEIMQUYcgkosw048".contains(*c)).collect();
    for redos in 0..5 {
        for mark in marks.iter().filter(|mark| redos > 0 || **mark != 'A') {
            let count = w.read("count", &[&ANN]).and_then(Val::uint).unwrap();
            assert_eq!(w.says(&ANN, START, ask(&request(*mark, &runs(&[ANN], redos)))), if count < 64 { "accepted" } else { "full" });
        }
    }
    let over = START + RUN + 30 * DAY;
    assert_eq!([w.says(A, over, clear(&id)), w.says(A, over + 1, clear(&id)), w.says(A, over + 1, clear(&id))], ["author", "accepted", "unknown"]);
    for table in ["request", "dealt", "words", "given"] {
        assert!(w.read(table, &[&id, &[0]]).is_none() && w.read(table, &[&id, &[0, 0]]).is_none(), "{table}");
    }
    assert_eq!(w.read("count", &[&[]]), Some(Val::from(63u64)));
    assert_eq!(w.says(&ANN, START, ask(&first)), "known");
    assert_eq!(w.says(&ANN, START, ask(&request('A', &runs(&[ANN], 6)))), "accepted");
}

#[test]
fn names_are_those_of_the_dealings_that_seats_get() {
    let json = request('A', &runs(&[ANN], 1));
    let draft = read(json.as_bytes()).unwrap().draft;
    let of = |keys: [u8; 3]| -> [Id; 3] { std::array::from_fn(|i| part_name(&draft, i as u8 + 1, &[keys[i]; 32])) };
    let mut w = World::serving();
    let id = w.asked(&json);
    assert_eq!(w.says(&ANN, START, deal_of(&id, 0, &of([1, 2, 3]), 0xe0)), "accepted");
    for (keys, code) in [([1, 4, 5], "reused"), ([4, 2, 5], "reused"), ([4, 5, 3], "reused"), ([4, 5, 6], "accepted")] {
        assert_eq!(w.says(&ANN, START, deal_of(&id, 1, &of(keys), 0xe0)), code);
    }
}

#[test]
fn what_two_agree_on_has_all_of_it() {
    let hash = done_hash(&[1; 32], 2, &SEATS, &CIRCUIT, &outputs(0));
    let mut others = SEATS;
    others.swap(0, 1);
    for other in [done_hash(&[2; 32], 2, &SEATS, &CIRCUIT, &outputs(0)), done_hash(&[1; 32], 1, &SEATS, &CIRCUIT, &outputs(0)), done_hash(&[1; 32], 2, &others, &CIRCUIT, &outputs(0)),
        done_hash(&[1; 32], 2, &SEATS, &WORK, &outputs(0)), done_hash(&[1; 32], 2, &SEATS, &CIRCUIT, &outputs(1))] {
        assert_ne!(hash, other);
    }
}
