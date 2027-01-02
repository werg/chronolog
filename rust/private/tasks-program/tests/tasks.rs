//! Each rule by itself. That all of them together say what the document says is checked against a second writing in packages/verify/src/tasks-program.property.test.ts.
mod common;
use chronolog_tasks_program::entry::{act_hash, task_id, Entry};
use chronolog_tasks_program::task::{read, When, MOST_JSON};
use common::*;
use serde_json::Value;

fn forms() -> Value {
    serde_json::from_str(include_str!("../../../../packages/derivations/src/standing/forms.vectors.json")).unwrap()
}
/// In canonical JSON without its format: serde_json sorts the fields and writes texts as JavaScript does.
fn canonical(task: &Value) -> String {
    let mut task = task.clone();
    task.as_object_mut().unwrap().remove("format");
    task.to_string()
}

#[test]
fn reads_the_record_and_names_it_as_packages_standing_does() {
    let forms = forms();
    for one in forms["tasks"].as_array().unwrap() {
        let json = canonical(&one["task"]);
        assert_eq!(hex(&task_id(json.as_bytes())), one["id"].as_str().unwrap());
        let record = read(json.as_bytes()).unwrap_or_else(|| panic!("{json}"));
        assert_eq!(record.until, one["task"]["untilMs"].as_u64().unwrap());
        assert_eq!(record.seats.len(), 1 + one["task"]["runs"]["standby"].as_array().unwrap().len());
        assert_eq!(matches!(record.when, When::Every { .. }), one["task"]["when"].get("every").is_some());
        // Nothing is left out, and there is no other way to write it
        assert!((0..json.len()).all(|n| read(&json.as_bytes()[..n]).is_none()));
        assert!(read(format!("{json} ").as_bytes()).is_none() && read(json.replacen(':', ": ", 1).as_bytes()).is_none());
    }
    let act = &forms["act"];
    let task: Id = std::array::from_fn(|i| u8::from_str_radix(&act["task"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap());
    assert_eq!(hex(&act_hash(&task, act["n"].as_u64().unwrap(), &act["what"].to_string())), act["hash"].as_str().unwrap());
}

#[test]
fn refuses_what_is_no_task() {
    let good = hourly(&[ANN, BOB], ACTS);
    assert!(read(good.as_bytes()).is_some());
    for (from, to) in [
        ("\"graceMs\":600000", "\"graceMs\":59999"), ("\"every\":3600000", "\"every\":59999"), ("\"every\":3600000", "\"every\":03600000"), ("\"every\":3600000", "\"every\":3600000.0"),
        ("\"every\":3600000", "\"every\":36000000000000000000"), ("\"lateMs\":7200000", "\"lateMs\":0"), ("\"most\":64", "\"most\":65537"), ("trusted", "any"), ("\"fetch\":[]", "\"fetch\":[\"a\",\"a\"]"),
        ("\"fetch\":[]", "\"fetch\":[\"\\u0041\"]"), ("\"fetch\":[]", "\"fetch\":[\"\"]"), ("\"carry\":false", "\"carry\":0"), ("\"maxFuel\":1000", "\"maxFuel\":0"),
    ] {
        assert!(good.contains(from) && read(good.replacen(from, to, 1).as_bytes()).is_none(), "{to}");
    }
    // One who stands there twice, and five seats
    assert!(read(hourly(&[ANN, ANN], ACTS).as_bytes()).is_none());
    assert!(read(hourly(&[[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]], ACTS).as_bytes()).is_none());
    assert!(read(good.replacen("[]", "[\"a\",\"ü\\n\\u001f\\\"\"]", 1).as_bytes()).is_some());
    // An amount is the last step of a path
    let row = |path: &str| good.replacen("\"reads\":[]", &format!(r#""reads":[{{"domain":"/a","log":"{}","path":{path}}}]"#, hex(&LOG)), 1);
    for (path, fits) in [("[\"a\",-1]", true), ("[\"a\",[4,1]]", true), ("[[5,\"a\"],[4,1]]", true), ("[[4,1],\"a\"]", false), ("[[5,1],\"a\"]", false), ("[]", false), ("[-0]", false), ("[1.5]", false)] {
        assert_eq!(read(row(path).as_bytes()).is_some(), fits, "{path}");
    }
    assert!(read(good.replacen("[]", &format!("[\"{}\"]", "a".repeat(MOST_JSON)), 1).as_bytes()).is_none());
}

#[test]
fn a_question_counts_as_missed_until_the_beat_shows_the_leaf() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN, BOB], "null"));
    let o = opening(1);
    let leaves = Leaves::with(vec![o.leaf(&id, 0, &NONE)]);
    // Not while the period runs, nor once the next one is over
    let early = Entry::Beat { period: FIRST, count: 4, root: leaves.root(), file: FILE };
    assert_eq!([w.says(&ANN, START + 59 * MINUTE, &early), w.says(&ANN, START + 2 * HOUR, &early)], ["time", "time"]);
    assert_eq!(w.says(&ANN, START + HOUR, &Entry::Beat { period: FIRST, count: 4, root: leaves.root(), file: [1; 32] }), "content");
    assert_eq!([w.beat(&OWNER, FIRST, &leaves), w.beat(&ANN, FIRST, &leaves), w.beat(&ANN, FIRST, &leaves)], ["unknown", "accepted", "again"]);

    let ask = |n, seat| Entry::Question { task: id, n, seat };
    let now = START + 2 * HOUR;
    // The beat may still come
    assert_eq!(w.says(&OWNER, now - 1, &ask(0, 0)), "time");
    assert_eq!([w.says(&ANN, now, &ask(0, 0)), w.says(&[5; 32], now, &ask(0, 0)), w.says(&OWNER, now, &ask(0, 2)), w.says(&OWNER, now, &ask(5_000, 0))], ["author", "author", "unknown", "slot"]);
    // Ann wrote a beat, so Bob had nothing to do
    assert_eq!(w.says(&OWNER, now, &ask(0, 1)), "turn");
    assert_eq!(w.says(&ANN, now, &answer(&id, 0, &o, &NONE, &leaves)), "unknown");
    assert_eq!([w.says(&BOB, now, &ask(0, 0)), w.says(&OWNER, now, &ask(0, 0))], ["accepted", "again"]);
    assert_eq!(w.task(&id).missed, [1, 0]);

    // Another leaf, the right one at another place, and a proof of too much
    let Entry::Answer { task, n, opening: right, act, index, proof } = answer(&id, 0, &o, &NONE, &leaves) else { unreachable!() };
    let with = |opening, index, proof: &[u8]| Entry::Answer { task, n, opening, act, index, proof: proof.into() };
    assert_eq!([w.says(&ANN, now, &with(opening(2), index, &proof)), w.says(&ANN, now, &with(right.clone(), index + 1, &proof)), w.says(&ANN, now, &with(right.clone(), index, &[&proof[..], &[0]].concat()))], ["proof", "proof", "proof"]);
    assert_eq!(w.says(&ANN, now, &Entry::Answer { task, n, opening: right.clone(), act: [1; 32], index, proof: proof.clone() }), "act");
    assert_eq!(w.says(&BOB, now, &with(right.clone(), index, &proof)), "unknown");
    assert_eq!(w.says(&ANN, now + ANSWER, &with(right, index, &proof)), "accepted");
    assert_eq!((w.task(&id).missed, w.holds("proved", &id, &[0; 9])), (vec![0, 0], true));
    assert_eq!(w.says(&OWNER, now + ANSWER, &ask(0, 0)), "again");
}

#[test]
fn silence_stays_missed_and_then_the_next_seat_is_asked() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN, BOB], "null"));
    let o = opening(1);
    let leaves = Leaves::with(vec![o.leaf(&id, 0, &NONE)]);
    assert_eq!(w.beat(&BOB, FIRST, &leaves), "accepted");
    let now = START + 2 * HOUR;
    assert_eq!([w.says(&OWNER, now, &Entry::Question { task: id, n: 0, seat: 0 }), w.says(&OWNER, now, &Entry::Question { task: id, n: 0, seat: 1 })], ["accepted", "accepted"]);
    assert_eq!(w.says(&BOB, now + 1, &answer(&id, 0, &o, &NONE, &leaves)), "accepted");
    // Ann has the leaf, but no beat with it
    assert_eq!([w.says(&ANN, now + 1, &answer(&id, 0, &o, &NONE, &leaves)), w.says(&ANN, now + ANSWER + 1, &answer(&id, 0, &o, &NONE, &leaves))], ["proof", "time"]);
    assert_eq!(w.task(&id).missed, [1, 0]);
}

#[test]
fn nobody_is_asked_for_a_beat_that_is_no_longer_kept() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN], "null"));
    let leaves = |n: u64| Leaves::with(vec![opening(n as u8).leaf(&id, n, &NONE)]);
    for n in 0..300 {
        assert_eq!(w.beat(&ANN, FIRST + n, &leaves(n)), "accepted");
    }
    assert_eq!(w.mem.0.keys().filter(|path| path.len() == 3 && path[0] == chronolog_tasks_program::state::Step::Text("beats")).count(), 256);
    // The last period in which slot 60 can be asked about, and its answer at the last moment
    let now = START + (60 + 256 - 24) * HOUR;
    let ask = |n| Entry::Question { task: id, n, seat: 0 };
    assert_eq!([w.says(&OWNER, now, &ask(59)), w.says(&OWNER, now, &ask(60))], ["time", "accepted"]);
    assert_eq!(w.says(&ANN, now + ANSWER, &answer(&id, 60, &opening(60), &NONE, &leaves(60))), "accepted");
}

#[test]
fn a_slot_acts_once_in_its_turn_and_in_time() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN, BOB], ACTS));
    let (due, o) = (START + 10 * MINUTE, opening(1));
    let pay = act(&id, 0, "{\"pay\":1}", &o);
    assert_eq!([w.says(&ANN, due - 1, &pay), w.says(&BOB, due, &pay), w.says(&OWNER, due, &pay)], ["time", "turn", "author"]);
    assert_eq!(w.says(&ANN, due, &act(&id, 0, &"1".repeat(65), &o)), "act");
    assert_eq!([w.says(&ANN, due, &pay), w.says(&ANN, due, &pay), w.says(&BOB, due + 10 * MINUTE, &pay)], ["accepted", "again", "again"]);
    // The next slot is Bob's after the grace, and nobody's after two hours
    let next = act(&id, 1, "2", &o);
    assert_eq!([w.says(&ANN, due + HOUR + 10 * MINUTE, &next), w.says(&BOB, due + HOUR + 10 * MINUTE, &next)], ["turn", "accepted"]);
    assert_eq!(w.says(&BOB, due + 4 * HOUR, &act(&id, 2, "3", &o)), "time");
    assert_eq!(w.says(&BOB, due + HOUR, &act(&id, 5_000, "3", &o)), "slot");

    // What is shown has to be what was done
    let other = opening(2);
    let hash = what_hash(&id, 0, "{\"pay\":1}");
    let leaves = Leaves::with(vec![o.leaf(&id, 0, &hash), other.leaf(&id, 0, &hash)]);
    assert_eq!(w.beat(&ANN, FIRST, &leaves), "accepted");
    let now = START + 2 * HOUR;
    assert_eq!(w.says(&OWNER, now, &Entry::Question { task: id, n: 0, seat: 0 }), "accepted");
    assert_eq!([w.says(&ANN, now, &answer(&id, 0, &other, &hash, &leaves)), w.says(&ANN, now, &answer(&id, 0, &o, &hash, &leaves))], ["differs", "accepted"]);

    // After its end nothing acts, and what was due before can still be asked about
    assert_eq!([w.says(&ANN, now, &Entry::End { task: id }), w.says(&OWNER, now, &Entry::End { task: id }), w.says(&OWNER, now, &Entry::End { task: id })], ["author", "accepted", "over"]);
    let ask = |n, seat| Entry::Question { task: id, n, seat };
    assert_eq!(w.says(&BOB, now + 15 * MINUTE, &act(&id, 2, "3", &o)), "over");
    let later = now + 2 * HOUR;
    assert_eq!([w.says(&OWNER, later, &ask(1, 0)), w.says(&OWNER, later, &ask(2, 0))], ["accepted", "slot"]);
}

#[test]
fn a_turn_that_would_come_after_the_end_is_not_missed() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN, BOB], "null"));
    assert_eq!(w.says(&OWNER, START + 15 * MINUTE, &Entry::End { task: id }), "accepted");
    let ask = |seat| Entry::Question { task: id, n: 0, seat };
    assert_eq!([w.says(&OWNER, START + 2 * HOUR, &ask(1)), w.says(&OWNER, START + 2 * HOUR, &ask(0))], ["slot", "accepted"]);
}

#[test]
fn what_was_announced_waits_and_can_be_stopped() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN, BOB], r#"{"lateMs":7200000,"most":64,"waitMs":1800000}"#));
    let (due, o) = (START + 10 * MINUTE, opening(1));
    let say = |n, what: &str| Entry::Announce { task: id, n, what: what.into(), opening: o.clone() };
    let stop = |n| Entry::Stop { task: id, n };
    assert_eq!([w.says(&ANN, due, &act(&id, 0, "1", &o)), w.says(&BOB, due, &say(0, "1")), w.says(&ANN, due, &stop(0))], ["wait", "turn", "unknown"]);
    assert_eq!([w.says(&ANN, due, &say(0, "1")), w.says(&ANN, due, &say(0, "1"))], ["accepted", "again"]);
    let ready = due + 30 * MINUTE;
    assert_eq!([w.says(&ANN, ready - 1, &act(&id, 0, "1", &o)), w.says(&ANN, ready, &act(&id, 0, "2", &o)), w.says(&BOB, ready, &act(&id, 0, "1", &o))], ["wait", "differs", "turn"]);
    assert_eq!([w.says(&ANN, ready, &act(&id, 0, "1", &o)), w.says(&OWNER, ready, &stop(0))], ["accepted", "again"]);

    // Stopped for good, also for the next seat
    let due = due + HOUR;
    assert_eq!([w.says(&ANN, due, &say(1, "1")), w.says(&[5; 32], due, &stop(1)), w.says(&OWNER, due, &stop(1))], ["accepted", "author", "accepted"]);
    assert_eq!([w.says(&ANN, due + 30 * MINUTE, &act(&id, 1, "1", &o)), w.says(&BOB, due + 30 * MINUTE, &say(1, "1"))], ["stopped", "stopped"]);

    // Ann says so and is gone. Bob goes on in his turn, and then she can't any more
    let due = due + HOUR;
    assert_eq!([w.says(&ANN, due, &say(2, "1")), w.says(&BOB, due + 10 * MINUTE, &say(2, "1"))], ["accepted", "accepted"]);
    assert_eq!([w.says(&ANN, due + 40 * MINUTE, &act(&id, 2, "1", &o)), w.says(&BOB, due + 40 * MINUTE, &act(&id, 2, "1", &o))], ["turn", "accepted"]);

    let mut plain = World::new();
    let id = plain.begin(&hourly(&[ANN], ACTS));
    assert_eq!(plain.says(&ANN, START + 10 * MINUTE, &Entry::Announce { task: id, n: 0, what: "1".into(), opening: o }), "wait");
}

#[test]
fn there_is_room_for_so_many_and_an_id_is_used_once() {
    let mut w = World::new();
    let one = |n: u64| hourly(&[ANN], "null").replacen("\"maxFuel\":1000", &format!("\"maxFuel\":{n}"), 1);
    let begin = |n: u64| Entry::Begin { json: one(n).into() };
    for n in 1..=64 {
        assert_eq!(w.says(&OWNER, START, &begin(n)), "accepted");
    }
    assert_eq!([w.says(&OWNER, START, &begin(65)), w.says(&OWNER, START, &begin(1))], ["full", "known"]);
    for owner in 2..=16 {
        for n in 1..=64 {
            assert_eq!(w.says(&[owner; 32], START, &begin(u64::from(owner) * 100 + n)), "accepted");
        }
    }
    assert_eq!((w.count("count", &[]), w.count("serves", &ANN)), (1_024, 1_024));
    assert_eq!(w.says(&[17; 32], START, &begin(9_999)), "full");

    let id = task_id(one(1).as_bytes());
    let clear = Entry::Clear { task: id };
    assert_eq!(w.says(&OWNER, START, &clear), "running");
    assert_eq!(w.says(&OWNER, START + 1, &Entry::End { task: id }), "accepted");
    assert_eq!([w.says(&BOB, START + 256 * HOUR, &clear), w.says(&BOB, START + 257 * HOUR, &clear)], ["author", "accepted"]);
    assert!(w.read("task", &[&id]).is_none() && w.read("record", &[&id, &[0]]).is_none() && w.read("past", &[&id]).is_some());
    assert_eq!([w.says(&OWNER, START + 257 * HOUR, &begin(1)), w.says(&OWNER, START + 257 * HOUR, &begin(65))], ["known", "accepted"]);

    // Who may begin, and for how long
    let long = json(&[ANN], "null", START + 367 * 24 * HOUR, &format!(r#"{{"every":{HOUR},"first":{START}}}"#));
    let mut w = World::new();
    w.owners = vec![BOB];
    assert_eq!([w.says(&OWNER, START, &begin(1)), w.says(&BOB, START, &begin(1)), w.says(&BOB, START + 1_000 * HOUR, &begin(2)), w.says(&BOB, START, &Entry::Begin { json: long.into() })], ["author", "accepted", "over", "until"]);
}

#[test]
fn the_beats_go_with_the_last_task() {
    let mut w = World::new();
    let id = w.begin(&hourly(&[ANN], "null"));
    assert_eq!(w.beat(&ANN, FIRST, &Leaves::with(vec![])), "accepted");
    assert_eq!([w.says(&OWNER, START + 2 * HOUR, &Entry::End { task: id }), w.says(&OWNER, START + 2 * HOUR, &Entry::Clear { task: id })], ["accepted", "accepted"]);
    // Only that the id was used
    assert_eq!(w.mem.0.len(), 1);
}

#[test]
fn each_other_value_of_the_row_is_a_slot() {
    let mut w = World::new();
    let when = format!(r#"{{"atMost":2,"per":{HOUR},"row":{{"domain":"/prices","log":"{}","path":["price"]}}}}"#, hex(&[7; 32]));
    let id = w.begin(&json(&[ANN, BOB], ACTS, START + 1_000 * HOUR, &when));
    let change = Entry::Change { task: id };
    let at = |minutes: u64, value: u64| shown(&[7; 32], START + minutes * MINUTE, Some(value));
    let now = START + 30 * MINUTE;
    // Another log, a state that is still to come, and nothing at all
    assert_eq!([w.says_with(&ANN, now, &change, vec![shown(&LOG, START, Some(1))]), w.says_with(&ANN, now, &change, vec![at(31, 1)]), w.says(&ANN, now, &change), w.says_with(&[5; 32], now, &change, vec![at(1, 1)])], ["shown", "shown", "shown", "author"]);
    // The first is what it starts from. Then two other values and one that is the same: two slots, in the order of the states
    assert_eq!(w.says_with(&ANN, now, &change, vec![at(3, 2), at(1, 1), at(2, 1), shown(&[7; 32], START + 4 * MINUTE, None)]), "accepted");
    assert_eq!(w.task(&id).next, 2);
    // No more in this hour, and none for an older state
    assert_eq!([w.says_with(&ANN, now, &change, vec![at(5, 9)]), w.says_with(&ANN, now, &change, vec![at(5, 8)])], ["accepted", "shown"]);
    assert_eq!(w.task(&id).next, 2);
    assert_eq!(w.says_with(&BOB, START + 3 * HOUR, &change, vec![at(61, 10)]), "accepted");

    // It counts from when it was shown, and is too late to act by when it came to be
    let o = opening(1);
    assert_eq!([w.says(&ANN, now, &act(&id, 0, "1", &o)), w.says(&BOB, now + 10 * MINUTE, &act(&id, 1, "1", &o))], ["accepted", "accepted"]);
    assert_eq!([w.says(&ANN, START + 3 * HOUR + MINUTE, &act(&id, 2, "1", &o)), w.says(&ANN, now, &act(&id, 3, "1", &o))], ["time", "slot"]);
    assert_eq!([w.says(&OWNER, START + 4 * HOUR, &Entry::Question { task: id, n: 2, seat: 0 }), w.says(&OWNER, START + 5 * HOUR, &Entry::Question { task: id, n: 2, seat: 0 })], ["time", "accepted"]);

    let other = w.begin(&hourly(&[ANN], "null"));
    assert_eq!(w.says_with(&ANN, now, &Entry::Change { task: other }, vec![at(1, 1)]), "slot");
}

#[test]
fn bytes_that_are_no_entry_stay_refused() {
    for bytes in [&[][..], &[0x80], &[0x81, 0x63, b'e', b'n', b'd'], &[0xff]] {
        assert!(Entry::decode(bytes).is_none());
    }
    let end = Entry::End { task: NONE }.encode();
    assert!((0..end.len()).all(|n| Entry::decode(&end[..n]).is_none()));
}
