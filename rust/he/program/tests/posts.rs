//! Labels, windows, keys and jobs. The mutants named here are those of `specs/tla/KeyholderLabels.tla` and `KeyholderJobs.tla`.
mod common;
use chronolog_he::ceremony::*;
use chronolog_he::circuit::{Inputs, Job, JobOutput, Source};
use chronolog_he::codec::*;
use chronolog_he::lkem::{lk_encaps, lk_secret};
use chronolog_he::params::Set;
use chronolog_he::records::*;
use chronolog_he_program::entry::Entry;
use chronolog_he_program::message::answer;
use chronolog_he_program::*;
use common::*;

fn vote() -> [u8; 32] {
    domain_id(&LOG, "vote")
}
fn wanted(w: &mut World, window: u32) -> [u8; 32] {
    w.now = 100 * DAY_MS;
    // Whoever likes may want a window
    w.roots(100, HOUR as u32);
    w.signed(None, HeWant { domain: vote(), window_ms: HOUR as u32, day: 100, window }).unwrap();
    window_lid(&w.e.eid, &vote(), HOUR as u32, 100, window)
}

/// `one`, `many`: with two seats of four, one of which is honest, and not with one that says it twice.
#[test]
fn a_window_opens_with_f_plus_one_of_each_subset() {
    let mut w = World::ready(1);
    let lid = wanted(&mut w, 3);
    let row = |open: Option<[u8; 32]>| {
        let mut fields: Vec<(&str, Val)> = vec![
            ("kind", "window".into()),
            ("eid", w.e.eid.to_vec().into()),
            ("domain", vote().to_vec().into()),
            ("day", 100u8.into()),
            ("window", 3u8.into()),
            ("windowMs", HOUR.into()),
            ("endsMs", (100 * DAY_MS + 4 * HOUR).into()),
        ];
        fields.extend(open.map(|o| ("open", o.to_vec().into())));
        Some(encode(&map(fields)))
    };
    let (before, after) = (row(None), row(Some(opened_digest(&w.label_seeds(&lid)))));
    assert_eq!(w.row("label", &lid), before);
    w.reveal(0, lid).unwrap();
    assert_eq!(w.reveal(0, lid), Err(AGAIN));
    w.reveal(1, lid).unwrap();
    // Seats 0 and 1 are both in subsets 2 and 3 only
    assert_eq!(w.row("label", &lid), before);
    w.reveal(2, lid).unwrap();
    assert_eq!(w.row("label", &lid), after);
    w.reveal(3, lid).unwrap();
    assert_eq!(w.row("label", &lid), after);
}
/// `own`: of a subset speak its members.
#[test]
fn a_seed_that_is_wrong_opens_nothing_and_is_kept() {
    let mut w = World::ready(1);
    let lid = wanted(&mut w, 0);
    assert_eq!(w.post(0, HeReveal { seat: 0, labels: vec![(lid, vec![(0, [1; 32])])] }), Err(RANK));
    assert_eq!(w.post(0, HeReveal { seat: 1, labels: vec![(lid, vec![(0, [1; 32])])] }), Err(AUTHOR));
    w.post(3, HeReveal { seat: 3, labels: vec![(lid, vec![(0, [1; 32]), (1, [1; 32]), (2, [1; 32])])] }).unwrap();
    w.reveal(0, lid).unwrap();
    w.reveal(1, lid).unwrap();
    assert!(w.field("label", &lid, "open").is_none());
    w.reveal(2, lid).unwrap();
    assert_eq!(w.field("label", &lid, "open").unwrap().fixed(), Ok(opened_digest(&w.label_seeds(&lid))));
    let dissent = |seat: u8| w.row("dissent", &[&lid[..], &[seat]].concat());
    assert_eq!(dissent(3), Some(encode(&(&[1u8; 32]).into())));
    assert_eq!([dissent(0), dissent(1), dissent(2)], [None, None, None]);
}
/// `unwanted`, `windows`, `root`: only windows that somebody wants and can have sealed to, and one root for a day and a length.
#[test]
fn windows_go_by_the_roots_that_there_are() {
    let (hour, half) = (HOUR as u32, HOUR as u32 / 2);
    let mut w = World::ready(1);
    w.now = 100 * DAY_MS;
    let lid = window_lid(&w.e.eid, &vote(), hour, 100, 5);
    assert_eq!(w.reveal(0, lid), Err(UNKNOWN));
    let root = |seat, domain, window_ms, day| HeDayRoot { epoch: 5, seat, domain, window_ms, day, root: [2; 32] };
    assert_eq!(w.post(2, root(2, [0; 32], hour, 100)), Err(UNKNOWN));
    assert_eq!(w.post(2, root(2, vote(), half, 100)), Err(UNKNOWN));
    assert_eq!(w.post(2, root(2, vote(), hour, 102)), Err(EPOCH));
    w.post(2, root(2, vote(), hour, 100)).unwrap();
    assert_eq!(w.post(2, root(2, vote(), hour, 100)), Err(AGAIN));
    assert_eq!(w.root(100, hour, 2), Some(encode(&map(vec![("root", (&[2; 32]).into())]))));

    let want = |window_ms, day, window| HeWant { domain: vote(), window_ms, day, window };
    // One seat may have made its root up
    assert_eq!(w.signed(None, want(hour, 100, 5)), Err(EARLY));
    w.post(3, root(3, vote(), hour, 100)).unwrap();
    assert_eq!(w.signed(None, want(hour, 101, 5)), Err(EARLY));
    assert_eq!(w.signed(None, want(hour, 100, 24)), Err(MALFORMED));
    assert_eq!(w.signed(None, want(hour, 102, 5)), Err(EPOCH));

    // Another length from now on, for the same day too. What was sealed under the old one still opens
    w.config.windows[0].window_ms = half;
    assert_eq!(w.post(1, root(1, vote(), hour, 100)), Err(UNKNOWN));
    w.signed(None, want(hour, 100, 5)).unwrap();
    assert_eq!(w.signed(None, want(hour, 100, 5)), Err(KNOWN));
    assert_eq!(w.field("label", &lid, "windowMs"), Some(HOUR.into()));
    assert_eq!(w.signed(None, want(half, 100, 47)), Err(EARLY));
    w.roots(100, half);
    w.signed(None, want(half, 100, 47)).unwrap();
    w.config.windows.clear();
    w.signed(None, want(half, 100, 46)).unwrap();
    w.now = 103 * DAY_MS;
    assert_eq!(w.signed(None, want(hour, 100, 6)), Err(EPOCH));
}
#[test]
fn a_sealed_field_opens_or_is_known_not_to() {
    let mut w = World::ready(1);
    let lid = wanted(&mut w, 1);
    let (_, pk) = lk_secret(&lid, &w.label_seeds(&lid));
    let (good, key) = lk_encaps(&pk, &[7; 32]);
    let mut bad = good.clone();
    bad.c0[0] ^= 1;
    let both = HeUnseal { kems: vec![good.clone(), bad.clone()] };
    assert_eq!(w.signed(None, both.clone()), Err(EARLY));
    (0..3).for_each(|s| w.reveal(s, lid).unwrap());
    w.signed(None, both.clone()).unwrap();
    let row = |key: Val<'static>| Some(encode(&map(vec![("lid", lid.to_vec().into()), ("key", key)])));
    assert_eq!(w.row("open", &good.box_id()), row(key.to_vec().into()));
    assert_eq!(w.row("open", &bad.box_id()), row(Val::Null));
    assert_eq!(w.signed(None, both), Err(AGAIN));
}

fn label(w: &World) -> LabelRequest {
    LabelRequest { eid: w.e.eid, scope: w.scope(), label: b"bids".to_vec(), cond: Condition::Final { domain: [4; 32], at: 9 } }
}
#[test]
fn a_named_label_counts_once_its_key_does() {
    let mut w = World::ready(1);
    let r = label(&w);
    let (lid, row) = (r.lid(), r.encode());
    // `circle`: a topic asks for itself. And whoever copies a request has nothing of it refused
    for seat in 0..2 {
        assert_eq!(w.seen_in(seat, "label", "other", 0, &row), Err(SCOPE));
    }
    assert_eq!(w.why(&lid), None);
    w.seen(0, "label", 0, &row).unwrap();
    assert_eq!(w.seen(0, "label", 0, &row), Err(AGAIN));
    assert_eq!(w.part(0, "lk-part", lid), Err(UNKNOWN));
    w.seen(1, "label", 0, &row).unwrap();
    assert_eq!(w.seen(2, "label", 0, &row), Err(KNOWN));
    assert_eq!(w.part(0, "bgv-part", lid), Err(UNKNOWN));
    w.state.undeclared = true;
    assert_eq!(w.part(0, "lk-part", lid), Err(CONTENT));
    w.state.undeclared = false;
    w.part(0, "lk-part", lid).unwrap();
    w.part(1, "lk-part", lid).unwrap();
    assert_eq!(w.confirm(0, "lk", lid, 1), Err(EARLY));
    w.part(2, "lk-part", lid).unwrap();
    assert_eq!(w.reveal(0, lid), Err(UNKNOWN));
    w.confirm(3, "lk", lid, 2).unwrap();
    w.confirm(0, "lk", lid, 1).unwrap();
    assert_eq!(w.row("label", &lid), None);
    w.confirm(1, "lk", lid, 1).unwrap();
    let named = map(vec![("kind", "named".into()), ("eid", (&w.e.eid).into()), ("pkid", (&[1; 32]).into()), ("cas", CAS.into())]);
    assert_eq!(w.row("label", &lid), Some(encode(&named)));
    assert!(w.row("dissent", &[&lid[..], &[3]].concat()).is_some());
    (0..3).for_each(|s| w.reveal(s, lid).unwrap());
    assert!(w.field("label", &lid, "open").is_some());
}
#[test]
fn a_label_goes_on_to_the_next_epoch() {
    let mut w = World::ready(1);
    let (r, old_epoch) = (label(&w), w.e.clone());
    let (lid, row) = (r.lid(), r.encode());
    (0..2).for_each(|s| w.seen(s, "label", 0, &row).unwrap());
    w.parts("lk-part", lid);
    (0..2).for_each(|s| w.confirm(s, "lk", lid, 1).unwrap());
    w.go_on_with(epoch(6, 1, 102));
    w.make_ready();
    assert_eq!(w.seen(0, "label", 0, &row), Err(KNOWN));
    assert_eq!(w.part(0, "reseal", lid), Err(EARLY));
    // The tail of the first
    w.now = old_epoch.start_day * DAY_MS + 2 * DAY_MS;
    (0..2).for_each(|s| w.seen(s, "label", 0, &row).unwrap());
    let next = LabelRequest { eid: w.e.eid, ..r }.lid();
    assert_eq!(w.part(0, "reseal", lid), Err(EARLY));
    w.parts("lk-part", next);
    (0..2).for_each(|s| w.confirm(s, "lk", next, 1).unwrap());
    w.parts("reseal", lid);
    assert_eq!(w.seen(0, "label", 0, &row), Err(KNOWN));
    // For an epoch in its tail nothing else is asked
    let late = LabelRequest { eid: old_epoch.eid, label: b"late".to_vec(), ..label(&w) };
    (0..2).for_each(|s| w.seen(s, "label", 1, &late.encode()).unwrap());
    assert_eq!(w.why(&late.lid()).as_deref(), Some("ended"));
}

fn request(w: &World, set: Set) -> KeyRequest {
    KeyRequest { eid: w.e.eid, set, scope: w.scope(), nonce: [1; 32], dmax: 256, jobs: 2, life: DAY_MS, min_contributions: 2 }
}
fn key(w: &mut World) -> [u8; 32] {
    w.now = 100 * DAY_MS;
    let r = request(w, Set::B12);
    (0..2).for_each(|s| w.seen(s, "key", 0, &r.encode()).unwrap());
    w.parts("bgv-part", r.kid());
    (0..2).for_each(|s| w.confirm(s, "bgv", r.kid(), 1).unwrap());
    r.kid()
}
#[test]
fn keys_are_made_as_they_were_asked_for() {
    let mut w = World::ready(1);
    let kid = key(&mut w);
    let row = map(vec![("pkid", (&[1; 32]).into()), ("cas", CAS.into()), ("endsMs", (101 * DAY_MS).into())]);
    assert_eq!(w.row("key", &kid), Some(encode(&row)));
    assert_eq!(w.part(0, "rkg1", kid), Err(UNKNOWN));

    let r = request(&w, Set::B13);
    let kid = r.kid();
    (0..2).for_each(|s| w.seen(s, "key", 1, &r.encode()).unwrap());
    w.parts("bgv-part", kid);
    w.parts("rkg1", kid);
    (0..2).for_each(|s| w.confirm(s, "bgv", kid, 1).unwrap());
    // With two sums of round 1 there would be two samples with the same errors
    assert_eq!(w.part(0, "rkg2", kid), Err(EARLY));
    (0..2).for_each(|s| w.confirm(s, "rkg1", kid, 2).unwrap());
    w.parts("rkg2", kid);
    assert_eq!(w.row("key", &kid), None);
    (0..2).for_each(|s| w.confirm(s, "rlk", kid, 3).unwrap());
    assert!(w.field("key", &kid, "rlk").is_some());

    // A life longer than the epoch has
    let long = KeyRequest { life: 3 * DAY_MS + 1, ..request(&w, Set::B12) };
    (0..2).for_each(|s| w.seen(s, "key", 2, &long.encode()).unwrap());
    assert_eq!(w.why(&long.kid()).as_deref(), Some("ended"));
}

struct Asked {
    name: [u8; 32],
}
impl Asked {
    /// Each job has another path, so another name.
    fn new(w: &mut World, kid: [u8; 32], path: u8) -> Self {
        let job = Job { kid, inputs: Inputs::List(vec![vec![0x81, 1]]), circuit: vec![], outputs: vec![JobOutput { of: Source::Each, j: vec![0] }] };
        let row = job.encode();
        (0..2).for_each(|s| w.seen(s, "job", path, &row).unwrap());
        Asked { name: job_ref("t", &[0x81, path], &row) }
    }
    fn header(&self, w: &mut World, seat: u8, header: u8, coefficients: u32, included: u32) -> Result<(), No> {
        let bits = vec![(1 << included) - 1];
        w.post(seat, HeHeader { job: self.name, seat, header: [header; 32], content: CAS.into(), inputs: 3, included, bits, coefficients })
    }
    fn share(&self, w: &mut World, seat: u8, header: u8) -> Result<(), No> {
        let items = w.items(seat);
        w.post(seat, HeShare { job: self.name, seat, header: [header; 32], items, content: CAS.into() })
    }
    fn result(&self, w: &mut World, seat: u8, values: Vec<Vec<i32>>) -> Result<(), No> {
        w.post(seat, HeResult { job: self.name, seat, header: [1; 32], values })
    }
}
/// `one`, `many`, `own`, `unasked`.
#[test]
fn a_job_is_decrypted_once_it_is_taken() {
    let mut w = World::ready(1);
    let kid = key(&mut w);
    let j = Asked::new(&mut w, kid, 7);
    j.header(&mut w, 3, 2, 200, 3).unwrap();
    assert_eq!(j.header(&mut w, 3, 1, 200, 3), Err(AGAIN));
    j.header(&mut w, 0, 1, 200, 3).unwrap();
    assert_eq!(j.share(&mut w, 0, 1), Err(EARLY));
    j.header(&mut w, 1, 1, 200, 3).unwrap();
    assert_eq!(j.header(&mut w, 2, 1, 200, 3), Err(KNOWN));
    assert_eq!(j.share(&mut w, 3, 2), Err(DIFFERS));
    assert_eq!(w.post(0, HeShare { job: j.name, seat: 0, header: [1; 32], items: vec![(0, [1; 32])], content: CAS.into() }), Err(RANK));
    j.share(&mut w, 0, 1).unwrap();
    j.share(&mut w, 1, 1).unwrap();
    let values = vec![vec![65_535; 150], vec![-1; 50]];
    assert_eq!(j.result(&mut w, 0, values.clone()), Err(EARLY));
    j.share(&mut w, 2, 1).unwrap();
    assert_eq!(j.result(&mut w, 0, vec![vec![1; 199]]), Err(DIFFERS));
    j.result(&mut w, 0, values.clone()).unwrap();
    assert_eq!(w.row("result", &j.name), None);
    j.result(&mut w, 1, values.clone()).unwrap();
    let row = map(vec![
        ("kid", (&kid).into()),
        ("header", (&[1; 32]).into()),
        ("inputs", 3u8.into()),
        ("included", 3u8.into()),
        ("bits", (&[7u8]).into()),
        ("count", 200u8.into()),
    ]);
    assert_eq!(w.row("result", &j.name), Some(encode(&row)));
    let flat = Val::Array(values.concat().into_iter().map(Val::from).collect());
    assert_eq!(w.row("values", &[&j.name[..], &[0, 0]].concat()), Some(encode(&flat)));
    assert_eq!(j.result(&mut w, 2, values), Err(KNOWN));
}
/// `budget`: taken off when the header settles. Otherwise both of the first two would be decrypted.
#[test]
fn jobs_take_from_the_budget_in_the_order_of_the_log() {
    let mut w = World::ready(1);
    let kid = key(&mut w);
    let all: Vec<Asked> = (1..6).map(|path| Asked::new(&mut w, kid, path)).collect();
    let settle = |w: &mut World, j: &Asked, coefficients, included| {
        j.header(w, 0, 1, coefficients, included).unwrap();
        j.header(w, 1, 1, coefficients, included).unwrap();
        w.why(&j.name)
    };
    assert_eq!(settle(&mut w, &all[0], 200, 3), None);
    assert_eq!(settle(&mut w, &all[1], 57, 3).as_deref(), Some("budget"));
    assert_eq!(all[1].share(&mut w, 0, 1), Err(KNOWN));
    assert_eq!(settle(&mut w, &all[2], 56, 1).as_deref(), Some("few"));
    // One that does not fit leaves the key as it was
    assert_eq!(settle(&mut w, &all[3], 56, 2), None);
    assert_eq!(settle(&mut w, &all[4], 1, 2).as_deref(), Some("budget"));
}
#[test]
fn jobs_are_refused() {
    let mut w = World::ready(1);
    let kid = key(&mut w);
    let j = Asked::new(&mut w, kid, 1);
    (1..3).for_each(|s| w.post(s, HeRefuse { job: j.name, seat: s }).unwrap());
    assert_eq!(w.why(&j.name).as_deref(), Some("job"));
    let unknown = Asked::new(&mut w, [0; 32], 1);
    assert_eq!(w.why(&unknown.name).as_deref(), Some("scope"));
    let late = Asked::new(&mut w, kid, 2);
    w.now += DAY_MS;
    (0..2).for_each(|s| late.header(&mut w, s, 1, 1, 3).unwrap());
    assert_eq!(w.why(&late.name).as_deref(), Some("ended"));
    let later = Asked::new(&mut w, kid, 3);
    assert_eq!(w.why(&later.name).as_deref(), Some("ended"));
}

fn text(v: &[u8], field: &str) -> String {
    Fields::of(decode(v).unwrap()).unwrap().take(field).unwrap().text().unwrap()
}
#[test]
fn the_runner_is_answered() {
    let mut w = World::new(1);
    let (config, eid) = (w.config.encode(), w.e.eid);
    let ask = |w: &mut World, kind: &str, config: &[u8], more: Vec<(&str, Val)>| {
        let place = map(vec![("log", (&LOG).into()), ("domain", "he".into()), ("creator", (&[1; 32]).into()), ("module", (&[2; 32]).into())]);
        let mut fields = vec![("kind", kind.into()), ("config", config.into()), ("place", place)];
        fields.extend(more);
        answer(&encode(&map(fields)), &mut w.state)
    };
    let about = answer(&encode(&map(vec![("kind", "about".into())])), &mut w.state);
    assert_eq!(about, encode(&map(vec![("kind", "about".into()), ("interfaces", Val::Array(vec!["he/read/1".into(), "he/ceremony/1".into(), "he/settled/1".into()])), ("adopts", Val::Array(vec![]))])));
    assert_eq!(text(&answer(b"", &mut w.state), "code"), "message");
    assert_eq!(text(&ask(&mut w, "start", &config, vec![("genesis", (&[0xa0]).into())]), "kind"), "done");
    assert_eq!(text(&ask(&mut w, "start", &config, vec![("genesis", (&[0x80]).into())]), "code"), "genesis");

    w.deal_first(0);
    let payload = Entry::from(HeComplain { epoch: 5, seat: 1, dealer: 0, deal: 0 }).encode();
    let told = |payload: &[u8]| vec![("payload", payload.to_vec().into()), ("seal", Val::from(Vec::<u8>::new()))];
    let bound = ask(&mut w, "bound", &config, told(&payload));
    let mut bound = Fields::of(decode(&bound).unwrap()).unwrap();
    assert!(bound.take("fuel").unwrap().uint().unwrap() > 1_000);
    assert_eq!(bound.take("uses").unwrap(), Val::Array(vec![Val::Array(vec!["he".into(), "write".into()])]));
    let none = ask(&mut w, "bound", &config, told(b"?"));
    assert_eq!(Fields::of(decode(&none).unwrap()).unwrap().take("uses").unwrap(), Val::Array(vec![]));
    assert_eq!(text(&ask(&mut w, "bound", b"?", told(&payload)), "code"), "config");

    let fact = |payload: &[u8], at_ms: u64| {
        let mut f = told(payload);
        f.extend([("id", (&[5; 32]).into()), ("author", id(1).to_vec().into()), ("atMs", at_ms.into())]);
        vec![("fact", map(f))]
    };
    let now = w.now;
    let judged = |code: &str, lasts: bool| {
        let mut f = vec![("kind", "judged".into()), ("code", code.into()), ("stage", "rules".into()), ("answer", Val::from(Vec::<u8>::new()))];
        f.extend(lasts.then_some(("lasts", Val::Bool(true))));
        encode(&map(f))
    };
    assert_eq!(ask(&mut w, "run", &config, fact(&payload, now)), judged("accepted", false));
    assert_eq!(ask(&mut w, "run", &config, fact(&payload, now)), judged("again", false));
    assert_eq!(ask(&mut w, "run", &config, fact(b"?", now)), judged("malformed", true));
    // A record without its name, and under another's
    let bare = HeComplain { epoch: 5, seat: 1, dealer: 0, deal: 0 };
    assert_eq!(ask(&mut w, "run", &config, fact(&bare.encode(), now)), judged("malformed", true));
    let other = encode(&Val::Array(vec!["HeCheck".into(), bare.to_val()]));
    assert_eq!(ask(&mut w, "run", &config, fact(&other, now)), judged("malformed", true));
    let query = |table: &str| encode(&Val::Array(vec![table.into(), 5u64.to_be_bytes().to_vec().into()]));
    let read = ask(&mut w, "query", &config, vec![("interface", "he/read/1".into()), ("ask", query("epoch").into())]);
    assert_eq!(read, encode(&map(vec![("kind", "answer".into()), ("bytes", Val::from(Vec::<u8>::new()))])));
    let mut asked = |name: &str, what: Val| {
        let all = ask(&mut w, "query", &config, vec![("interface", name.into()), ("ask", encode(&what).into())]);
        Fields::of(decode(&all).unwrap()).unwrap().take("bytes").unwrap().bytes().unwrap().into_owned()
    };
    assert_eq!(asked("he/ceremony/1", 6u8.into()), encode(&Val::Null));
    let list = |of: &[u8]| Val::Array(of.iter().map(|n| (*n).into()).collect());
    let now = asked("he/ceremony/1", 5u8.into());
    let mut now = Fields::of(decode(&now).unwrap()).unwrap();
    assert_eq!(now.take("phase").unwrap(), Val::from("dealing"));
    assert_eq!((now.take("convicted").unwrap(), now.take("checked").unwrap(), now.take("next").unwrap()), (list(&[]), list(&[]), list(&[1, 0, 0, 0])));
    let slots = now.take("slots").unwrap().array().unwrap();
    assert_eq!(slots[..3], [list(&[1]), list(&[2]), list(&[3])]);
    assert_eq!(slots[3].clone().array().unwrap()[..2], [Val::from(0u8), Val::from(0u8)]);
    assert_eq!(now.take("complaints").unwrap(), Val::Array(vec![Val::Array(vec![0u8.into(), 0u8.into(), 1u8.into(), list(&[])])]));
    assert_eq!(now.take("lacks").unwrap(), list(&[]));
    assert_eq!(asked("he/settled/1", Val::Array(vec![(&[1; 32]).into(), "part".into()])), encode(&Val::Null));
    assert_eq!(asked("he/settled/1", Val::Array(vec![(&eid).into(), "confirm".into()])), encode(&Val::Array(vec![Val::Null, Val::Null, Val::Null])));
    assert_eq!(text(&ask(&mut w, "query", &config, vec![("interface", "other".into()), ("ask", query("epoch").into())]), "code"), "interface");
}
