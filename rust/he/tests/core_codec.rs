//! One spelling for each value and each record (docs/HOMOMORPHIC.md §11.1).

use chronolog_he::ceremony::ek_from_seed;
use chronolog_he::codec::*;
use chronolog_he::HeError;
use core::fmt::Debug;

const NO: HeError = HeError::NotCanonical;

fn cas() -> String {
    format!("cas:sha256-{}", "0a".repeat(32))
}

/// Comes back as it was, and with a field more, a field less, another version or a byte after it does not.
fn there_and_back<R: Record + PartialEq + Debug>(r: R) {
    let bytes = r.encode();
    assert_eq!(R::decode(&bytes).as_ref(), Ok(&r));
    assert!(R::decode(&[&bytes[..], &[0]].concat()).is_err());
    assert!(R::decode(&bytes[..bytes.len() - 1]).is_err());
    let Ok(Val::Map(fields)) = decode(&bytes) else { panic!("a record is a map") };
    for i in 0..fields.len() {
        let mut less = fields.clone();
        less.remove(i);
        assert_eq!(R::decode(&encode(&Val::Map(less))), Err(NO));
        let mut other = fields.clone();
        other[i].1 = Val::Bool(true);
        assert_eq!(R::decode(&encode(&Val::Map(other))), Err(NO));
    }
    let mut more = fields.clone();
    more.push(("zz".into(), Val::Null));
    assert_eq!(R::decode(&encode(&Val::Map(more))), Err(NO));
    if let Some(v) = fields.iter().position(|(k, _)| k == "v") {
        let mut next = fields.clone();
        next[v].1 = 2u8.into();
        assert_eq!(R::decode(&encode(&Val::Map(next))), Err(NO));
    }
}

#[test]
fn values_are_written_as_chronolog_writes_them() {
    let v = map(vec![("bb", Val::Null), ("b", 24u8.into()), ("a", (-1i32).into()), ("aaa", vec![Val::Bool(true), "x".into(), vec![1u8, 2].into()].into())]);
    let bytes = encode(&v);
    assert_eq!(bytes, [0xa4, 0x61, b'a', 0x20, 0x61, b'b', 0x18, 24, 0x62, b'b', b'b', 0xf6, 0x63, b'a', b'a', b'a', 0x83, 0xf5, 0x61, b'x', 0x42, 1, 2]);
    assert_eq!(encode(&decode(&bytes).unwrap()), bytes);
    for (n, want) in [
        (23u64, &[23][..]),
        (255, &[0x18, 255]),
        (256, &[0x19, 1, 0]),
        (65_536, &[0x1a, 0, 1, 0, 0]),
        (1 << 32, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        (u64::MAX, &[0x1b, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        assert_eq!(encode(&n.into()), want);
        assert_eq!(decode(want).unwrap().uint(), Ok(n));
    }
    assert_eq!(decode(&encode(&i64::MIN.into())).unwrap().int(), Ok(i64::MIN));
}

#[test]
fn every_other_spelling_is_refused() {
    let bad: &[&[u8]] = &[
        &[],
        &[0x18, 23],                                       // a head longer than it must be
        &[0x19, 0, 255],
        &[0x5f, 0x41, 1, 0xff],                            // no stated length
        &[0x42, 1],                                        // cut off
        &[0x9a, 0xff, 0xff, 0xff, 0xff],                   // says more than there is
        &[0xbb, 255, 255, 255, 255, 255, 255, 255, 255],
        &[0xa2, 0x61, b'b', 0, 0x61, b'a', 0],             // keys out of order
        &[0xa2, 0x61, b'a', 0, 0x61, b'a', 0],             // twice
        &[0xa2, 0x62, b'a', b'a', 0, 0x61, b'b', 0],       // a longer key first
        &[0xa1, 0x41, 1, 0],                               // a key that is no text
        &[0x61, 0xff],                                     // no UTF-8
        &[0xf7],
        &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],             // a float
        &[0xf8, 32],
        &[0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0],          // a bignum
        &[0, 0],
    ];
    for b in bad {
        assert_eq!(decode(b), Err(NO), "{b:x?}");
    }
    let mut deep = vec![0x81; 100];
    deep.push(0);
    assert_eq!(decode(&deep), Err(NO));
}

fn scope() -> Scope {
    Scope { domain: [1; 32], topic: "ledger".into(), program: [2; 32] }
}

#[test]
fn records_have_one_spelling() {
    let d = [3; 32];
    there_and_back(scope());
    there_and_back(HeDeal { epoch: 1, seat: 2, deal: 3, commits: vec![(0, d), (714, d)], boxes: vec![(0, vec![1; 1152]), (12, vec![2; 1184])] });
    there_and_back(HeCheck { epoch: 1, seat: 2, seen: d });
    there_and_back(HeComplain { epoch: 1, seat: 2, dealer: 12, deal: 1 });
    there_and_back(HeOpen { epoch: 1, dealer: 0, deal: 1, to: 12, coins: d, bx: vec![3; 1152] });
    there_and_back(HePass { epoch: 1, seat: 2, dealer: 12, on: PassOn::Ranks(vec![0, 714]) });
    there_and_back(HePass { epoch: 1, seat: 2, dealer: 12, on: PassOn::Box { deal: 1, to: 0 } });
    there_and_back(HeLack { epoch: 1, seat: 2, ranks: vec![0, 714] });
    there_and_back(HeHand { epoch: 1, seat: 2, to: 3, ranks: vec![0, 2], bx: vec![3; 1184] });
    there_and_back(LabelRequest { eid: d, scope: scope(), label: vec![1], cond: Condition::Row { topic: "t".into(), path: vec![], digest: d } });
    there_and_back(LabelRequest { eid: d, scope: scope(), label: vec![1; 64], cond: Condition::Final { domain: d, at: u64::MAX } });
    for kind in SEEN_KINDS {
        there_and_back(HeSeen { seat: 1, kind: kind.into(), domain: "team".into(), topic: "team/votes".into(), path: vec![0x80], row: vec![1] });
    }
    for kind in SUBSET_KINDS {
        there_and_back(HeSubsetMsg { kind: kind.into(), reference: d, seat: 2, items: vec![(3, d)], content: cas() });
    }
    for kind in CONFIRM_KINDS {
        there_and_back(HeConfirm { kind: kind.into(), reference: d, seat: 1, digest: d, content: cas() });
    }
    there_and_back(HeDayRoot { epoch: 1, seat: 2, domain: d, window_ms: 10_000, day: 20_000, root: d });
    there_and_back(HeWant { domain: d, window_ms: 1, day: 9, window: 86_399_999 });
    there_and_back(HeReveal { seat: 2, labels: vec![([1; 32], vec![(3, d)]), ([2; 32], vec![(0, d), (3, d)])] });
    let kem = LkemCt { lid: d, c1: vec![0; 3328], c0: vec![0; 832] };
    there_and_back(kem.clone());
    there_and_back(HeUnseal { kems: vec![kem.clone(); 8] });
    there_and_back(WindowOpen { day: 1, window: 2, seeds: vec![d; 21] });
    there_and_back(SealedPayload { day: 1, window: 2, kem, body: vec![1, 2, 3] });
}

#[test]
fn an_epoch_has_a_committee_with_keys() {
    let ek = ek_from_seed(&[1; 64]);
    let epoch = |ids: &[u8], f| HeEpoch {
        number: 1,
        eid: [1; 32],
        f,
        seats: ids.iter().map(|i| Seat { id: [*i; 32], ek }).collect(),
        start_day: 20_000,
        days: 30,
        tail_days: 7,
        begins_ms: 20_000 * 86_400_000,
        turn_ms: 60_000,
    };
    there_and_back(epoch(&[1, 2, 3, 4], 1));
    let refused = |e: HeEpoch| assert_eq!(HeEpoch::decode(&e.encode()), Err(NO));
    refused(epoch(&[1, 2, 4, 3], 1));
    refused(epoch(&[1, 2, 3, 3], 1));
    refused(epoch(&[1, 2, 3, 4], 2));
    refused(epoch(&[1, 2, 3], 1));
    refused(HeEpoch { days: 0, ..epoch(&[1, 2, 3, 4], 1) });
    refused(HeEpoch { begins_ms: 20_000 * 86_400_000 + 1, ..epoch(&[1, 2, 3, 4], 1) });
    refused(HeEpoch { turn_ms: 59_999, ..epoch(&[1, 2, 3, 4], 1) });

    let windows = |of: &[(&str, u32)]| of.iter().map(|(d, ms)| Windows { domain: (*d).into(), window_ms: *ms }).collect::<Vec<_>>();
    let config = HeConfig {
        epochs: vec![epoch(&[1, 2, 3, 4], 1), HeEpoch { number: 5, start_day: 20_030, ..epoch(&[5, 6, 7, 8], 1) }],
        windows: windows(&[("team", 60_000), ("shop", 10_000)]),
    };
    there_and_back(config.clone());
    there_and_back(HeConfig { epochs: vec![], windows: vec![] });
    let refused_config = |f: &dyn Fn(&mut HeConfig)| {
        let mut c = config.clone();
        f(&mut c);
        assert_eq!(HeConfig::decode(&c.encode()), Err(NO));
    };
    refused_config(&|c| c.epochs[1].number = 1);
    refused_config(&|c| c.epochs[1].start_day = 20_029);
    refused_config(&|c| c.windows[1].domain = "team".into());
    refused_config(&|c| c.windows[0].window_ms = 7);
    refused_config(&|c| c.windows[0].window_ms = 0);

    let mut bad = epoch(&[1, 2, 3, 4], 1);
    bad.seats[2].ek[..2].fill(0xff);
    refused(bad);
}

#[test]
fn values_out_of_range_are_refused() {
    let d = [3; 32];
    let deal = |commits: Vec<u32>, boxes: Vec<(u8, usize)>| {
        let boxes = boxes.into_iter().map(|(to, len)| (to, vec![0; len])).collect();
        HeDeal::decode(&HeDeal { epoch: 1, seat: 0, deal: 0, commits: commits.into_iter().map(|r| (r, d)).collect(), boxes }.encode())
    };
    assert!(deal(vec![1, 2], vec![(1, 1152), (2, 1152)]).is_ok());
    let one = vec![(1, 1152)];
    for bad in [
        deal(vec![2, 1], one.clone()),
        deal(vec![1, 1], one.clone()),
        deal(vec![715], one.clone()),
        deal(vec![], one),
        deal(vec![1], vec![]),
        deal(vec![1], vec![(1, 1120)]),
        deal(vec![1], vec![(2, 1152), (1, 1152)]),
        deal(vec![1], vec![(13, 1152)]),
    ] {
        assert_eq!(bad, Err(NO));
    }
    let label = |label: Vec<u8>| LabelRequest::decode(&LabelRequest { eid: d, scope: scope(), label, cond: Condition::Final { domain: d, at: 0 } }.encode());
    assert!(label(vec![]).is_err() && label(vec![0; 65]).is_err());
    fn no<R: Record>(r: R) -> bool {
        R::decode(&r.encode()).err() == Some(NO)
    }
    let msg = |kind: &str, items, content: &str| HeSubsetMsg { kind: kind.into(), reference: d, seat: 2, items, content: content.into() };
    assert!(!no(msg("rkg1", vec![(0, d)], &cas())));
    assert!(no(msg("other", vec![(0, d)], &cas())) && no(msg("rkg1", vec![], &cas())));
    for name in ["", "cas:x", "cas:sha256-00", &cas()[1..], &cas().to_uppercase(), &format!("{}0", cas())] {
        assert!(no(msg("rkg1", vec![(0, d)], name)), "{name}");
    }
    assert!(no(HeConfirm { kind: "rkg2".into(), reference: d, seat: 1, digest: d, content: cas() }));
    assert!(no(HeLack { epoch: 1, seat: 2, ranks: vec![] }) && no(HeLack { epoch: 1, seat: 2, ranks: vec![1, 0] }) && no(HeLack { epoch: 1, seat: 2, ranks: vec![715] }));
    let pass = |on| HePass { epoch: 1, seat: 2, dealer: 1, on };
    assert!(no(pass(PassOn::Ranks(vec![]))) && no(pass(PassOn::Ranks(vec![1, 1]))) && no(pass(PassOn::Box { deal: 0, to: 13 })));
    assert!(no(HeComplain { epoch: 1, seat: 13, dealer: 0, deal: 0 }) && no(HeComplain { epoch: 1, seat: 0, dealer: 13, deal: 0 }));
    let label = |lid: u8| ([lid; 32], vec![(0, d)]);
    assert!(no(HeReveal { seat: 0, labels: vec![] }) && no(HeReveal { seat: 0, labels: vec![label(2), label(1)] }) && no(HeReveal { seat: 0, labels: vec![([1; 32], vec![])] }));
    let want = |window_ms, window| HeWant { domain: d, window_ms, day: 0, window };
    assert!(!no(want(10_000, 8639)) && no(want(10_000, 8640)) && no(want(7, 0)) && no(want(0, 0)));
    assert!(no(HeDayRoot { epoch: 1, seat: 2, domain: d, window_ms: 7, day: 0, root: d }));
    let kem = LkemCt { lid: d, c1: vec![0; 3328], c0: vec![0; 832] };
    assert!(no(HeUnseal { kems: vec![] }) && no(HeUnseal { kems: vec![kem; 9] }));
    assert!(no(WindowOpen { day: 1, window: 2, seeds: vec![d; 5] }));
}
