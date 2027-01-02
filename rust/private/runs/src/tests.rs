//! What the proofs don't say: numbers of the documents, and that what should be allowed is.
use crate::readers::{may_follow, meets, no_weaker, readers, seal_for, under, within, Minimum, Seen};
use crate::shape::{offered, on_offer, provider_cap, providers, shape, Offer, Shape, Withstand};
use crate::{counts, valid, Class, Few, Id, Keepers, Mode, Runs, When};

fn id(n: u128) -> Id { Id { high: 0, low: n } }
fn few(all: &[u128]) -> Few {
    let mut ids = [id(0); 4];
    for (i, n) in all.iter().enumerate() { ids[i] = id(*n) }
    Few { ids, len: all.len() }
}
fn trusted(all: &[u128]) -> Runs { Runs::Trusted { seats: few(all) } }
fn named(all: &[u128]) -> Runs { Runs::Named { seats: few(all), redos: 1 } }
fn drawn(c: u32, d: u32, class: Class, redos: u32) -> Runs {
    Runs::Drawn { shape: Shape { n: 2 * c + 1 + d, c, d, k: c + 1 }, class, when: When::Next, redos }
}

#[test]
fn shapes_of_the_documents() {
    let of = |c, d| shape(Withstand { colluders: c, dropouts: d }).map(|s| (s.n, s.k, provider_cap(s.k), providers(s)));
    assert_eq!(of(13, 4), Some((31, 14, 6, Some(6))));
    assert_eq!(of(10, 0), Some((21, 11, 5, Some(5))));
    assert_eq!(of(1, 0), Some((3, 2, 0, None)));
    assert_eq!(of(15, 0).map(|s| s.0), Some(31));
    assert!([of(0, 3), of(15, 1), of(16, 0), of(1, 29), of(u32::MAX, 0), of(1, u32::MAX)].iter().all(Option::is_none));
}
#[test]
fn what_a_domain_offers() {
    let all = [Offer { colluders: 5, dropouts: 2, redos: 1 }, Offer { colluders: 13, dropouts: 4, redos: 2 }];
    let of = |colluders, dropouts| offered(&all, &Withstand { colluders, dropouts });
    assert_eq!([of(0, 0), of(5, 2), of(6, 0), of(5, 3), of(13, 4), of(14, 0), of(1, 5)], [Some(0), Some(0), Some(1), Some(1), Some(1), None, None]);
    assert_eq!(offered(&[], &Withstand { colluders: 0, dropouts: 0 }), None);
    let has = |c, d, redos| on_offer(&all, &Shape { n: 2 * c + 1 + d, c, d, k: c + 1 }, redos);
    assert!(has(5, 2, 1) && has(13, 4, 2));
    // Nothing between two of them, and no other number of tries
    for (c, d, redos) in [(5, 2, 2), (13, 4, 1), (5, 4, 1), (13, 2, 2), (6, 2, 1)] { assert!(!has(c, d, redos)) }
}
#[test]
fn what_can_be() {
    for r in [trusted(&[1]), trusted(&[1, 2, 3, 4]), named(&[1, 2, 3]), drawn(13, 4, Class::Short, 7), Runs::Own, Runs::Strict { keepers: Keepers { epoch: id(1), f: 4 } }] { assert!(valid(&r)) }
    for r in [
        trusted(&[]), trusted(&[1, 2, 1]), named(&[1, 2]), named(&[1, 2, 3, 4]), named(&[1, 2, 2]), drawn(1, 0, Class::Short, 0), drawn(13, 5, Class::Short, 0), drawn(13, 4, Class::Short, 8),
        Runs::Task { keepers: Keepers { epoch: id(1), f: 0 } }, Runs::Task { keepers: Keepers { epoch: id(1), f: 5 } }, Runs::Trusted { seats: Few { ids: [id(1), id(2), id(3), id(4)], len: 5 } },
        Runs::Drawn { shape: Shape { n: 31, c: 13, d: 4, k: 13 }, class: Class::Short, when: When::Next, redos: 0 },
    ] { assert!(!valid(&r) && !under(&r, &r)) }
}
#[test]
fn who_can_read() {
    let yes = [
        (trusted(&[1]), trusted(&[2, 1])), (named(&[1, 2, 3]), named(&[3, 1, 2])), (named(&[1, 2, 3]), trusted(&[1, 2])), (Runs::Own, trusted(&[9])),
        (drawn(13, 4, Class::Steady, 1), drawn(13, 4, Class::Steady, 2)), (drawn(13, 0, Class::Short, 0), drawn(13, 4, Class::Short, 0)),
    ];
    for (a, b) in yes { assert!(under(&a, &b) && !under(&b, &a) || under(&a, &b) && matches!(a, Runs::Named { .. }) && matches!(b, Runs::Named { .. })) }
    let neither = [
        (trusted(&[1]), trusted(&[2])), (named(&[1, 2, 3]), named(&[1, 2, 4])), (named(&[1, 2, 3]), trusted(&[1])), (named(&[1, 2, 3]), drawn(13, 4, Class::Short, 0)),
        (drawn(13, 4, Class::Short, 0), drawn(13, 4, Class::Steady, 0)), (drawn(10, 0, Class::Short, 0), drawn(13, 4, Class::Short, 0)),
        (Runs::Strict { keepers: Keepers { epoch: id(1), f: 2 } }, Runs::Strict { keepers: Keepers { epoch: id(2), f: 2 } }),
    ];
    for (a, b) in neither { assert!(!under(&a, &b) && !under(&b, &a)) }
    // 11 of 25 read more easily than 11 of 21
    assert!(!no_weaker(&readers(&drawn(10, 4, Class::Short, 0)), &readers(&drawn(10, 0, Class::Short, 0))));
}
#[test]
fn what_goes_on() {
    let asked = drawn(13, 4, Class::Short, 2);
    assert!(may_follow(&asked, &asked) && may_follow(&asked, &drawn(13, 4, Class::Short, 1)));
    for to in [drawn(13, 4, Class::Short, 3), drawn(13, 3, Class::Short, 2), drawn(12, 4, Class::Short, 2), drawn(13, 4, Class::Steady, 2), trusted(&[1]), named(&[1, 2, 3])] { assert!(!may_follow(&asked, &to)) }
}
#[test]
fn a_floor() {
    let floor = [Runs::Own, trusted(&[1, 2])];
    assert!(within(&floor, &trusted(&[2])) && !within(&floor, &trusted(&[3])) && !within(&[], &Runs::Own));
    assert_eq!(seal_for(&floor, &Runs::Own, id(7)).map(|s| s.request().low), Some(7));
    assert!(seal_for(&floor, &trusted(&[1, 3]), id(7)).is_none());
}
#[test]
fn minimums() {
    let min = Minimum { trusted: false, split: true, keyed: true, strict: true, c: 5, risk5: 100, named: true, providers: 6 };
    let seen = Seen { risk5: 100, providers: 6 };
    assert!(meets(&min, &drawn(13, 4, Class::Short, 0), &seen) && meets(&min, &Runs::Own, &seen));
    for r in [trusted(&[1]), named(&[1, 2, 3]), drawn(4, 0, Class::Short, 0), Runs::Strict { keepers: Keepers { epoch: id(1), f: 4 } }] { assert!(!meets(&min, &r, &seen)) }
    for seen in [Seen { risk5: 101, ..seen }, Seen { providers: 5, ..seen }] { assert!(!meets(&min, &drawn(13, 4, Class::Short, 0), &seen)) }
    let low = Minimum { c: 1, providers: 3, ..min };
    assert!(meets(&low, &named(&[1, 2, 3]), &Seen { providers: 3, ..seen }) && !meets(&Minimum { named: false, ..low }, &named(&[1, 2, 3]), &seen));
}
#[test]
fn claims() {
    assert!(counts(&trusted(&[1]), Mode::Trusted) && counts(&named(&[1, 2, 3]), Mode::Split) && counts(&Runs::Own, Mode::Keyed));
    assert!(!counts(&named(&[1, 2, 3]), Mode::Trusted) && !counts(&Runs::Own, Mode::Strict));
}

#[cfg(feature = "form")]
mod form {
    use crate::form::{read, Place};
    use alloc::{format, string::String};

    fn id(c: char) -> String { format!("\"{}\"", String::from(c).repeat(64)) }
    fn split(group: &str, owners: &str, redos: u32, scheme: &str) -> String {
        format!("{{\"group\":{group},\"mode\":\"split\",\"opens\":[{{\"name\":\"sum\",\"to\":\"reply\"}}],\"owners\":[{owners}],\"redos\":{redos},\"scheme\":\"{scheme}\"}}")
    }
    fn group(n: u32, when: &str) -> String { format!("{{\"drawn\":{{\"c\":13,\"class\":\"short\",\"d\":4,\"n\":{n},\"when\":\"{when}\"}}}}") }
    fn takes(text: &str, place: Place) -> bool { read(text.as_bytes(), place).is_some() }

    #[test]
    fn each_form() {
        let (a, b, c) = (id('a'), id('b'), id('c'));
        let (request, task) = (format!("{{\"executor\":{a},\"mode\":\"trusted\"}}"), format!("{{\"executor\":{a},\"mode\":\"trusted\",\"standby\":[{b}]}}"));
        assert!(takes(&request, Place::Request) && !takes(&request, Place::Task) && takes(&task, Place::Task) && !takes(&task, Place::Request));
        let three = format!("{{\"named\":[{a},{b},{c}]}}");
        for good in [
            split(&three, &a, 7, "rep3-v1"), split(&group(31, "now"), &a, 0, "gr32-v1"), split(&group(31, "next"), &format!("{a},{b}"), 0, "gr32-v1"),
            String::from("{\"key\":\"own\",\"mode\":\"keyed\",\"scheme\":\"bgv-b12\"}"), format!("{{\"key\":{{\"task\":{{\"epoch\":{a},\"f\":2}}}},\"mode\":\"keyed\",\"scheme\":\"bgv-b12\"}}"),
            format!("{{\"epoch\":{a},\"f\":1,\"mode\":\"strict\"}}"),
        ] {
            assert!(takes(&good, Place::Request) && takes(&good, Place::Task), "{good}");
            for cut in 0..good.len() { assert!(!takes(&good[..cut], Place::Request)) }
            assert!(!takes(&format!("{good} "), Place::Request));
        }
        for bad in [
            split(&three, &a, 8, "rep3-v1"), split(&three, &a, 0, "gr32-v1"), split(&three, "", 0, "rep3-v1"), split(&three, &format!("{a},{a}"), 0, "rep3-v1"),
            split(&format!("{{\"named\":[{a},{b}]}}"), &a, 0, "rep3-v1"), split(&format!("{{\"named\":[{a},{b},{a}]}}"), &a, 0, "rep3-v1"), split(&group(30, "now"), &a, 0, "gr32-v1"),
            split(&group(31, "now"), &format!("{a},{b}"), 0, "gr32-v1"), format!("{{\"epoch\":{a},\"f\":0,\"mode\":\"strict\"}}"), format!("{{\"epoch\":{a},\"f\":01,\"mode\":\"strict\"}}"),
            format!("{{\"epoch\":{a},\"f\":5,\"mode\":\"strict\"}}"),
        ] { assert!(!takes(&bad, Place::Request), "{bad}") }
    }
}
