//! Each condition with the nearest case on its other side. The names in brackets are the guards of specs/tla/PowersRules.tla.
use super::*;

const ROOT: Depth = 0;
const G: Depth = 2;
const X: Depth = 4;
fn asked(place: Depth, own: Depth, given: Depth, sealed: bool) -> bool {
    is_asked(Asked { place, own, given, sealed })
}

/// (StopsAtOwn)
#[test]
fn what_a_place_decides_asks_nothing_above_it() {
    assert!(!asked(ROOT, G, G, false));
    assert!(!asked(ROOT, G, X, false));
    assert!(asked(G, G, G, false) && asked(X, G, G, false));
    // Without self-government between them it is asked
    assert!(asked(ROOT, ROOT, G, false));
}

/// (AskAbove)
#[test]
fn what_comes_from_above_goes_by_every_rule() {
    assert!(asked(ROOT, G, ROOT, false));
    assert!(asked(G, X, ROOT, false) && asked(G, X, G, false));
}

#[test]
fn a_seal_is_always_asked() {
    assert!(asked(ROOT, G, G, true) && asked(G, X, X, true));
}

/// (AboveStrict)
#[test]
fn nobody_stands_above_their_own_place() {
    assert!(meets(Way::Above, G, ROOT, true, false, false));
    assert!(!meets(Way::Above, G, G, true, false, false));
    assert!(!meets(Way::Above, G, X, true, false, false));
    assert!(!meets(Way::Above, G, ROOT, false, true, true));
}

#[test]
fn each_way_is_met_by_its_own_kind() {
    assert!(meets(Way::Here, G, G, false, false, false) && meets(Way::Here, G, X, false, false, false));
    assert!(!meets(Way::Here, G, ROOT, true, true, true));
    assert!(meets(Way::Agree, G, X, false, true, false) && !meets(Way::Agree, G, ROOT, true, false, true));
    assert!(meets(Way::Named, ROOT, G, false, false, true) && !meets(Way::Named, ROOT, G, true, true, false));
}

#[test]
fn who_governs_above_leaves_above_out() {
    assert!(may_write(G, G, true, false) && may_write(G, ROOT, false, false) && may_write(ROOT, ROOT, false, false));
    assert!(!may_write(G, G, false, false));
    // A seal has no ways to leave it out of
    assert!(may_write(G, G, false, true));
}

/// (FixedHolds)
#[test]
fn what_holds_fast_is_ended_from_above_alone() {
    assert!(holds_fast(true, false) && holds_fast(false, true) && !holds_fast(false, false));
    assert!(may_end(G, G, false) && may_end(G, ROOT, true));
    assert!(!may_end(G, G, true) && !may_end(ROOT, ROOT, true));
}

#[test]
fn a_voice_by_a_word_is_given_in_the_same_place() {
    assert!(has_voice(G, G) && has_voice(G, X) && !has_voice(G, ROOT));
}

/// (RootKeeps, NoLockVeto)
#[test]
fn only_who_governs_all_may_not_become_too_few() {
    assert!(must_keep_enough(ROOT, true));
    assert!(!must_keep_enough(G, true) && !must_keep_enough(ROOT, false));
}

/// Whether `yes` are enough, as `deciding.ts` counts them.
fn enough(need: u64, of: u64, yes: u64, among: u64) -> bool {
    if of == 0 { yes >= need } else { yes as u128 * of as u128 > need as u128 * among as u128 }
}

#[test]
fn the_fewest_are_enough_and_one_less_is_not() {
    for (need, of) in [(1, 2), (2, 3), (1, 3), (999, 1000)] {
        for among in 1..50 {
            let n = fewest(need, of, among);
            assert!(n <= among && enough(need, of, n, among) && !enough(need, of, n - 1, among), "{need}/{of} of {among}");
        }
    }
    assert!(enough(2, 0, 2, 9) && !enough(2, 0, 1, 9) && fewest(2, 0, 9) == 2);
    // Half is no majority, and no product overflows
    assert!(!enough(1, 2, 2, 4) && !enough(u64::MAX - 1, u64::MAX, u64::MAX - 1, u64::MAX) && enough(1, u64::MAX, u64::MAX, u64::MAX));
}

// Lines. The names in brackets are the guards of specs/tla/PowersModel.tla.

fn link(until: i64, lends: u8, governs: bool, tied: bool) -> Link {
    Link { until, lends, governs, tied }
}
/// Every link, and every line that links make from a given power at `G` or `/`, out of a few numbers.
fn some_links() -> Vec<Link> {
    let mut all = Vec::new();
    for until in [5, 9] {
        for lends in [0, 1, ANY] {
            for (governs, tied) in [(true, false), (false, false), (true, true), (false, true)] {
                all.push(link(until, lends, governs, tied))
            }
        }
    }
    all
}
fn some_lines() -> Vec<Line> {
    let mut all: Vec<Line> = some_links().into_iter().flat_map(|l| [given(ROOT, l), given(G, l)]).collect();
    for from in [0, all.len()] {
        let more: Vec<Line> = all[from..].iter().flat_map(|line| some_links().into_iter().filter_map(|l| lent(*line, l))).collect();
        all.extend(more)
    }
    all.sort_by_key(|l| (l.first, l.until, l.left, l.loans, l.governs, l.tied));
    all.dedup();
    all
}

/// (HereByHead, TiedByLine, LendsCounts)
#[test]
fn a_loan_has_the_least_of_its_links() {
    for l in some_lines() {
        for k in some_links() {
            let Some(m) = lent(l, k) else {
                assert_eq!(l.left, 0);
                continue;
            };
            assert!(m.until <= l.until && m.until <= k.until && m.left < l.left && m.left <= k.lends && m.loans == l.loans + 1);
            assert_eq!((m.first, m.governs, m.tied), (l.first, l.governs && k.governs, l.tied || k.tied));
        }
    }
}

#[test]
fn a_line_has_eight_loans_at_most() {
    let open = link(9, u8::MAX, true, false);
    let (mut line, mut loans) = (given(ROOT, open), 0);
    while let Some(next) = lent(line, open) {
        line = next;
        loans += 1
    }
    assert_eq!((loans, line.loans, line.left), (8, 8, 0));
    assert!(lent(given(ROOT, link(9, 0, true, false)), open).is_none());
}

/// (LentStaysLent, LendsStay, DecidesAsks, TiedNoDevice)
#[test]
fn what_a_line_lets_do_besides_its_word() {
    let (open, shut, tied) = (link(9, ANY, true, false), link(9, 0, true, false), link(9, ANY, true, true));
    let mine = given(G, open);
    let (loan, by_tied) = (lent(mine, open).unwrap(), lent(mine, tied).unwrap());
    assert!(may_give(mine) && may_lend(mine) && may_decide(mine) && may_make_device(mine));
    assert!(!may_give(loan) && may_lend(loan) && may_decide(loan) && may_make_device(loan));
    assert!(!may_give(by_tied) && may_lend(by_tied) && !may_decide(by_tied) && !may_make_device(by_tied));
    let kept = given(G, shut);
    assert!(!may_give(kept) && !may_lend(kept) && may_decide(kept) && !may_make_device(kept));
    assert!(lives(mine, 9) && !lives(mine, 10));
}

/// (LoanLeavesNothing)
#[test]
fn what_somebody_has_as_a_tied_guest_stays_with_nobody() {
    let guests = given(G, link(9, ANY, true, true));
    assert!(guests.tied && lent(guests, link(9, ANY, true, false)).unwrap().tied);
    assert!(!may_give(guests) && may_lend(guests) && !may_decide(guests) && !may_make_device(guests));
}

#[test]
fn a_program_says_how_far_its_word_is_lent() {
    let open = link(9, ANY, false, false);
    let mine = given(G, open);
    let once = lent(mine, open).unwrap();
    let twice = lent(once, open).unwrap();
    assert!([mine, once, twice].iter().all(|l| carries(Lend::Any, *l, false, true)));
    assert_eq!([mine, once, twice].map(|l| carries(Lend::Once, l, false, true)), [true, true, false]);
    assert_eq!([mine, once, twice].map(|l| carries(Lend::Never, l, true, false)), [true, false, false]);
    assert!(!carries(Lend::Never, mine, false, false) && !carries(Lend::Never, mine, true, true));
}

/// Dropping a line for one that is at least as good loses nothing, now or after any loan on it.
#[test]
fn what_is_at_least_as_good_stays_so() {
    let lines = some_lines();
    for a in &lines {
        for b in lines.iter().filter(|b| at_least(*a, **b)) {
            for (word, was) in [(may_lend(*a), may_lend(*b)), (may_give(*a), may_give(*b)), (may_decide(*a), may_decide(*b)), (may_make_device(*a), may_make_device(*b)), (lives(*a, 9), lives(*b, 9))] {
                assert!(word || !was);
            }
            for lend in [Lend::Any, Lend::Once, Lend::Never] {
                assert!(carries(lend, *a, true, false) || !carries(lend, *b, true, false));
            }
            for way in [Way::Here, Way::Above] {
                assert!(meets(way, G, a.first, a.governs, false, false) || !meets(way, G, b.first, b.governs, false, false));
            }
            for k in some_links() {
                if let Some(on) = lent(*b, k) {
                    assert!(at_least(lent(*a, k).unwrap(), on));
                }
            }
        }
    }
    assert!(!at_least(given(ROOT, link(9, ANY, true, false)), given(G, link(5, 0, false, false))));
}

/// (JoinedByPlace)
#[test]
fn who_joined_further_down_is_not_among_those_here() {
    assert!(is_among_joined(ROOT, G) && is_among_joined(G, G) && !is_among_joined(G, ROOT));
}

/// (HolderOnly)
#[test]
fn any_of_four_ends_a_power() {
    assert!(!may_end_power(false, false, false, false));
    assert!(may_end_power(true, false, false, false) && may_end_power(false, true, false, false) && may_end_power(false, false, true, false) && may_end_power(false, false, false, true));
}

#[test]
fn what_an_agent_was_given_rests_without_its_person_or_a_key() {
    assert!(!rests(true, Some(ROOT), G) && !rests(true, Some(G), G));
    assert!(rests(true, Some(X), G) && rests(true, None, G) && rests(false, Some(ROOT), G));
}

const EACH_MINUTE: Limit = Limit { n: 3, per: 60_000 };
const IN_ALL: Limit = Limit { n: 100, per: 0 };
const NOTHING: Count = Count { period: 0, used: 0 };

#[test]
fn a_use_needs_room_in_every_limit_and_takes_from_all_or_none() {
    let limits = [EACH_MINUTE, IN_ALL];
    let mut counts = [NOTHING, NOTHING];
    assert!(take_all(&limits, &mut counts, &[1, 60], 61_000));
    assert_eq!(counts, [Count { period: 1, used: 1 }, Count { period: 0, used: 60 }]);
    let before = counts;
    assert!(!take_all(&limits, &mut counts, &[1, 41], 61_000));
    assert_eq!(counts, before);
    assert!(take_all(&limits, &mut counts, &[1, 40], 61_000));
    assert!(take_all(&limits, &mut counts, &[1, 0], 61_000));
    assert!(!take_all(&limits, &mut counts, &[1, 0], 61_000));
    assert!(!take_all(&limits, &mut counts, &[2], 61_000));
}

#[test]
fn a_later_period_starts_at_nothing_and_an_earlier_date_gets_none_of_its_own() {
    let mut counts = [NOTHING];
    for _ in 0..3 {
        assert!(take_all(&[EACH_MINUTE], &mut counts, &[1], 125_000));
    }
    assert!(!take_all(&[EACH_MINUTE], &mut counts, &[1], 125_000));
    assert!(!take_all(&[EACH_MINUTE], &mut counts, &[1], 5_000));
    assert!(take_all(&[EACH_MINUTE], &mut counts, &[1], 180_000));
    assert_eq!(counts, [Count { period: 3, used: 1 }]);
}

#[test]
fn no_numbers_are_too_large() {
    let all = Limit { n: u64::MAX, per: 0 };
    let mut counts = [Count { period: 0, used: u64::MAX - 1 }];
    assert!(!take_all(&[all], &mut counts, &[2], u64::MAX));
    assert!(take_all(&[all], &mut counts, &[1], u64::MAX));
    assert!(!has_room(Limit { n: 3, per: 0 }, Count { period: 0, used: 5 }, 0));
}

#[test]
fn what_was_tried_stays_with_a_period_and_amounts_come_back() {
    assert!(stays(60_000, false, false));
    assert!(!stays(0, false, false));
    assert!(!stays(60_000, true, false));
    assert!(stays(0, true, true));
}
