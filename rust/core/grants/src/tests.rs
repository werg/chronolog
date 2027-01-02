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
