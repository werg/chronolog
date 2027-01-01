//! How an epoch gets its seeds. Most tests here are the program's side of a rule that `specs/tla/KeyholderCeremony.tla` leaves out in one of its mutants, which is named.
mod common;
use chronolog_he::ceremony::*;
use chronolog_he::codec::*;
use chronolog_he::HeError;
use chronolog_he_program::fold::Ctx;
use chronolog_he_program::state::State;
use chronolog_he_program::*;
use common::*;

/// `few`: two checks of four would be of one honest seat and one that lies.
#[test]
fn an_epoch_is_ready_with_n_minus_f_checks() {
    for f in [1, 2] {
        let w = World::ready(f);
        let e = &w.e;
        let row = map(vec![("eid", (&e.eid).into()), ("f", f.into()), ("n", (3 * f + 1).into()), ("startDay", 100u8.into()), ("days", 2u8.into()), ("tailDays", 1u8.into())]);
        assert_eq!(w.row("epoch", &5u64.to_be_bytes()), Some(encode(&row)));
        assert_eq!((w.convicted(), w.failed()), (vec![], None));
    }
}

/// The largest committee: every row fits, and a subset of any rank is counted where it belongs.
#[test]
fn thirteen_seats_get_ready() {
    let mut w = World::ready(4);
    let lack = w.c.ranks_of(12);
    w.post(12, HeLack { epoch: 5, seat: 12, ranks: lack }).unwrap();
    w.check(12).unwrap();
}

/// `date`: a ceremony that may begin early could be over before its seats know of it.
#[test]
fn a_ceremony_begins_when_it_may_and_keeps_its_config() {
    let mut w = World::new(1);
    w.now -= 1;
    assert_eq!(w.deal(0, 0, &[3], &[]), Err(EPOCH));
    w.now += 1;
    w.deal_first(0);
    // Also one that the config does not name any more goes on as it began
    w.config.epochs.clear();
    w.deal_first(1);
    assert_eq!(w.signed(None, HeCheck { epoch: 5, seat: 1, seen: [0; 32] }), Err(AUTHOR));
    assert_eq!(w.signed(Some(id(2)), HeCheck { epoch: 5, seat: 1, seen: [0; 32] }), Err(AUTHOR));
    assert_eq!(w.signed(Some(id(2)), HeCheck { epoch: 6, seat: 2, seen: [0; 32] }), Err(EPOCH));
    w.now = 103 * DAY_MS;
    let mut late = World::new(1);
    late.now = w.now;
    assert_eq!(late.deal(0, 0, &[3], &[]), Err(EPOCH));
}

#[test]
fn an_epochs_name_follows_from_its_roster() {
    let w = World::new(1);
    let made = |config: &HeConfig| Ctx::new(LOG, "he", &config.encode()).map(|_| ());
    assert_eq!(made(&w.config), Ok(()));
    assert_eq!(Ctx::new(LOG, "elsewhere", &w.config.encode()).map(|_| ()), Err(HeError::NotCanonical));
    let mut other = w.config.clone();
    other.epochs[0].seats[1].ek = other.epochs[0].seats[2].ek;
    assert_eq!(made(&other), Err(HeError::NotCanonical));
}

/// `commit`, `own`: each subset has one dealer at a time, and its commitment stands.
#[test]
fn only_whose_turn_it_is_deals_and_only_once() {
    let mut w = World::new(1);
    assert_eq!(w.deal(0, 0, &[0], &[]), Err(TURN));
    assert_eq!(w.deal(0, 0, &[2], &[]), Err(TURN));
    assert_eq!(w.deal(0, 1, &[3], &[]), Err(TURN));
    w.deal_first(0);
    assert_eq!(w.deal(0, 1, &[3], &[]), Err(TURN));
    // A box too few, and one of another length
    let bx = vec![0; 1152];
    let deal = |boxes: Vec<(u8, Vec<u8>)>| HeDeal { epoch: 5, seat: 1, deal: 0, commits: vec![(0, [1; 32])], boxes };
    assert_eq!(w.post(1, deal(vec![(2, bx.clone())])), Err(BOX));
    assert_eq!(w.post(1, deal(vec![(0, bx.clone()), (2, bx.clone()), (3, bx.clone())])), Err(BOX));
    assert_eq!(w.post(1, deal(vec![(2, bx.clone()), (3, vec![0; 1184])])), Err(BOX));
    // What is in them only their receivers can tell
    assert_eq!(w.post(1, deal(vec![(2, bx.clone()), (3, bx)])), Ok(()));
}

/// `onepass`: one seat alone could take every turn from every dealer.
#[test]
fn f_plus_one_end_a_turn() {
    let mut w = World::new(1);
    w.pass(0, 2, &[1]).unwrap();
    assert_eq!(w.pass(0, 2, &[1]), Err(AGAIN));
    assert_eq!(w.deal(3, 0, &[1, 2], &[]), Err(TURN));
    // Of subsets whose turn is not that dealer's it says nothing
    assert_eq!(w.pass(1, 2, &[0, 2, 3]), Err(AGAIN));
    w.pass(1, 2, &[0, 1]).unwrap();
    assert_eq!(w.deal(2, 0, &[1], &[]), Err(TURN));
    w.deal(3, 0, &[1, 2], &[]).unwrap();
    assert!(w.convicted().is_empty());
    assert_eq!(w.pass(1, 2, &[4]), Err(RANK));
}

/// `unchecked`: the program opens the box itself and believes neither.
#[test]
fn an_opened_box_convicts_who_lied() {
    let mut w = World::new(1);
    w.deal(0, 0, &[3], &[3]).unwrap();
    assert_eq!(w.open(0, 0, 1), Err(BOX));
    w.complain(1, 0, 0).unwrap();
    assert_eq!(w.complain(1, 0, 0), Err(AGAIN));
    // Another box, or coins that do not make it
    let bx = w.boxes[&(0, 0, 2)].clone();
    assert_eq!(w.post(0, HeOpen { epoch: 5, dealer: 0, deal: 0, to: 1, coins: [0; 32], bx }), Err(BOX));
    w.open(0, 0, 1).unwrap();
    assert_eq!(w.convicted(), [0]);
    let row = map(vec![("dealer", 0u8.into()), ("deal", 0u8.into()), ("to", 1u8.into())]);
    assert_eq!(w.row("convicted", &[&5u64.to_be_bytes()[..], &[0]].concat()), Some(encode(&row)));
    // `ignore`: nothing of a convicted seat counts
    assert_eq!(w.pass(0, 2, &[1]), Err(AUTHOR));

    // The other way round, and then the seed is public: `public`
    let mut w = World::new(1);
    w.deal_first(0);
    w.complain(1, 0, 0).unwrap();
    w.open(0, 0, 1).unwrap();
    assert_eq!(w.convicted(), [1]);
    assert_eq!(w.check(3), Err(EARLY));
    w.seeds.clear();
    // Seat 0 had its turn and seat 1 is convicted, so the next is 2, which has its own subset still to deal too
    w.deal(2, 0, &[1, 3], &[]).unwrap();
}

/// Wrong coins, with the box that was dealt, convict the dealer: a box that nobody can open is as bad as a wrong seed.
#[test]
fn a_dealer_has_to_show_the_coins_of_its_box() {
    let mut w = World::new(1);
    w.deal_first(0);
    w.complain(1, 0, 0).unwrap();
    let bx = w.boxes[&(0, 0, 1)].clone();
    w.post(0, HeOpen { epoch: 5, dealer: 0, deal: 0, to: 1, coins: [0; 32], bx }).unwrap();
    assert_eq!(w.convicted(), [0]);
}

/// Seat 3 has the turn of two subsets and deals both at once: 0 is in both, 1 in subset 2 and 2 in subset 1.
fn two_at_once(lies: &[u32]) -> World {
    let mut w = World::new(1);
    w.pass(0, 2, &[1]).unwrap();
    w.pass(1, 2, &[1]).unwrap();
    w.deal(3, 0, &[1, 2], lies).unwrap();
    w
}
/// `standing`: judged by what still stands alone, the box below would look right and convict the honest seat 0.
#[test]
fn a_box_is_judged_as_it_was_dealt() {
    let mut w = two_at_once(&[2]);
    w.complain(0, 3, 0).unwrap();
    w.complain(1, 3, 0).unwrap();
    w.pass_box(0, 3, 0, 1).unwrap();
    w.pass_box(2, 3, 0, 1).unwrap();
    // Subset 2 is gone, and of the box of seat 0 stands subset 1
    w.open(3, 0, 0).unwrap();
    assert_eq!(w.convicted(), [3]);
}
/// `half`: all seeds of an opened box are public.
#[test]
fn all_subsets_of_a_box_are_dealt_again() {
    let mut w = two_at_once(&[]);
    w.complain(0, 3, 0).unwrap();
    w.open(3, 0, 0).unwrap();
    assert_eq!(w.convicted(), [0]);
    // Subset 1 had 2 and 3, and 0 may not: if it had been left as it was, nothing would have failed
    assert_eq!(w.failed().as_deref(), Some("dealers"));
}
/// `silence`: a dealer that is cut off is no liar.
#[test]
fn whoever_does_not_open_a_box_loses_the_deal_and_nothing_else() {
    let mut w = World::new(1);
    (0..4).for_each(|s| w.deal_first(s));
    w.complain(1, 0, 0).unwrap();
    w.pass_box(2, 0, 0, 1).unwrap();
    assert_eq!(w.pass_box(2, 0, 0, 1), Err(AGAIN));
    assert_eq!(w.check(2), Ok(()));
    w.pass_box(3, 0, 0, 1).unwrap();
    assert_eq!((w.convicted(), w.open(0, 0, 1)), (vec![], Err(BOX)));
    w.deal(1, 1, &[3], &[]).unwrap();
    // `stale`: the check of seat 2 was of the deal that is gone
    w.check(0).unwrap();
    w.check(1).unwrap();
    assert!(!w.is_ready());
    w.check(2).unwrap();
    assert!(w.is_ready());
}
/// `nobox`: a seat speaks for its own box alone.
#[test]
fn nobody_complains_of_a_box_that_was_not_theirs() {
    let mut w = World::new(1);
    w.deal_first(0);
    assert_eq!(w.complain(3, 0, 0), Err(BOX));
    assert_eq!(w.complain(0, 0, 0), Err(BOX));
    assert_eq!(w.complain(1, 0, 1), Err(BOX));
    assert_eq!(w.complain(1, 2, 0), Err(BOX));
}
/// `pending`, `late`: what is complained of is settled before the epoch is ready, and nothing is complained of after.
#[test]
fn a_complaint_holds_the_epoch_up_and_comes_before_it() {
    let mut w = World::new(1);
    w.deal(0, 0, &[3], &[3]).unwrap();
    (1..4).for_each(|s| w.deal_first(s));
    w.complain(1, 0, 0).unwrap();
    for seat in [0, 2, 3] {
        w.check(seat).unwrap();
    }
    assert!(!w.is_ready());
    w.open(0, 0, 1).unwrap();
    assert_eq!(w.convicted(), [0]);
    // A complaint against a convicted dealer waits for nobody. Of this box nothing stands any more
    assert_eq!(w.complain(2, 0, 0), Err(BOX));
    assert_eq!(w.check(2), Err(EARLY));
    w.deal(1, 1, &[3], &[]).unwrap();
    assert_eq!(w.check(0), Err(AUTHOR));
    w.check(1).unwrap();
    assert!(!w.is_ready());
    w.check(2).unwrap();
    assert!(w.is_ready());
    assert_eq!(w.complain(0, 1, 0), Err(AUTHOR));
    assert_eq!(w.complain(3, 1, 0), Err(EPOCH));
    assert_eq!(w.pass(2, 1, &[0]), Err(EPOCH));
}
#[test]
fn a_check_is_of_the_commitments_as_they_stand() {
    let mut w = World::new(1);
    (0..3).for_each(|s| w.deal_first(s));
    assert_eq!(w.check(0), Err(EARLY));
    w.check(2).unwrap();
    w.deal_first(3);
    w.check(0).unwrap();
    assert_eq!(w.check(0), Err(AGAIN));
    w.seeds.insert(3, [0; 32]);
    assert_eq!(w.check(1), Err(DIFFERS));
}
#[test]
fn an_epoch_fails_when_too_many_lied_or_nobody_is_left() {
    let mut w = World::new(1);
    w.deal(0, 0, &[3], &[3]).unwrap();
    w.deal(1, 0, &[0], &[0]).unwrap();
    w.complain(2, 0, 0).unwrap();
    w.complain(2, 1, 0).unwrap();
    w.open(0, 0, 2).unwrap();
    assert_eq!(w.failed(), None);
    w.open(1, 0, 2).unwrap();
    assert_eq!((w.convicted(), w.failed().as_deref()), (vec![0, 1], Some("convicted")));
    assert_eq!(w.deal(2, 0, &[1], &[]), Err(EPOCH));

    let mut w = World::new(1);
    for dealer in [1, 2, 3] {
        assert_eq!(w.failed(), None);
        w.pass(0, dealer, &[0]).unwrap();
        w.pass(3, dealer, &[0]).unwrap();
    }
    assert_eq!((w.convicted(), w.failed().as_deref()), (vec![], Some("dealers")));
}
/// `lack`, `hand`: a seat asks only for what it is in, and is handed only what it asked for.
#[test]
fn seeds_that_a_seat_lacks_are_handed_on() {
    let mut w = World::ready(1);
    let lack = |seat, ranks: &[u32]| HeLack { epoch: 5, seat, ranks: ranks.to_vec() };
    let hand = |seat, ranks: &[u32], size| HeHand { epoch: 5, seat, to: 0, ranks: ranks.to_vec(), bx: vec![0; size] };
    assert_eq!(w.post(3, hand(3, &[1], 1152)), Err(RANK));
    assert_eq!(w.post(0, lack(0, &[0, 1])), Err(RANK));
    w.post(0, lack(0, &[1, 2])).unwrap();
    assert_eq!(w.post(0, lack(0, &[1, 2])), Err(AGAIN));
    assert_eq!(w.post(1, hand(1, &[1], 1152)), Err(RANK));
    assert_eq!(w.post(1, hand(1, &[3], 1152)), Err(RANK));
    assert_eq!(w.post(3, hand(3, &[1, 2], 1152)), Err(BOX));
    w.post(3, hand(3, &[1, 2], 1184)).unwrap();
    w.check(0).unwrap();
    assert_eq!(w.post(3, hand(3, &[1, 2], 1184)), Err(RANK));
    let mut early = World::new(1);
    early.deal_first(0);
    assert_eq!(early.post(0, lack(0, &[1])), Err(EPOCH));
}

#[test]
fn no_two_epochs_share_a_day() {
    let mut w = World::ready(1);
    w.go_on_with(epoch(6, 1, 101));
    w.config.epochs.remove(0);
    assert_eq!(w.deal(0, 0, &[3], &[]), Err(EPOCH));
    w.config.epochs.clear();
    w.go_on_with(epoch(7, 1, 102));
    w.make_ready();
}

/// An epoch that is over goes a few rows at a time, with the entries of the next. That somebody lied stays.
#[test]
fn an_epoch_that_is_over_is_taken_away() {
    let mut w = World::ready(1);
    w.now = 100 * DAY_MS;
    w.roots(100, HOUR as u32);
    for window in 0..24 {
        w.post(0, HeWant { domain: domain_id(&LOG, "vote"), window_ms: HOUR as u32, day: 100, window }).unwrap();
    }
    let of = |w: &World, number: u64| w.state.rows.keys().filter(|p| p.get(1) == Some(&state::bytes(number.to_be_bytes()))).count();
    assert!(of(&w, 5) > 50);
    // A day after its tail, so that a job that was taken can still be answered
    w.now = 104 * DAY_MS - 1;
    w.post(0, HeLack { epoch: 5, seat: 0, ranks: vec![1] }).unwrap();
    w.go_on_with(epoch(6, 1, 200));
    w.make_ready();
    // `past` alone
    assert_eq!(of(&w, 5), 1);
    assert_eq!(w.state.keys(&[state::text("label")], 99).len(), 0);
    assert!(w.state.keys(&[state::text("of")], 99) == [w.e.eid]);
    assert!(w.is_ready());
    (w.now, w.e) = (99 * DAY_MS, w.config.epochs[0].clone());
    assert_eq!(w.deal(0, 0, &[3], &[]), Err(EPOCH));
}
