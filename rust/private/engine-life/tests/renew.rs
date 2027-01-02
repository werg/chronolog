//! New shares for a new group, and holders and new seats that lie.
mod common;
use chronolog_engine_life::life::Dealt;
use chronolog_engine_life::renew::{hand_over, Checks, Heir};
use chronolog_engine_life::Shape;
use chronolog_shares::dealing::SHARE_BYTES;
use chronolog_shares::ring;
use common::*;

/// From seats 1, 3 and 5 of a group of degree 1 to one of `n` and degree `t`.
fn renewed(old: &[Dealt], t: u8, n: u8, m: &mut Made, change: impl Fn(&mut Vec<Vec<Vec<u8>>>), shown: impl Fn(&mut Vec<Checks>)) -> Option<Vec<Dealt>> {
    let holders = [1u8, 3, 5];
    let (words, bits) = (old[0].words.len(), old[0].bits.len());
    let mut sent: Vec<_> = holders.iter().map(|h| hand_over(&old[*h as usize - 1], t, n, &m.key()).unwrap()).collect();
    change(&mut sent);
    let got = |to: usize| sent.iter().map(|s| s[to].clone()).collect::<Vec<_>>();
    let heirs = (0..n as usize).map(|to| Heir::new(&holders, 1, &got(to), words, bits)).collect::<Option<Vec<_>>>()?;
    let (closing, dealing) = (m.key(), m.key());
    let mut all: Vec<Checks> = heirs.iter().map(|h| h.shows(&closing, &dealing).unwrap()).collect();
    shown(&mut all);
    heirs.into_iter().map(|h| h.takes(t, &all)).collect()
}
#[test]
fn a_new_group_goes_on() {
    let (circuit, mut m) = (small(), Made(70));
    let old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    let shape = Shape { n: 7, t: 2, redos: 1 };
    let new = renewed(&old, 2, 7, &mut m, |_| {}, |_| {}).expect("nobody lied");
    assert!(!ring::same(&old[0].words[0], &new[0].words[0]));
    let mut w = World::with(&circuit, shape, new, &mut m);
    let Ended::Done(shares) = w.honest() else { panic!("the run failed") };
    assert_eq!(w.output(&[1, 2, 3, 4, 5], &shares), circuit.eval(&SMALL).ok());
}
/// One bit of what one holder deals to one seat.
#[test]
fn a_dealing_that_fits_no_polynomial() {
    let (circuit, mut m) = (small(), Made(71));
    let old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    let end = hand_over(&old[0], 1, 5, &m.key()).unwrap()[0].len() - 1;
    for at in [0, 41, end] {
        assert!(renewed(&old, 1, 5, &mut m, |sent| sent[1][2][at] ^= 1, |_| {}).is_none(), "byte {at}");
    }
}
/// What a holder adds is in the first check alone.
#[test]
fn covers_that_fit_no_polynomial() {
    let (circuit, mut m) = (small(), Made(75));
    let old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    let first = SHARE_BYTES * old[0].words.len();
    assert!(renewed(&old, 1, 5, &mut m, |sent| sent[1][2][first] ^= 1, |_| {}).is_none());
}
/// A holder that deals another number than its share, rightly. Only the second check sees that.
#[test]
fn a_holder_deals_its_own_share() {
    let (circuit, mut m) = (small(), Made(72));
    let mut old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    // The last holder: the new shares don't depend on it, so the first check finds nothing
    old[4].words[0].c0 ^= 1;
    assert!(renewed(&old, 1, 5, &mut m, |_| {}, |_| {}).is_none());
}
#[test]
fn a_new_seat_that_shows_something_else() {
    let (circuit, mut m) = (small(), Made(73));
    let old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    let swap = |all: &mut Vec<Checks>| all.swap(0, 1);
    assert!(renewed(&old, 1, 5, &mut m, |_| {}, swap).is_none());
    // With as few as that any two lines fit
    assert!(renewed(&old, 1, 2, &mut m, |_| {}, |_| {}).is_none());
}
#[test]
fn messages_have_one_length() {
    let (circuit, mut m) = (small(), Made(74));
    let old = dealt(&circuit, SHAPE, &SMALL, &mut m);
    assert!(renewed(&old, 1, 5, &mut m, |sent| sent[0][0].push(0), |_| {}).is_none());
    assert!(renewed(&old, 1, 5, &mut m, |sent| { sent[2][4].pop(); }, |_| {}).is_none());
}
