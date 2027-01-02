//! With a liar at every message of a small circuit, and each rule of docs/PRIVATE_COMPUTE_PHASE2-4.md §2.4. check.sh takes the rules out one by one, and one of these has
//! to fail then.
mod common;
use chronolog_engine::ring::{self, Elem};
use chronolog_engine::shamir::{dot, weights};
use chronolog_engine::steps::{kept, sent};
use chronolog_engine::{cost, open_drawn, open_three, Circuit, Gate, Group, Seat, Stop};
use common::*;

/// Lies once in every message of `liar`, in two ways, to one seat and to all alike. Each time either an honest seat stops with the one thing that it may say, or the lie
/// had no effect and the output is right. `first` lies are all found: the lowest bit of a message's first byte always counts.
fn every_lie<P>(n: usize, seats: impl Fn() -> Vec<Seat<P>>, right: impl Fn(Vec<chronolog_engine::Shares<P>>) -> bool) -> u32 {
    let mut tried = 0;
    let rounds = play(&mut seats(), |_, _, _, _| {}).rounds;
    for liar in 0..n {
        for round in 0..rounds {
            for to in (0..n).filter(|to| *to != liar).map(Some).chain([None]) {
                for first in [true, false] {
                    let mut told = false;
                    let ended = play(&mut seats(), |r, from, at, m| {
                        if r == round && from == liar && to.is_none_or(|to| to == at) && !m.is_empty() {
                            let last = m.len() - 1;
                            m[if first { 0 } else { last }] ^= if first { 1 } else { 0x80 };
                            told = true;
                        }
                    });
                    if !told {
                        continue;
                    }
                    tried += 1;
                    let stops: Vec<Stop> = ended.ends.iter().enumerate().filter(|(i, _)| *i != liar).filter_map(|(_, e)| e.as_ref()?.as_ref().err().copied()).collect();
                    assert!(stops.iter().all(|s| *s == Stop::Check), "seat {liar} in round {round} to {to:?}: {stops:?}");
                    if stops.is_empty() {
                        assert!(!first, "seat {liar} lied in round {round} to {to:?}, and nobody saw it");
                        assert!(right(ended.outputs().expect("only the liar stopped")), "seat {liar} lied in round {round} to {to:?}, and the output is wrong");
                    }
                }
            }
        }
    }
    tried
}

#[test]
fn three_seats_find_every_lie() {
    let circuit = small();
    let wanted = circuit.eval(&SMALL).unwrap();
    let tried = every_lie(3, || three(&circuit, &SMALL, &mut Made(20)), |s| open_three(&circuit, &s.try_into().ok().unwrap()).as_ref() == Some(&wanted));
    assert!(tried > 150, "{tried}");
}
#[test]
fn drawn_seats_find_every_lie() {
    let circuit = small();
    let (wanted, seats) = (circuit.eval(&SMALL).unwrap(), [4, 9, 30]);
    let group = Group::drawn(&seats, 1).unwrap();
    let tried = every_lie(3, || drawn(&circuit, &seats, 1, &SMALL, &mut Made(21)), |s| open_drawn(&circuit, &group, &s).as_ref() == Some(&wanted));
    assert!(tried > 300, "{tried}");
}
/// A lie about bits that leaves a bit. What is opened stands at the end of a message, one byte for each of the five coefficients of three bits, and a change of one share changes
/// what is opened by that change times a weight. So one of the 31 ways to change one of the three bits in those bytes turns the opened bit into the other bit and nothing
/// else. It is the middle one here: the circuit multiplies the lowest by a bit that is 0 for these inputs. Only the claim on what was opened sees this.
#[test]
fn drawn_seats_find_a_lie_that_leaves_a_bit() {
    let circuit = small();
    let (wanted, seats) = (circuit.eval(&SMALL).unwrap(), [4, 9, 30]);
    let group = Group::drawn(&seats, 1).unwrap();
    let make = || drawn(&circuit, &seats, 1, &SMALL, &mut Made(25));
    let rounds = play(&mut make(), |_, _, _, _| {}).rounds;
    let pairs = (0..3).flat_map(|liar| (0..3).filter(move |to| *to != liar).map(move |to| (liar, to)));
    for ((liar, to), pattern) in pairs.flat_map(|pair| (1..32u8).map(move |pattern| (pair, pattern))) {
        for round in 0..rounds {
            let mut told = false;
            let ended = play(&mut make(), |r, from, at, m| {
                if r == round && from == liar && at == to && m.len() >= 5 {
                    let first = m.len() - 5;
                    m[first..].iter_mut().enumerate().for_each(|(i, byte)| *byte ^= ((pattern >> i) & 1) << 1);
                    told = true;
                }
            });
            if !told {
                continue;
            }
            let caught = ended.ends.iter().enumerate().any(|(i, e)| i != liar && matches!(e, Some(Err(Stop::Check))));
            assert!(caught || ended.outputs().and_then(|s| open_drawn(&circuit, &group, &s)).as_ref() == Some(&wanted), "seat {liar} to {to}, round {round}, pattern {pattern}");
        }
    }
}
/// Two of five, in everything that both send in one round. Either somebody honest stops, or the lies cancel and nothing is different: in an opening of single bits the same change
/// by two seats can add to nothing.
#[test]
fn two_liars_together() {
    let (circuit, seats) = (small(), [1, 2, 3, 4, 5]);
    let make = || drawn(&circuit, &seats, 2, &SMALL, &mut Made(22));
    let group = Group::drawn(&seats, 2).unwrap();
    let open = |ended: Ended<_>| ended.outputs().and_then(|s| open_drawn(&circuit, &group, &s));
    let right = open(play(&mut make(), |_, _, _, _| {}));
    assert!(right.is_some());
    let (mut caught, mut tried) = (0, 0);
    for lies in [[1u8, 2], [1, 1]] {
        for round in 0..play(&mut make(), |_, _, _, _| {}).rounds {
            let mut told = false;
            let ended = play(&mut make(), |r, from, _, m| {
                if r == round && from < 2 && !m.is_empty() {
                    m[0] ^= lies[from];
                    told = true;
                }
            });
            if !told {
                continue;
            }
            tried += 1;
            if ended.ends[2..].iter().any(|e| matches!(e, Some(Err(Stop::Check)))) {
                caught += 1;
            } else {
                assert_eq!(open(ended), right, "round {round}, {lies:?}");
            }
        }
    }
    assert!(caught * 10 > tried * 9, "{caught} of {tried}");
}
#[test]
fn a_message_that_is_too_short_or_too_long() {
    let circuit = small();
    let make = || three(&circuit, &SMALL, &mut Made(23));
    for longer in [true, false] {
        for round in 0..play(&mut make(), |_, _, _, _| {}).rounds {
            let mut told = false;
            let ended = play(&mut make(), |r, from, to, m| {
                if (r, from, to) == (round, 1, 0) {
                    told = longer || m.pop().is_some();
                    if longer {
                        m.push(0);
                    }
                }
            });
            assert!(!told || matches!(ended.ends[0], Some(Err(Stop::Message { from: 1 }))), "round {round}");
        }
    }
}
/// A seat that lies to the asker about its share of an output, after every check was passed.
#[test]
fn the_asker_sees_shares_that_do_not_fit() {
    let circuit = small();
    let mut m = Made(24);
    let shares = play(&mut three(&circuit, &SMALL, &mut m), |_, _, _, _| {}).outputs().unwrap();
    for (seat, bit) in [(0, false), (1, true), (2, false)] {
        let mut wrong = shares.clone();
        if bit {
            wrong[seat].bits[0] ^= 1
        } else {
            wrong[seat].words[1].own ^= 1 << 31
        }
        assert!(open_three(&circuit, &wrong.try_into().ok().unwrap()).is_none());
    }
    let group = Group::drawn(&[1, 2, 3], 1).unwrap();
    let shares = play(&mut drawn(&circuit, &[1, 2, 3], 1, &SMALL, &mut m), |_, _, _, _| {}).outputs().unwrap();
    for seat in 0..3 {
        let mut wrong = shares.clone();
        wrong[seat].words[0].c3 ^= 1 << 63;
        assert!(open_drawn(&circuit, &group, &wrong).is_none());
        let mut wrong = shares.clone();
        wrong[seat].bits[1] ^= 16;
        assert!(open_drawn(&circuit, &group, &wrong).is_none());
    }
}

// ---- The rules ----

/// Random bits are checked before the first is used: whoever lies while they are made is found before anything that depends on an input is on its way.
#[test]
fn bits_are_checked_before_they_are_used() {
    let circuit = small();
    let ahead = cost(&circuit, &Group::drawn(&[1, 2, 3], 1).unwrap()).unwrap().ahead_rounds;
    // Greeting, dealing, then the squares to and from who opens them
    for round in [2, 3] {
        for liar in 0..3 {
            let ended = play(&mut drawn(&circuit, &[1, 2, 3], 1, &SMALL, &mut Made(25)), |r, from, _, m| {
                if (r, from) == (round, liar) && !m.is_empty() {
                    // Times 2, so that there is a root all the same
                    m[0] ^= 2;
                }
            });
            assert!(ended.rounds <= ahead, "seat {liar}: {} rounds, and {ahead} are ahead", ended.rounds);
            assert!(ended.ends.iter().enumerate().any(|(i, e)| i != liar && matches!(e, Some(Err(Stop::Check)))));
        }
    }
}

#[test]
fn exactly_as_many_seats() {
    assert!(Group::drawn(&[1, 2, 3], 1).is_some());
    let wrong: [(&[u8], u8); 8] =
        [(&[1, 2, 3, 4], 1), (&[1, 2, 3, 4, 5], 1), (&[1, 2], 1), (&[1, 2, 3, 4], 2), (&[1], 0), (&[1, 2, 2], 1), (&[0, 1, 2], 1), (&[1, 2, 32], 1)];
    for (seats, t) in wrong {
        assert!(Group::drawn(seats, t).is_none(), "{seats:?} with {t}");
    }
}

/// Why: the attack of Brüggemann and Schneider (EUROCRYPT 2026) on a group with one seat too many. Of four seats the last one lies, and alone learns `y`.
///
/// It opens `x y + r` and tells seat 1 another number than the others. So seat 1's share of `z` is off by 1. In the next product, `z y`, seat 1's message is off by its
/// share of `y`. Four messages on a polynomial of degree 2 have one relation between them, and by how much it is broken says that share.
#[test]
fn with_one_seat_too_many_a_liar_reads_a_hidden_word() {
    let mut m = Made(26);
    let seats = [1u8, 2, 3, 4];
    let p = |i: usize| ring::point::<u64>(seats[i]);
    let on = |f: &[Elem<u64>], i: usize| f.iter().rev().fold(ring::zero(), |sum, a| ring::add(&ring::mul(&sum, &p(i)), a));
    for y in [0u64, 1, 0x1234_5678_9abc_def0, m.next()] {
        let (x, y_shares) = ([ring::embed(m.next()), m.elem()], [ring::embed(y), m.elem()]);
        // Two products, each with a mask of degree 1 and a 0 of degree 2
        let masks = [[m.elem(), m.elem()], [m.elem(), m.elem()]];
        let zeros = [[ring::zero(), m.elem(), m.elem()], [ring::zero(), m.elem(), m.elem()]];
        let up = |round: usize, product: Elem<u64>, i: usize| sent(&product, &on(&masks[round], i), &on(&zeros[round], i));
        let first: Vec<_> = (0..4).map(|i| up(0, ring::mul(&on(&x, i), &on(&y_shares, i)), i)).collect();
        let opened = dot(&weights(&seats, 3, 0).unwrap(), &first).unwrap();
        let z: Vec<_> = (0..4).map(|i| kept(&if i == 0 { ring::add(&opened, &ring::one()) } else { opened }, &on(&masks[0], i))).collect();
        // What the liar gets next, and its own, which it knows
        let second: Vec<_> = (0..4).map(|i| up(1, ring::mul(&z[i], &on(&y_shares, i)), i)).collect();
        // What the last three say of the first one's message, against what it sent
        let of_first = dot(&weights(&seats[1..], 3, 1).unwrap(), &second[1..]).unwrap();
        let share_of_first = ring::sub(&second[0], &of_first);
        let read = dot(&weights(&[1, 4], 2, 0).unwrap(), &[share_of_first, on(&y_shares, 3)]).unwrap();
        assert!(ring::same(&read, &ring::embed(y)));
    }
}

/// And with 2t + 1 there is nothing to compare: for any other `y`, other masks give the liar the very same messages.
#[test]
fn with_the_right_count_the_same_messages_fit_every_word() {
    let mut m = Made(27);
    let seats = [1u8, 2, 3];
    for _ in 0..8 {
        // What seats 1 and 2 hold of z and y, as they may have been made by lies, and what they send to seat 3
        let (z, y, other) = ([m.elem(), m.elem()], [m.elem(), m.elem()], [m.elem(), m.elem()]);
        let (r, zero) = ([m.elem(), m.elem()], [m.elem(), m.elem()]);
        let messages: Vec<_> = (0..2).map(|i| sent(&ring::mul(&z[i], &y[i]), &r[i], &zero[i])).collect();
        // The masks that seat 3 doesn't know: r's value at 0, and one number of the two shares of 0. They move each message by anything
        let change: Vec<_> = (0..2).map(|i| ring::mul(&z[i], &ring::sub(&other[i], &y[i]))).collect();
        let row = weights::<u64>(&seats, 3, 0).unwrap();
        let value = ring::sub(&ring::zero(), &dot(&row[..2], &change).unwrap());
        // r moves by a polynomial of degree 1 that is `value` at 0 and 0 at seat 3, and the share of 0 by what is left, which is one of 0 again
        let move_r: Vec<_> = (0..2).map(|i| dot(&weights(&[0, 3], 2, seats[i]).unwrap(), &[value, ring::zero()]).unwrap()).collect();
        let move_zero: Vec<_> = (0..2).map(|i| ring::sub(&ring::sub(&ring::zero(), &change[i]), &move_r[i])).collect();
        assert!(ring::same(&dot(&row[..2], &move_zero).unwrap(), &ring::zero()));
        for i in 0..2 {
            let again = sent(&ring::mul(&z[i], &other[i]), &ring::add(&r[i], &move_r[i]), &ring::add(&zero[i], &move_zero[i]));
            assert!(ring::same(&again, &messages[i]));
        }
    }
}

/// Why the seats compare what they saw. Who opens `q + r` can tell two seats numbers that are off by a polynomial which is 0 at 0. Then both hold shares of the right word,
/// and the check of products finds nothing. But they saw different numbers, and reckon on with those.
#[test]
fn two_tales_can_fit_one_word() {
    let mut m = Made(29);
    let p = |seat: u8| ring::point::<u64>(seat);
    let (word, slope, off) = (ring::embed(m.next()), m.elem(), m.elem());
    let right = |seat: u8| ring::add(&word, &ring::mul(&slope, &p(seat)));
    let told = |seat: u8| ring::add(&right(seat), &ring::mul(&off, &p(seat)));
    let row = weights(&[1, 2], 2, 0).unwrap();
    assert!(ring::same(&dot(&row, &[told(1), told(2)]).unwrap(), &word));
    assert!(!ring::same(&ring::sub(&told(1), &right(1)), &ring::sub(&told(2), &right(2))));
}

/// A stop says one thing, whatever was wrong: in a product of words, of bits, in what was opened, or in the check itself. `every_lie` looks at each.
#[test]
fn a_stop_says_one_thing() {
    let circuit = Circuit {
        inputs: vec![64, 64, 2],
        gates: vec![Gate::Dot { k: 64, of: vec![(0, 1)] }, Gate::Dot { k: 1, of: vec![(2, 3)] }],
        outputs: vec![(64, vec![4]), (1, vec![5])],
    };
    let mut ends = Vec::new();
    for at in [0usize, 8] {
        // The word lies first in a message of the first products, the bits after it
        let ended = play(&mut three(&circuit, &[3, 4, 3], &mut Made(28)), |r, from, _, m| {
            if (r, from) == (1, 2) && !m.is_empty() {
                m[at] ^= 1;
            }
        });
        ends.push((ended.rounds, ended.ends[0].as_ref().and_then(|e| e.as_ref().err().copied())));
    }
    assert_eq!(ends[0], ends[1]);
    assert_eq!(ends[0].1, Some(Stop::Check));
    // One copy altered is two copies that differ, and that is seen before anything is added up. Here both copies that one seat gets of a part are altered alike, in the
    // round that opens the check: they agree, and the check's own values are wrong, those of the words (at 0) or of the bits (at 360)
    let mut opened = Vec::new();
    for at in [0usize, 360] {
        let ended = play(&mut three(&circuit, &[3, 4, 3], &mut Made(28)), |r, _, to, m| {
            if r == 8 && to == 0 && !m.is_empty() {
                m[at] ^= 1;
            }
        });
        opened.push(ended.ends[0].as_ref().and_then(|e| e.as_ref().err().copied()));
    }
    assert_eq!(opened, [Some(Stop::Check); 2]);
}
