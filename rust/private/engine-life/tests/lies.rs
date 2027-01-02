//! With a liar at every message of a small circuit. Each time it is named, alone or with one other, and two honest seats never are.
mod common;
use chronolog_engine_life::{Event, Named, Phase, Shape};
use common::*;

fn has(named: Option<Named>, liar: u8, what: &str) -> Named {
    let named = named.unwrap_or_else(|| panic!("{what}: nobody is named"));
    assert!(named.one == liar as usize || named.other == liar as usize, "{what}: {named:?}, and the liar is {liar}");
    named
}
/// One bit of one message is another one, to one seat and to all alike. `after`: what the liar does with the statements.
fn every_message(after: fn(&mut Vec<Vec<u8>>, usize), alike_is_alone: bool) -> (usize, usize) {
    let circuit = small();
    let wanted = circuit.eval(&SMALL).unwrap();
    let (mut tried, mut alone) = (0, 0);
    for liar in 1..=3u8 {
        let me = liar as usize - 1;
        for to in (0..3).filter(|to| *to != me).map(Some).chain([None]) {
            for first in [true, false] {
                for round in 0.. {
                    let what = format!("seat {liar} in round {round} to {to:?}, {first}");
                    let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(40));
                    let (mut told, mut rounds) = (false, 0);
                    let ended = w.run(Liar {
                        seat: liar,
                        message: &mut |r, at, m| {
                            rounds = r + 1;
                            if r == round && to.is_none_or(|to| to == at) && !m.is_empty() {
                                let last = m.len() - 1;
                                m[if first { 0 } else { last }] ^= if first { 1 } else { 0x80 };
                                told = true;
                            }
                            true
                        },
                        stops: &mut |_| None,
                        statement: &mut |said, place| after(said, place),
                    });
                    match ended {
                        Ended::Failed(named) => {
                            assert!(told, "{what}: it failed without a lie");
                            let named = has(named, liar, &what);
                            tried += 1;
                            alone += usize::from(named.one == named.other);
                            assert!(!alike_is_alone || to.is_some() || named.one == named.other, "{what}: {named:?}");
                            assert_eq!(phase(&w), Phase::Runs);
                            assert!(!w.life().sits.contains(&liar));
                        }
                        Ended::Done(shares) => {
                            // A bit that doesn't count
                            assert!(!told || !first, "{what}: nobody saw it");
                            assert_eq!(w.output(&[1, 2, 3], &shares).as_ref(), Some(&wanted), "{what}");
                            if rounds <= round {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    (tried, alone)
}
/// It says what it would have sent. Then the other one says something else, and both are named. Only what it says of itself can name it alone.
#[test]
fn a_liar_that_says_what_it_should_have_sent() {
    let (tried, alone) = every_message(|_, _| {}, false);
    assert!(tried > 200, "{tried}");
    assert!(alone < tried, "{alone} of {tried}");
}
/// It says just what the others say. Then its own sums don't fit, and it is named alone, unless it told two seats different things that all have to hear alike.
#[test]
fn a_liar_that_agrees_with_everybody() {
    let (tried, alone) = every_message(|said, place| agrees_with_all(said, place), true);
    assert!(tried > 200, "{tried}");
    assert!(alone > tried / 4, "{alone} of {tried}");
}
#[test]
fn a_liar_that_says_nothing_or_rubbish() {
    let circuit = small();
    let rubbish: [fn(&mut Vec<u8>); 4] = [Vec::clear, |s| s.truncate(40), |s| s.push(0), |s| s[0] = 9];
    for (i, spoil) in rubbish.into_iter().enumerate() {
        let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(41));
        let ended = w.run(Liar {
            seat: 2,
            message: &mut |r, _, m| {
                if r == 3 && !m.is_empty() {
                    m[0] ^= 1;
                }
                true
            },
            stops: &mut |_| None,
            statement: &mut |said, place| spoil(&mut said[place]),
        });
        assert!(matches!(ended, Ended::Failed(Some(Named { one: 2, other: 2 }))), "{i}");
    }
}

/// In the first round from this one on in which it has something to send.
fn lies_once(w: &mut World, liar: u8, round: usize) -> Option<Named> {
    let mut lied = None;
    let ended = w.run(Liar {
        seat: liar,
        message: &mut |r, _, m| {
            if r >= round && lied.is_none_or(|l| l == r) && !m.is_empty() {
                m[0] ^= 1;
                lied = Some(r);
            }
            true
        },
        stops: &mut |_| None,
        statement: &mut |_, _| {},
    });
    let Ended::Failed(named) = ended else { panic!("nobody saw it") };
    named
}
/// Both are out, two who stood by take their seats, and the run begins again with what the owner dealt at first.
#[test]
fn two_spares_take_the_seats() {
    let circuit = small();
    let wanted = circuit.eval(&SMALL).unwrap();
    for round in [3, 15, 17, 25] {
        let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(42));
        let named = has(lies_once(&mut w, 1, round), 1, "the first run");
        let sits = w.life().sits.clone();
        assert!(!sits.contains(&(named.one as u8)) && !sits.contains(&(named.other as u8)));
        let Ended::Done(shares) = w.honest() else { panic!("the second run failed") };
        assert_eq!(phase(&w), Phase::Done);
        assert_eq!(w.output(&sits, &shares).as_ref(), Some(&wanted));
    }
}
#[test]
fn there_are_only_so_many_runs() {
    let circuit = small();
    let shape = Shape { n: 7, t: 1, redos: 1 };
    let mut w = World::new(&circuit, shape, &SMALL, &mut Made(43));
    lies_once(&mut w, 1, 3);
    assert_eq!((phase(&w), w.life().failed), (Phase::Runs, 1));
    let next = w.life().sits[0];
    lies_once(&mut w, next, 3);
    assert_eq!(phase(&w), Phase::Failed);
}
/// It changed its shares of the input before it began, and is honest from then on. Nothing that it says contradicts anything but the shares of all others.
#[test]
fn a_wrong_share_of_the_owners() {
    let circuit = small();
    for liar in 1..=3u8 {
        for bit in [false, true] {
            let mut m = Made(44);
            let mut shares = dealt(&circuit, SHAPE, &SMALL, &mut m);
            let d = &mut shares[liar as usize - 1];
            if bit {
                d.bits[1] ^= 4;
            } else {
                d.words[1].c2 ^= 1;
            }
            let mut w = World::with(&circuit, SHAPE, shares, &mut m);
            let Ended::Failed(named) = w.honest() else { panic!("nobody saw it") };
            assert_eq!(named, Some(Named { one: liar as usize, other: liar as usize }));
        }
    }
}
/// Nothing was wrong, and it says that it stopped: now, before, or after rounds that nobody played.
#[test]
fn a_stop_without_a_reason() {
    let circuit = small();
    for claimed in [0, 3, 7, 8, 9, 30] {
        let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(45));
        let ended = w.run(Liar { seat: 3, message: &mut |_, _, _| true, stops: &mut |r| (r == 7).then_some(claimed), statement: &mut |_, _| {} });
        let Ended::Failed(named) = ended else { panic!("it went on") };
        has(named, 3, &format!("after {claimed} rounds"));
    }
}
#[test]
fn a_message_of_a_wrong_length_or_none() {
    let circuit = small();
    for round in [0, 1, 2, 9] {
        for kind in 0..3 {
            let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(46));
            let ended = w.run(Liar {
                seat: 1,
                message: &mut |r, to, m| {
                    if (r, to) == (round, 2) {
                        match kind {
                            0 => m.push(0),
                            1 => drop(m.pop()),
                            _ => return false,
                        }
                    }
                    true
                },
                stops: &mut |_| None,
                statement: &mut |_, _| {},
            });
            match ended {
                Ended::Failed(named) => assert_eq!(named, Some(Named { one: 3, other: 1 }), "round {round}, {kind}"),
                // There was nothing to take away
                Ended::Done(_) => assert_eq!(kind, 1, "round {round}"),
            }
        }
    }
}
/// A seat that the group calls gone is replaced in the same way, and one that only stood by isn't there for the next.
#[test]
fn somebody_goes() {
    let circuit = small();
    let wanted = circuit.eval(&SMALL).unwrap();
    let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(47));
    w.hear(Event::Gone(4));
    w.hear(Event::Gone(2));
    assert_eq!(w.life().sits, [1, 3, 5]);
    let Ended::Done(shares) = w.honest() else { panic!("it failed") };
    assert_eq!(w.output(&[1, 3, 5], &shares), Some(wanted));
}
