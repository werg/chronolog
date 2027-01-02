//! The group's state over every order of what can happen, and what a seat never does.
mod common;
use chronolog_engine_life::{Event, Life, Member, Named, Phase, Shape, Turn};
use common::*;
use std::collections::BTreeSet;

fn events(n: u8) -> Vec<Event> {
    let mut all = vec![Event::Named(None)];
    for seat in 0..=n + 1 {
        all.extend([Event::Done(seat), Event::Gone(seat), Event::Halted { seat, stopped: None }]);
        all.extend([1, 2].map(|rounds| Event::Halted { seat, stopped: Some(rounds) }));
        all.extend((0..=n + 1).map(|other| Event::Named(Some(Named { one: seat as usize, other: other as usize }))));
    }
    all
}
/// The function itself is stepped here, from the beginning to wherever it can come, for the group that the model `specs/tla/EngineLife.tla` has too.
#[test]
fn in_every_order() {
    for shape in [SHAPE, Shape { n: 4, t: 1, redos: 2 }, Shape { n: 3, t: 1, redos: 1 }] {
        let first = Life::new(shape).unwrap();
        let (mut seen, mut next) = (BTreeSet::from([format!("{first:?}")]), vec![first]);
        while let Some(life) = next.pop() {
            check(&life);
            for event in events(shape.n) {
                let mut after = life.clone();
                let counts = after.step(event);
                assert!(counts || after == life, "{event:?} changed something and said nothing");
                if counts {
                    between(&life, &after, event);
                    // The order in which they were done or halted makes no difference to anything but the list
                    after.done.sort_unstable();
                    after.halted.sort_unstable();
                    after.out.sort_unstable();
                    if seen.insert(format!("{after:?}")) {
                        next.push(after);
                    }
                }
            }
        }
        assert!(seen.len() > 100, "{}", seen.len());
    }
}
fn check(l: &Life) {
    let Shape { n, t, redos } = l.shape;
    let sending = (0..=n + 1).filter(|s| l.sends(*s)).count();
    assert_eq!(sending, if l.phase == Phase::Runs { 2 * t as usize + 1 } else { 0 }, "{l:?}");
    assert!(l.stands_by().iter().all(|s| !l.sends(*s) && !l.out.contains(s)), "{l:?}");
    if l.phase != Phase::Failed {
        assert!(l.sits.iter().all(|s| !l.out.contains(s)) && l.failed <= redos, "{l:?}");
        assert_eq!(l.sits.iter().collect::<BTreeSet<_>>().len(), 2 * t as usize + 1, "{l:?}");
    }
    if let Phase::Names { stopper, rounds } = l.phase {
        assert_eq!(l.halted.len(), l.sits.len(), "{l:?}");
        assert!(l.halted.contains(&(stopper, Some(rounds))) && l.halted.iter().all(|(_, r)| r.is_none_or(|r| rounds <= r)), "{l:?}");
    }
    if l.phase == Phase::Done {
        assert_eq!(l.done.len(), l.sits.len());
    }
}
fn between(a: &Life, b: &Life, event: Event) {
    assert!(!matches!(a.phase, Phase::Done | Phase::Failed), "{event:?} after the end");
    assert!(a.out.iter().all(|s| b.out.contains(s)), "{event:?} brought somebody back");
    // A run that goes on keeps its seats, and nobody is put out without a word of the group
    if a.failed == b.failed {
        assert_eq!(a.sits, b.sits);
    }
    if a.out != b.out {
        assert!(matches!(event, Event::Gone(_) | Event::Named(Some(_))));
    }
}

fn first(m: &mut Member) -> Vec<Vec<u8>> {
    match m.begin().unwrap() {
        Some(Turn::Send(out)) => out,
        _ => panic!("nothing to send"),
    }
}
/// The same seat in the next run of the same request.
#[test]
fn no_two_runs_have_the_same_numbers() {
    let circuit = small();
    let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(60));
    let before = first(&mut w.members[0]);
    w.hear(Event::Gone(2));
    let after = first(&mut w.members[0]);
    assert!(before[1] != after[1]);
}
#[test]
fn who_stands_by_or_halted_sends_nothing() {
    let circuit = small();
    let mut w = World::new(&circuit, SHAPE, &SMALL, &mut Made(61));
    assert!(w.members[3].begin().unwrap().is_none());
    assert!(w.members[3].step(vec![Vec::new(); 3]).is_err());
    first(&mut w.members[0]);
    w.hear(Event::Halted { seat: 2, stopped: Some(0) });
    assert!(w.members[0].step(vec![Vec::new(); 3]).is_err());
    assert!(w.members[0].begin().is_err());
    // Nor anything about the run before all halted
    assert!(w.members[0].statement(&[false; 3]).is_err());
}
/// Without one for each run two runs would show two sums under one mask.
#[test]
fn a_cover_for_each_run() {
    let (circuit, mut m) = (small(), Made(62));
    let one = Shape { redos: 0, ..SHAPE };
    let few = dealt(&circuit, one, &SMALL, &mut m).swap_remove(0);
    assert!(Member::new(&circuit, one, 1, m.key(), m.key(), few.clone()).is_ok());
    assert!(Member::new(&circuit, SHAPE, 1, m.key(), m.key(), few).is_err());
}
#[test]
fn groups_that_there_are_not() {
    for (n, t) in [(2, 1), (4, 2), (32, 1), (3, 0), (255, 127)] {
        assert!(Life::new(Shape { n, t, redos: 0 }).is_none(), "{n} {t}");
    }
}
