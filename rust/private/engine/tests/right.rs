//! Without a liar: a run gives what the circuit gives, in both schemes, and costs what `cost` says.
mod common;
use chronolog_engine::rep3::Pair;
use chronolog_engine::steps::{random_bit, root};
use chronolog_engine::{cost, open_drawn, open_three, ring, tower, Circuit, Gate, Group, Seat, Shares, Step, Stop};
use chronolog_shares::dealing::{self, Part};
use common::*;

const FIVE: [u8; 5] = [3, 31, 9, 20, 1];

fn both(circuit: &Circuit, inputs: &[u64], m: &mut Made) {
    let wanted = circuit.eval(inputs).unwrap();
    let ended = play(&mut three(circuit, inputs, m), |_, _, _, _| {});
    let c = cost(circuit, &Group::three()).unwrap();
    assert_eq!((ended.bytes.div_ceil(3), ended.rounds), (c.bytes, c.rounds), "three: {circuit:?}");
    let shares: [Shares<_>; 3] = ended.outputs().expect("three seats stopped").try_into().ok().unwrap();
    assert_eq!(open_three(circuit, &shares).unwrap(), wanted, "three: {circuit:?}");
    for (seats, t) in [(&FIVE[..3], 1), (&FIVE[..], 2)] {
        let group = Group::drawn(seats, t).unwrap();
        let ended = play(&mut drawn(circuit, seats, t, inputs, m), |_, _, _, _| {});
        let c = cost(circuit, &group).unwrap();
        assert_eq!((ended.bytes.div_ceil(seats.len() as u64), ended.rounds), (c.bytes, c.rounds), "drawn: {circuit:?}");
        let shares = ended.outputs().expect("drawn seats stopped");
        assert_eq!(open_drawn(circuit, &group, &shares).unwrap(), wanted, "drawn: {circuit:?}");
    }
}

#[test]
fn every_gate() {
    both(&small(), &SMALL, &mut Made(1));
}

#[test]
fn splits_and_joins_of_every_size() {
    let mut m = Made(2);
    for k in [32u8, 64] {
        for h in [1u32, 2, 3, 4, 8, 9, 31, 32].into_iter().chain(if k == 64 { vec![33, 63, 64] } else { vec![] }) {
            // The lowest bits of a word one by one, and joined from place `k - h` on
            let gates = vec![Gate::Split { k, of: 0 }, Gate::Join { k, of: (0..h).map(|i| ((u32::from(k) - h + i) as u8, 1 + i)).collect() }];
            let circuit = Circuit { inputs: vec![k], gates, outputs: vec![(h as u8, (1..=h).collect()), (k, vec![1 + u32::from(k)])] };
            for x in [0, 1, u64::MAX >> (64 - k), m.next() >> (64 - k)] {
                both(&circuit, &[x], &mut m);
            }
        }
    }
}

/// Nothing to multiply: then nothing is checked either, and the seats are done after they greeted each other.
#[test]
fn sums_alone() {
    let circuit = Circuit {
        inputs: vec![64, 32, 2],
        gates: vec![Gate::Lin { k: 64, add: 7, of: vec![(u64::MAX, 0)] }],
        outputs: vec![(64, vec![4]), (32, vec![1]), (2, vec![3, 2])],
    };
    both(&circuit, &[5, 6, 1], &mut Made(3));
    assert_eq!(cost(&circuit, &Group::three()).unwrap().rounds, 1);
}

fn made_up(m: &mut Made) -> (Circuit, Vec<u64>) {
    let inputs: Vec<u8> = vec![64, 32, 8, 64, 32, 1];
    let mut kinds: Vec<u8> = Vec::new();
    inputs.iter().for_each(|w| kinds.extend(if *w >= 32 { vec![*w] } else { vec![1; *w as usize] }));
    let mut gates = Vec::new();
    for _ in 0..12 {
        let pick = |m: &mut Made, k: u8| {
            let all: Vec<u32> = (0..kinds.len() as u32).filter(|i| kinds[*i as usize] == k).collect();
            all[m.below(all.len())]
        };
        let k = [1, 32, 64][m.below(3)];
        let most = if k == 64 { u64::MAX } else { (1 << k) - 1 };
        let word = [32, 64][m.below(2)];
        let gate = match m.below(7) {
            0 | 1 => Gate::Lin { k, add: m.next() & most, of: (0..m.below(4)).map(|_| (m.next() & most, pick(m, k))).collect() },
            2..=4 => Gate::Dot { k, of: (0..1 + m.below(4)).map(|_| (pick(m, k), pick(m, k))).collect() },
            5 => Gate::Split { k: word, of: pick(m, word) },
            _ => {
                let places: Vec<u8> = (0..word).filter(|_| m.below(6) == 0).collect();
                if places.is_empty() {
                    Gate::Low { k: 32, of: pick(m, 64) }
                } else {
                    Gate::Join { k: word, of: places.into_iter().map(|i| (i, pick(m, 1))).collect() }
                }
            }
        };
        let gives = match &gate {
            Gate::Split { k, .. } => vec![1; *k as usize],
            Gate::Lin { k, .. } | Gate::Dot { k, .. } | Gate::Join { k, .. } | Gate::Low { k, .. } => vec![*k],
        };
        kinds.extend(gives);
        gates.push(gate);
    }
    // The last of each kind, and some bits
    let last = |k: u8| kinds.iter().rposition(|x| *x == k).unwrap() as u32;
    let bits: Vec<u32> = (0..5).map(|i| last(1) - i).filter(|i| kinds[*i as usize] == 1).collect();
    let outputs = vec![(64, vec![last(64)]), (32, vec![last(32)]), (bits.len() as u8, bits)];
    let values = inputs.iter().map(|w| m.next() >> (64 - w)).collect();
    (Circuit { inputs, gates, outputs }, values)
}
#[test]
fn circuits_that_nobody_thought_of() {
    let mut m = Made(4);
    for _ in 0..40 {
        let (circuit, inputs) = made_up(&mut m);
        both(&circuit, &inputs, &mut m);
    }
}

/// More products than one segment has, over several levels: checks come in between.
#[test]
fn several_segments() {
    let (many, width) = (1u32 << 15, 4);
    let mut gates: Vec<Gate> = Vec::new();
    for level in 0..3 {
        let here = 2 + level * width;
        let (a, b) = if level == 0 { (0, 1) } else { (here - width, here - 1) };
        gates.extend((0..width).map(|i| Gate::Dot { k: 64, of: vec![(a, b); (many / width + i) as usize] }));
    }
    let last = 2 + 3 * width - 1;
    both(&Circuit { inputs: vec![64, 64], gates, outputs: vec![(64, vec![last])] }, &[3, 0x1_0000_0001], &mut Made(5));
}

/// The lengths of all messages are the same whatever the inputs are.
#[test]
fn lengths_say_nothing() {
    let lengths = |inputs: &[u64], seed| {
        let mut m = Made(seed);
        (play(&mut three(&small(), inputs, &mut m), |_, _, _, _| {}).lengths, play(&mut drawn(&small(), &FIVE, 2, inputs, &mut m), |_, _, _, _| {}).lengths)
    };
    assert_eq!(lengths(&SMALL, 6), lengths(&[0; 5], 7));
}

/// A seat that is brought back with its seed and what it got says the same again.
#[test]
fn a_run_can_be_replayed() {
    let transcript = || {
        let mut all = Vec::new();
        play(&mut drawn(&small(), &FIVE, 2, &SMALL, &mut Made(8)), |_, _, _, m| all.push(m.clone()));
        all
    };
    assert!(transcript() == transcript());
}

#[test]
fn from_the_dealings() {
    let circuit = Circuit {
        inputs: vec![64, 64, 3],
        gates: vec![Gate::Dot { k: 64, of: vec![(0, 1)] }, Gate::Dot { k: 1, of: vec![(2, 4)] }],
        outputs: vec![(64, vec![5]), (1, vec![6]), (1, vec![3])],
    };
    let wanted = circuit.eval(&[6, 7, 5]).unwrap();
    let mut m = Made(9);
    let keys = [m.key(), m.key()];
    let hidden = Part { words: vec![6, 7], bits: vec![chronolog_engine::word::Bits { lanes: 5 }] };
    let parts = [Part::of_key(&keys[0], 2, 1).unwrap(), Part::of_key(&keys[1], 2, 1).unwrap(), Part::rest(&hidden, &keys[0], &keys[1]).unwrap()];
    let context = m.key();
    let mut seats: Vec<_> = (0..3)
        .map(|place| {
            let held = Pair { own: parts[place].clone(), next: parts[(place + 1) % 3].clone() };
            assert!(Shares::from_parts(&held, 65).is_none());
            Seat::three(&chronolog_engine::seat::Run { circuit: &circuit, place, context, seed: m.key() }, Shares::from_parts(&held, 3).unwrap()).unwrap()
        })
        .collect();
    let shares = play(&mut seats, |_, _, _, _| {}).outputs().unwrap().try_into().ok().unwrap();
    assert_eq!(open_three(&circuit, &shares).unwrap(), wanted);

    let (rows, bit_rows) = (dealing::dealing_rows(2, 5).unwrap(), dealing::dealing_rows(2, 5).unwrap());
    let (drawn_words, drawn_bits) = (dealing::seeded::<u64>(&m.key(), 4).unwrap(), dealing::seeded(&m.key(), 2).unwrap());
    let word = |i: usize| {
        let values = [ring::embed(hidden.words[i]), drawn_words[2 * i], drawn_words[2 * i + 1]];
        [&values[1..], &dealing::deal(&rows, &values).unwrap()].concat()
    };
    let (a, b) = (word(0), word(1));
    let values = [ring::embed(hidden.bits[0]), drawn_bits[0], drawn_bits[1]];
    let bits = [&values[1..], &dealing::deal(&bit_rows, &values).unwrap()].concat();
    let group = Group::drawn(&[1, 2, 3, 4, 5], 2).unwrap();
    let mut seats: Vec<_> = (0..5)
        .map(|place| {
            let shares = Shares::from_lanes(vec![a[place], b[place]], &bits[place..=place], 3).unwrap();
            Seat::drawn(&chronolog_engine::seat::Run { circuit: &circuit, place, context, seed: m.key() }, &group, shares).unwrap()
        })
        .collect();
    assert_eq!(open_drawn(&circuit, &group, &play(&mut seats, |_, _, _, _| {}).outputs().unwrap()).unwrap(), wanted);
}

#[test]
fn what_is_refused() {
    let m = &mut Made(10);
    let circuit = small();
    let run = |place| chronolog_engine::seat::Run { circuit: &circuit, place, context: [0; 32], seed: [1; 32] };
    let [one, ..] = deal_three(&circuit, &SMALL, m);
    assert!(Seat::three(&run(3), one.clone()).is_err());
    assert!(Seat::three(&run(0), Shares { words: one.words[1..].to_vec(), bits: one.bits.clone() }).is_err());
    assert!(Seat::drawn(&run(0), &Group::three(), deal_drawn(&circuit, &[1, 2, 3], 1, &SMALL, m).remove(0)).is_err());
    // After its end, and after a stop, a seat does nothing
    let mut seat = Seat::three(&run(0), one).unwrap();
    assert!(matches!(seat.step(vec![]), Step::Send(_)));
    assert!(matches!(seat.step(vec![vec![], vec![0; 31], vec![0; 32]]), Step::Stopped(Stop::Message { from: 1 })));
    assert!(matches!(seat.step(vec![vec![], vec![0; 32], vec![0; 32]]), Step::Stopped(Stop::Over)));
    // Circuits
    let bad = |gate| Circuit { inputs: vec![64, 32, 1], gates: vec![gate], outputs: vec![] }.kinds().is_err();
    assert!(bad(Gate::Lin { k: 64, add: 0, of: vec![(1, 1)] }));
    assert!(bad(Gate::Lin { k: 32, add: 1 << 32, of: vec![] }));
    assert!(bad(Gate::Lin { k: 8, add: 0, of: vec![] }));
    assert!(bad(Gate::Dot { k: 64, of: vec![(0, 3)] }));
    assert!(bad(Gate::Dot { k: 64, of: vec![] }));
    assert!(bad(Gate::Split { k: 1, of: 2 }));
    assert!(bad(Gate::Join { k: 32, of: vec![(32, 2)] }));
    assert!(bad(Gate::Join { k: 32, of: vec![(1, 2), (1, 2)] }));
    assert!(bad(Gate::Low { k: 64, of: 1 }));
    assert!(!bad(Gate::Low { k: 32, of: 0 }));
}

/// `circuit-mixed-v1`, written by hand from docs/SECRET_PROGRAMS.md §4.3. bench/split compares with the compiler itself.
#[test]
fn the_compilers_file() {
    let mut file = b"clgmix01".to_vec();
    file.extend([2, 64, 32]); // inputs: wires 0 and 1
    file.push(4); // steps
    file.extend([3, 64, 2]); // split wire 0: wires 2 to 65
    file.extend([4, 32, 32]); // join its lowest 32 bits: wire 66
    (0..32).for_each(|i| file.extend([i, 64 - i]));
    file.extend([2, 32, 1, 1, 66]); // wire 66 times wire 1: wire 67
    file.extend([1, 32, 5, 1, 0xff, 0xff, 0xff, 0xff, 0x0f, 1]); // 5 - that: wire 68
    file.extend([1, 32, 1, 68]);
    let c = Circuit::read(&file).unwrap();
    assert_eq!(c.gates[1], Gate::Low { k: 32, of: 0 });
    assert_eq!(c.eval(&[0x1_0000_0003, 4]).unwrap(), vec![(5u32.wrapping_sub(12)).into()]);
    // Then nothing is taken apart, and one product is all there is
    assert_eq!(cost(&c, &Group::three()).unwrap().products, 1);
    both(&c, &[0x1_0000_0003, 4], &mut Made(11));
    assert!(Circuit::read(&file[..file.len() - 1]).is_err());
    assert!(Circuit::read(&[&file[..], &[0]].concat()).is_err());
}

/// The large ring is a field modulo 2: `Y^9 + Y^4 + 1` has no factor there, and stays without one over the field of 32 elements since 5 and 9 have no common factor.
#[test]
fn the_large_ring_has_no_factor() {
    let rest = |mut a: u32, b: u32| {
        while a.leading_zeros() <= b.leading_zeros() {
            a ^= b << (b.leading_zeros() - a.leading_zeros());
        }
        a
    };
    assert!((2..32).all(|b| rest(0b10_0001_0001, b) != 0));
    // So each element is its own 2^45-th power there
    let mut m = Made(12);
    let bits = |m: &mut Made| chronolog_engine::word::Bits { lanes: m.next() };
    let x = tower::Big { parts: core::array::from_fn(|_| ring::Elem { c0: bits(&mut m), c1: bits(&mut m), c2: bits(&mut m), c3: bits(&mut m), c4: bits(&mut m) }) };
    let y = (0..45).fold(x, |y, _| tower::mul(&y, &y));
    assert!(x.parts.iter().zip(&y.parts).all(|(a, b)| ring::same(a, b)));
}

/// What lies above an output's bits may say something about other words, so it never leaves a seat.
#[test]
fn outputs_are_cut() {
    let circuit = Circuit { inputs: vec![64], gates: vec![Gate::Low { k: 32, of: 0 }], outputs: vec![(32, vec![1])] };
    let mut m = Made(13);
    let shares = play(&mut three(&circuit, &[u64::MAX], &mut m), |_, _, _, _| {}).outputs().unwrap();
    assert!(shares.iter().all(|s| s.words[0].own >> 32 == 0 && s.words[0].next >> 32 == 0));
    let shares = play(&mut drawn(&circuit, &FIVE, 2, &[u64::MAX], &mut m), |_, _, _, _| {}).outputs().unwrap();
    assert!(shares.iter().map(|s| &s.words[0]).all(|e| [e.c0, e.c1, e.c2, e.c3, e.c4].iter().all(|c| c >> 32 == 0)));
}

/// Of `q = u^2 + u` a solution is always found, and the bit is 0 and 1 about equally often. Where there is none, nothing comes out.
#[test]
fn random_bits_are_bits() {
    let (mut m, mut ones) = (Made(14), 0);
    for _ in 0..200 {
        let u = m.elem();
        let q = ring::add(&ring::mul(&u, &u), &u);
        let b = random_bit(&root(&q).unwrap(), &u);
        assert!(ring::is_word(&b) && b.c0 < 2);
        ones += b.c0;
        // 1 has the trace 1 in the field of 32 elements
        assert!(root(&ring::add(&q, &ring::one())).is_none());
    }
    assert!((60..140).contains(&ones), "{ones}");
}
