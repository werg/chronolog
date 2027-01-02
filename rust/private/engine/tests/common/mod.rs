//! Dealing, and playing a run in one place, with somebody who may change what is sent.
#![allow(dead_code)]
use chronolog_engine::rep3::Pair;
use chronolog_engine::ring::{self, Elem};
use chronolog_engine::seat::Run;
use chronolog_engine::word::Bits;
use chronolog_engine::{Circuit, Gate, Group, Seat, Shares, Step, Stop};

/// Numbers that are different each time and the same in each run (splitmix64). Not for secrets.
pub struct Made(pub u64);
impl Made {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn key(&mut self) -> [u8; 32] {
        let mut k = [0; 32];
        k.chunks_exact_mut(8).for_each(|c| c.copy_from_slice(&self.next().to_le_bytes()));
        k
    }
    pub fn elem(&mut self) -> Elem<u64> {
        Elem { c0: self.next(), c1: self.next(), c2: self.next(), c3: self.next(), c4: self.next() }
    }
}

/// The inputs as words and as bits, as a seat takes them.
pub fn apart(circuit: &Circuit, inputs: &[u64]) -> (Vec<u64>, Vec<u8>) {
    let (mut words, mut bits) = (Vec::new(), Vec::new());
    for (n, width) in inputs.iter().zip(&circuit.inputs) {
        if *width == 32 || *width == 64 {
            words.push(*n);
        } else {
            bits.extend((0..*width).map(|i| ((n >> i) & 1) as u8));
        }
    }
    (words, bits)
}
pub fn deal_three(circuit: &Circuit, inputs: &[u64], m: &mut Made) -> [Shares<Pair<u64>>; 3] {
    let (words, bits) = apart(circuit, inputs);
    let mut out = [0; 3].map(|_| Shares { words: Vec::new(), bits: Vec::new() });
    for w in words {
        let (a, b) = (m.next(), m.next());
        let parts = [a, b, w.wrapping_sub(a).wrapping_sub(b)];
        (0..3).for_each(|i| out[i].words.push(Pair { own: parts[i], next: parts[(i + 1) % 3] }));
    }
    for w in bits {
        let r = m.next() as u8;
        let parts = [r & 1, (r >> 1) & 1, w ^ (r & 1) ^ ((r >> 1) & 1)];
        (0..3).for_each(|i| out[i].bits.push(parts[i] | parts[(i + 1) % 3] << 1));
    }
    out
}
pub fn deal_drawn(circuit: &Circuit, seats: &[u8], t: u8, inputs: &[u64], m: &mut Made) -> Vec<Shares<Elem<u64>>> {
    let (words, bits) = apart(circuit, inputs);
    let mut out: Vec<_> = seats.iter().map(|_| Shares { words: Vec::new(), bits: Vec::new() }).collect();
    for w in words {
        let f: Vec<_> = (0..t).map(|_| m.elem()).collect();
        for (seat, out) in seats.iter().zip(&mut out) {
            let p = ring::point(*seat);
            let over = f.iter().fold(ring::zero(), |sum, a| ring::mul(&ring::add(&sum, a), &p));
            out.words.push(ring::add(&over, &ring::embed(w)));
        }
    }
    for w in bits {
        // 64 dealings of one bit at once, of which the first is used
        let lanes = |m: &mut Made| Bits { lanes: m.next() };
        let f: Vec<_> = (0..t).map(|_| Elem { c0: lanes(m), c1: lanes(m), c2: lanes(m), c3: lanes(m), c4: lanes(m) }).collect();
        for (seat, out) in seats.iter().zip(&mut out) {
            let p = ring::point(*seat);
            let over = f.iter().fold(ring::zero(), |sum, a| ring::mul(&ring::add(&sum, a), &p));
            let e = ring::add(&over, &ring::embed(Bits { lanes: u64::from(w) }));
            out.bits.push([e.c0, e.c1, e.c2, e.c3, e.c4].iter().enumerate().fold(0, |sum, (i, c)| sum | ((c.lanes & 1) as u8) << i));
        }
    }
    out
}

pub struct Ended<P> {
    /// What each seat ended with. None if it was still waiting when another one stopped.
    pub ends: Vec<Option<Result<Shares<P>, Stop>>>,
    /// The bytes of all seats.
    pub bytes: u64,
    /// The length of every message.
    pub lengths: Vec<usize>,
    pub rounds: u64,
}
impl<P> Ended<P> {
    pub fn outputs(self) -> Option<Vec<Shares<P>>> {
        self.ends.into_iter().map(|e| e?.ok()).collect()
    }
}
/// Plays until all have ended, or one has stopped. `touch(round, from, to, message)` may change a message on its way.
pub fn play<P>(seats: &mut [Seat<P>], mut touch: impl FnMut(u64, usize, usize, &mut Vec<u8>)) -> Ended<P> {
    let n = seats.len();
    let mut inboxes = vec![vec![Vec::new(); n]; n];
    let (mut bytes, mut lengths, mut rounds) = (0, Vec::new(), 0);
    loop {
        let steps: Vec<Step<P>> = seats.iter_mut().zip(inboxes).map(|(s, inbox)| s.step(inbox)).collect();
        if steps.iter().any(|s| !matches!(s, Step::Send(_))) {
            let ends = steps.into_iter().map(|s| match s {
                Step::Send(_) => None,
                Step::Done(shares) => Some(Ok(shares)),
                Step::Stopped(stop) => Some(Err(stop)),
            });
            return Ended { ends: ends.collect(), bytes, lengths, rounds };
        }
        inboxes = vec![vec![Vec::new(); n]; n];
        for (from, step) in steps.into_iter().enumerate() {
            let Step::Send(out) = step else { unreachable!() };
            assert_eq!(out.len(), n);
            assert!(out[from].is_empty());
            for (to, mut message) in out.into_iter().enumerate() {
                bytes += message.len() as u64;
                lengths.push(message.len());
                touch(rounds, from, to, &mut message);
                inboxes[to][from] = message;
            }
        }
        rounds += 1;
    }
}

pub fn three(circuit: &Circuit, inputs: &[u64], m: &mut Made) -> Vec<Seat<Pair<u64>>> {
    let context = m.key();
    let shares = deal_three(circuit, inputs, m);
    shares.into_iter().enumerate().map(|(place, s)| Seat::three(&Run { circuit, place, context, seed: m.key() }, s).unwrap()).collect()
}
pub fn drawn(circuit: &Circuit, seats: &[u8], t: u8, inputs: &[u64], m: &mut Made) -> Vec<Seat<Elem<u64>>> {
    let (context, group) = (m.key(), Group::drawn(seats, t).unwrap());
    let shares = deal_drawn(circuit, seats, t, inputs, m);
    shares.into_iter().enumerate().map(|(place, s)| Seat::drawn(&Run { circuit, place, context, seed: m.key() }, &group, s).unwrap()).collect()
}

/// Every kind of gate, and little of each: `(a b + c^2) + 5a`, its lowest three bits, two of them and a bit of `d` as a word of 32, and that times `e`.
pub fn small() -> Circuit {
    let gates = vec![
        Gate::Dot { k: 64, of: vec![(0, 1), (2, 2)] },                 // 7
        Gate::Lin { k: 64, add: 9, of: vec![(1, 7), (5, 0)] },         // 8
        Gate::Split { k: 64, of: 8 },                                  // 9 to 72
        Gate::Dot { k: 1, of: vec![(9, 3), (10, 11)] },                // 73
        Gate::Lin { k: 1, add: 1, of: vec![(1, 73), (1, 4), (0, 5)] }, // 74
        Gate::Join { k: 32, of: vec![(0, 74), (1, 9), (31, 11)] },     // 75
        Gate::Dot { k: 32, of: vec![(75, 6)] },                        // 76
        Gate::Low { k: 32, of: 8 },                                    // 77
        Gate::Lin { k: 32, add: 0, of: vec![(1, 76), (3, 77)] },       // 78
    ];
    Circuit { inputs: vec![64, 64, 64, 3, 32], gates, outputs: vec![(64, vec![8]), (32, vec![78]), (1, vec![74]), (2, vec![10, 73])] }
}
pub const SMALL: [u64; 5] = [0x0123_4567_89ab_cdef, 0xffff_ffff_0000_0003, 77, 5, 0xdead_beef];
