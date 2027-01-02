//! The circuit for one who computes on encrypted bits (`circuit-keyed-v1`, docs/SECRET_PROGRAMS.md §4.5).
//!
//! There every gate costs the same long time, an XOR as much as an AND, while three inputs cost no more than two, and turning a bit around costs nothing. So numbers are added with two gates a bit,
//! "most of three" and "odd of three", and a comparison takes one.

use crate::circuit::{put, Circuit, Line};
use chronolog_wires::Gate;
use std::collections::BTreeMap;

/// 0 and 1 are themselves. Else twice the wire's number plus one, and one more where it is turned around: the inputs' bits are the first wires, then one for each gate.
type Lit = u32;
const ZERO: Lit = 0;
const ONE: Lit = 1;
fn lit(wire: usize) -> Lit {
    2 * (wire as u32 + 1)
}
/// The wire, if it is one.
fn wire(l: Lit) -> Option<usize> {
    (l as usize / 2).checked_sub(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Most = 1,
    Odd = 2,
    Pick = 3,
}
type Made = (Kind, [Lit; 3]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyed {
    inputs: Vec<u8>,
    gates: Vec<Made>,
    outputs: Vec<Vec<Lit>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub gates: usize,
    /// Bootstrappings: one for a gate, and two for a choice. This is the time.
    pub turns: usize,
    /// Gates behind each other.
    pub layers: usize,
}

struct Maker {
    first: usize,
    gates: Vec<Made>,
    seen: BTreeMap<Made, Lit>,
}

/// Each gate has one spelling here, so what is worked out twice is made once.
impl Maker {
    fn push(&mut self, kind: Kind, of: [Lit; 3]) -> Lit {
        let next = lit(self.first + self.gates.len());
        let at = *self.seen.entry((kind, of)).or_insert(next);
        if at == next {
            self.gates.push((kind, of));
        }
        at
    }
    fn most(&mut self, mut of: [Lit; 3]) -> Lit {
        of.sort_unstable();
        let [a, b, c] = of;
        // Two that are the same decide, and two that are opposites leave it to the third. 0 and 1 are opposites too, and all of these are neighbours
        if a == b || b == c {
            return b;
        }
        if a ^ 1 == b {
            return c;
        }
        if b ^ 1 == c {
            return a;
        }
        // Of three turned around it is the opposite
        let turned = a & 1;
        self.push(Kind::Most, of.map(|l| l ^ turned)) ^ turned
    }
    fn odd(&mut self, of: [Lit; 3]) -> Lit {
        let turned = of.iter().fold(0, |t, l| t ^ (l & 1));
        let mut of = of.map(|l| l & !1);
        of.sort_unstable();
        let [a, b, c] = of;
        let odd = if a == b {
            c
        } else if b == c {
            a
        } else {
            self.push(Kind::Odd, of)
        };
        odd ^ turned
    }
    fn and(&mut self, a: Lit, b: Lit) -> Lit {
        self.most([ZERO, a, b])
    }
    fn or(&mut self, a: Lit, b: Lit) -> Lit {
        self.most([ONE, a, b])
    }
    fn pick(&mut self, on: Lit, then: Lit, other: Lit) -> Lit {
        if on < 2 {
            return if on == ONE { then } else { other };
        }
        if on & 1 == 1 {
            return self.pick(on ^ 1, other, then);
        }
        if then == other {
            return then;
        }
        if then == other ^ 1 {
            return self.odd([ZERO, on, other]);
        }
        // Where `on` decides what one of them is, it is known there
        if then == ONE || then == on {
            return self.or(on, other);
        }
        if then == ZERO || then == on ^ 1 {
            return self.and(on ^ 1, other);
        }
        if other == ZERO || other == on {
            return self.and(on, then);
        }
        if other == ONE || other == on ^ 1 {
            return self.or(on ^ 1, then);
        }
        let turned = then & 1;
        self.push(Kind::Pick, [on, then ^ turned, other ^ turned]) ^ turned
    }
    /// The sum with `carry`, and what is carried out of it.
    fn add(&mut self, a: &[Lit], b: &[Lit], mut carry: Lit) -> (Vec<Lit>, Lit) {
        let sum = a.iter().zip(b).map(|(a, b)| {
            let bit = self.odd([*a, *b, carry]);
            carry = self.most([*a, *b, carry]);
            bit
        });
        (sum.collect(), carry)
    }
    /// `a - b`, and whether a is less.
    fn sub(&mut self, a: &[Lit], b: &[Lit]) -> (Vec<Lit>, Lit) {
        let b: Vec<Lit> = b.iter().map(|b| b ^ 1).collect();
        let (v, enough) = self.add(a, &b, ONE);
        (v, enough ^ 1)
    }
    fn mul(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let n = a.len();
        // All products of two bits, by their place. Three of a place become one there and one in the next, until there are two
        let mut places: Vec<Vec<Lit>> = vec![Vec::new(); n];
        for (i, a) in a.iter().enumerate() {
            for (place, b) in places[i..].iter_mut().zip(b) {
                let v = self.and(*a, *b);
                if v != ZERO {
                    place.push(v);
                }
            }
        }
        while places.iter().any(|p| p.len() > 2) {
            let mut next: Vec<Vec<Lit>> = vec![Vec::new(); n];
            for (i, place) in places.iter().enumerate() {
                let mut threes = place.chunks_exact(3);
                for t in &mut threes {
                    let t = [t[0], t[1], t[2]];
                    next[i].push(self.odd(t));
                    if i + 1 < n {
                        next[i + 1].push(self.most(t));
                    }
                }
                next[i].extend_from_slice(threes.remainder());
            }
            places = next;
        }
        let side = |k: usize| -> Vec<Lit> { places.iter().map(|p| p.get(k).copied().unwrap_or(ZERO)).collect() };
        self.add(&side(0), &side(1), ZERO).0
    }
    /// In pairs, then pairs of pairs.
    fn all(&mut self, mut bits: Vec<Lit>) -> Lit {
        while bits.len() > 1 {
            bits = bits.chunks(2).map(|p| if p.len() == 2 { self.and(p[0], p[1]) } else { p[0] }).collect();
        }
        bits[0]
    }
}

pub fn to_keyed(circuit: &Circuit) -> Result<Keyed, String> {
    circuit.widths()?;
    let mut values: Vec<Vec<Lit>> = Vec::with_capacity(circuit.inputs.len() + circuit.lines.len());
    let mut first = 0;
    for width in &circuit.inputs {
        values.push((first..first + usize::from(*width)).map(lit).collect());
        first += usize::from(*width);
    }
    let mut m = Maker { first, gates: Vec::new(), seen: BTreeMap::new() };
    for line in &circuit.lines {
        // A line gives at most 64 bits of some 7,000 gates, and a name has room for 2^31
        if first + m.gates.len() > 1 << 30 {
            return Err("more gates than a circuit of this kind can have".into());
        }
        let at = |w: u32| &values[w as usize][..];
        let v: Vec<Lit> = match *line {
            Line::Number { width, value } => (0..width).map(|i| (value >> i & 1) as Lit).collect(),
            Line::Gate(Gate::Add { a, b, .. }) => m.add(at(a), at(b), ZERO).0,
            Line::Gate(Gate::Sub { a, b, .. }) => m.sub(at(a), at(b)).0,
            Line::Gate(Gate::Mul { a, b, .. }) => m.mul(at(a), at(b)),
            Line::Gate(Gate::And { a, b, .. }) => at(a).iter().zip(at(b)).map(|(a, b)| m.and(*a, *b)).collect(),
            Line::Gate(Gate::Xor { a, b, .. }) => at(a).iter().zip(at(b)).map(|(a, b)| m.odd([ZERO, *a, *b])).collect(),
            Line::Gate(Gate::Equal { a, b, .. }) => {
                let same = at(a).iter().zip(at(b)).map(|(a, b)| m.odd([ONE, *a, *b])).collect();
                vec![m.all(same)]
            }
            Line::Gate(Gate::Less { a, b, .. }) => vec![m.sub(at(a), at(b)).1],
            Line::Gate(Gate::Select { on, then, other, .. }) => {
                let on = at(on)[0];
                at(then).iter().zip(at(other)).map(|(t, o)| m.pick(on, *t, *o)).collect()
            }
            Line::Gate(Gate::Slice { of, low, width }) => at(of)[low as usize..low as usize + width as usize].to_vec(),
            Line::Gate(Gate::Concat { low, high, .. }) => at(low).iter().chain(at(high)).copied().collect(),
            Line::Gate(Gate::Spread { bit, width }) => vec![at(bit)[0]; width as usize],
        };
        values.push(v);
    }
    let outputs = circuit.outputs.iter().map(|w| values[*w as usize].clone()).collect();
    Ok(Keyed { inputs: circuit.inputs.clone(), gates: m.gates, outputs }.needed())
}

impl Keyed {
    fn first(&self) -> usize {
        self.inputs.iter().map(|w| usize::from(*w)).sum()
    }
    /// Without the gates that no output needs, such as the sums of a comparison.
    fn needed(self) -> Keyed {
        let first = self.first();
        let mut used = vec![false; first + self.gates.len()];
        for w in self.outputs.iter().flatten().filter_map(|l| wire(*l)) {
            used[w] = true;
        }
        for (i, (_, of)) in self.gates.iter().enumerate().rev() {
            if used[first + i] {
                for w in of.iter().filter_map(|l| wire(*l)) {
                    used[w] = true;
                }
            }
        }
        let mut place: Vec<usize> = (0..used.len()).collect();
        let moved = |l: Lit, place: &[usize]| wire(l).map_or(l, |w| lit(place[w]) | (l & 1));
        let mut gates = Vec::new();
        for (i, (kind, of)) in self.gates.iter().enumerate() {
            if used[first + i] {
                place[first + i] = first + gates.len();
                gates.push((*kind, of.map(|l| moved(l, &place))));
            }
        }
        let outputs = self.outputs.iter().map(|o| o.iter().map(|l| moved(*l, &place)).collect()).collect();
        Keyed { inputs: self.inputs, gates, outputs }
    }

    pub fn cost(&self) -> Cost {
        let mut depth = vec![0usize; self.first()];
        for (_, of) in &self.gates {
            depth.push(1 + of.iter().filter_map(|l| wire(*l)).map(|w| depth[w]).max().unwrap_or(0));
        }
        let picks = self.gates.iter().filter(|(kind, _)| *kind == Kind::Pick).count();
        Cost { gates: self.gates.len(), turns: self.gates.len() + picks, layers: depth.into_iter().max().unwrap_or(0) }
    }

    pub fn encode(&self) -> Vec<u8> {
        // How far back it is, so that a file is mostly small numbers
        let to = |l: Lit, here: usize| wire(l).map_or(u64::from(l), |w| (2 * (here - w) as u64) | u64::from(l & 1));
        let mut out = b"clgkey01".to_vec();
        put(&mut out, self.inputs.len() as u64);
        out.extend_from_slice(&self.inputs);
        put(&mut out, self.gates.len() as u64);
        let first = self.first();
        for (i, (kind, of)) in self.gates.iter().enumerate() {
            out.push(*kind as u8);
            of.iter().for_each(|l| put(&mut out, to(*l, first + i)));
        }
        put(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.push(o.len() as u8);
            o.iter().for_each(|l| put(&mut out, to(*l, first + self.gates.len())));
        }
        out
    }
}
