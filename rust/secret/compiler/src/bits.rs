//! The same circuit in single bits: what an engine for logic runs (`keyed`, or a binary sharing), and a file that others read ("Bristol Fashion", with XOR, AND and INV, as MP-SPDZ takes it).
//! An XOR and an INV cost such engines next to nothing, an AND is their unit of work, and the longest chain of ANDs is their number of rounds.

use crate::circuit::{Circuit, Line};
use chronolog_wires::Gate;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bit {
    Zero,
    One,
    Wire(u32),
}
use Bit::{One, Wire, Zero};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Logic {
    Xor(u32, u32),
    And(u32, u32),
    Not(u32),
}

/// How numbers are added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adder {
    /// One AND for each bit, one after the other: where each AND costs, as under `keyed`.
    Few,
    /// About `log2` of the width in rounds, for some `width * log2(width)` ANDs: where each round costs, as under `split`.
    Flat,
}

/// The bits of the inputs come first, lowest first, then the gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bits {
    pub inputs: Vec<u8>,
    pub gates: Vec<Logic>,
    pub outputs: Vec<Vec<Bit>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub ands: usize,
    /// ANDs behind each other.
    pub rounds: usize,
    pub gates: usize,
}

struct Maker {
    first: u32,
    gates: Vec<Logic>,
    seen: BTreeMap<Logic, u32>,
    adder: Adder,
}

impl Logics for Maker {
    fn push(&mut self, g: Logic) -> Bit {
        let next = self.first + self.gates.len() as u32;
        let at = *self.seen.entry(g).or_insert(next);
        if at == next {
            self.gates.push(g);
        }
        Wire(at)
    }
    fn turned(&self, w: u32) -> Option<u32> {
        match self.gates.get(w.checked_sub(self.first)? as usize) {
            Some(Logic::Not(before)) => Some(*before),
            _ => None,
        }
    }
    fn adder(&self) -> Adder {
        self.adder
    }
}

/// Arithmetic out of three gates, wherever these are written.
pub(crate) trait Logics {
    fn push(&mut self, g: Logic) -> Bit;
    /// What `w` is the opposite of, if it was made so.
    fn turned(&self, w: u32) -> Option<u32>;
    fn adder(&self) -> Adder;

    fn not(&mut self, a: Bit) -> Bit {
        match a {
            Zero => One,
            One => Zero,
            Wire(w) => match self.turned(w) {
                Some(before) => Wire(before),
                None => self.push(Logic::Not(w)),
            },
        }
    }
    fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Zero, v) | (v, Zero) => v,
            (One, v) | (v, One) => self.not(v),
            (Wire(a), Wire(b)) if a == b => Zero,
            (Wire(a), Wire(b)) => self.push(Logic::Xor(a.min(b), a.max(b))),
        }
    }
    fn and(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Zero, _) | (_, Zero) => Zero,
            (One, v) | (v, One) => v,
            (Wire(a), Wire(b)) if a == b => Wire(a),
            (Wire(a), Wire(b)) => self.push(Logic::And(a.min(b), a.max(b))),
        }
    }
    fn pick(&mut self, on: Bit, then: Bit, other: Bit) -> Bit {
        let differ = self.xor(then, other);
        let change = self.and(on, differ);
        self.xor(other, change)
    }
    /// The sum with `carry` added, and what is carried out of it.
    fn add(&mut self, a: &[Bit], b: &[Bit], carry: Bit) -> (Vec<Bit>, Bit) {
        match self.adder() {
            Adder::Few => {
                let mut c = carry;
                let mut sum = Vec::with_capacity(a.len());
                for (a, b) in a.iter().zip(b) {
                    let (ac, bc) = (self.xor(*a, c), self.xor(*b, c));
                    sum.push(self.xor(ac, *b));
                    let both = self.and(ac, bc);
                    c = self.xor(c, both);
                }
                (sum, c)
            }
            Adder::Flat => {
                // Sklansky's: `made[i]` and `kept[i]` are of ever longer runs of bits that end at i
                let n = a.len();
                let one_of: Vec<Bit> = a.iter().zip(b).map(|(a, b)| self.xor(*a, *b)).collect();
                let mut made: Vec<Bit> = a.iter().zip(b).map(|(a, b)| self.and(*a, *b)).collect();
                let mut kept = one_of.clone();
                // The carry that comes in belongs to the lowest bit, which then keeps none
                let through = self.and(one_of[0], carry);
                made[0] = self.xor(made[0], through);
                kept[0] = Zero;
                let mut run = 1usize;
                while run < n {
                    for i in 0..n {
                        if i / run % 2 == 1 {
                            let below = i / run * run - 1;
                            let through = self.and(kept[i], made[below]);
                            // Never both: a run that makes a carry doesn't keep one
                            made[i] = self.xor(made[i], through);
                            kept[i] = self.and(kept[i], kept[below]);
                        }
                    }
                    run *= 2;
                }
                let mut sum = vec![self.xor(one_of[0], carry)];
                for i in 1..n {
                    sum.push(self.xor(one_of[i], made[i - 1]));
                }
                (sum, made[n - 1])
            }
        }
    }
    /// `a - b`, and whether a is less.
    fn sub(&mut self, a: &[Bit], b: &[Bit]) -> (Vec<Bit>, Bit) {
        let b: Vec<Bit> = b.iter().map(|b| self.not(*b)).collect();
        let (v, enough) = self.add(a, &b, One);
        (v, self.not(enough))
    }
    fn mul(&mut self, a: &[Bit], b: &[Bit]) -> Vec<Bit> {
        let n = a.len();
        // All products of two bits, by their place. Three of a place become one there and one in the next, until there are two
        let mut places: Vec<Vec<Bit>> = vec![Vec::new(); n];
        for i in 0..n {
            for j in 0..n - i {
                let v = self.and(a[i], b[j]);
                if v != Zero {
                    places[i + j].push(v);
                }
            }
        }
        while places.iter().any(|p| p.len() > 2) {
            let mut next: Vec<Vec<Bit>> = vec![Vec::new(); n];
            for (i, place) in places.iter().enumerate() {
                let mut threes = place.chunks_exact(3);
                for t in &mut threes {
                    let (ac, bc) = (self.xor(t[0], t[2]), self.xor(t[1], t[2]));
                    let sum = self.xor(ac, t[1]);
                    next[i].push(sum);
                    if i + 1 < n {
                        let both = self.and(ac, bc);
                        let carry = self.xor(t[2], both);
                        next[i + 1].push(carry);
                    }
                }
                next[i].extend_from_slice(threes.remainder());
            }
            places = next;
        }
        let side = |k: usize| -> Vec<Bit> { places.iter().map(|p| p.get(k).copied().unwrap_or(Zero)).collect() };
        self.add(&side(0), &side(1), Zero).0
    }
    /// In pairs, then pairs of pairs.
    fn all(&mut self, mut bits: Vec<Bit>) -> Bit {
        while bits.len() > 1 {
            bits = bits.chunks(2).map(|p| if p.len() == 2 { self.and(p[0], p[1]) } else { p[0] }).collect();
        }
        bits[0]
    }
}

pub fn to_bits(circuit: &Circuit, adder: Adder) -> Result<Bits, String> {
    circuit.widths()?;
    let mut values: Vec<Vec<Bit>> = Vec::with_capacity(circuit.inputs.len() + circuit.lines.len());
    let mut first = 0u32;
    for width in &circuit.inputs {
        values.push((0..u32::from(*width)).map(|i| Wire(first + i)).collect());
        first += u32::from(*width);
    }
    let mut m = Maker { first, gates: Vec::new(), seen: BTreeMap::new(), adder };
    for line in &circuit.lines {
        let at = |w: u32| &values[w as usize][..];
        let v: Vec<Bit> = match *line {
            Line::Number { width, value } => (0..width).map(|i| if value >> i & 1 == 1 { One } else { Zero }).collect(),
            Line::Gate(Gate::Add { a, b, .. }) => m.add(at(a), at(b), Zero).0,
            Line::Gate(Gate::Sub { a, b, .. }) => m.sub(at(a), at(b)).0,
            Line::Gate(Gate::Mul { a, b, .. }) => m.mul(at(a), at(b)),
            Line::Gate(Gate::And { a, b, .. }) => at(a).iter().zip(at(b)).map(|(a, b)| m.and(*a, *b)).collect(),
            Line::Gate(Gate::Xor { a, b, .. }) => at(a).iter().zip(at(b)).map(|(a, b)| m.xor(*a, *b)).collect(),
            Line::Gate(Gate::Equal { a, b, .. }) => {
                let mut same = Vec::new();
                for (a, b) in at(a).iter().zip(at(b)) {
                    let differ = m.xor(*a, *b);
                    same.push(m.not(differ));
                }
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
    Ok(Bits { inputs: circuit.inputs.clone(), gates: m.gates, outputs }.needed())
}

impl Bits {
    fn first(&self) -> u32 {
        self.inputs.iter().map(|w| u32::from(*w)).sum()
    }
    /// Without the gates that no output needs.
    fn needed(self) -> Bits {
        let first = self.first() as usize;
        let mut used = vec![false; first + self.gates.len()];
        for bit in self.outputs.iter().flatten() {
            if let Wire(w) = bit {
                used[*w as usize] = true;
            }
        }
        for (i, g) in self.gates.iter().enumerate().rev() {
            if used[first + i] {
                match *g {
                    Logic::Xor(a, b) | Logic::And(a, b) => {
                        used[a as usize] = true;
                        used[b as usize] = true;
                    }
                    Logic::Not(a) => used[a as usize] = true,
                }
            }
        }
        let mut place: Vec<u32> = (0..used.len() as u32).collect();
        let mut gates = Vec::new();
        for (i, g) in self.gates.iter().enumerate() {
            if used[first + i] {
                place[first + i] = (first + gates.len()) as u32;
                let to = |w: u32| place[w as usize];
                gates.push(match *g {
                    Logic::Xor(a, b) => Logic::Xor(to(a), to(b)),
                    Logic::And(a, b) => Logic::And(to(a), to(b)),
                    Logic::Not(a) => Logic::Not(to(a)),
                });
            }
        }
        let moved = |b: &Bit| if let Wire(w) = b { Wire(place[*w as usize]) } else { *b };
        let outputs = self.outputs.iter().map(|o| o.iter().map(moved).collect()).collect();
        Bits { inputs: self.inputs, gates, outputs }
    }
    pub fn eval(&self, inputs: &[u64]) -> Vec<u64> {
        let mut v: Vec<bool> = Vec::new();
        for (n, width) in inputs.iter().zip(&self.inputs) {
            v.extend((0..*width).map(|i| n >> i & 1 == 1));
        }
        for g in &self.gates {
            v.push(match *g {
                Logic::Xor(a, b) => v[a as usize] ^ v[b as usize],
                Logic::And(a, b) => v[a as usize] & v[b as usize],
                Logic::Not(a) => !v[a as usize],
            });
        }
        let bit = |b: &Bit| match b {
            Zero => 0,
            One => 1,
            Wire(w) => u64::from(v[*w as usize]),
        };
        self.outputs.iter().map(|o| o.iter().enumerate().map(|(i, b)| bit(b) << i).sum()).collect()
    }
    pub fn cost(&self) -> Cost {
        let mut depth = vec![0usize; self.first() as usize];
        let mut ands = 0;
        for g in &self.gates {
            depth.push(match *g {
                Logic::Xor(a, b) => depth[a as usize].max(depth[b as usize]),
                Logic::And(a, b) => {
                    ands += 1;
                    depth[a as usize].max(depth[b as usize]) + 1
                }
                Logic::Not(a) => depth[a as usize],
            });
        }
        Cost { ands, rounds: depth.into_iter().max().unwrap_or(0), gates: self.gates.len() }
    }
    /// "Bristol Fashion": the outputs are the last wires, in their order, so each is made once more.
    pub fn bristol(&self) -> Result<String, String> {
        let first = self.first();
        if first == 0 {
            return Err("a circuit without inputs has no such file".into());
        }
        let bits: usize = self.outputs.iter().map(Vec::len).sum();
        // Two more wires behind the inputs: a 0 and a 1
        let to = |w: u32| if w < first { w } else { w + 2 };
        let (zero, one) = (first, first + 1);
        let gates = 2 + self.gates.len() + bits;
        let mut out = format!("{gates} {}\n{}", first as usize + gates, self.inputs.len());
        for w in &self.inputs {
            let _ = write!(out, " {w}");
        }
        let _ = write!(out, "\n{}", self.outputs.len());
        for o in &self.outputs {
            let _ = write!(out, " {}", o.len());
        }
        let _ = write!(out, "\n\n2 1 0 0 {zero} XOR\n1 1 {zero} {one} INV\n");
        let mut next = first + 2;
        for g in &self.gates {
            let _ = match *g {
                Logic::Xor(a, b) => writeln!(out, "2 1 {} {} {next} XOR", to(a), to(b)),
                Logic::And(a, b) => writeln!(out, "2 1 {} {} {next} AND", to(a), to(b)),
                Logic::Not(a) => writeln!(out, "1 1 {} {next} INV", to(a)),
            };
            next += 1;
        }
        for bit in self.outputs.iter().flatten() {
            let from = match bit {
                Zero => zero,
                One => one,
                Wire(w) => to(*w),
            };
            let _ = writeln!(out, "2 1 {from} {zero} {next} XOR");
            next += 1;
        }
        Ok(out)
    }
}
