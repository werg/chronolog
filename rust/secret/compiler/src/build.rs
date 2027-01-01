//! Wires: values of which some are known, and the gates of the others.
//!
//! `gate` returns a value that is what the gate gives, for all inputs; often a simpler one than the gate itself. That sentence is all that the compiler's correctness needs of this file
//! (`Reads.gate` in `proof/SecretPrograms.lean`), and `tests/rules.rs` tries it on every input of small graphs.

use crate::circuit::{operands, width_of, Circuit, Line, Wire};
use chronolog_wires::{apply, mask, Gate, Values};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum V {
    Known(u64),
    Wire(u32),
}
use V::{Known, Wire as W};

pub struct Wires {
    /// None: an input.
    nodes: Vec<Option<Gate<V>>>,
    widths: Vec<u8>,
    /// A gate that is there already isn't made again.
    seen: BTreeMap<Gate<V>, u32>,
    inputs: usize,
    limit: usize,
}

/// How many bits a number needs.
fn bits(n: u64) -> u8 {
    (64 - n.leading_zeros()) as u8
}

impl Wires {
    pub fn new(inputs: &[u8], limit: usize) -> Self {
        Wires { nodes: vec![None; inputs.len()], widths: inputs.to_vec(), seen: BTreeMap::new(), inputs: inputs.len(), limit }
    }
    fn push(&mut self, g: Gate<V>) -> V {
        if let Some(there) = self.seen.get(&g) {
            return W(*there);
        }
        // A value of another width than its gate says would be a mistake of ours, and a wrong circuit
        let width = width_of(&g, |v, wanted| match v {
            Known(n) => n <= mask(wanted),
            W(w) => self.widths[w as usize] == wanted,
        });
        let width = width.unwrap_or_else(|| panic!("widths don't fit: {g:?}"));
        let wire = self.nodes.len() as u32;
        self.nodes.push(Some(g));
        self.widths.push(width);
        self.seen.insert(g, wire);
        W(wire)
    }
    fn node(&self, v: V) -> Option<Gate<V>> {
        match v {
            W(w) => self.nodes[w as usize],
            Known(_) => None,
        }
    }
    /// So many of its lowest bits say everything: those above are 0.
    fn size(&self, v: V) -> u8 {
        match v {
            Known(n) => bits(n),
            W(w) => match self.nodes[w as usize] {
                Some(Gate::Concat { low, high: Known(0), .. }) => self.size(low),
                Some(Gate::Concat { low_width, high: Known(n), .. }) => low_width + bits(n),
                _ => self.widths[w as usize],
            },
        }
    }
    fn low(&mut self, v: V, width: u8) -> V {
        self.gate(Gate::Slice { of: v, low: 0, width })
    }
    fn above(&mut self, v: V, from: u8, width: u8) -> V {
        if from == width {
            return v;
        }
        self.gate(Gate::Concat { low: v, low_width: from, high: Known(0), high_width: width - from })
    }
    /// Two values next to each other, if together they are one that is there without a `Concat`.
    fn join(&mut self, low: V, low_width: u8, high: V, high_width: u8) -> Option<V> {
        if let (Known(l), Known(h)) = (low, high) {
            return Some(Known(l | h << low_width));
        }
        match (self.node(low), self.node(high)) {
            (Some(Gate::Slice { of: a, low: at, .. }), Some(Gate::Slice { of: b, low: next, .. })) if a == b && at + low_width == next => {
                Some(self.gate(Gate::Slice { of: a, low: at, width: low_width + high_width }))
            }
            (Some(Gate::Spread { bit: a, .. }), Some(Gate::Spread { bit: b, .. })) if a == b => Some(self.gate(Gate::Spread { bit: a, width: low_width + high_width })),
            _ => None,
        }
    }

    fn simpler(&mut self, g: Gate<V>) -> V {
        match g {
            Gate::Add { width, a, b } => {
                let (a, b) = if a < b { (b, a) } else { (a, b) };
                // A known one is now `b`
                if b == Known(0) {
                    return a;
                }
                self.push(Gate::Add { width, a, b })
            }
            Gate::Sub { width, a, b } => {
                if b == Known(0) {
                    return a;
                }
                if a == b {
                    return Known(0);
                }
                // 0 - bit: how a mask is made
                if a == Known(0) && self.size(b) == 1 {
                    let bit = self.low(b, 1);
                    return self.gate(Gate::Spread { bit, width });
                }
                self.push(Gate::Sub { width, a, b })
            }
            Gate::Mul { width, a, b } => {
                let (a, b) = if a < b { (b, a) } else { (a, b) };
                match b {
                    Known(0) => return Known(0),
                    Known(1) => return a,
                    Known(n) if n & (n - 1) == 0 => {
                        let k = n.trailing_zeros() as u8;
                        let kept = self.low(a, width - k);
                        return self.gate(Gate::Concat { low: Known(0), low_width: k, high: kept, high_width: width - k });
                    }
                    _ => {}
                }
                self.push(Gate::Mul { width, a, b })
            }
            Gate::And { width, a, b } => {
                let (a, b) = if a < b { (b, a) } else { (a, b) };
                if a == b || b == Known(mask(width)) {
                    return a;
                }
                let n = self.size(a).min(self.size(b));
                if n == 0 {
                    return Known(0);
                }
                if n < width {
                    let (a, b) = (self.low(a, n), self.low(b, n));
                    let v = self.gate(Gate::And { width: n, a, b });
                    return self.above(v, n, width);
                }
                // A mask of one bit chooses
                if width > 1 {
                    if let Some(Gate::Spread { bit, .. }) = self.node(a) {
                        return self.gate(Gate::Select { width, on: bit, then: b, other: Known(0) });
                    }
                    if let Some(Gate::Spread { bit, .. }) = self.node(b) {
                        return self.gate(Gate::Select { width, on: bit, then: a, other: Known(0) });
                    }
                }
                self.push(Gate::And { width, a, b })
            }
            Gate::Xor { width, a, b } => {
                let (a, b) = if a < b { (b, a) } else { (a, b) };
                if b == Known(0) {
                    return a;
                }
                if a == b {
                    return Known(0);
                }
                let n = self.size(a).max(self.size(b));
                if n < width {
                    let (a, b) = (self.low(a, n), self.low(b, n));
                    let v = self.gate(Gate::Xor { width: n, a, b });
                    return self.above(v, n, width);
                }
                // Where one of them has nothing, the other is there as it is: so bytes put together with OR are one number again
                for (p, q) in [(a, b), (b, a)] {
                    if let Some(Gate::Concat { low, low_width, high, high_width }) = self.node(p) {
                        if low == Known(0) || high == Known(0) {
                            let (l, h) = (self.low(q, low_width), self.gate(Gate::Slice { of: q, low: low_width, width: high_width }));
                            let low = self.gate(Gate::Xor { width: low_width, a: low, b: l });
                            let high = self.gate(Gate::Xor { width: high_width, a: high, b: h });
                            return self.gate(Gate::Concat { low, low_width, high, high_width });
                        }
                    }
                }
                if let (Known(n), Some(Gate::Xor { a: inner, b: Known(m), .. })) = (b, self.node(a)) {
                    return self.gate(Gate::Xor { width, a: inner, b: Known(n ^ m) });
                }
                self.push(Gate::Xor { width, a, b })
            }
            Gate::Equal { width, a, b } => {
                let (a, b) = if a < b { (b, a) } else { (a, b) };
                if a == b {
                    return Known(1);
                }
                let size = self.size(a);
                if let Known(n) = b {
                    if bits(n) > size {
                        return Known(0);
                    }
                    if size == 1 {
                        let bit = self.low(a, 1);
                        return self.gate(Gate::Xor { width: 1, a: bit, b: Known(1 ^ n) });
                    }
                }
                let n = size.max(self.size(b));
                if n < width {
                    let (a, b) = (self.low(a, n), self.low(b, n));
                    return self.gate(Gate::Equal { width: n, a, b });
                }
                self.push(Gate::Equal { width, a, b })
            }
            Gate::Less { width, a, b } => {
                if a == b || b == Known(0) || a == Known(mask(width)) {
                    return Known(0);
                }
                if b == Known(1) {
                    return self.gate(Gate::Equal { width, a, b: Known(0) });
                }
                if a == Known(0) {
                    let none = self.gate(Gate::Equal { width, a: b, b: Known(0) });
                    return self.gate(Gate::Xor { width: 1, a: none, b: Known(1) });
                }
                let (sa, sb) = (self.size(a), self.size(b));
                if let Known(n) = b {
                    if bits(n) > sa {
                        return Known(1);
                    }
                }
                if let Known(n) = a {
                    if bits(n) > sb {
                        return Known(0);
                    }
                }
                let n = sa.max(sb);
                if n < width {
                    let (a, b) = (self.low(a, n), self.low(b, n));
                    return self.gate(Gate::Less { width: n, a, b });
                }
                self.push(Gate::Less { width, a, b })
            }
            Gate::Select { width, on, then, other } => {
                if then == other {
                    return then;
                }
                match on {
                    Known(0) => return other,
                    Known(_) => return then,
                    W(_) => {}
                }
                if let Some(Gate::Xor { a, b: Known(1), .. }) = self.node(on) {
                    return self.gate(Gate::Select { width, on: a, then: other, other: then });
                }
                if other == Known(0) && then == Known(mask(width)) {
                    return self.gate(Gate::Spread { bit: on, width });
                }
                if width == 1 && then == Known(0) && other == Known(1) {
                    return self.gate(Gate::Xor { width: 1, a: on, b: Known(1) });
                }
                let n = self.size(then).max(self.size(other));
                if n < width {
                    let (then, other) = (self.low(then, n), self.low(other, n));
                    let v = self.gate(Gate::Select { width: n, on, then, other });
                    return self.above(v, n, width);
                }
                self.push(Gate::Select { width, on, then, other })
            }
            Gate::Slice { of, low, width } => {
                let W(w) = of else { unreachable!("what is known is done at once") };
                if width == self.widths[w as usize] {
                    return of;
                }
                match self.nodes[w as usize] {
                    Some(Gate::Slice { of, low: before, .. }) => self.gate(Gate::Slice { of, low: before + low, width }),
                    Some(Gate::Spread { bit, .. }) => self.gate(Gate::Spread { bit, width }),
                    Some(Gate::Concat { low: l, low_width, high: h, .. }) => {
                        if low + width <= low_width {
                            self.gate(Gate::Slice { of: l, low, width })
                        } else if low >= low_width {
                            self.gate(Gate::Slice { of: h, low: low - low_width, width })
                        } else {
                            let first = low_width - low;
                            let l = self.gate(Gate::Slice { of: l, low, width: first });
                            let h = self.gate(Gate::Slice { of: h, low: 0, width: width - first });
                            self.gate(Gate::Concat { low: l, low_width: first, high: h, high_width: width - first })
                        }
                    }
                    _ => self.push(Gate::Slice { of, low, width }),
                }
            }
            Gate::Concat { low, low_width, high, high_width } => {
                if let Some(v) = self.join(low, low_width, high, high_width) {
                    return v;
                }
                // Always the same way round: what is lower is together first
                if let Some(Gate::Concat { low: middle, low_width: m, high: last, high_width: n }) = self.node(high) {
                    let low = self.gate(Gate::Concat { low, low_width, high: middle, high_width: m });
                    return self.gate(Gate::Concat { low, low_width: low_width + m, high: last, high_width: n });
                }
                if let Some(Gate::Concat { low: first, low_width: n, high: middle, high_width: m }) = self.node(low) {
                    if let Some(v) = self.join(middle, m, high, high_width) {
                        return self.gate(Gate::Concat { low: first, low_width: n, high: v, high_width: m + high_width });
                    }
                }
                self.push(Gate::Concat { low, low_width, high, high_width })
            }
            Gate::Spread { bit, width } => {
                if width == 1 {
                    return bit;
                }
                self.push(Gate::Spread { bit, width })
            }
        }
    }

    /// The circuit with these outputs, each of the width beside it: only the gates that they need.
    pub fn finish(&self, outputs: &[V], widths: &[u8]) -> Circuit {
        let mut needed = vec![false; self.nodes.len()];
        for v in outputs {
            if let W(w) = v {
                needed[*w as usize] = true;
            }
        }
        for w in (self.inputs..self.nodes.len()).rev() {
            if needed[w] {
                if let Some(g) = self.nodes[w] {
                    operands(&g, |v, _| {
                        if let W(w) = v {
                            needed[w as usize] = true;
                        }
                    });
                }
            }
        }
        let mut out = Circuit { inputs: self.widths[..self.inputs].to_vec(), lines: Vec::new(), outputs: Vec::new() };
        let mut numbers: BTreeMap<(u8, u64), Wire> = BTreeMap::new();
        let mut place: Vec<Wire> = (0..self.nodes.len() as u32).collect();
        let mut wire_of = |out: &mut Circuit, place: &[Wire], v: V, width: u8| match v {
            W(w) => place[w as usize],
            Known(value) => *numbers.entry((width, value)).or_insert_with(|| {
                out.lines.push(Line::Number { width, value });
                (out.inputs.len() + out.lines.len() - 1) as Wire
            }),
        };
        for w in self.inputs..self.nodes.len() {
            let Some(g) = self.nodes[w].filter(|_| needed[w]) else { continue };
            let g = crate::circuit::map(&g, |v, width| wire_of(&mut out, &place, v, width));
            out.lines.push(Line::Gate(g));
            place[w] = (out.inputs.len() + out.lines.len() - 1) as Wire;
        }
        for (v, width) in outputs.iter().zip(widths) {
            let wire = wire_of(&mut out, &place, *v, *width);
            out.outputs.push(wire);
        }
        out
    }
}

impl Values for Wires {
    type V = V;
    fn number(&mut self, n: u64) -> V {
        Known(n)
    }
    fn known(&self, v: V) -> Option<u64> {
        match v {
            Known(n) => Some(n),
            W(_) => None,
        }
    }
    fn gate(&mut self, g: Gate<V>) -> V {
        // With nothing hidden in it, it is done at once
        let mut all_known = true;
        let numbers = crate::circuit::map(&g, |v, _| match v {
            Known(n) => n,
            W(_) => {
                all_known = false;
                0
            }
        });
        if all_known {
            return Known(apply(numbers));
        }
        self.simpler(g)
    }
    fn full(&self) -> bool {
        self.nodes.len() >= self.limit
    }
}
