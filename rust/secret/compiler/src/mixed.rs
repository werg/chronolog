//! The same circuit for groups that share numbers: words of 32 and 64 bits for adding and multiplying, single bits for the rest, and what goes between them.
//! Its gates are those of docs/PRIVATE_COMPUTE_PHASE2-4.md §5.2, and nothing else. The file: docs/SECRET_PROGRAMS.md §4.3.

use crate::bits::{Adder, Bit, Logic, Logics};
use crate::circuit::{put, Circuit, Line, Reader};
use chronolog_wires::{mask, Gate};
use std::collections::BTreeMap;

/// `k` is 1, 32 or 64: numbers are counted modulo `2^k`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// `add` and so many times each wire. Nobody has to send anything.
    Lin { k: u8, add: u64, of: Vec<(u64, u32)> },
    /// The sum of products. One round, whatever its length.
    Dot { k: u8, of: Vec<(u32, u32)> },
    /// A word into `k` wires of one bit, lowest first.
    Split { k: u8, of: u32 },
    /// A word of bits, each at its place. Places without a bit have 0.
    Join { k: u8, of: Vec<(u8, u32)> },
}

/// Inputs and outputs of 32 and 64 bits are one wire. Others are as many wires of one bit as they have, lowest first. So may outputs of 32 and 64 bits be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mixed {
    pub inputs: Vec<u8>,
    pub steps: Vec<Step>,
    pub outputs: Vec<(u8, Vec<u32>)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    /// Bits that are sent for products by each of three seats: one for each bit of a result.
    pub product_bits: usize,
    pub split_bits: usize,
    pub join_bits: usize,
    /// Of products, splits and joins behind each other, each counted once.
    pub layers: usize,
}

fn is_word(width: u8) -> bool {
    matches!(width, 32 | 64)
}

/// A sum that isn't written down yet, so that products that are only added become one `Dot`.
#[derive(Clone, Default)]
struct Sum {
    add: u64,
    of: BTreeMap<u32, u64>,
    dots: Vec<(u32, u32)>,
}
impl Sum {
    fn wire(w: u32) -> Self {
        Sum { of: BTreeMap::from([(w, 1)]), ..Sum::default() }
    }
    fn is_known(&self) -> bool {
        self.of.is_empty() && self.dots.is_empty()
    }
}
/// A value in one of its two forms, or in both.
struct Val {
    width: u8,
    word: Option<Sum>,
    bits: Option<Vec<Bit>>,
}

#[derive(Default)]
struct Mixer {
    steps: Vec<Step>,
    next: u32,
    logic: BTreeMap<Logic, u32>,
    turned: BTreeMap<u32, u32>,
    joined: BTreeMap<(u8, u32), u32>,
}
impl Logics for Mixer {
    fn push(&mut self, g: Logic) -> Bit {
        if let Some(there) = self.logic.get(&g) {
            return Bit::Wire(*there);
        }
        let w = self.step(match g {
            Logic::Xor(a, b) => Step::Lin { k: 1, add: 0, of: vec![(1, a), (1, b)] },
            Logic::And(a, b) => Step::Dot { k: 1, of: vec![(a, b)] },
            Logic::Not(a) => Step::Lin { k: 1, add: 1, of: vec![(1, a)] },
        });
        if let Logic::Not(a) = g {
            self.turned.insert(w, a);
        }
        self.logic.insert(g, w);
        Bit::Wire(w)
    }
    fn turned(&self, w: u32) -> Option<u32> {
        self.turned.get(&w).copied()
    }
    fn adder(&self) -> Adder {
        Adder::Flat
    }
}
impl Mixer {
    fn step(&mut self, step: Step) -> u32 {
        let w = self.next;
        self.next += wires(&step);
        self.steps.push(step);
        w
    }
    /// The wire that a sum is on.
    fn write(&mut self, k: u8, sum: &Sum) -> u32 {
        let mut of = sum.of.clone();
        if !sum.dots.is_empty() {
            let dot = self.step(Step::Dot { k, of: sum.dots.clone() });
            of.insert(dot, 1);
        }
        if let (Some((w, 1)), 1, 0) = (of.iter().next().map(|(w, c)| (*w, *c)), of.len(), sum.add) {
            return w;
        }
        self.step(Step::Lin { k, add: sum.add, of: of.into_iter().map(|(w, c)| (c, w)).collect() })
    }
    /// As a word, written down.
    fn word(&mut self, v: &mut Val) -> u32 {
        let sum = self.sum(v);
        let w = self.write(v.width, &sum);
        v.word = Some(Sum::wire(w));
        w
    }
    fn sum(&mut self, v: &mut Val) -> Sum {
        if let Some(sum) = &v.word {
            return sum.clone();
        }
        let mut sum = Sum::default();
        let mut of = Vec::new();
        for (i, bit) in v.bits.iter().flatten().enumerate() {
            match bit {
                Bit::Zero => {}
                Bit::One => sum.add |= 1 << i,
                Bit::Wire(w) => of.push((i as u8, *w)),
            }
        }
        if !of.is_empty() {
            let w = self.step(Step::Join { k: v.width, of });
            sum.of.insert(w, 1);
        }
        v.word = Some(sum.clone());
        sum
    }
    /// Without products that aren't written down: for a use that can't take them over.
    fn plain(&mut self, v: &mut Val) -> Sum {
        let sum = self.sum(v);
        if sum.dots.is_empty() {
            return sum;
        }
        Sum::wire(self.word(v))
    }
    fn bits(&mut self, v: &mut Val) -> Vec<Bit> {
        if let Some(bits) = &v.bits {
            return bits.clone();
        }
        let sum = self.sum(v);
        let bits: Vec<Bit> = if sum.is_known() {
            known(v.width, sum.add)
        } else {
            let of = self.word(v);
            let first = self.step(Step::Split { k: v.width, of });
            (0..u32::from(v.width)).map(|i| Bit::Wire(first + i)).collect()
        };
        v.bits = Some(bits.clone());
        bits
    }
    /// A bit as a word.
    fn lift(&mut self, k: u8, bit: u32) -> u32 {
        if let Some(there) = self.joined.get(&(k, bit)) {
            return *there;
        }
        let w = self.step(Step::Join { k, of: vec![(0, bit)] });
        self.joined.insert((k, bit), w);
        w
    }
    /// A wire for a bit, also for one that is known.
    fn bit_wire(&mut self, bit: Bit) -> u32 {
        match bit {
            Bit::Wire(w) => w,
            Bit::Zero => self.step(Step::Lin { k: 1, add: 0, of: Vec::new() }),
            Bit::One => self.step(Step::Lin { k: 1, add: 1, of: Vec::new() }),
        }
    }
}

fn known(width: u8, n: u64) -> Vec<Bit> {
    (0..width).map(|i| if n >> i & 1 == 1 { Bit::One } else { Bit::Zero }).collect()
}
/// `a + times * b`. Products only where `times` is 1.
fn plus(k: u8, mut a: Sum, b: Sum, times: u64) -> Sum {
    a.add = a.add.wrapping_add(b.add.wrapping_mul(times)) & mask(k);
    for (w, c) in b.of {
        let sum = a.of.entry(w).or_insert(0);
        *sum = sum.wrapping_add(c.wrapping_mul(times)) & mask(k);
    }
    a.of.retain(|_, c| *c != 0);
    a.dots.extend(b.dots);
    a
}
fn wires(step: &Step) -> u32 {
    match step {
        Step::Split { k, .. } => u32::from(*k),
        _ => 1,
    }
}
/// The wires of an input, and of an output that is no word.
fn pieces(width: u8) -> u32 {
    if is_word(width) {
        1
    } else {
        u32::from(width)
    }
}

pub fn to_mixed(circuit: &Circuit) -> Result<Mixed, String> {
    circuit.widths()?;
    let mut uses = vec![0usize; circuit.inputs.len() + circuit.lines.len()];
    for line in &circuit.lines {
        if let Line::Gate(g) = line {
            crate::circuit::operands(g, |w, _| uses[w as usize] += 1);
        }
    }
    for w in &circuit.outputs {
        uses[*w as usize] += 1;
    }
    let mut m = Mixer::default();
    let mut vals: Vec<Val> = Vec::with_capacity(uses.len());
    for width in &circuit.inputs {
        let first = m.next;
        m.next += pieces(*width);
        vals.push(if is_word(*width) {
            Val { width: *width, word: Some(Sum::wire(first)), bits: None }
        } else {
            Val { width: *width, word: None, bits: Some((first..m.next).map(Bit::Wire).collect()) }
        });
    }
    for line in &circuit.lines {
        let val = match *line {
            Line::Number { width, value } => Val { width, word: is_word(width).then(|| Sum { add: value, ..Sum::default() }), bits: Some(known(width, value)) },
            Line::Gate(g) => gate(&mut m, &mut vals, g),
        };
        vals.push(val);
        // What more than one wants is worked out once
        let here = vals.len() - 1;
        if uses[here] > 1 && vals[here].word.as_ref().is_some_and(|s| !s.dots.is_empty()) {
            m.word(&mut vals[here]);
        }
    }
    let mut outputs = Vec::new();
    for w in &circuit.outputs {
        let v = &mut vals[*w as usize];
        let wires = if v.word.is_some() { vec![m.word(v)] } else { m.bits(v).into_iter().map(|b| m.bit_wire(b)).collect() };
        outputs.push((v.width, wires));
    }
    Ok(Mixed { inputs: circuit.inputs.clone(), steps: m.steps, outputs }.needed())
}

fn gate(m: &mut Mixer, vals: &mut [Val], g: Gate<u32>) -> Val {
    let (width, bits) = match g {
        Gate::Add { width, a, b } if is_word(width) => {
            let sum = plus(width, m.sum(&mut vals[a as usize]), m.sum(&mut vals[b as usize]), 1);
            return Val { width, word: Some(sum), bits: None };
        }
        Gate::Sub { width, a, b } if is_word(width) => {
            let sum = plus(width, m.sum(&mut vals[a as usize]), m.plain(&mut vals[b as usize]), u64::MAX);
            return Val { width, word: Some(sum), bits: None };
        }
        Gate::Mul { width, a, b } if is_word(width) => {
            let (x, y) = (m.plain(&mut vals[a as usize]), m.plain(&mut vals[b as usize]));
            let sum = if x.is_known() {
                plus(width, Sum::default(), y, x.add)
            } else if y.is_known() {
                plus(width, Sum::default(), x, y.add)
            } else {
                Sum { dots: vec![(m.word(&mut vals[a as usize]), m.word(&mut vals[b as usize]))], ..Sum::default() }
            };
            return Val { width, word: Some(sum), bits: None };
        }
        // Both are words, and at least one of them nothing else: `other + on * (then - other)`
        Gate::Select { width, on, then, other } if word_only(vals, width, then, other) => {
            let on = m.bits(&mut vals[on as usize])[0];
            let (t, o) = (m.plain(&mut vals[then as usize]), m.plain(&mut vals[other as usize]));
            let sum = match on {
                Bit::Zero => o,
                Bit::One => t,
                Bit::Wire(on) => {
                    let differ = plus(width, t, o.clone(), u64::MAX);
                    let (on, differ) = (m.lift(width, on), m.write(width, &differ));
                    Sum { dots: vec![(on, differ)], ..o }
                }
            };
            return Val { width, word: Some(sum), bits: None };
        }
        // One word to take apart, where there would be two
        Gate::Equal { width, a, b } if word_only(vals, width, a, b) => {
            let differ = plus(width, m.sum(&mut vals[a as usize]), m.plain(&mut vals[b as usize]), u64::MAX);
            let differ = m.bits(&mut Val { width, word: Some(differ), bits: None });
            let same = differ.into_iter().map(|b| m.not(b)).collect();
            (1, vec![m.all(same)])
        }
        Gate::Add { width, a, b } => {
            let (a, b) = two(m, vals, a, b);
            (width, m.add(&a, &b, Bit::Zero).0)
        }
        Gate::Sub { width, a, b } => {
            let (a, b) = two(m, vals, a, b);
            (width, m.sub(&a, &b).0)
        }
        Gate::Mul { width, a, b } => {
            let (a, b) = two(m, vals, a, b);
            (width, m.mul(&a, &b))
        }
        Gate::And { width, a, b } => {
            let (a, b) = two(m, vals, a, b);
            (width, a.iter().zip(&b).map(|(a, b)| m.and(*a, *b)).collect())
        }
        Gate::Xor { width, a, b } => {
            let (a, b) = two(m, vals, a, b);
            (width, a.iter().zip(&b).map(|(a, b)| m.xor(*a, *b)).collect())
        }
        Gate::Equal { a, b, .. } => {
            let (a, b) = two(m, vals, a, b);
            let mut same = Vec::new();
            for (a, b) in a.iter().zip(&b) {
                let differ = m.xor(*a, *b);
                same.push(m.not(differ));
            }
            (1, vec![m.all(same)])
        }
        Gate::Less { a, b, .. } => {
            let (a, b) = two(m, vals, a, b);
            (1, vec![m.sub(&a, &b).1])
        }
        Gate::Select { width, on, then, other } => {
            let on = m.bits(&mut vals[on as usize])[0];
            let (t, o) = two(m, vals, then, other);
            (width, t.iter().zip(&o).map(|(t, o)| m.pick(on, *t, *o)).collect())
        }
        Gate::Slice { of, low, width } => (width, m.bits(&mut vals[of as usize])[low as usize..low as usize + width as usize].to_vec()),
        Gate::Concat { low, low_width, high, high_width } => {
            let (mut l, h) = two(m, vals, low, high);
            l.extend(h);
            (low_width + high_width, l)
        }
        Gate::Spread { bit, width } => (width, vec![m.bits(&mut vals[bit as usize])[0]; width as usize]),
    };
    Val { width, word: None, bits: Some(bits) }
}
fn two(m: &mut Mixer, vals: &mut [Val], a: u32, b: u32) -> (Vec<Bit>, Vec<Bit>) {
    (m.bits(&mut vals[a as usize]), m.bits(&mut vals[b as usize]))
}
/// Whether both are there as words, and not both as bits too.
fn word_only(vals: &[Val], width: u8, a: u32, b: u32) -> bool {
    let (a, b) = (&vals[a as usize], &vals[b as usize]);
    is_word(width) && a.word.is_some() && b.word.is_some() && (a.bits.is_none() || b.bits.is_none())
}

impl Step {
    pub fn k(&self) -> u8 {
        match self {
            Step::Lin { k, .. } | Step::Dot { k, .. } | Step::Split { k, .. } | Step::Join { k, .. } => *k,
        }
    }
    /// Each wire that it uses, with the `k` that it has to have.
    fn uses(&self, mut f: impl FnMut(&u32, u8)) {
        match self {
            Step::Lin { k, of, .. } => of.iter().for_each(|(_, w)| f(w, *k)),
            Step::Dot { k, of } => of.iter().for_each(|(a, b)| {
                f(a, *k);
                f(b, *k);
            }),
            Step::Split { k, of } => f(of, *k),
            Step::Join { of, .. } => of.iter().for_each(|(_, w)| f(w, 1)),
        }
    }
    fn moved(self, to: impl Fn(u32) -> u32) -> Step {
        match self {
            Step::Lin { k, add, of } => Step::Lin { k, add, of: of.into_iter().map(|(c, w)| (c, to(w))).collect() },
            Step::Dot { k, of } => Step::Dot { k, of: of.into_iter().map(|(a, b)| (to(a), to(b))).collect() },
            Step::Split { k, of } => Step::Split { k, of: to(of) },
            Step::Join { k, of } => Step::Join { k, of: of.into_iter().map(|(i, w)| (i, to(w))).collect() },
        }
    }
}

const MAGIC: &[u8; 8] = b"clgmix01";

impl Mixed {
    /// Without the steps that no output needs.
    fn needed(self) -> Mixed {
        let first: u32 = self.inputs.iter().map(|w| pieces(*w)).sum();
        let mut starts = Vec::with_capacity(self.steps.len());
        let mut next = first;
        for step in &self.steps {
            starts.push(next);
            next += wires(step);
        }
        let mut used = vec![false; next as usize];
        for w in self.outputs.iter().flat_map(|(_, w)| w) {
            used[*w as usize] = true;
        }
        let mut keep = vec![false; self.steps.len()];
        for (i, step) in self.steps.iter().enumerate().rev() {
            let at = starts[i] as usize;
            keep[i] = used[at..at + wires(step) as usize].contains(&true);
            if keep[i] {
                step.uses(|w, _| used[*w as usize] = true);
            }
        }
        let mut place: Vec<u32> = (0..next).collect();
        let mut now = first;
        let mut steps = Vec::new();
        for (i, step) in self.steps.into_iter().enumerate() {
            if keep[i] {
                for j in 0..wires(&step) {
                    place[(starts[i] + j) as usize] = now + j;
                }
                now += wires(&step);
                steps.push(step.moved(|w| place[w as usize]));
            }
        }
        let outputs = self.outputs.into_iter().map(|(width, w)| (width, w.into_iter().map(|w| place[w as usize]).collect())).collect();
        Mixed { inputs: self.inputs, steps, outputs }
    }

    /// The `k` of every wire, if it is well made.
    pub fn kinds(&self) -> Result<Vec<u8>, String> {
        let mut kinds: Vec<u8> = Vec::new();
        for width in &self.inputs {
            if !(1..=64).contains(width) {
                return Err(format!("an input of {width} bits"));
            }
            kinds.extend(std::iter::repeat_n(if is_word(*width) { *width } else { 1 }, pieces(*width) as usize));
        }
        for (i, step) in self.steps.iter().enumerate() {
            let k = step.k();
            let mut good = matches!(k, 1 | 32 | 64);
            step.uses(|w, k| good &= kinds.get(*w as usize) == Some(&k));
            good &= match step {
                Step::Lin { add, of, .. } => *add <= mask(k) && of.iter().all(|(c, _)| *c <= mask(k)),
                Step::Dot { of, .. } => !of.is_empty(),
                Step::Split { .. } => k > 1,
                Step::Join { of, .. } => k > 1 && !of.is_empty() && of.iter().all(|(i, _)| *i < k) && of.windows(2).all(|p| p[0].0 < p[1].0),
            };
            if !good {
                return Err(format!("step {i} isn't well made: {step:?}"));
            }
            match step {
                Step::Split { .. } => kinds.extend(std::iter::repeat_n(1, k as usize)),
                _ => kinds.push(k),
            }
        }
        for (width, wires) in &self.outputs {
            let word = is_word(*width) && wires.len() == 1;
            let k = if word { *width } else { 1 };
            if !(word || wires.len() == *width as usize) || *width == 0 || *width > 64 || wires.iter().any(|w| kinds.get(*w as usize) != Some(&k)) {
                return Err(format!("an output that isn't well made: {width} bits on {wires:?}"));
            }
        }
        Ok(kinds)
    }

    pub fn eval(&self, inputs: &[u64]) -> Result<Vec<u64>, String> {
        self.kinds()?;
        if inputs.len() != self.inputs.len() || inputs.iter().zip(&self.inputs).any(|(n, w)| *n > mask(*w)) {
            return Err("these aren't the circuit's inputs".into());
        }
        let mut v: Vec<u64> = Vec::new();
        for (n, width) in inputs.iter().zip(&self.inputs) {
            if is_word(*width) {
                v.push(*n);
            } else {
                v.extend((0..*width).map(|i| n >> i & 1));
            }
        }
        for step in &self.steps {
            let k = step.k();
            match step {
                Step::Lin { add, of, .. } => v.push(of.iter().fold(*add, |sum, (c, w)| sum.wrapping_add(c.wrapping_mul(v[*w as usize]))) & mask(k)),
                Step::Dot { of, .. } => v.push(of.iter().fold(0u64, |sum, (a, b)| sum.wrapping_add(v[*a as usize].wrapping_mul(v[*b as usize]))) & mask(k)),
                Step::Split { of, .. } => {
                    let n = v[*of as usize];
                    v.extend((0..k).map(|i| n >> i & 1));
                }
                Step::Join { of, .. } => v.push(of.iter().map(|(i, w)| v[*w as usize] << i).sum()),
            }
        }
        let read = |wires: &[u32]| wires.iter().enumerate().map(|(i, w)| v[*w as usize] << i).sum::<u64>();
        Ok(self.outputs.iter().map(|(_, wires)| read(wires)).collect())
    }

    pub fn cost(&self) -> Cost {
        let mut cost = Cost::default();
        let mut depth = vec![0usize; self.inputs.iter().map(|w| pieces(*w) as usize).sum()];
        for step in &self.steps {
            let k = step.k() as usize;
            let mut before = 0;
            step.uses(|w, _| before = before.max(depth[*w as usize]));
            match step {
                Step::Lin { .. } => {}
                Step::Dot { .. } => cost.product_bits += k,
                Step::Split { .. } => cost.split_bits += k,
                Step::Join { of, .. } => cost.join_bits += of.len(),
            }
            if !matches!(step, Step::Lin { .. }) {
                before += 1;
            }
            cost.layers = cost.layers.max(before);
            depth.extend(std::iter::repeat_n(before, wires(step) as usize));
        }
        cost
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, self.inputs.len() as u64);
        out.extend_from_slice(&self.inputs);
        put(&mut out, self.steps.len() as u64);
        let mut here: u32 = self.inputs.iter().map(|w| pieces(*w)).sum();
        for step in &self.steps {
            let back = |out: &mut Vec<u8>, w: &u32| put(out, u64::from(here - w));
            let (kind, k) = match step {
                Step::Lin { k, .. } => (1, *k),
                Step::Dot { k, .. } => (2, *k),
                Step::Split { k, .. } => (3, *k),
                Step::Join { k, .. } => (4, *k),
            };
            out.extend_from_slice(&[kind, k]);
            match step {
                Step::Lin { add, of, .. } => {
                    put(&mut out, *add);
                    put(&mut out, of.len() as u64);
                    for (c, w) in of {
                        put(&mut out, *c);
                        back(&mut out, w);
                    }
                }
                Step::Dot { of, .. } => {
                    put(&mut out, of.len() as u64);
                    for (a, b) in of {
                        back(&mut out, a);
                        back(&mut out, b);
                    }
                }
                Step::Split { of, .. } => back(&mut out, of),
                Step::Join { of, .. } => {
                    put(&mut out, of.len() as u64);
                    for (i, w) in of {
                        out.push(*i);
                        back(&mut out, w);
                    }
                }
            }
            here += wires(step);
        }
        put(&mut out, self.outputs.len() as u64);
        for (width, wires) in &self.outputs {
            out.push(*width);
            put(&mut out, wires.len() as u64);
            for w in wires {
                put(&mut out, u64::from(*w));
            }
        }
        out
    }

    /// Reads a file. What it returns is well made, and the only circuit with these bytes.
    pub fn decode(bytes: &[u8]) -> Result<Mixed, String> {
        let mut r = Reader(bytes.strip_prefix(MAGIC.as_slice()).ok_or("not a mixed circuit")?);
        let n = r.count()?;
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            inputs.push(r.byte()?);
        }
        let mut here: u64 = inputs.iter().map(|w| u64::from(pieces(*w))).sum();
        let back = |r: &mut Reader<'_>, here: u64| -> Result<u32, String> {
            let n = r.number()?;
            if n == 0 || n > here {
                return Err("a step uses a wire that isn't before it".into());
            }
            u32::try_from(here - n).map_err(|_| "more wires than can be counted".into())
        };
        let n = r.count()?;
        let mut steps = Vec::with_capacity(n);
        for _ in 0..n {
            let (kind, k) = (r.byte()?, r.byte()?);
            let step = match kind {
                1 => {
                    let add = r.number()?;
                    let of = (0..r.count()?).map(|_| Ok((r.number()?, back(&mut r, here)?))).collect::<Result<_, String>>()?;
                    Step::Lin { k, add, of }
                }
                2 => Step::Dot { k, of: (0..r.count()?).map(|_| Ok((back(&mut r, here)?, back(&mut r, here)?))).collect::<Result<_, String>>()? },
                3 => Step::Split { k, of: back(&mut r, here)? },
                4 => Step::Join { k, of: (0..r.count()?).map(|_| Ok((r.byte()?, back(&mut r, here)?))).collect::<Result<_, String>>()? },
                _ => return Err(format!("a step of a kind {kind} that isn't known")),
            };
            here += u64::from(wires(&step));
            steps.push(step);
        }
        let n = r.count()?;
        let mut outputs = Vec::with_capacity(n);
        for _ in 0..n {
            let width = r.byte()?;
            let wires = (0..r.count()?).map(|_| u32::try_from(r.number()?).map_err(|_| "an output that isn't there".to_string())).collect::<Result<_, String>>()?;
            outputs.push((width, wires));
        }
        if !r.0.is_empty() {
            return Err("something comes after its end".into());
        }
        let mixed = Mixed { inputs, steps, outputs };
        mixed.kinds()?;
        Ok(mixed)
    }
}
