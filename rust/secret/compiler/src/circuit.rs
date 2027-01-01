//! The circuit and its file: docs/SECRET_PROGRAMS.md §4. A reader of the file needs nothing else from here.

use chronolog_wires::{apply, mask, Gate};

/// The inputs come first, then the lines.
pub type Wire = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    Number { width: u8, value: u64 },
    Gate(Gate<Wire>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    /// The bits of each input.
    pub inputs: Vec<u8>,
    pub lines: Vec<Line>,
    pub outputs: Vec<Wire>,
}

/// Each operand with the width that it has to have, in the order of the file.
pub fn operands<V: Copy>(g: &Gate<V>, f: impl FnMut(V, u8)) {
    map(g, f);
}

/// The same gate on other values. A `Slice` can be of any width: what is asked for is the least.
pub fn map<V: Copy, U>(g: &Gate<V>, mut f: impl FnMut(V, u8) -> U) -> Gate<U> {
    match *g {
        Gate::Add { width, a, b } => Gate::Add { width, a: f(a, width), b: f(b, width) },
        Gate::Sub { width, a, b } => Gate::Sub { width, a: f(a, width), b: f(b, width) },
        Gate::Mul { width, a, b } => Gate::Mul { width, a: f(a, width), b: f(b, width) },
        Gate::And { width, a, b } => Gate::And { width, a: f(a, width), b: f(b, width) },
        Gate::Xor { width, a, b } => Gate::Xor { width, a: f(a, width), b: f(b, width) },
        Gate::Equal { width, a, b } => Gate::Equal { width, a: f(a, width), b: f(b, width) },
        Gate::Less { width, a, b } => Gate::Less { width, a: f(a, width), b: f(b, width) },
        Gate::Select { width, on, then, other } => Gate::Select { width, on: f(on, 1), then: f(then, width), other: f(other, width) },
        Gate::Slice { of, low, width } => Gate::Slice { of: f(of, low.saturating_add(width)), low, width },
        Gate::Concat { low, low_width, high, high_width } => Gate::Concat { low: f(low, low_width), low_width, high: f(high, high_width), high_width },
        Gate::Spread { bit, width } => Gate::Spread { bit: f(bit, 1), width },
    }
}

/// The bits that a gate gives, or None if it isn't well made. `has(v, n)`: whether `v` has `n` bits. A slice is of something that has more: its caller sees to that.
pub fn width_of<V: Copy>(g: &Gate<V>, mut has: impl FnMut(V, u8) -> bool) -> Option<u8> {
    let given = match *g {
        Gate::Add { width, .. } | Gate::Sub { width, .. } | Gate::Mul { width, .. } | Gate::And { width, .. } | Gate::Xor { width, .. } => width,
        Gate::Select { width, .. } | Gate::Spread { width, .. } => width,
        Gate::Equal { width, .. } | Gate::Less { width, .. } => {
            if !(1..=64).contains(&width) {
                return None;
            }
            1
        }
        Gate::Slice { low, width, .. } => {
            return (width >= 1 && low.checked_add(width)? <= 64).then_some(width);
        }
        Gate::Concat { low_width, high_width, .. } => {
            if low_width == 0 || high_width == 0 {
                return None;
            }
            low_width.checked_add(high_width)?
        }
    };
    if !(1..=64).contains(&given) {
        return None;
    }
    let mut fits = true;
    operands(g, |v, width| fits &= has(v, width));
    fits.then_some(given)
}

const MAGIC: &[u8; 8] = b"clgwire1";

pub(crate) fn put(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}
pub(crate) struct Reader<'a>(pub &'a [u8]);
impl Reader<'_> {
    pub fn byte(&mut self) -> Result<u8, String> {
        let (first, rest) = self.0.split_first().ok_or("it ends too early")?;
        self.0 = rest;
        Ok(*first)
    }
    /// Lowest 7 bits first, and no longer than needed.
    pub fn number(&mut self) -> Result<u64, String> {
        let mut n = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.byte()?;
            let part = u64::from(byte & 0x7f);
            if shift == 63 && part > 1 || shift > 63 {
                return Err("a number of more than 64 bits".into());
            }
            n |= part << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return Err("a number that is longer than needed".into());
                }
                return Ok(n);
            }
            shift += 7;
        }
    }
    pub fn count(&mut self) -> Result<usize, String> {
        let n = self.number()?;
        // Each thing has a byte at least
        if n > self.0.len() as u64 {
            return Err("more of something than the file has room for".into());
        }
        Ok(n as usize)
    }
}

impl Circuit {
    /// The bits of every wire, if the circuit is well made.
    pub fn widths(&self) -> Result<Vec<u8>, String> {
        let mut widths = self.inputs.clone();
        if let Some(w) = widths.iter().find(|w| !(1..=64).contains(*w)) {
            return Err(format!("an input of {w} bits"));
        }
        if self.inputs.len() + self.lines.len() > u32::MAX as usize {
            return Err("more wires than can be counted".into());
        }
        for (i, line) in self.lines.iter().enumerate() {
            let width = match line {
                Line::Number { width, value } => ((1..=64).contains(width) && *value <= mask(*width)).then_some(*width),
                Line::Gate(Gate::Slice { of, low, width }) => {
                    let whole = widths.get(*of as usize).copied().unwrap_or(0);
                    (*width >= 1 && u32::from(*low) + u32::from(*width) <= u32::from(whole)).then_some(*width)
                }
                Line::Gate(g) => width_of(g, |w, wanted| widths.get(w as usize) == Some(&wanted)),
            };
            widths.push(width.ok_or_else(|| format!("line {i} isn't well made: {line:?}"))?);
        }
        if let Some(w) = self.outputs.iter().find(|w| **w as usize >= widths.len()) {
            return Err(format!("output of a wire {w} that isn't there"));
        }
        Ok(widths)
    }

    pub fn eval(&self, inputs: &[u64]) -> Result<Vec<u64>, String> {
        self.widths()?;
        if inputs.len() != self.inputs.len() || inputs.iter().zip(&self.inputs).any(|(n, w)| *n > mask(*w)) {
            return Err("these aren't the circuit's inputs".into());
        }
        let mut values = inputs.to_vec();
        for line in &self.lines {
            let value = match line {
                Line::Number { value, .. } => *value,
                Line::Gate(g) => apply(map(g, |w, _| values[w as usize])),
            };
            values.push(value);
        }
        Ok(self.outputs.iter().map(|w| values[*w as usize]).collect())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, self.inputs.len() as u64);
        out.extend_from_slice(&self.inputs);
        put(&mut out, self.lines.len() as u64);
        for (i, line) in self.lines.iter().enumerate() {
            let here = (self.inputs.len() + i) as u32;
            match line {
                Line::Number { width, value } => {
                    out.extend_from_slice(&[0, *width]);
                    put(&mut out, *value);
                }
                Line::Gate(g) => {
                    let (kind, sizes): (u8, [Option<u8>; 2]) = match *g {
                        Gate::Add { width, .. } => (1, [Some(width), None]),
                        Gate::Sub { width, .. } => (2, [Some(width), None]),
                        Gate::Mul { width, .. } => (3, [Some(width), None]),
                        Gate::And { width, .. } => (4, [Some(width), None]),
                        Gate::Xor { width, .. } => (5, [Some(width), None]),
                        Gate::Equal { width, .. } => (6, [Some(width), None]),
                        Gate::Less { width, .. } => (7, [Some(width), None]),
                        Gate::Select { width, .. } => (8, [Some(width), None]),
                        Gate::Slice { low, width, .. } => (9, [Some(low), Some(width)]),
                        Gate::Concat { low_width, high_width, .. } => (10, [Some(low_width), Some(high_width)]),
                        Gate::Spread { width, .. } => (11, [Some(width), None]),
                    };
                    out.push(kind);
                    out.extend(sizes.iter().flatten());
                    operands(g, |w, _| put(&mut out, u64::from(here - w)));
                }
            }
        }
        put(&mut out, self.outputs.len() as u64);
        for w in &self.outputs {
            put(&mut out, u64::from(*w));
        }
        out
    }

    /// Reads a file. What it returns is well made, and the only circuit with these bytes.
    pub fn decode(bytes: &[u8]) -> Result<Circuit, String> {
        let rest = bytes.strip_prefix(MAGIC.as_slice()).ok_or("not a circuit")?;
        let mut r = Reader(rest);
        let n = r.count()?;
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            inputs.push(r.byte()?);
        }
        let n = r.count()?;
        let mut lines = Vec::with_capacity(n);
        for i in 0..n {
            let here = (inputs.len() + i) as u64;
            let kind = r.byte()?;
            let first = r.byte()?;
            let second = if matches!(kind, 9 | 10) { r.byte()? } else { 0 };
            if kind == 0 {
                lines.push(Line::Number { width: first, value: r.number()? });
                continue;
            }
            // How far back it is
            let mut wire = || -> Result<Wire, String> {
                let back = r.number()?;
                if back == 0 || back > here {
                    return Err(format!("line {i} uses a wire that isn't before it"));
                }
                Ok((here - back) as Wire)
            };
            let width = first;
            lines.push(Line::Gate(match kind {
                1 => Gate::Add { width, a: wire()?, b: wire()? },
                2 => Gate::Sub { width, a: wire()?, b: wire()? },
                3 => Gate::Mul { width, a: wire()?, b: wire()? },
                4 => Gate::And { width, a: wire()?, b: wire()? },
                5 => Gate::Xor { width, a: wire()?, b: wire()? },
                6 => Gate::Equal { width, a: wire()?, b: wire()? },
                7 => Gate::Less { width, a: wire()?, b: wire()? },
                8 => Gate::Select { width, on: wire()?, then: wire()?, other: wire()? },
                9 => Gate::Slice { of: wire()?, low: first, width: second },
                10 => Gate::Concat { low: wire()?, low_width: first, high: wire()?, high_width: second },
                11 => Gate::Spread { bit: wire()?, width },
                _ => return Err(format!("line {i} is of a kind {kind} that isn't known")),
            }));
        }
        let n = r.count()?;
        let mut outputs = Vec::with_capacity(n);
        for _ in 0..n {
            outputs.push(u32::try_from(r.number()?).map_err(|_| "an output that isn't there")?);
        }
        if !r.0.is_empty() {
            return Err("something comes after its end".into());
        }
        let circuit = Circuit { inputs, lines, outputs };
        circuit.widths()?;
        Ok(circuit)
    }
}
