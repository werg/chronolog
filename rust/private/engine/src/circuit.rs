//! What the engine computes: GATES.md. `read` takes the compiler's file, `circuit-mixed-v1` of docs/SECRET_PROGRAMS.md §4.3, and is the only place that knows it.
use alloc::vec::Vec;

/// A wire is a word of `k` = 32 or 64 bits, modulo `2^k`, or a bit, `k` = 1. Wires are numbered: inputs, then what each gate gives. `k` is that of the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// `add` and so many times each wire. Costs nothing.
    Lin { k: u8, add: u64, of: Vec<(u64, u32)> },
    /// A sum of products.
    Dot { k: u8, of: Vec<(u32, u32)> },
    /// A word of `k` bits into its `k` bits, lowest first: `k` wires.
    Split { k: u8, of: u32 },
    /// The sum of bits at their places, which go up.
    Join { k: u8, of: Vec<(u8, u32)> },
    /// The lowest `k` bits of a word that has as many or more. Costs nothing.
    Low { k: u8, of: u32 },
}

/// An input of 32 or 64 bits is one wire, any other as many bits as it has. An output is one word, or a wire for each bit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Circuit {
    pub inputs: Vec<u8>,
    pub gates: Vec<Gate>,
    pub outputs: Vec<(u8, Vec<u32>)>,
}

pub(crate) fn is_word(k: u8) -> bool {
    k == 32 || k == 64
}
pub(crate) fn pieces(width: u8) -> u32 {
    if is_word(width) {
        1
    } else {
        u32::from(width)
    }
}
fn most(k: u8) -> u64 {
    crate::line::low(k)
}

impl Gate {
    /// How many wires it gives.
    pub fn wires(&self) -> u32 {
        match self {
            Gate::Split { k, .. } => u32::from(*k),
            _ => 1,
        }
    }
    /// Each wire that it uses.
    pub(crate) fn uses(&self, mut f: impl FnMut(u32)) {
        match self {
            Gate::Lin { of, .. } => of.iter().for_each(|(_, w)| f(*w)),
            Gate::Dot { of, .. } => of.iter().for_each(|(a, b)| {
                f(*a);
                f(*b);
            }),
            Gate::Split { of, .. } | Gate::Low { of, .. } => f(*of),
            Gate::Join { of, .. } => of.iter().for_each(|(_, w)| f(*w)),
        }
    }
}

impl Circuit {
    /// The `k` of every wire, or what is wrong with the circuit.
    pub fn kinds(&self) -> Result<Vec<u8>, &'static str> {
        let mut kinds: Vec<u8> = Vec::new();
        for width in &self.inputs {
            if !(1..=64).contains(width) {
                return Err("an input that is wider than 64 bits, or has none");
            }
            kinds.extend(core::iter::repeat_n(if is_word(*width) { *width } else { 1 }, pieces(*width) as usize));
        }
        for gate in &self.gates {
            let has = |w: u32, k: u8| kinds.get(w as usize) == Some(&k);
            let good = match gate {
                Gate::Lin { k, add, of } => (*k == 1 || is_word(*k)) && *add <= most(*k) && of.iter().all(|(c, w)| *c <= most(*k) && has(*w, *k)),
                Gate::Dot { k, of } => (*k == 1 || is_word(*k)) && !of.is_empty() && of.iter().all(|(a, b)| has(*a, *k) && has(*b, *k)),
                Gate::Split { k, of } => is_word(*k) && has(*of, *k),
                Gate::Join { k, of } => is_word(*k) && !of.is_empty() && of.iter().all(|(i, w)| *i < *k && has(*w, 1)) && of.windows(2).all(|p| p[0].0 < p[1].0),
                Gate::Low { k, of } => is_word(*k) && kinds.get(*of as usize).is_some_and(|all| all >= k),
            };
            if !good {
                return Err("a gate that isn't well made");
            }
            let k = match gate {
                Gate::Split { .. } => 1,
                Gate::Lin { k, .. } | Gate::Dot { k, .. } | Gate::Join { k, .. } | Gate::Low { k, .. } => *k,
            };
            kinds.extend(core::iter::repeat_n(k, gate.wires() as usize));
            if kinds.len() > u32::MAX as usize / 4 {
                return Err("more wires than can be counted");
            }
        }
        for (width, wires) in &self.outputs {
            let word = is_word(*width) && wires.len() == 1;
            let k = if word { *width } else { 1 };
            if !(1..=64).contains(width) || !(word || wires.len() == *width as usize) || wires.iter().any(|w| kinds.get(*w as usize) != Some(&k)) {
                return Err("an output that isn't well made");
            }
        }
        Ok(kinds)
    }

    /// What it gives, on numbers that aren't hidden.
    pub fn eval(&self, inputs: &[u64]) -> Result<Vec<u64>, &'static str> {
        self.kinds()?;
        if inputs.len() != self.inputs.len() || inputs.iter().zip(&self.inputs).any(|(n, w)| *n > most(*w)) {
            return Err("these aren't the circuit's inputs");
        }
        let mut v: Vec<u64> = Vec::new();
        for (n, width) in inputs.iter().zip(&self.inputs) {
            if is_word(*width) {
                v.push(*n);
            } else {
                v.extend((0..*width).map(|i| (n >> i) & 1));
            }
        }
        for gate in &self.gates {
            match gate {
                Gate::Lin { k, add, of } => v.push(of.iter().fold(*add, |sum, (c, w)| sum.wrapping_add(c.wrapping_mul(v[*w as usize]))) & most(*k)),
                Gate::Dot { k, of } => v.push(of.iter().fold(0u64, |sum, (a, b)| sum.wrapping_add(v[*a as usize].wrapping_mul(v[*b as usize]))) & most(*k)),
                Gate::Split { k, of } => {
                    let n = v[*of as usize];
                    v.extend((0..*k).map(|i| (n >> i) & 1));
                }
                Gate::Join { of, .. } => v.push(of.iter().fold(0, |sum, (i, w)| sum | v[*w as usize] << i)),
                Gate::Low { k, of } => v.push(v[*of as usize] & most(*k)),
            }
        }
        Ok(self.outputs.iter().map(|(_, wires)| wires.iter().enumerate().fold(0, |sum, (i, w)| sum | v[*w as usize] << i)).collect())
    }

    /// Reads `circuit-mixed-v1`. A word taken apart and joined again from its lowest bits becomes a `Low`, which that format doesn't have.
    pub fn read(bytes: &[u8]) -> Result<Circuit, &'static str> {
        let mut r = File(bytes.strip_prefix(b"clgmix01").ok_or("not a mixed circuit")?);
        let inputs = (0..r.count()?).map(|_| r.byte()).collect::<Result<Vec<_>, _>>()?;
        if inputs.iter().any(|w| !(1..=64).contains(w)) {
            return Err("an input that is wider than 64 bits, or has none");
        }
        // For a bit that came from a word: which, and which bit of it. For others `(u32::MAX, 0)`
        let mut from: Vec<(u32, u8)> = Vec::new();
        for width in &inputs {
            from.extend(core::iter::repeat_n((u32::MAX, 0), pieces(*width) as usize));
        }
        let mut gates = Vec::new();
        for _ in 0..r.count()? {
            let here = from.len() as u64;
            let (kind, k) = (r.byte()?, r.byte()?);
            let gate = match kind {
                1 => {
                    let add = r.number()?;
                    Gate::Lin { k, add, of: (0..r.count()?).map(|_| Ok((r.number()?, r.back(here)?))).collect::<Result<Vec<_>, &'static str>>()? }
                }
                2 => Gate::Dot { k, of: (0..r.count()?).map(|_| Ok((r.back(here)?, r.back(here)?))).collect::<Result<Vec<_>, &'static str>>()? },
                3 if is_word(k) => Gate::Split { k, of: r.back(here)? },
                4 => {
                    let of = (0..r.count()?).map(|_| Ok((r.byte()?, r.back(here)?))).collect::<Result<Vec<_>, &'static str>>()?;
                    let word = of.first().map_or(u32::MAX, |(_, w)| from[*w as usize].0);
                    let again =
                        word != u32::MAX && of.len() == k as usize && of.iter().enumerate().all(|(i, (at, w))| *at as usize == i && from[*w as usize] == (word, *at));
                    if again {
                        Gate::Low { k, of: word }
                    } else {
                        Gate::Join { k, of }
                    }
                }
                _ => return Err("a step of a kind that isn't known"),
            };
            match &gate {
                Gate::Split { k, of } => from.extend((0..*k).map(|i| (*of, i))),
                _ => from.push((u32::MAX, 0)),
            }
            if from.len() > u32::MAX as usize / 4 {
                return Err("more wires than can be counted");
            }
            gates.push(gate);
        }
        let mut outputs = Vec::new();
        for _ in 0..r.count()? {
            let width = r.byte()?;
            let wires = (0..r.count()?).map(|_| u32::try_from(r.number()?).map_err(|_| "an output that isn't there")).collect::<Result<Vec<_>, &'static str>>()?;
            outputs.push((width, wires));
        }
        if !r.0.is_empty() {
            return Err("something comes after its end");
        }
        let circuit = Circuit { inputs, gates, outputs };
        circuit.kinds()?;
        Ok(circuit)
    }
}

struct File<'a>(&'a [u8]);
impl File<'_> {
    fn byte(&mut self) -> Result<u8, &'static str> {
        let (first, rest) = self.0.split_first().ok_or("it ends too early")?;
        self.0 = rest;
        Ok(*first)
    }
    /// Lowest 7 bits first, and no longer than needed.
    fn number(&mut self) -> Result<u64, &'static str> {
        let (mut n, mut shift) = (0u64, 0u32);
        loop {
            let byte = self.byte()?;
            let part = u64::from(byte & 0x7f);
            if shift > 63 || (shift == 63 && part > 1) {
                return Err("a number of more than 64 bits");
            }
            n |= part << shift;
            if byte & 0x80 == 0 {
                return if byte == 0 && shift > 0 { Err("a number that is longer than needed") } else { Ok(n) };
            }
            shift += 7;
        }
    }
    /// Each thing has a byte at least.
    fn count(&mut self) -> Result<usize, &'static str> {
        let n = self.number()?;
        if n > self.0.len() as u64 {
            return Err("more of something than the file has room for");
        }
        Ok(n as usize)
    }
    fn back(&mut self, here: u64) -> Result<u32, &'static str> {
        let n = self.number()?;
        if n == 0 || n > here {
            return Err("a step uses a wire that isn't before it");
        }
        u32::try_from(here - n).map_err(|_| "more wires than can be counted")
    }
}
