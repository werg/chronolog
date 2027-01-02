//! The circuit's file, `circuit-keyed-v1` (docs/SECRET_PROGRAMS.md §4.5). The compiler writes it, and this is a reader of its own: nobody has to trust who sent a circuit to run it.

use crate::Refused;
use chronolog_he::hash::h;

/// A bit that a gate takes: known to everybody, or a wire as it is or turned around. The inputs' bits are the first wires, lowest first, then one wire for each gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lit {
    Known(bool),
    Wire { at: u32, not: bool },
}
impl Lit {
    pub fn turned(self) -> Lit {
        match self {
            Lit::Known(v) => Lit::Known(!v),
            Lit::Wire { at, not } => Lit::Wire { at, not: !not },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// 1 where two of the three are.
    Most([Lit; 3]),
    /// 1 where one or all three are.
    Odd([Lit; 3]),
    /// The second where the first is 1, the third where it is 0.
    Pick([Lit; 3]),
}
impl Gate {
    pub fn takes(&self) -> &[Lit; 3] {
        match self {
            Gate::Most(of) | Gate::Odd(of) | Gate::Pick(of) => of,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    /// The hash of its file.
    pub id: [u8; 32],
    /// The bits of each input.
    pub inputs: Vec<u8>,
    pub gates: Vec<Gate>,
    /// The bits of each output, lowest first.
    pub outputs: Vec<Vec<Lit>>,
}

const MAGIC: &[u8; 8] = b"clgkey01";

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }
    /// Lowest 7 bits first, in at most five bytes, and no longer than needed.
    fn number(&mut self) -> Option<u32> {
        let mut n = 0u64;
        for i in 0..5 {
            let byte = self.byte()?;
            n |= u64::from(byte & 0x7f) << (7 * i);
            if byte < 0x80 {
                return if byte == 0 && i > 0 { None } else { u32::try_from(n).ok() };
            }
        }
        None
    }
    /// Each thing that is counted has a byte at least.
    fn count(&mut self) -> Option<usize> {
        let n = self.number()? as usize;
        (n <= self.0.len()).then_some(n)
    }
    fn width(&mut self) -> Option<u8> {
        self.byte().filter(|w| (1..=64).contains(w))
    }
    /// 0 and 1 are themselves. Else twice how far back the wire is from `here`, and one more if it is turned around.
    fn lit(&mut self, here: u32) -> Option<Lit> {
        let n = self.number()?;
        if n < 2 {
            return Some(Lit::Known(n == 1));
        }
        Some(Lit::Wire { at: here.checked_sub(n >> 1)?, not: n & 1 == 1 })
    }
    fn circuit(&mut self, id: [u8; 32]) -> Option<Circuit> {
        let inputs: Vec<u8> = (0..self.count()?).map(|_| self.width()).collect::<Option<_>>()?;
        let bits = u32::try_from(inputs.iter().map(|w| u64::from(*w)).sum::<u64>()).ok()?;
        let count = self.count()?;
        let mut gates = Vec::with_capacity(count);
        for i in 0..count {
            let here = bits.checked_add(i as u32)?;
            let kind = self.byte()?;
            let of = [self.lit(here)?, self.lit(here)?, self.lit(here)?];
            gates.push(match kind {
                1 => Gate::Most(of),
                2 => Gate::Odd(of),
                3 => Gate::Pick(of),
                _ => return None,
            });
        }
        let all = bits.checked_add(count as u32)?;
        let mut outputs = Vec::new();
        for _ in 0..self.count()? {
            let width = self.width()?;
            outputs.push((0..width).map(|_| self.lit(all)).collect::<Option<_>>()?);
        }
        self.0.is_empty().then_some(Circuit { id, inputs, gates, outputs })
    }
}

impl Circuit {
    pub fn read(bytes: &[u8]) -> Result<Circuit, Refused> {
        let rest = bytes.strip_prefix(MAGIC.as_slice()).ok_or(Refused::Circuit)?;
        Reader(rest).circuit(h("logic-circuit", bytes)).ok_or(Refused::Circuit)
    }
    pub fn input_bits(&self) -> usize {
        self.inputs.iter().map(|w| usize::from(*w)).sum()
    }
}
