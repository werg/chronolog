//! What is added to a circuit, so that it gives out secrets in the place of its result. Every seat adds it by itself, and all get the same.
//!
//! Each place costs 256 products of bits, in one layer for all places and owners: 32 bytes for each of three seats, and the bits of the payload one layer before them.
use crate::prepared::Terms;
use crate::{index, Id};
use alloc::vec;
use alloc::vec::Vec;
use chronolog_engine::{Circuit, Gate};

/// More owners aren't served by one run.
pub const MOST_OWNERS: usize = 16;

struct Maker {
    gates: Vec<Gate>,
    /// The number of the next wire.
    next: u32,
}
impl Maker {
    /// The first wire that the gate gives.
    fn add(&mut self, gate: Gate) -> u32 {
        let at = self.next;
        self.next += gate.wires();
        self.gates.push(gate);
        at
    }
    /// The bits of an output, lowest first.
    fn bits(&mut self, (k, of): &(u8, Vec<u32>)) -> Vec<u32> {
        if of.len() == 1 && *k > 1 {
            let at = self.add(Gate::Split { k: *k, of: of[0] });
            (at..at + u32::from(*k)).collect()
        } else {
            of.clone()
        }
    }
}

fn moved(gate: &Gate, to: &impl Fn(u32) -> u32) -> Gate {
    match gate {
        Gate::Lin { k, add, of } => Gate::Lin { k: *k, add: *add, of: of.iter().map(|(c, w)| (*c, to(*w))).collect() },
        Gate::Dot { k, of } => Gate::Dot { k: *k, of: of.iter().map(|(a, b)| (to(*a), to(*b))).collect() },
        Gate::Split { k, of } => Gate::Split { k: *k, of: to(*of) },
        Gate::Join { k, of } => Gate::Join { k: *k, of: of.iter().map(|(i, w)| (*i, to(*w))).collect() },
        Gate::Low { k, of } => Gate::Low { k: *k, of: to(*of) },
    }
}

/// The outputs of `circuit` before number `from` stay. Output `from` says by its lowest bit whether there is anything to do, and those after it are the payload, `terms.payload`
/// bytes in all. In their place comes, for each owner and place, one secret as 32 outputs of 8 bits: that for the bit which the word has there. If there is nothing to do, all are 0, and so
/// nobody learns what the payload would have been.
///
/// After the circuit's own inputs come, for each owner, those of `prepared::inputs`, each of 8 bits. The slot is known to everybody and stands in the circuit itself.
pub fn with_secrets(circuit: &Circuit, from: usize, terms: &Terms, owners: usize, slot: u64) -> Result<Circuit, &'static str> {
    circuit.kinds()?;
    let (_, places) = terms.sizes().ok_or("nobody makes secrets for these terms")?;
    if owners == 0 || owners > MOST_OWNERS {
        return Err("no owner, or too many");
    }
    if index(&terms.batch, slot, 0).is_none() {
        return Err("no secrets were made for this slot");
    }
    let (kept, act) = circuit.outputs.split_at_checked(from).ok_or("the circuit has fewer outputs")?;
    let (whether, payload) = act.split_first().ok_or("the circuit doesn't say whether to act")?;
    if payload.iter().map(|(k, _)| usize::from(*k)).sum::<usize>() != 8 * terms.payload {
        return Err("a payload of another length");
    }
    // The new inputs come after the old ones, so all that gates give moves up
    let before: u32 = circuit.inputs.iter().map(|k| if matches!(k, 32 | 64) { 1 } else { u32::from(*k) }).sum();
    let added = (owners * places * 512) as u32;
    let to = |w: u32| if w < before { w } else { w + added };
    let out = |(k, of): &(u8, Vec<u32>)| (*k, of.iter().map(|w| to(*w)).collect::<Vec<u32>>());
    let mut inputs = circuit.inputs.clone();
    inputs.resize(inputs.len() + owners * places * 64, 8);
    let given: u32 = circuit.gates.iter().map(Gate::wires).sum();
    let mut make = Maker { gates: circuit.gates.iter().map(|g| moved(g, &to)).collect(), next: before + added + given };

    let whether = make.bits(&out(whether))[0];
    let mut payload_bits = Vec::new();
    for output in payload {
        payload_bits.extend(make.bits(&out(output)));
    }
    // For each place: under which bit which of the two secrets goes out. At most one of the bits is 1
    let mut takes: Vec<Vec<(u32, u32)>> = (0..32).map(|p| vec![(whether, ((slot >> p) & 1) as u32)]).collect();
    for bit in payload_bits {
        let yes = make.add(Gate::Dot { k: 1, of: vec![(whether, bit)] });
        let no = make.add(Gate::Lin { k: 1, add: 0, of: vec![(1, whether), (1, yes)] });
        takes.push(vec![(no, 0), (yes, 1)]);
    }
    let mut outputs: Vec<(u8, Vec<u32>)> = kept.iter().map(out).collect();
    for owner in 0..owners {
        for (p, takes) in takes.iter().enumerate() {
            let pair = before + 512 * (owner * places + p) as u32;
            for byte in 0..32 {
                let mut bits = Vec::with_capacity(8);
                for i in 0..8 {
                    let of = takes.iter().map(|(on, value)| (*on, pair + 256 * value + 8 * byte + i)).collect();
                    bits.push(make.add(Gate::Dot { k: 1, of }));
                }
                outputs.push((8, bits));
            }
        }
    }
    let made = Circuit { inputs, gates: make.gates, outputs };
    made.kinds()?;
    Ok(made)
}

/// The secrets for each owner, from those outputs that came in the place of the result. `prepared::act` makes an act of them.
pub fn opened(terms: &Terms, owners: usize, outputs: &[u64]) -> Option<Vec<Vec<Id>>> {
    let (_, places) = terms.sizes()?;
    if owners == 0 || outputs.len() != owners.checked_mul(32 * places)? || outputs.iter().any(|b| *b > 255) {
        return None;
    }
    Some(outputs.chunks_exact(32 * places).map(|all| all.chunks_exact(32).map(|s| core::array::from_fn(|i| s[i] as u8)).collect()).collect())
}
