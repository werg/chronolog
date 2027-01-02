//! What a run costs, from the circuit and the group alone. Tests hold it against what a run really sends.
use crate::circuit::Circuit;
use crate::line::bytes_of;
use crate::plan::{reduced, Load, Plan};
use crate::seat::Group;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    /// What each seat sends, in the mean and rounded up, with the seals that whoever carries it puts around it left out.
    pub bytes: u64,
    /// How often the seats wait for each other.
    pub rounds: u64,
    /// As much of both comes before the first input is used. A group can do that while it has nothing else to do.
    pub ahead_bytes: u64,
    pub ahead_rounds: u64,
    /// Products of two hidden words or bits. Those of random numbers and of the check aren't counted.
    pub products: u64,
}

struct Count {
    drawn: bool,
    n: u64,
    bytes: u64,
    rounds: u64,
}
impl Count {
    fn links(&self) -> u64 {
        self.n * (self.n - 1)
    }
    /// Products or openings of so many bits each.
    fn items(&mut self, count: usize, bits: u8) {
        let size = bytes_of(bits) as u64 * count as u64;
        self.bytes += if self.drawn { size * (self.n - 1) * 10 } else { size * 3 };
    }
    fn trip(&mut self) {
        self.rounds += if self.drawn { 2 } else { 1 };
    }
    fn send_to_all(&mut self, size: u64) {
        self.bytes += size * self.links();
    }
    fn check(&mut self, load: &Load) {
        if load.is_empty() {
            return;
        }
        let (pieces, kinds) = (if self.drawn { 9 } else { 45 }, load.kinds().into_iter().filter(|k| *k).count());
        for (bytes, products) in load.words.iter().chain([&load.lanes]).enumerate() {
            if let Some(products) = products {
                let bits = if bytes == 9 { 64 } else { 8 * bytes as u8 };
                self.items(pieces * reduced(*products), bits);
                // Two more that are shown, under no other mask
                if self.drawn {
                    self.send_to_all(5 * 18 * bytes_of(bits) as u64);
                } else {
                    self.items(2 * pieces, bits);
                }
            }
        }
        if self.drawn {
            self.items(9 * kinds, 64);
            self.trip();
        }
        if load.proofs().next().is_some() {
            (0..load.folds() + if self.drawn { 1 } else { 2 }).for_each(|_| self.trip());
            self.rounds += 1;
        }
        self.send_to_all(load.coins() as u64 * if self.drawn { 40 } else { 32 });
        self.send_to_all(kinds as u64 * 360 + 32);
        self.rounds += load.coins() as u64 + 2;
    }
}

/// `Err` if the circuit isn't well made.
pub fn cost(circuit: &Circuit, group: &Group) -> Result<Cost, &'static str> {
    circuit.kinds()?;
    let drawn = group.drawn_by();
    let plan = Plan::new(circuit, drawn.is_some());
    let mut c = Count { drawn: drawn.is_some(), n: group.len() as u64, bytes: 0, rounds: 1 };
    c.send_to_all(32);
    if let Some(t) = drawn {
        let need = &plan.need;
        let mut widths = [&need.bits[..], &need.words[..]].concat();
        widths.sort_unstable_by(|a, b| b.cmp(a));
        let words: usize = widths.chunks(t + 1).map(|w| w[0]).chain(need.alone.iter().copied()).map(|w| 5 * bytes_of(w)).sum();
        let size = words + 40 * (need.lanes.div_ceil(t + 1) + need.lanes_alone);
        c.bytes += size as u64 * c.n * t as u64;
        c.rounds += u64::from(size > 0);
        need.bits.iter().for_each(|b| c.items(1, *b));
        if !need.bits.is_empty() {
            c.trip();
        }
        plan.ahead.iter().for_each(|l| c.check(l));
    }
    let (ahead_bytes, ahead_rounds) = (c.bytes.div_ceil(c.n), c.rounds);
    if c.drawn && plan.input_words.len() + plan.input_bits > 0 {
        plan.input_words.iter().for_each(|w| c.items(1, *w));
        c.items(plan.input_bits / 64, 64);
        c.items(1, (plan.input_bits % 64) as u8);
        c.trip();
    }
    let (mut loads, mut products) = (plan.loads.iter(), 0);
    for level in &plan.levels {
        level.dots.iter().for_each(|(_, bits, of)| {
            c.items(1, *bits);
            products += of.len() as u64;
        });
        level.lanes.iter().for_each(|lanes| {
            c.items(1, lanes.len() as u8);
            products += lanes.iter().map(|(_, of)| of.len() as u64).sum::<u64>();
        });
        level.opens.iter().for_each(|(_, h, _)| c.items(1, *h));
        level.blends.chunks(64).for_each(|b| c.items(1, b.len() as u8));
        if level.sends() {
            c.trip();
        }
        if level.check {
            loads.next().into_iter().for_each(|l| c.check(l));
        }
    }
    Ok(Cost { bytes: c.bytes.div_ceil(c.n), rounds: c.rounds, ahead_bytes, ahead_rounds, products })
}
