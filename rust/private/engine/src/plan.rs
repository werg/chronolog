//! From a circuit to what the seats do round by round. It depends on the circuit and the scheme alone, so all seats make the same one, and `cost` counts it.
use crate::circuit::{is_word, Circuit, Gate};
use crate::drawn::round8;
use alloc::vec;
use alloc::vec::Vec;

/// How many products are checked together, about. A check comes after the round in which there are as many.
pub(crate) const SEGMENT: usize = 1 << 15;

/// Words and bits are numbered apart. `Open` gives `2h` bits, all others one thing.
enum Op {
    LinWord {
        add: u64,
        of: Vec<(u64, u32)>,
    },
    LinBit {
        flip: bool,
        of: Vec<u32>,
    },
    PartBit {
        of: u32,
        part: u8,
        place: u8,
    },
    PartWord {
        of: u32,
        part: u8,
    },
    DotWord {
        bits: u8,
        of: Vec<(u32, u32)>,
    },
    DotBit {
        of: Vec<(u32, u32)>,
    },
    /// A word of `h` bits under random bits (`Got::opens`).
    Open {
        h: u8,
        of: u32,
    },
    Blend {
        bits: u8,
        of: u32,
    },
}
struct Node {
    op: Op,
    to: u32,
}

/// What a seat does by itself.
pub(crate) enum Local {
    LinWord { to: u32, add: u64, of: Vec<(u64, u32)> },
    LinBit { to: u32, flip: bool, of: Vec<u32> },
    PartBit { to: u32, of: u32, part: u8, place: u8 },
    PartWord { to: u32, of: u32, part: u8 },
}
/// First what is local, in this order, then one round of products.
#[derive(Default)]
pub(crate) struct Level {
    pub local: Vec<Local>,
    pub dots: Vec<(u32, u8, Vec<(u32, u32)>)>,
    /// Up to 64 sums of products of bits each, the longest first.
    pub lanes: Vec<Vec<(u32, Vec<(u32, u32)>)>>,
    pub opens: Vec<(u32, u8, u32)>,
    pub blends: Vec<(u32, u8, u32)>,
    /// Whether all since the last check is checked afterwards.
    pub check: bool,
}
impl Level {
    pub fn sends(&self) -> bool {
        !(self.dots.is_empty() && self.lanes.is_empty() && self.opens.is_empty() && self.blends.is_empty())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Wire {
    Word(u32),
    Bit(u32),
}

/// What one check has to do: for each width of words, and for the lanes, how many products there are.
#[derive(Clone, Default)]
pub(crate) struct Load {
    /// By width in bytes, 1 to 8. `None` where there is no claim.
    pub words: [Option<usize>; 9],
    pub lanes: Option<usize>,
    pub zero_words: usize,
    pub zero_lanes: usize,
}
impl Load {
    fn word(&mut self, bits: u8, products: usize) {
        *self.words[bits as usize / 8].get_or_insert(0) += products;
    }
    fn lane(&mut self, products: usize) {
        *self.lanes.get_or_insert(0) += products;
    }
    pub fn proofs(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().chain([&self.lanes]).flatten().copied()
    }
    fn products(&self) -> usize {
        self.proofs().sum()
    }
    pub fn folds(&self) -> usize {
        folds(self.proofs().max().unwrap_or(0))
    }
    /// Whether anything of words is checked, and anything of bits.
    pub fn kinds(&self) -> [bool; 2] {
        [self.words.iter().any(Option::is_some) || self.zero_words > 0, self.lanes.is_some() || self.zero_lanes > 0]
    }
    pub fn is_empty(&self) -> bool {
        self.kinds() == [false; 2]
    }
    pub fn coins(&self) -> usize {
        match (self.is_empty(), self.proofs().next()) {
            (true, _) => 0,
            (false, None) => 1,
            (false, Some(_)) => 3 + self.folds(),
        }
    }
}
/// How often so many have to be folded in two until one is left.
pub(crate) fn folds(mut count: usize) -> usize {
    let mut n = 0;
    while count > 1 {
        count = count.div_ceil(2);
        n += 1;
    }
    n
}
/// How many elements of the large ring become shares in a check of so many products.
pub(crate) fn reduced(products: usize) -> usize {
    1 + 2 * folds(products) + 2
}

/// What drawn seats make ahead.
#[derive(Default)]
pub(crate) struct Need {
    /// Random bits, and how many bits of each count.
    pub bits: Vec<u8>,
    /// Random elements but for those that become bits.
    pub words: Vec<u8>,
    pub lanes: usize,
    pub zeros: usize,
    pub zero_lanes: usize,
    /// The same for what covers a check. Each of these is the sum of one number of every seat, and no seat's number is in two of them: so what one seat dealt for a check
    /// says nothing either (`audit.rs`). The first have so many bits that count.
    pub alone: Vec<u8>,
    pub lanes_alone: usize,
    pub zeros_alone: usize,
    pub zero_lanes_alone: usize,
}

pub(crate) struct Plan {
    pub words: usize,
    pub bits: usize,
    pub levels: Vec<Level>,
    pub outputs: Vec<(u8, Wire)>,
    /// The checks of the random bits, and those of the run.
    pub ahead: Vec<Load>,
    pub loads: Vec<Load>,
    pub need: Need,
    /// The width of each input that is a word.
    pub input_words: Vec<u8>,
    pub input_bits: usize,
}

struct Build {
    nodes: Vec<Node>,
    words: u32,
    bits: u32,
}
impl Build {
    fn word(&mut self, op: Op) -> u32 {
        let to = self.words;
        self.words += 1;
        self.nodes.push(Node { op, to });
        to
    }
    fn bit(&mut self, op: Op) -> u32 {
        self.several(op, 1)
    }
    fn several(&mut self, op: Op, count: u32) -> u32 {
        let to = self.bits;
        self.bits += count;
        self.nodes.push(Node { op, to });
        to
    }
    fn xor(&mut self, flip: bool, of: &[u32]) -> u32 {
        self.bit(Op::LinBit { flip, of: of.to_vec() })
    }
    fn and(&mut self, a: u32, b: u32) -> u32 {
        self.bit(Op::DotBit { of: vec![(a, b)] })
    }
    /// What places `0..=i` carry on, for each `i`, from what each place makes (`g`) and passes on (`p`, never both). Sklansky's tree: as many rounds as the count has bits.
    fn carries(&mut self, mut g: Vec<u32>, mut p: Vec<u32>) -> Vec<u32> {
        let mut d = 1;
        while d < g.len() {
            let (g0, p0) = (g.clone(), p.clone());
            for i in (0..g.len()).filter(|i| i & d != 0) {
                let start = i & !(2 * d - 1);
                let below = start + d - 1;
                let passed = self.and(p0[i], g0[below]);
                g[i] = self.xor(false, &[g0[i], passed]);
                if start != 0 {
                    p[i] = self.and(p0[i], p0[below]);
                }
            }
            d *= 2;
        }
        g
    }
    /// The lowest `h` bits of a word of three parts: each part's bits are shared already, and two adders add them.
    fn split_three(&mut self, of: u32, h: u8) -> Vec<u32> {
        let (mut sum, mut over) = (Vec::new(), Vec::new());
        for place in 0..h {
            let [a, b, c] = [0, 1, 2].map(|part| self.bit(Op::PartBit { of, part, place }));
            sum.push(self.xor(false, &[a, b, c]));
            if place + 1 < h {
                let (ac, bc) = (self.xor(false, &[a, c]), self.xor(false, &[b, c]));
                let both = self.and(ac, bc);
                over.push(self.xor(false, &[both, c]));
            }
        }
        // Place 0 has one number only. From place 1 on: `sum + over`
        let p: Vec<u32> = (1..sum.len()).map(|i| self.xor(false, &[sum[i], over[i - 1]])).collect();
        let few = p.len().saturating_sub(1);
        let g: Vec<u32> = (0..few).map(|i| self.and(sum[i + 1], over[i])).collect();
        let carry = self.carries(g, p[..few].to_vec());
        let mut out = vec![sum[0]];
        out.extend(p.iter().take(1));
        out.extend((1..p.len()).map(|i| self.xor(false, &[p[i], carry[i - 1]])));
        out
    }
    /// The lowest `h` bits of `x = m - r = m + !r + 1`, where `m` is opened and the bits of `r` are shared.
    fn split_drawn(&mut self, of: u32, h: u8) -> Vec<u32> {
        let n = u32::from(h);
        let first = self.several(Op::Open { h, of }, 2 * n);
        let p: Vec<u32> = (first + n..first + 2 * n).collect();
        let few = h as usize - 1;
        let mut g: Vec<u32> = (first..first + n - 1).collect();
        if let Some(g0) = g.first_mut() {
            // The 1 that is added at place 0
            *g0 = self.xor(false, &[*g0, p[0]]);
        }
        let carry = self.carries(g, p[..few].to_vec());
        let mut out = vec![self.xor(true, &[p[0]])];
        out.extend((1..p.len()).map(|i| self.xor(false, &[p[i], carry[i - 1]])));
        out
    }
    /// Bits as a word. Of a bit at place `i` only `k - i` bits count, since it is multiplied by `2^i`.
    fn join(&mut self, drawn: bool, k: u8, of: &[(u8, u32)]) -> u32 {
        if drawn {
            let words = of.iter().map(|(i, b)| (1u64 << i, self.word(Op::Blend { bits: round8(k - i), of: *b }))).collect();
            return self.word(Op::LinWord { add: 0, of: words });
        }
        // a xor b = a + b - 2ab, for the first two parts, and then for that and the third. The second is one sum for all bits
        let (mut all, mut last) = (Vec::new(), Vec::new());
        for (i, bit) in of {
            let [a, b, c] = [0, 1, 2].map(|part| self.word(Op::PartWord { of: *bit, part }));
            let both = self.word(Op::DotWord { bits: round8(k - i), of: vec![(a, b)] });
            let here = 1u64 << i;
            let two = self.word(Op::LinWord { add: 0, of: vec![(here, a), (here, b), (here.wrapping_mul(2).wrapping_neg(), both)] });
            last.push((two, c));
            all.extend([(1, two), (here, c)]);
        }
        let over = self.word(Op::DotWord { bits: k, of: last });
        all.push((2u64.wrapping_neg(), over));
        self.word(Op::LinWord { add: 0, of: all })
    }
}

impl Plan {
    /// The circuit has to be well made (`kinds`).
    pub fn new(circuit: &Circuit, drawn: bool) -> Plan {
        let mut b = Build { nodes: Vec::new(), words: 0, bits: 0 };
        let mut wires = Vec::new();
        for width in &circuit.inputs {
            if is_word(*width) {
                wires.push(Wire::Word(b.words));
                b.words += 1;
            } else {
                wires.extend((0..*width).map(|i| Wire::Bit(b.bits + u32::from(i))));
                b.bits += u32::from(*width);
            }
        }
        let (input_words, input_bits): (Vec<u8>, _) = (circuit.inputs.iter().copied().filter(|w| is_word(*w)).collect(), b.bits as usize);
        let used = needed(circuit, wires.len());
        let word = |wires: &[Wire], w: u32| match wires[w as usize] {
            Wire::Word(i) | Wire::Bit(i) => i,
        };
        for gate in &circuit.gates {
            let here = &used[wires.len()..wires.len() + gate.wires() as usize];
            let Some(highest) = here.iter().rposition(|u| *u) else {
                // Nobody uses it, so neither does anything look at what stands here
                wires.extend(here.iter().map(|_| Wire::Bit(0)));
                continue;
            };
            match gate {
                Gate::Lin { k: 1, add, of } => {
                    let of = of.iter().filter(|(c, _)| *c == 1).map(|(_, w)| word(&wires, *w)).collect();
                    wires.push(Wire::Bit(b.bit(Op::LinBit { flip: *add == 1, of })));
                }
                Gate::Lin { add, of, .. } => {
                    let of = of.iter().map(|(c, w)| (*c, word(&wires, *w))).collect();
                    wires.push(Wire::Word(b.word(Op::LinWord { add: *add, of })));
                }
                Gate::Dot { k, of } => {
                    let of = of.iter().map(|(x, y)| (word(&wires, *x), word(&wires, *y))).collect();
                    wires.push(if *k == 1 { Wire::Bit(b.bit(Op::DotBit { of })) } else { Wire::Word(b.word(Op::DotWord { bits: *k, of })) });
                }
                Gate::Split { k, of } => {
                    // Lower bits don't depend on higher ones
                    let (h, of) = (highest as u8 + 1, word(&wires, *of));
                    let bits = if drawn { b.split_drawn(of, h) } else { b.split_three(of, h) };
                    wires.extend(bits.into_iter().map(Wire::Bit));
                    wires.extend((h..*k).map(|_| Wire::Bit(0)));
                }
                Gate::Join { k, of } => {
                    let of: Vec<_> = of.iter().map(|(i, w)| (*i, word(&wires, *w))).collect();
                    wires.push(Wire::Word(b.join(drawn, *k, &of)));
                }
                Gate::Low { of, .. } => wires.push(wires[*of as usize]),
            }
        }
        let outputs: Vec<(u8, Wire)> =
            circuit.outputs.iter().flat_map(|(width, of)| of.iter().map(|w| (if of.len() == 1 { *width } else { 1 }, wires[*w as usize]))).collect();
        let (words, bits) = (b.words as usize, b.bits as usize);
        let mut levels = levels(b, &outputs);
        // Drawn seats open each input under a mask before they use it, and that is checked with the first segment (`Drawn::enter`)
        let mut first = Load::default();
        if drawn {
            (first.zero_words, first.zero_lanes) = (input_words.len(), input_bits.div_ceil(64));
        }
        if !first.is_empty() && levels.is_empty() {
            levels.push(Level::default());
        }
        let loads = loads(&mut levels, first);
        let mut plan = Plan { words, bits, levels, outputs, ahead: Vec::new(), loads, need: Need::default(), input_words, input_bits };
        if drawn {
            plan.make_ahead();
        }
        plan
    }

    fn make_ahead(&mut self) {
        let mut need = Need { words: self.input_words.clone(), lanes: self.input_bits.div_ceil(64), ..Need::default() };
        for level in &self.levels {
            for (_, h, _) in &level.opens {
                need.bits.extend((0..*h).map(|i| round8(h - i)));
            }
            need.bits.extend(level.blends.iter().map(|(_, bits, _)| *bits));
            need.words.extend(level.dots.iter().map(|(_, bits, _)| *bits));
            need.zeros += level.dots.len();
            need.lanes += level.lanes.len();
            need.zero_lanes += level.lanes.len();
        }
        need.zeros += need.bits.len();
        for bits in need.bits.chunks(SEGMENT) {
            let mut load = Load::default();
            bits.iter().for_each(|w| load.word(*w, 1));
            self.ahead.push(load);
        }
        for load in self.ahead.iter().chain(&self.loads) {
            let [words, lanes] = load.kinds().map(usize::from);
            need.alone.extend(core::iter::repeat_n(64, load.coins() + 9 * words));
            need.zeros_alone += 9 * words;
            need.lanes_alone += 9 * lanes;
            need.zero_lanes_alone += 9 * lanes;
            for (bytes, products) in load.words.iter().enumerate() {
                if let Some(products) = products {
                    need.alone.extend(core::iter::repeat_n(8 * bytes as u8, 18));
                    need.words.extend(core::iter::repeat_n(8 * bytes as u8, 9 * reduced(*products)));
                    need.zeros += 9 * reduced(*products);
                }
            }
            if let Some(products) = load.lanes {
                need.lanes_alone += 18;
                need.lanes += 9 * reduced(products);
                need.zero_lanes += 9 * reduced(products);
            }
        }
        self.need = need;
    }
}

/// Which wires an output depends on.
fn needed(circuit: &Circuit, inputs: usize) -> Vec<bool> {
    let all = inputs + circuit.gates.iter().map(|g| g.wires() as usize).sum::<usize>();
    let mut used = vec![false; all];
    circuit.outputs.iter().flat_map(|(_, w)| w).for_each(|w| used[*w as usize] = true);
    let mut end = all;
    for gate in circuit.gates.iter().rev() {
        let first = end - gate.wires() as usize;
        if used[first..end].contains(&true) {
            gate.uses(|w| used[w as usize] = true);
        }
        end = first;
    }
    used
}

impl Op {
    fn uses(&self, mut word: impl FnMut(u32), mut bit: impl FnMut(u32)) {
        match self {
            Op::LinWord { of, .. } => of.iter().for_each(|(_, w)| word(*w)),
            Op::LinBit { of, .. } => of.iter().for_each(|w| bit(*w)),
            Op::PartBit { of, .. } | Op::Open { of, .. } => word(*of),
            Op::PartWord { of, .. } | Op::Blend { of, .. } => bit(*of),
            Op::DotWord { of, .. } => of.iter().for_each(|(a, b)| {
                word(*a);
                word(*b);
            }),
            Op::DotBit { of } => of.iter().for_each(|(a, b)| {
                bit(*a);
                bit(*b);
            }),
        }
    }
    /// How many words, and how many bits, it gives.
    fn gives(&self) -> (u32, u32) {
        match self {
            Op::LinWord { .. } | Op::PartWord { .. } | Op::DotWord { .. } | Op::Blend { .. } => (1, 0),
            Op::LinBit { .. } | Op::PartBit { .. } | Op::DotBit { .. } => (0, 1),
            Op::Open { h, .. } => (0, 2 * u32::from(*h)),
        }
    }
}

/// Each step as early as it can be, without those that nobody needs.
fn levels(b: Build, outputs: &[(u8, Wire)]) -> Vec<Level> {
    let (mut live_words, mut live_bits) = (vec![false; b.words as usize], vec![false; b.bits as usize]);
    for (_, w) in outputs {
        match w {
            Wire::Word(i) => live_words[*i as usize] = true,
            Wire::Bit(i) => live_bits[*i as usize] = true,
        }
    }
    let mut live = vec![false; b.nodes.len()];
    for (i, node) in b.nodes.iter().enumerate().rev() {
        let (words, bits) = node.op.gives();
        let at = node.to as usize;
        live[i] =
            live_words[if words > 0 { at..at + 1 } else { 0..0 }].contains(&true) || live_bits[if bits > 0 { at..at + bits as usize } else { 0..0 }].contains(&true);
        if live[i] {
            node.op.uses(|w| live_words[w as usize] = true, |w| live_bits[w as usize] = true);
        }
    }
    let (mut word_at, mut bit_at) = (vec![0usize; b.words as usize], vec![0usize; b.bits as usize]);
    let mut levels: Vec<Level> = Vec::new();
    let mut bit_dots: Vec<Vec<(u32, Vec<(u32, u32)>)>> = Vec::new();
    for (node, _) in b.nodes.into_iter().zip(live).filter(|(_, live)| *live) {
        let (mut by_words, mut by_bits) = (0, 0);
        node.op.uses(|w| by_words = by_words.max(word_at[w as usize]), |w| by_bits = by_bits.max(bit_at[w as usize]));
        let here = by_words.max(by_bits);
        if levels.len() <= here {
            levels.resize_with(here + 1, Level::default);
            bit_dots.resize_with(here + 1, Vec::new);
        }
        let (words, bits) = node.op.gives();
        let (level, to) = (&mut levels[here], node.to);
        let mut after = here + 1;
        match node.op {
            Op::LinWord { add, of } => level.local.push(Local::LinWord { to, add, of }),
            Op::LinBit { flip, of } => level.local.push(Local::LinBit { to, flip, of }),
            Op::PartBit { of, part, place } => level.local.push(Local::PartBit { to, of, part, place }),
            Op::PartWord { of, part } => level.local.push(Local::PartWord { to, of, part }),
            Op::DotWord { bits, of } => {
                level.dots.push((to, bits, of));
                after += 1;
            }
            Op::DotBit { of } => {
                bit_dots[here].push((to, of));
                after += 1;
            }
            Op::Open { h, of } => {
                level.opens.push((to, h, of));
                after += 1;
            }
            Op::Blend { bits, of } => {
                level.blends.push((to, bits, of));
                after += 1;
            }
        }
        // What is local is there at once, the rest one level later
        let to = to as usize;
        word_at[if words > 0 { to..to + 1 } else { 0..0 }].fill(after - 1);
        bit_at[if bits > 0 { to..to + bits as usize } else { 0..0 }].fill(after - 1);
    }
    for (level, mut dots) in levels.iter_mut().zip(bit_dots) {
        dots.sort_by_key(|(_, of)| core::cmp::Reverse(of.len()));
        let mut dots = dots.into_iter().peekable();
        while dots.peek().is_some() {
            level.lanes.push(dots.by_ref().take(64).collect());
        }
    }
    levels
}

/// Says after which levels a check comes, and what each has to do. The last one comes after the last round, so nothing leaves the group before it.
/// `load` is what was sent before the first.
fn loads(levels: &mut [Level], mut load: Load) -> Vec<Load> {
    let mut loads = Vec::new();
    let end = levels.len().saturating_sub(1);
    let last = levels.iter().rposition(|l| l.sends()).or((!load.is_empty()).then_some(end));
    for (i, level) in levels.iter_mut().enumerate() {
        level.dots.iter().for_each(|(_, bits, of)| load.word(*bits, of.len()));
        level.lanes.iter().for_each(|lanes| load.lane(lanes[0].1.len()));
        load.zero_words += level.opens.len();
        load.zero_lanes += level.blends.len().div_ceil(64);
        if Some(i) == last || load.products() >= SEGMENT {
            level.check = true;
            loads.push(core::mem::take(&mut load));
        }
    }
    loads
}
