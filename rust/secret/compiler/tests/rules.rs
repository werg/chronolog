//! What `Wires::gate` gives is what the gate gives: small graphs of gates, each on every input. This is the one assumption about it that the proof makes.
mod common;
use chronolog_secret_compiler::bits::{to_bits, Adder};
use chronolog_secret_compiler::build::{Wires, V};
use chronolog_secret_compiler::circuit::map;
use chronolog_secret_compiler::keyed::{to_keyed, Cost};
use chronolog_secret_compiler::mixed::to_mixed;
use chronolog_secret_compiler::{Circuit, Line};
use chronolog_wires::{apply, mask, Gate, Values};
use common::{KeyedFile, Random};

const INPUTS: [u8; 4] = [1, 2, 3, 3];
const MOST: u8 = 6;

enum Made {
    Input,
    Number(u64),
    Gate(Gate<usize>),
}
struct Graph {
    made: Vec<Made>,
    widths: Vec<u8>,
    wires: Wires,
    values: Vec<V>,
}
impl Graph {
    /// One of this width that is there, or a number.
    fn of(&mut self, random: &mut Random, width: u8) -> usize {
        let there: Vec<usize> = (0..self.widths.len()).filter(|i| self.widths[*i] == width).collect();
        if !there.is_empty() && random.below(4) > 0 {
            return there[random.below(there.len())];
        }
        let n = match random.below(4) {
            0 => 0,
            1 => mask(width),
            2 => 1,
            _ => random.next() & mask(width),
        };
        self.made.push(Made::Number(n));
        self.widths.push(width);
        let v = self.wires.number(n);
        self.values.push(v);
        self.values.len() - 1
    }
    fn grow(&mut self, random: &mut Random) {
        let width = 1 + random.below(MOST as usize) as u8;
        let kind = random.below(11);
        let (g, gives) = match kind {
            0..=6 => {
                let (a, b) = (self.of(random, width), self.of(random, width));
                match kind {
                    0 => (Gate::Add { width, a, b }, width),
                    1 => (Gate::Sub { width, a, b }, width),
                    2 => (Gate::Mul { width, a, b }, width),
                    3 => (Gate::And { width, a, b }, width),
                    4 => (Gate::Xor { width, a, b }, width),
                    5 => (Gate::Equal { width, a, b }, 1),
                    _ => (Gate::Less { width, a, b }, 1),
                }
            }
            7 => (Gate::Select { width, on: self.of(random, 1), then: self.of(random, width), other: self.of(random, width) }, width),
            8 => {
                let of = random.below(self.widths.len());
                let low = random.below(self.widths[of] as usize) as u8;
                let width = 1 + random.below((self.widths[of] - low) as usize) as u8;
                (Gate::Slice { of, low, width }, width)
            }
            9 => {
                let (low_width, high_width) = (1 + random.below(3) as u8, 1 + random.below(3) as u8);
                (Gate::Concat { low: self.of(random, low_width), low_width, high: self.of(random, high_width), high_width }, low_width + high_width)
            }
            _ => (Gate::Spread { bit: self.of(random, 1), width }, width),
        };
        let v = self.wires.gate(map(&g, |i, _| self.values[i]));
        self.made.push(Made::Gate(g));
        self.widths.push(gives);
        self.values.push(v);
    }
}

#[test]
fn every_gate_gives_what_it_says() {
    let mut random = Random(11);
    let bits: u8 = INPUTS.iter().sum();
    for round in 0..3000 {
        let mut graph = Graph { made: Vec::new(), widths: INPUTS.to_vec(), wires: Wires::new(&INPUTS, 1 << 20), values: (0..INPUTS.len()).map(|i| V::Wire(i as u32)).collect() };
        graph.made.extend(INPUTS.iter().map(|_| Made::Input));
        for _ in 0..12 {
            graph.grow(&mut random);
        }
        let circuit = graph.wires.finish(&graph.values, &graph.widths);
        assert_eq!(Circuit::decode(&circuit.encode()).as_ref(), Ok(&circuit));
        let (few, flat) = (to_bits(&circuit, Adder::Few).unwrap(), to_bits(&circuit, Adder::Flat).unwrap());
        let mixed = to_mixed(&circuit).unwrap();
        let keyed = KeyedFile::of(&circuit);
        for code in 0..1u64 << bits {
            let mut rest = code;
            let inputs: Vec<u64> = INPUTS
                .iter()
                .map(|w| {
                    let n = rest & mask(*w);
                    rest >>= w;
                    n
                })
                .collect();
            let mut wanted: Vec<u64> = Vec::new();
            for (i, made) in graph.made.iter().enumerate() {
                wanted.push(match made {
                    Made::Input => inputs[i],
                    Made::Number(n) => *n,
                    Made::Gate(g) => apply(map(g, |i, _| wanted[i])),
                });
            }
            assert_eq!(circuit.eval(&inputs).as_ref(), Ok(&wanted), "round {round}, {inputs:?}");
            assert_eq!(few.eval(&inputs), wanted, "round {round}, {inputs:?}");
            assert_eq!(flat.eval(&inputs), wanted, "round {round}, {inputs:?}");
            assert_eq!(mixed.eval(&inputs).as_ref(), Ok(&wanted), "round {round}, {inputs:?}");
            assert_eq!(keyed.eval(&inputs), wanted, "round {round}, {inputs:?}");
        }
    }
}

/// The bits of each gate alone, which the rules above don't touch.
#[test]
fn single_gates_in_bits() {
    for width in 1..=5u8 {
        let (a, b) = (0u32, 1u32);
        let gates = [
            Gate::Add { width, a, b },
            Gate::Sub { width, a, b },
            Gate::Mul { width, a, b },
            Gate::And { width, a, b },
            Gate::Xor { width, a, b },
            Gate::Equal { width, a, b },
            Gate::Less { width, a, b },
        ];
        for g in gates {
            let circuit = Circuit { inputs: vec![width; 2], lines: vec![Line::Gate(g)], outputs: vec![2] };
            let keyed = KeyedFile::of(&circuit);
            for a in 0..=mask(width) {
                for b in 0..=mask(width) {
                    assert_eq!(keyed.eval(&[a, b]), circuit.eval(&[a, b]).unwrap(), "{g:?} keyed {a} {b}");
                }
            }
            for adder in [Adder::Few, Adder::Flat] {
                let bits = to_bits(&circuit, adder).unwrap();
                for a in 0..=mask(width) {
                    for b in 0..=mask(width) {
                        assert_eq!(bits.eval(&[a, b]), circuit.eval(&[a, b]).unwrap(), "{g:?} {adder:?} {a} {b}");
                    }
                }
            }
        }
    }
}

/// What the document says that they take on encrypted bits (docs/HOMOMORPHIC_LOGIC.md §1).
#[test]
fn what_gates_cost_on_encrypted_bits() {
    let (width, a, b) = (64u8, 0u32, 1u32);
    let cost = |inputs: Vec<u8>, g| {
        let outputs = vec![inputs.len() as u32];
        to_keyed(&Circuit { inputs, lines: vec![Line::Gate(g)], outputs }).unwrap().cost()
    };
    assert_eq!(cost(vec![64; 2], Gate::Less { width, a, b }), Cost { gates: 64, turns: 64, layers: 64 });
    assert_eq!(cost(vec![64; 2], Gate::Add { width, a, b }), Cost { gates: 127, turns: 127, layers: 64 });
    assert_eq!(cost(vec![64; 2], Gate::Equal { width, a, b }), Cost { gates: 127, turns: 127, layers: 7 });
    assert_eq!(cost(vec![1, 64, 64], Gate::Select { width, on: 0, then: 1, other: 2 }), Cost { gates: 64, turns: 128, layers: 1 });
}

#[test]
fn a_file_that_is_not_as_written_is_refused() {
    let circuit = Circuit { inputs: vec![8, 8], lines: vec![Line::Number { width: 8, value: 200 }, Line::Gate(Gate::Add { width: 8, a: 0, b: 2 })], outputs: vec![3] };
    let good = circuit.encode();
    assert_eq!(Circuit::decode(&good), Ok(circuit.clone()));
    for cut in 0..good.len() {
        assert!(Circuit::decode(&good[..cut]).is_err(), "cut at {cut}");
    }
    assert!(Circuit::decode(&[&good[..], &[0]].concat()).is_err());
    // Every other byte: refused, or another circuit with exactly these bytes
    for i in 0..good.len() {
        for byte in 0..=255u8 {
            let mut other = good.clone();
            other[i] = byte;
            if let Ok(read) = Circuit::decode(&other) {
                assert_eq!(read.encode(), other);
            }
        }
    }
    let wrong = |lines: Vec<Line>, outputs: Vec<u32>| Circuit { inputs: vec![8, 4], lines, outputs }.widths().is_err();
    assert!(wrong(vec![Line::Gate(Gate::Add { width: 8, a: 0, b: 1 })], vec![2]));
    assert!(wrong(vec![Line::Gate(Gate::Slice { of: 1, low: 2, width: 3 })], vec![2]));
    assert!(wrong(vec![Line::Number { width: 4, value: 16 }], vec![2]));
    assert!(wrong(vec![], vec![2]));
    assert!(!wrong(vec![], vec![1]));
}

/// "Bristol Fashion" as MP-SPDZ reads it: XOR, AND and INV, every wire once, the outputs last.
#[test]
fn the_file_for_others() {
    let circuit = Circuit { inputs: vec![4, 4], lines: vec![Line::Gate(Gate::Mul { width: 4, a: 0, b: 1 }), Line::Number { width: 4, value: 9 }], outputs: vec![2, 3, 0] };
    let text = to_bits(&circuit, Adder::Flat).unwrap().bristol().unwrap();
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let head: Vec<usize> = lines.next().unwrap().split(' ').map(|n| n.parse().unwrap()).collect();
    assert_eq!((lines.next(), lines.next()), (Some("2 4 4"), Some("3 4 4 4")));
    let gates: Vec<Vec<&str>> = lines.map(|l| l.split(' ').collect()).collect();
    assert_eq!(gates.len(), head[0]);
    for (a, b) in [(0u64, 0u64), (3, 5), (15, 15), (7, 9)] {
        let mut wires: Vec<Option<bool>> = vec![None; head[1]];
        for i in 0..4 {
            wires[i] = Some(a >> i & 1 == 1);
            wires[4 + i] = Some(b >> i & 1 == 1);
        }
        for g in &gates {
            let at = |i: usize| g[i].parse::<usize>().unwrap();
            let (v, to) = match *g.last().unwrap() {
                "XOR" => (wires[at(2)].unwrap() ^ wires[at(3)].unwrap(), at(4)),
                "AND" => (wires[at(2)].unwrap() & wires[at(3)].unwrap(), at(4)),
                "INV" => (!wires[at(2)].unwrap(), at(3)),
                other => panic!("{other}"),
            };
            assert!(wires[to].replace(v).is_none());
        }
        let last: Vec<u64> = wires[head[1] - 12..].chunks(4).map(|c| c.iter().enumerate().map(|(i, b)| u64::from(b.unwrap()) << i).sum()).collect();
        assert_eq!(last, [(a * b) & 15, 9, a]);
    }
}
