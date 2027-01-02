//! Working a circuit out, gate by gate, without any secret (docs/HOMOMORPHIC_LOGIC.md §5).

use crate::circuit::{Circuit, Lit};
use crate::gate::{sum, under_small, Bench, Bit};
use crate::key::EvaluationKey;
use crate::seal::{job, output, Sealed};
use crate::Refused;

/// It can be stopped between any two gates. Keeps a wire only until its last use.
pub struct Run {
    circuit: Circuit,
    job: [u8; 32],
    kid: [u8; 32],
    wires: Vec<Option<Bit>>,
    /// How often each wire is still taken.
    uses: Vec<u32>,
    next: usize,
    bench: Bench,
}

impl Run {
    pub fn new(key: &EvaluationKey, circuit: Circuit, sealed: &[u8]) -> Result<Run, Refused> {
        let bits = circuit.input_bits();
        let inputs = Sealed::read(sealed, bits)?;
        if inputs.kid != key.kid {
            return Err(Refused::Key);
        }
        let mut uses = vec![0u32; bits + circuit.gates.len()];
        for lit in circuit.gates.iter().flat_map(|g| g.takes()).chain(circuit.outputs.iter().flatten()) {
            if let Lit::Wire { at, .. } = lit {
                uses[*at as usize] += 1;
            }
        }
        let wires = (0..bits).map(|at| (uses[at] > 0).then(|| under_small(key, &inputs.bit(at)))).collect();
        Ok(Run { job: job(&circuit, sealed), kid: key.kid, circuit, wires, uses, next: 0, bench: Bench::default() })
    }

    /// Does at most so many gates, and says how many are left. The key has to be that of the run.
    pub fn step(&mut self, key: &EvaluationKey, most: usize) -> Result<usize, Refused> {
        if key.kid != self.kid {
            return Err(Refused::Key);
        }
        let end = self.circuit.gates.len().min(self.next.saturating_add(most));
        while self.next < end {
            let gate = self.circuit.gates[self.next];
            self.next += 1;
            let bit = self.bench.gate(key, &gate, &self.wires);
            let used = self.uses[self.wires.len()] > 0;
            self.wires.push(used.then_some(bit));
            for lit in gate.takes() {
                if let Lit::Wire { at, .. } = *lit {
                    let at = at as usize;
                    self.uses[at] -= 1;
                    if self.uses[at] == 0 {
                        self.wires[at] = None;
                    }
                }
            }
        }
        Ok(self.circuit.gates.len() - self.next)
    }

    /// The output's file, once no gate is left.
    pub fn output(&self) -> Result<Vec<u8>, Refused> {
        if self.next < self.circuit.gates.len() {
            return Err(Refused::Order);
        }
        Ok(output(&self.job, self.circuit.outputs.iter().flatten().map(|lit| sum(&[*lit], &self.wires, 0))))
    }
}
