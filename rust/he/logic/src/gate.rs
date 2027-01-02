//! One gate on encrypted bits (docs/HOMOMORPHIC_LOGIC.md §4): add up the three, and bootstrap once. The blind rotation is that of TFHE ("GINX") for a secret of -1, 0 and 1, the gates of three inputs
//! are those of Micciancio and Polyakov (eprint 2020/086).
//!
//! A bit `m` between gates is `(a, b)` modulo 2^16 with `b - ⟨a, small⟩ = m·2^14 + noise`. All that is computed with here is public, so branches and indices on it are fine.

use crate::circuit::{Gate, Lit};
use crate::key::{ring, EvaluationKey, DIM, GADGET, N, Q, ROWS, SWITCH};
use chronolog_he::params::{params, Set};

/// `a`, then `b`.
pub type Bit = Vec<u16>;
pub const BIT_BYTES: usize = 2 * (DIM + 1);
const QUARTER: u16 = 1 << 14;
const EIGHTH: u16 = 1 << 13;
/// ⌊Q/8⌋ and twice that, for a bit modulo Q.
const RING_EIGHTH: u32 = Q / 8;
pub(crate) const RING_QUARTER: u32 = 2 * RING_EIGHTH;
/// What 2^26 leaves modulo Q.
const LEFT: u64 = (1 << 26) - Q as u64;

/// A bit under `ring`, modulo Q: `b - Σ a_k·z_k`.
pub(crate) struct Wide {
    pub a: Vec<u32>,
    pub b: u32,
}
impl Wide {
    fn add(&mut self, other: &Wide) {
        let m = ring();
        self.a.iter_mut().zip(&other.a).for_each(|(x, y)| *x = m.add(*x, *y));
        self.b = m.add(self.b, other.b);
    }
}
/// Coefficient `at` of a ring ciphertext, both halves as coefficients.
pub(crate) fn coefficient(b: &[u32], a: &[u32], at: usize) -> Wide {
    let m = ring();
    Wide { a: (0..N).map(|k| if k <= at { a[at - k] } else { m.neg(a[N + at - k]) }).collect(), b: b[at] }
}

/// `x mod Q` for x < 2^56: what is above bit 26 counts `LEFT` times, which leaves less than 2^43.
#[inline(always)]
fn fold(x: u64) -> u32 {
    ring().reduce((x & ((1 << 26) - 1)) + (x >> 26) * LEFT)
}

/// The room that gates need, and the powers of the ring's root.
pub struct Bench {
    /// `ψ^k` for k < 2N.
    powers: Vec<u32>,
    /// The NTT's place `x` is the polynomial at `ψ^points[x]`.
    points: Vec<usize>,
    acc: [Vec<u32>; 2],
    digits: Vec<Vec<u32>>,
    sums: [Vec<u64>; 2],
    next: Vec<u32>,
}

impl Default for Bench {
    fn default() -> Self {
        let (m, psi) = (ring(), params(Set::L10).psi[0]);
        let shift = usize::BITS - N.trailing_zeros();
        Bench {
            powers: std::iter::successors(Some(1), |p| Some(m.mul(*p, psi))).take(2 * N).collect(),
            points: (0..N).map(|x| 2 * (x.reverse_bits() >> shift) + 1).collect(),
            acc: [vec![0; N], vec![0; N]],
            digits: vec![vec![0; N]; ROWS],
            sums: [vec![0; N], vec![0; N]],
            next: vec![0; N],
        }
    }
}

/// Four digits in [-32, 32] whose sum over `GADGET` is within 2 of `x`, as residues.
#[inline(always)]
fn digits_of(x: u32) -> [u32; 4] {
    // All four halves of a digit at once. It is not negative: x/4 is at least -2^23, and this is 2^23 and a bit
    const HALVES: i32 = 32 * (1 + (1 << 6) + (1 << 12) + (1 << 18));
    let t = (((ring().center(x) + 2) >> 2) + HALVES) as u32;
    let residue = |digit: u32| {
        let digit = digit as i32 - 32;
        (digit + (Q as i32 & (digit >> 31))) as u32
    };
    [residue(t & 63), residue(t >> 6 & 63), residue(t >> 12 & 63), residue(t >> 18)]
}

impl Bench {
    /// For a bit's sum `(a, b)` with phase `φ` of a full turn of 2^16: a bit modulo Q that is 1 where `φ` is in the upper half of the turn. This is the bootstrapping: what noise it has follows from the
    /// evaluation key, and not from what the sum had.
    fn upper_half(&mut self, key: &EvaluationKey, sum: &[u16]) -> Wide {
        let m = ring();
        // To a turn of 2N
        let turn = |x: u16| (usize::from(x) + 16) >> 5 & (2 * N - 1);
        // X^-b times the polynomial whose coefficients are all -Q/8. A turn by N changes the sign
        let by = (2 * N - turn(sum[DIM])) & (2 * N - 1);
        let (low, high) = if by < N { (RING_EIGHTH, Q - RING_EIGHTH) } else { (Q - RING_EIGHTH, RING_EIGHTH) };
        let (from, to) = self.acc[0].split_at_mut(by % N);
        from.fill(low);
        to.fill(high);
        self.acc[1].fill(0);

        let steps = key.rows.chunks_exact(4 * ROWS * N);
        for (a, rows) in sum[..DIM].iter().zip(steps) {
            let e = turn(*a);
            if e == 0 {
                continue;
            }
            let (of_b, of_a) = self.digits.split_at_mut(GADGET.len());
            for (half, digits) in self.acc.iter().zip([of_b, of_a]) {
                for (x, c) in half.iter().enumerate() {
                    for (to, digit) in digits.iter_mut().zip(digits_of(*c)) {
                        to[x] = digit;
                    }
                }
            }
            self.digits.iter_mut().for_each(|d| m.forward(d));
            let (plus, minus) = rows.split_at(2 * ROWS * N);
            for part in 0..2 {
                for (sums, rows) in self.sums.iter_mut().zip([plus, minus]) {
                    sums.fill(0);
                    for (digit, row) in self.digits.iter().zip(rows.chunks_exact(2 * N)) {
                        // Eight products below 2^52
                        for ((s, d), k) in sums.iter_mut().zip(digit).zip(&row[part * N..(part + 1) * N]) {
                            *s += u64::from(*d) * u64::from(*k);
                        }
                    }
                }
                // (X^e - 1) times the one, and (X^-e - 1) times the other: of the two at most one is not an encryption of 0
                for x in 0..N {
                    let power = (e * self.points[x]) & (2 * N - 1);
                    let (on, back) = (m.sub(self.powers[power], 1), m.sub(self.powers[(2 * N - power) & (2 * N - 1)], 1));
                    self.next[x] = fold(u64::from(fold(self.sums[0][x])) * u64::from(on) + u64::from(fold(self.sums[1][x])) * u64::from(back));
                }
                m.inverse(&mut self.next);
                self.acc[part].iter_mut().zip(&self.next).for_each(|(x, y)| *x = m.add(*x, *y));
            }
        }
        // The constant coefficient is Q/8 in the upper half of the turn, and -Q/8 in the lower
        let mut bit = coefficient(&self.acc[0], &self.acc[1], 0);
        bit.b = m.add(bit.b, RING_EIGHTH);
        bit
    }

    /// `wires[at]` has to be there for every wire that the gate takes.
    pub fn gate(&mut self, key: &EvaluationKey, gate: &Gate, wires: &[Option<Bit>]) -> Bit {
        let wide = match *gate {
            Gate::Most(of) => self.upper_half(key, &sum(&of, wires, EIGHTH)),
            Gate::Odd(of) => {
                let mut of = sum(&of, wires, EIGHTH);
                of.iter_mut().for_each(|x| *x = x.wrapping_mul(2));
                self.upper_half(key, &of)
            }
            Gate::Pick([on, then, other]) => {
                let mut wide = self.upper_half(key, &sum(&[on, then], wires, EIGHTH));
                // Never both, so adding them is choosing
                wide.add(&self.upper_half(key, &sum(&[on.turned(), other], wires, EIGHTH)));
                wide
            }
        };
        under_small(key, &wide)
    }
}

/// The sum of the bits, with `more` of a turn. Turning a bit around is taking it from 2^14.
pub(crate) fn sum(of: &[Lit], wires: &[Option<Bit>], more: u16) -> Bit {
    let mut out = vec![0u16; DIM + 1];
    out[DIM] = more;
    for lit in of {
        match *lit {
            Lit::Known(v) => out[DIM] = out[DIM].wrapping_add(QUARTER * u16::from(v)),
            Lit::Wire { at, not } => {
                let bit = wires[at as usize].as_ref().expect("a wire is kept until its last use");
                if not {
                    out.iter_mut().zip(bit).for_each(|(x, y)| *x = x.wrapping_sub(*y));
                    out[DIM] = out[DIM].wrapping_add(QUARTER);
                } else {
                    out.iter_mut().zip(bit).for_each(|(x, y)| *x = x.wrapping_add(*y));
                }
            }
        }
    }
    out
}

/// From `ring` modulo Q to `small` modulo 2^16.
pub(crate) fn under_small(key: &EvaluationKey, wide: &Wide) -> Bit {
    let scaled = |x: u32| (((u64::from(x) << 16) + u64::from(Q / 2)) / u64::from(Q)) as u16;
    let mut out = vec![0u16; DIM + 1];
    out[DIM] = scaled(wide.b);
    for (k, a) in wide.a.iter().enumerate() {
        // Digits in [-2, 1], all halves at once
        let t = scaled(*a).wrapping_add(0xaaaa);
        for j in 0..SWITCH {
            let digit = (t >> (2 * j) & 3).wrapping_sub(2);
            if digit != 0 {
                let row = k * SWITCH + j;
                out[..DIM].iter_mut().zip(&key.switch_a[row * DIM..(row + 1) * DIM]).for_each(|(x, y)| *x = x.wrapping_sub(digit.wrapping_mul(*y)));
                out[DIM] = out[DIM].wrapping_sub(digit.wrapping_mul(key.switch_b[row]));
            }
        }
    }
    out
}

/// The bit of `b - ⟨a, small⟩`, or None where it is none of the two.
pub(crate) fn nearest(phase: u16) -> Option<bool> {
    match phase.wrapping_add(EIGHTH) >> 14 {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Circuit;
    use crate::key::Secret;
    use crate::seal::Sealed;

    /// The noise that gates leave is that of docs/HOMOMORPHIC_LOGIC.md §4, on which the chance of a wrong bit rests. A mistake in a digit or in the key that still gives right bits would show here.
    #[test]
    fn noise_is_as_calculated() {
        const SAMPLES: usize = 150;
        let secret = Secret::new(&[1; 32]);
        let key = EvaluationKey::read(&secret.evaluation_key()).expect("its own key");
        let (bits, mut bench) = (0x2d_u64, Bench::default());
        let circuit = Circuit::read(&[&b"clgkey01"[..], &[1, 6, 0, 0]].concat()).expect("one input of six bits");
        let sealed = Sealed::read(&secret.seal(&circuit, &[bits], &[0; 32]).expect("sealed"), 6).expect("its own inputs");
        let mut wires: Vec<Option<Bit>> = (0..6).map(|i| Some(under_small(&key, &sealed.bit(i)))).collect();
        let mut plain: Vec<bool> = (0..6).map(|i| bits >> i & 1 == 1).collect();
        // Each gate on what gates before it gave
        type Of = fn([Lit; 3]) -> Gate;
        let gates: [(Of, i64); 3] = [(Gate::Most, 197_298), (Gate::Odd, 197_298), (Gate::Pick, 265_515)];
        for (made, calculated) in gates {
            let mut squares = 0i64;
            for n in 0..SAMPLES {
                let first = wires.len();
                let of = [1 + n % 5, 2 + n % 3, 6].map(|back| Lit::Wire { at: (first - back) as u32, not: (n + back) % 4 == 0 });
                let [a, b, c] = of.map(|l| matches!(l, Lit::Wire { at, not } if plain[at as usize] != not));
                let gate = made(of);
                let wanted = match gate {
                    Gate::Most(_) => a & b | a & c | b & c,
                    Gate::Odd(_) => a ^ b ^ c,
                    Gate::Pick(_) => if a { b } else { c },
                };
                let bit = bench.gate(&key, &gate, &wires);
                let phase = bit[DIM].wrapping_sub(secret.under_small(&bit[..DIM]));
                assert_eq!(nearest(phase), Some(wanted), "{gate:?}");
                let noise = i64::from(phase.wrapping_sub(QUARTER * u16::from(wanted)) as i16);
                squares += noise * noise;
                wires.push(Some(bit));
                plain.push(wanted);
            }
            let variance = squares / SAMPLES as i64;
            assert!(variance < calculated * 3 / 2 && variance > calculated / 2, "{variance}, and {calculated} was calculated");
        }
    }
}
