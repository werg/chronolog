//! What the person does with their secret beside making keys: sealing inputs and opening outputs (docs/HOMOMORPHIC_LOGIC.md §3).

use crate::circuit::Circuit;
use crate::gate::{coefficient, nearest, Wide, BIT_BYTES, RING_QUARTER};
use crate::key::{ring, Secret, DIM, N, POLY_BYTES, Q};
use crate::Refused;
use chronolog_he::hash::{h, prf, prf_xof, xof};
use chronolog_he::params::Set;
use chronolog_he::ring::{pack_words, unpack_words};
use chronolog_he::sample::{cbd21, uniform_ntt};

const INPUTS: &[u8; 8] = b"clglinp1";
const OUTPUT: &[u8; 8] = b"clglout1";
const INPUTS_HEAD: usize = 72;
const OUTPUT_HEAD: usize = 40;

/// The public half of the ring ciphertext `at`, as coefficients.
fn mask_of(kid: &[u8; 32], nonce: &[u8; 32], at: u32) -> Vec<u32> {
    let mut a = uniform_ntt(Set::L10, 0, &mut xof("logic-in", &[&kid[..], nonce, &at.to_le_bytes()].concat()));
    ring().inverse(&mut a);
    a
}
/// Names what was asked for: this circuit on these inputs, which name the key.
pub fn job(circuit: &Circuit, sealed: &[u8]) -> [u8; 32] {
    h("logic-job", &[circuit.id, h("logic-inputs", sealed)].concat())
}

impl Secret {
    /// Seals one number for each input of the circuit, 1024 bits to a ring ciphertext of 3.3 KB. `coins` are 32 random bytes. Should a device draw the same ones twice, two different
    /// inputs still get different masks.
    pub fn seal(&self, circuit: &Circuit, values: &[u64], coins: &[u8; 32]) -> Result<Vec<u8>, Refused> {
        if values.len() != circuit.inputs.len() || values.iter().zip(&circuit.inputs).any(|(v, w)| *w < 64 && v >> w != 0) {
            return Err(Refused::Value);
        }
        let bits: Vec<u8> = values.iter().zip(&circuit.inputs).flat_map(|(v, w)| (0..*w).map(move |i| (v >> i & 1) as u8)).collect();
        let nonce = prf(&self.seed, "logic-nonce", &[&coins[..], &bits].concat());
        let m = ring();
        let mut out = [&INPUTS[..], &self.kid, &nonce].concat();
        for (at, bits) in bits.chunks(N).enumerate() {
            let at = at as u32;
            // a·z + e + m·Q/4
            let mut b = mask_of(&self.kid, &nonce, at);
            m.forward(&mut b);
            b.iter_mut().zip(&self.ring_ntt).for_each(|(a, z)| *a = m.mul(*a, *z));
            m.inverse(&mut b);
            let errors = cbd21(N, &mut prf_xof(&self.seed, "logic-in-e", &[&nonce[..], &at.to_le_bytes()].concat()));
            b.iter_mut().zip(errors).for_each(|(b, e)| *b = m.add(*b, m.reduce_i64(e.into())));
            b.iter_mut().zip(bits).for_each(|(b, bit)| *b = m.add(*b, u32::from(*bit) * RING_QUARTER));
            out.extend(pack_words(Q, &b));
        }
        Ok(out)
    }

    /// The numbers of an output. It is refused where it says to be of another job, or has a bit that is neither 0 nor 1. **Neither finds a made-up answer:** §6.
    pub fn open(&self, circuit: &Circuit, sealed: &[u8], output: &[u8]) -> Result<Vec<u64>, Refused> {
        let count: usize = circuit.outputs.iter().map(Vec::len).sum();
        if output.len() != OUTPUT_HEAD + count * BIT_BYTES || &output[..8] != OUTPUT || output[8..OUTPUT_HEAD] != job(circuit, sealed) {
            return Err(Refused::Output);
        }
        let bits: Vec<bool> = output[OUTPUT_HEAD..]
            .chunks_exact(BIT_BYTES)
            .map(|bytes| {
                let bit: Vec<u16> = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
                nearest(bit[DIM].wrapping_sub(self.under_small(&bit[..DIM])))
            })
            .collect::<Option<_>>()
            .ok_or(Refused::Output)?;
        let mut rest = bits.iter();
        Ok(circuit.outputs.iter().map(|o| rest.by_ref().take(o.len()).enumerate().fold(0, |n, (i, bit)| n | u64::from(*bit) << i)).collect())
    }
}

/// Sealed inputs as whoever computes reads them: ring ciphertexts with both halves as coefficients.
pub(crate) struct Sealed {
    pub kid: [u8; 32],
    polys: Vec<[Vec<u32>; 2]>,
}
impl Sealed {
    pub fn read(bytes: &[u8], bits: usize) -> Result<Self, Refused> {
        if bytes.len() != INPUTS_HEAD + bits.div_ceil(N) * POLY_BYTES || &bytes[..8] != INPUTS {
            return Err(Refused::Inputs);
        }
        let (mut kid, mut nonce) = ([0; 32], [0; 32]);
        kid.copy_from_slice(&bytes[8..40]);
        nonce.copy_from_slice(&bytes[40..INPUTS_HEAD]);
        let polys = bytes[INPUTS_HEAD..].chunks_exact(POLY_BYTES).enumerate();
        let polys = polys.map(|(at, b)| Ok([unpack_words(Q, N, b).map_err(|_| Refused::Inputs)?, mask_of(&kid, &nonce, at as u32)])).collect::<Result<_, Refused>>()?;
        Ok(Sealed { kid, polys })
    }
    /// Bit `at` of all.
    pub fn bit(&self, at: usize) -> Wide {
        let [b, a] = &self.polys[at / N];
        coefficient(b, a, at % N)
    }
}

/// The file of an output.
pub(crate) fn output(job: &[u8; 32], bits: impl Iterator<Item = Vec<u16>>) -> Vec<u8> {
    let mut out = [&OUTPUT[..], job].concat();
    bits.for_each(|bit| out.extend(bit.iter().flat_map(|x| x.to_le_bytes())));
    out
}
