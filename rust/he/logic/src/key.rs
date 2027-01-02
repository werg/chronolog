//! Keys (docs/HOMOMORPHIC_LOGIC.md §3). Two secrets follow from the person's seed: `small`, under which bits are between gates, and `ring`, under which a gate is worked out.
//! The evaluation key has each coefficient of `small` encrypted under `ring`, and `ring` encrypted under `small`.

use crate::Refused;
use chronolog_he::hash::{prf, prf_xof, xof};
use chronolog_he::params::Set;
use chronolog_he::ring::{modulus, pack_words, unpack_words, Modulus};
use chronolog_he::sample::{cbd21, ternary, uniform_ntt};

/// The ring is that of L10: degree 1024 and a prime of 26 bits.
pub const N: usize = 1024;
/// Coefficients of `small`. Its ciphertexts are modulo 2^16.
pub const DIM: usize = 609;
pub const Q: u32 = 67_104_769;
/// What a digit of a ring element stands for. Digits have 6 bits, and the lowest two bits are rounded away.
pub const GADGET: [u32; 4] = [1 << 2, 1 << 8, 1 << 14, 1 << 20];
/// Digits of the one and of the other half of a ring ciphertext.
pub const ROWS: usize = 2 * GADGET.len();
/// Digits of 2 bits for the way back to `small`.
pub const SWITCH: usize = 8;

const MAGIC: &[u8; 8] = b"clglkey1";
/// 1024 numbers of 26 bits.
pub(crate) const POLY_BYTES: usize = N * 26 / 8;
const HEAD: usize = 40;
pub const KEY_BYTES: usize = HEAD + 2 * DIM * ROWS * POLY_BYTES + 2 * N * SWITCH;

pub(crate) fn ring() -> &'static Modulus {
    modulus(Set::L10, 0)
}
/// The public half of row `at`, in the NTT domain. It follows from the key's name, so nobody has to send it.
fn mask_of(kid: &[u8; 32], at: u32) -> Vec<u32> {
    uniform_ntt(Set::L10, 0, &mut xof("logic-a", &[&kid[..], &at.to_le_bytes()].concat()))
}
/// The public halves of the way back, `DIM` for each of its rows.
fn switch_masks(kid: &[u8; 32]) -> Vec<u16> {
    let mut stream = xof("logic-switch", kid);
    (0..N * SWITCH * DIM).map(|_| u16::from_le_bytes(stream.take())).collect()
}

pub struct Secret {
    pub(crate) seed: [u8; 32],
    /// Names the key, and says nothing of it.
    pub kid: [u8; 32],
    pub(crate) small: Vec<i8>,
    ring: Vec<i8>,
    /// `ring` in the NTT domain.
    pub(crate) ring_ntt: Vec<u32>,
}

impl Secret {
    pub fn new(seed: &[u8; 32]) -> Self {
        let m = ring();
        let coefficients = ternary(N, &mut prf_xof(seed, "logic-ring", &[]));
        let mut ring_ntt: Vec<u32> = coefficients.iter().map(|c| m.reduce_i64((*c).into())).collect();
        m.forward(&mut ring_ntt);
        Secret { seed: *seed, kid: prf(seed, "logic-kid", &[]), small: ternary(DIM, &mut prf_xof(seed, "logic-small", &[])), ring: coefficients, ring_ntt }
    }

    /// What whoever computes needs: 31 MB that say nothing of the key or of what it seals, by the assumptions of §2.
    pub fn evaluation_key(&self) -> Vec<u8> {
        let m = ring();
        let mut out = Vec::with_capacity(KEY_BYTES);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.kid);
        let mut at = 0u32;
        for s in &self.small {
            // Whether it is 1, and whether it is -1
            for is in [(*s & 1) & !(*s >> 7), -(*s >> 7)] {
                for row in 0..ROWS {
                    let a = mask_of(&self.kid, at);
                    let mut b: Vec<u32> = cbd21(N, &mut prf_xof(&self.seed, "logic-e", &at.to_le_bytes())).iter().map(|e| m.reduce_i64((*e).into())).collect();
                    m.forward(&mut b);
                    // A constant is the same at every point
                    let digit = is as u32 * GADGET[row % GADGET.len()];
                    for ((b, a), z) in b.iter_mut().zip(&a).zip(&self.ring_ntt) {
                        let message = if row < GADGET.len() { digit } else { m.neg(m.mul(digit, *z)) };
                        *b = m.add(*b, m.add(m.mul(*a, *z), message));
                    }
                    out.extend(pack_words(Q, &b));
                    at += 1;
                }
            }
        }
        let (masks, errors) = (switch_masks(&self.kid), cbd21(N * SWITCH, &mut prf_xof(&self.seed, "logic-switch-e", &[])));
        for (row, (a, e)) in masks.chunks_exact(DIM).zip(&errors).enumerate() {
            let message = (self.ring[row / SWITCH] as u16).wrapping_shl(2 * (row % SWITCH) as u32);
            let b = self.under_small(a).wrapping_add(*e as u16).wrapping_add(message);
            out.extend_from_slice(&b.to_le_bytes());
        }
        out
    }

    /// `⟨a, small⟩` modulo 2^16.
    pub(crate) fn under_small(&self, a: &[u16]) -> u16 {
        a.iter().zip(&self.small).fold(0, |sum, (a, s)| sum.wrapping_add(a.wrapping_mul(*s as u16)))
    }
}

pub struct EvaluationKey {
    pub kid: [u8; 32],
    /// For each coefficient, sign and row: `b`, then `a`, both in the NTT domain.
    pub(crate) rows: Vec<u32>,
    pub(crate) switch_a: Vec<u16>,
    pub(crate) switch_b: Vec<u16>,
}

impl EvaluationKey {
    pub fn read(bytes: &[u8]) -> Result<Self, Refused> {
        if bytes.len() != KEY_BYTES || &bytes[..8] != MAGIC {
            return Err(Refused::Key);
        }
        let mut kid = [0; 32];
        kid.copy_from_slice(&bytes[8..HEAD]);
        let (rings, switch) = bytes[HEAD..].split_at(2 * DIM * ROWS * POLY_BYTES);
        let mut rows = Vec::with_capacity(4 * DIM * ROWS * N);
        for (at, b) in rings.chunks_exact(POLY_BYTES).enumerate() {
            rows.extend(unpack_words(Q, N, b).map_err(|_| Refused::Key)?);
            rows.extend(mask_of(&kid, at as u32));
        }
        let switch_b = switch.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        Ok(EvaluationKey { kid, rows, switch_a: switch_masks(&kid), switch_b })
    }
}
