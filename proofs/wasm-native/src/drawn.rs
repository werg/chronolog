//! What proofs are hashed with, and how the random numbers are drawn from what was said.
//!
//! All of it is BLAKE3, because its rows are cheap (`machine`), and proofs are checked in proofs. The hash trees are upstream's. The transcript is a chain of single compressions, so that a row of a chip
//! takes 64 bytes of what is said and gives 32 of what is drawn, with nothing across.

use binius_hash::Blake3HashSuite;
use binius_iop::fri::calculate_n_test_queries;
use binius_transcript::fiat_shamir::Challenger;
use bytes::{Buf, BufMut, buf::UninitSlice};

pub type Suite = Blake3HashSuite;

/// What no step of a proof may give a forger more than, as a power of two. Who forges without interaction tries hashes, and each try wins with the chance of one step.
pub const TARGET: f64 = -(SECURITY_BITS as f64);

/// Bits of soundness that the queries give. The other steps of a proof are about as good, and many proofs in one add up (docs/WASM_NATIVE_FOLDING.md), hence more than the 96 of upstream.
pub const SECURITY_BITS: usize = 100;

/// Work that whoever makes a proof of many shards does before the numbers are drawn that all of them have in common, as a power of two of hashes. A forger has to do it for each try. It is only for the one
/// step that gets worse with the number of shards, and there is no more of it than this.
pub const MOST_WORK: usize = 8;
/// What shows it: a number of 8 bytes.
pub const WORK_BYTES: usize = 8;

pub fn n_queries(log_inverse_rate: usize) -> usize {
    calculate_n_test_queries(SECURITY_BITS, log_inverse_rate)
}

pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
/// Of BLAKE3 itself: a message of one block has all three, so 11.
pub const CHUNK_START: u32 = 1;
pub const CHUNK_END: u32 = 2;
pub const PARENT: u32 = 4;
pub const HASH_ROOT: u32 = 8;
/// Our own, which BLAKE3 never sets: 64 bytes that were said, the last ones before a draw (as many as the length says, then zeros), and more numbers of the same draw.
pub const SAID: u32 = 1 << 16;
pub const DRAW: u32 = 1 << 17;
pub const MORE: u32 = 1 << 18;

/// What a compression takes besides the 96 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct How {
    /// Of the chunk of 1,024 bytes.
    pub counter: u32,
    pub len: u32,
    pub flags: u32,
}

/// The compression of BLAKE3, down to 32 bytes.
pub fn compress(cv: &[u32; 8], block: &[u32; 16], how: How) -> [u32; 8] {
    const ORDER: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    let mut v = [0; 16];
    v[..8].copy_from_slice(cv);
    v[8..12].copy_from_slice(&IV[..4]);
    v[12..].copy_from_slice(&[how.counter, 0, how.len, how.flags]);
    let mut m = *block;
    for _ in 0..7 {
        let mut g = |a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        };
        g(0, 4, 8, 12, m[0], m[1]);
        g(1, 5, 9, 13, m[2], m[3]);
        g(2, 6, 10, 14, m[4], m[5]);
        g(3, 7, 11, 15, m[6], m[7]);
        g(0, 5, 10, 15, m[8], m[9]);
        g(1, 6, 11, 12, m[10], m[11]);
        g(2, 7, 8, 13, m[12], m[13]);
        g(3, 4, 9, 14, m[14], m[15]);
        m = ORDER.map(|i| m[i]);
    }
    std::array::from_fn(|i| v[i] ^ v[i + 8])
}

/// The transcript's random numbers: the chaining value after all that was said. What is drawn begins at a compression of its own. How much was drawn changes what
/// follows, so both sides have to draw as many, which they do, since they run the same protocol.
#[derive(Clone)]
pub struct Drawn {
    cv: [u32; 8],
    /// What isn't compressed yet, or what was drawn last.
    bytes: [u8; 64],
    at: usize,
    drawing: bool,
}
impl Default for Drawn {
    fn default() -> Self {
        Self {
            cv: IV,
            bytes: [0; 64],
            at: 0,
            drawing: false,
        }
    }
}
impl Drawn {
    fn step(&mut self, len: u32, flags: u32) {
        let words = self.bytes.as_chunks::<4>().0;
        let block = std::array::from_fn(|i| u32::from_le_bytes(words[i]));
        self.cv = compress(
            &self.cv,
            &block,
            How {
                counter: 0,
                len,
                flags,
            },
        );
        self.bytes = [0; 64];
        self.at = 0;
    }
    fn draw(&mut self, len: u32, flags: u32) {
        self.step(len, flags);
        (self.bytes.as_chunks_mut::<4>().0.iter_mut().zip(self.cv))
            .for_each(|(to, w)| *to = w.to_le_bytes());
        self.drawing = true;
    }
    /// 32 bytes by all of these.
    pub fn of(parts: &[&[u8]]) -> [u64; 4] {
        let mut all = Self::default();
        parts.iter().for_each(|p| all.observer().put_slice(p));
        std::array::from_fn(|_| all.sampler().get_u64_le())
    }
}

impl Challenger for Drawn {
    fn sampler(&mut self) -> &mut impl Buf {
        if !self.drawing {
            self.draw(self.at as u32, DRAW);
        }
        self
    }
    fn observer(&mut self) -> &mut impl BufMut {
        self
    }
}

unsafe impl BufMut for Drawn {
    fn remaining_mut(&self) -> usize {
        usize::MAX
    }
    unsafe fn advance_mut(&mut self, n: usize) {
        self.at += n;
        assert!(!self.drawing && self.at <= 64);
    }
    /// Saying nothing leaves all as it is.
    fn chunk_mut(&mut self) -> &mut UninitSlice {
        if self.drawing {
            (self.bytes, self.at, self.drawing) = ([0; 64], 0, false);
        }
        // Only when more comes: the last block before a draw is another one
        if self.at == 64 {
            self.step(64, SAID);
        }
        let at = self.at;
        (&mut self.bytes[at..]).into()
    }
}
impl Buf for Drawn {
    fn remaining(&self) -> usize {
        usize::MAX
    }
    fn chunk(&self) -> &[u8] {
        &self.bytes[self.at..32]
    }
    /// Whoever finds nothing left goes on by none, and then there is more.
    fn advance(&mut self, mut n: usize) {
        loop {
            if self.at == 32 {
                self.bytes = [0; 64];
                self.draw(0, MORE);
            }
            let some = n.min(32 - self.at);
            self.at += some;
            n -= some;
            if n == 0 {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use binius_transcript::{ProverTranscript, VerifierTranscript, fiat_shamir::CanSample};
    use binius_verifier::config::B128;

    use super::*;

    #[test]
    fn a_compression_is_that_of_blake3() {
        for len in [0usize, 1, 31, 32, 63, 64] {
            let bytes: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
            let mut block = [0; 64];
            block[..len].copy_from_slice(&bytes);
            let block: [u32; 16] = std::array::from_fn(|i| {
                u32::from_le_bytes(block[4 * i..][..4].try_into().unwrap())
            });
            let out = compress(
                &IV,
                &block,
                How {
                    counter: 0,
                    len: len as u32,
                    flags: CHUNK_START | CHUNK_END | HASH_ROOT,
                },
            );
            let out: Vec<u8> = out.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(out, blake3::hash(&bytes).as_bytes());
        }
    }

    /// Both sides draw the same, and by every bit that was said, in its place.
    #[test]
    fn what_is_drawn() {
        let numbers: Vec<B128> = (1..20u128).map(|i| B128::new(i << 100 | i)).collect();
        let mut all = std::collections::BTreeSet::new();
        for said in [0, 1, 3, 4, 5, 8, 19] {
            for n in [1, 2, 3, 5] {
                let mut t = ProverTranscript::new(Drawn::default());
                t.message().write_scalar_slice(&numbers[..said]);
                let first: Vec<B128> = t.sample_vec(n);
                t.message().write_scalar(numbers[0]);
                let then: B128 = t.sample();
                let mut v = VerifierTranscript::new(Drawn::default(), t.finalize());
                let read: Vec<B128> = v.message().read_scalar_slice(said).unwrap();
                assert_eq!(read, numbers[..said]);
                assert_eq!(CanSample::<B128>::sample_vec(&mut v, n), first);
                assert_eq!(v.message().read_scalar::<B128>().unwrap(), numbers[0]);
                assert_eq!(CanSample::<B128>::sample(&mut v), then);
                v.finalize().unwrap();
                if n == 5 {
                    all.extend(first.iter().map(|x| u128::from(*x)));
                }
            }
        }
        assert_eq!(all.len(), 7 * 5);
        // Zeros at the end aren't nothing
        let of = |n: usize| Drawn::of(&[&vec![0; n]]);
        assert_eq!((0..130).map(of).collect::<std::collections::BTreeSet<_>>().len(), 130);
        assert_eq!(Drawn::of(&[b"ab", b"", b"c"]), Drawn::of(&[b"abc"]));
    }
}
