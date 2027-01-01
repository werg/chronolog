//! BLAKE3 in its three forms (docs/HOMOMORPHIC.md §4.2), every use under a tag of §11.3.

use blake3::{Hasher, OutputReader};

const PREFIX: &[u8] = b"chronolog/he/v1/";

/// `T(tag)`.
pub fn tag_key(tag: &str) -> [u8; 32] {
    *Hasher::new().update(PREFIX).update(tag.as_bytes()).finalize().as_bytes()
}
fn public(tag: &str, x: &[u8]) -> Hasher {
    let mut h = Hasher::new_keyed(&tag_key(tag));
    h.update(x);
    h
}
fn secret(k: &[u8; 32], tag: &str, x: &[u8]) -> Hasher {
    let mut h = Hasher::new_keyed(k);
    h.update(&tag_key(tag)).update(x);
    h
}

/// `H(tag, x)`, for public data.
pub fn h(tag: &str, x: &[u8]) -> [u8; 32] {
    *public(tag, x).finalize().as_bytes()
}
/// `PRF(k, tag, x)`.
pub fn prf(k: &[u8; 32], tag: &str, x: &[u8]) -> [u8; 32] {
    *secret(k, tag, x).finalize().as_bytes()
}
pub fn xof(tag: &str, x: &[u8]) -> Xof {
    Xof::new(public(tag, x).finalize_xof())
}
pub fn prf_xof(k: &[u8; 32], tag: &str, x: &[u8]) -> Xof {
    Xof::new(secret(k, tag, x).finalize_xof())
}

/// How much is made at once: sixteen of BLAKE3's blocks, which it computes side by side where the processor can.
const BUF: usize = 1024;

/// A stream of bytes, read in order. How it is cut into reads changes nothing.
pub struct Xof {
    reader: OutputReader,
    buf: [u8; BUF],
    at: usize,
}

impl Xof {
    fn new(reader: OutputReader) -> Self {
        Xof { reader, buf: [0; BUF], at: BUF }
    }
    #[inline]
    pub fn take<const K: usize>(&mut self) -> [u8; K] {
        let mut out = [0; K];
        if let Some(from) = self.buf.get(self.at..self.at + K) {
            out.copy_from_slice(from);
            self.at += K;
        } else {
            self.fill(&mut out);
        }
        out
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            if self.at == BUF {
                self.reader.fill(&mut self.buf);
                self.at = 0;
            }
            *b = self.buf[self.at];
            self.at += 1;
        }
    }
}
