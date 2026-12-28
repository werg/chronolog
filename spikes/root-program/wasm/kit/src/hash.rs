//! BLAKE3 for what a program needs of it: one node, and bytes of at most one chunk (1,024).
use crate::{host, mode, COUNTS, HOST_HASH};

pub type Words = [u32; 8];
pub const IV: Words = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const START: u32 = 1;
const END: u32 = 2;
const ROOT: u32 = 8;
const KEYED: u32 = 16;

/// The keys of the state tree, copied from rust/core/tree/src/keys.rs (docs/STATE_TREE.md).
const fn key(b: [u8; 32]) -> Words {
    let mut out = [0; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        i += 1;
    }
    out
}
pub const KEY: Words = key([
    0x77, 0xa9, 0x3b, 0xfe, 0xe1, 0x33, 0x32, 0xdb, 0x89, 0x1d, 0x4e, 0x25, 0x34, 0xb3, 0x50, 0x92,
    0xd6, 0x5f, 0x84, 0xf2, 0xe5, 0xa5, 0xb2, 0x06, 0xfe, 0x4d, 0xae, 0xf8, 0x5d, 0x4d, 0xea, 0x71,
]);
pub const MAP_INNER: Words = key([
    0x95, 0x47, 0x0b, 0x28, 0x22, 0x74, 0xea, 0x5c, 0x4a, 0x7b, 0xc8, 0xa4, 0xba, 0x7f, 0xb3, 0x8d,
    0x8a, 0xd5, 0xa8, 0xf0, 0x65, 0x4a, 0xfe, 0xc3, 0xa7, 0x12, 0x71, 0x72, 0x75, 0xed, 0xf7, 0x80,
]);
pub const MAP_LEAF: Words = key([
    0x90, 0x24, 0x60, 0x9a, 0xd1, 0x00, 0x6d, 0xfa, 0x1b, 0x50, 0x51, 0x98, 0xb0, 0x06, 0x92, 0xb4,
    0x42, 0xcf, 0xcc, 0x79, 0xf5, 0x7f, 0xcb, 0xc9, 0xb2, 0x9b, 0x5c, 0xb9, 0x3e, 0xac, 0x0e, 0xb0,
]);
pub const TOP: Words = key([
    0x6f, 0xfc, 0xfe, 0x88, 0x3c, 0xec, 0x40, 0x18, 0x08, 0xba, 0xcf, 0xb1, 0x19, 0x9b, 0xa7, 0x26,
    0x7c, 0xc2, 0xc7, 0x85, 0xc9, 0x46, 0xb1, 0x47, 0xd2, 0x71, 0x10, 0x2d, 0xc7, 0x78, 0x94, 0x01,
]);
pub const VALUE: Words = key([
    0x20, 0x21, 0xd1, 0xe1, 0xd7, 0xef, 0xbf, 0xd0, 0xb5, 0x4f, 0x5a, 0x40, 0x62, 0x69, 0xb9, 0x6b,
    0x49, 0xc6, 0x87, 0xaa, 0x6a, 0x0f, 0x14, 0x04, 0x36, 0xe0, 0x7c, 0x52, 0xe4, 0xcb, 0x0a, 0x73,
]);
pub const RECORD: Words = key([
    0xd4, 0x73, 0xca, 0x7c, 0x1a, 0x29, 0x2d, 0x62, 0x5f, 0x5f, 0x93, 0x3c, 0x19, 0x64, 0xca, 0x85,
    0x7c, 0x39, 0x0f, 0xad, 0x8c, 0x26, 0x2a, 0xa4, 0xe4, 0x00, 0x42, 0xf3, 0xe0, 0xac, 0x58, 0x4d,
]);

macro_rules! g {
    ($a:ident $b:ident $c:ident $d:ident $x:expr, $y:expr) => {
        $a = $a.wrapping_add($b).wrapping_add($x);
        $d = ($d ^ $a).rotate_right(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_right(12);
        $a = $a.wrapping_add($b).wrapping_add($y);
        $d = ($d ^ $a).rotate_right(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_right(7);
    };
}

/// One step, always of the first chunk.
#[inline]
pub fn compress(cv: &Words, m: &[u32; 16], len: u32, flags: u32) -> Words {
    unsafe { COUNTS.hashes += 1 };
    if mode(HOST_HASH) {
        let mut out = [0; 8];
        unsafe { host::compress(cv.as_ptr(), m.as_ptr(), out.as_mut_ptr(), len | flags << 8) };
        return out;
    }
    here(cv, m, len, flags)
}

#[inline(never)]
fn here(cv: &Words, m: &[u32; 16], len: u32, flags: u32) -> Words {
    let [mut v0, mut v1, mut v2, mut v3, mut v4, mut v5, mut v6, mut v7] = *cv;
    let (mut v8, mut v9, mut va, mut vb) = (IV[0], IV[1], IV[2], IV[3]);
    let (mut vc, mut vd, mut ve, mut vf) = (0u32, 0u32, len, flags);
    macro_rules! round {
        ($($i:literal)*) => { round!(@ $($i),*) };
        (@ $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal, $g:literal, $h:literal, $i:literal, $j:literal, $k:literal, $l:literal, $m:literal, $n:literal, $o:literal, $p:literal) => {
            g!(v0 v4 v8 vc m[$a], m[$b]);
            g!(v1 v5 v9 vd m[$c], m[$d]);
            g!(v2 v6 va ve m[$e], m[$f]);
            g!(v3 v7 vb vf m[$g], m[$h]);
            g!(v0 v5 va vf m[$i], m[$j]);
            g!(v1 v6 vb vc m[$k], m[$l]);
            g!(v2 v7 v8 vd m[$m], m[$n]);
            g!(v3 v4 v9 ve m[$o], m[$p]);
        };
    }
    round!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    round!(2 6 3 10 7 0 4 13 1 11 12 5 9 14 15 8);
    round!(3 4 10 12 13 2 7 14 6 5 9 0 11 15 8 1);
    round!(10 7 12 9 14 3 13 15 4 0 11 2 5 8 1 6);
    round!(12 13 9 11 15 10 14 8 7 2 5 3 0 1 6 4);
    round!(9 14 11 5 8 12 15 1 13 3 0 10 2 6 4 7);
    round!(11 15 5 0 1 9 8 6 14 10 2 12 3 4 7 13);
    [v0 ^ v8, v1 ^ v9, v2 ^ va, v3 ^ vb, v4 ^ vc, v5 ^ vd, v6 ^ ve, v7 ^ vf]
}

/// `keyed_hash(key, block)`: one node.
#[inline]
pub fn node(key: &Words, block: &[u32; 16]) -> Words {
    compress(key, block, 64, START | END | ROOT | KEYED)
}

/// Bytes of at most one chunk, in as many parts as the caller has them.
pub struct Hasher {
    cv: Words,
    block: [u8; 64],
    len: usize,
    flags: u32,
}
impl Hasher {
    pub fn keyed(key: &Words) -> Self {
        Self { cv: *key, block: [0; 64], len: 0, flags: KEYED | START }
    }
    pub fn plain() -> Self {
        Self { cv: IV, block: [0; 64], len: 0, flags: START }
    }
    fn words(&self) -> [u32; 16] {
        core::array::from_fn(|i| u32::from_le_bytes(self.block[4 * i..4 * i + 4].try_into().unwrap()))
    }
    pub fn put(mut self, mut bytes: &[u8]) -> Self {
        while !bytes.is_empty() {
            if self.len == 64 {
                self.cv = compress(&self.cv, &self.words(), 64, self.flags);
                self.flags &= !START;
                self.block = [0; 64];
                self.len = 0;
            }
            let n = bytes.len().min(64 - self.len);
            self.block[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            bytes = &bytes[n..];
        }
        self
    }
    pub fn done(self) -> Words {
        compress(&self.cv, &self.words(), self.len as u32, self.flags | END | ROOT)
    }
}
