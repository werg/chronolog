//! BLAKE3's keyed hash: one node of 64 bytes, many at once, and values of any length.

use crate::Digest;
use alloc::vec::Vec;
use blake3::platform::{le_bytes_from_words_32, words_from_le_bytes_32, Platform};
use blake3::IncrementCounter;

const START: u8 = 1;
const END: u8 = 2;
const ROOT: u8 = 8;
const KEYED: u8 = 16;
/// The most nodes one call hashes side by side (AVX-512).
const LANES: usize = 16;

pub type Block = [u8; 64];

/// `keyed_hash(key, block)`: one step.
pub fn node(key: &Digest, block: &Block) -> Digest {
    let mut cv = words_from_le_bytes_32(key);
    Platform::detect().compress_in_place(&mut cv, block, 64, 0, START | END | ROOT | KEYED);
    le_bytes_from_words_32(&cv)
}

/// `node` of two halves.
pub fn pair(key: &Digest, left: &Digest, right: &Digest) -> Digest {
    node(key, &join(left, right))
}

pub(crate) fn join(left: &Digest, right: &Digest) -> Block {
    let mut block = [0; 64];
    block[..32].copy_from_slice(left);
    block[32..].copy_from_slice(right);
    block
}

/// `node` of each block, side by side as far as the processor can.
pub fn nodes(key: &Digest, blocks: &[Block], mut out: impl FnMut(usize, &Digest)) {
    let words = words_from_le_bytes_32(key);
    let platform = Platform::detect();
    for (at, some) in blocks.chunks(LANES).enumerate() {
        let mut inputs = [&some[0]; LANES];
        for (input, block) in inputs.iter_mut().zip(some) {
            *input = block;
        }
        let mut hashed = [0u8; 32 * LANES];
        platform.hash_many(&inputs[..some.len()], &words, 0, IncrementCounter::No, KEYED, START, END | ROOT, &mut hashed);
        for (i, digest) in hashed.chunks_exact(32).take(some.len()).enumerate() {
            out(at * LANES + i, digest.try_into().unwrap());
        }
    }
}

/// `keyed_hash(key, head ‖ body)`.
pub fn bytes(key: &Digest, head: &[u8], body: &[u8]) -> Digest {
    let total = head.len() + body.len();
    if total > 64 {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(head);
        hasher.update(body);
        return *hasher.finalize().as_bytes();
    }
    let mut block = [0; 64];
    block[..head.len()].copy_from_slice(head);
    block[head.len()..total].copy_from_slice(body);
    let mut cv = words_from_le_bytes_32(key);
    Platform::detect().compress_in_place(&mut cv, &block, total as u8, 0, START | END | ROOT | KEYED);
    le_bytes_from_words_32(&cv)
}

/// The level above `row`: `out[i] = pair(key, row[2i], row[2i + 1])`, with `empty` where the row ends early.
pub fn level(key: &Digest, row: &[Digest], empty: &Digest) -> Vec<Digest> {
    let blocks: Vec<Block> = row.chunks(2).map(|two| join(&two[0], two.get(1).unwrap_or(empty))).collect();
    let mut above = alloc::vec![[0; 32]; blocks.len()];
    nodes(key, &blocks, |i, digest| above[i] = *digest);
    above
}
