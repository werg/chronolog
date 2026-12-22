//! BLAKE3's keyed hash: one node of 64 bytes, many at once, and values of any length.

use crate::Digest;
use alloc::vec::Vec;
use blake3::platform::{le_bytes_from_words_32, words_from_le_bytes_32, Platform};
use blake3::IncrementCounter;

const START: u8 = 1;
const END: u8 = 2;
const PARENT: u8 = 4;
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

/// `keyed_hash(key, head ‖ body)`, for a head shorter than a block. Not the crate's hasher, which is made for long inputs and would be a tenth of the
/// WebAssembly module.
pub fn bytes(key: &Digest, head: &[u8], body: &[u8]) -> Digest {
    let key = words_from_le_bytes_32(key);
    le_bytes_from_words_32(&subtree(&key, Input { head, body }, 0, head.len() + body.len(), ROOT))
}

#[derive(Clone, Copy)]
struct Input<'a> {
    head: &'a [u8],
    body: &'a [u8],
}

const CHUNK: usize = 1024;

/// The chaining value of the bytes `from..to`, which begin at a chunk; `root` is `ROOT` for all of them, else 0.
fn subtree(key: &[u32; 8], input: Input, from: usize, to: usize, root: u8) -> [u32; 8] {
    let platform = Platform::detect();
    if to - from > CHUNK {
        // The left part is the largest power of two of chunks that leaves something for the right
        let middle = from + CHUNK * ((to - from).div_ceil(CHUNK).next_power_of_two() / 2);
        let left = subtree(key, input, from, middle, 0);
        let right = subtree(key, input, middle, to, 0);
        let block = join(&le_bytes_from_words_32(&left), &le_bytes_from_words_32(&right));
        let mut cv = *key;
        platform.compress_in_place(&mut cv, &block, 64, 0, PARENT | KEYED | root);
        return cv;
    }
    let mut cv = *key;
    let mut at = from;
    loop {
        let end = to.min(at + 64);
        let mut block = [0; 64];
        let head = input.head.get(at..).unwrap_or(&[]);
        block[..head.len()].copy_from_slice(head);
        block[head.len()..end - at].copy_from_slice(&input.body[at + head.len() - input.head.len()..end - input.head.len()]);
        let flags = KEYED | if at == from { START } else { 0 } | if end == to { END | root } else { 0 };
        platform.compress_in_place(&mut cv, &block, (end - at) as u8, (from / CHUNK) as u64, flags);
        at = end;
        if at == to {
            return cv;
        }
    }
}

/// The level above `row`: `out[i] = pair(key, row[2i], row[2i + 1])`, with `empty` where the row ends early.
pub fn level(key: &Digest, row: &[Digest], empty: &Digest) -> Vec<Digest> {
    let blocks: Vec<Block> = row.chunks(2).map(|two| join(&two[0], two.get(1).unwrap_or(empty))).collect();
    let mut above = alloc::vec![[0; 32]; blocks.len()];
    nodes(key, &blocks, |i, digest| above[i] = *digest);
    above
}
