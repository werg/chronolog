//! The names of content in Chronolog's store (docs/HOMOMORPHIC.md §11.1), as `computeBlobDagHash` of `packages/records` gives them.

use crate::codec::{encode, map, Val};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// The bytes of one piece, and how many nodes get one above them.
const PIECE: usize = 65_536;
const CHILDREN: usize = 64;

/// The root of content: what its name has, and what `declared` takes. **No SHA-256 of the bytes alone.**
pub fn content_root(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() <= PIECE {
        return node(bytes, &[]);
    }
    // Each with how many bytes lie below it
    let mut level: Vec<([u8; 32], u64)> = bytes.chunks(PIECE).map(|piece| (node(piece, &[]), piece.len() as u64)).collect();
    while level.len() > 1 {
        level = level.chunks(CHILDREN).map(above).collect();
    }
    level[0].0
}
/// `cas:sha256-` and the hex of the root.
pub fn content_name(bytes: &[u8]) -> String {
    format!("cas:sha256-{}", hex(&content_root(bytes)))
}

fn above(children: &[([u8; 32], u64)]) -> ([u8; 32], u64) {
    let size: u64 = children.iter().map(|c| c.1).sum();
    let named = children.iter().map(|(hash, bytes)| Val::Array(vec![hex(hash).into(), (*bytes).into()])).collect();
    let bytes = encode(&map(vec![("format", "chronolog-blob/v1".into()), ("bytes", size.into()), ("children", Val::Array(named))]));
    // Ascending, and each once
    let mut links: Vec<[u8; 32]> = children.iter().map(|c| c.0).collect();
    links.sort_unstable();
    links.dedup();
    (node(&bytes, &links), size)
}
fn node(bytes: &[u8], links: &[[u8; 32]]) -> [u8; 32] {
    let links = Val::Array(links.iter().map(|l| l.into()).collect());
    let tag = b"chronolog/cas/v1";
    let x = Sha256::new().chain_update((tag.len() as u32).to_be_bytes()).chain_update(tag).chain_update([0]);
    x.chain_update(encode(&Val::Array(vec![bytes.into(), links]))).finalize().into()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
