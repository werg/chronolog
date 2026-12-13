//! Chronolog content addresses, computed exactly as `@chronolog/records` does.
//!
//! A CAS node hash is `sha256(u32be(len(domain)) || domain || 0x00 || cbor([bytes, links]))`
//! with domain `chronolog/cas/v1`. A program reference names the `chronolog-blob/v1` DAG root:
//! the leaf hash for at most 64 KiB, otherwise 64-way trees of 64 KiB leaves.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const BLOB_CHUNK_BYTES: usize = 65_536;
pub const BLOB_FANOUT: usize = 64;

/// The domain-separated SHA-256 used by `hashDomainSync` and by the statement digests.
pub fn domain_hasher(domain: &str) -> Sha256 {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain.as_bytes());
    h.update([0u8]);
    h
}

pub fn domain_hash(domain: &str, payload: &[u8]) -> [u8; 32] {
    let mut h = domain_hasher(domain);
    h.update(payload);
    h.finalize().into()
}

fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Hash of the CAS node `[bytes, links]`; `links` must already be sorted and unique.
pub fn cas_node_hash(bytes: &[u8], links: &[[u8; 32]]) -> [u8; 32] {
    let mut head = Vec::with_capacity(16);
    head.push(0x82);
    cbor_head(&mut head, 2, bytes.len() as u64);
    let mut tail = Vec::with_capacity(9 + links.len() * 34);
    cbor_head(&mut tail, 4, links.len() as u64);
    for link in links {
        cbor_head(&mut tail, 2, 32);
        tail.extend_from_slice(link);
    }
    let mut h = domain_hasher("chronolog/cas/v1");
    h.update(&head);
    h.update(bytes);
    h.update(&tail);
    h.finalize().into()
}

pub fn hex(bytes: &[u8]) -> alloc::string::String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// `computeBlobDagHash`: the `chronolog-blob/v1` root that `putBlobDag` stores for `bytes`.
pub fn blob_dag_hash(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() <= BLOB_CHUNK_BYTES {
        return cas_node_hash(bytes, &[]);
    }
    let mut level: Vec<([u8; 32], u64)> = bytes
        .chunks(BLOB_CHUNK_BYTES)
        .map(|c| (cas_node_hash(c, &[]), c.len() as u64))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(BLOB_FANOUT));
        for group in level.chunks(BLOB_FANOUT) {
            let total: u64 = group.iter().map(|(_, n)| n).sum();
            // Canonical CBOR map, keys ordered by length then bytes: bytes, format, children.
            let mut node = Vec::with_capacity(48 + group.len() * 76);
            node.push(0xa3);
            cbor_head(&mut node, 3, 5);
            node.extend_from_slice(b"bytes");
            cbor_head(&mut node, 0, total);
            cbor_head(&mut node, 3, 6);
            node.extend_from_slice(b"format");
            cbor_head(&mut node, 3, 17);
            node.extend_from_slice(b"chronolog-blob/v1");
            cbor_head(&mut node, 3, 8);
            node.extend_from_slice(b"children");
            cbor_head(&mut node, 4, group.len() as u64);
            for (hash, n) in group {
                node.push(0x82);
                cbor_head(&mut node, 3, 64);
                node.extend_from_slice(hex(hash).as_bytes());
                cbor_head(&mut node, 0, *n);
            }
            let mut links: Vec<[u8; 32]> = group.iter().map(|(h, _)| *h).collect();
            links.sort();
            links.dedup();
            next.push((cas_node_hash(&node, &links), total));
        }
        level = next;
    }
    level[0].0
}

pub fn cas_ref(hash: &[u8; 32]) -> alloc::string::String {
    let mut s = alloc::string::String::from("cas:sha256-");
    s.push_str(&hex(hash));
    s
}
