//! Reads and keeps content by its name through the calls of the runtime (docs/HOMOMORPHIC.md §11.1).
//!
//! The runtime gives a node's bytes for a hash and doesn't say which links the node has. Somebody could put up a node that looks like one of the store's and has
//! others, and then two readers might take the same name for different bytes. So everything here is held against the one form that `computeBlobDagHash` gives:
//! what has another is no content, for every reader alike.

use crate::{Hash, Host, Stop};
use chronolog_he::codec::{decode, encode, map, Fields, Val};

/// The bytes of one piece, and how many nodes get one above them.
const PIECE: usize = 65_536;
const CHILDREN: usize = 64;
const FORMAT: &str = "chronolog-blob/v1";
const NAME: &str = "cas:sha256-";

pub fn hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(text: &str) -> Option<Hash> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return None;
    }
    let mut out = [0; 32];
    for (to, [high, low]) in out.iter_mut().zip(pairs) {
        *to = digit(*high)? << 4 | digit(*low)?;
    }
    Some(out)
}
pub fn name_of(hash: &Hash) -> String {
    format!("{NAME}{}", hex(hash))
}
pub fn hash_in(name: &str) -> Option<Hash> {
    unhex(name.strip_prefix(NAME)?)
}

/// The hash of a node with these links.
fn node_hash(host: &impl Host, bytes: &[u8], links: &[Hash]) -> Hash {
    let links = Val::Array(links.iter().map(|l| l.into()).collect());
    let tag = b"chronolog/cas/v1";
    host.sha256(&[&(tag.len() as u32).to_be_bytes()[..], tag, &[0], &encode(&Val::Array(vec![bytes.into(), links]))].concat())
}
fn ascending(mut links: Vec<Hash>) -> Vec<Hash> {
    links.sort_unstable();
    links.dedup();
    links
}
fn above(size: usize, children: &[(Hash, usize)]) -> Vec<u8> {
    let named = children.iter().map(|(hash, size)| Val::Array(vec![hex(hash).into(), (*size).into()])).collect();
    encode(&map(vec![("format", FORMAT.into()), ("bytes", size.into()), ("children", Val::Array(named))]))
}
/// How many bytes lie below each child but the last, in content of so many bytes that is more than one piece.
fn span(size: usize) -> usize {
    let mut span = PIECE;
    while span * CHILDREN < size {
        span *= CHILDREN;
    }
    span
}

/// Puts content into the store and gives its root.
pub fn keep(host: &mut impl Host, bytes: &[u8]) -> Result<Hash, Stop> {
    if bytes.len() <= PIECE { host.keep(bytes, &[]) } else { keep_below(host, bytes, span(bytes.len())) }
}
/// Every piece lies equally deep, so a last child with one piece has its nodes as well.
fn keep_below(host: &mut impl Host, bytes: &[u8], span: usize) -> Result<Hash, Stop> {
    let mut children = Vec::new();
    for c in bytes.chunks(span) {
        children.push((if span == PIECE { host.keep(c, &[])? } else { keep_below(host, c, span / CHILDREN)? }, c.len()));
    }
    host.keep(&above(bytes.len(), &children), &ascending(children.iter().map(|c| c.0).collect()))
}

/// The content with this root. None: what lies there is no content of at most `most` bytes, which nobody can change any more.
pub fn read(host: &impl Host, root: &Hash, most: usize) -> Result<Option<Vec<u8>>, Stop> {
    let node = host.node(root)?;
    if node.len() <= PIECE && node_hash(host, &node, &[]) == *root {
        return Ok(Some(node));
    }
    let Some(size) = children_of(&node).map(|(size, _)| size).filter(|size| (PIECE + 1..=most).contains(size)) else { return Ok(None) };
    let mut out = Vec::with_capacity(size);
    Ok(gather(host, root, size, span(size), &mut out)?.then_some(out))
}
/// Adds the `size` bytes below this node, if it is as the store makes one of them.
fn gather(host: &impl Host, hash: &Hash, size: usize, span: usize, out: &mut Vec<u8>) -> Result<bool, Stop> {
    let node = host.node(hash)?;
    let Some((said, children)) = children_of(&node) else { return Ok(false) };
    let fit = children.len() == size.div_ceil(span) && children.iter().enumerate().all(|(i, c)| c.1 == span.min(size - i * span));
    if said != size || !fit || node_hash(host, &node, &ascending(children.iter().map(|c| c.0).collect())) != *hash {
        return Ok(false);
    }
    for (hash, size) in children {
        let good = if span == PIECE {
            let piece = host.node(&hash)?;
            out.extend_from_slice(&piece);
            piece.len() == size && node_hash(host, &piece, &[]) == hash
        } else {
            gather(host, &hash, size, span / CHILDREN, out)?
        };
        if !good {
            return Ok(false);
        }
    }
    Ok(true)
}
fn children_of(node: &[u8]) -> Option<(usize, Vec<(Hash, usize)>)> {
    let size = |v: Val| usize::try_from(v.uint().ok()?).ok();
    let mut f = Fields::of(decode(node).ok()?).ok()?;
    if f.take("format").ok()?.text().ok()? != FORMAT {
        return None;
    }
    let all = size(f.take("bytes").ok()?)?;
    let children = f.take("children").ok()?.array().ok()?.into_iter().map(|c| {
        let (hash, bytes) = c.pair().ok()?;
        Some((unhex(&hash.text().ok()?)?, size(bytes)?))
    });
    let children = children.collect::<Option<Vec<_>>>()?;
    f.done().ok()?;
    Some((all, children))
}
