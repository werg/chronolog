//! The state between two slices of a job (docs/WASM_NATIVE_JOBS.md).
//!
//! A memory is named as the runtime names it (`packages/records/src/merkle-pages.ts`): a tree over pages of 4 KiB, 64 children to a node, holes where a page has only zeros. [`follow`] goes from one
//! memory's name to the next one's by the pages that changed, and believes nobody: whatever it is told of the tree before has to hash to that tree's root.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;

pub type Digest = [u8; 32];
/// SHA-256 of parts, one after the other.
pub type Hash = fn(&[&[u8]]) -> Digest;

pub const PAGE: usize = 4096;
pub const CHILDREN: usize = 64;
/// Deeper than any memory of 32 bits needs.
const MOST_DEPTH: u32 = 4;
/// A page or a part of the tree with only zeros.
pub const HOLE: Digest = [0; 32];
/// The children of a node of the tree, by place.
pub type Children = [Digest; CHILDREN];

/// A memory: how long it is, and the root of its tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pages {
    pub bytes: u64,
    pub root: Digest,
}
/// A page by its number, what it hashed to before and what it hashes to now. Both are a hole if it has only zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub number: u32,
    pub was: Digest,
    pub is: Digest,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// A node or a page isn't what the tree before has there.
    Tree,
    /// The pages aren't in rising order, or lie outside.
    Pages,
    /// No memory has this length, or the new one is shorter.
    Length,
}

/// Who knows the tree before. A proof asks its prover.
pub trait Nodes {
    /// The children of the node with this hash. They are checked.
    fn children(&mut self, of: &Digest) -> Children;
    /// Such a node is in the new tree.
    fn made(&mut self, _hash: &Digest, _children: &Children) {}
}

/// Before every node of the store, a page too (`proofs/system/core/src/cas.rs`).
const NODE: &[u8; 21] = b"\0\0\0\x10chronolog/cas/v1\0";
/// What stands before a page's bytes: that, a list of two, and in it 4096 bytes. After the page comes [`PAGE_END`], the empty list of what it links to.
pub const PAGE_HEAD: &[u8; 25] = b"\0\0\0\x10chronolog/cas/v1\0\x82\x59\x10\0";
pub const PAGE_END: [u8; 1] = [0x80];
/// Whether these are zeros only, 64 at a time: a proof has steps for each look.
pub fn is_zero(bytes: &[u8]) -> bool {
    let (words, rest) = bytes.as_chunks::<8>();
    let any = |some: &[[u8; 8]]| some.iter().fold(0, |all, w| all | u64::from_le_bytes(*w)) != 0;
    let (eights, few) = words.as_chunks::<8>();
    !eights.iter().any(|e| any(e)) && !any(few) && rest.iter().all(|b| *b == 0)
}
/// What a page hashes to, or a hole.
pub fn page(hash: Hash, bytes: &[u8; PAGE]) -> Digest {
    if is_zero(bytes) {
        return HOLE;
    }
    hash(&[PAGE_HEAD, bytes, &PAGE_END])
}

/// In the message that a page is hashed as, its bytes begin at the second one of this word.
pub const PAGE_AT: usize = PAGE_HEAD.len() / 8;
/// How many words they and all after them take.
pub const PAGE_WORDS: usize = PAGE / 8 + 1;
/// Writes a page there, with what stands before and after it in its first and last word: copying it to an odd place takes ten times as long. The last word has the byte after which nothing of a
/// message comes any more.
pub fn put_page(to: &mut [u64; PAGE_WORDS], bytes: &[u8; PAGE]) {
    let mut before = PAGE_HEAD[8 * PAGE_AT] as u64;
    let (words, _) = bytes.as_chunks::<8>();
    let (last, to) = to.split_last_mut().expect("a word");
    let mut one = |to: &mut u64, from: &[u8; 8]| {
        let word = u64::from_le_bytes(*from);
        *to = before | word << 8;
        before = word >> 56;
    };
    for (to, from) in to
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(words.as_chunks::<8>().0)
    {
        for i in 0..8 {
            one(&mut to[i], &from[i]);
        }
    }
    *last = before | (PAGE_END[0] as u64) << 8 | 0x80 << 16;
}

fn links(out: &mut Vec<u8>, all: &[Digest]) {
    let n = all.len() as u8;
    if n < 24 {
        out.push(0x80 | n);
    } else {
        out.extend([0x98, n]);
    }
    for link in all {
        out.extend([0x58, 0x20]);
        out.extend(link);
    }
}
fn node(hash: Hash, children: &Children) -> Digest {
    let mut all: Vec<Digest> = children.iter().filter(|c| **c != HOLE).copied().collect();
    if all.is_empty() {
        return HOLE;
    }
    all.sort_unstable();
    all.dedup();
    let mut message = Vec::with_capacity(25 + CHILDREN * 32 + 2 + 34 * all.len());
    message.extend(NODE);
    message.extend([0x82, 0x59, 0x08, 0x00]);
    children.iter().for_each(|c| message.extend(c));
    links(&mut message, &all);
    hash(&[&message])
}

/// How many levels of nodes lie over the pages of a memory.
fn depth(bytes: u64) -> Result<u32, Broken> {
    let pages = bytes.div_ceil(PAGE as u64);
    let (mut depth, mut room) = (0, 1);
    while room < pages {
        room *= CHILDREN as u64;
        depth += 1;
    }
    if depth > MOST_DEPTH || !bytes.is_multiple_of(PAGE as u64) {
        return Err(Broken::Length);
    }
    Ok(depth)
}

fn decimal(out: &mut Vec<u8>, mut n: u64) {
    let from = out.len();
    loop {
        out.push(b'0' + (n % 10) as u8);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out[from..].reverse();
}

impl Pages {
    /// What the runtime calls this memory: `memoryRoot` of a checkpoint.
    pub fn name(&self, hash: Hash) -> Result<Digest, Broken> {
        let depth = depth(self.bytes)?;
        let mut json = Vec::with_capacity(160);
        json.extend(br#"{"v":1,"pageSize":4096,"byteLength":"#);
        decimal(&mut json, self.bytes);
        json.extend(br#","depth":"#);
        decimal(&mut json, depth.into());
        json.extend(br#","treeRoot":"#);
        let whole = self.root != HOLE;
        if whole {
            json.push(b'"');
            for b in self.root {
                json.extend([b >> 4, b & 15].map(|d| b"0123456789abcdef"[d as usize]));
            }
            json.push(b'"');
        } else {
            json.extend(b"null");
        }
        json.push(b'}');
        let mut message = Vec::with_capacity(json.len() + 64);
        message.extend(NODE);
        // More than 23 bytes and fewer than 256
        message.extend([0x82, 0x58, json.len() as u8]);
        message.extend(json);
        links(
            &mut message,
            if whole {
                core::slice::from_ref(&self.root)
            } else {
                &[]
            },
        );
        Ok(hash(&[&message]))
    }
}

struct Follow<'a, N> {
    hash: Hash,
    nodes: &'a mut N,
    /// Levels of the tree before, and its root.
    depth: u32,
    root: Digest,
}
impl<N: Nodes> Follow<'_, N> {
    /// The node of this level, whose first page is `first`. `was`: its hash before, unless it lies over the root of the tree before.
    fn node(
        &mut self,
        level: u32,
        first: u64,
        was: Option<Digest>,
        pages: &[Page],
    ) -> Result<Digest, Broken> {
        // Where the tree before ends it goes on from its root
        let was = was.or((level == self.depth).then_some(self.root));
        if let Some(was) = was {
            if pages.is_empty() {
                return Ok(was);
            }
            if level == 0 {
                let [page] = pages else {
                    return Err(Broken::Pages);
                };
                return if page.was == was {
                    Ok(page.is)
                } else {
                    Err(Broken::Tree)
                };
            }
        }
        let old = was;
        let mut children = match was {
            Some(HOLE) | None => [HOLE; CHILDREN],
            Some(was) => {
                let children = self.nodes.children(&was);
                if node(self.hash, &children) != was {
                    return Err(Broken::Tree);
                }
                children
            }
        };
        let each = 1u64 << (6 * (level - 1));
        let (mut rest, mut same) = (pages, true);
        for (i, child) in children.iter_mut().enumerate() {
            let (from, to) = (first + i as u64 * each, first + (i as u64 + 1) * each);
            let n = rest.iter().take_while(|p| u64::from(p.number) < to).count();
            let (here, after) = rest.split_at(n);
            rest = after;
            // Only the first child of a node over the old root has something of the old tree
            let was = if was.is_none() && i == 0 {
                None
            } else {
                Some(*child)
            };
            let new = self.node(level - 1, from, was, here)?;
            same &= new == *child;
            *child = new;
        }
        if !rest.is_empty() {
            return Err(Broken::Pages);
        }
        // It hashed to that already
        if let Some(old) = old.filter(|_| same) {
            return Ok(old);
        }
        let made = node(self.hash, &children);
        if made != HOLE {
            self.nodes.made(&made, &children);
        }
        Ok(made)
    }
}

/// The memory after these changes, of `bytes` bytes. Each page of the memory before that `pages` has is shown to have hashed to `was`, and those that it hasn't stay as they were.
pub fn follow(
    hash: Hash,
    from: &Pages,
    bytes: u64,
    pages: &[Page],
    nodes: &mut impl Nodes,
) -> Result<Pages, Broken> {
    let (was, is) = (depth(from.bytes)?, depth(bytes)?);
    if bytes < from.bytes || from.bytes == 0 && from.root != HOLE {
        return Err(Broken::Length);
    }
    // On the way down a page that isn't in rising order doesn't come to a place of its own
    let inside = pages
        .last()
        .is_none_or(|p| (u64::from(p.number) + 1) * PAGE as u64 <= bytes);
    // A memory that has grown begins with zeros there
    let fresh = |p: &Page| u64::from(p.number) * (PAGE as u64) < from.bytes || p.was == HOLE;
    if !inside {
        return Err(Broken::Pages);
    }
    if !pages.iter().all(fresh) {
        return Err(Broken::Tree);
    }
    let mut follow = Follow {
        hash,
        nodes,
        depth: was,
        root: from.root,
    };
    let root = follow.node(is, 0, None, pages)?;
    Ok(Pages { bytes, root })
}

/// What a slice goes on from. Its name is all that a proof shows of it, and who takes the slice gets the parts.
#[derive(Clone, Copy, Debug)]
pub struct State<'a> {
    /// Against guessing: two states with the same parts have different names.
    pub salt: Digest,
    /// Name of the memory.
    pub memory: Digest,
    /// Frames of the calls under way, innermost first, as the runtime keeps them.
    pub frames: &'a [u8],
    /// Globals that can change, in order.
    pub globals: &'a [u8],
    /// How many slices lie before it, and what they took.
    pub slices: u64,
    pub fuel: u64,
    /// SHA-256 of what the host keeps for the job.
    pub host: Digest,
}
const STATE: &[u8; 24] = b"chronolog-wasm-state/v1\0";
impl State<'_> {
    pub fn name(&self, hash: Hash) -> Digest {
        let (frames, globals) = (hash(&[self.frames]), hash(&[self.globals]));
        // Every part has a fixed length
        hash(&[
            STATE,
            &self.salt,
            &self.memory,
            &frames,
            &globals,
            &self.slices.to_le_bytes(),
            &self.fuel.to_le_bytes(),
            &self.host,
        ])
    }
}
