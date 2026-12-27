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

/// Whether two hashes are the same, by words: a proof has steps for each look.
fn same(a: &Digest, b: &Digest) -> bool {
    let differ = a.as_chunks::<8>().0.iter().zip(b.as_chunks::<8>().0);
    differ.fold(0, |all, (a, b)| all | u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b)) == 0
}

/// A message, put together by words wherever its parts begin.
struct Packed {
    words: Vec<[u8; 8]>,
    /// What there is of the next word, and how many bits.
    next: u64,
    bits: u32,
}
impl Packed {
    fn with_room(bytes: usize) -> Self {
        Self { words: Vec::with_capacity(bytes / 8 + 1), next: 0, bits: 0 }
    }
    /// The lowest bytes of `v`, fewer than eight. It has nothing above them.
    fn few(&mut self, v: u64, bytes: u32) {
        self.next |= v << self.bits;
        self.bits += 8 * bytes;
        if self.bits >= 64 {
            self.words.push(self.next.to_le_bytes());
            self.bits -= 64;
            self.next = v >> (8 * bytes - self.bits);
        }
    }
    fn all(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        let (mut next, bits) = (self.next, self.bits);
        self.words.extend(words.iter().map(|w| {
            let w = u64::from_le_bytes(*w);
            let word = next | w << bits;
            // Nothing is left if the word fits as it is
            next = w >> 1 >> (63 - bits);
            word.to_le_bytes()
        }));
        self.next = next;
        rest.iter().for_each(|b| self.few((*b).into(), 1));
    }
    fn hash(mut self, hash: Hash) -> Digest {
        let len = self.words.len() * 8 + self.bits as usize / 8;
        self.words.push(self.next.to_le_bytes());
        hash(&[&self.words.as_flattened()[..len]])
    }
    /// The list of what a node links to.
    fn links<'a>(&mut self, all: impl ExactSizeIterator<Item = &'a Digest>) {
        let n = all.len() as u64;
        if n < 24 {
            self.few(0x80 | n, 1);
        } else {
            self.few(0x98 | n << 8, 2);
        }
        for link in all {
            self.few(0x2058, 2);
            self.all(link);
        }
    }
}

/// The places of those that aren't holes, in the order of their hashes and each hash once.
fn in_order(children: &Children) -> Vec<u8> {
    // The first 58 bits and the place are enough to put them in order, unless somebody has looked for hashes that begin alike
    const PLACE: u64 = CHILDREN as u64 - 1;
    let key = |(i, c): (u64, &Digest)| {
        let first = u64::from_be_bytes(*c.first_chunk().expect("32 bytes"));
        (first & !PLACE) | i
    };
    let some = (0..).zip(children).filter(|(_, c)| !same(c, &HOLE));
    let mut keys: Vec<u64> = some.map(key).collect();
    keys.sort_unstable();
    let of = |key: u64| &children[(key & PLACE) as usize];
    let mut out: Vec<u8> = Vec::with_capacity(keys.len());
    let mut before: Option<u64> = None;
    for key in keys {
        if let Some(last) = before.filter(|last| (last ^ key) <= PLACE) {
            if same(of(last), of(key)) {
                continue;
            }
            return in_order_by_all(children);
        }
        out.push((key & PLACE) as u8);
        before = Some(key);
    }
    out
}
#[cold]
fn in_order_by_all(children: &Children) -> Vec<u8> {
    let mut all: Vec<u8> = (0..CHILDREN as u8).filter(|i| children[*i as usize] != HOLE).collect();
    all.sort_unstable_by_key(|i| children[*i as usize]);
    all.dedup_by_key(|i| children[*i as usize]);
    all
}
fn node(hash: Hash, children: &Children) -> Digest {
    let all = in_order(children);
    if all.is_empty() {
        return HOLE;
    }
    let mut message = Packed::with_room(NODE.len() + 4 + CHILDREN * 32 + 2 + 34 * all.len());
    message.all(NODE);
    message.few(0x0008_5982, 4);
    message.all(children.as_flattened());
    message.links(all.iter().map(|i| &children[*i as usize]));
    message.hash(hash)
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
        let mut message = Packed::with_room(json.len() + 64);
        message.all(NODE);
        // More than 23 bytes and fewer than 256
        message.few(0x5882 | (json.len() as u64) << 16, 3);
        message.all(&json);
        message.links(self.root[..].as_chunks::<32>().0[..whole as usize].iter());
        Ok(message.hash(hash))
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
                return if same(&page.was, &was) {
                    Ok(page.is)
                } else {
                    Err(Broken::Tree)
                };
            }
        }
        let old = was;
        let mut children = match was {
            None => [HOLE; CHILDREN],
            Some(was) if same(&was, &HOLE) => [HOLE; CHILDREN],
            Some(was) => {
                let children = self.nodes.children(&was);
                if !same(&node(self.hash, &children), &was) {
                    return Err(Broken::Tree);
                }
                children
            }
        };
        // So many pages lie under a child, as a power of two
        let each = 6 * (level - 1);
        let (mut rest, mut unchanged, mut next) = (pages, true, 0);
        // The first child of a node over the old root has the old tree, whether any of its pages changed or not. Of the others only those are looked at that did
        while !rest.is_empty() || was.is_none() && next == 0 {
            let of = |p: &Page| u64::from(p.number).checked_sub(first).map(|n| n >> each);
            let i = match rest.first() {
                Some(page) if was.is_some() || next > 0 => of(page).ok_or(Broken::Pages)?,
                _ => 0,
            };
            if i < next || i >= CHILDREN as u64 {
                return Err(Broken::Pages);
            }
            next = i + 1;
            let n = rest.iter().take_while(|p| of(p) == Some(i)).count();
            let (here, after) = rest.split_at(n);
            rest = after;
            #[allow(clippy::cast_possible_truncation)] // Below CHILDREN
            let child = &mut children[i as usize];
            let was = if was.is_none() && i == 0 {
                None
            } else {
                Some(*child)
            };
            let new = self.node(level - 1, first + (i << each), was, here)?;
            unchanged &= same(&new, child);
            *child = new;
        }
        // It hashed to that already
        if let Some(old) = old.filter(|_| unchanged) {
            return Ok(old);
        }
        let made = node(self.hash, &children);
        if !same(&made, &HOLE) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Hashes that begin alike are found by whoever looks long enough, and pages with the same bytes have the same one.
    #[test]
    fn children_are_in_order_whatever_they_begin_with() {
        let mut children = [HOLE; CHILDREN];
        for (i, c) in children.iter_mut().enumerate().skip(3) {
            *c = [(i * 37 % 11) as u8; 32];
        }
        // Of two that are the same either will do
        let hashes = |children: &Children, all: Vec<u8>| -> Vec<Digest> { all.iter().map(|i| children[*i as usize]).collect() };
        assert_eq!(hashes(&children, in_order(&children)), hashes(&children, in_order_by_all(&children)));
        assert_eq!(in_order(&children).len(), 10);
        // They differ in the last of the first 64 bits, or only at the end, and lie the other way round
        for at in [7, 31] {
            let mut children = children;
            for (i, last) in [(20, 9), (40, 8), (50, 9)] {
                children[i] = [5; 32];
                children[i][at] = last;
            }
            let order = hashes(&children, in_order(&children));
            assert_eq!(order, hashes(&children, in_order_by_all(&children)));
            assert!(order.is_sorted_by(|a, b| a < b));
        }
    }

    #[test]
    fn a_message_is_the_same_however_it_is_put_together() {
        fn first(parts: &[&[u8]]) -> Digest {
            let mut out = [0; 32];
            let all = parts.concat();
            out[..all.len()].copy_from_slice(&all);
            out[31] = all.len() as u8;
            out
        }
        for before in 0..9 {
            for bytes in 0..20 {
                let all: Vec<u8> = (1..=before + bytes).collect();
                let mut whole = Packed::with_room(0);
                let mut parts = Packed::with_room(0);
                whole.all(&all);
                all[..before as usize].iter().for_each(|b| parts.few((*b).into(), 1));
                parts.all(&all[before as usize..]);
                assert_eq!(whole.hash(first), first(&[&all]));
                assert_eq!(parts.hash(first), first(&[&all]));
            }
        }
    }

    #[test]
    fn pages_come_once_and_in_order() {
        struct None;
        impl Nodes for None {
            fn children(&mut self, _: &Digest) -> Children {
                unreachable!()
            }
        }
        let hash: Hash = |parts| {
            let sum = parts.concat().iter().fold(1u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3));
            let mut out = [1; 32];
            out[..8].copy_from_slice(&sum.to_le_bytes());
            out
        };
        let nothing = Pages { bytes: 0, root: HOLE };
        let of = |numbers: &[u32]| {
            let page = |n: &u32| Page { number: *n, was: HOLE, is: [2; 32] };
            let pages: Vec<Page> = numbers.iter().map(page).collect();
            follow(hash, &nothing, 1 << 24, &pages, &mut None)
        };
        assert!(of(&[0, 3, 64, 4095]).is_ok());
        for numbers in [&[3, 0][..], &[3, 3], &[64, 3, 65], &[64, 65, 3], &[3, 64, 5], &[4096], &[4096, 3]] {
            assert_eq!(of(numbers), Err(Broken::Pages), "{numbers:?}");
        }
    }
}
