//! What a run reads by content address: the nodes that the prover gives, files in pages and files as blobs.
//!
//! Nothing here is trusted. A node counts only once its bytes and links have the hash by which something named it, and what
//! names it in the end stands in the statement: the read of a drive entry, or a package's reference. A node is hashed when the
//! run first looks at it, so a proof pays for the parts of a file that were read, and for no other files of a package.

use crate::cas::{cas_node_hash, hex, BLOB_CHUNK_BYTES, BLOB_FANOUT};
use crate::cbor;
use crate::host::Stop;
use crate::json::Json;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

pub type Hash = [u8; 32];

/// A CAS node supplied by the prover.
pub struct CasNode {
    pub bytes: Vec<u8>,
    pub links: Vec<Hash>,
}

struct Given {
    node: Rc<CasNode>,
    sound: Cell<bool>,
}

/// The given nodes, by the hash that the prover says each has.
#[derive(Default)]
pub struct Nodes {
    given: BTreeMap<Hash, Given>,
    /// The blob branches read so far.
    branches: RefCell<BTreeMap<Hash, Rc<Branch>>>,
}

impl Nodes {
    pub fn insert(&mut self, hash: Hash, node: CasNode) {
        self.given.insert(hash, Given { node: Rc::new(node), sound: Cell::new(false) });
    }
    pub fn len(&self) -> usize {
        self.given.len()
    }
    pub fn is_empty(&self) -> bool {
        self.given.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &CasNode)> {
        self.given.iter().map(|(hash, given)| (hash, &*given.node))
    }

    /// The node that `hash` names.
    pub fn get(&self, hash: &Hash) -> Result<&Rc<CasNode>, Stop> {
        let given = self.given.get(hash).ok_or_else(|| Stop::Fault(alloc::format!("WITNESS_MISSING: page node {}", hex(hash))))?;
        if !given.sound.get() {
            // A store keeps links sorted, each once
            if !given.node.links.is_sorted_by(|a, b| a < b) || cas_node_hash(&given.node.bytes, &given.node.links) != *hash {
                return Err(Stop::Fault(alloc::format!("WITNESS_FORGED: page node {}", hex(hash))));
            }
            given.sound.set(true);
        }
        Ok(&given.node)
    }

    fn branch(&self, hash: &Hash) -> Result<Rc<Branch>, Stop> {
        if let Some(branch) = self.branches.borrow().get(hash) {
            return Ok(branch.clone());
        }
        let branch = Rc::new(Branch::of(self.get(hash)?).ok_or_else(broken_blob)?);
        self.branches.borrow_mut().insert(*hash, branch.clone());
        Ok(branch)
    }
}

fn broken_blob() -> Stop {
    Stop::Fault(String::from("CAS_BLOB_CANONICAL_INVALID"))
}
fn corrupt(what: &str) -> Stop {
    Stop::Fault(String::from(what))
}

/// A branch of a `chronolog-blob/v1` tree.
struct Branch {
    bytes: u64,
    children: Vec<(Hash, u64)>,
}

impl Branch {
    /// `decodeCanonicalBlobBranch`: at most 64 children, none empty, and no other links. Their sizes add up to its own.
    fn of(node: &CasNode) -> Option<Branch> {
        if node.bytes.len() > 8192 {
            return None;
        }
        let doc = cbor::Doc::of(&node.bytes)?;
        let root = doc.root().map()?;
        let [bytes, format, children] = root.fields(["bytes", "format", "children"])?;
        if format?.text()? != "chronolog-blob/v1" {
            return None;
        }
        let bytes = bytes?.uint()?;
        let mut all = Vec::new();
        let mut sum = 0u64;
        for child in children?.array()? {
            let mut parts = child.array()?;
            let (hash, size) = (parts.next()?, parts.next()?.uint()?);
            let hash = crate::vfs::parse_hex32(hash.text()?)?;
            if parts.next().is_some() || size == 0 {
                return None;
            }
            sum = sum.checked_add(size)?;
            all.push((hash, size));
        }
        let mut named: Vec<Hash> = all.iter().map(|(hash, _)| *hash).collect();
        named.sort_unstable();
        named.dedup();
        (!all.is_empty() && all.len() <= BLOB_FANOUT && sum == bytes && named == node.links).then_some(Branch { bytes, children: all })
    }
}

/// `blobDagHeight`: the levels of branches above the leaves.
fn blob_height(bytes: u64) -> u32 {
    let (mut count, mut height) = (bytes.div_ceil(BLOB_CHUNK_BYTES as u64), 0);
    while count > 1 {
        count = count.div_ceil(BLOB_FANOUT as u64);
        height += 1;
    }
    height
}

enum Shape {
    /// `openBlobDagSync`: one leaf of any size, or a tree of 64 KiB leaves.
    Blob { root: Hash, height: u32 },
    /// `MerklePageFile`: a page that no node is there for holds zeros. `manifest` names it.
    Pages { manifest: Hash, root: Option<Hash>, depth: u32, page: u64 },
}

/// A file that is held by its reference, read where the run looks.
pub struct Stored {
    nodes: Rc<Nodes>,
    len: u64,
    shape: Shape,
}

impl Stored {
    /// The blob `root`. Its root node says how long it is.
    pub fn blob(nodes: &Rc<Nodes>, root: Hash) -> Result<Stored, Stop> {
        let node = nodes.get(&root)?;
        if node.links.is_empty() {
            return Ok(Stored { nodes: nodes.clone(), len: node.bytes.len() as u64, shape: Shape::Blob { root, height: 0 } });
        }
        let len = nodes.branch(&root)?.bytes;
        let height = blob_height(len);
        if height == 0 {
            return Err(broken_blob());
        }
        Ok(Stored { nodes: nodes.clone(), len, shape: Shape::Blob { root, height } })
    }

    /// The page file `page_root`, by its manifest.
    pub fn pages(nodes: &Rc<Nodes>, page_root: &str, expected_page_size: Option<i64>) -> Result<Stored, Stop> {
        let invalid = || corrupt("MERKLE_PAGE_MANIFEST_INVALID");
        let name = crate::vfs::parse_cas_ref(page_root).ok_or_else(|| corrupt("CAS_REF_INVALID"))?;
        let manifest = nodes.get(&name)?;
        let text = core::str::from_utf8(&manifest.bytes).map_err(|_| invalid())?;
        let m = crate::json::parse(text).map_err(|_| invalid())?;
        let page = m.get("pageSize").and_then(Json::as_int).filter(|p| matches!(p, 4096 | 16384 | 65536));
        let (Some(1), Some(page)) = (m.get("v").and_then(Json::as_int), page) else { return Err(invalid()) };
        if expected_page_size.is_some_and(|p| p != page) {
            return Err(corrupt("MERKLE_PAGE_SIZE_MISMATCH"));
        }
        let len = m.get("byteLength").and_then(Json::as_int).filter(|n| *n >= 0).ok_or_else(invalid)? as u64;
        let depth = m.get("depth").and_then(Json::as_int).filter(|d| (0..=6).contains(d)).ok_or_else(invalid)? as u32;
        let root = match m.get("treeRoot") {
            Some(Json::Null) => None,
            Some(Json::Str(s)) => Some(crate::vfs::parse_hex32(s).ok_or_else(invalid)?),
            _ => return Err(invalid()),
        };
        let count = len.div_ceil(page as u64);
        let (mut required, mut room) = (0, 1u64);
        while room < count {
            room *= 64;
            required += 1;
        }
        if count > 64u64.pow(6) || depth != required || (count == 0 && root.is_some()) {
            return Err(invalid());
        }
        // What a node names must be among its links: only those are there on every device.
        if root.is_some_and(|root| !manifest.links.contains(&root)) {
            return Err(corrupt("MERKLE_PAGE_LINK_MISSING"));
        }
        Ok(Stored { nodes: nodes.clone(), len, shape: Shape::Pages { manifest: name, root, depth, page: page as u64 } })
    }

    /// By what it was opened, and whether that is a page file.
    pub fn named(&self) -> (Hash, bool) {
        match self.shape {
            Shape::Blob { root, .. } => (root, false),
            Shape::Pages { manifest, .. } => (manifest, true),
        }
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), Stop> {
        match self.shape {
            _ if out.is_empty() => Ok(()),
            Shape::Blob { root, height } => self.read_blob(&root, self.len, height, offset, out),
            Shape::Pages { root, depth, page, .. } => {
                let mut at = 0;
                while at < out.len() {
                    let pos = offset + at as u64;
                    let from = crate::fit(pos % page);
                    let take = (crate::fit(page) - from).min(out.len() - at);
                    let part = &mut out[at..at + take];
                    match self.leaf(root, depth, pos / page)? {
                        None => part.fill(0),
                        Some(leaf) => {
                            let node = self.nodes.get(&leaf)?;
                            if node.bytes.len() as u64 != page {
                                return Err(corrupt("MERKLE_PAGE_LEAF_CORRUPT"));
                            }
                            part.copy_from_slice(&node.bytes[from..from + take]);
                        }
                    }
                    at += take;
                }
                Ok(())
            }
        }
    }

    fn read_blob(&self, hash: &Hash, size: u64, height: u32, offset: u64, out: &mut [u8]) -> Result<(), Stop> {
        if height == 0 {
            let leaf = self.nodes.get(hash)?;
            if !leaf.links.is_empty() || leaf.bytes.len() as u64 != size {
                return Err(broken_blob());
            }
            out.copy_from_slice(&leaf.bytes[crate::fit(offset)..crate::fit(offset) + out.len()]);
            return Ok(());
        }
        let branch = self.nodes.branch(hash)?;
        let room = BLOB_CHUNK_BYTES as u64 * (BLOB_FANOUT as u64).pow(height - 1);
        if branch.bytes != size || branch.children.len() as u64 != size.div_ceil(room) {
            return Err(broken_blob());
        }
        let mut at = 0;
        while at < out.len() {
            let pos = offset + at as u64;
            let start = pos / room * room;
            let (child, bytes) = branch.children[crate::fit(pos / room)];
            if bytes != room.min(size - start) {
                return Err(broken_blob());
            }
            let take = crate::fit(start + bytes - pos).min(out.len() - at);
            self.read_blob(&child, bytes, height - 1, pos - start, &mut out[at..at + take])?;
            at += take;
        }
        Ok(())
    }

    /// The page at `index`: none where the file has a hole.
    fn leaf(&self, root: Option<Hash>, depth: u32, index: u64) -> Result<Option<Hash>, Stop> {
        let mut at = root;
        for d in (0..depth).rev() {
            let Some(hash) = at else { return Ok(None) };
            let interior = self.nodes.get(&hash)?;
            if interior.bytes.len() != 64 * 32 {
                return Err(corrupt("MERKLE_PAGE_INTERIOR_CORRUPT"));
            }
            let slot = (index / 64u64.pow(d) % 64) as usize * 32;
            let child: Hash = interior.bytes[slot..slot + 32].try_into().expect("32 bytes");
            if child != [0; 32] && !interior.links.contains(&child) {
                return Err(corrupt("MERKLE_PAGE_LINK_MISSING"));
            }
            at = (child != [0; 32]).then_some(child);
        }
        Ok(at)
    }
}

/// The content of a file: bytes that the run holds, or what a reference names.
#[derive(Clone)]
pub enum Content {
    Held(Rc<Vec<u8>>),
    Stored(Rc<Stored>),
}

impl Default for Content {
    fn default() -> Self {
        Content::from(Vec::new())
    }
}
impl From<Vec<u8>> for Content {
    fn from(bytes: Vec<u8>) -> Self {
        Content::Held(Rc::new(bytes))
    }
}
impl From<Stored> for Content {
    fn from(file: Stored) -> Self {
        Content::Stored(Rc::new(file))
    }
}

impl Content {
    pub fn len(&self) -> u64 {
        match self {
            Content::Held(bytes) => bytes.len() as u64,
            Content::Stored(file) => file.len,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `out` with what is at `offset`, all of which must be there.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), Stop> {
        debug_assert!(offset + out.len() as u64 <= self.len());
        match self {
            Content::Held(bytes) => {
                out.copy_from_slice(&bytes[crate::fit(offset)..crate::fit(offset) + out.len()]);
                Ok(())
            }
            Content::Stored(file) => file.read(offset, out),
        }
    }

    /// The first `len` bytes, or all there are.
    pub fn start(&self, len: u64) -> Result<Vec<u8>, Stop> {
        let mut out = alloc::vec![0; crate::fit(self.len().min(len))];
        self.read(0, &mut out)?;
        Ok(out)
    }
    /// The name of these bytes as a blob. Of one that was opened by it nothing is read.
    pub fn blob(&self) -> Result<Hash, Stop> {
        match self {
            Content::Stored(file) if !file.named().1 => Ok(file.named().0),
            _ => Ok(crate::cas::blob_dag_hash(&self.whole()?)),
        }
    }
    pub fn whole(&self) -> Result<Vec<u8>, Stop> {
        self.start(u64::MAX)
    }

    /// The bytes to change, of which only the first `keep` matter: held from now on.
    pub fn to_change(&mut self, keep: u64) -> Result<&mut Vec<u8>, Stop> {
        if let Content::Stored(_) = self {
            *self = Content::from(self.start(keep)?);
        }
        match self {
            Content::Held(bytes) => Ok(Rc::make_mut(bytes)),
            Content::Stored(_) => unreachable!(),
        }
    }

    /// Whether both are the same bytes in memory.
    pub fn shares(&self, other: &Content) -> bool {
        match (self, other) {
            (Content::Held(a), Content::Held(b)) => Rc::ptr_eq(a, b),
            (Content::Stored(a), Content::Stored(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl crate::saved::Saved for Content {
    fn save(&self, w: &mut crate::saved::Writer) {
        use crate::saved::Saved;
        match self {
            Content::Held(bytes) => {
                let hash = crate::statement::sha256(&[bytes]);
                0u8.save(w);
                hash.save(w);
                w.blobs.entry(hash).or_insert_with(|| bytes.clone());
            }
            Content::Stored(file) => match file.shape {
                Shape::Blob { root, height } => (1u8, (file.len, (root, height))).save(w),
                Shape::Pages { manifest, root, depth, page } => (2u8, (file.len, (manifest, (root, (depth, page))))).save(w),
            },
        }
    }
    fn read(r: &mut crate::saved::Reader) -> Option<Self> {
        use crate::saved::Saved;
        let kind = u8::read(r)?;
        if kind == 0 {
            let hash = <Hash>::read(r)?;
            return Some(Content::Held(r.blobs.get(&hash)?.clone()));
        }
        let len = u64::read(r)?;
        let shape = match kind {
            1 => Shape::Blob { root: Saved::read(r)?, height: Saved::read(r)? },
            2 => Shape::Pages { manifest: Saved::read(r)?, root: Saved::read(r)?, depth: Saved::read(r)?, page: Saved::read(r)? },
            _ => return None,
        };
        Some(Content::Stored(Rc::new(Stored { nodes: r.nodes.clone(), len, shape })))
    }
}
