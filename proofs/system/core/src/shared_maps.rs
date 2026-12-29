//! Shared memory maps (`wasi_ext.map_shared`, `map_move`, `munmap`, `mprotect`, `msync`):
//! bit-exact `#![no_std]` port of `packages/materializer/src/wasi-shared-maps.ts`.
//!
//! Each process has its own linear memory; shared mappings copy changes back to the backing
//! content (a file or an anonymous buffer inherited across `fork`) at turn boundaries, syncs,
//! and file I/O, and pull changes made by other processes at the start of the next turn.

use crate::schedule::FutexWord;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

pub const MAP_BLOCK: u64 = 4096;
pub const MAX_MAPS: usize = 65_530;

const ACCES: u32 = 2;
const BADF: u32 = 8;
const EXIST: u32 = 20;
const FAULT: u32 = 21;
const INVAL: u32 = 28;
const NOMEM: u32 = 48;
const READ_WRITE: u32 = 3;
const WRITE: u32 = 2;

/// Backing storage shared across all processes that map the same file or inherited anonymous buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SharedTarget {
    /// Open file description index in `Shared::descs` (identified by its `file` group id).
    File { desc: usize, file_id: usize },
    /// Anonymous `MAP_SHARED` buffer index in `Shared::anon_buffers`.
    Anon(usize),
}

impl SharedTarget {
    pub fn same_content(self, other: Self) -> bool {
        match (self, other) {
            (SharedTarget::File { file_id: a, .. }, SharedTarget::File { file_id: b, .. }) => a == b,
            (SharedTarget::Anon(a), SharedTarget::Anon(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SharedMap {
    pub addr: u32,
    pub len: u32,
    pub prot: u32,
    pub offset: u64,
    pub target: SharedTarget,
    pub writable: bool,
    pub region: u32,
    /// Bytes `[from, to)` of the backing content that others may have modified since last `take`.
    pub behind: Option<(u64, u64)>,
}

impl SharedMap {
    pub fn reach(&self) -> u64 {
        self.offset + u64::from(self.len)
    }
}

pub fn whole_blocks(bytes: u64) -> u64 {
    bytes.div_ceil(MAP_BLOCK) * MAP_BLOCK
}

/// Find 4 KiB blocks in `slice` (which stands at `offset` inside `content`) that differ from `content`.
pub fn diff_blocks(content: &[u8], slice: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let shown = slice.len().min(content.len());
    let mut pos = 0;
    while pos < shown {
        let end = (pos + crate::fit(MAP_BLOCK)).min(shown);
        if slice[pos..end] != content[pos..end] {
            if let Some(last) = ranges.last_mut() {
                if last.1 == pos {
                    last.1 = end;
                    pos = end;
                    continue;
                }
            }
            ranges.push((pos, end));
        }
        pos = end;
    }
    ranges
}

/// All `MAP_SHARED` mappings of one process, keyed by guest start address.
#[derive(Clone, Default, Debug)]
pub struct ProcessMaps {
    pub maps: BTreeMap<u32, SharedMap>,
}

impl ProcessMaps {
    pub fn within(&self, from: u64, to: u64) -> Vec<u32> {
        self.maps
            .values()
            .filter(|m| u64::from(m.addr) < to && u64::from(m.addr) + u64::from(m.len) > from)
            .map(|m| m.addr)
            .collect()
    }

    pub fn cut(&mut self, from: u64, to: u64) -> Vec<u32> {
        for at in [from, to] {
            let hits = self.within(at, at + 1);
            for addr in hits {
                let Some(m) = self.maps.get(&addr).cloned() else { continue };
                let before = at - u64::from(m.addr);
                if before == 0 {
                    continue;
                }
                let mut left = m.clone();
                left.len = before as u32;
                let mut right = m;
                right.addr = at as u32;
                right.len -= before as u32;
                right.offset += before;
                self.maps.insert(left.addr, left);
                self.maps.insert(right.addr, right);
            }
        }
        self.within(from, to)
    }

    pub fn word(&self, at: u32) -> FutexWord {
        for m in self.maps.values() {
            if at >= m.addr && u64::from(at) < u64::from(m.addr) + u64::from(m.len) {
                return FutexWord::Shared(m.region, m.offset + u64::from(at - m.addr));
            }
        }
        FutexWord::Local(at)
    }

    pub fn mark_behind(&mut self, target: SharedTarget, skip_addr: Option<u32>, from: u64, to: u64) {
        for m in self.maps.values_mut() {
            if skip_addr == Some(m.addr) || !m.target.same_content(target) || from >= m.reach() || to <= m.offset {
                continue;
            }
            m.behind = Some(match m.behind {
                Some((a, b)) => (a.min(from), b.max(to)),
                None => (from, to),
            });
        }
    }

    pub fn region_for<'a>(all: impl Iterator<Item = &'a ProcessMaps>, target: SharedTarget) -> u32 {
        let mut taken = BTreeSet::new();
        for pm in all {
            for m in pm.maps.values() {
                if m.target.same_content(target) {
                    return m.region;
                }
                taken.insert(m.region);
            }
        }
        let mut free = 1u32;
        while taken.contains(&free) {
            free += 1;
        }
        free
    }

    pub fn validate_map_args(addr: u32, len: u32, prot: u32, offset: u64, mem_len: usize) -> Result<u32, u32> {
        let size = whole_blocks(u64::from(len));
        if u64::from(addr) % MAP_BLOCK != 0 || len == 0 || (prot & !7) != 0 || offset % MAP_BLOCK != 0 {
            return Err(INVAL);
        }
        if u64::from(addr) + size > mem_len as u64 {
            return Err(FAULT);
        }
        Ok(size as u32)
    }

    pub fn find_existing(&self, target: SharedTarget, offset: u64, size: u32, prot: u32) -> Option<u32> {
        self.maps
            .values()
            .find(|m| m.target.same_content(target) && m.offset == offset && m.len >= size && (prot & READ_WRITE & !m.prot) == 0)
            .map(|m| m.addr)
    }

    pub fn check_insert(&self, addr: u32, size: u32, refused: bool) -> Result<(), u32> {
        if !self.within(u64::from(addr), u64::from(addr) + u64::from(size)).is_empty() {
            return Err(INVAL);
        }
        if self.maps.len() >= MAX_MAPS {
            return Err(NOMEM);
        }
        if refused {
            return Err(ACCES);
        }
        Ok(())
    }

    pub fn err_exist() -> u32 { EXIST }
    pub fn err_inval() -> u32 { INVAL }
    pub fn err_fault() -> u32 { FAULT }
    pub fn err_nomem() -> u32 { NOMEM }
    pub fn err_acces() -> u32 { ACCES }
    pub fn err_badf() -> u32 { BADF }
    pub fn prot_rw() -> u32 { READ_WRITE }
    pub fn prot_write() -> u32 { WRITE }
}

/// Helper to create a zeroed anonymous buffer of `size` bytes.
pub fn anon_buffer(size: usize) -> Vec<u8> {
    vec![0u8; size]
}

saved_enum!(SharedTarget { 0 => File { desc, file_id }, 1 => Anon(id) });
saved!(SharedMap { addr, len, prot, offset, target, writable, region, behind });
saved!(ProcessMaps { maps });
