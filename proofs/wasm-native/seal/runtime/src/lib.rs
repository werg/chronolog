//! What the modules that close runs have in common: their memory, and what the machine does for them.

use std::alloc::{GlobalAlloc, Layout};

use chronolog_wasm_lower::program::{Block, COMMITMENT, Space};

// The compiler takes in only modules whose calls are among Chronolog's, so these go by the names of others
#[link(wasm_import_module = "chronolog_proc")]
unsafe extern "C" {
    #[link_name = "cas_get"]
    fn take(space: u32, from: u32, to: *mut u8, n: u32) -> i32;
    #[link_name = "read_last_out"]
    fn finish(at: *const u8, n: u32) -> i32;
    fn sha256(state: *mut State, space: u32, block: u32) -> i32;
}

pub fn no() -> ! {
    core::arch::wasm32::unreachable()
}
pub fn must(holds: bool) {
    if !holds {
        no()
    }
}

/// All memory is there from the start. A piece has a size that is a power of two, and once it is given back it serves again for the same size: the fewer cells are used, the smaller the proof.
struct Pieces;
static mut NEXT: usize = 0;
static mut FREE: [usize; 32] = [0; 32];
unsafe extern "C" {
    static __heap_base: u8;
}
fn size(layout: Layout) -> usize {
    layout.size().max(layout.align()).max(8).next_power_of_two()
}
/// Where a piece lies no closer than this to a multiple of its size.
const ALIGN: usize = 64;
// SAFETY: there is one thread
unsafe impl GlobalAlloc for Pieces {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            must(layout.align() <= ALIGN);
            let size = size(layout);
            let free = (&raw mut FREE).cast::<usize>().add(size.ilog2() as usize);
            if *free != 0 {
                let at = *free as *mut u8;
                *free = *at.cast::<usize>();
                return at;
            }
            if NEXT == 0 {
                NEXT = (&raw const __heap_base as usize).next_multiple_of(ALIGN);
            }
            let at = NEXT.next_multiple_of(size.min(ALIGN));
            match at.checked_add(size) {
                Some(to) if to <= core::arch::wasm32::memory_size(0) * 65536 => NEXT = to,
                _ => no(),
            }
            at as *mut u8
        }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        unsafe {
            let free = (&raw mut FREE)
                .cast::<usize>()
                .add(size(layout).ilog2() as usize);
            *at.cast::<usize>() = *free;
            *free = at as usize;
        }
    }
    unsafe fn realloc(&self, at: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        unsafe {
            let to = Layout::from_size_align_unchecked(new, layout.align());
            if size(to) == size(layout) {
                return at;
            }
            let other = self.alloc(to);
            core::ptr::copy_nonoverlapping(at, other, layout.size().min(new));
            self.dealloc(at, layout);
            other
        }
    }
}
#[global_allocator]
static MEMORY: Pieces = Pieces;

/// Bytes of what the run left, or was given.
pub fn bytes(space: Space, from: u32, n: u64) -> Vec<u8> {
    let n = u32::try_from(n).unwrap_or_else(|_| no());
    let mut out: Vec<u8> = Vec::with_capacity(n as usize);
    unsafe {
        take(space as u32, from, out.as_mut_ptr(), n);
        out.set_len(n as usize);
    }
    out
}
pub fn number(space: Space, from: u32) -> u64 {
    let mut out = 0u64;
    unsafe { take(space as u32, from, (&raw mut out).cast(), 8) };
    out
}

/// Shows this, and that is the end.
pub fn say(mut what: Vec<u8>) -> ! {
    let n = what.len();
    what.resize(n.next_multiple_of(8), 0);
    unsafe { finish(what.as_ptr(), n as u32) };
    no()
}

#[repr(C, align(32))]
struct State([u32; 8]);

/// SHA-256 of whole blocks, wherever they lie.
pub struct Hash {
    state: State,
    blocks: u64,
}
impl Default for Hash {
    fn default() -> Self {
        Self::new()
    }
}
impl Hash {
    pub fn new() -> Self {
        Self {
            state: State([
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ]),
            blocks: 0,
        }
    }
    /// From a multiple of 64 bytes on.
    pub fn blocks(&mut self, space: Space, from: u32, n: u32) {
        must(from.is_multiple_of(64) && n < 1 << 26);
        for i in 0..n {
            // SAFETY: it reads the block, and writes only the state
            unsafe { sha256(&mut self.state, space as u32, from + 64 * i) };
        }
        self.blocks += n as u64;
    }
    pub fn own(&mut self, blocks: &[Block]) {
        self.blocks(
            Space::OwnMemory,
            blocks.as_ptr() as u32,
            blocks.len() as u32,
        );
    }
    pub fn end(mut self) -> [u8; 32] {
        let mut last = Block::default();
        last.0[0] = 0x80;
        last.0[7] = (self.blocks * 512).swap_bytes();
        self.own(&[last]);
        self.bytes()
    }
    fn bytes(&self) -> [u8; 32] {
        let mut out = [0; 32];
        for (o, w) in out.chunks_mut(4).zip(self.state.0) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// A message that is put together where it is hashed.
pub struct Message {
    blocks: Vec<Block>,
    len: usize,
}
impl Message {
    /// Of `len` bytes, all zero.
    pub fn new(len: usize) -> Self {
        let mut blocks = vec![Block::default(); (len + 9).div_ceil(64)];
        blocks[len / 64].0[len % 64 / 8] = 0x80 << (len % 8 * 8);
        if let Some(last) = blocks.last_mut() {
            last.0[7] = (len as u64 * 8).swap_bytes();
        }
        Self { blocks, len }
    }
    pub fn of(parts: &[&[u8]]) -> Self {
        let mut out = Self::new(parts.iter().map(|p| p.len()).sum());
        let mut at = 0;
        for p in parts {
            out.at(at, p.len()).copy_from_slice(p);
            at += p.len();
        }
        out
    }
    pub fn at(&mut self, from: usize, n: usize) -> &mut [u8] {
        must(from.checked_add(n).is_some_and(|to| to <= self.len));
        // SAFETY: the blocks have at least `len` bytes, one after the other
        unsafe {
            core::slice::from_raw_parts_mut(self.blocks.as_mut_ptr().cast::<u8>().add(from), n)
        }
    }
    /// Puts bytes there that the run left, or was given.
    pub fn take(&mut self, to: usize, space: Space, from: u32, n: u32) {
        let to = self.at(to, n as usize).as_mut_ptr();
        // SAFETY: it writes these bytes and no others
        unsafe { take(space as u32, from, to, n) };
    }
    pub fn hash(&self) -> [u8; 32] {
        let mut hash = Hash::new();
        hash.own(&self.blocks);
        hash.bytes()
    }
}

/// What a hidden program is known by.
pub fn commitment(salt: &[u8; 32], module: &[u8; 32], file: &[u8; 32]) -> [u8; 32] {
    Message::of(&[COMMITMENT, salt, module, file]).hash()
}
