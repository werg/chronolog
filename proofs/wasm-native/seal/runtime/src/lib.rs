//! What the modules that close runs have in common: their memory, and what the machine does for them.

use std::alloc::{GlobalAlloc, Layout};

use chronolog_wasm_lower::program::{Block, Border, COMMITMENT, NUMBERS, Space, blake};

// The compiler takes in only modules whose calls are among Chronolog's, so these go by the names of others
#[link(wasm_import_module = "chronolog_proc")]
unsafe extern "C" {
    #[link_name = "cas_get"]
    fn take(space: u32, from: u32, to: *mut u8, n: u32) -> i32;
    #[link_name = "read_last_out"]
    fn finish(at: *const u8, n: u32) -> i32;
    fn sha256(state: *mut State, space: u32, block: u32) -> i32;
    #[link_name = "cas_put"]
    fn blake3(state: *mut blake::State, space: u32, from: u32, number: u32, with: u32) -> i32;
    #[link_name = "last_out_len"]
    fn go() -> i32;
    #[link_name = "sql_exec"]
    fn put(space: u32, to: u32, from: *const u64, n: u32) -> i32;
    #[link_name = "source_push"]
    fn pages(most: u32, _: u32, _: u32, _: u32) -> i32;
    #[link_name = "sha1"]
    fn time(fuel: u32, _: u32, _: u32) -> i32;
    #[link_name = "topic_write"]
    fn look(memory: u32, _: u32, _: u32, _: u32) -> i32;
    #[link_name = "spawn"]
    fn begin(from: u32, to: u32, at: u32, _: u32) -> i32;
    #[link_name = "inflate_raw"]
    fn put_entry(index: u32, words: *const u64, len: u32, _: u32) -> i32;
    #[link_name = "user_lookup"]
    fn take_entry(index: u32, to: *mut u64, _: u32, _: u32, _: u32) -> i32;
    #[link_name = "zk_verify"]
    fn untouched(memory: u32, from: u32, to: u32, added: u32, _: u32) -> i32;
    #[link_name = "deflate_raw"]
    fn say_of_another(kind: u32, what: *const Claimed, _: u32, _: u32) -> i32;
}

/// The program goes on where the border says, until it comes back. Only for the system that runs programs, like the next two.
pub fn enter() {
    // The program changes its own memory meanwhile, and what it leaves at the border
    unsafe { go() };
}
/// Puts words at the border.
pub fn give(to: Border, words: &[u64]) {
    // SAFETY: it only reads the words
    unsafe {
        put(
            Space::Border as u32,
            8 * to as u32,
            words.as_ptr(),
            8 * words.len() as u32,
        )
    };
}
/// Words at the border that only slices of jobs have.
pub fn give_at(word: u32, words: &[u64]) {
    // SAFETY: it only reads the words
    unsafe {
        put(
            Space::Border as u32,
            8 * word,
            words.as_ptr(),
            8 * words.len() as u32,
        )
    };
}
/// Counts so much fuel in the machine's time.
pub fn pay(fuel: u64) {
    must(fuel < 1 << 31);
    unsafe { time(fuel as u32, 0, 0) };
}
/// How many pages the program's memory has, and from now on it may have so many.
pub fn room(most: u32) -> u32 {
    unsafe { pages(most, 0, 0, 0) as u32 }
}

/// From now on the window shows the memory with this number.
pub fn see(memory: u32) {
    // What is seen there changes with it, as if the call had written it
    unsafe { look(memory, 0, 0, 0) };
}
/// The table of the program whose memory the window shows has these words as an entry from now on, and so many entries.
pub fn share(index: u32, words: [u64; 2], len: u32) {
    // SAFETY: it only reads the words
    unsafe { put_entry(index, words.as_ptr(), len, 0) };
}
/// The type of what an entry of that table has, or 0 if it is empty.
pub fn shared(index: u32) -> u64 {
    let mut word = 0;
    // SAFETY: it only writes the word
    unsafe { take_entry(index, &raw mut word, 0, 0, 0) };
    word
}
/// The slots, globals and memory with the number `to`, which nobody has had so far, are those of `from`: as they were at this time before the run, or as they are now.
pub fn bear(from: u32, to: u32, at: Option<u32>) {
    unsafe { begin(from, to, at.unwrap_or(0), 0) };
}

/// Nobody opens a cell of these pages of 4 KiB in the whole run. There has to be one. `added`: whether they are pages that weren't there at first. Of the others it says nothing then, nor the other way round, so
/// whoever calls this has to know which they are.
pub fn rest(memory: u32, pages: core::ops::Range<u32>, added: bool) {
    // A larger number would name cells that are in no memory
    must((memory as u64) < NUMBERS);
    unsafe { untouched(memory, pages.start, pages.end, added as u32, 0) };
}

/// Its lines are read as whole words that lie at a multiple of their size.
#[repr(C, align(64))]
struct Claimed([[u8; 32]; 2]);
/// Says that there is another proof by who has this image, of the run with this name. It is for whoever folds that proof into this one to check: alone, a proof of this run doesn't hold.
pub fn claim(image: &[u8; 32], name: &[u8; 32]) {
    let what = Claimed([*image, *name]);
    // SAFETY: it only reads them
    unsafe { say_of_another(1, &what, 0, 0) };
}

pub fn no() -> ! {
    core::arch::wasm32::unreachable()
}
/// The same, and says why to whoever wanted a proof.
pub fn refuse(why: &str) -> ! {
    give(Border::Refused, &[why.as_ptr() as u64, why.len() as u64]);
    no()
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
/// What lies further is never this module's own: there the system sees a program's memory.
const OWN: u64 = 1 << 31;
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
                Some(to)
                    if to as u64
                        <= (core::arch::wasm32::memory_size(0) as u64 * 65536).min(OWN) =>
                {
                    NEXT = to
                }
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

/// BLAKE3 of whole blocks, wherever they lie: parts of so many blocks, each from a multiple of 64 bytes on.
pub fn blake3_of(parts: &[(Space, u32, u32)]) -> [u8; 32] {
    blake::hash(parts, |state, blocks, number, n, first, last| {
        let (space, from) = match blocks {
            blake::Blocks::At(space, from) => (space, from),
            blake::Blocks::Pair(both) => (Space::OwnMemory, &raw const *both as u32),
        };
        must(from.is_multiple_of(64));
        // SAFETY: it reads the blocks, and writes only the state
        unsafe {
            blake3(
                state,
                space as u32,
                from,
                number,
                n | first << 16 | last << 24,
            )
        };
    })
    .unwrap_or_else(|| no())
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
    /// All of it, with what ends it.
    pub fn words(&mut self) -> &mut [u64] {
        let n = self.blocks.len() * 8;
        // SAFETY: a block is 8 words, and they lie one after the other
        unsafe { core::slice::from_raw_parts_mut(self.blocks.as_mut_ptr().cast(), n) }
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
    /// Its SHA-256.
    pub fn hash(&self) -> [u8; 32] {
        let mut state = State([
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ]);
        for b in &self.blocks {
            // SAFETY: it reads the block, and writes only the state
            unsafe { sha256(&mut state, Space::OwnMemory as u32, &raw const *b as u32) };
        }
        let mut out = [0; 32];
        for (o, w) in out.chunks_mut(4).zip(state.0) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// What a hidden program is known by.
pub fn commitment(salt: &[u8; 32], module: &[u8; 32], file: &[u8; 32]) -> [u8; 32] {
    Message::of(&[COMMITMENT, salt, module, file]).hash()
}
