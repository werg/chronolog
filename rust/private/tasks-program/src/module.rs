//! The words by which the program asks its runner, and the module's door. Only here is code that is not safe.
//!
//! Each call begins with the memory that the module was compiled with, and an instance whose memory has grown is thrown away (docs/BATCH_PROGRAMS.md). So there is room in it for an
//! ordinary call.
use crate::message::{answer, TOPIC};
use crate::state::{State, Step};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::{Cell, OnceCell, RefCell, UnsafeCell};

mod raw {
    #[link(wasm_import_module = "state")]
    extern "C" {
        pub fn topic(name: *const u8, size: usize) -> u32;
        pub fn get(topic: u32, path: *const u8, size: usize) -> i32;
        pub fn answer(to: *mut u8);
        pub fn list(topic: u32, path: *const u8, size: usize, most: u32, after: *const u8, after_size: usize) -> i32;
        pub fn set(topic: u32, path: *const u8, size: usize, value: *const u8, value_size: usize);
        pub fn drop(topic: u32, path: *const u8, size: usize);
        pub fn declared(hash: *const u8) -> u32;
    }
}

/// The topic, by its number in this call, once somebody asks about it.
#[derive(Default)]
struct Words(OnceCell<u32>);
impl Words {
    fn topic(&self) -> u32 {
        *self.0.get_or_init(|| unsafe { raw::topic(TOPIC.as_ptr(), TOPIC.len()) })
    }
}
fn path(steps: &[Step]) -> Vec<u8> {
    let mut out = Vec::from((steps.len() as u32).to_le_bytes());
    for step in steps {
        let (kind, bytes) = match step {
            Step::Text(text) => (1, text.as_bytes()),
            Step::Bytes(bytes) => (2, &bytes[..]),
        };
        out.extend((bytes.len() as u32 + 1).to_le_bytes());
        out.push(kind);
        out.extend(bytes);
    }
    out
}
/// What the last word gave, if its size says that it gave anything.
fn given(size: i32) -> Option<Vec<u8>> {
    let mut out = vec![0; usize::try_from(size).ok()?];
    unsafe { raw::answer(out.as_mut_ptr()) };
    Some(out)
}
impl State for Words {
    fn get(&self, at: &[Step]) -> Option<Vec<u8>> {
        let path = path(at);
        given(unsafe { raw::get(self.topic(), path.as_ptr(), path.len()) })
    }
    fn keys(&self, at: &[Step], most: u32) -> Vec<Vec<u8>> {
        let path = path(at);
        let all = given(unsafe { raw::list(self.topic(), path.as_ptr(), path.len(), most, core::ptr::null(), 0) }).unwrap_or_default();
        let (mut list, mut out) = (&all[..], Vec::new());
        while let Some((size, rest)) = list.split_first_chunk() {
            let (step, rest) = rest.split_at(u32::from_le_bytes(*size) as usize);
            if let [2, key @ ..] = step {
                out.push(key.to_vec());
            }
            list = rest;
        }
        out
    }
    fn declared(&self, hash: &[u8; 32]) -> bool {
        unsafe { raw::declared(hash.as_ptr()) != 0 }
    }
    fn set(&mut self, at: &[Step], value: &[u8]) {
        let path = path(at);
        unsafe { raw::set(self.topic(), path.as_ptr(), path.len(), value.as_ptr(), value.len()) }
    }
    fn cut(&mut self, at: &[Step]) {
        let path = path(at);
        unsafe { raw::drop(self.topic(), path.as_ptr(), path.len()) }
    }
}

#[derive(Default)]
struct Held {
    message: Vec<u8>,
    answer: Vec<u8>,
}
std::thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
}
#[no_mangle]
pub extern "C" fn alloc(len: u32) -> *mut u8 {
    HELD.with_borrow_mut(|h| {
        h.message = vec![0; len as usize];
        h.message.as_mut_ptr()
    })
}
#[no_mangle]
pub extern "C" fn call(_: *const u8, _: u32) -> u64 {
    HELD.with_borrow_mut(|h| {
        let message = std::mem::take(&mut h.message);
        h.answer = answer(&message, &mut Words::default());
        (h.answer.as_ptr() as u64) << 32 | h.answer.len() as u64
    })
}

/// What an ordinary call needs. A larger one grows the memory.
const ARENA: usize = 384 << 10;
/// Pieces are as large as a power of two, from 16 bytes on, so that what is given back fits what is asked next, and a list that grows seldom moves.
const SMALLEST: u32 = 4;

#[repr(align(16))]
struct Arena(UnsafeCell<[u8; ARENA]>);
struct Room {
    arena: Arena,
    /// From where to where nothing was given out yet.
    free: Cell<(usize, usize)>,
    /// The first piece of each size that was given back. In each stands where the next one is.
    back: [Cell<usize>; 32],
}
// A module has one thread
unsafe impl Sync for Room {}
#[global_allocator]
static ROOM: Room = Room { arena: Arena(UnsafeCell::new([0; ARENA])), free: Cell::new((0, 0)), back: [const { Cell::new(0) }; 32] };

impl Room {
    /// Which power of two holds it.
    fn class(layout: Layout) -> u32 {
        (usize::BITS - (layout.size().max(layout.align()) - 1).leading_zeros()).max(SMALLEST)
    }
    fn fresh(&self, size: usize) -> *mut u8 {
        let (mut at, mut end) = self.free.get();
        if end == 0 {
            at = self.arena.0.get() as usize;
            end = at + ARENA;
        }
        if size > end - at {
            (at, end) = match grow(size) {
                Some(more) => more,
                None => return core::ptr::null_mut(),
            };
        }
        self.free.set((at + size, end));
        at as *mut u8
    }
}
fn grow(size: usize) -> Option<(usize, usize)> {
    let pages = size.div_ceil(1 << 16);
    // As much again as there is, so that many small pieces don't ask each time; if that is too much, only what is needed
    [pages.max(core::arch::wasm32::memory_size(0)), pages].into_iter().find_map(|n| match core::arch::wasm32::memory_grow(0, n) {
        usize::MAX => None,
        old => Some((old << 16, (old + n) << 16)),
    })
}
unsafe impl GlobalAlloc for Room {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let class = Self::class(layout);
        // Nothing here has to lie at more than 16. Whoever wants that gets nothing, and not a wrong place
        if class > 31 || layout.align() > 16 {
            return core::ptr::null_mut();
        }
        let first = self.back[class as usize].get();
        if first == 0 {
            return self.fresh(1 << class);
        }
        self.back[class as usize].set(*(first as *const usize));
        first as *mut u8
    }
    unsafe fn dealloc(&self, piece: *mut u8, layout: Layout) {
        let list = &self.back[Self::class(layout) as usize];
        *(piece as *mut usize) = list.get();
        list.set(piece as usize);
    }
    unsafe fn realloc(&self, piece: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let wanted = Layout::from_size_align_unchecked(size, layout.align());
        if Self::class(wanted) == Self::class(layout) {
            return piece;
        }
        let to = self.alloc(wanted);
        if !to.is_null() {
            core::ptr::copy_nonoverlapping(piece, to, layout.size().min(size));
            self.dealloc(piece, layout);
        }
        to
    }
}
