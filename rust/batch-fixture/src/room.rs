//! Where the program takes its memory from. Every call begins with the memory that the module was compiled with, so nothing has to be given back. As long as the arena is
//! enough the memory doesn't grow, and the runner can use the instance again.
use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;

const ARENA: usize = 48 << 10;
#[repr(align(16))]
struct Room(UnsafeCell<[u8; ARENA]>, UnsafeCell<(usize, usize)>);
unsafe impl Sync for Room {}
#[global_allocator]
static ROOM: Room = Room(UnsafeCell::new([0; ARENA]), UnsafeCell::new((0, 0)));

unsafe impl GlobalAlloc for Room {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let (at, end) = &mut *self.1.get();
        if *end == 0 {
            (*at, *end) = (self.0.get() as usize, self.0.get() as usize + ARENA);
        }
        let from = at.next_multiple_of(layout.align());
        if layout.size() <= *end - from.min(*end) {
            *at = from + layout.size();
            return from as *mut u8;
        }
        // Doubled, so that a list that grows doesn't ask each time
        let pages = layout.size().div_ceil(1 << 16).max(core::arch::wasm32::memory_size(0));
        let old = [pages, layout.size().div_ceil(1 << 16)].into_iter().map(|n| (n, core::arch::wasm32::memory_grow(0, n))).find(|(_, old)| *old != usize::MAX);
        let Some((pages, old)) = old else { return core::ptr::null_mut() };
        (*at, *end) = ((old << 16) + layout.size(), (old + pages) << 16);
        (old << 16) as *mut u8
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let (at, _) = &mut *self.1.get();
        if p as usize + layout.size() == *at {
            *at = p as usize;
        }
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let (at, end) = &mut *self.1.get();
        if p as usize + layout.size() == *at && size <= *end - p as usize {
            *at = p as usize + size;
            return p;
        }
        let to = self.alloc(Layout::from_size_align_unchecked(size, layout.align()));
        if !to.is_null() {
            core::ptr::copy_nonoverlapping(p, to, layout.size().min(size));
        }
        to
    }
}
