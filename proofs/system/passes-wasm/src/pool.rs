//! The passes make and drop vectors of a few bytes by the million. A small block that is freed is kept by its size and given
//! out again, without a search by the general allocator. The module has one thread.

use std::alloc::{GlobalAlloc, Layout, System};

/// Blocks of up to `1 << LARGEST` bytes are kept, in one list for each power of two from `1 << SMALLEST`.
const SMALLEST: u32 = 4;
const LARGEST: u32 = 12;
const ALIGN: usize = 16;
/// How much is taken at a time to make small blocks of.
const CHUNK: usize = 1 << 16;

struct State {
    free: [*mut u8; (LARGEST - SMALLEST + 1) as usize],
    next: *mut u8,
    left: usize,
}

static mut STATE: State = State { free: [core::ptr::null_mut(); (LARGEST - SMALLEST + 1) as usize], next: core::ptr::null_mut(), left: 0 };

fn class_of(size: usize, align: usize) -> Option<usize> {
    if size > 1 << LARGEST || align > ALIGN {
        return None;
    }
    Some((size.max(1 << SMALLEST).next_power_of_two().trailing_zeros() - SMALLEST) as usize)
}

pub struct Pool;

unsafe impl GlobalAlloc for Pool {
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(class) = class_of(layout.size(), layout.align()) else { return System.alloc(layout) };
        let state = &mut *core::ptr::addr_of_mut!(STATE);
        let free = state.free[class];
        if !free.is_null() {
            state.free[class] = *(free as *const *mut u8);
            return free;
        }
        let size = 1usize << (class as u32 + SMALLEST);
        if state.left < size {
            // What is left of the last chunk is smaller than this block: it is not used
            let chunk = System.alloc(Layout::from_size_align_unchecked(CHUNK, ALIGN));
            if chunk.is_null() {
                return chunk;
            }
            state.next = chunk;
            state.left = CHUNK;
        }
        let block = state.next;
        state.next = block.add(size);
        state.left -= size;
        block
    }

    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some(class) = class_of(layout.size(), layout.align()) else { return System.dealloc(ptr, layout) };
        let state = &mut *core::ptr::addr_of_mut!(STATE);
        *(ptr as *mut *mut u8) = state.free[class];
        state.free[class] = ptr;
    }

    #[inline(never)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let old = class_of(layout.size(), layout.align());
        let new = class_of(new_size, layout.align());
        if old.is_some() && old == new {
            return ptr;
        }
        if old.is_none() && new.is_none() {
            return System.realloc(ptr, layout, new_size);
        }
        let moved = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
        if !moved.is_null() {
            core::ptr::copy_nonoverlapping(ptr, moved, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        moved
    }
}
