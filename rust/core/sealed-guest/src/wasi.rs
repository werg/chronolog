//! The four functions of WASI that such a program needs, and its memory.
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};

#[repr(C)]
struct Iovec {
    buf: *const u8,
    len: u32,
}
#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn args_sizes_get(argc: *mut u32, size: *mut u32) -> u16;
    fn args_get(argv: *mut *mut u8, buf: *mut u8) -> u16;
    fn fd_read(fd: u32, iovs: *const Iovec, n: u32, nread: *mut u32) -> u16;
    fn fd_write(fd: u32, iovs: *const Iovec, n: u32, written: *mut u32) -> u16;
    fn proc_exit(code: u32) -> !;
}

#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn zk_verify(receipt: *const u8, receipt_len: u32, journal: *const u8, journal_len: u32, image: *const u8) -> i32;
}
/// Whether there is a proof with this journal, by the reference image or by one that is named. A sealed proof of this program has the other proof in it. If there is none, a device
/// says no, and nothing can be proved.
pub fn holds(receipt: &[u8], journal: &[u8], image: Option<&[u8; 32]>) -> bool {
    let image = image.map_or(core::ptr::null(), |i| i.as_ptr());
    unsafe { zk_verify(receipt.as_ptr(), receipt.len() as u32, journal.as_ptr(), journal.len() as u32, image) == 1 }
}

pub fn exit(code: u32) -> ! {
    unsafe { proc_exit(code) }
}

/// Gives memory in order and takes none back: a run is short.
pub struct Once;
static mut NEXT: usize = 0;
static mut END: usize = 0;
unsafe impl GlobalAlloc for Once {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if NEXT == 0 {
            NEXT = core::arch::wasm32::memory_size(0) * 65536;
            END = NEXT;
        }
        let at = (NEXT + layout.align() - 1) & !(layout.align() - 1);
        let Some(to) = at.checked_add(layout.size()) else { return core::ptr::null_mut() };
        if to > END {
            let pages = (to - END).div_ceil(65536);
            if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                return core::ptr::null_mut();
            }
            END += pages * 65536;
        }
        NEXT = to;
        at as *mut u8
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

fn write(fd: u32, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let mut n = 0;
        if unsafe { fd_write(fd, &Iovec { buf: bytes.as_ptr(), len: bytes.len() as u32 }, 1, &mut n) } != 0 || n == 0 {
            exit(2)
        }
        bytes = &bytes[n as usize..];
    }
}
fn input() -> Vec<u8> {
    let mut all: Vec<u8> = Vec::with_capacity(16384);
    loop {
        if all.len() == all.capacity() {
            all.reserve(all.capacity());
        }
        let (at, room) = (all.len(), all.capacity() - all.len());
        let mut n = 0;
        if unsafe { fd_read(0, &Iovec { buf: all.as_mut_ptr().add(at), len: room as u32 }, 1, &mut n) } != 0 {
            exit(2)
        }
        if n == 0 {
            return all;
        }
        unsafe { all.set_len(at + n as usize) }
    }
}
fn args() -> Vec<Vec<u8>> {
    let (mut count, mut size) = (0u32, 0u32);
    if unsafe { args_sizes_get(&mut count, &mut size) } != 0 {
        exit(2)
    }
    let (mut at, mut text) = (alloc::vec![core::ptr::null_mut::<u8>(); count as usize], alloc::vec![0u8; size as usize]);
    if unsafe { args_get(at.as_mut_ptr(), text.as_mut_ptr()) } != 0 {
        exit(2)
    }
    text.split(|b| *b == 0).take(count as usize).map(<[u8]>::to_vec).collect()
}

pub fn run(answer: impl FnOnce(&[Vec<u8>], &[u8]) -> Result<Vec<u8>, &'static str>) {
    match answer(&args(), &input()) {
        Ok(said) => write(1, &said),
        Err(why) => {
            write(2, why.as_bytes());
            exit(1)
        }
    }
}
