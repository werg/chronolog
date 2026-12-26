//! `bound-code`: reads a question from its input and prints the answer (docs/HIDDEN_CODE.md). Exit 0 with one line, or 1 with the refusal on the error stream.
//! It is made to be proved: no standard library, few imports, and memory that is taken and never given back.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!("bound-code is a program for wasm32");
}

#[cfg(target_arch = "wasm32")]
mod program {
    extern crate alloc;
    use alloc::vec::Vec;
    use core::alloc::{GlobalAlloc, Layout};

    #[repr(C)]
    struct Iovec {
        buf: *const u8,
        len: u32,
    }
    #[link(wasm_import_module = "wasi_snapshot_preview1")]
    extern "C" {
        fn fd_read(fd: u32, iovs: *const Iovec, n: u32, nread: *mut u32) -> u16;
        fn fd_write(fd: u32, iovs: *const Iovec, n: u32, written: *mut u32) -> u16;
        fn proc_exit(code: u32) -> !;
    }
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo) -> ! {
        unsafe { proc_exit(101) }
    }

    /// Gives memory in order and takes none back: a run is short.
    struct Once;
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
    #[global_allocator]
    static MEMORY: Once = Once;

    fn write(fd: u32, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let mut n = 0;
            if unsafe { fd_write(fd, &Iovec { buf: bytes.as_ptr(), len: bytes.len() as u32 }, 1, &mut n) } != 0 || n == 0 {
                unsafe { proc_exit(2) }
            }
            bytes = &bytes[n as usize..];
        }
    }

    #[no_mangle]
    pub extern "C" fn _start() {
        let mut ask: Vec<u8> = Vec::with_capacity(65536);
        loop {
            if ask.len() == ask.capacity() {
                ask.reserve(ask.capacity());
            }
            let (at, room) = (ask.len(), ask.capacity() - ask.len());
            let mut n = 0;
            let error = unsafe { fd_read(0, &Iovec { buf: ask.as_mut_ptr().add(at), len: room as u32 }, 1, &mut n) };
            if error != 0 {
                unsafe { proc_exit(2) }
            }
            if n == 0 {
                break;
            }
            unsafe { ask.set_len(at + n as usize) }
        }
        match chronolog_bound_code::answer(&ask) {
            Ok(said) => {
                write(1, said.as_bytes());
                write(1, b"\n");
            }
            Err(why) => {
                write(2, why.code().as_bytes());
                write(2, b"\n");
                unsafe { proc_exit(1) }
            }
        }
    }
}
