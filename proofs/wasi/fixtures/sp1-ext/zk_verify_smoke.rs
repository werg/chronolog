#![no_std]
#![no_main]

use core::mem::MaybeUninit;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn fd_read(fd: u32, iovs: *const [u32; 2], iovs_len: u32, nread: *mut u32) -> u32;
    fn fd_write(fd: u32, iovs: *const [u32; 2], iovs_len: u32, nwritten: *mut u32) -> u32;
}

#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn zk_verify(receipt: *const u8, rl: u32, journal: *const u8, jl: u32, image: *const u8) -> i32;
}

const CAP: usize = 1024 * 1024 + 40 * 1024;
static mut BUF: MaybeUninit<[u8; CAP]> = MaybeUninit::uninit();

#[no_mangle]
pub extern "C" fn _start() {
    unsafe {
        let base = core::ptr::addr_of_mut!(BUF) as *mut u8;
        let mut total: usize = 0;
        while total < CAP {
            let iov = [(base as usize + total) as u32, (CAP - total) as u32];
            let mut nread: u32 = 0;
            let rc = fd_read(0, &iov, 1, &mut nread);
            if rc != 0 || nread == 0 { break; }
            total += nread as usize;
        }
        let rl = u32::from_le(core::ptr::read_unaligned(base as *const u32));
        let jl = u32::from_le(core::ptr::read_unaligned(base.add(4) as *const u32));
        let vk = base.add(8);
        let receipt = base.add(40);
        let journal = base.add(40 + rl as usize);
        let rc = zk_verify(receipt, rl, journal, jl, vk);
        let mut out = *b"zk_verify=?\n";
        out[10] = match rc {
            0 => b'0',
            1 => b'1',
            -2 => b'E',
            -3 => b'F',
            _ => b'?',
        };
        let iov = [out.as_ptr() as u32, out.len() as u32];
        let mut nw: u32 = 0;
        let _ = fd_write(1, &iov, 1, &mut nw);
    }
}
