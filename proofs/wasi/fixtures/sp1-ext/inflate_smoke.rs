#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn fd_read(fd: u32, iovs: *const [u32; 2], iovs_len: u32, nread: *mut u32) -> u32;
    fn fd_write(fd: u32, iovs: *const [u32; 2], iovs_len: u32, nwritten: *mut u32) -> u32;
}

#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn inflate_raw(ptr: *const u8, len: u32, out_ptr: *mut u8, out_cap: u32) -> i32;
}

static mut IN_BUF: [u8; 65536] = [0u8; 65536];
static mut OUT_BUF: [u8; 131072] = [0u8; 131072];

#[no_mangle]
pub extern "C" fn _start() {
    unsafe {
        let in_ptr = core::ptr::addr_of_mut!(IN_BUF) as *mut u8;
        let out_ptr = core::ptr::addr_of_mut!(OUT_BUF) as *mut u8;
        let mut total: usize = 0;
        while total < 65536 {
            let iov = [(in_ptr as usize + total) as u32, (65536 - total) as u32];
            let mut nread: u32 = 0;
            let rc = fd_read(0, &iov, 1, &mut nread);
            if rc != 0 || nread == 0 { break; }
            total += nread as usize;
        }
        let n = inflate_raw(in_ptr, total as u32, out_ptr, 131072);
        if n > 0 {
            let iov = [out_ptr as u32, n as u32];
            let mut nw: u32 = 0;
            let _ = fd_write(1, &iov, 1, &mut nw);
        }
    }
}
