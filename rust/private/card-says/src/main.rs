//! WASI command entrypoint for `card-says` (S3 hiding run).
//! On `wasm32`, compiles `#![no_std]` `#![no_main]` with zero heap allocation and only the five
//! minimal `wasi_snapshot_preview1` imports provable without `system.wasm`.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
mod wasi {
    use card_says::{eval, MAX_ARGS_BYTES, WITNESS_BYTES};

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

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo) -> ! {
        unsafe { proc_exit(101) }
    }

    fn write_all(fd: u32, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let iov = Iovec {
                buf: bytes.as_ptr(),
                len: bytes.len() as u32,
            };
            let mut written = 0u32;
            if unsafe { fd_write(fd, &iov, 1, &mut written) } != 0 || written == 0 {
                unsafe { proc_exit(2) }
            }
            bytes = &bytes[written as usize..];
        }
    }

    fn fail(code: &'static str) -> ! {
        write_all(2, code.as_bytes());
        unsafe { proc_exit(1) }
    }

    fn read_stdin(buf: &mut [u8; WITNESS_BYTES + 1]) -> usize {
        let mut total = 0usize;
        while total < buf.len() {
            let room = buf.len() - total;
            let iov = Iovec {
                buf: unsafe { buf.as_mut_ptr().add(total) }.cast_const(),
                len: room as u32,
            };
            let mut nread = 0u32;
            if unsafe { fd_read(0, &iov, 1, &mut nread) } != 0 {
                unsafe { proc_exit(2) }
            }
            if nread == 0 {
                break;
            }
            total += nread as usize;
        }
        total
    }

    #[no_mangle]
    pub extern "C" fn _start() {
        let (mut argc, mut size) = (0u32, 0u32);
        if unsafe { args_sizes_get(&mut argc, &mut size) } != 0 {
            unsafe { proc_exit(2) }
        }
        let size = size as usize;
        if argc != 2 || size < 2 || size > MAX_ARGS_BYTES {
            fail("card-says:args");
        }
        let mut argv = [core::ptr::null_mut::<u8>(); 2];
        let mut args_buf = [0u8; MAX_ARGS_BYTES];
        if unsafe { args_get(argv.as_mut_ptr(), args_buf.as_mut_ptr()) } != 0 {
            unsafe { proc_exit(2) }
        }
        let raw_args = &args_buf[..size];
        if raw_args[size - 1] != 0 {
            fail("card-says:args");
        }
        let mut split = raw_args[..size - 1].split(|&b| b == 0);
        let (Some(a0), Some(a1), None) = (split.next(), split.next(), split.next()) else {
            fail("card-says:args");
        };

        let mut stdin_buf = [0u8; WITNESS_BYTES + 1];
        let stdin_len = read_stdin(&mut stdin_buf);
        let args = [a0, a1];
        match eval(&args, &stdin_buf[..stdin_len]) {
            Ok(answer) => write_all(1, answer.as_bytes()),
            Err(why) => fail(why),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    use std::io::{Read, Write};

    let raw_args: Vec<Vec<u8>> = std::env::args().map(String::into_bytes).collect();
    let args: Vec<&[u8]> = raw_args.iter().map(Vec::as_slice).collect();
    let mut stdin = Vec::new();
    if std::io::stdin().read_to_end(&mut stdin).is_err() {
        std::process::exit(2);
    }
    match card_says::eval(&args, &stdin) {
        Ok(answer) => {
            if std::io::stdout().write_all(answer.as_bytes()).is_err() {
                std::process::exit(2);
            }
        }
        Err(why) => {
            let _ = std::io::stderr().write_all(why.as_bytes());
            std::process::exit(1);
        }
    }
}
