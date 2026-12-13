//! `notes <src> <dst>`: read a drive file, write it upper-cased to stdout and to `dst`, and report
//! the size. One module, no children: the same run proves on the reference image and on a jet.
//! Raw imports and no allocator keep the module small, which keeps the reference proof cheap.
#![no_std]
#![no_main]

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
    fn fd_close(fd: u32) -> u16;
    fn path_open(fd: u32, dirflags: u32, path: *const u8, len: u32, oflags: u32, base: u64, inheriting: u64, fdflags: u32, out: *mut u32) -> u16;
    fn proc_exit(code: u32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { proc_exit(101) }
}

static mut BUF: [u8; 4096] = [0; 4096];
static mut ARGS: [u8; 512] = [0; 512];
static mut ARGV: [*mut u8; 4] = [core::ptr::null_mut(); 4];
static mut ARGS_SIZE: usize = 0;

fn write(fd: u32, bytes: &[u8]) {
    let iov = Iovec { buf: bytes.as_ptr(), len: bytes.len() as u32 };
    let mut n = 0;
    unsafe { fd_write(fd, &iov, 1, &mut n) };
}

fn fail(msg: &[u8]) -> ! {
    write(2, msg);
    unsafe { proc_exit(1) }
}

/// Argument `i` of 3: arguments are consecutive NUL-terminated strings in ARGS.
#[allow(static_mut_refs)]
fn arg(i: usize) -> &'static [u8] {
    unsafe {
        let start = ARGV[i] as usize - ARGS.as_ptr() as usize;
        let end = if i < 2 { ARGV[i + 1] as usize - ARGS.as_ptr() as usize } else { ARGS_SIZE };
        &ARGS[start..end - 1]
    }
}

/// Open a path relative to the `/` preopen (fd 3).
fn open(path: &[u8], oflags: u32, rights: u64) -> u32 {
    let rel = path.strip_prefix(b"/").unwrap_or(path);
    let mut fd = 0;
    if unsafe { path_open(3, 1, rel.as_ptr(), rel.len() as u32, oflags, rights, 0, 0, &mut fd) } != 0 {
        fail(b"notes: cannot open a file\n");
    }
    fd
}

#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn _start() {
    let (mut argc, mut size) = (0u32, 0u32);
    unsafe {
        if args_sizes_get(&mut argc, &mut size) != 0 || argc != 3 || size > 512 || args_get(ARGV.as_mut_ptr(), ARGS.as_mut_ptr()) != 0 {
            fail(b"usage: notes <src> <dst>\n");
        }
        ARGS_SIZE = size as usize;
    }
    let fd = open(arg(1), 0, 2);
    let mut len = 0;
    loop {
        let iov = Iovec { buf: unsafe { BUF.as_ptr().add(len) }, len: (4096 - len) as u32 };
        let mut n = 0;
        if unsafe { fd_read(fd, &iov, 1, &mut n) } != 0 || n == 0 || len == 4096 {
            break;
        }
        len += n as usize;
    }
    unsafe { fd_close(fd) };
    let data = unsafe { &mut BUF[..len] };
    data.make_ascii_uppercase();
    write(1, data);
    // O_CREAT | O_TRUNC; rights: fd_write.
    let out = open(arg(2), 1 | 8, 64);
    write(out, data);
    unsafe { fd_close(out) };
    let digits = [b'0' + (len / 100 % 10) as u8, b'0' + (len / 10 % 10) as u8, b'0' + (len % 10) as u8];
    write(1, b"notes: ");
    write(1, &digits);
    write(1, b" bytes\n");
}
