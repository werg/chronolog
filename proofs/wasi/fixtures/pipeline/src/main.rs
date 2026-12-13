//! `pipeline <path>`: read a drive file, write it into a pipe, run `/pkg/pipeline upper` with the
//! pipe as its stdin (its stdout is ours), wait for it, report its status and record the run in
//! `/mnt/notes/log.txt`. `pipeline upper` copies stdin to stdout in upper case.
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

#[link(wasm_import_module = "wasi_ext")]
extern "C" {
    fn pipe(fds: *mut u32) -> i32;
    fn posix_spawn(path: *const u8, path_len: u32, argv: *const u8, argv_len: u32, actions: *const i32, count: u32, pid: *mut u32) -> i32;
    fn waitpid(pid: u32, status: *mut u32, options: u32) -> i32;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { proc_exit(101) }
}

static mut BUF: [u8; 4096] = [0; 4096];
static mut ARGS: [u8; 512] = [0; 512];
static mut ARGV: [*mut u8; 8] = [core::ptr::null_mut(); 8];

fn write(fd: u32, bytes: &[u8]) {
    let iov = Iovec { buf: bytes.as_ptr(), len: bytes.len() as u32 };
    let mut n = 0;
    unsafe { fd_write(fd, &iov, 1, &mut n) };
}

/// Read until end of file (or an error) into BUF; returns the length.
#[allow(static_mut_refs)]
fn read_all(fd: u32) -> usize {
    let mut len = 0;
    loop {
        let iov = Iovec { buf: unsafe { BUF.as_ptr().add(len) }, len: (4096 - len) as u32 };
        let mut n = 0;
        if unsafe { fd_read(fd, &iov, 1, &mut n) } != 0 || n == 0 || len == 4096 {
            return len;
        }
        len += n as usize;
    }
}

fn fail(msg: &[u8]) -> ! {
    write(2, msg);
    unsafe { proc_exit(1) }
}

static mut ARGC: usize = 0;
static mut ARGS_SIZE: usize = 0;

/// Argument `i`: arguments are consecutive NUL-terminated strings in ARGS.
#[allow(static_mut_refs)]
fn arg(i: usize) -> &'static [u8] {
    unsafe {
        let start = ARGV[i] as usize - ARGS.as_ptr() as usize;
        let end = if i + 1 < ARGC { ARGV[i + 1] as usize - ARGS.as_ptr() as usize } else { ARGS_SIZE };
        &ARGS[start..end - 1]
    }
}

#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn _start() {
    let (mut argc, mut size) = (0u32, 0u32);
    unsafe {
        if args_sizes_get(&mut argc, &mut size) != 0 || argc < 2 || argc > 8 || size > 512 || args_get(ARGV.as_mut_ptr(), ARGS.as_mut_ptr()) != 0 {
            fail(b"usage: pipeline <path> | pipeline upper\n");
        }
        ARGC = argc as usize;
        ARGS_SIZE = size as usize;
    }
    if arg(1) == b"upper" {
        let n = read_all(0);
        let data = unsafe { &mut BUF[..n] };
        data.make_ascii_uppercase();
        write(1, data);
        return;
    }
    // Paths are relative to the `/` preopen (fd 3).
    let path = arg(1);
    let rel = path.strip_prefix(b"/").unwrap_or(path);
    let mut fd = 0;
    if unsafe { path_open(3, 1, rel.as_ptr(), rel.len() as u32, 0, 2, 0, 0, &mut fd) } != 0 {
        fail(b"pipeline: cannot open the input\n");
    }
    let n = read_all(fd);
    unsafe { fd_close(fd) };
    let mut fds = [0u32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        fail(b"pipeline: pipe\n");
    }
    write(fds[1], unsafe { &BUF[..n] });
    unsafe { fd_close(fds[1]) };
    let name = b"/pkg/pipeline";
    let argv = b"pipeline\0upper\0";
    let actions: [i32; 6] = [1, fds[0] as i32, 0, 2, fds[0] as i32, 0];
    let mut pid = 0;
    if unsafe { posix_spawn(name.as_ptr(), name.len() as u32, argv.as_ptr(), argv.len() as u32, actions.as_ptr(), 2, &mut pid) } != 0 {
        fail(b"pipeline: posix_spawn\n");
    }
    unsafe { fd_close(fds[0]) };
    let mut status = 0;
    if unsafe { waitpid(pid, &mut status, 0) } != 0 {
        fail(b"pipeline: waitpid\n");
    }
    let code = [b'0' + ((status >> 8) % 10) as u8];
    write(1, b"child status ");
    write(1, &code);
    write(1, b"\n");
    // O_CREAT | O_TRUNC; rights: fd_write.
    let log = b"mnt/notes/log.txt";
    if unsafe { path_open(3, 1, log.as_ptr(), log.len() as u32, 1 | 8, 64, 0, 0, &mut fd) } != 0 {
        fail(b"pipeline: cannot write the log\n");
    }
    write(fd, b"piped ");
    write(fd, path);
    write(fd, b"\n");
    unsafe { fd_close(fd) };
}
