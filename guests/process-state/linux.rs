//! The same calls on Linux, by its C library.
use crate::{run, Ended, Errno};
use std::ffi::{c_char, c_int, CString};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdir(path: *const c_char, mode: u32) -> c_int;
    fn rmdir(path: *const c_char) -> c_int;
    fn chmod(path: *const c_char, mode: u32) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn rename(path: *const c_char, to: *const c_char) -> c_int;
    fn getcwd(out: *mut u8, room: usize) -> *const c_char;
    fn kill(pid: i32, signal: c_int) -> c_int;
    fn getpid() -> i32;
    fn dup3(from: c_int, to: c_int, flags: c_int) -> c_int;
    fn fcntl(fd: c_int, what: c_int, ...) -> c_int;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn _exit(code: c_int) -> !;
    fn signal(signal: c_int, what: usize) -> usize;
    fn execv(path: *const c_char, args: *const *const c_char) -> c_int;
    fn posix_spawn(pid: *mut i32, path: *const c_char, actions: *const Room, attributes: *const Room, args: *const *const c_char, env: *const *const c_char) -> c_int;
    fn posix_spawn_file_actions_init(actions: *mut Room) -> c_int;
    fn posix_spawn_file_actions_addchdir_np(actions: *mut Room, path: *const c_char) -> c_int;
    static environ: *const *const c_char;
}
/// More room than any of its opaque structs needs.
#[repr(C, align(16))]
struct Room([u8; 1024]);
/// Names that the interface has, too.
mod c {
    use std::ffi::c_int;
    extern "C" {
        pub fn write(fd: c_int, bytes: *const u8, len: usize) -> isize;
        pub fn close(fd: c_int) -> c_int;
        pub fn fchdir(fd: c_int) -> c_int;
        pub fn umask(mask: u32) -> u32;
        pub fn fork() -> i32;
        pub fn sigpending(set: *mut [u64; 16]) -> c_int;
        pub fn sigprocmask(how: c_int, set: *const [u64; 16], before: *mut [u64; 16]) -> c_int;
    }
}

pub const BLOCK: i32 = 0;
pub const UNBLOCK: i32 = 1;
pub const SET: i32 = 2;

fn text(s: &str) -> CString {
    CString::new(s).unwrap()
}
fn named(errno: i32) -> Errno {
    match errno {
        2 => "NOENT",
        8 => "NOEXEC",
        9 => "BADF",
        13 => "ACCES",
        17 => "EXIST",
        20 => "NOTDIR",
        22 => "INVAL",
        34 => "RANGE",
        40 => "LOOP",
        _ => "another errno",
    }
}
fn errno() -> Errno {
    named(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}
fn done(answer: c_int) -> Result<(), Errno> {
    if answer < 0 { Err(errno()) } else { Ok(()) }
}

pub fn write(fd: i32, bytes: &[u8]) {
    unsafe { c::write(fd, bytes.as_ptr(), bytes.len()) };
}
fn open_as(path: &str, flags: c_int) -> Result<i32, Errno> {
    let fd = unsafe { open(text(path).as_ptr(), flags, 0o666) };
    done(fd).map(|()| fd)
}
pub fn open_file(path: &str, create: bool) -> Result<i32, Errno> {
    open_as(path, if create { 0o102 } else { 0 })
}
pub fn directory(path: &str) -> Result<i32, Errno> {
    // O_DIRECTORY has another number on each processor, and only what is a directory is opened here
    open_as(path, 0)
}
pub fn close(fd: i32) {
    unsafe { c::close(fd) };
}
pub fn make_directory(path: &str) -> Result<(), Errno> {
    done(unsafe { mkdir(text(path).as_ptr(), 0o777) })
}
pub fn remove_directory(path: &str) -> Result<(), Errno> {
    done(unsafe { rmdir(text(path).as_ptr()) })
}
pub fn move_to(path: &str, to: &str) -> Result<(), Errno> {
    done(unsafe { rename(text(path).as_ptr(), text(to).as_ptr()) })
}
pub fn mode(path: &str) -> Result<u32, Errno> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map(|of| of.mode() & 0o777).map_err(|e| named(e.raw_os_error().unwrap_or(0)))
}
pub fn set_mode(path: &str, mode: u32) -> Result<(), Errno> {
    done(unsafe { chmod(text(path).as_ptr(), mode) })
}
pub fn go_to(path: &str) -> Result<(), Errno> {
    done(unsafe { chdir(text(path).as_ptr()) })
}
pub fn fchdir(fd: i32) -> Result<(), Errno> {
    done(unsafe { c::fchdir(fd) })
}
pub fn directory_name(room: &mut [u8]) -> Result<usize, Errno> {
    if unsafe { getcwd(room.as_mut_ptr(), room.len()) }.is_null() {
        return Err(errno());
    }
    Ok(room.iter().position(|&b| b == 0).unwrap_or(room.len()))
}
pub fn umask(mask: Option<i32>) -> Result<u32, Errno> {
    unsafe {
        let before = c::umask(mask.unwrap_or(0) as u32);
        if mask.is_none() {
            c::umask(before);
        }
        Ok(before)
    }
}
pub fn mask(how: i32, signals: u64) -> Result<u64, Errno> {
    let (mut set, mut before) = ([0; 16], [0; 16]);
    set[0] = signals;
    done(unsafe { c::sigprocmask(how, &set, &mut before) })?;
    Ok(before[0])
}
/// Those that were caught and not taken yet.
static CAUGHT: AtomicU64 = AtomicU64::new(0);
extern "C" fn caught(signal: c_int) {
    CAUGHT.fetch_or(1 << (signal - 1), SeqCst);
}
pub fn catch(number: i32) {
    unsafe { signal(number, caught as extern "C" fn(c_int) as usize) };
}
pub fn ignore(number: i32) {
    unsafe { signal(number, 1) };
}
pub fn default(number: i32) {
    unsafe { signal(number, 0) };
}
pub fn waiting() -> u64 {
    let mut set = [0; 16];
    unsafe { c::sigpending(&mut set) };
    set[0]
}
pub fn taken() -> i32 {
    let all = CAUGHT.load(SeqCst);
    if all == 0 {
        return 0;
    }
    CAUGHT.fetch_and(all - 1, SeqCst);
    all.trailing_zeros() as i32 + 1
}
pub fn send(pid: i32, number: i32) {
    unsafe { kill(pid, number) };
}
pub fn pid() -> i32 {
    unsafe { getpid() }
}
pub fn copy_to(from: i32, to: i32, closes: bool) -> Result<(), Errno> {
    done(unsafe { dup3(from, to, if closes { 0o2000000 } else { 0 }) })
}
pub fn closes(fd: i32, set: Option<bool>) -> Result<bool, Errno> {
    let before = unsafe { fcntl(fd, 1) };
    done(before)?;
    if let Some(set) = set {
        unsafe { fcntl(fd, 2, c_int::from(set)) };
    }
    Ok(before != 0)
}
pub fn copy_process() -> i32 {
    unsafe { c::fork() }
}
pub fn wait(child: i32) -> Result<Ended, Errno> {
    let mut status = 0;
    done(unsafe { waitpid(child, &mut status, 0) })?;
    Ok(if status & 0x7f != 0 { Ended::Signal(status & 0x7f) } else { Ended::Exit(status >> 8 & 255) })
}
pub fn exit(code: i32) -> ! {
    unsafe { _exit(code) }
}
pub fn start(path: &str, args: &[&str], at: Option<&str>) -> Result<Ended, Errno> {
    let args: Vec<CString> = args.iter().map(|arg| text(arg)).collect();
    let list: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr()).chain([std::ptr::null()]).collect();
    let (mut child, mut actions) = (0, Room([0; 1024]));
    let answer = unsafe {
        posix_spawn_file_actions_init(&mut actions);
        if let Some(at) = at {
            posix_spawn_file_actions_addchdir_np(&mut actions, text(at).as_ptr());
        }
        posix_spawn(&mut child, text(path).as_ptr(), &actions, std::ptr::null(), list.as_ptr(), environ)
    };
    if answer != 0 { Err(named(answer)) } else { wait(child) }
}
pub fn exec(path: &str, args: &[&str]) -> Errno {
    let args: Vec<CString> = args.iter().map(|arg| text(arg)).collect();
    let list: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr()).chain([std::ptr::null()]).collect();
    unsafe { execv(text(path).as_ptr(), list.as_ptr()) };
    errno()
}
pub fn variable(name: &str) -> Option<&'static str> {
    std::env::var(name).ok().map(|value| &*value.leak())
}

pub fn begin() {
    let args: Vec<String> = std::env::args().collect();
    run(&args.iter().map(|arg| &**arg).collect::<Vec<_>>());
}
