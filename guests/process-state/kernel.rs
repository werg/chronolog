//! The calls of the process kernel (docs/WASI_PROCESSES.md), without a library between.
use crate::{run, Ended, Errno, Text};

#[repr(C)]
struct Part(*const u8, usize);

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn args_sizes_get(count: *mut u32, bytes: *mut u32) -> i32;
    fn args_get(at: *mut *const u8, bytes: *mut u8) -> i32;
    fn environ_sizes_get(count: *mut u32, bytes: *mut u32) -> i32;
    fn environ_get(at: *mut *const u8, bytes: *mut u8) -> i32;
    fn fd_write(fd: i32, parts: *const Part, count: usize, out: *mut usize) -> i32;
    fn fd_close(fd: i32) -> i32;
    fn path_open(at: i32, lookup: i32, path: *const u8, len: usize, flags: i32, rights: i64, inherited: i64, fd_flags: i32, out: *mut i32) -> i32;
    fn path_create_directory(at: i32, path: *const u8, len: usize) -> i32;
    fn path_remove_directory(at: i32, path: *const u8, len: usize) -> i32;
    fn path_rename(at: i32, path: *const u8, len: usize, to_at: i32, to: *const u8, to_len: usize) -> i32;
    fn proc_exit(code: i32) -> !;
}
#[link(wasm_import_module = "wasi_ext")]
extern "C" {
    fn proc_chdir(at: i32, path: *const u8, len: usize) -> i32;
    fn proc_getcwd(out: *mut u8, room: usize, len: *mut usize) -> i32;
    fn proc_umask(mask: i32, before: *mut u32) -> i32;
    fn sig_mask(how: i32, low: u32, high: u32, before: *mut u64) -> i32;
    fn sig_catch(low: u32, high: u32, ignored_low: u32, ignored_high: u32) -> i32;
    fn sig_next(out: *mut i32) -> i32;
    fn sig_state(out: *mut [u64; 2]) -> i32;
    fn fd_flags(fd: i32, flags: i32, before: *mut i32) -> i32;
    fn dup2(from: i32, to: i32, flags: i32) -> i32;
    fn path_stat(at: i32, flags: i32, path: *const u8, len: usize, out: *mut u32) -> i32;
    fn path_chmod(at: i32, path: *const u8, len: usize, mode: u32) -> i32;
    fn proc_ids(out: *mut i32) -> i32;
    fn proc_kill(pid: i32, signal: i32) -> i32;
    fn fork(entry: i32, out: *mut i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn posix_spawn(path: *const u8, len: usize, args: *const u8, args_len: usize, actions: *const [usize; 3], count: usize, out: *mut i32) -> i32;
    fn proc_exec(path: *const u8, len: usize, args: *const u8, args_len: usize, actions: *const [usize; 3], count: usize) -> i32;
}

/// In place of a descriptor: where the process is.
const HERE: i32 = -100;
pub const BLOCK: i32 = 0;
pub const UNBLOCK: i32 = 1;
pub const SET: i32 = 2;

fn done(errno: i32) -> Result<(), Errno> {
    Err(match errno {
        0 => return Ok(()),
        2 => "ACCES",
        8 => "BADF",
        20 => "EXIST",
        28 => "INVAL",
        32 => "LOOP",
        44 => "NOENT",
        45 => "NOEXEC",
        54 => "NOTDIR",
        68 => "RANGE",
        _ => "another errno",
    })
}

pub fn write(fd: i32, bytes: &[u8]) {
    unsafe { fd_write(fd, &Part(bytes.as_ptr(), bytes.len()), 1, &mut 0) };
}
fn open_as(path: &str, flags: i32, rights: i64) -> Result<i32, Errno> {
    let mut fd = 0;
    done(unsafe { path_open(HERE, 1, path.as_ptr(), path.len(), flags, rights, 0, 0, &mut fd) })?;
    Ok(fd)
}
pub fn open_file(path: &str, create: bool) -> Result<i32, Errno> {
    open_as(path, i32::from(create), if create { 2 | 64 } else { 2 })
}
pub fn directory(path: &str) -> Result<i32, Errno> {
    open_as(path, 2, 2)
}
pub fn close(fd: i32) {
    unsafe { fd_close(fd) };
}
pub fn make_directory(path: &str) -> Result<(), Errno> {
    done(unsafe { path_create_directory(HERE, path.as_ptr(), path.len()) })
}
pub fn remove_directory(path: &str) -> Result<(), Errno> {
    done(unsafe { path_remove_directory(HERE, path.as_ptr(), path.len()) })
}
pub fn move_to(path: &str, to: &str) -> Result<(), Errno> {
    done(unsafe { path_rename(HERE, path.as_ptr(), path.len(), HERE, to.as_ptr(), to.len()) })
}
pub fn mode(path: &str) -> Result<u32, Errno> {
    let mut stat = [0u32; 18];
    done(unsafe { path_stat(HERE, 1, path.as_ptr(), path.len(), stat.as_mut_ptr()) })?;
    Ok(stat[16] & 0o777)
}
pub fn set_mode(path: &str, mode: u32) -> Result<(), Errno> {
    done(unsafe { path_chmod(HERE, path.as_ptr(), path.len(), mode) })
}
pub fn go_to(path: &str) -> Result<(), Errno> {
    done(unsafe { proc_chdir(HERE, path.as_ptr(), path.len()) })
}
pub fn fchdir(fd: i32) -> Result<(), Errno> {
    done(unsafe { proc_chdir(fd, core::ptr::null(), 0) })
}
pub fn directory_name(room: &mut [u8]) -> Result<usize, Errno> {
    let mut len = 0;
    done(unsafe { proc_getcwd(room.as_mut_ptr(), room.len(), &mut len) })?;
    Ok(len)
}
/// The umask before. Without one it stays.
pub fn umask(mask: Option<i32>) -> Result<u32, Errno> {
    let mut before = 0;
    done(unsafe { proc_umask(mask.unwrap_or(-1), &mut before) })?;
    Ok(before)
}
pub fn mask(how: i32, signals: u64) -> Result<u64, Errno> {
    let mut before = 0;
    done(unsafe { sig_mask(how, signals as u32, (signals >> 32) as u32, &mut before) })?;
    Ok(before)
}
/// What this process catches, and ignores: the call sets all of it.
static mut KEPT: (u64, u64) = (0, 0);
fn dispose(signal: i32, caught: bool, ignored: bool) {
    let bit = 1u64 << (signal - 1);
    unsafe {
        let (was_caught, was_ignored) = KEPT;
        KEPT = (if caught { was_caught | bit } else { was_caught & !bit }, if ignored { was_ignored | bit } else { was_ignored & !bit });
        sig_catch(KEPT.0 as u32, (KEPT.0 >> 32) as u32, KEPT.1 as u32, (KEPT.1 >> 32) as u32);
    }
}
pub fn catch(signal: i32) {
    dispose(signal, true, false)
}
pub fn ignore(signal: i32) {
    dispose(signal, false, true)
}
pub fn default(signal: i32) {
    dispose(signal, false, false)
}
/// Those that wait and that this thread blocks, as `sigpending` has it.
pub fn waiting() -> u64 {
    let mut state = [0; 2];
    unsafe { sig_state(&mut state) };
    state[0] & mask(BLOCK, 0).unwrap_or(0)
}
/// The next signal that it caught, or 0.
pub fn taken() -> i32 {
    let mut signal = 0;
    unsafe { sig_next(&mut signal) };
    signal
}
pub fn send(pid: i32, signal: i32) {
    unsafe { proc_kill(pid, signal) };
}
pub fn pid() -> i32 {
    let mut ids = [0; 2];
    unsafe { proc_ids(ids.as_mut_ptr()) };
    ids[0]
}
pub fn copy_to(from: i32, to: i32, closes: bool) -> Result<(), Errno> {
    done(unsafe { dup2(from, to, if closes { 0x80000 } else { 0 }) })
}
/// Whether `fd` closes for another program, and sets it.
pub fn closes(fd: i32, set: Option<bool>) -> Result<bool, Errno> {
    let mut before = 0;
    done(unsafe { fd_flags(fd, set.map_or(-1, i32::from), &mut before) })?;
    Ok(before != 0)
}
pub fn copy_process() -> i32 {
    let mut pid = -1;
    unsafe { fork(0, &mut pid) };
    pid
}
pub fn wait(child: i32) -> Result<Ended, Errno> {
    let mut status = 0;
    done(unsafe { waitpid(child, &mut status, 0) })?;
    Ok(if status & 0x7f != 0 { Ended::Signal(status & 0x7f) } else { Ended::Exit(status >> 8 & 255) })
}
pub fn exit(code: i32) -> ! {
    unsafe { proc_exit(code) }
}
fn joined(args: &[&str]) -> Text {
    let mut text = Text::new();
    for arg in args {
        text.put(arg).put("\0");
    }
    text
}
/// Starts `path` in the directory `at`, and waits for its end.
pub fn start(path: &str, args: &[&str], at: Option<&str>) -> Result<Ended, Errno> {
    let (args, mut child) = (joined(args), 0);
    let action = at.map(|at| [4, at.as_ptr() as usize, at.len()]);
    let (actions, count) = action.as_ref().map_or((core::ptr::null(), 0), |action| (action as *const _, 1));
    done(unsafe { posix_spawn(path.as_ptr(), path.len(), args.text().as_ptr(), args.text().len(), actions, count, &mut child) })?;
    wait(child)
}
/// `path` in the place of this program: an errno if that can't be.
pub fn exec(path: &str, args: &[&str]) -> Errno {
    let args = joined(args);
    done(unsafe { proc_exec(path.as_ptr(), path.len(), args.text().as_ptr(), args.text().len(), core::ptr::null(), 0) }).err().unwrap_or("done")
}

static mut WORDS: [u8; 8192] = [0; 8192];
static mut USED: usize = 0;
type Get = unsafe extern "C" fn(*mut *const u8, *mut u8) -> i32;
/// The arguments or variables, each with a zero after it.
fn words(sizes: unsafe extern "C" fn(*mut u32, *mut u32) -> i32, get: Get, out: &mut [&'static str; 16]) -> usize {
    let (mut count, mut bytes, mut at) = (0, 0, [core::ptr::null(); 16]);
    unsafe {
        sizes(&mut count, &mut bytes);
        let all = (&raw mut WORDS).cast::<u8>().add(USED);
        USED += bytes as usize;
        if count > 16 || USED > 8192 {
            proc_exit(120);
        }
        get(at.as_mut_ptr(), all);
        for (i, start) in at[..count as usize].iter().enumerate() {
            let mut len = 0;
            while *start.add(len) != 0 {
                len += 1;
            }
            out[i] = core::str::from_utf8(core::slice::from_raw_parts(*start, len)).unwrap_or("?");
        }
    }
    count as usize
}
pub fn variable(name: &str) -> Option<&'static str> {
    let (mut all, used) = ([""; 16], unsafe { USED });
    let count = words(environ_sizes_get, environ_get, &mut all);
    // Read again each time
    let found = all[..count].iter().find_map(|v| v.strip_prefix(name)?.strip_prefix('='));
    unsafe { USED = used };
    found
}

#[no_mangle]
pub extern "C" fn _start() {
    let mut args = [""; 16];
    let count = words(args_sizes_get, args_get, &mut args);
    run(&args[..count]);
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(121)
}
