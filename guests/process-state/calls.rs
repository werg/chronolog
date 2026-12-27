//! `process-calls <group>...`: every way that the calls for a process's own state answer, the refused ones beside those that are done, as errnos.
//! It says nothing about Linux, which has other numbers (`main.rs` does). Both kernels have to say the same, and a proof has to say it too.
#![no_std]
#![no_main]

use core::fmt::Write;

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
    fn proc_exit(code: i32) -> !;
}
#[link(wasm_import_module = "wasi_ext")]
extern "C" {
    fn proc_chdir(at: i32, path: i32, len: i32) -> i32;
    fn proc_getcwd(out: i32, room: i32, len: i32) -> i32;
    fn proc_umask(mask: i32, before: i32) -> i32;
    fn sig_mask(how: i32, low: i32, high: i32, before: i32) -> i32;
    fn sig_catch(low: i32, high: i32, ignored_low: i32, ignored_high: i32) -> i32;
    fn sig_state(out: i32) -> i32;
    fn sig_next(out: *mut i32) -> i32;
    fn fd_flags(fd: i32, flags: i32, before: i32) -> i32;
    fn pipe(out: i32, flags: i32) -> i32;
    fn dup2(from: i32, to: i32, flags: i32) -> i32;
    fn sock_open(domain: i32, kind: i32, out: *mut i32) -> i32;
    fn sock_bind(fd: i32, name: *const u8, len: usize) -> i32;
    fn sock_listen(fd: i32, backlog: i32) -> i32;
    fn sock_connect(fd: i32, name: *const u8, len: usize) -> i32;
    fn sock_accept(fd: i32, out: *mut i32, flags: i32) -> i32;
    fn proc_ids(out: *mut i32) -> i32;
    fn proc_kill(pid: i32, signal: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn posix_spawn(path: *const u8, len: usize, args: *const u8, args_len: usize, actions: *const [i32; 3], count: usize, out: *mut i32) -> i32;
}

const HERE: i32 = -100;
const CLOSES: i32 = 0x80000;
/// No memory is there.
const NOWHERE: i32 = -8;

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        unsafe { fd_write(1, &Part(s.as_ptr(), s.len()), 1, &mut 0) };
        Ok(())
    }
}
macro_rules! say { ($($t:tt)*) => { { let _ = writeln!(Out, $($t)*); } } }
fn at<T>(of: &T) -> i32 {
    of as *const T as i32
}
/// Where a call writes: read again after each.
struct Cell<T>(core::cell::UnsafeCell<T>);
impl<T: Copy> Cell<T> {
    fn new(v: T) -> Self {
        Cell(core::cell::UnsafeCell::new(v))
    }
    fn at(&self) -> i32 {
        self.0.get() as i32
    }
    fn get(&self) -> T {
        unsafe { self.0.get().read_volatile() }
    }
}

fn chdir(path: &str) -> i32 {
    unsafe { proc_chdir(HERE, path.as_ptr() as i32, path.len() as i32) }
}
fn here(what: &str) {
    let (room, len) = (Cell::new([0u8; 256]), Cell::new(7u32));
    let errno = unsafe { proc_getcwd(room.at(), 256, len.at()) };
    let all = room.get();
    say!("{what}: {errno} {}", if errno == 0 { core::str::from_utf8(&all[..len.get() as usize]).unwrap_or("?") } else { "nowhere" });
}
fn mkdir(path: &str) -> i32 {
    unsafe { path_create_directory(HERE, path.as_ptr(), path.len()) }
}
fn open(path: &str, flags: i32, fd_flags: i32) -> (i32, i32) {
    let mut fd = -1;
    let errno = unsafe { path_open(HERE, 1, path.as_ptr(), path.len(), flags, if flags & 1 != 0 { 66 } else { 2 }, 0, fd_flags, &mut fd) };
    (errno, fd)
}
fn closes(fd: i32) -> (i32, u32) {
    let was = Cell::new(7u32);
    (unsafe { fd_flags(fd, -1, was.at()) }, was.get())
}

fn directory() {
    here("a run begins in");
    say!("made: {}", mkdir("/tmp/a"));
    say!("chdir: {}", chdir("/tmp/a"));
    here("then");
    say!("relative: {}, {}", mkdir("b"), chdir("b/../b/."));
    here("then");
    say!("file: {:?}", open("f", 1, 0));
    say!("to a file {}, through one {}, to nothing {}, by no name {}, by a name with a zero {}", chdir("f"), chdir("f/x"), chdir("x"), chdir(""), chdir("/tmp\0"));
    let (_, file) = open("f", 0, 0);
    let (_, dir) = open("/tmp/a", 2, 0);
    unsafe {
        say!("a file {}, no descriptor {}, output {}", proc_chdir(file, 0, 0), proc_chdir(77, 0, 0), proc_chdir(1, 0, 0));
        say!("a path from a file {}, from a directory {}", proc_chdir(file, "b".as_ptr() as i32, 1), proc_chdir(dir, "b".as_ptr() as i32, 1));
        say!("no memory: {}", proc_chdir(HERE, NOWHERE, 16));
        here("still");
        let (room, len) = (Cell::new([0u8; 8]), Cell::new(0u32));
        say!("one byte too little: {}, of {}", proc_getcwd(room.at(), 7, len.at()), len.get());
        say!("just enough: {}, of {}", proc_getcwd(room.at(), 8, len.at()), len.get());
        say!("no memory: {}, {}", proc_getcwd(NOWHERE, 16, len.at()), proc_getcwd(room.at(), 8, NOWHERE));
        fd_close(file);
        say!("fchdir: {}", proc_chdir(dir, 0, 0));
        here("then");
        // It is held as itself: whoever is in it stays there when it is gone
        say!("in it {}, removed {}", chdir("/tmp/a/b"), path_remove_directory(HERE, "/tmp/a/b".as_ptr(), 8));
        say!("not empty, so again: {}, {}", proc_unlink("/tmp/a/b/f"), path_remove_directory(HERE, "/tmp/a/b".as_ptr(), 8));
        here("gone");
        say!("open {:?}, make {}, up {}, by the root {}", open("f", 1, 0), mkdir("x"), chdir(".."), chdir("/"));
    }
    here("last");
}
#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn path_unlink_file(at: i32, path: *const u8, len: usize) -> i32;
}
fn proc_unlink(path: &str) -> i32 {
    unsafe { path_unlink_file(HERE, path.as_ptr(), path.len()) }
}

fn umask() {
    let before = Cell::new(9u32);
    let set = |mask: i32| (unsafe { proc_umask(mask, before.at()) }, before.get());
    say!("asked {:?}, set {:?}, asked {:?}", set(-1), set(0o77), set(-1));
    say!("too much {:?}, less than none {:?}, no memory {}", set(0o1000), set(-2), unsafe { proc_umask(0, NOWHERE) });
    say!("still {:?}, all {:?}, back {:?}", set(-1), set(0o777), set(0o22));
}

fn signals() {
    let before = Cell::new(9u64);
    let mask = |how: i32, low: i32, high: i32| (unsafe { sig_mask(how, low, high, before.at()) }, before.get());
    let next = || {
        let mut signal = -1;
        (unsafe { sig_next(&mut signal) }, signal)
    };
    unsafe {
        let mut me = [0; 8];
        proc_ids(me.as_mut_ptr());
        say!("nothing blocked {:?}, 10 and 64 {:?}, without 10 {:?}, just 12 {:?}, asked {:?}", mask(0, 0, 0), mask(0, 0x200, -0x8000_0000), mask(1, 0x200, 0), mask(2, 0x800, 0), mask(0, 0, 0));
        say!("9 and 19 can't be: {:?}, {:?}", mask(2, 0x40100, 0), mask(0, 0, 0));
        say!("another way {:?}, less {:?}, no memory {}", mask(3, 0, 0), mask(-1, 0, 0), sig_mask(0, 0, 0, NOWHERE));
        say!("caught 10: {}, sent {}, next {:?}, none {:?}", sig_catch(0x200, 0, 0, 0), proc_kill(me[0], 10), next(), next());
        say!("blocked {:?}, sent {}, next {:?}, let through {:?}, next {:?}", mask(0, 0x200, 0), proc_kill(me[0], 10), next(), mask(1, 0x200, 0), next());
        say!("ignored 10: {}, sent {}, next {:?}", sig_catch(0, 0, 0x200, 0), proc_kill(me[0], 10), next());
        say!("both, so it is caught: {}, sent {}, next {:?}", sig_catch(0x200, 0, 0x200, 0), proc_kill(me[0], 10), next());
        let both = Cell::new([9u64; 2]);
        say!("state {}, no memory {}", sig_state(both.at()), sig_state(NOWHERE));
        sig_catch(0, 0, 0x4000, 0);
        sig_mask(2, 0x200, 0, before.at());
        proc_kill(me[0], 10);
        say!("waiting and ignored: {}, {:x?}", sig_state(both.at()), both.get());
        say!("9 can be neither: {}", sig_catch(0x100, 0, 0x100, 0));
    }
}
/// A signal that waits ends the process once nothing keeps it.
fn unblocked() {
    let before = Cell::new(0u64);
    unsafe {
        let mut me = [0; 8];
        proc_ids(me.as_mut_ptr());
        say!("{} {} {}", sig_mask(0, 0x4000, 0, before.at()), proc_kill(me[0], 15), sig_catch(0, 0, 0, 0));
        sig_mask(1, 0x4000, 0, before.at());
    }
    say!("this is never said");
}

fn flags() {
    let was = Cell::new(9u32);
    unsafe {
        say!("dup2 {}, asked {:?}, set {}, asked {:?}, off {}, asked {:?}", dup2(1, 20, 0), closes(20), fd_flags(20, 1, was.at()), closes(20), fd_flags(20, 0, was.at()), closes(20));
        say!("none {:?}, other flags {}, less {}, no memory {}", closes(21), fd_flags(20, 2, was.at()), fd_flags(20, -2, was.at()), fd_flags(20, 1, NOWHERE));
        say!("dup2 that closes {}, {:?}, again without {}, {:?}", dup2(1, 20, CLOSES), closes(20), dup2(1, 20, 0), closes(20));
        say!("other flags {}, itself {}, itself with flags {}, none {}", dup2(1, 20, 1), dup2(20, 20, 0), dup2(20, 20, CLOSES), dup2(77, 20, CLOSES));
        let two = Cell::new([0i32; 2]);
        say!("pipe {}, {:?}, {:?}", pipe(two.at(), 0), closes(two.get()[0]), closes(two.get()[1]));
        say!("pipe that closes {}, {:?}, {:?}", pipe(two.at(), CLOSES), closes(two.get()[0]), closes(two.get()[1]));
        say!("other flags {}, no memory {}", pipe(two.at(), 1), pipe(NOWHERE, 0));
        let (errno, fd) = open("/tmp/closes", 1, CLOSES);
        say!("open {errno}, {:?}, closed {}, and the number again {:?}", closes(fd), fd_close(fd), closes(open("/tmp/closes", 0, 0).1));
        let (mut listens, mut asks, mut one, mut two) = (0, 0, 0, 0);
        say!("sockets {} {} {}", sock_open(1, 1 | CLOSES, &mut listens), sock_open(1, 1, &mut asks), sock_open(1, 1 | 4, &mut one));
        say!("{:?} {:?}", closes(listens), closes(asks));
        say!("{} {} {}", sock_bind(listens, "\0s".as_ptr(), 2), sock_listen(listens, 4), sock_connect(asks, "\0s".as_ptr(), 2));
        say!("other flags {}, accept {}", sock_accept(listens, &mut one, 1), sock_accept(listens, &mut two, CLOSES));
        say!("{:?}, of one that doesn't listen {}", closes(two), sock_accept(asks, &mut one, 0));
    }
}

/// `path` with `args`, zeros between, and what is done before.
fn start(path: &str, args: &str, actions: &[[i32; 3]]) {
    let (mut child, mut status) = (0, 0);
    let errno = unsafe { posix_spawn(path.as_ptr(), path.len(), args.as_ptr(), args.len(), actions.as_ptr(), actions.len(), &mut child) };
    if errno == 0 {
        unsafe { waitpid(child, &mut status, 0) };
    }
    say!("start {path}: {errno}, {status}");
}
const OWN: &str = "/bin/process-calls";
/// What a started program has of the one that started it, `PWD` as it was given among that.
fn starts() {
    let (before, two) = (Cell::new(0u64), Cell::new([0i32; 2]));
    unsafe {
        mkdir("/tmp/there");
        proc_umask(0o27, before.at());
        sig_mask(2, 0x800, 0, before.at());
        sig_catch(0x200, 0, 0x4000, 0);
        dup2(1, 20, 0);
        dup2(1, 21, CLOSES);
        pipe(two.at(), CLOSES);
        say!("chdir: {}", chdir("/tmp"));
        start(OWN, "c\0child", &[]);
        let to = "there";
        start(OWN, "c\0child", &[[4, at(&to.as_bytes()[0]), 5]]);
        start("../bin/process-calls", "c\0child", &[[7, 0x200, 0], [8, 0x4000, 0]]);
        // It stays open where a program puts it itself
        start(OWN, "c\0child", &[[1, 21, 21], [1, 21, 20]]);
        let (none, file) = ("nowhere", "\0");
        start(OWN, "c\0child", &[[4, at(&none.as_bytes()[0]), 7]]);
        start(OWN, "c\0child", &[[4, at(&file.as_bytes()[0]), 1]]);
        start(OWN, "c\0child", &[[4, at(&none.as_bytes()[0]), 0]]);
        start(OWN, "c\0child", &[[4, NOWHERE, 9]]);
        here("still");
    }
}
fn child() {
    here("child in");
    let (mask, blocked) = (Cell::new(0u32), Cell::new(0u64));
    unsafe {
        proc_umask(-1, mask.at());
        sig_mask(0, 0, 0, blocked.at());
        say!("umask {:o}, blocked {:x}, 20 {:?}, 21 {:?}", mask.get(), blocked.get(), closes(20), closes(21));
        let (mut count, mut bytes) = (0, 0);
        environ_sizes_get(&mut count, &mut bytes);
        let (mut all, mut text) = ([core::ptr::null(); 8], [0u8; 512]);
        if count <= 8 && bytes <= 512 {
            environ_get(all.as_mut_ptr(), text.as_mut_ptr());
        }
        for variable in text[..bytes as usize].split(|b| *b == 0).filter(|v| v.starts_with(b"PWD=")) {
            say!("{}", core::str::from_utf8(variable).unwrap_or("?"));
        }
        let mut me = [0; 8];
        proc_ids(me.as_mut_ptr());
        proc_kill(me[0], 15);
    }
    say!("15 is ignored");
}

fn scripts() {
    for path in ["/bin/greet", "/pkg/greet", "/usr/bin/greet", "/bin/of-greet", "/bin/lost", "/bin/words", "/bin/none"] {
        start(path, "called\0with\0two words", &[]);
    }
    chdir("/mnt");
    for path in ["run", "/mnt/run", "no-right", "text", "empty", "folder", "returns", "s4", "s5", "missing", "bare"] {
        start(path, "called\0x", &[]);
    }
}

#[no_mangle]
pub extern "C" fn _start() {
    let (mut count, mut bytes, mut all, mut text) = (0, 0, [core::ptr::null(); 16], [0u8; 1024]);
    unsafe {
        args_sizes_get(&mut count, &mut bytes);
        if count > 16 || bytes > 1024 {
            proc_exit(120);
        }
        args_get(all.as_mut_ptr(), text.as_mut_ptr());
    }
    let mut args = text[..bytes as usize].split(|b| *b == 0).map(|arg| core::str::from_utf8(arg).unwrap_or("?")).take(count as usize);
    let _own = args.next();
    let what = args.next().unwrap_or("");
    match what {
        "directory" => directory(),
        "umask" => umask(),
        "signals" => signals(),
        "unblocked" => unblocked(),
        "flags" => flags(),
        "starts" => starts(),
        "child" => child(),
        "scripts" => scripts(),
        // As the interpreter of a script
        _ => {
            say!("told '{what}'");
            for arg in args {
                say!("told '{arg}'");
            }
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { proc_exit(121) }
}
