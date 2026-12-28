//! What a process has of its own beside its memory, and what `fork`, a start and `exec` keep of that: its directory, its umask, its signals, which descriptors close.
//! The same file runs on Linux and on the process kernel, and has to say the same there (`build.sh`). It has no C library here: the calls are the kernel's own.
//!
//! `process-state <path of this program>`, with the variable `PWD=/given`, in the directory `/`.
#![cfg_attr(target_arch = "wasm32", no_std, no_main)]

use core::fmt::Write;

#[cfg_attr(target_arch = "wasm32", path = "kernel.rs")]
#[cfg_attr(not(target_arch = "wasm32"), path = "linux.rs")]
mod sys;
use sys::{BLOCK, SET, UNBLOCK};

/// An errno by its name, as the numbers differ.
pub type Errno = &'static str;
pub enum Ended {
    Exit(i32),
    Signal(i32),
}
/// A short text that is put together.
pub struct Text([u8; 512], usize);
impl Text {
    fn new() -> Text {
        Text([0; 512], 0)
    }
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.0[..self.1]).unwrap_or("")
    }
    pub fn put(&mut self, s: &str) -> &mut Text {
        let end = self.1 + s.len();
        self.0[self.1..end].copy_from_slice(s.as_bytes());
        self.1 = end;
        self
    }
}
impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.put(s);
        Ok(())
    }
}

pub struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        sys::write(1, s.as_bytes());
        Ok(())
    }
}
macro_rules! say { ($($t:tt)*) => { { let _ = writeln!(Out, $($t)*); } } }

type Done = Result<(), Errno>;
fn said(done: Done) -> &'static str {
    match done {
        Ok(()) => "done",
        Err(errno) => errno,
    }
}

const HOME: &str = "/tmp/process-state";
const USR1: i32 = 10;
const USR2: i32 = 12;
const TERM: i32 = 15;
const fn bit(signal: i32) -> u64 {
    1 << (signal - 1)
}

fn here(what: &str) {
    let mut room = [0u8; 4096];
    match sys::directory_name(&mut room) {
        Ok(len) => say!("{what}: in {}", core::str::from_utf8(&room[..len]).unwrap_or("?")),
        Err(errno) => say!("{what}: in {errno}"),
    }
}
fn mode(path: &str) {
    match sys::mode(path) {
        Ok(mode) => say!("{path} has {mode:03o}"),
        Err(errno) => say!("{path}: {errno}"),
    }
}
fn opened(path: &str, create: bool) {
    match sys::open_file(path, create) {
        Ok(fd) => {
            sys::close(fd);
            say!("open {path}: done");
        }
        Err(errno) => say!("open {path}: {errno}"),
    }
}
fn file(path: &str, text: &str, mode: u32) {
    let fd = sys::open_file(path, true).unwrap_or(-1);
    sys::write(fd, text.as_bytes());
    sys::close(fd);
    say!("{path} written, {}", said(sys::set_mode(path, mode)));
}
fn ended(what: &str, how: Result<Ended, Errno>) {
    match how {
        Ok(Ended::Exit(code)) => say!("{what}: ended with {code}"),
        Ok(Ended::Signal(signal)) => say!("{what}: ended by signal {signal}"),
        Err(errno) => say!("{what}: {errno}"),
    }
}
/// `work` in a copy of this process, which then ends with 0.
fn copy(what: &str, work: impl FnOnce()) {
    match sys::copy_process() {
        0 => {
            work();
            sys::exit(0)
        }
        child => ended(what, sys::wait(child)),
    }
}
/// What a process can tell of itself.
fn itself(who: &str) {
    here(who);
    say!("{who}: umask {:03o}, blocks {:x}, PWD={}", sys::umask(None).unwrap_or(0), sys::mask(BLOCK, 0).unwrap_or(0), sys::variable("PWD").unwrap_or("none"));
    for fd in [20, 21] {
        match sys::closes(fd, None) {
            Ok(closes) => say!("{who}: {fd} is open{}", if closes { " and closes" } else { "" }),
            Err(errno) => say!("{who}: {fd} is {errno}"),
        }
    }
}

fn directory() {
    here("first");
    say!("a directory: {}", said(sys::make_directory(HOME)));
    say!("chdir: {}", said(sys::go_to(HOME)));
    here("then");
    say!("mkdir a: {}, chdir a: {}", said(sys::make_directory("a")), said(sys::go_to("a")));
    opened("f", true);
    mode("f");
    mode("../a");
    say!("umask was {:03o}, then {:03o}", sys::umask(Some(0o027)).unwrap_or(0), sys::umask(None).unwrap_or(0));
    say!("mkdir b: {}", said(sys::make_directory("b")));
    opened("g", true);
    mode("b");
    mode("g");
    mode("f");
    sys::umask(Some(0o022)).ok();

    // The nearest refused ones
    for to in ["f", "f/x", "nowhere", "", "nowhere/x"] {
        say!("chdir '{to}': {}", said(sys::go_to(to)));
    }
    opened("f/x", false);
    opened("f/x/y", true);
    opened("f/", false);
    opened("nowhere/x", true);
    let (f, home) = (sys::open_file("f", false).unwrap_or(-1), sys::directory(HOME).unwrap_or(-1));
    say!("fchdir to a file: {}, to none: {}", said(sys::fchdir(f)), said(sys::fchdir(99)));
    say!("too little room: {:?}", sys::directory_name(&mut [0; 4]));
    here("still");

    // The directory is that one, whatever it is called
    say!("rename: {}", said(sys::move_to("/tmp/process-state/a", "/tmp/process-state/c")));
    here("renamed");
    opened("f", false);
    copy("a copy that goes away", || {
        here("copy");
        say!("chdir b: {}", said(sys::go_to("b")));
        here("copy");
    });
    here("the first one");
    say!("chdir b: {}, rmdir: {}", said(sys::go_to("b")), said(sys::remove_directory("/tmp/process-state/c/b")));
    here("removed");
    opened("x", true);
    opened("x", false);
    say!("fchdir: {}", said(sys::fchdir(home)));
    here("back");
    sys::close(f);
    sys::close(home);
}

fn signals() {
    sys::catch(USR1);
    let me = sys::pid();
    sys::send(me, USR1);
    say!("caught: {}, then {}", sys::taken(), sys::taken());
    say!("block: before {:x}", sys::mask(BLOCK, bit(USR1) | bit(TERM)).unwrap_or(0));
    // What can't be blocked is left out
    say!("block 9 and 19: before {:x}", sys::mask(BLOCK, bit(9) | bit(19)).unwrap_or(0));
    say!("blocked are {:x}", sys::mask(BLOCK, 0).unwrap_or(0));
    say!("no such way: {:?}", sys::mask(9, 0));
    sys::send(me, USR1);
    say!("blocked: {}, waiting {:x}", sys::taken(), sys::waiting());
    copy("a copy", || {
        say!("the copy blocks {:x}, and has {} waiting", sys::mask(BLOCK, 0).unwrap_or(0), sys::taken());
        sys::mask(UNBLOCK, bit(USR1)).ok();
        say!("nor now: {}", sys::taken());
        sys::send(sys::pid(), TERM);
        say!("it goes on with TERM blocked");
        sys::mask(SET, 0).ok();
        say!("this is never said");
    });
    sys::mask(UNBLOCK, bit(USR1)).ok();
    say!("let through: {}", sys::taken());
    copy("one that ignores", || {
        sys::ignore(TERM);
        sys::send(sys::pid(), TERM);
        say!("still here");
        // What waits is gone once it is ignored
        sys::mask(BLOCK, bit(USR2)).ok();
        sys::send(sys::pid(), USR2);
        say!("waiting {:x}", sys::waiting());
        sys::ignore(USR2);
        say!("waiting {:x}", sys::waiting());
        sys::default(USR2);
        sys::mask(SET, 0).ok();
        say!("and still");
        sys::default(TERM);
        sys::send(sys::pid(), TERM);
        say!("this is never said");
    });
    sys::mask(SET, bit(USR2)).ok();
    sys::ignore(TERM);
}

fn starts(own: &str) {
    say!("20 and 21: {}, {}", said(sys::copy_to(1, 20, false)), said(sys::copy_to(1, 21, true)));
    itself("parent");
    let mut line = Text::new();
    let _ = write!(line, "#! {own} \t told  this much \t\nnobody reads this\n");
    file("run", line.text(), 0o755);
    say!("mkdir d: {}", said(sys::make_directory("d")));
    ended("run", sys::start("run", &["called", "one", "two words"], None));
    ended("run in d", sys::start("../run", &["called"], Some("d")));
    copy("exec", || say!("exec: {}", sys::exec("./run", &["called", "three"])));
    here("parent");

    // What Linux refuses before anything runs
    let mut bad = Text::new();
    let _ = write!(bad, "#!{own}\r\n");
    file("return", bad.text(), 0o755);
    file("none", "#!\n", 0o755);
    file("two", "#!", 0o755);
    file("blanks", "#! \t \n", 0o755);
    file("text", "echo hello\n", 0o755);
    file("empty", "", 0o755);
    file("no-right", line.text(), 0o644);
    file("missing", "#!/nowhere/at/all\n", 0o755);
    file("directory", "#!/tmp\n", 0o755);
    file("unusable", "#!no-right\n", 0o755);
    file("s1", "#!run by s1\n", 0o755);
    file("s2", "#!s1 by s2\n", 0o755);
    file("s3", "#!s2\n", 0o755);
    file("s4", "#!s3\n", 0o755);
    file("s5", "#!s4\n", 0o755);
    for path in ["return", "none", "two", "blanks", "text", "empty", "no-right", "missing", "directory", "unusable", "s4", "s5", "d", "run/x", "nowhere"] {
        ended(path, sys::start(path, &[path, "end"], None));
    }
    ended("in no directory", sys::start("run", &["run"], Some("nowhere")));
    ended("in a file", sys::start("run", &["run"], Some("text")));
}

fn told(args: &[&str], own: &str) {
    for arg in &args[1..] {
        say!("child: told '{}'", if *arg == own { "its own path" } else { arg });
    }
    itself("child");
    sys::send(sys::pid(), TERM);
    say!("child: TERM is ignored");
    sys::exit(args.len() as i32);
}

pub fn run(args: &[&str]) {
    match args {
        [own, second, ..] if second.starts_with("told") => told(args, own),
        [_, own] => {
            directory();
            signals();
            starts(own);
            say!("end");
        }
        _ => say!("process-state <its own path>"),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    sys::begin();
}
