//! `/proc`: which names there are, and the text of each file, written as Linux 7.0 writes it. The kernel says who runs and what each has, as the reader's PID space numbers them; what it
//! does not know is 0. A name that is not in here does not exist.
//!
//! A text costs its own length, and follows from its arguments alone: the order of lines, fields and entries is fixed.
use crate::Refused;
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;
use core::fmt::Write;

/// The files that are not about one process. A name with a slash lies in directories that are there for it alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobFile {
    CpuInfo,
    Filesystems,
    LoadAvg,
    MemInfo,
    Stat,
    Uptime,
    Version,
    FileMax,
    InotifyQueue,
    InotifyInstances,
    InotifyWatches,
    PipeMax,
    HostName,
    OsRelease,
    OsType,
    PidMax,
    BootId,
    SoMaxConn,
}
/// In the order of their names, so that those of one directory stand together.
pub const JOB_FILES: [(&str, JobFile); 18] = {
    use JobFile::*;
    [
        ("cpuinfo", CpuInfo),
        ("filesystems", Filesystems),
        ("loadavg", LoadAvg),
        ("meminfo", MemInfo),
        ("stat", Stat),
        ("sys/fs/file-max", FileMax),
        ("sys/fs/inotify/max_queued_events", InotifyQueue),
        ("sys/fs/inotify/max_user_instances", InotifyInstances),
        ("sys/fs/inotify/max_user_watches", InotifyWatches),
        ("sys/fs/pipe-max-size", PipeMax),
        ("sys/kernel/hostname", HostName),
        ("sys/kernel/osrelease", OsRelease),
        ("sys/kernel/ostype", OsType),
        ("sys/kernel/pid_max", PidMax),
        ("sys/kernel/random/boot_id", BootId),
        ("sys/net/core/somaxconn", SoMaxConn),
        ("uptime", Uptime),
        ("version", Version),
    ]
};

/// What a process or a thread has. The first ones are files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Of {
    Account,
    Cgroup,
    CmdLine,
    Comm,
    Environ,
    GidMap,
    Maps,
    MountInfo,
    Mounts,
    SetGroups,
    Smaps,
    Stat,
    Statm,
    Status,
    UidMap,
    /// Links from here on.
    Cwd,
    Exe,
    Root,
    /// The directories, the process's own first.
    Itself,
    Fd,
    FdInfo,
    Ns,
    Task,
}
const PARTS: [(&str, Of); 22] = [
    ("account", Of::Account),
    ("cgroup", Of::Cgroup),
    ("cmdline", Of::CmdLine),
    ("comm", Of::Comm),
    ("cwd", Of::Cwd),
    ("environ", Of::Environ),
    ("exe", Of::Exe),
    ("fd", Of::Fd),
    ("fdinfo", Of::FdInfo),
    ("gid_map", Of::GidMap),
    ("maps", Of::Maps),
    ("mountinfo", Of::MountInfo),
    ("mounts", Of::Mounts),
    ("ns", Of::Ns),
    ("root", Of::Root),
    ("setgroups", Of::SetGroups),
    ("smaps", Of::Smaps),
    ("stat", Of::Stat),
    ("statm", Of::Statm),
    ("status", Of::Status),
    ("task", Of::Task),
    ("uid_map", Of::UidMap),
];
/// `itself` for the process's own directory.
pub fn part_name(of: Of) -> &'static str {
    PARTS.iter().find(|(_, part)| *part == of).map_or("itself", |(name, _)| name)
}
/// The namespaces that a kernel here can have.
pub const NAMESPACES: [&str; 6] = ["ipc", "mnt", "net", "pid", "user", "uts"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    Link,
    File,
}

/// What a name is. `pid` is the number in the name; `thread` the one below `task`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Top,
    Myself,
    MyThread,
    /// `mounts`, which is one's own.
    MyMounts,
    /// A directory below `sys`, by how many bytes of which entry of `JOB_FILES` name it.
    Folder(usize, usize),
    Job(JobFile),
    Part { pid: u32, thread: Option<u32>, of: Of },
    /// One in `fd` or `fdinfo`.
    Descriptor { pid: u32, thread: Option<u32>, info: bool, fd: u32 },
    /// One of `NAMESPACES`.
    Namespace { pid: u32, thread: Option<u32>, n: usize },
}
impl Place {
    pub fn kind(self) -> Kind {
        match self {
            Place::Top | Place::Folder(..) => Kind::Directory,
            Place::Part { of, .. } if of as u32 >= Of::Itself as u32 => Kind::Directory,
            Place::Myself | Place::MyThread | Place::MyMounts | Place::Namespace { .. } | Place::Descriptor { info: false, .. } => Kind::Link,
            Place::Part { of: Of::Cwd | Of::Exe | Of::Root, .. } => Kind::Link,
            _ => Kind::File,
        }
    }
    /// Its permission bits. Those of a link in `fd` say how the file is open ([`Descriptor::mode`]).
    pub fn mode(self) -> u32 {
        match (self, self.kind()) {
            (Place::Part { of: Of::Fd, .. }, _) => 0o500,
            (Place::Part { of: Of::Environ, .. }, _) => 0o400,
            (Place::Part { of: Of::UidMap | Of::GidMap | Of::SetGroups, .. }, _) => 0o644,
            (_, Kind::Directory) => 0o555,
            (_, Kind::Link) => 0o777,
            (_, Kind::File) => 0o444,
        }
    }
    /// A number of its own.
    pub fn inode(self) -> u64 {
        let part = |pid: u32, thread: Option<u32>, of: u64, n: u64| u64::from(thread.unwrap_or(pid)) << 32 | u64::from(thread.is_some()) << 31 | of << 24 | n;
        match self {
            Place::Top => 1,
            Place::Myself => 2,
            Place::MyThread => 3,
            Place::MyMounts => 4,
            Place::Folder(n, len) => 1 << 16 | (n as u64) << 8 | len as u64,
            Place::Job(file) => 16 + file as u64,
            Place::Part { pid, thread, of } => part(pid, thread, of as u64, 0),
            Place::Descriptor { pid, thread, info, fd } => part(pid, thread, 32 + u64::from(info), u64::from(fd)),
            Place::Namespace { pid, thread, n } => part(pid, thread, 34, n as u64),
        }
    }
}

/// A number as a name has it: without zeros before it.
fn number(name: &str) -> Option<u32> {
    let is = !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) && (name.len() == 1 || !name.starts_with('0'));
    is.then(|| name.parse().ok()).flatten()
}

/// What `path` is, which is below `/proc` and normalized (empty for `/proc` itself), and what is left of it: more than nothing only behind a link, which the kernel follows then. Whether there is
/// such a process, thread or descriptor is the kernel's to say. Costs the path's length.
pub fn walk(path: &str) -> Result<(Place, &str), Refused> {
    let (first, rest) = path.split_once('/').unwrap_or((path, ""));
    match first {
        "" => return Ok((Place::Top, "")),
        "self" => return Ok((Place::Myself, rest)),
        "thread-self" => return Ok((Place::MyThread, rest)),
        "mounts" => return Ok((Place::MyMounts, rest)),
        _ => {}
    }
    if let Some(pid) = number(first).filter(|pid| *pid > 0) {
        return below(pid, None, rest);
    }
    for (n, (name, file)) in JOB_FILES.iter().enumerate() {
        if path == *name {
            return Ok((Place::Job(*file), ""));
        }
        if name.strip_prefix(path).is_some_and(|more| more.starts_with('/')) {
            return Ok((Place::Folder(n, path.len()), ""));
        }
        if path.strip_prefix(name).is_some_and(|more| more.starts_with('/')) {
            return Err(Refused::NotDirectory);
        }
    }
    Err(Refused::Missing)
}
fn below(pid: u32, thread: Option<u32>, path: &str) -> Result<(Place, &str), Refused> {
    let (first, rest) = path.split_once('/').unwrap_or((path, ""));
    if first.is_empty() {
        return Ok((Place::Part { pid, thread, of: Of::Itself }, ""));
    }
    let of = PARTS.iter().find(|(name, of)| *name == first && (thread.is_none() || *of != Of::Task)).ok_or(Refused::Missing)?.1;
    let place = Place::Part { pid, thread, of };
    if rest.is_empty() || place.kind() == Kind::Link {
        return Ok((place, rest));
    }
    if place.kind() == Kind::File {
        return Err(Refused::NotDirectory);
    }
    let (name, rest) = rest.split_once('/').unwrap_or((rest, ""));
    if of == Of::Task {
        return below(pid, Some(number(name).filter(|tid| *tid > 0).ok_or(Refused::Missing)?), rest);
    }
    let place = match of {
        Of::Ns => Place::Namespace { pid, thread, n: NAMESPACES.iter().position(|n| *n == name).ok_or(Refused::Missing)? },
        _ => Place::Descriptor { pid, thread, info: of == Of::FdInfo, fd: number(name).ok_or(Refused::Missing)? },
    };
    if rest.is_empty() || place.kind() == Kind::Link { Ok((place, rest)) } else { Err(Refused::NotDirectory) }
}

/// The names in a directory, in the order of a listing. `numbers`: the processes that the reader sees, in `/proc`; the threads, in `task`; the descriptors, in `fd` and `fdinfo`; in
/// the others nothing. They are listed by number, and pay for the listing.
pub fn names(place: Place, numbers: &[u32]) -> Vec<(Kind, Cow<'static, str>)> {
    let mut out: Vec<(Kind, Cow<'static, str>)> = Vec::new();
    let mut numbers = numbers.to_vec();
    numbers.sort_unstable();
    numbers.dedup();
    let mut kind = Kind::Directory;
    match place {
        Place::Top | Place::Folder(..) => {
            let above = if let Place::Folder(n, len) = place { &JOB_FILES[n].0[..=len] } else { "" };
            for name in JOB_FILES.iter().filter_map(|(name, _)| name.strip_prefix(above)) {
                let (name, kind) = name.split_once('/').map_or((name, Kind::File), |(name, _)| (name, Kind::Directory));
                if out.last().is_none_or(|(_, last)| last != name) {
                    out.push((kind, name.into()));
                }
            }
            if place == Place::Top {
                for name in ["mounts", "self", "thread-self"] {
                    out.insert(out.partition_point(|(_, other)| **other < *name), (Kind::Link, name.into()));
                }
            }
        }
        Place::Part { pid, thread, of: Of::Itself } => {
            out.extend(PARTS.iter().filter(|(_, of)| thread.is_none() || *of != Of::Task).map(|(name, of)| (Place::Part { pid, thread, of: *of }.kind(), (*name).into())));
        }
        Place::Part { of: Of::Ns, .. } => out.extend(NAMESPACES.map(|name| (Kind::Link, name.into()))),
        Place::Part { of: Of::Fd, .. } => kind = Kind::Link,
        Place::Part { of: Of::FdInfo, .. } => kind = Kind::File,
        _ => {}
    }
    out.extend(numbers.iter().map(|n| (kind, format!("{n}").into())));
    out
}

/// The job, as the reader is to see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Job<'a> {
    /// Nanoseconds since it began, on the clock that `clock_gettime(CLOCK_MONOTONIC)` counts on, and how many of them something ran.
    pub now: u64,
    pub busy: u64,
    /// The time when it began, in seconds since 1970.
    pub began: u64,
    /// Bytes: what the job may have, and what its programs have.
    pub memory: u64,
    pub used: u64,
    /// Processes that were ever made, the last number given out, how many can run now, and all threads.
    pub made: u64,
    pub last: u32,
    pub running: u32,
    pub threads: u32,
    /// What `uname` says.
    pub system: &'a str,
    pub host: &'a str,
    pub release: &'a str,
    pub version: &'a str,
    pub machine: &'a str,
    pub boot_id: [u8; 16],
    pub limits: Limits,
}
/// What the kernel holds to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub files: u64,
    pub pipe: u64,
    /// One more than the highest number.
    pub pid: u64,
    pub backlog: u64,
    pub inotify_queue: u64,
    pub inotify_instances: u64,
    pub inotify_watches: u64,
}

/// Hundredths of a second: what `sysconf(_SC_CLK_TCK)` has to say.
fn ticks(nanoseconds: u64) -> u64 {
    nanoseconds / 10_000_000
}

pub fn job_text(file: JobFile, job: &Job) -> String {
    let mut out = String::new();
    let limit = |n: u64| format!("{n}\n");
    match file {
        JobFile::CpuInfo => format!("processor\t: 0\nmodel name\t: {}\nphysical id\t: 0\nsiblings\t: 1\ncore id\t\t: 0\ncpu cores\t: 1\n\n", job.machine),
        JobFile::Filesystems => ["chronolog", "proc", "tmpfs"].map(|name| format!("nodev\t{name}\n")).concat(),
        // No device would agree on a mean over minutes of its own
        JobFile::LoadAvg => format!("0.00 0.00 0.00 {}/{} {}\n", job.running, job.threads, job.last),
        JobFile::MemInfo => {
            let (all, used) = (job.memory / 1024, (job.used.min(job.memory)).div_ceil(1024));
            let free = all - used.min(all);
            let known = |name| match name {
                "MemTotal" | "CommitLimit" => all,
                "MemFree" | "MemAvailable" => free,
                "AnonPages" | "Committed_AS" => used,
                _ => 0,
            };
            for name in [
                "MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "SwapCached", "Active", "Inactive", "Active(anon)", "Inactive(anon)", "Active(file)", "Inactive(file)",
                "Unevictable", "Mlocked", "SwapTotal", "SwapFree", "Dirty", "Writeback", "AnonPages", "Mapped", "Shmem", "KReclaimable", "Slab", "SReclaimable", "SUnreclaim", "KernelStack",
                "PageTables", "NFS_Unstable", "Bounce", "WritebackTmp", "CommitLimit", "Committed_AS", "VmallocTotal", "VmallocUsed", "VmallocChunk",
            ] {
                let _ = writeln!(out, "{:<16}{:8} kB", format!("{name}:"), known(name));
            }
            out
        }
        JobFile::Stat => {
            let busy = ticks(job.busy.min(job.now));
            let idle = ticks(job.now) - busy;
            let _ = writeln!(out, "cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\ncpu0 {busy} 0 0 {idle} 0 0 0 0 0 0\nintr 0\nctxt 0\nbtime {}", job.began);
            let _ = writeln!(out, "processes {}\nprocs_running {}\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0", job.made, job.running);
            out
        }
        JobFile::Uptime => {
            let (now, idle) = (ticks(job.now), ticks(job.now - job.busy.min(job.now)));
            format!("{}.{:02} {}.{:02}\n", now / 100, now % 100, idle / 100, idle % 100)
        }
        JobFile::Version => format!("{} version {} {}\n", job.system, job.release, job.version),
        JobFile::FileMax => limit(job.limits.files),
        JobFile::InotifyQueue => limit(job.limits.inotify_queue),
        JobFile::InotifyInstances => limit(job.limits.inotify_instances),
        JobFile::InotifyWatches => limit(job.limits.inotify_watches),
        JobFile::PipeMax => limit(job.limits.pipe),
        JobFile::HostName => format!("{}\n", job.host),
        JobFile::OsRelease => format!("{}\n", job.release),
        JobFile::OsType => format!("{}\n", job.system),
        JobFile::PidMax => limit(job.limits.pid),
        JobFile::BootId => {
            for (n, byte) in job.boot_id.iter().enumerate() {
                let _ = write!(out, "{}{byte:02x}", if matches!(n, 4 | 6 | 8 | 10) { "-" } else { "" });
            }
            out + "\n"
        }
        JobFile::SoMaxConn => limit(job.limits.backlog),
    }
}

/// A thread of a process, or the process where it is asked for as a whole (then its first thread). Numbers are the reader's; 0 for one that it does not see.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process<'a> {
    /// Its process, itself, its group and its session, each in the reader's PID space and then in those inside of that, down to its own: all four have the same length, at least 1.
    pub pids: Vec<u32>,
    pub tids: Vec<u32>,
    pub groups: Vec<u32>,
    pub sessions: Vec<u32>,
    pub parent: u32,
    /// `/dev/pts/N`, and the group in its foreground.
    pub terminal: Option<(u32, u32)>,
    pub state: State,
    pub threads: u32,
    /// Its first 15 bytes count.
    pub comm: &'a str,
    /// Bytes: its memory, the most it had, what of it is shared, and what it may have. A zombie has none.
    pub memory: u64,
    pub most: u64,
    pub shared: u64,
    pub limit: u64,
    pub page: u64,
    /// Nanoseconds that it ran, that the children ran which it waited for, and when it began, since the job did.
    pub ran: u64,
    pub children: u64,
    pub began: u64,
    /// Bit 0 is signal 1. Those pending for the thread alone, and for the process.
    pub own: u64,
    pub pending: u64,
    pub blocked: u64,
    pub ignored: u64,
    pub caught: u64,
    pub umask: u32,
    pub uid: u32,
    pub gid: u32,
    /// How many descriptors it can have.
    pub files: u32,
    /// What `wait` gives of a zombie.
    pub exit: u32,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Running,
    Waiting,
    Stopped,
    Zombie,
}

fn first(numbers: &[u32]) -> u32 {
    numbers.first().copied().unwrap_or(0)
}
/// `TASK_COMM_LEN` counts bytes, not letters.
fn comm<'a>(p: &Process<'a>) -> &'a [u8] {
    &p.comm.as_bytes()[..p.comm.len().min(15)]
}

pub fn comm_text(p: &Process) -> Vec<u8> {
    [comm(p), b"\n"].concat()
}

/// `stat`: 52 fields (proc_pid_stat(5)).
pub fn stat_text(p: &Process) -> Vec<u8> {
    let state = match p.state {
        State::Running => 'R',
        State::Waiting => 'S',
        State::Stopped => 'T',
        State::Zombie => 'Z',
    };
    let (tty, foreground) = p.terminal.map_or((0, -1), |(n, group)| (((136 + n / 256) << 8) | (n % 256), i64::from(group)));
    let low = |set: u64| set & 0x7fff_ffff;
    // Only the first thread's end is told to the parent
    let exit_signal = if p.tids == p.pids { 17 } else { -1 };
    let mut out = String::new();
    let _ = write!(out, ") {state} {} {} {} {tty} {foreground} 0 0 0 0 0 {} 0 {} 0 20 0 {} 0", p.parent, first(&p.groups), first(&p.sessions), ticks(p.ran), ticks(p.children), p.threads);
    let _ = write!(out, " {} {} {} {} 0 0 0 0 0", ticks(p.began), p.memory, p.memory / p.page.max(1), p.limit);
    let _ = write!(out, " {} {} {} {} 0 0 0 {exit_signal} 0 0 0 0 0 0 0 0 0 0 0 0 0 {}", low(p.own), low(p.blocked), low(p.ignored), low(p.caught), p.exit);
    out.push('\n');
    [format!("{} (", first(&p.tids)).as_bytes(), comm(p), out.as_bytes()].concat()
}

/// `statm`: 7 numbers of pages.
pub fn statm_text(p: &Process) -> String {
    let (all, shared) = (p.memory / p.page.max(1), p.shared / p.page.max(1));
    format!("{all} {all} {shared} 0 0 {} 0\n", all - shared.min(all))
}

pub fn status_text(p: &Process) -> Vec<u8> {
    let mut name = b"Name:\t".to_vec();
    for byte in comm(p) {
        match byte {
            b'\n' => name.extend(b"\\n"),
            b'\\' => name.extend(b"\\\\"),
            _ => name.push(*byte),
        }
    }
    let state = match p.state {
        State::Running => "R (running)",
        State::Waiting => "S (sleeping)",
        State::Stopped => "T (stopped)",
        State::Zombie => "Z (zombie)",
    };
    let mut out = String::new();
    // Those that ended have no files any more, and with them no umask
    if p.state != State::Zombie {
        let _ = write!(out, "\nUmask:\t{:#04o}", OctalLikeC(p.umask));
    }
    let (uid, gid) = (p.uid, p.gid);
    let _ = writeln!(out, "\nState:\t{state}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0", first(&p.pids), first(&p.tids), p.parent);
    let _ = writeln!(out, "Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nFDSize:\t{}\nGroups:\t{gid} ", p.files);
    for (name, numbers) in [("NStgid", &p.pids), ("NSpid", &p.tids), ("NSpgid", &p.groups), ("NSsid", &p.sessions)] {
        let _ = write!(out, "{name}:");
        numbers.iter().for_each(|n| {
            let _ = write!(out, "\t{n}");
        });
        out.push('\n');
    }
    out += "Kthread:\t0\n";
    if p.state != State::Zombie {
        let (all, shared) = (p.memory / 1024, p.shared / 1024);
        let (most, own) = ((p.most / 1024).max(all), all - shared.min(all));
        for (name, n) in [
            ("VmPeak", most), ("VmSize", all), ("VmLck", 0), ("VmPin", 0), ("VmHWM", most), ("VmRSS", all), ("RssAnon", own), ("RssFile", 0), ("RssShmem", shared), ("VmData", own),
            ("VmStk", 0), ("VmExe", 0), ("VmLib", 0), ("VmPTE", 0), ("VmSwap", 0),
        ] {
            let _ = writeln!(out, "{name}:\t{n:8} kB");
        }
    }
    let _ = writeln!(out, "Threads:\t{}\nSigQ:\t{}/64", p.threads, (p.own | p.pending).count_ones());
    for (name, set) in [("SigPnd", p.own), ("ShdPnd", p.pending), ("SigBlk", p.blocked), ("SigIgn", p.ignored), ("SigCgt", p.caught)] {
        let _ = writeln!(out, "{name}:\t{set:016x}");
    }
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let _ = writeln!(out, "{name}:\t{:016x}", 0);
    }
    out += "NoNewPrivs:\t0\nSeccomp:\t0\nCpus_allowed:\t1\nCpus_allowed_list:\t0\nvoluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n";
    name.extend_from_slice(out.as_bytes());
    name
}
/// C's `%#o` says that a number is octal by one zero, and Rust's by `0o`.
struct OctalLikeC(u32);
impl core::fmt::Octal for OctalLikeC {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let digits = if self.0 == 0 { String::from("0") } else { format!("0{:o}", self.0) };
        write!(f, "{digits:0>width$}", width = f.width().unwrap_or(0))
    }
}

/// `account`: whose writes the process sends (docs/WASI_PROCESSES.md, "Whose writes a step sends"), on a line. Empty where nobody is told apart, and of a zombie.
pub fn account_text(account: Option<&str>) -> String {
    account.map_or_else(String::new, |account| format!("{account}\n"))
}

/// `cmdline` and `environ`: each with a zero after it. A zombie has none.
pub fn list_text<'a>(all: impl IntoIterator<Item = &'a str>) -> String {
    all.into_iter().fold(String::new(), |out, one| out + one + "\0")
}

/// How a descriptor is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Descriptor {
    pub position: u64,
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub nonblock: bool,
    pub cloexec: bool,
    pub directory: bool,
    pub path_only: bool,
    /// Of the mount that it was opened by, as `mountinfo` numbers them.
    pub mount: u32,
    pub inode: u64,
}
impl Descriptor {
    /// The permission bits of its link in `fd`.
    pub fn mode(&self) -> u32 {
        0o100 | if self.read { 0o400 } else { 0 } | if self.write { 0o200 } else { 0 }
    }
}
/// `fdinfo/N`; `more` is what an eventfd, a signalfd or an epoll adds.
pub fn descriptor_text(d: &Descriptor, more: &str) -> String {
    let access = match (d.read, d.write) {
        (true, true) => 0o2,
        (false, true) => 0o1,
        _ => 0,
    };
    let bits = [(d.append, 0o2000), (d.nonblock, 0o4000), (d.directory, 0o200_000), (d.cloexec, 0o2_000_000), (d.path_only, 0o10_000_000)];
    let flags = bits.iter().filter(|(is, _)| *is).fold(access, |flags, (_, bit)| flags | bit);
    format!("pos:\t{}\nflags:\t0{flags:o}\nmnt_id:\t{}\nino:\t{}\n{more}", d.position, d.mount, d.inode)
}
pub fn counter_info(count: u64, semaphore: bool, id: u64) -> String {
    format!("eventfd-count: {count:16x}\neventfd-id: {id}\neventfd-semaphore: {}\n", semaphore as u8)
}
pub fn signals_info(set: u64) -> String {
    format!("sigmask:\t{set:016x}\n")
}

/// What a link in `fd` says of a description that no name leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nameless {
    Pipe(u64),
    Socket(u64),
    Counter,
    Signals,
    Epoll,
    Inotify,
}
pub fn nameless(what: Nameless) -> String {
    match what {
        Nameless::Pipe(inode) => format!("pipe:[{inode}]"),
        Nameless::Socket(inode) => format!("socket:[{inode}]"),
        Nameless::Counter => "anon_inode:[eventfd]".into(),
        Nameless::Signals => "anon_inode:[signalfd]".into(),
        Nameless::Epoll => "anon_inode:[eventpoll]".into(),
        Nameless::Inotify => "anon_inode:inotify".into(),
    }
}
/// `ns/mnt` and the like.
pub fn namespace(n: usize, inode: u64) -> String {
    format!("{}:[{inode}]", NAMESPACES[n])
}

/// A part of a process's memory that is a map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Map<'a> {
    pub start: u64,
    pub end: u64,
    pub write: bool,
    /// Others see what is written there. `holders`: how many processes have it, itself included.
    pub shared: bool,
    pub holders: u32,
    pub offset: u64,
    pub device: u32,
    pub inode: u64,
    /// Empty where no file is behind it.
    pub path: &'a str,
}

/// `maps` and `smaps` (`full`): a line for each map, and for what of the memory is in none. The maps come by address: refused where they don't, lie over one another or beyond the memory.
pub fn maps_text(memory: u64, page: u64, maps: &[Map], full: bool) -> Result<String, Refused> {
    let own = |start, end| Map { start, end, write: true, shared: false, holders: 1, offset: 0, device: 0, inode: 0, path: "" };
    let (mut all, mut at) = (Vec::new(), 0);
    for map in maps {
        if map.start < at || map.end <= map.start || map.end > memory {
            return Err(Refused::Invalid);
        }
        if map.start > at {
            all.push(own(at, map.start));
        }
        at = map.end;
        all.push(map.clone());
    }
    if at < memory {
        all.push(own(at, memory));
    }
    let mut out = String::new();
    for map in all {
        let mut line = format!("{:08x}-{:08x} r{}-{} {:08x} 00:{:02x} {} ", map.start, map.end, if map.write { 'w' } else { '-' }, if map.shared { 's' } else { 'p' }, map.offset, map.device, map.inode);
        if !map.path.is_empty() {
            // As wide as where an address has 8 bytes: programs were written for that
            line = format!("{line:<72} {}", map.path.replace('\n', "\\012"));
        }
        out += &line;
        out.push('\n');
        if full {
            let size = (map.end - map.start) / 1024;
            let holders = u64::from(map.holders.max(1));
            let known = |name| match name {
                "Size" | "Rss" | "Referenced" => size,
                "KernelPageSize" | "MMUPageSize" => page / 1024,
                "Pss" | "Pss_Dirty" => size / holders,
                "Shared_Dirty" if holders > 1 => size,
                "Private_Dirty" if holders == 1 => size,
                "Anonymous" if !map.shared && map.path.is_empty() => size,
                _ => 0,
            };
            for name in [
                "Size", "KernelPageSize", "MMUPageSize", "Rss", "Pss", "Pss_Dirty", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty", "Referenced", "Anonymous", "Swap", "SwapPss",
                "Locked",
            ] {
                let _ = writeln!(out, "{:<16}{:8} kB", format!("{name}:"), known(name));
            }
            let _ = writeln!(out, "VmFlags: rd {}{}mr mw ", if map.write { "wr " } else { "" }, if map.shared { "sh " } else { "" });
        }
    }
    Ok(out)
}

/// Something mounted, as the process's file view has it, in the order in which it was mounted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount<'a> {
    /// The name; the root's is `/`.
    pub at: &'a str,
    /// `chronolog`, `tmpfs` or `proc`.
    pub kind: &'a str,
    /// What of that file system is mounted there; `/` for all.
    pub root: &'a str,
    /// The second half of `st_dev`; the first is 0.
    pub device: u32,
    pub read_only: bool,
}
impl<'a> Mount<'a> {
    /// Of a row of a file view: a place in the job's files (device 1), `proc` (2), or in the private file system `tmpfsN` (N and 2). `stat` has to say the same devices.
    pub fn of(at: &'a str, place: &'a str, read_only: bool) -> Option<Mount<'a>> {
        let (kind, device, root) = match place.strip_prefix("tmpfs") {
            Some(private) => {
                let end = private.find('/').unwrap_or(private.len());
                ("tmpfs", private[..end].parse::<u32>().ok()?.checked_add(2)?, &private[end..])
            }
            None if place == "proc" => ("proc", 2, ""),
            None => ("chronolog", 1, place),
        };
        let whole = |path: &'a str| if path.is_empty() { "/" } else { path };
        Some(Mount { at: whole(at), kind, root: whole(root), device, read_only })
    }
}
/// A space, a tab, a line's end or a backslash would end a field.
fn escaped(text: &str) -> Cow<'_, str> {
    if !text.contains([' ', '\t', '\n', '\\']) {
        return text.into();
    }
    text.chars().fold(String::new(), |mut out, c| {
        match c {
            ' ' | '\t' | '\n' | '\\' => {
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            _ => out.push(c),
        }
        out
    }).into()
}
fn how(mount: &Mount) -> &'static str {
    if mount.read_only { "ro" } else { "rw" }
}
/// `mounts`.
pub fn mounts_text(mounts: &[Mount]) -> String {
    mounts.iter().map(|m| format!("{} {} {} {} 0 0\n", m.kind, escaped(m.at), m.kind, how(m))).collect()
}
/// `mountinfo`. A mount's number is its place in the list, from 1 on; the root lies in 0, which is not listed. Costs the mounts, and for each the directories that it is in.
pub fn mountinfo_text(mounts: &[Mount]) -> String {
    // The last mount so far at each name, by name
    let mut at: Vec<(&str, usize)> = Vec::new();
    let mut out = String::new();
    for (n, m) in mounts.iter().enumerate() {
        // The last one so far at the longest name that this one is at or below
        let mut name = m.at;
        let parent = loop {
            if let Ok(n) = at.binary_search_by(|(other, _)| (*other).cmp(name)) {
                break at[n].1;
            }
            match name.rfind('/') {
                Some(0) if name.len() > 1 => name = "/",
                Some(end) if end > 0 => name = &name[..end],
                _ => break 0,
            }
        };
        match at.binary_search_by(|(other, _)| (*other).cmp(m.at)) {
            Ok(place) => at[place].1 = n + 1,
            Err(place) => at.insert(place, (m.at, n + 1)),
        }
        let _ = writeln!(out, "{} {parent} 0:{} {} {} {} - {} {} rw", n + 1, m.device, escaped(m.root), escaped(m.at), how(m), m.kind, m.kind);
    }
    out
}

/// `uid_map` and `gid_map`: each line the first number inside, the first outside, and how many.
pub fn id_map_text(ranges: &[[u32; 3]]) -> String {
    ranges.iter().map(|[inside, outside, count]| format!("{inside:10} {outside:10} {count:10}\n")).collect()
}
pub fn setgroups_text(allowed: bool) -> &'static str {
    if allowed { "allow\n" } else { "deny\n" }
}
/// No controllers: nobody is to conclude a limit from this.
pub const CGROUP: &str = "0::/\n";
