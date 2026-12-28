//! Writes the `/proc` of a small job into a folder, for programs that read `/proc` elsewhere: `cargo run --example proc_tree -- <folder>`.
//! Process 42 reads. `linux/parse.sh` lets psutil, procps, Rust's `procfs` and Go's `prometheus/procfs` read it.
use chronolog_kernel_parts::proc::*;
use std::{env, fs, os::unix::fs::symlink, path::Path};

fn main() {
    let top = env::args().nth(1).expect("a folder");
    let job = Job {
        now: 90_120_000_000, busy: 30_000_000_000, began: 1_766_000_000, memory: 4 << 30, used: 5 << 20, made: 44, last: 44, running: 1, threads: 4,
        system: "Linux", host: "chronolog-wasm", release: "1.0.0", version: "Chronolog OS", machine: "wasm32", boot_id: *b"0123456789abcdef",
        limits: Limits { files: 8192, pipe: 65536, pid: 32768, backlog: 128, inotify_queue: 16384, inotify_instances: 128, inotify_watches: 8192 },
    };
    let one = |pid: u32, parent: u32, state, comm, threads, memory| Process {
        pids: vec![pid], tids: vec![pid], groups: vec![pid], sessions: vec![1], parent, terminal: Some((0, 42)), state, threads, comm,
        memory, most: memory, shared: memory / 64, limit: 4 << 30, page: 65536, ran: 2_500_000_000, children: 100_000_000, began: 10_000_000_000, own: 0, pending: 0, blocked: 0, ignored: 1 << 12,
        caught: 1 << 1, umask: 0o22, uid: 1000, gid: 1000, files: 1024, exit: if state == State::Zombie { 256 } else { 0 },
    };
    let processes = [
        one(1, 0, State::Waiting, "sh", 1, 1 << 20),
        one(42, 1, State::Running, "python3 (x) y", 2, 4 << 20),
        one(44, 42, State::Zombie, "true", 1, 0),
    ];
    let mounts: Vec<Mount> = [("/", "/", false), ("/tmp", "tmpfs1", false), ("/in put", "/mnt/a", true), ("/proc", "proc", false)].iter().map(|(at, place, ro)| Mount::of(at, place, *ro).unwrap()).collect();
    let maps = [Map { start: 0x10_0000, end: 0x11_0000, write: true, shared: true, holders: 2, offset: 0, device: 1, inode: 77, path: "/mnt/shared file" }];
    let fds = [(0, "/dev/pts/0".to_string()), (1, "/dev/pts/0".into()), (3, nameless(Nameless::Pipe(9))), (4, nameless(Nameless::Counter)), (5, "/mnt/log".into())];
    write(Path::new(&top), "", &|path, place| {
        let text = |text: String| text.into_bytes();
        match place {
            Place::Job(file) => text(job_text(file, &job)),
            Place::Myself => text("42".into()),
            Place::MyThread => text("42/task/42".into()),
            Place::Namespace { n, .. } => text(namespace(n, 4_026_531_835 + n as u64)),
            Place::Descriptor { info: false, fd, .. } => text(fds.iter().find(|(n, _)| *n == fd).unwrap().1.clone()),
            Place::Descriptor { fd, .. } => {
                let more = if fd == 4 { counter_info(3, false, 1) } else { String::new() };
                text(descriptor_text(&Descriptor { position: u64::from(fd) * 10, read: true, write: fd != 3, append: fd == 5, mount: 1, inode: 5, ..Default::default() }, &more))
            }
            Place::Part { pid, thread, of } => {
                let p = processes.iter().find(|p| p.pids[0] == pid).unwrap();
                let p = &Process { tids: vec![thread.unwrap_or(pid)], ..p.clone() };
                let alive = p.state != State::Zombie;
                match of {
                    Of::Account => text(account_text(alive.then_some("someone"))),
                    Of::Stat => stat_text(p),
                    Of::Statm => text(statm_text(p)),
                    Of::Status => status_text(p),
                    Of::Comm => comm_text(p),
                    Of::CmdLine => text(list_text(["python3", "-c", "a b"].into_iter().filter(|_| alive))),
                    Of::Environ => text(list_text(["PATH=/bin", "A="].into_iter().filter(|_| alive))),
                    Of::Maps | Of::Smaps => text(maps_text(p.memory, p.page, if pid == 42 { &maps } else { &[] }, of == Of::Smaps).unwrap()),
                    Of::Mounts => text(mounts_text(&mounts)),
                    Of::MountInfo => text(mountinfo_text(&mounts)),
                    Of::UidMap | Of::GidMap => text(id_map_text(&[[0, 0, u32::MAX]])),
                    Of::SetGroups => text(setgroups_text(true).into()),
                    Of::Cgroup => text(CGROUP.into()),
                    // Nothing leads anywhere from one that ended
                    Of::Cwd | Of::Root | Of::Exe if !alive => vec![],
                    Of::Cwd | Of::Root => text("/".into()),
                    Of::Exe => text("/usr/bin/python3".into()),
                    _ => panic!("{path}"),
                }
            }
            _ => panic!("{path}"),
        }
    }, &|place| match place {
        Place::Top => vec![1, 42, 44],
        Place::Part { pid: 42, of: Of::Task, .. } => vec![42, 43],
        Place::Part { pid, of: Of::Task, .. } => vec![pid],
        Place::Part { pid: 42, of: Of::Fd | Of::FdInfo, .. } => fds.iter().map(|(n, _)| *n).collect(),
        _ => vec![],
    });
}

fn write(top: &Path, path: &str, text: &dyn Fn(&str, Place) -> Vec<u8>, numbers: &dyn Fn(Place) -> Vec<u32>) {
    let (place, _) = walk(path).unwrap();
    let at = top.join(path);
    match place.kind() {
        Kind::File => fs::write(at, text(path, place)).unwrap(),
        Kind::Link => match String::from_utf8(text(path, place)).unwrap() {
            to if to.is_empty() => {}
            to => symlink(to, at).unwrap(),
        },
        Kind::Directory => {
            fs::create_dir_all(at).unwrap();
            for (_, name) in names(place, &numbers(place)) {
                write(top, format!("{path}/{name}").trim_start_matches('/'), text, numbers);
            }
        }
    }
}
