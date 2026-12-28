//! What each part promises, on examples and on random plays. What Linux does is compared in linux.rs.
use chronolog_kernel_parts::epoll::{Due, Epolls, Target, ADD, DELETE, MODIFY};
use chronolog_kernel_parts::events::*;
use chronolog_kernel_parts::proc::*;
use chronolog_kernel_parts::ready::{Kind as Sort, Now, Rang, Side};
use chronolog_kernel_parts::signals::{self, Pending};
use chronolog_kernel_parts::{count, Refused};
use std::collections::{BTreeMap, BTreeSet};

fn on(description: u32) -> Option<Target> {
    Some(Target { description, waits: true })
}
fn data(due: &[Due]) -> Vec<u64> {
    due.iter().map(|d| d.data).collect()
}
/// Always readable.
fn filled(_: u32) -> Now {
    Side { filled: true, ..Side::new(Sort::Reader) }.now(Rang::default())
}
/// An epoll at description 1 with entries for the descriptions 10, 11 and so on.
fn watching(events: &[u32]) -> Epolls {
    let mut all = Epolls::default();
    all.open(1).unwrap();
    for (n, events) in events.iter().enumerate() {
        all.ctl(Some(1), ADD, n as u32 + 3, on(n as u32 + 10), *events, n as u64).unwrap();
    }
    all
}

#[test]
fn a_counter_counts() {
    assert_eq!(count::read(5, false, 8), Ok((5, 0)));
    assert_eq!(count::read(5, true, 8), Ok((1, 4)));
    assert_eq!(count::read(0, false, 8), Err(Refused::Again));
    assert_eq!(count::read(0, false, 7), Err(Refused::Invalid));
    assert_eq!(count::write(count::MOST - 1, &1u64.to_le_bytes()), Ok(count::MOST));
    assert_eq!(count::write(count::MOST, &0u64.to_le_bytes()), Ok(count::MOST));
    assert_eq!(count::write(count::MOST, &1u64.to_le_bytes()), Err(Refused::Again));
    assert_eq!(count::write(0, &u64::MAX.to_le_bytes()), Err(Refused::Invalid));
    assert_eq!((count::ready(0), count::ready(1), count::ready(count::MOST)), (OUT, IN | OUT, IN));
    for bytes in [&[0; 8][..], &[255; 8], &[1; 7]] {
        assert_eq!(count::from_bytes(bytes), Err(Refused::Invalid));
    }
    assert_eq!(count::from_bytes(&count::bytes(7).unwrap()), Ok(7));
}

#[test]
fn a_signalfd_takes_its_own_signals_faults_first() {
    let pending = [15, 10, 11, 9].map(|signal| Pending { signal, ..Default::default() });
    let set = signals::set(u32::MAX, 0);
    assert_eq!(signals::read(set, &pending, 1000), Ok(vec![2, 1, 0]));
    assert_eq!(signals::read(set, &pending, 255), Ok(vec![2]));
    assert_eq!(signals::read(set, &pending, 127), Err(Refused::Invalid));
    assert_eq!(signals::read(1, &pending, 128), Err(Refused::Again));
    assert_eq!(signals::ready(signals::set(1 << 8, 0), &pending), 0, "KILL is in no set");
}

#[test]
fn a_wait_goes_on_behind_the_last_one_reported() {
    let mut all = watching(&[IN; 4]);
    assert_eq!(data(&all.wait(1, 3, &filled)), [0, 1, 2]);
    assert_eq!(data(&all.wait(1, 3, &filled)), [3, 0, 1]);
    // The place stays where it is when that entry goes
    all.ctl(Some(1), DELETE, 4, on(11), 0, 0).unwrap();
    let mut read = Epolls::read(&all.text()).unwrap();
    assert_eq!(data(&all.wait(1, 9, &filled)), [2, 3, 0]);
    assert_eq!(data(&read.wait(1, 9, &filled)), [2, 3, 0]);
}

#[test]
fn a_change_is_reported_once_and_a_oneshot_until_it_is_set_again() {
    let mut all = watching(&[IN | EDGE, IN | ONESHOT]);
    let mut rang = Rang::default();
    let now = |rang| move |_| Side { filled: true, ..Side::new(Sort::Reader) }.now(rang);
    assert_eq!(data(&all.wait(1, 9, &now(rang))), [0, 1]);
    assert_eq!(data(&all.wait(1, 9, &now(rang))), []);
    rang.came = all.ring();
    assert_eq!(data(&all.wait(1, 9, &now(rang))), [0]);
    all.ctl(Some(1), MODIFY, 4, on(11), IN | ONESHOT, 7).unwrap();
    assert_eq!(data(&all.wait(1, 9, &now(rang))), [7]);
}

#[test]
fn epolls_are_five_deep_and_in_no_circle() {
    let mut all = Epolls::default();
    (1..=6).for_each(|id| all.open(id).unwrap());
    for id in 1..5 {
        all.ctl(Some(id), ADD, 9, on(id + 1), IN, 0).unwrap();
    }
    assert_eq!(all.ctl(Some(5), ADD, 9, on(6), IN, 0), Err(Refused::Loop));
    assert_eq!(all.ctl(Some(6), ADD, 9, on(1), IN, 0), Err(Refused::Loop));
    assert_eq!(all.ctl(Some(3), ADD, 9, on(1), IN, 0), Err(Refused::Loop));
    assert_eq!(all.ctl(Some(3), ADD, 9, on(3), IN, 0), Err(Refused::Invalid));
    assert_eq!(all.nesting(3, 4), 1 + 2);
    all.ctl(Some(5), ADD, 9, on(10), IN, 0).unwrap();
    assert_eq!(all.looked(1), (vec![10], 5));
    assert_eq!(all.ready(1, &filled).ready, IN | RDNORM);
    all.gone(3);
    assert_eq!(all.looked(1), (vec![], 1));
    assert_eq!(all.ready(1, &filled).ready, 0);
}

#[test]
fn numbers_stand_still_while_no_epoll_is_open() {
    let mut all = Epolls::default();
    assert_eq!((all.ring(), all.text().as_str()), (0, "0\n"));
    all.open(1).unwrap();
    assert_eq!(all.ring(), 2);
    all.gone(1);
    assert_eq!((all.ring(), all.text().as_str()), (0, "2\n"));
}

#[test]
fn a_text_that_no_epolls_have_is_refused() {
    let entry = |line: &str| format!("9\ne 1 0 0\n{line}\n");
    assert!(Epolls::read(&entry("3 10 19 0 0 2")).is_some());
    for (text, why) in [
        (entry("3 10 1 0 0 2"), "without ERR and HUP"),
        (entry("3 10 19 0 0 10"), "added later than now"),
        (entry("3 10 19 0 5 2"), "a level that remembers"),
        (entry("3 10 20000019 0 0 2"), "WAKEUP"),
        (entry("3 1 19 0 0 2"), "in itself"),
        (entry("+3 10 19 0 0 2"), "another form"),
        (entry("3 10 19 0 0 2\n3 10 19 0 0 3"), "twice"),
        ("9\ne 1 0 1\n".into(), "behind an entry that isn't there"),
        ("9\ne 2 0 0\ne 1 0 0\n".into(), "out of order"),
        (format!("{}\n", u64::MAX), "a clock that can't go on"),
        ("9".into(), "without an end"),
    ] {
        assert!(Epolls::read(&text).is_none(), "{why}");
    }
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % u64::from(n)) as u32
    }
}

/// Of any play: a level is reported as long as it lasts, a change once; what was read back goes on alike; and a text with a byte changed is refused, or is the text of what was read.
#[test]
fn random_plays_keep_the_rules() {
    for seed in 1..400u64 {
        let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut all = Epolls::default();
        (1..=3).for_each(|id| all.open(id).unwrap());
        let mut pipes: BTreeMap<u32, (bool, Rang)> = (10..16).map(|d| (d, (false, Rang::default()))).collect();
        // By epoll, descriptor and description: how it is reported (None once it was, if that is all), and whether it has heard of the last write
        let mut entries: BTreeMap<(u32, u32, u32), (Option<u32>, bool)> = BTreeMap::new();
        for _ in 0..120 {
            let (id, d) = (1 + r.below(3), 10 + r.below(6));
            match r.below(6) {
                0 | 1 => {
                    let how = [0, EDGE, ONESHOT, EDGE | ONESHOT][r.below(4) as usize];
                    let (op, fd) = (1 + r.below(3), 3 + r.below(2));
                    let had = entries.contains_key(&(id, fd, d));
                    let said = all.ctl(Some(id), op, fd, on(d), IN | how, u64::from(fd) << 32 | u64::from(d));
                    assert_eq!(said, match (op, had) { (ADD, true) => Err(Refused::Exists), (DELETE | MODIFY, false) => Err(Refused::Missing), _ => Ok(()) });
                    match (op, said) {
                        (DELETE, Ok(())) => drop(entries.remove(&(id, fd, d))),
                        (_, Ok(())) => drop(entries.insert((id, fd, d), (Some(how), false))),
                        _ => {}
                    }
                }
                2 => {
                    let now = all.ring();
                    pipes.insert(d, (true, Rang { came: now, ..pipes[&d].1 }));
                    entries.iter_mut().filter(|((_, _, of), _)| *of == d).for_each(|(_, entry)| entry.1 = false);
                }
                3 => pipes.get_mut(&d).unwrap().0 = false,
                4 if r.below(5) == 0 => {
                    let had = entries.len();
                    entries.retain(|(_, _, of), _| *of != d);
                    assert_eq!(all.gone(d), had - entries.len());
                    pipes.insert(d, (false, Rang::default()));
                }
                _ => {
                    let ask = |d: u32| Side { filled: pipes[&d].0, ..Side::new(Sort::Reader) }.now(pipes[&d].1);
                    let mut read = Epolls::read(&all.text()).unwrap();
                    let is_due = |((_, _, d), (how, heard)): (&(u32, u32, u32), &(Option<u32>, bool))| pipes[d].0 && how.is_some_and(|how| how & EDGE == 0 || !heard);
                    let expected: BTreeSet<_> = entries.range((id, 0, 0)..(id + 1, 0, 0)).filter(|entry| is_due(*entry)).map(|((_, fd, d), _)| (*fd, *d)).collect();
                    assert_eq!(all.due(id, &ask).iter().map(|one| (one.fd, one.description)).collect::<BTreeSet<_>>(), expected, "seed {seed}");
                    let max = 1 + r.below(4) as usize;
                    let due = all.wait(id, max, &ask);
                    assert_eq!(due.len(), max.min(expected.len()));
                    assert_eq!(due, read.wait(id, max, &ask), "seed {seed}");
                    assert_eq!(all.text(), read.text());
                    for one in &due {
                        let entry = entries.get_mut(&(id, one.fd, one.description)).unwrap();
                        assert_eq!((one.events, one.data), (IN, u64::from(one.fd) << 32 | u64::from(one.description)));
                        *entry = (entry.0.filter(|how| how & ONESHOT == 0), true);
                    }
                }
            }
            let mut text = all.text().into_bytes();
            let at = r.below(text.len() as u32) as usize;
            text[at] = b"0123456789abcdef e\n+-"[r.below(21) as usize];
            let text = String::from_utf8(text).unwrap();
            if let Some(read) = Epolls::read(&text) {
                assert_eq!(read.text(), text);
            }
        }
    }
}

#[test]
fn only_one_exclusive_waiter_hears_of_a_write_and_all_of_a_close() {
    let mut all = Epolls::default();
    for id in 1..=4 {
        all.open(id).unwrap();
        all.ctl(Some(id), ADD, 3, on(10), if id == 1 { IN } else { IN | EXCLUSIVE }, 0).unwrap();
    }
    let waits = |id| id != 2;
    assert_eq!(all.woken(10, IN, &waits), (vec![1, 3], 4));
    assert_eq!(all.woken(10, OUT, &waits), (vec![], 4));
    assert_eq!(all.woken(10, 0, &waits), (vec![1, 3, 4], 4));
}

#[test]
fn every_name_that_is_listed_is_there() {
    fn look(path: &str, seen: &mut Vec<u64>) {
        let (place, rest) = walk(path).unwrap();
        assert_eq!(rest, "");
        seen.push(place.inode());
        if place.kind() != Kind::Directory {
            assert!(matches!(walk(&format!("{path}/x")), Err(Refused::NotDirectory) | Ok((_, "x"))), "{path}");
            return;
        }
        assert_eq!(walk(format!("{path}/none").trim_start_matches('/')), Err(Refused::Missing), "{path}");
        let numbers = match place {
            Place::Top => vec![7, 12],
            Place::Part { of: Of::Fd | Of::FdInfo, .. } => vec![0, 1, 1023],
            Place::Part { pid, of: Of::Task, .. } => vec![pid, pid + 1],
            _ => vec![],
        };
        let names = names(place, &numbers);
        assert!(!names.is_empty());
        for (kind, name) in names {
            let path = format!("{path}/{name}");
            let path = path.trim_start_matches('/');
            assert_eq!(walk(path).unwrap().0.kind(), kind, "{path}");
            look(path, seen);
        }
    }
    let mut seen = Vec::new();
    look("", &mut seen);
    let count = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), count, "each has an inode of its own");
    for path in ["07", "0", "-1", "+7", "7/fd/01", "7/task/7/task", "net", "net/tcp", "7/net", "sys/user", "sysrq-trigger", "7/limits", "99999999999"] {
        assert_eq!(walk(path), Err(Refused::Missing), "{path}");
    }
    assert_eq!(walk("self/fd/3/x"), Ok((Place::Myself, "fd/3/x")));
    assert_eq!(walk("7/cwd/a/b").unwrap().1, "a/b");
}

fn process() -> Process<'static> {
    Process {
        pids: vec![42, 7], tids: vec![42, 7], groups: vec![42, 7], sessions: vec![1, 0], parent: 1, terminal: Some((3, 42)), state: State::Waiting, threads: 2, comm: "a) R \\ \n with more letters",
        memory: 1 << 20, most: 3 << 20, shared: 1 << 16, limit: 1 << 32, page: 1 << 16, ran: 1_239_999_999, children: 20_000_000, began: 5_000_000_000, own: 0, pending: 1 << 14, blocked: 1 << 33 | 1,
        ignored: 1 << 12, caught: 1 << 16, umask: 0o22, uid: 1000, gid: 100, files: 1024, exit: 0,
    }
}
#[test]
fn a_process_in_its_texts() {
    assert_eq!(
        String::from_utf8(stat_text(&process())).unwrap(),
        "42 (a) R \\ \n with m) S 1 42 1 34819 42 0 0 0 0 0 123 0 2 0 20 0 2 0 500 1048576 16 4294967296 0 0 0 0 0 0 1 4096 65536 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    );
    assert_eq!(statm_text(&process()), "16 16 1 0 0 15 0\n");
    let status = String::from_utf8(status_text(&process())).unwrap();
    for line in ["Name:\ta) R \\\\ \\n with m", "Umask:\t0022", "NStgid:\t42\t7", "NSsid:\t1\t0", "VmPeak:\t    3072 kB", "VmRSS:\t    1024 kB", "ShdPnd:\t0000000000004000", "SigBlk:\t0000000200000001"] {
        assert!(status.lines().any(|l| l == line), "{line}\n{status}");
    }
    let dead = Process { state: State::Zombie, memory: 0, most: 0, shared: 0, ..process() };
    let status = String::from_utf8(status_text(&dead)).unwrap();
    assert!(!status.contains("Vm") && !status.contains("Umask") && status.contains("State:\tZ (zombie)\n"));
    // The number of a letter's bytes, not of letters
    assert_eq!(comm_text(&Process { comm: "ääääääää", ..process() }).len(), 16);
}

#[test]
fn a_map_takes_its_part_out_of_the_memory() {
    let map = |start, end| Map { start, end, write: true, shared: true, holders: 2, offset: 0, device: 1, inode: 9, path: "/a\nb" };
    let maps = [map(0x10000, 0x20000), map(0x30000, 0x40000)];
    assert_eq!(
        maps_text(0x50000, 0x10000, &maps, false).unwrap(),
        "00000000-00010000 rw-p 00000000 00:00 0 \n00010000-00020000 rw-s 00000000 00:01 9                                  /a\\012b\n\
         00020000-00030000 rw-p 00000000 00:00 0 \n00030000-00040000 rw-s 00000000 00:01 9                                  /a\\012b\n00040000-00050000 rw-p 00000000 00:00 0 \n"
    );
    assert_eq!(maps_text(0x50000, 0x10000, &[map(0, 0x20000), map(0x10000, 0x30000)], false), Err(Refused::Invalid));
    assert_eq!(maps_text(0x50000, 0x10000, &[map(0x30000, 0x40000), map(0, 0x10000)], false), Err(Refused::Invalid));
    assert_eq!(maps_text(0x10000, 0x10000, &[map(0, 0x20000)], false), Err(Refused::Invalid));
    assert!(maps_text(0x50000, 0x10000, &maps, true).unwrap().contains("Pss:                  32 kB\n"));
}

#[test]
fn mounts_lie_in_one_another() {
    let mounts: Vec<Mount> = [("", "tmpfs1", false), ("/w", "/mnt/w x", false), ("/w/a", "tmpfs2/k", true), ("/w", "", true), ("/w/b", "/z", false), ("/proc", "proc", false)]
        .iter().map(|(at, place, ro)| Mount::of(at, place, *ro).unwrap()).collect();
    assert_eq!(
        mountinfo_text(&mounts),
        "1 0 0:3 / / rw - tmpfs tmpfs rw\n2 1 0:1 /mnt/w\\040x /w rw - chronolog chronolog rw\n3 2 0:4 /k /w/a ro - tmpfs tmpfs rw\n4 2 0:1 / /w ro - chronolog chronolog rw\n\
         5 4 0:1 /z /w/b rw - chronolog chronolog rw\n6 1 0:2 / /proc rw - proc proc rw\n"
    );
    assert_eq!(mounts_text(&mounts[1..3]), "chronolog /w chronolog rw 0 0\ntmpfs /w/a tmpfs ro 0 0\n");
}

#[test]
fn the_job_in_its_texts() {
    let job = Job { now: 12_345_000_000, busy: 2_000_000_000, began: 1_700_000_000, memory: 4 << 30, used: 1 << 20, made: 9, last: 8, running: 1, threads: 3, boot_id: [0xab; 16], ..Default::default() };
    assert_eq!(job_text(JobFile::Uptime, &job), "12.34 10.34\n");
    assert_eq!(job_text(JobFile::LoadAvg, &job), "0.00 0.00 0.00 1/3 8\n");
    assert_eq!(job_text(JobFile::BootId, &job), "abababab-abab-abab-abab-abababababab\n");
    assert!(job_text(JobFile::Stat, &job).starts_with("cpu  200 0 0 1034 0 0 0 0 0 0\ncpu0 200 "));
    assert!(job_text(JobFile::MemInfo, &job).starts_with("MemTotal:        4194304 kB\nMemFree:         4193280 kB\n"));
}
