#!/usr/bin/env bash
# Lets programs that read /proc read the one of examples/proc_tree.rs: psutil, procps, util-linux, Rust's procfs and Go's prometheus/procfs. Says what each makes of it, and what it lacks.
# Wants x86-64 or arm64 Linux with user namespaces, python3, cargo and the network. Usage, from the repository: rust/kernel-parts/linux/parse.sh
set -u
root=$(cd "$(dirname "$0")/../../.." && pwd); work=$(mktemp -d); trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
cd "$root" && node tools/protocol-cargo.ts run --release --locked --manifest-path rust/kernel-parts/Cargo.toml --example proc_tree -- "$work/proc" || exit 1
P=$work/proc; cd "$work"

echo '== psutil 7.2.2'
mkdir wheel site
python3 -m pip download -q --no-deps --only-binary :all: -d wheel psutil==7.2.2 2>/dev/null || curl -sSfL -o wheel/p.whl "$(curl -s https://pypi.org/pypi/psutil/7.2.2/json | python3 -c 'import json,platform,sys; print(next(u["url"] for u in json.load(sys.stdin)["urls"] if "manylinux" in u["filename"] and platform.machine() in u["filename"] and "abi3" in u["filename"]))')"
python3 -m zipfile -e wheel/*.whl site
cat >read.py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import psutil
psutil.PROCFS_PATH = sys.argv[2]
def ask(name, f, *args):
    try: print(' ', name, f(*args))
    except Exception as e: print('  LACKS', name, type(e).__name__, str(e)[:150])
print(' ', psutil.pids())
for name in ['virtual_memory', 'swap_memory', 'cpu_times', 'cpu_count', 'cpu_stats', 'boot_time', 'disk_partitions', 'net_connections', 'net_io_counters', 'disk_io_counters']: ask(name, getattr(psutil, name))
ask('cpu_count(logical=False)', lambda: psutil.cpu_count(logical=False))
for pid in 42, 44:
    p = psutil.Process.__new__(psutil.Process)
    p._init(pid, _ignore_nsp=True)
    for name in ['name', 'cmdline', 'exe', 'cwd', 'status', 'ppid', 'uids', 'gids', 'terminal', 'num_threads', 'threads', 'cpu_times', 'create_time', 'memory_info', 'memory_full_info', 'memory_maps', 'num_fds', 'open_files', 'environ', 'num_ctx_switches', 'cpu_affinity', 'cpu_num', 'io_counters', 'net_connections', 'nice', 'ionice']: ask(f'{pid}.{name}', getattr(p, name))
PY
python3 -I read.py "$work/site" "$P" 2>&1

echo "== $(ps --version), $(findmnt --version)"
mkdir real; cat >as42.sh <<'S'
# procps looks itself up: each of these is process 42, as in the tree
mount -t proc proc "$1/real" && mount --bind "$1/proc" /proc || exit 1
as() { echo 41 >"$W/real/sys/kernel/ns_last_pid"; TERM=dumb "$@" 2>&1; echo "$1: exit $?"; }
W=$1
as ps -e -o pid,ppid,pgid,sid,tty,stat,time,etimes,rss,vsz,nlwp,uid,comm,args; as ps aux; as ps -eLf; as uptime; as free; as top -b -n1; as findmnt --kernel; as pmap -x 42; as vmstat; as pgrep -a python; as fuser -v /mnt/log
S
unshare -Urmpf bash as42.sh "$work" 2>&1

echo '== procfs 0.18 (Rust)'
mkdir -p r/src; cat >r/Cargo.toml <<'T'
[package]
name = "r"
version = "0.0.0"
edition = "2021"
[dependencies]
procfs = { version = "=0.18.0", default-features = false }
procfs-core = { version = "=0.18.0", default-features = false }
[workspace]
T
cat >r/src/main.rs <<'R'
use procfs_core::{process::*, *};
use std::path::Path;
fn main() {
    let top = std::env::args().nth(1).unwrap();
    let f = |p: &str| Path::new(&top).join(p);
    let info = ExplicitSystemInfo { boot_time_secs: 1_766_000_000, ticks_per_second: 100, page_size: 65536, is_little_endian: true };
    macro_rules! show { ($n:expr, $e:expr) => { match $e { Ok(v) => println!("  {} {}", $n, format!("{v:?}").chars().take(420).collect::<String>()), Err(e) => println!("  LACKS {} {e:?}", $n) } } }
    show!("meminfo", Meminfo::from_file(f("meminfo")));
    show!("loadavg", LoadAverage::from_file(f("loadavg")));
    show!("uptime", Uptime::from_file(f("uptime")));
    show!("cpuinfo", CpuInfo::from_file(f("cpuinfo")));
    show!("stat", KernelStats::from_buf_read(std::io::BufReader::new(std::fs::File::open(f("stat")).unwrap()), &info));
    for pid in [1, 42, 44] {
        let f = |p: &str| f(&format!("{pid}/{p}"));
        show!("stat", Stat::from_file(f("stat")));
        show!("status", Status::from_file(f("status")));
        show!("statm", StatM::from_file(f("statm")));
        show!("maps", MemoryMaps::from_file(f("maps")));
        show!("smaps", MemoryMaps::from_file(f("smaps")));
        show!("mountinfo", MountInfos::from_file(f("mountinfo")).map(|m| m.into_iter().collect::<Vec<_>>()));
        show!("cgroup", ProcessCGroups::from_file(f("cgroup")));
        let p = procfs::process::Process::new_with_root(f("")).unwrap();
        show!("fds", p.fd().and_then(|all| all.collect::<Result<Vec<_>, _>>()));
        show!("namespaces", p.namespaces());
        show!("io", p.io());
        show!("limits", p.limits());
        show!("loginuid", p.loginuid());
    }
}
R
(cd r && cargo run -q --release -- "$P") 2>&1

echo '== prometheus/procfs 0.21.0 (Go)'
if command -v go >/dev/null || { curl -sSfL "https://dl.google.com/go/go1.26.0.linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz" | tar xz && export PATH=$work/go/bin:$PATH; }; then
  mkdir g; cat >g/main.go <<'G'
package main

import (
	"fmt"
	"os"

	"github.com/prometheus/procfs"
)

func show(name string, v any, err error) {
	if err != nil {
		fmt.Println("  LACKS", name, err)
		return
	}
	fmt.Printf("  %s %.420s\n", name, fmt.Sprintf("%+v", v))
}
func main() {
	fs, err := procfs.NewFS(os.Args[1])
	if err != nil {
		panic(err)
	}
	mem, err := fs.Meminfo()
	show("meminfo", *mem.MemTotalBytes, err)
	stat, err := fs.Stat()
	show("stat", stat, err)
	load, err := fs.LoadAvg()
	show("loadavg", *load, err)
	cpu, err := fs.CPUInfo()
	show("cpuinfo", cpu, err)
	for _, pid := range []int{1, 42, 44} {
		p, err := fs.Proc(pid)
		if err != nil {
			panic(err)
		}
		s, err := p.Stat()
		show("stat", s, err)
		t, err := p.NewStatus()
		show("status", t, err)
		m, err := p.ProcMaps()
		show("maps", len(m), err)
		r, err := p.ProcSMapsRollup()
		show("smaps_rollup", r, err)
		i, err := p.MountInfo()
		show("mountinfo", len(i), err)
		c, err := p.Cgroups()
		show("cgroup", c, err)
		f, err := p.FileDescriptorTargets()
		show("fd", f, err)
		d, err := p.FileDescriptorsInfo()
		show("fdinfo", len(d), err)
		n, err := p.Namespaces()
		show("ns", len(n), err)
		l, err := p.Limits()
		show("limits", l, err)
		o, err := p.IO()
		show("io", o, err)
		w, err := p.Wchan()
		show("wchan", w, err)
	}
}
G
  (cd g && export GOPATH=$work/gopath GOCACHE=$work/gocache GOFLAGS=-modcacherw && go mod init g >/dev/null 2>&1 && go get github.com/prometheus/procfs@v0.21.0 >/dev/null 2>&1; go run . "$P") 2>&1
fi
