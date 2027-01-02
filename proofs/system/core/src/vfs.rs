//! The `wasi-proc-v3` file namespace (`DemandVfs` in `packages/materializer/src/wasi-proc-v3.ts`)
//! over a witnessed drive.
//!
//! `/mnt` is the committed drive plus an in-run overlay, `/tmp` lives only for the run, `/dev`
//! holds the per-invocation devices, and `/pkg` the packages (`packages`). The committed
//! drive is not trusted: the prover supplies the entries, listings and page-file nodes the run
//! looks at, and every lookup is recorded in the read set exactly as the runtime records it. The
//! journal commits that read set; a replica checks it against its own drive (prolly lookups, no
//! Wasm). File contents are opened inside the guest: every node that the run looks at is hashed, so
//! content is bound by the `pageRoot` the recorded entry names (`content`).

use crate::cas::hex;
use crate::content::{Content, Nodes, Stored};
use crate::host::Stop;
use crate::json::{js_cmp, Json};
use crate::log::Log;
use crate::log_files::{self, Found};
use crate::meter::{Reader, Rejected};
use crate::packages::{Packages, Seen};
use crate::staging::{command, time_command, Deleted, Phase, Sealed, Written};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest;

pub const ERRNO_SUCCESS: u32 = 0;
pub const ERRNO_ACCES: u32 = 2;
pub const ERRNO_EXIST: u32 = 20;
pub const ERRNO_INVAL: u32 = 28;
pub const ERRNO_ISDIR: u32 = 31;
pub const ERRNO_LOOP: u32 = 32;
pub const ERRNO_NAMETOOLONG: u32 = 37;
pub const ERRNO_NOENT: u32 = 44;
pub const ERRNO_NOSYS: u32 = 52;
pub const ERRNO_NOTDIR: u32 = 54;
pub const ERRNO_NOTEMPTY: u32 = 55;
pub const ERRNO_ROFS: u32 = 69;
pub const ERRNO_XDEV: u32 = 75;

/// The largest file that a run changes and a proof shows: a larger one is recorded by its pages.
pub const PROVEN_FILE_BYTES: u64 = 16 << 20;

/// The devices, each with its inode (`DEVICE_INODES`).
pub const DEVICES: [(&str, i64); 9] = [
    ("chronolog", 27),
    ("full", 21),
    ("null", 22),
    ("random", 28),
    ("stderr", 23),
    ("stdin", 24),
    ("stdout", 25),
    ("urandom", 29),
    ("zero", 26),
];

/// Those that only a job with signals has (`devicesIn`). None can be opened in a run that is proved, but for the directory.
const JOB_DEVICES: [(&str, i64); 3] = [("http", 33), ("ptmx", 31), ("pts", 32)];

/// A committed drive entry (`VfsEntry`), field for field; `None` is an absent JSON member.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VfsEntry {
    pub kind: String,
    pub ino: Option<i64>,
    pub version: Option<i64>,
    pub mode: Option<i64>,
    pub size: Option<i64>,
    pub page_root: Option<String>,
    pub page_size: Option<i64>,
    /// The blob of a file that isn't in pages.
    pub blob: Option<String>,
    pub target: Option<String>,
    pub updated_at_ms: Option<i64>,
    /// The time a program gave it, as the entry says it.
    pub mtime_ns: Option<String>,
}

impl VfsEntry {
    fn default_mode(&self) -> i64 {
        if self.kind == "dir" {
            0o755
        } else {
            0o644
        }
    }
    fn pages(&self) -> Option<&String> {
        self.page_root.as_ref().filter(|root| !root.is_empty())
    }
    /// `contentRef`: pages go first.
    fn blob(&self) -> Option<&String> {
        self.blob.as_ref().filter(|_| self.pages().is_none())
    }
    /// `entryTime`: one that is no number of up to 19 digits counts for nothing.
    fn time(&self) -> Option<u64> {
        self.mtime_ns.as_ref().filter(|t| (1..=19).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()))?.parse().ok()
    }
}

/// `digestStr(s)`: hex SHA-256 of the UTF-8 text.
pub fn digest_str(s: &str) -> String {
    hex(&sha2::Sha256::digest(s.as_bytes()))
}

/// `vfsEntryDigest`: every field a guest can observe through `stat`, with the defaults `stat` uses.
pub fn vfs_entry_digest(e: Option<&VfsEntry>) -> Option<String> {
    let e = e?;
    let opt_str = |v: &Option<String>| v.as_ref().map(|s| Json::Str(s.clone())).unwrap_or(Json::Null);
    let mut doc = alloc::vec![
        (String::from("kind"), Json::Str(e.kind.clone())),
        (String::from("ino"), Json::Int(e.ino.unwrap_or(10))),
        (String::from("version"), Json::Int(e.version.unwrap_or(1))),
        (String::from("mode"), Json::Int(e.mode.unwrap_or(e.default_mode()))),
        (String::from("size"), Json::Int(e.size.unwrap_or(0))),
        (String::from("pageRoot"), opt_str(&e.page_root)),
        (String::from("target"), opt_str(&e.target)),
        (String::from("updatedAtMs"), Json::Int(e.updated_at_ms.unwrap_or(0))),
    ];
    for (key, value) in [("ref", e.blob()), ("mtimeNs", e.mtime_ns.as_ref())] {
        if let Some(value) = value {
            doc.push((String::from(key), Json::Str(value.clone())));
        }
    }
    Some(digest_str(&Json::Object(doc).canonical_string()))
}

/// What the prover claims about the committed drive, and the nodes of the files and packages that the run
/// opens. Nothing here is trusted: entries and listings enter the read set, and nodes are checked against their hashes.
#[derive(Default)]
pub struct DriveWitness {
    /// `context.drive.treeRoot` is set. Without it the drive is an empty root directory.
    pub mounted: bool,
    pub entries: BTreeMap<String, Option<VfsEntry>>,
    pub dirs: BTreeMap<String, Vec<String>>,
    pub nodes: Nodes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Dir,
    Symlink,
    Device,
}

impl NodeKind {
    fn from_entry(kind: &str) -> NodeKind {
        match kind {
            "dir" => NodeKind::Dir,
            "symlink" => NodeKind::Symlink,
            // `stat` passes the stored kind through; every non-dir, non-symlink kind reads as a file.
            _ => NodeKind::File,
        }
    }
}

#[derive(Clone)]
pub struct OverlayNode {
    pub kind: NodeKind,
    pub ino: i64,
    pub mode: i64,
    pub bytes: Content,
    /// A drive file as the run found it, which no write has changed yet: `PagedFile`'s base.
    pub base: bool,
    pub target: Option<String>,
    pub updated_at_ms: i64,
    /// Nanosecond modification time.
    pub mtime_ns: Option<u64>,
    /// Nobody has said which mode the file has (`modeOf`).
    pub unset: bool,
    /// Of a file by reference with `unset`: whether it is a program.
    pub program: bool,
    /// The run's phase that wrote it on the drive (`rename`): only the current phase's nodes are
    /// staged with it. `None` in `/tmp` and `/nix`.
    pub phase: Option<i64>,
}

/// `DemandVfs.stat`'s result.
#[derive(Clone)]
pub struct Stat {
    pub kind: NodeKind,
    pub ino: i64,
    pub size: i64,
    pub mode: i64,
    pub updated_at_ms: i64,
    pub mtime_ns: Option<u64>,
    pub target: Option<String>,
    pub read_only: bool,
    /// The number of its file system: 2 in `/proc`, else 1.
    pub dev: u64,
    /// A committed file with content: the page file to open (`openCommitted`).
    pub committed: bool,
}

#[derive(Clone, Debug)]
pub struct DirItem {
    pub name: String,
    pub kind: NodeKind,
    pub ino: i64,
    pub fifo: bool,
}

/// The bits of a mode that say what a file is, and what they are for a FIFO: an empty file with these.
pub const MODE_TYPE: i64 = 0o170_000;
pub const MODE_FIFO: i64 = 0o010_000;
pub fn is_fifo(kind: NodeKind, mode: i64) -> bool {
    kind == NodeKind::File && mode & MODE_TYPE == MODE_FIFO
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ns {
    Root,
    Mnt,
    Pkg,
    Bin,
    Usr,
    Tmp,
    Nix,
    Dev,
    Proc,
    Log,
}

/// The errno of a path that `norm_path` refuses: it holds a zero character, or a name that is too long.
pub fn unnameable(raw: &str) -> u32 {
    if raw.contains('\0') { ERRNO_INVAL } else { ERRNO_NAMETOOLONG }
}

/// `normPath`.
pub fn norm_path(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        if seg.encode_utf16().count() > 255 {
            return None;
        }
        parts.push(seg);
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    Some(out)
}

/// `namesDirectory`: the path ends in `/` or `/.`, or is `.`.
pub fn names_directory(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("" | "."))
}

/// `parentOf`.
pub fn parent_of(p: &str) -> String {
    if p == "/" {
        return String::from("/");
    }
    match p.rfind('/') {
        Some(idx) if idx > 0 => String::from(&p[..idx]),
        _ => String::from("/"),
    }
}

fn split(raw: &str, posix: bool) -> Option<(Ns, String)> {
    let p = norm_path(raw)?;
    let pick = |prefix: &str, ns: Ns| -> Option<(Ns, String)> {
        if p == prefix {
            Some((ns, String::from("/")))
        } else if p.starts_with(prefix) && p.as_bytes().get(prefix.len()) == Some(&b'/') {
            Some((ns, String::from(&p[prefix.len()..])))
        } else {
            None
        }
    };
    if p == "/" {
        return Some((Ns::Root, String::from("/")));
    }
    if let Some(found) = pick("/mnt", Ns::Mnt).or_else(|| pick("/pkg", Ns::Pkg)) {
        return Some(found);
    }
    if posix {
        if p == "/usr" {
            return Some((Ns::Usr, String::from("/")));
        }
        let bin = p.strip_prefix("/usr").filter(|s| s.starts_with('/')).unwrap_or(&p);
        if bin == "/bin" {
            return Some((Ns::Bin, String::from("/")));
        }
        if let Some(rest) = bin.strip_prefix("/bin/") {
            return Some((Ns::Bin, alloc::format!("/{rest}")));
        }
        if let Some(rest) = p.strip_prefix("/usr/") {
            return Some((Ns::Usr, alloc::format!("/{rest}")));
        }
    }
    pick("/dev", Ns::Dev)
        .or_else(|| pick("/tmp", Ns::Tmp))
        .or_else(|| if posix { pick("/nix", Ns::Nix).or_else(|| pick("/proc", Ns::Proc)) } else { None })
}

/// `movedPath`: `path` moved along with `from` to `to` (`from` itself or a path below it), or `None`.
pub fn moved_path(path: &str, from: &str, to: &str) -> Option<String> {
    if path == from {
        Some(String::from(to))
    } else if path.starts_with(from) && path.as_bytes().get(from.len()) == Some(&b'/') {
        Some(alloc::format!("{to}{}", &path[from.len()..]))
    } else {
        None
    }
}

/// `committedPathOf`: where the entry a run sees at `path` stood in the committed tree, its moves
/// undone; `None` when no committed entry is there (a move took it away or put another there).
pub fn committed_path_of(moves: &[(String, String)], path: &str) -> Option<String> {
    let mut path = String::from(path);
    for (from, to) in moves.iter().rev() {
        if let Some(back) = moved_path(&path, to, from) {
            path = back;
        } else if moved_path(&path, from, to).is_some() {
            return None;
        }
    }
    Some(path)
}

/// `movedInNames`: the names the run's moves put in its directory `dir`, each where the later
/// moves left it.
pub fn moved_in_names(moves: &[(String, String)], dir: &str) -> Vec<String> {
    let prefix = if dir == "/" { String::from("/") } else { alloc::format!("{dir}/") };
    let mut names = Vec::new();
    for (i, (_, first)) in moves.iter().enumerate() {
        let mut path = Some(first.clone());
        for (from, to) in &moves[i + 1..] {
            let Some(p) = path.take() else { break };
            path = match moved_path(&p, from, to) {
                Some(next) => Some(next),
                None if p == *to => None,
                None => Some(p),
            };
        }
        if let Some(p) = path {
            if p.starts_with(&prefix) && !p[prefix.len()..].contains('/') {
                names.push(String::from(&p[prefix.len()..]));
            }
        }
    }
    names
}

/// `moveKeys`: a rename's effect on a run's paths: what stood at or below `to` goes, what stood at
/// or below `from` moves there.
pub fn move_keys<V>(paths: &mut BTreeMap<String, V>, from: &str, to: &str) {
    let keys: Vec<String> = paths.keys().filter(|k| moved_path(k, from, to).is_some() || moved_path(k, to, to).is_some()).cloned().collect();
    let mut moved = Vec::new();
    for key in keys {
        let value = paths.remove(&key);
        if let (Some(next), Some(value)) = (moved_path(&key, from, to), value) {
            moved.push((next, value));
        }
    }
    for (key, value) in moved {
        paths.insert(key, value);
    }
}

/// `moveKeys` over a set of paths.
pub fn move_set(paths: &mut BTreeSet<String>, from: &str, to: &str) {
    let mut map: BTreeMap<String, ()> = core::mem::take(paths).into_iter().map(|p| (p, ())).collect();
    move_keys(&mut map, from, to);
    *paths = map.into_keys().collect();
}

fn missing(what: &str, key: &str) -> Stop {
    Stop::Fault(alloc::format!("WITNESS_MISSING: {what} {key}"))
}

/// The run's namespace state.
pub struct Vfs {
    pub drive: DriveWitness,
    pub packages: Packages,
    /// What the run asks of the log, which it sees as files too where it may ask (`log_files`).
    pub log: Log,
    /// `/bin`, `/usr`, `/nix`, symlinks, nanosecond mtimes, modes: what a whole run has, and a job that is proved in slices not yet (`Shared::as_slices_prove`).
    pub posix: bool,
    pub time_ms: i64,
    /// Monotonic nanoseconds elapsed since the run began (synced from `Shared::clock(1)`).
    pub passed_ns: u64,
    pub(crate) shown_ns: u64,
    pub(crate) changed: bool,
    pub mnt_overlay: BTreeMap<String, OverlayNode>,
    pub mnt_deleted: BTreeSet<String>,
    pub(crate) flushed_paths: BTreeSet<String>,
    /// Set by `Process::runs_in_slices`.
    pub(crate) in_slices: bool,
    pub tmp_nodes: BTreeMap<String, OverlayNode>,
    pub nix_nodes: BTreeMap<String, OverlayNode>,
    pub read_entries: BTreeMap<String, Option<String>>,
    pub read_dirs: BTreeMap<String, String>,
    /// Whether a drive was there, where the run went by that alone: it moved a directory in `/mnt`. No path shows it.
    pub read_mounted: Option<bool>,
    read_mnt: BTreeSet<String>,
    pub(crate) times: BTreeMap<String, u64>,
    /// Files that are written when they are closed or synced and are open still, which a job in slices leaves out of what it stages before then. Set where it stages: at a step's end and at a rename.
    pub(crate) left_open: BTreeSet<String>,
    /// In slices: what the phase has written on the drive, in the order in which it came there.
    arrived: Vec<String>,
    /// In slices: those whose time the drive is to be told. The saved state keeps a time of every file written; the drive gets only one that was set, or one of a file that the step had read (`quantumTimes`).
    to_tell: BTreeSet<String>,
    pub(crate) modes: BTreeMap<String, i64>,
    next_ino: i64,
    /// The operation's id, and the inodes that it chose for what it made on the drive (`inodeOf` of the runtime). A program may see one
    /// before the drive has the file, and a file keeps its inode: it is part of the state that a slice leaves.
    pub(crate) intent_id: String,
    pub(crate) inodes: BTreeMap<String, i64>,
    pub(crate) inodes_chosen: u64,
    /// When `Some`, `/tmp` allocates inodes independently from this counter (starting at `1 << 30` in sliced/quantum jobs to match `ProcTmp`).
    pub tmp_next_ino: Option<i64>,
    // A drive rename of a directory, or of a file the drive holds as the phase begins, moves it by
    // reference: the commands for what the run did before it (its phase) are sealed, then a
    // `move` is staged. Committed lookups and listings translate through the run's moves.
    pub(crate) moves: Vec<(String, String)>,
    phase: i64,
    /// The current phase's deletes: those of `mnt_deleted` the phase made.
    /// What the phase deleted and no other of its kind replaced, by the kind that stood there first.
    phase_deleted: BTreeMap<String, NodeKind>,
    pub(crate) sealed: Vec<Sealed>,
    sealed_present: BTreeSet<String>,
    sealed_gone: BTreeSet<String>,
    /// At least the bytes that the runtime counts as held since the run began (`HeldMemory`).
    pub held: u64,
}

impl Default for Vfs {
    fn default() -> Self {
        Vfs::new(DriveWitness::default(), Vec::new(), 0)
    }
}

impl Vfs {
    /// A new file, directory or link at `sub`.
    fn holds_node(&mut self, sub: &str) {
        self.held += 1024 + 2 * sub.len() as u64;
    }

    /// `split`, with the folders that show the log where the run may ask it.
    fn place(&self, raw: &str) -> Option<(Ns, String)> {
        split(raw, self.posix).or_else(|| norm_path(raw).filter(|path| self.shows_log(path)).map(|path| (Ns::Log, path)))
    }

    /// Whether `path`, a normal one, is where the run sees the log as files.
    pub fn shows_log(&self, path: &str) -> bool {
        self.log.asks && log_files::split(path).is_some()
    }
    fn log_tree(&mut self) -> log_files::Tree<'_> {
        log_files::Tree { nodes: &self.packages.nodes, time_ms: self.time_ms, log: &mut self.log }
    }
    /// `openChronologVirtualPath`, for a program that goes on to write with `writes`: what it opens is read alone.
    pub(crate) fn open_log(&mut self, path: &str, oflags: i32, writes: bool) -> Result<Result<Found, u32>, Stop> {
        let [creat, directory, exclusive, trunc] = [1, 2, 4, 8].map(|flag| oflags & flag != 0);
        let Some(found) = self.log_tree().stat(path)? else {
            return Ok(Err(if !creat || directory { ERRNO_NOENT } else { self.log_tree().refuse_write(path, true)? }));
        };
        let is_dir = found.stat.kind == NodeKind::Dir;
        Ok(Err(if creat && exclusive {
            ERRNO_EXIST
        } else if directory && !is_dir {
            ERRNO_NOTDIR
        } else if is_dir && (creat || trunc) {
            ERRNO_ISDIR
        } else if trunc && found.stat.read_only {
            ERRNO_ROFS
        } else if !is_dir && !found.stat.read_only && (trunc || writes) {
            return Err(Stop::Unsupported(alloc::format!("the log as files (a write to {path})")));
        } else {
            if let Content::Held(bytes) = &found.content {
                self.held += bytes.len() as u64;
            }
            return Ok(Ok(found));
        }))
    }

    /// `packages` are names with references.
    pub fn new(mut drive: DriveWitness, packages: Vec<(String, String)>, time_ms: i64) -> Vfs {
        let packages = Packages::new(Rc::new(core::mem::take(&mut drive.nodes)), packages);
        let mut tmp_nodes = BTreeMap::new();
        tmp_nodes.insert(String::from("/"), OverlayNode { kind: NodeKind::Dir, ino: 2, mode: 0o777, bytes: Content::default(), base: false, target: None, updated_at_ms: time_ms, mtime_ns: None, unset: false, program: false, phase: None });
        Vfs {
            drive,
            packages,
            log: Log::default(),
            posix: false,
            time_ms,
            passed_ns: 0,
            shown_ns: 0,
            changed: false,
            mnt_overlay: BTreeMap::new(),
            mnt_deleted: BTreeSet::new(),
            flushed_paths: BTreeSet::new(),
            in_slices: false,
            tmp_nodes,
            nix_nodes: BTreeMap::new(),
            read_entries: BTreeMap::new(),
            read_dirs: BTreeMap::new(),
            read_mounted: None,
            read_mnt: BTreeSet::new(),
            to_tell: BTreeSet::new(),
            left_open: BTreeSet::new(),
            arrived: Vec::new(),
            times: BTreeMap::new(),
            modes: BTreeMap::new(),
            next_ino: 1_000_000,
            intent_id: String::new(),
            inodes: BTreeMap::new(),
            inodes_chosen: 0,
            tmp_next_ino: None,
            moves: Vec::new(),
            phase: 0,
            phase_deleted: BTreeMap::new(),
            sealed: Vec::new(),
            sealed_present: BTreeSet::new(),
            sealed_gone: BTreeSet::new(),
            held: 0,
        }
    }

    /// Enable the file system of a whole run (`/bin`, `/usr`, `/nix`, symlinks, mtimes, modes).
    pub fn enable_posix(&mut self) {
        self.posix = true;
        self.nix_nodes.entry(String::from("/")).or_insert_with(|| OverlayNode {
            kind: NodeKind::Dir,
            ino: 23,
            mode: 0o755,
            bytes: Content::default(),
            base: false,
            target: None,
            updated_at_ms: self.time_ms,
            mtime_ns: None,
            unset: false,
            program: false,
            phase: None,
        });
    }

    /// The run's clock in nanoseconds (`DemandVfs.nowNs`). Never goes back.
    pub fn now_ns(&mut self) -> u64 {
        let now = (i128::from(self.time_ms) * 1_000_000 + i128::from(self.passed_ns)) as u64;
        if now > self.shown_ns {
            self.shown_ns = now;
        }
        self.shown_ns
    }

    fn alloc_ino(&mut self, ns: Ns) -> i64 {
        if ns == Ns::Tmp {
            if let Some(ref mut n) = self.tmp_next_ino {
                let ino = *n;
                *n += 1;
                return ino;
            }
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    /// The clock of a step of a job in slices (`wasi-proc-v3-quantum.ts` `realtimeNs`). Looking at it is no change.
    pub(crate) fn step_ns(&self) -> u64 {
        ((i128::from(self.time_ms) * 1_000_000) as u64).max(self.shown_ns)
    }

    fn changed_ns(&mut self) -> u64 {
        self.changed = true;
        if self.tmp_next_ino.is_some() {
            // Quantum/sliced mode (`wasi-proc-v3-quantum.ts` `nextTime`): max(timeMs * 1e6, changedNs) + 1
            let base = (i128::from(self.time_ms) * 1_000_000) as u64;
            let next = base.max(self.shown_ns) + 1;
            self.shown_ns = next;
            return next;
        }
        let before = self.shown_ns;
        let now = self.now_ns();
        if now > before {
            now
        } else {
            self.shown_ns = before + 1;
            self.shown_ns
        }
    }

    fn touched(&mut self, ns: Ns, sub: &str) -> Option<u64> {
        if !self.posix && self.tmp_next_ino.is_none() {
            return None;
        }
        let mtime = self.changed_ns();
        if ns == Ns::Mnt {
            if self.read_mnt.contains(sub) {
                self.to_tell.insert(String::from(sub));
            } else {
                self.to_tell.remove(sub);
            }
            if self.tmp_next_ino.is_some() || self.read_mnt.contains(sub) {
                self.times.insert(String::from(sub), mtime);
            } else {
                self.times.remove(sub);
            }
        }
        Some(mtime)
    }

    /// A program opened the file to read it (`DemandVfs.noteRead`).
    pub fn note_read(&mut self, raw: &str) {
        if !self.posix {
            return;
        }
        if let Some((Ns::Mnt, sub)) = split(raw, self.posix) {
            self.read_mnt.insert(sub);
        }
    }

    /// Set a file's or directory's modification time; without one, to now (`DemandVfs.setTime`).
    pub fn set_time(&mut self, raw: &str, mtime_ns: Option<u64>) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_NOENT) };
        if self.stat(raw)?.is_none() {
            return Ok(ERRNO_NOENT);
        }
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) || sub == "/" {
            return Ok(ERRNO_ROFS);
        }
        let time = match mtime_ns {
            Some(t) => t,
            None => self.changed_ns(),
        };
        let map = match ns {
            Ns::Tmp => &mut self.tmp_nodes,
            Ns::Nix => &mut self.nix_nodes,
            Ns::Mnt => &mut self.mnt_overlay,
            _ => unreachable!(),
        };
        if let Some(node) = map.get_mut(&sub) {
            node.mtime_ns = Some(time);
        }
        if ns == Ns::Mnt {
            self.to_tell.insert(sub.clone());
            self.times.insert(sub, time);
        }
        Ok(ERRNO_SUCCESS)
    }

    /// Make a symbolic link in `/tmp`, `/nix`, or on the drive.
    pub fn symlink(&mut self, target: &str, raw: &str) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_ROFS) };
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) {
            return Ok(ERRNO_ROFS);
        }
        if self.stat(raw)?.is_some() {
            return Ok(ERRNO_EXIST);
        }
        let parent = parent_of(&sub);
        let parent_full = alloc::format!("/{}{}", ns_name(ns), if parent == "/" { "" } else { &parent });
        match self.stat(&parent_full)? {
            None => return Ok(ERRNO_NOENT),
            Some(p) if p.kind != NodeKind::Dir => return Ok(ERRNO_NOTDIR),
            _ => {}
        }
        let ino = self.alloc_ino(ns);
        self.holds_node(&sub);
        self.held += 2 * target.len() as u64;
        self.arrives(ns, &sub);
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let node = OverlayNode {
            kind: NodeKind::Symlink,
            ino,
            mode: 0o777,
            bytes: Content::default(),
            base: false,
            target: Some(String::from(target)),
            updated_at_ms: self.time_ms,
            mtime_ns,
            unset: false,
            program: false,
            phase,
        };
        match ns {
            Ns::Tmp => { self.tmp_nodes.insert(sub, node); }
            Ns::Nix => { self.nix_nodes.insert(sub, node); }
            Ns::Mnt => {
                self.mnt_deleted.remove(&sub);
                self.mnt_overlay.insert(sub, node);
            }
            _ => unreachable!(),
        }
        Ok(ERRNO_SUCCESS)
    }

    /// Where `path` leads through symbolic links, the last name's own only
    /// with `follow`. An errno: a link that leads in a circle, or a file where a directory should be.
    pub fn resolve(&mut self, path: &str, follow: bool) -> Result<Result<String, u32>, Stop> {
        const MAX_LINKS: usize = 40;
        let mut at = String::from(path);
        for _ in 0..=MAX_LINKS {
            let mut link = at.clone();
            let mut st = self.stat(&link)?;
            if let Some(ref s) = st {
                if s.kind != NodeKind::Symlink || !follow || !self.posix {
                    return Ok(Ok(at));
                }
            }
            while st.is_none() && link != "/" {
                link = parent_of(&link);
                // The drive's own root is a directory: no need to read it, nor for the run to depend on it
                if link == "/mnt" {
                    return Ok(Ok(at));
                }
                st = self.stat(&link)?;
            }
            let Some(s) = st else { return Ok(Ok(at)) };
            match s.kind {
                NodeKind::Symlink if self.posix => {}
                NodeKind::Symlink | NodeKind::Dir => return Ok(Ok(at)),
                _ => return Ok(Err(ERRNO_NOTDIR)),
            }
            let target = s.target.as_deref().unwrap_or("");
            let joined = if target.starts_with('/') {
                alloc::format!("{target}{}", &at[link.len()..])
            } else {
                alloc::format!("{}/{target}{}", parent_of(&link), &at[link.len()..])
            };
            let Some(next) = norm_path(&joined) else {
                return Ok(Err(ERRNO_NOENT));
            };
            at = next;
        }
        Ok(Err(ERRNO_LOOP))
    }

    fn prolly_get(&self, sub: &str) -> Result<Option<VfsEntry>, Stop> {
        if !self.drive.mounted {
            return Ok(if sub == "/" {
                Some(VfsEntry { kind: String::from("dir"), ino: Some(1), mode: Some(0o755), version: Some(1), updated_at_ms: Some(0), ..Default::default() })
            } else {
                None
            });
        }
        self.drive.entries.get(sub).cloned().ok_or_else(|| missing("entry", sub))
    }

    /// The committed names of the run's directory `dir`, listed and recorded where it stood (none
    /// when no committed entry is there).
    fn prolly_children(&mut self, dir: &str) -> Result<Vec<String>, Stop> {
        let Some(at) = committed_path_of(&self.moves, dir) else { return Ok(Vec::new()) };
        let names = if self.drive.mounted { self.drive.dirs.get(&at).cloned().ok_or_else(|| missing("listing", &at))? } else { Vec::new() };
        if !self.read_dirs.contains_key(&at) {
            let list = Json::Array(names.iter().map(|n| Json::Str(n.clone())).collect());
            self.read_dirs.insert(at, digest_str(&list.canonical_string()));
        }
        Ok(names)
    }

    /// The committed entry the run sees at `sub`, looked up and recorded where it stood before the
    /// run's moves.
    pub fn record_mnt_read(&mut self, sub: &str) -> Result<Option<VfsEntry>, Stop> {
        let Some(at) = committed_path_of(&self.moves, sub) else { return Ok(None) };
        let entry = self.prolly_get(&at)?;
        if !self.read_entries.contains_key(&at) {
            self.held += 256 + 2 * at.len() as u64;
            self.read_entries.insert(at, vfs_entry_digest(entry.as_ref()));
        }
        Ok(entry)
    }

    /// Whether the drive holds `sub` as the current phase begins: the committed tree, moved, and
    /// what sealed phases put there or took away.
    fn at_phase_start(&mut self, sub: &str) -> Result<bool, Stop> {
        if self.sealed_gone.contains(sub) {
            return Ok(false);
        }
        Ok(self.sealed_present.contains(sub) || self.record_mnt_read(sub)?.is_some())
    }

    fn mnt_deleted_anc(&self, sub: &str) -> bool {
        if self.mnt_deleted.contains(sub) {
            return true;
        }
        let mut anc = parent_of(sub);
        while anc != "/" {
            if self.mnt_deleted.contains(&anc) && !self.mnt_overlay.contains_key(&anc) {
                return true;
            }
            anc = parent_of(&anc);
        }
        false
    }

    /// `open`: the content of a file in a package or on the committed drive, which is read where the run looks.
    pub fn open_stored(&mut self, raw: &str) -> Result<Option<Content>, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(None) };
        if ns == Ns::Log {
            return Ok(self.log_tree().stat(&sub)?.map(|found| found.content));
        }
        if let Some(seen) = self.seen(ns, &sub)? {
            return Ok(if let Seen::File { content, .. } = seen { Some(content) } else { None });
        }
        if ns != Ns::Mnt || self.mnt_overlay.contains_key(&sub) || self.mnt_deleted_anc(&sub) {
            return Ok(None);
        }
        let entry = self.record_mnt_read(&sub)?;
        let Some(e) = entry else { return Ok(None) };
        let size = e.size.unwrap_or(0);
        if e.kind != "file" || size == 0 {
            return Ok(None);
        }
        let nodes = &self.packages.nodes;
        let file = Content::from(match (e.pages(), e.blob()) {
            (Some(root), _) => Stored::pages(nodes, root, e.page_size)?,
            (None, Some(root)) => Stored::blob(nodes, parse_cas_ref(root).ok_or_else(|| Stop::Fault(String::from("WASI_PROC_V3_REF_FILE_INVALID")))?)?,
            (None, None) => return Err(Stop::Unsupported(alloc::format!("drive_entry (the drive file {raw}, which has no content)"))),
        });
        if file.len() as i64 != size {
            return Err(Stop::Fault(String::from("WASI_PROC_V3_FILE_SIZE_MISMATCH")));
        }
        Ok(Some(file))
    }

    /// What the packages have at a place that is theirs.
    fn seen(&mut self, ns: Ns, sub: &str) -> Result<Option<Seen>, Stop> {
        match ns {
            Ns::Pkg => self.packages.stat(sub),
            Ns::Bin => self.packages.bin(sub),
            Ns::Usr => self.packages.usr(sub),
            _ => Ok(None),
        }
    }

    pub fn stat(&mut self, raw: &str) -> Result<Option<Stat>, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(None) };
        let dir = |ino: i64, mode: i64| Stat { kind: NodeKind::Dir, ino, size: 0, mode, updated_at_ms: 0, mtime_ns: None, target: None, read_only: true, dev: 1, committed: false };
        Ok(match ns {
            Ns::Root => Some(dir(1, 0o555)),
            // The directory itself is the same in every run (`Place::Top` of `rust/kernel-parts`)
            Ns::Proc if sub == "/" => Some(Stat { dev: 2, ..dir(1, 0o555) }),
            // What a run looks at in there is not in its statement
            Ns::Proc => return Err(Stop::Unsupported(String::from("/proc"))),
            Ns::Log => self.log_tree().stat(&sub)?.map(|found| found.stat),
            Ns::Dev => {
                if sub == "/" {
                    Some(dir(20, 0o555))
                } else {
                    DEVICES.iter().find(|(name, _)| *name == &sub[1..]).map(|(_, ino)| Stat {
                        kind: NodeKind::Device,
                        ino: *ino,
                        size: 0,
                        mode: 0o666,
                        updated_at_ms: 0,
                        mtime_ns: None,
                        target: None,
                        read_only: false,
                        dev: 1,
                        committed: false,
                    })
                }
            }
            Ns::Tmp => self.tmp_nodes.get(&sub).map(overlay_stat),
            Ns::Nix => self.nix_nodes.get(&sub).map(overlay_stat),
            Ns::Pkg | Ns::Bin | Ns::Usr => self.seen(ns, &sub)?.map(|seen| match seen {
                Seen::Dir { ino } => dir(ino, 0o555),
                Seen::File { ino, content, executable } => Stat {
                    kind: NodeKind::File,
                    ino,
                    size: content.len() as i64,
                    mode: if executable { 0o555 } else { 0o444 },
                    updated_at_ms: 0,
                    mtime_ns: None,
                    target: None,
                    read_only: true,
                    dev: 1,
                    committed: false,
                },
            }),
            Ns::Mnt => {
                if let Some(o) = self.mnt_overlay.get(&sub) {
                    return Ok(Some(overlay_stat(o)));
                }
                if self.mnt_deleted_anc(&sub) {
                    return Ok(None);
                }
                self.record_mnt_read(&sub)?.map(|e| {
                    let mut st = entry_stat(&e);
                    if let Some(&m) = self.modes.get(&sub) {
                        st.mode = m;
                    }
                    if let Some(&t) = self.times.get(&sub) {
                        st.mtime_ns = Some(t);
                    }
                    st
                })
            }
        })
    }

    /// The inode of what is at `sub` on the drive, where the drive has none for it: the one that was chosen, the one of what stood
    /// there in the drive, or a new one, above all that a drive counts up to and below 2^53.
    fn drive_ino(&mut self, sub: &str, kind: NodeKind) -> Result<i64, Stop> {
        if let Some(&ino) = self.inodes.get(sub) {
            return Ok(ino);
        }
        if !self.phase_deleted.contains_key(sub) && !self.sealed_gone.contains(sub) {
            if let Some(before) = self.record_mnt_read(sub)? {
                if NodeKind::from_entry(&before.kind) == kind {
                    if let Some(ino) = before.ino {
                        return Ok(ino);
                    }
                }
            }
        }
        let hash = crate::statement::sha256(&[alloc::format!("{}\0inode\0{}", self.intent_id, self.inodes_chosen).as_bytes()]);
        self.inodes_chosen += 1;
        let ino = hash[..6].iter().fold(1i64, |ino, &b| ino * 256 + i64::from(b));
        self.inodes.insert(String::from(sub), ino);
        Ok(ino)
    }

    /// A file the run put there, and its `base`.
    pub fn read_overlay(&self, raw: &str) -> (Content, bool) {
        let node = match split(raw, self.posix) {
            Some((Ns::Tmp, sub)) => self.tmp_nodes.get(&sub),
            Some((Ns::Nix, sub)) => self.nix_nodes.get(&sub),
            Some((Ns::Mnt, sub)) => self.mnt_overlay.get(&sub),
            _ => None,
        };
        node.map(|n| (n.bytes.clone(), n.base)).unwrap_or_default()
    }

    /// The device of a job with signals at `path` (`deviceAt` of the runtime): `/dev/http` and those of the terminals.
    pub fn job_device(&self, path: &str) -> Option<Stat> {
        let &(name, ino) = JOB_DEVICES.iter().find(|(name, _)| self.posix && path.strip_prefix("/dev/") == Some(name))?;
        let (kind, mode) = if name == "pts" { (NodeKind::Dir, 0o755) } else { (NodeKind::Device, 0o666) };
        Some(Stat { kind, ino, size: 0, mode, updated_at_ms: 0, mtime_ns: None, target: None, read_only: false, dev: 1, committed: false })
    }

    /// What is at `path` for who looks at it: such a device, else what `stat` says, with the inode that the program sees
    /// (`shownStat` of the runtime). Calls that change something know of no such device.
    pub fn shown(&mut self, path: &str) -> Result<Option<Stat>, Stop> {
        if let Some(device) = self.job_device(path) {
            return Ok(Some(device));
        }
        let Some(mut st) = self.stat(path)? else { return Ok(None) };
        // Only the engine that runs a job in slices chooses inodes; a whole run has those that its files were made with
        if let (true, Some((Ns::Mnt, sub))) = (self.in_slices, self.place(path)) {
            let made = self.mnt_overlay.contains_key(&sub);
            if sub != "/" && (made || (self.drive.mounted && self.record_mnt_read(&sub)?.is_some_and(|e| e.ino.is_none()))) {
                st.ino = self.drive_ino(&sub, st.kind)?;
            }
        }
        Ok(Some(st))
    }

    /// The kind of what `shown` has at `path`: nobody is told an inode, so none is chosen.
    pub fn shown_kind(&mut self, path: &str) -> Result<Option<NodeKind>, Stop> {
        match self.job_device(path) {
            Some(device) => Ok(Some(device.kind)),
            None => Ok(self.stat(path)?.map(|st| st.kind)),
        }
    }

    /// What the directory at `path` has, those devices among it. No run that opens a terminal is proved, so `/dev/pts` has none.
    pub fn listed(&mut self, path: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        if self.posix && path == "/dev/pts" {
            return Ok(Some(Vec::new()));
        }
        let mut items = self.readdir(path)?;
        if let (true, Some((Ns::Mnt, sub)), Some(items)) = (self.in_slices, self.place(path), &mut items) {
            // In the order of their names, as the runtime looks at them
            for item in items.iter_mut() {
                let child = if sub == "/" { alloc::format!("/{}", item.name) } else { alloc::format!("{sub}/{}", item.name) };
                if self.mnt_overlay.contains_key(&child) {
                    item.ino = self.drive_ino(&child, item.kind)?;
                }
            }
        }
        if let (true, "/dev", Some(items)) = (self.posix, path, &mut items) {
            items.extend(JOB_DEVICES.map(|(name, ino)| DirItem { name: String::from(name), kind: if name == "pts" { NodeKind::Dir } else { NodeKind::Device }, ino, fifo: false }));
            items.sort_by(|a, b| js_cmp(&a.name, &b.name));
        }
        Ok(items)
    }

    pub fn readdir(&mut self, raw: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(None) };
        let item = |name: &str, kind: NodeKind, ino: i64| DirItem { name: String::from(name), kind, ino, fifo: false };
        Ok(match ns {
            Ns::Root => {
                let own: &[(&str, i64)] = if self.posix { &[("bin", 22), ("dev", 20), ("mnt", 1), ("nix", 23), ("pkg", 3), ("proc", 1), ("tmp", 2), ("usr", 21)] } else { &[("dev", 20), ("mnt", 1), ("pkg", 3), ("tmp", 2)] };
                let mut out: Vec<DirItem> = own.iter().map(|(name, ino)| item(name, NodeKind::Dir, *ino)).collect();
                if self.log.asks {
                    out.extend(log_files::roots());
                    out.sort_by(|a, b| js_cmp(&a.name, &b.name));
                }
                Some(out)
            }
            Ns::Proc => return Err(Stop::Unsupported(String::from("/proc"))),
            Ns::Log => self.log_tree().readdir(&sub)?,
            Ns::Dev => (sub == "/").then(|| DEVICES.iter().map(|(name, ino)| item(name, NodeKind::Device, *ino)).collect()),
            Ns::Tmp | Ns::Nix => {
                let nodes = if ns == Ns::Tmp { &self.tmp_nodes } else { &self.nix_nodes };
                match nodes.get(&sub) {
                    Some(d) if d.kind == NodeKind::Dir => {
                        let prefix = if sub == "/" { String::from("/") } else { alloc::format!("{sub}/") };
                        let mut out: Vec<DirItem> = nodes
                            .iter()
                            .filter(|(p, _)| **p != sub && p.starts_with(&prefix) && !p[prefix.len()..].contains('/'))
                            .map(|(p, n)| DirItem { fifo: is_fifo(n.kind, n.mode), ..item(&p[prefix.len()..], n.kind, n.ino) })
                            .collect();
                        out.sort_by(|a, b| js_cmp(&a.name, &b.name));
                        Some(out)
                    }
                    _ => None,
                }
            }
            Ns::Usr => self.packages.list_usr(&sub)?,
            Ns::Bin => self.packages.list_bin(&sub)?,
            Ns::Pkg => self.packages.list(&sub)?,
            Ns::Mnt => {
                let Some(st) = self.stat(raw)? else { return Ok(None) };
                if st.kind != NodeKind::Dir {
                    return Ok(None);
                }
                let mut by_name: BTreeMap<String, (NodeKind, i64, bool)> = BTreeMap::new();
                if !self.mnt_deleted_anc(&sub) {
                    let mut names = self.prolly_children(&sub)?;
                    // The names the run's moves put there, after the committed ones
                    for name in moved_in_names(&self.moves, &sub) {
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                    for name in &names {
                        let child = if sub == "/" { alloc::format!("/{name}") } else { alloc::format!("{sub}/{name}") };
                        if self.mnt_deleted.contains(&child) && !self.mnt_overlay.contains_key(&child) {
                            continue;
                        }
                        if let Some(ce) = self.record_mnt_read(&child)? {
                            let kind = NodeKind::from_entry(&ce.kind);
                            by_name.insert(name.clone(), (kind, ce.ino.unwrap_or(10), is_fifo(kind, ce.mode.unwrap_or(0))));
                        }
                    }
                }
                let prefix = if sub == "/" { String::from("/") } else { alloc::format!("{sub}/") };
                for (p, o) in &self.mnt_overlay {
                    if *p != sub && p.starts_with(&prefix) && !p[prefix.len()..].contains('/') {
                        by_name.insert(String::from(&p[prefix.len()..]), (o.kind, o.ino, is_fifo(o.kind, o.mode)));
                    }
                }
                let mut out: Vec<DirItem> = by_name.into_iter().map(|(name, (kind, ino, fifo))| DirItem { name, kind, ino, fifo }).collect();
                out.sort_by(|a, b| js_cmp(&a.name, &b.name));
                Some(out)
            }
        })
    }

    pub fn write_file(&mut self, raw: &str, bytes: Vec<u8>) -> Result<u32, Stop> {
        self.write_file_shared(raw, bytes.into(), false, None)
    }

    pub fn chmod(&mut self, raw: &str, mode: i64) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_NOENT) };
        let Some(st) = self.stat(raw)? else { return Ok(ERRNO_NOENT) };
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) {
            return Ok(ERRNO_ROFS);
        }
        let mode = if is_fifo(st.kind, st.mode) { MODE_FIFO | mode } else { mode };
        let map = match ns {
            Ns::Tmp => &mut self.tmp_nodes,
            Ns::Nix => &mut self.nix_nodes,
            Ns::Mnt => &mut self.mnt_overlay,
            _ => unreachable!(),
        };
        if let Some(node) = map.get_mut(&sub) {
            (node.mode, node.unset) = (mode, false);
            if ns == Ns::Mnt {
                node.phase = Some(self.phase);
            }
            return Ok(ERRNO_SUCCESS);
        }
        if st.mode != mode && sub == "/" {
            return Ok(ERRNO_ROFS);
        }
        if st.mode != mode {
            self.modes.insert(sub, mode);
        }
        Ok(ERRNO_SUCCESS)
    }

    /// `writeFile`, keeping a reference to the writer's buffer (the overlay stores the view).
    pub fn write_file_shared(&mut self, raw: &str, bytes: Content, base: bool, set_mode: Option<i64>) -> Result<u32, Stop> {
        let mode = set_mode.unwrap_or(0o644);
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_ROFS) };
        if ns == Ns::Log {
            return self.log_tree().refuse_write(&sub, true);
        }
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) {
            return Ok(ERRNO_ROFS);
        }
        let parent = parent_of(&sub);
        let parent_full = alloc::format!("/{}{}", ns_name(ns), if parent == "/" { "" } else { &parent });
        match self.stat(&parent_full)? {
            None => return Ok(ERRNO_NOENT),
            Some(p) if p.kind != NodeKind::Dir => return Ok(crate::vfs::ERRNO_NOTDIR),
            _ => {}
        }
        let cur = self.stat(raw)?;
        if matches!(&cur, Some(c) if c.kind == NodeKind::Dir) {
            return Ok(ERRNO_ISDIR);
        }
        let ino = match &cur {
            Some(c) => c.ino,
            None => {
                self.holds_node(&sub);
                self.alloc_ino(ns)
            }
        };
        self.arrives(ns, &sub);
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let map = match ns {
            Ns::Tmp => &self.tmp_nodes,
            Ns::Nix => &self.nix_nodes,
            _ => &self.mnt_overlay,
        };
        let unset = (self.posix || self.tmp_next_ino.is_some())
            && if cur.is_none() {
                set_mode.is_none()
            } else {
                map.get(&sub).is_some_and(|n| n.unset)
            };
        let mode = cur.filter(|_| !unset).map_or(mode, |c| c.mode);
        // `mode_of` looks whether it is a program. A file by reference is looked at here, and keeps its reference
        let program = unset && matches!(bytes, Content::Stored(_)) && is_program(&bytes.whole()?);
        let node = OverlayNode { kind: NodeKind::File, ino, mode, bytes, base, target: None, updated_at_ms: self.time_ms, mtime_ns, unset, program, phase };
        match ns {
            Ns::Tmp => { self.tmp_nodes.insert(sub, node); }
            Ns::Nix => { self.nix_nodes.insert(sub, node); }
            Ns::Mnt => {
                self.mnt_deleted.remove(&sub);
                if self.phase_deleted.get(&sub) == Some(&NodeKind::File) {
                    self.phase_deleted.remove(&sub);
                }
                self.mnt_overlay.insert(sub, node);
            }
            _ => unreachable!(),
        }
        Ok(ERRNO_SUCCESS)
    }

    pub fn mkdir(&mut self, raw: &str, mode: i64) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_ROFS) };
        if ns == Ns::Log {
            return self.log_tree().refuse_write(&sub, false);
        }
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) {
            return Ok(ERRNO_ROFS);
        }
        if sub == "/" {
            return Ok(ERRNO_EXIST);
        }
        if self.stat(raw)?.is_some() {
            return Ok(ERRNO_EXIST);
        }
        let parent = parent_of(&sub);
        let parent_full = alloc::format!("/{}{}", ns_name(ns), if parent == "/" { "" } else { &parent });
        match self.stat(&parent_full)? {
            None => return Ok(ERRNO_NOENT),
            Some(p) if p.kind != NodeKind::Dir => return Ok(ERRNO_NOTDIR),
            _ => {}
        }
        let ino = self.alloc_ino(ns);
        self.holds_node(&sub);
        self.arrives(ns, &sub);
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let node = OverlayNode { kind: NodeKind::Dir, ino, mode, bytes: Content::default(), base: false, target: None, updated_at_ms: self.time_ms, mtime_ns, unset: false, program: false, phase };
        match ns {
            Ns::Tmp => { self.tmp_nodes.insert(sub, node); }
            Ns::Nix => { self.nix_nodes.insert(sub, node); }
            Ns::Mnt => {
                self.mnt_deleted.remove(&sub);
                if self.phase_deleted.get(&sub) == Some(&NodeKind::Dir) {
                    self.phase_deleted.remove(&sub);
                }
                self.mnt_overlay.insert(sub, node);
            }
            _ => unreachable!(),
        }
        Ok(ERRNO_SUCCESS)
    }

    pub fn unlink(&mut self, raw: &str, require_dir: bool) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw) else { return Ok(ERRNO_ROFS) };
        if ns == Ns::Log {
            return self.log_tree().refuse_write(&sub, false);
        }
        if !matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt) {
            return Ok(ERRNO_ROFS);
        }
        if sub == "/" {
            return Ok(ERRNO_ACCES);
        }
        let Some(cur) = self.stat(raw)? else { return Ok(ERRNO_NOENT) };
        if require_dir && cur.kind != NodeKind::Dir {
            return Ok(ERRNO_NOTDIR);
        }
        if !require_dir && cur.kind == NodeKind::Dir {
            return Ok(ERRNO_ISDIR);
        }
        if require_dir {
            if let Some(children) = self.readdir(raw)? {
                if !children.is_empty() {
                    return Ok(ERRNO_NOTEMPTY);
                }
            }
        }
        match ns {
            Ns::Tmp => { self.tmp_nodes.remove(&sub); }
            Ns::Nix => { self.nix_nodes.remove(&sub); }
            Ns::Mnt => {
                self.mnt_overlay.remove(&sub);
                self.mnt_deleted.insert(sub.clone());
                self.flushed_paths.remove(&sub);
                self.times.remove(&sub);
                self.modes.remove(&sub);
                self.inodes.remove(&sub);
                self.phase_deleted.entry(sub).or_insert(cur.kind);
            }
            _ => unreachable!(),
        }
        Ok(ERRNO_SUCCESS)
    }

    /// `rename`: within `/tmp` and `/nix`, or within the drive (between them EXDEV). A directory moves whole:
    /// in `/tmp` its nodes are rekeyed; on the drive, as is a file the drive holds as the phase
    /// begins, it moves by reference (the phase's commands are sealed, then a `move` is staged). A
    /// file the current phase wrote moves with its bytes.
    pub fn rename(&mut self, from_raw: &str, to_raw: &str) -> Result<u32, Stop> {
        let (Some((from_ns, from)), Some((to_ns, to))) = (self.place(from_raw), self.place(to_raw)) else { return Ok(ERRNO_ROFS) };
        if (from_ns, to_ns) == (Ns::Log, Ns::Log) {
            return self.log_tree().rename(&from, &to);
        }
        let writable = |ns: Ns| matches!(ns, Ns::Tmp | Ns::Nix | Ns::Mnt);
        let own = |ns: Ns| matches!(ns, Ns::Tmp | Ns::Nix);
        if from_ns != to_ns && !(own(from_ns) && own(to_ns)) {
            return Ok(if writable(from_ns) && writable(to_ns) { ERRNO_XDEV } else { ERRNO_ROFS });
        }
        if !writable(from_ns) {
            return Ok(ERRNO_ROFS);
        }
        if from == "/" || to == "/" {
            return Ok(ERRNO_ACCES);
        }
        let Some(st) = self.stat(from_raw)? else { return Ok(ERRNO_NOENT) };
        if from_ns == to_ns && from == to {
            return Ok(ERRNO_SUCCESS);
        }
        let dst = self.stat(to_raw)?;
        if st.kind == NodeKind::Dir {
            if from_ns == Ns::Mnt {
                self.read_mounted = Some(self.drive.mounted);
            }
            if from_ns == Ns::Mnt && !self.drive.mounted {
                return Ok(ERRNO_NOSYS);
            }
            if matches!(&dst, Some(d) if d.kind != NodeKind::Dir) {
                return Ok(ERRNO_NOTDIR);
            }
            if from_ns == to_ns && to.starts_with(&alloc::format!("{from}/")) {
                return Ok(ERRNO_INVAL);
            }
            if dst.is_some() && self.readdir(to_raw)?.is_some_and(|c| !c.is_empty()) {
                return Ok(ERRNO_NOTEMPTY);
            }
        } else if st.kind != NodeKind::File && !(self.posix && st.kind == NodeKind::Symlink) {
            return Ok(ERRNO_NOSYS);
        } else if matches!(&dst, Some(d) if d.kind == NodeKind::Dir) {
            return Ok(ERRNO_ISDIR);
        }
        if dst.is_none() {
            let parent = parent_of(&to);
            let parent_full = alloc::format!("/{}{}", ns_name(to_ns), if parent == "/" { "" } else { &parent });
            match self.stat(&parent_full)? {
                None => return Ok(ERRNO_NOENT),
                Some(p) if p.kind != NodeKind::Dir => return Ok(ERRNO_NOTDIR),
                _ => {}
            }
        }
        if st.kind == NodeKind::Dir && own(from_ns) {
            let (nodes, others) = if from_ns == Ns::Tmp { (&mut self.tmp_nodes, &mut self.nix_nodes) } else { (&mut self.nix_nodes, &mut self.tmp_nodes) };
            if from_ns == to_ns {
                move_keys(nodes, &from, &to);
            } else {
                let moved: Vec<(String, String)> = nodes.keys().filter_map(|path| moved_path(path, &from, &to).map(|at| (path.clone(), at))).collect();
                for (path, at) in moved {
                    others.insert(at, nodes.remove(&path).expect("a node that moves"));
                }
            }
            return Ok(ERRNO_SUCCESS);
        }
        if st.kind == NodeKind::Symlink {
            let ino = if self.in_slices && from_ns == Ns::Mnt { Some(self.drive_ino(&from, st.kind)?) } else { None };
            if dst.is_some() {
                self.unlink(to_raw, false)?;
            }
            let rc = self.symlink(st.target.as_deref().unwrap_or(""), to_raw)?;
            if rc != ERRNO_SUCCESS {
                return Ok(rc);
            }
            let rc = self.unlink(from_raw, false)?;
            if let (ERRNO_SUCCESS, Some(ino)) = (rc, ino) {
                self.inodes.insert(to, ino);
            }
            return Ok(rc);
        }
        // Without a drive tree, the engine that runs a job in slices moves a file's entry itself: the file keeps its time and permissions, and counts as written to the drive
        if self.in_slices && !self.drive.mounted && from_ns == Ns::Mnt && st.kind == NodeKind::File {
            let ino = self.drive_ino(&from, st.kind)?;
            let Some(node) = self.mnt_overlay.remove(&from) else { return Ok(ERRNO_NOSYS) };
            self.mnt_overlay.insert(to.clone(), node);
            self.times.remove(&to);
            self.modes.remove(&to);
            move_keys(&mut self.times, &from, &to);
            move_keys(&mut self.modes, &from, &to);
            self.to_tell.remove(&to);
            move_set(&mut self.to_tell, &from, &to);
            self.inodes.remove(&from);
            self.inodes.insert(to.clone(), ino);
            self.mnt_deleted.remove(&to);
            self.mnt_deleted.insert(from.clone());
            self.flushed_paths.remove(&from);
            self.flushed_paths.insert(to);
            self.phase_deleted.entry(from).or_insert(NodeKind::File);
            return Ok(ERRNO_SUCCESS);
        }
        // What is open and not written yet isn't the phase's until it is
        let phase_owns = from_ns == Ns::Mnt && (self.mnt_overlay.get(&from).is_some_and(|n| n.phase == Some(self.phase) && !self.left_open.contains(&from)) || self.phase_deleted.contains_key(&from));
        if from_ns == Ns::Mnt && (st.kind == NodeKind::Dir || (self.drive.mounted && !phase_owns && self.at_phase_start(&from)?)) {
            // The runtime pays by what is below it, which is not counted here
            if self.in_slices && st.kind == NodeKind::Dir {
                return Err(Stop::Unsupported(String::from("a directory renamed by a job in slices")));
            }
            self.seal()?;
            let mut args = alloc::vec![("from", Json::Str(from.clone())), ("to", Json::Str(to.clone()))];
            if dst.is_some() {
                args.push(("overwrite", Json::Bool(true)));
            }
            self.sealed.push(Sealed::Move(command("move", args)));
            move_keys(&mut self.mnt_overlay, &from, &to);
            move_set(&mut self.mnt_deleted, &from, &to);
            move_set(&mut self.sealed_present, &from, &to);
            move_set(&mut self.sealed_gone, &from, &to);
            move_keys(&mut self.times, &from, &to);
            move_keys(&mut self.modes, &from, &to);
            move_set(&mut self.to_tell, &from, &to);
            self.inodes.remove(&to);
            move_keys(&mut self.inodes, &from, &to);
            if self.posix {
                self.times.insert(to.clone(), st.mtime_ns.unwrap_or((i128::from(st.updated_at_ms) * 1_000_000) as u64));
            }
            self.moves.push((from, to));
            return Ok(ERRNO_SUCCESS);
        }
        // It is the file that was there, whatever it replaces
        let ino = if self.in_slices && from_ns == Ns::Mnt && st.kind == NodeKind::File { Some(self.drive_ino(&from, st.kind)?) } else { None };
        let timed = self.to_tell.contains(&from);
        let (bytes, base) = match self.open_stored(from_raw)? {
            Some(file) => (file, true),
            None => self.read_overlay(from_raw),
        };
        let rc = self.write_file_shared(to_raw, bytes, base, Some(st.mode))?;
        if rc != ERRNO_SUCCESS {
            return Ok(rc);
        }
        if self.posix {
            self.chmod(to_raw, st.mode)?;
            let kept = to_ns == Ns::Mnt && (self.times.contains_key(&to) || self.times.contains_key(&from));
            if let Some(mt) = st.mtime_ns {
                self.set_time(to_raw, Some(mt))?;
                if self.in_slices && !timed {
                    self.to_tell.remove(&to);
                }
            }
            if to_ns == Ns::Mnt && !kept {
                self.times.remove(&to);
            }
        }
        let rc = self.unlink(from_raw, false)?;
        if let (ERRNO_SUCCESS, Some(ino)) = (rc, ino) {
            self.inodes.insert(to, ino);
        }
        Ok(rc)
    }

    /// What the run did on the drive in its current phase. A deleted path counts only if the drive holds it as the phase
    /// begins, which the run observes (and records) here; with `anew` also of each directory that stands there now.
    fn this_phase(&mut self, anew: bool) -> Result<Phase, Stop> {
        let phase = Some(self.phase);
        let mut written: Vec<(&String, &OverlayNode)> = self.mnt_overlay.iter().filter(|(p, n)| n.phase == phase && !self.left_open.contains(*p)).collect();
        written.sort_by(|a, b| js_cmp(a.0, b.0));
        let written: Vec<Written> = written.into_iter().map(|(p, n)| Written::new(p.clone(), n.clone(), self.in_slices.then(|| self.inodes.get(p).copied()).flatten())).collect();
        let mut paths: Vec<Deleted> = self.phase_deleted.keys().map(|p| Deleted { path: p.clone(), anew: false }).collect();
        if anew {
            paths.extend(self.mnt_overlay.iter().filter(|(p, n)| n.phase == phase && n.kind == NodeKind::Dir && !self.phase_deleted.contains_key(*p)).map(|(p, _)| Deleted { path: p.clone(), anew: true }));
        }
        let len16 = |d: &Deleted| d.path.encode_utf16().count();
        paths.sort_by(|a, b| len16(b).cmp(&len16(a)).then_with(|| js_cmp(&a.path, &b.path)));
        let mut deleted = Vec::new();
        for d in paths {
            if self.at_phase_start(&d.path)? {
                deleted.push(d);
            }
        }
        Ok(Phase { deleted, written, times: None })
    }

    /// Keep what the phase did, and begin the next phase on the drive that leaves.
    fn seal(&mut self) -> Result<(), Stop> {
        if self.in_slices {
            self.number_written()?;
        }
        let mut done = self.this_phase(true)?;
        // A job in slices stages a phase's times with the phase, as it is sealed
        done.times = self.in_slices.then(|| self.told_times());
        self.to_tell.clear();
        self.sealed.push(Sealed::Phase(done));
        // What is held back is still to be written, in the next phase
        for (p, n) in &mut self.mnt_overlay {
            if n.phase == Some(self.phase) && self.left_open.contains(p) {
                n.phase = Some(self.phase + 1);
            }
        }
        for (p, _) in core::mem::take(&mut self.phase_deleted) {
            self.sealed_present.remove(&p);
            self.sealed_gone.insert(p);
        }
        let phase = Some(self.phase);
        for (p, n) in &self.mnt_overlay {
            if n.phase == phase {
                self.sealed_gone.remove(p);
                self.sealed_present.insert(p.clone());
            }
        }
        self.phase += 1;
        Ok(())
    }

    /// The runtime gives all that a job in slices wrote its inode as the phase is sealed (`inodeOf`): files, then links, then the directories that are new, each in the order of writing.
    fn number_written(&mut self) -> Result<(), Stop> {
        let arrived = core::mem::take(&mut self.arrived);
        let mut seen = BTreeSet::new();
        let written: Vec<(String, NodeKind)> = arrived.iter().chain(self.mnt_overlay.keys())
            .filter_map(|path| self.mnt_overlay.get(path).map(|node| (path, node)))
            .filter(|(path, node)| node.phase == Some(self.phase) && !self.left_open.contains(*path) && seen.insert(*path))
            .map(|(path, node)| (path.clone(), node.kind))
            .collect();
        for kind in [NodeKind::File, NodeKind::Symlink, NodeKind::Dir] {
            for (path, _) in written.iter().filter(|(path, is)| *is == kind && (kind != NodeKind::Dir || !self.sealed_present.contains(path))).cloned().collect::<Vec<_>>() {
                self.drive_ino(&path, kind)?;
            }
        }
        Ok(())
    }

    /// `path` is written now, for the first time in this phase.
    fn arrives(&mut self, ns: Ns, path: &str) {
        if ns == Ns::Mnt && self.in_slices && self.mnt_overlay.get(path).is_none_or(|node| node.phase != Some(self.phase)) {
            self.arrived.push(String::from(path));
        }
    }

    fn told_times(&self) -> BTreeMap<String, u64> {
        self.times.iter().filter(|(path, _)| !self.in_slices || self.to_tell.contains(*path)).map(|(path, &time)| (path.clone(), time)).collect()
    }

    /// `stagedVfsCommands`: the drive commands a replica applies, sealed phases first. `by_reference`: every file by reference,
    /// and the fewest commands.
    pub fn staged_commands(&mut self, by_reference: bool) -> Result<Vec<Json>, Stop> {
        let (last, mut times, mut cmds) = (self.this_phase(by_reference)?, self.told_times(), Vec::new());
        for sealed in &self.sealed {
            match sealed {
                Sealed::Phase(phase) => {
                    let mut told = phase.times.clone();
                    phase.commands(by_reference, told.as_mut(), &mut cmds)?;
                    if let Some(told) = told.filter(|times| !times.is_empty()) {
                        cmds.push(time_command(&told));
                    }
                }
                Sealed::Move(rename) => cmds.push(rename.clone()),
            }
        }
        last.commands(by_reference, Some(&mut times), &mut cmds)?;
        let mut modes: Vec<(&String, &i64)> = self.modes.iter().filter(|(p, _)| !self.mnt_overlay.contains_key(*p)).collect();
        modes.sort_by(|a, b| js_cmp(a.0, b.0));
        cmds.extend(modes.into_iter().map(|(p, &m)| command("chmod", alloc::vec![("path", Json::Str(p.clone())), ("mode", Json::Int(m))])));
        if !times.is_empty() {
            cmds.push(time_command(&times));
        }
        Ok(cmds)
    }
}

fn ns_name(ns: Ns) -> &'static str {
    match ns {
        Ns::Tmp => "tmp",
        Ns::Nix => "nix",
        _ => "mnt",
    }
}

/// A file's mode: a linked program is executable until a `chmod` says otherwise.
pub fn mode_of(n: &OverlayNode) -> i64 {
    let program = || match &n.bytes {
        Content::Held(bytes) => is_program(bytes),
        Content::Stored(_) => n.program,
    };
    if n.unset && program() { 0o755 } else { n.mode }
}

/// Whether a file's content is a linked program. Of one that doesn't begin as a module nothing more is read.
pub(crate) fn holds_program(content: &Content) -> Result<bool, Stop> {
    Ok(content.start(4)? == *b"\0asm" && is_program(&content.whole()?))
}

/// Whether a file is a linked program (`isProgramModule`): a module that exports the function `_start`, looked for among its
/// first sections.
fn is_program(file: &[u8]) -> bool {
    const EXPORTS_AMONG: usize = 16;
    const MAX_EXPORTS_BYTES: usize = 1024 * 1024;
    let starts = || -> Result<bool, Rejected> {
        let mut r = Reader::new(file);
        r.skip(8)?;
        for _ in 0..EXPORTS_AMONG {
            let (id, size) = (r.byte()?, r.u32()? as usize);
            if id != 7 {
                r.skip(size)?;
                continue;
            }
            if size > MAX_EXPORTS_BYTES {
                break;
            }
            let from = r.pos;
            r.skip(size)?;
            let mut exports = Reader::new(&file[from..from + size]);
            for _ in 0..exports.u32()? {
                let start = exports.name()? == "_start";
                let kind = exports.byte()?;
                exports.u32()?;
                if start && kind == 0 {
                    return Ok(true);
                }
            }
            break;
        }
        Ok(false)
    };
    file.starts_with(b"\0asm") && starts().unwrap_or(false)
}

fn overlay_stat(n: &OverlayNode) -> Stat {
    Stat { kind: n.kind, ino: n.ino, size: n.bytes.len() as i64, mode: mode_of(n), updated_at_ms: n.updated_at_ms, mtime_ns: n.mtime_ns, target: n.target.clone(), read_only: false, dev: 1, committed: false }
}

fn entry_stat(e: &VfsEntry) -> Stat {
    Stat {
        kind: NodeKind::from_entry(&e.kind),
        ino: e.ino.unwrap_or(10),
        size: e.size.unwrap_or(0),
        mode: e.mode.unwrap_or(e.default_mode()),
        updated_at_ms: e.updated_at_ms.unwrap_or(0),
        mtime_ns: e.time(),
        target: e.target.clone(),
        read_only: false,
        dev: 1,
        committed: e.kind == "file",
    }
}

pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    const ONES: u64 = u64::MAX / 255;
    let mut out = [0u8; 32];
    // Eight digits at a time, each in a byte: there are hundreds of such names in a run of the shell, and in a proof every step counts
    for (digits, out) in s.as_bytes().chunks_exact(8).zip(out.chunks_exact_mut(4)) {
        let digits = u64::from_le_bytes(digits.try_into().unwrap());
        let values = (digits & (ONES * 15)) + (digits >> 6 & ONES) * 9;
        let letters = (values + ONES * 6) >> 4 & ONES;
        // They are what would be written for these values, which are all less than 16
        if values + ONES * b'0' as u64 + letters * (b'a' - b'0' - 10) as u64 != digits || values & (ONES * 0xf0) != 0 {
            return None;
        }
        let pairs = (values << 4 | values >> 8) & 0x00ff_00ff_00ff_00ff;
        let fours = (pairs | pairs >> 8) & 0x0000_ffff_0000_ffff;
        out.copy_from_slice(&((fours | fours >> 16) as u32).to_le_bytes());
    }
    Some(out)
}

pub fn parse_cas_ref(s: &str) -> Option<[u8; 32]> {
    if s.len() != 75 {
        return None;
    }
    parse_hex32(s.strip_prefix("cas:sha256-")?)
}

saved_enum!(NodeKind { 0 => File, 1 => Dir, 2 => Symlink, 3 => Device });
saved!(OverlayNode { kind, ino, mode, bytes, base, target, updated_at_ms, mtime_ns, unset, program, phase });
saved!(DirItem { name, kind, ino, fifo });
saved_in_place!(Vfs {
    passed_ns, shown_ns, changed, mnt_overlay, mnt_deleted, flushed_paths, in_slices, tmp_nodes, nix_nodes, read_entries, read_dirs,
    read_mounted, read_mnt, times, left_open, arrived, to_tell, modes, next_ino, inodes, inodes_chosen, tmp_next_ino, moves, phase,
    phase_deleted, sealed, sealed_present, sealed_gone, held,
} inner { log } kept { drive, packages, posix, time_ms, intent_id });

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_64_small_digits() {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let text = *b"0123456789abcdef0f1e2d3c4b5a69788796a5b4c3d2e1f00000000000000000";
        for at in 0..64 {
            for c in 0..128 {
                let mut text = text;
                text[at] = c;
                let wanted: Option<Vec<u8>> = text.chunks(2).map(|c| Some(digit(c[0])? << 4 | digit(c[1])?)).collect();
                let text = core::str::from_utf8(&text).unwrap();
                assert_eq!(parse_hex32(text).map(Vec::from), wanted, "{text}");
                assert_eq!(parse_cas_ref(&(String::from("cas:sha256-") + text)).map(Vec::from), wanted);
            }
        }
        // Two bytes for one sign, and other lengths
        assert_eq!(parse_hex32(&"\u{e9}".repeat(32)), None);
        assert!([63, 65, 128].iter().all(|n| parse_hex32(&"0".repeat(*n)).is_none()));
    }
}
