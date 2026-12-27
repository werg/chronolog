//! The `wasi-proc-v3` file namespace (`DemandVfs` in `packages/materializer/src/wasi-proc-v3.ts`)
//! over a witnessed drive.
//!
//! `/mnt` is the committed drive plus an in-run overlay, `/tmp` lives only for the run, `/dev`
//! holds the per-invocation devices and `/pkg` lists the descriptor's packages. The committed
//! drive is not trusted: the prover supplies the entries, listings and page-file nodes the run
//! looks at, and every lookup is recorded in the read set exactly as the runtime records it. The
//! journal commits that read set; a replica checks it against its own drive (prolly lookups, no
//! Wasm). File contents are opened inside the guest: every page-file node is hashed, so content
//! is bound by the `pageRoot` the recorded entry names.

use crate::cas::{cas_node_hash, hex};
use crate::host::Stop;
use crate::json::{js_cmp, Json};
use crate::meter::{Reader, Rejected};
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

/// The largest drive file a proof reads or changes: a larger one is recorded by its pages.
pub const PROVEN_FILE_BYTES: u64 = 16 << 20;
/// `DRIVE_INLINE_WRITE_BYTES`: past it the runtime records files by reference, which a proof does not.
const INLINE_WRITE_BYTES: usize = 16 * 1024;
/// `DRIVE_INLINE_WRITE_FILES`: more files than this go by reference too, however small.
const INLINE_WRITE_FILES: usize = 64;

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
    pub target: Option<String>,
    pub updated_at_ms: Option<i64>,
}

impl VfsEntry {
    fn default_mode(&self) -> i64 {
        if self.kind == "dir" {
            0o755
        } else {
            0o644
        }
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
    let doc = Json::Object(alloc::vec![
        (String::from("kind"), Json::Str(e.kind.clone())),
        (String::from("ino"), Json::Int(e.ino.unwrap_or(10))),
        (String::from("version"), Json::Int(e.version.unwrap_or(1))),
        (String::from("mode"), Json::Int(e.mode.unwrap_or(e.default_mode()))),
        (String::from("size"), Json::Int(e.size.unwrap_or(0))),
        (String::from("pageRoot"), opt_str(&e.page_root)),
        (String::from("target"), opt_str(&e.target)),
        (String::from("updatedAtMs"), Json::Int(e.updated_at_ms.unwrap_or(0))),
    ]);
    Some(digest_str(&doc.canonical_string()))
}

/// A CAS node supplied by the prover.
pub struct CasNode {
    pub bytes: Vec<u8>,
    pub links: Vec<[u8; 32]>,
}

/// What the prover claims about the committed drive. Nothing here is trusted: entries and
/// listings enter the read set, and page-file nodes are checked against their hashes.
#[derive(Default)]
pub struct DriveWitness {
    /// `context.drive.treeRoot` is set. Without it the drive is an empty root directory.
    pub mounted: bool,
    pub entries: BTreeMap<String, Option<VfsEntry>>,
    pub dirs: BTreeMap<String, Vec<String>>,
    pub nodes: BTreeMap<[u8; 32], CasNode>,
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
    pub bytes: Rc<Vec<u8>>,
    /// A drive file as the run found it, which no write has changed yet: `PagedFile`'s base.
    pub base: bool,
    pub target: Option<String>,
    pub updated_at_ms: i64,
    /// Nanosecond modification time under `posix-processes-v1`.
    pub mtime_ns: Option<u64>,
    /// Nobody has said which mode the file has (`modeOf`).
    pub unset: bool,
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

/// The roots that a run which may ask the log has besides (`CHRONOLOG_FS_ROOTS`).
const LOG_ROOTS: &[&str] = &["db", "proc", "src", "sys", "www"];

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
        .or_else(|| if posix { pick("/nix", Ns::Nix) } else { None })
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
    /// Package names (`/pkg/<name>`), in any order.
    pub packages: Vec<String>,
    pub path_inodes: bool,
    /// Whether the run sees the log as files (`ChronologFs`), which are not proved.
    pub log_files: bool,
    /// `posix-processes-v1` profile: `/bin`, `/usr`, `/nix`, symlinks, nanosecond mtimes, modes.
    pub posix: bool,
    pub time_ms: i64,
    /// Monotonic nanoseconds elapsed since the run began (synced from `Shared::clock(1)`).
    pub passed_ns: u64,
    shown_ns: u64,
    pub mnt_overlay: BTreeMap<String, OverlayNode>,
    pub mnt_deleted: BTreeSet<String>,
    pub tmp_nodes: BTreeMap<String, OverlayNode>,
    pub nix_nodes: BTreeMap<String, OverlayNode>,
    pub read_entries: BTreeMap<String, Option<String>>,
    pub read_dirs: BTreeMap<String, String>,
    /// Whether a drive was there, where the run went by that alone: it moved a directory in `/mnt`. No path shows it.
    pub read_mounted: Option<bool>,
    read_mnt: BTreeSet<String>,
    times: BTreeMap<String, u64>,
    modes: BTreeMap<String, i64>,
    next_ino: i64,
    // A drive rename of a directory, or of a file the drive holds as the phase begins, moves it by
    // reference: the commands for what the run did before it (its phase) are sealed, then a
    // `move` is staged. Committed lookups and listings translate through the run's moves.
    moves: Vec<(String, String)>,
    phase: i64,
    /// The current phase's deletes: those of `mnt_deleted` the phase made.
    /// What the phase deleted and no other of its kind replaced, by the kind that stood there first.
    phase_deleted: BTreeMap<String, NodeKind>,
    sealed: Vec<Json>,
    sealed_present: BTreeSet<String>,
    sealed_gone: BTreeSet<String>,
    /// At least the bytes that the runtime counts as held since the run began (`HeldMemory`).
    pub held: u64,
}

impl Default for Vfs {
    fn default() -> Self {
        Vfs::new(DriveWitness::default(), Vec::new(), false, 0)
    }
}

impl Vfs {
    /// A new file, directory or link at `sub`.
    fn holds_node(&mut self, sub: &str) {
        self.held += 1024 + 2 * sub.len() as u64;
    }

    /// `split`, which stops where the run would see the log.
    fn place(&self, raw: &str) -> Result<Option<(Ns, String)>, Stop> {
        let place = split(raw, self.posix);
        if self.log_files && place.is_none() {
            let path = norm_path(raw).unwrap_or_default();
            if LOG_ROOTS.contains(&path[..].trim_start_matches('/').split('/').next().unwrap_or("")) {
                return Err(Stop::Unsupported(alloc::format!("the log as files ({path})")));
            }
        }
        Ok(place)
    }

    pub fn new(drive: DriveWitness, packages: Vec<String>, path_inodes: bool, time_ms: i64) -> Vfs {
        let mut tmp_nodes = BTreeMap::new();
        tmp_nodes.insert(String::from("/"), OverlayNode { kind: NodeKind::Dir, ino: 2, mode: 0o777, bytes: Rc::new(Vec::new()), base: false, target: None, updated_at_ms: time_ms, mtime_ns: None, unset: false, phase: None });
        Vfs {
            drive,
            packages,
            path_inodes,
            log_files: false,
            posix: false,
            time_ms,
            passed_ns: 0,
            shown_ns: 0,
            mnt_overlay: BTreeMap::new(),
            mnt_deleted: BTreeSet::new(),
            tmp_nodes,
            nix_nodes: BTreeMap::new(),
            read_entries: BTreeMap::new(),
            read_dirs: BTreeMap::new(),
            read_mounted: None,
            read_mnt: BTreeSet::new(),
            times: BTreeMap::new(),
            modes: BTreeMap::new(),
            next_ino: 1_000_000,
            moves: Vec::new(),
            phase: 0,
            phase_deleted: BTreeMap::new(),
            sealed: Vec::new(),
            sealed_present: BTreeSet::new(),
            sealed_gone: BTreeSet::new(),
            held: 0,
        }
    }

    /// Enable `posix-processes-v1` filesystem features (`/bin`, `/usr`, `/nix`, symlinks, mtimes, modes).
    pub fn enable_posix(&mut self) {
        self.posix = true;
        self.nix_nodes.entry(String::from("/")).or_insert_with(|| OverlayNode {
            kind: NodeKind::Dir,
            ino: 23,
            mode: 0o755,
            bytes: Rc::new(Vec::new()),
            base: false,
            target: None,
            updated_at_ms: self.time_ms,
            mtime_ns: None,
            unset: false,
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

    fn changed_ns(&mut self) -> u64 {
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
        if !self.posix {
            return None;
        }
        let mtime = self.changed_ns();
        if ns == Ns::Mnt {
            if self.read_mnt.contains(sub) {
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
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_NOENT) };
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
            self.times.insert(sub, time);
        }
        Ok(ERRNO_SUCCESS)
    }

    /// Make a symbolic link in `/tmp`, `/nix`, or on the drive (`posix-processes-v1`).
    pub fn symlink(&mut self, target: &str, raw: &str) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_ROFS) };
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
        self.next_ino += 1;
        self.holds_node(&sub);
        self.held += 2 * target.len() as u64;
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let node = OverlayNode {
            kind: NodeKind::Symlink,
            ino: self.next_ino - 1,
            mode: 0o777,
            bytes: Rc::new(Vec::new()),
            base: false,
            target: Some(String::from(target)),
            updated_at_ms: self.time_ms,
            mtime_ns,
            unset: false,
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

    /// Where `path` leads through symbolic links (`posix-processes-v1`), the last name's own only
    /// with `follow`. Returns `Ok(Err(ERRNO_LOOP))` on a cycle.
    pub fn resolve(&mut self, path: &str, follow: bool) -> Result<Result<String, u32>, Stop> {
        if !self.posix {
            return Ok(Ok(String::from(path)));
        }
        const MAX_LINKS: usize = 40;
        let mut at = String::from(path);
        for _ in 0..=MAX_LINKS {
            if matches!(split(&at, self.posix), Some((Ns::Root | Ns::Dev | Ns::Pkg | Ns::Bin | Ns::Usr, _))) {
                return Ok(Ok(at));
            }
            let mut link = at.clone();
            let mut st = self.stat(&link)?;
            if let Some(ref s) = st {
                if s.kind != NodeKind::Symlink || !follow {
                    return Ok(Ok(at));
                }
            }
            while st.is_none() && link != "/" {
                link = parent_of(&link);
                st = self.stat(&link)?;
            }
            let Some(s) = st.filter(|s| s.kind == NodeKind::Symlink) else {
                return Ok(Ok(at));
            };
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

    fn package_inode(&self, path: &str, legacy: i64) -> i64 {
        if !self.path_inodes {
            return legacy;
        }
        let mut full = String::from("/pkg");
        full.push_str(path);
        let d = digest_str(&full);
        (1i64 << 48) + i64::from_str_radix(&d[..12], 16).unwrap_or(0)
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

    /// `openCommitted`: the content of a committed drive file, opened inside the guest.
    pub fn open_committed(&mut self, raw: &str) -> Result<Option<Vec<u8>>, Stop> {
        let Some((ns, sub)) = self.place(raw)? else { return Ok(None) };
        if ns != Ns::Mnt || self.mnt_overlay.contains_key(&sub) || self.mnt_deleted_anc(&sub) {
            return Ok(None);
        }
        let entry = self.record_mnt_read(&sub)?;
        let Some(e) = entry else { return Ok(None) };
        let size = e.size.unwrap_or(0);
        if e.kind != "file" || size == 0 {
            return Ok(None);
        }
        let Some(root) = e.page_root.as_ref().filter(|root| !root.is_empty()) else {
            return Err(Stop::Unsupported(alloc::format!("file_by_reference (the drive file {raw}, which is not in pages)")));
        };
        if size as u64 > PROVEN_FILE_BYTES {
            return Err(Stop::Unsupported(alloc::format!("the drive file {raw}, which is larger than 16 MiB")));
        }
        let bytes = self.read_page_file(root, e.page_size)?;
        if bytes.len() as i64 != size {
            return Err(Stop::Fault(String::from("WASI_PROC_V3_PAGE_FILE_SIZE_MISMATCH")));
        }
        Ok(Some(bytes))
    }

    fn node(&self, hash: &[u8; 32]) -> Result<&CasNode, Stop> {
        let node = self.drive.nodes.get(hash).ok_or_else(|| missing("page node", &hex(hash)))?;
        if cas_node_hash(&node.bytes, &node.links) != *hash {
            return Err(Stop::Fault(alloc::format!("WITNESS_FORGED: page node {}", hex(hash))));
        }
        Ok(node)
    }

    /// Read a `MerklePageFile` whole: manifest, 64-way interior nodes and pages, each hashed.
    fn read_page_file(&self, page_root: &str, expected_page_size: Option<i64>) -> Result<Vec<u8>, Stop> {
        let corrupt = |what: &str| Stop::Fault(alloc::format!("{what}"));
        let root = parse_cas_ref(page_root).ok_or_else(|| corrupt("CAS_REF_INVALID"))?;
        let manifest = self.node(&root)?;
        let text = core::str::from_utf8(&manifest.bytes).map_err(|_| corrupt("MERKLE_PAGE_MANIFEST_INVALID"))?;
        let m = crate::json::parse(text).map_err(|_| corrupt("MERKLE_PAGE_MANIFEST_INVALID"))?;
        let page_size = m.get("pageSize").and_then(Json::as_int).filter(|p| matches!(p, 4096 | 16384 | 65536));
        let (Some(1), Some(page_size)) = (m.get("v").and_then(Json::as_int), page_size) else {
            return Err(corrupt("MERKLE_PAGE_MANIFEST_INVALID"));
        };
        if expected_page_size.is_some_and(|p| p != page_size) {
            return Err(corrupt("MERKLE_PAGE_SIZE_MISMATCH"));
        }
        let byte_length = m.get("byteLength").and_then(Json::as_int).filter(|n| *n >= 0).ok_or_else(|| corrupt("MERKLE_PAGE_MANIFEST_INVALID"))?;
        let depth = m.get("depth").and_then(Json::as_int).filter(|d| (0..=6).contains(d)).ok_or_else(|| corrupt("MERKLE_PAGE_MANIFEST_INVALID"))?;
        let tree_root = match m.get("treeRoot") {
            Some(Json::Null) => None,
            Some(Json::Str(s)) if s.len() == 64 => Some(parse_hex32(s).ok_or_else(|| corrupt("MERKLE_PAGE_MANIFEST_INVALID"))?),
            _ => return Err(corrupt("MERKLE_PAGE_MANIFEST_INVALID")),
        };
        let page_count = (byte_length as u64).div_ceil(page_size as u64);
        let required = {
            let (mut cap, mut d) = (1u64, 0i64);
            while cap < page_count {
                cap *= 64;
                d += 1;
            }
            d
        };
        if page_count > 64u64.pow(6) || depth != required || (page_count == 0 && tree_root.is_some()) {
            return Err(corrupt("MERKLE_PAGE_MANIFEST_INVALID"));
        }
        if byte_length as u64 > PROVEN_FILE_BYTES {
            return Err(corrupt("MERKLE_PAGE_SIZE_MISMATCH"));
        }
        let mut out = alloc::vec![0u8; byte_length as usize];
        let Some(tree_root) = tree_root else { return Ok(out) };
        // What a node names must be among its links: only those are there on every device.
        if !manifest.links.contains(&tree_root) {
            return Err(corrupt("MERKLE_PAGE_LINK_MISSING"));
        }
        for index in 0..page_count {
            let mut current = Some(tree_root);
            let mut d = depth;
            while d > 0 {
                let Some(hash) = current else { break };
                let stride = 64u64.pow((d - 1) as u32);
                let slot = ((index / stride) % 64) as usize;
                let interior = self.node(&hash)?;
                if interior.bytes.len() != 64 * 32 {
                    return Err(corrupt("MERKLE_PAGE_INTERIOR_CORRUPT"));
                }
                let mut child = [0u8; 32];
                child.copy_from_slice(&interior.bytes[slot * 32..slot * 32 + 32]);
                if child != [0u8; 32] && !interior.links.contains(&child) {
                    return Err(corrupt("MERKLE_PAGE_LINK_MISSING"));
                }
                current = if child == [0u8; 32] { None } else { Some(child) };
                d -= 1;
            }
            let Some(leaf) = current else { continue };
            let page = self.node(&leaf)?;
            if page.bytes.len() as i64 != page_size {
                return Err(corrupt("MERKLE_PAGE_LEAF_CORRUPT"));
            }
            let start = (index * page_size as u64) as usize;
            let end = (start + page_size as usize).min(out.len());
            out[start..end].copy_from_slice(&page.bytes[..end - start]);
        }
        Ok(out)
    }

    pub fn stat(&mut self, raw: &str) -> Result<Option<Stat>, Stop> {
        let Some((ns, sub)) = self.place(raw)? else { return Ok(None) };
        let dir = |ino: i64, mode: i64| Stat { kind: NodeKind::Dir, ino, size: 0, mode, updated_at_ms: 0, mtime_ns: None, target: None, read_only: true, committed: false };
        Ok(match ns {
            Ns::Root => Some(dir(1, 0o555)),
            Ns::Dev => {
                if self.posix && matches!(sub.as_str(), "/ptmx" | "/pts") {
                    return Err(Stop::Unsupported(alloc::format!("/dev{sub}")));
                }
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
                        committed: false,
                    })
                }
            }
            Ns::Tmp => self.tmp_nodes.get(&sub).map(overlay_stat),
            Ns::Nix => self.nix_nodes.get(&sub).map(overlay_stat),
            Ns::Usr => match sub.as_str() {
                "/" => Some(dir(21, 0o555)),
                "/include" => Some(dir(24, 0o555)),
                "/lib" => Some(dir(25, 0o555)),
                "/share" => Some(dir(26, 0o555)),
                _ => {
                    let top = sub[1..].split('/').next().unwrap_or("");
                    if matches!(top, "include" | "lib" | "share") && !self.packages.is_empty() {
                        return Err(Stop::Unsupported(alloc::format!("package file {raw}")));
                    }
                    None
                }
            },
            Ns::Bin => {
                if sub == "/" {
                    Some(dir(22, 0o555))
                } else {
                    let name = &sub[1..];
                    if !name.contains('/') && self.packages.iter().any(|p| p == name) {
                        return Err(Stop::Unsupported(alloc::format!("package file {raw}")));
                    }
                    None
                }
            }
            Ns::Pkg => {
                if sub == "/" {
                    Some(dir(3, 0o555))
                } else {
                    let rest = &sub[1..];
                    let (name, rel) = match rest.find('/') {
                        Some(i) => (&rest[..i], &rest[i..]),
                        None => (rest, "/"),
                    };
                    if !self.packages.iter().any(|p| p == name) {
                        None
                    } else if rel == "/" {
                        // A package index always contains its own root directory.
                        Some(dir(self.package_inode(&sub, 4), 0o555))
                    } else {
                        return Err(Stop::Unsupported(alloc::format!("package file {raw}")));
                    }
                }
            }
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

    /// A file the run put there, and its `base`.
    pub fn read_overlay(&self, raw: &str) -> (Rc<Vec<u8>>, bool) {
        let node = match split(raw, self.posix) {
            Some((Ns::Tmp, sub)) => self.tmp_nodes.get(&sub),
            Some((Ns::Nix, sub)) => self.nix_nodes.get(&sub),
            Some((Ns::Mnt, sub)) => self.mnt_overlay.get(&sub),
            _ => None,
        };
        node.map(|n| (n.bytes.clone(), n.base)).unwrap_or_default()
    }

    pub fn readdir(&mut self, raw: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let Some((ns, sub)) = self.place(raw)? else { return Ok(None) };
        let item = |name: &str, kind: NodeKind, ino: i64| DirItem { name: String::from(name), kind, ino, fifo: false };
        Ok(match ns {
            Ns::Root if self.log_files => return Err(Stop::Unsupported(String::from("the log as files (/)"))),
            Ns::Root if self.posix => Some(alloc::vec![
                item("bin", NodeKind::Dir, 22),
                item("dev", NodeKind::Dir, 20),
                item("mnt", NodeKind::Dir, 1),
                item("nix", NodeKind::Dir, 23),
                item("pkg", NodeKind::Dir, 3),
                item("tmp", NodeKind::Dir, 2),
                item("usr", NodeKind::Dir, 21),
            ]),
            Ns::Root => Some(alloc::vec![
                item("dev", NodeKind::Dir, 20),
                item("mnt", NodeKind::Dir, 1),
                item("pkg", NodeKind::Dir, 3),
                item("tmp", NodeKind::Dir, 2),
            ]),
            // Terminals are among the devices then, and none is proved
            Ns::Dev if self.posix && matches!(sub.as_str(), "/" | "/pts") => return Err(Stop::Unsupported(String::from("/dev"))),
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
            Ns::Usr => {
                if sub == "/" {
                    Some(alloc::vec![
                        item("bin", NodeKind::Dir, 22),
                        item("include", NodeKind::Dir, 24),
                        item("lib", NodeKind::Dir, 25),
                        item("share", NodeKind::Dir, 26),
                    ])
                } else if matches!(sub.as_str(), "/include" | "/lib" | "/share") {
                    if self.packages.is_empty() {
                        Some(Vec::new())
                    } else {
                        return Err(Stop::Unsupported(alloc::format!("package listing {raw}")));
                    }
                } else {
                    None
                }
            }
            Ns::Bin => {
                if sub == "/" {
                    let mut names = self.packages.clone();
                    names.sort_by(|a, b| js_cmp(a, b));
                    let items = names.iter().enumerate().map(|(i, n)| {
                        let mut p = String::from("/");
                        p.push_str(n);
                        item(n, NodeKind::File, self.package_inode(&p, 100 + i as i64))
                    });
                    Some(items.collect())
                } else {
                    None
                }
            }
            Ns::Pkg => {
                if sub == "/" {
                    let mut names = self.packages.clone();
                    names.sort_by(|a, b| js_cmp(a, b));
                    let items = names.iter().enumerate().map(|(i, n)| {
                        let mut p = String::from("/");
                        p.push_str(n);
                        item(n, NodeKind::Dir, self.package_inode(&p, 100 + i as i64))
                    });
                    Some(items.collect())
                } else {
                    let name = sub[1..].split('/').next().unwrap_or("");
                    if !self.packages.iter().any(|p| p == name) {
                        None
                    } else {
                        return Err(Stop::Unsupported(alloc::format!("package listing {raw}")));
                    }
                }
            }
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
        self.write_file_shared(raw, Rc::new(bytes), false, None)
    }

    pub fn chmod(&mut self, raw: &str, mode: i64) -> Result<u32, Stop> {
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_NOENT) };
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
    pub fn write_file_shared(&mut self, raw: &str, bytes: Rc<Vec<u8>>, base: bool, set_mode: Option<i64>) -> Result<u32, Stop> {
        let mode = set_mode.unwrap_or(0o644);
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_ROFS) };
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
                self.next_ino += 1;
                self.next_ino - 1
            }
        };
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let map = match ns {
            Ns::Tmp => &self.tmp_nodes,
            Ns::Nix => &self.nix_nodes,
            _ => &self.mnt_overlay,
        };
        let unset = self.posix && if cur.is_none() { set_mode.is_none() } else { map.get(&sub).is_some_and(|n| n.unset) };
        let mode = cur.filter(|_| !unset).map_or(mode, |c| c.mode);
        let node = OverlayNode { kind: NodeKind::File, ino, mode, bytes, base, target: None, updated_at_ms: self.time_ms, mtime_ns, unset, phase };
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
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_ROFS) };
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
        self.next_ino += 1;
        self.holds_node(&sub);
        let mtime_ns = self.touched(ns, &sub);
        let phase = (ns == Ns::Mnt).then_some(self.phase);
        let node = OverlayNode { kind: NodeKind::Dir, ino: self.next_ino - 1, mode, bytes: Rc::new(Vec::new()), base: false, target: None, updated_at_ms: self.time_ms, mtime_ns, unset: false, phase };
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
        let Some((ns, sub)) = self.place(raw)? else { return Ok(ERRNO_ROFS) };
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
                self.times.remove(&sub);
                self.modes.remove(&sub);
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
        let (Some((from_ns, from)), Some((to_ns, to))) = (self.place(from_raw)?, self.place(to_raw)?) else { return Ok(ERRNO_ROFS) };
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
            if dst.is_some() {
                self.unlink(to_raw, false)?;
            }
            let rc = self.symlink(st.target.as_deref().unwrap_or(""), to_raw)?;
            return if rc == ERRNO_SUCCESS { self.unlink(from_raw, false) } else { Ok(rc) };
        }
        let phase_owns = from_ns == Ns::Mnt && (self.mnt_overlay.get(&from).is_some_and(|n| n.phase == Some(self.phase)) || self.phase_deleted.contains_key(&from));
        if from_ns == Ns::Mnt && (st.kind == NodeKind::Dir || (self.drive.mounted && !phase_owns && self.at_phase_start(&from)?)) {
            self.seal()?;
            let mut args = alloc::vec![(String::from("from"), Json::Str(from.clone())), (String::from("to"), Json::Str(to.clone()))];
            if dst.is_some() {
                args.push((String::from("overwrite"), Json::Bool(true)));
            }
            self.sealed.push(Json::Object(alloc::vec![(String::from("command"), Json::Str(String::from("move"))), (String::from("arguments"), Json::Object(args))]));
            move_keys(&mut self.mnt_overlay, &from, &to);
            move_set(&mut self.mnt_deleted, &from, &to);
            move_set(&mut self.sealed_present, &from, &to);
            move_set(&mut self.sealed_gone, &from, &to);
            move_keys(&mut self.times, &from, &to);
            move_keys(&mut self.modes, &from, &to);
            if self.posix {
                self.times.insert(to.clone(), st.mtime_ns.unwrap_or((i128::from(st.updated_at_ms) * 1_000_000) as u64));
            }
            self.moves.push((from, to));
            return Ok(ERRNO_SUCCESS);
        }
        let (bytes, base) = match self.open_committed(from_raw)? {
            // `readRange(0, st.size)`: zero-padded or cut to the stat size.
            Some(mut b) => {
                b.resize(st.size.max(0) as usize, 0);
                (Rc::new(b), true)
            }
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
            }
            if to_ns == Ns::Mnt && !kept {
                self.times.remove(&to);
            }
        }
        self.unlink(from_raw, false)
    }

    /// The commands for what the run did on the drive in its current phase. A deleted path counts
    /// only if the drive holds it as the phase begins, which the run observes (and records) here.
    fn phase_commands(&mut self) -> Result<Vec<Json>, Stop> {
        let mut cmds = Vec::new();
        let cmd = |command: &str, args: Vec<(&str, Json)>| {
            Json::Object(alloc::vec![
                (String::from("command"), Json::Str(String::from(command))),
                (String::from("arguments"), Json::Object(args.into_iter().map(|(k, v)| (String::from(k), v)).collect())),
            ])
        };
        let len16 = |s: &str| s.encode_utf16().count();
        let mut deleted: Vec<String> = self.phase_deleted.keys().cloned().collect();
        deleted.sort_by(|a, b| len16(b).cmp(&len16(a)).then_with(|| if js_cmp(a, b) == core::cmp::Ordering::Less { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater }));
        for p in deleted {
            if !self.at_phase_start(&p)? {
                continue;
            }
            cmds.push(cmd("delete", alloc::vec![("path", Json::Str(p))]));
        }
        let phase = Some(self.phase);
        let mut entries: Vec<(&String, &OverlayNode)> = self.mnt_overlay.iter().filter(|(_, n)| n.phase == phase).collect();
        entries.sort_by(|a, b| js_cmp(a.0, b.0));
        let mut dirs: Vec<&(&String, &OverlayNode)> = entries.iter().filter(|(_, n)| n.kind == NodeKind::Dir).collect();
        dirs.sort_by(|a, b| len16(a.0).cmp(&len16(b.0)).then_with(|| js_cmp(a.0, b.0)));
        for (p, e) in dirs {
            cmds.push(cmd("mkdir", alloc::vec![("path", Json::Str((*p).clone())), ("mode", Json::Int(e.mode))]));
        }
        for (p, e) in entries.iter().filter(|(_, n)| n.kind == NodeKind::Symlink) {
            cmds.push(cmd("symlink", alloc::vec![("path", Json::Str((*p).clone())), ("target", Json::Str(e.target.clone().unwrap_or_default()))]));
        }
        if entries.iter().filter(|(_, n)| n.kind == NodeKind::File).count() > INLINE_WRITE_FILES {
            return Err(Stop::Unsupported(String::from("large_output (more than 64 files written to the drive)")));
        }
        if entries.iter().filter(|(_, n)| n.kind == NodeKind::File).map(|(_, n)| n.bytes.len()).sum::<usize>() > INLINE_WRITE_BYTES {
            return Err(Stop::Unsupported(String::from("large_output (more than 16 KiB written to the drive)")));
        }
        for (p, e) in entries.iter().filter(|(_, n)| n.kind == NodeKind::File) {
            cmds.push(cmd(
                "writeFile",
                alloc::vec![("path", Json::Str((*p).clone())), ("base64", Json::Str(crate::json::base64(&e.bytes))), ("mode", Json::Int(mode_of(e)))],
            ));
        }
        Ok(cmds)
    }

    /// Stage the phase's commands, and begin the next phase on the drive they leave.
    fn seal(&mut self) -> Result<(), Stop> {
        let cmds = self.phase_commands()?;
        self.sealed.extend(cmds);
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

    /// `stagedVfsCommands`: the drive commands a replica applies, sealed phases first.
    pub fn staged_commands(&mut self) -> Result<Vec<Json>, Stop> {
        let mut cmds = self.sealed.clone();
        cmds.extend(self.phase_commands()?);
        let cmd = |command: &str, args: Vec<(&str, Json)>| {
            Json::Object(alloc::vec![
                (String::from("command"), Json::Str(String::from(command))),
                (String::from("arguments"), Json::Object(args.into_iter().map(|(k, v)| (String::from(k), v)).collect())),
            ])
        };
        let mut modes: Vec<(&String, &i64)> = self.modes.iter().filter(|(p, _)| !self.mnt_overlay.contains_key(*p)).collect();
        modes.sort_by(|a, b| js_cmp(a.0, b.0));
        for (p, &m) in modes {
            cmds.push(cmd("chmod", alloc::vec![("path", Json::Str(p.clone())), ("mode", Json::Int(m))]));
        }
        if !self.times.is_empty() {
            if self.times.len() > INLINE_WRITE_FILES {
                return Err(Stop::Unsupported(String::from("large_output (more than 64 timed drive paths)")));
            }
            let mut times: Vec<(&String, &u64)> = self.times.iter().collect();
            times.sort_by(|a, b| js_cmp(a.0, b.0));
            let map = Json::Object(times.into_iter().map(|(p, t)| (p.clone(), Json::Str(alloc::format!("{t}")))).collect());
            cmds.push(cmd("utimes", alloc::vec![("times", map)]));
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
fn mode_of(n: &OverlayNode) -> i64 {
    if n.unset && is_program(&n.bytes) { 0o755 } else { n.mode }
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
    Stat { kind: n.kind, ino: n.ino, size: n.bytes.len() as i64, mode: mode_of(n), updated_at_ms: n.updated_at_ms, mtime_ns: n.mtime_ns, target: n.target.clone(), read_only: false, committed: false }
}

fn entry_stat(e: &VfsEntry) -> Stat {
    Stat {
        kind: NodeKind::from_entry(&e.kind),
        ino: e.ino.unwrap_or(10),
        size: e.size.unwrap_or(0),
        mode: e.mode.unwrap_or(e.default_mode()),
        updated_at_ms: e.updated_at_ms.unwrap_or(0),
        mtime_ns: None,
        target: e.target.clone(),
        read_only: false,
        committed: e.kind == "file",
    }
}

pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        if chunk.iter().any(|c| c.is_ascii_uppercase()) {
            return None;
        }
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

pub fn parse_cas_ref(s: &str) -> Option<[u8; 32]> {
    parse_hex32(s.strip_prefix("cas:sha256-")?)
}
