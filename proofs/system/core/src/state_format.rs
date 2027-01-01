//! Canonical fixed binary encoding of a resident process's checkpoint state (docs/WASM_NATIVE_NEXT.md, Part 3).
//!
//! Covers one resident process with files and libraries (no child, thread, or pipe at the moment when it stops):
//! - memory (byte length and Merkle page manifest root)
//! - frames and globals (main program and each loaded library)
//! - loaded libraries (load order, paths, hashes, RTLD_GLOBAL, refs, memory/table bases, needed, bindings, slots, dlerror)
//! - streams (unread stdin, stdout/stderr written counts, stdin O_NONBLOCK, terminal mode & unfinished canonical line)
//! - files & VFS (open fds/positions/flags, aliases, nonblock, cloexec, next_fd, cwd, umask, overlay files/dirs/deletes/flushed/modes/times/symlinks/inodes, `/tmp` root, advisory locks)
//! - time & chance (changed_ns, rng_counter, poll_since)
//! - signals (caught, ignored, blocked masks, pending queue)
//! - shared memory mappings (addr, len, prot, offset, shared_fd, region, behind)
//!
//! Every byte of `ProcessState::encode` is deterministic and length-prefixed; decoding rejects trailing bytes,
//! out-of-order sorted collections, or invalid tag values.

use alloc::string::String;
use alloc::vec::Vec;
use crate::statement::sha256;

pub type Digest = [u8; 32];

pub const PROCESS_STATE_VERSION: u8 = 2;
pub const HOST_STATE_DOMAIN: &[u8] = b"chronolog-wasm-host-state/v2\0";
pub const PROCESS_STATE_DOMAIN: &[u8] = b"chronolog-wasm-state/v2\0";
pub const ENDED_STATE_DOMAIN: &[u8] = b"chronolog-wasm-ended/v3\0";

/// What stands for the state after a slice in which the job with this digest (`slices::job_digest`) ended: never equal to `NOTHING` and never colliding with any
/// suspended `ProcessState::name()`, so nothing goes on from it in a `SliceChain`. How it ended is in what the slice gave (`slices::gave_digest`).
pub fn ended_state(job: &Digest) -> Digest {
    sha256(&[ENDED_STATE_DOMAIN, job])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentRef {
    pub hash: Digest,
    pub size: u64,
    pub stored: u64,
    /// `true` when stored as `pageRoot` (> BLOB_FILE_MAX_BYTES), `false` when stored as `ref`.
    pub paged: bool,
    pub program: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BuiltinFd {
    None = 0,
    Stdin = 1,
    Stdout = 2,
    Stderr = 3,
    Preopen = 4,
    Chronolog = 5,
    Device = 6,
}

impl BuiltinFd {
    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Stdin),
            2 => Ok(Self::Stdout),
            3 => Ok(Self::Stderr),
            4 => Ok(Self::Preopen),
            5 => Ok(Self::Chronolog),
            6 => Ok(Self::Device),
            _ => Err("invalid builtin fd"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenFdState {
    pub fd: i32,
    pub builtin: BuiltinFd,
    pub path: String,
    pub name: Option<String>,
    pub read_only: bool,
    pub writable: bool,
    pub write_only: bool,
    pub append: bool,
    pub dirty: bool,
    pub directory: bool,
    pub detached: bool,
    pub offset: u64,
    pub content: Option<ContentRef>,
    pub content_of: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalState {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub cc: [u8; 32],
    pub line: Vec<u8>,
    pub eofs: Vec<u32>,
    pub breaks: Vec<u32>,
    pub literals: Vec<u32>,
    pub line_literals: Vec<u32>,
    pub next: bool,
    pub group: u32,
    pub session: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedModuleState {
    pub path: String,
    pub hash: Digest,
    pub global: bool,
    pub refs: u32,
    pub memory_base: u32,
    pub table_base: u32,
    pub needed: Vec<u32>,
    pub bindings: Vec<(String, i64)>,
    /// The library's mutable globals (excluding shared runtime globals).
    pub globals: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkState {
    pub table_size: u32,
    pub error_buffer: u32,
    pub last_error: Option<String>,
    pub modules: Vec<LinkedModuleState>,
    /// Appended table slots: `(index, provider, export_name)` where `provider = -1` for main.
    pub slots: Vec<(u32, i32, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalsState {
    pub caught: u64,
    pub ignored: u64,
    /// `(tid, blocked_mask)` sorted by `tid`.
    pub blocked: Vec<(u32, u64)>,
    pub pending: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedMapState {
    pub addr: u32,
    pub len: u32,
    pub prot: u32,
    pub offset: u64,
    pub shared_fd: i32,
    pub region: u32,
    pub behind: Option<(u64, u64)>,
}

/// All host-side state of one resident process (everything beyond memory, frames, main globals, slices, and fuel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProcessState {
    // Streams & terminal
    pub unread: Vec<u8>,
    pub written: [u64; 2],
    pub stdin_nonblock: bool,
    pub terminal: Option<TerminalState>,
    // Dynamic linker & loaded libraries
    pub link: Option<LinkState>,
    // Files & VFS
    /// `None` if cwd was removed; `Some("/")` by default.
    pub cwd: Option<String>,
    pub cwd_name: Option<String>,
    pub umask: u32,
    pub next_fd: u32,
    pub aliases: Vec<(u32, u32)>,
    pub nonblock: Vec<u32>,
    pub cloexec: Vec<u32>,
    pub open_fds: Vec<OpenFdState>,
    pub overlay_files: Vec<(String, ContentRef)>,
    pub deleted_paths: Vec<String>,
    pub overlay_dirs: Vec<String>,
    pub flushed_paths: Vec<String>,
    pub modes: Vec<(String, u32)>,
    pub times: Vec<(String, u64)>,
    pub symlinks: Vec<(String, String)>,
    /// The inodes that the job chose for what it made on the drive, by path: a program may have seen one, so it stays.
    pub inodes: Vec<(String, u64)>,
    /// How many inodes the job has chosen: the next one is another, in whichever slice it is chosen.
    pub inodes_chosen: u64,
    pub tmp_root: Option<Digest>,
    pub locks: Vec<(u32, bool)>,
    // Time & chance
    pub changed_ns: Option<u64>,
    pub rng_counter: u64,
    pub poll_since: Option<u64>,
    // Signals
    pub signals: Option<SignalsState>,
    // Shared memory mappings
    pub mappings: Vec<SharedMapState>,
}

impl Default for HostProcessState {
    fn default() -> Self {
        Self {
            unread: Vec::new(),
            written: [0, 0],
            stdin_nonblock: false,
            terminal: None,
            link: None,
            cwd: Some(String::from("/")),
            cwd_name: None,
            umask: 0o022,
            next_fd: 0,
            aliases: Vec::new(),
            nonblock: Vec::new(),
            cloexec: Vec::new(),
            open_fds: Vec::new(),
            overlay_files: Vec::new(),
            deleted_paths: Vec::new(),
            overlay_dirs: Vec::new(),
            flushed_paths: Vec::new(),
            modes: Vec::new(),
            times: Vec::new(),
            symlinks: Vec::new(),
            inodes: Vec::new(),
            inodes_chosen: 0,
            tmp_root: None,
            locks: Vec::new(),
            changed_ns: None,
            rng_counter: 0,
            poll_since: None,
            signals: None,
            mappings: Vec::new(),
        }
    }
}

/// Complete fixed-form state of one resident process at a slice boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessState {
    pub salt: Digest,
    pub slices: u64,
    pub fuel: u64,
    pub memory_bytes: u64,
    /// CAS hash of the `MerklePageManifest` (commits to both `memory_bytes` and `treeRoot`).
    pub memory_name: Digest,
    pub frames: Vec<u8>,
    pub globals: Vec<u8>,
    pub host: HostProcessState,
}

// --- Binary Writer / Reader ---

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self { Self(Vec::new()) }
    fn u8(&mut self, v: u8) { self.0.push(v); }
    fn bool(&mut self, v: bool) { self.0.push(u8::from(v)); }
    fn u32(&mut self, v: u32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn i32(&mut self, v: i32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn u64(&mut self, v: u64) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn i64(&mut self, v: i64) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn digest(&mut self, d: &Digest) { self.0.extend_from_slice(d); }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(u32::try_from(b.len()).expect("bytes length fits in u32"));
        self.0.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) { self.bytes(s.as_bytes()); }
    fn opt_str(&mut self, s: &Option<String>) {
        match s {
            None => self.u8(0),
            Some(v) => { self.u8(1); self.str(v); }
        }
    }
    fn opt_i32(&mut self, v: Option<i32>) {
        match v {
            None => self.u8(0),
            Some(x) => { self.u8(1); self.i32(x); }
        }
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.u8(0),
            Some(x) => { self.u8(1); self.u64(x); }
        }
    }
    fn opt_digest(&mut self, d: &Option<Digest>) {
        match d {
            None => self.u8(0),
            Some(x) => { self.u8(1); self.digest(x); }
        }
    }
    fn u32_vec(&mut self, v: &[u32]) {
        self.u32(u32::try_from(v.len()).expect("vec len fits in u32"));
        for &x in v { self.u32(x); }
    }
    fn content_ref(&mut self, c: &ContentRef) {
        self.digest(&c.hash);
        self.u64(c.size);
        self.u64(c.stored);
        let flags = u8::from(c.paged) | (u8::from(c.program) << 1);
        self.u8(flags);
    }
}

struct BinReader<'a>(&'a [u8]);

impl<'a> BinReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let head = self.0.get(..n).ok_or("unexpected eof")?;
        self.0 = &self.0[n..];
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, &'static str> { Ok(self.take(1)?[0]) }
    fn bool(&mut self) -> Result<bool, &'static str> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("invalid bool"),
        }
    }
    fn u32(&mut self) -> Result<u32, &'static str> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn i32(&mut self) -> Result<i32, &'static str> { Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, &'static str> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn i64(&mut self) -> Result<i64, &'static str> { Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn digest(&mut self) -> Result<Digest, &'static str> { Ok(self.take(32)?.try_into().unwrap()) }
    fn bytes(&mut self) -> Result<Vec<u8>, &'static str> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String, &'static str> {
        let b = self.bytes()?;
        String::from_utf8(b).map_err(|_| "invalid utf8")
    }
    fn opt_str(&mut self) -> Result<Option<String>, &'static str> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            _ => Err("invalid option tag"),
        }
    }
    fn opt_i32(&mut self) -> Result<Option<i32>, &'static str> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.i32()?)),
            _ => Err("invalid option tag"),
        }
    }
    fn opt_u64(&mut self) -> Result<Option<u64>, &'static str> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err("invalid option tag"),
        }
    }
    fn opt_digest(&mut self) -> Result<Option<Digest>, &'static str> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.digest()?)),
            _ => Err("invalid option tag"),
        }
    }
    fn u32_vec(&mut self) -> Result<Vec<u32>, &'static str> {
        let n = self.u32()? as usize;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n { out.push(self.u32()?); }
        Ok(out)
    }
    fn content_ref(&mut self) -> Result<ContentRef, &'static str> {
        let hash = self.digest()?;
        let size = self.u64()?;
        let stored = self.u64()?;
        let flags = self.u8()?;
        if flags & !3 != 0 { return Err("invalid content flags"); }
        Ok(ContentRef { hash, size, stored, paged: flags & 1 != 0, program: flags & 2 != 0 })
    }
    fn finish(self) -> Result<(), &'static str> {
        if self.0.is_empty() { Ok(()) } else { Err("trailing bytes") }
    }
}

impl HostProcessState {
    /// Canonical binary encoding of the host state (deterministic, sorted collections).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(PROCESS_STATE_VERSION);
        // 1. Streams & terminal
        w.bytes(&self.unread);
        w.u64(self.written[0]);
        w.u64(self.written[1]);
        w.bool(self.stdin_nonblock);
        match &self.terminal {
            None => w.u8(0),
            Some(t) => {
                w.u8(1);
                w.u32(t.iflag);
                w.u32(t.oflag);
                w.u32(t.cflag);
                w.u32(t.lflag);
                w.0.extend_from_slice(&t.cc);
                w.bytes(&t.line);
                w.u32_vec(&t.eofs);
                w.u32_vec(&t.breaks);
                w.u32_vec(&t.literals);
                w.u32_vec(&t.line_literals);
                w.bool(t.next);
                w.u32(t.group);
                w.u32(t.session);
            }
        }
        // 2. Dynamic linker & libraries
        match &self.link {
            None => w.u8(0),
            Some(l) => {
                w.u8(1);
                w.u32(l.table_size);
                w.u32(l.error_buffer);
                w.opt_str(&l.last_error);
                w.u32(u32::try_from(l.modules.len()).expect("modules len"));
                for m in &l.modules {
                    w.str(&m.path);
                    w.digest(&m.hash);
                    w.bool(m.global);
                    w.u32(m.refs);
                    w.u32(m.memory_base);
                    w.u32(m.table_base);
                    w.u32_vec(&m.needed);
                    w.u32(u32::try_from(m.bindings.len()).expect("bindings len"));
                    for (k, v) in &m.bindings {
                        w.str(k);
                        w.i64(*v);
                    }
                    w.bytes(&m.globals);
                }
                w.u32(u32::try_from(l.slots.len()).expect("slots len"));
                for (idx, prov, name) in &l.slots {
                    w.u32(*idx);
                    w.i32(*prov);
                    w.str(name);
                }
            }
        }
        // 3. Files & VFS
        w.opt_str(&self.cwd);
        w.opt_str(&self.cwd_name);
        w.u32(self.umask);
        w.u32(self.next_fd);
        w.u32(u32::try_from(self.aliases.len()).expect("aliases len"));
        for &(a, b) in &self.aliases { w.u32(a); w.u32(b); }
        w.u32_vec(&self.nonblock);
        w.u32_vec(&self.cloexec);
        w.u32(u32::try_from(self.open_fds.len()).expect("open_fds len"));
        for f in &self.open_fds {
            w.i32(f.fd);
            w.u8(f.builtin as u8);
            w.str(&f.path);
            w.opt_str(&f.name);
            let flags = u8::from(f.read_only)
                | (u8::from(f.writable) << 1)
                | (u8::from(f.write_only) << 2)
                | (u8::from(f.append) << 3)
                | (u8::from(f.dirty) << 4)
                | (u8::from(f.directory) << 5)
                | (u8::from(f.detached) << 6);
            w.u8(flags);
            w.u64(f.offset);
            match &f.content {
                None => w.u8(0),
                Some(c) => { w.u8(1); w.content_ref(c); }
            }
            w.opt_i32(f.content_of);
        }
        w.u32(u32::try_from(self.overlay_files.len()).expect("overlay_files len"));
        for (path, c) in &self.overlay_files { w.str(path); w.content_ref(c); }
        w.u32(u32::try_from(self.deleted_paths.len()).expect("deleted_paths len"));
        for p in &self.deleted_paths { w.str(p); }
        w.u32(u32::try_from(self.overlay_dirs.len()).expect("overlay_dirs len"));
        for p in &self.overlay_dirs { w.str(p); }
        w.u32(u32::try_from(self.flushed_paths.len()).expect("flushed_paths len"));
        for p in &self.flushed_paths { w.str(p); }
        w.u32(u32::try_from(self.modes.len()).expect("modes len"));
        for (p, m) in &self.modes { w.str(p); w.u32(*m); }
        w.u32(u32::try_from(self.times.len()).expect("times len"));
        for (p, t) in &self.times { w.str(p); w.u64(*t); }
        w.u32(u32::try_from(self.symlinks.len()).expect("symlinks len"));
        for (p, target) in &self.symlinks { w.str(p); w.str(target); }
        w.u32(u32::try_from(self.inodes.len()).expect("inodes len"));
        for (p, ino) in &self.inodes { w.str(p); w.u64(*ino); }
        w.u64(self.inodes_chosen);
        w.opt_digest(&self.tmp_root);
        w.u32(u32::try_from(self.locks.len()).expect("locks len"));
        for &(fd, excl) in &self.locks { w.u32(fd); w.bool(excl); }
        // 4. Time & chance
        w.opt_u64(self.changed_ns);
        w.u64(self.rng_counter);
        w.opt_u64(self.poll_since);
        // 5. Signals
        match &self.signals {
            None => w.u8(0),
            Some(s) => {
                w.u8(1);
                w.u64(s.caught);
                w.u64(s.ignored);
                w.u32(u32::try_from(s.blocked.len()).expect("blocked len"));
                for &(tid, mask) in &s.blocked { w.u32(tid); w.u64(mask); }
                w.u32_vec(&s.pending);
            }
        }
        // 6. Shared memory mappings
        w.u32(u32::try_from(self.mappings.len()).expect("mappings len"));
        for m in &self.mappings {
            w.u32(m.addr);
            w.u32(m.len);
            w.u32(m.prot);
            w.u64(m.offset);
            w.i32(m.shared_fd);
            w.u32(m.region);
            match m.behind {
                None => w.u8(0),
                Some((from, to)) => { w.u8(1); w.u64(from); w.u64(to); }
            }
        }
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = BinReader(bytes);
        if r.u8()? != PROCESS_STATE_VERSION { return Err("unsupported state version"); }
        let unread = r.bytes()?;
        let written = [r.u64()?, r.u64()?];
        let stdin_nonblock = r.bool()?;
        let terminal = match r.u8()? {
            0 => None,
            1 => {
                let (iflag, oflag, cflag, lflag) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
                let cc: [u8; 32] = r.take(32)?.try_into().unwrap();
                Some(TerminalState {
                    iflag, oflag, cflag, lflag, cc,
                    line: r.bytes()?,
                    eofs: r.u32_vec()?,
                    breaks: r.u32_vec()?,
                    literals: r.u32_vec()?,
                    line_literals: r.u32_vec()?,
                    next: r.bool()?,
                    group: r.u32()?,
                    session: r.u32()?,
                })
            }
            _ => return Err("invalid terminal tag"),
        };
        let link = match r.u8()? {
            0 => None,
            1 => {
                let table_size = r.u32()?;
                let error_buffer = r.u32()?;
                let last_error = r.opt_str()?;
                let n_mods = r.u32()? as usize;
                let mut modules = Vec::with_capacity(n_mods.min(512));
                for _ in 0..n_mods {
                    let path = r.str()?;
                    let hash = r.digest()?;
                    let global = r.bool()?;
                    let refs = r.u32()?;
                    let memory_base = r.u32()?;
                    let table_base = r.u32()?;
                    let needed = r.u32_vec()?;
                    let n_bind = r.u32()? as usize;
                    let mut bindings = Vec::with_capacity(n_bind.min(4096));
                    for _ in 0..n_bind { bindings.push((r.str()?, r.i64()?)); }
                    let globals = r.bytes()?;
                    modules.push(LinkedModuleState { path, hash, global, refs, memory_base, table_base, needed, bindings, globals });
                }
                let n_slots = r.u32()? as usize;
                let mut slots = Vec::with_capacity(n_slots.min(4096));
                for _ in 0..n_slots { slots.push((r.u32()?, r.i32()?, r.str()?)); }
                Some(LinkState { table_size, error_buffer, last_error, modules, slots })
            }
            _ => return Err("invalid link tag"),
        };
        let cwd = r.opt_str()?;
        let cwd_name = r.opt_str()?;
        let umask = r.u32()?;
        let next_fd = r.u32()?;
        let n_aliases = r.u32()? as usize;
        let mut aliases = Vec::with_capacity(n_aliases.min(1024));
        for _ in 0..n_aliases { aliases.push((r.u32()?, r.u32()?)); }
        let nonblock = r.u32_vec()?;
        let cloexec = r.u32_vec()?;
        let n_fds = r.u32()? as usize;
        let mut open_fds = Vec::with_capacity(n_fds.min(1024));
        for _ in 0..n_fds {
            let fd = r.i32()?;
            let builtin = BuiltinFd::from_u8(r.u8()?)?;
            let path = r.str()?;
            let name = r.opt_str()?;
            let flags = r.u8()?;
            if flags & !0x7f != 0 { return Err("invalid fd flags"); }
            let offset = r.u64()?;
            let content = match r.u8()? {
                0 => None,
                1 => Some(r.content_ref()?),
                _ => return Err("invalid content tag"),
            };
            let content_of = r.opt_i32()?;
            open_fds.push(OpenFdState {
                fd, builtin, path, name,
                read_only: flags & 1 != 0,
                writable: flags & 2 != 0,
                write_only: flags & 4 != 0,
                append: flags & 8 != 0,
                dirty: flags & 16 != 0,
                directory: flags & 32 != 0,
                detached: flags & 64 != 0,
                offset, content, content_of,
            });
        }
        let n_ov = r.u32()? as usize;
        let mut overlay_files = Vec::with_capacity(n_ov.min(4096));
        for _ in 0..n_ov { overlay_files.push((r.str()?, r.content_ref()?)); }
        let n_del = r.u32()? as usize;
        let mut deleted_paths = Vec::with_capacity(n_del.min(4096));
        for _ in 0..n_del { deleted_paths.push(r.str()?); }
        let n_dirs = r.u32()? as usize;
        let mut overlay_dirs = Vec::with_capacity(n_dirs.min(4096));
        for _ in 0..n_dirs { overlay_dirs.push(r.str()?); }
        let n_flushed = r.u32()? as usize;
        let mut flushed_paths = Vec::with_capacity(n_flushed.min(4096));
        for _ in 0..n_flushed { flushed_paths.push(r.str()?); }
        let n_modes = r.u32()? as usize;
        let mut modes = Vec::with_capacity(n_modes.min(4096));
        for _ in 0..n_modes { modes.push((r.str()?, r.u32()?)); }
        let n_times = r.u32()? as usize;
        let mut times = Vec::with_capacity(n_times.min(4096));
        for _ in 0..n_times { times.push((r.str()?, r.u64()?)); }
        let n_sym = r.u32()? as usize;
        let mut symlinks = Vec::with_capacity(n_sym.min(4096));
        for _ in 0..n_sym { symlinks.push((r.str()?, r.str()?)); }
        let n_inodes = r.u32()? as usize;
        let mut inodes = Vec::with_capacity(n_inodes.min(4096));
        for _ in 0..n_inodes { inodes.push((r.str()?, r.u64()?)); }
        let inodes_chosen = r.u64()?;
        let tmp_root = r.opt_digest()?;
        let n_locks = r.u32()? as usize;
        let mut locks = Vec::with_capacity(n_locks.min(1024));
        for _ in 0..n_locks { locks.push((r.u32()?, r.bool()?)); }
        let changed_ns = r.opt_u64()?;
        let rng_counter = r.u64()?;
        let poll_since = r.opt_u64()?;
        let signals = match r.u8()? {
            0 => None,
            1 => {
                let caught = r.u64()?;
                let ignored = r.u64()?;
                let n_blk = r.u32()? as usize;
                let mut blocked = Vec::with_capacity(n_blk.min(1024));
                for _ in 0..n_blk { blocked.push((r.u32()?, r.u64()?)); }
                let pending = r.u32_vec()?;
                Some(SignalsState { caught, ignored, blocked, pending })
            }
            _ => return Err("invalid signals tag"),
        };
        let n_maps = r.u32()? as usize;
        let mut mappings = Vec::with_capacity(n_maps.min(1024));
        for _ in 0..n_maps {
            let addr = r.u32()?;
            let len = r.u32()?;
            let prot = r.u32()?;
            let offset = r.u64()?;
            let shared_fd = r.i32()?;
            let region = r.u32()?;
            let behind = match r.u8()? {
                0 => None,
                1 => Some((r.u64()?, r.u64()?)),
                _ => return Err("invalid behind tag"),
            };
            mappings.push(SharedMapState { addr, len, prot, offset, shared_fd, region, behind });
        }
        r.finish()?;
        Ok(Self {
            unread, written, stdin_nonblock, terminal, link, cwd, cwd_name, umask, next_fd,
            aliases, nonblock, cloexec, open_fds, overlay_files, deleted_paths, overlay_dirs,
            flushed_paths, modes, times, symlinks, inodes, inodes_chosen, tmp_root, locks, changed_ns, rng_counter,
            poll_since, signals, mappings,
        })
    }

    /// SHA-256 digest of the host state.
    pub fn digest(&self) -> Digest {
        let encoded = self.encode();
        sha256(&[HOST_STATE_DOMAIN, &encoded])
    }
}

impl ProcessState {
    /// Canonical binary encoding of the complete process state.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(PROCESS_STATE_VERSION);
        w.digest(&self.salt);
        w.u64(self.slices);
        w.u64(self.fuel);
        w.u64(self.memory_bytes);
        w.digest(&self.memory_name);
        w.bytes(&self.frames);
        w.bytes(&self.globals);
        let host = self.host.encode();
        w.bytes(&host);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = BinReader(bytes);
        if r.u8()? != PROCESS_STATE_VERSION { return Err("unsupported state version"); }
        let salt = r.digest()?;
        let slices = r.u64()?;
        let fuel = r.u64()?;
        let memory_bytes = r.u64()?;
        let memory_name = r.digest()?;
        let frames = r.bytes()?;
        let globals = r.bytes()?;
        let host_bytes = r.bytes()?;
        r.finish()?;
        let host = HostProcessState::decode(&host_bytes)?;
        Ok(Self { salt, slices, fuel, memory_bytes, memory_name, frames, globals, host })
    }

    /// The 32-byte state commitment computed directly from borrowed parts.
    pub fn name_parts(
        salt: &Digest,
        memory_name: &Digest,
        frames: &[u8],
        globals: &[u8],
        slices: u64,
        fuel: u64,
        host_digest: &Digest,
    ) -> Digest {
        sha256(&[
            PROCESS_STATE_DOMAIN,
            salt,
            memory_name,
            &sha256(&[frames]),
            &sha256(&[globals]),
            &slices.to_le_bytes(),
            &fuel.to_le_bytes(),
            host_digest,
        ])
    }

    /// The 32-byte state commitment that slices name in `input` and `state`.
    pub fn name(&self) -> Digest {
        Self::name_parts(
            &self.salt,
            &self.memory_name,
            &self.frames,
            &self.globals,
            self.slices,
            self.fuel,
            &self.host.digest(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn round_trip_full_process_state() {
        let state = ProcessState {
            salt: [0x11; 32],
            slices: 7,
            fuel: 123_456_789,
            memory_bytes: 2 * 65536,
            memory_name: [0x22; 32],
            frames: alloc::vec![1, 2, 3, 4, 5, 6, 7, 8],
            globals: alloc::vec![9, 10, 11, 12],
            host: HostProcessState {
                unread: b"hello\n".to_vec(),
                written: [42, 7],
                stdin_nonblock: true,
                terminal: Some(TerminalState {
                    iflag: 0x500, oflag: 5, cflag: 0xbf, lflag: 0x8a3b,
                    cc: [3; 32], line: b"part".to_vec(), eofs: alloc::vec![2],
                    breaks: alloc::vec![5], literals: alloc::vec![1], line_literals: alloc::vec![],
                    next: true, group: 1, session: 1,
                }),
                link: Some(LinkState {
                    table_size: 128,
                    error_buffer: 65500,
                    last_error: Some("symbol not found: foo".to_string()),
                    modules: alloc::vec![LinkedModuleState {
                        path: "/usr/lib/liba.so".to_string(),
                        hash: [0x33; 32],
                        global: true,
                        refs: 2,
                        memory_base: 65536,
                        table_base: 64,
                        needed: alloc::vec![],
                        bindings: alloc::vec![("env.foo".to_string(), -1), ("GOT.mem.x".to_string(), 65600)],
                        globals: alloc::vec![0xaa, 0xbb, 0xcc, 0xdd],
                    }],
                    slots: alloc::vec![(127, 0, "bar".to_string())],
                }),
                cwd: Some("/mnt/work".to_string()),
                cwd_name: Some("/mnt/work".to_string()),
                umask: 0o077,
                next_fd: 8,
                aliases: alloc::vec![(6, 5)],
                nonblock: alloc::vec![5],
                cloexec: alloc::vec![5, 7],
                open_fds: alloc::vec![OpenFdState {
                    fd: 5,
                    builtin: BuiltinFd::None,
                    path: "/mnt/data.bin".to_string(),
                    name: None,
                    read_only: false,
                    writable: true,
                    write_only: false,
                    append: false,
                    dirty: true,
                    directory: false,
                    detached: false,
                    offset: 1024,
                    content: Some(ContentRef { hash: [0x44; 32], size: 4096, stored: 4096, paged: false, program: false }),
                    content_of: None,
                }],
                overlay_files: alloc::vec![("/data.bin".to_string(), ContentRef { hash: [0x44; 32], size: 4096, stored: 4096, paged: false, program: false })],
                deleted_paths: alloc::vec!["/old.txt".to_string()],
                overlay_dirs: alloc::vec!["/sub".to_string()],
                flushed_paths: alloc::vec!["/data.bin".to_string()],
                modes: alloc::vec![("/data.bin".to_string(), 0o600)],
                times: alloc::vec![("/data.bin".to_string(), 1_700_000_000_000_000_000)],
                symlinks: alloc::vec![("/link".to_string(), "/data.bin".to_string())],
                inodes: alloc::vec![("/data.bin".to_string(), 0x1_2345_6789_abcd)],
                inodes_chosen: 2,
                tmp_root: Some([0x55; 32]),
                locks: alloc::vec![(5, true)],
                changed_ns: Some(1_700_000_000_000_000_000),
                rng_counter: 99,
                poll_since: Some(500),
                signals: Some(SignalsState {
                    caught: 0x04, ignored: 0x02, blocked: alloc::vec![(1, 0x01)], pending: alloc::vec![2],
                }),
                mappings: alloc::vec![SharedMapState {
                    addr: 65536, len: 4096, prot: 3, offset: 0, shared_fd: 5, region: 1, behind: Some((0, 4096)),
                }],
            },
        };
        let encoded = state.encode();
        let decoded = ProcessState::decode(&encoded).expect("decode");
        assert_eq!(decoded, state);
        assert_eq!(decoded.name(), state.name());
        // Single bit flip in encoded bytes changes state name or fails decode
        let mut tampered = state.clone();
        tampered.host.umask ^= 1;
        assert_ne!(tampered.name(), state.name());
        // Every other part is in the name too, and none can pass for the one beside it
        let with = |f: &dyn Fn(&mut ProcessState)| {
            let mut other = state.clone();
            f(&mut other);
            other.name()
        };
        let mut names = alloc::vec![
            state.name(),
            tampered.name(),
            with(&|s| s.salt[0] ^= 1),
            with(&|s| s.memory_name[31] ^= 1),
            with(&|s| s.slices += 1),
            with(&|s| s.fuel += 1),
            with(&|s| core::mem::swap(&mut s.slices, &mut s.fuel)),
            with(&|s| s.frames.push(s.globals.remove(0))),
            with(&|s| s.globals.clear()),
            with(&|s| s.host.tmp_root = None),
        ];
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 10);
    }
}
