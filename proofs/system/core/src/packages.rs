//! The packages of a run as its programs see them (`PackageMounts` in `packages/materializer/src/wasi-proc-v3-vfs.ts`): `/pkg`
//! holds them, `/bin` and `/usr/bin` their commands as files, and `/usr` what they have in `include`, `lib` and `share`.
//!
//! Which packages there are, by name and reference, stands in the statement with the invocation. So what is seen here follows
//! from the statement alone and is no read of the drive: every node is opened by the hash that a package leads to. A package
//! that the runtime would take for something else, or not at all, is refused by name.

use crate::cas::hex;
use crate::cbor::{self, Map, Value};
use crate::content::{CasNode, Content, Hash, Nodes, Stored};
use crate::host::Stop;
use crate::json::js_cmp;
use crate::vfs::{digest_str, parse_cas_ref, parse_hex32, DirItem, NodeKind};
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

/// `SHARED_DIRS`, with the inodes of `/usr`'s directories.
const SHARED: [(&str, i64); 3] = [("include", 24), ("lib", 25), ("share", 26)];
const USR_INO: i64 = 21;
const BIN_INO: i64 = 22;

const BUILTINS: [&str; 9] = [
    "chronolog:crypto", "chronolog:cas", "chronolog:blob", "chronolog:sqlite", "chronolog:wasm", "chronolog:pages", "chronolog:prolly", "chronolog:machine",
    "chronolog:derive",
];

/// One file of a package: where its path stands in the node, and which link its content is.
struct Row {
    at: u32,
    len: u32,
    link: u32,
}

/// What a package or tree node lists, by the bytes of the paths.
struct Index {
    node: Rc<CasNode>,
    rows: Vec<Row>,
}

/// A path as `normalizePosixPath` leaves it.
fn is_plain(path: &str) -> bool {
    (path.len() <= 512 || path.encode_utf16().count() <= 512) && !path.contains(['\\', '\0']) && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}
fn within(text: &str, least: usize, most: usize) -> bool {
    let len = text.encode_utf16().count();
    (least..=most).contains(&len)
}

impl Index {
    fn of(node: &Rc<CasNode>, files: &Map) -> Option<Index> {
        let mut rows = Vec::with_capacity(files.len());
        for (path, file) in files.entries() {
            let text = path.text().filter(|path| is_plain(path))?;
            let link = node.links.binary_search(&parse_cas_ref(file.text()?)?).ok()?;
            rows.push(Row { at: (path.at() + path.bytes() - text.len()) as u32, len: text.len() as u32, link: link as u32 });
        }
        rows.sort_unstable_by(|a, b| slice(node, a).cmp(slice(node, b)));
        Some(Index { node: node.clone(), rows })
    }
    /// The one file of a package that is a program itself.
    fn program(name: &str, hash: Hash) -> Index {
        let bytes = alloc::format!("{name}.wasm").into_bytes();
        let rows = alloc::vec![Row { at: 0, len: bytes.len() as u32, link: 0 }];
        Index { node: Rc::new(CasNode { bytes, links: alloc::vec![hash] }), rows }
    }
    fn path(&self, row: &Row) -> &[u8] {
        slice(&self.node, row)
    }
    fn file(&self, path: &str) -> Option<Hash> {
        let row = self.rows.binary_search_by(|row| self.path(row).cmp(path.as_bytes())).ok()?;
        Some(self.node.links[self.rows[row].link as usize])
    }
    /// The files whose paths begin with `prefix`.
    fn below(&self, prefix: &str) -> &[Row] {
        let prefix = prefix.as_bytes();
        let from = self.rows.partition_point(|row| self.path(row) < prefix);
        let len = self.rows[from..].partition_point(|row| self.path(row).starts_with(prefix));
        &self.rows[from..from + len]
    }
    fn is_dir(&self, path: &str) -> bool {
        path.is_empty() || !self.below(&alloc::format!("{path}/")).is_empty()
    }
    /// The names in the directory `path`, `""` being the first one.
    fn names(&self, path: &str, out: &mut BTreeMap<String, NodeKind>) -> Result<(), Stop> {
        let prefix = if path.is_empty() { String::new() } else { alloc::format!("{path}/") };
        let mut rows = self.below(&prefix);
        while let Some(row) = rows.first() {
            let rest = &self.path(row)[prefix.len()..];
            let (name, kind) = match rest.iter().position(|c| *c == b'/') {
                None => (rest, NodeKind::File),
                Some(end) => (&rest[..end], NodeKind::Dir),
            };
            let name = String::from(core::str::from_utf8(name).expect("a path is text"));
            rows = match kind {
                NodeKind::Dir => {
                    let own = alloc::format!("{prefix}{name}/");
                    &rows[rows.partition_point(|row| self.path(row).starts_with(own.as_bytes()))..]
                }
                _ => &rows[1..],
            };
            if out.insert(name.clone(), kind).is_some_and(|before| before != kind) {
                return Err(both(&name));
            }
        }
        Ok(())
    }
}
fn slice<'a>(node: &'a CasNode, row: &Row) -> &'a [u8] {
    &node.bytes[row.at as usize..(row.at + row.len) as usize]
}

/// The runtime tells such a path from one and the other by the way it is asked.
fn both(path: &str) -> Stop {
    Stop::Unsupported(alloc::format!("package_both (a package in which {path} is a file and a directory)"))
}

/// A mounted package (`PackageMount`).
struct Mount {
    own: Index,
    /// The library's tree (`tool.libRoot`), and its files once the run looked below `/lib`.
    lib: Option<Hash>,
    library: Option<Rc<Index>>,
    bin: Vec<(String, String)>,
    entry: Option<String>,
    /// Whether starting it runs something (`programEntryOf`).
    runs: bool,
}

/// `tryDecodePackageNode`. `None` for a node that says it is a package and isn't one of today's.
fn package(node: &Rc<CasNode>, root: &Map) -> Option<Mount> {
    let [builtins, dependencies, exports, files, _, name, runtime, tool, version, wasm] =
        root.fields(["builtins", "dependencies", "exports", "files", "format", "name", "runtime", "tool", "version", "wasm"])?;
    let linked = |reference: &str| Some(node.links.binary_search(&parse_cas_ref(reference)?).is_ok()).filter(|linked| *linked);
    let runtime = runtime?.text().filter(|r| matches!(*r, "esm-quickjs" | "wasm-pure" | "hybrid" | "wasi-proc-v3"))?;
    for (text, most) in [(name, 256), (version, 128)] {
        if !text.is_none_or(|v| v.text().is_some_and(|text| within(text, 1, most))) {
            return None;
        }
    }
    let own = Index::of(node, &files?.map()?).filter(|own| !own.rows.is_empty())?;
    let exports = exports?.map()?.texts()?;
    if !exports.iter().all(|(path, file)| (*path == "." || path.starts_with("./")) && own.file(file).is_some()) || (exports.is_empty() && matches!(runtime, "esm-quickjs" | "hybrid")) {
        return None;
    }
    for (name, reference) in dependencies?.map()?.texts()? {
        if !within(name, 1, 256) || name.starts_with(['.', '/']) {
            return None;
        }
        linked(reference)?;
    }
    if !builtins?.array()?.all(|b| b.text().is_some_and(|b| BUILTINS.contains(&b))) {
        return None;
    }
    let entry = match wasm {
        None if runtime == "wasm-pure" => return None,
        None => None,
        Some(wasm) => {
            let [abi, entry] = wasm.map()?.fields(["abi", "entry"])?;
            abi?.text().filter(|abi| matches!(*abi, "chronolog-wasm/v1" | "wasi-proc-v3"))?;
            Some(String::from(entry?.text().filter(|entry| own.file(entry).is_some())?))
        }
    };
    let runs = entry.is_some() || exports.iter().any(|(path, _)| *path == ".");
    let mut mount = Mount { own, lib: None, library: None, bin: Vec::new(), entry, runs };
    let Some(tool) = tool else { return Some(mount) };
    let [bin, builds, continuation, description, env, lib_root, limits, schema] =
        tool.map()?.fields(["bin", "builds", "continuation", "description", "env", "libRoot", "limits", "schema"])?;
    let texts = |map: Option<Value<'_>>| map.map_or(Some(Vec::new()), |map| map.map()?.texts().map(|all| all.into_iter().map(|(k, v)| (String::from(k), String::from(v))).collect()));
    for (command, file) in texts(bin)? {
        if !(1..=64).contains(&command.len()) || !command.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c)) || mount.own.file(&file).is_none() {
            return None;
        }
        mount.bin.push((command, file));
        mount.runs = true;
    }
    if let Some(root) = lib_root {
        linked(root.text()?)?;
        mount.lib = parse_cas_ref(root.text()?);
    }
    if !texts(env)?.iter().all(|(name, value)| within(name, 1, 128) && within(value, 0, 4096)) || !description.is_none_or(|d| d.text().is_some_and(|d| within(d, 0, 512))) {
        return None;
    }
    if let Some(limits) = limits {
        let [fuel, memory] = limits.map()?.fields(["maxFuel", "maxMemoryBytes"])?;
        let memory_fits = |m: Value| m.uint().is_some_and(|m| (65_536..=1 << 32).contains(&m) && m % 65_536 == 0);
        if (fuel.is_none() && memory.is_none()) || !fuel.is_none_or(|f| f.uint().is_some_and(|f| f > 0)) || !memory.is_none_or(memory_fits) {
            return None;
        }
    }
    for (command, build) in texts(continuation)? {
        if !mount.bin.iter().any(|(name, _)| *name == command) {
            return None;
        }
        linked(&build)?;
    }
    // Those are no links
    if !texts(builds)?.iter().all(|(key, build)| parse_hex32(key).is_some() && parse_cas_ref(build).is_some()) {
        return None;
    }
    // At most 1,000,000 values, each at least a byte
    schema.is_none_or(|schema| schema.bytes() <= 1_000_000 && !schema.has_fraction()).then_some(mount)
}

/// `treeNodeOf(node).entries`.
fn tree(node: &Rc<CasNode>, root: &Map) -> Option<Index> {
    let [entries, _] = root.fields(["entries", "format"])?;
    Index::of(node, &entries?.map()?)
}

/// The files of the tree `hash` (`decodeTreeNode`), by their paths.
pub(crate) fn tree_files(nodes: &Nodes, hash: &Hash) -> Result<Vec<(String, Hash)>, Stop> {
    let index = tree_node(nodes.get(hash)?).ok_or_else(|| unusual("tree", hash))?;
    Ok(index.rows.iter().map(|row| (String::from(core::str::from_utf8(index.path(row)).expect("a path is text")), index.node.links[row.link as usize])).collect())
}
fn tree_node(node: &Rc<CasNode>) -> Option<Index> {
    let doc = cbor::Doc::of(&node.bytes)?;
    let root = doc.root().map()?;
    let [_, format] = root.fields(["entries", "format"])?;
    if format?.text()? == "chronolog-tree/v1" { tree(node, &root) } else { None }
}

fn unusual(what: &str, hash: &Hash) -> Stop {
    Stop::Unsupported(alloc::format!("package_form (the node {} is no {what} in the usual form)", hex(hash)))
}

impl Mount {
    fn of(nodes: &Nodes, name: &str, hash: Hash) -> Result<Mount, Stop> {
        let node = nodes.get(&hash)?;
        let plain = |own, runs| Mount { own, lib: None, library: None, bin: Vec::new(), entry: None, runs };
        if node.bytes.starts_with(b"\0asm") {
            return Ok(plain(Index::program(name, hash), true));
        }
        let doc = cbor::Doc::of(&node.bytes).ok_or_else(|| unusual("package", &hash))?;
        let root = doc.root().map().ok_or_else(|| unusual("package", &hash))?;
        let format = root.entries().find(|(key, _)| key.text() == Some("format")).and_then(|(_, format)| format.text());
        match format {
            Some("chronolog-pkg/v1") => package(node, &root),
            Some("chronolog-tree/v1") => tree(node, &root).map(|own| plain(own, false)),
            // A program in several chunks: its branch is read with the file
            Some("chronolog-blob/v1") => Some(plain(Index::program(name, hash), true)),
            _ => None,
        }
        .ok_or_else(|| unusual("package", &hash))
    }

    /// The blob of the file at `path`: the library's own files go before the package's.
    fn file(&self, path: &str) -> Option<Hash> {
        path.strip_prefix("lib/").and_then(|below| self.library.as_ref()?.file(below)).or_else(|| self.own.file(path))
    }
    fn is_dir(&self, path: &str) -> bool {
        self.own.is_dir(path)
            || match &self.lib {
                Some(_) if path == "lib" => true,
                Some(_) => path.strip_prefix("lib/").is_some_and(|below| self.library.as_ref().is_some_and(|library| library.is_dir(below))),
                None => false,
            }
    }
    /// The names in the directory `path`: those of the package itself, and with `library` its library's.
    fn names(&self, path: &str, library: bool) -> Result<BTreeMap<String, NodeKind>, Stop> {
        let mut out = BTreeMap::new();
        self.own.names(path, &mut out)?;
        if path.is_empty() && self.lib.is_some() && out.insert(String::from("lib"), NodeKind::Dir) == Some(NodeKind::File) {
            return Err(both("lib"));
        }
        if let Some(files) = self.library.as_ref().filter(|_| library) {
            if let Some(below) = if path == "lib" { Some("") } else { path.strip_prefix("lib/") } {
                files.names(below, &mut out)?;
            }
        }
        Ok(out)
    }
}

/// What a program finds at a path.
pub enum Seen {
    Dir { ino: i64 },
    File { ino: i64, content: Content, /** A command, as `/bin` has it. */ executable: bool },
}

pub struct Packages {
    pub nodes: Rc<Nodes>,
    refs: BTreeMap<String, String>,
    path_inodes: bool,
    mounts: BTreeMap<String, Mount>,
    libraries: BTreeMap<Hash, Rc<Index>>,
    /// The packages with files of their own in `SHARED`, in the order of their names.
    sharing: Option<Vec<String>>,
}

/// `/<package>/<path>` as its two parts.
fn parts(sub: &str) -> (&str, &str) {
    sub[1..].split_once('/').unwrap_or((&sub[1..], ""))
}
fn joined(dir: &str, name: &str) -> String {
    if dir == "/" { alloc::format!("/{name}") } else { alloc::format!("{dir}/{name}") }
}
fn item(name: String, kind: NodeKind, ino: i64) -> DirItem {
    DirItem { name, kind, ino, fifo: false }
}

impl Packages {
    pub fn new(nodes: Rc<Nodes>, refs: Vec<(String, String)>, path_inodes: bool) -> Packages {
        Packages { nodes, refs: refs.into_iter().collect(), path_inodes, mounts: BTreeMap::new(), libraries: BTreeMap::new(), sharing: None }
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.refs.keys().cloned().collect();
        names.sort_by(|a, b| js_cmp(a, b));
        names
    }

    fn inode(&self, path: &str, legacy: i64) -> i64 {
        if !self.path_inodes {
            return legacy;
        }
        let digest = digest_str(&alloc::format!("/pkg{path}"));
        (1 << 48) + i64::from_str_radix(&digest[..12], 16).expect("hex")
    }

    /// `#index`: the package `name`, with its library's files when the run looks `below` its `/lib`.
    fn mount(&mut self, name: &str, below: bool) -> Result<Option<&Mount>, Stop> {
        if !self.mounts.contains_key(name) {
            let Some(reference) = self.refs.get(name) else { return Ok(None) };
            let hash = parse_cas_ref(reference).ok_or_else(|| Stop::Fault(String::from("CAS_REF_INVALID")))?;
            self.mounts.insert(String::from(name), Mount::of(&self.nodes, name, hash)?);
        }
        let mount = self.mounts.get_mut(name).expect("a mounted package");
        if let (Some(lib), None, true) = (mount.lib, &mount.library, below) {
            if !self.libraries.contains_key(&lib) {
                let index = tree_node(self.nodes.get(&lib)?);
                self.libraries.insert(lib, Rc::new(index.ok_or_else(|| unusual("tree", &lib))?));
            }
            mount.library = self.libraries.get(&lib).cloned();
        }
        Ok(Some(mount))
    }

    fn open(&self, hash: Hash, sub: &str, executable: bool) -> Result<Seen, Stop> {
        Ok(Seen::File { ino: self.inode(sub, 5), content: Stored::blob(&self.nodes, hash)?.into(), executable })
    }

    /// `command`: the program that the command `name` runs, as a file.
    pub fn command(&mut self, name: &str) -> Result<Option<Seen>, Stop> {
        let Some(mount) = self.mount(name, false)? else { return Ok(None) };
        let path = mount.bin.iter().find(|(command, _)| command == name).map(|(_, file)| file.clone());
        let path = path.or_else(|| mount.entry.clone()).unwrap_or_else(|| alloc::format!("{name}.wasm"));
        match mount.file(&path) {
            None => Ok(None),
            Some(hash) => self.open(hash, &alloc::format!("/{name}/{path}"), true).map(Some),
        }
    }

    /// Whether the package `name` is only files, with no program to start.
    pub fn only_files(&mut self, name: &str) -> Result<bool, Stop> {
        Ok(self.mount(name, false)?.is_some_and(|mount| !mount.runs))
    }

    /// `stat`: what is at `sub`, a path below `/pkg`.
    pub fn stat(&mut self, sub: &str) -> Result<Option<Seen>, Stop> {
        if sub == "/" {
            return Ok(Some(Seen::Dir { ino: 3 }));
        }
        let (name, path) = parts(sub);
        let Some(mount) = self.mount(name, path.starts_with("lib/"))? else { return Ok(None) };
        let (dir, file) = (mount.is_dir(path), mount.file(path));
        match file {
            Some(_) if dir => Err(both(sub)),
            Some(hash) => self.open(hash, sub, false).map(Some),
            None => Ok(dir.then(|| Seen::Dir { ino: self.inode(sub, 4) })),
        }
    }

    /// `readdir`: what the directory `sub` below `/pkg` holds.
    pub fn list(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        if sub == "/" {
            return Ok(Some(self.names().into_iter().enumerate().map(|(i, name)| {
                let ino = self.inode(&joined("/", &name), 100 + i as i64);
                item(name, NodeKind::Dir, ino)
            }).collect()));
        }
        let (name, path) = parts(sub);
        let Some(mount) = self.mount(name, path == "lib" || path.starts_with("lib/"))? else { return Ok(None) };
        if !mount.is_dir(path) {
            return Ok(None);
        }
        if mount.file(path).is_some() {
            return Err(both(sub));
        }
        let mut names: Vec<(String, NodeKind)> = mount.names(path, true)?.into_iter().collect();
        names.sort_by(|a, b| js_cmp(&a.0, &b.0));
        Ok(Some(names.into_iter().enumerate().map(|(i, (name, kind))| {
            let ino = self.inode(&joined(sub, &name), 200 + i as i64);
            item(name, kind, ino)
        }).collect()))
    }

    /// `/bin`, or a command in it.
    pub fn bin(&mut self, sub: &str) -> Result<Option<Seen>, Stop> {
        if sub == "/" { Ok(Some(Seen::Dir { ino: BIN_INO })) } else { self.command(&sub[1..]) }
    }
    pub fn list_bin(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        if sub != "/" {
            return Ok(None);
        }
        Ok(self.list("/")?.map(|all| all.into_iter().map(|entry| DirItem { kind: NodeKind::File, ..entry }).collect()))
    }

    /// `#sharing`
    fn sharing(&mut self) -> Result<Vec<String>, Stop> {
        if self.sharing.is_none() {
            let mut all = Vec::new();
            for name in self.names() {
                let mount = self.mount(&name, false)?.expect("a package by its name");
                if SHARED.iter().any(|(dir, _)| mount.own.is_dir(dir)) {
                    all.push(name);
                }
            }
            self.sharing = Some(all);
        }
        Ok(self.sharing.clone().unwrap_or_default())
    }

    /// `shared`: where `sub`, a path below `/usr`, is: in the first package that has it itself, and not in its library's tree.
    fn shared(&mut self, sub: &str) -> Result<Option<Seen>, Stop> {
        let path = &sub[1..];
        if !SHARED.iter().any(|(dir, _)| path.split('/').next() == Some(dir)) {
            return Ok(None);
        }
        for name in self.sharing()? {
            let mount = self.mount(&name, false)?.expect("a package by its name");
            if mount.own.file(path).is_some() || mount.own.is_dir(path) || (path == "lib" && mount.lib.is_some()) {
                return self.stat(&alloc::format!("/{name}{sub}"));
            }
        }
        Ok(None)
    }

    /// `/usr` and what is below it, but for `/usr/bin`.
    pub fn usr(&mut self, sub: &str) -> Result<Option<Seen>, Stop> {
        if sub == "/" {
            return Ok(Some(Seen::Dir { ino: USR_INO }));
        }
        match SHARED.iter().find(|(dir, _)| sub[1..] == **dir) {
            Some((_, ino)) => Ok(Some(Seen::Dir { ino: *ino })),
            None => self.shared(sub),
        }
    }
    pub fn list_usr(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        if sub == "/" {
            let dirs = [("bin", BIN_INO)].into_iter().chain(SHARED);
            return Ok(Some(dirs.map(|(name, ino)| item(String::from(name), NodeKind::Dir, ino)).collect()));
        }
        if !matches!(self.shared(sub)?, Some(Seen::Dir { .. })) {
            return Ok(SHARED.iter().any(|(dir, _)| sub[1..] == **dir).then(Vec::new));
        }
        let mut found: BTreeMap<String, DirItem> = BTreeMap::new();
        for package in self.sharing()? {
            let names = self.mount(&package, false)?.expect("a package by its name").names(&sub[1..], false)?;
            if !names.is_empty() && !self.path_inodes {
                return Err(Stop::Unsupported(String::from("package_inodes (a listing below /usr with inodes that go by the order of the files)")));
            }
            for (name, kind) in names {
                if !found.contains_key(&name) {
                    let ino = self.inode(&joined(&alloc::format!("/{package}{sub}"), &name), 0);
                    found.insert(name.clone(), item(name, kind, ino));
                }
            }
        }
        let mut all: Vec<DirItem> = found.into_values().collect();
        all.sort_by(|a, b| js_cmp(&a.name, &b.name));
        Ok(Some(all))
    }
}
