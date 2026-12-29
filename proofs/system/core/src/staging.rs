//! The drive commands that a run leaves (`stagedVfsCommands`): its small files in the command itself, the rest by reference,
//! and with everything by reference where the output would be too large otherwise.
//!
//! A reference is made here from the bytes that the run holds. Only a file that the run has not changed keeps the one by which
//! it was opened, which stands in the read set or in a package that the question names.

use crate::cas::{blob_dag_hash, cas_node_hash, cas_ref, hex};
use crate::content::{Content, Hash};
use crate::host::Stop;
use crate::json::{base64, js_cmp, Json};
use crate::vfs::{mode_of, parse_cas_ref, NodeKind, OverlayNode, PROVEN_FILE_BYTES};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::OnceCell;

/// `DRIVE_INLINE_WRITE_BYTES`: past it a file goes by reference.
const INLINE_BYTES: u64 = 16 * 1024;
/// `DRIVE_INLINE_WRITE_FILES`: more files than this all go by reference, however small. So do more deletes and times.
const INLINE_FILES: usize = 64;
/// `DRIVE_FILE_LIST_MAX_FILES` and `MAX_DRIVE_FILE_LIST_BYTES`: the most that one list of files holds.
const LIST_FILES: usize = 65_536;
const LIST_BYTES: usize = 4 * 1024 * 1024;
/// `CONTENT_LIST_LINKS`: a node with more links has them in groups.
const LIST_LINKS: usize = 64;

/// What a run did on the drive between two renames that the drive makes itself.
pub struct Phase {
    /// The paths that were there as the phase began and are deleted, the longest first. `anew`: only where every file goes by
    /// reference, as a directory stands there again.
    pub deleted: Vec<Deleted>,
    /// What it wrote, by path.
    pub written: Vec<Written>,
    /// The times to tell with this phase, where each is staged with its own.
    pub times: Option<BTreeMap<String, u64>>,
}
pub struct Deleted {
    pub path: String,
    pub anew: bool,
}
pub struct Written {
    path: String,
    node: OverlayNode,
    /// In slices: the inode that was chosen for it, which the command says (`inodes`).
    ino: Option<i64>,
    /// The reference of a file, and whether it is a page file's.
    named: OnceCell<(Hash, bool)>,
}

/// The phases that are over, and the renames between them.
pub enum Sealed {
    Phase(Phase),
    Move(Json),
}

fn string(s: &str) -> Json {
    Json::Str(String::from(s))
}
fn numbered<'a>(mut arguments: Vec<(&'a str, Json)>, ino: Option<i64>) -> Vec<(&'a str, Json)> {
    arguments.extend(ino.map(|ino| ("ino", Json::Int(ino))));
    arguments
}
pub fn command(name: &str, arguments: Vec<(&str, Json)>) -> Json {
    let arguments = arguments.into_iter().map(|(k, v)| (String::from(k), v)).collect();
    Json::Object(alloc::vec![(String::from("command"), string(name)), (String::from("arguments"), Json::Object(arguments))])
}

impl Written {
    pub fn new(path: String, node: OverlayNode, ino: Option<i64>) -> Written {
        Written { path, node, ino, named: OnceCell::new() }
    }

    fn named(&self) -> Result<(Hash, bool), Stop> {
        if let Some(named) = self.named.get() {
            return Ok(*named);
        }
        let named = match &self.node.bytes {
            Content::Stored(file) => file.named(),
            // The runtime stores a larger one in pages
            Content::Held(bytes) if bytes.len() as u64 > PROVEN_FILE_BYTES => return Err(Stop::Unsupported(String::from("large_file (a changed file past 16 MiB)"))),
            Content::Held(bytes) => (blob_dag_hash(bytes), false),
        };
        Ok(*self.named.get_or_init(|| named))
    }
}

/// A `DriveTreeFile`, by its whole path.
struct TreeFile<'a> {
    path: &'a str,
    hash: Hash,
    size: u64,
    mode: i64,
    time: Option<u64>,
    ino: Option<i64>,
}

impl Phase {
    /// `#phaseCommands`. `times` are those yet to be told: the files of a tree take theirs along.
    pub fn commands(&self, by_reference: bool, mut times: Option<&mut BTreeMap<String, u64>>, out: &mut Vec<Json>) -> Result<(), Stop> {
        let of = |kind: NodeKind| self.written.iter().filter(move |w| w.node.kind == kind);
        let inline_bytes = if by_reference || of(NodeKind::File).count() > INLINE_FILES { 0 } else { INLINE_BYTES };
        let (mut inline, mut writes, mut files) = (0, Vec::new(), Vec::new());
        for w in of(NodeKind::File) {
            let (path, size, mode) = (&w.path[..], w.node.bytes.len(), mode_of(&w.node));
            if inline_bytes > 0 && inline + size <= inline_bytes {
                inline += size;
                writes.push((path, "base64", Json::Str(base64(&w.node.bytes.whole()?)), mode, w.ino));
                continue;
            }
            match w.named()? {
                (hash, true) => writes.push((path, "pageRoot", Json::Str(cas_ref(&hash)), mode, w.ino)),
                (hash, false) => files.push(TreeFile { path, hash, size, mode, time: times.as_ref().and_then(|times| times.get(path).copied()), ino: w.ino }),
            }
        }
        if let [file] = &files[..] {
            writes.push((file.path, "casRef", Json::Str(cas_ref(&file.hash)), file.mode, file.ino));
            writes.sort_by(|a, b| js_cmp(a.0, b.0));
            files.clear();
        }
        let mut made = BTreeSet::new();
        for file in &files {
            for (at, _) in file.path.rmatch_indices('/').filter(|(at, _)| *at > 0) {
                if !made.insert(&file.path[..at]) {
                    break;
                }
            }
            if let (Some(times), Some(_)) = (&mut times, file.time) {
                times.remove(file.path);
            }
        }

        let deleted = self.deleted.iter().filter(|d| by_reference || !d.anew).map(|d| &d.path[..]);
        if by_reference {
            deletes(deleted.collect(), out);
        } else {
            out.extend(deleted.map(delete));
        }
        // A tree makes the directories above its files
        let mut dirs: Vec<&Written> = of(NodeKind::Dir).filter(|w| w.node.mode != 0o755 || w.ino.is_some() || !made.contains(&w.path[..])).collect();
        dirs.sort_by_key(|w| w.path.encode_utf16().count());
        out.extend(dirs.into_iter().map(|w| command("mkdir", numbered(alloc::vec![("path", string(&w.path)), ("mode", Json::Int(w.node.mode))], w.ino))));
        out.extend(of(NodeKind::Symlink).map(|w| command("symlink", numbered(alloc::vec![("path", string(&w.path)), ("target", string(w.node.target.as_deref().unwrap_or("")))], w.ino))));
        trees(&files, out);
        out.extend(writes.into_iter().map(|(path, key, content, mode, ino)| command("writeFile", numbered(alloc::vec![("path", string(path)), (key, content), ("mode", Json::Int(mode))], ino))));
        Ok(())
    }
}

fn delete(path: &str) -> Json {
    command("delete", alloc::vec![("path", string(path))])
}

/// `listedDeletes(outermostDeletes(…))`: a directory's takes all that is in it, and many are one list.
fn deletes(paths: Vec<&str>, out: &mut Vec<Json>) {
    let gone: BTreeSet<&str> = paths.iter().copied().collect();
    let mut paths: Vec<&str> = paths.into_iter().filter(|path| !path.rmatch_indices('/').any(|(at, _)| at > 0 && gone.contains(&path[..at]))).collect();
    if paths.len() <= INLINE_FILES {
        out.extend(paths.into_iter().map(delete));
        return;
    }
    paths.sort_by(|a, b| js_cmp(a, b));
    let dir = above(&paths);
    let list = paths.iter().map(|path| string(&path[dir.len() + 1..])).collect();
    out.push(command("delete", alloc::vec![("path", place(dir)), ("paths", text_ref("chronolog-path-list/v1", "paths", list))]));
}

/// `timeCommands`. `times` are not empty.
pub fn time_command(times: &BTreeMap<String, u64>) -> Json {
    let mut sorted: Vec<(&str, Json)> = times.iter().map(|(path, time)| (&path[..], Json::Str(alloc::format!("{time}")))).collect();
    sorted.sort_by(|a, b| js_cmp(a.0, b.0));
    if sorted.len() <= INLINE_FILES {
        return command("utimes", alloc::vec![("times", Json::Object(sorted.into_iter().map(|(path, time)| (String::from(path), time)).collect()))]);
    }
    let dir = above(&sorted.iter().map(|(path, _)| *path).collect::<Vec<_>>());
    let list = sorted.into_iter().map(|(path, time)| Json::Array(alloc::vec![string(&path[dir.len() + 1..]), time])).collect();
    command("utimes", alloc::vec![("path", place(dir)), ("list", text_ref("chronolog-time-list/v1", "times", list))])
}

/// `driveTreeCommands` of one tree: a list for so many files as one may hold, by path.
fn trees(files: &[TreeFile], out: &mut Vec<Json>) {
    if files.is_empty() {
        return;
    }
    let dir = above(&files.iter().map(|file| file.path).collect::<Vec<_>>());
    let cost = |file: &TreeFile| file.path[dir.len() + 1..].encode_utf16().count() * 6 + 120;
    let mut rest = files;
    while !rest.is_empty() {
        let (mut end, mut bytes) = (1, cost(&rest[0]));
        while end < rest.len() && end < LIST_FILES && bytes + cost(&rest[end]) <= LIST_BYTES {
            bytes += cost(&rest[end]);
            end += 1;
        }
        let (files, others) = rest.split_at(end);
        rest = others;
        let list = files.iter().map(|file| {
            let mut entry = alloc::vec![string(&file.path[dir.len() + 1..]), Json::Str(cas_ref(&file.hash)), Json::Int(file.size as i64)];
            if file.mode != 0o644 || file.time.is_some() || file.ino.is_some() {
                entry.push(Json::Int(file.mode));
            }
            let time = file.time.map(|time| Json::Str(alloc::format!("{time}")));
            match file.ino {
                Some(ino) => entry.extend([time.unwrap_or(Json::Null), Json::Int(ino)]),
                None => entry.extend(time),
            }
            Json::Array(entry)
        });
        let text = blob_dag_hash(&text("chronolog-file-list/v1", "files", list.collect()));
        // A list links all that its text names, also a path that is written like a reference
        let names = files.iter().flat_map(|file| [Some(file.hash), parse_cas_ref(&file.path[dir.len() + 1..])]).flatten().collect();
        out.push(command("writeTree", alloc::vec![("path", place(dir)), ("tree", Json::Str(cas_ref(&content_list(&text, &names))))]));
    }
}

/// The deepest directory above all `paths`: `""` for the root.
fn above<'a>(paths: &[&'a str]) -> &'a str {
    let up = |path: &'a str| &path[..path.rfind('/').unwrap_or(0)];
    let mut dir = up(paths[0]);
    for path in paths {
        while !dir.is_empty() && !path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/')) {
            dir = up(dir);
        }
    }
    dir
}
fn place(dir: &str) -> Json {
    string(if dir.is_empty() { "/" } else { dir })
}

/// `asciiJson({ format, [key]: list })`.
fn text(format: &str, key: &str, list: Vec<Json>) -> Vec<u8> {
    let doc = Json::Object(alloc::vec![(String::from("format"), string(format)), (String::from(key), Json::Array(list))]).stringify_string();
    let mut out = Vec::with_capacity(doc.len());
    for c in doc.chars() {
        if c.is_ascii() {
            out.push(c as u8);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.extend_from_slice(alloc::format!("\\u{unit:04x}").as_bytes());
            }
        }
    }
    out
}
fn text_ref(format: &str, key: &str, list: Vec<Json>) -> Json {
    Json::Str(cas_ref(&blob_dag_hash(&text(format, key, list))))
}

/// `contentListNodes`: the root of the node that links the text and all it names.
pub fn content_list(text: &Hash, names: &BTreeSet<Hash>) -> Hash {
    let names: Vec<Hash> = names.iter().copied().collect();
    list_node(Some(text), &names, 0)
}

/// `names` are sorted, each there once, and the same in their first `digit` digits.
fn list_node(text: Option<&Hash>, names: &[Hash], digit: usize) -> Hash {
    let at = |hash: &Hash| hash[digit / 2] >> (if digit % 2 == 0 { 4 } else { 0 }) & 15;
    let mut doc = String::from("{\"format\":\"chronolog-content-list/v1\"");
    if let Some(text) = text {
        doc.push_str(&alloc::format!(",\"text\":\"{}\"", cas_ref(text)));
    }
    let mut links = names.to_vec();
    if names.len() > LIST_LINKS {
        links = names.chunk_by(|a, b| at(a) == at(b)).map(|group| list_node(None, group, digit + 1)).collect();
        links.sort_unstable();
        let groups: Vec<String> = links.iter().map(|group| alloc::format!("\"{}\"", hex(group))).collect();
        doc.push_str(&alloc::format!(",\"groups\":[{}]", groups.join(",")));
    }
    doc.push('}');
    links.extend(text);
    links.sort_unstable();
    links.dedup();
    cas_node_hash(doc.as_bytes(), &links)
}

saved!(Phase { deleted, written, times });
saved!(Deleted { path, anew });
saved_enum!(Sealed { 0 => Phase(phase), 1 => Move(command) });
/// Its name is computed again where it is asked for.
impl crate::saved::Saved for Written {
    fn save(&self, w: &mut crate::saved::Writer) {
        use crate::saved::Saved;
        let Self { path, node, ino, named: _ } = self;
        path.save(w);
        node.save(w);
        ino.save(w);
    }
    fn read(r: &mut crate::saved::Reader) -> Option<Self> {
        Some(Self { path: crate::saved::Saved::read(r)?, node: crate::saved::Saved::read(r)?, ino: crate::saved::Saved::read(r)?, named: Default::default() })
    }
}
