//! The log as files (`ChronologFs` in `packages/materializer/src/wasi-chronolog-fs.ts`): `/src`, `/www`, `/db` and `/sys`, as a tree that
//! is read. A folder only says which question of the log a path is: what is there is made of the answer, or is content that the answer names
//! by hash. So all of it follows from the statement's reads, as with the drive. What a run may write there is not proved.

use crate::content::{Content, Hash, Nodes, Stored};
use crate::host::Stop;
use crate::json::{array_index, decode_utf8, js_cmp, Json};
use crate::log::{content_hash, unusual, Log};
use crate::vfs::{digest_str, parse_cas_ref, parse_hex32, DirItem, NodeKind, Stat, ERRNO_ACCES, ERRNO_NOENT, ERRNO_ROFS};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

/// `CHRONOLOG_FS_ROOTS`.
pub const ROOTS: [&str; 4] = ["db", "src", "sys", "www"];

/// Nodes and texts of source trees that are not read yet are paid for: the bytes of each, for the call to charge.
#[derive(Default)]
pub(crate) struct Known {
    pub owed: Vec<u64>,
    /// The source directories that have been paid for. The run keeps them read, and a step that goes on from a saved state
    /// reads them again for nothing.
    paid: BTreeSet<Hash>,
    topics: Option<Rc<Vec<String>>>,
    source: Option<Option<String>>,
    base: Option<Base>,
    trees: BTreeMap<Hash, Rc<BTreeMap<String, Entry>>>,
    sites: BTreeMap<Hash, Rc<BTreeMap<String, Hash>>>,
    databases: Option<Rc<Vec<String>>>,
    schemas: BTreeMap<String, Option<Json>>,
}

/// What is at a path.
pub(crate) struct Found {
    pub stat: Stat,
    pub content: Content,
    /// Writes to it are commands to a topic (`ControlFile`).
    pub control: bool,
}

/// The commit that `/src` shows.
#[derive(Clone)]
struct Base {
    topic: String,
    tree: Option<Hash>,
}

/// An entry of a source tree.
struct Entry {
    mode: String,
    /// A file's content, or the content list of a directory. None for a submodule.
    content: Option<Hash>,
}
impl Entry {
    fn is_dir(&self) -> bool {
        matches!(self.mode.as_str(), "40000" | "160000")
    }
}

enum Hit {
    Dir(Option<Hash>),
    File { content: Hash, executable: bool },
}

fn broken(what: &str) -> Stop {
    Stop::Unsupported(format!("the log as files ({what})"))
}
/// `stableIno`.
fn inode(path: &str) -> i64 {
    (1 << 47) + i64::from_str_radix(&digest_str(&format!("chronolog-fs:{path}"))[..12], 16).expect("hex")
}
fn item(name: &str, kind: NodeKind, path: &str) -> DirItem {
    DirItem { name: String::from(name), kind, ino: inode(path), fifo: false }
}
/// What `/` has of these.
pub fn roots() -> impl Iterator<Item = DirItem> {
    ROOTS.into_iter().map(|name| item(name, NodeKind::Dir, &format!("/{name}")))
}
fn joined(dir: &str, name: &str) -> String {
    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
}
fn sorted(mut items: Vec<DirItem>) -> Vec<DirItem> {
    items.sort_by(|a, b| js_cmp(&a.name, &b.name));
    items
}
fn text<'a>(value: &'a Json, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Json::as_str)
}
fn list<'a>(value: Option<&'a Json>, field: &str) -> Option<&'a [Json]> {
    match value?.get(field)? {
        Json::Array(items) => Some(items),
        _ => None,
    }
}
fn object(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(name, value)| (String::from(name), value)).collect())
}
fn str(value: &str) -> Json {
    Json::Str(String::from(value))
}
/// `String.prototype.trim`.
fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

/// The fields of an object to which these were given in turn.
fn assigned(fields: impl IntoIterator<Item = (String, Json)>) -> Json {
    let (mut numbers, mut names): (BTreeMap<u32, Json>, Vec<(String, Json)>) = Default::default();
    for (name, value) in fields {
        if let Some(n) = array_index(&name) {
            numbers.insert(n, value);
        } else if let Some(slot) = names.iter_mut().find(|(at, _)| *at == name) {
            slot.1 = value;
        } else {
            names.push((name, value));
        }
    }
    Json::Object(numbers.into_iter().map(|(n, value)| (format!("{n}"), value)).chain(names).collect())
}

/// `JSON.stringify(value, null, 2)`.
fn pretty(value: &Json, indent: usize, out: &mut String) {
    let line = |out: &mut String, indent: usize| {
        out.push('\n');
        out.extend(core::iter::repeat_n(' ', indent));
    };
    let count = match value {
        Json::Array(items) => items.len(),
        Json::Object(fields) => fields.len(),
        _ => 0,
    };
    if count == 0 {
        return value.stringify(out);
    }
    let is_list = matches!(value, Json::Array(_));
    out.push(if is_list { '[' } else { '{' });
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        line(out, indent + 2);
        match value {
            Json::Array(items) => pretty(&items[i], indent + 2, out),
            Json::Object(fields) => {
                Json::Str(fields[i].0.clone()).stringify(out);
                out.push_str(": ");
                pretty(&fields[i].1, indent + 2, out);
            }
            _ => unreachable!(),
        }
    }
    line(out, indent);
    out.push(if is_list { ']' } else { '}' });
}
fn page(value: &Json) -> Vec<u8> {
    let mut out = String::new();
    pretty(value, 0, &mut out);
    out.push('\n');
    out.into_bytes()
}
fn cell(value: &Json) -> String {
    let text = match value {
        Json::Null => return String::new(),
        Json::Str(text) => text.clone(),
        other => other.stringify_string(),
    };
    if text.contains(['"', ',', '\r', '\n']) { format!("\"{}\"", text.replace('"', "\"\"")) } else { text }
}
fn lines(lines: &[String]) -> Vec<u8> {
    let mut out = lines.join("\n");
    if !lines.is_empty() {
        out.push('\n');
    }
    out.into_bytes()
}

/// JSON as `JSON.stringify` writes it: text that is written in another way may hold a field twice.
fn written(bytes: &[u8]) -> Option<Json> {
    let text = decode_utf8(bytes)?;
    crate::json::parse(text).ok().filter(|value| value.stringify_string() == text)
}

/// Splits a path into the folder and what is below it.
pub fn split(path: &str) -> Option<(&'static str, &str)> {
    ROOTS.into_iter().find_map(|root| match path.strip_prefix('/')?.strip_prefix(root)? {
        "" => Some((root, "/")),
        below => below.starts_with('/').then_some((root, below)),
    })
}

/// The view of one run: the log it asks, the nodes the prover gives, and the time the files are of.
pub(crate) struct Tree<'a> {
    pub log: &'a mut Log,
    pub nodes: &'a Rc<Nodes>,
    pub time_ms: i64,
}

impl Tree<'_> {
    pub fn stat(&mut self, path: &str) -> Result<Option<Found>, Stop> {
        let (root, sub) = split(path).expect("a path of the log");
        match root {
            "src" => self.stat_src(sub),
            "db" => self.stat_db(sub),
            "www" => self.stat_www(sub),
            "sys" => self.stat_sys(sub),
            _ => Err(broken(path)),
        }
    }
    pub fn readdir(&mut self, path: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let (root, sub) = split(path).expect("a path of the log");
        match root {
            "src" => self.list_src(sub),
            "db" => self.list_db(sub),
            "www" => self.list_www(sub),
            "sys" => self.list_sys(sub),
            _ => Err(broken(path)),
        }
    }

    /// The errno of a change at `path`, where the run may make none. Those it may make are not proved.
    pub fn refuse_write(&mut self, path: &str, file: bool) -> Result<u32, Stop> {
        let (root, _) = split(path).expect("a path of the log");
        match root {
            "src" => match self.base()? {
                None => Ok(ERRNO_ROFS),
                Some(base) if !self.log.may_write(&base.topic) => Ok(ERRNO_ACCES),
                Some(_) => Err(broken(&format!("a change of {path}"))),
            },
            "db" | "sys" if file => match self.stat(path)? {
                Some(found) if found.control && found.stat.read_only => Ok(ERRNO_ACCES),
                Some(found) if found.control => Err(broken(&format!("a write to {path}"))),
                _ => Ok(ERRNO_ROFS),
            },
            _ => Ok(ERRNO_ROFS),
        }
    }
    pub fn rename(&mut self, from: &str, to: &str) -> Result<u32, Stop> {
        match (split(from), split(to)) {
            (Some(("src", _)), Some(("src", _))) => match self.base()? {
                None => Ok(ERRNO_NOENT),
                Some(_) => Err(broken(&format!("a move of {from}"))),
            },
            _ => Ok(ERRNO_ROFS),
        }
    }

    fn found(&self, path: &str, kind: NodeKind, mode: i64, read_only: bool, content: Content) -> Option<Found> {
        let size = content.len() as i64;
        let stat = Stat { kind, ino: inode(path), size, mode, updated_at_ms: self.time_ms, mtime_ns: None, target: None, read_only, dev: 1, committed: false };
        Some(Found { stat, content, control: false })
    }
    fn dir(&self, path: &str) -> Option<Found> {
        self.found(path, NodeKind::Dir, 0o555, true, Content::default())
    }
    fn made(&self, path: &str, bytes: Vec<u8>) -> Option<Found> {
        self.stored(path, bytes.into())
    }
    fn stored(&self, path: &str, content: Content) -> Option<Found> {
        self.found(path, NodeKind::File, 0o444, true, content)
    }
    fn control(&self, path: &str, topic: &str) -> Option<Found> {
        let found = self.found(path, NodeKind::File, 0o222, !self.log.may_write(topic), Content::default())?;
        Some(Found { control: true, ..found })
    }

    /// `#askValue`.
    fn value(&mut self, topic: &str, query: Json) -> Result<Option<Json>, Stop> {
        let answer = self.log.ask(topic, query)?;
        Ok(if answer.get("error").is_some() { None } else { answer.get("value").filter(|value| **value != Json::Null).cloned() })
    }
    fn topics(&mut self) -> Result<Rc<Vec<String>>, Stop> {
        if let Some(topics) = &self.log.files.topics {
            return Ok(topics.clone());
        }
        let mut topics = Vec::new();
        // An error has no value
        if let Some(Json::Array(all)) = self.log.ask("$topics", Json::Null)?.get("value") {
            topics.extend(all.iter().filter_map(Json::as_str).map(String::from));
        }
        topics.sort_by(|a, b| js_cmp(a, b));
        let topics = Rc::new(topics);
        self.log.files.topics = Some(topics.clone());
        Ok(topics)
    }

    // ---- /src ----

    fn source(&mut self) -> Result<Option<String>, Stop> {
        if let Some(source) = &self.log.files.source {
            return Ok(source.clone());
        }
        let topics = self.topics()?;
        let named = topics.iter().find(|t| *t == "source").or_else(|| topics.iter().find(|t| t.starts_with("source/"))).cloned();
        let source = match named {
            Some(topic) => Some(topic),
            // For hosts that don't enumerate `$topics`
            None => self.value("source", object(alloc::vec![("kind", str("summary"))]))?.filter(|summary| text(summary, "defaultBranch").is_some()).map(|_| String::from("source")),
        };
        self.log.files.source = Some(source.clone());
        Ok(source)
    }
    /// `#askSource`. A repository that answers with an error is a broken one, which a program hears of as EIO.
    fn ask_source(&mut self, topic: &str, query: Json) -> Result<Json, Stop> {
        let answer = self.log.ask(topic, query)?;
        match answer.get("error") {
            Some(_) => Err(broken("a source topic that answers with an error")),
            None => Ok(answer.get("value").cloned().unwrap_or(Json::Null)),
        }
    }
    fn summary(&mut self, topic: &str) -> Result<Option<Json>, Stop> {
        let summary = self.ask_source(topic, object(alloc::vec![("kind", str("summary"))]))?;
        Ok(matches!(summary, Json::Object(_)).then_some(summary))
    }
    /// `#commit`: the tree of the commit `sha`.
    fn commit(&mut self, topic: &str, sha: &str) -> Result<Option<Hash>, Stop> {
        if !is_sha1(sha) {
            return Ok(None);
        }
        let answer = self.ask_source(topic, object(alloc::vec![("kind", str("commits")), ("shas", Json::Array(alloc::vec![str(sha)]))]))?;
        let tree = list(Some(&answer), "commits").and_then(|commits| parse_cas_ref(text(commits.first()?, "treeRef")?));
        tree.map(Some).ok_or_else(|| broken("a source commit without a tree"))
    }
    fn base(&mut self) -> Result<Option<Base>, Stop> {
        if let Some(base) = &self.log.files.base {
            return Ok(Some(base.clone()));
        }
        let Some(topic) = self.source()? else { return Ok(None) };
        let head = self.summary(&topic)?.and_then(|summary| text(&summary, "head").map(String::from));
        let tree = match head {
            Some(head) => self.commit(&topic, &head)?,
            None => None,
        };
        let base = Base { topic, tree };
        self.log.files.base = Some(base.clone());
        Ok(Some(base))
    }

    /// `readContentList`, `#readSourceTree`: the entries of the directory that the content list `root` is.
    fn source_tree(&mut self, root: Option<Hash>) -> Result<Rc<BTreeMap<String, Entry>>, Stop> {
        let Some(root) = root else { return Ok(Default::default()) };
        if let Some(tree) = self.log.files.trees.get(&root) {
            return Ok(tree.clone());
        }
        let bad = || unusual("the source directory", &root);
        let owed_before = self.log.files.owed.len();
        let (value, links) = self.list_node(&root)?;
        let named = value.get("text").ok_or_else(bad)?;
        if text(named, "profile") == Some("authored-content-v1") {
            return Err(broken("sealed source"));
        }
        let content = content_hash(named).filter(|hash| links.contains(hash)).ok_or_else(bad)?;
        let mut linked: BTreeSet<Hash> = links.into_iter().collect();
        let mut seen = BTreeSet::new();
        let mut level = groups(&value, &linked).ok_or_else(bad)?;
        while !level.is_empty() {
            let mut next = Vec::new();
            for group in level {
                if seen.insert(group) {
                    let (value, links) = self.list_node(&group)?;
                    let own: BTreeSet<Hash> = links.into_iter().collect();
                    next.extend(groups(&value, &own).ok_or_else(bad)?);
                    linked.extend(own);
                }
            }
            level = next;
        }
        let file = Stored::blob(self.nodes, content).map(Content::from)?;
        if file.len() > 64 << 20 {
            return Err(bad());
        }
        self.log.files.owed.push(file.len());
        let tree = written(&file.whole()?).filter(|tree| text(tree, "format") == Some("chronolog-source-tree/v2")).ok_or_else(bad)?;
        let mut entries = BTreeMap::new();
        for entry in list(Some(&tree), "entries").ok_or_else(bad)? {
            let (name, entry) = source_entry(entry).filter(|(_, entry)| entry.content.is_none_or(|hash| linked.contains(&hash))).ok_or_else(bad)?;
            if entries.insert(name, entry).is_some() {
                return Err(bad());
            }
        }
        let entries = Rc::new(entries);
        if !self.log.files.paid.insert(root) {
            self.log.files.owed.truncate(owed_before);
        }
        self.log.files.trees.insert(root, entries.clone());
        Ok(entries)
    }
    /// `listNode`, which is paid for.
    fn list_node(&mut self, hash: &Hash) -> Result<(Json, Vec<Hash>), Stop> {
        let node = self.nodes.get(hash)?;
        self.log.files.owed.push(node.bytes.len() as u64 + 32 * node.links.len() as u64);
        let value = written(&node.bytes).filter(|value| text(value, "format") == Some("chronolog-content-list/v1"));
        Ok((value.ok_or_else(|| unusual("the content list", hash))?, node.links.clone()))
    }

    /// `#lookupInSourceTree`.
    fn lookup(&mut self, root: Option<Hash>, path: &str) -> Result<Option<Hit>, Stop> {
        let mut dir = root;
        let parts: Vec<&str> = if path == "/" { Vec::new() } else { path[1..].split('/').collect() };
        for (i, name) in parts.iter().enumerate() {
            let tree = self.source_tree(dir)?;
            let Some(entry) = tree.get(*name) else { return Ok(None) };
            if !entry.is_dir() {
                let content = entry.content.expect("a file has content");
                return Ok((i + 1 == parts.len()).then(|| Hit::File { content, executable: entry.mode == "100755" }));
            }
            dir = entry.content;
        }
        Ok(Some(Hit::Dir(dir)))
    }
    fn stat_src(&mut self, sub: &str) -> Result<Option<Found>, Stop> {
        let path = if sub == "/" { String::from("/src") } else { format!("/src{sub}") };
        if sub == "/" {
            let source = self.source()?;
            let fixed = !source.is_some_and(|topic| self.log.may_write(&topic));
            return Ok(self.found(&path, NodeKind::Dir, 0o755, fixed, Content::default()));
        }
        let Some(base) = self.base()? else { return Ok(None) };
        if sub == "/.meta.json" {
            let summary = match self.summary(&base.topic)? {
                Some(Json::Object(fields)) => fields,
                _ => Vec::new(),
            };
            let all = assigned(core::iter::once((String::from("topic"), Json::Str(base.topic))).chain(summary));
            return Ok(self.made(&path, page(&all)));
        }
        if let Some(rest) = below(sub, "/.branches") {
            if rest == "/" {
                return Ok(self.dir(&path));
            }
            let Some((tree, at)) = self.source_branch(&base.topic, rest)? else { return Ok(None) };
            return Ok(match self.lookup(tree, &at)? {
                None => None,
                Some(Hit::Dir(_)) => self.dir(&path),
                Some(Hit::File { content, .. }) => self.stored(&path, self.log.blob(self.nodes, &content)?),
            });
        }
        let fixed = !self.log.may_write(&base.topic);
        Ok(match self.lookup(base.tree, sub)? {
            None => None,
            Some(Hit::Dir(_)) => self.found(&path, NodeKind::Dir, if fixed { 0o555 } else { 0o755 }, fixed, Content::default()),
            Some(Hit::File { content, executable }) => self.found(&path, NodeKind::File, if executable { 0o755 } else { 0o644 }, fixed, self.log.blob(self.nodes, &content)?),
        })
    }
    fn refs(&mut self, topic: &str) -> Result<Vec<Json>, Stop> {
        let answer = self.ask_source(topic, object(alloc::vec![("kind", str("refs")), ("prefix", str("refs/heads/"))]))?;
        Ok(list(Some(&answer), "refs").unwrap_or_default().to_vec())
    }
    /// The tree of the branch that `rest` begins with, and the path in it.
    fn source_branch(&mut self, topic: &str, rest: &str) -> Result<Option<(Option<Hash>, String)>, Stop> {
        let refs = self.refs(topic)?;
        let (name, at) = rest[1..].split_once('/').map_or((&rest[1..], String::from("/")), |(name, at)| (name, format!("/{at}")));
        let full = format!("refs/heads/{name}");
        let Some(sha) = refs.iter().find(|r| text(r, "name") == Some(&full)).and_then(|r| text(r, "sha")) else { return Ok(None) };
        Ok(Some((self.commit(topic, sha)?, at)))
    }
    fn list_tree(&mut self, tree: Option<Hash>, dir: &str, names: &mut BTreeMap<String, NodeKind>) -> Result<bool, Stop> {
        let Some(Hit::Dir(tree)) = self.lookup(tree, dir)? else { return Ok(false) };
        for (name, entry) in self.source_tree(tree)?.iter() {
            names.insert(name.clone(), if entry.is_dir() { NodeKind::Dir } else { NodeKind::File });
        }
        Ok(true)
    }
    fn list_src(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let Some(base) = self.base()? else { return Ok((sub == "/").then(Vec::new)) };
        let mut names = BTreeMap::new();
        let dir = if sub == "/" { String::from("/src") } else { format!("/src{sub}") };
        if let Some(rest) = below(sub, "/.branches") {
            if rest == "/" {
                let names: Vec<String> = self.refs(&base.topic)?.iter().filter_map(|r| text(r, "name")?.strip_prefix("refs/heads/")).map(String::from).collect();
                return Ok(Some(sorted(names.iter().map(|name| item(name, NodeKind::Dir, &format!("/src/.branches/{name}"))).collect())));
            }
            let Some((tree, at)) = self.source_branch(&base.topic, rest)? else { return Ok(None) };
            if !self.list_tree(tree, &at, &mut names)? {
                return Ok(None);
            }
        } else {
            if sub == "/" {
                names.insert(String::from(".branches"), NodeKind::Dir);
                names.insert(String::from(".meta.json"), NodeKind::File);
            }
            if !self.list_tree(base.tree, sub, &mut names)? {
                return Ok(None);
            }
        }
        Ok(Some(sorted(names.iter().map(|(name, kind)| item(name, *kind, &format!("{dir}/{name}"))).collect())))
    }

    // ---- /db ----

    /// `#dbSchema`.
    fn schema(&mut self, topic: &str) -> Result<Option<Json>, Stop> {
        if let Some(schema) = self.log.files.schemas.get(topic) {
            return Ok(schema.clone());
        }
        let value = self.value(topic, object(alloc::vec![("query", str("schema")), ("arguments", Json::Object(Vec::new()))]))?;
        let mut schema = value.filter(|value| value.get("dbRoot").is_some() || value.get("schemaVersion").is_some());
        if schema.is_none() && is_database(topic) && (self.topics()?.iter().any(|t| t == topic) || self.log.may_write(topic)) {
            let none = || Json::Array(Vec::new());
            schema = Some(object(alloc::vec![("dbRoot", Json::Null), ("schemaVersion", Json::Int(0)), ("policies", Json::Object(Vec::new())), ("tables", none()), ("objects", none())]));
        }
        self.log.files.schemas.insert(String::from(topic), schema.clone());
        Ok(schema)
    }
    fn databases(&mut self) -> Result<Rc<Vec<String>>, Stop> {
        if let Some(databases) = &self.log.files.databases {
            return Ok(databases.clone());
        }
        let mut named: Vec<String> = Vec::new();
        for topic in self.topics()?.iter().filter(|t| is_database(t)) {
            if !named.contains(topic) {
                named.push(topic.clone());
            }
        }
        if named.is_empty() {
            for topic in ["db", "sql"] {
                if self.schema(topic)?.is_some() {
                    named.push(String::from(topic));
                }
            }
        }
        named.sort_by(|a, b| js_cmp(a, b));
        let mut databases = Vec::new();
        for topic in named {
            if self.schema(&topic)?.is_some() {
                databases.push(topic);
            }
        }
        let databases = Rc::new(databases);
        self.log.files.databases = Some(databases.clone());
        Ok(databases)
    }
    fn database(&mut self) -> Result<Option<String>, Stop> {
        let all = self.databases()?;
        Ok(["db", "sql"].into_iter().find(|name| all.iter().any(|topic| topic == name)).map(String::from).or_else(|| all.first().cloned()))
    }
    fn stat_db(&mut self, sub: &str) -> Result<Option<Found>, Stop> {
        let path = if sub == "/" { String::from("/db") } else { format!("/db{sub}") };
        match sub {
            "/" => return Ok(self.dir(&path)),
            "/exec" => return Ok(self.database()?.and_then(|topic| self.control(&path, &topic))),
            "/main.sqlite" => return match self.database()? {
                Some(topic) => self.pages(&topic, &path),
                None => Ok(None),
            },
            _ => {}
        }
        let (topic, rest) = match sub[1..].split_once('/') {
            Some((topic, rest)) => (topic, format!("/{rest}")),
            None => (&sub[1..], String::from("/")),
        };
        if rest == "/" {
            if let Some(topic) = topic.strip_suffix(".sqlite") {
                return self.pages(topic, &path);
            }
        }
        let Some(schema) = self.schema(topic)? else { return Ok(None) };
        Ok(match rest.as_str() {
            "/" | "/tables" => self.dir(&path),
            "/exec" => self.control(&path, topic),
            "/schema.json" => self.made(&path, page(&schema)),
            "/schema.sql" => {
                let statements: Vec<String> = list(Some(&schema), "objects").unwrap_or_default().iter()
                    .filter(|o| !text(o, "name").is_some_and(|name| name.starts_with("_rls_")))
                    .filter_map(|o| text(o, "sql").map(trim))
                    .map(|sql| if sql.ends_with(';') { String::from(sql) } else { format!("{sql};") })
                    .collect();
                let mut all = statements.join("\n\n");
                if !statements.is_empty() {
                    all.push('\n');
                }
                self.made(&path, all.into_bytes())
            }
            "/audit.jsonl" => {
                let value = self.value(topic, object(alloc::vec![("query", str("audit")), ("arguments", object(alloc::vec![("limit", Json::Int(200))]))]))?;
                let entries = list(value.as_ref(), "audit").or_else(|| list(value.as_ref(), "entries")).unwrap_or_default();
                self.made(&path, lines(&entries.iter().map(Json::stringify_string).collect::<Vec<_>>()))
            }
            "/conflicts.json" => {
                let value = self.value(topic, object(alloc::vec![("query", str("conflicts")), ("arguments", object(alloc::vec![("unresolvedOnly", Json::Bool(true))]))]))?;
                self.made(&path, page(&value.unwrap_or_else(|| object(alloc::vec![("conflicts", Json::Array(Vec::new()))]))))
            }
            _ => match rest.strip_prefix("/tables/").filter(|file| !file.contains('/')) {
                Some(file) => self.table(topic, &schema, file, &path)?,
                None => None,
            },
        })
    }
    /// The database file of `topic`, whose pages its schema names.
    fn pages(&mut self, topic: &str, path: &str) -> Result<Option<Found>, Stop> {
        let Some(schema) = self.schema(topic)? else { return Ok(None) };
        Ok(match text(&schema, "dbRoot").filter(|root| parse_cas_ref(root).is_some()) {
            None => self.made(path, Vec::new()),
            Some(root) => self.stored(path, Stored::pages(self.nodes, root, None)?.into()),
        })
    }
    fn table(&mut self, topic: &str, schema: &Json, file: &str, path: &str) -> Result<Option<Found>, Stop> {
        let (name, objects) = match (file.strip_suffix(".jsonl"), file.strip_suffix(".csv")) {
            (Some(name), _) => (name, true),
            (_, Some(name)) => (name, false),
            _ => return Ok(None),
        };
        if !list(Some(schema), "tables").unwrap_or_default().iter().any(|table| text(table, "name") == Some(name)) {
            return Ok(None);
        }
        let sql = format!("SELECT * FROM \"{}\" LIMIT 10000", name.replace('"', "\"\""));
        let value = self.value(topic, object(alloc::vec![("query", str("sql")), ("arguments", object(alloc::vec![("sql", Json::Str(sql)), ("params", Json::Array(Vec::new()))]))]))?;
        let columns: Vec<String> = list(value.as_ref(), "columns").unwrap_or_default().iter().map(|column| column.as_str().map(String::from)).collect::<Option<_>>().ok_or_else(|| broken("a column whose name is no text"))?;
        let mut all = Vec::new();
        if !objects {
            all.push(columns.iter().map(|column| cell(&str(column))).collect::<Vec<_>>().join(","));
        }
        for row in list(value.as_ref(), "rows").unwrap_or_default() {
            let Json::Array(row) = row else { continue };
            all.push(if objects {
                // Setting `__proto__` makes no field
                let fields = columns.iter().enumerate().filter(|(_, name)| *name != "__proto__");
                assigned(fields.map(|(i, name)| (name.clone(), row.get(i).cloned().unwrap_or(Json::Null)))).stringify_string()
            } else {
                row.iter().map(cell).collect::<Vec<_>>().join(",")
            });
        }
        Ok(self.made(path, lines(&all)))
    }
    fn list_db(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let mut items = Vec::new();
        if sub == "/" {
            let topics = self.databases()?;
            if !topics.is_empty() {
                items.extend(["exec", "main.sqlite"].map(|name| item(name, NodeKind::File, &format!("/db/{name}"))));
            }
            for topic in topics.iter().filter(|topic| !topic.contains('/')) {
                items.push(item(topic, NodeKind::Dir, &format!("/db/{topic}")));
                items.push(item(&format!("{topic}.sqlite"), NodeKind::File, &format!("/db/{topic}.sqlite")));
            }
            return Ok(Some(sorted(items)));
        }
        let parts: Vec<&str> = sub[1..].split('/').collect();
        let Some(schema) = self.schema(parts[0])? else { return Ok(None) };
        let dir = format!("/db{sub}");
        match parts[1..] {
            [] => {
                items.extend(["audit.jsonl", "conflicts.json", "exec", "schema.json", "schema.sql"].map(|name| item(name, NodeKind::File, &format!("{dir}/{name}"))));
                items.push(item("tables", NodeKind::Dir, &format!("{dir}/tables")));
                Ok(Some(items))
            }
            ["tables"] => {
                for name in list(Some(&schema), "tables").unwrap_or_default().iter().filter_map(|table| text(table, "name")) {
                    items.extend(["csv", "jsonl"].map(|kind| item(&format!("{name}.{kind}"), NodeKind::File, &format!("{dir}/{name}.{kind}"))));
                }
                Ok(Some(sorted(items)))
            }
            _ => Ok(None),
        }
    }

    // ---- /www ----

    fn publications(&mut self) -> Result<Option<Json>, Stop> {
        Ok(self.value("$publications", object(alloc::vec![("kind", str("branches"))]))?.filter(|value| matches!(value, Json::Object(_))))
    }
    /// The bundle of a branch.
    fn bundle(branch: &Json) -> Option<&str> {
        text(branch.get("current")?, "treeRoot")
    }
    fn site(&mut self) -> Result<Option<Rc<BTreeMap<String, Hash>>>, Stop> {
        let Some(publications) = self.publications()? else { return Ok(None) };
        let branches = list(Some(&publications), "branches").unwrap_or_default();
        let name = text(&publications, "defaultBranch").unwrap_or("main");
        let branch = branches.iter().find(|branch| text(branch, "name") == Some(name)).or(branches.first());
        branch.and_then(Self::bundle).map(|root| self.site_files(root)).transpose()
    }
    /// The bundle of the branch that `rest` begins with, the path in it, and the branch's directory.
    fn site_branch(&mut self, rest: &str) -> Result<Option<(Rc<BTreeMap<String, Hash>>, String, String)>, Stop> {
        let (name, at) = rest[1..].split_once('/').map_or((&rest[1..], String::from("/")), |(name, at)| (name, format!("/{at}")));
        let publications = self.publications()?;
        let branch = list(publications.as_ref(), "branches").unwrap_or_default().iter().find(|branch| text(branch, "name") == Some(name));
        let Some(root) = branch.and_then(Self::bundle) else { return Ok(None) };
        // A branch's own directory is there whatever its bundle is
        let files = if at == "/" { Default::default() } else { self.site_files(root)? };
        Ok(Some((files, at, format!("/www/.branches/{name}"))))
    }
    /// `#wwwTreeIndex`.
    fn site_files(&mut self, root: &str) -> Result<Rc<BTreeMap<String, Hash>>, Stop> {
        let hash = parse_cas_ref(root).ok_or_else(|| broken("a publication without a tree"))?;
        if let Some(files) = self.log.files.sites.get(&hash) {
            return Ok(files.clone());
        }
        let files = crate::packages::tree_files(self.nodes, &hash)?;
        let files = Rc::new(files.into_iter().map(|(path, hash)| (format!("/{path}"), hash)).collect::<BTreeMap<_, _>>());
        self.log.files.sites.insert(hash, files.clone());
        Ok(files)
    }
    fn stat_site(&mut self, files: Option<Rc<BTreeMap<String, Hash>>>, at: &str, dir: &str) -> Result<Option<Found>, Stop> {
        if at == "/" {
            return Ok(self.dir(dir));
        }
        let Some(files) = files else { return Ok(None) };
        let path = format!("{dir}{at}");
        if is_site_dir(&files, at) {
            return Ok(self.dir(&path));
        }
        Ok(match files.get(at) {
            Some(hash) => self.stored(&path, self.log.blob(self.nodes, hash)?),
            None => None,
        })
    }
    fn stat_www(&mut self, sub: &str) -> Result<Option<Found>, Stop> {
        if sub == "/.meta.json" {
            let publications = self.publications()?.unwrap_or_else(|| object(alloc::vec![("treeRoot", Json::Null)]));
            return Ok(self.made("/www/.meta.json", page(&publications)));
        }
        if let Some(rest) = below(sub, "/.branches") {
            if rest == "/" {
                return Ok(self.dir("/www/.branches"));
            }
            let Some((files, at, dir)) = self.site_branch(rest)? else { return Ok(None) };
            return self.stat_site(Some(files), &at, &dir);
        }
        // The runtime asks for the default bundle before it looks which path it is
        if sub == "/" {
            self.publications()?;
            return Ok(self.dir("/www"));
        }
        let files = self.site()?;
        self.stat_site(files, sub, "/www")
    }
    fn list_www(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        let (files, at, dir) = match below(sub, "/.branches") {
            Some("/") => {
                let publications = self.publications()?;
                let names = list(publications.as_ref(), "branches").unwrap_or_default().iter().filter_map(|branch| text(branch, "name"));
                return Ok(Some(sorted(names.map(|name| item(name, NodeKind::Dir, &format!("/www/.branches/{name}"))).collect())));
            }
            Some(rest) => {
                let Some((mut files, at, dir)) = self.site_branch(rest)? else { return Ok(None) };
                if at == "/" {
                    let publications = self.publications()?;
                    let name = &rest[1..];
                    let branch = list(publications.as_ref(), "branches").unwrap_or_default().iter().find(|branch| text(branch, "name") == Some(name));
                    files = self.site_files(branch.and_then(Self::bundle).expect("the branch just found"))?;
                }
                (Some(files), at, dir)
            }
            None => (self.site()?, String::from(sub), String::from("/www")),
        };
        let mut names = BTreeMap::new();
        if sub == "/" {
            names.insert(String::from(".branches"), NodeKind::Dir);
            names.insert(String::from(".meta.json"), NodeKind::File);
        }
        match files {
            None if at != "/" => return Ok(None),
            None => {}
            Some(files) => {
                if at != "/" && !is_site_dir(&files, &at) {
                    return Ok(None);
                }
                let prefix = if at == "/" { String::from("/") } else { format!("{at}/") };
                let mut own = Vec::new();
                for path in files.keys() {
                    match path.strip_prefix(&prefix).map(|rest| rest.split_once('/').map_or((rest, false), |(name, _)| (name, true))) {
                        Some((name, true)) => { names.insert(String::from(name), NodeKind::Dir); }
                        Some((name, false)) => own.push(name),
                        None => {}
                    }
                }
                // A file goes before a directory of its name
                own.into_iter().for_each(|name| { names.insert(String::from(name), NodeKind::File); });
            }
        }
        let within = if at == "/" { dir } else { format!("{dir}{at}") };
        Ok(Some(sorted(names.iter().map(|(name, kind)| item(name, *kind, &format!("{within}/{name}"))).collect())))
    }

    // ---- /sys ----

    fn state(&mut self, topic: &str, path: &str) -> Result<Option<Found>, Stop> {
        let topics = self.topics()?;
        let named = topics.iter().any(|t| t == topic);
        if !named && !topics.is_empty() {
            return Ok(None);
        }
        let value = self.value(topic, Json::Null)?;
        Ok(if value.is_some() || named { self.made(path, page(&value.unwrap_or(Json::Null))) } else { None })
    }
    fn stat_sys(&mut self, sub: &str) -> Result<Option<Found>, Stop> {
        let path = if sub == "/" { String::from("/sys") } else { format!("/sys{sub}") };
        not_stated(sub)?;
        if matches!(sub, "/" | "/log" | "/cas" | "/topics") {
            return Ok(self.dir(&path));
        }
        if sub == "/log/topics.json" {
            let topics = Json::Array(self.topics()?.iter().map(|topic| str(topic)).collect());
            return Ok(self.made(&path, page(&topics)));
        }
        if let Some(name) = sub.strip_prefix("/cas/") {
            let Some(hash) = parse_hex32(name.strip_prefix("sha256-").unwrap_or(name)).filter(|hash| self.log.heard.contains(hash)) else { return Ok(None) };
            let content = self.log.blob(self.nodes, &hash)?;
            return Ok(self.stored(&format!("/sys/cas/{}", crate::cas::hex(&hash)), content));
        }
        let Some(rest) = sub.strip_prefix("/topics/") else { return Ok(None) };
        if let Some(topic) = rest.strip_suffix("/state.json") {
            return self.state(topic, &path);
        }
        if let Some(topic) = rest.strip_suffix(".json") {
            if let Some(found) = self.state(topic, &path)? {
                return Ok(Some(found));
            }
        }
        let topics = self.topics()?;
        if let Some(topic) = rest.strip_suffix("/ctl") {
            let there = !topic.is_empty() && (topics.iter().any(|t| t == topic) || self.log.may_write(topic));
            return Ok(if there { self.control(&path, topic) } else { None });
        }
        let within = format!("{rest}/");
        Ok(if topics.iter().any(|topic| topic == rest || topic.starts_with(&within)) { self.dir(&path) } else { None })
    }
    fn list_sys(&mut self, sub: &str) -> Result<Option<Vec<DirItem>>, Stop> {
        not_stated(sub)?;
        match sub {
            "/" => return Ok(Some(["cas", "info.json", "log", "procs", "topics"].map(|name| item(name, if name == "info.json" { NodeKind::File } else { NodeKind::Dir }, &format!("/sys/{name}"))).into())),
            "/log" => return Ok(Some(alloc::vec![item("topics.json", NodeKind::File, "/sys/log/topics.json")])),
            "/cas" => return Ok(Some(Vec::new())),
            _ => {}
        }
        let Some(rest) = below(sub, "/topics") else { return Ok(None) };
        let topics = self.topics()?;
        let mut names = BTreeMap::new();
        let within = if rest == "/" { String::new() } else { format!("{}/", &rest[1..]) };
        if rest != "/" && topics.iter().any(|topic| *topic == rest[1..]) {
            names.insert(String::from("ctl"), NodeKind::File);
            names.insert(String::from("state.json"), NodeKind::File);
        }
        for tail in topics.iter().filter_map(|topic| topic.strip_prefix(&within)).filter(|tail| !tail.is_empty()) {
            match tail.split_once('/') {
                Some((name, _)) => { names.insert(String::from(name), NodeKind::Dir); }
                None => {
                    names.insert(String::from(tail), NodeKind::Dir);
                    names.insert(format!("{tail}.json"), NodeKind::File);
                }
            }
        }
        if names.is_empty() && rest != "/" {
            return Ok(None);
        }
        // The runtime numbers these without `/sys`
        Ok(Some(sorted(names.iter().map(|(name, kind)| item(name, *kind, &joined(sub, name))).collect())))
    }
}

/// The processes of the OS, and what the run was started with, are not in its statement.
fn not_stated(sub: &str) -> Result<(), Stop> {
    let name = sub.split('/').nth(1).unwrap_or("");
    if matches!(name, "info.json" | "procs") { Err(broken(&format!("/sys/{name}"))) } else { Ok(()) }
}

/// What of `sub` is below `dir`, `/` for `dir` itself.
fn below<'a>(sub: &'a str, dir: &str) -> Option<&'a str> {
    match sub.strip_prefix(dir)? {
        "" => Some("/"),
        rest => rest.starts_with('/').then_some(rest),
    }
}
fn is_sha1(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}
fn is_database(topic: &str) -> bool {
    matches!(topic, "db" | "sql") || topic.starts_with("db/") || topic.starts_with("sql/")
}
/// Whether a file of the site is below `path`.
fn is_site_dir(files: &BTreeMap<String, Hash>, path: &str) -> bool {
    let within = format!("{path}/");
    files.range(within.clone()..).next().is_some_and(|(file, _)| file.starts_with(&within))
}
/// The groups of a content list's node, each of which it links.
fn groups(node: &Json, links: &BTreeSet<Hash>) -> Option<Vec<Hash>> {
    match node.get("groups") {
        None => Some(Vec::new()),
        Some(Json::Array(groups)) => groups.iter().map(|group| parse_hex32(group.as_str()?).filter(|hash| links.contains(hash))).collect(),
        Some(_) => None,
    }
}
/// `[name, mode, sha, ref]`.
fn source_entry(entry: &Json) -> Option<(String, Entry)> {
    let Json::Array(fields) = entry else { return None };
    let [Json::Str(name), Json::Str(mode), Json::Str(sha), reference, ..] = &fields[..] else { return None };
    if matches!(name.as_str(), "" | "." | "..") || name.contains(['/', '\0']) || !is_sha1(sha) {
        return None;
    }
    let content = match mode.as_str() {
        "160000" => return (*reference == Json::Null).then(|| (name.clone(), Entry { mode: mode.clone(), content: None })),
        "40000" => parse_cas_ref(reference.as_str()?)?,
        // Sealed content is no blob
        "100644" | "100755" | "100664" | "120000" if matches!(reference, Json::Object(_)) && text(reference, "profile") != Some("authored-content-v1") => content_hash(reference)?,
        _ => return None,
    };
    Some((name.clone(), Entry { mode: mode.clone(), content: Some(content) }))
}

saved!(Base { topic, tree });
saved_in_place!(Known { owed, paid, topics, source, base, databases, schemas } kept { trees, sites });
