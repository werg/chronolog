//! The process statement: what a receipt proves about one `wasi-proc-v3` run. It is the one statement about a run (docs/RUN_STATEMENT.md, `chronolog-run-statement`), and the
//! journal is that run's name, with the image after it by which the run could take other proofs. A public run and a hidden one differ in the salt only.
//!
//! What the fields hold for a process, where the form leaves that open:
//!
//! - `environment`: the variables as the program gets them.
//! - `grants`: stable JSON of what is not as it is without: `executables`, `packages`, `packageInodes`, `processes`, `programLimits`, `queriesLog`, `writes`. Empty if nothing is.
//!   `executables` are the programs of `packages`, so a run that may start nothing has the same name whoever proves it.
//! - `effects`: stable JSON of `commands`, `writes` and `cwd`, empty if the run left none of them.
//! - `reads`: stable JSON of the read set that the run observed (`entries`, `dirs`, `log`, `users`), for every outcome. Empty if it read nothing.
//! - `given`: for each proof that it took, in the order of first use, the image and the SHA-256 of the journal.
//!
//! A run that did not exit has no streams and no effects, as in the runtime's output.

use crate::cas::{blob_dag_hash, cas_ref};
use crate::host::{Executable, Limits, UserAnswer};
use crate::json::{self, Json};
use crate::content::CasNode;
use crate::vfs::{DriveWitness, VfsEntry};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use chronolog_run_statement::{self as run, Field, Names};
use sha2::Digest;

/// Whether there is a proof by `image` with this journal. A guest shows that by an assumption, which the prover has to resolve, and never answers no: a run in which a proof does
/// not hold can't be proved. It doesn't look at the receipt, which a device does that runs the same.
pub type Proven = fn(receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> bool;

/// SHA-256 over the parts of one message, for `chronolog_run_statement`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// One process invocation, after the runtime's input normalization, with its witness.
#[derive(Default)]
pub struct Invocation {
    pub args: Vec<String>,
    /// The effective environment (`{ ...toolDefaults, ...inputs.env }`), any order.
    pub env: Vec<(String, String)>,
    pub stdin: Vec<u8>,
    pub time_ms: i64,
    pub intent_id: String,
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
    /// Zero for a public run. Any other hides all fields.
    pub salt: [u8; 32],
    /// What the run is for, in the bytes that its checker expects: a proof made for one use is none for another.
    pub place: Vec<u8>,
    /// The image by which the run may take other proofs (`chronolog_proc.zk_verify`): that of the reference guest, or zero for none. No guest knows its own, so the journal
    /// names it, and a checker compares it with the one that it checks the receipt against. A hidden run always names it, or everybody would see which run takes proofs.
    pub by: [u8; 32],
    /// How this guest or host makes sure of another proof: of the receipt, the journal and the image. None: it can't.
    pub proven: Option<Proven>,
    pub package_inodes: bool,
    pub queries_log: bool,
    pub packages: Vec<(String, String)>,
    pub executables: Vec<Executable>,
    /// The limits of the run's first program (its package's `tool.limits`).
    pub program_limits: Limits,
    /// Optional POSIX process profile (`"posix-processes-v1"`).
    pub processes: Option<String>,
    pub writes: Vec<String>,
    pub drive: DriveWitness,
    /// Recorded answers by `canonicalJson([topic, query])`.
    pub answers: Vec<(String, Json)>,
    pub users: Vec<(String, UserAnswer)>,
}

fn str_list(items: &[String]) -> Json {
    Json::Array(items.iter().map(|s| Json::Str(s.clone())).collect())
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::Object(entries.into_iter().map(|(k, v)| (String::from(k), v)).collect())
}

/// `{ maxFuel?, maxMemoryBytes? }`, or `None` when a package sets no limits.
fn limits_json(l: &Limits) -> Option<Json> {
    if l.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    if let Some(f) = l.max_fuel {
        entries.push(("maxFuel", Json::Int(f as i64)));
    }
    if let Some(m) = l.max_memory_bytes {
        entries.push(("maxMemoryBytes", Json::Int(m as i64)));
    }
    Some(obj(entries))
}

impl Invocation {
    pub fn env_list(&self) -> Vec<String> {
        crate::host::env_list(&self.env)
    }

    /// The run's first program's memory maximum (`wasiProgramMemory`).
    pub fn program_memory(&self) -> u64 {
        self.program_limits.max_memory_bytes.unwrap_or(self.max_memory_bytes).min(self.max_memory_bytes)
    }

    /// No list names anything twice. A statement and a run could each take another of two values.
    pub fn names_once(&self) -> bool {
        fn once<T: Ord>(names: impl Iterator<Item = T>) -> bool {
            let mut seen = alloc::collections::BTreeSet::new();
            names.into_iter().all(|name| seen.insert(name))
        }
        fn keys<T>(pairs: &[(String, T)]) -> bool {
            once(pairs.iter().map(|(name, _)| name))
        }
        keys(&self.env)
            && keys(&self.packages)
            && keys(&self.answers)
            && keys(&self.users)
            && once(self.writes.iter())
            && once(self.executables.iter().map(|e| (&e.package, &e.bin)))
            && self.executables.iter().all(|e| keys(&e.env))
            && self.drive.dirs.values().all(|names| once(names.iter()))
    }

    fn sorted_writes(&self) -> Vec<String> {
        let mut writes = self.writes.clone();
        writes.sort_by(|a, b| crate::json::js_cmp(a, b));
        writes.dedup();
        writes
    }

    fn executables_json(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Json {
        // A program of no package that the run has can't be started
        let mut executables: Vec<&Executable> = self.executables.iter().filter(|e| self.packages.iter().any(|(_, package)| *package == e.package)).collect();
        executables.sort_by(|a, b| crate::json::js_cmp(&a.package, &b.package).then_with(|| crate::json::js_cmp(&a.bin, &b.bin)));
        Json::Array(
            executables
                .iter()
                .map(|e| {
                    let mut entries = alloc::vec![
                        ("bin", Json::Str(e.bin.clone())),
                        ("env", Json::Object(e.env.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())),
                    ];
                    if let Some(l) = limits_json(&e.limits) {
                        entries.push(("limits", l));
                    }
                    entries.push(("module", Json::Str(cas_ref(&root(&e.module)))));
                    entries.push(("package", Json::Str(e.package.clone())));
                    obj(entries)
                })
                .collect(),
        )
    }

    /// `grants`: what the run may do besides running. `root`: the blob DAG root of what stands for a program.
    fn grants(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Vec<u8> {
        enum Grant<'a> {
            /// A run of the shell has hundreds of them
            Packages(&'a [(String, String)]),
            Other(Json),
        }
        let mut entries = Vec::new();
        if !self.packages.is_empty() {
            entries.push(("packages", Grant::Packages(&self.packages)));
            match self.executables_json(root) {
                Json::Array(l) if l.is_empty() => {}
                executables => entries.push(("executables", Grant::Other(executables))),
            }
        }
        if self.package_inodes {
            entries.push(("packageInodes", Grant::Other(Json::Bool(true))));
        }
        if let Some(p) = &self.processes {
            entries.push(("processes", Grant::Other(Json::Str(p.clone()))));
        }
        if let Some(l) = limits_json(&self.program_limits) {
            entries.push(("programLimits", Grant::Other(l)));
        }
        if self.queries_log {
            entries.push(("queriesLog", Grant::Other(Json::Bool(true))));
        }
        if !self.writes.is_empty() {
            entries.push(("writes", Grant::Other(str_list(&self.sorted_writes()))));
        }
        if entries.is_empty() {
            return Vec::new();
        }
        let mut out = String::new();
        crate::json::object(&mut out, entries.into_iter(), |k| k, |grant, out| match grant {
            Grant::Packages(all) => crate::json::object(out, all.iter().map(|(k, v)| (k, v)), |k| k, |v, out| crate::json::string(out, v)),
            Grant::Other(value) => value.canonical(out),
        });
        out.into_bytes()
    }

    /// Wire encoding of the private guest input: `CWPI7`, then length-prefixed fields.
    pub fn encode(&self, module: &[u8]) -> Vec<u8> {
        let mut w = Wire(Vec::with_capacity(256 + module.len() + self.stdin.len()));
        w.raw(b"CWPI7");
        w.bytes(module);
        w.strs(&self.args);
        w.pairs(&self.env);
        w.bytes(&self.stdin);
        w.raw(&self.time_ms.to_le_bytes());
        w.str(&self.intent_id);
        w.raw(&self.max_fuel.to_le_bytes());
        w.raw(&self.max_memory_bytes.to_le_bytes());
        w.raw(&self.salt);
        w.bytes(&self.place);
        w.raw(&self.by);
        w.raw(&[u8::from(self.package_inodes), u8::from(self.queries_log)]);
        w.pairs(&self.packages);
        w.u32(self.executables.len() as u32);
        for e in &self.executables {
            w.str(&e.package);
            w.str(&e.bin);
            w.bytes(&e.module);
            w.pairs(&e.env);
            w.limits(&e.limits);
        }
        w.limits(&self.program_limits);
        w.strs(&self.writes);
        w.raw(&[u8::from(self.drive.mounted)]);
        w.u32(self.drive.entries.len() as u32);
        for (path, entry) in &self.drive.entries {
            w.str(path);
            match entry {
                None => w.raw(&[0]),
                Some(e) => {
                    w.raw(&[1]);
                    w.str(&e.kind);
                    for n in [e.ino, e.version, e.mode, e.size] {
                        w.opt_int(n);
                    }
                    w.opt_str(&e.page_root);
                    w.opt_int(e.page_size);
                    w.opt_str(&e.blob);
                    w.opt_str(&e.target);
                    w.opt_int(e.updated_at_ms);
                    w.opt_str(&e.mtime_ns);
                }
            }
        }
        w.u32(self.drive.dirs.len() as u32);
        for (dir, names) in &self.drive.dirs {
            w.str(dir);
            w.strs(names);
        }
        w.u32(self.drive.nodes.len() as u32);
        for (hash, node) in self.drive.nodes.iter() {
            w.raw(hash);
            w.bytes(&node.bytes);
            w.u32(node.links.len() as u32);
            for l in &node.links {
                w.raw(l);
            }
        }
        w.u32(self.answers.len() as u32);
        for (key, answer) in &self.answers {
            w.str(key);
            w.str(&answer.stringify_string());
        }
        w.u32(self.users.len() as u32);
        for (key, answer) in &self.users {
            w.str(key);
            let list: Vec<(String, i64)> = match answer {
                UserAnswer::None => {
                    w.raw(&[0]);
                    Vec::new()
                }
                UserAnswer::One(u, id) => {
                    w.raw(&[1]);
                    alloc::vec![(u.clone(), *id)]
                }
                UserAnswer::All(l) => {
                    w.raw(&[2]);
                    l.clone()
                }
            };
            w.u32(list.len() as u32);
            for (u, id) in list {
                w.str(&u);
                w.raw(&id.to_le_bytes());
            }
        }
        w.opt_str(&self.processes);
        w.0
    }

    /// Decode [`Invocation::encode`]; returns the invocation and the root module bytes.
    pub fn decode(bytes: &[u8]) -> Option<(Invocation, Vec<u8>)> {
        let (inv, module, rest) = Invocation::decode_first(bytes)?;
        rest.is_empty().then_some((inv, module))
    }

    /// The same of bytes that an invocation begins, with those that follow it.
    pub fn decode_first(bytes: &[u8]) -> Option<(Invocation, Vec<u8>, &[u8])> {
        let mut r = WireReader { b: bytes, p: 0 };
        if r.take(5)? != b"CWPI7" {
            return None;
        }
        let module = r.bytes()?.to_vec();
        let mut inv = Invocation { args: r.strs()?, env: r.pairs()?, stdin: r.bytes()?.to_vec(), ..Default::default() };
        inv.time_ms = r.i64()?;
        inv.intent_id = r.string()?;
        inv.max_fuel = r.i64()? as u64;
        inv.max_memory_bytes = r.i64()? as u64;
        inv.salt = r.take(32)?.try_into().ok()?;
        inv.place = r.bytes()?.to_vec();
        inv.by = r.take(32)?.try_into().ok()?;
        inv.package_inodes = r.flag()?;
        inv.queries_log = r.flag()?;
        inv.packages = r.pairs()?;
        for _ in 0..r.u32()? {
            inv.executables.push(Executable { package: r.string()?, bin: r.string()?, module: r.bytes()?.to_vec(), env: r.pairs()?, limits: r.limits()? });
        }
        inv.program_limits = r.limits()?;
        inv.writes = r.strs()?;
        inv.drive.mounted = r.flag()?;
        for _ in 0..r.u32()? {
            let path = r.string()?;
            let entry = if r.flag()? {
                Some(VfsEntry {
                    kind: r.string()?,
                    ino: r.opt_int()?,
                    version: r.opt_int()?,
                    mode: r.opt_int()?,
                    size: r.opt_int()?,
                    page_root: r.opt_str()?,
                    page_size: r.opt_int()?,
                    blob: r.opt_str()?,
                    target: r.opt_str()?,
                    updated_at_ms: r.opt_int()?,
                    mtime_ns: r.opt_str()?,
                })
            } else {
                None
            };
            if inv.drive.entries.insert(path, entry).is_some() {
                return None;
            }
        }
        for _ in 0..r.u32()? {
            let dir = r.string()?;
            if inv.drive.dirs.insert(dir, r.strs()?).is_some() {
                return None;
            }
        }
        for _ in 0..r.u32()? {
            // What the prover says: a node is hashed once the run looks at it
            let hash = r.take(32)?.try_into().ok()?;
            let bytes = r.bytes()?.to_vec();
            let mut links = Vec::new();
            for _ in 0..r.u32()? {
                links.push(r.take(32)?.try_into().ok()?);
            }
            inv.drive.nodes.insert(hash, CasNode { bytes, links });
        }
        for _ in 0..r.u32()? {
            let key = r.string()?;
            let answer = crate::json::parse(&r.string()?).ok()?;
            inv.answers.push((key, answer));
        }
        for _ in 0..r.u32()? {
            let key = r.string()?;
            let kind = r.take(1)?[0];
            let mut list = Vec::new();
            for _ in 0..r.u32()? {
                list.push((r.string()?, r.i64()?));
            }
            let answer = match (kind, list.len()) {
                (0, 0) => UserAnswer::None,
                (1, 1) => UserAnswer::One(list[0].0.clone(), list[0].1),
                (2, _) => UserAnswer::All(list),
                _ => return None,
            };
            inv.users.push((key, answer));
        }
        inv.processes = r.opt_str()?;
        if inv.salt != [0; 32] && inv.by == [0; 32] {
            return None;
        }
        if inv.max_fuel == 0 || inv.max_fuel > (1 << 53) - 1 || !inv.names_once() {
            return None;
        }
        Some((inv, module, &bytes[r.p..]))
    }
}

struct Wire(Vec<u8>);
impl Wire {
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn u32(&mut self, n: u32) {
        self.raw(&n.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.raw(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn strs(&mut self, items: &[String]) {
        self.u32(items.len() as u32);
        for s in items {
            self.str(s);
        }
    }
    fn pairs(&mut self, items: &[(String, String)]) {
        self.u32(items.len() as u32);
        for (k, v) in items {
            self.str(k);
            self.str(v);
        }
    }
    fn limits(&mut self, l: &Limits) {
        self.opt_int(l.max_memory_bytes.map(|n| n as i64));
        self.opt_int(l.max_fuel.map(|n| n as i64));
    }
    fn opt_int(&mut self, n: Option<i64>) {
        match n {
            None => self.raw(&[0]),
            Some(n) => {
                self.raw(&[1]);
                self.raw(&n.to_le_bytes());
            }
        }
    }
    fn opt_str(&mut self, s: &Option<String>) {
        match s {
            None => self.raw(&[0]),
            Some(s) => {
                self.raw(&[1]);
                self.str(s);
            }
        }
    }
}

struct WireReader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> WireReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(out)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn flag(&mut self) -> Option<bool> {
        match self.take(1)?[0] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
    }
    fn strs(&mut self) -> Option<Vec<String>> {
        (0..self.u32()?).map(|_| self.string()).collect()
    }
    fn pairs(&mut self) -> Option<Vec<(String, String)>> {
        (0..self.u32()?).map(|_| Some((self.string()?, self.string()?))).collect()
    }
    fn opt_int(&mut self) -> Option<Option<i64>> {
        Some(if self.flag()? { Some(self.i64()?) } else { None })
    }
    fn limits(&mut self) -> Option<Limits> {
        Some(Limits { max_memory_bytes: self.opt_int()?.map(|n| n as u64), max_fuel: self.opt_int()?.map(|n| n as u64) })
    }
    fn opt_str(&mut self) -> Option<Option<String>> {
        Some(if self.flag()? { Some(self.string()?) } else { None })
    }
}

/// How the run ended, as `executeWasiProcV3` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Exit(i32),
    FuelExhausted,
    StackExhausted,
    /// A guest trap; the runtime raises the engine's `RuntimeError` for the default profile.
    Trapped,
    ModuleRejected,
    /// All remaining live processes are mutually blocked with no external wakeups (`wasi:deadlock`).
    Deadlock,
}

impl Outcome {
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Exit(_) => "exit",
            Outcome::FuelExhausted => "fuel_exhausted",
            Outcome::StackExhausted => "stack_exhausted",
            Outcome::Trapped => "trapped",
            Outcome::ModuleRejected => "module_rejected",
            Outcome::Deadlock => "deadlock",
        }
    }
}

/// The program that ran.
pub struct ModuleIdentity {
    /// Blob DAG root of the executed module bytes.
    pub module: [u8; 32],
}

/// What a run wrote to stdout or stderr.
#[derive(Debug, Default)]
pub struct Stream {
    pub bytes: Vec<u8>,
    /// Their blob's root, by which the output names them: they are no text, or it was too large with them.
    pub root: Option<[u8; 32]>,
}
impl Stream {
    pub fn by_reference(&mut self) {
        self.root = Some(blob_dag_hash(&self.bytes));
    }
    pub fn text(&self) -> Option<&str> {
        json::decode_utf8(&self.bytes)
    }
    /// `[name]` and, by reference, `[name]Ref`.
    fn put(&self, fields: &mut Vec<(&str, Json)>, name: &'static str, root: &'static str) {
        fields.push((name, Json::Str(String::from(self.text().filter(|_| self.root.is_none()).unwrap_or("")))));
        fields.extend(self.root.as_ref().map(|hash| (root, Json::Str(cas_ref(hash)))));
    }
}

/// Everything the run produced, in runtime terms.
#[derive(Debug)]
pub struct RunResult {
    pub outcome: Outcome,
    pub signal: Option<i32>,
    pub stdout: Stream,
    pub stderr: Stream,
    /// The directory that the first process was in when it ended, if it is there and not `/`.
    pub cwd: Option<String>,
    pub commands: Vec<Json>,
    pub writes: Vec<(String, Vec<Json>)>,
    pub wasm_ops: u64,
    pub fuel_used: u64,
    /// The observed read set (`{entries, dirs, log, pure, users?}`).
    pub reads: Json,
}

fn usage(wasm_ops: u64) -> Json {
    let mut fields = alloc::vec![("wasmOps", Json::Int(wasm_ops as i64))];
    for k in ["jsTicks", "sqlSteps", "pageReads", "pageWrites", "casBytes", "bytesHashed", "sigVerifies"] {
        fields.push((k, Json::Int(0)));
    }
    obj(fields)
}

fn writes_json(writes: &[(String, Vec<Json>)]) -> Json {
    Json::Object(writes.iter().map(|(t, l)| (t.clone(), Json::Array(l.clone()))).collect())
}

/// Whether the runtime records this output inline (`fitsWasiProcV3Output`): one past that is recorded in part by reference, or refused.
pub fn fits(r: &RunResult) -> bool {
    // A character takes at most six bytes in JSON, and the rest of an output without effects far less than 1,024: so most need not be written out for this
    let len = |s: &Stream| if s.root.is_some() { 0 } else { s.bytes.len() };
    let text = len(&r.stdout) + len(&r.stderr) + r.cwd.as_ref().map_or(0, String::len);
    if r.commands.is_empty() && r.writes.is_empty() && text <= (65_536 - 1024) / 6 {
        return true;
    }
    let output = output_value(r);
    output.canonical_string().len() <= 65_536 && output.within(&mut 8192, 32)
}

/// The runtime's output JSON for this run (stable form).
pub fn output_json(r: &RunResult) -> String {
    output_value(r).canonical_string()
}

fn output_value(r: &RunResult) -> Json {
    match &r.outcome {
        Outcome::Exit(code) => {
            let mut fields = alloc::vec![
                ("exitCode", Json::Int(i64::from(*code))),
            ];
            if let Some(sig) = r.signal {
                fields.push(("signal", Json::Int(i64::from(sig))));
            }
            r.stdout.put(&mut fields, "stdout", "stdoutRef");
            r.stderr.put(&mut fields, "stderr", "stderrRef");
            if let Some(cwd) = &r.cwd {
                fields.push(("cwd", Json::Str(cwd.clone())));
            }
            fields.push(("commands", Json::Array(r.commands.clone())));
            fields.push(("writes", writes_json(&r.writes)));
            fields.push(("usage", usage(r.wasm_ops)));
            obj(fields)
        }
        other => obj(alloc::vec![("rejected", Json::Str(alloc::format!("wasi:{}", other.name())))]),
    }
}

/// `effects`.
pub fn effects(r: &RunResult) -> Vec<u8> {
    let mut entries = Vec::new();
    if !r.commands.is_empty() {
        entries.push(("commands", Json::Array(r.commands.clone())));
    }
    if !r.writes.is_empty() {
        entries.push(("writes", writes_json(&r.writes)));
    }
    if let Some(cwd) = &r.cwd {
        entries.push(("cwd", Json::Str(cwd.clone())));
    }
    // The streams that the output names by reference. Their own fields hold the bytes
    let by_reference: Vec<Json> = [("stdout", &r.stdout), ("stderr", &r.stderr)].iter().filter(|(_, s)| s.root.is_some()).map(|(name, _)| Json::Str(String::from(*name))).collect();
    if !by_reference.is_empty() {
        entries.push(("byReference", Json::Array(by_reference)));
    }
    if entries.is_empty() { Vec::new() } else { obj(entries).canonical_string().into_bytes() }
}

/// `reads`: the observed read set without `pure`, which an empty field says.
pub fn reads(r: &RunResult) -> Vec<u8> {
    match &r.reads {
        Json::Object(entries) if !entries.iter().any(|(k, v)| k == "pure" && matches!(v, Json::Bool(true))) => {
            Json::Object(entries.iter().filter(|(k, _)| k != "pure").cloned().collect()).canonical_string().into_bytes()
        }
        _ => Vec::new(),
    }
}

/// The observed read set as `executeWasiProcV3` shapes it.
pub fn reads_json(entries: &BTreeMap<String, Option<String>>, dirs: &BTreeMap<String, String>, log: &[Json], users: &BTreeMap<String, String>, mounted: Option<bool>) -> Json {
    let pure = entries.is_empty() && dirs.is_empty() && log.is_empty() && users.is_empty() && mounted.is_none();
    let mut fields = alloc::vec![
        ("entries", Json::Object(entries.iter().map(|(k, v)| (k.clone(), v.clone().map(Json::Str).unwrap_or(Json::Null))).collect())),
        ("dirs", Json::Object(dirs.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())),
        ("log", Json::Array(log.to_vec())),
        ("pure", Json::Bool(pure)),
    ];
    if !users.is_empty() {
        fields.push(("users", Json::Object(users.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())));
    }
    if let Some(mounted) = mounted {
        fields.push(("mountedDrive", Json::Bool(mounted)));
    }
    obj(fields)
}

/// The invocation's part of the statement, made before the witness moves into the run.
pub struct Header {
    pub salt: [u8; 32],
    pub by: [u8; 32],
    pub max_fuel: u64,
    /// Of the question. That of `program` is left out until the program is known.
    question: [[u8; 32]; 8],
}

/// Why a run has no statement: a program gets no such text or time.
pub const UNSTATED: &str = "UNSUPPORTED_IMPORT: a text with a zero in it, a variable with = in its name or a time before 1970 is outside the provable posix/v1 profile";

fn leaf(salt: &[u8; 32], field: Field, bytes: &[u8]) -> [u8; 32] {
    run::leaf(sha256, &run::key(sha256, salt, field), field, bytes)
}

impl Invocation {
    pub fn header(&self) -> Result<Header, String> {
        self.header_by(&blob_dag_hash)
    }

    /// The same for a guest that holds its programs in another form: `root` says the blob DAG root of what stands for one.
    pub fn header_by(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<Header, String> {
        self.header_stating(self.time_ms, &self.intent_id, root)
    }

    /// What all steps of a job in slices are stated with: no time and no id, which each step has of its own (`slices::common`).
    pub fn job_header_by(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<Header, String> {
        self.header_stating(0, "", root)
    }

    fn header_stating(&self, time_ms: i64, intent_id: &str, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<Header, String> {
        let env = self.env_list();
        // The first `=` ends a name
        let variables: Vec<(&str, &str)> = env.iter().filter_map(|v| v.split_once('=')).collect();
        let stated = || {
            if self.env.iter().any(|(name, _)| name.contains('=')) {
                return None;
            }
            let time = u64::try_from(time_ms).ok()?;
            Some((run::args(self.args.iter().map(|a| a.as_bytes()))?, run::environment(time, intent_id, &variables)?))
        };
        let (args, environment) = stated().ok_or_else(|| String::from(UNSTATED))?;
        let limits = run::limits(self.max_fuel, self.max_memory_bytes);
        let grants = self.grants(root);
        let mut question = [[0; 32]; 8];
        for (field, bytes) in [
            (Field::Rules, run::PROCESS_RULES.as_bytes()),
            (Field::Args, &args),
            (Field::Input, &self.stdin),
            (Field::Environment, &environment),
            (Field::Grants, &grants),
            (Field::Limits, &limits),
            (Field::Place, &self.place),
        ] {
            question[field as usize] = leaf(&self.salt, field, bytes);
        }
        Ok(Header { salt: self.salt, by: self.by, max_fuel: self.max_fuel, question })
    }
}

/// The run as it is stated: all leaves, and the names over them.
#[derive(Clone, Debug)]
pub struct Stated {
    pub leaves: [[u8; 32]; 16],
    pub names: Names,
}

/// `given`: the proofs that the run took. Every engine and the TypeScript statement builder have to give the same name.
pub fn state(header: &Header, id: &ModuleIdentity, r: &RunResult, given: &[([u8; 32], [u8; 32])]) -> Stated {
    let exited = matches!(r.outcome, Outcome::Exit(_));
    let signal = r.signal.filter(|_| exited).map_or(0, |s| s as u8);
    let end = match r.outcome {
        Outcome::Exit(_) if signal != 0 => run::End::Signal,
        Outcome::Exit(_) => run::End::Exit,
        Outcome::FuelExhausted => run::End::FuelExhausted,
        Outcome::StackExhausted => run::End::StackExhausted,
        Outcome::Trapped => run::End::Trapped,
        Outcome::ModuleRejected => run::End::ModuleRejected,
        Outcome::Deadlock => run::End::Deadlock,
    };
    let outcome = run::outcome(end, if let Outcome::Exit(code) = r.outcome { code } else { 0 }, signal);
    let fuel = run::fuel(r.fuel_used, if exited { r.wasm_ops } else { 0 });
    let given: Vec<u8> = given.iter().flat_map(|(image, journal)| image.iter().chain(journal)).copied().collect();
    let (stdout, stderr, effects) = if exited { (&r.stdout.bytes[..], &r.stderr.bytes[..], effects(r)) } else { (&b""[..], &b""[..], Vec::new()) };
    let reads = reads(r);
    let mut leaves = [[0; 32]; 16];
    leaves[..8].copy_from_slice(&header.question);
    for (field, bytes) in [
        (Field::Program, &id.module[..]),
        (Field::Outcome, &outcome),
        (Field::Stdout, stdout),
        (Field::Stderr, stderr),
        (Field::Effects, &effects),
        (Field::Reads, &reads),
        // A process leaves nothing behind but its effects
        (Field::State, b""),
        (Field::Fuel, &fuel),
        (Field::Given, &given),
    ] {
        leaves[field as usize] = leaf(&header.salt, field, bytes);
    }
    Stated { leaves, names: run::names(sha256, &leaves) }
}
