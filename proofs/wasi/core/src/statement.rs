//! The process statement: what a receipt proves about one `wasi-proc-v3` run.
//!
//! Journal (`chronolog-wasi-process-run/v3`), JSON with this exact field order:
//!
//! ```text
//! {"format":"chronolog-wasi-process-run/v3","profile":"wasi-proc-v3","io":"posix/v1",
//!  "module":"cas:sha256-<blob DAG root of the executed .wasm>",
//!  "rules":"chronolog-wasm-rules/v3","maxMemoryBytes":N,
//!  "preState":"<hex>","input":"<hex>","reads":"<hex>","postState":"<hex>","outputs":"<hex>",
//!  "outcome":"exit"|"fuel_exhausted"|"stack_exhausted"|"trapped"|"module_rejected",
//!  "exitCode":N|null,"fuel":{"limit":N,"used":N}}
//! ```
//!
//! - `preState` = H(`chronolog-wasi-pre-state/v2`, salt || stableJson({args, cwd, env, executables,
//!   intentId, io, maxFuel, maxMemoryBytes, packageInodes, packages, programLimits?, queriesLog,
//!   timeMs, writes})): the invocation, the descriptor's package map, every package program a
//!   child may run (its module root, tool environment and limits, when its package sets any), the
//!   root package's limits (when it sets any) and the topics the run may write.
//! - `input` = H(`chronolog-wasi-input/v1`, salt || stdin).
//! - `reads` = H(`chronolog-wasi-reads/v1`, salt || stableJson(reads)): the read set the run
//!   observed (`{entries, dirs, log, pure, users?}` as `executeWasiProcV3` records it), for every
//!   outcome. A replica checks it against its own drive, log and accounts.
//! - `postState` = H(`chronolog-wasi-post-state/v1`, stableJson({commands, writes})).
//! - `outputs` = H(`chronolog-wasi-outputs/v1`, stableJson(output)) where `output` is exactly the
//!   `executeWasiProcV3` output JSON (`{exitCode, stdout, stderr, cwd?, commands, writes, usage}`
//!   or `{rejected}`).
//!
//! H is Chronolog's domain-separated SHA-256.
//!
//! A run with a salt that is not zero has a sealed journal instead (`chronolog-wasi-process-sealed/v1`,
//! [`sealed_journal`]): one commitment for each field under a key of its own, so whoever made the proof
//! can open any of them to anybody and the others stay hidden.

use crate::cas::{blob_dag_hash, cas_ref, domain_hasher, hex};
use crate::host::{Executable, Limits, UserAnswer};
use crate::json::Json;
use crate::vfs::{CasNode, DriveWitness, VfsEntry};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest;

pub const JOURNAL_FORMAT: &str = "chronolog-wasi-process-run/v3";
pub const SEALED_JOURNAL_FORMAT: &str = "chronolog-wasi-process-sealed/v1";
/// The fields of a sealed journal, in its order.
pub const SEALED_FIELDS: [&str; 13] = [
    "args", "context", "effects", "environment", "fuel", "input", "limits", "module", "outcome", "programs", "reads", "stderr", "stdout",
];
pub const IO_PROFILE: &str = "posix/v1";
pub const RULES_VERSION: &str = crate::meter::WASM_RULES_VERSION;

/// Whether there is a proof by `image` with this journal. A guest shows that by an assumption, which the prover has to resolve, and never answers no: a run in which a proof does
/// not hold can't be proved. It doesn't look at the receipt, which a device does that runs the same.
pub type Proven = fn(receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> bool;

/// Whether a proof with this journal is one that counts inside of a sealed run: of a public run, or of a sealed one that goes by the same reference image.
pub fn counts_inside(journal: &[u8], reference: &[u8; 32]) -> bool {
    journal.starts_with(alloc::format!("{{\"format\":\"{JOURNAL_FORMAT}\",").as_bytes())
        || journal.starts_with(alloc::format!("{{\"format\":\"{SEALED_JOURNAL_FORMAT}\",\"reference\":\"{}\",", hex(reference)).as_bytes())
}

/// One process invocation, after the runtime's input normalization, with its witness.
#[derive(Default)]
pub struct Invocation {
    pub args: Vec<String>,
    /// The effective environment (`{ ...toolDefaults, ...inputs.env }`), any order.
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub stdin: Vec<u8>,
    pub time_ms: i64,
    pub intent_id: String,
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
    /// Zero for a public run. Any other makes the journal a sealed one.
    pub salt: [u8; 32],
    /// What a sealed proof is for (a digest its checker expects), in the open: a proof made for one use is none for another.
    pub purpose: [u8; 32],
    /// The image of the reference guest, which a sealed run takes other proofs by (`chronolog_proc.zk_verify`). No guest knows its own, so the journal names it, always, and a
    /// checker compares it with the one that it checks the receipt against.
    pub reference: [u8; 32],
    /// How this guest or host makes sure of another proof: of the receipt, the journal and the image. None: it can't.
    pub proven: Option<Proven>,
    pub package_inodes: bool,
    pub queries_log: bool,
    pub packages: Vec<(String, String)>,
    pub executables: Vec<Executable>,
    /// The limits of the run's first program (its package's `tool.limits`).
    pub program_limits: Limits,
    /// Optional POSIX process profile (`"posix-processes-v1"`). Omitted from pre-state when `None`.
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

/// `{ maxFuel?, maxMemoryBytes? }`, or `None` when a package sets no limits: the pre-state of a
/// run without limits is the one it was before limits existed.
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
        crate::host::env_list(&self.cwd, &self.env)
    }

    /// The run's first program's memory maximum (`wasiProgramMemory`).
    pub fn program_memory(&self) -> u64 {
        self.program_limits.max_memory_bytes.unwrap_or(self.max_memory_bytes).min(self.max_memory_bytes)
    }

    fn sorted_writes(&self) -> Vec<String> {
        let mut writes = self.writes.clone();
        writes.sort_by(|a, b| crate::json::js_cmp(a, b));
        writes.dedup();
        writes
    }

    fn executables_json(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Json {
        let mut executables: Vec<&Executable> = self.executables.iter().collect();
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

    fn packages_json(&self) -> Json {
        Json::Object(self.packages.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())
    }

    pub fn pre_state_doc(&self) -> String {
        self.pre_state_doc_by(&blob_dag_hash)
    }

    fn pre_state_doc_by(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> String {
        let writes = self.sorted_writes();
        let mut doc = obj(alloc::vec![
            ("args", str_list(&self.args)),
            ("cwd", Json::Str(self.cwd.clone())),
            ("env", str_list(&self.env_list())),
            ("executables", self.executables_json(root)),
            ("intentId", Json::Str(self.intent_id.clone())),
            ("io", Json::Str(String::from(IO_PROFILE))),
            ("maxFuel", Json::Int(self.max_fuel as i64)),
            ("maxMemoryBytes", Json::Int(self.max_memory_bytes as i64)),
            ("packageInodes", Json::Bool(self.package_inodes)),
            ("packages", self.packages_json()),
            ("queriesLog", Json::Bool(self.queries_log)),
            ("timeMs", Json::Int(self.time_ms)),
            ("writes", str_list(&writes)),
        ]);
        if let (Some(l), Json::Object(entries)) = (limits_json(&self.program_limits), &mut doc) {
            entries.push((String::from("programLimits"), l));
        }
        if let (Some(p), Json::Object(entries)) = (&self.processes, &mut doc) {
            entries.push((String::from("processes"), Json::Str(p.clone())));
        }
        doc.canonical_string()
    }

    pub fn pre_state_digest(&self) -> [u8; 32] {
        self.pre_state_digest_by(&blob_dag_hash)
    }

    fn pre_state_digest_by(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
        let mut h = domain_hasher("chronolog-wasi-pre-state/v2");
        h.update(self.salt);
        h.update(self.pre_state_doc_by(root).as_bytes());
        h.finalize().into()
    }

    pub fn input_digest(&self) -> [u8; 32] {
        let mut h = domain_hasher("chronolog-wasi-input/v1");
        h.update(self.salt);
        h.update(&self.stdin);
        h.finalize().into()
    }

    /// Wire encoding of the private guest input: `CWPI4`, then length-prefixed fields.
    pub fn encode(&self, module: &[u8]) -> Vec<u8> {
        let mut w = Wire(Vec::with_capacity(256 + module.len() + self.stdin.len()));
        w.raw(b"CWPI4");
        w.bytes(module);
        w.strs(&self.args);
        w.pairs(&self.env);
        w.str(&self.cwd);
        w.bytes(&self.stdin);
        w.raw(&self.time_ms.to_le_bytes());
        w.str(&self.intent_id);
        w.raw(&self.max_fuel.to_le_bytes());
        w.raw(&self.max_memory_bytes.to_le_bytes());
        w.raw(&self.salt);
        w.raw(&self.purpose);
        w.raw(&self.reference);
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
                    w.opt_str(&e.target);
                    w.opt_int(e.updated_at_ms);
                }
            }
        }
        w.u32(self.drive.dirs.len() as u32);
        for (dir, names) in &self.drive.dirs {
            w.str(dir);
            w.strs(names);
        }
        w.u32(self.drive.nodes.len() as u32);
        for node in self.drive.nodes.values() {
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
        if let Some(p) = &self.processes {
            w.raw(&[1]);
            w.str(p);
        }
        w.0
    }

    /// Decode [`Invocation::encode`]; returns the invocation and the root module bytes.
    pub fn decode(bytes: &[u8]) -> Option<(Invocation, Vec<u8>)> {
        let mut r = WireReader { b: bytes, p: 0 };
        if r.take(5)? != b"CWPI4" {
            return None;
        }
        let module = r.bytes()?.to_vec();
        let mut inv = Invocation { args: r.strs()?, env: r.pairs()?, cwd: r.string()?, stdin: r.bytes()?.to_vec(), ..Default::default() };
        inv.time_ms = r.i64()?;
        inv.intent_id = r.string()?;
        inv.max_fuel = r.i64()? as u64;
        inv.max_memory_bytes = r.i64()? as u64;
        inv.salt = r.take(32)?.try_into().ok()?;
        inv.purpose = r.take(32)?.try_into().ok()?;
        inv.reference = r.take(32)?.try_into().ok()?;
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
                    target: r.opt_str()?,
                    updated_at_ms: r.opt_int()?,
                })
            } else {
                None
            };
            inv.drive.entries.insert(path, entry);
        }
        for _ in 0..r.u32()? {
            let dir = r.string()?;
            inv.drive.dirs.insert(dir, r.strs()?);
        }
        for _ in 0..r.u32()? {
            let bytes = r.bytes()?.to_vec();
            let mut links = Vec::new();
            for _ in 0..r.u32()? {
                links.push(r.take(32)?.try_into().ok()?);
            }
            let hash = crate::cas::cas_node_hash(&bytes, &links);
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
        if r.p < bytes.len() && r.flag()? {
            inv.processes = Some(r.string()?);
        }
        // A public journal doesn't say what the proof is for, or by which image it took others: a run that asks for that has a salt.
        if inv.salt == [0; 32] && (inv.purpose != [0; 32] || inv.reference != [0; 32]) {
            return None;
        }
        if r.p != bytes.len() || inv.max_fuel == 0 || inv.max_fuel > (1 << 53) - 1 {
            return None;
        }
        Some((inv, module))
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

/// What the module identity part of the statement says.
pub struct ModuleIdentity {
    /// Blob DAG root of the executed module bytes.
    pub module: [u8; 32],
}

/// Everything the run produced, in runtime terms.
pub struct RunResult {
    pub outcome: Outcome,
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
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

/// The runtime's output JSON for this run (stable form).
/// `fitsWasiProcV3Output`: an output past it is recorded in part by reference, or refused.
fn fits(output: &Json, text: &str) -> bool {
    text.len() <= 65_536 && output.within(&mut 8192, 32)
}

/// The output the runtime records inline, or `None` when it does not fit.
pub fn output_json(r: &RunResult) -> Option<String> {
    let output = output_value(r);
    let text = output.canonical_string();
    fits(&output, &text).then_some(text)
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
            fields.push(("stdout", Json::Str(r.stdout.clone())));
            fields.push(("stderr", Json::Str(r.stderr.clone())));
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

pub fn post_state_json(r: &RunResult) -> String {
    let (commands, writes) = match r.outcome {
        Outcome::Exit(_) => (Json::Array(r.commands.clone()), writes_json(&r.writes)),
        _ => (Json::Array(Vec::new()), Json::Object(Vec::new())),
    };
    obj(alloc::vec![("commands", commands), ("writes", writes)]).canonical_string()
}

/// The observed read set as `executeWasiProcV3` shapes it.
pub fn reads_json(entries: &BTreeMap<String, Option<String>>, dirs: &BTreeMap<String, String>, log: &[Json], users: &BTreeMap<String, String>) -> Json {
    let pure = entries.is_empty() && dirs.is_empty() && log.is_empty() && users.is_empty();
    let mut fields = alloc::vec![
        ("entries", Json::Object(entries.iter().map(|(k, v)| (k.clone(), v.clone().map(Json::Str).unwrap_or(Json::Null))).collect())),
        ("dirs", Json::Object(dirs.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())),
        ("log", Json::Array(log.to_vec())),
        ("pure", Json::Bool(pure)),
    ];
    if !users.is_empty() {
        fields.push(("users", Json::Object(users.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())));
    }
    obj(fields)
}

fn digest(domain: &str, salt: Option<&[u8; 32]>, text: &str) -> [u8; 32] {
    let mut h = domain_hasher(domain);
    if let Some(s) = salt {
        h.update(s);
    }
    h.update(text.as_bytes());
    h.finalize().into()
}

/// The invocation's part of the statement, computed before the witness moves into the run.
pub struct Header {
    pub pre_state: [u8; 32],
    pub input: [u8; 32],
    pub salt: [u8; 32],
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
    /// The commitments a sealed journal makes of the invocation; `None` for a public run.
    pub sealed: Option<SealedHeader>,
}

pub struct SealedHeader {
    pub purpose: [u8; 32],
    pub reference: [u8; 32],
    fields: Vec<(&'static str, [u8; 32])>,
}

/// The commitment to one field of a sealed run. Its key comes from the salt and the field's name, so to open one field
/// is to give its key and its value, and says nothing of the others.
pub fn seal(salt: &[u8; 32], field: &str, value: &[u8]) -> [u8; 32] {
    let mut key = domain_hasher("chronolog-wasi-seal-key/v1");
    key.update(salt);
    key.update(field.as_bytes());
    let mut h = domain_hasher("chronolog-wasi-seal/v1");
    h.update(key.finalize());
    h.update(value);
    h.finalize().into()
}

impl Invocation {
    fn sealed_header(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Option<SealedHeader> {
        if self.salt == [0; 32] {
            return None;
        }
        let mut context = alloc::vec![
            ("intentId", Json::Str(self.intent_id.clone())),
            ("packageInodes", Json::Bool(self.package_inodes)),
            ("queriesLog", Json::Bool(self.queries_log)),
            ("timeMs", Json::Int(self.time_ms)),
            ("writes", str_list(&self.sorted_writes())),
        ];
        if let Some(p) = &self.processes {
            context.push(("processes", Json::Str(p.clone())));
        }
        let mut programs = alloc::vec![("executables", self.executables_json(root)), ("packages", self.packages_json())];
        if let Some(l) = limits_json(&self.program_limits) {
            programs.push(("programLimits", l));
        }
        let environment = obj(alloc::vec![("cwd", Json::Str(self.cwd.clone())), ("env", str_list(&self.env_list()))]);
        let limits = obj(alloc::vec![("maxFuel", Json::Int(self.max_fuel as i64)), ("maxMemoryBytes", Json::Int(self.max_memory_bytes as i64))]);
        let of = |field: &'static str, doc: Json| (field, seal(&self.salt, field, doc.canonical_string().as_bytes()));
        Some(SealedHeader {
            purpose: self.purpose,
            reference: self.reference,
            fields: alloc::vec![
                of("args", str_list(&self.args)),
                of("context", obj(context)),
                of("environment", environment),
                ("input", seal(&self.salt, "input", &self.stdin)),
                of("limits", limits),
                of("programs", obj(programs)),
            ],
        })
    }

    pub fn header(&self) -> Header {
        self.header_by(&blob_dag_hash)
    }

    /// The same for a guest that holds its programs in another form: `root` says the blob DAG root of what stands for one.
    pub fn header_by(&self, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Header {
        Header { sealed: self.sealed_header(root), pre_state: self.pre_state_digest_by(root), input: self.input_digest(), salt: self.salt, max_fuel: self.max_fuel, max_memory_bytes: self.max_memory_bytes }
    }
}

/// Build the journal bytes of a run with the recorded `output` (`output_json`). Both guests and the TypeScript statement builder must agree on them.
pub fn journal(inv: &Header, id: &ModuleIdentity, r: &RunResult, output: &str) -> Vec<u8> {
    if let Some(sealed) = &inv.sealed {
        return sealed_journal(&inv.salt, sealed, id, r);
    }
    let mut j = String::with_capacity(720);
    j.push_str("{\"format\":\"");
    j.push_str(JOURNAL_FORMAT);
    j.push_str("\",\"profile\":\"wasi-proc-v3\",\"io\":\"");
    j.push_str(IO_PROFILE);
    j.push_str("\",\"module\":\"");
    j.push_str(&cas_ref(&id.module));
    j.push_str("\",\"rules\":\"");
    j.push_str(RULES_VERSION);
    j.push('"');
    j.push_str(&alloc::format!(",\"maxMemoryBytes\":{}", inv.max_memory_bytes));
    for (key, value) in [
        ("preState", inv.pre_state),
        ("input", inv.input),
        ("reads", digest("chronolog-wasi-reads/v1", Some(&inv.salt), &r.reads.canonical_string())),
        ("postState", digest("chronolog-wasi-post-state/v1", None, &post_state_json(r))),
        ("outputs", digest("chronolog-wasi-outputs/v1", None, output)),
    ] {
        j.push_str(&alloc::format!(",\"{key}\":\"{}\"", hex(&value)));
    }
    j.push_str(&alloc::format!(",\"outcome\":\"{}\"", r.outcome.name()));
    match r.outcome {
        Outcome::Exit(code) => j.push_str(&alloc::format!(",\"exitCode\":{code}")),
        _ => j.push_str(",\"exitCode\":null"),
    }
    j.push_str(&alloc::format!(",\"fuel\":{{\"limit\":{},\"used\":{}}}}}", inv.max_fuel, r.fuel_used));
    j.into_bytes()
}

/// The journal of a run with a salt. It shows that some program ran by these rules, `purpose`, and `reference`. Everything else, how it ended
/// and what it took included, is a commitment (`SEALED_FIELDS`). As in the output, a run that did not exit has no streams or effects.
fn sealed_journal(salt: &[u8; 32], header: &SealedHeader, id: &ModuleIdentity, r: &RunResult) -> Vec<u8> {
    let exited = matches!(r.outcome, Outcome::Exit(_));
    let mut outcome = alloc::vec![
        ("exitCode", if let Outcome::Exit(code) = r.outcome { Json::Int(i64::from(code)) } else { Json::Null }),
        ("outcome", Json::Str(String::from(r.outcome.name()))),
    ];
    let mut effects = alloc::vec![("commands", Json::Array(Vec::new())), ("writes", Json::Object(Vec::new()))];
    if exited {
        if let Some(sig) = r.signal {
            outcome.push(("signal", Json::Int(i64::from(sig))));
        }
        effects = alloc::vec![("commands", Json::Array(r.commands.clone())), ("writes", writes_json(&r.writes))];
        if let Some(cwd) = &r.cwd {
            effects.push(("cwd", Json::Str(cwd.clone())));
        }
    }
    let of = |field: &'static str, doc: Json| (field, seal(salt, field, doc.canonical_string().as_bytes()));
    let stream = |field: &'static str, text: &str| (field, seal(salt, field, if exited { text.as_bytes() } else { b"" }));
    let mut fields = header.fields.clone();
    fields.extend([
        of("effects", obj(effects)),
        of("fuel", obj(alloc::vec![("used", Json::Int(r.fuel_used as i64))])),
        of("module", Json::Str(cas_ref(&id.module))),
        of("outcome", obj(outcome)),
        of("reads", r.reads.clone()),
        stream("stderr", &r.stderr),
        stream("stdout", &r.stdout),
    ]);
    fields.sort_by_key(|(name, _)| *name);
    let mut j = alloc::format!(
        "{{\"format\":\"{SEALED_JOURNAL_FORMAT}\",\"reference\":\"{}\",\"profile\":\"wasi-proc-v3\",\"io\":\"{IO_PROFILE}\",\"rules\":\"{RULES_VERSION}\",\"purpose\":\"{}\",\"sealed\":{{",
        hex(&header.reference),
        hex(&header.purpose)
    );
    for (i, (name, digest)) in fields.iter().enumerate() {
        j.push_str(&alloc::format!("{}\"{name}\":\"{}\"", if i == 0 { "" } else { "," }, hex(digest)));
    }
    j.push_str("}}");
    j.into_bytes()
}
