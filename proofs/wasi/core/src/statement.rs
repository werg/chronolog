//! The process statement: what a receipt proves about one `wasi-proc-v3` run.
//!
//! Journal (`chronolog-wasi-process-run/v1`), JSON with this exact field order:
//!
//! ```text
//! {"format":"chronolog-wasi-process-run/v1","profile":"wasi-proc-v3","io":"stdio/v1",
//!  "module":"cas:sha256-<blob DAG root of the executed .wasm>",
//!  "metered":"<sha256 of the metered module>"|null,"maxMemoryBytes":N,
//!  "preState":"<hex>","input":"<hex>","postState":"<hex>","outputs":"<hex>",
//!  "outcome":"exit"|"fuel_exhausted"|"stack_exhausted"|"trapped"|"module_rejected",
//!  "exitCode":N|null,"fuel":{"limit":N,"used":N}}
//! ```
//!
//! - `preState` = H(`chronolog-wasi-pre-state/v1`, salt || stableJson({args, cwd, env, fds,
//!   intentId, maxFuel, maxMemoryBytes, timeMs})), with `env` the sorted `K=V` list the guest sees.
//! - `input` = H(`chronolog-wasi-input/v1`, salt || stdin).
//! - `postState` = H(`chronolog-wasi-post-state/v1`, stableJson({commands, writes})): the durable
//!   effects a replica would apply.
//! - `outputs` = H(`chronolog-wasi-outputs/v1`, stableJson(output)) where `output` is exactly the
//!   `executeWasiProcV3` output JSON (`{exitCode, stdout, stderr, commands, writes, usage}` or
//!   `{rejected}`).
//!
//! H is Chronolog's domain-separated SHA-256. The salt hides low-entropy private inputs; with a
//! zero salt anyone holding the invocation can recompute both digests.

use crate::cas::{cas_ref, domain_hasher, hex};
use crate::json::{obj, s, Value};
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest;

pub const JOURNAL_FORMAT: &str = "chronolog-wasi-process-run/v1";
pub const IO_PROFILE: &str = "stdio/v1";

/// One process invocation, after the runtime's input normalization.
#[derive(Clone, Debug, Default)]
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
    pub salt: [u8; 32],
}

impl Invocation {
    /// `Object.entries({ PWD: cwd, ...env }).sort().map(([k, v]) => `${k}=${v}`)`.
    pub fn env_list(&self) -> Vec<String> {
        let mut entries: Vec<(String, String)> = Vec::with_capacity(self.env.len() + 1);
        entries.push((String::from("PWD"), self.cwd.clone()));
        for (k, v) in &self.env {
            if let Some(e) = entries.iter_mut().find(|(ek, _)| ek == k) {
                e.1 = v.clone();
            } else {
                entries.push((k.clone(), v.clone()));
            }
        }
        entries.sort_by(|a, b| crate::json::js_cmp(&a.0, &b.0));
        entries.into_iter().map(|(k, v)| alloc::format!("{k}={v}")).collect()
    }

    pub fn pre_state_digest(&self) -> [u8; 32] {
        let doc = obj(alloc::vec![
            ("args", Value::Array(self.args.iter().map(|a| s(a)).collect())),
            ("cwd", s(&self.cwd)),
            ("env", Value::Array(self.env_list().iter().map(|e| s(e)).collect())),
            ("fds", s(IO_PROFILE)),
            ("intentId", s(&self.intent_id)),
            ("maxFuel", Value::UInt(self.max_fuel)),
            ("maxMemoryBytes", Value::UInt(self.max_memory_bytes)),
            ("timeMs", Value::Int(self.time_ms)),
        ])
        .to_string();
        let mut h = domain_hasher("chronolog-wasi-pre-state/v1");
        h.update(self.salt);
        h.update(doc.as_bytes());
        h.finalize().into()
    }

    pub fn input_digest(&self) -> [u8; 32] {
        let mut h = domain_hasher("chronolog-wasi-input/v1");
        h.update(self.salt);
        h.update(&self.stdin);
        h.finalize().into()
    }

    /// Wire encoding of the private guest input: `CWPI1`, then length-prefixed fields.
    pub fn encode(&self, module: &[u8]) -> Vec<u8> {
        let mut w = Vec::with_capacity(64 + module.len() + self.stdin.len());
        w.extend_from_slice(b"CWPI1");
        put_bytes(&mut w, module);
        put_u32(&mut w, self.args.len() as u32);
        for a in &self.args {
            put_bytes(&mut w, a.as_bytes());
        }
        put_u32(&mut w, self.env.len() as u32);
        for (k, v) in &self.env {
            put_bytes(&mut w, k.as_bytes());
            put_bytes(&mut w, v.as_bytes());
        }
        put_bytes(&mut w, self.cwd.as_bytes());
        put_bytes(&mut w, &self.stdin);
        w.extend_from_slice(&self.time_ms.to_le_bytes());
        put_bytes(&mut w, self.intent_id.as_bytes());
        w.extend_from_slice(&self.max_fuel.to_le_bytes());
        w.extend_from_slice(&self.max_memory_bytes.to_le_bytes());
        w.extend_from_slice(&self.salt);
        w
    }

    /// Decode [`Invocation::encode`]; returns the invocation and the module bytes.
    pub fn decode(bytes: &[u8]) -> Option<(Invocation, Vec<u8>)> {
        let mut r = WireReader { b: bytes, p: 0 };
        if r.take(5)? != b"CWPI1" {
            return None;
        }
        let module = r.bytes()?.to_vec();
        let mut inv = Invocation::default();
        for _ in 0..r.u32()? {
            inv.args.push(r.string()?);
        }
        for _ in 0..r.u32()? {
            let k = r.string()?;
            let v = r.string()?;
            inv.env.push((k, v));
        }
        inv.cwd = r.string()?;
        inv.stdin = r.bytes()?.to_vec();
        inv.time_ms = i64::from_le_bytes(r.take(8)?.try_into().ok()?);
        inv.intent_id = r.string()?;
        inv.max_fuel = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        inv.max_memory_bytes = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        inv.salt = r.take(32)?.try_into().ok()?;
        if r.p != bytes.len() || inv.max_fuel == 0 || inv.max_fuel > (1 << 53) - 1 {
            return None;
        }
        Some((inv, module))
    }
}

fn put_u32(w: &mut Vec<u8>, n: u32) {
    w.extend_from_slice(&n.to_le_bytes());
}
fn put_bytes(w: &mut Vec<u8>, b: &[u8]) {
    put_u32(w, b.len() as u32);
    w.extend_from_slice(b);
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
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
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
}

impl Outcome {
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Exit(_) => "exit",
            Outcome::FuelExhausted => "fuel_exhausted",
            Outcome::StackExhausted => "stack_exhausted",
            Outcome::Trapped => "trapped",
            Outcome::ModuleRejected => "module_rejected",
        }
    }
}

/// What the module identity part of the statement says.
pub struct ModuleIdentity {
    /// Blob DAG root of the executed module bytes.
    pub module: [u8; 32],
    /// SHA-256 of the metered bytes; `None` when the rewriter rejected the module.
    pub metered: Option<[u8; 32]>,
}

pub struct RunResult<'a> {
    pub outcome: Outcome,
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub wasm_ops: u64,
    pub fuel_used: u64,
}

fn usage(wasm_ops: u64) -> Value {
    obj(alloc::vec![
        ("wasmOps", Value::UInt(wasm_ops)),
        ("jsTicks", Value::UInt(0)),
        ("sqlSteps", Value::UInt(0)),
        ("pageReads", Value::UInt(0)),
        ("pageWrites", Value::UInt(0)),
        ("casBytes", Value::UInt(0)),
        ("bytesHashed", Value::UInt(0)),
        ("sigVerifies", Value::UInt(0)),
    ])
}

/// The runtime's output JSON for this run.
pub fn output_json(r: &RunResult) -> String {
    match &r.outcome {
        Outcome::Exit(code) => obj(alloc::vec![
            ("exitCode", Value::Int(i64::from(*code))),
            ("stdout", s(r.stdout)),
            ("stderr", s(r.stderr)),
            ("commands", Value::Array(Vec::new())),
            ("writes", Value::Object(Vec::new())),
            ("usage", usage(r.wasm_ops)),
        ])
        .to_string(),
        other => obj(alloc::vec![("rejected", Value::Str(alloc::format!("wasi:{}", other.name())))]).to_string(),
    }
}

pub fn post_state_json() -> String {
    obj(alloc::vec![("commands", Value::Array(Vec::new())), ("writes", Value::Object(Vec::new()))]).to_string()
}

fn digest(domain: &str, text: &str) -> [u8; 32] {
    let mut h = domain_hasher(domain);
    h.update(text.as_bytes());
    h.finalize().into()
}

/// Build the journal bytes. Both guests and the TypeScript statement builder must agree on them.
pub fn journal(inv: &Invocation, id: &ModuleIdentity, r: &RunResult) -> Vec<u8> {
    let mut j = String::with_capacity(640);
    j.push_str("{\"format\":\"");
    j.push_str(JOURNAL_FORMAT);
    j.push_str("\",\"profile\":\"wasi-proc-v3\",\"io\":\"");
    j.push_str(IO_PROFILE);
    j.push_str("\",\"module\":\"");
    j.push_str(&cas_ref(&id.module));
    j.push_str("\",\"metered\":");
    match &id.metered {
        Some(m) => {
            j.push('"');
            j.push_str(&hex(m));
            j.push('"');
        }
        None => j.push_str("null"),
    }
    j.push_str(&alloc::format!(",\"maxMemoryBytes\":{}", inv.max_memory_bytes));
    for (key, value) in [
        ("preState", inv.pre_state_digest()),
        ("input", inv.input_digest()),
        ("postState", digest("chronolog-wasi-post-state/v1", &post_state_json())),
        ("outputs", digest("chronolog-wasi-outputs/v1", &output_json(r))),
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
