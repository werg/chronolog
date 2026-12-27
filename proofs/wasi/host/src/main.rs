//! `chronolog-wasi-prover`: native tools for `wasi-proc-v3` process proofs.
//!
//! ```text
//! chronolog-wasi-prover meter <module.wasm> <maxMemoryBytes> <out.wasm>   metered bytes (rewriter parity)
//! chronolog-wasi-prover ref <module.wasm>                                 blob DAG program reference
//! chronolog-wasi-prover run <request.json>                                journal from the native reference
//! chronolog-wasi-prover sources                                          digest of the jet guest's compiled files
//! chronolog-wasi-prover image                                             reference guest image id   [zkvm]
//! chronolog-wasi-prover translator                                        jet translator pin         [zkvm]
//! chronolog-wasi-prover jet-build <module.wasm> <maxMemoryBytes> <dir>    translate + build a jet    [zkvm]
//! chronolog-wasi-prover execute <request.json> [--jet <dir>]              zkVM execution, no proof   [zkvm]
//! chronolog-wasi-prover prove <request.json> <out-dir> [--jet <dir>] [--po2 N]                      [zkvm]
//!     writes receipt.bin, journal.json, output.json, reads.json, proof.json and stats.json
//! chronolog-wasi-prover witness <request.json> <out-dir> [--jet <dir>]    guest.bin and guest.input for a prover elsewhere [zkvm]
//! chronolog-wasi-prover prove <request.json> <out-dir> [--jet <dir>] --receipt <file>  writes the same from that prover's receipt [zkvm]
//! chronolog-wasi-prover verify <receipt> <journal> [--jet <dir>]          check a receipt natively   [zkvm]
//! ```
//!
//! A request is a `chronolog-wasi-proof-input/v3` witness, as `runWasiProcessForProof` writes it:
//! the normalized invocation, the package programs children may run, the committed drive
//! entries, listings and page-file nodes the run opened, and the recorded log/SQL answers and
//! account lookups. Modules are paths (relative to the request) or `base64:` inline bytes.

use chronolog_wasi_proof_core::host::{Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use std::process::ExitCode;

#[cfg(feature = "zkvm")]
mod jet;
#[cfg(feature = "zkvm")]
mod zk;

pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return Err(format!("invalid base64 byte {c}")),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

/// Read a request: the invocation and the module bytes it names.
pub fn read_request(path: &str) -> Result<(Invocation, Vec<u8>, serde_json::Value), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let base = std::path::Path::new(path).parent().unwrap_or(std::path::Path::new("."));
    let (inv, module) = request_value(&v, base)?;
    Ok((inv, module, v))
}

/// A module named by a path (resolved against `base`) or inline as `base64:<bytes>`.
fn module_bytes(name: &str, base: &std::path::Path) -> Result<Vec<u8>, String> {
    match name.strip_prefix("base64:") {
        Some(b) => base64_decode(b),
        None => std::fs::read(base.join(name)).map_err(|e| format!("{name}: {e}")),
    }
}

fn string_map(v: &serde_json::Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| m.iter().map(|(k, val)| (k.clone(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string()))).collect())
        .unwrap_or_default()
}

fn opt_int(v: &serde_json::Value, key: &str) -> Result<Option<i64>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        n => n.as_i64().map(Some).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn opt_str(v: &serde_json::Value, key: &str) -> Result<Option<String>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        s => s.as_str().map(|s| Some(s.to_string())).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn user_answer(v: &serde_json::Value) -> Result<UserAnswer, String> {
    let one = |u: &serde_json::Value| -> Result<(String, i64), String> {
        Ok((u["user"].as_str().ok_or("user.user")?.to_string(), u["uid"].as_i64().ok_or("user.uid")?))
    };
    Ok(match v {
        serde_json::Value::Null => UserAnswer::None,
        serde_json::Value::Array(items) => UserAnswer::All(items.iter().map(one).collect::<Result<_, _>>()?),
        u => {
            let (name, uid) = one(u)?;
            UserAnswer::One(name, uid)
        }
    })
}

/// A package's `tool.limits` (`{ maxFuel?, maxMemoryBytes? }`), absent when it sets none.
fn limits(v: &serde_json::Value) -> Result<Limits, String> {
    if v.is_null() {
        return Ok(Limits::default());
    }
    let field = |k: &str| -> Result<Option<u64>, String> {
        match &v[k] {
            serde_json::Value::Null => Ok(None),
            n => n.as_u64().map(Some).ok_or_else(|| format!("limits.{k}")),
        }
    };
    Ok(Limits { max_memory_bytes: field("maxMemoryBytes")?, max_fuel: field("maxFuel")? })
}

/// Decode a `chronolog-wasi-proof-input/v3` object (written by `runWasiProcessForProof`).
pub fn request_value(v: &serde_json::Value, base: &std::path::Path) -> Result<(Invocation, Vec<u8>), String> {
    if v["format"].as_str() != Some("chronolog-wasi-proof-input/v3") {
        return Err("request.format must be chronolog-wasi-proof-input/v3".into());
    }
    let module = module_bytes(v["module"].as_str().ok_or("request.module")?, base)?;
    let mut inv = Invocation::default();
    inv.args = v["args"].as_array().ok_or("request.args")?.iter().map(|a| a.as_str().map(str::to_string).ok_or("request.args")).collect::<Result<_, _>>()?;
    inv.env = string_map(&v["env"]);
    inv.cwd = v["cwd"].as_str().ok_or("request.cwd")?.to_string();
    inv.stdin = base64_decode(v["stdinBase64"].as_str().unwrap_or(""))?;
    inv.time_ms = v["timeMs"].as_i64().ok_or("request.timeMs")?;
    inv.intent_id = v["intentId"].as_str().ok_or("request.intentId")?.to_string();
    inv.max_fuel = v["maxFuel"].as_u64().ok_or("request.maxFuel")?;
    inv.max_memory_bytes = v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?;
    inv.salt = hex_decode(v["saltHex"].as_str().ok_or("request.saltHex")?)?.try_into().map_err(|_| "saltHex must be 32 bytes")?;
    inv.purpose = hex_decode(v["purposeHex"].as_str().ok_or("request.purposeHex")?)?.try_into().map_err(|_| "purposeHex must be 32 bytes")?;
    inv.reference = hex_decode(v["referenceHex"].as_str().ok_or("request.referenceHex")?)?.try_into().map_err(|_| "referenceHex must be 32 bytes")?;
    inv.package_inodes = v["packageInodes"].as_bool().unwrap_or(false);
    inv.queries_log = v["queriesLog"].as_bool().unwrap_or(false);
    inv.packages = string_map(&v["packages"]);
    for e in v["executables"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.executables.push(Executable {
            package: e["package"].as_str().ok_or("executable.package")?.to_string(),
            bin: e["bin"].as_str().ok_or("executable.bin")?.to_string(),
            module: module_bytes(e["module"].as_str().ok_or("executable.module")?, base)?,
            env: string_map(&e["env"]),
            limits: limits(&e["limits"])?,
        });
    }
    inv.program_limits = limits(&v["programLimits"])?;
    inv.processes = v["processes"].as_str().map(str::to_string);
    inv.writes = v["writes"].as_array().map(|w| w.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let drive = &v["drive"];
    inv.drive.mounted = drive["mounted"].as_bool().unwrap_or(false);
    for (path, e) in drive["entries"].as_object().into_iter().flatten() {
        let entry = if e.is_null() {
            None
        } else {
            Some(VfsEntry {
                kind: e["kind"].as_str().ok_or("drive entry kind")?.to_string(),
                ino: opt_int(e, "ino")?,
                version: opt_int(e, "version")?,
                mode: opt_int(e, "mode")?,
                size: opt_int(e, "size")?,
                page_root: opt_str(e, "pageRoot")?,
                page_size: opt_int(e, "pageSize")?,
                target: opt_str(e, "target")?,
                updated_at_ms: opt_int(e, "updatedAtMs")?,
            })
        };
        inv.drive.entries.insert(path.clone(), entry);
    }
    for (dir, names) in drive["dirs"].as_object().into_iter().flatten() {
        let names = names.as_array().ok_or("drive dir")?.iter().map(|n| n.as_str().map(str::to_string).ok_or("drive dir")).collect::<Result<_, _>>()?;
        inv.drive.dirs.insert(dir.clone(), names);
    }
    for n in drive["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let bytes = base64_decode(n["bytesBase64"].as_str().ok_or("drive node")?)?;
        let links = n["links"].as_array().ok_or("drive node links")?.iter()
            .map(|l| hex_decode(l.as_str().ok_or("drive node link")?)?.try_into().map_err(|_| String::from("drive node link")))
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let hash = chronolog_wasi_proof_core::cas::cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(hash, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let answer = chronolog_wasi_proof_core::json::parse(a["answerJson"].as_str().ok_or("answer.answerJson")?).map_err(|e| format!("answer: {e:?}"))?;
        inv.answers.push((a["key"].as_str().ok_or("answer.key")?.to_string(), answer));
    }
    for u in v["users"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.users.push((u["key"].as_str().ok_or("user.key")?.to_string(), user_answer(&u["value"])?));
    }
    Ok((inv, module))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("meter") if args.len() == 4 => {
            let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
            let max: u64 = args[2].parse().map_err(|_| "maxMemoryBytes")?;
            match chronolog_wasi_proof_core::meter::instrument(&bytes, max, chronolog_wasi_proof_core::meter::validate) {
                Ok(m) => std::fs::write(&args[3], m.bytes).map_err(|e| e.to_string()),
                Err(r) => {
                    println!("rejected:{}", r.0);
                    Ok(())
                }
            }
        }
        Some("ref") if args.len() == 2 => {
            let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
            println!("{}", chronolog_wasi_proof_core::cas::cas_ref(&chronolog_wasi_proof_core::cas::blob_dag_hash(&bytes)));
            Ok(())
        }
        Some("run") if args.len() == 3 && args[2] == "--output" => {
            let (inv, module, _) = read_request(&args[1])?;
            let finished = chronolog_wasi_proof_core::reference::run(inv, &module)?;
            println!("{}", finished.output);
            Ok(())
        }
        Some("sources") if args.len() == 1 => {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let files = chronolog_wasi_proof_core::sources::jet_sources(&root)?;
            println!("{}", chronolog_wasi_proof_core::sources::jet_sources_digest(&files)?);
            Ok(())
        }
        Some("run") if args.len() == 2 => {
            let (inv, module, _) = read_request(&args[1])?;
            let finished = chronolog_wasi_proof_core::reference::run(inv, &module)?;
            println!("{}", String::from_utf8_lossy(&finished.journal));
            Ok(())
        }
        #[cfg(feature = "zkvm")]
        Some(cmd) => zk::command(cmd, &args[1..]),
        _ => Err("usage: chronolog-wasi-prover meter|ref|run|image|jet-build|execute|prove|verify ...".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    /// Differential fixtures shared with `packages/materializer/src/wasi-process-proof.test.ts`:
    /// the TypeScript runtime and this reference engine must commit the same journal bytes.
    #[test]
    fn reference_matches_the_runtime_journals() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
        let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("cases.json")).unwrap()).unwrap();
        let cases = cases.as_array().unwrap();
        assert!(cases.len() >= 32, "fixture list shrank");
        let mut failures = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            // An unprovable run has no witness: run the bare invocation, which must refuse too.
            let input = if case["input"].is_object() {
                case["input"].clone()
            } else {
                let s = &case["scenario"];
                serde_json::json!({
                    "format": "chronolog-wasi-proof-input/v3", "module": s["module"], "args": s["args"], "env": {}, "cwd": "/mnt",
                    "timeMs": s["timeMs"], "intentId": s["intentId"], "maxFuel": s["maxFuel"], "maxMemoryBytes": s["maxMemoryBytes"], "processes": s["processes"],
                    "saltHex": "0".repeat(64), "purposeHex": "0".repeat(64), "referenceHex": "0".repeat(64),
                })
            };
            let (inv, module) = super::request_value(&input, &dir).unwrap();
            let result = chronolog_wasi_proof_core::reference::run(inv, &module);
            match (case["journal"].as_str(), case["unprovable"].as_str().or(case["refused"].as_str()), result) {
                (Some(journal), None, Ok(f)) if f.journal == journal.as_bytes() => {}
                (Some(journal), None, Ok(f)) => failures.push(format!("{name}:\n  runtime   {journal}\n  reference {}", String::from_utf8_lossy(&f.journal))),
                (Some(_), None, Err(e)) => failures.push(format!("{name}: reference failed: {e}")),
                (_, Some(reason), Err(e)) => {
                    let import = reason.rsplit(':').next().unwrap();
                    if !e.contains(import) {
                        failures.push(format!("{name}: expected a refusal naming {import}, got {e}"));
                    }
                }
                (_, Some(_), Ok(_)) => failures.push(format!("{name}: reference proved an unprovable run")),
                _ => failures.push(format!("{name}: fixture needs journal or unprovable")),
            }
            // The same run sealed: every field, on every kind of run.
            if let (Some(digest), None) = (case["sealedSha256"].as_str(), case["refused"].as_str()) {
                let mut input = input;
                input["saltHex"] = "5a".repeat(32).into();
                input["purposeHex"] = "a5".repeat(32).into();
                input["referenceHex"] = "e7".repeat(32).into();
                let (inv, module) = super::request_value(&input, &dir).unwrap();
                let journal = chronolog_wasi_proof_core::reference::run(inv, &module).unwrap().journal;
                let got: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&journal).into();
                if chronolog_wasi_proof_core::cas::hex(&got) != digest {
                    failures.push(format!("{name}: sealed otherwise: {}", String::from_utf8_lossy(&journal)));
                }
            }
        }
        assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
    }

    /// Shared conformance corpus for `chronolog-wasm-rules/v3`: every case in
    /// `proofs/wasi/fixtures/rules-corpus.json` must produce the exact same outcome, exitCode,
    /// stdout and fuelUsed in the Rust `wasmi` reference engine as in TS `instrumentWasmModule`
    /// and TS `compilePausing`.
    #[test]
    fn rules_corpus_matches_all_ts_engines() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("rules-corpus.json")).unwrap()).unwrap();
        assert_eq!(doc["rules"].as_str(), Some(chronolog_wasi_proof_core::meter::WASM_RULES_VERSION));
        let cases = doc["cases"].as_array().unwrap();
        assert!(cases.len() >= 15);
        let mut failures = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let wasm = super::base64_decode(case["wasmBase64"].as_str().unwrap()).unwrap();
            let mut inv = chronolog_wasi_proof_core::statement::Invocation::default();
            inv.args = vec!["corpus".into()];
            inv.cwd = "/mnt".into();
            inv.intent_id = "0".repeat(64);
            inv.max_fuel = case["maxFuel"].as_u64().unwrap();
            inv.max_memory_bytes = case["maxMemoryBytes"].as_u64().unwrap();
            let expected = &case["expected"];
            let exp_outcome = expected["outcome"].as_str().unwrap();
            let exp_exit = expected["exitCode"].as_i64();
            let exp_stdout = expected["stdout"].as_str().unwrap();
            let exp_fuel = expected["fuelUsed"].as_u64().unwrap();
            match chronolog_wasi_proof_core::reference::run(inv, &wasm) {
                Err(e) => failures.push(format!("{name}: reference error: {e}")),
                Ok(finished) => {
                    let j: serde_json::Value = serde_json::from_slice(&finished.journal).unwrap();
                    let out: serde_json::Value = serde_json::from_str(&finished.output).unwrap();
                    let got_outcome = j["outcome"].as_str().unwrap();
                    let got_exit = j["exitCode"].as_i64();
                    let got_fuel = j["fuel"]["used"].as_u64().unwrap();
                    let got_stdout = out["stdout"].as_str().unwrap_or("");
                    if got_outcome != exp_outcome || got_exit != exp_exit || got_fuel != exp_fuel || got_stdout != exp_stdout {
                        failures.push(format!(
                            "{name}: expected ({exp_outcome}, {exp_exit:?}, fuel={exp_fuel}, stdout={exp_stdout:?}), got ({got_outcome}, {got_exit:?}, fuel={got_fuel}, stdout={got_stdout:?})"
                        ));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{} corpus cases differed:\n{}", failures.len(), failures.join("\n"));
    }
}
