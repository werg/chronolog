//! `chronolog-wasi-prover`: native tools for `wasi-proc-v3` process proofs.
//!
//! ```text
//! chronolog-wasi-prover meter <module.wasm> <maxMemoryBytes> <out.wasm>   metered bytes (rewriter parity)
//! chronolog-wasi-prover ref <module.wasm>                                 blob DAG program reference
//! chronolog-wasi-prover run <request.json>                                journal from the native reference
//! chronolog-wasi-prover image                                             reference guest image id   [zkvm]
//! chronolog-wasi-prover jet-build <module.wasm> <maxMemoryBytes> <dir>    translate + build a jet    [zkvm]
//! chronolog-wasi-prover execute <request.json> [--jet <dir>]              zkVM execution, no proof   [zkvm]
//! chronolog-wasi-prover prove <request.json> <out-dir> [--jet <dir>] [--po2 N]                      [zkvm]
//! chronolog-wasi-prover verify <receipt> <journal> [--jet <dir>]          check a receipt natively   [zkvm]
//! ```
//!
//! A request is the normalized invocation: `{ "module": path, "args": [], "env": {}, "cwd",
//! "stdinBase64", "timeMs", "intentId", "maxFuel", "maxMemoryBytes", "saltHex" }`.

use chronolog_wasi_proof_core::statement::Invocation;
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

/// Decode a request object; `module` is resolved against `base`.
pub fn request_value(v: &serde_json::Value, base: &std::path::Path) -> Result<(Invocation, Vec<u8>), String> {
    let module_path = v["module"].as_str().ok_or("request.module")?;
    let module = std::fs::read(base.join(module_path)).map_err(|e| format!("{module_path}: {e}"))?;
    let mut inv = Invocation::default();
    if let Some(args) = v["args"].as_array() {
        inv.args = args.iter().map(|a| a.as_str().map(str::to_string).unwrap_or_else(|| a.to_string())).collect();
    }
    if let Some(env) = v["env"].as_object() {
        inv.env = env.iter().map(|(k, val)| (k.clone(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string()))).collect();
    }
    inv.cwd = v["cwd"].as_str().unwrap_or("/mnt").to_string();
    inv.stdin = match (v["stdinBase64"].as_str(), v["stdin"].as_str()) {
        (Some(b), _) => base64_decode(b)?,
        (None, Some(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    };
    inv.time_ms = v["timeMs"].as_i64().unwrap_or(0);
    inv.intent_id = v["intentId"].as_str().map(str::to_string).unwrap_or_else(|| "0".repeat(64));
    inv.max_fuel = v["maxFuel"].as_u64().ok_or("request.maxFuel")?;
    inv.max_memory_bytes = v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?;
    if let Some(salt) = v["saltHex"].as_str() {
        inv.salt = hex_decode(salt)?.try_into().map_err(|_| "saltHex must be 32 bytes")?;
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
            let finished = chronolog_wasi_proof_core::reference::run(&inv, &module)?;
            println!("{}", finished.output);
            Ok(())
        }
        Some("run") if args.len() == 2 => {
            let (inv, module, _) = read_request(&args[1])?;
            let finished = chronolog_wasi_proof_core::reference::run(&inv, &module)?;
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
        assert!(cases.len() >= 14, "fixture list shrank");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let (inv, module) = super::request_value(&case["request"], &dir).unwrap();
            let result = chronolog_wasi_proof_core::reference::run(&inv, &module);
            match (case["journal"].as_str(), case["unprovable"].as_str()) {
                (Some(journal), None) => assert_eq!(String::from_utf8(result.unwrap_or_else(|e| panic!("{name}: {e}")).journal).unwrap(), journal, "{name}"),
                (None, Some(prefix)) => {
                    let err = result.expect_err(name);
                    assert!(err.starts_with(prefix), "{name}: {err}");
                }
                _ => panic!("{name}: fixture needs journal or unprovable"),
            }
        }
    }
}
