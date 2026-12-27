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
//!     writes receipt.bin, journal.bin, output.json, reads.json, proof.json and stats.json
//! chronolog-wasi-prover witness <request.json> <out-dir> [--jet <dir>]    guest.bin and guest.input for a prover elsewhere [zkvm]
//! chronolog-wasi-prover prove <request.json> <out-dir> [--jet <dir>] --receipt <file>  writes the same from that prover's receipt [zkvm]
//! chronolog-wasi-prover verify <receipt> <journal> [--jet <dir>]          check a receipt natively   [zkvm]
//! ```
//!
//! A request is a `chronolog-wasi-proof-input/v4` witness, as `runWasiProcessForProof` writes it (`chronolog_wasi_proof_core::request`).

use chronolog_wasi_proof_core::request;
use chronolog_wasi_proof_core::statement::Invocation;
use std::process::ExitCode;

#[cfg(feature = "zkvm")]
mod jet;
#[cfg(feature = "zkvm")]
mod zk;

/// Read a request: the invocation and the module bytes it names.
pub fn read_request(path: &str) -> Result<(Invocation, Vec<u8>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    request::read(&text, std::path::Path::new(path).parent().unwrap_or(std::path::Path::new(".")))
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
            let (inv, module) = read_request(&args[1])?;
            let finished = chronolog_wasi_proof_core::reference::run(inv, &module)?;
            println!("{}", finished.output());
            Ok(())
        }
        Some("sources") if args.len() == 1 => {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let files = chronolog_wasi_proof_core::sources::jet_sources(&root)?;
            println!("{}", chronolog_wasi_proof_core::sources::jet_sources_digest(&files)?);
            Ok(())
        }
        Some("run") if args.len() == 2 => {
            let (inv, module) = read_request(&args[1])?;
            let finished = chronolog_wasi_proof_core::reference::run(inv, &module)?;
            println!("{}", chronolog_wasi_proof_core::cas::hex(&finished.journal));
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
    use chronolog_wasi_proof_core::cas::hex;
    use chronolog_wasi_proof_core::statement::Outcome;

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
                    "format": "chronolog-wasi-proof-input/v4", "module": s["module"], "args": s["args"], "env": {}, "cwd": "/mnt",
                    "timeMs": s["timeMs"], "intentId": s["intentId"], "maxFuel": s["maxFuel"], "maxMemoryBytes": s["maxMemoryBytes"], "processes": s["processes"],
                    "saltHex": "0".repeat(64), "placeHex": "", "byHex": "0".repeat(64),
                })
            };
            let (inv, module) = super::request::read(&input.to_string(), &dir).unwrap();
            let result = chronolog_wasi_proof_core::reference::run(inv, &module);
            match (case["journal"].as_str(), case["unprovable"].as_str().or(case["refused"].as_str()), result) {
                (Some(journal), None, Ok(f)) if hex(&f.journal) == journal => {}
                // The leaves say which fields differ
                (Some(_), None, Ok(f)) => {
                    let differing: Vec<_> = chronolog_run_statement::FIELDS.iter().filter(|i| case["leaves"][**i as usize].as_str() != Some(&hex(&f.stated.leaves[**i as usize]))).collect();
                    failures.push(format!("{name}: differs from the runtime in {differing:?}: {} {}", f.output(), f.reads()));
                }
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
            // The same run hidden, for a place, and able to take other proofs
            if let (Some(name_of), None) = (case["hidden"].as_str(), case["refused"].as_str()) {
                let mut input = input;
                input["saltHex"] = "5a".repeat(32).into();
                input["placeHex"] = "a5".repeat(32).into();
                input["byHex"] = "e7".repeat(32).into();
                let (inv, module) = super::request::read(&input.to_string(), &dir).unwrap();
                let journal = hex(&chronolog_wasi_proof_core::reference::run(inv, &module).unwrap().journal);
                if journal != format!("{name_of}{}", "e7".repeat(32)) {
                    failures.push(format!("{name}: hidden it has the name {journal}"));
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
            let wasm = chronolog_wasi_proof_core::host::base64_decode(case["wasmBase64"].as_str().unwrap()).unwrap();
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
                    let r = &finished.result;
                    let got_outcome = r.outcome.name();
                    let got_exit = if let Outcome::Exit(code) = r.outcome { Some(i64::from(code)) } else { None };
                    let (got_fuel, got_stdout) = (r.fuel_used, r.stdout.as_str());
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
