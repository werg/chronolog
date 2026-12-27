//! The shared cases: the runtime and the reference give a run the same name, or both refuse it.

use chronolog_wasi_proof_core::{cas::hex, request, statement::Outcome};

/// Runs a case, and what it finds goes to `failures`.
fn compare(case: &serde_json::Value, dir: &std::path::Path, failures: &mut Vec<String>) {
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
    let (inv, module) = request::read(&input.to_string(), dir).unwrap();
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
        let (inv, module) = request::read(&input.to_string(), dir).unwrap();
        let journal = hex(&chronolog_wasi_proof_core::reference::run(inv, &module).unwrap().journal);
        if journal != format!("{name_of}{}", "e7".repeat(32)) {
            failures.push(format!("{name}: hidden it has the name {journal}"));
        }
    }
}

/// Differential fixtures shared with `packages/materializer/src/wasi-process-proof.test.ts`:
/// the TypeScript runtime and this reference engine must commit the same journal bytes.
#[test]
fn reference_matches_the_runtime_journals() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("../../system/cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 32, "fixture list shrank");
    // Some compute for many turns, so several run at once
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures: Vec<String> = std::thread::scope(|scope| {
        let some = || {
            let mut failures = Vec::new();
            while let Some(case) = cases.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                compare(case, &dir, &mut failures);
            }
            failures
        };
        let all: Vec<_> = (0..4).map(|_| scope.spawn(some)).collect();
        all.into_iter().flat_map(|of| of.join().unwrap()).collect()
    });
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// Shared conformance corpus for `chronolog-wasm-rules/v3`: every case in
/// `proofs/wasi/fixtures/rules-corpus.json` must produce the exact same outcome, exitCode,
/// stdout and fuelUsed in the Rust `wasmi` reference engine as in TS `instrumentWasmModule`
/// and TS `compilePausing`.
#[test]
fn rules_corpus_matches_all_ts_engines() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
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
                let (got_fuel, got_stdout) = (r.fuel_used, r.stdout.text().unwrap());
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
