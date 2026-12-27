//! The shared cases (`proofs/system/cases.json`) as processes: which have a run with the name that they should have, and with PROVE set which have a proof. `cases [part of a name | =name]..`, all without one.
//!
//! With REQUESTS=folder it takes the requests in there instead (`<name>.json`, as `request::read` has them), and the name that a run should have is the one that the compiled reference gives it.
//!
//! PART=i/n takes every n-th case from the i-th on, for several machines or processes.

use std::{collections::BTreeMap, path::Path, time::Instant};

use chronolog_wasi_proof_core::{reference, request};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    bus::leftovers,
    machine::{Runs, chips},
    stated,
};

fn main() {
    let filters: Vec<String> = std::env::args().skip(1).collect();
    let prove = std::env::var_os("PROVE").is_some();
    let part = std::env::var("PART").unwrap_or("0/1".into());
    let (part, parts) = part.split_once('/').unwrap();
    let (part, parts): (usize, usize) = (part.parse().unwrap(), parts.parse().unwrap());
    let words = std::env::var("LOG_WORDS").map_or(24, |n| n.parse().unwrap());
    let (dir, cases) = match std::env::var_os("REQUESTS") {
        None => {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
            let cases = std::fs::read(dir.join("../../system/cases.json")).unwrap();
            let cases: Vec<serde_json::Value> = serde_json::from_slice(&cases).unwrap();
            (dir, cases)
        }
        Some(dir) => {
            let files = std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().path());
            let mut files: Vec<_> = files
                .filter(|f| f.extension().is_some_and(|e| e == "json"))
                .collect();
            files.sort();
            let case = |f: &std::path::PathBuf| {
                let input: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
                serde_json::json!({ "name": f.file_stem().unwrap().to_str(), "input": input })
            };
            (dir.into(), files.iter().map(case).collect())
        }
    };
    let mut all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for case in cases.iter().skip(part).step_by(parts) {
        let name = case["name"].as_str().unwrap();
        let wanted = |f: &String| f.strip_prefix('=').map_or(name.contains(f), |f| f == name);
        if !case["input"].is_object() || !(filters.is_empty() || filters.iter().any(wanted)) {
            continue;
        }
        let outcome = one(name, case, &dir, prove, 1 << words);
        println!("{name}: {}", outcome.as_ref().unwrap_or_else(|e| e));
        let kind = outcome.map_or_else(|e| e.chars().take(90).collect(), |_| "right".into());
        all.entry(kind).or_default().push(name.into());
    }
    for (kind, names) in all {
        println!("== {} {kind}: {}", names.len(), names.join(" "));
    }
}

fn one(
    name: &str,
    case: &serde_json::Value,
    dir: &Path,
    prove: bool,
    words: usize,
) -> Result<String, String> {
    let read = || request::read(&case["input"].to_string(), dir);
    let (of, module) = read()?;
    let others = stated::modules(&of);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let start = Instant::now();
    let program = stated::process(&module, &others).map_err(|e| e.to_string())?;
    let lowered = start.elapsed();
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let journal = match case["journal"].as_str() {
        Some(journal) => {
            if std::env::var_os("THEIRS").is_some() {
                let theirs = exec::run(read()?.0, &module).map_err(|e| format!("not in the reference: {e:?}"))?;
                println!("{name}: {:?}, fuel {}", theirs.result.outcome, theirs.result.fuel_used);
            }
            journal.into()
        }
        None => {
            // The compiled reference has no libraries, and the interpreter is slow
            let theirs = exec::run(read()?.0, &module).or_else(|_| Ok::<_, String>(reference::run(read()?.0, &module)?));
            let theirs = theirs.map_err(|e| format!("not in the reference: {e:?}"))?;
            println!(
                "{name}: {:?}, fuel {}",
                theirs.result.outcome, theirs.result.fuel_used
            );
            hex(&theirs.stated.names.run)
        }
    };
    let most = std::env::var("LOG_STEPS").map_or(29, |n| n.parse().unwrap());
    let start = Instant::now();
    let (steps, said) =
        stated::look_at_process(&program, &module, of, 1 << most).map_err(|e| e.to_string())?;
    let mut out = format!(
        "{steps} steps, lowered in {lowered:.2?}, ran in {:.2?}",
        start.elapsed()
    );
    if hex(&said) != journal[..64] {
        return Err("ANOTHER NAME".into());
    }
    if !prove {
        if std::env::var_os("LEFT").is_some() {
            let program = chronolog_wasm_native::machine::Program {
                pinned: false,
                ..program.clone()
            };
            let of = read()?.0;
            let (run, _) =
                stated::run_process(&program, &module, of, 1 << 28).map_err(|e| e.to_string())?;
            // What on the bus finds nothing that takes it. Slow
            let shards = run.split(&program, 1, &mut rand::rng());
            let used = chips().into_iter().zip(&shards.sizes);
            let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
            let columns = shards.columns(0);
            let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
            let left = leftovers(&used, &program.boundary(&run.shown));
            for (tag, words, n) in left.iter().take(30) {
                println!("  {tag} {n:+} {words:x?}");
            }
            println!("  {} left", left.len());
        }
        // Every row by itself, unless that would take too much memory
        if steps > 1 << 20 {
            return Ok(out);
        }
        let of = read()?.0;
        let (run, _) =
            stated::run_process(&program, &module, of, 1 << 28).map_err(|e| e.to_string())?;
        let used = chips()
            .into_iter()
            .zip(&run.logs)
            .filter_map(|(c, log)| log.map(|_| c));
        for (c, t) in used.zip(run.columns()) {
            c.check(&t)
                .map_err(|e| format!("a row that doesn't fit: {name} {e}"))?;
        }
        return Ok(out);
    }
    // A proof has all rows of a run at once
    if steps > 1 << 25 {
        return Err("RIGHT, AND TOO LONG TO PROVE HERE".into());
    }
    let start = Instant::now();
    let proof = stated::prove_process(&program, &module, read()?.0, 1 << 28, words, rand::rng())
        .map_err(|e| e.to_string())?;
    let proved = start.elapsed();
    let start = Instant::now();
    stated::verify(&program, &proof).map_err(|e| format!("a proof that doesn't hold: {e}"))?;
    if hex(&proof.run) != journal[..64] {
        return Err("A PROOF OF ANOTHER NAME".into());
    }
    let mut other = proof.clone();
    other.run[0] ^= 1;
    if stated::verify(&program, &other).is_ok() {
        return Err("A PROOF THAT HOLDS FOR ANOTHER NAME".into());
    }
    let bytes: usize = proof.shards.proofs.iter().map(Vec::len).sum();
    out += &format!(
        "; proved in {proved:.2?}, checked twice in {:.2?}, {} shards, {bytes} bytes",
        start.elapsed(),
        proof.shards.proofs.len()
    );
    Ok(out)
}
