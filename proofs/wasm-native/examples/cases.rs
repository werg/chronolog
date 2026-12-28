//! The shared cases (`proofs/system/cases.json`) as processes: which have a run with the name that they should have, and with PROVE set which have a proof. `cases [part of a name | =name]..`, all without one.
//!
//! With REQUESTS=folder it takes the requests in there instead (`<name>.json`, as `request::read` has them), and the name that a run should have is the one that the compiled reference gives it.
//!
//! With HIDE set, next to REQUESTS, the runs are hidden ones, and so are their proofs.
//!
//! With ROWS set it says how many rows each chip has.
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
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../system/fixtures");
            let cases = std::fs::read(dir.join("../cases.json")).unwrap();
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
    let hide = std::env::var_os("HIDE").is_some() && case["run"].is_null();
    let read = || {
        request::read(&case["input"].to_string(), dir).map(|(mut of, module)| {
            if hide {
                (of.salt, of.by) = ([7; 32], [9; 32]);
            }
            (of, module)
        })
    };
    let (of, module) = read()?;
    let others = stated::modules(&of);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let start = Instant::now();
    let program = stated::process(&module, &others).map_err(|e| e.to_string())?;
    let lowered = start.elapsed();
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let run = match case["run"].as_str() {
        Some(run) => {
            if std::env::var_os("THEIRS").is_some() {
                let theirs = exec::run(read()?.0, &module).map_err(|e| format!("not in the reference: {e:?}"))?;
                println!("{name}: {:?}, fuel {}", theirs.result.outcome, theirs.result.fuel_used);
            }
            run.into()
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
    if hex(&said) != run {
        return Err("ANOTHER NAME".into());
    }
    // What the lists of sizes are fitted to (src/sizes.rs)
    if std::env::var_os("ROWS").is_some() {
        let (run, _) = stated::run_process(&program, &module, read()?.0, 1 << most).map_err(|e| e.to_string())?;
        println!("rows {name} {:?}", run.n_rows());
    }
    if !prove {
        if std::env::var_os("LEFT").is_some() {
            let of = read()?.0;
            let (run, _) =
                stated::run_process(&program, &module, of, 1 << 28).map_err(|e| e.to_string())?;
            // What on the bus finds nothing that takes it. Slow
            let shards = run.split(&program, 1, &mut rand::rng());
            let used = chips().into_iter().zip(&shards.sizes);
            let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
            let columns = shards.columns(0);
            let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
            let left = leftovers(&used, &program.boundary(&run, &run.shown));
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
        let shards = run.split(&program, 1, &mut rand::rng());
        let used = chips().into_iter().zip(&shards.sizes);
        let used: Vec<_> = used.filter_map(|(c, log)| log.map(|_| c)).collect();
        for (c, t) in used.into_iter().zip(shards.columns(0)) {
            c.check(&t)
                .map_err(|e| format!("a row that doesn't fit: {name} {e}"))?;
        }
        return Ok(out);
    }
    let start = Instant::now();
    let proof = stated::prove_process(&program, &module, read()?.0, 1 << 28, words, rand::rng())
        .map_err(|e| e.to_string())?;
    let proved = start.elapsed();
    let start = Instant::now();
    stated::verify(&program, &proof).map_err(|e| format!("a proof that doesn't hold: {e}"))?;
    let checked = start.elapsed();
    if hex(&proof.run) != run {
        return Err("A PROOF OF ANOTHER NAME".into());
    }
    let mut other = proof.clone();
    other.run[0] ^= 1;
    if stated::verify(&program, &other).is_ok() {
        return Err("A PROOF THAT HOLDS FOR ANOTHER NAME".into());
    }
    let bytes: usize = proof.shards.proofs.iter().map(Vec::len).sum();
    out += &format!(
        "; {} lines of {} modules; proved in {proved:.2?}, checked in {checked:.2?}, {} shards, {bytes} bytes, {} GB at most",
        program.known().map(|u| u.lines.len()).sum::<usize>(),
        program.known().count(),
        proof.shards.count(),
        most_memory(),
    );
    Ok(out)
}

/// How much memory this process has had at most.
fn most_memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = status.lines().find_map(|l| l.strip_prefix("VmHWM:")?.trim().strip_suffix(" kB")?.parse::<f64>().ok());
    kb.map_or("?".into(), |kb| format!("{:.1}", kb / 1048576.0))
}
