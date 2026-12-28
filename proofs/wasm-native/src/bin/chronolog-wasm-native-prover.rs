//! `chronolog-wasm-native-prover <request.json> <out-dir>`:
//! Proves a recorded `wasi-proc-v3` run (including runs with drive files, child processes,
//! dynamic libraries, and large modules) using Chronolog's folded Wasm-native prover.
//!
//! Writes:
//! - `<out-dir>/proof.bin`: wire-encoded folded process proof (`wasm-native/v1\0` + tag 7 + size + bytes)
//! - `<out-dir>/proof.json`: metadata (`run`, `modules`, `size`, `steps`, `proofBytes`)
//! And prints a JSON stats line on stdout.

use std::path::Path;
use std::time::Instant;

use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, cas_ref, hex},
    request,
};
use chronolog_wasm_native::{
    folded::{self, SetUp, What},
    stated,
};
use rand::rng;

const FORMAT: &[u8] = b"wasm-native/v1\0";
const FOLDED_PROCESS: u8 = 7;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: chronolog-wasm-native-prover <request.json> <out-dir>");
        std::process::exit(2);
    }
    let req_path = Path::new(&args[0]);
    let out_dir = Path::new(&args[1]);
    let start = Instant::now();
    let raw = std::fs::read_to_string(req_path).unwrap_or_else(|e| panic!("cannot read {}: {e}", req_path.display()));
    let base = req_path.parent().unwrap_or_else(|| Path::new("."));
    let (of, module) = request::read(&raw, base).unwrap_or_else(|e| panic!("invalid request: {e}"));
    let others = stated::modules(&of);
    let other_slices: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let modules = folded::modules(&module, &other_slices);
    let program = folded::process(&modules).unwrap_or_else(|e| panic!("cannot prepare folded program: {e}"));
    let (run, name) = stated::run_process(&program, &module, of, 1 << 29).unwrap_or_else(|e| panic!("run failed: {e}"));
    let steps = run.steps;
    let size = What::Process.size_for(&program, &run).unwrap_or_else(|| panic!("run too large for any folded size ({steps} steps)"));
    let setup = SetUp::new(What::Process, size).unwrap_or_else(|e| panic!("setup failed: {e}"));
    let proved = setup.prove_process(&program, run, &name, rng()).unwrap_or_else(|e| panic!("proving failed: {e}"));
    let wire = [FORMAT, &[FOLDED_PROCESS, proved.size], &proved.proof].concat();

    std::fs::create_dir_all(out_dir).unwrap_or_else(|e| panic!("cannot create {}: {e}", out_dir.display()));
    std::fs::write(out_dir.join("proof.bin"), &wire).unwrap_or_else(|e| panic!("cannot write proof.bin: {e}"));

    let extra_modules: Vec<String> = modules[1..]
        .iter()
        .map(|(m, exceptions)| {
            let r = cas_ref(&blob_dag_hash(m));
            if *exceptions {
                format!(r#"{{"module":"{r}","exceptions":true}}"#)
            } else {
                format!(r#"{{"module":"{r}"}}"#)
            }
        })
        .collect();
    let meta = format!(
        r#"{{"run":"{}","modules":[{}],"size":{},"steps":{},"proofBytes":{},"elapsedMs":{}}}"#,
        hex(&name),
        extra_modules.join(","),
        size,
        steps,
        wire.len(),
        start.elapsed().as_millis(),
    );
    std::fs::write(out_dir.join("proof.json"), format!("{meta}\n")).unwrap_or_else(|e| panic!("cannot write proof.json: {e}"));
    println!("{meta}");
}
