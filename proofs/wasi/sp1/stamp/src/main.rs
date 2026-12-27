//! CLI tool to stamp any `cases.json` fixture (or raw Wasm + witness) into `wasi-sp1-base`
//! in ~8 ms (pure Rust, zero LLVM) and emit `{out}/{case}.elf`, `{out}/{case}.witness`,
//! and `{out}/{case}.journal` (its hex) for SP1 Hypercube `v6.10.0` CPU or GPU proving.

use chronolog_wasi_proof_core::request;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::{compile_module, emit_rv64im, stamp_sp1_elf, Rv64Config, TargetArch};
use std::path::Path;
use std::time::Instant;

fn stamp_one(
    base_elf: &[u8],
    mut inv: Invocation,
    module: Vec<u8>,
    cfg: Rv64Config,
) -> (Vec<u8>, Vec<u8>, usize, usize, std::time::Duration) {
    let t0 = Instant::now();
    let mut seen = std::collections::BTreeSet::new();
    let mut compiled_list = Vec::new();
    let root_mem = inv.program_memory();
    let root_hash = chronolog_wasi_proof_core::cas::blob_dag_hash(&module);
    seen.insert((root_hash, root_mem));
    let root_compiled = compile_module(&module, root_mem, false, TargetArch::Rv64Im).expect("compile root");
    let root_image = emit_rv64im(&root_compiled, cfg);
    compiled_list.push((root_compiled, root_image));
    let mut stamped_hashes = std::collections::BTreeSet::new();
    stamped_hashes.insert(root_hash);
    for exe in &mut inv.executables {
        let child_mem = exe.limits.max_memory_bytes.map_or(inv.max_memory_bytes, |m| m.min(inv.max_memory_bytes));
        let child_hash = chronolog_wasi_proof_core::cas::blob_dag_hash(&exe.module);
        if seen.insert((child_hash, child_mem)) {
            if let Ok(c) = compile_module(&exe.module, child_mem, true, TargetArch::Rv64Im) {
                let img = emit_rv64im(&c, cfg);
                compiled_list.push((c, img));
                stamped_hashes.insert(child_hash);
            }
        }
        // Pre-hash stamped child executables (`CHMH || hash[32]`) so the SP1 guest avoids
        // reading and re-hashing 121 KiB+ of redundant `.wasm` bytes already bound by the VK!
        if stamped_hashes.contains(&child_hash) {
            let mut tag = Vec::with_capacity(36);
            tag.extend_from_slice(chronolog_wasm_compiler::sp1_elf::MODE_B_HASH_MAGIC);
            tag.extend_from_slice(&child_hash);
            exe.module = tag;
        }
    }
    let refs: Vec<(&_, &_)> = compiled_list.iter().map(|(c, i)| (c, i)).collect();
    let total_words: usize = compiled_list.iter().map(|(_, i)| i.words.len()).sum();
    let stamped_elf = stamp_sp1_elf(base_elf, &refs).expect("stamp elf");
    let dt = t0.elapsed();
    let witness = inv.encode(&[]);
    (stamped_elf, witness, compiled_list.len(), total_words, dt)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Strict natural alignment required by SP1 v6.10.0 AIR!
    let cfg = Rv64Config { unaligned_memory: false };

    if args.first().map(String::as_str) == Some("--input") {
        if args.len() != 5 {
            eprintln!("usage: wasi-sp1-stamp --input <base-elf> <input.json> <out.elf> <out.witness>");
            std::process::exit(1);
        }
        let base_elf = std::fs::read(&args[1]).expect("read base elf");
        let input_path = Path::new(&args[2]);
        let input = std::fs::read_to_string(input_path).expect("read input json");
        let base_dir = input_path.parent().unwrap_or_else(|| Path::new("."));
        let (inv, module) = request::read(&input, base_dir).expect("decode input json");
        let wasm_len = module.len();
        let (stamped_elf, witness, n_mods, total_words, dt) = stamp_one(&base_elf, inv, module, cfg);
        std::fs::write(&args[3], &stamped_elf).expect("write out elf");
        std::fs::write(&args[4], &witness).expect("write out witness");
        println!(
            "stamped {}: modules={}, wasm={} B -> rv64_words={} ({} B) -> stamped_elf={} B, witness={} B in {:.2?}",
            input_path.display(),
            n_mods,
            wasm_len,
            total_words,
            total_words * 4,
            stamped_elf.len(),
            witness.len(),
            dt
        );
        return;
    }

    if args.len() < 4 {
        eprintln!("usage: wasi-sp1-stamp <base-elf> <fixtures-dir> <out-dir> <case-name>...");
        eprintln!("   or: wasi-sp1-stamp --input <base-elf> <input.json> <out.elf> <out.witness>");
        std::process::exit(1);
    }
    let base_elf = std::fs::read(&args[0]).expect("read base elf");
    let fixtures_dir = Path::new(&args[1]);
    let out_dir = Path::new(&args[2]);
    std::fs::create_dir_all(out_dir).expect("mkdir out");
    let cases_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixtures_dir.join("cases.json")).expect("cases.json")).unwrap();
    let cases = cases_doc.as_array().unwrap();

    for case_name in &args[3..] {
        let case = cases
            .iter()
            .find(|c| c["name"].as_str() == Some(case_name.as_str()))
            .unwrap_or_else(|| panic!("case {case_name} not found in cases.json"));
        let (inv, module) = request::read(&case["input"].to_string(), fixtures_dir).expect("decode case");
        let wasm_len = module.len();
        let (stamped_elf, witness, n_mods, total_words, dt) = stamp_one(&base_elf, inv, module, cfg);
        let expected_journal = case["journal"].as_str().expect("expected journal");

        std::fs::write(out_dir.join(format!("{case_name}.elf")), &stamped_elf).unwrap();
        std::fs::write(out_dir.join(format!("{case_name}.witness")), &witness).unwrap();
        std::fs::write(out_dir.join(format!("{case_name}.journal")), expected_journal.as_bytes()).unwrap();
        println!(
            "stamped {case_name}: modules={}, wasm={} B -> rv64_words={} ({} B) -> stamped_elf={} B, witness={} B in {:.2?}",
            n_mods,
            wasm_len,
            total_words,
            total_words * 4,
            stamped_elf.len(),
            witness.len(),
            dt
        );
    }
}
