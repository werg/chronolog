//! Stamp Mode B RV64IM ELFs + witnesses (and universal `wasi-sp1-ref` / `wasi-sp1-compiler` / `wasi-sp1-quantum` witnesses) for GPU/CPU proving.
//!
//! Usage:
//!   cargo run --release --example stamp_sp1 -- <base-elf> <ref-elf> <out-dir> [--case <name>]... [--all-stale] [--all-cases] [--ref-case <name>]... [--compile-case <name>]... [--input <name> <input.json> <journal.json>]... [--heavy-sum-sort <bytes>]... [--quantum-chain <name> <wasm-rel> <max-step-fuel> <max-steps>]...

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash, cas_ref};
use chronolog_wasi_proof_core::host::{base64_decode, Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::json::parse as parse_json;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::abi::TargetArch;
use chronolog_wasm_compiler::exec::quantum::{encode_quantum_witness, run_quantum_step};
use chronolog_wasm_compiler::frontend::compile_module;
use chronolog_wasm_compiler::quantum_aot::{encode_aot_quantum_witness, run_aot_quantum_step};
use chronolog_wasm_compiler::rv64im::{emit_rv64im, emit_rv64im_quantum, Rv64Config};
use chronolog_wasm_compiler::sp1_elf::{stamp_sp1_elf, MODE_B_HASH_MAGIC};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn read_module(spec: &str, base_dir: &Path) -> Vec<u8> {
    if let Some(b64) = spec.strip_prefix("base64:") {
        base64_decode(b64).expect("base64 module")
    } else {
        std::fs::read(base_dir.join(spec)).unwrap_or_else(|e| panic!("read {}: {e}", base_dir.join(spec).display()))
    }
}

fn parse_hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64, "expected 64-hex string");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn opt_int(v: &Value, key: &str) -> Option<i64> {
    match &v[key] {
        Value::Null => None,
        n => Some(n.as_i64().unwrap()),
    }
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    match &v[key] {
        Value::Null => None,
        s => Some(s.as_str().unwrap().to_string()),
    }
}

fn user_answer(v: &Value) -> UserAnswer {
    let one = |u: &Value| (u["user"].as_str().unwrap().to_string(), u["uid"].as_i64().unwrap());
    match v {
        Value::Null => UserAnswer::None,
        Value::Array(items) => UserAnswer::All(items.iter().map(one).collect()),
        u => {
            let (n, id) = one(u);
            UserAnswer::One(n, id)
        }
    }
}

fn decode_limits(v: Option<&Value>) -> Limits {
    let Some(obj) = v.and_then(Value::as_object) else { return Limits::default() };
    Limits {
        max_fuel: obj.get("maxFuel").and_then(Value::as_u64),
        max_memory_bytes: obj.get("maxMemoryBytes").and_then(Value::as_u64),
    }
}

fn decode_invocation(v: &Value, base_dir: &Path) -> (Invocation, Vec<u8>) {
    let module = read_module(v["module"].as_str().unwrap(), base_dir);
    let mut inv = Invocation {
        args: v["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect(),
        cwd: v["cwd"].as_str().unwrap().to_string(),
        stdin: base64_decode(v["stdinBase64"].as_str().unwrap()).unwrap(),
        time_ms: v["timeMs"].as_i64().unwrap(),
        intent_id: v["intentId"].as_str().unwrap().to_string(),
        max_fuel: v["maxFuel"].as_u64().unwrap(),
        max_memory_bytes: v["maxMemoryBytes"].as_u64().unwrap(),
        program_limits: decode_limits(v.get("programLimits")),
        salt: parse_hex32(v["saltHex"].as_str().unwrap()),
        purpose: parse_hex32(v["purposeHex"].as_str().unwrap()),
        reference: parse_hex32(v["referenceHex"].as_str().unwrap()),
        package_inodes: v["packageInodes"].as_bool().unwrap(),
        queries_log: v["queriesLog"].as_bool().unwrap(),
        processes: v["processes"].as_str().map(str::to_string),
        writes: v["writes"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()).collect(),
        ..Default::default()
    };
    if let Some(obj) = v["env"].as_object() {
        for (k, val) in obj {
            inv.env.push((k.clone(), val.as_str().unwrap().to_string()));
        }
    }
    if let Some(obj) = v["packages"].as_object() {
        for (k, val) in obj {
            inv.packages.push((k.clone(), val.as_str().unwrap().to_string()));
        }
    }
    for e in v["executables"].as_array().unwrap() {
        let mut env = Vec::new();
        if let Some(obj) = e["env"].as_object() {
            for (k, val) in obj {
                env.push((k.clone(), val.as_str().unwrap().to_string()));
            }
        }
        inv.executables.push(Executable {
            package: e["package"].as_str().unwrap().to_string(),
            bin: e["bin"].as_str().unwrap().to_string(),
            module: read_module(e["module"].as_str().unwrap(), base_dir),
            env,
            limits: decode_limits(e.get("limits")),
        });
    }
    let d = &v["drive"];
    inv.drive.mounted = d["mounted"].as_bool().unwrap();
    if let Some(obj) = d["entries"].as_object() {
        for (k, val) in obj {
            let entry = if val.is_null() {
                None
            } else {
                Some(VfsEntry {
                    kind: val["kind"].as_str().unwrap().to_string(),
                    ino: opt_int(val, "ino"),
                    version: opt_int(val, "version"),
                    mode: opt_int(val, "mode"),
                    size: opt_int(val, "size"),
                    page_root: opt_str(val, "pageRoot"),
                    page_size: opt_int(val, "pageSize"),
                    target: opt_str(val, "target"),
                    updated_at_ms: opt_int(val, "updatedAtMs"),
                })
            };
            inv.drive.entries.insert(k.clone(), entry);
        }
    }
    if let Some(obj) = d["dirs"].as_object() {
        for (k, val) in obj {
            let kids = val.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
            inv.drive.dirs.insert(k.clone(), kids);
        }
    }
    for n in d["nodes"].as_array().unwrap() {
        let bytes = base64_decode(n["bytesBase64"].as_str().unwrap()).unwrap();
        let links: Vec<[u8; 32]> = n["links"].as_array().unwrap().iter().map(|s| parse_hex32(s.as_str().unwrap())).collect();
        let h = cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(h, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().unwrap() {
        inv.answers.push((
            a["key"].as_str().unwrap().to_string(),
            parse_json(a["answerJson"].as_str().unwrap()).unwrap(),
        ));
    }
    for u in v["users"].as_array().unwrap() {
        inv.users.push((u["key"].as_str().unwrap().to_string(), user_answer(&u["value"])));
    }
    (inv, module)
}

fn build_heavy_sum_sort_stdin(target_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_bytes);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while out.len() + 16 <= target_bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let line = format!("{:08x}-{:06x}\n", (state >> 32) as u32, (state & 0x00ff_ffff) as u32);
        out.extend_from_slice(line.as_bytes());
    }
    if out.len() < target_bytes {
        let rem = target_bytes - out.len();
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let hex = format!("{state:016x}");
        if rem > 1 {
            out.extend_from_slice(&hex.as_bytes()[..rem - 1]);
        }
        out.push(b'\n');
    }
    out
}

fn build_heavy_sum_sort_invocation(module: &[u8], stdin: Vec<u8>) -> Invocation {
    let module_ref = cas_ref(&blob_dag_hash(module));
    Invocation {
        args: vec!["sum".to_string(), "--sort".to_string()],
        env: vec![],
        cwd: "/mnt".to_string(),
        stdin,
        time_ms: 1_765_584_000_000,
        intent_id: "5f".repeat(32),
        max_fuel: 200_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        salt: [0u8; 32],
        package_inodes: false,
        queries_log: false,
        executables: vec![Executable {
            package: module_ref,
            bin: "sum".to_string(),
            module: module.to_vec(),
            env: vec![],
            limits: Limits::default(),
        }],
        ..Default::default()
    }
}

fn stamp_mode_b(base_elf: &[u8], mut inv: Invocation, module: &[u8]) -> (Vec<u8>, Vec<u8>, f64) {
    let t0 = Instant::now();
    let cfg = Rv64Config { unaligned_memory: false };
    let mut seen = BTreeSet::new();
    let mut compiled_list = Vec::new();
    let mut stamped_hashes = BTreeSet::new();

    let root_mem = inv.program_memory();
    let root_hash = blob_dag_hash(module);
    seen.insert((root_hash, root_mem));
    let root_c = compile_module(module, root_mem, false, TargetArch::Rv64Im).expect("compile root");
    let root_img = emit_rv64im(&root_c, cfg);
    compiled_list.push((root_c, root_img));
    stamped_hashes.insert(root_hash);

    for exe in &mut inv.executables {
        let child_mem = exe.limits.max_memory_bytes.map_or(inv.max_memory_bytes, |m| m.min(inv.max_memory_bytes));
        let child_hash = blob_dag_hash(&exe.module);
        if seen.insert((child_hash, child_mem)) {
            if let Ok(c) = compile_module(&exe.module, child_mem, true, TargetArch::Rv64Im) {
                let img = emit_rv64im(&c, cfg);
                compiled_list.push((c, img));
                stamped_hashes.insert(child_hash);
            }
        }
        if stamped_hashes.contains(&child_hash) {
            let mut tag = Vec::with_capacity(36);
            tag.extend_from_slice(MODE_B_HASH_MAGIC);
            tag.extend_from_slice(&child_hash);
            exe.module = tag;
        }
    }
    let refs: Vec<(&_, &_)> = compiled_list.iter().map(|(c, i)| (c, i)).collect();
    let elf = stamp_sp1_elf(base_elf, &refs).expect("stamp elf");
    let witness = inv.encode(&[]);
    (elf, witness, t0.elapsed().as_secs_f64() * 1000.0)
}

/// Older Mode B fixture cases stamped in one shot by `--all-stale`.
const STALE_MODE_B_CASES: &[&str] = &[
    "filter-upper",
    "drive-cat",
    "fuel-limits",
    "pipe",
    "drive-mv-dir",
];

/// Full Mode B fixture case matrix stamped by `--all-cases`.
const ALL_MODE_B_CASES: &[&str] = &[
    "notes",
    "filter-upper",
    "drive-cat",
    "pipeline",
    "call-fork",
    "fuel-limits",
    "pipe",
    "drive-mv-dir",
];

fn stamp_named_case(
    cases: &[Value],
    fixtures_dir: &Path,
    base_elf: &[u8],
    out_dir: &Path,
    name: &str,
) {
    let entry = cases
        .iter()
        .find(|c| c["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("no case {name}"));
    let (inv, module) = decode_invocation(&entry["input"], fixtures_dir);
    let (elf, witness, ms) = stamp_mode_b(base_elf, inv, &module);
    std::fs::write(out_dir.join(format!("{name}.elf")), &elf).unwrap();
    std::fs::write(out_dir.join(format!("{name}.witness")), &witness).unwrap();
    std::fs::write(out_dir.join(format!("{name}.journal")), entry["journal"].as_str().unwrap()).unwrap();
    println!("[mode-b] {name}: elf={} B, witness={} B, stamp={ms:.2} ms", elf.len(), witness.len());
}

/// Encode a `CHCO` witness for `wasi-sp1-compiler` carrying the root module plus every unique
/// compilable child executable (matching `stamp_mode_b` and `guest-compiler/src/main.rs`'s
/// 1..=16 module loop so the proved `stampedElfSha256` matches `stamp_mode_b` bit-for-bit).
fn encode_compile_witness(base_elf: &[u8], inv: &Invocation, root_module: &[u8]) -> (Vec<u8>, usize) {
    let mut seen = BTreeSet::new();
    let mut modules: Vec<(bool, u64, &[u8])> = Vec::new();

    let root_mem = inv.program_memory();
    let root_hash = blob_dag_hash(root_module);
    seen.insert((root_hash, root_mem));
    modules.push((false, root_mem, root_module));

    for exe in &inv.executables {
        let child_mem = exe
            .limits
            .max_memory_bytes
            .map_or(inv.max_memory_bytes, |m| m.min(inv.max_memory_bytes));
        let child_hash = blob_dag_hash(&exe.module);
        if seen.insert((child_hash, child_mem))
            && compile_module(&exe.module, child_mem, true, TargetArch::Rv64Im).is_ok()
        {
            modules.push((true, child_mem, exe.module.as_slice()));
        }
    }
    assert!(
        (1..=16).contains(&modules.len()),
        "CHCO witness supports 1..=16 modules, got {}",
        modules.len()
    );

    let mut witness = Vec::new();
    witness.extend_from_slice(b"CHCO");
    witness.extend_from_slice(&(base_elf.len() as u32).to_le_bytes());
    witness.extend_from_slice(base_elf);
    witness.extend_from_slice(&inv.max_memory_bytes.to_le_bytes());
    witness.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for &(is_child, mem_limit, wasm) in &modules {
        witness.push(u8::from(is_child));
        witness.extend_from_slice(&mem_limit.to_le_bytes());
        witness.extend_from_slice(&(wasm.len() as u32).to_le_bytes());
        witness.extend_from_slice(wasm);
    }
    (witness, modules.len())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let base_elf = std::fs::read(&args[0]).expect("read base elf");
    let ref_elf = std::fs::read(&args[1]).expect("read ref elf");
    let out_dir = PathBuf::from(&args[2]);
    std::fs::create_dir_all(&out_dir).unwrap();

    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let cases_doc: Value = serde_json::from_slice(&std::fs::read(fixtures_dir.join("cases.json")).unwrap()).unwrap();
    let cases = cases_doc.as_array().unwrap();

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--case" => {
                let name = &args[i + 1];
                stamp_named_case(cases, &fixtures_dir, &base_elf, &out_dir, name);
                i += 2;
            }
            "--all-stale" => {
                for &name in STALE_MODE_B_CASES {
                    stamp_named_case(cases, &fixtures_dir, &base_elf, &out_dir, name);
                }
                i += 1;
            }
            "--all-cases" => {
                for &name in ALL_MODE_B_CASES {
                    stamp_named_case(cases, &fixtures_dir, &base_elf, &out_dir, name);
                }
                i += 1;
            }
            "--ref-case" => {
                let name = &args[i + 1];
                let out_name = format!("{name}-ref");
                let entry = cases.iter().find(|c| c["name"].as_str() == Some(name.as_str())).unwrap_or_else(|| panic!("no case {name}"));
                let (inv, module) = decode_invocation(&entry["input"], &fixtures_dir);
                let witness = inv.encode(&module);
                std::fs::write(out_dir.join(format!("{out_name}.elf")), &ref_elf).unwrap();
                std::fs::write(out_dir.join(format!("{out_name}.witness")), &witness).unwrap();
                std::fs::write(out_dir.join(format!("{out_name}.journal")), entry["journal"].as_str().unwrap()).unwrap();
                println!("[sp1-ref] {out_name}: elf={} B, witness={} B", ref_elf.len(), witness.len());
                i += 2;
            }
            "--input" => {
                let name = &args[i + 1];
                let input_path = PathBuf::from(&args[i + 2]);
                let journal_path = PathBuf::from(&args[i + 3]);
                let doc: Value = serde_json::from_slice(&std::fs::read(&input_path).unwrap()).unwrap();
                let (inv, module) = decode_invocation(&doc, input_path.parent().unwrap_or(Path::new(".")));
                let (elf, witness, ms) = stamp_mode_b(&base_elf, inv, &module);
                std::fs::write(out_dir.join(format!("{name}.elf")), &elf).unwrap();
                std::fs::write(out_dir.join(format!("{name}.witness")), &witness).unwrap();
                std::fs::copy(&journal_path, out_dir.join(format!("{name}.journal"))).unwrap();
                println!("[mode-b-input] {name}: elf={} B, witness={} B, stamp={ms:.2} ms", elf.len(), witness.len());
                i += 4;
            }
            "--heavy-sum-sort" => {
                let target_bytes: usize = args[i + 1].parse().expect("--heavy-sum-sort <bytes>");
                let module = std::fs::read(fixtures_dir.join("sum.wasm")).expect("read sum.wasm");
                let stdin = build_heavy_sum_sort_stdin(target_bytes);
                let inv_exec = build_heavy_sum_sort_invocation(&module, stdin.clone());
                let finished = chronolog_wasm_compiler::exec::run(inv_exec, &module)
                    .expect("compute expected heavy-sum-sort journal");
                let inv_stamp = build_heavy_sum_sort_invocation(&module, stdin);
                let (elf, witness, ms) = stamp_mode_b(&base_elf, inv_stamp, &module);
                std::fs::write(out_dir.join("heavy-sum-sort.elf"), &elf).unwrap();
                std::fs::write(out_dir.join("heavy-sum-sort.witness"), &witness).unwrap();
                std::fs::write(out_dir.join("heavy-sum-sort.journal"), &finished.journal).unwrap();
                println!(
                    "[mode-b-heavy] heavy-sum-sort ({target_bytes} B): elf={} B, witness={} B, stamp={ms:.2} ms, journal={}",
                    elf.len(),
                    witness.len(),
                    String::from_utf8_lossy(&finished.journal)
                );
                i += 2;
            }
            "--compile-case" => {
                let name = &args[i + 1];
                let entry = cases.iter().find(|c| c["name"].as_str() == Some(name.as_str())).unwrap_or_else(|| panic!("no case {name}"));
                let (inv, module) = decode_invocation(&entry["input"], &fixtures_dir);
                let (witness, module_count) = encode_compile_witness(&base_elf, &inv, &module);
                std::fs::write(out_dir.join(format!("compile-{name}.witness")), &witness).unwrap();
                println!("[sp1-compiler] compile-{name}: modules={module_count}, witness={} B", witness.len());
                i += 2;
            }
            "--quantum-chain" => {
                let name = &args[i + 1];
                let wasm_rel = &args[i + 2];
                let max_step_fuel: u64 = args[i + 3].parse().expect("max_step_fuel");
                let max_steps: u64 = args[i + 4].parse().expect("max_steps");
                let module = std::fs::read(fixtures_dir.join(wasm_rel)).unwrap_or_else(|e| panic!("read {wasm_rel}: {e}"));
                let max_memory_bytes: u64 = 16 * 1024 * 1024;
                let mut prev_ram: Vec<u8> = Vec::new();
                let mut prev_ckpt: Option<Vec<u8>> = None;
                for step_index in 0..max_steps {
                    let witness = encode_quantum_witness(
                        max_memory_bytes,
                        step_index,
                        max_step_fuel,
                        &module,
                        &prev_ram,
                        prev_ckpt.as_deref(),
                        &[],
                    );
                    let res = run_quantum_step(
                        &module,
                        max_memory_bytes,
                        step_index,
                        max_step_fuel,
                        &prev_ram,
                        prev_ckpt.as_deref(),
                        &[],
                    )
                    .expect("run_quantum_step");
                    std::fs::write(out_dir.join(format!("{name}-step-{step_index}.witness")), &witness).unwrap();
                    std::fs::write(out_dir.join(format!("{name}-step-{step_index}.journal")), &res.journal).unwrap();
                    println!(
                        "[sp1-quantum] {name}-step-{step_index}: witness={} B, halted={}, fuel={}, journal={}",
                        witness.len(),
                        res.halted,
                        res.fuel_used,
                        String::from_utf8_lossy(&res.journal)
                    );
                    prev_ram = res.next_ram;
                    prev_ckpt = Some(res.next_checkpoint);
                    if res.halted {
                        break;
                    }
                }
                i += 5;
            }
            "--quantum-aot-chain" => {
                let aot_base_elf = std::fs::read(&args[i + 1]).expect("read aot base elf");
                let name = &args[i + 2];
                let wasm_rel = &args[i + 3];
                let max_step_fuel: u64 = args[i + 4].parse().expect("max_step_fuel");
                let max_steps: u64 = args[i + 5].parse().expect("max_steps");
                let module = std::fs::read(fixtures_dir.join(wasm_rel)).unwrap_or_else(|e| panic!("read {wasm_rel}: {e}"));
                let max_memory_bytes: u64 = 16 * 1024 * 1024;
                let t0 = Instant::now();
                let compiled = compile_module(&module, max_memory_bytes, false, TargetArch::Rv64Im).expect("compile aot quantum");
                let img = emit_rv64im_quantum(&compiled, Rv64Config { unaligned_memory: false });
                let stamped_elf = stamp_sp1_elf(&aot_base_elf, &[(&compiled, &img)]).expect("stamp aot quantum elf");
                let stamp_ms = t0.elapsed().as_secs_f64() * 1000.0;
                std::fs::write(out_dir.join(format!("{name}.elf")), &stamped_elf).unwrap();
                println!("[sp1-quantum-aot] {name}: elf={} B, stamp={stamp_ms:.2} ms", stamped_elf.len());
                let empty_drive = BTreeMap::new();
                let mut prev_ram: Vec<u8> = Vec::new();
                let mut prev_ckpt: Option<Vec<u8>> = None;
                for step_index in 0..max_steps {
                    let witness = encode_aot_quantum_witness(
                        max_memory_bytes,
                        step_index,
                        max_step_fuel,
                        &prev_ram,
                        prev_ckpt.as_deref(),
                        &[],
                        &empty_drive,
                    );
                    let res = run_aot_quantum_step(
                        &module,
                        max_memory_bytes,
                        step_index,
                        max_step_fuel,
                        &prev_ram,
                        prev_ckpt.as_deref(),
                        &[],
                    )
                    .expect("run_aot_quantum_step");
                    std::fs::write(out_dir.join(format!("{name}-step-{step_index}.witness")), &witness).unwrap();
                    std::fs::write(out_dir.join(format!("{name}-step-{step_index}.journal")), &res.journal).unwrap();
                    println!(
                        "[sp1-quantum-aot] {name}-step-{step_index}: witness={} B, halted={}, fuel={}, journal={}",
                        witness.len(),
                        res.halted,
                        res.fuel_used,
                        String::from_utf8_lossy(&res.journal)
                    );
                    prev_ram = res.next_ram;
                    prev_ckpt = Some(res.next_checkpoint);
                    if res.halted {
                        break;
                    }
                }
                i += 6;
            }
            other => panic!("unknown arg {other}"),
        }
    }
}
