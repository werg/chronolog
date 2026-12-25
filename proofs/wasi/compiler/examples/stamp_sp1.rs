//! Stamp Mode B RV64IM ELFs + witnesses (and universal `wasi-sp1-ref` witnesses) for GPU/CPU proving.
//!
//! Usage:
//!   cargo run --release --example stamp_sp1 -- <base-elf> <ref-elf> <out-dir> [--case <name>]... [--ref-case <name>]... [--input <name> <input.json> <journal.json>]...

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash};
use chronolog_wasi_proof_core::host::{base64_decode, Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::json::parse as parse_json;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::abi::TargetArch;
use chronolog_wasm_compiler::frontend::compile_module;
use chronolog_wasm_compiler::rv64im::{emit_rv64im, Rv64Config};
use chronolog_wasm_compiler::sp1_elf::{stamp_sp1_elf, MODE_B_HASH_MAGIC};
use serde_json::Value;
use std::collections::BTreeSet;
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
        package_inodes: v["packageInodes"].as_bool().unwrap(),
        queries_log: v["queriesLog"].as_bool().unwrap(),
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
                let entry = cases.iter().find(|c| c["name"].as_str() == Some(name.as_str())).unwrap_or_else(|| panic!("no case {name}"));
                let (inv, module) = decode_invocation(&entry["input"], &fixtures_dir);
                let (elf, witness, ms) = stamp_mode_b(&base_elf, inv, &module);
                std::fs::write(out_dir.join(format!("{name}.elf")), &elf).unwrap();
                std::fs::write(out_dir.join(format!("{name}.witness")), &witness).unwrap();
                std::fs::write(out_dir.join(format!("{name}.journal")), entry["journal"].as_str().unwrap()).unwrap();
                println!("[mode-b] {name}: elf={} B, witness={} B, stamp={ms:.2} ms", elf.len(), witness.len());
                i += 2;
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
            other => panic!("unknown arg {other}"),
        }
    }
}
