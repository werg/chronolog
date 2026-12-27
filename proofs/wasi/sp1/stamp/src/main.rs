//! CLI tool to stamp any `cases.json` fixture (or raw Wasm + witness) into `wasi-sp1-base`
//! in ~8 ms (pure Rust, zero LLVM) and emit `{out}/{case}.elf`, `{out}/{case}.witness`,
//! and `{out}/{case}.journal` for SP1 Hypercube `v6.10.0` CPU or GPU proving.

use chronolog_wasi_proof_core::host::{Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::{compile_module, emit_rv64im, stamp_sp1_elf, Rv64Config, TargetArch};
use std::path::Path;
use std::time::Instant;

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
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
    if !s.len().is_multiple_of(2) { return Err("odd hex".into()); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn module_bytes(name: &str, base: &Path) -> Result<Vec<u8>, String> {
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
    match &v[key] { serde_json::Value::Null => Ok(None), n => n.as_i64().map(Some).ok_or_else(|| format!("entry {key}")) }
}
fn opt_str(v: &serde_json::Value, key: &str) -> Result<Option<String>, String> {
    match &v[key] { serde_json::Value::Null => Ok(None), s => s.as_str().map(|s| Some(s.to_string())).ok_or_else(|| format!("entry {key}")) }
}
fn user_answer(v: &serde_json::Value) -> Result<UserAnswer, String> {
    let one = |u: &serde_json::Value| -> Result<(String, i64), String> {
        Ok((u["user"].as_str().ok_or("user.user")?.to_string(), u["uid"].as_i64().ok_or("user.uid")?))
    };
    Ok(match v {
        serde_json::Value::Null => UserAnswer::None,
        serde_json::Value::Array(items) => UserAnswer::All(items.iter().map(one).collect::<Result<_, _>>()?),
        u => { let (n, id) = one(u)?; UserAnswer::One(n, id) }
    })
}
fn limits(v: &serde_json::Value) -> Result<Limits, String> {
    if v.is_null() { return Ok(Limits::default()); }
    let f = |k: &str| match &v[k] { serde_json::Value::Null => Ok(None), n => n.as_u64().map(Some).ok_or_else(|| format!("limits.{k}")) };
    Ok(Limits { max_memory_bytes: f("maxMemoryBytes")?, max_fuel: f("maxFuel")? })
}

fn request_value(v: &serde_json::Value, base: &Path) -> Result<(Invocation, Vec<u8>), String> {
    let module = module_bytes(v["module"].as_str().ok_or("request.module")?, base)?;
    let mut inv = Invocation {
        args: v["args"].as_array().ok_or("request.args")?.iter().map(|a| a.as_str().map(str::to_string).ok_or("request.args")).collect::<Result<_, _>>()?,
        env: string_map(&v["env"]),
        cwd: v["cwd"].as_str().ok_or("request.cwd")?.to_string(),
        stdin: base64_decode(v["stdinBase64"].as_str().unwrap_or(""))?,
        time_ms: v["timeMs"].as_i64().ok_or("request.timeMs")?,
        intent_id: v["intentId"].as_str().ok_or("request.intentId")?.to_string(),
        max_fuel: v["maxFuel"].as_u64().ok_or("request.maxFuel")?,
        max_memory_bytes: v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?,
        salt: hex_decode(v["saltHex"].as_str().ok_or("request.saltHex")?)?.try_into().map_err(|_| "saltHex")?,
        purpose: hex_decode(v["purposeHex"].as_str().ok_or("request.purposeHex")?)?.try_into().map_err(|_| "purposeHex")?,
        reference: hex_decode(v["referenceHex"].as_str().ok_or("request.referenceHex")?)?.try_into().map_err(|_| "referenceHex")?,
        package_inodes: v["packageInodes"].as_bool().unwrap_or(false),
        queries_log: v["queriesLog"].as_bool().unwrap_or(false),
        processes: v["processes"].as_str().map(str::to_string),
        packages: string_map(&v["packages"]),
        ..Default::default()
    };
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
    inv.writes = v["writes"].as_array().map(|w| w.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let drive = &v["drive"];
    inv.drive.mounted = drive["mounted"].as_bool().unwrap_or(false);
    for (path, e) in drive["entries"].as_object().into_iter().flatten() {
        let entry = if e.is_null() {
            None
        } else {
            Some(VfsEntry {
                kind: e["kind"].as_str().ok_or("kind")?.to_string(),
                ino: opt_int(e, "ino")?, version: opt_int(e, "version")?, mode: opt_int(e, "mode")?,
                size: opt_int(e, "size")?, page_root: opt_str(e, "pageRoot")?, page_size: opt_int(e, "pageSize")?,
                target: opt_str(e, "target")?, updated_at_ms: opt_int(e, "updatedAtMs")?,
            })
        };
        inv.drive.entries.insert(path.clone(), entry);
    }
    for (dir, names) in drive["dirs"].as_object().into_iter().flatten() {
        let names = names.as_array().ok_or("dir")?.iter().map(|n| n.as_str().map(str::to_string).ok_or("dir")).collect::<Result<_, _>>()?;
        inv.drive.dirs.insert(dir.clone(), names);
    }
    for n in drive["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let bytes = base64_decode(n["bytesBase64"].as_str().ok_or("node")?)?;
        let links = n["links"].as_array().ok_or("links")?.iter()
            .map(|l| hex_decode(l.as_str().ok_or("link")?)?.try_into().map_err(|_| String::from("link")))
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let hash = chronolog_wasi_proof_core::cas::cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(hash, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let answer = chronolog_wasi_proof_core::json::parse(a["answerJson"].as_str().ok_or("answerJson")?).map_err(|e| format!("{e:?}"))?;
        inv.answers.push((a["key"].as_str().ok_or("key")?.to_string(), answer));
    }
    for u in v["users"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.users.push((u["key"].as_str().ok_or("key")?.to_string(), user_answer(&u["value"])?));
    }
    Ok((inv, module))
}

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
        let input_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(input_path).expect("read input json")).expect("parse input json");
        let base_dir = input_path.parent().unwrap_or_else(|| Path::new("."));
        let (inv, module) = request_value(&input_doc, base_dir).expect("decode input json");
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
        let (inv, module) = request_value(&case["input"], fixtures_dir).expect("decode case");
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
