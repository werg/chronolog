//! Chronolog SP1 Hypercube `v6.10.0` RV64IM Mode B prover CLI & warm worker.
//!
//! Subcommands:
//! - `stamp <base-elf> <input.json> <out.elf> <out.witness>`
//!     Compile Wasm -> RV64IM and stamp into `base-elf` in ~8 ms (pure Rust, zero LLVM).
//! - `vk <base-elf> <input.json> [vk.full.bin]`
//!     Trustlessly recompute the exact KoalaBear verifying key hash (`vk.hash_koalabear()`)
//!     from `(base-elf, input.json)` locally on CPU (`SP1LightNode::setup`, zero GPU).
//! - `execute <base-elf> <input.json>`
//!     Stamp and execute in SP1 RV64IM, reporting exact journal, instructions, syscalls, and gas.
//! - `prove <base-elf> <input.json> <out-dir> [--reference] [--raw] [--gpu]`
//!     Stamp, prove compressed STARK, frame in `CGZ1` (~803 KiB, unless `--raw`), verify locally,
//!     and write `receipt.bin`, `vk.bin`, `vk.full.bin` (for `prove-batch`), `journal.json`, and `proof.json`.
//!     With `--reference` the ELF is the universal guest `wasi-sp1-ref`, which runs any module under
//!     its one pinned key and so is given the module instead of being stamped with it (`execute` too).
//! - `prove-batch <aggregator-elf> <out-dir> <proof-dir>... [--raw] [--gpu]`
//!     Recursively fold `N` SP1 proof directories via `wasi-sp1-aggregator` into ONE receipt.
//! - `prove-chain <aggregator-elf> <out-dir> <step-dir>... [--raw] [--gpu]`
//!     Recursively fold `N` `chronolog-wasi-quantum-step/v1` proof directories via `wasi-sp1-aggregator` (`CHCH`) into ONE chain receipt.
//! - `serve <base-elf> [--aggregator <agg-elf>] [--addr 127.0.0.1:7199] [--bearer-token <token>] [--gpu]`
//!     Warm persistent HTTP/1.1 JSON worker (`GET /health`, `POST /vk`, `POST /prove`, `POST /prove-batch`, `POST /prove-chain`) that
//!     initializes the prover once and caches verifying keys by stamped ELF SHA-256.

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash, cas_ref};
use chronolog_wasi_proof_core::host::{Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::{compile_module, emit_rv64im, stamp_sp1_elf, Rv64Config, TargetArch};
use sha2::{Digest, Sha256};
use sp1_core_executor::SP1Context;
use sp1_core_machine::io::SP1Stdin;
use sp1_core_machine::riscv::RiscvAir;
use sp1_hypercube::HashableKey;
use sp1_prover::worker::{cpu_worker_builder_with_machine, SP1LightNode, SP1LocalNode, SP1LocalNodeBuilder};
use sp1_prover::SP1VerifyingKey;
use sp1_prover_types::network_base_types::ProofMode;
use sp1_verifier::compressed::SP1CompressedVerifierRaw;
use sp1_verifier::SP1Proof;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const COMPILER_ID: &str = "chronolog-wasm-compiler/rv64im-v1";
const CGZ1_MAGIC: &[u8; 4] = b"CGZ1";
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const HTTP_READ_TIMEOUT_SECS: u64 = 30;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in bytes.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

fn cgz1_compress(raw: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(raw, 6);
    let mut out = Vec::with_capacity(12 + deflated.len());
    out.extend_from_slice(CGZ1_MAGIC);
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&adler32(raw).to_le_bytes());
    out
}

fn inflate_if_cgz1(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.get(..4) != Some(CGZ1_MAGIC.as_slice()) {
        return Ok(bytes.to_vec());
    }
    if bytes.len() <= 12 {
        return Err("truncated CGZ1 header".into());
    }
    let declared = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let expected_adler = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    let inflated = miniz_oxide::inflate::decompress_to_vec_with_limit(&bytes[8..bytes.len() - 4], declared)
        .map_err(|e| format!("CGZ1 inflate failed: {e:?}"))?;
    if inflated.len() != declared || adler32(&inflated) != expected_adler {
        return Err(format!("CGZ1 integrity check failed: declared {declared}, got {}", inflated.len()));
    }
    Ok(inflated)
}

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
            b' ' | b'\n' | b'\r' | b'\t' => continue,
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

fn module_bytes(name: &str, base: &Path) -> Result<Vec<u8>, String> {
    match name.strip_prefix("base64:") {
        Some(b) => base64_decode(b),
        None => std::fs::read(base.join(name)).map_err(|e| format!("{name}: {e}")),
    }
}

fn string_map(v: &serde_json::Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, val)| (k.clone(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn opt_int(v: &serde_json::Value, key: &str) -> Result<Option<i64>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        n => n.as_i64().map(Some).ok_or_else(|| format!("entry.{key}")),
    }
}

fn opt_str(v: &serde_json::Value, key: &str) -> Result<Option<String>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        s => s.as_str().map(|s| Some(s.to_string())).ok_or_else(|| format!("entry.{key}")),
    }
}

fn user_answer(v: &serde_json::Value) -> Result<UserAnswer, String> {
    let one = |u: &serde_json::Value| -> Result<(String, i64), String> {
        Ok((u["user"].as_str().ok_or("user.user")?.to_string(), u["uid"].as_i64().ok_or("user.uid")?))
    };
    Ok(match v {
        serde_json::Value::Null => UserAnswer::None,
        serde_json::Value::Array(items) => UserAnswer::All(items.iter().map(one).collect::<Result<_, _>>()?),
        u => {
            let (n, id) = one(u)?;
            UserAnswer::One(n, id)
        }
    })
}

fn limits(v: &serde_json::Value) -> Result<Limits, String> {
    if v.is_null() {
        return Ok(Limits::default());
    }
    let f = |k: &str| match &v[k] {
        serde_json::Value::Null => Ok(None),
        n => n.as_u64().map(Some).ok_or_else(|| format!("limits.{k}")),
    };
    Ok(Limits { max_memory_bytes: f("maxMemoryBytes")?, max_fuel: f("maxFuel")? })
}

fn decode_request(v: &serde_json::Value, base: &Path) -> Result<(Invocation, Vec<u8>), String> {
    let module = module_bytes(v["module"].as_str().ok_or("request.module")?, base)?;
    let salt_vec = hex::decode(v["saltHex"].as_str().ok_or("request.saltHex")?).map_err(|e| e.to_string())?;
    let mut inv = Invocation {
        args: v["args"]
            .as_array()
            .ok_or("request.args")?
            .iter()
            .map(|a| a.as_str().map(str::to_string).ok_or("request.args"))
            .collect::<Result<_, _>>()?,
        env: string_map(&v["env"]),
        cwd: v["cwd"].as_str().ok_or("request.cwd")?.to_string(),
        stdin: base64_decode(v["stdinBase64"].as_str().unwrap_or(""))?,
        time_ms: v["timeMs"].as_i64().ok_or("request.timeMs")?,
        intent_id: v["intentId"].as_str().ok_or("request.intentId")?.to_string(),
        max_fuel: v["maxFuel"].as_u64().ok_or("request.maxFuel")?,
        max_memory_bytes: v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?,
        salt: salt_vec.try_into().map_err(|_| "saltHex length")?,
        package_inodes: v["packageInodes"].as_bool().unwrap_or(false),
        queries_log: v["queriesLog"].as_bool().unwrap_or(false),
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
    inv.writes = v["writes"]
        .as_array()
        .map(|w| w.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let drive = &v["drive"];
    inv.drive.mounted = drive["mounted"].as_bool().unwrap_or(false);
    for (path, e) in drive["entries"].as_object().into_iter().flatten() {
        let entry = if e.is_null() {
            None
        } else {
            Some(VfsEntry {
                kind: e["kind"].as_str().ok_or("kind")?.to_string(),
                ino: opt_int(e, "ino")?,
                version: opt_int(e, "version")?,
                mode: opt_int(e, "mode")?,
                size: opt_int(e, "size")?,
                page_root: opt_str(e, "pageRoot")?,
                page_size: opt_int(e, "pageSize")?,
                target: opt_str(e, "target")?,
                updated_at_ms: opt_int(e, "updatedAtMs")?,
            })
        };
        inv.drive.entries.insert(path.clone(), entry);
    }
    for (dir, names) in drive["dirs"].as_object().into_iter().flatten() {
        let names = names
            .as_array()
            .ok_or("dir")?
            .iter()
            .map(|n| n.as_str().map(str::to_string).ok_or("dir"))
            .collect::<Result<_, _>>()?;
        inv.drive.dirs.insert(dir.clone(), names);
    }
    for n in drive["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let bytes = base64_decode(n["bytesBase64"].as_str().ok_or("node")?)?;
        let links = n["links"]
            .as_array()
            .ok_or("links")?
            .iter()
            .map(|l| {
                let raw = hex::decode(l.as_str().ok_or("link")?).map_err(|e| e.to_string())?;
                raw.try_into().map_err(|_| String::from("link length"))
            })
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let hash = cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(hash, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let answer = chronolog_wasi_proof_core::json::parse(a["answerJson"].as_str().ok_or("answerJson")?)
            .map_err(|e| format!("{e:?}"))?;
        inv.answers.push((a["key"].as_str().ok_or("key")?.to_string(), answer));
    }
    for u in v["users"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.users.push((u["key"].as_str().ok_or("key")?.to_string(), user_answer(&u["value"])?));
    }
    Ok((inv, module))
}

struct StampedBundle {
    elf: Vec<u8>,
    /// The ELF is the universal reference guest: nothing was stamped into it, and `modules` is empty.
    reference: bool,
    witness: Vec<u8>,
    modules: Vec<String>,
    max_memory_bytes: u64,
    compile_ms: f64,
}

fn stamp_request(base_elf: &[u8], input_doc: &serde_json::Value, base_dir: &Path) -> Result<StampedBundle, String> {
    let (mut inv, module) = decode_request(input_doc, base_dir)?;
    let t0 = Instant::now();
    let cfg = Rv64Config { unaligned_memory: false };
    let mut seen = BTreeSet::new();
    let mut compiled_list = Vec::new();
    let mut stamped_hashes = BTreeSet::new();

    let root_mem = inv.program_memory();
    let root_hash = blob_dag_hash(&module);
    seen.insert((root_hash, root_mem));
    let root_compiled = compile_module(&module, root_mem, false, TargetArch::Rv64Im).map_err(|e| format!("{e:?}"))?;
    let root_image = emit_rv64im(&root_compiled, cfg);
    compiled_list.push((root_compiled, root_image));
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
            tag.extend_from_slice(chronolog_wasm_compiler::sp1_elf::MODE_B_HASH_MAGIC);
            tag.extend_from_slice(&child_hash);
            exe.module = tag;
        }
    }

    let refs: Vec<(&_, &_)> = compiled_list.iter().map(|(c, i)| (c, i)).collect();
    let elf = stamp_sp1_elf(base_elf, &refs).map_err(|e| format!("{e:?}"))?;
    let max_memory_bytes = inv.max_memory_bytes;
    let witness = inv.encode(&[]);
    let mut modules: Vec<String> = stamped_hashes.iter().map(cas_ref).collect();
    modules.sort();
    Ok(StampedBundle {
        elf,
        reference: false,
        witness,
        modules,
        max_memory_bytes,
        compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// The universal reference guest with the run's modules in its witness.
fn reference_request(ref_elf: &[u8], input_doc: &serde_json::Value, base_dir: &Path) -> Result<StampedBundle, String> {
    let (inv, module) = decode_request(input_doc, base_dir)?;
    Ok(StampedBundle {
        elf: ref_elf.to_vec(),
        reference: true,
        witness: inv.encode(&module),
        modules: Vec::new(),
        max_memory_bytes: inv.max_memory_bytes,
        compile_ms: 0.0,
    })
}

async fn build_cpu_node() -> SP1LocalNode {
    let machine = RiscvAir::machine();
    SP1LocalNodeBuilder::from_worker_client_builder(cpu_worker_builder_with_machine(machine))
        .build()
        .await
        .expect("CPU SP1LocalNode build failed")
}

/// One proved run: what `prove` writes to its directory and `serve` answers.
struct Proved {
    receipt: Vec<u8>,
    vk: Vec<u8>,
    /// The whole verifying key, which `prove-batch` needs of each run. `vk` is its hash.
    vk_full: Vec<u8>,
    journal: Vec<u8>,
    proof: serde_json::Value,
}

impl Proved {
    fn write(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("receipt.bin"), &self.receipt)?;
        std::fs::write(dir.join("vk.bin"), &self.vk)?;
        std::fs::write(dir.join("vk.full.bin"), &self.vk_full)?;
        std::fs::write(dir.join("journal.json"), &self.journal)?;
        std::fs::write(dir.join("proof.json"), serde_json::to_string_pretty(&self.proof).unwrap())
    }
}

async fn prove_with_node_items(
    node: &SP1LocalNode,
    base_elf: &[u8],
    stamped: &StampedBundle,
    raw_receipt: bool,
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
    deferred_items: Vec<(SP1Proof, SP1VerifyingKey)>,
) -> Result<Proved, String> {
    let elf_sha = sha256_hex(&stamped.elf);
    let vk = if let Some(cache) = vk_cache {
        let existing = cache.lock().await.get(&elf_sha).cloned();
        match existing {
            Some(v) => v,
            None => {
                let v = node.setup(&stamped.elf).await.map_err(|e| format!("setup failed: {e:?}"))?;
                cache.lock().await.insert(elf_sha.clone(), v.clone());
                v
            }
        }
    } else {
        node.setup(&stamped.elf).await.map_err(|e| format!("setup failed: {e:?}"))?
    };

    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&stamped.witness);
    for (sp1_proof, dvk) in deferred_items {
        let SP1Proof::Compressed(inner) = sp1_proof else {
            return Err("expected SP1Proof::Compressed for deferred proof".into());
        };
        stdin.write_proof(*inner, dvk.vk);
    }
    let res = node
        .prove_with_mode(&stamped.elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("prove failed: {e:?}"))?;
    node.verify(&vk, &res.proof).map_err(|e| format!("local verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let vk_bytes = bincode::serialize(&vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
        .map_err(|e| format!("raw compressed verify failed: {e:?}"))?;

    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    let vk_hex = hex::encode(&vk_bytes);
    let mut proof_json = serde_json::json!({
        "profile": "sp1-rv64-wasi/v1",
        "engine": if stamped.reference { "reference" } else { "aot" },
        "image": vk_hex,
        "compressed": !raw_receipt,
    });
    if !stamped.reference {
        proof_json["sp1"] = serde_json::json!({
            "format": "chronolog-wasi-sp1-build/v1",
            "modules": stamped.modules,
            "maxMemoryBytes": stamped.max_memory_bytes,
            "compiler": COMPILER_ID,
            "baseHost": format!("sha256:{}", sha256_hex(base_elf)),
            "vkHash": vk_hex,
        });
    }
    let vk_full = bincode::serialize(&vk).map_err(|e| e.to_string())?;
    Ok(Proved { receipt, vk: vk_bytes, vk_full, journal, proof: proof_json })
}

fn load_deferred_dir(dir: &Path) -> Result<(SP1Proof, SP1VerifyingKey), String> {
    let receipt_bytes = std::fs::read(dir.join("receipt.bin")).map_err(|e| format!("{}: {e}", dir.display()))?;
    let raw_proof = inflate_if_cgz1(&receipt_bytes)?;
    let sp1_proof: SP1Proof = bincode::deserialize(&raw_proof).map_err(|e| format!("deserialize deferred proof: {e}"))?;
    if !matches!(sp1_proof, SP1Proof::Compressed(_)) {
        return Err(format!("{}: expected SP1Proof::Compressed", dir.display()));
    }
    let vk_full_bytes = std::fs::read(dir.join("vk.full.bin"))
        .map_err(|e| format!("{}/vk.full.bin required for recursion: {e}", dir.display()))?;
    let vk_full: SP1VerifyingKey = bincode::deserialize(&vk_full_bytes).map_err(|e| format!("deserialize vk.full: {e}"))?;
    Ok((sp1_proof, vk_full))
}

fn decode_deferred_hex(receipt_hex: &str, vk_full_hex: &str) -> Result<(SP1Proof, SP1VerifyingKey), String> {
    let receipt_bytes = hex::decode(receipt_hex).map_err(|e| format!("receiptHex: {e}"))?;
    let raw_proof = inflate_if_cgz1(&receipt_bytes)?;
    let sp1_proof: SP1Proof = bincode::deserialize(&raw_proof).map_err(|e| format!("deserialize proof: {e}"))?;
    if !matches!(sp1_proof, SP1Proof::Compressed(_)) {
        return Err("expected SP1Proof::Compressed".into());
    }
    let vk_full_bytes = hex::decode(vk_full_hex).map_err(|e| format!("vkFullHex: {e}"))?;
    let vk_full: SP1VerifyingKey = bincode::deserialize(&vk_full_bytes).map_err(|e| format!("deserialize vk.full: {e}"))?;
    Ok((sp1_proof, vk_full))
}

async fn prove_with_node(
    node: &SP1LocalNode,
    base_elf: &[u8],
    stamped: &StampedBundle,
    raw_receipt: bool,
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
    deferred_dirs: &[PathBuf],
) -> Result<Proved, String> {
    let mut items = Vec::with_capacity(deferred_dirs.len());
    for dir in deferred_dirs {
        items.push(load_deferred_dir(dir)?);
    }
    prove_with_node_items(node, base_elf, stamped, raw_receipt, vk_cache, items).await
}

async fn prove_batch_items(
    node: &SP1LocalNode,
    agg_elf: &[u8],
    items: Vec<(SP1Proof, SP1VerifyingKey, Vec<u8>)>,
    raw_receipt: bool,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    if items.is_empty() || items.len() > 64 {
        return Err("prove-batch requires 1..=64 items".into());
    }
    let mut batch_witness = Vec::with_capacity(8 + items.len() * 64);
    batch_witness.extend_from_slice(b"CHBA");
    batch_witness.extend_from_slice(&(items.len() as u32).to_le_bytes());

    let mut deferred_items = Vec::with_capacity(items.len());
    for (sp1_proof, vk_full, journal) in items {
        let SP1Proof::Compressed(inner) = sp1_proof else {
            return Err("expected SP1Proof::Compressed".into());
        };
        let vk_hash_bytes = bincode::serialize(&vk_full.hash_koalabear()).map_err(|e| e.to_string())?;
        let pv_sha: [u8; 32] = Sha256::digest(&journal).into();
        batch_witness.extend_from_slice(&vk_hash_bytes);
        batch_witness.extend_from_slice(&pv_sha);
        deferred_items.push((*inner, vk_full.vk));
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&batch_witness);
    for (inner, vk) in deferred_items {
        stdin.write_proof(inner, vk);
    }

    let agg_vk = node.setup(agg_elf).await.map_err(|e| format!("aggregator setup failed: {e:?}"))?;
    let res = node
        .prove_with_mode(agg_elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("aggregator prove failed: {e:?}"))?;
    node.verify(&agg_vk, &res.proof).map_err(|e| format!("aggregator verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let vk_bytes = bincode::serialize(&agg_vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
        .map_err(|e| format!("aggregator raw verify failed: {e:?}"))?;

    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    Ok((receipt, vk_bytes, journal))
}

async fn run_prove_batch_with_node(
    node: &SP1LocalNode,
    agg_elf: &[u8],
    proof_dirs: &[PathBuf],
    out_dir: &Path,
    raw_receipt: bool,
) -> Result<(), String> {
    if proof_dirs.is_empty() || proof_dirs.len() > 64 {
        return Err("prove-batch requires 1..=64 proof directories".into());
    }
    let mut batch_witness = Vec::with_capacity(8 + proof_dirs.len() * 64);
    batch_witness.extend_from_slice(b"CHBA");
    batch_witness.extend_from_slice(&(proof_dirs.len() as u32).to_le_bytes());

    let mut deferred_items = Vec::with_capacity(proof_dirs.len());
    for dir in proof_dirs {
        let receipt_bytes = std::fs::read(dir.join("receipt.bin")).map_err(|e| format!("{}: {e}", dir.display()))?;
        let raw_proof = inflate_if_cgz1(&receipt_bytes)?;
        let sp1_proof: SP1Proof = bincode::deserialize(&raw_proof).map_err(|e| format!("deserialize proof: {e}"))?;
        let SP1Proof::Compressed(inner) = sp1_proof else {
            return Err(format!("{}: expected SP1Proof::Compressed", dir.display()));
        };
        let vk_full_bytes = std::fs::read(dir.join("vk.full.bin"))
            .map_err(|e| format!("{}/vk.full.bin required for recursion: {e}", dir.display()))?;
        let vk_full: SP1VerifyingKey = bincode::deserialize(&vk_full_bytes).map_err(|e| format!("deserialize vk.full: {e}"))?;
        let vk_hash_bytes = bincode::serialize(&vk_full.hash_koalabear()).map_err(|e| e.to_string())?;
        let journal = std::fs::read(dir.join("journal.json")).map_err(|e| format!("read journal: {e}"))?;
        let pv_sha: [u8; 32] = Sha256::digest(&journal).into();
        batch_witness.extend_from_slice(&vk_hash_bytes);
        batch_witness.extend_from_slice(&pv_sha);
        deferred_items.push((*inner, vk_full.vk));
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&batch_witness);
    for (inner, vk) in deferred_items {
        stdin.write_proof(inner, vk);
    }

    let agg_vk = node.setup(agg_elf).await.map_err(|e| format!("aggregator setup failed: {e:?}"))?;
    let res = node
        .prove_with_mode(agg_elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("aggregator prove failed: {e:?}"))?;
    node.verify(&agg_vk, &res.proof).map_err(|e| format!("aggregator verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let vk_bytes = bincode::serialize(&agg_vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
        .map_err(|e| format!("aggregator raw verify failed: {e:?}"))?;

    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    std::fs::write(out_dir.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.bin"), &vk_bytes).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("journal.json"), &journal).map_err(|e| e.to_string())?;
    let meta = serde_json::json!({
        "format": "chronolog-wasi-process-batch-proof/v1",
        "profile": "sp1-rv64-wasi/v1",
        "aggregatorVk": hex::encode(&vk_bytes),
        "compressed": !raw_receipt,
        "receiptBytes": receipt.len(),
    });
    std::fs::write(out_dir.join("batch.json"), serde_json::to_string_pretty(&meta).unwrap()).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&meta).unwrap());
    Ok(())
}

async fn prove_chain_items(
    node: &SP1LocalNode,
    agg_elf: &[u8],
    items: Vec<(SP1Proof, SP1VerifyingKey, Vec<u8>)>,
    raw_receipt: bool,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    if items.is_empty() || items.len() > 64 {
        return Err("prove-chain requires 1..=64 items".into());
    }
    let total_journal_bytes: usize = items.iter().map(|(_, _, j)| j.len()).sum();
    let mut chain_witness = Vec::with_capacity(8 + items.len() * 36 + total_journal_bytes);
    chain_witness.extend_from_slice(b"CHCH");
    chain_witness.extend_from_slice(&(items.len() as u32).to_le_bytes());

    let mut deferred_items = Vec::with_capacity(items.len());
    for (sp1_proof, vk_full, journal) in items {
        if journal.is_empty() {
            return Err("prove-chain item journal must not be empty".into());
        }
        let SP1Proof::Compressed(inner) = sp1_proof else {
            return Err("expected SP1Proof::Compressed".into());
        };
        let vk_hash_bytes = bincode::serialize(&vk_full.hash_koalabear()).map_err(|e| e.to_string())?;
        if vk_hash_bytes.len() != 32 {
            return Err(format!("unexpected vk hash length {}", vk_hash_bytes.len()));
        }
        chain_witness.extend_from_slice(&vk_hash_bytes);
        chain_witness.extend_from_slice(&(journal.len() as u32).to_le_bytes());
        chain_witness.extend_from_slice(&journal);
        deferred_items.push((*inner, vk_full.vk));
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&chain_witness);
    for (inner, vk) in deferred_items {
        stdin.write_proof(inner, vk);
    }

    let agg_vk = node.setup(agg_elf).await.map_err(|e| format!("aggregator setup failed: {e:?}"))?;
    let res = node
        .prove_with_mode(agg_elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("aggregator chain prove failed: {e:?}"))?;
    node.verify(&agg_vk, &res.proof).map_err(|e| format!("aggregator chain verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let vk_bytes = bincode::serialize(&agg_vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
        .map_err(|e| format!("aggregator chain raw verify failed: {e:?}"))?;

    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    Ok((receipt, vk_bytes, journal))
}

async fn run_prove_chain_with_node(
    node: &SP1LocalNode,
    agg_elf: &[u8],
    step_dirs: &[PathBuf],
    out_dir: &Path,
    raw_receipt: bool,
) -> Result<(), String> {
    if step_dirs.is_empty() || step_dirs.len() > 64 {
        return Err("prove-chain requires 1..=64 step proof directories".into());
    }
    let mut items = Vec::with_capacity(step_dirs.len());
    for dir in step_dirs {
        let (sp1_proof, vk_full) = load_deferred_dir(dir)?;
        let journal = std::fs::read(dir.join("journal.json")).map_err(|e| format!("{}/journal.json: {e}", dir.display()))?;
        items.push((sp1_proof, vk_full, journal));
    }
    let (receipt, vk_bytes, journal) = prove_chain_items(node, agg_elf, items, raw_receipt).await?;

    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.bin"), &vk_bytes).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("journal.json"), &journal).map_err(|e| e.to_string())?;
    let meta = serde_json::json!({
        "format": "chronolog-wasi-process-chain-proof/v1",
        "profile": "sp1-rv64-wasi/v1",
        "aggregatorVk": hex::encode(&vk_bytes),
        "compressed": !raw_receipt,
        "receiptBytes": receipt.len(),
    });
    std::fs::write(out_dir.join("chain.json"), serde_json::to_string_pretty(&meta).unwrap()).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&meta).unwrap());
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0 && len_diff == 0
}

enum ReadHttpResult {
    Ok {
        first_line: String,
        auth_header: Option<String>,
        body: Vec<u8>,
    },
    Empty,
    BadRequest(&'static str),
    PayloadTooLarge,
    Timeout,
}

async fn read_http_request(sock: &mut TcpStream) -> ReadHttpResult {
    let read_fut = async {
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let mut header_end: Option<usize> = None;
        let mut content_len = 0usize;
        let mut seen_content_length = false;
        let mut first_line = String::new();
        let mut auth_header: Option<String> = None;

        loop {
            let max_read = match header_end {
                Some(end) => (end + content_len).saturating_sub(req_buf.len()).min(tmp.len()),
                None => tmp.len(),
            };
            if max_read == 0 {
                break;
            }
            let n = match sock.read(&mut tmp[..max_read]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            req_buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    if pos > MAX_HTTP_HEADER_BYTES {
                        return ReadHttpResult::PayloadTooLarge;
                    }
                    let end = pos + 4;
                    header_end = Some(end);
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    let mut lines = hdr.lines();
                    first_line = lines.next().unwrap_or("").to_string();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                if seen_content_length {
                                    return ReadHttpResult::BadRequest("duplicate content-length");
                                }
                                seen_content_length = true;
                                match v.trim().parse::<usize>() {
                                    Ok(len) => content_len = len,
                                    Err(_) => return ReadHttpResult::BadRequest("invalid content-length"),
                                }
                            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                                return ReadHttpResult::BadRequest("transfer-encoding not supported");
                            } else if k.eq_ignore_ascii_case("authorization") {
                                auth_header = Some(v.trim().to_string());
                            }
                        }
                    }
                    if content_len > MAX_HTTP_BODY_BYTES {
                        return ReadHttpResult::PayloadTooLarge;
                    }
                } else if req_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return ReadHttpResult::PayloadTooLarge;
                }
            }
            if let Some(end) = header_end {
                if req_buf.len() > MAX_HTTP_BODY_BYTES + MAX_HTTP_HEADER_BYTES {
                    return ReadHttpResult::PayloadTooLarge;
                }
                if req_buf.len() >= end + content_len {
                    break;
                }
            } else if req_buf.len() > MAX_HTTP_BODY_BYTES {
                return ReadHttpResult::PayloadTooLarge;
            }
        }
        let Some(end) = header_end else {
            return ReadHttpResult::Empty;
        };
        if req_buf.len() < end + content_len {
            return ReadHttpResult::BadRequest("truncated request body");
        }
        ReadHttpResult::Ok {
            first_line,
            auth_header,
            body: req_buf[end..end + content_len].to_vec(),
        }
    };

    match tokio::time::timeout(Duration::from_secs(HTTP_READ_TIMEOUT_SECS), read_fut).await {
        Ok(res) => res,
        Err(_) => ReadHttpResult::Timeout,
    }
}

async fn write_http_json(sock: &mut TcpStream, status: &str, resp_json: &serde_json::Value) {
    let payload = serde_json::to_vec(resp_json).unwrap();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = sock.write_all(header.as_bytes()).await;
    let _ = sock.write_all(&payload).await;
}

async fn run_http_server(
    node: Arc<SP1LocalNode>,
    base_elf: Arc<Vec<u8>>,
    agg_elf: Option<Arc<Vec<u8>>>,
    bearer_token: Option<Arc<String>>,
    addr: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr).await.map_err(|e| format!("bind {addr}: {e}"))?;
    let vk_cache = Arc::new(Mutex::new(BTreeMap::<String, SP1VerifyingKey>::new()));
    eprintln!(
        "wasi-sp1-prover warm worker listening on http://{addr} (baseHost=sha256:{}, aggregator={}, auth={})",
        sha256_hex(&base_elf),
        agg_elf.is_some(),
        bearer_token.is_some()
    );
    loop {
        let (mut sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let (first_line, auth_header, body) = match read_http_request(&mut sock).await {
            ReadHttpResult::Ok { first_line, auth_header, body } => (first_line, auth_header, body),
            ReadHttpResult::Empty => continue,
            ReadHttpResult::BadRequest(msg) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": msg })).await;
                continue;
            }
            ReadHttpResult::PayloadTooLarge => {
                write_http_json(&mut sock, "413 Payload Too Large", &serde_json::json!({ "error": "payload too large" })).await;
                continue;
            }
            ReadHttpResult::Timeout => {
                write_http_json(&mut sock, "408 Request Timeout", &serde_json::json!({ "error": "request timeout" })).await;
                continue;
            }
        };

        let is_authorized = match bearer_token.as_deref() {
            None => true,
            Some(expected) => auth_header
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer "))
                .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())),
        };

        let (status, resp_json) = if first_line.starts_with("GET /health ") {
            ("200 OK", serde_json::json!({ "ok": true, "baseHost": format!("sha256:{}", sha256_hex(&base_elf)), "hasAggregator": agg_elf.is_some() }))
        } else if first_line.starts_with("POST ") && !is_authorized {
            ("401 Unauthorized", serde_json::json!({ "error": "unauthorized" }))
        } else if first_line.starts_with("POST /vk ") {
            match serde_json::from_slice::<serde_json::Value>(&body)
                .map_err(|e| e.to_string())
                .and_then(|doc| stamp_request(&base_elf, &doc, Path::new(".")))
            {
                Ok(stamped) => {
                    let t_setup = Instant::now();
                    let elf_sha = sha256_hex(&stamped.elf);
                    let vk_res = {
                        let existing = vk_cache.lock().await.get(&elf_sha).cloned();
                        match existing {
                            Some(v) => Ok(v),
                            None => node.setup(&stamped.elf).await.map_err(|e| format!("{e:?}")),
                        }
                    };
                    match vk_res {
                        Ok(vk) => {
                            vk_cache.lock().await.insert(elf_sha.clone(), vk.clone());
                            let vk_hex = hex::encode(bincode::serialize(&vk.hash_koalabear()).unwrap());
                            (
                                "200 OK",
                                serde_json::json!({
                                    "vkHash": vk_hex,
                                    "stampedElfSha256": elf_sha,
                                    "baseHost": format!("sha256:{}", sha256_hex(&base_elf)),
                                    "modules": stamped.modules,
                                    "compileMs": stamped.compile_ms,
                                    "setupMs": t_setup.elapsed().as_secs_f64() * 1000.0,
                                }),
                            )
                        }
                        Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
                    }
                }
                Err(e) => ("400 Bad Request", serde_json::json!({ "error": e })),
            }
        } else if first_line.starts_with("POST /prove ") {
            let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
                let (input_doc, def_arr) = if doc.get("input").is_some() {
                    (&doc["input"], doc["deferred"].as_array())
                } else {
                    (&doc, None)
                };
                let stamped = stamp_request(&base_elf, input_doc, Path::new("."))?;
                let mut deferred = Vec::new();
                if let Some(arr) = def_arr {
                    for d in arr {
                        let r = d["receiptHex"].as_str().ok_or("deferred.receiptHex")?;
                        let v = d["vkFullHex"].as_str().ok_or("deferred.vkFullHex")?;
                        deferred.push(decode_deferred_hex(r, v)?);
                    }
                }
                Ok((stamped, deferred))
            });
            match parsed {
                Ok((stamped, deferred)) => match prove_with_node_items(&node, &base_elf, &stamped, false, Some(&vk_cache), deferred).await {
                    Ok(proved) => (
                        "200 OK",
                        serde_json::json!({
                            "proof": proved.proof,
                            "vkHex": hex::encode(&proved.vk),
                            "vkFullHex": hex::encode(&proved.vk_full),
                            "journal": String::from_utf8_lossy(&proved.journal),
                            "receiptHex": hex::encode(&proved.receipt),
                        }),
                    ),
                    Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
                },
                Err(e) => ("400 Bad Request", serde_json::json!({ "error": e })),
            }
        } else if first_line.starts_with("POST /prove-batch ") {
            match agg_elf.as_ref() {
                None => ("400 Bad Request", serde_json::json!({ "error": "server started without --aggregator <elf>" })),
                Some(agg) => {
                    let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
                        let arr = doc["items"].as_array().ok_or("items array required")?;
                        let mut items = Vec::with_capacity(arr.len());
                        for it in arr {
                            let r = it["receiptHex"].as_str().ok_or("item.receiptHex")?;
                            let v = it["vkFullHex"].as_str().ok_or("item.vkFullHex")?;
                            let j = it["journal"].as_str().ok_or("item.journal")?;
                            let (inner, vk_full) = decode_deferred_hex(r, v)?;
                            items.push((inner, vk_full, j.as_bytes().to_vec()));
                        }
                        Ok(items)
                    });
                    match parsed {
                        Ok(items) => match prove_batch_items(&node, agg, items, false).await {
                            Ok((receipt, vk_bytes, journal)) => (
                                "200 OK",
                                serde_json::json!({
                                    "aggregatorVk": hex::encode(&vk_bytes),
                                    "journal": String::from_utf8_lossy(&journal),
                                    "receiptHex": hex::encode(&receipt),
                                }),
                            ),
                            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
                        },
                        Err(e) => ("400 Bad Request", serde_json::json!({ "error": e })),
                    }
                }
            }
        } else if first_line.starts_with("POST /prove-chain ") {
            match agg_elf.as_ref() {
                None => ("400 Bad Request", serde_json::json!({ "error": "server started without --aggregator <elf>" })),
                Some(agg) => {
                    let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
                        let arr = doc["items"].as_array().ok_or("items array required")?;
                        if arr.is_empty() || arr.len() > 64 {
                            return Err("prove-chain requires 1..=64 items".into());
                        }
                        let mut items = Vec::with_capacity(arr.len());
                        for it in arr {
                            let r = it["receiptHex"].as_str().ok_or("item.receiptHex")?;
                            let v = it["vkFullHex"].as_str().ok_or("item.vkFullHex")?;
                            let j = it["journal"].as_str().ok_or("item.journal")?;
                            if j.is_empty() {
                                return Err("item.journal must not be empty".into());
                            }
                            let (sp1_proof, vk_full) = decode_deferred_hex(r, v)?;
                            items.push((sp1_proof, vk_full, j.as_bytes().to_vec()));
                        }
                        Ok(items)
                    });
                    match parsed {
                        Ok(items) => match prove_chain_items(&node, agg, items, false).await {
                            Ok((receipt, vk_bytes, journal)) => (
                                "200 OK",
                                serde_json::json!({
                                    "aggregatorVk": hex::encode(&vk_bytes),
                                    "journal": String::from_utf8_lossy(&journal),
                                    "receiptHex": hex::encode(&receipt),
                                }),
                            ),
                            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
                        },
                        Err(e) => ("400 Bad Request", serde_json::json!({ "error": e })),
                    }
                }
            }
        } else {
            ("404 Not Found", serde_json::json!({ "error": "not found" }))
        };
        write_http_json(&mut sock, status, &resp_json).await;
    }
}

fn usage() -> ! {
    eprintln!("usage: wasi-sp1-prover <command> ...");
    eprintln!("  stamp <base-elf> <input.json> <out.elf> <out.witness>");
    eprintln!("  vk <base-elf> <input.json> [vk.full.bin]");
    eprintln!("  execute <base-elf> <input.json> [--reference]");
    eprintln!("  prove <base-elf> <input.json> <out-dir> [--reference] [--deferred <proof-dir>]... [--raw] [--gpu]");
    eprintln!("  prove-batch <aggregator-elf> <out-dir> <proof-dir>... [--raw] [--gpu]");
    eprintln!("  prove-chain <aggregator-elf> <out-dir> <step-dir>... [--raw] [--gpu]");
    eprintln!("  serve <base-elf> [--aggregator <agg-elf>] [--addr 127.0.0.1:7199] [--bearer-token <token>] [--gpu]");
    std::process::exit(1)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else { usage() };
    let use_gpu = args.iter().any(|a| a == "--gpu");
    let raw_receipt = args.iter().any(|a| a == "--raw");
    let request = if args.iter().any(|a| a == "--reference") { reference_request } else { stamp_request };

    match cmd {
        "stamp" => {
            if args.len() != 5 { usage() }
            let base_elf = std::fs::read(&args[1]).expect("read base elf");
            let input_path = Path::new(&args[2]);
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(input_path).expect("read input")).expect("parse input");
            let stamped = stamp_request(&base_elf, &doc, input_path.parent().unwrap_or(Path::new("."))).expect("stamp failed");
            std::fs::write(&args[3], &stamped.elf).expect("write elf");
            std::fs::write(&args[4], &stamped.witness).expect("write witness");
            println!(
                "{}",
                serde_json::json!({
                    "stampedElfBytes": stamped.elf.len(),
                    "stampedElfSha256": sha256_hex(&stamped.elf),
                    "witnessBytes": stamped.witness.len(),
                    "modules": stamped.modules,
                    "compileMs": stamped.compile_ms,
                })
            );
        }
        "vk" => {
            if args.len() < 3 { usage() }
            let base_elf = std::fs::read(&args[1]).expect("read base elf");
            let input_path = Path::new(&args[2]);
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(input_path).expect("read input")).expect("parse input");
            let stamped = stamp_request(&base_elf, &doc, input_path.parent().unwrap_or(Path::new("."))).expect("stamp failed");
            let light = SP1LightNode::new().await;
            let t_setup = Instant::now();
            let vk = light.setup(&stamped.elf).await.expect("light setup failed");
            let vk_bytes = bincode::serialize(&vk.hash_koalabear()).unwrap();
            if let Some(out) = args.get(3) {
                std::fs::write(out, bincode::serialize(&vk).unwrap()).expect("write vk.full.bin");
            }
            println!(
                "{}",
                serde_json::json!({
                    "profile": "sp1-rv64-wasi/v1",
                    "vkHash": hex::encode(&vk_bytes),
                    "stampedElfSha256": sha256_hex(&stamped.elf),
                    "baseHost": format!("sha256:{}", sha256_hex(&base_elf)),
                    "compiler": COMPILER_ID,
                    "modules": stamped.modules,
                    "maxMemoryBytes": stamped.max_memory_bytes,
                    "compileMs": stamped.compile_ms,
                    "setupMs": t_setup.elapsed().as_secs_f64() * 1000.0,
                })
            );
        }
        "vk-elf" => {
            if args.len() < 2 { usage() }
            let elf = std::fs::read(&args[1]).expect("read elf");
            let light = SP1LightNode::new().await;
            let t_setup = Instant::now();
            let vk = light.setup(&elf).await.expect("light setup failed");
            let vk_bytes = bincode::serialize(&vk.hash_koalabear()).unwrap();
            if let Some(out) = args.get(2) {
                std::fs::write(out, bincode::serialize(&vk).unwrap()).expect("write vk.full.bin");
            }
            println!(
                "{}",
                serde_json::json!({
                    "vkHash": hex::encode(&vk_bytes),
                    "elfSha256": sha256_hex(&elf),
                    "elfBytes": elf.len(),
                    "setupMs": t_setup.elapsed().as_secs_f64() * 1000.0,
                })
            );
        }
        "prove-elf" => {
            if args.len() < 4 { usage() }
            let elf = std::fs::read(&args[1]).expect("read elf");
            let witness = std::fs::read(&args[2]).expect("read witness");
            let out_dir = PathBuf::from(&args[3]);
            let deferred_dirs: Vec<PathBuf> = args
                .windows(2)
                .filter(|w| w[0] == "--deferred")
                .map(|w| PathBuf::from(&w[1]))
                .collect();
            let mut deferred = Vec::with_capacity(deferred_dirs.len());
            for dir in &deferred_dirs {
                let (sp1_proof, vk_full) = load_deferred_dir(dir).expect("load deferred");
                let SP1Proof::Compressed(inner) = sp1_proof else {
                    panic!("expected SP1Proof::Compressed in {}", dir.display());
                };
                deferred.push((*inner, vk_full.vk));
            }
            let (insns, syscalls, gas) = if deferred_dirs.is_empty() {
                let light = SP1LightNode::new().await;
                let mut exec_stdin = SP1Stdin::new();
                exec_stdin.write_slice(&witness);
                let ctx = SP1Context::builder().calculate_gas(true).build();
                let (_, _, report) = light.execute(&elf, exec_stdin, ctx).await.expect("execute failed");
                (Some(report.total_instruction_count()), Some(report.total_syscall_count()), report.gas())
            } else {
                (None, None, None)
            };
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(&witness);
            for (inner, vk) in deferred {
                stdin.write_proof(inner, vk);
            }
            let run_node = move |node: SP1LocalNode| async move {
                let t_setup = Instant::now();
                let vk = node.setup(&elf).await.expect("setup failed");
                let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
                let t_prove = Instant::now();
                let res = node
                    .prove_with_mode(&elf, stdin, SP1Context::default(), ProofMode::Compressed)
                    .await
                    .expect("prove failed");
                let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;
                node.verify(&vk, &res.proof).expect("verify failed");
                let raw_proof = bincode::serialize(&res.proof).unwrap();
                let vk_bytes = bincode::serialize(&vk.hash_koalabear()).unwrap();
                let vk_full = bincode::serialize(&vk).unwrap();
                let journal = res.public_values.as_slice().to_vec();
                SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
                    .expect("raw verify failed");
                let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
                std::fs::create_dir_all(&out_dir).expect("mkdir out_dir");
                std::fs::write(out_dir.join("receipt.bin"), &receipt).expect("write receipt.bin");
                std::fs::write(out_dir.join("vk.bin"), &vk_bytes).expect("write vk.bin");
                std::fs::write(out_dir.join("vk.full.bin"), &vk_full).expect("write vk.full.bin");
                std::fs::write(out_dir.join("journal.json"), &journal).expect("write journal.json");
                println!(
                    "{}",
                    serde_json::json!({
                        "vkHash": hex::encode(&vk_bytes),
                        "elfSha256": sha256_hex(&elf),
                        "receiptBytes": receipt.len(),
                        "journalBytes": journal.len(),
                        "insns": insns,
                        "syscalls": syscalls,
                        "gas": gas,
                        "setupMs": setup_ms,
                        "proveMs": prove_ms,
                    })
                );
            };
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        run_node(node).await;
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                run_node(node).await;
            }
        }
        "execute" => {
            if args.len() < 3 { usage() }
            let base_elf = std::fs::read(&args[1]).expect("read base elf");
            let input_path = Path::new(&args[2]);
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(input_path).expect("read input")).expect("parse input");
            let stamped = request(&base_elf, &doc, input_path.parent().unwrap_or(Path::new("."))).expect("stamp failed");
            let light = SP1LightNode::new().await;
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(&stamped.witness);
            let ctx = SP1Context::builder().calculate_gas(true).build();
            let (pv, _, report) = light.execute(&stamped.elf, stdin, ctx).await.expect("execute failed");
            println!(
                "{}",
                serde_json::json!({
                    "journal": String::from_utf8_lossy(pv.as_slice()),
                    "insns": report.total_instruction_count(),
                    "syscalls": report.total_syscall_count(),
                    "gas": report.gas(),
                    "compileMs": stamped.compile_ms,
                })
            );
        }
        "prove" => {
            if args.len() < 4 { usage() }
            let base_elf = std::fs::read(&args[1]).expect("read base elf");
            let input_path = Path::new(&args[2]);
            let out_dir = PathBuf::from(&args[3]);
            let deferred_dirs: Vec<PathBuf> = args
                .windows(2)
                .filter(|w| w[0] == "--deferred")
                .map(|w| PathBuf::from(&w[1]))
                .collect();
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(input_path).expect("read input")).expect("parse input");
            let stamped = request(&base_elf, &doc, input_path.parent().unwrap_or(Path::new("."))).expect("stamp failed");
            let write_out = move |proved: Proved| {
                proved.write(&out_dir).expect("write proof");
                println!("{}", serde_json::to_string(&proved.proof).unwrap());
            };

            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        let proved = prove_with_node(&node, &base_elf, &stamped, raw_receipt, None, &deferred_dirs).await.expect("prove failed");
                        write_out(proved);
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                let proved = prove_with_node(&node, &base_elf, &stamped, raw_receipt, None, &deferred_dirs).await.expect("prove failed");
                write_out(proved);
            }
        }
        "prove-batch" => {
            if args.len() < 4 { usage() }
            let agg_elf = std::fs::read(&args[1]).expect("read aggregator elf");
            let out_dir = PathBuf::from(&args[2]);
            let proof_dirs: Vec<PathBuf> = args[3..].iter().filter(|a| !a.starts_with("--")).map(PathBuf::from).collect();
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        run_prove_batch_with_node(&node, &agg_elf, &proof_dirs, &out_dir, raw_receipt).await.expect("prove-batch failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                run_prove_batch_with_node(&node, &agg_elf, &proof_dirs, &out_dir, raw_receipt).await.expect("prove-batch failed");
            }
        }
        "prove-chain" => {
            if args.len() < 4 { usage() }
            let agg_elf = std::fs::read(&args[1]).expect("read aggregator elf");
            let out_dir = PathBuf::from(&args[2]);
            let step_dirs: Vec<PathBuf> = args[3..].iter().filter(|a| !a.starts_with("--")).map(PathBuf::from).collect();
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        run_prove_chain_with_node(&node, &agg_elf, &step_dirs, &out_dir, raw_receipt).await.expect("prove-chain failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                run_prove_chain_with_node(&node, &agg_elf, &step_dirs, &out_dir, raw_receipt).await.expect("prove-chain failed");
            }
        }
        "serve" => {
            if args.len() < 2 { usage() }
            let base_elf = Arc::new(std::fs::read(&args[1]).expect("read base elf"));
            let agg_elf = args
                .windows(2)
                .find(|w| w[0] == "--aggregator")
                .map(|w| Arc::new(std::fs::read(&w[1]).expect("read aggregator elf")));
            let addr = args
                .windows(2)
                .find(|w| w[0] == "--addr")
                .map(|w| w[1].clone())
                .unwrap_or_else(|| "127.0.0.1:7199".to_string());
            let bearer_token = args
                .windows(2)
                .find(|w| w[0] == "--bearer-token")
                .map(|w| w[1].clone())
                .or_else(|| std::env::var("CHRONOLOG_SP1_PROVER_TOKEN").ok())
                .filter(|t| !t.is_empty())
                .map(Arc::new);
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = Arc::new(SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node"));
                        run_http_server(node, base_elf, agg_elf, bearer_token, &addr).await.expect("server failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = Arc::new(build_cpu_node().await);
                run_http_server(node, base_elf, agg_elf, bearer_token, &addr).await.expect("server failed");
            }
        }
        _ => usage(),
    }
}
