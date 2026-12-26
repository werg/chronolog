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
//! - `prove-compile <base-elf> <compiler-elf> <input.json> <out-dir> [--raw] [--gpu]`
//!     Prove Mode B compilation (`CHCO`) inside `wasi-sp1-compiler`, committing `stampedElfSha256`
//!     and computing the stamped ELF verifying key `vkHash`.
//! - `prove-quantum-step <quantum-elf> <witness.bin> <out-dir> [--raw] [--gpu]`
//!     Prove one bounded Wasm continuation quantum (`CHQW`) inside `wasi-sp1-quantum`.
//! - `serve <base-elf> [--aggregator <agg-elf>] [--compiler <compiler-elf>] [--quantum <quantum-elf>] [--max-queue-depth <N>] [--addr 127.0.0.1:7199] [--bearer-token <token>] [--tls-cert <cert.pem> --tls-key <key.pem> [--tls-client-ca <ca.pem>]] [--gpu]`
//!     Warm persistent HTTP/1.1 (or native rustls TLS/mTLS HTTPS) JSON worker (`GET /health`, `GET /metrics`, `POST /vk`, `POST /prove`, `POST /prove-batch`, `POST /prove-chain`, `POST /prove-compile`, `POST /prove-quantum-step`)
//!     that initializes the prover once, enforces bounded queue backpressure, detects client disconnects, and caches verifying keys by ELF SHA-256.

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash, cas_ref};
use chronolog_wasi_proof_core::host::{Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::exec::quantum::{decode_quantum_witness, encode_quantum_witness, run_quantum_step};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, MutexGuard, Semaphore};
use tokio_rustls::TlsAcceptor;

const COMPILER_ID: &str = "chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0";
const CGZ1_MAGIC: &[u8; 4] = b"CGZ1";
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const HTTP_READ_TIMEOUT_SECS: u64 = 30;
const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 15;
const DEFAULT_MAX_QUEUE_DEPTH: usize = 8;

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

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn append_sp1x_admitted_cas(witness: &mut Vec<u8>, doc: &serde_json::Value) -> Result<(), String> {
    let Some(val) = doc.get("admittedCas") else {
        return Ok(());
    };
    if val.is_null() {
        return Ok(());
    }
    let arr = val.as_array().ok_or("admittedCas must be an array")?;
    if arr.is_empty() {
        return Ok(());
    }
    let count = u32::try_from(arr.len()).map_err(|_| "admittedCas count overflow")?;
    let mut trailer = Vec::new();
    trailer.extend_from_slice(b"SP1X");
    trailer.extend_from_slice(&count.to_le_bytes());
    for entry in arr {
        let hash_hex = entry["hash"].as_str().ok_or("admittedCas.hash")?;
        let hash_vec = hex::decode(hash_hex).map_err(|e| format!("admittedCas.hash: {e}"))?;
        let hash: [u8; 32] = hash_vec.try_into().map_err(|_| "admittedCas.hash length")?;
        let bytes = base64_decode(entry["bytesBase64"].as_str().ok_or("admittedCas.bytesBase64")?)?;
        let bytes_len = u32::try_from(bytes.len()).map_err(|_| "admittedCas.bytes length overflow")?;
        let links_slice: &[serde_json::Value] = match entry.get("links") {
            None | Some(serde_json::Value::Null) => &[],
            Some(v) => v.as_array().ok_or("admittedCas.links")?.as_slice(),
        };
        let links_len = u32::try_from(links_slice.len()).map_err(|_| "admittedCas.links count overflow")?;
        let mut links = Vec::with_capacity(links_slice.len());
        for l in links_slice {
            let raw = hex::decode(l.as_str().ok_or("admittedCas.link")?).map_err(|e| format!("admittedCas.link: {e}"))?;
            let link: [u8; 32] = raw.try_into().map_err(|_| "admittedCas.link length")?;
            links.push(link);
        }
        trailer.extend_from_slice(&hash);
        trailer.extend_from_slice(&bytes_len.to_le_bytes());
        trailer.extend_from_slice(&bytes);
        trailer.extend_from_slice(&links_len.to_le_bytes());
        for link in &links {
            trailer.extend_from_slice(link);
        }
    }
    witness.extend_from_slice(&trailer);
    Ok(())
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
    let purpose_vec = hex::decode(v["purposeHex"].as_str().ok_or("request.purposeHex")?).map_err(|e| e.to_string())?;
    // An SP1 receipt has no random rows: its openings are values of the run. What is to stay hidden is not proved here.
    if salt_vec.iter().any(|b| *b != 0) {
        return Err("SP1_PROOFS_DO_NOT_HIDE: a run with a salt is proved by RISC Zero".into());
    }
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
        purpose: purpose_vec.try_into().map_err(|_| "purposeHex length")?,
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
    inv.processes = v["processes"].as_str().map(str::to_string);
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
    let mut witness = inv.encode(&[]);
    append_sp1x_admitted_cas(&mut witness, input_doc)?;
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

/// Build the `CHCO` witness for `wasi-sp1-compiler` along with the matching host-stamped ELF.
fn build_compile_witness(
    base_elf: &[u8],
    input_doc: &serde_json::Value,
    base_dir: &Path,
) -> Result<(Vec<u8>, StampedBundle), String> {
    let (mut inv, module) = decode_request(input_doc, base_dir)?;
    let t0 = Instant::now();
    let cfg = Rv64Config { unaligned_memory: false };
    let mut seen = BTreeSet::new();
    let mut compiled_list = Vec::new();
    let mut stamped_hashes = BTreeSet::new();
    let mut chco_entries: Vec<(u8, u64, Vec<u8>)> = Vec::new();

    let root_mem = inv.program_memory();
    let root_hash = blob_dag_hash(&module);
    seen.insert((root_hash, root_mem));
    let root_compiled = compile_module(&module, root_mem, false, TargetArch::Rv64Im).map_err(|e| format!("{e:?}"))?;
    let root_image = emit_rv64im(&root_compiled, cfg);
    compiled_list.push((root_compiled, root_image));
    stamped_hashes.insert(root_hash);
    chco_entries.push((0u8, root_mem, module));

    for exe in &mut inv.executables {
        let child_mem = exe.limits.max_memory_bytes.map_or(inv.max_memory_bytes, |m| m.min(inv.max_memory_bytes));
        let child_hash = blob_dag_hash(&exe.module);
        if seen.insert((child_hash, child_mem)) {
            if let Ok(c) = compile_module(&exe.module, child_mem, true, TargetArch::Rv64Im) {
                let img = emit_rv64im(&c, cfg);
                compiled_list.push((c, img));
                stamped_hashes.insert(child_hash);
                chco_entries.push((1u8, child_mem, exe.module.clone()));
            }
        }
        if stamped_hashes.contains(&child_hash) {
            let mut tag = Vec::with_capacity(36);
            tag.extend_from_slice(chronolog_wasm_compiler::sp1_elf::MODE_B_HASH_MAGIC);
            tag.extend_from_slice(&child_hash);
            exe.module = tag;
        }
    }

    if chco_entries.is_empty() || chco_entries.len() > 16 {
        return Err(format!("prove-compile requires 1..=16 modules, got {}", chco_entries.len()));
    }

    let refs: Vec<(&_, &_)> = compiled_list.iter().map(|(c, i)| (c, i)).collect();
    let elf = stamp_sp1_elf(base_elf, &refs).map_err(|e| format!("{e:?}"))?;
    let max_memory_bytes = inv.max_memory_bytes;
    let mut witness = inv.encode(&[]);
    append_sp1x_admitted_cas(&mut witness, input_doc)?;
    let mut modules: Vec<String> = stamped_hashes.iter().map(cas_ref).collect();
    modules.sort();

    let base_elf_len = u32::try_from(base_elf.len()).map_err(|_| "base_elf too large")?;
    let total_wasm: usize = chco_entries.iter().map(|(_, _, w)| w.len()).sum();
    let mut chco = Vec::with_capacity(20 + base_elf.len() + chco_entries.len() * 13 + total_wasm);
    chco.extend_from_slice(b"CHCO");
    chco.extend_from_slice(&base_elf_len.to_le_bytes());
    chco.extend_from_slice(base_elf);
    chco.extend_from_slice(&max_memory_bytes.to_le_bytes());
    chco.extend_from_slice(&(chco_entries.len() as u32).to_le_bytes());
    for (is_child, mem_limit, wasm) in &chco_entries {
        let wasm_len = u32::try_from(wasm.len()).map_err(|_| "wasm module too large")?;
        chco.push(*is_child);
        chco.extend_from_slice(&mem_limit.to_le_bytes());
        chco.extend_from_slice(&wasm_len.to_le_bytes());
        chco.extend_from_slice(wasm);
    }

    Ok((
        chco,
        StampedBundle {
            elf,
            reference: false,
            witness,
            modules,
            max_memory_bytes,
            compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
        },
    ))
}

/// The universal reference guest with the run's modules in its witness.
fn reference_request(ref_elf: &[u8], input_doc: &serde_json::Value, base_dir: &Path) -> Result<StampedBundle, String> {
    let (inv, module) = decode_request(input_doc, base_dir)?;
    let mut witness = inv.encode(&module);
    append_sp1x_admitted_cas(&mut witness, input_doc)?;
    Ok(StampedBundle {
        elf: ref_elf.to_vec(),
        reference: true,
        witness,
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

async fn setup_cached(
    node: &SP1LocalNode,
    elf: &[u8],
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
) -> Result<(String, SP1VerifyingKey), String> {
    let elf_sha = sha256_hex(elf);
    let vk = if let Some(cache) = vk_cache {
        let existing = cache.lock().await.get(&elf_sha).cloned();
        match existing {
            Some(v) => v,
            None => {
                let v = node.setup(elf).await.map_err(|e| format!("setup failed: {e:?}"))?;
                cache.lock().await.insert(elf_sha.clone(), v.clone());
                v
            }
        }
    } else {
        node.setup(elf).await.map_err(|e| format!("setup failed: {e:?}"))?
    };
    Ok((elf_sha, vk))
}

async fn prove_with_node_items(
    node: &SP1LocalNode,
    base_elf: &[u8],
    stamped: &StampedBundle,
    raw_receipt: bool,
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
    deferred_items: Vec<(SP1Proof, SP1VerifyingKey)>,
) -> Result<Proved, String> {
    let (elf_sha, vk) = setup_cached(node, &stamped.elf, vk_cache).await?;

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
            "stampedElfSha256": elf_sha,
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
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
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

    let (_, agg_vk) = setup_cached(node, agg_elf, vk_cache).await?;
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
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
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

    let (_, agg_vk) = setup_cached(node, agg_elf, vk_cache).await?;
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
    let (receipt, vk_bytes, journal) = prove_chain_items(node, agg_elf, items, raw_receipt, None).await?;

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

struct ProvedCompile {
    compiler_vk: Vec<u8>,
    compiler_vk_full: Vec<u8>,
    journal: Vec<u8>,
    receipt: Vec<u8>,
    stamped_elf_sha256: String,
    vk_hash: String,
}

async fn prove_compile_with_node(
    node: &SP1LocalNode,
    compiler_elf: &[u8],
    chco_witness: &[u8],
    stamped_elf: &[u8],
    raw_receipt: bool,
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
) -> Result<ProvedCompile, String> {
    let (_, compiler_vk) = setup_cached(node, compiler_elf, vk_cache).await?;
    let mut stdin = SP1Stdin::new();
    stdin.write_slice(chco_witness);
    let res = node
        .prove_with_mode(compiler_elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("compiler prove failed: {e:?}"))?;
    node.verify(&compiler_vk, &res.proof).map_err(|e| format!("compiler verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let compiler_vk_bytes = bincode::serialize(&compiler_vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let compiler_vk_full = bincode::serialize(&compiler_vk).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &compiler_vk_bytes)
        .map_err(|e| format!("compiler raw verify failed: {e:?}"))?;

    let (stamped_elf_sha256, stamped_vk) = setup_cached(node, stamped_elf, vk_cache).await?;
    let vk_hash = hex::encode(bincode::serialize(&stamped_vk.hash_koalabear()).map_err(|e| e.to_string())?);
    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    Ok(ProvedCompile {
        compiler_vk: compiler_vk_bytes,
        compiler_vk_full,
        journal,
        receipt,
        stamped_elf_sha256,
        vk_hash,
    })
}

async fn run_prove_compile_with_node(
    node: &SP1LocalNode,
    compiler_elf: &[u8],
    chco_witness: &[u8],
    stamped_elf: &[u8],
    out_dir: &Path,
    raw_receipt: bool,
) -> Result<(), String> {
    let proved = prove_compile_with_node(node, compiler_elf, chco_witness, stamped_elf, raw_receipt, None).await?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("receipt.bin"), &proved.receipt).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.bin"), &proved.compiler_vk).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.full.bin"), &proved.compiler_vk_full).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("journal.json"), &proved.journal).map_err(|e| e.to_string())?;
    let meta = serde_json::json!({
        "format": "chronolog-wasi-sp1-compile-proof/v1",
        "profile": "sp1-rv64-wasi/v1",
        "compilerVk": hex::encode(&proved.compiler_vk),
        "stampedElfSha256": proved.stamped_elf_sha256,
        "vkHash": proved.vk_hash,
        "compressed": !raw_receipt,
        "receiptBytes": proved.receipt.len(),
    });
    std::fs::write(out_dir.join("compile.json"), serde_json::to_string_pretty(&meta).unwrap()).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&meta).unwrap());
    Ok(())
}

async fn prove_quantum_witness(
    node: &SP1LocalNode,
    quantum_elf: &[u8],
    witness: &[u8],
    raw_receipt: bool,
    vk_cache: Option<&Mutex<BTreeMap<String, SP1VerifyingKey>>>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let (_, quantum_vk) = setup_cached(node, quantum_elf, vk_cache).await?;
    let mut stdin = SP1Stdin::new();
    stdin.write_slice(witness);
    let res = node
        .prove_with_mode(quantum_elf, stdin, SP1Context::default(), ProofMode::Compressed)
        .await
        .map_err(|e| format!("quantum prove failed: {e:?}"))?;
    node.verify(&quantum_vk, &res.proof).map_err(|e| format!("quantum verify failed: {e:?}"))?;

    let raw_proof = bincode::serialize(&res.proof).map_err(|e| e.to_string())?;
    let vk_bytes = bincode::serialize(&quantum_vk.hash_koalabear()).map_err(|e| e.to_string())?;
    let vk_full = bincode::serialize(&quantum_vk).map_err(|e| e.to_string())?;
    let journal = res.public_values.as_slice().to_vec();
    SP1CompressedVerifierRaw::verify_with_public_values(&raw_proof, &journal, &vk_bytes)
        .map_err(|e| format!("quantum raw verify failed: {e:?}"))?;

    let receipt = if raw_receipt { raw_proof } else { cgz1_compress(&raw_proof) };
    Ok((receipt, vk_bytes, vk_full, journal))
}

async fn run_prove_quantum_step_with_node(
    node: &SP1LocalNode,
    quantum_elf: &[u8],
    witness: &[u8],
    out_dir: &Path,
    raw_receipt: bool,
) -> Result<(), String> {
    let decoded = decode_quantum_witness(witness)?;
    if decoded.module.is_empty() {
        return Err("CHQW witness module must not be empty".into());
    }
    let (receipt, vk_bytes, vk_full, journal) = prove_quantum_witness(node, quantum_elf, witness, raw_receipt, None).await?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.bin"), &vk_bytes).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vk.full.bin"), &vk_full).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("journal.json"), &journal).map_err(|e| e.to_string())?;
    let meta = serde_json::json!({
        "format": "chronolog-wasi-quantum-step/v1",
        "profile": "sp1-rv64-wasi/v1",
        "quantumVk": hex::encode(&vk_bytes),
        "compressed": !raw_receipt,
        "receiptBytes": receipt.len(),
    });
    std::fs::write(out_dir.join("quantum.json"), serde_json::to_string_pretty(&meta).unwrap()).map_err(|e| e.to_string())?;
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

async fn read_http_request<S: AsyncRead + Unpin>(sock: &mut S) -> ReadHttpResult {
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

async fn write_http_json_with_headers<S: AsyncWrite + Unpin>(
    sock: &mut S,
    status: &str,
    extra_headers: &str,
    resp_json: &serde_json::Value,
) {
    let payload = serde_json::to_vec(resp_json).unwrap();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
        payload.len()
    );
    let _ = sock.write_all(header.as_bytes()).await;
    let _ = sock.write_all(&payload).await;
    let _ = sock.flush().await;
    let _ = sock.shutdown().await;
}

async fn write_http_json<S: AsyncWrite + Unpin>(sock: &mut S, status: &str, resp_json: &serde_json::Value) {
    write_http_json_with_headers(sock, status, "", resp_json).await;
}

struct ServerMetrics {
    requests_total: AtomicU64,
    requests_in_flight: AtomicU64,
    requests_rejected_503: AtomicU64,
    requests_cancelled: AtomicU64,
    prove_count: AtomicU64,
    prove_ms_total: AtomicU64,
    started_at: Instant,
}

impl ServerMetrics {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            requests_in_flight: AtomicU64::new(0),
            requests_rejected_503: AtomicU64::new(0),
            requests_cancelled: AtomicU64::new(0),
            prove_count: AtomicU64::new(0),
            prove_ms_total: AtomicU64::new(0),
            started_at: Instant::now(),
        }
    }
}

struct InFlightGuard(Arc<ServerMetrics>);

impl InFlightGuard {
    fn enter(metrics: &Arc<ServerMetrics>) -> Self {
        metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        metrics.requests_in_flight.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(metrics))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.requests_in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ServerState {
    node: Arc<SP1LocalNode>,
    base_elf: Arc<Vec<u8>>,
    agg_elf: Option<Arc<Vec<u8>>>,
    compiler_elf: Option<Arc<Vec<u8>>>,
    quantum_elf: Option<Arc<Vec<u8>>>,
    bearer_token: Option<Arc<String>>,
    tls_enabled: bool,
    mtls_enabled: bool,
    vk_cache: Mutex<BTreeMap<String, SP1VerifyingKey>>,
    queue_sem: Arc<Semaphore>,
    prove_lock: Mutex<()>,
    max_queue_depth: usize,
    metrics: Arc<ServerMetrics>,
}

fn build_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<TlsAcceptor, String> {
    let cert_file = std::fs::File::open(cert_path)
        .map_err(|e| format!("open --tls-cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = std::io::BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse --tls-cert {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("--tls-cert {} contains no PEM certificates", cert_path.display()));
    }

    let key_file = std::fs::File::open(key_path)
        .map_err(|e| format!("open --tls-key {}: {e}", key_path.display()))?;
    let mut key_reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse --tls-key {}: {e}", key_path.display()))?
        .ok_or_else(|| format!("--tls-key {} contains no PEM private key", key_path.display()))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("configure TLS protocol versions: {e}"))?;

    let builder = if let Some(ca_path) = client_ca_path {
        let ca_file = std::fs::File::open(ca_path)
            .map_err(|e| format!("open --tls-client-ca {}: {e}", ca_path.display()))?;
        let mut ca_reader = std::io::BufReader::new(ca_file);
        let ca_certs: Vec<_> = rustls_pemfile::certs(&mut ca_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse --tls-client-ca {}: {e}", ca_path.display()))?;
        if ca_certs.is_empty() {
            return Err(format!("--tls-client-ca {} contains no PEM certificates", ca_path.display()));
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|e| format!("add client CA certificate from {}: {e}", ca_path.display()))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider,
        )
        .build()
        .map_err(|e| format!("build mTLS client verifier: {e}"))?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let mut server_config = builder
        .with_single_cert(certs, key)
        .map_err(|e| format!("configure TLS server certificate/key: {e}"))?;
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

async fn tcp_is_disconnected(tcp: &TcpStream) -> bool {
    std::future::poll_fn(|cx| {
        let mut buf = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut buf);
        match tcp.poll_peek(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(0) | Err(_)) => std::task::Poll::Ready(true),
            std::task::Poll::Ready(Ok(_)) | std::task::Poll::Pending => {
                std::task::Poll::Ready(false)
            }
        }
    })
    .await
}

trait DisconnectWatch {
    fn is_disconnected(&mut self) -> impl std::future::Future<Output = bool> + Send;
    fn wait_disconnect(&mut self) -> impl std::future::Future<Output = ()> + Send;
}

impl DisconnectWatch for TcpStream {
    async fn is_disconnected(&mut self) -> bool {
        tcp_is_disconnected(self).await
    }

    async fn wait_disconnect(&mut self) {
        let mut buf = [0u8; 1];
        loop {
            match self.peek(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    let mut discard = [0u8; 64];
                    match self.read(&mut discard).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            }
        }
    }
}

impl DisconnectWatch for tokio_rustls::server::TlsStream<TcpStream> {
    async fn is_disconnected(&mut self) -> bool {
        tcp_is_disconnected(self.get_ref().0).await
    }

    async fn wait_disconnect(&mut self) {
        let mut buf = [0u8; 1];
        loop {
            match self.get_ref().0.peek(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    // Process incoming TLS record (e.g. close_notify alert or post-handshake message)
                    // through TlsStream rather than consuming encrypted bytes from the raw TcpStream.
                    let mut plain = [0u8; 64];
                    match self.read(&mut plain).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            }
        }
    }
}

async fn acquire_prove_turn<'a, S: DisconnectWatch>(
    prove_lock: &'a Mutex<()>,
    sock: &mut S,
) -> Option<MutexGuard<'a, ()>> {
    if sock.is_disconnected().await {
        return None;
    }
    let guard = tokio::select! {
        guard = prove_lock.lock() => guard,
        _ = sock.wait_disconnect() => return None,
    };
    if sock.is_disconnected().await {
        drop(guard);
        None
    } else {
        Some(guard)
    }
}

async fn handle_http_connection<S>(mut sock: S, state: Arc<ServerState>)
where
    S: AsyncRead + AsyncWrite + DisconnectWatch + Unpin + Send,
{
    let (first_line, auth_header, body) = match read_http_request(&mut sock).await {
        ReadHttpResult::Ok { first_line, auth_header, body } => (first_line, auth_header, body),
        ReadHttpResult::Empty => return,
        ReadHttpResult::BadRequest(msg) => {
            let _in_flight = InFlightGuard::enter(&state.metrics);
            write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": msg })).await;
            return;
        }
        ReadHttpResult::PayloadTooLarge => {
            let _in_flight = InFlightGuard::enter(&state.metrics);
            write_http_json(&mut sock, "413 Payload Too Large", &serde_json::json!({ "error": "payload too large" })).await;
            return;
        }
        ReadHttpResult::Timeout => {
            let _in_flight = InFlightGuard::enter(&state.metrics);
            write_http_json(&mut sock, "408 Request Timeout", &serde_json::json!({ "error": "request timeout" })).await;
            return;
        }
    };

    let _in_flight = InFlightGuard::enter(&state.metrics);

    let is_authorized = match state.bearer_token.as_deref() {
        None => true,
        Some(expected) => auth_header
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
            .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())),
    };

    if first_line.starts_with("GET /health ") {
        let resp = serde_json::json!({
            "ok": true,
            "baseHost": format!("sha256:{}", sha256_hex(&state.base_elf)),
            "hasAggregator": state.agg_elf.is_some(),
            "hasCompiler": state.compiler_elf.is_some(),
            "hasQuantum": state.quantum_elf.is_some(),
            "maxQueueDepth": state.max_queue_depth,
            "tls": state.tls_enabled,
            "mtls": state.mtls_enabled,
        });
        write_http_json(&mut sock, "200 OK", &resp).await;
        return;
    }

    if first_line.starts_with("GET /metrics ") {
        let vk_cache_entries = state.vk_cache.lock().await.len() as u64;
        let resp = serde_json::json!({
            "requestsTotal": state.metrics.requests_total.load(Ordering::Relaxed),
            "requestsInFlight": state.metrics.requests_in_flight.load(Ordering::Relaxed),
            "requestsRejected503": state.metrics.requests_rejected_503.load(Ordering::Relaxed),
            "requestsCancelled": state.metrics.requests_cancelled.load(Ordering::Relaxed),
            "proveCount": state.metrics.prove_count.load(Ordering::Relaxed),
            "proveMsTotal": state.metrics.prove_ms_total.load(Ordering::Relaxed),
            "vkCacheEntries": vk_cache_entries,
            "maxQueueDepth": state.max_queue_depth as u64,
            "uptimeSecs": state.metrics.started_at.elapsed().as_secs(),
        });
        write_http_json(&mut sock, "200 OK", &resp).await;
        return;
    }

    if first_line.starts_with("POST ") && !is_authorized {
        write_http_json(&mut sock, "401 Unauthorized", &serde_json::json!({ "error": "unauthorized" })).await;
        return;
    }

    if first_line.starts_with("POST /vk ") {
        let (status, resp_json) = match serde_json::from_slice::<serde_json::Value>(&body)
            .map_err(|e| e.to_string())
            .and_then(|doc| stamp_request(&state.base_elf, &doc, Path::new(".")))
        {
            Ok(stamped) => {
                let t_setup = Instant::now();
                match setup_cached(&state.node, &stamped.elf, Some(&state.vk_cache)).await {
                    Ok((elf_sha, vk)) => {
                        let vk_hex = hex::encode(bincode::serialize(&vk.hash_koalabear()).unwrap());
                        (
                            "200 OK",
                            serde_json::json!({
                                "vkHash": vk_hex,
                                "stampedElfSha256": elf_sha,
                                "baseHost": format!("sha256:{}", sha256_hex(&state.base_elf)),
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
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    if first_line.starts_with("POST /prove ") {
        let Ok(_permit) = state.queue_sem.clone().try_acquire_owned() else {
            state.metrics.requests_rejected_503.fetch_add(1, Ordering::Relaxed);
            write_http_json_with_headers(
                &mut sock,
                "503 Service Unavailable",
                "Retry-After: 5\r\n",
                &serde_json::json!({ "error": "server busy" }),
            )
            .await;
            return;
        };
        let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
            let (input_doc, def_arr, wrapper_admitted) = if doc.get("input").is_some() {
                (&doc["input"], doc["deferred"].as_array(), doc.get("admittedCas").is_some() && doc["input"].get("admittedCas").is_none())
            } else {
                (&doc, None, false)
            };
            let mut stamped = stamp_request(&state.base_elf, input_doc, Path::new("."))?;
            if wrapper_admitted {
                append_sp1x_admitted_cas(&mut stamped.witness, &doc)?;
            }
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
        let (stamped, deferred) = match parsed {
            Ok(v) => v,
            Err(e) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": e })).await;
                return;
            }
        };
        let Some(_guard) = acquire_prove_turn(&state.prove_lock, &mut sock).await else {
            state.metrics.requests_cancelled.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let t_prove = Instant::now();
        let res = prove_with_node_items(&state.node, &state.base_elf, &stamped, false, Some(&state.vk_cache), deferred).await;
        let elapsed_ms = t_prove.elapsed().as_millis() as u64;
        state.metrics.prove_count.fetch_add(1, Ordering::Relaxed);
        state.metrics.prove_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        drop(_guard);
        let (status, resp_json) = match res {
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
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    if first_line.starts_with("POST /prove-batch ") {
        let Some(agg) = state.agg_elf.as_ref() else {
            write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": "server started without --aggregator <elf>" })).await;
            return;
        };
        let Ok(_permit) = state.queue_sem.clone().try_acquire_owned() else {
            state.metrics.requests_rejected_503.fetch_add(1, Ordering::Relaxed);
            write_http_json_with_headers(
                &mut sock,
                "503 Service Unavailable",
                "Retry-After: 5\r\n",
                &serde_json::json!({ "error": "server busy" }),
            )
            .await;
            return;
        };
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
        let items = match parsed {
            Ok(v) => v,
            Err(e) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": e })).await;
                return;
            }
        };
        let Some(_guard) = acquire_prove_turn(&state.prove_lock, &mut sock).await else {
            state.metrics.requests_cancelled.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let t_prove = Instant::now();
        let res = prove_batch_items(&state.node, agg, items, false, Some(&state.vk_cache)).await;
        let elapsed_ms = t_prove.elapsed().as_millis() as u64;
        state.metrics.prove_count.fetch_add(1, Ordering::Relaxed);
        state.metrics.prove_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        drop(_guard);
        let (status, resp_json) = match res {
            Ok((receipt, vk_bytes, journal)) => (
                "200 OK",
                serde_json::json!({
                    "aggregatorVk": hex::encode(&vk_bytes),
                    "journal": String::from_utf8_lossy(&journal),
                    "receiptHex": hex::encode(&receipt),
                }),
            ),
            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    if first_line.starts_with("POST /prove-chain ") {
        let Some(agg) = state.agg_elf.as_ref() else {
            write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": "server started without --aggregator <elf>" })).await;
            return;
        };
        let Ok(_permit) = state.queue_sem.clone().try_acquire_owned() else {
            state.metrics.requests_rejected_503.fetch_add(1, Ordering::Relaxed);
            write_http_json_with_headers(
                &mut sock,
                "503 Service Unavailable",
                "Retry-After: 5\r\n",
                &serde_json::json!({ "error": "server busy" }),
            )
            .await;
            return;
        };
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
        let items = match parsed {
            Ok(v) => v,
            Err(e) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": e })).await;
                return;
            }
        };
        let Some(_guard) = acquire_prove_turn(&state.prove_lock, &mut sock).await else {
            state.metrics.requests_cancelled.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let t_prove = Instant::now();
        let res = prove_chain_items(&state.node, agg, items, false, Some(&state.vk_cache)).await;
        let elapsed_ms = t_prove.elapsed().as_millis() as u64;
        state.metrics.prove_count.fetch_add(1, Ordering::Relaxed);
        state.metrics.prove_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        drop(_guard);
        let (status, resp_json) = match res {
            Ok((receipt, vk_bytes, journal)) => (
                "200 OK",
                serde_json::json!({
                    "aggregatorVk": hex::encode(&vk_bytes),
                    "journal": String::from_utf8_lossy(&journal),
                    "receiptHex": hex::encode(&receipt),
                }),
            ),
            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    if first_line.starts_with("POST /prove-compile ") {
        let Some(compiler_elf) = state.compiler_elf.as_ref() else {
            write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": "server started without --compiler <elf>" })).await;
            return;
        };
        let Ok(_permit) = state.queue_sem.clone().try_acquire_owned() else {
            state.metrics.requests_rejected_503.fetch_add(1, Ordering::Relaxed);
            write_http_json_with_headers(
                &mut sock,
                "503 Service Unavailable",
                "Retry-After: 5\r\n",
                &serde_json::json!({ "error": "server busy" }),
            )
            .await;
            return;
        };
        let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
            let (input_doc, expected_base_host) = if doc.get("input").is_some() {
                (&doc["input"], doc.get("baseHost").and_then(|v| v.as_str()))
            } else {
                (&doc, doc.get("baseHost").and_then(|v| v.as_str()))
            };
            if let Some(bh) = expected_base_host {
                let actual_bh = format!("sha256:{}", sha256_hex(&state.base_elf));
                if bh != actual_bh {
                    return Err(format!("baseHost mismatch: expected {bh}, server has {actual_bh}"));
                }
            }
            build_compile_witness(&state.base_elf, input_doc, Path::new("."))
        });
        let (chco_witness, stamped) = match parsed {
            Ok(v) => v,
            Err(e) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": e })).await;
                return;
            }
        };
        let Some(_guard) = acquire_prove_turn(&state.prove_lock, &mut sock).await else {
            state.metrics.requests_cancelled.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let t_prove = Instant::now();
        let res = prove_compile_with_node(&state.node, compiler_elf, &chco_witness, &stamped.elf, false, Some(&state.vk_cache)).await;
        let elapsed_ms = t_prove.elapsed().as_millis() as u64;
        state.metrics.prove_count.fetch_add(1, Ordering::Relaxed);
        state.metrics.prove_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        drop(_guard);
        let (status, resp_json) = match res {
            Ok(proved) => (
                "200 OK",
                serde_json::json!({
                    "compilerVk": hex::encode(&proved.compiler_vk),
                    "journal": String::from_utf8_lossy(&proved.journal),
                    "receiptHex": hex::encode(&proved.receipt),
                    "stampedElfSha256": proved.stamped_elf_sha256,
                    "vkHash": proved.vk_hash,
                }),
            ),
            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    if first_line.starts_with("POST /prove-quantum-step ") {
        let Some(quantum_elf) = state.quantum_elf.as_ref() else {
            write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": "server started without --quantum <elf>" })).await;
            return;
        };
        let Ok(_permit) = state.queue_sem.clone().try_acquire_owned() else {
            state.metrics.requests_rejected_503.fetch_add(1, Ordering::Relaxed);
            write_http_json_with_headers(
                &mut sock,
                "503 Service Unavailable",
                "Retry-After: 5\r\n",
                &serde_json::json!({ "error": "server busy" }),
            )
            .await;
            return;
        };
        let parsed = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|doc| {
            let max_memory_bytes = doc["maxMemoryBytes"].as_u64().ok_or("maxMemoryBytes")?;
            let step_index = doc["stepIndex"].as_u64().ok_or("stepIndex")?;
            let max_step_fuel = doc["maxStepFuel"].as_u64().ok_or("maxStepFuel")?;
            let module = base64_decode(doc["moduleBase64"].as_str().ok_or("moduleBase64")?)?;
            if module.is_empty() {
                return Err("moduleBase64 must not be empty".into());
            }
            let prev_ram = match doc.get("prevRamBase64") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(v) => base64_decode(v.as_str().ok_or("prevRamBase64")?)?,
            };
            let prev_checkpoint = match doc.get("prevCheckpointBase64") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => {
                    let b = base64_decode(v.as_str().ok_or("prevCheckpointBase64")?)?;
                    if b.is_empty() { None } else { Some(b) }
                }
            };
            let stdin_chunk = match doc.get("stdinBase64") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(v) => base64_decode(v.as_str().ok_or("stdinBase64")?)?,
            };
            let step_res = run_quantum_step(
                &module,
                max_memory_bytes,
                step_index,
                max_step_fuel,
                &prev_ram,
                prev_checkpoint.as_deref(),
                &stdin_chunk,
            )?;
            let witness = encode_quantum_witness(
                max_memory_bytes,
                step_index,
                max_step_fuel,
                &module,
                &prev_ram,
                prev_checkpoint.as_deref(),
                &stdin_chunk,
            );
            Ok((witness, step_res))
        });
        let (witness, step_res) = match parsed {
            Ok(v) => v,
            Err(e) => {
                write_http_json(&mut sock, "400 Bad Request", &serde_json::json!({ "error": e })).await;
                return;
            }
        };
        let Some(_guard) = acquire_prove_turn(&state.prove_lock, &mut sock).await else {
            state.metrics.requests_cancelled.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let t_prove = Instant::now();
        let res = prove_quantum_witness(&state.node, quantum_elf, &witness, false, Some(&state.vk_cache)).await;
        let elapsed_ms = t_prove.elapsed().as_millis() as u64;
        state.metrics.prove_count.fetch_add(1, Ordering::Relaxed);
        state.metrics.prove_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        drop(_guard);
        let (status, resp_json) = match res {
            Ok((receipt, vk_bytes, vk_full, journal)) => {
                if journal != step_res.journal {
                    (
                        "500 Internal Server Error",
                        serde_json::json!({ "error": "quantum guest journal diverged from host run_quantum_step" }),
                    )
                } else {
                    (
                        "200 OK",
                        serde_json::json!({
                            "quantumVk": hex::encode(&vk_bytes),
                            "vkFullHex": hex::encode(&vk_full),
                            "journal": String::from_utf8_lossy(&journal),
                            "receiptHex": hex::encode(&receipt),
                            "nextRamBase64": base64_encode(&step_res.next_ram),
                            "nextCheckpointBase64": base64_encode(&step_res.next_checkpoint),
                            "halted": step_res.halted,
                            "fuelUsed": step_res.fuel_used,
                        }),
                    )
                }
            }
            Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e })),
        };
        write_http_json(&mut sock, status, &resp_json).await;
        return;
    }

    write_http_json(&mut sock, "404 Not Found", &serde_json::json!({ "error": "not found" })).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_http_server(
    node: Arc<SP1LocalNode>,
    base_elf: Arc<Vec<u8>>,
    agg_elf: Option<Arc<Vec<u8>>>,
    compiler_elf: Option<Arc<Vec<u8>>>,
    quantum_elf: Option<Arc<Vec<u8>>>,
    bearer_token: Option<Arc<String>>,
    tls_acceptor: Option<TlsAcceptor>,
    mtls_enabled: bool,
    max_queue_depth: usize,
    addr: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr).await.map_err(|e| format!("bind {addr}: {e}"))?;
    let max_queue_depth = max_queue_depth.max(1);
    let tls_enabled = tls_acceptor.is_some();
    let state = Arc::new(ServerState {
        node,
        base_elf,
        agg_elf,
        compiler_elf,
        quantum_elf,
        bearer_token,
        tls_enabled,
        mtls_enabled,
        vk_cache: Mutex::new(BTreeMap::new()),
        queue_sem: Arc::new(Semaphore::new(max_queue_depth)),
        prove_lock: Mutex::new(()),
        max_queue_depth,
        metrics: Arc::new(ServerMetrics::new()),
    });
    let scheme = if tls_enabled { "https" } else { "http" };
    eprintln!(
        "wasi-sp1-prover warm worker listening on {scheme}://{addr} (baseHost=sha256:{}, aggregator={}, compiler={}, quantum={}, maxQueueDepth={}, auth={}, tls={}, mtls={})",
        sha256_hex(&state.base_elf),
        state.agg_elf.is_some(),
        state.compiler_elf.is_some(),
        state.quantum_elf.is_some(),
        state.max_queue_depth,
        state.bearer_token.is_some(),
        state.tls_enabled,
        state.mtls_enabled
    );
    loop {
        let (sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let state = Arc::clone(&state);
        if let Some(acceptor) = tls_acceptor.clone() {
            tokio::spawn(async move {
                match tokio::time::timeout(
                    Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
                    acceptor.accept(sock),
                )
                .await
                {
                    Ok(Ok(tls_stream)) => {
                        handle_http_connection(tls_stream, state).await;
                    }
                    Ok(Err(e)) => {
                        eprintln!("wasi-sp1-prover TLS handshake failed: {e}");
                    }
                    Err(_) => {
                        eprintln!(
                            "wasi-sp1-prover TLS handshake timed out after {TLS_HANDSHAKE_TIMEOUT_SECS}s"
                        );
                    }
                }
            });
        } else {
            tokio::spawn(async move {
                handle_http_connection(sock, state).await;
            });
        }
    }
}

fn optional_cli_or_env(args: &[String], flag: &str, env_var: &str) -> Result<Option<String>, String> {
    if let Some(idx) = args.iter().position(|a| a == flag) {
        let val = args
            .get(idx + 1)
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("{flag} requires a file path argument"))?;
        return Ok(Some(val.clone()));
    }
    Ok(std::env::var(env_var).ok().filter(|v| !v.is_empty()))
}

fn usage() -> ! {
    eprintln!("usage: wasi-sp1-prover <command> ...");
    eprintln!("  stamp <base-elf> <input.json> <out.elf> <out.witness>");
    eprintln!("  vk <base-elf> <input.json> [vk.full.bin]");
    eprintln!("  execute <base-elf> <input.json> [--reference]");
    eprintln!("  prove <base-elf> <input.json> <out-dir> [--reference] [--deferred <proof-dir>]... [--raw] [--gpu]");
    eprintln!("  prove-batch <aggregator-elf> <out-dir> <proof-dir>... [--raw] [--gpu]");
    eprintln!("  prove-chain <aggregator-elf> <out-dir> <step-dir>... [--raw] [--gpu]");
    eprintln!("  prove-compile <base-elf> <compiler-elf> <input.json> <out-dir> [--raw] [--gpu]");
    eprintln!("  prove-quantum-step <quantum-elf> <witness.bin> <out-dir> [--raw] [--gpu]");
    eprintln!("  serve <base-elf> [--aggregator <agg-elf>] [--compiler <compiler-elf>] [--quantum <quantum-elf>] [--max-queue-depth <N>] [--addr 127.0.0.1:7199] [--bearer-token <token>] [--tls-cert <cert.pem> --tls-key <key.pem> [--tls-client-ca <ca.pem>]] [--gpu]");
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
        "prove-compile" => {
            if args.len() < 5 { usage() }
            let base_elf = std::fs::read(&args[1]).expect("read base elf");
            let compiler_elf = std::fs::read(&args[2]).expect("read compiler elf");
            let input_path = Path::new(&args[3]);
            let out_dir = PathBuf::from(&args[4]);
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(input_path).expect("read input")).expect("parse input");
            let (chco_witness, stamped) = build_compile_witness(&base_elf, &doc, input_path.parent().unwrap_or(Path::new("."))).expect("build compile witness failed");
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        run_prove_compile_with_node(&node, &compiler_elf, &chco_witness, &stamped.elf, &out_dir, raw_receipt)
                            .await
                            .expect("prove-compile failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                run_prove_compile_with_node(&node, &compiler_elf, &chco_witness, &stamped.elf, &out_dir, raw_receipt)
                    .await
                    .expect("prove-compile failed");
            }
        }
        "prove-quantum-step" => {
            if args.len() < 4 { usage() }
            let quantum_elf = std::fs::read(&args[1]).expect("read quantum elf");
            let witness = std::fs::read(&args[2]).expect("read quantum witness");
            let out_dir = PathBuf::from(&args[3]);
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node");
                        run_prove_quantum_step_with_node(&node, &quantum_elf, &witness, &out_dir, raw_receipt)
                            .await
                            .expect("prove-quantum-step failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = build_cpu_node().await;
                run_prove_quantum_step_with_node(&node, &quantum_elf, &witness, &out_dir, raw_receipt)
                    .await
                    .expect("prove-quantum-step failed");
            }
        }
        "serve" => {
            if args.len() < 2 { usage() }
            let base_elf = Arc::new(std::fs::read(&args[1]).expect("read base elf"));
            let agg_elf = args
                .windows(2)
                .find(|w| w[0] == "--aggregator")
                .map(|w| Arc::new(std::fs::read(&w[1]).expect("read aggregator elf")));
            let compiler_elf = args
                .windows(2)
                .find(|w| w[0] == "--compiler")
                .map(|w| Arc::new(std::fs::read(&w[1]).expect("read compiler elf")));
            let quantum_elf = args
                .windows(2)
                .find(|w| w[0] == "--quantum")
                .map(|w| Arc::new(std::fs::read(&w[1]).expect("read quantum elf")));
            let max_queue_depth = args
                .windows(2)
                .find(|w| w[0] == "--max-queue-depth")
                .map(|w| w[1].parse::<usize>().expect("--max-queue-depth must be a positive integer"))
                .unwrap_or(DEFAULT_MAX_QUEUE_DEPTH);
            assert!(max_queue_depth >= 1, "--max-queue-depth must be >= 1");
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
            let tls_cert = match optional_cli_or_env(&args, "--tls-cert", "CHRONOLOG_SP1_PROVER_TLS_CERT") {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let tls_key = match optional_cli_or_env(&args, "--tls-key", "CHRONOLOG_SP1_PROVER_TLS_KEY") {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let tls_client_ca =
                match optional_cli_or_env(&args, "--tls-client-ca", "CHRONOLOG_SP1_PROVER_TLS_CLIENT_CA") {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                };
            let (tls_acceptor, mtls_enabled) = match (tls_cert.as_deref(), tls_key.as_deref()) {
                (Some(cert), Some(key)) => {
                    match build_tls_acceptor(Path::new(cert), Path::new(key), tls_client_ca.as_deref().map(Path::new)) {
                        Ok(acceptor) => (Some(acceptor), tls_client_ca.is_some()),
                        Err(e) => {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                (Some(_), None) | (None, Some(_)) => {
                    eprintln!(
                        "error: both --tls-cert (CHRONOLOG_SP1_PROVER_TLS_CERT) and --tls-key (CHRONOLOG_SP1_PROVER_TLS_KEY) must be provided together"
                    );
                    std::process::exit(1);
                }
                (None, None) => {
                    if tls_client_ca.is_some() {
                        eprintln!(
                            "error: --tls-client-ca (CHRONOLOG_SP1_PROVER_TLS_CLIENT_CA) requires --tls-cert and --tls-key"
                        );
                        std::process::exit(1);
                    }
                    (None, false)
                }
            };
            if use_gpu {
                #[cfg(feature = "gpu")]
                {
                    let machine = RiscvAir::machine();
                    sp1_gpu_cudart::spawn(move |t| async move {
                        let wb = sp1_gpu_prover::cuda_worker_builder_with_machine(t.clone(), machine).await;
                        let node = Arc::new(SP1LocalNodeBuilder::from_worker_client_builder(wb).build().await.expect("GPU node"));
                        run_http_server(
                            node,
                            base_elf,
                            agg_elf,
                            compiler_elf,
                            quantum_elf,
                            bearer_token,
                            tls_acceptor,
                            mtls_enabled,
                            max_queue_depth,
                            &addr,
                        )
                        .await
                        .expect("server failed");
                    })
                    .await
                    .unwrap();
                }
                #[cfg(not(feature = "gpu"))]
                panic!("--gpu requires building wasi-sp1-prover with `--features gpu`");
            } else {
                let node = Arc::new(build_cpu_node().await);
                run_http_server(
                    node,
                    base_elf,
                    agg_elf,
                    compiler_elf,
                    quantum_elf,
                    bearer_token,
                    tls_acceptor,
                    mtls_enabled,
                    max_queue_depth,
                    &addr,
                )
                .await
                .expect("server failed");
            }
        }
        _ => usage(),
    }
}
