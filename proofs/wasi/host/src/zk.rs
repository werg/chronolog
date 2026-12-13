//! zkVM commands: reference image, jet builds, execution (cycle counts), proving, verification.

use crate::jet;
use crate::read_request;
use chronolog_wasi_methods::{WASI_REFERENCE_ELF, WASI_REFERENCE_ID};
use risc0_zkvm::{default_executor, default_prover, sha::Digest, ExecutorEnv, InnerReceipt, ProverOpts, Receipt};
use std::path::Path;
use std::time::Instant;

#[allow(dead_code)]
#[path = "../../../common/profile.rs"]
mod profile;

/// Smallest segment size that fits the guests' working set; small segments keep proving
/// memory low. Override with --po2.
const DEFAULT_PO2: u32 = 20;

struct Target {
    elf: Vec<u8>,
    image: Digest,
    jet: Option<serde_json::Value>,
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn target(args: &[String]) -> Result<Target, String> {
    match flag(args, "--jet") {
        Some(dir) => {
            let built = jet::load(Path::new(dir))?;
            Ok(Target { elf: built.elf, image: built.image_id, jet: Some(built.manifest) })
        }
        None => Ok(Target { elf: WASI_REFERENCE_ELF.to_vec(), image: Digest::from(WASI_REFERENCE_ID), jet: None }),
    }
}

/// The guest input: the jet carries its module, so it receives none.
fn guest_input(request: &str, target: &Target) -> Result<Vec<u8>, String> {
    let (inv, module, _) = read_request(request)?;
    match &target.jet {
        None => Ok(inv.encode(&module)),
        Some(manifest) => {
            let module_ref = chronolog_wasi_proof_core::cas::cas_ref(&chronolog_wasi_proof_core::cas::blob_dag_hash(&module));
            if manifest["module"].as_str() != Some(module_ref.as_str()) {
                return Err(format!("JET_MODULE_MISMATCH: request runs {module_ref}, jet is for {}", manifest["module"]));
            }
            if manifest["maxMemoryBytes"].as_u64() != Some(inv.max_memory_bytes) {
                return Err("JET_MEMORY_LIMIT: request maxMemoryBytes differs from the jet build".into());
            }
            Ok(inv.encode(&[]))
        }
    }
}

fn env_for(input: &[u8], po2: Option<u32>) -> Result<ExecutorEnv<'static>, String> {
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&[input.len() as u32]).write_slice(input);
    if let Some(po2) = po2 {
        builder.segment_limit_po2(po2);
    }
    builder.build().map_err(|e| e.to_string())
}

/// Verify a receipt the way every Chronolog verifier does: one succinct STARK under the pinned
/// recursion root, the exact image and the exact journal.
pub fn verify_receipt(receipt: &Receipt, image: Digest, journal: &[u8]) -> Result<(), String> {
    let InnerReceipt::Succinct(succinct) = &receipt.inner else {
        return Err("RECEIPT_NOT_SUCCINCT".into());
    };
    if !profile::check_succinct_shape(succinct) {
        return Err("RECEIPT_PROFILE".into());
    }
    if receipt.journal.bytes != journal {
        return Err("RECEIPT_JOURNAL_MISMATCH".into());
    }
    receipt.verify_with_context(&profile::context(profile::RECURSION_ROOT), image).map_err(|e| format!("RECEIPT_INVALID: {e}"))
}

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The native reference run of the same request: the output to disclose, and a cross-check
/// that the zkVM committed exactly the journal the reference engine computes natively.
fn native_reference(request: &str, journal: &[u8]) -> Result<String, String> {
    let (inv, module, _) = read_request(request)?;
    let native = chronolog_wasi_proof_core::reference::run(&inv, &module)?;
    if native.journal != journal {
        return Err(format!(
            "ENGINE_DIVERGENCE: the zkVM journal differs from the native reference\n zkvm:   {}\n native: {}",
            String::from_utf8_lossy(journal),
            String::from_utf8_lossy(&native.journal)
        ));
    }
    Ok(native.output)
}

pub fn command(cmd: &str, args: &[String]) -> Result<(), String> {
    match cmd {
        "image" => {
            let words: Vec<String> = WASI_REFERENCE_ID.iter().map(u32::to_string).collect();
            println!("pub const IMAGE_ID: [u32; 8] = [{}];", words.join(", "));
            println!("// {}", Digest::from(WASI_REFERENCE_ID));
            Ok(())
        }
        "jet-build" if args.len() == 3 => {
            let module = std::fs::read(&args[0]).map_err(|e| format!("{}: {e}", args[0]))?;
            let max: u64 = args[1].parse().map_err(|_| "maxMemoryBytes")?;
            let started = Instant::now();
            let built = jet::build(&module, max, Path::new(&args[2]))?;
            eprintln!("jet built in {:.1}s: {}", started.elapsed().as_secs_f64(), built.dir.display());
            println!("{}", serde_json::to_string(&built.manifest).unwrap());
            Ok(())
        }
        "execute" if !args.is_empty() => {
            let target = target(args)?;
            let input = guest_input(&args[0], &target)?;
            let po2 = flag(args, "--po2").map(|p| p.parse().map_err(|_| "--po2")).transpose()?;
            let started = Instant::now();
            let session = default_executor().execute(env_for(&input, po2)?, &target.elf).map_err(|e| format!("EXECUTE: {e}"))?;
            let ms = started.elapsed().as_millis();
            native_reference(&args[0], &session.journal.bytes)?;
            let journal = String::from_utf8(session.journal.bytes.clone()).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({
                    "engine": if target.jet.is_some() { "jet" } else { "reference" },
                    "imageId": target.image.to_string(),
                    "journal": journal,
                    "userCycles": session.cycles(),
                    "segments": session.segments.len(),
                    "totalCycles": session.segments.iter().map(|s| 1u64 << s.po2).sum::<u64>(),
                    "executeMs": ms,
                })
            );
            Ok(())
        }
        "prove" if args.len() >= 2 => {
            let target = target(args)?;
            let input = guest_input(&args[0], &target)?;
            let out = Path::new(&args[1]);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let po2 = flag(args, "--po2").map(|p| p.parse().map_err(|_| "--po2")).transpose()?.unwrap_or(DEFAULT_PO2);
            let started = Instant::now();
            let info = default_prover().prove_with_opts(env_for(&input, Some(po2))?, &target.elf, &ProverOpts::succinct()).map_err(|e| format!("PROVE: {e}"))?;
            let prove_ms = started.elapsed().as_millis();
            let journal = info.receipt.journal.bytes.clone();
            verify_receipt(&info.receipt, target.image, &journal)?;
            let receipt = bincode::serialize(&info.receipt).map_err(|e| e.to_string())?;
            std::fs::write(out.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
            std::fs::write(out.join("journal.json"), &journal).map_err(|e| e.to_string())?;
            let output = native_reference(&args[0], &journal)?;
            let mut proof = serde_json::json!({
                "profile": "risc0-wasi/v1",
                "engine": if target.jet.is_some() { "jet" } else { "reference" },
                "image": target.image.to_string(),
                "receipt": base64(&receipt),
            });
            if let Some(jet) = &target.jet {
                proof["jet"] = serde_json::json!({
                    "format": jet["format"], "module": jet["module"], "metered": jet["metered"],
                    "maxMemoryBytes": jet["maxMemoryBytes"], "translator": jet["translator"], "imageId": jet["imageId"],
                });
            }
            let certificate = serde_json::json!({
                "format": "chronolog-wasi-process-proof/v1",
                "journal": String::from_utf8(journal.clone()).map_err(|e| e.to_string())?,
                "outputJson": output,
                "proof": proof,
            });
            std::fs::write(out.join("proof.json"), serde_json::to_string(&certificate).unwrap() + "\n").map_err(|e| e.to_string())?;
            let stats = serde_json::json!({
                "engine": if target.jet.is_some() { "jet" } else { "reference" },
                "imageId": target.image.to_string(),
                "segments": info.stats.segments,
                "userCycles": info.stats.user_cycles,
                "totalCycles": info.stats.total_cycles,
                "pagingCycles": info.stats.paging_cycles,
                "segmentPo2": po2,
                "proveMs": prove_ms,
                "receiptBytes": receipt.len(),
            });
            std::fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats).unwrap() + "\n").map_err(|e| e.to_string())?;
            println!("{stats}");
            Ok(())
        }
        "verify" if args.len() >= 2 => {
            let target = target(&args[2..])?;
            let receipt: Receipt = bincode::deserialize(&std::fs::read(&args[0]).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let journal = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
            verify_receipt(&receipt, target.image, &journal)?;
            println!("ok {}", String::from_utf8_lossy(&journal));
            Ok(())
        }
        _ => Err(format!("unknown or malformed command: {cmd}")),
    }
}
