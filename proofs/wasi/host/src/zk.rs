//! zkVM commands: reference image, jet builds, execution (cycle counts), proving, verification.

use crate::jet;
use crate::read_request;
use chronolog_wasi_proof_core::host::base64_decode;
use chronolog_wasi_proof_core::request::unhex;
use chronolog_wasi_proof_core::cas::hex;
use chronolog_wasi_methods::{WASI_REFERENCE_ELF, WASI_REFERENCE_ID};
use risc0_zkvm::{default_executor, default_prover, sha::Digest, ExecutorEnv, InnerReceipt, ProverOpts, Receipt};
use std::path::Path;
use std::time::Instant;

#[allow(dead_code)]
#[path = "../../verifier/src/profile.rs"]
mod profile;

/// Smallest segment size that fits the guests' working set; small segments keep proving
/// memory low. Override with --po2.
const DEFAULT_PO2: u32 = 20;

/// `join.zkr`, the recursion program that makes one receipt of two. A receipt names its last program, and `lift` has one for each
/// segment size: a sealed run's receipt always ends in a join, so that it doesn't say how small the run was.
const JOIN: &str = "be90046f2f27635c10f4b440c21cec1ab9be7c0ceedbcb771be8e62a47b6ef4a";
/// `resolve.zkr`, which puts another proof in the place of an assumption. A run that checked other proofs ends in it: its receipt shows that it did, not how many or which.
const RESOLVE: &str = "f8d1a9137a554402c2d05f3508c41642dde583520e481319042a4655695f8a51";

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
    let (inv, module) = read_request(request)?;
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
            // A jet is built for the descriptor's memory, which a statement names: its program runs with that.
            if inv.program_memory() != inv.max_memory_bytes {
                return Err("JET_MEMORY_LIMIT: the program's package limits its memory below the jet build; prove it on the reference image".into());
            }
            Ok(inv.encode(&[]))
        }
    }
}

/// What the guest reads: the length, then the input.
fn framed(input: &[u8]) -> Vec<u8> {
    [&(input.len() as u32).to_le_bytes(), input].concat()
}

/// The other proofs that a request's run checks (`proofs`), each of them checked here first.
fn inner_proofs(request: &str) -> Result<Vec<Receipt>, String> {
    let request: serde_json::Value = serde_json::from_slice(&std::fs::read(request).map_err(|e| format!("{request}: {e}"))?).map_err(|e| e.to_string())?;
    let each = request["proofs"].as_array().map(Vec::as_slice).unwrap_or(&[]).iter();
    each.map(|p| {
        let text = |name: &str| p[name].as_str().ok_or(format!("proofs.{name}"));
        let image: [u8; 32] = unhex(text("imageHex")?)?.try_into().map_err(|_| "proofs.imageHex")?;
        inner(&base64_decode(text("receiptBase64")?).ok_or("proofs.receiptBase64")?, &unhex(text("journalHex")?)?, &image).map_err(|e| format!("INNER_PROOF: {e}"))
    })
    .collect()
}

fn inner(receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> Result<Receipt, String> {
    let receipt: Receipt = bincode::deserialize(receipt).map_err(|e| e.to_string())?;
    verify_receipt(&receipt, Digest::from(*image), journal)?;
    Ok(receipt)
}

fn env_for(input: &[u8], po2: Option<u32>, proofs: &[Receipt]) -> Result<ExecutorEnv<'static>, String> {
    let mut builder = ExecutorEnv::builder();
    for proof in proofs {
        builder.add_assumption(proof.clone());
    }
    builder.write_slice(&framed(input));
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
    receipt.verify_with_context(&profile::context(), image).map_err(|e| format!("RECEIPT_INVALID: {e}"))
}

/// The segment size for a sealed run: the largest up to `po2` that cuts it into several, so that its proof ends in a join.
fn sealed_po2(input: &[u8], target: &Target, po2: u32, public_program: bool, proofs: &[Receipt]) -> Result<u32, String> {
    if target.jet.is_some() && !public_program {
        return Err("SEALED_JET: a jet's image names its program. Prove a sealed run on the reference image, or say --public-program if its checker is to know the program and its limits".into());
    }
    let cycles = default_executor().execute(env_for(input, Some(po2), proofs)?, &target.elf).map_err(|e| format!("EXECUTE: {e}"))?;
    if cycles.segments.len() > 1 {
        return Ok(po2);
    }
    (15..cycles.segments[0].po2.min(po2)).rev().next().ok_or_else(|| "SEALED_TOO_SHORT: the run fits the smallest segment".into())
}

/// The native reference run of the same request: the output to disclose, and a cross-check
/// that the zkVM committed exactly the journal the reference engine computes natively.
fn native_reference(request: &str, journal: &[u8]) -> Result<chronolog_wasi_proof_core::Finished, String> {
    let (mut inv, module) = read_request(request)?;
    inv.proven = Some(|receipt, journal, image| inner(receipt, journal, image).is_ok());
    let native = chronolog_wasi_proof_core::reference::run(inv, &module)?;
    if native.journal != journal {
        return Err(format!(
            "ENGINE_DIVERGENCE: the zkVM journal differs from the native reference\n zkvm:   {}\n native: {}",
            hex(journal),
            hex(&native.journal)
        ));
    }
    Ok(native)
}

pub fn command(cmd: &str, args: &[String]) -> Result<(), String> {
    match cmd {
        "image" => {
            let words: Vec<String> = WASI_REFERENCE_ID.iter().map(u32::to_string).collect();
            println!("pub const IMAGE_ID: [u32; 8] = [{}];", words.join(", "));
            println!("// {}", Digest::from(WASI_REFERENCE_ID));
            Ok(())
        }
        "translator" => {
            let (pin, _) = jet::translator_pin(&jet::Toolchain::locate())?;
            println!("{pin}");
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
            let session = default_executor().execute(env_for(&input, po2, &inner_proofs(&args[0])?)?, &target.elf).map_err(|e| format!("EXECUTE: {e}"))?;
            let ms = started.elapsed().as_millis();
            native_reference(&args[0], &session.journal.bytes)?;
            let journal = hex(&session.journal.bytes);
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
        "witness" if args.len() >= 2 => {
            let target = target(args)?;
            let out = Path::new(&args[1]);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            std::fs::write(out.join("guest.bin"), &target.elf).map_err(|e| e.to_string())?;
            std::fs::write(out.join("guest.input"), framed(&guest_input(&args[0], &target)?)).map_err(|e| e.to_string())?;
            println!("{}", target.image);
            Ok(())
        }
        "prove" if args.len() >= 2 => {
            let target = target(args)?;
            let input = guest_input(&args[0], &target)?;
            let out = Path::new(&args[1]);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let po2 = flag(args, "--po2").map(|p| p.parse().map_err(|_| "--po2")).transpose()?.unwrap_or(DEFAULT_PO2);
            let sealed = read_request(&args[0])?.0.salt != [0; 32];
            let proofs = inner_proofs(&args[0])?;
            let po2 = if sealed { sealed_po2(&input, &target, po2, args.iter().any(|a| a == "--public-program"), &proofs)? } else { po2 };
            let (made, stats) = match flag(args, "--receipt") {
                Some(path) => (bincode::deserialize::<Receipt>(&std::fs::read(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| e.to_string())?, None),
                None => {
                    let started = Instant::now();
                    let info = default_prover().prove_with_opts(env_for(&input, Some(po2), &proofs)?, &target.elf, &ProverOpts::succinct()).map_err(|e| format!("PROVE: {e}"))?;
                    (info.receipt, Some((info.stats, started.elapsed().as_millis())))
                }
            };
            let journal = made.journal.bytes.clone();
            verify_receipt(&made, target.image, &journal)?;
            if sealed && !matches!(&made.inner, InnerReceipt::Succinct(s) if s.control_id.to_string() == if proofs.is_empty() { JOIN } else { RESOLVE }) {
                return Err("SEALED_LAST_STEP: the receipt doesn't end as that of every sealed run does, and would say how long the run was".into());
            }
            let receipt = bincode::serialize(&made).map_err(|e| e.to_string())?;
            std::fs::write(out.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
            std::fs::write(out.join("journal.bin"), &journal).map_err(|e| e.to_string())?;
            let native = native_reference(&args[0], &journal)?;
            // The disclosed output and read set; `tools/wasi-process-proof.ts certify <dir>` puts
            // the blobs and builds the certificate (receiptRef/journalRef, as page observations).
            std::fs::write(out.join("output.json"), native.output()).map_err(|e| e.to_string())?;
            std::fs::write(out.join("reads.json"), native.reads()).map_err(|e| e.to_string())?;
            let mut proof = serde_json::json!({
                "profile": "risc0-wasi/v1",
                "engine": if target.jet.is_some() { "jet" } else { "reference" },
                "image": target.image.to_string(),
            });
            if let Some(jet) = &target.jet {
                proof["jet"] = serde_json::json!({
                    "format": jet["format"], "modules": jet["modules"], "maxMemoryBytes": jet["maxMemoryBytes"],
                    "translator": jet["translator"], "imageId": jet["imageId"],
                });
            }
            std::fs::write(out.join("proof.json"), serde_json::to_string(&proof).unwrap() + "\n").map_err(|e| e.to_string())?;
            let mut document = serde_json::json!({
                "engine": if target.jet.is_some() { "jet" } else { "reference" },
                "imageId": target.image.to_string(),
                "receiptBytes": receipt.len(),
            });
            if let Some((stats, prove_ms)) = stats {
                document["segments"] = stats.segments.into();
                document["userCycles"] = stats.user_cycles.into();
                document["totalCycles"] = stats.total_cycles.into();
                document["pagingCycles"] = stats.paging_cycles.into();
                document["segmentPo2"] = po2.into();
                document["proveMs"] = (prove_ms as u64).into();
            }
            let stats = document;
            std::fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats).unwrap() + "\n").map_err(|e| e.to_string())?;
            println!("{stats}");
            Ok(())
        }
        "other-guest" if args.len() == 2 => {
            let journal = std::fs::read(&args[0]).map_err(|e| format!("{}: {e}", args[0]))?;
            let out = Path::new(&args[1]);
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let out_abs = std::fs::canonicalize(out).map_err(|e| e.to_string())?;
            let tmp = out_abs.join(".other-guest-build");
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(tmp.join("src")).map_err(|e| e.to_string())?;
            std::fs::write(
                tmp.join("Cargo.toml"),
                "[package]\nname = \"other-guest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n[[bin]]\nname = \"other-guest\"\npath = \"src/main.rs\"\n[dependencies]\nrisc0-zkvm = { version = \"=3.1.0\", default-features = false, features = [\"std\"] }\n[profile.release]\nlto = true\nopt-level = 3\ncodegen-units = 1\n",
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(
                tmp.join("src/main.rs"),
                "use std::io::Read;\nfn main() {\n  let mut buf = Vec::new();\n  std::io::stdin().read_to_end(&mut buf).unwrap();\n  let n = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;\n  risc0_zkvm::guest::env::commit_slice(&buf[4..4 + n]);\n}\n",
            )
            .map_err(|e| e.to_string())?;
            let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/jet-guest");
            let mut cmd = risc0_build::cargo_command("build", &[]);
            cmd.current_dir(&tmp)
                .args(["--release", "--manifest-path"])
                .arg(tmp.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target)
                .args(["-j", "4"]);
            let status = cmd.status().map_err(|e| format!("cargo: {e}"))?;
            if !status.success() {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err("OTHER_GUEST_BUILD_FAILED".into());
            }
            let user_elf = std::fs::read(target.join("riscv32im-risc0-zkvm-elf/release/other-guest")).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_dir_all(&tmp);
            let elf = risc0_binfmt::ProgramBinary::new(&user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
            let image = risc0_binfmt::compute_image_id(&elf).map_err(|e| e.to_string())?;
            let info = default_prover()
                .prove_with_opts(env_for(&journal, Some(18), &[])?, &elf, &ProverOpts::succinct())
                .map_err(|e| format!("PROVE: {e}"))?;
            verify_receipt(&info.receipt, image, &journal)?;
            let receipt = bincode::serialize(&info.receipt).map_err(|e| e.to_string())?;
            std::fs::write(out.join("receipt.bin"), &receipt).map_err(|e| e.to_string())?;
            let proof = serde_json::json!({
                "engine": "reference",
                "image": image.to_string(),
                "profile": "risc0-wasi/v1",
            });
            std::fs::write(out.join("proof.json"), serde_json::to_string(&proof).unwrap() + "\n").map_err(|e| e.to_string())?;
            println!("other-guest ok image={image} bytes={}", receipt.len());
            Ok(())
        }
        "verify" if args.len() >= 2 => {
            let target = target(&args[2..])?;
            let receipt: Receipt = bincode::deserialize(&std::fs::read(&args[0]).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let journal = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
            verify_receipt(&receipt, target.image, &journal)?;
            println!("ok {}", hex(&journal));
            Ok(())
        }
        _ => Err(format!("unknown or malformed command: {cmd}")),
    }
}
