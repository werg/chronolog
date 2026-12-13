//! `zk`: the Chronolog OS process-proof command (wasm32-wasip1).
//!
//! ```text
//! zk verify <bundle.json|-> [--jet-image <hex>] [--salt <hex>] [--print] [--portable]
//! zk image                                                 print the pinned reference image id
//! zk prove ...                                             refused: proving is owner-run, native
//! ```
//!
//! `verify` takes a bundle `{ certificate, blobs }` (`chronolog-wasi-process-proof/v2`, each blob
//! by its reference, base64): it checks every blob against its blob DAG reference, the disclosed
//! output and read set against the journal's digests, then the succinct receipt under the pinned
//! recursion root against the pinned reference image (or a jet image the caller names after
//! checking its build record). The receipt check runs on the runtime's native pinned verifier
//! (`chronolog_proc.zk_verify`, a fixed fuel charge); `--portable` runs the verifier compiled
//! into this module instead (about 522 M fuel: above the default budget).
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::ExitCode;

fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn domain_hex(domain: &str, payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain.as_bytes());
    h.update([0u8]);
    h.update(payload);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("zk: {msg}");
    ExitCode::FAILURE
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    /// The runtime's native pinned verifier (fixed fuel charge): 1 valid, 0 invalid, < 0 error.
    fn zk_verify(receipt: *const u8, receipt_len: u32, journal: *const u8, journal_len: u32, image: *const u8) -> i32;
}

/// Verify with the runtime's pinned verifier (`chronolog_proc.zk_verify`), or in this module.
fn check_receipt(receipt: &[u8], journal: &[u8], image: Option<[u32; 8]>, portable: bool) -> bool {
    #[cfg(target_arch = "wasm32")]
    if !portable {
        let bytes: Option<Vec<u8>> = image.map(|w| w.iter().flat_map(|x| x.to_le_bytes()).collect());
        let ptr = bytes.as_ref().map_or(std::ptr::null(), |b| b.as_ptr());
        return unsafe { zk_verify(receipt.as_ptr(), receipt.len() as u32, journal.as_ptr(), journal.len() as u32, ptr) } == 1;
    }
    let _ = portable;
    match image {
        None => chronolog_wasi_verifier::verify(receipt, journal),
        Some(words) => chronolog_wasi_verifier::verify_image(receipt, journal, words),
    }
}

fn verify(args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let Some(path) = args.first().filter(|a| *a == "-" || !a.starts_with("--")) else {
        eprintln!("usage: zk verify <bundle.json|-> [--jet-image <hex>] [--salt <hex>] [--print] [--portable]");
        return ExitCode::from(2);
    };
    let mut bytes = Vec::new();
    let read = if path == "-" { std::io::stdin().read_to_end(&mut bytes).map(|_| ()) } else { std::fs::read(path).map(|b| bytes = b) };
    if read.is_err() {
        return fail(&format!("cannot read {path}"));
    }
    let Ok(bundle) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return fail("not JSON") };
    let cert = &bundle["certificate"];
    if cert["format"] != "chronolog-wasi-process-proof/v2" || cert["proof"]["profile"] != "risc0-wasi/v1" {
        return fail("not a chronolog-wasi-process-proof/v2 bundle");
    }
    // Each blob the certificate names must hash (as a blob DAG) to its reference.
    let blob = |field: &serde_json::Value| -> Result<Option<Vec<u8>>, String> {
        let Some(r) = field.as_str() else { return Ok(None) };
        let data = bundle["blobs"][r].as_str().and_then(b64).ok_or_else(|| format!("the bundle lacks {r}"))?;
        let actual = chronolog_wasi_proof_core::cas::cas_ref(&chronolog_wasi_proof_core::cas::blob_dag_hash(&data));
        if actual != r {
            return Err(format!("{r} does not match its bytes ({actual})"));
        }
        Ok(Some(data))
    };
    let (receipt, journal, output, reads) = match (blob(&cert["proof"]["receiptRef"]), blob(&cert["proof"]["journalRef"]), blob(&cert["outputRef"]), blob(&cert["readsRef"])) {
        (Ok(Some(r)), Ok(Some(j)), Ok(o), Ok(d)) => (r, j, o, d),
        (Err(e), ..) | (_, Err(e), ..) | (.., Err(e), _) | (.., Err(e)) => return fail(&e),
        _ => return fail("the certificate names no receipt or journal"),
    };
    let Ok(journal_text) = std::str::from_utf8(&journal) else { return fail("journal is not UTF-8") };
    let statement: serde_json::Value = serde_json::from_str(journal_text).unwrap_or_default();
    // The certificate's `image` is the producer's claim. Only the pinned reference image, or a
    // jet image the user names (after checking its build record), is trusted.
    let image = match (cert["proof"]["engine"].as_str(), flag("--jet-image")) {
        (Some("reference"), None) => None,
        (Some("jet"), Some(h)) => {
            let jet = &cert["proof"]["jet"];
            let names_module = jet["modules"].as_array().is_some_and(|m| m.contains(&statement["module"]));
            match chronolog_wasi_verifier::image_from_hex(&h) {
                Some(words) if names_module && jet["imageId"].as_str() == Some(h.as_str()) && jet["maxMemoryBytes"] == statement["maxMemoryBytes"] => Some(words),
                _ => return fail("the jet build record does not name this statement's module, memory limit and image"),
            }
        }
        (Some("jet"), None) => return fail(&format!("jet proof: pass --jet-image {} once you trust its build record (rebuild the jet to check)", cert["proof"]["image"].as_str().unwrap_or("?"))),
        _ => return fail("unknown engine"),
    };
    if let Some(output) = &output {
        if statement["outputs"].as_str() != Some(domain_hex("chronolog-wasi-outputs/v1", output).as_str()) {
            return fail("disclosed output does not match the proven outputs digest");
        }
    }
    if let Some(reads) = &reads {
        let salt = match flag("--salt") {
            Some(h) if h.len() == 64 => (0..32).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect(),
            Some(_) => return fail("--salt takes 32 bytes of hex"),
            None => vec![0u8; 32],
        };
        if statement["reads"].as_str() != Some(domain_hex("chronolog-wasi-reads/v1", &[salt, reads.clone()].concat()).as_str()) {
            return fail("disclosed read set does not match the proven reads digest (wrong --salt?)");
        }
    }
    if !check_receipt(&receipt, &journal, image, args.iter().any(|a| a == "--portable")) {
        return fail("receipt does not verify");
    }
    println!("verified {journal_text}");
    if args.iter().any(|a| a == "--print") {
        match output.as_deref().and_then(|o| serde_json::from_slice::<serde_json::Value>(o).ok()) {
            Some(out) => {
                print!("{}", out["stdout"].as_str().unwrap_or(""));
                eprint!("{}", out["stderr"].as_str().unwrap_or(""));
            }
            None => return fail("the certificate discloses no output"),
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("verify") => verify(&args[1..]),
        Some("image") => {
            let bytes: Vec<u8> = chronolog_wasi_verifier::IMAGE_ID.iter().flat_map(|w| w.to_le_bytes()).collect();
            println!("{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
            ExitCode::SUCCESS
        }
        Some("prove") => {
            eprintln!("zk prove: proving runs the native RISC Zero prover on the owner's machine, never in a reducer, the shell or a browser.");
            eprintln!("Run `chronolog zk prove -- <command> [args...]` on the host, then `zk verify <bundle.json>` here.");
            ExitCode::from(69)
        }
        _ => {
            eprintln!("usage: zk verify <bundle.json|-> [--jet-image <hex>] [--salt <hex>] [--print] [--portable] | zk image | zk prove (host only)");
            ExitCode::from(2)
        }
    }
}
