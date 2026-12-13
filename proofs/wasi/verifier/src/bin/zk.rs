//! `zk`: the Chronolog OS process-proof command (wasm32-wasip1).
//!
//! ```text
//! zk verify <proof.json|-> [--jet-image <hex>] [--print]   check a process proof
//! zk image                                                 print the pinned reference image id
//! zk prove ...                                             refused: proving is owner-run, native
//! ```
//!
//! `verify` runs anywhere a WASI command runs (the shell, reducers, browsers): it checks the
//! succinct receipt under the pinned recursion root against the pinned reference image (or a jet
//! image the caller names after checking its build record), checks that the disclosed output is
//! the one the journal digests, prints the statement and, with `--print`, the proven stdout.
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

fn verify(args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let Some(path) = args.first().filter(|a| *a == "-" || !a.starts_with("--")) else {
        eprintln!("usage: zk verify <proof.json|-> [--jet-image <hex>] [--print]");
        return ExitCode::from(2);
    };
    let mut bytes = Vec::new();
    let read = if path == "-" { std::io::stdin().read_to_end(&mut bytes).map(|_| ()) } else { std::fs::read(path).map(|b| bytes = b) };
    if read.is_err() {
        return fail(&format!("cannot read {path}"));
    }
    let Ok(cert) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return fail("not JSON") };
    if cert["format"] != "chronolog-wasi-process-proof/v1" || cert["proof"]["profile"] != "risc0-wasi/v1" {
        return fail("not a chronolog-wasi-process-proof/v1 certificate");
    }
    let (Some(journal), Some(receipt)) = (cert["journal"].as_str(), cert["proof"]["receipt"].as_str().and_then(b64)) else {
        return fail("malformed certificate");
    };
    let statement: serde_json::Value = serde_json::from_str(journal).unwrap_or_default();
    // The certificate's `image` is the producer's claim. Only the pinned reference image, or a
    // jet image the user names (after checking its build record), is trusted.
    let ok = match (cert["proof"]["engine"].as_str(), flag("--jet-image")) {
        (Some("reference"), None) => chronolog_wasi_verifier::verify(&receipt, journal.as_bytes()),
        (Some("jet"), Some(hex)) => {
            let jet = &cert["proof"]["jet"];
            jet["module"] == statement["module"]
                && jet["metered"] == statement["metered"]
                && jet["imageId"].as_str() == Some(hex.as_str())
                && chronolog_wasi_verifier::image_from_hex(&hex).is_some_and(|w| chronolog_wasi_verifier::verify_image(&receipt, journal.as_bytes(), w))
        }
        (Some("jet"), None) => return fail(&format!("jet proof: pass --jet-image {} once you trust its build record (rebuild the jet to check)", cert["proof"]["image"].as_str().unwrap_or("?"))),
        _ => false,
    };
    if !ok {
        return fail("receipt does not verify");
    }
    let output = cert["outputJson"].as_str();
    if let Some(output) = output {
        if statement["outputs"].as_str() != Some(domain_hex("chronolog-wasi-outputs/v1", output.as_bytes()).as_str()) {
            return fail("disclosed output does not match the proven outputs digest");
        }
    }
    println!("verified {journal}");
    if args.iter().any(|a| a == "--print") {
        match output.and_then(|o| serde_json::from_str::<serde_json::Value>(o).ok()) {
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
            eprintln!("Run `chronolog zk prove -- <command> [args...]` on the host, then `zk verify <proof.json>` here.");
            ExitCode::from(69)
        }
        _ => {
            eprintln!("usage: zk verify <proof.json|-> [--jet-image <hex>] [--print] | zk image | zk prove (host only)");
            ExitCode::from(2)
        }
    }
}
