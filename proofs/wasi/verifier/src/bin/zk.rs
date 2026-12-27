//! `zk`: the Chronolog OS process-proof command (wasm32-wasip1).
//!
//! ```text
//! zk verify <bundle.json|-> [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--salt <hex>] [--print] [--portable]
//! zk verify <bundle.json|-> --purpose <hex> [--jet-image <hex>] [--print | --json]     a sealed proof: what it is for, and the fields it opens
//! zk image                                                 print the pinned RISC Zero reference image id
//! zk sp1-image                                             print the pinned SP1 reference, aggregator & compiler VKs
//! zk prove ...                                             refused: proving is owner-run, native
//! ```
//!
//! `verify` supports:
//! - `chronolog-wasi-process-proof/v2` (`risc0-wasi/v1` reference/jet and `sp1-rv64-wasi/v1` reference/aot)
//! - `chronolog-wasi-process-sealed-proof/v1` (`risc0-wasi/v1` reference): the run stays hidden but for what is opened
//! - `chronolog-wasi-process-batch-proof/v1` (`sp1-rv64-wasi/v1` recursive N-to-1 batch proofs)
//! - `chronolog-wasi-sp1-compile-proof/v1` (`sp1-rv64-wasi/v1` proof-carrying Mode B compilation proofs)
//! - `chronolog-wasi-process-chain-proof/v1` (`sp1-rv64-wasi/v1` recursive multi-quantum chain proofs)
//!
//! Every blob is checked against its blob DAG reference, disclosed output and read sets against
//! the journal's digests, and receipts against the runtime's pinned verifier (`chronolog_proc.zk_verify`).
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::ExitCode;

/// Pinned universal SP1 Hypercube v6.10.0 reference guest VK (`wasi-sp1-ref`).
const SP1_REFERENCE_VK_HEX: &str = "a53b70689886d060ec26845c1b1d3d78c13f9815e243ba012595150aec765f76";
/// Pinned SP1 Hypercube v6.10.0 recursive batch & multi-quantum chain aggregator VK (`wasi-sp1-aggregator`).
const SP1_AGGREGATOR_VK_HEX: &str = "2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a";
/// Pinned SP1 Hypercube v6.10.0 proof-carrying Mode B compiler VK (`wasi-sp1-compiler`).
const SP1_COMPILER_VK_HEX: &str = "5d92bd0809358a2a6438fa0f1c512f04d4bf3d4099ade31a1994625cd2eefe1f";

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

fn hex_bytes32(h: &str) -> Option<[u8; 32]> {
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn sha256_hex(payload: &[u8]) -> String {
    Sha256::digest(payload).iter().map(|b| format!("{b:02x}")).collect()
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

/// Verify a RISC Zero receipt with `chronolog_proc.zk_verify`, or `--portable` in-module.
fn check_risc0_receipt(receipt: &[u8], journal: &[u8], image: Option<[u32; 8]>, portable: bool) -> bool {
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

/// Verify an SP1 `CGZ1` receipt via `chronolog_proc.zk_verify`.
fn check_sp1_receipt(receipt: &[u8], journal: &[u8], vk: &[u8; 32]) -> Result<bool, &'static str> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok(unsafe { zk_verify(receipt.as_ptr(), receipt.len() as u32, journal.as_ptr(), journal.len() as u32, vk.as_ptr()) } == 1)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (receipt, journal, vk);
        Err("SP1 receipt verification requires the wasm32 runtime chronolog_proc.zk_verify import")
    }
}

fn check_blob(bundle: &serde_json::Value, field: &serde_json::Value) -> Result<Option<Vec<u8>>, String> {
    let Some(r) = field.as_str() else { return Ok(None) };
    let data = bundle["blobs"][r].as_str().and_then(b64).ok_or_else(|| format!("the bundle lacks {r}"))?;
    let actual = chronolog_wasi_proof_core::cas::cas_ref(&chronolog_wasi_proof_core::cas::blob_dag_hash(&data));
    if actual != r {
        return Err(format!("{r} does not match its bytes ({actual})"));
    }
    Ok(Some(data))
}

fn check_disclosed(statement: &serde_json::Value, output: Option<&[u8]>, reads: Option<&[u8]>, salt_flag: Option<String>) -> Result<(), String> {
    if let Some(output) = output {
        if statement["outputs"].as_str() != Some(domain_hex("chronolog-wasi-outputs/v1", output).as_str()) {
            return Err("disclosed output does not match the proven outputs digest".into());
        }
    }
    if let Some(reads) = reads {
        let salt: Vec<u8> = match salt_flag {
            Some(h) if h.len() == 64 => (0..32).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect(),
            Some(_) => return Err("--salt takes 32 bytes of hex".into()),
            None => vec![0u8; 32],
        };
        if statement["reads"].as_str() != Some(domain_hex("chronolog-wasi-reads/v1", &[salt, reads.to_vec()].concat()).as_str()) {
            return Err("disclosed read set does not match the proven reads digest (wrong --salt?)".into());
        }
    }
    Ok(())
}

/// The value of a commitment's opening (`statement::seal` of the proof core), or `None` when it is not what was committed.
fn opened(sealed: &serde_json::Value, opening: &serde_json::Value) -> Option<(String, Vec<u8>)> {
    let field = opening["field"].as_str()?;
    let (key, value) = (hex_bytes32(opening["key"].as_str()?)?, b64(opening["valueBase64"].as_str()?)?);
    let digest = domain_hex("chronolog-wasi-seal/v1", &[key.as_slice(), &value].concat());
    (sealed[field].as_str()? == digest).then(|| (field.to_string(), value))
}

fn opens_jet(jet: &serde_json::Value, shown: &[(String, Vec<u8>)]) -> bool {
    let value = |field: &str| shown.iter().find(|(f, _)| f == field).and_then(|(_, v)| serde_json::from_slice::<serde_json::Value>(v).ok());
    let (Some(module), Some(limits)) = (value("module"), value("limits")) else { return false };
    jet["modules"].as_array().is_some_and(|m| m.contains(&module)) && limits["maxMemoryBytes"].is_u64() && jet["maxMemoryBytes"] == limits["maxMemoryBytes"]
}

fn verify_sealed(bundle: &serde_json::Value, args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let cert = &bundle["certificate"];
    if cert["profile"] != "risc0-wasi/v1" {
        return fail("only RISC Zero proofs of sealed runs are accepted: the other proofs do not hide");
    }
    let (receipt, journal) = match (check_blob(bundle, &cert["receiptRef"]), check_blob(bundle, &cert["journalRef"])) {
        (Ok(Some(r)), Ok(Some(j))) => (r, j),
        (Err(e), _) | (_, Err(e)) => return fail(&e),
        _ => return fail("the certificate names no receipt or journal"),
    };
    let Ok(journal_text) = std::str::from_utf8(&journal) else { return fail("journal is not UTF-8") };
    let statement: serde_json::Value = serde_json::from_str(journal_text).unwrap_or_default();
    if statement["format"] != "chronolog-wasi-process-sealed/v1" {
        return fail("the journal is not a sealed one");
    }
    let Some(purpose) = flag("--purpose") else {
        return fail(&format!("pass --purpose with what you take a proof for; this one says {}", statement["purpose"].as_str().unwrap_or("?")));
    };
    if statement["purpose"].as_str() != Some(purpose.as_str()) {
        return fail("the proof is for something else (--purpose)");
    }
    let mut shown: Vec<(String, Vec<u8>)> = Vec::new();
    for opening in cert["openings"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        match opened(&statement["sealed"], opening) {
            Some((field, value)) if shown.iter().all(|(f, _)| *f != field) => shown.push((field, value)),
            _ => return fail(&format!("the opening of {} is not what the proof commits", opening["field"])),
        }
    }
    // A jet's image names its program and the program's memory, so the run has to open both, and they have to be the jet's
    let image = match (&cert["jet"], flag("--jet-image")) {
        (serde_json::Value::Null, None) => None,
        (serde_json::Value::Null, Some(_)) => return fail("the proof is by the reference image (--jet-image)"),
        (jet, None) => return fail(&format!("jet proof: pass --jet-image {} once you trust its build record (rebuild the jet to check)", jet["imageId"].as_str().unwrap_or("?"))),
        (jet, Some(h)) => match chronolog_wasi_verifier::image_from_hex(&h) {
            Some(words) if jet["imageId"].as_str() == Some(h.as_str()) && opens_jet(jet, &shown) => Some(words),
            _ => return fail("the jet build record does not name the program, memory limit and image that this proof opens"),
        },
    };
    if !check_risc0_receipt(&receipt, &journal, image, args.iter().any(|a| a == "--portable")) {
        return fail("receipt does not verify");
    }
    // One line for a program: which run it is, and each field that is opened, as the text that was committed
    if args.iter().any(|a| a == "--json") {
        let mut fields = serde_json::Map::new();
        for (field, value) in shown {
            let Ok(text) = String::from_utf8(value) else { return fail(&format!("{field} is not UTF-8")) };
            fields.insert(field, text.into());
        }
        println!("{}", serde_json::json!({ "journal": sha256_hex(&journal), "purpose": purpose, "opened": fields }));
        return ExitCode::SUCCESS;
    }
    println!("verified {journal_text}");
    for (field, value) in &shown {
        println!("opened {field} {}", serde_json::Value::from(String::from_utf8_lossy(value).into_owned()));
    }
    if args.iter().any(|a| a == "--print") {
        match shown.iter().find(|(f, _)| f == "stdout") {
            Some((_, text)) => print!("{}", String::from_utf8_lossy(text)),
            None => return fail("the certificate doesn't open stdout"),
        }
    }
    ExitCode::SUCCESS
}

fn verify_batch(bundle: &serde_json::Value, args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let cert = &bundle["certificate"];
    if cert["profile"] != "sp1-rv64-wasi/v1" {
        return fail("batch proof must use profile sp1-rv64-wasi/v1");
    }
    let expected_agg_vk = flag("--aggregator-vk").unwrap_or_else(|| SP1_AGGREGATOR_VK_HEX.to_string());
    if cert["aggregatorVk"].as_str() != Some(expected_agg_vk.as_str()) {
        return fail("batch proof aggregatorVk does not match the trusted aggregator VK");
    }
    let Some(agg_vk) = hex_bytes32(&expected_agg_vk) else {
        return fail("invalid --aggregator-vk hex");
    };
    let (receipt, batch_journal) = match (check_blob(bundle, &cert["receiptRef"]), check_blob(bundle, &cert["batchJournalRef"])) {
        (Ok(Some(r)), Ok(Some(j))) => (r, j),
        (Err(e), _) | (_, Err(e)) => return fail(&e),
        _ => return fail("batch certificate lacks receiptRef or batchJournalRef"),
    };
    let Ok(batch_text) = std::str::from_utf8(&batch_journal) else { return fail("batch journal is not UTF-8") };
    let Ok(batch_stmt) = serde_json::from_str::<serde_json::Value>(batch_text) else { return fail("batch journal is not JSON") };
    if batch_stmt["format"] != "chronolog-wasi-process-batch/v1" {
        return fail("batch journal format is not chronolog-wasi-process-batch/v1");
    }
    let Some(runs) = batch_stmt["runs"].as_array() else { return fail("batch journal lacks runs") };
    let Some(entries) = cert["entries"].as_array() else { return fail("batch certificate lacks entries") };
    if runs.is_empty() || runs.len() != entries.len() {
        return fail("batch certificate entries count does not match batch journal runs");
    }
    for (i, (run, entry)) in runs.iter().zip(entries.iter()).enumerate() {
        let j = match check_blob(bundle, &entry["journalRef"]) {
            Ok(Some(b)) => b,
            Ok(None) => return fail(&format!("batch entry {i} lacks journalRef")),
            Err(e) => return fail(&e),
        };
        if run["journalSha256"].as_str() != Some(sha256_hex(&j).as_str()) || run["vk"].as_str() != entry["image"].as_str() {
            return fail(&format!("batch entry {i} does not match the proven batch journal"));
        }
        let Ok(jt) = std::str::from_utf8(&j) else { return fail("entry journal is not UTF-8") };
        let stmt: serde_json::Value = serde_json::from_str(jt).unwrap_or_default();
        let out = match check_blob(bundle, &entry["outputRef"]) {
            Ok(o) => o,
            Err(e) => return fail(&e),
        };
        let reads = match check_blob(bundle, &entry["readsRef"]) {
            Ok(d) => d,
            Err(e) => return fail(&e),
        };
        if let Err(e) = check_disclosed(&stmt, out.as_deref(), reads.as_deref(), flag("--salt")) {
            return fail(&e);
        }
    }
    match check_sp1_receipt(&receipt, &batch_journal, &agg_vk) {
        Ok(true) => {
            println!("verified batch ({} runs) {batch_text}", runs.len());
            ExitCode::SUCCESS
        }
        Ok(false) => fail("batch receipt does not verify"),
        Err(e) => fail(e),
    }
}

fn verify_compile(bundle: &serde_json::Value, args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let cert = &bundle["certificate"];
    if cert["profile"] != "sp1-rv64-wasi/v1" {
        return fail("compile proof must use profile sp1-rv64-wasi/v1");
    }
    let expected_vk = flag("--compiler-vk").unwrap_or_else(|| SP1_COMPILER_VK_HEX.to_string());
    let Some(vk) = hex_bytes32(&expected_vk) else {
        return fail("invalid --compiler-vk hex");
    };
    if cert["compilerVk"].as_str() != Some(expected_vk.as_str()) {
        return fail("compile proof compilerVk does not match the trusted compiler VK");
    }
    let (receipt, journal) = match (check_blob(bundle, &cert["receiptRef"]), check_blob(bundle, &cert["journalRef"])) {
        (Ok(Some(r)), Ok(Some(j))) => (r, j),
        (Err(e), _) | (_, Err(e)) => return fail(&e),
        _ => return fail("compile certificate lacks receiptRef or journalRef"),
    };
    let Ok(journal_text) = std::str::from_utf8(&journal) else { return fail("compile journal is not UTF-8") };
    let Ok(stmt) = serde_json::from_str::<serde_json::Value>(journal_text) else { return fail("compile journal is not JSON") };
    if stmt["format"] != "chronolog-wasi-sp1-compile/v1" {
        return fail("compile journal format is not chronolog-wasi-sp1-compile/v1");
    }
    match check_sp1_receipt(&receipt, &journal, &vk) {
        Ok(true) => {
            println!("verified compile {journal_text}");
            ExitCode::SUCCESS
        }
        Ok(false) => fail("compile receipt does not verify"),
        Err(e) => fail(e),
    }
}

fn verify_chain(bundle: &serde_json::Value, args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let cert = &bundle["certificate"];
    if cert["profile"] != "sp1-rv64-wasi/v1" {
        return fail("chain proof must use profile sp1-rv64-wasi/v1");
    }
    let expected_agg_vk = flag("--aggregator-vk").unwrap_or_else(|| SP1_AGGREGATOR_VK_HEX.to_string());
    let Some(agg_vk) = hex_bytes32(&expected_agg_vk) else {
        return fail("invalid --aggregator-vk hex");
    };
    if cert["aggregatorVk"].as_str() != Some(expected_agg_vk.as_str()) {
        return fail("chain proof aggregatorVk does not match the trusted aggregator VK");
    }
    let (receipt, chain_journal) = match (check_blob(bundle, &cert["receiptRef"]), check_blob(bundle, &cert["chainJournalRef"])) {
        (Ok(Some(r)), Ok(Some(j))) => (r, j),
        (Err(e), _) | (_, Err(e)) => return fail(&e),
        _ => return fail("chain certificate lacks receiptRef or chainJournalRef"),
    };
    let Ok(chain_text) = std::str::from_utf8(&chain_journal) else { return fail("chain journal is not UTF-8") };
    let Ok(stmt) = serde_json::from_str::<serde_json::Value>(chain_text) else { return fail("chain journal is not JSON") };
    if stmt["format"] != "chronolog-wasi-process-chain/v1" {
        return fail("chain journal format is not chronolog-wasi-process-chain/v1");
    }
    let Some(steps_count) = stmt["stepsCount"].as_u64().filter(|&n| (1..=64).contains(&n)) else {
        return fail("chain journal lacks valid stepsCount");
    };
    let Some(step_vks) = stmt["stepVks"].as_array().filter(|v| v.len() == steps_count as usize) else {
        return fail("chain journal lacks valid stepVks");
    };
    if let Some(expected_step_vk) = flag("--step-vk") {
        if hex_bytes32(&expected_step_vk).is_none() {
            return fail("invalid --step-vk hex");
        }
        if !step_vks.iter().all(|v| v.as_str() == Some(expected_step_vk.as_str())) {
            return fail("chain proof stepVks does not match --step-vk");
        }
    }
    match check_sp1_receipt(&receipt, &chain_journal, &agg_vk) {
        Ok(true) => {
            println!("verified chain ({steps_count} steps) {chain_text}");
            ExitCode::SUCCESS
        }
        Ok(false) => fail("chain receipt does not verify"),
        Err(e) => fail(e),
    }
}

fn verify(args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let Some(path) = args.first().filter(|a| *a == "-" || !a.starts_with("--")) else {
        eprintln!("usage: zk verify <bundle.json|-> [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--salt <hex>] [--print] [--portable]");
        return ExitCode::from(2);
    };
    let mut bytes = Vec::new();
    let read = if path == "-" { std::io::stdin().read_to_end(&mut bytes).map(|_| ()) } else { std::fs::read(path).map(|b| bytes = b) };
    if read.is_err() {
        return fail(&format!("cannot read {path}"));
    }
    let Ok(bundle) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return fail("not JSON") };
    let cert = &bundle["certificate"];
    if cert["format"] == "chronolog-wasi-process-sealed-proof/v1" {
        return verify_sealed(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-process-batch-proof/v1" {
        return verify_batch(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-sp1-compile-proof/v1" {
        return verify_compile(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-process-chain-proof/v1" {
        return verify_chain(&bundle, args);
    }
    let profile = cert["proof"]["profile"].as_str().unwrap_or("");
    if cert["format"] != "chronolog-wasi-process-proof/v2" || (profile != "risc0-wasi/v1" && profile != "sp1-rv64-wasi/v1") {
        return fail("not a chronolog-wasi-process-proof/v2 bundle");
    }
    let (receipt, journal, output, reads) = match (
        check_blob(&bundle, &cert["proof"]["receiptRef"]),
        check_blob(&bundle, &cert["proof"]["journalRef"]),
        check_blob(&bundle, &cert["outputRef"]),
        check_blob(&bundle, &cert["readsRef"]),
    ) {
        (Ok(Some(r)), Ok(Some(j)), Ok(o), Ok(d)) => (r, j, o, d),
        (Err(e), ..) | (_, Err(e), ..) | (.., Err(e), _) | (.., Err(e)) => return fail(&e),
        _ => return fail("the certificate names no receipt or journal"),
    };
    let Ok(journal_text) = std::str::from_utf8(&journal) else { return fail("journal is not UTF-8") };
    let statement: serde_json::Value = serde_json::from_str(journal_text).unwrap_or_default();
    if let Err(e) = check_disclosed(&statement, output.as_deref(), reads.as_deref(), flag("--salt")) {
        return fail(&e);
    }

    if profile == "sp1-rv64-wasi/v1" {
        let vk = match (cert["proof"]["engine"].as_str(), flag("--vk").or_else(|| flag("--jet-image"))) {
            (Some("reference"), None) => {
                if cert["proof"]["image"].as_str() != Some(SP1_REFERENCE_VK_HEX) {
                    return fail("SP1 reference proof image does not match pinned SP1 reference VK");
                }
                hex_bytes32(SP1_REFERENCE_VK_HEX).unwrap()
            }
            (Some("aot"), Some(h)) => {
                let sp1 = &cert["proof"]["sp1"];
                let names_module = sp1["modules"].as_array().is_some_and(|m| m.contains(&statement["module"]));
                match hex_bytes32(&h) {
                    Some(vk) if names_module
                        && sp1["format"] == "chronolog-wasi-sp1-build/v1"
                        && sp1["vkHash"].as_str() == Some(h.as_str())
                        && sp1["maxMemoryBytes"] == statement["maxMemoryBytes"] => vk,
                    _ => return fail("the SP1 build record does not name this statement's module, memory limit and VK"),
                }
            }
            (Some("aot"), None) => return fail(&format!("SP1 Mode B proof: pass --vk {} once you trust its build record", cert["proof"]["image"].as_str().unwrap_or("?"))),
            _ => return fail("unknown SP1 engine"),
        };
        match check_sp1_receipt(&receipt, &journal, &vk) {
            Ok(true) => {}
            Ok(false) => return fail("SP1 receipt does not verify"),
            Err(e) => return fail(e),
        }
    } else {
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
        if !check_risc0_receipt(&receipt, &journal, image, args.iter().any(|a| a == "--portable")) {
            return fail("receipt does not verify");
        }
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
        Some("sp1-image") => {
            println!("reference {SP1_REFERENCE_VK_HEX}");
            println!("aggregator {SP1_AGGREGATOR_VK_HEX}");
            println!("compiler {SP1_COMPILER_VK_HEX}");
            ExitCode::SUCCESS
        }
        Some("prove") => {
            eprintln!("zk prove: proving runs the native prover on the owner's machine, never in a reducer, the shell or a browser.");
            eprintln!("Run `chronolog zk prove -- <command> [args...]` on the host, then `zk verify <bundle.json>` here.");
            ExitCode::from(69)
        }
        _ => {
            eprintln!("usage: zk verify <bundle.json|-> [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--purpose <hex>] [--salt <hex>] [--print] [--portable] | zk image | zk sp1-image | zk prove (host only)");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The opening of the TypeScript twin (`openWasiProcessFields`) for one value, and near misses of it.
    #[test]
    fn an_opening_is_what_was_committed_or_nothing() {
        let salt = [0x11u8; 32];
        let key = domain_hex("chronolog-wasi-seal-key/v1", &[salt.as_slice(), b"stdout"].concat());
        let sealed = serde_json::json!({ "stdout": chronolog_wasi_proof_core::cas::hex(&chronolog_wasi_proof_core::statement::seal(&salt, "stdout", b"yes")), "stderr": "00".repeat(32) });
        let (jet, limits) = (serde_json::json!({ "modules": ["cas:a"], "maxMemoryBytes": 65536 }), |n: u32| ("limits".to_string(), format!("{{\"maxMemoryBytes\":{n}}}").into_bytes()));
        let module = |name: &str| ("module".to_string(), format!("{name:?}").into_bytes());
        assert!(super::opens_jet(&jet, &[module("cas:a"), limits(65536)]));
        for hides in [vec![module("cas:a")], vec![limits(65536)], vec![module("cas:b"), limits(65536)], vec![module("cas:a"), limits(131072)]] {
            assert!(!super::opens_jet(&jet, &hides));
        }
        let open = |field: &str, key: &str, value: &str| opened(&sealed, &serde_json::json!({ "field": field, "key": key, "valueBase64": value }));
        assert_eq!(open("stdout", &key, "eWVz"), Some(("stdout".into(), b"yes".to_vec())));
        assert_eq!(open("stdout", &key, "bm8="), None);
        assert_eq!(open("stderr", &key, "eWVz"), None);
        assert_eq!(open("stdout", &"00".repeat(32), "eWVz"), None);
        assert_eq!(open("nothing", &key, "eWVz"), None);
    }
}
