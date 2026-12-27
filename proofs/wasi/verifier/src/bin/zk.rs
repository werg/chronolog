//! `zk`: the Chronolog OS process-proof command (wasm32-wasip1).
//!
//! ```text
//! zk verify <bundle.json|-> [--place <hex>] [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--print | --json] [--portable]
//! zk image                                                 print the pinned RISC Zero reference image id
//! zk sp1-image                                             print the pinned SP1 reference, aggregator, compiler & quantum VKs
//! zk prove ...                                             refused: proving is owner-run, native
//! ```
//!
//! `verify` supports:
//! - `chronolog-wasi-process-proof/v3` (`risc0-wasi/v1` reference/jet and `sp1-rv64-wasi/v1` reference/aot), of a run that is hidden or not
//! - `chronolog-wasi-process-batch-proof/v2` (`sp1-rv64-wasi/v1` recursive N-to-1 batch proofs)
//! - `chronolog-wasi-sp1-compile-proof/v1` (`sp1-rv64-wasi/v1` proof-carrying Mode B compilation proofs)
//! - `chronolog-wasi-process-chain-proof/v1` (`sp1-rv64-wasi/v1` recursive multi-quantum chain proofs)
//!
//! Every blob is checked against its blob DAG reference, the fields that a run opens against its name (docs/RUN_STATEMENT.md), and receipts against the runtime's pinned
//! verifier (`chronolog_proc.zk_verify`). `--place`: what you take a proof for, in the bytes of that field. Without it only a run that is for nothing in particular passes.
use chronolog_run_statement::{journal, Digest as Hash, Field, OpenRun, FIELDS};
use chronolog_wasi_proof_core::{json::Json, view::{program_ref, view}};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::ExitCode;

/// Pinned universal SP1 Hypercube v6.10.0 reference guest VK (`wasi-sp1-ref`).
const SP1_REFERENCE_VK_HEX: &str = "ed506d2631269116c023360b08992b526e3a5e180b729364c7913d6014022201";
/// Pinned SP1 Hypercube v6.10.0 recursive batch & multi-quantum chain aggregator VK (`wasi-sp1-aggregator`).
const SP1_AGGREGATOR_VK_HEX: &str = "a73949293e7372564fa0f7787b870a3003eb937e0d9eb0629f984331f8495e3a";
/// Pinned SP1 Hypercube v6.10.0 proof-carrying Mode B compiler VK (`wasi-sp1-compiler`).
const SP1_COMPILER_VK_HEX: &str = "7565137416526d5adc2f6d11fb4dca3769696b1dfddf5c499b54d63e4e0ee01b";
const SP1_QUANTUM_VK_HEX: &str = "fe956d3961fe385a9696501cb7d6b44d60710248db4c18458314ba7795d60a17";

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

/// What a journal in JSON says, if its text is the one that its guest writes for that: a name that stands there twice could say one thing to a guest and another here.
fn said(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(text).ok().filter(|said| said.to_string() == text)
}

fn sha(parts: &[&[u8]]) -> Hash {
    parts.iter().fold(Sha256::new(), |all, part| all.chain_update(part)).finalize().into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

/// The run that a certificate shows, if it is for `place`.
fn shown_run<'a>(bytes: &'a [u8], place: Option<&str>) -> Result<OpenRun<'a>, String> {
    let run = OpenRun::read(sha, bytes).ok_or("the certificate opens something that isn't of its run")?;
    match (run.field(Field::Place).map(hex), place) {
        (None, _) => Err("the certificate doesn't say what the proof is for".into()),
        (Some(of), None) if !of.is_empty() => Err(format!("pass --place with what you take a proof for; this one says {of}")),
        (Some(of), place) if of != place.unwrap_or("") => Err("the proof is for something else (--place)".into()),
        _ => Ok(run),
    }
}
/// The image of a translated program names the program and its memory, so the run has to open both, and they have to be the build's.
fn fits_build(build: &serde_json::Value, run: &OpenRun) -> bool {
    let (Some(program), Some(limits)) = (run.field(Field::Program).and_then(program_ref), run.field(Field::Limits)) else { return false };
    let memory = limits.get(8..).and_then(|m| Some(u64::from_le_bytes(m.try_into().ok()?)));
    build["modules"].as_array().is_some_and(|m| m.iter().any(|name| name == program.as_str())) && memory.is_some() && build["maxMemoryBytes"].as_u64() == memory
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
    let Some(batch_stmt) = said(batch_text) else { return fail("batch journal is not as the aggregator writes it") };
    if batch_stmt["format"] != "chronolog-wasi-process-batch/v1" {
        return fail("batch journal format is not chronolog-wasi-process-batch/v1");
    }
    let Some(runs) = batch_stmt["runs"].as_array() else { return fail("batch journal lacks runs") };
    let Some(entries) = cert["entries"].as_array() else { return fail("batch certificate lacks entries") };
    if runs.is_empty() || runs.len() != entries.len() {
        return fail("batch certificate entries count does not match batch journal runs");
    }
    // The aggregator takes any key's proofs, so it is for the caller to say whose count besides the reference's
    let trusted = flag("--vk").unwrap_or_default();
    for (i, (run, entry)) in runs.iter().zip(entries.iter()).enumerate() {
        let image = entry["image"].as_str().unwrap_or("?");
        if image != SP1_REFERENCE_VK_HEX && !trusted.split(',').any(|vk| vk == image) {
            return fail(&format!("batch entry {i}: pass --vk {image} (several with commas between) once you trust its build record"));
        }
        let shown = match check_blob(bundle, &entry["runRef"]) {
            Ok(Some(b)) => b,
            Ok(None) => return fail(&format!("batch entry {i} lacks runRef")),
            Err(e) => return fail(&e),
        };
        let of = match shown_run(&shown, None) {
            Ok(of) => of,
            Err(e) => return fail(&format!("batch entry {i}: {e}")),
        };
        if run["journalSha256"].as_str() != Some(sha256_hex(&of.names.run).as_str()) || run["vk"].as_str() != entry["image"].as_str() {
            return fail(&format!("batch entry {i} does not match the proven batch journal"));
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
    let Some(stmt) = said(journal_text) else { return fail("compile journal is not as the compiler writes it") };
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
    let Some(stmt) = said(chain_text) else { return fail("chain journal is not as the aggregator writes it") };
    if stmt["format"] != "chronolog-wasi-process-chain/v1" {
        return fail("chain journal format is not chronolog-wasi-process-chain/v1");
    }
    let Some(steps_count) = stmt["stepsCount"].as_u64().filter(|&n| (1..=64).contains(&n)) else {
        return fail("chain journal lacks valid stepsCount");
    };
    let Some(step_vks) = stmt["stepVks"].as_array().filter(|v| v.len() == steps_count as usize) else {
        return fail("chain journal lacks valid stepVks");
    };
    let expected_step_vk = flag("--step-vk").unwrap_or_else(|| SP1_QUANTUM_VK_HEX.to_string());
    if hex_bytes32(&expected_step_vk).is_none() {
        return fail("invalid --step-vk hex");
    }
    if !step_vks.iter().all(|v| v.as_str() == Some(expected_step_vk.as_str())) {
        return fail("the chain's steps are not by the trusted key: pass --step-vk once you trust the build record of theirs");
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
    let Some(path) = args.first().filter(|a| *a == "-" || !a.starts_with("--")) else {
        eprintln!("usage: zk verify <bundle.json|-> [--place <hex>] [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--print | --json] [--portable]");
        return ExitCode::from(2);
    };
    let mut bytes = Vec::new();
    let read = if path == "-" { std::io::stdin().read_to_end(&mut bytes).map(|_| ()) } else { std::fs::read(path).map(|b| bytes = b) };
    if read.is_err() {
        return fail(&format!("cannot read {path}"));
    }
    let Ok(bundle) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return fail("not JSON") };
    let cert = &bundle["certificate"];
    if cert["format"] == "chronolog-wasi-process-batch-proof/v2" {
        return verify_batch(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-sp1-compile-proof/v1" {
        return verify_compile(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-process-chain-proof/v1" {
        return verify_chain(&bundle, args);
    }
    if cert["format"] == "chronolog-wasi-process-proof/v3" {
        return match verify_run(&bundle, args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        };
    }
    fail("not a chronolog-wasi-process-proof/v3 bundle")
}

fn verify_run(bundle: &serde_json::Value, args: &[String]) -> Result<(), String> {
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str);
    let (cert, has) = (&bundle["certificate"], |name: &str| args.iter().any(|a| a == name));
    let proof = &cert["proof"];
    let receipt = check_blob(bundle, &proof["receiptRef"])?.ok_or("the certificate names no receipt")?;
    let bytes = check_blob(bundle, &cert["runRef"])?.ok_or("the certificate names no run")?;
    let run = shown_run(&bytes, flag("--place"))?;
    // The receipt checker takes no other image than the pinned one here
    let by = match cert["by"].as_str() {
        Some(by) => hex_bytes32(by).ok_or("the certificate's `by` is no image")?,
        None => [0; 32],
    };
    let shows = journal(&run.names.run, &by);
    let (engine, image) = (proof["engine"].as_str(), proof["image"].as_str().unwrap_or("?"));
    let holds = match (proof["profile"].as_str(), engine) {
        (Some("risc0-wasi/v1"), Some("reference")) if flag("--jet-image").is_none() => check_risc0_receipt(&receipt, &shows, None, has("--portable")),
        (Some("risc0-wasi/v1"), Some("reference")) => return Err("the proof is by the reference image (--jet-image)".into()),
        (Some("risc0-wasi/v1"), Some("jet")) => {
            let trusted = flag("--jet-image").ok_or_else(|| format!("jet proof: pass --jet-image {image} once you trust its build record (rebuild the jet to check)"))?;
            let words = chronolog_wasi_verifier::image_from_hex(trusted).filter(|_| proof["jet"]["imageId"].as_str() == Some(trusted) && fits_build(&proof["jet"], &run));
            check_risc0_receipt(&receipt, &shows, Some(words.ok_or("the jet build record does not name the program, memory limit and image of this run")?), has("--portable"))
        }
        (Some("sp1-rv64-wasi/v1"), Some("reference")) if flag("--vk").is_none() => {
            if image != SP1_REFERENCE_VK_HEX {
                return Err("SP1 reference proof image does not match pinned SP1 reference VK".into());
            }
            check_sp1_receipt(&receipt, &shows, &hex_bytes32(SP1_REFERENCE_VK_HEX).unwrap())?
        }
        (Some("sp1-rv64-wasi/v1"), Some("aot")) => {
            let trusted = flag("--vk").ok_or_else(|| format!("SP1 Mode B proof: pass --vk {image} once you trust its build record"))?;
            let sp1 = &proof["sp1"];
            let vk = hex_bytes32(trusted).filter(|_| sp1["format"] == "chronolog-wasi-sp1-build/v1" && sp1["vkHash"].as_str() == Some(trusted) && fits_build(sp1, &run));
            check_sp1_receipt(&receipt, &shows, &vk.ok_or("the SP1 build record does not name the program, memory limit and VK of this run")?)?
        }
        _ => return Err("unknown proof system or engine".into()),
    };
    if !holds {
        return Err("receipt does not verify".into());
    }

    let mut opened = Vec::new();
    for field in FIELDS {
        if let Some(bytes) = run.field(field) {
            opened.push((field, view(field, bytes).ok_or_else(|| format!("{} has another form", field.name()))?));
        }
    }
    let name = hex(&run.names.run);
    // One line for a program: which run it is, what the proof is for, and each field that is open
    if has("--json") {
        let fields = opened.into_iter().map(|(field, value)| (field.name().into(), value)).collect();
        let place = Json::Str(run.field(Field::Place).map(hex).unwrap_or_default());
        println!("{}", Json::Object(vec![("run".into(), Json::Str(name)), ("place".into(), place), ("opened".into(), Json::Object(fields))]).canonical_string());
        return Ok(());
    }
    println!("verified {name}");
    for (field, value) in &opened {
        println!("opened {} {}", field.name(), value.canonical_string());
    }
    if has("--print") {
        let stream = |field| run.field(field).map(String::from_utf8_lossy).ok_or("the certificate doesn't open the output");
        print!("{}", stream(Field::Stdout)?);
        eprint!("{}", stream(Field::Stderr)?);
    }
    Ok(())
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
            println!("quantum {SP1_QUANTUM_VK_HEX}");
            ExitCode::SUCCESS
        }
        Some("prove") => {
            eprintln!("zk prove: proving runs the native prover on the owner's machine, never in a reducer, the shell or a browser.");
            eprintln!("Run `chronolog zk prove -- <command> [args...]` on the host, then `zk verify <bundle.json>` here.");
            ExitCode::from(69)
        }
        _ => {
            eprintln!("usage: zk verify <bundle.json|-> [--jet-image <hex>] [--vk <hex>] [--aggregator-vk <hex>] [--compiler-vk <hex>] [--step-vk <hex>] [--place <hex>] [--print | --json] [--portable] | zk image | zk sp1-image | zk prove (host only)");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chronolog_run_statement::{hand_over, leaves, limits};

    #[test]
    fn a_journal_says_each_name_once() {
        let honest = r#"{"format":"chronolog-wasi-process-batch/v1","runs":[]}"#;
        assert_eq!(said(honest).unwrap()["format"], "chronolog-wasi-process-batch/v1");
        // A guest that writes a text it was given into its journal could be given the end of one: a reader that takes the last of two equal names reads another statement
        let forged = r#"{"format":"chronolog-wasi-quantum-step/v1","module":"x","format":"chronolog-wasi-process-batch/v1","runs":[]}"#;
        assert_eq!(serde_json::from_str::<serde_json::Value>(forged).unwrap()["format"], "chronolog-wasi-process-batch/v1");
        assert!(said(forged).is_none());
        for other in [r#"{"runs":[],"format":"x"}"#, r#"{"format": "x"}"#, "{\"format\":\"x\"}\n", r#"{"format":"\u0078"}"#, ""] {
            assert!(said(other).is_none(), "{other}");
        }
    }

    #[test]
    fn a_certificate_shows_what_the_run_is_for_and_what_its_image_says() {
        let (salt, memory) = ([0x11u8; 32], limits(5, 65536));
        let value = |f: Field| -> &[u8] {
            match f {
                Field::Program => &[0xab; 32],
                Field::Limits => &memory,
                Field::Place => b"here",
                _ => b"",
            }
        };
        let all = leaves(sha, &salt, value);
        let shown = |open: &[Field]| hand_over(sha, &salt, &all, |f| open.contains(&f).then(|| value(f)));
        let why = |open: &[Field], place| shown_run(&shown(open), place).err().unwrap_or_default();
        assert_eq!(why(&[Field::Place], Some("68657265")), "");
        assert_eq!(why(&[Field::Place], Some("68657266")), "the proof is for something else (--place)");
        assert_eq!(why(&[Field::Place], None), "pass --place with what you take a proof for; this one says 68657265");
        assert_eq!(why(&[Field::Program], Some("68657265")), "the certificate doesn't say what the proof is for");
        let mut other = shown(&[Field::Place]);
        *other.last_mut().unwrap() ^= 1;
        assert!(shown_run(&other, Some("68657265")).is_err());

        let build = |program: &str, memory: u32| serde_json::json!({ "modules": [format!("cas:sha256-{}", program.repeat(32))], "maxMemoryBytes": memory });
        let fits = |open: &[Field], build: serde_json::Value| fits_build(&build, &OpenRun::read(sha, &shown(open)).unwrap());
        assert!(fits(&[Field::Program, Field::Limits], build("ab", 65536)));
        for (open, build) in [(&[Field::Program][..], build("ab", 65536)), (&[Field::Limits], build("ab", 65536)), (&[Field::Program, Field::Limits], build("ac", 65536)), (&[Field::Program, Field::Limits], build("ab", 131072))] {
            assert!(!fits(open, build));
        }
    }
}
