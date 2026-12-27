//! `zk verify` refuses the batch and the chain that 0.8.0 took: the aggregator once wrote a text it was given into the journal of a
//! single step, unescaped, so a true proof by its key could have a journal that names `format` twice.

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref};
use std::io::Write;
use std::process::{Command, Stdio};

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes
        .chunks(3)
        .flat_map(|c| {
            let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
            (0..4).map(move |i| if i <= c.len() { LETTERS[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' })
        })
        .collect()
}

/// What `zk verify` says of a certificate with this journal and a receipt that is none.
fn said_of(format: &str, journal_field: &str, journal: &str) -> String {
    let (key, receipt) = ("ab".repeat(32), b"no receipt".as_slice());
    let name = |bytes: &[u8]| cas_ref(&blob_dag_hash(bytes));
    let mut certificate = serde_json::json!({ "format": format, "profile": "sp1-rv64-wasi/v1", "aggregatorVk": key, "receiptRef": name(receipt), "entries": [] });
    certificate[journal_field] = name(journal.as_bytes()).into();
    let mut blobs = serde_json::Map::new();
    for bytes in [receipt, journal.as_bytes()] {
        blobs.insert(name(bytes), base64(bytes).into());
    }
    let bundle = serde_json::json!({ "certificate": certificate, "blobs": blobs });
    let mut zk = Command::new(env!("CARGO_BIN_EXE_zk"))
        .args(["verify", "-", "--aggregator-vk", &key, "--step-vk", &key])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    zk.stdin.take().unwrap().write_all(bundle.to_string().as_bytes()).unwrap();
    let out = zk.wait_with_output().unwrap();
    assert!(!out.status.success());
    String::from_utf8(out.stderr).unwrap()
}

/// The journal of a step whose module's name closes its text and goes on with `rest`.
fn forged(rest: &str) -> String {
    format!(r#"{{"format":"chronolog-wasi-quantum-step/v1","module":"x",{}"#, &rest[1..])
}

#[test]
fn a_forged_batch_is_refused_for_its_text() {
    let batch = r#"{"format":"chronolog-wasi-process-batch/v1","runs":[]}"#;
    let ask = |journal: &str| said_of("chronolog-wasi-process-batch-proof/v2", "batchJournalRef", journal);
    assert!(ask(batch).contains("entries count"), "{}", ask(batch));
    assert!(ask(&forged(batch)).contains("not as the aggregator writes it"), "{}", ask(&forged(batch)));
}

#[test]
fn a_forged_chain_is_refused_for_its_text() {
    let chain = format!(r#"{{"format":"chronolog-wasi-process-chain/v1","stepVks":["{}"],"stepsCount":1}}"#, "ab".repeat(32));
    let ask = |journal: &str| said_of("chronolog-wasi-process-chain-proof/v1", "chainJournalRef", journal);
    // Only its receipt is wrong
    assert!(!ask(&chain).contains("writes it"), "{}", ask(&chain));
    assert!(ask(&forged(&chain)).contains("not as the aggregator writes it"), "{}", ask(&forged(&chain)));
}
