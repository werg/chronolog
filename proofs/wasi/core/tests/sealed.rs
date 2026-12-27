//! The journal of a run with a salt (`chronolog-wasi-process-sealed/v1`): what it shows, and what each commitment depends on.
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::statement::{journal, output_json, seal, Invocation, ModuleIdentity, Outcome, RunResult, SEALED_FIELDS};

fn run(salt: u8, change: impl FnOnce(&mut Invocation, &mut RunResult)) -> String {
    let mut inv = Invocation {
        args: vec!["score".into()], cwd: "/mnt".into(), stdin: b"720".to_vec(), intent_id: "0".repeat(64), max_fuel: 1000, max_memory_bytes: 65536,
        salt: [salt; 32], purpose: [9; 32], ..Default::default()
    };
    let mut r = RunResult {
        outcome: Outcome::Exit(3), signal: None, stdout: "yes".into(), stderr: String::new(), cwd: None, commands: vec![], writes: vec![], wasm_ops: 7, fuel_used: 77,
        reads: Json::Object(vec![("pure".into(), Json::Bool(true))]),
    };
    change(&mut inv, &mut r);
    let output = output_json(&r).unwrap();
    String::from_utf8(journal(&inv.header(), &ModuleIdentity { module: [5; 32] }, &r, &output)).unwrap()
}
fn field<'a>(journal: &'a str, name: &str) -> &'a str {
    let at = journal.find(&format!("\"{name}\":\"")).unwrap() + name.len() + 4;
    &journal[at..at + 64]
}
fn hex(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
fn differing(a: &str, b: &str) -> Vec<&'static str> { SEALED_FIELDS.into_iter().filter(|f| field(a, f) != field(b, f)).collect() }

#[test]
fn a_run_without_a_salt_has_the_public_journal() {
    let j = run(0, |_, _| {});
    assert!(j.starts_with("{\"format\":\"chronolog-wasi-process-run/v3\""));
    assert!(j.contains("\"exitCode\":3") && j.ends_with("\"fuel\":{\"limit\":1000,\"used\":77}}"));
}

#[test]
fn a_sealed_journal_shows_neither_program_nor_outcome_nor_cost() {
    let j = run(1, |_, _| {});
    assert!(j.starts_with("{\"format\":\"chronolog-wasi-process-sealed/v1\""));
    for shown in ["cas:sha256", "exit\"", "exitCode", "\"used\"", "\"limit\"", "1000", "65536"] {
        assert!(!j.contains(shown), "{shown} stands in {j}");
    }
    assert_eq!(field(&j, "purpose"), hex(&[9; 32]));
    assert_eq!(field(&run(1, |i, _| i.reference = [6; 32]), "reference"), hex(&[6; 32]));
    // Of the same length however the run ended
    assert_eq!(j.len(), run(1, |_, r| r.outcome = Outcome::FuelExhausted).len());
}

#[test]
fn each_field_opens_alone() {
    let j = run(1, |_, _| {});
    assert_eq!(field(&j, "stdout"), hex(&seal(&[1; 32], "stdout", b"yes")));
    assert_eq!(field(&j, "input"), hex(&seal(&[1; 32], "input", b"720")));
    assert_eq!(field(&j, "outcome"), hex(&seal(&[1; 32], "outcome", b"{\"exitCode\":3,\"outcome\":\"exit\"}")));
    assert_ne!(seal(&[1; 32], "stdout", b""), seal(&[1; 32], "stderr", b""));
    assert_eq!(differing(&j, &run(1, |i, _| i.stdin = b"721".to_vec())), ["input"]);
    assert_eq!(differing(&j, &run(1, |_, r| r.stdout = "no".into())), ["stdout"]);
    assert_eq!(differing(&j, &run(1, |_, r| r.fuel_used = 78)), ["fuel"]);
    assert_eq!(differing(&j, &run(2, |_, _| {})), SEALED_FIELDS);
}

#[test]
fn salt_purpose_and_reference_reach_the_guest() {
    let inv = Invocation { max_fuel: 1, salt: [3; 32], purpose: [4; 32], reference: [6; 32], ..Default::default() };
    let (back, module) = Invocation::decode(&inv.encode(b"m")).unwrap();
    assert_eq!((back.salt, back.purpose, back.reference, module.as_slice()), ([3; 32], [4; 32], [6; 32], b"m".as_slice()));
    // Its journal wouldn't say by which image it took other proofs
    assert!(Invocation::decode(&Invocation { max_fuel: 1, reference: [6; 32], ..Default::default() }.encode(b"m")).is_none());
}

/// Runs a program that checks a proof whose receipt is `RECEIPT`, by the image `7…7` or by the reference image, and exits with 10 more than it was told.
#[cfg(feature = "reference")]
fn checks(salt: u8, own_image: bool, receipt: &str, journal: &str) -> Result<String, String> {
    let wat = format!(
        r#"(module (import "chronolog_proc" "zk_verify" (func $zk (param i32 i32 i32 i32 i32) (result i32))) (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (data (i32.const 1024) "{receipt}") (data (i32.const 2048) "{}") (data (i32.const 4096) "{}")
          (func (export "_start") (call $exit (i32.add (i32.const 10) (call $zk (i32.const 1024) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const {}))))))"#,
        journal.replace('"', "\\\""), "\\07".repeat(32), receipt.len(), journal.len(), if own_image { 4096 } else { 0 },
    );
    let proven = |receipt: &[u8], journal: &[u8], image: &[u8; 32]| receipt == b"RECEIPT!" && journal.ends_with(b"\"it\":1}") && (*image == [7; 32] || *image == [6; 32]);
    let inv = Invocation {
        args: vec!["check".into()], cwd: "/mnt".into(), intent_id: "0".repeat(64), max_fuel: 30_000_000, max_memory_bytes: 1 << 20, salt: [salt; 32],
        reference: if salt == 0 { [0; 32] } else { [6; 32] }, proven: Some(proven), ..Default::default()
    };
    chronolog_wasi_proof_core::reference::run(inv, &wat::parse_str(wat).unwrap()).map(|f| f.output)
}

/// A sealed run takes a proof that holds. One that doesn't, or that a guest can't speak for, makes the run unprovable: it isn't told no.
#[cfg(feature = "reference")]
#[test]
fn a_sealed_run_checks_other_proofs() {
    let sealed = |reference: u8| format!("{{\"format\":\"chronolog-wasi-process-sealed/v1\",\"reference\":\"{}\",\"it\":1}}", hex(&[reference; 32]));
    let public = "{\"format\":\"chronolog-wasi-process-run/v3\",\"it\":1}";
    for (own_image, journal) in [(true, public), (false, public), (true, &sealed(6)), (false, &sealed(6))] {
        assert!(checks(1, own_image, "RECEIPT!", journal).unwrap().contains("\"exitCode\":11"), "{journal}");
    }
    let refused = |salt, receipt: &str, journal: &str| assert!(checks(salt, true, receipt, journal).unwrap_err().contains("chronolog_proc.zk_verify"), "{receipt} {journal}");
    refused(1, "RECEIPT?", public);
    refused(1, "RECEIPT!", &public.replace('1', "2"));
    // By another reference image, or of no kind that's known
    refused(1, "RECEIPT!", &sealed(5));
    refused(1, "RECEIPT!", "{\"format\":\"other\",\"it\":1}");
    // SP1's, and in a run whose journal is public
    refused(1, "CGZ1....", public);
    refused(0, "RECEIPT!", public);
    // Bad arguments cost nothing and are told
    assert!(checks(1, false, "CGZ1....", public).unwrap().contains("\"exitCode\":8"));
    assert!(checks(1, true, "", public).unwrap().contains("\"exitCode\":8"));
}
