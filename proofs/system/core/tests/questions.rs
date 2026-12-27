//! How much a run may ask the log. The runtime ends one that asks too much with `wasi:too_many_queries`, which no statement has a word for.
use chronolog_wasi_proof_core::json::parse;
use chronolog_wasi_proof_core::{reference, statement::Invocation};

mod common;
use common::case;

fn asks(args: &[&str], questions: impl Iterator<Item = String>) -> Result<String, String> {
    let (mut inv, module) = case("asks-300");
    inv.args = ["asks"].iter().chain(args).map(|s| s.to_string()).collect();
    inv.answers = questions.map(|q| (q, parse(r#"{"error":"not_found"}"#).unwrap())).collect();
    let (inv, module) = Invocation::decode(&inv.encode(&module)).ok_or("no request")?;
    reference::run(inv, &module).map(|f| f.output())
}
fn many(n: u32) -> Result<String, String> {
    asks(&[&n.to_string()], (0..n).map(|i| format!(r#"["t",{{"n":{}}}]"#, 10_000 + i)))
}
fn long(n: usize) -> Result<String, String> {
    asks(&["0", &n.to_string()], [format!(r#"["t","{}"]"#, "a".repeat(n))].into_iter())
}

/// With 2925 questions the runtime ends this program (`RepeatedQueries`).
#[test]
fn as_many_questions_as_the_runtime_takes() {
    assert!(many(2_900).unwrap().contains("exitCode\":0"));
    assert!(many(2_925).unwrap_err().contains("so many questions"));
}

#[test]
fn questions_of_a_megabyte() {
    assert!(long(999_990).unwrap().contains("exitCode\":0"));
    assert!(long(1_000_000).unwrap_err().contains("a question of more than 1,000,000 bytes"));
}
