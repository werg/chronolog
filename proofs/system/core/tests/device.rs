//! `/dev/chronolog` gives the log's answers, which the statement names: no answer that nobody gave, and none left out.
use chronolog_wasi_proof_core::json::Json;

mod common;
use common::{case, refused, run};

const NAME: &str = "device-asks";

#[test]
fn an_answer_that_nobody_gave_is_no_proof_of_the_run() {
    let args = case(NAME).0.args;
    let args: Vec<&str> = args[1..].iter().map(String::as_str).collect();
    let honest = run(NAME, &args, |_| {}).unwrap();
    assert!(honest.0.contains("{\"one\":1}"));
    refused(NAME, &args, |inv| { inv.answers.remove(0); }, "WITNESS_MISSING");
    // Another answer is another run
    let other = run(NAME, &args, |inv| inv.answers[0].1 = Json::Object(vec![("value".into(), Json::Str("none".into()))])).unwrap();
    assert!(!other.0.contains("{\"one\":1}"));
    assert_ne!(other.1, honest.1);
    // So is one that was told that it may not ask
    let other = run(NAME, &args, |inv| inv.queries_log = false).unwrap();
    assert!(other.0.contains("chronolog:unauthorized"));
    assert_ne!(other.1, honest.1);
}

/// The statement names an answer whatever the order of its fields, and the program sees the order.
#[test]
fn an_answer_has_its_fields_in_their_order() {
    let args = case(NAME).0.args;
    let args: Vec<&str> = args[1..].iter().map(String::as_str).collect();
    let fields = |names: [&str; 2]| Json::Object(vec![("value".into(), Json::Object(names.map(|name| (name.into(), Json::Null)).to_vec()))]);
    assert!(run(NAME, &args, |inv| inv.answers[0].1 = fields(["a", "b"])).unwrap().0.contains("{\"a\":null,\"b\":null}"));
    refused(NAME, &args, |inv| inv.answers[0].1 = fields(["b", "a"]), "WITNESS_FORGED");
}
