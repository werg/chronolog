//! Cases of the other provers' tests.

use std::path::Path;

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::stated::Question;
use serde_json::Value;

/// A case's module, and what it is asked.
pub fn case(name: &str) -> (Vec<u8>, Question) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let cases: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("cases.json")).unwrap()).unwrap();
    let mut cases = cases.as_array().unwrap().iter();
    let input = &cases.find(|c| c["name"] == name).unwrap()["input"];
    let (asked, module) = request::read(&input.to_string(), &fixtures).unwrap();
    let all = asked.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let time = asked.time_ms as u64;
    let of = Question {
        salt: asked.salt,
        args: asked.args.into_iter().map(String::into_bytes).collect(),
        input: asked.stdin,
        environment: statement::environment(time, &asked.intent_id, &asked.cwd, &variables)
            .unwrap(),
        place: b"a log, a topic".to_vec(),
        max_fuel: asked.max_fuel,
        max_memory: asked.max_memory_bytes,
    };
    (module, of)
}
