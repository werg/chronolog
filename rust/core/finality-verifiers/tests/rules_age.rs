//! How old the rules can be that a batch goes by, in the vectors that packages/peer-session/src/sequence-header.test.ts reads as well
//! (test/fixtures/sequence/headers.py writes them).
#![cfg(feature = "sequence")]

use chronolog_finality_verifiers::sequence::{Context, Header, Step, PUBLIC_KEY_BYTES};
use serde_json::Value;

#[test]
fn a_batch_goes_by_rules_no_older_than_the_domain_says() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../test/fixtures/sequence/rules-age.json");
    let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = v.as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let n = |name: &str| case[name].as_i64().unwrap();
        let hex = case["context"].as_str().unwrap();
        let mut bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend([7; PUBLIC_KEY_BYTES]);
        bytes.extend(1u64.to_le_bytes());
        let context = Context::parse(&bytes);
        assert_eq!([context.window, context.rules], [n("windowMs"), case.get("rulesMs").map_or(n("windowMs"), |ms| ms.as_i64().unwrap())]);
        let header = Header {
            height: 1,
            prev: context.start.head,
            step: Step { number: 0, hash: [0; 32] },
            at: n("atMs"),
            authority: n("authorityMs"),
            programs: [0; 32],
            count: n("count") as u32,
            ids: [0; 32],
            state: None,
        };
        assert_eq!(header.well_formed(&context), case["stands"].as_bool().unwrap(), "{}", case["name"]);
    }
}
