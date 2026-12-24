//! What packages/state-tree says of random parts, whole and bent: `shown-v1.json`, or the file in `SHOWN_CASES` that tools/compare-rust.ts makes anew each time.

use chronolog_shown::{take, Error, Record, SIGNATURE_CONTEXT};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde_json::Value;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key =
        VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(key).unwrap());
    Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(signature).unwrap())
        .is_some_and(|s| key.verify_with_context(message, SIGNATURE_CONTEXT, &s))
}

#[test]
fn says_the_same_of_every_part() {
    let path = std::env::var("SHOWN_CASES").unwrap_or_else(|_| {
        format!(
            "{}/../../../packages/state-tree/vectors/shown-v1.json",
            env!("CARGO_MANIFEST_DIR")
        )
    });
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let pieces: Vec<&str> = file["pieces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    let cases = file["cases"].as_array().unwrap();
    for (i, case) in cases.iter().enumerate() {
        let part: String = case["bytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                b.as_u64()
                    .map_or_else(|| b.as_str().unwrap(), |n| pieces[n as usize])
            })
            .collect();
        let record = case["record"]
            .as_str()
            .map(|r| Record::read(&bytes(r)).expect("a record"));
        if let Some(record) = &record {
            assert_eq!(
                hex(&record.write()),
                case["record"].as_str().unwrap(),
                "case {i}: its record"
            );
        }
        let out = match take(&bytes(&part), record.as_ref(), case["at"].as_u64(), &verify) {
            Ok(taken) => hex(&taken.write()),
            Err(Error::Refused(why)) => why.code().into(),
            Err(Error::Memory) => panic!("no room"),
        };
        assert_eq!(out, case["out"].as_str().unwrap(), "case {i}");
    }
    println!("{} parts", cases.len());
    assert!(!cases.is_empty());
}
