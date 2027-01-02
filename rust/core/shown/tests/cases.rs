//! What packages/state-tree says of random parts, whole and bent: `shown-v1.json`, or the file in `SHOWN_CASES` that tools/compare-rust.ts makes anew each time.

use chronolog_shown::{take, take_with, Error, Record, SIGNATURE_CONTEXT};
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

fn vectors(name: &str) -> String {
    format!(
        "{}/../../../packages/state-tree/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}
/// The bytes of a part, whose long pieces stand once in the file.
fn part(file: &Value, case: &Value) -> Vec<u8> {
    let piece = |b: &Value| {
        b.as_u64()
            .map_or(b, |n| &file["pieces"][n as usize])
            .as_str()
            .unwrap()
            .to_owned()
    };
    bytes(
        &case["bytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(piece)
            .collect::<String>(),
    )
}

/// The proofs themselves aren't looked at: a verifier that says yes stands in, as in `shown-zk-cases.fixture.ts`.
#[test]
fn says_the_same_of_every_part_with_a_proof_in_zero_knowledge() {
    let file: Value =
        serde_json::from_slice(&std::fs::read(vectors("shown-zk-v1.json")).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    for case in cases {
        let out = match take_with(
            &part(&file, case),
            None,
            case["at"].as_u64(),
            &verify,
            None,
            Some(&|_, _, _| Ok(true)),
        ) {
            Ok(taken) => {
                let zk = taken.zk.unwrap();
                let marks: Vec<_> = taken.takes.iter().map(|t| hex(&t.mark)).collect();
                [
                    zk.verifier,
                    zk.shape.to_string(),
                    zk.depth.to_string(),
                    hex(&zk.anchor_path),
                    hex(&zk.list_root),
                    hex(&zk.mark),
                    hex(&zk.scope),
                    zk.cohorts_mask.to_string(),
                    zk.forbidden_cohorts_mask.to_string(),
                    zk.valid_at_minute.to_string(),
                    zk.secret_before_minute.to_string(),
                    zk.member_since_max_minute.to_string(),
                    zk.least.to_string(),
                    zk.msg_kind.to_string(),
                    zk.to.to_string(),
                    hex(&zk.purpose),
                    zk.taken.map_or("-".into(), |t| hex(&t)),
                    marks.join(","),
                ]
                .join(" ")
            }
            Err(Error::Refused(why)) => why.code().into(),
            Err(Error::Memory) => panic!("no room"),
        };
        assert_eq!(out, case["out"].as_str().unwrap(), "{}", case["name"]);
    }
    assert!(!cases.is_empty());
}

#[test]
fn says_the_same_of_every_part() {
    let path = std::env::var("SHOWN_CASES").unwrap_or_else(|_| vectors("shown-v1.json"));
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    for (i, case) in cases.iter().enumerate() {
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
        let out = match take(&part(&file, case), record.as_ref(), case["at"].as_u64(), &verify) {
            Ok(taken) => hex(&taken.write()),
            Err(Error::Refused(why)) => why.code().into(),
            Err(Error::Memory) => panic!("no room"),
        };
        assert_eq!(out, case["out"].as_str().unwrap(), "case {i}");
    }
    println!("{} parts", cases.len());
    assert!(!cases.is_empty());
}
