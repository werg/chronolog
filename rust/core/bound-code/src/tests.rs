//! What rows say of a binding, by the cases that packages/peer-session/src/shown-binding.test.ts runs too.
extern crate std;
use super::*;
use alloc::vec;
use serde_json::Value;

fn head(major: u8, n: usize) -> Vec<u8> {
    match n {
        0..=23 => vec![major << 5 | n as u8],
        24..=255 => vec![major << 5 | 24, n as u8],
        _ => panic!("no case has so much"),
    }
}
fn cbor(step: &Value) -> Vec<u8> {
    match step.as_str() {
        Some(name) => [head(3, name.len()), name.as_bytes().to_vec()].concat(),
        None => head(0, step.as_u64().unwrap() as usize),
    }
}
/// A row at a path below `registers`. `found`: null, a value, or `{ "list": n }`.
fn row(path: &[Value], found: &Value) -> Row {
    let steps: Vec<u8> = path.iter().flat_map(cbor).collect();
    Row {
        path: [head(4, path.len() + 1), cbor(&"registers".into()), steps].concat(),
        found: match found {
            Value::Null => Found::Nothing,
            Value::Object(list) => Found::Container(Kind::List, list["list"].as_u64().unwrap()),
            plain => Found::Value(cbor(plain)),
        },
        taken: None,
    }
}

#[test]
fn says_the_same_of_rules_as_the_other_reader() {
    let file: Value = serde_json::from_str(include_str!("../tests/sealed.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 20);
    for case in cases {
        let topic = case["topic"].as_str().unwrap();
        let of: Value = format!("m/bindings/{}", segment(topic.as_bytes())).into();
        let mut rows = vec![row(&[of.clone(), "topics".into(), 0u64.into()], &case["topic"])];
        for (field, value) in [("programHash", "ab".into()), ("domain", case["domain"].clone()), ("revision", 0u64.into()), ("sinceMs", 5u64.into())] {
            rows.push(row(&[of.clone(), field.into()], &value));
        }
        rows.extend(case["rows"].as_array().unwrap().iter().map(|r| row(r[0].as_array().unwrap(), &r[1])));
        let says = case["sealed"].as_bool().map(|sealed| ("ab", 5, sealed));
        assert_eq!(binding(&rows, topic), says, "{}", case["name"]);
    }
}
