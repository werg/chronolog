//! The vectors that TypeScript wrote (packages/kernel/vectors/allowance-v1.json).

use chronolog_tree::allowance::{spend, Row};
use serde_json::Value;

fn row(v: &Value) -> Option<Row> {
    let s = v.as_str()?;
    let bytes: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    Some(bytes.try_into().unwrap())
}

#[test]
fn spends_as_the_log_does() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../packages/kernel/vectors/allowance-v1.json");
    let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 10);
    for case in cases {
        let n = |name: &str| case[name].as_u64().unwrap();
        let spent = spend(row(&case["row"]).as_ref(), n("at"), n("units"), n("windowMs"), n("most"));
        match case.get("then") {
            None => assert_eq!(spent, None, "{}", case["name"]),
            Some(then) => {
                let spent = spent.unwrap();
                assert_eq!(spent.row, row(&then["row"]), "{}", case["name"]);
                assert_eq!([spent.free, spent.left, spent.again].map(Some), ["free", "left", "again"].map(|k| then[k].as_u64()), "{}", case["name"]);
            }
        }
    }
}
