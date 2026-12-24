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

/// How a program that gives each account two free units charges for an entry, whatever becomes of it: as the module's own words ask for.
fn charge(rows: &mut std::collections::BTreeMap<u8, Row>, named: u8, author: u8, signers: &[u8], units: u64) -> (u8, u64) {
    let who = if named == author || signers.contains(&named) { named } else { author };
    let spent = spend(rows.get(&who), 5, units, 100, 2).unwrap();
    rows.extend(spent.row.map(|row| (who, row)));
    (who, units - spent.free)
}

#[test]
fn takes_units_only_of_who_signed() {
    let mut rows = Default::default();
    let (alice, bob, thief) = (1, 2, 3);
    // Whoever names somebody who didn't sign pays with their own units, and then with money
    assert_eq!([charge(&mut rows, alice, thief, &[], 1), charge(&mut rows, alice, thief, &[bob], 2)], [(thief, 0), (thief, 1)]);
    assert!(!rows.contains_key(&alice) && !rows.contains_key(&bob));
    // Bob pays for Alice's entry, which he signed too
    assert_eq!([charge(&mut rows, bob, alice, &[bob], 2), charge(&mut rows, alice, alice, &[], 1)], [(bob, 0), (alice, 0)]);
}
