//! The vectors that packages/authority writes: a chain with every hash (`signers-v1.json`), and random chains with whatever was refused
//! (`signer-chains-v1.json`, or the file in `SIGNER_CHAINS`, which tools/compare-rust.ts makes anew each time).

use chronolog_signers::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn read(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn vectors(name: &str) -> String {
    format!(
        "{}/../../../packages/authority/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}
fn id(v: &str) -> Id {
    let bytes: Vec<u8> = (0..v.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}
fn of(v: &Value) -> Id {
    id(v.as_str().unwrap())
}
fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}
fn ids(v: &Value) -> BTreeSet<Id> {
    v.as_array().unwrap().iter().map(of).collect()
}
fn some<T>(v: &Value, read: impl Fn(&Value) -> T) -> Option<T> {
    (!v.is_null()).then(|| read(v))
}
fn by_id<T>(v: &Value, read: impl Fn(&Value) -> T) -> BTreeMap<Id, T> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (id(k), read(v)))
        .collect()
}
fn by_name<T>(v: &Value, read: impl Fn(&Value) -> T) -> BTreeMap<String, T> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), read(v)))
        .collect()
}
fn settings(v: &Value) -> Settings {
    let quorum = match &v["quorum"] {
        Value::String(s) if s == "majority" => Quorum::Majority,
        Value::String(s) if s == "all" => Quorum::All,
        Value::String(_) => Quorum::Any,
        w => Quorum::Weight(n(w)),
    };
    Settings {
        quorum,
        least: some(&v["least"], n),
        liars: n(&v["liars"]),
        span_ms: some(&v["spanMs"], n),
        tie_in: v["tie"] == "in",
    }
}
fn list(v: &Value) -> List {
    let signer = |s: &Value| Signer {
        weight: n(&s["weight"]),
        until: n(&s["until"]),
        since: n(&s["since"]),
    };
    List {
        rules: v["rules"].as_str().unwrap().into(),
        settings: settings(&v["settings"]),
        signers: by_id(&v["signers"], signer),
        need: n(&v["need"]),
        least: n(&v["least"]),
        liars: n(&v["liars"]),
        total: n(&v["total"]),
    }
}
fn proofs(v: &Value) -> BTreeMap<Id, Proof> {
    by_id(v, |p| {
        if p == "passkey" {
            Proof::Passkey
        } else {
            Proof::Code
        }
    })
}
fn helpers(v: &Value) -> Option<Helpers> {
    some(v, |h| Helpers {
        weights: by_id(&h["weights"], n),
        threshold: n(&h["threshold"]),
    })
}
fn now(v: &Value) -> Now {
    Now {
        devices: by_id(&v["devices"], n),
        proofs: proofs(&v["proofs"]),
        helpers: helpers(&v["helpers"]),
        by: ids(&v["by"]),
        wait_ms: n(&v["waitMs"]),
        need: some(&v["need"], n),
        handed: by_id(&v["handed"], of),
    }
}
fn change(v: &Value) -> Change {
    let has = |name: &str| v.get(name).is_some();
    if has("remove") {
        Change::Remove(v["remove"].as_array().unwrap().iter().map(of).collect())
    } else if has("admit") {
        Change::Admit {
            key: of(&v["admit"]),
            lists: by_name(&v["lists"], n),
            until: v.get("until").map(n),
        }
    } else if has("proofs") {
        Change::Proofs {
            proofs: proofs(&v["proofs"]),
            helpers: helpers(&v["helpers"]),
        }
    } else if has("service") {
        Change::Service {
            key: of(&v["service"]),
            with: some(&v["with"], of),
        }
    } else if has("waitMs") {
        Change::Days {
            by: ids(&v["by"]),
            wait_ms: n(&v["waitMs"]),
        }
    } else if has("need") {
        Change::Need(some(&v["need"], n))
    } else if has("list") {
        Change::List {
            list: v["list"].as_str().unwrap().into(),
            settings: settings(&v["settings"]),
        }
    } else if has("goesOn") {
        Change::GoesOn(by_name(&v["goesOn"], |end| {
            (n(&end[0]), ids(&end[1]).into_iter().collect())
        }))
    } else {
        Change::Orders(by_name(&v["orders"], |o| o.as_str().unwrap().into()))
    }
}
fn changes(v: &Value) -> Vec<Change> {
    v.as_array().unwrap().iter().map(change).collect()
}

#[test]
fn hashes_every_part_of_a_step_as_the_log_does() {
    let file = read(&vectors("signers-v1.json"));
    let check = |at: &Value| {
        assert_eq!(
            now_hash(&now(&at["signers"]["value"])),
            of(&at["signers"]["hash"])
        );
        for l in at["lists"].as_object().unwrap().values() {
            assert_eq!(list_hash(&list(&l["value"])), of(&l["hash"]));
        }
    };
    check(&file["start"]);
    for l in file["lists"].as_array().unwrap() {
        assert_eq!(list_hash(&list(&l["value"])), of(&l["hash"]));
    }
    for step in file["steps"].as_array().unwrap() {
        check(step);
        assert_eq!(
            changes_hash(&changes(&step["changes"]["value"])),
            of(&step["changes"]["hash"])
        );
        let v = &step["step"]["value"];
        assert_eq!(
            step_hash(
                &of(&v["log"]),
                n(&v["number"]),
                &of(&v["before"]),
                &of(&v["changes"]),
                &by_name(&v["lists"], of)
            ),
            of(&step["step"]["hash"])
        );
    }
}

#[test]
fn makes_the_same_of_random_chains_and_refuses_the_same() {
    let file =
        read(&std::env::var("SIGNER_CHAINS").unwrap_or_else(|_| vectors("signer-chains-v1.json")));
    let log = of(&file["log"]);
    let kinds = by_id(&file["kinds"], |k| match k.as_str().unwrap() {
        "device" => Kind::Device,
        "keyring" => Kind::Keyring,
        "held" => Kind::Held,
        _ => Kind::Orders,
    });
    let same: Vec<Id> = file["samePerson"]
        .as_array()
        .unwrap()
        .iter()
        .map(of)
        .collect();
    let kind_of = |key: &Id, beside: &[Id]| {
        if same.contains(key) && beside.iter().any(|b| same.contains(b)) {
            Some(Kind::Again)
        } else {
            kinds.get(key).copied()
        }
    };
    let mut seen = 0;
    for (c, chain) in file["chains"].as_array().unwrap().iter().enumerate() {
        let mut state = State::first(
            now(&chain["start"]["signers"]),
            by_name(&chain["start"]["lists"], list),
        );
        for (i, f) in chain["facts"].as_array().unwrap().iter().enumerate() {
            let (fact, by, at) = (of(&f["fact"]), of(&f["by"]), n(&f["at"]));
            let under = Step {
                number: n(&f["under"]["number"]),
                hash: of(&f["under"]["hash"]),
            };
            let before = state.clone();
            let out = if let Some(c) = f["say"].get("changes") {
                ask(&log, &mut state, fact, by, &changes(c), under, at, &kind_of)
            } else {
                let w = &f["say"]["word"];
                let said = if w.get("yes").is_some() {
                    Word::Yes
                } else if w.get("no").is_some() {
                    Word::No
                } else {
                    Word::Waited {
                        from: n(&w["from"]),
                        to: n(&w["to"]),
                    }
                };
                say(
                    &log,
                    &mut state,
                    of(&f["say"]["ask"]),
                    fact,
                    by,
                    said,
                    under,
                    at,
                    &kind_of,
                )
            };
            let place = format!("chain {c}, fact {i}: {}", f["say"]);
            match out {
                Ok(Outcome::Waits) => assert_eq!(f["out"], "waits", "{place}"),
                Ok(Outcome::Confirmed) => assert_eq!(f["out"], "confirmed", "{place}"),
                Ok(Outcome::Stopped) => assert_eq!(f["out"], "stopped", "{place}"),
                Ok(Outcome::Step(step)) => {
                    assert_eq!(f["out"].get("step").map(of), Some(step.hash), "{place}")
                }
                Err(refused) => {
                    assert_eq!(
                        f["out"].get("refused").and_then(Value::as_str),
                        Some(refused.code()),
                        "{place}"
                    );
                    assert_eq!(state, before);
                }
            }
            let has = &f["has"];
            assert_eq!(state.signers.step.hash, of(&has["step"]), "{place}");
            assert_eq!(
                state
                    .signers
                    .former
                    .iter()
                    .map(|f| f.number)
                    .collect::<Vec<_>>(),
                has["former"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(n)
                    .collect::<Vec<_>>(),
                "{place}"
            );
            assert_eq!(
                state.before.keys().copied().collect::<Vec<_>>(),
                has["before"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(n)
                    .collect::<Vec<_>>(),
                "{place}"
            );
            let asks: Vec<_> = state
                .asks
                .iter()
                .map(|(k, a)| (*k, a.after, a.since))
                .collect();
            assert_eq!(
                asks,
                has["asks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| (of(&a[0]), n(&a[1]), some(&a[2], n)))
                    .collect::<Vec<_>>(),
                "{place}"
            );
            seen += 1;
        }
    }
    println!("{seen} facts");
    assert!(seen > 0);
}
