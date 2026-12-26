//! The bytes of a seat (packages/state-tree/vectors/seats-v1.json): slots, the halves and the record.

use chronolog_tree::seat::{changing, commitment, lasting, mark, vacant, Person, Unnamed};
use chronolog_tree::{keys, record, Digest};
use serde_json::Value;

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn digest(v: &Value) -> Digest {
    hex(v).try_into().unwrap()
}

#[test]
fn seats_have_the_bytes_of_the_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../packages/state-tree/vectors/seats-v1.json");
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let seats = all["seats"].as_array().unwrap();
    assert!(seats.len() > 3);
    for v in seats {
        let mut devices: Vec<Digest> = v["devices"].as_array().unwrap().iter().map(digest).collect();
        devices.sort_unstable();
        let mut cohorts: Vec<(u32, u32)> = v["cohorts"].as_array().unwrap().iter().map(|c| (c[0].as_u64().unwrap() as u32, c[1].as_u64().unwrap() as u32)).collect();
        cohorts.sort_unstable();
        let person = Person { fact: digest(&v["fact"]), seat: v["seat"].as_u64().unwrap() as u32, devices, cohorts, subject: None, handle: None };
        assert_eq!(person.slots().unwrap().root(), digest(&v["shown"]));
        let both = person.record(&hex(&v["unnamed"]).try_into().unwrap()).unwrap();
        assert_eq!(both.to_vec(), hex(&v["record"]));
        assert_eq!(record(&both), digest(&v["digest"]));
        for device in &person.devices {
            for (cohort, until) in &person.cohorts {
                let (d, c) = person.show(device, *cohort).unwrap();
                for (opened, is) in [(d, format!("device {}", device.iter().map(|b| format!("{b:02x}")).collect::<String>())), (c, format!("cohort {cohort} {until}"))] {
                    let slot = &v["slots"][opened.at as usize];
                    assert_eq!((slot["is"].as_str().unwrap(), digest(&slot["salt"])), (is.as_str(), opened.salt));
                    assert_eq!(slot["beside"].as_array().unwrap().iter().map(digest).collect::<Vec<_>>(), opened.beside);
                }
            }
        }
    }
}

#[test]
fn the_half_without_a_name_has_the_bytes_of_the_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../packages/state-tree/vectors/seats-v1.json");
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let uses = [
        ("seat-self", keys::SEAT_SELF), ("seat-seed", keys::SEAT_SEED), ("seat-salt", keys::SEAT_SALT), ("seat-cohort", keys::SEAT_COHORT), ("seat-device", keys::SEAT_DEVICE), ("seat-empty", keys::SEAT_EMPTY),
        ("seat-inner", keys::SEAT_INNER), ("commitment", keys::COMMITMENT), ("changing", keys::CHANGING), ("lasting", keys::LASTING), ("vacant", keys::VACANT), ("tag", keys::TAG),
    ];
    assert_eq!(uses.len(), all["keys"].as_object().unwrap().len());
    for (name, key) in uses {
        assert_eq!((digest(&all["keys"][name]), *blake3::hash(format!("chronolog/state-tree/v1/{name}").as_bytes()).as_bytes()), (key, key), "{name}");
    }
    for (name, key) in [("seat-subject", keys::SEAT_SUBJECT), ("seat-handle", keys::SEAT_HANDLE)] {
        assert_eq!(*blake3::hash(format!("chronolog/state-tree/v1/{name}").as_bytes()).as_bytes(), key, "{name}");
    }
    let list = |name: &str| all[name].as_array().filter(|a| a.len() > 1).unwrap().clone();
    for v in list("secrets") {
        let (c, l) = (changing(&digest(&v["secret"])), lasting(&digest(&v["stays"])));
        assert_eq!((c, l), (digest(&v["changing"]), digest(&v["lasting"])));
        assert_eq!(commitment(&c, &l), digest(&v["commitment"]));
    }
    for v in list("vacant") {
        assert_eq!(vacant(&digest(&v["before"]), &digest(&v["fact"])), digest(&v["who"]));
    }
    let number = |v: &Value| v.as_u64().unwrap() as u32;
    for v in list("marks") {
        assert_eq!(mark(&digest(&v["secret"]), &digest(&v["purpose"]), number(&v["seat"])), digest(&v["mark"]));
    }
    let bits = |v: &Value| v.as_str().unwrap().parse::<u64>().unwrap();
    for v in list("unnamed") {
        let seat = Unnamed { who: digest(&v["who"]), cohorts: bits(&v["cohorts"]), ending: bits(&v["ending"]), end: number(&v["end"]), secret_since: number(&v["secretSince"]), member_since: number(&v["memberSince"]) };
        assert_eq!(seat.bytes().unwrap().to_vec(), hex(&v["bytes"]));
        assert_eq!(Unnamed { end: if seat.end == 0 { 1 } else { 0 }, ..seat }.bytes(), None);
    }
}
