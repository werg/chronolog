//! The bytes of a seat (packages/state-tree/vectors/seats-v1.json): slots, the halves and the record.

use chronolog_tree::seat::Person;
use chronolog_tree::{record, Digest};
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
        let person = Person { fact: digest(&v["fact"]), seat: v["seat"].as_u64().unwrap() as u32, devices, cohorts };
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
