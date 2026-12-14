//! Signatures from other implementations through the reference verifier and the circuit:
//! @noble/post-quantum 0.7.1 (hedged, Chronolog context) and the accepting NIST ACVP
//! external-µ cases.
use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, Security, Setup};

type Entry = (Vec<u8>, [u8; 64], Vec<u8>);

fn json(path: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
}
fn h(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

pub fn noble() -> Vec<Entry> {
    json("fixtures/noble-0.7.1.json")["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let pk = h(&v["pk"]);
            let mu = mldsa::mu_for(&pk, &h(&v["context"]), &h(&v["msg"]));
            (pk, mu, h(&v["signature"]))
        })
        .collect()
}

pub fn acvp() -> Vec<(Entry, bool)> {
    json("../../test/fixtures/mldsa/external-mu.json")["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| ((h(&t["pk"]), h(&t["mu"]).try_into().unwrap(), h(&t["signature"])), t["testPassed"].as_bool().unwrap()))
        .collect()
}

#[test]
fn noble_and_acvp_signatures_prove() {
    let mut es = noble();
    for (pk, mu, sig) in &es {
        assert!(mldsa::verify(pk, mu, sig));
    }
    es.extend(acvp().into_iter().filter(|(_, ok)| *ok).map(|(e, _)| e));
    assert_eq!(es.len(), 9);
    let batch = prover::batch(&es).unwrap();
    let setup = Setup::new(es.len(), Security::Testing);
    let proof = prover::prove(&setup, &batch);
    prover::verify(&setup, &proof, &batch.digest).unwrap();
}
