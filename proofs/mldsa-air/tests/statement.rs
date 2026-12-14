//! Statement digest vectors for the authenticate guest (fixtures/statement-vectors.json):
//! (tr, µ, sd) per check, and D per chunk for several chunk sizes. Regenerate with
//! `REGENERATE=1 cargo test --test statement`.
use chronolog_mldsa_air::layout::{chunk_digests, statement_digest, statement_entry};
use chronolog_mldsa_air::mldsa;

fn h(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn statement_vectors() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let noble: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/fixtures/noble-0.7.1.json")).unwrap()).unwrap();
    let mut checks = Vec::new();
    let mut entries = Vec::new();
    let mut triples = Vec::new();
    for v in noble["vectors"].as_array().unwrap() {
        let (pk, msg, ctx, sig) = (h(&v["pk"]), h(&v["msg"]), h(&v["context"]), h(&v["signature"]));
        let mu = mldsa::mu_for(&pk, &ctx, &msg);
        let e = statement_entry(&pk, &mu, &sig);
        checks.push(serde_json::json!({
            "tr": hex::encode(&e[..64]), "mu": hex::encode(&e[64..128]), "sd": hex::encode(&e[128..]),
        }));
        entries.push(e);
        triples.push((pk, mu, sig));
    }
    assert_eq!(chunk_digests(&entries, entries.len())[0], statement_digest(&triples));
    let chunkings: Vec<_> = [6usize, 4, 1]
        .iter()
        .map(|&c| serde_json::json!({ "chunk": c, "digests": chunk_digests(&entries, c).iter().map(hex::encode).collect::<Vec<_>>() }))
        .collect();
    let doc = serde_json::json!({
        "about": "D = SHAKE256(\"chronolog/mldsa65-batch/v1\" || u32le(n_j) || 00 00 || (tr || mu || sd) per check of chunk j, 64); tr = SHAKE256(pk, 64), mu = SHAKE256(tr || 00 || |ctx| || ctx || msg, 64), sd = SHAKE256(sig, 64). Checks are fixtures/noble-0.7.1.json vectors in order (msg = FACT_DOMAIN || payload, ctx = SIGNATURE_CONTEXT).",
        "checks": checks,
        "chunkings": chunkings,
    });
    let path = format!("{dir}/fixtures/statement-vectors.json");
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var("REGENERATE").is_ok() {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "fixture is stale; REGENERATE=1");
}
