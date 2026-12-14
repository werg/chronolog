//! The reference verifier the circuit follows, against RustCrypto `ml-dsa` 0.1.2 (Chronolog's
//! pinned implementation) and the NIST ACVP external-µ vectors.
use chronolog_mldsa_air::mldsa;
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};

fn keypair(seed: u8) -> SigningKey<MlDsa65> {
    SigningKey::<MlDsa65>::from_seed(&Seed::from([seed; 32]))
}

#[test]
fn accepts_what_ml_dsa_signs_and_refuses_tampering() {
    for k in 0..4u8 {
        let sk = keypair(k);
        let pk = sk.verifying_key().encode().to_vec();
        for m in 0..4u8 {
            let msg = vec![m; 17 + m as usize];
            let ctx = b"chronolog/ML-DSA-65/v1";
            let sig = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
            let mu = mldsa::mu_for(&pk, ctx, &msg);
            assert!(mldsa::verify(&pk, &mu, &sig), "key {k} msg {m}");
            let mut bad_mu = mu;
            bad_mu[0] ^= 1;
            assert_eq!(mldsa::witness(&pk, &bad_mu, &sig).err(), Some(mldsa::Reject::CTilde));
            let mut bad = sig.clone();
            bad[1000] ^= 4;
            let vk = sk.verifying_key();
            let ours = mldsa::verify(&pk, &mu, &bad);
            let theirs = ml_dsa::Signature::<MlDsa65>::try_from(bad.as_slice())
                .map(|s| vk.verify_with_context(&msg, ctx, &s))
                .unwrap_or(false);
            assert_eq!(ours, theirs);
        }
    }
}

#[test]
fn acvp_external_mu_vectors() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/mldsa/external-mu.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    for t in doc["tests"].as_array().unwrap() {
        let pk = hex::decode(t["pk"].as_str().unwrap()).unwrap();
        let mu: [u8; 64] = hex::decode(t["mu"].as_str().unwrap()).unwrap().try_into().unwrap();
        let sig = hex::decode(t["signature"].as_str().unwrap()).unwrap();
        let got = mldsa::witness(&pk, &mu, &sig);
        assert_eq!(got.is_ok(), t["testPassed"].as_bool().unwrap(), "tcId {} {:?} ({})", t["tcId"], got.err(), t["reason"]);
    }
}
