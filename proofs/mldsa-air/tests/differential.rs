//! Differential: the AIR against the reference verifier (RustCrypto `ml-dsa` 0.1.2) over many
//! random, ACVP and @noble/post-quantum vectors, valid and mutated.
//!
//! For each `(pk, µ, sig)` the cheating prover's witness (`witness_unchecked`) is turned into
//! the batch's traces. The AIR accepts iff every table's constraints hold on every row
//! (`p3_air::check_all_constraints`) and every bus balances (`p3_lookup::check_lookups`), which
//! is the statement a proof establishes, minus FRI. That verdict must equal `ml-dsa`'s.
//! `tests/prove.rs` and `tests/vectors.rs` cover the FRI side on accepted vectors.

use chronolog_mldsa_air::common::{EF, F};
use chronolog_mldsa_air::layout::Batch;
use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, SPONGE};
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};
use p3_air::BaseAir;
use p3_lookup::debug_util::{check_lookups, LookupDebugInstance};
use p3_lookup::Lookups;
use p3_maybe_rayon::prelude::*;

const CTX: &[u8] = b"chronolog/ML-DSA-65/v1";

/// The AIR's verdict on one triple (no proof).
fn air_accepts(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
    let Ok(w) = mldsa::witness_unchecked(pk, mu, sig) else {
        // Structurally unprovable (ExpandA or SampleInBall beyond the fixed budget).
        return false;
    };
    let batch = Batch::new(vec![w]);
    let (layout, airs) = prover::tables_for(1);
    let ts = prover::traces_for(&layout, &airs, &batch);
    let pv = prover::public_values(&batch.digest);
    let empty: Vec<F> = vec![];
    for (i, (air, t)) in airs.iter().zip(&ts).enumerate() {
        let pvs = if i == SPONGE { &pv } else { &empty };
        if !p3_air::check_all_constraints(air, t, pvs, Some(1)).failures.is_empty() {
            return false;
        }
    }
    let preps: Vec<_> = airs.iter().map(|a| a.preprocessed_trace()).collect();
    let lookups: Vec<_> = airs.iter().map(|a| Lookups::<F>::from_air::<EF, _>(a)).collect();
    let instances: Vec<_> = (0..ts.len())
        .map(|i| LookupDebugInstance {
            main_trace: &ts[i],
            preprocessed_trace: &preps[i],
            public_values: if i == SPONGE { &pv } else { &empty },
            lookups: &lookups[i],
            permutation_challenges: &[],
        })
        .collect();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_lookups(&instances))).is_ok()
}

struct Case {
    name: String,
    pk: Vec<u8>,
    mu: [u8; 64],
    sig: Vec<u8>,
    /// The reference verdict.
    ok: bool,
}

/// xorshift64*: deterministic mutations without another dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn reference(vk: &ml_dsa::VerifyingKey<MlDsa65>, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = sig.try_into() else { return false };
    ml_dsa::Signature::<MlDsa65>::decode(enc).is_some_and(|s| vk.verify_with_context(msg, CTX, &s))
}

fn random_cases(keys: usize) -> Vec<Case> {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let mut out = Vec::new();
    for k in 0..keys {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&rng.next().to_le_bytes());
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
        let vk = sk.verifying_key();
        let pk = vk.encode().to_vec();
        let msg = format!("chronolog/fact/v1 {k} {}", rng.next()).into_bytes();
        let sig = sk.expanded_key().sign_deterministic(&msg, CTX).unwrap().encode().to_vec();
        let mu = mldsa::mu_for(&pk, CTX, &msg);
        out.push(Case { name: format!("k{k} valid"), pk: pk.clone(), mu, sig: sig.clone(), ok: reference(&vk, &msg, &sig) });
        // Byte flips in the signature: c̃, z, hint indices and hint cuts.
        for (region, lo, hi) in [("ctilde", 0, 48), ("z", 48, 3248), ("hint", 3248, 3303), ("cuts", 3303, 3309)] {
            let mut bad = sig.clone();
            let at = lo + rng.below(hi - lo);
            bad[at] ^= 1 << rng.below(8);
            let ok = reference(&vk, &msg, &bad);
            out.push(Case { name: format!("k{k} {region}@{at}"), pk: pk.clone(), mu, sig: bad, ok });
        }
        // A flip in the public key (ρ or t1): µ is recomputed from the claimed key.
        let mut bad_pk = pk.clone();
        let at = rng.below(bad_pk.len());
        bad_pk[at] ^= 1 << rng.below(8);
        let bad_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(bad_pk.as_slice().try_into().unwrap());
        let ok = reference(&bad_vk, &msg, &sig);
        out.push(Case { name: format!("k{k} pk@{at}"), mu: mldsa::mu_for(&bad_pk, CTX, &msg), pk: bad_pk, sig: sig.clone(), ok });
        // Another message.
        let other = b"chronolog/fact/v1 other".to_vec();
        let ok = reference(&vk, &other, &sig);
        out.push(Case { name: format!("k{k} message"), pk: pk.clone(), mu: mldsa::mu_for(&pk, CTX, &other), sig, ok });
    }
    out
}

fn acvp_cases() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/mldsa/external-mu.json");
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let h = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    doc["tests"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, t)| Case {
            name: format!("acvp {i}"),
            pk: h(&t["pk"]),
            mu: h(&t["mu"]).try_into().unwrap(),
            sig: h(&t["signature"]),
            ok: t["testPassed"].as_bool().unwrap(),
        })
        .collect()
}

fn noble_cases() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/noble-0.7.1.json");
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let h = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let pk = h(&v["pk"]);
            let mu = mldsa::mu_for(&pk, &h(&v["context"]), &h(&v["msg"]));
            let sig = h(&v["signature"]);
            Case { name: format!("noble {i}"), ok: mldsa::verify(&pk, &mu, &sig), pk, mu, sig }
        })
        .collect()
}

#[test]
fn air_matches_reference() {
    // Bus mismatches are reported by panicking inside check_lookups; keep them off stderr.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !info.to_string().contains("Lookup mismatch") {
            hook(info)
        }
    }));
    let mut cases = random_cases(48);
    cases.extend(acvp_cases());
    cases.extend(noble_cases());
    let accepted = cases.iter().filter(|c| c.ok).count();
    assert!(accepted >= 12 && accepted < cases.len(), "both verdicts are exercised");
    let mismatches: Vec<String> = cases
        .par_iter()
        .filter_map(|c| {
            // The reference module agrees with ml-dsa (tests/reference.rs); check it here too.
            assert_eq!(mldsa::verify(&c.pk, &c.mu, &c.sig), c.ok, "{}: reference modules disagree", c.name);
            let air = air_accepts(&c.pk, &c.mu, &c.sig);
            (air != c.ok).then(|| format!("{}: reference {} AIR {}", c.name, c.ok, air))
        })
        .collect();
    eprintln!("{} cases, {} accepted by the reference", cases.len(), accepted);
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
