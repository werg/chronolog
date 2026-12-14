//! Differential: the AIR against the reference verifier (RustCrypto `ml-dsa` 0.1.2) over many
//! random, ACVP and @noble/post-quantum vectors, valid and mutated.
//!
//! For each `(pk, µ, sig)` the cheating prover's witness (`witness_unchecked`) is turned into
//! the batch's traces. The AIR accepts iff every table's constraints hold on every row
//! (`p3_air::check_all_constraints`) and every bus balances (`p3_lookup::check_lookups`), which
//! is the statement a proof establishes, minus FRI. That verdict must equal `ml-dsa`'s.
//! `tests/prove.rs` and `tests/vectors.rs` cover the FRI side on accepted vectors.
//!
//! Single-key batches of three signatures, one of them mutated, replaced by another key's
//! signature, or claimed under another key, go through the single-key shape: the AIR's verdict
//! must equal the AND of the reference verdicts and of "every check is under the group's key".

use chronolog_mldsa_air::common::{EF, F};
use chronolog_mldsa_air::layout::{statement_digest, Batch, Shape};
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
    air_accepts_batch(Shape::distinct(1), &[(pk.to_vec(), *mu, sig.to_vec())])
}

/// The AIR's verdict on a batch of `shape` (no proof). The cheating prover verifies each
/// signature under its key group's key (the leader's key-derived values, which is all the group's
/// buses can carry) and puts the check's own claimed `tr` into the statement, so `D` is the
/// verifier's digest of the triples.
fn air_accepts_batch(shape: Shape, triples: &[(Vec<u8>, [u8; 64], Vec<u8>)]) -> bool {
    let per_key = shape.per_key();
    let mut wits = Vec::with_capacity(triples.len());
    for (s, (pk, mu, sig)) in triples.iter().enumerate() {
        let Ok(mut w) = mldsa::witness_unchecked(&triples[s - s % per_key].0, mu, sig) else {
            // Structurally unprovable (ExpandA or SampleInBall beyond the fixed budget).
            return false;
        };
        w.tr = mldsa::shake(mldsa::SHAKE256_RATE, pk, 64);
        w.pk = pk.clone();
        wits.push(w);
    }
    let batch = Batch::new(wits);
    assert_eq!(batch.digest, statement_digest(triples));
    let (layout, airs) = prover::tables_for(shape);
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

/// Bus mismatches are reported by panicking inside check_lookups; keep them off stderr.
fn quiet_lookup_panics() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !info.to_string().contains("Lookup mismatch") {
            hook(info)
        }
    }));
}

#[test]
fn air_matches_reference() {
    quiet_lookup_panics();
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

struct BatchCase {
    name: String,
    triples: Vec<(Vec<u8>, [u8; 64], Vec<u8>)>,
    /// The reference verdict per triple.
    oks: Vec<bool>,
}

/// Three signatures by one key per batch; one (the victim, at a random index) gets one of the
/// mutations of [`random_cases`], is replaced by a valid signature under another key, or is
/// claimed under another key (`(pk', µ, sig)`, the group's signature).
fn single_key_cases(keys: usize) -> Vec<BatchCase> {
    let mut rng = Rng(0xD1B54A32D192ED03);
    let signer = |rng: &mut Rng| {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&rng.next().to_le_bytes());
        SigningKey::<MlDsa65>::from_seed(&Seed::from(seed))
    };
    let mut out = Vec::new();
    for k in 0..keys {
        let sk = signer(&mut rng);
        let vk = sk.verifying_key();
        let pk = vk.encode().to_vec();
        let msgs: Vec<Vec<u8>> = (0..3).map(|i| format!("chronolog/fact/v1 {k}.{i} {}", rng.next()).into_bytes()).collect();
        let sigs: Vec<Vec<u8>> =
            msgs.iter().map(|m| sk.expanded_key().sign_deterministic(m, CTX).unwrap().encode().to_vec()).collect();
        let honest: Vec<_> = (0..3).map(|i| (pk.clone(), mldsa::mu_for(&pk, CTX, &msgs[i]), sigs[i].clone())).collect();
        let oks: Vec<bool> = (0..3).map(|i| reference(&vk, &msgs[i], &sigs[i])).collect();
        out.push(BatchCase { name: format!("k{k} valid"), triples: honest.clone(), oks: oks.clone() });
        let mut mutated = |name: String, v: usize, triple: (Vec<u8>, [u8; 64], Vec<u8>), ok: bool| {
            let mut triples = honest.clone();
            let mut o = oks.clone();
            triples[v] = triple;
            o[v] = ok;
            out.push(BatchCase { name: format!("k{k} #{v} {name}"), triples, oks: o });
        };
        for (region, lo, hi) in [("ctilde", 0, 48), ("z", 48, 3248), ("hint", 3248, 3303), ("cuts", 3303, 3309)] {
            let v = rng.below(3);
            let mut bad = sigs[v].clone();
            let at = lo + rng.below(hi - lo);
            bad[at] ^= 1 << rng.below(8);
            let ok = reference(&vk, &msgs[v], &bad);
            mutated(format!("{region}@{at}"), v, (pk.clone(), honest[v].1, bad), ok);
        }
        let v = rng.below(3);
        let mut bad_pk = pk.clone();
        let at = rng.below(bad_pk.len());
        bad_pk[at] ^= 1 << rng.below(8);
        let bad_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(bad_pk.as_slice().try_into().unwrap());
        let ok = reference(&bad_vk, &msgs[v], &sigs[v]);
        mutated(format!("pk@{at}"), v, (bad_pk.clone(), mldsa::mu_for(&bad_pk, CTX, &msgs[v]), sigs[v].clone()), ok);
        let v = rng.below(3);
        let other = b"chronolog/fact/v1 other".to_vec();
        let ok = reference(&vk, &other, &sigs[v]);
        mutated("message".into(), v, (pk.clone(), mldsa::mu_for(&pk, CTX, &other), sigs[v].clone()), ok);
        // A valid signature under another key: every reference verdict is true, but the batch is
        // not single-key.
        let v = rng.below(3);
        let sk2 = signer(&mut rng);
        let vk2 = sk2.verifying_key();
        let pk2 = vk2.encode().to_vec();
        let sig2 = sk2.expanded_key().sign_deterministic(&msgs[v], CTX).unwrap().encode().to_vec();
        let ok = reference(&vk2, &msgs[v], &sig2);
        mutated("foreign key".into(), v, (pk2.clone(), mldsa::mu_for(&pk2, CTX, &msgs[v]), sig2), ok);
        // The group's signature, claimed under that other key: FIPS 204 rejects it; in the
        // circuit only the tr binding does (for a member; a leader's key is the group's).
        let v = 1 + rng.below(2);
        let ok = reference(&vk2, &msgs[v], &sigs[v]);
        mutated("claimed under another key".into(), v, (pk2.clone(), honest[v].1, sigs[v].clone()), ok);
    }
    out
}

#[test]
fn single_key_air_matches_reference() {
    quiet_lookup_panics();
    let cases = single_key_cases(12);
    let expected = |c: &BatchCase| c.oks.iter().all(|&ok| ok) && c.triples.iter().all(|t| t.0 == c.triples[0].0);
    let accepted = cases.iter().filter(|c| expected(c)).count();
    assert!(accepted >= 12 && accepted < cases.len(), "both verdicts are exercised");
    assert!(cases.iter().any(|c| c.oks.iter().all(|&ok| ok) && !expected(c)), "a foreign-key batch is exercised");
    let mismatches: Vec<String> = cases
        .par_iter()
        .filter_map(|c| {
            for (i, (pk, mu, sig)) in c.triples.iter().enumerate() {
                assert_eq!(mldsa::verify(pk, mu, sig), c.oks[i], "{} #{i}: reference modules disagree", c.name);
            }
            let air = air_accepts_batch(Shape::single_key(3), &c.triples);
            (air != expected(c)).then(|| format!("{}: expected {} AIR {}", c.name, expected(c), air))
        })
        .collect();
    eprintln!("{} single-key batches, {} accepted", cases.len(), accepted);
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
