//! End-to-end: real signatures prove and verify; the buses balance.
use chronolog_mldsa_air::common::{EF, F};
use chronolog_mldsa_air::layout::statement_digest;
use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, Params, Setup, SPONGE};
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};
use p3_air::BaseAir;
use p3_lookup::debug_util::{check_lookups, LookupDebugInstance};
use p3_lookup::Lookups;

pub fn entries(n: usize) -> Vec<(Vec<u8>, [u8; 64], Vec<u8>)> {
    (0..n)
        .map(|i| {
            let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from([i as u8 + 1; 32]));
            let pk = sk.verifying_key().encode().to_vec();
            let msg = format!("fact {i}").into_bytes();
            let ctx = b"chronolog/ML-DSA-65/v1";
            let sig = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
            (pk.clone(), mldsa::mu_for(&pk, ctx, &msg), sig)
        })
        .collect()
}

#[test]
fn buses_balance_and_one_signature_proves() {
    let es = entries(1);
    let batch = prover::batch(&es).unwrap();
    assert_eq!(batch.digest, statement_digest(&es));
    let setup = Setup::new(1, Params::TESTING);
    let ts = prover::traces(&setup, &batch);
    let pv = prover::public_values(&batch.digest);
    let preps: Vec<_> = setup.airs.iter().map(|a| a.preprocessed_trace()).collect();
    let lookups: Vec<_> = setup.airs.iter().map(|a| Lookups::<F>::from_air::<EF, _>(a)).collect();
    let empty: Vec<F> = vec![];
    let instances: Vec<_> = (0..ts.len())
        .map(|i| LookupDebugInstance {
            main_trace: &ts[i],
            preprocessed_trace: &preps[i],
            public_values: if i == SPONGE { &pv } else { &empty },
            lookups: &lookups[i],
            permutation_challenges: &[],
        })
        .collect();
    check_lookups(&instances);
    let proof = prover::prove_traces(&setup, &batch, &ts);
    prover::verify(&setup, &proof, &batch.digest).unwrap();
    let mut wrong = batch.digest;
    wrong[0] ^= 1;
    assert!(prover::verify(&setup, &proof, &wrong).is_err());
}

fn tampered(table: usize, row: usize, col: usize) -> bool {
    let es = entries(1);
    let batch = prover::batch(&es).unwrap();
    let setup = Setup::new(1, Params::TESTING);
    let mut ts = prover::traces(&setup, &batch);
    let w = ts[table].width;
    ts[table].values[row * w + col] += F::from_u32(1);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let proof = prover::prove_traces(&setup, &batch, &ts);
        prover::verify(&setup, &proof, &batch.digest)
    }));
    matches!(r, Ok(Ok(())))
}

use p3_field::PrimeCharacteristicRing;

#[test]
fn tampered_traces_do_not_prove() {
    // A butterfly output limb, a sponge output byte, a pointwise input, a hint byte.
    for (table, row, col) in [(2, 100, 6), (1, 3, 9), (3, 7, 0), (10, 2, 0), (11, 5, 8)] {
        assert!(!tampered(table, row, col), "table {table} row {row} col {col} still proves");
    }
}

/// A verifier that builds its own setup (no shared state with the prover) accepts the envelope,
/// rejects a wrong digest, a flipped byte, and a mismatched mode; the envelope names its mode.
#[test]
fn independent_verifier_accepts_envelope() {
    let es = entries(1);
    let batch = prover::batch(&es).unwrap();
    for params in [Params::TESTING, Params::TESTING_PUBLIC] {
        let setup = Setup::new(1, params);
        let proof = prover::prove(&setup, &batch);
        let bytes = prover::proof_bytes(&setup, &proof);
        let verifier = Setup::verifier(1, params);
        let v = prover::verify_with(&verifier, &bytes, &batch.digest).expect("independent verifier");
        // The pinned-commitment setup derives the same common data and verifies too.
        let pinned = Setup::from_commitment(1, params, &verifier.commitment_bytes()).unwrap();
        assert_eq!(pinned.lookup_columns(), verifier.lookup_columns());
        assert_eq!(pinned.commitment_bytes(), setup.commitment_bytes(), "preprocessed commitment is deterministic");
        prover::verify_with(&pinned, &bytes, &batch.digest).expect("pinned verifier");
        assert_eq!(v.params.zk, params.zk);
        let mut wrong = batch.digest;
        wrong[63] ^= 1;
        assert!(prover::verify_with(&verifier, &bytes, &wrong).is_err());
        let mut flipped = bytes.clone();
        let at = flipped.len() / 2;
        flipped[at] ^= 1;
        assert!(prover::verify_with(&verifier, &flipped, &batch.digest).is_err());
        let other = Setup::verifier(1, if params.zk { Params::TESTING_PUBLIC } else { Params::TESTING });
        assert!(prover::verify_with(&other, &bytes, &batch.digest).is_err(), "mode is not interchangeable");
        // Testing parameters are never accepted from an envelope.
        assert!(prover::verify_envelope(&bytes, &batch.digest).is_err());
    }
}

/// The high-assurance sets prove and verify against the pinned keys, and the envelope's set id is
/// binding: relabelling a high-assurance proof as the default (same key, fewer queries) fails.
#[test]
fn high_assurance_sets_are_recorded_and_binding() {
    let es = entries(1);
    let batch = prover::batch(&es).unwrap();
    for (params, default) in [(Params::ZK_HA, Params::DEFAULT_HIDDEN), (Params::PUBLIC_HA, Params::PUBLIC)] {
        assert_eq!(params.key_id(), default.id, "{} shares {}'s key", params.name, default.name);
        let setup = Setup::new(1, params);
        let bytes = prover::proof_bytes(&setup, &prover::prove(&setup, &batch));
        let v = prover::verify_pinned(&bytes, &batch.digest).expect("pinned verify");
        assert_eq!((v.params.id, v.params.zk, v.n), (params.id, params.zk, 1));
        let mut relabelled = bytes.clone();
        relabelled[8] = default.id;
        assert!(prover::verify_pinned(&relabelled, &batch.digest).is_err(), "{} relabelled as {}", params.name, default.name);
    }
}
