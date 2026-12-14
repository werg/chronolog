//! End-to-end: real signatures prove and verify; the buses balance.
use chronolog_mldsa_air::common::{EF, F};
use chronolog_mldsa_air::layout::statement_digest;
use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, Security, Setup, SPONGE};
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
    let setup = Setup::new(1, Security::Testing);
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
    let setup = Setup::new(1, Security::Testing);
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
    for (table, row, col) in [(2, 100, 6), (1, 3, 200), (3, 7, 0), (10, 2, 0), (11, 5, 8)] {
        assert!(!tampered(table, row, col), "table {table} row {row} col {col} still proves");
    }
}
