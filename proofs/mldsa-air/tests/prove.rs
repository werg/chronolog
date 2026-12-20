//! End-to-end: real signatures prove and verify; the buses balance.
use chronolog_mldsa_air::common::{EF, F};
use chronolog_mldsa_air::layout::{statement_digest, Batch, Shape};
use chronolog_mldsa_air::mldsa::{self, Reject};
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

/// `n` signatures by the key from `seed`, on different messages.
pub fn one_key_entries(n: usize, seed: u8) -> Vec<(Vec<u8>, [u8; 64], Vec<u8>)> {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from([seed; 32]));
    let pk = sk.verifying_key().encode().to_vec();
    (0..n)
        .map(|i| {
            let msg = format!("fact {seed}/{i}").into_bytes();
            let ctx = b"chronolog/ML-DSA-65/v1";
            let sig = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
            (pk.clone(), mldsa::mu_for(&pk, ctx, &msg), sig)
        })
        .collect()
}

/// Every bus balances on the batch's traces (panics otherwise).
fn check_buses(setup: &Setup, batch: &Batch, ts: &[p3_matrix::dense::RowMajorMatrix<F>]) {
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
}

#[test]
fn buses_balance_and_one_signature_proves() {
    let es = entries(1);
    let batch = prover::batch(&es).unwrap();
    assert_eq!(batch.digest, statement_digest(&es));
    let setup = Setup::new(1, Params::TESTING);
    let ts = prover::traces(&setup, &batch);
    check_buses(&setup, &batch, &ts);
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
        // One proof, one envelope: a trailing byte is refused
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(prover::verify_with(&verifier, &trailing, &batch.digest).unwrap_err(), "decode: trailing bytes");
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

/// Three signatures by one key prove once the key-derived work (tr, ExpandA, t1) under the
/// single-key shape; the digest is the same `D` as for distinct keys. An independent verifier
/// setup and a pinned-commitment setup accept; the distinct-key setup does not take the proof.
#[test]
fn single_key_batch_proves_and_verifies() {
    let es = one_key_entries(3, 9);
    let shape = Shape::of(&es);
    assert_eq!(shape, Shape::single_key(3));
    let batch = prover::batch_for(shape, &es).unwrap();
    assert_eq!(batch.digest, statement_digest(&es), "D does not depend on the shape");
    let setup = Setup::new(shape, Params::TESTING);
    assert!(setup.layout.perms() < Setup::verifier(3, Params::TESTING).layout.perms() / 2);
    let ts = prover::traces(&setup, &batch);
    check_buses(&setup, &batch, &ts);
    let proof = prover::prove_traces(&setup, &batch, &ts);
    let bytes = prover::proof_bytes(&setup, &proof);
    assert_eq!(bytes[9], Shape::KIND_SINGLE_KEY);
    let verifier = Setup::verifier(shape, Params::TESTING);
    let v = prover::verify_with(&verifier, &bytes, &batch.digest).expect("independent verifier");
    assert_eq!((v.shape, v.n), (shape, 3));
    let pinned = Setup::from_commitment(shape, Params::TESTING, &verifier.commitment_bytes()).unwrap();
    prover::verify_with(&pinned, &bytes, &batch.digest).expect("pinned-commitment verifier");
    let mut wrong = batch.digest;
    wrong[5] ^= 1;
    assert!(prover::verify_with(&verifier, &bytes, &wrong).is_err());
    let distinct = Setup::verifier(3, Params::TESTING);
    assert!(prover::verify(&distinct, &proof, &batch.digest).is_err(), "a single-key proof is not a distinct-key proof");
    let mut relabelled = bytes.clone();
    relabelled[9] = Shape::KIND_DISTINCT;
    assert!(prover::verify_with(&distinct, &relabelled, &batch.digest).is_err());
}

/// The single-key shape verifies against the pinned keys (needs src/vk.rs regenerated by
/// `cargo run --release --example vk`), and its shape byte is binding.
#[test]
fn single_key_batch_verifies_pinned() {
    let es = one_key_entries(3, 11);
    let shape = Shape::single_key(3);
    let batch = prover::batch_for(shape, &es).unwrap();
    let setup = Setup::new(shape, Params::DEFAULT_HIDDEN);
    let bytes = prover::proof_bytes(&setup, &prover::prove(&setup, &batch));
    let v = prover::verify_pinned(&bytes, &batch.digest).expect("pinned verify");
    assert_eq!((v.params.id, v.shape, v.n), (Params::DEFAULT_HIDDEN.id, shape, 3));
    let mut relabelled = bytes.clone();
    relabelled[9] = Shape::KIND_DISTINCT;
    assert!(prover::verify_pinned(&relabelled, &batch.digest).is_err(), "shape relabelled as distinct");
}

/// Forged single-key batches do not prove. With a second signature under another key B,
/// `batch_for` refuses the batch, and the traces a cheating prover builds do not prove, whether
/// - the statement carries B's `tr` for that check (so `D` is the honest digest of the three
///   triples): the group's one `tr` owner cannot balance two values; or
/// - the statement carries the group's `tr` for every check, with the signature verified against
///   the group's key: `c̃' ≠ c̃`.
///
/// And a signature by the group's key claimed under B (`(pk_B, µ, sig_A)`, which FIPS 204
/// rejects), verified against the group's key with B's `tr` in the statement, does not prove:
/// only the `tr` binding (§2a of SOUNDNESS.md) refuses it.
#[test]
fn forged_single_key_batch_does_not_prove() {
    let a = one_key_entries(3, 21);
    let b = one_key_entries(2, 22);
    let pk_b = b[0].0.clone();
    let shape = Shape::single_key(3);
    let mut es = a.clone();
    es[1] = b[1].clone();
    assert_eq!(Shape::of(&es), Shape::distinct(3));
    assert!(matches!(prover::batch_for(shape, &es), Err((1, Reject::KeyMismatch))));
    // Each signature is valid under its own key, so the distinct-key batch is fine.
    assert!(prover::batch(&es).is_ok());
    let own_keys: Vec<_> = es.iter().map(|(pk, mu, sig)| mldsa::witness(pk, mu, sig).unwrap()).collect();
    let group_key: Vec<_> = es.iter().map(|(_, mu, sig)| mldsa::witness_unchecked(&a[0].0, mu, sig).unwrap()).collect();
    assert_ne!(group_key[1].ct.output, es[1].2[..48], "the second signature does not verify under the first key");

    let mut claimed = a.clone();
    claimed[1].0 = pk_b.clone();
    assert!(!mldsa::verify(&claimed[1].0, &claimed[1].1, &claimed[1].2));
    assert!(matches!(prover::batch_for(shape, &claimed), Err((1, Reject::KeyMismatch))));
    let mut relabelled: Vec<_> = a.iter().map(|(pk, mu, sig)| mldsa::witness(pk, mu, sig).unwrap()).collect();
    relabelled[1].tr = mldsa::shake(mldsa::SHAKE256_RATE, &pk_b, 64);
    relabelled[1].pk = pk_b.clone();

    let setup = Setup::new(shape, Params::TESTING);
    for (name, wits, digest) in [
        ("B's tr", own_keys, Some(statement_digest(&es))),
        ("the group's tr", group_key, None),
        ("a group signature claimed under B", relabelled, Some(statement_digest(&claimed))),
    ] {
        let batch = Batch::new(wits);
        if let Some(d) = digest {
            assert_eq!(batch.digest, d, "{name}: the forged statement is the verifier's D");
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let ts = prover::traces(&setup, &batch);
            let proof = prover::prove_traces(&setup, &batch, &ts);
            prover::verify(&setup, &proof, &batch.digest)
        }));
        assert!(!matches!(r, Ok(Ok(()))), "forged single-key batch ({name}) proves");
    }
}

/// The envelope header names the shape kind; unknown kinds, sizes outside 1..=MAX_SIGS and the
/// previous envelope version are refused. No proving.
#[test]
fn envelope_header_refuses_unknown_shapes() {
    let header = |kind: u8, n: u16| {
        let mut b = prover::MAGIC.to_vec();
        b.extend([Params::ZK.id, kind]);
        b.extend(n.to_le_bytes());
        b.extend([0u8; 8]);
        b
    };
    assert_eq!(prover::envelope_header(&header(0, 3)).unwrap(), (Params::ZK, Shape::distinct(3)));
    assert_eq!(prover::envelope_header(&header(1, 13)).unwrap(), (Params::ZK, Shape::single_key(13)));
    for (kind, n) in [(2, 3), (0xff, 3), (0, 0), (1, 0), (1, 4096), (0, u16::MAX)] {
        assert!(prover::envelope_header(&header(kind, n)).is_err(), "kind {kind} n {n}");
        assert!(matches!(prover::verify_pinned(&header(kind, n), &[0; 64]), Err(prover::VerifyError::Header(_))));
    }
    let mut v1 = header(0, 3);
    v1[7] = 1;
    assert!(prover::envelope_header(&v1).is_err(), "version 1 envelopes are refused");
    assert!(prover::envelope_header(&header(1, 3)[..11]).is_err(), "truncated header");
}
