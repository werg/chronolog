//! Measure setup, witness, prove and verify time and proof size for batches.
//! `cargo run --release --example bench -- 1 10 13`
use std::time::Instant;

use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, Security, Setup};
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};

fn entries(n: usize) -> Vec<(Vec<u8>, [u8; 64], Vec<u8>)> {
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
            let pk = sk.verifying_key().encode().to_vec();
            let msg = format!("chronolog/fact/v1 ballot {i}").into_bytes();
            let ctx = b"chronolog/ML-DSA-65/v1";
            let sig = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
            (pk.clone(), mldsa::mu_for(&pk, ctx, &msg), sig)
        })
        .collect()
}

fn main() {
    for arg in std::env::args().skip(1) {
        if let Some((total, shard)) = arg.split_once('/') {
            sharded(total.parse().unwrap(), shard.parse().unwrap());
            continue;
        }
        let n: usize = arg.parse().unwrap();
        let es = entries(n);
        let t = Instant::now();
        let setup = Setup::new(n, Security::Standard);
        let setup_s = t.elapsed().as_secs_f64();
        if std::env::var("SHAPE").is_ok() {
            for (name, h, w, pw) in setup.shape() {
                eprintln!("  {name:12} rows {h:8} main {w:5} prep {pw:4}");
            }
        }
        let t = Instant::now();
        let batch = prover::batch(&es).unwrap();
        let ts = prover::traces(&setup, &batch);
        let wit_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = prover::prove_traces(&setup, &batch, &ts);
        let prove_s = t.elapsed().as_secs_f64();
        drop(ts);
        let bytes = prover::proof_bytes(&proof);
        let t = Instant::now();
        prover::verify(&setup, &proof, &batch.digest).unwrap();
        let verify_s = t.elapsed().as_secs_f64();
        println!(
            "n={n} perms={} setup={setup_s:.2}s witness+traces={wit_s:.2}s prove={prove_s:.2}s ({:.2}s/sig) proof={} B verify={verify_s:.3}s",
            setup.layout.perms(),
            prove_s / n as f64,
            bytes.len()
        );
    }
}

/// `total` signatures as consecutive proofs of at most `shard` each (one setup per shard size).
fn sharded(total: usize, shard: usize) {
    let es = entries(total);
    let (mut wit, mut prove, mut verify, mut bytes, mut setup_s) = (0.0, 0.0, 0.0, 0usize, 0.0);
    let mut setups: std::collections::HashMap<usize, Setup> = Default::default();
    for chunk in es.chunks(shard) {
        let n = chunk.len();
        let t = Instant::now();
        let setup = setups.entry(n).or_insert_with(|| Setup::new(n, Security::Standard));
        setup_s += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let batch = prover::batch(chunk).unwrap();
        let ts = prover::traces(setup, &batch);
        wit += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = prover::prove_traces(setup, &batch, &ts);
        prove += t.elapsed().as_secs_f64();
        drop(ts);
        bytes += prover::proof_bytes(&proof).len();
        let t = Instant::now();
        prover::verify(setup, &proof, &batch.digest).unwrap();
        verify += t.elapsed().as_secs_f64();
        eprintln!("  shard of {n}: prove so far {prove:.1}s");
    }
    println!(
        "n={total} as {} proofs of <= {shard}: setup={setup_s:.2}s witness+traces={wit:.2}s prove={prove:.2}s ({:.2}s/sig) proofs={bytes} B verify={verify:.3}s",
        total.div_ceil(shard),
        prove / total as f64
    );
}
