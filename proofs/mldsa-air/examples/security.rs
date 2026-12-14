//! Security of FRI/grinding choices over a real proof's shape:
//! `cargo run --release --example security -- <n> <log_blowup> <zk 0|1>`.
//! Proves once with two queries (shapes do not depend on the query count), then evaluates
//! the proven, conjectured and legacy composites for a grid of queries and grinding bits.
use chronolog_mldsa_air::prover::{self, Params, Setup};
use chronolog_mldsa_air::security::report_for;
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, b, zk) = (a[0], a[1], a[2] != 0);
    let es: Vec<_> = (0..n)
        .map(|i| {
            let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from([i as u8 + 1; 32]));
            let pk = sk.verifying_key().encode().to_vec();
            let sig = sk.expanded_key().sign_deterministic(b"m", b"").unwrap().encode().to_vec();
            (pk.clone(), chronolog_mldsa_air::mldsa::mu_for(&pk, b"", b"m"), sig)
        })
        .collect();
    let base = Params { zk, log_blowup: b, num_queries: 2, query_pow: 1, id: 0xFF, ..Params::ZK };
    let setup = Setup::new(n, base);
    let batch = prover::batch(&es).unwrap();
    let proof = prover::prove(&setup, &batch);
    println!("n={n} log_blowup={b} zk={zk}");
    for q in [25, 34, 40, 50, 60, 75, 84, 100, 120, 140, 160, 200] {
        for pow in [0, 16, 20] {
            let p = Params { num_queries: q, query_pow: pow, batch_pow: pow, lookup_pow: pow, ood_pow: pow, commit_pow: 0, ..base };
            let r = report_for(&setup, &proof, &p);
            println!("q={q:3} pow={pow:2}: {}", r.summary());
        }
    }
}
