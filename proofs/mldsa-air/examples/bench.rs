//! Measure setup, witness, prove and verify time and proof size for batches.
//! `cargo run --release --example bench -- 1 10 13 13k1`: `13` is 13 signatures under distinct
//! keys, `13k1` 13 signatures by one key (the single-key shape), `26/13` 26 signatures as
//! proofs of at most 13.
use std::time::Instant;

use chronolog_mldsa_air::layout::Shape;
use chronolog_mldsa_air::mldsa;
use chronolog_mldsa_air::prover::{self, Params, Setup};
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};

fn entries(n: usize) -> Vec<(Vec<u8>, [u8; 64], Vec<u8>)> {
    entries_by(n, n)
}

/// `n` signatures by `keys` signers, round-robin.
fn entries_by(n: usize, keys: usize) -> Vec<(Vec<u8>, [u8; 64], Vec<u8>)> {
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&((i % keys) as u64 + 1).to_le_bytes());
            let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
            let pk = sk.verifying_key().encode().to_vec();
            let msg = format!("chronolog/fact/v1 ballot {i}").into_bytes();
            let ctx = b"chronolog/ML-DSA-65/v1";
            let sig = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
            (pk.clone(), mldsa::mu_for(&pk, ctx, &msg), sig)
        })
        .collect()
}

/// `MLDSA_PARAMS=<name>` picks a named set (default zk-b2); `MLDSA_*` knobs override it.
fn bench_params() -> Params {
    let base = match std::env::var("MLDSA_PARAMS") {
        Ok(name) => *Params::ALL.iter().find(|p| p.name == name).expect("unknown parameter set"),
        Err(_) => Params::ZK,
    };
    Params::from_env(base)
}

fn main() {
    let params = bench_params();
    eprintln!("{params:?}");
    for arg in std::env::args().skip(1) {
        if let Some((total, shard)) = arg.split_once('/') {
            sharded(total.parse().unwrap(), shard.parse().unwrap(), params);
            continue;
        }
        // `13k1`: 13 signatures by one key; `13`: 13 keys.
        let (n, keys): (usize, usize) = match arg.split_once('k') {
            Some((n, k)) => (n.parse().unwrap(), k.parse().unwrap()),
            None => (arg.parse().unwrap(), arg.parse().unwrap()),
        };
        let shape = match keys {
            1 => Shape::single_key(n),
            k if k == n => Shape::distinct(n),
            _ => panic!("{arg}: the pinned shapes are n keys or one key"),
        };
        let es = entries_by(n, keys);
        let t = Instant::now();
        let setup = Setup::new(shape, params);
        let setup_s = t.elapsed().as_secs_f64();
        if std::env::var("SHAPE").is_ok() {
            for ((name, h, w, pw), l) in setup.shape().into_iter().zip(setup.lookup_columns()) {
                eprintln!("  {name:12} rows {h:8} main {w:5} prep {pw:4} lookups {l:4}");
            }
        }
        let t = Instant::now();
        let batch = prover::batch_for(shape, &es).unwrap();
        let ts = prover::traces(&setup, &batch);
        let wit_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = prover::prove_traces(&setup, &batch, &ts);
        let prove_s = t.elapsed().as_secs_f64();
        drop(ts);
        let bytes = prover::proof_bytes(&setup, &proof);
        if std::env::var("SECURITY").is_ok() {
            let r = chronolog_mldsa_air::security::report(&setup, &proof);
            eprintln!("  security: {} (log n {}, constraints {}, batched {}, logup N 2^{:.1})", r.summary(), r.log_trace_length, r.num_constraints, r.num_batched_functions, r.logup_denominators.log2());
            for t in r.proven.udr.terms() { eprintln!("    udr {} {:.1}", t.label, t.bits.bits()); }
            if let Some(l) = &r.proven.ldr { eprintln!("    ldr {:?}", l.regime); for t in l.terms() { eprintln!("    ldr {} {:.1}", t.label, t.bits.bits()); } }
            for t in r.conjectured.terms() { eprintln!("    conj {} {:.1}", t.label, t.bits.bits()); }
        }
        if let Ok(dir) = std::env::var("MLDSA_OUT") {
            let k = if shape.single_key { "k1" } else { "" };
            let base = format!("{dir}/{}-n{n}{k}", setup.params.name);
            std::fs::write(format!("{base}.proof"), &bytes).unwrap();
            std::fs::write(format!("{base}.digest"), hex::encode(batch.digest)).unwrap();
        }
        if std::env::var("BREAKDOWN").is_ok() {
            breakdown(&proof);
        }
        let t = Instant::now();
        prover::verify(&setup, &proof, &batch.digest).unwrap();
        let verify_s = t.elapsed().as_secs_f64();
        println!(
            "n={arg} perms={} setup={setup_s:.2}s witness+traces={wit_s:.2}s prove={prove_s:.2}s ({:.2}s/sig) proof={} B verify={verify_s:.3}s",
            setup.layout.perms(),
            prove_s / n as f64,
            bytes.len()
        );
    }
}

/// `total` signatures as consecutive proofs of at most `shard` each (one setup per shard size).
fn sharded(total: usize, shard: usize, params: Params) {
    let es = entries(total);
    let (mut wit, mut prove, mut verify, mut bytes, mut setup_s) = (0.0, 0.0, 0.0, 0usize, 0.0);
    let mut setups: std::collections::HashMap<usize, Setup> = Default::default();
    for chunk in es.chunks(shard) {
        let n = chunk.len();
        let t = Instant::now();
        let setup = setups.entry(n).or_insert_with(|| Setup::new(n, params));
        setup_s += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let batch = prover::batch(chunk).unwrap();
        let ts = prover::traces(setup, &batch);
        wit += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = prover::prove_traces(setup, &batch, &ts);
        prove += t.elapsed().as_secs_f64();
        drop(ts);
        bytes += prover::proof_bytes(&setup, &proof).len();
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

/// Bytes per proof part.
fn breakdown(proof: &prover::Proof) {
    fn b<T: serde::Serialize>(t: &T) -> usize {
        postcard::to_allocvec(t).unwrap().len()
    }
    macro_rules! fri {
        ($p:expr, $fri:expr, $extra:expr) => {{
            let fri = $fri;
            eprintln!(
                "  commitments {} ood-values {} hiding-openings {} fri: input {} commit-phase {} final {}",
                b(&$p.commitments), b(&$p.opened_values), $extra, b(&fri.input_openings),
                b(&fri.commit_phase_openings), b(&fri.final_poly)
            );
            for (i, o) in fri.input_openings.iter().enumerate() {
                eprintln!("    input round {i}: values {} proof {}", b(&o.opened_values), b(&o.opening_proof));
            }
            for (i, o) in fri.commit_phase_openings.iter().enumerate() {
                eprintln!("    fold round {i}: values {} proof {}", b(&o.sibling_values), b(&o.opening_proof));
            }
        }};
    }
    match proof {
        prover::Proof::Zk(p) => fri!(p, &p.opening_proof.1, b(&p.opening_proof.0)),
        prover::Proof::Public(p) => fri!(p, &p.opening_proof, 0),
    }
}
