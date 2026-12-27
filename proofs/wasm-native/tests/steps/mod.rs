//! A system of one small chip, and proofs of it.

use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Lin},
    system::System,
};
use rand::{SeedableRng, rngs::StdRng};

#[allow(dead_code)]
pub const STATE: u64 = 1;
/// `x * k + n` for the n-th row, by integers and with a product in the field beside it.
pub fn step(products: bool) -> Chip {
    let mut c = Chip::new("step");
    let [on, n, x, k] = std::array::from_fn(|_| c.input());
    let low = if products {
        c.mul(&x, &k).0
    } else {
        c.add(&x, &k)
    };
    let sum = c.add(&low, &n);
    let next = c.add_carries(&n, &Lin::default(), &on).0;
    if !products {
        c.mul_field(&[x.clone(), k.clone()], &[k.clone(), n.clone()]);
    }
    c.flush(false, STATE, &on, vec![n, x]);
    c.flush(true, STATE, &on, vec![next, sum]);
    c
}

pub fn run(products: bool, shards: usize) -> (System, Boundary, Vec<Vec<u8>>) {
    run_with(products, shards, 1)
}

/// The same with another seed for what the prover draws.
#[allow(dead_code)]
pub fn run_with(products: bool, shards: usize, seed: u64) -> (System, Boundary, Vec<Vec<u8>>) {
    run_of(&[7], products, shards, seed)
}

/// The same with a statement beside the boundary.
#[allow(dead_code)]
pub fn run_of(
    statement: &[u64],
    products: bool,
    shards: usize,
    seed: u64,
) -> (System, Boundary, Vec<Vec<u8>>) {
    let log = 7;
    let system = System::new(vec![(step(products), log)], 2, false, shards);
    let mut x = 3u64;
    let mut inputs = vec![];
    for n in 0..(shards << log) as u64 {
        let k = n ^ 0x1234_5678_9abc;
        inputs.push([1, n, x, k]);
        x = if products {
            x.wrapping_mul(k)
        } else {
            x.wrapping_add(k)
        }
        .wrapping_add(n);
    }
    let boundary = Boundary {
        push: vec![(STATE, vec![0, 3])],
        pull: vec![(STATE, vec![(shards << log) as u64, x])],
    };
    let columns = |shard: usize| {
        let rows = &inputs[shard << log..][..1 << log];
        vec![step(products).fill(rows.as_flattened(), log)]
    };
    let proof = system.prove(statement, &boundary, columns, StdRng::seed_from_u64(seed));
    system.verify(statement, &boundary, &proof).unwrap();
    (system, boundary, proof)
}

/// 128 rows from any state on: the system, the state they come to, and the proof.
#[allow(dead_code)]
pub fn run_from(from: [u64; 2], seed: u64) -> (System, [u64; 2], Vec<Vec<u8>>) {
    let log = 7;
    let system = System::new(vec![(step(false), log)], 2, false, 1);
    let ([mut n, mut x], mut rows) = (from, vec![]);
    for _ in 0..1 << log {
        let k = n ^ 0x1234_5678_9abc;
        rows.extend([1, n, x, k]);
        (n, x) = (n + 1, x.wrapping_add(k).wrapping_add(n));
    }
    let boundary = Boundary {
        push: vec![(STATE, from.to_vec())],
        pull: vec![(STATE, vec![n, x])],
    };
    let columns = |_| vec![step(false).fill(&rows, log)];
    let proof = system.prove(&[], &boundary, columns, StdRng::seed_from_u64(seed));
    system.verify(&[], &boundary, &proof).unwrap();
    (system, [n, x], proof)
}
