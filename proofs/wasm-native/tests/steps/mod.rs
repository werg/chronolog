//! A system of one small chip, and proofs of it.

use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Lin},
    system::System,
};
use rand::{SeedableRng, rngs::StdRng};

#[allow(dead_code)]
pub const STATE: u64 = 1;
const NOTE: u64 = 2;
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

#[allow(dead_code)]
pub fn run(products: bool, shards: usize) -> (System, Boundary, Vec<Vec<u8>>) {
    run_with(products, shards, 1)
}

/// The same with another seed for what the prover draws.
#[allow(dead_code)]
pub fn run_with(products: bool, shards: usize, seed: u64) -> (System, Boundary, Vec<Vec<u8>>) {
    run_of(&[7], products, None, shards, seed)
}

/// A table with words that are pinned, and which is even by itself.
fn note() -> Chip {
    let mut c = Chip::new("note");
    let x = c.input();
    let [on, n] = std::array::from_fn(|_| c.pinned());
    c.flush(false, NOTE, &on, vec![n.clone(), x.clone()]);
    c.flush(true, NOTE, &on, vec![n, x]);
    c.finish()
}

/// The same with a statement beside the boundary, and maybe with a table that has pinned columns, one with this word.
#[allow(dead_code)]
pub fn run_of(
    statement: &[u64],
    products: bool,
    pinned: Option<u64>,
    shards: usize,
    seed: u64,
) -> (System, Boundary, Vec<Vec<u8>>) {
    run_as(statement, products, pinned, shards, seed, false)
}
#[allow(dead_code)]
pub fn run_as(
    statement: &[u64],
    products: bool,
    pinned: Option<u64>,
    shards: usize,
    seed: u64,
    hiding: bool,
) -> (System, Boundary, Vec<Vec<u8>>) {
    let (system, boundary, proof) = run_after(statement, products, pinned, shards, seed, hiding, 0, None);
    system.verify(statement, &boundary, &proof).unwrap();
    (system, boundary, proof)
}

/// Makes the work for so many of the shards' commitments. What a prover does with it may be something else.
pub type Work<'a> = &'a dyn Fn(&dyn Fn(usize) -> Vec<u8>) -> Vec<u8>;
/// The same with work of so many bits before what the shards draw in common, which may be too little: nobody looks whether the proof holds.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn run_after(
    statement: &[u64],
    products: bool,
    pinned: Option<u64>,
    shards: usize,
    seed: u64,
    hiding: bool,
    bits: usize,
    work: Option<Work>,
) -> (System, Boundary, Vec<Vec<u8>>) {
    let log = 7;
    let mut chips = vec![(step(products), log)];
    if pinned.is_some() {
        chips.push((note(), 4));
    }
    let mut system = System::with_work(chips, 2, hiding, shards, bits);
    let pins = pinned.map(|word| {
        let pins = [1, 5, 1, word];
        (system.pin(&[vec![], pins.to_vec()]), pins)
    });
    if let Some((pinned, _)) = &pins {
        system = system.with_root(pinned.root);
    }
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
        let mut all = vec![step(products).fill(rows.as_flattened(), log)];
        all.extend(pins.iter().map(|(_, pins)| note().fill_pinned(pins, &[3, 4], 4)));
        all
    };
    let pinned: Vec<_> = pins.iter().map(|p| &p.0).collect();
    let rng = StdRng::seed_from_u64(seed);
    let proof = system.prove_by(&pinned, statement, &boundary, columns, work, rng);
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
