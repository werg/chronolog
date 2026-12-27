//! A system of one small chip, and proofs of it.

use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Lin},
    system::System,
};
use rand::{SeedableRng, rngs::StdRng};

const STATE: u64 = 1;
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
        lines: vec![],
    };
    let columns = |shard: usize| {
        let rows = &inputs[shard << log..][..1 << log];
        vec![step(products).fill(rows.as_flattened(), log)]
    };
    let proof = system.prove(&[7], &boundary, columns, StdRng::seed_from_u64(1));
    system.verify(&[7], &boundary, &proof).unwrap();
    (system, boundary, proof)
}
