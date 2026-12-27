//! How much of its stack a thread of the prover needs: one that waits takes on other work on top of its own, so what one task has there may lie there dozens of times.

use chronolog_wasm_native::stated::{self, Question};
use rand::rng;

/// Threads have 2 MB, and in a pool of 64 the levels are as many as they get. A thread that has too little ends the whole process.
#[test]
fn a_quarter_of_a_threads_stack_is_enough() {
    let module = wat::parse_str(
        r#"(module (memory (export "memory") 2) (func (export "_start") (local $n i32)
            (local.set $n (i32.const 300000))
            (loop $l
                (i32.store (i32.and (i32.mul (local.get $n) (i32.const 52)) (i32.const 0xfffc)) (local.get $n))
                (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#,
    );
    let program = stated::program(&module.unwrap()).unwrap();
    let of = Question { max_fuel: 1 << 28, max_memory: 1 << 20, ..Default::default() };
    let pool = rayon::ThreadPoolBuilder::new().num_threads(64).stack_size(512 << 10).build().unwrap();
    let proof = pool.install(|| stated::prove(&program, None, &of, 1 << 24, 1 << 27, rng())).unwrap();
    stated::verify(&program, &proof).unwrap();
}
