//! A long run doesn't keep its rows. What each shard gets of it is what it would get of one that does.

use chronolog_wasm_native::{
    machine::{Keep, Passes, Program, Run},
    stated::{self, Question},
};
use rand::{SeedableRng, rngs::StdRng};

#[test]
fn rows_made_again_are_the_same() {
    // Its beginning, middle and end use other chips, so that a shard has rows from far apart
    let module = wat::parse_str(
        r#"(module (memory (export "memory") 1 9)
            (func $sum (param $n i32) (result i64) (local $s i64)
                (loop $l
                    (local.set $s (i64.add (i64.mul (local.get $s) (i64.const 31)) (i64.extend_i32_u (local.get $n))))
                    (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
                (local.get $s))
            (func $fill (param $n i32)
                (loop $l
                    (i32.store offset=70001 (i32.shl (local.get $n) (i32.const 2)) (local.get $n))
                    (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1))))))
            (func (export "_start") (local $s i64)
                (local.set $s (call $sum (i32.const 20000)))
                (drop (memory.grow (i32.const 4)))
                (call $fill (i32.const 30000))
                (i64.store (i32.const 8) (i64.add (local.get $s) (call $sum (i32.const 20000))))))"#,
    )
    .unwrap();
    let program = stated::program(&module).unwrap();
    let of = Question {
        max_fuel: 1 << 24,
        max_memory: 1 << 20,
        ..Default::default()
    };
    let given = stated::given(None, &of);
    let run = |rows, snaps| program.passes(&given, 1 << 24, of.max_fuel, None, Keep { rows, snaps }).unwrap();
    let kept = run(usize::MAX, 512);
    // With the rows of the end and without, and with fewer places to go on from than it has pieces
    for long in [run(1 << 20, 512), run(0, 512), run(0, 2), run(0, 1)] {
        same(&program, &kept, &long);
    }
}

fn same(program: &Program, kept: &Run, long: &Run) {
    assert_eq!((kept.steps, &kept.shown), (long.steps, &long.shown));
    assert!(kept.steps > 4 << 16, "{}", kept.steps);
    assert_eq!(kept.n_rows(), long.n_rows());
    assert_eq!(kept.logs, long.logs);
    for n in [1, 3, 7] {
        let rng = || StdRng::seed_from_u64(1);
        let (kept, long) = (kept.split(program, n, &mut rng()), long.split(program, n, &mut rng()));
        // In order as the prover asks for them, which does it twice, and then in another
        for shard in (0..n).chain(0..n).chain((0..n).rev()) {
            for (kept, long) in kept.columns(shard).iter().zip(long.columns(shard)) {
                assert_eq!((kept.log_rows, &kept.words), (long.log_rows, &long.words));
            }
        }
    }
}
