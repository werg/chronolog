//! Every instruction on vectors gives what the reference gives, on numbers at their limits and on others.

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::statement::{Invocation, Outcome};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::stated::{self, Question};
use rand::{Rng, SeedableRng, rng, rngs::StdRng};

fn asked() -> (Question, Invocation) {
    let of = || Invocation {
        cwd: "/".into(),
        max_fuel: 1 << 24,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    };
    let all = of().env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let question = Question {
        max_fuel: 1 << 24,
        max_memory: 1 << 20,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    };
    (question, of())
}
/// How it ended by the reference, if ours is the same run.
fn agree(what: &str, module: &[u8], prove: bool) -> Outcome {
    let (question, of) = asked();
    let done = exec::run(of, module).unwrap();
    let program = stated::program(module).unwrap();
    let (_, name, _) =
        stated::run(&program, None, &question, 1 << 24).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(
        name, done.stated.names.run,
        "{what}: {:?}",
        done.result.stdout
    );
    if prove {
        let proof = stated::prove(&program, None, &question, 1 << 24, 1 << 25, rng()).unwrap();
        assert_eq!(proof.run, name);
        stated::verify(&program, &proof).unwrap();
    }
    done.result.outcome
}
/// Two vectors of 64-bit halves for every case: such where lanes of every size are at their limits, and any.
fn operands() -> Vec<[u64; 4]> {
    let mut all = vec![];
    let ends = [
        0,
        u64::MAX,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8080_8080_8080_8080,
        0x7f7f_7f7f_7f7f_7f7f,
        0x8000_8000_8000_8000,
        0x7fff_7fff_7fff_7fff,
        0x8000_0000_8000_0000,
        0x7fff_ffff_7fff_ffff,
        0x0101_0101_0101_0101,
        0x0001_0001_0001_0001,
        0x807f_ff00_0180_00ff,
        0x00ff_ff00_8000_7fff,
    ];
    for (i, a) in ends.iter().enumerate() {
        for (j, b) in ends.iter().enumerate() {
            all.push([*a, *b, *b, ends[(i + j) % ends.len()]]);
        }
    }
    let mut rng = StdRng::seed_from_u64(9);
    for i in 0..60 {
        let mut v = [0; 4].map(|_: u64| rng.next_u64());
        // Small numbers, as they stand for lanes
        if i % 3 == 0 {
            v = v.map(|v| v & 0x1f1f_1f1f_1f1f_1f1f);
        }
        // Lanes that are the same in both
        if i % 3 == 1 {
            v[2] = v[0] ^ (0xff << (8 * (i % 8)));
        }
        all.push(v);
    }
    all
}
/// Lanes that are numbers of both formats at their limits: zeros, the least and the largest ones, halves, bounds of whole numbers, infinities and NaNs of all kinds.
fn floats() -> Vec<[u64; 4]> {
    let one = [
        0.0,
        1.0,
        0.5,
        1.5,
        2.5,
        0.49999999999999994,
        3.7,
        1e-45,
        1e-40,
        1.1754944e-38,
        3.4028235e38,
        16777217.0,
        8388608.5,
        2147483647.0,
        2147483648.0,
        4294967295.0,
        4294967296.0,
        2147483648.5,
        5e-324,
        2.2250738585072014e-308,
        f64::MAX,
        4503599627370496.5,
        f64::INFINITY,
        f64::NAN,
    ];
    let mut wide: Vec<u64> = one
        .iter()
        .flat_map(|v| [v.to_bits(), (-v).to_bits()])
        .collect();
    wide.extend([0x7ff0_0000_0000_0001, 0xfff8_0000_0000_0123]);
    let mut narrow: Vec<u32> = one
        .iter()
        .flat_map(|v| [*v as f32, -*v as f32])
        .map(f32::to_bits)
        .collect();
    narrow.extend([0x7f80_0001, 0xffc0_0123, 1, 0x807f_ffff, 0x3eff_ffff]);
    let (n, m) = (wide.len(), narrow.len());
    let mut all = vec![];
    for i in 0..n {
        for by in [0, 1, 2, 7, 22] {
            all.push([
                wide[i],
                wide[(i + 3) % n],
                wide[(i + by) % n],
                wide[(5 * i + by) % n],
            ]);
        }
    }
    for i in 0..m {
        for by in [0, 1, 2, 7, 22] {
            let two = |a: usize, b: usize| narrow[a % m] as u64 | (narrow[b % m] as u64) << 32;
            all.push([
                two(i, i + 1),
                two(i + 9, 3 * i),
                two(i + by, i + 1),
                two(5 * i + by, 7 * i),
            ]);
        }
    }
    all
}
fn hex(all: &[u64]) -> String {
    let bytes = all.iter().flat_map(|v| v.to_le_bytes());
    bytes.map(|b| format!("\\{b:02x}")).collect()
}
/// `body` works on the locals `$a` and `$b` and leaves a vector, once for every pair. All results are written out as letters.
fn over(cases: &[[u64; 4]], body: &str) -> Vec<u8> {
    let (n, data) = (cases.len(), hex(cases.as_flattened()));
    let text = format!(
        r#"(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 2) (data (i32.const 1024) "{data}")
      (func $of (param $a v128) (param $b v128) (param $n i32) (result v128) {body})
      (func (export "_start") (local $i i32) (local $x i32)
        (loop $l
          (v128.store (i32.add (i32.const 40000) (i32.shl (local.get $i) (i32.const 4)))
            (call $of (v128.load offset=1024 (i32.shl (local.get $i) (i32.const 5))) (v128.load offset=1040 (i32.shl (local.get $i) (i32.const 5))) (local.get $i)))
          (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const {n}))))
        (local.set $i (i32.const 0))
        (loop $l
          (local.set $x (i32.load8_u offset=40000 (local.get $i)))
          (i32.store8 offset=65536 (i32.shl (local.get $i) (i32.const 1)) (i32.add (i32.const 97) (i32.shr_u (local.get $x) (i32.const 4))))
          (i32.store8 offset=65537 (i32.shl (local.get $i) (i32.const 1)) (i32.add (i32.const 97) (i32.and (local.get $x) (i32.const 15))))
          (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const {}))))
        (i32.store (i32.const 0) (i32.const 65536)) (i32.store (i32.const 4) (i32.const {}))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#,
        16 * n,
        32 * n
    );
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{body}"))
}
fn same(what: &str, body: &str) {
    assert!(
        matches!(
            agree(what, &over(&operands(), body), false),
            Outcome::Exit(0)
        ),
        "{what}"
    );
    // The same with operands that are known before the run
    for [a, b, c, d] in [12, 45, 83, 200, 230].map(|i| operands()[i]) {
        let known = |v: &str, [x, y]: [u64; 2]| {
            (
                format!("(local.get ${v})"),
                format!("(v128.const i64x2 {x} {y})"),
            )
        };
        let mut body = body.to_string();
        for (from, to) in [known("a", [a, b]), known("b", [c, d])] {
            body = body.replace(&from, &to);
        }
        agree(what, &over(&[[0; 4]; 2], &body), false);
    }
}

fn of(shapes: &[&str], ops: &str) -> Vec<String> {
    let names = |s: &&str| {
        ops.split(' ')
            .map(|op| format!("{s}.{op}"))
            .collect::<Vec<_>>()
    };
    shapes.iter().flat_map(names).collect()
}
const COMPARED: &str = "eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u";

#[test]
fn of_two_vectors() {
    let small = ["i8x16", "i16x8"];
    let all = [
        of(&["i8x16", "i16x8", "i32x4"], COMPARED),
        of(&["i8x16", "i16x8", "i32x4"], "min_s min_u max_s max_u"),
        of(&["i8x16", "i16x8", "i32x4", "i64x2"], "add sub"),
        of(&["i16x8", "i32x4", "i64x2"], "mul"),
        of(&["i64x2"], "eq ne lt_s gt_s le_s ge_s"),
        of(&["v128"], "and andnot or xor"),
        of(&small, "add_sat_s add_sat_u sub_sat_s sub_sat_u avgr_u"),
        of(&["i8x16"], "swizzle narrow_i16x8_s narrow_i16x8_u"),
        of(&["i16x8"], "narrow_i32x4_s narrow_i32x4_u q15mulr_sat_s extmul_low_i8x16_s extmul_high_i8x16_s extmul_low_i8x16_u extmul_high_i8x16_u"),
        of(&["i32x4"], "dot_i16x8_s extmul_low_i16x8_s extmul_high_i16x8_s extmul_low_i16x8_u extmul_high_i16x8_u"),
        of(&["i64x2"], "extmul_low_i32x4_s extmul_high_i32x4_s extmul_low_i32x4_u extmul_high_i32x4_u"),
    ]
    .concat();
    assert_eq!(all.len(), 30 + 12 + 8 + 3 + 6 + 4 + 10 + 3 + 7 + 5 + 4);
    for op in all {
        same(&op, &format!("({op} (local.get $a) (local.get $b))"));
    }
}

#[test]
fn of_one_vector() {
    let all = [
        of(&["i8x16", "i16x8", "i32x4", "i64x2", "f32x4", "f64x2"], "abs neg"),
        of(&["v128"], "not"),
        of(&["i8x16"], "popcnt"),
        of(&["i16x8"], "extadd_pairwise_i8x16_s extadd_pairwise_i8x16_u extend_low_i8x16_s extend_high_i8x16_s extend_low_i8x16_u extend_high_i8x16_u"),
        of(&["i32x4"], "extadd_pairwise_i16x8_s extadd_pairwise_i16x8_u extend_low_i16x8_s extend_high_i16x8_s extend_low_i16x8_u extend_high_i16x8_u"),
        of(&["i64x2"], "extend_low_i32x4_s extend_high_i32x4_s extend_low_i32x4_u extend_high_i32x4_u"),
    ]
    .concat();
    for op in all {
        same(&op, &format!("({op} (local.get $a))"));
    }
    let bits = "(v128.bitselect (local.get $a) (local.get $b) (i32x4.splat (i32.mul (local.get $n) (i32.const 0x01020305))))";
    same("bitselect", bits);
    for op in [
        of(&["v128"], "any_true"),
        of(&["i8x16", "i16x8", "i32x4", "i64x2"], "all_true bitmask"),
    ]
    .concat()
    {
        same(&op, &format!("(i32x4.splat ({op} (local.get $a)))"));
        // All but one lane are something
        same(
            &op,
            &format!(
                "(i32x4.splat ({op} (i8x16.replace_lane 9 (v128.or (local.get $a) (i8x16.splat (i32.const 1))) (i32.const 0))))"
            ),
        );
    }
}

#[test]
fn of_floats() {
    let shapes = ["f32x4", "f64x2"];
    let two = "eq ne lt gt le ge add sub mul div min max pmin pmax";
    let one = "ceil floor trunc nearest sqrt";
    let mut all: Vec<_> = of(&shapes, two)
        .into_iter()
        .map(|op| format!("({op} (local.get $a) (local.get $b))"))
        .collect();
    let to = [
        of(
            &["f32x4"],
            "demote_f64x2_zero convert_i32x4_s convert_i32x4_u",
        ),
        of(
            &["f64x2"],
            "promote_low_f32x4 convert_low_i32x4_s convert_low_i32x4_u",
        ),
        of(
            &["i32x4"],
            "trunc_sat_f32x4_s trunc_sat_f32x4_u trunc_sat_f64x2_s_zero trunc_sat_f64x2_u_zero",
        ),
    ];
    let ones = of(&shapes, one).into_iter().chain(to.concat());
    all.extend(ones.map(|op| format!("({op} (local.get $a))")));
    assert_eq!(all.len(), 28 + 10 + 10);
    let cases = [floats(), operands()].concat();
    for body in all {
        assert!(
            matches!(agree(&body, &over(&cases, &body), false), Outcome::Exit(0)),
            "{body}"
        );
    }
}

#[test]
fn shifts_and_lanes() {
    for (shape, lanes) in [("i8x16", 16), ("i16x8", 8), ("i32x4", 4), ("i64x2", 2)] {
        for op in ["shl", "shr_s", "shr_u"] {
            // By any number, also a known one, and one that is too large
            same(op, &format!("({shape}.{op} (local.get $a) (local.get $n))"));
            for by in [0, 1, 7, 8, 15, 31, 33, 63, 200] {
                let what = format!("{shape}.{op} {by}");
                same(
                    &what,
                    &format!("({shape}.{op} (local.get $a) (i32.const {by}))"),
                );
            }
        }
        let n = if shape == "i64x2" {
            "(i64.mul (i64.extend_i32_u (local.get $n)) (i64.const 0x123456789abcdef1))"
        } else {
            "(i32.mul (local.get $n) (i32.const 0x9abcdef1))"
        };
        same(shape, &format!("({shape}.splat {n})"));
        for lane in 0..lanes {
            same(
                shape,
                &format!("({shape}.replace_lane {lane} (local.get $a) {n})"),
            );
            let to = if shape == "i64x2" { "i64x2" } else { "i32x4" };
            for sign in if lanes > 4 {
                vec!["_s", "_u"]
            } else {
                vec![""]
            } {
                same(
                    shape,
                    &format!("({to}.splat ({shape}.extract_lane{sign} {lane} (local.get $a)))"),
                );
            }
        }
    }
    for (shape, lanes, of) in [
        ("f32x4", 4, "f32.reinterpret_i32"),
        ("f64x2", 2, "f64.reinterpret_i64"),
    ] {
        let n = if lanes == 4 {
            "(local.get $n)"
        } else {
            "(i64.extend_i32_s (local.get $n))"
        };
        same(shape, &format!("({shape}.splat ({of} {n}))"));
        for lane in 0..lanes {
            same(
                shape,
                &format!("({shape}.replace_lane {lane} (local.get $a) ({of} {n}))"),
            );
            same(
                shape,
                &format!("({shape}.splat ({shape}.extract_lane {lane} (local.get $a)))"),
            );
        }
    }
    let mut rng = StdRng::seed_from_u64(4);
    let mut shuffles: Vec<[u8; 16]> = vec![
        std::array::from_fn(|i| i as u8),
        std::array::from_fn(|i| i as u8 + 16),
        std::array::from_fn(|i| 31 - i as u8),
        std::array::from_fn(|i| i as u8 + 7),
        [3; 16],
    ];
    shuffles.extend((0..12).map(|_| std::array::from_fn(|_| (rng.next_u32() % 32) as u8)));
    for lanes in shuffles {
        let l = lanes.map(|l| l.to_string()).join(" ");
        same(
            &l,
            &format!("(i8x16.shuffle {l} (local.get $a) (local.get $b))"),
        );
    }
}

/// Of the memory: every width at the last place that there is and at the next one.
#[test]
fn loads_and_stores() {
    let mut all = vec![
        ("v128.load".to_string(), 16),
        ("v128.store".to_string(), 16),
    ];
    for (op, n) in [("load8x8", 8), ("load16x4", 8), ("load32x2", 8)] {
        all.extend(["_s", "_u"].map(|s| (format!("v128.{op}{s}"), n)));
    }
    for (bits, n) in [(8, 1), (16, 2), (32, 4), (64, 8)] {
        all.push((format!("v128.load{bits}_splat"), n));
        for lane in [0, 16 / n - 1] {
            all.push((format!("v128.load{bits}_lane L{lane}"), n));
            all.push((format!("v128.store{bits}_lane L{lane}"), n));
        }
    }
    all.extend([
        ("v128.load32_zero".into(), 4),
        ("v128.load64_zero".into(), 8),
    ]);
    for (op, n) in all {
        let (op, lane) = op.split_once(" L").unwrap_or((&op, ""));
        let (store, by_lane) = (op.contains("store"), op.contains("_lane"));
        let last = 131072 - n;
        let of = |at: &str, offset: u32| {
            let v = if store || by_lane {
                "(local.get $a)"
            } else {
                ""
            };
            let access = format!("({op} offset={offset} {lane} {at} {v})");
            // What was written is read again, with what lies around it
            if store {
                format!(
                    "{access} (v128.xor (v128.load offset=100 (local.get $n)) (v128.load offset=108 (local.get $n)))"
                )
            } else {
                access
            }
        };
        same(op, &of("(local.get $n)", if store { 103 } else { 1021 }));
        for (at, offset, traps) in [
            (last, 0, false),
            (last + 1, 0, true),
            (last - 5, 5, false),
            (last - 5, 6, true),
            (131072, 0, true),
            (u32::MAX, 0, true),
            (u32::MAX - 7, 8, true),
            (0, u32::MAX, true),
        ] {
            let body = of(
                &format!("(i32.add (local.get $n) (i32.const {at}))"),
                offset,
            );
            let end = agree(op, &over(&[[7, 8, 9, 10]], &body), false);
            assert_eq!(matches!(end, Outcome::Trapped), traps, "{op} {at} {offset}");
        }
    }
}

#[test]
fn a_run_with_some_of_all_has_a_proof() {
    let cases = &operands()[180..200];
    let body = "(v128.xor (i8x16.swizzle (local.get $a) (local.get $b)) (i16x8.q15mulr_sat_s (i8x16.narrow_i16x8_s (local.get $a) (local.get $b)) (i8x16.shr_s (local.get $b) (local.get $n))))";
    agree("some of all", &over(cases, body), true);
    let body = "(f64x2.sqrt (f64x2.pmax (f64x2.mul (local.get $a) (local.get $b)) (f64x2.promote_low_f32x4 (f32x4.add (local.get $a) (local.get $b)))))";
    agree("of floats", &over(&floats()[100..120], body), true);
}
