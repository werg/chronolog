//! Programs with floating point from beginning to end: what they compute is what the reference interpreter says, a proof of it holds, and none does of anything else.

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::{TargetArch, compile_module, exec};
use chronolog_wasm_native::{
    float, lower,
    machine::{Program, Run, Runs, Stop, chips, floats::*},
    stated::{self, Question},
    system::System,
};
use rand::{RngExt, SeedableRng, rng, rngs::StdRng};

fn lowered(text: &str) -> (Vec<u8>, Program) {
    let wasm = wat::parse_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let ir = compile_module(&wasm, 1 << 26, false, TargetArch::PortableIr).unwrap();
    (wasm, lower::lower(&ir).unwrap())
}
fn reference(wasm: &[u8], stdin: &[u8]) -> (String, u64) {
    let inv = Invocation {
        cwd: "/".into(),
        stdin: stdin.to_vec(),
        max_fuel: 1 << 40,
        max_memory_bytes: 1 << 26,
        intent_id: "42".repeat(32),
        ..Default::default()
    };
    let done = exec::run(inv, wasm).unwrap();
    (done.output(), done.result.wasm_ops)
}
/// Whether there is a proof of this run, open and with hiding.
fn holds(program: &Program, run: &Run) -> [bool; 2] {
    let used = chips().into_iter().zip(&run.logs);
    let used: Vec<_> = used.filter_map(|(c, log)| Some((c, (*log)?))).collect();
    let (columns, boundary) = (run.columns(), program.boundary(run, &run.shown));
    [false, true].map(|hiding| {
        let system = System::new(used.clone(), 1, hiding, 1);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let proof = system.prove(&[], &boundary, |_| columns.clone(), rng());
            system.verify(&[], &boundary, &proof).is_ok()
        }))
        .unwrap_or(false)
    })
}

/// Reads pairs of 8 bytes from its input, and writes 8 bytes for each. `body` leaves an `i64`, and has the two in locals `$a` and `$b`.
fn pairwise(body: &str) -> String {
    format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 64)
  (func $of (param $a i64) (param $b i64) (result i64) {body})
  (func (export "_start") (local $n i32) (local $i i32) (local $v i64) (local $k i32) (local $h i32)
    (block (loop
      (i32.store (i32.const 0) (i32.add (i32.const 4096) (local.get $n))) (i32.store (i32.const 4) (i32.const 1048576))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br_if 1 (i32.eqz (i32.load (i32.const 8))))
      (local.set $n (i32.add (local.get $n) (i32.load (i32.const 8))))
      (br 0)))
    (block (loop
      (br_if 1 (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $v (call $of (i64.load offset=4096 (local.get $i)) (i64.load offset=4104 (local.get $i))))
      (local.set $k (i32.const 0))
      (loop
        (local.set $h (i32.wrap_i64 (i64.and (local.get $v) (i64.const 15))))
        (i32.store8 offset=2097152 (i32.add (local.get $i) (local.get $k)) (i32.add (i32.const 65) (local.get $h)))
        (local.set $v (i64.shr_u (local.get $v) (i64.const 4)))
        (br_if 0 (i32.lt_u (local.tee $k (i32.add (local.get $k) (i32.const 1))) (i32.const 16))))
      (local.set $i (i32.add (local.get $i) (i32.const 16)))
      (br 0)))
    (i32.store (i32.const 0) (i32.const 2097152)) (i32.store (i32.const 4) (local.get $n))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#
    )
}

/// An instruction by its name, with as many operands as it takes.
fn applied(op: &str) -> String {
    let (to, name) = op.split_once('.').unwrap();
    let from = match name.rsplit_once('_') {
        _ if name.contains("_f32") => "f32",
        _ if name.contains("_f64") => "f64",
        _ if name.contains("_i32") => "i32",
        _ if name.contains("_i64") => "i64",
        _ => to,
    };
    let operand = |v: &str| match from {
        "i64" => format!("(local.get {v})"),
        "i32" => format!("(i32.wrap_i64 (local.get {v}))"),
        "f64" => format!("(f64.reinterpret_i64 (local.get {v}))"),
        _ => format!("(f32.reinterpret_i32 (i32.wrap_i64 (local.get {v})))"),
    };
    let compares = ["eq", "ne", "lt", "gt", "le", "ge"].contains(&name);
    let two = compares || ["add", "sub", "mul", "div", "min", "max", "copysign"].contains(&name);
    let second = if two { operand("$b") } else { String::new() };
    let v = format!("({op} {} {second})", operand("$a"));
    match to {
        _ if compares => format!("(i64.extend_i32_u {v})"),
        "i32" => format!("(i64.extend_i32_u {v})"),
        "f32" => format!("(i64.extend_i32_u (i32.reinterpret_f32 {v}))"),
        "f64" => format!("(i64.reinterpret_f64 {v})"),
        _ => v,
    }
}
fn takes_f32(op: &str) -> bool {
    op.contains("_f32") || op.starts_with("f32") && !op.contains('_')
}

const SAFE: [&str; 52] = [
    "f32.abs",
    "f32.neg",
    "f32.ceil",
    "f32.floor",
    "f32.trunc",
    "f32.nearest",
    "f32.sqrt",
    "f32.add",
    "f32.sub",
    "f32.mul",
    "f32.div",
    "f32.min",
    "f32.max",
    "f32.copysign",
    "f32.eq",
    "f32.ne",
    "f32.lt",
    "f32.gt",
    "f32.le",
    "f32.ge",
    "f64.abs",
    "f64.neg",
    "f64.ceil",
    "f64.floor",
    "f64.trunc",
    "f64.nearest",
    "f64.sqrt",
    "f64.add",
    "f64.sub",
    "f64.mul",
    "f64.div",
    "f64.min",
    "f64.max",
    "f64.copysign",
    "f64.eq",
    "f64.ne",
    "f64.lt",
    "f64.gt",
    "f64.le",
    "f64.ge",
    "f32.demote_f64",
    "f64.promote_f32",
    "f32.convert_i32_s",
    "f32.convert_i32_u",
    "f32.convert_i64_s",
    "f32.convert_i64_u",
    "f64.convert_i32_s",
    "f64.convert_i32_u",
    "f64.convert_i64_s",
    "f64.convert_i64_u",
    "i32.trunc_sat_f32_s",
    "i32.trunc_sat_f32_u",
];
const MORE: [&str; 6] = [
    "i32.trunc_sat_f64_s",
    "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f32_s",
    "i64.trunc_sat_f32_u",
    "i64.trunc_sat_f64_s",
    "i64.trunc_sat_f64_u",
];
const TRAPS: [&str; 8] = [
    "i32.trunc_f32_s",
    "i32.trunc_f32_u",
    "i32.trunc_f64_s",
    "i32.trunc_f64_u",
    "i64.trunc_f32_s",
    "i64.trunc_f32_u",
    "i64.trunc_f64_s",
    "i64.trunc_f64_u",
];

/// Numbers at the borders: of exponents and fractions, of whole numbers, NaNs of every kind, with both signs.
fn awkward(wide: bool) -> Vec<u64> {
    let (m, bias) = if wide { (52, 1023u64) } else { (23, 127) };
    let one = 1u64 << m;
    let near = [0, 1, 2, m - 1, m, m + 1, 31, 32, 62, 63, 64];
    let mut exponents: Vec<u64> = near
        .iter()
        .flat_map(|e| [bias + e, bias.saturating_sub(*e)])
        .collect();
    exponents.extend([0, 1, 2, m + 2, 2 * bias, 2 * bias + 1]);
    if wide {
        // Where an f32 begins and ends
        exponents.extend([-150i64, -149, -127, -126, 127, 128].map(|e| (1023 + e) as u64));
    }
    let fractions = [0, 1, one / 2 - 1, one / 2, one / 2 + 1, one - 1, one / 3];
    let mut all: Vec<u64> = exponents
        .iter()
        .flat_map(|e| fractions.map(|f| e << m | f))
        .collect();
    // Whole numbers with a half, and next to the last ones there are
    let whole = [
        0.5,
        1.5,
        2.5,
        2147483647.0,
        2147483647.5,
        2147483648.0,
        2147483648.5,
        2147483649.0,
        4294967295.0,
        4294967295.5,
        9.3e18,
    ];
    all.extend(whole.map(|v: f64| {
        if wide {
            v.to_bits()
        } else {
            (v as f32).to_bits() as u64
        }
    }));
    let sign = if wide { 1 << 63 } else { 1 << 31 };
    all.extend(all.clone().iter().map(|v| v | sign));
    all.sort_unstable();
    all.dedup();
    all
}
fn below(r: &mut StdRng, n: u64) -> u64 {
    r.random::<u64>() & (((1u128 << n) - 1) as u64)
}
/// Any bits, neighbours, whole numbers of any length, and sums with what lies beside half of the last place by one bit at any place.
fn random(r: &mut StdRng, wide: bool) -> [u64; 2] {
    let (m, bias, all) = if wide {
        (52, 1023, u64::MAX)
    } else {
        (23, 127, 0xffff_ffff)
    };
    let (a, b): (u64, u64) = (r.random(), r.random());
    let by = r.random_range(0..64);
    let float = |v: u64| {
        if wide {
            ((v as i64 >> by) as f64).to_bits()
        } else {
            ((v as i64 >> by) as f32).to_bits() as u64
        }
    };
    let pair = match r.random_range(0..6) {
        0 => [a, b],
        1 => [a, a ^ b >> by],
        2 => [float(a), float(b)],
        3 => [a >> by, b >> by],
        4 => [a & ((8 << m) - 1), b & ((8 << m) - 1)],
        _ => {
            let e = r.random_range(2 * m + 3..2 * bias - 1);
            let down = r.random_range(1..=m);
            let small =
                [(e - m - 1) << m | 1 << (m - down), (e - m - 1 - down) << m][r.random_range(0..2)];
            [
                e << m | below(r, m),
                small | (a & 1) << if wide { 63 } else { 31 },
            ]
        }
    };
    pair.map(|v| v & all)
}
fn seed() -> u64 {
    let seed = std::env::var("SEED").map_or_else(|_| rand::random(), |v| v.parse().unwrap());
    println!("SEED={seed}");
    seed
}
fn bytes(pairs: &[[u64; 2]]) -> Vec<u8> {
    pairs
        .iter()
        .flatten()
        .flat_map(|v| v.to_le_bytes())
        .collect()
}

fn agrees(op: &str, pairs: &[[u64; 2]], prove: bool) -> Run {
    let body = if op.starts_with('(') {
        op.into()
    } else {
        applied(op)
    };
    let (wasm, program) = lowered(&pairwise(&body));
    let stdin = bytes(pairs);
    let (output, fuel) = reference(&wasm, &stdin);
    let run = program.run(&lower::input(&[], &stdin), 1 << 30);
    let run = run.unwrap_or_else(|e| panic!("{op}: {e:?}, and the reference: {output:.200}"));
    let out = lower::output(&run.shown, 0);
    let out = String::from_utf8(out).unwrap();
    let theirs = output
        .split("\"stdout\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_eq!(out.len(), 16 * pairs.len(), "{op}: {output:.200}");
    for ((x, y), p) in out
        .as_bytes()
        .chunks(16)
        .zip(theirs.as_bytes().chunks(16))
        .zip(pairs)
    {
        assert_eq!(x, y, "{op} of {:#x} and {:#x}", p[0], p[1]);
    }
    let value = |key| run.shown.values.iter().find(|(k, _)| *k == key).unwrap().1;
    assert_eq!(value(lower::SHOWN_FUEL), fuel, "{op}");
    if prove {
        let used = chips()
            .into_iter()
            .zip(&run.logs)
            .filter(|(_, log)| log.is_some());
        for ((c, _), t) in used.zip(run.columns()) {
            c.check(&t).unwrap_or_else(|e| panic!("{op}: {e}"));
        }
        assert_eq!(holds(&program, &run), [true; 2], "{op}");
    }
    run
}

/// Every instruction that can't trap, with all awkward pairs that there is room for and as many random ones. A few of them are proved.
fn every(ops: &[&str]) {
    let mut r = StdRng::seed_from_u64(seed());
    let n = std::env::var("PAIRS").map_or(20_000, |v| v.parse().unwrap());
    for op in ops {
        let wide = !takes_f32(op);
        let all = awkward(wide);
        let mut pairs: Vec<[u64; 2]> = all.iter().map(|a| [*a, 0]).collect();
        pairs.extend((0..n).map(|_| {
            [
                all[r.random_range(0..all.len())],
                all[r.random_range(0..all.len())],
            ]
        }));
        pairs.extend((0..n).map(|_| random(&mut r, wide)));
        for part in pairs.chunks(4000) {
            agrees(op, part, false);
        }
        let few: Vec<_> = (0..60)
            .map(|_| pairs[r.random_range(0..pairs.len())])
            .collect();
        agrees(op, &few, true);
    }
}
#[test]
fn f32_as_in_the_reference() {
    every(&SAFE[..20]);
}
#[test]
fn f64_as_in_the_reference() {
    every(&SAFE[20..40]);
}
#[test]
fn conversions_as_in_the_reference() {
    every(&SAFE[40..]);
    every(&MORE);
}

/// What can't be a whole number ends the run where it ends by the reference, and nowhere else.
#[test]
fn conversions_that_trap() {
    let mut r = StdRng::seed_from_u64(seed());
    for op in TRAPS {
        let wide = !takes_f32(op);
        let saturates = op.replace("trunc_", "trunc_sat_");
        let (wasm, program) = lowered(&pairwise(&applied(op)));
        let mut all: Vec<[u64; 2]> = awkward(wide).into_iter().map(|a| [a, 0]).collect();
        all.extend((0..300).map(|_| random(&mut r, wide)));
        let (mut fine, mut traps) = (vec![], 0);
        for pair in all {
            let stdin = bytes(&[pair]);
            let ends = reference(&wasm, &stdin).0.contains("\"exitCode\":0");
            match program.run(&lower::input(&[], &stdin), 1 << 20) {
                Ok(_) => assert!(ends, "{op} of {:#x}", pair[0]),
                Err(Stop::Trap(_)) => assert!(!ends, "{op} of {:#x}", pair[0]),
                Err(e) => panic!("{e:?}"),
            }
            if ends { fine.push(pair) } else { traps += 1 }
        }
        assert!(
            traps > 20 && fine.len() > 100,
            "{op}: {traps} {}",
            fine.len()
        );
        agrees(op, &fine, false);
        agrees(&saturates, &fine, false);
        agrees(op, &fine[..40], true);
    }
}

/// Operands and results of an f32 in an f64 and the other way, constants, and values that only pass through.
#[test]
fn a_longer_calculation() {
    let body = r#"(local $x f64) (local $y f32) (local $i i32)
      (local.set $x (f64.convert_i64_s (local.get $a)))
      (local.set $y (f32.convert_i64_u (local.get $b)))
      (loop
        (local.set $x (f64.div (f64.add (local.get $x) (f64.promote_f32 (local.get $y))) (f64.const 1.7)))
        (local.set $y (f32.sqrt (f32.abs (f32.sub (local.get $y) (f32.demote_f64 (local.get $x))))))
        (if (f64.gt (local.get $x) (f64.const 1e6)) (then (local.set $x (f64.floor (f64.mul (local.get $x) (f64.const 0.001))))))
        (br_if 0 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 40))))
      (i64.xor (i64.reinterpret_f64 (select (local.get $x) (f64.const 0.5) (f32.lt (local.get $y) (f32.const 100))))
        (i64.shl (i64.extend_i32_u (i32.reinterpret_f32 (local.get $y))) (i64.const 7)))"#;
    let (wasm, program) = lowered(&pairwise(body));
    let stdin = bytes(&[[77, 1 << 40], [u64::MAX / 3, 5], [0, 0]]);
    let output = reference(&wasm, &stdin).0;
    let run = program.run(&lower::input(&[], &stdin), 1 << 24).unwrap();
    let out = String::from_utf8(lower::output(&run.shown, 0)).unwrap();
    assert!(
        output.contains(&format!("\"stdout\":\"{out}\"")),
        "{out} {output}"
    );
    assert_eq!(holds(&program, &run), [true; 2]);
}

/// Where the inputs of a row of these chips are: the constant, the operands, what the prover brings along, and the value before.
const HEAD: usize = 6;
const K: usize = HEAD;
const FOUND: usize = HEAD + 5;

/// One line, whose row whoever proves it may write as they like.
fn cheats(op: &str, pair: [u64; 2], lies: &[(&str, &dyn Fn(&mut [u64]))]) {
    let product = ["mul", "div", "sqrt"].iter().any(|of| op.contains(of));
    let class = if product {
        "float product"
    } else {
        "float sum"
    };
    let body = if op.starts_with('(') {
        op.into()
    } else {
        applied(op)
    };
    let (_, program) = lowered(&pairwise(&body));
    let stdin = bytes(&[pair]);
    let mut run = program.run(&lower::input(&[], &stdin), 1 << 20).unwrap();
    assert_eq!(holds(&program, &run), [true; 2], "{op}");
    let len = run.rows_of(class).len();
    for (what, lie) in lies {
        let mut other = run.clone();
        lie(&mut other.rows_of(class)[..len]);
        assert_eq!(holds(&program, &other), [false; 2], "{op}: {what}");
    }
}

/// The result isn't in a row but comes from it, so a wrong one needs another operand, another constant, or something else that the prover says it found.
#[test]
fn nothing_else_has_a_proof() {
    let f = f64::to_bits;
    let s = |v: f32| v.to_bits() as u64;
    // Half of the last place, to the even one; and what was found says it goes up instead
    let tie = [f(1.0), f(2f64.powi(-53))];
    cheats(
        "f64.add",
        tie,
        &[
            ("a tie to the odd one", &|r| r[FOUND] ^= 1 << 43),
            ("moved by one place less", &|r| {
                r[FOUND] = r[FOUND].wrapping_sub(1)
            }),
            ("another exponent", &|r| r[FOUND] ^= 1 << 31),
            ("the other sign", &|r| r[FOUND] ^= 1 << 51),
            ("an infinity", &|r| r[FOUND] ^= 3 << 45),
            ("a difference instead", &|r| {
                r[K] ^= sum::SUB;
                r[FOUND] = float::find_sum(r[K + 1], r[K + 3], r[K]);
            }),
            ("rounded to an f32", &|r| {
                r[K] = sum::F64_TO_F32;
                r[FOUND] = float::find_sum(r[K + 1], r[K + 3], r[K]);
            }),
            ("of f32", &|r| {
                r[K] = sum::F32;
                r[FOUND] = float::find_sum(r[K + 1], r[K + 3], r[K]);
            }),
            ("another operand", &|r| {
                r[K + 3] = f64::to_bits(2f64.powi(-52));
                r[FOUND] = float::find_sum(r[K + 1], r[K + 3], r[K]);
            }),
        ],
    );
    cheats(
        "f64.add",
        [0x7ff0_0000_0000_0123, f(1.0)],
        &[
            ("a NaN that keeps its payload", &|r| r[FOUND] ^= 1 << 47),
            ("a NaN with a sign", &|r| r[FOUND] ^= 1 << 51),
        ],
    );
    cheats(
        "f32.sub",
        [s(1.5), s(1.25)],
        &[
            ("an f64", &|r| r[K] ^= sum::TO_F32),
            ("not moved up", &|r| r[FOUND] ^= 7 << 14),
            ("high bits", &|r| r[K + 1] ^= 1 << 40),
        ],
    );
    cheats(
        "f64.mul",
        [f(0.1), f(0.3)],
        &[
            ("another rounding", &|r| r[FOUND + 1] ^= 1 << 15),
            ("a quotient", &|r| {
                r[K] = product::flags(product::DIV, false);
                let found = float::find_product(r[K + 1], r[K + 3], r[K]);
                r[FOUND..FOUND + 3].copy_from_slice(&found);
            }),
            ("an f32", &|r| {
                r[K] = product::flags(product::MUL, true);
                let found = float::find_product(r[K + 1], r[K + 3], r[K]);
                r[FOUND..FOUND + 3].copy_from_slice(&found);
            }),
        ],
    );
    cheats(
        "f64.div",
        [f(1.0), f(3.0)],
        &[
            ("a quotient one more", &|r| r[FOUND + 2] += 1),
            ("a quotient one less", &|r| r[FOUND + 2] -= 1),
            ("a quotient a last place more", &|r| r[FOUND + 2] += 1 << 11),
        ],
    );
    cheats(
        "f64.sqrt",
        [f(2.0), 0],
        &[
            ("a root one more", &|r| r[FOUND + 2] += 1),
            ("a root one less", &|r| r[FOUND + 2] -= 1),
            ("a root a last place more", &|r| r[FOUND + 2] += 1 << 11),
        ],
    );
    cheats(
        "f32.div",
        [s(0.0), s(0.0)],
        &[
            ("a number, though it is none", &|r| r[FOUND + 1] = 0),
            ("a NaN with a sign", &|r| r[FOUND + 1] ^= 1 << 23),
        ],
    );
}

/// A comparison as part of its branch, as it is and turned around, with registers and with a constant.
fn branches() -> Vec<(String, bool, String)> {
    let mut out = vec![];
    for t in ["f64", "f32"] {
        let operand = |v: &str| match t {
            "f64" => format!("(f64.reinterpret_i64 (local.get {v}))"),
            _ => format!("(f32.reinterpret_i32 (i32.wrap_i64 (local.get {v})))"),
        };
        for op in ["eq", "ne", "lt", "gt", "le", "ge"] {
            for (how, not, b) in [
                ("", false, operand("$b")),
                (", or not", true, operand("$b")),
                (" a constant", false, format!("({t}.const 1.5)")),
            ] {
                let holds = format!("({t}.{op} {} {b})", operand("$a"));
                let holds = if not {
                    format!("(i32.eqz {holds})")
                } else {
                    holds
                };
                out.push((
                    format!("{t}.{op}{how}"),
                    t == "f64",
                    format!("(if (result i64) {holds} (then (i64.const 7)) (else (i64.const 9)))"),
                ));
            }
        }
    }
    out
}
#[test]
fn branches_by_comparisons() {
    let mut r = StdRng::seed_from_u64(seed());
    for (what, wide, body) in branches() {
        let all = awkward(wide);
        let mut one = || all[r.random_range(0..all.len())];
        let mut pairs: Vec<[u64; 2]> = (0..1500).map(|_| [one(), one()]).collect();
        // The same, one bit apart, and zeros of both signs
        let sign = 1 << if wide { 63 } else { 31 };
        pairs.extend(
            all.iter()
                .flat_map(|a| [[*a, *a], [*a, a ^ 1], [*a, a ^ sign]]),
        );
        agrees(&body, &pairs, false);
        println!("{what}: {} pairs", pairs.len());
        let few: Vec<_> = pairs.iter().rev().step_by(97).copied().collect();
        agrees(&body, &few[..12], true);
    }
}

/// One line that decides where to go next, and one that says 0 or 1 or which of two.
#[test]
fn no_other_way_has_a_proof() {
    let f = f64::to_bits;
    let s = |v: f32| v.to_bits() as u64;
    let again = |r: &mut [u64]| r[FOUND] = float::find_sum(r[K + 1], r[K + 3], r[K]);
    let holds = |r: &mut [u64]| r[FOUND] ^= 1 << 63 | 1 << 55;
    let (nan, inf) = (0x7ff8_0000_0000_0001u64, f(f64::INFINITY));
    let branch = "(if (result i64) (f64.lt (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))) (then (i64.const 7)) (else (i64.const 9)))";
    for of in ["f64.lt", branch] {
        for pair in [
            [nan, f(1.0)],
            [f(1.0), nan],
            [f(-0.0), f(0.0)],
            [f(0.0), f(-0.0)],
            [f(1.5), f(1.5)],
            [f(1.5), f(1.5) + 1],
            [f(1.5) + 1, f(1.5)],
            [inf, inf],
            [f(-2.0), inf],
        ] {
            cheats(
                of,
                pair,
                &[
                    ("the other answer", &holds),
                    ("the other answer, from less on", &|r| {
                        r[FOUND] ^= 1 << 63 | 1 << 55 | 1 << 53
                    }),
                    ("the answer turned around", &|r| r[K] ^= sum::NOT),
                    ("less or equal", &|r| {
                        r[K] ^= sum::EQUAL;
                        again(r);
                    }),
                    ("of f32", &|r| {
                        r[K] ^= sum::OF_F32 | sum::B_F32;
                        again(r);
                    }),
                    ("another way", &|r| r[K] ^= 1 << 9),
                    ("another operand", &|r| {
                        r[K + 1] ^= 1;
                        again(r);
                    }),
                ],
            );
        }
    }
    cheats(
        "f32.eq",
        [s(0.0), s(-0.0)],
        &[
            ("not equal", &|r| r[FOUND] ^= 1 << 63 | 1 << 56),
            ("of f64", &|r| {
                r[K] ^= sum::OF_F32 | sum::B_F32;
                again(r);
            }),
        ],
    );
    for (op, pair) in [
        ("f64.min", [f(0.0), f(-0.0)]),
        ("f64.min", [f(1.5), f(1.5) + 1]),
        ("f64.max", [f(-0.0), f(0.0)]),
        ("f64.max", [f(-1.5), inf]),
    ] {
        cheats(
            op,
            pair,
            &[
                ("the other one", &|r| r[FOUND] ^= 1 << 57),
                ("a NaN", &|r| r[FOUND] ^= 1 << 47 | 1 << 48),
                ("the other end", &|r| {
                    r[K] ^= sum::MAX;
                    again(r);
                }),
            ],
        );
    }
    cheats(
        "f32.max",
        [s(f32::NAN), s(1.0)],
        &[("the one that is a number", &|r| {
            r[FOUND] ^= 1 << 47 | 1 << 48
        })],
    );
}

/// How many rows an instruction takes, beside those around it.
#[test]
fn what_an_instruction_takes() {
    let steps = |body: &str, pair: [u64; 2]| {
        let (_, program) = lowered(&pairwise(body));
        let stdin = bytes(&[pair]);
        program
            .run(&lower::input(&[], &stdin), 1 << 20)
            .unwrap()
            .steps as i64
    };
    for op in SAFE.iter().chain(&MORE).chain(&TRAPS) {
        let name = op.split_once('.').unwrap().1;
        let pair = match () {
            _ if name.starts_with("convert") => [1234567, 0],
            _ if takes_f32(op) => [(1234.5f32).to_bits() as u64, (-3.25f32).to_bits() as u64],
            _ => [(1234.5f64).to_bits(), (-3.25f64).to_bits()],
        };
        let body = applied(op);
        // As much as i64.xor, which is one row, or two for an i32 before and after it
        println!(
            "{op}: {}",
            steps(&body, pair) - steps("(i64.xor (local.get $a) (local.get $b))", pair) + 1
        );
    }
    let whole = "(if (result i64) (i64.lt_u (local.get $a) (local.get $b)) (then (i64.const 7)) (else (i64.const 9)))";
    for (what, wide, body) in branches() {
        let pair = if wide {
            [1234.5f64.to_bits(), 3.25f64.to_bits()]
        } else {
            [1234.5f32, 3.25].map(|v| v.to_bits() as u64)
        };
        // Nothing beside a branch on whole numbers, but for a constant
        let more = steps(&body, pair) - steps(whole, pair);
        println!("a branch by {what}: {more} more than one by whole numbers");
        assert!(more <= what.ends_with("constant") as i64 + !wide as i64 * 4);
    }
}

/// A hidden program too: its proof, and that its translation, which is a run of the lowering itself, makes the same lines.
#[test]
fn a_hidden_program_with_floats() {
    let wasm = wat::parse_str(pairwise(&applied("i32.trunc_f64_s"))).unwrap();
    let question = |pair| Question {
        salt: [5; 32],
        input: bytes(&[pair]),
        max_fuel: 1 << 24,
        max_memory: 1 << 26,
        ..Default::default()
    };
    let (program, secret) = stated::hide(&wasm, [7; 32]).unwrap();
    let known_by = stated::commitment(&program, &secret).unwrap();
    // One that ends well and one that traps
    for v in [-77.9f64, f64::NAN] {
        let of = question([v.to_bits(), 0]);
        let proof = stated::prove(&program, Some(&secret), &of, 1 << 24, 1 << 25, rng()).unwrap();
        let (_, name, _) =
            stated::run(&stated::program(&wasm).unwrap(), None, &of, 1 << 24).unwrap();
        assert_eq!(proof.run, name);
        stated::verify_hidden(&known_by, &proof).unwrap();
    }
    let body = SAFE
        .iter()
        .chain(&MORE)
        .chain(&TRAPS)
        .map(|op| format!("(local.set $a {})", applied(op)));
    let wasm = wat::parse_str(pairwise(&format!(
        "{} (local.get $a)",
        body.collect::<String>()
    )))
    .unwrap();
    let (program, secret) = stated::hide(&wasm, [7; 32]).unwrap();
    let (_, _, translated) = stated::run_translation(&wasm, &secret, 1 << 30).unwrap();
    assert_eq!(Some(translated), stated::commitment(&program, &secret));
}
