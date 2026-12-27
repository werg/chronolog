//! What the machine computes and what it costs is what the reference interpreter says, and a proof of it holds.

use rand::rng;
use std::process::Command;

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::{TargetArch, compile_module, exec};
use chronolog_wasm_native::{
    lower,
    machine::{Runs, chips},
    system::System,
};

/// Output with the exit code, all fuel, and that of the instructions, by the reference, if the run ended well.
fn reference(wasm: &[u8], args: &[&str], stdin: &[u8]) -> (String, u64, u64) {
    let inv = Invocation {
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: "/".into(),
        stdin: stdin.to_vec(),
        max_fuel: 1 << 40,
        max_memory_bytes: 1 << 26,
        intent_id: "42".repeat(32),
        ..Default::default()
    };
    let done = exec::run(inv, wasm).unwrap();
    (done.output(), done.result.fuel_used, done.result.wasm_ops)
}

fn agree(wasm: &[u8], args: &[&str], stdin: &[u8], prove: bool) {
    let (output, fuel, instructions) = reference(wasm, args, stdin);
    let program =
        lower::lower(&compile_module(wasm, 1 << 26, false, TargetArch::PortableIr).unwrap())
            .unwrap();
    let given: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let run = program
        .run(&lower::input(&given, stdin), 1 << 24)
        .unwrap_or_else(|e| panic!("{e:?}, and the reference: {output}"));
    let value = |key| run.shown.values.iter().find(|(k, _)| *k == key).unwrap().1;
    for (which, name) in ["stdout", "stderr"].iter().enumerate() {
        let text = String::from_utf8(lower::output(&run.shown, which)).unwrap();
        let quoted = text
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        assert!(
            output.contains(&format!("\"{name}\":\"{quoted}\"")),
            "{name} {quoted}\n{output}"
        );
    }
    assert!(
        output.contains(&format!("\"exitCode\":{}", value(lower::SHOWN_CODE))),
        "{output}"
    );
    let used: Vec<_> = chips()
        .into_iter()
        .zip(&run.logs)
        .filter_map(|(c, log)| Some((c, (*log)?)))
        .collect();
    let columns = run.columns();
    for ((c, _), t) in used.iter().zip(&columns) {
        c.check(t).unwrap_or_else(|e| panic!("{e}"));
    }
    let took = value(lower::SHOWN_FUEL);
    assert_eq!(
        (took, took + value(lower::SHOWN_CALLS)),
        (instructions, fuel)
    );
    if prove {
        let (system, boundary) = (System::new(used, 1, false, 1), program.boundary(&run, &run.shown));
        let proof = system.prove(&[], &boundary, |_| columns.clone(), rng());
        system.verify(&[], &boundary, &proof).unwrap();
    }
}

#[test]
fn sealed_programs() {
    let cases = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../system/cases.json"
    ))
    .unwrap();
    let read = |name: &str| {
        std::fs::read(format!(
            "{}/../../packages/peer-session/wasm/{name}.wasm",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    for name in ["private-balance", "private-notes"] {
        let at = cases
            .find(&format!("\"name\": \"{name}\""))
            .or_else(|| cases.find(&format!("\"name\":\"{name}\"")))
            .unwrap();
        let text = cases[at..]
            .split("\"stdinBase64\"")
            .nth(1)
            .unwrap()
            .split('"')
            .nth(1)
            .unwrap();
        let out = Command::new("sh")
            .args(["-c", "printf %s \"$0\" | base64 -d", text])
            .output()
            .unwrap();
        agree(
            &read(name),
            &["private-state", &"a".repeat(64), "null"],
            &out.stdout,
            true,
        );
    }
}

/// A program that runs `body` and writes the first `len` bytes of its results, which begin at 65536.
fn wat(items: &str, body: &str, len: usize) -> Vec<u8> {
    let text = format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 4 8)
  (global $at (mut i32) (i32.const 65536))
  (func $put (param i64)
    (i64.store (global.get $at) (local.get 0))
    (global.set $at (i32.add (global.get $at) (i32.const 8))))
  {items}
  (func (export "_start") {body}
    (i32.store (i32.const 0) (i32.const 131072)) (i32.store (i32.const 4) (i32.const {}))
    (call $hex (i32.const {len}))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $hex (param $n i32) (local $i i32) (local $b i32)
    (block (loop
      (br_if 1 (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $b (i32.load8_u offset=65536 (local.get $i)))
      (i32.store8 offset=131072 (i32.shl (local.get $i) (i32.const 1)) (i32.add (i32.const 65) (i32.shr_u (local.get $b) (i32.const 4))))
      (i32.store8 offset=131073 (i32.shl (local.get $i) (i32.const 1)) (i32.add (i32.const 65) (i32.and (local.get $b) (i32.const 15))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br 0)))))"#,
        2 * len
    );
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

const VALUES: [i64; 14] = [
    0,
    1,
    -1,
    2,
    7,
    31,
    32,
    63,
    64,
    0x7fff_ffff,
    0x8000_0000,
    i64::MAX,
    i64::MIN,
    0x0123_4567_89ab_cdef,
];

/// Every operation with every pair of values: once with both from slots, once with one of them in the program.
fn binary(ty: &str) {
    let ops = [
        "add", "sub", "mul", "div_s", "div_u", "rem_s", "rem_u", "and", "or", "xor", "shl",
        "shr_s", "shr_u", "rotl", "rotr", "eq", "ne", "lt_s", "lt_u", "gt_s", "gt_u", "le_s",
        "le_u", "ge_s", "ge_u",
    ];
    let wide = ty == "i64";
    let values: Vec<i64> = if wide {
        VALUES.to_vec()
    } else {
        VALUES[..11]
            .iter()
            .map(|v| *v as i32 as i64)
            .chain([0x89ab_cdefu32 as i32 as i64, 0x0123_4567])
            .collect()
    };
    for part in ops.chunks(5) {
        let (mut items, mut body, mut n) = (String::new(), String::new(), 0);
        for op in part {
            let out = |v: String| {
                if wide
                    && ![
                        "eq", "ne", "lt_s", "lt_u", "gt_s", "gt_u", "le_s", "le_u", "ge_s", "ge_u",
                    ]
                    .contains(op)
                {
                    v
                } else {
                    format!("(i64.extend_i32_u {v})")
                }
            };
            items += &format!(
                "(func ${op} (param {ty} {ty}) (call $put {}))\n",
                out(format!("({ty}.{op} (local.get 0) (local.get 1))"))
            );
            for a in &values {
                for b in &values {
                    let lowest = *a == if wide { i64::MIN } else { i32::MIN as i64 };
                    if (op.starts_with("div") || op.starts_with("rem")) && *b == 0
                        || *op == "div_s" && *b == -1 && lowest
                    {
                        continue;
                    }
                    let (a, b) = (format!("({ty}.const {a})"), format!("({ty}.const {b})"));
                    body += &format!("(call ${op} {a} {b})\n");
                    n += 1;
                }
            }
            // One side known, through a slot of its own function
            for (k, v) in values.iter().enumerate().skip(1) {
                items += &format!(
                    "(func ${op}{k} (param {ty}) (call $put {}) (call $put {}))\n",
                    out(format!("({ty}.{op} (local.get 0) ({ty}.const {v}))")),
                    out(if op.starts_with("div") || op.starts_with("rem") {
                        format!("({ty}.{op} ({ty}.const 5) ({ty}.const {v}))")
                    } else {
                        format!("({ty}.{op} ({ty}.const {v}) (local.get 0))")
                    })
                );
                body += &format!(
                    "(call ${op}{k} ({ty}.const {}))\n",
                    0x1234_5678_9abc_def1u64 as i64 as i128
                        & if wide { i64::MAX as i128 } else { 0x7fff_ffff }
                );
                n += 2;
            }
        }
        agree(&wat(&items, &body, n * 8), &[], &[], true);
    }
}
#[test]
fn two_words() {
    binary("i64");
}
#[test]
fn two_half_words() {
    binary("i32");
}

#[test]
fn one_word() {
    let (mut items, mut body, mut n) = (String::new(), String::new(), 0);
    let ops = [
        ("i32", "i32.eqz"),
        ("i32", "i32.clz"),
        ("i32", "i32.ctz"),
        ("i32", "i32.popcnt"),
        ("i32", "i32.extend8_s"),
        ("i32", "i32.extend16_s"),
        ("i32", "i64.extend_i32_s"),
        ("i32", "i64.extend_i32_u"),
        ("i64", "i64.eqz"),
        ("i64", "i64.clz"),
        ("i64", "i64.ctz"),
        ("i64", "i64.popcnt"),
        ("i64", "i64.extend8_s"),
        ("i64", "i64.extend16_s"),
        ("i64", "i64.extend32_s"),
        ("i64", "i32.wrap_i64"),
    ];
    for (ty, op) in ops {
        let v = format!("({op} (local.get 0))");
        let wide = op.starts_with("i64") && op != "i64.eqz";
        items += &format!(
            "(func ${op} (param {ty}) (call $put {}))\n",
            if wide {
                v
            } else {
                format!("(i64.extend_i32_u {v})")
            }
        );
        for v in VALUES.iter().chain(&[0x80, 0x8000, 0xff7f, 0x40_0000]) {
            body += &format!(
                "(call ${op} ({ty}.const {}))\n",
                if ty == "i64" { *v } else { *v as i32 as i64 }
            );
            n += 1;
        }
    }
    agree(&wat(&items, &body, n * 8), &[], &[], true);
}

#[test]
fn memory_in_every_place_and_size() {
    let (mut body, mut n) = (String::new(), 0);
    let mut put = |body: &mut String, v: String| {
        *body += &format!("(call $put {v})\n");
        n += 1;
    };
    for at in 0..9 {
        let base = 1024 + 64 * at;
        body += &format!(
            "(i64.store (i32.const {base}) (i64.const 0x8182838485868788)) (i64.store (i32.const {}) (i64.const 0x7172f3747576f778))\n",
            base + 8
        );
        for op in [
            "i64.load",
            "i64.load8_s",
            "i64.load8_u",
            "i64.load16_s",
            "i64.load16_u",
            "i64.load32_s",
            "i64.load32_u",
        ] {
            put(&mut body, format!("({op} offset={at} (i32.const {base}))"));
        }
        for op in [
            "i32.load",
            "i32.load8_s",
            "i32.load8_u",
            "i32.load16_s",
            "i32.load16_u",
        ] {
            put(
                &mut body,
                format!(
                    "(i64.extend_i32_u ({op} offset=3 (i32.const {})))",
                    base + at
                ),
            );
        }
        for (op, v) in [
            ("i64.store", "i64"),
            ("i64.store8", "i64"),
            ("i64.store16", "i64"),
            ("i64.store32", "i64"),
            ("i32.store", "i32"),
            ("i32.store8", "i32"),
            ("i32.store16", "i32"),
        ] {
            body += &format!(
                "({op} offset=1 (i32.const {}) ({v}.const -0x1234567))\n",
                base + at
            );
            put(&mut body, format!("(i64.load (i32.const {base}))"));
            put(&mut body, format!("(i64.load offset=8 (i32.const {base}))"));
        }
    }
    // Copies in both directions that overlap, fills, and nothing at the very end
    for (to, from, len) in [
        (2000, 1024, 100),
        (1030, 1024, 77),
        (1024, 1031, 77),
        (1024, 1024, 9),
        (262144, 5, 0),
    ] {
        body += &format!("(memory.copy (i32.const {to}) (i32.const {from}) (i32.const {len}))\n");
    }
    body += "(memory.fill (i32.const 2050) (i32.const 0x1ab) (i32.const 21))\n";
    for at in (1024..1120).chain(2000..2104).step_by(8) {
        put(&mut body, format!("(i64.load (i32.const {at}))"));
    }
    // Growth: what is new is zero, and the most is the most
    put(
        &mut body,
        "(i64.extend_i32_u (memory.grow (i32.const 0)))".into(),
    );
    put(
        &mut body,
        "(i64.extend_i32_u (memory.grow (i32.const 3)))".into(),
    );
    put(
        &mut body,
        "(i64.extend_i32_u (memory.grow (i32.const 2)))".into(),
    );
    put(&mut body, "(i64.load (i32.const 262143))".into());
    body += "(i64.store (i32.const 458744) (i64.const 77))";
    put(&mut body, "(i64.load (i32.const 458744))".into());
    put(&mut body, "(i64.extend_i32_u (memory.size))".into());
    agree(
        &wat("(data (i32.const 1200) \"some data\")", &body, n * 8),
        &[],
        &[],
        true,
    );
}

#[test]
fn branches_tables_and_calls() {
    let items = r#"
  (type $f (func (param i32) (result i32)))
  (table 5 funcref) (elem (i32.const 1) $double $fib)
  (func $double (type $f) (i32.shl (local.get 0) (i32.const 1)))
  (func $fib (type $f)
    (if (result i32) (i32.lt_u (local.get 0) (i32.const 2)) (then (local.get 0))
      (else (i32.add (call $fib (i32.sub (local.get 0) (i32.const 1))) (call $fib (i32.sub (local.get 0) (i32.const 2)))))))
  (func $case (param i32) (result i32)
    (block (block (block (block (br_table 0 1 2 1 3 (local.get 0))) (return (i32.const 10))) (return (i32.const 20))) (return (i32.const 30)))
    (i32.const 40))
  ;; Slots that take each other's values, and a select of either kind
  (func $swap (param $a i64) (param $b i64) (param $n i32) (result i64) (local $t i64)
    (loop
      (local.set $t (local.get $a)) (local.set $a (local.get $b)) (local.set $b (i64.add (local.get $t) (local.get $a)))
      (br_if 0 (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (select (local.get $a) (local.get $b) (i64.lt_s (local.get $a) (local.get $b))))
  (func $two (param i32) (result i32 i64) (i32.add (local.get 0) (i32.const 1)) (i64.extend_i32_u (local.get 0)))"#;
    let (mut body, mut n) = (String::new(), 0);
    let mut put = |v: String| {
        body += &format!("(call $put (i64.extend_i32_u {v}))\n");
        n += 1;
    };
    (0..7).for_each(|i| put(format!("(call $case (i32.const {i}))")));
    put("(call_indirect (type $f) (i32.const 21) (i32.const 1))".into());
    put("(call_indirect (type $f) (i32.const 11) (i32.const 2))".into());
    body += "(call $put (call $swap (i64.const 1) (i64.const -3) (i32.const 9))) (call $two (i32.const 8)) (call $put) (call $put (i64.extend_i32_u))";
    agree(&wat(items, &body, (n + 3) * 8), &[], &[], true);
}

/// More fuel than a line has room for, before one that begins a call.
#[test]
fn a_call_after_much_fuel() {
    let items = r#"
  (global $n (mut i32) (i32.const 0))
  (func $loop (local i32)
    (loop (global.set $n (i32.add (global.get $n) (i32.const 1)))
      (br_if 0 (i32.lt_u (local.tee 0 (i32.add (local.get 0) (i32.const 1))) (i32.const 4)))))"#;
    let much = "(drop (i32.const 1))".repeat(20);
    let body = format!(
        "(call $loop) {much} (if (global.get $n) (then (call $loop) {much} (call $loop) {much})) (call $put (i64.extend_i32_u (global.get $n)))"
    );
    agree(&wat(items, &body, 8), &[], &[], true);
}

/// Whether there is a reference, wherever it comes from.
#[test]
fn references() {
    let items = r#"
  (table $t 4 funcref) (elem (table $t) (i32.const 1) func $put)
  (global $none funcref (ref.null func)) (global $some funcref (ref.func $put))
  (func $null (param funcref) (result i64) (i64.extend_i32_u (ref.is_null (local.get 0))))"#;
    let mut body = String::from("(local $l funcref)");
    let mut n = 0;
    for r in ["local.get $l", "ref.null func", "ref.func $put", "global.get $none", "global.get $some"]
        .into_iter()
        .map(|r| format!("({r})"))
        .chain((0..4).map(|i| format!("(table.get $t (i32.const {i}))")))
    {
        body += &format!("(call $put (call $null {r}))");
        n += 8;
    }
    agree(&wat(items, &body, n), &[], &[], true);
}

/// A table whose functions take more or less of the stack, called by one that goes on using its own slots, also from within each other.
#[test]
fn a_table_of_large_and_small_frames() {
    let items = format!(
        r#"
  (type $f (func (param i32 i64) (result i64)))
  (table 4 funcref) (elem (i32.const 0) $small $large $again)
  (func $small (type $f) (i64.add (i64.extend_i32_u (local.get 0)) (local.get 1)))
  (func $large (type $f) (local {}) (local.set 900 (local.get 1)) (i64.sub (local.get 900) (i64.extend_i32_u (local.get 0))))
  (func $again (type $f) (local {})
    (if (result i64) (local.get 0)
      (then (i64.mul (local.get 1) (call_indirect (type $f) (i32.sub (local.get 0) (i32.const 1)) (i64.add (local.get 1) (i64.const 3)) (i32.const 2))))
      (else (call_indirect (type $f) (i32.const 5) (local.get 1) (i32.const 1)))))"#,
        "i64 ".repeat(1000),
        "i64 ".repeat(300)
    );
    let calls: String = (0..3).map(|i| format!("(call $put (i64.xor (i64.const 77) (call_indirect (type $f) (i32.const 6) (i64.const 1000) (i32.const {i}))))")).collect();
    agree(&wat(&items, &calls, 24), &[], &[], true);
}

/// Whatever the reference ends in another way than with an exit code has no proof here.
#[test]
fn a_trap_has_no_proof() {
    for body in [
        "(drop (i32.div_u (i32.const 1) (i32.load (i32.const 512))))",
        "(drop (i32.rem_s (i32.const 1) (i32.load (i32.const 512))))",
        "(i64.store (i32.const 512) (i64.const -1)) (i64.store (i32.const 520) (i64.const 0x8000000000000000)) (drop (i64.div_s (i64.load (i32.const 520)) (i64.load (i32.const 512))))",
        "(drop (i32.load8_u (i32.const 262144)))",
        "(drop (i64.load (i32.const 262137)))",
        "(i32.store8 offset=4294967295 (i32.const 1) (i32.const 1))",
        "(memory.fill (i32.const 262140) (i32.const 1) (i32.const 5))",
        "(memory.copy (i32.const 262145) (i32.const 1) (i32.const 0))",
        "unreachable",
        "(call $deep)",
        "(call_indirect (i32.const 0))",
        "(call_indirect (i32.const 2))",
        "(call_indirect (i32.const 1))",
    ] {
        let wasm = wat(
            "(table 2 funcref) (elem (i32.const 1) $number) (func $number (result i32) (i32.const 1)) (func $deep (call $deep))",
            body,
            8,
        );
        assert!(
            !reference(&wasm, &[], &[]).0.contains("\"exitCode\":0"),
            "{body}"
        );
        let program =
            lower::lower(&compile_module(&wasm, 1 << 26, false, TargetArch::PortableIr).unwrap())
                .unwrap();
        assert!(
            program.run(&lower::input(&[], &[]), 1 << 22).is_err(),
            "{body}"
        );
    }
}

/// A later segment takes back what an earlier one put into the table: a call to it traps by the reference.
#[test]
fn an_entry_that_is_taken_back_is_not_called() {
    let module = |later: &str| {
        let items = format!(
            "(table 2 funcref) (elem (i32.const 0) $number $number) {later} (func $number (result i32) (i32.const 7))"
        );
        let body = "(call $put (i64.extend_i32_u (call_indirect (result i32) (i32.const 1))))";
        wat(&items, body, 8)
    };
    agree(&module(""), &[], &[], false);
    let wasm = module("(elem (i32.const 1) funcref (ref.null func))");
    assert!(!reference(&wasm, &[], &[]).0.contains("\"exitCode\":0"));
    let compiled = compile_module(&wasm, 1 << 26, false, TargetArch::PortableIr).unwrap();
    let program = lower::lower(&compiled).unwrap();
    assert!(program.run(&lower::input(&[], &[]), 1 << 22).is_err());
}

/// A call through a table to a function of another type traps, however many types there are and however long they are.
#[test]
fn every_type_is_told_apart_in_a_table() {
    let compiled = |types: &str, first: &str, last: &str, args: &str, body: &str| {
        let text = format!(
            r#"(module (type $first (func {first})) {types} (type $last (func {last}))
              (memory 1) (table 1 funcref) (elem (i32.const 0) $f)
              (func $f (type $last) {body})
              (func (export "_start") {args} (call_indirect (type $first) (i32.const 0)) drop))"#
        );
        compile_module(&wat::parse_str(text).unwrap(), 1 << 26, false, TargetArch::PortableIr).unwrap()
    };
    let others = |n: usize| -> String {
        let one = |n: usize, i: usize| ["i32", "i64", "f32", "f64"][n >> (2 * i) & 3];
        let of = |n| (0..8).map(|i| one(n, i)).collect::<Vec<_>>().join(" ");
        (0..n).map(|n| format!("(type (func (param {})))", of(n))).collect()
    };
    let ends = |module: &_| lower::lower(module).unwrap().run(&lower::input(&[], &[]), 1 << 22).map(|_| ());
    // The last one has the number 65,537; `_start` has one of its own
    for n in [100, 65_535] {
        let types = others(n);
        assert!(ends(&compiled(&types, "(result i32)", "(result i64)", "", "(i64.const 7)")).is_err());
        ends(&compiled(&types, "(result i32)", "(result i32)", "", "(i32.const 7)")).unwrap();
    }
    // Longer than one word can spell out: they differ in the last parameter alone
    let long = |last: &str| format!("(param {} {last}) (result i32)", ["i32"; 30].join(" "));
    let args = "(i32.const 1)".repeat(31);
    assert!(ends(&compiled("", &long("i32"), &long("f32"), &args, "(i32.const 7)")).is_err());
    ends(&compiled("", &long("i32"), &long("i32"), &args, "(i32.const 7)")).unwrap();
}

/// Modules that the reference never starts, or whose calls it refuses, aren't lowered.
#[test]
fn what_the_reference_does_not_start_has_no_program() {
    let calls = r#"(import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))"#;
    let start = r#"(func $f) (func (export "_start") (call $exit (i32.add (i32.const 7) (call $args (i32.const 0) (i32.const 0)))))"#;
    let lowered = |items: &str| {
        let wasm = wat::parse_str(format!("(module {calls} {items} {start})")).unwrap();
        compile_module(&wasm, 1 << 26, false, TargetArch::PortableIr)
            .map_err(|e| format!("{e:?}"))
            .and_then(|m| lower::lower(&m))
            .is_ok()
    };
    assert!(lowered(
        "(memory 1) (table $a 1 funcref) (table $b 1 funcref) (elem (table $a) (i32.const 0) func $f)"
    ));
    // A segment that reaches into the next table
    assert!(!lowered(
        "(memory 1) (table $a 1 funcref) (table $b 1 funcref) (elem (table $a) (i32.const 0) func $f $f)"
    ));
    assert!(!lowered("(memory 1) (data (i32.const 65535) \"ab\")"));
    assert!(!lowered(""));
}
