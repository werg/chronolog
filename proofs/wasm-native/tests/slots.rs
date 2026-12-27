//! Values that share slots: random programs with many locals and deep stacks, whose values live on across calls, branches and loops, end as by the reference.

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::{
    Finished,
    statement::{Invocation, Outcome},
};
use chronolog_wasm_compiler::{TargetArch, compile_module, exec};
use chronolog_wasm_native::{
    lower::{self, Role},
    machine::Program,
    stated::{self, Question},
};
use rand::{Rng, SeedableRng, rng, rngs::StdRng};

const LOCALS: u32 = 24;
/// Local vectors come after those and two that count.
const VECTORS: u32 = 5;

struct Writer {
    rng: StdRng,
    text: String,
    /// Functions that can be called from here, each with two numbers for one.
    calls: u32,
    /// How many instructions it may still have.
    left: i32,
    loops: u32,
    blocks: u32,
    vectors: bool,
}
impl Writer {
    fn pick(&mut self, n: u32) -> u32 {
        self.rng.next_u32() % n
    }
    fn put(&mut self, s: &str) {
        self.text += s;
        self.text.push('\n');
    }
    /// Leaves an `i64`.
    fn value(&mut self, deep: u32) {
        self.left -= 1;
        let leaf = deep == 0 || self.left <= 0;
        match self.pick(if leaf {
            3
        } else {
            16 + 4 * self.vectors as u32
        }) {
            16 => {
                self.vector(deep - 1);
                self.put("i64x2.extract_lane 1");
            }
            17 => {
                self.vector(deep - 1);
                self.vector(deep - 1);
                self.put("i8x16.lt_s i8x16.bitmask i64.extend_i32_u");
            }
            18 | 19 => {
                self.vector(deep - 1);
                self.put("i32x4.extract_lane 1 i64.extend_i32_s");
            }
            0 => {
                let k = self.rng.next_u64() >> (self.pick(4) * 16);
                self.put(&format!("i64.const {k}"));
            }
            1 | 2 => {
                let l = self.pick(LOCALS);
                self.put(&format!("local.get {l}"));
            }
            3..=7 => {
                self.value(deep - 1);
                self.value(deep - 1);
                let ops = ["add", "sub", "xor", "mul", "rotl", "and", "or", "shr_s"];
                let op = ops[self.pick(8) as usize];
                self.put(&format!("i64.{op}"));
            }
            8 => {
                self.value(deep - 1);
                self.put("i64.const 2040 i64.and i32.wrap_i64 i64.load8_s offset=256");
            }
            9 => {
                self.value(deep - 1);
                // Each of these is many lines with values of their own
                let ops = [
                    "i32.wrap_i64 i64.extend_i32_s",
                    "i64.popcnt",
                    "i64.clz",
                    "i64.const 7 i64.rem_u",
                ];
                let op = ops[self.pick(4) as usize];
                self.put(op);
            }
            10 if self.calls > 0 => {
                self.value(deep - 1);
                self.value(deep - 1);
                let f = self.pick(self.calls);
                self.put(&format!("call $f{f}"));
            }
            11 => {
                self.value(deep - 1);
                self.value(deep - 1);
                self.value(deep - 1);
                self.put("i64.const 3 i64.and i64.eqz select");
            }
            12 => {
                self.value(deep - 1);
                self.put("i64.const 1 i64.and i64.eqz if (result i64)");
                self.steps(2, deep - 1);
                self.value(deep - 1);
                self.put("else");
                self.value(deep - 1);
                self.put("end");
            }
            13 => {
                // Leaves the block from its middle, or at its end
                self.blocks += 1;
                let b = self.blocks;
                self.put(&format!("block $b{b} (result i64)"));
                self.value(deep - 1);
                self.value(deep - 1);
                self.put(&format!("i64.const 5 i64.and i64.eqz br_if $b{b} drop"));
                self.steps(1, deep - 1);
                self.value(deep - 1);
                self.put("end");
            }
            _ => {
                self.value(deep - 1);
                let l = self.pick(LOCALS);
                self.put(&format!("local.tee {l}"));
            }
        }
    }
    /// Leaves a `v128`.
    fn vector(&mut self, deep: u32) {
        self.left -= 1;
        let leaf = deep == 0 || self.left <= 0;
        match self.pick(if leaf { 3 } else { 14 }) {
            0 => {
                let [a, b] = [self.rng.next_u64(), self.rng.next_u64()];
                self.put(&format!("v128.const i64x2 {a} {b}"));
            }
            1 | 2 => {
                let l = LOCALS + 2 + self.pick(VECTORS);
                self.put(&format!("local.get {l}"));
            }
            3..=5 => {
                self.vector(deep - 1);
                self.vector(deep - 1);
                let ops = [
                    "i32x4.add",
                    "v128.xor",
                    "i16x8.sub",
                    "i8x16.min_u",
                    "i16x8.mul",
                ];
                let op = ops[self.pick(5) as usize];
                self.put(op);
            }
            6 => {
                self.value(deep - 1);
                self.put("i64x2.splat");
            }
            7 => {
                // Through a function, or a table with functions whose frames weigh differently
                self.vector(deep - 1);
                self.value(deep - 1);
                self.vector(deep - 1);
                if self.pick(2) == 0 {
                    self.put("call $light");
                } else {
                    self.value(deep - 1);
                    self.put("i64.const 1 i64.and i32.wrap_i64 call_indirect (type $v)");
                }
            }
            8 => {
                self.vector(deep - 1);
                self.vector(deep - 1);
                self.value(deep - 1);
                self.put("i64.const 2 i64.and i64.eqz select");
            }
            9 => {
                self.value(deep - 1);
                self.put("i64.const 1 i64.and i64.eqz if (result v128)");
                self.vector(deep - 1);
                self.put("else");
                self.steps(1, deep - 1);
                self.vector(deep - 1);
                self.put("end");
            }
            10 => {
                self.blocks += 1;
                let b = self.blocks;
                self.put(&format!("block $b{b} (result v128)"));
                self.vector(deep - 1);
                self.value(deep - 1);
                self.put(&format!("i64.const 3 i64.and i64.eqz br_if $b{b} drop"));
                self.vector(deep - 1);
                self.put("end");
            }
            11 => {
                self.value(deep - 1);
                self.put("i64.const 2040 i64.and i32.wrap_i64 v128.load offset=250");
            }
            12 => self.put("global.get $w"),
            _ => {
                self.vector(deep - 1);
                let l = LOCALS + 2 + self.pick(VECTORS);
                self.put(&format!("local.tee {l}"));
            }
        }
    }
    fn steps(&mut self, n: u32, deep: u32) {
        for _ in 0..n {
            match self.pick(8 + 2 * self.vectors as u32) {
                8 => {
                    self.value(deep);
                    self.put("i64.const 2040 i64.and i32.wrap_i64");
                    self.vector(deep);
                    self.put("v128.store offset=250");
                }
                9 => {
                    self.vector(deep);
                    let l = LOCALS + 2 + self.pick(VECTORS);
                    let to = [format!("local.set {l}"), "global.set $w".into()];
                    let to = &to[self.pick(2) as usize];
                    self.put(to);
                }
                0 if self.loops < 2 => {
                    // Its counter is a local that nothing else writes
                    let (l, b) = (LOCALS + self.loops, self.blocks + 1);
                    self.blocks += 1;
                    self.loops += 1;
                    self.put(&format!("i64.const 3 local.set {l} loop $b{b}"));
                    self.steps(2, deep.min(3));
                    self.put(&format!(
                        "local.get {l} i64.const 1 i64.sub local.tee {l} i64.eqz i32.eqz br_if $b{b} end"
                    ));
                    self.loops -= 1;
                }
                1 => {
                    self.value(deep);
                    self.put("i64.const 2040 i64.and i32.wrap_i64");
                    self.value(deep);
                    self.put("i64.store offset=256");
                }
                2 => {
                    self.value(deep);
                    self.put("global.get $g i64.xor global.set $g");
                }
                _ => {
                    self.value(deep);
                    let l = self.pick(LOCALS);
                    self.put(&format!("local.set {l}"));
                }
            }
        }
    }
}

/// `size`: of the instructions of a function.
fn program(seed: u64, functions: u32, size: i32, deep: u32, vectors: bool) -> Vec<u8> {
    let count = if vectors { VECTORS } else { 0 };
    let mut w = Writer {
        rng: StdRng::seed_from_u64(seed),
        text: String::new(),
        calls: 0,
        left: 0,
        loops: 0,
        blocks: 0,
        vectors,
    };
    w.put(r#"(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (global $g (mut i64) (i64.const 7))"#);
    if vectors {
        let heavy = "i64 ".repeat(700);
        w.put(&format!(
            r#"(type $v (func (param v128 i64 v128) (result v128))) (table 2 funcref) (elem (i32.const 0) $light $heavy)
      (global $u v128 (v128.const i64x2 5 6)) (global $w (mut v128) (v128.const i64x2 7 8)) (data $d "passive")
      (func $light (type $v) (i64x2.add (local.get 0) (i64x2.mul (local.get 2) (i64x2.splat (local.get 1)))))
      (func $heavy (type $v) (local {heavy}) (i32x4.sub (local.get 2) (call $light (local.get 2) (local.get 1) (local.get 0))))"#
        ));
    }
    for f in 0..functions {
        w.calls = f;
        // The others may be called often
        w.left = if f + 1 == functions {
            size
        } else {
            size.min(200)
        };
        let more = LOCALS; // two of them are parameters, two count
        w.put(&format!(
            "(func $f{f} (param i64 i64) (result i64) (local {} {})",
            "i64 ".repeat(more as usize),
            "v128 ".repeat(count as usize)
        ));
        while w.left > 0 {
            w.steps(1, deep);
        }
        w.value(deep);
        // Every local is part of what comes out
        for l in 0..LOCALS {
            w.put(&format!("local.get {l} i64.xor i64.const 5 i64.rotl"));
        }
        for l in (0..count).map(|l| LOCALS + 2 + l) {
            for lane in 0..2 {
                w.put(&format!(
                    "local.get {l} i64x2.extract_lane {lane} i64.xor i64.const 5 i64.rotl"
                ));
            }
        }
        w.put(")");
    }
    // Both numbers as letters
    w.put(&format!(r#"(func $say (param $at i32) (param $v i64) (local $n i32) (loop $l
        (i32.store8 (i32.add (local.get $at) (local.get $n)) (i32.add (i32.const 97) (i32.and (i32.const 15) (i32.wrap_i64 (local.get $v)))))
        (local.set $v (i64.shr_u (local.get $v) (i64.const 4)))
        (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 16)))))
      (func (export "_start") (call $say (i32.const 64) (call $f{} (i64.const 3) (i64.const 11))) (call $say (i32.const 80) (global.get $g))
        (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 32))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#, functions - 1));
    wat::parse_str(&w.text).unwrap_or_else(|e| panic!("{e}"))
}

fn asked() -> Question {
    let all = Invocation {
        cwd: "/".into(),
        ..Default::default()
    }
    .env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    Question {
        max_fuel: 1 << 21,
        max_memory: 1 << 20,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    }
}
fn by_reference(module: &[u8]) -> Finished {
    let of = asked();
    let asked = Invocation {
        cwd: "/".into(),
        max_fuel: of.max_fuel,
        max_memory_bytes: of.max_memory,
        ..Default::default()
    };
    exec::run(asked, module).unwrap()
}
fn with(module: &[u8], room: u32) -> Result<Program, String> {
    let compiled = compile_module(module, 1 << 32, false, TargetArch::PortableIr).unwrap();
    Ok(Program {
        guest: Some(lower::unit_with(&compiled, Role::Guest, room)?),
        ..stated::program(module).unwrap()
    })
}
fn ends_as_by_the_reference(seed: u64, module: &[u8], program: &Program) -> bool {
    let done = by_reference(module);
    let (_, name, _) = stated::run(program, None, &asked(), 1 << 24).unwrap();
    assert_eq!(name, done.stated.names.run, "seed {seed}");
    matches!(done.result.outcome, Outcome::Exit(_))
}

/// Every function shares, however small it is.
#[test]
fn values_that_share_slots_stay_what_they_are() {
    let mut exits = 0;
    for seed in 0..120 {
        let module = program(seed, 4, 60 + seed as i32, 2 + seed as u32 % 7, false);
        let shared = with(&module, 0).unwrap();
        exits += ends_as_by_the_reference(seed, &module, &shared) as u32;
        // What doesn't have to share is as it was
        let [as_ever, never] = [
            stated::program(&module),
            Ok(with(&module, u32::MAX).unwrap()),
        ];
        assert!(as_ever.unwrap().guest.unwrap().lines == never.unwrap().guest.unwrap().lines);
    }
    println!("{exits} of 120 came to their end");
    assert!(exits > 90);
}

/// Functions that don't fit without it.
#[test]
fn a_large_function_has_a_program() {
    for seed in 1000..1006 {
        // As large as it takes to be too large
        let (module, why) = [12_000, 25_000, 50_000, 100_000]
            .into_iter()
            .map(|size| program(seed, 2, size, 9, seed % 2 == 1))
            .find_map(|m| with(&m, u32::MAX).err().map(|why| (m, why)))
            .expect("one that is too large");
        assert!(why.starts_with("a function with"), "{why}");
        let large = stated::program(&module).unwrap();
        assert!(
            ends_as_by_the_reference(seed, &module, &large),
            "seed {seed}"
        );
        if seed == 1000 {
            let proof = stated::prove(&large, None, &asked(), 1 << 24, 1 << 25, rng()).unwrap();
            assert_eq!(proof.run, by_reference(&module).stated.names.run);
            stated::verify(&large, &proof).unwrap();
        }
    }
}

/// Vectors in locals, on the stack, as arguments and results, through tables, with shared slots and without.
#[test]
fn vectors_go_wherever_values_go() {
    let mut exits = 0;
    for seed in 5000..5150 {
        let module = program(
            seed,
            4,
            40 + (seed - 5000) as i32,
            2 + seed as u32 % 7,
            true,
        );
        for room in [0, u32::MAX] {
            exits += ends_as_by_the_reference(seed, &module, &with(&module, room).unwrap()) as u32;
        }
    }
    println!("{exits} of 300 came to their end");
    assert!(exits > 220);
    let module = program(5003, 2, 100, 5, true);
    let of = stated::program(&module).unwrap();
    let proof = stated::prove(&of, None, &asked(), 1 << 24, 1 << 25, rng()).unwrap();
    assert_eq!(proof.run, by_reference(&module).stated.names.run);
    stated::verify(&of, &proof).unwrap();
}
