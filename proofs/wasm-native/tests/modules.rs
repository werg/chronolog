//! Random modules do by our lines what they do by the reference: the same output, end and fuel, all of which the name of a run says. Nothing is proved here.
//!
//! `MODULES=<n>` (`PROGRAMS=<n>` of those beside the system) takes that many and `SEED` begins elsewhere. `MODULES_TO=<folder>` writes each one down with what it said, for `tools/compare-random-modules.ts`: another engine shares nothing with ours, while the
//! reference and our lines have a front end in common.

use std::{collections::BTreeMap, fmt::Write, panic, sync::Mutex};

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, cas_ref},
    host::Executable,
    statement::{Invocation, Outcome},
};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    bus::leftovers,
    machine::{FROM_THE_LAST, Program, Run, Runs, chips},
    stated::{self, Question},
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use rayon::prelude::*;

/// What it said, or None if it trapped.
fn agree(module: &[u8]) -> Result<Option<String>, String> {
    let of = Invocation {
        cwd: "/".into(),
        max_fuel: 1 << 24,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    };
    let all = of.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let question = Question {
        max_fuel: 1 << 24,
        max_memory: 1 << 20,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    };
    let done = exec::run(of, module)?;
    let program = stated::program(module).map_err(|e| e.to_string())?;
    let (_, name, _) =
        stated::run(&program, None, &question, 1 << 26).map_err(|e| e.to_string())?;
    let said = String::from_utf8_lossy(&done.result.stdout.bytes).into_owned();
    if name != done.stated.names.run {
        return Err(format!("another run than {:?} with {said:?}", done.result.outcome));
    }
    match done.result.outcome {
        Outcome::Exit(0) => Ok(Some(said)),
        Outcome::Trapped => Ok(None),
        other => Err(format!("it ends with {other:?}")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    I32,
    I64,
    F32,
    F64,
    V128,
}
use T::*;
const ALL: [T; 5] = [I32, I64, F32, F64, V128];
impl T {
    fn name(self) -> &'static str {
        ["i32", "i64", "f32", "f64", "v128"][self as usize]
    }
}

/// An instruction that takes values and gives one. `lanes`: how many there are, if it names one.
struct Op {
    name: String,
    takes: Vec<T>,
    gives: T,
    lanes: usize,
}
fn ops() -> Vec<Op> {
    let mut all = vec![];
    let mut add = |shapes: &str, names: &str, takes: &[T], gives: T, lanes: usize| {
        for shape in shapes.split(' ') {
            for name in names.split(' ') {
                all.push(Op {
                    name: format!("{shape}.{name}"),
                    takes: takes.to_vec(),
                    gives,
                    lanes,
                });
            }
        }
    };
    for (t, n) in [(I32, "i32"), (I64, "i64")] {
        add(n, "add sub mul and or xor shl shr_s shr_u rotl rotr", &[t, t], t, 0);
        add(n, "add sub and or xor div_s div_u rem_s rem_u", &[t, t], t, 0);
        add(n, "eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u", &[t, t], I32, 0);
        add(n, "clz ctz popcnt extend8_s extend16_s", &[t], t, 0);
        add(n, "eqz", &[t], I32, 0);
        add(n, "trunc_sat_f32_s trunc_sat_f32_u trunc_f32_s trunc_f32_u", &[F32], t, 0);
        add(n, "trunc_sat_f64_s trunc_sat_f64_u trunc_f64_s trunc_f64_u", &[F64], t, 0);
    }
    add("i32", "wrap_i64", &[I64], I32, 0);
    add("i32", "reinterpret_f32", &[F32], I32, 0);
    add("i64", "extend32_s", &[I64], I64, 0);
    add("i64", "extend_i32_s extend_i32_u", &[I32], I64, 0);
    add("i64", "reinterpret_f64", &[F64], I64, 0);
    for (t, n) in [(F32, "f32"), (F64, "f64")] {
        add(n, "add sub mul div min max copysign", &[t, t], t, 0);
        add(n, "abs neg ceil floor trunc nearest sqrt", &[t], t, 0);
        add(n, "eq ne lt gt le ge", &[t, t], I32, 0);
        add(n, "convert_i32_s convert_i32_u", &[I32], t, 0);
        add(n, "convert_i64_s convert_i64_u", &[I64], t, 0);
    }
    add("f32", "demote_f64", &[F64], F32, 0);
    add("f32", "reinterpret_i32", &[I32], F32, 0);
    add("f64", "promote_f32", &[F32], F64, 0);
    add("f64", "reinterpret_i64", &[I64], F64, 0);

    let (v, two) = (V128, [V128, V128]);
    add("i8x16 i16x8 i32x4", "eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u min_s min_u max_s max_u", &two, v, 0);
    add("i8x16 i16x8 i32x4 i64x2", "add sub", &two, v, 0);
    add("i16x8 i32x4 i64x2", "mul", &two, v, 0);
    add("i64x2", "eq ne lt_s gt_s le_s ge_s", &two, v, 0);
    add("v128", "and andnot or xor", &two, v, 0);
    add("i8x16 i16x8", "add_sat_s add_sat_u sub_sat_s sub_sat_u avgr_u", &two, v, 0);
    add("i8x16", "swizzle narrow_i16x8_s narrow_i16x8_u", &two, v, 0);
    add("i16x8", "narrow_i32x4_s narrow_i32x4_u q15mulr_sat_s", &two, v, 0);
    add("i32x4", "dot_i16x8_s", &two, v, 0);
    for (to, from) in [("i16x8", "i8x16"), ("i32x4", "i16x8"), ("i64x2", "i32x4")] {
        for half in ["low", "high"] {
            for sign in ["s", "u"] {
                add(to, &format!("extmul_{half}_{from}_{sign}"), &two, v, 0);
                add(to, &format!("extend_{half}_{from}_{sign}"), &[v], v, 0);
            }
        }
    }
    add("i16x8", "extadd_pairwise_i8x16_s extadd_pairwise_i8x16_u", &[v], v, 0);
    add("i32x4", "extadd_pairwise_i16x8_s extadd_pairwise_i16x8_u", &[v], v, 0);
    add("i8x16 i16x8 i32x4 i64x2 f32x4 f64x2", "abs neg", &[v], v, 0);
    add("v128", "not", &[v], v, 0);
    add("v128", "bitselect", &[v, v, v], v, 0);
    add("v128", "any_true", &[v], I32, 0);
    add("i8x16", "popcnt", &[v], v, 0);
    add("i8x16 i16x8 i32x4 i64x2", "all_true bitmask", &[v], I32, 0);
    add("i8x16 i16x8 i32x4 i64x2", "shl shr_s shr_u", &[v, I32], v, 0);
    add("i8x16", "extract_lane_s extract_lane_u", &[v], I32, 16);
    add("i16x8", "extract_lane_s extract_lane_u", &[v], I32, 8);
    for (shape, t, lanes) in [("i8x16", I32, 16), ("i16x8", I32, 8), ("i32x4", I32, 4), ("i64x2", I64, 2), ("f32x4", F32, 4), ("f64x2", F64, 2)] {
        add(shape, "splat", &[t], v, 0);
        add(shape, "replace_lane", &[v, t], v, lanes);
        if lanes <= 4 {
            add(shape, "extract_lane", &[v], t, lanes);
        }
    }
    add("f32x4 f64x2", "eq ne lt gt le ge add sub mul div min max pmin pmax", &two, v, 0);
    add("f32x4 f64x2", "ceil floor trunc nearest sqrt", &[v], v, 0);
    add("f32x4", "demote_f64x2_zero convert_i32x4_s convert_i32x4_u", &[v], v, 0);
    add("f64x2", "promote_low_f32x4 convert_low_i32x4_s convert_low_i32x4_u", &[v], v, 0);
    add("i32x4", "trunc_sat_f32x4_s trunc_sat_f32x4_u trunc_sat_f64x2_s_zero trunc_sat_f64x2_u_zero", &[v], v, 0);
    all
}

struct Fun {
    takes: Vec<T>,
    gives: Option<T>,
}
/// Writes one module.
struct Module<'a> {
    r: StdRng,
    /// By what they give.
    ops: &'a [Vec<Op>; 5],
    types: &'static [T],
    funs: Vec<Fun>,
    /// Which one is being written, and its slots.
    now: usize,
    slots: Vec<T>,
    /// How many loops are around this place, and how many labels: what each one takes with it.
    loops: usize,
    labels: Vec<Option<T>>,
    /// How many more expressions there may be in this function. After that they are short.
    left: usize,
    /// None: it has one table and calls nothing but `fd_write`.
    beside: Option<Beside>,
}
/// What a program has that runs beside the system.
struct Beside {
    /// It forks, starts another program and waits. A program with several tables or with references can't stop in a call, so it has one or the other.
    stops: bool,
    /// The function in each entry of each table at the beginning.
    tables: Vec<Vec<Option<usize>>>,
}
impl Module<'_> {
    fn below(&mut self, n: usize) -> usize {
        self.r.next_u32() as usize % n
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
    fn some(&mut self) -> T {
        self.types[self.below(self.types.len())]
    }
    fn bits(&mut self) -> u64 {
        const ENDS: [u64; 14] = [
            0,
            1,
            2,
            7,
            31,
            32,
            63,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            u64::MAX,
            1 << 63,
            (1 << 63) - 1,
            0x8000_0000_ffff_7f80,
        ];
        let any = self.r.next_u64();
        match self.below(4) {
            0 => any,
            1 => any >> (any % 61),
            _ => ENDS[self.below(ENDS.len())],
        }
    }
    fn constant(&mut self, t: T) -> String {
        const FLOATS: [&str; 16] = [
            "0", "-0", "1", "-1", "0.5", "1.5", "-2.5", "3.7", "1e-40", "16777217", "2147483648", "-2147483649", "9223372036854775808", "1e30", "inf", "nan",
        ];
        let v = self.bits();
        match t {
            I32 => format!("(i32.const {})", v as i32),
            I64 => format!("(i64.const {})", v as i64),
            F32 | F64 => {
                let n = FLOATS[self.below(FLOATS.len())];
                format!("({}.const {n})", t.name())
            }
            V128 => format!("(v128.const i64x2 {} {})", v as i64, self.bits() as i64),
        }
    }
    /// The number of a slot of this type. The first `loops` slots after the parameters count loops.
    fn slot(&mut self, t: T) -> Option<usize> {
        let all: Vec<usize> = (0..self.slots.len()).filter(|i| self.slots[*i] == t).collect();
        (!all.is_empty()).then(|| all[self.below(all.len())])
    }
    /// An address, nearly always one within the first bytes.
    fn at(&mut self, depth: usize) -> String {
        let at = self.expr(I32, depth);
        let offset = self.below(24);
        match self.below(60) {
            0 => format!("offset={offset} {at}"),
            1 => format!("offset={} (i32.and {at} (i32.const 15))", 65536 - 16),
            _ => format!("offset={offset} (i32.and {at} (i32.const 127))"),
        }
    }
    fn call(&mut self, depth: usize, gives: Option<T>) -> Option<String> {
        // Only later ones, and not from within two loops, so that all of it ends soon
        let all: Vec<usize> = (self.now + 1..self.funs.len())
            .filter(|i| self.funs[*i].gives == gives)
            .collect();
        if all.is_empty() || self.loops > 1 {
            return None;
        }
        let which = all[self.below(all.len())];
        let takes = self.funs[which].takes.clone();
        let args: String = takes.iter().map(|t| self.expr(*t, depth)).collect();
        if self.beside.is_some() && !self.chance(3) {
            return Some(self.call_by_table(which, &args));
        }
        Some(if self.chance(2) {
            format!("(call $f{which} {args})")
        } else {
            // Two tables' worth of functions: the type fits here, and at another place it traps
            let at = if self.chance(80) { which + 1 } else { which };
            format!("(call_indirect (type $f{which}) {args} (i32.const {at}))")
        })
    }
    fn call_by_table(&mut self, which: usize, args: &str) -> String {
        let tables = &self.beside.as_ref().unwrap().tables;
        let of = |t: usize| tables[t].iter().position(|f| *f == Some(which));
        let places: Vec<(usize, usize)> = (0..tables.len()).filter_map(|t| Some((t, of(t)?))).collect();
        let (from, at) = places[self.below(places.len())];
        let at = if self.chance(60) { at + 1 } else { at };
        format!("(call_indirect {from} (type $f{which}) {args} (i32.const {at}))")
    }
    /// Puts something else into an entry of a table, and gives an i32. Only a later function of the same type, so that all of it still ends soon, or nothing.
    fn set_entry(&mut self) -> String {
        let t = self.below(self.beside.as_ref().unwrap().tables.len());
        let at = self.below(self.beside.as_ref().unwrap().tables[t].len());
        let was = self.beside.as_ref().unwrap().tables[t][at];
        let same = |a: &Fun, b: &Fun| a.takes == b.takes && a.gives == b.gives;
        let fits = |f: &usize| was.is_none_or(|was| *f >= was && same(&self.funs[*f], &self.funs[was]));
        let all: Vec<usize> = (0..self.funs.len()).filter(fits).collect();
        let what = if self.chance(20) { "(ref.null func)".into() } else { format!("(ref.func $f{})", all[self.below(all.len())]) };
        let past = if self.chance(80) { 100 } else { 0 };
        format!("(table.set {t} (i32.const {}) {what}) (i32.const 4)", at + past)
    }
    /// A call of the system, or something else that only a program beside it has, and an i32.
    fn asks(&mut self, depth: usize) -> String {
        let stops = self.beside.as_ref().unwrap().stops;
        let [a, b, c] = [0; 3].map(|_| self.expr(I32, depth));
        let small = |e: &str, most: u32| format!("(i32.and {e} (i32.const {most}))");
        // Nearly always where the program reads and writes itself
        let to = |e: &str, wild: bool| if wild { e.to_string() } else { small(e, 127) };
        let wild = self.chance(40);
        let (p, q) = (to(&a, wild), to(&b, false));
        match self.below(if stops { 22 } else { 23 }) {
            0 => format!("(call $sizes {p} {q})"),
            1 => format!("(call $args {p} {q})"),
            2 => format!("(call $environ_sizes {p} {q})"),
            3 => format!("(call $environ {p} {q})"),
            4 => format!("(call $clock {} (i64.const 1) {q})", small(&a, 3)),
            5 => format!("(call $random {p} {})", small(&b, 63)),
            6 => format!("(call $fdstat {} {q})", small(&a, 7)),
            7 => format!("(call $close (i32.or {} (i32.const 4)))", small(&a, 3)),
            8 => format!("(call $say (i32.const {}) {p} {})", 1 + self.below(2), small(&b, 31)),
            9 | 10 => format!("(call $hear (i32.const 0) {p} {})", small(&b, 7)),
            11 | 12 => format!("(i32.load {} (i32.sub (i32.mul (memory.size) (i32.const 65536)) (i32.or {} (i32.const 4))))", ["", "offset=1"][self.below(2)], small(&a, 63)),
            13 => format!("(i32.store (i32.sub (i32.mul (memory.size) (i32.const 65536)) (i32.or {} (i32.const 4))) {b}) (i32.const 0)", small(&a, 63)),
            14 => "(memory.grow (i32.const 1))".into(),
            _ if stops => match self.below(7) {
                0 | 1 => format!("(call $twice {q})"),
                2 | 3 => format!("(call $start {q})"),
                4 => "(call $yield)".into(),
                5 => format!("(call $wait (i32.const -1) {q} (i32.const {}))", self.below(2)),
                _ => format!("(call $through {p} {q} (i32.or {} (i32.const 1)))", small(&c, 31)),
            },
            15 | 16 => {
                // Past the end now and then
                let t = self.below(self.beside.as_ref().unwrap().tables.len());
                let most = self.beside.as_ref().unwrap().tables[t].len();
                let at = if self.chance(60) { most } else { self.below(most) };
                format!("(ref.is_null (table.get {t} (i32.const {at})))")
            }
            20.. => self.set_entry(),
            17 | 18 => format!("(memory.init $later {q} {} {}) (i32.const 2)", small(&a, 15), small(&c, 15)),
            _ if self.chance(3) => "(data.drop $later) (i32.const 3)".into(),
            _ => "(ref.is_null (global.get $which))".into(),
        }
    }
    /// A number that isn't a NaN with bits that an engine may choose.
    fn plain(t: T, e: &str) -> String {
        match t {
            F32 | F64 => format!("(call $plain_{} {e})", t.name()),
            _ => e.into(),
        }
    }
    fn expr(&mut self, t: T, depth: usize) -> String {
        self.left = self.left.saturating_sub(1);
        if depth == 0 || self.left == 0 {
            return match self.slot(t) {
                Some(s) if !self.chance(4) => format!("(local.get {s})"),
                _ => self.constant(t),
            };
        }
        let depth = depth - 1;
        if t == I32 && self.beside.is_some() && self.chance(6) {
            return format!("(block (result i32) {})", self.asks(depth));
        }
        match self.below(20) {
            0..4 => {
                if let Some(s) = self.slot(t) {
                    return format!("(local.get {s})");
                }
            }
            4..7 => {
                if let Some(s) = self.slot(t) {
                    return format!("(local.tee {s} {})", self.expr(t, depth));
                }
            }
            7 => return self.constant(t),
            8 => return format!("(global.get $g_{})", t.name()),
            9 => {
                let loads: &[&str] = match t {
                    I32 => &["load", "load8_s", "load8_u", "load16_s", "load16_u"],
                    I64 => &["load", "load8_s", "load8_u", "load16_s", "load16_u", "load32_s", "load32_u"],
                    F32 | F64 => &["load"],
                    V128 => &[
                        "load", "load8x8_s", "load8x8_u", "load16x4_s", "load16x4_u", "load32x2_s", "load32x2_u", "load8_splat", "load16_splat", "load32_splat", "load64_splat", "load32_zero",
                        "load64_zero",
                    ],
                };
                let load = loads[self.below(loads.len())];
                return format!("({}.{load} {})", t.name(), self.at(depth));
            }
            10 => {
                let [a, b] = [0; 2].map(|_| self.expr(t, depth));
                return format!("(select (result {}) {a} {b} {})", t.name(), self.expr(I32, depth));
            }
            11 => {
                let c = self.expr(I32, depth);
                self.labels.push(Some(t));
                let [a, b] = [0; 2].map(|_| {
                    let s = self.statements(1, depth);
                    s + &self.expr(t, depth)
                });
                self.labels.pop();
                return format!("(if (result {}) {c} (then {a}) (else {b}))", t.name());
            }
            12 => {
                // A way out with a value, or on with it
                self.labels.push(Some(t));
                let s = self.statements(1, depth);
                let (v, c) = (self.expr(t, depth), self.expr(I32, depth));
                let more = self.expr(t, depth);
                self.labels.pop();
                return format!("(block (result {}) {s} (br_if 0 {v} {c}) (drop) {more})", t.name());
            }
            13 => {
                if let Some(call) = self.call(depth, Some(t)) {
                    return call;
                }
            }
            14 if t == V128 => {
                let lanes: String = (0..16).map(|_| format!("{} ", self.below(32))).collect();
                let [a, b] = [0; 2].map(|_| self.expr(t, depth));
                return format!("(i8x16.shuffle {lanes} {a} {b})");
            }
            14 if t == I32 => {
                return match self.below(3) {
                    0 => "(memory.size)".into(),
                    1 => "(memory.grow (i32.const 1))".into(),
                    _ => format!("(memory.grow {})", self.expr(I32, depth)),
                };
            }
            _ => {}
        }
        let vectors = self.types.contains(&V128);
        let ops = self.ops;
        let op = loop {
            let op = &ops[t as usize][self.below(ops[t as usize].len())];
            if vectors || !op.takes.contains(&V128) {
                break op;
            }
        };
        let mut args: Vec<String> = op.takes.iter().map(|t| self.expr(*t, depth)).collect();
        // What can trap rarely does
        let mut name = op.name.clone();
        if !self.chance(25) {
            if name.contains("div_") || name.contains("rem_") {
                if t == I32 || t == I64 {
                    let n = t.name();
                    args[1] = format!("({n}.or ({n}.and {} ({n}.const 1023)) ({n}.const 1))", args[1]);
                }
            } else if name.contains(".trunc_f") {
                name = name.replace("trunc_f", "trunc_sat_f");
            }
        }
        if name.contains("reinterpret_f") {
            args[0] = Self::plain(op.takes[0], &args[0]);
        }
        // Whose sign a NaN of arithmetic has is the engine's to choose, and only the meter settles it
        if name.ends_with("copysign") {
            args[1] = Self::plain(op.takes[1], &args[1]);
        }
        let lane = if op.lanes > 0 { self.below(op.lanes).to_string() } else { String::new() };
        // The bits of a float in a lane
        if name.contains("x") && name.starts_with('f') && name.contains("_lane") && t == V128 || name == "f32x4.splat" || name == "f64x2.splat" {
            let last = args.len() - 1;
            args[last] = Self::plain(op.takes[last], &args[last]);
        }
        let of = format!("({name} {lane} {})", args.join(" "));
        match (name.starts_with("f32x4"), name.starts_with("f64x2")) {
            (true, _) if t == V128 => format!("(call $plain_f32x4 {of})"),
            (_, true) if t == V128 => format!("(call $plain_f64x2 {of})"),
            _ => of,
        }
    }
    fn statements(&mut self, most: usize, depth: usize) -> String {
        (0..self.below(most + 1)).map(|_| self.statement(depth)).collect()
    }
    /// The number of a label that takes this, as seen from here.
    fn label(&mut self) -> usize {
        self.below(self.labels.len())
    }
    fn statement(&mut self, depth: usize) -> String {
        let depth = depth.saturating_sub(1);
        let t = self.some();
        if self.beside.is_some() && self.chance(6) {
            return format!("(call $see_i32 (block (result i32) {}))\n", self.asks(depth));
        }
        match self.below(20) {
            0..6 => {
                let (v, s) = (self.expr(t, depth), self.slot(t));
                match s {
                    Some(s) => format!("(local.set {s} {v})\n"),
                    None => format!("(drop {v})\n"),
                }
            }
            // One value for several slots
            6..8 => match (self.slot(t), self.slot(t), self.slot(t)) {
                (Some(a), Some(b), Some(c)) => {
                    let v = self.expr(t, depth);
                    match self.below(3) {
                        0 => format!("(local.set {a} (local.tee {b} (local.tee {c} {v})))\n"),
                        1 => format!("(local.set {a} (local.tee {b} {v}))\n"),
                        // Changes places
                        _ => format!("(local.get {a}) (local.get {b}) (local.set {a}) (local.set {b})\n"),
                    }
                }
                _ => String::new(),
            },
            8 => format!("(global.set $g_{} {})\n", t.name(), self.expr(t, depth)),
            9..11 => {
                let stores: &[&str] = match t {
                    I32 => &["store", "store8", "store16"],
                    I64 => &["store", "store8", "store16", "store32"],
                    _ => &["store"],
                };
                let store = stores[self.below(stores.len())];
                let at = self.at(depth);
                let v = self.expr(t, depth);
                format!("({}.{store} {at} {})\n", t.name(), Self::plain(t, &v))
            }
            11..13 => {
                let c = self.expr(I32, depth);
                self.labels.push(None);
                let [a, b] = [0; 2].map(|_| self.statements(3, depth));
                self.labels.pop();
                format!("(if {c} (then {a}) (else {b}))\n")
            }
            13 if self.loops < 2 => {
                let k = format!("$k{}", self.loops);
                let n = 1 + self.below(4);
                self.loops += 1;
                // Nothing jumps to its beginning but its end
                self.labels.push(None);
                let s = self.statements(4, depth);
                self.labels.pop();
                self.loops -= 1;
                format!("(local.set {k} (i32.const {n})) (loop (block {s}) (br_if 0 (local.tee {k} (i32.sub (local.get {k}) (i32.const 1)))))\n")
            }
            14 => {
                self.labels.push(None);
                let (a, c, b) = (self.statements(2, depth), self.expr(I32, depth), self.statements(2, depth));
                self.labels.pop();
                format!("(block {a} (br_if 0 {c}) {b})\n")
            }
            15 => {
                // Three ways by a number
                let i = self.expr(I32, depth);
                // Within the innermost one there is only the number
                self.labels.extend([None; 2]);
                let a = self.statements(2, depth);
                self.labels.pop();
                let b = self.statements(2, depth);
                self.labels.pop();
                let c = self.statements(2, depth);
                let to = [0; 4].map(|_| self.below(3).to_string()).join(" ");
                format!("(block (block (block (br_table {to} {i})) {a}) {b}) {c}\n")
            }
            16 => self.call(depth, None).unwrap_or_default() + "\n",
            17 => {
                let [a, b, n] = [0; 3].map(|_| self.expr(I32, depth));
                let small = |e: &str, most: u32| format!("(i32.and {e} (i32.const {most}))");
                let (a, b, n) = (small(&a, 127), small(&b, 127), small(&n, 31));
                match self.below(2) {
                    0 => format!("(memory.copy {a} {b} {n})\n"),
                    _ => format!("(memory.fill {a} {b} {n})\n"),
                }
            }
            18 if self.chance(4) => {
                let c = self.expr(I32, depth);
                let v = self.funs[self.now].gives.map(|t| self.expr(t, depth)).unwrap_or_default();
                format!("(if {c} (then (return {v})))\n")
            }
            _ if !self.labels.is_empty() => {
                // Out of any block around that takes nothing with it. What comes after isn't reached
                let to = self.label();
                let depth_of = self.labels.len() - 1 - to;
                if self.labels[to].is_some() || self.loops > 0 {
                    return String::new();
                }
                format!("(br_if {depth_of} {})\n", self.expr(I32, depth))
            }
            _ => String::new(),
        }
    }

    fn whole(mut self) -> String {
        let n = 2 + self.below(3);
        for _ in 0..n {
            let takes = (0..self.below(5)).map(|_| self.some()).collect();
            let gives = (!self.chance(4)).then(|| self.some());
            self.funs.push(Fun { takes, gives });
        }
        let mut elems: String = (0..n).map(|i| format!("$f{i} ")).collect();
        elems = format!("(table funcref (elem {elems}))");
        if let Some(stops) = self.beside.as_ref().map(|b| b.stops) {
            (elems, self.beside.as_mut().unwrap().tables) = self.tables_of(stops, n);
        }
        let mut funs = String::new();
        for i in 0..n {
            self.now = i;
            self.left = 60;
            let takes = self.funs[i].takes.clone();
            let mut locals: Vec<T> = (0..1 + self.below(4)).map(|_| self.some()).collect();
            if self.beside.is_some() && self.chance(5) {
                // A frame of another size
                locals.extend([I64; 40]);
            }
            let list = |of: &[T]| of.iter().map(|t| format!("{} ", t.name())).collect::<String>();
            self.slots = [&takes[..], &locals].concat();
            let gives = self.funs[i].gives;
            let result = gives.map(|t| format!("(result {})", t.name())).unwrap_or_default();
            let (params, own) = (list(&takes), list(&locals));
            write!(funs, "(type $f{i} (func (param {params}) {result}))\n(func $f{i} (type $f{i}) (local {own}) (local $k0 i32) (local $k1 i32)\n").unwrap();
            for _ in 0..1 + self.below(6) {
                funs += &self.statement(4);
            }
            // All slots are seen at the end
            for s in 0..self.slots.len() {
                if !self.chance(4) {
                    write!(funs, "(call $see_{} (local.get {s}))\n", self.slots[s].name()).unwrap();
                }
            }
            if let Some(t) = gives {
                funs += &self.expr(t, 3);
            }
            funs += ")\n";
        }
        // From the start each one is called a few times, with numbers that are known only there
        self.slots.clear();
        self.left = 0;
        let mut calls = String::new();
        for i in 0..n {
            for _ in 0..3 {
                let takes = self.funs[i].takes.clone();
                let args: String = takes.iter().map(|t| self.constant(*t)).collect();
                let call = format!("(call $f{i} {args})");
                calls += &match self.funs[i].gives {
                    Some(t) => format!("(call $see_{} {call})\n", t.name()),
                    None => call + "\n",
                };
            }
        }
        let data: String = (0..256).map(|_| format!("\\{:02x}", self.r.next_u32() as u8)).collect();
        let vectors = if self.types.contains(&V128) {
            r#"(global $g_v128 (mut v128) (v128.const i64x2 3 -4))
(func $see_v128 (param v128) (call $see_i64 (i64x2.extract_lane 0 (local.get 0))) (call $see_i64 (i64x2.extract_lane 1 (local.get 0))))
(func $plain_f32x4 (param v128) (result v128) (v128.bitselect (local.get 0) (v128.const i32x4 0x7fc00000 0x7fc00000 0x7fc00000 0x7fc00000) (f32x4.eq (local.get 0) (local.get 0))))
(func $plain_f64x2 (param v128) (result v128) (v128.bitselect (local.get 0) (v128.const i64x2 0x7ff8000000000000 0x7ff8000000000000) (f64x2.eq (local.get 0) (local.get 0))))
"#
        } else {
            ""
        };
        let (imports, more, ends) = match &self.beside {
            None => (String::new(), "", ""),
            Some(b) if b.stops => ([CALLS, PROCESS_CALLS].concat(), [SAYS, PROCESSES].concat().leak() as &str, WAITS),
            Some(_) => (CALLS.into(), [SAYS, "(data $later \"what comes later, or never\") (global $which (mut funcref) (ref.func $f0))\n"].concat().leak() as &str, ""),
        };
        let memory = match &self.beside {
            None => "1 3",
            Some(_) => ["1 3", "1", "2 40", "1 1"][self.below(4)],
        };
        format!(
            r#"(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
{imports}(memory (export "memory") {memory}) (data (i32.const 0) "{data}")
{elems}
(global $seen (mut i64) (i64.const 0))
(global $g_i32 (mut i32) (i32.const 5)) (global $g_i64 (mut i64) (i64.const -6))
(global $g_f32 (mut f32) (f32.const 0.25)) (global $g_f64 (mut f64) (f64.const -7.5))
{vectors}(func $see_i64 (param i64) (global.set $seen (i64.mul (i64.xor (i64.rotl (global.get $seen) (i64.const 5)) (local.get 0)) (i64.const 0x9e3779b97f4a7c15))))
(func $see_i32 (param i32) (call $see_i64 (i64.extend_i32_u (local.get 0))))
(func $plain_f32 (param f32) (result f32) (select (local.get 0) (f32.const nan) (f32.eq (local.get 0) (local.get 0))))
(func $plain_f64 (param f64) (result f64) (select (local.get 0) (f64.const nan) (f64.eq (local.get 0) (local.get 0))))
(func $see_f32 (param f32) (call $see_i32 (i32.reinterpret_f32 (call $plain_f32 (local.get 0)))))
(func $see_f64 (param f64) (call $see_i64 (i64.reinterpret_f64 (call $plain_f64 (local.get 0)))))
{more}{funs}(func (export "_start") (local $i i32)
{calls}{ends}(call $see_i32 (memory.size)) (call $see_i32 (global.get $g_i32)) (call $see_i64 (global.get $g_i64)) (call $see_f32 (global.get $g_f32)) (call $see_f64 (global.get $g_f64))
(loop (call $see_i64 (i64.load (local.get $i))) (br_if 0 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 8))) (i32.const 256))))
(local.set $i (i32.const 0))
(loop (i32.store8 offset=512 (local.get $i) (i32.add (i32.const 97) (i32.wrap_i64 (i64.and (global.get $seen) (i64.const 15)))))
  (global.set $seen (i64.shr_u (global.get $seen) (i64.const 4)))
  (br_if 0 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 16))))
(i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 16))
(drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))
"#
        )
    }
}

/// What a program beside the system calls in either case.
const CALLS: &str = r#"(import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "environ_sizes_get" (func $environ_sizes (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "environ_get" (func $environ (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
(import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
(import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
"#;
const PROCESS_CALLS: &str = r#"(import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
(import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
(import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
(import "wasi_ext" "pipe" (func $pipe (param i32) (result i32)))
(import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
"#;
const SAYS: &str = r#"(func $say (param i32 i32 i32) (result i32)
  (i32.store (i32.const 1024) (local.get 1)) (i32.store (i32.const 1028) (local.get 2))
  (call $write (local.get 0) (i32.const 1024) (i32.const 1) (i32.const 1032)))
(func $hear (param i32 i32 i32) (result i32)
  (i32.store (i32.const 1024) (local.get 1)) (i32.store (i32.const 1028) (local.get 2))
  (call $read (local.get 0) (i32.const 1024) (i32.const 1) (i32.const 1032)))
"#;
/// A few processes at most: whoever is born has the count of who bore it.
const PROCESSES: &str = r#"(global $born (mut i32) (i32.const 0)) (data (i32.const 1040) "/pkg/other") (data (i32.const 1056) "other\00an argument")
(func $twice (param i32) (result i32)
  (if (i32.ge_u (global.get $born) (i32.const 2)) (then (return (i32.const -1))))
  (global.set $born (i32.add (global.get $born) (i32.const 1)))
  (call $fork (i32.const 0) (local.get 0)))
(func $start (param i32) (result i32)
  (if (i32.ge_u (global.get $born) (i32.const 2)) (then (return (i32.const -1))))
  (global.set $born (i32.add (global.get $born) (i32.const 1)))
  (call $spawn (i32.const 1040) (i32.const 10) (i32.const 1056) (i32.const 17) (i32.const 0) (i32.const 0) (local.get 0)))
(func $through (param i32 i32 i32) (result i32) (local i32)
  (if (call $pipe (i32.const 1100)) (then (return (i32.const -1))))
  (local.set 3 (call $say (i32.load (i32.const 1104)) (local.get 0) (local.get 2)))
  (local.set 3 (i32.add (i32.shl (local.get 3) (i32.const 8)) (call $hear (i32.load (i32.const 1100)) (local.get 1) (local.get 2))))
  (drop (call $close (i32.load (i32.const 1100)))) (drop (call $close (i32.load (i32.const 1104))))
  (local.get 3))
"#;
/// For all that it has started, and what became of them.
const WAITS: &str = r#"(loop (if (i32.eqz (local.tee $i (call $wait (i32.const -1) (i32.const 1108) (i32.const 0)))) (then
  (call $see_i64 (i64.load (i32.const 1108))) (br 1))))
"#;

impl Module<'_> {
    /// Tables with every function in one of them, in a few parts that may lie over each other, and what stands where in the end.
    fn tables_of(&mut self, stops: bool, n: usize) -> (String, Vec<Vec<Option<usize>>>) {
        let tables = if stops { 1 } else { 1 + self.below(3) };
        let (mut parts, mut all) = (String::new(), vec![]);
        for t in 0..tables {
            let first = self.below(5);
            let len = first + n + 2 + self.below(6);
            let mut is = vec![None; len];
            for part in 0..self.below(3) + 1 {
                // The first one has them all
                let whole = part == 0;
                let items: Vec<Option<usize>> = match whole {
                    true => (0..n).map(Some).collect(),
                    false => (0..1 + self.below(3)).map(|_| (!self.chance(3)).then(|| self.below(n))).collect(),
                };
                let at = if whole { first } else { self.below(len - items.len()) };
                let list: String = items.iter().map(|f| f.map_or("(ref.null func) ".into(), |f| format!("(ref.func $f{f}) "))).collect();
                write!(parts, "(elem (table {t}) (i32.const {at}) funcref {list})\n").unwrap();
                is[at..at + items.len()].copy_from_slice(&items);
            }
            all.push(is);
        }
        // Every function has a place that nothing lies over
        for f in 0..n {
            if all.iter().all(|t| !t.contains(&Some(f))) {
                let (t, at) = (0, all[0].len());
                all[0].push(Some(f));
                write!(parts, "(elem (table {t}) (i32.const {at}) funcref (ref.func $f{f}))\n").unwrap();
            }
        }
        let text: String = all.iter().map(|t| format!("(table {} funcref)\n", t.len())).collect();
        (text + &parts, all)
    }
}

fn module(seed: u64, ops: &[Vec<Op>; 5]) -> String {
    written(seed, ops, None)
}
fn written(seed: u64, ops: &[Vec<Op>; 5], beside: Option<Beside>) -> String {
    let of = Module {
        r: StdRng::seed_from_u64(seed),
        ops,
        // Half of them without vectors, and some with whole numbers alone
        types: match seed % 4 {
            0 | 1 => &ALL,
            2 => &[I32, I64, F32, F64],
            _ => &[I32, I64],
        },
        funs: vec![],
        now: 0,
        slots: vec![],
        loops: 0,
        labels: vec![],
        left: 0,
        beside,
    };
    of.whole()
}

fn ops_by_what_they_give() -> [Vec<Op>; 5] {
    let mut all: [Vec<Op>; 5] = Default::default();
    ops().into_iter().for_each(|op| all[op.gives as usize].push(op));
    all
}
fn number(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}
fn parsed(text: &str) -> Vec<u8> {
    wat::parse_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}
/// Runs each seed's, and says which is the shortest that differs. Gives how many ended well.
fn all_agree(from: u64, n: u64, run: impl Fn(u64) -> (String, Result<bool, String>) + Sync) -> u64 {
    let bad = Mutex::new(vec![]);
    let ended = |seed: u64| {
        let (text, done) = run(seed);
        done.unwrap_or_else(|why| {
            bad.lock().unwrap().push((text.len(), seed, why, text));
            false
        }) as u64
    };
    let whole: u64 = (from..from + n).into_par_iter().map(ended).sum();
    let mut bad = bad.into_inner().unwrap();
    bad.sort();
    if let Some((_, seed, why, text)) = bad.first() {
        let seeds: Vec<_> = bad.iter().take(20).map(|b| (b.1, &b.2)).collect();
        panic!("{} of {n} differ: {seeds:?}\nthe shortest is {seed}, {why}:\n{text}", bad.len());
    }
    eprintln!("{whole} of {n} end well");
    whole
}
fn caught<T>(of: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    panic::catch_unwind(panic::AssertUnwindSafe(of)).unwrap_or(Err("a panic".into()))
}

#[test]
fn random_modules_do_what_the_reference_does() {
    let (from, n) = (number("SEED", 0), number("MODULES", 20_000));
    let folder = std::env::var("MODULES_TO").ok();
    let ops = ops_by_what_they_give();
    let whole = all_agree(from, n, |seed| {
        let text = module(seed, &ops);
        let bytes = parsed(&text);
        let done = caught(|| agree(&bytes));
        if let (Some(to), Ok(said)) = (&folder, &done) {
            std::fs::write(format!("{to}/{seed}.wasm"), &bytes).unwrap();
            std::fs::write(format!("{to}/{seed}.txt"), said.as_deref().unwrap_or("trap")).unwrap();
        }
        (text, done.map(|said| said.is_some()))
    });
    // Most run to their end, or little of them would be looked at
    assert!(whole > n * 3 / 5);
}

const MOST: u64 = 1 << 29;
/// Whether the run of the first program, which may start the second, is the reference's. The system answers their calls.
fn agree_beside(modules: &[Vec<u8>; 2], look_closely: bool) -> Result<Option<Outcome>, String> {
    let other = cas_ref(&blob_dag_hash(&modules[1]));
    let of = || Invocation {
        args: ["prog", "one"].map(String::from).to_vec(),
        cwd: "/".into(),
        stdin: b"what is written there for it to read".to_vec(),
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 1 << 24,
        max_memory_bytes: 1 << 20,
        packages: vec![("other".into(), other.clone())],
        executables: vec![Executable {
            package: other.clone(),
            bin: "other".into(),
            module: modules[1].clone(),
            env: vec![],
            limits: Default::default(),
        }],
        ..Default::default()
    };
    let theirs = exec::run(of(), &modules[0]);
    let program = Program {
        // Every number is there to be looked at
        pinned: !look_closely,
        ..stated::process(&modules[0], &[&modules[1]]).map_err(|e| e.to_string())?
    };
    let look = stated::look_at_process(&program, &modules[0], of(), MOST);
    if let (true, Ok((steps, name))) = (look_closely, &look) {
        // The rows of a long run fill the memory, and so do those of several at once
        static ONE: Mutex<()> = Mutex::new(());
        if *steps < 1 << 19 {
            let _one = ONE.lock();
            let (run, again) = stated::run_process(&program, &modules[0], of(), MOST).map_err(|e| e.to_string())?;
            if again != *name {
                return Err("another name for a run whose rows are kept".into());
            }
            fits(&program, &run).map_err(|why| format!("in {steps} steps: {why}"))?;
        }
    }
    let ours = look.map(|(_, name)| name);
    match (theirs, ours) {
        (Ok(theirs), Ok(ours)) if ours == theirs.stated.names.run => Ok(Some(theirs.result.outcome)),
        (Ok(theirs), Ok(_)) => Err(format!("another run than {:?} with {} bytes", theirs.result.outcome, theirs.result.stdout.bytes.len())),
        (Ok(_), Err(e)) if e.to_string().contains(FROM_THE_LAST) => Ok(None),
        (Ok(theirs), Err(e)) => Err(format!("{e} instead of {:?}", theirs.result.outcome)),
        (Err(e), Ok(_)) => Err(format!("a run, where the reference has none: {e}")),
        (Err(_), Err(_)) => Ok(Some(Outcome::Trapped)),
    }
}
/// Every row by itself, and all that they say to each other.
fn fits(program: &Program, run: &Run) -> Result<(), String> {
    let shards = run.split(1, &mut StdRng::seed_from_u64(1));
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    used.iter().try_for_each(|(c, t)| c.check(t))?;
    match &leftovers(&used, &program.boundary(&run.shown))[..] {
        [] => Ok(()),
        left => Err(format!("{} left over: {:x?}", left.len(), &left[..left.len().min(8)])),
    }
}

/// The same for programs beside the system: calls of it, processes, another program, several tables, and a memory that grows.
#[test]
fn random_programs_do_what_the_reference_does() {
    let (from, n) = (number("SEED", 0), number("PROGRAMS", 1_000));
    let ops = ops_by_what_they_give();
    let ends: Mutex<BTreeMap<String, u64>> = Default::default();
    let whole = all_agree(from, n, |seed| {
        // The other one never starts any
        let texts = [seed % 3 > 0, false].map(|stops| Beside { stops, tables: vec![] });
        let mut at = 2 * seed;
        let texts = texts.map(|beside| {
            at += 1;
            written(at, &ops, Some(beside))
        });
        let done = caught(|| agree_beside(&[parsed(&texts[0]), parsed(&texts[1])], seed % 50 == 0));
        if let Ok(end) = &done {
            let kind = ["tables", "processes", "processes"][seed as usize % 3];
            *ends.lock().unwrap().entry(format!("{kind}: {end:?}")).or_default() += 1;
        }
        (texts.join("\n"), done.map(|end| end == Some(Outcome::Exit(0))))
    });
    eprintln!("{:?}", ends.into_inner().unwrap());
    assert!(whole > n / 2);
}
