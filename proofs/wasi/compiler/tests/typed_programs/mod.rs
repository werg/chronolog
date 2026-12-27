//! Programs that press where a translator breaks: more live values than registers, more slots than an immediate
//! reaches, many parameters and results, 128-bit values that a function only passes on, traps in the middle.
//! As text (`wat`), so that a failure can be read. Each prints a digest of the memory it wrote.

use std::fmt::Write;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn of<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

type Ty = &'static str;
const TYPES: [Ty; 5] = ["i32", "i64", "f32", "f64", "v128"];

const UNARY: &[(Ty, Ty, &str)] = &[
    ("i32", "i32", "i32.eqz"), ("i32", "i32", "i32.clz"), ("i32", "i32", "i32.ctz"), ("i32", "i32", "i32.popcnt"), ("i32", "i32", "i32.extend8_s"), ("i32", "i32", "i32.extend16_s"),
    ("i64", "i32", "i64.eqz"), ("i64", "i64", "i64.clz"), ("i64", "i64", "i64.ctz"), ("i64", "i64", "i64.popcnt"), ("i64", "i64", "i64.extend8_s"), ("i64", "i64", "i64.extend32_s"),
    ("f32", "f32", "f32.abs"), ("f32", "f32", "f32.neg"), ("f32", "f32", "f32.sqrt"), ("f32", "f32", "f32.nearest"), ("f32", "f32", "f32.floor"),
    ("f64", "f64", "f64.abs"), ("f64", "f64", "f64.neg"), ("f64", "f64", "f64.sqrt"), ("f64", "f64", "f64.trunc"), ("f64", "f64", "f64.ceil"),
    ("i64", "i32", "i32.wrap_i64"), ("i32", "i64", "i64.extend_i32_s"), ("i32", "i64", "i64.extend_i32_u"),
    ("i32", "f32", "f32.convert_i32_s"), ("i32", "f32", "f32.convert_i32_u"), ("i64", "f32", "f32.convert_i64_s"), ("i64", "f32", "f32.convert_i64_u"), ("f64", "f32", "f32.demote_f64"),
    ("i32", "f64", "f64.convert_i32_s"), ("i32", "f64", "f64.convert_i32_u"), ("i64", "f64", "f64.convert_i64_s"), ("i64", "f64", "f64.convert_i64_u"), ("f32", "f64", "f64.promote_f32"),
    ("f32", "i32", "i32.reinterpret_f32"), ("f64", "i64", "i64.reinterpret_f64"), ("i32", "f32", "f32.reinterpret_i32"), ("i64", "f64", "f64.reinterpret_i64"),
    ("f32", "i32", "i32.trunc_sat_f32_s"), ("f32", "i32", "i32.trunc_sat_f32_u"), ("f64", "i32", "i32.trunc_sat_f64_s"), ("f64", "i32", "i32.trunc_sat_f64_u"),
    ("f32", "i64", "i64.trunc_sat_f32_s"), ("f32", "i64", "i64.trunc_sat_f32_u"), ("f64", "i64", "i64.trunc_sat_f64_s"), ("f64", "i64", "i64.trunc_sat_f64_u"),
];
const VECTOR_UNARY: &[(Ty, Ty, &str)] = &[
    ("i32", "v128", "i8x16.splat"), ("i32", "v128", "i32x4.splat"), ("i64", "v128", "i64x2.splat"), ("f32", "v128", "f32x4.splat"), ("f64", "v128", "f64x2.splat"),
    ("v128", "i32", "i32x4.extract_lane 3"), ("v128", "i64", "i64x2.extract_lane 1"), ("v128", "f64", "f64x2.extract_lane 1"), ("v128", "i32", "i8x16.extract_lane_s 9"),
    ("v128", "v128", "v128.not"), ("v128", "i32", "v128.any_true"), ("v128", "i32", "i32x4.bitmask"), ("v128", "v128", "i16x8.abs"),
];
const TRAPPING_UNARY: &[(Ty, Ty, &str)] = &[
    ("f32", "i32", "i32.trunc_f32_s"), ("f32", "i32", "i32.trunc_f32_u"), ("f64", "i32", "i32.trunc_f64_s"), ("f64", "i32", "i32.trunc_f64_u"),
    ("f32", "i64", "i64.trunc_f32_s"), ("f32", "i64", "i64.trunc_f32_u"), ("f64", "i64", "i64.trunc_f64_s"), ("f64", "i64", "i64.trunc_f64_u"),
];
/// `(operands, result, names)`
const BINARY: &[(Ty, Ty, &[&str])] = &[
    ("i32", "i32", &["i32.add", "i32.sub", "i32.mul", "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr"]),
    ("i32", "i32", &["i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u"]),
    ("i64", "i64", &["i64.add", "i64.sub", "i64.mul", "i64.and", "i64.or", "i64.xor", "i64.shl", "i64.shr_s", "i64.shr_u", "i64.rotl", "i64.rotr"]),
    ("i64", "i32", &["i64.eq", "i64.ne", "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s", "i64.ge_u"]),
    ("f32", "f32", &["f32.add", "f32.sub", "f32.mul", "f32.div", "f32.min", "f32.max", "f32.copysign"]),
    ("f64", "f64", &["f64.add", "f64.sub", "f64.mul", "f64.div", "f64.min", "f64.max", "f64.copysign"]),
    ("f32", "i32", &["f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge"]),
    ("f64", "i32", &["f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge"]),
];
const VECTOR_BINARY: &[&str] = &["i32x4.add", "i8x16.sub", "i64x2.mul", "v128.xor", "v128.and", "f64x2.add", "i16x8.min_s", "i8x16.swizzle", "i32x4.gt_u", "i8x16.shuffle 0 31 2 29 4 27 6 25 8 23 10 21 12 19 14 17"];
const DIVISIONS: &[(Ty, &[&str])] = &[("i32", &["i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u"]), ("i64", &["i64.div_s", "i64.div_u", "i64.rem_s", "i64.rem_u"])];
const LOADS: &[(Ty, &str)] = &[
    ("i32", "i32.load"), ("i32", "i32.load8_s"), ("i32", "i32.load8_u"), ("i32", "i32.load16_s"), ("i32", "i32.load16_u"),
    ("i64", "i64.load"), ("i64", "i64.load8_s"), ("i64", "i64.load16_u"), ("i64", "i64.load32_s"), ("i64", "i64.load32_u"), ("f32", "f32.load"), ("f64", "f64.load"),
];

#[derive(Clone)]
struct Signature {
    params: Vec<Ty>,
    results: Vec<Ty>,
}

struct Body<'a> {
    rng: &'a mut Rng,
    out: String,
    /// The block's values: a block sees only its own, and those beneath stay live
    stack: Vec<Ty>,
    /// Types of the parameters, then of the locals
    locals: Vec<Ty>,
    /// Locals that only a loop counts in
    counters: Vec<usize>,
    /// What it may call: `(index, signature)`, all later ones, so nothing recurses
    calls: Vec<(usize, Signature)>,
    /// How many values are held before some are used up
    held: usize,
    traps: bool,
    /// 128-bit values are only passed on here, by no instruction that is about them
    passes_vectors: bool,
    budget: usize,
    depth: usize,
}

impl Body<'_> {
    fn say(&mut self, text: impl AsRef<str>) {
        let _ = writeln!(self.out, "    {}", text.as_ref());
    }

    fn constant(&mut self, ty: Ty) {
        let bits = match self.rng.below(4) {
            0 => self.rng.of(&[0, 1, u64::MAX, 0x7fff_ffff, 0x8000_0000, 0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, 31, 64]),
            1 => self.rng.next() % 200,
            _ => self.rng.next(),
        };
        let small = [0.0, -0.0, 1.5, -2.75, 1e9, 3.0e18, -1e-3, 65536.0][self.rng.below(8)];
        let text = match ty {
            "i32" => format!("i32.const {}", bits as i32),
            "i64" => format!("i64.const {}", bits as i64),
            "f32" => format!("f32.const {small:?}"),
            "f64" => format!("f64.const {small:?}"),
            _ => format!("v128.const i64x2 {} {}", bits as i64, self.rng.next() as i64),
        };
        self.say(text);
        self.stack.push(ty);
    }

    fn local(&mut self, ty: Ty) -> Option<usize> {
        let of: Vec<usize> = (0..self.locals.len()).filter(|i| self.locals[*i] == ty && !self.counters.contains(i)).collect();
        (!of.is_empty()).then(|| self.rng.of(&of))
    }

    fn value(&mut self, ty: Ty) {
        match self.local(ty) {
            Some(i) if ty == "v128" || !self.rng.one_in(4) => {
                self.say(format!("local.get {i}"));
                self.stack.push(ty);
            }
            _ if ty == "v128" && self.passes_vectors => {
                // The one source of such a value that says nothing of its type
                self.say("call $vector");
                self.stack.push(ty);
            }
            _ => self.constant(ty),
        }
    }

    /// Takes the top value away, so that a later step or the digest sees it.
    fn sink(&mut self) {
        let ty = *self.stack.last().unwrap();
        match self.local(ty) {
            Some(i) if !self.rng.one_in(3) => {
                self.say(format!("local.set {i}"));
                self.stack.pop();
            }
            _ if ty == "v128" && self.passes_vectors => {
                self.say("call $keep");
                self.stack.pop();
            }
            _ => {
                let at = 1024 + self.rng.below(2000);
                let i = match ty { "i32" => 0, "i64" => 1, "f32" => 2, "f64" => 3, _ => 4 };
                self.say(format!("call $store{i} (; {at} ;)"));
                self.stack.pop();
            }
        }
    }

    /// Makes the top of the stack these types, using what is there where it fits.
    fn want(&mut self, types: &[Ty]) {
        let fits = self.stack.len() >= types.len() && self.stack[self.stack.len() - types.len()..] == *types;
        if !fits {
            for ty in types {
                self.value(ty);
            }
        }
    }

    fn took(&mut self, count: usize, results: &[Ty]) {
        self.stack.truncate(self.stack.len() - count);
        self.stack.extend(results);
    }

    fn step(&mut self) {
        let vectors = !self.passes_vectors;
        if self.stack.len() > self.held {
            for _ in 0..1 + self.rng.below(self.stack.len()) {
                if self.stack.len() > 1 && self.rng.one_in(2) { self.use_top() } else if !self.stack.is_empty() { self.sink() }
            }
            return;
        }
        match self.rng.below(24) {
            0..=6 => { let ty = self.some_type(); self.value(ty) }
            7..=12 => self.use_top(),
            13 => {
                let ty = self.some_type();
                self.want(&[ty, ty, "i32"]);
                let named = self.rng.one_in(4);
                self.say(if named { format!("select (result {ty})") } else { "select".into() });
                self.took(3, &[ty]);
            }
            14 => {
                let (ty, op) = self.rng.of(LOADS);
                self.want(&["i32"]);
                self.say("i32.const 2047\n    i32.and");
                let offset = 1024 + self.rng.below(9);
                self.say(format!("{op} offset={offset}"));
                self.took(1, &[ty]);
            }
            15 => {
                if let Some(ty) = self.stack.last().copied() {
                    if let Some(i) = self.local(ty) { self.say(format!("local.tee {i}")) }
                }
            }
            16 => {
                let g = self.rng.below(if vectors { 5 } else { 4 });
                self.want(&[TYPES[g]]);
                self.say(format!("global.set {g}\n    global.get {g}"));
            }
            17 | 18 if !self.calls.is_empty() => {
                let (index, sig) = self.calls[self.rng.below(self.calls.len())].clone();
                self.want(&sig.params);
                if self.rng.one_in(3) {
                    self.say(format!("i32.const {index}\n    call_indirect (type $t{index})"));
                } else {
                    self.say(format!("call $f{index}"));
                }
                self.took(sig.params.len(), &sig.results);
            }
            19 | 20 if self.depth < 3 => {
                let ty = self.some_type();
                self.want(&["i32"]);
                self.took(1, &[]);
                self.say(format!("if (result {ty})"));
                self.inner(ty, false);
                self.say("else");
                self.inner(ty, false);
                self.say("end");
                self.stack.push(ty);
            }
            21 if self.depth < 3 => {
                let ty = self.some_type();
                self.say(format!("block (result {ty})"));
                self.inner(ty, true);
                self.say("end");
                self.stack.push(ty);
            }
            22 if self.depth < 2 => {
                let free = (0..self.locals.len()).rev().find(|i| self.locals[*i] == "i32" && !self.counters.contains(i));
                if let Some(counter) = free {
                    let ty = self.some_type();
                    self.counters.push(counter);
                    let times = 1 + self.rng.below(4);
                    self.say(format!("i32.const {times}\n    local.set {counter}\n    loop (result {ty})"));
                    self.inner(ty, false);
                    self.say(format!("local.get {counter}\n    i32.const 1\n    i32.sub\n    local.tee {counter}"));
                    // Goes on without the value: a loop's label takes none
                    self.say(format!("if (param {ty}) (result {ty})\n    call $again{}\n    br 1\n    end", TYPES.iter().position(|t| *t == ty).unwrap()));
                    self.say("end");
                    self.counters.pop();
                    self.stack.push(ty);
                }
            }
            _ => {
                self.want(&["i32"]);
                self.say("i32.const 1\n    i32.and\n    memory.grow");
            }
        }
    }

    fn some_type(&mut self) -> Ty {
        if self.passes_vectors && self.rng.one_in(3) { "v128" } else { let n = if self.passes_vectors { 4 } else { 5 }; TYPES[self.rng.below(n)] }
    }

    fn use_top(&mut self) {
        let Some(top) = self.stack.last().copied() else { return };
        let twice = self.stack.len() > 1 && self.stack[self.stack.len() - 2] == top;
        if twice || self.rng.one_in(2) {
            if !twice { self.value(top) }
            if top == "v128" {
                if self.passes_vectors {
                    self.want(&["v128", "v128", "i32"]);
                    self.say("select");
                    self.took(3, &["v128"]);
                } else {
                    let op = self.rng.of(VECTOR_BINARY);
                    self.say(op);
                    self.took(2, &["v128"]);
                }
                return;
            }
            if self.traps && self.rng.one_in(6) {
                if let Some((ty, ops)) = DIVISIONS.iter().find(|(ty, _)| *ty == top) {
                    let op = self.rng.of(ops);
                    self.say(op);
                    self.took(2, &[ty]);
                    return;
                }
            }
            let of: Vec<_> = BINARY.iter().filter(|(ty, ..)| *ty == top).collect();
            let (_, result, ops) = self.rng.of(&of);
            let op = self.rng.of(ops);
            self.say(op);
            self.took(2, &[result]);
            return;
        }
        let mut of: Vec<_> = UNARY.iter().filter(|(ty, ..)| *ty == top).collect();
        if !self.passes_vectors { of.extend(VECTOR_UNARY.iter().filter(|(ty, ..)| *ty == top)) }
        if self.traps && self.rng.one_in(6) { of.extend(TRAPPING_UNARY.iter().filter(|(ty, ..)| *ty == top)) }
        if of.is_empty() { return self.sink() }
        let (_, result, op) = self.rng.of(&of);
        self.say(op);
        self.took(1, &[result]);
    }

    /// The inside of a block that leaves one value, sometimes by a branch out of the middle.
    fn inner(&mut self, ty: Ty, leaves: bool) {
        let outer = std::mem::take(&mut self.stack);
        self.depth += 1;
        let steps = 2 + self.rng.below(9);
        for _ in 0..steps {
            if self.budget == 0 { break }
            self.budget -= 1;
            self.step();
        }
        if leaves {
            self.want(&[ty, "i32"]);
            self.say("br_if 0");
            self.took(1, &[]);
            if self.rng.one_in(3) {
                self.say(format!("block (param {ty}) (result {ty})"));
                self.value("i32");
                self.say("br_table 0 1 0 1\n    end");
                self.took(1, &[]);
            }
        }
        self.finish(&[ty]);
        self.depth -= 1;
        self.stack = outer;
    }

    fn finish(&mut self, types: &[Ty]) {
        while !self.stack.is_empty() && self.stack != types { self.sink() }
        if self.stack != types {
            for ty in types { self.value(ty) }
        }
    }
}

/// The program around the functions: it calls `$run` and prints 64 bits of what memory and the globals hold then.
fn whole(functions: &str, count: usize) -> String {
    let table: String = (0..count).fold(String::new(), |s, i| s + &format!(" $f{i}"));
    let stores: String = TYPES.iter().enumerate().fold(String::new(), |s, (i, ty)| s + &format!(
        "  (func $store{i} (param {ty}) (local i32) global.get $at local.tee 1 i32.const 16 i32.add i32.const 4080 i32.and global.set $at local.get 1 local.get 0 {ty}.store offset=1024 align=1)
  (func $again{i} (param {ty}) local.get 0 call $store{i})\n"));
    format!(r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 4)
  (global (mut i32) (i32.const 77)) (global (mut i64) (i64.const -5)) (global (mut f32) (f32.const 1.25)) (global (mut f64) (f64.const -9.5))
  (global $wide (mut v128) (v128.const i64x2 81985529216486895 -81985529216486895))
  (global $at (mut i32) (i32.const 0))
  (table funcref (elem{table}))
{stores}  (func $vector (result v128) global.get $wide global.get $wide global.get $wide i64x2.extract_lane 0 i64.const 7046029254386353131 i64.mul i64x2.replace_lane 0 global.set $wide)
  (func $keep (param v128) local.get 0 call $store4)
{functions}
  (func (export "_start") (local $i i32) (local $h i64)
    call $run
    i32.const 16 memory.size i32.store
    global.get 0 call $store0 global.get 1 call $store1 global.get 2 call $store2 global.get 3 call $store3
    loop
      local.get $h i64.const 1099511628211 i64.mul local.get $i i64.load offset=1024 i64.add local.tee $h i64.const 29 i64.rotl local.set $h
      local.get $i i32.const 8 i32.add local.tee $i i32.const 4200 i32.lt_u br_if 0
    end
    local.get $h i32.const 16 i64.load32_u i64.add local.set $h
    i32.const 0 local.set $i
    loop
      local.get $i local.get $h i64.const 15 i64.and i32.wrap_i64 i32.const 97 i32.add i32.store8 offset=32
      local.get $h i64.const 4 i64.shr_u local.set $h
      local.get $i i32.const 1 i32.add local.tee $i i32.const 16 i32.lt_u br_if 0
    end
    i32.const 0 i32.const 32 i32.store i32.const 4 i32.const 16 i32.store
    i32.const 1 i32.const 0 i32.const 1 i32.const 8 call $fd_write drop))"#)
}

/// The program of a seed.
pub fn program(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x5851_f42d_4c95_7f2d) ^ 0x2026_1227);
    let (many, traps, held) = (seed % 16 == 7, seed % 5 == 4, rng.of(&[4usize, 9, 14, 24]));
    let count = 2 + rng.below(9);
    let vectors_only_passed: Vec<bool> = (0..count).map(|_| rng.one_in(3)).collect();
    let signatures: Vec<Signature> = (0..count).map(|i| {
        let types = |rng: &mut Rng, most: usize, wide: bool| -> Vec<Ty> { (0..rng.below(most + 1)).map(|_| TYPES[rng.below(if wide { 5 } else { 4 })]).collect() };
        // Of a function that only passes vectors on, no parameter tells that there are any
        let wide = !vectors_only_passed[i];
        let mut params = types(&mut rng, 10, wide);
        let mut results = types(&mut rng, 4, true);
        if many && i > 0 {
            while params.len() < 126 + 9 * i { params.push(TYPES[rng.below(4)]) }
            while results.len() < 120 + 11 * i { results.push(TYPES[rng.below(5)]) }
        }
        Signature { params, results }
    }).collect();
    let mut functions = String::new();
    let body = |rng: &mut Rng, params: &[Ty], results: &[Ty], calls: Vec<(usize, Signature)>, passes_vectors: bool, steps: usize| -> String {
        let extra: Vec<Ty> = (0..2 + rng.below(9)).map(|_| TYPES[rng.below(if passes_vectors { 4 } else { 5 })]).chain(["i32"; 3]).collect();
        let locals: Vec<Ty> = params.iter().copied().chain(extra.iter().copied()).collect();
        let mut b = Body { rng, out: String::new(), stack: Vec::new(), locals, counters: Vec::new(), calls, held, traps, passes_vectors, budget: steps, depth: 0 };
        while b.budget > 0 {
            b.budget -= 1;
            b.step();
        }
        b.finish(results);
        format!("    (local {})\n{}", extra.join(" "), b.out)
    };
    let list = |word: &str, types: &[Ty]| if types.is_empty() { String::new() } else { format!(" ({word} {})", types.join(" ")) };
    for (i, sig) in signatures.iter().enumerate() {
        let calls = (i + 1..count).map(|j| (j, signatures[j].clone())).collect();
        // Many short ones: a slot that nothing uses again is where a register's value may be let go
        let steps = if rng.one_in(2) { 2 + rng.below(12) } else { 10 + rng.below(70) };
        let text = body(&mut rng, &sig.params, &sig.results, calls, vectors_only_passed[i], steps);
        let kind = format!("{}{}", list("param", &sig.params), list("result", &sig.results));
        let _ = write!(functions, "  (type $t{i} (func{kind}))\n  (func $f{i}{kind}\n{text}  )\n");
    }
    let run = body(&mut rng, &[], &[], signatures.iter().cloned().enumerate().collect(), false, 60);
    whole(&format!("{functions}  (func $run\n{run}  )"), count)
}

/// Written for one thing each.
pub fn written() -> Vec<(&'static str, String)> {
    let run = |functions: &str| whole(&format!("  (func $f0)\n{functions}"), 1);
    let many = |n: usize, one: &str| vec![one; n].join(" ");
    let mut all = vec![
        ("an operand in use when a register is freed for the other", run(&((1..12).fold(String::new(), |s, n| {
            // The first value waits while n others are added up, each by way of a register
            let adds = (2..=n).fold(String::new(), |s, i| s + &format!(" local.get {i} i32.add"));
            s + &format!("(func $g{n} (param {p}) (result i32) (local i32) local.get 0 local.get 1{adds} local.tee 12 i32.sub)\n", p = ["i32"; 12].join(" "))
        }) + "(func $run" + &(1..12).fold(String::new(), |s, n| s + &(1..13).fold(String::new(), |s, i| s + &format!(" i32.const {}", i * i * 5)) + &format!(" call $g{n} call $store0")) + ")"))),
        ("a conversion that can trap, of a value that is used once", run(
            "(func $g (param f64) local.get 0 f64.const 1e6 f64.mul i32.trunc_f64_s drop)
             (func $run f64.const 7 call $g i32.const 1 call $store0 f64.const 1e6 call $g)")),
        ("both halves of a vector through a function without vector instructions", run(
            "(func $a (result v128) v128.const i64x2 1 2) (func $b (result v128) v128.const i64x2 3 4)
             (func $g (param i32) (result v128) call $a call $b local.get 0 select)
             (func $run i32.const 0 call $g call $store4 i32.const 1 call $g call $store4)")),
    ];
    for n in [127usize, 128, 129, 200, 700] {
        let values: String = (0..n).fold(String::new(), |s, i| s + &format!(" i32.const {}", i * 7 + 1));
        let sum = many(n - 1, "i32.add i32.const 3 i32.mul");
        all.push((["127 values", "128 values", "129 values", "200 values", "700 values"][[127, 128, 129, 200, 700].iter().position(|m| *m == n).unwrap()], run(&format!(
            "(type $many (func (param {p}) (result {p})))
             (func $g (type $many) {back})
             (func $run {values} call $g {sum} call $store0)",
            p = many(n, "i32"), back = (0..n).rev().fold(String::new(), |s, i| s + &format!(" local.get {i}"))))));
    }
    all.push(("a `_start` that takes something",
        r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1)
             (func (export "_start") (param i32 i32 i32) local.get 0 local.get 1 i32.or local.get 2 i32.or i32.const 5 i32.add call $exit))"#.into()));
    all
}
