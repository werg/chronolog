//! From the register IR of `chronolog-wasm-compiler` to lines of the machine.
//!
//! That IR moves every operand of the stack machine with an instruction of its own. Here most of these go away: values are followed through copies, constants become parts of instructions, comparisons
//! become parts of branches, and what nobody reads isn't computed. What a run costs, how deep its calls go and where it traps stay the same: fuel belongs to lines, a frame's place says its depth, and
//! a run that traps has no proof.

use std::collections::HashMap;

use chronolog_wasm_compiler::{
    CompiledFunc, CompiledModule,
    ir::{ConstExpr, ConvOp, I32BinOp, I32UnOp, I64BinOp, I64UnOp, LoadKind, Op, StoreKind},
};

use crate::machine::{
    Class, DOUBLE, FRAME, HALF, Inst, LEFT, NOT, NOWHERE, ORDER, Program, RETURN, ROTATE, SIGNED,
    Space, alu,
};

pub type Reg = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V {
    R(Reg),
    K(u64),
}
use V::{K, R};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Sub,
    And,
    Or,
    Xor,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cc {
    Eq,
    Ne,
    /// `a >= b`
    Ge,
    Lt,
    /// Signed.
    GeS,
    LtS,
}
impl Cc {
    fn not(self) -> Self {
        match self {
            Cc::Eq => Cc::Ne,
            Cc::Ne => Cc::Eq,
            Cc::Ge => Cc::Lt,
            Cc::Lt => Cc::Ge,
            Cc::GeS => Cc::LtS,
            Cc::LtS => Cc::GeS,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sh {
    Shl,
    ShrU,
    ShrS,
    Rotl,
    Rotr,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Far {
    /// A slot of the frame so many bytes of frames further.
    Frame(u64, Reg),
    Global(u32),
}

type Block = usize;

#[derive(Clone, Debug, PartialEq)]
enum I {
    Mov(Reg, V),
    Alu(Alu, bool, Reg, V, V),
    Set(Cc, bool, Reg, V, V),
    Shift(Sh, bool, Reg, V, V),
    Mul(bool, Reg, V, V),
    /// Of 64 bits, without a sign. `true`: the rest.
    Div(bool, Reg, V, V),
    Select(Reg, V, V, V),
    Load {
        d: Reg,
        a: V,
        off: u64,
        bytes: u32,
    },
    Store {
        a: V,
        v: V,
        off: u64,
        bytes: u32,
    },
    Put(V, Far),
    Get(Reg, Far),
    Call(usize),
    CallR(V),
    Show(V, V),
    Grow(V),
    Sha(V),
    Fuel(u64),
}

#[derive(Clone, Debug)]
enum End {
    Jump(Block),
    Br(Cc, bool, V, V, Block, Block),
    Return,
    Halt,
    /// The run is over, and this function goes on.
    Settle(usize),
    Never(String),
}

impl I {
    fn uses(&mut self, mut f: impl FnMut(&mut V)) {
        match self {
            I::Mov(_, a)
            | I::Put(a, _)
            | I::CallR(a)
            | I::Grow(a)
            | I::Sha(a)
            | I::Load { a, .. } => f(a),
            I::Alu(_, _, _, a, b)
            | I::Set(_, _, _, a, b)
            | I::Shift(_, _, _, a, b)
            | I::Mul(_, _, a, b)
            | I::Div(_, _, a, b)
            | I::Show(a, b)
            | I::Store { a, v: b, .. } => {
                f(a);
                f(b);
            }
            I::Select(_, a, b, c) => [a, b, c].into_iter().for_each(f),
            I::Get(..) | I::Call(_) | I::Fuel(_) => {}
        }
    }
    fn def(&mut self) -> Option<&mut Reg> {
        match self {
            I::Mov(d, _)
            | I::Alu(_, _, d, ..)
            | I::Set(_, _, d, ..)
            | I::Shift(_, _, d, ..)
            | I::Mul(_, d, ..)
            | I::Div(_, d, ..)
            | I::Select(d, ..)
            | I::Load { d, .. }
            | I::Get(d, _) => Some(d),
            _ => None,
        }
    }
    /// Whether it can go when nobody reads what it computes. A load can trap, and so can a division.
    fn idle(&self) -> bool {
        !matches!(self, I::Load { .. } | I::Div(..))
    }
}

impl End {
    fn uses(&mut self, mut f: impl FnMut(&mut V)) {
        if let End::Br(_, _, a, b, ..) = self {
            f(a);
            f(b);
        }
    }
    fn to(&self) -> Vec<Block> {
        match self {
            End::Jump(a) => vec![*a],
            End::Br(.., a, b) => vec![*a, *b],
            _ => vec![],
        }
    }
}

/// A function on its way: blocks over slots.
struct Fun {
    blocks: Vec<(Vec<I>, End)>,
    at: Block,
    regs: Reg,
    params: Reg,
    results: Reg,
    /// How much deeper its frame is than its caller's.
    step: u64,
    place: Place,
}

/// Where a module keeps its things.
#[derive(Clone, Copy)]
struct Place {
    memory: u64,
    table: Space,
    /// Its first global, of those that the machine has for it.
    globals: u32,
}
const FIRST: Place = Place {
    memory: Space::Memory.base(),
    table: Space::Table,
    globals: 0,
};

const LOW: u64 = 0xffff_ffff;
fn cut(wide: bool, v: u64) -> u64 {
    if wide { v } else { v & LOW }
}
fn sign(wide: bool) -> u64 {
    if wide { 1 << 63 } else { 1 << 31 }
}

impl Fun {
    fn new(params: Reg, regs: Reg, step: u64, place: Place) -> Self {
        Self {
            blocks: vec![(vec![], End::Never("an open block".into()))],
            at: 0,
            regs,
            params,
            results: 0,
            step,
            place,
        }
    }
    fn reg(&mut self) -> Reg {
        self.regs += 1;
        self.regs - 1
    }
    fn block(&mut self) -> Block {
        self.blocks
            .push((vec![], End::Never("an open block".into())));
        self.blocks.len() - 1
    }
    fn i(&mut self, i: I) {
        self.blocks[self.at].0.push(i);
    }
    fn end(&mut self, end: End) {
        self.blocks[self.at].1 = end;
    }
    fn alu(&mut self, op: Alu, wide: bool, a: V, b: V) -> V {
        let d = self.reg();
        self.i(I::Alu(op, wide, d, a, b));
        R(d)
    }
    fn shift(&mut self, op: Sh, wide: bool, a: V, b: V) -> V {
        let d = self.reg();
        self.i(I::Shift(op, wide, d, a, b));
        R(d)
    }
    fn mov(&mut self, d: Reg, v: V) {
        self.i(I::Mov(d, v));
    }
    fn load(&mut self, a: V, off: u64, bytes: u32) -> V {
        let d = self.reg();
        self.i(I::Load { d, a, off, bytes });
        R(d)
    }
    fn store(&mut self, a: V, off: u64, v: V, bytes: u32) {
        self.i(I::Store { a, v, off, bytes });
    }
    fn global(&mut self, g: u32) -> V {
        let d = self.reg();
        self.i(I::Get(d, Far::Global(self.place.globals + g)));
        R(d)
    }
    fn set_global(&mut self, g: u32, v: V) {
        self.i(I::Put(v, Far::Global(self.place.globals + g)));
    }
    /// Goes on in a new block if it holds, and else to `other`.
    fn check(&mut self, cc: Cc, a: V, b: V, other: Block) {
        let go = self.block();
        self.end(End::Br(cc, true, a, b, go, other));
        self.at = go;
    }
    fn trap(&mut self, why: &str) -> Block {
        let b = self.block();
        self.blocks[b].1 = End::Never(why.into());
        b
    }
    /// `i32` or `i64` with its sign, in 64 bits.
    fn signed(&mut self, wide: bool, v: V) -> V {
        if wide {
            v
        } else {
            self.sign_extend(v, 32, true)
        }
    }
    fn sign_extend(&mut self, v: V, bits: u64, wide: bool) -> V {
        let up = self.shift(Sh::Shl, true, v, K(64 - bits));
        let v = self.shift(Sh::ShrS, true, up, K(64 - bits));
        if wide {
            v
        } else {
            self.alu(Alu::And, true, v, K(LOW))
        }
    }
    fn count_ones(&mut self, x: V) -> V {
        let m = [
            0x5555_5555_5555_5555,
            0x3333_3333_3333_3333,
            0x0f0f_0f0f_0f0f_0f0f,
        ];
        let half = self.shift(Sh::ShrU, true, x, K(1));
        let half = self.alu(Alu::And, true, half, K(m[0]));
        let x = self.alu(Alu::Sub, true, x, half);
        let up = self.shift(Sh::ShrU, true, x, K(2));
        let (a, b) = (
            self.alu(Alu::And, true, x, K(m[1])),
            self.alu(Alu::And, true, up, K(m[1])),
        );
        let x = self.alu(Alu::Add, true, a, b);
        let up = self.shift(Sh::ShrU, true, x, K(4));
        let x = self.alu(Alu::Add, true, x, up);
        let x = self.alu(Alu::And, true, x, K(m[2]));
        let d = self.reg();
        self.i(I::Mul(true, d, x, K(0x0101_0101_0101_0101)));
        self.shift(Sh::ShrU, true, R(d), K(56))
    }
    fn trailing_zeros(&mut self, x: V, bits: u64) -> V {
        let x = if bits == 32 {
            self.alu(Alu::Or, true, x, K(1 << 32))
        } else {
            x
        };
        let less = self.alu(Alu::Sub, true, x, K(1));
        let not = self.alu(Alu::Xor, true, x, K(u64::MAX));
        let below = self.alu(Alu::And, true, less, not);
        self.count_ones(below)
    }
    fn leading_zeros(&mut self, mut x: V, bits: u64) -> V {
        for by in [1, 2, 4, 8, 16, 32] {
            let down = self.shift(Sh::ShrU, true, x, K(by));
            x = self.alu(Alu::Or, true, x, down);
        }
        let ones = self.count_ones(x);
        self.alu(Alu::Sub, true, K(bits), ones)
    }
    fn divide(&mut self, wide: bool, signed: bool, rest: bool, d: Reg, a: V, b: V) {
        let zero = self.trap("a division by zero");
        self.check(Cc::Ne, b, K(0), zero);
        if !signed {
            return self.i(I::Div(rest, d, a, b));
        }
        let (a, b) = (self.signed(wide, a), self.signed(wide, b));
        let (na, nb) = (
            self.shift(Sh::ShrS, true, a, K(63)),
            self.shift(Sh::ShrS, true, b, K(63)),
        );
        let mut positive = |v: V, n: V| {
            let v = self.alu(Alu::Xor, true, v, n);
            self.alu(Alu::Sub, true, v, n)
        };
        let (x, y) = (positive(a, na), positive(b, nb));
        let q = self.reg();
        self.i(I::Div(rest, q, x, y));
        // The rest has the sign of what is divided
        let n = if rest {
            na
        } else {
            self.alu(Alu::Xor, true, na, nb)
        };
        let v = self.alu(Alu::Xor, true, R(q), n);
        let v = self.alu(Alu::Sub, true, v, n);
        if !rest {
            // Only the lowest number divided by -1 comes out as its own negative
            let over = self.trap("a quotient that is too large");
            let (go, look) = (self.block(), self.block());
            self.end(End::Br(Cc::Ne, true, R(q), K(sign(wide)), go, look));
            self.at = look;
            self.end(End::Br(Cc::Ne, true, n, K(0), go, over));
            self.at = go;
        }
        self.i(I::Alu(Alu::And, true, d, v, K(cut(wide, u64::MAX))));
    }

    /// Copies `n` bytes upwards. Uses up its registers.
    fn copy_up(&mut self, to: Reg, to_off: u64, from: Reg, from_off: u64, n: Reg) {
        let (many, step, few, one, done) = (
            self.block(),
            self.block(),
            self.block(),
            self.block(),
            self.block(),
        );
        self.end(End::Jump(many));
        self.at = many;
        self.end(End::Br(Cc::Ge, true, R(n), K(8), step, few));
        for (at, bytes, back) in [(step, 8, many), (one, 1, few)] {
            self.at = at;
            let v = self.load(R(from), from_off, bytes);
            self.store(R(to), to_off, v, bytes);
            for (r, op) in [(from, Alu::Add), (to, Alu::Add), (n, Alu::Sub)] {
                self.i(I::Alu(op, true, r, R(r), K(bytes as u64)));
            }
            self.end(End::Jump(back));
        }
        self.at = few;
        self.end(End::Br(Cc::Ne, true, R(n), K(0), one, done));
        self.at = done;
    }

    fn bounds(&mut self, start: V, n: V) {
        let pages = self.global(PAGES);
        let size = self.shift(Sh::Shl, true, pages, K(16));
        let end = self.alu(Alu::Add, true, start, n);
        let out = self.trap("an access outside of the memory");
        self.check(Cc::Ge, size, end, out);
    }

    /// Two parts of the memory must not touch, or there is no proof.
    fn apart(&mut self, a: V, a_len: V, b: V, b_len: V) {
        let (a_end, b_end) = (
            self.alu(Alu::Add, true, a, a_len),
            self.alu(Alu::Add, true, b, b_len),
        );
        let (look, go) = (self.block(), self.block());
        self.end(End::Br(Cc::Ge, true, b, a_end, go, look));
        self.at = look;
        let both = self.trap("a call that writes over its own arguments");
        self.end(End::Br(Cc::Ge, true, a, b_end, go, both));
        self.at = go;
    }

    /// What a call costs that moves `n` bytes, or none.
    fn call_fuel(&mut self, n: Option<V>) {
        let Some(n) = n else { return self.pay(K(1)) };
        let some = self.reg();
        self.i(I::Set(Cc::Ne, true, some, n, K(0)));
        let more = self.shift(Sh::ShrU, true, n, K(15));
        let fuel = self.alu(Alu::Add, true, R(some), more);
        let fuel = self.alu(Alu::Add, true, fuel, K(1));
        self.pay(fuel);
    }

    /// Fuel for bulk instructions depends on their length.
    fn bulk_fuel(&mut self, n: V) {
        let fuel = self.shift(Sh::ShrU, true, n, K(6));
        self.pay(fuel);
    }
    fn pay(&mut self, fuel: V) {
        let all = self.global(FUEL);
        let all = self.alu(Alu::Add, true, all, fuel);
        self.set_global(FUEL, all);
    }
}

// Globals of the machine, before those of the module
const PAGES: u32 = 0;
/// Of bulk instructions and of calls of the system.
const FUEL: u32 = 1;
const READ: u32 = 2;
/// Bytes that were written to standard output and to the error output.
const WRITTEN: u32 = 3;
const CODE: u32 = 5;
const FIRST_GLOBAL: u32 = 6;

/// Keys of what a run shows. `SHOWN_FUEL`: of calls and bulk instructions, which comes to that of the lines. Bytes of output by eighths under `1 << 32` and `2 << 32`, and these.
pub const SHOWN_CODE: u64 = 3 << 32;
pub const SHOWN_FUEL: u64 = 4 << 32;
pub const SHOWN_LENGTH: [u64; 2] = [5 << 32, 6 << 32];
pub const SHOWN_OUTPUT: [u64; 2] = [1 << 32, 2 << 32];

const OUTPUT: [Space; 2] = [Space::Stdout, Space::Stderr];

/// `proc_exit`, or a start function that returned: shows all output and stops.
fn exit(place: Place) -> Fun {
    let mut f = Fun::new(0, 0, 0, place);
    for (o, space) in OUTPUT.into_iter().enumerate() {
        let (at, next, done) = (f.reg(), f.block(), f.block());
        let (n, k) = (f.global(WRITTEN + o as u32), f.reg());
        f.i(I::Show(K(SHOWN_LENGTH[o]), n));
        f.mov(at, K(0));
        f.mov(k, K(SHOWN_OUTPUT[o]));
        let look = f.block();
        f.end(End::Jump(look));
        f.at = look;
        f.end(End::Br(Cc::Lt, true, R(at), n, next, done));
        f.at = next;
        let v = f.load(R(at), space.base(), 8);
        f.i(I::Show(R(k), v));
        f.i(I::Alu(Alu::Add, true, at, R(at), K(8)));
        f.i(I::Alu(Alu::Add, true, k, R(k), K(1)));
        f.end(End::Jump(look));
        f.at = done;
    }
    for (key, g) in [(SHOWN_CODE, CODE), (SHOWN_FUEL, FUEL)] {
        let v = f.global(g);
        f.i(I::Show(K(key), v));
    }
    f.end(End::Halt);
    f
}

/// `MAX_STDIO_BYTES` of the runtime.
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

/// The WASI calls that can be proved so far: they do and cost what `chronolog-wasi-proof-core` says, or the run has no proof. What that crate refuses with an error has none.
fn import(name: &str, exit: usize, place: Place) -> Fun {
    let mut f = Fun::new(4, 4, FRAME, place);
    let mem = place.memory;
    f.results = 1;
    let ok = |f: &mut Fun| {
        f.mov(0, K(0));
        f.end(End::Return);
    };
    match name {
        "proc_exit" => {
            f.set_global(CODE, R(0));
            f.i(I::Call(exit));
            f.end(End::Never("the end".into()));
        }
        "args_sizes_get" => {
            f.call_fuel(None);
            for (i, to) in [0u64, 1].into_iter().enumerate() {
                let v = f.load(K(Space::Args.base()), 8 * to, 4);
                f.store(R(i as Reg), mem, v, 4);
            }
            ok(&mut f);
        }
        "args_get" => {
            f.call_fuel(None);
            // Pointers first: the brought space has where each begins, then the bytes
            let (count, all) = (
                f.load(K(Space::Args.base()), 0, 4),
                f.load(K(Space::Args.base()), 8, 4),
            );
            let list = f.shift(Sh::Shl, true, count, K(2));
            f.apart(R(0), list, R(1), all);
            let (i, from) = (f.reg(), f.reg());
            f.mov(i, count);
            f.mov(from, K(16));
            let (look, next, done) = (f.block(), f.block(), f.block());
            f.end(End::Jump(look));
            f.at = look;
            f.end(End::Br(Cc::Ne, true, R(i), K(0), next, done));
            f.at = next;
            let at = f.load(R(from), Space::Args.base(), 4);
            let at = f.alu(Alu::Add, false, at, R(1));
            f.store(R(0), mem, at, 4);
            for (r, by) in [(0, 4), (from, 4)] {
                f.i(I::Alu(Alu::Add, true, r, R(r), K(by)));
            }
            f.i(I::Alu(Alu::Sub, true, i, R(i), K(1)));
            f.end(End::Jump(look));
            f.at = done;
            let (to, n) = (f.reg(), f.reg());
            f.mov(to, R(1));
            f.mov(n, all);
            f.copy_up(to, mem, from, Space::Args.base(), n);
            ok(&mut f);
        }
        "fd_read" | "fd_write" => {
            let write = name == "fd_write";
            let (fd, list, count, result) = (0, 1, 2, 3);
            let no = f.trap("a file other than the standard ones");
            let all = f.reg();
            f.mov(all, K(0));
            // Which output: 0 or 1
            let which = f.reg();
            if write {
                f.i(I::Alu(Alu::Sub, true, which, R(fd), K(1)));
                f.check(Cc::Lt, R(which), K(2), no);
            } else {
                f.check(Cc::Eq, R(fd), K(0), no);
            }
            // A longer list costs more
            let long = f.trap("a list of more than 16 buffers");
            f.check(Cc::Lt, R(count), K(17), long);
            let (begin, bytes) = (f.reg(), f.reg());
            f.mov(begin, R(list));
            f.i(I::Shift(Sh::Shl, true, bytes, R(count), K(3)));
            f.bounds(R(list), R(bytes));
            let (look, next, some, done) = (f.block(), f.block(), f.block(), f.block());
            f.end(End::Jump(look));
            f.at = look;
            f.end(End::Br(Cc::Ne, true, R(count), K(0), next, done));
            f.at = next;
            let (at, n) = (f.reg(), f.reg());
            let (p, len) = (f.load(R(list), mem, 4), f.load(R(list), mem + 4, 4));
            f.mov(at, p);
            f.mov(n, len);
            f.i(I::Alu(Alu::Add, true, list, R(list), K(8)));
            f.i(I::Alu(Alu::Sub, true, count, R(count), K(1)));
            if !write {
                let was = f.global(READ);
                let end = f.load(K(Space::Stdin.base()), 0, 8);
                let left = f.alu(Alu::Sub, true, end, was);
                let short = f.reg();
                f.i(I::Set(Cc::Lt, true, short, left, R(n)));
                f.i(I::Select(n, left, R(n), R(short)));
            }
            f.end(End::Br(Cc::Ne, true, R(n), K(0), some, look));
            f.at = some;
            f.bounds(R(at), R(n));
            if write {
                let other = f.block();
                let first = f.block();
                f.end(End::Br(Cc::Eq, true, R(which), K(0), first, other));
                for (o, b) in [first, other].into_iter().enumerate() {
                    f.at = b;
                    let to = f.reg();
                    let was = f.global(WRITTEN + o as u32);
                    f.mov(to, was);
                    let more = f.alu(Alu::Add, true, was, R(n));
                    let much = f.trap("more output than is kept");
                    f.check(Cc::Lt, more, K(MAX_OUTPUT + 1), much);
                    f.set_global(WRITTEN + o as u32, more);
                    f.i(I::Alu(Alu::Add, true, all, R(all), R(n)));
                    f.copy_up(to, OUTPUT[o].base(), at, mem, n);
                    f.end(End::Jump(look));
                }
            } else {
                let from = f.reg();
                let was = f.global(READ);
                f.mov(from, was);
                // The list is read before anything is written
                f.apart(R(begin), R(bytes), R(at), R(n));
                let now = f.alu(Alu::Add, true, was, R(n));
                f.set_global(READ, now);
                f.i(I::Alu(Alu::Add, true, all, R(all), R(n)));
                f.copy_up(at, mem, from, Space::Stdin.base() + 8, n);
                f.end(End::Jump(look));
            }
            f.at = done;
            f.call_fuel(Some(R(all)));
            f.store(R(result), mem, R(all), 4);
            ok(&mut f);
        }
        _ => f.end(End::Never(format!("the call {name}"))),
    }
    f
}

fn constant(c: &ConstExpr, globals: &[u64]) -> Result<u64, String> {
    Ok(match c {
        ConstExpr::I32(v) => *v as u32 as u64,
        ConstExpr::I64(v) => *v as u64,
        ConstExpr::F32(v) => *v as u64,
        ConstExpr::F64(v) => *v,
        ConstExpr::GlobalGet(g) => globals[*g as usize],
        ConstExpr::RefNull(_) => u64::MAX,
        ConstExpr::RefFunc(f) => *f as u64,
        ConstExpr::V128(_) => return Err("a vector constant".into()),
    })
}

struct Lower<'m> {
    m: &'m CompiledModule,
    place: Place,
    /// The first function's place in the list of all.
    funcs: usize,
    imports: usize,
    /// Where each table begins, and how many entries it has.
    tables: Vec<(u64, u64)>,
    /// Types with the same shape have the same number.
    types: Vec<u64>,
}

impl Lower<'_> {
    fn callee(&self, f: u32) -> usize {
        let n = self.m.imports.len();
        if (f as usize) < n {
            self.imports + f as usize
        } else {
            self.funcs + f as usize - n
        }
    }
    fn step(&self, f: u32) -> u64 {
        match (f as usize).checked_sub(self.m.imports.len()) {
            None => FRAME,
            Some(i) => self.m.funcs[i].depth_weight as u64 * FRAME,
        }
    }

    fn function(&self, f: &CompiledFunc) -> Result<Fun, String> {
        let mut starts = vec![false; f.ops.len() + 1];
        starts[0] = true;
        for (i, op) in f.ops.iter().enumerate() {
            match op {
                Op::Br(t) => starts[*t as usize] = true,
                Op::BrIf { target, .. } | Op::BrIfNot { target, .. } => {
                    starts[*target as usize] = true;
                    starts[i + 1] = true;
                }
                Op::BrTable {
                    default,
                    start,
                    len,
                    ..
                } => {
                    starts[*default as usize] = true;
                    f.br_tables[*start as usize..(start + len) as usize]
                        .iter()
                        .for_each(|t| starts[*t as usize] = true);
                }
                _ => {}
            }
        }
        let mut g = Fun::new(
            f.param_count,
            f.frame_slots,
            f.depth_weight as u64 * FRAME,
            self.place,
        );
        g.results = f.result_count;
        let mut block_of = HashMap::new();
        for (i, _) in starts.iter().enumerate().filter(|(_, s)| **s) {
            let b = if i == 0 { 0 } else { g.block() };
            block_of.insert(i as u32, b);
        }
        // Locals that aren't parameters are zero at first
        for i in 0..f.local_types.len() as Reg {
            g.mov(f.param_count + i, K(0));
        }
        let mut open = true;
        for (i, op) in f.ops.iter().enumerate() {
            if starts[i] && i > 0 {
                let b = block_of[&(i as u32)];
                if open {
                    g.end(End::Jump(b));
                }
                g.at = b;
                open = true;
            }
            if !open {
                continue;
            }
            open = self.op(f, &mut g, op, &|t| block_of[&t], i as u32)?;
        }
        Ok(g)
    }

    /// Whether what follows is reached from here.
    fn op(
        &self,
        f: &CompiledFunc,
        g: &mut Fun,
        op: &Op,
        block: &dyn Fn(u32) -> Block,
        at: u32,
    ) -> Result<bool, String> {
        match *op {
            Op::EnterDepth(_) | Op::ExitDepth(_) => {}
            Op::ChargeFuel(n) => g.i(I::Fuel(n as u64)),
            Op::ChargeFuelBulk(n) => g.bulk_fuel(R(n)),
            Op::ConstI32(d, v) => g.mov(d, K(v as u32 as u64)),
            Op::ConstI64(d, v) => g.mov(d, K(v as u64)),
            Op::ConstF32(d, v) => g.mov(d, K(v as u64)),
            Op::ConstF64(d, v) => g.mov(d, K(v)),
            Op::Copy(d, s) => g.mov(d, R(s)),
            Op::Select { dst, a, b, cond } => g.i(I::Select(dst, R(a), R(b), R(cond))),
            Op::GlobalGet { dst, idx } => g.i(I::Get(
                dst,
                Far::Global(self.place.globals + FIRST_GLOBAL + idx),
            )),
            Op::GlobalSet { idx, src } => g.i(I::Put(
                R(src),
                Far::Global(self.place.globals + FIRST_GLOBAL + idx),
            )),
            Op::Br(t) => {
                g.end(End::Jump(block(t)));
                return Ok(false);
            }
            Op::BrIf { cond, target } | Op::BrIfNot { cond, target } => {
                let cc = if matches!(op, Op::BrIf { .. }) {
                    Cc::Ne
                } else {
                    Cc::Eq
                };
                g.end(End::Br(
                    cc,
                    true,
                    R(cond),
                    K(0),
                    block(target),
                    block(at + 1),
                ));
                return Ok(false);
            }
            Op::BrTable {
                idx,
                start,
                len,
                default,
            } => {
                // Halves the cases until one is left
                let to: Vec<Block> = (0..len)
                    .map(|i| block(f.br_tables[(start + i) as usize]))
                    .chain([block(default)])
                    .collect();
                fn split(g: &mut Fun, idx: V, to: &[Block], first: usize) {
                    if to.iter().all(|b| *b == to[0]) {
                        return g.end(End::Jump(to[0]));
                    }
                    let half = to.len() / 2;
                    let (low, high) = (g.block(), g.block());
                    g.end(End::Br(
                        Cc::Lt,
                        true,
                        idx,
                        K((first + half) as u64),
                        low,
                        high,
                    ));
                    g.at = low;
                    split(g, idx, &to[..half], first);
                    g.at = high;
                    split(g, idx, &to[half..], first + half);
                }
                split(g, R(idx), &to, 0);
                return Ok(false);
            }
            Op::Return { src_base, count } => {
                let vs: Vec<Reg> = (0..count).map(|_| g.reg()).collect();
                for (i, v) in vs.iter().enumerate() {
                    g.mov(*v, R(src_base + i as u32));
                }
                for (i, v) in vs.iter().enumerate() {
                    g.mov(i as Reg, R(*v));
                }
                g.end(End::Return);
                return Ok(false);
            }
            Op::Trap(kind) => {
                g.end(End::Never(format!("{kind:?}")));
                return Ok(false);
            }
            Op::CallDirect {
                func,
                arg_base,
                argc,
                ret_base,
                retc,
            } => {
                let step = self.step(func);
                for i in 0..argc {
                    g.i(I::Put(R(arg_base + i), Far::Frame(step, i)));
                }
                g.i(I::Call(self.callee(func)));
                for i in 0..retc {
                    g.i(I::Get(ret_base + i, Far::Frame(step, i)));
                }
            }
            Op::CallIndirect {
                type_idx,
                table,
                idx,
                arg_base,
                argc,
                ret_base,
                retc,
            } => {
                let (first, len) = self.tables[table as usize];
                let trap = g.trap("a call to what isn't there");
                g.check(Cc::Lt, R(idx), K(len), trap);
                let at = g.shift(Sh::Shl, true, R(idx), K(3));
                let entry = g.load(at, self.place.table.base() + 8 * first, 8);
                // line(24) | type(16) | frame(24)
                let kind = g.shift(Sh::ShrU, true, entry, K(24));
                let kind = g.alu(Alu::And, true, kind, K(0xffff));
                let trap = g.trap("a call to another type");
                g.check(Cc::Eq, kind, K(self.types[type_idx as usize]), trap);
                // The arguments go where all frames of a table's functions are: as far as their weight says
                let step = self.table_step(table);
                for i in 0..argc {
                    g.i(I::Put(R(arg_base + i), Far::Frame(step, i)));
                }
                g.i(I::CallR(entry));
                for i in 0..retc {
                    g.i(I::Get(ret_base + i, Far::Frame(step, i)));
                }
            }
            Op::Load {
                kind,
                dst,
                addr,
                offset,
            } => {
                use LoadKind::*;
                let (bytes, signed, wide) = match kind {
                    I32 | F32 => (4, false, false),
                    I64 | F64 => (8, false, true),
                    I32Load8S => (1, true, false),
                    I32Load8U | I64Load8U => (1, false, false),
                    I32Load16S => (2, true, false),
                    I32Load16U | I64Load16U => (2, false, false),
                    I64Load8S => (1, true, true),
                    I64Load16S => (2, true, true),
                    I64Load32S => (4, true, true),
                    I64Load32U => (4, false, true),
                };
                if signed {
                    let v = g.load(R(addr), self.place.memory + offset, bytes);
                    let v = g.sign_extend(v, bytes as u64 * 8, wide);
                    g.mov(dst, v);
                } else {
                    g.i(I::Load {
                        d: dst,
                        a: R(addr),
                        off: self.place.memory + offset,
                        bytes,
                    });
                }
            }
            Op::Store {
                kind,
                addr,
                val,
                offset,
            } => {
                use StoreKind::*;
                let bytes = match kind {
                    I32 | F32 | I64Store32 => 4,
                    I64 | F64 => 8,
                    I32Store8 | I64Store8 => 1,
                    I32Store16 | I64Store16 => 2,
                };
                g.store(R(addr), self.place.memory + offset, R(val), bytes);
            }
            Op::MemorySize(d) => g.i(I::Get(d, Far::Global(self.place.globals + PAGES))),
            Op::MemoryGrow { dst, delta } => {
                let most = self.m.memory.as_ref().map_or(0, |m| m.max_pages);
                let pages = g.global(PAGES);
                let all = g.alu(Alu::Add, true, pages, R(delta));
                let (fits, no, same, done) = (g.block(), g.block(), g.block(), g.block());
                g.end(End::Br(Cc::Lt, true, all, K(most as u64 + 1), fits, no));
                g.at = no;
                g.mov(dst, K(LOW));
                g.end(End::Jump(done));
                g.at = fits;
                // Page by page, since each cell has to know since when it is there
                let page = g.reg();
                g.i(I::Alu(Alu::Add, true, page, pages, K(1 << 40)));
                let left = g.reg();
                g.mov(left, R(delta));
                let more = g.block();
                let look = g.block();
                g.end(End::Jump(look));
                g.at = look;
                g.end(End::Br(Cc::Eq, true, R(left), K(0), same, more));
                g.at = more;
                g.i(I::Grow(R(page)));
                g.i(I::Alu(Alu::Add, true, page, R(page), K(1)));
                g.i(I::Alu(Alu::Sub, true, left, R(left), K(1)));
                g.end(End::Jump(look));
                g.at = same;
                g.set_global(PAGES, all);
                g.mov(dst, pages);
                g.end(End::Jump(done));
                g.at = done;
            }
            Op::MemoryCopy { dst, src, len } => {
                g.bounds(R(dst), R(len));
                g.bounds(R(src), R(len));
                let (to, from, n) = (g.reg(), g.reg(), g.reg());
                g.mov(to, R(dst));
                g.mov(from, R(src));
                g.mov(n, R(len));
                let (up, look, down, done) = (g.block(), g.block(), g.block(), g.block());
                // Downwards only where going up would overwrite what is still to be copied
                let apart = g.alu(Alu::Sub, true, R(to), R(from));
                g.end(End::Br(Cc::Lt, true, apart, R(n), look, up));
                g.at = up;
                g.copy_up(to, self.place.memory, from, self.place.memory, n);
                g.end(End::Jump(done));
                g.at = look;
                let (eight, one, more) = (g.block(), g.block(), g.block());
                g.end(End::Br(Cc::Ge, true, R(n), K(8), eight, more));
                g.at = more;
                g.end(End::Br(Cc::Ne, true, R(n), K(0), one, done));
                for (at, bytes) in [(eight, 8), (one, 1)] {
                    g.at = at;
                    g.i(I::Alu(Alu::Sub, true, n, R(n), K(bytes)));
                    let (a, b) = (
                        g.alu(Alu::Add, true, R(from), R(n)),
                        g.alu(Alu::Add, true, R(to), R(n)),
                    );
                    let v = g.load(a, self.place.memory, bytes as u32);
                    g.store(b, self.place.memory, v, bytes as u32);
                    g.end(End::Jump(look));
                }
                g.at = down;
                g.end(End::Jump(done));
                g.at = done;
            }
            Op::MemoryFill { dst, val, len } => {
                g.bounds(R(dst), R(len));
                let (to, n, v) = (g.reg(), g.reg(), g.reg());
                g.mov(to, R(dst));
                g.mov(n, R(len));
                let byte = g.alu(Alu::And, true, R(val), K(0xff));
                g.i(I::Mul(true, v, byte, K(0x0101_0101_0101_0101)));
                let (many, step, few, one, done) =
                    (g.block(), g.block(), g.block(), g.block(), g.block());
                g.end(End::Jump(many));
                g.at = many;
                g.end(End::Br(Cc::Ge, true, R(n), K(8), step, few));
                g.at = few;
                g.end(End::Br(Cc::Ne, true, R(n), K(0), one, done));
                for (at, bytes, back) in [(step, 8, many), (one, 1, few)] {
                    g.at = at;
                    g.store(R(to), self.place.memory, R(v), bytes);
                    g.i(I::Alu(Alu::Add, true, to, R(to), K(bytes as u64)));
                    g.i(I::Alu(Alu::Sub, true, n, R(n), K(bytes as u64)));
                    g.end(End::Jump(back));
                }
                g.at = done;
            }
            Op::I32Un { op, dst, src } => {
                let v = match op {
                    I32UnOp::Eqz => return self.set(g, Cc::Eq, false, dst, R(src), K(0)),
                    I32UnOp::Clz => g.leading_zeros(R(src), 32),
                    I32UnOp::Ctz => g.trailing_zeros(R(src), 32),
                    I32UnOp::Popcnt => g.count_ones(R(src)),
                    I32UnOp::Extend8S => g.sign_extend(R(src), 8, false),
                    I32UnOp::Extend16S => g.sign_extend(R(src), 16, false),
                };
                g.mov(dst, v);
            }
            Op::I64Un { op, dst, src } => {
                let v = match op {
                    I64UnOp::Eqz => return self.set(g, Cc::Eq, true, dst, R(src), K(0)),
                    I64UnOp::Clz => g.leading_zeros(R(src), 64),
                    I64UnOp::Ctz => g.trailing_zeros(R(src), 64),
                    I64UnOp::Popcnt => g.count_ones(R(src)),
                    I64UnOp::Extend8S => g.sign_extend(R(src), 8, true),
                    I64UnOp::Extend16S => g.sign_extend(R(src), 16, true),
                    I64UnOp::Extend32S => g.sign_extend(R(src), 32, true),
                };
                g.mov(dst, v);
            }
            Op::I32Bin { op, dst, lhs, rhs } => {
                macro_rules! both { ($($n:ident),*) => { match op { $(I32BinOp::$n => I64BinOp::$n),* } }; }
                let op = both!(
                    Eq, Ne, LtS, LtU, GtS, GtU, LeS, LeU, GeS, GeU, Add, Sub, Mul, DivS, DivU,
                    RemS, RemU, And, Or, Xor, Shl, ShrS, ShrU, Rotl, Rotr
                );
                return self.binary(g, op, false, dst, R(lhs), R(rhs));
            }
            Op::I64Bin { op, dst, lhs, rhs } => {
                return self.binary(g, op, true, dst, R(lhs), R(rhs));
            }
            Op::Conv { op, dst, src } => match op {
                ConvOp::I32WrapI64 => g.i(I::Alu(Alu::And, true, dst, R(src), K(LOW))),
                ConvOp::I64ExtendI32U
                | ConvOp::I32ReinterpretF32
                | ConvOp::I64ReinterpretF64
                | ConvOp::F32ReinterpretI32
                | ConvOp::F64ReinterpretI64 => g.mov(dst, R(src)),
                ConvOp::I64ExtendI32S => {
                    let v = g.sign_extend(R(src), 32, true);
                    g.mov(dst, v);
                }
                other => {
                    g.end(End::Never(format!("the instruction {other:?}")));
                    return Ok(false);
                }
            },
            ref other => {
                let name = format!("{other:?}");
                g.end(End::Never(format!(
                    "the instruction {}",
                    name.split([' ', '(']).next().unwrap_or("")
                )));
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn set(&self, g: &mut Fun, cc: Cc, wide: bool, d: Reg, a: V, b: V) -> Result<bool, String> {
        g.i(I::Set(cc, wide, d, a, b));
        Ok(true)
    }

    fn binary(
        &self,
        g: &mut Fun,
        op: I64BinOp,
        wide: bool,
        d: Reg,
        a: V,
        b: V,
    ) -> Result<bool, String> {
        use I64BinOp::*;
        let i = match op {
            Eq => I::Set(Cc::Eq, wide, d, a, b),
            Ne => I::Set(Cc::Ne, wide, d, a, b),
            LtS => I::Set(Cc::LtS, wide, d, a, b),
            LtU => I::Set(Cc::Lt, wide, d, a, b),
            GtS => I::Set(Cc::LtS, wide, d, b, a),
            GtU => I::Set(Cc::Lt, wide, d, b, a),
            LeS => I::Set(Cc::GeS, wide, d, b, a),
            LeU => I::Set(Cc::Ge, wide, d, b, a),
            GeS => I::Set(Cc::GeS, wide, d, a, b),
            GeU => I::Set(Cc::Ge, wide, d, a, b),
            Add => I::Alu(Alu::Add, wide, d, a, b),
            Sub => I::Alu(Alu::Sub, wide, d, a, b),
            And => I::Alu(Alu::And, wide, d, a, b),
            Or => I::Alu(Alu::Or, wide, d, a, b),
            Xor => I::Alu(Alu::Xor, wide, d, a, b),
            Mul => I::Mul(wide, d, a, b),
            Shl => I::Shift(Sh::Shl, wide, d, a, b),
            ShrS => I::Shift(Sh::ShrS, wide, d, a, b),
            ShrU => I::Shift(Sh::ShrU, wide, d, a, b),
            Rotl => I::Shift(Sh::Rotl, wide, d, a, b),
            Rotr => I::Shift(Sh::Rotr, wide, d, a, b),
            DivS | DivU | RemS | RemU => {
                g.divide(
                    wide,
                    matches!(op, DivS | RemS),
                    matches!(op, RemS | RemU),
                    d,
                    a,
                    b,
                );
                return Ok(true);
            }
        };
        g.i(i);
        Ok(true)
    }

    /// How deep the functions of a table lie. One number for all of them for now, since the arguments are placed before it is known which one is called.
    /// How much deeper the frames of a table's functions are, or else where all of its functions take their arguments: in the next frame ([`Out::bridge`]).
    fn table_step(&self, table: u32) -> u64 {
        let mut steps: Vec<u64> = self
            .m
            .elements
            .iter()
            .filter(|e| e.table_idx == Some(table))
            .flat_map(|e| &e.items)
            .flatten()
            .map(|f| self.step(*f))
            .collect();
        steps.sort_unstable();
        steps.dedup();
        match steps[..] {
            [one] => one,
            _ => FRAME,
        }
    }
}

/// What a line would compute, if its operands are known.
fn compute(i: &I) -> Option<u64> {
    Some(match *i {
        I::Alu(op, wide, _, K(a), K(b)) => cut(
            wide,
            match op {
                Alu::Add => a.wrapping_add(b),
                Alu::Sub => a.wrapping_sub(b),
                Alu::And => a & b,
                Alu::Or => a | b,
                Alu::Xor => a ^ b,
            },
        ),
        I::Set(cc, wide, _, K(a), K(b)) => holds(cc, wide, a, b) as u64,
        I::Shift(op, wide, _, K(a), K(s)) => shifted(op, wide, a, s),
        I::Mul(wide, _, K(a), K(b)) => cut(wide, a.wrapping_mul(b)),
        _ => return None,
    })
}
fn holds(cc: Cc, wide: bool, a: u64, b: u64) -> bool {
    let (x, y) = (a ^ sign(wide), b ^ sign(wide));
    match cc {
        Cc::Eq => a == b,
        Cc::Ne => a != b,
        Cc::Ge => a >= b,
        Cc::Lt => a < b,
        Cc::GeS => x >= y,
        Cc::LtS => x < y,
    }
}
fn shifted(op: Sh, wide: bool, a: u64, s: u64) -> u64 {
    if wide {
        let s = s as u32 & 63;
        match op {
            Sh::Shl => a << s,
            Sh::ShrU => a >> s,
            Sh::ShrS => ((a as i64) >> s) as u64,
            Sh::Rotl => a.rotate_left(s),
            Sh::Rotr => a.rotate_right(s),
        }
    } else {
        let (a, s) = (a as u32, s as u32 & 31);
        (match op {
            Sh::Shl => a << s,
            Sh::ShrU => a >> s,
            Sh::ShrS => ((a as i32) >> s) as u32,
            Sh::Rotl => a.rotate_left(s),
            Sh::Rotr => a.rotate_right(s),
        }) as u64
    }
}

impl Fun {
    /// Follows values through copies within a block, and makes instructions simpler where their operands are known.
    fn follow(&mut self) {
        for (block, end) in &mut self.blocks {
            let mut known: HashMap<Reg, V> = HashMap::new();
            let mut sets: HashMap<Reg, (Cc, bool, V, V)> = HashMap::new();
            let mut out = Vec::with_capacity(block.len());
            let find = |known: &HashMap<Reg, V>, v: &mut V| {
                if let R(r) = v
                    && let Some(k) = known.get(r)
                {
                    *v = *k;
                }
            };
            for mut i in block.drain(..) {
                i.uses(|v| find(&known, v));
                // A comparison with 0 of a comparison
                if let I::Set(cc @ (Cc::Eq | Cc::Ne), _, d, R(r), K(0)) = i
                    && let Some((of, wide, a, b)) = sets.get(&r).copied()
                {
                    i = I::Set(if cc == Cc::Eq { of.not() } else { of }, wide, d, a, b);
                }
                if let Some(v) = compute(&i) {
                    i = I::Mov(*i.def().unwrap(), K(v));
                }
                // The known operand to the right
                match i {
                    I::Alu(
                        op @ (Alu::Add | Alu::And | Alu::Or | Alu::Xor),
                        w,
                        d,
                        a @ K(_),
                        b @ R(_),
                    ) => i = I::Alu(op, w, d, b, a),
                    I::Mul(w, d, a @ K(_), b @ R(_)) => i = I::Mul(w, d, b, a),
                    I::Select(d, a, b, K(c)) => i = I::Mov(d, if c != 0 { a } else { b }),
                    _ => {}
                }
                match i {
                    I::Alu(Alu::Add | Alu::Sub | Alu::Or | Alu::Xor, _, d, a, K(0)) => {
                        i = I::Mov(d, a)
                    }
                    I::Alu(Alu::And, _, d, _, K(0)) => i = I::Mov(d, K(0)),
                    _ => {}
                }
                if let Some(d) = i.def().copied() {
                    if i == I::Mov(d, R(d)) {
                        continue;
                    }
                    known.remove(&d);
                    known.retain(|_, v| *v != R(d));
                    sets.remove(&d);
                    sets.retain(|_, (_, _, a, b)| *a != R(d) && *b != R(d));
                    match i {
                        I::Mov(_, v) => {
                            known.insert(d, v);
                        }
                        I::Set(cc, w, _, a, b) if a != R(d) && b != R(d) => {
                            sets.insert(d, (cc, w, a, b));
                        }
                        _ => {}
                    }
                }
                out.push(i);
            }
            end.uses(|v| find(&known, v));
            if let End::Br(cc @ (Cc::Eq | Cc::Ne), w, a, b, yes, no) = end {
                if let (R(r), K(0)) = (*a, *b)
                    && let Some((of, wide, x, y)) = sets.get(&r).copied()
                {
                    *end = End::Br(
                        if *cc == Cc::Eq { of.not() } else { of },
                        wide,
                        x,
                        y,
                        *yes,
                        *no,
                    );
                } else if let (K(x), K(y)) = (*a, *b) {
                    *end = End::Jump(if holds(*cc, *w, x, y) { *yes } else { *no });
                }
            }
            *block = out;
        }
    }

    /// The registers that are read later, at the start of every block.
    fn live(&mut self) -> Vec<Vec<bool>> {
        let (n, regs) = (self.blocks.len(), self.regs as usize);
        let mut live = vec![vec![false; regs]; n];
        let mut before: Vec<Vec<Block>> = vec![vec![]; n];
        for (b, (_, end)) in self.blocks.iter().enumerate() {
            end.to().into_iter().for_each(|t| before[t].push(b));
        }
        let mut work: Vec<Block> = (0..n).collect();
        while let Some(b) = work.pop() {
            let mut now = self.live_at_end(b, &live);
            let (block, end) = &mut self.blocks[b];
            end.uses(|v| mark(&mut now, v));
            for i in block.iter_mut().rev() {
                if let Some(d) = i.def() {
                    now[*d as usize] = false;
                }
                i.uses(|v| mark(&mut now, v));
            }
            if now != live[b] {
                live[b] = now;
                work.extend(&before[b]);
            }
        }
        live
    }
    fn live_at_end(&self, b: Block, live: &[Vec<bool>]) -> Vec<bool> {
        let mut now = vec![false; self.regs as usize];
        for t in self.blocks[b].1.to() {
            now.iter_mut().zip(&live[t]).for_each(|(a, b)| *a |= b);
        }
        // What is returned lies in the first slots
        if matches!(self.blocks[b].1, End::Return) {
            now.iter_mut()
                .take(self.results as usize)
                .for_each(|r| *r = true);
        }
        now
    }

    /// Removes what nobody reads, and lets a value come into the slot that it would be moved to.
    fn trim(&mut self) {
        let live = self.live();
        for b in 0..self.blocks.len() {
            let mut now = self.live_at_end(b, &live);
            let after = now.clone();
            let (block, end) = &mut self.blocks[b];
            end.uses(|v| mark(&mut now, v));
            let mut keep = vec![true; block.len()];
            for (k, i) in block.iter_mut().enumerate().rev() {
                if let Some(d) = i.def().copied() {
                    if !now[d as usize] && i.idle() {
                        keep[k] = false;
                        continue;
                    }
                    now[d as usize] = false;
                }
                i.uses(|v| mark(&mut now, v));
            }
            let mut k = keep.iter();
            block.retain(|_| *k.next().unwrap());
            for j in (0..block.len()).rev() {
                if let I::Mov(d, R(s)) = block[j] {
                    join(block, end, j, d, s, &after);
                }
            }
            block.retain(|i| !matches!(i, I::Mov(d, R(s)) if d == s));
        }
    }
}

fn mark(live: &mut [bool], v: &V) {
    if let R(r) = v {
        live[*r as usize] = true;
    }
}

/// `s = f(..); ..; d = s` becomes `d = f(..); ..`, if `s` ends in this block and nothing touches `d` meanwhile.
fn join(block: &mut [I], end: &mut End, j: usize, d: Reg, s: Reg, after: &[bool]) {
    let Some(first) = (0..j)
        .rev()
        .find(|k| block[*k].def().is_some_and(|x| *x == s))
    else {
        return;
    };
    let reads = |i: &mut I, r: Reg| {
        let mut any = false;
        i.uses(|v| any |= *v == R(r));
        any
    };
    // The definition may read `d`: it does so before it writes
    if (first + 1..j).any(|k| reads(&mut block[k], d) || block[k].def().is_some_and(|x| *x == d))
        || block[first].def().is_some_and(|x| *x == d)
    {
        return;
    }
    // `s` is read until it is written again or the block ends, and `d` must hold the same as long
    let mut last = block.len();
    let mut d_changed = false;
    for (k, i) in block.iter_mut().enumerate().skip(j + 1) {
        if reads(i, s) && d_changed {
            return;
        }
        if i.def().is_some_and(|x| *x == s) {
            last = k;
            break;
        }
        d_changed |= i.def().is_some_and(|x| *x == d);
    }
    if last == block.len() {
        let mut at_end = after[s as usize];
        if at_end {
            return;
        }
        end.uses(|v| at_end |= *v == R(s));
        if at_end && d_changed {
            return;
        }
        end.uses(|v| {
            if *v == R(s) {
                *v = R(d)
            }
        });
    }
    let rename = |v: &mut V| {
        if *v == R(s) {
            *v = R(d)
        }
    };
    *block[first].def().unwrap() = d;
    for i in block.iter_mut().take(last + 1).skip(first + 1) {
        i.uses(rename);
    }
}

/// Writes functions down as lines.
#[derive(Default)]
struct Out {
    lines: Vec<Inst>,
    missing: Vec<(u32, String)>,
    /// Lines whose next one is the start of a function or a block.
    fuel: u64,
}

/// The slot that a bridge uses in its caller's frame.
const BRIDGE: Reg = RETURN - 1;
const SLOTS: u64 = 1 << 60;

/// Where a line goes on. Blocks and functions get their places at the end.
const UNPLACED: u32 = 1 << 31;

impl Out {
    fn put(&mut self, class: Class, a: Reg, d: Reg, b: Reg, c: [u64; 3]) {
        let next = self.lines.len() as u32 + 1;
        self.lines.push(Inst {
            class,
            a,
            d,
            b,
            next,
            c,
            fuel: std::mem::take(&mut self.fuel),
        });
    }

    fn function(
        &mut self,
        f: &mut Fun,
        entries: &mut Vec<u32>,
        calls: &mut Vec<(usize, usize)>,
        steps: &[u64],
    ) -> Result<(), String> {
        for _ in 0..3 {
            f.follow();
            f.trim();
        }
        let live = f.live();
        if let Some(r) = (f.params..f.regs).find(|r| live[0][*r as usize]) {
            return Err(format!("slot {r} is read before it is written"));
        }
        // Slots in the order of their use, after the parameters and results
        let spare = pack(f)?;
        // Blocks that only go on to another one have no line, unless they cost fuel
        let mut alias: Vec<Block> = (0..f.blocks.len()).collect();
        for b in 0..alias.len() {
            let mut t = b;
            for _ in 0..alias.len() {
                match &f.blocks[t] {
                    (is, End::Jump(n)) if is.is_empty() => t = *n,
                    _ => break,
                }
            }
            alias[b] = t;
        }
        let mut reached = vec![false; f.blocks.len()];
        let mut order = vec![];
        let mut work = vec![alias[0]];
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut reached[b], true) {
                order.push(b);
                work.extend(f.blocks[b].1.to().into_iter().map(|t| alias[t]));
            }
        }
        let base = self.lines.len();
        let mut place = vec![0u32; f.blocks.len()];
        for b in order {
            place[b] = self.lines.len() as u32;
            let (is, end) = f.blocks[b].clone();
            for i in is {
                self.line(i, spare, calls, steps);
            }
            let to = |t: Block| UNPLACED | alias[t] as u32;
            match end {
                End::Jump(t) => {
                    if self.fuel > 0 || self.lines.len() as u32 == place[b] {
                        self.put(Class::Li, 0, spare, 0, [0; 3]);
                    }
                    self.go_on(to(t));
                }
                End::Br(cc, wide, x, y, yes, no) => {
                    let (cc, x, y) = self.order(cc, wide, x, y, spare);
                    match cc {
                        None => {
                            // Never
                            self.put(Class::Li, 0, spare, 0, [0; 3]);
                            self.lines.last_mut().unwrap().next = to(no);
                        }
                        Some(flags) => {
                            // Where else to go is known when all have their places
                            match y {
                                K(k) => self.put(Class::BrI, x, 0, 0, [flags, to(yes) as u64, k]),
                                R(y) => self.put(Class::BrR, x, 0, y, [flags, to(yes) as u64, 0]),
                            }
                            self.lines.last_mut().unwrap().next = to(no);
                        }
                    }
                }
                End::Return => self.put(Class::Ret, RETURN, 0, 0, [f.step.wrapping_neg(), 0, 0]),
                End::Halt => self.put(Class::Halt, 0, 0, 0, [0; 3]),
                End::Settle(f) => {
                    calls.push((self.lines.len(), f));
                    self.put(Class::Settle, 0, 0, 0, [0; 3]);
                }
                End::Never(why) => {
                    // A line that nobody can take: it is its own place that is missing
                    self.fuel = 0;
                    if self.lines.len() as u32 == place[b] {
                        place[b] = NOWHERE - 1 - self.missing.len() as u32;
                        self.missing.push((place[b], why));
                    } else {
                        let at = NOWHERE - 1 - self.missing.len() as u32;
                        self.go_on(at);
                        self.missing.push((at, why));
                    }
                }
            }
        }
        for i in &mut self.lines[base..] {
            let find = |t: u32| {
                if t & UNPLACED != 0 {
                    place[(t & !UNPLACED) as usize]
                } else {
                    t
                }
            };
            i.next = find(i.next);
            if matches!(i.class, Class::BrI | Class::BrR) {
                i.c[1] = (find(i.c[1] as u32) ^ i.next) as u64;
            }
            if matches!(i.class, Class::Call | Class::CallR) {
                i.c[0] = find(i.c[0] as u32) as u64;
            }
        }
        entries.push(place[alias[0]]);
        Ok(())
    }

    /// A way into a function that is `step` away, for a caller that knows it only to be in the next frame: takes the arguments there and brings the results back.
    fn bridge(&mut self, entry: u32, step: u64, params: Reg, results: Reg) -> u32 {
        let at = self.lines.len() as u32;
        let frame = |by: u64, r: Reg| [SLOTS + by + r as u64, u64::MAX, 0];
        for i in 0..params {
            self.put(Class::Put, i, 0, 0, frame(step - FRAME, i));
        }
        let back = self.lines.len() as u64 + 1;
        self.put(Class::Call, 0, 0, 0, [back, step - FRAME, 0]);
        self.lines.last_mut().unwrap().next = entry;
        // The function goes back by all of its step, so this is the caller's frame, and only one slot of it is free
        for i in 0..results {
            self.put(Class::Get, 0, BRIDGE, 0, frame(step, i));
            self.put(Class::Put, BRIDGE, 0, 0, frame(FRAME, i));
        }
        self.put(Class::Get, 0, BRIDGE, 0, frame(FRAME, RETURN));
        self.put(Class::Ret, BRIDGE, 0, 0, [0; 3]);
        at
    }

    /// After the last line. A call goes on there when it comes back.
    fn go_on(&mut self, to: u32) {
        let last = self.lines.last_mut().unwrap();
        if matches!(last.class, Class::Call | Class::CallR) {
            last.c[0] = to as u64
        } else {
            last.next = to
        }
    }

    fn reg(&mut self, v: V, spare: Reg) -> Reg {
        match v {
            R(r) => r,
            K(k) => {
                self.put(Class::Li, 0, spare, 0, [k, 0, 0]);
                spare
            }
        }
    }

    /// Flags for a comparison, with the constant to the right. None if it can't hold.
    fn order(&mut self, cc: Cc, wide: bool, x: V, y: V, spare: Reg) -> (Option<u64>, Reg, V) {
        let flip = if matches!(cc, Cc::GeS | Cc::LtS) {
            sign(wide)
        } else {
            0
        };
        let not = |c: bool| if c { NOT } else { 0 };
        match (cc, x, y) {
            (Cc::Eq | Cc::Ne, K(_), R(y)) => (Some(not(cc == Cc::Eq)), y, x),
            (Cc::Eq | Cc::Ne, ..) => (Some(not(cc == Cc::Eq)), self.reg(x, spare), y),
            // k >= y is !(y >= k + 1)
            (_, K(k), R(y)) => {
                let less = matches!(cc, Cc::Lt | Cc::LtS);
                let top = cut(wide, u64::MAX) ^ flip;
                if k == top {
                    // k < y never holds, and k >= y always does: y != y
                    return if less {
                        (None, y, K(0))
                    } else {
                        (Some(ORDER | flip), y, K(flip))
                    };
                }
                // One more in the order that is meant
                let next = ((k ^ flip) + 1) ^ flip;
                (Some(ORDER | flip | not(!less)), y, K(next))
            }
            _ => (
                Some(ORDER | flip | not(matches!(cc, Cc::Lt | Cc::LtS))),
                self.reg(x, spare),
                y,
            ),
        }
    }

    fn line(&mut self, i: I, spare: Reg, calls: &mut Vec<(usize, usize)>, steps: &[u64]) {
        let far = |f: Far| match f {
            Far::Frame(step, r) => [SLOTS + step + r as u64, u64::MAX, 0],
            Far::Global(g) => [(2 << 60) + g as u64, 0, 0],
        };
        match i {
            I::Fuel(n) => self.fuel += n,
            I::Mov(d, K(k)) => self.put(Class::Li, 0, d, 0, [k, 0, 0]),
            I::Mov(d, R(s)) => self.put(Class::Mov, s, d, 0, [0; 3]),
            I::Alu(op, wide, d, a, b) => {
                let (mut op, mut b) = (op, b);
                if let (Alu::Sub, K(k)) = (op, b) {
                    (op, b) = (Alu::Add, K(cut(wide, k.wrapping_neg())));
                }
                let flags = match op {
                    Alu::Add => alu::flags(wide, true, false, true, false),
                    Alu::Sub => alu::flags(wide, true, false, true, true),
                    Alu::And => alu::flags(wide, false, true, false, false),
                    Alu::Or => alu::flags(wide, true, true, false, false),
                    Alu::Xor => alu::flags(wide, true, false, false, false),
                };
                let a = self.reg(a, spare);
                match b {
                    K(k) => self.put(Class::AluI, a, d, 0, [flags, k, 0]),
                    R(b) => self.put(Class::AluR, a, d, b, [flags, 0, 0]),
                }
            }
            I::Set(cc, wide, d, a, b) => match self.order(cc, wide, a, b, spare) {
                (None, ..) => self.put(Class::Li, 0, d, 0, [0; 3]),
                (Some(flags), a, K(k)) => self.put(Class::SetI, a, d, 0, [flags, k, 0]),
                (Some(flags), a, R(b)) => self.put(Class::SetR, a, d, b, [flags, 0, 0]),
            },
            I::Shift(op, wide, d, a, K(s)) => {
                let a = self.reg(a, spare);
                let bits = if wide { 64 } else { 32 };
                let s = s % bits;
                let all = cut(wide, u64::MAX);
                let half = if wide { 0 } else { DOUBLE };
                // Right by `amount`, what stays of it, and what the sign fills
                let (amount, stays, fills) = match op {
                    Sh::Rotr => (s | half, all, 0),
                    Sh::Rotl => (((64 - s) % 64) | half, all, 0),
                    Sh::Shl => ((64 - s) % 64, all & (u64::MAX << s), 0),
                    Sh::ShrU => (s, all >> s, 0),
                    Sh::ShrS => (s | half, all >> s, all & !(all >> s)),
                };
                self.put(Class::ShiftI, a, d, 0, [amount, stays, fills]);
            }
            I::Shift(op, wide, d, a, R(b)) => {
                let mut a = self.reg(a, spare);
                if op == Sh::ShrS && !wide {
                    // With the sign spread over the high half
                    self.put(Class::ShiftI, a, spare, 0, [DOUBLE, LOW, !LOW]);
                    a = spare;
                }
                let flags = match op {
                    Sh::Shl => LEFT,
                    Sh::ShrU => 0,
                    Sh::ShrS => SIGNED,
                    Sh::Rotl => LEFT | ROTATE,
                    Sh::Rotr => ROTATE,
                };
                self.put(
                    Class::ShiftR,
                    a,
                    d,
                    b,
                    [flags | if wide { 0 } else { HALF }, 0, 0],
                );
            }
            I::Mul(wide, d, a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare));
                self.put(Class::Mul, a, d, b, [cut(wide, u64::MAX), 0, 0]);
            }
            I::Div(rest, d, a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(Class::Div, a, d, b, [if rest { 0 } else { u64::MAX }, 0, 0]);
            }
            I::Select(d, a, b, c) => {
                let (a, b, c) = (
                    self.reg(a, spare),
                    self.reg(b, spare + 1),
                    self.reg(c, spare + 2),
                );
                self.put(Class::Select, a, d, b, [c as u64, 0, 0]);
            }
            I::Load { d, a, off, bytes } => {
                let a = self.reg(a, spare);
                self.put(
                    Class::Load,
                    a,
                    d,
                    bytes - 1,
                    [off, u64::MAX >> (64 - 8 * bytes), 0],
                );
            }
            I::Store { a, v, off, bytes } => {
                let (a, v) = (self.reg(a, spare), self.reg(v, spare + 1));
                self.put(
                    Class::Store,
                    a,
                    0,
                    v,
                    [off, u64::MAX >> (64 - 8 * bytes), bytes as u64 - 1],
                );
            }
            I::Put(v, f) => {
                let v = self.reg(v, spare);
                self.put(Class::Put, v, 0, 0, far(f));
            }
            I::Get(d, f) => self.put(Class::Get, 0, d, 0, far(f)),
            I::Call(f) => {
                calls.push((self.lines.len(), f));
                let back = self.lines.len() as u64 + 1;
                self.put(Class::Call, 0, 0, 0, [back, steps[f], 0]);
            }
            I::CallR(v) => {
                let v = self.reg(v, spare);
                let back = self.lines.len() as u64 + 1;
                self.put(Class::CallR, v, 0, 0, [back, 0, 0]);
            }
            I::Grow(a) | I::Sha(a) => {
                let a = self.reg(a, spare);
                self.put(
                    if matches!(i, I::Sha(_)) {
                        Class::Sha
                    } else {
                        Class::Grow
                    },
                    a,
                    0,
                    0,
                    [0; 3],
                );
            }
            I::Show(a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(Class::Show, a, 0, b, [0; 3]);
            }
        }
    }
}

/// Numbers the slots that are still in use, so that a frame has room for them. Returns the first that is free: four are left for constants.
fn pack(f: &mut Fun) -> Result<Reg, String> {
    let keep = f.params.max(f.results);
    let mut to: HashMap<Reg, Reg> = HashMap::new();
    let mut next = keep;
    let mut name = |r: &mut Reg| {
        if *r >= keep {
            *r = *to.entry(*r).or_insert_with(|| {
                next += 1;
                next - 1
            });
        }
    };
    for (block, end) in &mut f.blocks {
        for i in block {
            if let Some(d) = i.def() {
                name(d);
            }
            i.uses(|v| {
                if let R(r) = v {
                    name(r)
                }
            });
        }
        end.uses(|v| {
            if let R(r) = v {
                name(r)
            }
        });
    }
    if next + 4 >= BRIDGE {
        Err(format!("a function with {next} slots"))
    } else {
        Ok(next)
    }
}

/// Lowers a module. What can't be lowered at all is an error; what can't be proved yet only matters if a run comes to it.
pub fn lower(m: &CompiledModule) -> Result<Program, String> {
    link(m, None)
}

/// Lowers a module, and one that closes its runs: it begins where the first one ends, shares nothing with it but what it `take`s, and only it shows something. `fact` is what the verifier tells it.
pub fn close(
    m: &CompiledModule,
    closing: &CompiledModule,
    fact: &[u8; 32],
) -> Result<Program, String> {
    link(m, Some((closing, fact)))
}

/// Frames of the module that closes a run come first.
const OWN_FRAMES: u64 = 1024;
/// Of `Space::Facts`: fuel, exit code, lengths of the outputs, pages of memory; and what the verifier says.
const FACTS: [u32; 5] = [FUEL, CODE, WRITTEN, WRITTEN + 1, PAGES];
const FACT: u64 = 64;

fn link(
    m: &CompiledModule,
    closing: Option<(&CompiledModule, &[u8; 32])>,
) -> Result<Program, String> {
    let second = Place {
        memory: Space::OwnMemory.base(),
        table: Space::OwnTable,
        globals: FIRST_GLOBAL + m.globals.len() as u32,
    };
    let mut all: Vec<Fun> = vec![];
    let mut modules = vec![(m, FIRST)];
    modules.extend(closing.map(|(m, _)| (m, second)));
    let mut lowers = vec![];
    for (m, place) in modules {
        let start = m
            .header
            .start_func
            .ok_or("a module without a start function")?;
        if m.memory.is_none() {
            // The reference refuses every call but `proc_exit` then
            return Err("a module without a memory".into());
        }
        if !m.header.segments_fit {
            return Err("a segment outside of its memory or table".into());
        }
        let mut kinds: Vec<_> = vec![];
        let mut kind = |t| {
            kinds.iter().position(|k| *k == t).unwrap_or_else(|| {
                kinds.push(t);
                kinds.len() - 1
            }) as u64
                + 1
        };
        let types = m.types.iter().map(&mut kind).collect();
        let mut first = 0;
        let mut table = |n: u64| {
            first += n;
            (first - n, n)
        };
        let tables: Vec<(u64, u64)> = m.tables.iter().map(|t| table(t.initial as u64)).collect();
        // How it begins, how it ends, then imports, then functions
        let entry_at = all.len();
        let l = Lower {
            m,
            place,
            imports: entry_at + 2,
            funcs: entry_at + 2 + m.imports.len(),
            tables,
            types,
        };
        let is_closing = place.globals > 0;
        let mut entry = Fun::new(0, 0, 0, place);
        if is_closing {
            // Its one parameter is what the lines of the first cost
            entry = Fun::new(1, 1, 0, place);
            for (i, g) in FACTS.into_iter().enumerate() {
                let v = entry.reg();
                entry.i(I::Get(v, Far::Global(g)));
                let v = if g == FUEL {
                    entry.alu(Alu::Add, true, R(v), R(0))
                } else {
                    R(v)
                };
                entry.store(K(Space::Facts.base()), 8 * i as u64, v, 8);
            }
        }
        entry.i(I::Call(l.callee(start)));
        entry.i(I::Call(entry_at + 1));
        entry.end(End::Never("the end".into()));
        all.push(entry);
        all.push(match (is_closing, closing) {
            (false, None) => exit(place),
            (false, Some(_)) => {
                let mut f = Fun::new(0, 0, 0, place);
                f.end(End::Settle(entry_at + 2 + m.imports.len() + m.funcs.len()));
                f
            }
            (true, _) => {
                let mut f = Fun::new(0, 0, 0, place);
                f.end(End::Never("a run that wasn't closed".into()));
                f
            }
        });
        for i in &m.imports {
            all.push(match (is_closing, i.module.as_str()) {
                (false, "wasi_snapshot_preview1") => import(&i.name, entry_at + 1, place),
                (true, "chronolog_proc") => closing_import(&i.name, place),
                _ => {
                    let mut f = Fun::new(0, 0, FRAME, place);
                    f.end(End::Never(format!("the call {}.{}", i.module, i.name)));
                    f
                }
            });
        }
        for f in &m.funcs {
            all.push(l.function(f)?);
        }
        lowers.push(l);
    }

    let steps: Vec<u64> = all.iter().map(|f| f.step).collect();
    let (mut out, mut entries, mut calls) = (Out::default(), vec![], vec![]);
    let mut own_from = 0;
    for (i, f) in all.iter_mut().enumerate() {
        if lowers.get(1).is_some_and(|l| l.imports == i + 2) {
            own_from = out.lines.len();
        }
        out.function(f, &mut entries, &mut calls, &steps)?;
    }
    for (line, f) in calls {
        out.lines[line].next = entries[f];
    }
    let mut globals = vec![];
    let mut image: std::collections::BTreeMap<u64, u64> = Default::default();
    let mut put = |at: u64, byte: u8| {
        let cell = image.entry(at >> 3).or_default();
        let shift = (at & 7) * 8;
        *cell = *cell & !(0xff << shift) | (byte as u64) << shift;
    };
    let mut table_lens = vec![];
    let mut bridges = HashMap::new();
    for l in &lowers {
        let pages = l.m.memory.as_ref().map_or(0, |m| m.initial_pages);
        globals.extend([pages as u64, 0, 0, 0, 0, 0]);
        let mut own = vec![];
        for g in &l.m.globals {
            own.push(constant(&g.init, &own)?);
        }
        globals.extend(&own);
        for d in &l.m.data_segments {
            let Some(at) = &d.offset else { continue };
            let at = constant(at, &own)?;
            if at + d.bytes.len() as u64 > pages as u64 * 65536 {
                return Err("data outside of the memory".into());
            }
            d.bytes
                .iter()
                .enumerate()
                .for_each(|(i, byte)| put(l.place.memory + at + i as u64, *byte));
        }
        table_lens.push(l.tables.iter().map(|t| t.0 + t.1).max().unwrap_or(0));
        for e in &l.m.elements {
            let (Some(t), Some(at)) = (e.table_idx, &e.offset) else {
                continue;
            };
            let at = constant(at, &own)?;
            if at + e.items.len() as u64 > l.tables[t as usize].1 {
                return Err("elements outside of the table".into());
            }
            for (i, f) in e.items.iter().enumerate() {
                let Some(f) = f else { continue };
                let kind = l.types[l.m.func_type_indices[*f as usize] as usize];
                let (entry, step) = (entries[l.callee(*f)], l.step(*f));
                let entry = if step == l.table_step(t) {
                    entry
                } else {
                    let t = &l.m.types[l.m.func_type_indices[*f as usize] as usize];
                    *bridges.entry((entry, step)).or_insert_with(|| {
                        out.bridge(entry, step, t.params.len() as Reg, t.results.len() as Reg)
                    })
                };
                let entry = entry as u64 | kind << 24 | l.table_step(t) << 40;
                entry
                    .to_le_bytes()
                    .into_iter()
                    .enumerate()
                    .for_each(|(k, b)| {
                        put(
                            l.place.table.base()
                                + 8 * (l.tables[t as usize].0 + at + i as u64)
                                + k as u64,
                            b,
                        )
                    });
            }
        }
    }
    if let Some((_, fact)) = closing {
        fact.iter()
            .enumerate()
            .for_each(|(i, b)| put(Space::Facts.base() + FACT + i as u64, *b));
    }
    if out.lines.len() + out.missing.len() >= NOWHERE as usize {
        return Err("a program with too many lines".into());
    }
    if closing.is_some() {
        // Closing costs nothing
        out.lines[own_from..].iter_mut().for_each(|i| i.fuel = 0);
        let n = out.lines.len() as u64;
        out.lines
            .iter_mut()
            .filter(|i| i.class == Class::Settle)
            .for_each(|i| i.c[0] = n);
    }

    let memory = m.memory.as_ref();
    // The deepest frame of the rules. A call of the system has one of its own there, so at that depth it has no proof. No frame is between the two stacks
    let entry_frame = if closing.is_some() {
        (OWN_FRAMES + 1) * FRAME
    } else {
        0
    };
    let mut stacks = vec![(entry_frame, entry_frame + (65_536 + 1) * FRAME)];
    if closing.is_some() {
        stacks.push((0, OWN_FRAMES * FRAME));
    }
    Ok(Program {
        lines: out.lines,
        entry: entries[0],
        entry_frame,
        stacks,
        globals,
        memory_pages: memory.map_or(0, |m| m.initial_pages),
        max_pages: memory.map_or(0, |m| m.max_pages),
        image: image.into_iter().filter(|(_, v)| *v != 0).collect(),
        table_len: table_lens[0],
        closing: match closing {
            None => None,
            Some((c, _)) => {
                let c = c
                    .memory
                    .as_ref()
                    .filter(|m| m.initial_pages == m.max_pages)
                    .ok_or("a closing module whose memory can grow")?;
                Some((c.initial_pages, table_lens[1]))
            }
        },
        missing: out.missing,
    })
}

/// What a module that closes runs can ask for, under names that the compiler knows.
fn closing_import(name: &str, place: Place) -> Fun {
    let mut f = Fun::new(4, 4, FRAME, place);
    f.results = 1;
    match name {
        // take(space, from, to, n): reads what the run left, or was given
        "cas_get" => {
            let space = f.shift(Sh::Shl, true, R(0), K(56));
            f.i(I::Alu(Alu::Add, true, 1, R(1), space));
            f.bounds(R(2), R(3));
            f.copy_up(2, place.memory, 1, 0, 3);
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // sha256(at): one block, as `Class::Sha` has it: whoever calls it sees to it that `at` is a multiple of 128
        "sha256" => {
            let at = f.alu(Alu::Add, true, R(0), K(place.memory));
            f.i(I::Sha(at));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // finish(at, n): shows these bytes, and zeros up to a multiple of 8 have to follow
        "read_last_out" => {
            f.i(I::Show(K(SHOWN_LENGTH[0]), R(1)));
            let (at, k) = (f.reg(), f.reg());
            f.mov(at, K(0));
            f.mov(k, K(SHOWN_OUTPUT[0]));
            let (look, next, done) = (f.block(), f.block(), f.block());
            f.end(End::Jump(look));
            f.at = look;
            f.end(End::Br(Cc::Lt, true, R(at), R(1), next, done));
            f.at = next;
            let from = f.alu(Alu::Add, true, R(0), R(at));
            let v = f.load(from, place.memory, 8);
            f.i(I::Show(R(k), v));
            f.i(I::Alu(Alu::Add, true, at, R(at), K(8)));
            f.i(I::Alu(Alu::Add, true, k, R(k), K(1)));
            f.end(End::Jump(look));
            f.at = done;
            f.end(End::Halt);
        }
        _ => f.end(End::Never(format!("the call {name}"))),
    }
    f
}

/// What a closed run shows if this is all that it says.
pub fn shown(said: &[u8]) -> crate::machine::Shown {
    let mut values = vec![(SHOWN_LENGTH[0], said.len() as u64)];
    for (i, c) in said.chunks(8).enumerate() {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        values.push((SHOWN_OUTPUT[0] + i as u64, u64::from_le_bytes(w)));
    }
    crate::machine::Shown { fuel: 0, values }
}

/// The first values of what a run is given: its arguments and its standard input.
pub fn input(args: &[&[u8]], stdin: &[u8]) -> Vec<(u64, u64)> {
    let mut given = vec![0u8; 16];
    let mut at = 0u32;
    for a in args {
        given.extend(at.to_le_bytes());
        at += a.len() as u32 + 1;
    }
    given[0..4].copy_from_slice(&(args.len() as u32).to_le_bytes());
    given[8..12].copy_from_slice(&at.to_le_bytes());
    for a in args {
        given.extend_from_slice(a);
        given.push(0);
    }
    let mut whole = (stdin.len() as u64).to_le_bytes().to_vec();
    whole.extend_from_slice(stdin);
    [brought(Space::Args, &given), brought(Space::Stdin, &whole)].concat()
}

fn brought(space: Space, bytes: &[u8]) -> Vec<(u64, u64)> {
    let word = |c: &[u8]| {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        u64::from_le_bytes(w)
    };
    bytes
        .chunks(8)
        .enumerate()
        .map(|(i, c)| ((space.base() >> 3) + i as u64, word(c)))
        .collect()
}

/// What the module that closes the run is given besides.
pub fn request(bytes: &[u8]) -> Vec<(u64, u64)> {
    let mut whole = (bytes.len() as u64).to_le_bytes().to_vec();
    whole.extend_from_slice(bytes);
    brought(Space::Request, &whole)
}

/// What a run wrote to standard output (0) or to the error output (1).
pub fn output(shown: &crate::machine::Shown, which: usize) -> Vec<u8> {
    let find = |key: u64| {
        shown
            .values
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(0, |(_, v)| *v)
    };
    let n = find(SHOWN_LENGTH[which]);
    let mut out: Vec<u8> = (0..n.div_ceil(8))
        .flat_map(|i| find(SHOWN_OUTPUT[which] + i).to_le_bytes())
        .collect();
    out.truncate(n as usize);
    out
}
