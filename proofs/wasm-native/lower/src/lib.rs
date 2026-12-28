//! From the register IR of `chronolog-wasm-compiler` to lines of the machine.
//!
//! That IR moves every operand of the stack machine with an instruction of its own. Here most of these go away: values are followed through copies, constants become parts of instructions, comparisons
//! become parts of branches, and what nobody reads isn't computed. What a run costs, how deep its calls go and where it traps stay the same: fuel belongs to lines, a frame's place says its depth, and
//! what a trap depends on is computed like everything else.

use std::collections::BTreeMap;

use chronolog_wasm_compiler::{
    CompiledFunc, CompiledModule,
    ir::{
        ConstExpr, ConvOp, ExportDef, FuncSig, I32BinOp, I32UnOp, I64BinOp, I64UnOp, LoadKind, MemoryDef, Op,
        StoreKind, ValType,
    },
};

pub use chronolog_wasm_compiler::stops;
mod float;
pub mod open;
mod linking;
#[cfg(test)]
mod passes;
pub mod program;
pub mod slices;
mod slots;
mod tables;
mod vector;
use chronolog_wasi_proof_core::dylink;
use chronolog_wasm_compiler::frontend::CompiledLibrary;
pub use linking::{Link, Links, Wanted, What, of_refused};
use program::*;
use slices::{Mark, Slices};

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
    /// A slot of the frame so many bytes of frames further, and whether that is a function's of the program.
    Frame(u64, Reg, bool),
    /// A number that everybody has only once.
    Global(u32),
    Cell(u64),
    /// One of the frame's owner, or of its memory.
    Own(u32),
    OfMemory(u32),
    /// One of the memory that belongs to the module that this line is in, which is a library.
    Module(u32),
}
/// The constants of a line for it: a cell, and what of the frame's word and the module's number is added.
fn far(f: Far) -> [u64; 3] {
    match f {
        Far::Frame(step, r, _) => [SLOTS + step + r as u64, SLOT_MASK, 0],
        Far::Global(g) => [GLOBALS + g as u64, 0, 0],
        Far::Cell(at) => [at, 0, 0],
        Far::Own(g) => [GLOBALS + g as u64, OWNER_MASK, 0],
        Far::OfMemory(g) => [GLOBALS + g as u64, MEMORY_MASK, 0],
        Far::Module(g) => [GLOBALS + g as u64, MEMORY_MASK | MODULE_MASK, 0],
    }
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
    /// A sum or a product, and which: `program::floats`.
    Float(Class, u64, Reg, V, V),
    Load {
        d: Reg,
        a: V,
        off: u64,
        bytes: u32,
        /// Whether it is the program's own, and traps outside of the memory.
        traps: bool,
    },
    Store {
        a: V,
        v: V,
        off: u64,
        bytes: u32,
        traps: bool,
    },
    Put(V, Far),
    Get(Reg, Far),
    Call(usize),
    /// How far the frame of its function is, and whether all that it can be are functions of the program.
    CallR(V, u64, bool),
    Show(V, V),
    Grow(V),
    Sha(V, V),
    /// One step of BLAKE3.
    Blake(V, V, V),
    /// The region that begins at the second cell was the one at the first when it was then: [`Class::Bear`].
    Bear(V, V, V),
    /// Nobody opens a cell from the first one to the second, in the whole run: [`Class::Rest`]. The third is 1 if they are of pages that were added, and 0 if they were there at first.
    Rest(V, V, V),
    /// Of what kind, and where the eight words begin that say what another proof shows: [`Class::Claim`].
    Claim(V, V),
    Fuel(u64),
    /// The same, by what a register has.
    Pay(V),
    /// The time, which has all fuel so far in its upper bits, and the bits of the frame's word that the mask names.
    Time(Reg),
    Frame(Reg, u64),
    /// Goes to the system, and goes on here.
    Settle,
    /// The number of the line where a block begins.
    Line(Reg, Block),
}

#[derive(Clone, Debug)]
enum End {
    Jump(Block),
    /// Goes on there after a call, which ends the block. While that is under way the program may stop, and then the other one is what reads the slots.
    Site(Block, Block),
    Br(Cc, bool, V, V, Block, Block),
    /// By a comparison of floating point: its flags as those of `I::Float`.
    BrFloat(u64, V, V, Block, Block),
    Return,
    Halt,
    /// To this line, with this frame. Only the system goes so.
    Go(V, V),
    /// To the first block once the program has cost as much as its turn may, with what these lines cost, and else to the second.
    Due(Block, Block),
    /// The run is over, and this function goes on.
    Settle,
    /// By the rules.
    Trap(String),
    /// There is no proof.
    Never(String),
}

impl I {
    fn uses(&mut self, mut f: impl FnMut(&mut V)) {
        match self {
            I::Mov(_, a)
            | I::Put(a, _)
            | I::CallR(a, ..)
            | I::Grow(a)
            | I::Pay(a)
            | I::Load { a, .. } => f(a),
            I::Alu(_, _, _, a, b)
            | I::Set(_, _, _, a, b)
            | I::Shift(_, _, _, a, b)
            | I::Mul(_, _, a, b)
            | I::Div(_, _, a, b)
            | I::Float(_, _, _, a, b)
            | I::Show(a, b)
            | I::Sha(a, b)
            | I::Claim(a, b)
            | I::Store { a, v: b, .. } => {
                f(a);
                f(b);
            }
            I::Select(_, a, b, c) | I::Blake(a, b, c) | I::Bear(a, b, c) | I::Rest(a, b, c) => [a, b, c].into_iter().for_each(f),
            I::Get(..) | I::Call(_) | I::Fuel(_) | I::Settle | I::Time(_) | I::Frame(..) | I::Line(..) => {}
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
            | I::Float(_, _, d, ..)
            | I::Select(d, ..)
            | I::Load { d, .. }
            | I::Get(d, _)
            | I::Line(d, _)
            | I::Time(d)
            | I::Frame(d, _) => Some(d),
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
        if let End::Br(_, _, a, b, ..) | End::BrFloat(_, a, b, ..) | End::Go(a, b) = self {
            f(a);
            f(b);
        }
    }
    fn to(&self) -> [Option<Block>; 2] {
        match self {
            End::Jump(a) => [Some(*a), None],
            End::Br(.., a, b) | End::BrFloat(.., a, b) | End::Due(a, b) | End::Site(a, b) => [Some(*a), Some(*b)],
            _ => [None; 2],
        }
    }
}

/// A function on its way: blocks over slots.
#[derive(Clone)]
struct Fun {
    blocks: Vec<(Vec<I>, End)>,
    at: Block,
    regs: Reg,
    params: Reg,
    results: Reg,
    /// How much deeper its frame is than its caller's.
    step: u64,
    place: Place,
    /// Blocks whose lines somebody has to find. They have some of their own.
    marks: Vec<(Block, Mark)>,
    /// The first slot that isn't its own.
    top: Reg,
    /// For each of the compiler's slots the one of its upper half, if it holds vectors. Empty in a function without any.
    high: Vec<Reg>,
}

/// Where a module keeps its things.
#[derive(Clone, Copy)]
struct Place {
    memory: u64,
    /// The address of its tables.
    table: u64,
    /// Its first global, of those that the machine has for it.
    globals: u32,
    who: u64,
    /// Whether its lines cost nothing.
    free: bool,
}
impl Place {
    /// Of our own modules there is one, whatever memory they look into.
    fn of_memory(&self, g: u32) -> Far {
        let g = self.globals + FIRST_GLOBAL + g;
        match self.who {
            0 => Far::Global(g),
            _ => Far::OfMemory(g),
        }
    }
    fn own(&self, g: u32) -> Far {
        match self.who {
            0 => Far::Global(g),
            _ => Far::Own(g),
        }
    }
}
const FIRST: Place = Place {
    memory: Space::Memory.base() | 1 << WINDOW,
    table: Space::Memory.base() | 1 << WINDOW | 1 << TABLES,
    globals: 0,
    who: 0,
    free: false,
};
const GUEST: Place = Place {
    globals: GUEST_GLOBALS,
    who: ALONE,
    ..FIRST
};
const OWN: Place = Place {
    memory: Space::OwnMemory.base(),
    table: Space::OwnTable.base(),
    globals: 0,
    who: 0,
    free: true,
};
const SYSTEM: Place = Place {
    memory: SYSTEM_MEMORY,
    ..OWN
};

/// Frames of the system.
const SYSTEM_STACK: (u64, u64) = (FRAME, OWN_FRAMES * FRAME);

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
            marks: vec![],
            top: BRIDGE,
            high: vec![],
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
        self.i(I::Load {
            d,
            a,
            off,
            bytes,
            traps: false,
        });
        R(d)
    }
    fn store(&mut self, a: V, off: u64, v: V, bytes: u32) {
        self.i(I::Store {
            a,
            v,
            off,
            bytes,
            traps: false,
        });
    }
    fn global(&mut self, g: u32) -> V {
        let d = self.reg();
        self.i(I::Get(d, Far::Global(self.place.globals + g)));
        R(d)
    }
    fn set_global(&mut self, g: u32, v: V) {
        self.i(I::Put(v, Far::Global(self.place.globals + g)));
    }
    /// One of the memory's own numbers.
    fn of_memory(&mut self, g: u32) -> V {
        let d = self.reg();
        self.i(I::Get(d, self.place.of_memory(g)));
        R(d)
    }
    /// Goes on in a new block if it holds, and else to `other`.
    fn check(&mut self, cc: Cc, a: V, b: V, other: Block) {
        let go = self.block();
        self.end(End::Br(cc, true, a, b, go, other));
        self.at = go;
    }
    fn trap(&mut self, why: &str) -> Block {
        let b = self.block();
        self.blocks[b].1 = End::Trap(why.into());
        b
    }
    /// Goes over the variables of the run's environment: after its time and the operation's id, each with a zero after it (docs/RUN_STATEMENT.md). Returns where the first begins, from the environment's start on,
    /// how many bytes they have in all and how many they are. With `list`, the address of each goes there, where the text is to lie from `text` on.
    ///
    /// They lie in the order of their names' bytes, and the runtime has them in that of JavaScript's strings. The two differ only between a name with a character from U+E000 to U+FFFF and one with a character
    /// past that, so a name with any from U+E000 on has no proof.
    fn variables(&mut self, list: Option<(V, V)>) -> (Reg, Reg, Reg) {
        let other = self.never("a variable whose name may not sort as the runtime sorts it");
        let request = Space::Request.base();
        // What the request says of its environment: how long it is, and from where on it lies
        let length = self.load(K(request), 120, 8);
        let (at, begin, all, count) = (self.reg(), self.reg(), self.reg(), self.reg());
        self.mov(at, K(8));
        let none = self.never("an environment without an operation's id");
        let (look, next, ids) = (self.block(), self.block(), self.block());
        self.end(End::Jump(look));
        self.at = look;
        self.end(End::Br(Cc::Lt, true, R(at), length, next, none));
        self.at = next;
        let byte = self.load(R(at), request + 136, 1);
        self.i(I::Alu(Alu::Add, true, at, R(at), K(1)));
        self.end(End::Br(Cc::Ne, true, byte, K(0), look, ids));
        self.at = ids;
        self.mov(begin, R(at));
        self.i(I::Alu(Alu::Sub, true, all, length, R(at)));
        self.mov(count, K(0));
        // Whether the next byte is the first of a variable, and whether it is part of a name
        let (first, name) = (self.reg(), self.reg());
        self.mov(first, K(1));
        self.mov(name, K(1));
        let (look, next, done) = (self.block(), self.block(), self.block());
        self.end(End::Jump(look));
        self.at = look;
        self.end(End::Br(Cc::Lt, true, R(at), length, next, done));
        self.at = next;
        if let Some((list, text)) = list {
            let (begins, on) = (self.block(), self.block());
            self.end(End::Br(Cc::Ne, true, R(first), K(0), begins, on));
            self.at = begins;
            let entry = self.shift(Sh::Shl, true, R(count), K(2));
            let entry = self.alu(Alu::Add, true, list, entry);
            let from = self.alu(Alu::Sub, true, R(at), R(begin));
            let address = self.alu(Alu::Add, false, text, from);
            self.store(entry, self.place.memory, address, 4);
            self.end(End::Jump(on));
            self.at = on;
        }
        let byte = self.load(R(at), request + 136, 1);
        self.i(I::Alu(Alu::Add, true, at, R(at), K(1)));
        let (ends, inside, equals, plain) = (self.block(), self.block(), self.block(), self.block());
        self.end(End::Br(Cc::Eq, true, byte, K(0), ends, inside));
        self.at = ends;
        self.i(I::Alu(Alu::Add, true, count, R(count), K(1)));
        self.mov(first, K(1));
        self.mov(name, K(1));
        self.end(End::Jump(look));
        self.at = inside;
        self.mov(first, K(0));
        self.end(End::Br(Cc::Eq, true, byte, K(u64::from(b'=')), equals, plain));
        self.at = equals;
        self.mov(name, K(0));
        self.end(End::Jump(look));
        self.at = plain;
        let of_name = self.block();
        self.end(End::Br(Cc::Ne, true, R(name), K(0), of_name, look));
        self.at = of_name;
        // The first byte of a character from U+E000 on, in UTF-8
        self.end(End::Br(Cc::Lt, true, byte, K(0xee), look, other));
        self.at = done;
        (begin, all, count)
    }
    /// A standard file that was closed is a number without a file: answers so, and goes on otherwise.
    fn still_open(&mut self, fd: V) {
        let (standard, open, gone) = (self.block(), self.block(), self.block());
        self.end(End::Br(Cc::Lt, true, fd, K(ROOT_FD), standard, open));
        self.at = standard;
        let closed = self.global(CLOSED);
        let bit = self.shift(Sh::Shl, true, K(1), fd);
        let of_it = self.alu(Alu::And, true, closed, bit);
        self.end(End::Br(Cc::Ne, true, of_it, K(0), gone, open));
        self.at = gone;
        errno(self, ERRNO_BADF);
        self.at = open;
    }
    /// Something that the reference does and we have no proof of.
    fn never(&mut self, why: &str) -> Block {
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

    /// `out`: where to go if this reaches beyond the memory.
    fn bounds(&mut self, start: V, n: V, out: Block) {
        let pages = self.of_memory(PAGES);
        let size = self.shift(Sh::Shl, true, pages, K(16));
        let end = self.alu(Alu::Add, true, start, n);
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
        let both = self.never("a call that writes over its own arguments");
        self.end(End::Br(Cc::Ge, true, a, b_end, go, both));
        self.at = go;
    }

    /// What a call costs that moves `n` bytes, or none.
    fn call_fuel(&mut self, n: Option<V>) {
        let Some(n) = n else {
            return self.pay(K(1));
        };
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
        self.i(I::Pay(fuel));
    }
    /// What a call of the system costs is no part of what the instructions do.
    fn pay(&mut self, fuel: V) {
        let all = self.global(CALLS);
        let all = self.alu(Alu::Add, true, all, fuel);
        self.set_global(CALLS, all);
    }
}

// Globals of the machine, before those of the module. There is one of each, whoever runs
/// Which of the standard files were closed, a bit for each.
const CLOSED: u32 = 0;
const READ: u32 = 2;
/// Bytes that were written to standard output and to the error output.
const WRITTEN: u32 = 3;
const CODE: u32 = 5;
/// The fuel of calls of the system, which is no part of what the instructions took.
const CALLS: u32 = 6;
/// How the run ended, if it did not exit ([`Ended`]).
const ENDED: u32 = 7;
const _: () = assert!(GUEST_CALLS == GUEST_GLOBALS + CALLS && ENDED < FIRST_GLOBAL);

// Those of a memory, before how many bytes its segments still have
const PAGES: u32 = 0;
/// The most pages that it can have.
const MOST: u32 = 1;
const LENGTHS: u32 = 2;

/// Keys of what a run shows. `SHOWN_FUEL`: of all lines; `SHOWN_CALLS`: of calls of the system. Bytes of output by eighths under `1 << 32` and `2 << 32`, and these.
pub const SHOWN_CODE: u64 = 3 << 32;
pub const SHOWN_FUEL: u64 = 4 << 32;
pub const SHOWN_CALLS: u64 = 7 << 32;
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
    for (key, g) in [(SHOWN_CODE, CODE), (SHOWN_CALLS, CALLS)] {
        let v = f.global(g);
        f.i(I::Show(K(key), v));
    }
    let time = f.reg();
    f.i(I::Time(time));
    let fuel = f.shift(Sh::ShrU, true, R(time), K(FUEL_BIT as u64));
    f.i(I::Show(K(SHOWN_FUEL), fuel));
    f.end(End::Halt);
    f
}

/// `MAX_STDIO_BYTES` of the runtime.
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

/// The WASI calls that can be proved so far: they do and cost what `chronolog-wasi-proof-core` says, or the run has no proof. What that crate refuses with an error has none.
fn import(name: &str, exit: usize, place: Place) -> Fun {
    let params = if name == "path_filestat_get" { 5 } else { 4 };
    let mut f = Fun::new(params, params, FRAME, place);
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
            f.still_open(R(fd));
            let no = f.never("a file other than the standard ones");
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
            let long = f.never("a list of more than 16 buffers");
            f.check(Cc::Lt, R(count), K(17), long);
            let (begin, bytes) = (f.reg(), f.reg());
            f.mov(begin, R(list));
            f.i(I::Shift(Sh::Shl, true, bytes, R(count), K(3)));
            // The program goes on with an error then
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(list), R(bytes), out);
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
            f.bounds(R(at), R(n), out);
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
                    let much = f.never("more output than is kept");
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
        "environ_sizes_get" => {
            f.call_fuel(None);
            let (_, all, count) = f.variables(None);
            let out = f.never("a call with buffers outside of the memory");
            for (to, value) in [(0, count), (1, all)] {
                f.bounds(R(to), K(4), out);
                f.store(R(to), mem, R(value), 4);
            }
            ok(&mut f);
        }
        "environ_get" => {
            let (list, text) = (0, 1);
            f.call_fuel(None);
            let (begin, all, count) = f.variables(None);
            let entries = f.shift(Sh::Shl, true, R(count), K(2));
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(list), entries, out);
            f.bounds(R(text), R(all), out);
            // The runtime writes the two in turns
            f.apart(R(list), entries, R(text), R(all));
            f.variables(Some((R(list), R(text))));
            let to = f.reg();
            f.mov(to, R(text));
            f.copy_up(to, mem, begin, Space::Request.base() + 136, all);
            ok(&mut f);
        }
        // Of the standard files and the root, as the runtime says them of a run
        "fd_fdstat_get" => {
            let (fd, stat) = (0, 1);
            f.call_fuel(None);
            let none = f.block();
            f.check(Cc::Lt, R(fd), K(ROOT_FD + 1), none);
            f.still_open(R(fd));
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(stat), K(24), out);
            // A character device, or the directory; the outputs are appended to
            let (root, output) = (f.reg(), f.reg());
            f.i(I::Set(Cc::Eq, true, root, R(fd), K(ROOT_FD)));
            let kind = f.alu(Alu::Add, true, K(2), R(root));
            let which = f.alu(Alu::Sub, true, R(fd), K(1));
            f.i(I::Set(Cc::Lt, true, output, which, K(2)));
            f.store(R(stat), mem, kind, 1);
            f.store(R(stat), mem + 2, R(output), 2);
            for at in [8, 16] {
                f.store(R(stat), mem + at, K(ALL_RIGHTS), 8);
            }
            ok(&mut f);
            f.at = none;
            errno(&mut f, ERRNO_BADF);
        }
        "fd_close" => {
            let fd = 0;
            f.call_fuel(None);
            let root = f.never("closing the root directory");
            f.check(Cc::Ne, R(fd), K(ROOT_FD), root);
            let none = f.block();
            f.check(Cc::Lt, R(fd), K(ROOT_FD), none);
            f.still_open(R(fd));
            let closed = f.global(CLOSED);
            let bit = f.shift(Sh::Shl, true, K(1), R(fd));
            let now = f.alu(Alu::Or, true, closed, bit);
            f.set_global(CLOSED, now);
            ok(&mut f);
            f.at = none;
            errno(&mut f, ERRNO_BADF);
        }
        // The one directory that is there from the start is the root, as number 3
        "fd_prestat_get" | "fd_prestat_dir_name" => {
            f.call_fuel(None);
            let none = f.block();
            f.check(Cc::Eq, R(0), K(ROOT_FD), none);
            let out = f.never("a call with buffers outside of the memory");
            if name == "fd_prestat_get" {
                f.bounds(R(1), K(8), out);
                f.store(R(1), mem, K(0), 1);
                f.store(R(1), mem + 4, K(1), 4);
            } else {
                let (some, done) = (f.block(), f.block());
                f.end(End::Br(Cc::Ne, true, R(2), K(0), some, done));
                f.at = some;
                f.bounds(R(1), K(1), out);
                f.store(R(1), mem, K(u64::from(b'/')), 1);
                f.end(End::Jump(done));
                f.at = done;
            }
            ok(&mut f);
            f.at = none;
            errno(&mut f, ERRNO_BADF);
        }
        // Of the root alone: nobody has written there, and it has no times
        "path_filestat_get" => {
            let (fd, path, length, stat) = (0, 2, 3, 4);
            f.call_fuel(Some(R(length)));
            let other = f.never("a path other than the root");
            f.check(Cc::Eq, R(fd), K(ROOT_FD), other);
            f.check(Cc::Eq, R(length), K(1), other);
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(path), K(1), out);
            let byte = f.load(R(path), mem, 1);
            f.check(Cc::Eq, byte, K(u64::from(b'.')), other);
            f.bounds(R(stat), K(64), out);
            // Device, inode, type (a directory), links, size and three times
            for (at, value, bytes) in [(0, 1, 8), (8, 1, 8), (16, 0, 8), (16, 3, 1), (24, 1, 8), (32, 0, 8), (40, 0, 8), (48, 0, 8), (56, 0, 8)] {
                f.store(R(stat), mem + at, K(value), bytes);
            }
            ok(&mut f);
        }
        _ => f.end(End::Never(format!("the call {name}"))),
    }
    f
}

const ROOT_FD: u64 = 3;
const ALL_RIGHTS: u64 = 0x1fff_ffff;
const ERRNO_BADF: u64 = 8;
const ERRNO_NOTDIR: u64 = 54;
const ERRNO_RANGE: u64 = 68;

fn errno(f: &mut Fun, errno: u64) {
    f.mov(0, K(errno));
    f.end(End::Return);
}

/// The calls of `wasi_ext` that can be proved, as [`import`]: those about who and where a program is. A run without files is the first process, and in the root for as long as it lasts.
fn ext_import(name: &str, place: Place) -> Fun {
    let mut f = Fun::new(4, 4, FRAME, place);
    let mem = place.memory;
    f.results = 1;
    match name {
        "proc_ids" => {
            f.call_fuel(None);
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(0), K(8), out);
            f.store(R(0), mem, K(1), 4);
            f.store(R(0), mem + 4, K(0), 4);
            errno(&mut f, 0);
        }
        "proc_getcwd" => {
            let (path, room, length) = (0, 1, 2);
            let fits = f.reg();
            f.i(I::Set(Cc::Ne, true, fits, R(room), K(0)));
            f.call_fuel(Some(R(fits)));
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(path), R(room), out);
            f.bounds(R(length), K(4), out);
            f.store(R(length), mem, K(1), 4);
            let short = f.block();
            f.check(Cc::Ne, R(room), K(0), short);
            f.store(R(path), mem, K(u64::from(b'/')), 1);
            errno(&mut f, 0);
            f.at = short;
            errno(&mut f, ERRNO_RANGE);
        }
        "proc_chdir" => {
            let (fd, path, length) = (0, 1, 2);
            f.call_fuel(Some(R(length)));
            let other = f.never("a directory other than the root");
            let (by_path, by_fd, cwd) = (f.block(), f.block(), f.block());
            f.end(End::Br(Cc::Ne, true, R(length), K(0), by_path, cwd));
            f.at = cwd;
            // `AT_FDCWD`, -100
            f.end(End::Br(Cc::Eq, true, R(fd), K(u64::from(-100i32 as u32)), by_path, by_fd));
            f.at = by_path;
            let from_root = f.block();
            let check = f.block();
            f.end(End::Br(Cc::Eq, true, R(fd), K(ROOT_FD), check, from_root));
            f.at = from_root;
            f.check(Cc::Eq, R(fd), K(u64::from(-100i32 as u32)), other);
            f.end(End::Jump(check));
            f.at = check;
            f.check(Cc::Eq, R(length), K(1), other);
            let out = f.never("a call with buffers outside of the memory");
            f.bounds(R(path), K(1), out);
            let byte = f.load(R(path), mem, 1);
            let (slash, ok) = (f.block(), f.block());
            f.end(End::Br(Cc::Eq, true, byte, K(u64::from(b'/')), ok, slash));
            f.at = slash;
            f.check(Cc::Eq, byte, K(u64::from(b'.')), other);
            f.end(End::Jump(ok));
            f.at = ok;
            errno(&mut f, 0);
            // `fchdir`: the standard files are no directories, and no other number is open
            f.at = by_fd;
            let (root, standard, none) = (f.block(), f.block(), f.block());
            f.end(End::Br(Cc::Eq, true, R(fd), K(ROOT_FD), root, standard));
            f.at = root;
            errno(&mut f, 0);
            f.at = standard;
            f.check(Cc::Lt, R(fd), K(ROOT_FD), none);
            f.still_open(R(fd));
            errno(&mut f, ERRNO_NOTDIR);
            f.at = none;
            errno(&mut f, ERRNO_BADF);
        }
        _ => f.end(End::Never(format!("the call wasi_ext.{name}"))),
    }
    f
}

/// Of a vector the lower half.
fn constant(c: &ConstExpr, globals: &[u64]) -> Result<u64, String> {
    Ok(match c {
        ConstExpr::I32(v) => *v as u32 as u64,
        ConstExpr::I64(v) => *v as u64,
        ConstExpr::F32(v) => *v as u64,
        ConstExpr::F64(v) => *v,
        ConstExpr::GlobalGet(g) => globals[*g as usize],
        // Of a reference a program sees only whether there is one
        ConstExpr::RefNull(_) => 0,
        ConstExpr::RefFunc(f) => *f as u64 + 1,
        ConstExpr::Plus(..) => return Err("a sum that only a library knows".into()),
        ConstExpr::V128(b) => u64::from_le_bytes(b[..8].try_into().unwrap()),
    })
}

/// How many words the values that live at the starts of a function's blocks may take, 256 MiB.
const MOST_LIVE: usize = 1 << 25;

struct Lower<'m> {
    m: &'m CompiledModule,
    place: Place,
    /// The first function's place in the list of all.
    funcs: usize,
    imports: usize,
    /// Where each table begins, and how many entries it has.
    tables: Vec<(u64, u64)>,
    /// How much deeper the frames of a table's functions are, or else where all of its functions take their arguments: in the next frame ([`Out::bridge`]).
    table_steps: Vec<u64>,
    /// What a table says of a function with this type ([`tables::codes`]).
    types: Vec<u64>,
    /// Whether a table has functions of the program only.
    table_deep: Vec<bool>,
    /// More about each table, if the program writes to one.
    lists: Vec<tables::Lists>,
    /// Where the bytes of each data segment are among the cells of the tables, and the global that says how many it still has.
    data: Vec<Option<(u64, u32)>>,
    /// The global that says how many bytes the first of those segments has.
    lengths: u32,
    /// Where its globals are, and after them the upper halves of those that are vectors.
    globals: Vec<Far>,
    /// The table that it shares with libraries.
    linked: Option<u32>,
    /// It is a library itself: what it imports lies in other modules, but for the linker's calls.
    library: bool,
    slices: Option<Slices<'m>>,
}

/// Where the number of a memory begins in that of a page: an address has 16 bits less there.
const PAGE_OF: u32 = WINDOW + 1 - 16;

impl Lower<'_> {
    fn of_memory(&self, g: u32) -> Far {
        self.place.of_memory(g)
    }
    fn own(&self, g: u32) -> Far {
        self.globals[g as usize]
    }
    /// Where a table begins, and how many entries it has.
    fn table(&self, g: &mut Fun, table: u32) -> (u64, V) {
        let (first, len) = self.tables[table as usize];
        if self.linked != Some(table) {
            return (first, K(len));
        }
        let len = g.reg();
        g.i(I::Get(len, self.of_memory(linking::TABLE)));
        (first, R(len))
    }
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

    fn function(&self, number: u32, f: &CompiledFunc) -> Result<Fun, String> {
        let stops = match &self.slices {
            Some(all) => all.of(number, f)?,
            None => BTreeMap::new(),
        };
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
        self.halves(f, &mut g);
        let mut block_of = vec![0; starts.len()];
        for (i, _) in starts.iter().enumerate().filter(|(_, s)| **s) {
            let b = if i == 0 { 0 } else { g.block() };
            block_of[i] = b;
        }
        // Locals that aren't parameters are zero at first
        for i in 0..f.local_types.len() as Reg {
            g.mov(f.param_count + i, K(0));
        }
        let mut open = true;
        for (i, op) in f.ops.iter().enumerate() {
            if starts[i] && i > 0 {
                let b = block_of[i];
                if open {
                    g.end(End::Jump(b));
                }
                g.at = b;
                open = true;
            }
            if !open {
                continue;
            }
            let site = stops.get(&(i as u32));
            if let (Some(site), Op::ChargeFuel(n)) = (site, op) {
                g.between(f, number, site, *n as u64);
                continue;
            }
            open = self.op(f, &mut g, op, &|t| block_of[t as usize], i as u32)?;
            if let Some(site) = site {
                let step = match op {
                    Op::CallDirect { func, .. } => self.step(*func),
                    Op::CallIndirect { table, .. } => self.table_steps[*table as usize],
                    _ => return Err("a stop at what is no call".into()),
                };
                // What comes back is read by whoever goes on
                let is = &mut g.blocks[g.at].0;
                let call = is
                    .iter()
                    .rposition(|i| matches!(i, I::Call(_) | I::CallR(..)));
                let results = is.split_off(call.ok_or("a call without its line")? + 1);
                g.after_call(f, number, site, step);
                g.blocks[g.at].0 = results;
            }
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
            Op::ChargeFuel(_) | Op::ChargeFuelBulk(_) if self.place.free => {}
            Op::ChargeFuel(n) => {
                g.i(I::Fuel(n as u64));
                if f.asks.binary_search(&at).is_ok() {
                    g.ask();
                }
            }
            Op::ChargeFuelBulk(n) => g.bulk_fuel(R(n)),
            Op::ConstI32(d, v) => g.mov(d, K(v as u32 as u64)),
            Op::ConstI64(d, v) => g.mov(d, K(v as u64)),
            Op::ConstF32(d, v) => g.mov(d, K(v as u64)),
            Op::ConstF64(d, v) => g.mov(d, K(v)),
            Op::Copy(d, s) => {
                g.upper_moves(d, s);
                g.mov(d, R(s))
            }
            Op::Select { dst, a, b, cond } => {
                g.upper_selected(dst, a, b, cond);
                g.i(I::Select(dst, R(a), R(b), R(cond)))
            }
            Op::GlobalGet { dst, idx } => {
                g.i(I::Get(dst, self.own(idx)));
                if let Some(upper) = self.upper_global(idx) {
                    g.i(I::Get(g.high[dst as usize], upper));
                }
            }
            Op::GlobalSet { idx, src } => {
                g.i(I::Put(R(src), self.own(idx)));
                if let Some(upper) = self.upper_global(idx) {
                    g.i(I::Put(R(g.high[src as usize]), upper));
                }
            }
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
                self.returned(f, g, src_base);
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
                g.end(End::Trap(format!("{kind:?}")));
                return Ok(false);
            }
            Op::CallDirect {
                func,
                arg_base,
                argc,
                ret_base,
                retc,
            } => {
                // A function of another module begins like those of a table
                let theirs = (self.m.imports.get(func as usize)).is_some_and(|i| self.library && linking::of_linker(&i.module, &i.name).is_none());
                let step = if theirs { FRAME } else { self.step(func) };
                let deep = theirs || func as usize >= self.m.imports.len();
                for i in 0..argc {
                    g.i(I::Put(R(arg_base + i), Far::Frame(step, i, deep)));
                }
                let of = &self.m.types[self.m.func_type_indices[func as usize] as usize];
                g.upper_passed(of, arg_base, step, deep);
                if theirs {
                    let entry = g.reg();
                    g.i(I::Get(entry, linking::imported(func)));
                    g.i(I::CallR(R(entry), step, deep));
                } else {
                    g.i(I::Call(self.callee(func)));
                }
                for i in 0..retc {
                    g.i(I::Get(ret_base + i, Far::Frame(step, i, false)));
                }
                g.upper_brought(of, ret_base, step);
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
                let (first, len) = self.table(g, table);
                let trap = g.trap("a call to what isn't there");
                g.check(Cc::Lt, R(idx), len, trap);
                let at = g.shift(Sh::Shl, true, R(idx), K(3));
                let kind = g.load(at, self.place.table + 8 * first, 8);
                let trap = g.trap("a call to another type");
                g.check(Cc::Eq, kind, K(self.types[type_idx as usize]), trap);
                let entry = g.load(at, self.place.table + 8 * (first + WHERE_CELLS), 8);
                // The arguments go where all frames of a table's functions are: as far as their weight says
                let step = self.table_steps[table as usize];
                let deep = self.table_deep[table as usize];
                for i in 0..argc {
                    g.i(I::Put(R(arg_base + i), Far::Frame(step, i, deep)));
                }
                let of = &self.m.types[type_idx as usize];
                g.upper_passed(of, arg_base, step, deep);
                g.i(I::CallR(entry, step, deep));
                for i in 0..retc {
                    g.i(I::Get(ret_base + i, Far::Frame(step, i, false)));
                }
                g.upper_brought(of, ret_base, step);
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
                let d = if signed { g.reg() } else { dst };
                g.i(I::Load {
                    d,
                    a: R(addr),
                    off: self.place.memory + offset,
                    bytes,
                    traps: true,
                });
                if signed {
                    let v = g.sign_extend(R(d), bytes as u64 * 8, wide);
                    g.mov(dst, v);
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
                g.i(I::Store {
                    a: R(addr),
                    v: R(val),
                    off: self.place.memory + offset,
                    bytes,
                    traps: true,
                });
            }
            Op::ConstRef(d, _, f) => g.mov(d, K(f.map_or(0, |f| f as u64 + 1))),
            Op::RefIsNull { dst, src } => return self.set(g, Cc::Eq, true, dst, R(src), K(0)),
            Op::TableGet { dst, table, idx } => self.table_get(g, dst, table, idx),
            Op::TableSet { table, idx, val } => self.table_set(g, table, idx, val),
            Op::MemorySize(d) => g.i(I::Get(d, self.of_memory(PAGES))),
            Op::MemoryGrow { dst, delta } => {
                let most = g.of_memory(MOST);
                let pages = g.of_memory(PAGES);
                let all = g.alu(Alu::Add, true, pages, R(delta));
                let (fits, no, same, done) = (g.block(), g.block(), g.block(), g.block());
                g.end(End::Br(Cc::Ge, true, most, all, fits, no));
                g.at = no;
                g.mov(dst, K(LOW));
                g.end(End::Jump(done));
                g.at = fits;
                // Page by page, since each cell has to know since when it is there
                let (page, whose) = (g.reg(), g.reg());
                g.i(I::Frame(whose, MEMORY_MASK));
                let whose = g.shift(Sh::ShrU, true, R(whose), K((MEMORY - PAGE_OF) as u64));
                let first = g.alu(Alu::Or, true, whose, K(self.place.memory >> 16));
                g.i(I::Alu(Alu::Add, true, page, pages, first));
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
                g.i(I::Put(all, self.of_memory(PAGES)));
                g.mov(dst, pages);
                g.end(End::Jump(done));
                g.at = done;
            }
            Op::MemoryCopy { dst, src, len } => {
                let out = g.trap("an access outside of the memory");
                g.bounds(R(dst), R(len), out);
                g.bounds(R(src), R(len), out);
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
            Op::MemoryInit { seg, dst, src, len } => {
                let (first, left) = self.data[seg as usize].ok_or("a segment without a place")?;
                let out = g.trap("an access outside of the memory");
                g.bounds(R(dst), R(len), out);
                // It has no bytes once it is dropped, which one that is there from the start always is
                let left = g.of_memory(self.lengths + left);
                let end = g.alu(Alu::Add, true, R(src), R(len));
                let out = g.trap("bytes that a segment doesn't have");
                g.check(Cc::Ge, left, end, out);
                let (to, from, n) = (g.reg(), g.reg(), g.reg());
                g.mov(to, R(dst));
                g.mov(from, R(src));
                g.mov(n, R(len));
                let data = self.place.table + 8 * first;
                g.copy_up(to, self.place.memory, from, data, n);
            }
            Op::DataDrop(seg) => {
                if let Some((_, left)) = self.data[seg as usize] {
                    g.i(I::Put(K(0), self.of_memory(self.lengths + left)));
                }
            }
            Op::MemoryFill { dst, val, len } => {
                let out = g.trap("an access outside of the memory");
                g.bounds(R(dst), R(len), out);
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
                    let known = g.float_conversion(other, dst, R(src));
                    debug_assert!(known);
                }
            },
            Op::FloatUn { op, dst, src } => g.float_unary(op, dst, R(src)),
            Op::FloatBin { op, dst, lhs, rhs } => g.float_binary(op, dst, R(lhs), R(rhs)),
            ref other => return self.vector(g, other),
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
    fn table_step(&self, table: u32) -> u64 {
        let of = self.functions_of(table);
        let mut steps: Vec<u64> = of.iter().map(|f| self.step(*f)).collect();
        steps.sort_unstable();
        steps.dedup();
        match steps[..] {
            // Functions of other modules are there too
            _ if self.linked == Some(table) => FRAME,
            [one] => one,
            _ => FRAME,
        }
    }
}

/// What is known of registers within a block. A fact holds for as long as the registers in it aren't written again: each has a count of that.
struct Facts {
    block: u32,
    writes: Vec<u32>,
    /// In which block it became known, what it is, and the count of that register.
    known: Vec<(u32, V, u32)>,
    sets: Vec<Option<(u32, Comparison, [u32; 2])>>,
}
#[derive(Clone, Copy)]
enum Comparison {
    Whole(Cc, bool, V, V),
    /// By `program::floats::sum`.
    Float(u64, V, V),
}
impl Comparison {
    fn of(i: &I) -> Option<Self> {
        match *i {
            I::Set(cc, wide, _, a, b) => Some(Self::Whole(cc, wide, a, b)),
            I::Float(Class::FSum, flags, _, a, b) if floats::sum::compares(flags) => {
                Some(Self::Float(flags, a, b))
            }
            _ => None,
        }
    }
    fn operands(self) -> [V; 2] {
        match self {
            Self::Whole(_, _, a, b) | Self::Float(_, a, b) => [a, b],
        }
    }
    /// This, or that it isn't so.
    fn unless(self, not: bool) -> Self {
        match self {
            Self::Whole(cc, wide, a, b) if not => Self::Whole(cc.not(), wide, a, b),
            Self::Float(flags, a, b) if not => Self::Float(flags ^ floats::sum::NOT, a, b),
            is => is,
        }
    }
    fn set(self, d: Reg) -> I {
        match self {
            Self::Whole(cc, wide, a, b) => I::Set(cc, wide, d, a, b),
            Self::Float(flags, a, b) => I::Float(Class::FSum, flags, d, a, b),
        }
    }
    fn branch(self, yes: Block, no: Block) -> End {
        match self {
            Self::Whole(cc, wide, a, b) => End::Br(cc, wide, a, b, yes, no),
            Self::Float(flags, a, b) => End::BrFloat(flags, a, b, yes, no),
        }
    }
}
impl Facts {
    fn new(regs: usize) -> Self {
        Self {
            block: 0,
            writes: vec![0; regs],
            known: vec![(0, K(0), 0); regs],
            sets: vec![None; regs],
        }
    }
    fn count(&self, v: V) -> u32 {
        if let R(r) = v {
            self.writes[r as usize]
        } else {
            0
        }
    }
    fn find(&self, v: &mut V) {
        if let R(r) = *v {
            let (block, is, count) = self.known[r as usize];
            if block == self.block && self.count(is) == count {
                *v = is;
            }
        }
    }
    fn set(&self, r: Reg) -> Option<Comparison> {
        let (block, is, count) = self.sets[r as usize]?;
        (block == self.block && is.operands().map(|v| self.count(v)) == count).then_some(is)
    }
    fn write(&mut self, d: Reg, i: &I) {
        self.writes[d as usize] += 1;
        self.known[d as usize].0 = 0;
        self.sets[d as usize] = None;
        match *i {
            I::Mov(_, v) => self.known[d as usize] = (self.block, v, self.count(v)),
            _ => {
                if let Some(is) = Comparison::of(i)
                    && !is.operands().contains(&R(d))
                {
                    let count = is.operands().map(|v| self.count(v));
                    self.sets[d as usize] = Some((self.block, is, count));
                }
            }
        }
    }
}

/// Which registers are read later, at the start of every block: bits for those that some block reads and didn't write before. All others live within a block.
struct Live {
    among: Vec<Reg>,
    /// The place of a register in it, or `NONE`.
    place: Vec<u32>,
    /// As many words for each block as `among` takes.
    at: Vec<u64>,
    size: usize,
}
const NONE: u32 = u32::MAX;
impl Live {
    fn start(&self, b: Block) -> &[u64] {
        &self.at[b * self.size..][..self.size]
    }
    /// In the order of registers: those that are read after this end.
    fn at_end(&self, end: &End, now: &mut [u64]) {
        now.fill(0);
        for t in end.to().into_iter().flatten() {
            for (a, b) in now.iter_mut().zip(self.start(t)) {
                *a |= b;
            }
        }
    }
    fn has(&self, bits: &[u64], r: Reg) -> bool {
        let p = self.place[r as usize];
        p != NONE && bits[p as usize / 64] >> (p % 64) & 1 == 1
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
        let mut facts = Facts::new(self.regs as usize);
        for (block, end) in &mut self.blocks {
            facts.block += 1;
            let mut out = Vec::with_capacity(block.len());
            for mut i in block.drain(..) {
                i.uses(|v| facts.find(v));
                // A comparison with 0 of a comparison
                if let I::Set(cc @ (Cc::Eq | Cc::Ne), _, d, R(r), K(0)) = i
                    && let Some(is) = facts.set(r)
                {
                    i = is.unless(cc == Cc::Eq).set(d);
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
                    facts.write(d, &i);
                }
                out.push(i);
            }
            end.uses(|v| facts.find(v));
            if let End::Br(cc @ (Cc::Eq | Cc::Ne), w, a, b, yes, no) = end {
                if let (R(r), K(0)) = (*a, *b)
                    && let Some(is) = facts.set(r)
                {
                    *end = is.unless(*cc == Cc::Eq).branch(*yes, *no);
                } else if let (K(x), K(y)) = (*a, *b) {
                    *end = End::Jump(if holds(*cc, *w, x, y) { *yes } else { *no });
                }
            }
            *block = out;
        }
    }

    fn live(&mut self) -> Result<Live, String> {
        let (n, regs) = (self.blocks.len(), self.regs as usize);
        let results = self.results;
        let mut written = vec![0u32; regs];
        let mut read = vec![0u32; regs];
        // What a block reads before it writes it, and what it writes, block after block
        let (mut reads, mut writes): (Vec<Reg>, Vec<Reg>) = (vec![], vec![]);
        let mut ends = Vec::with_capacity(n);
        // The blocks that go to a block, as lists: the last one, and for each way the one before
        let mut last = vec![NONE; n];
        let mut before = vec![NONE; 2 * n];
        for (b, (block, end)) in self.blocks.iter_mut().enumerate() {
            for (i, t) in end.to().into_iter().enumerate() {
                if let Some(t) = t {
                    before[2 * b + i] = std::mem::replace(&mut last[t], (2 * b + i) as u32);
                }
            }
            let stamp = b as u32 + 1;
            let mut see = |r: Reg, written: &[u32]| {
                let at = r as usize;
                if written[at] != stamp && read[at] != stamp {
                    read[at] = stamp;
                    reads.push(r);
                }
            };
            for i in block {
                i.uses(|v| {
                    if let R(r) = *v {
                        see(r, &written)
                    }
                });
                if let Some(d) = i.def() {
                    let at = *d as usize;
                    if written[at] != stamp {
                        written[at] = stamp;
                        writes.push(*d);
                    }
                }
            }
            end.uses(|v| {
                if let R(r) = *v {
                    see(r, &written)
                }
            });
            if matches!(end, End::Return) {
                (0..results).for_each(|r| see(r, &written));
            }
            ends.push((reads.len(), writes.len()));
        }
        let among: Vec<Reg> = (0..self.regs).filter(|r| read[*r as usize] != 0).collect();
        let mut place = vec![NONE; regs];
        for (i, r) in among.iter().enumerate() {
            place[*r as usize] = i as u32;
        }
        let size = among.len().div_ceil(64);
        // Both come from the module, and whoever checks a proof may have 32 bits for the product
        let words = size.checked_mul(n).filter(|words| *words <= MOST_LIVE);
        let words = words.ok_or("a function with too many values and blocks")?;
        let bits = |all: &[Reg], ends: &mut dyn Iterator<Item = usize>| {
            let mut bits = vec![0u64; words];
            let mut from = 0;
            for (b, to) in ends.enumerate() {
                for r in &all[from..to] {
                    let p = place[*r as usize];
                    if p != NONE {
                        bits[b * size + p as usize / 64] |= 1 << (p % 64);
                    }
                }
                from = to;
            }
            bits
        };
        let reads = bits(&reads, &mut ends.iter().map(|e| e.0));
        let writes = bits(&writes, &mut ends.iter().map(|e| e.1));
        // What a block reads is read at its start, and the rest follows from there
        let mut live = Live {
            at: reads.clone(),
            among,
            place,
            size,
        };
        let mut now = vec![0; size];
        let mut waits = vec![true; n];
        let mut work: Vec<Block> = (0..n).collect();
        while let Some(b) = work.pop() {
            waits[b] = false;
            live.at_end(&self.blocks[b].1, &mut now);
            let mut more = false;
            for (i, x) in now.iter().enumerate() {
                let at = b * size + i;
                let x = x & !writes[at] | reads[at];
                more |= x != live.at[at];
                live.at[at] = x;
            }
            if more {
                let mut way = last[b];
                while way != NONE {
                    let from = way as usize / 2;
                    if !waits[from] {
                        waits[from] = true;
                        work.push(from);
                    }
                    way = before[way as usize];
                }
            }
        }
        Ok(live)
    }

    /// Removes what nobody reads, and lets a value come into the slot that it would be moved to.
    ///
    /// `live` may be from before other passes: what these do never makes a register live where it wasn't.
    fn trim(&mut self, live: &Live) {
        let regs = self.regs as usize;
        // How often each is written and read
        let mut counts = vec![[0u32; 2]; regs];
        (0..self.results).for_each(|r| counts[r as usize][1] = 2);
        for (block, end) in &mut self.blocks {
            let mut read = |v: &mut V| {
                if let R(r) = *v {
                    counts[r as usize][1] += 1
                }
            };
            block.iter_mut().for_each(|i| i.uses(&mut read));
            end.uses(read);
            for i in block {
                if let Some(d) = i.def() {
                    counts[*d as usize][0] += 1
                }
            }
        }
        let mut now = vec![0u32; regs];
        let mut after = vec![0; live.size];
        let mut keep = vec![];
        for (b, (block, end)) in self.blocks.iter_mut().enumerate() {
            let stamp = b as u32 + 1;
            live.at_end(end, &mut after);
            for (i, bits) in after.iter().enumerate() {
                let mut bits = *bits;
                while bits != 0 {
                    let r = live.among[64 * i + bits.trailing_zeros() as usize];
                    now[r as usize] = stamp;
                    bits &= bits - 1;
                }
            }
            let mark = |now: &mut [u32], v: &V| {
                if let R(r) = v {
                    now[*r as usize] = stamp;
                }
            };
            // What is returned lies in the first slots
            let returned = if matches!(end, End::Return) {
                self.results
            } else {
                0
            };
            (0..returned).for_each(|r| mark(&mut now, &R(r)));
            end.uses(|v| mark(&mut now, v));
            keep.clear();
            keep.resize(block.len(), true);
            for (k, i) in block.iter_mut().enumerate().rev() {
                if let Some(d) = i.def().copied() {
                    if now[d as usize] != stamp && i.idle() {
                        keep[k] = false;
                        continue;
                    }
                    now[d as usize] = 0;
                }
                i.uses(|v| mark(&mut now, v));
            }
            let mut k = keep.iter();
            block.retain(|_| *k.next().unwrap());
            for j in (0..block.len()).rev() {
                if let I::Mov(d, R(s)) = block[j] {
                    let once = counts[s as usize] == [1, 1];
                    // What read `s` reads `d` from now on, so that `d` may no longer be one that is read only once
                    counts[d as usize][1] += join(block, end, j, d, s, once, || {
                        s < returned || live.has(&after, s)
                    });
                }
            }
            block.retain(|i| !matches!(i, I::Mov(d, R(s)) if d == s));
        }
    }
}

/// `s = f(..); ..; d = s` becomes `d = f(..); ..`, if `s` ends in this block and nothing touches `d` meanwhile.
/// `once`: `s` is written and read nowhere else. `after`: whether it is read after this block. Returns how many more reads of `d` there are.
fn join(
    block: &mut [I],
    end: &mut End,
    j: usize,
    d: Reg,
    s: Reg,
    once: bool,
    after: impl Fn() -> bool,
) -> u32 {
    let Some(first) = (0..j)
        .rev()
        .find(|k| block[*k].def().is_some_and(|x| *x == s))
    else {
        return 0;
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
        return 0;
    }
    if once {
        *block[first].def().unwrap() = d;
        block[j] = I::Mov(d, R(d));
        return 0;
    }
    // `s` is read until it is written again or the block ends, and `d` must hold the same as long
    let mut last = block.len();
    let mut d_changed = false;
    for (k, i) in block.iter_mut().enumerate().skip(j + 1) {
        if reads(i, s) && d_changed {
            return 0;
        }
        if i.def().is_some_and(|x| *x == s) {
            last = k;
            break;
        }
        d_changed |= i.def().is_some_and(|x| *x == d);
    }
    if last == block.len() {
        let mut at_end = after();
        if at_end {
            return 0;
        }
        end.uses(|v| at_end |= *v == R(s));
        if at_end && d_changed {
            return 0;
        }
    }
    let mut more = 0;
    let mut rename = |v: &mut V| {
        if *v == R(s) {
            *v = R(d);
            more += 1;
        }
    };
    *block[first].def().unwrap() = d;
    for i in block.iter_mut().take(last + 1).skip(first + 1) {
        i.uses(&mut rename);
    }
    if last == block.len() {
        end.uses(&mut rename);
    }
    // The move itself is `d = d` now, which goes
    more - 1
}

/// Writes functions down as lines.
#[derive(Default)]
struct Out {
    /// From how many slots on the values of a function share them.
    room: Reg,
    lines: Vec<Inst>,
    missing: Vec<(u32, String)>,
    /// The index of the first function of the program, if its traps have a proof.
    traps: Option<usize>,
    /// Where the lines of [`Fun::marks`] are.
    marks: Vec<(Mark, u32)>,
    /// Lines whose next one is the start of a function or a block.
    fuel: u64,
}

/// The slot that a bridge uses in its caller's frame.
const BRIDGE: Reg = RETURN - 1;

/// Where a line goes on. Blocks and functions get their places at the end.
const UNPLACED: u32 = 1 << 31;

impl Out {
    fn here(&self) -> u32 {
        self.lines.len() as u32
    }
    fn put(&mut self, class: Class, a: Reg, d: Reg, b: Reg, c: [u64; 3]) {
        let more = [Class::Look, Class::Pay, Class::Settle, Class::Halt].contains(&class);
        if self.fuel > if more { 0 } else { LINE_FUEL } {
            // It writes where nothing is read
            let fuel = std::mem::take(&mut self.fuel);
            self.put(Class::Look, 0, BRIDGE, 0, [0, 0, fuel << FUEL_BIT]);
        }
        let next = self.here() + 1;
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

    /// A line that begins a call. It says where the function goes back to: right after this line, wherever `put` had to bring it.
    fn call(&mut self, class: Class, a: Reg, d: Reg, b: Reg, step: u64) {
        self.put(class, a, d, b, [0, step, 0]);
        let line = self.lines.last_mut().unwrap();
        line.c[0] = line.next as u64;
    }

    /// Whatever closes the run, or goes on with it, has its place for that at the first line.
    fn settle(&mut self) {
        self.put(Class::Settle, 0, 0, 0, [0; 3]);
        self.lines.last_mut().unwrap().next = 0;
    }

    fn function(
        &mut self,
        f: &mut Fun,
        entries: &mut Vec<u32>,
        calls: &mut Vec<(usize, usize)>,
        steps: &[u64],
    ) -> Result<(), String> {
        f.follow();
        let live = f.live()?;
        f.trim(&live);
        // Once more, for what came of that. A third time finds nothing
        f.follow();
        f.trim(&live);
        if let Some(r) =
            (live.among.iter()).find(|r| **r >= f.params && live.has(live.start(0), **r))
        {
            return Err(format!("slot {r} is read before it is written"));
        }
        if !f.marks.is_empty() {
            f.frames_are_whole()?;
        }
        // Slots in the order of their use, after the parameters and results
        let spare = pack(f, self.room)?;
        // Blocks that only go on to another one have no line, unless they cost fuel or are looked for
        let mut alias: Vec<Block> = (0..f.blocks.len()).collect();
        let mut marked = vec![false; f.blocks.len()];
        f.marks.iter().for_each(|(b, _)| marked[*b] = true);
        for b in 0..alias.len() {
            let mut t = b;
            for _ in 0..alias.len() {
                match &f.blocks[t] {
                    (is, End::Jump(n)) if is.is_empty() && !marked[t] => t = *n,
                    _ => break,
                }
            }
            alias[b] = t;
        }
        let mut reached = vec![false; f.blocks.len()];
        let mut order = vec![];
        let mut work: Vec<Block> = f.marks.iter().map(|(b, _)| *b).collect();
        work.push(alias[0]);
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut reached[b], true) {
                order.push(b);
                work.extend(f.blocks[b].1.to().into_iter().flatten().map(|t| alias[t]));
            }
        }
        let base = self.lines.len();
        let mut lines_of = vec![];
        let mut place = vec![0u32; f.blocks.len()];
        for b in order {
            place[b] = self.here();
            let (is, end) = f.blocks[b].clone();
            let to = |t: Block| UNPLACED | alias[t] as u32;
            for i in is {
                if let I::Line(d, t) = i {
                    self.put(Class::Li, 0, d, 0, [to(t) as u64, 0, 0]);
                    lines_of.push(self.lines.len() - 1);
                    continue;
                }
                self.line(i, spare, calls, steps);
            }
            match end {
                End::Site(t, _) => self.go_on(to(t)),
                End::Jump(t) => {
                    if self.fuel > 0 || self.here() == place[b] {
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
                End::Due(stop, on) => {
                    let mut much = 0;
                    if self.fuel > LINE_FUEL {
                        much = std::mem::take(&mut self.fuel) << FUEL_BIT;
                    }
                    self.put(Class::Due, 0, 0, 0, [Border::Due.cell(), to(stop) as u64, much]);
                    self.lines.last_mut().unwrap().next = to(on);
                }
                End::Go(line, frame) => {
                    let (line, frame) = (self.reg(line, spare), self.reg(frame, spare + 1));
                    self.put(Class::Go, line, 0, frame, [0; 3]);
                }
                End::BrFloat(flags, x, y, yes, no) => {
                    let (x, y) = (self.reg(x, spare), self.reg(y, spare + 1));
                    // Its result goes to a slot that nobody reads
                    self.put(Class::FSum, x, spare, y, [flags, to(yes) as u64, 0]);
                    self.lines.last_mut().unwrap().next = to(no);
                }
                End::Return => self.put(Class::Ret, RETURN, 0, 0, [f.step.wrapping_neg(), 0, 0]),
                End::Halt => self.put(Class::Halt, 0, 0, 0, [0; 3]),
                End::Settle => {
                    self.settle();
                }
                End::Trap(_) if self.traps.is_some() => {
                    // All traps are one line, and a block that somebody has to find needs one of its own
                    if self.fuel > 0 || marked[b] && self.here() == place[b] {
                        self.put(Class::Li, 0, spare, 0, [0; 3]);
                    }
                    let to = Ended::Trapped.line();
                    if self.here() == place[b] {
                        place[b] = to;
                    } else {
                        self.go_on(to);
                    }
                }
                End::Trap(why) | End::Never(why) => {
                    // A line that nobody can take: it is its own place that is missing
                    self.fuel = 0;
                    if self.here() == place[b] {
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
        let find = |t: u32| {
            if t & UNPLACED != 0 {
                place[(t & !UNPLACED) as usize]
            } else {
                t
            }
        };
        for i in lines_of {
            let line = &mut self.lines[i].c[0];
            *line = find(*line as u32) as u64;
        }
        (self.marks).extend(f.marks.iter().map(|(b, m)| (*m, place[*b])));
        for i in &mut self.lines[base..] {
            i.next = find(i.next);
            if matches!(i.class, Class::BrI | Class::BrR | Class::Due) {
                i.c[1] = (find(i.c[1] as u32) ^ i.next) as u64;
            }
            if i.class == Class::FSum && i.c[1] != 0 {
                let other = find(std::mem::take(&mut i.c[1]) as u32) ^ i.next;
                i.c[0] |= (other as u64) << floats::sum::WHERE;
            }
            if matches!(i.class, Class::Call | Class::CallR) {
                i.c[0] = find(i.c[0] as u32) as u64;
            }
        }
        entries.push(place[alias[0]]);
        Ok(())
    }

    /// A way into a function that is `step` away, for a caller that knows it only to be in the next frame: takes the arguments there and brings the results back.
    fn bridge(&mut self, entry: u32, step: u64, of: &FuncSig) -> (u32, u32) {
        let upper = vector::upper(of);
        let [params, results] = [of.params.len(), of.results.len()].map(|n| 0..n as Reg);
        let at = self.here();
        let frame = |by: u64, r: Reg| [SLOTS + by + r as u64, SLOT_MASK, 0];
        let (d, b) = self.deeper(step - FRAME, true);
        for i in params.chain(upper[0].iter().copied()) {
            self.put(Class::Put, i, d, b, frame(step - FRAME, i));
        }
        self.call(Class::Call, 0, d, b, step - FRAME);
        self.lines.last_mut().unwrap().next = entry;
        let back = self.here();
        // The function goes back by all of its step, so this is the caller's frame, and only one slot of it is free
        for i in results.chain(upper[1].iter().copied()) {
            self.put(Class::Get, 0, BRIDGE, 0, frame(step, i));
            self.put(Class::Put, BRIDGE, 0, 0, frame(FRAME, i));
        }
        self.put(Class::Get, 0, BRIDGE, 0, frame(FRAME, RETURN));
        self.put(Class::Ret, BRIDGE, 0, 0, [0; 3]);
        (at, back)
    }

    /// The fields `d` and `b` of a line that begins a call.
    fn deeper(&self, step: u64, deep: bool) -> (Reg, Reg) {
        let frames = step / FRAME;
        // One that is heavier than all that there is room for would need more bits. There is none: the compiler says one more than the most for all of them
        if self.traps.is_none() || !deep || frames >> (DEEPER.end - DEEPER.start) != 0 {
            return (0, 0);
        }
        let marked = frames | 1 << (CALLS_DEEPER - DEEPER.start);
        (marked as Reg & 0xfff, (marked >> 12) as Reg)
    }

    /// After the last line. A call goes on there when it comes back.
    fn go_on(&mut self, to: u32) {
        if self.lines.last().unwrap().class == Class::Settle {
            // That one goes to the first line of all, and whoever comes back does so to the next one
            self.put(Class::Li, 0, BRIDGE, 0, [0; 3]);
        }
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
        match i {
            I::Line(..) => unreachable!("its place is known when all lines are there"),
            I::Fuel(n) => self.fuel += n,
            I::Pay(v) => {
                let v = self.reg(v, spare);
                self.put(Class::Pay, v, 0, 0, [0; 3]);
            }
            I::Settle => self.settle(),
            I::Time(d) => self.put(Class::Look, 0, d, 0, [u64::MAX, 0, 0]),
            I::Frame(d, mask) => self.put(Class::Look, 0, d, 0, [0, mask, 0]),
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
            I::Float(class, flags, d, a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(class, a, d, b, [flags, 0, 0]);
            }
            I::Select(d, a, b, c) => {
                let (a, b, c) = (
                    self.reg(a, spare),
                    self.reg(b, spare + 1),
                    self.reg(c, spare + 2),
                );
                self.put(Class::Select, a, d, b, [c as u64, 0, 0]);
            }
            I::Load {
                d,
                a,
                off,
                bytes,
                traps,
            } => {
                let a = self.reg(a, spare);
                let traps = (traps && self.traps.is_some()) as Reg;
                self.put(
                    Class::Load,
                    a,
                    d,
                    (bytes - 1) | traps << (LOAD_TRAPS - 24),
                    [off, u64::MAX >> (64 - 8 * bytes), 0],
                );
            }
            I::Store {
                a,
                v,
                off,
                bytes,
                traps,
            } => {
                let (a, v) = (self.reg(a, spare), self.reg(v, spare + 1));
                let traps = (traps && self.traps.is_some()) as Reg;
                self.put(
                    Class::Store,
                    a,
                    traps << (STORE_TRAPS - 12),
                    v,
                    [off, u64::MAX >> (64 - 8 * bytes), bytes as u64 - 1],
                );
            }
            I::Put(v, f) => {
                let v = self.reg(v, spare);
                let (d, b) = match f {
                    Far::Frame(step, _, deep) => self.deeper(step, deep),
                    _ => (0, 0),
                };
                self.put(Class::Put, v, d, b, far(f));
            }
            I::Get(d, f) => self.put(Class::Get, 0, d, 0, far(f)),
            I::Call(f) => {
                let deep = self.traps.is_some_and(|first| f >= first);
                let (d, b) = self.deeper(steps[f], deep);
                self.call(Class::Call, 0, d, b, steps[f]);
                calls.push((self.lines.len() - 1, f));
            }
            I::CallR(v, step, deep) => {
                let v = self.reg(v, spare);
                let (d, b) = self.deeper(step, deep);
                self.call(Class::CallR, v, d, b, 0);
            }
            I::Grow(a) => {
                let a = self.reg(a, spare);
                self.put(Class::Grow, a, 0, 0, [0; 3]);
            }
            I::Sha(a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(Class::Sha, a, 0, b, [0; 3]);
            }
            I::Blake(a, b, c) => {
                let (a, b, c) = (
                    self.reg(a, spare),
                    self.reg(b, spare + 1),
                    self.reg(c, spare + 2),
                );
                self.put(Class::Blake, a, 0, b, [c as u64, 0, 0]);
            }
            I::Bear(a, b, c) => {
                let (a, b, c) = (
                    self.reg(a, spare),
                    self.reg(b, spare + 1),
                    self.reg(c, spare + 2),
                );
                self.put(Class::Bear, a, 0, b, [c as u64, 0, 0]);
            }
            I::Rest(a, b, c) => {
                let (a, b, c) = (self.reg(a, spare), self.reg(b, spare + 1), self.reg(c, spare + 2));
                self.put(Class::Rest, a, 0, b, [c as u64, 0, 0]);
            }
            I::Claim(a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(Class::Claim, a, 0, b, [0; 3]);
            }
            I::Show(a, b) => {
                let (a, b) = (self.reg(a, spare), self.reg(b, spare + 1));
                self.put(Class::Show, a, 0, b, [0; 3]);
            }
        }
    }
}

/// Numbers the slots that are still in use, so that a frame has room for them. Returns the first that is free: four are left for constants.
/// With more than `room` of them, values share theirs.
fn pack(f: &mut Fun, room: Reg) -> Result<Reg, String> {
    let keep = f.params.max(f.results);
    let mut to = vec![NONE; f.regs as usize];
    let mut next = keep;
    let mut name = |r: &mut Reg| {
        if *r >= keep {
            let to = &mut to[*r as usize];
            if *to == NONE {
                *to = next;
                next += 1;
            }
            *r = *to;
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
    // As late as possible, unless a test wants something else
    let room = if room == BRIDGE { f.top } else { room };
    if next + 4 >= room {
        f.regs = next;
        let before = cfg!(debug_assertions).then(|| f.clone());
        next = slots::share(f, keep);
        if let Some(before) = before {
            slots::agree(&before, f, keep).expect("every value is where it is read");
        }
    }
    if next + 4 >= f.top {
        Err(format!("a function with {next} slots"))
    } else {
        Ok(next)
    }
}

/// What a module is there for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// It runs by itself, and all that it does is shown.
    Open,
    /// It runs, and another module says what is shown.
    Guest,
    /// The same, and what its calls do is up to the system.
    Run,
    /// A library that a program loads. What its calls do is up to the linker, which is a part of the system.
    Library,
    /// The system that runs programs, answers their calls, and says what is shown. It costs nothing.
    System,
    /// It closes the runs of others: it begins where a program ended, shares nothing with it but what it `take`s, and only it shows something. It costs nothing.
    Closing,
}

/// Lowers a module that runs by itself.
pub fn lower(m: &CompiledModule) -> Result<Program, String> {
    Ok(Program {
        first: unit(m, Role::Open)?,
        ..Default::default()
    })
}

/// Of `Space::Facts`: what the instructions took, exit code, lengths of the outputs, pages of memory, what calls took, and how it ended. Then what the verifier says, if the program isn't hidden: its module's hash.
const FACT: u64 = 64;
/// How many slots of the first frame [`Class::Settle`] writes.
const SETTLED: Reg = 3;

/// The hash of the program's module, as the verifier puts it among the facts; or that it is hidden.
pub fn facts(module: Option<&[u8; 32]>) -> Vec<(u64, u64)> {
    let mut all = match module {
        Some(hash) => cells(Space::Facts.base() + FACT, hash),
        None => vec![((Space::Facts.base() + FACT + 32) >> 3, 1)],
    };
    all.retain(|(_, v)| *v != 0);
    all
}

/// Lowers a module. What can't be lowered at all is an error; what can't be proved yet only matters if a run comes to it.
pub fn unit(m: &CompiledModule, role: Role) -> Result<Unit, String> {
    unit_with(m, role, BRIDGE)
}

/// The same, and the values of a function share their slots from `room` slots on. Everybody has to take the same number: this one is for tests, where small functions share too.
#[doc(hidden)]
pub fn unit_with(m: &CompiledModule, role: Role, room: u32) -> Result<Unit, String> {
    build(m, None, role, room, 1, None)
}

/// The word of a frame of a program, without its place.
pub const fn who(number: u64) -> u64 {
    PROGRAM | number << OWNER | number << MEMORY
}

/// A program beside the system: the module with this number of a run. The owner and the memory with that number have what it begins with.
pub fn beside(m: &CompiledModule, number: u64) -> Result<Unit, String> {
    build(m, None, Role::Run, BRIDGE, number, None)
}

/// What a file's head says of the module in this place, for a run that has no more of it than some of its lines and cells: all that its spaces go by.
pub fn outline(head: &open::Head, number: u64) -> Unit {
    let system = head.system;
    let (place, stack) = match system {
        Some(_) => (SYSTEM, SYSTEM_STACK),
        None => (Place { who: who(number), ..GUEST }, GUEST_STACK),
    };
    let [of_memory, own] = head.globals.map(|n| n as usize);
    Unit {
        stack,
        globals: vec![0; of_memory + own],
        of_memory,
        who: place.who,
        first_global: place.globals,
        own: system.is_some(),
        system,
        memory_pages: head.memory_pages,
        max_pages: head.max_pages,
        table_len: head.table_len,
        links: head.linked.then(Links::default),
        ..Default::default()
    }
}

/// The same for a library. Its memory is what it has in its data segments, for the linker. Its lines are the same in every place, also where they have no number for its globals ([`MODULES`]): the linker takes none
/// from there.
pub fn library(lib: &CompiledLibrary, number: u64) -> Result<Unit, String> {
    build(&lib.module, Some(lib), Role::Library, BRIDGE, number, None)
}

fn build<'m>(m: &'m CompiledModule, lib: Option<&CompiledLibrary>, role: Role, room: u32, number: u64, slices: Option<Slices<'m>>) -> Result<Unit, String> {
    let place = match role {
        Role::Open => FIRST,
        Role::Guest | Role::Run | Role::Library => Place { who: who(number), ..GUEST },
        Role::Closing => OWN,
        Role::System => SYSTEM,
    };
    let guest = matches!(role, Role::Guest | Role::Run | Role::Library);
    let ours = matches!(role, Role::Closing | Role::System);
    let start = m.header.start_func;
    if start.is_none() && lib.is_none() {
        return Err("a module without a start function".into());
    }
    // The reference refuses every call but `proc_exit` then
    let none = MemoryDef {
        initial_pages: 0,
        max_pages: 0,
    };
    // Of a library only what it brings
    let brought = lib.map(|lib| {
        let pages = lib.side.dylink.mem_size.div_ceil(65536);
        MemoryDef { initial_pages: pages, max_pages: pages }
    });
    let memory = match (brought.as_ref().or(m.memory.as_ref()), role) {
        (Some(memory), _) => memory,
        (None, Role::Run) => &none,
        _ => return Err("a module without a memory".into()),
    };
    if !m.header.segments_fit {
        return Err("a segment outside of its memory or table".into());
    }
    if ours && memory.initial_pages != memory.max_pages {
        return Err("a closing module whose memory can grow".into());
    }
    let types: Vec<u64> = tables::codes(m);
    if lib.is_some() {
        tables::only_own(m, &types)?;
    }
    let mut table_len = 0;
    let mut table = |n: u64| {
        table_len += n;
        (table_len - n, n)
    };
    let mut tables: Vec<(u64, u64)> = m.tables.iter().map(|t| table(t.initial as u64)).collect();
    // The bytes that a program copies later lie behind its tables
    let mut data = vec![None; m.data_segments.len()];
    let mut lengths = vec![];
    for op in m.funcs.iter().flat_map(|f| &f.ops) {
        if let Op::MemoryInit { seg, .. } = *op
            && data[seg as usize].is_none()
        {
            let of = &m.data_segments[seg as usize];
            let n = if of.offset.is_none() {
                of.bytes.len() as u64
            } else {
                0
            };
            let (first, _) = table(n.div_ceil(8));
            data[seg as usize] = Some((first, lengths.len() as u32));
            lengths.push(n);
        }
    }
    let lists = tables::lists(m, |n| table(n).0);
    // A program with one table that it doesn't write to can load libraries. Any other one has no proof if it does
    let first_length = linking::TABLE + 1;
    let shares = role == Role::Run && m.header.linker_table.is_some() && m.tables.len() == 1 && lists.is_empty();
    let shares = shares && first_length as usize + lengths.len() <= linking::SHARED as usize;
    if lib.is_some() && !(lists.is_empty() && lengths.is_empty()) {
        return Err("a library that writes to a table or keeps segments".into());
    }
    let linked = (shares || lib.is_some() && !m.tables.is_empty()).then_some(0);
    if linked.is_some() {
        tables[0].0 = LINKED;
        table_len = 0;
        // The bytes of its segments come first now
        let before = m.tables[0].initial as u64;
        data.iter_mut().flatten().for_each(|(first, _)| *first -= before);
        table_len += lengths.iter().map(|n: &u64| n.div_ceil(8)).sum::<u64>();
    }
    let mut own = vec![];
    if lib.is_none() {
        for g in &m.globals {
            own.push(constant(&g.init, &own)?);
        }
    }
    let uppers = vector::upper_globals(m);
    let (places, own_first) = match (lib, shares) {
        (Some(_), _) => (linking::of_library(m, uppers.len())?, vec![]),
        (_, true) => linking::of_program(m, &own, &uppers),
        _ => {
            let all: Vec<u64> = own.iter().chain(&uppers).copied().collect();
            let first = place.globals + FIRST_GLOBAL + LENGTHS + lengths.len() as u32;
            ((0..all.len() as u32).map(|g| place.own(first + g)).collect(), all)
        }
    };
    // How it begins, how it ends, then the ends of a program that don't exit, imports, and functions
    let ends = if guest { 3 } else { 0 };
    let landing = (role == Role::System) as usize;
    let before = 2 + ends + landing;
    let mut l = Lower {
        m,
        place,
        imports: before,
        funcs: before + m.imports.len(),
        tables,
        table_steps: vec![],
        types,
        table_deep: vec![],
        lists,
        data,
        lengths: if shares { first_length } else { LENGTHS },
        globals: places,
        linked,
        library: lib.is_some(),
        slices,
    };
    let of_system = |f: &u32| (*f as usize) < m.imports.len();
    l.table_deep = (0..m.tables.len() as u32)
        .map(|t| !l.functions_of(t).iter().any(of_system) || lib.is_some())
        .collect();
    l.table_steps = (0..m.tables.len() as u32)
        .map(|t| l.table_step(t))
        .collect();
    let mut entry = Fun::new(0, 0, 0, place);
    if role == Role::Closing {
        // Its parameters are what `Class::Settle` leaves: the time, the line and the frame
        entry = Fun::new(SETTLED, SETTLED, 0, place);
        let of_guest = |g: u32| Far::Global(GUEST_GLOBALS + g);
        let pages = GLOBALS + (ALONE & MEMORY_MASK) + GUEST_PAGES as u64;
        for (i, g) in [
            None,
            Some(of_guest(CODE)),
            Some(of_guest(WRITTEN)),
            Some(of_guest(WRITTEN + 1)),
            Some(Far::Cell(pages)),
            Some(of_guest(CALLS)),
            Some(of_guest(ENDED)),
        ]
        .into_iter()
        .enumerate()
        {
            let v = match g {
                None => entry.shift(Sh::ShrU, true, R(0), K(FUEL_BIT as u64)),
                Some(g) => {
                    let v = entry.reg();
                    entry.i(I::Get(v, g));
                    R(v)
                }
            };
            entry.store(K(Space::Facts.base()), 8 * i as u64, v, 8);
        }
    }
    entry.i(I::Call(start.map_or(1, |start| l.callee(start))));
    entry.i(I::Call(1 + landing));
    entry.end(End::Never("the end".into()));
    let end = match role {
        Role::Open => exit(place),
        _ => {
            let mut f = Fun::new(0, 0, 0, place);
            if guest {
                f.set_global(ENDED, K(0));
                f.end(End::Settle);
            } else {
                f.end(End::Never("a run that wasn't closed".into()));
            }
            f
        }
    };
    let mut all: Vec<Fun> = vec![entry, end];
    if role == Role::System {
        all.insert(0, self::landing(place));
    }
    for how in Ended::ALL.into_iter().take(ends) {
        let mut f = Fun::new(0, 0, 0, place);
        f.set_global(ENDED, K(how as u64));
        f.end(End::Settle);
        all.push(f);
    }
    let mut linkers = BTreeMap::new();
    for (n, i) in m.imports.iter().enumerate() {
        let of_linker = linking::of_linker(&i.module, &i.name);
        if lib.is_some() || shares && of_linker.is_some() {
            // Not a function like others, but for its frame
            let types = &m.types[m.func_type_indices[n] as usize];
            if of_linker.is_some_and(|(_, params)| types.params.len() != params as usize) {
                return Err("a function of the linker with another type".into());
            }
            linkers.insert(all.len(), of_linker);
            all.push(Fun::new(0, 0, FRAME, place));
            continue;
        }
        all.push(match (role, i.module.as_str()) {
            (Role::Run, _) => {
                let params = m.types[m.func_type_indices[n] as usize].params.len();
                call(n as u64, params as Reg, place)
            }
            (Role::System, "chronolog_proc") if system_import(&i.name, place).is_some() => {
                system_import(&i.name, place).unwrap()
            }
            (Role::Open | Role::Guest, "wasi_snapshot_preview1") => import(&i.name, 1, place),
            (Role::Open | Role::Guest, "wasi_ext") => ext_import(&i.name, place),
            (Role::Closing | Role::System, "chronolog_proc") => closing_import(&i.name, place),
            _ => {
                let mut f = Fun::new(0, 0, FRAME, place);
                f.end(End::Never(format!("the call {}.{}", i.module, i.name)));
                f
            }
        });
    }
    for (n, f) in (0..).zip(&m.funcs) {
        all.push(l.function(n, f)?);
    }
    let first = start.filter(|_| l.slices.is_some());
    if let Some(start) = first {
        all.push(l.between_slices(start)?);
    }
    // A thread begins in the frame that the program began in, among the slots of an owner of its own. When its function comes back, it ends as the program would
    let starts = |e: &&ExportDef| {
        let of = (e.index as usize >= m.imports.len()).then(|| &m.types[m.func_type_indices[e.index as usize] as usize]);
        e.function && e.name == THREAD_START && of.is_some_and(|of| of.params == [ValType::I32; 2] && of.results.is_empty())
    };
    let thread = m.exports.iter().filter(|_| role == Role::Run).find(starts).map(|e| {
        let mut f = Fun::new(0, 0, 0, place);
        for (i, from) in [Border::First, Border::Second].into_iter().enumerate() {
            let v = f.reg();
            f.i(I::Get(v, Far::Cell(from.cell())));
            f.i(I::Put(R(v), Far::Frame(l.step(e.index), i as Reg, true)));
        }
        f.i(I::Call(l.callee(e.index)));
        f.i(I::Call(1));
        f.end(End::Never("the end".into()));
        all.push(f);
        all.len() - 1
    });

    let steps: Vec<u64> = all.iter().map(|f| f.step).collect();
    let mut out = Out {
        traps: guest.then_some(l.funcs),
        room,
        ..Default::default()
    };
    let (mut entries, mut calls) = (vec![], vec![]);
    for (n, f) in all.iter_mut().enumerate() {
        match linkers.get(&n) {
            // A function of another module isn't among its lines, and nobody asks for it there
            Some(None) => entries.push(NOWHERE),
            Some(Some((which, params))) => {
                let at = out.linker(*which, *params);
                entries.push(at)
            }
            None => out.function(f, &mut entries, &mut calls, &steps)?,
        }
    }
    for (line, f) in calls {
        out.lines[line].next = entries[f];
    }
    assert_eq!(entries[0], 0, "a program begins at its first line");
    if ends > 0 {
        let lines = Ended::ALL.map(Ended::line);
        assert_eq!(entries[2..5], lines, "rows of the machine lead there");
    }

    let pages = memory.initial_pages;
    let most = memory.max_pages.max(pages);
    // The system's accesses may reach what lies beyond its own memory, which is the program's
    let seen = if role == Role::System { 1 << 16 } else { pages };
    let mut globals = vec![seen as u64, most.max(seen) as u64];
    if shares {
        globals.push(m.tables[0].initial as u64);
    }
    globals.extend(lengths);
    if shares {
        globals.resize(linking::SHARED as usize, 0);
    }
    if lib.is_some() {
        // Of a memory that only the linker reads: how much there is
        globals.truncate(2);
    }
    let of_memory = globals.len();
    globals.extend(own_first);
    // What a module begins with belongs to its number, the memory and the tables
    let of_number = (place.who & MEMORY_MASK) >> (MEMORY - WINDOW - 1);
    let (memory_at, table_at) = (place.memory + of_number, place.table + of_number);
    let mut image: BTreeMap<u64, u64> = Default::default();
    let mut put = |at: u64, byte: u8| {
        let cell = image.entry(at >> 3).or_default();
        let shift = (at & 7) * 8;
        *cell = *cell & !(0xff << shift) | (byte as u64) << shift;
    };
    // From where to where its memory may have something else than zeros at first
    let mut data_at = (u64::MAX, 0);
    for (d, place_of) in m.data_segments.iter().zip(&l.data) {
        let Some(at) = &d.offset else {
            if let Some((first, _)) = place_of {
                let at = table_at + 8 * first;
                let bytes = d.bytes.iter().enumerate();
                bytes.for_each(|(i, byte)| put(at + i as u64, *byte));
            }
            continue;
        };
        // The linker knows where a library's go
        let at = if lib.is_some() { continue } else { constant(at, &own)? };
        let end = at + d.bytes.len() as u64;
        if end > pages as u64 * 65536 {
            return Err("data outside of the memory".into());
        }
        if end > at {
            data_at = (data_at.0.min(at), data_at.1.max(end));
        }
        d.bytes
            .iter()
            .enumerate()
            .for_each(|(i, byte)| put(memory_at + at + i as u64, *byte));
    }
    for d in lib.iter().flat_map(|lib| &lib.side.data) {
        let bytes = d.bytes.iter().enumerate();
        bytes.for_each(|(i, byte)| put(memory_at + d.offset as u64 + i as u64, *byte));
    }
    let mut bridges = BTreeMap::new();
    // What a table has for a function
    let mut entry_of = |out: &mut Out, far: u64, f: u32| {
        let type_of = m.func_type_indices[f as usize] as usize;
        let kind = l.types[type_of];
        let (entry, step) = (entries[l.callee(f)], l.step(f));
        let entry = if step == far {
            entry
        } else {
            let of = &m.types[type_of];
            *bridges.entry((entry, step)).or_insert_with(|| {
                let (at, back) = out.bridge(entry, step, of);
                if l.slices.is_some() {
                    out.bridge_between_slices(f - m.imports.len() as u32, step, back);
                }
                at
            })
        };
        if far >> 24 != 0 {
            return Err("a function with too large a frame".to_string());
        }
        // Whoever puts it anywhere adds the module's number
        Ok([kind, entry as u64 | far << ENTRY_MODULE])
    };
    let mut put_cell = |cell: u64, v: u64| {
        let at = table_at + 8 * cell;
        let bytes = v.to_le_bytes().into_iter().enumerate();
        bytes.for_each(|(k, b)| put(at + k as u64, b));
    };
    let number = (place.who & OWNER_MASK) >> OWNER << ENTRY_MODULE;
    let put_entry = |put: &mut dyn FnMut(u64, u64), at: u64, [kind, whither]: [u64; 2]| {
        put(at, kind);
        put(at + WHERE_CELLS, if kind == 0 { 0 } else { whither | number });
    };
    for e in m.elements.iter().filter(|_| lib.is_none()) {
        let (Some(t), Some(at)) = (e.table_idx, &e.offset) else {
            continue;
        };
        let at = constant(at, &own)?;
        let (first, len) = l.tables[t as usize];
        if at + e.items.len() as u64 > len {
            return Err("elements outside of the table".into());
        }
        for (i, f) in e.items.iter().enumerate() {
            let i = at + i as u64;
            // Null takes back what an earlier segment put there
            let entry = f.map_or(Ok([0; 2]), |f| entry_of(&mut out, l.table_steps[t as usize], f))?;
            put_entry(&mut put_cell, first + i, entry);
            if let Some(lists) = l.lists.get(t as usize) {
                put_cell(lists.names + i, f.map_or(0, |f| f as u64 + 1));
            }
        }
    }
    for (t, lists) in l.lists.iter().enumerate() {
        let Some(first) = lists.entries else { continue };
        for f in l.functions_of(t as u32) {
            put_entry(&mut put_cell, first + f as u64 + 1, entry_of(&mut out, l.table_steps[t], f)?);
        }
    }
    let links = if linked.is_some() || lib.is_some() {
        let exports = linking::exports(m, &l.types, lib.is_none().then_some(&own[..]), |f| Ok(entry_of(&mut out, FRAME, f)?[1]))?;
        let exceptions = match lib {
            Some(_) => m.imported_globals.iter().any(|(_, name)| name == dylink::WASM_EXCEPTION_GLOBAL),
            None => m.exports.iter().any(|e| !e.function && e.name == dylink::WASM_EXCEPTION_GLOBAL),
        };
        let mut links = Links { exports, deep: l.table_deep.iter().all(|deep| *deep), exceptions, setup: 0, save_globals: 0, load_globals: 0, globals_bytes: 0, wanted: vec![] };
        if let Some(lib) = lib {
            let wanted = linking::wanted(lib, &l.types, &l.globals);
            let mut setup = linking::setup(lib, place, &l.globals, &uppers, &wanted, |f| entry_of(&mut out, FRAME, f))?;
            links.setup = out.here();
            out.function(&mut setup, &mut vec![], &mut vec![], &[])?;
            let (changing, globals_bytes) = linking::library_changing(&lib.module)?;
            links.globals_bytes = globals_bytes;
            if globals_bytes > 0 {
                let mut save = linking::library_globals_fn(&lib.module, place, &l.globals, &changing, true);
                links.save_globals = out.here();
                out.function(&mut save, &mut vec![], &mut vec![], &[])?;
                let mut load = linking::library_globals_fn(&lib.module, place, &l.globals, &changing, false);
                links.load_globals = out.here();
                out.function(&mut load, &mut vec![], &mut vec![], &[])?;
            }
            links.wanted = wanted.into_iter().map(|(want, _)| want).collect();
        }
        Some(links)
    } else {
        None
    };
    let mut image: Vec<_> = image.into_iter().filter(|(_, v)| *v != 0).collect();
    if let Some(start) = first {
        image.extend(l.table_of_sites(start, &out.marks, data_at)?);
    }
    // Every number of a line has one meaning
    let lines = NOWHERE as usize - out.missing.len();
    // Between a module's own and those of a program lies one that nobody has: spaces that touch would have room for two links in the chain of cells
    let most_globals = if guest { GUEST_ROOM } else { GUEST_GLOBALS - 1 } as usize;
    if out.here() as usize >= lines || globals.len() + FIRST_GLOBAL as usize > most_globals {
        return Err(format!(
            "a program with too many lines or globals: {} and {}",
            out.here(),
            globals.len()
        ));
    }
    if ours {
        out.lines.iter_mut().for_each(|i| i.fuel = 0);
    }
    // The deepest frame of the rules.
    let stack = match role {
        Role::Open => (0, FRAMES * FRAME),
        Role::Guest | Role::Run | Role::Library => GUEST_STACK,
        Role::Closing => (0, OWN_FRAMES * FRAME),
        // The first frame is that of its first line, wherever it stands itself
        Role::System => SYSTEM_STACK,
    };
    Ok(Unit {
        lines: out.lines,
        stack,
        globals,
        of_memory,
        who: place.who,
        first_global: place.globals,
        own: ours,
        system: (role == Role::System).then(|| entries[1]),
        memory_pages: pages,
        max_pages: most,
        table_len,
        links,
        thread: thread.map(|n| entries[n]),
        image,
        missing: out.missing,
    })
}

impl Fun {
    /// A place where the program makes way for others if its turn is over: the system decides that, and then the program goes on right here.
    fn ask(&mut self) {
        let (stop, on) = (self.block(), self.block());
        self.end(End::Due(stop, on));
        self.at = stop;
        self.set_global(ENDED, K(ASKED));
        self.i(I::Settle);
        self.end(End::Jump(on));
        self.at = on;
    }
}

/// The system's first line: a program comes here. It keeps where that goes on, and goes back to where the system went to the program.
fn landing(place: Place) -> Fun {
    let mut f = Fun::new(SETTLED, SETTLED, 0, place);
    for (r, to) in [Border::Time, Border::Line, Border::Frame]
        .into_iter()
        .enumerate()
    {
        f.i(I::Put(R(r as Reg), Far::Cell(to.cell())));
    }
    let why = f.global(GUEST_GLOBALS + ENDED);
    f.i(I::Put(why, Far::Cell(Border::Why.cell())));
    let [line, frame] = [Border::SystemLine, Border::SystemFrame].map(|from| {
        let d = f.reg();
        f.i(I::Get(d, Far::Cell(from.cell())));
        R(d)
    });
    f.end(End::Go(line, frame));
    f
}

/// A program's import: its arguments go to the system, and the answer comes back.
fn call(n: u64, params: Reg, place: Place) -> Fun {
    let mut f = Fun::new(params.max(1), params.max(1), FRAME, place);
    f.results = 1;
    assert!(params as usize <= MOST_ARGUMENTS);
    for r in 0..params {
        let to = Border::Arguments.cell() + r as u64;
        f.i(I::Put(R(r), Far::Cell(to)));
    }
    f.set_global(ENDED, K(CALL + n));
    f.i(I::Settle);
    f.i(I::Get(0, Far::Cell(Border::Answer.cell())));
    f.end(End::Return);
    f
}

/// What only the system that runs programs can ask for.
fn system_import(name: &str, place: Place) -> Option<Fun> {
    let own = |f: &mut Fun, space: V, at: V| {
        // The system's own memory is no space of its own
        let (theirs, own) = (f.shift(Sh::Shl, true, space, K(56)), f.reg());
        f.i(I::Alu(
            Alu::Xor,
            true,
            own,
            space,
            K(Space::OwnMemory as u64),
        ));
        let d = f.reg();
        f.i(I::Select(d, theirs, K(place.memory), R(own)));
        f.alu(Alu::Add, true, at, R(d))
    };
    let mut f;
    match name {
        // enter(): goes to the program, at the line and in the frame that the border has. It comes back when the program does
        "last_out_len" => {
            f = Fun::new(0, 1, FRAME, place);
            let (back, frame) = (f.reg(), f.reg());
            f.i(I::Get(back, Far::Frame(0, RETURN, false)));
            f.i(I::Frame(frame, u64::MAX));
            let caller = f.alu(Alu::Sub, true, R(frame), K(FRAME));
            f.i(I::Put(R(back), Far::Cell(Border::SystemLine.cell())));
            f.i(I::Put(caller, Far::Cell(Border::SystemFrame.cell())));
            let [line, frame] = [Border::Line, Border::Frame].map(|from| {
                let d = f.reg();
                f.i(I::Get(d, Far::Cell(from.cell())));
                R(d)
            });
            // Nobody reads it, but every call gives something back
            f.mov(0, K(0));
            f.end(End::Go(line, frame));
        }
        // give(space, to, from, n): puts whole words there, from its own memory
        "sql_exec" => {
            f = Fun::new(4, 4, FRAME, place);
            let space = f.shift(Sh::Shl, true, R(0), K(56));
            f.i(I::Alu(Alu::Add, true, 1, R(1), space));
            f.copy_up(1, 0, 2, place.memory, 3);
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // room(most, _, _, _): how many pages the program's memory has, after it is said how many it may have
        "source_push" => {
            f = Fun::new(4, 4, FRAME, place);
            f.i(I::Put(R(0), GUEST.of_memory(MOST)));
            f.i(I::Get(0, GUEST.of_memory(PAGES)));
            f.end(End::Return);
        }
        // pay(fuel, _, _): so much more is in the time
        "sha1" => {
            f = Fun::new(3, 3, FRAME, place);
            f.i(I::Pay(R(0)));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // see(number, _, _, _): from now on the upper half of its addresses is the memory with this number. It is part of the word of every frame, and whoever goes back from here takes it along
        "topic_write" => {
            f = Fun::new(4, 4, FRAME, place);
            let (back, frame) = (f.reg(), f.reg());
            f.i(I::Get(back, Far::Frame(0, RETURN, false)));
            f.i(I::Frame(frame, !MEMORY_MASK));
            let caller = f.alu(Alu::Sub, true, R(frame), K(FRAME));
            let number = f.shift(Sh::Shl, true, R(0), K(MEMORY as u64));
            let caller = f.alu(Alu::Xor, true, caller, number);
            f.mov(0, K(0));
            f.end(End::Go(R(back), caller));
        }
        // bear(from, to, at, _): the owner and the memory `to` begin as `from` was at this time, or as it is now
        "spawn" => {
            f = Fun::new(4, 4, FRAME, place);
            let (now, at) = (f.reg(), f.reg());
            f.i(I::Time(now));
            f.i(I::Select(at, R(2), R(now), R(2)));
            for (first, bit) in REGIONS {
                let [from, to] = [0, 1].map(|r| {
                    let number = f.shift(Sh::Shl, true, R(r), K(bit as u64));
                    f.alu(Alu::Xor, true, number, K(first))
                });
                f.i(I::Bear(from, to, R(at)));
            }
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // rest(memory, from, to, added, _): nobody opens the pages of 4 KiB from this one to that one, exclusive, of the memory with this number
        "zk_verify" => {
            f = Fun::new(5, 5, FRAME, place);
            let number = f.shift(Sh::Shl, true, R(0), K((WINDOW + 1 - 3) as u64));
            let memory = f.alu(Alu::Xor, true, number, K(memory_of(0)));
            let [from, to] = [1, 2].map(|r| {
                let cells = f.shift(Sh::Shl, true, R(r), K(9));
                f.alu(Alu::Add, true, cells, memory)
            });
            let last = f.alu(Alu::Sub, true, to, K(1));
            f.i(I::Rest(from, last, R(3)));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // claim(kind, at, _, _): there is another proof, which shows these 64 bytes. Nobody checks that here
        "deflate_raw" => {
            f = Fun::new(4, 4, FRAME, place);
            let words = f.alu(Alu::Add, true, R(1), K(place.memory));
            f.i(I::Claim(R(0), words));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // share(index, at, length, _): this entry of the table that the program shares with its libraries has these two words now, and the table is so long
        "inflate_raw" => {
            f = Fun::new(4, 4, FRAME, place);
            let words = f.alu(Alu::Add, true, R(1), K(place.memory));
            let to = f.shift(Sh::Shl, true, R(0), K(3));
            for (i, half) in [0, WHERE_CELLS].into_iter().enumerate() {
                let word = f.load(words, 8 * i as u64, 8);
                f.store(to, GUEST.table + 8 * (LINKED + half), word, 8);
            }
            f.i(I::Put(R(2), GUEST.of_memory(linking::TABLE)));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // shared(index, to, _, _, _): the first word of an entry there, which says the type
        "user_lookup" => {
            f = Fun::new(5, 5, FRAME, place);
            let from = f.shift(Sh::Shl, true, R(0), K(3));
            let word = f.load(from, GUEST.table + 8 * LINKED, 8);
            f.store(R(1), place.memory, word, 8);
            f.mov(0, K(0));
            f.end(End::Return);
        }
        "sha256" => {
            f = Fun::new(4, 4, FRAME, place);
            let state = f.alu(Alu::Add, true, R(0), K(place.memory));
            let block = own(&mut f, R(1), R(2));
            f.i(I::Sha(state, block));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        _ => return None,
    }
    f.results = 1;
    Some(f)
}

/// What a module that closes runs can ask for, under names that the compiler knows.
fn closing_import(name: &str, place: Place) -> Fun {
    let params = if name == "cas_put" { 5 } else { 4 };
    let mut f = Fun::new(params, params, FRAME, place);
    f.results = 1;
    match name {
        // take(space, from, to, n): reads what the run left, or was given
        "cas_get" => {
            let space = f.shift(Sh::Shl, true, R(0), K(56));
            f.i(I::Alu(Alu::Add, true, 1, R(1), space));
            let out = f.never("more than there is room for");
            f.bounds(R(2), R(3), out);
            f.copy_up(2, place.memory, 1, 0, 3);
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // sha256(state, space, at): one block, as `Class::Sha` has it: whoever calls it sees to it that the state lies at a multiple of 32, and the block at one of 64
        "sha256" => {
            let state = f.alu(Alu::Add, true, R(0), K(place.memory));
            let space = f.shift(Sh::Shl, true, R(1), K(56));
            let block = f.alu(Alu::Add, true, R(2), space);
            f.i(I::Sha(state, block));
            f.mov(0, K(0));
            f.end(End::Return);
        }
        // blake3(state, space, at, number, n | first << 16 | last << 24): n whole blocks of one chunk, at least one, with these flags for the first and the last, and state and blocks as above
        "cas_put" => {
            const FLAGS: u64 = 0xff << 48;
            let state = f.alu(Alu::Add, true, R(0), K(place.memory));
            let space = f.shift(Sh::Shl, true, R(1), K(56));
            let (at, with) = (f.reg(), f.reg());
            f.i(I::Alu(Alu::Add, true, at, R(2), space));
            let plain = f.alu(Alu::Or, true, R(3), K(64 << 32));
            let first = f.shift(Sh::Shl, true, R(4), K(32));
            let first = f.alu(Alu::And, true, first, K(FLAGS));
            f.i(I::Alu(Alu::Or, true, with, plain, first));
            let last = f.shift(Sh::Shl, true, R(4), K(24));
            let last = f.alu(Alu::And, true, last, K(FLAGS));
            let left = f.reg();
            f.i(I::Alu(Alu::And, true, left, R(4), K(0xffff)));
            let (look, next, end) = (f.block(), f.block(), f.block());
            f.end(End::Jump(look));
            f.at = look;
            f.end(End::Br(Cc::Eq, true, R(left), K(1), end, next));
            f.at = next;
            f.i(I::Blake(state, R(at), R(with)));
            f.mov(with, plain);
            f.i(I::Alu(Alu::Add, true, at, R(at), K(64)));
            f.i(I::Alu(Alu::Sub, true, left, R(left), K(1)));
            f.end(End::Jump(look));
            f.at = end;
            let with = f.alu(Alu::Or, true, R(with), last);
            f.i(I::Blake(state, R(at), with));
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
pub fn shown(said: &[u8]) -> Shown {
    let mut values = vec![(SHOWN_LENGTH[0], said.len() as u64)];
    for (i, c) in said.chunks(8).enumerate() {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        values.push((SHOWN_OUTPUT[0] + i as u64, u64::from_le_bytes(w)));
    }
    Shown { values, listed: None }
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
    [
        cells(Space::Args.base(), &given),
        cells(Space::Stdin.base(), &whole),
    ]
    .concat()
}

/// Bytes from a multiple of 8 on, as cells.
fn cells(at: u64, bytes: &[u8]) -> Vec<(u64, u64)> {
    let word = |c: &[u8]| {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        u64::from_le_bytes(w)
    };
    bytes
        .chunks(8)
        .enumerate()
        .map(|(i, c)| ((at >> 3) + i as u64, word(c)))
        .collect()
}

/// What the module that closes the run is given besides.
pub fn request(bytes: &[u8]) -> Vec<(u64, u64)> {
    let mut whole = (bytes.len() as u64).to_le_bytes().to_vec();
    whole.extend_from_slice(bytes);
    cells(Space::Request.base(), &whole)
}

/// What a run wrote to standard output (0) or to the error output (1).
pub fn output(shown: &Shown, which: usize) -> Vec<u8> {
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
    out.truncate(usize::try_from(n).expect("what is shown fits into memory"));
    out
}
