//! The machine: its instructions, one chip for each class of them, and the executor that runs a program and writes down the rows.
//!
//! A function's stack slots are registers. Everything that keeps a value (slots, globals, linear memory, input and output) is one memory of 64-bit cells, and every access takes a cell's last value and
//! time from the bus and puts the new ones there. A row says where the next instruction is, so there are no jumps, and an instruction's fuel is counted once per program line and not once per step.

use rand::CryptoRng;

use crate::{
    bus::Boundary,
    chip::{Chip, Columns, Lin},
};

/// What a tuple is about.
mod tag {
    pub const STATE: u64 = 1; // pc, frame, time
    pub const ROM: u64 = 2; // line, class, fields, three constants, how often it was read
    pub const MEM: u64 = 3; // cell, value, time
    pub const CHAIN: u64 = 4; // cell, whether it is one or only the end
    pub const IMAGE: u64 = 5; // cell, first value
    pub const COST: u64 = 6; // line, fuel
    pub const FUEL: u64 = 7; // line, fuel of all lines before
    pub const SHOWN: u64 = 8; // key, value
    pub const END: u64 = 9;
    pub const GROWN: u64 = 10; // page, since when
    pub const BORN: u64 = 11; // page, since when, how often it was looked up
    pub const GROWN_CHAIN: u64 = 12; // cell, of memory that wasn't there at first
    pub const BLIND: u64 = 13; // random numbers, from one shard to the next
}

pub const FRAME: u64 = 4096;
/// The slot of a frame that has the return address.
pub const RETURN: u32 = 4095;
const SLOTS: u64 = 1 << 60;
const GLOBALS: u64 = 2 << 60;
/// Where nothing is: no proof goes on from there.
pub const NOWHERE: u32 = 0xff_ffff;
/// Between one instruction and the next. A row has as many accesses at most.
const TICK: u64 = 16;

/// Spaces that are addressed by bytes, from `n << 56` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u64)]
pub enum Space {
    Memory = 1,
    Stdout = 2,
    Stderr = 3,
    /// What the prover brings along: these three, and only these, begin with values that the program doesn't have.
    Stdin = 4,
    Args = 5,
    Request = 6,
    Table = 8,
    /// Of the module that closes a run: its memory, its table, and what it is told of the run.
    OwnMemory = 9,
    OwnTable = 10,
    Facts = 11,
}
impl Space {
    pub const fn base(self) -> u64 {
        (self as u64) << 56
    }
    const fn first_cell(self) -> u64 {
        (self as u64) << 53
    }
}

macro_rules! classes {
    ($($name:ident),*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Class { $($name),* }
        impl Class { pub const ALL: &[Class] = &[$(Class::$name),*]; }
    };
}
classes!(
    AluI, AluR, BrI, BrR, SetI, SetR, ShiftI, ShiftR, Mul, Div, Mov, Li, Select, Load, Store, Put,
    Get, Call, CallR, Ret, Show, Grow, Sha, Settle, Halt
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    pub class: Class,
    pub a: u32,
    pub d: u32,
    pub b: u32,
    pub next: u32,
    pub c: [u64; 3],
    pub fuel: u64,
}

impl Inst {
    fn fields(&self) -> u64 {
        self.a as u64 | (self.d as u64) << 12 | (self.b as u64) << 24 | (self.next as u64) << 36
    }
    fn tuple(&self, line: usize, reads: u64) -> Vec<u64> {
        vec![
            line as u64,
            self.class as u64,
            self.fields(),
            self.c[0],
            self.c[1],
            self.c[2],
            reads,
        ]
    }
}

/// How `Alu` puts its result together: bits 31, 63 and below are for the low and the high half.
pub mod alu {
    const fn at(bit: u32, low: bool, high: bool) -> u64 {
        ((low as u64) << (31 - bit)) | ((high as u64) << (63 - bit))
    }
    /// `x` takes `a ^ b ^ carries`, `c` the carries or `a & b`; `k`: there are carries; `n`: `!b` and one more.
    pub const fn flags(wide: bool, x: bool, c: bool, k: bool, n: bool) -> u64 {
        at(0, x, x && wide) | at(1, c, c && wide) | at(2, k, k) | at(3, n, n)
    }
}
/// Flags of comparisons: `ORDER` compares `a >= b` and else `a != b`, `NOT` turns the answer around. The bit that a signed comparison flips comes in as it is.
pub const ORDER: u64 = 1;
pub const NOT: u64 = 2;
/// Flags of `ShiftI`, beside the amount: the low half is doubled first.
pub const DOUBLE: u64 = 64;
/// Flags of `ShiftR`.
pub const LEFT: u64 = 1;
pub const ROTATE: u64 = 2;
pub const SIGNED: u64 = 4;
pub const HALF: u64 = 8;

struct Cpu {
    c: Chip,
    on: Lin,
    pc: Lin,
    frame: Lin,
    time: Lin,
    fields: Lin,
    k: [Lin; 3],
    accesses: u64,
}

impl Cpu {
    /// The inputs that every row has: on, pc, frame, time, fields, reads, and as many constants as its class uses.
    fn new(class: Class, name: &'static str, constants: usize) -> Self {
        let mut c = Chip::new(name);
        let [on, pc, frame, time, fields, reads] = std::array::from_fn(|_| c.input());
        let k: [Lin; 3] = std::array::from_fn(|i| {
            if i < constants {
                c.input()
            } else {
                Lin::default()
            }
        });
        c.assert_zero(&on.shr(1));
        let more = c.add_carries(&reads, &Lin::default(), &on).0;
        for (push, reads) in [(false, reads), (true, more)] {
            c.flush(
                push,
                tag::ROM,
                &on,
                vec![
                    pc.clone(),
                    Lin::constant(class as u64),
                    fields.clone(),
                    k[0].clone(),
                    k[1].clone(),
                    k[2].clone(),
                    reads,
                ],
            );
        }
        Self {
            c,
            on,
            pc,
            frame,
            time,
            fields,
            k,
            accesses: 0,
        }
    }
    fn slot(&self, field: usize) -> Lin {
        &(&self.frame ^ &self.fields.bits(12 * field, 12)) ^ SLOTS
    }
    fn next(&self) -> Lin {
        self.fields.bits(36, 24)
    }
    fn access(&mut self, cell: Lin, old: &Lin, new: &Lin) {
        // Times are multiples of `TICK`, so the accesses of a row have times of their own
        let k = self.accesses;
        assert!(k < TICK);
        self.accesses += 1;
        let (now, was) = (&self.time ^ k, self.c.input_or(k));
        let later = self
            .c
            .add_carries(&now, &(&was ^ u64::MAX), &Lin::default())
            .1;
        self.c.assert_eq(&later.shr(63), &self.on);
        let on = self.on.clone();
        self.c
            .flush(false, tag::MEM, &on, vec![cell.clone(), old.clone(), was]);
        self.c
            .flush(true, tag::MEM, &on, vec![cell, new.clone(), now]);
    }
    /// Inputs: value, time before.
    fn read(&mut self, cell: Lin) -> Lin {
        let v = self.c.input();
        self.access(cell, &v, &v);
        v
    }
    /// Inputs: value before, time before.
    fn write(&mut self, cell: Lin, new: &Lin) {
        let old = self.c.input();
        self.access(cell, &old, new);
    }
    fn go(mut self, next: Lin, frame: Lin) -> Chip {
        let later = self.c.add(&self.time, &self.on.shl(TICK.ilog2() as usize));
        self.c.flush(
            false,
            tag::STATE,
            &self.on,
            vec![self.pc, self.frame, self.time],
        );
        self.c
            .flush(true, tag::STATE, &self.on, vec![next, frame, later]);
        self.c
    }
    fn on(self) -> Chip {
        let (next, frame) = (self.next(), self.frame.clone());
        self.go(next, frame)
    }
    fn a(&mut self) -> Lin {
        self.read(self.slot(0))
    }
    fn b(&mut self) -> Lin {
        self.read(self.slot(2))
    }
    fn d(mut self, v: &Lin) -> Chip {
        self.write(self.slot(1), v);
        self.on()
    }
}

/// `x`, moved by `step << i` for every bit `i` of `by` that is set.
fn barrel(
    c: &mut Chip,
    mut x: Lin,
    bits: usize,
    on: impl Fn(usize) -> Lin,
    by: impl Fn(&Lin, usize) -> Lin,
) -> Lin {
    for i in 0..bits {
        let change = &x ^ &by(&x, i);
        x = &x ^ &c.and(&on(i), &change);
    }
    x
}

fn chip(class: Class) -> Chip {
    use Class::*;
    let zero = Lin::default();
    let ones = Lin::constant(u64::MAX);
    match class {
        AluI | AluR => {
            let imm = class == AluI;
            let mut m = Cpu::new(class, if imm { "alu imm" } else { "alu" }, 1 + imm as usize);
            let a = m.a();
            let b = if imm { m.k[1].clone() } else { m.b() };
            let part = |i: usize| m.k[0].shl32(i).sra32(31);
            let (x, c, k, n) = (part(0), part(1), part(2), part(3));
            let b = &b ^ &n;
            let (carries, into) = m.c.add_or_and(&a, &b, &m.k[0].bits(60, 1), &k);
            let sum = m.c.and(&x, &(&(&a ^ &b) ^ &into));
            let both = m.c.and(&c, &carries);
            m.d(&(&sum ^ &both))
        }
        BrI | BrR | SetI | SetR => {
            let (imm, set) = (matches!(class, BrI | SetI), matches!(class, SetI | SetR));
            let name =
                ["branch", "branch imm", "compare", "compare imm"][set as usize * 2 + imm as usize];
            // Constants: flags, where else to go or the constant, the constant
            let mut m = Cpu::new(class, name, 1 + !set as usize + imm as usize);
            let a = m.a();
            let b = if imm {
                m.k[1 + !set as usize].clone()
            } else {
                m.b()
            };
            let flip = m.k[0].shr(2).shl(2);
            let less = &(&b ^ &flip) ^ u64::MAX;
            let order = m.c.add_carries(&(&a ^ &flip), &less, &Lin::constant(1)).1;
            let differs = m.c.add_carries(&(&a ^ &b), &ones, &zero).1;
            let which = m.c.and(&m.k[0].mask(0), &(&order ^ &differs));
            let which = &which ^ &differs;
            if set {
                // A row that says nothing has 0 >= 0, and 0 there
                let flag = &which.shr(63) ^ &m.k[0].bits(1, 1);
                m.d(&flag)
            } else {
                let yes = &which.top() ^ &m.k[0].mask(1);
                let change = m.c.and(&yes, &m.k[1]);
                let (next, frame) = (&m.next() ^ &change, m.frame.clone());
                m.go(next, frame)
            }
        }
        ShiftI => {
            // Constants: amount and flag, what stays, what the sign fills
            let mut m = Cpu::new(class, "shift imm", 3);
            let a = m.a();
            let double = m.c.and(&m.k[0].mask(6), &a.shl(32));
            let a = &a ^ &double;
            let sign = a.top();
            let k = m.k.clone();
            let x = barrel(&mut m.c, a, 6, |i| k[0].mask(i), |x, i| x.rotr(1 << i));
            let kept = m.c.and(&x, &k[1]);
            let filled = m.c.and(&sign, &k[2]);
            m.d(&(&kept ^ &filled))
        }
        ShiftR => {
            // Constant: flags. To the left by s is to the right by 63 - s and then by one more
            let mut m = Cpu::new(class, "shift", 1);
            let (a, b) = (m.a(), m.b());
            let k = m.k[0].clone();
            let (left, rotate, signed, half) =
                (k.mask(0), k.mask(1), k.mask(2), m.c.word(&k.mask(3)));
            // Half: of 32 bits, doubled if it is a rotation. A signed shift of 32 bits comes with its sign spread already
            let double = m.c.and(&half, &a.shl(32));
            let double = m.c.and(&rotate, &double);
            let a = &a ^ &double;
            let amount = m.c.and(&b, &(&half.shl(63).shr(58) ^ 63));
            let one = m.c.and(&left, &(&a ^ &a.rotr(1)));
            let x = &a ^ &one;
            let by = |i: usize| &amount.mask(i) ^ &left;
            let x = barrel(&mut m.c, x, 6, by, |x, i| x.rotr(1 << i));
            // The bits that came around: the top ones, as many as the amount
            let mut top = Lin::default();
            for i in 0..6 {
                let moved = top.shr(1 << i);
                let longer = &moved ^ !(u64::MAX >> (1u32 << i));
                let change = &top ^ &longer;
                top = &top ^ &m.c.and(&by(i), &change);
            }
            // To the left they are the lowest: all but the top ones, less one
            let low = &top.shr(1) ^ (u64::MAX >> 1);
            let around = m.c.and(&left, &(&top ^ &low));
            let around = &top ^ &around;
            let out = m.c.and(&around, &(&rotate ^ u64::MAX));
            let kept = m.c.and(&x, &(&out ^ u64::MAX));
            let sign = m.c.and(&signed, &a.top());
            let filled = m.c.and(&out, &sign);
            let half_mask = &half.shl(32) ^ u64::MAX;
            let v = m.c.and(&(&kept ^ &filled), &half_mask);
            m.d(&v)
        }
        Mul => {
            // Constant: what of the product stays
            let mut m = Cpu::new(class, "mul", 1);
            let (a, b) = (m.a(), m.b());
            let low = m.c.mul(&a, &b).0;
            let v = m.c.and(&low, &m.k[0]);
            m.d(&v)
        }
        Div => {
            // Constant: all ones for the quotient, 0 for the rest
            let mut m = Cpu::new(class, "div", 1);
            let (a, b) = (m.a(), m.b());
            let (q, r) = (m.c.input(), m.c.input());
            let (low, high) = m.c.mul(&q, &b);
            m.c.assert_zero(&high);
            let (sum, over) = m.c.add_carries(&low, &r, &zero);
            m.c.assert_eq(&sum, &a);
            m.c.assert_zero(&over.shr(63));
            let less = m.c.add_carries(&b, &(&r ^ u64::MAX), &zero).1;
            m.c.assert_eq(&less.shr(63), &m.on);
            let v = m.c.and(&m.k[0], &(&q ^ &r));
            m.d(&(&v ^ &r))
        }
        Mov => {
            let mut m = Cpu::new(class, "mov", 0);
            let a = m.a();
            m.d(&a)
        }
        Li => {
            let m = Cpu::new(class, "const", 1);
            let v = m.k[0].clone();
            m.d(&v)
        }
        Select => {
            // Constant: the slot of the condition
            let mut m = Cpu::new(class, "select", 1);
            let (a, b) = (m.a(), m.b());
            let which = m.read(&(&m.frame ^ &m.k[0]) ^ SLOTS);
            let set = m.c.add_carries(&which, &ones, &zero).1;
            let change = m.c.and(&set.top(), &(&a ^ &b));
            m.d(&(&b ^ &change))
        }
        Put | Get => {
            // Constants: a cell, and all ones if the frame is added to it
            let mut m = Cpu::new(class, if class == Put { "put" } else { "get" }, 2);
            let base = m.c.and(&m.frame, &m.k[1]);
            let far = m.c.add(&base, &m.k[0]);
            if class == Put {
                let a = m.a();
                m.write(far, &a);
                m.on()
            } else {
                let v = m.read(far);
                m.d(&v)
            }
        }
        Call | CallR => {
            // Constants: where to come back to, and how far the next frame is
            let direct = class == Call;
            let mut m = Cpu::new(
                class,
                if direct { "call" } else { "call indirect" },
                1 + direct as usize,
            );
            let (next, step) = if direct {
                (m.next(), m.k[1].clone())
            } else {
                let v = m.a();
                (v.bits(0, 24), v.shr(40))
            };
            let frame = m.c.add(&m.frame, &step);
            let back = m.k[0].clone();
            m.write(&frame ^ (SLOTS | RETURN as u64), &back);
            m.go(next, frame)
        }
        Ret => {
            // Constant: how far the frame before is
            let mut m = Cpu::new(class, "return", 1);
            let back = m.a();
            let frame = m.c.add(&m.frame, &m.k[0]);
            m.go(back.bits(0, 24), frame)
        }
        Show => {
            let mut m = Cpu::new(class, "show", 0);
            let (a, b) = (m.a(), m.b());
            m.c.flush(true, tag::SHOWN, &m.on, vec![a, b]);
            m.on()
        }
        Grow => {
            // A page of the memory is there from now on
            let mut m = Cpu::new(class, "grow", 0);
            let a = m.a();
            m.c.flush(true, tag::GROWN, &m.on, vec![a, m.time.clone()]);
            m.on()
        }
        Sha => sha256(),
        Settle => {
            // The program is over, and another begins in the first of all frames, with what the first one's lines cost. Constant: how many lines there are
            let mut m = Cpu::new(class, "settle", 1);
            let fuel = m.c.input();
            m.c.flush(false, tag::FUEL, &m.on, vec![m.k[0].clone(), fuel.clone()]);
            m.write(&m.fields.bits(12, 12) ^ SLOTS, &fuel);
            let next = m.next();
            m.go(next, zero)
        }
        Halt => {
            let mut m = Cpu::new(class, "halt", 0);
            m.c.flush(false, tag::STATE, &m.on, vec![m.pc, m.frame, m.time]);
            m.c.flush(true, tag::END, &m.on, vec![]);
            m.c
        }
        Load | Store => unreachable!(),
    }
}

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// One block of SHA-256. `a` says where 16 cells begin (at a multiple of 128 bytes): four of the state, two words in each, the first one lower; then eight of the block, as its bytes are.
///
/// Every number of 32 bits lies in the upper half of a word with zeros below, so that sums go without a remainder by themselves.
fn sha256() -> Chip {
    let mut m = Cpu::new(Class::Sha, "sha256", 0);
    let a = m.a();
    let at = m.c.word(&a.shr(3));
    let halves = |c: &mut Chip, w: &Lin| [w.shl(32), c.word(&w.shr(32).shl(32))];
    let mut w = vec![];
    for i in 0..8 {
        let bytes = m.read(&at ^ (4 + i));
        let (one, three) = (bytes.rotr32(8), bytes.rotr32(24));
        let change =
            m.c.and(&(&one ^ &three), &Lin::constant(0xff00_ff00_ff00_ff00));
        let turned = m.c.word(&(&three ^ &change));
        w.extend(halves(&mut m.c, &turned));
    }
    for i in 16..64 {
        let s0 = &(&w[i - 15].rotr32(7) ^ &w[i - 15].rotr32(18)) ^ &w[i - 15].shr32(3);
        let s1 = &(&w[i - 2].rotr32(17) ^ &w[i - 2].rotr32(19)) ^ &w[i - 2].shr32(10);
        let x = m.c.add(&w[i - 16], &s0);
        let x = m.c.add(&x, &w[i - 7]);
        let x = m.c.add(&x, &s1);
        let x = m.c.word(&x);
        w.push(x);
    }
    let old: [Lin; 4] = std::array::from_fn(|_| m.c.input());
    let first: Vec<Lin> = old.iter().flat_map(|cell| halves(&mut m.c, cell)).collect();
    let mut s = first.clone();
    for (w, k) in w.iter().zip(SHA_K) {
        let [a, b, c, d, e, f, g, h] = <[Lin; 8]>::try_from(s).expect("eight numbers");
        let choice = &m.c.and(&e, &(&f ^ &g)) ^ &g;
        let most = &m.c.and(&(&a ^ &c), &(&b ^ &c)) ^ &c;
        let e1 = &(&e.rotr32(6) ^ &e.rotr32(11)) ^ &e.rotr32(25);
        let a0 = &(&a.rotr32(2) ^ &a.rotr32(13)) ^ &a.rotr32(22);
        let t = m.c.add(&h, &Lin::constant((k as u64) << 32));
        let t = m.c.add(&t, w);
        let t = m.c.add(&t, &e1);
        let t = m.c.add(&t, &choice);
        let u = m.c.add(&t, &a0);
        let u = m.c.add(&u, &most);
        let d = m.c.add(&d, &t);
        let (u, d) = (m.c.word(&u), m.c.word(&d));
        s = vec![u, a, b, c, d, e, f, g];
    }
    let new: Vec<Lin> = first.iter().zip(&s).map(|(a, b)| m.c.add(a, b)).collect();
    let on = m.on.mask(0);
    for (i, (old, new)) in old.iter().zip(new.chunks(2)).enumerate() {
        // Nothing in a row that says nothing
        let new = m.c.and(&on, &(&new[0].shr(32) ^ &new[1]));
        m.access(&at ^ i as u64, old, &new);
    }
    m.on()
}

/// An access of up to 8 bytes. `two`: also where it reaches into the next cell.
fn memory(store: bool, two: bool) -> Chip {
    let name = [["load", "load over"], ["store", "store over"]][store as usize][two as usize];
    // Constants: the offset with the space, and which bytes. The field `b`: the number of bytes less one, or a store's value
    let mut m = Cpu::new(
        if store { Class::Store } else { Class::Load },
        name,
        2 + store as usize,
    );
    let a = m.a();
    let at = m.c.add(&a, &m.k[0]);
    let at = m.c.word(&at);
    let bytes = m.k[1].clone();
    let cell = at.shr(3);
    if !two {
        // No byte beyond the cell: the carry out of the third bit
        let last = if store {
            m.k[2].clone()
        } else {
            m.fields.bits(24, 12)
        };
        let over = m.c.add_carries(&at.bits(0, 3), &last, &Lin::default()).1;
        m.c.assert_zero(&over.bits(2, 1));
    }
    let next = two.then(|| m.c.add(&cell, &m.on));
    // Up and down by whole bytes. The other cell's part goes the rest of the way: 8 - k bytes, that is one and then 7 - k
    let near = |i: usize| at.mask(i);
    let rest = |i: usize| &at.mask(i) ^ u64::MAX;
    if store {
        let v = m.b();
        let up = |x: &Lin, i: usize| x.shl(8 << i);
        let down = |x: &Lin, i: usize| x.shr(8 << i);
        let low = barrel(&mut m.c, v.clone(), 3, near, up);
        let low_bytes = barrel(&mut m.c, bytes.clone(), 3, near, up);
        let old = m.c.input();
        let change = m.c.and(&low_bytes, &(&old ^ &low));
        m.access(cell, &old, &(&old ^ &change));
        if let Some(next) = next {
            let high = barrel(&mut m.c, v.shr(8), 3, rest, down);
            let high_bytes = barrel(&mut m.c, bytes.shr(8), 3, rest, down);
            let old = m.c.input();
            let change = m.c.and(&high_bytes, &(&old ^ &high));
            m.access(next, &old, &(&old ^ &change));
        }
        m.on()
    } else {
        let low = m.read(cell);
        let mut v = barrel(&mut m.c, low, 3, near, |x, i| x.shr(8 << i));
        if let Some(next) = next {
            let high = m.read(next);
            let high = barrel(&mut m.c, high.shl(8), 3, rest, |x, i| x.shl(8 << i));
            v = &v ^ &high;
        }
        let v = m.c.and(&v, &bytes);
        m.d(&v)
    }
}

/// Every cell that is used, once: its first value and its last one. Inputs: on, used, image, cell, cell before, first, last, last time, whether the one before was used.
fn cells() -> Chip {
    let mut c = Chip::new("cells");
    let [
        on,
        used,
        image,
        cell,
        before,
        first,
        last,
        time,
        before_used,
    ] = std::array::from_fn(|_| c.input());
    // The cells of a space come in order, so none comes twice. The verifier gives the ends of each space, and says that the last one isn't a cell
    let later = c
        .add_carries(&cell, &(&before ^ u64::MAX), &Lin::default())
        .1;
    c.assert_eq(&later.shr(63), &on);
    c.flush(false, tag::CHAIN, &on, vec![before, before_used]);
    c.flush(true, tag::CHAIN, &on, vec![cell.clone(), used.clone()]);
    c.flush(
        true,
        tag::MEM,
        &used,
        vec![cell.clone(), first.clone(), Lin::default()],
    );
    c.flush(false, tag::MEM, &used, vec![cell.clone(), last, time]);
    // Zero, if the image has nothing for it
    let there = c.and(&image.mask(0), &cell);
    c.flush(false, tag::IMAGE, &image, vec![there, first.clone()]);
    c.assert_and(&first, &(&image.mask(0) ^ u64::MAX), &Lin::default());
    c.assert_zero(&on.shr(1));
    // Only a row of the chain has a cell
    for flag in [&used, &image] {
        c.assert_and(flag, &(&on ^ u64::MAX), &Lin::default());
    }
    c
}

/// The same for cells of pages that were added: such a cell is there since its page is, and nothing can have used it before. Inputs: on, used, cell, cell before, last, last time, since, lookups before.
fn grown_cells() -> Chip {
    let mut c = Chip::new("grown cells");
    let [on, used, cell, before, last, time, since, seen] = std::array::from_fn(|_| c.input());
    let later = c
        .add_carries(&cell, &(&before ^ u64::MAX), &Lin::default())
        .1;
    c.assert_eq(&later.shr(63), &on);
    c.flush(false, tag::GROWN_CHAIN, &on, vec![before]);
    c.flush(true, tag::GROWN_CHAIN, &on, vec![cell.clone()]);
    c.flush(
        true,
        tag::MEM,
        &used,
        vec![cell.clone(), Lin::default(), since.clone()],
    );
    c.flush(false, tag::MEM, &used, vec![cell.clone(), last, time]);
    let more = c.add_carries(&seen, &Lin::default(), &used).0;
    c.flush(
        false,
        tag::BORN,
        &used,
        vec![cell.shr(13), since.clone(), seen],
    );
    c.flush(true, tag::BORN, &used, vec![cell.shr(13), since, more]);
    c.assert_zero(&on.shr(1));
    c.assert_and(&used, &(&on ^ u64::MAX), &Lin::default());
    c
}

/// Every page that was added. Inputs: on, page, since, lookups.
fn pages() -> Chip {
    let mut c = Chip::new("pages");
    let [on, page, since, lookups] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    c.flush(false, tag::GROWN, &on, vec![page.clone(), since.clone()]);
    c.flush(
        true,
        tag::BORN,
        &on,
        vec![page.clone(), since.clone(), Lin::default()],
    );
    c.flush(false, tag::BORN, &on, vec![page, since, lookups]);
    c
}

/// Every line of the program, with how often it was read. Inputs: on, line, class, fields, three constants, reads, fuel of one, fuel before.
fn lines() -> Chip {
    let mut c = Chip::new("lines");
    let [on, line, class, fields, k0, k1, k2, reads, cost, before] =
        std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    c.flush(
        false,
        tag::ROM,
        &on,
        vec![line.clone(), class, fields, k0, k1, k2, reads.clone()],
    );
    c.flush(false, tag::COST, &on, vec![line.clone(), cost.clone()]);
    let (all, high) = c.mul(&reads, &cost);
    c.assert_zero(&high);
    let (after, over) = c.add_carries(&before, &all, &Lin::default());
    c.assert_zero(&over.shr(63));
    let next = c.add_carries(&line, &Lin::default(), &on).0;
    c.flush(false, tag::FUEL, &on, vec![line, before]);
    c.flush(true, tag::FUEL, &on, vec![next, after]);
    c
}

/// What hides how a shard's products differ: random numbers that it pushes, and others that it pulls. Inputs: whether it does, the four to push, the four to pull.
fn blind() -> Chip {
    let mut c = Chip::new("blind");
    let on = c.input();
    c.assert_zero(&on.shr(1));
    for push in [true, false] {
        let words = (0..4).map(|_| c.input()).collect();
        c.flush(push, tag::BLIND, &on, words);
    }
    c
}

/// What the prover brings along, cell by cell. Inputs: on, cell, value.
fn brought() -> Chip {
    let mut c = Chip::new("input");
    let [on, cell, value] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    // Spaces 4 to 7, of which there is no last
    c.assert_eq(&cell.shr(55), &on);
    c.flush(true, tag::IMAGE, &on, vec![cell, value]);
    c
}

const N_CHIPS: usize = Class::ALL.len() + 8;
const BLIND: usize = N_CHIPS - 8;
const GROWN_CELLS: usize = N_CHIPS - 7;
const PAGES: usize = N_CHIPS - 6;
const CELLS: usize = N_CHIPS - 5;
const LINES: usize = N_CHIPS - 4;
const BROUGHT: usize = N_CHIPS - 3;
const LOAD_OVER: usize = N_CHIPS - 2;
const STORE_OVER: usize = N_CHIPS - 1;

pub fn chips() -> Vec<Chip> {
    let mut out: Vec<Chip> = Class::ALL
        .iter()
        .map(|class| match class {
            Class::Load => memory(false, false),
            Class::Store => memory(true, false),
            other => chip(*other),
        })
        .collect();
    out.extend([
        blind(),
        grown_cells(),
        pages(),
        cells(),
        lines(),
        brought(),
        memory(false, true),
        memory(true, true),
    ]);
    out
}

/// A lowered program: what a verifier has to know of it.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub lines: Vec<Inst>,
    pub entry: u32,
    pub entry_frame: u64,
    /// Where frames can be, from and to: what lies further is too deep.
    pub stacks: Vec<(u64, u64)>,
    pub globals: Vec<u64>,
    pub memory_pages: u32,
    pub max_pages: u32,
    /// Whole cells of the spaces that aren't zero at first.
    pub image: Vec<(u64, u64)>,
    pub table_len: u64,
    /// Pages and table of the module that closes the run. If there is one, the run's fuel isn't shown but told to it.
    pub closing: Option<(u32, u64)>,
    /// Why a line that isn't there can't be proved.
    pub missing: Vec<(u32, String)>,
}

/// What a proof shows of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// The fuel of all lines. What bulk instructions cost beside it is one of `values`.
    pub fuel: u64,
    /// What the program showed, by key.
    pub values: Vec<(u64, u64)>,
}

#[derive(Debug)]
pub enum Stop {
    Trap(String),
    OutOfSteps,
}

#[derive(Clone, Copy, Default)]
struct Cell {
    value: u64,
    first: u64,
    time: u64,
}

#[derive(Clone)]
pub struct Run {
    pub shown: Shown,
    pub steps: u64,
    /// Inputs of the rows of every chip.
    rows: Vec<Vec<u64>>,
    pub logs: Vec<Option<usize>>,
}

/// Slots by blocks: a frame uses few of its 4096, and there can be 65,536 frames.
#[derive(Default)]
struct Slots(Vec<Option<Box<[Cell; BLOCK]>>>);
const BLOCK: usize = 64;

struct Machine {
    slots: Slots,
    globals: Vec<Cell>,
    spaces: [Vec<Cell>; 12],
}

impl Machine {
    #[inline]
    fn cell(&mut self, at: u64) -> &mut Cell {
        let (all, i) = match at >> 60 {
            1 => {
                let i = (at & ((1 << 60) - 1)) as usize;
                let blocks = &mut self.slots.0;
                if i / BLOCK >= blocks.len() {
                    blocks.resize_with((i / BLOCK + 1).next_power_of_two(), || None);
                }
                return &mut blocks[i / BLOCK]
                    .get_or_insert_with(|| Box::new([Cell::default(); BLOCK]))[i % BLOCK];
            }
            2 => (&mut self.globals, at & ((1 << 60) - 1)),
            _ => (&mut self.spaces[(at >> 53) as usize], at & ((1 << 53) - 1)),
        };
        if i as usize >= all.len() {
            all.resize((i as usize + 1).next_power_of_two(), Cell::default());
        }
        &mut all[i as usize]
    }
    /// The value and time before, after a read at `now`.
    #[inline]
    fn read(&mut self, at: u64, now: u64) -> [u64; 2] {
        let c = self.cell(at);
        [c.value, std::mem::replace(&mut c.time, now)]
    }
    #[inline]
    fn write(&mut self, at: u64, now: u64, v: u64) -> [u64; 2] {
        let c = self.cell(at);
        [
            std::mem::replace(&mut c.value, v),
            std::mem::replace(&mut c.time, now),
        ]
    }
}

fn half(flags: u64, bit: u32) -> u64 {
    let spread = |b: u64| if b & 1 == 1 { 0xffff_ffff } else { 0 };
    spread(flags >> (31 - bit)) | spread(flags >> (63 - bit)) << 32
}

impl Program {
    /// Runs the program. `input` has the first values of standard input and arguments.
    pub fn run(&self, input: &[(u64, u64)], max_steps: u64) -> Result<Run, Stop> {
        let mut rows: Vec<Vec<u64>> = vec![vec![]; N_CHIPS];
        let mut m = Machine {
            slots: Slots::default(),
            globals: vec![],
            spaces: Default::default(),
        };
        let first = |m: &mut Machine, at: u64, v: u64| {
            *m.cell(at) = Cell {
                value: v,
                first: v,
                time: 0,
            }
        };
        for (i, v) in self.globals.iter().enumerate() {
            first(&mut m, GLOBALS + i as u64, *v);
        }
        for (at, v) in self.image.iter().chain(input) {
            first(&mut m, *at, *v);
        }
        for (at, v) in input {
            rows[BROUGHT].extend([1, *at, *v]);
        }
        let mut born: Vec<u64> = vec![];
        let mut memory_end = Space::Memory.first_cell() + self.memory_pages as u64 * 8192;
        let mut reads = vec![0u64; self.lines.len()];
        let mut shown = Shown::default();
        let (mut pc, mut frame, mut now, mut steps) = (self.entry, self.entry_frame, TICK, 0u64);
        loop {
            let Some(i) = self.lines.get(pc as usize) else {
                let why = self
                    .missing
                    .iter()
                    .find(|(at, _)| *at == pc)
                    .map_or("a trap", |(_, why)| why);
                return Err(Stop::Trap(why.into()));
            };
            if steps == max_steps {
                return Err(Stop::OutOfSteps);
            }
            steps += 1;
            let seen = reads[pc as usize];
            reads[pc as usize] += 1;
            let head = [1, pc as u64, frame, now, i.fields(), seen];
            let slot = |n: u32| SLOTS | frame | n as u64;
            let [k0, k1, k2] = i.c;
            let mut next = i.next;
            let mut next_frame = frame;
            macro_rules! row { ($chip:expr, $($part:expr),*) => { let r = &mut rows[$chip]; r.extend(head); $(r.extend($part);)* }; }
            let class = i.class as usize;
            match i.class {
                Class::AluI | Class::AluR => {
                    let imm = i.class == Class::AluI;
                    let a = m.read(slot(i.a), now);
                    let b = if imm {
                        [k1, 0]
                    } else {
                        m.read(slot(i.b), now + 1)
                    };
                    let negated = k0 >> 60 & 1;
                    let y = b[0] ^ half(k0, 3);
                    let sum = if half(k0, 2) != 0 {
                        a[0].wrapping_add(y).wrapping_add(negated)
                    } else {
                        a[0] ^ y
                    };
                    let v = (half(k0, 0) & sum) ^ (half(k0, 1) & a[0] & y);
                    let d = m.write(slot(i.d), now + 2 - imm as u64, v);
                    if imm {
                        row!(class, [k0, k1], a, d);
                    } else {
                        row!(class, [k0], a, b, d);
                    }
                }
                Class::BrI | Class::BrR | Class::SetI | Class::SetR => {
                    let (imm, set) = (
                        matches!(i.class, Class::BrI | Class::SetI),
                        matches!(i.class, Class::SetI | Class::SetR),
                    );
                    let k = if set { k1 } else { k2 };
                    let a = m.read(slot(i.a), now);
                    let b = if imm {
                        [k, 0]
                    } else {
                        m.read(slot(i.b), now + 1)
                    };
                    let flip = k0 & !3;
                    let yes = (if k0 & ORDER != 0 {
                        a[0] ^ flip >= b[0] ^ flip
                    } else {
                        a[0] != b[0]
                    }) ^ (k0 & NOT != 0);
                    row!(class, [k0]);
                    let r = &mut rows[class];
                    if !set {
                        r.push(k1);
                    }
                    if imm {
                        r.push(k);
                    }
                    r.extend(a);
                    if !imm {
                        r.extend(b);
                    }
                    if set {
                        r.extend(m.write(slot(i.d), now + 2 - imm as u64, yes as u64));
                    } else if yes {
                        next ^= k1 as u32;
                    }
                }
                Class::ShiftI => {
                    let a = m.read(slot(i.a), now);
                    let x = if k0 & DOUBLE != 0 {
                        a[0] ^ a[0] << 32
                    } else {
                        a[0]
                    };
                    let sign = ((x as i64) >> 63) as u64;
                    let d = m.write(
                        slot(i.d),
                        now + 1,
                        (x.rotate_right((k0 & 63) as u32) & k1) ^ (sign & k2),
                    );
                    row!(class, i.c, a, d);
                }
                Class::ShiftR => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let (x, half) = (a[0], k0 & HALF != 0);
                    let s = b[0] as u32 & if half { 31 } else { 63 };
                    let double = x ^ if half { x << 32 } else { 0 };
                    let v = match (k0 & LEFT != 0, k0 & ROTATE != 0) {
                        (true, true) => double.rotate_left(s),
                        (false, true) => double.rotate_right(s),
                        (true, false) => x << s,
                        (false, false) if k0 & SIGNED != 0 => ((x as i64) >> s) as u64,
                        _ => x >> s,
                    };
                    let d = m.write(slot(i.d), now + 2, if half { v & 0xffff_ffff } else { v });
                    row!(class, [k0], a, b, d);
                }
                Class::Mul => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let d = m.write(slot(i.d), now + 2, a[0].wrapping_mul(b[0]) & k0);
                    row!(class, [k0], a, b, d);
                }
                Class::Div => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    if b[0] == 0 {
                        return Err(Stop::Trap("a division by zero".into()));
                    }
                    let (q, r) = (a[0] / b[0], a[0] % b[0]);
                    let d = m.write(slot(i.d), now + 2, if k0 != 0 { q } else { r });
                    row!(class, [k0], a, b, [q, r], d);
                }
                Class::Mov => {
                    let a = m.read(slot(i.a), now);
                    let d = m.write(slot(i.d), now + 1, a[0]);
                    row!(class, a, d);
                }
                Class::Li => {
                    let d = m.write(slot(i.d), now, k0);
                    row!(class, [k0], d);
                }
                Class::Select => {
                    let (a, b, w) = (
                        m.read(slot(i.a), now),
                        m.read(slot(i.b), now + 1),
                        m.read(slot(k0 as u32), now + 2),
                    );
                    let d = m.write(slot(i.d), now + 3, if w[0] != 0 { a[0] } else { b[0] });
                    row!(class, [k0], a, b, w, d);
                }
                Class::Put | Class::Get => {
                    let far = k0.wrapping_add(frame & k1);
                    if i.class == Class::Put {
                        let a = m.read(slot(i.a), now);
                        let d = m.write(far, now + 1, a[0]);
                        row!(class, [k0, k1], a, d);
                    } else {
                        let a = m.read(far, now);
                        let d = m.write(slot(i.d), now + 1, a[0]);
                        row!(class, [k0, k1], a, d);
                    }
                }
                Class::Call | Class::CallR => {
                    let mut t = now;
                    if i.class == Class::Call {
                        next_frame += k1;
                        row!(class, [k0, k1]);
                    } else {
                        let a = m.read(slot(i.a), now);
                        t += 1;
                        next = a[0] as u32 & 0xff_ffff;
                        next_frame += a[0] >> 40;
                        row!(class, [k0], a);
                    }
                    if !self
                        .stacks
                        .iter()
                        .any(|(from, to)| (*from..*to).contains(&next_frame))
                    {
                        return Err(Stop::Trap("too many calls in each other".into()));
                    }
                    rows[class].extend(m.write(SLOTS | next_frame | RETURN as u64, t, k0));
                }
                Class::Ret => {
                    let a = m.read(slot(i.a), now);
                    next = a[0] as u32;
                    next_frame = frame.wrapping_add(k0);
                    row!(class, [k0], a);
                }
                Class::Show => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    shown.values.push((a[0], b[0]));
                    row!(class, a, b);
                }
                Class::Grow => {
                    let a = m.read(slot(i.a), now);
                    row!(class, a);
                    born.push(now);
                    memory_end += 8192;
                    let memory = &mut m.spaces[Space::Memory as usize];
                    let start = (a[0] - (1 << 40)) as usize * 8192;
                    memory.resize(memory.len().max(start + 8192), Cell::default());
                    memory[start..start + 8192]
                        .iter_mut()
                        .for_each(|c| c.time = now);
                }
                Class::Sha => {
                    let a = m.read(slot(i.a), now);
                    let at = a[0] >> 3;
                    let block: [[u64; 2]; 8] =
                        std::array::from_fn(|i| m.read(at ^ (4 + i as u64), now + 1 + i as u64));
                    let old: [u64; 4] = std::array::from_fn(|i| m.cell(at ^ i as u64).value);
                    let mut state: [u32; 8] =
                        std::array::from_fn(|i| (old[i / 2] >> (32 * (i % 2))) as u32);
                    let bytes: Vec<u8> = block.iter().flat_map(|[v, _]| v.to_le_bytes()).collect();
                    sha2::block_api::compress256(&mut state, bytes.as_chunks::<64>().0);
                    let times: [u64; 4] = std::array::from_fn(|i| {
                        m.write(
                            at ^ i as u64,
                            now + 9 + i as u64,
                            state[2 * i] as u64 | (state[2 * i + 1] as u64) << 32,
                        )[1]
                    });
                    row!(class, a, block.concat(), old, times);
                }
                Class::Settle => {
                    let fuel = self.lines.iter().zip(&reads).map(|(i, n)| i.fuel * n).sum();
                    let d = m.write(SLOTS | i.d as u64, now, fuel);
                    row!(class, [k0, fuel], d);
                    next_frame = 0;
                }
                Class::Halt => {
                    row!(class, [0u64; 0]);
                    break;
                }
                Class::Load | Class::Store => {
                    let store = i.class == Class::Store;
                    let a = m.read(slot(i.a), now);
                    let at = a[0].wrapping_add(k0);
                    let last = if store { k2 } else { i.b as u64 };
                    let (cell, shift) = (at >> 3, (at & 7) as u32 * 8);
                    let two = (at & 7) + last > 7;
                    let own_end = Space::OwnMemory.first_cell()
                        + self.closing.map_or(0, |(pages, _)| pages as u64 * 8192);
                    if at >> 56 == Space::Memory as u64 && at + last >= memory_end << 3
                        || at >> 56 == Space::OwnMemory as u64 && at + last >= own_end << 3
                    {
                        return Err(Stop::Trap("an access outside of the memory".into()));
                    }
                    if store {
                        let v = m.read(slot(i.b), now + 1);
                        let old = m.cell(cell).value;
                        let low =
                            m.write(cell, now + 2, old ^ ((old ^ v[0] << shift) & k1 << shift));
                        if two {
                            let old = m.cell(cell + 1).value;
                            let (up, bytes) = (v[0] >> (64 - shift), k1 >> (64 - shift));
                            let high = m.write(cell + 1, now + 3, old ^ ((old ^ up) & bytes));
                            row!(STORE_OVER, i.c, a, v, low, high);
                        } else {
                            row!(class, i.c, a, v, low);
                        }
                    } else {
                        let low = m.read(cell, now + 1);
                        if two {
                            let high = m.read(cell + 1, now + 2);
                            let d = m.write(
                                slot(i.d),
                                now + 3,
                                (low[0] >> shift | high[0] << (64 - shift)) & k1,
                            );
                            row!(LOAD_OVER, [k0, k1], a, low, high, d);
                        } else {
                            let d = m.write(slot(i.d), now + 2, low[0] >> shift & k1);
                            row!(class, [k0, k1], a, low, d);
                        }
                    }
                }
            }
            (pc, frame, now) = (next, next_frame, now + TICK);
        }

        let mut before = 0;
        for (line, (i, reads)) in self.lines.iter().zip(&reads).enumerate() {
            let t = i.tuple(line, *reads);
            rows[LINES].push(1);
            rows[LINES].extend(&t);
            rows[LINES].extend([i.fuel, before]);
            before += reads * i.fuel;
        }
        shown.fuel = if self.closing.is_none() { before } else { 0 };
        let image: std::collections::HashSet<u64> = self
            .boundary_image()
            .into_iter()
            .map(|(at, _)| at)
            .chain(input.iter().map(|(at, _)| *at))
            .collect();
        for (start, end) in self.spaces() {
            let (mut last, mut last_used) = (start - 1, 0);
            let slots = m
                .slots
                .0
                .iter()
                .enumerate()
                .filter_map(|(k, b)| Some((k * BLOCK, &b.as_ref()?[..])))
                .filter(|(k, _)| start >> 60 == 1 && *k as u64 >= start - SLOTS)
                .map(|(k, b)| (k - (start - SLOTS) as usize, b));
            let blocks: Vec<(usize, &[Cell])> = match start >> 60 {
                1 => slots.collect(),
                2 => vec![(0, &m.globals)],
                _ => vec![(0, &m.spaces[(start >> 53) as usize])],
            };
            let cells = blocks
                .into_iter()
                .flat_map(|(first, b)| b.iter().enumerate().map(move |(i, c)| (first + i, c)));
            for (i, c) in cells.take_while(|(i, _)| *i < (end - start) as usize) {
                let at = start + i as u64;
                let from_image = image.contains(&at);
                if c.time > 0 || from_image {
                    rows[CELLS].extend([
                        1,
                        1,
                        from_image as u64,
                        at,
                        last,
                        c.first,
                        c.value,
                        c.time,
                        last_used,
                    ]);
                    (last, last_used) = (at, 1);
                }
            }
            rows[CELLS].extend([1, 0, 0, end, last, 0, 0, 0, last_used]);
        }
        let (start, end) = self.grown_space();
        let mut last = start - 1;
        let mut lookups = vec![0; born.len()];
        for (i, c) in m.spaces[Space::Memory as usize]
            .iter()
            .enumerate()
            .skip(self.memory_pages as usize * 8192)
            .take(born.len() * 8192)
        {
            let page = i / 8192 - self.memory_pages as usize;
            if c.time > born[page] {
                let at = Space::Memory.first_cell() + i as u64;
                rows[GROWN_CELLS].extend([
                    1,
                    1,
                    at,
                    last,
                    c.value,
                    c.time,
                    born[page],
                    lookups[page],
                ]);
                lookups[page] += 1;
                last = at;
            }
        }
        rows[GROWN_CELLS].extend([1, 0, end, last, 0, 0, 0, 0]);
        for (page, (since, lookups)) in born.iter().zip(lookups).enumerate() {
            rows[PAGES].extend([
                1,
                (1 << 40) + self.memory_pages as u64 + page as u64,
                *since,
                lookups,
            ]);
        }
        let logs = rows
            .iter()
            .zip(chips())
            .map(|(r, c)| {
                (!r.is_empty()).then(|| {
                    (r.len() / c.n_inputs)
                        .next_power_of_two()
                        .ilog2()
                        .max(LEAST as u32) as usize
                })
            })
            .collect();
        Ok(Run {
            shown,
            steps,
            rows,
            logs,
        })
    }

    /// The first and the last cell, exclusive, of every space.
    fn spaces(&self) -> Vec<(u64, u64)> {
        let bytes = |s: Space, cells: u64| (s.first_cell(), s.first_cell() + cells);
        let most = 1 << 32;
        let mut all: Vec<_> = self
            .stacks
            .iter()
            .map(|(from, to)| (SLOTS + from, SLOTS + to))
            .collect();
        all.extend([
            (GLOBALS, GLOBALS + self.globals.len() as u64),
            bytes(Space::Memory, self.memory_pages as u64 * 8192),
            bytes(Space::Stdin, most),
            bytes(Space::Args, most),
            bytes(Space::Stdout, most),
            bytes(Space::Stderr, most),
            bytes(Space::Table, self.table_len),
        ]);
        if let Some((pages, table)) = self.closing {
            all.extend([
                bytes(Space::OwnMemory, pages as u64 * 8192),
                bytes(Space::OwnTable, table),
                bytes(Space::Facts, 1 << 10),
                bytes(Space::Request, most),
            ]);
        }
        all
    }

    /// The cells that aren't there at first.
    fn grown_space(&self) -> (u64, u64) {
        let start = Space::Memory.first_cell();
        (
            start + self.memory_pages as u64 * 8192,
            start + self.max_pages.max(self.memory_pages) as u64 * 8192,
        )
    }

    fn boundary_image(&self) -> Vec<(u64, u64)> {
        let globals = self
            .globals
            .iter()
            .enumerate()
            .map(|(i, v)| (GLOBALS + i as u64, *v));
        globals
            .chain(self.image.iter().copied())
            .filter(|(_, v)| *v != 0)
            .collect()
    }

    /// What the verifier puts on the bus for a run of this program that shows `shown`.
    pub fn boundary(&self, shown: &Shown) -> Boundary {
        let mut b = Boundary::default();
        b.push
            .push((tag::STATE, vec![self.entry as u64, self.entry_frame, TICK]));
        b.pull.push((tag::END, vec![]));
        b.push.push((tag::FUEL, vec![0, 0]));
        if self.closing.is_none() {
            b.pull
                .push((tag::FUEL, vec![self.lines.len() as u64, shown.fuel]));
        }
        for (line, i) in self.lines.iter().enumerate() {
            b.push.push((tag::ROM, i.tuple(line, 0)));
            b.push.push((tag::COST, vec![line as u64, i.fuel]));
        }
        for (start, end) in self.spaces() {
            b.push.push((tag::CHAIN, vec![start - 1, 0]));
            b.pull.push((tag::CHAIN, vec![end, 0]));
        }
        let (start, end) = self.grown_space();
        b.push.push((tag::GROWN_CHAIN, vec![start - 1]));
        b.pull.push((tag::GROWN_CHAIN, vec![end]));
        b.push.extend(
            self.boundary_image()
                .into_iter()
                .map(|(at, v)| (tag::IMAGE, vec![at, v])),
        );
        b.pull
            .extend(shown.values.iter().map(|(k, v)| (tag::SHOWN, vec![*k, *v])));
        b
    }
}

/// A run's rows, spread over so many proofs of the same kind that each has room in memory.
pub struct Shards<'a> {
    run: &'a Run,
    /// How many rows each chip has in every shard, as a power of two.
    pub sizes: Vec<Option<usize>>,
    /// The numbers that each shard pushes and the next one pulls.
    blinds: Vec<[u64; 4]>,
}

/// The smallest table.
const LEAST: usize = 3;

impl Shards<'_> {
    pub fn count(&self) -> usize {
        self.blinds.len().max(1)
    }
    pub fn columns(&self, shard: usize) -> Vec<Columns> {
        let n = self.count();
        let parts = chips()
            .into_iter()
            .zip(&self.run.rows)
            .zip(&self.sizes)
            .enumerate();
        parts
            .filter_map(|(k, ((c, rows), log))| {
                let log = (*log)?;
                if k == BLIND {
                    let mut row = vec![1];
                    row.extend(self.blinds[shard]);
                    row.extend(self.blinds[(shard + n - 1) % n]);
                    return Some(c.fill(&row, log));
                }
                let each = rows.len().div_ceil(c.n_inputs).div_ceil(n) * c.n_inputs;
                let from = (shard * each).min(rows.len());
                Some(c.fill(&rows[from..(from + each).min(rows.len())], log))
            })
            .collect()
    }
}

impl Run {
    /// Which rows are in which shard says nothing about the run and needs no order: the bus connects them all.
    pub fn split(&self, n: usize, rng: &mut impl CryptoRng) -> Shards<'_> {
        let blind = |_| std::array::from_fn(|_| rng.next_u64());
        Shards {
            run: self,
            sizes: self.sizes(n),
            blinds: (0..if n > 1 { n } else { 0 }).map(blind).collect(),
        }
    }

    /// As few shards as there can be with at most so many committed words in each.
    pub fn shards(&self, most: usize, rng: &mut impl CryptoRng) -> Shards<'_> {
        let chips = chips();
        let words = |n: usize| -> usize {
            let sizes = self.sizes(n);
            let each = chips.iter().zip(sizes);
            each.map(|(c, log)| log.map_or(0, |log| c.n_words() << log))
                .sum()
        };
        // At some point only the smallest tables are left
        let n = (1..1 << 16).find(|n| words(*n) <= most).unwrap_or(1 << 16);
        self.split(n, rng)
    }

    /// How many rows each chip has in each of `n` shards, as a power of two.
    fn sizes(&self, n: usize) -> Vec<Option<usize>> {
        let log = |rows: usize| (rows.next_power_of_two().ilog2() as usize).max(LEAST);
        let rows = self.rows.iter().zip(chips()).enumerate();
        rows.map(|(k, (r, c))| match r.len() / c.n_inputs {
            _ if k == BLIND => (n > 1).then_some(LEAST),
            0 => None,
            rows => Some(log(rows.div_ceil(n))),
        })
        .collect()
    }

    pub fn columns(&self) -> Vec<Columns> {
        chips()
            .iter()
            .zip(&self.rows)
            .zip(&self.logs)
            .filter_map(|((c, r), log)| Some(c.fill(r, (*log)?)))
            .collect()
    }
    pub fn n_rows(&self) -> Vec<(&'static str, usize)> {
        chips()
            .iter()
            .zip(&self.rows)
            .map(|(c, r)| (c.name, r.len() / c.n_inputs))
            .collect()
    }
    /// For tests: rows of one chip, to change.
    pub fn rows_of(&mut self, name: &str) -> &mut Vec<u64> {
        let at = chips()
            .iter()
            .position(|c| c.name == name)
            .expect("a chip of that name");
        &mut self.rows[at]
    }
}
