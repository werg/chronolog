//! The machine: its instructions, one chip for each class of them, and the executor that runs a program and writes down the rows.
//!
//! A function's stack slots are registers. Everything that keeps a value (slots, globals, linear memory, input and output) is one memory of 64-bit cells, and every access takes a cell's last value and
//! time from the bus and puts the new ones there. A row says where the next instruction is, so there are no jumps, and an instruction's fuel is counted once per program line and not once per step.

pub use chronolog_wasm_lower::program::*;
use rand::CryptoRng;

use crate::{
    bus::Boundary,
    chip::{Chip, Columns, Lin},
    float,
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

/// Between one instruction and the next. A row has as many accesses at most.
const TICK: u64 = 16;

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
        Self::of(name, constants, |_| Lin::constant(class as u64))
    }
    /// The same for lines of several classes. `class`: which one, by more inputs.
    fn of(name: &'static str, constants: usize, class: impl FnOnce(&mut Chip) -> Lin) -> Self {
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
        let class = class(&mut c);
        let more = c.add_carries(&reads, &Lin::default(), &on).0;
        for (push, reads) in [(false, reads), (true, more)] {
            c.flush(
                push,
                tag::ROM,
                &on,
                vec![
                    pc.clone(),
                    class.clone(),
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
    /// The program is over here, though it didn't exit.
    fn ends(self, how: Ended) -> Chip {
        let (next, frame) = (when(&self.on, how.line() as u64), self.frame.clone());
        self.go(next, frame)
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
        FSum => {
            // Constant: which sum, by `float::sum`. The prover brings along how it comes about
            let mut m = Cpu::new(class, "float sum", 1);
            let (a, b) = (m.a(), m.b());
            let found = m.c.input_or(float::find_sum(0, 0, 0));
            let k = m.k[0].clone();
            let v = float::sum(&mut m.c, &a, &b, &k, &found);
            m.d(&v)
        }
        FMul => {
            // Constant: a product, a quotient or a root, by `float::product`
            let mut m = Cpu::new(class, "float product", 1);
            let (a, b) = (m.a(), m.b());
            let found = float::find_product(0, 0, 0).map(|v| m.c.input_or(v));
            let k = m.k[0].clone();
            let v = float::product(&mut m.c, &a, &b, &k, &found);
            m.d(&v)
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
        Blake => blake3(),
        Settle => {
            // The program is over, and another begins in the first of all frames, with two things in its first slots: what the program's lines cost, and where they end
            let mut m = Cpu::new(class, "settle", 0);
            let [fuel, end] = [m.c.input(), m.c.input()];
            m.c.flush(false, tag::FUEL, &m.on, vec![end.clone(), fuel.clone()]);
            m.write(Lin::constant(SLOTS), &fuel);
            m.write(Lin::constant(SLOTS | 1), &end);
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

/// One block of SHA-256. `a` says where the four cells of the state are (at a multiple of 32 bytes), two words in each, the first one lower; `b`, where the eight of the block are, as its bytes are (at a
/// multiple of 64).
///
/// Every number of 32 bits lies in the upper half of a word with zeros below, so that sums go without a remainder by themselves.
fn sha256() -> Chip {
    let mut m = Cpu::new(Class::Sha, "sha256", 0);
    let (a, b) = (m.a(), m.b());
    let [at, block] = [a, b].map(|x| m.c.word(&x.shr(3)));
    let halves = |c: &mut Chip, w: &Lin| [w.shl(32), c.word(&w.shr(32).shl(32))];
    let mut w = vec![];
    for i in 0..8 {
        let bytes = m.read(&block ^ i);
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

/// Which word of the block each place of a round takes, round after round.
const BLAKE_ORDER: [[usize; 16]; 7] = {
    let next = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    let mut all = [[0; 16]; 7];
    let mut i = 0;
    while i < 112 {
        all[i / 16][i % 16] = if i < 16 {
            i
        } else {
            all[i / 16 - 1][next[i % 16]]
        };
        i += 1;
    }
    all
};

/// The rounds of BLAKE3's compression, down to 32 bytes: `words` is the block, `old` the chaining value, `with` the last four words of the state (the counter, the length and the flags), two in one each.
pub(crate) fn blake3_rounds(c: &mut Chip, words: &[Lin; 8], old: &[Lin; 4], with: [Lin; 2]) -> [Lin; 4] {
    let low = |w: &Lin| w.shl(32).shr(32);
    let high = |w: &Lin| w.shr(32).shl(32);
    // Two words of the block, one in each half
    let two = |i: usize, j: usize| {
        let (x, y) = (&words[i / 2], &words[j / 2]);
        let x = if i.is_multiple_of(2) {
            low(x)
        } else {
            x.shr(32)
        };
        let y = if j.is_multiple_of(2) {
            y.shl(32)
        } else {
            high(y)
        };
        &x ^ &y
    };
    // The upper half of one word and the lower half of another
    let over = |x: &Lin, y: &Lin| &x.shr(32) ^ &y.shl(32);
    let mix = |c: &mut Chip, [a, b, k, d]: [&Lin; 4], x: Lin, y: Lin| -> [Lin; 4] {
        let sum = c.add32(a, b);
        let sum = c.add32(&sum, &x);
        let a = c.word(&sum);
        let d = (d ^ &a).rotr32(16);
        let k = c.add32(k, &d);
        let b = (b ^ &k).rotr32(12);
        let sum = c.add32(&a, &b);
        let sum = c.add32(&sum, &y);
        let a = c.word(&sum);
        let d = (&d ^ &a).rotr32(8);
        let k = c.add32(&k, &d);
        let b = (&b ^ &k).rotr32(7);
        [a, c.word(&b), c.word(&k), c.word(&d)]
    };
    let begin =
        |i: usize| Lin::constant(blake::BEGIN[i] as u64 | (blake::BEGIN[i + 1] as u64) << 32);
    let (mut a, mut b) = (
        [old[0].clone(), old[1].clone()],
        [old[2].clone(), old[3].clone()],
    );
    let mut k = [begin(0), begin(2)];
    let mut d = with.map(|w| c.word(&w));
    for order in BLAKE_ORDER {
        let mut quarter = |a: &mut [Lin; 2],
                           b: &mut [Lin; 2],
                           k: &mut [Lin; 2],
                           d: &mut [Lin; 2],
                           from: usize| {
            for i in 0..2 {
                let at = |place: usize| order[from + 4 * i + place];
                let (x, y) = (two(at(0), at(2)), two(at(1), at(3)));
                [a[i], b[i], k[i], d[i]] = mix(c, [&a[i], &b[i], &k[i], &d[i]], x, y);
            }
        };
        quarter(&mut a, &mut b, &mut k, &mut d, 0);
        // The diagonals: each row goes around by one more than the row before
        b = [over(&b[0], &b[1]), over(&b[1], &b[0])];
        k.swap(0, 1);
        d = [over(&d[1], &d[0]), over(&d[0], &d[1])];
        quarter(&mut a, &mut b, &mut k, &mut d, 8);
        b = [over(&b[1], &b[0]), over(&b[0], &b[1])];
        k.swap(0, 1);
        d = [over(&d[0], &d[1]), over(&d[1], &d[0])];
    }
    [&a[0] ^ &k[0], &a[1] ^ &k[1], &b[0] ^ &d[0], &b[1] ^ &d[1]]
}

/// One step of BLAKE3. `a` says where the four cells of the state are (at a multiple of 32 bytes), `b` where the eight of the block are (at a multiple of 64), and the constant which slot has the
/// block's number (32 bits), its length (16) and its flags (16).
///
/// The steps of a round come in fours that don't touch each other, so a word has the numbers of two of them, one in each half.
fn blake3() -> Chip {
    let mut m = Cpu::new(Class::Blake, "blake3", 1);
    let (a, b) = (m.a(), m.b());
    let with = m.read(&(&m.frame ^ &m.k[0]) ^ SLOTS);
    let [at, block] = [a, b].map(|x| m.c.word(&x.shr(3)));
    let words: [Lin; 8] = std::array::from_fn(|i| m.read(&block ^ i as u64));
    let old: [Lin; 4] = std::array::from_fn(|_| m.c.input());
    let with = [
        with.shl(32).shr(32),
        &with.shl(16).shr(48) ^ &with.shr(48).shl(32),
    ];
    let new = blake3_rounds(&mut m.c, &words, &old, with);
    let on = m.on.mask(0);
    for (i, (old, new)) in old.iter().zip(&new).enumerate() {
        // Nothing in a row that says nothing
        let new = m.c.and(&on, new);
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

/// An access of the program that traps: a line that says so, whose last byte lies beyond the pages that there are. The access itself has no row then, since it has no cells. Inputs after what every row has
/// and three constants: whether it is a store.
fn fault() -> Chip {
    let mut store = Lin::default();
    let mut m = Cpu::of("fault", 3, |c| {
        store = c.input();
        c.assert_zero(&store.shr(1));
        &Lin::constant(Class::Load as u64) ^ &when(&store, Class::Load as u64 ^ Class::Store as u64)
    });
    let store = store.mask(0);
    let [load_marked, store_marked] =
        [LOAD_TRAPS, STORE_TRAPS].map(|bit| m.fields.bits(bit as usize, 1));
    let other = m.c.and(&store, &(&load_marked ^ &store_marked));
    m.c.assert_eq(&(&load_marked ^ &other), &m.on);
    // The number of bytes less one is where the class has it
    let of_load = m.fields.bits(24, 3);
    let other = m.c.and(&store, &(&of_load ^ &m.k[2]));
    let last = &of_load ^ &other;
    let a = m.a();
    let pages = m.read(Lin::constant(GLOBALS | GUEST_PAGES as u64));
    let at = m.c.add(&a, &m.k[0]);
    let end = m.c.add(&at, &last);
    let size = &pages.shl(16) ^ Space::Memory.base();
    let ones = u64::MAX;
    let beyond = m.c.add_carries(&end, &(&size ^ ones), &Lin::constant(1)).1;
    m.c.assert_eq(&beyond.shr(63), &m.on);
    m.ends(Ended::Trapped)
}

/// A call that would lie too deep: a line that begins one of a function of the program, by which its frame would be beyond the last one that the rules let calls have. Inputs after what every row has and
/// two constants: whether it is a direct call, and whether it is one through a table. Else it is an argument, which goes before either.
fn too_deep() -> Chip {
    let mut m = Cpu::of("too deep", 2, |c| {
        let kinds = [c.input(), c.input()];
        kinds.iter().for_each(|k| c.assert_zero(&k.shr(1)));
        c.assert_and(&kinds[0], &kinds[1], &Lin::default());
        let mut class = Lin::constant(Class::Put as u64);
        for (is, of) in kinds.iter().zip([Class::Call, Class::CallR]) {
            class = &class ^ &when(is, Class::Put as u64 ^ of as u64);
        }
        class
    });
    let bit = CALLS_DEEPER as usize;
    m.c.assert_eq(&m.fields.bits(bit, 1), &m.on);
    // They stand in the line where they stand in a frame's number too
    const { assert!(1 << DEEPER.start == FRAME) };
    let up_to = |bit: u32| m.fields.bits(0, bit as usize);
    let further = &up_to(DEEPER.end) ^ &up_to(DEEPER.start);
    let frame = m.c.add(&m.frame, &further);
    let beyond =
        m.c.add_carries(&frame, &Lin::constant(!GUEST_STACK.1), &Lin::constant(1));
    m.c.assert_eq(&beyond.1.shr(63), &m.on);
    m.ends(Ended::TooDeep)
}

/// A run that goes no further, wherever it is. Whoever closes it sees to it that by then it had cost more than it may: so the rules had ended it here or before, and nothing after that is part of what is
/// said of it. The module that closes runs can't be stopped itself: what comes then is the program's end once more, and what its lines cost is there only once. Inputs: on, pc, frame, time.
fn stopped() -> Chip {
    let mut c = Chip::new("stopped");
    let [on, pc, frame, time] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    let later = c.add(&time, &on.shl(TICK.ilog2() as usize));
    c.flush(false, tag::STATE, &on, vec![pc, frame.clone(), time]);
    let next = when(&on, Ended::Stopped.line() as u64);
    c.flush(true, tag::STATE, &on, vec![next, frame, later]);
    c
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

/// A constant that only a row has that says something: one that says nothing has to be zero on the bus.
fn when(on: &Lin, k: u64) -> Lin {
    let bits = (0..64).filter(|i| k >> i & 1 == 1);
    bits.fold(Lin::default(), |sum, i| &sum ^ &on.shl(i))
}

/// A line of a program that stays hidden: puts on the bus what the verifier does for one that it knows, and the words that it consists of in the program's file, which is read and hashed in the same run.
/// Inputs: on, which one, and its words.
///
/// It is the only place where these words can come from, and each is read as often as there is a cell for it: once. So there is one row for a line of the file. That there are no other lines follows from how
/// many the file has: the lines form a chain, and whoever closes the run says where that ends.
fn hidden_lines() -> Chip {
    let mut c = Chip::new("hidden lines");
    let [on, n] = std::array::from_fn(|_| c.input());
    let words: [Lin; LINE] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    let five = c.add(&n.shl(2), &n);
    let first = Space::Lines.first_cell() + HEADER as u64;
    for (i, w) in words.iter().enumerate() {
        let at = c.add(&five, &when(&on, first + i as u64));
        c.flush(true, tag::IMAGE, &on, vec![at, w.clone()]);
    }
    let [fields, class, k0, k1, k2] = words;
    let line = c.add(&n, &when(&on, GUEST_LINES as u64));
    c.flush(true, tag::COST, &on, vec![line.clone(), class.shr(8)]);
    let class = class.bits(0, 8);
    c.flush(
        true,
        tag::ROM,
        &on,
        vec![line, class, fields, k0, k1, k2, Lin::default()],
    );
    c
}

/// The same for a cell that isn't zero at first. Inputs: on, which one of the file, cell, value.
fn hidden_cells() -> Chip {
    let mut c = Chip::new("hidden cells");
    let [on, n, cell, value] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    let at = c.add(&n.shl(1), &when(&on, Space::Image.first_cell()));
    let next = c.add(&at, &on);
    c.flush(true, tag::IMAGE, &on, vec![at, cell.clone()]);
    c.flush(true, tag::IMAGE, &on, vec![next, value.clone()]);
    c.flush(true, tag::IMAGE, &on, vec![cell, value]);
    c
}

/// Where the spaces of a hidden program end, by the header of its file. Inputs: on, lines, cells, pages, most pages, length of the table.
fn hidden_ends() -> Chip {
    let mut c = Chip::new("hidden ends");
    let on = c.input();
    let header: [Lin; 5] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    for (i, w) in header.iter().enumerate() {
        let at = when(&on, Space::Lines.first_cell() + i as u64);
        c.flush(true, tag::IMAGE, &on, vec![at, w.clone()]);
    }
    let [lines, cells, pages, most, table] = header;
    // Every part of the file is filled up to 8 words
    let chain_end = |c: &mut Chip, end: Lin| {
        c.flush(false, tag::CHAIN, &on, vec![end, Lin::default()]);
    };
    let five = c.add(&lines.shl(2), &lines);
    for (space, before, words) in [
        (Space::Lines, HEADER as u64, five),
        (Space::Image, 0, cells.shl(1)),
    ] {
        let up = c.add(&words, &when(&on, space.first_cell() + before + 7));
        let up = c.word(&up);
        chain_end(&mut c, up.shr(3).shl(3));
    }
    let end = c.add(&table, &when(&on, Space::Table.first_cell()));
    chain_end(&mut c, end);
    let memory = |pages: &Lin| pages.shl(13);
    let first = when(&on, Space::Memory.first_cell());
    let end = c.add(&memory(&pages), &first);
    chain_end(&mut c, end.clone());
    // What can be added to the memory begins there
    let last = c.add(&end, &on.mask(0));
    c.flush(true, tag::GROWN_CHAIN, &on, vec![last]);
    let end = c.add(&memory(&most), &first);
    c.flush(false, tag::GROWN_CHAIN, &on, vec![end]);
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

const N_CHIPS: usize = Class::ALL.len() + 14;
const HIDDEN_LINES: usize = N_CHIPS - 14;
const HIDDEN_CELLS: usize = N_CHIPS - 13;
const HIDDEN_ENDS: usize = N_CHIPS - 12;
/// Those that give what the verifier would, if it knew the program.
pub const HIDDEN: std::ops::Range<usize> = HIDDEN_LINES..HIDDEN_ENDS + 1;
pub const BLIND: usize = N_CHIPS - 11;
const GROWN_CELLS: usize = N_CHIPS - 10;
const PAGES: usize = N_CHIPS - 9;
const CELLS: usize = N_CHIPS - 8;
const LINES: usize = N_CHIPS - 7;
const BROUGHT: usize = N_CHIPS - 6;
const LOAD_OVER: usize = N_CHIPS - 5;
const STORE_OVER: usize = N_CHIPS - 4;
const FAULT: usize = N_CHIPS - 3;
const TOO_DEEP: usize = N_CHIPS - 2;
const STOPPED: usize = N_CHIPS - 1;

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
        hidden_lines(),
        hidden_cells(),
        hidden_ends(),
        blind(),
        grown_cells(),
        pages(),
        cells(),
        lines(),
        brought(),
        memory(false, true),
        memory(true, true),
        fault(),
        too_deep(),
        stopped(),
    ]);
    out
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
    /// What the program's lines cost.
    pub fuel: u64,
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
    spaces: [Vec<Cell>; 14],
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

/// What the lines of a program cost, by how often each was read.
fn cost(unit: &Unit, reads: &[u64]) -> u64 {
    unit.lines.iter().zip(reads).map(|(i, n)| i.fuel * n).sum()
}

/// The words of a hidden program's file: where each lies, and what it is.
fn file_cells(unit: &Unit) -> impl Iterator<Item = (u64, u64)> {
    let words = |blocks: Vec<Block>| blocks.into_iter().flat_map(|b| b.0);
    let [lines, image] = unit.file().map(words);
    let n = [5, unit.lines.len() * LINE, unit.cells().count() * 2];
    let from = Space::Lines.first_cell();
    let header = (from..).zip(lines.clone()).take(n[0]);
    let lines = (from..).zip(lines).skip(HEADER).take(n[1]);
    header
        .chain(lines)
        .chain((Space::Image.first_cell()..).zip(image).take(n[2]))
}

/// A run of cells in order.
struct Span {
    start: u64,
    end: u64,
    /// Whether only the file of a hidden program says where it ends.
    by_file: bool,
}

/// What can be done with a program.
pub trait Runs {
    /// Runs the program. `input` has the first values of standard input and arguments.
    fn run(&self, input: &[(u64, u64)], max_steps: u64) -> Result<Run, Stop> {
        self.run_within(input, max_steps, u64::MAX)
    }
    /// The same, and it stops where the program has cost more than `max_fuel`.
    fn run_within(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64) -> Result<Run, Stop>;
    /// What the verifier puts on the bus for a run of this program that shows `shown`.
    fn boundary(&self, shown: &Shown) -> Boundary;
}

impl Runs for Program {
    fn run_within(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64) -> Result<Run, Stop> {
        let units: Vec<&Unit> = [&self.first].into_iter().chain(&self.guest).collect();
        let mut rows: Vec<Vec<u64>> = vec![vec![]; N_CHIPS];
        let mut m = Machine {
            slots: Slots::default(),
            globals: vec![],
            spaces: Default::default(),
        };
        // What isn't there at first or isn't zero, and where it is said
        let mut image: Vec<(u64, u64)> = units.iter().flat_map(|u| u.cells()).collect();
        image.extend(self.facts.iter().chain(input));
        if let (true, Some(guest)) = (self.hidden, &self.guest) {
            image.extend(file_cells(guest));
            let lines: Vec<u64> = guest.file()[0].iter().flat_map(|b| b.0).collect();
            for (n, words) in (0..guest.lines.len()).zip(lines[HEADER..].chunks(LINE)) {
                rows[HIDDEN_LINES].extend([1, n as u64]);
                rows[HIDDEN_LINES].extend(words);
            }
            for (n, (at, v)) in guest.cells().enumerate() {
                rows[HIDDEN_CELLS].extend([1, n as u64, at, v]);
            }
            rows[HIDDEN_ENDS].push(1);
            rows[HIDDEN_ENDS].extend(&lines[..5]);
        }
        for (at, v) in &image {
            *m.cell(*at) = Cell {
                value: *v,
                first: *v,
                time: 0,
            };
        }
        for (at, v) in input {
            rows[BROUGHT].extend([1, *at, *v]);
        }
        let image: std::collections::HashSet<u64> = image.into_iter().map(|(at, _)| at).collect();
        let mut born: Vec<u64> = vec![];
        let memory = self.memory();
        let own_end = Space::OwnMemory.first_cell() + self.first.memory_pages as u64 * 8192;
        let mut memory_end = memory.start;
        let mut reads: Vec<Vec<u64>> = units.iter().map(|u| vec![0; u.lines.len()]).collect();
        let mut shown = Shown::default();
        let begin = units[units.len() - 1];
        let (mut pc, mut frame, mut now, mut steps) = (begin.first_line, begin.stack.0, TICK, 0u64);
        let mut unit = units.len() - 1;
        // What the program's lines have cost so far, and whether it was stopped for that
        let (mut fuel, mut stopped) = (0u64, false);
        loop {
            if unit == 1 && !stopped {
                let more = [GUEST_FUEL, GUEST_CALLS].map(|g| m.cell(GLOBALS | g as u64).value);
                if more.iter().fold(fuel, |all, n| all.saturating_add(*n)) > max_fuel {
                    stopped = true;
                    rows[STOPPED].extend([1, pc as u64, frame, now]);
                    (pc, now) = (Ended::Stopped.line(), now + TICK);
                }
            }
            let within = |u: usize| pc.wrapping_sub(units[u].first_line) as usize;
            if units[unit].lines.get(within(unit)).is_none() && pc == 0 {
                // The program has settled
                unit = 0;
            }
            let Some(i) = units[unit].lines.get(within(unit)) else {
                let why = units[unit]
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
            let line = within(unit);
            let seen = reads[unit][line];
            reads[unit][line] += 1;
            fuel += if unit == 1 { i.fuel } else { 0 };
            let head = [1, pc as u64, frame, now, i.fields(), seen];
            let slot = |n: u32| SLOTS | frame | n as u64;
            let [k0, k1, k2] = i.c;
            let mut next = i.next;
            let mut next_frame = frame;
            macro_rules! row { ($chip:expr, $($part:expr),*) => { let r = &mut rows[$chip]; r.extend(head); $(r.extend($part);)* }; }
            let class = i.class as usize;
            // Where a call begins that lies too deep
            let kinds = [i.class == Class::Call, i.class == Class::CallR];
            if (kinds[0] || kinds[1] || i.class == Class::Put)
                && i.fields() >> CALLS_DEEPER & 1 == 1
            {
                let frames = i.fields() >> DEEPER.start & ((1 << DEEPER.len()) - 1);
                if frame + frames * FRAME >= GUEST_STACK.1 {
                    let r = &mut rows[TOO_DEEP];
                    r.extend([1, pc as u64, frame, now, i.fields(), seen, k0, k1]);
                    r.extend(kinds.map(u64::from));
                    (pc, now) = (Ended::TooDeep.line(), now + TICK);
                    continue;
                }
            }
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
                Class::FSum | Class::FMul => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let (x, y) = (a[0], b[0]);
                    if i.class == Class::FSum {
                        let d = m.write(slot(i.d), now + 2, float::sum_of(x, y, k0));
                        row!(class, [k0], a, b, [float::find_sum(x, y, k0)], d);
                    } else {
                        let d = m.write(slot(i.d), now + 2, float::product_of(x, y, k0));
                        row!(class, [k0], a, b, float::find_product(x, y, k0), d);
                    }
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
                    let (from, to) = units[unit].stack;
                    if !(from..to).contains(&next_frame) {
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
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let (at, from) = (a[0] >> 3, b[0] >> 3);
                    let block: [[u64; 2]; 8] =
                        std::array::from_fn(|i| m.read(from ^ i as u64, now + 2 + i as u64));
                    let old: [u64; 4] = std::array::from_fn(|i| m.cell(at ^ i as u64).value);
                    let mut state: [u32; 8] =
                        std::array::from_fn(|i| (old[i / 2] >> (32 * (i % 2))) as u32);
                    let bytes: Vec<u8> = block.iter().flat_map(|[v, _]| v.to_le_bytes()).collect();
                    sha2::block_api::compress256(&mut state, bytes.as_chunks::<64>().0);
                    let times: [u64; 4] = std::array::from_fn(|i| {
                        m.write(
                            at ^ i as u64,
                            now + 10 + i as u64,
                            state[2 * i] as u64 | (state[2 * i + 1] as u64) << 32,
                        )[1]
                    });
                    row!(class, a, b, block.concat(), old, times);
                }
                Class::Blake => {
                    let (a, b, w) = (
                        m.read(slot(i.a), now),
                        m.read(slot(i.b), now + 1),
                        m.read(slot(k0 as u32), now + 2),
                    );
                    let (at, from) = (a[0] >> 3, b[0] >> 3);
                    let block: [[u64; 2]; 8] =
                        std::array::from_fn(|i| m.read(from ^ i as u64, now + 3 + i as u64));
                    let old: [u64; 4] = std::array::from_fn(|i| m.cell(at ^ i as u64).value);
                    let mut state: [u32; 8] =
                        std::array::from_fn(|i| (old[i / 2] >> (32 * (i % 2))) as u32);
                    let bytes: Vec<u8> = block.iter().flat_map(|[v, _]| v.to_le_bytes()).collect();
                    let [len, flags] = [w[0] >> 32 & 0xffff, w[0] >> 48];
                    if len > 64 || flags > 0xff {
                        return Err(Stop::Trap("a step that BLAKE3 doesn't have".into()));
                    }
                    blake3::platform::Platform::detect().compress_in_place(
                        &mut state,
                        &bytes.as_chunks::<64>().0[0],
                        len as u8,
                        w[0] & 0xffff_ffff,
                        flags as u8,
                    );
                    let times: [u64; 4] = std::array::from_fn(|i| {
                        m.write(
                            at ^ i as u64,
                            now + 11 + i as u64,
                            state[2 * i] as u64 | (state[2 * i + 1] as u64) << 32,
                        )[1]
                    });
                    row!(class, [k0], a, b, w, block.concat(), old, times);
                }
                Class::Settle => {
                    let guest = &units[1];
                    let fuel = cost(guest, &reads[1]);
                    let end = guest.first_line as u64 + guest.lines.len() as u64;
                    let old = [m.write(SLOTS, now, fuel), m.write(SLOTS | 1, now + 1, end)];
                    row!(class, [fuel, end], old.concat());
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
                    let two = (at & 7) + (last & 7) > 7;
                    let mark = if store { STORE_TRAPS } else { LOAD_TRAPS };
                    let beyond =
                        at >> 56 == Space::Memory as u64 && at + (last & 7) >= memory_end << 3;
                    if beyond && i.fields() >> mark & 1 == 1 {
                        let pages = m.read(GLOBALS | GUEST_PAGES as u64, now + 1);
                        row!(FAULT, i.c, [store as u64], a, pages);
                        (pc, now) = (Ended::Trapped.line(), now + TICK);
                        continue;
                    }
                    if beyond || at >> 56 == Space::OwnMemory as u64 && at + last >= own_end << 3 {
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

        for (unit, reads) in units.iter().zip(&reads) {
            let mut before = 0;
            for (line, (i, reads)) in (unit.first_line..).zip(unit.lines.iter().zip(reads)) {
                rows[LINES].push(1);
                rows[LINES].extend(i.tuple(line, *reads));
                rows[LINES].extend([i.fuel, before]);
                before += reads * i.fuel;
            }
        }
        shown.fuel = cost(&self.first, &reads[0]);
        for Span { start, end, .. } in self.spaces() {
            let (mut last, mut last_used) = (start - 1, 0);
            let slots = m
                .slots
                .0
                .iter()
                .enumerate()
                .filter_map(|(k, b)| Some((k * BLOCK, &b.as_ref()?[..])))
                .filter(|(k, _)| start >> 60 == 1 && *k as u64 >= start - SLOTS)
                .map(|(k, b)| (k - (start - SLOTS) as usize, b));
            // Slots come from where the space begins, all others from the first of their kind
            let within = if start >> 60 == 2 {
                (start - GLOBALS) as usize
            } else {
                0
            };
            let blocks: Vec<(usize, &[Cell])> = match start >> 60 {
                1 => slots.collect(),
                2 => vec![(0, &m.globals)],
                _ => vec![(0, &m.spaces[(start >> 53) as usize])],
            };
            let cells = blocks
                .into_iter()
                .flat_map(|(first, b)| b.iter().enumerate().map(move |(i, c)| (first + i, c)));
            for (i, c) in cells
                .skip_while(|(i, _)| *i < within)
                .take_while(|(i, _)| *i < within + (end - start) as usize)
            {
                let at = start - within as u64 + i as u64;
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
        let Span { start, end, .. } = memory;
        let first_page = (start - Space::Memory.first_cell()) as usize / 8192;
        let mut last = start - 1;
        let mut lookups = vec![0; born.len()];
        for (i, c) in m.spaces[Space::Memory as usize]
            .iter()
            .enumerate()
            .skip(first_page * 8192)
            .take(born.len() * 8192)
        {
            let page = i / 8192 - first_page;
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
        if self.has_memory() {
            rows[GROWN_CELLS].extend([1, 0, end, last, 0, 0, 0, 0]);
        }
        for (page, (since, lookups)) in born.iter().zip(lookups).enumerate() {
            rows[PAGES].extend([
                1,
                (1 << 40) + first_page as u64 + page as u64,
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
            fuel,
            rows,
            logs,
        })
    }

    fn boundary(&self, shown: &Shown) -> Boundary {
        let mut b = Boundary::default();
        let known: Vec<&Unit> = [&self.first]
            .into_iter()
            .chain(self.guest.as_ref().filter(|_| !self.hidden))
            .collect();
        let closed = self.hidden || self.guest.is_some();
        let (line, frame) = if closed {
            (GUEST_LINES, GUEST_STACK.0)
        } else {
            (self.first.first_line, self.first.stack.0)
        };
        b.push.push((tag::STATE, vec![line as u64, frame, TICK]));
        b.pull.push((tag::END, vec![]));
        b.push.push((tag::FUEL, vec![0, 0]));
        b.pull
            .push((tag::FUEL, vec![self.first.lines.len() as u64, shown.fuel]));
        if closed {
            // Whoever closes the run is told what comes at the end
            b.push.push((tag::FUEL, vec![GUEST_LINES as u64, 0]));
        }
        for unit in &known {
            for (line, i) in (unit.first_line..).zip(&unit.lines) {
                b.push.push((tag::ROM, i.tuple(line, 0)));
                b.push.push((tag::COST, vec![line as u64, i.fuel]));
            }
        }
        for s in self.spaces() {
            b.push.push((tag::CHAIN, vec![s.start - 1, 0]));
            if !s.by_file {
                b.pull.push((tag::CHAIN, vec![s.end, 0]));
            }
        }
        if self.has_memory() && !self.hidden {
            let s = self.memory();
            b.push.push((tag::GROWN_CHAIN, vec![s.start - 1]));
            b.pull.push((tag::GROWN_CHAIN, vec![s.end]));
        }
        let cells = known.iter().flat_map(|u| u.cells());
        b.push.extend(
            cells
                .chain(self.facts.iter().copied())
                .map(|(at, v)| (tag::IMAGE, vec![at, v])),
        );
        b.pull
            .extend(shown.values.iter().map(|(k, v)| (tag::SHOWN, vec![*k, *v])));
        b
    }
}

trait Spaces {
    fn has_memory(&self) -> bool;
    fn memory(&self) -> Span;
    fn spaces(&self) -> Vec<Span>;
}
impl Spaces for Program {
    /// Whether there is a program, and not only what closes runs.
    fn has_memory(&self) -> bool {
        self.hidden || self.guest.is_some() || !self.first.own
    }

    /// The cells of its memory that aren't there at first.
    fn memory(&self) -> Span {
        let unit = self.guest.as_ref().or(Some(&self.first).filter(|u| !u.own));
        let [from, to] = unit.map_or([0; 2], |u| [u.memory_pages, u.max_pages]);
        let at = |pages: u32| Space::Memory.first_cell() + pages as u64 * 8192;
        Span {
            start: at(from),
            end: at(to),
            by_file: self.hidden,
        }
    }

    /// The first and the last cell, exclusive, of every space.
    fn spaces(&self) -> Vec<Span> {
        let mut all = vec![];
        let mut span = |start: u64, cells: u64, by_file: bool| {
            all.push(Span {
                start,
                end: start + cells,
                by_file,
            })
        };
        let most = 1 << 32;
        let slots = |(from, to): (u64, u64)| (SLOTS + from, to - from);
        for s in [Space::Stdin, Space::Args, Space::Stdout, Space::Stderr] {
            span(s.first_cell(), most, false);
        }
        let first = &self.first;
        let (at, n) = slots(first.stack);
        span(at, n, false);
        span(GLOBALS, first.globals.len() as u64, false);
        if first.own {
            let pages = first.memory_pages as u64;
            span(Space::OwnMemory.first_cell(), pages * 8192, false);
            span(Space::OwnTable.first_cell(), first.table_len, false);
            span(Space::Facts.first_cell(), 1 << 10, false);
            span(Space::Request.first_cell(), most, false);
            // Those of a program, though there may be none
            let (at, n) = slots(GUEST_STACK);
            span(at, n, false);
            let at = GLOBALS + GUEST_GLOBALS as u64;
            span(at, GUEST_ROOM as u64, false);
        }
        if self.has_memory() {
            let guest = self.guest.as_ref().or(Some(first).filter(|u| !u.own));
            let [pages, table] = guest.map_or([0; 2], |u| [u.memory_pages as u64, u.table_len]);
            span(Space::Memory.first_cell(), pages * 8192, self.hidden);
            span(Space::Table.first_cell(), table, self.hidden);
            if self.hidden {
                let words = self
                    .guest
                    .as_ref()
                    .map_or([0; 2], |u| u.file().map(|part| part.len() as u64 * 8));
                span(Space::Lines.first_cell(), words[0], true);
                span(Space::Image.first_cell(), words[1], true);
            }
        }
        all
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
pub const LEAST: usize = 3;

fn words(chips: &[Chip], sizes: &[Option<usize>]) -> usize {
    let each = chips.iter().zip(sizes);
    each.map(|(c, log)| log.map_or(0, |log| c.n_words() << log))
        .sum()
}

impl Shards<'_> {
    pub fn count(&self) -> usize {
        self.blinds.len().max(1)
    }
    /// Of the tables of each.
    pub fn words(&self) -> usize {
        words(&chips(), &self.sizes)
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
        self.split_into(n, self.sizes(n), rng)
    }

    /// The same with tables of these sizes, which have to have room for the rows.
    pub fn split_into(
        &self,
        n: usize,
        sizes: Vec<Option<usize>>,
        rng: &mut impl CryptoRng,
    ) -> Shards<'_> {
        let blind = |_| std::array::from_fn(|_| rng.next_u64());
        Shards {
            run: self,
            sizes,
            blinds: (0..if n > 1 { n } else { 0 }).map(blind).collect(),
        }
    }

    /// As few shards as there can be with at most so many words in the tables of each.
    pub fn shards(&self, most: usize, rng: &mut impl CryptoRng) -> Shards<'_> {
        let chips = chips();
        // At some point only the smallest tables are left
        let n = (1..1 << 16)
            .find(|n| words(&chips, &self.sizes(*n)) <= most)
            .unwrap_or(1 << 16);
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
