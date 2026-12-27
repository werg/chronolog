//! The machine: its instructions, one chip for each class of them, and the executor that runs a program and writes down the rows.
//!
//! A function's stack slots are registers. Everything that keeps a value (slots, globals, linear memory, input and output) is one memory of 64-bit cells, and every access takes a cell's last value and
//! time from the bus and puts the new ones there. A row says where the next instruction is, so there are no jumps, and an instruction's fuel goes into the word that says the time.

pub use chronolog_wasm_lower::program::*;
use std::sync::LazyLock;

use rand::CryptoRng;

use crate::{
    bus::Boundary,
    chip::{Chip, Columns, Lin},
    float,
    wide::PinSize,
};

/// The tag of [`Run::claims`] on the bus.
pub const CLAIMED: u64 = tag::CLAIM;
/// What a tuple is about.
pub(crate) mod tag {
    pub const STATE: u64 = 1; // pc, frame, time
    pub const ROM: u64 = 2; // line, class, fields, three constants, how often it was read
    pub const MEM: u64 = 3; // cell, value, time
    pub const CHAIN: u64 = 4; // cell, whether it is one or only the end, whether it's of memory that wasn't there at first: those have a chain of their own, and nothing in the second word
    pub const IMAGE: u64 = 5; // cell, first value
    pub const FILE: u64 = 6; // which line of a hidden program's file comes next
    pub const SHOWN: u64 = 8; // key, value
    pub const END: u64 = 9;
    pub const GROWN: u64 = 10; // page, since when
    pub const BORN: u64 = 11; // page, since when, how often it was looked up
    pub const BLIND: u64 = 13; // random numbers, from one shard to the next
    pub const BIRTH: u64 = 14; // the region that another begins as, that one, as of when, how often it was looked up
    pub const CLAIM: u64 = 16; // what another proof has to show: of what kind, for whom, and the name of its run. Only a fold takes it
    pub const KNOWN: u64 = 17; // the place of a module, and which row of its cells comes next
    pub const LINEAGE: u64 = 15; // the region that was born last, of those of its kind
}

/// Between one instruction and the next. A row has as many accesses at most.
pub const TICK: u64 = 16;
/// When a run begins. Earlier times are left for whoever begins as a program was before anything ran: each number of an owner is less than this, and so a time of its own.
pub const START: u64 = NUMBERS;
/// Fewer steps than this has a run, with those that would fit before [`START`]. The time has no room for more below the fuel, so whoever verifies counts the rows that there can be ([`steps`]).
pub const MOST_STEPS: u64 = (1 << FUEL_BIT) / TICK;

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
        self.slot_of(&self.fields.bits(12 * field, 12))
    }
    /// Whose memory the frame has says nothing of its slots.
    fn slot_of(&self, slot: &Lin) -> Lin {
        &(&self.frame.bits(0, MEMORY as usize) ^ slot) ^ SLOTS
    }
    /// The number of the memory that the frame has, from this bit on.
    fn memory(&self, to: usize) -> Lin {
        // What lies above and below is dropped in one shift each, and nothing may be shifted three times: so what comes with it from below is taken away again
        let from = |above: usize| self.frame.shl(above).shr(above + MEMORY as usize - to);
        &from(64 - PROGRAM.ilog2() as usize) ^ &from(64 - MEMORY as usize)
    }
    fn next(&self) -> Lin {
        self.here(&self.fields.bits(36, LINE_BITS as usize))
    }
    /// The line with this number in the module that the row is in.
    fn here(&self, line: &Lin) -> Lin {
        &module_of(&self.pc) ^ line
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
    fn go(self, next: Lin, frame: Lin) -> Chip {
        let fuel = self.fields.shr(60).shl(FUEL_BIT as usize);
        self.go_for(next, frame, fuel)
    }
    /// `fuel`: what the row costs, as it is added to the time.
    fn go_for(mut self, next: Lin, frame: Lin, fuel: Lin) -> Chip {
        let later = self.later(&fuel);
        self.go_at(next, frame, later)
    }
    /// The time after a row that costs so much.
    fn later(&mut self, fuel: &Lin) -> Lin {
        let step = &self.on.shl(TICK.ilog2() as usize) ^ fuel;
        let (later, over) = self.c.add_carries(&self.time, &step, &Lin::default());
        self.c.assert_zero(&over.shr(63));
        later
    }
    fn go_at(mut self, next: Lin, frame: Lin, later: Lin) -> Chip {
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
        let next = self.here(&when(&self.on, how.line() as u64));
        let frame = self.frame.clone();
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

/// Where the lines of the module begin that this one is of.
fn module_of(pc: &Lin) -> Lin {
    pc.shr(LINE_BITS as usize).shl(LINE_BITS as usize)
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
            // Constant: which sum or comparison, by `float::sum`. The prover brings along how it comes about
            let mut m = Cpu::new(class, "float sum", 1);
            let (a, b) = (m.a(), m.b());
            let found = m.c.input_or(float::find_sum(0, 0, 0));
            let k = m.k[0].clone();
            let [v, other_way] = float::sum(&mut m.c, &a, &b, &k, &found);
            m.write(m.slot(1), &v);
            let (next, frame) = (&m.next() ^ &other_way, m.frame.clone());
            m.go(next, frame)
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
            let which = m.read(m.slot_of(&m.k[0]));
            let set = m.c.add_carries(&which, &ones, &zero).1;
            let change = m.c.and(&set.top(), &(&a ^ &b));
            m.d(&(&b ^ &change))
        }
        Put | Get => {
            // Constants: a cell, and what of the frame's word is added to it. The five bits on top of that word say here which module the line is in, for globals that a library has beside the program's
            let mut m = Cpu::new(class, if class == Put { "put" } else { "get" }, 2);
            let word = &m.frame ^ &m.pc.shr(LINE_BITS as usize).shl(MODULE as usize);
            let word = m.c.and(&word, &m.k[1]);
            let module = word.shr(MODULE as usize);
            let base = &word ^ &(&module.shl(MODULE as usize) ^ &module.shl(MODULE_GLOBALS as usize));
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
                // It may be in another module: line(24) | nothing(16) | module(12) | frame(12)
                // The module's bits are moved to where they belong with what is below them, and that is taken off again: a word has two shifts at most
                let below = LINE_BITS as usize;
                let module = &v.shl(12).shr(64 - below - 12) ^ &v.shl(64 - ENTRY_MODULE as usize).shr(64 - below);
                let line = &v.bits(0, below) ^ &module;
                (line, v.shr(FRAME.ilog2() as usize + ENTRY_MODULE as usize).shl(FRAME.ilog2() as usize))
            };
            let frame = m.c.add(&m.frame, &step);
            let back = m.here(&m.k[0]);
            // A step changes nothing above the place, so what doesn't say where a slot is comes from the caller's frame
            let above = &m.frame ^ &m.frame.bits(0, MEMORY as usize);
            m.write(&(&frame ^ &above) ^ (SLOTS | RETURN as u64), &back);
            m.go(next, frame)
        }
        Ret => {
            // Constant: how far the frame before is. Where to is what the line of the call wrote, and nothing else writes there
            let mut m = Cpu::new(class, "return", 1);
            let back = m.a();
            let frame = m.c.add(&m.frame, &m.k[0]);
            m.go(back, frame)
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
        Look => {
            // Constants: which bits of the time and of the frame's word, and what it costs beside
            let mut m = Cpu::new(class, "look", 3);
            let k = m.k.clone();
            let time = m.c.and(&m.time, &k[0]);
            let frame = m.c.and(&m.frame, &k[1]);
            m.write(m.slot(1), &(&time ^ &frame));
            let (next, frame) = (m.next(), m.frame.clone());
            m.go_for(next, frame, k[2].clone())
        }
        Pay => {
            let mut m = Cpu::new(class, "pay", 0);
            let a = m.a();
            m.c.assert_zero(&a.shr(64 - FUEL_BIT as usize));
            let (next, frame) = (m.next(), m.frame.clone());
            m.go_for(next, frame, a.shl(FUEL_BIT as usize))
        }
        Due => {
            // Constants: the cell that says when, where to go then, and what it costs beside
            let mut m = Cpu::new(class, "due", 3);
            let due = m.read(m.k[0].clone());
            let fuel = &m.fields.shr(60).shl(FUEL_BIT as usize) ^ &m.k[2];
            let later = m.later(&fuel);
            let reached = m.c.add_carries(&later, &(&due ^ u64::MAX), &Lin::constant(1)).1;
            let change = m.c.and(&reached.top(), &m.k[1]);
            let (next, frame) = (&m.next() ^ &change, m.frame.clone());
            m.go_at(next, frame, later)
        }
        Go => {
            // Only the system has such lines: it goes to a program, or on where it was itself
            let mut m = Cpu::new(class, "go", 0);
            let (a, b) = (m.a(), m.b());
            m.go(a, b)
        }
        Claim => {
            // Only the system has such lines, for whose words the lowest bits of the address are zero
            let mut m = Cpu::new(class, "claim", 0);
            let (kind, at) = (m.a(), m.b());
            let words: Vec<Lin> = (0..8).map(|i| m.read(&at.shr(3) ^ i)).collect();
            let what = [kind].into_iter().chain(words).collect();
            m.c.flush(true, tag::CLAIM, &m.on, what);
            m.on()
        }
        Bear => {
            // Only the system has such lines, and each region begins once
            let mut m = Cpu::new(class, "bear", 1);
            let (from, to) = (m.a(), m.b());
            let at = m.read(m.slot_of(&m.k[0]));
            let (before, lookups) = (m.c.input(), m.c.input());
            // It lies above the one that was born before it, and so apart from all of them, since both begin where a region does
            let later = m.c.add_carries(&to, &(&before ^ u64::MAX), &zero).1;
            m.c.assert_eq(&later.shr(63), &m.on);
            for region in [&from, &to] {
                m.c.assert_zero(&region.bits(0, REGION as usize));
            }
            m.c.flush(false, tag::LINEAGE, &m.on, vec![before]);
            m.c.flush(true, tag::LINEAGE, &m.on, vec![to.clone()]);
            for (push, lookups) in [(true, zero), (false, lookups)] {
                let words = vec![from.clone(), to.clone(), at.clone(), lookups];
                m.c.flush(push, tag::BIRTH, &m.on, words);
            }
            m.on()
        }
        Rest => {
            // A link in the chain of cells that opens none. Links only rise and exactly one crosses each place in a memory, so none is left that could open a cell from `first` to `last`
            // (docs/WASM_NATIVE_SECURITY.md, "Cells that nobody opened")
            let mut m = Cpu::new(class, "rest", 1);
            let (first, last) = (m.a(), m.b());
            let added = m.read(m.slot_of(&m.k[0]));
            let [before, before_used] = std::array::from_fn(|_| m.c.input());
            let later = m.c.add_carries(&first, &(&before ^ u64::MAX), &zero).1;
            m.c.assert_eq(&later.shr(63), &m.on);
            let later = m.c.add_carries(&last, &(&first ^ u64::MAX), &m.on).1;
            m.c.assert_eq(&later.shr(63), &m.on);
            // It is in one of the two chains
            m.c.assert_and(&added, &(&m.on ^ u64::MAX), &zero);
            let on = m.on.clone();
            m.c.flush(false, tag::CHAIN, &on, vec![before, before_used, added.clone()]);
            m.c.flush(true, tag::CHAIN, &on, vec![last, &on ^ &added, added]);
            m.on()
        }
        Settle => {
            // The program goes no further, and another begins in the first of all frames, with three things in its first slots: the time, the line and the frame that this comes from
            let mut m = Cpu::new(class, "settle", 0);
            let left = [m.time.clone(), m.pc.clone(), m.frame.clone()];
            for (i, v) in left.iter().enumerate() {
                m.write(Lin::constant(SLOTS | i as u64), v);
            }
            // To the first line of all: what the line says is left out, and the module that it is in too
            m.go(zero.clone(), zero)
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
pub(crate) fn blake3_rounds(
    c: &mut Chip,
    words: &[Lin; 8],
    old: &[Lin; 4],
    with: [Lin; 2],
) -> [Lin; 4] {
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
    let with = m.read(m.slot_of(&m.k[0]));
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
    // Whose memory it is
    let whose =
        m.c.and(&at.mask(WINDOW as usize), &m.memory(WINDOW as usize + 1));
    let at = &at ^ &whose;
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
    let pages = m.read(&m.memory(MEMORY as usize) ^ (GLOBALS | GUEST_PAGES as u64));
    let at = m.c.add(&a, &m.k[0]);
    let end = m.c.add(&at, &last);
    let size = &pages.shl(16) ^ (Space::Memory.base() | 1 << WINDOW);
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
    let frame = m.c.add(&m.frame.bits(0, PLACE as usize), &further);
    let beyond =
        m.c.add_carries(&frame, &Lin::constant(!GUEST_STACK.1), &Lin::constant(1));
    m.c.assert_eq(&beyond.1.shr(63), &m.on);
    m.ends(Ended::TooDeep)
}

/// A run that goes no further, wherever it is. Whoever closes it sees to it that by then it had cost more than it may: so the rules had ended it here or before, and nothing after that is part of what is
/// said of it. Only a program can be stopped so, which its frame says. Inputs: on, pc, frame, time.
fn stopped() -> Chip {
    let mut c = Chip::new("stopped");
    let [on, pc, frame, time] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    c.assert_eq(&frame.bits(PROGRAM.ilog2() as usize, 1), &on);
    let later = c.add(&time, &on.shl(TICK.ilog2() as usize));
    let module = module_of(&pc);
    c.flush(false, tag::STATE, &on, vec![pc, frame.clone(), time]);
    let next = &module ^ &when(&on, Ended::Stopped.line() as u64);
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
    c.flush(false, tag::CHAIN, &on, vec![before, before_used, Lin::default()]);
    c.flush(true, tag::CHAIN, &on, vec![cell.clone(), used.clone(), Lin::default()]);
    c.flush(
        true,
        tag::MEM,
        &used,
        vec![cell.clone(), first.clone(), Lin::default()],
    );
    c.flush(false, tag::MEM, &used, vec![cell.clone(), last, time]);
    // A frame that lies too deep has no slots. The end of a space is no slot, and has the next bit
    c.assert_and(
        &cell.bits(SLOTS.ilog2() as usize, 1),
        &cell.bits(PLACE as usize - 1, 1),
        &Lin::default(),
    );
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
    c.flush(false, tag::CHAIN, &on, vec![before, Lin::default(), on.clone()]);
    c.flush(true, tag::CHAIN, &on, vec![cell.clone(), Lin::default(), on.clone()]);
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

/// A cell of a region that begins as another one was: its first value is what the same cell of that one had then, which is read there and then as everybody reads. Inputs: on, the two regions, when, which cell
/// of them, its value, the time before that it was used there, its last value and time here, lookups before.
///
/// No cell gets two beginnings by it. Both would read the same cell at the same time, and what a cell's accesses form is one line of rising times, if it has one beginning itself. Nor does one that has another
/// beginning: the verifier's spaces have no cell of a region that begins so, and a page that was added there wasn't in the other one then.
fn inherited() -> Chip {
    let mut c = Chip::new("inherited");
    let [on, from, to, at, low, value, before, last, time, seen] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    c.assert_zero(&low.shr(REGION as usize));
    let more = c.add_carries(&seen, &Lin::default(), &on).0;
    for (push, seen) in [(false, seen), (true, more)] {
        let words = vec![from.clone(), to.clone(), at.clone(), seen];
        c.flush(push, tag::BIRTH, &on, words);
    }
    let later = c.add_carries(&at, &(&before ^ u64::MAX), &Lin::default()).1;
    c.assert_eq(&later.shr(63), &on);
    let [there, here] = [from, to].map(|region| &region ^ &low);
    c.flush(false, tag::MEM, &on, vec![there.clone(), value.clone(), before]);
    c.flush(true, tag::MEM, &on, vec![there, value.clone(), at.clone()]);
    c.flush(true, tag::MEM, &on, vec![here.clone(), value, at]);
    c.flush(false, tag::MEM, &on, vec![here, last, time]);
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

/// What a line's tuple has in place of how often it was read when it leaves for [`lines`]. No run reads a line so often.
const TAKEN: u64 = 1 << 63;

/// Every line that a run reads, with how often it was read. Inputs: on, line, class, fields, three constants, reads.
///
/// Whoever gives the program puts each of its lines on the bus once, unread, and takes it off again as it is, or [`TAKEN`] where it is read. This table gives back what was taken. It could give a line that
/// there isn't, but only as a taken one: it would have to be taken off as a taken one again, and here nothing is, while those who give the program take only its own lines. This rests on the bus being a
/// product, which counts how many of a tuple there are.
fn lines() -> Chip {
    let mut c = Chip::new("lines");
    let [on, line, class, fields, k0, k1, k2, reads] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    c.assert_zero(&reads.shr(63));
    for (push, reads) in [(true, on.shl(63)), (false, reads)] {
        let mut words = [&line, &class, &fields, &k0, &k1, &k2].map(Lin::clone).to_vec();
        words.push(reads);
        c.flush(push, tag::ROM, &on, words);
    }
    c
}

/// The lines of a program that all know, `PER_ROW` in each row and all of them pinned. The input has a bit for each line of the row: whether the run reads it.
fn known_lines() -> Chip {
    let mut c = Chip::new("known lines");
    let read = c.input();
    let on = Lin::constant(1);
    for i in 0..PER_ROW {
        let line: [Lin; 6] = std::array::from_fn(|_| c.pinned());
        for (push, reads) in [(true, Lin::default()), (false, read.shr(i).shl(63))] {
            let words = line.iter().cloned().chain([reads]).collect();
            c.flush(push, tag::ROM, &on, words);
        }
    }
    c.finish()
}

/// Always the same number, so that the tables of two programs differ in nothing but how many rows they have. Of 256 words this leaves four empty: what is committed to has to be as large as what is
/// pinned, so with 64 the smallest proofs of a program with 328,000 lines would be twice as large.
const PER_ROW: usize = 42;

/// The table of a program's known lines: the chip, how many rows it has as a power of two, and what is pinned.
pub struct KnownLines {
    pub chip: Chip,
    pub log_rows: usize,
    pub pins: Vec<u64>,
    /// Of what is pinned.
    pub hash: [u8; 32],
    /// The first line and how many there are, of each module.
    units: Vec<(u64, usize)>,
}
impl KnownLines {
    /// How much the tables beside it have to take, as a power of two of words: they need as many rows of their array as this one has.
    pub fn log_words(&self) -> usize {
        PinSize::of_tables(&[(6 * PER_ROW) << self.log_rows])
    }

    pub fn new(program: &Program) -> Self {
        let mut words: Vec<u64> = vec![];
        let mut units = vec![];
        for unit in program.known() {
            units.push((unit.first_line(), unit.lines.len()));
            for (line, i) in (unit.first_line()..).zip(&unit.lines) {
                words.extend(&i.tuple(line, 0)[..6]);
            }
        }
        let n = words.len() / 6;
        let log_rows = (n.div_ceil(PER_ROW).next_power_of_two().ilog2() as usize).max(LEAST);
        // What is left over has the last line again: another copy of one is one of the program's as well
        let last = words[words.len() - 6..].to_vec();
        let pins = words.into_iter().chain(last.into_iter().cycle());
        let pins: Vec<u64> = pins.take(6 * PER_ROW << log_rows).collect();
        let mut hash = blake3::Hasher::new();
        pins.iter().for_each(|w| {
            hash.update(&w.to_le_bytes());
        });
        Self {
            chip: known_lines(),
            log_rows,
            hash: hash.finalize().into(),
            pins,
            units,
        }
    }

    /// Its columns in the first of a run's shards, and in the others, where no line is read.
    pub fn columns(&self, run: &Run, shard: usize) -> Columns {
        let mut read = vec![0; 1 << self.log_rows];
        let lines = if shard == 0 {
            run.lines_read()
        } else {
            vec![]
        };
        for line in lines {
            let mut before = 0;
            for (first, n) in &self.units {
                let at = usize::try_from(line.wrapping_sub(*first)).unwrap_or(usize::MAX);
                if at < *n {
                    let at = before + at;
                    read[at / PER_ROW] |= 1 << (at % PER_ROW);
                }
                before += n;
            }
        }
        self.chip.fill_pinned(&self.pins, &read, self.log_rows)
    }
}

/// A constant that only a row has that says something: one that says nothing has to be zero on the bus.
fn when(on: &Lin, k: u64) -> Lin {
    let bits = (0..64).filter(|i| k >> i & 1 == 1);
    bits.fold(Lin::default(), |sum, i| &sum ^ &on.shl(i))
}

/// A line of a program that stays hidden: puts on the bus what the verifier does for one that it knows, and the words that it consists of in the program's file, which is read and hashed in the same run.
/// Inputs: on, which one, its words, and whether the run reads it.
///
/// It is the only place where these words can come from, and each is read as often as there is a cell for it: once. So there is one row for a line of the file. That there are no other lines follows from how
/// many the file has: the rows form a chain, and the file's header says where that ends.
fn hidden_lines() -> Chip {
    let mut c = Chip::new("hidden lines");
    let [on, n] = std::array::from_fn(|_| c.input());
    let words: [Lin; LINE] = std::array::from_fn(|_| c.input());
    let read = c.input();
    c.assert_zero(&on.shr(1));
    let five = c.add(&n.shl(2), &n);
    let first = Space::Lines.first_cell() + HEADER as u64;
    for (i, w) in words.iter().enumerate() {
        let at = c.add(&five, &when(&on, first + i as u64));
        c.flush(true, tag::IMAGE, &on, vec![at, w.clone()]);
    }
    let [fields, class, k0, k1, k2] = words;
    let line = c.add(&n, &when(&on, GUEST_LINES));
    let next = c.add(&n, &on);
    c.flush(false, tag::FILE, &on, vec![n]);
    c.flush(true, tag::FILE, &on, vec![next]);
    for (push, reads) in [(true, Lin::default()), (false, read.shl(63))] {
        let words = [&line, &class, &fields, &k0, &k1, &k2].map(Lin::clone);
        let words = words.into_iter().chain([reads]).collect();
        c.flush(push, tag::ROM, &on, words);
    }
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
    c.flush(true, tag::FILE, &on, vec![Lin::default()]);
    c.flush(false, tag::FILE, &on, vec![lines.clone()]);
    // Every part of the file is filled up to 8 words
    let chain_end = |c: &mut Chip, end: Lin| {
        c.flush(false, tag::CHAIN, &on, vec![end, Lin::default(), Lin::default()]);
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
    for half in [0, WHERE_CELLS] {
        let end = c.add(&table, &when(&on, tables_of(ALONE) + half));
        chain_end(&mut c, end);
    }
    let memory = |pages: &Lin| pages.shl(13);
    let first = when(&on, memory_of(ALONE));
    let end = c.add(&memory(&pages), &first);
    chain_end(&mut c, end.clone());
    // What can be added to the memory begins there
    let last = c.add(&end, &on.mask(0));
    c.flush(true, tag::CHAIN, &on, vec![last, Lin::default(), on.clone()]);
    let end = c.add(&memory(&most), &first);
    c.flush(false, tag::CHAIN, &on, vec![end, Lin::default(), on.clone()]);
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

const N_CHIPS: usize = Class::ALL.len() + 15;
const INHERITED: usize = N_CHIPS - 15;
const HIDDEN_LINES: usize = N_CHIPS - 14;
const HIDDEN_CELLS: usize = N_CHIPS - 13;
const HIDDEN_ENDS: usize = N_CHIPS - 12;
/// Those that give what the verifier would, if it knew the program.
pub const HIDDEN: std::ops::Range<usize> = HIDDEN_LINES..HIDDEN_ENDS + 1;
pub const BLIND: usize = N_CHIPS - 11;
const GROWN_CELLS: usize = N_CHIPS - 10;
const PAGES: usize = N_CHIPS - 9;
const CELLS: usize = N_CHIPS - 8;
pub const LINES: usize = N_CHIPS - 7;
const BROUGHT: usize = N_CHIPS - 6;
const LOAD_OVER: usize = N_CHIPS - 5;
const STORE_OVER: usize = N_CHIPS - 4;
const FAULT: usize = N_CHIPS - 3;
const TOO_DEEP: usize = N_CHIPS - 2;
const STOPPED: usize = N_CHIPS - 1;

/// All chips, in the order of a proof's tables. To put them together takes some milliseconds, so that's done once.
pub fn chips() -> Vec<Chip> {
    static ALL: LazyLock<Vec<Chip>> = LazyLock::new(all_chips);
    ALL.clone()
}

fn all_chips() -> Vec<Chip> {
    let mut out: Vec<Chip> = Class::ALL
        .iter()
        .map(|class| match class {
            Class::Load => memory(false, false),
            Class::Store => memory(true, false),
            other => chip(*other),
        })
        .collect();
    out.extend([
        inherited(),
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
    /// What has to be seen to before anybody uses it: [`UNBORN`], and which of the plan's cells it is, from 1 on.
    odd: u32,
}
/// It lies in a region that begins as another was, and nobody has used it so far.
const UNBORN: u32 = 1 << 31;

/// A region that begins as another one was.
#[derive(Clone)]
struct Birth {
    from: u64,
    to: u64,
    at: u64,
    /// Where the row of its line has how often it is looked up.
    counted: usize,
    lookups: u64,
}

/// Which cells are read for others, and when, in the order of time. A run finds out what it inherits as it goes, and then these reads belong to where it was before: so it runs twice.
type Plan = std::sync::Arc<Vec<(u64, Vec<u64>)>>;

/// For tests: a prover that goes against one row. All else in its rows fits to that.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    /// The cell of a region begins with what the other one has there when this one first uses it.
    Late(u64),
    /// It begins as if nobody had ever used it.
    Fresh(u64),
    /// This one of all places that end turns, by their order in the run, does the opposite.
    Turn(usize),
    /// Regions may be born again.
    Twice,
    /// Cells may be opened that nobody opens, by one of the program's own lines.
    Opened,
}

#[derive(Clone)]
pub struct Run {
    pub shown: Shown,
    /// What it takes from other proofs, in the order in which it asked: of what kind (1: as `zk_verify` takes them), four words of the image, and four of the name of the run that has to be shown. Each is a tuple
    /// [`CLAIMED`] that nothing here takes, so that only a proof into which those others are folded holds.
    pub claims: Vec<[u64; 9]>,
    pub steps: u64,
    /// What the time says that it cost.
    pub fuel: u64,
    /// Inputs of the rows of every chip, of a run that isn't `long`.
    rows: Vec<Vec<u64>>,
    long: Option<std::sync::Arc<Long>>,
    pub logs: Vec<Option<usize>>,
    /// Where it ended. Only a prover knows that.
    end: std::sync::Arc<State>,
}
impl Run {
    /// Pages of 4 KiB, by their first cells, in which a cell was used though the program says that nobody opens it. Only a run without rows can have any.
    pub fn opened_at_rest(&self) -> std::collections::BTreeSet<u64> {
        self.end.opened_at_rest()
    }
    /// What this cell had in the end, if the run touched any cell near it.
    pub fn left(&self, at: u64) -> u64 {
        let m = &self.end.m;
        let place = m.places.get(&(at / BLOCK as u64));
        place.map_or(0, |p| m.blocks[*p][within::<BLOCK>(at)].value)
    }
}

/// What is left of a run whose rows are too many to keep: enough to make any of them again.
struct Long {
    input: Vec<(u64, u64)>,
    max_fuel: u64,
    plan: Plan,
    lie: Option<Lie>,
    /// How many rows each chip had before every `PIECE` of steps, and before the rows of the end.
    before: Vec<Vec<usize>>,
    /// How many each has in all.
    rows: Vec<usize>,
    lines_read: Vec<u64>,
    end: std::sync::Arc<State>,
    past: Past,
    /// The rows of the end, if there aren't too many to keep.
    last: Option<Vec<Vec<u64>>>,
}
/// So many steps are run at once before their rows are looked at.
const PIECE: u64 = 1 << 16;
/// How much of a run is kept.
#[derive(Clone, Copy)]
pub struct Keep {
    /// So many numbers of rows. The rows of a run with more are made again.
    pub rows: usize,
    /// So many places from which they can be.
    pub snaps: usize,
}
impl Default for Keep {
    /// 128 MB of rows, which are about a million steps.
    fn default() -> Self {
        Self { rows: 1 << 22, snaps: 512 }
    }
}

/// Where a run is.
#[derive(Clone)]
struct State {
    m: Machine,
    /// How often each line was read.
    reads: Vec<Vec<u64>>,
    /// Pages that were added, and when.
    born: Vec<(u64, u64)>,
    /// The rows of births. Each says how often it's looked up, which is known at the end, so none is made again.
    bears: Vec<u64>,
    /// The rows that say which cells nobody opens. What comes before those in the chain is known at the end.
    rests: Vec<u64>,
    shown: Shown,
    /// Those since it began, or since it was made again: nobody asks such a state for them.
    claims: Vec<[u64; 9]>,
    point: Point,
}
#[derive(Clone, Copy)]
struct Point {
    unit: usize,
    pc: u64,
    frame: u64,
    now: u64,
    before: u64,
    steps: u64,
    /// Whether the program was stopped for what it cost.
    stopped: bool,
    ended: bool,
    /// How many places that end turns it has passed.
    turns: usize,
}

/// So many cells of `reads` are looked at together.
const READS: usize = 256;
/// Where a run was at some of its pieces: each says what the next one changed. When they get too many or too large every other one goes, so that a run of any length has about as many.
#[derive(Default)]
struct Past {
    snaps: Vec<Snap>,
    /// One at each multiple of so many pieces.
    every: usize,
    /// How often lines had been read when the last one was made.
    reads: Vec<Vec<u64>>,
}
const SNAPS_BYTES: usize = 1 << 28;
struct Snap {
    piece: usize,
    point: Point,
    lineage: [u64; REGIONS.len()],
    over: Vec<usize>,
    /// How much there was of what only grows: blocks, births, begun cells, pages, rows of births and of rests, shown values.
    lens: [usize; 7],
    /// What these blocks, by their places, and these parts of `reads` had before anything after this changed them. The first of a place counts.
    blocks: Vec<(usize, Box<[Cell; BLOCK]>)>,
    reads: Vec<([usize; 2], Vec<u64>)>,
}
impl Snap {
    fn bytes(&self) -> usize {
        self.blocks.len() * size_of::<[Cell; BLOCK]>() + self.reads.len() * READS * 8 + self.over.len() * 8
    }
}
impl Past {
    /// Gives what has changed since to the last one.
    fn flush(&mut self, state: &mut State) {
        let Some(last) = self.snaps.last_mut() else { return };
        last.blocks.append(&mut state.m.saved);
        for (k, (old, new)) in self.reads.iter_mut().zip(&state.reads).enumerate() {
            for (i, (old, new)) in old.chunks_mut(READS).zip(new.chunks(READS)).enumerate() {
                if old != new {
                    last.reads.push(([k, i], old.to_vec()));
                    old.copy_from_slice(new);
                }
            }
        }
    }
    /// `state` is before this piece.
    fn note(&mut self, piece: usize, state: &mut State, most: usize) {
        self.every = self.every.max(1);
        if piece % self.every != 0 {
            return;
        }
        self.flush(state);
        if piece == 0 {
            self.reads.clone_from(&state.reads);
        }
        let m = &mut state.m;
        m.go_from_here();
        self.snaps.push(Snap {
            piece,
            point: state.point,
            lineage: m.lineage,
            over: m.over.clone(),
            lens: [m.blocks.len(), m.births.len(), m.begun.len(), state.born.len(), state.bears.len(), state.rests.len(), state.shown.values.len()],
            blocks: vec![],
            reads: vec![],
        });
        while self.snaps.len() > most.max(1) || self.snaps.len() > 2 && self.snaps.iter().map(Snap::bytes).sum::<usize>() > SNAPS_BYTES {
            self.every *= 2;
            let mut left: Vec<Snap> = vec![];
            for snap in self.snaps.drain(..) {
                if snap.piece % self.every == 0 {
                    left.push(snap);
                    continue;
                }
                let to = left.last_mut().expect("there is one at 0");
                let has: std::collections::HashSet<usize> = to.blocks.iter().map(|b| b.0).collect();
                let new = |b: &(usize, _)| b.0 < to.lens[0] && !has.contains(&b.0);
                let blocks: Vec<_> = snap.blocks.into_iter().filter(new).collect();
                to.blocks.extend(blocks);
                let has: std::collections::HashSet<[usize; 2]> = to.reads.iter().map(|r| r.0).collect();
                to.reads.extend(snap.reads.into_iter().filter(|r| !has.contains(&r.0)));
            }
            self.snaps = left;
        }
    }
    /// The last one that isn't after this piece.
    fn before(&self, piece: usize) -> usize {
        self.snaps.partition_point(|s| s.piece <= piece) - 1
    }
    /// The state then, from how the run ended.
    fn state(&self, n: usize, end: &State) -> State {
        let snap = &self.snaps[n];
        let [blocks, births, begun, born, bears, rests, shown] = snap.lens;
        let mut was: Vec<&[Cell; BLOCK]> = end.m.blocks[..blocks].iter().map(|b| &**b).collect();
        let mut reads = end.reads.clone();
        for snap in self.snaps[n..].iter().rev() {
            for (place, block) in snap.blocks.iter().rev().filter(|b| b.0 < blocks) {
                was[*place] = block;
            }
            for ([k, i], old) in snap.reads.iter().rev() {
                reads[*k][i * READS..][..old.len()].copy_from_slice(old);
            }
        }
        let mut m = Machine {
            blocks: was.into_iter().map(|b| Box::new(*b)).collect(),
            numbers: end.m.numbers[..blocks].to_vec(),
            epochs: vec![0; blocks],
            near: vec![(u64::MAX, 0); NEAR],
            births: end.m.births[..births].to_vec(),
            begun: end.m.begun[..begun].to_vec(),
            lineage: snap.lineage,
            over: snap.over.clone(),
            plan: end.m.plan.clone(),
            planned: end.m.planned.clone(),
            lie: end.m.lie,
            ..Default::default()
        };
        for (place, n) in m.numbers.iter().enumerate() {
            m.places.insert(*n, place);
            m.regions.entry(n * BLOCK as u64 >> REGION).or_default().push(*n);
        }
        m.birth_of = (0..).zip(&m.births).map(|(i, b)| (b.to >> REGION, i)).collect();
        let born = end.born[..born].to_vec();
        m.born = born.iter().copied().collect();
        State {
            m,
            reads,
            born,
            bears: end.bears[..bears].to_vec(),
            rests: end.rests[..rests].to_vec(),
            shown: Shown { values: end.shown.values[..shown].to_vec() },
            claims: vec![],
            point: snap.point,
        }
    }
}

/// Every cell that was touched, by blocks: a frame uses few of its 4096 slots, and what a run touches lies far apart.
#[derive(Clone, Default)]
struct Machine {
    blocks: Vec<Box<[Cell; BLOCK]>>,
    numbers: Vec<u64>,
    /// Which block has the cells from 64 times a number on.
    places: std::collections::HashMap<u64, usize>,
    /// The blocks that were used last, by the lowest bits of their numbers.
    near: Vec<(u64, usize)>,
    /// The numbers of the blocks of each region.
    regions: std::collections::HashMap<u64, Vec<u64>>,
    /// Pages of memory that were added: since when they are there, by their number.
    born: std::collections::HashMap<u64, u64>,
    births: Vec<Birth>,
    /// The region of each kind that was born last.
    lineage: [u64; REGIONS.len()],
    /// Which birth a region has, by its number.
    birth_of: std::collections::HashMap<u64, usize>,
    /// Cells that began with what another one had, by which birth, and when.
    begun: Vec<(u64, usize, u64)>,
    lie: Option<Lie>,
    /// What others read, each with how many of its times are over, and which of them lie in a block.
    plan: Plan,
    over: Vec<usize>,
    planned: std::sync::Arc<std::collections::HashMap<u64, Vec<(usize, u32)>>>,
    /// The time before each of these reads.
    before: std::collections::HashMap<(u64, u64), u64>,
    /// What blocks had when they were first used after `go_from_here`, which counts how often it was called.
    saved: Vec<(usize, Box<[Cell; BLOCK]>)>,
    epochs: Vec<u32>,
    epoch: u32,
}
const BLOCK: usize = 64;
const NEAR: usize = 1024;
#[inline]
fn within<const N: usize>(at: u64) -> usize {
    usize::try_from(at % N as u64).expect("less than N")
}

impl Machine {
    fn new(plan: Plan, lie: Option<Lie>) -> Self {
        let mut planned: std::collections::HashMap<u64, Vec<(usize, u32)>> = Default::default();
        for (n, (cell, _)) in (1..).zip(plan.iter()) {
            let of = planned.entry(cell / BLOCK as u64).or_default();
            of.push((within::<BLOCK>(*cell), n));
        }
        Self {
            near: vec![(u64::MAX, 0); NEAR],
            over: vec![0; plan.len()],
            plan,
            planned: planned.into(),
            lie,
            ..Default::default()
        }
    }
    #[inline]
    fn cell(&mut self, at: u64) -> &mut Cell {
        let (n, i) = (at / BLOCK as u64, within::<BLOCK>(at));
        // The spaces differ in the upper bits
        let near = within::<NEAR>(n ^ n >> 24 ^ n >> 47);
        if self.near[near].0 != n {
            let place = self.block(n);
            if self.epochs[place] != self.epoch {
                self.epochs[place] = self.epoch;
                self.saved.push((place, self.blocks[place].clone()));
            }
            self.near[near] = (n, place);
        }
        &mut self.blocks[self.near[near].1][i]
    }
    /// From now on what a block has is saved before it's used.
    fn go_from_here(&mut self) {
        self.epoch += 1;
        self.near.fill((u64::MAX, 0));
    }
    /// The block with this number, and a new one if there is none.
    fn block(&mut self, n: u64) -> usize {
        if let Some(place) = self.places.get(&n) {
            return *place;
        }
        let first = n * BLOCK as u64;
        let since = self.born.get(&(first >> 13)).copied();
        let inherits = since.is_none() && self.birth_of.contains_key(&(first >> REGION));
        let cell = Cell {
            time: since.unwrap_or(0),
            odd: if inherits { UNBORN } else { 0 },
            ..Default::default()
        };
        self.add(n, Box::new([cell; BLOCK]))
    }
    fn add(&mut self, n: u64, mut block: Box<[Cell; BLOCK]>) -> usize {
        for (i, which) in self.planned.get(&n).into_iter().flatten() {
            block[*i].odd |= which;
        }
        let place = self.blocks.len();
        self.blocks.push(block);
        self.numbers.push(n);
        self.epochs.push(self.epoch);
        self.places.insert(n, place);
        let region = n * BLOCK as u64 >> REGION;
        self.regions.entry(region).or_default().push(n);
        place
    }
    /// The region that was born last, of the kind that this one has.
    fn line_of(&mut self, region: u64) -> Result<&mut u64, Stop> {
        let kind = REGIONS.iter().position(|(first, bit)| (region ^ first) >> bit < NUMBERS);
        let kind = kind.ok_or_else(|| Stop::Trap("a region that there isn't".into()))?;
        Ok(&mut self.lineage[kind])
    }
    /// The region that begins at `to` is the one at `from`, as it was before the first step or as it is now.
    fn bear(&mut self, from: u64, to: u64, at: u64, counted: usize) -> Result<(), Stop> {
        let [old, new] = [from, to].map(|at| at >> REGION);
        if at == 0 {
            return Err(Stop::Trap("a region that begins before all times".into()));
        }
        if self.lie != Some(Lie::Twice) && (self.regions.contains_key(&new) || self.birth_of.contains_key(&new)) {
            return Err(Stop::Trap("a region that begins twice".into()));
        }
        for n in self.regions.get(&old).cloned().unwrap_or_default() {
            let block = self.blocks[self.places[&n]].clone();
            let copy = block.map(|c| {
                let value = if at < START { c.first } else { c.value };
                Cell { value, first: value, time: 0, odd: UNBORN }
            });
            self.add(n ^ (from ^ to) / BLOCK as u64, Box::new(copy));
        }
        self.birth_of.insert(new, self.births.len());
        self.births.push(Birth { from, to, at, counted, lookups: 0 });
        Ok(())
    }
    /// Sees to it that a cell has begun, and that those who read it before `now` have done so.
    #[cold]
    fn settle(&mut self, at: u64, now: u64) {
        let c = *self.cell(at);
        let mut time = c.time;
        if c.odd & UNBORN != 0 {
            let which = self.birth_of[&(at >> REGION)];
            let Birth { from, to, at: when, .. } = self.births[which];
            time = when;
            match self.lie {
                Some(Lie::Late(cell)) if cell == at => {
                    time = (now & !(TICK - 1)) - 1;
                    let value = self.cell(at ^ to ^ from).value;
                    let c = self.cell(at);
                    (c.value, c.first) = (value, value);
                }
                Some(Lie::Fresh(cell)) if cell == at => {
                    let c = self.cell(at);
                    (c.value, c.first, c.time, c.odd) = (0, 0, 0, 0);
                    return;
                }
                _ => {}
            }
            self.births[which].lookups += 1;
            self.begun.push((at, which, time));
        }
        let mut left = 0;
        if let Some(n) = ((c.odd & !UNBORN) as usize).checked_sub(1) {
            let (cell, times) = &self.plan[n];
            let done = &mut self.over[n];
            while let Some(next) = times.get(*done).filter(|t| **t < now) {
                self.before.insert((*cell, *next), time);
                time = *next;
                *done += 1;
            }
            if *done < times.len() {
                left = n as u32 + 1;
            }
        }
        let c = self.cell(at);
        (c.time, c.odd) = (time, left);
    }
    #[inline]
    fn used(&mut self, at: u64, now: u64) -> &mut Cell {
        if self.cell(at).odd != 0 {
            self.settle(at, now);
        }
        self.cell(at)
    }
    /// The value and time before, after a read at `now`.
    #[inline]
    fn read(&mut self, at: u64, now: u64) -> [u64; 2] {
        let c = self.used(at, now);
        [c.value, std::mem::replace(&mut c.time, now)]
    }
    #[inline]
    fn write(&mut self, at: u64, now: u64, v: u64) -> [u64; 2] {
        let c = self.used(at, now);
        [
            std::mem::replace(&mut c.value, v),
            std::mem::replace(&mut c.time, now),
        ]
    }
    /// What a run with this plan would have to have in it: every cell that others began with, with theirs in turn.
    fn wanted(&self) -> Plan {
        let mut all: std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> = Default::default();
        let mut begun: std::collections::HashSet<u64> = self.begun.iter().map(|(at, ..)| *at).collect();
        let mut work = self.begun.clone();
        while let Some((at, which, when)) = work.pop() {
            let birth = &self.births[which];
            let there = at ^ birth.to ^ birth.from;
            all.entry(there).or_default().insert(when);
            if let Some(which) = self.birth_of.get(&(there >> REGION))
                && !self.born.contains_key(&(there >> 13))
                && begun.insert(there)
            {
                work.push((there, *which, self.births[*which].at));
            }
        }
        let all = all.into_iter().map(|(at, times)| (at, times.into_iter().collect()));
        all.collect::<Vec<_>>().into()
    }
    /// A cell that was touched, as it is.
    fn seen(&self, at: u64) -> &Cell {
        &self.blocks[self.places[&(at / BLOCK as u64)]][within::<BLOCK>(at)]
    }
    /// All cells of these blocks in order, touched or not.
    fn all(&self) -> Vec<(u64, &Cell)> {
        let mut places: Vec<_> = self.places.iter().collect();
        places.sort_unstable();
        let of = |(n, place): (&u64, &usize)| {
            let first = n * BLOCK as u64;
            (first..).zip(self.blocks[*place].iter())
        };
        places.into_iter().flat_map(of).collect()
    }
}

/// Where a frame lies among those of its owner.
fn place(frame: u64) -> u64 {
    frame & ((1 << PLACE) - 1)
}

fn half(flags: u64, bit: u32) -> u64 {
    let spread = |b: u64| if b & 1 == 1 { 0xffff_ffff } else { 0 };
    spread(flags >> (31 - bit)) | spread(flags >> (63 - bit)) << 32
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

/// The rows of [`Class::Rest`] whose cells lie in one space, in order, and how many of them have their place in its chain.
struct Resting(Vec<(u64, usize)>, usize);
impl Resting {
    /// Numbers in such a row, and where it has the first cell, the last one, whether it's about pages that were added, and what comes before it in the chain.
    const ROW: usize = 15;
    const FIRST: usize = 7;
    const LAST: usize = 9;
    const ADDED: usize = 11;
    const BEFORE: usize = 13;
    fn of(rests: &[u64], added: u64, span: &Span) -> Self {
        let rows = rests.chunks(Self::ROW).enumerate();
        let mut all: Vec<_> = rows
            .filter(|(_, r)| r[Self::ADDED] == added && (span.start..span.end).contains(&r[Self::FIRST]))
            .map(|(n, r)| (r[Self::FIRST], n))
            .collect();
        all.sort_unstable();
        Self(all, 0)
    }
    /// Puts those into the chain that begin before this cell.
    fn up_to(&mut self, cell: u64, rests: &mut [u64], last: &mut u64, used: &mut u64) {
        while let Some((_, n)) = self.0.get(self.1).filter(|(first, _)| *first <= cell) {
            let row = &mut rests[n * Self::ROW..][..Self::ROW];
            row[Self::BEFORE..][..2].copy_from_slice(&[*last, *used]);
            (*last, *used) = (row[Self::LAST], row[Self::ADDED] ^ 1);
            self.1 += 1;
        }
    }
}
impl State {
    /// From which cell to which nobody opens any, as the program's own lines say, in order.
    fn at_rest(&self) -> Vec<[u64; 2]> {
        let rows = self.rests.chunks(Resting::ROW);
        let mut all: Vec<_> = rows.map(|r| [r[Resting::FIRST], r[Resting::LAST]]).collect();
        all.sort_unstable();
        all
    }
    /// Pages of 4 KiB, by their first cells, in which a cell was used though the program's own lines say that nobody opens it.
    fn opened_at_rest(&self) -> std::collections::BTreeSet<u64> {
        let ranges = self.at_rest();
        let mut out = std::collections::BTreeSet::new();
        for (n, place) in self.m.places.iter().filter(|_| !ranges.is_empty()) {
            let first = n * BLOCK as u64;
            let after = ranges.partition_point(|r| r[0] < first + BLOCK as u64);
            let since = self.m.born.get(&(first >> 13)).copied().unwrap_or(0);
            for (at, _) in (first..).zip(self.m.blocks[*place].iter()).filter(|(_, c)| c.time > since) {
                if ranges[..after].iter().rev().take_while(|r| r[1] >= first).any(|r| (r[0]..=r[1]).contains(&at)) {
                    out.insert(at & !511);
                }
            }
        }
        out
    }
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
    /// Runs the program, and keeps all rows. `input` has the first values of standard input and arguments.
    fn run(&self, input: &[(u64, u64)], max_steps: u64) -> Result<Run, Stop>;
    /// The same, but it keeps no more rows than there is room for, and stops where the program has cost more than `max_fuel`.
    fn run_within(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64) -> Result<Run, Stop>;
    /// What the verifier puts on the bus for a run of this program that shows `shown`.
    fn boundary(&self, shown: &Shown) -> Boundary;
}

impl Runs for Program {
    fn run(&self, input: &[(u64, u64)], max_steps: u64) -> Result<Run, Stop> {
        self.passes(input, max_steps, u64::MAX, None, Keep { rows: usize::MAX, ..Default::default() })
    }
    fn run_within(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64) -> Result<Run, Stop> {
        self.passes(input, max_steps, max_fuel, None, Keep::default())
    }

    fn boundary(&self, shown: &Shown) -> Boundary {
        let mut b = Boundary::default();
        let known: Vec<&Unit> = self.known().collect();
        let closed = self.hidden || self.guest.is_some();
        let (line, frame) = if let Some(line) = self.first.system {
            (line as u64, self.first.first_frame())
        } else if closed {
            (GUEST_LINES, ALONE | GUEST_STACK.0)
        } else {
            (self.first.first_line(), self.first.first_frame())
        };
        b.push.push((tag::STATE, vec![line, frame, START]));
        b.pull.push((tag::END, vec![]));
        for unit in known.iter().filter(|_| !self.pinned) {
            for (line, i) in (unit.first_line()..).zip(&unit.lines) {
                b.push.push((tag::ROM, i.tuple(line, 0)));
                b.pull.push((tag::ROM, i.tuple(line, TAKEN)));
            }
        }
        if self.first.system.is_some() {
            for [first, last] in self.lineages() {
                b.push.push((tag::LINEAGE, vec![first]));
                b.pull.push((tag::LINEAGE, vec![last]));
            }
        }
        for s in self.spaces() {
            b.push.push((tag::CHAIN, vec![s.start - 1, 0, 0]));
            if !s.by_file {
                b.pull.push((tag::CHAIN, vec![s.end, 0, 0]));
            }
        }
        if self.has_memory() && !self.hidden {
            let s = self.memory();
            b.push.push((tag::CHAIN, vec![s.start - 1, 0, 1]));
            b.pull.push((tag::CHAIN, vec![s.end, 0, 1]));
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

pub trait Passes {
    /// Runs the program where those cells are read for others too, and says which cells would have to be. It keeps `kept` of its rows and of where it was.
    /// Without a plan it keeps none: the run says what it shows and how many steps it takes, and has no proof.
    fn pass(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64, plan: Option<Plan>, lie: Option<Lie>, kept: Keep) -> Result<(Run, Plan), Stop>;
    /// Runs it, and once more if anything in it began as something else was.
    fn passes(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64, lie: Option<Lie>, kept: Keep) -> Result<Run, Stop> {
        let (run, plan) = self.pass(input, max_steps, max_fuel, Some(Plan::default()), lie, kept)?;
        if plan.is_empty() {
            return Ok(run);
        }
        drop(run);
        Ok(self.pass(input, max_steps, max_fuel, Some(plan), lie, kept)?.0)
    }
}

/// A program's run in parts. With the rows of each part gone they can be made again.
trait Pieces {
    fn image(&self, input: &[(u64, u64)]) -> Vec<(u64, u64)>;
    fn begin(&self, input: &[(u64, u64)], plan: Plan, lie: Option<Lie>, rows: &mut [Vec<u64>]) -> State;
    fn go_on(&self, state: &mut State, n: u64, max_fuel: u64, rows: &mut [Vec<u64>]) -> Result<(), Stop>;
    fn end(&self, state: &State, input: &[(u64, u64)], lie: Option<Lie>, row: impl FnMut(usize, &[u64]));
}
impl Pieces for Program {
    /// What isn't there at first or isn't zero, and where it is said.
    fn image(&self, input: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut image: Vec<_> = self.units().iter().flat_map(|u| u.cells()).collect();
        image.extend(self.facts.iter().chain(input));
        if let (true, Some(guest)) = (self.hidden, &self.guest) {
            image.extend(file_cells(guest));
        }
        image
    }

    fn begin(&self, input: &[(u64, u64)], plan: Plan, lie: Option<Lie>, rows: &mut [Vec<u64>]) -> State {
        let units = self.units();
        let mut m = Machine::new(plan, lie);
        m.lineage = self.lineages().map(|[first, _]| first);
        if let (true, Some(guest)) = (self.hidden, &self.guest) {
            let lines: Vec<u64> = guest.file()[0].iter().flat_map(|b| b.0).collect();
            for (n, (at, v)) in guest.cells().enumerate() {
                rows[HIDDEN_CELLS].extend([1, n as u64, at, v]);
            }
            rows[HIDDEN_ENDS].push(1);
            rows[HIDDEN_ENDS].extend(&lines[..5]);
        }
        for (at, v) in self.image(input) {
            let c = m.cell(at);
            (c.value, c.first) = (v, v);
        }
        for (at, v) in input {
            rows[BROUGHT].extend([1, *at, *v]);
        }
        let unit = if self.first.system.is_some() { 0 } else { units.len() - 1 };
        let begin = units[unit];
        State {
            m,
            reads: units.iter().map(|u| vec![0; u.lines.len()]).collect(),
            born: vec![],
            bears: vec![],
            rests: vec![],
            shown: Shown::default(),
            claims: vec![],
            point: Point {
                unit,
                pc: begin.system.map_or(begin.first_line(), u64::from),
                frame: begin.first_frame(),
                now: START,
                before: 0,
                steps: 0,
                stopped: false,
                ended: false,
                turns: 0,
            },
        }
    }

    /// Goes on for up to `n` steps, and adds their rows.
    fn go_on(&self, state: &mut State, n: u64, max_fuel: u64, rows: &mut [Vec<u64>]) -> Result<(), Stop> {
        let units = self.units();
        let own_end = Space::OwnMemory.first_cell() + self.first.memory_pages as u64 * 8192;
        let pages_at = GLOBALS
            | if self.first.own {
                GUEST_PAGES
            } else {
                FIRST_GLOBAL
            } as u64;
        let system = self.first.system.is_some();
        let State { m, reads, born, bears, rests, shown, claims, point } = state;
        let Point { mut unit, mut pc, mut frame, mut now, mut before, mut steps, mut stopped, mut ended, mut turns } = *point;
        let max_steps = steps.saturating_add(n);
        // Whose line this is. A module without lines has a number too
        let unit_of = |pc: u64| {
            let at = units.iter().position(|u| u.first_line() == pc & !LINE_MASK);
            at.ok_or_else(|| Stop::Trap("a line that there isn't".into()))
        };
        while !ended && steps < max_steps {
            if now < std::mem::replace(&mut before, now) {
                return Err(Stop::Trap("more fuel than there is room for".into()));
            }
            if unit > 0 && !stopped {
                let calls = m.cell(GLOBALS | GUEST_CALLS as u64).value;
                let most = if system {
                    m.cell(Border::Allowed.cell()).value.min(max_fuel)
                } else {
                    max_fuel
                };
                if (now >> FUEL_BIT).saturating_add(calls) > most {
                    stopped = true;
                    rows[STOPPED].extend([1, pc, frame, now]);
                    (pc, now) = (pc & !LINE_MASK | Ended::Stopped.line() as u64, now + TICK);
                }
            }
            let line = (pc & LINE_MASK) as usize;
            let Some(i) = units[unit].lines.get(line) else {
                let why = units[unit]
                    .missing
                    .iter()
                    .find(|(at, _)| *at as usize == line)
                    .map_or("a trap", |(_, why)| why);
                return Err(Stop::Trap(why.into()));
            };
            steps += 1;
            let seen = reads[unit][line];
            reads[unit][line] += 1;
            let mut later = now + TICK + (i.fuel << FUEL_BIT);
            let head = [1, pc, frame, now, i.fields(), seen];
            let slot = |n: u32| SLOTS | frame & SLOT_MASK | n as u64;
            let [k0, k1, k2] = i.c;
            let mut next = i.next;
            let mut module = pc & !LINE_MASK;
            let mut next_frame = frame;
            macro_rules! row { ($chip:expr, $($part:expr),*) => { let r = &mut rows[$chip]; r.extend(head); $(r.extend($part);)* }; }
            let class = i.class as usize;
            // Where a call begins that lies too deep
            let kinds = [i.class == Class::Call, i.class == Class::CallR];
            if (kinds[0] || kinds[1] || i.class == Class::Put)
                && i.fields() >> CALLS_DEEPER & 1 == 1
            {
                let frames = i.fields() >> DEEPER.start & ((1 << DEEPER.len()) - 1);
                if place(frame) + frames * FRAME >= GUEST_STACK.1 {
                    let r = &mut rows[TOO_DEEP];
                    r.extend([1, pc, frame, now, i.fields(), seen, k0, k1]);
                    r.extend(kinds.map(u64::from));
                    (pc, now) = (module | Ended::TooDeep.line() as u64, later);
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
                        if k0 & float::sum::ORDER != 0 && float::holds(x, y, k0) {
                            next ^= (k0 >> float::sum::WHERE) as u32 & 0xff_ffff;
                        }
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
                    let of_module = (k1 >> MODULE & pc >> LINE_BITS) << MODULE_GLOBALS;
                    let far = k0.wrapping_add((frame & k1) ^ of_module);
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
                        next = a[0] as u32 & LINE_MASK as u32;
                        module = (a[0] >> ENTRY_MODULE & 0xfff) << LINE_BITS;
                        next_frame += a[0] >> ENTRY_MODULE & !(FRAME - 1);
                        row!(class, [k0], a);
                    }
                    let (from, to) = units[unit].stack;
                    if !(from..to).contains(&place(next_frame)) {
                        return Err(Stop::Trap("too many calls in each other".into()));
                    }
                    let back = SLOTS | next_frame & SLOT_MASK | RETURN as u64;
                    rows[class].extend(m.write(back, t, pc & !LINE_MASK | k0));
                }
                Class::Ret => {
                    let a = m.read(slot(i.a), now);
                    next = a[0] as u32 & LINE_MASK as u32;
                    module = a[0] & !LINE_MASK;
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
                    born.push((a[0], now));
                    m.born.insert(a[0], now);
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
                Class::Look => {
                    let d = m.write(slot(i.d), now, (now & k0) ^ (frame & k1));
                    row!(class, i.c, d);
                    later = now + TICK + k2;
                }
                Class::Pay => {
                    let a = m.read(slot(i.a), now);
                    row!(class, a);
                    if a[0] >> (64 - FUEL_BIT) != 0 {
                        return Err(Stop::Trap("more fuel than there is room for".into()));
                    }
                    later = now + TICK + (a[0] << FUEL_BIT);
                }
                Class::Due => {
                    let due = m.read(k0, now);
                    debug_assert_eq!(head.len(), 6);
                    row!(class, i.c, due);
                    later += k2;
                    turns += 1;
                    if (later >= due[0]) != (m.lie == Some(Lie::Turn(turns - 1))) {
                        next ^= k1 as u32;
                    }
                }
                Class::Go => {
                    let a = m.read(slot(i.a), now);
                    let b = m.read(slot(i.b), now + 1);
                    row!(class, a, b);
                    (pc, frame, now) = (a[0], b[0], later);
                    // A module without lines has a number too
                    unit = unit_of(pc)?;
                    continue;
                }
                Class::Claim => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let words: [[u64; 2]; 8] =
                        std::array::from_fn(|i| m.read(b[0] >> 3 ^ i as u64, now + 2 + i as u64));
                    row!(class, a, b, words.concat());
                    claims.push(std::array::from_fn(|i| if i == 0 { a[0] } else { words[i - 1][0] }));
                }
                Class::Bear => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let at = m.read(slot(k0 as u32), now + 2);
                    let before = m.line_of(b[0])?;
                    bears.extend(head);
                    bears.extend([k0, a[0], a[1], b[0], b[1], at[0], at[1], *before, 0]);
                    *before = b[0];
                    m.bear(a[0], b[0], at[0], bears.len() - 1)?;
                }
                Class::Rest => {
                    let (a, b) = (m.read(slot(i.a), now), m.read(slot(i.b), now + 1));
                    let c = m.read(slot(k0 as u32), now + 2);
                    rests.extend(head);
                    rests.extend([k0, a[0], a[1], b[0], b[1], c[0], c[1], 0, 0]);
                }
                Class::Settle => {
                    row!(class, [0u64; 0]);
                    for (k, v) in (0..).zip([now, pc, frame]) {
                        rows[class].extend(m.write(SLOTS | k, now + k, v));
                    }
                    // Whoever closes the run goes on
                    (pc, frame, now, unit, stopped) = (0, 0, later, 0, false);
                    continue;
                }
                Class::Halt => {
                    row!(class, [0u64; 0]);
                    ended = true;
                    continue;
                }
                Class::Load | Class::Store => {
                    let store = i.class == Class::Store;
                    let a = m.read(slot(i.a), now);
                    let at = a[0].wrapping_add(k0);
                    let last = if store { k2 } else { i.b as u64 };
                    let pages = m.cell(pages_at | frame & MEMORY_MASK).value;
                    let size = (pages << 16) + (Space::Memory.base() | 1 << WINDOW);
                    let beyond = at >> TABLES == (Space::Memory.base() | 1 << WINDOW) >> TABLES && at + (last & 7) >= size;
                    let whose = (at >> WINDOW & 1) * ((frame & MEMORY_MASK) >> MEMORY);
                    let at = at ^ whose << (WINDOW + 1);
                    let (cell, shift) = (at >> 3, (at & 7) as u32 * 8);
                    let two = (at & 7) + (last & 7) > 7;
                    let mark = if store { STORE_TRAPS } else { LOAD_TRAPS };
                    if beyond && i.fields() >> mark & 1 == 1 {
                        let pages = m.read(pages_at | frame & MEMORY_MASK, now + 1);
                        row!(FAULT, i.c, [store as u64], a, pages);
                        (pc, now) = (module | Ended::Trapped.line() as u64, later);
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
            // A call or a return may have gone to another module
            if module != pc & !LINE_MASK {
                unit = unit_of(module)?;
            }
            (pc, frame, now) = (module | next as u64, next_frame, later);
        }
        *point = Point { unit, pc, frame, now, before, steps, stopped, ended, turns };
        Ok(())
    }

    /// The rows of the cells, lines and births that a run leaves: the chip of each, and what it's made from.
    fn end(&self, state: &State, input: &[(u64, u64)], lie: Option<Lie>, mut row: impl FnMut(usize, &[u64])) {
        let State { m, reads, born, bears, rests, .. } = state;
        let units = self.units();
        let image: std::collections::HashSet<u64> = self.image(input).into_iter().map(|(at, _)| at).collect();
        let memory = self.memory();
        for (k, (unit, reads)) in units.iter().zip(reads).enumerate() {
            let hidden = self.hidden && k == 1;
            for (line, (i, reads)) in (unit.first_line()..).zip(unit.lines.iter().zip(reads)) {
                // Where the verifier gives the lines it takes all of them
                if *reads > 0 || !(self.pinned || hidden) {
                    let mut words = [1; 8];
                    words[1..].copy_from_slice(&i.tuple(line, *reads));
                    row(LINES, &words);
                }
            }
            if let (true, Some(guest)) = (hidden, &self.guest) {
                let lines: Vec<u64> = guest.file()[0].iter().flat_map(|b| b.0).collect();
                for ((n, words), reads) in (0..).zip(lines[HEADER..].chunks(LINE)).zip(reads) {
                    row(HIDDEN_LINES, &[&[1, n][..], words, &[(*reads > 0) as u64]].concat());
                }
            }
        }
        bears.chunks(chips()[Class::Bear as usize].n_inputs).for_each(|r| row(Class::Bear as usize, r));
        let mut seen = vec![0; m.births.len()];
        for (at, which, when) in m.begun.iter().copied() {
            let Birth { from, to, .. } = m.births[which];
            let (c, there) = (m.seen(at), at ^ to ^ from);
            // The first pass doesn't know it, and its rows are for nobody
            let before = m.before.get(&(there, when)).copied().unwrap_or(0);
            row(INHERITED, &[1, from, to, when, at ^ to, c.first, before, c.value, c.time, seen[which]]);
            seen[which] += 1;
        }
        if let Some(Lie::Fresh(at)) = lie {
            let c = m.seen(at);
            row(CELLS, &[1, 1, 0, at, at - 1, 0, c.value, c.time, 0]);
        }
        let all = m.all();
        let within = |span: &Span| {
            let at = |to: u64| all.partition_point(|(at, _)| *at < to);
            &all[at(span.start)..at(span.end)]
        };
        let mut rests = rests.clone();
        for span in self.spaces() {
            let Span { start, end, .. } = span;
            let (mut last, mut last_used) = (start - 1, 0);
            let mut resting = Resting::of(&rests, 0, &span);
            for (at, c) in within(&span) {
                let from_image = image.contains(at);
                if c.time > 0 || from_image {
                    resting.up_to(*at, &mut rests, &mut last, &mut last_used);
                    let words = [c.first, c.value, c.time, last_used];
                    row(CELLS, &[&[1, 1, from_image as u64, *at, last][..], &words].concat());
                    (last, last_used) = (*at, 1);
                }
            }
            resting.up_to(end, &mut rests, &mut last, &mut last_used);
            row(CELLS, &[1, 0, 0, end, last, 0, 0, 0, last_used]);
        }
        let mut lookups = vec![0; born.len()];
        if self.has_memory() {
            let numbers: std::collections::HashMap<u64, usize> =
                (born.iter().map(|(page, _)| *page)).zip(0..).collect();
            let mut last = memory.start - 1;
            let mut resting = Resting::of(&rests, 1, &memory);
            for (at, c) in within(&memory) {
                let Some(n) = numbers.get(&(at >> 13)) else {
                    continue;
                };
                let since = born[*n].1;
                if c.time > since {
                    resting.up_to(*at, &mut rests, &mut last, &mut 0);
                    let words = [1, 1, *at, last, c.value, c.time, since, lookups[*n]];
                    row(GROWN_CELLS, &words);
                    lookups[*n] += 1;
                    last = *at;
                }
            }
            resting.up_to(memory.end, &mut rests, &mut last, &mut 0);
            row(GROWN_CELLS, &[1, 0, memory.end, last, 0, 0, 0, 0]);
        }
        rests.chunks(Resting::ROW).for_each(|r| row(Class::Rest as usize, r));
        for ((page, since), lookups) in born.iter().zip(lookups) {
            row(PAGES, &[1, *page, *since, lookups]);
        }
    }
}

impl Passes for Program {
    fn pass(&self, input: &[(u64, u64)], max_steps: u64, max_fuel: u64, plan: Option<Plan>, lie: Option<Lie>, kept: Keep) -> Result<(Run, Plan), Stop> {
        let mut rows: Vec<Vec<u64>> = vec![vec![]; N_CHIPS];
        let quiet = plan.is_none();
        let plan = plan.unwrap_or_default();
        let inputs: Vec<usize> = chips().iter().map(|c| c.n_inputs).collect();
        let count = |rows: &[Vec<u64>], gone: &[usize]| -> Vec<usize> {
            let each = rows.iter().zip(&inputs).zip(gone);
            each.map(|((r, n), gone)| gone + r.len() / n).collect()
        };
        let (mut gone, mut long) = (vec![0; N_CHIPS], quiet);
        let mut before = vec![gone.clone()];
        let mut state = self.begin(input, plan.clone(), lie, &mut rows);
        let mut past = Past::default();
        while !state.point.ended {
            if state.point.steps == max_steps {
                return Err(Stop::OutOfSteps);
            }
            if !quiet {
                past.note(before.len() - 1, &mut state, kept.snaps);
            }
            let n = PIECE.min(max_steps - state.point.steps);
            self.go_on(&mut state, n, max_fuel, &mut rows)?;
            let n = count(&rows, &gone);
            long |= rows.iter().map(Vec::len).sum::<usize>() > kept.rows;
            if long {
                gone.clone_from(&n);
                rows.iter_mut().for_each(Vec::clear);
            }
            before.push(n);
        }
        let (m, bears) = (&mut state.m, &mut state.bears);
        // Who reads a cell for others after its last use, or though it never had one
        for n in 0..plan.len() {
            m.used(plan[n].0, u64::MAX);
        }
        for birth in &m.births {
            bears[birth.counted] = birth.lookups;
        }
        let wanted = m.wanted();
        let (shown, claims) = (state.shown.clone(), state.claims.clone());
        let (steps, fuel) = (state.point.steps, state.point.now >> FUEL_BIT);
        if quiet {
            let logs = vec![None; N_CHIPS];
            return Ok((Run { shown, claims, steps, fuel, rows, long: None, logs, end: state.into() }, wanted));
        }
        // A cell of the image is opened whether anybody uses it or not
        let ranges = state.at_rest();
        let rests = |at: u64| ranges[..ranges.partition_point(|r| r[0] <= at)].last().is_some_and(|r| at <= r[1]);
        let opened = || !state.opened_at_rest().is_empty() || self.image(input).iter().any(|(at, _)| rests(*at));
        if lie != Some(Lie::Opened) && !state.rests.is_empty() && opened() {
            return Err(Stop::Trap("a cell is opened that nobody was to open".into()));
        }
        past.flush(&mut state);
        let mut n = count(&rows, &gone);
        let mut lines_read = vec![];
        let mut last = Some(vec![vec![]; N_CHIPS]);
        let mut size = 0;
        self.end(&state, input, lie, |chip, words| {
            n[chip] += 1;
            if !long {
                rows[chip].extend(words);
                return;
            }
            if chip == LINES {
                lines_read.push(words[1]);
            }
            size += words.len();
            last = last.take().filter(|_| size <= kept.rows);
            if let Some(last) = &mut last {
                last[chip].extend(words);
            }
        });
        let logs = n.iter().map(|n| (*n > 0).then(|| log_room(*n))).collect();
        let state = std::sync::Arc::new(state);
        let long = long.then(|| Long {
            input: input.to_vec(),
            max_fuel,
            plan,
            lie,
            before,
            rows: n,
            lines_read,
            end: state.clone(),
            past,
            last,
        });
        let long = long.map(Into::into);
        Ok((Run { shown, claims, steps, fuel, rows, long, logs, end: state }, wanted))
    }
}

trait Spaces {
    fn has_memory(&self) -> bool;
    fn memory(&self) -> Span;
    fn spaces(&self) -> Vec<Span>;
    fn lineages(&self) -> [[u64; 2]; REGIONS.len()];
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
        let first = memory_of(unit.map_or(ALONE, |u| u.who));
        if self.first.system.is_some() {
            // Of all programs that there can be. Only pages that weren't there are ever added, whatever this says
            return Span { start: first, end: memory_of(0) + (NUMBERS << (WINDOW + 1 - 3)), by_file: false };
        }
        let at = |pages: u32| first + pages as u64 * 8192;
        Span {
            start: at(from),
            end: at(to),
            by_file: self.hidden,
        }
    }

    /// The regions of each kind between which all births lie: the last one that has something at first, and the last of all, which the system bears when there will be no more. As those of one kind all lie before
    /// those of the next, no line goes from one kind to another: as many end before a gap as have begun there.
    fn lineages(&self) -> [[u64; 2]; REGIONS.len()] {
        let numbers = self.known().map(|u| (u.who & OWNER_MASK) >> OWNER);
        let least = numbers.max().unwrap_or(0).max(1);
        REGIONS.map(|(first, bit)| [least, NUMBERS - 1].map(|n| first ^ n << bit))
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
        for s in [Space::Stdin, Space::Args, Space::Stdout, Space::Stderr] {
            span(s.first_cell(), most, false);
        }
        let first = &self.first;
        // From the first of all frames on, whichever this module begins with: there a program leaves where it was
        span(SLOTS, first.stack.1, false);
        let globals = FIRST_GLOBAL as u64 + first.globals.len() as u64;
        span(GLOBALS, globals, false);
        if first.own {
            let pages = first.memory_pages as u64;
            span(first.first_cell(), pages * 8192, false);
            for half in [0, WHERE_CELLS] {
                span(Space::OwnTable.first_cell() + half, first.table_len, false);
            }
            span(Space::Facts.first_cell(), FACTS_CELLS * (MOST_MODULES as u64 + 1), false);
            span(Space::Border.first_cell(), 1 << 20, false);
            span(Space::Request.first_cell(), most, false);
            // Those of a program, though there may be none. Its slots end where no slot can be, at the next owner's
            let (from, _) = GUEST_STACK;
            let owner = ALONE & OWNER_MASK;
            span(SLOTS + owner + from, (1 << PLACE) - from, false);
            for (whose, room) in [(0, GUEST_ROOM as u64), (owner, OWNER_ROOM), (ALONE & MEMORY_MASK, GUEST_ROOM as u64)] {
                span(GLOBALS + whose + GUEST_GLOBALS as u64, room, false);
            }
        }
        if self.has_memory() {
            let guest = self.guest.as_ref().or(Some(first).filter(|u| !u.own));
            let [pages, table] = guest.map_or([0; 2], |u| [u.memory_pages as u64, u.table_len]);
            let who = guest.map_or(ALONE, |u| u.who);
            span(memory_of(who), pages * 8192, self.hidden);
            let links = |u: &Unit| u.links.is_some();
            for half in [0, WHERE_CELLS] {
                span(tables_of(who) + half, table, self.hidden);
                if guest.is_some_and(links) {
                    span(tables_of(who) + half + LINKED, LINKED_ROOM, false);
                }
            }
            let sites = Space::Sites.first_cell();
            if guest.is_some_and(|u| u.image.iter().any(|(at, _)| *at >= sites)) {
                span(sites, chronolog_wasm_lower::slices::sites::ALL, false);
            }
            for u in &self.others {
                span(SLOTS + (u.who & OWNER_MASK) + GUEST_STACK.0, (1 << PLACE) - GUEST_STACK.0, false);
                for (whose, room) in [(OWNER_MASK, OWNER_ROOM), (MEMORY_MASK, GUEST_ROOM as u64)] {
                    span(GLOBALS + (u.who & whose) + GUEST_GLOBALS as u64, room, false);
                }
                span(memory_of(u.who), u.memory_pages as u64 * 8192, false);
                for half in [0, WHERE_CELLS] {
                    span(tables_of(u.who) + half, u.table_len, false);
                    if links(u) {
                        span(tables_of(u.who) + half + LINKED, LINKED_ROOM, false);
                    }
                }
            }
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
    /// What makes the rows of a long run again, and where it last was: before a piece, by its number.
    program: &'a Program,
    at: std::cell::RefCell<Option<(usize, State)>>,
    /// How many rows each chip has in every shard, as a power of two.
    pub sizes: Vec<Option<usize>>,
    /// Chips that have a second table, by their place, with its rows as a power of two.
    pub seconds: Vec<(usize, usize)>,
    /// The numbers that each shard pushes and the next one pulls.
    blinds: Vec<[u64; 4]>,
}

/// The smallest table.
pub const LEAST: usize = 3;

/// The most steps that a run can have in tables of these sizes, as powers of two, in so many shards.
pub fn steps(sizes: &[Option<usize>], seconds: &[(usize, usize)], shards: usize) -> u64 {
    let step = |k: &usize| {
        *k < Class::ALL.len() || [LOAD_OVER, STORE_OVER, FAULT, TOO_DEEP, STOPPED].contains(k)
    };
    let firsts = sizes.iter().enumerate().filter_map(|(k, log)| Some((k, (*log)?)));
    let rows = firsts.chain(seconds.iter().copied()).filter(|(k, _)| step(k));
    let rows: u64 = rows.map(|(_, log)| 1 << log).sum();
    rows.saturating_mul(shards as u64)
}

fn words(chips: &[Chip], sizes: &[Option<usize>], seconds: &[(usize, usize)]) -> usize {
    let each = chips.iter().zip(sizes);
    let firsts: usize = each.map(|(c, log)| log.map_or(0, |log| c.n_words() << log)).sum();
    let seconds = seconds.iter().map(|(k, log)| chips[*k].n_words() << log);
    firsts + seconds.sum::<usize>()
}

/// The smallest table with room for so many rows, as a power of two.
fn log_room(rows: usize) -> usize {
    (rows.next_power_of_two().ilog2() as usize).max(LEAST)
}

impl<'a> Shards<'a> {
    pub fn count(&self) -> usize {
        self.blinds.len().max(1)
    }
    /// Of the tables of each.
    pub fn words(&self) -> usize {
        words(&chips(), &self.sizes, &self.seconds)
    }

    /// Tables have a power of two of rows, so on average a quarter of each is empty. Where that's too much, some chips get a second table instead of one twice as large: those first where it saves most,
    /// until it's `enough`. Leaves all as it is if it never is.
    pub fn fit(&mut self, enough: impl Fn(&Self) -> bool) -> bool {
        let n = self.count();
        // What it saves, and the two tables
        let mut halves: Vec<(usize, usize, [usize; 2])> = vec![];
        for (k, (chip, log)) in chips().iter().zip(&self.sizes).enumerate() {
            let Some(log) = *log else { continue };
            if k == BLIND || log == LEAST || self.seconds.iter().any(|(of, _)| *of == k) {
                continue;
            }
            let rows = self.run.count(k).div_ceil(n);
            let second = log_room(rows.saturating_sub(1 << (log - 1)));
            if second < log - 1 {
                let saved = chip.n_words() * ((1 << (log - 1)) - (1 << second));
                halves.push((saved, k, [log - 1, second]));
            }
        }
        halves.sort_by_key(|h| std::cmp::Reverse(h.0));
        let before = (self.sizes.clone(), self.seconds.clone());
        let mut halves = halves.into_iter();
        while !enough(self) {
            let Some((_, k, [first, second])) = halves.next() else {
                (self.sizes, self.seconds) = before;
                return false;
            };
            self.sizes[k] = Some(first);
            self.seconds.push((k, second));
            self.seconds.sort();
        }
        true
    }

    /// The tables of a shard: one for each chip that has some, and then the second ones.
    pub fn columns(&self, shard: usize) -> Vec<Columns> {
        let n = self.count();
        let windows: Vec<_> = (0..N_CHIPS)
            .map(|k| {
                let rows = self.run.count(k);
                let each = rows.div_ceil(n);
                (shard * each).min(rows)..((shard + 1) * each).min(rows)
            })
            .collect();
        let again = self.run.long.as_ref().map(|long| crate::system::time("rows again", || self.again(long, &windows)));
        let mut seconds = vec![];
        let mut all: Vec<_> = chips()
            .into_iter()
            .zip(&self.sizes)
            .enumerate()
            .filter_map(|(k, (c, log))| {
                let log = (*log)?;
                if k == BLIND {
                    let mut row = vec![1];
                    row.extend(self.blinds[shard]);
                    row.extend(self.blinds[(shard + n - 1) % n]);
                    return Some(c.fill(&row, log));
                }
                let mut rows = match &again {
                    Some(rows) => &rows[k][..],
                    None => &self.run.rows[k][windows[k].start * c.n_inputs..windows[k].end * c.n_inputs],
                };
                if let Some((_, second)) = self.seconds.iter().find(|(of, _)| *of == k) {
                    let (first, rest) = rows.split_at(rows.len().min(c.n_inputs << log));
                    seconds.push(c.fill(rest, *second));
                    rows = first;
                }
                Some(c.fill(rows, log))
            })
            .collect();
        all.extend(seconds);
        all
    }

    /// These rows of each chip, by running the pieces that they come from once more.
    fn again(&self, long: &Long, windows: &[std::ops::Range<usize>]) -> Vec<Vec<u64>> {
        let program = self.program;
        let n_inputs: Vec<usize> = chips().iter().map(|c| c.n_inputs).collect();
        let mut out: Vec<Vec<u64>> = vec![vec![]; N_CHIPS];
        let within = |i: &usize| {
            let rows = long.before[*i].iter().zip(&long.before[i + 1]);
            rows.zip(windows).any(|((from, to), w)| *from.max(&w.start) < *to.min(&w.end))
        };
        let mut made: Vec<Vec<u64>> = vec![vec![]; N_CHIPS];
        let mut at = self.at.borrow_mut();
        for piece in (0..long.before.len() - 1).filter(within) {
            let near = long.past.before(piece);
            let since = long.past.snaps[near].piece;
            let (mut now, mut state) = at.take().filter(|(now, _)| (since..=piece).contains(now)).unwrap_or_else(|| (since, long.past.state(near, &long.end)));
            while now <= piece {
                made.iter_mut().for_each(Vec::clear);
                if now == 0 {
                    // Some rows come before the first step
                    state = program.begin(&long.input, long.plan.clone(), long.lie, &mut made);
                }
                let is = program.go_on(&mut state, PIECE, long.max_fuel, &mut made);
                is.expect("it went so far before");
                now += 1;
            }
            *at = Some((now, state));
            for (k, w) in windows.iter().enumerate() {
                let (from, n) = (long.before[piece][k], n_inputs[k]);
                let [start, end] =
                    [w.start, w.end].map(|at| (at.saturating_sub(from) * n).min(made[k].len()));
                out[k].extend(&made[k][start..end]);
            }
        }
        let first = &long.before[long.before.len() - 1];
        if let Some(last) = &long.last {
            for (k, w) in windows.iter().enumerate() {
                let [start, end] = [w.start, w.end]
                    .map(|at| (at.saturating_sub(first[k]) * n_inputs[k]).min(last[k].len()));
                out[k].extend(&last[k][start..end]);
            }
            return out;
        }
        let mut at = first.clone();
        program.end(&long.end, &long.input, long.lie, |k, words| {
            if windows[k].contains(&at[k]) {
                out[k].extend(words);
            }
            at[k] += 1;
        });
        assert_eq!(at, long.rows, "the same run again");
        out
    }
}
impl Run {
    /// Which rows are in which shard says nothing about the run and needs no order: the bus connects them all. `program`: the one that this is a run of, which makes the rows of a long one again.
    pub fn split<'a>(&'a self, program: &'a Program, n: usize, rng: &mut impl CryptoRng) -> Shards<'a> {
        self.split_into(program, n, self.sizes(n), rng)
    }

    /// The same with tables of these sizes, which have to have room for the rows.
    pub fn split_into<'a>(
        &'a self,
        program: &'a Program,
        n: usize,
        sizes: Vec<Option<usize>>,
        rng: &mut impl CryptoRng,
    ) -> Shards<'a> {
        let blind = |_| std::array::from_fn(|_| rng.next_u64());
        Shards {
            run: self,
            program,
            at: Default::default(),
            sizes,
            seconds: vec![],
            blinds: (0..if n > 1 { n } else { 0 }).map(blind).collect(),
        }
    }

    /// As few shards as there can be with at most `most` words in the tables of each, and so that it's `enough`.
    pub fn shards<'a>(
        &'a self,
        program: &'a Program,
        most: usize,
        enough: impl Fn(&Shards) -> bool,
        rng: &mut impl CryptoRng,
    ) -> Shards<'a> {
        let rows = chips().into_iter().zip((0..).map(|k| self.count(k)));
        let words: usize = rows.map(|(c, r)| c.n_words() * r).sum();
        // At some point only the smallest tables are left
        for n in words.div_ceil(most.max(1)).max(1)..1 << 16 {
            let mut shards = self.split(program, n, rng);
            if shards.fit(|s| s.words() <= most && enough(s)) {
                return shards;
            }
        }
        self.split(program, 1 << 16, rng)
    }

    /// How many rows each chip has in each of `n` shards, as a power of two.
    fn sizes(&self, n: usize) -> Vec<Option<usize>> {
        (0..N_CHIPS).map(|k| match self.count(k) {
            _ if k == BLIND => (n > 1).then_some(LEAST),
            0 => None,
            rows => Some(log_room(rows.div_ceil(n))),
        })
        .collect()
    }

    fn count(&self, chip: usize) -> usize {
        match &self.long {
            Some(long) => long.rows[chip],
            None => self.rows[chip].len() / chips()[chip].n_inputs,
        }
    }
    fn lines_read(&self) -> Vec<u64> {
        match &self.long {
            Some(long) => long.lines_read.clone(),
            None => {
                let rows = self.rows[LINES].chunks(8);
                rows.filter(|r| r[0] == 1).map(|r| r[1]).collect()
            }
        }
    }

    /// All in one shard, of a run that isn't long.
    pub fn columns(&self) -> Vec<Columns> {
        assert!(self.long.is_none(), "a run that is kept");
        chips()
            .iter()
            .zip(&self.rows)
            .zip(&self.logs)
            .filter_map(|((c, r), log)| Some(c.fill(r, (*log)?)))
            .collect()
    }
    pub fn n_rows(&self) -> Vec<(&'static str, usize)> {
        let chips = chips().into_iter().enumerate();
        chips.map(|(k, c)| (c.name, self.count(k))).collect()
    }
    /// For tests: rows of one chip, to change.
    pub fn rows_of(&mut self, name: &str) -> &mut Vec<u64> {
        assert!(self.long.is_none(), "a run that is kept");
        let at = chips()
            .iter()
            .position(|c| c.name == name)
            .expect("a chip of that name");
        &mut self.rows[at]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{slices, stated};

    /// Between the end of a space and the first cell of the next lies at least one number. If they touched, two links of the chain of cells would cross there, and one of them could open a cell twice.
    #[test]
    fn spaces_lie_apart() {
        let module = |table: usize, globals: usize| {
            let globals = "(global (mut i32) (i32.const 1))".repeat(globals);
            let text = format!(
                r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1 65535) (table {table} funcref) {globals}
                (func (export "_start") (call $exit (i32.const 0))))"#
            );
            wat::parse_str(text).unwrap()
        };
        let [a, b, c] = [module(1, 0), module(0, 1), module(9, 900)];
        let programs = [
            ("one", stated::program(&a).unwrap()),
            ("three", stated::process(&a, &[&b, &c]).unwrap()),
            ("a slice", slices::program(&c).unwrap()),
            ("hidden", stated::hidden()),
            ("hidden, for whoever has it", stated::hide(&a, [1; 32]).unwrap().0),
            ("a translation", stated::translation()),
        ];
        for (what, program) in programs {
            let mut spaces = program.spaces();
            spaces.retain(|s| s.end > s.start);
            spaces.sort_by_key(|s| s.start);
            for two in spaces.windows(2) {
                assert!(two[0].end < two[1].start, "{what}: {:x} and {:x}", two[0].end, two[1].start);
            }
            assert!(spaces.len() > 5, "{what}");
        }
    }
}
