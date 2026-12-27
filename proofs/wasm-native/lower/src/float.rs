//! Floating point: sums, products, quotients, roots and changes of width are lines of their own, and all else is made from these and from lines for whole numbers. The bits are those of the reference
//! (`softfloat.rs` of `chronolog-wasm-compiler`). An `f32` lies in the low half of a slot, and the high half is zero.

use chronolog_wasm_compiler::ir::{ConvOp, FloatBinOp, FloatUnOp};

use crate::{
    Alu, Block, Cc, Class, End, Fun, I, K, LOW, R, Reg, Sh, V, cut,
    program::floats::{product, sum},
};

/// How a format lies in its bits.
#[derive(Clone, Copy)]
struct Format {
    wide: bool,
    /// Bits of the fraction.
    m: u64,
    bias: u64,
}
const F32: Format = Format {
    wide: false,
    m: 23,
    bias: 127,
};
const F64: Format = Format {
    wide: true,
    m: 52,
    bias: 1023,
};
impl Format {
    fn sign(self) -> u64 {
        1 << if self.wide { 63 } else { 31 }
    }
    fn abs(self) -> u64 {
        self.sign() - 1
    }
    fn inf(self) -> u64 {
        (2 * self.bias + 1) << self.m
    }
    /// Two to this power.
    fn two(self, e: u64) -> u64 {
        (self.bias + e) << self.m
    }
    fn sum(self) -> u64 {
        if self.wide { sum::F64 } else { sum::F32 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Down,
    Up,
    ToZero,
    Nearest,
}

impl Fun {
    fn float(&mut self, class: Class, flags: u64, a: V, b: V) -> V {
        let d = self.reg();
        self.i(I::Float(class, flags, d, a, b));
        R(d)
    }
    fn sum(&mut self, flags: u64, a: V, b: V) -> V {
        self.float(Class::FSum, flags, a, b)
    }
    /// Two ways from here, of which the first is gone on with.
    fn fork(&mut self, cc: Cc, wide: bool, a: V, b: V) -> Block {
        let (yes, no) = (self.block(), self.block());
        self.end(End::Br(cc, wide, a, b, yes, no));
        self.at = yes;
        no
    }
    /// This is the result here, and what is at `next` comes now.
    fn done(&mut self, d: Reg, v: V, all: Block, next: Block) {
        self.mov(d, v);
        self.end(End::Jump(all));
        self.at = next;
    }

    pub(crate) fn float_unary(&mut self, op: FloatUnOp, d: Reg, a: V) {
        use FloatUnOp::*;
        let f = match op {
            F32Abs | F32Neg | F32Ceil | F32Floor | F32Trunc | F32Nearest | F32Sqrt => F32,
            F64Abs | F64Neg | F64Ceil | F64Floor | F64Trunc | F64Nearest | F64Sqrt => F64,
        };
        match op {
            F32Abs | F64Abs => {
                let v = self.alu(Alu::And, true, a, K(f.abs()));
                self.mov(d, v);
            }
            F32Neg | F64Neg => {
                let v = self.alu(Alu::Xor, true, a, K(f.sign()));
                self.mov(d, v);
            }
            F32Sqrt | F64Sqrt => {
                let v = self.float(Class::FMul, product::flags(product::SQRT, !f.wide), a, a);
                self.mov(d, v);
            }
            F64Ceil => self.whole(f, Way::Up, d, a),
            F64Floor => self.whole(f, Way::Down, d, a),
            F64Trunc => self.whole(f, Way::ToZero, d, a),
            F32Nearest | F64Nearest => self.whole(f, Way::Nearest, d, a),
            F32Ceil | F32Floor | F32Trunc => {
                let way = match op {
                    F32Ceil => Way::Up,
                    F32Floor => Way::Down,
                    _ => Way::ToZero,
                };
                let (wide, v) = (self.sum(sum::TO_F64, a, a), self.reg());
                self.whole(F64, way, v, wide);
                let v = self.sum(sum::DOWN, R(v), R(v));
                self.mov(d, v);
            }
        }
    }

    pub(crate) fn float_binary(&mut self, op: FloatBinOp, d: Reg, a: V, b: V) {
        use FloatBinOp::*;
        let f = match op {
            F32Eq | F32Ne | F32Lt | F32Gt | F32Le | F32Ge | F32Add | F32Sub | F32Mul | F32Div
            | F32Min | F32Max | F32Copysign => F32,
            _ => F64,
        };
        let of = |op| product::flags(op, !f.wide);
        // As one instruction, so that a branch finds it
        let mut compare = |so, a, b| {
            self.i(I::Float(Class::FSum, sum::compare(so, !f.wide), d, a, b));
            R(d)
        };
        let v = match op {
            F32Add | F64Add => self.sum(f.sum(), a, b),
            F32Sub | F64Sub => self.sum(f.sum() | sum::SUB, a, b),
            F32Mul | F64Mul => self.float(Class::FMul, of(product::MUL), a, b),
            F32Div | F64Div => self.float(Class::FMul, of(product::DIV), a, b),
            F32Copysign | F64Copysign => {
                let (x, s) = (
                    self.alu(Alu::And, true, a, K(f.abs())),
                    self.alu(Alu::And, true, b, K(f.sign())),
                );
                self.alu(Alu::Or, true, x, s)
            }
            F32Eq | F64Eq => compare(sum::EQUAL, a, b),
            F32Ne | F64Ne => compare(sum::EQUAL | sum::NOT, a, b),
            F32Lt | F64Lt => compare(sum::LESS, a, b),
            F32Gt | F64Gt => compare(sum::LESS, b, a),
            F32Le | F64Le => compare(sum::LESS | sum::EQUAL, a, b),
            F32Ge | F64Ge => compare(sum::LESS | sum::EQUAL, b, a),
            F32Min | F64Min => self.sum(sum::pick(false, !f.wide), a, b),
            F32Max | F64Max => self.sum(sum::pick(true, !f.wide), a, b),
        };
        self.mov(d, v);
    }

    /// Next to a number whose last place is one, a sum has no fraction left. All ways but to the nearest are for an `f64`.
    fn whole(&mut self, f: Format, way: Way, d: Reg, a: V) {
        let all = self.block();
        let x = self.alu(Alu::And, true, a, K(f.abs()));
        let sign = self.alu(Alu::And, true, a, K(f.sign()));
        let large = self.fork(Cc::Lt, true, x, K(f.two(f.m)));
        let (sum, minus) = (f.sum(), f.sum() | sum::SUB);
        let v = match way {
            Way::Nearest | Way::ToZero => {
                let far = self.alu(Alu::Or, true, sign, K(f.two(f.m)));
                let cut = if way == Way::ToZero { sum::DIRECTED } else { 0 };
                let v = self.sum(sum | cut, a, far);
                self.sum(minus, v, far)
            }
            // Above 2^52 and below 2^53, whatever the sign: there, less of a sum is less
            Way::Down => {
                let one = self.shift(Sh::ShrU, true, sign, K(63 - f.m));
                let far = self.alu(Alu::Add, true, one, K(f.two(f.m)));
                let v = self.sum(sum | sum::DIRECTED, a, far);
                self.sum(minus, v, far)
            }
            // -a, down
            Way::Up => {
                let one = self.shift(Sh::ShrS, true, sign, K(63 - f.m));
                let far = self.alu(Alu::Add, true, one, K(f.two(f.m + 1)));
                let v = self.sum(minus | sum::DIRECTED, far, a);
                self.sum(minus, far, v)
            }
        };
        let v = self.alu(Alu::Or, true, v, sign);
        self.done(d, v, all, large);
        // There is no fraction in it, but a NaN becomes the canonical one: the sum with a zero of its sign
        let v = self.sum(sum, a, sign);
        self.done(d, v, all, all);
    }

    /// `strict`: what doesn't fit traps, and else it is the nearest that does.
    fn to_whole(&mut self, from: Format, bits: u64, signed: bool, strict: bool, d: Reg, a: V) {
        let all = self.block();
        let (f, wide) = (F64, bits == 64);
        let a = if from.wide {
            a
        } else {
            self.sum(sum::TO_F64, a, a)
        };
        let room = match (wide, signed) {
            (true, _) => 52,
            (false, true) => 31,
            (false, false) => 32,
        };
        let abs = |g: &mut Self| g.alu(Alu::And, true, a, K(f.abs()));
        let negative = |g: &mut Self| g.fork(Cc::GeS, true, a, K(0));
        // Of those without a sign only what has none. What is above -1 has another way
        let x = if signed { abs(self) } else { a };
        let other = self.fork(Cc::Lt, true, x, K(f.two(room)));
        // Next to 2^52 it lies in the lowest bits as a whole number does
        let v = self.sum(sum::DIRECTED, x, K(f.two(52)));
        let v = self.alu(Alu::And, true, v, K((1 << 52) - 1));
        if signed {
            let minus = negative(self);
            self.done(d, v, all, minus);
            let v = self.alu(Alu::Sub, wide, K(0), v);
            self.done(d, v, all, other);
        } else {
            self.done(d, v, all, other);
        }

        let x = if signed { x } else { abs(self) };
        if !signed {
            let some = self.fork(Cc::Lt, true, x, K(f.two(0)));
            self.done(d, K(0), all, some);
        }
        let large = "a number that is too large for a whole one";
        if wide {
            let e = self.shift(Sh::ShrU, true, x, K(f.m));
            let limit = if signed { bits - 1 } else { bits };
            let over = self.fork(Cc::Lt, true, e, K(f.bias + limit));
            // Its first bit at the top, and then where it belongs
            let top = self.shift(Sh::Shl, true, x, K(63 - f.m));
            let top = self.alu(Alu::Or, true, top, K(1 << 63));
            let by = self.alu(Alu::Sub, true, K(f.bias + 63), e);
            let v = self.shift(Sh::ShrU, true, top, by);
            let minus = negative(self);
            self.done(d, v, all, minus);
            if signed {
                let v = self.alu(Alu::Sub, true, K(0), v);
                self.done(d, v, all, over);
            } else if strict {
                self.end(End::Trap(large.into()));
                self.at = over;
            } else {
                self.done(d, K(0), all, over);
            }
        }

        let lowest = cut(wide, 1 << (bits - 1));
        if strict {
            if signed {
                // The lowest one, and what has a fraction beside it
                let first = f.sign() | f.two(bits - 1);
                let n = 1 << f.m.saturating_sub(bits - 1);
                let from = self.alu(Alu::Sub, true, a, K(first));
                let other = self.fork(Cc::Lt, true, from, K(n));
                self.done(d, K(lowest), all, other);
            }
            let nan = self.trap("what isn't a number as a whole one");
            self.check(Cc::Lt, x, K(f.inf() + 1), nan);
            self.end(End::Trap(large.into()));
            self.at = all;
            return;
        }
        let nan = self.fork(Cc::Lt, true, x, K(f.inf() + 1));
        let minus = negative(self);
        let most = cut(wide, u64::MAX);
        self.done(d, K(if signed { most >> 1 } else { most }), all, minus);
        self.done(d, K(if signed { lowest } else { 0 }), all, nan);
        self.done(d, K(0), all, all);
    }

    /// A whole number of up to 32 bits lies in the fraction of 2^52, or of 2^84 if it stands for that many times 2^32, and what is too much goes away again.
    fn from_whole(&mut self, f: Format, wide: bool, signed: bool, d: Reg, a: V) {
        const LOW_PART: u64 = 0x433 << 52;
        const HIGH_PART: u64 = 0x453 << 52;
        const MINUS: u64 = 1 << 63;
        let last = if f.wide { sum::F64 } else { sum::F64_TO_F32 };
        // From -2^31 on, as if it began at 0
        let half = if signed { 1 << 31 } else { 0 };
        if !wide {
            let v = self.alu(Alu::Xor, true, a, K(LOW_PART | half));
            let v = self.sum(last, v, K(MINUS | LOW_PART | half));
            return self.mov(d, v);
        }
        let high = self.shift(Sh::ShrU, true, a, K(32));
        let high = self.alu(Alu::Xor, true, high, K(HIGH_PART | half));
        let low = self.alu(Alu::And, true, a, K(LOW));
        let low = self.alu(Alu::Or, true, low, K(LOW_PART));
        // 2^84 and 2^52, and 2^63 for the sign. This has no rest
        let high = self.sum(sum::F64, high, K(MINUS | HIGH_PART | 1 << 20 | half));
        let v = self.sum(last, high, low);
        self.mov(d, v);
    }

    /// Whether it is a conversion from or to floating point.
    pub(crate) fn float_conversion(&mut self, op: ConvOp, d: Reg, a: V) -> bool {
        use ConvOp::*;
        let mut to = |f, bits, signed, strict| self.to_whole(f, bits, signed, strict, d, a);
        match op {
            I32TruncF32S => to(F32, 32, true, true),
            I32TruncF32U => to(F32, 32, false, true),
            I32TruncF64S => to(F64, 32, true, true),
            I32TruncF64U => to(F64, 32, false, true),
            I64TruncF32S => to(F32, 64, true, true),
            I64TruncF32U => to(F32, 64, false, true),
            I64TruncF64S => to(F64, 64, true, true),
            I64TruncF64U => to(F64, 64, false, true),
            I32TruncSatF32S => to(F32, 32, true, false),
            I32TruncSatF32U => to(F32, 32, false, false),
            I32TruncSatF64S => to(F64, 32, true, false),
            I32TruncSatF64U => to(F64, 32, false, false),
            I64TruncSatF32S => to(F32, 64, true, false),
            I64TruncSatF32U => to(F32, 64, false, false),
            I64TruncSatF64S => to(F64, 64, true, false),
            I64TruncSatF64U => to(F64, 64, false, false),
            F32ConvertI32S => self.from_whole(F32, false, true, d, a),
            F32ConvertI32U => self.from_whole(F32, false, false, d, a),
            F32ConvertI64S => self.from_whole(F32, true, true, d, a),
            F32ConvertI64U => self.from_whole(F32, true, false, d, a),
            F64ConvertI32S => self.from_whole(F64, false, true, d, a),
            F64ConvertI32U => self.from_whole(F64, false, false, d, a),
            F64ConvertI64S => self.from_whole(F64, true, true, d, a),
            F64ConvertI64U => self.from_whole(F64, true, false, d, a),
            F64PromoteF32 | F32DemoteF64 => {
                let up = op == F64PromoteF32;
                let v = self.sum(if up { sum::TO_F64 } else { sum::DOWN }, a, a);
                self.mov(d, v);
            }
            I32WrapI64 | I64ExtendI32S | I64ExtendI32U | I32ReinterpretF32 | I64ReinterpretF64
            | F32ReinterpretI32 | F64ReinterpretI64 => return false,
        }
        true
    }
}
