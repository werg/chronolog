//! Floating point: sums, products, quotients, roots and changes of width are lines of their own, and all else is made from these and from lines for whole numbers. The bits are those of the reference
//! (`softfloat.rs` of `chronolog-wasm-compiler`). An `f32` lies in the low half of a slot, and the high half is zero.

use chronolog_wasm_compiler::ir::{ConvOp, FloatBinOp, FloatUnOp};

use crate::{
    Alu, Block, Cc, Class, End, Fun, I,
    K, LOW, R, Reg, Sh, V, cut,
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
    fn nan(self) -> u64 {
        self.inf() | 1 << (self.m - 1)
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
            F32Ceil | F64Ceil => self.whole(f, Way::Up, d, a),
            F32Floor | F64Floor => self.whole(f, Way::Down, d, a),
            F32Trunc | F64Trunc => self.whole(f, Way::ToZero, d, a),
            F32Nearest | F64Nearest => self.nearest(f, d, a),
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
            F32Eq | F64Eq => return self.equal(f, false, d, a, b),
            F32Ne | F64Ne => return self.equal(f, true, d, a, b),
            F32Lt | F64Lt => return self.order_of(f, false, d, a, b),
            F32Gt | F64Gt => return self.order_of(f, false, d, b, a),
            F32Le | F64Le => return self.order_of(f, true, d, a, b),
            F32Ge | F64Ge => return self.order_of(f, true, d, b, a),
            F32Min | F64Min => return self.least(f, true, d, a, b),
            F32Max | F64Max => return self.least(f, false, d, a, b),
        };
        self.mov(d, v);
    }

    /// Goes on if neither is a NaN, and else elsewhere, with the two without their signs.
    fn no_nan(&mut self, f: Format, a: V, b: V, other: Block) {
        for v in [a, b] {
            let x = self.alu(Alu::And, true, v, K(f.abs()));
            self.check(Cc::Lt, x, K(f.inf() + 1), other);
        }
    }

    fn equal(&mut self, f: Format, not: bool, d: Reg, a: V, b: V) {
        let all = self.block();
        let differ = self.fork(Cc::Eq, true, a, b);
        // The same bits, which are equal but for a NaN
        let x = self.alu(Alu::And, true, a, K(f.abs()));
        let cc = if not { Cc::Ge } else { Cc::Lt };
        self.i(I::Set(cc, true, d, x, K(f.inf() + 1)));
        self.end(End::Jump(all));
        self.at = differ;
        // Two zeros
        let any = self.alu(Alu::Or, true, a, b);
        let x = self.alu(Alu::And, true, any, K(f.abs()));
        let cc = if not { Cc::Ne } else { Cc::Eq };
        self.i(I::Set(cc, true, d, x, K(0)));
        self.end(End::Jump(all));
        self.at = all;
    }

    /// `a < b`, or `a <= b`.
    fn order_of(&mut self, f: Format, or_equal: bool, d: Reg, a: V, b: V) {
        let (all, nan) = (self.block(), self.block());
        let set = |g: &mut Fun, below: bool, a: V, b: V, next: Block| {
            // By their bits: a < b, or not b < a
            let less = if below { Cc::LtS } else { Cc::Lt };
            g.i(if or_equal {
                I::Set(less.not(), f.wide, d, b, a)
            } else {
                I::Set(less, f.wide, d, a, b)
            });
            g.end(End::Jump(all));
            g.at = next;
        };
        self.no_nan(f, a, b, nan);
        let any = self.alu(Alu::Or, true, a, b);
        let signs = self.fork(Cc::GeS, f.wide, any, K(0));
        set(self, false, a, b, signs);
        let both = self.alu(Alu::And, true, a, b);
        let one = self.fork(Cc::LtS, f.wide, both, K(0));
        // The further from zero, the less
        set(self, false, b, a, one);
        let x = self.alu(Alu::And, true, any, K(f.abs()));
        let some = self.fork(Cc::Eq, true, x, K(0));
        self.done(d, K(or_equal as u64), all, some);
        set(self, true, a, b, nan);
        self.done(d, K(0), all, all);
    }

    /// The lesser of two, or the greater one.
    fn least(&mut self, f: Format, least: bool, d: Reg, a: V, b: V) {
        let (all, nan) = (self.block(), self.block());
        self.no_nan(f, a, b, nan);
        let any = self.alu(Alu::Or, true, a, b);
        let both = self.alu(Alu::And, true, a, b);
        let x = self.alu(Alu::And, true, any, K(f.abs()));
        let some = self.fork(Cc::Eq, true, x, K(0));
        // Zeros: a sign wins, or loses
        self.done(d, if least { any } else { both }, all, some);
        // Turned around for two with a sign
        let less = self.reg();
        self.i(I::Set(Cc::LtS, f.wide, less, a, b));
        let signs = self.shift(Sh::ShrU, true, both, K(if f.wide { 63 } else { 31 }));
        let less = self.alu(Alu::Xor, true, R(less), signs);
        let (x, y) = if least { (a, b) } else { (b, a) };
        let v = self.reg();
        self.i(I::Select(v, x, y, less));
        self.done(d, R(v), all, nan);
        self.done(d, K(f.nan()), all, all);
    }

    /// Goes on if there can be a fraction. All else is itself, but a NaN becomes the canonical one: the sum with a zero of its sign.
    fn fraction(&mut self, f: Format, d: Reg, a: V, x: V, sign: V, all: Block) {
        let large = self.fork(Cc::Lt, true, x, K(f.two(f.m)));
        let go = std::mem::replace(&mut self.at, large);
        let v = self.sum(f.sum(), a, sign);
        self.done(d, v, all, go);
    }

    fn nearest(&mut self, f: Format, d: Reg, a: V) {
        let all = self.block();
        let x = self.alu(Alu::And, true, a, K(f.abs()));
        let sign = self.alu(Alu::And, true, a, K(f.sign()));
        self.fraction(f, d, a, x, sign, all);
        // Next to a number whose last place is one, a sum has no fraction left
        let far = self.alu(Alu::Or, true, sign, K(f.two(f.m)));
        let v = self.sum(f.sum(), a, far);
        let v = self.sum(f.sum() | sum::SUB, v, far);
        let v = self.alu(Alu::Or, true, v, sign);
        self.done(d, v, all, all);
    }

    fn whole(&mut self, f: Format, way: Way, d: Reg, a: V) {
        let (all, cut) = (self.block(), self.block());
        let x = self.alu(Alu::And, true, a, K(f.abs()));
        let sign = self.alu(Alu::And, true, a, K(f.sign()));
        self.fraction(f, d, a, x, sign, all);
        let v = self.reg();
        let more = self.fork(Cc::Lt, true, x, K(f.two(0)));
        self.done(v, sign, cut, more);
        let e = self.shift(Sh::ShrU, true, x, K(f.m));
        let by = self.alu(Alu::Sub, true, e, K(f.bias));
        let below = self.shift(Sh::ShrU, true, K((1 << f.m) - 1), by);
        let stays = self.alu(Alu::Xor, true, below, K(u64::MAX));
        let kept = self.alu(Alu::And, true, a, stays);
        self.done(v, kept, cut, cut);
        // Towards zero so far
        if way != Way::ToZero {
            let differs = self.fork(Cc::Eq, true, R(v), a);
            self.done(d, R(v), all, differs);
            let cc = if way == Way::Down { Cc::Eq } else { Cc::Ne };
            let other = self.fork(cc, true, sign, K(0));
            self.done(d, R(v), all, other);
            let one = f.two(0) | if way == Way::Down { f.sign() } else { 0 };
            let next = self.sum(f.sum(), R(v), K(one));
            return self.done(d, next, all, all);
        }
        self.done(d, R(v), all, all);
    }

    /// `strict`: what doesn't fit traps, and else it is the nearest that does.
    fn to_whole(&mut self, f: Format, bits: u64, signed: bool, strict: bool, d: Reg, a: V) {
        let all = self.block();
        let wide = bits == 64;
        let x = self.alu(Alu::And, true, a, K(f.abs()));
        let e = self.shift(Sh::ShrU, true, x, K(f.m));
        let some = self.fork(Cc::Lt, true, e, K(f.bias));
        self.done(d, K(0), all, some);
        let limit = if signed { bits - 1 } else { bits };
        let over = self.fork(Cc::Lt, true, e, K(f.bias + limit));
        // Its first bit at the top, and then where it belongs
        let top = self.shift(Sh::Shl, true, x, K(63 - f.m));
        let top = self.alu(Alu::Or, true, top, K(1 << 63));
        let by = self.alu(Alu::Sub, true, K(f.bias + 63), e);
        let v = self.shift(Sh::ShrU, true, top, by);
        let minus = self.fork(Cc::GeS, f.wide, a, K(0));
        self.done(d, v, all, minus);
        let large = "a number that is too large for a whole one";
        if signed {
            let v = self.alu(Alu::Sub, wide, K(0), v);
            self.done(d, v, all, over);
        } else if strict {
            self.end(End::Trap(large.into()));
            self.at = over;
        } else {
            self.done(d, K(0), all, over);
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
        let minus = self.fork(Cc::GeS, f.wide, a, K(0));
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
