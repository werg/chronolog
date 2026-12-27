//! The floating point of WebAssembly in integers, bit for bit as `chronolog-wasm-compiler` has it (`softfloat.rs` there): rounded to the nearest and to even where two are as near, and every NaN that
//! an operation makes is the canonical one. `abs`, `neg` and `copysign` keep a NaN as it is. An `f32` lies in the low half of a word, and the high half is zero, as slots of the machine have it.
//!
//! It is written for a machine that pays the same for nearly every line, also for a branch, that has the quotient of two words but not a high half of a product, and that counts leading zeros in 27
//! lines. So there are no tables, no memory and no loops over bits, and what is rare is a function of its own.
#![no_std]
#![forbid(unsafe_code)]

/// How a format lies in its bits.
pub trait Format {
    /// Bits of the fraction.
    const M: u32;
    const BIAS: u64;
    /// Infinity, and the bits of the exponent.
    const INF: u64;

    const SIGN: u64 = Self::INF + (1 << Self::M);
    /// Every bit but the sign.
    const ABS: u64 = Self::SIGN - 1;
    /// The bit that a normal number has before its fraction.
    const ONE: u64 = 1 << Self::M;
    const NAN: u64 = Self::INF | Self::ONE >> 1;
    /// How far a fraction is moved up while it is worked with. Its first bit is at 61 then, so two of them have room for their sum.
    const UP: u32 = 61 - Self::M;
}
pub struct F32;
impl Format for F32 {
    const M: u32 = 23;
    const BIAS: u64 = 127;
    const INF: u64 = 0xff << 23;
}
pub struct F64;
impl Format for F64 {
    const M: u32 = 52;
    const BIAS: u64 = 1023;
    const INF: u64 = 0x7ff << 52;
}

const TOP: u64 = 1 << 61;

/// Puts a number together. `m` has its first bit at 61, or `e` is 0 and it is less; what is below the fraction decides how it is rounded. `e` is the exponent less one, since that bit of `m` adds one.
#[inline(always)]
fn round<F: Format>(sign: u64, e: u64, m: u64) -> u64 {
    let half = 1u64 << (F::UP - 1);
    let mut r = (m + half) >> F::UP;
    if m & (2 * half - 1) == half {
        rare();
        r &= !1;
    }
    let v = (e << F::M) + r;
    if v >= F::INF {
        rare();
        return F::INF | sign;
    }
    v | sign
}

/// Moves down and keeps in the last bit whether anything was lost.
#[inline(always)]
fn down(m: u64, by: u64) -> u64 {
    if by < 64 {
        m >> by | (m << (by.wrapping_neg() & 63) != 0) as u64
    } else {
        (m != 0) as u64
    }
}

/// What is rare: a branch costs one line, and working out both ways and choosing costs more.
#[cold]
#[inline(always)]
fn rare() {}

/// How many zeros are before the first bit, if there is one.
#[inline(always)]
fn zeros(m: u64) -> u64 {
    m.leading_zeros() as u64
}

#[inline(always)]
fn nan<F: Format>(a: u64) -> bool {
    a & F::ABS > F::INF
}

#[inline(always)]
pub fn add<F: Format>(a: u64, b: u64) -> u64 {
    let (x, y) = (a & F::ABS, b & F::ABS);
    // The larger one first
    if x >= y {
        add_ordered::<F>(a, x, y, a ^ b)
    } else {
        add_ordered::<F>(b, y, x, a ^ b)
    }
}
pub fn sub<F: Format>(a: u64, b: u64) -> u64 {
    add::<F>(a, b ^ F::SIGN)
}

#[inline(always)]
fn add_ordered<F: Format>(a: u64, x: u64, y: u64, signs: u64) -> u64 {
    if x >= F::INF {
        // The larger one is infinite or no number
        rare();
        return if x > F::INF || y == F::INF && signs & F::SIGN != 0 {
            F::NAN
        } else {
            a
        };
    }
    let sign = a & F::SIGN;
    let (mut e, mut f) = (x >> F::M, y >> F::M);
    let (mut m, mut n) = (x & (F::ONE - 1) | F::ONE, y & (F::ONE - 1) | F::ONE);
    if f == 0 {
        // Subnormal numbers have the exponent of the smallest normal ones, and nothing before their fraction
        (f, n) = (1, y);
        if e == 0 {
            (e, m) = (1, x);
        }
    }
    m <<= F::UP;
    n <<= F::UP;
    let by = e - f;
    n = if by <= F::UP as u64 {
        n >> by
    } else {
        down(n, by)
    };
    e -= 1;
    if signs & F::SIGN == 0 {
        m += n;
        if m >= 2 * TOP {
            m = m >> 1 | m & 1;
            e += 1;
        }
        return round::<F>(sign, e, m);
    }
    m -= n;
    if m < TOP {
        if m == 0 {
            return 0;
        }
        let up = zeros(m) - 2;
        let up = if up < e { up } else { e };
        m <<= up;
        e -= up;
    }
    round::<F>(sign, e, m)
}

/// The exponent, which can be below 1 for a subnormal number, and the fraction with its first bit.
#[inline(always)]
fn parts<F: Format>(x: u64) -> (u64, u64) {
    if x >= F::ONE {
        return (x >> F::M, x & (F::ONE - 1) | F::ONE);
    }
    rare();
    let up = zeros(x) - (63 - F::M as u64);
    (1u64.wrapping_sub(up), x << up)
}

/// As [`round`], for an exponent less one that can be below 0.
#[inline(always)]
fn round_low<F: Format>(sign: u64, e: u64, m: u64) -> u64 {
    let (mut e, mut m) = (e, m);
    if (e as i64) < 0 {
        rare();
        (e, m) = (0, down(m, e.wrapping_neg()));
    }
    round::<F>(sign, e, m)
}

#[inline(always)]
pub fn mul<F: Format>(a: u64, b: u64) -> u64 {
    let (x, y) = (a & F::ABS, b & F::ABS);
    let sign = (a ^ b) & F::SIGN;
    if x.wrapping_sub(1) >= F::INF - 1 || y.wrapping_sub(1) >= F::INF - 1 {
        // Zero, infinite or no number
        rare();
        return if x > F::INF || y > F::INF {
            F::NAN
        } else if x == F::INF || y == F::INF {
            if x == 0 || y == 0 {
                F::NAN
            } else {
                F::INF | sign
            }
        } else {
            sign
        };
    }
    let ((e, m), (f, n)) = (parts::<F>(x), parts::<F>(y));
    let e = e.wrapping_add(f).wrapping_sub(F::BIAS);
    // The first bit comes to 61 or 60
    let mut p = if F::M == 23 {
        (m * n) << 14
    } else {
        // Both have their first bit at 62, and this is the high half of what comes out
        let (m, n) = (m << 10, n << 10);
        let (mh, ml, nh, nl) = (m >> 32, m & LOW, n >> 32, n & LOW);
        let mid = mh * nl + ml * nh + ((ml * nl) >> 32);
        (mh * nh + (mid >> 32)) | (m.wrapping_mul(n) != 0) as u64
    };
    // Less one, and one more if the product of two numbers from 1 to 2 is at least 2
    let mut e = e;
    if p < TOP {
        p <<= 1;
        e = e.wrapping_sub(1);
    }
    round_low::<F>(sign, e, p)
}
const LOW: u64 = 0xffff_ffff;

#[inline(always)]
pub fn div<F: Format>(a: u64, b: u64) -> u64 {
    let (x, y) = (a & F::ABS, b & F::ABS);
    let sign = (a ^ b) & F::SIGN;
    if x.wrapping_sub(1) >= F::INF - 1 || y.wrapping_sub(1) >= F::INF - 1 {
        return if x > F::INF || y > F::INF || x == y {
            F::NAN
        } else if x == F::INF || y == 0 {
            F::INF | sign
        } else {
            sign
        };
    }
    let ((e, m), (f, n)) = (parts::<F>(x), parts::<F>(y));
    let mut e = e.wrapping_sub(f).wrapping_add(F::BIAS - 1);
    // The first bit comes to 61 or 60
    let mut q = if F::M == 23 {
        let q = (m << 38) / n;
        q << 23 | (q * n != m << 38) as u64
    } else {
        // Two digits by a divisor that is a little too large, so what is left never goes below 0, and then at most two more
        let d = (n >> 21) + 1;
        let q = (m << 11) / d;
        let r = (m << 32).wrapping_sub(q.wrapping_mul(n));
        let p = (r << 8) / d;
        let mut r = (r << 29).wrapping_sub(p.wrapping_mul(n));
        let mut q = (q << 29) + p;
        while r >= n {
            r -= n;
            q += 1;
        }
        q | (r != 0) as u64
    };
    if q < TOP {
        q <<= 1;
        e = e.wrapping_sub(1);
    }
    round_low::<F>(sign, e, q)
}

/// The root of `n`, which is at least `1 << 62`, and what is left.
#[inline(always)]
fn root(n: u64) -> (u64, u64) {
    // A line that is at most 3 % off, and then three times half as wrong squared
    let mut x = (((n >> 32) * 0xaaaa_aaab) >> 32) + 0x5aaa_aaab;
    x = (x + n / x) >> 1;
    x = (x + n / x) >> 1;
    x = (x + n / x) >> 1;
    let r = n.wrapping_sub(x.wrapping_mul(x));
    if (r as i64) < 0 {
        (x - 1, r.wrapping_add(2 * x - 1))
    } else {
        (x, r)
    }
}

#[inline(always)]
pub fn sqrt<F: Format>(a: u64) -> u64 {
    if a.wrapping_sub(1) >= F::INF - 1 {
        return if a & F::ABS == 0 || a == F::INF {
            a
        } else {
            F::NAN
        };
    }
    let (e, m) = parts::<F>(a);
    // Exponents of an even power of two
    let e = e.wrapping_add(F::BIAS);
    let n = m << (62 - F::M) << (e & 1);
    let e = (e >> 1) - 1;
    let (r, rest) = root(n);
    let m = if F::M == 23 {
        r << 30 | (rest != 0) as u64
    } else {
        // 32 bits more, by what is left
        let q = (rest << 31) / r;
        let u = (rest << 31).wrapping_sub(q.wrapping_mul(r));
        let s = (r << 32) + q;
        let square = q.wrapping_mul(q);
        // What is left then is `u << 33` less the square
        let less = u >> 31 == 0 && (u << 33 < square || q >> 32 != 0);
        let more = u << 33 != square || q >> 32 != 0 || u >> 31 != 0;
        let s = s - less as u64;
        s >> 2 | (more || s & 3 != 0) as u64
    };
    round::<F>(0, e, m)
}

/// How a number becomes a whole one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Down,
    Up,
    ToZero,
    Nearest,
}

#[inline(always)]
fn whole<F: Format>(a: u64, way: Way) -> u64 {
    let x = a & F::ABS;
    let sign = a ^ x;
    let e = x >> F::M;
    if e >= F::BIAS + F::M as u64 {
        // It has no fraction, or it is no number
        return if x > F::INF { F::NAN } else { a };
    }
    let away = match way {
        Way::Down => sign != 0,
        Way::Up => sign == 0,
        _ => false,
    };
    if e < F::BIAS {
        // Less than 1
        let one = if way == Way::Nearest {
            x > (F::BIAS - 1) << F::M
        } else {
            away && x != 0
        };
        return if one { F::BIAS << F::M | sign } else { sign };
    }
    let below = (F::ONE - 1) >> (e - F::BIAS);
    if way == Way::Nearest {
        let half = (below >> 1) + 1;
        let v = a + half;
        // As near to both: the even one
        return if a & below == half {
            v & !(2 * below + 1)
        } else {
            v & !below
        };
    }
    (if away { a + below } else { a }) & !below
}
pub fn ceil<F: Format>(a: u64) -> u64 {
    whole::<F>(a, Way::Up)
}
pub fn floor<F: Format>(a: u64) -> u64 {
    whole::<F>(a, Way::Down)
}
pub fn trunc<F: Format>(a: u64) -> u64 {
    whole::<F>(a, Way::ToZero)
}
pub fn nearest<F: Format>(a: u64) -> u64 {
    whole::<F>(a, Way::Nearest)
}

pub fn abs<F: Format>(a: u64) -> u64 {
    a & F::ABS
}
pub fn neg<F: Format>(a: u64) -> u64 {
    a ^ F::SIGN
}
pub fn copysign<F: Format>(a: u64, b: u64) -> u64 {
    a & F::ABS | b & F::SIGN
}

/// Whether `a` is less, of two numbers. Both zeros are the same.
#[inline(always)]
fn less<F: Format>(a: u64, b: u64) -> bool {
    if (a | b) & F::SIGN == 0 {
        return a < b;
    }
    // With a sign, the larger number is the lesser one
    rare();
    if a & b & F::SIGN != 0 {
        b < a
    } else {
        a & F::SIGN != 0 && (a | b) & F::ABS != 0
    }
}
#[inline(always)]
fn any_nan<F: Format>(a: u64, b: u64) -> bool {
    nan::<F>(a) || nan::<F>(b)
}
pub fn eq<F: Format>(a: u64, b: u64) -> u64 {
    if a == b {
        !nan::<F>(a) as u64
    } else {
        ((a | b) & F::ABS == 0) as u64
    }
}
pub fn ne<F: Format>(a: u64, b: u64) -> u64 {
    eq::<F>(a, b) ^ 1
}
pub fn lt<F: Format>(a: u64, b: u64) -> u64 {
    if any_nan::<F>(a, b) {
        rare();
        return 0;
    }
    less::<F>(a, b) as u64
}
pub fn le<F: Format>(a: u64, b: u64) -> u64 {
    if any_nan::<F>(a, b) {
        rare();
        return 0;
    }
    !less::<F>(b, a) as u64
}
pub fn gt<F: Format>(a: u64, b: u64) -> u64 {
    lt::<F>(b, a)
}
pub fn ge<F: Format>(a: u64, b: u64) -> u64 {
    le::<F>(b, a)
}

/// `of_zeros` is the answer for two zeros, and `swap` turns the order around.
#[inline(always)]
fn first<F: Format>(a: u64, b: u64, swap: bool, of_zeros: u64) -> u64 {
    if any_nan::<F>(a, b) {
        rare();
        return F::NAN;
    }
    if (a | b) & F::ABS == 0 {
        rare();
        return of_zeros;
    }
    if if swap {
        less::<F>(b, a)
    } else {
        less::<F>(a, b)
    } {
        a
    } else {
        b
    }
}
pub fn min<F: Format>(a: u64, b: u64) -> u64 {
    first::<F>(a, b, false, a | b)
}
pub fn max<F: Format>(a: u64, b: u64) -> u64 {
    first::<F>(a, b, true, a & b)
}

/// `f64.promote_f32`.
pub fn promote(a: u64) -> u64 {
    let x = a & F32::ABS;
    let sign = (a ^ x) << 32;
    if x.wrapping_sub(F32::ONE) < F32::INF - F32::ONE {
        return ((x << 29) + ((F64::BIAS - F32::BIAS) << 52)) | sign;
    }
    if x > F32::INF {
        F64::NAN
    } else if x == F32::INF {
        F64::INF | sign
    } else if x == 0 {
        sign
    } else {
        let (e, m) = parts::<F32>(x);
        ((e.wrapping_add(F64::BIAS - F32::BIAS - 1) << 52) + (m << 29)) | sign
    }
}
/// `f32.demote_f64`.
pub fn demote(a: u64) -> u64 {
    let x = a & F64::ABS;
    let sign = (a ^ x) >> 32;
    if x > F64::INF {
        return F32::NAN;
    }
    let m = (x << 9 & (TOP - 1)) | TOP;
    // Less one
    let e = (x >> 52).wrapping_sub(F64::BIAS - F32::BIAS + 1);
    round_low::<F32>(sign, e, m)
}

/// A whole number without its sign, which lies where the format has it. `fits`: it has at most 32 bits.
#[inline(always)]
fn from<F: Format>(sign: u64, v: u64, fits: bool) -> u64 {
    if v == 0 {
        return 0;
    }
    let up = zeros(v);
    let m = v << up;
    if F::M == 52 && fits {
        return (((F::BIAS + 62 - up) << 52) + (m >> 11)) | sign;
    }
    round::<F>(sign, F::BIAS + 62 - up, m >> 2 | (m & 3 != 0) as u64)
}
pub fn from_i32<F: Format>(v: u64) -> u64 {
    signed::<F>(v as i32 as u64, true)
}
pub fn from_u32<F: Format>(v: u64) -> u64 {
    from::<F>(0, v, true)
}
pub fn from_i64<F: Format>(v: u64) -> u64 {
    signed::<F>(v, false)
}
#[inline(always)]
fn signed<F: Format>(v: u64, fits: bool) -> u64 {
    let (mut sign, mut v) = (0, v);
    if (v as i64) < 0 {
        rare();
        (sign, v) = (F::SIGN, v.wrapping_neg());
    }
    from::<F>(sign, v, fits)
}
pub fn from_u64<F: Format>(v: u64) -> u64 {
    from::<F>(0, v, false)
}

/// Why a conversion to a whole number traps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    NoNumber,
    TooLarge,
}

/// The whole number of `bits` bits that is the next towards zero.
#[inline(always)]
fn to<F: Format>(a: u64, bits: u64, signed: bool) -> Result<u64, Trap> {
    let x = a & F::ABS;
    let e = x >> F::M;
    if e < F::BIAS {
        return Ok(0);
    }
    let up = e - F::BIAS;
    let negative = a & F::SIGN != 0;
    let all = if bits == 64 { u64::MAX } else { LOW };
    let low = 1u64 << (bits - 1);
    if up < if signed { bits - 1 } else { bits } {
        let v = (x << (63 - F::M) | 1 << 63) >> (63 - up);
        return if !negative {
            Ok(v)
        } else if signed {
            Ok(v.wrapping_neg() & all)
        } else {
            Err(Trap::TooLarge)
        };
    }
    if x > F::INF {
        return Err(Trap::NoNumber);
    }
    // The lowest number, and what rounds to it
    if signed && negative && up == bits - 1 && (x << (63 - F::M) | 1 << 63) >> (64 - bits) == low {
        return Ok(low);
    }
    Err(Trap::TooLarge)
}
#[inline(always)]
fn nearest_there<F: Format>(a: u64, bits: u64, signed: bool) -> u64 {
    let all = if bits == 64 { u64::MAX } else { LOW };
    match to::<F>(a, bits, signed) {
        Ok(v) => v,
        Err(Trap::NoNumber) => 0,
        Err(_) => match (signed, a & F::SIGN != 0) {
            (true, true) => 1 << (bits - 1),
            (true, false) => all >> 1,
            (false, true) => 0,
            (false, false) => all,
        },
    }
}
macro_rules! whole_numbers {
    ($($name:ident $sat:ident $bits:literal $signed:literal),*) => {$(
        pub fn $name<F: Format>(a: u64) -> Result<u64, Trap> {
            to::<F>(a, $bits, $signed)
        }
        pub fn $sat<F: Format>(a: u64) -> u64 {
            nearest_there::<F>(a, $bits, $signed)
        }
    )*};
}
whole_numbers!(
    to_i32 sat_i32 32 true,
    to_u32 sat_u32 32 false,
    to_i64 sat_i64 64 true,
    to_u64 sat_u64 64 false
);

/// All operations by name, with the number of their operands: `each!(m)` calls `m!` with the list.
#[macro_export]
macro_rules! each {
    ($m:ident) => {
        $m! {
            one: abs neg ceil floor trunc nearest sqrt from_i32 from_u32 from_i64 from_u64 sat_i32 sat_u32 sat_i64 sat_u64;
            two: add sub mul div min max copysign eq ne lt gt le ge;
            may_trap: to_i32 to_u32 to_i64 to_u64;
        }
    };
}
