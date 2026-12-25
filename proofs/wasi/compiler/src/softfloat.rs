//! Deterministic `#![no_std]` IEEE-754 `f32`/`f64` helpers matching `chronolog-wasm-rules/v1`.
//!
//! Every NaN-producing arithmetic/rounding/promotion/demotion op replaces any NaN result with
//! the canonical quiet NaN (`0x7fc0_0000` for `f32`, `0x7ff8_0000_0000_0000` for `f64`).
//! Bit-preserving ops (`abs`, `neg`, `copysign`) manipulate only the sign bit and preserve
//! input NaN payloads bit-for-bit.

use crate::abi::TrapKind;

pub const CANONICAL_F32_NAN_BITS: u32 = 0x7fc0_0000;
pub const CANONICAL_F64_NAN_BITS: u64 = 0x7ff8_0000_0000_0000;

#[inline]
pub fn canon_f32_bits(x: f32) -> u32 {
    if x.is_nan() {
        CANONICAL_F32_NAN_BITS
    } else {
        x.to_bits()
    }
}

#[inline]
pub fn canon_f64_bits(x: f64) -> u64 {
    if x.is_nan() {
        CANONICAL_F64_NAN_BITS
    } else {
        x.to_bits()
    }
}

#[inline]
pub fn canon_f32(x: f32) -> f32 {
    f32::from_bits(canon_f32_bits(x))
}

#[inline]
pub fn canon_f64(x: f64) -> f64 {
    f64::from_bits(canon_f64_bits(x))
}

// --- Bit-preserving ops ----------------------------------------------------------------------

#[inline]
pub fn f32_abs(bits: u32) -> u32 {
    bits & 0x7fff_ffff
}

#[inline]
pub fn f32_neg(bits: u32) -> u32 {
    bits ^ 0x8000_0000
}

#[inline]
pub fn f32_copysign(a: u32, b: u32) -> u32 {
    (a & 0x7fff_ffff) | (b & 0x8000_0000)
}

#[inline]
pub fn f64_abs(bits: u64) -> u64 {
    bits & 0x7fff_ffff_ffff_ffff
}

#[inline]
pub fn f64_neg(bits: u64) -> u64 {
    bits ^ 0x8000_0000_0000_0000
}

#[inline]
pub fn f64_copysign(a: u64, b: u64) -> u64 {
    (a & 0x7fff_ffff_ffff_ffff) | (b & 0x8000_0000_0000_0000)
}

// --- Canonicalizing unary ops ----------------------------------------------------------------

#[inline]
pub fn f32_ceil(bits: u32) -> u32 {
    canon_f32_bits(libm::ceilf(f32::from_bits(bits)))
}

#[inline]
pub fn f32_floor(bits: u32) -> u32 {
    canon_f32_bits(libm::floorf(f32::from_bits(bits)))
}

#[inline]
pub fn f32_trunc(bits: u32) -> u32 {
    canon_f32_bits(libm::truncf(f32::from_bits(bits)))
}

/// WebAssembly `f32.nearest` (round to nearest, ties to even, preserving sign of zero).
#[inline]
pub fn f32_nearest(bits: u32) -> u32 {
    let x = f32::from_bits(bits);
    if x.is_nan() {
        return CANONICAL_F32_NAN_BITS;
    }
    if x == 0.0 || !x.is_finite() {
        return bits;
    }
    let r = libm::rintf(x);
    // Preserve -0.0 when rounding a small negative number toward zero.
    if r == 0.0 && (bits & 0x8000_0000) != 0 {
        0x8000_0000
    } else {
        canon_f32_bits(r)
    }
}

#[inline]
pub fn f32_sqrt(bits: u32) -> u32 {
    canon_f32_bits(libm::sqrtf(f32::from_bits(bits)))
}

#[inline]
pub fn f64_ceil(bits: u64) -> u64 {
    canon_f64_bits(libm::ceil(f64::from_bits(bits)))
}

#[inline]
pub fn f64_floor(bits: u64) -> u64 {
    canon_f64_bits(libm::floor(f64::from_bits(bits)))
}

#[inline]
pub fn f64_trunc(bits: u64) -> u64 {
    canon_f64_bits(libm::trunc(f64::from_bits(bits)))
}

/// WebAssembly `f64.nearest` (round to nearest, ties to even, preserving sign of zero).
#[inline]
pub fn f64_nearest(bits: u64) -> u64 {
    let x = f64::from_bits(bits);
    if x.is_nan() {
        return CANONICAL_F64_NAN_BITS;
    }
    if x == 0.0 || !x.is_finite() {
        return bits;
    }
    let r = libm::rint(x);
    if r == 0.0 && (bits & 0x8000_0000_0000_0000) != 0 {
        0x8000_0000_0000_0000
    } else {
        canon_f64_bits(r)
    }
}

#[inline]
pub fn f64_sqrt(bits: u64) -> u64 {
    canon_f64_bits(libm::sqrt(f64::from_bits(bits)))
}

// --- Canonicalizing binary ops ---------------------------------------------------------------

#[inline]
pub fn f32_add(a: u32, b: u32) -> u32 {
    canon_f32_bits(f32::from_bits(a) + f32::from_bits(b))
}

#[inline]
pub fn f32_sub(a: u32, b: u32) -> u32 {
    canon_f32_bits(f32::from_bits(a) - f32::from_bits(b))
}

#[inline]
pub fn f32_mul(a: u32, b: u32) -> u32 {
    canon_f32_bits(f32::from_bits(a) * f32::from_bits(b))
}

#[inline]
pub fn f32_div(a: u32, b: u32) -> u32 {
    canon_f32_bits(f32::from_bits(a) / f32::from_bits(b))
}

/// WebAssembly `f32.min`: NaN propagates (canonicalized), `-0.0 < +0.0`.
#[inline]
pub fn f32_min(a: u32, b: u32) -> u32 {
    let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
    if fa.is_nan() || fb.is_nan() {
        return CANONICAL_F32_NAN_BITS;
    }
    if fa == 0.0 && fb == 0.0 {
        return if (a | b) & 0x8000_0000 != 0 { 0x8000_0000 } else { 0 };
    }
    if fa < fb { a } else { b }
}

/// WebAssembly `f32.max`: NaN propagates (canonicalized), `+0.0 > -0.0`.
#[inline]
pub fn f32_max(a: u32, b: u32) -> u32 {
    let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
    if fa.is_nan() || fb.is_nan() {
        return CANONICAL_F32_NAN_BITS;
    }
    if fa == 0.0 && fb == 0.0 {
        return if (a & b) & 0x8000_0000 != 0 { 0x8000_0000 } else { 0 };
    }
    if fa > fb { a } else { b }
}

#[inline]
pub fn f64_add(a: u64, b: u64) -> u64 {
    canon_f64_bits(f64::from_bits(a) + f64::from_bits(b))
}

#[inline]
pub fn f64_sub(a: u64, b: u64) -> u64 {
    canon_f64_bits(f64::from_bits(a) - f64::from_bits(b))
}

#[inline]
pub fn f64_mul(a: u64, b: u64) -> u64 {
    canon_f64_bits(f64::from_bits(a) * f64::from_bits(b))
}

#[inline]
pub fn f64_div(a: u64, b: u64) -> u64 {
    canon_f64_bits(f64::from_bits(a) / f64::from_bits(b))
}

#[inline]
pub fn f64_min(a: u64, b: u64) -> u64 {
    let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
    if fa.is_nan() || fb.is_nan() {
        return CANONICAL_F64_NAN_BITS;
    }
    if fa == 0.0 && fb == 0.0 {
        return if (a | b) & 0x8000_0000_0000_0000 != 0 { 0x8000_0000_0000_0000 } else { 0 };
    }
    if fa < fb { a } else { b }
}

#[inline]
pub fn f64_max(a: u64, b: u64) -> u64 {
    let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
    if fa.is_nan() || fb.is_nan() {
        return CANONICAL_F64_NAN_BITS;
    }
    if fa == 0.0 && fb == 0.0 {
        return if (a & b) & 0x8000_0000_0000_0000 != 0 { 0x8000_0000_0000_0000 } else { 0 };
    }
    if fa > fb { a } else { b }
}

/// Pseudo-min (`b < a ? b : a`), bit-preserving (used by SIMD `pmin`).
#[inline]
pub fn f32_pmin(a: u32, b: u32) -> u32 {
    if f32::from_bits(b) < f32::from_bits(a) { b } else { a }
}

/// Pseudo-max (`a < b ? b : a`), bit-preserving (used by SIMD `pmax`).
#[inline]
pub fn f32_pmax(a: u32, b: u32) -> u32 {
    if f32::from_bits(a) < f32::from_bits(b) { b } else { a }
}

#[inline]
pub fn f64_pmin(a: u64, b: u64) -> u64 {
    if f64::from_bits(b) < f64::from_bits(a) { b } else { a }
}

#[inline]
pub fn f64_pmax(a: u64, b: u64) -> u64 {
    if f64::from_bits(a) < f64::from_bits(b) { b } else { a }
}

// --- Conversions -----------------------------------------------------------------------------

#[inline]
pub fn f32_demote_f64(bits: u64) -> u32 {
    canon_f32_bits(f64::from_bits(bits) as f32)
}

#[inline]
pub fn f64_promote_f32(bits: u32) -> u64 {
    canon_f64_bits(f32::from_bits(bits) as f64)
}

pub fn i32_trunc_f32_s(bits: u32) -> Result<i32, TrapKind> {
    let x = f32::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if !(-2147483648.0_f32..2147483648.0_f32).contains(&x) {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as i32)
}

pub fn i32_trunc_f32_u(bits: u32) -> Result<u32, TrapKind> {
    let x = f32::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if x >= 4294967296.0_f32 || x <= -1.0_f32 {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as u32)
}

pub fn i32_trunc_f64_s(bits: u64) -> Result<i32, TrapKind> {
    let x = f64::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if x >= 2147483648.0_f64 || x <= -2147483649.0_f64 {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as i32)
}

pub fn i32_trunc_f64_u(bits: u64) -> Result<u32, TrapKind> {
    let x = f64::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if x >= 4294967296.0_f64 || x <= -1.0_f64 {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as u32)
}

pub fn i64_trunc_f32_s(bits: u32) -> Result<i64, TrapKind> {
    let x = f32::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    // 2^63 as f32 is exact; -2^63 as f32 is exact.
    if !(-9223372036854775808.0_f32..9223372036854775808.0_f32).contains(&x) {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as i64)
}

pub fn i64_trunc_f32_u(bits: u32) -> Result<u64, TrapKind> {
    let x = f32::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if x >= 18446744073709551616.0_f32 || x <= -1.0_f32 {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as u64)
}

pub fn i64_trunc_f64_s(bits: u64) -> Result<i64, TrapKind> {
    let x = f64::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if !(-9223372036854775808.0_f64..9223372036854775808.0_f64).contains(&x) {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as i64)
}

pub fn i64_trunc_f64_u(bits: u64) -> Result<u64, TrapKind> {
    let x = f64::from_bits(bits);
    if x.is_nan() {
        return Err(TrapKind::InvalidConversionToInteger);
    }
    if x >= 18446744073709551616.0_f64 || x <= -1.0_f64 {
        return Err(TrapKind::IntegerOverflow);
    }
    Ok(x as u64)
}

// Saturating float-to-int conversions (never trap).
#[inline]
pub fn i32_trunc_sat_f32_s(bits: u32) -> i32 {
    let x = f32::from_bits(bits);
    if x.is_nan() { 0 } else if x >= 2147483648.0_f32 { i32::MAX } else if x <= -2147483648.0_f32 { i32::MIN } else { x as i32 }
}

#[inline]
pub fn i32_trunc_sat_f32_u(bits: u32) -> u32 {
    let x = f32::from_bits(bits);
    if x.is_nan() || x <= 0.0_f32 { 0 } else if x >= 4294967296.0_f32 { u32::MAX } else { x as u32 }
}

#[inline]
pub fn i32_trunc_sat_f64_s(bits: u64) -> i32 {
    let x = f64::from_bits(bits);
    if x.is_nan() { 0 } else if x >= 2147483647.0_f64 { i32::MAX } else if x <= -2147483648.0_f64 { i32::MIN } else { x as i32 }
}

#[inline]
pub fn i32_trunc_sat_f64_u(bits: u64) -> u32 {
    let x = f64::from_bits(bits);
    if x.is_nan() || x <= 0.0_f64 { 0 } else if x >= 4294967295.0_f64 { u32::MAX } else { x as u32 }
}

#[inline]
pub fn i64_trunc_sat_f32_s(bits: u32) -> i64 {
    let x = f32::from_bits(bits);
    if x.is_nan() { 0 } else if x >= 9223372036854775808.0_f32 { i64::MAX } else if x <= -9223372036854775808.0_f32 { i64::MIN } else { x as i64 }
}

#[inline]
pub fn i64_trunc_sat_f32_u(bits: u32) -> u64 {
    let x = f32::from_bits(bits);
    if x.is_nan() || x <= 0.0_f32 { 0 } else if x >= 18446744073709551616.0_f32 { u64::MAX } else { x as u64 }
}

#[inline]
pub fn i64_trunc_sat_f64_s(bits: u64) -> i64 {
    let x = f64::from_bits(bits);
    if x.is_nan() { 0 } else if x >= 9223372036854775808.0_f64 { i64::MAX } else if x <= -9223372036854775808.0_f64 { i64::MIN } else { x as i64 }
}

#[inline]
pub fn i64_trunc_sat_f64_u(bits: u64) -> u64 {
    let x = f64::from_bits(bits);
    if x.is_nan() || x <= 0.0_f64 { 0 } else if x >= 18446744073709551616.0_f64 { u64::MAX } else { x as u64 }
}
