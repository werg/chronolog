//! Deterministic `#![no_std]` implementation of all 236 fixed-width 128-bit SIMD instructions
//! (`0xfd 0x00..=0xff`) conforming to `chronolog-wasm-rules/v1`.
//!
//! This module serves both the portable IR executor (`exec.rs`) and the `BASE_HOST_IMAGE`
//! `HostAbi::Simd` helper table for RV32IM / RV64IM proof-carrying jets (no SIMDe pin needed).

use crate::softfloat;

pub type V128 = [u8; 16];

// --- Lane helpers ----------------------------------------------------------------------------

#[inline]
fn i8_lanes(v: V128) -> [i8; 16] {
    v.map(|b| b as i8)
}
#[inline]
fn from_i8_lanes(a: [i8; 16]) -> V128 {
    a.map(|b| b as u8)
}
#[inline]
fn u16_lanes(v: V128) -> [u16; 8] {
    core::array::from_fn(|i| u16::from_le_bytes([v[i * 2], v[i * 2 + 1]]))
}
#[inline]
fn i16_lanes(v: V128) -> [i16; 8] {
    u16_lanes(v).map(|x| x as i16)
}
#[inline]
fn from_u16_lanes(a: [u16; 8]) -> V128 {
    let mut out = [0u8; 16];
    for (i, x) in a.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&x.to_le_bytes());
    }
    out
}
#[inline]
fn from_i16_lanes(a: [i16; 8]) -> V128 {
    from_u16_lanes(a.map(|x| x as u16))
}
#[inline]
fn u32_lanes(v: V128) -> [u32; 4] {
    core::array::from_fn(|i| u32::from_le_bytes([v[i * 4], v[i * 4 + 1], v[i * 4 + 2], v[i * 4 + 3]]))
}
#[inline]
fn i32_lanes(v: V128) -> [i32; 4] {
    u32_lanes(v).map(|x| x as i32)
}
#[inline]
fn from_u32_lanes(a: [u32; 4]) -> V128 {
    let mut out = [0u8; 16];
    for (i, x) in a.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
    }
    out
}
#[inline]
fn from_i32_lanes(a: [i32; 4]) -> V128 {
    from_u32_lanes(a.map(|x| x as u32))
}
#[inline]
fn u64_lanes(v: V128) -> [u64; 2] {
    [
        u64::from_le_bytes(v[0..8].try_into().unwrap()),
        u64::from_le_bytes(v[8..16].try_into().unwrap()),
    ]
}
#[inline]
fn i64_lanes(v: V128) -> [i64; 2] {
    u64_lanes(v).map(|x| x as i64)
}
#[inline]
fn from_u64_lanes(a: [u64; 2]) -> V128 {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&a[0].to_le_bytes());
    out[8..16].copy_from_slice(&a[1].to_le_bytes());
    out
}
#[inline]
fn from_i64_lanes(a: [i64; 2]) -> V128 {
    from_u64_lanes(a.map(|x| x as u64))
}

#[inline]
fn mask8(cond: bool) -> u8 {
    if cond { 0xff } else { 0 }
}
#[inline]
fn mask16(cond: bool) -> u16 {
    if cond { 0xffff } else { 0 }
}
#[inline]
fn mask32(cond: bool) -> u32 {
    if cond { 0xffff_ffff } else { 0 }
}
#[inline]
fn mask64(cond: bool) -> u64 {
    if cond { 0xffff_ffff_ffff_ffff } else { 0 }
}

/// Fuel weight for a fixed-width SIMD sub-opcode (`0x00..=0xff`), matching `chronolog-wasm-rules/v1`.
#[inline]
pub fn simd_fuel_weight(sub: u8) -> i64 {
    match sub {
        0x62 | 0xd5 => 3,
        0x0e | 0x9c..=0x9f | 0xba | 0xbc..=0xbf | 0xdc..=0xdf | 0xe3 | 0xe7..=0xe9 | 0xef | 0xf3..=0xf5 => 2,
        _ => 1,
    }
}

/// Memory width in bytes for SIMD load/store opcodes (0 for non-memory ops).
#[inline]
pub fn simd_mem_bytes(sub: u8) -> usize {
    match sub {
        0x00 | 0x0b => 16,
        0x01..=0x06 | 0x0a | 0x57 | 0x5b | 0x5d => 8,
        0x09 | 0x56 | 0x5a | 0x5c => 4,
        0x08 | 0x55 | 0x59 => 2,
        0x07 | 0x54 | 0x58 => 1,
        _ => 0,
    }
}

/// Decode a SIMD memory load (`0x00..=0x0a`, `0x5c`, `0x5d`) from exact loaded bytes.
pub fn eval_simd_load(sub: u8, bytes: &[u8]) -> V128 {
    match sub {
        0x00 => bytes[0..16].try_into().unwrap(),
        0x01 => from_i16_lanes(core::array::from_fn(|i| i16::from(bytes[i] as i8))), // load8x8_s
        0x02 => from_u16_lanes(core::array::from_fn(|i| u16::from(bytes[i]))),        // load8x8_u
        0x03 => from_i32_lanes(core::array::from_fn(|i| i32::from(i16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]])))),
        0x04 => from_u32_lanes(core::array::from_fn(|i| u32::from(u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]])))),
        0x05 => from_i64_lanes(core::array::from_fn(|i| i64::from(i32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())))),
        0x06 => from_u64_lanes(core::array::from_fn(|i| u64::from(u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())))),
        0x07 => [bytes[0]; 16], // load8_splat
        0x08 => from_u16_lanes([u16::from_le_bytes([bytes[0], bytes[1]]); 8]),
        0x09 => from_u32_lanes([u32::from_le_bytes(bytes[0..4].try_into().unwrap()); 4]),
        0x0a => from_u64_lanes([u64::from_le_bytes(bytes[0..8].try_into().unwrap()); 2]),
        0x5c => {
            let mut out = [0u8; 16];
            out[0..4].copy_from_slice(&bytes[0..4]);
            out
        }
        0x5d => {
            let mut out = [0u8; 16];
            out[0..8].copy_from_slice(&bytes[0..8]);
            out
        }
        _ => unreachable!("non-load SIMD sub-opcode 0x{sub:02x}"),
    }
}

/// Replace one lane of `vec` with loaded memory bytes (`0x54..=0x57`).
pub fn eval_simd_load_lane(sub: u8, lane: u8, mut vec: V128, bytes: &[u8]) -> V128 {
    let idx = lane as usize;
    match sub {
        0x54 => vec[idx] = bytes[0],
        0x55 => vec[idx * 2..idx * 2 + 2].copy_from_slice(&bytes[0..2]),
        0x56 => vec[idx * 4..idx * 4 + 4].copy_from_slice(&bytes[0..4]),
        0x57 => vec[idx * 8..idx * 8 + 8].copy_from_slice(&bytes[0..8]),
        _ => unreachable!("non-load-lane SIMD sub-opcode 0x{sub:02x}"),
    }
    vec
}

/// Extract bytes to store for `v128.store*_lane` (`0x58..=0x5b`).
pub fn eval_simd_store_lane_slice(sub: u8, lane: u8, vec: &V128) -> &[u8] {
    let idx = lane as usize;
    match sub {
        0x58 => &vec[idx..idx + 1],
        0x59 => &vec[idx * 2..idx * 2 + 2],
        0x5a => &vec[idx * 4..idx * 4 + 4],
        0x5b => &vec[idx * 8..idx * 8 + 8],
        _ => unreachable!("non-store-lane SIMD sub-opcode 0x{sub:02x}"),
    }
}

/// `i8x16.shuffle` (`0x0d`).
#[inline]
pub fn eval_shuffle(a: V128, b: V128, lanes: [u8; 16]) -> V128 {
    core::array::from_fn(|i| {
        let l = lanes[i] as usize;
        if l < 16 { a[l] } else { b[l - 16] }
    })
}

/// Extract/replace lane ops (`0x15..=0x22`).
pub fn eval_extract_i32(sub: u8, lane: u8, v: V128) -> i32 {
    let idx = lane as usize;
    match sub {
        0x15 => i32::from(v[idx] as i8),
        0x16 => i32::from(v[idx]),
        0x18 => i32::from(i16_lanes(v)[idx]),
        0x19 => i32::from(u16_lanes(v)[idx]),
        0x1b => i32_lanes(v)[idx],
        _ => unreachable!("extract_i32 0x{sub:02x}"),
    }
}

pub fn eval_extract_i64(lane: u8, v: V128) -> i64 {
    i64_lanes(v)[lane as usize]
}

pub fn eval_extract_f32(lane: u8, v: V128) -> u32 {
    u32_lanes(v)[lane as usize]
}

pub fn eval_extract_f64(lane: u8, v: V128) -> u64 {
    u64_lanes(v)[lane as usize]
}

pub fn eval_replace_lane(sub: u8, lane: u8, mut v: V128, scalar: u64) -> V128 {
    let idx = lane as usize;
    match sub {
        0x17 => v[idx] = scalar as u8,
        0x1a => v[idx * 2..idx * 2 + 2].copy_from_slice(&(scalar as u16).to_le_bytes()),
        0x1c | 0x20 => v[idx * 4..idx * 4 + 4].copy_from_slice(&(scalar as u32).to_le_bytes()),
        0x1e | 0x22 => v[idx * 8..idx * 8 + 8].copy_from_slice(&scalar.to_le_bytes()),
        _ => unreachable!("replace_lane 0x{sub:02x}"),
    }
    v
}

/// Splat ops (`0x0f..=0x14`).
pub fn eval_splat(sub: u8, scalar: u64) -> V128 {
    match sub {
        0x0f => [scalar as u8; 16],
        0x10 => from_u16_lanes([scalar as u16; 8]),
        0x11 | 0x13 => from_u32_lanes([scalar as u32; 4]),
        0x12 | 0x14 => from_u64_lanes([scalar; 2]),
        _ => unreachable!("splat 0x{sub:02x}"),
    }
}

/// Vector -> i32 reduction ops (`any_true`, `all_true`, `bitmask`).
pub fn eval_to_i32(sub: u8, v: V128) -> i32 {
    match sub {
        0x53 => i32::from(v.iter().any(|&b| b != 0)),                                 // v128.any_true
        0x63 => i32::from(v.iter().all(|&b| b != 0)),                                 // i8x16.all_true
        0x64 => {
            let mut m = 0u32;
            for (i, &b) in v.iter().enumerate() {
                if (b & 0x80) != 0 {
                    m |= 1 << i;
                }
            }
            m as i32
        }
        0x83 => i32::from(u16_lanes(v).iter().all(|&x| x != 0)),                      // i16x8.all_true
        0x84 => {
            let mut m = 0u32;
            for (i, &x) in u16_lanes(v).iter().enumerate() {
                if (x & 0x8000) != 0 {
                    m |= 1 << i;
                }
            }
            m as i32
        }
        0xa3 => i32::from(u32_lanes(v).iter().all(|&x| x != 0)),                      // i32x4.all_true
        0xa4 => {
            let mut m = 0u32;
            for (i, &x) in u32_lanes(v).iter().enumerate() {
                if (x & 0x8000_0000) != 0 {
                    m |= 1 << i;
                }
            }
            m as i32
        }
        0xc3 => i32::from(u64_lanes(v).iter().all(|&x| x != 0)),                      // i64x2.all_true
        0xc4 => {
            let mut m = 0u32;
            for (i, &x) in u64_lanes(v).iter().enumerate() {
                if (x & 0x8000_0000_0000_0000) != 0 {
                    m |= 1 << i;
                }
            }
            m as i32
        }
        _ => unreachable!("simd_to_i32 0x{sub:02x}"),
    }
}

/// Vector shift ops (`(v128, i32) -> v128`).
pub fn eval_shift(sub: u8, v: V128, shift: u32) -> V128 {
    match sub {
        0x6b => {
            let s = shift & 7;
            v.map(|b| b.wrapping_shl(s))
        }
        0x6c => {
            let s = shift & 7;
            from_i8_lanes(i8_lanes(v).map(|b| b.wrapping_shr(s)))
        }
        0x6d => {
            let s = shift & 7;
            v.map(|b| b.wrapping_shr(s))
        }
        0x8b => {
            let s = shift & 15;
            from_u16_lanes(u16_lanes(v).map(|x| x.wrapping_shl(s)))
        }
        0x8c => {
            let s = shift & 15;
            from_i16_lanes(i16_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        0x8d => {
            let s = shift & 15;
            from_u16_lanes(u16_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        0xab => {
            let s = shift & 31;
            from_u32_lanes(u32_lanes(v).map(|x| x.wrapping_shl(s)))
        }
        0xac => {
            let s = shift & 31;
            from_i32_lanes(i32_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        0xad => {
            let s = shift & 31;
            from_u32_lanes(u32_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        0xcb => {
            let s = shift & 63;
            from_u64_lanes(u64_lanes(v).map(|x| x.wrapping_shl(s)))
        }
        0xcc => {
            let s = shift & 63;
            from_i64_lanes(i64_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        0xcd => {
            let s = shift & 63;
            from_u64_lanes(u64_lanes(v).map(|x| x.wrapping_shr(s)))
        }
        _ => unreachable!("simd_shift 0x{sub:02x}"),
    }
}

/// Unary `v128 -> v128` ops.
pub fn eval_unary(sub: u8, v: V128) -> V128 {
    match sub {
        0x4d => v.map(|b| !b), // v128.not
        // Float demote / promote (canonicalizing NaN)
        0x5e => {
            let d = u64_lanes(v);
            from_u32_lanes([softfloat::f32_demote_f64(d[0]), softfloat::f32_demote_f64(d[1]), 0, 0])
        }
        0x5f => {
            let f = u32_lanes(v);
            from_u64_lanes([softfloat::f64_promote_f32(f[0]), softfloat::f64_promote_f32(f[1])])
        }
        // i8x16 unary
        0x60 => from_i8_lanes(i8_lanes(v).map(|x| x.wrapping_abs())),
        0x61 => from_i8_lanes(i8_lanes(v).map(|x| x.wrapping_neg())),
        0x62 => v.map(|b| b.count_ones() as u8),
        // f32x4 rounding (canonicalizing NaN)
        0x67 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_ceil)),
        0x68 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_floor)),
        0x69 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_trunc)),
        0x6a => from_u32_lanes(u32_lanes(v).map(softfloat::f32_nearest)),
        // f64x2 rounding (canonicalizing NaN)
        0x74 => from_u64_lanes(u64_lanes(v).map(softfloat::f64_ceil)),
        0x75 => from_u64_lanes(u64_lanes(v).map(softfloat::f64_floor)),
        0x7a => from_u64_lanes(u64_lanes(v).map(softfloat::f64_trunc)),
        0x94 => from_u64_lanes(u64_lanes(v).map(softfloat::f64_nearest)),
        // extadd_pairwise
        0x7c => {
            let a = i8_lanes(v);
            from_i16_lanes(core::array::from_fn(|i| i16::from(a[i * 2]).wrapping_add(i16::from(a[i * 2 + 1]))))
        }
        0x7d => from_u16_lanes(core::array::from_fn(|i| u16::from(v[i * 2]).wrapping_add(u16::from(v[i * 2 + 1])))),
        0x7e => {
            let a = i16_lanes(v);
            from_i32_lanes(core::array::from_fn(|i| i32::from(a[i * 2]).wrapping_add(i32::from(a[i * 2 + 1]))))
        }
        0x7f => {
            let a = u16_lanes(v);
            from_u32_lanes(core::array::from_fn(|i| u32::from(a[i * 2]).wrapping_add(u32::from(a[i * 2 + 1]))))
        }
        // i16x8 unary & extends
        0x80 => from_i16_lanes(i16_lanes(v).map(|x| x.wrapping_abs())),
        0x81 => from_i16_lanes(i16_lanes(v).map(|x| x.wrapping_neg())),
        0x87 => from_i16_lanes(core::array::from_fn(|i| i16::from(v[i] as i8))),
        0x88 => from_i16_lanes(core::array::from_fn(|i| i16::from(v[i + 8] as i8))),
        0x89 => from_u16_lanes(core::array::from_fn(|i| u16::from(v[i]))),
        0x8a => from_u16_lanes(core::array::from_fn(|i| u16::from(v[i + 8]))),
        // i32x4 unary & extends
        0xa0 => from_i32_lanes(i32_lanes(v).map(|x| x.wrapping_abs())),
        0xa1 => from_i32_lanes(i32_lanes(v).map(|x| x.wrapping_neg())),
        0xa7 => {
            let a = i16_lanes(v);
            from_i32_lanes(core::array::from_fn(|i| i32::from(a[i])))
        }
        0xa8 => {
            let a = i16_lanes(v);
            from_i32_lanes(core::array::from_fn(|i| i32::from(a[i + 4])))
        }
        0xa9 => {
            let a = u16_lanes(v);
            from_u32_lanes(core::array::from_fn(|i| u32::from(a[i])))
        }
        0xaa => {
            let a = u16_lanes(v);
            from_u32_lanes(core::array::from_fn(|i| u32::from(a[i + 4])))
        }
        // i64x2 unary & extends
        0xc0 => from_i64_lanes(i64_lanes(v).map(|x| x.wrapping_abs())),
        0xc1 => from_i64_lanes(i64_lanes(v).map(|x| x.wrapping_neg())),
        0xc7 => {
            let a = i32_lanes(v);
            from_i64_lanes([i64::from(a[0]), i64::from(a[1])])
        }
        0xc8 => {
            let a = i32_lanes(v);
            from_i64_lanes([i64::from(a[2]), i64::from(a[3])])
        }
        0xc9 => {
            let a = u32_lanes(v);
            from_u64_lanes([u64::from(a[0]), u64::from(a[1])])
        }
        0xca => {
            let a = u32_lanes(v);
            from_u64_lanes([u64::from(a[2]), u64::from(a[3])])
        }
        // f32x4 unary
        0xe0 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_abs)),
        0xe1 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_neg)),
        0xe3 => from_u32_lanes(u32_lanes(v).map(softfloat::f32_sqrt)),
        // f64x2 unary
        0xec => from_u64_lanes(u64_lanes(v).map(softfloat::f64_abs)),
        0xed => from_u64_lanes(u64_lanes(v).map(softfloat::f64_neg)),
        0xef => from_u64_lanes(u64_lanes(v).map(softfloat::f64_sqrt)),
        // Float <-> Int SIMD conversions
        0xf8 => from_i32_lanes(u32_lanes(v).map(softfloat::i32_trunc_sat_f32_s)),
        0xf9 => from_u32_lanes(u32_lanes(v).map(softfloat::i32_trunc_sat_f32_u)),
        0xfa => from_u32_lanes(i32_lanes(v).map(|x| (x as f32).to_bits())),
        0xfb => from_u32_lanes(u32_lanes(v).map(|x| (x as f32).to_bits())),
        0xfc => {
            let d = u64_lanes(v);
            from_i32_lanes([softfloat::i32_trunc_sat_f64_s(d[0]), softfloat::i32_trunc_sat_f64_s(d[1]), 0, 0])
        }
        0xfd => {
            let d = u64_lanes(v);
            from_u32_lanes([softfloat::i32_trunc_sat_f64_u(d[0]), softfloat::i32_trunc_sat_f64_u(d[1]), 0, 0])
        }
        0xfe => {
            let a = i32_lanes(v);
            from_u64_lanes([(a[0] as f64).to_bits(), (a[1] as f64).to_bits()])
        }
        0xff => {
            let a = u32_lanes(v);
            from_u64_lanes([(a[0] as f64).to_bits(), (a[1] as f64).to_bits()])
        }
        _ => unreachable!("simd_unary 0x{sub:02x}"),
    }
}

/// Binary `(v128, v128) -> v128` ops.
pub fn eval_binary(sub: u8, a: V128, b: V128) -> V128 {
    match sub {
        // swizzle
        0x0e => core::array::from_fn(|i| {
            let idx = b[i] as usize;
            if idx < 16 { a[idx] } else { 0 }
        }),
        // i8x16 comparisons (0x23..=0x2c)
        0x23 => core::array::from_fn(|i| mask8(a[i] == b[i])),
        0x24 => core::array::from_fn(|i| mask8(a[i] != b[i])),
        0x25 => core::array::from_fn(|i| mask8((a[i] as i8) < (b[i] as i8))),
        0x26 => core::array::from_fn(|i| mask8(a[i] < b[i])),
        0x27 => core::array::from_fn(|i| mask8((a[i] as i8) > (b[i] as i8))),
        0x28 => core::array::from_fn(|i| mask8(a[i] > b[i])),
        0x29 => core::array::from_fn(|i| mask8((a[i] as i8) <= (b[i] as i8))),
        0x2a => core::array::from_fn(|i| mask8(a[i] <= b[i])),
        0x2b => core::array::from_fn(|i| mask8((a[i] as i8) >= (b[i] as i8))),
        0x2c => core::array::from_fn(|i| mask8(a[i] >= b[i])),
        // i16x8 comparisons (0x2d..=0x36)
        0x2d..=0x36 => {
            let (au, bu) = (u16_lanes(a), u16_lanes(b));
            from_u16_lanes(core::array::from_fn(|i| mask16(match sub {
                0x2d => au[i] == bu[i],
                0x2e => au[i] != bu[i],
                0x2f => (au[i] as i16) < (bu[i] as i16),
                0x30 => au[i] < bu[i],
                0x31 => (au[i] as i16) > (bu[i] as i16),
                0x32 => au[i] > bu[i],
                0x33 => (au[i] as i16) <= (bu[i] as i16),
                0x34 => au[i] <= bu[i],
                0x35 => (au[i] as i16) >= (bu[i] as i16),
                0x36 => au[i] >= bu[i],
                _ => unreachable!(),
            })))
        }
        // i32x4 comparisons (0x37..=0x40)
        0x37..=0x40 => {
            let (au, bu) = (u32_lanes(a), u32_lanes(b));
            from_u32_lanes(core::array::from_fn(|i| mask32(match sub {
                0x37 => au[i] == bu[i],
                0x38 => au[i] != bu[i],
                0x39 => (au[i] as i32) < (bu[i] as i32),
                0x3a => au[i] < bu[i],
                0x3b => (au[i] as i32) > (bu[i] as i32),
                0x3c => au[i] > bu[i],
                0x3d => (au[i] as i32) <= (bu[i] as i32),
                0x3e => au[i] <= bu[i],
                0x3f => (au[i] as i32) >= (bu[i] as i32),
                0x40 => au[i] >= bu[i],
                _ => unreachable!(),
            })))
        }
        // f32x4 comparisons (0x41..=0x46)
        0x41..=0x46 => {
            let (au, bu) = (u32_lanes(a), u32_lanes(b));
            from_u32_lanes(core::array::from_fn(|i| {
                let (fa, fb) = (f32::from_bits(au[i]), f32::from_bits(bu[i]));
                mask32(match sub {
                    0x41 => fa == fb,
                    0x42 => fa != fb,
                    0x43 => fa < fb,
                    0x44 => fa > fb,
                    0x45 => fa <= fb,
                    0x46 => fa >= fb,
                    _ => unreachable!(),
                })
            }))
        }
        // f64x2 comparisons (0x47..=0x4c)
        0x47..=0x4c => {
            let (au, bu) = (u64_lanes(a), u64_lanes(b));
            from_u64_lanes(core::array::from_fn(|i| {
                let (fa, fb) = (f64::from_bits(au[i]), f64::from_bits(bu[i]));
                mask64(match sub {
                    0x47 => fa == fb,
                    0x48 => fa != fb,
                    0x49 => fa < fb,
                    0x4a => fa > fb,
                    0x4b => fa <= fb,
                    0x4c => fa >= fb,
                    _ => unreachable!(),
                })
            }))
        }
        // Bitwise (0x4e..=0x51)
        0x4e => core::array::from_fn(|i| a[i] & b[i]),
        0x4f => core::array::from_fn(|i| a[i] & !b[i]),
        0x50 => core::array::from_fn(|i| a[i] | b[i]),
        0x51 => core::array::from_fn(|i| a[i] ^ b[i]),
        // i8x16 narrow & arithmetic
        0x65 => {
            let (al, bl) = (i16_lanes(a), i16_lanes(b));
            from_i8_lanes(core::array::from_fn(|i| {
                let x = if i < 8 { al[i] } else { bl[i - 8] };
                x.clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8
            }))
        }
        0x66 => {
            let (al, bl) = (i16_lanes(a), i16_lanes(b));
            core::array::from_fn(|i| {
                let x = if i < 8 { al[i] } else { bl[i - 8] };
                x.clamp(0, i16::from(u8::MAX)) as u8
            })
        }
        0x6e => core::array::from_fn(|i| a[i].wrapping_add(b[i])),
        0x6f => from_i8_lanes(core::array::from_fn(|i| (a[i] as i8).saturating_add(b[i] as i8))),
        0x70 => core::array::from_fn(|i| a[i].saturating_add(b[i])),
        0x71 => core::array::from_fn(|i| a[i].wrapping_sub(b[i])),
        0x72 => from_i8_lanes(core::array::from_fn(|i| (a[i] as i8).saturating_sub(b[i] as i8))),
        0x73 => core::array::from_fn(|i| a[i].saturating_sub(b[i])),
        0x76 => from_i8_lanes(core::array::from_fn(|i| (a[i] as i8).min(b[i] as i8))),
        0x77 => core::array::from_fn(|i| a[i].min(b[i])),
        0x78 => from_i8_lanes(core::array::from_fn(|i| (a[i] as i8).max(b[i] as i8))),
        0x79 => core::array::from_fn(|i| a[i].max(b[i])),
        0x7b => core::array::from_fn(|i| ((u16::from(a[i]) + u16::from(b[i]) + 1) >> 1) as u8),
        // i16x8 binary
        0x82 => {
            let (al, bl) = (i16_lanes(a), i16_lanes(b));
            from_i16_lanes(core::array::from_fn(|i| {
                let prod = (i32::from(al[i]) * i32::from(bl[i]) + 0x4000) >> 15;
                prod.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            }))
        }
        0x85 => {
            let (al, bl) = (i32_lanes(a), i32_lanes(b));
            from_i16_lanes(core::array::from_fn(|i| {
                let x = if i < 4 { al[i] } else { bl[i - 4] };
                x.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            }))
        }
        0x86 => {
            let (al, bl) = (i32_lanes(a), i32_lanes(b));
            from_u16_lanes(core::array::from_fn(|i| {
                let x = if i < 4 { al[i] } else { bl[i - 4] };
                x.clamp(0, i32::from(u16::MAX)) as u16
            }))
        }
        0x8e..=0x93 | 0x95..=0x99 | 0x9b => {
            let (au, bu) = (u16_lanes(a), u16_lanes(b));
            from_u16_lanes(core::array::from_fn(|i| match sub {
                0x8e => au[i].wrapping_add(bu[i]),
                0x8f => (au[i] as i16).saturating_add(bu[i] as i16) as u16,
                0x90 => au[i].saturating_add(bu[i]),
                0x91 => au[i].wrapping_sub(bu[i]),
                0x92 => (au[i] as i16).saturating_sub(bu[i] as i16) as u16,
                0x93 => au[i].saturating_sub(bu[i]),
                0x95 => au[i].wrapping_mul(bu[i]),
                0x96 => (au[i] as i16).min(bu[i] as i16) as u16,
                0x97 => au[i].min(bu[i]),
                0x98 => (au[i] as i16).max(bu[i] as i16) as u16,
                0x99 => au[i].max(bu[i]),
                0x9b => ((u32::from(au[i]) + u32::from(bu[i]) + 1) >> 1) as u16,
                _ => unreachable!(),
            }))
        }
        0x9c => from_i16_lanes(core::array::from_fn(|i| i16::from(a[i] as i8).wrapping_mul(i16::from(b[i] as i8)))),
        0x9d => from_i16_lanes(core::array::from_fn(|i| i16::from(a[i + 8] as i8).wrapping_mul(i16::from(b[i + 8] as i8)))),
        0x9e => from_u16_lanes(core::array::from_fn(|i| u16::from(a[i]).wrapping_mul(u16::from(b[i])))),
        0x9f => from_u16_lanes(core::array::from_fn(|i| u16::from(a[i + 8]).wrapping_mul(u16::from(b[i + 8])))),
        // i32x4 binary
        0xae | 0xb1 | 0xb5..=0xb9 => {
            let (au, bu) = (u32_lanes(a), u32_lanes(b));
            from_u32_lanes(core::array::from_fn(|i| match sub {
                0xae => au[i].wrapping_add(bu[i]),
                0xb1 => au[i].wrapping_sub(bu[i]),
                0xb5 => au[i].wrapping_mul(bu[i]),
                0xb6 => (au[i] as i32).min(bu[i] as i32) as u32,
                0xb7 => au[i].min(bu[i]),
                0xb8 => (au[i] as i32).max(bu[i] as i32) as u32,
                0xb9 => au[i].max(bu[i]),
                _ => unreachable!(),
            }))
        }
        0xba => {
            let (al, bl) = (i16_lanes(a), i16_lanes(b));
            from_i32_lanes(core::array::from_fn(|i| {
                let p0 = i32::from(al[i * 2]).wrapping_mul(i32::from(bl[i * 2]));
                let p1 = i32::from(al[i * 2 + 1]).wrapping_mul(i32::from(bl[i * 2 + 1]));
                p0.wrapping_add(p1)
            }))
        }
        0xbc..=0xbf => {
            let (au, bu) = (u16_lanes(a), u16_lanes(b));
            from_u32_lanes(core::array::from_fn(|i| match sub {
                0xbc => (i32::from(au[i] as i16).wrapping_mul(i32::from(bu[i] as i16))) as u32,
                0xbd => (i32::from(au[i + 4] as i16).wrapping_mul(i32::from(bu[i + 4] as i16))) as u32,
                0xbe => u32::from(au[i]).wrapping_mul(u32::from(bu[i])),
                0xbf => u32::from(au[i + 4]).wrapping_mul(u32::from(bu[i + 4])),
                _ => unreachable!(),
            }))
        }
        // i64x2 binary & comparisons
        0xce | 0xd1 | 0xd5..=0xdb => {
            let (au, bu) = (u64_lanes(a), u64_lanes(b));
            from_u64_lanes(core::array::from_fn(|i| match sub {
                0xce => au[i].wrapping_add(bu[i]),
                0xd1 => au[i].wrapping_sub(bu[i]),
                0xd5 => au[i].wrapping_mul(bu[i]),
                0xd6 => mask64(au[i] == bu[i]),
                0xd7 => mask64(au[i] != bu[i]),
                0xd8 => mask64((au[i] as i64) < (bu[i] as i64)),
                0xd9 => mask64((au[i] as i64) > (bu[i] as i64)),
                0xda => mask64((au[i] as i64) <= (bu[i] as i64)),
                0xdb => mask64((au[i] as i64) >= (bu[i] as i64)),
                _ => unreachable!(),
            }))
        }
        0xdc..=0xdf => {
            let (au, bu) = (u32_lanes(a), u32_lanes(b));
            from_u64_lanes(core::array::from_fn(|i| match sub {
                0xdc => (i64::from(au[i] as i32).wrapping_mul(i64::from(bu[i] as i32))) as u64,
                0xdd => (i64::from(au[i + 2] as i32).wrapping_mul(i64::from(bu[i + 2] as i32))) as u64,
                0xde => u64::from(au[i]).wrapping_mul(u64::from(bu[i])),
                0xdf => u64::from(au[i + 2]).wrapping_mul(u64::from(bu[i + 2])),
                _ => unreachable!(),
            }))
        }
        // f32x4 binary (add/sub/mul/div/min/max canonicalize NaN; pmin/pmax preserve bits)
        0xe4..=0xeb => {
            let (au, bu) = (u32_lanes(a), u32_lanes(b));
            from_u32_lanes(core::array::from_fn(|i| match sub {
                0xe4 => softfloat::f32_add(au[i], bu[i]),
                0xe5 => softfloat::f32_sub(au[i], bu[i]),
                0xe6 => softfloat::f32_mul(au[i], bu[i]),
                0xe7 => softfloat::f32_div(au[i], bu[i]),
                0xe8 => softfloat::f32_min(au[i], bu[i]),
                0xe9 => softfloat::f32_max(au[i], bu[i]),
                0xea => softfloat::f32_pmin(au[i], bu[i]),
                0xeb => softfloat::f32_pmax(au[i], bu[i]),
                _ => unreachable!(),
            }))
        }
        // f64x2 binary
        0xf0..=0xf7 => {
            let (au, bu) = (u64_lanes(a), u64_lanes(b));
            from_u64_lanes(core::array::from_fn(|i| match sub {
                0xf0 => softfloat::f64_add(au[i], bu[i]),
                0xf1 => softfloat::f64_sub(au[i], bu[i]),
                0xf2 => softfloat::f64_mul(au[i], bu[i]),
                0xf3 => softfloat::f64_div(au[i], bu[i]),
                0xf4 => softfloat::f64_min(au[i], bu[i]),
                0xf5 => softfloat::f64_max(au[i], bu[i]),
                0xf6 => softfloat::f64_pmin(au[i], bu[i]),
                0xf7 => softfloat::f64_pmax(au[i], bu[i]),
                _ => unreachable!(),
            }))
        }
        _ => unreachable!("simd_binary 0x{sub:02x}"),
    }
}

/// Ternary `v128.bitselect` (`0x52`): `(a & mask) | (b & !mask)`.
#[inline]
pub fn eval_bitselect(a: V128, b: V128, mask: V128) -> V128 {
    core::array::from_fn(|i| (a[i] & mask[i]) | (b[i] & !mask[i]))
}
