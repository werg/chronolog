/**
 * Normative execution rules `chronolog-wasm-rules/v3` (docs/WASM_RULES.md, docs/FASTER_PROGRAMS.md Parts A & C).
 *
 * Single source of truth for:
 * - Fixed-width 128-bit SIMD (`v128` / `0xfd` 0x00..=0xff) decoding, operand/result typing,
 *   memory access sizes, NaN canonicalization classes, `forbidFloats` classification, and fuel weights.
 * - Relaxed SIMD (`0xfd` >= 0x100) refusal.
 * - Scalar and vector NaN canonical bit patterns.
 */

export const WASM_RULES_VERSION = 'chronolog-wasm-rules/v3' as const

/**
 * What a stretch may charge at most for code behind the first `br_if` or `if` in it, which may not run.
 * Where it would be more, the stretch ends at one of them and the next begins there (docs/WASM_RULES.md, section 2).
 */
export const WASM_STRETCH_OVERRUN = 16
/** What an instruction outside SIMD costs: one, and nothing where it only marks a place (`nop`, `block`, `else`, `end`), for which no engine does anything. */
export const opFuel = (op: number): number => op === 0x01 || op === 0x02 || op === 0x05 || op === 0x0b ? 0 : 1

export const VAL_I32 = 0x7f as const
export const VAL_I64 = 0x7e as const
export const VAL_F32 = 0x7d as const
export const VAL_F64 = 0x7c as const
export const VAL_V128 = 0x7b as const
export type NumericType = typeof VAL_I32 | typeof VAL_I64 | typeof VAL_F32 | typeof VAL_F64 | typeof VAL_V128
export interface FunctionType { readonly params: readonly NumericType[]; readonly results: readonly NumericType[] }

export type WasmValueType = typeof VAL_I32 | typeof VAL_I64 | typeof VAL_F32 | typeof VAL_F64 | typeof VAL_V128

/** Immediate encoding kind of a fixed-width 128-bit SIMD instruction (`0xfd` prefix). */
export type SimdImmKind = 'none' | 'memarg' | 'memarg_lane' | 'v128' | 'shuffle' | 'lane'

/** Vector NaN canonicalization lane format (0 = bit-preserving or non-NaN-producing). */
export type SimdNanKind = 0 | 'f32x4' | 'f64x2'

export interface SimdOpInfo {
  readonly imm: SimdImmKind
  readonly params: readonly WasmValueType[]
  readonly results: readonly WasmValueType[]
  /** Memory access width in bytes for loads/stores (0 for non-memory ops). */
  readonly memBytes: number
  /** Whether `forbidFloats` rejects this instruction. */
  readonly isFloat: boolean
  /** Lane format if this instruction can produce a non-deterministic NaN payload. */
  readonly nan: SimdNanKind
  /** Fuel weight under `chronolog-wasm-rules/v3` (1 for native single-op, 2-3 for multi-instruction emulated ops). */
  readonly fuel: number
}

const V128 = VAL_V128, I32 = VAL_I32, I64 = VAL_I64, F32 = VAL_F32, F64 = VAL_F64
const P_NONE: readonly WasmValueType[] = []
const P_I32: readonly WasmValueType[] = [I32]
const P_I64: readonly WasmValueType[] = [I64]
const P_F32: readonly WasmValueType[] = [F32]
const P_F64: readonly WasmValueType[] = [F64]
const P_V: readonly WasmValueType[] = [V128]
const P_VV: readonly WasmValueType[] = [V128, V128]
const P_VVV: readonly WasmValueType[] = [V128, V128, V128]
const P_IV: readonly WasmValueType[] = [I32, V128]
const P_VI: readonly WasmValueType[] = [V128, I32]
const P_VL: readonly WasmValueType[] = [V128, I64]
const P_VF32: readonly WasmValueType[] = [V128, F32]
const P_VF64: readonly WasmValueType[] = [V128, F64]

function op(
  params: readonly WasmValueType[],
  results: readonly WasmValueType[],
  options: { imm?: SimdImmKind; memBytes?: number; isFloat?: boolean; nan?: SimdNanKind; fuel?: number } = {},
): SimdOpInfo {
  return {
    imm: options.imm ?? 'none',
    params,
    results,
    memBytes: options.memBytes ?? 0,
    isFloat: options.isFloat ?? false,
    nan: options.nan ?? 0,
    fuel: options.fuel ?? 1,
  }
}

/**
 * Complete table of all 236 fixed-width 128-bit SIMD instructions (`0xfd` 0x00..=0xff).
 * Unassigned slots are `undefined`. Sub-opcodes >= 0x100 are relaxed SIMD and refused.
 */
export const SIMD_OPS: readonly (SimdOpInfo | undefined)[] = (() => {
  const t: (SimdOpInfo | undefined)[] = Array.from({ length: 256 }, () => undefined)
  const set = (code: number, info: SimdOpInfo): void => { t[code] = info }
  const range = (from: number, to: number, info: SimdOpInfo): void => { for (let c = from; c <= to; c++) t[c] = info }

  // Memory loads & stores
  set(0x00, op(P_I32, P_V, { imm: 'memarg', memBytes: 16 })) // v128.load
  range(0x01, 0x06, op(P_I32, P_V, { imm: 'memarg', memBytes: 8 })) // load8x8_s/u, load16x4_s/u, load32x2_s/u
  set(0x07, op(P_I32, P_V, { imm: 'memarg', memBytes: 1 })) // load8_splat
  set(0x08, op(P_I32, P_V, { imm: 'memarg', memBytes: 2 })) // load16_splat
  set(0x09, op(P_I32, P_V, { imm: 'memarg', memBytes: 4 })) // load32_splat
  set(0x0a, op(P_I32, P_V, { imm: 'memarg', memBytes: 8 })) // load64_splat
  set(0x0b, op(P_IV, P_NONE, { imm: 'memarg', memBytes: 16 })) // v128.store

  // Const, shuffle, swizzle, splats
  set(0x0c, op(P_NONE, P_V, { imm: 'v128' })) // v128.const
  set(0x0d, op(P_VV, P_V, { imm: 'shuffle' })) // i8x16.shuffle
  set(0x0e, op(P_VV, P_V, { fuel: 2 })) // i8x16.swizzle (range-clamped on x86/ARM)
  set(0x0f, op(P_I32, P_V)) // i8x16.splat
  set(0x10, op(P_I32, P_V)) // i16x8.splat
  set(0x11, op(P_I32, P_V)) // i32x4.splat
  set(0x12, op(P_I64, P_V)) // i64x2.splat
  set(0x13, op(P_F32, P_V, { isFloat: true })) // f32x4.splat
  set(0x14, op(P_F64, P_V, { isFloat: true })) // f64x2.splat

  // Extract / replace lane
  set(0x15, op(P_V, P_I32, { imm: 'lane' })) // i8x16.extract_lane_s
  set(0x16, op(P_V, P_I32, { imm: 'lane' })) // i8x16.extract_lane_u
  set(0x17, op(P_VI, P_V, { imm: 'lane' })) // i8x16.replace_lane
  set(0x18, op(P_V, P_I32, { imm: 'lane' })) // i16x8.extract_lane_s
  set(0x19, op(P_V, P_I32, { imm: 'lane' })) // i16x8.extract_lane_u
  set(0x1a, op(P_VI, P_V, { imm: 'lane' })) // i16x8.replace_lane
  set(0x1b, op(P_V, P_I32, { imm: 'lane' })) // i32x4.extract_lane
  set(0x1c, op(P_VI, P_V, { imm: 'lane' })) // i32x4.replace_lane
  set(0x1d, op(P_V, P_I64, { imm: 'lane' })) // i64x2.extract_lane
  set(0x1e, op(P_VL, P_V, { imm: 'lane' })) // i64x2.replace_lane
  set(0x1f, op(P_V, P_F32, { imm: 'lane', isFloat: true })) // f32x4.extract_lane
  set(0x20, op(P_VF32, P_V, { imm: 'lane', isFloat: true })) // f32x4.replace_lane
  set(0x21, op(P_V, P_F64, { imm: 'lane', isFloat: true })) // f64x2.extract_lane
  set(0x22, op(P_VF64, P_V, { imm: 'lane', isFloat: true })) // f64x2.replace_lane

  // Comparisons
  range(0x23, 0x40, op(P_VV, P_V)) // i8x16, i16x8, i32x4 comparisons
  range(0x41, 0x46, op(P_VV, P_V, { isFloat: true })) // f32x4 comparisons
  range(0x47, 0x4c, op(P_VV, P_V, { isFloat: true })) // f64x2 comparisons

  // Bitwise
  set(0x4d, op(P_V, P_V)) // v128.not
  range(0x4e, 0x51, op(P_VV, P_V)) // and, andnot, or, xor
  set(0x52, op(P_VVV, P_V)) // v128.bitselect
  set(0x53, op(P_V, P_I32)) // v128.any_true

  // Lane & zero-extending loads/stores
  set(0x54, op(P_IV, P_V, { imm: 'memarg_lane', memBytes: 1 })) // v128.load8_lane
  set(0x55, op(P_IV, P_V, { imm: 'memarg_lane', memBytes: 2 })) // v128.load16_lane
  set(0x56, op(P_IV, P_V, { imm: 'memarg_lane', memBytes: 4 })) // v128.load32_lane
  set(0x57, op(P_IV, P_V, { imm: 'memarg_lane', memBytes: 8 })) // v128.load64_lane
  set(0x58, op(P_IV, P_NONE, { imm: 'memarg_lane', memBytes: 1 })) // v128.store8_lane
  set(0x59, op(P_IV, P_NONE, { imm: 'memarg_lane', memBytes: 2 })) // v128.store16_lane
  set(0x5a, op(P_IV, P_NONE, { imm: 'memarg_lane', memBytes: 4 })) // v128.store32_lane
  set(0x5b, op(P_IV, P_NONE, { imm: 'memarg_lane', memBytes: 8 })) // v128.store64_lane
  set(0x5c, op(P_I32, P_V, { imm: 'memarg', memBytes: 4 })) // v128.load32_zero
  set(0x5d, op(P_I32, P_V, { imm: 'memarg', memBytes: 8 })) // v128.load64_zero

  // Float demote / promote
  set(0x5e, op(P_V, P_V, { isFloat: true, nan: 'f32x4' })) // f32x4.demote_f64x2_zero
  set(0x5f, op(P_V, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.promote_low_f32x4

  // i8x16 ops + interleaved float rounding
  set(0x60, op(P_V, P_V)) // i8x16.abs
  set(0x61, op(P_V, P_V)) // i8x16.neg
  set(0x62, op(P_V, P_V, { fuel: 3 })) // i8x16.popcnt (multi-instruction on SSE/AVX2)
  set(0x63, op(P_V, P_I32)) // i8x16.all_true
  set(0x64, op(P_V, P_I32)) // i8x16.bitmask
  set(0x65, op(P_VV, P_V)) // i8x16.narrow_i16x8_s
  set(0x66, op(P_VV, P_V)) // i8x16.narrow_i16x8_u
  range(0x67, 0x6a, op(P_V, P_V, { isFloat: true, nan: 'f32x4' })) // f32x4.ceil, floor, trunc, nearest
  range(0x6b, 0x6d, op(P_VI, P_V)) // i8x16.shl, shr_s, shr_u
  range(0x6e, 0x73, op(P_VV, P_V)) // i8x16.add, add_sat_s/u, sub, sub_sat_s/u
  set(0x74, op(P_V, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.ceil
  set(0x75, op(P_V, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.floor
  range(0x76, 0x79, op(P_VV, P_V)) // i8x16.min_s/u, max_s/u
  set(0x7a, op(P_V, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.trunc
  set(0x7b, op(P_VV, P_V)) // i8x16.avgr_u
  range(0x7c, 0x7f, op(P_V, P_V)) // extadd_pairwise

  // i16x8 ops
  set(0x80, op(P_V, P_V)) // i16x8.abs
  set(0x81, op(P_V, P_V)) // i16x8.neg
  set(0x82, op(P_VV, P_V)) // i16x8.q15mulr_sat_s
  set(0x83, op(P_V, P_I32)) // i16x8.all_true
  set(0x84, op(P_V, P_I32)) // i16x8.bitmask
  set(0x85, op(P_VV, P_V)) // i16x8.narrow_i32x4_s
  set(0x86, op(P_VV, P_V)) // i16x8.narrow_i32x4_u
  range(0x87, 0x8a, op(P_V, P_V)) // i16x8.extend_low/high_i8x16_s/u
  range(0x8b, 0x8d, op(P_VI, P_V)) // i16x8.shl, shr_s, shr_u
  range(0x8e, 0x93, op(P_VV, P_V)) // i16x8.add..sub_sat_u
  set(0x94, op(P_V, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.nearest
  set(0x95, op(P_VV, P_V)) // i16x8.mul
  range(0x96, 0x99, op(P_VV, P_V)) // i16x8.min_s/u, max_s/u
  set(0x9b, op(P_VV, P_V)) // i16x8.avgr_u
  range(0x9c, 0x9f, op(P_VV, P_V, { fuel: 2 })) // i16x8.extmul_low/high_i8x16_s/u

  // i32x4 ops
  set(0xa0, op(P_V, P_V)) // i32x4.abs
  set(0xa1, op(P_V, P_V)) // i32x4.neg
  set(0xa3, op(P_V, P_I32)) // i32x4.all_true
  set(0xa4, op(P_V, P_I32)) // i32x4.bitmask
  range(0xa7, 0xaa, op(P_V, P_V)) // i32x4.extend_low/high_i16x8_s/u
  range(0xab, 0xad, op(P_VI, P_V)) // i32x4.shl, shr_s, shr_u
  set(0xae, op(P_VV, P_V)) // i32x4.add
  set(0xb1, op(P_VV, P_V)) // i32x4.sub
  set(0xb5, op(P_VV, P_V)) // i32x4.mul
  range(0xb6, 0xb9, op(P_VV, P_V)) // i32x4.min_s/u, max_s/u
  set(0xba, op(P_VV, P_V, { fuel: 2 })) // i32x4.dot_i16x8_s
  range(0xbc, 0xbf, op(P_VV, P_V, { fuel: 2 })) // i32x4.extmul_low/high_i16x8_s/u

  // i64x2 ops
  set(0xc0, op(P_V, P_V)) // i64x2.abs
  set(0xc1, op(P_V, P_V)) // i64x2.neg
  set(0xc3, op(P_V, P_I32)) // i64x2.all_true
  set(0xc4, op(P_V, P_I32)) // i64x2.bitmask
  range(0xc7, 0xca, op(P_V, P_V)) // i64x2.extend_low/high_i32x4_s/u
  range(0xcb, 0xcd, op(P_VI, P_V)) // i64x2.shl, shr_s, shr_u
  set(0xce, op(P_VV, P_V)) // i64x2.add
  set(0xd1, op(P_VV, P_V)) // i64x2.sub
  set(0xd5, op(P_VV, P_V, { fuel: 3 })) // i64x2.mul (emulated via 32-bit multiplies on x86/ARM)
  range(0xd6, 0xdb, op(P_VV, P_V)) // i64x2.eq, ne, lt_s, gt_s, le_s, ge_s
  range(0xdc, 0xdf, op(P_VV, P_V, { fuel: 2 })) // i64x2.extmul_low/high_i32x4_s/u

  // f32x4 ops
  set(0xe0, op(P_V, P_V, { isFloat: true })) // f32x4.abs (bit-preserving)
  set(0xe1, op(P_V, P_V, { isFloat: true })) // f32x4.neg (bit-preserving)
  set(0xe3, op(P_V, P_V, { isFloat: true, nan: 'f32x4', fuel: 2 })) // f32x4.sqrt
  set(0xe4, op(P_VV, P_V, { isFloat: true, nan: 'f32x4' })) // f32x4.add
  set(0xe5, op(P_VV, P_V, { isFloat: true, nan: 'f32x4' })) // f32x4.sub
  set(0xe6, op(P_VV, P_V, { isFloat: true, nan: 'f32x4' })) // f32x4.mul
  set(0xe7, op(P_VV, P_V, { isFloat: true, nan: 'f32x4', fuel: 2 })) // f32x4.div
  set(0xe8, op(P_VV, P_V, { isFloat: true, nan: 'f32x4', fuel: 2 })) // f32x4.min
  set(0xe9, op(P_VV, P_V, { isFloat: true, nan: 'f32x4', fuel: 2 })) // f32x4.max
  set(0xea, op(P_VV, P_V, { isFloat: true })) // f32x4.pmin (bit-preserving)
  set(0xeb, op(P_VV, P_V, { isFloat: true })) // f32x4.pmax (bit-preserving)

  // f64x2 ops
  set(0xec, op(P_V, P_V, { isFloat: true })) // f64x2.abs (bit-preserving)
  set(0xed, op(P_V, P_V, { isFloat: true })) // f64x2.neg (bit-preserving)
  set(0xef, op(P_V, P_V, { isFloat: true, nan: 'f64x2', fuel: 2 })) // f64x2.sqrt
  set(0xf0, op(P_VV, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.add
  set(0xf1, op(P_VV, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.sub
  set(0xf2, op(P_VV, P_V, { isFloat: true, nan: 'f64x2' })) // f64x2.mul
  set(0xf3, op(P_VV, P_V, { isFloat: true, nan: 'f64x2', fuel: 2 })) // f64x2.div
  set(0xf4, op(P_VV, P_V, { isFloat: true, nan: 'f64x2', fuel: 2 })) // f64x2.min
  set(0xf5, op(P_VV, P_V, { isFloat: true, nan: 'f64x2', fuel: 2 })) // f64x2.max
  set(0xf6, op(P_VV, P_V, { isFloat: true })) // f64x2.pmin (bit-preserving)
  set(0xf7, op(P_VV, P_V, { isFloat: true })) // f64x2.pmax (bit-preserving)

  // Float <-> Int SIMD conversions (saturated, never produce NaN)
  range(0xf8, 0xff, op(P_V, P_V, { isFloat: true }))

  return t
})()

/** Look up a fixed-width SIMD sub-opcode (`0xfd` prefix). Returns `undefined` for unassigned/relaxed opcodes. */
export function simdOpInfo(sub: number): SimdOpInfo | undefined {
  return sub >= 0 && sub < 256 ? SIMD_OPS[sub] : undefined
}

/** Whether a `0xfd` sub-opcode is a fixed-width memory load/store (can trap out of bounds). */
export function isSimdMemoryOp(sub: number): boolean {
  const info = simdOpInfo(sub)
  return info !== undefined && info.memBytes > 0
}

/** Whether a `0xfd` sub-opcode is a vector store (`v128.store*`). */
export function isSimdStoreOp(sub: number): boolean {
  return sub === 0x0b || (sub >= 0x58 && sub <= 0x5b)
}

/** Whether a `0xfd` sub-opcode does not observe the payload bits of NaN lanes in its operands. */
export function simdTakesAnyNan(sub: number, laneKind: 'f32x4' | 'f64x2'): boolean {
  const info = simdOpInfo(sub)
  if (info === undefined) return false
  if (laneKind === 'f32x4') {
    return info.nan === 'f32x4' || (sub >= 0x41 && sub <= 0x46) || sub === 0x5f || sub === 0xf8 || sub === 0xf9
  }
  return info.nan === 'f64x2' || (sub >= 0x47 && sub <= 0x4c) || sub === 0x5e || sub === 0xfc || sub === 0xfd
}

/** Canonical quiet NaN constants: f32 (0x7fc00000 x 4) and f64 (0x7ff8000000000000 x 2), little-endian. */
export const CANONICAL_F32X4_NAN: readonly number[] = [
  0x00, 0x00, 0xc0, 0x7f,
  0x00, 0x00, 0xc0, 0x7f,
  0x00, 0x00, 0xc0, 0x7f,
  0x00, 0x00, 0xc0, 0x7f,
]
export const CANONICAL_F64X2_NAN: readonly number[] = [
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f,
]
