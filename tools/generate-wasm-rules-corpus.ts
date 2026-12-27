/**
 * Generates `proofs/system/fixtures/rules-corpus.json`, the shared conformance corpus for
 * `chronolog-wasm-rules/v3` (docs/WASM_RULES.md). Every case is a self-contained WASI `_start`
 * module tested across:
 *   1. TS `instrumentWasmModule`
 *   2. TS `compilePausing` (fast, exactTrap, checked pages, sliced stop/resume)
 *   3. Rust `chronolog-wasi-proof-core::reference` (`meter.rs` + `wasmi` with SIMD)
 */
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToBase64, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { encodeU32, instrumentWasmModule, PROCESS_MAX_CALL_DEPTH, WASM_FUEL_GLOBAL_EXPORT, WasmModuleRejectedError } from '../packages/materializer/src/wasm-instrumentation.js'
import { F32, F64, I32, I64, V128 } from '../packages/materializer/src/wasm-body-walk.js'
import { SIMD_OPS, WASM_RULES_VERSION } from '../packages/materializer/src/wasm-rules.js'

const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
const vec = (items: readonly (readonly number[])[]): number[] => [...encodeU32(items.length), ...items.flat()]
const sec = (id: number, body: readonly number[]): number[] => [id, ...encodeU32(body.length), ...body]
const str = (s: string): number[] => { const b = [...new TextEncoder().encode(s)]; return [...encodeU32(b.length), ...b] }
const opFd = (sub: number): number[] => [0xfd, ...encodeU32(sub)]
const s32 = (n: number): number[] => {
  const out: number[] = []
  let v = n | 0
  for (;;) {
    const b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) { out.push(b); return out }
    out.push(b | 0x80)
  }
}
const i32c = (n: number): number[] => [0x41, ...s32(n)]
/** Code that costs `n` and leaves nothing behind */
const work = (n: number): number[] => [...i32c(1), ...new Array<number>(n - 2).fill(0x45), 0x1a]

interface FnDef {
  readonly params: readonly number[]
  readonly results: readonly number[]
  readonly locals?: readonly (readonly [number, number])[]
  readonly export?: string
  readonly body: readonly number[]
}

/** Build a WASI `_start` module that imports `fd_write` (fn 0) and `proc_exit` (fn 1). */
function wasiModule(
  fns: readonly FnDef[],
  opts: {
    readonly mem?: readonly [number, number]
    readonly data?: readonly { readonly offset: number; readonly bytes: readonly number[] }[]
    readonly globals?: readonly (readonly [number, number, readonly number[]])[]
    readonly extraSections?: readonly number[]
    readonly noImports?: boolean
  } = {},
): Uint8Array<ArrayBuffer> {
  const types: number[][] = []
  const typeOf = (params: readonly number[], results: readonly number[]): number => {
    const enc = [0x60, ...encodeU32(params.length), ...params, ...encodeU32(results.length), ...results]
    const k = enc.join(',')
    const idx = types.findIndex(t => t.join(',') === k)
    return idx >= 0 ? idx : types.push(enc) - 1
  }
  const imports: number[][] = opts.noImports ? [] : [
    [...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, ...encodeU32(typeOf([I32, I32, I32, I32], [I32]))],
    [...str('wasi_snapshot_preview1'), ...str('proc_exit'), 0x00, ...encodeU32(typeOf([I32], []))],
  ]
  const impCount = imports.length
  const fnTypes = fns.map(f => encodeU32(typeOf(f.params, f.results)))
  const [minP, maxP] = opts.mem ?? [2, 4]
  const exports: number[][] = [[...str('memory'), 0x02, 0x00]]
  fns.forEach((f, i) => { if (f.export !== undefined) exports.push([...str(f.export), 0x00, ...encodeU32(impCount + i)]) })
  const globals = (opts.globals ?? []).map(([t, mut, init]) => [t, mut, ...init, 0x0b])
  const bodies = fns.map(f => {
    const locals = f.locals ?? []
    const body = [...encodeU32(locals.length), ...locals.flatMap(([n, t]) => [...encodeU32(n), t]), ...f.body, 0x0b]
    return [...encodeU32(body.length), ...body]
  })
  const dataSec = (opts.data ?? []).map(d => [0x00, ...i32c(d.offset), 0x0b, ...encodeU32(d.bytes.length), ...d.bytes])
  return new Uint8Array([
    ...HEADER,
    ...sec(1, vec(types)),
    ...(imports.length > 0 ? sec(2, vec(imports)) : []),
    ...sec(3, vec(fnTypes)),
    ...sec(5, vec([[0x01, ...encodeU32(minP), ...encodeU32(maxP)]])),
    ...(globals.length > 0 ? sec(6, vec(globals)) : []),
    ...sec(7, vec(exports)),
    ...(opts.extraSections ?? []),
    ...sec(10, vec(bodies)),
    ...(dataSec.length > 0 ? sec(11, vec(dataSec)) : []),
  ])
}

/**
 * Emit inline Wasm code that formats `mem[ptr..ptr+len]` as lowercase ASCII hex at `mem[2048..]`
 * and calls WASI `fd_write(1, iov at 0, 1, nwritten at 8)` so raw NaN/SIMD bits round-trip cleanly
 * through UTF-8 stdout in every WASI host and proof guest. Uses 3 extra i32 locals at `scratchBase`.
 */
const emitWriteHexStdout = (ptr: number, len: number, scratchBase: number): number[] => {
  const i = scratchBase, b = scratchBase + 1, nib = scratchBase + 2
  const emitNibble = (shift: number, dstOff: number): number[] => [
    ...i32c(2048 + dstOff), 0x20, i, ...i32c(1), 0x74, 0x6a, // addr = 2048 + 2*i + dstOff
    0x20, b, ...(shift > 0 ? [...i32c(shift), 0x76] : []), ...i32c(0x0f), 0x71, 0x22, nib,
    ...i32c(10), 0x49, 0x04, I32, 0x20, nib, ...i32c(48), 0x6a, 0x05, 0x20, nib, ...i32c(87), 0x6a, 0x0b,
    0x3a, 0x00, 0x00,
  ]
  return [
    ...i32c(0), 0x21, i,
    0x03, 0x40,
      ...i32c(ptr), 0x20, i, 0x6a, 0x2d, 0x00, 0x00, 0x21, b,
      ...emitNibble(4, 0),
      ...emitNibble(0, 1),
      0x20, i, ...i32c(1), 0x6a, 0x22, i, ...i32c(len), 0x49, 0x0d, 0x00,
    0x0b,
    ...i32c(0), ...i32c(2048), 0x36, 0x02, 0x00,
    ...i32c(4), ...i32c(len * 2), 0x36, 0x02, 0x00,
    ...i32c(1), ...i32c(0), ...i32c(1), ...i32c(8), 0x10, 0x00, 0x1a,
  ]
}

const float32Bytes = (v: number): number[] => { const b = new Uint8Array(4); new DataView(b.buffer).setFloat32(0, v, true); return [...b] }
const u32Bytes = (v: number): number[] => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return [...b] }
const float64Bytes = (v: number): number[] => { const b = new Uint8Array(8); new DataView(b.buffer).setFloat64(0, v, true); return [...b] }
const u64Bytes = (v: bigint): number[] => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return [...b] }

interface CorpusCase {
  readonly name: string
  readonly wasmBase64: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  readonly expected: {
    readonly outcome: 'exit' | 'fuel_exhausted' | 'stack_exhausted' | 'trapped' | 'module_rejected'
    readonly exitCode: number | null
    readonly stdout: string
    readonly fuelUsed: number
    readonly rejectReason?: string
  }
}

const MAX_MEM = 4 * 65_536

/**
 * Every SIMD instruction there is, on operands that show how it treats numbers at their limits and
 * the bits of NaNs: 16 to a module, which prints the bytes of all their results. What each costs is in the fuel.
 */
function everySimdInstruction(): { readonly name: string; readonly wasm: Uint8Array }[] {
  const INPUT = 4096, OUTPUT = 8192, plain = (sub: number): number[] => [...opFd(sub), 0, 0]
  const load = (at: number): number[] => [...i32c(at), ...plain(0x00)]
  const inputs = [
    // Three vectors each: whole numbers, 32-bit floats, 64-bit floats
    Array.from({ length: 48 }, (_, i) => (i * 73 + 0x7e) & 0xff),
    [1.5, NaN, -0, 3e9].flatMap((v, i) => i === 1 ? u32Bytes(0x7fa0_1234) : float32Bytes(v)).concat(
      [NaN, 2, 0, -Infinity].flatMap((v, i) => i === 0 ? u32Bytes(0xffc0_0001) : float32Bytes(v)), [0xffff_0000, 0, 0xffff_ffff, 0x0f0f_0f0f].flatMap(u32Bytes)),
    [...u64Bytes(0x7ff4_0000_0000_1234n), ...float64Bytes(-7.5), ...float64Bytes(1e300), ...u64Bytes(0xfff8_0000_0000_0001n), ...u64Bytes(0xffff_0000_ffff_0000n), ...u64Bytes(1n)],
  ]
  return Array.from({ length: 16 }, (_, row) => {
    const body: number[] = []
    let at = OUTPUT
    for (let sub = row * 16; sub < row * 16 + 16; sub++) {
      const info = SIMD_OPS[sub]
      if (info === undefined) continue
      inputs.forEach((_, set) => {
        const from = INPUT + set * 48, result = info.results[0]
        let vector = 0
        const operands = info.params.flatMap((type, i) => type === V128 ? load(from + vector++ * 16)
          : type === I32 ? i32c(info.memBytes === 0 ? 0x1234_5683 | 0 : i === 0 && result === undefined ? at : from + 3)
            : type === I64 ? [0x42, 0x81, 0x80, 0x80, 0x80, 0x70] : type === F32 ? [0x43, ...u32Bytes(0x7fa0_0042)] : [0x44, ...u64Bytes(0x7ff4_0000_0000_0042n)])
        const immediates = { none: [], memarg: [0, 0], memarg_lane: [0, 0, 1], v128: inputs[set]!.slice(0, 16), shuffle: [0, 31, 1, 30, 2, 29, 3, 28, 15, 16, 14, 17, 13, 18, 12, 19], lane: [1] }[info.imm]
        const store = result === undefined ? [] : result === V128 ? plain(0x0b) : [result === I32 ? 0x36 : result === I64 ? 0x37 : result === F32 ? 0x38 : 0x39, 0, 0]
        body.push(...(result === undefined ? [] : i32c(at)), ...operands, ...opFd(sub), ...immediates, ...store)
        at += 16
      })
    }
    return {
      name: `simd-every-instruction-0x${row.toString(16)}0`,
      wasm: wasiModule([{ export: '_start', params: [], results: [], locals: [[3, I32]], body: [...body, ...emitWriteHexStdout(OUTPUT, at - OUTPUT, 0)] }],
        { data: inputs.map((bytes, set) => ({ offset: INPUT + set * 48, bytes })) }),
    }
  })
}

const rawCases: { readonly name: string; readonly wasm: Uint8Array; readonly maxFuel?: number }[] = [
  {
    name: 'scalar-loop-and-bulk-memory',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[4, I32]],
      body: [
        ...i32c(64), ...i32c(0x41), ...i32c(16), 0xfc, 0x0b, 0x00, // memory.fill(64, 'A', 16)
        ...i32c(96), ...i32c(64), ...i32c(16), 0xfc, 0x0a, 0x00, 0x00, // memory.copy(96, 64, 16)
        0x03, 0x40,
          ...i32c(96), 0x20, 0x00, 0x6a,
          ...i32c(96), 0x20, 0x00, 0x6a, 0x2d, 0x00, 0x00,
          0x20, 0x00, 0x6a, 0x3a, 0x00, 0x00,
          0x20, 0x00, ...i32c(1), 0x6a, 0x22, 0x00, ...i32c(16), 0x49, 0x0d, 0x00,
        0x0b,
        ...emitWriteHexStdout(96, 16, 1),
      ],
    }]),
  },
  {
    name: 'scalar-float-nan-canonical-and-bit-preserving',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[3, I32]],
      body: [
        // mem[128..136] = f64.add(mem[64], 1.0) -> canonical NaN
        ...i32c(128), ...i32c(64), 0x2b, 0x00, 0x00, 0x44, ...float64Bytes(1.0), 0xa0, 0x39, 0x00, 0x00,
        // mem[136..144] = f64.neg(mem[64]) -> bit-preserving odd NaN with flipped sign!
        ...i32c(136), ...i32c(64), 0x2b, 0x00, 0x00, 0x9a, 0x39, 0x00, 0x00,
        // mem[144..148] = f32.add(mem[72], 1.0) -> canonical f32 NaN
        ...i32c(144), ...i32c(72), 0x2a, 0x00, 0x00, 0x43, ...float32Bytes(1.0), 0x92, 0x38, 0x00, 0x00,
        ...emitWriteHexStdout(128, 20, 0),
      ],
    }], {
      data: [
        { offset: 64, bytes: u64Bytes(0x7ff8_0000_dead_beefn) },
        { offset: 72, bytes: u32Bytes(0x7fc0_1234) },
      ],
    }),
  },
  {
    name: 'inter-local-f64-accumulator-loop',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[1, I32], [1, F64], [3, I32]],
      body: [
        0x44, ...float64Bytes(0.0), 0x21, 0x01,
        0x03, 0x40,
          0x20, 0x01,
          ...i32c(64), 0x20, 0x00, ...i32c(3), 0x74, 0x6a, 0x2b, 0x00, 0x00,
          0xa0, 0x21, 0x01,
          0x20, 0x00, ...i32c(1), 0x6a, 0x22, 0x00, ...i32c(4), 0x49, 0x0d, 0x00,
        0x0b,
        ...i32c(128), 0x20, 0x01, 0x39, 0x00, 0x00,
        ...emitWriteHexStdout(128, 8, 2),
      ],
    }], {
      data: [{ offset: 64, bytes: [...float64Bytes(1.5), ...u64Bytes(0x7ff8_1234_5678_9abcn), ...float64Bytes(2.0), ...float64Bytes(3.0)] }],
    }),
  },
  {
    name: 'simd-integer-bitwise-shuffle-swizzle-lanes',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[1, I32], [1, V128], [3, I32]],
      body: [
        ...opFd(0x0c), ...new Array<number>(16).fill(0), 0x21, 0x01,
        0x03, 0x40,
          ...i32c(64), 0x20, 0x00, ...i32c(4), 0x74, 0x6a, ...opFd(0x00), 0x00, 0x00,
          ...opFd(0x0c), 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
          ...opFd(0x0e), // i8x16.swizzle (fuel 2)
          0x20, 0x01,
          ...opFd(0xae), // i32x4.add (fuel 1)
          0x21, 0x01,
          0x20, 0x00, ...i32c(1), 0x6a, 0x22, 0x00, ...i32c(4), 0x49, 0x0d, 0x00,
        0x0b,
        ...i32c(256), 0x20, 0x01, ...opFd(0x0b), 0x00, 0x00,
        ...emitWriteHexStdout(256, 16, 2),
      ],
    }], {
      data: [{ offset: 64, bytes: Array.from({ length: 64 }, (_, i) => (i * 17 + 3) & 0xff) }],
    }),
  },
  {
    name: 'simd-f32x4-f64x2-nan-canonical-and-bit-preserving',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[3, I32]],
      body: [
        // mem[128..144] = f32x4.add(mem[64..80], mem[80..96])
        ...i32c(128), ...i32c(64), ...opFd(0x00), 0x00, 0x00, ...i32c(80), ...opFd(0x00), 0x00, 0x00, ...opFd(0xe4), ...opFd(0x0b), 0x00, 0x00,
        // mem[144..160] = f32x4.neg(mem[64..80]) (bit-preserving)
        ...i32c(144), ...i32c(64), ...opFd(0x00), 0x00, 0x00, ...opFd(0xe1), ...opFd(0x0b), 0x00, 0x00,
        // mem[160..176] = f64x2.div(mem[96..112], mem[112..128])
        ...i32c(160), ...i32c(96), ...opFd(0x00), 0x00, 0x00, ...i32c(112), ...opFd(0x00), 0x00, 0x00, ...opFd(0xf3), ...opFd(0x0b), 0x00, 0x00,
        ...emitWriteHexStdout(128, 48, 0),
      ],
    }], {
      data: [
        { offset: 64, bytes: [...float32Bytes(1.5), ...u32Bytes(0x7fc0_1234), ...u32Bytes(0x7f80_0001), ...float32Bytes(-2.0)] },
        { offset: 80, bytes: [...float32Bytes(2.5), ...float32Bytes(1.0), ...float32Bytes(1.0), ...float32Bytes(2.0)] },
        { offset: 96, bytes: [...float64Bytes(0.0), ...float64Bytes(6.0)] },
        { offset: 112, bytes: [...float64Bytes(0.0), ...float64Bytes(2.0)] },
      ],
    }),
  },
  {
    name: 'simd-v128-mutable-global-loop',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[4, I32]],
      body: [
        0x03, 0x40,
          0x23, 0x00, ...opFd(0x0c), ...new Array<number>(16).fill(1), ...opFd(0x6e), 0x24, 0x00,
          0x20, 0x00, ...i32c(1), 0x6a, 0x22, 0x00, ...i32c(10), 0x49, 0x0d, 0x00,
        0x0b,
        ...i32c(64), 0x23, 0x00, ...opFd(0x0b), 0x00, 0x00,
        ...emitWriteHexStdout(64, 16, 1),
      ],
    }], {
      globals: [[V128, 1, [...opFd(0x0c), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]]],
    }),
  },
  {
    name: 'simd-v128-depth-weight-within-limit',
    // An i32 and 4,087 v128 weigh 1023, with _start 1024: the most that calls have on an engine's stack.
    wasm: wasiModule([
      {
        params: [I32], results: [I32], locals: [[4087, V128]],
        body: [
          0x20, 0x00, 0x45, 0x04, I32, ...i32c(0), 0x05,
          0x20, 0x00, ...i32c(1), 0x6b, 0x10, 0x02, ...i32c(1), 0x6a, 0x0b,
        ],
      },
      {
        export: '_start', params: [], results: [],
        body: [...i32c(0), 0x10, 0x02, ...i32c(0), 0x6b, 0x10, 0x01], // proc_exit(0)
      },
    ]),
  },
  {
    name: 'simd-v128-depth-weight-stack-exhausted',
    // An i32 and 4,095 v128 weigh 1025: more than an engine's stack has room for, however few calls nest.
    wasm: wasiModule([
      {
        params: [I32], results: [I32], locals: [[4095, V128]],
        body: [
          0x20, 0x00, 0x45, 0x04, I32, ...i32c(0), 0x05,
          0x20, 0x00, ...i32c(1), 0x6b, 0x10, 0x02, ...i32c(1), 0x6a, 0x0b,
        ],
      },
      {
        export: '_start', params: [], results: [],
        body: [...i32c(0), 0x10, 0x02, 0x1a],
      },
    ]),
  },
  {
    name: 'exact-trap-div-zero',
    wasm: wasiModule([{
      export: '_start', params: [], results: [],
      body: [...i32c(42), ...i32c(0), 0x6d, 0x1a],
    }]),
  },
  {
    name: 'exact-trap-oob-load',
    wasm: wasiModule([{
      export: '_start', params: [], results: [],
      body: [...i32c(4 * 65_536), 0x28, 0x00, 0x00, 0x1a],
    }]),
  },
  {
    name: 'exact-trap-simd-oob-load',
    wasm: wasiModule([{
      export: '_start', params: [], results: [],
      body: [...i32c(4 * 65_536 - 8), ...opFd(0x00), 0x00, 0x00, 0x1a],
    }]),
  },
  {
    name: 'exact-trap-fuel-exhausted-before-trap',
    wasm: wasiModule([{
      export: '_start', params: [], results: [],
      body: [...i32c(1), ...i32c(2), 0x6a, ...i32c(3), 0x6a, ...i32c(0), 0x6d, 0x1a],
    }]),
    maxFuel: 3,
  },
  {
    name: 'fuel-exhausted-simd-loop',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], locals: [[1, V128]],
      body: [
        0x03, 0x40,
          0x20, 0x00, 0x20, 0x00, ...opFd(0x0e), 0x21, 0x00,
          0x0c, 0x00,
        0x0b,
      ],
    }]),
    maxFuel: 50,
  },
  // Where a stretch ends behind a `br_if` or an `if` (WASM_STRETCH_OVERRUN)
  ...([
    ['stretch-br-if-taken-past-17', [0x02, 0x40, ...i32c(1), 0x0d, 0x00, ...work(17), 0x0b]],
    ['stretch-br-if-taken-past-15', [0x02, 0x40, ...i32c(1), 0x0d, 0x00, ...work(15), 0x0b]],
    ['stretch-br-if-not-taken', [0x02, 0x40, ...i32c(0), 0x0d, 0x00, ...work(17), 0x0b]],
    ['stretch-if-skipped', [...i32c(0), 0x04, 0x40, ...work(30), 0x0b]],
    ['stretch-if-entered', [...i32c(1), 0x04, 0x40, ...work(30), 0x0b]],
    ['stretch-several-br-if', [0x02, 0x40, ...i32c(1), 0x0d, 0x00, ...work(10), ...i32c(0), 0x0d, 0x00, ...work(10), ...i32c(0), 0x0d, 0x00, 0x0b]],
    ['stretch-br-if-in-dead-code', [0x02, 0x40, 0x0c, 0x00, ...i32c(1), 0x0d, 0x00, ...work(20), 0x0b]],
  ] as const).map(([name, body]) => ({ name, wasm: wasiModule([{ export: '_start', params: [], results: [], body }]) })),
  {
    name: 'reject-relaxed-simd',
    wasm: wasiModule([{
      export: '_start', params: [], results: [],
      body: [...opFd(0x0c), ...new Array<number>(16).fill(0), ...opFd(0x0c), ...new Array<number>(16).fill(0), ...opFd(0x100), 0x1a],
    }]),
  },
  {
    name: 'reject-v128-export-boundary',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], body: [],
    }, {
      export: 'bad', params: [V128], results: [], body: [],
    }]),
  },
  {
    name: 'reject-threads',
    wasm: wasiModule([{
      export: '_start', params: [], results: [], body: [0xfe, 0x03, 0x00],
    }]),
  },
  ...everySimdInstruction(),
]

function evaluateReference(wasm: Uint8Array, maxFuel: number): CorpusCase['expected'] {
  let metered: Uint8Array
  try {
    metered = instrumentWasmModule(wasm, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: MAX_MEM, maxCallDepth: PROCESS_MAX_CALL_DEPTH }).bytes
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) {
      return { outcome: 'module_rejected', exitCode: null, stdout: '', fuelUsed: 0, rejectReason: err.reason }
    }
    throw err
  }
  const stdout: number[] = []
  let exitCode: number | null = null
  const box: { mem?: WebAssembly.Memory; fuelGlobal?: WebAssembly.Global } = {}
  const inst = instantiateWasm(compileWasmSync(metered, 'generate-wasm-rules-corpus'), {
    wasi_snapshot_preview1: {
      fd_write: (fd: number, iovs: number, count: number, nwritten: number) => {
        const dv = new DataView(box.mem!.buffer)
        const u8 = new Uint8Array(box.mem!.buffer)
        let total = 0
        for (let i = 0; i < count; i++) {
          const ptr = dv.getUint32(iovs + i * 8, true)
          const len = dv.getUint32(iovs + i * 8 + 4, true)
          if (fd === 1) for (let j = 0; j < len; j++) stdout.push(u8[ptr + j]!)
          total += len
        }
        dv.setUint32(nwritten, total, true)
        const charge = 1n + (total > 0 ? 1n + BigInt(Math.floor(total / 32768)) : 0n)
        const left = (box.fuelGlobal!.value as bigint) - charge
        box.fuelGlobal!.value = left
        if (left < 0n) throw new WebAssembly.RuntimeError('fuel')
        return 0
      },
      proc_exit: (code: number) => {
        exitCode = code | 0
        throw new Error('WASM_CORPUS_EXIT')
      },
    },
  })
  const mem = inst.exports['memory'] as WebAssembly.Memory
  const fuelGlobal = inst.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  box.mem = mem
  box.fuelGlobal = fuelGlobal
  const depthGlobal = inst.exports['__chronolog_depth'] as WebAssembly.Global
  fuelGlobal.value = BigInt(maxFuel)
  depthGlobal.value = 0
  try {
    ;(inst.exports['_start'] as () => void)()
    return {
      outcome: 'exit',
      exitCode: 0,
      stdout: new TextDecoder().decode(new Uint8Array(stdout)),
      fuelUsed: maxFuel - Number(fuelGlobal.value as bigint),
    }
  } catch (err) {
    if (err instanceof Error && err.message === 'WASM_CORPUS_EXIT') {
      return {
        outcome: 'exit',
        exitCode: exitCode ?? 0,
        stdout: new TextDecoder().decode(new Uint8Array(stdout)),
        fuelUsed: maxFuel - Number(fuelGlobal.value as bigint),
      }
    }
    if (err instanceof WebAssembly.RuntimeError) {
      const left = Number(fuelGlobal.value as bigint)
      if (left <= 0) return { outcome: 'fuel_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel }
      if ((depthGlobal.value as number) > PROCESS_MAX_CALL_DEPTH) return { outcome: 'stack_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel - left }
      return { outcome: 'trapped', exitCode: null, stdout: '', fuelUsed: maxFuel - left }
    }
    throw err
  }
}

const cases: CorpusCase[] = rawCases.map(c => {
  const maxFuel = c.maxFuel ?? 100_000
  return {
    name: c.name,
    wasmBase64: bytesToBase64(c.wasm),
    maxFuel,
    maxMemoryBytes: MAX_MEM,
    expected: evaluateReference(c.wasm, maxFuel),
  }
})

const outPath = resolve(process.cwd(), 'proofs/system/fixtures/rules-corpus.json')
writeFileSync(outPath, `${JSON.stringify({ rules: WASM_RULES_VERSION, cases }, null, 2)}\n`)
console.log(`Wrote ${cases.length} cases to ${outPath}`)
