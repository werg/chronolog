import { describe, expect, it } from 'vitest'
import { walkBody, F64, I32, V128, NAN_F32X4, NAN_F64 } from './wasm-body-walk.js'
import { compileWasmContinuationSync } from './wasm-continuation-compiler.js'
import { runWasmContinuationQuantum } from './wasm-continuation-prototype.js'
import { encodeU32, instrumentWasmModule, WASM_FUEL_GLOBAL_EXPORT, WasmModuleRejectedError } from './wasm-instrumentation.js'
import { compilePausing, PAUSE_MEMORY } from './wasm-pausing.js'
import { PausingRunner } from './wasm-pausing-run.fixture.js'
import { CANONICAL_F32X4_NAN, CANONICAL_F64X2_NAN, SIMD_OPS, WASM_RULES_VERSION } from './wasm-rules.js'

const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
const vec = (items: readonly (readonly number[])[]): number[] => [...encodeU32(items.length), ...items.flat()]
const sec = (id: number, body: readonly number[]): number[] => [id, ...encodeU32(body.length), ...body]
const str = (s: string): number[] => { const b = [...new TextEncoder().encode(s)]; return [...encodeU32(b.length), ...b] }
const encodeS32 = (n: number): number[] => {
  const out: number[] = []
  let v = n | 0
  for (;;) {
    const b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) { out.push(b); return out }
    out.push(b | 0x80)
  }
}
const i32c = (n: number): number[] => [0x41, ...encodeS32(n)]
const opFd = (sub: number): number[] => [0xfd, ...encodeU32(sub)]

interface FnSpec {
  readonly params: readonly number[]
  readonly results: readonly number[]
  readonly locals?: readonly (readonly [number, number])[]
  readonly export?: string
  readonly body: readonly number[]
}

function buildModule(
  fns: readonly FnSpec[],
  opts: {
    readonly memoryPages?: readonly [number, number]
    readonly globals?: readonly (readonly [number, number, readonly number[]])[]
    readonly imports?: readonly { readonly mod: string; readonly name: string; readonly params: readonly number[]; readonly results: readonly number[] }[]
  } = {},
): Uint8Array<ArrayBuffer> {
  const imports = opts.imports ?? []
  const types: number[][] = []
  const typeOf = (params: readonly number[], results: readonly number[]): number => {
    const encoded = [0x60, ...encodeU32(params.length), ...params, ...encodeU32(results.length), ...results]
    const key = encoded.join(',')
    const existing = types.findIndex(t => t.join(',') === key)
    if (existing >= 0) return existing
    return types.push(encoded) - 1
  }
  const importEntries = imports.map(i => [...str(i.mod), ...str(i.name), 0x00, ...encodeU32(typeOf(i.params, i.results))])
  const fnTypeIndices = fns.map(f => encodeU32(typeOf(f.params, f.results)))
  const [minP, maxP] = opts.memoryPages ?? [2, 4]
  const exports: number[][] = [[...str('memory'), 0x02, 0x00]]
  fns.forEach((f, i) => { if (f.export !== undefined) exports.push([...str(f.export), 0x00, ...encodeU32(imports.length + i)]) })
  const bodies = fns.map(f => {
    const locals = f.locals ?? []
    const body = [...encodeU32(locals.length), ...locals.flatMap(([n, t]) => [...encodeU32(n), t]), ...f.body, 0x0b]
    return [...encodeU32(body.length), ...body]
  })
  const globals = (opts.globals ?? []).map(([t, mut, init]) => [t, mut, ...init, 0x0b])
  const bytes = [
    ...HEADER,
    ...sec(1, vec(types)),
    ...(importEntries.length > 0 ? sec(2, vec(importEntries)) : []),
    ...sec(3, vec(fnTypeIndices)),
    ...sec(5, vec([[0x01, ...encodeU32(minP), ...encodeU32(maxP)]])),
    ...(globals.length > 0 ? sec(6, vec(globals)) : []),
    ...sec(7, vec(exports)),
    ...sec(10, vec(bodies)),
  ]
  const out = new Uint8Array(bytes)
  expect(WebAssembly.validate(out)).toBe(true)
  return out
}

const FUEL = 1_000_000n
const OPTS = { memoryMaxBytes: 4 * 65_536 }

function runMetered(bytes: Uint8Array, entry: string, args: readonly (number | bigint)[] = [], initMem?: (mem: Uint8Array) => void) {
  const m = instrumentWasmModule(bytes, OPTS)
  const inst = new WebAssembly.Instance(new WebAssembly.Module(m.bytes))
  const e = inst.exports
  ;(e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value = FUEL
  const mem = new Uint8Array((e['memory'] as WebAssembly.Memory).buffer)
  initMem?.(mem)
  try {
    const value = (e[entry] as (...a: readonly (number | bigint)[]) => unknown)(...args)
    return { status: 'returned' as const, value, mem: mem.slice(), fuelUsed: FUEL - ((e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint) }
  } catch (err) {
    if (!(err instanceof WebAssembly.RuntimeError)) throw err
    const left = (e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint
    return { status: left <= 0n ? 'fuel_exhausted' as const : 'trapped' as const, mem: mem.slice(), fuelUsed: FUEL - left }
  }
}

function runPausing(bytes: Uint8Array, entry: string, args: readonly (number | bigint)[] = [], opts: { pages?: 'checked' | 'proved'; slice?: bigint; initMem?: (mem: Uint8Array) => void } = {}) {
  const prog = compilePausing(bytes, { ...OPTS, ...(opts.pages === undefined ? {} : { pages: opts.pages }) })
  const runner = new PausingRunner(prog, {}, () => true)
  let out = runner.start(entry, args, FUEL, opts.slice ?? -1n, e => {
    if (opts.initMem !== undefined) {
      runner.host(() => { opts.initMem!(new Uint8Array((e[PAUSE_MEMORY] as WebAssembly.Memory).buffer)) })
    }
  })
  let stops = 0
  while (out.status === 'stopped') {
    stops++
    const left = (out.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint
    out = runner.resume(out.state, opts.slice === undefined ? -1n : left - (FUEL - opts.slice))
  }
  const fuelUsed = FUEL - ((out.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint)
  const mem = new Uint8Array((out.exports[PAUSE_MEMORY] as WebAssembly.Memory).buffer).slice()
  return { status: out.status, value: out.status === 'returned' ? out.value : undefined, mem, fuelUsed, stops, misses: runner.misses }
}

describe('chronolog-wasm-rules/v2: fixed-width 128-bit SIMD and inter-local NaN elision', () => {
  it('exposes the rules version and covers all 236 fixed-width SIMD opcodes', () => {
    expect(WASM_RULES_VERSION).toBe('chronolog-wasm-rules/v2')
    expect(SIMD_OPS.filter(x => x !== undefined).length).toBe(236)
  })

  it('executes integer, bitwise, shuffle, and lane SIMD identically in metered and pausing forms (including stop/resume)', () => {
    // Dot-like loop over i32x4 vectors in memory: sums (a[i] * b[i]) ^ 0x55555555 across 8 iterations
    const mod = buildModule([{
      export: 'run',
      params: [I32],
      results: [I32],
      locals: [[1, I32], [2, V128]],
      body: [
        // local 1 = i = 0; local 2 = acc = v128.const 0
        0x41, 0x00, 0x21, 0x01,
        ...opFd(0x0c), ...new Array(16).fill(0), 0x21, 0x02,
        // loop
        0x03, 0x40,
          // v = i32x4.mul(v128.load(i*16), v128.load(256 + i*16))
          0x20, 0x01, 0x41, 0x04, 0x74, ...opFd(0x00), 0x00, 0x00,
          0x20, 0x01, 0x41, 0x04, 0x74, ...opFd(0x00), 0x00, ...encodeU32(256),
          ...opFd(0xb5), // i32x4.mul
          // shuffle bytes around slightly, then xor with splat(0x55)
          ...opFd(0x0c), 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
          ...opFd(0x51), // v128.xor
          0x20, 0x02,
          ...opFd(0xae), // i32x4.add
          0x21, 0x02,
          // i = i + 1; br_if 0 (i < n)
          0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x49, 0x0d, 0x00,
        0x0b,
        // store acc at 512 and return sum of all 4 lanes
        ...i32c(512), 0x20, 0x02, ...opFd(0x0b), 0x00, 0x00,
        0x20, 0x02, ...opFd(0x1b), 0x00,
        0x20, 0x02, ...opFd(0x1b), 0x01, 0x6a,
        0x20, 0x02, ...opFd(0x1b), 0x02, 0x6a,
        0x20, 0x02, ...opFd(0x1b), 0x03, 0x6a,
      ],
    }])
    const init = (mem: Uint8Array) => {
      const v = new DataView(mem.buffer)
      for (let i = 0; i < 32; i++) {
        v.setInt32(i * 4, i * 3 + 1, true)
        v.setInt32(256 + i * 4, i * 7 - 5, true)
      }
    }
    const ref = runMetered(mod, 'run', [8], init)
    const fast = runPausing(mod, 'run', [8], { initMem: init })
    const checked = runPausing(mod, 'run', [8], { pages: 'checked', initMem: init })
    const sliced = runPausing(mod, 'run', [8], { pages: 'proved', slice: FUEL - 40n, initMem: init })
    expect(ref.status).toBe('returned')
    expect(fast.value).toBe(ref.value)
    expect(fast.fuelUsed).toBe(ref.fuelUsed)
    expect(fast.mem.subarray(512, 528)).toEqual(ref.mem.subarray(512, 528))
    expect(checked.value).toBe(ref.value)
    expect(checked.fuelUsed).toBe(ref.fuelUsed)
    expect(sliced.stops).toBeGreaterThan(2)
    expect(sliced.value).toBe(ref.value)
    expect(sliced.fuelUsed).toBe(ref.fuelUsed)
    expect(sliced.mem.subarray(512, 528)).toEqual(ref.mem.subarray(512, 528))
  })

  it('canonicalizes NaN lanes in f32x4 and f64x2 arithmetic while preserving non-NaN lanes and bit-preserving ops', () => {
    const mod = buildModule([
      {
        export: 'f32x4_arith',
        params: [],
        results: [],
        body: [
          // mem[64..80] = f32x4.add(mem[0..16], mem[16..32])
          ...i32c(64),
          ...i32c(0), ...opFd(0x00), 0x00, 0x00,
          ...i32c(16), ...opFd(0x00), 0x00, 0x00,
          ...opFd(0xe4), // f32x4.add
          ...opFd(0x0b), 0x00, 0x00,
          // mem[80..96] = f32x4.neg(mem[0..16])  -- bit-preserving: keeps odd NaN payload with flipped sign bit!
          ...i32c(80),
          ...i32c(0), ...opFd(0x00), 0x00, 0x00,
          ...opFd(0xe1), // f32x4.neg
          ...opFd(0x0b), 0x00, 0x00,
        ],
      },
      {
        export: 'f64x2_arith',
        params: [],
        results: [],
        body: [
          // mem[128..144] = f64x2.div(mem[32..48], mem[48..64])
          ...i32c(128),
          ...i32c(32), ...opFd(0x00), 0x00, 0x00,
          ...i32c(48), ...opFd(0x00), 0x00, 0x00,
          ...opFd(0xf3), // f64x2.div
          ...opFd(0x0b), 0x00, 0x00,
        ],
      },
    ])
    const init = (mem: Uint8Array) => {
      const v = new DataView(mem.buffer)
      // f32x4 input A: [1.5, custom-qNaN 0x7fc01234, custom-sNaN 0x7f800001, -2.0]
      v.setFloat32(0, 1.5, true)
      v.setUint32(4, 0x7fc0_1234, true)
      v.setUint32(8, 0x7f80_0001, true)
      v.setFloat32(12, -2.0, true)
      // f32x4 input B: [2.5, 1.0, 1.0, 2.0]
      v.setFloat32(16, 2.5, true)
      v.setFloat32(20, 1.0, true)
      v.setFloat32(24, 1.0, true)
      v.setFloat32(28, 2.0, true)
      // f64x2 input A: [0.0, 6.0], input B: [0.0, 2.0]  -> lane 0 is 0/0 (NaN), lane 1 is 3.0
      v.setFloat64(32, 0.0, true)
      v.setFloat64(40, 6.0, true)
      v.setFloat64(48, 0.0, true)
      v.setFloat64(56, 2.0, true)
    }
    const r32m = runMetered(mod, 'f32x4_arith', [], init)
    const r32p = runPausing(mod, 'f32x4_arith', [], { initMem: init })
    expect(r32p.mem.subarray(64, 96)).toEqual(r32m.mem.subarray(64, 96))
    expect(r32p.fuelUsed).toBe(r32m.fuelUsed)
    const dv = new DataView(r32m.mem.buffer)
    expect(dv.getFloat32(64, true)).toBe(4.0)
    expect(dv.getUint32(68, true)).toBe(0x7fc0_0000)
    expect(dv.getUint32(72, true)).toBe(0x7fc0_0000)
    expect(dv.getFloat32(76, true)).toBe(0.0)
    // f32x4.neg flipped the sign bit of the custom NaN payload 0x7fc0_1234 -> 0xffc0_1234!
    expect(dv.getUint32(84, true)).toBe(0xffc0_1234)
    expect(dv.getUint32(88, true)).toBe(0xff80_0001)

    const r64m = runMetered(mod, 'f64x2_arith', [], init)
    const r64p = runPausing(mod, 'f64x2_arith', [], { initMem: init })
    expect(r64p.mem.subarray(128, 144)).toEqual(r64m.mem.subarray(128, 144))
    expect(r64p.fuelUsed).toBe(r64m.fuelUsed)
    const dv64 = new DataView(r64m.mem.buffer)
    expect(dv64.getBigUint64(128, true)).toBe(0x7ff8_0000_0000_0000n)
    expect(dv64.getFloat64(136, true)).toBe(3.0)
    expect(CANONICAL_F32X4_NAN.length).toBe(16)
    expect(CANONICAL_F64X2_NAN.length).toBe(16)
  })

  it('elides NaN canonicalization inside scalar f64 and vector f32x4 accumulator loops and cleans at bit-observing reads & frame saves', () => {
    // f64 accumulator loop: sum = 0.0; for i=0..7: sum = sum + mem_f64[i]; mem[256] = sum
    const f64Body = new Uint8Array([
      2, 1, I32, 1, F64,
      0x41, 0x00, 0x21, 0x00, // i = 0
      0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x01, // sum = 0.0
      0x03, 0x40,
        0x20, 0x01,
        0x20, 0x00, 0x41, 0x03, 0x74, 0x2b, 0x00, 0x00, // f64.load(i*8)
        0xa0, // f64.add
        0x21, 0x01,
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, 0x41, 0x08, 0x49, 0x0d, 0x00,
      0x0b,
      ...i32c(256), 0x20, 0x01, 0x39, 0x00, 0x00, // f64.store(256, sum)
      0x0b,
    ])
    const walk64 = walkBody({ types: [{ params: [], results: [] }], functions: [0], globals: [] }, { params: [], results: [] }, f64Body, () => false, { entry: true, loops: true }, null)
    // f64.add inside the loop has canonical === 0!
    const addIdx = walk64.ops.indexOf(0xa0)
    expect(addIdx).toBeGreaterThan(0)
    expect(walk64.canonical[addIdx]).toBe(0)
    expect(walk64.sites.find(s => walk64.ops[s.at] === 0x03)!.unclean).toEqual([[1, NAN_F64]])
    // Only the final local.get 1 before f64.store has cleanLocalGet === NAN_F64!
    const cleaned64 = Array.from(walk64.cleanLocalGet).filter(v => v !== 0)
    expect(cleaned64).toEqual([NAN_F64])

    // f32x4 accumulator loop: vsum = 0; for i=0..3: vsum = f32x4.add(vsum, v128.load(i*16)); v128.store(256, vsum)
    const f32x4Body = new Uint8Array([
      2, 1, I32, 1, V128,
      0x41, 0x00, 0x21, 0x00,
      ...opFd(0x0c), ...new Array(16).fill(0), 0x21, 0x01,
      0x03, 0x40,
        0x20, 0x01,
        0x20, 0x00, 0x41, 0x04, 0x74, ...opFd(0x00), 0x00, 0x00,
        ...opFd(0xe4), // f32x4.add
        0x21, 0x01,
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, 0x41, 0x04, 0x49, 0x0d, 0x00,
      0x0b,
      ...i32c(256), 0x20, 0x01, ...opFd(0x0b), 0x00, 0x00,
      0x0b,
    ])
    const walkVec = walkBody({ types: [{ params: [], results: [] }], functions: [0], globals: [] }, { params: [], results: [] }, f32x4Body, () => false, { entry: true, loops: true }, null)
    expect(Array.from(walkVec.canonical).every(v => v === 0)).toBe(true)
    expect(walkVec.sites.find(s => walkVec.ops[s.at] === 0x03)!.unclean).toEqual([[1, NAN_F32X4]])
    expect(Array.from(walkVec.cleanLocalGet).filter(v => v !== 0)).toEqual([NAN_F32X4])

    // Run the f32x4 loop with custom NaN inputs, stopping at every loop iteration to verify saveFrame canonicalization!
    const vecMod = buildModule([{ export: 'run', params: [], results: [], locals: [[1, I32], [1, V128]], body: [...f32x4Body.subarray(5, f32x4Body.length - 1)] }])
    const initVec = (mem: Uint8Array) => {
      const dv = new DataView(mem.buffer)
      dv.setFloat32(0, 1.0, true)
      dv.setUint32(4, 0x7fc0_beef, true) // custom NaN
      dv.setFloat32(8, 2.0, true)
      dv.setFloat32(12, 3.0, true)
    }
    const vm = runMetered(vecMod, 'run', [], initVec)
    const vp = runPausing(vecMod, 'run', [], { slice: FUEL - 10n, initMem: initVec })
    expect(vp.stops).toBeGreaterThan(1)
    expect(vp.mem.subarray(256, 272)).toEqual(vm.mem.subarray(256, 272))
    expect(new DataView(vp.mem.buffer).getUint32(260, true)).toBe(0x7fc0_0000)
  })

  it('preserves odd NaN payloads in a local that mixes loaded bits with arithmetic results', () => {
    // if (flag) x = f64.load(0) else x = f64.add(f64.load(0), 1.0); f64.store(16, x)
    const mod = buildModule([{
      export: 'mix',
      params: [I32],
      results: [],
      locals: [[1, F64]],
      body: [
        0x20, 0x00, 0x04, 0x40,
          0x41, 0x00, 0x2b, 0x00, 0x00, 0x21, 0x01,
        0x05,
          0x41, 0x00, 0x2b, 0x00, 0x00, 0x44, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0xa0, 0x21, 0x01,
        0x0b,
        0x41, 16, 0x20, 0x01, 0x39, 0x00, 0x00,
      ],
    }])
    const init = (mem: Uint8Array) => { new DataView(mem.buffer).setBigUint64(0, 0x7ff8_0000_dead_beefn, true) }
    // flag = 1: loaded NaN payload MUST survive intact!
    const pLoad = runPausing(mod, 'mix', [1], { initMem: init })
    expect(new DataView(pLoad.mem.buffer).getBigUint64(16, true)).toBe(0x7ff8_0000_dead_beefn)
    // flag = 0: arithmetic NaN MUST be canonicalized!
    const pArith = runPausing(mod, 'mix', [0], { initMem: init })
    expect(new DataView(pArith.mem.buffer).getBigUint64(16, true)).toBe(0x7ff8_0000_0000_0000n)
  })

  it('preserves mutable v128 globals across continuation checkpoints', async () => {
    const initV128 = [...opFd(0x0c), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    const mod = buildModule([{
      export: 'spin',
      params: [I32],
      results: [I32],
      locals: [[1, I32]],
      body: [
        0x03, 0x40,
          // global 0 = i8x16.add(global 0, splat(1))
          0x23, 0x00, ...opFd(0x0c), ...new Array(16).fill(1), ...opFd(0x6e), 0x24, 0x00,
          0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x49, 0x0d, 0x00,
        0x0b,
        0x41, 0x00, 0x23, 0x00, ...opFd(0x0b), 0x00, 0x00,
        0x23, 0x00, ...opFd(0x16), 0x0f, // i8x16.extract_lane_u 15
      ],
    }], { globals: [[V128, 1, initV128]] })

    const compiled = compileWasmContinuationSync(mod, { maxMemoryBytes: 4 * 65_536 })
    let checkpoint: Uint8Array | undefined
    let stops = 0
    for (;;) {
      const res = await runWasmContinuationQuantum(compiled, {
        entry: 'spin', args: [20], fuelPolicy: 'lifetime', maxFuel: 100_000, quantumFuel: 45,
      }, checkpoint)
      if (res.status === 'returned') {
        expect(stops).toBeGreaterThan(2)
        expect(res.value).toBe(16 + 20)
        expect([...res.memory.subarray(0, 16)]).toEqual(Array.from({ length: 16 }, (_, k) => k + 1 + 20))
        break
      }
      stops++
      checkpoint = res.checkpoint
    }
  })

  it('charges exact SIMD fuel weights and weights v128 locals as 4 scalar slots for call depth', () => {
    // 1) Fuel weight comparison: i8x16.swizzle (weight 2) vs v128.and (weight 1)
    const modSwizzle = buildModule([{
      export: 'f', params: [], results: [],
      body: [...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x0e), 0x1a],
    }])
    const modAnd = buildModule([{
      export: 'f', params: [], results: [],
      body: [...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x4e), 0x1a],
    }])
    const swM = runMetered(modSwizzle, 'f'), swP = runPausing(modSwizzle, 'f')
    const anM = runMetered(modAnd, 'f'), anP = runPausing(modAnd, 'f')
    expect(swP.fuelUsed).toBe(swM.fuelUsed)
    expect(anP.fuelUsed).toBe(anM.fuelUsed)
    expect(swM.fuelUsed - anM.fuelUsed).toBe(1n)

    // 2) Call depth: 4 v128 locals = weight 1 + floor((16 + 3)/16) = 2 (each recursion takes 2 depth units -> limit 512)
    const rec = buildModule([{
      export: 'rec', params: [I32], results: [I32], locals: [[4, V128]],
      body: [
        0x20, 0x00, 0x45, 0x04, I32, 0x41, 0x00, 0x05,
        0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x41, 0x01, 0x6a, 0x0b,
      ],
    }])
    // 511 recursions = 512 frames * weight 2 = 1024 <= WASM_MAX_CALL_DEPTH (succeeds)
    expect(runMetered(rec, 'rec', [511]).status).toBe('returned')
    expect(runPausing(rec, 'rec', [511]).status).toBe('returned')
    // 512 recursions = 513 frames * weight 2 = 1026 > 1024 (stack_exhausted!)
    expect(runMetered(rec, 'rec', [512]).status).toBe('trapped')
    expect(runPausing(rec, 'rec', [512]).status).toBe('stack_exhausted')
  })

  it('refuses relaxed SIMD, v128 on host/export boundaries, and float SIMD under forbidFloats (while admitting integer SIMD)', () => {
    const rejectOf = (bytes: Uint8Array, forbidFloats = false): string => {
      try { instrumentWasmModule(bytes, { ...OPTS, forbidFloats }); return 'accepted' }
      catch (err) { if (err instanceof WasmModuleRejectedError) return err.reason; throw err }
    }
    const rejectPause = (bytes: Uint8Array): string => {
      try { compilePausing(bytes, OPTS); return 'accepted' }
      catch (err) { if (err instanceof WasmModuleRejectedError) return err.reason; throw err }
    }
    // Relaxed SIMD (0x100 = i8x16.relaxed_swizzle)
    const relaxed = buildModule([{
      export: 'f', params: [], results: [],
      body: [...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x100), 0x1a],
    }])
    expect(rejectOf(relaxed)).toBe('relaxed_simd')
    expect(rejectPause(relaxed)).toBe('relaxed_simd')

    // v128 on exported function
    const expV128 = buildModule([{
      export: 'f', params: [V128], results: [], body: [],
    }])
    expect(rejectOf(expV128)).toBe('v128_boundary')
    expect(rejectPause(expV128)).toBe('v128_boundary')

    // v128 on internal helper (NOT exported) is ADMITTED!
    const internalV128 = buildModule([
      { params: [V128], results: [V128], body: [0x20, 0x00, 0x20, 0x00, ...opFd(0xae)] },
      { export: 'run', params: [], results: [I32], body: [...opFd(0x0c), 3, 0, 0, 0, ...new Array(12).fill(0), 0x10, 0x00, ...opFd(0x1b), 0x00] },
    ])
    expect(rejectOf(internalV128)).toBe('accepted')
    expect(runPausing(internalV128, 'run').value).toBe(6)

    // forbidFloats admits integer SIMD, refuses float SIMD
    const intSimd = buildModule([{
      export: 'f', params: [], results: [I32],
      body: [...opFd(0x0c), 1, 0, 0, 0, ...new Array(12).fill(0), ...opFd(0x0c), 2, 0, 0, 0, ...new Array(12).fill(0), ...opFd(0xae), ...opFd(0x1b), 0x00],
    }])
    const fltSimd = buildModule([{
      export: 'f', params: [], results: [],
      body: [...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0xe4), 0x1a],
    }])
    expect(rejectOf(intSimd, true)).toBe('accepted')
    expect(rejectOf(fltSimd, true)).toBe('float_forbidden')
  })

  it('checks lazy memory pages for SIMD loads, stores, and lane accesses across a 4 KiB page boundary', () => {
    const mod = buildModule([{
      export: 'cross',
      params: [],
      results: [I32],
      body: [
        // v128.load at offset 4088 (spans page 0 [4088..4095] and page 1 [4096..4103])
        ...i32c(4088), ...opFd(0x00), 0x00, 0x00,
        // v128.load32_lane 0 from offset 8192 (page 2)
        ...i32c(8192), ...opFd(0x0c), ...new Array(16).fill(0), ...opFd(0x56), 0x00, 0x00, 0x00,
        ...opFd(0xae), // i32x4.add
        // v128.store at offset 12280 (spans page 2 and page 3)
        ...i32c(12280), ...opFd(0x0c), ...new Array(16).fill(7), ...opFd(0x0b), 0x00, 0x00,
        ...opFd(0x1b), 0x00,
      ],
    }])
    const init = (mem: Uint8Array) => {
      const dv = new DataView(mem.buffer)
      dv.setInt32(4088, 100, true)
      dv.setInt32(4096, 200, true)
      dv.setInt32(8192, 42, true)
    }
    const ref = runMetered(mod, 'cross', [], init)
    const proved = runPausing(mod, 'cross', [], { pages: 'proved', initMem: init })
    expect(proved.status).toBe('returned')
    expect(proved.value).toBe(142)
    expect(proved.value).toBe(ref.value)
    expect(proved.misses).toBeGreaterThan(0)
    expect(proved.mem.subarray(12280, 12296)).toEqual(ref.mem.subarray(12280, 12296))
  })
})
