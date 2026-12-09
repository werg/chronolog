import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { JetRegistry, ZERO_USAGE, type ChronologJet, type JetOutcome } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  FuelMeter,
  instrumentWasmModule,
  verifyJetEquivalence,
  WASM_MAX_CALL_DEPTH,
  WasmModuleRejectedError,
  WasmSandbox,
  type WasmCallHostContext,
} from './wasm-sandbox.js'

const uleb = (n: number): number[] => {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}
const sec = (id: number, body: readonly number[]): number[] => [id, ...uleb(body.length), ...body]
const str = (s: string): number[] => [...uleb(utf8(s).length), ...utf8(s)]
const vec = (items: readonly (readonly number[])[]): number[] => [...uleb(items.length), ...items.flat()]

interface Fn { readonly params: readonly number[]; readonly results: readonly number[]; readonly locals?: readonly number[]; readonly body: readonly number[]; readonly export?: string }

/** Tiny assembler: one type per function, optional memory (min/max pages), raw extra sections. */
function wasm(fns: readonly Fn[], options: { readonly memory?: readonly number[]; readonly imports?: readonly number[]; readonly extra?: readonly number[] } = {}): Uint8Array {
  const types = sec(1, vec(fns.map(f => [0x60, ...vec(f.params.map(p => [p])), ...vec(f.results.map(r => [r]))])))
  const funcs = sec(3, vec(fns.map((_, i) => uleb(i))))
  const exportsList: number[][] = fns.flatMap((f, i) => (f.export === undefined ? [] : [[...str(f.export), 0x00, ...uleb(i)]]))
  if (options.memory !== undefined) exportsList.push([...str('memory'), 0x02, 0x00])
  const code = sec(10, vec(fns.map(f => {
    const body = [...vec((f.locals ?? []).map(t => [0x01, t])), ...f.body, 0x0b]
    return [...uleb(body.length), ...body]
  })))
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...types, ...(options.imports ?? []), ...funcs,
    ...(options.memory === undefined ? [] : sec(5, [0x01, ...options.memory])),
    ...sec(7, vec(exportsList)), ...(options.extra ?? []), ...code,
  ])
}

const I32 = 0x7f
const I64 = 0x7e
const F64 = 0x7c

async function setup(bytes: Uint8Array, maxFuel = 1_000, maxMemoryBytes = 1 << 20): Promise<{ sandbox: WasmSandbox; hash: string; host: () => WasmCallHostContext }> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(bytes, [], 'public')
  const sandbox = new WasmSandbox()
  const host = (): WasmCallHostContext => ({
    cas,
    readPartition: 'any',
    writePartition: 'private',
    readOnly: false,
    maxMemoryBytes,
    fuel: new FuelMeter(maxFuel),
    onMissingCas: (h) => { throw new Error(`missing ${h}`) },
  })
  return { sandbox, hash, host }
}

describe('WasmSandbox deterministic metering', () => {
  it('traps `loop br 0` with fuel exhaustion instead of hanging', async () => {
    const spin = wasm([{ params: [], results: [I32], export: 'spin', body: [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00] }])
    const { sandbox, hash, host } = await setup(spin)
    const h = host()
    expect(() => sandbox.invokeNumeric(hash, 'spin', [], h)).toThrow(/FUEL_EXHAUSTED/)
    expect(h.fuel.exhausted).toBe(true)
  })

  it('charges an exact, replica-independent fuel amount per bounded loop', async () => {
    // count(n): i = 0; loop { i++; br_if (i < n) }; return i
    const count = wasm([{
      params: [I32], results: [I32], locals: [I32], export: 'count',
      body: [0x03, 0x40, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x48, 0x0d, 0x00, 0x0b, 0x20, 0x01],
    }])
    const { sandbox, hash, host } = await setup(count, 10_000)
    const runs = [0, 1, 2].map(() => {
      const h = host()
      expect(sandbox.invokeNumeric(hash, 'count', [100_000], h)).toBe(100_000)
      return h.fuel.used
    })
    expect(runs[0]).toBeGreaterThan(50)
    expect(new Set(runs).size).toBe(1)
    const { sandbox: fresh, hash: h2, host: host2 } = await setup(count, runs[0]! - 1)
    expect(() => fresh.invokeNumeric(h2, 'count', [100_000], host2())).toThrow(/FUEL_EXHAUSTED/)
  })

  it('charges bulk memory operations by length', async () => {
    // fill(len): memory.fill(0, 7, len) repeatedly from a loop of 64 iterations
    const fill = wasm([{
      params: [I32], results: [I32], locals: [I32], export: 'fill',
      body: [
        0x03, 0x40,
        0x41, 0x00, 0x41, 0x07, 0x20, 0x00, 0xfc, 0x0b, 0x00,
        0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x41, 0xc0, 0x00, 0x48, 0x0d, 0x00,
        0x0b, 0x20, 0x01,
      ],
    }], { memory: [0x01, 0x10, 0x10] })
    const { sandbox, hash, host } = await setup(fill, 50)
    const small = host()
    expect(sandbox.invokeNumeric(hash, 'fill', [16], small)).toBe(64)
    const big = host()
    expect(() => sandbox.invokeNumeric(hash, 'fill', [1 << 20], big)).toThrow(/FUEL_EXHAUSTED/)
    expect(small.fuel.used).toBeLessThan(10)
  })

  it('canonicalizes NaN payloads of float arithmetic', async () => {
    // i64.reinterpret_f64(f64.add(f64.reinterpret_i64(0x7FF4000000000001 (sNaN payload)), 1.0))
    const snan = [0x42, ...[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0xfa, 0xff, 0x00]]
    const nan = wasm([{
      params: [], results: [I64], export: 'nan',
      body: [...snan, 0xbf, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0xa0, 0xbd],
    }])
    expect(instrumentWasmModule(nan).bytes.length).toBeGreaterThan(nan.length)
    const { sandbox, hash, host } = await setup(nan)
    const bits = sandbox.invokeNumeric(hash, 'nan', [], host())
    expect(BigInt(bits)).toBe(0x7ff8000000000000n)
  })

  it('rejects non-deterministic or unmeterable modules', () => {
    const reject = (bytes: Uint8Array): string => {
      try { instrumentWasmModule(bytes) } catch (err) { if (err instanceof WasmModuleRejectedError) return err.reason; throw err }
      return 'accepted'
    }
    const noop: Fn = { params: [], results: [], export: 'f', body: [] }
    expect(reject(wasm([noop], { memory: [0x00, 0x01] }))).toBe('memory_max_required')
    expect(reject(wasm([noop], { memory: [0x03, 0x01, 0x01] }))).toBe('shared_memory')
    expect(reject(wasm([{ ...noop, body: [0xfd, 0x0c, ...new Array(16).fill(0), 0x1a] }]))).toBe('simd')
    expect(reject(wasm([{ ...noop, body: [0xfe, 0x03, 0x00] }]))).toBe('threads')
    expect(reject(wasm([noop], { extra: sec(8, [0x00]) }))).toBe('start_function')
    const fuelImport = sec(2, vec([[...str('chronolog'), ...str('fuel_consume'), 0x00, 0x00]]))
    expect(reject(wasm([noop], { imports: fuelImport }))).toBe('import_forbidden:chronolog.fuel_consume')
    expect(reject(wasm([{ ...noop, export: '__chronolog_fuel' }]))).toBe('reserved_export')
    expect(reject(wasm([{ ...noop, export: '__chronolog_depth' }]))).toBe('reserved_export')
    expect(reject(wasm([{ params: [F64], results: [F64], export: 'sq', body: [0x20, 0x00, 0x9f] }]))).toBe('accepted')
  })

  it('refuses a call whose declared memory maximum exceeds the genesis limit', async () => {
    const mod = wasm([{ params: [], results: [I32], export: 'one', body: [0x41, 0x01] }], { memory: [0x01, 0x01, 0x20] })
    const { sandbox, hash, host } = await setup(mod, 1_000, 1 << 20)
    expect(() => sandbox.invokeNumeric(hash, 'one', [], host())).toThrow(/WASM_MEMORY_LIMIT_EXCEEDED/)
    const roomy = await setup(mod, 1_000, 4 << 20)
    expect(roomy.sandbox.invokeNumeric(roomy.hash, 'one', [], roomy.host())).toBe(1)
  })

  describe('deterministic call depth', () => {
    // rec(n) = n == 0 ? 0 : 1 + rec(n - 1), using n + 1 frames of weight 1.
    const recBody = [0x20, 0x00, 0x45, 0x04, I32, 0x41, 0x00, 0x05, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x41, 0x01, 0x6a, 0x0b]
    const rec = wasm([{ params: [I32], results: [I32], export: 'rec', body: recBody }])

    it('traps recursion at exactly WASM_MAX_CALL_DEPTH frames, identically on every call', async () => {
      const { sandbox, hash, host } = await setup(rec, 1_000_000)
      expect(sandbox.invokeNumeric(hash, 'rec', [WASM_MAX_CALL_DEPTH - 1], host())).toBe(WASM_MAX_CALL_DEPTH - 1)
      for (let i = 0; i < 3; i++) {
        expect(() => sandbox.invokeNumeric(hash, 'rec', [WASM_MAX_CALL_DEPTH], host())).toThrow(/WASM_STACK_EXHAUSTED/)
        expect(() => sandbox.invokeNumeric(hash, 'rec', [100_000], host())).toThrow(/WASM_STACK_EXHAUSTED/)
        // The counter is reset per export call: a trapped call leaves no residue for the next one.
        expect(sandbox.invokeNumeric(hash, 'rec', [WASM_MAX_CALL_DEPTH - 1], host())).toBe(WASM_MAX_CALL_DEPTH - 1)
      }
    })

    it('weights frames by their locals', async () => {
      // Same recursion with 160 extra i32 locals: weight 1 + floor((1 + 160 + 3) / 16) = 11.
      const heavy = wasm([{ params: [I32], results: [I32], locals: new Array(160).fill(I32), export: 'rec', body: recBody }])
      const { sandbox, hash, host } = await setup(heavy, 1_000_000)
      const frames = Math.floor(WASM_MAX_CALL_DEPTH / 11)
      expect(sandbox.invokeNumeric(hash, 'rec', [frames - 1], host())).toBe(frames - 1)
      expect(() => sandbox.invokeNumeric(hash, 'rec', [frames], host())).toThrow(/WASM_STACK_EXHAUSTED/)
    })

    it('releases the frame on `return`, on a branch to the function label and on multi-value results', async () => {
      // 0: early(x) { if (x) return 7; 8 }   1: label(x) { br 0 with 5 }   2: pair(x) -> (x, x)
      // 3: drive(n) { loop: s += early(i) + label(i) + pair(i).0 - pair(i).1; i++ < n }  (5000 calls each)
      const mod = wasm([
        { params: [I32], results: [I32], body: [0x20, 0x00, 0x04, 0x40, 0x41, 0x07, 0x0f, 0x0b, 0x41, 0x08] },
        { params: [I32], results: [I32], body: [0x41, 0x05, 0x0c, 0x00] },
        { params: [I32], results: [I32, I32], body: [0x20, 0x00, 0x20, 0x00] },
        {
          params: [I32], results: [I32], locals: [I32, I32], export: 'drive',
          body: [
            0x03, 0x40,
            0x20, 0x02, 0x20, 0x01, 0x10, 0x00, 0x6a, 0x20, 0x01, 0x10, 0x01, 0x6a,
            0x20, 0x01, 0x10, 0x02, 0x6b, 0x6a, 0x21, 0x02,
            0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x48, 0x0d, 0x00,
            0x0b, 0x20, 0x02,
          ],
        },
      ])
      const { sandbox, hash, host } = await setup(mod, 1_000_000)
      // i = 0 -> early 8, i > 0 -> early 7; label always 5; pair contributes 0.
      expect(sandbox.invokeNumeric(hash, 'drive', [5000], host())).toBe(8 + 4999 * 7 + 5000 * 5)
    })

    it('ends a reducer that recurses too deeply as vm:stack_exhausted', async () => {
      // alloc(n) -> 0; reduce(ptr, len) -> rec(1_000_000) as i64
      const mod = wasm([
        { params: [I32], results: [I32], body: recBody },
        { params: [I32], results: [I32], export: 'alloc', body: [0x41, 0x00] },
        { params: [I32, I32], results: [I64], export: 'reduce', body: [0x41, 0xc0, 0x84, 0x3d, 0x10, 0x00, 0xad] },
      ], { memory: [0x01, 0x01, 0x01] })
      const { sandbox, hash, host } = await setup(mod, 1_000_000)
      const res = sandbox.invokeReducer({ wasmHash: hash, method: 'reduce', logId: 'ab'.repeat(32), state: null, payload: null, topics: {}, host: host() })
      expect(res).toEqual({ ok: false, code: 'vm:stack_exhausted' })
    })
  })

  describe('jets', () => {
    // count(n): i = 0; loop { i++; br_if (i < n) }; return i
    const count = wasm([{
      params: [I32], results: [I32], locals: [I32], export: 'count',
      body: [0x03, 0x40, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x48, 0x0d, 0x00, 0x0b, 0x20, 0x01],
    }])
    const withJet = async (maxFuel: number, invoke: ChronologJet['invoke']): Promise<{ sandbox: WasmSandbox; registry: JetRegistry; hash: string; host: () => WasmCallHostContext }> => {
      const base = await setup(count, maxFuel)
      const registry = new JetRegistry()
      registry.register({ jetId: 'count-jet', version: '1', programHash: base.hash, profileId: 'wasm-pure', invoke })
      return { ...base, registry, sandbox: new WasmSandbox({ jetRegistry: registry }) }
    }
    /** The canonical run's outcome for `count(n)` under `maxFuel`, measured on a sandbox without jets. */
    const canonicalCount = async (n: number, maxFuel: number): Promise<JetOutcome<number>> => {
      const { sandbox, hash, host } = await setup(count, maxFuel)
      const h = host()
      const value = sandbox.invokeNumeric(hash, 'count', [n], h)
      return { value, usage: h.fuel.usage(), maxCallDepth: 1 }
    }

    it('charges the reported canonical usage, so a jet ends as vm:fuel_exhausted exactly where the canonical path does', async () => {
      const exact = await canonicalCount(100_000, 10_000)
      const charged = await withJet(10_000, () => exact)
      const h = charged.host()
      expect(charged.sandbox.invokeNumeric(charged.hash, 'count', [100_000], h)).toBe(100_000)
      const canonicalHost = (await setup(count, 10_000)).host()
      new WasmSandbox().invokeNumeric(charged.hash, 'count', [100_000], canonicalHost)
      expect(h.fuel.used).toBe(canonicalHost.fuel.used)
      expect(h.fuel.usage()).toEqual(canonicalHost.fuel.usage())

      // A budget one unit short of the canonical charge: both paths exhaust, with identical usage.
      const tight = exact.usage.wasmOps
      const short = await withJet(charged.host().fuel.limit, () => exact)
      const shortHost = (): WasmCallHostContext => ({ ...short.host(), fuel: new FuelMeter(h.fuel.used - 1) })
      const jetShort = shortHost()
      expect(() => short.sandbox.invokeNumeric(short.hash, 'count', [100_000], jetShort)).toThrow(/FUEL_EXHAUSTED/)
      const canonShort = shortHost()
      expect(() => new WasmSandbox().invokeNumeric(short.hash, 'count', [100_000], canonShort)).toThrow(/FUEL_EXHAUSTED/)
      expect(jetShort.fuel.exhausted).toBe(true)
      expect(jetShort.fuel.usage()).toEqual(canonShort.fuel.usage())
      expect(tight).toBeGreaterThan(0)
    })

    it('never lets a jet bypass the depth limit, and runs canonically when a jet returns a malformed outcome', async () => {
      const deep = await withJet(10_000, () => ({ value: 7, usage: ZERO_USAGE, maxCallDepth: WASM_MAX_CALL_DEPTH + 1 }))
      expect(() => deep.sandbox.invokeNumeric(deep.hash, 'count', [7], deep.host())).toThrow(/WASM_STACK_EXHAUSTED/)

      const bare = await withJet(10_000, () => 7 as unknown as JetOutcome)
      expect(bare.sandbox.invokeNumeric(bare.hash, 'count', [3], bare.host())).toBe(3)
      expect(bare.registry.isQuarantined('count-jet')).toBe(true)
    })

    it('verifyJetEquivalence compares canonical JSON of the value and the usage vector', async () => {
      const exact = await canonicalCount(1000, 10_000)
      const registry = new JetRegistry()
      const jet = (outcome: JetOutcome<number>): ChronologJet<number, null, number> => ({ jetId: 'j', version: '1', programHash: 'a'.repeat(64), invoke: () => outcome })
      const canonical = (): JetOutcome<number> => exact
      expect((await verifyJetEquivalence({ jet: jet(exact), canonical, inputs: [{ input: 1000, ctx: null }], registry })).ok).toBe(true)
      // Key order is irrelevant under canonical JSON.
      const reordered = { maxCallDepth: exact.maxCallDepth, usage: Object.fromEntries(Object.entries(exact.usage).reverse()) as typeof exact.usage, value: exact.value }
      expect((await verifyJetEquivalence({ jet: jet(reordered), canonical, inputs: [{ input: 1000, ctx: null }] })).ok).toBe(true)
      // Same value, cheaper usage: a mismatch, and the jet is quarantined.
      const cheap = await verifyJetEquivalence({ jet: jet({ ...exact, usage: ZERO_USAGE }), canonical, inputs: [{ input: 1000, ctx: null }], registry })
      expect(cheap).toMatchObject({ ok: false, reason: 'JET_EQUIVALENCE_MISMATCH:index=0' })
      expect(registry.isQuarantined('j')).toBe(true)
    })
  })

  it('clamps a memory without a maximum to the requested limit, so memory.grow fails at the same size everywhere', () => {
    // grow(n) -> memory.grow(n)
    const grow = wasm([{ params: [I32], results: [I32], export: 'grow', body: [0x20, 0x00, 0x40, 0x00] }], { memory: [0x00, 0x01] })
    expect(() => instrumentWasmModule(grow)).toThrow(/memory_max_required/)
    const clamped = instrumentWasmModule(grow, { memoryMaxBytes: 2 * 65_536 })
    expect(clamped.maxMemoryBytes).toBe(2 * 65_536)
    const instance = new WebAssembly.Instance(new WebAssembly.Module(clamped.bytes), {})
    ;(instance.exports.__chronolog_fuel as WebAssembly.Global).value = 1_000_000n
    const call = instance.exports.grow as (n: number) => number
    expect(call(1)).toBe(1)
    expect(call(1)).toBe(-1)
    // Past the maximum (even by 2^32 - 1 pages) the program sees -1: the host refused nothing
    expect(call(-1)).toBe(-1)
    expect((instance.exports.__chronolog_grow_refused as WebAssembly.Global).value).toBe(0)
    expect(() => instrumentWasmModule(grow, { memoryMaxBytes: 0 })).toThrow(/memory_limit/)
  })
})
