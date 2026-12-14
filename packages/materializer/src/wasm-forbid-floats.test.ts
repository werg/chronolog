import { describe, expect, it } from 'vitest'
import { JetRegistry } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { FuelMeter, instrumentWasmModule, WasmModuleRejectedError, WasmSandbox, type WasmCallHostContext } from './wasm-sandbox.js'

const header = [0, 97, 115, 109, 1, 0, 0, 0]
// The input fixtures use only single-byte lengths.
const section = (id: number, ...bytes: number[]) => [id, bytes.length, ...bytes]
function fixture(ops: number[], locals = [0], result = 0x7f) {
  const body = [...locals, ...ops, 0x0b]
  return new Uint8Array([...header, ...section(1, 1, 0x60, 0, 1, result),
    ...section(3, 1, 0), ...section(5, 1, 1, 1, 2), ...section(7, 1, 1, 102, 0, 0),
    ...section(10, 1, body.length, ...body)])
}

function localTypes(bytes: Uint8Array): number[] {
  let pos = 8
  function read(): number {
    let n = 0, shift = 0
    for (;;) {
      const b = bytes[pos++]!
      n += (b & 127) * 2 ** shift
      if (b < 128) return n
      shift += 7
    }
  }
  while (pos < bytes.length) {
    const id = read(), size = read()
    if (id !== 10) { pos += size; continue }
    expect(read()).toBe(1)
    read() // body size
    return Array.from({ length: read() }, () => { read(); return read() })
  }
  throw new Error('missing code')
}

const strict = { forbidFloats: true }
function rejects(bytes: Uint8Array<ArrayBuffer>) {
  expect(WebAssembly.validate(bytes)).toBe(true)
  expect(() => instrumentWasmModule(bytes, strict)).toThrow(new WasmModuleRejectedError('float_forbidden'))
}

describe('float-free instrumentation', () => {
  it('emits integer locals only, preserving memory.grow and integer opcodes which share float type bytes', () => {
    const source = fixture([0x42, 0, 0x42, 1, 0x7c, 0x42, 1, 0x7d, 0xa7, 0x40, 0], [1, 1, 0x7e])
    const { bytes } = instrumentWasmModule(source, strict)
    expect(localTypes(bytes)).toEqual([0x7e, 0x7f, 0x7f])
    expect(localTypes(instrumentWasmModule(source).bytes)).toEqual([0x7e, 0x7f, 0x7d, 0x7c, 0x7f])
    const { exports } = new WebAssembly.Instance(new WebAssembly.Module(bytes))
    const fuel = exports.__chronolog_fuel as WebAssembly.Global
    fuel.value = 100n
    expect((exports.f as () => number)()).toBe(1)
    expect(fuel.value as bigint).toBeLessThan(100n)
  })

  it('skips float opcode bytes in data segments and integer immediates', () => {
    const data = [0x43, 0x44, 0x7d, 0x7c, 0xfd, 0xfc, 0]
    const source = new Uint8Array([...fixture([0x41, 0x43]),
      ...section(11, 1, 0, 0x41, 0, 0x0b, data.length, ...data)])
    expect(WebAssembly.validate(instrumentWasmModule(source, strict).bytes)).toBe(true)
  })

  it('keeps saved depth after both grow locals in the exception profile', () => {
    const source = fixture([0x1f, 0x40, 0, 0x0b, 0x41, 1, 0x40, 0])
    const { bytes } = instrumentWasmModule(source, { ...strict, allowExceptions: true })
    expect(localTypes(bytes)).toEqual([0x7f, 0x7f, 0x7f])
    const { exports } = new WebAssembly.Instance(new WebAssembly.Module(bytes))
    const fuel = exports.__chronolog_fuel as WebAssembly.Global
    fuel.value = 100n
    expect((exports.f as () => number)()).toBe(1)
    expect((exports.__chronolog_depth as WebAssembly.Global).value).toBe(0)
  })

  it.each([0x7c, 0x7d])('rejects value type %i throughout the module', t => {
    const literal = t === 0x7d ? [0x43, 0, 0, 0, 0] : [0x44, 0, 0, 0, 0, 0, 0, 0, 0]
    rejects(fixture([0x41, 0], [1, 1, t]))
    rejects(fixture([0], [0], t))
    rejects(fixture([0x02, t, 0, 0x0b, 0x1a, 0x41, 0]))
    rejects(fixture([0, 0x1c, 1, t, 0x1a, 0x41, 0]))
    rejects(fixture([...literal, 0x1a, 0x41, 0]))
    rejects(new Uint8Array([...header, ...section(6, 1, t, 0, ...literal, 0x0b)]))
    rejects(new Uint8Array([...header, ...section(2, 1, 1, 97, 1, 98, 3, t, 0)]))
    rejects(new Uint8Array([...header, ...section(1, 1, 0x60, 1, t, 0), ...section(2, 1, 1, 97, 1, 98, 0, 0)]))
  })

  it('rejects even dead loads, stores, comparisons, arithmetic, conversions, reinterpretations and SIMD', () => {
    const dead = (...op: number[]) => rejects(fixture([0, ...op, 0]))
    for (const op of [0x2a, 0x2b, 0x38, 0x39]) dead(op, 0, 0)
    for (const [first, last] of [[0x5b, 0x66], [0x8b, 0xa6], [0xa8, 0xab], [0xae, 0xbf]] as const) {
      for (let op: number = first; op <= last; op++) dead(op)
    }
    for (let sub = 0; sub <= 7; sub++) dead(0xfc, sub)
    dead(0xfd, 0x13)
  })

  it('never promotes a warm default cache entry to strict, or relaxes sandbox policy per call', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(fixture([0x41, 7], [1, 1, 0x7d]), [], 'public')
    const host: WasmCallHostContext = {
      cas, readPartition: 'public', writePartition: 'public', readOnly: true, maxMemoryBytes: 131072,
      fuel: new FuelMeter(100), onMissingCas: h => { throw new Error(h) },
    }
    const jetRegistry = new JetRegistry()
    const sandbox = new WasmSandbox({ jetRegistry })
    expect(sandbox.invokeNumeric(hash, 'f', [], host)).toBe(7)
    expect(() => sandbox.invokeNumeric(hash, 'f', [], { ...host, ...strict })).toThrow(/float_forbidden/)
    expect(() => new WasmSandbox(strict).invokeNumeric(hash, 'f', [], { ...host, forbidFloats: false })).toThrow(/float_forbidden/)
    expect(sandbox.invokeNumeric(hash, 'f', [], host)).toBe(7)
    jetRegistry.register({
      jetId: 'default-only', version: '1', programHash: hash, profileId: 'wasm-pure',
      invoke() { throw new Error('strict call reached a default jet') },
    })
    expect(() => sandbox.invokeNumeric(hash, 'f', [], { ...host, ...strict })).toThrow(/float_forbidden/)
    const integer = await cas.put(fixture([0x41, 7]), [], 'public')
    expect(sandbox.invokeNumeric(integer, 'f', [], { ...host, ...strict })).toBe(7)
    expect(sandbox.invokeNumeric(integer, 'f', [], host)).toBe(7)
    expect(sandbox.cachedModuleCount).toBe(3)
  })
})
