import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import {
  instrumentWasmModule, WasmModuleRejectedError, WASM_DEPTH_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT, type InstrumentWasmOptions,
} from '../../materializer/src/wasm-sandbox.js'

interface Vector {
  readonly name: string
  readonly source: string
  readonly options: InstrumentWasmOptions
  readonly args: readonly number[]
  readonly meteredHash: string
  readonly maxMemoryBytes: number
  readonly result: string
  readonly resultType: string
  readonly fuel: number
  readonly depth: number
  readonly hostCalls: number
  readonly memoryHash: string | null
}

// Captured from published a4df88b88aca3a041b73d5a39f0507927460dde8 before
// extracting the shared meter. Raw input bytes keep this gate independent of
// Binaryen emission. Updating these values requires a reviewed semantic change;
// the native-only experimental admission must not change existing profiles.
// Reviewed change (2669c473): every module gains the `__chronolog_grow_refused`
// global and export, one scratch local per function, and a check after each
// `memory.grow` that traps when the host refused growth within the declared
// maximum. The metered hashes moved; fuel, depth, results and memory did not.
const vectors: readonly Vector[] = [
  {
    "name": "loop, branch and indirect nested call",
    "source": "0061736d0100000001060160017f017f0303020000040501700101010707010372756e00010907010041000b01000a3b0215002000410171047f200041036c05200041076a0b0b2301027f03402002200141001100006a2102200141016a210120012000490d000b20020b",
    "options": {},
    "args": [
      13
    ],
    "meteredHash": "b937b12fe925d818a6185b04a37672e1682d2e36b9ed4cbc129776eab1cbe86f",
    "maxMemoryBytes": 0,
    "result": "199",
    "resultType": "number",
    "fuel": 343,
    "depth": 0,
    "hostCalls": 0,
    "memoryHash": null
  },
  {
    "name": "float NaN canonicalization and signed zero",
    "source": "0061736d010000000105016000017e03020100050401010101071002066d656d6f727902000372756e00000a4f014d004100440000000000000000440000000000000000a3390300410843000080bf913802004110440000000000000000440000000000000080a43903004118435634927fbb39030041002903000b",
    "options": {},
    "args": [],
    "meteredHash": "758510ef05c3c5a119d2064bd266d42b562df316231944ccaca00dee59a389cb",
    "maxMemoryBytes": 65536,
    "result": "9221120237041090560",
    "resultType": "bigint",
    "fuel": 21,
    "depth": 0,
    "hostCalls": 0,
    "memoryHash": "251d81de2855459cf00643e582e015ea758e7a6d4aceadff110dca77b69d95a9"
  },
  {
    "name": "passive data, bulk copies and clamped growth",
    "source": "0061736d010000000105016000017f030201000503010001071002066d656d6f727902000372756e00000c01010a3301310041004100411afc080000fc090041204100411afc0a0000418001412a418101fc0b00413c41014000360200410140000b0b1d01011a6162636465666768696a6b6c6d6e6f707172737475767778797a",
    "options": {
      "memoryMaxBytes": 131072
    },
    "args": [],
    "meteredHash": "a6ef108f4fe191292b8d7001f47bf1feafb197e55d4b32e1a90daad83e329b6f",
    "maxMemoryBytes": 131072,
    "result": "-1",
    "resultType": "number",
    "fuel": 22,
    "depth": 0,
    "hostCalls": 0,
    "memoryHash": "83becc0bc9f75dcb64391d27e115a8b77c29d62f7199e70fb33782e3bd691e82"
  },
  {
    "name": "weighted recursion and function-label branch",
    "source": "0061736d0100000001060160017f017f030201000707010372756e00000a1b011901147e027f41072000450d001a2000200041016b10006a0b0b",
    "options": {},
    "args": [
      9
    ],
    "meteredHash": "4ff1fc70250129708e82ec76aeb7c44c17a9330022c7f85ed212f2a30dbad25b",
    "maxMemoryBytes": 0,
    "result": "52",
    "resultType": "number",
    "fuel": 140,
    "depth": 0,
    "hostCalls": 0,
    "memoryHash": null
  },
  {
    "name": "production chronolog function import",
    "source": "0061736d01000000010d0260037f7f7f017f60017f017f021501096368726f6e6f6c6f67076361735f6765740000030201010707010372756e00010a0c010a0020004103410410000b",
    "options": {},
    "args": [
      5
    ],
    "meteredHash": "59a60edc19c9f2fa30e0ce8d49f1fd39b12c5bb08c05d9a13f848389405b8625",
    "maxMemoryBytes": 0,
    "result": "12",
    "resultType": "number",
    "fuel": 5,
    "depth": 0,
    "hostCalls": 1,
    "memoryHash": null
  },
  {
    "name": "opt-in WASI function import",
    "source": "0061736d01000000010e0260047f7f7f7f017f60017f017f02230116776173695f736e617073686f745f70726576696577310866645f77726974650000030201010707010372756e00010a0e010c00410120004103410410000b",
    "options": {
      "allowWasiImports": true
    },
    "args": [
      6
    ],
    "meteredHash": "3d3b060e7759c7793f933d48a474a5f805f3d9d240827af1771ca2d78bb3ab9a",
    "maxMemoryBytes": 0,
    "result": "14",
    "resultType": "number",
    "fuel": 6,
    "depth": 0,
    "hostCalls": 1,
    "memoryHash": null
  },
  {
    "name": "opt-in paged host function import",
    "source": "0061736d01000000010e0260047f7f7f7f017f60017f017f0218010f6368726f6e6f6c6f675f706167657304726561640000030201010707010372756e00010a0e010c00410120004103410410000b",
    "options": {
      "allowPagesImports": true
    },
    "args": [
      8
    ],
    "meteredHash": "7c237f9fd3685169690f76e310680f422790fe598137a3aee4e1f67144011b82",
    "maxMemoryBytes": 0,
    "result": "16",
    "resultType": "number",
    "fuel": 6,
    "depth": 0,
    "hostCalls": 1,
    "memoryHash": null
  }
]

const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))

function instantiate(vector: Vector, budget: number): {
  readonly fuel: WebAssembly.Global
  readonly depth: WebAssembly.Global
  readonly run: () => number | bigint
  readonly observe: () => { readonly hostCalls: number; readonly memoryHash: string | null }
} {
  const output = instrumentWasmModule(hexToBytes(vector.source), vector.options)
  expect(hash(output.bytes)).toBe(vector.meteredHash)
  expect(output.maxMemoryBytes).toBe(vector.maxMemoryBytes)
  const module = new WebAssembly.Module(output.bytes)
  const imports: Record<string, Record<string, (...args: number[]) => number>> = {}
  let hostCalls = 0
  for (const item of WebAssembly.Module.imports(module)) {
    expect(item.kind).toBe('function')
    imports[item.module] ??= {}
    imports[item.module]![item.name] = (...args) => {
      hostCalls++
      return args.reduce((sum, value) => sum + value, 0)
    }
  }
  const instance = new WebAssembly.Instance(module, imports)
  const fuel = instance.exports[WASM_FUEL_GLOBAL_EXPORT]
  const depth = instance.exports[WASM_DEPTH_GLOBAL_EXPORT]
  if (!(fuel instanceof WebAssembly.Global) || !(depth instanceof WebAssembly.Global)) {
    throw new Error('Missing canonical meters')
  }
  fuel.value = BigInt(budget)
  depth.value = 0
  const run = instance.exports.run as (...args: number[]) => number | bigint
  return {
    fuel, depth, run: () => run(...vector.args),
    observe: () => ({
      hostCalls,
      memoryHash: instance.exports.memory instanceof WebAssembly.Memory
        ? hash(new Uint8Array(instance.exports.memory.buffer)) : null,
    }),
  }
}

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBeTruthy()
    return module.emitBinary()
  } finally { module.dispose() }
}

describe('published Wasm metering compatibility', () => {
  it('assembles code spanning multiple pages with a large function and an untouched data tail', () => {
    const source = wasm('(module (memory (export "memory") 1 1) ' +
      '(func (nop)) '.repeat(1500) +
      '(func (export "run") (result i32) ' + '(nop) '.repeat(70000) +
      '(i32.load8_u (i32.const 65535))) (data (i32.const 65535) "x"))')
    const metered = instrumentWasmModule(source)
    expect(metered.bytes.length).toBeGreaterThan(2 * 65536)
    const { exports } = new WebAssembly.Instance(new WebAssembly.Module(metered.bytes))
    const fuel = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
    fuel.value = 70003n
    expect((exports.run as () => number)()).toBe(120)
    expect(fuel.value).toBe(0n)
    expect((exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global).value).toBe(0)
  })

  it.each(vectors)('preserves canonical bytes, fuel and behavior: $name', vector => {
    const instance = instantiate(vector, 100_000)
    const result = instance.run()
    expect(String(result)).toBe(vector.result)
    expect(typeof result).toBe(vector.resultType)
    expect(100_000n - BigInt(instance.fuel.value)).toBe(BigInt(vector.fuel))
    expect(instance.depth.value).toBe(vector.depth)
    expect(instance.observe()).toEqual({ hostCalls: vector.hostCalls, memoryHash: vector.memoryHash })

    const exhausted = instantiate(vector, vector.fuel - 1)
    expect(exhausted.run).toThrow(WebAssembly.RuntimeError)
    expect(BigInt(exhausted.fuel.value)).toBeLessThan(0n)
  })

  it.each([
    ['native function', '(module (import "linux" "syscall" (func (param i32 i32 i32 i32 i32 i32 i32) (result i32))))'],
    ['imported memory', '(module (import "env" "memory" (memory 1 2)))'],
    ['shared memory and atomics', '(module (memory 1 2 shared) (func (export "run") (result i32) (i32.atomic.load (i32.const 0))))'],
    ['start function', '(module (func $init) (start $init))'],
    ['imported fuel ledger', '(module (import "chronolog" "fuel" (global (mut i64))))'],
    ['reserved fuel export', '(module (global (export "__chronolog_fuel") (mut i64) (i64.const 0)))'],
    ['SIMD state', '(module (func (export "run") (result v128) (v128.const i32x4 0 0 0 0)))'],
  ])('keeps production admission closed to %s', (_name, wat) => {
    const bytes = wasm(wat)
    for (const options of [{}, { allowWasiImports: true }, { allowPagesImports: true },
      { allowWasiImports: true, allowPagesImports: true, memoryMaxBytes: 131072 }]) {
      expect(() => instrumentWasmModule(bytes, options)).toThrow(WasmModuleRejectedError)
    }
  })
})

