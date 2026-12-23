import binaryen from 'binaryen'
import * as fc from 'fast-check'
import { expect, it } from 'vitest'
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { compilePinnedNativeWasmContinuation, type PinnedNativeContinuationProgram } from '../../../tools/prototypes/compile-native-wasm-continuation.js'
import { instrumentPinnedNativeWasm, WASM_FUEL_GLOBAL_EXPORT } from '../../materializer/src/wasm-instrumentation.js'

const PAGE = 65_536
const digest = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
function prepare(text: string): PinnedNativeContinuationProgram {
  const module = binaryen.parseText(text)
  let bytes: Uint8Array<ArrayBuffer>
  try { module.setFeatures(binaryen.Features.All); bytes = new Uint8Array(module.emitBinary()) } finally { module.dispose() }
  return compilePinnedNativeWasmContinuation(bytes, {
    expectedSourceHash: digest(bytes), maxMemoryBytes: PAGE, stackMemoryBytes: PAGE, constructorFuelLimit: 100_000,
  })
}
const memory = () => new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true })
const counter = (value: bigint) => new WebAssembly.Global({ value: 'i64', mutable: true }, value)
const depthCounter = () => new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
function instantiate(program: PinnedNativeContinuationProgram, fuel: WebAssembly.Global, depth: WebAssembly.Global,
  extra: WebAssembly.Imports = {}) {
  const instance = new WebAssembly.Instance(new WebAssembly.Module(program.bytes), {
    ...extra, env: { memory: memory() },
    [program.fuelImport.module]: { fuel, depth, poll: () => {} },
  })
  ;(instance.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
  return instance
}

it('retains constructor polls when an explicit typed element reference escapes the small isolation parser', () => {
  // This valid raw encoding uses flags6 and the two-byte (ref null type0), rather than funcref.
  // Running it through Binaryen before this check would canonicalize away the adversarial form.
  const bytes = new Uint8Array(hexToBytes('0061736d01000000010401600000021c0204686f737404706f6c6c000003656e76066d656d6f7279020301010303020000040501700101010606017f0141000b071b0307656e61626c65640300057461626c65010005616761696e0002080101090c01060041000b630001d2010b0a0d020300010b070041001100000b'))
  expect(WebAssembly.validate(bytes)).toBe(true)
  const metered = instrumentPinnedNativeWasm(bytes, {
    expectedSourceHash: digest(bytes), memoryMaxBytes: PAGE,
    poll: { functionIndex: 0, enabledGlobalIndex: 0 },
  })
  expect(metered.unpolledStartFunctionIndex).toBeNull()
  const module = binaryen.readBinary(metered.bytes)
  let prepared: Uint8Array<ArrayBuffer>
  try {
    module.setFeatures(binaryen.Features.All)
    const fuelName = binaryen.getExportInfo(module.getExport(WASM_FUEL_GLOBAL_EXPORT)).value
    module.removeGlobal(fuelName)
    module.addGlobalImport(fuelName, 'control', 'fuel', binaryen.i64, true)
    prepared = new Uint8Array(module.emitBinary())
  } finally { module.dispose() }
  let polls = 0
  const guest = new WebAssembly.Instance(new WebAssembly.Module(prepared), {
    env: { memory: memory() }, control: { fuel: counter(100n) }, host: { poll: () => { polls++ } },
  })
  expect(polls).toBe(0)
  ;(guest.exports.enabled as WebAssembly.Global).value = 1
  ;(guest.exports.again as () => void)()
  expect(polls).toBeGreaterThanOrEqual(2)
})

it('one shared budget bounds arbitrary instance switching and new-instance creation', async () => {
  const program = prepare('(module (import "env" "memory" (memory 1 1 shared)) (func (export "run") (result i32) (i32.const 7)))')
  await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: 0, max: 3 }), { minLength: 4, maxLength: 16 }), async choices => {
    const fuel = counter(7n)
    const instances = [instantiate(program, fuel, depthCounter()), instantiate(program, fuel, depthCounter())]
    for (let index = 0; index < 3; index++) {
      const choice = choices[index]!
      if (choice >= 2) instances.push(instantiate(program, fuel, depthCounter()))
      expect((instances[choice % instances.length]!.exports.run as () => number)()).toBe(7)
      expect(fuel.value).toBe(7n - BigInt(2 * (index + 1)))
    }
    const fresh = instantiate(program, fuel, depthCounter())
    expect(() => (fresh.exports.run as () => number)()).toThrow(WebAssembly.RuntimeError)
    expect(fuel.value).toBe(-1n)
  }), { numRuns: 32, seed: 0x4e415449 })
})

it('a task shares weighted depth across alternating kernel/user reentry instead of resetting at the import', () => {
  const locals = Array.from({ length: 512 }, () => '(local i32)').join(' ')
  const program = prepare(`(module
    (import "env" "memory" (memory 1 1 shared))
    (import "next" "call" (func $next (param i32)))
    (func (export "run") (param $n i32) ${locals}
      (if (local.get $n) (then (call $next (i32.sub (local.get $n) (i32.const 1)))))))`)
  const fuel = counter(1_000_000n), depth = depthCounter()
  const left = instantiate(program, fuel, depth, { next: { call: (n: number) => (right.exports.run as (n: number) => void)(n) } })
  const right = instantiate(program, fuel, depth, { next: { call: (n: number) => (left.exports.run as (n: number) => void)(n) } })
  expect(() => (left.exports.run as (n: number) => void)(20)).not.toThrow()
  expect(depth.value).toBe(0)
  expect(() => (left.exports.run as (n: number) => void)(40)).toThrow(WebAssembly.RuntimeError)
  expect(Number(depth.value)).toBeGreaterThan(1024)
  expect(fuel.value).toBeGreaterThan(0n)
})

interface Saved {
  readonly memory: Uint8Array
  readonly stack: Uint8Array
  readonly globals: readonly number[]
  readonly fuel: bigint
  readonly depth: number
}

it('automatic quanta preserve construction cost, live vectors, guest state and fuel across fresh instances', async () => {
  const program = prepare(`(module
    (import "env" "memory" (memory 1 1 shared))
    (global $counter (mut i32) (i32.const 0))
    (func $constructor (memory.fill (i32.const 16) (i32.const 91) (i32.const 64)))
    (start $constructor)
    (func $inner (param $x i32) (result v128)
      (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
      (i32x4.splat (i32.add (local.get $x) (i32.const 3))))
    (func (export "run") (param $n i32) (result i32) (local $i i32) (local $sum i32) (local $bias v128)
      (local.set $bias (v128.const i32x4 2 4 6 8))
      (loop $again
        (local.set $sum (i32.add (local.get $sum)
          (i32x4.extract_lane 0 (i32x4.add (local.get $bias) (call $inner (local.get $i))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $again (i32.lt_u (local.get $i) (local.get $n))))
      (i32.store (i32.const 0) (global.get $counter))
      (local.get $sum)))`)
  const compiled = new WebAssembly.Module(program.bytes)
  const run = (schedule: readonly number[]) => {
    const fuel = counter(1_000_000n), depth = depthCounter()
    let saved: Saved | undefined
    const checkpoints: string[] = []
    for (let step = 0; step < 256; step++) {
      const guestMemory = memory()
      const current: { guest?: WebAssembly.Instance } = {}
      let yielded = false
      let boundary = -1n
      const poll = () => {
        const guest = current.guest
        if (guest === undefined) throw new Error('Constructor attempted a soft yield before registration')
        if ((guest.exports.asyncify_get_state as () => number)() === 2) {
          ;(guest.exports.asyncify_stop_rewind as () => void)()
          return
        }
        if (BigInt(fuel.value) > boundary) return
        yielded = true
        const stack = guest.exports[program.stackExport] as WebAssembly.Memory
        new Uint8Array(stack.buffer).fill(0)
        const view = new DataView(stack.buffer)
        view.setUint32(0, 8, true); view.setUint32(4, stack.buffer.byteLength, true)
        ;(guest.exports.asyncify_start_unwind as (at: number) => void)(0)
      }
      // Reconstructing an existing checkpoint has bounded, separate preparation cost.
      // A genuinely new instance above is charged to its real initial ledger exactly once.
      if (saved !== undefined) { fuel.value = BigInt(program.constructorFuelLimit); depth.value = 0 }
      const guest = new WebAssembly.Instance(compiled, {
        env: { memory: guestMemory }, [program.fuelImport.module]: { fuel, depth, poll },
      })
      current.guest = guest
      ;(guest.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
      const stackMemory = guest.exports[program.stackExport] as WebAssembly.Memory
      if (saved !== undefined) {
        new Uint8Array(guestMemory.buffer).set(saved.memory)
        new Uint8Array(stackMemory.buffer).set(saved.stack)
        program.globals.forEach((name, index) => { (guest.exports[name] as WebAssembly.Global).value = saved!.globals[index]! })
        fuel.value = saved.fuel; depth.value = saved.depth
        ;(guest.exports.asyncify_start_rewind as (at: number) => void)(0)
      }
      boundary = BigInt(fuel.value) - BigInt(schedule[step % schedule.length]!)
      const value = (guest.exports.run as (n: number) => number)(9)
      if (!yielded) return {
        value, fuel: BigInt(fuel.value), depth: Number(depth.value),
        memory: digest(new Uint8Array(guestMemory.buffer)),
        originalGlobals: program.mutable.map(item => (guest.exports[item.exported] as WebAssembly.Global).value as number),
        checkpoints,
      }
      ;(guest.exports.asyncify_stop_unwind as () => void)()
      saved = {
        memory: new Uint8Array(guestMemory.buffer).slice(), stack: new Uint8Array(stackMemory.buffer).slice(),
        globals: program.globals.map(name => (guest.exports[name] as WebAssembly.Global).value as number),
        fuel: BigInt(fuel.value), depth: Number(depth.value),
      }
      checkpoints.push(JSON.stringify([digest(saved.memory), digest(saved.stack), saved.globals, String(saved.fuel), saved.depth]))
    }
    throw new Error('Native fixture did not finish its finite prefix')
  }
  const reference = run([1_000_000])
  expect(reference.value).toBe(81)
  expect(reference.depth).toBe(0)
  await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: 1, max: 23 }), { minLength: 1, maxLength: 4 }), async schedule => {
    const actual = run(schedule)
    expect(actual.checkpoints.length).toBeGreaterThan(1)
    expect(actual).toEqual(run(schedule))
    expect({ ...actual, checkpoints: [] }).toEqual(reference)
  }), { numRuns: 8, seed: 0x4e415456 })
})
