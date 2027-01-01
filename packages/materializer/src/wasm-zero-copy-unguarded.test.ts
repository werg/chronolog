import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { assemble } from './wasm-deep-calls-test-programs.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import {
  clearWarmContinuationInstances,
  hydrateWarmContinuation,
  isUnguardedWorthMaking,
  markWarmContinuationResident,
  programCommitment,
  runContinuationParts,
  setSnapshotMemoryCapBytes,
  setWasmContinuationCompiledListener,
  WASM_CONTINUATION_RESIDENT_PAGE,
} from './wasm-continuation-prototype.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

const PAGE = 65_536

const LOOP_SOURCE = `(module
  (memory (export "memory") 2 4)
  (data (i32.const 0) "\\2a\\00\\00\\00")
  (func (export "_start")
    (local $i i32) (local $acc i32)
    (local.set $acc (i32.load (i32.const 0)))
    (loop $l
      (local.set $acc (i32.add (local.get $acc) (i32.load (i32.mul (i32.and (local.get $i) (i32.const 31)) (i32.const 4096)))))
      (i32.store (i32.const 4) (local.get $acc))
      (i32.store (i32.const 65536) (local.get $i))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 400))))))`
const LOOP_PROGRAM = assemble(LOOP_SOURCE)

/** Waits until the form without page checks is there, `most` ms: it is made beside the steps, and a crowded machine takes its time. */
const withoutPageChecks = (): (most: number) => Promise<void> => {
  const made = new Promise<void>(resolve => {
    setWasmContinuationCompiledListener(moduleHash => { if (moduleHash.endsWith(':unguarded')) resolve() })
  })
  return most => Promise.race([made, new Promise<void>(resolve => { setTimeout(resolve, most) })])
}

describe('a resident program goes over to the form without page checks', () => {
  afterEach(() => {
    setWasmContinuationCompiledListener(null)
    setSnapshotMemoryCapBytes(undefined)
    clearWarmContinuationInstances()
    clearPureWasiProcV3Memo()
    resetPerfCounters()
  })

  it('promotes zero-copy to unguarded in a public domain, matching cold checked execution bit-for-bit', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 4 * PAGE, allowWasi: true, polls: 'io+fuel', residency: true })
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      maxMemoryBytes: 4 * PAGE,
      maxFuel: 1_000_000,
      program: await putWasmContinuationProgram(cas, program, 'public'),
    }

    const made = withoutPageChecks()
    // Run 1: warm device on a PUBLIC partition.
    resetPerfCounters()
    const warmSteps: Record<string, unknown>[] = []
    const warmWorkingSets: unknown[] = []
    let ckpt: string | undefined
    for (let step = 0; step < 6; step++) {
      if (step > 0) await made(1000)
      const res = await executeWasiProcV3({
        cas, descriptor, partition: 'public', context: {},
        inputs: { quantum: ckpt === undefined ? { entry: '_start', quantumFuel: 2500, save: true } : { entry: '_start', checkpointRoot: ckpt, quantumFuel: 2500, save: true } },
      })
      const out = res.output as Record<string, unknown>
      warmSteps.push(out)
      warmWorkingSets.push(res.workingSet)
      if (out.status !== 'suspended') break
      ckpt = out.checkpointRoot as string
    }
    const counts = perfCounters()
    // Cold start emitted workingSet advice for other devices
    expect(warmWorkingSets[0]).toBeDefined()
    // Public domain promoted zero-copy to unguarded!
    expect((counts['wasm-continuation.zero-copy-promote'] ?? 0) + (counts['wasm-continuation.mid-step-promote'] ?? 0)).toBeGreaterThan(0)
    // Later unguarded step stopped emitting hotPages advice
    expect(warmWorkingSets.at(-1)).toBeUndefined()

    // Run 2: completely cold device (never warm, checked throughout) on the exact same store.
    clearWarmContinuationInstances()
    clearPureWasiProcV3Memo()
    const coldCas = new ContentAddressedStore({ store })
    const coldSteps: Record<string, unknown>[] = []
    let coldCkpt: string | undefined
    for (let step = 0; step < warmSteps.length; step++) {
      clearWarmContinuationInstances()
      clearPureWasiProcV3Memo()
      const res = await executeWasiProcV3({
        cas: coldCas, descriptor, partition: 'public', context: {},
        inputs: { quantum: coldCkpt === undefined ? { entry: '_start', quantumFuel: 2500, save: true } : { entry: '_start', checkpointRoot: coldCkpt, quantumFuel: 2500, save: true } },
      })
      const out = res.output as Record<string, unknown>
      coldSteps.push(out)
      if (out.status !== 'suspended') break
      coldCkpt = out.checkpointRoot as string
    }
    expect(warmSteps).toEqual(coldSteps)
  })

  it('shares the exact same WebAssembly.Memory object on zero-copy promotion (zero bytes copied)', async () => {
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 3 * PAGE, allowWasi: false, polls: 'io+fuel', residency: true })
    const seenMemories: WebAssembly.Memory[] = []
    // A program no other test here has, so its first step runs in the checked form: the other one is made meanwhile
    const s1 = await runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 2500,
      borrowMemory: true, preferUnguardedWarm: true,
      onMemory: mem => { seenMemories.push(mem) },
    })
    expect(s1.status).toBe('suspended')
    if (s1.status !== 'suspended') return
    const savedImage = s1.memory.slice()
    const lazyRow = s1.row.slice()
    lazyRow[9] = new Uint8Array(0)
    s1.parkWarmInstance?.('ckpt-1', savedImage)
    // Wait for background compileUnguarded to finish
    await new Promise(r => setTimeout(r, 1000))

    resetPerfCounters()
    const s2 = await runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 2500,
      borrowMemory: true, preferUnguardedWarm: true, warmCheckpointKey: 'ckpt-1',
      lazyMemory: {
        byteLength: savedImage.byteLength,
        read: (page, out) => { out.set(savedImage.subarray(page * WASM_CONTINUATION_RESIDENT_PAGE, (page + 1) * WASM_CONTINUATION_RESIDENT_PAGE)); return true },
      },
      onMemory: mem => { seenMemories.push(mem) },
    }, lazyRow)
    expect(s2.status).toBe('suspended')
    expect(perfCounters()['wasm-continuation.zero-copy-promote']).toBe(1)
    // The same memory: nothing is copied
    expect(seenMemories[1]).toBe(seenMemories[0])
  })

  it('what fills a kept instance in the background leaves the pages that were put there meanwhile', async () => {
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 4 * PAGE, allowWasi: false, polls: 'io+fuel', residency: true })
    let memory: WebAssembly.Memory | undefined
    const step = (over: Partial<Parameters<typeof runContinuationParts>[1]>, row?: Parameters<typeof runContinuationParts>[2]) =>
      runContinuationParts(program, { entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 40, borrowMemory: true, onMemory: m => { memory = m }, ...over }, row)
    const begun = await step({})
    if (begun.status !== 'suspended') return expect.unreachable()
    const image = begun.memory.slice(), row = begun.row.slice()
    row[9] = new Uint8Array(0)
    clearWarmContinuationInstances()
    const lazyMemory = { byteLength: image.byteLength, read: (page: number, out: Uint8Array): boolean => { out.set(image.subarray(page * 4096, (page + 1) * 4096)); return true } }
    // A few rounds of the loop: nothing has touched page 30
    const next = await step({ lazyMemory }, row)
    if (next.status !== 'suspended') return expect.unreachable()
    next.parkWarmInstance!('kept')
    const at = 30 * WASM_CONTINUATION_RESIDENT_PAGE
    const fetch = (pages: readonly number[]): Promise<void> => {
      expect(pages).toContain(30)
      new Uint8Array(memory!.buffer)[at] = 7
      markWarmContinuationResident(programCommitment(program), 'kept', [30])
      return Promise.resolve()
    }
    expect(await hydrateWarmContinuation(program, 'kept', { ...lazyMemory, fetch })).toBe(true)
    expect(new Uint8Array(memory!.buffer)[at]).toBe(7)
  })

  it('ends a step where the checked form alone does, also at the place where it would go over', async () => {
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 4 * PAGE, allowWasi: false, polls: 'io+fuel', residency: true })
    const step = (over: Partial<Parameters<typeof runContinuationParts>[1]>, row?: Parameters<typeof runContinuationParts>[2]) =>
      runContinuationParts(program, { entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1500, borrowMemory: true, ...over }, row)
    const begun = await step({ preferUnguardedWarm: true })
    if (begun.status !== 'suspended') return expect.unreachable()
    const image = begun.memory.slice(), row = begun.row.slice()
    row[9] = new Uint8Array(0)
    await new Promise(r => setTimeout(r, 1000))
    const lazyMemory = { byteLength: image.byteLength, read: (page: number, out: Uint8Array): boolean => { out.set(image.subarray(page * 4096, (page + 1) * 4096)); return true } }
    resetPerfCounters()
    let promoted = 0
    // A round of the loop is less than 30 fuel, and all pages are there after 32 of them
    for (let quantumFuel = 20; quantumFuel < 1500; quantumFuel += 20) {
      const used: number[] = []
      for (const preferUnguardedWarm of [false, true]) {
        clearWarmContinuationInstances()
        const ended = await step({ quantumFuel, preferUnguardedWarm, lazyMemory }, row)
        expect(ended.status).toBe('suspended')
        used.push(ended.quantumFuelUsed)
      }
      expect([quantumFuel, used[1]]).toEqual([quantumFuel, used[0]])
      promoted = perfCounters()['wasm-continuation.mid-step-promote'] ?? 0
    }
    expect(promoted).toBeGreaterThan(0)
  })

  for (const polls of ['io', 'io+fuel'] as const) it(`goes on past the place where it goes over, as the checked form does, when a wait before it had nothing twice (${polls})`, async () => {
    const source = LOOP_SOURCE.replace('(memory', '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))\n  (memory')
      .replace('(local.set $acc (i32.load (i32.const 0)))', '(drop (call $wait (i32.const 0))) (local.set $acc (i32.load (i32.const 0)))')
    const made = withoutPageChecks()
    const program = await compileWasmContinuation(assemble(source), { maxMemoryBytes: 4 * PAGE, allowWasi: true, polls, residency: true })
    // The host would end the step wherever it is asked. The form alone asks no more once the second call of `await_input` came back
    const step = (over: Partial<Parameters<typeof runContinuationParts>[1]>, row?: Parameters<typeof runContinuationParts>[2]) => runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 5_000, borrowMemory: true, shouldYield: () => true,
      extraImports: { chronolog_proc: { await_input: () => 0 } }, ...over,
    }, row)
    const begun = await step({ preferUnguardedWarm: true })
    if (begun.status !== 'suspended') return expect.unreachable()
    const image = begun.memory.slice(), row = begun.row.slice()
    row[9] = new Uint8Array(0)
    await made(20_000)
    const lazyMemory = { byteLength: image.byteLength, read: (page: number, out: Uint8Array): boolean => { out.set(image.subarray(page * 4096, (page + 1) * 4096)); return true } }
    const ended = async (preferUnguardedWarm: boolean) => {
      clearWarmContinuationInstances()
      const { status, quantumFuelUsed } = await step({ preferUnguardedWarm, lazyMemory }, row)
      return { status, quantumFuelUsed }
    }
    const alone = await ended(false)
    await expect.poll(async () => {
      resetPerfCounters()
      expect(await ended(true)).toEqual(alone)
      return perfCounters()['wasm-continuation.mid-step-promote']
    }, { timeout: 20_000 }).toBe(1)
  })

  it('goes on with its host calls in the form it went over to: they ask for no pages there', async () => {
    const text = LOOP_SOURCE.replace('(memory', '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))\n  (memory')
    const program = await compileWasmContinuation(assemble(text.replace(/\)\)$/u, ' (drop (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)))))')), { maxMemoryBytes: 4 * PAGE, allowWasi: true, polls: 'io+fuel', residency: true })
    const written: number[] = []
    const step = (quantumFuel: number, over: Partial<Parameters<typeof runContinuationParts>[1]> = {}, row?: Parameters<typeof runContinuationParts>[2]) => runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel, borrowMemory: true, preferUnguardedWarm: true, loadMissing: () => null,
      extraImports: { wasi_snapshot_preview1: { fd_write: (fd: number) => { written.push(fd); return 0 } } }, ...over,
    }, row)
    const begun = await step(1500)
    if (begun.status !== 'suspended') return expect.unreachable()
    const image = begun.memory.slice(), row = begun.row.slice()
    row[9] = new Uint8Array(0)
    const lazyMemory = { byteLength: image.byteLength, read: (page: number, out: Uint8Array): boolean => { out.set(image.subarray(page * 4096, (page + 1) * 4096)); return true } }
    await expect.poll(async () => {
      clearWarmContinuationInstances()
      resetPerfCounters()
      written.length = 0
      expect((await step(500_000, { lazyMemory }, row)).status).toBe('returned')
      expect(written).toEqual([1])
      return perfCounters()['wasm-continuation.mid-step-promote']
    }, { timeout: 20_000 }).toBe(1)
  })

  it('promotes mid-step on the exact same WebAssembly.Memory when all pages become resident during a long step', async () => {
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 4 * PAGE, allowWasi: false, polls: 'io+fuel', residency: true })
    // Prime unguarded compilation first
    const warmStart = await runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1500,
      borrowMemory: true, preferUnguardedWarm: true,
    })
    expect(warmStart.status).toBe('suspended')
    if (warmStart.status !== 'suspended') return
    const savedImage = warmStart.memory.slice()
    const lazyRow = warmStart.row.slice()
    lazyRow[9] = new Uint8Array(0)
    await new Promise(r => setTimeout(r, 1000))

    // Cold lazy resume (no warm hit!) touches all 32 pages of the 2-page (128 KiB) image during the step.
    // Once the last page is filled, it promotes mid-step without restarting and produces the exact same result!
    clearWarmContinuationInstances()
    resetPerfCounters()
    const midStepMemories: WebAssembly.Memory[] = []
    const midRes = await runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 500_000,
      borrowMemory: true, preferUnguardedWarm: true,
      onMemory: mem => { midStepMemories.push(mem) },
      lazyMemory: {
        byteLength: savedImage.byteLength,
        read: (page, out) => { out.set(savedImage.subarray(page * WASM_CONTINUATION_RESIDENT_PAGE, (page + 1) * WASM_CONTINUATION_RESIDENT_PAGE)); return true },
      },
    }, lazyRow)
    expect(midRes.status).toBe('returned')
    expect(perfCounters()['wasm-continuation.mid-step-promote']).toBe(1)
    expect(midStepMemories.length).toBe(2)
    expect(midStepMemories[1]).toBe(midStepMemories[0])

    // Compare against checked-only execution (preferUnguardedWarm: false)
    const checkedRes = await runContinuationParts(program, {
      entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 500_000,
      preferUnguardedWarm: false,
      lazyMemory: {
        byteLength: savedImage.byteLength,
        read: (page, out) => { out.set(savedImage.subarray(page * WASM_CONTINUATION_RESIDENT_PAGE, (page + 1) * WASM_CONTINUATION_RESIDENT_PAGE)); return true },
      },
    }, lazyRow)
    expect(checkedRes.status).toBe('returned')
    expect(midRes.fuelUsed).toBe(checkedRes.fuelUsed)
    expect(midRes.memory).toEqual(checkedRes.memory)
  })

  it('finds changed pages by their marks where no second copy of the memory is kept', async () => {
    setSnapshotMemoryCapBytes(PAGE) // 64 KiB cap; LOOP_PROGRAM has 128 KiB (2 pages) memory
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const program = await compileWasmContinuation(LOOP_PROGRAM, { maxMemoryBytes: 4 * PAGE, allowWasi: true, polls: 'io+fuel', residency: true })
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      maxMemoryBytes: 4 * PAGE,
      maxFuel: 1_000_000,
      program: await putWasmContinuationProgram(cas, program, 'public'),
    }

    const made = withoutPageChecks()
    const hashSteps: Record<string, unknown>[] = []
    let ckpt: string | undefined
    for (let step = 0; step < 5; step++) {
      if (step > 0) await made(1000)
      const res = await executeWasiProcV3({
        cas, descriptor, partition: 'public', context: {},
        inputs: { quantum: ckpt === undefined ? { entry: '_start', quantumFuel: 2500, save: true } : { entry: '_start', checkpointRoot: ckpt, quantumFuel: 2500, save: true } },
      })
      const out = res.output as Record<string, unknown>
      hashSteps.push(out)
      if (out.status !== 'suspended') break
      ckpt = out.checkpointRoot as string
    }

    // Compare against full-snapshot execution
    setSnapshotMemoryCapBytes(undefined)
    clearWarmContinuationInstances()
    clearPureWasiProcV3Memo()
    const fullSteps: Record<string, unknown>[] = []
    let fullCkpt: string | undefined
    for (let step = 0; step < hashSteps.length; step++) {
      const res = await executeWasiProcV3({
        cas: new ContentAddressedStore({ store }), descriptor, partition: 'public', context: {},
        inputs: { quantum: fullCkpt === undefined ? { entry: '_start', quantumFuel: 2500, save: true } : { entry: '_start', checkpointRoot: fullCkpt, quantumFuel: 2500, save: true } },
      })
      const out = res.output as Record<string, unknown>
      fullSteps.push(out)
      if (out.status !== 'suspended') break
      fullCkpt = out.checkpointRoot as string
    }
    expect(hashSteps).toEqual(fullSteps)
  })
})

it('makes the form without page checks of a large program once it has run for as long as that takes', () => {
  const mb = 1024 * 1024
  expect([[100, 0], [250, 0], [250, 19_000], [250, 20_000]].map(([size, ran]) => isUnguardedWorthMaking(size! * mb, ran!))).toEqual([true, false, false, true])
})
