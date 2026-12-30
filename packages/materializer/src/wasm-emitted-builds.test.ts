import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import {
  clearWarmContinuationInstances, emitWasmContinuationModule, runWasmContinuationQuantum,
  WASM_CONTINUATION_COMPILER, type EmittedModuleBuilds, type WasmContinuationProgram,
} from './wasm-continuation-prototype.js'
import {
  emittedBuildKey, isEmittedBuildOf, WASM_EMITTED_BUILD_FORMAT, WASM_EMITTED_MODULE_FORMAT,
  type WasmEmittedVariant, type WasiProgramBuilds,
} from './program-builds.js'
import { clearSideBuilds, createEmittedModuleBuilds, putEmittedWasmBuild, readEmittedWasmBuild } from './wasi-proc-v3-quantum.js'
import { BuildsAhead } from './program-builds.js'
import { assemble } from './wasm-deep-calls-test-programs.js'

/** A small resident-eligible Wasm module that loops, reads/writes memory, and returns a sum. */
function makeLoopModule(salt = 1): Uint8Array {
  return assemble(`(module
    (memory (export "memory") 1 4)
    (func (export "run") (param $n i32) (result i32)
      (local $i i32)
      (local $sum i32)
      (loop $l
        (if (i32.lt_s (local.get $i) (local.get $n))
          (then
            (i32.store (i32.mul (local.get $i) (i32.const 4)) (i32.add (i32.mul (local.get $i) (i32.const 3)) (i32.const ${salt})))
            (local.set $sum (i32.add (local.get $sum) (i32.load (i32.mul (local.get $i) (i32.const 4)))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $l (i32.lt_s (local.get $i) (local.get $n))))))
      (local.get $sum)))`)
}

/** A tiny module that traps on division by zero when given 0. */
function makeTrapModule(): Uint8Array {
  return assemble(`(module
    (memory (export "memory") 1 4)
    (func (export "run") (param i32) (result i32)
      (i32.div_s (i32.const 42) (local.get 0))))`)
}

const UNGUARDED: WasmEmittedVariant = { pages: false, exactTrap: false, importMemory: true }

describe('emitted module builds (Part B)', () => {
  it('keys emitted builds by preparedHash, variant flags, and compiler version', () => {
    const hash = 'a'.repeat(64)
    const keys = new Set([
      emittedBuildKey(hash, { pages: false, exactTrap: false, importMemory: true }),
      emittedBuildKey(hash, { pages: false, exactTrap: false, importMemory: false }),
      emittedBuildKey(hash, { pages: true, exactTrap: false, importMemory: true }),
      emittedBuildKey(hash, { pages: false, exactTrap: true, importMemory: false }),
      emittedBuildKey(hash, { pages: true, exactTrap: true, importMemory: false }),
      emittedBuildKey('b'.repeat(64), { pages: false, exactTrap: false, importMemory: true }),
      emittedBuildKey(hash, { pages: false, exactTrap: false, importMemory: true }, `${WASM_CONTINUATION_COMPILER}-next`),
    ])
    expect(keys.size).toBe(7)
    expect(emittedBuildKey(hash, UNGUARDED)).toMatch(/^[0-9a-f]{64}$/u)
  })

  it('stores, verifies, and reuses an emitted module taken from elsewhere with identical results', async () => {
    clearWarmContinuationInstances()
    const sourceA = makeLoopModule(1)
    const program: WasmContinuationProgram = await compileWasmContinuation(sourceA, {
      maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel',
    })
    // Device 1 emits and stores the unguarded build in CAS
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const emittedBytes = emitWasmContinuationModule(program, UNGUARDED)
    const ref = await putEmittedWasmBuild(cas, program.preparedHash, UNGUARDED, emittedBytes, 'public')

    // A later run of the same device takes its own
    const key = emittedBuildKey(program.preparedHash, UNGUARDED)
    const own = new Map([[key, ref]])
    const calls: string[] = []
    const builds: WasiProgramBuilds = {
      find: k => { calls.push(`find:${k}`); return undefined },
      built: k => { calls.push(`built:${k}`) },
      own: k => own.get(k),
      keep: k => { calls.push(`keep:${k}`) },
    }
    const emittedBuilds = createEmittedModuleBuilds({ cas, partition: 'public', builds })

    resetPerfCounters()
    const step1 = await runWasmContinuationQuantum(program, {
      entry: 'run', args: [200], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1_000,
      borrowMemory: true, preferUnguardedWarm: true, emittedBuilds,
    })
    expect(step1.status).toBe('suspended')
    // Let background compileUnguarded complete from the prebuilt CAS module
    await new Promise(resolve => setTimeout(resolve, 40))
    expect(perfCounters()['wasm-continuation.emitted-build-hit']).toBeGreaterThanOrEqual(1)
    await emittedBuilds.keep!()
    // Neither a pin nor a claim was asked for, and what was taken is not kept again
    expect(calls).toEqual([])

    // Run to completion with the taken emitted module
    let cur = step1
    while (cur.status === 'suspended') {
      cur = await runWasmContinuationQuantum(program, {
        entry: 'run', args: [200], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 100_000,
        borrowMemory: true, preferUnguardedWarm: true, emittedBuilds,
      }, cur.checkpoint)
    }

    // Compare against a fresh local run without any prebuilt emitted module
    const sourceB = makeLoopModule(1)
    const progLocal = await compileWasmContinuation(sourceB, {
      maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel',
    })
    let local = await runWasmContinuationQuantum(progLocal, {
      entry: 'run', args: [200], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1_000,
      borrowMemory: true, preferUnguardedWarm: false,
    })
    while (local.status === 'suspended') {
      local = await runWasmContinuationQuantum(progLocal, {
        entry: 'run', args: [200], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 100_000,
        borrowMemory: true, preferUnguardedWarm: false,
      }, local.checkpoint)
    }
    expect(cur).toEqual(local)
  })

  it('refuses a mismatched or tampered emitted module and emits locally instead', async () => {
    clearWarmContinuationInstances()
    const source = makeLoopModule(7)
    const program = await compileWasmContinuation(source, {
      maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel',
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const validBytes = emitWasmContinuationModule(program, UNGUARDED)

    // 1) Wrong variant stored under manifest
    const wrongVariantRef = await putEmittedWasmBuild(cas, program.preparedHash, { pages: true, exactTrap: false, importMemory: true }, validBytes, 'public')
    expect(await readEmittedWasmBuild(cas, wrongVariantRef, program.preparedHash, UNGUARDED, 'public')).toBeUndefined()

    // 2) Wrong compiler version
    const { hash: blobHash } = await putBlobDag(cas, validBytes, 'public')
    const wrongCompilerManifest = {
      format: WASM_EMITTED_MODULE_FORMAT,
      preparedHash: program.preparedHash,
      compiler: 'chronolog-wasm-compiler/wrong-version',
      pages: false, exactTrap: false, importMemory: true,
      moduleHash: bytesToHex(sha256Sync(validBytes)),
      wasmRef: casRef(blobHash),
    }
    const wrongCompilerRef = casRef(await cas.put(utf8(canonicalJson(wrongCompilerManifest)), [blobHash], 'public'))
    expect(await readEmittedWasmBuild(cas, wrongCompilerRef, program.preparedHash, UNGUARDED, 'public')).toBeUndefined()

    // 3) Tampered Wasm bytes (moduleHash mismatch)
    const tamperedBytes = new Uint8Array(validBytes)
    tamperedBytes[tamperedBytes.length - 1]! ^= 0xff
    const { hash: badBlobHash } = await putBlobDag(cas, tamperedBytes, 'public')
    const badHashManifest = {
      format: WASM_EMITTED_MODULE_FORMAT,
      preparedHash: program.preparedHash,
      compiler: WASM_CONTINUATION_COMPILER,
      pages: false, exactTrap: false, importMemory: true,
      moduleHash: bytesToHex(sha256Sync(validBytes)),
      wasmRef: casRef(badBlobHash),
    }
    const badHashRef = casRef(await cas.put(utf8(canonicalJson(badHashManifest)), [badBlobHash], 'public'))
    expect(await readEmittedWasmBuild(cas, badHashRef, program.preparedHash, UNGUARDED, 'public')).toBeUndefined()
    expect(isEmittedBuildOf(badHashManifest, program.preparedHash, UNGUARDED, tamperedBytes)).toBe(false)

    // 4) When `emittedBuilds.find` returns a bogus module (wrong imports), runtime rejects it, emits locally, and hands it on to be kept
    const madeRecorded: { preparedHash: string; variant: WasmEmittedVariant; bytes: Uint8Array }[] = []
    const badEmittedBuilds: EmittedModuleBuilds = {
      find: async () => new Uint8Array(program.bytes), // guarded module (hasResidency=true) instead of unguarded!
      made: (preparedHash, variant, bytes) => { madeRecorded.push({ preparedHash, variant, bytes }) },
    }
    resetPerfCounters()
    const step = await runWasmContinuationQuantum(program, {
      entry: 'run', args: [50], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 500,
      borrowMemory: true, preferUnguardedWarm: true, emittedBuilds: badEmittedBuilds,
    })
    expect(step.status).toBe('suspended')
    await new Promise(resolve => setTimeout(resolve, 60))
    expect(perfCounters()['wasm-continuation.emitted-build-hit'] ?? 0).toBe(0)
    expect(madeRecorded).toHaveLength(1)
    expect(madeRecorded[0]!.preparedHash).toBe(program.preparedHash)
    expect(madeRecorded[0]!.variant).toEqual(UNGUARDED)
    expect(madeRecorded[0]!.bytes).toEqual(validBytes)
  })

  it('reuses a pre-emitted exact-trap build on trap replay', async () => {
    clearWarmContinuationInstances()
    const source = makeTrapModule()
    const program = await compileWasmContinuation(source, {
      maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel',
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const variant: WasmEmittedVariant = { pages: false, exactTrap: true, importMemory: false }
    const emittedBytes = emitWasmContinuationModule(program, variant)
    const ref = await putEmittedWasmBuild(cas, program.preparedHash, variant, emittedBytes, 'public')
    const key = emittedBuildKey(program.preparedHash, variant)
    const emittedBuilds = createEmittedModuleBuilds({
      cas, partition: 'public',
      builds: { find: () => undefined, built: () => {}, own: k => k === key ? ref : undefined },
    })
    resetPerfCounters()
    await expect(runWasmContinuationQuantum(program, {
      entry: 'run', args: [0], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1_000_000,
      exactTrap: true, expectTrap: true, emittedBuilds,
    })).rejects.toThrow(/trapped|divide|GUEST_TRAP/iu)
    expect(perfCounters()['wasm-continuation.emitted-build-hit']).toBeGreaterThanOrEqual(1)
    expect(WASM_EMITTED_BUILD_FORMAT).toBe('chronolog-build/wasm-emitted/v1')
  })

  it('keeps what was emitted here at the end of a later run of the same program, and never for another one', async () => {
    clearWarmContinuationInstances()
    clearSideBuilds()
    const program = await compileWasmContinuation(makeLoopModule(11), { maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel' })
    const other = await compileWasmContinuation(makeLoopModule(12), { maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const kept = new Map<string, string>()
    const builds: WasiProgramBuilds = { find: () => undefined, built: () => {}, own: k => kept.get(k), keep: (k, r) => { kept.set(k, r) } }
    const bytes = emitWasmContinuationModule(program, UNGUARDED)
    // Emitted after the run that asked for it had ended
    createEmittedModuleBuilds({ cas, partition: 'public', builds }).made!(program.preparedHash, UNGUARDED, bytes)

    const elsewhere = createEmittedModuleBuilds({ cas, partition: 'public', builds })
    elsewhere.saw!(other.preparedHash)
    await elsewhere.keep!()
    expect(kept.size).toBe(0)

    const later = createEmittedModuleBuilds({ cas, partition: 'public', builds })
    later.saw!(program.preparedHash)
    await later.keep!()
    expect([...kept.keys()]).toEqual([emittedBuildKey(program.preparedHash, UNGUARDED)])
    expect(await later.find(program.preparedHash, UNGUARDED)).toEqual(bytes)
  })

  it('are kept and taken by a run whose builds go through those made ahead', async () => {
    const program = await compileWasmContinuation(makeLoopModule(11), { maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const kept = new Map<string, string>()
    const builds = new BuildsAhead().forRun({ find: () => undefined, built: () => {}, own: k => kept.get(k), keep: (k, r) => { kept.set(k, r) } })
    const bytes = emitWasmContinuationModule(program, UNGUARDED)
    const run = createEmittedModuleBuilds({ cas, partition: 'public', builds })
    run.saw!(program.preparedHash)
    run.made!(program.preparedHash, UNGUARDED, bytes)
    await run.keep!()
    expect([...kept.keys()]).toEqual([emittedBuildKey(program.preparedHash, UNGUARDED)])
    expect(await createEmittedModuleBuilds({ cas, partition: 'public', builds }).find(program.preparedHash, UNGUARDED)).toEqual(bytes)
  })

  it('releases BuildsAhead in-step keys when a run fails before calling built()', async () => {
    const ahead = new BuildsAhead()
    const run = ahead.forRun({ find: () => undefined, built: () => {} })
    expect(await run.find('lib-key')).toBeUndefined()
    // Simulate step failure before built(): release() must unblock subsequent background side-builds
    run.release()
    let bgFindResult: string | undefined = 'not-called'
    await new Promise<void>(resolve => {
      ahead.add('bg-1', 1, { find: () => undefined, built: () => {} }, async bgBuilds => {
        bgFindResult = await bgBuilds.find('lib-key')
        resolve()
      })
    })
    expect(bgFindResult).toBeUndefined()
  })

  // A stored program's `prepared` data is taken on its sender's word, as its `bytes` are: what one run is
  // given must not reach a run of another program that has the same `bytes`
  it('gives the form without page checks only to programs prepared as it was made from', async () => {
    clearWarmContinuationInstances()
    const options = { maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel' } as const
    const honest = await compileWasmContinuation(makeLoopModule(21), options), other = await compileWasmContinuation(makeLoopModule(22), options)
    const mixed: WasmContinuationProgram = { ...honest, prepared: other.prepared, preparedHash: other.preparedHash }
    const run = async (program: WasmContinuationProgram) => {
      const step = { entry: 'run', args: [200], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1_000, borrowMemory: true, preferUnguardedWarm: true } as const
      let cur = await runWasmContinuationQuantum(program, step)
      // The other form is made beside the first steps
      await new Promise(resolve => setTimeout(resolve, 60))
      while (cur.status === 'suspended') cur = await runWasmContinuationQuantum(program, { ...step, quantumFuel: 100_000 }, cur.checkpoint)
      return cur
    }
    await run(mixed)
    // The compiled modules stay, as they do between two runs of a worker
    clearWarmContinuationInstances()
    // 3i + 21 for i < 200
    expect(await run(honest)).toMatchObject({ status: 'returned', value: 63_900 })
  })

  // A device keeps what it emitted under `WASM_CONTINUATION_COMPILER`: emit other bytes and it must change
  it('emits the same bytes as the compiler version names', async () => {
    const program = await compileWasmContinuation(makeLoopModule(1), { maxMemoryBytes: 4 * 65_536, residency: true, polls: 'io+fuel' })
    expect([WASM_CONTINUATION_COMPILER, ...[UNGUARDED, { pages: true, exactTrap: false, importMemory: false }, { pages: false, exactTrap: true, importMemory: false }]
      .map(variant => bytesToHex(sha256Sync(emitWasmContinuationModule(program, variant))).slice(0, 16))]).toMatchInlineSnapshot(`
        [
          "chronolog-pausing-compiler/v6",
          "5bc1b30c4a900282",
          "8868f888351eeee3",
          "e42c48b45bec66c1",
        ]
      `)
  })
})
