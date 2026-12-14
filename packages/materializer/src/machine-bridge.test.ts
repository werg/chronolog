import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, resetWasmCompileCounters, setSyncWasmCompiles, utf8, WASM_SYNC_COMPILE_LIMIT, wasmCompileCounters } from '@chronolog/canonical'
import { computeCasHash, ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { JET_MANIFEST_FORMAT, JetRegistry, parseJetManifest, ZERO_USAGE } from '@chronolog/kernel'
import { clearMachineEmulatorModules, MACHINE_BUILTIN_ID, MACHINE_CYCLES_PER_FUEL, MACHINE_JET_PROFILE, MACHINE_PAGE_SIZE, type MachineReactorBackend, type MachineReactorJetInput } from './machine-bridge.js'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'
import { BuiltinRuntime } from './builtin-runtime.js'

const missing = (h: string): never => { throw new Error(`missing ${h}`) }
const EMULATOR = new Uint8Array(readFileSync(new URL('../assets/machine/riscv-reactor.wasm', import.meta.url)))

/** A guest that counts in x5 and stores the count to RAM_BASE + 256, forever. */
const COUNTER_PROGRAM = new Uint8Array(new Uint32Array([
  0x00000317, // auipc x6, 0
  0x00128293, // addi  x5, x5, 1
  0x10533023, // sd    x5, 256(x6)
  0xff9ff06f, // jal   x0, -8
]).buffer)

const MODULE = `
import { open } from 'chronolog:machine';
export default {
  reduce(state, tx) {
    const p = tx.payload;
    const m = open({ emulator: p.emulator, snapshot: state?.snapshot ?? null, ramRoot: state?.ramRoot ?? p.ramRoot, ramSize: 1048576 });
    const stops = [];
    for (const n of p.steps) {
      if (p.swallow) { try { stops.push(m.step(n)); } catch (e) { stops.push({ kind: 'caught' }); } }
      else stops.push(m.step(n, p.advance ?? 0));
    }
    const roots = m.checkpoint();
    m.close();
    return { ok: true, state: { ...roots, stops } };
  },
};
`

/** `withEmulator: false`: the emulator is granted and named, but not in the store. */
async function setup(withEmulator = true) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const emulator = withEmulator ? await cas.put(EMULATOR, [], 'public') : computeCasHash(EMULATOR)
  const ram = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
  ram.writeFrom(0, COUNTER_PROGRAM)
  const ramRoot = ram.commit()
  const modRef = `cas:sha256-${await cas.put(utf8(MODULE), [], 'public')}`
  return { cas, ramRoot, modRef, emulator, store }
}

function invocation(env: Awaited<ReturnType<typeof setup>>, state: unknown, steps: number[], extra: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput {
  return {
    imports: { 'app/machine': env.modRef },
    builtins: {},
    machine: { emulators: [env.emulator], maxRamBytes: 1048576 },
    moduleSpecifier: 'app/machine',
    exportName: 'default',
    method: 'reduce',
    logId: 'a'.repeat(64),
    state: state as never,
    payload: { emulator: `cas:sha256-${env.emulator}`, ramRoot: `cas:sha256-${env.ramRoot}`, steps },
    tx: { logId: 'a'.repeat(64), opId: 'b'.repeat(64), author: 'c'.repeat(64), authorTimestampMs: 1, operationId: 'b'.repeat(64) },
    topics: {},
    executionState: null,
    publicOnly: true,
    cas: env.cas,
    casPartition: 'public',
    readOnly: false,
    maxMemoryBytes: 32 * 1024 * 1024,
    maxFuel: 1_000_000,
    reportUsage: true,
    ...extra,
  }
}

type MachineState = { snapshot: string; ramRoot: string; stops: { kind: string; cycles: number }[] }

describe('chronolog:machine', () => {
  it('reproduces the exact checkpoint and meter after a cold RAM fault in the pinned legacy reactor', async () => {
    const env = await setup()
    const image = new MerklePageFile({ dbRoot: env.ramRoot, cas: env.cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
    image.writeFrom(12, new Uint8Array(new Uint32Array([
      0x00010397, // auipc x7, 16
      0xff43b403, // ld x8, -12(x7): touch the second page only after x5 was stored
      0xff1ff06f, // jal x0, -16
    ]).buffer))
    const data = new Uint8Array(MACHINE_PAGE_SIZE)
    data[0] = 42
    image.writeFrom(65536, data)
    env.ramRoot = image.commit()
    await env.cas.looseSettled
    const cold = new ContentAddressedStore({ store: env.store })
    const page = await env.cas.put(data, [], 'public')
    const preload = async (hash: string): Promise<void> => {
      if (hash === page) return
      const node = await cold.get(hash, 'public')
      await Promise.all(node!.links.map(preload))
    }
    await Promise.all([env.ramRoot, env.emulator, env.modRef.slice('cas:sha256-'.length)].map(preload))
    expect(cold.getSync(page, 'public')).toBeNull()
    const sandbox = new QuickJsSandbox()
    try {
      const base = invocation(env, null, [1_000, 2_000])
      const request = { ...base, payload: { ...base.payload as object, advance: 37 } }
      const warm = await sandbox.invoke(request)
      expect(warm.ok).toBe(true)
      const restored = await sandbox.invoke({ ...request, cas: cold })
      expect(cold.getSync(page, 'public')).not.toBeNull()
      expect(restored).toEqual(warm)
    } finally { sandbox.dispose() }
  })

  it('steps a pinned emulator; a checkpoint resumes exactly where an unbroken run would be', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const whole = await sandbox.invoke(invocation(env, null, [3000, 3000]))
    if (!whole.ok) throw new Error(`${whole.code} ${whole.detail ?? ''}`)
    const w = (whole.value as { state: MachineState }).state
    expect(w.stops.map(s => [s.kind, s.cycles])).toEqual([['cycles', 3000], ['cycles', 6000]])

    const first = await sandbox.invoke(invocation(env, null, [3000]))
    if (!first.ok) throw new Error(first.code)
    const f = (first.value as { state: MachineState }).state
    const second = await sandbox.invoke(invocation(env, { snapshot: f.snapshot, ramRoot: f.ramRoot }, [3000]))
    if (!second.ok) throw new Error(second.code)
    const s = (second.value as { state: MachineState }).state
    expect(s.snapshot).toBe(w.snapshot)
    expect(s.ramRoot).toBe(w.ramRoot)
    expect(s.ramRoot).not.toBe(f.ramRoot)

    // The guest's count is in RAM: 6000 cycles of a 3-instruction loop after one auipc
    const ram = new MerklePageFile({ dbRoot: s.ramRoot.slice('cas:sha256-'.length), cas: env.cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
    const count = new DataView(ram.readRange(256, 8).buffer).getBigUint64(0, true)
    expect(count).toBe(2000n) // the k-th store lands on cycle 3k
    expect(whole.usage!.wasmOps).toBe(6000)
  })

  it('charges cycles as fuel; running out is final, even for a reducer that catches it', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const fuel = 400
    const fits = await sandbox.invoke(invocation(env, null, [(fuel - 100) * MACHINE_CYCLES_PER_FUEL], { maxFuel: fuel }))
    expect(fits.ok).toBe(true)
    if (fits.ok) expect(fits.usage!.wasmOps).toBe((fuel - 100) * MACHINE_CYCLES_PER_FUEL)
    for (const steps of [[1_000_000], [7, 50_000, 1_000_000]]) {
      const r = await sandbox.invoke(invocation(env, null, steps, { maxFuel: fuel }))
      expect(r.ok).toBe(false)
      if (!r.ok) expect(r.code).toBe('vm:fuel_exhausted')
    }
    const swallow = invocation(env, null, [1_000_000, 10, 10], { maxFuel: fuel })
    const caught = await sandbox.invoke({ ...swallow, payload: { ...(swallow.payload as Record<string, unknown>), swallow: true } })
    expect(caught.ok).toBe(false)
    if (!caught.ok) expect(caught.code).toBe('vm:fuel_exhausted')
  })

  it('opens only the emulators the invocation was granted, and never through a binding grant', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const noGrant = await sandbox.invoke(invocation(env, null, [10], { machine: undefined, builtins: { 'chronolog:machine': MACHINE_BUILTIN_ID } }))
    expect(noGrant.ok).toBe(false)
    if (!noGrant.ok) expect(`${noGrant.code} ${noGrant.detail ?? ''}`).toContain('BUILTIN_NOT_ENABLED:chronolog:machine')
    const other = await sandbox.invoke(invocation(env, null, [10], { machine: { emulators: ['d'.repeat(64)], maxRamBytes: 1048576 } }))
    expect(other.ok).toBe(false)
    if (!other.ok) expect(`${other.code} ${other.detail ?? ''}`).toContain('MACHINE_EMULATOR_NOT_GRANTED')
  })

  it('boots a fresh machine from a bundle in the store, the same on every replica; never over a restored one', async () => {
    const env = await setup()
    // [fw_len][img_len][initrd_len][args_len][fw][img][initrd][args]: the counter as the kernel
    const args = utf8('console=ttyS0')
    const bundle = new Uint8Array(16 + COUNTER_PROGRAM.byteLength + args.byteLength)
    const dv = new DataView(bundle.buffer)
    dv.setUint32(0, 0, true); dv.setUint32(4, COUNTER_PROGRAM.byteLength, true); dv.setUint32(8, 0, true); dv.setUint32(12, args.byteLength, true)
    bundle.set(COUNTER_PROGRAM, 16)
    bundle.set(args, 16 + COUNTER_PROGRAM.byteLength)
    const file = new MerklePageFile({ dbRoot: null, cas: env.cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
    file.writeFrom(0, bundle)
    const bootRef = `cas:sha256-${file.commit()}`
    const BOOT_MODULE = `
import { open } from 'chronolog:machine';
export default {
  reduce(state, tx) {
    const p = tx.payload;
    const m = open({ emulator: p.emulator, boot: p.boot, ...(p.withRam ? { ramRoot: p.ramRoot } : {}), ramSize: 67108864 });
    const stop = m.step(3000);
    const roots = m.checkpoint();
    m.close();
    return { ok: true, state: { ...roots, stop } };
  },
};
`
    const bootMod = `cas:sha256-${await env.cas.put(utf8(BOOT_MODULE), [], 'public')}`
    const sandbox = new QuickJsSandbox()
    const run = (extra: Record<string, unknown>) => sandbox.invoke(invocation({ ...env, modRef: bootMod }, null, [], {
      payload: { emulator: `cas:sha256-${env.emulator}`, boot: bootRef, ramRoot: `cas:sha256-${env.ramRoot}`, ...extra },
      machine: { emulators: [env.emulator], maxRamBytes: 67108864 },
    }))
    const a = await run({})
    const b = await run({})
    if (!a.ok || !b.ok) throw new Error(JSON.stringify([a, b]).slice(0, 500))
    const sa = (a.value as { state: MachineState & { stop: { kind: string; cycles: number } } }).state
    const sb = (b.value as { state: MachineState }).state
    expect(sa.stop.cycles).toBeGreaterThan(0)
    expect(sa.ramRoot).toBe(sb.ramRoot)
    expect(sa.snapshot).toBe(sb.snapshot)
    const refused = await run({ withRam: true })
    expect(refused.ok).toBe(false)
    if (!refused.ok) expect(`${refused.code} ${refused.detail ?? ''}`).toContain('MACHINE_BOOT_WITH_STATE')

    // Cold boot from a multi-page bundle streams the page file in one pass and matches warm state & usage exactly
    const bigArgs = new Uint8Array(MACHINE_PAGE_SIZE * 5)
    bigArgs.set(args)
    const bigBundle = new Uint8Array(16 + COUNTER_PROGRAM.byteLength + bigArgs.byteLength)
    const bdv = new DataView(bigBundle.buffer)
    bdv.setUint32(0, 0, true); bdv.setUint32(4, COUNTER_PROGRAM.byteLength, true); bdv.setUint32(8, 0, true); bdv.setUint32(12, bigArgs.byteLength, true)
    bigBundle.set(COUNTER_PROGRAM, 16)
    bigBundle.set(bigArgs, 16 + COUNTER_PROGRAM.byteLength)
    const bigFile = new MerklePageFile({ dbRoot: null, cas: env.cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
    bigFile.writeFrom(0, bigBundle)
    const bigBootRef = `cas:sha256-${bigFile.commit()}`
    await env.cas.looseSettled
    const warmBig = await run({ boot: bigBootRef })
    const coldCas = new ContentAddressedStore({ store: env.store })
    coldCas.markPartial()
    const coldBig = await sandbox.invoke(invocation({ ...env, cas: coldCas, modRef: bootMod }, null, [], {
      payload: { emulator: `cas:sha256-${env.emulator}`, boot: bigBootRef, ramRoot: `cas:sha256-${env.ramRoot}` },
      machine: { emulators: [env.emulator], maxRamBytes: 67108864 },
    }))
    expect(coldBig).toEqual(warmBig)
  })

  it('dispatches a registered MachineReactorBackend jet via JetRegistry, frees on close, and bypasses in auditMode', async () => {
    const env = await setup()
    let jetOpens = 0
    let jetCloses = 0
    const divergences: unknown[] = []
    const registry = new JetRegistry({ auditSampleRate: 0.5, onDivergence: d => divergences.push(d) })
    const manifest = parseJetManifest({
      format: JET_MANIFEST_FORMAT,
      jetId: 'test-machine-jet',
      version: '1.0.0',
      targetProgram: `cas:sha256-${env.emulator}`,
      profile: MACHINE_JET_PROFILE,
      abi: 'host-native-v1',
      artifact: `cas:sha256-${env.emulator}`,
      usageParity: 'exact',
      buildAttestation: { builder: 'alice', sourceCommit: 'deadbeef', reproducible: true },
    })
    expect(manifest.targetProgram).toBe(env.emulator)
    expect(typeof registry.shouldAudit('fact-1')).toBe('boolean')

    const wasmMod = new WebAssembly.Module(env.cas.getSync(env.emulator, 'public')!.bytes as Uint8Array<ArrayBuffer>)
    registry.register<MachineReactorJetInput, undefined, MachineReactorBackend>({
      jetId: manifest.jetId,
      version: manifest.version,
      programHash: manifest.targetProgram,
      profileId: manifest.profile,
      invoke({ pages }) {
        jetOpens++
        type MockExports = Record<string, (...args: unknown[]) => unknown> & { memory: WebAssembly.Memory }
        const ref: { x?: MockExports } = {}
        const mem = () => new Uint8Array(ref.x!.memory.buffer)
        const inst = new WebAssembly.Instance(wasmMod, {
          chronolog_pages: {
            open: (s: number) => pages.open(s),
            read: (h: number, off: number, ptr: number, len: number) => pages.read(h, off >>> 0, mem().subarray(ptr, ptr + len)),
            write: (h: number, off: number, ptr: number, len: number) => pages.write(h, off >>> 0, mem().subarray(ptr, ptr + len)),
            commit: (h: number, outPtr: number) => {
              const r = pages.commit(h)
              if (r === null) return -1
              mem().set(utf8(r), outPtr)
              return r.length
            },
            close: (h: number) => pages.close(h),
          },
        })
        const x = inst.exports as unknown as MockExports
        ref.x = x
        const withIn = <T>(b: Uint8Array, fn: (p: number, n: number) => T): T => {
          const p = x.cm_alloc!(b.byteLength) as number
          mem().set(b, p)
          try { return fn(p, b.byteLength) } finally { x.cm_free!(p, b.byteLength) }
        }
        const out = (len: number) => {
          const p = x.cm_out_ptr!() as number
          return mem().slice(p, p + len)
        }
        const backend: MachineReactorBackend = {
          resumable: typeof x.cm_resume === 'function',
          init: (snap, profile, ramSize) => withIn(snap, (p, n) => x.cm_init!(p, n, profile, BigInt(ramSize)) as number),
          boot: bundle => withIn(bundle, (p, n) => x.cm_boot!(p, n) as number),
          step: (maxC, adv) => x.cm_step!(BigInt(maxC), BigInt(adv)) as number,
          ...(typeof x.cm_resume === 'function' ? { resume: (maxC: number) => x.cm_resume!(BigInt(maxC)) as number } : {}),
          stopArg0: () => x.cm_stop_arg0!() as bigint,
          stopArg1: () => x.cm_stop_arg1!() as bigint,
          cycles: () => x.cm_cycles!() as bigint,
          mtime: () => x.cm_mtime!() as bigint,
          read9p: () => out(x.cm_9p_request!() as number),
          complete9p: b => withIn(b, (p, n) => x.cm_9p_complete!(p, n) as number),
          vsockPush: b => withIn(b, (p, n) => x.cm_vsock_push!(p, n) as number),
          vsockDrain: () => out(x.cm_vsock_drain!() as number),
          uartDrain: () => out(x.cm_uart_drain!() as number),
          snapshot: () => out(x.cm_snapshot!() as number),
          commit: () => out(x.cm_commit!() as number),
          close: () => { jetCloses++ },
        }
        return { value: backend, usage: ZERO_USAGE, maxCallDepth: 0 }
      },
    })

    const jetSandbox = new QuickJsSandbox({ jetRegistry: registry })
    const auditSandbox = new QuickJsSandbox({ jetRegistry: registry, auditMode: true })

    // What the call reads is part of what both engines must agree on: the roots it reports
    const jetReads: string[] = []
    const auditReads: string[] = []
    const jetted = await jetSandbox.invoke(invocation(env, null, [1000], { onCasRead: h => { jetReads.push(h) } }))
    const audited = await auditSandbox.invoke(invocation(env, null, [1000], { onCasRead: h => { auditReads.push(h) } }))
    expect(jetted).toEqual(audited)
    expect(jetReads).toEqual(auditReads)
    expect(jetReads).toContain(env.emulator)
    expect(jetOpens).toBe(1)
    expect(jetCloses).toBe(1)

    // Quarantining via recordDivergence stops further jet dispatch and emits structured divergence evidence
    registry.recordDivergence({ jetId: manifest.jetId, programHash: manifest.targetProgram, profileId: manifest.profile }, 'test-mismatch')
    expect(divergences).toHaveLength(1)
    expect(registry.isQuarantined(manifest.jetId)).toBe(true)
    const fallback = await jetSandbox.invoke(invocation(env, null, [1000]))
    expect(fallback).toEqual(audited)
    expect(jetOpens).toBe(1)

    // A store without the emulator: both engines stop at the same missing node, though this thread
    // compiled the emulator for the canonical runs above
    registry.unquarantine(manifest.jetId)
    const bare = await setup(false)
    const outcome = (p: Promise<unknown>) => p.then(value => ({ value }), (error: Error) => ({ error: error.name, message: error.message }))
    const jetMissing = await outcome(jetSandbox.invoke(invocation(bare, null, [1000])))
    const auditMissing = await outcome(auditSandbox.invoke(invocation(bare, null, [1000])))
    expect(jetMissing).toEqual(auditMissing)
    expect(JSON.stringify(jetMissing)).toContain(bare.emulator)
    expect(jetOpens).toBe(1)
  })

  it('every sandbox with a machine provider loads the machine through its own runtime, also after another sandbox ran it', async () => {
    const env = await setup()
    const runtime = () => {
      const loads: string[] = []
      const rt = new BuiltinRuntime({ prefetch: false, providers: [{ builtin: 'chronolog:machine', id: MACHINE_BUILTIN_ID, label: 'Linux machine', load: async () => { loads.push('load'); return { builtinId: MACHINE_BUILTIN_ID } } }] })
      return { rt, loads }
    }
    const results: unknown[] = []
    const runtimes = [runtime(), runtime(), runtime()]
    for (const { rt } of runtimes) {
      const sandbox = new QuickJsSandbox({ builtins: rt })
      try { results.push(await sandbox.invoke(invocation(env, null, [100]))) } finally { sandbox.dispose() }
    }
    for (const [i, { rt, loads }] of runtimes.entries()) {
      expect([i, loads, rt.ready('chronolog:machine') !== undefined, rt.usedBy('a'.repeat(64))]).toEqual([i, ['load'], true, ['chronolog:machine']])
    }
    // Same output and fuel (usage is reported) whether phase 1 was built or restored from the shared image
    expect(results[1]).toEqual(results[0])
    expect(results[2]).toEqual(results[0])
    // A runtime that already loaded the machine runs from the warm image, and still records the use on this log
    const loaded = runtime()
    await loaded.rt.load('chronolog:machine', { reason: 'explicit' })
    const sandbox = new QuickJsSandbox({ builtins: loaded.rt })
    try { expect(await sandbox.invoke(invocation(env, null, [100]))).toEqual(results[0]) } finally { sandbox.dispose() }
    expect([loaded.loads, loaded.rt.usedBy('a'.repeat(64))]).toEqual([['load'], ['chronolog:machine']])
  })

  it('a sandbox whose runtime cannot load the machine never runs it from an image another sandbox built', async () => {
    const env = await setup()
    const warm = new QuickJsSandbox()
    const ran = await warm.invoke(invocation(env, null, [100]))
    warm.dispose()
    expect(ran.ok).toBe(true)
    const failing = new BuiltinRuntime({ prefetch: false, providers: [{ builtin: 'chronolog:machine', id: MACHINE_BUILTIN_ID, label: 'Linux machine', load: async () => { throw new Error('MACHINE_UNAVAILABLE_HERE') } }] })
    const refused = new QuickJsSandbox({ builtins: failing })
    try {
      await expect(refused.invoke(invocation(env, null, [100]))).rejects.toThrow('UNSUPPORTED_REDUCER_RUNTIME: chronolog:machine not loaded yet')
      expect(failing.ready('chronolog:machine')).toBeUndefined()
    } finally {
      refused.dispose()
    }
    // The nearest accepted run: a sandbox without a provider takes the machine as built in, from the image
    const plain = new QuickJsSandbox()
    try { expect(await plain.invoke(invocation(env, null, [100]))).toEqual(ran) } finally { plain.dispose() }
  })
})

describe('chronolog:machine: a large emulator compiles asynchronously, never in the call', () => {
  it('a call reaching an emulator this thread never compiled stops to compile it asynchronously, then runs; result and usage match the sync-only path', async () => {
    const env = await setup()
    expect(EMULATOR.byteLength).toBeGreaterThan(WASM_SYNC_COMPILE_LIMIT)
    const run = async () => {
      clearMachineEmulatorModules()
      resetWasmCompileCounters()
      resetPerfCounters()
      const sandbox = new QuickJsSandbox()
      try {
        // A call that ends in an error is recorded as one, so the comparison reports it
        const result = await sandbox.invoke(invocation(env, null, [3000])).catch((error: unknown) => ({ error: String(error) }))
        return { result, counters: { ...wasmCompileCounters }, restarts: perfCounters()['vm.compile-restart'] ?? 0 }
      } finally { sandbox.dispose() }
    }
    const prepared = await run()
    expect(prepared.result).toMatchObject({ ok: true })
    expect(prepared.counters).toMatchObject({ async: 1, sync: 0, syncLarge: 0 })
    expect(prepared.restarts).toBe(1)
    setSyncWasmCompiles(true)
    let syncOnly: Awaited<ReturnType<typeof run>>
    try { syncOnly = await run() } finally { setSyncWasmCompiles(false) }
    expect(syncOnly.counters).toMatchObject({ async: 0, sync: 1, syncLarge: 1 })
    expect(syncOnly.restarts).toBe(0)
    // Tier-1: the same state, output and usage (fuel, cycles) either way
    expect(syncOnly.result).toEqual(prepared.result)
  })
})
