import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { MACHINE_BUILTIN_ID, MACHINE_CYCLES_PER_FUEL } from './machine-bridge.js'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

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

async function setup() {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const emulator = await cas.put(EMULATOR, [], 'public')
  const ram = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 65536, onMissingCas: missing })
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
    const image = new MerklePageFile({ dbRoot: env.ramRoot, cas: env.cas, partition: 'public', pageSize: 65536, onMissingCas: missing })
    image.writeFrom(12, new Uint8Array(new Uint32Array([
      0x00010397, // auipc x7, 16
      0xff43b403, // ld x8, -12(x7): touch the second page only after x5 was stored
      0xff1ff06f, // jal x0, -16
    ]).buffer))
    const data = new Uint8Array(65536)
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
    const ram = new MerklePageFile({ dbRoot: s.ramRoot.slice('cas:sha256-'.length), cas: env.cas, partition: 'public', pageSize: 65536, onMissingCas: missing })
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
})
