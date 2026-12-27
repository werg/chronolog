import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { decodeUtf8, perfCounters, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, isCompressedCasBody, MemoryBytesStore, parseCasRef, putTreeDag } from '@chronolog/records'
import { type FromWorker, WorkerReducerHost } from './reducer-host.js'
import { inProcessReducerEndpoint } from './reducer-worker.js'
import './reducer-host-local.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { REPLAY_MAX_STEPS, readReplayCheckpoint, replayBase, type ReplayCheckpoint } from './wasm-replay-checkpoint.js'

// Small steps are noted and not saved (`wasm-replay-checkpoint.ts`): every device gives the same checkpoints and ends alike.

const PAGE = 4096
/**
 * Of each byte typed: `g` grows the memory and writes there, `u` undoes the last count, `h` works for a while, `o` looks
 * for a file on the drive, a digit or capital counts on a page of its own and looks at no other, any other counts likewise.
 * After all but a digit or capital it prints the sum over all pages.
 */
const WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 16 32)
  (data (i32.const 200) "mnt/file")
  (func $bump (param $at i32) (param $by i32) (i32.store (local.get $at) (i32.add (i32.load (local.get $at)) (local.get $by))))
  (func (export "_start") (local $c i32) (local $i i32) (local $sum i32) (local $last i32)
    (loop $again
      (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (if (i32.eqz (i32.load (i32.const 8))) (then (return)))
      (local.set $c (i32.load8_u (i32.const 100)))
      (block $done
        (if (i32.eq (local.get $c) (i32.const 103)) (then (i32.store (i32.mul (memory.grow (i32.const 1)) (i32.const 65536)) (i32.const 1000)) (br $done)))
        (if (i32.eq (local.get $c) (i32.const 117)) (then (call $bump (local.get $last) (i32.const -1)) (br $done)))
        (if (i32.eq (local.get $c) (i32.const 104)) (then (local.set $i (i32.const 52000000)) (loop $l (br_if $l (local.tee $i (i32.sub (local.get $i) (i32.const 1))))) (br $done)))
        (if (i32.eq (local.get $c) (i32.const 111)) (then (drop (call $open (i32.const 3) (i32.const 0) (i32.const 200) (i32.const 8) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 12))) (br $done)))
        (local.set $last (i32.mul (local.get $c) (i32.const ${PAGE})))
        (call $bump (local.get $last) (i32.const 1))
        (br_if $again (i32.lt_u (local.get $c) (i32.const 91))))
      (local.set $sum (i32.const 0)) (local.set $i (i32.const ${40 * PAGE}))
      (loop $l (local.set $sum (i32.add (local.get $sum) (i32.load (local.get $i))))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const ${PAGE}))) (i32.mul (memory.size) (i32.const 65536)))))
      (i32.store (i32.const 100) (i32.const 0x0a303030))
      (i32.store8 (i32.const 102) (i32.add (i32.const 48) (i32.rem_u (local.get $sum) (i32.const 10))))
      (i32.store8 (i32.const 101) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $sum) (i32.const 10)) (i32.const 10))))
      (i32.store8 (i32.const 100) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $sum) (i32.const 1000)) (i32.const 10))))
      (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 4))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br $again))))`

afterEach(() => { clearWarmContinuationInstances() })

type Output = Record<string, JsonValue>
async function setup(partition: 'public' | 'private' = 'public') {
  const module = binaryen.parseText(WAT)
  const store = new MemoryBytesStore(), fresh = () => new ContentAddressedStore({ store }), cas = fresh()
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(module.emitBinary(), { allowWasi: true, maxMemoryBytes: 2 << 20, polls: 'io+fuel', residency: true }), partition)
  module.dispose()
  const context = { drive: { treeRoot: (await putTreeDag(cas, { other: utf8('x') }, partition)).ref } }
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 2 << 20, maxFuel: 2 ** 40 } as const
  let clock = 0
  const step = async (on: ContentAddressedStore, quantum: Output, memory?: 'eager', now = ++clock) => (await executeWasiProcV3({
    cas: on, descriptor, partition, context, ...(memory === undefined ? {} : { memory }),
    inputs: { timeMs: now, intentId: String(now).padStart(64, '0'), quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 1_000_000_000, ...quantum } },
  })).output as Output
  /** Types one text after another, on a device that `device` gives for each step. */
  const type = async (texts: readonly string[], device: (i: number) => { cas: ContentAddressedStore; memory?: 'eager' }, more: Output = {}) => {
    clock = 0
    const outputs = [await step(device(0).cas, {})]
    for (const [i, data] of texts.entries()) {
      const { cas: on, memory } = device(i + 1)
      outputs.push(await step(on, { checkpointRoot: outputs.at(-1)!.checkpointRoot!, deliveries: [{ kind: 'stdin', data }], ...more }, memory))
      expect(outputs.at(-1)).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
    }
    return outputs
  }
  const noteOf = async (ref: JsonValue | undefined): Promise<ReplayCheckpoint | null | undefined> => readReplayCheckpoint((await cas.get(parseCasRef(ref as string), partition))!)
  return { cas, store, fresh, step, type, noteOf, partition, descriptor, context }
}
const cold = (s: { fresh: () => ContentAddressedStore }) => () => { clearWarmContinuationInstances(); return { cas: s.fresh() } }
const noted = (outputs: readonly Output[]): boolean[] => outputs.map(o => o.memoryRoot === undefined)

describe.each(['public', 'private'] as const)('steps of a %s process that save no memory', partition => {
  const texts = ['a', 'b', 'g', 'bbb', 'u', 'a', 'o', 'c', 'u', 'g', 'd', 'h', 'd', 'h', 'e', 'a', 'uu', 'f']

  it('end alike on a device that keeps the program, on ones that start from the store, and on one that loads all of it', async () => {
    const s = await setup(partition)
    const warm = await s.type(texts, () => ({ cas: s.cas }))
    // The first step has nothing to go on from; the one that looked at the drive is saved, and those that worked for long
    expect(noted(warm).map(n => n ? '-' : 'S').join('')).toBe('S------S------S----')
    expect(warm.at(-1)!.stdout).toMatch(/\d{3}\n$/u)
    expect(await s.type(texts, cold(s))).toEqual(warm)
    expect(await s.type(texts, i => i % 3 === 0 ? cold(s)() : { cas: s.cas })).toEqual(warm)
    expect(await s.type(texts, i => ({ cas: s.fresh(), ...(i % 2 === 0 ? { memory: 'eager' as const } : {}) }))).toEqual(warm)
    // A process that saves at every step computes the same
    const each = await s.type(texts, () => ({ cas: s.cas }), { save: true })
    expect(noted(each)).not.toContain(true)
    const seen = ({ stdout, stdoutDelta, cumulativeFuelUsed, stepIndex, openFds }: Output) => ({ stdout, stdoutDelta, cumulativeFuelUsed, stepIndex, openFds })
    expect(each.map(seen)).toEqual(warm.map(seen))
    // And its memory at the end is that of one that saves now for the first time
    const last = (outputs: readonly Output[], on = s.cas) => s.step(on, { checkpointRoot: outputs.at(-1)!.checkpointRoot!, save: true, deliveries: [{ kind: 'stdin', data: 'a' }] }, undefined, 99)
    expect((await last(warm)).memoryRoot).toBe((await last(each)).memoryRoot)
  })

  it('save what earlier steps changed, also on a device whose last step did not look at it', async () => {
    const s = await setup(partition), apart = ['1', 'A', 'Q', 'A']
    const warm = await s.type(apart, () => ({ cas: s.cas }))
    expect(noted(warm)).toEqual([false, true, true, true, true])
    const last = async (outputs: readonly Output[], on: ContentAddressedStore, memory?: 'eager') =>
      (await s.step(on, { checkpointRoot: outputs.at(-1)!.checkpointRoot!, save: true, deliveries: [{ kind: 'stdin', data: '1' }] }, memory, 99))
    const kept = await last(warm, s.cas)
    expect(kept.memoryRoot).toMatch(/^cas:/u)
    expect(await last(warm, cold(s)().cas)).toEqual(kept)
    expect(await last(warm, cold(s)().cas, 'eager')).toEqual(kept)
    // One that made the steps again earlier and has let go of the program since: it loads only what this step touches
    const { cas: again } = cold(s)()
    expect(await last(warm, again)).toEqual(kept)
    clearWarmContinuationInstances()
    expect(await last(warm, again)).toEqual(kept)
    // Cold for some noted steps, then kept for the others
    const mixed = await s.type(apart, i => i === 3 ? cold(s)() : { cas: s.cas })
    expect(await last(mixed, s.cas)).toEqual(kept)
    expect((await last(await s.type(apart, () => ({ cas: s.cas }), { save: true }), s.cas)).memoryRoot).toBe(kept.memoryRoot)
    // Every count is there, and one more
    const sum = await s.step(cold(s)().cas, { checkpointRoot: kept.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'a' }] }, undefined, 100)
    expect(sum.stdout).toBe('006\n')
  })

  it('go on as two programs from one checkpoint', async () => {
    const s = await setup(partition), outputs = await s.type(['a', 'b'], () => ({ cas: s.cas }))
    const from = (data: string) => s.step(s.cas, { checkpointRoot: outputs.at(-1)!.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] }, undefined, 50)
    const one = await from('c'), again = await from('c'), other = await from('u')
    expect(again).toEqual(one)
    expect([one.stdout, other.stdout].map(text => (text as string).slice(-4, -1))).toEqual(['003', '001'])
  })
})

describe('a noted step', () => {
  it('has a node that is no text name no saved checkpoint', () => {
    expect(replayBase({ bytes: Uint8Array.of(0xff, 0xfe, 0x00, 0x7b), links: [] })).toBeUndefined()
    expect(replayBase({ bytes: Uint8Array.of(0x7b, 0xff, 0x7d), links: [] })).toBeUndefined()
  })

  it('is made again once, and a long session saves its memory from time to time', async () => {
    const s = await setup()
    const outputs = await s.type(Array.from({ length: REPLAY_MAX_STEPS + 3 }, () => 'a'), () => ({ cas: s.cas }))
    expect(noted(outputs).flatMap((n, i) => n ? [] : [i])).toEqual([0, REPLAY_MAX_STEPS + 1])
    const count = () => perfCounters()['wasi-proc-v3.step-repeated'] ?? 0
    const cas = cold(s)().cas, before = count()
    const next = (i: number, data = 'b') => s.step(cas, { checkpointRoot: outputs[i]!.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] }, undefined, 50)
    await next(5)
    expect(count() - before).toBe(5)
    await next(5)
    expect(count() - before).toBe(5)
    await next(7)
    expect(count() - before).toBe(7)
  })

  it('is made again once more where the store has let go of what came out the first time, and content nobody has is missing as ever', async () => {
    const s = await setup(), outputs = await s.type(['1', 'A', 'Q'], () => ({ cas: s.cas }))
    // A device of its own, which holds hardly anything in memory
    const store = new MemoryBytesStore()
    for (const key of await s.store.keys()) await store.put(key, (await s.store.get(key))!)
    const held = new Set(await store.keys()), cas = new ContentAddressedStore({ store, maxCacheBytes: 1 })
    const next = () => { clearWarmContinuationInstances(); return s.step(cas, { checkpointRoot: outputs.at(-1)!.checkpointRoot!, save: true, deliveries: [{ kind: 'stdin', data: '1' }] }, undefined, 50) }
    const first = await next(), count = () => perfCounters()['wasi-proc-v3.repeated-state-lost'] ?? 0, before = count()
    const made = (await store.keys()).filter(key => !held.has(key))
    expect(made.length).toBeGreaterThan(3)
    // All but the checkpoints: the state is remembered, and its pages are missing
    const nodes = await Promise.all(made.map(async key => ({ hash: key.slice(-64), node: await cas.get(key.slice(-64), 'public') })))
    await cas.deleteNodes(nodes.filter(({ node }) => node?.links.length !== 2).map(({ hash }) => hash), 'public')
    expect(await next()).toEqual(first)
    expect(count()).toBeGreaterThan(before)
    await cas.deleteNodes((await store.keys()).map(key => key.slice(-64)), 'public')
    await expect(next()).rejects.toThrow()
  })

  it.each(['another device in the same thread', 'its own store after a cleanup'])('goes on in a kept program where %s lacks the image that was made again, which no checkpoint names', async where => {
    const s = await setup(), outputs = await s.type(['1', 'A', 'Q'], () => ({ cas: s.cas })), named = await s.store.keys()
    const deviceOf = async (keys: readonly string[]) => {
      const store = new MemoryBytesStore()
      for (const key of keys) await store.put(key, (await s.store.get(key))!)
      return { store, cas: new ContentAddressedStore({ store, maxCacheBytes: 1 }) }
    }
    clearWarmContinuationInstances()
    const first = await deviceOf(named)
    const next = (on: ContentAddressedStore, from: Output, data: string, now: number) => s.step(on, { checkpointRoot: from.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] }, undefined, now)
    // It makes the last step before again, and keeps the program with what that came to
    const before = await next(first.cas, outputs[2]!, 'Q', 50)
    expect(noted([before])).toEqual([true])
    const made = [], note = parseCasRef(before.checkpointRoot as string)
    for (const key of await first.store.keys()) if (!named.includes(key) && key.slice(-64) !== note) made.push(key.slice(-64))
    expect(made.length).toBeGreaterThan(0)
    let { cas } = first
    if (where.startsWith('its own')) await cas.deleteNodes(made, 'public')
    else {
      ({ cas } = await deviceOf(named))
      const { bytes, links } = (await first.cas.get(note, 'public'))!
      await cas.put(bytes, links, 'public')
    }
    // Prints the sum over all pages, so it reads those the kept program lacks
    const after = await next(cas, before, 'a', 51)
    expect(after.stdout).toBe('004\n')
    expect(await next(cold(s)().cas, await next(s.fresh(), outputs[2]!, 'Q', 50), 'a', 51)).toEqual(after)
  })

  it('ends alike in a worker, whose store keeps nothing it wrote', async () => {
    const s = await setup(), texts = ['1', 'a', 'g', 'Q', 'b'], outputs = await s.type(texts, () => ({ cas: s.cas }))
    // The last step also saves its memory
    outputs[5] = await s.step(s.cas, { checkpointRoot: outputs[4]!.checkpointRoot!, save: true, deliveries: [{ kind: 'stdin', data: 'b' }] }, undefined, 6)
    clearWarmContinuationInstances()
    const answers: Extract<FromWorker, { t: 'done' }>[] = []
    for (const start of [1, 4]) {
      // Each time a worker that has nothing yet: it repeats the steps before, and goes on in the instance after
      const host = new WorkerReducerHost({ maxWorkers: 1, spawn: () => {
        const worker = inProcessReducerEndpoint()
        return { ...worker, onMessage: listener => { worker.onMessage(message => { if ((message as FromWorker).t === 'done') answers.push(message as typeof answers[0]); listener(message) }) } }
      } }), sandbox = host.sandbox({})
      try {
        for (let i = start; i < texts.length; i++) {
          const { output } = await sandbox.runJob!({
            kind: 'wasi-proc-v3', descriptor: s.descriptor, context: s.context, partition: 'public',
            inputs: { timeMs: i + 2, intentId: String(i + 2).padStart(64, '0'), quantum: {
              entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 1_000_000_000,
              checkpointRoot: outputs[i]!.checkpointRoot!, deliveries: [{ kind: 'stdin', data: texts[i]! }], ...(i === 4 ? { save: true } : {}),
            } },
          }, { cas: s.fresh() })
          expect(output).toEqual(outputs[i + 1])
        }
      } finally { await host.close(); clearWarmContinuationInstances() }
    }
    // What a step wrote comes once, as it is to be stored: the session's thread compresses none of it.
    // (The host itself makes a step while its worker starts.)
    expect(answers.length).toBeGreaterThan(1)
    for (const { puts, durable } of answers) {
      expect(puts).toEqual([])
      expect(durable!.length).toBeGreaterThan(0)
      expect(durable!.filter(({ bytes }) => bytes.length > 4096 && !isCompressedCasBody(bytes))).toEqual([])
    }
  })

  it('that did not end as its checkpoint says is refused, as is one that is written otherwise', async () => {
    const s = await setup()
    const outputs = await s.type(['a', 'b'], () => ({ cas: s.cas })), ref = outputs.at(-1)!.checkpointRoot as string
    const node = (await s.cas.get(parseCasRef(ref), 'public'))!, note = JSON.parse(decodeUtf8(node.bytes)) as { base: string; steps: { used: number }[] }
    const go = async (value: unknown, links = node.links) => {
      const bytes = typeof value === 'string' ? value : canonicalJson(value as JsonValue)
      const root = casRef(await s.cas.put(utf8(bytes), links, 'public'))
      return s.step(cold(s)().cas, { checkpointRoot: root, deliveries: [{ kind: 'stdin', data: 'c' }] }, undefined, 50)
    }
    expect(await go(note)).toMatchObject({ status: 'suspended', stdout: '001\n002\n003\n' })
    const refused = { rejected: 'wasi:invalid_checkpoint' }
    const [first, second] = note.steps as [{ used: number }, { used: number }]
    expect(await go({ ...note, steps: [first, { ...second, used: second.used + 1 }] })).toEqual(refused)
    expect(await go({ ...note, steps: [] })).toEqual(refused)
    expect(await go({ ...note, steps: [first, { ...second, used: 600_000_000 }] })).toEqual(refused)
    expect(await go({ ...note, base: ref }, [parseCasRef(ref)])).toEqual(refused)
    expect(await go(note, [])).toEqual(refused)
    expect(await go(JSON.stringify(note, null, 1))).toEqual(refused)
    expect(await s.noteOf(outputs[0]!.checkpointRoot)).toBeNull()
    expect((await s.noteOf(ref))?.steps.map(step => (step.quantum.deliveries as { data: string }[])[0]!.data)).toEqual(['a', 'b'])
  })
})
