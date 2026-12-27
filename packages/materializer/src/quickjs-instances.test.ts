import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { doing, QUICKJS_WASM, refOf } from './quickjs-builds.fixture.js'
import { keptInterpreter, ownEngine, QUICKJS_MEMORY, type QuickJsEngine } from './quickjs-engine.js'
import { vmImageSlot, type VmImageSlot } from './quickjs-images.js'
import { interpreterBody } from './quickjs-interpreter.js'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

/**
 * No call sees what an earlier one left in the memory of the engine's instance, whatever that is. The
 * tests write into the memory between two calls, in place of an engine that damaged it, and compare the
 * next call's outcome, usage and the whole memory it ends with.
 */
const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }
const CALLER = `
const table = Array.from({ length: 3000 }, (_, i) => ({ i }));
export default {
  reduce(state, tx, ctx) {
    const p = tx.payload;
    if (p.spin) for (;;) {}
    if (p.big) { const all = []; for (let i = 0; i < p.big; i++) all.push(new Array(10000).fill(i)); return { ok: true, state: all.length }; }
    return { ok: true, state: { n: table.length, asked: p.ask ? ctx.query('t1', p.ask) : null } };
  },
  query(state, input) { return { state, n: table.length, buffer: new Uint8Array(new ArrayBuffer(200000)).reduce((a, b) => a + b, 0) }; },
};`
/** Asks the next topic down. */
const chain = (next: number) => `export default { query(state, n, ctx) { return n > 1 ? { me: ${next - 1}, below: ctx.query('t${next}', n - 1) } : { me: ${next - 1}, words: 'x'.repeat(3000).length }; } };`

async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = async (source: string) => `cas:sha256-${await cas.put(utf8(source), [], 'private')}`
  const caller = await put(CALLER)
  const levels = await Promise.all([2, 3, 4, 5].map(next => put(chain(next))))
  const topics = Object.fromEntries(levels.map((_, i) => [`t${i + 1}`, null]))
  return (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/m': caller }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    topicBindings: Object.fromEntries(levels.map((module, i) => [`t${i + 1}`, { module }])),
    method: 'reduce', state: null, payload: {}, tx: TX, topics, cas, casPartition: 'private', readOnly: false,
    maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000, reportUsage: true, ...over,
  })
}

const slotAt = (depth: number): VmImageSlot => vmImageSlot(ownEngine(), depth)!
const memoryOf = (slot: VmImageSlot): Uint8Array => new Uint8Array(slot.qjs.getWasmMemory().buffer)
const digest = (slot: VmImageSlot): string => bytesToHex(sha256Sync(memoryOf(slot)))

// A new context keeps the time it was made at, which no program can read: held still, all of the memory can be compared
beforeEach(() => { vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000); vi.spyOn(performance, 'now').mockReturnValue(1_000) })
afterEach(() => { vi.restoreAllMocks() })

const MiB = 1024 * 1024
/** The engine's memory: static data, its stack (1 MiB up to `TOP`, used from there down), its heap, and what the heap hasn't reached. */
const TOP = 1_157_280
const DAMAGE: Readonly<Record<string, (memory: Uint8Array) => void>> = {
  'static data and the allocator': m => { m.fill(0xa5, 1024, 96 * 1024) },
  'the unused part of the stack': m => { m[TOP - MiB / 2] = 1 },
  'the used part of the stack': m => { m.fill(0xff, TOP - 90_000, TOP) },
  'the heap': m => { for (let at = TOP + 64; at < 2 * MiB; at += 64) m[at]! ^= 0x10 },
  'memory above the heap': m => { m.fill(0x77, 3.5 * MiB) },
  'the last byte': m => { m[m.length - 1] = 1 },
  'everything': m => { m.fill(0x5a) },
}

describe('damaged memory of a QuickJS instance', () => {
  const paths: Readonly<Record<string, { readonly images?: boolean; readonly over?: Partial<ReducerInvocationInput> }>> = {
    'a restored image': {},
    'no images': { images: false },
    'a local read of a restored image': { over: { method: 'query', readOnly: true, local: true } },
    'a local read without images': { images: false, over: { method: 'query', readOnly: true, local: true } },
    'nested queries, five deep': { over: { payload: { ask: 4 } } },
    'nested queries without images': { images: false, over: { payload: { ask: 4 } } },
  }
  for (const [name, { images, over }] of Object.entries(paths)) {
    it(`never reaches the next call: ${name}`, async () => {
      const input = await setup()
      const sandbox = new QuickJsSandbox({ nestedQueryMemo: false, ...(images === undefined ? {} : { vmImages: images }) })
      try {
        const depths = over?.payload === undefined ? [0] : [0, 1, 2, 3, 4]
        const first = await sandbox.invoke(input(over))
        expect(first).toMatchObject({ ok: true })
        expect(await sandbox.invoke(input(over))).toEqual(first)
        const after = depths.map(d => digest(slotAt(d)))
        for (const [where, damage] of Object.entries(DAMAGE)) {
          for (const d of depths) damage(memoryOf(slotAt(d)))
          expect(await sandbox.invoke(input(over)), where).toEqual(first)
          expect(depths.map(d => digest(slotAt(d))), where).toEqual(after)
        }
      } finally { sandbox.dispose() }
    }, 60_000)
  }

  it('never reaches an image: one captured after damage is the one captured before', async () => {
    const input = await setup()
    const sandbox = new QuickJsSandbox()
    // The same program under another key, so its first phase runs again
    const run = async (extra: string) => {
      const result = await sandbox.invoke(input({ imports: { ...input().imports, [extra]: input().imports['app/m']! } }))
      return { result, memory: digest(slotAt(0)) }
    }
    try {
      const clean = await run('app/a')
      for (const [i, damage] of Object.values(DAMAGE).entries()) {
        damage(memoryOf(slotAt(0)))
        expect(await run(`app/${i}`)).toEqual(clean)
        expect((await run(`app/${i}`)).result, 'restored').toEqual(clean.result)
      }
    } finally { sandbox.dispose() }
  }, 60_000)

  it('stays with the query it happened in: the caller runs in another instance', async () => {
    const input = await setup()
    const sandbox = new QuickJsSandbox({ nestedQueryMemo: false })
    try {
      const over = { payload: { ask: 4 } }
      const first = await sandbox.invoke(input(over))
      expect(new Set([0, 1, 2, 3, 4].map(d => slotAt(d).qjs)).size).toBe(5)
      expect(await sandbox.invoke(input(over))).toEqual(first)
    } finally { sandbox.dispose() }
  })
})

describe('what an instance keeps beside its bytes', () => {
  it('a call that grew the memory leaves the next one an instance of the first size', async () => {
    const input = await setup()
    const sandbox = new QuickJsSandbox()
    try {
      const first = await sandbox.invoke(input())
      const [slot, size, memory] = [slotAt(0), memoryOf(slotAt(0)).length, digest(slotAt(0))]
      expect(await sandbox.invoke(input({ payload: { big: 300 } }))).toMatchObject({ ok: true, value: { state: 300 } })
      expect(memoryOf(slot).length).toBeGreaterThan(size)
      expect(await sandbox.invoke(input())).toEqual(first)
      expect(slotAt(0) === slot, 'the same instance').toBe(false)
      expect([memoryOf(slotAt(0)).length, digest(slotAt(0))]).toEqual([size, memory])
    } finally { sandbox.dispose() }
  })

  it('a call whose frames were lost ends its instance, so no later one begins lower on the stack', async () => {
    const input = await setup()
    const sandbox = new QuickJsSandbox()
    try {
      const first = await sandbox.invoke(input())
      const slot = slotAt(0)
      const { callbacks } = (slot.qjs as unknown as { module: { callbacks: { shouldInterrupt: () => number } } }).module
      callbacks.shouldInterrupt = () => { throw new Error('unwound') }
      await expect(sandbox.invoke(input({ payload: { spin: true } }))).rejects.toThrow('unwound')
      expect(await sandbox.invoke(input())).toEqual(first)
      expect(slotAt(0) === slot, 'the same instance').toBe(false)
    } finally { sandbox.dispose() }
  })
})

describe('a build that this device was not built with', () => {
  const SOURCE = `export default {
    reduce(state, tx, ctx) { ctx.query('t', tx.payload); return { ok: true, state: ctx.query('t', 0) }; },
    query(state, n) { const all = []; for (let i = 0; i < n; i++) all.push(new Array(10000).fill(i)); return all.length; },
  }`
  async function setup(...wasm: readonly Uint8Array[]) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(SOURCE), [], 'private')}`
    const bodies = wasm.map(each => interpreterBody(each))
    for (const body of bodies) await putBlobDag(cas, body, 'public')
    const [own, other] = bodies.map(refOf) as [string, string]
    return { interpreter: own, call: (payload: number, nested = own): ReducerInvocationInput => ({
      imports: {}, builtins: {}, moduleSpecifier: module, exportName: 'default', logId: 'ab'.repeat(32), topicBindings: { t: { module, interpreter: nested } }, interpreter: other ?? own,
      method: 'reduce', state: null, payload, tx: TX, topics: { t: null }, cas, casPartition: 'private', readOnly: false, maxMemoryBytes: 64 * MiB, maxFuel: 1_000_000,
    }) }
  }
  /** `memory.size` over the first size: `unreachable`. */
  const [low, high] = [QUICKJS_MEMORY.initial & 127 | 128, QUICKJS_MEMORY.initial >> 7]
  // `QTS_RuntimeSetMemoryLimit`, with which a new context begins and an image of one doesn't
  const looksAtSize = () => doing(QUICKJS_WASM, 'z', [0x3f, 0x00, 0x41, low, high, 0x4b, 0x04, 0x40, 0x00, 0x0b])

  it.each([['with the same build', false], ['with another', true]])('that can tell how large its memory is does the same with what was kept and without: a caller %s', async (_, others) => {
    const { call } = await setup(looksAtSize(), ...others ? [QUICKJS_WASM] : [])
    const kept = new QuickJsSandbox(), nothing = new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })
    for (let i = 0; i < 2; i++) for (const sandbox of [kept, nothing]) {
      expect(await sandbox.invoke(call(0))).toEqual({ ok: true, value: { ok: true, state: 0 } })
      // The first query makes the memory grow, and the second one runs in it
      expect(await sandbox.invoke(call(300))).toMatchObject({ ok: false, code: 'vm:module_rejected', detail: 'interpreter_stopped' })
    }
  }, 60_000)

  it('gets a new instance after its stack pointer moved, whatever it says of that itself', async () => {
    // The same function leaves it 16 bytes lower, and `_emscripten_stack_alloc` always gives one place in the unused part of the stack
    const moved = doing(doing(QUICKJS_WASM, 'z', [0x23, 0x00, 0x41, 0x10, 0x6b, 0x24, 0x00]), 'Oa', [0x41, 0x80, 0x80, 0x20])
    const { call, interpreter } = await setup(moved), sandbox = new QuickJsSandbox({ vmImages: false })
    const slot = () => vmImageSlot(keptInterpreter(interpreter) as QuickJsEngine, 0)
    const first = await sandbox.invoke(call(0))
    expect(first).toMatchObject({ ok: true })
    expect(slot() === undefined).toBe(true)
    expect(await sandbox.invoke(call(0))).toEqual(first)
  }, 60_000)
})
