import { describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type JsonValue, type LogGenesis, type OperationCore, type TopicUpdate } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { DEFAULT_COST_SCHEDULE, type CostSchedule } from '@chronolog/kernel'
import { MissingDependencyError, QUICKJS_RUNTIME_ID, QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from './quickjs-sandbox.js'
import { TopicKernel, type KernelOperationInput } from './kernel.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

/** Phase 1 does real work (top-level loop and tables); phase 2 a payload-sized loop. */
const WORKER = `
const table = [];
for (let i = 0; i < 20000; i++) table.push((i * 7) % 13);
let calls = 0;
export default {
  reduce(state, tx, ctx) {
    calls += 1;
    globalThis.leak = (globalThis.leak ?? 0) + 1;
    const p = tx.payload ?? {};
    if (p.mode === 'throw') throw new Error('boom ' + calls);
    if (p.mode === 'reject') ctx.reject('nope', 'detail ' + calls);
    if (p.mode === 'oom') { const a = []; for (;;) a.push(new Array(10000).fill(calls)); }
    if (p.mode === 'boundary') {
      const live = [];
      for (let i = 0; i < p.k; i++) live.push(new Array(120).fill(i));
      for (let i = 0; i < (p.garbage ?? 0); i++) { const o = { pad: new Array(60).fill(i) }; o.self = o; }
      let x = 0;
      for (let i = 0; i < 700000; i++) x += i & 3;
      return { ok: true, state: live.length };
    }
    if (p.mode === 'arrays') {
      const a = [];
      let x = 0;
      for (let i = 0; i < p.k; i++) { a.push(new Array(10000).fill(i)); for (let j = 0; j < 200; j++) x += j; }
      return { ok: true, state: a.length };
    }
    if (p.mode === 'deep') { const f = (n) => f(n + 1) + 1; return f(0); }
    if (p.mode === 'invalid') return { ok: true, state: { bad: () => 1 } };
    if (p.mode === 'query') return { ok: true, state: ctx.query('other', { n: p.n }) };
    let s = 0;
    for (let i = 0; i < (p.loop ?? 0); i++) s += table[i % table.length];
    return { ok: true, state: { s, calls, leak: globalThis.leak } };
  },
};`
const OTHER = `
const big = Array.from({ length: 5000 }, (_, i) => i);
export default { query(state, input) { return { state, n: input.n, sum: big.reduce((a, b) => a + b, 0) }; } };`

async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const worker = await cas.put(utf8(WORKER), [], 'private')
  const other = await cas.put(utf8(OTHER), [], 'private')
  const input = (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/w': `cas:sha256-${worker}`, 'app/o': `cas:sha256-${other}` },
    builtins: {},
    topicBindings: { other: { module: 'app/o' } },
    moduleSpecifier: 'app/w', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: { other: 7 }, cas, casPartition: 'private', readOnly: false,
    executionState: null, publicOnly: false, maxMemoryBytes: 8 * 1024 * 1024, maxFuel: 200_000, ...over,
  })
  return input
}

/** A cost schedule that weighs interrupt ticks heavily (phase 1's charges must follow it). */
const HEAVY_TICKS: CostSchedule = { ...DEFAULT_COST_SCHEDULE, weights: { ...DEFAULT_COST_SCHEDULE.weights, jsTicks: 97 } }

const restores = (): number => perfCounters()['vm.image.restore'] ?? 0
const captures = (): number => perfCounters()['vm.image.capture'] ?? 0

/** The same call through a fresh phase 1, a phase 1 built and captured, and the restored image. */
async function threeWays(fresh: QuickJsSandbox, warm: QuickJsSandbox, input: ReducerInvocationInput, restored = true): Promise<ReducerInvocationResult> {
  const a = await fresh.invoke(input)
  const r0 = restores()
  const b = await warm.invoke(input)
  const c = await warm.invoke(input)
  if (restored) expect(restores()).toBeGreaterThan(r0)
  else expect(restores()).toBe(r0)
  expect(b).toEqual(a)
  expect(c).toEqual(a)
  return a
}

describe('warm QuickJS images', () => {
  it('give the same healthy results and isolation as a fresh phase 1', async () => {
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      const c0 = captures()
      const ok = await threeWays(fresh, warm, input({ payload: { loop: 50_000 } }))
      expect(ok).toMatchObject({ ok: true, value: { ok: true, state: { calls: 1, leak: 1 } } })
      expect(captures()).toBeGreaterThan(c0)
    } finally { fresh.dispose(); warm.dispose() }
  })

  it.each(['throw', 'reject', 'oom', 'deep', 'invalid', 'query'])('preserve %s results and isolate the following healthy call', async mode => {
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      const res = await threeWays(fresh, warm, input({ payload: { mode, n: 3 } }))
      if (mode === 'oom') expect(res).toMatchObject({ ok: false, code: 'vm:limit' })
      if (mode === 'deep') expect(res).toMatchObject({ ok: false, code: 'vm:stack_exhausted' })
      if (mode === 'throw') expect(res).toMatchObject({ ok: false, code: 'reducer:crash', detail: 'boom 1' })
      if (mode === 'reject') expect(res).toMatchObject({ ok: true, value: { ok: false, code: 'nope', detail: 'detail 1' } })
      if (mode === 'query') expect(res).toMatchObject({ ok: true, value: { ok: true, state: { state: 7, n: 3 } } })
      expect(await threeWays(fresh, warm, input({ payload: { loop: 1 } })))
        .toMatchObject({ ok: true, value: { ok: true, state: { calls: 1, leak: 1 } } })
    } finally { fresh.dispose(); warm.dispose() }
  })

  it('bound the heap in bytes, not allocations: large arrays past maxMemoryBytes end vm:limit on every path', async () => {
    // Each array holds 10,000 elements (~80 KB), kept live across several interrupt ticks. QuickJS's
    // own limit counts allocations in this build, so 32 MB of arrays used to pass an 8 MiB limit
    // (and an endless loop ran to gigabytes).
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      expect(await threeWays(fresh, warm, input({ payload: { mode: 'arrays', k: 50 } }))).toMatchObject({ ok: true, value: { ok: true, state: 50 } })
      expect(await threeWays(fresh, warm, input({ payload: { mode: 'arrays', k: 400 } }))).toMatchObject({ ok: false, code: 'vm:limit' })
    } finally { fresh.dispose(); warm.dispose() }
  })

  it('decide the heap limit identically on every path, to within one ~1 KB array, by live data only', async () => {
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      const at = (k: number, garbage = 0) => input({ payload: { mode: 'boundary', k, garbage } })
      // The largest live array count that fits (each ~1 KB), by bisection on the fresh path.
      let lo = 0
      let hi = 16_384
      while (lo + 1 < hi) {
        const mid = (lo + hi) >> 1
        if ((await fresh.invoke(at(mid))).ok) lo = mid
        else hi = mid
      }
      expect(lo).toBeGreaterThan(1000)
      expect(await threeWays(fresh, warm, at(lo))).toMatchObject({ ok: true, value: { ok: true, state: lo } })
      expect(await threeWays(fresh, warm, at(hi))).toMatchObject({ ok: false, code: 'vm:limit' })
      // ~300 KB of cyclic garbage on top of a live heap just under the limit: the heap measures over
      // the limit, but a full GC runs before any verdict, so only live data decides. (The boundary
      // may move by less than one array: the garbage's object shape outlives it.)
      expect(await threeWays(fresh, warm, at(lo - 1, 2000))).toMatchObject({ ok: true, value: { ok: true, state: lo - 1 } })
      expect(await threeWays(fresh, warm, at(hi + 1, 2000))).toMatchObject({ ok: false, code: 'vm:limit' })
    } finally { fresh.dispose(); warm.dispose() }
  }, 120_000)

  it('preserve the exact fresh phase-1 and phase-2 fuel boundary', async () => {
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      // The smallest successful budget is the same, and one unit less exhausts, on every path.
      const run = (maxFuel: number) => fresh.invoke(input({ maxFuel, payload: { loop: 50_000 } }))
      let lo = 1
      let hi = 2_000
      while (lo < hi) {
        const mid = (lo + hi) >> 1
        if ((await run(mid)).ok) hi = mid
        else lo = mid + 1
      }
      expect(lo).toBeGreaterThan(2)
      expect(await threeWays(fresh, warm, input({ maxFuel: lo, payload: { loop: 50_000 } }))).toMatchObject({ ok: true })
      expect(await threeWays(fresh, warm, input({ maxFuel: lo - 1, payload: { loop: 50_000 } }))).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
      // A budget phase 1 alone exhausts: the image (keyed without the budget) exhausts on the same charge.
      expect(await threeWays(fresh, warm, input({ maxFuel: 1, payload: {} }))).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    } finally { fresh.dispose(); warm.dispose() }
  })

  it('preserve the exact shared fuel boundary through nested queries', async () => {
    const input = await setup()
    const fresh = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      // Exhausting inside a nested image ends the caller just as it does without an image.
      const nestedLimit = async (sb: QuickJsSandbox): Promise<number> => {
        let l = 1
        let h = 2_000
        while (l < h) {
          const mid = (l + h) >> 1
          if ((await sb.invoke(input({ maxFuel: mid, payload: { mode: 'query', n: 1 } }))).ok) h = mid
          else l = mid + 1
        }
        return l
      }
      expect(await nestedLimit(warm)).toBe(await nestedLimit(fresh))
    } finally { fresh.dispose(); warm.dispose() }
  })

  it('report the same usage on every path: cold, captured, restored, memoized nested queries, any cost schedule', async () => {
    // A restored image used to charge phase 1 as bare fuel units (jsTicks 0 where a cold call
    // counted them), a memoized nested query likewise, and both in the units of the cost schedule
    // they were recorded under.
    const input = await setup()
    const cold = new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })
    const memo = new QuickJsSandbox({ vmImages: false })
    const warm = new QuickJsSandbox()
    try {
      for (const over of [{}, { costSchedule: DEFAULT_COST_SCHEDULE }, { costSchedule: HEAVY_TICKS }]) {
        for (const payload of [{ loop: 50_000 }, { mode: 'query', n: 4 }, { mode: 'throw' }, { mode: 'invalid' }]) {
          const call = input({ ...over, payload, reportUsage: true })
          const expected = await cold.invoke(call)
          expect(expected.usage?.jsTicks).toBeGreaterThan(0)
          const r0 = restores()
          // Captured (or restored from an image another schedule captured), then restored; the memo
          // sandbox runs the nested query, then replays it.
          for (const sb of [warm, warm, memo, memo]) expect(await sb.invoke(call)).toEqual(expected)
          expect(restores()).toBeGreaterThan(r0)
        }
      }
    } finally { cold.dispose(); memo.dispose(); warm.dispose() }
  })

  it('exhaust on the same charge with the same usage at every budget through phase 1, phase 2 and nested queries', async () => {
    const input = await setup()
    const cold = new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })
    const warm = new QuickJsSandbox()
    try {
      for (const payload of [{ loop: 30_000 }, { mode: 'query', n: 1 }]) {
        for (const costSchedule of [undefined, DEFAULT_COST_SCHEDULE]) {
          const call = (maxFuel: number) => input({ maxFuel, payload, reportUsage: true, ...(costSchedule === undefined ? {} : { costSchedule }) })
          // Warm the image and the memo with an ample budget, then walk every budget up to success.
          expect((await warm.invoke(call(200_000))).ok).toBe(true)
          let exhausted = 0
          for (let maxFuel = 1; ; maxFuel++) {
            const expected = await cold.invoke(call(maxFuel))
            expect(await warm.invoke(call(maxFuel))).toEqual(expected)
            if (expected.ok) break
            expect(expected).toMatchObject({ code: 'vm:fuel_exhausted' })
            exhausted++
            expect(maxFuel).toBeLessThan(2_000)
          }
          expect(exhausted).toBeGreaterThan(2)
        }
      }
    } finally { cold.dispose(); warm.dispose() }
  }, 120_000)

  it('reuses an image only where the caller can read every module it compiled', async () => {
    const input = await setup()
    const warm = new QuickJsSandbox()
    const emptyCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const other = new QuickJsSandbox()
    try {
      expect((await warm.invoke(input({ payload: { loop: 1 } }))).ok).toBe(true)
      await expect(other.invoke(input({ cas: emptyCas, payload: { loop: 1 } }))).rejects.toThrow(MissingDependencyError)
    } finally { warm.dispose(); other.dispose() }
  })

  it('replays ops to identical state roots and outcomes through kernels with and without images', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const worker = `cas:sha256-${await cas.put(utf8(WORKER), [], 'public')}`
    const other = `cas:sha256-${await cas.put(utf8(OTHER), [], 'public')}`
    const g: LogGenesis = {
      version: 1,
      privateLog: false,
      initialTopics: {
        $reducers: {
          runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} },
          imports: { 'app/w': worker, 'app/o': other },
          topics: { w: { module: 'app/w' }, other: { module: 'app/o' } },
        },
        other: 7,
      },
      limits: { maxMemoryBytes: 8 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 60 },
      salt: new Uint8Array(16).fill(3),
    }
    const author = new Uint8Array(1952).fill(0xa1)
    const kernels = [new TopicKernel({ genesis: g, cas, vmImages: false }), new TopicKernel({ genesis: g, cas })]
    const op = (kernel: TopicKernel, i: number, payload: JsonValue): KernelOperationInput => {
      const updates: TopicUpdate[] = [{ topic: 'w', input: payload }]
      const core: OperationCore = {
        version: 1, logId: kernel.logId, author, operationId: `op-${i}`, authorTimestampMs: BigInt(100 + i),
        nonce: new Uint8Array(16).fill(i + 1), visibility: 'public', updates,
      }
      return { opId: operationIdDigest(core), core }
    }
    const payloads: JsonValue[] = [
      { loop: 10 }, { mode: 'throw' }, { loop: 5_000_000 }, { mode: 'reject' }, { mode: 'oom' }, { mode: 'deep' },
      { mode: 'query', n: 2 }, { mode: 'invalid' }, { loop: 100 },
    ]
    const results = []
    try {
      for (const kernel of kernels) {
        const ops = payloads.map((p, i) => op(kernel, i, p))
        const res = await kernel.materialize(ops)
        // Replaying again from a mid-sequence fork re-evaluates through warm images too.
        const again = await kernel.materialize([...ops].reverse())
        results.push({
          root: res.revision.stateRoot,
          history: res.revision.historyDigest,
          again: again.revision.stateRoot,
          outcomes: res.outcomes.map(o => [o.opId, o.outcome, o.rejectionCode, o.rejectionDetail ?? null]),
          w: kernel.topic('w'),
        })
      }
    } finally { for (const kernel of kernels) kernel.dispose() }
    expect(results[1]).toEqual(results[0])
    const codes = results[0]!.outcomes.map(o => o[2])
    expect(codes).toContain('vm:fuel_exhausted')
    expect(codes).toContain('vm:limit')
    expect(codes).toContain('vm:stack_exhausted')
    expect(codes).toContain('reducer:crash')
  })
})
