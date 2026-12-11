/**
 * Fuel is consensus: a page log's fold charges each reducer call's `UsageVector` to the fact's
 * meter (`chargeUsage` in `log-programs.ts`), and a `TopicKernel` meters every call against
 * `limits.maxFuel`. So a call's usage, fuel and exhaustion point must be a function of the call
 * alone, never of what a replica has cached: warm QuickJS images (phase 1 restored from memory),
 * memoized nested queries, a reducer worker or the in-process sandbox, a fresh or a reused sandbox.
 * A restored image once charged its phase 1 as bare fuel units (`jsTicks` 0 where a cold call
 * counted them), so two replicas folded the same fact to different meters.
 *
 * Random reducer programs (phase-1 work, nested queries, crypto host calls, rejections, throws)
 * and random budgets around the exhaustion boundaries, replayed through every mix of those paths.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_COST_SCHEDULE, SovereignFuelMeter, type CostSchedule } from '@chronolog/kernel'
import {
  createWorkerReducerHost,
  FuelExhaustedError,
  FuelMeter,
  QuickJsSandbox,
  QUICKJS_RUNTIME_ID,
  serveReducerWorker,
  TopicKernel,
  type KernelOperationInput,
  type ReducerInvocationInput,
  type ReducerInvocationResult,
  type ReducerSandbox,
  type ReducerWorkerEndpoint,
} from '@chronolog/materializer'
import { DEFAULT_RUNTIME_MANIFEST, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { bindingProgramHash, ModulePrograms, type BindRegister, type ModuleProgram } from '@chronolog/peer-session'

const CRYPTO = { 'chronolog:crypto': DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:crypto']! }
const HEAVY_TICKS: CostSchedule = { ...DEFAULT_COST_SCHEDULE, weights: { ...DEFAULT_COST_SCHEDULE.weights, jsTicks: 97, bytesHashed: 3 } }
const SCHEDULES: readonly (CostSchedule | undefined)[] = [undefined, DEFAULT_COST_SCHEDULE, HEAVY_TICKS]
const AMPLE = 5_000_000

interface Program {
  readonly p1: number
  readonly alloc: number
  readonly crypto: boolean
  readonly nested: boolean
  readonly q1: number
  readonly q2: number
  readonly cryptoOther: boolean
}
const program: fc.Arbitrary<Program> = fc.record({
  p1: fc.integer({ min: 0, max: 30_000 }),
  alloc: fc.integer({ min: 0, max: 5_000 }),
  crypto: fc.boolean(),
  nested: fc.boolean(),
  q1: fc.integer({ min: 1, max: 8_000 }),
  q2: fc.integer({ min: 0, max: 20_000 }),
  cryptoOther: fc.boolean(),
})

function sources(p: Program): { readonly w: string; readonly o: string } {
  const w = `
${p.crypto ? `import { sha256 } from 'chronolog:crypto';` : ''}
const table = [];
for (let i = 0; i < ${p.p1}; i++) table.push((i * 7) % 13);
const pad = new Array(${p.alloc}).fill(1);
export default {
  reduce(state, tx, ctx) {
    const p = tx.payload ?? {};
    let s = (state && state.s) || 0;
    for (let i = 0; i < (p.loop ?? 0); i++) s = (s + (table.length === 0 ? 1 : table[i % table.length]) + pad.length) % 1000003;
    ${p.crypto ? `for (let i = 0; i < (p.hashes ?? 0); i++) s += sha256('x' + i + ':' + s).length;` : ''}
    ${p.nested ? `s += Number(ctx.query('other', { n: p.n ?? 0 }) ?? 0) % 7;` : ''}
    if (p.mode === 'reject') return { ok: false, code: 'app:refused' };
    if (p.mode === 'throw') throw new Error('boom');
    return { ok: true, state: { s, k: ((state && state.k) || 0) + 1 } };
  },
};`
  const o = `
${p.cryptoOther ? `import { sha256 } from 'chronolog:crypto';` : ''}
const big = Array.from({ length: ${p.q1} }, (_, i) => i);
export default {
  query(state, input) {
    let t = 0;
    for (let i = 0; i < input.n * ${p.q2}; i++) t = (t + big[i % big.length]) % 1000003;
    ${p.cryptoOther ? `t += sha256(String(t)).length;` : ''}
    return t;
  },
};`
  return { w, o }
}

interface Op {
  readonly loop: number
  readonly n: number
  readonly hashes: number
  readonly mode: 'ok' | 'reject' | 'throw'
  /** Fuel budget: ample, or small enough to end the call anywhere in phase 1, phase 2 or a nested query. */
  readonly budget: number
  readonly schedule: number
  /** Which path a mixed replica takes for this call. */
  readonly via: number
}
const op: fc.Arbitrary<Op> = fc.record({
  loop: fc.integer({ min: 0, max: 60_000 }),
  n: fc.integer({ min: 0, max: 2 }),
  hashes: fc.integer({ min: 0, max: 3 }),
  mode: fc.constantFrom('ok' as const, 'ok' as const, 'reject' as const, 'throw' as const),
  budget: fc.oneof(fc.constant(AMPLE), fc.integer({ min: 1, max: 600 })),
  schedule: fc.integer({ min: 0, max: SCHEDULES.length - 1 }),
  via: fc.nat({ max: 3 }),
})
const payloadOf = (o: Op): JsonValue => ({ loop: o.loop, n: o.n, hashes: o.hashes, mode: o.mode })

/** Calls that crossed to a worker (calls before the worker says `ready` run in process). */
let workerInvokes = 0

/** A reducer worker served on this thread: calls cross the real wire protocol (structured messages). */
function inThreadWorkerHost() {
  return createWorkerReducerHost({
    spawn: (): ReducerWorkerEndpoint => {
      let toHost: ((msg: unknown) => void) | undefined
      let toWorker: ((msg: unknown) => void) | undefined
      serveReducerWorker({
        postMessage: msg => { queueMicrotask(() => toHost?.(msg)) },
        onMessage: listener => { toWorker = listener },
      })
      return {
        postMessage: msg => {
          if ((msg as { t?: string }).t === 'invoke') workerInvokes++
          queueMicrotask(() => toWorker?.(msg))
        },
        onMessage: listener => { toHost = listener },
        onError: () => undefined,
        terminate: () => undefined,
      }
    },
    startupTimeoutMs: 5_000,
  })
}

/** How a replica runs its calls. `cold` builds a sandbox without images or memo for every call. */
type Replica = { readonly kind: 'cold' } | { readonly kind: 'one'; readonly sandbox: ReducerSandbox } | { readonly kind: 'mixed'; readonly sandboxes: readonly ReducerSandbox[] }

async function withSandbox<T>(replica: Replica, via: number, run: (sandbox: ReducerSandbox) => Promise<T>): Promise<T> {
  if (replica.kind === 'one') return run(replica.sandbox)
  if (replica.kind === 'mixed' && via < replica.sandboxes.length) return run(replica.sandboxes[via]!)
  const cold = new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })
  try { return await run(cold) } finally { cold.dispose() }
}

/** Every way a replica may hold its caches; the first is the reference (all cold). */
function replicas(): { readonly all: readonly Replica[]; dispose(): Promise<void> } {
  const host = inThreadWorkerHost()
  // Spawn both lanes now: a lane otherwise spawns on its first call, which runs in process, so a
  // run with fewer than two worker-routed calls never reached the worker (a flaky zero count).
  // The in-thread worker says `ready` a microtask later, before the cold reference replica's first call returns.
  host.start()
  const owned: ReducerSandbox[] = []
  const own = <S extends ReducerSandbox>(s: S): S => { owned.push(s); return s }
  const all: Replica[] = [
    { kind: 'cold' },
    { kind: 'one', sandbox: own(new QuickJsSandbox()) },
    { kind: 'one', sandbox: own(new QuickJsSandbox({ vmImages: false })) },
    { kind: 'one', sandbox: own(new QuickJsSandbox({ nestedQueryMemo: false })) },
    { kind: 'mixed', sandboxes: [own(new QuickJsSandbox()), own(host.sandbox({})), own(new QuickJsSandbox({ vmImages: false }))] },
  ]
  return {
    all,
    async dispose() {
      for (const s of owned) s.dispose()
      await host.close()
    },
  }
}

async function setup(p: Program, partition: 'public' | 'private') {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { w, o } = sources(p)
  const imports = {
    'app/w': `cas:sha256-${await cas.put(utf8(w), [], partition)}`,
    'app/o': `cas:sha256-${await cas.put(utf8(o), [], partition)}`,
  }
  return { cas, imports }
}

describe('fuel usage is a function of the call alone', () => {
  it('a recorded charge sequence replays onto any meter exactly as charging it again (counters, units, exhaustion point)', () => {
    const kinds = [null, 'wasmOps', 'jsTicks', 'sqlSteps', 'pageReads', 'pageWrites', 'casBytes', 'bytesHashed', 'sigVerifies'] as const
    const charge = fc.record({
      kind: fc.constantFrom(...kinds),
      delta: fc.integer({ min: 0, max: 40 }),
      unscheduled: fc.integer({ min: 0, max: 40 }),
      repeat: fc.integer({ min: 1, max: 30 }),
    })
    fc.assert(fc.property(fc.array(charge, { maxLength: 30 }), fc.integer({ min: 1, max: 3_000 }), fc.integer({ min: 0, max: SCHEDULES.length - 1 }), fc.integer({ min: 0, max: 3_000 }),
      (charges, budget, s, before) => {
        const schedule = SCHEDULES[s]
        const meter = (limit: number) => new FuelMeter(limit, schedule === undefined ? {} : { costSchedule: schedule })
        const run = (m: FuelMeter): void => {
          for (const c of charges) {
            for (let r = 0; r < c.repeat; r++) {
              // Callers keep calling after exhaustion (a guest catching the error): nothing more counts
              try {
                if (c.kind === null) m.charge(c.unscheduled)
                else m.chargeResource(c.kind, c.delta, c.unscheduled)
              } catch (err) { expect(err).toBeInstanceOf(FuelExhaustedError) }
            }
          }
        }
        // Recorded on an ample meter (inside an enclosing recording, as nested queries are) ...
        const recorder = meter(10_000_000)
        recorder.charge(7)
        const outer = recorder.record()
        recorder.charge(3)
        const inner = recorder.record()
        run(recorder)
        recorder.stopRecording(inner)
        recorder.stopRecording(outer)
        // ... and replayed after `before` units of other work, against charging it directly.
        const direct = meter(budget)
        const replayed = meter(budget)
        const replayedOuter = meter(budget)
        for (const m of [direct, replayed, replayedOuter]) { try { m.charge(before) } catch { /* exhausted already */ } }
        try { direct.charge(3) } catch { /* exhausted */ }
        run(direct)
        try { replayed.charge(3) } catch { /* exhausted */ }
        try { replayed.replay(inner) } catch (err) { expect(err).toBeInstanceOf(FuelExhaustedError) }
        try { replayedOuter.replay(outer) } catch (err) { expect(err).toBeInstanceOf(FuelExhaustedError) }
        for (const m of [replayed, replayedOuter]) {
          expect(m.usage()).toEqual(direct.usage())
          expect(m.used).toBe(direct.used)
          expect(m.exhausted).toBe(direct.exhausted)
        }
      }), { numRuns: 500 })
  })

  it('sandbox calls: results, usage and exhaustion are identical through images, memo, worker and cold paths, at any budget and cost schedule', async () => {
    await fc.assert(fc.asyncProperty(program, fc.array(op, { minLength: 1, maxLength: 6 }), async (p, ops) => {
      const { cas, imports } = await setup(p, 'private')
      const input = (state: JsonValue, o: Op, i: number): ReducerInvocationInput => {
        const schedule = SCHEDULES[o.schedule]
        return {
          imports, builtins: CRYPTO, topicBindings: { other: { module: 'app/o' } },
          moduleSpecifier: 'app/w', exportName: 'default', logId: 'ab'.repeat(32), executionEnvironment: 'on-log',
          method: 'reduce', state, payload: payloadOf(o), topics: { other: 3 },
          tx: { opId: i.toString(16).padStart(64, '0'), author: 'd'.repeat(64), authorTimestampMs: 10 + i, operationId: `op${i}` },
          cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
          maxMemoryBytes: 16 * 1024 * 1024, maxFuel: o.budget, reportUsage: true,
          ...(schedule === undefined ? {} : { costSchedule: schedule }),
        }
      }
      const set = replicas()
      try {
        const runs: ReducerInvocationResult[][] = []
        for (const replica of set.all) {
          const results: ReducerInvocationResult[] = []
          let state: JsonValue = null
          for (const [i, o] of ops.entries()) {
            const res = await withSandbox(replica, o.via, sb => sb.invoke(input(state, o, i)))
            results.push(res)
            if (res.ok && (res.value as { ok: boolean }).ok) state = (res.value as { state: JsonValue }).state
          }
          runs.push(results)
        }
        for (const results of runs.slice(1)) expect(results).toEqual(runs[0])
        // Usage is reported on every outcome, phase-1 endings included
        for (const res of runs[0]!) expect(res.usage).toBeDefined()
      } finally { await set.dispose() }
    }), { numRuns: 25 })
    expect(workerInvokes).toBeGreaterThan(0)
  }, 300_000)

  it('page-log folds: every fact charges its meter identically (totals, usage counters, exhaustion) whatever each replica caches', async () => {
    await fc.assert(fc.asyncProperty(program, fc.array(op, { minLength: 1, maxLength: 6 }), async (p, ops) => {
      const { cas, imports } = await setup(p, 'public')
      const logId = 'cd'.repeat(32)
      const bind = (topic: string, module: string): BindRegister => {
        const b = { topic, domain: 'app', module, exportName: 'default', imports, builtins: CRYPTO, initialState: null }
        return { ...b, programHash: bindingProgramHash(b) }
      }
      const w = bind('w', 'app/w')
      const other = bind('other', 'app/o')
      const programFor = (sandbox: ReducerSandbox): ModuleProgram => {
        const programs = new ModulePrograms({ logId, cas, sandbox })
        programs.forBinding(other)
        return programs.forBinding(w)
      }
      type FoldContext = Parameters<ModuleProgram['reduce']>[3]
      const fold = async (sandbox: ReducerSandbox, state: unknown, o: Op, i: number) => {
        const meter = new SovereignFuelMeter({ budget: o.budget, schedule: DEFAULT_COST_SCHEDULE })
        const payload = payloadOf(o)
        const ctx = {
          label: 'public', domain: 'app', topic: 'w', settled: true, meter,
          readableTopics: () => ({ other: 3 }),
          topicPrograms: () => new Map([['other', other.programHash]]),
          authorityGrants: () => undefined,
          foldHeads: () => undefined,
          importLocalView: () => undefined,
          intentId: 'aa'.repeat(32), factId: 'bb'.repeat(32), authorHex: 'cc'.repeat(32), commandId: `cmd${i}`,
          effectiveTimeMs: 1_000 + i, updates: [{ topic: 'w', command: 'w', input: payload }], updateIndex: 0, content: [],
        } as unknown as FoldContext
        let outcome: unknown
        try {
          outcome = { state: (await programFor(sandbox).reduce(state, 'w', payload, ctx)).state }
        } catch (err) {
          outcome = { error: (err as Error).name, code: (err as { code?: unknown }).code ?? null, message: (err as Error).message }
        }
        return { outcome, totalFuel: meter.totalFuel, usage: meter.snapshotUsage(), exhausted: meter.exhausted }
      }
      const set = replicas()
      try {
        const runs: unknown[][] = []
        for (const replica of set.all) {
          const facts: unknown[] = []
          let state: unknown = null
          for (const [i, o] of ops.entries()) {
            const res = await withSandbox(replica, o.via, sb => fold(sb, state, o, i))
            facts.push(res)
            const out = res.outcome as { state?: unknown }
            if (out.state !== undefined) state = out.state
          }
          runs.push(facts)
        }
        for (const facts of runs.slice(1)) expect(facts).toEqual(runs[0])
      } finally { await set.dispose() }
    }), { numRuns: 20 })
  }, 300_000)

  it('kernels: state roots, outcomes and per-operation usage are identical with images on, off and warm', async () => {
    await fc.assert(fc.asyncProperty(program, fc.array(op, { minLength: 1, maxLength: 6 }), fc.integer({ min: 1, max: 400 }), async (p, ops, maxFuel) => {
      const { cas, imports } = await setup(p, 'public')
      const g: LogGenesis = {
        version: 1,
        privateLog: false,
        initialTopics: {
          $reducers: {
            runtime: { js: QUICKJS_RUNTIME_ID, builtins: CRYPTO },
            imports,
            topics: { w: { module: 'app/w' }, other: { module: 'app/o' } },
          },
          other: 3,
        },
        limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel },
        salt: new Uint8Array(16).fill(5),
      }
      const author = new Uint8Array(1952).fill(0xa2)
      const opOf = (kernel: TopicKernel, i: number, o: Op): KernelOperationInput => {
        const core: OperationCore = {
          version: 1, logId: kernel.logId, author, operationId: `op-${i}`, authorTimestampMs: BigInt(100 + i),
          nonce: new Uint8Array(16).fill(i + 1), visibility: 'public', updates: [{ topic: 'w', input: payloadOf(o) }],
        }
        return { opId: operationIdDigest(core), core }
      }
      const kernels = [
        new TopicKernel({ genesis: g, cas, vmImages: false, nestedQueryMemo: false }),
        new TopicKernel({ genesis: g, cas }),
        // Warm: a second kernel whose images and memo the first warmed
        new TopicKernel({ genesis: g, cas }),
        new TopicKernel({ genesis: g, cas, vmImages: false }),
      ]
      try {
        const results = []
        for (const kernel of kernels) {
          const inputs = ops.map((o, i) => opOf(kernel, i, o))
          const res = await kernel.materialize(inputs)
          results.push({
            root: res.revision.stateRoot,
            history: res.revision.historyDigest,
            outcomes: res.outcomes.map(o => [o.opId, o.outcome, o.rejectionCode ?? null]),
            usage: res.outcomes.map(o => kernel.operationUsage(o.opId) ?? null),
          })
        }
        for (const r of results.slice(1)) expect(r).toEqual(results[0])
      } finally { for (const kernel of kernels) kernel.dispose() }
    }), { numRuns: 15 })
  }, 300_000)
})
