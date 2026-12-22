import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import {
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
  clearPureWasiProcV3Memo, createWasiRunLane, putWasiProcessDescriptor, putWasiProcV3Descriptor,
} from '@chronolog/materializer'
import { nodeReducerEndpoint } from './reducer-host-node.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { admitPrincipal, createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { domainOptionsOf } from './domain-records.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

const COUNTER_MODULE = `
export default {
  reduce(state, tx) {
    const s = state ?? { count: 0, log: [] };
    if (tx.intent === 'set' && tx.payload.expect !== undefined && s.count !== tx.payload.expect) {
      return { ok: false, code: 'counter:conflict' };
    }
    const delta = tx.intent === 'set' ? (tx.payload.value - s.count) : (tx.payload.delta ?? 1);
    return { ok: true, state: { count: s.count + delta, log: [...s.log, tx.payload.tag ?? tx.intent] } };
  },
  query(state, input) {
    if (input === 'log') return (state ?? { log: [] }).log;
    return (state ?? { count: 0 }).count;
  },
};
`

const DERIVE_MODULE = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin },
      params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const node = JSON.parse(get(result.stdoutRef));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { runs: (state?.runs ?? 0) + 1, last: text } };
  },
  query(state) { return state; },
};
`

async function setupCounter(context: TestContext, options: { readonly finality?: 'none' | 'host-notary' } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  // `host-notary`: a deployed page's notary window, so a write stays provisional for minutes
  const finality = options.finality === 'none' ? 'none' : options.finality === 'host-notary' ? notaryPolicy(host.info().anchorKeyHex, { slackMs: 300_000 }) : quickFinality(host)
  const genesis = await createLog(host, { finality,
    creator: owner, creatorAccountId: 'owner',
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
  })
  const store = new MemoryBytesStore()
  const app = await LogApplicationSession.open({
    genesis,
    identity: owner,
    host,
    store,
    syncIntervalMs: 0,
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const pkg = await putPackageDag(app.cas, {
    name: 'test/branch-counter',
    version: '1.0.0',
    runtime: 'esm-quickjs',
    files: { 'index.mjs': COUNTER_MODULE },
    exports: { '.': 'index.mjs' },
  }, 'public')
  expect((await app.session.bindTopic({ domain: 'app', topic: 'counter', module: pkg.ref, imports: {} })).ok).toBe(true)
  await app.sync()
  return { host, owner, genesis, app, store }
}

// (module (memory (export "memory") 1) (func (export "_start") (local i32) (loop (local.set 0 (i32.add (local.get 0) (i32.const 1))) (br 0))))
const SPIN = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x03, 0x01, 0x00, 0x01,
  0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x00,
  0x0a, 0x12, 0x01, 0x10, 0x01, 0x01, 0x7f, 0x03, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
])

const RUN_MODULE = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const { key, which } = tx.payload;
    const out = derive({ fn: ctx.config.derive.descriptors[which], inputs: { args: [key] }, context: null });
    return { ok: true, state: { ...(state ?? {}), [key]: out.exitCode ?? out.rejected ?? null } };
  },
  query(state) { return state ?? null; }
};`

/** A run-lane worker from source (a test runs TypeScript). */
function runLaneWorkerCode(): string {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
  const entry = new URL('./reducer-worker-serve.ts', import.meta.url).href
  return `
    const { parentPort, workerData } = require('node:worker_threads');
    import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({ serveReducerWorkerPort }) => {
      serveReducerWorkerPort({
        postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []),
        onMessage: listener => parentPort.on('message', listener),
      }, workerData.lane);
    });`
}

describe('LogBranch with an AbortSignal', () => {
  it('stops a runaway one-shot run on a scratchpad branch at once and keeps nothing of the aborted batch, here and over the owner port', async context => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, creatorAccountId: 'owner',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['tool'] }] })
    let started = 0
    const code = runLaneWorkerCode()
    const lane = createWasiRunLane(() => nodeReducerEndpoint(new Worker(code, { eval: true, workerData: { lane: 'run' } })))
    const counted: typeof lane = { run: (job, signal) => { started++; return lane.run(job, signal) }, close: () => { lane.close() } }
    context.onTestFinished(() => { counted.close() })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true, runLane: counted } })
    context.onTestFinished(() => app.close())
    await app.sync()
    const descriptor = async (maxFuel: number) => putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(await app.cas.put(SPIN, [], 'public')), maxMemoryBytes: 1024 * 1024, maxFuel,
    })
    // A runaway, and one that runs out of fuel at once. The runaway's budget is the largest there is:
    // optimized code spends 20e9 fuel in under a second, so a smaller one could end before the abort.
    const descriptors = [await descriptor(Number.MAX_SAFE_INTEGER), await descriptor(1_000_000)]
    const module = casRef(await app.cas.put(utf8(RUN_MODULE), [], 'public'))
    expect((await app.session.bindTopic({ domain: 'os', topic: 'tool', module, config: { derive: { descriptors } } })).ok).toBe(true)
    await app.sync()
    const ch = new MessageChannel()
    const stop = serveLogApplication(app, ch.port1, { access: 'write' })
    context.onTestFinished(() => { stop(); ch.port1.close(); ch.port2.close() })
    const client = await connectLogApplication(ch.port2)
    context.onTestFinished(() => client.close())

    const run = (key: string, which: number) => ({ updates: [{ topic: 'tool', command: 'run', input: { key, which } }] })
    /** Abort once the run is on its worker: it rejects with the reason at once, not after the run would have ended. */
    const abortWhileRunning = async (start: (signal: AbortSignal) => Promise<unknown>) => {
      const controller = new AbortController()
      const before = started
      const running = start(controller.signal)
      // At most two seconds: a run kept off the lane never starts there (and blocks this thread).
      for (let i = 0; i < 400 && started === before; i++) await new Promise(resolve => setTimeout(resolve, 5))
      expect(started).toBe(before + 1)
      await new Promise(resolve => setTimeout(resolve, 1_000))
      const aborted = Date.now()
      controller.abort()
      await expect(running).rejects.toMatchObject({ name: 'AbortError' })
      expect(Date.now() - aborted).toBeLessThan(2_000)
    }
    for (const branch of [await app.branch({ domain: 'os', scratchpad: true }), await client.branch({ domain: 'os', scratchpad: true })]) {
      context.onTestFinished(() => branch.close())
      // An entry before the aborted batch: a run that ends (out of fuel), on the session's thread.
      expect(await branch.submit(run('short', 1))).toMatchObject({ accepted: true })
      // Check both routes with bounded fuel before asking either to run indefinitely.
      const before = started
      const signal = new AbortController().signal
      expect(await branch.submit({ ...run('probe-' + before, 1), signal })).toMatchObject({ accepted: true })
      expect(started).toBe(before + 1)
      await branch.simulate({ ...run('preview-' + before, 1), signal })
      expect(started).toBe(before + 2)
      const pending = branch.pending
      const state = await branch.topicState('tool')
      expect(state).toMatchObject({ short: expect.anything() })
      await abortWhileRunning(signal => branch.submit({ ...run('gone', 0), signal }))
      await abortWhileRunning(signal => branch.simulate({ ...run('gone', 0), signal }))
      // The branch kept nothing of either: no pending entry, no state change.
      expect(branch.pending).toEqual(pending)
      expect(await branch.topicState('tool')).toEqual(state)
      // The nearest refusal: with a signal never aborted, the same kind of batch is kept as without one.
      const kept = new AbortController()
      expect(await branch.submit({ ...run('lane', 1), signal: kept.signal })).toMatchObject({ accepted: true })
      expect(branch.pending).toHaveLength(pending.length + 1)
      expect(await branch.topicState('tool')).toEqual({ ...(state as object), lane: (state as Record<string, unknown>).short })
    }
    // The parent log has nothing of any branch.
    expect(await app.query('tool', null)).toBeNull()
    expect(app.session.interruptedFolds.size).toBe(0)
  }, 60_000)
})

/** Each step is recorded by the fact that ran it, as a process records its step id. */
const STEP_MODULE = `
export default {
  reduce(state, tx) {
    if (tx.payload.refuse) return { ok: false, code: 'steps:refused' };
    const s = state ?? { step: 0, ids: [], typed: '' };
    return { ok: true, state: { step: s.step + 1, stepId: tx.opId, ids: [...s.ids, tx.opId], typed: s.typed + tx.payload.data } };
  },
  query(state) { return state ?? null; },
};
`

async function stepScratchpad(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'app', isDefaultDomain: true, topics: ['steps'] }] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  context.onTestFinished(() => app.close())
  await app.sync()
  const pkg = await putPackageDag(app.cas, { name: 'test/branch-steps', version: '1.0.0', runtime: 'esm-quickjs',
    files: { 'index.mjs': STEP_MODULE }, exports: { '.': 'index.mjs' } }, 'public')
  expect((await app.session.bindTopic({ domain: 'app', topic: 'steps', module: pkg.ref, imports: {} })).ok).toBe(true)
  await app.sync()
  const branch = await app.branch({ domain: 'app', follow: false, scratchpad: true })
  context.onTestFinished(() => branch.close())
  const at = Date.now()
  const command = (data: string, offset: number, extra: Record<string, unknown> = {}) =>
    ({ updates: [{ topic: 'steps', command: 'deliver', input: { data, ...extra } }], authorTimeMs: at + offset })
  type Steps = { readonly step: number; readonly stepId: string; readonly ids: readonly string[]; readonly typed: string }
  return { branch, command, steps: (result: { readonly states?: Readonly<Record<string, unknown>> }) => result.states!.steps as Steps }
}

describe('a scratchpad write is the fact its simulation ran', () => {
  it('a submit takes its identical simulation\'s nonce: the same fact, step id and state, two simulations agree, and so does the command typed next', async context => {
    const { branch, command, steps } = await stepScratchpad(context)
    // A second command typed while the first commits is planned on the first one's projection
    for (const [i, data] of ['ls\r', 'pwd\r'].entries()) {
      const projected = await branch.simulate(command(data, i))
      expect(steps(await branch.simulate(command(data, i))), 'two simulations of one intent agree').toEqual(steps(projected))
      // The fold of the last simulation is kept; with another simulated since, the submit folds again, on the kept nonce
      if (i === 0) await branch.simulate(command('other', 9))
      const written = await branch.submit(command(data, i))
      expect(written.accepted).toBe(true)
      expect(steps(written), 'a scratchpad submit is the run its simulation projected').toEqual(steps(projected))
    }
    expect(steps(await branch.simulate(command('x', 9)))).toMatchObject({ step: 3, typed: 'ls\rpwd\rx' })
  })

  it('a write that differs from the simulated one is a fresh fact and leaves it the simulation\'s nonce, and a repeated write is a fresh fact', async context => {
    const { branch, command, steps } = await stepScratchpad(context)
    const projected = await branch.simulate(command('ls\r', 0))
    // At the same author time, other input (refused here, so the state stays where it was)
    const other = await branch.submit(command('ls\r', 0, { refuse: true }))
    expect(other.accepted).toBe(false)
    const written = await branch.submit(command('ls\r', 0))
    expect(steps(written), 'the simulated write still takes its nonce').toEqual(steps(projected))
    expect(other.factId).not.toBe(written.factId)
    // The nonce is taken once: the same write again is another fact
    const again = await branch.submit(command('ls\r', 0))
    expect(again.accepted).toBe(true)
    expect(again.factId, 'a repeated write is a fresh fact').not.toBe(written.factId)
    expect(steps(again).ids[0]).toBe(steps(written).stepId)
    expect(steps(again).stepId, 'a repeated write is a step of its own').not.toBe(steps(written).stepId)
  })
})

describe('LogApplicationSession.branch', () => {
  it('runs local branches over the real fold engine, auto-rebases with conflict reporting, and publishes back', async context => {
    const { app } = await setupCounter(context)
    const op0 = await app.write('counter', 'add', { delta: 10, tag: 'base' })
    await app.sync()
    expect((await op0.finalized()).outcome).toBe('accepted')

    const rebases: { rebased: number; conflicts: number }[] = []
    const branch = await app.branch({
      domain: 'app',
      follow: true,
      onRebase: r => rebases.push({ rebased: r.rebased, conflicts: r.conflicts.length }),
    })
    context.onTestFinished(() => branch.close())

    let notifications = 0
    const unsub = branch.subscribe(() => { notifications++ })

    // Local writes stay isolated from the parent log
    const r1 = await branch.write('counter', 'add', { delta: 5, tag: 'b1' })
    expect(r1.accepted).toBe(true)
    const r2 = await branch.write('counter', 'set', { expect: 15, value: 20, tag: 'b2-expect-15' })
    expect(r2.accepted).toBe(true)
    expect(await branch.query('counter', null)).toBe(20)
    expect(await app.query('counter', null)).toBe(10)
    expect(branch.pending).toHaveLength(2)
    expect(notifications).toBe(2)

    // Simulate inside the branch does not keep its mutation
    const sim = await branch.simulate({ updates: [{ topic: 'counter', command: 'add', input: { delta: 100 } }] })
    expect(sim.outcomes[0]?.outcome).toBe('accepted')
    expect(await branch.query('counter', null)).toBe(20)

    // Parent advances (+1 -> 11): auto-rebase keeps b1 (+5 -> 16) and reports b2 (expect 15) as conflict
    const op1 = await app.write('counter', 'add', { delta: 1, tag: 'parent-1' })
    await app.sync()
    expect((await op1.finalized()).outcome).toBe('accepted')

    expect(await branch.query('counter', null)).toBe(16)
    expect(branch.pending).toHaveLength(1)
    expect(rebases.some(r => r.rebased === 1 && r.conflicts === 1)).toBe(true)

    // Promote remaining local branch entry back onto the parent log
    const promoted = await branch.publish()
    expect(promoted).toHaveLength(1)
    await app.sync()
    expect((await promoted[0]!.finalized()).outcome).toBe('accepted')
    expect(await app.query('counter', null)).toBe(16)
    expect(branch.pending).toHaveLength(0)

    unsub()
  })

  it('runs real chronolog:derive on a local branch without leaking attestations onto the parent log', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'owner',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['proc'] }],
    })
    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => app.close())
    await app.sync()
    const wasm = await putBlobDag(app.cas, buildInvocationWasiProcWasm(), 'public')
    const descriptor = await putWasiProcessDescriptor(app.cas, {
      format: WASI_PROCESS_DESCRIPTOR_FORMAT,
      profile: WASI_PROCESS_PROFILE,
      program: casRef(wasm.hash),
      maxMemoryBytes: 1024 * 1024,
      maxFuel: 1_000_000,
    })
    const pkg = await putPackageDag(app.cas, {
      name: 'test/branch-derive',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.mjs': DERIVE_MODULE },
      exports: { '.': 'index.mjs' },
      builtins: ['chronolog:derive', 'chronolog:cas'],
    }, 'public')
    expect((await app.session.bindTopic({
      domain: 'os',
      topic: 'proc',
      module: pkg.ref,
      imports: {},
      config: { derive: { descriptors: [descriptor] } },
    })).ok).toBe(true)
    await app.sync()

    const branch = await app.branch({ domain: 'os' })
    context.onTestFinished(() => branch.close())
    const run = await branch.write('proc', 'run', { stdin: 'from-local-branch' })
    expect(run.accepted).toBe(true)
    expect(await branch.query('proc', null)).toEqual({ runs: 1, last: 'echo\0from-local-branch' })
    expect(await app.query('proc', null)).toBeNull()
    // Unpublished branch derivation must not leak into parent's pending attestations
    expect(await app.session.publishAttestations()).toBe(0)

    // Publishing promotes the branch command to the parent log cleanly
    const ops = await branch.publish({ attest: true })
    await app.sync()
    expect((await ops[0]!.finalized()).outcome).toBe('accepted')
    expect(await app.query('proc', null)).toEqual({ runs: 1, last: 'echo\0from-local-branch' })
  }, 30_000)

  it('creates a shared branch backed by a child log that another participant joins and publishes back', async context => {
    const { host, owner, genesis, app: alice } = await setupCounter(context)
    const bobId = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    const bob = await LogApplicationSession.open({
      genesis,
      identity: bobId,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    context.onTestFinished(() => bob.close())
    await bob.sync()

    const baseOp = await alice.write('counter', 'add', { delta: 7, tag: 'base' })
    await alice.sync()
    expect((await baseOp.finalized()).outcome).toBe('accepted')

    const shared = await alice.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    expect(shared.shared).toBe(true)
    expect(shared.genesis).toBeDefined()
    expect(shared.logId).toBe(shared.genesis!.logId)

    // Admit Bob to the shared branch's child log and join it
    await admitPrincipal(host, shared.logId!, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    const bobBranch = await bob.joinBranch(shared.genesis!)
    context.onTestFinished(() => bobBranch.close())

    expect(await bobBranch.query('counter', null)).toBe(7)
    // A submit answers from the branch fold; `rebase` syncs a shared branch both ways
    expect((await shared.write('counter', 'add', { delta: 3, tag: 'alice-shared' })).accepted).toBe(true)
    await shared.rebase()
    await bobBranch.rebase()
    expect(await bobBranch.query('counter', null)).toBe(10)
    expect((await bobBranch.write('counter', 'add', { delta: 4, tag: 'bob-shared' })).accepted).toBe(true)
    await bobBranch.rebase()
    await shared.rebase()
    expect(await shared.query('counter', null)).toBe(14)

    // Parent log is still untouched at 7
    expect(await alice.query('counter', null)).toBe(7)

    // Alice publishes the shared branch (both Alice's and Bob's accepted steps) back to the parent log
    const promoted = await shared.publish()
    expect(promoted).toHaveLength(2)
    await alice.sync()
    for (const op of promoted) expect((await op.finalized()).outcome).toBe('accepted')
    expect(await alice.query('counter', null)).toBe(14)
  }, 30_000)

  it('answers a shared-branch submit from the branch fold, on a log whose writes never become final', async context => {
    // Finality is opt-in: a shared branch inherits the parent's settlement, and with no signers
    // (or a notary's minutes-long window) a submit that waited for it would never return
    const { app } = await setupCounter(context, { finality: 'none' })
    const shared = await app.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    // Resolves from the fold, well inside the deadline; a submit that waits for finality is still pending
    const answered = await Promise.race([
      shared.write('counter', 'add', { delta: 3, tag: 'shared' }),
      new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), 8_000)),
    ])
    expect(answered).not.toBe('pending')
    const step = answered as Exclude<typeof answered, 'pending'>
    expect(step.accepted).toBe(true)
    expect(step.outcomes).toEqual([{ topic: 'counter', command: 'add', outcome: 'accepted', reason: null, fuel: expect.any(Number) }])
    expect(step.outcomes[0]!.fuel).toBeGreaterThan(0)
    expect(step.states.counter).toEqual({ count: 3, log: ['shared'] })
    expect(shared.pending.map(e => e.factId)).toEqual([step.factId])

    // A refusal names its reason and stays off the pending list
    const conflict = await shared.write('counter', 'set', { value: 1, expect: 99, tag: 'stale' })
    expect(conflict.accepted).toBe(false)
    expect(conflict.outcomes).toEqual([{ topic: 'counter', command: 'set', outcome: 'rejected', reason: 'counter:conflict', fuel: expect.any(Number) }])
    expect(shared.pending).toHaveLength(1)
    expect(await shared.query('counter', null)).toBe(3)
    expect(await app.query('counter', null)).toBe(0)
  }, 30_000)

  it('starts a shared branch from what its creator shows now, a write inside the notary window included, and a participant joins from that base', async context => {
    const { host, owner, genesis, app: alice } = await setupCounter(context, { finality: 'host-notary' })
    const bobId = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    // Bob's page gets no pushed notices, so it holds only what it pulled
    const quiet = new Proxy(host, {
      get: (target, key) => {
        if (key === 'watchSignals') return undefined
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    })
    const bob = await LogApplicationSession.open({ genesis, identity: bobId, host: quiet, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => bob.close())
    await bob.sync()

    const recent = await alice.write('counter', 'add', { delta: 5, tag: 'recent' })
    expect((await recent.materialized()).outcome).toBe('accepted')
    expect(alice.factStatus(recent.id)).not.toBe('final')
    expect(await bob.query('counter', null)).toBe(0)

    const shared = await alice.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    expect(await shared.query('counter', null)).toBe(5)
    expect(shared.genesis!.origin!.base).toMatchObject({ domain: 'app', tailCount: 1, tailThrough: { factId: recent.id } })

    // Bob lacks the base's write: joining fetches it, then forks from the same base
    await admitPrincipal(host, shared.logId!, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    const bobBranch = await bob.joinBranch(shared.genesis!)
    context.onTestFinished(() => bobBranch.close())
    expect(await bob.query('counter', null)).toBe(5)
    expect(await bobBranch.query('counter', null)).toBe(5)
    expect(await alice.query('counter', null)).toBe(5)
  }, 30_000)

  it('starts a shared branch on a log whose writes never become final from everything its creator holds', async context => {
    const { app } = await setupCounter(context, { finality: 'none' })
    await app.write('counter', 'add', { delta: 2, tag: 'one' })
    await app.write('counter', 'add', { delta: 3, tag: 'two' })
    const shared = await app.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    expect(await shared.query('counter', null)).toBe(5)
    expect(await shared.query('counter', 'log')).toEqual(['one', 'two'])
    expect(shared.genesis!.origin!.base).toMatchObject({ domain: 'app', finalThroughMs: null, tailCount: 2 })
  }, 30_000)

  it('creates a shared branch under the account the page knows its device by, and under none when it knows none', async context => {
    const { host, owner, genesis, app } = await setupCounter(context, { finality: 'none' })
    const owned = await app.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => owned.close())
    expect(owned.genesis!.creatorAccountId).toBe('owner')
    const carol = createLogIdentity(), dave = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: carol.publicKeyHex, role: 'writer', accountId: 'acct:carol' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: dave.publicKeyHex, role: 'writer' })
    for (const [identity, account] of [[carol, 'acct:carol'], [dave, undefined]] as const) {
      const member = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      context.onTestFinished(() => member.close())
      await member.sync()
      const branch = await member.branch({ domain: 'app', shared: true })
      context.onTestFinished(() => branch.close())
      expect(branch.genesis!.creatorAccountId).toBe(account)
    }
  }, 30_000)

  it('never joins a branch from a base it cannot replay: a forged tail, another log\'s child or a child bound at another state is refused', async context => {
    const { host, owner, genesis, app } = await setupCounter(context, { finality: 'none' })
    await app.write('counter', 'add', { delta: 4, tag: 'base' })
    const shared = await app.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    const origin = shared.genesis!.origin!
    const child = (o: typeof origin) => createLog(host, { creator: owner, creatorAccountId: 'owner', finality: 'none', domains: genesis.domains.map(domainOptionsOf), origin: o })

    await expect(app.joinBranch(await child({ ...origin, base: { ...origin.base!, tailDigest: 'f'.repeat(64) } }))).rejects.toThrow('BRANCH_BASE_UNAVAILABLE')
    await expect(app.joinBranch(await child({ ...origin, parentLogId: 'a'.repeat(64) }))).rejects.toThrow('BRANCH_BASE_MISSING')
    const { base: _base, ...unnamed } = origin
    await expect(app.joinBranch(await child(unnamed))).rejects.toThrow('BRANCH_BASE_MISSING')

    // The base is right, but the child binds the counter at another state
    const skewed = await child(origin)
    const binding = app.session.authority!.latest().registers.bindings.get('counter')!
    const skewer = await LogApplicationSession.open({ genesis: skewed, identity: owner, host, store: new MemoryBytesStore(), cas: app.cas, syncIntervalMs: 0 })
    context.onTestFinished(() => skewer.close())
    await skewer.sync()
    expect((await skewer.session.bindTopic({ domain: 'app', topic: 'counter', module: binding.module, imports: binding.imports, initialState: { count: 99, log: [] } })).ok).toBe(true)
    await skewer.sync()
    await expect(app.joinBranch(skewed)).rejects.toThrow('BRANCH_BASE_MISMATCH:counter')
    // ...or binds it nowhere
    await expect(app.joinBranch(await child(origin))).rejects.toThrow('BRANCH_BASE_INCOMPLETE:counter')
    // The real branch joins
    const joined = await app.joinBranch(shared.genesis!)
    context.onTestFinished(() => joined.close())
    expect(await joined.query('counter', null)).toBe(4)
  }, 60_000)

  it('forwards local branches over MessageChannel via serveLogApplication / connectLogApplication', async context => {
    const { app } = await setupCounter(context)
    const ch = new MessageChannel()
    const stop = serveLogApplication(app, ch.port1, { access: 'write' })
    context.onTestFinished(() => {
      stop()
      ch.port1.close()
      ch.port2.close()
    })
    const client = await connectLogApplication(ch.port2)
    context.onTestFinished(() => client.close())

    const branch = await client.branch({ domain: 'app' })
    context.onTestFinished(() => branch.close())
    expect(branch.shared).toBe(false)
    expect((await branch.write('counter', 'add', { delta: 4, tag: 'remote-1' })).accepted).toBe(true)
    expect(branch.pending).toHaveLength(1)
    expect(await branch.query('counter', null)).toBe(4)
    expect(client.topic('counter')).toBeNull()

    const ops = await branch.publish()
    expect(ops).toHaveLength(1)
    await client.sync()
    expect((await ops[0]!.finalized()).outcome).toBe('accepted')
    expect(await client.query('counter', null)).toBe(4)
    expect(branch.pending).toHaveLength(0)
  })

  for (const kind of ['memory', 'saved', 'shared'] as const) {
    it(`retains the unpublished suffix after a failed ${kind} publication`, async context => {
      const { app } = await setupCounter(context)
      const branch = await app.branch({
        domain: 'app', follow: false, shared: kind === 'shared',
        ...(kind === 'saved' && { persist: 'partial' }),
      })
      context.onTestFinished(() => branch.destroy())
      await branch.write('counter', 'add', { tag: 'first' })
      await branch.write('counter', 'add', { tag: 'second' })
      const submit = app.submit.bind(app)
      const attempts: (string | undefined)[] = []
      const spy = vi.spyOn(app, 'submit').mockImplementation(async submission => {
        attempts.push(submission.operationId)
        if (attempts.length === 2) throw new Error('reply lost')
        return submit(submission)
      })
      try {
        await expect(branch.publish({ indices: [0, 0, 1] })).rejects.toThrow('reply lost')
        expect(branch.pending).toHaveLength(1)
        expect(branch.pending[0]!.submission.updates[0]!.input).toEqual({ tag: 'second' })
        expect(await branch.publish({ indices: [0] })).toHaveLength(1)
        expect(attempts[2]).toBe(attempts[1])
        expect(branch.pending).toHaveLength(0)
      } finally { spy.mockRestore() }
    })
  }

  it('resolves an unnamed command identically on the parent, scratchpad and durable branch', async context => {
    const { app } = await setupCounter(context)
    const intent = { updates: [{ topic: 'counter', input: { delta: 1 } }] }
    const expected = await app.simulate(intent)
    expect(expected.outcomes[0]?.command).toBe('update')
    for (const options of [{ scratchpad: true }, { persist: 'default-command' }]) {
      const branch = await app.branch({ domain: 'app', ...options })
      const simulation = await branch.simulate(intent)
      expect(simulation.states.counter).toEqual(expected.states.counter)
      expect(simulation.outcomes).toEqual(expected.outcomes)
      expect((await branch.submit(intent)).outcomes).toEqual(simulation.outcomes)
      expect(await branch.query('counter', 'log')).toEqual(['update'])
      if (branch.persisted) {
        await branch.close()
        const reopened = await app.branch({ domain: 'app', ...options })
        await reopened.rebase()
        expect(await reopened.query('counter', 'log')).toEqual(['update'])
        await reopened.destroy()
      } else {
        await expect(branch.publish()).rejects.toThrow('BRANCH_SCRATCHPAD_LOCAL_ONLY')
        await branch.close()
      }
    }
    expect(await app.query('counter', null)).toBe(0)
  })

  it('replays the recorded command of a save made before unnamed updates used the parent default', async context => {
    const { app, store } = await setupCounter(context)
    const open = () => app.branch({ domain: 'app', persist: 'previous' })
    const branch = await open()
    await branch.write('counter', 'write', { delta: 3 })
    const entry = branch.pending[0]!
    await branch.close()
    // Reproduce the old representation. The receipt names the folded
    // command, while the journal stores only the caller's unnamed input.
    await store.put(`lp/${app.logId}/branch/previous/entries`, encodeKernelCbor([{
      ...entry, submission: { updates: [{ topic: 'counter', input: { delta: 3 } }] },
    }]))
    const reopened = await open()
    expect(await reopened.query('counter', 'log')).toEqual(['write'])
    await reopened.rebase()
    expect(await reopened.query('counter', 'log')).toEqual(['write'])
    expect(reopened.pending[0]!.submission.updates[0]!.command).toBe('write')
    await reopened.destroy()
  })

  it('previews ordered batches on a local snapshot without publishing or retaining them', async context => {
    const { app } = await setupCounter(context)
    const branch = await app.branch({ domain: 'app', persist: 'preview' })
    const preview = await branch.openPreview!()
    const set = (expect: number, value: number) => preview.submit({
      updates: [{ topic: 'counter', command: 'set', input: { expect, value } }],
    })
    expect((await set(0, 2)).accepted).toBe(true)
    expect((await set(0, 3)).accepted).toBe(false)
    expect((await set(2, 4)).accepted).toBe(true)
    await preview.close()
    await expect(set(4, 5)).rejects.toThrow('BRANCH_PREVIEW_CLOSED')
    expect(branch.pending).toHaveLength(0)
    expect(await branch.query('counter', null)).toBe(0)
    await branch.close()
    await branch.destroy()
    await branch.destroy()
    expect(await app.listPersistedBranches()).toEqual([])
  })

  it('serializes concurrent private edits, refuses stale writers and reopens the committed head', async context => {
    const { app } = await setupCounter(context)
    const open = () => app.branch({ domain: 'app', persist: 'ordered' })
    const first = await open()
    const stale = await open()
    await Promise.all(['one', 'two'].map(tag => first.write('counter', 'add', { delta: 1, tag })))
    expect(await first.query('counter', 'log')).toEqual(['one', 'two'])
    await expect(stale.write('counter', 'add', { delta: 9, tag: 'lost' })).rejects.toThrow('BRANCH_PERSIST_CONFLICT')
    await expect(stale.query('counter', null)).rejects.toThrow('BRANCH_PERSIST_CONFLICT')
    await Promise.all([stale.close(), first.close()])
    const reopened = await open()
    expect(await reopened.query('counter', null)).toBe(2)
    const id = reopened.pending[0]!.factId
    await reopened.rebase()
    expect(reopened.pending[0]!.originalFactId).toBe(id)
    await reopened.destroy()
  })

  it('private persisted branches survive full close & reopen, stay isolated from host/peers, and support rollback, reset, publish, and destroy', async context => {
    const { host, owner, genesis, app } = await setupCounter(context)
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const a1 = await LogApplicationSession.open({ genesis, identity: owner, host, store, cas, syncIntervalMs: 0 })
    await a1.sync()

    // Open a private persisted branch and write two local operations.
    const b1 = await a1.branch({ domain: 'app', persist: 'private-os' })
    expect(b1.persisted).toBe(true)
    expect(b1.persistId).toBe('private-os')
    expect(b1.shared).toBe(false)
    expect((await b1.write('counter', 'add', { delta: 7, tag: 'p1' })).accepted).toBe(true)
    expect((await b1.write('counter', 'add', { delta: 5, tag: 'p2' })).accepted).toBe(true)
    expect(await b1.query('counter', null)).toBe(12)
    expect(await a1.listPersistedBranches()).toEqual([
      expect.objectContaining({ id: 'private-os', domain: 'app', entryCount: 2 }),
    ])

    // Syncing parent NEVER publishes or leaks private persisted writes to host or other peers!
    await a1.sync()
    expect(await a1.query('counter', null)).toBe(0)
    expect(await app.query('counter', null)).toBe(0)

    // Close the branch AND the entire session, then reopen on the same BytesStore.
    await b1.close()
    await a1.close()

    const a2 = await LogApplicationSession.open({ genesis, identity: owner, host, store, cas: new ContentAddressedStore({ store }), syncIntervalMs: 0 })
    context.onTestFinished(() => a2.close())
    await a2.sync()
    const b2 = await a2.branch({ domain: 'app', persist: 'private-os' })
    context.onTestFinished(() => b2.close())
    expect(await b2.query('counter', null)).toBe(12)
    expect(await b2.query('counter', 'log')).toEqual(['p1', 'p2'])
    expect(b2.pending).toHaveLength(2)

    // Rollback to index 1 persists cleanly across reopen.
    await b2.rollback(1)
    expect(await b2.query('counter', null)).toBe(7)
    expect(b2.pending).toHaveLength(1)
    await b2.close()

    const b3 = await a2.branch({ domain: 'app', persist: 'private-os' })
    context.onTestFinished(() => b3.close())
    expect(await b3.query('counter', null)).toBe(7)
    expect(b3.pending).toHaveLength(1)

    // Explicit publish promotes to parent log and clears local pending.
    const ops = await b3.publish()
    expect(ops).toHaveLength(1)
    await a2.sync()
    expect((await ops[0]!.finalized()).outcome).toBe('accepted')
    expect(await a2.query('counter', null)).toBe(7)
    expect(b3.pending).toHaveLength(0)

    // Write another private persisted entry, then reset() clears back to parent state.
    expect((await b3.write('counter', 'add', { delta: 100, tag: 'tmp' })).accepted).toBe(true)
    expect(await b3.query('counter', null)).toBe(107)
    await b3.reset()
    expect(await b3.query('counter', null)).toBe(7)
    expect(b3.pending).toHaveLength(0)

    // destroy() removes all persisted branch keys from store.
    await b3.destroy()
    expect(await a2.listPersistedBranches()).toEqual([])
    expect((await store.keys(`lp/${genesis.logId}/`))).toEqual([])
  }, 30_000)

  it('forwards private persisted branches, subscribe, rollback, reset, list, and destroy over MessageChannel', async context => {
    const { app } = await setupCounter(context)
    const ch = new MessageChannel()
    const stop = serveLogApplication(app, ch.port1, { access: 'read' })
    context.onTestFinished(() => {
      stop()
      ch.port1.close()
      ch.port2.close()
    })
    const client = await connectLogApplication(ch.port2)
    context.onTestFinished(() => client.close())

    const branch = await client.branch({ domain: 'app', persist: 'tab-private' })
    expect(branch.persisted).toBe(true)
    expect(branch.persistId).toBe('tab-private')
    let changes = 0
    const unsub = branch.subscribe(() => { changes++ })
    expect((await branch.write('counter', 'add', { delta: 3, tag: 'a' })).accepted).toBe(true)
    expect((await branch.write('counter', 'add', { delta: 4, tag: 'b' })).accepted).toBe(true)
    expect(await branch.query('counter', null)).toBe(7)
    expect(await client.listPersistedBranches()).toEqual([
      expect.objectContaining({ id: 'tab-private', domain: 'app', entryCount: 2 }),
    ])

    const preview = await branch.openPreview!()
    const update = { updates: [{ topic: 'counter', command: 'add', input: { delta: 1 } }] }
    expect((await preview.submit(update)).states.counter).toMatchObject({ count: 8 })
    expect((await preview.submit(update)).states.counter).toMatchObject({ count: 9 })
    await preview.close()
    await expect(preview.submit(update)).rejects.toMatchObject({ code: 'BRANCH_PREVIEW_CLOSED' })
    expect(await branch.query('counter', null)).toBe(7)
    expect(branch.pending).toHaveLength(2)

    const stale = await client.branch({ domain: 'app', persist: 'tab-private' })
    await branch.rollback(1)
    await expect(stale.destroy()).rejects.toMatchObject({ code: 'BRANCH_PERSIST_CONFLICT' })
    expect(await branch.query('counter', null)).toBe(3)
    expect(branch.pending).toHaveLength(1)
    await branch.reset()
    expect(await branch.query('counter', null)).toBe(0)
    expect(branch.pending).toHaveLength(0)
    await new Promise(r => setTimeout(r, 20))
    expect(changes).toBeGreaterThan(0)
    unsub()

    await branch.destroy()
    expect(await client.listPersistedBranches()).toEqual([])
  })

  it('shared branch publish promotes collaborator writes across peers', async context => {
    const { host, owner, genesis, app: alice } = await setupCounter(context)
    const bobId = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    const bob = await LogApplicationSession.open({ genesis, identity: bobId, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => bob.close())
    await bob.sync()

    const aliceBranch = await alice.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => aliceBranch.close())
    await admitPrincipal(host, aliceBranch.logId!, { admitter: owner, principalHex: bobId.publicKeyHex, role: 'writer' })
    const bobBranch = await bob.joinBranch(aliceBranch.genesis!)
    context.onTestFinished(() => bobBranch.close())

    // Bob authors on the shared branch and syncs; Alice publishes Bob's work back to parent!
    expect((await bobBranch.write('counter', 'add', { delta: 9, tag: 'from-bob' })).accepted).toBe(true)
    await bobBranch.rebase()
    const ops = await aliceBranch.publish()
    expect(ops).toHaveLength(1)
    await alice.sync()
    expect((await ops[0]!.finalized()).outcome).toBe('accepted')
    expect(await alice.query('counter', null)).toBe(9)
    expect(await alice.query('counter', 'log')).toEqual(['from-bob'])
  }, 30_000)

  it('guestElevate on private persisted branches admits instanceCommands child topics on read-only logs and still rejects unbound topics', async context => {
    const { host, owner, genesis, app: ownerApp } = await setupCounter(context)
    const mod = await putPackageDag(ownerApp.cas, {
      name: 'jobs-template',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: {
        'index.mjs': `export default {
          reduce(state, tx) {
            const items = Array.isArray(state?.items) ? state.items : []
            if (tx.payload?.id) return { ok: true, state: { items: [...items, tx.payload.id] } }
            return { ok: false, code: 'UNKNOWN' }
          },
          query(state) { return state ?? { items: [] } },
        }`,
      },
      exports: { '.': 'index.mjs' },
    }, 'public')
    const bound = await ownerApp.session.bindTopic({
      domain: 'app',
      topic: 'jobs',
      module: mod.ref,
      config: { instanceCommands: ['spawn'] },
    })
    expect(bound.ok).toBe(true)
    await ownerApp.sync()

    // Non-writer reader (no writer grant on the parent log) opens a persisted private branch.
    const guestId = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: guestId.publicKeyHex, role: 'reader' })
    const guestStore = new MemoryBytesStore()
    const guestApp = await LogApplicationSession.open({ genesis, identity: guestId, host, store: guestStore, syncIntervalMs: 0 })
    context.onTestFinished(() => guestApp.close())
    await guestApp.sync()

    const branch = await guestApp.branch({ domain: 'app', persist: 'guest-inst' })
    context.onTestFinished(() => branch.close())
    const ok = await branch.submit({ updates: [{ topic: 'jobs/job-1', command: 'spawn', input: { id: 'job-1' } }] })
    expect(ok.accepted, JSON.stringify(ok.outcomes)).toBe(true)
    expect(await branch.query('jobs/job-1', null)).toEqual({ items: ['job-1'] })

    // Unbound prefix is rejected and disallowed commands on the template prefix are still refused.
    await expect(branch.submit({ updates: [{ topic: 'unbound/job-1', command: 'spawn', input: { id: 'bad' } }] })).rejects.toThrow(/CROSS_DOMAIN_WRITE/u)
    const badCmd = await branch.submit({ updates: [{ topic: 'jobs/job-2', command: 'forbidden', input: { id: 'job-2' } }] })
    expect(badCmd.accepted).toBe(false)
    expect(badCmd.outcomes[0]?.reason).toBe('UNAUTHORIZED_DYNAMIC_TOPIC_BIND:jobs/job-2')

    // Survives reopening the persisted private branch.
    await branch.close()
    const reopened = await guestApp.branch({ domain: 'app', persist: 'guest-inst' })
    context.onTestFinished(() => reopened.close())
    expect(await reopened.query('jobs/job-1', null)).toEqual({ items: ['job-1'] })
  }, 30_000)

  it('local branch simulate returns authorTimeMs and immediately following submit reuses the previewed fold without re-executing', async context => {
    const { app } = await setupCounter(context)
    const branch = await app.branch({ domain: 'app', persist: 'sim-reuse' })
    context.onTestFinished(() => branch.close())

    // 1. Simulate without explicit authorTimeMs -> stamps and returns authorTimeMs.
    const foldsBeforeSim = app.session.costs().foldedFacts
    const sim = await branch.simulate({ updates: [{ topic: 'counter', command: 'inc', input: { delta: 7, tag: '+7' } }] })
    expect(typeof sim.authorTimeMs).toBe('number')
    expect(sim.outcomes[0]?.outcome).toBe('accepted')
    expect(sim.states.counter).toEqual({ count: 7, log: ['+7'] })
    expect(app.session.costs().foldedFacts).toBe(foldsBeforeSim + 1)
    // Branch head is still untouched after simulate.
    expect(await branch.query('counter', null)).toBe(0)

    // 2. Identical submit with returned authorTimeMs commits the cached previewed fold directly (0 extra folds).
    const foldsBeforeSub = app.session.costs().foldedFacts
    const sub = await branch.submit({
      updates: [{ topic: 'counter', command: 'inc', input: { delta: 7, tag: '+7' } }],
      ...(sim.authorTimeMs !== undefined ? { authorTimeMs: sim.authorTimeMs } : {}),
    })
    expect(sub.accepted).toBe(true)
    expect(sub.states.counter).toEqual({ count: 7, log: ['+7'] })
    expect(app.session.costs().foldedFacts).toBe(foldsBeforeSub)
    expect(await branch.query('counter', null)).toBe(7)

    // 3. A subsequent different submit after another simulate does NOT reuse a mismatched preview.
    const sim2 = await branch.simulate({ updates: [{ topic: 'counter', command: 'inc', input: { delta: 3, tag: '+3' } }], authorTimeMs: (sim.authorTimeMs ?? 0) + 10 })
    expect(sim2.states.counter).toEqual({ count: 10, log: ['+7', '+3'] })
    const foldsBeforeOther = app.session.costs().foldedFacts
    const subOther = await branch.submit({
      updates: [{ topic: 'counter', command: 'inc', input: { delta: 5, tag: '+5' } }],
      authorTimeMs: (sim.authorTimeMs ?? 0) + 10,
    })
    expect(subOther.accepted).toBe(true)
    expect(app.session.costs().foldedFacts).toBe(foldsBeforeOther + 1)
    expect(await branch.query('counter', null)).toBe(12)
  }, 30_000)
})

/** Reads the CAS node whose plain hash (no `cas:` reference, so the parts declare nothing) the input names. */
const READ_MODULE = `
import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const node = JSON.parse(get(tx.payload.hash));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { reads: [...(state?.reads ?? []), text] } };
  },
  query(state) { return state ?? null; },
};
`

describe('a branch write declares content as a log write does', () => {
  for (const variant of ['public', 'sealed'] as const) it(`a local branch submit, simulate and rebase declare \`content\`, and so does its publish; without it the read is content:undeclared on the branch and on the log alike (${variant} domain)`, async context => {
    const sealed = variant === 'sealed'
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const group = 'cd'.repeat(32), secret = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'owner',
      ...(sealed ? { initialGroups: [groupEpoch(group, secret)] } : {}),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['reader'], ...(sealed ? { privacy: { content: { group } } } : {}) }],
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    if (sealed) app.session.setGroupKey(group, 1, secret)
    await app.sync()
    const pkg = await putPackageDag(app.cas, {
      name: 'test/branch-reader',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.mjs': READ_MODULE },
      exports: { '.': 'index.mjs' },
      builtins: ['chronolog:cas'],
    }, 'public')
    expect((await app.session.bindTopic({ domain: 'app', topic: 'reader', module: pkg.ref, imports: {} })).ok).toBe(true)
    await app.sync()
    // A sealed domain's programs read the private partition
    const { hash } = await putBlobDag(app.cas, utf8('staged-bytes'), sealed ? 'private' : 'public')
    const updates = [{ topic: 'reader', command: 'read', input: { hash } }]

    const branch = await app.branch({ domain: 'app' })
    context.onTestFinished(() => branch.close())

    // Undeclared: refused on the branch, exactly as the log refuses it
    const bare = await branch.submit({ updates })
    expect(bare.accepted).toBe(false)
    expect(bare.outcomes[0]?.reason).toBe(`content:undeclared: ${hash}`)
    expect(branch.pending).toHaveLength(0)
    const bareOp = await app.submit({ operationId: 'read.bare', updates })
    expect((await bareOp.materialized()).rejectionCode).toBe(`content:undeclared: ${hash}`)

    // Declared: a preview and the write read it, and the entry keeps the declaration
    const sim = await branch.simulate({ updates, content: [hash] })
    expect(sim.outcomes[0]?.outcome).toBe('accepted')
    expect(sim.states.reader).toEqual({ reads: ['staged-bytes'] })
    const declared = await branch.submit({ updates, content: [hash] })
    expect(declared.accepted).toBe(true)
    expect(await branch.query('reader', null)).toEqual({ reads: ['staged-bytes'] })
    expect(branch.pending[0]?.submission.content).toEqual([hash])

    // A rebase replays the entry with its declaration
    expect(await branch.rebase()).toEqual({ rebased: 1, conflicts: [] })
    expect(await branch.query('reader', null)).toEqual({ reads: ['staged-bytes'] })

    // Publishing declares it on the log too (a sealed write declares content the host stores
    // encrypted, which a plaintext blob is not: that is the log's rule, not the branch's)
    if (sealed) return
    const [published] = await branch.publish()
    await app.sync()
    expect((await published!.finalized()).outcome).toBe('accepted')
    expect(await app.query('reader', null)).toEqual({ reads: ['staged-bytes'] })
  }, 30_000)
})
