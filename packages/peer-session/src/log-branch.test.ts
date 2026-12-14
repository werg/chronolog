import { describe, expect, it, type TestContext } from 'vitest'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor } from '@chronolog/materializer'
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
  const owner = createLogIdentity({ accountId: 'owner' })
  // `host-notary`: a deployed page's notary window, so a write stays provisional for minutes
  const finality = options.finality === 'none' ? 'none' : options.finality === 'host-notary' ? notaryPolicy(host.info().anchorKeyHex, { slackMs: 300_000 }) : quickFinality(host)
  const genesis = await createLog(host, { finality,
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
  })
  const app = await LogApplicationSession.open({
    genesis,
    identity: owner,
    host,
    store: new MemoryBytesStore(),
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
  return { host, owner, genesis, app }
}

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
    const owner = createLogIdentity({ accountId: 'owner' })
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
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
    const bobId = createLogIdentity({ accountId: 'bob' })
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

    // Alice publishes her shared-branch step back to the parent log
    const promoted = await shared.publish()
    expect(promoted).toHaveLength(1)
    await alice.sync()
    expect((await promoted[0]!.finalized()).outcome).toBe('accepted')
    expect(await alice.query('counter', null)).toBe(10)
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
    expect(step.outcomes).toEqual([{ topic: 'counter', command: 'add', outcome: 'accepted', reason: null, fuel: 0 }])
    expect(step.states.counter).toEqual({ count: 3, log: ['shared'] })
    expect(shared.pending.map(e => e.factId)).toEqual([step.factId])

    // A refusal names its reason and stays off the pending list
    const conflict = await shared.write('counter', 'set', { value: 1, expect: 99, tag: 'stale' })
    expect(conflict.accepted).toBe(false)
    expect(conflict.outcomes).toEqual([{ topic: 'counter', command: 'set', outcome: 'rejected', reason: 'counter:conflict', fuel: 0 }])
    expect(shared.pending).toHaveLength(1)
    expect(await shared.query('counter', null)).toBe(3)
    expect(await app.query('counter', null)).toBe(0)
  }, 30_000)

  it('starts a shared branch from what its creator shows now, a write inside the notary window included, and a participant joins from that base', async context => {
    const { host, owner, genesis, app: alice } = await setupCounter(context, { finality: 'host-notary' })
    const bobId = createLogIdentity({ accountId: 'bob' })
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

  it('never joins a branch from a base it cannot replay: a forged tail, another log\'s child or a child bound at another state is refused', async context => {
    const { host, owner, genesis, app } = await setupCounter(context, { finality: 'none' })
    await app.write('counter', 'add', { delta: 4, tag: 'base' })
    const shared = await app.branch({ domain: 'app', shared: true })
    context.onTestFinished(() => shared.close())
    const origin = shared.genesis!.origin!
    const child = (o: typeof origin) => createLog(host, { creator: owner, finality: 'none', domains: genesis.domains.map(domainOptionsOf), origin: o })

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
})
