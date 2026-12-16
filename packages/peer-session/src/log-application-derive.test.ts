import { describe, expect, it, vi, type TestContext } from 'vitest'
import { deferred } from './content-test-fixture.js'
import { isJoined } from './datalog-authority.js'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor, resetDerivationJobRunners,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import * as processRunner from '../../materializer/src/wasi-process-derive-runner.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { LogApplicationSession } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    if (tx.intent === 'guard') {
      return tx.payload.reject ? { ok: false, code: 'test:publication_refused' }
        : { ok: true, state: (state ?? 0) + 1 };
    }
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: [tx.payload.useFactId ? tx.factId : 'echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const node = JSON.parse(get(result.stdoutRef));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { count: (state?.count ?? 0) + 1, operationId: tx.operationId, opId: tx.opId, text, result } };
  },
  query(state) { return state; },
};
`

async function setup(context: TestContext, publish: boolean | 'own' = false) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'owner' })
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [
    { domain: 'os', isDefaultDomain: true, topics: ['process', 'publication'] },
  ] })
  const store = new MemoryBytesStore()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: publish } })
  context.onTestFinished(() => app.close())
  await app.sync()
  const wasm = await putBlobDag(app.cas, buildInvocationWasiProcWasm(), 'public')
  const descriptor = await putWasiProcessDescriptor(app.cas, {
    format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
    maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
  })
  const module = await putPackageDag(app.cas, {
    name: 'test/application-wasi-reducer', version: '1.0.0', runtime: 'esm-quickjs',
    files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  for (const topic of ['process', 'publication']) {
    expect((await app.session.bindTopic({ domain: 'os', topic, module: module.ref, imports: {},
      config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  }
  await app.sync()
  return { app, store, genesis, owner, host, descriptor, programHash: wasm.hash }
}

async function coldWriter(context: TestContext, fixture: Awaited<ReturnType<typeof setup>>) {
  const { genesis, owner, host, descriptor, programHash } = fixture
  const identity = createLogIdentity({ accountId: 'cold-writer' })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(),
    syncIntervalMs: 0, prefetch: false, derive: { policy: { mode: 'execute' }, attest: false },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  // A descriptor can be known without its code. Correctness cannot depend on advisory prefetch.
  await app.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
  expect(await app.cas.get(programHash, 'public')).toBeNull()
  return app
}

const updates = (stdin: string, reject = false) => [
  { topic: 'process', command: 'run', input: { stdin } },
  { topic: 'publication', command: 'guard', input: { reject } },
]

describe('application submissions with same-fact derivation claims', () => {
  it('publishes while an unrelated pull is blocked and keeps the write pending until acknowledgement', async context => {
    const { app, host } = await setup(context, 'own')
    const gate = deferred<void>(), pulling = deferred<void>()
    const ack = deferred<void>()
    const pull = host.pullAfter.bind(host)
    const send = host.submitEntries.bind(host)
    const uploads = vi.spyOn(host, 'submitEntries').mockImplementation(async (...args) => {
      await ack.promise
      return send(...args)
    })
    vi.spyOn(host, 'pullAfter').mockImplementationOnce(async (...args) => {
      pulling.resolve()
      await gate.promise
      return pull(...args)
    })
    const sync = app.sync()
    await pulling.promise
    try {
      const op = await app.submit({ operationId: 'foreground', updates: updates('foreground') })
      expect((await op.materialized()).outcome).toBe('accepted')
      // A turn is sufficient for the in-memory host. Assert directly so the
      // mutation runner distinguishes a missing send from a runner timeout.
      await new Promise(resolve => setTimeout(resolve, 0))
      expect(uploads).toHaveBeenCalledTimes(1)
      expect(app.status.pendingOperations).toBe(1)
      await app.submit({ operationId: 'foreground-next', updates: updates('next') })
      expect(app.status.pendingOperations).toBe(2)
      expect(uploads).toHaveBeenCalledTimes(1)
      ack.resolve()
      await expect.poll(() => app.status.pendingOperations, { timeout: 3000 }).toBe(0)
    } finally {
      ack.resolve()
      gate.resolve()
      await sync
    }
    expect(uploads).toHaveBeenCalledTimes(2)
    expect(await app.query('process', null)).toMatchObject({ count: 2, text: 'echo\0next' })
  })

  it('own attestation signs submissions and leaves replay of unclaimed facts silent', async context => {
    const fixture = await setup(context, 'own')
    const { app } = fixture
    const writer = await coldWriter(context, fixture)
    const other = await writer.submit({ operationId: 'other', updates: updates('foreign') })
    await writer.sync()
    await app.caughtUp()
    expect(await app.query('process', null)).toMatchObject({ text: 'echo\0foreign' })
    expect(await app.session.publishAttestations()).toBe(0)
    const own = await app.submit({ operationId: 'own', updates: updates('local') })
    const plain = await app.submit({ operationId: 'plain', updates: updates('plain'), attest: false })
    await app.sync()
    const claims = async (id: string) => extractClaimAssertions((await app.exportHistory({ factIds: [id] })).facts[0]!.fact)
    expect(await claims(other.id)).toEqual([])
    expect(await claims(own.id)).toMatchObject([{ runtime: 'wasi-proc-v2' }])
    expect(await claims(plain.id)).toEqual([])
    expect(await app.session.publishAttestations()).toBe(0)
  })

  it('uses the captured session attestation default and honors an explicit opt-out', async context => {
    const { app } = await setup(context, true)
    const first = await app.submit({ operationId: 'defaulted', updates: updates('signed') })
    const second = await app.submit({ operationId: 'opt-out', updates: updates('plain'), attest: false })
    await app.sync()
    const fact = async (id: string) => (await app.exportHistory({ factIds: [id] })).facts[0]!.fact
    expect(extractClaimAssertions(await fact(first.id))).toMatchObject([{ runtime: 'wasi-proc-v2' }])
    expect(extractClaimAssertions(await fact(second.id))).toEqual([])
  })

  it('reuses one Wasm execution across a matching explicit simulation and attested submit', async context => {
    const { app } = await setup(context, true)
    const run = vi.fn(processRunner.createWasiProcessDescriptorRunner())
    const spy = vi.spyOn(processRunner, 'createWasiProcessDescriptorRunner').mockReturnValue(run)
    // The runner is created once per thread: an earlier test in this file may have made it already
    resetDerivationJobRunners()
    context.onTestFinished(() => { spy.mockRestore(); resetDerivationJobRunners() })
    const submission = { operationId: 'simulate-and-submit', authorTimeMs: Date.now(), updates: updates('once') }
    const simulation = await app.simulate(submission)
    expect(simulation.outcomes.map(outcome => outcome.outcome)).toEqual(['accepted', 'accepted'])
    expect(simulation.states['process']).toMatchObject({ text: 'echo\0once', operationId: submission.operationId })
    expect(await app.operations.get(submission.operationId)).toBeNull()
    expect(run).toHaveBeenCalledTimes(1)
    const write = await app.submit(submission)
    expect(await write.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.query('process', null)).toEqual(simulation.states['process'])
    const fact = (await app.exportHistory({ factIds: [write.id] })).facts[0]!.fact
    expect(extractClaimAssertions(fact)).toHaveLength(1)
    expect(run).toHaveBeenCalledTimes(1)

    // Each write gets a fresh author time: one dated before a closed window is refused as late
    const other = { ...submission, operationId: 'another-write', authorTimeMs: Date.now() }
    await app.simulate(other)
    const changed = await app.submit({ ...other, updates: updates('changed') })
    expect(await changed.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(run).toHaveBeenCalledTimes(3)

    const refused = { ...submission, operationId: 'refused-write', authorTimeMs: Date.now(), updates: updates('once before refusal', true) }
    expect((await app.simulate(refused)).outcomes.some(outcome => outcome.reason === 'test:publication_refused')).toBe(true)
    expect(await (await app.submit(refused)).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'test:publication_refused' })
    expect(run).toHaveBeenCalledTimes(4)
  })

  it('reuses the run of a simulation without ids by the submit right after it, and runs again once anything was written in between', async context => {
    const { app } = await setup(context, true)
    const run = vi.fn(processRunner.createWasiProcessDescriptorRunner())
    const spy = vi.spyOn(processRunner, 'createWasiProcessDescriptorRunner').mockReturnValue(run)
    context.onTestFinished(() => { spy.mockRestore() })
    const simulation = await app.simulate({ updates: updates('implicit') })
    expect(simulation.operationId).toMatch(/^sim\./u)
    expect(run).toHaveBeenCalledTimes(1)
    const write = await app.submit({ updates: updates('implicit') })
    expect(await write.finalized()).toMatchObject({ outcome: 'accepted' })
    // The same request: its run answered the write, and the state is what the simulation showed
    expect(run).toHaveBeenCalledTimes(1)
    expect(await app.query('process', null)).toEqual(simulation.states['process'])
    expect(await app.operations.get(simulation.operationId!)).not.toBeNull()

    // A write in between: the simulation's time no longer sorts last, so the submit is a new request
    const stale = await app.simulate({ updates: updates('stale') })
    expect(run).toHaveBeenCalledTimes(2)
    expect(await (await app.submit({ updates: updates('between') })).finalized()).toMatchObject({ outcome: 'accepted' })
    const after = await app.submit({ updates: updates('stale') })
    expect(await after.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.operations.get(stale.operationId!)).toBeNull()
    expect(run).toHaveBeenCalledTimes(4)
    // Other updates than simulated: no reuse either
    await app.simulate({ updates: updates('one') })
    expect(await (await app.submit({ updates: updates('two') })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(run).toHaveBeenCalledTimes(6)

    // Reserving a later time on the session leaves the application simulation in place.
    // Even an identical submit must now choose a fresh operation and time.
    const reserved = await app.simulate({ updates: updates('reserved') })
    app.session.nextAuthorTime('os')
    expect(await (await app.submit({ updates: updates('reserved') })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.operations.get(reserved.operationId!)).toBeNull()
  })

  it('refuses evidence that would change the invocation, without recording a fact or consuming the operation ID', async context => {
    const { app } = await setup(context, true)
    const submission = { operationId: 'stable-request', attest: true }
    await expect(app.submit({ ...submission, updates: [
      { topic: 'process', command: 'run', input: { stdin: 'abc', useFactId: true } },
    ] })).rejects.toThrow('ATTESTATION_REQUEST_CHANGED')
    expect(await app.operations.get(submission.operationId)).toBeNull()
    expect(await app.query('process', null)).toBeNull()
    // Both attempts executed. Neither is attested by the refused fact.
    expect(await app.session.publishAttestations()).toBe(2)
    expect(await app.session.publishAttestations()).toBe(0)
    const retry = await app.submit({ ...submission, updates: updates('stable') })
    expect(await app.session.publishAttestations()).toBe(0)
    await app.sync()
    expect(await retry.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0stable' })
  })

  it('keeps same-domain simulation answers out of a preflight stalled on a cold program', async context => {
    const fixture = await setup(context)
    const app = await coldWriter(context, fixture)
    const candidate = await app.session.openCandidate('os')
    const { host, programHash } = fixture
    const getContent = host.getContent.bind(host)
    let simulated: Promise<unknown> | undefined
    let programFetches = 0
    const hook = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      if (hashes.includes(programHash)) programFetches++
      if (simulated === undefined && hashes.includes(programHash)) {
        // A simulation while the preflight waits for the program: it waits on the same request
        simulated = candidate.simulate(updates('simulation')).then(run => run.topicState('process'))
        await new Promise(resolve => setTimeout(resolve, 10))
      }
      return getContent(logId, hashes, options)
    })
    context.onTestFinished(() => hook.mockRestore())
    const operation = await app.submit({ operationId: 'isolated', updates: updates('author'), attest: true })
    expect(await simulated).toMatchObject({ text: 'echo\0simulation' })
    expect(programFetches).toBe(1)
    await app.sync()
    const fact = (await app.exportHistory({ factIds: [operation.id] })).facts[0]!.fact
    expect(extractClaimAssertions(fact)).toHaveLength(1)
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0author' })
  })

  it('hydrates a cold author\'s pinned program before attesting the first command', async context => {
    const fixture = await setup(context)
    const app = await coldWriter(context, fixture)
    const operation = await app.submit({ operationId: 'cold-author', updates: updates('cold'), attest: true })
    expect(await app.cas.get(fixture.programHash, 'public')).not.toBeNull()
    await app.sync()
    expect(await operation.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0cold' })
    expect(await app.query('publication', null)).toBe(1)
    const fact = (await app.exportHistory({ factIds: [operation.id] })).facts[0]!.fact
    expect(extractClaimAssertions(fact)).toMatchObject([{ kind: 'execution', runtime: 'wasi-proc-v2' }])
    expect(extractClaimAssertions(fact)).toHaveLength(1)
    expect(app.builtins.progress('chronolog:machine').phase).toBe('idle')
    expect(app.builtins.progress('chronolog:sqlite').phase).toBe('idle')
  })

  it('authors nothing while a preflight program is unavailable, then retries once content returns', async context => {
    const fixture = await setup(context)
    const app = await coldWriter(context, fixture)
    const { host, programHash } = fixture
    const getContent = host.getContent.bind(host)
    const missing = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      const answer = await getContent(logId, hashes, options)
      return { nodes: answer.nodes.filter(node => node.hash !== programHash),
        absent: [...answer.absent, ...hashes.filter(hash => hash === programHash)] }
    })
    context.onTestFinished(() => missing.mockRestore())
    const submission = { operationId: 'waiting-author', updates: updates('after recovery'), attest: true }
    await expect(app.submit(submission)).rejects.toMatchObject({
      code: 'FOLD_INTERRUPTED', reason: 'missing-content', missing: [programHash],
    })
    expect(missing.mock.calls.flatMap(([, hashes]) => hashes).filter(hash => hash === programHash)).toHaveLength(1)
    expect(await app.operations.get(submission.operationId)).toBeNull()
    expect(app.history({ topics: ['process'], limit: 32 }).commands).toEqual([])
    expect(await app.query('process', null)).toBeNull()
    expect(await app.query('publication', null)).toBeNull()
    missing.mockRestore()

    const operation = await app.submit(submission)
    await app.sync()
    expect((await operation.finalized()).outcome).toBe('accepted')
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0after recovery' })
    expect(app.history({ topics: ['process'], limit: 32 }).commands).toHaveLength(1)
  })

  it('attests once, finalizes both parts, and retains the original write across concurrent retries and reopen', async context => {
    const { app, store, genesis, owner, host } = await setup(context)
    app.setOnline(false)
    const submission = { operationId: 'attested-command', updates: updates('original'), attest: true }
    const [first, concurrent] = await Promise.all([
      app.submit(submission),
      app.submit({ ...submission, updates: updates('ignored concurrent retry'), attest: false }),
    ])
    expect(concurrent.id).toBe(first.id)
    expect(await first.inspect()).toMatchObject({ finalized: false, materialized: { outcome: 'accepted' } })
    expect(await app.query('process', null)).toMatchObject({ count: 1, operationId: submission.operationId, text: 'echo\0original' })
    expect(await app.query('publication', null)).toBe(1)

    app.setOnline(true)
    await app.sync()
    expect(await first.finalized()).toMatchObject({ opId: first.id, outcome: 'accepted', rejectionCode: null })
    expect(await concurrent.finalized()).toMatchObject({ opId: first.id, outcome: 'accepted', rejectionCode: null })
    expect(app.session.finalCommand('os', first.id)?.parts.map(part => part.outcome)).toEqual(['accepted', 'accepted'])
    const original = (await app.exportHistory({ factIds: [first.id] })).facts[0]!.fact
    expect(original.parts.filter(part => part.kind === 'command')).toHaveLength(2)
    expect(extractClaimAssertions(original)).toMatchObject([{ kind: 'execution', runtime: 'wasi-proc-v2' }])
    expect(extractClaimAssertions(original)).toHaveLength(1)
    expect(app.builtins.progress('chronolog:machine').phase).toBe('idle')
    expect(app.builtins.progress('chronolog:sqlite').phase).toBe('idle')
    const expected = await app.query('process', null)

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host,
      store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.publicKeyHex]), threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual(expected)
    await reader.close()

    await app.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    context.onTestFinished(() => reopened.close())
    await reopened.sync()
    const retry = await reopened.submit({ ...submission, updates: updates('ignored durable retry'), attest: false })
    expect(retry.id).toBe(first.id)
    expect(await retry.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(await reopened.query('process', null)).toEqual(expected)
    expect(await reopened.query('publication', null)).toBe(1)
    expect((await reopened.exportHistory({ factIds: [retry.id] })).facts[0]!.fact).toEqual(original)

    // Attestation is evidence policy, not a second operation identity. Opting in on a retry
    // of an unattested write must likewise return that original signed fact unchanged.
    const plain = await reopened.submit({ operationId: 'plain-command', updates: updates('plain') })
    await reopened.sync()
    expect((await plain.finalized()).outcome).toBe('accepted')
    const optedInRetry = await reopened.submit({ operationId: 'plain-command', updates: updates('ignored'), attest: true })
    expect(optedInRetry.id).toBe(plain.id)
    const plainFact = (await reopened.exportHistory({ factIds: [plain.id] })).facts[0]!.fact
    expect(extractClaimAssertions(plainFact)).toEqual([])
    expect(await reopened.query('process', null)).toMatchObject({ count: 2, text: 'echo\0plain' })
    expect(await reopened.query('publication', null)).toBe(2)
  }, 30_000)

  it('finalizes an attested atomic write with the actual refusing part code and preserves both predecessor states', async context => {
    const { app } = await setup(context)
    const accepted = await app.submit({ operationId: 'before', updates: updates('before'), attest: true })
    await app.sync()
    expect((await accepted.finalized()).outcome).toBe('accepted')
    const before = await app.query('process', null)

    const refused = await app.submit({ operationId: 'refused', updates: updates('must not become state', true), attest: true })
    await app.sync()
    expect(await refused.finalized()).toMatchObject({
      opId: refused.id, outcome: 'rejected', rejectionCode: 'test:publication_refused',
    })
    expect(app.session.finalCommand('os', refused.id)?.parts).toMatchObject([
      { outcome: 'rejected', reason: 'ATOMIC_FACT_ROLLED_BACK' },
      { outcome: 'rejected', reason: 'test:publication_refused' },
    ])
    expect(await app.query('process', null)).toEqual(before)
    expect(await app.query('publication', null)).toBe(1)
    const retry = await app.submit({ operationId: 'refused', updates: updates('cannot replace the refusal'), attest: false })
    expect(retry.id).toBe(refused.id)
    expect(await retry.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'test:publication_refused' })
    expect(await app.query('process', null)).toEqual(before)
  }, 30_000)

  it('a cold trust replica fetches eligible claim nodes instead of re-executing the derivation', async context => {
    const { app, genesis, host, owner, descriptor, programHash } = await setup(context)
    const first = await app.submit({ operationId: 'attested-trust', updates: updates('hello trust'), attest: true })
    await app.sync()
    expect((await first.finalized()).outcome).toBe('accepted')
    const expected = await app.query('process', null)

    const bob = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'trust', trustedSigners: new Set([owner.publicKeyHex]), threshold: 1 } },
    })
    context.onTestFinished(() => bob.close())
    await bob.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await bob.sync()
    expect(bob.session.interruptedFolds.size).toBe(0)
    expect(await bob.query('process', null)).toEqual(expected)
    // Bob took the claim without fetching or executing the derivation's program binary
    expect(await bob.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)

  it('supports wildcard trustedSigners: "*" in trust mode (submitter-attested pages)', async context => {
    const { app, genesis, host, descriptor, programHash } = await setup(context)
    const first = await app.submit({ operationId: 'attested-wildcard', updates: updates('hello wildcard'), attest: true })
    await app.sync()
    expect((await first.finalized()).outcome).toBe('accepted')
    const expected = await app.query('process', null)

    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 }, attest: true },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual(expected)
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)

  it('attest: "deferred" enqueues command intents immediately without blocking on execution and publishes claims asynchronously', async context => {
    const { app, genesis, host, owner, descriptor, programHash } = await setup(context, false)
    // 1. Submit two concurrent shared-machine commands via the deferred fast path:
    //    neither blocks on local derivation execution or carries inline execution claims.
    const first = await app.submit({ operationId: 'deferred-1', updates: updates('first deferred'), attest: 'deferred' })
    const second = await app.submit({ operationId: 'deferred-2', updates: updates('second deferred'), attest: 'deferred' })
    // Neither has folded provisionally yet — zero local execution latency on submit()!
    expect((await first.inspect()).materialized).toBeNull()
    expect((await second.inspect()).materialized).toBeNull()
    expect(await app.query('process', null)).toBeNull()

    // 2. Sync sequences both intents immediately, folds once in final settled order, and
    //    automatically publishes their execution claims via publishAttestations().
    await app.sync()
    expect((await first.finalized()).outcome).toBe('accepted')
    expect((await second.finalized()).outcome).toBe('accepted')
    const expected = await app.query('process', null)
    expect(expected).toMatchObject({ count: 2, text: 'echo\0second deferred' })

    // The original intent facts themselves carried ZERO inline claims (fast path!).
    const firstFact = (await app.exportHistory({ factIds: [first.id] })).facts[0]!.fact
    expect(extractClaimAssertions(firstFact)).toEqual([])

    // 3. A cold claims-only trusting replica converges from the deferred claim fact with ZERO execution!
    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.publicKeyHex]), threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual(expected)
    expect(await reader.cas.get(programHash, 'public')).toBeNull()

    // 4. A signed-in guest writer can also use attest: 'deferred': the page's default grant gives
    // `@signed-in` the writer role (read, write, decide), so a signed-in guest decides derivations
    expect(app.grants()).toContainEqual({ subject: SIGNED_IN, role: 'writer', target: 'page' })
    await app.sync()
    const guestId = createLogIdentity()
    const guestApp = await LogApplicationSession.open({
      genesis,
      identity: guestId,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 }, attest: 'deferred' },
    })
    context.onTestFinished(() => guestApp.close())
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: guestId.publicKeyHex, accountId: 'acct:guest-fast', issuedAtMs: Date.now() })
    guestApp.writeAsGuest({ accountId: 'acct:guest-fast', attestation: att })
    await guestApp.sync()
    const guestOp = await guestApp.submit({ operationId: 'deferred-guest', updates: updates('guest deferred') })
    expect((await guestOp.inspect()).materialized).toBeNull()
    await guestApp.sync()
    expect((await guestOp.finalized()).outcome).toBe('accepted')

    const readerAny = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
    })
    context.onTestFinished(() => readerAny.close())
    await readerAny.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await readerAny.sync()
    expect(readerAny.session.interruptedFolds.size).toBe(0)
    expect(await readerAny.query('process', null)).toMatchObject({ count: 3, text: 'echo\0guest deferred' })
    expect(await readerAny.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)
})

describe('who decides derivations: the decide capability', () => {
  it('a role without decide lets anonymous guests write but not decide, even under trustedSigners: "*"', async context => {
    const { app, genesis, host, descriptor, programHash } = await setup(context, true)

    // Allow anonymous guests to write commands to the log, WITHOUT decide: a role of read and write only
    await app.defineRole('poster', { label: 'Can post', caps: ['read', 'write'] })
    await app.grant({ subject: ANYONE, role: 'poster' })
    await app.sync()

    const anonId = createLogIdentity()
    const anonApp = await LogApplicationSession.open({
      genesis,
      identity: anonId,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()

    // Anonymous guest can still submit the command, but its session will NOT attach an unauthorized claim.
    const anonOp = await anonApp.submit({ operationId: 'anon-cmd', updates: updates('from anon'), attest: true })
    await anonApp.sync()
    expect((await anonOp.finalized()).outcome).toBe('accepted')

    // A claims-only reader with trustedSigners: '*' refuses to settle on an anonymous guest's work until an authorized decider attests it.
    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    expect(reader.session.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // A key that has not joined, writing on the open page, is refused an execution claim at ingress.
    // (The visitor above has joined: a member's fact is taken, and replicas ignore a claim it may not
    // sign, as the next test shows.)
    const forger = createLogIdentity()
    const { signFact } = await import('@chronolog/kernel')
    const { buildClaimPart } = await import('@chronolog/derivations')
    const forgedFact = signFact({
      v: 1,
      author: forger.publicKey,
      authorTime: Date.now(),
      target: { kind: 'log', logId: genesis.logId },
      label: 'public',
      parts: [
        { kind: 'command', topic: 'process', command: 'run', input: { stdin: 'forged' } },
        buildClaimPart({
          kind: 'execution',
          derivationHash: 'a'.repeat(64),
          outputRoot: casRef(programHash),
          runtime: 'wasi-proc-v2',
          intentId: 'b'.repeat(64),
          context: { reads: casRef(programHash) },
        }),
      ],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, forger.signingSeed)
    const ingress = await host.submitEntry(genesis.logId, { domain: 'os', publicFact: forgedFact })
    expect(ingress).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    // Once an authorized writer/owner attests, the claims-only reader converges with zero execution.
    await app.sync()
    await app.session.publishAttestations()
    await app.sync()
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from anon' })
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)

  it('a visitor joined under a role with decide attests; once the role loses decide, replicas no longer take its claim, as ingress would not', async context => {
    // The owner publishes no claims: only the visitor's can settle a claims-only replica
    const { app, genesis, host, descriptor } = await setup(context)
    await app.defineRole('poster-decider', { label: 'Can post and decide', caps: ['decide', 'read', 'write'] })
    await app.grant({ subject: ANYONE, role: 'poster-decider' })
    await app.sync()

    // The visitor's first write joins the open page, and it attests its own command
    const visitorApp = await LogApplicationSession.open({
      genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => visitorApp.close())
    await visitorApp.sync()
    const op = await visitorApp.submit({ operationId: 'visitor-cmd', updates: updates('from visitor'), attest: true })
    await visitorApp.sync()
    expect((await op.finalized()).outcome).toBe('accepted')
    await visitorApp.joining
    await app.sync()
    expect(isJoined(app.session.authority!.latest().registers, visitorApp.publicKeyHex)).toBe(true)

    const claimsReader = async () => {
      const reader = await LogApplicationSession.open({
        genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false,
        derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
      })
      context.onTestFinished(() => reader.close())
      await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
      await reader.sync()
      return reader
    }
    // While its role decides, a claims-only replica settles on the visitor's claim
    const before = await claimsReader()
    expect(before.session.interruptedFolds.size).toBe(0)
    expect(await before.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from visitor' })

    // The role loses decide: the claim, held on the log, no longer counts on any replica
    await app.defineRole('poster-decider', { label: 'Can post', caps: ['read', 'write'] })
    await app.sync()
    const after = await claimsReader()
    expect(after.session.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')
  }, 30_000)

  it('enforces tightening (decide for admins only) and explicit opt-in for free-for-all anonymous public demos', async context => {
    const { app, genesis, host, owner, descriptor, programHash } = await setup(context, true)
    const writer = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })

    // Restrict derivation decisions to admins only: the writer role no longer gives decide
    await app.defineRole('writer', { label: 'Can edit', caps: ['read', 'write'] })
    await app.sync()
    expect(app.roles().find(r => r.name === 'writer')?.caps).toEqual(['read', 'write'])

    const writerApp = await LogApplicationSession.open({
      genesis,
      identity: writer,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => writerApp.close())
    await writerApp.sync()
    const wOp = await writerApp.submit({ operationId: 'writer-cmd', updates: updates('from writer'), attest: true })
    await writerApp.sync()
    expect((await wOp.finalized()).outcome).toBe('accepted')

    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    // The writer no longer decides!
    expect(reader.session.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // The owner attests wOp, so the reader advances past it.
    await app.sync()
    await app.session.publishAttestations()
    await app.sync()
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from writer' })

    // Now open up for a free-for-all public demo: anyone writes and decides
    await app.defineRole('demo', { label: 'Demo', caps: ['decide', 'read', 'write'] })
    await app.grant({ subject: ANYONE, role: 'demo' })
    await app.sync()

    // Now an anonymous guest's own claim decides derivations for trustedSigners: '*' readers!
    const anonApp = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()
    const demoOp = await anonApp.submit({ operationId: 'demo-anon-cmd', updates: updates('free for all'), attest: true })
    await anonApp.sync()
    expect((await demoOp.finalized()).outcome).toBe('accepted')

    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toMatchObject({ count: 2, text: 'echo\0free for all' })
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)

  it('keeps family-targeted attested writes valid by emitting execution claims as a companion log-targeted fact', async context => {
    const { genesis, host, owner, descriptor, programHash } = await setup(context, true)

    // Public pages default to writeTarget: 'family' so commands follow across forks.
    const device = new MemoryBytesStore()
    const familyApp = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: device,
      syncIntervalMs: 0,
      writeTarget: 'family',
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => familyApp.close())
    await familyApp.sync()
    const observed: number[][] = []
    const batches = vi.spyOn(device, 'putMany')
    const stop = familyApp.session.onPeerFacts(event => {
      if (event.source === 'author' && event.domain === 'os') observed.push([event.factIds.length, familyApp.session.pendingCount])
    })

    // Inline assertions on a family-targeted fact would fail CODEC_ASSERTION_NON_LOG_TARGET.
    // The session must keep the command fact cleanly family-targeted and queue its claims
    // as a separate strictly log-targeted assertion fact in the same sync batch.
    let op: Awaited<ReturnType<typeof familyApp.submit>> | undefined
    let submitError: unknown = null
    try {
      op = await familyApp.submit({
        operationId: 'family-attested-cmd',
        updates: updates('from family target'),
        attest: true,
      })
    } catch (err) {
      submitError = err
    }
    expect(submitError).toBeNull()
    // The companion claim is queued with the command, not left to the fold's later publication:
    // a sync pushes both at once, so no reader sees the command without its claim
    stop()
    expect(observed).toEqual([[2, 2]])
    expect(batches.mock.calls.some(([rows]) => rows.some(r => r.key.includes('/own/')) && rows.some(r => r.key.includes('/fact-op/')) && rows.some(r => r.key.includes('/op/')))).toBe(true)
    expect(batches.mock.calls.map(([rows]) => rows.filter(row => row.key.includes('/o/')).length)).toContain(2)
    expect(familyApp.session.pendingCount).toBe(2)
    await familyApp.sync()
    expect((await op!.finalized()).outcome).toBe('accepted')
    expect(await familyApp.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from family target' })

    const pulled = await host.pullAfter(genesis.logId, 'os', '')
    const facts = pulled.entries.map(e => e.publicFact).filter((f): f is NonNullable<typeof f> => f !== undefined)
    const cmdFact = facts.find(f => f.parts.some(p => p.kind === 'command' && p.topic === 'process'))
    const claimFact = facts.find(f => f.parts.some(p => p.kind === 'assertion' && p.relation === 'claim'))
    expect(cmdFact?.target.kind).toBe('family')
    expect(cmdFact?.parts.some(p => p.kind === 'assertion')).toBe(false)
    expect(claimFact?.target).toEqual({ kind: 'log', logId: genesis.logId })

    // A claims-only reader pulling the log converges with zero local execution!
    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from family target' })
    expect(await reader.cas.get(programHash, 'public')).toBeNull()

    // Deferred attestation on family-targeted writes also stays valid and converges.
    const deferredOp = await familyApp.submit({
      operationId: 'family-deferred-cmd',
      updates: updates('from deferred family'),
      attest: 'deferred',
    })
    await familyApp.sync()
    expect((await deferredOp.finalized()).outcome).toBe('accepted')
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toMatchObject({ count: 2, text: 'echo\0from deferred family' })
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)
})
