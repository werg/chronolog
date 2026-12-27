import { claimsAbout, handIn, said, written } from './entries.fixture.js'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { deferred } from './content-test-fixture.js'
import { isJoined } from './datalog-authority.js'
import {
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, putWasiProcV3Descriptor,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import * as wasi from '../../materializer/src/wasi-proc-v3.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { ANYONE } from '@chronolog/authority'
import { LogApplicationSession } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { claimsIn } from '@chronolog/derivations'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly voterId: string } }) => notaryPolicy(service.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 })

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
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: [tx.payload.useFactId ? tx.factId : 'echo'], stdinRef: stdin, intentId: tx.opId, timeMs: tx.clockMs }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const text = result.stdout;
    return { ok: true, state: { count: (state?.count ?? 0) + 1, operationId: tx.operationId, opId: tx.opId, text, result } };
  },
  query(state) { return state; },
};
`

async function setup(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, creatorAccountId: 'owner' })
  const store = new MemoryBytesStore()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, derive: { policy: { mode: 'execute' } } })
  context.onTestFinished(() => app.close())
  await app.sync()
  const wasm = await putBlobDag(app.cas, buildInvocationWasiProcWasm(), 'public')
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(wasm.hash),
    maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
  })
  const module = await putPackageDag(app.cas, {
    name: 'test/application-wasi-reducer', version: '1.0.0', runtime: 'esm-quickjs',
    files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  for (const topic of ['process', 'publication']) {
    expect((await app.session.bindTopic({ topic, module: module.ref, imports: {},
      config: { clockBehindMs: 60_000, derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  }
  await app.sync()
  return { app, store, genesis, owner, host, descriptor, programHash: wasm.hash }
}

async function coldWriter(context: TestContext, fixture: Awaited<ReturnType<typeof setup>>) {
  const { genesis, owner, host, descriptor, programHash } = fixture
  const identity = createLogIdentity()
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: identity.id, role: 'writer' })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(),
    syncIntervalMs: 0, prefetch: false, derive: { policy: { mode: 'execute' } },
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

describe('application submissions whose runs are claimed', () => {
  it('publishes while an unrelated pull is blocked and keeps the write pending until acknowledgement', async context => {
    const { app, host } = await setup(context)
    const gate = deferred<void>(), pulling = deferred<void>()
    const ack = deferred<void>()
    const news = host.newsSince.bind(host)
    const send = host.submitEntries.bind(host)
    const uploads = vi.spyOn(host, 'submitEntries').mockImplementation(async (...args) => {
      await ack.promise
      return send(...args)
    })
    vi.spyOn(host, 'newsSince').mockImplementationOnce(async (...args) => {
      pulling.resolve()
      await gate.promise
      return news(...args)
    })
    const sync = app.sync()
    await pulling.promise
    try {
      const op = await app.submit({ operationId: 'foreground', updates: updates('foreground') })
      expect((await op.materialized()).outcome).toBe('accepted')
      // A turn is sufficient for the in-memory host. Assert directly, so a
      // missing send fails here and not as a timeout.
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
    // The second write
    expect(uploads).toHaveBeenCalledTimes(2)
    expect(await app.query('process', null)).toMatchObject({ count: 2, text: 'echo\0next' })
  })

  it('claims what it ran for others as for itself, each once', async context => {
    const fixture = await setup(context)
    const { app } = fixture
    const writer = await coldWriter(context, fixture)
    const other = await writer.submit({ operationId: 'other', updates: updates('foreign') })
    await writer.sync()
    await app.caughtUp()
    expect(await app.query('process', null)).toMatchObject({ text: 'echo\0foreign' })
    expect(await app.session.publishAttestations()).toBe(1)
    const own = await app.submit({ operationId: 'own', updates: updates('local') })
    await app.session.publishAttestations()
    await app.sync()
    const claims = (id: string) => claimsAbout(app.session, '/', id)
    expect(claims(other.id)).toMatchObject([{ runtime: 'wasi-proc-v3' }])
    expect(claims(own.id)).toMatchObject([{ runtime: 'wasi-proc-v3' }])
    expect(await app.session.publishAttestations()).toBe(0)
  })

  it('a draft runs once on each device, and the entry it becomes runs no more', async context => {
    const fixture = await setup(context), { app } = fixture, other = await coldWriter(context, fixture)
    await other.query('process', null)
    const run = vi.spyOn(wasi, 'executeWasiProcV3')
    context.onTestFinished(() => { run.mockRestore() })
    const draft = app.draft({ updates: updates('typed') }), says = app.drafts.list()[0]!
    const seen = await app.drafts.view()
    expect(await seen.query('process', null)).toMatchObject({ count: 1, text: 'echo\0typed' })
    expect(run).toHaveBeenCalledTimes(1)
    const there = await other.session.withDrafts('/', [{ by: app.id, says: { domain: '/', request: draft.operationId, atMs: says.atMs, commands: says.updates, notes: [], expects: [], content: [], family: false } }])
    expect(await there.query('process', null)).toEqual(await seen.query('process', null))
    expect(run).toHaveBeenCalledTimes(2)
    const written = await draft.end()
    expect(await written.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.query('process', null)).toEqual(await seen.query('process', null))
    await app.sync()
    await other.sync()
    expect(await other.query('process', null)).toEqual(await seen.query('process', null))
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('reuses one Wasm execution across a matching explicit simulation and attested submit', async context => {
    const { app } = await setup(context)
    const run = vi.spyOn(wasi, 'executeWasiProcV3')
    context.onTestFinished(() => { run.mockRestore() })
    const submission = { operationId: 'simulate-and-submit', authorTimeMs: Date.now(), updates: updates('once') }
    const simulation = await app.simulate({ ...submission, states: ['process'] })
    expect(simulation.outcomes.map(outcome => outcome.outcome)).toEqual(['accepted', 'accepted'])
    expect(simulation.states['process']).toMatchObject({ text: 'echo\0once', operationId: submission.operationId })
    expect(await app.operations.get(submission.operationId)).toBeNull()
    expect(run).toHaveBeenCalledTimes(1)
    const write = await app.submit(submission)
    expect(await write.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.query('process', null)).toEqual(simulation.states['process'])
    await app.session.publishAttestations()
    await app.sync()
    expect(claimsAbout(app.session, '/', write.id)).toHaveLength(1)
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

  it('a simulation is submitted as itself: several may wait, whatever is written in between, and each that still holds runs nothing again', async context => {
    const { app } = await setup(context)
    const run = vi.spyOn(wasi, 'executeWasiProcV3')
    context.onTestFinished(() => { run.mockRestore() })
    const one = { updates: updates('one') }, two = { updates: updates('two') }
    const first = await app.simulate(one), second = await app.simulate({ ...two, states: ['process'] })
    expect(first.operationId).toMatch(/^sim\./u)
    expect(run).toHaveBeenCalledTimes(2)
    const op = await app.submit({ ...two, operationId: second.operationId })
    expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(run).toHaveBeenCalledTimes(2)
    expect(await app.query('process', null)).toEqual(second.states['process'])
    // Twice is once
    expect((await app.submit({ ...two, operationId: second.operationId })).id).toBe(op.id)

    // The other's program runs by nothing that has changed
    expect(await (await app.submit({ ...one, operationId: first.operationId })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(run).toHaveBeenCalledTimes(2)
    expect(await app.query('process', null)).toMatchObject({ count: 2, text: 'echo\0one', operationId: first.operationId })
    // Without it, it is another write
    expect(await (await app.submit(one)).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(run).toHaveBeenCalledTimes(3)
  })

  it('keeps same-domain simulation answers out of a write stalled on a cold program', async context => {
    const fixture = await setup(context)
    const app = await coldWriter(context, fixture)
    const candidate = await app.session.openCandidate()
    const { host, programHash } = fixture
    const getContent = host.getContent.bind(host)
    let simulated: Promise<unknown> | undefined
    let programFetches = 0
    const hook = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      if (hashes.includes(programHash)) programFetches++
      if (simulated === undefined && hashes.includes(programHash)) {
        // A simulation while the write waits for the program: it waits on the same request
        simulated = candidate.simulate(updates('simulation')).then(run => run.topicState('process'))
        await new Promise(resolve => setTimeout(resolve, 10))
      }
      return getContent(logId, hashes, options)
    })
    context.onTestFinished(() => hook.mockRestore())
    const operation = await app.submit({ operationId: 'isolated', updates: updates('author') })
    expect(await simulated).toMatchObject({ text: 'echo\0simulation' })
    expect(programFetches).toBe(1)
    await app.session.publishAttestations()
    expect(claimsAbout(app.session, '/', operation.id)).toHaveLength(1)
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0author' })
  })

  it('sends a write whose program is unavailable here, and folds it once the content returns', async context => {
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
    const submission = { operationId: 'waiting-author', updates: updates('after recovery') }
    const operation = await app.submit(submission)
    expect((await operation.inspect()).materialized).toBeNull()
    expect(app.session.interruptedFolds.get('/')).toMatchObject({ reason: 'missing-content' })
    expect(await app.query('process', null)).toBeNull()
    // Others can run it meanwhile
    await vi.waitFor(async () => {
      await fixture.app.sync()
      expect(await fixture.app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0after recovery' })
    }, { timeout: 5_000 })
    missing.mockRestore()

    expect((await app.submit(submission)).id).toBe(operation.id)
    await app.sync()
    expect((await operation.finalized()).outcome).toBe('accepted')
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0after recovery' })
    expect((await app.history({ topics: ['process'], limit: 32 })).commands).toHaveLength(1)
    // The wait changed nothing about what this device owes to those who were away
    await app.session.publishAttestations()
    expect(claimsAbout(app.session, '/', operation.id)).toHaveLength(1)
  })

  it('is with its peers and the service while its program still runs here', async context => {
    const { app, host } = await setup(context), started = deferred<void>(), gate = deferred<void>(), given: string[] = []
    const execute = wasi.executeWasiProcV3
    const run = vi.spyOn(wasi, 'executeWasiProcV3').mockImplementation(async (...args) => { started.resolve(); await gate.promise; return execute(...args) })
    const sent = vi.spyOn(host, 'submitEntries')
    context.onTestFinished(() => { gate.resolve(); run.mockRestore(); sent.mockRestore() })
    context.onTestFinished(app.session.onPeerFacts(event => { if (event.source === 'author' && event.domain === '/') given.push(...event.copies) }))
    // A sync is going on, as in a page that is open
    const news = host.newsSince.bind(host), pulling = deferred<void>(), pulled = deferred<void>()
    vi.spyOn(host, 'newsSince').mockImplementationOnce(async (...args) => { pulling.resolve(); await pulled.promise; return news(...args) })
    const syncing = app.sync()
    await pulling.promise
    const submitting = app.submit({ operationId: 'at-once', updates: updates('at once') })
    await started.promise
    await vi.waitFor(() => { expect(sent).toHaveBeenCalledTimes(1) })
    expect(given).toHaveLength(1)
    const stored = await host.pullAfter(app.logId, '/', '')
    expect(stored.entries.map(e => said(e.entry!)).filter(e => e.commands.some(c => c.topic === 'process'))).toMatchObject([{ request: { id: 'at-once' }, notes: [] }])
    gate.resolve()
    const op = await submitting
    // Who wrote it reads it as soon as `submit` answers
    expect(await app.query('process', null)).toMatchObject({ count: 1, text: 'echo\0at once' })
    pulled.resolve()
    await syncing
    await app.session.publishAttestations()
    expect(claimsAbout(app.session, '/', op.id)).toHaveLength(1)
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('attests once, finalizes both parts, and retains the original write across concurrent retries and reopen', async context => {
    const { app, store, genesis, owner, host } = await setup(context)
    app.setOnline(false)
    const submission = { operationId: 'attested-command', updates: updates('original') }
    const [first, concurrent] = await Promise.all([
      app.submit(submission),
      app.submit({ ...submission, updates: updates('ignored concurrent retry') }),
    ])
    expect(concurrent.id).toBe(first.id)
    expect(await first.inspect()).toMatchObject({ finalized: false, materialized: { outcome: 'accepted' } })
    expect(await app.query('process', null)).toMatchObject({ count: 1, operationId: submission.operationId, text: 'echo\0original' })
    expect(await app.query('publication', null)).toBe(1)

    app.setOnline(true)
    await app.session.publishAttestations()
    await app.sync()
    expect(await first.finalized()).toMatchObject({ opId: first.id, outcome: 'accepted', rejectionCode: null })
    expect(await concurrent.finalized()).toMatchObject({ opId: first.id, outcome: 'accepted', rejectionCode: null })
    expect(app.session.finalCommand('/', first.id)?.parts.map(part => part.outcome)).toEqual(['accepted', 'accepted'])
    const original = said((await app.exportHistory({ factIds: [first.id] })).facts[0]!.entry)
    expect(original.commands).toHaveLength(2)
    expect(claimsIn(original)).toEqual([])
    expect(claimsAbout(app.session, '/', first.id)).toMatchObject([{ kind: 'execution', runtime: 'wasi-proc-v3' }])
    const expected = await app.query('process', null)

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host,
      store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } },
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
    const retry = await reopened.submit({ ...submission, updates: updates('ignored durable retry') })
    expect(retry.id).toBe(first.id)
    expect(await retry.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(await reopened.query('process', null)).toEqual(expected)
    expect(await reopened.query('publication', null)).toBe(1)
    expect(said((await reopened.exportHistory({ factIds: [retry.id] })).facts[0]!.entry)).toEqual(original)
  }, 30_000)

  it('finalizes an attested atomic write with the actual refusing part code and preserves both predecessor states', async context => {
    const { app } = await setup(context)
    const accepted = await app.submit({ operationId: 'before', updates: updates('before') })
    await app.sync()
    expect((await accepted.finalized()).outcome).toBe('accepted')
    const before = await app.query('process', null)

    const refused = await app.submit({ operationId: 'refused', updates: updates('must not become state', true) })
    await app.sync()
    expect(await refused.finalized()).toMatchObject({
      opId: refused.id, outcome: 'rejected', rejectionCode: 'test:publication_refused',
    })
    expect(app.session.finalCommand('/', refused.id)?.parts).toMatchObject([
      { outcome: 'rejected', reason: 'ATOMIC_FACT_ROLLED_BACK' },
      { outcome: 'rejected', reason: 'test:publication_refused' },
    ])
    expect(await app.query('process', null)).toEqual(before)
    expect(await app.query('publication', null)).toBe(1)
    const retry = await app.submit({ operationId: 'refused', updates: updates('cannot replace the refusal') })
    expect(retry.id).toBe(refused.id)
    expect(await retry.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'test:publication_refused' })
    expect(await app.query('process', null)).toEqual(before)
  }, 30_000)

  it('a cold trust replica fetches eligible claim nodes instead of re-executing the derivation', async context => {
    const { app, genesis, host, owner, descriptor, programHash } = await setup(context)
    const first = await app.submit({ operationId: 'attested-trust', updates: updates('hello trust') })
    await app.session.publishAttestations()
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
      derive: { policy: { mode: 'trust', trustedSigners: new Set([owner.id]), threshold: 1 } },
    })
    context.onTestFinished(() => bob.close())
    await bob.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await bob.sync()
    expect(bob.session.interruptedFolds.size).toBe(0)
    expect(await bob.query('process', null)).toEqual(expected)
    // Bob took the claim without fetching or executing the derivation's program binary
    expect(await bob.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)

  it('several writes go out one after another, and what each came to is claimed after them', async context => {
    const { app, genesis, host, owner, descriptor, programHash } = await setup(context)
    const first = await app.submit({ operationId: 'one', updates: updates('first') })
    const second = await app.submit({ operationId: 'two', updates: updates('second') })
    await app.session.publishAttestations()
    expect(await app.query('process', null)).toMatchObject({ count: 2, text: 'echo\0second' })
    await app.sync()
    expect((await first.finalized()).outcome).toBe('accepted')
    expect((await second.finalized()).outcome).toBe('accepted')
    const expected = await app.query('process', null)
    expect(claimsIn(said((await app.exportHistory({ factIds: [first.id] })).facts[0]!.entry))).toEqual([])

    // A device that runs nothing takes the claims
    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual(expected)
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
  }, 30_000)
})

describe('who decides derivations: the decide capability', () => {
  it('a role without decide lets anonymous guests write but not decide, even under trustedSigners: "*"', async context => {
    const { app, genesis, host, descriptor, programHash } = await setup(context)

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
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()

    // Anonymous guest can still submit the command, but its session will NOT attach an unauthorized claim.
    const anonOp = await anonApp.submit({ operationId: 'anon-cmd', updates: updates('from anon') })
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
    expect(reader.session.interruptedFolds.get('/')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // A key that has not joined, writing on the open page, is refused an execution claim at ingress.
    // (The visitor above has joined: a member's fact is taken, and replicas ignore a claim it may not
    // sign, as the next test shows.)
    const forger = createLogIdentity()
    const { claimNote } = await import('@chronolog/derivations')
    const forgedFact = written(forger, {
      logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'process', command: 'run', input: { stdin: 'forged' } }],
      notes: [claimNote({
        kind: 'execution', derivationHash: 'a'.repeat(64), outputRoot: casRef(programHash), runtime: 'wasi-proc-v3',
        context: { reads: casRef(programHash) },
      })],
    })
    const ingress = await handIn(host, genesis.logId, { domain: '/', ...forgedFact })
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

  it('a guest\'s command and their claim of its run go out together', async context => {
    const { app, genesis, host } = await setup(context)
    await app.defineRole('poster', { label: 'Can post', caps: ['read', 'write'] })
    for (const topic of ['process', 'publication']) await app.grant({ subject: ANYONE, role: 'poster', target: `topic:${topic}` })
    await app.defineRole('decider', { label: 'Decides derivations', caps: ['decide'] })
    await app.grant({ subject: ANYONE, role: 'decider' })
    await app.sync()

    let away = false
    const link = new Proxy(host, { get(target, key) {
      const value = Reflect.get(target, key, target) as unknown
      if (key === 'submitEntries' && away) return () => Promise.reject(new Error('offline'))
      return typeof value === 'function' ? value.bind(target) as unknown : value
    } })
    const guest = await LogApplicationSession.open({
      genesis, identity: createLogIdentity(), host: link, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => guest.close())
    await guest.sync()
    away = true
    const theirs = await guest.submit({ operationId: 'guest-cmd', updates: updates('from guest') })
    await theirs.materialized()
    expect(await guest.session.publishAttestations()).toBe(1)
    expect(guest.session.pendingCount).toBe(2)
    away = false
    await guest.sync()
    expect(guest.status.syncError).toBeNull()
    await app.sync()
    expect(isJoined(app.session.authority!.latest().registers, guest.id)).toBe(false)
    expect(claimsAbout(app.session, '/', theirs.id)).toHaveLength(1)

    // Another guest claims nothing for them
    const { claimNote } = await import('@chronolog/derivations'), other = createLogIdentity()
    const claim = claimNote({ kind: 'execution', derivationHash: '11'.repeat(32), outputRoot: `cas:sha256-${'22'.repeat(32)}`, runtime: 'wasi-proc-v3', context: { reads: `cas:sha256-${'33'.repeat(32)}`, of: theirs.id } })
    expect(await handIn(host, genesis.logId, { domain: '/', ...written(other, { logId: genesis.logId, domain: '/', at: Date.now(), notes: [claim] }) })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
  }, 30_000)

  it('a visitor joined under a role with decide attests; once the role loses decide, replicas no longer take its claim, as ingress would not', async context => {
    // The owner claims nothing in so short a time: only the visitor's claims can settle a claims-only replica
    const { app, genesis, host, descriptor } = await setup(context)
    await app.defineRole('poster-decider', { label: 'Can post and decide', caps: ['decide', 'read', 'write'] })
    await app.grant({ subject: ANYONE, role: 'poster-decider' })
    await app.sync()

    // The visitor's first write joins the open page, and it attests its own command
    const visitorApp = await LogApplicationSession.open({
      genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => visitorApp.close())
    await visitorApp.sync()
    const op = await visitorApp.submit({ operationId: 'visitor-cmd', updates: updates('from visitor') })
    await visitorApp.sync()
    expect((await op.finalized()).outcome).toBe('accepted')
    await visitorApp.joining
    await visitorApp.session.publishAttestations()
    await visitorApp.sync()
    await app.sync()
    expect(isJoined(app.session.authority!.latest().registers, visitorApp.id)).toBe(true)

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
    expect(after.session.interruptedFolds.get('/')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')
  }, 30_000)

  it('a write for the family carries its execution claims itself', async context => {
    const { genesis, host, owner, descriptor, programHash } = await setup(context)

    // Public pages default to writeTarget: 'family' so commands follow across forks.
    const device = new MemoryBytesStore()
    const familyApp = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: device,
      syncIntervalMs: 0,
      writeTarget: 'family',
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => familyApp.close())
    await familyApp.sync()
    const observed: number[][] = []
    const stop = familyApp.session.onPeerFacts(event => {
      if (event.source === 'author' && event.domain === '/') observed.push([event.copies.length, familyApp.session.pendingCount])
    })

    let op: Awaited<ReturnType<typeof familyApp.submit>> | undefined
    let submitError: unknown = null
    try {
      op = await familyApp.submit({
        operationId: 'family-attested-cmd',
        updates: updates('from family target'),
      })
    } catch (err) {
      submitError = err
    }
    expect(submitError).toBeNull()
    // It goes alone, and its claims follow
    stop()
    expect(observed).toEqual([[1, 1]])
    await familyApp.session.publishAttestations()
    await familyApp.sync()
    expect((await op!.finalized()).outcome).toBe('accepted')
    expect(await familyApp.query('process', null)).toMatchObject({ count: 1, text: 'echo\0from family target' })

    const pulled = await host.pullAfter(genesis.logId, '/', '')
    // Other logs may take the write over, and what it computed counts in this one: its claims are an entry of their own
    const all = pulled.entries.map(e => said(e.entry!)), [cmdFact] = all.filter(e => e.commands.some(c => c.topic === 'process'))
    expect([cmdFact!.family, claimsIn(cmdFact!)]).toEqual([genesis.logId, []])
    const claiming = all.filter(e => claimsIn(e).length > 0)
    expect(claiming.map(e => e.family)).toEqual([null])
    expect(claimsIn(claiming[0]!)).toContainEqual(expect.objectContaining({ kind: 'execution', runtime: 'wasi-proc-v3' }))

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
  }, 30_000)
})
