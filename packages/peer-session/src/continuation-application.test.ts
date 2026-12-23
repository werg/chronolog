import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { CONTINUATION_PROFILE, continuationRequest, type ContinuationRunner, type DerivePolicy } from '@chronolog/materializer'
import { MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { pinnedFixture } from '../../materializer/src/pinned-continuation-fixture.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { claimsIn } from '@chronolog/derivations'
import { said } from './entries.fixture.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

const reducer = readFileSync(new URL('../../materializer/src/fixtures/pinned-continuation-reducer.mjs', import.meta.url), 'utf8')

describe('a signed reducer command with a locally installed continuation adapter', () => {
  it('uses the same executed step as independent replay and never advances from a received claim alone', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [
      { domain: 'public', isDefaultDomain: true, topics: ['counter'] },
    ] })
    const e = await pinnedFixture(genesis.logId)
    const pkg = await putPackageDag(e.cas, { name: 'test/continuation', version: '1.0.0', runtime: 'esm-quickjs',
      files: { 'index.mjs': reducer }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
    const sessions: LogApplicationSession[] = []
    const options = { genesis, host, syncIntervalMs: 0, checkpoints: { trust: 'none' as const, publishEvery: 0 } }
    const trusted = { mode: 'trust' as const, trustedSigners: new Set([owner.publicKeyHex]), threshold: 1 }
    const reader = async (policy: DerivePolicy, execute?: ContinuationRunner) => {
      const app = await LogApplicationSession.open({ ...options, identity: createLogIdentity(), store: new MemoryBytesStore(),
        derive: { policy, ...(execute === undefined ? {} : { continuationRunners: { [e.fn]: execute } }) } })
      sessions.push(app)
      await app.sync()
      return app
    }
    try {
      const runners = { [e.fn]: e.runner }
      const opening = LogApplicationSession.open({ ...options, identity: owner, cas: e.cas, store: e.store,
        derive: { policy: { mode: 'execute' }, continuationRunners: runners } })
      runners[e.fn] = async () => { throw new Error('RUNNER_REPLACED_AFTER_OPEN') }
      const writer = await opening
      sessions.push(writer)
      await writer.sync()
      const bound = await writer.session.bindTopic({ domain: 'public', topic: 'counter', module: pkg.ref, imports: {},
        config: { derive: { descriptors: [e.fn] }, fn: e.fn, seedRef: e.seedRef, seedRequest: e.request.inputs } })
      expect(bound.ok).toBe(true)
      await writer.sync()
      const op = await writer.submit({ operationId: 'tick-1', attest: true, updates: [
        { topic: 'counter', command: 'advance', input: {} },
      ] })
      await writer.sync()
      expect((await op.finalized({ signal: AbortSignal.timeout(10_000) })).outcome).toBe('accepted')
      const signed = said((await writer.exportHistory({ factIds: [op.id] })).facts[0]!.entry)
      const claims = claimsIn(signed)
      expect(claims).toHaveLength(1)
      expect(claims[0]!.runtime).toBe(CONTINUATION_PROFILE)
      expect(e.executed).toEqual([e.request.inputs])
      const first = await writer.query('counter', null)
      expect(first).toMatchObject({ predecessor: e.seedRef, sequence: 1, stateRef: await e.put(1) })
      const independent = e.table(), chain = await e.open(independent)
      await chain.advance({ target: 1, maxTransitions: 1 })
      const replay = independent.known(e.request)!
      expect(replay.output).toEqual(first)
      expect(replay.continuationStepRef).toBe(chain.frontier.ref)
      expect(claims[0]!.outputRoot).toBe(replay.outputRoot)
      expect(claims[0]!.context).toEqual({ reads: replay.readsRoot })
      const execute = vi.fn(e.runner)
      const trusting = await reader(trusted, execute)
      expect(trusting.session.interruptedFolds.size).toBe(0)
      expect(await trusting.query('counter', null)).toEqual(first)
      expect(execute).toHaveBeenCalledOnce()
      const [checkpoint] = await writer.publishCheckpoint('public')
      expect(checkpoint).toBeDefined()
      const next = continuationRequest(e.definition, chain.frontier)
      const secondOp = await writer.submit({ operationId: 'tick-2', attest: true, updates: [
        { topic: 'counter', command: 'advance', input: { inputs: next.inputs } },
      ] })
      await writer.sync()
      expect((await secondOp.finalized({ signal: AbortSignal.timeout(10_000) })).outcome).toBe('accepted')
      const second = await writer.query('counter', null)
      expect(second).toMatchObject({ predecessor: chain.frontier.ref, sequence: 2, stateRef: await e.put(2) })
      await chain.advance({ target: 2, maxTransitions: 1 })
      const executed = independent.known(next)!
      const secondSigned = said((await writer.exportHistory({ factIds: [secondOp.id] })).facts[0]!.entry)
      expect(claimsIn(secondSigned)).toMatchObject([{
        runtime: CONTINUATION_PROFILE, outputRoot: executed.outputRoot, context: { reads: executed.readsRoot },
      }])
      expect(executed.output).toEqual(second)
      const coldRunner = vi.fn(e.runner)
      const cold = await reader(trusted, coldRunner)
      expect(cold.session.interruptedFolds.size).toBe(0)
      expect(await cold.query('counter', null)).toEqual(second)
      expect(coldRunner.mock.calls.map(call => call[2])).toEqual([e.request.inputs, next.inputs])
      // A checkpoint replaces the domain history, never local execution consent.
      // Rebuild exactly the missing step from the accepted seed on boot. A warm reopen keeps the
      // device's own fold of those steps (db769e26: every domain that folded a fact is kept), so
      // it runs none again.
      const identity = createLogIdentity(), store = new MemoryBytesStore()
      for (const reopen of [false, true]) {
        const resume = vi.fn(e.runner)
        const derive = { policy: trusted, continuationRunners: { [e.fn]: resume }, maxContinuationReplaySteps: 1 }
        const opening = LogApplicationSession.open({ genesis, host, identity, store, syncIntervalMs: 0, derive })
        derive.maxContinuationReplaySteps = 0
        const resumed = await opening
        try {
          if (!reopen) await resumed.caughtUp()
          expect(resumed.session.checkpointBaseOf('public')?.throughMs).toBe(checkpoint!.throughMs)
          expect([...resumed.session.interruptedFolds]).toEqual([])
          expect(await resumed.query('counter', null)).toEqual(second)
          expect(resume.mock.calls.map(call => call[2])).toEqual(reopen ? [] : [e.request.inputs, next.inputs])
        } finally { await resumed.close() }
      }
      expect(execute.mock.calls[0]![0]).toBe(trusting.cas)
      expect(execute.mock.calls[0]![2]).toEqual(e.request.inputs)
      for (const [app, code] of [
        [await reader(trusted), 'CONTINUATION_RUNNER_UNAVAILABLE'],
        [await reader({ ...trusted, mode: 'claims-only' }, execute), 'CONTINUATION_EXECUTION_REQUIRED'],
      ] as const) {
        expect(app.session.interruptedFolds.get('public')).toMatchObject({
          reason: 'host-fault', factId: op.id, message: expect.stringContaining(code),
        })
        expect(app.session.factStatus('public', op.id)).not.toBe('final')
        expect(await app.query('counter', null)).toBeNull()
      }
      expect(execute).toHaveBeenCalledOnce()
    } finally { await Promise.all(sessions.map(s => s.close())) }
  })

  it('keeps private bindings and ungranted descriptor calls away from the installed runner', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), key = generateEpochKey(), group = 'a1'.repeat(32)
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [
      { domain: 'public', isDefaultDomain: true, topics: ['counter'] },
      { domain: 'private', privacy: { content: { group } }, isDefaultDomain: false, topics: ['secret'] },
    ], initialGroups: [groupEpoch(group, key)] })
    const e = await pinnedFixture(genesis.logId)
    const pkg = await putPackageDag(e.cas, { name: 'test/continuation', version: '1.0.0', runtime: 'esm-quickjs',
      files: { 'index.mjs': reducer }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
    const runner = vi.fn(e.runner)
    const writer = await LogApplicationSession.open({ genesis, host, identity: owner, cas: e.cas, store: e.store, syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, continuationRunners: { [e.fn]: runner } } })
    try {
      await writer.sync()
      writer.session.setGroupKey(group, 1, key)
      for (const [domain, topic, descriptor, code] of [
        ['private', 'secret', e.fn, 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED'],
        ['public', 'counter', e.definitionRef, 'DERIVE_FN_NOT_GRANTED'],
      ] as const) {
        const bound = await writer.session.bindTopic({ domain, topic, module: pkg.ref, imports: {},
          config: { derive: { descriptors: [descriptor] }, fn: e.fn, seedRef: e.seedRef, seedRequest: e.request.inputs } })
        expect(bound.ok).toBe(true)
        const authored = await writer.session.authorCommand({ domain, topic, command: 'advance', input: {}, attest: true })
        expect(claimsIn(authored.entry)).toHaveLength(0)
        expect(await writer.query(topic, null)).toMatchObject({ refused: expect.stringContaining(code) })
      }
      expect(runner).not.toHaveBeenCalled()
    } finally { await writer.close() }
  })
})
