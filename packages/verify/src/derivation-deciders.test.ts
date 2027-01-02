/**
 * Layer 3 verification of who decides derivations: whoever holds `decide` on the page
 * (docs/AUTHORITY_MODEL.md §2.3; writers and up hold it):
 * - A guest that writes a topic (a power of `@anyone` there) holds no `decide` on the page: its
 *   claims are refused at ingress, and claims-only replicas (even with `trustedSigners: '*'`) never
 *   settle on them.
 * - Taking `decide` away from a writer (a role without it), granting it to an account or a key, and
 *   bans are enforced identically on live sessions and cold-reopened / checkpoint-restored replicas.
 * - A public demo (`writer` on the page to `@anyone`) lets anonymous guests self-attest and lets
 *   claims-only readers converge without executing code.
 */
import type { ReducerSandbox } from '@chronolog/materializer'
import { createInProcessSandbox } from '@chronolog/materializer'
import { hostOf } from '../../materializer/src/sandbox.fixture.js'
import { handIn, written } from '../../peer-session/src/entries.fixture.js'
import { describe, expect, it, type TestContext } from 'vitest'
import { claimNote } from '@chronolog/derivations'
import {
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, putWasiProcV3Descriptor,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { LogApplicationSession, notaryPolicy, credentialNote } from '@chronolog/peer-session'
import {
  admitPrincipal,
  createLog,
  createLogIdentity,
  deviceSubjectOf,
  LogService,
} from '@chronolog/peer-session/log-service'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { endGiven } from '../../peer-session/src/authority-page.fixture.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['echo'], stdinRef: stdin, intentId: tx.payload.stable ? '0'.repeat(64) : tx.opId, timeMs: tx.payload.stable ? 0 : tx.authorTimestampMs }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const text = result.stdout;
    return { ok: true, state: { count: (state?.count ?? 0) + 1, text } };
  },
  query(state) { return state; },
};
`

async function setup(context: TestContext) {
  const issuer = createLogIdentity()
  const host = new LogService({ identity: issuer, store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  // The service signs the anchors: writes are final SLACK_MS after their author time. Invitation
  // only: every grant (and so every decider) below is explicit
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: owner, creatorAccountId: 'owner',
    powers: [],
    trustedIssuers: [issuer.publicKeyHex],
  })
  const app = await LogApplicationSession.open({
    genesis,
    identity: owner,
    host,
    store: new MemoryBytesStore(),
    syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' } },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const wasm = await putBlobDag(app.cas, buildInvocationWasiProcWasm(), 'public')
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
    profile: WASI_PROC_V3_PROFILE,
    program: casRef(wasm.hash),
    maxMemoryBytes: 1024 * 1024,
    maxFuel: 1_000_000,
  })
  const module = await putPackageDag(app.cas, {
    name: 'verify/derivation-deciders-reducer',
    version: '1.0.0',
    runtime: 'esm-quickjs',
    files: { 'index.mjs': REDUCER },
    exports: { '.': 'index.mjs' },
    builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  expect((await app.session.bindTopic({
    topic: 'process',
    module: module.ref,
    imports: {},
    config: { derive: { descriptors: [descriptor] } },
  })).ok).toBe(true)
  await app.sync()
  return { app, genesis, host, issuer, owner, descriptor, programHash: wasm.hash }
}

async function openClaimsReader(
  context: TestContext,
  fixture: Awaited<ReturnType<typeof setup>>,
  store: MemoryBytesStore = new MemoryBytesStore(),
  sandbox?: ReducerSandbox,
) {
  const reader = await LogApplicationSession.open({
    genesis: fixture.genesis,
    identity: createLogIdentity(),
    host: fixture.host,
    store,
    ...(sandbox === undefined ? {} : { reducerHost: hostOf(sandbox) }),
    syncIntervalMs: 0,
    prefetch: false,
    derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
  })
  context.onTestFinished(() => reader.close())
  await reader.session.fetchContent([fixture.descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
  await reader.caughtUp()
  return reader
}

/** Whether `signerHex` decides on `app`'s latest authority (a member, or a guest by the credential `fact` carries). */
function decides(app: LogApplicationSession, signerHex: string, opts?: Parameters<NonNullable<LogApplicationSession['session']['authority']>['canDecideDerivation']>[2]): boolean {
  return app.session.authority!.canDecideDerivation(signerHex, Number.MAX_SAFE_INTEGER, opts)
}

/** What the page gives to whom, as `app` holds it. */
function powersGiven(app: LogApplicationSession): string[] {
  return [...app.session.authority!.latest().registers.powers.values()].map(p => `${p.who} ${p.may.join('+')} ${p.at}`).sort()
}

describe('who decides derivations (the decide capability), end to end', () => {
  it('blocks claims of guests without decide at ingress and on claims-only replicas, while honoring a writer losing decide and bans', async context => {
    const fixture = await setup(context)
    const { app, genesis, host, owner } = fixture
    const writer = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer', accountId: 'acct:writer' })
    // Anyone writes the process topic: a guest holds write there, never decide on the page
    await app.give({ who: '@anyone', may: ['role:writer'], at: 'process' })
    await app.sync()

    // 1. A guest's claims are refused at ingress AND never settle on claims-only readers.
    const anon = createLogIdentity()
    const anonApp = await LogApplicationSession.open({
      genesis,
      identity: anon,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()
    const anonOp = await anonApp.submit({
      operationId: 'verify-anon-1',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'from-anon' } }],
    })
    await anonApp.sync()
    expect((await anonOp.finalized()).outcome).toBe('accepted')

    const forged = written(anon, {
      logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'process', command: 'run', input: { stdin: 'forged-claim' } }],
      notes: [claimNote({
        kind: 'execution', derivationHash: '1'.repeat(64), outputRoot: casRef(fixture.programHash), runtime: 'wasi-proc-v3',
        context: { reads: casRef(fixture.programHash) },
      })],
    })
    expect(await handIn(host, genesis.logId, { domain: '/', ...forged })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    const reader = await openClaimsReader(context, fixture)
    expect(reader.session.interruptedFolds.get('/')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // 2. The writer (decide on the page) attests: claims-only reader converges without executing Wasm.
    const writerApp = await LogApplicationSession.open({
      genesis,
      identity: writer,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => writerApp.close())
    await writerApp.sync()
    await writerApp.session.publishAttestations()
    await writerApp.sync()
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual({ count: 1, text: 'echo\0from-anon' })
    expect(await reader.cas.get(fixture.programHash, 'public')).toBeNull()

    // 3. The writer becomes an editor (read and write, no decide): its next claim is ignored on claims-only replicas
    await app.defineWords('editor', ['read', 'write'])
    // (what was given when their key was let in is their account's, whose id is `acct:writer`)
    const theirs = 'acct:acct:writer'
    await app.give({ who: theirs, may: ['role:editor'], at: '/' })
    await endGiven(app, { who: theirs, may: ['role:writer'], at: '/' })
    await app.sync()
    expect(decides(app, writer.id)).toBe(false)
    const wOp = await writerApp.submit({
      operationId: 'verify-writer-2',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'from-writer' } }],
    })
    await writerApp.sync()
    expect((await wOp.finalized()).outcome).toBe('accepted')

    const coldAfterTighten = await openClaimsReader(context, fixture)
    expect(coldAfterTighten.session.interruptedFolds.get('/')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // Ban check: a grant naming a key it never admitted is overridden by a ban of that key.
    const bannedWorker = createLogIdentity()
    await app.give({ who: deviceSubjectOf(bannedWorker.publicKeyHex), may: ['role:writer'], at: '/' })
    await app.sync()
    expect(decides(app, bannedWorker.id)).toBe(true)
    await app.ban(bannedWorker.publicKeyHex)
    await app.sync()
    expect(decides(app, bannedWorker.id)).toBe(false)
  }, 30_000)

  it('requires a current claim quorum on both warm reuse and cold continuation after an account ban', async context => {
    const fixture = await setup(context)
    const { app, genesis, host } = fixture
    const bot = createLogIdentity()
    const accountId = 'acct:repeatable-bot'
    // Signed-in guests write the process topic; only the bot's account decides on the page
    await app.give({ who: 'grp:accounts', may: ['role:writer'], at: 'process' })
    await app.give({ who: `acct:${accountId}`, may: ['role:writer'], at: '/' })
    const botApp = await LogApplicationSession.open({ genesis, host, identity: bot, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => botApp.close())
    botApp.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: bot.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    await botApp.sync()
    const updates = [{ topic: 'process', command: 'run', input: { stdin: 'repeatable', stable: true } }]
    expect(await (await botApp.submit({ updates })).finalized()).toMatchObject({ outcome: 'accepted' })
    await botApp.session.publishAttestations()
    await botApp.sync()
    // Warm through the default host and through one in-process sandbox
    const warm = await openClaimsReader(context, fixture)
    const warmInProcess = await openClaimsReader(context, fixture, new MemoryBytesStore(), createInProcessSandbox())
    const settled = { count: 1, text: 'echo\0repeatable' }
    for (const app of [warm, warmInProcess]) expect(await app.query('process', null)).toEqual(settled)
    // The owner decides too, and may ban. It claims nothing so soon after a run, and at its close only what nobody claimed: no current decider claims this
    const quiet = await LogApplicationSession.open({ genesis, host, identity: fixture.owner, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => quiet.close())
    await quiet.sync()
    expect(await quiet.publishCheckpoint('/')).toHaveLength(1)
    await quiet.ban(`acct:${accountId}`)
    expect(await (await quiet.submit({ updates })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await quiet.query('process', null)).toMatchObject({ count: 2 })
    await quiet.sync()
    const cold = await openClaimsReader(context, fixture)
    await warm.sync()
    await warmInProcess.sync()
    for (const app of [warm, warmInProcess, cold]) {
      expect(app.session.interruptedFolds.get('/')).toMatchObject({ message: expect.stringContaining('DERIVATION_AWAITING_ATTESTATION') })
      expect(await app.query('process', null)).toEqual(settled)
    }
  }, 30_000)

  it('preserves who decides across checkpoints and cold reopen, for a signed-in account granted decide and a public demo', async context => {
    const fixture = await setup(context)
    const { app, genesis, host } = fixture

    // A signed-in guest whose account is granted writer on the page decides; other signed-in guests only write.
    await app.give({ who: 'grp:accounts', may: ['role:writer'], at: 'process' })
    await app.give({ who: 'acct:acct:ci-bot', may: ['role:writer'], at: '/' })
    await app.sync()

    const bot = createLogIdentity()
    const botApp = await LogApplicationSession.open({
      genesis,
      identity: bot,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => botApp.close())
    const att = host.issueJoinAttestation(genesis.logId, {
      deviceHex: bot.publicKeyHex,
      accountId: 'acct:ci-bot',
      issuedAtMs: Date.now(),
    })
    botApp.writeAsGuest({ accountId: 'acct:ci-bot', attestation: att })
    await botApp.sync()

    const botOp = await botApp.submit({
      operationId: 'verify-bot-1',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'from-bot' } }],
    })
    await botApp.sync()
    expect((await botOp.finalized()).outcome).toBe('accepted')
    await botApp.session.publishAttestations()
    await botApp.sync()

    const reader1 = await openClaimsReader(context, fixture)
    expect(reader1.session.interruptedFolds.size).toBe(0)
    expect(await reader1.query('process', null)).toEqual({ count: 1, text: 'echo\0from-bot' })
    expect(powersGiven(reader1)).toEqual(powersGiven(app))
    expect(powersGiven(reader1)).toContain('acct:acct:ci-bot role:writer /')

    // Publish checkpoint and verify a cold replica booted from the checkpoint preserves who decides.
    await app.sync()
    expect((await app.publishCheckpoint('/')).length).toBe(1)
    await app.sync()

    const coldFromCheckpoint = await openClaimsReader(context, fixture)
    expect(powersGiven(coldFromCheckpoint)).toEqual(powersGiven(app))
    expect(await coldFromCheckpoint.query('process', null)).toEqual({ count: 1, text: 'echo\0from-bot' })

    // A banned account decides nothing, even when its device's key is also granted writer.
    // Evaluate from the reader's verified authority cut, not the host facade.
    await app.give({ who: deviceSubjectOf(bot.publicKeyHex), may: ['role:writer'], at: '/' })
    const claimSource = written(bot, { logId: genesis.logId, domain: '/', at: att.issuedAtMs, notes: [credentialNote('acct:ci-bot', att)] })
    const canBotDecide = () => decides(coldFromCheckpoint, bot.publicKeyHex, { entry: claimSource.said, timeMs: att.issuedAtMs })
    // Another signed-in account only writes
    const other = createLogIdentity()
    const otherAtt = host.issueJoinAttestation(genesis.logId, { deviceHex: other.publicKeyHex, accountId: 'acct:other', issuedAtMs: Date.now() })
    const otherSource = written(other, { logId: genesis.logId, domain: '/', at: otherAtt.issuedAtMs, notes: [credentialNote('acct:other', otherAtt)] })
    await coldFromCheckpoint.caughtUp()
    expect(canBotDecide()).toBe(true)
    expect(decides(coldFromCheckpoint, other.id, { entry: otherSource.said, timeMs: otherAtt.issuedAtMs })).toBe(false)
    await app.ban('acct:acct:ci-bot')
    await coldFromCheckpoint.caughtUp()
    expect(canBotDecide()).toBe(false)

    // Switch to public free-for-all demo mode (anyone writes and decides on the page): an anonymous
    // guest self-attests and the checkpointed reader converges with zero execution.
    await app.give({ who: '@anyone', may: ['role:writer'], at: '/' })
    await app.sync()

    const anonApp = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()
    const anonOp = await anonApp.submit({
      operationId: 'verify-public-demo-2',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'public-demo' } }],
    })
    await anonApp.sync()
    expect((await anonOp.finalized()).outcome).toBe('accepted')
    await anonApp.session.publishAttestations()
    await anonApp.sync()

    await coldFromCheckpoint.caughtUp()
    expect(coldFromCheckpoint.session.interruptedFolds.size).toBe(0)
    expect(await coldFromCheckpoint.query('process', null)).toEqual({ count: 2, text: 'echo\0public-demo' })
    expect(await coldFromCheckpoint.cas.get(fixture.programHash, 'public')).toBeNull()
  }, 30_000)
})
