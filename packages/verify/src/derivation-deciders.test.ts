/**
 * Layer 3 verification of who decides derivations: whoever holds `decide` on the page
 * (docs/AUTHORITY_MODEL.md §2.3; writers and up hold it):
 * - A guest that writes a topic (a grant to `@anyone` there) holds no `decide` on the page: its
 *   claims are refused at ingress, and claims-only replicas (even with `trustedSigners: '*'`) never
 *   settle on them.
 * - Taking `decide` away from a writer (a role without it), granting it to an account or a key, and
 *   bans are enforced identically on live sessions and cold-reopened / checkpoint-restored replicas.
 * - A public demo (`writer` on the page to `@anyone`) lets anonymous guests self-attest and lets
 *   claims-only readers converge without executing code.
 */
import { describe, expect, it, type TestContext } from 'vitest'
import { buildClaimPart } from '@chronolog/derivations'
import { signFact } from '@chronolog/kernel'
import {
  QuickJsSandbox, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { LogApplicationSession, notaryPolicy } from '@chronolog/peer-session'
import {
  accountBanSubject,
  admitPrincipal,
  credentialPart,
  createLog,
  createLogIdentity,
  deviceSubjectOf,
  LogService,
} from '@chronolog/peer-session/log-service'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.payload.stable ? '0'.repeat(64) : tx.opId, authorTimestampMs: tx.payload.stable ? 0 : tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const node = JSON.parse(get(result.stdoutRef));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { count: (state?.count ?? 0) + 1, text } };
  },
  query(state) { return state; },
};
`

async function setup(context: TestContext) {
  const issuer = createLogIdentity()
  const host = new LogService({ identity: issuer, store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'owner' })
  // The service signs the anchors: writes are final SLACK_MS after their author time. Invitation
  // only: every grant (and so every decider) below is explicit
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: owner,
    grants: [],
    trustedIssuers: [issuer.publicKeyHex],
    domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['process'] },
    ],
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
  const module = await putPackageDag(app.cas, {
    name: 'verify/derivation-deciders-reducer',
    version: '1.0.0',
    runtime: 'esm-quickjs',
    files: { 'index.mjs': REDUCER },
    exports: { '.': 'index.mjs' },
    builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  expect((await app.session.bindTopic({
    domain: 'os',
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
  sandbox?: QuickJsSandbox,
) {
  const reader = await LogApplicationSession.open({
    genesis: fixture.genesis,
    identity: createLogIdentity(),
    host: fixture.host,
    store,
    ...(sandbox === undefined ? {} : { sandbox }),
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

/** The page's grants as `app` holds them. */
function grantRows(app: LogApplicationSession): string[] {
  return [...app.session.authority!.latest().registers.grants.values()].map(g => `${g.subject} ${g.role} ${g.target}`).sort()
}

describe('who decides derivations (the decide capability), end to end', () => {
  it('blocks claims of guests without decide at ingress and on claims-only replicas, while honoring a writer losing decide and bans', async context => {
    const fixture = await setup(context)
    const { app, genesis, host, owner } = fixture
    const writer = createLogIdentity({ accountId: 'acct:writer' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer', accountId: 'acct:writer' })
    // Anyone writes the process topic: a guest holds write there, never decide on the page
    await app.grant({ subject: '@anyone', role: 'writer', target: 'topic:process' })
    await app.sync()

    // 1. A guest's claims are refused at ingress AND never settle on claims-only readers.
    const anon = createLogIdentity()
    const anonApp = await LogApplicationSession.open({
      genesis,
      identity: anon,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => anonApp.close())
    await anonApp.sync()
    const anonOp = await anonApp.submit({
      operationId: 'verify-anon-1',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'from-anon' } }],
      attest: true,
    })
    await anonApp.sync()
    expect((await anonOp.finalized()).outcome).toBe('accepted')

    const forged = signFact({
      v: 1,
      author: anon.publicKey,
      authorTime: Date.now(),
      target: { kind: 'log', logId: genesis.logId },
      label: 'public',
      parts: [
        { kind: 'command', topic: 'process', command: 'run', input: { stdin: 'forged-claim' } },
        buildClaimPart({
          kind: 'execution',
          derivationHash: '1'.repeat(64),
          outputRoot: casRef(fixture.programHash),
          runtime: 'wasi-proc-v2',
          intentId: '2'.repeat(64),
          context: { reads: casRef(fixture.programHash) },
        }),
      ],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, anon.signingSeed)
    expect(await host.submitEntry(genesis.logId, { domain: 'os', publicFact: forged })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    const reader = await openClaimsReader(context, fixture)
    expect(reader.session.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // 2. The writer (decide on the page) attests: claims-only reader converges without executing Wasm.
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
    await writerApp.session.publishAttestations()
    await writerApp.sync()
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('process', null)).toEqual({ count: 1, text: 'echo\0from-anon' })
    expect(await reader.cas.get(fixture.programHash, 'public')).toBeNull()

    // 3. The writer becomes an editor (read and write, no decide): its next claim is ignored on claims-only replicas
    await app.defineRole('editor', { label: 'Can edit', caps: ['read', 'write'] })
    await app.grant({ subject: deviceSubjectOf(writer.publicKeyHex), role: 'editor' })
    await app.revokeGrant({ subject: deviceSubjectOf(writer.publicKeyHex), role: 'writer' })
    await app.sync()
    expect(decides(app, writer.publicKeyHex)).toBe(false)
    const wOp = await writerApp.submit({
      operationId: 'verify-writer-2',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'from-writer' } }],
      attest: true,
    })
    await writerApp.sync()
    expect((await wOp.finalized()).outcome).toBe('accepted')

    const coldAfterTighten = await openClaimsReader(context, fixture)
    expect(coldAfterTighten.session.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')

    // Ban check: a grant naming a key it never admitted is overridden by a ban of that key.
    const bannedWorker = createLogIdentity()
    await app.grant({ subject: deviceSubjectOf(bannedWorker.publicKeyHex), role: 'writer' })
    await app.sync()
    expect(decides(app, bannedWorker.publicKeyHex)).toBe(true)
    await app.ban(bannedWorker.publicKeyHex)
    await app.sync()
    expect(decides(app, bannedWorker.publicKeyHex)).toBe(false)
  }, 30_000)

  it('requires a current claim quorum on both warm reuse and cold continuation after an account ban', async context => {
    const fixture = await setup(context)
    const { app, genesis, host } = fixture
    const bot = createLogIdentity()
    const accountId = 'acct:repeatable-bot'
    // Signed-in guests write the process topic; only the bot's account decides on the page
    await app.grant({ subject: '@signed-in', role: 'writer', target: 'topic:process' })
    await app.grant({ subject: `acct:${accountId}`, role: 'writer' })
    const botApp = await LogApplicationSession.open({ genesis, host, identity: bot, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => botApp.close())
    botApp.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: bot.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    await botApp.sync()
    const updates = [{ topic: 'process', command: 'run', input: { stdin: 'repeatable', stable: true } }]
    expect(await (await botApp.submit({ updates })).finalized()).toMatchObject({ outcome: 'accepted' })
    // Warm on both reducer paths: the pooled host's derive read resolves before it answers; a bare
    // sandbox asks the table's answer first, so its own quorum check is all that refuses a stale claim
    const warm = await openClaimsReader(context, fixture)
    const warmInProcess = await openClaimsReader(context, fixture, new MemoryBytesStore(), new QuickJsSandbox())
    const settled = { count: 1, text: 'echo\0repeatable' }
    for (const app of [warm, warmInProcess]) expect(await app.query('process', null)).toEqual(settled)
    // The owner decides too, so from here it acts from a session that executes without attesting
    // (the attesting one would claim the bot's derivation as it folds it): no current decider claims it
    const quiet = await LogApplicationSession.open({ genesis, host, identity: fixture.owner, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => quiet.close())
    await quiet.sync()
    expect(await quiet.publishCheckpoint('os')).toHaveLength(1)
    await quiet.ban(accountBanSubject(accountId))
    expect(await (await quiet.submit({ updates, attest: false })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await quiet.query('process', null)).toMatchObject({ count: 2 })
    await quiet.sync()
    const cold = await openClaimsReader(context, fixture)
    await warm.sync()
    await warmInProcess.sync()
    for (const app of [warm, warmInProcess, cold]) {
      expect(app.session.interruptedFolds.get('os')).toMatchObject({ message: expect.stringContaining('DERIVATION_AWAITING_ATTESTATION') })
      expect(await app.query('process', null)).toEqual(settled)
    }
  }, 30_000)

  it('preserves who decides across checkpoints and cold reopen, for a signed-in account granted decide and a public demo', async context => {
    const fixture = await setup(context)
    const { app, genesis, host } = fixture

    // A signed-in guest whose account is granted writer on the page decides; other signed-in guests only write.
    await app.grant({ subject: '@signed-in', role: 'writer', target: 'topic:process' })
    await app.grant({ subject: 'acct:acct:ci-bot', role: 'writer' })
    await app.sync()

    const bot = createLogIdentity()
    const botApp = await LogApplicationSession.open({
      genesis,
      identity: bot,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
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
      attest: true,
    })
    await botApp.sync()
    expect((await botOp.finalized()).outcome).toBe('accepted')

    const reader1 = await openClaimsReader(context, fixture)
    expect(reader1.session.interruptedFolds.size).toBe(0)
    expect(await reader1.query('process', null)).toEqual({ count: 1, text: 'echo\0from-bot' })
    expect(grantRows(reader1)).toEqual(grantRows(app))
    expect(grantRows(reader1)).toContain('acct:acct:ci-bot writer page')

    // Publish checkpoint and verify a cold replica booted from the checkpoint preserves who decides.
    await app.sync()
    expect((await app.publishCheckpoint('os')).length).toBe(1)
    await app.sync()

    const coldFromCheckpoint = await openClaimsReader(context, fixture)
    expect(grantRows(coldFromCheckpoint)).toEqual(grantRows(app))
    expect(await coldFromCheckpoint.query('process', null)).toEqual({ count: 1, text: 'echo\0from-bot' })

    // A banned account decides nothing, even when its device's key is also granted writer.
    // Evaluate from the reader's verified authority cut, not the host facade.
    await app.grant({ subject: deviceSubjectOf(bot.publicKeyHex), role: 'writer' })
    const claimSource = { author: bot.publicKey, target: { kind: 'log' as const, logId: genesis.logId }, parts: [credentialPart('acct:ci-bot', att)] }
    const canBotDecide = () => decides(coldFromCheckpoint, bot.publicKeyHex, { fact: claimSource, timeMs: att.issuedAtMs })
    // Another signed-in account only writes
    const other = createLogIdentity()
    const otherAtt = host.issueJoinAttestation(genesis.logId, { deviceHex: other.publicKeyHex, accountId: 'acct:other', issuedAtMs: Date.now() })
    const otherSource = { author: other.publicKey, target: { kind: 'log' as const, logId: genesis.logId }, parts: [credentialPart('acct:other', otherAtt)] }
    await coldFromCheckpoint.caughtUp()
    expect(canBotDecide()).toBe(true)
    expect(decides(coldFromCheckpoint, other.publicKeyHex, { fact: otherSource, timeMs: otherAtt.issuedAtMs })).toBe(false)
    await app.ban(accountBanSubject('acct:ci-bot'))
    await coldFromCheckpoint.caughtUp()
    expect(canBotDecide()).toBe(false)

    // Switch to public free-for-all demo mode (anyone writes and decides on the page): an anonymous
    // guest self-attests and the checkpointed reader converges with zero execution.
    await app.grant({ subject: '@anyone', role: 'writer' })
    await app.sync()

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
    const anonOp = await anonApp.submit({
      operationId: 'verify-public-demo-2',
      updates: [{ topic: 'process', command: 'run', input: { stdin: 'public-demo' } }],
      attest: true,
    })
    await anonApp.sync()
    expect((await anonOp.finalized()).outcome).toBe('accepted')

    await coldFromCheckpoint.caughtUp()
    expect(coldFromCheckpoint.session.interruptedFolds.size).toBe(0)
    expect(await coldFromCheckpoint.query('process', null)).toEqual({ count: 2, text: 'echo\0public-demo' })
    expect(await coldFromCheckpoint.cas.get(fixture.programHash, 'public')).toBeNull()
  }, 30_000)
})
