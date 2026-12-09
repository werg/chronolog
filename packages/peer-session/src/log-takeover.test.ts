import { DatabaseSync } from 'node:sqlite'
import { MemoryBytesStore, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { computeStatementHash, type DomainProgram } from '@chronolog/kernel'
import { beforeEach, describe, expect, it } from 'vitest'
import { signHostRequest, type SequencerTakeover } from './datalog-authority.js'
import {
  LOG_SERVICE_METHODS,
  LOG_STORAGE_SCHEMA_SQL,
  connectLogService,
  createLogServiceHandler,
  createSqlLogStorage,
  openLogServiceHost,
} from './log-service.js'
import {
  LOG_CHANGED_SIGNAL,
  LogService,
  LogSession,
  activateForeignImport,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createTakeover,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  signTakeover,
  transferLog,
  verifyAuthorityBinding,
  HANDOVER_FREEZE_MS,
  HANDOVER_MAX_FREEZE_MS,
  type AdoptionStep,
  type LogExportPage,
  type LogServiceApi,
  verifyGroupEpochProof,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
const service = () => new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
/** A signed request to export a log, as someone who may take it over makes it. */
const exportRequest = (logId: string, signer: LogPrincipalIdentity) => signHostRequest({ action: 'export_log', logId, body: {}, issuedAtMs: now(), signer })

/** A source log on `a` with an exported view, and a log on `c` that imports it. */
async function setup(takeover?: { readonly governedSigners: readonly string[]; readonly governedThreshold: number; readonly timedStandbys?: readonly string[]; readonly timedDelayMs?: number }) {
  const a = service()
  const c = service()
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const admins = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const member = createLogIdentity()
  const group = 'f'.repeat(64)
  const key = generateEpochKey()
  const source = await createLog(a, {
    creator: owner,
    domains: [
      { domain: 'scores', label: 'public', isDefaultDomain: true, topics: ['scores'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key)],
    takeover: takeover ?? { governedSigners: admins.map(x => x.publicKeyHex), governedThreshold: 2 },
  })
  await admitPrincipal(a, source.logId, {
    admitter: owner,
    principalHex: member.publicKeyHex,
    role: 'writer',
    lockboxes: [await sealGroupLockbox({ logId: source.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })],
  })
  const publish = (host: LogService, score: number) =>
    host.publishExportedView(
      source.logId,
      signHostRequest({
        action: 'publish_export',
        logId: source.logId,
        body: { domain: 'scores', viewName: 'scores', entries: [['alice', new Uint8Array([score])]] },
        issuedAtMs: now(),
        signer: owner,
      }),
    )
  const target = await createLog(c, { creator: owner })
  const importCut = (statement: Parameters<typeof activateForeignImport>[2]['statement'], takeovers: Parameters<typeof activateForeignImport>[2]['takeovers'] = [], alias = 'scores') =>
    activateForeignImport(c, target.logId, {
      activator: owner,
      alias,
      sourceLogId: source.logId,
      viewName: 'scores',
      sourceGenesis: source,
      statement,
      takeovers,
    })
  return { a, c, owner, admins, member, group, key, source, target, publish, importCut }
}

function memberSession(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, resolveService?: (endpoint: string) => LogServiceApi) {
  return new LogSession({
    logId: genesis.logId,
    identity: who,
    host,
    ...(resolveService !== undefined ? { resolveService } : {}),
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [
      { domain: 'scores', topic: 'scores', programHash: notes.hash, initialState: [] },
      { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
    ],
  })
}

/** `service` as a client that never hears of takeovers: an outgoing sequencer nobody tells. */
function unaware(service: LogService): LogServiceApi {
  const api = Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown).apply(service, args)]))
  return { ...api, noteTakeovers: () => Promise.reject(new Error('unreachable')) } as unknown as LogServiceApi
}

/** Every page of an export, as one record list. */
async function exportAll(from: LogServiceApi, logId: string, exporter: LogPrincipalIdentity) {
  let page = await from.exportLog(exportRequest(logId, exporter))
  const first: LogExportPage = page
  const records: BytesStoreEntry[] = [...page.records]
  while (page.next !== null) {
    page = await from.exportLog(signHostRequest({ action: 'export_log', logId, body: { after: page.next, anchorHash: computeStatementHash(first.anchor) }, issuedAtMs: now(), signer: exporter }))
    records.push(...page.records)
  }
  return { first, last: page, records }
}

/** A signed request for one step of a handover at the successor. */
const adopt = (logId: string, step: AdoptionStep, signer: LogPrincipalIdentity) =>
  signHostRequest({ action: 'adopt_log', logId, body: { step }, issuedAtMs: now(), signer })

/** Stage an export's records and CAS nodes at `to` (what `transferLog` does between its first and last call). */
async function stage(from: LogServiceApi, to: LogServiceApi, logId: string, exporter: LogPrincipalIdentity, records: readonly BytesStoreEntry[], roots: readonly string[]) {
  await to.adoptRecords(logId, records, adopt(logId, 'records', exporter))
  let want = [...(await to.adoptCasNodes(logId, [], roots, adopt(logId, 'cas', exporter))).missing]
  while (want.length > 0) {
    const { nodes } = await from.exportCasNodes(signHostRequest({ action: 'export_log', logId, body: { hashes: want }, issuedAtMs: now(), signer: exporter }))
    const got = new Set(nodes.map(n => n.hash))
    want = [...new Set([...want.filter(h => !got.has(h)), ...(await to.adoptCasNodes(logId, nodes, [], adopt(logId, 'cas', exporter))).missing])]
  }
}

const governed = (signers: readonly LogPrincipalIdentity[]) => async (t: Parameters<Parameters<typeof transferLog>[0]['takeover']>[0]): Promise<SequencerTakeover> =>
  createTakeover({ transfer: t, successorHex: t.successorHex, signers, timeMs: now() })

describe('sequencer takeover', () => {
  beforeEach(() => {
    clock.ms = Date.now()
  })

  it('hands a log to a new sequencer, which goes on with its members, keys and views; imports follow it', async () => {
    const { a, c, owner, admins, member, group, source, target, publish, importCut } = await setup()
    const firstCut = await publish(a, 1)
    await importCut(firstCut.statement)

    // Two of the three governed signers hand the log to service B, as of A's latest statements; A is not told
    const b = service()
    clock.ms += 1_000
    const handed = await transferLog({
      from: unaware(a),
      to: b,
      logId: source.logId,
      exporter: admins[0]!,
      takeover: async t => signTakeover(await createTakeover({ transfer: t, successorHex: t.successorHex, signers: [admins[0]!], timeMs: now() }), admins[2]!),
    })
    expect(handed.notified).toBe(false)
    const takeover = handed.takeovers[0]!
    expect(await b.takeoversOf(source.logId)).toHaveLength(1)

    // Members boot from B as thin clients: the authority root is bound through the takeover
    const session = memberSession(b, source, member)
    const booted = await session.bootFromHost()
    expect(booted.unwrappedLockboxCount).toBe(1)
    const boot = await b.boot({ logId: source.logId })
    expect(verifyAuthorityBinding(source, boot.authorityStatement, boot.authorityRoot)).toBe(false)
    expect(verifyAuthorityBinding(source, boot.authorityStatement, boot.authorityRoot, boot.takeovers)).toBe(true)
    expect(verifyGroupEpochProof(source, group, 1, await b.proveGroupEpoch(source.logId, group, 1)).keyCommitment).toMatch(/^[0-9a-f]+$/u)

    // B sequences the next epoch: writes go on at the next positions
    await session.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after takeover' }, authorTimeMs: now() })
    expect((await session.syncWithHost()).pushedCount).toBe(1)
    const pulled = await b.pullAfter(source.logId, 'scores', 0)
    expect(pulled.authorityStatement.epoch).toBe(2)

    // B publishes a new cut; the importing log follows it through the takeover
    const secondCut = await publish(b, 2)
    expect(secondCut.statement.epoch).toBe(2)
    await expect(importCut(secondCut.statement)).rejects.toThrow(/not signed by the source sequencer of its epoch/u)
    await importCut(secondCut.statement, [takeover])
    const imported = await c.boot({ logId: target.logId })
    expect(imported.authorityStatement.links.foreignImports?.['scores']?.height).toBe(secondCut.height)
    // The cut A signed before the takeover still holds for a new import
    await importCut(firstCut.statement, [takeover], 'older')

    // B restarted on its store knows the log is its own, and keeps sequencing it
    const restarted = new LogService({ identity: b.identity, store: b.store, now })
    expect(await restarted.takeoversOf(source.logId)).toHaveLength(1)
    const again = memberSession(restarted, source, member)
    expect((await again.bootFromHost()).unwrappedLockboxCount).toBe(1)
    await again.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after restart' }, authorTimeMs: now() })
    expect((await again.syncWithHost()).pushedCount).toBe(1)

    // A, unaware, signs on in the old epoch once its freeze lapses: those cuts are void, before and after the relay
    clock.ms += HANDOVER_FREEZE_MS + 1
    await admitPrincipal(a, source.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    const staleCut = await publish(a, 9)
    expect(staleCut.statement.epoch).toBe(1)
    await expect(importCut(staleCut.statement, [takeover])).rejects.toThrow(/not signed by the source sequencer/u)
    await expect(importCut(staleCut.statement, [takeover], 'fresh')).rejects.toThrow(/not signed by the source sequencer/u)
  })

  it('refuses a takeover the clause does not authorise, a stale export page, and a staged log that is not the anchor', async () => {
    const { a, owner, admins, source } = await setup()
    const b = service()
    const logId = source.logId
    const outsider = createLogIdentity()
    const first = (await exportAll(a, logId, admins[0]!)).first
    // One governed signer is below the threshold of two; an outsider never counts
    for (const signers of [[admins[0]!], [admins[0]!, outsider]]) {
      const t = await createTakeover({ transfer: first, successorHex: b.identity.publicKeyHex, signers, timeMs: now() })
      await expect(b.beginAdoption({ genesis: source, takeovers: [t], request: adopt(logId, 'begin', admins[0]!) })).rejects.toThrow(/too few governed signers/u)
    }
    // Handed to someone else: B is not the successor
    const elsewhere = await createTakeover({ transfer: first, successorHex: outsider.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await expect(b.beginAdoption({ genesis: source, takeovers: [elsewhere], request: adopt(logId, 'begin', admins[0]!) })).rejects.toThrow(/ADOPT_NOT_SUCCESSOR/u)

    // While the export holds the log it takes no writes; once it moves on, a page of the old export is stale
    const admit = () => admitPrincipal(a, logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    await expect(admit()).rejects.toThrow(/LOG_FROZEN_FOR_HANDOVER/u)
    const takeover = await createTakeover({ transfer: first, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    clock.ms += HANDOVER_FREEZE_MS + 1
    await admit()
    await expect(
      a.exportLog(signHostRequest({ action: 'export_log', logId, body: { after: first.records[0]!.key, anchorHash: computeStatementHash(first.anchor) }, issuedAtMs: now(), signer: admins[0]! })),
    ).rejects.toThrow(/EXPORT_STALE/u)

    // The log as it is now is not the log the takeover goes on from
    await b.beginAdoption({ genesis: source, takeovers: [takeover], request: adopt(logId, 'begin', admins[0]!) })
    const later = await exportAll(a, logId, admins[0]!)
    expect(later.first.anchor.height).toBe(first.anchor.height + 1)
    await stage(a, b, logId, admins[0]!, later.records, later.last.roots)
    await expect(b.completeAdoption(logId, { roots: later.last.roots, notices: [] }, adopt(logId, 'complete', admins[0]!))).rejects.toThrow(/ADOPT_ANCHOR_MISMATCH/u)
    // Another takeover cannot start over it until the staged one is dropped
    const current = await createTakeover({ transfer: later.first, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await expect(b.beginAdoption({ genesis: source, takeovers: [current], request: adopt(logId, 'begin', admins[0]!) })).rejects.toThrow(/ADOPTION_IN_PROGRESS/u)
    // Nobody outside the takeover clause can drop or feed a staged handover
    await expect(b.abortAdoption(logId, adopt(logId, 'abort', outsider))).rejects.toThrow(/ADOPT_UNAUTHORIZED/u)
    await expect(b.adoptRecords(logId, [{ key: 'clock', value: new Uint8Array([1]) }], adopt(logId, 'records', outsider))).rejects.toThrow(/ADOPT_UNAUTHORIZED/u)
    // A request signed for one step does not authorize another
    await expect(b.abortAdoption(logId, adopt(logId, 'records', admins[0]!))).rejects.toThrow(/ADOPT_UNAUTHORIZED/u)
    while (!(await b.abortAdoption(logId, adopt(logId, 'abort', admins[0]!))).done);
    await b.beginAdoption({ genesis: source, takeovers: [current], request: adopt(logId, 'begin', admins[0]!) })

    // A forged record is caught by the root it must rebuild
    const forged = later.records.map(r => (r.key.startsWith('ar/m/roles/') ? { key: r.key, value: new TextEncoder().encode(new TextDecoder().decode(r.value).replace(/"reader"/u, '"admin"')) } : r))
    expect(forged).not.toEqual(later.records)
    await stage(a, b, logId, admins[0]!, forged, later.last.roots)
    await expect(b.completeAdoption(logId, { roots: later.last.roots, notices: [] }, adopt(logId, 'complete', admins[0]!))).rejects.toThrow(/ADOPT_AUTHORITY_MISMATCH/u)
    // Restaging the true records over it opens the log
    await stage(a, b, logId, admins[0]!, later.records, later.last.roots)
    expect((await b.completeAdoption(logId, { roots: later.last.roots, notices: [] }, adopt(logId, 'complete', admins[0]!))).logId).toBe(logId)
    // A log being adopted, or adopted, cannot be opened or adopted again
    await expect(b.beginAdoption({ genesis: source, takeovers: [current], request: adopt(logId, 'begin', admins[0]!) })).rejects.toThrow(/LOG_EXISTS/u)
  })

  it('keeps the log frozen while a successor still pulls its state, however long that takes', async () => {
    const { a, owner, admins, source } = await setup()
    const page = await a.exportLog(exportRequest(source.logId, admins[0]!))
    for (let i = 0; i < 2; i++) {
      clock.ms += HANDOVER_FREEZE_MS - 60_000
      await a.exportCasNodes(signHostRequest({ action: 'export_log', logId: source.logId, body: { hashes: page.roots.slice(0, 1) }, issuedAtMs: now(), signer: admins[0]! }))
    }
    await expect(admitPrincipal(a, source.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })).rejects.toThrow(/FROZEN/u)
  })

  it('frees the log when a handover is abandoned: by abort, and at most an hour after it began; admins cannot freeze it', async () => {
    const { a, owner, admins, source } = await setup()
    const admit = () => admitPrincipal(a, source.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    // The owner is an admin but no takeover principal: an export would freeze writes it cannot hand over
    await expect(a.exportLog(exportRequest(source.logId, owner))).rejects.toThrow(/REQUEST_UNAUTHORIZED:export/u)
    await admit()

    await a.exportLog(exportRequest(source.logId, admins[0]!))
    await expect(admit()).rejects.toThrow(/FROZEN/u)
    await a.abortExport(signHostRequest({ action: 'export_log', logId: source.logId, body: { abort: true as const }, issuedAtMs: now(), signer: admins[1]! }))
    await admit()

    // A handover that keeps reading never holds the log past the cap
    const page = await a.exportLog(exportRequest(source.logId, admins[0]!))
    const pull = () => a.exportCasNodes(signHostRequest({ action: 'export_log', logId: source.logId, body: { hashes: page.roots.slice(0, 1) }, issuedAtMs: now(), signer: admins[0]! }))
    for (let t = 0; t + HANDOVER_FREEZE_MS - 60_000 < HANDOVER_MAX_FREEZE_MS; t += HANDOVER_FREEZE_MS - 60_000) {
      clock.ms += HANDOVER_FREEZE_MS - 60_000
      await pull()
    }
    clock.ms += HANDOVER_FREEZE_MS
    await admit()
  })

  it('lets a standby take over alone only after the timed delay', async () => {
    const standby = service()
    const governor = createLogIdentity()
    const { a, source } = await setup({
      governedSigners: [governor.publicKeyHex],
      governedThreshold: 1,
      timedStandbys: [standby.identity.publicKeyHex],
      timedDelayMs: 60_000,
    })
    const timed = (delay: number) => (t: Parameters<Parameters<typeof transferLog>[0]['takeover']>[0]) =>
      createTakeover({ transfer: t, successorHex: t.successorHex, kind: 'timed', signers: [standby.identity], timeMs: t.anchor.time + delay })
    await expect(transferLog({ from: a, to: standby, logId: source.logId, exporter: standby.identity, takeover: timed(1_000) })).rejects.toThrow(/timed delay/u)
    clock.ms += 60_000
    await transferLog({ from: a, to: standby, logId: source.logId, exporter: standby.identity, takeover: timed(60_000) })
    expect((await standby.boot({ logId: source.logId })).authorityStatement.epoch).toBe(2)
  })

  it('hands the attesting of sign-ins on with the sequencer: the old one no longer admits devices', async () => {
    const { a, admins, source } = await setup()
    const b = service()
    await transferLog({ from: a, to: b, logId: source.logId, exporter: admins[0]!, takeover: governed([admins[0]!, admins[1]!]) })
    const device = createLogIdentity()
    const session = memberSession(b, source, device)
    await session.bootFromHost({ authenticated: false })
    const attest = (by: LogService) =>
      by.issueJoinAttestation(source.logId, { deviceHex: device.publicKeyHex, accountId: 'acct:new', issuedAtMs: now() })
    expect((await session.selfAdmit({ accountId: 'acct:new', attestation: attest(a) })).ok).toBe(false)
    const admitted = await session.selfAdmit({ accountId: 'acct:new', attestation: attest(b) })
    expect(admitted.ok).toBe(true)
    expect(admitted.principalProofVerified).toBe(true)
  })

  it('cannot be handed over when the genesis names no takeover clause', async () => {
    const a = service()
    const owner = createLogIdentity()
    const genesis = await createLog(a, { creator: owner })
    await expect(transferLog({ from: a, to: service(), logId: genesis.logId, exporter: owner, takeover: governed([owner]) })).rejects.toThrow(/names no takeover clause/u)
  })

  it('exports only to someone who may take the log over, and moves subscriptions and undelivered notices', async () => {
    const { a, owner, admins, member, group, source } = await setup()
    const outsider = createLogIdentity()
    await expect(a.exportLog(exportRequest(source.logId, outsider))).rejects.toThrow(/REQUEST_UNAUTHORIZED:export/u)

    // The owner subscribes to the team group; a member's write queues a wakeup for it on A
    const sub = await a.registerSubscription(
      signHostRequest({ action: 'subscribe', logId: source.logId, body: { group, opaqueTags: [] }, issuedAtMs: now(), signer: owner }),
    )
    const writer = memberSession(a, source, member)
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'before' }, authorTimeMs: now() })
    expect((await writer.syncWithHost()).pushedCount).toBe(1)

    expect((await exportAll(a, source.logId, admins[2]!)).last.notices).toHaveLength(1)
    const b = service()
    await transferLog({ from: a, to: b, logId: source.logId, exporter: admins[0]!, takeover: governed(admins.slice(0, 2)) })

    const deliver = (host: LogService) =>
      host.deliverNotices(signHostRequest({ action: 'deliver_notices', logId: source.logId, body: { consume: true }, issuedAtMs: now(), signer: owner }))
    expect(await deliver(b)).toHaveLength(1)
    // The subscription carries on under the same id: B's next write wakes it too
    const onB = memberSession(b, source, member)
    await onB.bootFromHost()
    await onB.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after' }, authorTimeMs: now() })
    expect((await onB.syncWithHost()).pushedCount).toBe(1)
    expect(await deliver(b)).toHaveLength(1)
    await expect(
      b.updateSubscriptionTags(
        signHostRequest({ action: 'update_subscription', logId: source.logId, body: { subscriptionId: sub.subscriptionId, opaqueTags: ['t'] }, issuedAtMs: now(), signer: owner }),
      ),
    ).resolves.toBeUndefined()
  })

  it('tells the old sequencer it was taken over: it stops sequencing and points its readers on', async () => {
    const { a, admins, member, source } = await setup()
    const b = service()
    const { takeovers, notified } = await transferLog({ from: unaware(a), to: b, logId: source.logId, exporter: admins[0]!, takeover: governed(admins.slice(0, 2)) })
    expect(notified).toBe(false)
    const takeover = takeovers[0]!

    // A takeover not signed under the clause is not taken
    const anchor = { anchor: takeover.anchor, domainTips: Object.fromEntries([...new Map(Object.entries((takeover.statement.context?.['domainTips'] ?? {}) as Record<string, { height: number; statementHash: string }>))]) }
    const forged = await createTakeover({ transfer: anchor, successorHex: createLogIdentity().publicKeyHex, signers: [createLogIdentity(), createLogIdentity()], timeMs: now() })
    await expect(a.noteTakeovers(source.logId, [forged])).rejects.toThrow(/too few governed signers/u)

    // Its listeners hear of the takeover (pulls answer it now) with a settlement mark they have not heard
    const marks: unknown[] = []
    a.signalListener = (_logId, signal) => { if (signal.topic === LOG_CHANGED_SIGNAL) marks.push((signal.payload as { mark?: unknown } | null)?.mark) }
    expect(await a.noteTakeovers(source.logId, [takeover])).toEqual({ epoch: 2, sequencerHex: b.identity.publicKeyHex })
    expect(marks).toHaveLength(1)
    expect(marks[0]).toMatch(/^1-[0-9]+$/u)
    // Learning it again changes nothing; a chain that drops it is refused
    expect((await a.noteTakeovers(source.logId, [takeover])).epoch).toBe(2)
    expect(marks).toHaveLength(1)
    a.signalListener = null
    await expect(a.noteTakeovers(source.logId, [])).rejects.toThrow(/TAKEOVERS_DIVERGE/u)

    const stale = memberSession(a, source, member)
    await stale.bootFromHost().catch(() => undefined)
    await stale.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'too late' }, authorTimeMs: now() })
    // The write cannot go out there: the sync says why and keeps it queued (reading goes on)
    const result = await stale.syncWithHost()
    expect(result.rejected.map(r => r.code)).toContain('LOG_HANDED_OVER')
    expect(stale.pendingCount).toBe(1)
    // A reader of A learns where the log went from what A serves
    expect((await a.boot({ logId: source.logId })).takeovers).toHaveLength(1)
    const restarted = new LogService({ identity: a.identity, store: a.store, now })
    expect(await restarted.takeoversOf(source.logId)).toHaveLength(1)
  })

  it('hands a log larger than any request body between SQLite-backed services over HTTP, page by page', async () => {
    const sqlStore = (): BytesStore => {
      const db = new DatabaseSync(':memory:')
      db.exec(LOG_STORAGE_SCHEMA_SQL)
      return createSqlLogStorage({
        run: (sql, params) => void db.prepare(sql).run(...params),
        all: (sql, params) => db.prepare(sql).all(...params),
      })
    }
    let largestBody = 0
    const hosted = (store: BytesStore) => {
      const host = openLogServiceHost({ identity: createLogIdentity(), store, now })
      const handler = createLogServiceHandler(host, { prefix: '/log' })
      const api = connectLogService('http://service.test/log', {
        fetch: async (input, init) => {
          const size = typeof init.body === 'string' ? new TextEncoder().encode(init.body).byteLength : 0
          largestBody = Math.max(largestBody, size)
          return (await handler(new Request(input, init)))!
        },
      })
      return { host, api }
    }
    const from = hosted(sqlStore())
    const to = hosted(sqlStore())
    const owner = createLogIdentity()
    const governors = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(from.api, {
      creator: owner,
      domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' }],
      takeover: { governedSigners: governors.map(g => g.publicKeyHex), governedThreshold: 2 },
    })
    const writer = new LogSession({
      logId: genesis.logId, identity: owner, host: from.api, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }],
    })
    // About 6 MiB of entries: more than the 4 MiB a request body may carry
    const blob = 'x'.repeat(150_000)
    for (let i = 0; i < 40; i++) {
      await writer.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i, blob }, authorTimeMs: now() })
      if (i % 5 === 4) await writer.syncWithHost()
    }
    await from.api.publishExportedView(
      genesis.logId,
      signHostRequest({ action: 'publish_export', logId: genesis.logId, body: { domain: 'feed', viewName: 'count', entries: [['n', new Uint8Array([40])]] }, issuedAtMs: now(), signer: owner }),
    )

    const progress: number[] = []
    const handed = await transferLog({
      from: from.api, to: to.api, logId: genesis.logId, exporter: governors[0]!, takeover: governed(governors),
      onProgress: p => progress.push(p.records),
    })
    expect(handed.notified).toBe(true)
    expect(new Set(progress).size).toBeGreaterThan(4)
    expect(largestBody).toBeLessThan(4 * 1024 * 1024)

    // Every entry made it, and the successor sequences and reconciles the log
    const seen = new Set<number>()
    for (let cursor = 0, more = true; more; ) {
      const page = await to.api.pullAfter(genesis.logId, 'feed', cursor)
      for (const e of page.entries) seen.add(e.position)
      cursor = page.nextPosition
      more = page.more
    }
    expect(seen.size).toBe(40)
    const pulled = await to.api.pullAfter(genesis.logId, 'feed', 0)
    expect(pulled.authorityStatement.epoch).toBe(2)
    const reader = new LogSession({
      logId: genesis.logId, identity: owner, host: to.api, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }],
    })
    await reader.bootFromHost()
    await reader.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i: 40 }, authorTimeMs: now() })
    expect((await reader.syncWithHost()).pushedCount).toBe(1)
    expect((await to.api.pullAfter(genesis.logId, 'feed', 40)).entries).toHaveLength(1)
  })

  it('moves a session to the successor the takeover names: its waiting writes settle there', async () => {
    const { a, admins, member, source } = await setup()
    const b = service()
    const services = new Map<string, LogServiceApi>([['https://b.example/log', b]])
    const writer = memberSession(a, source, member, endpoint => services.get(endpoint)!)
    await writer.bootFromHost()
    await transferLog({
      from: a, to: b, logId: source.logId, exporter: admins[0]!,
      takeover: t => createTakeover({ transfer: t, successorHex: t.successorHex, signers: admins.slice(0, 2), timeMs: now(), successorEndpoint: 'https://b.example/log' }),
    })
    // Written against A after the handover: A refuses it, the session follows the chain to B
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'moved' }, authorTimeMs: now() })
    const res = await writer.syncWithHost()
    expect(res.rejected).toEqual([])
    expect(writer.host).toBe(b)
    expect(writer.pendingCount).toBe(0)
    // A service the endpoint resolves to that is not the new sequencer is never followed
    const stray = memberSession(a, source, member, () => service())
    await stray.bootFromHost()
    expect(await stray.followSuccessor()).toBe(false)
  })
})

