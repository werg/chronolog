import { DatabaseSync } from 'node:sqlite'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex } from '@chronolog/canonical'
import { computeStatementHash, encodeKernelCbor, signStatement, type DomainProgram, type DomainSettlementStatement } from '@chronolog/kernel'
import { beforeAll, describe, expect, it } from 'vitest'
import { signHostRequest } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { LOG_STORAGE_SCHEMA_SQL, connectLogService, createLogServiceHandler, createSqlLogStorage, openLogServiceHost } from './log-service.js'
import {
  LOG_SERVICE_METHODS,
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  restoreLog,
  rotateGroupEpoch,
  sealGroupLockbox,
  type DomainLogGenesis,
  type LogHistorySource,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type RestorePage,
  type RestoreStep,
  type StoredLogEntry,
} from './log-session.js'

/**
 * A service that lost a log's store (or deleted the log) but kept its sequencer identity gets the
 * log back from a device that holds its whole history: the same statements and entries, the same
 * authority, and the log goes on from there.
 */
const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
/** Past the authority link lag: the next domain write settles an empty authority height first. */
const LINK_LAG_MS = 11 * 60_000

const sequencer = createLogIdentity({ accountId: 'svc' })
const owner = createLogIdentity({ accountId: 'acct:owner' })
const member = createLogIdentity({ accountId: 'acct:member' })
const reader = createLogIdentity({ accountId: 'acct:reader' })
const group = 'e'.repeat(64)
const key1 = generateEpochKey()
const key2 = generateEpochKey()

/** A client whose service can be swapped (the same address, a service with a fresh store behind it). */
function swappable(initial: LogService): { api: LogServiceApi; use(service: LogService): void } {
  let current = initial
  const api = Object.fromEntries(
    LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (current[m] as (...a: unknown[]) => unknown).apply(current, args)]),
  ) as unknown as LogServiceApi
  return { api, use: service => { current = service } }
}

function deviceSession(host: LogServiceApi, genesis: DomainLogGenesis, who: LogPrincipalIdentity, store?: MemoryBytesStore) {
  return LogSession.open({
    logId: genesis.logId,
    identity: who,
    host,
    now,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [
      { domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] },
      { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
    ],
    ...(store !== undefined ? { store } : {}),
  })
}

const pullRequest = (logId: string, domain: string, signer: LogPrincipalIdentity = owner) =>
  signHostRequest({ action: 'pull', logId, body: { domain }, issuedAtMs: now(), signer })
const restoreRequest = (logId: string, step: RestoreStep, signer: LogPrincipalIdentity = owner) =>
  signHostRequest({ action: 'restore_log', logId, body: { step }, issuedAtMs: now(), signer })

/** Every statement and entry of every domain a service holds, as its readers get them. */
async function historyOf(service: Pick<LogServiceApi, 'pullAfter' | 'getStatement'>, genesis: DomainLogGenesis) {
  const out = new Map<string, { statements: DomainSettlementStatement[]; entries: StoredLogEntry[] }>()
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const label = domain === 'authority' ? 'public' : genesis.domains.find(d => d.domain === domain)!.label
    const opts = (signer?: LogPrincipalIdentity) => (label === 'public' ? undefined : { reader: pullRequest(genesis.logId, domain, signer) })
    const entries: StoredLogEntry[] = []
    let after = 0
    let tipHeight: number
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, after, opts())
      tipHeight = page.tipHeight
      for (const e of page.entries) if (e.position > after) entries.push(e)
      if (!page.more) break
      after = page.nextPosition
    }
    const statements: DomainSettlementStatement[] = []
    for (let h = 0; h <= tipHeight; h++) statements.push((await service.getStatement(genesis.logId, domain, h, opts()))!)
    out.set(domain, { statements, entries })
  }
  return out
}

function sourceOf(genesis: DomainLogGenesis, history: Awaited<ReturnType<typeof historyOf>>): LogHistorySource {
  return {
    genesis,
    takeovers: [],
    tipHeight: domain => history.get(domain)!.statements.length - 1,
    statements: (domain, from, to) => Promise.resolve(history.get(domain)!.statements.slice(from, to + 1)),
    entries: (domain, from, to) => Promise.resolve(history.get(domain)!.entries.filter(e => e.position >= from && e.position <= to)),
  }
}

/** A canonical encoding: the device store keeps CBOR (sorted keys), the service JSON. */
const wire = (v: unknown) => bytesToHex(encodeKernelCbor(v))

let original: LogService
let genesis: DomainLogGenesis
let client: ReturnType<typeof swappable>
let ownerStore: MemoryBytesStore
let memberStore: MemoryBytesStore
let before: Awaited<ReturnType<typeof historyOf>>

beforeAll(async () => {
  original = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
  client = swappable(original)
  genesis = await createLog(original, {
    creator: owner,
    domains: [
      { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key1)],
  })
  const logId = genesis.logId
  const seal = (who: LogPrincipalIdentity, epoch: number, epochKey: Uint8Array) =>
    sealGroupLockbox({ logId, group, epoch, epochKey, recipientPublicKeyHex: who.publicKeyHex, recipientWrapPublicKey: who.wrapPublicKey })
  // Several authority changes: two admissions and a rotation
  await admitPrincipal(original, logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [await seal(member, 1, key1)] })
  await admitPrincipal(original, logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })

  ownerStore = new MemoryBytesStore()
  memberStore = new MemoryBytesStore()
  const ownerSession = await deviceSession(client.api, genesis, owner, ownerStore)
  ownerSession.setGroupKey(group, 1, key1)
  const memberSession = await deviceSession(client.api, genesis, member, memberStore)
  memberSession.setGroupKey(group, 1, key1)
  for (let i = 0; i < 3; i++) {
    await ownerSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: `feed-${i}` } })
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `team-${i}` } })
    await ownerSession.syncWithHost()
    await memberSession.syncWithHost()
    clock.ms += LINK_LAG_MS
  }
  await rotateGroupEpoch(original, logId, { rotator: owner, next: groupEpoch(group, key2, 2), newLockboxes: [await seal(member, 2, key2), await seal(owner, 2, key2)] })
  ownerSession.setGroupKey(group, 2, key2)
  memberSession.setGroupKey(group, 2, key2)
  // An exported view settles a statement with no entries, mid-chain
  await original.publishExportedView(
    logId,
    signHostRequest({ action: 'publish_export', logId, body: { domain: 'feed', viewName: 'v', entries: [['k', new Uint8Array([1])]] }, issuedAtMs: now(), signer: owner }),
  )
  clock.ms += LINK_LAG_MS
  await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'team-3' } })
  await ownerSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'feed-3' } })
  await memberSession.syncWithHost()
  await ownerSession.syncWithHost()
  await memberSession.syncWithHost()
  await ownerSession.flush()
  await memberSession.flush()
  before = await historyOf(original, genesis)
  expect(before.get('team')!.entries).toHaveLength(4)
  expect(ownerSession.canRestoreHost).toBe(true)
}, 300_000)

describe('restoring a log onto its service', () => {
  it('a full replica gives a service with a fresh store the same log, which goes on from it', async () => {
    const restored = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
    client.use(restored)
    const ownerSession = await deviceSession(client.api, genesis, owner, ownerStore)
    expect(ownerSession.canRestoreHost).toBe(true)
    await expect(ownerSession.syncWithHost()).rejects.toThrow(/LOG_NOT_FOUND/u)

    const res = await ownerSession.restoreHost()
    expect(res.restored).toBe(true)
    expect(res.statements).toBe([...before.values()].reduce((n, d) => n + d.statements.length, 0))
    // The same statements and entries in every domain, the same authority root
    const after = await historyOf(restored, genesis)
    for (const [domain, h] of before) {
      expect(after.get(domain)!.statements.map(wire)).toEqual(h.statements.map(wire))
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
    }
    const [a, b] = await Promise.all([original.pullAfter(genesis.logId, 'feed', 0), restored.pullAfter(genesis.logId, 'feed', 0)])
    expect(b.authorityRoot).toBe(a.authorityRoot)
    expect(wire(b.authorityStatement)).toBe(wire(a.authorityStatement))
    // The owner's own lockboxes are stored again
    expect(await restored.fetchLockbox(genesis.logId, group, 2, owner.publicKeyHex)).not.toBeNull()
    // Again: the service holds the log now
    expect((await ownerSession.restoreHost()).restored).toBe(false)

    // Other devices go on without divergence; new writes chain onto the restored tips
    const memberSession = await deviceSession(client.api, genesis, member, memberStore)
    const synced = await memberSession.syncWithHost()
    expect(synced.rejected).toEqual([])
    expect(memberSession.divergence.statements).toEqual([])
    const teamTip = before.get('team')!.statements.at(-1)!
    // Later than every restored note: authored order breaks a time tie by fact id
    clock.ms += 1_000
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after' } })
    expect((await memberSession.syncWithHost()).rejected).toEqual([])
    const next = (await restored.getStatement(genesis.logId, 'team', teamTip.height + 1, { reader: pullRequest(genesis.logId, 'team') }))!
    expect(next.predecessor).toBe(computeStatementHash(teamTip))
    expect((await ownerSession.syncWithHost()).rejected).toEqual([])
    expect(ownerSession.divergence.statements).toEqual([])
    const texts = (s: LogSession, domain: string, topic: string) => (s.getEngine(domain).getTopicState(topic) as { text: string }[]).map(n => n.text)
    expect(texts(ownerSession, 'team', 'notes')).toEqual(['team-0', 'team-1', 'team-2', 'team-3', 'after'])
    expect(texts(ownerSession, 'feed', 'feed')).toEqual(['feed-0', 'feed-1', 'feed-2', 'feed-3'])
    // A new device reads it all from the restored service
    const fresh = await deviceSession(client.api, genesis, owner)
    fresh.setGroupKey(group, 1, key1)
    fresh.setGroupKey(group, 2, key2)
    expect((await fresh.syncWithHost()).rejected).toEqual([])
    expect(texts(fresh, 'team', 'notes')).toEqual(['team-0', 'team-1', 'team-2', 'team-3', 'after'])
    client.use(original)
  }, 300_000)

  it('restores a log the service deleted, over HTTP onto SQLite storage', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    const store = createSqlLogStorage({ run: (sql, params) => void db.prepare(sql).run(...params), all: (sql, params) => db.prepare(sql).all(...params) })
    const service = openLogServiceHost({ identity: sequencer, store, now })
    const handler = createLogServiceHandler(service, { prefix: '/log' })
    const api = connectLogService('http://service.test/log', { fetch: async (input, init) => (await handler(new Request(input, init)))! })
    await restoreLog({ service: api, history: sourceOf(genesis, before), signer: owner, now })
    await service.deleteLog(signHostRequest({ action: 'delete_log', logId: genesis.logId, body: {}, issuedAtMs: now(), signer: owner }))
    // Not found, also after a restart over the same store
    await expect(service.genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await expect(openLogServiceHost({ identity: sequencer, store, now }).genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await restoreLog({ service: api, history: sourceOf(genesis, before), signer: owner, now })
    const after = await historyOf(service, genesis)
    for (const [domain, h] of before) {
      expect(after.get(domain)!.statements.map(wire)).toEqual(h.statements.map(wire))
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
    }
  }, 300_000)

  it('restores and deletes a log larger than one store batch on a store that caps batches', async () => {
    const store = new MemoryBytesStore()
    const service = new LogService({ identity: sequencer, store, now })
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    await service.deleteLog(signHostRequest({ action: 'delete_log', logId: genesis.logId, body: {}, issuedAtMs: now(), signer: owner }))
    await expect(new LogService({ identity: sequencer, store, now }).genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    expect((await historyOf(service, genesis)).get('authority')!.statements.map(wire)).toEqual(before.get('authority')!.statements.map(wire))
  }, 300_000)

  it('resumes a restore that stopped part way', async () => {
    const service = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
    const logId = genesis.logId
    await service.beginRestore({ genesis, takeovers: [], request: restoreRequest(logId, 'begin') })
    const auth = before.get('authority')!
    await service.restoreRecords(logId, { domain: 'authority', statements: auth.statements.slice(0, 3), entries: auth.entries.filter(e => e.statementHeight < 3) }, restoreRequest(logId, 'records'))
    // A page sent again is taken as already staged
    const progress = await service.restoreRecords(logId, { domain: 'authority', statements: auth.statements.slice(0, 3), entries: auth.entries.filter(e => e.statementHeight < 3) }, restoreRequest(logId, 'records'))
    expect(progress['authority']!.height).toBe(2)
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    expect((await historyOf(service, genesis)).get('feed')!.statements.map(wire)).toEqual(before.get('feed')!.statements.map(wire))
  }, 300_000)

  it('an application session reports that its service lost the log, and restores it', async () => {
    const first = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
    const host = swappable(first)
    const g = await createLog(first, { creator: owner, domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' }] })
    await admitPrincipal(first, g.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
    const writer = await LogSession.open({ logId: g.logId, identity: member, host: host.api, now, domains: g.domains })
    await writer.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'one' } })
    expect((await writer.syncWithHost()).rejected).toEqual([])
    const app = await LogApplicationSession.open({ genesis: g, identity: owner, host: host.api, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await app.sync()
    expect(app.status).toMatchObject({ syncError: null, hostMissing: false, canRestoreHost: true })

    host.use(new LogService({ identity: sequencer, store: new MemoryBytesStore(), now }))
    await app.sync()
    expect(app.status.hostMissing).toBe(true)
    expect((await app.restoreHost()).restored).toBe(true)
    expect(app.status).toMatchObject({ syncError: null, hostMissing: false })
    // The writer goes on where it was
    await writer.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'two' } })
    expect((await writer.syncWithHost()).rejected).toEqual([])
    expect(writer.divergence.statements).toEqual([])
    await app.sync()
    expect(app.status.syncError).toBeNull()
    await app.close()
  }, 300_000)

  describe('refuses', () => {
    const logId = () => genesis.logId
    /** A fresh service with the sequencer's identity, a restore begun, and the authority staged. */
    async function begun(stageAuthority = true) {
      const service = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
      await service.beginRestore({ genesis, takeovers: [], request: restoreRequest(logId(), 'begin') })
      if (stageAuthority) {
        const auth = before.get('authority')!
        await service.restoreRecords(logId(), { domain: 'authority', ...auth }, restoreRequest(logId(), 'records'))
      }
      return service
    }
    const records = (service: LogService, page: RestorePage) => service.restoreRecords(logId(), page, restoreRequest(logId(), 'records'))
    const feed = () => before.get('feed')!

    it('a tampered entry', async () => {
      const service = await begun()
      const entries = feed().entries.map((e, i) =>
        i === 1 ? ({ ...e, publicFact: { ...e.publicFact!, parts: [{ ...e.publicFact!.parts[0]!, input: { text: 'forged' } }] } } as StoredLogEntry) : e,
      )
      await expect(records(service, { domain: 'feed', statements: feed().statements, entries })).rejects.toThrow(/RESTORE_ENTRY_INVALID/u)
      // An entry left out
      await expect(records(service, { domain: 'feed', statements: feed().statements, entries: feed().entries.slice(1) })).rejects.toThrow(/RESTORE_ENTRIES_MISSING/u)
    }, 120_000)

    it('a missing statement', async () => {
      const service = await begun()
      const statements = feed().statements.filter(s => s.height !== 2)
      await expect(records(service, { domain: 'feed', statements, entries: feed().entries })).rejects.toThrow(/RESTORE_STATEMENT_OUT_OF_ORDER/u)
    }, 120_000)

    it('a statement signed by another key', async () => {
      const service = await begun()
      const other = createLogIdentity()
      const statements = feed().statements.map(s => {
        if (s.height !== 1) return s
        const { signatures: _signatures, ...body } = s
        return { ...body, signatures: [signStatement(body, other.publicKey, other.signingSeed)] }
      })
      await expect(records(service, { domain: 'feed', statements, entries: feed().entries })).rejects.toThrow(/RESTORE_STATEMENT_UNSIGNED/u)
    }, 120_000)

    it('domains before the authority they link', async () => {
      const service = await begun(false)
      await expect(records(service, { domain: 'feed', ...feed() })).rejects.toThrow(/RESTORE_AUTHORITY_FIRST/u)
    }, 120_000)

    it('a requester who is not an admin of the restored log', async () => {
      const service = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
      await expect(restoreLog({ service, history: sourceOf(genesis, before), signer: member, now })).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
      // An admin completes what was staged
      await service.completeRestore(logId(), restoreRequest(logId(), 'complete'))
      expect((await service.genesisOf(logId())).logId).toBe(logId())
    }, 300_000)

    it('a log the service holds, and a service that is not its sequencer', async () => {
      await expect(original.beginRestore({ genesis, takeovers: [], request: restoreRequest(logId(), 'begin') })).rejects.toThrow(/LOG_EXISTS/u)
      const stranger = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
      await expect(stranger.beginRestore({ genesis, takeovers: [], request: restoreRequest(logId(), 'begin') })).rejects.toThrow(/RESTORE_NOT_SEQUENCER/u)
    }, 120_000)

    it('an incomplete restore, and drops it on abort', async () => {
      const service = await begun()
      await expect(service.completeRestore(logId(), restoreRequest(logId(), 'complete'))).rejects.toThrow(/RESTORE_INCOMPLETE/u)
      await expect(service.abortRestore(logId(), restoreRequest(logId(), 'abort', member))).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
      while (!(await service.abortRestore(logId(), restoreRequest(logId(), 'abort'))).done) { /* next batch */ }
      // Begun again from nothing
      const progress = await service.beginRestore({ genesis, takeovers: [], request: restoreRequest(logId(), 'begin') })
      expect(progress['authority']!.height).toBe(-1)
    }, 120_000)
  })
})
