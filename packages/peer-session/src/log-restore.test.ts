import { DatabaseSync } from 'node:sqlite'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor, type DomainProgram } from '@chronolog/kernel'
import { beforeAll, describe, expect, it } from 'vitest'
import { signHostRequest } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { LogStoreKeys } from './log-session-storage.js'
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
  publishExportedView,
  restoreLog,
  rotateGroupEpoch,
  sealGroupLockbox,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type RestorePage,
  type RestoreStep,
  type StoredLogEntry,
} from './log-session.js'
import { keptLockbox } from './log-testing.js'

/**
 * A service that lost a log's store (or deleted the log) gets the log back from a device that holds
 * its whole history: the same entries, the same authority, and the log goes on from there. The
 * service is only a store, so any service may take a log back for its owners.
 */
const notes: DomainProgram = {
  hash: 'd'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
/** A gap between rounds of writes. */
const LINK_LAG_MS = 11 * 60_000

const sequencer = createLogIdentity()
const owner = createLogIdentity()
const member = createLogIdentity()
const reader = createLogIdentity()
const group = 'e'.repeat(64)
const key1 = generateEpochKey()
const key2 = generateEpochKey()

/** A client whose service can be swapped (the same address, a service with a fresh store behind it). */
function swappable(initial: LogService): { api: LogServiceApi; use(service: LogService): void } {
  let current = initial
  const api = { ...Object.fromEntries(
    LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (current[m] as (...a: unknown[]) => unknown).apply(current, args)]),
  ), address: HERE } as unknown as LogServiceApi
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

/** Where these services are reached: what their requests are made out to. */
const HERE = 'http://service.test'
const pullRequest = (logId: string, domain: string, signer: LogPrincipalIdentity = owner) =>
  signHostRequest({ to: HERE, action: 'pull', logId, body: { domain }, issuedAtMs: now(), signer })
const restoreRequest = (logId: string, step: RestoreStep, signer: LogPrincipalIdentity = owner) =>
  signHostRequest({ to: HERE, action: 'restore_log', logId, body: { step }, issuedAtMs: now(), signer })

/** Every entry of every domain a service holds, as its readers get them, in authored order. */
async function historyOf(service: Pick<LogServiceApi,'pullAfter'>, genesis: DomainLogGenesis) {
  const out = new Map<string,{entries: StoredLogEntry[]}>()
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const entries: StoredLogEntry[] = []
    let cursor = ''
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, cursor, domain === 'team' ? { reader: pullRequest(genesis.logId,domain) } : {})
      entries.push(...page.entries)
      if (!page.more) break
      cursor = page.next
    }
    // The service's own cursor is no order of the log: compare in authored order
    entries.sort((a, b) => a.authorTime - b.authorTime || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0))
    out.set(domain,{entries})
  }
  return out
}
const sourceOf = (genesis: DomainLogGenesis, history: Awaited<ReturnType<typeof historyOf>>) => ({genesis, entries:[...history.values()].flatMap(r => r.entries)})

const wire = (v: unknown) => bytesToHex(encodeKernelCbor(v))

let original: LogService
let genesis: DomainLogGenesis
let client: ReturnType<typeof swappable>
let ownerStore: MemoryBytesStore
let memberStore: MemoryBytesStore
let before: Awaited<ReturnType<typeof historyOf>>

beforeAll(async () => {
  original = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
  client = swappable(original)
  genesis = await createLog(original, {
    creator: owner, creatorAccountId: 'acct:owner',
    domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
      { domain: 'team', privacy: { content: { group } }, topics: ['notes'] },
    ],
    initialGroups: [groupEpoch(group, key1)],
  })
  const logId = genesis.logId
  const seal = (who: LogPrincipalIdentity, epoch: number, epochKey: Uint8Array) =>
    sealGroupLockbox({ logId, group, epoch, epochKey, recipientPublicKeyHex: who.publicKeyHex, recipientWrapPublicKey: who.wrapPublicKey })
  // Several authority changes: two admissions and a rotation
  await admitPrincipal(original, logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [await seal(member, 1, key1)] })
  await admitPrincipal(original, logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
  // Members write after their admission
  clock.ms += 1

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
  // An exported view, mid-history
  await publishExportedView(original, logId, owner, { domain: 'feed', viewName: 'v', entries: [['k', new Uint8Array([1])]] }, { nowMs: now })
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
    const restored = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    client.use(restored)
    const ownerSession = await deviceSession(client.api, genesis, owner, ownerStore)
    expect(ownerSession.canRestoreHost).toBe(true)
    await expect(ownerSession.syncWithHost()).rejects.toThrow(/LOG_NOT_FOUND/u)

    const res = await ownerSession.restoreHost()
    expect(res.restored).toBe(true)
    expect(res.entries).toBe([...before.values()].reduce((n, d) => n + d.entries.length, 0))
    // The same statements and entries in every domain, the same authority root
    const after = await historyOf(restored, genesis)
    for (const [domain, h] of before) {
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
    }
    // The owner's own lockboxes are stored again
    expect(await keptLockbox(restored, genesis.logId, group, 2, owner.publicKeyHex, owner, now())).not.toBeNull()
    // Again: the service holds the log now
    expect((await ownerSession.restoreHost()).restored).toBe(false)

    // Other devices go on without divergence; new writes chain onto the restored tips
    const memberSession = await deviceSession(client.api, genesis, member, memberStore)
    const synced = await memberSession.syncWithHost()
    expect(synced.rejected).toEqual([])
    const teamTip = before.get('team')!.entries.at(-1)!
    // Later than every restored note: authored order breaks a time tie by fact id
    clock.ms += 1_000
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after' } })
    expect((await memberSession.syncWithHost()).rejected).toEqual([])
    const team = (await historyOf(restored, genesis)).get('team')!.entries
    expect(team).toHaveLength(before.get('team')!.entries.length + 1)
    expect(team.at(-2)!.factId).toBe(teamTip.factId)
    expect((await ownerSession.syncWithHost()).rejected).toEqual([])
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

  it('a restored service that signs anchors goes on with its own chain, never equivocating', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, now, autoAnchor: false })
    const host = swappable(first)
    // The service is the log's only settlement signer (docs/FINALITY.md)
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', finality: notaryPolicy(sequencer.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }), domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
    ] })
    const device = await deviceSession(host.api, g, owner, new MemoryBytesStore())
    const write = async (text: string) => {
      clock.ms += 10
      await device.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: text })
      await device.syncWithHost()
      await first.anchor(g.logId)
      clock.ms += 1_001
      await first.anchor(g.logId)
      await device.syncWithHost()
    }
    for (const text of ['one', 'two']) await write(text)
    const held = device.anchorStatements('feed').filter(a => a.signer === sequencer.publicKeyHex)
    const head = Math.max(...held.map(a => a.seq))
    expect(head).toBeGreaterThan(1)
    expect(device.finality('feed').finalCount).toBe(2)

    // The service loses its store and is given the log back by the device
    const replacement = new LogService({ origins: [HERE], identity: sequencer, now, autoAnchor: false })
    host.use(replacement)
    expect((await device.restoreHost()).restored).toBe(true)
    clock.ms += 10
    await device.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'three' })
    await device.syncWithHost()
    const signed = await replacement.anchor(g.logId)
    // Its next statement follows its last one: no position is signed twice
    expect(signed.find(a => a.domain === 'feed')!.seq).toBe(head + 1)
    clock.ms += 1_001
    await replacement.anchor(g.logId)
    await device.syncWithHost()
    expect(device.finality('feed').equivocations).toEqual([])
    expect(device.finality('feed').finalCount).toBe(3)
  })

  it('a device holding later statements than the restoring one hands the service its chain head back', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, now, autoAnchor: false })
    const host = swappable(first)
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', finality: notaryPolicy(sequencer.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }), domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
    ] })
    const stale = await deviceSession(host.api, g, owner, new MemoryBytesStore())
    const laterStore = new MemoryBytesStore()
    let later = await deviceSession(host.api, g, owner, laterStore)
    clock.ms += 10
    await stale.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'one' })
    await stale.syncWithHost()
    await first.anchor(g.logId)
    clock.ms += 1_001
    await first.anchor(g.logId)
    await stale.syncWithHost()
    // Statements the restoring device never saw
    clock.ms += 10
    await later.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'two' })
    await later.syncWithHost()
    await first.anchor(g.logId)
    clock.ms += 1_001
    await first.anchor(g.logId)
    await later.syncWithHost()
    await later.flush()
    const ownHead = (s: LogSession) => Math.max(...s.anchorStatements('feed').filter(a => a.signer === sequencer.publicKeyHex).map(a => a.seq))
    expect(ownHead(later)).toBeGreaterThan(ownHead(stale))

    const replacement = new LogService({ origins: [HERE], identity: sequencer, now, autoAnchor: false })
    host.use(replacement)
    expect((await stale.restoreHost()).restored).toBe(true)
    // The device with the later statements comes back and boots
    later = await deviceSession(host.api, g, owner, laterStore)
    await later.bootFromHost()
    await later.syncWithHost()
    clock.ms += 10
    await later.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'three' })
    await later.syncWithHost()
    const signed = await replacement.anchor(g.logId)
    expect(signed.find(a => a.domain === 'feed')!.seq).toBe(ownHead(later) + 1)
    clock.ms += 1_001
    await replacement.anchor(g.logId)
    await later.syncWithHost()
    expect(later.finality('feed').equivocations).toEqual([])
  })

  it('a signing device that lost its store signs nothing before it read its statements back', async () => {
    const service = new LogService({ origins: [HERE], identity: sequencer, now, autoAnchor: false })
    const g = await createLog(service, { creator: owner, creatorAccountId: 'acct:owner', finality: { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 }, domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
    ] })
    const device = await deviceSession(service, g, owner, new MemoryBytesStore())
    await device.bootFromHost()
    clock.ms += 10
    await device.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'one' })
    await device.syncWithHost()
    clock.ms += 1_001
    await device.syncWithHost()
    const head = Math.max(...device.anchorStatements('feed').filter(a => a.signer === owner.publicKeyHex).map(a => a.seq))
    expect(head).toBeGreaterThanOrEqual(1)

    // The same key on a device with an empty store: nothing to sign from yet
    // (opened with the genesis, so it knows itself a signer before any boot)
    const again = await LogSession.open({ logId: g.logId, genesis: g, identity: owner, host: service, now, domains: g.domains, programs: [notes],
      initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }], store: new MemoryBytesStore() })
    clock.ms += 10
    await again.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'two' })
    expect(await again.publishAnchors()).toEqual([])
    await again.syncWithHost()
    const mine = again.anchorStatements('feed').filter(a => a.signer === owner.publicKeyHex).map(a => a.seq)
    expect(new Set(mine).size).toBe(mine.length)
    expect(Math.max(...mine)).toBe(head + 1)
    expect(again.finality('feed').equivocations).toEqual([])
  })

  it('a fresh reader can execute a restored binding using only the replacement service', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, now })
    const host = swappable(first)
    // The owner's device anchors the log with a short window (docs/FINALITY.md)
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', finality: { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 }, domains: [
      { domain: 'public', isDefaultDomain: true, topics: ['notes'] },
    ] })
    const open = (identity: LogPrincipalIdentity) => LogApplicationSession.open({
      genesis: g, identity, host: host.api, store: new MemoryBytesStore(), now, syncIntervalMs: 0,
    })
    const app = await open(owner)
    try {
      await app.sync()
      const dep = await app.cas.put(utf8('export const mark = "restored"'), [], 'public')
      const module = await app.cas.put(utf8(`import { mark } from 'dep'; export default {
        reduce(state) { return { ok: true, state }; }, query(state) { return { mark, state }; }
      }`), [], 'public')
      const leaf = await app.cas.put(utf8('linked resource'), [], 'public')
      const config = await app.cas.put(utf8('configuration resource'), [leaf], 'public')
      const initial = await app.cas.put(utf8('initial resource'), [], 'public')
      const unrelated = await app.cas.put(utf8('unrelated local resource'), [], 'public')
      const withdrawn = await app.cas.put(utf8('withdrawn resource'), [], 'public')
      const ref = (hash: string) => `cas:sha256-${hash}`
      expect((await app.session.bindTopic({ domain: 'public', topic: 'notes', module: ref(module),
        imports: { dep: ref(dep) }, config: { ref: ref(config) }, initialState: ref(initial),
      })).ok).toBe(true)
      await app.sync()
      expect(await app.query('notes', null)).toEqual({ mark: 'restored', state: ref(initial) })

      clock.ms++
      const write = await app.write('notes', 'add', { resource: ref(withdrawn) })
      await app.sync()
      // The device's own word on its seat came between, and a device dates what it signs one after the other
      clock.ms += 1_002
      await app.sync()
      await app.sync()
      expect((await write.finalized()).outcome).toBe('accepted')
      clock.ms++
      await app.withdraw([write.id])

      const replacement = new LogService({ origins: [HERE], identity: sequencer, now })
      host.use(replacement)
      expect((await app.restoreHost()).restored).toBe(true)
      const content = await replacement.getContent(g.logId, [module, dep, config, leaf, initial, unrelated, withdrawn])
      expect(content.absent).toEqual([unrelated, withdrawn])
      const fresh = await open(createLogIdentity())
      try {
        // A fresh device installs its first checkpoint after sync returns.
        await fresh.caughtUp()
        expect(await fresh.query('notes', null)).toEqual({ mark: 'restored', state: ref(initial) })
      } finally { await fresh.close() }
    } finally { await app.close() }
  })

  it('restores a log the service deleted, over HTTP onto SQLite storage', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    const store = createSqlLogStorage({ run: (sql, params) => void db.prepare(sql).run(...params), all: (sql, params) => db.prepare(sql).all(...params) })
    const service = openLogServiceHost({ origins: [HERE], identity: sequencer, store, now })
    const handler = createLogServiceHandler(service, { prefix: '/log' })
    const api = connectLogService('http://service.test/log', { fetch: async (input, init) => (await handler(new Request(input, init)))! })
    await restoreLog({ service: api, history: sourceOf(genesis, before), signer: owner, now })
    await service.deleteLog(signHostRequest({ to: HERE, action: 'delete_log', logId: genesis.logId, body: {}, issuedAtMs: now(), signer: owner }))
    // Not found, also after a restart over the same store
    await expect(service.genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await expect(openLogServiceHost({ origins: [HERE], identity: sequencer, store, now }).genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await restoreLog({ service: api, history: sourceOf(genesis, before), signer: owner, now })
    const after = await historyOf(service, genesis)
    for (const [domain, h] of before) {
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
    }
  }, 300_000)

  it('restores and deletes a log larger than one store batch on a store that caps batches', async () => {
    const store = new MemoryBytesStore()
    const service = new LogService({ origins: [HERE], identity: sequencer, store, now })
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    await service.deleteLog(signHostRequest({ to: HERE, action: 'delete_log', logId: genesis.logId, body: {}, issuedAtMs: now(), signer: owner }))
    await expect(new LogService({ origins: [HERE], identity: sequencer, store, now }).genesisOf(genesis.logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    expect((await historyOf(service, genesis)).get('authority')!.entries.map(wire)).toEqual(before.get('authority')!.entries.map(wire))
  }, 300_000)

  it('resumes a restore that stopped part way', async () => {
    const service = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    const logId = genesis.logId
    await service.beginRestore({ genesis, request: restoreRequest(logId, 'begin') })
    const auth = before.get('authority')!
    await service.restoreRecords(logId, { domain: 'authority', entries: auth.entries.slice(0, 3) }, restoreRequest(logId, 'records'))
    // A page sent again is taken as already staged
    const progress = await service.restoreRecords(logId, { domain: 'authority', entries: auth.entries.slice(0, 3) }, restoreRequest(logId, 'records'))
    expect(progress['authority']).toBe(3)
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    expect((await historyOf(service, genesis)).get('feed')!.entries.map(wire)).toEqual(before.get('feed')!.entries.map(wire))
  }, 300_000)

  it('an application session reports that its service lost the log, and restores it', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    const host = swappable(first)
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    await admitPrincipal(first, g.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
    clock.ms += 1
    const writer = await LogSession.open({ logId: g.logId, identity: member, host: host.api, now, domains: g.domains })
    await writer.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'one' } })
    expect((await writer.syncWithHost()).rejected).toEqual([])
    const app = await LogApplicationSession.open({ genesis: g, identity: owner, host: host.api, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await app.sync()
    expect(app.status).toMatchObject({ syncError: null, hostMissing: false, canRestoreHost: true })

    host.use(new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now }))
    await app.sync()
    expect(app.status.hostMissing).toBe(true)
    expect((await app.restoreHost()).restored).toBe(true)
    expect(app.status).toMatchObject({ syncError: null, hostMissing: false })
    // The writer goes on where it was
    await writer.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'two' } })
    expect((await writer.syncWithHost()).rejected).toEqual([])
    await app.sync()
    expect(app.status.syncError).toBeNull()
    await app.close()
  }, 300_000)

  describe('refuses', () => {
    const logId = () => genesis.logId
    /** A fresh service with the sequencer's identity, a restore begun, and the authority staged. */
    async function begun(stageAuthority = true, store = new MemoryBytesStore()) {
      const service = new LogService({ origins: [HERE], identity: sequencer, store, now })
      await service.beginRestore({ genesis, request: restoreRequest(logId(), 'begin') })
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
      await expect(records(service, { domain: 'feed', entries })).rejects.toThrow(/RESTORE_ENTRY_INVALID/u)
      const entry = feed().entries[0]!
      // An author time other than the one its author signed
      await expect(records(service, {domain: 'feed', entries: [{...entry, authorTime: entry.authorTime + 1}]})).rejects.toThrow(/RESTORE_ENTRY_INVALID/u)
    })

    it('restores a presented subset without claiming completeness', async () => {
      const service = await begun()
      await records(service,{domain:'feed',entries:feed().entries.slice(1)})
      await service.completeRestore(logId(), restoreRequest(logId(), 'complete'))
      expect((await historyOf(service, genesis)).get('feed')!.entries).toEqual(feed().entries.slice(1))
    })

    it('a requester who is not an admin of the restored log', async () => {
      const service = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
      await expect(restoreLog({ service, history: sourceOf(genesis, before), signer: member, now })).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
      // An admin completes what was staged
      await service.completeRestore(logId(), restoreRequest(logId(), 'complete'))
      expect((await service.genesisOf(logId())).logId).toBe(logId())
    }, 300_000)

    it('a log the service holds; a service with another identity takes it back', async () => {
      await expect(original.beginRestore({ genesis, request: restoreRequest(logId(), 'begin') })).rejects.toThrow(/LOG_EXISTS/u)
      // No service key is pinned in the genesis: any service may store the log for its owners
      const other = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(), now })
      await restoreLog({ service: other, history: sourceOf(genesis, before), signer: owner, now })
      expect((await historyOf(other, genesis)).get('feed')!.entries.map(wire)).toEqual(before.get('feed')!.entries.map(wire))
    }, 120_000)

    it('an incomplete restore, and drops it on abort', async () => {
      const store = new MemoryBytesStore()
      const service = await begun(true, store)
      /** The log's records other than its meta row: what a restore must find gone before it begins. */
      const left = async () => {
        const keys: string[] = []
        for await (const e of store.iteratePrefix(LogStoreKeys.log(logId()))) if (e.key !== LogStoreKeys.meta(logId())) keys.push(e.key)
        return keys
      }
      expect((await left()).length).toBeGreaterThan(1)
      await expect(service.abortRestore(logId(), restoreRequest(logId(), 'abort', member))).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
      while (!(await service.abortRestore(logId(), restoreRequest(logId(), 'abort'))).done) { /* next batch */ }
      expect(await left()).toEqual([])
      // Begun again from nothing
      const progress = await service.beginRestore({ genesis, request: restoreRequest(logId(), 'begin') })
      expect(progress['authority']).toBe(0)
    }, 120_000)
  })
})
