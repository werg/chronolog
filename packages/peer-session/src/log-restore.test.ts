import type { WholeKey } from './log-keys.js'
import { badlySigned } from './entries.fixture.js'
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
  rotateGroupEpoch,
  sealGroupLockbox,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type CopyPage,
  type CopyStep,
  type StoredLogEntry,
} from './log-session.js'
import { restoreLog } from './log-restore.js'
import { follows, votesBy } from './votes.fixture.js'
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
  signHostRequest({ to: HERE, action: 'read', logId, body: null, issuedAtMs: now(), signer })
/** Give `service` a page, as the owner unless said otherwise; `end`: what ends with it (`CopyStep`). */
const give = (service: Pick<LogServiceApi, 'giveCopy'>, logId: string, page: CopyPage, end: CopyStep['end'] = 'log', signer: LogPrincipalIdentity = owner) =>
  service.giveCopy(logId, page, signHostRequest({ to: HERE, action: 'give_copy', logId, body: { domain: page.domain, end }, issuedAtMs: now(), signer }))

/** Every entry of every domain a service holds, as its readers get them, in authored order. */
async function historyOf(service: Pick<LogServiceApi,'pullAfter'>, genesis: DomainLogGenesis) {
  const out = new Map<string, { entries: StoredLogEntry[]; votes: StoredLogEntry[]; keys: WholeKey[] }>()
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const entries: StoredLogEntry[] = [], votes: StoredLogEntry[] = [], keys: WholeKey[] = []
    let cursor = '', votesAfter = ''
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, cursor, { votesAfter, ...(domain === 'team' ? { reader: pullRequest(genesis.logId,domain) } : {}) })
      entries.push(...page.entries); keys.push(...page.keys)
      votes.push(...page.votes)
      if (!page.more) break
      cursor = page.next
      votesAfter = page.nextVotes
    }
    // The service's own cursor is no order of the log: compare in authored order
    entries.sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    out.set(domain, { entries, votes, keys })
  }
  return out
}
const sourceOf = (genesis: DomainLogGenesis, history: Awaited<ReturnType<typeof historyOf>>) => ({genesis, entries: [...history.values()].flatMap(r => r.entries), keys: [...history.values()].flatMap(r => r.keys) })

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
    sealGroupLockbox({ logId, group, epochKey, recipientHex: who.id, recipientWrapPublicKey: who.wrapPublicKey })
  // Several authority changes: two admissions and a rotation
  await admitPrincipal(original, logId, { admitter: owner, principalHex: member.id, role: 'writer', lockboxes: [await seal(member, 1, key1)] })
  await admitPrincipal(original, logId, { admitter: owner, principalHex: reader.id, role: 'reader' })
  // Members write after their admission
  clock.ms += 1

  ownerStore = new MemoryBytesStore()
  memberStore = new MemoryBytesStore()
  const ownerSession = await deviceSession(client.api, genesis, owner, ownerStore)
  ownerSession.setGroupKey(group, key1)
  const memberSession = await deviceSession(client.api, genesis, member, memberStore)
  memberSession.setGroupKey(group, key1)
  for (let i = 0; i < 3; i++) {
    await ownerSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: `feed-${i}` } })
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `team-${i}` } })
    await ownerSession.syncWithHost()
    await memberSession.syncWithHost()
    clock.ms += LINK_LAG_MS
  }
  await rotateGroupEpoch(original, logId, { rotator: owner, next: groupEpoch(group, key2), newLockboxes: [await seal(member, 2, key2), await seal(owner, 2, key2)] })
  ownerSession.setGroupKey(group, key2)
  memberSession.setGroupKey(group, key2)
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
    // The same entries and votes in every domain, also those sealed for the epoch that is over
    const after = await historyOf(restored, genesis), ids = (votes: readonly StoredLogEntry[]) => new Set(votes.map(v => v.copy))
    for (const [domain, h] of before) {
      expect(after.get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
      expect([...ids(h.votes)].filter(id => !ids(after.get(domain)!.votes).has(id))).toEqual([])
    }
    expect(before.get('team')!.votes.length).toBeGreaterThan(0)
    // The owner's own lockboxes are stored again
    expect(await keptLockbox(restored, genesis.logId, group, 2, owner.id, owner, now())).not.toBeNull()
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
    expect(team.at(-2)!.id).toBe(teamTip.id)
    expect((await ownerSession.syncWithHost()).rejected).toEqual([])
    const texts = (s: LogSession, domain: string, topic: string) => (s.getEngine(domain).getTopicState(topic) as { text: string }[]).map(n => n.text)
    expect(texts(ownerSession, 'team', 'notes')).toEqual(['team-0', 'team-1', 'team-2', 'team-3', 'after'])
    expect(texts(ownerSession, 'feed', 'feed')).toEqual(['feed-0', 'feed-1', 'feed-2', 'feed-3'])
    // A new device reads it all from the restored service
    const fresh = await deviceSession(client.api, genesis, owner)
    fresh.setGroupKey(group, key1)
    fresh.setGroupKey(group, key2)
    expect((await fresh.syncWithHost()).rejected).toEqual([])
    expect(texts(fresh, 'team', 'notes')).toEqual(['team-0', 'team-1', 'team-2', 'team-3', 'after'])
    client.use(original)
  }, 300_000)

  it('a restored service that votes never does so again in that log: what was final stays, what comes after stays open', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, now, autoVote: false })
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
      await first.vote(g.logId)
      clock.ms += 1_001
      await first.vote(g.logId)
      await device.syncWithHost()
    }
    for (const text of ['one', 'two']) await write(text)
    const held = votesBy(device, 'feed', sequencer.publicKeyHex)
    expect(held.length).toBeGreaterThan(2)
    expect(device.finality('feed').finalCount).toBe(2)

    // The service loses its store and is given the log back by the device
    const replacement = new LogService({ origins: [HERE], identity: sequencer, now, autoVote: false })
    host.use(replacement)
    expect((await device.restoreHost()).restored).toBe(true)
    clock.ms += 10
    await device.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'three' })
    await device.syncWithHost()
    // What it signed beyond this copy it can't know, so it signs nothing after it
    expect(await replacement.vote(g.logId)).toEqual([])
    clock.ms += 1_001
    expect(await replacement.vote(g.logId)).toEqual([])
    await device.syncWithHost()
    expect(votesBy(device, 'feed', sequencer.publicKeyHex).map(v => v.id)).toEqual(held.map(v => v.id))
    expect(device.finality('feed')).toMatchObject({ forks: [], finalCount: 2 })
  })

  it('a device holding later votes than the restoring one hands the service those votes back', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, now, autoVote: false })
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
    await first.vote(g.logId)
    clock.ms += 1_001
    await first.vote(g.logId)
    await stale.syncWithHost()
    // Votes the restoring device never saw
    clock.ms += 10
    await later.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'two' })
    await later.syncWithHost()
    await first.vote(g.logId)
    clock.ms += 1_001
    await first.vote(g.logId)
    await later.syncWithHost()
    await later.flush()
    const its = (s: LogSession) => votesBy(s, 'feed', sequencer.publicKeyHex)
    expect(its(later).length).toBeGreaterThan(its(stale).length)
    const last = its(later).at(-1)!.id

    const replacement = new LogService({ origins: [HERE], identity: sequencer, now, autoVote: false })
    host.use(replacement)
    expect((await stale.restoreHost()).restored).toBe(true)
    // The device with the later votes comes back and boots
    later = await deviceSession(host.api, g, owner, laterStore)
    await later.bootFromHost()
    await later.syncWithHost()
    clock.ms += 10
    await later.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'three' })
    await later.syncWithHost()
    expect(await replacement.vote(g.logId)).toEqual([])
    clock.ms += 1_001
    expect(await replacement.vote(g.logId)).toEqual([])
    await later.syncWithHost()
    expect(later.finality('feed')).toMatchObject({ forks: [], finalCount: 2 })
    // The service has the votes it had lost: a device that comes now reads them there
    const fresh = await deviceSession(host.api, g, owner, new MemoryBytesStore())
    await fresh.bootFromHost()
    await fresh.syncWithHost()
    expect([its(fresh).at(-1)!.id, follows(its(fresh))]).toEqual([last, true])
  })

  it('a signing device that lost its store signs no more: what else it signed nobody can say', async () => {
    const service = new LogService({ origins: [HERE], identity: sequencer, now, autoVote: false })
    const g = await createLog(service, { creator: owner, creatorAccountId: 'acct:owner', finality: { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 }, domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
    ] })
    const device = await deviceSession(service, g, owner, new MemoryBytesStore())
    await device.bootFromHost()
    clock.ms += 10
    await device.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'one' })
    await device.syncWithHost()
    clock.ms += 1_051
    await device.syncWithHost()
    const before = votesBy(device, 'feed', owner.publicKeyHex)
    expect(before.length).toBeGreaterThanOrEqual(2)

    // The same key on a device with an empty store: nothing to sign from yet
    // (opened with the genesis, so it knows itself a signer before any boot)
    const again = await LogSession.open({ logId: g.logId, genesis: g, identity: owner, host: service, now, domains: g.domains, programs: [notes],
      initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }], store: new MemoryBytesStore() })
    clock.ms += 10
    await again.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: 'two' })
    expect(await again.publishVotes()).toEqual([])
    await again.syncWithHost()
    expect(votesBy(again, 'feed', owner.publicKeyHex).map(v => v.id)).toEqual(before.map(v => v.id))
    expect(again.finality('feed').forks).toEqual([])
    expect(again.votingError).toMatch(/^CONSENSUS_JOURNAL_BEHIND/)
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
      clock.ms += 1_052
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
    }
  }, 300_000)

  it('goes on where it stopped, and nobody finds the log before it is all there', async () => {
    const service = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    const logId = genesis.logId, auth = before.get('authority')!, some = { genesis, domain: 'authority', entries: auth.entries.slice(0, 3), keys: auth.keys }
    await give(service, logId, some, 'page')
    // The same page again changes nothing
    await give(service, logId, some, 'page')
    await expect(service.genesisOf(logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await give(service, logId, { genesis, domain: 'authority', entries: auth.entries.slice(3), keys: auth.keys }, 'domain')
    await expect(service.genesisOf(logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await restoreLog({ service, history: sourceOf(genesis, before), signer: owner, now })
    for (const [domain, h] of before) expect((await historyOf(service, genesis)).get(domain)!.entries.map(wire)).toEqual(h.entries.map(wire))
  }, 300_000)

  it('another host that the page lists gives it as well, and brings back none that was deleted here', async () => {
    const listed = createLogIdentity(), first = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] }), { logId } = g
    const app = await LogApplicationSession.open({ genesis: g, identity: owner, host: swappable(first).api, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await app.sync()
    const givenBy = async (service: LogService, signer: LogPrincipalIdentity) => restoreLog({ service: swappable(service).api, history: sourceOf(g, await historyOf(first, g)), signer, now })
    const other = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    await expect(givenBy(other, listed)).rejects.toThrow(/COPY_UNAUTHORIZED/u)
    clock.ms += 1
    expect((await app.session.submitAuthority([{ relation: 'hosts', hosts: [{ address: 'https://one.test/', keeps: 'all', key: sequencer.id }, { address: 'https://two.test/', keeps: 'all', key: listed.id }] }])).ok).toBe(true)
    await givenBy(other, listed)
    expect((await other.genesisOf(logId)).logId).toBe(logId)
    // It gives what came to it later too: also to one that never lost the log
    await app.session.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'one' } })
    await app.sync()
    await givenBy(other, listed)
    expect((await historyOf(other, g)).get('feed')!.entries).toHaveLength(1)
    await other.deleteLog(signHostRequest({ to: HERE, action: 'delete_log', logId, body: {}, issuedAtMs: now(), signer: owner }))
    await expect(givenBy(other, listed)).rejects.toThrow(/LOG_DELETED/u)
    await givenBy(other, owner)
    expect((await other.genesisOf(logId)).logId).toBe(logId)
    await app.close()
  }, 300_000)

  it('an application session reports that its service lost the log, and restores it', async () => {
    const first = new LogService({ origins: [HERE], identity: sequencer, store: new MemoryBytesStore(), now })
    const host = swappable(first)
    const g = await createLog(first, { creator: owner, creatorAccountId: 'acct:owner', domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    await admitPrincipal(first, g.logId, { admitter: owner, principalHex: member.id, role: 'writer' })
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
    const service = (store = new MemoryBytesStore()) => new LogService({ origins: [HERE], identity: sequencer, store, now })
    const held = (domain: string) => { const { entries, keys } = before.get(domain)!; return { entries, keys } }
    const authority = (): CopyPage => ({ genesis, domain: 'authority', ...held('authority') })
    const feed = () => held('feed')

    it('a tampered entry', async () => {
      const taker = service()
      await expect(give(taker, logId(), { domain: 'feed', ...feed() })).rejects.toThrow(/LOG_NOT_FOUND/u)
      await give(taker, logId(), authority())
      const entries = feed().entries.map((e, i) =>
        i === 1 ? { ...e, entry: badlySigned({ entry: e.entry!, keys: [] }).entry } : e,
      )
      await expect(give(taker, logId(), { domain: 'feed', entries, keys: feed().keys })).rejects.toThrow(/COPY_ENTRY_INVALID/u)
      // Its id, copy and time are read from its bytes, whatever stands beside them
      await give(taker, logId(), { domain: 'feed', entries: feed().entries.map(e => ({ ...e, id: 'ab'.repeat(32), copy: 'cd'.repeat(32), at: e.at + 1 })), keys: feed().keys })
      expect((await historyOf(taker, genesis)).get('feed')!.entries).toEqual(feed().entries)
    })

    it('a giver who does not govern the log, and keeps nothing of theirs', async () => {
      const store = new MemoryBytesStore(), taker = service(store)
      await expect(restoreLog({ service: taker, history: sourceOf(genesis, before), signer: member, now })).rejects.toThrow(/COPY_UNAUTHORIZED/u)
      const left: string[] = []
      for await (const e of store.iteratePrefix(LogStoreKeys.log(logId()))) left.push(e.key)
      expect(left).toEqual([])
      await give(taker, logId(), authority())
      expect((await taker.genesisOf(logId())).logId).toBe(logId())
      // Nor to a log that is there
      await expect(give(taker, logId(), { domain: 'feed', ...feed() }, 'log', member)).rejects.toThrow(/COPY_UNAUTHORIZED/u)
    }, 300_000)

    it('a page signed for another domain, or twice', async () => {
      const taker = service(), page = authority(), sign = (domain: string) => signHostRequest({ to: HERE, action: 'give_copy', logId: logId(), body: { domain, end: 'log' as const }, issuedAtMs: now(), signer: owner })
      await expect(taker.giveCopy(logId(), page, sign('feed'))).rejects.toThrow(/REQUEST_MISMATCH/u)
      const once = sign('authority')
      await taker.giveCopy(logId(), page, once)
      await expect(taker.giveCopy(logId(), page, once)).rejects.toThrow(/REQUEST_REPLAYED/u)
    }, 120_000)

    it('no service: any may keep the log for its owners', async () => {
      // No service key is pinned in the genesis
      const other = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(), now })
      await restoreLog({ service: other, history: sourceOf(genesis, before), signer: owner, now })
      expect((await historyOf(other, genesis)).get('feed')!.entries.map(wire)).toEqual(before.get('feed')!.entries.map(wire))
    }, 120_000)

    it('to keep for long what was not given to the end', async () => {
      const store = new MemoryBytesStore(), taker = service(store)
      const left = async () => { let n = 0; for await (const _ of store.iteratePrefix(LogStoreKeys.log(logId()))) n++; return n }
      await give(taker, logId(), authority(), 'domain')
      await taker.sweepContent()
      expect(await left()).toBeGreaterThan(before.get('authority')!.entries.length)
      clock.ms += 26 * 3_600_000
      await taker.sweepContent()
      expect(await left()).toBe(0)
      let marks = 0
      for await (const _ of store.iteratePrefix('given/')) marks++
      expect(marks).toBe(0)
    }, 120_000)
  })
})
