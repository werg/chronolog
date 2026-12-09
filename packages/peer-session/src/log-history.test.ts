import { MemoryBytesStore } from '@chronolog/records'
import type { DomainProgram, DomainSettlementStatement } from '@chronolog/kernel'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  LOG_HISTORY_FORMAT,
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  verifyLogHistory,
  type DomainLogGenesis,
  type LogHistoryExport,
  type LogPrincipalIdentity,
  type StoredLogEntry,
} from './log-session.js'

/**
 * A device exports the history it verified (`exportHistory`): a domain's statements by height, or
 * facts by id, with the authority's chain from height 0. Anyone checks it against the log's
 * sequencer without the device (`verifyLogHistory`), and it verifies exactly while untampered.
 */
const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
const sequencer = createLogIdentity({ accountId: 'svc' })
const owner = createLogIdentity({ accountId: 'acct:owner' })
const member = createLogIdentity({ accountId: 'acct:member' })
const group = 'e'.repeat(64)
const key1 = generateEpochKey()

let service: LogService
let genesis: DomainLogGenesis
let ownerSession: LogSession
let memberSession: LogSession
let teamFact: string
let firstTeamFact: string
let feedFact: string

function open(who: LogPrincipalIdentity, store = new MemoryBytesStore()) {
  return LogSession.open({
    logId: genesis.logId,
    identity: who,
    host: service,
    now,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [
      { domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] },
      { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
    ],
    store,
  })
}

/** A deep copy that keeps bytes as bytes. */
const copy = (h: LogHistoryExport): LogHistoryExport => structuredClone(h)
const codeOf = async (p: Promise<unknown>) => p.then(() => 'verified', (err: { code?: string; message?: string }) => err.code ?? err.message ?? 'unknown')

beforeAll(async () => {
  service = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
  genesis = await createLog(service, {
    creator: owner,
    domains: [
      { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key1)],
  })
  const lockbox = await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key1, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [lockbox] })
  ownerSession = await open(owner)
  memberSession = await open(member)
  ownerSession.setGroupKey(group, 1, key1)
  memberSession.setGroupKey(group, 1, key1)
  for (let i = 0; i < 3; i++) {
    feedFact = (await ownerSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: `feed-${i}` } })).factId
    teamFact = (await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `team-${i}` } })).factId
    firstTeamFact ??= teamFact
    await ownerSession.syncWithHost()
    await memberSession.syncWithHost()
    clock.ms += 1_000
  }
  await memberSession.syncWithHost()
  await ownerSession.syncWithHost()
}, 120_000)

describe('exporting and verifying a log history', () => {
  it('a domain range verifies against the sequencer, with the authority replayed from height 0', async () => {
    const history = await ownerSession.exportHistory({ domain: 'feed' })
    expect(history.format).toBe(LOG_HISTORY_FORMAT)
    const verified = await verifyLogHistory(history, { logId: genesis.logId })
    const tip = history.runs.find(r => r.domain === 'feed')!.statements.at(-1)!.height
    expect(verified.chains['feed']).toEqual([{ fromHeight: 0, toHeight: tip }])
    expect(verified.chains['authority']![0]!.fromHeight).toBe(0)
    const feed = verified.entries.filter(e => e.domain === 'feed')
    expect(feed).toHaveLength(3)
    for (const e of feed) {
      expect(e.body).toBe('public')
      expect(e.author).toBe(owner.publicKeyHex)
      expect(e.factId).toBe(e.entryId)
      expect(e.capabilities).toContain('write')
    }
    expect(verified.authority!.grants[member.publicKeyHex]).toContain('write')
  })

  it('a fact export binds a sealed write to its envelope, and to its fact with the group key', async () => {
    const history = await memberSession.exportHistory({ factIds: [teamFact] })
    const blind = await verifyLogHistory(history, { logId: genesis.logId })
    const [fact] = blind.facts
    expect(fact!.factId).toBe(teamFact)
    expect(fact!.author).toBe(member.publicKeyHex)
    expect(fact!.settlement!.binding).toBe('envelope')
    expect(fact!.settlement!.body).toBe('encrypted')
    expect(fact!.settlement!.capabilities).toContain('write')
    const reader = await verifyLogHistory(history, { logId: genesis.logId, groupKey: (g, epoch) => (g === group && epoch === 1 ? key1 : null) })
    expect(reader.facts[0]!.settlement!.binding).toBe('fact')
    expect(reader.facts[0]!.settlement!.factId).toBe(teamFact)
    // Another sealed write of the same author is not this fact
    const both = await memberSession.exportHistory({ factIds: [teamFact, firstTeamFact] })
    expect((await verifyLogHistory(both, { logId: genesis.logId })).facts.map(f => f.settlement!.binding)).toEqual(['envelope', 'envelope'])
    const swapped = copy(both)
    const [a, b] = swapped.facts as unknown as { settled: unknown }[]
    ;[a!.settled, b!.settled] = [b!.settled, a!.settled]
    expect(await codeOf(verifyLogHistory(swapped, { logId: genesis.logId }))).toBe('LOG_HISTORY_FACT')
  })

  it('a write still on its way is exported signed, without a settlement', async () => {
    const pending = await ownerSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'later' }, commandId: 'observer-op-1' })
    const verified = await verifyLogHistory(await ownerSession.exportHistory({ factIds: [pending.factId, feedFact] }), { logId: genesis.logId })
    expect(verified.facts.map(f => [f.factId, f.settlement?.binding ?? null])).toEqual([[pending.factId, null], [feedFact, 'fact']])
    expect(verified.facts[0]!.operationId).toBe('observer-op-1')
    // A device that never synced takes the genesis from its service to export its own write
    const fresh = await open(owner)
    const offline = await fresh.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'fresh' } })
    expect((await verifyLogHistory(await fresh.exportHistory({ factIds: [offline.factId] }), { logId: genesis.logId })).facts[0]!.settlement).toBeNull()
    await ownerSession.syncWithHost()
    const settled = await verifyLogHistory(await ownerSession.exportHistory({ factIds: [pending.factId] }), { logId: genesis.logId })
    expect(settled.facts[0]!.settlement!.factId).toBe(pending.factId)
  })

  it('fails on anything changed, and on history the device does not hold', async () => {
    const history = await ownerSession.exportHistory({ domain: 'feed' })
    const logId = genesis.logId
    const feed = (h: LogHistoryExport) => h.runs.find(r => r.domain === 'feed') as unknown as { statements: DomainSettlementStatement[]; entries: StoredLogEntry[] }
    const tamper = async (change: (h: LogHistoryExport) => void, pin = logId) => {
      const h = copy(history)
      change(h)
      return codeOf(verifyLogHistory(h, { logId: pin }))
    }
    expect(await tamper(() => {})).toBe('verified')
    expect(await tamper(() => {}, 'ab'.repeat(32))).toBe('LOG_HISTORY_GENESIS')
    expect(await tamper(h => { (h.genesis as { createdAtMs: number }).createdAtMs += 1 })).toBe('LOG_HISTORY_GENESIS')
    expect(await tamper(h => { feed(h).statements[1]!.signatures[0]!.signature[5]! ^= 1 })).toBe('LOG_HISTORY_UNSIGNED')
    expect(await tamper(h => { feed(h).entries.pop() })).toBe('LOG_HISTORY_ENTRIES')
    expect(await tamper(h => { (feed(h).entries[0]!.publicFact!.parts[0] as { input: unknown }).input = { text: 'forged' } })).toBe('LOG_HISTORY_ENTRIES')
    expect(await tamper(h => { feed(h).statements.splice(1, 1) })).not.toBe('verified')
    expect(await tamper(h => { feed(h).statements.reverse() })).toBe('LOG_HISTORY_CHAIN')
    expect(await tamper(h => { (h as { format: string }).format = 'other' })).toBe('LOG_HISTORY_FORMAT')
    expect(await codeOf(ownerSession.exportHistory({ domain: 'feed', fromHeight: 0, toHeight: 10_000 }))).toBe('LOG_HISTORY_REQUEST_INVALID')
    expect(await codeOf(ownerSession.exportHistory({ domain: 'feed', fromHeight: 500, toHeight: 600 }))).toBe('LOG_HISTORY_NOT_HELD')
    expect(await codeOf(ownerSession.exportHistory({ factIds: ['0'.repeat(64)] }))).toBe('LOG_HISTORY_NOT_HELD')
    expect(await codeOf(ownerSession.exportHistory({ domain: 'nope' }))).toBe('LOG_HISTORY_REQUEST_INVALID')
  })
})
