import { badlySigned, written } from './entries.fixture.js'
import { MemoryBytesStore } from '@chronolog/records'
import type { DomainProgram } from '@chronolog/kernel'
import { beforeAll, describe, expect, it } from 'vitest'
import { LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, sealGroupLockbox, verifyLogHistory, type DomainLogGenesis, type LogHistoryExport, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { epochKeyCommitment } from '@chronolog/crypto'

/**
 * A device exports the history it verified (`exportHistory`): a domain's statements by height, or
 * facts by id, with the authority's chain from height 0. Anyone checks it against the log's
 * sequencer without the device (`verifyLogHistory`), and it verifies exactly while untampered.
 */
const notes: DomainProgram = {
  hash: 'd'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
const sequencer = createLogIdentity()
const owner = createLogIdentity()
const member = createLogIdentity()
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
    genesis,
    programs: [notes],
    initialBindings: [
      { topic: 'feed', programHash: notes.hash, initialState: [] },
      { topic: 'notes', programHash: notes.hash, initialState: [] },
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
    creator: owner, creatorAccountId: 'acct:owner',
    settings: { notes: { readers: { group } } },
    initialGroups: [groupEpoch(group, key1)],
  })
  const lockbox = await sealGroupLockbox({ logId: genesis.logId, group, epochKey: key1, recipientHex: member.id, recipientWrapPublicKey: member.wrapPublicKey })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: member.id, role: 'writer', lockboxes: [lockbox] })
  // The member's writes are dated after its admission
  clock.ms += 1
  ownerSession = await open(owner)
  memberSession = await open(member)
  ownerSession.setGroupKey(group, key1)
  memberSession.setGroupKey(group, key1)
  for (let i = 0; i < 3; i++) {
    feedFact = (await ownerSession.authorCommand({ topic: 'feed', command: 'add', input: { text: `feed-${i}` } })).factId
    teamFact = (await memberSession.authorCommand({ topic: 'notes', command: 'add', input: { text: `team-${i}` } })).factId
    firstTeamFact ??= teamFact
    await ownerSession.syncWithHost()
    await memberSession.syncWithHost()
    clock.ms += 1_000
  }
  await memberSession.syncWithHost()
  await ownerSession.syncWithHost()
}, 120_000)

describe('exporting and verifying a log history', () => {
  it('an export of a sealed write shows who wrote it and that it is final, and what it says to a holder of the key', async () => {
    const history = await memberSession.exportHistory({ factIds: [teamFact] })
    const blind = await verifyLogHistory(history, { logId: genesis.logId })
    const [fact] = blind.facts
    expect(fact!.factId).toBe(teamFact)
    expect(fact!.author).toBe(member.id)
    expect(fact!.settlement).toMatchObject({ body: 'encrypted', entry: null, entryId: teamFact })
    const reader = await verifyLogHistory(history, { logId: genesis.logId, groupKey: (g, epoch) => (g === group && epoch === epochKeyCommitment(key1) ? key1 : null) })
    expect(reader.facts[0]!.settlement).toMatchObject({ factId: teamFact, entry: { commands: [{ topic: 'notes', input: { text: 'team-2' } }] } })
    // What another write of the same author says is not what this one sealed
    const both = await memberSession.exportHistory({ factIds: [teamFact, firstTeamFact] })
    expect((await verifyLogHistory(both, { logId: genesis.logId })).facts.map(f => f.settlement!.entryId)).toEqual([teamFact, firstTeamFact])
    const swapped = copy(both)
    const [a, b] = swapped.facts as unknown as { contents?: Uint8Array }[]
    ;[a!.contents, b!.contents] = [b!.contents!, a!.contents!]
    expect(await codeOf(verifyLogHistory(swapped, { logId: genesis.logId }))).toBe('LOG_HISTORY_FACT')
  })

  it('an export from a domain that began later says who reads it', async () => {
    const begun = async (topic: string, readers: 'public' | { readonly group: string }) => {
      clock.ms += 1
      expect(await ownerSession.submitAuthority([{ relation: 'settings', topic, readers }])).toMatchObject({ ok: true })
      const { factId } = await ownerSession.authorCommand({ topic, command: 'add', input: { text: topic } })
      await ownerSession.syncWithHost()
      return factId
    }
    const open = await begun('later', 'public'), sealed = await begun('hidden', { group })
    const history = await ownerSession.exportHistory({ factIds: [open, sealed] })
    expect((await verifyLogHistory(history, { logId: genesis.logId })).facts.map(f => [f.domain, f.settlement?.body])).toEqual([['later', 'public'], ['hidden', 'encrypted']])
  })

  it('a write still on its way is exported signed, without a settlement', async () => {
    const pending = await ownerSession.authorCommand({ topic: 'feed', command: 'add', input: { text: 'later' }, request: { id: 'observer-op-1' } })
    const verified = await verifyLogHistory(await ownerSession.exportHistory({ factIds: [pending.factId, feedFact] }), { logId: genesis.logId })
    expect(verified.facts.map(f => [f.factId, f.settlement?.factId ?? null])).toEqual([[pending.factId, null], [feedFact, feedFact]])
    expect(verified.facts[0]!.operationId).toBe('observer-op-1')
    // A device that never synced takes the genesis from its service to export its own write
    const fresh = await open(owner)
    const offline = await fresh.authorCommand({ topic: 'feed', command: 'add', input: { text: 'fresh' } })
    expect((await verifyLogHistory(await fresh.exportHistory({ factIds: [offline.factId] }), { logId: genesis.logId })).facts[0]!.settlement).toBeNull()
    await ownerSession.syncWithHost()
    const settled = await verifyLogHistory(await ownerSession.exportHistory({ factIds: [pending.factId] }), { logId: genesis.logId })
    expect(settled.facts[0]!.settlement!.factId).toBe(pending.factId)
  })

  it('fails on anything changed, and on history the device does not hold', async () => {
    const history = await ownerSession.exportHistory({ domain: '/' })
    const logId = genesis.logId
    const feed = (h: LogHistoryExport) => h.runs.find(r => r.domain === '/') as unknown as { entries: { entry: Uint8Array }[] }
    const tamper = async (change: (h: LogHistoryExport) => void, pin = logId) => {
      const h = copy(history)
      change(h)
      return codeOf(verifyLogHistory(h, { logId: pin }))
    }
    expect(await tamper(() => {})).toBe('verified')
    expect(await tamper(() => {}, 'ab'.repeat(32))).toBe('LOG_HISTORY_GENESIS')
    expect(await tamper(h => { (h.genesis as { createdAtMs: number }).createdAtMs += 1 })).toBe('LOG_HISTORY_GENESIS')
    expect(await tamper(h => { feed(h).entries[1]!.entry = badlySigned({ entry: feed(h).entries[1]!.entry, keys: [] }).entry })).toBe('LOG_HISTORY_ENTRIES')
    expect(await tamper(h => { feed(h).entries.pop() })).toBe('verified')
    expect(await tamper(h => { feed(h).entries[0]!.entry = written(owner, { logId, domain: '/', at: clock.ms, commands: [{ topic: 'feed', command: 'add', input: { text: 'forged' } }] }).entry })).toBe('LOG_HISTORY_ENTRIES')
    expect(await codeOf(ownerSession.exportHistory({ domain: '/', fromMs: 10, throughMs: 0 }))).toBe('LOG_HISTORY_REQUEST_INVALID')
    expect(await codeOf(ownerSession.exportHistory({ domain: '/', fromMs: 500, throughMs: 600 }))).toBe('verified')
    expect(await codeOf(ownerSession.exportHistory({ factIds: ['0'.repeat(64)] }))).toBe('LOG_HISTORY_NOT_HELD')
    expect(await codeOf(ownerSession.exportHistory({ domain: 'nope' }))).toBe('LOG_HISTORY_REQUEST_INVALID')
  })
})
