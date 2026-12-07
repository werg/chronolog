import { MemoryBytesStore } from '@chronolog/records'
import { computeStatementHash, type DomainProgram } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import {
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  type LogPrincipalIdentity,
} from './log-session.js'
import { DatabaseSync } from 'node:sqlite'
import {
  LOG_STORAGE_SCHEMA_SQL,
  MemoryLogJournal,
  createSqlLogStorage,
  connectLogService,
  createLogServiceHandler,
  decodeLogWire,
  encodeLogWire,
  openLogServiceHost,
  type LogServiceHost,
} from './log-service.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

function overHttp(host: LogServiceHost, methods?: Parameters<typeof createLogServiceHandler>[1]) {
  const handler = createLogServiceHandler(host, methods)
  const fetch = async (input: string, init: RequestInit): Promise<Response> => (await handler(new Request(input, init)))!
  return { handler, client: connectLogService('http://service.test/log', { fetch }) }
}

describe('hosted log service', () => {
  it('round-trips bytes, maps, sets, bigints and undefined on the wire', () => {
    const value = { b: new Uint8Array([0, 255, 7]), m: new Map([['k', 1n]]), s: new Set(['x']), u: [undefined, null], n: -3.5 }
    const back = decodeLogWire(encodeLogWire(value)) as typeof value
    expect(back.b).toEqual(value.b)
    expect(back.m.get('k')).toBe(1n)
    expect(back.s.has('x')).toBe(true)
    expect(back.u).toEqual([undefined, null])
    expect(back.n).toBe(-3.5)
  })

  it('serves sessions over HTTP and comes back to the same state from its journal after a restart', async () => {
    const identity = createLogIdentity({ accountId: 'log-service' })
    const journal = new MemoryLogJournal()
    const store = new MemoryBytesStore()
    const first = await openLogServiceHost({ identity, journal, store })
    const { client } = overHttp(first)

    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const member = createLogIdentity()
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const ownerPseudonym = createPseudonym()
    const memberPseudonym = createPseudonym()
    const box = (logId: string, who: LogPrincipalIdentity, pseudonymSeed: Uint8Array) =>
      sealGroupLockbox({
        logId,
        group,
        epoch: 1,
        epochKey: key,
        recipientPublicKeyHex: who.publicKeyHex,
        recipientWrapPublicKey: who.wrapPublicKey,
        pseudonymSeed,
      })
    const domains = [
      { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' as const },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' as const },
    ]
    const genesis = await createLog(client, {
      creator: owner,
      domains,
      initialGroups: [groupEpoch(group, key, 1, [ownerPseudonym.publicKey, memberPseudonym.publicKey])],
    })
    await admitPrincipal(client, genesis.logId, {
      admitter: owner,
      principalHex: member.publicKeyHex,
      role: 'writer',
      lockboxes: [await box(genesis.logId, member, memberPseudonym.seed)],
    })

    const session = (host: typeof client, who: LogPrincipalIdentity) =>
      new LogSession({
        logId: genesis.logId,
        identity: who,
        host,
        domains: genesis.domains,
        programs: [notes],
        initialBindings: [
          { domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] },
          { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
        ],
        hideMetadata: true,
      })
    const memberSession = session(client, member)
    expect((await memberSession.bootFromHost()).unwrappedLockboxCount).toBe(1)
    memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'hidden' }, authorTimeMs: Date.now() })
    memberSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'public' }, authorTimeMs: Date.now() })
    expect((await memberSession.syncWithHost()).pushedCount).toBe(2)

    const before = await first.boot({ logId: genesis.logId })
    const teamBefore = first.service.getEntriesByFactIds(genesis.logId, 'team', [])
    expect(teamBefore).toEqual([])
    expect(journal.records.length).toBeGreaterThanOrEqual(4)

    // Restart: a new host on the same journal and store replays every accepted call
    const second = await openLogServiceHost({ identity, journal, store })
    expect(second.replayed).toBe(journal.records.length)
    const after = await second.boot({ logId: genesis.logId })
    expect(after.authorityRoot).toBe(before.authorityRoot)
    // Statements are signed again on replay (hedged signatures differ); their hashes are the same
    expect(computeStatementHash(after.domainStatements['feed']!)).toBe(computeStatementHash(before.domainStatements['feed']!))
    const feed = (h: LogServiceHost) => h.service.pullAfter(genesis.logId, 'feed', 0).entries.map(e => e.factId)
    expect(feed(second)).toEqual(feed(first))

    // The restarted host keeps serving: a new device boots, and writes continue the positions
    const { client: secondClient } = overHttp(second)
    const reader = session(secondClient, member)
    expect((await reader.bootFromHost()).unwrappedLockboxCount).toBe(1)
    reader.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'after restart' }, authorTimeMs: Date.now() })
    expect((await reader.syncWithHost()).pushedCount).toBe(1)
    expect(feed(second)).toHaveLength(2)
  })

  it('keeps its store and journal in SQLite and reopens from them', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    const runner = {
      run: (sql: string, params: readonly (string | number | Uint8Array | null)[]) => void db.prepare(sql).run(...params),
      all: (sql: string, params: readonly (string | number | Uint8Array | null)[]) =>
        db.prepare(sql).all(...params) as Record<string, unknown>[],
    }
    const identity = createLogIdentity()
    const first = await openLogServiceHost({ identity, ...createSqlLogStorage(runner) })
    const owner = createLogIdentity()
    const genesis = await createLog(first, { creator: owner })
    await admitPrincipal(first, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    const reopened = await openLogServiceHost({ identity, ...createSqlLogStorage(runner) })
    expect(reopened.replayed).toBe(2)
    expect((await reopened.boot({ logId: genesis.logId })).authorityRoot).toBe((await first.boot({ logId: genesis.logId })).authorityRoot)
    const storage = createSqlLogStorage(runner).store
    await storage.put('cas/pub/x', new Uint8Array([1]))
    expect(await storage.compareAndSwap!('cas/pub/x', new Uint8Array([2]), new Uint8Array([3]))).toBe(false)
    expect(await storage.keys!('cas/pub/')).toContain('cas/pub/x')
  })

  it('refuses to open from a journal whose recorded call the rules now refuse', async () => {
    const identity = createLogIdentity()
    const journal = new MemoryLogJournal()
    const host = await openLogServiceHost({ identity, journal })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    // Swap the admit fact's author for someone who holds no admit right
    const stranger = createLogIdentity()
    const record = decodeLogWire(journal.records[1]!) as { m: string; a: [string, { author: Uint8Array }] }
    record.a[1].author = stranger.publicKey
    journal.records[1] = encodeLogWire(record)
    await expect(openLogServiceHost({ identity, journal })).rejects.toThrow(/LOG_JOURNAL_DIVERGED: record 1/u)
  })

  it('serves only the methods it is given, by POST, with argument lists', async () => {
    const host = await openLogServiceHost({ identity: createLogIdentity(), journal: new MemoryLogJournal() })
    const { handler } = overHttp(host, { methods: ['info', 'boot'] })
    const post = (path: string, body: string) => handler(new Request(`http://service.test${path}`, { method: 'POST', body }))
    expect((await post('/log/info', '[]'))!.status).toBe(200)
    expect((await post('/log/openLog', '[]'))!.status).toBe(404)
    expect((await post('/log/issueJoinAttestation', '[]'))!.status).toBe(404)
    expect((await post('/log/info', '{"a":1}'))!.status).toBe(400)
    expect((await handler(new Request('http://service.test/log/info')))!.status).toBe(405)
    expect(await handler(new Request('http://service.test/elsewhere'))).toBeNull()
  })
})
