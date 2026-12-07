import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { signFact, type DomainProgram } from '@chronolog/kernel'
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

  it('serves sessions over HTTP and goes on from its store after a restart, without replaying anything', async () => {
    const identity = createLogIdentity({ accountId: 'log-service' })
    const store = new MemoryBytesStore()
    const first = openLogServiceHost({ identity, store })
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
    expect(await first.service.getEntriesByFactIds(genesis.logId, 'team', [])).toEqual([])

    // Restart: a new host on the same store reads what the last one committed, signatures and all
    const second = openLogServiceHost({ identity, store })
    const after = await second.boot({ logId: genesis.logId })
    expect(after.authorityRoot).toBe(before.authorityRoot)
    expect(after.domainStatements).toEqual(before.domainStatements)
    expect(after.authorityClaim).toEqual(before.authorityClaim)
    const feed = async (h: LogServiceHost) => (await h.service.pullAfter(genesis.logId, 'feed', 0)).entries.map(e => e.factId)
    expect(await feed(second)).toEqual(await feed(first))

    // The restarted host keeps serving: a new device boots, and writes continue the positions
    const { client: secondClient } = overHttp(second)
    const reader = session(secondClient, member)
    expect((await reader.bootFromHost()).unwrappedLockboxCount).toBe(1)
    reader.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'after restart' }, authorTimeMs: Date.now() })
    expect((await reader.syncWithHost()).pushedCount).toBe(1)
    expect(await feed(second)).toHaveLength(2)
  })

  it('opens a log by reading its head records, however long its history', async () => {
    // Count the records a fresh service reads to open a log and sequence one more entry
    const coldStart = async (history: number): Promise<number> => {
      const store = new MemoryBytesStore()
      const identity = createLogIdentity()
      const owner = createLogIdentity()
      const writer = openLogServiceHost({ identity, store })
      const genesis = await createLog(writer, {
        creator: owner,
        domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' }],
      })
      const session = new LogSession({
        logId: genesis.logId, identity: owner, host: writer, domains: genesis.domains, programs: [notes],
        initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }],
      })
      for (let i = 0; i < history; i++) session.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i }, authorTimeMs: Date.now() })
      await session.syncWithHost()
      let reads = 0
      const counted: BytesStore = {
        ...store,
        get: key => (reads++, store.get(key)),
        put: (key, value) => store.put(key, value),
        putMany: entries => store.putMany(entries),
        deleteMany: keys => store.deleteMany(keys),
        async *iteratePrefix(prefix: string) {
          for await (const e of store.iteratePrefix(prefix)) {
            reads++
            yield e
          }
        },
      }
      // A fresh service on the same store sequences one more entry and serves it
      const reopened = openLogServiceHost({ identity, store: counted })
      const publicFact = signFact(
        {
          v: 1,
          author: owner.publicKey,
          authorTime: Date.now(),
          target: { kind: 'log', logId: genesis.logId },
          label: 'public',
          epoch: 0,
          parts: [{ kind: 'command', topic: 'feed', command: 'add', input: { last: true } }],
        },
        owner.signingSeed,
      )
      expect((await reopened.submitEntry(genesis.logId, { domain: 'feed', publicFact })).ok).toBe(true)
      expect((await reopened.pullAfter(genesis.logId, 'feed', history)).entries).toHaveLength(1)
      return reads
    }
    const short = await coldStart(3)
    const long = await coldStart(120)
    expect(long).toBe(short)
  })

  it('writes nothing for a call that fails', async () => {
    const store = new MemoryBytesStore()
    const host = openLogServiceHost({ identity: createLogIdentity(), store })
    const owner = createLogIdentity()
    const group = 'e'.repeat(64)
    // The lockbox names an epoch the creator's facts do not start: the log is not opened at all
    const stray = await sealGroupLockbox({
      logId: '0'.repeat(64), group, epoch: 2, epochKey: generateEpochKey(),
      recipientPublicKeyHex: owner.publicKeyHex, recipientWrapPublicKey: owner.wrapPublicKey,
    })
    await expect(
      createLog(host, { creator: owner, initialGroups: [groupEpoch(group, generateEpochKey())], initialLockboxes: [stray] }),
    ).rejects.toThrow(/LOCKBOX/u)
    const keys: string[] = []
    for await (const e of store.iteratePrefix('log/')) keys.push(e.key)
    expect(keys).toEqual([])
    // The service is still usable
    const genesis = await createLog(host, { creator: owner })
    expect((await host.genesisOf(genesis.logId)).logId).toBe(genesis.logId)
  })

  it('keeps its store in SQLite, committing each call in one transaction, and reopens from it', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    let transactions = 0
    const runner = {
      run: (sql: string, params: readonly (string | number | Uint8Array | null)[]) => void db.prepare(sql).run(...params),
      all: (sql: string, params: readonly (string | number | Uint8Array | null)[]) =>
        db.prepare(sql).all(...params) as Record<string, unknown>[],
      transaction: <T>(fn: () => T): T => {
        transactions++
        db.exec('BEGIN')
        try {
          const out = fn()
          db.exec('COMMIT')
          return out
        } catch (err) {
          db.exec('ROLLBACK')
          throw err
        }
      },
    }
    const identity = createLogIdentity()
    const first = openLogServiceHost({ identity, store: createSqlLogStorage(runner) })
    const owner = createLogIdentity()
    const genesis = await createLog(first, { creator: owner })
    await admitPrincipal(first, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    expect(transactions).toBeGreaterThanOrEqual(2)
    const reopened = openLogServiceHost({ identity, store: createSqlLogStorage(runner) })
    expect(await reopened.boot({ logId: genesis.logId })).toEqual(await first.boot({ logId: genesis.logId }))
    const storage = createSqlLogStorage(runner)
    await storage.put('cas/pub/x', new Uint8Array([1]))
    expect(await storage.compareAndSwap!('cas/pub/x', new Uint8Array([2]), new Uint8Array([3]))).toBe(false)
    expect(await storage.keys!('cas/pub/')).toContain('cas/pub/x')
  })

  it('serves only the methods it is given, by POST, with argument lists', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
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
