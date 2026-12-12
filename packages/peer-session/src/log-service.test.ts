import { computeCasHash, DEFAULT_CAS_MAX_CHUNK_BYTES, encodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { decodeKernelCbor, signFact, type DomainProgram } from '@chronolog/kernel'
import { describe, expect, it, vi } from 'vitest'
import { createAuthorityFact } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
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
  type LogServiceApi,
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
  signHostRequest,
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

  it('caches only found public statements by GET and keeps signed statements on POST', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    const handler = createLogServiceHandler(host)
    const base = 'https://service.test/log'
    const requests: Request[] = []
    const client = connectLogService(base, { pullByGet: true, fetch: async (url, init) => {
      const request = new Request(url, init)
      requests.push(request)
      return (await handler(request))!
    } })
    const get = async (args: unknown[]) => (await handler(new Request(`${base}/getStatement?a=${encodeURIComponent(encodeLogWire(args))}`)))!
    const found = await get([logId, 'authority', 0])
    expect(found.headers.get('cache-control')).toBe('public, max-age=31536000, immutable')
    const expected = await host.getStatement(logId, 'authority', 0)
    expect(decodeLogWire(await found.text())).toEqual({ result: expected })
    const missing = await get([logId, 'authority', 999])
    expect(missing.headers.get('cache-control')).toBe('no-store')
    expect(decodeLogWire(await missing.text())).toEqual({ result: null })
    expect((await get([logId, 'authority', 0, { reader: {} }])).status).toBe(400)
    const reader = signHostRequest({ action: 'pull', logId, signer: owner, issuedAtMs: Date.now(), body: { domain: 'authority' } })
    expect(await client.getStatement(logId, 'authority', 0)).toEqual(expected)
    expect(await client.getStatement(logId, 'authority', 0, { reader })).toEqual(expected)
    expect(requests.map(r => r.method)).toEqual(['GET', 'POST'])
  })

  it('negotiates binary content on GET and POST with a smaller body and a JSON fallback', async () => {
    const bytes = new Uint8Array(4096).fill(255)
    const hash = computeCasHash(bytes)
    const result = { nodes: [{ hash, encoded: encodeCasNode(bytes), partition: 'public' }], absent: [] }
    const handler = createLogServiceHandler({ call: async () => result })
    const base = 'https://service.test/log'
    const args = encodeLogWire(['log', [hash]])
    const url = `${base}/getContent?a=${encodeURIComponent(args)}`
    const json = (await handler(new Request(url)))!
    expect(json.headers.get('content-type')).toBe('application/json')
    expect(json.headers.get('vary')).toBe('Accept')
    const text = await json.text()
    for (const pullByGet of [true, false]) {
      const client = connectLogService(base, { pullByGet, fetch: async (input, init) => {
        const request = new Request(input, init)
        expect(request.headers.get('accept')).toBe('application/cbor, application/json')
        const response = (await handler(request))!
        expect(response.headers.get('content-type')).toBe('application/cbor')
        expect(response.headers.get('vary')).toBe('Accept')
        expect(response.headers.get('cache-control')).toBe(pullByGet ? 'public, max-age=31536000, immutable' : 'no-store')
        const binary = new Uint8Array(await response.clone().arrayBuffer())
        expect(binary.byteLength).toBeLessThan(text.length)
        expect(decodeKernelCbor(binary)).toEqual(decodeLogWire(text))
        return response
      } })
      const got = await client.getContent('log', [hash])
      expect(got.nodes[0]!.encoded).toBeInstanceOf(Uint8Array)
      expect(got).toEqual(result)
    }
    const legacy = connectLogService(base, { fetch: async () => new Response(text, { headers: { 'content-type': 'application/json' } }) })
    expect(await legacy.getContent('log', [hash])).toEqual(result)
  })

  it('serves immutable content GETs without caching absent, empty or refused answers', async () => {
    const hash = computeCasHash(new Uint8Array([42]))
    const node = { hash, encoded: encodeCasNode(new Uint8Array([42])), partition: 'public' }
    const call = vi.fn(async (_method: string, args: readonly unknown[]) => {
      const hashes = args[1] as string[]
      return { nodes: hashes.includes(hash) ? [node] : [], absent: hashes.filter(h => h !== hash) }
    })
    const handler = createLogServiceHandler({ call })
    const get = async (args: unknown) => (await handler(new Request(`https://host/log/getContent?a=${encodeURIComponent(encodeLogWire(args))}`)))!
    const options = { encodings: ['deflate-raw'] }
    const ok = await get(['log', [hash], options])
    expect(call).toHaveBeenCalledWith('getContent', ['log', [hash], options])
    expect(ok.headers.get('cache-control')).toBe('public, max-age=31536000, immutable')
    expect(decodeLogWire(await ok.text())).toEqual({ result: { nodes: [node], absent: [] } })
    for (const hashes of [[hash, 'f'.repeat(64)], []]) {
      const response = await get(['log', hashes])
      expect(response.status).toBe(200)
      expect(response.headers.get('cache-control')).toBe('no-store')
    }
    call.mockClear()
    for (const args of [null, ['log'], [1, []], ['log', hash], ['log', [], {}, {}], ['x'.repeat(4096), []],
      ...[null, undefined, [], new Map(), { reader: {} }, { unknown: true }, { encodings: [42] }].map(o => ['log', [], o])]) {
      const refused = await get(args)
      expect(refused.status).toBe(400)
      expect(refused.headers.get('cache-control')).toBe('no-store')
    }
    expect(call).not.toHaveBeenCalled()
  })

  it('uses GET for short unsigned getContent requests only on GET-capable connections', async () => {
    const requests: Request[] = []
    const fetch = async (url: string, init: RequestInit) => {
      requests.push(new Request(url, init))
      return new Response(encodeLogWire({ result: { nodes: [], absent: [] } }))
    }
    const base = 'https://service.test/log'
    const client = connectLogService(base, { fetch, pullByGet: true })
    const hash = 'a'.repeat(64)
    const options = { encodings: ['deflate-raw'] }
    await client.getContent('log', [hash], options)
    await client.getContent('log', [hash])
    const large = Array<string>(32).fill(hash)
    await client.getContent('log', large)
    const signed = { ...options, reader: { signature: 'private' } }
    await client.getContent('log', [hash], signed)
    await connectLogService(base, { fetch }).getContent('log', [hash])
    expect(requests.map(r => r.method)).toEqual(['GET', 'GET', 'POST', 'POST', 'POST'])
    expect(requests[0]!.url).toBe(`${base}/getContent?a=${encodeURIComponent(encodeLogWire(['log', [hash], options]))}`)
    expect(decodeLogWire(await requests[2]!.text())).toEqual(['log', large])
    expect(requests[3]!.url).toBe(`${base}/getContent`)
  })

  it('transports one full-sized artifact intact, keeps the batch cap and honors explicit HTTP limits', async () => {
    const service = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const { client } = overHttp(service)
    const owner = createLogIdentity({ accountId: 'artifact-owner' })
    const { logId } = await createLog(client, { creator: owner, domains: [
      { domain: 'd', label: 'public', isDefaultDomain: true, topics: ['t'], order: 'arrival' },
    ] })
    const node = (data: Uint8Array) => ({ hash: computeCasHash(data), encoded: encodeCasNode(data, []), partition: 'public' as const })
    const upload = (nodes: ReturnType<typeof node>[]) => signHostRequest({
      action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes, roots: nodes.map(n => n.hash) },
    })
    const full = node(new Uint8Array(DEFAULT_CAS_MAX_CHUNK_BYTES))
    const request = upload([full])
    await expect(overHttp(service, { maxBodyBytes: 4 * 1024 * 1024 }).client.putContent(request)).rejects.toThrow('LOG_BODY_TOO_LARGE')
    expect(await client.putContent(request)).toEqual({ stored: 1 })
    const got = await client.getContent(logId, [full.hash])
    expect(got.nodes[0]?.encoded.byteLength).toBe(full.encoded.byteLength)
    const half = new Uint8Array(1024 * 1024)
    await expect(client.putContent(upload([node(half), node(half.fill(1))]))).rejects.toThrow('CONTENT_BATCH_TOO_LARGE')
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
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'hidden' }, authorTimeMs: Date.now() })
    await memberSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'public' }, authorTimeMs: Date.now() })
    expect((await memberSession.syncWithHost()).pushedCount).toBe(2)

    const before = await first.boot({ logId: genesis.logId })
    await expect(first.service.getEntriesByFactIds(genesis.logId, 'team', [])).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(
      await first.service.getEntriesByFactIds(genesis.logId, 'team', [], {
        reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: member }),
      }),
    ).toEqual([])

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
    await reader.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'after restart' }, authorTimeMs: Date.now() })
    expect((await reader.syncWithHost()).pushedCount).toBe(1)
    expect(await feed(second)).toHaveLength(2)
  })

  it('opens a log by reading its head records, however long its history', async () => {
    // Count the records a fresh service reads to open a log and sequence one more entry
    const coldStart = async (history: number): Promise<{ readonly records: number; readonly index: number }> => {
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
      for (let i = 0; i < history; i++) await session.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i }, authorTimeMs: Date.now() })
      await session.syncWithHost()
      // Reads of the domain's Negentropy index (a B+tree) grow with its height, the rest not at all
      let reads = 0
      let indexReads = 0
      const count = (key: string) => (key.includes('/n/') ? indexReads++ : reads++)
      const counted: BytesStore = {
        ...store,
        get: key => (count(key), store.get(key)),
        put: (key, value) => store.put(key, value),
        putMany: entries => store.putMany(entries),
        deleteMany: keys => store.deleteMany(keys),
        async *iteratePrefix(prefix: string) {
          for await (const e of store.iteratePrefix(prefix)) {
            count(e.key)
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
      return { records: reads, index: indexReads }
    }
    const short = await coldStart(3)
    const long = await coldStart(120)
    expect(long.records).toBe(short.records)
    expect(long.index).toBeLessThanOrEqual(short.index + 1)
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
    const fixedNow = () => 1_750_000_000_000
    const identity = createLogIdentity()
    const first = openLogServiceHost({ identity, now: fixedNow, store: createSqlLogStorage(runner) })
    const owner = createLogIdentity()
    const genesis = await createLog(first, { creator: owner })
    await admitPrincipal(first, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    expect(transactions).toBeGreaterThanOrEqual(2)
    const reopened = openLogServiceHost({ identity, now: fixedNow, store: createSqlLogStorage(runner) })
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

  it('escapes single-key wire tag collisions, strips __proto__, and enforces streaming byte cap', async () => {
    expect(decodeLogWire(encodeLogWire({ $n: 'not-a-bigint', nested: { $b: 'plain' } }))).toEqual({
      $n: 'not-a-bigint',
      nested: { $b: 'plain' },
    })
    const decoded = decodeLogWire('{"__proto__":{"polluted":true},"ok":1}') as Record<string, unknown>
    expect(decoded.ok).toBe(1)
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.hasOwn(decoded, '__proto__')).toBe(false)

    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const { handler } = overHttp(host, { maxBodyBytes: 64 })
    const multiByteBody = JSON.stringify(['€'.repeat(30)]) // 30 chars -> 90 UTF-8 bytes (> 64)
    const res = await handler(new Request('http://service.test/log/info', { method: 'POST', body: multiByteBody }))
    expect(res!.status).toBe(413)
  })

  it('requires reader auth for reconcileUnsequenced on private domains and preserves cursor on publishExportedView', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [
        { domain: 'pub', label: 'public', isDefaultDomain: true, topics: ['app'], order: 'authored' },
        { domain: 'priv', label: 'team', isDefaultDomain: false, topics: ['secret'], order: 'authored' },
      ],
    })
    const emptyMsg = { v: 1 as const, ranges: [] }
    await expect(host.reconcileUnsequenced(genesis.logId, 'priv', emptyMsg)).rejects.toThrow('PULL_UNAUTHORIZED')
    const reader = signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain: 'priv' }, issuedAtMs: Date.now(), signer: owner })
    const rec = await host.reconcileUnsequenced(genesis.logId, 'priv', emptyMsg, { reader })
    expect(rec.haveIds).toEqual([])

    const view = await host.publishExportedView(
      genesis.logId,
      signHostRequest({
        action: 'publish_export',
        logId: genesis.logId,
        body: { domain: 'pub', viewName: 'items', entries: [['k1', new Uint8Array([1])]] },
        issuedAtMs: Date.now(),
        signer: owner,
      }),
    )
    expect(view.statement.from).toBe(0)
    expect(view.statement.to).toBe(0)
  })

  it('fails a call the service never answers with LOG_SERVICE_TIMEOUT, so the next sync can retry', async () => {
    const hung = (_input: string, init: RequestInit) =>
      new Promise<Response>((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))))
    const client = connectLogService('http://service.test/log', { fetch: hung, timeoutMs: 50, webSocket: false })
    await expect(client.info()).rejects.toThrow('LOG_SERVICE_TIMEOUT')
  })

  it('lets an anonymous guest send, poll and watch signals when anyone can write', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const { logId } = await createLog(host, {
      creator: owner,
      initialAuthority: [{ relation: 'guest_writes', guestWrites: { who: 'anyone', topics: ['app'] } }],
    })
    const send = (signer: LogPrincipalIdentity, payload: string) => signHostRequest({
      action: 'signal', logId, signer, issuedAtMs: Date.now(), body: { topic: 'presence', payload },
    })
    const poll = () => signHostRequest({ action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    await host.sendSignal(send(owner, 'hello'))
    await expect(host.sendSignal(send(guest, 'here'))).resolves.toMatchObject({ seq: 2 })
    const signals = [{ from: owner.publicKeyHex, payload: 'hello' }]
    await expect(host.pollSignals(poll())).resolves.toMatchObject({ cursor: 2, signals })
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.publicKeyHex, cursor: 2, signals })
    expect(await host.service.canReadLog(logId, guest.publicKeyHex)).toBe(true)
  })

  it.each([
    { who: null, privateDefault: false, suspended: false },
    { who: 'signed-in', privateDefault: false, suspended: false },
    { who: 'anyone', privateDefault: true, suspended: false },
    { who: 'anyone', privateDefault: false, suspended: true },
  ] as const)('denies signal send, poll and watch: guests=$who, private default=$privateDefault, suspended=$suspended', async ({ who, privateDefault, suspended }) => {
    const host = openLogServiceHost({
      identity: createLogIdentity(), store: new MemoryBytesStore(),
      suspendedAccount: (_logId, account) => suspended && account === 'owner',
    })
    const owner = createLogIdentity({ accountId: 'owner' })
    const signer = suspended ? owner : createLogIdentity()
    const { logId } = await createLog(host, {
      creator: owner,
      initialAuthority: [{ relation: 'guest_writes', guestWrites: who === null ? null : { who, topics: null } }],
      ...(privateDefault ? { domains: [
        { domain: 'feed', label: 'public', isDefaultDomain: false, topics: ['feed'], order: 'arrival' },
        { domain: 'team', label: 'team', isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
      ] } : {}),
    })
    const poll = () => signHostRequest({ action: 'signal_poll', logId, signer, issuedAtMs: Date.now(), body: {} })
    await expect(host.sendSignal(signHostRequest({
      action: 'signal', logId, signer, issuedAtMs: Date.now(), body: { topic: 'presence', payload: 'here' },
    }))).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    await expect(host.pollSignals(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    await expect(host.service.authorizeSignalWatch(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    expect(await host.service.canReadLog(logId, signer.publicKeyHex)).toBe(false)
  })

  it.each(['watch', 'poll'] as const)('backs off unauthorized signal %s requests and resumes on an authority grant', async mode => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    const { logId } = genesis
    const attempts: string[] = []
    const watchSignals: LogServiceApi['watchSignals'] = async (request, onSignals, signal) => {
      attempts.push('watch')
      onSignals(await host.service.authorizeSignalWatch(request))
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
    }
    const client: LogServiceApi = {
      ...host,
      ...(mode === 'watch' ? { watchSignals } : {}),
      pollSignals: request => {
        attempts.push('poll')
        return host.pollSignals(request)
      },
    }
    const app = await LogApplicationSession.open({ genesis, identity: guest, host: client, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    vi.useFakeTimers()
    const stream = app.signals.subscribe()[Symbol.asyncIterator]()
    try {
      const next = stream.next()
      await vi.waitFor(() => expect(attempts).toEqual([mode]))
      await vi.advanceTimersByTimeAsync(5_000)
      await app.sync() // No authority change: stay asleep.
      expect(attempts).toEqual([mode])
      await vi.advanceTimersByTimeAsync(20_000) // One retry at 10s; the next isn't due until 30s.
      expect(attempts).toEqual([mode, mode])
      if (mode === 'watch') {
        await admitPrincipal(host, logId, { admitter: owner, principalHex: guest.publicKeyHex, role: 'reader' })
      } else {
        const result = await host.submitAuthorityFact(logId, createAuthorityFact({
          author: owner, logId, authorTimeMs: Date.now(), assertions: [{ relation: 'guest_writes', guestWrites: { who: 'anyone', topics: null } }],
        }))
        expect(result.ok).toBe(true)
      }
      await host.sendSignal(signHostRequest({
        action: 'signal', logId, signer: owner, issuedAtMs: Date.now(),
        body: { topic: 'presence', payload: { v: 1, clear: { payload: 'hello', to: null } } },
      }))
      await app.sync()
      await vi.advanceTimersByTimeAsync(0)
      expect(attempts[2]).toBe(mode)
      await expect(next).resolves.toMatchObject({ value: { topic: 'presence', payload: 'hello' } })
    } finally {
      await app.close()
      await stream.return?.()
      vi.useRealTimers()
    }
  })

  it('retries a transient watch failure promptly, then polls if the socket closes before the first batch', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: createLogIdentity() })
    const attempts: string[] = []
    const client: LogServiceApi = {
      ...host,
      watchSignals: async () => {
        attempts.push('watch')
        if (attempts.length === 1) throw new Error('offline')
      },
      pollSignals: request => {
        attempts.push('poll')
        return host.pollSignals(request)
      },
    }
    vi.useFakeTimers()
    const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: client, store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    try {
      await app.sync()
      await vi.waitFor(() => expect(attempts).toEqual(['watch']))
      await vi.advanceTimersByTimeAsync(5_000)
      expect(attempts).toEqual(['watch', 'watch', 'poll'])
    } finally {
      await app.close()
      vi.useRealTimers()
    }
  })

  it('stops serving a suspended account at once: no pulls, no writes, until the host lifts it', async () => {
    const suspended = new Set<string>()
    const host = openLogServiceHost({
      identity: createLogIdentity({ accountId: 'log-service' }),
      store: new MemoryBytesStore(),
      suspendedAccount: (_logId, accountId) => suspended.has(accountId),
    })
    const owner = createLogIdentity({ accountId: 'agent:a1' })
    const group = 'e'.repeat(64)
    const key = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [
        { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' as const },
        { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' as const },
      ],
      initialGroups: [groupEpoch(group, key, 1, [pseudonym.publicKey])],
    })
    const pull = () =>
      host.service.pullAfter(genesis.logId, 'team', 0, {
        reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: owner }),
      })
    await expect(pull()).resolves.toBeDefined()
    suspended.add('agent:a1')
    await expect(pull()).rejects.toThrow('PULL_UNAUTHORIZED:PRINCIPAL_SUSPENDED')
    expect(await host.service.canReadLog(genesis.logId, owner.publicKeyHex)).toBe(false)
    const fact = signFact(
      { v: 1, author: owner.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public', parts: [{ kind: 'command', topic: 'feed', command: 'add', input: {} }] },
      owner.signingSeed,
    )
    const [refused] = await host.service.submitEntries(genesis.logId, { domain: 'feed', items: [{ publicFact: fact }] })
    expect(refused).toMatchObject({ ok: false, code: 'PRINCIPAL_SUSPENDED' })
    suspended.delete('agent:a1')
    await expect(pull()).resolves.toBeDefined()
    expect(await host.service.canReadLog(genesis.logId, owner.publicKeyHex)).toBe(true)
  })
})
